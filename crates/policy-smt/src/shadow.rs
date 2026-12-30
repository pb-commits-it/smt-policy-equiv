//! Unified incremental Z3 `push`/`pop` dead, shadowed, and redundant rule detector.
//!
//! Serves both the v0.2 `detect_shadowed_rules` 5-pass engine (`POL101..POL106` with minimal
//! `shadowed_by` attribution and equivalence-preserving joint + single-rule pruning guarantees)
//! and the backward-compatible v0.1 `audit_policy` facade (`AnalysisMode::LegacyAudit`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::Instant;

use policy_ir::{Effect, PolicyIr, PolicySemantics};

use crate::cegar::CegarSchema;
use crate::error::SmtError;
use crate::lower::{CompiledPair, CompiledSingle};
use crate::lower_ctx::SymBool;
use crate::reglan_oracle::RegLanResult;
use crate::solver::{build_cegar_fetch_vars, Z3Solver};
use crate::types::{AuditFinding, ShadowKind, ShadowReport, ShadowedRuleDiagnostic};

/// Hard deterministic attribution query budget per analyzed policy.
pub const MAX_ATTRIBUTION_QUERIES: usize = 256;

/// Maximum candidate cover cardinality eligible for greedy multi-rule deletion.
const MAX_GREEDY_CANDIDATES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnalysisMode {
    /// v0.1 compatibility mode: POL101/POL102/POL103/POL105 only, per-statement order, zero attribution queries.
    LegacyAudit,
    /// Full v0.2 5-pass engine: POL101..POL106 + deterministic bounded cover attribution.
    FullShadow,
}

/// Run the shared incremental single-policy analyzer and return legacy `AuditFinding`s in exact v0.1 order.
pub(crate) fn run_legacy_audit(
    solver: &mut Z3Solver,
    policy: &PolicyIr,
    deadline: Instant,
) -> Result<Vec<AuditFinding>, SmtError> {
    let report = analyze_policy(solver, policy, AnalysisMode::LegacyAudit, deadline)?;
    let mut out = Vec::with_capacity(report.diagnostics.len());
    for d in report.diagnostics {
        if let Some(kind) = d.kind.to_legacy_audit_kind() {
            out.push(AuditFinding {
                statement_id: d.statement_id,
                effect: d.effect,
                kind,
                message: d.message,
            });
        }
    }
    Ok(out)
}

/// Run the full v0.2 5-pass dead/shadowed/redundant rule detector.
pub(crate) fn run_shadow_analysis(
    solver: &mut Z3Solver,
    policy: &PolicyIr,
    deadline: Instant,
) -> Result<ShadowReport, SmtError> {
    analyze_policy(solver, policy, AnalysisMode::FullShadow, deadline)
}

fn analyze_policy(
    solver: &mut Z3Solver,
    policy: &PolicyIr,
    mode: AnalysisMode,
    deadline: Instant,
) -> Result<ShadowReport, SmtError> {
    let n = policy.statements.len();
    if n == 0 {
        return Ok(ShadowReport {
            total_statements: 0,
            dead_count: 0,
            diagnostics: Vec::new(),
        });
    }

    let compiled = CompiledPair::compile_single(policy)?;
    let use_cegar = !compiled.string_atoms.is_empty();

    let mut init = compiled.emit_preamble(false);
    for (i, (_, _, expr)) in compiled.stmt_exprs.iter().enumerate() {
        let _ = writeln!(init, "(define-fun _stmt_{i} () Bool {})", expr.to_smt());
    }
    solver.reset_and_send(&init, deadline)?;

    let fetch_vars = build_cegar_fetch_vars(
        compiled.emit_get_value_vars(false),
        &compiled.bv_atoms,
        &compiled.string_atoms,
    );
    let schema = CegarSchema {
        ctx_vars: &compiled.ctx_vars,
        bv_atoms: &compiled.bv_atoms,
        string_atoms: &compiled.string_atoms,
        domain_re: &compiled.domain_re,
        fetch_vars: &fetch_vars,
    };
    if use_cegar {
        let _ = solver.ensure_oracle()?;
    }

    let mut cache: HashMap<Vec<(String, bool)>, RegLanResult> = HashMap::new();
    let mut dead = vec![false; n];
    let mut diagnostics: Vec<ShadowedRuleDiagnostic> = Vec::new();
    let mut attr_budget = MAX_ATTRIBUTION_QUERIES;

    let is_first_match = matches!(policy.semantics, PolicySemantics::FirstMatch { .. });

    // Pass 1: POL101 Unreachable (forward 0..n, skip synthetic `__*` statements).
    for (i, (id, effect, expr)) in compiled.stmt_exprs.iter().enumerate() {
        if id.starts_with("__") {
            continue;
        }
        let sat = solver.is_query_sat(
            use_cegar,
            &schema,
            &format!("_stmt_{i}"),
            expr,
            &mut cache,
            deadline,
        )?;
        if !sat {
            dead[i] = true;
            let message = if is_first_match {
                format!("rule `{id}` has unsatisfiable match conditions")
            } else {
                format!("statement `{id}` has unsatisfiable match conditions")
            };
            diagnostics.push(make_diag(
                i,
                id,
                *effect,
                ShadowKind::Unreachable,
                Vec::new(),
                false,
                message,
            ));
        }
    }

    match policy.semantics {
        PolicySemantics::ExplicitDenyOverrides => {
            // Pass 2: POL102 (ShadowedByExplicitDeny) and POL105 (RedundantDenyNoAllow).
            let reachable_denies: Vec<usize> = compiled
                .stmt_exprs
                .iter()
                .enumerate()
                .filter(|(i, (_, eff, _))| *eff == Effect::Deny && !dead[*i])
                .map(|(i, _)| i)
                .collect();
            let reachable_allows: Vec<usize> = compiled
                .stmt_exprs
                .iter()
                .enumerate()
                .filter(|(i, (_, eff, _))| *eff == Effect::Allow && !dead[*i])
                .map(|(i, _)| i)
                .collect();

            let rd_smt = join_or_indices(&reachable_denies);
            let rd_sym = join_sym_or(&compiled, &reachable_denies);
            let ra_smt = join_or_indices(&reachable_allows);
            let ra_sym = join_sym_or(&compiled, &reachable_allows);

            // Pass 2a: POL102 on reachable non-synthetic Allows.
            // In FullShadow mode, defer cover attribution until after Pass 4 so every
            // `shadowed_by` ID references a surviving Deny statement.
            let mut pol102_indices: Vec<usize> = Vec::new();
            if !reachable_denies.is_empty() {
                for (i, (id, effect, expr)) in compiled.stmt_exprs.iter().enumerate() {
                    if dead[i] || *effect != Effect::Allow || id.starts_with("__") {
                        continue;
                    }
                    let q = SymBool::and(vec![expr.clone(), SymBool::negate(rd_sym.clone())]);
                    let smt = format!("(and _stmt_{i} (not {rd_smt}))");
                    if !solver.is_query_sat(use_cegar, &schema, &smt, &q, &mut cache, deadline)? {
                        dead[i] = true;
                        if mode == AnalysisMode::LegacyAudit {
                            diagnostics.push(make_diag(
                                i,
                                id,
                                *effect,
                                ShadowKind::ShadowedByExplicitDeny,
                                Vec::new(),
                                false,
                                format!(
                                    "Allow `{id}` is completely shadowed by explicit Deny rules"
                                ),
                            ));
                        } else {
                            pol102_indices.push(i);
                        }
                    }
                }
            }

            // Pass 2b: POL105 on reachable non-synthetic Denies tested against ALL Pass-1-surviving
            // Allows (including POL102-flagged Allows so Denies blocking them stay live).
            for (i, (id, effect, expr)) in compiled.stmt_exprs.iter().enumerate() {
                if dead[i] || *effect != Effect::Deny || id.starts_with("__") {
                    continue;
                }
                let is_redundant = if reachable_allows.is_empty() {
                    true
                } else {
                    let q = SymBool::and(vec![expr.clone(), ra_sym.clone()]);
                    let smt = format!("(and _stmt_{i} {ra_smt})");
                    !solver.is_query_sat(use_cegar, &schema, &smt, &q, &mut cache, deadline)?
                };
                if is_redundant {
                    dead[i] = true;
                    let msg = if mode == AnalysisMode::LegacyAudit {
                        format!("Deny `{id}` never intersects any Allow statement")
                    } else {
                        format!("Deny `{id}` never intersects any reachable Allow statement")
                    };
                    diagnostics.push(make_diag(
                        i,
                        id,
                        *effect,
                        ShadowKind::RedundantDenyNoAllow,
                        Vec::new(),
                        false,
                        msg,
                    ));
                }
            }

            if mode == AnalysisMode::FullShadow {
                // Pass 4: POL104 RedundantSubsumedRule (forward 0..n).
                // Seed prior_live_allows / prior_live_denies with any synthetic `__*` statements.
                let live_denies: Vec<usize> = compiled
                    .stmt_exprs
                    .iter()
                    .enumerate()
                    .filter(|(i, (_, eff, _))| *eff == Effect::Deny && !dead[*i])
                    .map(|(i, _)| i)
                    .collect();
                let ld_smt = join_or_indices(&live_denies);
                let ld_sym = join_sym_or(&compiled, &live_denies);

                let mut prior_live_allows: Vec<usize> = compiled
                    .stmt_exprs
                    .iter()
                    .enumerate()
                    .filter(|(i, (id, eff, _))| {
                        *eff == Effect::Allow && !dead[*i] && id.starts_with("__")
                    })
                    .map(|(i, _)| i)
                    .collect();
                let mut prior_live_denies: Vec<usize> = compiled
                    .stmt_exprs
                    .iter()
                    .enumerate()
                    .filter(|(i, (id, eff, _))| {
                        *eff == Effect::Deny && !dead[*i] && id.starts_with("__")
                    })
                    .map(|(i, _)| i)
                    .collect();

                for (i, (id, effect, expr)) in compiled.stmt_exprs.iter().enumerate() {
                    if dead[i] || id.starts_with("__") {
                        continue;
                    }
                    match effect {
                        Effect::Allow => {
                            if !prior_live_allows.is_empty() {
                                let pla_smt = join_or_indices(&prior_live_allows);
                                let pla_sym = join_sym_or(&compiled, &prior_live_allows);
                                let (base_smt, base_sym) = if live_denies.is_empty() {
                                    (format!("_stmt_{i}"), expr.clone())
                                } else {
                                    (
                                        format!("(and _stmt_{i} (not {ld_smt}))"),
                                        SymBool::and(vec![
                                            expr.clone(),
                                            SymBool::negate(ld_sym.clone()),
                                        ]),
                                    )
                                };
                                let q =
                                    SymBool::and(vec![base_sym.clone(), SymBool::negate(pla_sym)]);
                                let smt = format!("(and {base_smt} (not {pla_smt}))");
                                if !solver.is_query_sat(
                                    use_cegar, &schema, &smt, &q, &mut cache, deadline,
                                )? {
                                    dead[i] = true;
                                    let (shadowed_by, truncated) = compute_minimal_cover(
                                        solver,
                                        use_cegar,
                                        &schema,
                                        &compiled,
                                        &base_smt,
                                        &base_sym,
                                        &prior_live_allows,
                                        &mut attr_budget,
                                        &mut cache,
                                        deadline,
                                    )?;
                                    let msg = format!(
                                        "Allow `{id}` is completely subsumed by earlier live statement(s) [{}]",
                                        shadowed_by.join(", ")
                                    );
                                    diagnostics.push(make_diag(
                                        i,
                                        id,
                                        *effect,
                                        ShadowKind::RedundantSubsumedRule,
                                        shadowed_by,
                                        truncated,
                                        msg,
                                    ));
                                    continue;
                                }
                            }
                            prior_live_allows.push(i);
                        }
                        Effect::Deny => {
                            // Test against ALL Pass-1-surviving Allows (`reachable_allows`, including
                            // POL102-flagged Allows) so a broad Deny keeping a shadowed Allow off is
                            // never falsely marked redundant for single-rule deletion.
                            if !prior_live_denies.is_empty() {
                                let pld_smt = join_or_indices(&prior_live_denies);
                                let pld_sym = join_sym_or(&compiled, &prior_live_denies);
                                let base_smt = format!("(and _stmt_{i} {ra_smt})");
                                let base_sym = SymBool::and(vec![expr.clone(), ra_sym.clone()]);
                                let q =
                                    SymBool::and(vec![base_sym.clone(), SymBool::negate(pld_sym)]);
                                let smt = format!("(and {base_smt} (not {pld_smt}))");
                                if !solver.is_query_sat(
                                    use_cegar, &schema, &smt, &q, &mut cache, deadline,
                                )? {
                                    dead[i] = true;
                                    let (shadowed_by, truncated) = compute_minimal_cover(
                                        solver,
                                        use_cegar,
                                        &schema,
                                        &compiled,
                                        &base_smt,
                                        &base_sym,
                                        &prior_live_denies,
                                        &mut attr_budget,
                                        &mut cache,
                                        deadline,
                                    )?;
                                    let msg = format!(
                                        "Deny `{id}` is completely subsumed by earlier live statement(s) [{}]",
                                        shadowed_by.join(", ")
                                    );
                                    diagnostics.push(make_diag(
                                        i,
                                        id,
                                        *effect,
                                        ShadowKind::RedundantSubsumedRule,
                                        shadowed_by,
                                        truncated,
                                        msg,
                                    ));
                                    continue;
                                }
                            }
                            prior_live_denies.push(i);
                        }
                    }
                }

                // Finalize POL102 diagnostics using surviving Denies so every `shadowed_by` ID survives.
                let surviving_denies: Vec<usize> = compiled
                    .stmt_exprs
                    .iter()
                    .enumerate()
                    .filter(|(i, (_, eff, _))| *eff == Effect::Deny && !dead[*i])
                    .map(|(i, _)| i)
                    .collect();
                for i in pol102_indices {
                    let (id, effect, expr) = &compiled.stmt_exprs[i];
                    let base_smt = format!("_stmt_{i}");
                    let (shadowed_by, truncated) = compute_minimal_cover(
                        solver,
                        use_cegar,
                        &schema,
                        &compiled,
                        &base_smt,
                        expr,
                        &surviving_denies,
                        &mut attr_budget,
                        &mut cache,
                        deadline,
                    )?;
                    let msg = format!(
                        "Allow `{id}` is completely shadowed by explicit Deny [{}]",
                        shadowed_by.join(", ")
                    );
                    diagnostics.push(make_diag(
                        i,
                        id,
                        *effect,
                        ShadowKind::ShadowedByExplicitDeny,
                        shadowed_by,
                        truncated,
                        msg,
                    ));
                }
            }
        }
        PolicySemantics::FirstMatch { default_allow } => {
            // Pass 3: POL103 ShadowedByEarlierRule (forward 0..n).
            let mut live_prior: Vec<usize> = Vec::new();
            let mut live_prior_of: Vec<Vec<usize>> = vec![Vec::new(); n];

            for (i, (id, effect, expr)) in compiled.stmt_exprs.iter().enumerate() {
                live_prior_of[i] = live_prior.clone();
                if dead[i] {
                    continue;
                }
                if !id.starts_with("__") && !live_prior.is_empty() {
                    let lp_smt = join_or_indices(&live_prior);
                    let lp_sym = join_sym_or(&compiled, &live_prior);
                    let q = SymBool::and(vec![expr.clone(), SymBool::negate(lp_sym)]);
                    let smt = format!("(and _stmt_{i} (not {lp_smt}))");
                    if !solver.is_query_sat(use_cegar, &schema, &smt, &q, &mut cache, deadline)? {
                        dead[i] = true;
                        if mode == AnalysisMode::LegacyAudit {
                            diagnostics.push(make_diag(
                                i,
                                id,
                                *effect,
                                ShadowKind::ShadowedByEarlierRule,
                                Vec::new(),
                                false,
                                format!("rule `{id}` is completely shadowed by earlier rules"),
                            ));
                        } else {
                            let base_smt = format!("_stmt_{i}");
                            let (shadowed_by, truncated) = compute_minimal_cover(
                                solver,
                                use_cegar,
                                &schema,
                                &compiled,
                                &base_smt,
                                expr,
                                &live_prior,
                                &mut attr_budget,
                                &mut cache,
                                deadline,
                            )?;
                            let msg = format!(
                                "rule `{id}` is completely shadowed by earlier rule(s) [{}]",
                                shadowed_by.join(", ")
                            );
                            diagnostics.push(make_diag(
                                i,
                                id,
                                *effect,
                                ShadowKind::ShadowedByEarlierRule,
                                shadowed_by,
                                truncated,
                                msg,
                            ));
                        }
                        continue;
                    }
                }
                live_prior.push(i);
            }

            if mode == AnalysisMode::FullShadow {
                // Pass 5: POL106 RedundantWithDefault (backward n-1..0).
                // Requires agreement with BOTH:
                //   1. `live_tail`: pruned tail over surviving rules > i (joint pruning theorem), AND
                //   2. `full_tail`: original unpruned tail over all rules > i (single-rule deletion safety).
                let mut live_tail_smt = if default_allow {
                    "true".to_string()
                } else {
                    "false".to_string()
                };
                let mut live_tail_sym = if default_allow {
                    SymBool::True
                } else {
                    SymBool::False
                };
                let mut full_tail_smt = live_tail_smt.clone();
                let mut full_tail_sym = live_tail_sym.clone();

                for i in (0..n).rev() {
                    let (id, effect, expr) = &compiled.stmt_exprs[i];
                    let eff_bool = *effect == Effect::Allow;
                    let eff_smt = if eff_bool { "true" } else { "false" };
                    let eff_sym = if eff_bool {
                        SymBool::True
                    } else {
                        SymBool::False
                    };

                    if !dead[i] && !id.starts_with("__") {
                        let prior = &live_prior_of[i];
                        let diff_live_smt = if eff_bool {
                            format!("(not {live_tail_smt})")
                        } else {
                            live_tail_smt.clone()
                        };
                        let diff_live_sym = if eff_bool {
                            SymBool::negate(live_tail_sym.clone())
                        } else {
                            live_tail_sym.clone()
                        };
                        let (q1_smt, q1_sym) = build_first_match_tail_query(
                            i,
                            expr,
                            prior,
                            &compiled,
                            &diff_live_smt,
                            diff_live_sym,
                        );
                        let agrees_live = !solver.is_query_sat(
                            use_cegar, &schema, &q1_smt, &q1_sym, &mut cache, deadline,
                        )?;

                        let agrees_full = if !agrees_live {
                            false
                        } else if live_tail_sym == full_tail_sym {
                            true
                        } else {
                            let diff_full_smt = if eff_bool {
                                format!("(not {full_tail_smt})")
                            } else {
                                full_tail_smt.clone()
                            };
                            let diff_full_sym = if eff_bool {
                                SymBool::negate(full_tail_sym.clone())
                            } else {
                                full_tail_sym.clone()
                            };
                            let (q2_smt, q2_sym) = build_first_match_tail_query(
                                i,
                                expr,
                                prior,
                                &compiled,
                                &diff_full_smt,
                                diff_full_sym,
                            );
                            !solver.is_query_sat(
                                use_cegar, &schema, &q2_smt, &q2_sym, &mut cache, deadline,
                            )?
                        };

                        if agrees_live && agrees_full {
                            dead[i] = true;
                            diagnostics.push(make_diag(
                                i,
                                id,
                                *effect,
                                ShadowKind::RedundantWithDefault,
                                Vec::new(),
                                false,
                                format!(
                                    "rule `{id}` always agrees with the fallback tail/default action"
                                ),
                            ));
                        }
                    }

                    if !dead[i] {
                        let def_name = format!("_ltail_{i}");
                        solver.send_scope0(&format!(
                            "(define-fun {def_name} () Bool (ite _stmt_{i} {eff_smt} {live_tail_smt}))"
                        ))?;
                        live_tail_smt = def_name;
                        live_tail_sym = SymBool::Ite(
                            Box::new(expr.clone()),
                            Box::new(eff_sym.clone()),
                            Box::new(live_tail_sym),
                        );
                    }

                    let full_name = format!("_ftail_{i}");
                    solver.send_scope0(&format!(
                        "(define-fun {full_name} () Bool (ite _stmt_{i} {eff_smt} {full_tail_smt}))"
                    ))?;
                    full_tail_smt = full_name;
                    full_tail_sym = SymBool::Ite(
                        Box::new(expr.clone()),
                        Box::new(eff_sym),
                        Box::new(full_tail_sym),
                    );
                }
            }
        }
    }

    diagnostics.sort_by_key(|d| d.statement_index);
    let dead_count = diagnostics.len();
    Ok(ShadowReport {
        total_statements: n,
        dead_count,
        diagnostics,
    })
}

fn build_first_match_tail_query(
    idx: usize,
    expr: &SymBool,
    prior: &[usize],
    compiled: &CompiledSingle,
    diff_tail_smt: &str,
    diff_tail_sym: SymBool,
) -> (String, SymBool) {
    if prior.is_empty() {
        (
            format!("(and _stmt_{idx} {diff_tail_smt})"),
            SymBool::and(vec![expr.clone(), diff_tail_sym]),
        )
    } else {
        let lp_smt = join_or_indices(prior);
        let lp_sym = join_sym_or(compiled, prior);
        (
            format!("(and _stmt_{idx} (not {lp_smt}) {diff_tail_smt})"),
            SymBool::and(vec![expr.clone(), SymBool::negate(lp_sym), diff_tail_sym]),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_minimal_cover(
    solver: &mut Z3Solver,
    use_cegar: bool,
    schema: &CegarSchema<'_>,
    compiled: &CompiledSingle,
    base_smt: &str,
    base_sym: &SymBool,
    candidates: &[usize],
    attr_budget: &mut usize,
    cache: &mut HashMap<Vec<(String, bool)>, RegLanResult>,
    deadline: Instant,
) -> Result<(Vec<String>, bool), SmtError> {
    if candidates.is_empty() {
        return Ok((Vec::new(), false));
    }
    if candidates.len() == 1 {
        return Ok((vec![compiled.stmt_exprs[candidates[0]].0.clone()], false));
    }

    // 1. Try single-rule cover first (up to remaining deterministic query budget).
    for &c in candidates {
        if *attr_budget == 0 {
            return Ok((ids_for(compiled, candidates), true));
        }
        *attr_budget -= 1;
        let q = SymBool::and(vec![
            base_sym.clone(),
            SymBool::negate(compiled.stmt_exprs[c].2.clone()),
        ]);
        let smt = format!("(and {base_smt} (not _stmt_{c}))");
        if !solver.is_query_sat(use_cegar, schema, &smt, &q, cache, deadline)? {
            return Ok((vec![compiled.stmt_exprs[c].0.clone()], false));
        }
    }

    // 2. If candidate set is small enough, greedily drop unnecessary cover members.
    if candidates.len() > MAX_GREEDY_CANDIDATES {
        return Ok((ids_for(compiled, candidates), true));
    }

    let mut cover = candidates.to_vec();
    for pos in (0..cover.len()).rev() {
        if cover.len() <= 1 {
            break;
        }
        if *attr_budget == 0 {
            return Ok((ids_for(compiled, &cover), true));
        }
        *attr_budget -= 1;
        let removed = cover.remove(pos);
        let trial_smt = join_or_indices(&cover);
        let trial_sym = join_sym_or(compiled, &cover);
        let q = SymBool::and(vec![base_sym.clone(), SymBool::negate(trial_sym)]);
        let smt = format!("(and {base_smt} (not {trial_smt}))");
        if solver.is_query_sat(use_cegar, schema, &smt, &q, cache, deadline)? {
            cover.insert(pos, removed);
        }
    }

    Ok((ids_for(compiled, &cover), false))
}

fn ids_for(compiled: &CompiledSingle, indices: &[usize]) -> Vec<String> {
    indices
        .iter()
        .map(|&i| compiled.stmt_exprs[i].0.clone())
        .collect()
}

fn join_or_indices(indices: &[usize]) -> String {
    match indices.len() {
        0 => "false".to_string(),
        1 => format!("_stmt_{}", indices[0]),
        _ => {
            let parts: Vec<String> = indices.iter().map(|i| format!("_stmt_{i}")).collect();
            format!("(or {})", parts.join(" "))
        }
    }
}

fn join_sym_or(compiled: &CompiledSingle, indices: &[usize]) -> SymBool {
    let exprs: Vec<SymBool> = indices
        .iter()
        .map(|&i| compiled.stmt_exprs[i].2.clone())
        .collect();
    SymBool::or(exprs)
}

fn make_diag(
    statement_index: usize,
    statement_id: &str,
    effect: Effect,
    kind: ShadowKind,
    shadowed_by: Vec<String>,
    attribution_truncated: bool,
    message: String,
) -> ShadowedRuleDiagnostic {
    ShadowedRuleDiagnostic {
        statement_index,
        statement_id: statement_id.to_string(),
        effect,
        kind,
        sarif_rule_id: kind.sarif_rule_id().to_string(),
        shadowed_by,
        attribution_truncated,
        message,
    }
}
