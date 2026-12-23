use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::time::Instant;

use policy_ir::{ContextKind, PolicyIr};

use crate::cegar::{collect_minimal_bv_support, collect_minimal_support};
use crate::error::SmtError;
use crate::lower::CompiledPair;
use crate::lower_ctx::{BvAtomEntry, StringAtomEntry, SymBool};
use crate::model_decode::{decode_concrete_request, verify_counterexample};
use crate::reglan_oracle::{RegLanOracle, RegLanResult};
use crate::sexpr::decode_bool;
use crate::types::Counterexample;
use crate::z3_proc::{remaining_ms, SatStatus, Z3Process};

const MAX_PROP_ITERS: usize = 32;

pub enum FastPropOutcome {
    Unsat,
    Witness(Box<Counterexample>),
    FallbackFullBv,
}

/// Sound two-level propositional + RegLan pre-solver for large policies (`bv_atoms.len() > 32`).
/// - UNSAT is 100% sound (strict over-approximation plus exact RegLan conflict lemmas).
/// - SAT checks only the positive BV atoms and verifies via `eval_concrete`; any spurious
///   BV assignment falls back transparently to the complete `QF_BV + RegLan` solver.
#[allow(clippy::too_many_arguments)]
pub fn try_fast_prop_branch(
    main_z3: &mut Z3Process,
    mut oracle: Option<&mut RegLanOracle>,
    compiled: &CompiledPair,
    old: &PolicyIr,
    new: &PolicyIr,
    assert_smt: &str,
    query: &SymBool,
    expect_old: bool,
    expect_new: bool,
    cache: &mut HashMap<Vec<(String, bool)>, RegLanResult>,
    deadline: Instant,
) -> Result<FastPropOutcome, SmtError> {
    if compiled.ctx_vars.iter().any(|c| c.kind == ContextKind::Int) {
        return Ok(FastPropOutcome::FallbackFullBv);
    }

    main_z3.reset(deadline)?;
    let mut script = String::new();
    script.push_str("(set-option :produce-models true)\n");
    script.push_str("(declare-const source_ip_present Bool)\n");
    for meta in &compiled.ctx_vars {
        let _ = writeln!(script, "(declare-const {} Bool)", meta.present_var);
        if meta.kind == ContextKind::Bool {
            let _ = writeln!(script, "(declare-const {} Bool)", meta.val_var);
        }
    }
    for bv in &compiled.bv_atoms {
        let _ = writeln!(script, "(declare-const {} Bool)", bv.var_name);
    }
    for sa in &compiled.string_atoms {
        let _ = writeln!(script, "(declare-const {} Bool)", sa.var_name);
    }
    let _ = writeln!(script, "(declare-const auth_old Bool)");
    let _ = writeln!(
        script,
        "(assert (= auth_old {}))",
        compiled.old_auth.to_smt()
    );
    let _ = writeln!(script, "(declare-const auth_new Bool)");
    let _ = writeln!(
        script,
        "(assert (= auth_new {}))",
        compiled.new_auth.to_smt()
    );
    let _ = writeln!(script, "(assert {assert_smt})");
    main_z3.send(&script)?;

    let mut fetch_vars = vec!["source_ip_present".to_string()];
    for meta in &compiled.ctx_vars {
        fetch_vars.push(meta.present_var.clone());
        if meta.kind == ContextKind::Bool {
            fetch_vars.push(meta.val_var.clone());
        }
    }
    for bv in &compiled.bv_atoms {
        fetch_vars.push(bv.var_name.clone());
    }
    for sa in &compiled.string_atoms {
        fetch_vars.push(sa.var_name.clone());
    }

    let sa_map: HashMap<&str, &StringAtomEntry> = compiled
        .string_atoms
        .iter()
        .map(|a| (a.var_name.as_str(), a))
        .collect();
    let bv_map: HashMap<&str, &BvAtomEntry> = compiled
        .bv_atoms
        .iter()
        .map(|b| (b.var_name.as_str(), b))
        .collect();

    for _ in 0..MAX_PROP_ITERS {
        let _ = remaining_ms(deadline, main_z3.timeout_ms())?;
        match main_z3.check_sat_tactic("(then simplify tseitin-cnf sat)", deadline)? {
            SatStatus::Unsat => return Ok(FastPropOutcome::Unsat),
            SatStatus::Unknown => return Ok(FastPropOutcome::FallbackFullBv),
            SatStatus::Sat => {}
        }
        let bindings = main_z3.get_values(&fetch_vars, deadline)?;
        let mut env = HashMap::with_capacity(bindings.len());
        for (k, v) in &bindings {
            env.insert(k.clone(), decode_bool(v)?);
        }

        let (ok, str_support) = collect_minimal_support(query, &env);
        if !ok {
            return Ok(FastPropOutcome::FallbackFullBv);
        }

        let mut by_field: BTreeMap<&str, Vec<(&StringAtomEntry, bool)>> = BTreeMap::new();
        for (name, val) in &str_support {
            if let Some(&e) = sa_map.get(name.as_str()) {
                by_field
                    .entry(e.smt_field_var.as_str())
                    .or_default()
                    .push((e, *val));
            }
        }

        let mut string_overrides = BTreeMap::new();
        let mut blocked = false;
        for (field_var, reqs) in by_field {
            let key: Vec<(String, bool)> =
                reqs.iter().map(|(e, v)| (e.var_name.clone(), *v)).collect();
            let res = if let Some(cached) = cache.get(&key) {
                cached.clone()
            } else {
                let Some(orc) = oracle.as_deref_mut() else {
                    return Ok(FastPropOutcome::FallbackFullBv);
                };
                let c = orc.check_conjunction(&compiled.domain_re, &reqs, deadline)?;
                cache.insert(key, c.clone());
                c
            };
            match res {
                RegLanResult::Sat(w) => {
                    string_overrides.insert(field_var.to_string(), w);
                }
                RegLanResult::UnsatCore(core) => {
                    let lits: Vec<String> = core
                        .iter()
                        .filter_map(|n| {
                            let &v = str_support.get(n)?;
                            Some(if v { n.clone() } else { format!("(not {n})") })
                        })
                        .collect();
                    let clause = match lits.len() {
                        0 => "(assert false)".to_string(),
                        1 => format!("(assert (not {}))", lits[0]),
                        _ => format!("(assert (not (and {})))", lits.join(" ")),
                    };
                    main_z3.send(&clause)?;
                    blocked = true;
                    break;
                }
                RegLanResult::Unknown => return Ok(FastPropOutcome::FallbackFullBv),
            }
        }
        if blocked {
            continue;
        }

        // Solve the active BV literals from the satisfied policy side (`new_auth` for escalation,
        // `old_auth` for regression), then verify via `eval_concrete`.
        // For deep FirstMatch ITE chains where many negative guards appear, prioritize positive
        // atoms plus negated 1-bit remainders; any spurious witness falls back to full QF_BV.
        let active_side = if expect_new {
            &compiled.new_auth
        } else {
            &compiled.old_auth
        };
        let (_, bv_support) = collect_minimal_bv_support(active_side, &env);
        let active_bvs: Vec<(&BvAtomEntry, bool)> = if bv_support.len() <= 24 {
            bv_support
                .iter()
                .filter_map(|(k, &v)| bv_map.get(k.as_str()).map(|&b| (b, v)))
                .collect()
        } else {
            bv_support
                .iter()
                .filter_map(|(k, &v)| {
                    let b = *bv_map.get(k.as_str())?;
                    if v || b.smt_expr.contains("#b0)") {
                        Some((b, v))
                    } else {
                        None
                    }
                })
                .take(24)
                .collect()
        };
        let mut bv_script = String::from(
            "(set-option :produce-models true)\n(set-logic QF_BV)\n\
             (declare-const source_ip (_ BitVec 128))\n\
             (declare-const dst_port (_ BitVec 16))\n\
             (declare-const proto (_ BitVec 8))\n",
        );
        for meta in &compiled.ctx_vars {
            if meta.kind == ContextKind::Ip {
                let _ = writeln!(bv_script, "(declare-const {} (_ BitVec 128))", meta.val_var);
            }
        }
        for (b, v) in &active_bvs {
            if *v {
                let _ = writeln!(bv_script, "(assert {})", b.smt_expr);
            } else {
                let _ = writeln!(bv_script, "(assert (not {}))", b.smt_expr);
            }
        }
        main_z3.reset(deadline)?;
        main_z3.send(&bv_script)?;
        if main_z3.check_sat(deadline)? != SatStatus::Sat {
            return Ok(FastPropOutcome::FallbackFullBv);
        }
        let mut bv_vars = vec![
            "source_ip".to_string(),
            "dst_port".to_string(),
            "proto".to_string(),
        ];
        for meta in &compiled.ctx_vars {
            if meta.kind == ContextKind::Ip {
                bv_vars.push(meta.val_var.clone());
            }
        }
        let mut full_bindings = bindings;
        full_bindings.extend(main_z3.get_values(&bv_vars, deadline)?);
        let req =
            decode_concrete_request(&full_bindings, &compiled.ctx_vars, Some(&string_overrides))?;
        if let Ok(cx) = verify_counterexample(old, new, &req, expect_old, expect_new) {
            return Ok(FastPropOutcome::Witness(Box::new(cx)));
        }
        return Ok(FastPropOutcome::FallbackFullBv);
    }

    Ok(FastPropOutcome::FallbackFullBv)
}
