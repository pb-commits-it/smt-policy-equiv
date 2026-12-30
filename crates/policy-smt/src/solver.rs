use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use policy_ir::{Effect, PolicyIr, PolicySemantics};

use crate::cegar::{solve_cegar_pushed, solve_cegar_scope0, CegarModel, CegarSchema};
use crate::error::SmtError;
use crate::fast_prop::{try_fast_prop_branch, FastPropOutcome};
use crate::lower::CompiledPair;
use crate::lower_ctx::SymBool;
use crate::model_decode::{decode_concrete_request, verify_counterexample};
use crate::reglan_oracle::{RegLanOracle, RegLanResult};
use crate::types::{
    AuditFinding, AuditFindingKind, Counterexample, DeltaClassification, DiffClassificationReport,
    DiffVerdict, SubsumesVerdict,
};
use crate::witness::{minimize_witness, reconstruct_request};
use crate::z3_proc::{resolve_z3_bin, SatStatus, Z3Process};

pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;

/// Persistent warm Z3 policy prover combining BV/Int/Bool abstraction with unified RegLan CEGAR.
pub struct Z3Solver {
    z3_bin: PathBuf,
    timeout_ms: u64,
    main_z3: Z3Process,
    oracle: Option<RegLanOracle>,
}

impl Z3Solver {
    pub fn new() -> Result<Self, SmtError> {
        Self::with_config(resolve_z3_bin(), DEFAULT_TIMEOUT_MS)
    }

    pub fn with_timeout(timeout_ms: u64) -> Result<Self, SmtError> {
        Self::with_config(resolve_z3_bin(), timeout_ms)
    }

    pub fn with_config(z3_bin: PathBuf, timeout_ms: u64) -> Result<Self, SmtError> {
        let timeout_ms = timeout_ms.max(1);
        let main_z3 = Z3Process::spawn(&z3_bin, timeout_ms)?;
        Ok(Self {
            z3_bin,
            timeout_ms,
            main_z3,
            oracle: None,
        })
    }

    fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_millis(self.timeout_ms)
    }

    fn reset_after_error(&mut self) {
        self.oracle = None;
        let _ = self.main_z3.respawn();
    }

    fn ensure_oracle(&mut self) -> Result<&mut RegLanOracle, SmtError> {
        if self.oracle.is_none() {
            self.oracle = Some(RegLanOracle::spawn(&self.z3_bin, self.timeout_ms)?);
        }
        Ok(self.oracle.as_mut().expect("initialized"))
    }

    /// Prove equivalence or return concrete, `eval_concrete`-verified escalation/regression witnesses.
    pub fn diff_policies(
        &mut self,
        old: &PolicyIr,
        new: &PolicyIr,
    ) -> Result<DiffVerdict, SmtError> {
        let deadline = self.deadline();
        let res = self.diff_policies_inner(old, new, deadline);
        if matches!(
            res,
            Err(SmtError::Io(_)
                | SmtError::SolverProtocol(_)
                | SmtError::SolverTimeout(_)
                | SmtError::SolverUnknown(_))
        ) {
            self.reset_after_error();
        }
        res
    }

    /// Classify the semantic delta (`Equivalent`, `Widened`, `Narrowed`, or `Both`) and return
    /// canonically minimized, `eval_concrete`-verified witnesses for each diverging direction.
    pub fn diff_classify(
        &mut self,
        old: &PolicyIr,
        new: &PolicyIr,
    ) -> Result<DiffClassificationReport, SmtError> {
        let deadline = self.deadline();
        let res = self.diff_classify_inner(old, new, deadline);
        if matches!(
            res,
            Err(SmtError::Io(_)
                | SmtError::SolverProtocol(_)
                | SmtError::SolverTimeout(_)
                | SmtError::SolverUnknown(_))
        ) {
            self.reset_after_error();
        }
        res
    }

    fn diff_classify_inner(
        &mut self,
        old: &PolicyIr,
        new: &PolicyIr,
        deadline: Instant,
    ) -> Result<DiffClassificationReport, SmtError> {
        let verdict = self.diff_policies_inner(old, new, deadline)?;
        match verdict {
            DiffVerdict::Equivalent => Ok(DiffClassificationReport {
                classification: DeltaClassification::Equivalent,
                widened_witness: None,
                narrowed_witness: None,
            }),
            DiffVerdict::NonEquivalent {
                escalation,
                regression,
            } => {
                let ctx_kinds = policy_ir::infer_context_kinds([old, new])?;
                let widened_witness = match escalation {
                    Some(cx) => {
                        let req = reconstruct_request(&cx, &ctx_kinds)?;
                        Some(Box::new(minimize_witness(
                            old,
                            new,
                            &req,
                            false,
                            true,
                            deadline,
                            self.timeout_ms,
                        )?))
                    }
                    None => None,
                };
                let narrowed_witness = match regression {
                    Some(cx) => {
                        let req = reconstruct_request(&cx, &ctx_kinds)?;
                        Some(Box::new(minimize_witness(
                            old,
                            new,
                            &req,
                            true,
                            false,
                            deadline,
                            self.timeout_ms,
                        )?))
                    }
                    None => None,
                };
                let classification = match (&widened_witness, &narrowed_witness) {
                    (None, None) => DeltaClassification::Equivalent,
                    (Some(_), None) => DeltaClassification::Widened,
                    (None, Some(_)) => DeltaClassification::Narrowed,
                    (Some(_), Some(_)) => DeltaClassification::Both,
                };
                Ok(DiffClassificationReport {
                    classification,
                    widened_witness,
                    narrowed_witness,
                })
            }
        }
    }

    fn diff_policies_inner(
        &mut self,
        old: &PolicyIr,
        new: &PolicyIr,
        deadline: Instant,
    ) -> Result<DiffVerdict, SmtError> {
        let compiled = CompiledPair::compile(old, new)?;
        if compiled.string_atoms.is_empty() {
            return self.diff_pure_bv(&compiled, old, new, deadline);
        }

        let preamble = compiled.emit_preamble(false);
        let defs = format!(
            "{preamble}(declare-const auth_old Bool)\n(assert (= auth_old {}))\n\
             (declare-const auth_new Bool)\n(assert (= auth_new {}))\n",
            compiled.old_auth.to_smt(),
            compiled.new_auth.to_smt()
        );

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
        let esc_q = SymBool::and(vec![
            compiled.new_auth.clone(),
            SymBool::negate(compiled.old_auth.clone()),
        ]);
        let reg_q = SymBool::and(vec![
            compiled.old_auth.clone(),
            SymBool::negate(compiled.new_auth.clone()),
        ]);

        let _ = self.ensure_oracle()?;
        let oracle = self.oracle.as_mut().expect("oracle");
        let mut cache: HashMap<Vec<(String, bool)>, RegLanResult> = HashMap::new();

        if compiled.bv_atoms.len() > 32 {
            let esc_fast = try_fast_prop_branch(
                &mut self.main_z3,
                Some(oracle),
                &compiled,
                old,
                new,
                "(and auth_new (not auth_old))",
                &esc_q,
                false,
                true,
                &mut cache,
                deadline,
            )?;
            let reg_fast = try_fast_prop_branch(
                &mut self.main_z3,
                Some(oracle),
                &compiled,
                old,
                new,
                "(and auth_old (not auth_new))",
                &reg_q,
                true,
                false,
                &mut cache,
                deadline,
            )?;
            let esc_done = match esc_fast {
                FastPropOutcome::Unsat => Some(None),
                FastPropOutcome::Witness(cx) => Some(Some(cx)),
                FastPropOutcome::FallbackFullBv => None,
            };
            let reg_done = match reg_fast {
                FastPropOutcome::Unsat => Some(None),
                FastPropOutcome::Witness(cx) => Some(Some(cx)),
                FastPropOutcome::FallbackFullBv => None,
            };
            if let (Some(e), Some(r)) = (esc_done, reg_done) {
                return Ok(match (e, r) {
                    (None, None) => DiffVerdict::Equivalent,
                    (escalation, regression) => DiffVerdict::NonEquivalent {
                        escalation,
                        regression,
                    },
                });
            }
        }

        let xor_q = SymBool::or(vec![esc_q.clone(), reg_q.clone()]);
        self.main_z3.reset(deadline)?;
        self.main_z3.send(&defs)?;
        let first = solve_cegar_scope0(
            &mut self.main_z3,
            oracle,
            &schema,
            "(xor auth_old auth_new)",
            &xor_q,
            &mut cache,
            deadline,
        )?;
        let (escalation, regression) = match first {
            CegarModel::Unsat => return Ok(DiffVerdict::Equivalent),
            CegarModel::Unknown => {
                return Err(SmtError::SolverUnknown(
                    "CEGAR refinement returned unknown".to_string(),
                ));
            }
            CegarModel::Sat {
                bindings,
                string_overrides,
            } => {
                let req = decode_concrete_request(
                    &bindings,
                    &compiled.ctx_vars,
                    Some(&string_overrides),
                )?;
                let old_tr = policy_ir::eval_concrete(old, &req);
                let new_tr = policy_ir::eval_concrete(new, &req);
                if old_tr.allowed == new_tr.allowed {
                    return Err(SmtError::InternalSoundnessError(format!(
                        "xor witness produced identical concrete decision ({}) on req={req:?}",
                        old_tr.allowed
                    )));
                }
                if new_tr.allowed {
                    let esc_cx = verify_counterexample(old, new, &req, false, true)?;
                    self.main_z3.reset(deadline)?;
                    self.main_z3.send(&defs)?;
                    let reg_cx = decode_cegar_branch(
                        solve_cegar_scope0(
                            &mut self.main_z3,
                            oracle,
                            &schema,
                            "(and auth_old (not auth_new))",
                            &reg_q,
                            &mut cache,
                            deadline,
                        )?,
                        &compiled,
                        old,
                        new,
                        true,
                        false,
                    )?;
                    (Some(esc_cx), reg_cx)
                } else {
                    let reg_cx = verify_counterexample(old, new, &req, true, false)?;
                    self.main_z3.reset(deadline)?;
                    self.main_z3.send(&defs)?;
                    let esc_cx = decode_cegar_branch(
                        solve_cegar_scope0(
                            &mut self.main_z3,
                            oracle,
                            &schema,
                            "(and auth_new (not auth_old))",
                            &esc_q,
                            &mut cache,
                            deadline,
                        )?,
                        &compiled,
                        old,
                        new,
                        false,
                        true,
                    )?;
                    (esc_cx, Some(reg_cx))
                }
            }
        };

        Ok(match (escalation, regression) {
            (None, None) => DiffVerdict::Equivalent,
            (escalation, regression) => DiffVerdict::NonEquivalent {
                escalation: escalation.map(Box::new),
                regression: regression.map(Box::new),
            },
        })
    }

    /// Prove `Auth(candidate, r) => Auth(boundary, r)` or return a concrete counterexample.
    pub fn check_subsumes(
        &mut self,
        candidate: &PolicyIr,
        boundary: &PolicyIr,
    ) -> Result<SubsumesVerdict, SmtError> {
        let deadline = self.deadline();
        let res = self.check_subsumes_inner(candidate, boundary, deadline);
        if matches!(
            res,
            Err(SmtError::Io(_)
                | SmtError::SolverProtocol(_)
                | SmtError::SolverTimeout(_)
                | SmtError::SolverUnknown(_))
        ) {
            self.reset_after_error();
        }
        res
    }

    fn check_subsumes_inner(
        &mut self,
        candidate: &PolicyIr,
        boundary: &PolicyIr,
        deadline: Instant,
    ) -> Result<SubsumesVerdict, SmtError> {
        let compiled = CompiledPair::compile(candidate, boundary)?;
        if compiled.string_atoms.is_empty() {
            self.main_z3.reset(deadline)?;
            let mut init = compiled.emit_preamble(false);
            let _ = writeln!(
                init,
                "(define-fun auth_c () Bool {})",
                compiled.old_auth.to_smt()
            );
            let _ = writeln!(
                init,
                "(define-fun auth_b () Bool {})",
                compiled.new_auth.to_smt()
            );
            self.main_z3.send(&init)?;
            let vars = compiled.emit_get_value_vars(false);
            let cx = self.check_branch_pure_bv(
                "(and auth_c (not auth_b))",
                &vars,
                &compiled,
                candidate,
                boundary,
                true,
                false,
                deadline,
            )?;
            return Ok(match cx {
                None => SubsumesVerdict::Subsumes,
                Some(c) => SubsumesVerdict::NotSubsumed {
                    counterexample: Box::new(c),
                },
            });
        }

        self.main_z3.reset(deadline)?;
        let mut init = compiled.emit_preamble(false);
        let _ = writeln!(
            init,
            "(define-fun auth_c () Bool {})",
            compiled.old_auth.to_smt()
        );
        let _ = writeln!(
            init,
            "(define-fun auth_b () Bool {})",
            compiled.new_auth.to_smt()
        );
        self.main_z3.send(&init)?;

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
        let q = SymBool::and(vec![
            compiled.old_auth.clone(),
            SymBool::negate(compiled.new_auth.clone()),
        ]);
        let _ = self.ensure_oracle()?;
        let oracle = self.oracle.as_mut().expect("oracle");
        let mut cache = HashMap::new();
        let cx = decode_cegar_branch(
            solve_cegar_pushed(
                &mut self.main_z3,
                oracle,
                &schema,
                "(and auth_c (not auth_b))",
                &q,
                &mut cache,
                deadline,
            )?,
            &compiled,
            candidate,
            boundary,
            true,
            false,
        )?;
        Ok(match cx {
            None => SubsumesVerdict::Subsumes,
            Some(c) => SubsumesVerdict::NotSubsumed {
                counterexample: Box::new(c),
            },
        })
    }

    /// Audit a single policy for unreachable rules, shadowed allows, and redundant denies.
    pub fn audit_policy(&mut self, policy: &PolicyIr) -> Result<Vec<AuditFinding>, SmtError> {
        let deadline = self.deadline();
        let res = self.audit_policy_inner(policy, deadline);
        if matches!(
            res,
            Err(SmtError::Io(_)
                | SmtError::SolverProtocol(_)
                | SmtError::SolverTimeout(_)
                | SmtError::SolverUnknown(_))
        ) {
            self.reset_after_error();
        }
        res
    }

    fn audit_policy_inner(
        &mut self,
        policy: &PolicyIr,
        deadline: Instant,
    ) -> Result<Vec<AuditFinding>, SmtError> {
        let compiled = CompiledPair::compile_single(policy)?;
        let use_cegar = !compiled.string_atoms.is_empty();
        self.main_z3.reset(deadline)?;
        let mut init = compiled.emit_preamble(false);
        for (i, (_, _, expr)) in compiled.stmt_exprs.iter().enumerate() {
            let _ = writeln!(init, "(define-fun _stmt_{i} () Bool {})", expr.to_smt());
        }
        self.main_z3.send(&init)?;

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
            let _ = self.ensure_oracle()?;
        }
        let mut cache: HashMap<Vec<(String, bool)>, RegLanResult> = HashMap::new();
        let mut findings = Vec::new();

        match policy.semantics {
            PolicySemantics::ExplicitDenyOverrides => {
                let allow_exprs: Vec<SymBool> = compiled
                    .stmt_exprs
                    .iter()
                    .filter(|(_, eff, _)| *eff == Effect::Allow)
                    .map(|(_, _, e)| e.clone())
                    .collect();
                let deny_exprs: Vec<SymBool> = compiled
                    .stmt_exprs
                    .iter()
                    .filter(|(_, eff, _)| *eff == Effect::Deny)
                    .map(|(_, _, e)| e.clone())
                    .collect();
                let all_allows_sym = SymBool::or(allow_exprs);
                let all_denies_sym = SymBool::or(deny_exprs);
                let allow_names: Vec<String> = compiled
                    .stmt_exprs
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, eff, _))| *eff == Effect::Allow)
                    .map(|(i, _)| format!("_stmt_{i}"))
                    .collect();
                let deny_names: Vec<String> = compiled
                    .stmt_exprs
                    .iter()
                    .enumerate()
                    .filter(|(_, (_, eff, _))| *eff == Effect::Deny)
                    .map(|(i, _)| format!("_stmt_{i}"))
                    .collect();
                let all_allows = join_or(&allow_names);
                let all_denies = join_or(&deny_names);

                for (i, (id, effect, expr)) in compiled.stmt_exprs.iter().enumerate() {
                    if id.starts_with("__") {
                        continue;
                    }
                    if !self.is_query_sat(
                        use_cegar,
                        &schema,
                        &format!("_stmt_{i}"),
                        expr,
                        &mut cache,
                        deadline,
                    )? {
                        findings.push(AuditFinding {
                            statement_id: id.clone(),
                            effect: *effect,
                            kind: AuditFindingKind::Unreachable,
                            message: format!("statement `{id}` has unsatisfiable match conditions"),
                        });
                        continue;
                    }
                    match effect {
                        Effect::Allow => {
                            let q = SymBool::and(vec![
                                expr.clone(),
                                SymBool::negate(all_denies_sym.clone()),
                            ]);
                            if !self.is_query_sat(
                                use_cegar,
                                &schema,
                                &format!("(and _stmt_{i} (not {all_denies}))"),
                                &q,
                                &mut cache,
                                deadline,
                            )? {
                                findings.push(AuditFinding {
                                    statement_id: id.clone(),
                                    effect: *effect,
                                    kind: AuditFindingKind::ShadowedAllow,
                                    message: format!(
                                        "Allow `{id}` is completely shadowed by explicit Deny rules"
                                    ),
                                });
                            }
                        }
                        Effect::Deny => {
                            let q = SymBool::and(vec![expr.clone(), all_allows_sym.clone()]);
                            if !self.is_query_sat(
                                use_cegar,
                                &schema,
                                &format!("(and _stmt_{i} {all_allows})"),
                                &q,
                                &mut cache,
                                deadline,
                            )? {
                                findings.push(AuditFinding {
                                    statement_id: id.clone(),
                                    effect: *effect,
                                    kind: AuditFindingKind::RedundantDeny,
                                    message: format!(
                                        "Deny `{id}` never intersects any Allow statement"
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            PolicySemantics::FirstMatch { .. } => {
                let mut prior_names = Vec::new();
                let mut prior_syms = Vec::new();
                for (i, (id, effect, expr)) in compiled.stmt_exprs.iter().enumerate() {
                    if !self.is_query_sat(
                        use_cegar,
                        &schema,
                        &format!("_stmt_{i}"),
                        expr,
                        &mut cache,
                        deadline,
                    )? {
                        findings.push(AuditFinding {
                            statement_id: id.clone(),
                            effect: *effect,
                            kind: AuditFindingKind::Unreachable,
                            message: format!("rule `{id}` has unsatisfiable match conditions"),
                        });
                    } else if !prior_names.is_empty() {
                        let prior_or = join_or(&prior_names);
                        let q = SymBool::and(vec![
                            expr.clone(),
                            SymBool::negate(SymBool::or(prior_syms.clone())),
                        ]);
                        if !self.is_query_sat(
                            use_cegar,
                            &schema,
                            &format!("(and _stmt_{i} (not {prior_or}))"),
                            &q,
                            &mut cache,
                            deadline,
                        )? {
                            findings.push(AuditFinding {
                                statement_id: id.clone(),
                                effect: *effect,
                                kind: AuditFindingKind::ShadowedRule,
                                message: format!(
                                    "rule `{id}` is completely shadowed by earlier rules"
                                ),
                            });
                        }
                    }
                    prior_names.push(format!("_stmt_{i}"));
                    prior_syms.push(expr.clone());
                }
            }
        }
        Ok(findings)
    }

    #[allow(clippy::too_many_arguments)]
    fn is_query_sat(
        &mut self,
        use_cegar: bool,
        schema: &CegarSchema<'_>,
        assert_smt: &str,
        query: &SymBool,
        cache: &mut HashMap<Vec<(String, bool)>, RegLanResult>,
        deadline: Instant,
    ) -> Result<bool, SmtError> {
        if use_cegar {
            let oracle = self.oracle.as_mut().expect("oracle");
            return match solve_cegar_pushed(
                &mut self.main_z3,
                oracle,
                schema,
                assert_smt,
                query,
                cache,
                deadline,
            )? {
                CegarModel::Sat { .. } => Ok(true),
                CegarModel::Unsat => Ok(false),
                CegarModel::Unknown => Err(SmtError::SolverUnknown(
                    "audit CEGAR query returned unknown".to_string(),
                )),
            };
        }
        self.main_z3
            .send(&format!("(push 1)\n(assert {assert_smt})"))?;
        let status = self.main_z3.check_sat(deadline)?;
        self.main_z3.send("(pop 1)")?;
        match status {
            SatStatus::Sat => Ok(true),
            SatStatus::Unsat => Ok(false),
            SatStatus::Unknown => Err(SmtError::SolverUnknown(
                self.main_z3.reason_unknown(deadline),
            )),
        }
    }

    fn diff_pure_bv(
        &mut self,
        compiled: &CompiledPair,
        old: &PolicyIr,
        new: &PolicyIr,
        deadline: Instant,
    ) -> Result<DiffVerdict, SmtError> {
        if compiled.bv_atoms.len() > 32 {
            let esc_q = SymBool::and(vec![
                compiled.new_auth.clone(),
                SymBool::negate(compiled.old_auth.clone()),
            ]);
            let reg_q = SymBool::and(vec![
                compiled.old_auth.clone(),
                SymBool::negate(compiled.new_auth.clone()),
            ]);
            let mut cache = HashMap::new();
            let esc_fast = try_fast_prop_branch(
                &mut self.main_z3,
                None,
                compiled,
                old,
                new,
                "(and auth_new (not auth_old))",
                &esc_q,
                false,
                true,
                &mut cache,
                deadline,
            )?;
            let reg_fast = try_fast_prop_branch(
                &mut self.main_z3,
                None,
                compiled,
                old,
                new,
                "(and auth_old (not auth_new))",
                &reg_q,
                true,
                false,
                &mut cache,
                deadline,
            )?;
            let esc_done = match esc_fast {
                FastPropOutcome::Unsat => Some(None),
                FastPropOutcome::Witness(cx) => Some(Some(cx)),
                FastPropOutcome::FallbackFullBv => None,
            };
            let reg_done = match reg_fast {
                FastPropOutcome::Unsat => Some(None),
                FastPropOutcome::Witness(cx) => Some(Some(cx)),
                FastPropOutcome::FallbackFullBv => None,
            };
            if let (Some(e), Some(r)) = (esc_done, reg_done) {
                return Ok(match (e, r) {
                    (None, None) => DiffVerdict::Equivalent,
                    (escalation, regression) => DiffVerdict::NonEquivalent {
                        escalation,
                        regression,
                    },
                });
            }
        }
        self.main_z3.reset(deadline)?;
        let mut init = compiled.emit_preamble(false);
        let _ = writeln!(
            init,
            "(define-fun auth_old () Bool {})",
            compiled.old_auth.to_smt()
        );
        let _ = writeln!(
            init,
            "(define-fun auth_new () Bool {})",
            compiled.new_auth.to_smt()
        );
        self.main_z3.send(&init)?;
        let vars = compiled.emit_get_value_vars(false);
        self.main_z3
            .send("(push 1)\n(assert (xor auth_old auth_new))")?;
        let xor_status = self.main_z3.check_sat(deadline)?;
        match xor_status {
            SatStatus::Unsat => {
                self.main_z3.send("(pop 1)")?;
                return Ok(DiffVerdict::Equivalent);
            }
            SatStatus::Unknown => {
                let reason = self.main_z3.reason_unknown(deadline);
                let _ = self.main_z3.send("(pop 1)");
                return Err(SmtError::SolverUnknown(format!(
                    "Z3 returned unknown: {reason}"
                )));
            }
            SatStatus::Sat => {
                self.main_z3.send("(pop 1)")?;
            }
        }
        let escalation = self.check_branch_pure_bv(
            "(and auth_new (not auth_old))",
            &vars,
            compiled,
            old,
            new,
            false,
            true,
            deadline,
        )?;
        let regression = self.check_branch_pure_bv(
            "(and auth_old (not auth_new))",
            &vars,
            compiled,
            old,
            new,
            true,
            false,
            deadline,
        )?;
        Ok(match (escalation, regression) {
            (None, None) => DiffVerdict::Equivalent,
            (escalation, regression) => DiffVerdict::NonEquivalent {
                escalation: escalation.map(Box::new),
                regression: regression.map(Box::new),
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn check_branch_pure_bv(
        &mut self,
        assertion: &str,
        vars: &[String],
        compiled: &CompiledPair,
        old: &PolicyIr,
        new: &PolicyIr,
        expect_old: bool,
        expect_new: bool,
        deadline: Instant,
    ) -> Result<Option<Counterexample>, SmtError> {
        self.main_z3
            .send(&format!("(push 1)\n(assert {assertion})"))?;
        let status = self.main_z3.check_sat(deadline)?;
        let result = match status {
            SatStatus::Unsat => Ok(None),
            SatStatus::Unknown => {
                let reason = self.main_z3.reason_unknown(deadline);
                Err(SmtError::SolverUnknown(format!(
                    "Z3 returned unknown: {reason}"
                )))
            }
            SatStatus::Sat => {
                let bindings = self.main_z3.get_values(vars, deadline)?;
                let empty_strs = std::collections::BTreeMap::new();
                let req =
                    decode_concrete_request(&bindings, &compiled.ctx_vars, Some(&empty_strs))?;
                let cx = verify_counterexample(old, new, &req, expect_old, expect_new)?;
                Ok(Some(cx))
            }
        };
        let _ = self.main_z3.send("(pop 1)");
        result
    }
}

fn decode_cegar_branch(
    model: CegarModel,
    compiled: &CompiledPair,
    old: &PolicyIr,
    new: &PolicyIr,
    expect_old: bool,
    expect_new: bool,
) -> Result<Option<Counterexample>, SmtError> {
    match model {
        CegarModel::Unsat => Ok(None),
        CegarModel::Unknown => Err(SmtError::SolverUnknown(
            "CEGAR refinement returned unknown".to_string(),
        )),
        CegarModel::Sat {
            bindings,
            string_overrides,
        } => {
            let req =
                decode_concrete_request(&bindings, &compiled.ctx_vars, Some(&string_overrides))?;
            let cx = verify_counterexample(old, new, &req, expect_old, expect_new)?;
            Ok(Some(cx))
        }
    }
}

fn build_cegar_fetch_vars(
    mut base: Vec<String>,
    bv_atoms: &[crate::lower_ctx::BvAtomEntry],
    string_atoms: &[crate::lower_ctx::StringAtomEntry],
) -> Vec<String> {
    for bv in bv_atoms {
        base.push(bv.var_name.clone());
    }
    for sa in string_atoms {
        base.push(sa.var_name.clone());
    }
    base
}

fn join_or(names: &[String]) -> String {
    match names.len() {
        0 => "false".to_string(),
        1 => names[0].clone(),
        _ => format!("(or {})", names.join(" ")),
    }
}

thread_local! {
    static TL_SOLVER: RefCell<Option<Z3Solver>> = const { RefCell::new(None) };
}

fn with_thread_solver<T, F>(f: F) -> Result<T, SmtError>
where
    F: FnOnce(&mut Z3Solver) -> Result<T, SmtError>,
{
    TL_SOLVER.with(|cell| {
        let mut opt = cell.borrow_mut();
        if opt.is_none() {
            *opt = Some(Z3Solver::new()?);
        }
        let res = f(opt.as_mut().expect("solver"));
        if matches!(res, Err(SmtError::Io(_) | SmtError::SolverProtocol(_))) {
            *opt = None;
        }
        res
    })
}

pub fn diff_policies(old: &PolicyIr, new: &PolicyIr) -> Result<DiffVerdict, SmtError> {
    with_thread_solver(|s| s.diff_policies(old, new))
}

pub fn diff_classify(old: &PolicyIr, new: &PolicyIr) -> Result<DiffClassificationReport, SmtError> {
    with_thread_solver(|s| s.diff_classify(old, new))
}

pub fn check_subsumes(
    candidate: &PolicyIr,
    boundary: &PolicyIr,
) -> Result<SubsumesVerdict, SmtError> {
    with_thread_solver(|s| s.check_subsumes(candidate, boundary))
}

pub fn audit_policy(policy: &PolicyIr) -> Result<Vec<AuditFinding>, SmtError> {
    with_thread_solver(|s| s.audit_policy(policy))
}
