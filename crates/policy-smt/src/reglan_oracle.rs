use std::path::Path;
use std::time::Instant;

use crate::error::SmtError;
use crate::lower_ctx::StringAtomEntry;
use crate::sexpr::decode_string;
use crate::z3_proc::{remaining_ms, SatStatus, Z3Process};

/// Outcome of checking a conjunction of positive/negative RegLan constraints on one string variable.
#[derive(Clone, Debug)]
pub enum RegLanResult {
    Sat(String),
    UnsatCore(Vec<String>),
    Unknown,
}

/// Persistent warm single-variable `RegLan` oracle using unified `re.inter`/`re.comp` over push/pop.
/// Any error immediately respawns the child process so no stale scope or pipe bytes survive.
pub struct RegLanOracle {
    z3: Z3Process,
    timeout_ms: u64,
}

impl RegLanOracle {
    pub fn spawn(z3_bin: &Path, timeout_ms: u64) -> Result<Self, SmtError> {
        let mut z3 = Z3Process::spawn(z3_bin, timeout_ms)?;
        Self::init_process(&mut z3, timeout_ms)?;
        Ok(Self { z3, timeout_ms })
    }

    fn init_process(z3: &mut Z3Process, timeout_ms: u64) -> Result<(), SmtError> {
        let init = format!(
            "(set-option :produce-models true)\n\
             (set-option :timeout {timeout_ms})\n\
             (set-logic ALL)\n\
             (declare-const _s String)\n"
        );
        z3.send(&init)
    }

    pub fn check_conjunction(
        &mut self,
        domain_re: &str,
        reqs: &[(&StringAtomEntry, bool)],
        deadline: Instant,
    ) -> Result<RegLanResult, SmtError> {
        if reqs.is_empty() {
            return Ok(RegLanResult::Sat(String::new()));
        }
        let _ = remaining_ms(deadline, self.timeout_ms)?;
        match self.query_once(domain_re, reqs, true, deadline)? {
            QueryRes::Sat(witness) => Ok(RegLanResult::Sat(witness)),
            QueryRes::Unknown => Ok(RegLanResult::Unknown),
            QueryRes::Unsat => {
                let core = self.minimize_unsat(domain_re, reqs, deadline)?;
                Ok(RegLanResult::UnsatCore(core))
            }
        }
    }

    fn minimize_unsat(
        &mut self,
        domain_re: &str,
        reqs: &[(&StringAtomEntry, bool)],
        deadline: Instant,
    ) -> Result<Vec<String>, SmtError> {
        if reqs.len() <= 2 || reqs.len() > 16 {
            return Ok(reqs.iter().map(|(e, _)| e.var_name.clone()).collect());
        }
        let mut active: Vec<(&StringAtomEntry, bool)> = reqs.to_vec();
        let mut i = 0;
        while i < active.len() && active.len() > 1 {
            let _ = remaining_ms(deadline, self.timeout_ms)?;
            let removed = active.remove(i);
            match self.query_once(domain_re, &active, false, deadline)? {
                QueryRes::Unsat => {}
                QueryRes::Sat(_) | QueryRes::Unknown => {
                    active.insert(i, removed);
                    i += 1;
                }
            }
        }
        Ok(active
            .into_iter()
            .map(|(e, _)| e.var_name.clone())
            .collect())
    }

    fn query_once(
        &mut self,
        domain_re: &str,
        reqs: &[(&StringAtomEntry, bool)],
        want_model: bool,
        deadline: Instant,
    ) -> Result<QueryRes, SmtError> {
        let res = self.query_once_inner(domain_re, reqs, want_model, deadline);
        if res.is_err() {
            let _ = self
                .z3
                .respawn()
                .and_then(|()| Self::init_process(&mut self.z3, self.timeout_ms));
        }
        res
    }

    fn query_once_inner(
        &mut self,
        domain_re: &str,
        reqs: &[(&StringAtomEntry, bool)],
        want_model: bool,
        deadline: Instant,
    ) -> Result<QueryRes, SmtError> {
        let rem_ms = remaining_ms(deadline, self.timeout_ms)?;
        let combined = build_combined_re(domain_re, reqs);
        let push_cmd =
            format!("(set-option :timeout {rem_ms})\n(push 1)\n(assert (str.in_re _s {combined}))");
        self.z3.send(&push_cmd)?;
        let status = self.z3.check_sat(deadline)?;
        let res = match status {
            SatStatus::Sat => {
                if want_model {
                    let vals = self.z3.get_values(&["_s".to_string()], deadline)?;
                    let expr = vals.get("_s").ok_or_else(|| {
                        SmtError::SolverProtocol("missing `_s` model in RegLan oracle".into())
                    })?;
                    Ok(QueryRes::Sat(decode_string(expr)?))
                } else {
                    Ok(QueryRes::Sat(String::new()))
                }
            }
            SatStatus::Unsat => Ok(QueryRes::Unsat),
            SatStatus::Unknown => Ok(QueryRes::Unknown),
        };
        self.z3.send("(pop 1)")?;
        res
    }
}

enum QueryRes {
    Sat(String),
    Unsat,
    Unknown,
}

fn build_combined_re(domain_re: &str, reqs: &[(&StringAtomEntry, bool)]) -> String {
    let mut inter_terms: Vec<String> = Vec::with_capacity(reqs.len() + 2);
    inter_terms.push(domain_re.to_string());
    let mut neg_terms: Vec<&str> = Vec::new();
    for (entry, expected) in reqs {
        if *expected {
            inter_terms.push(entry.smt_re.clone());
        } else {
            neg_terms.push(entry.smt_re.as_str());
        }
    }
    if !neg_terms.is_empty() {
        let neg_union = fold_binary("re.union", &neg_terms);
        inter_terms.push(format!("(re.comp {neg_union})"));
    }
    let refs: Vec<&str> = inter_terms.iter().map(String::as_str).collect();
    fold_binary("re.inter", &refs)
}

fn fold_binary(op: &str, items: &[&str]) -> String {
    debug_assert!(!items.is_empty());
    let mut acc = items[0].to_string();
    for item in &items[1..] {
        acc = format!("({op} {acc} {item})");
    }
    acc
}
