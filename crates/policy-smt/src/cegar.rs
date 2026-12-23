use std::collections::{BTreeMap, HashMap};

use policy_ir::ContextKind;

use crate::error::SmtError;
use crate::lower_ctx::{BvAtomEntry, ContextVarMeta, StringAtomEntry, SymBool};
use crate::reglan_oracle::{RegLanOracle, RegLanResult};
use crate::sexpr::{decode_bool, SExpr};
use crate::z3_proc::{SatStatus, Z3Process};

const MAX_CEGAR_ITERS: usize = 512;

/// Abstract schema reference for CEGAR refinement over an already-loaded BV/Int/Bool Z3 scope.
pub struct CegarSchema<'a> {
    pub ctx_vars: &'a [ContextVarMeta],
    pub bv_atoms: &'a [BvAtomEntry],
    pub string_atoms: &'a [StringAtomEntry],
    pub domain_re: &'a str,
    pub fetch_vars: &'a [String],
}

pub enum CegarModel {
    Unsat,
    Sat {
        bindings: BTreeMap<String, SExpr>,
        string_overrides: BTreeMap<String, String>,
    },
    Unknown,
}

/// Solve `assert_smt` at scope 0 (no `(push 1)`), allowing Z3 to apply full `qfbv` preprocessing.
pub fn solve_cegar_scope0(
    main_z3: &mut Z3Process,
    oracle: &mut RegLanOracle,
    schema: &CegarSchema<'_>,
    assert_smt: &str,
    query: &SymBool,
    cache: &mut HashMap<Vec<(String, bool)>, RegLanResult>,
) -> Result<CegarModel, SmtError> {
    let atom_by_name: HashMap<&str, &StringAtomEntry> = schema
        .string_atoms
        .iter()
        .map(|a| (a.var_name.as_str(), a))
        .collect();

    main_z3.send(&format!("(assert {assert_smt})"))?;

    for _ in 0..MAX_CEGAR_ITERS {
        match main_z3.check_sat()? {
            SatStatus::Unsat => return Ok(CegarModel::Unsat),
            SatStatus::Unknown => return Ok(CegarModel::Unknown),
            SatStatus::Sat => {}
        }
        let bindings = main_z3.get_values(schema.fetch_vars)?;
        match refine_cegar_model(&bindings, oracle, schema, query, &atom_by_name, cache)? {
            RefineStep::Witness(string_overrides) => {
                return Ok(CegarModel::Sat {
                    bindings,
                    string_overrides,
                });
            }
            RefineStep::Block(clauses) => {
                for clause in clauses {
                    main_z3.send(&clause)?;
                }
            }
            RefineStep::Unknown => return Ok(CegarModel::Unknown),
        }
    }
    Ok(CegarModel::Unknown)
}

enum RefineStep {
    Witness(BTreeMap<String, String>),
    Block(Vec<String>),
    Unknown,
}

fn refine_cegar_model(
    bindings: &BTreeMap<String, SExpr>,
    oracle: &mut RegLanOracle,
    schema: &CegarSchema<'_>,
    query: &SymBool,
    atom_by_name: &HashMap<&str, &StringAtomEntry>,
    cache: &mut HashMap<Vec<(String, bool)>, RegLanResult>,
) -> Result<RefineStep, SmtError> {
    let bool_env = extract_bool_env(bindings, schema)?;
    let (eval_ok, support) = collect_minimal_support(query, &bool_env);
    if !eval_ok {
        return Ok(RefineStep::Unknown);
    }

    let mut by_field: BTreeMap<&str, Vec<(&StringAtomEntry, bool)>> = BTreeMap::new();
    for (name, val) in &support {
        if let Some(&entry) = atom_by_name.get(name.as_str()) {
            by_field
                .entry(entry.smt_field_var.as_str())
                .or_default()
                .push((entry, *val));
        }
    }

    let mut string_overrides: BTreeMap<String, String> = BTreeMap::new();
    let mut blocking_clauses: Vec<String> = Vec::new();
    for (field_var, reqs) in by_field {
        let cache_key: Vec<(String, bool)> =
            reqs.iter().map(|(e, v)| (e.var_name.clone(), *v)).collect();
        let res = if let Some(cached) = cache.get(&cache_key) {
            cached.clone()
        } else {
            let computed = oracle.check_conjunction(schema.domain_re, &reqs)?;
            cache.insert(cache_key, computed.clone());
            computed
        };
        match res {
            RegLanResult::Sat(witness) => {
                string_overrides.insert(field_var.to_string(), witness);
            }
            RegLanResult::UnsatCore(core_names) => {
                blocking_clauses.push(build_blocking_clause(&core_names, &support));
            }
            RegLanResult::Unknown => return Ok(RefineStep::Unknown),
        }
    }

    if blocking_clauses.is_empty() {
        Ok(RefineStep::Witness(string_overrides))
    } else {
        Ok(RefineStep::Block(blocking_clauses))
    }
}

/// Solve `assert_smt` (represented structurally by `query`) inside a `(push 1)` scope on `main_z3`.
/// Learned string conflict clauses are asserted at scope 0 so subsequent branches reuse them.
pub fn solve_cegar_pushed(
    main_z3: &mut Z3Process,
    oracle: &mut RegLanOracle,
    schema: &CegarSchema<'_>,
    assert_smt: &str,
    query: &SymBool,
    cache: &mut HashMap<Vec<(String, bool)>, RegLanResult>,
) -> Result<CegarModel, SmtError> {
    let atom_by_name: HashMap<&str, &StringAtomEntry> = schema
        .string_atoms
        .iter()
        .map(|a| (a.var_name.as_str(), a))
        .collect();

    for _ in 0..MAX_CEGAR_ITERS {
        main_z3.send(&format!("(push 1)\n(assert {assert_smt})"))?;
        let status = main_z3.check_sat()?;
        match status {
            SatStatus::Unsat => {
                main_z3.send("(pop 1)")?;
                return Ok(CegarModel::Unsat);
            }
            SatStatus::Unknown => {
                let _ = main_z3.send("(pop 1)");
                return Ok(CegarModel::Unknown);
            }
            SatStatus::Sat => {}
        }

        let bindings = main_z3.get_values(schema.fetch_vars)?;
        main_z3.send("(pop 1)")?;

        let bool_env = extract_bool_env(&bindings, schema)?;
        let (eval_ok, support) = collect_minimal_support(query, &bool_env);
        if !eval_ok {
            return Ok(CegarModel::Unknown);
        }

        let mut by_field: BTreeMap<&str, Vec<(&StringAtomEntry, bool)>> = BTreeMap::new();
        for (name, val) in &support {
            if let Some(&entry) = atom_by_name.get(name.as_str()) {
                by_field
                    .entry(entry.smt_field_var.as_str())
                    .or_default()
                    .push((entry, *val));
            }
        }

        let mut string_overrides: BTreeMap<String, String> = BTreeMap::new();
        let mut blocking_clauses: Vec<String> = Vec::new();
        for (field_var, reqs) in by_field {
            let cache_key: Vec<(String, bool)> =
                reqs.iter().map(|(e, v)| (e.var_name.clone(), *v)).collect();
            let res = if let Some(cached) = cache.get(&cache_key) {
                cached.clone()
            } else {
                let computed = oracle.check_conjunction(schema.domain_re, &reqs)?;
                cache.insert(cache_key, computed.clone());
                computed
            };
            match res {
                RegLanResult::Sat(witness) => {
                    string_overrides.insert(field_var.to_string(), witness);
                }
                RegLanResult::UnsatCore(core_names) => {
                    blocking_clauses.push(build_blocking_clause(&core_names, &support));
                }
                RegLanResult::Unknown => return Ok(CegarModel::Unknown),
            }
        }

        if blocking_clauses.is_empty() {
            return Ok(CegarModel::Sat {
                bindings,
                string_overrides,
            });
        }
        // Assert all learned conflict clauses at scope 0 so future queries benefit too.
        for clause in blocking_clauses {
            main_z3.send(&clause)?;
        }
    }

    Ok(CegarModel::Unknown)
}

fn extract_bool_env(
    bindings: &BTreeMap<String, SExpr>,
    schema: &CegarSchema<'_>,
) -> Result<HashMap<String, bool>, SmtError> {
    let mut env = HashMap::with_capacity(
        schema.bv_atoms.len() + schema.string_atoms.len() + schema.ctx_vars.len() + 2,
    );
    for bv in schema.bv_atoms {
        if let Some(v) = bindings.get(&bv.var_name) {
            env.insert(bv.var_name.clone(), decode_bool(v)?);
        }
    }
    for sa in schema.string_atoms {
        if let Some(v) = bindings.get(&sa.var_name) {
            env.insert(sa.var_name.clone(), decode_bool(v)?);
        }
    }
    if let Some(v) = bindings.get("source_ip_present") {
        env.insert("source_ip_present".to_string(), decode_bool(v)?);
    }
    for meta in schema.ctx_vars {
        if let Some(v) = bindings.get(&meta.present_var) {
            env.insert(meta.present_var.clone(), decode_bool(v)?);
        }
        if meta.kind == ContextKind::Bool {
            if let Some(v) = bindings.get(&meta.val_var) {
                env.insert(meta.val_var.clone(), decode_bool(v)?);
            }
        }
    }
    Ok(env)
}

fn build_blocking_clause(core_names: &[String], support: &BTreeMap<String, bool>) -> String {
    let lits: Vec<String> = core_names
        .iter()
        .filter_map(|name| {
            let &val = support.get(name)?;
            Some(if val {
                name.clone()
            } else {
                format!("(not {name})")
            })
        })
        .collect();
    match lits.len() {
        0 => "(assert false)".to_string(),
        1 => format!("(assert (not {}))", lits[0]),
        _ => format!("(assert (not (and {})))", lits.join(" ")),
    }
}

pub fn collect_minimal_support(
    expr: &SymBool,
    env: &HashMap<String, bool>,
) -> (bool, BTreeMap<String, bool>) {
    collect_minimal_prefix(expr, env, "_s")
}

pub fn collect_minimal_bv_support(
    expr: &SymBool,
    env: &HashMap<String, bool>,
) -> (bool, BTreeMap<String, bool>) {
    collect_minimal_prefix(expr, env, "_b")
}

fn collect_minimal_prefix(
    expr: &SymBool,
    env: &HashMap<String, bool>,
    prefix: &str,
) -> (bool, BTreeMap<String, bool>) {
    match expr {
        SymBool::True => (true, BTreeMap::new()),
        SymBool::False => (false, BTreeMap::new()),
        SymBool::Var(v) => {
            let val = env.get(v).copied().unwrap_or(false);
            let mut sup = BTreeMap::new();
            if v.starts_with(prefix) {
                sup.insert(v.clone(), val);
            }
            (val, sup)
        }
        SymBool::Not(inner) => {
            let (v, sup) = collect_minimal_prefix(inner, env, prefix);
            (!v, sup)
        }
        SymBool::And(xs) => {
            let mut combined = BTreeMap::new();
            let mut best_false: Option<BTreeMap<String, bool>> = None;
            for x in xs {
                let (v, sup) = collect_minimal_prefix(x, env, prefix);
                if !v {
                    if best_false
                        .as_ref()
                        .is_none_or(|prev| sup.len() < prev.len())
                    {
                        best_false = Some(sup);
                        if best_false.as_ref().is_some_and(BTreeMap::is_empty) {
                            return (false, BTreeMap::new());
                        }
                    }
                } else if best_false.is_none() {
                    combined.extend(sup);
                }
            }
            match best_false {
                Some(sup) => (false, sup),
                None => (true, combined),
            }
        }
        SymBool::Or(xs) => {
            let mut combined = BTreeMap::new();
            let mut best_true: Option<BTreeMap<String, bool>> = None;
            for x in xs {
                let (v, sup) = collect_minimal_prefix(x, env, prefix);
                if v {
                    if best_true.as_ref().is_none_or(|prev| sup.len() < prev.len()) {
                        best_true = Some(sup);
                        if best_true.as_ref().is_some_and(BTreeMap::is_empty) {
                            return (true, BTreeMap::new());
                        }
                    }
                } else if best_true.is_none() {
                    combined.extend(sup);
                }
            }
            match best_true {
                Some(sup) => (true, sup),
                None => (false, combined),
            }
        }
        SymBool::Ite(c, t, e) => {
            let (cv, mut sup) = collect_minimal_prefix(c, env, prefix);
            let (bv, bsup) = if cv {
                collect_minimal_prefix(t, env, prefix)
            } else {
                collect_minimal_prefix(e, env, prefix)
            };
            sup.extend(bsup);
            (bv, sup)
        }
    }
}
