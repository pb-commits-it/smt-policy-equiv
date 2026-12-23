use std::collections::BTreeMap;
use std::fmt::Write as _;

use policy_ir::{
    infer_context_kinds, validate_policy_unicode, Atom, BoolExpr, ContextKind, Effect, PolicyIr,
    PolicySemantics, Statement, StringField,
};

use crate::error::SmtError;
use crate::glob_re::build_string_domain_re;
use crate::lower_ctx::{BvAtomEntry, ContextVarMeta, LowerContext, StringAtomEntry, SymBool};
use crate::trie_re::{extract_prefix_pattern, PrefixTrie};

#[derive(Clone, Debug)]
pub struct CompiledPair {
    pub ctx_vars: Vec<ContextVarMeta>,
    pub string_atoms: Vec<StringAtomEntry>,
    pub bv_atoms: Vec<BvAtomEntry>,
    pub domain_re: String,
    pub old_auth: SymBool,
    pub new_auth: SymBool,
}

impl CompiledPair {
    pub fn compile(old: &PolicyIr, new: &PolicyIr) -> Result<Self, SmtError> {
        validate_policy_unicode(old)?;
        validate_policy_unicode(new)?;
        let ctx_kinds = infer_context_kinds([old, new])?;
        let domain_re = build_string_domain_re([old, new]);
        let mut ctx = LowerContext::new(ctx_kinds, domain_re);
        let old_auth = lower_policy(&mut ctx, old);
        let new_auth = lower_policy(&mut ctx, new);
        Ok(Self {
            ctx_vars: ctx.ctx_vars,
            string_atoms: ctx.string_atoms,
            bv_atoms: ctx.bv_atoms,
            domain_re: ctx.domain_re,
            old_auth,
            new_auth,
        })
    }

    pub fn compile_single(policy: &PolicyIr) -> Result<CompiledSingle, SmtError> {
        validate_policy_unicode(policy)?;
        let ctx_kinds = infer_context_kinds([policy])?;
        let domain_re = build_string_domain_re([policy]);
        let mut ctx = LowerContext::new(ctx_kinds, domain_re);
        let stmt_exprs: Vec<(String, Effect, SymBool)> = policy
            .statements
            .iter()
            .map(|s| (s.id.clone(), s.effect, ctx.lower_expr(&s.expr)))
            .collect();
        let auth = lower_policy(&mut ctx, policy);
        Ok(CompiledSingle {
            ctx_vars: ctx.ctx_vars,
            string_atoms: ctx.string_atoms,
            bv_atoms: ctx.bv_atoms,
            domain_re: ctx.domain_re,
            stmt_exprs,
            auth,
        })
    }

    /// Emit declarations and assertions for all variables and atoms.
    /// When `include_strings` is false, `_s*` predicates remain abstract Booleans for Lazy CEGAR.
    pub fn emit_preamble(&self, include_strings: bool) -> String {
        emit_preamble_parts(
            &self.ctx_vars,
            &self.bv_atoms,
            &self.string_atoms,
            &self.domain_re,
            include_strings,
        )
    }

    pub fn emit_get_value_vars(&self, include_strings: bool) -> Vec<String> {
        collect_model_vars(&self.ctx_vars, include_strings)
    }
}

#[derive(Clone, Debug)]
pub struct CompiledSingle {
    pub ctx_vars: Vec<ContextVarMeta>,
    pub string_atoms: Vec<StringAtomEntry>,
    pub bv_atoms: Vec<BvAtomEntry>,
    pub domain_re: String,
    pub stmt_exprs: Vec<(String, Effect, SymBool)>,
    pub auth: SymBool,
}

impl CompiledSingle {
    pub fn emit_preamble(&self, include_strings: bool) -> String {
        emit_preamble_parts(
            &self.ctx_vars,
            &self.bv_atoms,
            &self.string_atoms,
            &self.domain_re,
            include_strings,
        )
    }

    pub fn emit_get_value_vars(&self, include_strings: bool) -> Vec<String> {
        collect_model_vars(&self.ctx_vars, include_strings)
    }
}

pub fn emit_preamble_parts(
    ctx_vars: &[ContextVarMeta],
    bv_atoms: &[BvAtomEntry],
    string_atoms: &[StringAtomEntry],
    domain_re: &str,
    include_strings: bool,
) -> String {
    let has_int_ctx = ctx_vars.iter().any(|m| m.kind == ContextKind::Int);
    let logic = if !include_strings && !has_int_ctx {
        "QF_BV"
    } else {
        "ALL"
    };
    let mut out = String::new();
    out.push_str("(set-option :produce-models true)\n");
    let _ = writeln!(out, "(set-logic {logic})");
    if include_strings {
        out.push_str("(declare-const principal String)\n");
        out.push_str("(declare-const action String)\n");
        out.push_str("(declare-const resource String)\n");
    }
    out.push_str("(declare-const source_ip_present Bool)\n");
    out.push_str("(declare-const source_ip (_ BitVec 128))\n");
    out.push_str("(declare-const dst_port (_ BitVec 16))\n");
    out.push_str("(declare-const proto (_ BitVec 8))\n");

    for meta in ctx_vars {
        let safe_comment: String = meta.key.chars().filter(|c| !c.is_control()).collect();
        let _ = writeln!(out, "; context key: {safe_comment}");
        let _ = writeln!(out, "(declare-const {} Bool)", meta.present_var);
        match meta.kind {
            ContextKind::String => {
                if include_strings {
                    let _ = writeln!(out, "(declare-const {} String)", meta.val_var);
                }
            }
            ContextKind::Int => {
                let _ = writeln!(out, "(declare-const {} Int)", meta.val_var);
                let _ = writeln!(
                    out,
                    "(assert (and (<= (- 9223372036854775808) {}) (<= {} 9223372036854775807)))",
                    meta.val_var, meta.val_var
                );
            }
            ContextKind::Bool => {
                let _ = writeln!(out, "(declare-const {} Bool)", meta.val_var);
            }
            ContextKind::Ip => {
                let _ = writeln!(out, "(declare-const {} (_ BitVec 128))", meta.val_var);
            }
        }
    }

    if include_strings {
        let _ = writeln!(out, "(assert (str.in_re principal {domain_re}))");
        let _ = writeln!(out, "(assert (str.in_re action {domain_re}))");
        let _ = writeln!(out, "(assert (str.in_re resource {domain_re}))");
        for meta in ctx_vars {
            if meta.kind == ContextKind::String {
                let _ = writeln!(out, "(assert (str.in_re {} {domain_re}))", meta.val_var);
            }
        }
    }

    for bv in bv_atoms {
        let _ = writeln!(out, "(declare-const {} Bool)", bv.var_name);
        let _ = writeln!(out, "(assert (= {} {}))", bv.var_name, bv.smt_expr);
    }

    for sa in string_atoms {
        let _ = writeln!(out, "(declare-const {} Bool)", sa.var_name);
        if include_strings {
            let _ = writeln!(out, "(assert (= {} {}))", sa.var_name, sa.smt_expr);
        }
    }
    out
}

fn collect_model_vars(ctx_vars: &[ContextVarMeta], include_strings: bool) -> Vec<String> {
    let mut vars = Vec::new();
    if include_strings {
        vars.push("principal".to_string());
        vars.push("action".to_string());
        vars.push("resource".to_string());
    }
    vars.push("source_ip_present".to_string());
    vars.push("source_ip".to_string());
    vars.push("dst_port".to_string());
    vars.push("proto".to_string());
    for meta in ctx_vars {
        vars.push(meta.present_var.clone());
        if include_strings || meta.kind != ContextKind::String {
            vars.push(meta.val_var.clone());
        }
    }
    vars
}

/// Emit a standalone SMT-LIB 2.6 script proving `Auth(old, r) XOR Auth(new, r)`.
pub fn emit_diff_smtlib2(old: &PolicyIr, new: &PolicyIr) -> Result<String, SmtError> {
    let compiled = CompiledPair::compile(old, new)?;
    let mut out = compiled.emit_preamble(true);
    let _ = writeln!(
        out,
        "(define-fun auth_old () Bool {})",
        compiled.old_auth.to_smt()
    );
    let _ = writeln!(
        out,
        "(define-fun auth_new () Bool {})",
        compiled.new_auth.to_smt()
    );
    out.push_str("(assert (xor auth_old auth_new))\n");
    out.push_str("(check-sat)\n");
    out.push_str("(exit)\n");
    Ok(out)
}

/// Emit a standalone SMT-LIB 2.6 script checking `Auth(candidate, r) AND NOT Auth(boundary, r)`.
/// `unsat` proves `candidate` is subsumed by `boundary`.
pub fn emit_subsumes_smtlib2(
    candidate: &PolicyIr,
    boundary: &PolicyIr,
) -> Result<String, SmtError> {
    let compiled = CompiledPair::compile(candidate, boundary)?;
    let mut out = compiled.emit_preamble(true);
    let _ = writeln!(
        out,
        "(define-fun auth_candidate () Bool {})",
        compiled.old_auth.to_smt()
    );
    let _ = writeln!(
        out,
        "(define-fun auth_boundary () Bool {})",
        compiled.new_auth.to_smt()
    );
    out.push_str("(assert (and auth_candidate (not auth_boundary)))\n");
    out.push_str("(check-sat)\n");
    out.push_str("(exit)\n");
    Ok(out)
}

fn lower_policy(ctx: &mut LowerContext, policy: &PolicyIr) -> SymBool {
    match policy.semantics {
        PolicySemantics::ExplicitDenyOverrides => {
            let allows: Vec<&Statement> = policy
                .statements
                .iter()
                .filter(|s| s.effect == Effect::Allow)
                .collect();
            let denies: Vec<&Statement> = policy
                .statements
                .iter()
                .filter(|s| s.effect == Effect::Deny)
                .collect();
            let allow_expr = lower_disjunction_coalesced(ctx, &allows);
            let deny_expr = lower_disjunction_coalesced(ctx, &denies);
            SymBool::and(vec![allow_expr, SymBool::negate(deny_expr)])
        }
        PolicySemantics::FirstMatch { default_allow } => {
            let mut acc = if default_allow {
                SymBool::True
            } else {
                SymBool::False
            };
            for stmt in policy.statements.iter().rev() {
                let cond = ctx.lower_expr(&stmt.expr);
                let branch = match stmt.effect {
                    Effect::Allow => SymBool::True,
                    Effect::Deny => SymBool::False,
                };
                acc = match cond {
                    SymBool::True => branch,
                    SymBool::False => acc,
                    c => SymBool::Ite(Box::new(c), Box::new(branch), Box::new(acc)),
                };
            }
            acc
        }
    }
}

/// Coalesce statements sharing identical non-prefix guards into a single prefix-trie `re.union`.
fn lower_disjunction_coalesced(ctx: &mut LowerContext, stmts: &[&Statement]) -> SymBool {
    type GroupKey = (String, Vec<String>);
    struct Group<'a> {
        field: StringField,
        guards: Vec<SymBool>,
        pats: Vec<(&'a str, bool)>,
        fallback_stmts: Vec<&'a Statement>,
    }

    let mut groups: BTreeMap<GroupKey, Group<'_>> = BTreeMap::new();
    let mut ungrouped = Vec::new();

    for &stmt in stmts {
        if let Some((field, prefix, star, rest)) = extract_coalescable_stmt(&stmt.expr) {
            let guard_syms: Vec<SymBool> = rest.iter().map(|e| ctx.lower_expr(e)).collect();
            let mut guard_keys: Vec<String> = guard_syms.iter().map(SymBool::to_smt).collect();
            guard_keys.sort();
            let fvar = ctx.string_field_var(&field);
            let entry = groups.entry((fvar, guard_keys)).or_insert_with(|| Group {
                field,
                guards: guard_syms,
                pats: Vec::new(),
                fallback_stmts: Vec::new(),
            });
            entry.pats.push((prefix, star));
            entry.fallback_stmts.push(stmt);
        } else {
            ungrouped.push(ctx.lower_expr(&stmt.expr));
        }
    }

    for (_, group) in groups {
        if group.pats.len() >= 2 {
            let mut trie = PrefixTrie::default();
            for (prefix, star) in group.pats {
                trie.insert(prefix, star);
            }
            let fvar = ctx.string_field_var(&group.field);
            let re = trie.emit_re();
            let smt = if re == "(re.* re.allchar)" {
                "true".to_string()
            } else {
                format!("(str.in_re {fvar} {re})")
            };
            let trie_sym = ctx.intern_string_atom(&group.field, smt, re);
            let mut conjuncts = group.guards;
            conjuncts.push(trie_sym);
            ungrouped.push(SymBool::and(conjuncts));
        } else {
            for stmt in group.fallback_stmts {
                ungrouped.push(ctx.lower_expr(&stmt.expr));
            }
        }
    }

    SymBool::or(ungrouped)
}

fn extract_coalescable_stmt(expr: &BoolExpr) -> Option<(StringField, &str, bool, Vec<&BoolExpr>)> {
    match expr {
        BoolExpr::Atom(Atom::StringMatch { field, pattern }) => {
            let (prefix, star) = extract_prefix_pattern(pattern)?;
            Some((field.clone(), prefix, star, Vec::new()))
        }
        BoolExpr::And(items) => {
            let mut candidate: Option<(usize, StringField, &str, bool)> = None;
            for (idx, item) in items.iter().enumerate() {
                if let BoolExpr::Atom(Atom::StringMatch { field, pattern }) = item {
                    if let Some((prefix, star)) = extract_prefix_pattern(pattern) {
                        // Prefer Resource (highest fanout in IAM/Envoy policies).
                        let better = match &candidate {
                            None => true,
                            Some((_, cur_f, _, _)) => {
                                *cur_f != StringField::Resource && *field == StringField::Resource
                            }
                        };
                        if better {
                            candidate = Some((idx, field.clone(), prefix, star));
                        }
                    }
                }
            }
            let (pick_idx, field, prefix, star) = candidate?;
            let rest: Vec<&BoolExpr> = items
                .iter()
                .enumerate()
                .filter_map(|(i, e)| if i != pick_idx { Some(e) } else { None })
                .collect();
            Some((field, prefix, star, rest))
        }
        _ => None,
    }
}
