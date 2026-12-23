use std::collections::{BTreeMap, HashMap};

use policy_ir::{Atom, BoolExpr, CidrTarget, ContextKind, NumericCmp, StringField, StringPattern};

use crate::cidr_bv::{emit_cidr_conjuncts, emit_port_range_constraint, emit_proto_constraint};
use crate::glob_re::{emit_pattern_constraint, emit_pattern_re};
use crate::trie_re::{extract_prefix_pattern, PrefixTrie};

#[derive(Clone, Debug)]
pub struct ContextVarMeta {
    pub key: String,
    pub kind: ContextKind,
    pub present_var: String,
    pub val_var: String,
}

#[derive(Clone, Debug)]
pub struct StringAtomEntry {
    pub var_name: String,
    pub field: StringField,
    pub smt_field_var: String,
    pub smt_expr: String,
    pub smt_re: String,
}

#[derive(Clone, Debug)]
pub struct BvAtomEntry {
    pub var_name: String,
    pub smt_expr: String,
}

/// Boolean AST over interned SMT atom symbols, preserved for minimal-implicant extraction in CEGAR.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SymBool {
    True,
    False,
    Var(String),
    Not(Box<SymBool>),
    And(Vec<SymBool>),
    Or(Vec<SymBool>),
    Ite(Box<SymBool>, Box<SymBool>, Box<SymBool>),
}

impl SymBool {
    pub fn to_smt(&self) -> String {
        match self {
            SymBool::True => "true".to_string(),
            SymBool::False => "false".to_string(),
            SymBool::Var(v) => v.clone(),
            SymBool::Not(inner) => format!("(not {})", inner.to_smt()),
            SymBool::And(xs) => match xs.len() {
                0 => "true".to_string(),
                1 => xs[0].to_smt(),
                _ => format!(
                    "(and {})",
                    xs.iter().map(SymBool::to_smt).collect::<Vec<_>>().join(" ")
                ),
            },
            SymBool::Or(xs) => match xs.len() {
                0 => "false".to_string(),
                1 => xs[0].to_smt(),
                _ => format!(
                    "(or {})",
                    xs.iter().map(SymBool::to_smt).collect::<Vec<_>>().join(" ")
                ),
            },
            SymBool::Ite(c, t, e) => {
                format!("(ite {} {} {})", c.to_smt(), t.to_smt(), e.to_smt())
            }
        }
    }

    pub fn and(items: Vec<SymBool>) -> SymBool {
        let mut flat = Vec::with_capacity(items.len());
        for item in items {
            match item {
                SymBool::True => {}
                SymBool::False => return SymBool::False,
                SymBool::And(inner) => flat.extend(inner),
                other => flat.push(other),
            }
        }
        flat.sort();
        flat.dedup();
        match flat.len() {
            0 => SymBool::True,
            1 => flat.pop().unwrap_or(SymBool::True),
            _ => SymBool::And(flat),
        }
    }

    pub fn or(items: Vec<SymBool>) -> SymBool {
        let mut flat = Vec::with_capacity(items.len());
        for item in items {
            match item {
                SymBool::False => {}
                SymBool::True => return SymBool::True,
                SymBool::Or(inner) => flat.extend(inner),
                other => flat.push(other),
            }
        }
        flat = absorb_complementary_conjuncts(flat);
        flat.sort();
        flat.dedup();
        match flat.len() {
            0 => SymBool::False,
            1 => flat.pop().unwrap_or(SymBool::False),
            _ => SymBool::Or(flat),
        }
    }

    pub fn negate(expr: SymBool) -> SymBool {
        match expr {
            SymBool::True => SymBool::False,
            SymBool::False => SymBool::True,
            SymBool::Not(inner) => *inner,
            other => SymBool::Not(Box::new(other)),
        }
    }
}

pub struct LowerContext {
    pub ctx_vars: Vec<ContextVarMeta>,
    ctx_index: BTreeMap<String, usize>,
    pub string_atoms: Vec<StringAtomEntry>,
    string_atom_map: HashMap<(String, String), String>,
    pub bv_atoms: Vec<BvAtomEntry>,
    bv_atom_map: HashMap<String, String>,
    pub domain_re: String,
}

impl LowerContext {
    pub fn new(ctx_kinds: BTreeMap<String, ContextKind>, domain_re: String) -> Self {
        let mut ctx_vars = Vec::with_capacity(ctx_kinds.len());
        let mut ctx_index = BTreeMap::new();
        for (i, (key, kind)) in ctx_kinds.into_iter().enumerate() {
            ctx_index.insert(key.clone(), i);
            ctx_vars.push(ContextVarMeta {
                key,
                kind,
                present_var: format!("ctx_{i}_present"),
                val_var: format!("ctx_{i}_val"),
            });
        }
        Self {
            ctx_vars,
            ctx_index,
            string_atoms: Vec::new(),
            string_atom_map: HashMap::new(),
            bv_atoms: Vec::new(),
            bv_atom_map: HashMap::new(),
            domain_re,
        }
    }

    pub fn ctx_meta(&self, key: &str) -> &ContextVarMeta {
        let idx = self.ctx_index[key];
        &self.ctx_vars[idx]
    }

    pub fn intern_string_atom(
        &mut self,
        field: &StringField,
        smt_expr: String,
        smt_re: String,
    ) -> SymBool {
        if smt_expr == "true" {
            return match field {
                StringField::Context(k) => SymBool::Var(self.ctx_meta(k).present_var.clone()),
                _ => SymBool::True,
            };
        }
        let smt_field_var = self.string_field_var(field);
        let key = (smt_field_var.clone(), smt_expr.clone());
        let var_name = if let Some(existing) = self.string_atom_map.get(&key) {
            existing.clone()
        } else {
            let name = format!("_s{}", self.string_atoms.len());
            self.string_atom_map.insert(key, name.clone());
            self.string_atoms.push(StringAtomEntry {
                var_name: name.clone(),
                field: field.clone(),
                smt_field_var,
                smt_expr,
                smt_re,
            });
            name
        };
        let atom = SymBool::Var(var_name);
        match field {
            StringField::Context(k) => SymBool::and(vec![
                SymBool::Var(self.ctx_meta(k).present_var.clone()),
                atom,
            ]),
            _ => atom,
        }
    }

    pub fn intern_bv_atom(&mut self, smt_expr: String) -> SymBool {
        if smt_expr == "true" {
            return SymBool::True;
        }
        if smt_expr == "false" {
            return SymBool::False;
        }
        let var_name = if let Some(existing) = self.bv_atom_map.get(&smt_expr) {
            existing.clone()
        } else {
            let name = format!("_b{}", self.bv_atoms.len());
            self.bv_atom_map.insert(smt_expr.clone(), name.clone());
            self.bv_atoms.push(BvAtomEntry {
                var_name: name.clone(),
                smt_expr,
            });
            name
        };
        SymBool::Var(var_name)
    }

    pub fn string_field_var(&self, field: &StringField) -> String {
        match field {
            StringField::Principal => "principal".to_string(),
            StringField::Action => "action".to_string(),
            StringField::Resource => "resource".to_string(),
            StringField::Context(k) => self.ctx_meta(k).val_var.clone(),
        }
    }

    pub fn lower_expr(&mut self, expr: &BoolExpr) -> SymBool {
        match expr {
            BoolExpr::True => SymBool::True,
            BoolExpr::False => SymBool::False,
            BoolExpr::Not(inner) => SymBool::negate(self.lower_expr(inner)),
            BoolExpr::And(xs) => {
                let items = xs.iter().map(|x| self.lower_expr(x)).collect();
                SymBool::and(items)
            }
            BoolExpr::Or(xs) => self.lower_or(xs),
            BoolExpr::Atom(atom) => self.lower_atom(atom),
        }
    }

    fn lower_or(&mut self, xs: &[BoolExpr]) -> SymBool {
        type PrefixBucket<'a> = (StringField, Vec<(&'a str, bool)>);
        let mut grouped: BTreeMap<String, PrefixBucket<'_>> = BTreeMap::new();
        let mut others = Vec::new();
        for x in xs {
            if let BoolExpr::Atom(Atom::StringMatch { field, pattern }) = x {
                if let Some((prefix, star)) = extract_prefix_pattern(pattern) {
                    let fkey = self.string_field_var(field);
                    grouped
                        .entry(fkey)
                        .or_insert_with(|| (field.clone(), Vec::new()))
                        .1
                        .push((prefix, star));
                    continue;
                }
            }
            others.push(self.lower_expr(x));
        }
        for (_, (field, pats)) in grouped {
            if pats.len() >= 2 {
                let mut trie = PrefixTrie::default();
                for (prefix, star) in pats {
                    trie.insert(prefix, star);
                }
                let fvar = self.string_field_var(&field);
                let re = trie.emit_re();
                let smt = if re == "(re.* re.allchar)" {
                    "true".to_string()
                } else {
                    format!("(str.in_re {fvar} {re})")
                };
                others.push(self.intern_string_atom(&field, smt, re));
            } else if let Some((prefix, star)) = pats.into_iter().next() {
                let pat = if star {
                    StringPattern::Prefix {
                        value: prefix.to_string(),
                        case_sensitive: true,
                    }
                } else {
                    StringPattern::Exact {
                        value: prefix.to_string(),
                        case_sensitive: true,
                    }
                };
                others.push(self.lower_atom(&Atom::StringMatch {
                    field,
                    pattern: pat,
                }));
            }
        }
        SymBool::or(others)
    }

    pub fn lower_atom(&mut self, atom: &Atom) -> SymBool {
        match atom {
            Atom::StringMatch { field, pattern } => {
                let fvar = self.string_field_var(field);
                let smt = emit_pattern_constraint(&fvar, pattern);
                let re = emit_pattern_re(pattern);
                self.intern_string_atom(field, smt, re)
            }
            Atom::IpPresent { target } => SymBool::Var(self.ip_present_var(target)),
            Atom::IpInCidr { target, cidr } => {
                let present = SymBool::Var(self.ip_present_var(target));
                let ip_var = self.ip_val_var(target);
                let mut conjuncts = vec![present];
                for c in emit_cidr_conjuncts(&ip_var, *cidr) {
                    let atom = self.intern_bv_atom(c.smt_expr);
                    conjuncts.push(if c.negated {
                        SymBool::negate(atom)
                    } else {
                        atom
                    });
                }
                SymBool::and(conjuncts)
            }
            Atom::PortRange { min, max } => {
                self.intern_bv_atom(emit_port_range_constraint("dst_port", *min, *max))
            }
            Atom::ProtoEq { proto } => self.intern_bv_atom(emit_proto_constraint("proto", *proto)),
            Atom::ContextPresent { key } => SymBool::Var(self.ctx_meta(key).present_var.clone()),
            Atom::BoolContextEq { key, expected } => {
                let meta = self.ctx_meta(key);
                let p = SymBool::Var(meta.present_var.clone());
                let v = SymBool::Var(meta.val_var.clone());
                let eq = if *expected { v } else { SymBool::negate(v) };
                SymBool::and(vec![p, eq])
            }
            Atom::IntContextCmp { key, cmp, rhs } => {
                let meta = self.ctx_meta(key);
                let p = SymBool::Var(meta.present_var.clone());
                let rhs_s = format_smt_int(*rhs);
                let v = &meta.val_var;
                let expr = match cmp {
                    NumericCmp::Eq => format!("(= {v} {rhs_s})"),
                    NumericCmp::Ne => format!("(not (= {v} {rhs_s}))"),
                    NumericCmp::Lt => format!("(< {v} {rhs_s})"),
                    NumericCmp::Le => format!("(<= {v} {rhs_s})"),
                    NumericCmp::Gt => format!("(> {v} {rhs_s})"),
                    NumericCmp::Ge => format!("(>= {v} {rhs_s})"),
                };
                let cmp_atom = self.intern_bv_atom(expr);
                SymBool::and(vec![p, cmp_atom])
            }
        }
    }

    fn ip_present_var(&self, target: &CidrTarget) -> String {
        match target {
            CidrTarget::SourceIp => "source_ip_present".to_string(),
            CidrTarget::ContextIp(k) => self.ctx_meta(k).present_var.clone(),
        }
    }

    fn ip_val_var(&self, target: &CidrTarget) -> String {
        match target {
            CidrTarget::SourceIp => "source_ip".to_string(),
            CidrTarget::ContextIp(k) => self.ctx_meta(k).val_var.clone(),
        }
    }
}

fn format_smt_int(v: i64) -> String {
    if v < 0 {
        format!("(- {})", v.unsigned_abs())
    } else {
        v.to_string()
    }
}

/// Apply the Boolean consensus identity `(A && L) || (A && !L) <=> A` across sibling conjunctions.
fn absorb_complementary_conjuncts(items: Vec<SymBool>) -> Vec<SymBool> {
    if items.len() < 2 {
        return items;
    }
    let mut consumed = vec![false; items.len()];
    type ConsensusKey = (Vec<SymBool>, SymBool);
    let mut key_to_pos: HashMap<ConsensusKey, Vec<(usize, bool)>> = HashMap::new();

    for (idx, item) in items.iter().enumerate() {
        if let SymBool::And(conj) = item {
            for (k, lit) in conj.iter().enumerate() {
                let (base_lit, is_neg) = match lit {
                    SymBool::Not(inner) => ((**inner).clone(), true),
                    other => (other.clone(), false),
                };
                let mut rest = Vec::with_capacity(conj.len() - 1);
                rest.extend_from_slice(&conj[..k]);
                rest.extend_from_slice(&conj[k + 1..]);
                key_to_pos
                    .entry((rest, base_lit))
                    .or_default()
                    .push((idx, is_neg));
            }
        }
    }

    let mut merged = Vec::new();
    for ((rest, _), hits) in key_to_pos {
        let pos_idx = hits
            .iter()
            .find(|&&(i, neg)| !neg && !consumed[i])
            .map(|&(i, _)| i);
        let neg_idx = hits
            .iter()
            .find(|&&(i, neg)| neg && !consumed[i])
            .map(|&(i, _)| i);
        if let (Some(p), Some(n)) = (pos_idx, neg_idx) {
            consumed[p] = true;
            consumed[n] = true;
            merged.push(SymBool::and(rest));
        }
    }

    if merged.is_empty() {
        return items;
    }
    for (idx, item) in items.into_iter().enumerate() {
        if !consumed[idx] {
            merged.push(item);
        }
    }
    merged
}
