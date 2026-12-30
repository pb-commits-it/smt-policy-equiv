use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use crate::error::{
    check_glob_bounds, check_input_size, check_smt_unicode, ParseError, MAX_STATEMENTS,
};
use crate::iam_cond::lower_conditions;
use crate::ir::{
    infer_context_kinds, Atom, BoolExpr, Dialect, Effect, PolicyIr, PolicySemantics, Statement,
    StringField, StringPattern,
};

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany<T> {
    Many(Vec<T>),
    One(T),
}

impl<T> OneOrMany<T> {
    pub(crate) fn as_slice(&self) -> &[T] {
        match self {
            OneOrMany::One(x) => std::slice::from_ref(x),
            OneOrMany::Many(xs) => xs.as_slice(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIamPolicy {
    #[serde(rename = "Version", default)]
    version: Option<String>,
    #[serde(rename = "Id", default)]
    _id: Option<String>,
    #[serde(rename = "Statement")]
    statement: OneOrMany<RawStatement>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStatement {
    #[serde(rename = "Sid", default)]
    sid: Option<String>,
    #[serde(rename = "Effect")]
    effect: String,
    #[serde(rename = "Principal", default)]
    principal: Option<RawPrincipal>,
    #[serde(rename = "NotPrincipal", default)]
    not_principal: Option<RawPrincipal>,
    #[serde(rename = "Action", default)]
    action: Option<OneOrMany<String>>,
    #[serde(rename = "NotAction", default)]
    not_action: Option<OneOrMany<String>>,
    #[serde(rename = "Resource", default)]
    resource: Option<OneOrMany<String>>,
    #[serde(rename = "NotResource", default)]
    not_resource: Option<OneOrMany<String>>,
    #[serde(rename = "Condition", default)]
    condition: Option<BTreeMap<String, BTreeMap<String, OneOrMany<Value>>>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawPrincipal {
    Star(String),
    Map(BTreeMap<String, OneOrMany<String>>),
}

pub(crate) fn reject_policy_var(s: &str) -> Result<(), ParseError> {
    if s.contains("${") {
        return Err(ParseError::UnsupportedPolicyVariable(s.to_string()));
    }
    Ok(())
}

pub fn parse_iam_policy(input: &str) -> Result<PolicyIr, ParseError> {
    check_input_size(input)?;
    let raw: RawIamPolicy =
        serde_json::from_str(input).map_err(|e| ParseError::Json(e.to_string()))?;

    if let Some(ref v) = raw.version {
        if v != "2012-10-17" && v != "2008-10-17" {
            return Err(ParseError::InvalidSchema(format!(
                "unsupported IAM Version `{v}`"
            )));
        }
    }

    let stmts_slice = raw.statement.as_slice();
    if stmts_slice.len() > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    let mut statements = Vec::with_capacity(stmts_slice.len());
    for (idx, st) in stmts_slice.iter().enumerate() {
        let id = st
            .sid
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("stmt_{idx}"));
        let effect = match st.effect.as_str() {
            "Allow" => Effect::Allow,
            "Deny" => Effect::Deny,
            other => {
                return Err(ParseError::InvalidSchema(format!(
                    "invalid IAM Effect `{other}` in statement `{id}`"
                )))
            }
        };

        let mut clauses = Vec::new();
        clauses.push(lower_principal_clause(
            st.principal.as_ref(),
            st.not_principal.as_ref(),
            &id,
        )?);
        clauses.push(lower_string_field_clause(
            StringField::Action,
            st.action.as_ref(),
            st.not_action.as_ref(),
            false,
            "Action",
            &id,
        )?);
        clauses.push(lower_string_field_clause(
            StringField::Resource,
            st.resource.as_ref(),
            st.not_resource.as_ref(),
            true,
            "Resource",
            &id,
        )?);
        if let Some(ref cond) = st.condition {
            clauses.extend(lower_conditions(cond)?);
        }

        statements.push(Statement {
            id,
            effect,
            expr: BoolExpr::and(clauses),
        });
    }

    let ir = PolicyIr {
        dialect: Dialect::Iam,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements,
    };
    infer_context_kinds([&ir])?;
    Ok(ir)
}

fn lower_principal_clause(
    pos: Option<&RawPrincipal>,
    neg: Option<&RawPrincipal>,
    stmt_id: &str,
) -> Result<BoolExpr, ParseError> {
    match (pos, neg) {
        (None, None) => Ok(BoolExpr::True),
        (Some(_), Some(_)) => Err(ParseError::InvalidSchema(format!(
            "statement `{stmt_id}` cannot specify both Principal and NotPrincipal"
        ))),
        (Some(p), None) => lower_raw_principal(p, stmt_id),
        (None, Some(np)) => Ok(BoolExpr::negate(lower_raw_principal(np, stmt_id)?)),
    }
}

fn lower_raw_principal(p: &RawPrincipal, stmt_id: &str) -> Result<BoolExpr, ParseError> {
    match p {
        RawPrincipal::Star(s) => {
            if s == "*" {
                Ok(BoolExpr::True)
            } else {
                Err(ParseError::InvalidSchema(format!(
                    "string Principal must be `*`, got `{s}` in `{stmt_id}`"
                )))
            }
        }
        RawPrincipal::Map(map) => {
            if map.is_empty() {
                return Err(ParseError::InvalidSchema(format!(
                    "empty Principal map in `{stmt_id}`"
                )));
            }
            let mut choices = Vec::new();
            for (kind, vals) in map {
                let prefix = match kind.as_str() {
                    "AWS" => "",
                    "Service" => "service:",
                    "Federated" => "federated:",
                    "CanonicalUser" => "canonical:",
                    other => {
                        return Err(ParseError::InvalidSchema(format!(
                            "unsupported Principal key `{other}` in `{stmt_id}`"
                        )))
                    }
                };
                if vals.as_slice().is_empty() {
                    return Err(ParseError::InvalidSchema(format!(
                        "empty Principal `{kind}` list in `{stmt_id}`"
                    )));
                }
                for v in vals.as_slice() {
                    reject_policy_var(v)?;
                    check_smt_unicode(v)?;
                    if v == "*" {
                        return Ok(BoolExpr::True);
                    }
                    choices.push(BoolExpr::Atom(Atom::StringMatch {
                        field: StringField::Principal,
                        pattern: StringPattern::Exact {
                            value: format!("{prefix}{v}"),
                            case_sensitive: true,
                        },
                    }));
                }
            }
            Ok(BoolExpr::or(choices))
        }
    }
}

pub(crate) fn lower_string_field_clause(
    field: StringField,
    pos: Option<&OneOrMany<String>>,
    neg: Option<&OneOrMany<String>>,
    case_sensitive: bool,
    label: &str,
    stmt_id: &str,
) -> Result<BoolExpr, ParseError> {
    let (items, negated) = match (pos, neg) {
        (Some(p), None) => (p.as_slice(), false),
        (None, Some(n)) => (n.as_slice(), true),
        (Some(_), Some(_)) => {
            return Err(ParseError::InvalidSchema(format!(
                "statement `{stmt_id}` cannot specify both {label} and Not{label}"
            )))
        }
        (None, None) => {
            return Err(ParseError::InvalidSchema(format!(
                "statement `{stmt_id}` must specify {label} or Not{label}"
            )))
        }
    };
    if items.is_empty() {
        return Err(ParseError::InvalidSchema(format!(
            "statement `{stmt_id}` has empty {label} list"
        )));
    }

    let mut atoms = Vec::with_capacity(items.len());
    for raw in items {
        reject_policy_var(raw)?;
        check_glob_bounds(raw)?;
        if raw == "*" {
            atoms.push(BoolExpr::True);
        } else {
            atoms.push(BoolExpr::Atom(Atom::StringMatch {
                field: field.clone(),
                pattern: StringPattern::Glob {
                    pattern: raw.clone(),
                    case_sensitive,
                },
            }));
        }
    }
    let any = BoolExpr::or(atoms);
    Ok(if negated { BoolExpr::negate(any) } else { any })
}
