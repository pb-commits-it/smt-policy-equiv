use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::{check_glob_bounds, check_smt_unicode, ParseError};
use crate::iam::{reject_policy_var, OneOrMany};
use crate::ir::{Atom, BoolExpr, CidrBlock, CidrTarget, NumericCmp, StringField, StringPattern};

pub(crate) fn lower_conditions(
    conditions: &BTreeMap<String, BTreeMap<String, OneOrMany<Value>>>,
) -> Result<Vec<BoolExpr>, ParseError> {
    let mut out = Vec::new();
    for (op, key_map) in conditions {
        for (raw_key, raw_vals) in key_map {
            reject_policy_var(raw_key)?;
            check_smt_unicode(raw_key)?;
            let key = raw_key.to_ascii_lowercase();
            let vals = raw_vals.as_slice();
            if vals.is_empty() {
                return Err(ParseError::InvalidSchema(format!(
                    "empty condition value list for operator `{op}` key `{raw_key}`"
                )));
            }
            out.push(lower_single_condition(op, &key, vals)?);
        }
    }
    Ok(out)
}

fn lower_single_condition(op: &str, key: &str, vals: &[Value]) -> Result<BoolExpr, ParseError> {
    if op == "Null" {
        return lower_null(key, vals);
    }
    if op.contains(':') || op == "NullIfExists" {
        return Err(ParseError::UnsupportedConditionOperator(op.to_string()));
    }
    let (base_op, if_exists) = match op.strip_suffix("IfExists") {
        Some(base) => (base, true),
        None => (op, false),
    };

    match base_op {
        "StringEquals" => lower_str_op(key, vals, if_exists, false, |s| StringPattern::Exact {
            value: s,
            case_sensitive: true,
        }),
        "StringNotEquals" => lower_str_op(key, vals, if_exists, true, |s| StringPattern::Exact {
            value: s,
            case_sensitive: true,
        }),
        "StringEqualsIgnoreCase" => {
            lower_str_op(key, vals, if_exists, false, |s| StringPattern::Exact {
                value: s,
                case_sensitive: false,
            })
        }
        "StringNotEqualsIgnoreCase" => {
            lower_str_op(key, vals, if_exists, true, |s| StringPattern::Exact {
                value: s,
                case_sensitive: false,
            })
        }
        "StringLike" | "ArnLike" | "ArnEquals" => {
            lower_str_op(key, vals, if_exists, false, |s| StringPattern::Glob {
                pattern: s,
                case_sensitive: true,
            })
        }
        "StringNotLike" | "ArnNotLike" | "ArnNotEquals" => {
            lower_str_op(key, vals, if_exists, true, |s| StringPattern::Glob {
                pattern: s,
                case_sensitive: true,
            })
        }
        "IpAddress" => lower_ip_op(key, vals, if_exists, false),
        "NotIpAddress" => lower_ip_op(key, vals, if_exists, true),
        "NumericEquals" => lower_num_op(key, vals, if_exists, NumericCmp::Eq, false),
        "NumericNotEquals" => lower_num_op(key, vals, if_exists, NumericCmp::Eq, true),
        "NumericLessThan" => lower_num_op(key, vals, if_exists, NumericCmp::Lt, false),
        "NumericLessThanEquals" => lower_num_op(key, vals, if_exists, NumericCmp::Le, false),
        "NumericGreaterThan" => lower_num_op(key, vals, if_exists, NumericCmp::Gt, false),
        "NumericGreaterThanEquals" => lower_num_op(key, vals, if_exists, NumericCmp::Ge, false),
        "Bool" => lower_bool_op(key, vals, if_exists),
        _ => Err(ParseError::UnsupportedConditionOperator(op.to_string())),
    }
}

/// AWS IAM presence semantics:
/// - Positive operators evaluate to `false` when the key is absent, unless suffixed with `IfExists`.
/// - Negated operators (`StringNot*`, `ArnNot*`, `NotIpAddress`, `NumericNotEquals`) evaluate to
///   `true` when the key is absent (both with and without `IfExists`).
fn wrap_presence(present_atom: Atom, inner: BoolExpr, true_if_absent: bool) -> BoolExpr {
    let p = BoolExpr::Atom(present_atom);
    if true_if_absent {
        BoolExpr::or(vec![BoolExpr::negate(p), inner])
    } else {
        BoolExpr::and(vec![p, inner])
    }
}

fn lower_null(key: &str, vals: &[Value]) -> Result<BoolExpr, ParseError> {
    let target = ip_target_if_source_ip(key);
    let mut parts = Vec::with_capacity(vals.len());
    for v in vals {
        let want_null = parse_bool_val(v, "Null")?;
        let present = match &target {
            Some(t) => BoolExpr::Atom(Atom::IpPresent { target: t.clone() }),
            None => BoolExpr::Atom(Atom::ContextPresent {
                key: key.to_string(),
            }),
        };
        parts.push(if want_null {
            BoolExpr::negate(present)
        } else {
            present
        });
    }
    Ok(BoolExpr::or(parts))
}

fn ip_target_if_source_ip(key: &str) -> Option<CidrTarget> {
    if key == "aws:sourceip" {
        Some(CidrTarget::SourceIp)
    } else {
        None
    }
}

fn lower_str_op<F>(
    key: &str,
    vals: &[Value],
    if_exists: bool,
    negated: bool,
    mk_pat: F,
) -> Result<BoolExpr, ParseError>
where
    F: Fn(String) -> StringPattern,
{
    let mut atoms = Vec::with_capacity(vals.len());
    for v in vals {
        let s = v.as_str().ok_or_else(|| {
            ParseError::InvalidSchema(format!("expected string condition value for key `{key}`"))
        })?;
        reject_policy_var(s)?;
        check_smt_unicode(s)?;
        let pattern = mk_pat(s.to_string());
        if let StringPattern::Glob { pattern: ref g, .. } = pattern {
            check_glob_bounds(g)?;
        }
        atoms.push(BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Context(key.to_string()),
            pattern,
        }));
    }
    let any_match = BoolExpr::or(atoms);
    let inner = if negated {
        BoolExpr::negate(any_match)
    } else {
        any_match
    };
    Ok(wrap_presence(
        Atom::ContextPresent {
            key: key.to_string(),
        },
        inner,
        if_exists || negated,
    ))
}

fn lower_ip_op(
    key: &str,
    vals: &[Value],
    if_exists: bool,
    negated: bool,
) -> Result<BoolExpr, ParseError> {
    let target = ip_target_if_source_ip(key).unwrap_or_else(|| CidrTarget::ContextIp(key.into()));
    let mut atoms = Vec::with_capacity(vals.len());
    for v in vals {
        let s = v.as_str().ok_or_else(|| {
            ParseError::InvalidSchema(format!("expected CIDR string for IP condition `{key}`"))
        })?;
        reject_policy_var(s)?;
        let cidr = CidrBlock::parse(s)?;
        atoms.push(BoolExpr::Atom(Atom::IpInCidr {
            target: target.clone(),
            cidr,
        }));
    }
    let any_match = BoolExpr::or(atoms);
    let inner = if negated {
        BoolExpr::negate(any_match)
    } else {
        any_match
    };
    Ok(wrap_presence(
        Atom::IpPresent { target },
        inner,
        if_exists || negated,
    ))
}

fn lower_num_op(
    key: &str,
    vals: &[Value],
    if_exists: bool,
    cmp: NumericCmp,
    negated: bool,
) -> Result<BoolExpr, ParseError> {
    let mut atoms = Vec::with_capacity(vals.len());
    for v in vals {
        let n = parse_i64_val(v, key)?;
        atoms.push(BoolExpr::Atom(Atom::IntContextCmp {
            key: key.to_string(),
            cmp,
            rhs: n,
        }));
    }
    let any_match = BoolExpr::or(atoms);
    let inner = if negated {
        BoolExpr::negate(any_match)
    } else {
        any_match
    };
    Ok(wrap_presence(
        Atom::ContextPresent {
            key: key.to_string(),
        },
        inner,
        if_exists || negated,
    ))
}

fn lower_bool_op(key: &str, vals: &[Value], if_exists: bool) -> Result<BoolExpr, ParseError> {
    let mut atoms = Vec::with_capacity(vals.len());
    for v in vals {
        let expected = parse_bool_val(v, key)?;
        atoms.push(BoolExpr::Atom(Atom::BoolContextEq {
            key: key.to_string(),
            expected,
        }));
    }
    Ok(wrap_presence(
        Atom::ContextPresent {
            key: key.to_string(),
        },
        BoolExpr::or(atoms),
        if_exists,
    ))
}

fn parse_bool_val(v: &Value, ctx: &str) -> Result<bool, ParseError> {
    match v {
        Value::Bool(b) => Ok(*b),
        Value::String(s) => match s.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(ParseError::InvalidSchema(format!(
                "invalid boolean value `{s}` for `{ctx}`"
            ))),
        },
        _ => Err(ParseError::InvalidSchema(format!(
            "expected boolean value for `{ctx}`"
        ))),
    }
}

fn parse_i64_val(v: &Value, key: &str) -> Result<i64, ParseError> {
    match v {
        Value::Number(n) => n.as_i64().ok_or_else(|| {
            ParseError::InvalidSchema(format!("expected 64-bit integer for `{key}`, got `{n}`"))
        }),
        Value::String(s) => {
            reject_policy_var(s)?;
            s.trim().parse::<i64>().map_err(|_| {
                ParseError::InvalidSchema(format!("expected 64-bit integer for `{key}`, got `{s}`"))
            })
        }
        _ => Err(ParseError::InvalidSchema(format!(
            "expected integer value for `{key}`"
        ))),
    }
}
