//! Independent zero-IR, zero-SMT raw-manifest reference evaluators for test cross-checking.
//!
//! Implemented directly from documented AWS Organizations SCP, AWS IAM, and Kubernetes
//! RBAC / NetworkPolicy semantics without invoking `policy_ir` parsers or `eval_concrete`.

#![allow(dead_code)]

use std::net::IpAddr;

use policy_ir::{ConcreteRequest, ContextValue};
use serde_json::Value;

fn raw_wildcard_match(pattern: &str, text: &str, case_sensitive: bool) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    let eq = |a: char, b: char| -> bool {
        if case_sensitive {
            a == b
        } else {
            a.eq_ignore_ascii_case(&b)
        }
    };

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || (p[pi] != '*' && eq(p[pi], t[ti]))) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn raw_ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn raw_cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let trimmed = cidr.trim();
    let (addr_s, prefix_opt) = match trimmed.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (trimmed, None),
    };
    let net_ip: IpAddr = addr_s.parse().expect("valid test CIDR IP");
    let (net_bits, canon_prefix) = match net_ip {
        IpAddr::V4(v4) => {
            let p: u8 = prefix_opt.map(|s| s.parse().unwrap()).unwrap_or(32);
            (u128::from(v4.to_ipv6_mapped()), 96 + p)
        }
        IpAddr::V6(v6) => {
            let p: u8 = prefix_opt.map(|s| s.parse().unwrap()).unwrap_or(128);
            (u128::from(v6), p)
        }
    };
    let mask = match canon_prefix {
        0 => 0u128,
        128 => u128::MAX,
        p => u128::MAX << (128 - p),
    };
    (raw_ip_to_u128(ip) & mask) == (net_bits & mask)
}

fn value_as_list(val: &Value) -> Vec<&Value> {
    match val {
        Value::Array(arr) => arr.iter().collect(),
        other => vec![other],
    }
}

fn raw_eval_iam_principal(stmt: &Value, req: &ConcreteRequest) -> bool {
    let eval_p = |p: &Value| -> bool {
        if let Some(s) = p.as_str() {
            return s == "*";
        }
        if let Some(map) = p.as_object() {
            for (kind, raw_vals) in map {
                let prefix = match kind.as_str() {
                    "AWS" => "",
                    "Service" => "service:",
                    "Federated" => "federated:",
                    "CanonicalUser" => "canonical:",
                    _ => return false,
                };
                for v in value_as_list(raw_vals) {
                    let s = v.as_str().expect("string principal");
                    if s == "*" || req.principal == format!("{prefix}{s}") {
                        return true;
                    }
                }
            }
        }
        false
    };
    if let Some(p) = stmt.get("Principal") {
        eval_p(p)
    } else if let Some(np) = stmt.get("NotPrincipal") {
        !eval_p(np)
    } else {
        true
    }
}

fn raw_eval_iam_str_clause(
    stmt: &Value,
    pos_key: &str,
    neg_key: &str,
    req_val: &str,
    case_sensitive: bool,
) -> bool {
    if let Some(pos) = stmt.get(pos_key) {
        value_as_list(pos)
            .into_iter()
            .any(|v| raw_wildcard_match(v.as_str().expect("string"), req_val, case_sensitive))
    } else if let Some(neg) = stmt.get(neg_key) {
        !value_as_list(neg)
            .into_iter()
            .any(|v| raw_wildcard_match(v.as_str().expect("string"), req_val, case_sensitive))
    } else {
        false
    }
}

fn raw_parse_bool(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) if s == "true" => true,
        Value::String(s) if s == "false" => false,
        other => panic!("unexpected bool condition value {other:?}"),
    }
}

fn raw_parse_i64(v: &Value) -> i64 {
    match v {
        Value::Number(n) => n.as_i64().expect("i64"),
        Value::String(s) => s.trim().parse::<i64>().expect("i64 string"),
        other => panic!("unexpected int condition value {other:?}"),
    }
}

fn raw_eval_iam_condition(cond: &Value, req: &ConcreteRequest) -> bool {
    let ops = cond.as_object().expect("Condition object");
    for (op, keys_val) in ops {
        let key_map = keys_val.as_object().expect("operator map");
        for (raw_key, raw_vals) in key_map {
            let key = raw_key.to_ascii_lowercase();
            let vals = value_as_list(raw_vals);
            if op == "Null" {
                let is_present = if key == "aws:sourceip" {
                    req.source_ip.is_some()
                } else {
                    req.context.contains_key(&key)
                };
                let ok = vals.iter().any(|v| raw_parse_bool(v) != is_present);
                if !ok {
                    return false;
                }
                continue;
            }
            let (base_op, if_exists) = match op.strip_suffix("IfExists") {
                Some(b) => (b, true),
                None => (op.as_str(), false),
            };
            let matched = match base_op {
                "StringEquals"
                | "StringNotEquals"
                | "StringEqualsIgnoreCase"
                | "StringNotEqualsIgnoreCase"
                | "StringLike"
                | "StringNotLike"
                | "ArnLike"
                | "ArnNotLike"
                | "ArnEquals"
                | "ArnNotEquals" => {
                    let negated = base_op.contains("Not");
                    let case_sensitive = !base_op.ends_with("IgnoreCase");
                    let is_glob = base_op.ends_with("Like") || base_op.starts_with("Arn");
                    match req.context.get(&key) {
                        None => if_exists || negated,
                        Some(ContextValue::String(actual)) => {
                            let any_pos = vals.iter().any(|v| {
                                let pat = v.as_str().expect("string cond value");
                                if is_glob {
                                    raw_wildcard_match(pat, actual, case_sensitive)
                                } else if case_sensitive {
                                    actual == pat
                                } else {
                                    actual.eq_ignore_ascii_case(pat)
                                }
                            });
                            if negated {
                                !any_pos
                            } else {
                                any_pos
                            }
                        }
                        Some(_) => false,
                    }
                }
                "IpAddress" | "NotIpAddress" => {
                    let negated = base_op == "NotIpAddress";
                    let ip_opt = if key == "aws:sourceip" {
                        req.source_ip
                    } else {
                        match req.context.get(&key) {
                            Some(ContextValue::Ip(ip)) => Some(*ip),
                            _ => None,
                        }
                    };
                    match ip_opt {
                        None => if_exists || negated,
                        Some(actual) => {
                            let any_pos = vals
                                .iter()
                                .any(|v| raw_cidr_contains(v.as_str().expect("cidr str"), actual));
                            if negated {
                                !any_pos
                            } else {
                                any_pos
                            }
                        }
                    }
                }
                "NumericEquals"
                | "NumericNotEquals"
                | "NumericLessThan"
                | "NumericLessThanEquals"
                | "NumericGreaterThan"
                | "NumericGreaterThanEquals" => {
                    let negated = base_op == "NumericNotEquals";
                    match req.context.get(&key) {
                        None => if_exists || negated,
                        Some(ContextValue::Int(actual)) => {
                            let any_pos = vals.iter().any(|v| {
                                let rhs = raw_parse_i64(v);
                                match base_op {
                                    "NumericEquals" | "NumericNotEquals" => *actual == rhs,
                                    "NumericLessThan" => *actual < rhs,
                                    "NumericLessThanEquals" => *actual <= rhs,
                                    "NumericGreaterThan" => *actual > rhs,
                                    "NumericGreaterThanEquals" => *actual >= rhs,
                                    _ => unreachable!(),
                                }
                            });
                            if negated {
                                !any_pos
                            } else {
                                any_pos
                            }
                        }
                        Some(_) => false,
                    }
                }
                "Bool" => match req.context.get(&key) {
                    None => if_exists,
                    Some(ContextValue::Bool(actual)) => {
                        vals.iter().any(|v| *actual == raw_parse_bool(v))
                    }
                    Some(_) => false,
                },
                other => panic!("unsupported test condition operator `{other}`"),
            };
            if !matched {
                return false;
            }
        }
    }
    true
}

fn raw_eval_iam_doc(doc: &Value, req: &ConcreteRequest) -> (bool, bool) {
    let mut allowed = false;
    let mut denied = false;
    for stmt in value_as_list(doc.get("Statement").expect("Statement")) {
        let p_ok = raw_eval_iam_principal(stmt, req);
        let a_ok = raw_eval_iam_str_clause(stmt, "Action", "NotAction", &req.action, false);
        let r_ok = raw_eval_iam_str_clause(stmt, "Resource", "NotResource", &req.resource, true);
        let c_ok = match stmt.get("Condition") {
            Some(c) => raw_eval_iam_condition(c, req),
            None => true,
        };
        if p_ok && a_ok && r_ok && c_ok {
            match stmt.get("Effect").and_then(Value::as_str) {
                Some("Allow") => allowed = true,
                Some("Deny") => denied = true,
                other => panic!("invalid Effect {other:?}"),
            }
        }
    }
    (allowed, denied)
}

/// Pure zero-IR reference evaluator for AWS Organizations multi-layer SCP + Identity effective access.
///
/// Effective access for a member-account principal is allowed iff:
/// - Every OU hierarchy layer has at least one attached SCP with a matching Allow and zero matching Denies, AND
/// - The identity policy has at least one matching Allow and zero matching Denies.
pub fn ref_eval_aws_scp(
    scp_layers_json: &[&[&str]],
    identity_json: &str,
    req: &ConcreteRequest,
) -> bool {
    assert!(!scp_layers_json.is_empty());
    for layer in scp_layers_json {
        assert!(!layer.is_empty());
        let mut layer_allow = false;
        let mut layer_deny = false;
        for raw_scp in *layer {
            let doc: Value = serde_json::from_str(raw_scp).expect("valid SCP JSON");
            let (a, d) = raw_eval_iam_doc(&doc, req);
            layer_allow |= a;
            layer_deny |= d;
        }
        if !layer_allow || layer_deny {
            return false;
        }
    }
    let id_doc: Value = serde_json::from_str(identity_json).expect("valid identity JSON");
    let (id_allow, id_deny) = raw_eval_iam_doc(&id_doc, req);
    id_allow && !id_deny
}
