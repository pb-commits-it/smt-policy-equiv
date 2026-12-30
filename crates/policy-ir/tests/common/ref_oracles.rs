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

fn req_ctx_str<'a>(req: &'a ConcreteRequest, key: &str) -> Option<&'a str> {
    match req.context.get(key) {
        Some(ContextValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn raw_k8s_verbs_match(rule: &Value, action: &str) -> bool {
    let Some(verbs) = rule.get("verbs").and_then(Value::as_array) else {
        return false;
    };
    if verbs.is_empty() {
        return false;
    }
    verbs.iter().any(|v| {
        let s = v.as_str().expect("string verb");
        s == "*" || s == action
    })
}

fn raw_k8s_resource_matches(rule_res: &str, req_res: &str) -> bool {
    if rule_res == "*" {
        return true;
    }
    if let Some(subres) = rule_res.strip_prefix("*/") {
        let suffix = format!("/{subres}");
        return req_res.ends_with(&suffix) && req_res != suffix;
    }
    // Every other string (including `"<res>/*"` such as `"pods/*"`) is an exact literal match.
    req_res == rule_res
}

fn raw_k8s_nonresource_url_matches(rule_url: &str, req_url: &str) -> bool {
    if !rule_url.is_empty() && rule_url.chars().all(|c| c == '*') {
        return true;
    }
    if rule_url.ends_with('*') {
        let prefix = rule_url.trim_end_matches('*');
        return req_url.starts_with(prefix);
    }
    req_url == rule_url
}

/// Pure zero-IR reference evaluator for standalone Kubernetes RBAC `Role` and `ClusterRole` objects.
pub fn ref_eval_k8s_rbac(manifest_json: &str, req: &ConcreteRequest) -> bool {
    let doc: Value = serde_json::from_str(manifest_json).expect("valid K8s RBAC JSON");
    let kind = doc.get("kind").and_then(Value::as_str).expect("RBAC kind");
    let role_ns = doc
        .get("metadata")
        .and_then(|m| m.get("namespace"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let Some(rules) = doc.get("rules").and_then(Value::as_array) else {
        return false;
    };

    for rule in rules {
        if !raw_k8s_verbs_match(rule, &req.action) {
            continue;
        }
        if let Some(non_res) = rule.get("nonResourceURLs").and_then(Value::as_array) {
            if req.context.contains_key("k8s:apigroup") || req.context.contains_key("k8s:namespace")
            {
                continue;
            }
            if non_res
                .iter()
                .any(|u| raw_k8s_nonresource_url_matches(u.as_str().expect("url"), &req.resource))
            {
                return true;
            }
            continue;
        }

        // Resource rule
        if kind == "Role" && req_ctx_str(req, "k8s:namespace") != role_ns {
            continue;
        }
        let Some(req_group) = req_ctx_str(req, "k8s:apigroup") else {
            continue;
        };
        let groups_ok = rule
            .get("apiGroups")
            .and_then(Value::as_array)
            .is_some_and(|gs| {
                !gs.is_empty()
                    && gs.iter().any(|g| {
                        let s = g.as_str().expect("apiGroup");
                        s == "*" || s == req_group
                    })
            });
        if !groups_ok {
            continue;
        }
        let res_ok = rule
            .get("resources")
            .and_then(Value::as_array)
            .is_some_and(|rs| {
                !rs.is_empty()
                    && rs
                        .iter()
                        .any(|r| raw_k8s_resource_matches(r.as_str().expect("res"), &req.resource))
            });
        if !res_ok {
            continue;
        }
        let names_ok = match rule.get("resourceNames").and_then(Value::as_array) {
            None => true,
            Some(ns) if ns.is_empty() => true,
            Some(ns) => req_ctx_str(req, "k8s:resourcename")
                .is_some_and(|actual| ns.iter().any(|n| n.as_str().expect("name") == actual)),
        };
        if names_ok {
            return true;
        }
    }
    false
}

fn raw_k8s_label_selector_matches(
    sel: Option<&Value>,
    prefix: &str,
    req: &ConcreteRequest,
) -> bool {
    let Some(sel_obj) = sel.and_then(Value::as_object) else {
        return true;
    };
    if let Some(ml) = sel_obj.get("matchLabels").and_then(Value::as_object) {
        for (k, v) in ml {
            let ctx_key = format!("{prefix}{k}");
            let expected = v.as_str().expect("label value");
            if req_ctx_str(req, &ctx_key) != Some(expected) {
                return false;
            }
        }
    }
    if let Some(exprs) = sel_obj.get("matchExpressions").and_then(Value::as_array) {
        for expr in exprs {
            let raw_key = expr.get("key").and_then(Value::as_str).expect("key");
            let ctx_key = format!("{prefix}{raw_key}");
            let op = expr
                .get("operator")
                .and_then(Value::as_str)
                .expect("operator");
            let vals: Vec<&str> = expr
                .get("values")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().map(|v| v.as_str().expect("val")).collect())
                .unwrap_or_default();
            let ok = match op {
                "In" => req_ctx_str(req, &ctx_key).is_some_and(|actual| vals.contains(&actual)),
                "NotIn" => match req_ctx_str(req, &ctx_key) {
                    None => true,
                    Some(actual) => !vals.contains(&actual),
                },
                "Exists" => req.context.contains_key(&ctx_key),
                "DoesNotExist" => !req.context.contains_key(&ctx_key),
                other => panic!("unexpected label selector operator `{other}`"),
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

fn raw_k8s_netpol_ports_match(rule: &Value, req: &ConcreteRequest) -> bool {
    let Some(ports) = rule.get("ports").and_then(Value::as_array) else {
        return true;
    };
    if ports.is_empty() {
        return true;
    }
    ports.iter().any(|p| {
        let proto = match p.get("protocol").and_then(Value::as_str).unwrap_or("TCP") {
            "TCP" => 6u8,
            "UDP" => 17u8,
            "SCTP" => 132u8,
            other => panic!("unexpected protocol `{other}`"),
        };
        if req.proto != proto {
            return false;
        }
        match p.get("port").and_then(Value::as_u64) {
            None => true,
            Some(min_u64) => {
                let min = min_u64 as u16;
                let max = p
                    .get("endPort")
                    .and_then(Value::as_u64)
                    .map(|v| v as u16)
                    .unwrap_or(min);
                req.dst_port >= min && req.dst_port <= max
            }
        }
    })
}

fn raw_ip_is_v4_family(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => true,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
    }
}

fn raw_k8s_netpol_cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let trimmed = cidr.trim();
    let addr_s = trimmed.split_once('/').map(|(a, _)| a).unwrap_or(trimmed);
    let net_ip: IpAddr = addr_s.parse().expect("valid test CIDR IP");
    let cidr_is_v4 = matches!(net_ip, IpAddr::V4(_));
    if cidr_is_v4 != raw_ip_is_v4_family(ip) {
        return false;
    }
    raw_cidr_contains(trimmed, ip)
}

fn raw_k8s_netpol_peers_match(
    rule: &Value,
    peer_field: &str,
    policy_ns: &str,
    req: &ConcreteRequest,
) -> bool {
    let Some(peers) = rule.get(peer_field).and_then(Value::as_array) else {
        return true;
    };
    if peers.is_empty() {
        return true;
    }
    peers.iter().any(|peer| {
        if let Some(ip_block) = peer.get("ipBlock").and_then(Value::as_object) {
            let Some(ip) = req.source_ip else {
                return false;
            };
            let cidr = ip_block.get("cidr").and_then(Value::as_str).expect("cidr");
            if !raw_k8s_netpol_cidr_contains(cidr, ip) {
                return false;
            }
            if let Some(excepts) = ip_block.get("except").and_then(Value::as_array) {
                if excepts
                    .iter()
                    .any(|ex| raw_k8s_netpol_cidr_contains(ex.as_str().expect("except cidr"), ip))
                {
                    return false;
                }
            }
            return true;
        }
        let ps = peer.get("podSelector").filter(|v| !v.is_null());
        let nss = peer.get("namespaceSelector").filter(|v| !v.is_null());
        match (ps, nss) {
            (Some(ps_val), None) => {
                req_ctx_str(req, "k8s:peer_ns_label/kubernetes.io/metadata.name") == Some(policy_ns)
                    && raw_k8s_label_selector_matches(Some(ps_val), "k8s:peer_pod_label/", req)
            }
            (None, Some(nss_val)) => {
                req.context
                    .contains_key("k8s:peer_ns_label/kubernetes.io/metadata.name")
                    && raw_k8s_label_selector_matches(Some(nss_val), "k8s:peer_ns_label/", req)
            }
            (Some(ps_val), Some(nss_val)) => {
                req.context
                    .contains_key("k8s:peer_ns_label/kubernetes.io/metadata.name")
                    && raw_k8s_label_selector_matches(Some(nss_val), "k8s:peer_ns_label/", req)
                    && raw_k8s_label_selector_matches(Some(ps_val), "k8s:peer_pod_label/", req)
            }
            (None, None) => false,
        }
    })
}

/// Pure zero-IR reference evaluator for standalone Kubernetes `NetworkPolicy` objects.
pub fn ref_eval_k8s_netpol(manifest_json: &str, req: &ConcreteRequest) -> bool {
    let doc: Value = serde_json::from_str(manifest_json).expect("valid K8s NetworkPolicy JSON");
    let ns = doc
        .get("metadata")
        .and_then(|m| m.get("namespace"))
        .and_then(Value::as_str)
        .expect("NetworkPolicy namespace");
    let spec = doc.get("spec").expect("NetworkPolicy spec");

    let Some(dir) = req_ctx_str(req, "k8s:direction") else {
        return false;
    };
    if dir != "ingress" && dir != "egress" {
        return false;
    }

    let target_pod = req_ctx_str(req, "k8s:namespace") == Some(ns)
        && raw_k8s_label_selector_matches(spec.get("podSelector"), "k8s:pod_label/", req);

    let (iso_in, iso_eg) = match spec.get("policyTypes").and_then(Value::as_array) {
        None => (
            true,
            spec.get("egress")
                .and_then(Value::as_array)
                .is_some_and(|e| !e.is_empty()),
        ),
        Some(pts) if pts.is_empty() => (
            true,
            spec.get("egress")
                .and_then(Value::as_array)
                .is_some_and(|e| !e.is_empty()),
        ),
        Some(pts) => (
            pts.iter().any(|v| v.as_str() == Some("Ingress")),
            pts.iter().any(|v| v.as_str() == Some("Egress")),
        ),
    };

    let isolated = target_pod && ((dir == "ingress" && iso_in) || (dir == "egress" && iso_eg));
    if !isolated {
        return true;
    }

    let (rules_field, peer_field) = if dir == "ingress" {
        ("ingress", "from")
    } else {
        ("egress", "to")
    };
    let Some(rules) = spec.get(rules_field).and_then(Value::as_array) else {
        return false;
    };
    rules.iter().any(|rule| {
        raw_k8s_netpol_ports_match(rule, req)
            && raw_k8s_netpol_peers_match(rule, peer_field, ns, req)
    })
}
