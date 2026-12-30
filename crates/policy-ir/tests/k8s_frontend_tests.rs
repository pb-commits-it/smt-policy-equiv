#[path = "common/ref_oracles.rs"]
mod ref_oracles;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use policy_ir::{
    eval_concrete, parse_k8s_netpol, parse_k8s_rbac, parse_policy, ConcreteRequest, ContextValue,
    Dialect, ParseError,
};

const FIXTURE_ROLE_PROD_READER: &str = include_str!("fixtures/k8s_rbac_role_prod_reader.json");
const FIXTURE_ROLE_SUBRES_EXEC: &str =
    include_str!("fixtures/k8s_rbac_role_subresource_exec_leak.json");
const FIXTURE_CLUSTERROLE_HEALTHZ: &str =
    include_str!("fixtures/k8s_rbac_clusterrole_nonresource_healthz.json");
const FIXTURE_NETPOL_INGRESS_EXCEPT: &str =
    include_str!("fixtures/k8s_netpol_ingress_cidr_except.json");
const FIXTURE_NETPOL_PEER_OR_BUG: &str =
    include_str!("fixtures/k8s_netpol_peer_and_vs_or_bug.json");
const FIXTURE_NETPOL_EGRESS_RANGE: &str =
    include_str!("fixtures/k8s_netpol_egress_port_range.json");

fn rbac_req(
    verb: &str,
    resource: &str,
    api_group: Option<&str>,
    namespace: Option<&str>,
    resource_name: Option<&str>,
) -> ConcreteRequest {
    let mut context = BTreeMap::new();
    if let Some(g) = api_group {
        context.insert(
            "k8s:apigroup".to_string(),
            ContextValue::String(g.to_string()),
        );
    }
    if let Some(ns) = namespace {
        context.insert(
            "k8s:namespace".to_string(),
            ContextValue::String(ns.to_string()),
        );
    }
    if let Some(rn) = resource_name {
        context.insert(
            "k8s:resourcename".to_string(),
            ContextValue::String(rn.to_string()),
        );
    }
    ConcreteRequest {
        action: verb.to_string(),
        resource: resource.to_string(),
        context,
        ..ConcreteRequest::default()
    }
}

#[allow(clippy::too_many_arguments)]
fn netpol_req(
    direction: Option<&str>,
    namespace: Option<&str>,
    pod_labels: &[(&str, &str)],
    peer_pod_labels: &[(&str, &str)],
    peer_ns_labels: &[(&str, &str)],
    source_ip: Option<IpAddr>,
    dst_port: u16,
    proto: u8,
) -> ConcreteRequest {
    let mut context = BTreeMap::new();
    if let Some(d) = direction {
        context.insert(
            "k8s:direction".to_string(),
            ContextValue::String(d.to_string()),
        );
    }
    if let Some(ns) = namespace {
        context.insert(
            "k8s:namespace".to_string(),
            ContextValue::String(ns.to_string()),
        );
    }
    for (k, v) in pod_labels {
        context.insert(
            format!("k8s:pod_label/{k}"),
            ContextValue::String((*v).to_string()),
        );
    }
    for (k, v) in peer_pod_labels {
        context.insert(
            format!("k8s:peer_pod_label/{k}"),
            ContextValue::String((*v).to_string()),
        );
    }
    for (k, v) in peer_ns_labels {
        context.insert(
            format!("k8s:peer_ns_label/{k}"),
            ContextValue::String((*v).to_string()),
        );
    }
    ConcreteRequest {
        source_ip,
        dst_port,
        proto,
        context,
        ..ConcreteRequest::default()
    }
}

#[test]
fn k8s_parse_all_six_live_kubectl_fixtures_and_check_ids() {
    let r1 = parse_policy(Dialect::K8sRbac, FIXTURE_ROLE_PROD_READER).expect("role prod-reader");
    assert_eq!(r1.dialect, Dialect::K8sRbac);
    assert_eq!(r1.statements.len(), 2);
    assert_eq!(r1.statements[0].id, "role/prod/prod-reader/rule_0");
    assert_eq!(r1.statements[1].id, "role/prod/prod-reader/rule_1");

    let r2 = parse_k8s_rbac(FIXTURE_ROLE_SUBRES_EXEC).expect("role exec leak");
    assert_eq!(r2.statements[0].id, "role/prod/prod-debug-exec/rule_0");

    let r3 = parse_k8s_rbac(FIXTURE_CLUSTERROLE_HEALTHZ).expect("clusterrole healthz");
    assert_eq!(
        r3.statements[0].id,
        "clusterrole/probe-health-reader/rule_0"
    );

    let n1 =
        parse_policy(Dialect::K8sNetworkPolicy, FIXTURE_NETPOL_INGRESS_EXCEPT).expect("netpol 1");
    assert_eq!(n1.dialect, Dialect::K8sNetworkPolicy);
    assert_eq!(n1.statements[0].id, "__k8s_netpol_unisolated");
    assert_eq!(
        n1.statements[1].id,
        "netpol/prod/api-ingress-cidr/ingress[0]"
    );

    let n2 = parse_k8s_netpol(FIXTURE_NETPOL_PEER_OR_BUG).expect("netpol 2");
    assert_eq!(n2.statements[1].id, "netpol/prod/db-peer-or-bug/ingress[0]");

    let n3 = parse_k8s_netpol(FIXTURE_NETPOL_EGRESS_RANGE).expect("netpol 3");
    assert_eq!(
        n3.statements[1].id,
        "netpol/prod/worker-egress-range/egress[0]"
    );
}

#[test]
fn k8s_rbac_exact_resource_matches_literal_subresource_star_and_edge_cases() {
    // `"pods/*"` is NOT a wildcard in Kubernetes RBAC — matches ONLY literal `"pods/*"`, never `"pods/exec"`.
    let literal_star_role = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "lit-star", "namespace": "prod"},
        "rules": [
            {"apiGroups": [""], "resources": ["pods/*"], "verbs": ["create"]}
        ]
    }"#;
    let ir_lit = parse_k8s_rbac(literal_star_role).expect("parse pods/*");
    let req_exec = rbac_req("create", "pods/exec", Some(""), Some("prod"), None);
    let req_lit = rbac_req("create", "pods/*", Some(""), Some("prod"), None);
    assert!(!eval_concrete(&ir_lit, &req_exec).allowed);
    assert!(eval_concrete(&ir_lit, &req_lit).allowed);
    assert_eq!(
        eval_concrete(&ir_lit, &req_exec).allowed,
        ref_oracles::ref_eval_k8s_rbac(literal_star_role, &req_exec)
    );
    assert_eq!(
        eval_concrete(&ir_lit, &req_lit).allowed,
        ref_oracles::ref_eval_k8s_rbac(literal_star_role, &req_lit)
    );

    // `"*/exec"` matches `"pods/exec"` and `"deployments/exec"`, NOT `"/exec"` and NOT `"pods"`.
    let subres_star_role = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "subres-star", "namespace": "prod"},
        "rules": [
            {"apiGroups": [""], "resources": ["*/exec"], "verbs": ["create"]}
        ]
    }"#;
    let ir_sub = parse_k8s_rbac(subres_star_role).expect("parse */exec");
    for (res, expected) in [
        ("pods/exec", true),
        ("deployments/exec", true),
        ("/exec", false),
        ("pods", false),
        ("pods/log", false),
    ] {
        let req = rbac_req("create", res, Some(""), Some("prod"), None);
        assert_eq!(eval_concrete(&ir_sub, &req).allowed, expected, "res={res}");
        assert_eq!(
            ref_oracles::ref_eval_k8s_rbac(subres_star_role, &req),
            expected,
            "oracle res={res}"
        );
    }

    // Empty apiGroups / resources / verbs evaluate to False.
    let empty_lists_role = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "empty-lists", "namespace": "prod"},
        "rules": [
            {"apiGroups": [], "resources": ["pods"], "verbs": ["get"]},
            {"apiGroups": [""], "resources": [], "verbs": ["get"]},
            {"apiGroups": [""], "resources": ["pods"], "verbs": []}
        ]
    }"#;
    let ir_empty = parse_k8s_rbac(empty_lists_role).expect("parse empty lists");
    let req_get = rbac_req("get", "pods", Some(""), Some("prod"), None);
    assert!(!eval_concrete(&ir_empty, &req_get).allowed);
    assert!(!ref_oracles::ref_eval_k8s_rbac(empty_lists_role, &req_get));

    // `resourceNames: [""]` matches ONLY exact empty string `""`, NOT unrestricted!
    let empty_name_role = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "empty-rname", "namespace": "prod"},
        "rules": [
            {"apiGroups": [""], "resources": ["secrets"], "resourceNames": [""], "verbs": ["get"]}
        ]
    }"#;
    let ir_rname = parse_k8s_rbac(empty_name_role).expect("parse resourceNames [\"\"]");
    let req_none = rbac_req("get", "secrets", Some(""), Some("prod"), None);
    let req_named = rbac_req("get", "secrets", Some(""), Some("prod"), Some("db-pass"));
    let req_empty_str = rbac_req("get", "secrets", Some(""), Some("prod"), Some(""));
    assert!(!eval_concrete(&ir_rname, &req_none).allowed);
    assert!(!eval_concrete(&ir_rname, &req_named).allowed);
    assert!(eval_concrete(&ir_rname, &req_empty_str).allowed);
    for r in [&req_none, &req_named, &req_empty_str] {
        assert_eq!(
            eval_concrete(&ir_rname, r).allowed,
            ref_oracles::ref_eval_k8s_rbac(empty_name_role, r)
        );
    }

    // `nonResourceURLs: ["/api/**"]` strips all trailing `*` via trim_end_matches('*')
    // and enforces disjointness from resource requests (requires absent k8s:apigroup & k8s:namespace).
    let ir_cr = parse_k8s_rbac(FIXTURE_CLUSTERROLE_HEALTHZ).unwrap();
    let req_api_v1 = rbac_req("get", "/api/v1/nodes", None, None, None);
    let req_api_root = rbac_req("get", "/api/", None, None, None);
    let req_api_no_slash = rbac_req("get", "/api", None, None, None);
    let req_with_group = rbac_req("get", "/healthz", Some(""), None, None);
    let req_with_ns = rbac_req("get", "/healthz", None, Some("prod"), None);
    assert!(eval_concrete(&ir_cr, &req_api_v1).allowed);
    assert!(eval_concrete(&ir_cr, &req_api_root).allowed);
    assert!(!eval_concrete(&ir_cr, &req_api_no_slash).allowed);
    assert!(!eval_concrete(&ir_cr, &req_with_group).allowed);
    assert!(!eval_concrete(&ir_cr, &req_with_ns).allowed);
    for r in [
        &req_api_v1,
        &req_api_root,
        &req_api_no_slash,
        &req_with_group,
        &req_with_ns,
    ] {
        assert_eq!(
            eval_concrete(&ir_cr, r).allowed,
            ref_oracles::ref_eval_k8s_rbac(FIXTURE_CLUSTERROLE_HEALTHZ, r)
        );
    }
}

#[test]
fn k8s_rbac_fail_closed_schema_validation() {
    // List and AdmissionReview rejected with clear InvalidSchema
    let role_list = r#"{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleList","items":[]}"#;
    assert!(matches!(
        parse_k8s_rbac(role_list).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));
    let adm = r#"{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{}}"#;
    assert!(matches!(
        parse_k8s_rbac(adm).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // Role missing namespace
    let role_no_ns = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "bad"},
        "rules": []
    }"#;
    assert!(matches!(
        parse_k8s_rbac(role_no_ns).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // ClusterRole with namespace
    let cr_with_ns = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "bad", "namespace": "prod"},
        "rules": []
    }"#;
    assert!(matches!(
        parse_k8s_rbac(cr_with_ns).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // ClusterRole with aggregationRule
    let cr_agg = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "agg"},
        "aggregationRule": {"clusterRoleSelectors": []},
        "rules": []
    }"#;
    assert!(matches!(
        parse_k8s_rbac(cr_agg).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // nonResourceURLs on Role
    let role_nonres = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "bad", "namespace": "prod"},
        "rules": [{"nonResourceURLs": ["/healthz"], "verbs": ["get"]}]
    }"#;
    assert!(matches!(
        parse_k8s_rbac(role_nonres).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // Mixed nonResourceURLs + resources
    let cr_mixed = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "bad"},
        "rules": [{"apiGroups": [""], "resources": ["pods"], "nonResourceURLs": ["/healthz"], "verbs": ["get"]}]
    }"#;
    assert!(matches!(
        parse_k8s_rbac(cr_mixed).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // resources without apiGroups
    let missing_ag = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "bad", "namespace": "prod"},
        "rules": [{"resources": ["pods"], "verbs": ["get"]}]
    }"#;
    assert!(matches!(
        parse_k8s_rbac(missing_ag).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // Malformed subresource wildcard `*/` and `*/a/b` and `*/e*`
    for bad_res in ["*/", "*/a/b", "*/ex*", "*/ex?"] {
        let doc = format!(
            r#"{{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"Role","metadata":{{"name":"bad","namespace":"prod"}},"rules":[{{"apiGroups":[""],"resources":["{bad_res}"],"verbs":["create"]}}]}}"#
        );
        assert!(
            matches!(
                parse_k8s_rbac(&doc).unwrap_err(),
                ParseError::InvalidSchema(_)
            ),
            "expected InvalidSchema for resource `{bad_res}`"
        );
    }

    // Mid-string `*` in nonResourceURLs
    let bad_url = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "bad"},
        "rules": [{"nonResourceURLs": ["/api/*/healthz"], "verbs": ["get"]}]
    }"#;
    assert!(matches!(
        parse_k8s_rbac(bad_url).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // Typo in semantic rule struct rejected by deny_unknown_fields
    let typo = r#"{
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {"name": "bad", "namespace": "prod"},
        "rules": [{"apiGroups": [""], "resources": ["pods"], "verb": ["get"]}]
    }"#;
    assert!(matches!(
        parse_k8s_rbac(typo).unwrap_err(),
        ParseError::Json(_)
    ));
}

#[test]
fn k8s_netpol_policy_types_defaulting_and_same_namespace_label_unification() {
    let np_omitted_both = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "p1", "namespace": "prod"},
        "spec": {"podSelector": {"matchLabels": {"app": "web"}}}
    }"#;
    let np_empty_egress_omitted_pt = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "p2", "namespace": "prod"},
        "spec": {"podSelector": {"matchLabels": {"app": "web"}}, "egress": []}
    }"#;
    let np_empty_pt_empty_egress = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "p3", "namespace": "prod"},
        "spec": {"podSelector": {"matchLabels": {"app": "web"}}, "policyTypes": [], "egress": []}
    }"#;
    let np_empty_pt_nonempty_egress = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "p4", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "web"}},
            "policyTypes": [],
            "egress": [{"ports": [{"protocol": "TCP", "port": 443}]}]
        }
    }"#;
    let np_explicit_both_empty_egress = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "p5", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "web"}},
            "policyTypes": ["Ingress", "Egress"],
            "egress": []
        }
    }"#;

    let ir1 = parse_k8s_netpol(np_omitted_both).unwrap();
    let ir2 = parse_k8s_netpol(np_empty_egress_omitted_pt).unwrap();
    let ir3 = parse_k8s_netpol(np_empty_pt_empty_egress).unwrap();
    let ir4 = parse_k8s_netpol(np_empty_pt_nonempty_egress).unwrap();
    let ir5 = parse_k8s_netpol(np_explicit_both_empty_egress).unwrap();

    let req_in = netpol_req(
        Some("ingress"),
        Some("prod"),
        &[("app", "web")],
        &[],
        &[],
        None,
        80,
        6,
    );
    let req_eg_80 = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "web")],
        &[],
        &[],
        None,
        80,
        6,
    );
    let req_eg_443 = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "web")],
        &[],
        &[],
        None,
        443,
        6,
    );
    let req_other_pod = netpol_req(
        Some("ingress"),
        Some("prod"),
        &[("app", "other")],
        &[],
        &[],
        None,
        80,
        6,
    );

    // p1, p2, p3: Ingress isolated (denied), Egress NOT isolated (allowed)
    for (raw, ir) in [
        (np_omitted_both, &ir1),
        (np_empty_egress_omitted_pt, &ir2),
        (np_empty_pt_empty_egress, &ir3),
    ] {
        assert!(!eval_concrete(ir, &req_in).allowed);
        assert!(eval_concrete(ir, &req_eg_80).allowed);
        assert!(eval_concrete(ir, &req_other_pod).allowed);
        for r in [&req_in, &req_eg_80, &req_eg_443, &req_other_pod] {
            assert_eq!(
                eval_concrete(ir, r).allowed,
                ref_oracles::ref_eval_k8s_netpol(raw, r)
            );
        }
    }

    // p4: empty policyTypes + non-empty egress -> isolates BOTH Ingress and Egress
    assert!(!eval_concrete(&ir4, &req_in).allowed);
    assert!(!eval_concrete(&ir4, &req_eg_80).allowed);
    assert!(eval_concrete(&ir4, &req_eg_443).allowed);

    // p5: explicit ["Ingress", "Egress"] with empty egress -> denies ALL egress
    assert!(!eval_concrete(&ir5, &req_in).allowed);
    assert!(!eval_concrete(&ir5, &req_eg_80).allowed);
    assert!(!eval_concrete(&ir5, &req_eg_443).allowed);

    // Same-namespace peer label unification: {podSelector} == {podSelector, namespaceSelector: metadata.name=prod}
    let np_implicit_ns = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "a", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "db"}},
            "policyTypes": ["Ingress"],
            "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "api"}}}]}]
        }
    }"#;
    let np_explicit_ns = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "b", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "db"}},
            "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [{
                    "podSelector": {"matchLabels": {"app": "api"}},
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "prod"}}
                }]
            }]
        }
    }"#;
    let ir_imp = parse_k8s_netpol(np_implicit_ns).unwrap();
    let ir_exp = parse_k8s_netpol(np_explicit_ns).unwrap();
    assert_eq!(ir_imp.statements[1].expr, ir_exp.statements[1].expr);

    // Selector-based peers (including empty or purely negative namespaceSelector) only match
    // in-cluster pod peers carrying `kubernetes.io/metadata.name`, never cluster-external endpoints.
    let np_ns_all_pods = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "in-cluster-egress", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"namespaceSelector": {}}]}]
        }
    }"#;
    let np_ns_and_pod_empty = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "in-cluster-ingress", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Ingress"],
            "ingress": [{"from": [{"podSelector": {}, "namespaceSelector": {}}]}]
        }
    }"#;
    let np_ns_notin_only = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "notin-egress", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{
                "to": [{
                    "namespaceSelector": {
                        "matchExpressions": [
                            {"key": "env", "operator": "NotIn", "values": ["restricted"]}
                        ]
                    }
                }]
            }]
        }
    }"#;

    let ir_ns_eg = parse_k8s_netpol(np_ns_all_pods).unwrap();
    let ir_ns_in = parse_k8s_netpol(np_ns_and_pod_empty).unwrap();
    let ir_ns_notin = parse_k8s_netpol(np_ns_notin_only).unwrap();

    let ext_eg = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[],
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        443,
        6,
    );
    let pod_eg = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[("kubernetes.io/metadata.name", "payments")],
        None,
        443,
        6,
    );
    let ext_in = netpol_req(
        Some("ingress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[],
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        443,
        6,
    );
    let pod_in = netpol_req(
        Some("ingress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[("kubernetes.io/metadata.name", "frontend")],
        None,
        443,
        6,
    );

    assert!(!eval_concrete(&ir_ns_eg, &ext_eg).allowed);
    assert!(eval_concrete(&ir_ns_eg, &pod_eg).allowed);
    assert!(!ref_oracles::ref_eval_k8s_netpol(np_ns_all_pods, &ext_eg));
    assert!(ref_oracles::ref_eval_k8s_netpol(np_ns_all_pods, &pod_eg));

    assert!(!eval_concrete(&ir_ns_in, &ext_in).allowed);
    assert!(eval_concrete(&ir_ns_in, &pod_in).allowed);
    assert!(!ref_oracles::ref_eval_k8s_netpol(
        np_ns_and_pod_empty,
        &ext_in
    ));
    assert!(ref_oracles::ref_eval_k8s_netpol(
        np_ns_and_pod_empty,
        &pod_in
    ));

    assert!(!eval_concrete(&ir_ns_notin, &ext_eg).allowed);
    assert!(eval_concrete(&ir_ns_notin, &pod_eg).allowed);
    assert!(!ref_oracles::ref_eval_k8s_netpol(np_ns_notin_only, &ext_eg));
    assert!(ref_oracles::ref_eval_k8s_netpol(np_ns_notin_only, &pod_eg));
}

#[test]
fn k8s_netpol_validate_ip_block_and_fail_closed_checks() {
    // Valid ipBlock where two /25 excepts exhaust /24 (API-valid, unreachable rule)
    let np_valid_exhausted = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "exhausted", "namespace": "prod"},
        "spec": {
            "podSelector": {},
            "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [{
                    "ipBlock": {
                        "cidr": "192.0.2.0/24",
                        "except": ["192.0.2.0/25", "192.0.2.128/25"]
                    }
                }]
            }]
        }
    }"#;
    let ir_ex = parse_k8s_netpol(np_valid_exhausted).expect("API-valid /25+/25 excepts");
    let req_ip = netpol_req(
        Some("ingress"),
        Some("prod"),
        &[],
        &[],
        &[],
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        443,
        6,
    );
    assert!(!eval_concrete(&ir_ex, &req_ip).allowed);

    // Reject except == cidr, disjoint except, supernet except, and IPv4/IPv6 family mismatch (including ::ffff:)
    for (cidr, except) in [
        ("192.0.2.0/24", "192.0.2.0/24"),
        ("192.0.2.0/24", "198.51.100.0/25"),
        ("192.0.2.0/24", "192.0.0.0/16"),
        ("192.0.2.0/24", "::ffff:192.0.2.0/121"),
        ("192.0.2.0/24", "2001:db8::/48"),
        ("2001:db8::/32", "192.0.2.0/24"),
    ] {
        let doc = format!(
            r#"{{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{{"name":"bad","namespace":"prod"}},"spec":{{"podSelector":{{}},"ingress":[{{"from":[{{"ipBlock":{{"cidr":"{cidr}","except":["{except}"]}}}}]}}]}}}}"#
        );
        assert!(
            matches!(
                parse_k8s_netpol(&doc).unwrap_err(),
                ParseError::InvalidSchema(_)
            ),
            "expected InvalidSchema for cidr={cidr} except={except}"
        );
    }

    // Reject List, named port, port 0, endPort without port, endPort < port, unknown protocol,
    // ipBlock + podSelector on same peer, empty peer, invalid matchExpressions operator/values, unknown field
    let bad_docs = [
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicyList","items":[]}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingress":[{"ports":[{"port":"http"}]}]}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingress":[{"ports":[{"port":0}]}]}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingress":[{"ports":[{"endPort":80}]}]}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingress":[{"ports":[{"port":90,"endPort":80}]}]}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingress":[{"ports":[{"protocol":"ICMP","port":80}]}]}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingress":[{"from":[{"ipBlock":{"cidr":"192.0.2.0/24"},"podSelector":{}}]}]}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingress":[{"from":[{}]}]}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{"matchExpressions":[{"key":"a","operator":"In","values":[]}]}}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{"matchExpressions":[{"key":"a","operator":"Exists","values":["x"]}]}}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{"matchExpressions":[{"key":"a","operator":"Gt","values":["1"]}]}}}"#,
        r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"policyTypes":["Bogus"]}}"#,
    ];
    for doc in bad_docs {
        assert!(
            matches!(
                parse_k8s_netpol(doc).unwrap_err(),
                ParseError::InvalidSchema(_)
            ),
            "expected InvalidSchema for {doc}"
        );
    }

    let unknown_field = r#"{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":{"name":"b","namespace":"p"},"spec":{"podSelector":{},"ingres":[]}}"#;
    assert!(matches!(
        parse_k8s_netpol(unknown_field).unwrap_err(),
        ParseError::Json(_)
    ));
}

#[test]
fn k8s_netpol_ip_block_matching_is_strictly_family_scoped() {
    let np_v6_any = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "v6-egress", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": "::/0"}}]}]
        }
    }"#;
    let np_v6_prefix64 = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "v6-p64-egress", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": "::/64"}}]}]
        }
    }"#;
    let np_v4_any = r#"{
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "v4-egress", "namespace": "prod"},
        "spec": {
            "podSelector": {"matchLabels": {"app": "api"}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]
        }
    }"#;

    let ir_v6 = parse_k8s_netpol(np_v6_any).unwrap();
    let ir_v6_64 = parse_k8s_netpol(np_v6_prefix64).unwrap();
    let ir_v4 = parse_k8s_netpol(np_v4_any).unwrap();

    let req_v4 = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[],
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        443,
        6,
    );
    let req_v6 = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[],
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))),
        443,
        6,
    );
    let req_v6_loopback = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[],
        Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        443,
        6,
    );
    let req_no_ip = netpol_req(
        Some("egress"),
        Some("prod"),
        &[("app", "api")],
        &[],
        &[],
        None,
        443,
        6,
    );

    // IPv6 `::/0` matches native IPv6 only — NEVER IPv4 or absent IP
    assert!(!eval_concrete(&ir_v6, &req_v4).allowed);
    assert!(eval_concrete(&ir_v6, &req_v6).allowed);
    assert!(eval_concrete(&ir_v6, &req_v6_loopback).allowed);
    assert!(!eval_concrete(&ir_v6, &req_no_ip).allowed);

    // IPv6 `::/64` (which numerically covers `::ffff:0:0/96`) matches `::1` only — NEVER IPv4
    assert!(!eval_concrete(&ir_v6_64, &req_v4).allowed);
    assert!(!eval_concrete(&ir_v6_64, &req_v6).allowed);
    assert!(eval_concrete(&ir_v6_64, &req_v6_loopback).allowed);

    // IPv4 `0.0.0.0/0` matches IPv4 only — NEVER IPv6
    assert!(eval_concrete(&ir_v4, &req_v4).allowed);
    assert!(!eval_concrete(&ir_v4, &req_v6).allowed);
    assert!(!eval_concrete(&ir_v4, &req_v6_loopback).allowed);
    assert!(!eval_concrete(&ir_v4, &req_no_ip).allowed);

    for (raw, ir) in [
        (np_v6_any, &ir_v6),
        (np_v6_prefix64, &ir_v6_64),
        (np_v4_any, &ir_v4),
    ] {
        for r in [&req_v4, &req_v6, &req_v6_loopback, &req_no_ip] {
            assert_eq!(
                eval_concrete(ir, r).allowed,
                ref_oracles::ref_eval_k8s_netpol(raw, r),
                "family-scoped ipBlock oracle mismatch on req={r:?}"
            );
        }
    }
}

#[test]
fn raw_k8s_oracles_agree_with_ir_across_comprehensive_grids() {
    // RBAC grid across all 3 RBAC fixtures
    let rbac_fixtures = [
        FIXTURE_ROLE_PROD_READER,
        FIXTURE_ROLE_SUBRES_EXEC,
        FIXTURE_CLUSTERROLE_HEALTHZ,
    ];
    let verbs = ["get", "list", "create", "delete"];
    let resources = [
        "pods",
        "pods/log",
        "pods/exec",
        "pods/*",
        "/exec",
        "secrets",
        "deployments",
        "/healthz",
        "/api/v1/pods",
    ];
    let groups = [None, Some(""), Some("apps")];
    let namespaces = [None, Some("prod"), Some("dev")];
    let rnames = [None, Some("app-config-tls"), Some("other")];

    for raw in rbac_fixtures {
        let ir = parse_k8s_rbac(raw).unwrap();
        for &v in &verbs {
            for &r in &resources {
                for &g in &groups {
                    for &ns in &namespaces {
                        for &rn in &rnames {
                            let req = rbac_req(v, r, g, ns, rn);
                            assert_eq!(
                                eval_concrete(&ir, &req).allowed,
                                ref_oracles::ref_eval_k8s_rbac(raw, &req),
                                "RBAC oracle mismatch on req={req:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    // NetworkPolicy grid across all 3 NetworkPolicy fixtures
    let netpol_fixtures = [
        FIXTURE_NETPOL_INGRESS_EXCEPT,
        FIXTURE_NETPOL_PEER_OR_BUG,
        FIXTURE_NETPOL_EGRESS_RANGE,
    ];
    let dirs = [None, Some("ingress"), Some("egress"), Some("other")];
    let nss = [None, Some("prod"), Some("dev")];
    let pod_label_sets: &[&[(&str, &str)]] = &[
        &[],
        &[("app", "payments-api")],
        &[("tier", "db")],
        &[("app", "worker")],
        &[("app", "worker"), ("quarantine", "true")],
    ];
    type LabelSlice<'a> = &'a [(&'a str, &'a str)];
    let peer_combos: &[(LabelSlice<'_>, LabelSlice<'_>)] = &[
        (&[], &[]),
        (
            &[("role", "backend")],
            &[("kubernetes.io/metadata.name", "prod")],
        ),
        (
            &[("role", "backend")],
            &[("kubernetes.io/metadata.name", "dev")],
        ),
        (&[], &[("env", "prod")]),
        (
            &[],
            &[("kubernetes.io/metadata.name", "payments"), ("env", "prod")],
        ),
    ];
    let ips = [
        None,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200))),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))),
    ];
    let port_protos = [(53u16, 17u8), (5432, 6), (8040, 6), (8443, 6), (9000, 6)];

    for raw in netpol_fixtures {
        let ir = parse_k8s_netpol(raw).unwrap();
        for &d in &dirs {
            for &ns in &nss {
                for &pl in pod_label_sets {
                    for &(ppl, pnl) in peer_combos {
                        for &ip in &ips {
                            for &(port, proto) in &port_protos {
                                let req = netpol_req(d, ns, pl, ppl, pnl, ip, port, proto);
                                assert_eq!(
                                    eval_concrete(&ir, &req).allowed,
                                    ref_oracles::ref_eval_k8s_netpol(raw, &req),
                                    "NetworkPolicy oracle mismatch on req={req:?}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
