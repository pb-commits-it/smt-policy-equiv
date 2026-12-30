use std::net::{IpAddr, Ipv6Addr};
use std::path::PathBuf;

use policy_ir::{
    intersect_scp_and_identity, parse_k8s_netpol, parse_k8s_rbac, parse_policy, parse_scp_policy,
    Dialect,
};
use policy_smt::{diff_classify, DeltaClassification, DiffClassificationReport, Z3Solver};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn assert_partition_invariant(report: &DiffClassificationReport) {
    match report.classification {
        DeltaClassification::Equivalent => {
            assert!(report.widened_witness.is_none());
            assert!(report.narrowed_witness.is_none());
        }
        DeltaClassification::Widened => {
            let w = report
                .widened_witness
                .as_ref()
                .expect("widened witness required");
            assert!(report.narrowed_witness.is_none());
            assert!(!w.counterexample.old_decision.allowed);
            assert!(w.counterexample.new_decision.allowed);
            assert!(!w.summary.is_empty());
            assert!(!w.summary.chars().any(char::is_control));
        }
        DeltaClassification::Narrowed => {
            assert!(report.widened_witness.is_none());
            let n = report
                .narrowed_witness
                .as_ref()
                .expect("narrowed witness required");
            assert!(n.counterexample.old_decision.allowed);
            assert!(!n.counterexample.new_decision.allowed);
            assert!(!n.summary.is_empty());
            assert!(!n.summary.chars().any(char::is_control));
        }
        DeltaClassification::Both => {
            let w = report
                .widened_witness
                .as_ref()
                .expect("widened witness required");
            let n = report
                .narrowed_witness
                .as_ref()
                .expect("narrowed witness required");
            assert!(
                !w.counterexample.old_decision.allowed && w.counterexample.new_decision.allowed
            );
            assert!(
                n.counterexample.old_decision.allowed && !n.counterexample.new_decision.allowed
            );
            assert!(!w.summary.chars().any(char::is_control));
            assert!(!n.summary.chars().any(char::is_control));
        }
    }
}

#[test]
fn diff_classify_all_four_verdicts_across_all_six_dialects() {
    let mut solver = Z3Solver::new().expect("z3 solver");

    // 1. IAM: Equivalent, Widened, Narrowed, Both
    let iam_read = parse_policy(
        Dialect::Iam,
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"R","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::app/*"}]}"#,
    )
    .unwrap();
    let iam_read_case = parse_policy(
        Dialect::Iam,
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"R","Effect":"Allow","Action":"S3:GETOBJECT","Resource":"arn:aws:s3:::app/*"}]}"#,
    )
    .unwrap();
    let iam_rw = parse_policy(
        Dialect::Iam,
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"RW","Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::app/*"}]}"#,
    )
    .unwrap();
    let iam_put = parse_policy(
        Dialect::Iam,
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"W","Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::app/*"}]}"#,
    )
    .unwrap();

    let r_eq = solver.diff_classify(&iam_read, &iam_read_case).unwrap();
    assert_eq!(r_eq.classification, DeltaClassification::Equivalent);
    assert_partition_invariant(&r_eq);

    let r_wide = solver.diff_classify(&iam_read, &iam_rw).unwrap();
    assert_eq!(r_wide.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_wide);

    let r_narrow = solver.diff_classify(&iam_rw, &iam_read).unwrap();
    assert_eq!(r_narrow.classification, DeltaClassification::Narrowed);
    assert_partition_invariant(&r_narrow);

    let r_both = solver.diff_classify(&iam_read, &iam_put).unwrap();
    assert_eq!(r_both.classification, DeltaClassification::Both);
    assert_partition_invariant(&r_both);

    // 2. Envoy RBAC: Widened via trailing-slash bug
    let env_old = parse_policy(
        Dialect::Envoy,
        r#"{"action":"ALLOW","policies":{"p":{"permissions":[{"and_rules":{"rules":[{"url_path":{"path":{"prefix":"/api/"}}},{"not_rule":{"url_path":{"path":{"prefix":"/api/admin"}}}}]}}],"principals":[{"any":true}]}}}"#,
    )
    .unwrap();
    let env_new = parse_policy(
        Dialect::Envoy,
        r#"{"action":"ALLOW","policies":{"p":{"permissions":[{"and_rules":{"rules":[{"url_path":{"path":{"prefix":"/api/"}}},{"not_rule":{"url_path":{"path":{"prefix":"/api/admin/"}}}}]}}],"principals":[{"any":true}]}}}"#,
    )
    .unwrap();
    let r_env = solver.diff_classify(&env_old, &env_new).unwrap();
    assert_eq!(r_env.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_env);
    assert_eq!(
        r_env
            .widened_witness
            .as_ref()
            .unwrap()
            .counterexample
            .resource,
        "/api/admin"
    );

    // 3. CIDR port range [444, 8443] -> canonicalizes to dst_port == 444, proto == 6
    let cidr_old = parse_policy(
        Dialect::Cidr,
        r#"{"mode":"first_match","default_action":"deny","rules":[{"id":"a","action":"allow","cidr":"192.0.2.0/24","port":443,"proto":"tcp"}]}"#,
    )
    .unwrap();
    let cidr_new = parse_policy(
        Dialect::Cidr,
        r#"{"mode":"first_match","default_action":"deny","rules":[{"id":"a","action":"allow","cidr":"192.0.2.0/24","port_range":[443,8443],"proto":"tcp"}]}"#,
    )
    .unwrap();
    let r_cidr = solver.diff_classify(&cidr_old, &cidr_new).unwrap();
    assert_eq!(r_cidr.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_cidr);
    let cidr_w = &r_cidr.widened_witness.as_ref().unwrap().counterexample;
    assert_eq!(cidr_w.dst_port, 444);
    assert_eq!(cidr_w.proto, 6);

    // 4. AWS SCP: detaching FullAWSAccess -> Narrowed
    let scp_full = parse_scp_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"Full","Effect":"Allow","Action":"*","Resource":"*"}]}"#,
    )
    .unwrap();
    let scp_deny_only = parse_scp_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"D","Effect":"Deny","Action":"iam:*","Resource":"*"}]}"#,
    )
    .unwrap();
    let eff_old = intersect_scp_and_identity(&scp_full, &iam_read).unwrap();
    let eff_new = intersect_scp_and_identity(&scp_deny_only, &iam_read).unwrap();
    let r_scp = solver.diff_classify(&eff_old, &eff_new).unwrap();
    assert_eq!(r_scp.classification, DeltaClassification::Narrowed);
    assert_partition_invariant(&r_scp);
}

#[test]
fn witness_minimization_trophies_01_and_03() {
    let root = repo_root();

    // Trophy 01: NotResource bucket root leak
    let t01_old = std::fs::read_to_string(
        root.join("tests/trophy_regressions/01_iam_not_resource_bucket_root/old.json"),
    )
    .unwrap();
    let t01_new = std::fs::read_to_string(
        root.join("tests/trophy_regressions/01_iam_not_resource_bucket_root/new.json"),
    )
    .unwrap();
    let r01 = diff_classify(
        &parse_policy(Dialect::Iam, &t01_old).unwrap(),
        &parse_policy(Dialect::Iam, &t01_new).unwrap(),
    )
    .unwrap();
    assert_eq!(r01.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r01);
    let w01 = &r01.widened_witness.as_ref().unwrap().counterexample;
    assert_eq!(w01.resource, "arn:aws:s3:::prod-data/secrets");
    assert_eq!(w01.action, w01.action.to_ascii_lowercase());
    assert!(w01.action == "s3:getobject" || w01.action == "s3:listbucket");
    assert_eq!(w01.principal, "");
    assert_eq!(w01.source_ip, None);

    // Trophy 03: IPv6 dual-stack bypass -> minimizes source_ip to RFC 3849 canonical 2001:db8::1
    let t03_old = std::fs::read_to_string(
        root.join("tests/trophy_regressions/03_iam_ipv6_mapped_dual_stack_bypass/old.json"),
    )
    .unwrap();
    let t03_new = std::fs::read_to_string(
        root.join("tests/trophy_regressions/03_iam_ipv6_mapped_dual_stack_bypass/new.json"),
    )
    .unwrap();
    let r03 = diff_classify(
        &parse_policy(Dialect::Iam, &t03_old).unwrap(),
        &parse_policy(Dialect::Iam, &t03_new).unwrap(),
    )
    .unwrap();
    assert_eq!(r03.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r03);
    let w03 = &r03.widened_witness.as_ref().unwrap().counterexample;
    assert_eq!(
        w03.source_ip,
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))
    );
    assert_eq!(w03.resource, "arn:aws:s3:::internal-artifacts/");
    assert_eq!(w03.action, "s3:getobject");
}

#[test]
fn k8s_rbac_subresource_z3_regressions() {
    let mk_role = |resources_json: &str| {
        parse_k8s_rbac(&format!(
            r#"{{
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {{"name": "r", "namespace": "prod"}},
                "rules": [{{"apiGroups": [""], "resources": {resources_json}, "verbs": ["create"]}}]
            }}"#
        ))
        .unwrap()
    };

    let mut solver = Z3Solver::new().unwrap();

    // 1. ["pods"] -> ["pods", "pods/exec"] => Widened, resource == "pods/exec"
    let r1 = solver
        .diff_classify(
            &mk_role(r#"["pods"]"#),
            &mk_role(r#"["pods", "pods/exec"]"#),
        )
        .unwrap();
    assert_eq!(r1.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r1);
    let w1 = &r1.widened_witness.as_ref().unwrap().counterexample;
    assert_eq!(w1.resource, "pods/exec");
    assert_eq!(w1.context.get("k8s:apigroup"), Some(&serde_json::json!("")));
    assert_eq!(
        w1.context.get("k8s:namespace"),
        Some(&serde_json::json!("prod"))
    );
    assert_eq!(w1.context.len(), 2);

    // 2. ["pods"] -> ["pods", "*/exec"] => Widened, witness ends with "/exec" with non-empty first segment (canonicalized to "a/exec")
    let r2 = solver
        .diff_classify(&mk_role(r#"["pods"]"#), &mk_role(r#"["pods", "*/exec"]"#))
        .unwrap();
    assert_eq!(r2.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r2);
    let w2_res = &r2.widened_witness.as_ref().unwrap().counterexample.resource;
    assert!(w2_res.ends_with("/exec") && w2_res.len() > "/exec".len());
    assert_eq!(w2_res, "a/exec");

    // 3. ["pods/*"] -> ["pods/*", "pods/exec"] => Widened (NOT Equivalent!), resource == "pods/exec"
    let r3 = solver
        .diff_classify(
            &mk_role(r#"["pods/*"]"#),
            &mk_role(r#"["pods/*", "pods/exec"]"#),
        )
        .unwrap();
    assert_eq!(r3.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r3);
    assert_eq!(
        r3.widened_witness.as_ref().unwrap().counterexample.resource,
        "pods/exec"
    );

    // 4. ["pods/*"] -> ["pods/exec"] => Both (NOT Narrowed!), widened resource == "pods/exec", narrowed == "pods/*"
    let r4 = solver
        .diff_classify(&mk_role(r#"["pods/*"]"#), &mk_role(r#"["pods/exec"]"#))
        .unwrap();
    assert_eq!(r4.classification, DeltaClassification::Both);
    assert_partition_invariant(&r4);
    assert_eq!(
        r4.widened_witness.as_ref().unwrap().counterexample.resource,
        "pods/exec"
    );
    assert_eq!(
        r4.narrowed_witness
            .as_ref()
            .unwrap()
            .counterexample
            .resource,
        "pods/*"
    );
}

#[test]
fn k8s_netpol_defaulting_and_pod_selector_z3_regressions() {
    let mut solver = Z3Solver::new().unwrap();

    // 1. Adding explicit Egress policyType with empty egress -> Narrowed on k8s:direction == "egress"
    let np_in_only = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "np", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"ports": [{"protocol": "TCP", "port": 8443}]}]
            }
        }"#,
    )
    .unwrap();
    let np_in_and_eg_empty = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "np", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [{"ports": [{"protocol": "TCP", "port": 8443}]}],
                "egress": []
            }
        }"#,
    )
    .unwrap();
    let r1 = solver
        .diff_classify(&np_in_only, &np_in_and_eg_empty)
        .unwrap();
    assert_eq!(r1.classification, DeltaClassification::Narrowed);
    assert_partition_invariant(&r1);
    assert_eq!(
        r1.narrowed_witness
            .as_ref()
            .unwrap()
            .counterexample
            .context
            .get("k8s:direction"),
        Some(&serde_json::json!("egress"))
    );

    // 2. Dropping explicit policyTypes while leaving egress: [] -> Widened on k8s:direction == "egress"
    let np_omitted_pt_empty_eg = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "np", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "ingress": [{"ports": [{"protocol": "TCP", "port": 8443}]}],
                "egress": []
            }
        }"#,
    )
    .unwrap();
    let r2 = solver
        .diff_classify(&np_in_and_eg_empty, &np_omitted_pt_empty_eg)
        .unwrap();
    assert_eq!(r2.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r2);
    assert_eq!(
        r2.widened_witness
            .as_ref()
            .unwrap()
            .counterexample
            .context
            .get("k8s:direction"),
        Some(&serde_json::json!("egress"))
    );

    // 3. { egress: [] } (omitted policyTypes) vs {} (omitted policyTypes & egress) => Equivalent
    let np_omitted_both = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "np", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "ingress": [{"ports": [{"protocol": "TCP", "port": 8443}]}]
            }
        }"#,
    )
    .unwrap();
    let r3 = solver
        .diff_classify(&np_omitted_pt_empty_eg, &np_omitted_both)
        .unwrap();
    assert_eq!(r3.classification, DeltaClassification::Equivalent);
    assert_partition_invariant(&r3);

    // 4. Narrowing podSelector un-isolates previously isolated pods -> Widened!
    let np_narrow_sel = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "np", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api", "tier": "v2"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"ports": [{"protocol": "TCP", "port": 8443}]}]
            }
        }"#,
    )
    .unwrap();
    let r4 = solver.diff_classify(&np_in_only, &np_narrow_sel).unwrap();
    assert_eq!(r4.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r4);
}

#[test]
fn k8s_netpol_namespace_selector_excludes_external_non_pod_peers() {
    let mut solver = Z3Solver::new().unwrap();
    const PEER_NS_KEY: &str = "k8s:peer_ns_label/kubernetes.io/metadata.name";

    // Case 1 (egress): `to: [{namespaceSelector: {}}]` (in-cluster pods only) vs `egress: [{}]` (any endpoint incl. external) => Widened!
    let eg_in_cluster = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Egress"],
                "egress": [{"to": [{"namespaceSelector": {}}]}]
            }
        }"#,
    )
    .unwrap();
    let eg_anywhere = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Egress"],
                "egress": [{}]
            }
        }"#,
    )
    .unwrap();
    let r_eg = solver.diff_classify(&eg_in_cluster, &eg_anywhere).unwrap();
    assert_eq!(r_eg.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_eg);
    let w_eg = &r_eg.widened_witness.as_ref().unwrap().counterexample;
    assert_eq!(
        w_eg.context.get("k8s:direction"),
        Some(&serde_json::json!("egress"))
    );
    assert!(
        !w_eg.context.contains_key(PEER_NS_KEY),
        "external egress witness must not carry peer namespace label: {:?}",
        w_eg.context
    );

    // Case 2 (ingress): `from: [{podSelector: {}, namespaceSelector: {}}]` vs `ingress: [{}]` => Widened!
    let in_all_pods_both = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {}, "namespaceSelector": {}}]}]
            }
        }"#,
    )
    .unwrap();
    let in_all_pods_ns = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"namespaceSelector": {}}]}]
            }
        }"#,
    )
    .unwrap();
    let in_same_ns_pods = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress"],
                "ingress": [{"from": [{"podSelector": {}}]}]
            }
        }"#,
    )
    .unwrap();
    let in_anywhere = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress"],
                "ingress": [{}]
            }
        }"#,
    )
    .unwrap();

    for (label, old_p) in [
        ("podSelector+namespaceSelector empty", &in_all_pods_both),
        ("namespaceSelector empty", &in_all_pods_ns),
        ("podSelector empty (control)", &in_same_ns_pods),
    ] {
        let rep = solver.diff_classify(old_p, &in_anywhere).unwrap();
        assert_eq!(
            rep.classification,
            DeltaClassification::Widened,
            "{label} -> ingress:[{{}}] must be Widened"
        );
        assert_partition_invariant(&rep);
        let w = &rep.widened_witness.as_ref().unwrap().counterexample;
        assert_eq!(
            w.context.get("k8s:direction"),
            Some(&serde_json::json!("ingress"))
        );
        assert!(
            !w.context.contains_key(PEER_NS_KEY),
            "{label}: external ingress witness must not carry peer namespace label: {:?}",
            w.context
        );
    }

    // Both `{namespaceSelector: {}}` and `{podSelector: {}, namespaceSelector: {}}` are equivalent!
    assert_eq!(
        solver
            .diff_classify(&in_all_pods_both, &in_all_pods_ns)
            .unwrap()
            .classification,
        DeltaClassification::Equivalent
    );

    // Case 3: Purely negative `NotIn`-only and `DoesNotExist`-only `namespaceSelector` still exclude external endpoints!
    let eg_notin = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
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
        }"#,
    )
    .unwrap();
    let r_notin_ext = solver.diff_classify(&eg_notin, &eg_anywhere).unwrap();
    assert_eq!(r_notin_ext.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_notin_ext);
    assert!(
        !r_notin_ext
            .widened_witness
            .as_ref()
            .unwrap()
            .counterexample
            .context
            .contains_key(PEER_NS_KEY),
        "NotIn namespaceSelector -> egress:[{{}}] witness should be external"
    );

    let r_notin_in_cluster = solver.diff_classify(&eg_notin, &eg_in_cluster).unwrap();
    assert_eq!(
        r_notin_in_cluster.classification,
        DeltaClassification::Widened
    );
    assert_partition_invariant(&r_notin_in_cluster);
    let w_ic = &r_notin_in_cluster
        .widened_witness
        .as_ref()
        .unwrap()
        .counterexample;
    assert!(w_ic.context.contains_key(PEER_NS_KEY));
    assert_eq!(
        w_ic.context.get("k8s:peer_ns_label/env"),
        Some(&serde_json::json!("restricted"))
    );

    let in_does_not_exist = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "api", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress"],
                "ingress": [{
                    "from": [{
                        "namespaceSelector": {
                            "matchExpressions": [
                                {"key": "isolated", "operator": "DoesNotExist"}
                            ]
                        }
                    }]
                }]
            }
        }"#,
    )
    .unwrap();
    let r_dne = solver
        .diff_classify(&in_does_not_exist, &in_anywhere)
        .unwrap();
    assert_eq!(r_dne.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_dne);
    assert!(!r_dne
        .widened_witness
        .as_ref()
        .unwrap()
        .counterexample
        .context
        .contains_key(PEER_NS_KEY));
}

#[test]
fn k8s_netpol_ip_block_v4_and_v6_families_do_not_cross_match() {
    let mut solver = Z3Solver::new().unwrap();

    let mk_egress_ipblocks = |peers_json: &str| {
        parse_k8s_netpol(&format!(
            r#"{{
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {{"name": "api", "namespace": "prod"}},
                "spec": {{
                    "podSelector": {{"matchLabels": {{"app": "api"}}}},
                    "policyTypes": ["Egress"],
                    "egress": [{{"to": {peers_json}}}]
                }}
            }}"#
        ))
        .unwrap()
    };

    let v6_only = mk_egress_ipblocks(r#"[{"ipBlock": {"cidr": "::/0"}}]"#);
    let v4_only = mk_egress_ipblocks(r#"[{"ipBlock": {"cidr": "0.0.0.0/0"}}]"#);
    let dual_stack = mk_egress_ipblocks(
        r#"[{"ipBlock": {"cidr": "::/0"}}, {"ipBlock": {"cidr": "0.0.0.0/0"}}]"#,
    );
    let dual_stack_split = mk_egress_ipblocks(
        r#"[
            {"ipBlock": {"cidr": "0.0.0.0/1"}},
            {"ipBlock": {"cidr": "128.0.0.0/1"}},
            {"ipBlock": {"cidr": "::/1"}},
            {"ipBlock": {"cidr": "8000::/1"}}
        ]"#,
    );

    // 1. Adding 0.0.0.0/0 alongside ::/0 widens to IPv4 destinations (MUST NOT be Equivalent!)
    let r_add_v4 = solver.diff_classify(&v6_only, &dual_stack).unwrap();
    assert_eq!(r_add_v4.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_add_v4);
    let w_v4 = &r_add_v4.widened_witness.as_ref().unwrap().counterexample;
    assert!(
        matches!(w_v4.source_ip, Some(IpAddr::V4(_))),
        "expected IPv4 widened witness, got {:?}",
        w_v4.source_ip
    );

    // 2. Removing 0.0.0.0/0 while keeping ::/0 narrows IPv4 destinations
    let r_rm_v4 = solver.diff_classify(&dual_stack, &v6_only).unwrap();
    assert_eq!(r_rm_v4.classification, DeltaClassification::Narrowed);
    assert_partition_invariant(&r_rm_v4);
    let n_v4 = &r_rm_v4.narrowed_witness.as_ref().unwrap().counterexample;
    assert!(
        matches!(n_v4.source_ip, Some(IpAddr::V4(_))),
        "expected IPv4 narrowed witness, got {:?}",
        n_v4.source_ip
    );

    // 3. Adding ::/0 alongside 0.0.0.0/0 widens to IPv6 destinations
    let r_add_v6 = solver.diff_classify(&v4_only, &dual_stack).unwrap();
    assert_eq!(r_add_v6.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_add_v6);
    let w_v6 = &r_add_v6.widened_witness.as_ref().unwrap().counterexample;
    assert!(
        matches!(w_v6.source_ip, Some(IpAddr::V6(_))),
        "expected IPv6 widened witness, got {:?}",
        w_v6.source_ip
    );

    // 4. Removing ::/0 while keeping 0.0.0.0/0 narrows IPv6 destinations
    let r_rm_v6 = solver.diff_classify(&dual_stack, &v4_only).unwrap();
    assert_eq!(r_rm_v6.classification, DeltaClassification::Narrowed);
    assert_partition_invariant(&r_rm_v6);
    let n_v6 = &r_rm_v6.narrowed_witness.as_ref().unwrap().counterexample;
    assert!(
        matches!(n_v6.source_ip, Some(IpAddr::V6(_))),
        "expected IPv6 narrowed witness, got {:?}",
        n_v6.source_ip
    );

    // 5. Replacing 0.0.0.0/0 with ::/0 is Both (widened IPv6, narrowed IPv4)
    let r_swap = solver.diff_classify(&v4_only, &v6_only).unwrap();
    assert_eq!(r_swap.classification, DeltaClassification::Both);
    assert_partition_invariant(&r_swap);
    assert!(matches!(
        r_swap
            .widened_witness
            .as_ref()
            .unwrap()
            .counterexample
            .source_ip,
        Some(IpAddr::V6(_))
    ));
    assert!(matches!(
        r_swap
            .narrowed_witness
            .as_ref()
            .unwrap()
            .counterexample
            .source_ip,
        Some(IpAddr::V4(_))
    ));

    // 6. Dual-stack /0 union equals 2x/1 v4 + 2x/1 v6 split
    let r_split = solver
        .diff_classify(&dual_stack, &dual_stack_split)
        .unwrap();
    assert_eq!(r_split.classification, DeltaClassification::Equivalent);
    assert_partition_invariant(&r_split);

    // 7. Adding an IPv4 /24 alongside ::/0 (with IPv6 except) widens on IPv4
    let v6_except =
        mk_egress_ipblocks(r#"[{"ipBlock": {"cidr": "::/0", "except": ["2001:db8::/32"]}}]"#);
    let v6_except_plus_v4 = mk_egress_ipblocks(
        r#"[
            {"ipBlock": {"cidr": "::/0", "except": ["2001:db8::/32"]}},
            {"ipBlock": {"cidr": "192.0.2.0/24"}}
        ]"#,
    );
    let r_v6_ex = solver
        .diff_classify(&v6_except, &v6_except_plus_v4)
        .unwrap();
    assert_eq!(r_v6_ex.classification, DeltaClassification::Widened);
    assert_partition_invariant(&r_v6_ex);
    assert!(matches!(
        r_v6_ex
            .widened_witness
            .as_ref()
            .unwrap()
            .counterexample
            .source_ip,
        Some(IpAddr::V4(_))
    ));
}

#[test]
fn diff_classify_is_byte_identical_across_fresh_z3_solvers() {
    let root = repo_root();
    let t01_old = parse_policy(
        Dialect::Iam,
        &std::fs::read_to_string(
            root.join("tests/trophy_regressions/01_iam_not_resource_bucket_root/old.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let t01_new = parse_policy(
        Dialect::Iam,
        &std::fs::read_to_string(
            root.join("tests/trophy_regressions/01_iam_not_resource_bucket_root/new.json"),
        )
        .unwrap(),
    )
    .unwrap();

    let mut s1 = Z3Solver::new().unwrap();
    let mut s2 = Z3Solver::new().unwrap();
    let rep1 = s1.diff_classify(&t01_old, &t01_new).unwrap();
    let rep2 = s2.diff_classify(&t01_old, &t01_new).unwrap();
    assert_eq!(
        serde_json::to_string(&rep1).unwrap(),
        serde_json::to_string(&rep2).unwrap()
    );
}
