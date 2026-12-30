use std::collections::BTreeSet;

use policy_ir::{
    intersect_scp_and_identity, parse_k8s_netpol, parse_k8s_rbac, parse_policy, parse_scp_policy,
    Dialect, PolicyIr,
};
use policy_smt::{
    audit_policy, audit_to_sarif, detect_shadowed_rules, diff_classify, diff_classify_to_sarif,
    diff_policies, diff_to_sarif, shadow_report_to_sarif, AuditFindingKind, DiffVerdict,
    ShadowKind, ShadowReport, Z3Solver,
};

fn prune_indices(policy: &PolicyIr, drop: &BTreeSet<usize>) -> PolicyIr {
    let statements = policy
        .statements
        .iter()
        .enumerate()
        .filter(|(idx, _)| !drop.contains(idx))
        .map(|(_, s)| s.clone())
        .collect();
    PolicyIr {
        dialect: policy.dialect,
        semantics: policy.semantics,
        statements,
    }
}

/// Verify BOTH equivalence-preserving pruning theorems via Z3:
/// 1. Joint pruning: removing every reported `statement_index` together preserves exact equivalence.
/// 2. Single-rule deletion safety: removing ANY single reported `statement_index` on its own preserves equivalence.
fn assert_joint_and_single_pruning_equivalence(
    solver: &mut Z3Solver,
    policy: &PolicyIr,
    report: &ShadowReport,
) {
    assert_eq!(report.total_statements, policy.statements.len());
    assert_eq!(report.dead_count, report.diagnostics.len());

    // 1. Joint pruning by statement_index
    let all_dead: BTreeSet<usize> = report
        .diagnostics
        .iter()
        .map(|d| d.statement_index)
        .collect();
    assert_eq!(
        all_dead.len(),
        report.diagnostics.len(),
        "each statement_index may be reported at most once"
    );
    let jointly_pruned = prune_indices(policy, &all_dead);
    assert_eq!(
        solver.diff_policies(policy, &jointly_pruned).unwrap(),
        DiffVerdict::Equivalent,
        "joint pruning violated equivalence for diagnostics={:?}",
        report.diagnostics
    );

    // 2. Single-rule deletion safety for every individual finding
    for diag in &report.diagnostics {
        let mut single = BTreeSet::new();
        single.insert(diag.statement_index);
        let single_pruned = prune_indices(policy, &single);
        assert_eq!(
            solver.diff_policies(policy, &single_pruned).unwrap(),
            DiffVerdict::Equivalent,
            "single-rule deletion of index {} ({}, {:?}) violated equivalence!",
            diag.statement_index,
            diag.statement_id,
            diag.kind
        );
    }
}

#[test]
fn explicit_deny_single_and_multi_cover_subsumption_duplicates_and_redundant_deny() {
    let mut solver = Z3Solver::new().unwrap();

    // Multi-deny (/25 + /25 covering /24), duplicate Sids (index 1 subsumed by index 0),
    // broader deny subsuming narrower deny, and POL105 deny with no allow overlap.
    let iam = parse_policy(
        Dialect::Iam,
        r#"{
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "DupAllow",
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::app/*"
                },
                {
                    "Sid": "DupAllow",
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::app/*"
                },
                {
                    "Sid": "AllowNet24",
                    "Effect": "Allow",
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::net/*",
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}
                },
                {
                    "Sid": "DenyLower25",
                    "Effect": "Deny",
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::net/*",
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.0/25"}}
                },
                {
                    "Sid": "DenyUpper25",
                    "Effect": "Deny",
                    "Action": "s3:PutObject",
                    "Resource": "arn:aws:s3:::net/*",
                    "Condition": {"IpAddress": {"aws:SourceIp": "192.0.2.128/25"}}
                },
                {
                    "Sid": "BroadDenyApp",
                    "Effect": "Deny",
                    "Action": "s3:*",
                    "Resource": "arn:aws:s3:::app/secret/*"
                },
                {
                    "Sid": "NarrowDenyApp",
                    "Effect": "Deny",
                    "Action": "s3:GetObject",
                    "Resource": "arn:aws:s3:::app/secret/keys/*"
                },
                {
                    "Sid": "DenyUnrelatedEc2",
                    "Effect": "Deny",
                    "Action": "ec2:TerminateInstances",
                    "Resource": "*"
                }
            ]
        }"#,
    )
    .unwrap();

    let rep = solver.detect_shadowed_rules(&iam).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &iam, &rep);

    // Duplicate Sid: ONLY index 1 flagged POL104, NOT index 0!
    assert!(!rep.diagnostics.iter().any(|d| d.statement_index == 0));
    let dup = rep
        .diagnostics
        .iter()
        .find(|d| d.statement_index == 1)
        .expect("index 1 duplicate allow flagged");
    assert_eq!(dup.kind, ShadowKind::RedundantSubsumedRule);
    assert_eq!(dup.sarif_rule_id, "POL104");
    assert_eq!(dup.shadowed_by, vec!["DupAllow"]);

    // Multi-deny cover: AllowNet24 shadowed by BOTH DenyLower25 and DenyUpper25!
    let net24 = rep
        .diagnostics
        .iter()
        .find(|d| d.statement_id == "AllowNet24")
        .expect("AllowNet24 flagged");
    assert_eq!(net24.kind, ShadowKind::ShadowedByExplicitDeny);
    assert_eq!(net24.sarif_rule_id, "POL102");
    assert_eq!(net24.shadowed_by, vec!["DenyLower25", "DenyUpper25"]);
    assert!(!net24.attribution_truncated);

    // NarrowDenyApp subsumed by BroadDenyApp (POL104)
    let narrow_d = rep
        .diagnostics
        .iter()
        .find(|d| d.statement_id == "NarrowDenyApp")
        .expect("NarrowDenyApp flagged");
    assert_eq!(narrow_d.kind, ShadowKind::RedundantSubsumedRule);
    assert_eq!(narrow_d.sarif_rule_id, "POL104");
    assert_eq!(narrow_d.shadowed_by, vec!["BroadDenyApp"]);

    // DenyUnrelatedEc2 never intersects any Allow (POL105)
    let unrel = rep
        .diagnostics
        .iter()
        .find(|d| d.statement_id == "DenyUnrelatedEc2")
        .expect("DenyUnrelatedEc2 flagged");
    assert_eq!(unrel.kind, ShadowKind::RedundantDenyNoAllow);
    assert_eq!(unrel.sarif_rule_id, "POL105");
}

#[test]
fn single_rule_deletion_safety_counterexamples_for_iam_and_cidr_first_match() {
    let mut solver = Z3Solver::new().unwrap();

    // Counterexample 1 (IAM ExplicitDenyOverrides):
    //   Allow s3:* on data/*
    //   Deny  s3:* on data/secret/*
    //   Deny  s3:* on data/*
    // Allow is POL102 (covered by broad deny). Broad deny MUST NOT be flagged POL104,
    // because deleting only the broad deny would open data/* outside data/secret/*!
    let iam_ce = parse_policy(
        Dialect::Iam,
        r#"{
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "AllowData", "Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::data/*"},
                {"Sid": "DenySecret", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::data/secret/*"},
                {"Sid": "DenyData", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::data/*"}
            ]
        }"#,
    )
    .unwrap();
    let iam_rep = solver.detect_shadowed_rules(&iam_ce).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &iam_ce, &iam_rep);
    assert!(iam_rep
        .diagnostics
        .iter()
        .any(|d| d.statement_id == "AllowData" && d.kind == ShadowKind::ShadowedByExplicitDeny));
    assert!(
        !iam_rep
            .diagnostics
            .iter()
            .any(|d| d.statement_id == "DenyData"),
        "broad DenyData must NOT be flagged redundant while AllowData exists: {:?}",
        iam_rep.diagnostics
    );
    // And AllowData's shadowed_by must reference surviving DenyData!
    let allow_diag = iam_rep
        .diagnostics
        .iter()
        .find(|d| d.statement_id == "AllowData")
        .unwrap();
    assert_eq!(allow_diag.shadowed_by, vec!["DenyData"]);

    // Counterexample 2 (CIDR FirstMatch with default deny):
    //   deny  192.0.2.0/24
    //   allow 192.0.2.5/32 tcp/22
    // Allow is POL103 (shadowed by deny). Deny MUST NOT be flagged POL106,
    // because deleting only the deny opens 192.0.2.5 on tcp/22!
    let cidr_ce = parse_policy(
        Dialect::Cidr,
        r#"{
            "mode": "first_match",
            "default_action": "deny",
            "rules": [
                {"id": "deny-net", "action": "deny", "cidr": "192.0.2.0/24"},
                {"id": "allow-ssh", "action": "allow", "cidr": "192.0.2.5/32", "port": 22, "proto": "tcp"}
            ]
        }"#,
    )
    .unwrap();
    let cidr_rep = solver.detect_shadowed_rules(&cidr_ce).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &cidr_ce, &cidr_rep);
    assert!(cidr_rep
        .diagnostics
        .iter()
        .any(|d| d.statement_id == "allow-ssh" && d.kind == ShadowKind::ShadowedByEarlierRule));
    assert!(
        !cidr_rep
            .diagnostics
            .iter()
            .any(|d| d.statement_id == "deny-net"),
        "deny-net must NOT be flagged POL106 because removing it alone exposes allow-ssh: {:?}",
        cidr_rep.diagnostics
    );

    // Positive POL106 case: trailing deny under default_action=deny with no later allow IS safely POL106!
    let cidr_pol106 = parse_policy(
        Dialect::Cidr,
        r#"{
            "mode": "first_match",
            "default_action": "deny",
            "rules": [
                {"id": "allow-web", "action": "allow", "cidr": "192.0.2.0/24", "port": 443, "proto": "tcp"},
                {"id": "shadowed-host", "action": "deny", "cidr": "192.0.2.5/32", "port": 443, "proto": "tcp"},
                {"id": "redundant-deny-default", "action": "deny", "cidr": "198.51.100.0/24", "port": 80, "proto": "tcp"}
            ]
        }"#,
    )
    .unwrap();
    let rep106 = solver.detect_shadowed_rules(&cidr_pol106).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &cidr_pol106, &rep106);
    assert!(rep106
        .diagnostics
        .iter()
        .any(|d| d.statement_id == "shadowed-host"
            && d.kind == ShadowKind::ShadowedByEarlierRule
            && d.shadowed_by == vec!["allow-web"]));
    assert!(rep106
        .diagnostics
        .iter()
        .any(|d| d.statement_id == "redundant-deny-default"
            && d.kind == ShadowKind::RedundantWithDefault
            && d.sarif_rule_id == "POL106"));
}

#[test]
fn scp_and_k8s_shadowed_and_unreachable_diagnostics_with_pruning_proofs() {
    let mut solver = Z3Solver::new().unwrap();

    // 1. AWS SCP: identity Allow shadowed by scp[0][0]:DenyS3 (POL102)
    let scp_block = parse_scp_policy(
        r#"{
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "Full", "Effect": "Allow", "Action": "*", "Resource": "*"},
                {"Sid": "DenyS3", "Effect": "Deny", "Action": "s3:*", "Resource": "*"}
            ]
        }"#,
    )
    .unwrap();
    let id_s3 = parse_policy(
        Dialect::Iam,
        r#"{
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "ReadS3", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::prod/*"},
                {"Sid": "ReadEc2", "Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}
            ]
        }"#,
    )
    .unwrap();
    let eff_block = intersect_scp_and_identity(&scp_block, &id_s3).unwrap();
    let rep_scp_block = solver.detect_shadowed_rules(&eff_block).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &eff_block, &rep_scp_block);
    let dead_s3 = rep_scp_block
        .diagnostics
        .iter()
        .find(|d| d.statement_id == "identity:ReadS3")
        .expect("identity:ReadS3 shadowed");
    assert_eq!(dead_s3.kind, ShadowKind::ShadowedByExplicitDeny);
    assert_eq!(dead_s3.shadowed_by, vec!["scp[0][0]:DenyS3"]);

    // 2. AWS SCP: deny-only SCP makes every identity Allow Unreachable (POL101)
    let scp_deny_only = parse_scp_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"D","Effect":"Deny","Action":"iam:*","Resource":"*"}]}"#,
    )
    .unwrap();
    let eff_unreach = intersect_scp_and_identity(&scp_deny_only, &id_s3).unwrap();
    let rep_unreach = solver.detect_shadowed_rules(&eff_unreach).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &eff_unreach, &rep_unreach);
    assert!(rep_unreach
        .diagnostics
        .iter()
        .any(|d| d.statement_id == "identity:ReadS3" && d.kind == ShadowKind::Unreachable));
    assert!(rep_unreach
        .diagnostics
        .iter()
        .any(|d| d.statement_id == "identity:ReadEc2" && d.kind == ShadowKind::Unreachable));

    // 3. K8s RBAC: narrower rule subsumed by broader rule (POL104)
    let rbac = parse_k8s_rbac(
        r#"{
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": {"name": "r", "namespace": "prod"},
            "rules": [
                {"apiGroups": [""], "resources": ["*"], "verbs": ["get", "list"]},
                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}
            ]
        }"#,
    )
    .unwrap();
    let rep_rbac = solver.detect_shadowed_rules(&rbac).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &rbac, &rep_rbac);
    assert_eq!(rep_rbac.dead_count, 1);
    assert_eq!(rep_rbac.diagnostics[0].statement_index, 1);
    assert_eq!(
        rep_rbac.diagnostics[0].kind,
        ShadowKind::RedundantSubsumedRule
    );
    assert_eq!(
        rep_rbac.diagnostics[0].shadowed_by,
        vec!["role/prod/r/rule_0"]
    );

    // 4. K8s NetworkPolicy: API-valid unreachable ipBlock (192.0.2.0/24 minus both /25s => POL101)
    let np_unreach = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "exhausted", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "web"}},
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
        }"#,
    )
    .unwrap();
    let rep_np_unreach = solver.detect_shadowed_rules(&np_unreach).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &np_unreach, &rep_np_unreach);
    assert_eq!(rep_np_unreach.dead_count, 1);
    assert_eq!(
        rep_np_unreach.diagnostics[0].statement_id,
        "netpol/prod/exhausted/ingress[0]"
    );
    assert_eq!(rep_np_unreach.diagnostics[0].kind, ShadowKind::Unreachable);
    assert_eq!(rep_np_unreach.diagnostics[0].sarif_rule_id, "POL101");

    // 5. K8s NetworkPolicy: dead ingress rule when policyTypes: ["Egress"] => POL104 via __k8s_netpol_unisolated
    let np_dead_in = parse_k8s_netpol(
        r#"{
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "egress-only", "namespace": "prod"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "worker"}},
                "policyTypes": ["Egress"],
                "ingress": [{"ports": [{"protocol": "TCP", "port": 80}]}],
                "egress": [{"ports": [{"protocol": "TCP", "port": 443}]}]
            }
        }"#,
    )
    .unwrap();
    let rep_np_dead_in = solver.detect_shadowed_rules(&np_dead_in).unwrap();
    assert_joint_and_single_pruning_equivalence(&mut solver, &np_dead_in, &rep_np_dead_in);
    assert_eq!(rep_np_dead_in.dead_count, 1);
    assert_eq!(
        rep_np_dead_in.diagnostics[0].statement_id,
        "netpol/prod/egress-only/ingress[0]"
    );
    assert_eq!(
        rep_np_dead_in.diagnostics[0].kind,
        ShadowKind::RedundantSubsumedRule
    );
    assert_eq!(
        rep_np_dead_in.diagnostics[0].shadowed_by,
        vec!["__k8s_netpol_unisolated"]
    );
}

#[test]
fn legacy_audit_compatibility_and_shared_sarif_schema_conformance() {
    // Legacy audit_policy must return findings in original per-statement order and skip POL104/POL106.
    let iam = parse_policy(
        Dialect::Iam,
        r#"{
            "Version": "2012-10-17",
            "Statement": [
                {"Sid": "RedundantFirst", "Effect": "Deny", "Action": "ec2:StopInstances", "Resource": "*"},
                {"Sid": "DupKeep", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::a/*"},
                {"Sid": "DupSubsumed", "Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::a/*"},
                {"Sid": "ShadowedAllow", "Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::b/*"},
                {"Sid": "BlockB", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::b/*"}
            ]
        }"#,
    )
    .unwrap();

    let legacy = audit_policy(&iam).unwrap();
    let ids_and_kinds: Vec<(&str, AuditFindingKind)> = legacy
        .iter()
        .map(|f| (f.statement_id.as_str(), f.kind))
        .collect();
    assert_eq!(
        ids_and_kinds,
        vec![
            ("RedundantFirst", AuditFindingKind::RedundantDeny),
            ("ShadowedAllow", AuditFindingKind::ShadowedAllow),
        ]
    );

    // Verify SARIF backward compatibility for diff/audit (POL001..POL003) and shadowed (POL101..POL106)
    let audit_sarif = audit_to_sarif(&legacy, "dir with space\\policy#1.json");
    assert_eq!(audit_sarif["version"], "2.1.0");
    let audit_rule_ids: Vec<&str> = audit_sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(audit_rule_ids, vec!["POL001", "POL002", "POL003"]);
    assert_eq!(
        audit_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"],
        "dir%20with%20space/policy%231.json"
    );

    let full = detect_shadowed_rules(&iam).unwrap();
    let shadow_sarif = shadow_report_to_sarif(&full, "policies/my policy.json");
    assert_eq!(shadow_sarif["version"], "2.1.0");
    let shadow_rule_ids: Vec<&str> = shadow_sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        shadow_rule_ids,
        vec!["POL101", "POL102", "POL103", "POL104", "POL105", "POL106"]
    );
    assert_eq!(
        shadow_sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"],
        "policies/my%20policy.json"
    );

    // Verify diff_to_sarif and diff_classify_to_sarif share POL001..POL003
    let iam2 = parse_policy(
        Dialect::Iam,
        r#"{"Version":"2012-10-17","Statement":[{"Sid":"All","Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
    )
    .unwrap();
    let dv = diff_policies(&iam, &iam2).unwrap();
    let ds = diff_to_sarif(&dv, "new.json");
    assert_eq!(ds["runs"][0]["results"][0]["ruleId"], "POL001");

    let dc = diff_classify(&iam, &iam2).unwrap();
    let dcs = diff_classify_to_sarif(&dc, "new.json");
    assert_eq!(dcs["runs"][0]["results"][0]["ruleId"], "POL001");
    assert_eq!(
        dcs["runs"][0]["results"][0]["properties"]["classification"],
        "widened"
    );
}
