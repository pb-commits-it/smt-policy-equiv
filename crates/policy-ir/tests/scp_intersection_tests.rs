#[path = "common/ref_oracles.rs"]
mod ref_oracles;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use policy_ir::{
    eval_concrete, intersect_effective_policy, intersect_policies, intersect_scp_and_identity,
    parse_policy, parse_scp_policy, ConcreteRequest, ContextValue, Dialect, ParseError,
};

const FULL_AWS_ACCESS_SCP: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "FullAWSAccess",
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }
    ]
}"#;

const DENY_ONLY_SCP: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DenyRootDelete",
            "Effect": "Deny",
            "Action": "s3:DeleteBucket",
            "Resource": "*"
        }
    ]
}"#;

const REGION_LOCK_SCP: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "DenyOutsideApprovedRegions",
            "Effect": "Deny",
            "NotAction": ["iam:*", "sts:*"],
            "Resource": "*",
            "Condition": {
                "StringNotEquals": {
                    "aws:RequestedRegion": ["us-east-1", "us-west-2"]
                }
            }
        }
    ]
}"#;

const ALLOW_ALL_IDENTITY: &str = r#"{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AdminAllow",
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }
    ]
}"#;

#[test]
fn scp_deny_only_without_full_access_implicitly_denies_all() {
    let scp = parse_scp_policy(DENY_ONLY_SCP).expect("parse deny-only SCP");
    let id = parse_policy(Dialect::Iam, ALLOW_ALL_IDENTITY).expect("parse identity");
    let eff = intersect_scp_and_identity(&scp, &id).expect("intersect");
    assert_eq!(eff.dialect, Dialect::AwsScp);

    let req = ConcreteRequest {
        action: "s3:GetObject".to_string(),
        resource: "arn:aws:s3:::prod/data".to_string(),
        ..ConcreteRequest::default()
    };
    let trace = eval_concrete(&eff, &req);
    assert!(!trace.allowed);
    assert_eq!(trace.reason, "implicit default deny");
    assert!(!ref_oracles::ref_eval_aws_scp(
        &[&[DENY_ONLY_SCP]],
        ALLOW_ALL_IDENTITY,
        &req
    ));
}

#[test]
fn scp_full_access_with_zero_identity_allows_implicitly_denies() {
    let scp =
        parse_policy(Dialect::AwsScp, FULL_AWS_ACCESS_SCP).expect("parse via Dialect::AwsScp");
    let deny_only_id = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "IdDeny", "Effect": "Deny", "Action": "ec2:*", "Resource": "*"}
        ]
    }"#;
    let id = parse_policy(Dialect::Iam, deny_only_id).expect("parse identity");
    let eff = intersect_scp_and_identity(&scp, &id).expect("intersect");

    let req = ConcreteRequest {
        action: "s3:GetObject".to_string(),
        resource: "arn:aws:s3:::prod/a".to_string(),
        ..ConcreteRequest::default()
    };
    let tr = eval_concrete(&eff, &req);
    assert!(!tr.allowed);
    assert_eq!(tr.reason, "implicit default deny");
    assert!(!ref_oracles::ref_eval_aws_scp(
        &[&[FULL_AWS_ACCESS_SCP]],
        deny_only_id,
        &req
    ));
}

#[test]
fn scp_region_lock_with_absent_region_and_multi_scp_layer_ids() {
    let full = parse_scp_policy(FULL_AWS_ACCESS_SCP).unwrap();
    let lock = parse_scp_policy(REGION_LOCK_SCP).unwrap();
    let id = parse_policy(Dialect::Iam, ALLOW_ALL_IDENTITY).unwrap();
    let layer0 = [full, lock];
    let eff = intersect_effective_policy(&[&layer0], &id).expect("intersect multi-SCP layer");
    assert_eq!(eff.dialect, Dialect::AwsScp);

    // Allowed region -> allowed by identity:AdminAllow
    let mut ctx_ok = BTreeMap::new();
    ctx_ok.insert(
        "aws:requestedregion".to_string(),
        ContextValue::String("us-east-1".to_string()),
    );
    let req_ok = ConcreteRequest {
        action: "s3:GetObject".to_string(),
        resource: "arn:aws:s3:::prod/a".to_string(),
        context: ctx_ok,
        ..ConcreteRequest::default()
    };
    let tr_ok = eval_concrete(&eff, &req_ok);
    assert!(tr_ok.allowed);
    assert_eq!(tr_ok.matched_allows, vec!["identity:AdminAllow"]);

    // Disallowed region -> explicit deny by scp[0][1]:DenyOutsideApprovedRegions
    let mut ctx_eu = BTreeMap::new();
    ctx_eu.insert(
        "aws:requestedregion".to_string(),
        ContextValue::String("eu-west-1".to_string()),
    );
    let req_eu = ConcreteRequest {
        action: "s3:GetObject".to_string(),
        resource: "arn:aws:s3:::prod/a".to_string(),
        context: ctx_eu,
        ..ConcreteRequest::default()
    };
    let tr_eu = eval_concrete(&eff, &req_eu);
    assert!(!tr_eu.allowed);
    assert_eq!(
        tr_eu.matched_denies,
        vec!["scp[0][1]:DenyOutsideApprovedRegions"]
    );

    // Absent aws:RequestedRegion -> IAM 3-valued StringNotEquals evaluates to true -> explicit deny!
    let req_absent = ConcreteRequest {
        action: "s3:GetObject".to_string(),
        resource: "arn:aws:s3:::prod/a".to_string(),
        context: BTreeMap::new(),
        ..ConcreteRequest::default()
    };
    let tr_absent = eval_concrete(&eff, &req_absent);
    assert!(!tr_absent.allowed);
    assert_eq!(
        tr_absent.matched_denies,
        vec!["scp[0][1]:DenyOutsideApprovedRegions"]
    );

    // Global IAM action exempted by NotAction -> allowed even when region is absent
    let req_iam = ConcreteRequest {
        action: "IAM:ListUsers".to_string(),
        resource: "*".to_string(),
        context: BTreeMap::new(),
        ..ConcreteRequest::default()
    };
    assert!(eval_concrete(&eff, &req_iam).allowed);
}

#[test]
fn identity_explicit_deny_overrides_scp_allow() {
    let scp = parse_scp_policy(FULL_AWS_ACCESS_SCP).unwrap();
    let id_raw = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowS3", "Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            {"Sid": "DenyDelete", "Effect": "Deny", "Action": "s3:Delete*", "Resource": "*"}
        ]
    }"#;
    let id = parse_policy(Dialect::Iam, id_raw).unwrap();
    let eff = intersect_scp_and_identity(&scp, &id).unwrap();

    let req = ConcreteRequest {
        action: "s3:DeleteObject".to_string(),
        resource: "arn:aws:s3:::prod/secret".to_string(),
        ..ConcreteRequest::default()
    };
    let tr = eval_concrete(&eff, &req);
    assert!(!tr.allowed);
    assert_eq!(tr.matched_denies, vec!["identity:DenyDelete"]);
    assert!(!ref_oracles::ref_eval_aws_scp(
        &[&[FULL_AWS_ACCESS_SCP]],
        id_raw,
        &req
    ));
}

#[test]
fn multi_layer_ou_hierarchy_and_same_level_union_and_modern_expanded_scp() {
    // Root layer: FullAWSAccess + Deny IAM:*
    let root_deny = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "DenyIam", "Effect": "Deny", "Action": "iam:*", "Resource": "*"}
        ]
    }"#;
    // OU layer: two SCPs whose Allows union (modern expanded SCP syntax: Allow with Condition + Resource ARN)
    let ou_s3 = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowProdS3",
                "Effect": "Allow",
                "Action": "s3:Get*",
                "Resource": "arn:aws:s3:::prod-bucket/*",
                "Condition": {
                    "IpAddress": {"aws:SourceIp": "192.0.2.0/24"}
                }
            }
        ]
    }"#;
    let ou_sqs = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowNonAdminSqs",
                "Effect": "Allow",
                "NotAction": "s3:*",
                "NotResource": "arn:aws:sqs:::admin-*"
            }
        ]
    }"#;
    // Account layer: FullAWSAccess + Deny secret prefix
    let acct_scp = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AcctFull", "Effect": "Allow", "Action": "*", "Resource": "*"},
            {"Sid": "DenySecret", "Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::prod-bucket/secret/*"}
        ]
    }"#;

    let l0 = [
        parse_scp_policy(FULL_AWS_ACCESS_SCP).unwrap(),
        parse_scp_policy(root_deny).unwrap(),
    ];
    let l1 = [
        parse_scp_policy(ou_s3).unwrap(),
        parse_scp_policy(ou_sqs).unwrap(),
    ];
    let l2 = [parse_scp_policy(acct_scp).unwrap()];
    let id = parse_policy(Dialect::Iam, ALLOW_ALL_IDENTITY).unwrap();

    let eff = intersect_effective_policy(&[&l0, &l1, &l2], &id).expect("3-layer intersection");

    // Verify deterministic scp[L][P]:<sid> naming even for single-SCP layer l2
    let deny_ids: Vec<&str> = eff
        .statements
        .iter()
        .filter(|s| s.effect == policy_ir::Effect::Deny)
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(deny_ids, vec!["scp[0][1]:DenyIam", "scp[2][0]:DenySecret"]);

    let raw_layers: &[&[&str]] = &[
        &[FULL_AWS_ACCESS_SCP, root_deny],
        &[ou_s3, ou_sqs],
        &[acct_scp],
    ];

    let test_reqs = [
        ConcreteRequest {
            action: "s3:GetObject".into(),
            resource: "arn:aws:s3:::prod-bucket/ok".into(),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            ..ConcreteRequest::default()
        },
        ConcreteRequest {
            action: "s3:GetObject".into(),
            resource: "arn:aws:s3:::prod-bucket/secret/k".into(),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            ..ConcreteRequest::default()
        },
        ConcreteRequest {
            action: "s3:GetObject".into(),
            resource: "arn:aws:s3:::prod-bucket/ok".into(),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            ..ConcreteRequest::default()
        },
        ConcreteRequest {
            action: "sqs:SendMessage".into(),
            resource: "arn:aws:sqs:::orders".into(),
            ..ConcreteRequest::default()
        },
        ConcreteRequest {
            action: "sqs:SendMessage".into(),
            resource: "arn:aws:sqs:::admin-queue".into(),
            ..ConcreteRequest::default()
        },
        ConcreteRequest {
            action: "iam:CreateUser".into(),
            resource: "arn:aws:iam::111122223333:user/bob".into(),
            ..ConcreteRequest::default()
        },
    ];

    for req in &test_reqs {
        let ir_allowed = eval_concrete(&eff, req).allowed;
        let oracle_allowed = ref_oracles::ref_eval_aws_scp(raw_layers, ALLOW_ALL_IDENTITY, req);
        assert_eq!(ir_allowed, oracle_allowed, "oracle mismatch on req={req:?}");
    }
}

#[test]
fn scp_fail_closed_rejections_and_intersect_policies() {
    // Principal and NotPrincipal forbidden in SCP
    let with_principal = r#"{
        "Version": "2012-10-17",
        "Statement": [{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]
    }"#;
    let err = parse_scp_policy(with_principal).unwrap_err();
    assert!(matches!(err, ParseError::InvalidSchema(ref m) if m.contains("Principal")));

    let with_not_principal = r#"{
        "Version": "2012-10-17",
        "Statement": [{"Effect":"Deny","NotPrincipal":{"AWS":"111122223333"},"Action":"*","Resource":"*"}]
    }"#;
    let err = parse_scp_policy(with_not_principal).unwrap_err();
    assert!(matches!(err, ParseError::InvalidSchema(ref m) if m.contains("Principal")));

    // Policy variable rejected
    let with_var = r#"{
        "Version": "2012-10-17",
        "Statement": [{"Effect":"Allow","Action":"*","Resource":"arn:aws:s3:::${aws:username}/*"}]
    }"#;
    assert!(matches!(
        parse_scp_policy(with_var).unwrap_err(),
        ParseError::UnsupportedPolicyVariable(_)
    ));

    // Unsupported condition operator rejected
    let bad_cond = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect":"Deny","Action":"*","Resource":"*",
            "Condition":{"DateGreaterThan":{"aws:CurrentTime":"2026-01-01"}}
        }]
    }"#;
    assert!(matches!(
        parse_scp_policy(bad_cond).unwrap_err(),
        ParseError::UnsupportedConditionOperator(_)
    ));

    // Empty scp_layers rejected
    let id = parse_policy(Dialect::Iam, ALLOW_ALL_IDENTITY).unwrap();
    assert!(matches!(
        intersect_effective_policy(&[], &id).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // Empty inner layer rejected
    let empty_layer: &[policy_ir::PolicyIr] = &[];
    assert!(matches!(
        intersect_effective_policy(&[empty_layer], &id).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // Cross-policy ContextTypeMismatch rejected
    let scp_int = parse_scp_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"*","Resource":"*","Condition":{"NumericLessThan":{"custom:tier":5}}}
        ]}"#,
    )
    .unwrap();
    let id_str = parse_policy(
        Dialect::Iam,
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"*","Resource":"*","Condition":{"StringEquals":{"custom:tier":"gold"}}}
        ]}"#,
    )
    .unwrap();
    assert!(matches!(
        intersect_scp_and_identity(&scp_int, &id_str).unwrap_err(),
        ParseError::ContextTypeMismatch { .. }
    ));

    // FirstMatch policy rejected in intersect_effective_policy and intersect_policies
    let cidr_fm = parse_policy(
        Dialect::Cidr,
        r#"{"mode":"first_match","default_action":"deny","rules":[{"id":"r1","action":"allow","cidr":"192.0.2.0/24"}]}"#,
    )
    .unwrap();
    let full = parse_scp_policy(FULL_AWS_ACCESS_SCP).unwrap();
    assert!(matches!(
        intersect_scp_and_identity(&full, &cidr_fm).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));
    assert!(matches!(
        intersect_policies(&[]).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));
    assert!(matches!(
        intersect_policies(&[&full, &cidr_fm]).unwrap_err(),
        ParseError::InvalidSchema(_)
    ));

    // Symmetric intersect_policies preserves policies[0].dialect
    let p_iam = parse_policy(Dialect::Iam, ALLOW_ALL_IDENTITY).unwrap();
    let inter = intersect_policies(&[&p_iam, &full]).expect("symmetric intersect");
    assert_eq!(inter.dialect, Dialect::Iam);
    assert!(eval_concrete(&inter, &ConcreteRequest::default()).allowed);
}

#[test]
fn raw_scp_oracle_parity_across_matrix() {
    let scp_a = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AllowS3AndEc2", "Effect": "Allow", "Action": ["s3:*", "ec2:Describe*"], "Resource": "*"},
            {"Sid": "DenyProdDelete", "Effect": "Deny", "Action": "s3:Delete*", "Resource": "arn:aws:s3:::prod/*"}
        ]
    }"#;
    let scp_b = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "FullAccess", "Effect": "Allow", "Action": "*", "Resource": "*"},
            {
                "Sid": "RequireSecure",
                "Effect": "Deny",
                "NotAction": "sts:*",
                "Resource": "*",
                "Condition": {
                    "Bool": {"aws:SecureTransport": "false"}
                }
            },
            {
                "Sid": "RegionGuard",
                "Effect": "Deny",
                "Action": "s3:Put*",
                "Resource": "*",
                "Condition": {
                    "StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}
                }
            }
        ]
    }"#;
    let id_raw = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AppReadWrite",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "ec2:DescribeInstances"],
                "Resource": ["arn:aws:s3:::prod/*", "arn:aws:s3:::dev/*", "*"]
            },
            {
                "Sid": "DenyDevPutFromBadIp",
                "Effect": "Deny",
                "Action": "s3:Put*",
                "Resource": "arn:aws:s3:::dev/*",
                "Condition": {"NotIpAddress": {"aws:SourceIp": "192.0.2.0/24"}}
            }
        ]
    }"#;

    let l0 = [parse_scp_policy(scp_a).unwrap()];
    let l1 = [parse_scp_policy(scp_b).unwrap()];
    let id = parse_policy(Dialect::Iam, id_raw).unwrap();
    let eff = intersect_effective_policy(&[&l0, &l1], &id).unwrap();
    let raw_layers: &[&[&str]] = &[&[scp_a], &[scp_b]];

    let actions = [
        "s3:GetObject",
        "S3:putobject",
        "s3:DeleteObject",
        "ec2:DescribeInstances",
        "iam:CreateUser",
    ];
    let resources = [
        "arn:aws:s3:::prod/a",
        "arn:aws:s3:::dev/b",
        "arn:aws:s3:::other/c",
    ];
    let ips = [
        None,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
    ];
    let regions = [None, Some("us-east-1"), Some("eu-west-1")];
    let secures = [None, Some(true), Some(false)];

    let mut checked = 0usize;
    for &action in &actions {
        for &resource in &resources {
            for &source_ip in &ips {
                for &reg in &regions {
                    for &sec in &secures {
                        let mut context = BTreeMap::new();
                        if let Some(r) = reg {
                            context.insert(
                                "aws:requestedregion".to_string(),
                                ContextValue::String(r.to_string()),
                            );
                        }
                        if let Some(b) = sec {
                            context
                                .insert("aws:securetransport".to_string(), ContextValue::Bool(b));
                        }
                        let req = ConcreteRequest {
                            action: action.to_string(),
                            resource: resource.to_string(),
                            source_ip,
                            context,
                            ..ConcreteRequest::default()
                        };
                        let ir_ok = eval_concrete(&eff, &req).allowed;
                        let ref_ok = ref_oracles::ref_eval_aws_scp(raw_layers, id_raw, &req);
                        assert_eq!(ir_ok, ref_ok, "mismatch on req={req:?}");
                        checked += 1;
                    }
                }
            }
        }
    }
    assert_eq!(checked, 5 * 3 * 3 * 3 * 3);
}

#[test]
fn scp_large_intersection_coalesces_linearly_with_exact_semantics() {
    // 100 SCP allow clauses (~300 AST nodes) * 300 identity allows > 65_536 -> coalesces to effective:allow
    let mut scp_stmts = Vec::with_capacity(100);
    for i in 0..100 {
        scp_stmts.push(serde_json::json!({
            "Sid": format!("ScpAllow{i}"),
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": format!("arn:aws:s3:::shared-{i}/*"),
        }));
    }
    let scp_json = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": scp_stmts,
    })
    .to_string();

    let mut id_stmts = Vec::with_capacity(300);
    for i in 0..300 {
        id_stmts.push(serde_json::json!({
            "Sid": format!("IdAllow{i}"),
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": format!("arn:aws:s3:::shared-{i}/*"),
        }));
    }
    let id_json = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": id_stmts,
    })
    .to_string();

    let scp = parse_scp_policy(&scp_json).unwrap();
    let id = parse_policy(Dialect::Iam, &id_json).unwrap();
    let eff = intersect_scp_and_identity(&scp, &id).expect("coalesced intersection");

    assert_eq!(eff.statements.len(), 1);
    assert_eq!(eff.statements[0].id, "effective:allow");

    let req_ok = ConcreteRequest {
        action: "s3:GetObject".into(),
        resource: "arn:aws:s3:::shared-42/key".into(),
        ..ConcreteRequest::default()
    };
    let req_denied = ConcreteRequest {
        action: "s3:GetObject".into(),
        resource: "arn:aws:s3:::shared-150/key".into(),
        ..ConcreteRequest::default()
    };
    assert!(eval_concrete(&eff, &req_ok).allowed);
    assert!(!eval_concrete(&eff, &req_denied).allowed);
    assert!(ref_oracles::ref_eval_aws_scp(
        &[&[scp_json.as_str()]],
        &id_json,
        &req_ok
    ));
    assert!(!ref_oracles::ref_eval_aws_scp(
        &[&[scp_json.as_str()]],
        &id_json,
        &req_denied
    ));
}
