use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use policy_ir::cidr_acl::parse_cidr_policy;
use policy_ir::envoy_rbac::parse_envoy_rbac;
use policy_ir::eval::eval_concrete;
use policy_ir::iam::parse_iam_policy;
use policy_ir::ir::{CidrBlock, ConcreteRequest, ContextValue};
use policy_ir::ParseError;

fn base_req() -> ConcreteRequest {
    ConcreteRequest {
        principal: "arn:aws:iam::111122223333:role/app".to_string(),
        action: "s3:GetObject".to_string(),
        resource: "arn:aws:s3:::prod-bucket/data.csv".to_string(),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))),
        dst_port: 443,
        proto: 6,
        context: BTreeMap::new(),
    }
}

#[test]
fn iam_allow_deny_precedence_and_case_insensitive_action() {
    let json = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowRead",
                "Effect": "Allow",
                "Action": ["s3:get*"],
                "Resource": "arn:aws:s3:::prod-bucket/*"
            },
            {
                "Sid": "DenySecret",
                "Effect": "Deny",
                "Action": "S3:GetObject",
                "Resource": "arn:aws:s3:::prod-bucket/secret/*"
            }
        ]
    }"#;
    let ir = parse_iam_policy(json).expect("valid iam");
    let req_ok = base_req();
    let trace_ok = eval_concrete(&ir, &req_ok);
    assert!(trace_ok.allowed);
    assert_eq!(trace_ok.matched_allows, vec!["AllowRead"]);

    let mut req_denied = base_req();
    req_denied.resource = "arn:aws:s3:::prod-bucket/secret/key.txt".to_string();
    let trace_denied = eval_concrete(&ir, &req_denied);
    assert!(!trace_denied.allowed);
    assert_eq!(trace_denied.matched_denies, vec!["DenySecret"]);
}

#[test]
fn iam_not_action_and_not_resource() {
    let json = r#"{
        "Version": "2012-10-17",
        "Statement": {
            "Sid": "AllowExceptSecret",
            "Effect": "Allow",
            "NotAction": "iam:*",
            "NotResource": "arn:aws:s3:::secrets/*"
        }
    }"#;
    let ir = parse_iam_policy(json).expect("single-object statement valid");
    let mut r = base_req();
    r.resource = "arn:aws:s3:::secrets".to_string();
    assert!(eval_concrete(&ir, &r).allowed);

    r.resource = "arn:aws:s3:::secrets/token".to_string();
    assert!(!eval_concrete(&ir, &r).allowed);

    r.resource = "arn:aws:s3:::public/file".to_string();
    r.action = "IAM:CreateUser".to_string();
    assert!(!eval_concrete(&ir, &r).allowed);
}

#[test]
fn iam_three_valued_context_if_exists_and_null() {
    // Per AWS IAM semantics, negated operators (StringNotLike) evaluate TRUE when the key is absent.
    let deny_not_like = r#"{
        "Version": "2012-10-17",
        "Statement": [
            { "Sid": "AllowAll", "Effect": "Allow", "Action": "s3:*", "Resource": "*" },
            {
                "Sid": "DenyNonProd",
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "*",
                "Condition": {
                    "StringNotLike": { "aws:RequestTag/env": "prod-*" }
                }
            }
        ]
    }"#;
    let ir = parse_iam_policy(deny_not_like).expect("valid");
    // Absent tag: StringNotLike evaluates true -> Deny fires!
    assert!(!eval_concrete(&ir, &base_req()).allowed);

    // Present matching tag -> StringNotLike false -> Allowed!
    let mut r_prod = base_req();
    r_prod.context.insert(
        "aws:requesttag/env".to_string(),
        ContextValue::String("prod-1".to_string()),
    );
    assert!(eval_concrete(&ir, &r_prod).allowed);

    // Positive operator StringLike without IfExists evaluates FALSE on absent key,
    // while StringLikeIfExists evaluates TRUE on absent key.
    let allow_like = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:*",
            "Resource": "*",
            "Condition": { "StringLike": { "aws:RequestTag/env": "prod-*" } }
        }]
    }"#;
    let ir_like = parse_iam_policy(allow_like).expect("valid");
    assert!(!eval_concrete(&ir_like, &base_req()).allowed);
    let ir_like_ie =
        parse_iam_policy(&allow_like.replace("StringLike", "StringLikeIfExists")).expect("valid");
    assert!(eval_concrete(&ir_like_ie, &base_req()).allowed);

    // Null condition checks absence explicitly.
    let null_json = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": { "Null": { "aws:MultiFactorAuthAge": false } }
        }]
    }"#;
    let ir_null = parse_iam_policy(null_json).expect("valid");
    assert!(!eval_concrete(&ir_null, &base_req()).allowed);
    let mut r_mfa = base_req();
    r_mfa.context.insert(
        "aws:multifactorauthage".to_string(),
        ContextValue::String("60".to_string()),
    );
    assert!(eval_concrete(&ir_null, &r_mfa).allowed);
}

#[test]
fn iam_ip_address_if_exists_and_ipv4_mapped_ipv6_canonicalization() {
    let v4 = CidrBlock::parse("192.0.2.0/24").expect("v4 cidr");
    let v6_mapped = CidrBlock::parse("::ffff:192.0.2.0/120").expect("v6 mapped");
    assert_eq!(v4.network, v6_mapped.network);
    assert_eq!(v4.prefix_len, v6_mapped.prefix_len);
    assert!(v4.contains_ip(IpAddr::V6(Ipv6Addr::new(
        0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0201
    ))));
    assert!(!CidrBlock::parse("0.0.0.0/0")
        .unwrap()
        .contains_ip(IpAddr::V6("2001:db8::1".parse().unwrap())));
    assert!(CidrBlock::parse("::/0")
        .unwrap()
        .contains_ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));

    let json = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {
                "IpAddressIfExists": { "aws:SourceIp": ["192.0.2.0/24"] }
            }
        }]
    }"#;
    let ir = parse_iam_policy(json).expect("valid");
    let mut r_no_ip = base_req();
    r_no_ip.source_ip = None;
    assert!(eval_concrete(&ir, &r_no_ip).allowed);
    let mut r_bad_ip = base_req();
    r_bad_ip.source_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)));
    assert!(!eval_concrete(&ir, &r_bad_ip).allowed);
}

#[test]
fn envoy_nested_and_or_not_rules_and_deny_action() {
    let json = r#"{
        "action": "ALLOW",
        "policies": {
            "api-readers": {
                "permissions": [{
                    "and_rules": {
                        "rules": [
                            { "url_path": { "path": { "prefix": "/api/v1/" } } },
                            { "not_rule": { "url_path": { "path": { "prefix": "/api/v1/admin" } } } },
                            { "destination_port_range": { "start": 8000, "end": 8081 } }
                        ]
                    }
                }],
                "principals": [{
                    "or_ids": {
                        "ids": [
                            { "remote_ip": { "address_prefix": "192.0.2.0", "prefix_len": 24 } },
                            { "authenticated": { "principal_name": { "exact": "spiffe://cluster.local/ns/web/sa/fe" } } }
                        ]
                    }
                }]
            }
        }
    }"#;
    let ir = parse_envoy_rbac(json).expect("valid envoy");
    let mut r = base_req();
    r.resource = "/api/v1/items".to_string();
    r.dst_port = 8080;
    assert!(eval_concrete(&ir, &r).allowed);

    r.dst_port = 8081; // half-open [8000, 8081) excludes 8081
    assert!(!eval_concrete(&ir, &r).allowed);

    r.dst_port = 8080;
    r.resource = "/api/v1/admin/users".to_string();
    assert!(!eval_concrete(&ir, &r).allowed);
}

#[test]
fn cidr_first_match_and_fail_closed_parsing() {
    let acl = r#"{
        "mode": "first_match",
        "default_action": "deny",
        "rules": [
            { "id": "deny-host", "action": "deny", "cidr": "192.0.2.5/32", "port": 443, "proto": "tcp" },
            { "id": "allow-net", "action": "allow", "cidr": "192.0.2.0/24", "port_range": [443, 8443], "proto": "tcp" }
        ]
    }"#;
    let ir = parse_cidr_policy(acl).expect("valid cidr");
    let mut r = base_req();
    r.source_ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)));
    assert!(!eval_concrete(&ir, &r).allowed);
    r.source_ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6)));
    assert!(eval_concrete(&ir, &r).allowed);

    // Fail-closed on unsupported IAM condition operator
    let bad_op = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"DateGreaterThan":{"aws:CurrentTime":"2026-01-01"}}}]}"#;
    assert!(matches!(
        parse_iam_policy(bad_op),
        Err(ParseError::UnsupportedConditionOperator(_))
    ));

    // Fail-closed on IAM policy variable interpolation `${...}`
    let bad_var = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::home/${aws:username}/*"}]}"#;
    assert!(matches!(
        parse_iam_policy(bad_var),
        Err(ParseError::UnsupportedPolicyVariable(_))
    ));
}
