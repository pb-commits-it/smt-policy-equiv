use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use policy_ir::cidr_acl::parse_cidr_policy;
use policy_ir::envoy_rbac::parse_envoy_rbac;
use policy_ir::eval::{eval_concrete, glob_matches};
use policy_ir::iam::parse_iam_policy;
use policy_ir::ir::{ConcreteRequest, ContextValue};
use policy_ir::ParseError;

fn req() -> ConcreteRequest {
    ConcreteRequest {
        principal: "arn:aws:iam::111122223333:user/alice".to_string(),
        action: "s3:GetObject".to_string(),
        resource: "/health".to_string(),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        dst_port: 443,
        proto: 6,
        context: BTreeMap::new(),
    }
}

#[test]
fn iam_principal_not_principal_numeric_and_bool() {
    let json = r#"{
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "Scoped",
            "Effect": "Allow",
            "NotPrincipal": { "AWS": "arn:aws:iam::111122223333:user/mallory" },
            "Action": "s3:GetObject",
            "Resource": "*",
            "Condition": {
                "Bool": { "aws:SecureTransport": "true" },
                "NumericLessThanEquals": { "aws:MultiFactorAuthAge": 300 }
            }
        }]
    }"#;
    let ir = parse_iam_policy(json).expect("valid");
    let mut r = req();
    r.context
        .insert("aws:securetransport".into(), ContextValue::Bool(true));
    r.context
        .insert("aws:multifactorauthage".into(), ContextValue::Int(120));
    assert!(eval_concrete(&ir, &r).allowed);

    r.context
        .insert("aws:multifactorauthage".into(), ContextValue::Int(301));
    assert!(!eval_concrete(&ir, &r).allowed);

    r.context
        .insert("aws:multifactorauthage".into(), ContextValue::Int(120));
    r.principal = "arn:aws:iam::111122223333:user/mallory".into();
    assert!(!eval_concrete(&ir, &r).allowed);
}

#[test]
fn iam_fail_closed_checks() {
    let set_op = r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Condition":{"ForAllValues:StringEquals":{"aws:TagKeys":["env"]}}}]}"#;
    assert!(matches!(
        parse_iam_policy(set_op),
        Err(ParseError::UnsupportedConditionOperator(_))
    ));

    let type_conflict = r#"{
        "Statement": [
            {"Effect":"Allow","Action":"*","Resource":"*","Condition":{"StringEquals":{"custom:k":"1"}}},
            {"Effect":"Deny","Action":"*","Resource":"*","Condition":{"NumericEquals":{"custom:k":1}}}
        ]
    }"#;
    assert!(matches!(
        parse_iam_policy(type_conflict),
        Err(ParseError::ContextTypeMismatch { .. })
    ));

    let unknown_field =
        r#"{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Bogus":1}]}"#;
    assert!(matches!(
        parse_iam_policy(unknown_field),
        Err(ParseError::Json(_))
    ));
}

#[test]
fn envoy_deny_action_headers_and_fail_closed_regex() {
    let json = r#"{
        "action": "DENY",
        "policies": {
            "block-debug": {
                "permissions": [{
                    "header": { "name": "X-Debug", "exact_match": "1" }
                }],
                "principals": [{ "any": true }]
            }
        }
    }"#;
    let ir = parse_envoy_rbac(json).expect("valid envoy deny");
    let mut r = req();
    assert!(eval_concrete(&ir, &r).allowed);
    r.context
        .insert("header:x-debug".into(), ContextValue::String("1".into()));
    assert!(!eval_concrete(&ir, &r).allowed);

    let bad_regex = r#"{
        "action": "ALLOW",
        "policies": {
            "p": {
                "permissions": [{ "url_path": { "path": { "safe_regex": { "regex": ".*" } } } }],
                "principals": [{ "any": true }]
            }
        }
    }"#;
    assert!(matches!(
        parse_envoy_rbac(bad_regex),
        Err(ParseError::UnsupportedEnvoyMatcher(_))
    ));
}

#[test]
fn cidr_explicit_deny_and_invalid_prefix_rejected() {
    let json = r#"{
        "mode": "explicit_deny",
        "default_action": "deny",
        "rules": [
            { "id": "allow-range", "action": "allow", "cidr": "203.0.113.0/24", "proto": "any" },
            { "id": "deny-bad", "action": "deny", "cidr": "203.0.113.99/32", "proto": "tcp" }
        ]
    }"#;
    let ir = parse_cidr_policy(json).expect("valid");
    let mut r = req();
    r.source_ip = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)));
    assert!(!eval_concrete(&ir, &r).allowed);
    r.proto = 17; // UDP not denied
    assert!(eval_concrete(&ir, &r).allowed);

    let bad_cidr = r#"{"rules":[{"action":"allow","cidr":"203.0.113.0/33"}]}"#;
    assert!(matches!(
        parse_cidr_policy(bad_cidr),
        Err(ParseError::InvalidCidr(_, _))
    ));
}

#[test]
fn glob_matcher_handles_adversarial_stars_without_backtracking_blowup() {
    let pat = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
    let text = "a".repeat(200);
    assert!(!glob_matches(pat, &text, true));
    assert!(glob_matches("s3:Get?bject*", "S3:getObjectAcl", false));
    assert!(!glob_matches("s3:Get?bject*", "s3:getObject", true));
}
