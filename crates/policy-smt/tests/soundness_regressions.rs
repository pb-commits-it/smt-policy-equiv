use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

use policy_ir::iam::parse_iam_policy;
use policy_ir::{
    validate_request_types, Atom, BoolExpr, ConcreteRequest, ContextValue, Dialect, Effect,
    ParseError, PolicyIr, PolicySemantics, Statement, StringField, StringPattern,
};
use policy_smt::solver::{diff_policies, Z3Solver};
use policy_smt::{DiffVerdict, SmtError};

#[test]
fn regression_aws_negated_operator_missing_key_differs_from_null_false() {
    let deny_without_null = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"*"},
            {"Effect":"Deny","Action":"s3:GetObject","Resource":"*",
             "Condition":{"StringNotEquals":{"aws:PrincipalOrgID":"o-12345"}}}
        ]}"#,
    )
    .unwrap();
    let deny_with_null_false = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"*"},
            {"Effect":"Deny","Action":"s3:GetObject","Resource":"*",
             "Condition":{
                 "StringNotEquals":{"aws:PrincipalOrgID":"o-12345"},
                 "Null":{"aws:PrincipalOrgID":false}
             }}
        ]}"#,
    )
    .unwrap();
    match diff_policies(&deny_without_null, &deny_with_null_false).unwrap() {
        DiffVerdict::NonEquivalent {
            escalation: Some(cx),
            regression: None,
        } => {
            assert!(!cx.context.contains_key("aws:principalorgid"));
            assert!(!cx.old_decision.allowed && cx.new_decision.allowed);
        }
        other => panic!("expected missing-key escalation, got {other:?}"),
    }
}

#[test]
fn regression_unicode_above_2ffff_rejected_fail_closed() {
    let raw = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"x\u{10FFFF}\"}]}";
    assert!(matches!(
        parse_iam_policy(raw),
        Err(ParseError::UnsupportedUnicodeScalar(0x10FFFF))
    ));
    let key_var = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:RequestTag/${aws:username}":"ok"}}}]}"#;
    assert!(matches!(
        parse_iam_policy(key_var),
        Err(ParseError::UnsupportedPolicyVariable(_))
    ));
}

#[test]
fn regression_string_domain_fresh_char_when_all_ascii_and_u00a1_used() {
    // Policy A allows any 1-char string (`?`).
    let p_a = PolicyIr {
        dialect: Dialect::Iam,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements: vec![Statement {
            id: "any1".into(),
            effect: Effect::Allow,
            expr: BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Resource,
                pattern: StringPattern::Glob {
                    pattern: "?".into(),
                    case_sensitive: true,
                },
            }),
        }],
    };
    // Policy B enumerates all 95 printable ASCII characters PLUS U+00A1 ('¡').
    let mut alts = Vec::new();
    for b in 0x20u8..=0x7Eu8 {
        alts.push(BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Resource,
            pattern: StringPattern::Exact {
                value: (b as char).to_string(),
                case_sensitive: true,
            },
        }));
    }
    alts.push(BoolExpr::Atom(Atom::StringMatch {
        field: StringField::Resource,
        pattern: StringPattern::Exact {
            value: "\u{00a1}".into(),
            case_sensitive: true,
        },
    }));
    let p_b = PolicyIr {
        dialect: Dialect::Iam,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements: vec![Statement {
            id: "enum96".into(),
            effect: Effect::Allow,
            expr: BoolExpr::Or(alts),
        }],
    };
    match diff_policies(&p_a, &p_b).unwrap() {
        DiffVerdict::NonEquivalent {
            regression: Some(cx),
            ..
        } => {
            assert_eq!(cx.resource.chars().count(), 1);
            assert!(cx.old_decision.allowed && !cx.new_decision.allowed);
        }
        other => panic!("expected fresh-character witness (e.g. U+00A2), got {other:?}"),
    }
}

#[test]
fn regression_i64_bounds_prevent_unbounded_int_witness_and_validate_request_types() {
    let p1 = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Action":"s3:GetObject","Resource":"*",
            "Condition":{"NumericGreaterThan":{"custom:n":9223372036854775806}}
        }]}"#,
    )
    .unwrap();
    let p2 = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Action":"s3:GetObject","Resource":"*",
            "Condition":{"NumericEquals":{"custom:n":9223372036854775807}}
        }]}"#,
    )
    .unwrap();
    assert_eq!(diff_policies(&p1, &p2).unwrap(), DiffVerdict::Equivalent);

    let bad_req = ConcreteRequest {
        context: BTreeMap::from([("custom:n".into(), ContextValue::String("abc".into()))]),
        ..Default::default()
    };
    assert!(matches!(
        validate_request_types([&p1], &bad_req),
        Err(ParseError::ContextTypeMismatch { .. })
    ));
}

#[cfg(unix)]
#[test]
fn regression_hard_wall_clock_timeout_and_solver_recovery() {
    let script = std::env::temp_dir().join(format!(
        "smt-policy-equiv-hang-z3-{}.sh",
        std::process::id()
    ));
    // Write the executable script from a short-lived child process so this multi-threaded test
    // binary never holds a writable fd to `script` across concurrent `fork()` calls (avoiding Linux ETXTBSY).
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            "printf '#!/bin/sh\\nexec sleep 5\\n' > \"$1\" && chmod 755 \"$1\"",
            "--",
        ])
        .arg(&script)
        .status()
        .expect("create mock hanging solver");
    assert!(status.success(), "failed to create mock hanging solver");

    let p = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
    )
    .unwrap();
    let mut sleepy = Z3Solver::with_config(PathBuf::from(&script), 60).expect("spawn mock");
    let err = sleepy.diff_policies(&p, &p).unwrap_err();
    let _ = fs::remove_file(&script);
    assert!(
        matches!(err, SmtError::SolverTimeout(60)),
        "expected SolverTimeout(60), got {err:?}"
    );
}
