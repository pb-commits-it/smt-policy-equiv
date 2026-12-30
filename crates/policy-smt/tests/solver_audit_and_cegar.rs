use std::time::Instant;

use policy_ir::cidr_acl::parse_cidr_policy;
use policy_ir::iam::parse_iam_policy;
use policy_ir::{
    Atom, BoolExpr, CidrBlock, CidrTarget, Dialect, Effect, PolicyIr, PolicySemantics, Statement,
    StringField, StringPattern,
};
use policy_smt::solver::{audit_policy, Z3Solver};
use policy_smt::{AuditFindingKind, DiffVerdict};

#[test]
fn audit_detects_shadowed_allow_redundant_deny_and_first_match_shadow() {
    let iam = parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Sid":"AllowLogs","Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::logs/*"},
            {"Sid":"DenyAllLogs","Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::logs/*"},
            {"Sid":"DenyUnrelated","Effect":"Deny","Action":"ec2:TerminateInstances","Resource":"*"}
        ]}"#,
    )
    .unwrap();
    let findings = audit_policy(&iam).expect("audit iam");
    assert!(findings
        .iter()
        .any(|f| f.statement_id == "AllowLogs" && f.kind == AuditFindingKind::ShadowedAllow));
    assert!(findings
        .iter()
        .any(|f| f.statement_id == "DenyUnrelated" && f.kind == AuditFindingKind::RedundantDeny));

    let acl = parse_cidr_policy(
        r#"{"mode":"first_match","default_action":"deny","rules":[
            {"id":"allow-net","action":"allow","cidr":"192.0.2.0/24","port":443,"proto":"tcp"},
            {"id":"shadowed-host","action":"deny","cidr":"192.0.2.9/32","port":443,"proto":"tcp"}
        ]}"#,
    )
    .unwrap();
    let acl_findings = audit_policy(&acl).expect("audit cidr");
    assert!(acl_findings
        .iter()
        .any(|f| f.statement_id == "shadowed-host" && f.kind == AuditFindingKind::ShadowedRule));
}

fn build_250_to_500_split(inject_bug: bool) -> (PolicyIr, PolicyIr) {
    let mut old_stmts = Vec::with_capacity(250);
    let mut new_stmts = Vec::with_capacity(500);
    for i in 0..250u32 {
        let octet = (i & 0xff) as u8;
        let c24 = CidrBlock::parse(&format!("169.254.{octet}.0/24")).unwrap();
        let c25a = CidrBlock::parse(&format!("169.254.{octet}.0/25")).unwrap();
        let c25b = CidrBlock::parse(&format!("169.254.{octet}.128/25")).unwrap();
        let res = BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Resource,
            pattern: StringPattern::Prefix {
                value: format!("arn:aws:s3:::bucket-{i}/"),
                case_sensitive: true,
            },
        });
        let ip_pres = BoolExpr::Atom(Atom::IpPresent {
            target: CidrTarget::SourceIp,
        });
        old_stmts.push(Statement {
            id: format!("old_{i}"),
            effect: Effect::Allow,
            expr: BoolExpr::and(vec![
                ip_pres.clone(),
                BoolExpr::Atom(Atom::IpInCidr {
                    target: CidrTarget::SourceIp,
                    cidr: c24,
                }),
                res.clone(),
            ]),
        });
        new_stmts.push(Statement {
            id: format!("new_{i}_a"),
            effect: Effect::Allow,
            expr: BoolExpr::and(vec![
                ip_pres.clone(),
                BoolExpr::Atom(Atom::IpInCidr {
                    target: CidrTarget::SourceIp,
                    cidr: c25a,
                }),
                res.clone(),
            ]),
        });
        let res_b = if inject_bug && i == 249 {
            BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Resource,
                pattern: StringPattern::Prefix {
                    value: format!("arn:aws:s3:::bucket-{i}"),
                    case_sensitive: true,
                },
            })
        } else {
            res
        };
        new_stmts.push(Statement {
            id: format!("new_{i}_b"),
            effect: Effect::Allow,
            expr: BoolExpr::and(vec![
                ip_pres,
                BoolExpr::Atom(Atom::IpInCidr {
                    target: CidrTarget::SourceIp,
                    cidr: c25b,
                }),
                res_b,
            ]),
        });
    }
    (
        PolicyIr {
            dialect: Dialect::Iam,
            semantics: PolicySemantics::ExplicitDenyOverrides,
            statements: old_stmts,
        },
        PolicyIr {
            dialect: Dialect::Iam,
            semantics: PolicySemantics::ExplicitDenyOverrides,
            statements: new_stmts,
        },
    )
}

#[cfg(not(debug_assertions))]
fn p95_ms(samples: &[u128]) -> u128 {
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    let n = ordered.len();
    let idx = (95 * (n - 1)) / 100;
    ordered[idx.min(n - 1)]
}

fn assert_split_bug_verdict(verdict: DiffVerdict) {
    match verdict {
        DiffVerdict::NonEquivalent {
            escalation: Some(cx),
            regression: None,
        } => {
            assert!(!cx.old_decision.allowed && cx.new_decision.allowed);
            assert!(cx.resource.starts_with("arn:aws:s3:::bucket-249"));
            assert!(!cx.resource.starts_with("arn:aws:s3:::bucket-249/"));
        }
        other => panic!("expected escalation only, got {other:?}"),
    }
}

#[test]
fn cegar_solves_500_rule_split_refactor_under_300ms_p95() {
    let mut solver = Z3Solver::new().expect("solver");
    let (old_eq, new_eq) = build_250_to_500_split(false);
    let (old_bug, new_bug) = build_250_to_500_split(true);

    // Warm up the persistent Z3 session once before timing.
    assert_eq!(
        solver
            .diff_policies(&old_eq, &new_eq)
            .expect("warmup solve"),
        DiffVerdict::Equivalent
    );

    #[cfg(not(debug_assertions))]
    {
        const RUNS: usize = 21;
        let mut eq_samples = Vec::with_capacity(RUNS);
        let mut bug_samples = Vec::with_capacity(RUNS);
        for _ in 0..RUNS {
            let t0 = Instant::now();
            let v_eq = solver.diff_policies(&old_eq, &new_eq).expect("equiv solve");
            eq_samples.push(t0.elapsed().as_millis());
            assert_eq!(v_eq, DiffVerdict::Equivalent);

            let t1 = Instant::now();
            let v_bug = solver.diff_policies(&old_bug, &new_bug).expect("bug solve");
            bug_samples.push(t1.elapsed().as_millis());
            assert_split_bug_verdict(v_bug);
        }
        let p95_eq = p95_ms(&eq_samples);
        let p95_bug = p95_ms(&bug_samples);
        assert!(p95_eq < 300, "500-rule equiv p95={p95_eq} ms >= 300 ms");
        assert!(p95_bug < 300, "500-rule bug p95={p95_bug} ms >= 300 ms");
        eprintln!("500-rule CEGAR split p95 (n={RUNS}): equiv={p95_eq} ms, bug={p95_bug} ms");
    }

    // Debug builds are unoptimized; the 300 ms p95 SLA applies to --release builds.
    #[cfg(debug_assertions)]
    {
        let t0 = Instant::now();
        let v_eq = solver.diff_policies(&old_eq, &new_eq).expect("equiv solve");
        let dt_eq = t0.elapsed().as_millis();
        assert_eq!(v_eq, DiffVerdict::Equivalent);
        assert!(dt_eq < 2000, "500-rule debug equiv took {dt_eq} ms");

        let t1 = Instant::now();
        let v_bug = solver.diff_policies(&old_bug, &new_bug).expect("bug solve");
        let dt_bug = t1.elapsed().as_millis();
        assert_split_bug_verdict(v_bug);
        assert!(dt_bug < 2000, "500-rule debug bug took {dt_bug} ms");
        eprintln!("500-rule CEGAR split debug smoke: equiv={dt_eq} ms, bug={dt_bug} ms");
    }
}
