mod common;

use std::collections::BTreeSet;

use policy_ir::{eval_concrete, PolicyIr};
use policy_smt::solver::{check_subsumes, diff_policies};
use policy_smt::{DiffVerdict, SubsumesVerdict};

fn verify_pair(p1: &PolicyIr, p2: &PolicyIr, probes: &[policy_ir::ConcreteRequest]) {
    let verdict = diff_policies(p1, p2).expect("solver must succeed without soundness error");
    match verdict {
        DiffVerdict::Equivalent => {
            for r in probes {
                let t1 = eval_concrete(p1, r);
                let t2 = eval_concrete(p2, r);
                assert_eq!(
                    t1.allowed, t2.allowed,
                    "UNSOUND EQUIVALENCE on probe {r:?}: p1={t1:?}, p2={t2:?}"
                );
            }
        }
        DiffVerdict::NonEquivalent {
            escalation,
            regression,
        } => {
            assert!(escalation.is_some() || regression.is_some());
            if let Some(ref cx) = escalation {
                assert!(!cx.old_decision.allowed && cx.new_decision.allowed);
            }
            if let Some(ref cx) = regression {
                assert!(cx.old_decision.allowed && !cx.new_decision.allowed);
            }
        }
    }
}

fn runner_cfg(cases: u32) -> proptest::test_runner::Config {
    proptest::test_runner::Config {
        cases,
        failure_persistence: None,
        ..proptest::test_runner::Config::default()
    }
}

#[test]
fn differential_fuzz_iam_basic_2000() {
    let probes = common::boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (common::arb_iam_policy(false), common::arb_iam_policy(false));
    runner
        .run(&strat, |(p1, p2)| {
            verify_pair(&p1, &p2, &probes);
            Ok(())
        })
        .expect("2000 IAM basic pairs");
}

#[test]
fn differential_fuzz_iam_conditions_2000() {
    let probes = common::boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (common::arb_iam_policy(true), common::arb_iam_policy(true));
    runner
        .run(&strat, |(p1, p2)| {
            verify_pair(&p1, &p2, &probes);
            Ok(())
        })
        .expect("2000 IAM condition pairs");
}

#[test]
fn differential_fuzz_envoy_rbac_2000() {
    let probes = common::boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (common::arb_envoy_policy(), common::arb_envoy_policy());
    runner
        .run(&strat, |(p1, p2)| {
            verify_pair(&p1, &p2, &probes);
            Ok(())
        })
        .expect("2000 Envoy RBAC pairs");
}

#[test]
fn differential_fuzz_cidr_acl_2000() {
    let probes = common::boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (common::arb_cidr_policy(), common::arb_cidr_policy());
    runner
        .run(&strat, |(p1, p2)| {
            verify_pair(&p1, &p2, &probes);
            Ok(())
        })
        .expect("2000 CIDR ACL pairs");
}

#[test]
fn differential_fuzz_subsumes_and_top_level_api_2000() {
    let probes = common::boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (common::arb_iam_policy(true), common::arb_iam_policy(true));
    runner
        .run(&strat, |(p1, p2)| {
            verify_pair(&p1, &p2, &probes);
            match check_subsumes(&p1, &p2).expect("subsumes") {
                SubsumesVerdict::Subsumes => {
                    for r in &probes {
                        if eval_concrete(&p1, r).allowed {
                            assert!(eval_concrete(&p2, r).allowed);
                        }
                    }
                }
                SubsumesVerdict::NotSubsumed { counterexample } => {
                    assert!(
                        counterexample.old_decision.allowed && !counterexample.new_decision.allowed
                    );
                }
            }
            Ok(())
        })
        .expect("2000 subsumes + diff pairs");

    let p = policy_ir::iam::parse_iam_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
    )
    .unwrap();
    assert_eq!(diff_policies(&p, &p).unwrap(), DiffVerdict::Equivalent);
    assert_eq!(check_subsumes(&p, &p).unwrap(), SubsumesVerdict::Subsumes);
}

#[test]
fn boundary_probes_count_matches_expected_constant() {
    let probes = common::boundary_probes();
    assert_eq!(common::EXPECTED_BOUNDARY_PROBES, 144);
    assert_eq!(probes.len(), common::EXPECTED_BOUNDARY_PROBES);
    let distinct_triples: BTreeSet<_> = probes
        .iter()
        .map(|p| (p.resource.as_str(), p.action.as_str(), p.source_ip))
        .collect();
    assert_eq!(
        distinct_triples.len(),
        common::EXPECTED_BOUNDARY_PROBES,
        "boundary probes must be pairwise distinct on (resource, action, source_ip)"
    );
}
