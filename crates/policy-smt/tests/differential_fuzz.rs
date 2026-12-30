mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use policy_ir::{
    eval_concrete, infer_context_kinds, intersect_effective_policy, parse_k8s_netpol,
    parse_k8s_rbac, parse_policy, parse_scp_policy, ConcreteRequest, ContextKind, ContextValue,
    Dialect, PolicyIr,
};
use policy_smt::solver::{check_subsumes, diff_classify, diff_policies};
use policy_smt::{Counterexample, DeltaClassification, DiffVerdict, SubsumesVerdict};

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

#[test]
fn k8s_boundary_probes_counts_match_expected_constants() {
    let rbac_probes = common::k8s_rbac_boundary_probes();
    assert_eq!(common::EXPECTED_K8S_RBAC_PROBES, 144);
    assert_eq!(rbac_probes.len(), common::EXPECTED_K8S_RBAC_PROBES);
    let distinct_rbac: BTreeSet<_> = rbac_probes
        .iter()
        .map(|p| {
            (
                p.action.as_str(),
                p.resource.as_str(),
                p.context.get("k8s:apigroup").map(|v| format!("{v:?}")),
                p.context.get("k8s:namespace").map(|v| format!("{v:?}")),
            )
        })
        .collect();
    assert_eq!(distinct_rbac.len(), common::EXPECTED_K8S_RBAC_PROBES);

    let np_probes = common::k8s_netpol_boundary_probes();
    assert_eq!(common::EXPECTED_K8S_NETPOL_PROBES, 144);
    assert_eq!(np_probes.len(), common::EXPECTED_K8S_NETPOL_PROBES);
    let distinct_np: BTreeSet<_> = np_probes
        .iter()
        .map(|p| {
            (
                p.context.get("k8s:direction").map(|v| format!("{v:?}")),
                p.context.get("k8s:namespace").map(|v| format!("{v:?}")),
                p.context.get("k8s:pod_label/app").map(|v| format!("{v:?}")),
                p.context
                    .get("k8s:peer_pod_label/app")
                    .map(|v| format!("{v:?}")),
                p.context
                    .get("k8s:peer_ns_label/env")
                    .map(|v| format!("{v:?}")),
                p.source_ip,
                p.dst_port,
                p.proto,
            )
        })
        .collect();
    assert_eq!(distinct_np.len(), common::EXPECTED_K8S_NETPOL_PROBES);
    assert!(
        np_probes.iter().any(|p| !p
            .context
            .contains_key("k8s:peer_ns_label/kubernetes.io/metadata.name")),
        "NetworkPolicy boundary probes must include label-less external non-pod peers"
    );
}

fn cx_to_request(
    cx: &Counterexample,
    ctx_kinds: &BTreeMap<String, ContextKind>,
) -> ConcreteRequest {
    let mut context = BTreeMap::new();
    for (k, v) in &cx.context {
        let cv = match ctx_kinds.get(k) {
            Some(ContextKind::Ip) => {
                let ip: IpAddr = v.as_str().unwrap().parse().unwrap();
                ContextValue::Ip(ip)
            }
            Some(ContextKind::Bool) => ContextValue::Bool(v.as_bool().unwrap()),
            Some(ContextKind::Int) => ContextValue::Int(v.as_i64().unwrap()),
            Some(ContextKind::String) | None => match v {
                serde_json::Value::String(s) => ContextValue::String(s.clone()),
                serde_json::Value::Bool(b) => ContextValue::Bool(*b),
                serde_json::Value::Number(n) => ContextValue::Int(n.as_i64().unwrap()),
                other => panic!("unexpected context JSON value {other}"),
            },
        };
        context.insert(k.clone(), cv);
    }
    ConcreteRequest {
        principal: cx.principal.clone(),
        action: cx.action.clone(),
        resource: cx.resource.clone(),
        source_ip: cx.source_ip,
        dst_port: cx.dst_port,
        proto: cx.proto,
        context,
    }
}

fn verify_pair_with_oracle<F1, F2>(
    p1: &PolicyIr,
    p2: &PolicyIr,
    probes: &[ConcreteRequest],
    ref1: F1,
    ref2: F2,
) where
    F1: Fn(&ConcreteRequest) -> bool,
    F2: Fn(&ConcreteRequest) -> bool,
{
    let diff = diff_policies(p1, p2).expect("diff_policies must succeed");
    let cls = diff_classify(p1, p2).expect("diff_classify must succeed");

    // 1. Exact diff_classify <-> diff_policies agreement
    let expected_cls = match &diff {
        DiffVerdict::Equivalent => DeltaClassification::Equivalent,
        DiffVerdict::NonEquivalent {
            escalation: Some(_),
            regression: None,
        } => DeltaClassification::Widened,
        DiffVerdict::NonEquivalent {
            escalation: None,
            regression: Some(_),
        } => DeltaClassification::Narrowed,
        DiffVerdict::NonEquivalent {
            escalation: Some(_),
            regression: Some(_),
        } => DeltaClassification::Both,
        DiffVerdict::NonEquivalent {
            escalation: None,
            regression: None,
        } => unreachable!(),
    };
    assert_eq!(cls.classification, expected_cls);

    // 2. Raw-manifest reference oracle parity + 0 unsound equivalences across all dialect probes
    for r in probes {
        let ir1 = eval_concrete(p1, r).allowed;
        let ir2 = eval_concrete(p2, r).allowed;
        assert_eq!(ir1, ref1(r), "raw oracle mismatch on p1 for probe={r:?}");
        assert_eq!(ir2, ref2(r), "raw oracle mismatch on p2 for probe={r:?}");
        if cls.classification == DeltaClassification::Equivalent {
            assert_eq!(ir1, ir2, "UNSOUND EQUIVALENCE on probe={r:?}");
        }
    }

    // 3. Round-trip verify every minimized witness against BOTH eval_concrete and raw oracles
    let ctx_kinds = infer_context_kinds([p1, p2]).expect("context kinds");
    if let Some(ref w) = cls.widened_witness {
        let req = cx_to_request(&w.counterexample, &ctx_kinds);
        assert!(!eval_concrete(p1, &req).allowed && eval_concrete(p2, &req).allowed);
        assert!(
            !ref1(&req) && ref2(&req),
            "widened witness disagreed with raw oracle"
        );
    }
    if let Some(ref n) = cls.narrowed_witness {
        let req = cx_to_request(&n.counterexample, &ctx_kinds);
        assert!(eval_concrete(p1, &req).allowed && !eval_concrete(p2, &req).allowed);
        assert!(
            ref1(&req) && !ref2(&req),
            "narrowed witness disagreed with raw oracle"
        );
    }
}

fn lower_scp_bundle(b: &common::RawScpBundle) -> PolicyIr {
    let parsed_layers: Vec<Vec<PolicyIr>> = b
        .scp_layers
        .iter()
        .map(|layer| {
            layer
                .iter()
                .map(|raw| parse_scp_policy(raw).expect("valid generated SCP"))
                .collect()
        })
        .collect();
    let refs: Vec<&[PolicyIr]> = parsed_layers.iter().map(Vec::as_slice).collect();
    let id = parse_policy(Dialect::Iam, &b.identity).expect("valid generated identity");
    intersect_effective_policy(&refs, &id).expect("valid SCP intersection")
}

#[test]
fn differential_fuzz_aws_scp_effective_2000() {
    let probes = common::boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (
        common::arb_scp_effective_raw(),
        common::arb_scp_effective_raw(),
    );
    runner
        .run(&strat, |(b1, b2)| {
            let p1 = lower_scp_bundle(&b1);
            let p2 = lower_scp_bundle(&b2);
            let l1_vecs: Vec<Vec<&str>> = b1
                .scp_layers
                .iter()
                .map(|l| l.iter().map(String::as_str).collect())
                .collect();
            let l1_refs: Vec<&[&str]> = l1_vecs.iter().map(Vec::as_slice).collect();
            let l2_vecs: Vec<Vec<&str>> = b2
                .scp_layers
                .iter()
                .map(|l| l.iter().map(String::as_str).collect())
                .collect();
            let l2_refs: Vec<&[&str]> = l2_vecs.iter().map(Vec::as_slice).collect();

            verify_pair_with_oracle(
                &p1,
                &p2,
                &probes,
                |r| common::ref_oracles::ref_eval_aws_scp(&l1_refs, &b1.identity, r),
                |r| common::ref_oracles::ref_eval_aws_scp(&l2_refs, &b2.identity, r),
            );
            Ok(())
        })
        .expect("2000 AWS SCP effective pairs");
}

#[test]
fn differential_fuzz_k8s_rbac_2000() {
    let probes = common::k8s_rbac_boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (common::arb_k8s_rbac_raw(), common::arb_k8s_rbac_raw());
    runner
        .run(&strat, |(raw1, raw2)| {
            let p1 = parse_k8s_rbac(&raw1).expect("valid generated RBAC");
            let p2 = parse_k8s_rbac(&raw2).expect("valid generated RBAC");
            verify_pair_with_oracle(
                &p1,
                &p2,
                &probes,
                |r| common::ref_oracles::ref_eval_k8s_rbac(&raw1, r),
                |r| common::ref_oracles::ref_eval_k8s_rbac(&raw2, r),
            );
            Ok(())
        })
        .expect("2000 K8s RBAC pairs");
}

#[test]
fn differential_fuzz_k8s_netpol_2000() {
    let probes = common::k8s_netpol_boundary_probes();
    let mut runner = proptest::test_runner::TestRunner::new(runner_cfg(2000));
    let strat = (common::arb_k8s_netpol_raw(), common::arb_k8s_netpol_raw());
    runner
        .run(&strat, |(raw1, raw2)| {
            let p1 = parse_k8s_netpol(&raw1).expect("valid generated NetworkPolicy");
            let p2 = parse_k8s_netpol(&raw2).expect("valid generated NetworkPolicy");
            verify_pair_with_oracle(
                &p1,
                &p2,
                &probes,
                |r| common::ref_oracles::ref_eval_k8s_netpol(&raw1, r),
                |r| common::ref_oracles::ref_eval_k8s_netpol(&raw2, r),
            );
            Ok(())
        })
        .expect("2000 K8s NetworkPolicy pairs");
}
