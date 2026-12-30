#[path = "../../../policy-ir/tests/common/ref_oracles.rs"]
pub mod ref_oracles;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use policy_ir::{
    Atom, BoolExpr, CidrBlock, CidrTarget, ConcreteRequest, ContextValue, Dialect, Effect,
    NumericCmp, PolicyIr, PolicySemantics, Statement, StringField, StringPattern,
};
use proptest::prelude::*;

const ACTIONS: &[&str] = &[
    "s3:GetObject",
    "s3:get*",
    "S3:Put*",
    "s3:Get?bject",
    "iam:*",
    "*",
];
const RESOURCES: &[&str] = &[
    "arn:aws:s3:::app/*",
    "arn:aws:s3:::app/secret/*",
    "arn:aws:s3:::app/secret",
    "arn:aws:s3:::app/data?",
    "/api/v1/",
    "/api/v1/admin",
    "*",
];
const PRINCIPALS: &[&str] = &[
    "arn:aws:iam::111122223333:role/app",
    "arn:aws:iam::111122223333:role/admin",
    "spiffe://cluster.local/ns/web/sa/fe",
];
const CIDRS: &[&str] = &[
    "192.0.2.0/24",
    "192.0.2.0/25",
    "192.0.2.128/25",
    "192.0.2.5/32",
    "198.51.100.0/24",
    "::ffff:192.0.2.0/120",
    "2001:db8::/32",
    "0.0.0.0/0",
    "::/0",
];
const TAG_PATS: &[&str] = &["prod-*", "prod-1", "dev*", "stage?"];

pub fn arb_cidr_atom() -> impl Strategy<Value = BoolExpr> {
    (prop::sample::select(CIDRS), any::<bool>(), any::<bool>()).prop_map(
        |(raw, negated, if_exists)| {
            let cidr = CidrBlock::parse(raw).unwrap();
            let in_cidr = BoolExpr::Atom(Atom::IpInCidr {
                target: CidrTarget::SourceIp,
                cidr,
            });
            let inner = if negated {
                BoolExpr::negate(in_cidr)
            } else {
                in_cidr
            };
            let pres = BoolExpr::Atom(Atom::IpPresent {
                target: CidrTarget::SourceIp,
            });
            if if_exists {
                BoolExpr::or(vec![BoolExpr::negate(pres), inner])
            } else {
                BoolExpr::and(vec![pres, inner])
            }
        },
    )
}

pub fn arb_iam_stmt(with_conds: bool) -> impl Strategy<Value = Statement> {
    (
        prop_oneof![Just(Effect::Allow), Just(Effect::Deny)],
        prop::sample::select(ACTIONS),
        any::<bool>(),
        prop::sample::select(RESOURCES),
        any::<bool>(),
        0u8..6u8,
        prop::sample::select(TAG_PATS),
        any::<bool>(),
        arb_cidr_atom(),
    )
        .prop_map(
            move |(eff, act, not_act, res, not_res, cond_kind, tag_pat, if_exists, cidr_e)| {
                let mut clauses = Vec::new();
                let a = if act == "*" {
                    BoolExpr::True
                } else {
                    BoolExpr::Atom(Atom::StringMatch {
                        field: StringField::Action,
                        pattern: StringPattern::Glob {
                            pattern: act.to_string(),
                            case_sensitive: false,
                        },
                    })
                };
                clauses.push(if not_act { BoolExpr::negate(a) } else { a });
                let r = if res == "*" {
                    BoolExpr::True
                } else {
                    BoolExpr::Atom(Atom::StringMatch {
                        field: StringField::Resource,
                        pattern: StringPattern::Glob {
                            pattern: res.to_string(),
                            case_sensitive: true,
                        },
                    })
                };
                clauses.push(if not_res { BoolExpr::negate(r) } else { r });

                if with_conds {
                    match cond_kind {
                        1 => {
                            let pres = BoolExpr::Atom(Atom::ContextPresent {
                                key: "env".to_string(),
                            });
                            let m = BoolExpr::Atom(Atom::StringMatch {
                                field: StringField::Context("env".to_string()),
                                pattern: StringPattern::Glob {
                                    pattern: tag_pat.to_string(),
                                    case_sensitive: true,
                                },
                            });
                            let inner = BoolExpr::negate(m);
                            clauses.push(if if_exists {
                                BoolExpr::or(vec![BoolExpr::negate(pres), inner])
                            } else {
                                BoolExpr::and(vec![pres, inner])
                            });
                        }
                        2 => clauses.push(cidr_e),
                        3 => clauses.push(BoolExpr::Atom(Atom::BoolContextEq {
                            key: "secure".to_string(),
                            expected: if_exists,
                        })),
                        4 => clauses.push(BoolExpr::Atom(Atom::IntContextCmp {
                            key: "age".to_string(),
                            cmp: if if_exists {
                                NumericCmp::Le
                            } else {
                                NumericCmp::Gt
                            },
                            rhs: 100,
                        })),
                        5 => {
                            let p = BoolExpr::Atom(Atom::ContextPresent {
                                key: "env".to_string(),
                            });
                            clauses.push(if if_exists { BoolExpr::negate(p) } else { p });
                        }
                        _ => {}
                    }
                }
                Statement {
                    id: "s".to_string(),
                    effect: eff,
                    expr: BoolExpr::and(clauses),
                }
            },
        )
}

pub fn arb_iam_policy(with_conds: bool) -> impl Strategy<Value = PolicyIr> {
    prop::collection::vec(arb_iam_stmt(with_conds), 1..=5).prop_map(|mut stmts| {
        for (i, s) in stmts.iter_mut().enumerate() {
            s.id = format!("iam_{i}");
        }
        PolicyIr {
            dialect: Dialect::Iam,
            semantics: PolicySemantics::ExplicitDenyOverrides,
            statements: stmts,
        }
    })
}

pub fn arb_envoy_policy() -> impl Strategy<Value = PolicyIr> {
    let perm = (
        prop::sample::select(&["/api/v1/", "/api/v1/admin", "/health", "/v2"][..]),
        0u8..4u8,
        any::<bool>(),
        prop::sample::select(&[(80u16, 80u16), (443, 443), (8000, 8080), (0, 65535)][..]),
    )
        .prop_map(|(path, kind, neg, (pmin, pmax))| {
            let pat = match kind {
                0 => StringPattern::Exact {
                    value: path.into(),
                    case_sensitive: true,
                },
                1 => StringPattern::Prefix {
                    value: path.into(),
                    case_sensitive: true,
                },
                2 => StringPattern::Suffix {
                    value: path.into(),
                    case_sensitive: false,
                },
                _ => StringPattern::Contains {
                    value: "v1".into(),
                    case_sensitive: true,
                },
            };
            let p_expr = BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Resource,
                pattern: pat,
            });
            let p_expr = if neg {
                BoolExpr::negate(p_expr)
            } else {
                p_expr
            };
            BoolExpr::and(vec![
                p_expr,
                BoolExpr::Atom(Atom::PortRange {
                    min: pmin,
                    max: pmax,
                }),
            ])
        });
    let prin = prop_oneof![
        Just(BoolExpr::True),
        arb_cidr_atom(),
        prop::sample::select(PRINCIPALS).prop_map(|p| BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Principal,
            pattern: StringPattern::Exact {
                value: p.into(),
                case_sensitive: true
            },
        })),
    ];
    let stmt = (
        prop_oneof![Just(Effect::Allow), Just(Effect::Deny)],
        perm,
        prin,
    )
        .prop_map(|(effect, pm, pr)| Statement {
            id: "e".into(),
            effect,
            expr: BoolExpr::and(vec![pm, pr]),
        });
    prop::collection::vec(stmt, 1..=4).prop_map(|mut stmts| {
        for (i, s) in stmts.iter_mut().enumerate() {
            s.id = format!("envoy_{i}");
        }
        PolicyIr {
            dialect: Dialect::Envoy,
            semantics: PolicySemantics::ExplicitDenyOverrides,
            statements: stmts,
        }
    })
}

pub fn arb_cidr_policy() -> impl Strategy<Value = PolicyIr> {
    let rule = (
        prop_oneof![Just(Effect::Allow), Just(Effect::Deny)],
        prop::sample::select(CIDRS),
        prop::sample::select(&[(0u16, 65535u16), (443, 443), (80, 443), (8000, 8080)][..]),
        prop::sample::select(&[None, Some(6u8), Some(17u8)][..]),
    )
        .prop_map(|(effect, raw, (min, max), proto)| {
            let cidr = CidrBlock::parse(raw).unwrap();
            let mut cs = vec![
                BoolExpr::Atom(Atom::IpPresent {
                    target: CidrTarget::SourceIp,
                }),
                BoolExpr::Atom(Atom::IpInCidr {
                    target: CidrTarget::SourceIp,
                    cidr,
                }),
                BoolExpr::Atom(Atom::PortRange { min, max }),
            ];
            if let Some(p) = proto {
                cs.push(BoolExpr::Atom(Atom::ProtoEq { proto: p }));
            }
            Statement {
                id: "c".into(),
                effect,
                expr: BoolExpr::and(cs),
            }
        });
    (
        any::<bool>(),
        any::<bool>(),
        prop::collection::vec(rule, 1..=5),
    )
        .prop_map(|(first_match, default_allow, mut stmts)| {
            for (i, s) in stmts.iter_mut().enumerate() {
                s.id = format!("cidr_{i}");
            }
            let semantics = if first_match {
                PolicySemantics::FirstMatch { default_allow }
            } else {
                PolicySemantics::ExplicitDenyOverrides
            };
            PolicyIr {
                dialect: Dialect::Cidr,
                semantics,
                statements: stmts,
            }
        })
}

pub const EXPECTED_BOUNDARY_PROBES: usize = 144;

pub fn boundary_probes() -> Vec<ConcreteRequest> {
    let ips = [
        None,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 127))),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 128))),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))),
    ];
    let actions = [
        "s3:GetObject",
        "S3:getObject",
        "s3:PutObject",
        "iam:CreateUser",
    ];
    let resources = [
        "arn:aws:s3:::app/ok",
        "arn:aws:s3:::app/secret/k",
        "arn:aws:s3:::app/secret",
        "/api/v1/items",
        "/api/v1/admin",
        "/health",
    ];
    let ports = [80u16, 443, 8000, 8081];
    let envs = [None, Some("prod-1"), Some("dev-2"), Some("stage1")];
    let mut out = Vec::with_capacity(EXPECTED_BOUNDARY_PROBES);
    for (idx, &res) in resources.iter().enumerate() {
        for &act in &actions {
            for &ip in &ips {
                let mut ctx = BTreeMap::new();
                if let Some(e) = envs[(idx + out.len()) % envs.len()] {
                    ctx.insert("env".to_string(), ContextValue::String(e.to_string()));
                }
                if out.len() % 2 == 0 {
                    ctx.insert("secure".to_string(), ContextValue::Bool(out.len() % 4 == 0));
                    ctx.insert(
                        "age".to_string(),
                        ContextValue::Int(if out.len() % 3 == 0 { 50 } else { 150 }),
                    );
                }
                out.push(ConcreteRequest {
                    principal: PRINCIPALS[out.len() % PRINCIPALS.len()].to_string(),
                    action: act.to_string(),
                    resource: res.to_string(),
                    source_ip: ip,
                    dst_port: ports[out.len() % ports.len()],
                    proto: if out.len() % 2 == 0 { 6 } else { 17 },
                    context: ctx,
                });
            }
        }
    }
    assert_eq!(
        out.len(),
        EXPECTED_BOUNDARY_PROBES,
        "boundary_probes count drifted"
    );
    out
}

pub const EXPECTED_K8S_RBAC_PROBES: usize = 144;
pub const EXPECTED_K8S_NETPOL_PROBES: usize = 144;

/// Raw AWS Organizations SCP hierarchy + member-account identity policy JSON bundle.
#[derive(Clone, Debug)]
pub struct RawScpBundle {
    pub scp_layers: Vec<Vec<String>>,
    pub identity: String,
}

#[allow(clippy::too_many_arguments)]
fn build_raw_iam_stmt_json(
    sid: &str,
    eff: &str,
    act: &str,
    not_act: bool,
    res: &str,
    not_res: bool,
    cond_kind: u8,
    tag_pat: &str,
    if_exists: bool,
    cidr_raw: &str,
) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    obj.insert("Sid".into(), serde_json::Value::String(sid.to_string()));
    obj.insert("Effect".into(), serde_json::Value::String(eff.to_string()));
    obj.insert(
        if not_act { "NotAction" } else { "Action" }.into(),
        serde_json::Value::String(act.to_string()),
    );
    obj.insert(
        if not_res { "NotResource" } else { "Resource" }.into(),
        serde_json::Value::String(res.to_string()),
    );
    match cond_kind {
        1 => {
            let op = if if_exists {
                "StringNotLikeIfExists"
            } else {
                "StringNotLike"
            };
            obj.insert(
                "Condition".into(),
                serde_json::json!({ op: { "env": tag_pat } }),
            );
        }
        2 => {
            let op = if if_exists {
                "StringEqualsIfExists"
            } else {
                "StringEquals"
            };
            obj.insert(
                "Condition".into(),
                serde_json::json!({ op: { "env": "prod-1" } }),
            );
        }
        3 => {
            let op = if if_exists {
                "NotIpAddress"
            } else {
                "IpAddress"
            };
            obj.insert(
                "Condition".into(),
                serde_json::json!({ op: { "aws:SourceIp": cidr_raw } }),
            );
        }
        4 => {
            let op = if if_exists { "BoolIfExists" } else { "Bool" };
            obj.insert(
                "Condition".into(),
                serde_json::json!({ op: { "secure": if_exists } }),
            );
        }
        5 => {
            obj.insert(
                "Condition".into(),
                serde_json::json!({ "Null": { "env": if_exists } }),
            );
        }
        _ => {}
    }
    serde_json::Value::Object(obj)
}

fn arb_raw_iam_doc(is_scp: bool) -> impl Strategy<Value = String> {
    let stmt = (
        prop_oneof![Just("Allow"), Just("Deny")],
        prop::sample::select(ACTIONS),
        any::<bool>(),
        prop::sample::select(RESOURCES),
        any::<bool>(),
        0u8..6u8,
        prop::sample::select(TAG_PATS),
        any::<bool>(),
        prop::sample::select(CIDRS),
    );
    (any::<bool>(), prop::collection::vec(stmt, 1..=3)).prop_map(move |(include_full, rows)| {
        let mut stmts = Vec::with_capacity(rows.len() + 1);
        if is_scp && include_full {
            stmts.push(serde_json::json!({
                "Sid": "FullAccess",
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*"
            }));
        }
        for (idx, (eff, act, na, res, nr, ck, tp, ie, cidr)) in rows.into_iter().enumerate() {
            let sid = format!("{}_{idx}", if is_scp { "Scp" } else { "Id" });
            stmts.push(build_raw_iam_stmt_json(
                &sid, eff, act, na, res, nr, ck, tp, ie, cidr,
            ));
        }
        serde_json::json!({
            "Version": "2012-10-17",
            "Statement": stmts
        })
        .to_string()
    })
}

pub fn arb_scp_effective_raw() -> impl Strategy<Value = RawScpBundle> {
    let layer = prop::collection::vec(arb_raw_iam_doc(true), 1..=2);
    (prop::collection::vec(layer, 1..=2), arb_raw_iam_doc(false)).prop_map(
        |(scp_layers, identity)| RawScpBundle {
            scp_layers,
            identity,
        },
    )
}

pub fn arb_k8s_rbac_raw() -> impl Strategy<Value = String> {
    const RBAC_VERBS: &[&str] = &["get", "list", "create", "delete", "*"];
    const RBAC_GROUPS: &[&str] = &["", "apps", "*"];
    const RBAC_RES: &[&str] = &[
        "pods",
        "pods/log",
        "pods/exec",
        "pods/*",
        "*/exec",
        "secrets",
        "deployments",
        "*",
    ];
    const RBAC_NONRES: &[&str] = &["/healthz", "/readyz", "/api/**", "*"];
    const RBAC_RNAMES: &[&str] = &["", "app-tls", "other"];

    let res_rule = (
        prop::collection::vec(prop::sample::select(RBAC_VERBS), 0..=2),
        prop::collection::vec(prop::sample::select(RBAC_GROUPS), 0..=2),
        prop::collection::vec(prop::sample::select(RBAC_RES), 0..=2),
        prop::option::of(prop::collection::vec(
            prop::sample::select(RBAC_RNAMES),
            0..=2,
        )),
    )
        .prop_map(|(verbs, groups, res, rnames)| {
            let mut m = serde_json::Map::new();
            m.insert("apiGroups".into(), serde_json::json!(groups));
            m.insert("resources".into(), serde_json::json!(res));
            m.insert("verbs".into(), serde_json::json!(verbs));
            if let Some(rn) = rnames {
                m.insert("resourceNames".into(), serde_json::json!(rn));
            }
            serde_json::Value::Object(m)
        });

    let nonres_rule = (
        prop::collection::vec(prop::sample::select(RBAC_VERBS), 0..=2),
        prop::collection::vec(prop::sample::select(RBAC_NONRES), 0..=2),
    )
        .prop_map(|(verbs, urls)| {
            serde_json::json!({
                "nonResourceURLs": urls,
                "verbs": verbs
            })
        });

    let role_strat = (
        prop::sample::select(&["prod", "dev"][..]),
        prop::collection::vec(res_rule.clone(), 0..=3),
    )
        .prop_map(|(ns, rules)| {
            serde_json::json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "fuzz-role", "namespace": ns, "resourceVersion": "1"},
                "rules": rules
            })
            .to_string()
        });

    let clusterrole_strat = prop::collection::vec(prop_oneof![res_rule, nonres_rule], 0..=3)
        .prop_map(|rules| {
            serde_json::json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "fuzz-cr", "uid": "u-1"},
                "rules": rules
            })
            .to_string()
        });

    prop_oneof![role_strat, clusterrole_strat]
}

pub fn arb_k8s_netpol_raw() -> impl Strategy<Value = String> {
    let label_sel = (0u8..6u8).prop_map(|kind| match kind {
        0 => serde_json::json!({}),
        1 => serde_json::json!({"matchLabels": {"app": "api"}}),
        2 => serde_json::json!({"matchLabels": {"app": "db"}}),
        3 => serde_json::json!({"matchExpressions": [{"key": "app", "operator": "In", "values": ["api", "web"]}]}),
        4 => serde_json::json!({"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["blocked"]}]}),
        _ => serde_json::json!({"matchExpressions": [{"key": "quarantine", "operator": "DoesNotExist"}]}),
    });

    let ns_sel = (0u8..5u8).prop_map(|kind| match kind {
        0 => serde_json::json!({}),
        1 => serde_json::json!({"matchLabels": {"kubernetes.io/metadata.name": "prod"}}),
        2 => serde_json::json!({"matchLabels": {"env": "prod"}}),
        3 => serde_json::json!({"matchExpressions": [{"key": "env", "operator": "Exists"}]}),
        _ => serde_json::json!({"matchExpressions": [{"key": "env", "operator": "NotIn", "values": ["blocked"]}]}),
    });

    let peer = (0u8..10u8, label_sel.clone(), ns_sel).prop_map(|(kind, ps, nss)| match kind {
        0 => serde_json::json!({"ipBlock": {"cidr": "192.0.2.0/24"}}),
        1 => serde_json::json!({"ipBlock": {"cidr": "192.0.2.0/24", "except": ["192.0.2.128/25"]}}),
        2 => serde_json::json!({"ipBlock": {"cidr": "192.0.2.0/24", "except": ["192.0.2.0/25", "192.0.2.128/25"]}}),
        3 => serde_json::json!({"ipBlock": {"cidr": "0.0.0.0/0"}}),
        4 => serde_json::json!({"ipBlock": {"cidr": "2001:db8::/32", "except": ["2001:db8:cafe::/48"]}}),
        5 => serde_json::json!({"ipBlock": {"cidr": "::/0"}}),
        6 => serde_json::json!({"ipBlock": {"cidr": "::/0", "except": ["2001:db8::/32"]}}),
        7 => serde_json::json!({"podSelector": ps}),
        8 => serde_json::json!({"namespaceSelector": nss}),
        _ => serde_json::json!({"podSelector": ps, "namespaceSelector": nss}),
    });

    let port = (0u8..5u8).prop_map(|kind| match kind {
        0 => serde_json::json!({"protocol": "TCP", "port": 443}),
        1 => serde_json::json!({"protocol": "TCP", "port": 8000, "endPort": 8080}),
        2 => serde_json::json!({"protocol": "UDP", "port": 53}),
        3 => serde_json::json!({"protocol": "SCTP", "port": 38412}),
        _ => serde_json::json!({"protocol": "TCP"}),
    });

    let in_rule = (
        prop::option::of(prop::collection::vec(peer.clone(), 0..=2)),
        prop::option::of(prop::collection::vec(port.clone(), 0..=2)),
    )
        .prop_map(|(from, ports)| {
            let mut m = serde_json::Map::new();
            if let Some(f) = from {
                m.insert("from".into(), serde_json::Value::Array(f));
            }
            if let Some(p) = ports {
                m.insert("ports".into(), serde_json::Value::Array(p));
            }
            serde_json::Value::Object(m)
        });

    let eg_rule = (
        prop::option::of(prop::collection::vec(peer, 0..=2)),
        prop::option::of(prop::collection::vec(port, 0..=2)),
    )
        .prop_map(|(to, ports)| {
            let mut m = serde_json::Map::new();
            if let Some(t) = to {
                m.insert("to".into(), serde_json::Value::Array(t));
            }
            if let Some(p) = ports {
                m.insert("ports".into(), serde_json::Value::Array(p));
            }
            serde_json::Value::Object(m)
        });

    let pt_mode = 0u8..5u8;
    (
        prop::sample::select(&["prod", "dev"][..]),
        label_sel,
        pt_mode,
        prop::option::of(prop::collection::vec(in_rule, 0..=2)),
        prop::option::of(prop::collection::vec(eg_rule, 0..=2)),
    )
        .prop_map(|(ns, pod_sel, ptm, ingress, egress)| {
            let mut spec = serde_json::Map::new();
            spec.insert("podSelector".into(), pod_sel);
            match ptm {
                0 => {} // omitted
                1 => {
                    spec.insert("policyTypes".into(), serde_json::json!([]));
                }
                2 => {
                    spec.insert("policyTypes".into(), serde_json::json!(["Ingress"]));
                }
                3 => {
                    spec.insert("policyTypes".into(), serde_json::json!(["Egress"]));
                }
                _ => {
                    spec.insert(
                        "policyTypes".into(),
                        serde_json::json!(["Ingress", "Egress"]),
                    );
                }
            }
            if let Some(ing) = ingress {
                spec.insert("ingress".into(), serde_json::Value::Array(ing));
            }
            if let Some(eg) = egress {
                spec.insert("egress".into(), serde_json::Value::Array(eg));
            }
            serde_json::json!({
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {"name": "fuzz-np", "namespace": ns, "resourceVersion": "7"},
                "spec": serde_json::Value::Object(spec),
                "status": {}
            })
            .to_string()
        })
}

pub fn k8s_rbac_boundary_probes() -> Vec<ConcreteRequest> {
    let rbac_verbs = ["get", "list", "create", "delete"];
    let rbac_res = [
        "pods",
        "pods/log",
        "pods/exec",
        "pods/*",
        "/exec",
        "secrets",
        "deployments",
        "/healthz",
        "/api/v1/nodes",
    ];
    let rbac_scopes: [(Option<&str>, Option<&str>); 4] = [
        (Some(""), Some("prod")),
        (Some(""), Some("dev")),
        (Some("apps"), Some("prod")),
        (None, None),
    ];
    let rnames = [None, Some("app-tls"), Some("")];
    let mut out = Vec::with_capacity(EXPECTED_K8S_RBAC_PROBES);
    for &verb in &rbac_verbs {
        for &res in &rbac_res {
            for &(ag, ns) in &rbac_scopes {
                let mut ctx = BTreeMap::new();
                if let Some(g) = ag {
                    ctx.insert("k8s:apigroup".into(), ContextValue::String(g.into()));
                }
                if let Some(n) = ns {
                    ctx.insert("k8s:namespace".into(), ContextValue::String(n.into()));
                }
                if ag.is_some() {
                    if let Some(rn) = rnames[out.len() % rnames.len()] {
                        ctx.insert("k8s:resourcename".into(), ContextValue::String(rn.into()));
                    }
                }
                out.push(ConcreteRequest {
                    principal: String::new(),
                    action: verb.to_string(),
                    resource: res.to_string(),
                    source_ip: None,
                    dst_port: 0,
                    proto: 0,
                    context: ctx,
                });
            }
        }
    }
    assert_eq!(out.len(), EXPECTED_K8S_RBAC_PROBES);
    out
}

pub fn k8s_netpol_boundary_probes() -> Vec<ConcreteRequest> {
    let dirs = ["ingress", "egress"];
    let pod_targets: [(&str, &str, Option<&str>); 3] = [
        ("prod", "api", None),
        ("prod", "db", Some("blocked")),
        ("dev", "api", Some("ok")),
    ];
    let peer_targets: [(Option<&str>, Option<&str>, Option<&str>); 4] = [
        (None, None, None),
        (Some("api"), Some("prod"), Some("prod")),
        (Some("db"), Some("dev"), Some("dev")),
        (Some("web"), Some("prod"), None),
    ];
    let net_endpoints: [(Option<IpAddr>, u16, u8); 6] = [
        (None, 443, 6),
        (Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))), 443, 6),
        (Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 200))), 8040, 6),
        (Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))), 53, 17),
        (
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1))),
            38412,
            132,
        ),
        (
            Some(IpAddr::V6(Ipv6Addr::new(
                0x2001, 0x0db8, 0xcafe, 0, 0, 0, 0, 1,
            ))),
            80,
            6,
        ),
    ];

    let mut out = Vec::with_capacity(EXPECTED_K8S_NETPOL_PROBES);
    for &dir in &dirs {
        for &(pod_ns, pod_app, pod_tier) in &pod_targets {
            for &(peer_app, peer_ns_name, peer_env) in &peer_targets {
                for &(ip, port, proto) in &net_endpoints {
                    let mut ctx = BTreeMap::new();
                    ctx.insert("k8s:direction".into(), ContextValue::String(dir.into()));
                    ctx.insert("k8s:namespace".into(), ContextValue::String(pod_ns.into()));
                    ctx.insert(
                        "k8s:pod_label/app".into(),
                        ContextValue::String(pod_app.into()),
                    );
                    if let Some(t) = pod_tier {
                        ctx.insert("k8s:pod_label/tier".into(), ContextValue::String(t.into()));
                    }
                    if out.len() % 5 == 0 {
                        ctx.insert(
                            "k8s:pod_label/quarantine".into(),
                            ContextValue::String("true".into()),
                        );
                    }
                    if let Some(pa) = peer_app {
                        ctx.insert(
                            "k8s:peer_pod_label/app".into(),
                            ContextValue::String(pa.into()),
                        );
                    }
                    if let Some(pns) = peer_ns_name {
                        ctx.insert(
                            "k8s:peer_ns_label/kubernetes.io/metadata.name".into(),
                            ContextValue::String(pns.into()),
                        );
                    }
                    if let Some(pe) = peer_env {
                        ctx.insert(
                            "k8s:peer_ns_label/env".into(),
                            ContextValue::String(pe.into()),
                        );
                    }
                    out.push(ConcreteRequest {
                        principal: String::new(),
                        action: String::new(),
                        resource: String::new(),
                        source_ip: ip,
                        dst_port: port,
                        proto,
                        context: ctx,
                    });
                }
            }
        }
    }
    assert_eq!(out.len(), EXPECTED_K8S_NETPOL_PROBES);
    out
}
