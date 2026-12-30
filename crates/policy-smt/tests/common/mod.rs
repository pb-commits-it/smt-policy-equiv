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
