//! Kubernetes `NetworkPolicy` (`networking.k8s.io/v1`) JSON frontend and isolation-aware IR lowering.
//!
//! Accepts single `NetworkPolicy` objects (including live `kubectl get -o json` exports with
//! standard `ObjectMeta` fields and optional `status`). Multi-object wrappers (`List`,
//! `NetworkPolicyList`, `AdmissionReview`) are rejected fail-closed.
//!
//! Modeling scope:
//! - Compares single `NetworkPolicy` objects in isolation (cluster-wide additive union across
//!   multiple `NetworkPolicy` resources selecting the same pod is outside single-object scope).
//! - For `k8s:direction == "egress"`, `ConcreteRequest.source_ip` models the peer destination IP.
//! - Same-namespace peers (`podSelector` without `namespaceSelector`) unify onto the immutable
//!   `k8s:peer_ns_label/kubernetes.io/metadata.name == metadata.namespace` label.
//! - All selector-based peers (`podSelector` and/or `namespaceSelector`) require
//!   `k8s:peer_ns_label/kubernetes.io/metadata.name` to be present; a request without that key
//!   models a cluster-external (non-pod) peer matched only by omitted/empty `from`/`to` or `ipBlock`.
//! - `ipBlock` matching is address-family-scoped: IPv4 CIDRs match only IPv4 addresses, and IPv6
//!   CIDRs (including `::/0`) exclude the IPv4-mapped `::ffff:0:0/96` range so they match only IPv6.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::Deserialize;
use serde_json::Value;

use crate::error::{check_input_size, check_smt_unicode, ParseError, MAX_STATEMENTS};
use crate::ir::{
    infer_context_kinds, validate_policy_unicode, Atom, BoolExpr, CidrBlock, CidrTarget, Dialect,
    Effect, PolicyIr, PolicySemantics, Statement, StringField, StringPattern,
};

const PEER_NS_NAME_KEY: &str = "k8s:peer_ns_label/kubernetes.io/metadata.name";

/// Canonical 128-bit CIDR range `::ffff:0:0/96` where IPv4 addresses are embedded in `PolicyIr`.
const IPV4_MAPPED_V6_CIDR: CidrBlock = CidrBlock {
    network: 0x0000_0000_0000_0000_0000_ffff_0000_0000,
    prefix_len: 96,
};

#[derive(Debug, Deserialize)]
struct RawObjectMeta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkPolicyManifest {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    metadata: RawObjectMeta,
    spec: RawNetworkPolicySpec,
    #[serde(rename = "status", default)]
    _status: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkPolicySpec {
    #[serde(rename = "podSelector", default)]
    pod_selector: Option<RawLabelSelector>,
    #[serde(rename = "policyTypes", default)]
    policy_types: Option<Vec<String>>,
    #[serde(default)]
    ingress: Option<Vec<RawNetworkPolicyIngressRule>>,
    #[serde(default)]
    egress: Option<Vec<RawNetworkPolicyEgressRule>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkPolicyIngressRule {
    #[serde(default)]
    from: Option<Vec<RawNetworkPolicyPeer>>,
    #[serde(default)]
    ports: Option<Vec<RawNetworkPolicyPort>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkPolicyEgressRule {
    #[serde(default)]
    to: Option<Vec<RawNetworkPolicyPeer>>,
    #[serde(default)]
    ports: Option<Vec<RawNetworkPolicyPort>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkPolicyPeer {
    #[serde(rename = "podSelector", default)]
    pod_selector: Option<RawLabelSelector>,
    #[serde(rename = "namespaceSelector", default)]
    namespace_selector: Option<RawLabelSelector>,
    #[serde(rename = "ipBlock", default)]
    ip_block: Option<RawIpBlock>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIpBlock {
    cidr: String,
    #[serde(default)]
    except: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNetworkPolicyPort {
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    port: Option<Value>,
    #[serde(rename = "endPort", default)]
    end_port: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLabelSelector {
    #[serde(rename = "matchLabels", default)]
    match_labels: Option<BTreeMap<String, String>>,
    #[serde(rename = "matchExpressions", default)]
    match_expressions: Option<Vec<RawLabelSelectorRequirement>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLabelSelectorRequirement {
    key: String,
    operator: String,
    #[serde(default)]
    values: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

/// Parse a standalone Kubernetes `NetworkPolicy` JSON manifest into `PolicyIr`.
pub fn parse_k8s_netpol(input: &str) -> Result<PolicyIr, ParseError> {
    check_input_size(input)?;
    let val: Value = serde_json::from_str(input).map_err(|e| ParseError::Json(e.to_string()))?;

    if let Some(kind) = val.get("kind").and_then(Value::as_str) {
        if kind == "List" || kind.ends_with("List") || kind == "AdmissionReview" {
            return Err(ParseError::InvalidSchema(format!(
                "unsupported Kubernetes wrapper kind `{kind}`; extract a single NetworkPolicy object"
            )));
        }
    }

    let raw: RawNetworkPolicyManifest =
        serde_json::from_value(val).map_err(|e| ParseError::Json(e.to_string()))?;

    if raw.api_version != "networking.k8s.io/v1" {
        return Err(ParseError::InvalidSchema(format!(
            "unsupported Kubernetes NetworkPolicy apiVersion `{}` (expected `networking.k8s.io/v1`)",
            raw.api_version
        )));
    }
    if raw.kind != "NetworkPolicy" {
        return Err(ParseError::InvalidSchema(format!(
            "unsupported Kubernetes NetworkPolicy kind `{}` (expected `NetworkPolicy`)",
            raw.kind
        )));
    }

    let name = raw
        .metadata
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ParseError::InvalidSchema("NetworkPolicy metadata.name must be non-empty".to_string())
        })?;
    let namespace = raw
        .metadata
        .namespace
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ParseError::InvalidSchema(
                "NetworkPolicy metadata.namespace must be non-empty".to_string(),
            )
        })?;
    check_smt_unicode(name)?;
    check_smt_unicode(namespace)?;

    let ingress_rules = raw.spec.ingress.as_deref().unwrap_or(&[]);
    let egress_rules = raw.spec.egress.as_deref().unwrap_or(&[]);
    let total_stmts = 1usize
        .saturating_add(ingress_rules.len())
        .saturating_add(egress_rules.len());
    if total_stmts > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    let (isolate_ingress, isolate_egress) = match raw.spec.policy_types.as_deref() {
        None | Some([]) => (true, !egress_rules.is_empty()),
        Some(pts) => {
            let mut has_in = false;
            let mut has_eg = false;
            for pt in pts {
                match pt.as_str() {
                    "Ingress" => has_in = true,
                    "Egress" => has_eg = true,
                    other => {
                        return Err(ParseError::InvalidSchema(format!(
                            "unsupported NetworkPolicy policyType `{other}` (expected `Ingress` or `Egress`)"
                        )));
                    }
                }
            }
            (has_in, has_eg)
        }
    };

    let dir_in = BoolExpr::and(vec![
        BoolExpr::Atom(Atom::ContextPresent {
            key: "k8s:direction".to_string(),
        }),
        BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Context("k8s:direction".to_string()),
            pattern: StringPattern::Exact {
                value: "ingress".to_string(),
                case_sensitive: true,
            },
        }),
    ]);
    let dir_eg = BoolExpr::and(vec![
        BoolExpr::Atom(Atom::ContextPresent {
            key: "k8s:direction".to_string(),
        }),
        BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Context("k8s:direction".to_string()),
            pattern: StringPattern::Exact {
                value: "egress".to_string(),
                case_sensitive: true,
            },
        }),
    ]);
    let valid_dir = BoolExpr::or(vec![dir_in.clone(), dir_eg.clone()]);

    let mut iso_dirs = Vec::new();
    if isolate_ingress {
        iso_dirs.push(dir_in.clone());
    }
    if isolate_egress {
        iso_dirs.push(dir_eg.clone());
    }
    let isolated_dir = BoolExpr::or(iso_dirs);

    let pod_sel = lower_label_selector(raw.spec.pod_selector.as_ref(), "k8s:pod_label/")?;
    let target_pod = BoolExpr::and(vec![
        BoolExpr::Atom(Atom::ContextPresent {
            key: "k8s:namespace".to_string(),
        }),
        BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Context("k8s:namespace".to_string()),
            pattern: StringPattern::Exact {
                value: namespace.to_string(),
                case_sensitive: true,
            },
        }),
        pod_sel,
    ]);

    let mut statements = Vec::with_capacity(total_stmts);
    statements.push(Statement {
        id: "__k8s_netpol_unisolated".to_string(),
        effect: Effect::Allow,
        expr: BoolExpr::and(vec![
            valid_dir,
            BoolExpr::negate(BoolExpr::and(vec![target_pod.clone(), isolated_dir])),
        ]),
    });

    for (idx, rule) in ingress_rules.iter().enumerate() {
        let id = format!("netpol/{namespace}/{name}/ingress[{idx}]");
        let peers_expr = lower_peers(rule.from.as_deref(), namespace, &id)?;
        let ports_expr = lower_ports(rule.ports.as_deref(), &id)?;
        statements.push(Statement {
            id,
            effect: Effect::Allow,
            expr: BoolExpr::and(vec![
                target_pod.clone(),
                dir_in.clone(),
                peers_expr,
                ports_expr,
            ]),
        });
    }

    for (idx, rule) in egress_rules.iter().enumerate() {
        let id = format!("netpol/{namespace}/{name}/egress[{idx}]");
        let peers_expr = lower_peers(rule.to.as_deref(), namespace, &id)?;
        let ports_expr = lower_ports(rule.ports.as_deref(), &id)?;
        statements.push(Statement {
            id,
            effect: Effect::Allow,
            expr: BoolExpr::and(vec![
                target_pod.clone(),
                dir_eg.clone(),
                peers_expr,
                ports_expr,
            ]),
        });
    }

    let ir = PolicyIr {
        dialect: Dialect::K8sNetworkPolicy,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements,
    };
    validate_policy_unicode(&ir)?;
    infer_context_kinds([&ir])?;
    Ok(ir)
}

fn lower_label_selector(
    selector: Option<&RawLabelSelector>,
    prefix: &str,
) -> Result<BoolExpr, ParseError> {
    let Some(sel) = selector else {
        return Ok(BoolExpr::True);
    };
    let mut clauses = Vec::new();
    if let Some(ref match_labels) = sel.match_labels {
        for (k, v) in match_labels {
            if k.is_empty() {
                return Err(ParseError::InvalidSchema(
                    "label selector key cannot be empty".to_string(),
                ));
            }
            check_smt_unicode(k)?;
            check_smt_unicode(v)?;
            let ctx_key = format!("{prefix}{k}");
            clauses.push(BoolExpr::Atom(Atom::ContextPresent {
                key: ctx_key.clone(),
            }));
            clauses.push(BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Context(ctx_key),
                pattern: StringPattern::Exact {
                    value: v.clone(),
                    case_sensitive: true,
                },
            }));
        }
    }
    if let Some(ref exprs) = sel.match_expressions {
        for req in exprs {
            if req.key.is_empty() {
                return Err(ParseError::InvalidSchema(
                    "matchExpressions key cannot be empty".to_string(),
                ));
            }
            check_smt_unicode(&req.key)?;
            let ctx_key = format!("{prefix}{}", req.key);
            let vals = req.values.as_deref().unwrap_or(&[]);
            for v in vals {
                check_smt_unicode(v)?;
            }
            match req.operator.as_str() {
                "In" => {
                    if vals.is_empty() {
                        return Err(ParseError::InvalidSchema(format!(
                            "matchExpressions operator `In` for key `{}` requires non-empty values",
                            req.key
                        )));
                    }
                    let matches = vals
                        .iter()
                        .map(|v| {
                            BoolExpr::Atom(Atom::StringMatch {
                                field: StringField::Context(ctx_key.clone()),
                                pattern: StringPattern::Exact {
                                    value: v.clone(),
                                    case_sensitive: true,
                                },
                            })
                        })
                        .collect();
                    clauses.push(BoolExpr::Atom(Atom::ContextPresent { key: ctx_key }));
                    clauses.push(BoolExpr::or(matches));
                }
                "NotIn" => {
                    if vals.is_empty() {
                        return Err(ParseError::InvalidSchema(format!(
                            "matchExpressions operator `NotIn` for key `{}` requires non-empty values",
                            req.key
                        )));
                    }
                    let matches = vals
                        .iter()
                        .map(|v| {
                            BoolExpr::Atom(Atom::StringMatch {
                                field: StringField::Context(ctx_key.clone()),
                                pattern: StringPattern::Exact {
                                    value: v.clone(),
                                    case_sensitive: true,
                                },
                            })
                        })
                        .collect();
                    clauses.push(BoolExpr::or(vec![
                        BoolExpr::negate(BoolExpr::Atom(Atom::ContextPresent { key: ctx_key })),
                        BoolExpr::negate(BoolExpr::or(matches)),
                    ]));
                }
                "Exists" => {
                    if !vals.is_empty() {
                        return Err(ParseError::InvalidSchema(format!(
                            "matchExpressions operator `Exists` for key `{}` must not specify values",
                            req.key
                        )));
                    }
                    clauses.push(BoolExpr::Atom(Atom::ContextPresent { key: ctx_key }));
                }
                "DoesNotExist" => {
                    if !vals.is_empty() {
                        return Err(ParseError::InvalidSchema(format!(
                            "matchExpressions operator `DoesNotExist` for key `{}` must not specify values",
                            req.key
                        )));
                    }
                    clauses.push(BoolExpr::negate(BoolExpr::Atom(Atom::ContextPresent {
                        key: ctx_key,
                    })));
                }
                other => {
                    return Err(ParseError::InvalidSchema(format!(
                        "unsupported label selector operator `{other}` (expected `In`, `NotIn`, `Exists`, or `DoesNotExist`)"
                    )));
                }
            }
        }
    }
    Ok(BoolExpr::and(clauses))
}

fn lower_peers(
    peers: Option<&[RawNetworkPolicyPeer]>,
    policy_ns: &str,
    stmt_id: &str,
) -> Result<BoolExpr, ParseError> {
    let Some(list) = peers else {
        return Ok(BoolExpr::True);
    };
    if list.is_empty() {
        return Ok(BoolExpr::True);
    }

    let mut peer_exprs = Vec::with_capacity(list.len());
    for peer in list {
        if peer.ip_block.is_some()
            && (peer.pod_selector.is_some() || peer.namespace_selector.is_some())
        {
            return Err(ParseError::InvalidSchema(format!(
                "NetworkPolicy peer in `{stmt_id}` cannot combine ipBlock with podSelector or namespaceSelector"
            )));
        }
        if let Some(ref ip_block) = peer.ip_block {
            peer_exprs.push(lower_ip_block(ip_block, stmt_id)?);
            continue;
        }
        match (peer.pod_selector.as_ref(), peer.namespace_selector.as_ref()) {
            (Some(ps), None) => {
                // Implicit same-namespace scope unified onto `kubernetes.io/metadata.name`.
                let ps_expr = lower_label_selector(Some(ps), "k8s:peer_pod_label/")?;
                peer_exprs.push(BoolExpr::and(vec![
                    BoolExpr::Atom(Atom::ContextPresent {
                        key: PEER_NS_NAME_KEY.to_string(),
                    }),
                    BoolExpr::Atom(Atom::StringMatch {
                        field: StringField::Context(PEER_NS_NAME_KEY.to_string()),
                        pattern: StringPattern::Exact {
                            value: policy_ns.to_string(),
                            case_sensitive: true,
                        },
                    }),
                    ps_expr,
                ]));
            }
            (None, Some(ns_sel)) => {
                let ns_expr = lower_label_selector(Some(ns_sel), "k8s:peer_ns_label/")?;
                peer_exprs.push(require_peer_ns_present(ns_expr, None));
            }
            (Some(ps), Some(ns_sel)) => {
                let ns_expr = lower_label_selector(Some(ns_sel), "k8s:peer_ns_label/")?;
                let ps_expr = lower_label_selector(Some(ps), "k8s:peer_pod_label/")?;
                peer_exprs.push(require_peer_ns_present(ns_expr, Some(ps_expr)));
            }
            (None, None) => {
                return Err(ParseError::InvalidSchema(format!(
                    "empty NetworkPolicy peer in `{stmt_id}` must set ipBlock, podSelector, or namespaceSelector"
                )));
            }
        }
    }
    Ok(BoolExpr::or(peer_exprs))
}

fn expr_requires_present(expr: &BoolExpr, target_key: &str) -> bool {
    match expr {
        BoolExpr::Atom(Atom::ContextPresent { key }) => key == target_key,
        BoolExpr::And(items) => items
            .iter()
            .any(|item| expr_requires_present(item, target_key)),
        _ => false,
    }
}

/// Ensure a selector-based peer matches only in-cluster pods (carrying the immutable
/// `kubernetes.io/metadata.name` namespace label) without duplicating `ContextPresent`.
fn require_peer_ns_present(ns_expr: BoolExpr, ps_expr: Option<BoolExpr>) -> BoolExpr {
    let mut clauses = Vec::with_capacity(3);
    if !expr_requires_present(&ns_expr, PEER_NS_NAME_KEY) {
        clauses.push(BoolExpr::Atom(Atom::ContextPresent {
            key: PEER_NS_NAME_KEY.to_string(),
        }));
    }
    clauses.push(ns_expr);
    if let Some(ps) = ps_expr {
        clauses.push(ps);
    }
    BoolExpr::and(clauses)
}

fn parse_cidr_with_family(raw: &str) -> Result<(IpFamily, CidrBlock), ParseError> {
    let trimmed = raw.trim();
    let (addr_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
        ParseError::InvalidCidr(
            trimmed.to_string(),
            "NetworkPolicy ipBlock CIDR must include `/prefix`".to_string(),
        )
    })?;
    let ip: IpAddr = addr_str.parse().map_err(|e| {
        ParseError::InvalidCidr(trimmed.to_string(), format!("invalid IP address: {e}"))
    })?;
    let family = match ip {
        IpAddr::V4(_) => IpFamily::V4,
        IpAddr::V6(_) => IpFamily::V6,
    };
    let prefix_len: u8 = prefix_str.parse().map_err(|e| {
        ParseError::InvalidCidr(trimmed.to_string(), format!("invalid prefix length: {e}"))
    })?;
    let block = CidrBlock::from_parts(ip, prefix_len)?;
    Ok((family, block))
}

fn cidr_overlaps(a: CidrBlock, b: CidrBlock) -> bool {
    if a.prefix_len <= b.prefix_len {
        a.contains_u128(b.network)
    } else {
        b.contains_u128(a.network)
    }
}

fn lower_ip_block(ip_block: &RawIpBlock, stmt_id: &str) -> Result<BoolExpr, ParseError> {
    let (cidr_fam, cidr) = parse_cidr_with_family(&ip_block.cidr)?;
    let mut clauses = vec![
        BoolExpr::Atom(Atom::IpPresent {
            target: CidrTarget::SourceIp,
        }),
        BoolExpr::Atom(Atom::IpInCidr {
            target: CidrTarget::SourceIp,
            cidr,
        }),
    ];
    // IPv4 CIDRs embed at `::ffff:0:0/96` (prefix_len >= 96) and already match only IPv4 peers.
    // Guard any IPv6 CIDR overlapping `::ffff:0:0/96` (e.g., `::/0`, `::/64`) so IPv6 ipBlocks
    // never cross-match IPv4 peers.
    if cidr_fam == IpFamily::V6 && cidr_overlaps(cidr, IPV4_MAPPED_V6_CIDR) {
        clauses.push(BoolExpr::negate(BoolExpr::Atom(Atom::IpInCidr {
            target: CidrTarget::SourceIp,
            cidr: IPV4_MAPPED_V6_CIDR,
        })));
    }

    if let Some(ref excepts) = ip_block.except {
        for ex_raw in excepts {
            let (ex_fam, ex_block) = parse_cidr_with_family(ex_raw)?;
            if ex_fam != cidr_fam {
                return Err(ParseError::InvalidSchema(format!(
                    "ipBlock except `{ex_raw}` does not match IP family of cidr `{}` in `{stmt_id}`",
                    ip_block.cidr
                )));
            }
            if ex_block.prefix_len <= cidr.prefix_len || !cidr.contains_u128(ex_block.network) {
                return Err(ParseError::InvalidSchema(format!(
                    "ipBlock except `{ex_raw}` must be a strict subset of cidr `{}` in `{stmt_id}`",
                    ip_block.cidr
                )));
            }
            clauses.push(BoolExpr::negate(BoolExpr::Atom(Atom::IpInCidr {
                target: CidrTarget::SourceIp,
                cidr: ex_block,
            })));
        }
    }

    Ok(BoolExpr::and(clauses))
}

fn parse_k8s_port_num(val: &Value, field: &str, stmt_id: &str) -> Result<u16, ParseError> {
    match val {
        Value::String(s) => Err(ParseError::InvalidSchema(format!(
            "named port `{s}` in `{field}` of `{stmt_id}` is not supported; use numeric port 1..=65535"
        ))),
        Value::Number(n) => {
            let Some(u) = n.as_u64() else {
                return Err(ParseError::InvalidSchema(format!(
                    "invalid `{field}` value `{n}` in `{stmt_id}` (expected integer 1..=65535)"
                )));
            };
            if u == 0 || u > u64::from(u16::MAX) {
                return Err(ParseError::InvalidSchema(format!(
                    "`{field}` value `{u}` out of range 1..=65535 in `{stmt_id}`"
                )));
            }
            Ok(u as u16)
        }
        other => Err(ParseError::InvalidSchema(format!(
            "invalid `{field}` value `{other}` in `{stmt_id}` (expected integer 1..=65535)"
        ))),
    }
}

fn lower_ports(
    ports: Option<&[RawNetworkPolicyPort]>,
    stmt_id: &str,
) -> Result<BoolExpr, ParseError> {
    let Some(list) = ports else {
        return Ok(BoolExpr::True);
    };
    if list.is_empty() {
        return Ok(BoolExpr::True);
    }

    let mut alts = Vec::with_capacity(list.len());
    for p in list {
        let proto = match p.protocol.as_deref().unwrap_or("TCP") {
            "TCP" => 6u8,
            "UDP" => 17u8,
            "SCTP" => 132u8,
            other => {
                return Err(ParseError::InvalidSchema(format!(
                    "unsupported NetworkPolicy protocol `{other}` in `{stmt_id}` (expected `TCP`, `UDP`, or `SCTP`)"
                )));
            }
        };

        let mut clauses = vec![BoolExpr::Atom(Atom::ProtoEq { proto })];
        match (&p.port, &p.end_port) {
            (None, Some(_)) => {
                return Err(ParseError::InvalidSchema(format!(
                    "NetworkPolicy endPort cannot be set without port in `{stmt_id}`"
                )));
            }
            (None, None) => {}
            (Some(port_val), end_opt) => {
                let min = parse_k8s_port_num(port_val, "port", stmt_id)?;
                let max = match end_opt {
                    None => min,
                    Some(end_val) => {
                        let m = parse_k8s_port_num(end_val, "endPort", stmt_id)?;
                        if m < min {
                            return Err(ParseError::InvalidSchema(format!(
                                "NetworkPolicy endPort ({m}) must be >= port ({min}) in `{stmt_id}`"
                            )));
                        }
                        m
                    }
                };
                clauses.push(BoolExpr::Atom(Atom::PortRange { min, max }));
            }
        }
        alts.push(BoolExpr::and(clauses));
    }
    Ok(BoolExpr::or(alts))
}
