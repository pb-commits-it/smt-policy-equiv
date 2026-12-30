use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::error::{check_smt_unicode, ParseError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Dialect {
    Iam,
    Envoy,
    Cidr,
    #[serde(rename = "scp")]
    AwsScp,
    #[serde(rename = "k8s-rbac")]
    K8sRbac,
    #[serde(rename = "k8s-netpol")]
    K8sNetworkPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    Allow,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PolicySemantics {
    /// AWS IAM and Envoy RBAC: `(OR allows) AND NOT (OR denies)`, default Deny.
    ExplicitDenyOverrides,
    /// Ordered stateless ACL: first matching statement decides; fallback `default_allow`.
    FirstMatch { default_allow: bool },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyIr {
    pub dialect: Dialect,
    pub semantics: PolicySemantics,
    pub statements: Vec<Statement>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    pub id: String,
    pub effect: Effect,
    pub expr: BoolExpr,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BoolExpr {
    True,
    False,
    Not(Box<BoolExpr>),
    And(Vec<BoolExpr>),
    Or(Vec<BoolExpr>),
    Atom(Atom),
}

impl BoolExpr {
    pub fn and(items: Vec<BoolExpr>) -> BoolExpr {
        let mut flat = Vec::with_capacity(items.len());
        for item in items {
            match item {
                BoolExpr::True => {}
                BoolExpr::False => return BoolExpr::False,
                BoolExpr::And(inner) => flat.extend(inner),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => BoolExpr::True,
            1 => flat.pop().unwrap_or(BoolExpr::True),
            _ => BoolExpr::And(flat),
        }
    }

    pub fn or(items: Vec<BoolExpr>) -> BoolExpr {
        let mut flat = Vec::with_capacity(items.len());
        for item in items {
            match item {
                BoolExpr::False => {}
                BoolExpr::True => return BoolExpr::True,
                BoolExpr::Or(inner) => flat.extend(inner),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => BoolExpr::False,
            1 => flat.pop().unwrap_or(BoolExpr::False),
            _ => BoolExpr::Or(flat),
        }
    }

    pub fn negate(expr: BoolExpr) -> BoolExpr {
        match expr {
            BoolExpr::True => BoolExpr::False,
            BoolExpr::False => BoolExpr::True,
            BoolExpr::Not(inner) => *inner,
            other => BoolExpr::Not(Box::new(other)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StringField {
    Principal,
    Action,
    Resource,
    Context(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StringPattern {
    Exact {
        value: String,
        case_sensitive: bool,
    },
    Glob {
        pattern: String,
        case_sensitive: bool,
    },
    Prefix {
        value: String,
        case_sensitive: bool,
    },
    Suffix {
        value: String,
        case_sensitive: bool,
    },
    Contains {
        value: String,
        case_sensitive: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CidrTarget {
    SourceIp,
    ContextIp(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CidrBlock {
    /// Canonical 128-bit IPv6 network address with host bits masked to zero.
    /// IPv4 addresses are embedded at `::ffff:0:0/96`.
    pub network: u128,
    /// Prefix length in `0..=128` (IPv4 `/p` maps to `96 + p`).
    pub prefix_len: u8,
}

impl CidrBlock {
    pub fn mask(prefix_len: u8) -> u128 {
        match prefix_len {
            0 => 0,
            128 => u128::MAX,
            p => u128::MAX << (128 - p),
        }
    }

    pub fn ip_to_u128(ip: IpAddr) -> u128 {
        match ip {
            IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
            IpAddr::V6(v6) => u128::from(v6),
        }
    }

    pub fn u128_to_ip(bits: u128) -> IpAddr {
        let v6 = Ipv6Addr::from(bits);
        if let Some(v4) = v6.to_ipv4_mapped() {
            IpAddr::V4(v4)
        } else {
            IpAddr::V6(v6)
        }
    }

    pub fn from_parts(ip: IpAddr, prefix_len: u8) -> Result<Self, ParseError> {
        let (raw, canonical_prefix) = match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(ParseError::InvalidCidr(
                        format!("{v4}/{prefix_len}"),
                        "IPv4 prefix length must be 0..=32".to_string(),
                    ));
                }
                (u128::from(v4.to_ipv6_mapped()), 96 + prefix_len)
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(ParseError::InvalidCidr(
                        format!("{v6}/{prefix_len}"),
                        "IPv6 prefix length must be 0..=128".to_string(),
                    ));
                }
                (u128::from(v6), prefix_len)
            }
        };
        let network = raw & Self::mask(canonical_prefix);
        Ok(Self {
            network,
            prefix_len: canonical_prefix,
        })
    }

    pub fn parse(raw: &str) -> Result<Self, ParseError> {
        let trimmed = raw.trim();
        let (addr_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_str.parse().map_err(|e| {
            ParseError::InvalidCidr(trimmed.to_string(), format!("invalid IP address: {e}"))
        })?;
        let prefix_len = match prefix_opt {
            Some(p) => p.parse::<u8>().map_err(|e| {
                ParseError::InvalidCidr(trimmed.to_string(), format!("invalid prefix length: {e}"))
            })?,
            None => match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            },
        };
        Self::from_parts(ip, prefix_len)
    }

    pub fn contains_u128(&self, addr: u128) -> bool {
        (addr & Self::mask(self.prefix_len)) == self.network
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        self.contains_u128(Self::ip_to_u128(ip))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NumericCmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Atom {
    StringMatch {
        field: StringField,
        pattern: StringPattern,
    },
    IpPresent {
        target: CidrTarget,
    },
    IpInCidr {
        target: CidrTarget,
        cidr: CidrBlock,
    },
    PortRange {
        min: u16,
        max: u16,
    },
    ProtoEq {
        proto: u8,
    },
    ContextPresent {
        key: String,
    },
    BoolContextEq {
        key: String,
        expected: bool,
    },
    IntContextCmp {
        key: String,
        cmp: NumericCmp,
        rhs: i64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContextKind {
    String,
    Int,
    Bool,
    Ip,
}

impl fmt::Display for ContextKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ContextKind::String => f.write_str("String"),
            ContextKind::Int => f.write_str("Int"),
            ContextKind::Bool => f.write_str("Bool"),
            ContextKind::Ip => f.write_str("Ip"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ContextValue {
    Bool(bool),
    Int(i64),
    Ip(IpAddr),
    String(String),
}

impl ContextValue {
    pub fn kind(&self) -> ContextKind {
        match self {
            ContextValue::Bool(_) => ContextKind::Bool,
            ContextValue::Int(_) => ContextKind::Int,
            ContextValue::Ip(_) => ContextKind::Ip,
            ContextValue::String(_) => ContextKind::String,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcreteRequest {
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub source_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub proto: u8,
    pub context: BTreeMap<String, ContextValue>,
}

impl Default for ConcreteRequest {
    fn default() -> Self {
        Self {
            principal: String::new(),
            action: String::new(),
            resource: String::new(),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            dst_port: 443,
            proto: 6,
            context: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConcreteTrace {
    pub allowed: bool,
    pub matched_allows: Vec<String>,
    pub matched_denies: Vec<String>,
    pub reason: String,
}

pub fn infer_context_kinds<'a, I>(policies: I) -> Result<BTreeMap<String, ContextKind>, ParseError>
where
    I: IntoIterator<Item = &'a PolicyIr>,
{
    let mut typed: BTreeMap<String, ContextKind> = BTreeMap::new();
    let mut present_only: Vec<String> = Vec::new();
    for policy in policies {
        for stmt in &policy.statements {
            collect_kinds(&stmt.expr, &mut typed, &mut present_only)?;
        }
    }
    for key in present_only {
        typed.entry(key).or_insert(ContextKind::String);
    }
    Ok(typed)
}

/// Validate that every string pattern in a `PolicyIr` uses only SMT-LIB 2.6 scalars (`<= U+2FFFF`).
pub fn validate_policy_unicode(policy: &PolicyIr) -> Result<(), ParseError> {
    for stmt in &policy.statements {
        validate_expr_unicode(&stmt.expr)?;
    }
    Ok(())
}

fn validate_expr_unicode(expr: &BoolExpr) -> Result<(), ParseError> {
    match expr {
        BoolExpr::True | BoolExpr::False => Ok(()),
        BoolExpr::Not(inner) => validate_expr_unicode(inner),
        BoolExpr::And(xs) | BoolExpr::Or(xs) => {
            for x in xs {
                validate_expr_unicode(x)?;
            }
            Ok(())
        }
        BoolExpr::Atom(Atom::StringMatch { pattern, .. }) => {
            let s = match pattern {
                StringPattern::Exact { value, .. }
                | StringPattern::Prefix { value, .. }
                | StringPattern::Suffix { value, .. }
                | StringPattern::Contains { value, .. } => value.as_str(),
                StringPattern::Glob { pattern, .. } => pattern.as_str(),
            };
            check_smt_unicode(s)
        }
        BoolExpr::Atom(_) => Ok(()),
    }
}

/// Verify that a `ConcreteRequest`'s context values conform to the typed schema inferred from `policies`.
pub fn validate_request_types<'a, I>(policies: I, req: &ConcreteRequest) -> Result<(), ParseError>
where
    I: IntoIterator<Item = &'a PolicyIr>,
{
    let kinds = infer_context_kinds(policies)?;
    for (key, val) in &req.context {
        if let Some(&expected) = kinds.get(key) {
            let actual = val.kind();
            if actual != expected {
                return Err(ParseError::ContextTypeMismatch {
                    key: key.clone(),
                    first: expected.to_string(),
                    second: actual.to_string(),
                });
            }
        }
    }
    Ok(())
}

fn record_kind(
    typed: &mut BTreeMap<String, ContextKind>,
    key: &str,
    kind: ContextKind,
) -> Result<(), ParseError> {
    if let Some(&existing) = typed.get(key) {
        if existing != kind {
            return Err(ParseError::ContextTypeMismatch {
                key: key.to_string(),
                first: existing.to_string(),
                second: kind.to_string(),
            });
        }
    } else {
        typed.insert(key.to_string(), kind);
    }
    Ok(())
}

fn collect_kinds(
    expr: &BoolExpr,
    typed: &mut BTreeMap<String, ContextKind>,
    present_only: &mut Vec<String>,
) -> Result<(), ParseError> {
    match expr {
        BoolExpr::True | BoolExpr::False => Ok(()),
        BoolExpr::Not(inner) => collect_kinds(inner, typed, present_only),
        BoolExpr::And(xs) | BoolExpr::Or(xs) => {
            for x in xs {
                collect_kinds(x, typed, present_only)?;
            }
            Ok(())
        }
        BoolExpr::Atom(atom) => match atom {
            Atom::StringMatch {
                field: StringField::Context(k),
                ..
            } => record_kind(typed, k, ContextKind::String),
            Atom::BoolContextEq { key, .. } => record_kind(typed, key, ContextKind::Bool),
            Atom::IntContextCmp { key, .. } => record_kind(typed, key, ContextKind::Int),
            Atom::IpPresent {
                target: CidrTarget::ContextIp(k),
            }
            | Atom::IpInCidr {
                target: CidrTarget::ContextIp(k),
                ..
            } => record_kind(typed, k, ContextKind::Ip),
            Atom::ContextPresent { key } => {
                present_only.push(key.clone());
                Ok(())
            }
            Atom::StringMatch { .. }
            | Atom::IpPresent { .. }
            | Atom::IpInCidr { .. }
            | Atom::PortRange { .. }
            | Atom::ProtoEq { .. } => Ok(()),
        },
    }
}
