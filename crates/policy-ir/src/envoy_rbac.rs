use std::collections::BTreeMap;

use serde::Deserialize;

use crate::envoy_match::{
    lower_cidr_range, lower_header_matcher, lower_string_matcher, RawCidrRange, RawHeaderMatcher,
    RawStringMatcher,
};
use crate::error::{check_input_size, ParseError, MAX_RULE_DEPTH, MAX_STATEMENTS};
use crate::ir::{
    infer_context_kinds, Atom, BoolExpr, CidrTarget, Dialect, Effect, PolicyIr, PolicySemantics,
    Statement, StringField,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEnvoyRbac {
    action: String,
    #[serde(default)]
    policies: BTreeMap<String, RawPolicy>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    #[serde(default)]
    permissions: Vec<RawPermission>,
    #[serde(default)]
    principals: Vec<RawPrincipal>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPermissionSet {
    rules: Vec<RawPermission>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrincipalSet {
    ids: Vec<RawPrincipal>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPathMatcher {
    path: RawStringMatcher,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPortRange {
    start: u32,
    end: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuthenticated {
    principal_name: RawStringMatcher,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPermission {
    any: Option<bool>,
    and_rules: Option<RawPermissionSet>,
    or_rules: Option<RawPermissionSet>,
    not_rule: Option<Box<RawPermission>>,
    url_path: Option<RawPathMatcher>,
    header: Option<RawHeaderMatcher>,
    destination_port: Option<u16>,
    destination_port_range: Option<RawPortRange>,
    destination_ip: Option<RawCidrRange>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrincipal {
    any: Option<bool>,
    and_ids: Option<RawPrincipalSet>,
    or_ids: Option<RawPrincipalSet>,
    not_id: Option<Box<RawPrincipal>>,
    authenticated: Option<RawAuthenticated>,
    source_ip: Option<RawCidrRange>,
    direct_remote_ip: Option<RawCidrRange>,
    remote_ip: Option<RawCidrRange>,
    header: Option<RawHeaderMatcher>,
    url_path: Option<RawPathMatcher>,
}

pub fn parse_envoy_rbac(input: &str) -> Result<PolicyIr, ParseError> {
    check_input_size(input)?;
    let raw: RawEnvoyRbac =
        serde_json::from_str(input).map_err(|e| ParseError::Json(e.to_string()))?;

    let (effect, add_default_allow) = match raw.action.as_str() {
        "ALLOW" => (Effect::Allow, false),
        "DENY" => (Effect::Deny, true),
        other => {
            return Err(ParseError::InvalidSchema(format!(
                "unsupported Envoy RBAC action `{other}` (expected ALLOW or DENY)"
            )))
        }
    };

    if raw.policies.len() > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    let mut statements = Vec::with_capacity(raw.policies.len() + usize::from(add_default_allow));
    if add_default_allow {
        statements.push(Statement {
            id: "__envoy_default_allow".to_string(),
            effect: Effect::Allow,
            expr: BoolExpr::True,
        });
    }

    for (name, policy) in &raw.policies {
        let mut perms = Vec::with_capacity(policy.permissions.len());
        for p in &policy.permissions {
            perms.push(lower_permission(p, 0)?);
        }
        let mut prins = Vec::with_capacity(policy.principals.len());
        for pr in &policy.principals {
            prins.push(lower_principal(pr, 0)?);
        }
        let expr = BoolExpr::and(vec![BoolExpr::or(perms), BoolExpr::or(prins)]);
        statements.push(Statement {
            id: name.clone(),
            effect,
            expr,
        });
    }

    let ir = PolicyIr {
        dialect: Dialect::Envoy,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements,
    };
    infer_context_kinds([&ir])?;
    Ok(ir)
}

fn lower_permission(p: &RawPermission, depth: usize) -> Result<BoolExpr, ParseError> {
    if depth > MAX_RULE_DEPTH {
        return Err(ParseError::MaxDepthExceeded);
    }
    let count = usize::from(p.any.is_some())
        + usize::from(p.and_rules.is_some())
        + usize::from(p.or_rules.is_some())
        + usize::from(p.not_rule.is_some())
        + usize::from(p.url_path.is_some())
        + usize::from(p.header.is_some())
        + usize::from(p.destination_port.is_some())
        + usize::from(p.destination_port_range.is_some())
        + usize::from(p.destination_ip.is_some());
    if count != 1 {
        return Err(ParseError::InvalidSchema(
            "Envoy Permission must specify exactly one rule variant".to_string(),
        ));
    }

    if let Some(any) = p.any {
        Ok(if any { BoolExpr::True } else { BoolExpr::False })
    } else if let Some(ref set) = p.and_rules {
        let mut items = Vec::with_capacity(set.rules.len());
        for r in &set.rules {
            items.push(lower_permission(r, depth + 1)?);
        }
        Ok(BoolExpr::and(items))
    } else if let Some(ref set) = p.or_rules {
        let mut items = Vec::with_capacity(set.rules.len());
        for r in &set.rules {
            items.push(lower_permission(r, depth + 1)?);
        }
        Ok(BoolExpr::or(items))
    } else if let Some(ref inner) = p.not_rule {
        Ok(BoolExpr::negate(lower_permission(inner, depth + 1)?))
    } else if let Some(ref up) = p.url_path {
        lower_string_matcher(&up.path, StringField::Resource)
    } else if let Some(ref hm) = p.header {
        lower_header_matcher(hm)
    } else if let Some(port) = p.destination_port {
        Ok(BoolExpr::Atom(Atom::PortRange {
            min: port,
            max: port,
        }))
    } else if let Some(ref pr) = p.destination_port_range {
        if pr.start >= pr.end || pr.end > 65536 {
            return Err(ParseError::InvalidSchema(format!(
                "invalid Envoy destination_port_range [{}, {})",
                pr.start, pr.end
            )));
        }
        Ok(BoolExpr::Atom(Atom::PortRange {
            min: pr.start as u16,
            max: (pr.end - 1) as u16,
        }))
    } else if let Some(ref dip) = p.destination_ip {
        lower_cidr_range(dip, CidrTarget::ContextIp("destination_ip".to_string()))
    } else {
        unreachable!()
    }
}

fn lower_principal(p: &RawPrincipal, depth: usize) -> Result<BoolExpr, ParseError> {
    if depth > MAX_RULE_DEPTH {
        return Err(ParseError::MaxDepthExceeded);
    }
    let count = usize::from(p.any.is_some())
        + usize::from(p.and_ids.is_some())
        + usize::from(p.or_ids.is_some())
        + usize::from(p.not_id.is_some())
        + usize::from(p.authenticated.is_some())
        + usize::from(p.source_ip.is_some())
        + usize::from(p.direct_remote_ip.is_some())
        + usize::from(p.remote_ip.is_some())
        + usize::from(p.header.is_some())
        + usize::from(p.url_path.is_some());
    if count != 1 {
        return Err(ParseError::InvalidSchema(
            "Envoy Principal must specify exactly one identifier variant".to_string(),
        ));
    }

    if let Some(any) = p.any {
        Ok(if any { BoolExpr::True } else { BoolExpr::False })
    } else if let Some(ref set) = p.and_ids {
        let mut items = Vec::with_capacity(set.ids.len());
        for id in &set.ids {
            items.push(lower_principal(id, depth + 1)?);
        }
        Ok(BoolExpr::and(items))
    } else if let Some(ref set) = p.or_ids {
        let mut items = Vec::with_capacity(set.ids.len());
        for id in &set.ids {
            items.push(lower_principal(id, depth + 1)?);
        }
        Ok(BoolExpr::or(items))
    } else if let Some(ref inner) = p.not_id {
        Ok(BoolExpr::negate(lower_principal(inner, depth + 1)?))
    } else if let Some(ref auth) = p.authenticated {
        lower_string_matcher(&auth.principal_name, StringField::Principal)
    } else if let Some(ref ip) = p.source_ip {
        lower_cidr_range(ip, CidrTarget::SourceIp)
    } else if let Some(ref ip) = p.direct_remote_ip {
        lower_cidr_range(ip, CidrTarget::SourceIp)
    } else if let Some(ref ip) = p.remote_ip {
        lower_cidr_range(ip, CidrTarget::SourceIp)
    } else if let Some(ref hm) = p.header {
        lower_header_matcher(hm)
    } else if let Some(ref up) = p.url_path {
        lower_string_matcher(&up.path, StringField::Resource)
    } else {
        unreachable!()
    }
}
