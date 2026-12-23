use serde::Deserialize;

use crate::error::{check_input_size, ParseError, MAX_STATEMENTS};
use crate::ir::{
    Atom, BoolExpr, CidrBlock, CidrTarget, Dialect, Effect, PolicyIr, PolicySemantics, Statement,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCidrPolicy {
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default = "default_action")]
    default_action: String,
    rules: Vec<RawCidrRule>,
}

fn default_mode() -> String {
    "first_match".to_string()
}

fn default_action() -> String {
    "deny".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawProto {
    Name(String),
    Number(u8),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCidrRule {
    id: Option<String>,
    action: String,
    cidr: Option<String>,
    cidrs: Option<Vec<String>>,
    port: Option<u16>,
    port_range: Option<[u16; 2]>,
    proto: Option<RawProto>,
}

pub fn parse_cidr_policy(input: &str) -> Result<PolicyIr, ParseError> {
    check_input_size(input)?;
    let raw: RawCidrPolicy =
        serde_json::from_str(input).map_err(|e| ParseError::Json(e.to_string()))?;

    let default_allow = match raw.default_action.to_ascii_lowercase().as_str() {
        "deny" => false,
        "allow" => true,
        other => {
            return Err(ParseError::InvalidSchema(format!(
                "invalid CIDR default_action `{other}` (expected allow or deny)"
            )))
        }
    };

    let semantics = match raw.mode.to_ascii_lowercase().as_str() {
        "first_match" => PolicySemantics::FirstMatch { default_allow },
        "explicit_deny" => PolicySemantics::ExplicitDenyOverrides,
        other => {
            return Err(ParseError::InvalidSchema(format!(
                "invalid CIDR mode `{other}` (expected first_match or explicit_deny)"
            )))
        }
    };

    if raw.rules.len() > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    let mut statements = Vec::with_capacity(raw.rules.len() + 1);
    if matches!(semantics, PolicySemantics::ExplicitDenyOverrides) && default_allow {
        statements.push(Statement {
            id: "__cidr_default_allow".to_string(),
            effect: Effect::Allow,
            expr: BoolExpr::True,
        });
    }

    for (idx, rule) in raw.rules.iter().enumerate() {
        let id = rule
            .id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("rule_{idx}"));
        let effect = match rule.action.to_ascii_lowercase().as_str() {
            "allow" => Effect::Allow,
            "deny" => Effect::Deny,
            other => {
                return Err(ParseError::InvalidSchema(format!(
                    "invalid CIDR rule action `{other}` in `{id}`"
                )))
            }
        };

        let mut clauses = Vec::new();
        clauses.push(lower_rule_cidrs(rule, &id)?);
        if let Some(p_clause) = lower_rule_ports(rule, &id)? {
            clauses.push(p_clause);
        }
        if let Some(ref proto) = rule.proto {
            if let Some(p_num) = parse_proto(proto, &id)? {
                clauses.push(BoolExpr::Atom(Atom::ProtoEq { proto: p_num }));
            }
        }

        statements.push(Statement {
            id,
            effect,
            expr: BoolExpr::and(clauses),
        });
    }

    Ok(PolicyIr {
        dialect: Dialect::Cidr,
        semantics,
        statements,
    })
}

fn lower_rule_cidrs(rule: &RawCidrRule, id: &str) -> Result<BoolExpr, ParseError> {
    let raw_cidrs: Vec<&str> = match (&rule.cidr, &rule.cidrs) {
        (Some(c), None) => vec![c.as_str()],
        (None, Some(cs)) => cs.iter().map(String::as_str).collect(),
        (Some(_), Some(_)) => {
            return Err(ParseError::InvalidSchema(format!(
                "rule `{id}` cannot specify both `cidr` and `cidrs`"
            )))
        }
        (None, None) => {
            return Err(ParseError::InvalidSchema(format!(
                "rule `{id}` must specify `cidr` or `cidrs`"
            )))
        }
    };
    if raw_cidrs.is_empty() {
        return Err(ParseError::InvalidSchema(format!(
            "rule `{id}` has empty `cidrs` list"
        )));
    }
    let mut blocks = Vec::with_capacity(raw_cidrs.len());
    for raw in raw_cidrs {
        let cidr = CidrBlock::parse(raw)?;
        blocks.push(BoolExpr::Atom(Atom::IpInCidr {
            target: CidrTarget::SourceIp,
            cidr,
        }));
    }
    Ok(BoolExpr::and(vec![
        BoolExpr::Atom(Atom::IpPresent {
            target: CidrTarget::SourceIp,
        }),
        BoolExpr::or(blocks),
    ]))
}

fn lower_rule_ports(rule: &RawCidrRule, id: &str) -> Result<Option<BoolExpr>, ParseError> {
    match (rule.port, rule.port_range) {
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(ParseError::InvalidSchema(format!(
            "rule `{id}` cannot specify both `port` and `port_range`"
        ))),
        (Some(p), None) => Ok(Some(BoolExpr::Atom(Atom::PortRange { min: p, max: p }))),
        (None, Some([min, max])) => {
            if min > max {
                return Err(ParseError::InvalidSchema(format!(
                    "rule `{id}` has inverted port_range [{min}, {max}]"
                )));
            }
            Ok(Some(BoolExpr::Atom(Atom::PortRange { min, max })))
        }
    }
}

fn parse_proto(raw: &RawProto, id: &str) -> Result<Option<u8>, ParseError> {
    match raw {
        RawProto::Number(n) => Ok(Some(*n)),
        RawProto::Name(name) => match name.to_ascii_lowercase().as_str() {
            "any" | "*" => Ok(None),
            "icmp" => Ok(Some(1)),
            "tcp" => Ok(Some(6)),
            "udp" => Ok(Some(17)),
            "icmpv6" => Ok(Some(58)),
            other => Err(ParseError::InvalidSchema(format!(
                "unsupported protocol `{other}` in `{id}`"
            ))),
        },
    }
}
