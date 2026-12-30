//! AWS Organizations Service Control Policy (SCP) parser and multi-policy effective-permission
//! intersection.
//!
//! Models member-account IAM principals governed by an AWS Organizations OU hierarchy
//! (`Root -> OU_1 -> ... -> Account -> Identity`). Runtime AWS Organizations exemptions —
//! specifically the management account and AWS service-linked roles (SLRs), which are never
//! restricted by SCPs — are outside this model.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

use crate::error::{check_input_size, ParseError, MAX_STATEMENTS};
use crate::iam::{lower_string_field_clause, OneOrMany};
use crate::iam_cond::lower_conditions;
use crate::ir::{
    infer_context_kinds, validate_policy_unicode, BoolExpr, Dialect, Effect, PolicyIr,
    PolicySemantics, Statement, StringField,
};

/// Upper bound on distributed `G_scp * |identity_allows|` AST nodes before coalescing identity
/// Allows into a single linear-size `effective:allow` statement.
///
/// Above this threshold, effective authorization `Auth(P, r)` remains mathematically identical,
/// while per-statement allow attribution and allow-level dead-rule diagnostics coalesce onto
/// `effective:allow`.
pub const MAX_INTERSECTION_NODES: usize = 65_536;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScpPolicy {
    #[serde(rename = "Version", default)]
    version: Option<String>,
    #[serde(rename = "Id", default)]
    _id: Option<String>,
    #[serde(rename = "Statement")]
    statement: OneOrMany<RawScpStatement>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScpStatement {
    #[serde(rename = "Sid", default)]
    sid: Option<String>,
    #[serde(rename = "Effect")]
    effect: String,
    #[serde(rename = "Principal", default)]
    principal: Option<Value>,
    #[serde(rename = "NotPrincipal", default)]
    not_principal: Option<Value>,
    #[serde(rename = "Action", default)]
    action: Option<OneOrMany<String>>,
    #[serde(rename = "NotAction", default)]
    not_action: Option<OneOrMany<String>>,
    #[serde(rename = "Resource", default)]
    resource: Option<OneOrMany<String>>,
    #[serde(rename = "NotResource", default)]
    not_resource: Option<OneOrMany<String>>,
    #[serde(rename = "Condition", default)]
    condition: Option<BTreeMap<String, BTreeMap<String, OneOrMany<Value>>>>,
}

/// Parse an AWS Organizations Service Control Policy (SCP) JSON document into `PolicyIr`.
///
/// Supports modern expanded SCP syntax (`Condition`, individual resource ARNs, `NotAction`, and
/// `NotResource` on both `Allow` and `Deny` statements) while rejecting `Principal` and
/// `NotPrincipal` fail-closed.
pub fn parse_scp_policy(input: &str) -> Result<PolicyIr, ParseError> {
    check_input_size(input)?;
    let raw: RawScpPolicy =
        serde_json::from_str(input).map_err(|e| ParseError::Json(e.to_string()))?;

    if let Some(ref v) = raw.version {
        if v != "2012-10-17" && v != "2008-10-17" {
            return Err(ParseError::InvalidSchema(format!(
                "unsupported SCP Version `{v}`"
            )));
        }
    }

    let stmts_slice = raw.statement.as_slice();
    if stmts_slice.len() > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    let mut statements = Vec::with_capacity(stmts_slice.len());
    for (idx, st) in stmts_slice.iter().enumerate() {
        let id = st
            .sid
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("stmt_{idx}"));

        if st.principal.is_some() || st.not_principal.is_some() {
            return Err(ParseError::InvalidSchema(
                "AWS SCP statements cannot contain Principal or NotPrincipal".to_string(),
            ));
        }

        let effect = match st.effect.as_str() {
            "Allow" => Effect::Allow,
            "Deny" => Effect::Deny,
            other => {
                return Err(ParseError::InvalidSchema(format!(
                    "invalid SCP Effect `{other}` in statement `{id}`"
                )))
            }
        };

        let mut clauses = Vec::new();
        clauses.push(lower_string_field_clause(
            StringField::Action,
            st.action.as_ref(),
            st.not_action.as_ref(),
            false,
            "Action",
            &id,
        )?);
        clauses.push(lower_string_field_clause(
            StringField::Resource,
            st.resource.as_ref(),
            st.not_resource.as_ref(),
            true,
            "Resource",
            &id,
        )?);
        if let Some(ref cond) = st.condition {
            clauses.extend(lower_conditions(cond)?);
        }

        statements.push(Statement {
            id,
            effect,
            expr: BoolExpr::and(clauses),
        });
    }

    let ir = PolicyIr {
        dialect: Dialect::AwsScp,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements,
    };
    infer_context_kinds([&ir])?;
    Ok(ir)
}

/// Compute effective permissions for a single organization SCP intersected with an identity policy.
pub fn intersect_scp_and_identity(
    org_scp: &PolicyIr,
    identity: &PolicyIr,
) -> Result<PolicyIr, ParseError> {
    intersect_effective_policy(&[std::slice::from_ref(org_scp)], identity)
}

/// Compute effective permissions across an AWS Organizations OU hierarchy (`scp_layers`) and a
/// member-account identity policy (`identity`).
///
/// Within each layer `L`, attached SCPs union their Allows and union their Denies:
/// `Auth(L, r) = (OR_{p in L} Allow(p, r)) AND NOT (OR_{p in L} Deny(p, r))`.
/// Across all layers and `identity`, effective access requires an Allow at every layer and in
/// `identity`, with no explicit Deny in any layer or in `identity`.
///
/// Runtime AWS SCP exemptions (management account and service-linked roles) are not modeled.
pub fn intersect_effective_policy(
    scp_layers: &[&[PolicyIr]],
    identity: &PolicyIr,
) -> Result<PolicyIr, ParseError> {
    if scp_layers.is_empty() {
        return Err(ParseError::InvalidSchema(
            "SCP hierarchy must contain at least one layer".to_string(),
        ));
    }
    for (layer_idx, layer) in scp_layers.iter().enumerate() {
        if layer.is_empty() {
            return Err(ParseError::InvalidSchema(format!(
                "SCP hierarchy layer {layer_idx} must contain at least one attached SCP"
            )));
        }
    }

    if identity.semantics != PolicySemantics::ExplicitDenyOverrides {
        return Err(ParseError::InvalidSchema(
            "identity policy must use ExplicitDenyOverrides semantics".to_string(),
        ));
    }

    let mut all_policies: Vec<&PolicyIr> = Vec::new();
    let mut total_input_stmts: usize = identity.statements.len();
    all_policies.push(identity);

    for (layer_idx, layer) in scp_layers.iter().enumerate() {
        for (pol_idx, policy) in layer.iter().enumerate() {
            if policy.semantics != PolicySemantics::ExplicitDenyOverrides {
                return Err(ParseError::InvalidSchema(format!(
                    "SCP at layer {layer_idx} index {pol_idx} must use ExplicitDenyOverrides semantics"
                )));
            }
            total_input_stmts = total_input_stmts.saturating_add(policy.statements.len());
            all_policies.push(policy);
        }
    }

    if total_input_stmts > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    for &p in &all_policies {
        validate_policy_unicode(p)?;
    }
    infer_context_kinds(all_policies)?;

    // Build global SCP Allow guard: G_scp := AND_{L} (OR_{P in L, a in Allow(P)} a).
    let mut layer_allows = Vec::with_capacity(scp_layers.len());
    for layer in scp_layers {
        let mut allows_in_layer = Vec::new();
        for policy in *layer {
            for stmt in &policy.statements {
                if stmt.effect == Effect::Allow {
                    allows_in_layer.push(stmt.expr.clone());
                }
            }
        }
        layer_allows.push(BoolExpr::or(allows_in_layer));
    }
    let g_scp = BoolExpr::and(layer_allows);

    let mut statements = Vec::new();

    // Emit SCP Denies with invariant deterministic IDs `scp[L][P]:<sid>`.
    for (layer_idx, layer) in scp_layers.iter().enumerate() {
        for (pol_idx, policy) in layer.iter().enumerate() {
            for stmt in &policy.statements {
                if stmt.effect == Effect::Deny {
                    statements.push(Statement {
                        id: format!("scp[{layer_idx}][{pol_idx}]:{}", stmt.id),
                        effect: Effect::Deny,
                        expr: stmt.expr.clone(),
                    });
                }
            }
        }
    }

    let id_allows: Vec<&Statement> = identity
        .statements
        .iter()
        .filter(|s| s.effect == Effect::Allow)
        .collect();
    let g_nodes = expr_node_count(&g_scp);
    let coalesce_allows = g_scp != BoolExpr::False
        && !id_allows.is_empty()
        && g_nodes.saturating_mul(id_allows.len()) > MAX_INTERSECTION_NODES;

    if coalesce_allows {
        let combined_id_allows =
            BoolExpr::or(id_allows.iter().map(|s| s.expr.clone()).collect::<Vec<_>>());
        statements.push(Statement {
            id: "effective:allow".to_string(),
            effect: Effect::Allow,
            expr: BoolExpr::and(vec![g_scp, combined_id_allows]),
        });
        for stmt in &identity.statements {
            if stmt.effect == Effect::Deny {
                statements.push(Statement {
                    id: format!("identity:{}", stmt.id),
                    effect: Effect::Deny,
                    expr: stmt.expr.clone(),
                });
            }
        }
    } else {
        for stmt in &identity.statements {
            match stmt.effect {
                Effect::Allow => {
                    let expr = if g_scp == BoolExpr::False {
                        BoolExpr::False
                    } else {
                        BoolExpr::and(vec![g_scp.clone(), stmt.expr.clone()])
                    };
                    statements.push(Statement {
                        id: format!("identity:{}", stmt.id),
                        effect: Effect::Allow,
                        expr,
                    });
                }
                Effect::Deny => {
                    statements.push(Statement {
                        id: format!("identity:{}", stmt.id),
                        effect: Effect::Deny,
                        expr: stmt.expr.clone(),
                    });
                }
            }
        }
    }

    if statements.len() > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    Ok(PolicyIr {
        dialect: Dialect::AwsScp,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements,
    })
}

/// Symmetric N-way intersection of `ExplicitDenyOverrides` policies.
///
/// Permits a request iff every policy allows it and none explicitly denies it.
/// Output dialect equals `policies[0].dialect`.
pub fn intersect_policies(policies: &[&PolicyIr]) -> Result<PolicyIr, ParseError> {
    if policies.is_empty() {
        return Err(ParseError::InvalidSchema(
            "cannot intersect an empty policy slice".to_string(),
        ));
    }

    let mut total_input_stmts: usize = 0;
    for (idx, &policy) in policies.iter().enumerate() {
        if policy.semantics != PolicySemantics::ExplicitDenyOverrides {
            return Err(ParseError::InvalidSchema(format!(
                "policy at index {idx} must use ExplicitDenyOverrides semantics"
            )));
        }
        total_input_stmts = total_input_stmts.saturating_add(policy.statements.len());
        validate_policy_unicode(policy)?;
    }

    if total_input_stmts > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    infer_context_kinds(policies.iter().copied())?;

    let mut per_policy_allows = Vec::with_capacity(policies.len());
    let mut statements = Vec::new();
    for (idx, &policy) in policies.iter().enumerate() {
        let mut allows = Vec::new();
        for stmt in &policy.statements {
            match stmt.effect {
                Effect::Allow => allows.push(stmt.expr.clone()),
                Effect::Deny => statements.push(Statement {
                    id: format!("policy[{idx}]:{}", stmt.id),
                    effect: Effect::Deny,
                    expr: stmt.expr.clone(),
                }),
            }
        }
        per_policy_allows.push(BoolExpr::or(allows));
    }

    let combined_allow = BoolExpr::and(per_policy_allows);
    if combined_allow != BoolExpr::False {
        statements.push(Statement {
            id: "intersect:allow".to_string(),
            effect: Effect::Allow,
            expr: combined_allow,
        });
    }

    if statements.len() > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    Ok(PolicyIr {
        dialect: policies[0].dialect,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements,
    })
}

fn expr_node_count(expr: &BoolExpr) -> usize {
    match expr {
        BoolExpr::True | BoolExpr::False | BoolExpr::Atom(_) => 1,
        BoolExpr::Not(inner) => 1usize.saturating_add(expr_node_count(inner)),
        BoolExpr::And(xs) | BoolExpr::Or(xs) => xs
            .iter()
            .fold(1usize, |acc, x| acc.saturating_add(expr_node_count(x))),
    }
}
