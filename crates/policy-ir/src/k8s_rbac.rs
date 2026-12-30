//! Kubernetes RBAC (`Role` / `ClusterRole`) JSON frontend and IR lowering.
//!
//! Accepts single `rbac.authorization.k8s.io/v1` `Role` and `ClusterRole` objects (including live
//! `kubectl get -o json` exports with standard `ObjectMeta` fields and optional `status`).
//! Multi-object wrappers (`List`, `RoleList`, `ClusterRoleList`, `AdmissionReview`) and unresolved
//! `aggregationRule` manifests are rejected fail-closed.
//!
//! Modeling scope: standalone `Role`/`ClusterRole` comparison models a `ClusterRole` under
//! `ClusterRoleBinding` (cluster-wide namespace scope); binding a `ClusterRole` via a namespaced
//! `RoleBinding` restricts it to the binding namespace at runtime and is outside standalone role
//! comparison.

use serde::Deserialize;
use serde_json::Value;

use crate::error::{check_input_size, check_smt_unicode, ParseError, MAX_STATEMENTS};
use crate::ir::{
    infer_context_kinds, validate_policy_unicode, Atom, BoolExpr, Dialect, Effect, PolicyIr,
    PolicySemantics, Statement, StringField, StringPattern,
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
struct RawK8sRbacManifest {
    #[serde(rename = "apiVersion")]
    api_version: String,
    kind: String,
    metadata: RawObjectMeta,
    #[serde(default)]
    rules: Option<Vec<RawPolicyRule>>,
    #[serde(rename = "aggregationRule", default)]
    aggregation_rule: Option<Value>,
    #[serde(rename = "status", default)]
    _status: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyRule {
    #[serde(default)]
    verbs: Option<Vec<String>>,
    #[serde(rename = "apiGroups", default)]
    api_groups: Option<Vec<String>>,
    #[serde(default)]
    resources: Option<Vec<String>>,
    #[serde(rename = "resourceNames", default)]
    resource_names: Option<Vec<String>>,
    #[serde(rename = "nonResourceURLs", default)]
    non_resource_urls: Option<Vec<String>>,
}

/// Parse a standalone Kubernetes RBAC `Role` or `ClusterRole` JSON manifest into `PolicyIr`.
pub fn parse_k8s_rbac(input: &str) -> Result<PolicyIr, ParseError> {
    check_input_size(input)?;
    let val: Value = serde_json::from_str(input).map_err(|e| ParseError::Json(e.to_string()))?;

    if let Some(kind) = val.get("kind").and_then(Value::as_str) {
        if kind == "List" || kind.ends_with("List") || kind == "AdmissionReview" {
            return Err(ParseError::InvalidSchema(format!(
                "unsupported Kubernetes wrapper kind `{kind}`; extract a single Role or ClusterRole object"
            )));
        }
    }

    let raw: RawK8sRbacManifest =
        serde_json::from_value(val).map_err(|e| ParseError::Json(e.to_string()))?;

    if raw.api_version != "rbac.authorization.k8s.io/v1" {
        return Err(ParseError::InvalidSchema(format!(
            "unsupported Kubernetes RBAC apiVersion `{}` (expected `rbac.authorization.k8s.io/v1`)",
            raw.api_version
        )));
    }

    let is_role = match raw.kind.as_str() {
        "Role" => true,
        "ClusterRole" => false,
        other => {
            return Err(ParseError::InvalidSchema(format!(
                "unsupported Kubernetes RBAC kind `{other}` (expected `Role` or `ClusterRole`)"
            )));
        }
    };

    if let Some(ref agg) = raw.aggregation_rule {
        if !agg.is_null() {
            return Err(ParseError::InvalidSchema(
                "ClusterRole aggregationRule requires resolved rules".to_string(),
            ));
        }
    }

    let name = raw
        .metadata
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ParseError::InvalidSchema("Kubernetes RBAC metadata.name must be non-empty".to_string())
        })?;
    check_smt_unicode(name)?;

    let ns_opt = raw.metadata.namespace.as_deref().filter(|s| !s.is_empty());
    let namespace = if is_role {
        let ns = ns_opt.ok_or_else(|| {
            ParseError::InvalidSchema(
                "Kubernetes Role metadata.namespace must be non-empty".to_string(),
            )
        })?;
        check_smt_unicode(ns)?;
        Some(ns)
    } else {
        if ns_opt.is_some() {
            return Err(ParseError::InvalidSchema(
                "Kubernetes ClusterRole must not specify metadata.namespace".to_string(),
            ));
        }
        None
    };

    let rules = raw.rules.unwrap_or_default();
    if rules.len() > MAX_STATEMENTS {
        return Err(ParseError::TooManyStatements);
    }

    let mut statements = Vec::with_capacity(rules.len());
    for (idx, rule) in rules.iter().enumerate() {
        let id = match namespace {
            Some(ns) => format!("role/{ns}/{name}/rule_{idx}"),
            None => format!("clusterrole/{name}/rule_{idx}"),
        };
        let expr = lower_policy_rule(rule, is_role, namespace, &id)?;
        statements.push(Statement {
            id,
            effect: Effect::Allow,
            expr,
        });
    }

    let ir = PolicyIr {
        dialect: Dialect::K8sRbac,
        semantics: PolicySemantics::ExplicitDenyOverrides,
        statements,
    };
    validate_policy_unicode(&ir)?;
    infer_context_kinds([&ir])?;
    Ok(ir)
}

fn lower_policy_rule(
    rule: &RawPolicyRule,
    is_role: bool,
    namespace: Option<&str>,
    stmt_id: &str,
) -> Result<BoolExpr, ParseError> {
    let verbs_expr = lower_verbs(rule.verbs.as_deref())?;

    if let Some(ref non_res) = rule.non_resource_urls {
        if is_role {
            return Err(ParseError::InvalidSchema(format!(
                "Role rule `{stmt_id}` cannot specify nonResourceURLs"
            )));
        }
        if rule.api_groups.is_some() || rule.resources.is_some() || rule.resource_names.is_some() {
            return Err(ParseError::InvalidSchema(format!(
                "ClusterRole rule `{stmt_id}` cannot combine nonResourceURLs with apiGroups, resources, or resourceNames"
            )));
        }
        let url_expr = lower_non_resource_urls(non_res, stmt_id)?;
        return Ok(BoolExpr::and(vec![
            BoolExpr::negate(BoolExpr::Atom(Atom::ContextPresent {
                key: "k8s:apigroup".to_string(),
            })),
            BoolExpr::negate(BoolExpr::Atom(Atom::ContextPresent {
                key: "k8s:namespace".to_string(),
            })),
            verbs_expr,
            url_expr,
        ]));
    }

    // Resource rule: require apiGroups whenever resources is specified.
    if rule.resources.is_some() && rule.api_groups.is_none() {
        return Err(ParseError::InvalidSchema(format!(
            "RBAC resource rule `{stmt_id}` must specify apiGroups when resources is present"
        )));
    }

    let mut clauses = Vec::new();
    clauses.push(BoolExpr::Atom(Atom::ContextPresent {
        key: "k8s:apigroup".to_string(),
    }));
    if let Some(ns) = namespace {
        clauses.push(BoolExpr::Atom(Atom::ContextPresent {
            key: "k8s:namespace".to_string(),
        }));
        clauses.push(BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Context("k8s:namespace".to_string()),
            pattern: StringPattern::Exact {
                value: ns.to_string(),
                case_sensitive: true,
            },
        }));
    }
    clauses.push(verbs_expr);
    clauses.push(lower_api_groups(rule.api_groups.as_deref())?);
    clauses.push(lower_resources(rule.resources.as_deref(), stmt_id)?);
    clauses.push(lower_resource_names(rule.resource_names.as_deref())?);

    Ok(BoolExpr::and(clauses))
}

fn lower_verbs(verbs: Option<&[String]>) -> Result<BoolExpr, ParseError> {
    let Some(list) = verbs else {
        return Ok(BoolExpr::False);
    };
    if list.is_empty() {
        return Ok(BoolExpr::False);
    }
    let mut alts = Vec::with_capacity(list.len());
    let mut any_star = false;
    for v in list {
        check_smt_unicode(v)?;
        if v == "*" {
            any_star = true;
        } else {
            alts.push(BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Action,
                pattern: StringPattern::Exact {
                    value: v.clone(),
                    case_sensitive: true,
                },
            }));
        }
    }
    if any_star {
        Ok(BoolExpr::True)
    } else {
        Ok(BoolExpr::or(alts))
    }
}

fn lower_api_groups(groups: Option<&[String]>) -> Result<BoolExpr, ParseError> {
    let Some(list) = groups else {
        return Ok(BoolExpr::False);
    };
    if list.is_empty() {
        return Ok(BoolExpr::False);
    }
    let mut alts = Vec::with_capacity(list.len());
    let mut any_star = false;
    for g in list {
        check_smt_unicode(g)?;
        if g == "*" {
            any_star = true;
        } else {
            alts.push(BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Context("k8s:apigroup".to_string()),
                pattern: StringPattern::Exact {
                    value: g.clone(),
                    case_sensitive: true,
                },
            }));
        }
    }
    if any_star {
        Ok(BoolExpr::True)
    } else {
        Ok(BoolExpr::or(alts))
    }
}

fn lower_resources(resources: Option<&[String]>, stmt_id: &str) -> Result<BoolExpr, ParseError> {
    let Some(list) = resources else {
        return Ok(BoolExpr::False);
    };
    if list.is_empty() {
        return Ok(BoolExpr::False);
    }
    let mut alts = Vec::with_capacity(list.len());
    let mut any_star = false;
    for raw in list {
        check_smt_unicode(raw)?;
        if raw == "*" {
            any_star = true;
            continue;
        }
        if let Some(subres) = raw.strip_prefix("*/") {
            if subres.is_empty()
                || subres.contains('/')
                || subres.contains('*')
                || subres.contains('?')
            {
                return Err(ParseError::InvalidSchema(format!(
                    "malformed subresource wildcard `{raw}` in `{stmt_id}`"
                )));
            }
            let suffix = format!("/{subres}");
            alts.push(BoolExpr::and(vec![
                BoolExpr::Atom(Atom::StringMatch {
                    field: StringField::Resource,
                    pattern: StringPattern::Suffix {
                        value: suffix.clone(),
                        case_sensitive: true,
                    },
                }),
                BoolExpr::negate(BoolExpr::Atom(Atom::StringMatch {
                    field: StringField::Resource,
                    pattern: StringPattern::Exact {
                        value: suffix,
                        case_sensitive: true,
                    },
                })),
            ]));
        } else {
            // Exact apiserver semantics: every other string (including `"<res>/*"`, e.g. `"pods/*"`)
            // matches only the literal resource string, never as a wildcard glob.
            alts.push(BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Resource,
                pattern: StringPattern::Exact {
                    value: raw.clone(),
                    case_sensitive: true,
                },
            }));
        }
    }
    if any_star {
        Ok(BoolExpr::True)
    } else {
        Ok(BoolExpr::or(alts))
    }
}

fn lower_resource_names(names: Option<&[String]>) -> Result<BoolExpr, ParseError> {
    let Some(list) = names else {
        return Ok(BoolExpr::True);
    };
    if list.is_empty() {
        return Ok(BoolExpr::True);
    }
    let mut alts = Vec::with_capacity(list.len());
    for n in list {
        check_smt_unicode(n)?;
        alts.push(BoolExpr::Atom(Atom::StringMatch {
            field: StringField::Context("k8s:resourcename".to_string()),
            pattern: StringPattern::Exact {
                value: n.clone(),
                case_sensitive: true,
            },
        }));
    }
    Ok(BoolExpr::and(vec![
        BoolExpr::Atom(Atom::ContextPresent {
            key: "k8s:resourcename".to_string(),
        }),
        BoolExpr::or(alts),
    ]))
}

fn lower_non_resource_urls(urls: &[String], stmt_id: &str) -> Result<BoolExpr, ParseError> {
    if urls.is_empty() {
        return Ok(BoolExpr::False);
    }
    let mut alts = Vec::with_capacity(urls.len());
    let mut any_star = false;
    for raw in urls {
        check_smt_unicode(raw)?;
        if !raw.is_empty() && raw.chars().all(|c| c == '*') {
            any_star = true;
            continue;
        }
        if raw.ends_with('*') {
            let prefix = raw.trim_end_matches('*');
            if prefix.contains('*') {
                return Err(ParseError::InvalidSchema(format!(
                    "invalid nonResourceURL `{raw}` in `{stmt_id}`: `*` is only permitted as a trailing wildcard"
                )));
            }
            alts.push(BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Resource,
                pattern: StringPattern::Prefix {
                    value: prefix.to_string(),
                    case_sensitive: true,
                },
            }));
        } else if raw.contains('*') {
            return Err(ParseError::InvalidSchema(format!(
                "invalid nonResourceURL `{raw}` in `{stmt_id}`: `*` is only permitted as a trailing wildcard"
            )));
        } else {
            alts.push(BoolExpr::Atom(Atom::StringMatch {
                field: StringField::Resource,
                pattern: StringPattern::Exact {
                    value: raw.clone(),
                    case_sensitive: true,
                },
            }));
        }
    }
    if any_star {
        Ok(BoolExpr::True)
    } else {
        Ok(BoolExpr::or(alts))
    }
}
