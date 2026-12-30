//! Unified SARIF 2.1.0 report builders for policy diff, delta classification, audit, and dead-rule analysis.
//!
//! `diff_to_sarif` and `audit_to_sarif` emit the exact `POL001..POL003` rule catalog for
//! backward compatibility; `shadow_report_to_sarif` emits the `POL101..POL106` dead-rule catalog.

use std::fmt::Write as _;

use serde_json::{json, Value};

use crate::types::{
    AuditFinding, Counterexample, DiffClassificationReport, DiffVerdict, MinimalWitness,
    ShadowReport,
};

/// RFC 3986 percent-encode a filesystem path into a SARIF `artifactLocation.uri`.
pub fn encode_uri_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    for b in normalized.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char);
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

/// Render a `DiffVerdict` as a SARIF 2.1.0 JSON document (`POL001..POL003`).
pub fn diff_to_sarif(verdict: &DiffVerdict, new_path: &str) -> Value {
    let uri = encode_uri_path(new_path);
    let mut results = Vec::new();
    if let DiffVerdict::NonEquivalent {
        escalation,
        regression,
    } = verdict
    {
        if let Some(cx) = escalation {
            results.push(cx_result(
                "POL001",
                "error",
                "Privilege escalation: new policy permits a request denied by the old policy",
                &uri,
                cx,
            ));
        }
        if let Some(cx) = regression {
            results.push(cx_result(
                "POL002",
                "warning",
                "Access regression: new policy blocks a request permitted by the old policy",
                &uri,
                cx,
            ));
        }
    }
    sarif_envelope(driver_rules_core(), results)
}

/// Render a `DiffClassificationReport` as a SARIF 2.1.0 JSON document (`POL001..POL003`).
pub fn diff_classify_to_sarif(report: &DiffClassificationReport, new_path: &str) -> Value {
    let uri = encode_uri_path(new_path);
    let mut results = Vec::new();
    if let Some(ref w) = report.widened_witness {
        results.push(minimal_witness_result(
            "POL001",
            "error",
            "Privilege escalation: new policy widens access beyond baseline",
            &uri,
            report.classification,
            w,
        ));
    }
    if let Some(ref n) = report.narrowed_witness {
        results.push(minimal_witness_result(
            "POL002",
            "warning",
            "Access regression: new policy narrows access relative to baseline",
            &uri,
            report.classification,
            n,
        ));
    }
    sarif_envelope(driver_rules_core(), results)
}

/// Render legacy `AuditFinding`s as a SARIF 2.1.0 JSON document (`POL001..POL003`).
pub fn audit_to_sarif(findings: &[AuditFinding], policy_path: &str) -> Value {
    let uri = encode_uri_path(policy_path);
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": "POL003",
                "level": "warning",
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }],
                "properties": {
                    "statement_id": f.statement_id,
                    "effect": f.effect,
                    "kind": f.kind
                }
            })
        })
        .collect();
    sarif_envelope(driver_rules_core(), results)
}

/// Render a `ShadowReport` as a SARIF 2.1.0 JSON document (`POL101..POL106`).
pub fn shadow_report_to_sarif(report: &ShadowReport, policy_path: &str) -> Value {
    let uri = encode_uri_path(policy_path);
    let results: Vec<Value> = report
        .diagnostics
        .iter()
        .map(|d| {
            json!({
                "ruleId": d.sarif_rule_id,
                "level": "warning",
                "message": { "text": d.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri }
                    }
                }],
                "properties": {
                    "statement_index": d.statement_index,
                    "statement_id": d.statement_id,
                    "effect": d.effect,
                    "kind": d.kind,
                    "shadowed_by": d.shadowed_by,
                    "attribution_truncated": d.attribution_truncated
                }
            })
        })
        .collect();
    sarif_envelope(driver_rules_shadow(), results)
}

fn cx_result(rule_id: &str, level: &str, summary: &str, uri: &str, cx: &Counterexample) -> Value {
    let ip_str = cx
        .source_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "<absent>".to_string());
    let text = format!(
        "{summary}. Witness: principal={:?}, action={:?}, resource={:?}, source_ip={}, dst_port={}, proto={} (old: {}, new: {})",
        cx.principal,
        cx.action,
        cx.resource,
        ip_str,
        cx.dst_port,
        cx.proto,
        cx.old_decision.reason,
        cx.new_decision.reason
    );
    json!({
        "ruleId": rule_id,
        "level": level,
        "message": { "text": text },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": uri }
            }
        }],
        "properties": {
            "counterexample": cx
        }
    })
}

fn minimal_witness_result(
    rule_id: &str,
    level: &str,
    summary: &str,
    uri: &str,
    classification: crate::types::DeltaClassification,
    witness: &MinimalWitness,
) -> Value {
    let text = format!("{summary}. {}", witness.summary);
    json!({
        "ruleId": rule_id,
        "level": level,
        "message": { "text": text },
        "locations": [{
            "physicalLocation": {
                "artifactLocation": { "uri": uri }
            }
        }],
        "properties": {
            "classification": classification,
            "summary": witness.summary,
            "counterexample": witness.counterexample
        }
    })
}

fn driver_rules_core() -> Value {
    json!([
        {
            "id": "POL001",
            "name": "PrivilegeEscalation",
            "shortDescription": { "text": "New policy allows a request denied by the baseline policy" },
            "defaultConfiguration": { "level": "error" }
        },
        {
            "id": "POL002",
            "name": "AccessRegression",
            "shortDescription": { "text": "New policy denies a request allowed by the baseline policy" },
            "defaultConfiguration": { "level": "warning" }
        },
        {
            "id": "POL003",
            "name": "DeadOrShadowedRule",
            "shortDescription": { "text": "Policy contains an unreachable, shadowed, or redundant rule" },
            "defaultConfiguration": { "level": "warning" }
        }
    ])
}

fn driver_rules_shadow() -> Value {
    json!([
        {
            "id": "POL101",
            "name": "UnreachableRule",
            "shortDescription": { "text": "Statement match condition is unsatisfiable" },
            "defaultConfiguration": { "level": "warning" }
        },
        {
            "id": "POL102",
            "name": "AllowShadowedByExplicitDeny",
            "shortDescription": { "text": "Allow statement is completely shadowed by explicit Deny statements" },
            "defaultConfiguration": { "level": "warning" }
        },
        {
            "id": "POL103",
            "name": "RuleShadowedByEarlierRule",
            "shortDescription": { "text": "First-match rule is completely shadowed by earlier rules" },
            "defaultConfiguration": { "level": "warning" }
        },
        {
            "id": "POL104",
            "name": "RedundantSubsumedRule",
            "shortDescription": { "text": "Statement is completely subsumed by earlier live statements" },
            "defaultConfiguration": { "level": "warning" }
        },
        {
            "id": "POL105",
            "name": "RedundantDenyNoAllow",
            "shortDescription": { "text": "Explicit Deny statement never intersects any reachable Allow statement" },
            "defaultConfiguration": { "level": "warning" }
        },
        {
            "id": "POL106",
            "name": "RedundantWithDefault",
            "shortDescription": { "text": "First-match rule always agrees with the fallback tail/default action" },
            "defaultConfiguration": { "level": "warning" }
        }
    ])
}

fn sarif_envelope(rules: Value, results: Vec<Value>) -> Value {
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "policy-prove",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/pb-commits-it/smt-policy-equiv",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}
