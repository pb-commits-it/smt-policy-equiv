use policy_smt::{AuditFinding, Counterexample, DiffVerdict};
use serde_json::{json, Value};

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
    sarif_envelope(results)
}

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
    sarif_envelope(results)
}

fn encode_uri_path(raw: &str) -> String {
    let normalized = raw.replace('\\', "/");
    let mut out = String::with_capacity(normalized.len());
    for b in normalized.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(b as char);
            }
            other => {
                use std::fmt::Write as _;
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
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

fn sarif_envelope(results: Vec<Value>) -> Value {
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "policy-prove",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/pb-commits-it/smt-policy-equiv",
                    "rules": [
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
                    ]
                }
            },
            "results": results
        }]
    })
}
