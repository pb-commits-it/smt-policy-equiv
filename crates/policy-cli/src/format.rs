use std::fmt::Write as _;

use policy_smt::{AuditFinding, Counterexample, DiffVerdict, SubsumesVerdict};

/// Escape ASCII/Unicode control characters so untrusted policy IDs cannot inject ANSI escapes.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            for esc in c.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn format_diff_text(verdict: &DiffVerdict) -> String {
    match verdict {
        DiffVerdict::Equivalent => {
            "VERDICT: EQUIVALENT (UNSAT for both escalation and regression)\n".to_string()
        }
        DiffVerdict::NonEquivalent {
            escalation,
            regression,
        } => {
            let mut out = String::from("VERDICT: NON-EQUIVALENT\n");
            if let Some(cx) = escalation {
                out.push_str("\n[ESCALATION] Newly permitted request (old=DENY, new=ALLOW):\n");
                write_counterexample(&mut out, cx);
            }
            if let Some(cx) = regression {
                out.push_str("\n[REGRESSION] Newly blocked request (old=ALLOW, new=DENY):\n");
                write_counterexample(&mut out, cx);
            }
            out
        }
    }
}

pub fn format_subsumes_text(verdict: &SubsumesVerdict) -> String {
    match verdict {
        SubsumesVerdict::Subsumes => {
            "VERDICT: SUBSUMES (every request permitted by candidate is permitted by boundary)\n"
                .to_string()
        }
        SubsumesVerdict::NotSubsumed { counterexample } => {
            let mut out =
                String::from("VERDICT: NOT SUBSUMED (candidate exceeds boundary)\n\n[WITNESS]:\n");
            write_counterexample(&mut out, counterexample);
            out
        }
    }
}

pub fn format_audit_text(findings: &[AuditFinding]) -> String {
    if findings.is_empty() {
        return "AUDIT: CLEAN (0 unreachable, shadowed, or redundant statements)\n".to_string();
    }
    let mut out = format!("AUDIT: {} FINDING(S)\n", findings.len());
    for f in findings {
        let _ = writeln!(
            out,
            "  - [{:?}] {}: {}",
            f.kind,
            sanitize_terminal(&f.statement_id),
            sanitize_terminal(&f.message)
        );
    }
    out
}

fn write_counterexample(out: &mut String, cx: &Counterexample) {
    let ip_str = cx
        .source_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "<absent>".to_string());
    let _ = writeln!(out, "  principal : {:?}", cx.principal);
    let _ = writeln!(out, "  action    : {:?}", cx.action);
    let _ = writeln!(out, "  resource  : {:?}", cx.resource);
    let _ = writeln!(out, "  source_ip : {ip_str}");
    let _ = writeln!(out, "  dst_port  : {}", cx.dst_port);
    let _ = writeln!(out, "  proto     : {}", cx.proto);
    if !cx.context.is_empty() {
        let ctx_json = serde_json::to_string(&cx.context).unwrap_or_else(|_| "{}".to_string());
        let _ = writeln!(out, "  context   : {}", sanitize_terminal(&ctx_json));
    }
    let _ = writeln!(
        out,
        "  old_eval  : allowed={} ({})",
        cx.old_decision.allowed,
        sanitize_terminal(&cx.old_decision.reason)
    );
    let _ = writeln!(
        out,
        "  new_eval  : allowed={} ({})",
        cx.new_decision.allowed,
        sanitize_terminal(&cx.new_decision.reason)
    );
}
