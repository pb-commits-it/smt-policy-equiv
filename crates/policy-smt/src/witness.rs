//! Bounded deterministic heuristic canonicalization for concrete policy counterexamples.
//!
//! Operates strictly with zero extra Z3 roundtrips by evaluating candidate edits directly
//! through `policy_ir::eval_concrete`. Every edit is accepted iff the concrete divergence
//! `(old.allowed == expect_old && new.allowed == expect_new)` is preserved, and the final
//! witness is re-verified through `verify_counterexample`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use policy_ir::{eval_concrete, ConcreteRequest, ContextKind, ContextValue, PolicyIr};

use crate::error::SmtError;
use crate::model_decode::verify_counterexample;
use crate::types::{Counterexample, MinimalWitness};

/// Hard deterministic probe budget across all minimization passes.
///
/// Only this fixed probe count shapes minimization output; wall-clock deadlines trigger a
/// hard `SmtError::SolverTimeout` rather than load-dependent output truncation.
pub const MAX_MINIMIZE_PROBES: usize = 512;

const CANONICAL_IPS: [IpAddr; 8] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
    IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
];

const CANONICAL_PROTOS: [u8; 6] = [0, 6, 17, 1, 58, 132];
const NON_ALNUM_REPLACEMENTS: [char; 5] = ['a', '0', '/', '-', '_'];

struct ProbeBudget<'a> {
    old: &'a PolicyIr,
    new: &'a PolicyIr,
    expect_old: bool,
    expect_new: bool,
    probes_used: usize,
    deadline: Instant,
    timeout_ms: u64,
}

impl<'a> ProbeBudget<'a> {
    fn new(
        old: &'a PolicyIr,
        new: &'a PolicyIr,
        expect_old: bool,
        expect_new: bool,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Self {
        Self {
            old,
            new,
            expect_old,
            expect_new,
            probes_used: 0,
            deadline,
            timeout_ms,
        }
    }

    fn exhausted(&self) -> bool {
        self.probes_used >= MAX_MINIMIZE_PROBES
    }

    fn preserves_divergence(&mut self, cand: &ConcreteRequest) -> Result<bool, SmtError> {
        if self.probes_used >= MAX_MINIMIZE_PROBES {
            return Ok(false);
        }
        if Instant::now() >= self.deadline {
            return Err(SmtError::SolverTimeout(self.timeout_ms));
        }
        self.probes_used += 1;
        let old_ok = eval_concrete(self.old, cand).allowed == self.expect_old;
        if !old_ok {
            return Ok(false);
        }
        let new_ok = eval_concrete(self.new, cand).allowed == self.expect_new;
        Ok(new_ok)
    }
}

/// Reconstruct a typed `ConcreteRequest` from a verified `Counterexample` and inferred context kinds.
pub(crate) fn reconstruct_request(
    cx: &Counterexample,
    ctx_kinds: &BTreeMap<String, ContextKind>,
) -> Result<ConcreteRequest, SmtError> {
    let mut context = BTreeMap::new();
    for (k, v) in &cx.context {
        let cv = match ctx_kinds.get(k) {
            Some(ContextKind::Ip) => {
                let s = v.as_str().ok_or_else(|| {
                    SmtError::InternalSoundnessError(format!(
                        "expected IP string for context key `{k}`, got {v}"
                    ))
                })?;
                let ip: IpAddr = s.parse().map_err(|e| {
                    SmtError::InternalSoundnessError(format!(
                        "invalid IP `{s}` for context key `{k}`: {e}"
                    ))
                })?;
                ContextValue::Ip(ip)
            }
            Some(ContextKind::Bool) => {
                let b = v.as_bool().ok_or_else(|| {
                    SmtError::InternalSoundnessError(format!(
                        "expected bool for context key `{k}`, got {v}"
                    ))
                })?;
                ContextValue::Bool(b)
            }
            Some(ContextKind::Int) => {
                let n = v.as_i64().ok_or_else(|| {
                    SmtError::InternalSoundnessError(format!(
                        "expected i64 for context key `{k}`, got {v}"
                    ))
                })?;
                ContextValue::Int(n)
            }
            Some(ContextKind::String) | None => match v {
                serde_json::Value::String(s) => ContextValue::String(s.clone()),
                serde_json::Value::Bool(b) => ContextValue::Bool(*b),
                serde_json::Value::Number(n) => {
                    let i = n.as_i64().ok_or_else(|| {
                        SmtError::InternalSoundnessError(format!(
                            "unexpected numeric context value for `{k}`: {n}"
                        ))
                    })?;
                    ContextValue::Int(i)
                }
                other => {
                    return Err(SmtError::InternalSoundnessError(format!(
                        "unexpected context value for `{k}`: {other}"
                    )));
                }
            },
        };
        context.insert(k.clone(), cv);
    }

    Ok(ConcreteRequest {
        principal: cx.principal.clone(),
        action: cx.action.clone(),
        resource: cx.resource.clone(),
        source_ip: cx.source_ip,
        dst_port: cx.dst_port,
        proto: cx.proto,
        context,
    })
}

/// Minimize a verified `ConcreteRequest` into a canonical, `eval_concrete`-verified `MinimalWitness`.
#[allow(clippy::too_many_arguments)]
pub fn minimize_witness(
    old: &PolicyIr,
    new: &PolicyIr,
    initial: &ConcreteRequest,
    expect_old: bool,
    expect_new: bool,
    deadline: Instant,
    timeout_ms: u64,
) -> Result<MinimalWitness, SmtError> {
    let mut req = initial.clone();
    let mut budget = ProbeBudget::new(old, new, expect_old, expect_new, deadline, timeout_ms);

    // Pass 1: Context pruning and value canonicalization (sorted key order).
    let keys: Vec<String> = req.context.keys().cloned().collect();
    for key in keys {
        if budget.exhausted() {
            break;
        }
        let saved = req.context.remove(&key);
        if !budget.preserves_divergence(&req)? {
            if let Some(val) = saved {
                req.context.insert(key, val);
            }
        }
    }

    let surviving_keys: Vec<String> = req.context.keys().cloned().collect();
    for key in surviving_keys {
        if budget.exhausted() {
            break;
        }
        let val = match req.context.get(&key) {
            Some(v) => v.clone(),
            None => continue,
        };
        match val {
            ContextValue::Bool(true) => {
                req.context.insert(key.clone(), ContextValue::Bool(false));
                if !budget.preserves_divergence(&req)? {
                    req.context.insert(key, ContextValue::Bool(true));
                }
            }
            ContextValue::Bool(false) => {}
            ContextValue::Int(cur) => {
                let best = minimize_int(cur, &mut budget, |cand| {
                    let mut next = req.clone();
                    next.context.insert(key.clone(), ContextValue::Int(cand));
                    next
                })?;
                req.context.insert(key, ContextValue::Int(best));
            }
            ContextValue::Ip(cur) => {
                let best = minimize_ip(cur, &mut budget, |cand| {
                    let mut next = req.clone();
                    next.context.insert(key.clone(), ContextValue::Ip(cand));
                    next
                })?;
                req.context.insert(key, ContextValue::Ip(best));
            }
            ContextValue::String(cur) => {
                let best = minimize_string(&cur, &mut budget, |cand| {
                    let mut next = req.clone();
                    next.context.insert(key.clone(), ContextValue::String(cand));
                    next
                })?;
                req.context.insert(key, ContextValue::String(best));
            }
        }
    }

    // Pass 2: Scalar canonicalization (source_ip, dst_port, proto).
    if !budget.exhausted() && req.source_ip.is_some() {
        let saved = req.source_ip.take();
        if !budget.preserves_divergence(&req)? {
            req.source_ip = saved;
            if let Some(ip) = req.source_ip {
                let best = minimize_ip(ip, &mut budget, |cand| {
                    let mut next = req.clone();
                    next.source_ip = Some(cand);
                    next
                })?;
                req.source_ip = Some(best);
            }
        }
    }

    if !budget.exhausted() && req.dst_port != 0 {
        let cur = req.dst_port;
        req.dst_port = 0;
        if !budget.preserves_divergence(&req)? {
            req.dst_port = cur;
            // Binary search over [0, cur] for minimal valid port (exact lower bound on contiguous ranges).
            let mut lo: u16 = 0;
            let mut hi: u16 = cur;
            while lo + 1 < hi && !budget.exhausted() {
                let mid = lo + (hi - lo) / 2;
                req.dst_port = mid;
                if budget.preserves_divergence(&req)? {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            req.dst_port = hi;
        }
    }

    if !budget.exhausted() {
        let cur = req.proto;
        for &cand in &CANONICAL_PROTOS {
            if cand == cur || budget.exhausted() {
                break;
            }
            req.proto = cand;
            if budget.preserves_divergence(&req)? {
                break;
            }
            req.proto = cur;
        }
    }

    // Pass 4: Canonical string minimization on principal, action, resource.
    if !budget.exhausted() {
        let best_p = minimize_string(&req.principal.clone(), &mut budget, |cand| {
            let mut next = req.clone();
            next.principal = cand;
            next
        })?;
        req.principal = best_p;
    }
    if !budget.exhausted() {
        let best_a = minimize_string(&req.action.clone(), &mut budget, |cand| {
            let mut next = req.clone();
            next.action = cand;
            next
        })?;
        req.action = best_a;
    }
    if !budget.exhausted() {
        let best_r = minimize_string(&req.resource.clone(), &mut budget, |cand| {
            let mut next = req.clone();
            next.resource = cand;
            next
        })?;
        req.resource = best_r;
    }

    // Pass 5: Mandatory soundness re-verification through `eval_concrete`.
    let counterexample = verify_counterexample(old, new, &req, expect_old, expect_new)?;
    let summary = build_witness_summary(&counterexample);
    Ok(MinimalWitness {
        counterexample,
        summary,
    })
}

fn minimize_int<F>(
    initial: i64,
    budget: &mut ProbeBudget<'_>,
    mut make_req: F,
) -> Result<i64, SmtError>
where
    F: FnMut(i64) -> ConcreteRequest,
{
    let mut best = initial;
    if best == 0 || budget.exhausted() {
        return Ok(best);
    }
    for cand in [0i64, 1, -1] {
        if cand == best || budget.exhausted() {
            if cand == best && cand == 0 {
                return Ok(0);
            }
            continue;
        }
        let r = make_req(cand);
        if budget.preserves_divergence(&r)? {
            best = cand;
            if best == 0 {
                return Ok(0);
            }
            break;
        }
    }
    if best > 1 {
        let mut lo: i128 = 0;
        let mut hi: i128 = i128::from(best);
        while lo + 1 < hi && !budget.exhausted() {
            let mid = lo + (hi - lo) / 2;
            let r = make_req(mid as i64);
            if budget.preserves_divergence(&r)? {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        best = hi as i64;
    } else if best < -1 {
        let mut lo: i128 = i128::from(best);
        let mut hi: i128 = 0;
        while lo + 1 < hi && !budget.exhausted() {
            let mid = lo + (hi - lo + 1) / 2;
            let r = make_req(mid as i64);
            if budget.preserves_divergence(&r)? {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        best = lo as i64;
    }
    Ok(best)
}

fn minimize_ip<F>(
    initial: IpAddr,
    budget: &mut ProbeBudget<'_>,
    mut make_req: F,
) -> Result<IpAddr, SmtError>
where
    F: FnMut(IpAddr) -> ConcreteRequest,
{
    if budget.exhausted() {
        return Ok(initial);
    }
    for &cand in &CANONICAL_IPS {
        if cand == initial {
            return Ok(initial);
        }
        if budget.exhausted() {
            return Ok(initial);
        }
        let r = make_req(cand);
        if budget.preserves_divergence(&r)? {
            return Ok(cand);
        }
    }
    match initial {
        IpAddr::V4(v4) => {
            let mut bits = u32::from(v4);
            for bit in (0..32).rev() {
                if budget.exhausted() {
                    break;
                }
                let mask = 1u32 << bit;
                if (bits & mask) != 0 {
                    let next_bits = bits & !mask;
                    let cand = IpAddr::V4(Ipv4Addr::from(next_bits));
                    let r = make_req(cand);
                    if budget.preserves_divergence(&r)? {
                        bits = next_bits;
                    }
                }
            }
            Ok(IpAddr::V4(Ipv4Addr::from(bits)))
        }
        IpAddr::V6(v6) => {
            let mut bits = u128::from(v6);
            for bit in (0..128).rev() {
                if budget.exhausted() {
                    break;
                }
                let mask = 1u128 << bit;
                if (bits & mask) != 0 {
                    let next_bits = bits & !mask;
                    let cand = IpAddr::V6(Ipv6Addr::from(next_bits));
                    let r = make_req(cand);
                    if budget.preserves_divergence(&r)? {
                        bits = next_bits;
                    }
                }
            }
            Ok(IpAddr::V6(Ipv6Addr::from(bits)))
        }
    }
}

fn minimize_string<F>(
    initial: &str,
    budget: &mut ProbeBudget<'_>,
    mut make_req: F,
) -> Result<String, SmtError>
where
    F: FnMut(String) -> ConcreteRequest,
{
    if initial.is_empty() || budget.exhausted() {
        return Ok(initial.to_string());
    }

    // 1. Try empty string.
    if budget.preserves_divergence(&make_req(String::new()))? {
        return Ok(String::new());
    }

    let mut cur = initial.to_string();

    // 2. Try ASCII lowercase.
    let lower = cur.to_ascii_lowercase();
    if lower != cur
        && !budget.exhausted()
        && budget.preserves_divergence(&make_req(lower.clone()))?
    {
        cur = lower;
    }

    let mut chars: Vec<char> = cur.chars().collect();

    // 3. Greedy chunk-halving for long strings (> 256 chars).
    let mut chunk = chars.len() / 2;
    while chars.len() > 256 && chunk >= 16 && !budget.exhausted() {
        let mut idx = chars.len();
        while idx > 0 && chars.len() > 256 && !budget.exhausted() {
            let start = idx.saturating_sub(chunk);
            let mut cand_chars = Vec::with_capacity(chars.len() - (idx - start));
            cand_chars.extend_from_slice(&chars[..start]);
            cand_chars.extend_from_slice(&chars[idx..]);
            let cand_s: String = cand_chars.iter().collect();
            if budget.preserves_divergence(&make_req(cand_s))? {
                chars = cand_chars;
            }
            idx = start;
        }
        chunk /= 2;
    }

    // 4. Right-to-left single-character deletion.
    let mut i = chars.len();
    while i > 0 && !budget.exhausted() {
        i -= 1;
        let removed = chars.remove(i);
        let cand_s: String = chars.iter().collect();
        if !budget.preserves_divergence(&make_req(cand_s))? {
            chars.insert(i, removed);
        }
    }

    // 5. Left-to-right canonical character normalization.
    for idx in 0..chars.len() {
        if budget.exhausted() {
            break;
        }
        let orig = chars[idx];
        if orig == 'a' {
            continue;
        }
        let candidates: &[char] = if !orig.is_ascii_alphanumeric() {
            &NON_ALNUM_REPLACEMENTS
        } else {
            &['a']
        };
        for &rep in candidates {
            if rep == orig || budget.exhausted() {
                continue;
            }
            chars[idx] = rep;
            let cand_s: String = chars.iter().collect();
            if budget.preserves_divergence(&make_req(cand_s))? {
                break;
            }
            chars[idx] = orig;
        }
    }

    Ok(chars.into_iter().collect())
}

fn sanitize_single_line(s: &str) -> String {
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

fn build_witness_summary(cx: &Counterexample) -> String {
    let direction = if !cx.old_decision.allowed && cx.new_decision.allowed {
        "widened (old=DENY, new=ALLOW)"
    } else {
        "narrowed (old=ALLOW, new=DENY)"
    };
    let mut parts: Vec<String> = Vec::new();
    if !cx.principal.is_empty() {
        parts.push(format!(
            "principal=\"{}\"",
            sanitize_single_line(&cx.principal)
        ));
    }
    if !cx.action.is_empty() {
        parts.push(format!("action=\"{}\"", sanitize_single_line(&cx.action)));
    }
    if !cx.resource.is_empty() {
        parts.push(format!(
            "resource=\"{}\"",
            sanitize_single_line(&cx.resource)
        ));
    }
    if let Some(ip) = cx.source_ip {
        parts.push(format!("source_ip={ip}"));
    }
    if cx.dst_port != 0 || cx.proto != 0 {
        parts.push(format!("dst_port={}", cx.dst_port));
        parts.push(format!("proto={}", cx.proto));
    }
    if !cx.context.is_empty() {
        let ctx_s = serde_json::to_string(&cx.context).unwrap_or_else(|_| "{}".to_string());
        parts.push(format!("context={}", sanitize_single_line(&ctx_s)));
    }
    let mut out = String::new();
    let _ = write!(out, "{direction}: {}", parts.join(" "));
    if parts.is_empty() {
        out.push_str("<empty request>");
    }
    out
}
