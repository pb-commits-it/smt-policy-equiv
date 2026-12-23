use std::collections::BTreeMap;

use policy_ir::{eval_concrete, CidrBlock, ConcreteRequest, ContextKind, ContextValue, PolicyIr};

use crate::error::SmtError;
use crate::lower_ctx::ContextVarMeta;
use crate::sexpr::{decode_bool, decode_bv128, decode_i64, decode_string, SExpr};
use crate::types::Counterexample;

/// Assemble a `ConcreteRequest` from Z3 `(get-value ...)` bindings plus optional string overrides.
pub fn decode_concrete_request(
    bindings: &BTreeMap<String, SExpr>,
    ctx_vars: &[ContextVarMeta],
    string_overrides: Option<&BTreeMap<String, String>>,
) -> Result<ConcreteRequest, SmtError> {
    let get_str = |name: &str| -> Result<String, SmtError> {
        if let Some(ov) = string_overrides {
            if let Some(v) = ov.get(name) {
                return Ok(v.clone());
            }
            return Ok(String::new());
        }
        let expr = bindings
            .get(name)
            .ok_or_else(|| SmtError::SolverProtocol(format!("missing model var `{name}`")))?;
        decode_string(expr)
    };

    let principal = get_str("principal")?;
    let action = get_str("action")?;
    let resource = get_str("resource")?;

    let ip_present = decode_bool(
        bindings
            .get("source_ip_present")
            .ok_or_else(|| SmtError::SolverProtocol("missing `source_ip_present`".to_string()))?,
    )?;
    let source_ip = if ip_present {
        let bits = decode_bv128(
            bindings
                .get("source_ip")
                .ok_or_else(|| SmtError::SolverProtocol("missing `source_ip`".to_string()))?,
        )?;
        Some(CidrBlock::u128_to_ip(bits))
    } else {
        None
    };

    let dst_port_bits = decode_bv128(
        bindings
            .get("dst_port")
            .ok_or_else(|| SmtError::SolverProtocol("missing `dst_port`".to_string()))?,
    )?;
    let dst_port = u16::try_from(dst_port_bits)
        .map_err(|_| SmtError::SolverProtocol(format!("dst_port out of range: {dst_port_bits}")))?;

    let proto_bits = decode_bv128(
        bindings
            .get("proto")
            .ok_or_else(|| SmtError::SolverProtocol("missing `proto`".to_string()))?,
    )?;
    let proto = u8::try_from(proto_bits)
        .map_err(|_| SmtError::SolverProtocol(format!("proto out of range: {proto_bits}")))?;

    let mut context = BTreeMap::new();
    for meta in ctx_vars {
        let present =
            decode_bool(bindings.get(&meta.present_var).ok_or_else(|| {
                SmtError::SolverProtocol(format!("missing `{}`", meta.present_var))
            })?)?;
        if !present {
            continue;
        }
        let val = match meta.kind {
            ContextKind::String => ContextValue::String(get_str(&meta.val_var)?),
            ContextKind::Bool => {
                let b = decode_bool(bindings.get(&meta.val_var).ok_or_else(|| {
                    SmtError::SolverProtocol(format!("missing `{}`", meta.val_var))
                })?)?;
                ContextValue::Bool(b)
            }
            ContextKind::Int => {
                let n = decode_i64(bindings.get(&meta.val_var).ok_or_else(|| {
                    SmtError::SolverProtocol(format!("missing `{}`", meta.val_var))
                })?)?;
                ContextValue::Int(n)
            }
            ContextKind::Ip => {
                let bits = decode_bv128(bindings.get(&meta.val_var).ok_or_else(|| {
                    SmtError::SolverProtocol(format!("missing `{}`", meta.val_var))
                })?)?;
                ContextValue::Ip(CidrBlock::u128_to_ip(bits))
            }
        };
        context.insert(meta.key.clone(), val);
    }

    Ok(ConcreteRequest {
        principal,
        action,
        resource,
        source_ip,
        dst_port,
        proto,
        context,
    })
}

/// Mandatory soundness gate: evaluate Z3's model through `eval_concrete` and reject any discrepancy.
pub fn verify_counterexample(
    old: &PolicyIr,
    new: &PolicyIr,
    req: &ConcreteRequest,
    expect_old_allowed: bool,
    expect_new_allowed: bool,
) -> Result<Counterexample, SmtError> {
    let old_decision = eval_concrete(old, req);
    let new_decision = eval_concrete(new, req);
    if old_decision.allowed != expect_old_allowed || new_decision.allowed != expect_new_allowed {
        return Err(SmtError::InternalSoundnessError(format!(
            "expected (old={expect_old_allowed}, new={expect_new_allowed}), \
             got (old={}, new={}) on req={req:?}",
            old_decision.allowed, new_decision.allowed
        )));
    }

    let json_context: BTreeMap<String, serde_json::Value> = req
        .context
        .iter()
        .map(|(k, v)| {
            let jv = match v {
                ContextValue::Bool(b) => serde_json::Value::Bool(*b),
                ContextValue::Int(n) => serde_json::Value::Number((*n).into()),
                ContextValue::Ip(ip) => serde_json::Value::String(ip.to_string()),
                ContextValue::String(s) => serde_json::Value::String(s.clone()),
            };
            (k.clone(), jv)
        })
        .collect();

    Ok(Counterexample {
        principal: req.principal.clone(),
        action: req.action.clone(),
        resource: req.resource.clone(),
        source_ip: req.source_ip,
        dst_port: req.dst_port,
        proto: req.proto,
        context: json_context,
        old_decision,
        new_decision,
    })
}
