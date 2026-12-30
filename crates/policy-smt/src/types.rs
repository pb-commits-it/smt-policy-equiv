use std::collections::BTreeMap;
use std::net::IpAddr;

use policy_ir::{ConcreteTrace, Effect};
use serde::{Deserialize, Serialize};

/// Verdict for policy equivalence checking: `Auth(P_new, r) XOR Auth(P_old, r)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DiffVerdict {
    Equivalent,
    NonEquivalent {
        /// Newly permitted request: `SAT(Auth(P_new, r) && !Auth(P_old, r))`.
        escalation: Option<Box<Counterexample>>,
        /// Newly blocked request: `SAT(Auth(P_old, r) && !Auth(P_new, r))`.
        regression: Option<Box<Counterexample>>,
    },
}

/// Verdict for policy subsumption checking: `Auth(candidate, r) => Auth(boundary, r)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SubsumesVerdict {
    Subsumes,
    NotSubsumed {
        /// Request permitted by `candidate` but denied by `boundary`.
        counterexample: Box<Counterexample>,
    },
}

/// Concrete request witness verified by the independent Rust evaluator (`eval_concrete`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counterexample {
    pub principal: String,
    pub action: String,
    pub resource: String,
    pub source_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub proto: u8,
    pub context: BTreeMap<String, serde_json::Value>,
    pub old_decision: ConcreteTrace,
    pub new_decision: ConcreteTrace,
}

/// Exact four-way semantic delta partition between `old` and `new` policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaClassification {
    Equivalent,
    /// `SAT(new && !old) && UNSAT(old && !new)`.
    Widened,
    /// `UNSAT(new && !old) && SAT(old && !new)`.
    Narrowed,
    /// `SAT(new && !old) && SAT(old && !new)`.
    Both,
}

/// Canonicalized, `eval_concrete`-verified counterexample witness with a single-line summary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalWitness {
    /// Flattened `eval_concrete`-verified witness (`principal`, `action`, `resource`,
    /// `source_ip`, `dst_port`, `proto`, `context`, `old_decision`, `new_decision`).
    #[serde(flatten)]
    pub counterexample: Counterexample,
    /// Single-line, terminal-safe human-readable summary.
    pub summary: String,
}

/// Four-way semantic delta report with canonicalized witnesses for each diverging direction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffClassificationReport {
    pub classification: DeltaClassification,
    pub widened_witness: Option<Box<MinimalWitness>>,
    pub narrowed_witness: Option<Box<MinimalWitness>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditFindingKind {
    Unreachable,
    ShadowedAllow,
    RedundantDeny,
    ShadowedRule,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    pub statement_id: String,
    pub effect: Effect,
    pub kind: AuditFindingKind,
    pub message: String,
}

/// Classification of a dead, shadowed, or redundant statement in a single policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowKind {
    /// `POL101`: Match condition is unsatisfiable.
    Unreachable,
    /// `POL102`: Allow statement is completely covered by explicit Deny statements.
    ShadowedByExplicitDeny,
    /// `POL103`: First-match rule is completely covered by earlier rules.
    ShadowedByEarlierRule,
    /// `POL104`: Statement is completely subsumed by earlier live statements of the same effect.
    RedundantSubsumedRule,
    /// `POL105`: Explicit Deny statement never intersects any reachable Allow statement.
    RedundantDenyNoAllow,
    /// `POL106`: First-match rule always agrees with the fallback tail/default action.
    RedundantWithDefault,
}

impl ShadowKind {
    pub fn sarif_rule_id(self) -> &'static str {
        match self {
            ShadowKind::Unreachable => "POL101",
            ShadowKind::ShadowedByExplicitDeny => "POL102",
            ShadowKind::ShadowedByEarlierRule => "POL103",
            ShadowKind::RedundantSubsumedRule => "POL104",
            ShadowKind::RedundantDenyNoAllow => "POL105",
            ShadowKind::RedundantWithDefault => "POL106",
        }
    }

    pub fn to_legacy_audit_kind(self) -> Option<AuditFindingKind> {
        match self {
            ShadowKind::Unreachable => Some(AuditFindingKind::Unreachable),
            ShadowKind::ShadowedByExplicitDeny => Some(AuditFindingKind::ShadowedAllow),
            ShadowKind::ShadowedByEarlierRule => Some(AuditFindingKind::ShadowedRule),
            ShadowKind::RedundantDenyNoAllow => Some(AuditFindingKind::RedundantDeny),
            ShadowKind::RedundantSubsumedRule | ShadowKind::RedundantWithDefault => None,
        }
    }
}

/// Per-statement diagnostic produced by the incremental dead-rule detector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowedRuleDiagnostic {
    pub statement_index: usize,
    pub statement_id: String,
    pub effect: Effect,
    pub kind: ShadowKind,
    pub sarif_rule_id: String,
    pub shadowed_by: Vec<String>,
    pub attribution_truncated: bool,
    pub message: String,
}

/// Structured dead/shadowed/redundant rule analysis report for a single policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowReport {
    pub total_statements: usize,
    pub dead_count: usize,
    pub diagnostics: Vec<ShadowedRuleDiagnostic>,
}
