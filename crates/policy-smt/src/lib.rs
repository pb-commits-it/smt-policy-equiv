#![forbid(unsafe_code)]
//! Decidable SMT-LIB 2.6 compiler (`QF_BV` + `QF_SLIA` `RegLan`) and Z3 policy prover.

pub mod cegar;
pub mod cidr_bv;
pub mod error;
pub mod fast_prop;
pub mod glob_re;
pub mod lower;
pub mod lower_ctx;
pub mod model_decode;
pub mod reglan_oracle;
pub mod sarif;
pub mod sexpr;
pub mod shadow;
pub mod solver;
pub mod trie_re;
pub mod types;
pub mod witness;
pub mod z3_proc;

pub use error::SmtError;
pub use lower::{emit_diff_smtlib2, emit_subsumes_smtlib2, CompiledPair, CompiledSingle};
pub use sarif::{audit_to_sarif, diff_classify_to_sarif, diff_to_sarif, shadow_report_to_sarif};
pub use solver::{
    audit_policy, check_subsumes, detect_shadowed_rules, diff_classify, diff_policies, Z3Solver,
};
pub use types::{
    AuditFinding, AuditFindingKind, Counterexample, DeltaClassification, DiffClassificationReport,
    DiffVerdict, MinimalWitness, ShadowKind, ShadowReport, ShadowedRuleDiagnostic, SubsumesVerdict,
};
