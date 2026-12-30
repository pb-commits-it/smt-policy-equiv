//! Thin CLI facade delegating all SARIF 2.1.0 report generation to `policy_smt::sarif`.

pub use policy_smt::sarif::{
    audit_to_sarif, diff_classify_to_sarif, diff_to_sarif, shadow_report_to_sarif,
};
