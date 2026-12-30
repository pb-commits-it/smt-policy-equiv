#![forbid(unsafe_code)]
//! Unified policy intermediate representation, multi-dialect frontends, and concrete oracle.

pub mod cidr_acl;
mod envoy_match;
pub mod envoy_rbac;
pub mod error;
pub mod eval;
pub mod iam;
mod iam_cond;
pub mod ir;
pub mod k8s_netpol;
pub mod k8s_rbac;
pub mod scp;

pub use error::ParseError;
pub use eval::eval_concrete;
pub use ir::{
    infer_context_kinds, validate_policy_unicode, validate_request_types, Atom, BoolExpr,
    CidrBlock, CidrTarget, ConcreteRequest, ConcreteTrace, ContextKind, ContextValue, Dialect,
    Effect, NumericCmp, PolicyIr, PolicySemantics, Statement, StringField, StringPattern,
};
pub use k8s_netpol::parse_k8s_netpol;
pub use k8s_rbac::parse_k8s_rbac;
pub use scp::{
    intersect_effective_policy, intersect_policies, intersect_scp_and_identity, parse_scp_policy,
};

pub fn parse_policy(dialect: Dialect, input: &str) -> Result<PolicyIr, ParseError> {
    match dialect {
        Dialect::Iam => iam::parse_iam_policy(input),
        Dialect::Envoy => envoy_rbac::parse_envoy_rbac(input),
        Dialect::Cidr => cidr_acl::parse_cidr_policy(input),
        Dialect::AwsScp => scp::parse_scp_policy(input),
        Dialect::K8sRbac => k8s_rbac::parse_k8s_rbac(input),
        Dialect::K8sNetworkPolicy => k8s_netpol::parse_k8s_netpol(input),
    }
}
