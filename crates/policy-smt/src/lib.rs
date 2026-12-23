#![forbid(unsafe_code)]
//! Decidable SMT-LIB 2.6 compiler (`QF_BV` + `QF_SLIA` `RegLan`) for `PolicyIr`.

pub mod cidr_bv;
pub mod error;
pub mod glob_re;
pub mod lower;
pub mod lower_ctx;
pub mod trie_re;

pub use error::SmtError;
pub use lower::{emit_diff_smtlib2, emit_subsumes_smtlib2, CompiledPair, CompiledSingle};
