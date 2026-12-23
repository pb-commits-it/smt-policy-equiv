use thiserror::Error;

#[derive(Debug, Error)]
pub enum SmtError {
    #[error("policy parse error: {0}")]
    Parse(#[from] policy_ir::ParseError),

    #[error("Z3 solver binary not found (tried Z3_BIN, .toolchain/bin/z3, PATH): {0}")]
    SolverNotFound(String),

    #[error("Z3 solver timed out after {0} ms")]
    SolverTimeout(u64),

    #[error("Z3 solver protocol error: {0}")]
    SolverProtocol(String),

    #[error("Z3 returned unknown: {0}")]
    SolverUnknown(String),

    #[error("Z3 I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("internal soundness check failed: Z3 counterexample disagreed with concrete evaluator ({0})")]
    InternalSoundnessError(String),
}
