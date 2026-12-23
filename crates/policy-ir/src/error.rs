use thiserror::Error;

/// Hard parser safety limits to bound memory and solver complexity on untrusted policies.
pub const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STATEMENTS: usize = 4096;
pub const MAX_GLOB_LEN: usize = 4096;
pub const MAX_GLOB_WILDCARDS: usize = 64;
pub const MAX_RULE_DEPTH: usize = 64;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ParseError {
    #[error("input exceeds maximum allowed size of {MAX_INPUT_BYTES} bytes")]
    InputTooLarge,

    #[error("JSON parse error: {0}")]
    Json(String),

    #[error("policy exceeds maximum statement limit ({MAX_STATEMENTS})")]
    TooManyStatements,

    #[error("rule nesting depth exceeds limit ({MAX_RULE_DEPTH})")]
    MaxDepthExceeded,

    #[error("invalid policy schema: {0}")]
    InvalidSchema(String),

    #[error("unsupported condition operator: {0}")]
    UnsupportedConditionOperator(String),

    #[error("unsupported IAM policy variable interpolation in `{0}`")]
    UnsupportedPolicyVariable(String),

    #[error("unsupported Envoy matcher: {0}")]
    UnsupportedEnvoyMatcher(String),

    #[error("invalid CIDR block `{0}`: {1}")]
    InvalidCidr(String, String),

    #[error("invalid glob pattern: {0}")]
    InvalidGlob(String),

    #[error("unsupported Unicode scalar U+{0:04X} (SMT-LIB 2.6 strings support U+0000..=U+2FFFF)")]
    UnsupportedUnicodeScalar(u32),

    #[error("conflicting context key types for `{key}`: {first} vs {second}")]
    ContextTypeMismatch {
        key: String,
        first: String,
        second: String,
    },
}

pub fn check_input_size(input: &str) -> Result<(), ParseError> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(ParseError::InputTooLarge);
    }
    Ok(())
}

pub const MAX_SMT_UNICODE_SCALAR: u32 = 0x2FFFF;

pub fn check_smt_unicode(s: &str) -> Result<(), ParseError> {
    for c in s.chars() {
        let cp = c as u32;
        if cp > MAX_SMT_UNICODE_SCALAR {
            return Err(ParseError::UnsupportedUnicodeScalar(cp));
        }
    }
    Ok(())
}

pub fn check_glob_bounds(pattern: &str) -> Result<(), ParseError> {
    check_smt_unicode(pattern)?;
    if pattern.len() > MAX_GLOB_LEN {
        return Err(ParseError::InvalidGlob(format!(
            "pattern length {} exceeds limit {MAX_GLOB_LEN}",
            pattern.len()
        )));
    }
    let wildcards = pattern.chars().filter(|&c| c == '*' || c == '?').count();
    if wildcards > MAX_GLOB_WILDCARDS {
        return Err(ParseError::InvalidGlob(format!(
            "wildcard count {wildcards} exceeds limit {MAX_GLOB_WILDCARDS}"
        )));
    }
    Ok(())
}
