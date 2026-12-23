use std::collections::BTreeSet;

use policy_ir::{Atom, BoolExpr, PolicyIr, StringPattern};

/// Escape a Rust string into an SMT-LIB 2.6 quoted string literal (without outer quotes).
/// Backslash is emitted as `\u{5c}` so literal `\u...` text never collides with escapes.
pub fn escape_smt_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\"\""),
            '\\' => out.push_str("\\u{5c}"),
            '\x20'..='\x7e' => out.push(c),
            other => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{{{:x}}}", other as u32);
            }
        }
    }
    out
}

/// Emit an SMT-LIB 2.6 `RegLan` matching a literal string (with optional ASCII case folding).
pub fn emit_literal_re(s: &str, case_sensitive: bool) -> String {
    if s.is_empty() {
        return "(str.to_re \"\")".to_string();
    }
    if case_sensitive || !s.chars().any(|c| c.is_ascii_alphabetic()) {
        return format!("(str.to_re \"{}\")", escape_smt_string(s));
    }

    let mut parts: Vec<String> = Vec::new();
    let mut lit_buf = String::new();
    for c in s.chars() {
        if c.is_ascii_alphabetic() {
            if !lit_buf.is_empty() {
                parts.push(format!("(str.to_re \"{}\")", escape_smt_string(&lit_buf)));
                lit_buf.clear();
            }
            let lo = c.to_ascii_lowercase();
            let hi = c.to_ascii_uppercase();
            parts.push(format!(
                "(re.union (str.to_re \"{lo}\") (str.to_re \"{hi}\"))"
            ));
        } else {
            lit_buf.push(c);
        }
    }
    if !lit_buf.is_empty() {
        parts.push(format!("(str.to_re \"{}\")", escape_smt_string(&lit_buf)));
    }
    join_re_concat(parts)
}

/// Compile an IAM-style wildcard glob (`*` = 0+ chars, `?` = 1 char) into an SMT-LIB 2.6 `RegLan`.
pub fn emit_glob_re(pattern: &str, case_sensitive: bool) -> String {
    if pattern.is_empty() {
        return "(str.to_re \"\")".to_string();
    }
    let mut parts: Vec<String> = Vec::new();
    let mut lit_buf = String::new();
    let mut prev_star = false;

    for c in pattern.chars() {
        match c {
            '*' => {
                if !lit_buf.is_empty() {
                    parts.push(emit_literal_re(&lit_buf, case_sensitive));
                    lit_buf.clear();
                }
                if !prev_star {
                    parts.push("(re.* re.allchar)".to_string());
                    prev_star = true;
                }
            }
            '?' => {
                prev_star = false;
                if !lit_buf.is_empty() {
                    parts.push(emit_literal_re(&lit_buf, case_sensitive));
                    lit_buf.clear();
                }
                parts.push("re.allchar".to_string());
            }
            other => {
                prev_star = false;
                lit_buf.push(other);
            }
        }
    }
    if !lit_buf.is_empty() {
        parts.push(emit_literal_re(&lit_buf, case_sensitive));
    }
    join_re_concat(parts)
}

/// Emit an SMT-LIB 2.6 `RegLan` expression matching `pattern` (without `str.in_re` wrapper).
pub fn emit_pattern_re(pattern: &StringPattern) -> String {
    match pattern {
        StringPattern::Exact {
            value,
            case_sensitive,
        } => emit_literal_re(value, *case_sensitive),
        StringPattern::Glob {
            pattern,
            case_sensitive,
        } => {
            if !pattern.is_empty() && pattern.chars().all(|c| c == '*') {
                "(re.* re.allchar)".to_string()
            } else {
                emit_glob_re(pattern, *case_sensitive)
            }
        }
        StringPattern::Prefix { value, .. } if value.is_empty() => "(re.* re.allchar)".to_string(),
        StringPattern::Prefix {
            value,
            case_sensitive,
        } => join_re_concat(vec![
            emit_literal_re(value, *case_sensitive),
            "(re.* re.allchar)".to_string(),
        ]),
        StringPattern::Suffix { value, .. } if value.is_empty() => "(re.* re.allchar)".to_string(),
        StringPattern::Suffix {
            value,
            case_sensitive,
        } => join_re_concat(vec![
            "(re.* re.allchar)".to_string(),
            emit_literal_re(value, *case_sensitive),
        ]),
        StringPattern::Contains { value, .. } if value.is_empty() => {
            "(re.* re.allchar)".to_string()
        }
        StringPattern::Contains {
            value,
            case_sensitive,
        } => join_re_concat(vec![
            "(re.* re.allchar)".to_string(),
            emit_literal_re(value, *case_sensitive),
            "(re.* re.allchar)".to_string(),
        ]),
    }
}

/// Emit an SMT-LIB 2.6 Boolean constraint matching `var` against `pattern`.
pub fn emit_pattern_constraint(var: &str, pattern: &StringPattern) -> String {
    match pattern {
        StringPattern::Exact {
            value,
            case_sensitive: true,
        } => format!("(= {var} \"{}\")", escape_smt_string(value)),
        StringPattern::Exact {
            value,
            case_sensitive: false,
        } => format!("(str.in_re {var} {})", emit_literal_re(value, false)),
        StringPattern::Glob {
            pattern,
            case_sensitive,
        } => {
            if !pattern.is_empty() && pattern.chars().all(|c| c == '*') {
                "true".to_string()
            } else if *case_sensitive && !pattern.contains('*') && !pattern.contains('?') {
                format!("(= {var} \"{}\")", escape_smt_string(pattern))
            } else {
                format!(
                    "(str.in_re {var} {})",
                    emit_glob_re(pattern, *case_sensitive)
                )
            }
        }
        StringPattern::Prefix {
            value,
            case_sensitive,
        } if value.is_empty() => {
            let _ = case_sensitive;
            "true".to_string()
        }
        StringPattern::Prefix {
            value,
            case_sensitive,
        } => {
            let re = join_re_concat(vec![
                emit_literal_re(value, *case_sensitive),
                "(re.* re.allchar)".to_string(),
            ]);
            format!("(str.in_re {var} {re})")
        }
        StringPattern::Suffix { value, .. } if value.is_empty() => "true".to_string(),
        StringPattern::Suffix {
            value,
            case_sensitive,
        } => {
            let re = join_re_concat(vec![
                "(re.* re.allchar)".to_string(),
                emit_literal_re(value, *case_sensitive),
            ]);
            format!("(str.in_re {var} {re})")
        }
        StringPattern::Contains { value, .. } if value.is_empty() => "true".to_string(),
        StringPattern::Contains {
            value,
            case_sensitive,
        } => {
            let re = join_re_concat(vec![
                "(re.* re.allchar)".to_string(),
                emit_literal_re(value, *case_sensitive),
                "(re.* re.allchar)".to_string(),
            ]);
            format!("(str.in_re {var} {re})")
        }
    }
}

/// Build an equisatisfiable printable-ASCII string domain regex for a set of policies.
pub fn build_string_domain_re<'a, I>(policies: I) -> String
where
    I: IntoIterator<Item = &'a PolicyIr>,
{
    let mut used_printable = BTreeSet::new();
    let mut extra_chars = BTreeSet::new();
    for policy in policies {
        for stmt in &policy.statements {
            collect_pattern_chars(&stmt.expr, &mut used_printable, &mut extra_chars);
        }
    }
    if used_printable.len() >= 95 {
        if let Some(fresh) = (0x00A1u32..=0x2FFFFu32)
            .filter_map(char::from_u32)
            .find(|c| !extra_chars.contains(c))
        {
            extra_chars.insert(fresh);
        }
    }
    let ascii_range = "(re.range \" \" \"~\")".to_string();
    if extra_chars.is_empty() {
        return format!("(re.* {ascii_range})");
    }
    let mut alts = Vec::with_capacity(extra_chars.len() + 1);
    alts.push(ascii_range);
    for ch in extra_chars {
        let s = ch.to_string();
        alts.push(format!("(str.to_re \"{}\")", escape_smt_string(&s)));
    }
    format!("(re.* (re.union {}))", alts.join(" "))
}

fn collect_pattern_chars(
    expr: &BoolExpr,
    used_printable: &mut BTreeSet<char>,
    extra: &mut BTreeSet<char>,
) {
    match expr {
        BoolExpr::True | BoolExpr::False => {}
        BoolExpr::Not(inner) => collect_pattern_chars(inner, used_printable, extra),
        BoolExpr::And(xs) | BoolExpr::Or(xs) => {
            for x in xs {
                collect_pattern_chars(x, used_printable, extra);
            }
        }
        BoolExpr::Atom(Atom::StringMatch { pattern, .. }) => {
            let (text, cs, is_glob) = match pattern {
                StringPattern::Exact {
                    value,
                    case_sensitive,
                }
                | StringPattern::Prefix {
                    value,
                    case_sensitive,
                }
                | StringPattern::Suffix {
                    value,
                    case_sensitive,
                }
                | StringPattern::Contains {
                    value,
                    case_sensitive,
                } => (value.as_str(), *case_sensitive, false),
                StringPattern::Glob {
                    pattern,
                    case_sensitive,
                } => (pattern.as_str(), *case_sensitive, true),
            };
            for c in text.chars() {
                if is_glob && (c == '*' || c == '?') {
                    continue;
                }
                if ('\x20'..='\x7e').contains(&c) {
                    used_printable.insert(c);
                    if !cs && c.is_ascii_alphabetic() {
                        used_printable.insert(c.to_ascii_lowercase());
                        used_printable.insert(c.to_ascii_uppercase());
                    }
                } else {
                    extra.insert(c);
                }
            }
        }
        BoolExpr::Atom(_) => {}
    }
}

fn join_re_concat(mut parts: Vec<String>) -> String {
    match parts.len() {
        0 => "(str.to_re \"\")".to_string(),
        1 => parts.pop().expect("single part"),
        _ => format!("(re.++ {})", parts.join(" ")),
    }
}
