use crate::ir::{
    Atom, BoolExpr, CidrTarget, ConcreteRequest, ConcreteTrace, ContextValue, Effect, NumericCmp,
    PolicyIr, PolicySemantics, StringField, StringPattern,
};

/// Independent, zero-SMT concrete reference evaluator for `PolicyIr`.
pub fn eval_concrete(policy: &PolicyIr, req: &ConcreteRequest) -> ConcreteTrace {
    match policy.semantics {
        PolicySemantics::ExplicitDenyOverrides => eval_explicit_deny(policy, req),
        PolicySemantics::FirstMatch { default_allow } => {
            eval_first_match(policy, req, default_allow)
        }
    }
}

fn eval_explicit_deny(policy: &PolicyIr, req: &ConcreteRequest) -> ConcreteTrace {
    let mut matched_allows = Vec::new();
    let mut matched_denies = Vec::new();

    for stmt in &policy.statements {
        if eval_expr(&stmt.expr, req) {
            match stmt.effect {
                Effect::Allow => matched_allows.push(stmt.id.clone()),
                Effect::Deny => matched_denies.push(stmt.id.clone()),
            }
        }
    }

    let (allowed, reason) = if !matched_denies.is_empty() {
        (
            false,
            format!("explicit deny by [{}]", matched_denies.join(", ")),
        )
    } else if !matched_allows.is_empty() {
        (true, format!("allowed by [{}]", matched_allows.join(", ")))
    } else {
        (false, "implicit default deny".to_string())
    };

    ConcreteTrace {
        allowed,
        matched_allows,
        matched_denies,
        reason,
    }
}

fn eval_first_match(
    policy: &PolicyIr,
    req: &ConcreteRequest,
    default_allow: bool,
) -> ConcreteTrace {
    for stmt in &policy.statements {
        if eval_expr(&stmt.expr, req) {
            return match stmt.effect {
                Effect::Allow => ConcreteTrace {
                    allowed: true,
                    matched_allows: vec![stmt.id.clone()],
                    matched_denies: Vec::new(),
                    reason: format!("first-match allow by [{}]", stmt.id),
                },
                Effect::Deny => ConcreteTrace {
                    allowed: false,
                    matched_allows: Vec::new(),
                    matched_denies: vec![stmt.id.clone()],
                    reason: format!("first-match deny by [{}]", stmt.id),
                },
            };
        }
    }

    ConcreteTrace {
        allowed: default_allow,
        matched_allows: Vec::new(),
        matched_denies: Vec::new(),
        reason: if default_allow {
            "default allow (no rule matched)".to_string()
        } else {
            "default deny (no rule matched)".to_string()
        },
    }
}

pub fn eval_expr(expr: &BoolExpr, req: &ConcreteRequest) -> bool {
    match expr {
        BoolExpr::True => true,
        BoolExpr::False => false,
        BoolExpr::Not(inner) => !eval_expr(inner, req),
        BoolExpr::And(xs) => xs.iter().all(|x| eval_expr(x, req)),
        BoolExpr::Or(xs) => xs.iter().any(|x| eval_expr(x, req)),
        BoolExpr::Atom(atom) => eval_atom(atom, req),
    }
}

pub fn eval_atom(atom: &Atom, req: &ConcreteRequest) -> bool {
    match atom {
        Atom::StringMatch { field, pattern } => match resolve_string_field(field, req) {
            Some(val) => match_string_pattern(pattern, val),
            None => false,
        },
        Atom::IpPresent { target } => resolve_ip_target(target, req).is_some(),
        Atom::IpInCidr { target, cidr } => match resolve_ip_target(target, req) {
            Some(ip) => cidr.contains_ip(ip),
            None => false,
        },
        Atom::PortRange { min, max } => req.dst_port >= *min && req.dst_port <= *max,
        Atom::ProtoEq { proto } => req.proto == *proto,
        Atom::ContextPresent { key } => req.context.contains_key(key),
        Atom::BoolContextEq { key, expected } => {
            matches!(req.context.get(key), Some(ContextValue::Bool(b)) if b == expected)
        }
        Atom::IntContextCmp { key, cmp, rhs } => match req.context.get(key) {
            Some(ContextValue::Int(lhs)) => match cmp {
                NumericCmp::Eq => lhs == rhs,
                NumericCmp::Ne => lhs != rhs,
                NumericCmp::Lt => lhs < rhs,
                NumericCmp::Le => lhs <= rhs,
                NumericCmp::Gt => lhs > rhs,
                NumericCmp::Ge => lhs >= rhs,
            },
            _ => false,
        },
    }
}

fn resolve_string_field<'a>(field: &StringField, req: &'a ConcreteRequest) -> Option<&'a str> {
    match field {
        StringField::Principal => Some(req.principal.as_str()),
        StringField::Action => Some(req.action.as_str()),
        StringField::Resource => Some(req.resource.as_str()),
        StringField::Context(key) => match req.context.get(key) {
            Some(ContextValue::String(s)) => Some(s.as_str()),
            _ => None,
        },
    }
}

fn resolve_ip_target(target: &CidrTarget, req: &ConcreteRequest) -> Option<std::net::IpAddr> {
    match target {
        CidrTarget::SourceIp => req.source_ip,
        CidrTarget::ContextIp(key) => match req.context.get(key) {
            Some(ContextValue::Ip(ip)) => Some(*ip),
            Some(ContextValue::String(s)) => s.parse().ok(),
            _ => None,
        },
    }
}

pub fn match_string_pattern(pattern: &StringPattern, text: &str) -> bool {
    match pattern {
        StringPattern::Exact {
            value,
            case_sensitive,
        } => {
            if *case_sensitive {
                text == value
            } else {
                text.eq_ignore_ascii_case(value)
            }
        }
        StringPattern::Glob {
            pattern,
            case_sensitive,
        } => glob_matches(pattern, text, *case_sensitive),
        StringPattern::Prefix {
            value,
            case_sensitive,
        } => {
            if *case_sensitive {
                text.starts_with(value.as_str())
            } else {
                let p: Vec<char> = value.chars().collect();
                let t: Vec<char> = text.chars().collect();
                t.len() >= p.len()
                    && p.iter()
                        .zip(t.iter())
                        .all(|(&a, &b)| chars_equal(a, b, false))
            }
        }
        StringPattern::Suffix {
            value,
            case_sensitive,
        } => {
            if *case_sensitive {
                text.ends_with(value.as_str())
            } else {
                let p: Vec<char> = value.chars().collect();
                let t: Vec<char> = text.chars().collect();
                t.len() >= p.len()
                    && p.iter()
                        .rev()
                        .zip(t.iter().rev())
                        .all(|(&a, &b)| chars_equal(a, b, false))
            }
        }
        StringPattern::Contains {
            value,
            case_sensitive,
        } => {
            if *case_sensitive {
                text.contains(value.as_str())
            } else if value.is_empty() {
                true
            } else {
                let p: Vec<char> = value.chars().collect();
                let t: Vec<char> = text.chars().collect();
                t.windows(p.len()).any(|w| {
                    w.iter()
                        .zip(p.iter())
                        .all(|(&a, &b)| chars_equal(a, b, false))
                })
            }
        }
    }
}

#[inline]
fn chars_equal(a: char, b: char, case_sensitive: bool) -> bool {
    if case_sensitive {
        a == b
    } else {
        a.eq_ignore_ascii_case(&b)
    }
}

/// Iterative O(|pattern| * |text|) non-backtracking wildcard matcher (`*` = 0+ chars, `?` = 1 char).
pub fn glob_matches(pattern: &str, text: &str, case_sensitive: bool) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len()
            && (p[pi] == '?' || (p[pi] != '*' && chars_equal(p[pi], t[ti], case_sensitive)))
        {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
