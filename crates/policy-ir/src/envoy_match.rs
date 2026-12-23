use std::net::IpAddr;

use serde::Deserialize;

use crate::error::{check_smt_unicode, ParseError};
use crate::ir::{Atom, BoolExpr, CidrBlock, CidrTarget, StringField, StringPattern};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawStringMatcher {
    pub(crate) exact: Option<String>,
    pub(crate) prefix: Option<String>,
    pub(crate) suffix: Option<String>,
    pub(crate) contains: Option<String>,
    pub(crate) safe_regex: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) ignore_case: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawHeaderMatcher {
    pub(crate) name: String,
    pub(crate) exact_match: Option<String>,
    pub(crate) prefix_match: Option<String>,
    pub(crate) suffix_match: Option<String>,
    pub(crate) contains_match: Option<String>,
    pub(crate) string_match: Option<RawStringMatcher>,
    pub(crate) present_match: Option<bool>,
    pub(crate) safe_regex_match: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) invert_match: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCidrRange {
    pub(crate) address_prefix: String,
    #[serde(default)]
    pub(crate) prefix_len: Option<u8>,
}

pub(crate) fn lower_string_matcher(
    matcher: &RawStringMatcher,
    field: StringField,
) -> Result<BoolExpr, ParseError> {
    if matcher.safe_regex.is_some() {
        return Err(ParseError::UnsupportedEnvoyMatcher(
            "safe_regex is not supported".to_string(),
        ));
    }
    let cs = !matcher.ignore_case;
    let count = usize::from(matcher.exact.is_some())
        + usize::from(matcher.prefix.is_some())
        + usize::from(matcher.suffix.is_some())
        + usize::from(matcher.contains.is_some());
    if count != 1 {
        return Err(ParseError::InvalidSchema(
            "StringMatcher must specify exactly one of exact, prefix, suffix, contains".to_string(),
        ));
    }
    let pattern = if let Some(ref v) = matcher.exact {
        check_smt_unicode(v)?;
        StringPattern::Exact {
            value: v.clone(),
            case_sensitive: cs,
        }
    } else if let Some(ref v) = matcher.prefix {
        check_smt_unicode(v)?;
        StringPattern::Prefix {
            value: v.clone(),
            case_sensitive: cs,
        }
    } else if let Some(ref v) = matcher.suffix {
        check_smt_unicode(v)?;
        StringPattern::Suffix {
            value: v.clone(),
            case_sensitive: cs,
        }
    } else if let Some(ref v) = matcher.contains {
        check_smt_unicode(v)?;
        StringPattern::Contains {
            value: v.clone(),
            case_sensitive: cs,
        }
    } else {
        unreachable!()
    };
    Ok(BoolExpr::Atom(Atom::StringMatch { field, pattern }))
}

pub(crate) fn lower_header_matcher(hm: &RawHeaderMatcher) -> Result<BoolExpr, ParseError> {
    if hm.safe_regex_match.is_some() {
        return Err(ParseError::UnsupportedEnvoyMatcher(
            "header safe_regex_match is not supported".to_string(),
        ));
    }
    check_smt_unicode(&hm.name)?;
    let lowered_name = hm.name.to_ascii_lowercase();
    let (field, ctx_key) = match lowered_name.as_str() {
        ":path" => (StringField::Resource, None),
        ":method" => (StringField::Action, None),
        other => {
            let k = format!("header:{other}");
            (StringField::Context(k.clone()), Some(k))
        }
    };

    let spec_count = usize::from(hm.exact_match.is_some())
        + usize::from(hm.prefix_match.is_some())
        + usize::from(hm.suffix_match.is_some())
        + usize::from(hm.contains_match.is_some())
        + usize::from(hm.string_match.is_some())
        + usize::from(hm.present_match.is_some());
    if spec_count > 1 {
        return Err(ParseError::InvalidSchema(format!(
            "HeaderMatcher `{}` must specify at most one match rule",
            hm.name
        )));
    }

    let base_expr = if let Some(want_present) = hm.present_match {
        match &ctx_key {
            Some(k) => {
                let p = BoolExpr::Atom(Atom::ContextPresent { key: k.clone() });
                if want_present {
                    p
                } else {
                    BoolExpr::negate(p)
                }
            }
            None => {
                if want_present {
                    BoolExpr::True
                } else {
                    BoolExpr::False
                }
            }
        }
    } else if spec_count == 0 {
        // Envoy HeaderMatcher with no matcher checks header presence.
        match &ctx_key {
            Some(k) => BoolExpr::Atom(Atom::ContextPresent { key: k.clone() }),
            None => BoolExpr::True,
        }
    } else {
        let match_expr = if let Some(ref sm) = hm.string_match {
            lower_string_matcher(sm, field)?
        } else if let Some(ref v) = hm.exact_match {
            check_smt_unicode(v)?;
            BoolExpr::Atom(Atom::StringMatch {
                field,
                pattern: StringPattern::Exact {
                    value: v.clone(),
                    case_sensitive: true,
                },
            })
        } else if let Some(ref v) = hm.prefix_match {
            check_smt_unicode(v)?;
            BoolExpr::Atom(Atom::StringMatch {
                field,
                pattern: StringPattern::Prefix {
                    value: v.clone(),
                    case_sensitive: true,
                },
            })
        } else if let Some(ref v) = hm.suffix_match {
            check_smt_unicode(v)?;
            BoolExpr::Atom(Atom::StringMatch {
                field,
                pattern: StringPattern::Suffix {
                    value: v.clone(),
                    case_sensitive: true,
                },
            })
        } else if let Some(ref v) = hm.contains_match {
            check_smt_unicode(v)?;
            BoolExpr::Atom(Atom::StringMatch {
                field,
                pattern: StringPattern::Contains {
                    value: v.clone(),
                    case_sensitive: true,
                },
            })
        } else {
            unreachable!()
        };
        match ctx_key {
            Some(k) => BoolExpr::and(vec![
                BoolExpr::Atom(Atom::ContextPresent { key: k }),
                match_expr,
            ]),
            None => match_expr,
        }
    };

    Ok(if hm.invert_match {
        BoolExpr::negate(base_expr)
    } else {
        base_expr
    })
}

pub(crate) fn lower_cidr_range(
    cr: &RawCidrRange,
    target: CidrTarget,
) -> Result<BoolExpr, ParseError> {
    let ip: IpAddr = cr.address_prefix.parse().map_err(|e| {
        ParseError::InvalidCidr(cr.address_prefix.clone(), format!("invalid IP: {e}"))
    })?;
    let prefix = cr.prefix_len.unwrap_or(match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    });
    let cidr = CidrBlock::from_parts(ip, prefix)?;
    Ok(BoolExpr::and(vec![
        BoolExpr::Atom(Atom::IpPresent {
            target: target.clone(),
        }),
        BoolExpr::Atom(Atom::IpInCidr { target, cidr }),
    ]))
}
