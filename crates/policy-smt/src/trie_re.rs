use std::collections::BTreeMap;

use policy_ir::StringPattern;

use crate::glob_re::escape_smt_string;

/// Extract `(literal_prefix, trailing_star)` for case-sensitive exact/prefix patterns
/// eligible for compressed prefix-trie `re.union` coalescing.
pub fn extract_prefix_pattern(pattern: &StringPattern) -> Option<(&str, bool)> {
    match pattern {
        StringPattern::Exact {
            value,
            case_sensitive: true,
        } => Some((value.as_str(), false)),
        StringPattern::Prefix {
            value,
            case_sensitive: true,
        } => Some((value.as_str(), true)),
        StringPattern::Glob {
            pattern,
            case_sensitive: true,
        } => {
            if pattern.contains('?') {
                return None;
            }
            match pattern.find('*') {
                None => Some((pattern.as_str(), false)),
                Some(idx) if pattern[idx..].chars().all(|c| c == '*') => {
                    Some((&pattern[..idx], true))
                }
                Some(_) => None,
            }
        }
        _ => None,
    }
}

/// Compressed character prefix trie emitting a factored SMT-LIB 2.6 `re.union`.
#[derive(Default)]
pub struct PrefixTrie {
    exact_end: bool,
    star_end: bool,
    children: BTreeMap<char, PrefixTrie>,
}

impl PrefixTrie {
    pub fn insert(&mut self, prefix: &str, trailing_star: bool) {
        let mut node = self;
        for c in prefix.chars() {
            if node.star_end {
                return;
            }
            node = node.children.entry(c).or_default();
        }
        if trailing_star {
            node.star_end = true;
            node.exact_end = false;
            node.children.clear();
        } else if !node.star_end {
            node.exact_end = true;
        }
    }

    pub fn emit_re(&self) -> String {
        if self.star_end {
            return "(re.* re.allchar)".to_string();
        }
        let mut alts = Vec::new();
        if self.exact_end {
            alts.push("(str.to_re \"\")".to_string());
        }
        for (&ch, child) in &self.children {
            let mut chain = String::new();
            chain.push(ch);
            let mut cur = child;
            while !cur.exact_end && !cur.star_end && cur.children.len() == 1 {
                let (&next_ch, next_node) = cur.children.iter().next().expect("single child");
                chain.push(next_ch);
                cur = next_node;
            }
            let head = format!("(str.to_re \"{}\")", escape_smt_string(&chain));
            let tail = cur.emit_re();
            if tail == "(str.to_re \"\")" {
                alts.push(head);
            } else {
                alts.push(format!("(re.++ {head} {tail})"));
            }
        }
        match alts.len() {
            0 => "re.none".to_string(),
            1 => alts.pop().expect("single alt"),
            _ => format!("(re.union {})", alts.join(" ")),
        }
    }
}
