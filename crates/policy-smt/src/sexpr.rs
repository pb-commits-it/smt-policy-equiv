use std::collections::BTreeMap;
use std::io::BufRead;

use crate::error::SmtError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SExpr {
    Atom(String),
    Str(String),
    List(Vec<SExpr>),
}

/// Read one complete balanced S-expression from a Z3 stdout stream.
pub fn read_sexpr<R: BufRead>(reader: &mut R) -> Result<SExpr, SmtError> {
    let mut buf = String::new();
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut started = false;
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(SmtError::SolverProtocol(
                "unexpected EOF from Z3 stdout".to_string(),
            ));
        }
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if in_string {
                buf.push(c);
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        buf.push(chars.next().expect("peeked quote"));
                    } else {
                        in_string = false;
                    }
                }
                continue;
            }
            if c == ';' {
                break;
            }
            if !started && c.is_whitespace() {
                continue;
            }
            started = true;
            buf.push(c);
            match c {
                '"' => in_string = true,
                '(' => depth += 1,
                ')' => depth -= 1,
                _ => {}
            }
        }
        if started && !in_string && depth <= 0 {
            break;
        }
        if started && !in_string {
            buf.push('\n');
        }
    }

    let mut parser = Parser::new(&buf);
    let expr = parser.parse_one()?;
    if let SExpr::List(ref items) = expr {
        if matches!(items.first(), Some(SExpr::Atom(a)) if a == "error") {
            let msg = match items.get(1) {
                Some(SExpr::Str(s)) => s.clone(),
                other => format!("{other:?}"),
            };
            return Err(SmtError::SolverProtocol(format!("Z3 error: {msg}")));
        }
    }
    Ok(expr)
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    _raw: &'a str,
}

impl<'a> Parser<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            chars: raw.chars().collect(),
            pos: 0,
            _raw: raw,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }

    fn parse_one(&mut self) -> Result<SExpr, SmtError> {
        self.skip_ws();
        if self.pos >= self.chars.len() {
            return Err(SmtError::SolverProtocol("empty S-expression".to_string()));
        }
        match self.chars[self.pos] {
            '(' => {
                self.pos += 1;
                let mut list = Vec::new();
                loop {
                    self.skip_ws();
                    if self.pos >= self.chars.len() {
                        return Err(SmtError::SolverProtocol("unclosed `(`".to_string()));
                    }
                    if self.chars[self.pos] == ')' {
                        self.pos += 1;
                        return Ok(SExpr::List(list));
                    }
                    list.push(self.parse_one()?);
                }
            }
            '"' => Ok(SExpr::Str(self.parse_string()?)),
            _ => {
                let start = self.pos;
                while self.pos < self.chars.len()
                    && !self.chars[self.pos].is_whitespace()
                    && self.chars[self.pos] != '('
                    && self.chars[self.pos] != ')'
                {
                    self.pos += 1;
                }
                Ok(SExpr::Atom(self.chars[start..self.pos].iter().collect()))
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, SmtError> {
        self.pos += 1; // opening quote
        let mut raw = String::new();
        while self.pos < self.chars.len() {
            let c = self.chars[self.pos];
            self.pos += 1;
            if c == '"' {
                if self.pos < self.chars.len() && self.chars[self.pos] == '"' {
                    self.pos += 1;
                    raw.push('"');
                } else {
                    return decode_smt_escapes(&raw);
                }
            } else {
                raw.push(c);
            }
        }
        Err(SmtError::SolverProtocol(
            "unterminated SMT string".to_string(),
        ))
    }
}

pub fn decode_smt_escapes(raw: &str) -> Result<String, SmtError> {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == 'u' {
            if i + 2 < chars.len() && chars[i + 2] == '{' {
                if let Some(rel_end) = chars[i + 3..].iter().position(|&c| c == '}') {
                    let hex: String = chars[i + 3..i + 3 + rel_end].iter().collect();
                    if !hex.is_empty()
                        && hex.len() <= 6
                        && hex.chars().all(|c| c.is_ascii_hexdigit())
                    {
                        let cp = u32::from_str_radix(&hex, 16).map_err(|e| {
                            SmtError::SolverProtocol(format!("invalid unicode escape: {e}"))
                        })?;
                        let ch = char::from_u32(cp).ok_or_else(|| {
                            SmtError::SolverProtocol(format!("invalid scalar value 0x{hex}"))
                        })?;
                        out.push(ch);
                        i += 4 + rel_end;
                        continue;
                    }
                }
            } else if i + 6 <= chars.len()
                && chars[i + 2..i + 6].iter().all(|c| c.is_ascii_hexdigit())
            {
                let hex: String = chars[i + 2..i + 6].iter().collect();
                let cp = u32::from_str_radix(&hex, 16).map_err(|e| {
                    SmtError::SolverProtocol(format!("invalid \\uXXXX escape: {e}"))
                })?;
                if let Some(ch) = char::from_u32(cp) {
                    out.push(ch);
                    i += 6;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    Ok(out)
}

pub fn extract_value_bindings(expr: &SExpr) -> Result<BTreeMap<String, SExpr>, SmtError> {
    let items = match expr {
        SExpr::List(xs) => xs,
        other => {
            return Err(SmtError::SolverProtocol(format!(
                "expected get-value list, got {other:?}"
            )))
        }
    };
    let mut map = BTreeMap::new();
    for pair in items {
        if let SExpr::List(p) = pair {
            if p.len() == 2 {
                if let SExpr::Atom(ref name) = p[0] {
                    map.insert(name.clone(), p[1].clone());
                    continue;
                }
            }
        }
        return Err(SmtError::SolverProtocol(format!(
            "malformed get-value binding: {pair:?}"
        )));
    }
    Ok(map)
}

pub fn decode_bool(expr: &SExpr) -> Result<bool, SmtError> {
    match expr {
        SExpr::Atom(a) if a == "true" => Ok(true),
        SExpr::Atom(a) if a == "false" => Ok(false),
        other => Err(SmtError::SolverProtocol(format!(
            "expected Bool, got {other:?}"
        ))),
    }
}

pub fn decode_string(expr: &SExpr) -> Result<String, SmtError> {
    match expr {
        SExpr::Str(s) => Ok(s.clone()),
        other => Err(SmtError::SolverProtocol(format!(
            "expected String, got {other:?}"
        ))),
    }
}

pub fn decode_bv128(expr: &SExpr) -> Result<u128, SmtError> {
    match expr {
        SExpr::Atom(a) if a.starts_with("#x") => u128::from_str_radix(&a[2..], 16)
            .map_err(|e| SmtError::SolverProtocol(format!("bad hex BV `{a}`: {e}"))),
        SExpr::Atom(a) if a.starts_with("#b") => u128::from_str_radix(&a[2..], 2)
            .map_err(|e| SmtError::SolverProtocol(format!("bad bin BV `{a}`: {e}"))),
        SExpr::List(xs) if xs.len() == 3 => {
            if let (SExpr::Atom(u), SExpr::Atom(bv)) = (&xs[0], &xs[1]) {
                if u == "_" && bv.starts_with("bv") {
                    return bv[2..]
                        .parse::<u128>()
                        .map_err(|e| SmtError::SolverProtocol(format!("bad dec BV `{bv}`: {e}")));
                }
            }
            Err(SmtError::SolverProtocol(format!(
                "expected BV, got {expr:?}"
            )))
        }
        other => Err(SmtError::SolverProtocol(format!(
            "expected BV, got {other:?}"
        ))),
    }
}

pub fn decode_i64(expr: &SExpr) -> Result<i64, SmtError> {
    match expr {
        SExpr::Atom(a) => a
            .parse::<i64>()
            .map_err(|e| SmtError::SolverProtocol(format!("bad Int `{a}`: {e}"))),
        SExpr::List(xs) if xs.len() == 2 => {
            if let (SExpr::Atom(op), SExpr::Atom(mag)) = (&xs[0], &xs[1]) {
                if op == "-" {
                    let abs = mag.parse::<u64>().map_err(|e| {
                        SmtError::SolverProtocol(format!("bad neg Int `{mag}`: {e}"))
                    })?;
                    if abs == (i64::MAX as u64) + 1 {
                        return Ok(i64::MIN);
                    }
                    let pos = i64::try_from(abs).map_err(|_| {
                        SmtError::SolverProtocol(format!("Int out of i64 range: -{abs}"))
                    })?;
                    return Ok(-pos);
                }
            }
            Err(SmtError::SolverProtocol(format!(
                "expected Int, got {expr:?}"
            )))
        }
        other => Err(SmtError::SolverProtocol(format!(
            "expected Int, got {other:?}"
        ))),
    }
}
