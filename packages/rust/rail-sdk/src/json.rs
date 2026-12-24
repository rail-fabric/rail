// SPDX-FileCopyrightText: 2026 Rail Contributors
// SPDX-License-Identifier: Apache-2.0

//! Strict JSON subset parser and canonical encoder (SPEC-006 §3.6).
//!
//! Canonical form: object keys sorted by UTF-16 code unit order, no
//! whitespace, integers only, standard JSON string escaping, arrays in order,
//! nesting depth bound 16.

use crate::SdkError;

/// Maximum container nesting depth accepted by the parser and encoder.
pub const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    UInt(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

fn err(detail: &'static str) -> SdkError {
    SdkError::new("INVALID_ARGUMENT", detail)
}

/// Returns the JSON-escaped quoted form of `s` (matching JSON.stringify for
/// strings without lone surrogates).
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Encodes a value in canonical JSON form. Returns `INVALID_ARGUMENT` when a
/// container exceeds depth 16.
pub fn canonical_json(value: &JsonValue) -> Result<String, SdkError> {
    encode(value, 1)
}

fn encode(value: &JsonValue, depth: usize) -> Result<String, SdkError> {
    match value {
        JsonValue::Null => Ok("null".to_string()),
        JsonValue::Bool(true) => Ok("true".to_string()),
        JsonValue::Bool(false) => Ok("false".to_string()),
        JsonValue::Int(i) => Ok(i.to_string()),
        JsonValue::UInt(u) => Ok(u.to_string()),
        JsonValue::Str(s) => Ok(json_string(s)),
        JsonValue::Array(items) => {
            if depth > MAX_DEPTH {
                return Err(err("nesting depth exceeds 16"));
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(encode(item, depth + 1)?);
            }
            Ok(format!("[{}]", parts.join(",")))
        }
        JsonValue::Object(entries) => {
            if depth > MAX_DEPTH {
                return Err(err("nesting depth exceeds 16"));
            }
            let mut sorted: Vec<&(String, JsonValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
            let mut parts = Vec::with_capacity(sorted.len());
            for (key, val) in sorted {
                parts.push(format!("{}:{}", json_string(key), encode(val, depth + 1)?));
            }
            Ok(format!("{{{}}}", parts.join(",")))
        }
    }
}

fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Strictly parses JSON into a `JsonValue`. Floats, exponents, duplicate
/// object keys, trailing data, raw control characters, and depth > 16 are
/// rejected.
pub fn parse_json(src: &str) -> Result<JsonValue, SdkError> {
    let mut p = Parser {
        b: src.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let v = p.value(1)?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err(err("trailing data after JSON value"));
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, SdkError> {
        match self.peek() {
            None => Err(err("unexpected end of JSON")),
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'"') => Ok(JsonValue::Str(self.string()?)),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(_) => Err(err("unexpected JSON token")),
        }
    }

    fn literal(&mut self, lit: &[u8]) -> Result<(), SdkError> {
        if self.b.len() - self.pos < lit.len() || &self.b[self.pos..self.pos + lit.len()] != lit {
            return Err(err("invalid JSON literal"));
        }
        self.pos += lit.len();
        Ok(())
    }

    fn array(&mut self, depth: usize) -> Result<JsonValue, SdkError> {
        if depth > MAX_DEPTH {
            return Err(err("nesting depth exceeds 16"));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(err("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<JsonValue, SdkError> {
        if depth > MAX_DEPTH {
            return Err(err("nesting depth exceeds 16"));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(err("expected string key in JSON object"));
            }
            let key = self.string()?;
            if entries.iter().any(|(k, _)| *k == key) {
                return Err(err("duplicate JSON object key"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(err("expected ':' in JSON object"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.value(depth + 1)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(err("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn number(&mut self) -> Result<JsonValue, SdkError> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let digits_start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let digits = &self.b[digits_start..self.pos];
        if digits.is_empty() {
            return Err(err("invalid JSON number"));
        }
        if digits.len() > 1 && digits[0] == b'0' {
            return Err(err("leading zero in JSON number"));
        }
        if let Some(c) = self.peek() {
            if c == b'.' || c == b'e' || c == b'E' {
                return Err(err("non-integer JSON number"));
            }
        }
        let text = std::str::from_utf8(&self.b[start..self.pos])
            .map_err(|_| err("invalid JSON number"))?;
        if neg {
            if digits == b"0" {
                return Err(err("negative zero in JSON number"));
            }
            let mag: u128 = text[1..]
                .parse()
                .map_err(|_| err("JSON integer out of range"))?;
            if mag > (i64::MAX as u128) + 1 {
                return Err(err("JSON integer out of range"));
            }
            let v = if mag == (i64::MAX as u128) + 1 {
                i64::MIN
            } else {
                -(mag as i64)
            };
            Ok(JsonValue::Int(v))
        } else {
            let v: u64 = text.parse().map_err(|_| err("JSON integer out of range"))?;
            if v <= i64::MAX as u64 {
                Ok(JsonValue::Int(v as i64))
            } else {
                Ok(JsonValue::UInt(v))
            }
        }
    }

    fn string(&mut self) -> Result<String, SdkError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        loop {
            let c = match self.peek() {
                None => return Err(err("unterminated JSON string")),
                Some(c) => c,
            };
            if c == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if c < 0x20 {
                return Err(err("raw control character in JSON string"));
            }
            if c == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or_else(|| err("unterminated JSON escape"))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.hex4()?;
                        let scalar = if (0xd800..=0xdbff).contains(&hi) {
                            if self.peek() != Some(b'\\') {
                                return Err(err("lone high surrogate in JSON string"));
                            }
                            self.pos += 1;
                            if self.peek() != Some(b'u') {
                                return Err(err("lone high surrogate in JSON string"));
                            }
                            self.pos += 1;
                            let lo = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&lo) {
                                return Err(err("invalid low surrogate in JSON string"));
                            }
                            let cp =
                                0x10000 + (((hi as u32) - 0xd800) << 10) + ((lo as u32) - 0xdc00);
                            char::from_u32(cp).ok_or_else(|| err("invalid unicode escape"))?
                        } else if (0xdc00..=0xdfff).contains(&hi) {
                            return Err(err("lone low surrogate in JSON string"));
                        } else {
                            char::from_u32(hi as u32)
                                .ok_or_else(|| err("invalid unicode escape"))?
                        };
                        out.push(scalar);
                    }
                    _ => return Err(err("invalid JSON escape")),
                }
                continue;
            }
            // Copy one UTF-8 scalar value from the remaining bytes.
            let rest = std::str::from_utf8(&self.b[self.pos..])
                .map_err(|_| err("invalid UTF-8 in JSON string"))?;
            let ch = rest
                .chars()
                .next()
                .ok_or_else(|| err("invalid UTF-8 in JSON string"))?;
            out.push(ch);
            self.pos += ch.len_utf8();
        }
    }

    fn hex4(&mut self) -> Result<u16, SdkError> {
        if self.b.len() - self.pos < 4 {
            return Err(err("truncated unicode escape"));
        }
        let mut v: u16 = 0;
        for i in 0..4 {
            let c = self.b[self.pos + i];
            let d = match c {
                b'0'..=b'9' => (c - b'0') as u16,
                b'a'..=b'f' => (c - b'a' + 10) as u16,
                b'A'..=b'F' => (c - b'A' + 10) as u16,
                _ => return Err(err("invalid unicode escape")),
            };
            v = (v << 4) | d;
        }
        self.pos += 4;
        Ok(v)
    }
}
