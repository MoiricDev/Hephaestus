//! Pure `#![no_std]` strict JSON scanner for hostile CLI input validation.
//!
//! Rejects `-0`, subnormal or extreme floating-point exponents (`-1e-60`, `1e39`),
//! forbidden `null` literals, trailing bytes, and lossy numeric encodings.

use alloc::collections::BTreeSet;
use alloc::string::String;
use thiserror::Error;

/// Errors returned by strict JSON pre-validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StrictJsonError {
    /// Input was not valid UTF-8.
    #[error("input is not valid UTF-8")]
    InvalidUtf8,
    /// Input syntax was invalid or truncated.
    #[error("malformed JSON syntax at byte {0}")]
    Syntax(usize),
    /// A `null` token appeared where disallowed.
    #[error("JSON null value is forbidden at byte {0}")]
    NullForbidden(usize),
    /// Negative zero (`-0`, `-0.0`, `-0e0`) is forbidden.
    #[error("negative zero number is forbidden: `{0}`")]
    NegativeZero(String),
    /// Floating-point exponent or magnitude is out of strict safe bounds.
    #[error("number out of strict numeric bounds: `{0}`")]
    NumberOutOfBounds(String),
    /// Duplicate object key detected after JSON unescaping.
    #[error("duplicate JSON object key `{0}`")]
    DuplicateKey(String),
    /// Lossless `u64` decimal parsing failed.
    #[error("invalid lossless u64 integer `{0}`")]
    InvalidU64(String),
}

/// Parses an unsigned 64-bit integer strictly from base-10 ASCII digits with zero float conversion.
pub fn parse_strict_u64(raw: &str) -> Result<u64, StrictJsonError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StrictJsonError::InvalidU64(String::from(raw)));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(StrictJsonError::InvalidU64(String::from(raw)));
    }
    raw.parse::<u64>()
        .map_err(|_| StrictJsonError::InvalidU64(String::from(raw)))
}

struct Scanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    forbid_null: bool,
}

impl<'a> Scanner<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), StrictJsonError> {
        if depth > 64 {
            return Err(StrictJsonError::Syntax(self.pos));
        }
        self.skip_ws();
        let &b = self
            .bytes
            .get(self.pos)
            .ok_or(StrictJsonError::Syntax(self.pos))?;
        match b {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => {
                let _ = self.parse_string()?;
                Ok(())
            }
            b't' => self.expect_literal(b"true"),
            b'f' => self.expect_literal(b"false"),
            b'n' => {
                let start = self.pos;
                self.expect_literal(b"null")?;
                if self.forbid_null {
                    return Err(StrictJsonError::NullForbidden(start));
                }
                Ok(())
            }
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(StrictJsonError::Syntax(self.pos)),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), StrictJsonError> {
        let end = self.pos + lit.len();
        if self.bytes.get(self.pos..end) == Some(lit) {
            self.pos = end;
            Ok(())
        } else {
            Err(StrictJsonError::Syntax(self.pos))
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, StrictJsonError> {
        let mut val = 0u16;
        for _ in 0..4 {
            let &h = self
                .bytes
                .get(self.pos)
                .ok_or(StrictJsonError::Syntax(self.pos))?;
            let nib = match h {
                b'0'..=b'9' => u16::from(h - b'0'),
                b'a'..=b'f' => u16::from(h - b'a' + 10),
                b'A'..=b'F' => u16::from(h - b'A' + 10),
                _ => return Err(StrictJsonError::Syntax(self.pos)),
            };
            val = (val << 4) | nib;
            self.pos += 1;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, StrictJsonError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(StrictJsonError::Syntax(self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let &esc = self
                    .bytes
                    .get(self.pos)
                    .ok_or(StrictJsonError::Syntax(self.pos))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if let Some(ch) = char::from_u32(u32::from(code)) {
                            out.push(ch);
                        } else {
                            return Err(StrictJsonError::Syntax(self.pos));
                        }
                    }
                    _ => return Err(StrictJsonError::Syntax(self.pos)),
                }
            } else if b < 0x20 {
                return Err(StrictJsonError::Syntax(self.pos));
            } else {
                let rest = core::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| StrictJsonError::InvalidUtf8)?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or(StrictJsonError::Syntax(self.pos))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(StrictJsonError::Syntax(self.pos))
    }

    fn parse_object(&mut self, depth: usize) -> Result<(), StrictJsonError> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut seen_keys = BTreeSet::new();
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if !seen_keys.insert(key.clone()) {
                return Err(StrictJsonError::DuplicateKey(key));
            }
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(StrictJsonError::Syntax(self.pos));
            }
            self.pos += 1;
            self.parse_value(depth)?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(StrictJsonError::Syntax(self.pos)),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), StrictJsonError> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(&b',') => self.pos += 1,
                Some(&b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(StrictJsonError::Syntax(self.pos)),
            }
        }
    }

    fn parse_number(&mut self) -> Result<(), StrictJsonError> {
        let start = self.pos;
        let negative = self.bytes.get(self.pos) == Some(&b'-');
        if negative {
            self.pos += 1;
        }
        match self.bytes.get(self.pos) {
            Some(&b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    self.pos += 1;
                }
            }
            _ => return Err(StrictJsonError::Syntax(self.pos)),
        }
        let mut is_float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(StrictJsonError::Syntax(self.pos));
            }
        }
        let mut exp_val: Option<i32> = None;
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            let exp_neg = match self.bytes.get(self.pos) {
                Some(&b'-') => {
                    self.pos += 1;
                    true
                }
                Some(&b'+') => {
                    self.pos += 1;
                    false
                }
                _ => false,
            };
            let exp_start = self.pos;
            while self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(StrictJsonError::Syntax(self.pos));
            }
            let exp_str = core::str::from_utf8(&self.bytes[exp_start..self.pos])
                .map_err(|_| StrictJsonError::InvalidUtf8)?;
            let mag = exp_str.parse::<i32>().unwrap_or(i32::MAX);
            exp_val = Some(if exp_neg { mag.saturating_neg() } else { mag });
        }

        let token = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| StrictJsonError::InvalidUtf8)?;
        if negative {
            let mantissa = token
                .split(['e', 'E'])
                .next()
                .unwrap_or("")
                .trim_start_matches('-');
            let all_zero = mantissa.bytes().all(|b| b == b'0' || b == b'.');
            if all_zero {
                return Err(StrictJsonError::NegativeZero(String::from(token)));
            }
        }
        if let Some(exp) = exp_val
            && !(-30..=30).contains(&exp)
        {
            return Err(StrictJsonError::NumberOutOfBounds(String::from(token)));
        }
        if is_float {
            let val: f64 = token
                .parse()
                .map_err(|_| StrictJsonError::NumberOutOfBounds(String::from(token)))?;
            if !val.is_finite() || (val != 0.0 && val.abs() < 1e-30) || val.abs() > 1e30 {
                return Err(StrictJsonError::NumberOutOfBounds(String::from(token)));
            }
        } else if !negative {
            let _ = parse_strict_u64(token)?;
        } else {
            let _ = token
                .parse::<i64>()
                .map_err(|_| StrictJsonError::NumberOutOfBounds(String::from(token)))?;
        }
        Ok(())
    }
}

/// Validates a JSON document against strict numeric, syntax, and null rules.
pub fn validate_strict_json(input: &[u8], forbid_null: bool) -> Result<(), StrictJsonError> {
    let _ = core::str::from_utf8(input).map_err(|_| StrictJsonError::InvalidUtf8)?;
    let mut scanner = Scanner {
        bytes: input,
        pos: 0,
        forbid_null,
    };
    scanner.parse_value(0)?;
    scanner.skip_ws();
    if scanner.pos != input.len() {
        return Err(StrictJsonError::Syntax(scanner.pos));
    }
    Ok(())
}
