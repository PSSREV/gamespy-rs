//! Generic GameSpy SAKE SQL-subset filter and sort parser/evaluator.
//!
//! Supports conjunctions (`AND`), disjunctions (`OR`), parenthesized grouping,
//! and typed scalar comparisons (`=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`) against
//! caller-supplied field types. Rejects unknown fields, incompatible types,
//! excessive nesting, and unsupported SQL syntax cleanly.

use super::Value;
use std::cmp::Ordering;

const MAX_EXPR_BYTES: usize = 4096;
const MAX_TOKENS: usize = 256;
const MAX_DEPTH: usize = 16;
const MAX_SORT_TERMS: usize = 8;

/// Scalar or binary wire type of a SAKE table field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Int,
    Int64,
    Float,
    Ascii,
    Unicode,
    Boolean,
    Binary,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FilterExpr {
    True,
    Compare {
        field: String,
        op: CompareOp,
        literal: Literal,
    },
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Int(i64),
    Float(f64),
    String(String),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortTerm {
    pub field: String,
    pub descending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FilterParseError {
    #[error("invalid SAKE filter expression")]
    InvalidFilter,
    #[error("invalid SAKE sort specification")]
    InvalidSort,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    LParen,
    RParen,
    And,
    Or,
    Op(CompareOp),
    Ident(String),
    StringLit(String),
    IntLit(i64),
    FloatLit(f64),
    BoolLit(bool),
}

pub fn parse_filter(
    input: Option<&str>,
    field_kind: &impl Fn(&str) -> Option<FieldKind>,
) -> Result<FilterExpr, FilterParseError> {
    let Some(raw) = input.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(FilterExpr::True);
    };
    if raw.len() > MAX_EXPR_BYTES {
        return Err(FilterParseError::InvalidFilter);
    }
    let tokens = tokenize_filter(raw)?;
    let mut parser = Parser {
        tokens: &tokens,
        pos: 0,
        field_kind,
    };
    let expr = parser.parse_or(0)?;
    if parser.pos != parser.tokens.len() {
        return Err(FilterParseError::InvalidFilter);
    }
    Ok(expr)
}

pub fn parse_sort(
    input: Option<&str>,
    field_kind: &impl Fn(&str) -> Option<FieldKind>,
) -> Result<Vec<SortTerm>, FilterParseError> {
    let Some(raw) = input.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    if raw.len() > MAX_EXPR_BYTES {
        return Err(FilterParseError::InvalidSort);
    }
    let mut terms = Vec::new();
    for segment in raw.split(',') {
        if terms.len() >= MAX_SORT_TERMS {
            return Err(FilterParseError::InvalidSort);
        }
        let parts: Vec<&str> = segment.split_whitespace().collect();
        if parts.is_empty() || parts.len() > 2 {
            return Err(FilterParseError::InvalidSort);
        }
        let field_name = parts[0];
        let Some(kind) = field_kind(field_name) else {
            return Err(FilterParseError::InvalidSort);
        };
        if kind == FieldKind::Binary {
            return Err(FilterParseError::InvalidSort);
        }
        let descending = match parts.get(1).copied() {
            None => false,
            Some(dir) if dir.eq_ignore_ascii_case("asc") => false,
            Some(dir) if dir.eq_ignore_ascii_case("desc") => true,
            Some(_) => return Err(FilterParseError::InvalidSort),
        };
        terms.push(SortTerm {
            field: field_name.to_owned(),
            descending,
        });
    }
    Ok(terms)
}

pub fn eval_filter(expr: &FilterExpr, get_value: &impl Fn(&str) -> Option<Value>) -> bool {
    match expr {
        FilterExpr::True => true,
        FilterExpr::And(lhs, rhs) => eval_filter(lhs, get_value) && eval_filter(rhs, get_value),
        FilterExpr::Or(lhs, rhs) => eval_filter(lhs, get_value) || eval_filter(rhs, get_value),
        FilterExpr::Compare { field, op, literal } => {
            let Some(val) = get_value(field) else {
                return false;
            };
            compare_value(&val, *op, literal)
        }
    }
}

pub fn compare_values_for_sort(lhs: &Value, rhs: &Value) -> Ordering {
    match (lhs, rhs) {
        (Value::Int(a), Value::Int(b)) => a.cmp(b),
        (Value::Int64(a), Value::Int64(b)) => a.cmp(b),
        (Value::FloatBits(a), Value::FloatBits(b)) => {
            let fa = f32::from_bits(*a);
            let fb = f32::from_bits(*b);
            fa.total_cmp(&fb)
        }
        (Value::Ascii(a), Value::Ascii(b)) | (Value::Unicode(a), Value::Unicode(b)) => a.cmp(b),
        (Value::Boolean(a), Value::Boolean(b)) => a.cmp(b),
        _ => Ordering::Equal,
    }
}

fn cmp_i64_f64(i: i64, f: f64) -> Option<Ordering> {
    if !f.is_finite() {
        return None;
    }
    // `i64::MIN == -2^63` is exact in `f64`, while `i64::MAX == 2^63 - 1 < 2^63`.
    const TWO_63: f64 = 9_223_372_036_854_775_808.0;
    if f < -TWO_63 {
        return Some(Ordering::Greater);
    }
    if f >= TWO_63 {
        return Some(Ordering::Less);
    }
    let trunc = f.trunc();
    let int_part = trunc as i64;
    match i.cmp(&int_part) {
        Ordering::Equal => 0.0_f64.partial_cmp(&(f - trunc)),
        other => Some(other),
    }
}

fn compare_value(val: &Value, op: CompareOp, lit: &Literal) -> bool {
    let ord = match (val, lit) {
        (Value::Int(a), Literal::Int(b)) => Some(i64::from(*a).cmp(b)),
        (Value::Int64(a), Literal::Int(b)) => Some(a.cmp(b)),
        (Value::Int(a), Literal::Float(b)) => cmp_i64_f64(i64::from(*a), *b),
        (Value::Int64(a), Literal::Float(b)) => cmp_i64_f64(*a, *b),
        (Value::FloatBits(bits), Literal::Float(b)) => {
            let fa = f32::from_bits(*bits);
            if !fa.is_finite() || !b.is_finite() {
                None
            } else {
                // `Value::FloatBits` stores a 32-bit wire `floatValue`, so compare in
                // `f32` when the literal fits without overflow or underflow to zero
                // (so e.g. `avg = 4.2` matches `Value::float(4.2)`).
                let fb = *b as f32;
                if fb.is_finite() && (fb != 0.0 || *b == 0.0) {
                    fa.partial_cmp(&fb)
                } else {
                    f64::from(fa).partial_cmp(b)
                }
            }
        }
        (Value::FloatBits(bits), Literal::Int(b)) => {
            cmp_i64_f64(*b, f64::from(f32::from_bits(*bits))).map(Ordering::reverse)
        }
        (Value::Ascii(a), Literal::String(b)) | (Value::Unicode(a), Literal::String(b)) => {
            Some(a.as_str().cmp(b.as_str()))
        }
        (Value::Boolean(a), Literal::Bool(b)) => Some(a.cmp(b)),
        (Value::Boolean(a), Literal::Int(b)) if *b == 0 || *b == 1 => Some((*a).cmp(&(*b == 1))),
        _ => None,
    };
    let Some(ord) = ord else {
        return false;
    };
    match op {
        CompareOp::Eq => ord == Ordering::Equal,
        CompareOp::Ne => ord != Ordering::Equal,
        CompareOp::Lt => ord == Ordering::Less,
        CompareOp::Le => ord != Ordering::Greater,
        CompareOp::Gt => ord == Ordering::Greater,
        CompareOp::Ge => ord != Ordering::Less,
    }
}

fn tokenize_filter(raw: &str) -> Result<Vec<Token>, FilterParseError> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        if tokens.len() >= MAX_TOKENS {
            return Err(FilterParseError::InvalidFilter);
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'=' => {
                tokens.push(Token::Op(CompareOp::Eq));
                i += 1;
            }
            b'!' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Op(CompareOp::Ne));
                    i += 2;
                } else {
                    return Err(FilterParseError::InvalidFilter);
                }
            }
            b'<' => match bytes.get(i + 1) {
                Some(&b'=') => {
                    tokens.push(Token::Op(CompareOp::Le));
                    i += 2;
                }
                Some(&b'>') => {
                    tokens.push(Token::Op(CompareOp::Ne));
                    i += 2;
                }
                _ => {
                    tokens.push(Token::Op(CompareOp::Lt));
                    i += 1;
                }
            },
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    tokens.push(Token::Op(CompareOp::Ge));
                    i += 2;
                } else {
                    tokens.push(Token::Op(CompareOp::Gt));
                    i += 1;
                }
            }
            b'\'' => {
                i += 1;
                let mut text = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            text.push('\'');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    let ch = raw[i..]
                        .chars()
                        .next()
                        .ok_or(FilterParseError::InvalidFilter)?;
                    text.push(ch);
                    i += ch.len_utf8();
                }
                if !closed {
                    return Err(FilterParseError::InvalidFilter);
                }
                tokens.push(Token::StringLit(text));
            }
            b'-' | b'+' | b'0'..=b'9' => {
                let start = i;
                if b == b'-' || b == b'+' {
                    i += 1;
                }
                let digit_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i == digit_start {
                    return Err(FilterParseError::InvalidFilter);
                }
                let mut is_float = false;
                if bytes.get(i) == Some(&b'.') {
                    is_float = true;
                    i += 1;
                    let frac_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    if i == frac_start {
                        return Err(FilterParseError::InvalidFilter);
                    }
                }
                if bytes
                    .get(i)
                    .is_some_and(|&next| next.is_ascii_alphabetic() || next == b'_' || next == b'.')
                {
                    return Err(FilterParseError::InvalidFilter);
                }
                let slice = &raw[start..i];
                if is_float {
                    let v: f64 = slice.parse().map_err(|_| FilterParseError::InvalidFilter)?;
                    if !v.is_finite() {
                        return Err(FilterParseError::InvalidFilter);
                    }
                    tokens.push(Token::FloatLit(v));
                } else {
                    let v: i64 = slice.parse().map_err(|_| FilterParseError::InvalidFilter)?;
                    tokens.push(Token::IntLit(v));
                }
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
                {
                    i += 1;
                }
                let word = &raw[start..i];
                if word.eq_ignore_ascii_case("and") {
                    tokens.push(Token::And);
                } else if word.eq_ignore_ascii_case("or") {
                    tokens.push(Token::Or);
                } else if word.eq_ignore_ascii_case("true") {
                    tokens.push(Token::BoolLit(true));
                } else if word.eq_ignore_ascii_case("false") {
                    tokens.push(Token::BoolLit(false));
                } else {
                    tokens.push(Token::Ident(word.to_owned()));
                }
            }
            _ => return Err(FilterParseError::InvalidFilter),
        }
    }
    Ok(tokens)
}

struct Parser<'a, F> {
    tokens: &'a [Token],
    pos: usize,
    field_kind: &'a F,
}

impl<F: Fn(&str) -> Option<FieldKind>> Parser<'_, F> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&Token> {
        let tok = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_or(&mut self, depth: usize) -> Result<FilterExpr, FilterParseError> {
        if depth > MAX_DEPTH {
            return Err(FilterParseError::InvalidFilter);
        }
        let mut lhs = self.parse_and(depth)?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let rhs = self.parse_and(depth)?;
            lhs = FilterExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<FilterExpr, FilterParseError> {
        if depth > MAX_DEPTH {
            return Err(FilterParseError::InvalidFilter);
        }
        let mut lhs = self.parse_primary(depth)?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let rhs = self.parse_primary(depth)?;
            lhs = FilterExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<FilterExpr, FilterParseError> {
        if depth > MAX_DEPTH {
            return Err(FilterParseError::InvalidFilter);
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.next();
            let inner = self.parse_or(depth + 1)?;
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(FilterParseError::InvalidFilter);
            }
            return Ok(inner);
        }
        let Token::Ident(field_name) = self.next().ok_or(FilterParseError::InvalidFilter)?.clone()
        else {
            return Err(FilterParseError::InvalidFilter);
        };
        let kind = (self.field_kind)(&field_name).ok_or(FilterParseError::InvalidFilter)?;
        let Token::Op(op) = *self.next().ok_or(FilterParseError::InvalidFilter)? else {
            return Err(FilterParseError::InvalidFilter);
        };
        let literal = match self.next().ok_or(FilterParseError::InvalidFilter)?.clone() {
            Token::IntLit(v) => Literal::Int(v),
            Token::FloatLit(v) => Literal::Float(v),
            Token::StringLit(s) => Literal::String(s),
            Token::BoolLit(b) => Literal::Bool(b),
            _ => return Err(FilterParseError::InvalidFilter),
        };
        if !is_compatible(kind, op, &literal) {
            return Err(FilterParseError::InvalidFilter);
        }
        Ok(FilterExpr::Compare {
            field: field_name,
            op,
            literal,
        })
    }
}

fn is_compatible(kind: FieldKind, op: CompareOp, literal: &Literal) -> bool {
    match kind {
        FieldKind::Int | FieldKind::Int64 | FieldKind::Float => {
            matches!(literal, Literal::Int(_) | Literal::Float(_))
        }
        FieldKind::Ascii | FieldKind::Unicode => matches!(literal, Literal::String(_)),
        FieldKind::Boolean => {
            matches!(op, CompareOp::Eq | CompareOp::Ne)
                && matches!(literal, Literal::Bool(_) | Literal::Int(0 | 1))
        }
        FieldKind::Binary => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema_kind(name: &str) -> Option<FieldKind> {
        match name {
            "score" => Some(FieldKind::Int),
            "big" => Some(FieldKind::Int64),
            "avg" => Some(FieldKind::Float),
            "handle" => Some(FieldKind::Ascii),
            "blob" => Some(FieldKind::Binary),
            _ => None,
        }
    }

    #[test]
    fn parses_and_evaluates_compound_filter_and_sort() {
        let expr = parse_filter(
            Some("(handle != 'P2') and (score >= 10 or avg > 4.25)"),
            &schema_kind,
        )
        .unwrap();
        assert!(eval_filter(&expr, &|k| match k {
            "handle" => Some(Value::Ascii("P1".into())),
            "score" => Some(Value::Int(12)),
            "avg" => Some(Value::FloatBits(2.0f32.to_bits())),
            _ => None,
        }));
        assert!(!eval_filter(&expr, &|k| match k {
            "handle" => Some(Value::Ascii("P2".into())),
            "score" => Some(Value::Int(12)),
            "avg" => Some(Value::FloatBits(5.0f32.to_bits())),
            _ => None,
        }));

        let sort = parse_sort(Some("avg desc, score asc"), &schema_kind).unwrap();
        assert_eq!(
            sort,
            vec![
                SortTerm {
                    field: "avg".into(),
                    descending: true
                },
                SortTerm {
                    field: "score".into(),
                    descending: false
                },
            ]
        );
        assert_eq!(
            parse_sort(Some("blob desc"), &schema_kind),
            Err(FilterParseError::InvalidSort)
        );
        assert_eq!(
            parse_filter(Some("score LIKE '%1%'"), &schema_kind),
            Err(FilterParseError::InvalidFilter)
        );
    }

    #[test]
    fn compares_f32_and_i64_values_without_precision_drift() {
        let eq_4_2 = parse_filter(Some("avg = 4.2"), &schema_kind).unwrap();
        let ge_4_2 = parse_filter(Some("avg >= 4.2"), &schema_kind).unwrap();
        let le_4_3 = parse_filter(Some("avg <= 4.3"), &schema_kind).unwrap();
        assert!(eval_filter(&eq_4_2, &|_| Value::float(4.2)));
        assert!(eval_filter(&ge_4_2, &|_| Value::float(4.2)));
        assert!(eval_filter(&le_4_3, &|_| Value::float(4.3)));
        assert!(!eval_filter(&eq_4_2, &|_| Some(Value::FloatBits(
            f32::NAN.to_bits()
        ))));

        // Underflow/overflow outside f32 range fall back to f64 instead of aliasing 0.0 or inf.
        let tiny = FilterExpr::Compare {
            field: "avg".into(),
            op: CompareOp::Lt,
            literal: Literal::Float(1e-46),
        };
        assert!(eval_filter(&tiny, &|_| Value::float(0.0)));
        let huge = FilterExpr::Compare {
            field: "avg".into(),
            op: CompareOp::Lt,
            literal: Literal::Float(1e40),
        };
        assert!(eval_filter(&huge, &|_| Value::float(f32::MAX)));

        // Exact i64 vs f64 comparison beyond 2^53.
        let big_eq = parse_filter(Some("big = 9007199254740992.0"), &schema_kind).unwrap();
        let big_gt = parse_filter(Some("big > 9007199254740992.0"), &schema_kind).unwrap();
        assert!(!eval_filter(&big_eq, &|_| Some(Value::Int64(
            9_007_199_254_740_993
        ))));
        assert!(eval_filter(&big_gt, &|_| Some(Value::Int64(
            9_007_199_254_740_993
        ))));
        let max_lt = parse_filter(Some("big < 9223372036854775808.0"), &schema_kind).unwrap();
        assert!(eval_filter(&max_lt, &|_| Some(Value::Int64(i64::MAX))));

        // Exact f32 vs i64 comparison beyond 2^24.
        let float_lt_int = parse_filter(Some("avg < 16777217"), &schema_kind).unwrap();
        assert!(eval_filter(&float_lt_int, &|_| Value::float(16_777_216.0)));
    }

    #[test]
    fn rejects_numbers_adjacent_to_identifiers_or_keywords() {
        for bad in [
            "score = 10and handle = 'P1'",
            "score = 10or score = 20",
            "avg = 1.2.3",
            "score = 10abc",
        ] {
            assert_eq!(
                parse_filter(Some(bad), &schema_kind),
                Err(FilterParseError::InvalidFilter),
                "{bad}"
            );
        }
    }
}
