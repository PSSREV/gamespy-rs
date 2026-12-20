//! Browser filter grammar with caller-supplied boolean field classification.
//! Keywords are ASCII case-insensitive. Single-quoted string literals are
//! supported for exact equality (`=`, `!=`, `<>`) and `LIKE` patterns (`%` for
//! any sequence and `_` for one Unicode scalar, with case-sensitive literals).
//! A doubled quote encodes a quote; backslash and SQL `ESCAPE` are unsupported.
use crate::qr2::{BaselineKeys, FieldValue};
use std::cmp::Ordering;

/// Borrowed lookup over typed QR2 fields (baseline struct fields plus any
/// title-registered custom keys).
pub trait FieldLookup {
    fn with_field<R>(&self, key: &str, f: impl FnOnce(&FieldValue) -> R) -> Option<R>;
}

impl FieldLookup for BaselineKeys {
    fn with_field<R>(&self, key: &str, f: impl FnOnce(&FieldValue) -> R) -> Option<R> {
        self.with_value(key, f)
    }
}

fn field_number(value: &FieldValue) -> Option<Number> {
    match value {
        FieldValue::Int(number) => Some(Number::Integer(i128::from(*number))),
        FieldValue::Empty | FieldValue::Ipv4(_) => None,
        FieldValue::Text(text) => Number::parse(text),
    }
}

fn field_preference(value: &FieldValue) -> Preference {
    match value {
        FieldValue::Int(0) => Preference::No,
        FieldValue::Int(1) => Preference::Yes,
        FieldValue::Int(_) | FieldValue::Empty | FieldValue::Ipv4(_) => Preference::Any,
        FieldValue::Text(text) => Preference::from_wire(Some(text)).unwrap_or_default(),
    }
}
/// A boolean preference shared by searches and sessions. `Any` means an
/// unrestricted search or an unknown session value.
///
/// Equality compares preferences literally. Wildcard matching is deliberately
/// separate: making Any equal both Yes and No would violate Eq's transitivity.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Preference {
    Yes,
    No,
    #[default]
    Any,
}

impl Preference {
    /// Parse a numeric wire constraint, or Any when that constraint is absent.
    /// The client's UI wildcard IDs are not wire values: it omits the clause.
    pub fn from_wire(value: Option<&str>) -> Result<Self, &'static str> {
        match value {
            None => Ok(Self::Any),
            Some(value) => Number::parse(value)
                .and_then(|number| number.as_bool())
                .map(Self::from)
                .ok_or("boolean preference must be 0 or 1"),
        }
    }

    /// Directional matching: call request.matches(session). An unrestricted
    /// request accepts unknown values; a concrete request does not.
    pub fn matches(self, actual: Self) -> bool {
        self == Self::Any || self == actual
    }
}

impl From<bool> for Preference {
    fn from(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }
}

fn field_value<'a>(keys: &'a [(String, String)], key: &str) -> Option<&'a str> {
    let mut values = keys.iter().filter(|(name, _)| name == key);
    let (_, value) = values.next()?;
    if values.next().is_some() {
        return None;
    }
    Some(value)
}

#[derive(Debug)]
pub struct Filter(Expr);

#[derive(Debug, Clone, Copy)]
enum CompareOp {
    Eq,
    Ne,
    Lt,
    Gt,
    Le,
    Ge,
}

#[derive(Debug)]
enum Expr {
    All,
    Boolean(String, Preference),
    Compare(String, CompareOp, Operand),
    StringEqual {
        field: String,
        equal: bool,
        expected: String,
    },
    Like(String, Vec<char>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
}

#[derive(Debug)]
enum Operand {
    Literal(Number),
    Field(String),
}

#[derive(Debug, Clone)]
enum Number {
    Integer(i128),
    Decimal(f64),
}

impl Number {
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Integer(0) => Some(false),
            Self::Integer(1) => Some(true),
            Self::Decimal(n) if *n == 0.0 => Some(false),
            Self::Decimal(n) if *n == 1.0 => Some(true),
            _ => None,
        }
    }

    fn parse(text: &str) -> Option<Self> {
        if let Ok(n) = text.parse::<i128>() {
            return Some(Self::Integer(n));
        }
        // No NaN, infinity, exponents, or integer overflow fallback.
        if !text.contains('.')
            || !text
                .bytes()
                .all(|c| c.is_ascii_digit() || b"+-.".contains(&c))
        {
            return None;
        }
        text.parse::<f64>()
            .ok()
            .filter(|n| n.is_finite())
            .map(Self::Decimal)
    }

    fn compare(&self, other: &Self) -> Option<Ordering> {
        match (self, other) {
            (Self::Integer(a), Self::Integer(b)) => Some(a.cmp(b)),
            (Self::Decimal(a), Self::Decimal(b)) => a.partial_cmp(b),
            (Self::Integer(a), Self::Decimal(b)) => cmp_i128_f64(*a, *b),
            (Self::Decimal(a), Self::Integer(b)) => cmp_i128_f64(*b, *a).map(Ordering::reverse),
        }
    }
}

fn cmp_i128_f64(i: i128, f: f64) -> Option<Ordering> {
    if !f.is_finite() {
        return None;
    }
    const TWO_127: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
    if f < -TWO_127 {
        return Some(Ordering::Greater);
    }
    if f >= TWO_127 {
        return Some(Ordering::Less);
    }
    let trunc = f.trunc();
    let int_part = trunc as i128;
    match i.cmp(&int_part) {
        Ordering::Equal => 0.0_f64.partial_cmp(&(f - trunc)),
        other => Some(other),
    }
}

impl Filter {
    /// Inspect parsed field references without relying on substring matches.
    pub fn references_field(&self, key: &str) -> bool {
        fn references(expr: &Expr, key: &str) -> bool {
            match expr {
                Expr::All => false,
                Expr::Boolean(field, _)
                | Expr::Like(field, _)
                | Expr::StringEqual { field, .. } => field == key,
                Expr::Compare(field, _, operand) => {
                    field == key || matches!(operand, Operand::Field(rhs) if rhs == key)
                }
                Expr::And(a, b) | Expr::Or(a, b) => references(a, key) || references(b, key),
            }
        }
        references(&self.0, key)
    }

    /// Empty means no constraints. Omitted fields are never defaulted to zero.
    ///
    /// Ordered comparisons (`<`, `>`, `<=`, `>=`) and field-to-field comparisons
    /// are numeric; `=`, `!=`, and `<>` also accept bounded single-quoted string
    /// literals (except on declared boolean fields); `LIKE` is a bounded string
    /// predicate. Without the title's boolean dictionary nothing is classified as
    /// a [`Preference`], so pass that dictionary to [`Filter::parse_with_preferences`]
    /// when there is one.
    pub fn parse(text: &str) -> Result<Self, &'static str> {
        Self::parse_with_preferences(text, |_| false)
    }

    pub fn parse_with_preferences(
        text: &str,
        preferences: impl Fn(&str) -> bool,
    ) -> Result<Self, &'static str> {
        if text.len() > super::browser::MAX_REQUEST_BYTES {
            return Err("filter too long");
        }
        let mut parser = Parser {
            rest: text.trim(),
            preferences,
        };
        if parser.rest.is_empty() {
            return Ok(Self(Expr::All));
        }
        let expr = parser.expression(0)?;
        if !parser.rest.trim().is_empty() {
            return Err("unsupported filter syntax");
        }
        Ok(Self(expr))
    }

    /// Evaluate this filter against typed QR2 fields without re-parsing
    /// numeric or boolean baseline values.
    pub fn matches_lookup(&self, fields: &impl FieldLookup) -> bool {
        self.matches_lookup_with(fields, &|key| {
            fields
                .with_field(key, field_preference)
                .unwrap_or_default()
        })
    }

    /// Evaluate this filter against typed QR2 fields with caller-supplied
    /// session preferences.
    pub fn matches_lookup_with(
        &self,
        fields: &impl FieldLookup,
        session: &dyn Fn(&str) -> Preference,
    ) -> bool {
        fn eval<F: FieldLookup>(
            expr: &Expr,
            fields: &F,
            session: &dyn Fn(&str) -> Preference,
        ) -> bool {
            match expr {
                Expr::All => true,
                Expr::And(a, b) => eval(a, fields, session) && eval(b, fields, session),
                Expr::Or(a, b) => eval(a, fields, session) || eval(b, fields, session),
                Expr::Boolean(key, preference) => preference.matches(session(key)),
                Expr::StringEqual {
                    field,
                    equal,
                    expected,
                } => fields
                    .with_field(field, |value| value.eq_wire_str(expected) == *equal)
                    .unwrap_or(false),
                Expr::Like(key, pattern) => fields
                    .with_field(key, |value| {
                        value.with_wire_str(|text| like_matches(pattern, text))
                    })
                    .unwrap_or(false),
                Expr::Compare(key, op, expected) => {
                    let Some(actual) = fields.with_field(key, field_number).flatten() else {
                        return false;
                    };
                    let expected = match expected {
                        Operand::Literal(number) => number.clone(),
                        Operand::Field(field) => {
                            let Some(number) = fields.with_field(field, field_number).flatten()
                            else {
                                return false;
                            };
                            number
                        }
                    };
                    let Some(order) = actual.compare(&expected) else {
                        return false;
                    };
                    match op {
                        CompareOp::Eq => order == Ordering::Equal,
                        CompareOp::Ne => order != Ordering::Equal,
                        CompareOp::Lt => order == Ordering::Less,
                        CompareOp::Gt => order == Ordering::Greater,
                        CompareOp::Le => order != Ordering::Greater,
                        CompareOp::Ge => order != Ordering::Less,
                    }
                }
            }
        }
        eval(&self.0, fields, session)
    }

    pub fn matches(&self, keys: &[(String, String)]) -> bool {
        self.matches_with(keys, &|key| {
            Preference::from_wire(field_value(keys, key)).unwrap_or_default()
        })
    }

    /// Use the typed preferences stored at registration; raw fields are
    /// retained for numeric predicates and lossless browser replies.
    pub fn matches_with(
        &self,
        keys: &[(String, String)],
        session: &dyn Fn(&str) -> Preference,
    ) -> bool {
        fn eval(
            expr: &Expr,
            keys: &[(String, String)],
            session: &dyn Fn(&str) -> Preference,
        ) -> bool {
            match expr {
                Expr::All => true,
                Expr::And(a, b) => eval(a, keys, session) && eval(b, keys, session),
                Expr::Or(a, b) => eval(a, keys, session) || eval(b, keys, session),
                Expr::Boolean(key, preference) => preference.matches(session(key)),
                Expr::StringEqual {
                    field,
                    equal,
                    expected,
                } => field_value(keys, field)
                    .is_some_and(|value| (value == expected.as_str()) == *equal),
                Expr::Like(key, pattern) => {
                    field_value(keys, key).is_some_and(|value| like_matches(pattern, value))
                }
                Expr::Compare(key, op, expected) => {
                    let Some(value) = field_value(keys, key) else {
                        return false;
                    };
                    let Some(actual) = Number::parse(value) else {
                        return false;
                    };
                    let expected = match expected {
                        Operand::Literal(number) => number.clone(),
                        Operand::Field(field) => {
                            let Some(number) = field_value(keys, field).and_then(Number::parse)
                            else {
                                return false;
                            };
                            number
                        }
                    };
                    let Some(order) = actual.compare(&expected) else {
                        return false;
                    };
                    match op {
                        CompareOp::Eq => order == Ordering::Equal,
                        CompareOp::Ne => order != Ordering::Equal,
                        CompareOp::Lt => order == Ordering::Less,
                        CompareOp::Gt => order == Ordering::Greater,
                        CompareOp::Le => order != Ordering::Greater,
                        CompareOp::Ge => order != Ordering::Less,
                    }
                }
            }
        }
        eval(&self.0, keys, session)
    }
}

// The fixed bounds cap both allocation and matching work. Dynamic programming
// takes O(pattern * value) time; patterns never expand into a regular expression.
const MAX_LIKE_BYTES: usize = 256;
fn like_matches(pattern: &[char], value: &str) -> bool {
    if value.len() > MAX_LIKE_BYTES {
        return false;
    }
    let mut row = [false; MAX_LIKE_BYTES + 1];
    row[0] = true;
    for (i, token) in pattern.iter().enumerate() {
        row[i + 1] = row[i] && *token == '%';
    }
    for value in value.chars() {
        let mut diagonal = row[0];
        row[0] = false;
        for (i, token) in pattern.iter().enumerate() {
            let previous = row[i + 1];
            row[i + 1] = match token {
                '%' => previous || row[i],
                '_' => diagonal,
                literal => diagonal && *literal == value,
            };
            diagonal = previous;
        }
    }
    row[pattern.len()]
}

struct Parser<'a, F> {
    rest: &'a str,
    preferences: F,
}
impl<F: Fn(&str) -> bool> Parser<'_, F> {
    fn keyword(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_start();
        if self
            .rest
            .get(..token.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(token))
            && self.rest[token.len()..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
        {
            self.rest = &self.rest[token.len()..];
            true
        } else {
            false
        }
    }

    fn quoted_string(&mut self) -> Result<String, &'static str> {
        if !self.eat("'") {
            return Err("expected a quoted string");
        }
        let mut text = String::new();
        loop {
            let next = self
                .rest
                .chars()
                .next()
                .ok_or("unterminated quoted string")?;
            self.rest = &self.rest[next.len_utf8()..];
            if next == '\'' && !self.rest.starts_with('\'') {
                return Ok(text);
            }
            if next == '\'' {
                self.rest = &self.rest[1..];
            }
            if next.is_control() || next == '\\' {
                return Err("unsupported quoted string character");
            }
            if text.len() + next.len_utf8() > MAX_LIKE_BYTES {
                return Err("quoted string too long");
            }
            text.push(next);
        }
    }

    fn eat(&mut self, token: &str) -> bool {
        self.rest = self.rest.trim_start();
        if self.rest.starts_with(token) {
            self.rest = &self.rest[token.len()..];
            true
        } else {
            false
        }
    }
    fn expression(&mut self, depth: usize) -> Result<Expr, &'static str> {
        let mut expr = self.conjunction(depth)?;
        while self.keyword("OR") {
            expr = Expr::Or(Box::new(expr), Box::new(self.conjunction(depth)?));
        }
        Ok(expr)
    }
    fn conjunction(&mut self, depth: usize) -> Result<Expr, &'static str> {
        let mut expr = self.atom(depth)?;
        while self.keyword("AND") {
            expr = Expr::And(Box::new(expr), Box::new(self.atom(depth)?));
        }
        Ok(expr)
    }
    fn atom(&mut self, depth: usize) -> Result<Expr, &'static str> {
        if depth > 32 {
            return Err("filter nesting too deep");
        }
        if self.eat("(") {
            let expr = self.expression(depth + 1)?;
            if !self.eat(")") {
                return Err("missing closing parenthesis");
            }
            return Ok(expr);
        }
        self.rest = self.rest.trim_start();
        let len = self
            .rest
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
            .count();
        if len == 0 || self.rest.as_bytes()[0].is_ascii_digit() {
            return Err("missing field name");
        }
        let key = self.rest[..len].to_owned();
        self.rest = &self.rest[len..];
        if self.keyword("LIKE") {
            if (self.preferences)(&key) {
                return Err("boolean preference must be 0 or 1");
            }
            return Ok(Expr::Like(key, self.quoted_string()?.chars().collect()));
        }
        let op = [
            ("<=", CompareOp::Le),
            (">=", CompareOp::Ge),
            ("!=", CompareOp::Ne),
            ("<>", CompareOp::Ne),
            ("=", CompareOp::Eq),
            ("<", CompareOp::Lt),
            (">", CompareOp::Gt),
        ]
        .into_iter()
        .find_map(|(token, op)| self.eat(token).then_some(op))
        .ok_or("missing comparison")?;
        self.rest = self.rest.trim_start();
        if self.rest.starts_with('\'') {
            if !matches!(op, CompareOp::Eq | CompareOp::Ne) {
                return Err("ordered comparison requires a numeric operand");
            }
            if (self.preferences)(&key) {
                return Err("boolean preference must be 0 or 1");
            }
            let expected = self.quoted_string()?;
            return Ok(Expr::StringEqual {
                field: key,
                equal: matches!(op, CompareOp::Eq),
                expected,
            });
        }
        // Both sides of a field comparison are numeric host values. Missing,
        // duplicate and malformed values fail closed, including inequality.
        if self
            .rest
            .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        {
            if (self.preferences)(&key) {
                return Err("boolean preference must be 0 or 1");
            }
            let len = self
                .rest
                .bytes()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
                .count();
            let field = &self.rest[..len];
            if ["nan", "inf", "infinity", "and", "or"]
                .iter()
                .any(|reserved| field.eq_ignore_ascii_case(reserved))
            {
                return Err("invalid numeric value");
            }
            let operand = Operand::Field(field.to_owned());
            self.rest = &self.rest[len..];
            return Ok(Expr::Compare(key, op, operand));
        }
        let len = self
            .rest
            .bytes()
            .take_while(|c| c.is_ascii_digit() || b"+-.".contains(c))
            .count();
        let value = Number::parse(&self.rest[..len]).ok_or("invalid numeric value")?;
        self.rest = &self.rest[len..];
        // Only verified binary settings use Preference. In particular s3
        // (friendly fire), s9 (difficulty), s13 (bot mode) and s30 (host type)
        // have more than two concrete values and remain numeric predicates.
        if (self.preferences)(&key) {
            if !matches!(op, CompareOp::Eq | CompareOp::Ne) {
                return Err("boolean preference must be 0 or 1");
            }
            let expected = value.as_bool().ok_or("boolean preference must be 0 or 1")?;
            let preference = Preference::from(if matches!(op, CompareOp::Eq) {
                expected
            } else {
                !expected
            });
            return Ok(Expr::Boolean(key, preference));
        }
        Ok(Expr::Compare(key, op, Operand::Literal(value)))
    }
}

#[cfg(test)]
mod tests;
