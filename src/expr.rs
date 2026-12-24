//! Compiled `Hallow-QL` expression engine, safe dynamic template interpolation,
//! and bounded `JSON` array unwinding.
//!
//! All evaluation is `#![forbid(unsafe_code)]`, panic-free, and uses linear-time
//! `regex_automata` matching with compile-time pattern validation for literal
//! `regex_replace` arguments.

#![forbid(unsafe_code)]

use crate::control::hex_encode;
use crate::sources::cloud_streams::decode_base64;
use crate::sources::collectors::encode_base64;
use crate::sources::{mini_json, unix_now_ns};
use crate::tape::{EventTape, FieldValue};
use regex_automata::Input;
use regex_automata::meta::Regex as MetaRegex;
use regex_automata::util::captures::Captures;
use ring::{digest, hmac};
use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;

/// Maximum parser recursion depth preventing stack overflows on adversarial inputs.
const MAX_EXPR_DEPTH: usize = 64;
/// Maximum `JSON` path traversal depth.
const MAX_PATH_DEPTH: usize = 32;
/// Maximum byte length of a sanitized dynamic template segment.
const MAX_TEMPLATE_SEGMENT_BYTES: usize = 128;
/// Upper exclusive bound for lossless-safe `f64` -> `i64` conversion (`2^63`).
const I64_EXCLUSIVE_UPPER_F64: f64 = 9_223_372_036_854_775_808.0;
/// Lower inclusive bound for lossless-safe `f64` -> `i64` conversion (`-2^63`).
const I64_INCLUSIVE_LOWER_F64: f64 = -9_223_372_036_854_775_808.0;

// ============================================================================
// Public Value & Error Types
// ============================================================================

/// Dynamically typed value produced by `Hallow-QL` expression evaluation.
#[derive(Debug, Clone, PartialEq)]
pub enum ExprValue {
    /// `UTF-8` string value.
    Str(String),
    /// Signed 64-bit integer value.
    Int(i64),
    /// IEEE 754 double-precision floating-point value.
    Float(f64),
    /// Boolean value.
    Bool(bool),
    /// Missing or null value.
    Null,
}

impl ExprValue {
    /// Returns whether this value evaluates to `true` in boolean context.
    #[allow(clippy::float_cmp)]
    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            Self::Int(n) => *n != 0,
            Self::Float(f) => !f.is_nan() && *f != 0.0,
            Self::Str(s) => !s.is_empty(),
            Self::Null => false,
        }
    }

    /// Borrows or formats this value as a string (`Null` maps to `""`).
    pub fn as_str(&self) -> Cow<'_, str> {
        match self {
            Self::Str(s) => Cow::Borrowed(s.as_str()),
            Self::Int(n) => Cow::Owned(n.to_string()),
            Self::Float(f) => Cow::Owned(f.to_string()),
            Self::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
            Self::Null => Cow::Borrowed(""),
        }
    }

    /// Converts this value to `i64` if representable without overflow.
    #[allow(clippy::cast_possible_truncation)]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Float(f) => {
                if f.is_finite() && *f >= I64_INCLUSIVE_LOWER_F64 && *f < I64_EXCLUSIVE_UPPER_F64 {
                    Some(*f as i64)
                } else {
                    None
                }
            }
            Self::Bool(b) => Some(i64::from(*b)),
            Self::Str(s) => {
                let t = s.trim();
                t.parse::<i64>()
                    .ok()
                    .or_else(|| t.parse::<f64>().ok().and_then(|f| Self::Float(f).as_i64()))
            }
            Self::Null => None,
        }
    }

    /// Converts this value to `f64` if numeric or parseable from text.
    #[allow(clippy::cast_precision_loss)]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Float(f) => Some(*f),
            Self::Int(n) => Some(*n as f64),
            Self::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Self::Str(s) => s.trim().parse::<f64>().ok(),
            Self::Null => None,
        }
    }

    /// Writes this value into `tape` on `event_idx` under `key`.
    pub fn to_field_value(&self, tape: &mut EventTape, event_idx: usize, key: &[u8]) {
        let fv = match self {
            Self::Str(s) => {
                let range = tape.push_bytes(s.as_bytes());
                FieldValue::Str(range)
            }
            Self::Int(n) => FieldValue::Int(*n),
            Self::Float(f) => FieldValue::Float(*f),
            Self::Bool(b) => FieldValue::Bool(*b),
            Self::Null => FieldValue::Null,
        };
        let _ = tape.set_field(event_idx, key, fv);
    }
}

/// Compilation error returned by [`CompiledExpr::compile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExprError(pub String);

impl fmt::Display for ExprError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ExprError {}

// ============================================================================
// AST & Compiled Expression
// ============================================================================

/// Compiled `Hallow-QL` expression ready for repeated evaluation against an [`EventTape`].
#[derive(Debug, Clone)]
pub struct CompiledExpr {
    root: Ast,
}

impl CompiledExpr {
    /// Parses and validates a `Hallow-QL` expression string.
    ///
    /// Literal regex patterns passed to `regex_replace` are compiled eagerly here.
    ///
    /// # Errors
    ///
    /// Returns [`ExprError`] on lexical errors, syntax errors, excessive nesting,
    /// unknown function names, wrong argument counts, or invalid literal regexes.
    pub fn compile(src: &str) -> Result<Self, ExprError> {
        let tokens = tokenize(src)?;
        if tokens.is_empty() {
            return Err(ExprError("empty expression".to_owned()));
        }
        let mut parser = Parser {
            tokens,
            pos: 0,
            depth: 0,
        };
        let root = parser.parse_or()?;
        if parser.pos < parser.tokens.len() {
            return Err(ExprError(format!(
                "unexpected trailing token {:?}",
                parser.tokens[parser.pos]
            )));
        }
        Ok(Self { root })
    }

    /// Evaluates this compiled expression against `event_idx` on `tape`.
    pub fn eval(&self, tape: &EventTape, event_idx: usize) -> ExprValue {
        eval_ast(&self.root, tape, event_idx)
    }

    /// Evaluates this compiled expression and coerces the result to a boolean.
    pub fn eval_bool(&self, tape: &EventTape, event_idx: usize) -> bool {
        self.eval(tape, event_idx).is_truthy()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BinOp {
    Or,
    And,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnaryOp {
    Not,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltinFn {
    Lower,
    Upper,
    Trim,
    Substr,
    Replace,
    Split,
    Concat,
    Len,
    StartsWith,
    EndsWith,
    Contains,
    Base64Encode,
    Base64Decode,
    UrlDecode,
    Sha256,
    HmacSha256,
    JsonGet,
    Int,
    Float,
    Str,
    Coalesce,
    Clamp,
    NowMs,
    CidrMatch,
}

#[derive(Debug, Clone)]
enum Ast {
    Literal(ExprValue),
    Field(String),
    Unary {
        op: UnaryOp,
        expr: Box<Self>,
    },
    Binary {
        op: BinOp,
        lhs: Box<Self>,
        rhs: Box<Self>,
    },
    Call {
        func: BuiltinFn,
        args: Vec<Self>,
    },
    RegexReplace {
        target: Box<Self>,
        pattern: Box<Self>,
        repl: Box<Self>,
        compiled: Option<MetaRegex>,
    },
}

// ============================================================================
// Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
    Ident(String),
    LParen,
    RParen,
    Comma,
    Or,
    And,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
    Not,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
}

fn tokenize(src: &str) -> Result<Vec<Token>, ExprError> {
    let bytes = src.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            tokens.push(Token::Str(lex_string(src, &mut i, b)?));
            continue;
        }
        if b.is_ascii_digit() {
            tokens.push(lex_number(src, &mut i)?);
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            tokens.push(lex_ident_or_keyword(src, &mut i)?);
            continue;
        }
        tokens.push(lex_operator(bytes, &mut i)?);
    }
    Ok(tokens)
}

fn lex_operator(bytes: &[u8], i: &mut usize) -> Result<Token, ExprError> {
    let b = bytes[*i];
    let next = bytes.get(*i + 1).copied();
    let (tok, width) = match (b, next) {
        (b'|', Some(b'|')) => (Token::Or, 2),
        (b'&', Some(b'&')) => (Token::And, 2),
        (b'=', Some(b'=')) => (Token::Eq, 2),
        (b'!', Some(b'=')) => (Token::Neq, 2),
        (b'<', Some(b'=')) => (Token::Le, 2),
        (b'>', Some(b'=')) => (Token::Ge, 2),
        (b'!', _) => (Token::Not, 1),
        (b'<', _) => (Token::Lt, 1),
        (b'>', _) => (Token::Gt, 1),
        (b'+', _) => (Token::Plus, 1),
        (b'-', _) => (Token::Minus, 1),
        (b'*', _) => (Token::Star, 1),
        (b'/', _) => (Token::Slash, 1),
        (b'%', _) => (Token::Percent, 1),
        (b'(', _) => (Token::LParen, 1),
        (b')', _) => (Token::RParen, 1),
        (b',', _) => (Token::Comma, 1),
        _ => {
            return Err(ExprError(format!(
                "unexpected character '{}' at byte {}",
                b as char, *i
            )));
        }
    };
    *i += width;
    Ok(tok)
}

fn lex_string(src: &str, i: &mut usize, quote: u8) -> Result<String, ExprError> {
    let start = *i;
    *i += 1;
    let mut out = String::new();
    let rest = &src[*i..];
    let mut chars = rest.char_indices();

    while let Some((off, ch)) = chars.next() {
        if ch == char::from(quote) {
            *i += off + ch.len_utf8();
            return Ok(out);
        }
        if ch == '\\' {
            let Some((_, esc)) = chars.next() else {
                return Err(ExprError(format!(
                    "unterminated escape in string at byte {start}"
                )));
            };
            match esc {
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                '"' => out.push('"'),
                '\'' => out.push('\''),
                '\\' => out.push('\\'),
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    Err(ExprError(format!(
        "unterminated string literal at byte {start}"
    )))
}

fn lex_number(src: &str, i: &mut usize) -> Result<Token, ExprError> {
    let bytes = src.as_bytes();
    let start = *i;
    let mut is_float = false;

    while *i < bytes.len() && bytes[*i].is_ascii_digit() {
        *i += 1;
    }
    if bytes.get(*i) == Some(&b'.') && bytes.get(*i + 1).is_some_and(u8::is_ascii_digit) {
        is_float = true;
        *i += 1;
        while *i < bytes.len() && bytes[*i].is_ascii_digit() {
            *i += 1;
        }
    }
    if matches!(bytes.get(*i), Some(b'e' | b'E')) {
        is_float = true;
        *i += 1;
        if matches!(bytes.get(*i), Some(b'+' | b'-')) {
            *i += 1;
        }
        let exp_start = *i;
        while *i < bytes.len() && bytes[*i].is_ascii_digit() {
            *i += 1;
        }
        if *i == exp_start {
            return Err(ExprError(format!(
                "invalid exponent in number literal at byte {start}"
            )));
        }
    }
    if bytes.get(*i) == Some(&b'.') {
        return Err(ExprError(format!(
            "malformed number literal at byte {start}"
        )));
    }

    let raw = &src[start..*i];
    if is_float {
        let val = raw
            .parse::<f64>()
            .map_err(|_| ExprError(format!("invalid float literal '{raw}'")))?;
        Ok(Token::Float(val))
    } else {
        let val = raw
            .parse::<i64>()
            .map_err(|_| ExprError(format!("invalid integer literal '{raw}'")))?;
        Ok(Token::Int(val))
    }
}

fn lex_ident_or_keyword(src: &str, i: &mut usize) -> Result<Token, ExprError> {
    let bytes = src.as_bytes();
    let start = *i;
    while *i < bytes.len() {
        let b = bytes[*i];
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
            *i += 1;
        } else if b == b'[' {
            *i += 1;
            let idx_start = *i;
            while *i < bytes.len() && bytes[*i].is_ascii_digit() {
                *i += 1;
            }
            if *i == idx_start || bytes.get(*i) != Some(&b']') {
                return Err(ExprError(format!(
                    "invalid array index in field path at byte {start}"
                )));
            }
            *i += 1;
        } else {
            break;
        }
    }

    let raw = &src[start..*i];
    let tok = match raw {
        "true" => Token::Bool(true),
        "false" => Token::Bool(false),
        "null" => Token::Null,
        _ => Token::Ident(raw.to_owned()),
    };
    Ok(tok)
}

// ============================================================================
// Recursive-Descent Parser
// ============================================================================

#[derive(Debug)]
struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos).cloned();
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn enter(&mut self) -> Result<(), ExprError> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(ExprError("expression nesting depth exceeded".to_owned()));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn parse_or(&mut self) -> Result<Ast, ExprError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = Ast::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Ast, ExprError> {
        let mut lhs = self.parse_eq()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.pos += 1;
            let rhs = self.parse_eq()?;
            lhs = Ast::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_eq(&mut self) -> Result<Ast, ExprError> {
        let mut lhs = self.parse_cmp()?;
        loop {
            let op = match self.peek() {
                Some(Token::Eq) => BinOp::Eq,
                Some(Token::Neq) => BinOp::Neq,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_cmp()?;
            lhs = Ast::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Ast, ExprError> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                Some(Token::Lt) => BinOp::Lt,
                Some(Token::Le) => BinOp::Le,
                Some(Token::Gt) => BinOp::Gt,
                Some(Token::Ge) => BinOp::Ge,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_add()?;
            lhs = Ast::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<Ast, ExprError> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(Token::Plus) => BinOp::Add,
                Some(Token::Minus) => BinOp::Sub,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = Ast::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Ast, ExprError> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Token::Star) => BinOp::Mul,
                Some(Token::Slash) => BinOp::Div,
                Some(Token::Percent) => BinOp::Rem,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = Ast::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            };
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Ast, ExprError> {
        let op = match self.peek() {
            Some(Token::Not) => Some(UnaryOp::Not),
            Some(Token::Minus) => Some(UnaryOp::Neg),
            _ => None,
        };
        if let Some(op) = op {
            self.pos += 1;
            self.enter()?;
            let expr = self.parse_unary();
            self.leave();
            return Ok(Ast::Unary {
                op,
                expr: Box::new(expr?),
            });
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Ast, ExprError> {
        let Some(tok) = self.advance() else {
            return Err(ExprError("unexpected end of expression".to_owned()));
        };
        match tok {
            Token::Str(s) => Ok(Ast::Literal(ExprValue::Str(s))),
            Token::Int(n) => Ok(Ast::Literal(ExprValue::Int(n))),
            Token::Float(f) => Ok(Ast::Literal(ExprValue::Float(f))),
            Token::Bool(b) => Ok(Ast::Literal(ExprValue::Bool(b))),
            Token::Null => Ok(Ast::Literal(ExprValue::Null)),
            Token::LParen => {
                self.enter()?;
                let inner = self.parse_or();
                self.leave();
                let expr = inner?;
                if !matches!(self.advance(), Some(Token::RParen)) {
                    return Err(ExprError("expected closing ')'".to_owned()));
                }
                Ok(expr)
            }
            Token::Ident(name) => {
                if matches!(self.peek(), Some(Token::LParen)) {
                    self.pos += 1;
                    let args = self.parse_args()?;
                    compile_call(&name, args)
                } else {
                    Ok(Ast::Field(name))
                }
            }
            other => Err(ExprError(format!("unexpected token {other:?}"))),
        }
    }

    fn parse_args(&mut self) -> Result<Vec<Ast>, ExprError> {
        self.enter()?;
        let mut args = Vec::new();
        if matches!(self.peek(), Some(Token::RParen)) {
            self.pos += 1;
            self.leave();
            return Ok(args);
        }
        loop {
            match self.parse_or() {
                Ok(node) => args.push(node),
                Err(err) => {
                    self.leave();
                    return Err(err);
                }
            }
            match self.advance() {
                Some(Token::Comma) => {}
                Some(Token::RParen) => {
                    self.leave();
                    return Ok(args);
                }
                _ => {
                    self.leave();
                    return Err(ExprError(
                        "expected ',' or ')' in function arguments".to_owned(),
                    ));
                }
            }
        }
    }
}

fn compile_call(name: &str, mut args: Vec<Ast>) -> Result<Ast, ExprError> {
    if name == "regex_replace" {
        if args.len() != 3 {
            return Err(ExprError(
                "function 'regex_replace' expects exactly 3 arguments".to_owned(),
            ));
        }
        let repl = args
            .pop()
            .ok_or_else(|| ExprError("missing repl".to_owned()))?;
        let pattern = args
            .pop()
            .ok_or_else(|| ExprError("missing pattern".to_owned()))?;
        let target = args
            .pop()
            .ok_or_else(|| ExprError("missing target".to_owned()))?;
        let compiled = match &pattern {
            Ast::Literal(ExprValue::Str(pat)) => {
                let re = MetaRegex::builder()
                    .build(pat)
                    .map_err(|e| ExprError(format!("invalid regex '{pat}': {e}")))?;
                Some(re)
            }
            _ => None,
        };
        return Ok(Ast::RegexReplace {
            target: Box::new(target),
            pattern: Box::new(pattern),
            repl: Box::new(repl),
            compiled,
        });
    }

    let (func, min_args, max_args) = lookup_builtin(name)?;
    if args.len() < min_args || max_args.is_some_and(|m| args.len() > m) {
        let spec = match max_args {
            Some(max) if max == min_args => format!("{min_args}"),
            Some(max) => format!("{min_args}..={max}"),
            None => format!("{min_args}+"),
        };
        return Err(ExprError(format!(
            "function '{name}' expects {spec} arguments, got {}",
            args.len()
        )));
    }
    Ok(Ast::Call { func, args })
}

fn lookup_builtin(name: &str) -> Result<(BuiltinFn, usize, Option<usize>), ExprError> {
    let entry = match name {
        "lower" => (BuiltinFn::Lower, 1, Some(1)),
        "upper" => (BuiltinFn::Upper, 1, Some(1)),
        "trim" => (BuiltinFn::Trim, 1, Some(1)),
        "substr" => (BuiltinFn::Substr, 2, Some(3)),
        "replace" => (BuiltinFn::Replace, 3, Some(3)),
        "split" => (BuiltinFn::Split, 3, Some(3)),
        "concat" => (BuiltinFn::Concat, 0, None),
        "len" => (BuiltinFn::Len, 1, Some(1)),
        "starts_with" => (BuiltinFn::StartsWith, 2, Some(2)),
        "ends_with" => (BuiltinFn::EndsWith, 2, Some(2)),
        "contains" => (BuiltinFn::Contains, 2, Some(2)),
        "base64_encode" => (BuiltinFn::Base64Encode, 1, Some(1)),
        "base64_decode" => (BuiltinFn::Base64Decode, 1, Some(1)),
        "url_decode" => (BuiltinFn::UrlDecode, 1, Some(1)),
        "sha256" => (BuiltinFn::Sha256, 1, Some(1)),
        "hmac_sha256" => (BuiltinFn::HmacSha256, 2, Some(2)),
        "json_get" => (BuiltinFn::JsonGet, 2, Some(2)),
        "int" => (BuiltinFn::Int, 1, Some(1)),
        "float" => (BuiltinFn::Float, 1, Some(1)),
        "str" => (BuiltinFn::Str, 1, Some(1)),
        "coalesce" => (BuiltinFn::Coalesce, 1, None),
        "clamp" => (BuiltinFn::Clamp, 3, Some(3)),
        "now_ms" => (BuiltinFn::NowMs, 0, Some(0)),
        "cidr_match" => (BuiltinFn::CidrMatch, 2, Some(2)),
        _ => return Err(ExprError(format!("unknown function '{name}'"))),
    };
    Ok(entry)
}

// ============================================================================
// Evaluation
// ============================================================================

fn eval_ast(node: &Ast, tape: &EventTape, event_idx: usize) -> ExprValue {
    match node {
        Ast::Literal(v) => v.clone(),
        Ast::Field(path) => resolve_field_path(tape, event_idx, path),
        Ast::Unary { op, expr } => {
            let v = eval_ast(expr, tape, event_idx);
            match op {
                UnaryOp::Not => ExprValue::Bool(!v.is_truthy()),
                UnaryOp::Neg => match v {
                    ExprValue::Int(n) => n.checked_neg().map_or(ExprValue::Null, ExprValue::Int),
                    ExprValue::Float(f) => ExprValue::Float(-f),
                    _ => ExprValue::Null,
                },
            }
        }
        Ast::Binary { op, lhs, rhs } => eval_binary(*op, lhs, rhs, tape, event_idx),
        Ast::Call { func, args } => eval_builtin(*func, args, tape, event_idx),
        Ast::RegexReplace {
            target,
            pattern,
            repl,
            compiled,
        } => {
            let input = eval_ast(target, tape, event_idx);
            let input_s = input.as_str();
            let repl_v = eval_ast(repl, tape, event_idx);
            let repl_s = repl_v.as_str();
            if let Some(re) = compiled {
                return ExprValue::Str(apply_regex_replace(&input_s, re, &repl_s));
            }
            let pat_v = eval_ast(pattern, tape, event_idx);
            let pat_s = pat_v.as_str();
            match MetaRegex::builder().build(&pat_s) {
                Ok(re) => ExprValue::Str(apply_regex_replace(&input_s, &re, &repl_s)),
                Err(_) => ExprValue::Str(input_s.into_owned()),
            }
        }
    }
}

fn eval_binary(op: BinOp, lhs: &Ast, rhs: &Ast, tape: &EventTape, event_idx: usize) -> ExprValue {
    match op {
        BinOp::Or => {
            if eval_ast(lhs, tape, event_idx).is_truthy() {
                ExprValue::Bool(true)
            } else {
                ExprValue::Bool(eval_ast(rhs, tape, event_idx).is_truthy())
            }
        }
        BinOp::And => {
            if eval_ast(lhs, tape, event_idx).is_truthy() {
                ExprValue::Bool(eval_ast(rhs, tape, event_idx).is_truthy())
            } else {
                ExprValue::Bool(false)
            }
        }
        BinOp::Eq => {
            let lv = eval_ast(lhs, tape, event_idx);
            let rv = eval_ast(rhs, tape, event_idx);
            ExprValue::Bool(values_eq(&lv, &rv))
        }
        BinOp::Neq => {
            let lv = eval_ast(lhs, tape, event_idx);
            let rv = eval_ast(rhs, tape, event_idx);
            ExprValue::Bool(!values_eq(&lv, &rv))
        }
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
            let lv = eval_ast(lhs, tape, event_idx);
            let rv = eval_ast(rhs, tape, event_idx);
            ExprValue::Bool(values_cmp(op, &lv, &rv))
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => {
            let lv = eval_ast(lhs, tape, event_idx);
            let rv = eval_ast(rhs, tape, event_idx);
            eval_arith(op, &lv, &rv)
        }
    }
}

#[allow(clippy::float_cmp, clippy::cast_precision_loss)]
fn values_eq(lhs: &ExprValue, rhs: &ExprValue) -> bool {
    match (lhs, rhs) {
        (ExprValue::Null, ExprValue::Null) => true,
        (ExprValue::Bool(a), ExprValue::Bool(b)) => a == b,
        (ExprValue::Int(a), ExprValue::Int(b)) => a == b,
        (ExprValue::Float(a), ExprValue::Float(b)) => a == b,
        (ExprValue::Int(a), ExprValue::Float(b)) => (*a as f64) == *b,
        (ExprValue::Float(a), ExprValue::Int(b)) => *a == (*b as f64),
        (ExprValue::Str(a), ExprValue::Str(b)) => a == b,
        _ => false,
    }
}

#[allow(clippy::cast_precision_loss)]
fn values_cmp(op: BinOp, lhs: &ExprValue, rhs: &ExprValue) -> bool {
    let ord = match (lhs, rhs) {
        (ExprValue::Int(a), ExprValue::Int(b)) => a.partial_cmp(b),
        (ExprValue::Float(a), ExprValue::Float(b)) => a.partial_cmp(b),
        (ExprValue::Int(a), ExprValue::Float(b)) => (*a as f64).partial_cmp(b),
        (ExprValue::Float(a), ExprValue::Int(b)) => a.partial_cmp(&(*b as f64)),
        (ExprValue::Str(a), ExprValue::Str(b)) => a.partial_cmp(b),
        (ExprValue::Bool(a), ExprValue::Bool(b)) => a.partial_cmp(b),
        _ => None,
    };
    let Some(ord) = ord else {
        return false;
    };
    match op {
        BinOp::Lt => ord.is_lt(),
        BinOp::Le => ord.is_le(),
        BinOp::Gt => ord.is_gt(),
        BinOp::Ge => ord.is_ge(),
        _ => false,
    }
}

#[allow(clippy::float_cmp, clippy::cast_precision_loss)]
fn eval_arith(op: BinOp, lhs: &ExprValue, rhs: &ExprValue) -> ExprValue {
    if matches!(op, BinOp::Add)
        && (matches!(lhs, ExprValue::Str(_)) || matches!(rhs, ExprValue::Str(_)))
    {
        let mut out = lhs.as_str().into_owned();
        out.push_str(&rhs.as_str());
        return ExprValue::Str(out);
    }

    match (lhs, rhs) {
        (ExprValue::Int(a), ExprValue::Int(b)) => match op {
            BinOp::Add => a.checked_add(*b).map_or(ExprValue::Null, ExprValue::Int),
            BinOp::Sub => a.checked_sub(*b).map_or(ExprValue::Null, ExprValue::Int),
            BinOp::Mul => a.checked_mul(*b).map_or(ExprValue::Null, ExprValue::Int),
            BinOp::Div => {
                if *b == 0 {
                    ExprValue::Null
                } else {
                    a.checked_div(*b).map_or(ExprValue::Null, ExprValue::Int)
                }
            }
            BinOp::Rem => {
                if *b == 0 {
                    ExprValue::Null
                } else {
                    a.checked_rem(*b).map_or(ExprValue::Null, ExprValue::Int)
                }
            }
            _ => ExprValue::Null,
        },
        (ExprValue::Float(_) | ExprValue::Int(_), ExprValue::Float(_) | ExprValue::Int(_)) => {
            let Some(a) = lhs.as_f64() else {
                return ExprValue::Null;
            };
            let Some(b) = rhs.as_f64() else {
                return ExprValue::Null;
            };
            match op {
                BinOp::Add => ExprValue::Float(a + b),
                BinOp::Sub => ExprValue::Float(a - b),
                BinOp::Mul => ExprValue::Float(a * b),
                BinOp::Div => {
                    if b == 0.0 {
                        ExprValue::Null
                    } else {
                        ExprValue::Float(a / b)
                    }
                }
                BinOp::Rem => {
                    if b == 0.0 {
                        ExprValue::Null
                    } else {
                        ExprValue::Float(a % b)
                    }
                }
                _ => ExprValue::Null,
            }
        }
        _ => ExprValue::Null,
    }
}

fn eval_builtin(func: BuiltinFn, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    match func {
        BuiltinFn::Coalesce => {
            for arg in args {
                let v = eval_ast(arg, tape, event_idx);
                if !matches!(v, ExprValue::Null) {
                    return v;
                }
            }
            ExprValue::Null
        }
        BuiltinFn::Concat => {
            let mut out = String::new();
            for arg in args {
                let v = eval_ast(arg, tape, event_idx);
                out.push_str(&v.as_str());
            }
            ExprValue::Str(out)
        }
        BuiltinFn::NowMs => {
            let ms = unix_now_ns() / 1_000_000;
            ExprValue::Int(i64::try_from(ms).unwrap_or(i64::MAX))
        }
        BuiltinFn::Lower
        | BuiltinFn::Upper
        | BuiltinFn::Trim
        | BuiltinFn::Substr
        | BuiltinFn::Replace
        | BuiltinFn::Split
        | BuiltinFn::Len
        | BuiltinFn::StartsWith
        | BuiltinFn::EndsWith
        | BuiltinFn::Contains => eval_string_builtin(func, args, tape, event_idx),
        BuiltinFn::Base64Encode
        | BuiltinFn::Base64Decode
        | BuiltinFn::UrlDecode
        | BuiltinFn::Sha256
        | BuiltinFn::HmacSha256
        | BuiltinFn::JsonGet => eval_encoding_builtin(func, args, tape, event_idx),
        BuiltinFn::Int | BuiltinFn::Float | BuiltinFn::Str | BuiltinFn::Clamp => {
            eval_conv_builtin(func, args, tape, event_idx)
        }
        BuiltinFn::CidrMatch => {
            let ip = eval_ast(&args[0], tape, event_idx);
            let cidr = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(match_cidr(&ip.as_str(), &cidr.as_str()))
        }
    }
}

fn eval_string_builtin(
    func: BuiltinFn,
    args: &[Ast],
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    let first = eval_ast(&args[0], tape, event_idx);
    let s = first.as_str();
    match func {
        BuiltinFn::Lower => ExprValue::Str(s.to_lowercase()),
        BuiltinFn::Upper => ExprValue::Str(s.to_uppercase()),
        BuiltinFn::Trim => ExprValue::Str(s.trim().to_owned()),
        BuiltinFn::Len => ExprValue::Int(i64::try_from(s.chars().count()).unwrap_or(i64::MAX)),
        BuiltinFn::Substr => {
            let Some(start) = eval_ast(&args[1], tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            let len = match args.get(2) {
                Some(len_ast) => {
                    let Some(l) = eval_ast(len_ast, tape, event_idx).as_i64() else {
                        return ExprValue::Null;
                    };
                    Some(l)
                }
                None => None,
            };
            ExprValue::Str(substr_chars(&s, start, len))
        }
        BuiltinFn::Replace => {
            let from = eval_ast(&args[1], tape, event_idx);
            let to = eval_ast(&args[2], tape, event_idx);
            ExprValue::Str(s.replace(from.as_str().as_ref(), to.as_str().as_ref()))
        }
        BuiltinFn::Split => {
            let delim = eval_ast(&args[1], tape, event_idx);
            let delim_s = delim.as_str();
            let Some(idx_raw) = eval_ast(&args[2], tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            let Ok(idx) = usize::try_from(idx_raw) else {
                return ExprValue::Null;
            };
            if delim_s.is_empty() {
                return ExprValue::Null;
            }
            s.split(delim_s.as_ref())
                .nth(idx)
                .map_or(ExprValue::Null, |part| ExprValue::Str(part.to_owned()))
        }
        BuiltinFn::StartsWith => {
            let p = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(s.starts_with(p.as_str().as_ref()))
        }
        BuiltinFn::EndsWith => {
            let p = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(s.ends_with(p.as_str().as_ref()))
        }
        BuiltinFn::Contains => {
            let sub = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(s.contains(sub.as_str().as_ref()))
        }
        _ => ExprValue::Null,
    }
}

fn eval_encoding_builtin(
    func: BuiltinFn,
    args: &[Ast],
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    let first = eval_ast(&args[0], tape, event_idx);
    let s = first.as_str();
    match func {
        BuiltinFn::Base64Encode => ExprValue::Str(encode_base64(s.as_bytes())),
        BuiltinFn::Base64Decode => decode_base64(&s).map_or(ExprValue::Null, |bytes| {
            ExprValue::Str(String::from_utf8_lossy(&bytes).into_owned())
        }),
        BuiltinFn::UrlDecode => ExprValue::Str(percent_decode(&s)),
        BuiltinFn::Sha256 => ExprValue::Str(hex_encode(
            digest::digest(&digest::SHA256, s.as_bytes()).as_ref(),
        )),
        BuiltinFn::HmacSha256 => {
            let key_arg = eval_ast(&args[1], tape, event_idx);
            let key_or_env = key_arg.as_str();
            let resolved_key = if key_or_env.is_empty() {
                String::new()
            } else {
                std::env::var(key_or_env.as_ref()).unwrap_or_else(|_| key_or_env.into_owned())
            };
            let key = hmac::Key::new(hmac::HMAC_SHA256, resolved_key.as_bytes());
            let tag = hmac::sign(&key, s.as_bytes());
            ExprValue::Str(hex_encode(tag.as_ref()))
        }
        BuiltinFn::JsonGet => {
            let path = eval_ast(&args[1], tape, event_idx);
            resolve_json_path(s.as_bytes(), &path.as_str())
        }
        _ => ExprValue::Null,
    }
}

fn eval_conv_builtin(
    func: BuiltinFn,
    args: &[Ast],
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    let first = eval_ast(&args[0], tape, event_idx);
    match func {
        BuiltinFn::Int => first.as_i64().map_or(ExprValue::Null, ExprValue::Int),
        BuiltinFn::Float => first.as_f64().map_or(ExprValue::Null, ExprValue::Float),
        BuiltinFn::Str => ExprValue::Str(first.as_str().into_owned()),
        BuiltinFn::Clamp => {
            let lo = eval_ast(&args[1], tape, event_idx);
            let hi = eval_ast(&args[2], tape, event_idx);
            if let (ExprValue::Int(n), ExprValue::Int(l), ExprValue::Int(h)) = (&first, &lo, &hi) {
                let (min_v, max_v) = if l <= h { (*l, *h) } else { (*h, *l) };
                return ExprValue::Int((*n).clamp(min_v, max_v));
            }
            let (Some(n), Some(l), Some(h)) = (first.as_f64(), lo.as_f64(), hi.as_f64()) else {
                return ExprValue::Null;
            };
            if n.is_nan() || l.is_nan() || h.is_nan() {
                return ExprValue::Null;
            }
            let (min_v, max_v) = if l <= h { (l, h) } else { (h, l) };
            ExprValue::Float(n.clamp(min_v, max_v))
        }
        _ => ExprValue::Null,
    }
}

// ============================================================================
// Built-in Helpers (Regex, String, URL, CIDR)
// ============================================================================

fn substr_chars(s: &str, start: i64, len: Option<i64>) -> String {
    let skip = if start >= 0 {
        usize::try_from(start).unwrap_or(usize::MAX)
    } else {
        let total = s.chars().count();
        let back = usize::try_from(start.unsigned_abs()).unwrap_or(usize::MAX);
        total.saturating_sub(back)
    };
    match len {
        None => s.chars().skip(skip).collect(),
        Some(l) if l <= 0 => String::new(),
        Some(l) => {
            let take = usize::try_from(l).unwrap_or(usize::MAX);
            s.chars().skip(skip).take(take).collect()
        }
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn apply_regex_replace(input: &str, re: &MetaRegex, repl: &str) -> String {
    let hay = input.as_bytes();
    let mut cache = re.create_cache();
    let mut caps = re.create_captures();
    let mut out = Vec::with_capacity(hay.len());
    let mut cursor = 0usize;
    let mut last_copied = 0usize;

    while cursor <= hay.len() {
        let inp = Input::new(hay).span(cursor..hay.len());
        re.search_captures_with(&mut cache, &inp, &mut caps);
        if !caps.is_match() {
            break;
        }
        let Some(full) = caps.get_group(0) else {
            break;
        };
        out.extend_from_slice(&hay[last_copied..full.start]);
        expand_replacement(hay, &caps, repl, &mut out);
        last_copied = full.end;
        if full.end > full.start {
            cursor = full.end;
        } else if full.end >= hay.len() {
            break;
        } else {
            let step = input
                .get(full.end..)
                .and_then(|s| s.chars().next())
                .map_or(1, char::len_utf8);
            cursor = full.end.saturating_add(step);
        }
    }
    out.extend_from_slice(&hay[last_copied..]);
    String::from_utf8_lossy(&out).into_owned()
}

fn expand_replacement(hay: &[u8], caps: &Captures, repl: &str, out: &mut Vec<u8>) {
    let bytes = repl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'$' || i + 1 >= bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let next = bytes[i + 1];
        if next == b'$' {
            out.push(b'$');
            i += 2;
        } else if next == b'{' {
            if let Some(rel_end) = bytes[i + 2..].iter().position(|&b| b == b'}') {
                let inner = &bytes[i + 2..i + 2 + rel_end];
                if let Some(group_idx) = std::str::from_utf8(inner)
                    .ok()
                    .and_then(|idx_str| idx_str.parse::<usize>().ok())
                {
                    if let Some(span) = caps.get_group(group_idx) {
                        out.extend_from_slice(&hay[span.start..span.end]);
                    }
                    i += 3 + rel_end;
                    continue;
                }
            }
            out.push(b'$');
            i += 1;
        } else if next.is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if let Some(span) = std::str::from_utf8(&bytes[i + 1..j])
                .ok()
                .and_then(|idx_str| idx_str.parse::<usize>().ok())
                .and_then(|group_idx| caps.get_group(group_idx))
            {
                out.extend_from_slice(&hay[span.start..span.end]);
            }
            i = j;
        } else {
            out.push(b'$');
            i += 1;
        }
    }
}

fn match_cidr(ip_str: &str, cidr_str: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let Some((net_str, prefix_str)) = cidr_str.trim().split_once('/') else {
        return false;
    };
    if prefix_str.contains('/') {
        return false;
    }
    let Ok(net) = net_str.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) if prefix <= 32 => {
            if prefix == 0 {
                true
            } else {
                let mask = u32::MAX << (32 - prefix);
                (u32::from(ip4) & mask) == (u32::from(net4) & mask)
            }
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) if prefix <= 128 => {
            if prefix == 0 {
                true
            } else {
                let mask = u128::MAX << (128 - prefix);
                (u128::from(ip6) & mask) == (u128::from(net6) & mask)
            }
        }
        _ => false,
    }
}

// ============================================================================
// EventTape Field Resolution & Nested JSON Path Traversal
// ============================================================================

fn field_value_to_expr(tape: &EventTape, fv: FieldValue) -> ExprValue {
    match fv {
        FieldValue::Str(r) => ExprValue::Str(String::from_utf8_lossy(tape.slice(r)).into_owned()),
        FieldValue::Int(n) => ExprValue::Int(n),
        FieldValue::Float(f) => ExprValue::Float(f),
        FieldValue::Bool(b) => ExprValue::Bool(b),
        FieldValue::Null => ExprValue::Null,
    }
}

fn resolve_field_path(tape: &EventTape, event_idx: usize, path: &str) -> ExprValue {
    if let Some(fv) = tape.get_field(event_idx, path.as_bytes()) {
        return field_value_to_expr(tape, fv);
    }
    let Some(ev) = tape.event(event_idx) else {
        return ExprValue::Null;
    };
    match path {
        "service" => {
            return ExprValue::Str(String::from_utf8_lossy(tape.slice(ev.service)).into_owned());
        }
        "severity" => return ExprValue::Int(i64::from(ev.severity)),
        "body" | "_raw" => {
            return ExprValue::Str(String::from_utf8_lossy(tape.slice(ev.body)).into_owned());
        }
        "timestamp_ns" => {
            return ExprValue::Int(i64::try_from(ev.timestamp_ns).unwrap_or(i64::MAX));
        }
        _ => {}
    }

    for (prefix, remainder) in candidate_prefixes(path) {
        if let Some(FieldValue::Str(r)) = tape.get_field(event_idx, prefix.as_bytes()) {
            let trimmed = trim_ascii_bytes(tape.slice(r));
            if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
                return resolve_json_path(trimmed, remainder);
            }
        } else if prefix == "body" || prefix == "_raw" {
            let trimmed = trim_ascii_bytes(tape.slice(ev.body));
            if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
                return resolve_json_path(trimmed, remainder);
            }
        }
    }

    let body = trim_ascii_bytes(tape.slice(ev.body));
    if body.starts_with(b"{") || body.starts_with(b"[") {
        resolve_json_path(body, path)
    } else {
        ExprValue::Null
    }
}

fn candidate_prefixes(path: &str) -> Vec<(&str, &str)> {
    let bytes = path.as_bytes();
    let mut out = Vec::new();
    for (idx, &b) in bytes.iter().enumerate().rev() {
        if idx == 0 {
            continue;
        }
        if b == b'.' && idx + 1 < bytes.len() {
            out.push((&path[..idx], &path[idx + 1..]));
        } else if b == b'[' {
            out.push((&path[..idx], &path[idx..]));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathSeg<'a> {
    Key(&'a str),
    Index(usize),
}

fn parse_json_path(path: &str) -> Option<Vec<PathSeg<'_>>> {
    if path.is_empty() {
        return None;
    }
    let bytes = path.as_bytes();
    let mut segs = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if segs.len() >= MAX_PATH_DEPTH {
            return None;
        }
        if bytes[i] == b'.' {
            if i == 0 || i + 1 >= bytes.len() || bytes[i + 1] == b'.' {
                return None;
            }
            i += 1;
            continue;
        }
        if bytes[i] == b'[' {
            let start = i + 1;
            let rel_end = path[start..].find(']')?;
            let idx = path[start..start + rel_end].parse::<usize>().ok()?;
            segs.push(PathSeg::Index(idx));
            i = start + rel_end + 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
            i += 1;
        }
        if i == start {
            return None;
        }
        segs.push(PathSeg::Key(&path[start..i]));
    }
    if segs.is_empty() { None } else { Some(segs) }
}

fn resolve_json_path(json: &[u8], path: &str) -> ExprValue {
    let Some(segs) = parse_json_path(path) else {
        return ExprValue::Null;
    };
    let mut current = trim_ascii_bytes(json);

    for seg in segs {
        match seg {
            PathSeg::Key(key) => {
                if !current.starts_with(b"{") {
                    return ExprValue::Null;
                }
                let mut found = None;
                let ok = mini_json::for_each_object_field(current, |k, v| {
                    if k == key {
                        found = Some(v);
                    }
                });
                if !ok {
                    return ExprValue::Null;
                }
                let Some(next) = found else {
                    return ExprValue::Null;
                };
                current = trim_ascii_bytes(next);
            }
            PathSeg::Index(idx) => {
                if !current.starts_with(b"[") {
                    return ExprValue::Null;
                }
                let mut found = None;
                let mut cur_idx = 0usize;
                let ok = mini_json::for_each_array_item(current, |item| {
                    if cur_idx == idx {
                        found = Some(item);
                    }
                    cur_idx += 1;
                });
                if !ok {
                    return ExprValue::Null;
                }
                let Some(next) = found else {
                    return ExprValue::Null;
                };
                current = trim_ascii_bytes(next);
            }
        }
    }
    json_raw_to_expr(current)
}

fn json_raw_to_expr(raw: &[u8]) -> ExprValue {
    let trimmed = trim_ascii_bytes(raw);
    if trimmed.is_empty() || trimmed == b"null" {
        return ExprValue::Null;
    }
    if trimmed == b"true" {
        return ExprValue::Bool(true);
    }
    if trimmed == b"false" {
        return ExprValue::Bool(false);
    }
    if trimmed.starts_with(b"\"") {
        let mut pos = 0usize;
        return mini_json::parse_string(trimmed, &mut pos).map_or(ExprValue::Null, ExprValue::Str);
    }
    if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        return ExprValue::Str(String::from_utf8_lossy(trimmed).into_owned());
    }
    let Ok(num_str) = std::str::from_utf8(trimmed) else {
        return ExprValue::Null;
    };
    if !num_str.contains(['.', 'e', 'E']) {
        return match num_str.parse::<i64>() {
            Ok(n) => ExprValue::Int(n),
            Err(_) => num_str
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .map_or(ExprValue::Null, ExprValue::Float),
        };
    }
    num_str
        .parse::<f64>()
        .ok()
        .filter(|f| f.is_finite())
        .map_or(ExprValue::Null, ExprValue::Float)
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some(first) = bytes.first() {
        if first.is_ascii_whitespace() {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

// ============================================================================
// Safe Dynamic Template Interpolation
// ============================================================================

/// Returns `true` if `tmpl` contains at least one non-empty `${key}` placeholder.
pub fn has_template_vars(tmpl: &str) -> bool {
    let bytes = tmpl.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'{' {
            if let Some(rel_end) = tmpl[i + 2..].find('}') {
                if rel_end > 0 {
                    return true;
                }
                i += 3;
                continue;
            }
            return false;
        }
        i += 1;
    }
    false
}

/// Replaces `${key}` placeholders in `tmpl` using `lookup`, strictly sanitizing each
/// substituted segment to safe `ASCII` `[A-Za-z0-9._-]`.
///
/// Unsafe bytes are mapped to `_`, leading/trailing dots are stripped, segments
/// containing `..` are rejected, lengths are capped at 128 bytes, and empty or
/// rejected values fall back to `fallback`.
pub fn interpolate_template<'a, F>(tmpl: &str, lookup: F, fallback: &str) -> String
where
    F: Fn(&str) -> Option<&'a str>,
{
    let bytes = tmpl.as_bytes();
    let mut out = String::with_capacity(tmpl.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let placeholder = tmpl[i..]
            .strip_prefix("${")
            .and_then(|rest| rest.find('}').map(|end| (&rest[..end], end)));
        if let Some((key, rel_end)) = placeholder {
            if key.is_empty() {
                out.push_str("${}");
            } else {
                let raw = lookup(key).unwrap_or("");
                out.push_str(&sanitize_template_segment(raw, fallback));
            }
            i += 3 + rel_end;
            continue;
        }
        let Some(c) = tmpl[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn sanitize_template_segment(raw: &str, fallback: &str) -> String {
    if raw.contains("../") || raw.contains("..\\") {
        return fallback.to_owned();
    }
    let mut sanitized = String::with_capacity(raw.len().min(MAX_TEMPLATE_SEGMENT_BYTES));
    for &b in raw.as_bytes() {
        let safe = if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            b as char
        } else {
            '_'
        };
        sanitized.push(safe);
    }
    let trimmed = sanitized.trim_matches('.');
    if trimmed.is_empty() || trimmed.contains("..") {
        return fallback.to_owned();
    }
    let mut capped = trimmed.to_owned();
    if capped.len() > MAX_TEMPLATE_SEGMENT_BYTES {
        capped.truncate(MAX_TEMPLATE_SEGMENT_BYTES);
    }
    let final_seg = capped.trim_end_matches('.');
    if final_seg.is_empty() {
        fallback.to_owned()
    } else {
        final_seg.to_owned()
    }
}

// ============================================================================
// Bounded JSON Array Unwind
// ============================================================================

/// Extracts up to `max_items` elements from a `JSON` array byte slice without
/// panicking on malformed or deeply nested inputs.
///
/// String scalar elements are unescaped and unquoted; all other elements are
/// returned as their exact raw `JSON` byte spans.
pub fn unwind_json_array(raw: &[u8], max_items: usize) -> Vec<Vec<u8>> {
    if max_items == 0 {
        return Vec::new();
    }
    let mut pos = 0usize;
    mini_json::skip_ws(raw, &mut pos);
    if raw.get(pos) != Some(&b'[') {
        return Vec::new();
    }
    pos += 1;
    mini_json::skip_ws(raw, &mut pos);
    if raw.get(pos) == Some(&b']') {
        return Vec::new();
    }

    let mut out = Vec::new();
    while out.len() < max_items {
        let Some((vs, ve)) = mini_json::skip_value(raw, &mut pos, 0) else {
            break;
        };
        let elem = &raw[vs..ve];
        if elem.starts_with(b"\"") {
            let mut p = 0usize;
            let Some(s) = mini_json::parse_string(elem, &mut p) else {
                break;
            };
            out.push(s.into_bytes());
        } else {
            out.push(elem.to_vec());
        }
        if out.len() >= max_items {
            break;
        }
        mini_json::skip_ws(raw, &mut pos);
        if raw.get(pos) == Some(&b',') {
            pos += 1;
        } else {
            break;
        }
    }
    out
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tape::EventKind;

    fn sample_tape() -> EventTape {
        let mut tape = EventTape::default();
        let body = br#"{"http":{"status_code":503,"path":"/api/v1"},"user":{"roles":["admin","ops"],"active":true,"score":9.5,"note":null},"nested":{"a":[10,20,30]}}"#;
        let idx = tape.push_event(
            EventKind::Log,
            1_700_000_000_000_000_000,
            17,
            b"payments",
            body,
        );
        let _ = tape.set_field(idx, b"count", FieldValue::Int(42));
        let _ = tape.set_field(idx, b"ratio", FieldValue::Float(2.5));
        let _ = tape.set_field(idx, b"ok", FieldValue::Bool(true));
        let _ = tape.set_field(idx, b"empty", FieldValue::Null);
        let _ = tape.set_str(idx, b"msg", b"  Hello, World!  ");
        let _ = tape.set_str(idx, b"request", br#"{"headers":{"x_id":"req-99"}}"#);
        let _ = tape.set_str(idx, b"ip", b"10.20.30.40");
        let _ = tape.set_str(idx, b"ip6", b"2001:db8::42");
        let _ = tape.set_str(idx, b"exact.key", b"exact-val");
        tape
    }

    fn eval_src(src: &str, tape: &EventTape) -> Result<ExprValue, ExprError> {
        Ok(CompiledExpr::compile(src)?.eval(tape, 0))
    }

    #[test]
    fn expr_value_helpers_and_tape_write() {
        assert!(!ExprValue::Null.is_truthy());
        assert!(!ExprValue::Bool(false).is_truthy());
        assert!(ExprValue::Bool(true).is_truthy());
        assert!(!ExprValue::Int(0).is_truthy());
        assert!(ExprValue::Int(-1).is_truthy());
        assert!(!ExprValue::Float(0.0).is_truthy());
        assert!(!ExprValue::Float(f64::NAN).is_truthy());
        assert!(ExprValue::Float(0.5).is_truthy());
        assert!(!ExprValue::Str(String::new()).is_truthy());
        assert!(ExprValue::Str("x".to_owned()).is_truthy());

        assert_eq!(ExprValue::Str("hi".to_owned()).as_str(), "hi");
        assert_eq!(ExprValue::Int(7).as_str(), "7");
        assert_eq!(ExprValue::Float(1.5).as_str(), "1.5");
        assert_eq!(ExprValue::Bool(true).as_str(), "true");
        assert_eq!(ExprValue::Bool(false).as_str(), "false");
        assert_eq!(ExprValue::Null.as_str(), "");

        assert_eq!(ExprValue::Int(9).as_i64(), Some(9));
        assert_eq!(ExprValue::Float(9.9).as_i64(), Some(9));
        assert_eq!(ExprValue::Float(f64::INFINITY).as_i64(), None);
        assert_eq!(ExprValue::Float(1e30).as_i64(), None);
        assert_eq!(ExprValue::Bool(true).as_i64(), Some(1));
        assert_eq!(ExprValue::Bool(false).as_i64(), Some(0));
        assert_eq!(ExprValue::Str(" 42 ".to_owned()).as_i64(), Some(42));
        assert_eq!(ExprValue::Str("42.7".to_owned()).as_i64(), Some(42));
        assert_eq!(ExprValue::Str("nope".to_owned()).as_i64(), None);
        assert_eq!(ExprValue::Null.as_i64(), None);

        assert_eq!(ExprValue::Float(3.5).as_f64(), Some(3.5));
        assert_eq!(ExprValue::Int(4).as_f64(), Some(4.0));
        assert_eq!(ExprValue::Bool(true).as_f64(), Some(1.0));
        assert_eq!(ExprValue::Bool(false).as_f64(), Some(0.0));
        assert_eq!(ExprValue::Str(" 2.25 ".to_owned()).as_f64(), Some(2.25));
        assert_eq!(ExprValue::Null.as_f64(), None);

        let mut tape = sample_tape();
        ExprValue::Str("abc".to_owned()).to_field_value(&mut tape, 0, b"k_str");
        ExprValue::Int(5).to_field_value(&mut tape, 0, b"k_int");
        ExprValue::Float(1.25).to_field_value(&mut tape, 0, b"k_flt");
        ExprValue::Bool(false).to_field_value(&mut tape, 0, b"k_bool");
        ExprValue::Null.to_field_value(&mut tape, 0, b"k_null");
        assert_eq!(tape.get_str(0, b"k_str"), Some(b"abc".as_slice()));
        assert_eq!(tape.get_field(0, b"k_int"), Some(FieldValue::Int(5)));
        assert_eq!(tape.get_field(0, b"k_flt"), Some(FieldValue::Float(1.25)));
        assert_eq!(tape.get_field(0, b"k_bool"), Some(FieldValue::Bool(false)));
        assert_eq!(tape.get_field(0, b"k_null"), Some(FieldValue::Null));

        let err = ExprError("boom".to_owned());
        assert_eq!(err.to_string(), "boom");
        let _: &dyn std::error::Error = &err;
    }

    #[test]
    fn literals_escapes_and_field_paths() -> Result<(), ExprError> {
        let tape = sample_tape();
        assert_eq!(
            eval_src(r#""a\nb\tc\r\"\\\'""#, &tape)?,
            ExprValue::Str("a\nb\tc\r\"\\'".to_owned())
        );
        assert_eq!(
            eval_src(r"'\d+'", &tape)?,
            ExprValue::Str(r"\d+".to_owned())
        );
        assert_eq!(eval_src("123", &tape)?, ExprValue::Int(123));
        assert_eq!(eval_src("1.5e2", &tape)?, ExprValue::Float(150.0));
        assert_eq!(eval_src("1e-1", &tape)?, ExprValue::Float(0.1));
        assert_eq!(eval_src("true", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("false", &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src("null", &tape)?, ExprValue::Null);

        assert_eq!(
            eval_src("service", &tape)?,
            ExprValue::Str("payments".to_owned())
        );
        assert_eq!(eval_src("severity", &tape)?, ExprValue::Int(17));
        assert_eq!(
            eval_src("timestamp_ns", &tape)?,
            ExprValue::Int(1_700_000_000_000_000_000)
        );
        assert_eq!(eval_src("body == _raw", &tape)?, ExprValue::Bool(true));
        assert_eq!(
            eval_src("exact.key", &tape)?,
            ExprValue::Str("exact-val".to_owned())
        );
        assert_eq!(eval_src("count", &tape)?, ExprValue::Int(42));
        assert_eq!(eval_src("ratio", &tape)?, ExprValue::Float(2.5));
        assert_eq!(eval_src("ok", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("empty", &tape)?, ExprValue::Null);

        assert_eq!(eval_src("http.status_code", &tape)?, ExprValue::Int(503));
        assert_eq!(
            eval_src("body.http.path", &tape)?,
            ExprValue::Str("/api/v1".to_owned())
        );
        assert_eq!(
            eval_src("user.roles[0]", &tape)?,
            ExprValue::Str("admin".to_owned())
        );
        assert_eq!(
            eval_src("user.roles[1]", &tape)?,
            ExprValue::Str("ops".to_owned())
        );
        assert_eq!(eval_src("user.roles[9]", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("user.active", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("user.score", &tape)?, ExprValue::Float(9.5));
        assert_eq!(eval_src("user.note", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("nested.a[2]", &tape)?, ExprValue::Int(30));
        assert_eq!(
            eval_src("request.headers.x_id", &tape)?,
            ExprValue::Str("req-99".to_owned())
        );
        assert_eq!(eval_src("missing.path", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("msg.sub", &tape)?, ExprValue::Null);
        assert_eq!(
            CompiledExpr::compile("service")?.eval(&tape, 99),
            ExprValue::Null
        );

        let non_json_tape = {
            let mut t = EventTape::default();
            let _ = t.push_event(EventKind::Log, 0, 9, b"svc", b"plain text");
            t
        };
        assert_eq!(eval_src("foo.bar", &non_json_tape)?, ExprValue::Null);
        Ok(())
    }

    #[test]
    fn operators_precedence_and_short_circuit() -> Result<(), ExprError> {
        let tape = sample_tape();
        assert_eq!(eval_src("1 + 2 * 3", &tape)?, ExprValue::Int(7));
        assert_eq!(eval_src("(1 + 2) * 3", &tape)?, ExprValue::Int(9));
        assert_eq!(eval_src("10 - 3 - 2", &tape)?, ExprValue::Int(5));
        assert_eq!(eval_src("10 / 4", &tape)?, ExprValue::Int(2));
        assert_eq!(eval_src("10.0 / 4", &tape)?, ExprValue::Float(2.5));
        assert_eq!(eval_src("10 % 3", &tape)?, ExprValue::Int(1));
        assert_eq!(eval_src("5.5 % 2.0", &tape)?, ExprValue::Float(1.5));
        assert_eq!(eval_src("10 / 0", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("10 % 0", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("10.0 / 0.0", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("10.0 % 0.0", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("true - 1", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("2 + 1.5", &tape)?, ExprValue::Float(3.5));
        assert_eq!(eval_src("2.5 - 1", &tape)?, ExprValue::Float(1.5));
        assert_eq!(eval_src("2.5 * 2", &tape)?, ExprValue::Float(5.0));
        assert_eq!(
            eval_src(r#""id=" + 42"#, &tape)?,
            ExprValue::Str("id=42".to_owned())
        );
        assert_eq!(
            eval_src(r#"42 + "ms""#, &tape)?,
            ExprValue::Str("42ms".to_owned())
        );
        assert_eq!(eval_src("-5", &tape)?, ExprValue::Int(-5));
        assert_eq!(eval_src("-2.5", &tape)?, ExprValue::Float(-2.5));
        assert_eq!(eval_src("-true", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("!false", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("!null", &tape)?, ExprValue::Bool(true));

        assert_eq!(eval_src("null == null", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("null != 1", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("1 == 1.0", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("1.0 == 1", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("1.5 == 1.5", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("true == true", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src(r#""1" == 1"#, &tape)?, ExprValue::Bool(false));
        assert_eq!(
            eval_src("1 < 2 && 2 <= 2 && 3 > 2 && 3 >= 3", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("1 < 1.5 && 2.5 > 2 && 1.0 <= 1.0", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src(r#""a" < "b" && false < true"#, &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(eval_src("null < 1", &tape)?, ExprValue::Bool(false));
        assert_eq!(
            eval_src("true || (1 / 0 == 0)", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("false && (1 / 0 == 0)", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(eval_src("false || true", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("true && false", &tape)?, ExprValue::Bool(false));
        assert!(
            CompiledExpr::compile("severity >= 17 && http.status_code == 503")?.eval_bool(&tape, 0)
        );
        assert!(!CompiledExpr::compile("severity < 10")?.eval_bool(&tape, 0));
        Ok(())
    }

    #[test]
    fn string_and_regex_builtins() -> Result<(), ExprError> {
        let tape = sample_tape();
        assert_eq!(
            eval_src("lower('AbC')", &tape)?,
            ExprValue::Str("abc".to_owned())
        );
        assert_eq!(
            eval_src("upper('AbC')", &tape)?,
            ExprValue::Str("ABC".to_owned())
        );
        assert_eq!(
            eval_src("trim(msg)", &tape)?,
            ExprValue::Str("Hello, World!".to_owned())
        );
        assert_eq!(
            eval_src("substr('abcdef', 1, 3)", &tape)?,
            ExprValue::Str("bcd".to_owned())
        );
        assert_eq!(
            eval_src("substr('abcdef', 2)", &tape)?,
            ExprValue::Str("cdef".to_owned())
        );
        assert_eq!(
            eval_src("substr('abcdef', -2)", &tape)?,
            ExprValue::Str("ef".to_owned())
        );
        assert_eq!(
            eval_src("substr('abcdef', 1, 0)", &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(eval_src("substr('abcdef', 'bad')", &tape)?, ExprValue::Null);
        assert_eq!(
            eval_src("substr('abcdef', 0, 'bad')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src("replace('foo-bar-foo', 'foo', 'baz')", &tape)?,
            ExprValue::Str("baz-bar-baz".to_owned())
        );
        assert_eq!(
            eval_src(
                "regex_replace('id=123 num=45', '([a-z]+)=(\\d+)', '$1:${2}:$$')",
                &tape
            )?,
            ExprValue::Str("id:123:$ num:45:$".to_owned())
        );
        assert_eq!(
            eval_src("regex_replace('ab', '', '-')", &tape)?,
            ExprValue::Str("-a-b-".to_owned())
        );
        assert_eq!(
            eval_src("regex_replace('abc', 'a', '$x')", &tape)?,
            ExprValue::Str("$xbc".to_owned())
        );
        assert_eq!(
            eval_src("regex_replace('abc', 'a', '${bad}')", &tape)?,
            ExprValue::Str("${bad}bc".to_owned())
        );
        assert_eq!(
            eval_src("regex_replace('a1b2', concat('\\\\', 'd+'), 'X')", &tape)?,
            ExprValue::Str("aXbX".to_owned())
        );
        assert!(eval_src("regex_replace('a1', '[invalid', 'X')", &tape).is_err());
        assert_eq!(
            eval_src("regex_replace('a1', concat('[', 'bad'), 'X')", &tape)?,
            ExprValue::Str("a1".to_owned())
        );
        assert_eq!(
            eval_src("split('a,b,c', ',', 1)", &tape)?,
            ExprValue::Str("b".to_owned())
        );
        assert_eq!(eval_src("split('a,b', ',', 5)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("split('a,b', ',', -1)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("split('a,b', '', 0)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("split('a,b', ',', 'x')", &tape)?, ExprValue::Null);
        assert_eq!(
            eval_src("concat('a', 1, null, true)", &tape)?,
            ExprValue::Str("a1true".to_owned())
        );
        assert_eq!(eval_src("concat()", &tape)?, ExprValue::Str(String::new()));
        assert_eq!(eval_src("len('café')", &tape)?, ExprValue::Int(4));
        assert_eq!(
            eval_src("starts_with(service, 'pay')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("ends_with(service, 'ments')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("contains(service, 'ym')", &tape)?,
            ExprValue::Bool(true)
        );
        Ok(())
    }

    #[test]
    fn encoding_crypto_and_json_builtins() -> Result<(), ExprError> {
        let tape = sample_tape();
        assert_eq!(
            eval_src("base64_encode('hello')", &tape)?,
            ExprValue::Str("aGVsbG8=".to_owned())
        );
        assert_eq!(
            eval_src("base64_decode('aGVsbG8=')", &tape)?,
            ExprValue::Str("hello".to_owned())
        );
        assert_eq!(eval_src("base64_decode('!!!')", &tape)?, ExprValue::Null);
        assert_eq!(
            eval_src("url_decode('hello+world%21%2F%ZZ%2')", &tape)?,
            ExprValue::Str("hello world!/%ZZ%2".to_owned())
        );
        assert_eq!(
            eval_src("sha256('abc')", &tape)?,
            ExprValue::Str(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned()
            )
        );
        let lit_hmac = eval_src(
            "hmac_sha256('payload', 'hallow_nonexistent_test_key_var')",
            &tape,
        )?;
        let expected_lit = hex_encode(
            hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, b"hallow_nonexistent_test_key_var"),
                b"payload",
            )
            .as_ref(),
        );
        assert_eq!(lit_hmac, ExprValue::Str(expected_lit));
        if let Ok(path_val) = std::env::var("PATH") {
            let env_hmac = eval_src("hmac_sha256('payload', 'PATH')", &tape)?;
            let expected_env = hex_encode(
                hmac::sign(
                    &hmac::Key::new(hmac::HMAC_SHA256, path_val.as_bytes()),
                    b"payload",
                )
                .as_ref(),
            );
            assert_eq!(env_hmac, ExprValue::Str(expected_env));
        }

        assert_eq!(
            eval_src(
                r#"json_get('{"a":{"b":[1,{"c":"ok"}]}}', 'a.b[1].c')"#,
                &tape
            )?,
            ExprValue::Str("ok".to_owned())
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":{"b":2}}', 'a')"#, &tape)?,
            ExprValue::Str(r#"{"b":2}"#.to_owned())
        );
        assert_eq!(
            eval_src(r"json_get('[1,2,3]', '[1]')", &tape)?,
            ExprValue::Int(2)
        );
        assert_eq!(
            eval_src(r"json_get('not-json', 'a')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":1', 'a')"#, &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r"json_get('[1,2', '[0]')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":1}', '')"#, &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":1}', '.a')"#, &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":1}', 'a.b')"#, &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":1}', 'a[0]')"#, &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":1.5}', 'a')"#, &tape)?,
            ExprValue::Float(1.5)
        );
        assert_eq!(
            eval_src(r#"json_get('{"a":bad}', 'a')"#, &tape)?,
            ExprValue::Null
        );
        Ok(())
    }

    #[test]
    fn conv_time_and_cidr_builtins() -> Result<(), ExprError> {
        let tape = sample_tape();
        assert_eq!(eval_src("int('42')", &tape)?, ExprValue::Int(42));
        assert_eq!(eval_src("int('bad')", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("float('3.25')", &tape)?, ExprValue::Float(3.25));
        assert_eq!(eval_src("float('bad')", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("str(99)", &tape)?, ExprValue::Str("99".to_owned()));
        assert_eq!(
            eval_src("coalesce(null, empty, 'fallback')", &tape)?,
            ExprValue::Str("fallback".to_owned())
        );
        assert_eq!(eval_src("coalesce(null, empty)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("clamp(15, 0, 10)", &tape)?, ExprValue::Int(10));
        assert_eq!(eval_src("clamp(-5, 10, 0)", &tape)?, ExprValue::Int(0));
        assert_eq!(
            eval_src("clamp(5.5, 0, 10.0)", &tape)?,
            ExprValue::Float(5.5)
        );
        assert_eq!(eval_src("clamp('x', 0, 10)", &tape)?, ExprValue::Null);

        let now = eval_src("now_ms()", &tape)?;
        assert!(matches!(now, ExprValue::Int(v) if v > 0));

        assert_eq!(
            eval_src("cidr_match(ip, '10.20.0.0/16')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("cidr_match(ip, '10.20.30.40/32')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("cidr_match(ip, '192.168.0.0/16')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("cidr_match(ip, '0.0.0.0/0')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("cidr_match(ip6, '2001:db8::/32')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("cidr_match(ip6, '::/0')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("cidr_match(ip6, 'fe80::/10')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("cidr_match(ip, '2001:db8::/32')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("cidr_match('bad', '10.0.0.0/8')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("cidr_match(ip, '10.0.0.0')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("cidr_match(ip, '10.0.0.0/8/1')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("cidr_match(ip, 'bad/8')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("cidr_match(ip, '10.0.0.0/abc')", &tape)?,
            ExprValue::Bool(false)
        );
        Ok(())
    }

    #[test]
    fn compile_error_branches() {
        let cases = [
            "",
            "1 2",
            "@",
            "=",
            "'unterminated",
            "'trailing\\",
            "1e",
            "1.2.3",
            "999999999999999999999999999",
            "items[abc]",
            "items[0",
            "(1 + 2",
            "1 +",
            ")",
            "unknown_fn(1)",
            "lower()",
            "lower(1, 2)",
            "substr('a')",
            "concat(1 2)",
            "regex_replace('a', 'b')",
            "regex_replace('a', '[unclosed', 'c')",
        ];
        for src in cases {
            assert!(
                CompiledExpr::compile(src).is_err(),
                "expected compile error for: {src}"
            );
        }
        let deep = format!(
            "{}1{}",
            "(".repeat(MAX_EXPR_DEPTH + 2),
            ")".repeat(MAX_EXPR_DEPTH + 2)
        );
        assert!(CompiledExpr::compile(&deep).is_err());
    }

    #[test]
    fn template_interpolation_and_sanitization() {
        assert!(!has_template_vars("plain/path"));
        assert!(!has_template_vars("${}"));
        assert!(!has_template_vars("${unclosed"));
        assert!(has_template_vars("logs/${env}/app"));
        assert!(has_template_vars("${} ${env}"));

        let long_val = "a".repeat(200);
        let long_dot = format!("{}.", "b".repeat(127));
        let lookup = |k: &str| match k {
            "env" => Some("prod"),
            "svc" => Some("pay/ment:v1!"),
            "dots" => Some("...clean..."),
            "only_dots" => Some("..."),
            "trav" => Some("../etc/passwd"),
            "embed" => Some("a..b"),
            "long" => Some(long_val.as_str()),
            "long_dot" => Some(long_dot.as_str()),
            _ => None,
        };
        assert_eq!(
            interpolate_template("logs/${env}/${svc}/${missing}/${}", lookup, "fallback"),
            "logs/prod/pay_ment_v1_/fallback/${}"
        );
        assert_eq!(interpolate_template("${dots}", lookup, "fb"), "clean");
        assert_eq!(interpolate_template("${only_dots}", lookup, "fb"), "fb");
        assert_eq!(interpolate_template("${trav}", lookup, "fb"), "fb");
        assert_eq!(interpolate_template("${embed}", lookup, "fb"), "fb");
        assert_eq!(interpolate_template("${long}", lookup, "fb").len(), 128);
        assert_eq!(interpolate_template("${long_dot}", lookup, "fb").len(), 127);
        assert_eq!(
            interpolate_template("end/${unclosed", lookup, "fb"),
            "end/${unclosed"
        );
    }

    #[test]
    fn unwind_json_array_bounds_and_malformed_inputs() {
        assert!(unwind_json_array(b"[1,2,3]", 0).is_empty());
        assert!(unwind_json_array(b"[]", 10).is_empty());
        assert!(unwind_json_array(b"{}", 10).is_empty());
        assert!(unwind_json_array(b"garbage", 10).is_empty());

        let items = unwind_json_array(br#"  [ "a\nb", 42, {"k":1}, [true,null], "extra" ] "#, 4);
        assert_eq!(
            items,
            vec![
                b"a\nb".to_vec(),
                b"42".to_vec(),
                br#"{"k":1}"#.to_vec(),
                br"[true,null]".to_vec(),
            ]
        );
        assert_eq!(
            unwind_json_array(br#"[1, "unterminated"#, 10),
            vec![b"1".to_vec()]
        );
        assert_eq!(
            unwind_json_array(br"[1, 2", 10),
            vec![b"1".to_vec(), b"2".to_vec()]
        );
        let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
        assert!(unwind_json_array(deep.as_bytes(), 10).is_empty());
    }
}
