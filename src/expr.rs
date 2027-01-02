//! Compiled `Hallow-QL` v2 expression engine, safe dynamic template interpolation,
//! and bounded `JSON` array unwinding.
//!
//! All evaluation is `#![forbid(unsafe_code)]`, panic-free, and uses linear-time
//! `regex_automata` matching with compile-time pattern validation for literal
//! `regex_match`, `regex_extract`, and `regex_replace` arguments.

#![forbid(unsafe_code)]

use crate::control::hex_encode;
use crate::destinations::push_json_str;
use crate::needless;
use crate::sources::cloud_streams::decode_base64;
use crate::sources::collectors::encode_base64;
use crate::sources::{mini_json, unix_now_ns};
use crate::tape::{EventTape, FieldValue};
use regex_automata::Input;
use regex_automata::meta::Regex as MetaRegex;
use regex_automata::util::captures::Captures;
use ring::{digest, hmac};
use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum parser recursion depth preventing stack overflows on adversarial inputs.
const MAX_EXPR_DEPTH: usize = 64;
/// How many operators an expression may have. A chain such as `a + b + c` is as deep as it is long.
const MAX_EXPR_OPERATORS: usize = 1000;
/// Maximum `JSON` path traversal depth.
const MAX_PATH_DEPTH: usize = 32;
/// Maximum byte length of a sanitized dynamic template segment.
const MAX_TEMPLATE_SEGMENT_BYTES: usize = 128;
/// Maximum output width in characters for `pad_left` and `pad_right`.
const MAX_PAD_WIDTH: usize = 4096;
/// Maximum output size in bytes for `repeat`.
const MAX_REPEAT_BYTES: usize = 16_384;
/// `FNV-1a` 64-bit offset basis.
const FNV1A_64_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// `FNV-1a` 64-bit prime.
const FNV1A_64_PRIME: u64 = 0x0000_0100_0000_01b3;
/// Upper exclusive bound for lossless-safe `f64` -> `i64` conversion (`2^63`).
const I64_EXCLUSIVE_UPPER_F64: f64 = 9_223_372_036_854_775_808.0;
/// Lower inclusive bound for lossless-safe `f64` -> `i64` conversion (`-2^63`).
const I64_INCLUSIVE_LOWER_F64: f64 = -9_223_372_036_854_775_808.0;

/// Canonical catalog of all `Hallow-QL` v2 built-in function names.
const BUILTIN_FUNCTION_NAMES: &[&str] = &[
    // Strings (40)
    "lower",
    "upper",
    "trim",
    "trim_start",
    "trim_end",
    "strip_prefix",
    "strip_suffix",
    "len",
    "concat",
    "substr",
    "replace",
    "split",
    "split_part",
    "split_len",
    "join",
    "contains",
    "starts_with",
    "ends_with",
    "index_of",
    "last_index_of",
    "pad_left",
    "pad_right",
    "repeat",
    "reverse",
    "capitalize",
    "title_case",
    "slugify",
    "truncate",
    "word_count",
    "is_empty",
    "is_ascii",
    "escape_html",
    "mask_email",
    "redact_digits",
    "is_health_check",
    "is_static_file",
    "is_debug",
    "regex_match",
    "regex_extract",
    "regex_replace",
    // JSON & Structured (7)
    "json_get",
    "json_has",
    "json_len",
    "json_keys",
    "json_type",
    "encode_json_str",
    "kv_get",
    // URL, IP, CIDR & User-Agent (17)
    "url_encode",
    "url_decode",
    "url_scheme",
    "url_host",
    "url_port",
    "url_path",
    "url_query",
    "url_param",
    "ip_version",
    "is_private_ip",
    "is_loopback_ip",
    "is_ipv4",
    "is_ipv6",
    "cidr_match",
    "ua_browser",
    "ua_os",
    "ua_is_bot",
    // Encoding & Crypto (8)
    "base64_encode",
    "base64_decode",
    "hex_encode",
    "hex_decode",
    "sha256",
    "sha512",
    "hmac_sha256",
    "fnv1a_64",
    // Math & Numeric (20)
    "int",
    "to_int",
    "float",
    "to_float",
    "str",
    "to_string",
    "to_bool",
    "abs",
    "min",
    "max",
    "round",
    "floor",
    "ceil",
    "clamp",
    "pow",
    "sqrt",
    "log10",
    "mod",
    "sign",
    "is_number",
    // Date / Time (10)
    "now_ns",
    "now_ms",
    "now_secs",
    "parse_rfc3339_ms",
    "format_epoch_iso",
    "epoch_year",
    "epoch_month",
    "epoch_day",
    "epoch_hour",
    "date_trunc",
    // Logic / Introspection (6)
    "coalesce",
    "exists",
    "is_null",
    "if",
    "in",
    "type_of",
];

/// Returns the static list of all supported `Hallow-QL` v2 built-in function names.
pub fn builtin_function_names() -> &'static [&'static str] {
    BUILTIN_FUNCTION_NAMES
}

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
    /// Literal regex patterns passed to `regex_match`, `regex_extract`, and
    /// `regex_replace` are compiled eagerly here.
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
            operators: 0,
        };
        let root = parser.parse_ternary()?;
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

    /// Call `f` with every name that the expression looks for among the fields of an event, and with
    /// `body` if it can look in the text.
    pub(crate) fn for_each_field(&self, f: &mut impl FnMut(&str)) {
        self.root.for_each_field(f);
    }

    /// Whether it says yes or no about a log, and is not just a value.
    pub(crate) fn is_condition(&self) -> bool {
        let mut reads_field = false;
        self.root.for_each_field(&mut |_| reads_field = true);
        reads_field && self.root.is_condition()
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
enum StringFn {
    Lower,
    Upper,
    Trim,
    TrimStart,
    TrimEnd,
    StripPrefix,
    StripSuffix,
    Len,
    Concat,
    Substr,
    Replace,
    SplitPart,
    SplitLen,
    Join,
    Contains,
    StartsWith,
    EndsWith,
    IndexOf,
    LastIndexOf,
    PadLeft,
    PadRight,
    Repeat,
    Reverse,
    Capitalize,
    TitleCase,
    Slugify,
    Truncate,
    WordCount,
    IsEmpty,
    IsAscii,
    EscapeHtml,
    MaskEmail,
    RedactDigits,
    IsHealthCheck,
    IsStaticFile,
    IsDebug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonFn {
    JsonGet,
    JsonHas,
    JsonLen,
    JsonKeys,
    JsonType,
    EncodeJsonStr,
    KvGet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetFn {
    UrlEncode,
    UrlDecode,
    UrlScheme,
    UrlHost,
    UrlPort,
    UrlPath,
    UrlQuery,
    UrlParam,
    IpVersion,
    IsPrivateIp,
    IsLoopbackIp,
    IsIpv4,
    IsIpv6,
    CidrMatch,
    UaBrowser,
    UaOs,
    UaIsBot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CryptoFn {
    Base64Encode,
    Base64Decode,
    HexEncode,
    HexDecode,
    Sha256,
    Sha512,
    HmacSha256,
    Fnv1a64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MathFn {
    ToInt,
    ToFloat,
    ToString,
    ToBool,
    Abs,
    Min,
    Max,
    Round,
    Floor,
    Ceil,
    Clamp,
    Pow,
    Sqrt,
    Log10,
    Mod,
    Sign,
    IsNumber,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeFn {
    NowNs,
    NowMs,
    NowSecs,
    ParseRfc3339Ms,
    FormatEpochIso,
    EpochYear,
    EpochMonth,
    EpochDay,
    EpochHour,
    DateTrunc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogicFn {
    Coalesce,
    Exists,
    IsNull,
    TypeOf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuiltinFn {
    String(StringFn),
    Json(JsonFn),
    Net(NetFn),
    Crypto(CryptoFn),
    Math(MathFn),
    Time(TimeFn),
    Logic(LogicFn),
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
    Conditional {
        cond: Box<Self>,
        then_expr: Box<Self>,
        else_expr: Box<Self>,
    },
    In {
        needle: Box<Self>,
        candidates: Vec<Self>,
    },
    Call {
        func: BuiltinFn,
        args: Vec<Self>,
    },
    RegexMatch {
        target: Box<Self>,
        pattern: Box<Self>,
        compiled: Option<MetaRegex>,
    },
    RegexExtract {
        target: Box<Self>,
        pattern: Box<Self>,
        group: Option<Box<Self>>,
        compiled: Option<MetaRegex>,
    },
    RegexReplace {
        target: Box<Self>,
        pattern: Box<Self>,
        repl: Box<Self>,
        compiled: Option<MetaRegex>,
    },
}

impl Ast {
    fn is_condition(&self) -> bool {
        use BuiltinFn::{Json, Logic, Math, Net, String};
        match self {
            Self::Unary { op, expr } => *op == UnaryOp::Not && expr.is_condition(),
            Self::Binary { op, lhs, rhs } => match op {
                BinOp::And | BinOp::Or => lhs.is_condition() && rhs.is_condition(),
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Rem => false,
                _ => true,
            },
            Self::In { .. } | Self::RegexMatch { .. } | Self::Literal(ExprValue::Bool(_)) => true,
            Self::Call { func, .. } => matches!(
                func,
                String(
                    StringFn::Contains
                        | StringFn::StartsWith
                        | StringFn::EndsWith
                        | StringFn::IsEmpty
                        | StringFn::IsAscii
                        | StringFn::IsHealthCheck
                        | StringFn::IsStaticFile
                        | StringFn::IsDebug
                ) | Json(JsonFn::JsonHas)
                    | Net(NetFn::IsPrivateIp
                        | NetFn::IsLoopbackIp
                        | NetFn::IsIpv4
                        | NetFn::IsIpv6
                        | NetFn::CidrMatch
                        | NetFn::UaIsBot)
                    | Math(MathFn::ToBool | MathFn::IsNumber)
                    | Logic(LogicFn::Exists | LogicFn::IsNull)
            ),
            _ => false,
        }
    }

    fn for_each_field(&self, f: &mut impl FnMut(&str)) {
        match self {
            Self::Literal(_) => {}
            Self::Field(path) => {
                f(path);
                for (prefix, _) in candidate_prefixes(path) {
                    f(prefix);
                }
                if !matches!(
                    path.as_str(),
                    "service"
                        | "severity"
                        | "timestamp_ns"
                        | "hallow.source"
                        | "hallow.source_name"
                ) {
                    f("body");
                }
            }
            Self::Unary { expr, .. } => expr.for_each_field(f),
            Self::Binary { lhs, rhs, .. } => {
                lhs.for_each_field(f);
                rhs.for_each_field(f);
            }
            Self::Conditional {
                cond,
                then_expr,
                else_expr,
            } => {
                cond.for_each_field(f);
                then_expr.for_each_field(f);
                else_expr.for_each_field(f);
            }
            Self::In { needle, candidates } => {
                needle.for_each_field(f);
                for candidate in candidates {
                    candidate.for_each_field(f);
                }
            }
            Self::Call { args, .. } => {
                for arg in args {
                    arg.for_each_field(f);
                }
            }
            Self::RegexMatch {
                target, pattern, ..
            } => {
                target.for_each_field(f);
                pattern.for_each_field(f);
            }
            Self::RegexExtract {
                target,
                pattern,
                group,
                ..
            } => {
                target.for_each_field(f);
                pattern.for_each_field(f);
                if let Some(group) = group {
                    group.for_each_field(f);
                }
            }
            Self::RegexReplace {
                target,
                pattern,
                repl,
                ..
            } => {
                target.for_each_field(f);
                pattern.for_each_field(f);
                repl.for_each_field(f);
            }
        }
    }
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
    Question,
    Colon,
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
        if b.is_ascii_alphabetic() || matches!(b, b'_' | b'@' | b'`') {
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
        (b'?', _) => (Token::Question, 1),
        (b':', _) => (Token::Colon, 1),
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
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@') {
            *i += 1;
        } else if b == b'`' {
            *i = end_of_quoted_name(bytes, *i)
                .ok_or_else(|| ExprError(format!("unterminated name at byte {start}")))?;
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
        "@" => {
            return Err(ExprError(format!(
                "unexpected character '@' at byte {start}"
            )));
        }
        _ => Token::Ident(raw.replace('`', "")),
    };
    Ok(tok)
}

/// The end of a name, or of a part of it, that is in backticks because it has a `-`, a `/` or a space.
pub(crate) fn end_of_quoted_name(bytes: &[u8], start: usize) -> Option<usize> {
    let rest = bytes.get(start + 1..)?;
    let len = rest.iter().position(|b| *b == b'`')?;
    (len > 0).then_some(start + len + 2)
}

// ============================================================================
// Recursive-Descent Parser
// ============================================================================

#[derive(Debug)]
struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
    operators: usize,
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

    fn parse_ternary(&mut self) -> Result<Ast, ExprError> {
        let cond = self.parse_or()?;
        if matches!(self.peek(), Some(Token::Question)) {
            self.pos += 1;
            self.enter()?;
            let then_res = self.parse_ternary();
            let then_expr = match then_res {
                Ok(node) => node,
                Err(err) => {
                    self.leave();
                    return Err(err);
                }
            };
            if !matches!(self.advance(), Some(Token::Colon)) {
                self.leave();
                return Err(ExprError("expected ':' in ternary expression".to_owned()));
            }
            let else_res = self.parse_ternary();
            self.leave();
            return Ok(Ast::Conditional {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_res?),
            });
        }
        Ok(cond)
    }

    /// Goes past an operator between two values.
    fn next_operator(&mut self) -> Result<(), ExprError> {
        self.pos += 1;
        self.operators += 1;
        if self.operators > MAX_EXPR_OPERATORS {
            return Err(ExprError(format!(
                "more than {MAX_EXPR_OPERATORS} operators in one expression"
            )));
        }
        Ok(())
    }

    fn parse_or(&mut self) -> Result<Ast, ExprError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next_operator()?;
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
            self.next_operator()?;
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
            self.next_operator()?;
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
            self.next_operator()?;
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
            self.next_operator()?;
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
            self.next_operator()?;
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
                let inner = self.parse_ternary();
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
            match self.parse_ternary() {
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

fn compile_literal_regex(arg: &Ast) -> Result<Option<MetaRegex>, ExprError> {
    match arg {
        Ast::Literal(ExprValue::Str(pat)) => MetaRegex::builder()
            .build(pat)
            .map(Some)
            .map_err(|e| ExprError(format!("invalid regex '{pat}': {e}"))),
        _ => Ok(None),
    }
}

fn compile_call(name: &str, mut args: Vec<Ast>) -> Result<Ast, ExprError> {
    match name {
        "if" => {
            let [cond, then_expr, else_expr]: [Ast; 3] =
                args.try_into().map_err(|v: Vec<Ast>| {
                    ExprError(format!(
                        "function 'if' expects 3 arguments, got {}",
                        v.len()
                    ))
                })?;
            return Ok(Ast::Conditional {
                cond: Box::new(cond),
                then_expr: Box::new(then_expr),
                else_expr: Box::new(else_expr),
            });
        }
        "in" => {
            if args.len() < 2 {
                return Err(ExprError(format!(
                    "function 'in' expects 2+ arguments, got {}",
                    args.len()
                )));
            }
            let needle = args.remove(0);
            return Ok(Ast::In {
                needle: Box::new(needle),
                candidates: args,
            });
        }
        "regex_match" => return compile_regex_match(args),
        "regex_extract" => return compile_regex_extract(args),
        "regex_replace" => return compile_regex_replace(args),
        _ => {}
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
    if let BuiltinFn::Crypto(CryptoFn::HmacSha256) = func
        && let Ast::Literal(ExprValue::Str(key)) = &mut args[1]
        && READS_VARIABLES.get()
        && let Ok(value) = std::env::var(&*key)
    {
        *key = value;
    }
    Ok(Ast::Call { func, args })
}

thread_local! {
    static READS_VARIABLES: Cell<bool> = const { Cell::new(true) };
}

/// Calls `compile` so that expressions in it do not read variables of this machine. What people
/// only try out could tell them what is in there.
pub(crate) fn without_variables<T>(compile: impl FnOnce() -> T) -> T {
    let before = READS_VARIABLES.replace(false);
    let made = compile();
    READS_VARIABLES.set(before);
    made
}

fn compile_regex_match(args: Vec<Ast>) -> Result<Ast, ExprError> {
    let [target, pattern]: [Ast; 2] = args.try_into().map_err(|v: Vec<Ast>| {
        ExprError(format!(
            "function 'regex_match' expects 2 arguments, got {}",
            v.len()
        ))
    })?;
    let compiled = compile_literal_regex(&pattern)?;
    Ok(Ast::RegexMatch {
        target: Box::new(target),
        pattern: Box::new(pattern),
        compiled,
    })
}

fn compile_regex_extract(mut args: Vec<Ast>) -> Result<Ast, ExprError> {
    if args.len() < 2 || args.len() > 3 {
        return Err(ExprError(format!(
            "function 'regex_extract' expects 2..=3 arguments, got {}",
            args.len()
        )));
    }
    let group = if args.len() == 3 {
        args.pop().map(Box::new)
    } else {
        None
    };
    let [target, pattern]: [Ast; 2] = args
        .try_into()
        .map_err(|_| ExprError("invalid 'regex_extract' arguments".to_owned()))?;
    let compiled = compile_literal_regex(&pattern)?;
    Ok(Ast::RegexExtract {
        target: Box::new(target),
        pattern: Box::new(pattern),
        group,
        compiled,
    })
}

fn compile_regex_replace(args: Vec<Ast>) -> Result<Ast, ExprError> {
    let [target, pattern, repl]: [Ast; 3] = args.try_into().map_err(|_| {
        ExprError("function 'regex_replace' expects exactly 3 arguments".to_owned())
    })?;
    let compiled = compile_literal_regex(&pattern)?;
    Ok(Ast::RegexReplace {
        target: Box::new(target),
        pattern: Box::new(pattern),
        repl: Box::new(repl),
        compiled,
    })
}

fn lookup_builtin(name: &str) -> Result<(BuiltinFn, usize, Option<usize>), ExprError> {
    if let Some(found) = lookup_string_builtin(name) {
        return Ok(found);
    }
    if let Some(found) = lookup_json_net_crypto_builtin(name) {
        return Ok(found);
    }
    if let Some(found) = lookup_math_time_logic_builtin(name) {
        return Ok(found);
    }
    Err(ExprError(format!("unknown function '{name}'")))
}

fn lookup_string_builtin(name: &str) -> Option<(BuiltinFn, usize, Option<usize>)> {
    let (func, min_a, max_a) = match name {
        "lower" => (StringFn::Lower, 1, Some(1)),
        "upper" => (StringFn::Upper, 1, Some(1)),
        "trim" => (StringFn::Trim, 1, Some(1)),
        "trim_start" => (StringFn::TrimStart, 1, Some(1)),
        "trim_end" => (StringFn::TrimEnd, 1, Some(1)),
        "strip_prefix" => (StringFn::StripPrefix, 2, Some(2)),
        "strip_suffix" => (StringFn::StripSuffix, 2, Some(2)),
        "len" => (StringFn::Len, 1, Some(1)),
        "concat" => (StringFn::Concat, 0, None),
        "substr" => (StringFn::Substr, 2, Some(3)),
        "replace" => (StringFn::Replace, 3, Some(3)),
        "split" | "split_part" => (StringFn::SplitPart, 3, Some(3)),
        "split_len" => (StringFn::SplitLen, 2, Some(2)),
        "join" => (StringFn::Join, 2, None),
        "contains" => (StringFn::Contains, 2, Some(2)),
        "starts_with" => (StringFn::StartsWith, 2, Some(2)),
        "ends_with" => (StringFn::EndsWith, 2, Some(2)),
        "index_of" => (StringFn::IndexOf, 2, Some(2)),
        "last_index_of" => (StringFn::LastIndexOf, 2, Some(2)),
        "pad_left" => (StringFn::PadLeft, 3, Some(3)),
        "pad_right" => (StringFn::PadRight, 3, Some(3)),
        "repeat" => (StringFn::Repeat, 2, Some(2)),
        "reverse" => (StringFn::Reverse, 1, Some(1)),
        "capitalize" => (StringFn::Capitalize, 1, Some(1)),
        "title_case" => (StringFn::TitleCase, 1, Some(1)),
        "slugify" => (StringFn::Slugify, 1, Some(1)),
        "truncate" => (StringFn::Truncate, 2, Some(2)),
        "word_count" => (StringFn::WordCount, 1, Some(1)),
        "is_empty" => (StringFn::IsEmpty, 1, Some(1)),
        "is_ascii" => (StringFn::IsAscii, 1, Some(1)),
        "escape_html" => (StringFn::EscapeHtml, 1, Some(1)),
        "mask_email" => (StringFn::MaskEmail, 1, Some(1)),
        "redact_digits" => (StringFn::RedactDigits, 1, Some(1)),
        "is_health_check" => (StringFn::IsHealthCheck, 1, Some(1)),
        "is_static_file" => (StringFn::IsStaticFile, 1, Some(1)),
        "is_debug" => (StringFn::IsDebug, 1, Some(1)),
        _ => return None,
    };
    Some((BuiltinFn::String(func), min_a, max_a))
}

fn lookup_json_net_crypto_builtin(name: &str) -> Option<(BuiltinFn, usize, Option<usize>)> {
    match name {
        "json_get" => Some((BuiltinFn::Json(JsonFn::JsonGet), 2, Some(2))),
        "json_has" => Some((BuiltinFn::Json(JsonFn::JsonHas), 2, Some(2))),
        "json_len" => Some((BuiltinFn::Json(JsonFn::JsonLen), 1, Some(1))),
        "json_keys" => Some((BuiltinFn::Json(JsonFn::JsonKeys), 1, Some(1))),
        "json_type" => Some((BuiltinFn::Json(JsonFn::JsonType), 1, Some(1))),
        "encode_json_str" => Some((BuiltinFn::Json(JsonFn::EncodeJsonStr), 1, Some(1))),
        "kv_get" => Some((BuiltinFn::Json(JsonFn::KvGet), 2, Some(2))),
        "url_encode" => Some((BuiltinFn::Net(NetFn::UrlEncode), 1, Some(1))),
        "url_decode" => Some((BuiltinFn::Net(NetFn::UrlDecode), 1, Some(1))),
        "url_scheme" => Some((BuiltinFn::Net(NetFn::UrlScheme), 1, Some(1))),
        "url_host" => Some((BuiltinFn::Net(NetFn::UrlHost), 1, Some(1))),
        "url_port" => Some((BuiltinFn::Net(NetFn::UrlPort), 1, Some(1))),
        "url_path" => Some((BuiltinFn::Net(NetFn::UrlPath), 1, Some(1))),
        "url_query" => Some((BuiltinFn::Net(NetFn::UrlQuery), 1, Some(1))),
        "url_param" => Some((BuiltinFn::Net(NetFn::UrlParam), 2, Some(2))),
        "ip_version" => Some((BuiltinFn::Net(NetFn::IpVersion), 1, Some(1))),
        "is_private_ip" => Some((BuiltinFn::Net(NetFn::IsPrivateIp), 1, Some(1))),
        "is_loopback_ip" => Some((BuiltinFn::Net(NetFn::IsLoopbackIp), 1, Some(1))),
        "is_ipv4" => Some((BuiltinFn::Net(NetFn::IsIpv4), 1, Some(1))),
        "is_ipv6" => Some((BuiltinFn::Net(NetFn::IsIpv6), 1, Some(1))),
        "cidr_match" => Some((BuiltinFn::Net(NetFn::CidrMatch), 2, Some(2))),
        "ua_browser" => Some((BuiltinFn::Net(NetFn::UaBrowser), 1, Some(1))),
        "ua_os" => Some((BuiltinFn::Net(NetFn::UaOs), 1, Some(1))),
        "ua_is_bot" => Some((BuiltinFn::Net(NetFn::UaIsBot), 1, Some(1))),
        "base64_encode" => Some((BuiltinFn::Crypto(CryptoFn::Base64Encode), 1, Some(1))),
        "base64_decode" => Some((BuiltinFn::Crypto(CryptoFn::Base64Decode), 1, Some(1))),
        "hex_encode" => Some((BuiltinFn::Crypto(CryptoFn::HexEncode), 1, Some(1))),
        "hex_decode" => Some((BuiltinFn::Crypto(CryptoFn::HexDecode), 1, Some(1))),
        "sha256" => Some((BuiltinFn::Crypto(CryptoFn::Sha256), 1, Some(1))),
        "sha512" => Some((BuiltinFn::Crypto(CryptoFn::Sha512), 1, Some(1))),
        "hmac_sha256" => Some((BuiltinFn::Crypto(CryptoFn::HmacSha256), 2, Some(2))),
        "fnv1a_64" => Some((BuiltinFn::Crypto(CryptoFn::Fnv1a64), 1, Some(1))),
        _ => None,
    }
}

fn lookup_math_time_logic_builtin(name: &str) -> Option<(BuiltinFn, usize, Option<usize>)> {
    match name {
        "int" | "to_int" => Some((BuiltinFn::Math(MathFn::ToInt), 1, Some(1))),
        "float" | "to_float" => Some((BuiltinFn::Math(MathFn::ToFloat), 1, Some(1))),
        "str" | "to_string" => Some((BuiltinFn::Math(MathFn::ToString), 1, Some(1))),
        "to_bool" => Some((BuiltinFn::Math(MathFn::ToBool), 1, Some(1))),
        "abs" => Some((BuiltinFn::Math(MathFn::Abs), 1, Some(1))),
        "min" => Some((BuiltinFn::Math(MathFn::Min), 2, None)),
        "max" => Some((BuiltinFn::Math(MathFn::Max), 2, None)),
        "round" => Some((BuiltinFn::Math(MathFn::Round), 1, Some(1))),
        "floor" => Some((BuiltinFn::Math(MathFn::Floor), 1, Some(1))),
        "ceil" => Some((BuiltinFn::Math(MathFn::Ceil), 1, Some(1))),
        "clamp" => Some((BuiltinFn::Math(MathFn::Clamp), 3, Some(3))),
        "pow" => Some((BuiltinFn::Math(MathFn::Pow), 2, Some(2))),
        "sqrt" => Some((BuiltinFn::Math(MathFn::Sqrt), 1, Some(1))),
        "log10" => Some((BuiltinFn::Math(MathFn::Log10), 1, Some(1))),
        "mod" => Some((BuiltinFn::Math(MathFn::Mod), 2, Some(2))),
        "sign" => Some((BuiltinFn::Math(MathFn::Sign), 1, Some(1))),
        "is_number" => Some((BuiltinFn::Math(MathFn::IsNumber), 1, Some(1))),
        "now_ns" => Some((BuiltinFn::Time(TimeFn::NowNs), 0, Some(0))),
        "now_ms" => Some((BuiltinFn::Time(TimeFn::NowMs), 0, Some(0))),
        "now_secs" => Some((BuiltinFn::Time(TimeFn::NowSecs), 0, Some(0))),
        "parse_rfc3339_ms" => Some((BuiltinFn::Time(TimeFn::ParseRfc3339Ms), 1, Some(1))),
        "format_epoch_iso" => Some((BuiltinFn::Time(TimeFn::FormatEpochIso), 1, Some(1))),
        "epoch_year" => Some((BuiltinFn::Time(TimeFn::EpochYear), 1, Some(1))),
        "epoch_month" => Some((BuiltinFn::Time(TimeFn::EpochMonth), 1, Some(1))),
        "epoch_day" => Some((BuiltinFn::Time(TimeFn::EpochDay), 1, Some(1))),
        "epoch_hour" => Some((BuiltinFn::Time(TimeFn::EpochHour), 1, Some(1))),
        "date_trunc" => Some((BuiltinFn::Time(TimeFn::DateTrunc), 2, Some(2))),
        "coalesce" => Some((BuiltinFn::Logic(LogicFn::Coalesce), 1, None)),
        "exists" => Some((BuiltinFn::Logic(LogicFn::Exists), 1, Some(1))),
        "is_null" => Some((BuiltinFn::Logic(LogicFn::IsNull), 1, Some(1))),
        "type_of" => Some((BuiltinFn::Logic(LogicFn::TypeOf), 1, Some(1))),
        _ => None,
    }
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
        Ast::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            if eval_ast(cond, tape, event_idx).is_truthy() {
                eval_ast(then_expr, tape, event_idx)
            } else {
                eval_ast(else_expr, tape, event_idx)
            }
        }
        Ast::In { needle, candidates } => {
            let target = eval_ast(needle, tape, event_idx);
            for cand in candidates {
                let cv = eval_ast(cand, tape, event_idx);
                if values_eq(&target, &cv) {
                    return ExprValue::Bool(true);
                }
            }
            ExprValue::Bool(false)
        }
        Ast::Call { func, args } => eval_builtin(*func, args, tape, event_idx),
        Ast::RegexMatch {
            target,
            pattern,
            compiled,
        } => eval_regex_match(target, pattern, compiled.as_ref(), tape, event_idx),
        Ast::RegexExtract {
            target,
            pattern,
            group,
            compiled,
        } => eval_regex_extract(
            target,
            pattern,
            group.as_deref(),
            compiled.as_ref(),
            tape,
            event_idx,
        ),
        Ast::RegexReplace {
            target,
            pattern,
            repl,
            compiled,
        } => eval_regex_replace(target, pattern, repl, compiled.as_ref(), tape, event_idx),
    }
}

fn eval_regex_match(
    target: &Ast,
    pattern: &Ast,
    compiled: Option<&MetaRegex>,
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    let input = eval_ast(target, tape, event_idx);
    let input_s = input.as_str();
    if let Some(re) = compiled {
        return ExprValue::Bool(re.is_match(input_s.as_bytes()));
    }
    let pat_v = eval_ast(pattern, tape, event_idx);
    let pat_s = pat_v.as_str();
    ExprValue::Bool(
        MetaRegex::builder()
            .build(&pat_s)
            .is_ok_and(|re| re.is_match(input_s.as_bytes())),
    )
}

fn eval_regex_extract(
    target: &Ast,
    pattern: &Ast,
    group: Option<&Ast>,
    compiled: Option<&MetaRegex>,
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    let input = eval_ast(target, tape, event_idx);
    let input_s = input.as_str();
    let explicit_group = match group {
        Some(g_ast) => {
            let Some(g) = eval_ast(g_ast, tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            Some(g)
        }
        None => None,
    };
    if let Some(re) = compiled {
        return apply_regex_extract(&input_s, re, explicit_group);
    }
    let pat_v = eval_ast(pattern, tape, event_idx);
    let pat_s = pat_v.as_str();
    MetaRegex::builder()
        .build(&pat_s)
        .map_or(ExprValue::Null, |re| {
            apply_regex_extract(&input_s, &re, explicit_group)
        })
}

fn eval_regex_replace(
    target: &Ast,
    pattern: &Ast,
    repl: &Ast,
    compiled: Option<&MetaRegex>,
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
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

/// The number that is all of a text. Words such as `NaN` and `infinity` are none.
pub(crate) fn number_in(text: &str) -> Option<f64> {
    let number: f64 = text.trim().parse().ok()?;
    number.is_finite().then_some(number)
}

/// What `value` is for a comparison with `other`: a text that is a number counts as one next to a
/// number, because some senders write all values as text.
fn next_to<'a>(value: &'a ExprValue, other: &ExprValue) -> Cow<'a, ExprValue> {
    match (value, other) {
        (ExprValue::Str(text), ExprValue::Int(_) | ExprValue::Float(_)) => {
            let whole = text.trim().parse().ok().map(ExprValue::Int);
            let number = whole.or_else(|| number_in(text).map(ExprValue::Float));
            number.map_or(Cow::Borrowed(value), Cow::Owned)
        }
        (ExprValue::Str(text), ExprValue::Bool(_)) => match text.as_str() {
            "true" => Cow::Owned(ExprValue::Bool(true)),
            "false" => Cow::Owned(ExprValue::Bool(false)),
            _ => Cow::Borrowed(value),
        },
        _ => Cow::Borrowed(value),
    }
}

#[allow(clippy::float_cmp, clippy::cast_precision_loss)]
fn values_eq(lhs: &ExprValue, rhs: &ExprValue) -> bool {
    let (lhs, rhs) = (next_to(lhs, rhs), next_to(rhs, lhs));
    match (&*lhs, &*rhs) {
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
    let (lhs, rhs) = (next_to(lhs, rhs), next_to(rhs, lhs));
    let ord = match (&*lhs, &*rhs) {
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
        BuiltinFn::String(f) => eval_string_fn(f, args, tape, event_idx),
        BuiltinFn::Json(f) => eval_json_fn(f, args, tape, event_idx),
        BuiltinFn::Net(f) => eval_net_url_ua_fn(f, args, tape, event_idx),
        BuiltinFn::Crypto(f) => eval_crypto_encode_fn(f, args, tape, event_idx),
        BuiltinFn::Math(f) => eval_math_fn(f, args, tape, event_idx),
        BuiltinFn::Time(f) => eval_time_fn(f, args, tape, event_idx),
        BuiltinFn::Logic(f) => eval_logic_fn(f, args, tape, event_idx),
    }
}

fn eval_string_fn(func: StringFn, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    match func {
        StringFn::Concat => {
            let mut out = String::new();
            for arg in args {
                out.push_str(&eval_ast(arg, tape, event_idx).as_str());
            }
            return ExprValue::Str(out);
        }
        StringFn::Join => {
            let sep_v = eval_ast(&args[0], tape, event_idx);
            let sep = sep_v.as_str();
            let mut out = String::new();
            for (i, arg) in args[1..].iter().enumerate() {
                if i > 0 {
                    out.push_str(&sep);
                }
                out.push_str(&eval_ast(arg, tape, event_idx).as_str());
            }
            return ExprValue::Str(out);
        }
        StringFn::IsHealthCheck => {
            return is_kind(needless::is_health_check, args, tape, event_idx);
        }
        StringFn::IsStaticFile => return is_kind(needless::is_static_file, args, tape, event_idx),
        StringFn::IsDebug => return is_kind(needless::is_debug, args, tape, event_idx),
        _ => {}
    }

    let first = eval_ast(&args[0], tape, event_idx);
    let s = first.as_str();
    match func {
        StringFn::Lower => ExprValue::Str(s.to_lowercase()),
        StringFn::Upper => ExprValue::Str(s.to_uppercase()),
        StringFn::Trim => ExprValue::Str(s.trim().to_owned()),
        StringFn::TrimStart => ExprValue::Str(s.trim_start().to_owned()),
        StringFn::TrimEnd => ExprValue::Str(s.trim_end().to_owned()),
        StringFn::StripPrefix => {
            let p = eval_ast(&args[1], tape, event_idx);
            ExprValue::Str(s.strip_prefix(p.as_str().as_ref()).unwrap_or(&s).to_owned())
        }
        StringFn::StripSuffix => {
            let p = eval_ast(&args[1], tape, event_idx);
            ExprValue::Str(s.strip_suffix(p.as_str().as_ref()).unwrap_or(&s).to_owned())
        }
        StringFn::Len => ExprValue::Int(i64::try_from(s.chars().count()).unwrap_or(i64::MAX)),
        StringFn::Substr => eval_substr_args(&s, &args[1..], tape, event_idx),
        StringFn::Replace => {
            let from = eval_ast(&args[1], tape, event_idx);
            let to = eval_ast(&args[2], tape, event_idx);
            ExprValue::Str(s.replace(from.as_str().as_ref(), to.as_str().as_ref()))
        }
        StringFn::SplitPart => eval_split_part(&s, &args[1], &args[2], tape, event_idx),
        StringFn::SplitLen => {
            let sep = eval_ast(&args[1], tape, event_idx);
            let sep_s = sep.as_str();
            let count = if s.is_empty() {
                0
            } else if sep_s.is_empty() {
                1
            } else {
                s.split(sep_s.as_ref()).count()
            };
            ExprValue::Int(i64::try_from(count).unwrap_or(i64::MAX))
        }
        StringFn::Contains => {
            let sub = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(s.contains(sub.as_str().as_ref()))
        }
        StringFn::StartsWith => {
            let p = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(s.starts_with(p.as_str().as_ref()))
        }
        StringFn::EndsWith => {
            let p = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(s.ends_with(p.as_str().as_ref()))
        }
        other => eval_string_ext_fn(other, &first, &s, args, tape, event_idx),
    }
}

/// Whether a text is of a kind. The text of the log is not copied for it.
fn is_kind(is: fn(&[u8]) -> bool, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    ExprValue::Bool(match (&args[0], tape.event(event_idx)) {
        (Ast::Field(name), Some(event)) if name == "body" => is(tape.slice(event.body)),
        (text, _) => is(eval_ast(text, tape, event_idx).as_str().as_bytes()),
    })
}

fn eval_string_ext_fn(
    func: StringFn,
    first: &ExprValue,
    s: &str,
    args: &[Ast],
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    match func {
        StringFn::IndexOf => {
            let sub = eval_ast(&args[1], tape, event_idx);
            let idx = s.find(sub.as_str().as_ref()).map_or(-1, |byte_pos| {
                i64::try_from(s[..byte_pos].chars().count()).unwrap_or(i64::MAX)
            });
            ExprValue::Int(idx)
        }
        StringFn::LastIndexOf => {
            let sub = eval_ast(&args[1], tape, event_idx);
            let idx = s.rfind(sub.as_str().as_ref()).map_or(-1, |byte_pos| {
                i64::try_from(s[..byte_pos].chars().count()).unwrap_or(i64::MAX)
            });
            ExprValue::Int(idx)
        }
        StringFn::PadLeft | StringFn::PadRight => {
            let Some(width) = eval_ast(&args[1], tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            let ch_v = eval_ast(&args[2], tape, event_idx);
            let pad_ch = ch_v.as_str().chars().next().unwrap_or(' ');
            ExprValue::Str(pad_string(
                s,
                width,
                pad_ch,
                matches!(func, StringFn::PadLeft),
            ))
        }
        StringFn::Repeat => {
            let Some(count) = eval_ast(&args[1], tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            ExprValue::Str(repeat_string(s, count))
        }
        StringFn::Reverse => ExprValue::Str(s.chars().rev().collect()),
        StringFn::Capitalize => ExprValue::Str(capitalize_str(s)),
        StringFn::TitleCase => ExprValue::Str(title_case_str(s)),
        StringFn::Slugify => ExprValue::Str(slugify_str(s)),
        StringFn::Truncate => {
            let Some(max_chars) = eval_ast(&args[1], tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            if max_chars <= 0 {
                return ExprValue::Str(String::new());
            }
            let limit = usize::try_from(max_chars).unwrap_or(usize::MAX);
            ExprValue::Str(s.chars().take(limit).collect())
        }
        StringFn::WordCount => {
            ExprValue::Int(i64::try_from(s.split_whitespace().count()).unwrap_or(i64::MAX))
        }
        StringFn::IsEmpty => ExprValue::Bool(matches!(first, ExprValue::Null) || s.is_empty()),
        StringFn::IsAscii => ExprValue::Bool(s.is_ascii()),
        StringFn::EscapeHtml => ExprValue::Str(escape_html_str(s)),
        StringFn::MaskEmail => ExprValue::Str(mask_email_str(s)),
        StringFn::RedactDigits => ExprValue::Str(redact_digits_str(s)),
        _ => ExprValue::Null,
    }
}

fn eval_substr_args(s: &str, rest: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    let Some(start) = eval_ast(&rest[0], tape, event_idx).as_i64() else {
        return ExprValue::Null;
    };
    let len = match rest.get(1) {
        Some(len_ast) => {
            let Some(l) = eval_ast(len_ast, tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            Some(l)
        }
        None => None,
    };
    ExprValue::Str(substr_chars(s, start, len))
}

fn eval_split_part(
    s: &str,
    delim_ast: &Ast,
    idx_ast: &Ast,
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    let delim = eval_ast(delim_ast, tape, event_idx);
    let delim_s = delim.as_str();
    let Some(idx_raw) = eval_ast(idx_ast, tape, event_idx).as_i64() else {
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

fn eval_json_fn(func: JsonFn, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    let first = eval_ast(&args[0], tape, event_idx);
    let s = first.as_str();
    match func {
        JsonFn::JsonGet => {
            let path = eval_ast(&args[1], tape, event_idx);
            resolve_json_path(s.as_bytes(), &path.as_str())
        }
        JsonFn::JsonHas => {
            let path = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(resolve_json_raw(s.as_bytes(), &path.as_str()).is_some())
        }
        JsonFn::JsonLen => ExprValue::Int(json_value_len(s.as_bytes())),
        JsonFn::JsonKeys => ExprValue::Str(json_object_keys(s.as_bytes())),
        JsonFn::JsonType => ExprValue::Str(json_value_type(s.as_bytes()).to_owned()),
        JsonFn::EncodeJsonStr => {
            let mut out = String::with_capacity(s.len() + 2);
            push_json_str(&mut out, &s);
            ExprValue::Str(out)
        }
        JsonFn::KvGet => {
            let key = eval_ast(&args[1], tape, event_idx);
            kv_extract(&s, &key.as_str()).map_or(ExprValue::Null, ExprValue::Str)
        }
    }
}

fn eval_net_url_ua_fn(func: NetFn, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    let first = eval_ast(&args[0], tape, event_idx);
    let s = first.as_str();
    match func {
        NetFn::UrlEncode => ExprValue::Str(percent_encode(&s)),
        NetFn::UrlDecode => ExprValue::Str(percent_decode(&s)),
        NetFn::UrlScheme => ExprValue::Str(parse_url_parts(&s).scheme.to_ascii_lowercase()),
        NetFn::UrlHost => ExprValue::Str(parse_url_parts(&s).host.to_owned()),
        NetFn::UrlPort => parse_url_parts(&s)
            .port
            .map_or(ExprValue::Null, |p| ExprValue::Int(i64::from(p))),
        NetFn::UrlPath => ExprValue::Str(parse_url_parts(&s).path.to_owned()),
        NetFn::UrlQuery => ExprValue::Str(parse_url_parts(&s).query.to_owned()),
        NetFn::UrlParam => {
            let key = eval_ast(&args[1], tape, event_idx);
            extract_url_param(&s, &key.as_str()).map_or(ExprValue::Null, ExprValue::Str)
        }
        NetFn::IpVersion => match s.trim().parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => ExprValue::Int(4),
            Ok(IpAddr::V6(_)) => ExprValue::Int(6),
            Err(_) => ExprValue::Null,
        },
        NetFn::IsPrivateIp => ExprValue::Bool(is_private_ip_str(&s)),
        NetFn::IsLoopbackIp => ExprValue::Bool(
            s.trim()
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback()),
        ),
        NetFn::IsIpv4 => ExprValue::Bool(s.trim().parse::<Ipv4Addr>().is_ok()),
        NetFn::IsIpv6 => ExprValue::Bool(s.trim().parse::<Ipv6Addr>().is_ok()),
        NetFn::CidrMatch => {
            let cidr = eval_ast(&args[1], tape, event_idx);
            ExprValue::Bool(match_cidr(&s, &cidr.as_str()))
        }
        NetFn::UaBrowser => ExprValue::Str(detect_ua_browser(&s).to_owned()),
        NetFn::UaOs => ExprValue::Str(detect_ua_os(&s).to_owned()),
        NetFn::UaIsBot => ExprValue::Bool(is_bot_ua(&s)),
    }
}

fn eval_crypto_encode_fn(
    func: CryptoFn,
    args: &[Ast],
    tape: &EventTape,
    event_idx: usize,
) -> ExprValue {
    let first = eval_ast(&args[0], tape, event_idx);
    let s = first.as_str();
    match func {
        CryptoFn::Base64Encode => ExprValue::Str(encode_base64(s.as_bytes())),
        CryptoFn::Base64Decode => decode_base64(&s).map_or(ExprValue::Null, |bytes| {
            ExprValue::Str(String::from_utf8_lossy(&bytes).into_owned())
        }),
        CryptoFn::HexEncode => ExprValue::Str(hex_encode(s.as_bytes())),
        CryptoFn::HexDecode => decode_hex_str(&s).map_or(ExprValue::Null, ExprValue::Str),
        CryptoFn::Sha256 => ExprValue::Str(hex_encode(
            digest::digest(&digest::SHA256, s.as_bytes()).as_ref(),
        )),
        CryptoFn::Sha512 => ExprValue::Str(hex_encode(
            digest::digest(&digest::SHA512, s.as_bytes()).as_ref(),
        )),
        CryptoFn::HmacSha256 => {
            // (the name of a variable was replaced by its value before)
            let key = eval_ast(&args[1], tape, event_idx);
            let key = hmac::Key::new(hmac::HMAC_SHA256, key.as_str().as_bytes());
            let tag = hmac::sign(&key, s.as_bytes());
            ExprValue::Str(hex_encode(tag.as_ref()))
        }
        CryptoFn::Fnv1a64 => ExprValue::Str(format!("{:016x}", fnv1a_64_hash(s.as_bytes()))),
    }
}

fn eval_math_fn(func: MathFn, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    match func {
        MathFn::Min => eval_min_max(args, tape, event_idx, true),
        MathFn::Max => eval_min_max(args, tape, event_idx, false),
        MathFn::ToInt => eval_ast(&args[0], tape, event_idx)
            .as_i64()
            .map_or(ExprValue::Null, ExprValue::Int),
        MathFn::ToFloat => eval_ast(&args[0], tape, event_idx)
            .as_f64()
            .map_or(ExprValue::Null, ExprValue::Float),
        MathFn::ToString => {
            ExprValue::Str(eval_ast(&args[0], tape, event_idx).as_str().into_owned())
        }
        MathFn::ToBool => ExprValue::Bool(value_to_bool(&eval_ast(&args[0], tape, event_idx))),
        MathFn::Abs => {
            let first = eval_ast(&args[0], tape, event_idx);
            match first {
                ExprValue::Int(n) => n.checked_abs().map_or(ExprValue::Null, ExprValue::Int),
                _ => first
                    .as_f64()
                    .filter(|f| !f.is_nan())
                    .map_or(ExprValue::Null, |f| ExprValue::Float(f.abs())),
            }
        }
        MathFn::Round => eval_float_rounding(&eval_ast(&args[0], tape, event_idx), f64::round),
        MathFn::Floor => eval_float_rounding(&eval_ast(&args[0], tape, event_idx), f64::floor),
        MathFn::Ceil => eval_float_rounding(&eval_ast(&args[0], tape, event_idx), f64::ceil),
        MathFn::Clamp => {
            let first = eval_ast(&args[0], tape, event_idx);
            let lo = eval_ast(&args[1], tape, event_idx);
            let hi = eval_ast(&args[2], tape, event_idx);
            eval_clamp_val(&first, &lo, &hi)
        }
        MathFn::Pow => {
            let base = eval_ast(&args[0], tape, event_idx);
            let exp = eval_ast(&args[1], tape, event_idx);
            match (base.as_f64(), exp.as_f64()) {
                (Some(b), Some(e)) => {
                    let res = b.powf(e);
                    if res.is_finite() {
                        ExprValue::Float(res)
                    } else {
                        ExprValue::Null
                    }
                }
                _ => ExprValue::Null,
            }
        }
        MathFn::Sqrt => eval_ast(&args[0], tape, event_idx)
            .as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0)
            .map_or(ExprValue::Null, |f| ExprValue::Float(f.sqrt())),
        MathFn::Log10 => eval_ast(&args[0], tape, event_idx)
            .as_f64()
            .filter(|f| f.is_finite() && *f > 0.0)
            .map_or(ExprValue::Null, |f| ExprValue::Float(f.log10())),
        MathFn::Mod => {
            let lhs = eval_ast(&args[0], tape, event_idx);
            let rhs = eval_ast(&args[1], tape, event_idx);
            eval_arith(BinOp::Rem, &lhs, &rhs)
        }
        MathFn::Sign => eval_sign_val(&eval_ast(&args[0], tape, event_idx)),
        MathFn::IsNumber => ExprValue::Bool(is_number_val(&eval_ast(&args[0], tape, event_idx))),
    }
}

fn eval_time_fn(func: TimeFn, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    match func {
        TimeFn::NowNs => ExprValue::Int(i64::try_from(unix_now_ns()).unwrap_or(i64::MAX)),
        TimeFn::NowMs => {
            let ms = unix_now_ns() / 1_000_000;
            ExprValue::Int(i64::try_from(ms).unwrap_or(i64::MAX))
        }
        TimeFn::NowSecs => {
            let secs = unix_now_ns() / 1_000_000_000;
            ExprValue::Int(i64::try_from(secs).unwrap_or(i64::MAX))
        }
        TimeFn::ParseRfc3339Ms => {
            let s = eval_ast(&args[0], tape, event_idx);
            parse_rfc3339_ms(&s.as_str()).map_or(ExprValue::Null, ExprValue::Int)
        }
        TimeFn::FormatEpochIso => eval_ast(&args[0], tape, event_idx)
            .as_i64()
            .map_or(ExprValue::Null, |ms| ExprValue::Str(format_epoch_iso(ms))),
        TimeFn::EpochYear => eval_ast(&args[0], tape, event_idx)
            .as_i64()
            .map_or(ExprValue::Null, |ms| ExprValue::Int(epoch_ms_to_utc(ms).0)),
        TimeFn::EpochMonth => eval_ast(&args[0], tape, event_idx)
            .as_i64()
            .map_or(ExprValue::Null, |ms| {
                ExprValue::Int(i64::from(epoch_ms_to_utc(ms).1))
            }),
        TimeFn::EpochDay => eval_ast(&args[0], tape, event_idx)
            .as_i64()
            .map_or(ExprValue::Null, |ms| {
                ExprValue::Int(i64::from(epoch_ms_to_utc(ms).2))
            }),
        TimeFn::EpochHour => eval_ast(&args[0], tape, event_idx)
            .as_i64()
            .map_or(ExprValue::Null, |ms| {
                ExprValue::Int(i64::from(epoch_ms_to_utc(ms).3))
            }),
        TimeFn::DateTrunc => {
            let unit_v = eval_ast(&args[0], tape, event_idx);
            let Some(ms) = eval_ast(&args[1], tape, event_idx).as_i64() else {
                return ExprValue::Null;
            };
            date_trunc_ms(&unit_v.as_str(), ms).map_or(ExprValue::Null, ExprValue::Int)
        }
    }
}

fn eval_logic_fn(func: LogicFn, args: &[Ast], tape: &EventTape, event_idx: usize) -> ExprValue {
    match func {
        LogicFn::Coalesce => {
            for arg in args {
                let v = eval_ast(arg, tape, event_idx);
                if !matches!(v, ExprValue::Null) {
                    return v;
                }
            }
            ExprValue::Null
        }
        LogicFn::Exists => ExprValue::Bool(!matches!(
            eval_ast(&args[0], tape, event_idx),
            ExprValue::Null
        )),
        LogicFn::IsNull => ExprValue::Bool(matches!(
            eval_ast(&args[0], tape, event_idx),
            ExprValue::Null
        )),
        LogicFn::TypeOf => {
            let name = match eval_ast(&args[0], tape, event_idx) {
                ExprValue::Str(_) => "string",
                ExprValue::Int(_) => "int",
                ExprValue::Float(_) => "float",
                ExprValue::Bool(_) => "bool",
                ExprValue::Null => "null",
            };
            ExprValue::Str(name.to_owned())
        }
    }
}

// ============================================================================
// Built-in Helpers (Strings, Regex, JSON, KV, URL, IP, CIDR, UA, Crypto, Math, Time)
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

fn pad_string(s: &str, width: i64, ch: char, left: bool) -> String {
    let Ok(w) = usize::try_from(width) else {
        return s.to_owned();
    };
    let target = w.min(MAX_PAD_WIDTH);
    let current = s.chars().count();
    if current >= target {
        return s.to_owned();
    }
    let pad_count = target - current;
    let mut out = String::with_capacity(s.len() + pad_count * ch.len_utf8());
    if left {
        for _ in 0..pad_count {
            out.push(ch);
        }
        out.push_str(s);
    } else {
        out.push_str(s);
        for _ in 0..pad_count {
            out.push(ch);
        }
    }
    out
}

fn repeat_string(s: &str, count: i64) -> String {
    if count <= 0 || s.is_empty() {
        return String::new();
    }
    let times = usize::try_from(count).unwrap_or(usize::MAX);
    let max_reps = MAX_REPEAT_BYTES / s.len();
    let reps = times.min(max_reps);
    let mut out = String::with_capacity(reps.saturating_mul(s.len()));
    for _ in 0..reps {
        out.push_str(s);
    }
    out
}

fn capitalize_str(s: &str) -> String {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out = String::with_capacity(s.len());
    for c in first.to_uppercase() {
        out.push(c);
    }
    out.push_str(&chars.as_str().to_lowercase());
    out
}

fn title_case_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut at_word_start = true;
    for ch in s.chars() {
        if ch.is_whitespace() {
            out.push(ch);
            at_word_start = true;
        } else if at_word_start {
            for c in ch.to_uppercase() {
                out.push(c);
            }
            at_word_start = false;
        } else {
            for c in ch.to_lowercase() {
                out.push(c);
            }
        }
    }
    out
}

fn slugify_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn escape_html_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn mask_email_str(s: &str) -> String {
    let Some((local, domain)) = s.split_once('@') else {
        return s.to_owned();
    };
    let Some(first) = local.chars().next() else {
        return s.to_owned();
    };
    if domain.is_empty() {
        return s.to_owned();
    }
    format!("{first}***@{domain}")
}

fn redact_digits_str(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_digit() { '*' } else { c })
        .collect()
}

pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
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

fn decode_hex_str(raw: &str) -> Option<String> {
    let bytes = raw.trim().as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

fn fnv1a_64_hash(bytes: &[u8]) -> u64 {
    let mut hash = FNV1A_64_OFFSET;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_64_PRIME);
    }
    hash
}

fn apply_regex_extract(input: &str, re: &MetaRegex, explicit_group: Option<i64>) -> ExprValue {
    let hay = input.as_bytes();
    let mut caps = re.create_captures();
    re.captures(hay, &mut caps);
    if !caps.is_match() {
        return ExprValue::Null;
    }
    let group_idx = match explicit_group {
        Some(g) => {
            let Ok(idx) = usize::try_from(g) else {
                return ExprValue::Null;
            };
            idx
        }
        None => usize::from(caps.group_len() > 1),
    };
    caps.get_group(group_idx).map_or(ExprValue::Null, |span| {
        ExprValue::Str(String::from_utf8_lossy(&hay[span.start..span.end]).into_owned())
    })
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

#[derive(Debug, Default)]
struct UrlParts<'a> {
    scheme: &'a str,
    host: &'a str,
    port: Option<u16>,
    path: &'a str,
    query: &'a str,
}

fn parse_url_parts(raw: &str) -> UrlParts<'_> {
    let s = raw.trim();
    if s.is_empty() {
        return UrlParts::default();
    }
    let without_frag = s.split('#').next().unwrap_or(s);
    let (before_query, query) = without_frag.split_once('?').unwrap_or((without_frag, ""));

    if let Some((scheme, rest)) = before_query.split_once("://") {
        let valid_scheme = scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if valid_scheme {
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], &rest[idx..]),
                None => (rest, if rest.is_empty() { "" } else { "/" }),
            };
            let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            let (host, port) = split_host_port(hostport);
            return UrlParts {
                scheme,
                host,
                port,
                path,
                query,
            };
        }
    }
    UrlParts {
        path: before_query,
        query,
        ..UrlParts::default()
    }
}

fn split_host_port(hostport: &str) -> (&str, Option<u16>) {
    if let Some(rest) = hostport.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok());
        return (host, port);
    }
    if let Some((host, port_str)) = hostport.rsplit_once(':')
        && !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return (host, port_str.parse::<u16>().ok());
    }
    (hostport, None)
}

fn extract_url_param(url: &str, key: &str) -> Option<String> {
    let query = parse_url_parts(url).query;
    if query.is_empty() || key.is_empty() {
        return None;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k_raw) == key {
            return Some(percent_decode(v_raw));
        }
    }
    None
}

fn is_private_ip_str(ip_str: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(ip4) => is_private_ipv4(ip4),
        IpAddr::V6(ip6) => {
            if let Some(mapped) = ip6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let seg0 = ip6.segments()[0];
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

const fn is_private_ipv4(ip4: Ipv4Addr) -> bool {
    let o = ip4.octets();
    ip4.is_private() || ip4.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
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
    // (all as IPv6, because `::ffff:192.0.2.9` is the address 192.0.2.9)
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => u128::from(ip.to_ipv6_mapped()),
        IpAddr::V6(ip) => u128::from(ip),
    };
    let (start, most) = if net.is_ipv4() { (96, 32) } else { (0, 128) };
    if prefix > most || (ip.is_ipv4() && start + prefix < 96) {
        return false;
    }
    let mask = u128::MAX.checked_shl(128 - start - prefix).unwrap_or(0);
    bits(ip) & mask == bits(net) & mask
}

fn is_bot_ua(ua: &str) -> bool {
    let low = ua.to_ascii_lowercase();
    [
        "bot",
        "crawler",
        "spider",
        "slurp",
        "headless",
        "lighthouse",
        "facebookexternalhit",
        "mediapartners-google",
        "bingpreview",
        "scrapy",
        "phantomjs",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

fn detect_ua_browser(ua: &str) -> &'static str {
    let low = ua.to_ascii_lowercase();
    if low.contains("curl/") || low.starts_with("curl") {
        "curl"
    } else if low.contains("go-http-client") {
        "Go-http-client"
    } else if is_bot_ua(&low) {
        "Bot"
    } else if low.contains("edg/")
        || low.contains("edge/")
        || low.contains("edga/")
        || low.contains("edgios/")
    {
        "Edge"
    } else if low.contains("firefox/") || low.contains("fxios/") {
        "Firefox"
    } else if low.contains("chrome/") || low.contains("crios/") || low.contains("chromium/") {
        "Chrome"
    } else if low.contains("safari/") {
        "Safari"
    } else {
        "Other"
    }
}

fn detect_ua_os(ua: &str) -> &'static str {
    let low = ua.to_ascii_lowercase();
    if low.contains("iphone")
        || low.contains("ipad")
        || low.contains("ipod")
        || low.contains("cpu os")
        || low.contains("cpu iphone os")
    {
        "iOS"
    } else if low.contains("android") {
        "Android"
    } else if low.contains("windows") || low.contains("win64") || low.contains("win32") {
        "Windows"
    } else if low.contains("mac os x") || low.contains("macintosh") || low.contains("macos") {
        "macOS"
    } else if low.contains("linux") || low.contains("ubuntu") || low.contains("x11") {
        "Linux"
    } else {
        "Other"
    }
}

fn value_to_bool(v: &ExprValue) -> bool {
    match v {
        ExprValue::Str(s) => !matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "false" | "0" | "no" | "off"
        ),
        _ => v.is_truthy(),
    }
}

fn eval_float_rounding(val: &ExprValue, op: fn(f64) -> f64) -> ExprValue {
    match val {
        ExprValue::Int(n) => ExprValue::Int(*n),
        _ => val
            .as_f64()
            .filter(|f| f.is_finite())
            .map_or(ExprValue::Null, |f| ExprValue::Float(op(f))),
    }
}

fn eval_clamp_val(first: &ExprValue, lo: &ExprValue, hi: &ExprValue) -> ExprValue {
    if let (ExprValue::Int(n), ExprValue::Int(l), ExprValue::Int(h)) = (first, lo, hi) {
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

fn eval_min_max(args: &[Ast], tape: &EventTape, event_idx: usize, is_min: bool) -> ExprValue {
    let mut vals = Vec::with_capacity(args.len());
    let mut all_int = true;
    for arg in args {
        let v = eval_ast(arg, tape, event_idx);
        if !matches!(v, ExprValue::Int(_)) {
            all_int = false;
        }
        vals.push(v);
    }
    if all_int {
        let mut best: Option<i64> = None;
        for v in vals {
            if let ExprValue::Int(n) = v {
                best = Some(match best {
                    None => n,
                    Some(cur) if is_min => cur.min(n),
                    Some(cur) => cur.max(n),
                });
            }
        }
        return best.map_or(ExprValue::Null, ExprValue::Int);
    }
    let mut best: Option<f64> = None;
    for v in vals {
        let Some(f) = v.as_f64().filter(|x| !x.is_nan()) else {
            return ExprValue::Null;
        };
        best = Some(match best {
            None => f,
            Some(cur) if is_min => cur.min(f),
            Some(cur) => cur.max(f),
        });
    }
    best.map_or(ExprValue::Null, ExprValue::Float)
}

fn eval_sign_val(val: &ExprValue) -> ExprValue {
    if let ExprValue::Int(n) = val {
        ExprValue::Int(n.signum())
    } else {
        let Some(f) = val.as_f64().filter(|x| !x.is_nan()) else {
            return ExprValue::Null;
        };
        if f > 0.0 {
            ExprValue::Int(1)
        } else if f < 0.0 {
            ExprValue::Int(-1)
        } else {
            ExprValue::Int(0)
        }
    }
}

fn is_number_val(val: &ExprValue) -> bool {
    match val {
        ExprValue::Int(_) => true,
        ExprValue::Float(f) => f.is_finite(),
        ExprValue::Str(s) => s.trim().parse::<f64>().is_ok_and(f64::is_finite),
        ExprValue::Bool(_) | ExprValue::Null => false,
    }
}

fn json_value_len(raw: &[u8]) -> i64 {
    let trimmed = trim_ascii_bytes(raw);
    if trimmed.starts_with(b"{") {
        let mut count = 0i64;
        if mini_json::for_each_object_field(trimmed, |_, _| count += 1) {
            return count;
        }
        return 0;
    }
    if trimmed.starts_with(b"[") {
        let mut count = 0i64;
        if mini_json::for_each_array_item(trimmed, |_| count += 1) {
            return count;
        }
        return 0;
    }
    if trimmed.starts_with(b"\"") {
        let mut pos = 0usize;
        return mini_json::parse_string(trimmed, &mut pos)
            .map_or(0, |s| i64::try_from(s.chars().count()).unwrap_or(i64::MAX));
    }
    0
}

fn json_object_keys(raw: &[u8]) -> String {
    let trimmed = trim_ascii_bytes(raw);
    if !trimmed.starts_with(b"{") {
        return String::new();
    }
    let mut keys = Vec::new();
    if !mini_json::for_each_object_field(trimmed, |k, _| keys.push(k.to_owned())) {
        return String::new();
    }
    keys.join(",")
}

fn json_value_type(raw: &[u8]) -> &'static str {
    let trimmed = trim_ascii_bytes(raw);
    if trimmed.is_empty() {
        return "invalid";
    }
    let mut pos = 0usize;
    let Some((start, end)) = mini_json::skip_value(trimmed, &mut pos, 0) else {
        return "invalid";
    };
    if !trim_ascii_bytes(&trimmed[end..]).is_empty() {
        return "invalid";
    }
    let slice = &trimmed[start..end];
    match slice.first() {
        Some(b'{') => "object",
        Some(b'[') => "array",
        Some(b'"') => "string",
        _ if slice == b"true" || slice == b"false" => "bool",
        _ if slice == b"null" => "null",
        _ if is_valid_json_number(slice) => "number",
        _ => "invalid",
    }
}

fn is_valid_json_number(bytes: &[u8]) -> bool {
    let mut i = usize::from(bytes.first() == Some(&b'-'));
    let Some(&first) = bytes.get(i) else {
        return false;
    };
    if first == b'0' {
        i += 1;
    } else if first.is_ascii_digit() {
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    } else {
        return false;
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let exp_start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == bytes.len()
}

fn kv_extract(text: &str, key: &str) -> Option<String> {
    if key.is_empty() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || matches!(bytes[i], b',' | b';'))
        {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        let cur_key = &text[key_start..i];
        i += 1;
        let val = parse_kv_value(text, &mut i);
        if cur_key == key {
            return Some(val);
        }
    }
    None
}

fn parse_kv_value(text: &str, i: &mut usize) -> String {
    let bytes = text.as_bytes();
    let Some(&first) = bytes.get(*i) else {
        return String::new();
    };
    if first == b'"' || first == b'\'' {
        *i += 1;
        let mut out = String::new();
        let rest = &text[*i..];
        let mut chars = rest.char_indices();
        while let Some((off, ch)) = chars.next() {
            if ch == char::from(first) {
                *i += off + ch.len_utf8();
                return out;
            }
            if ch == '\\'
                && let Some((_, esc)) = chars.next()
            {
                match esc {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        *i = bytes.len();
        return out;
    }
    let start = *i;
    while *i < bytes.len() && !bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
    text[start..*i].to_owned()
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

fn epoch_ms_to_utc(ms: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = ms.div_euclid(86_400_000);
    let rem_ms = ms.rem_euclid(86_400_000);
    let (year, month, day) = civil_from_days(days);
    let hour = u32::try_from(rem_ms / 3_600_000).unwrap_or(0);
    let minute = u32::try_from((rem_ms / 60_000) % 60).unwrap_or(0);
    let second = u32::try_from((rem_ms / 1_000) % 60).unwrap_or(0);
    let millis = u32::try_from(rem_ms % 1_000).unwrap_or(0);
    (year, month, day, hour, minute, second, millis)
}

fn format_epoch_iso(ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = epoch_ms_to_utc(ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn parse_rfc3339_ms(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut i = 19usize;
    let mut millis = 0i64;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        let frac = &b[frac_start..i];
        if frac.is_empty() {
            return None;
        }
        for pos in 0..3 {
            let d = frac.get(pos).map_or(0, |&c| i64::from(c - b'0'));
            millis = millis * 10 + d;
        }
    }
    let offset_secs = parse_rfc3339_offset(&s[i..])?;
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?
        .checked_sub(offset_secs)?;
    secs.checked_mul(1_000)?.checked_add(millis)
}

fn parse_rfc3339_offset(tz: &str) -> Option<i64> {
    if tz == "Z" || tz == "z" {
        return Some(0);
    }
    let b = tz.as_bytes();
    if b.len() != 6 || b[3] != b':' {
        return None;
    }
    let sign = match b[0] {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return None,
    };
    let oh: i64 = tz[1..3].parse().ok()?;
    let om: i64 = tz[4..6].parse().ok()?;
    if oh > 23 || om > 59 {
        return None;
    }
    Some(sign * (oh * 3_600 + om * 60))
}

fn date_trunc_ms(unit: &str, ms: i64) -> Option<i64> {
    let bucket = match unit.trim().to_ascii_lowercase().as_str() {
        "second" => 1_000i64,
        "minute" => 60_000i64,
        "hour" => 3_600_000i64,
        "day" => 86_400_000i64,
        _ => return None,
    };
    ms.checked_sub(ms.rem_euclid(bucket))
}

// ============================================================================
// EventTape Field Resolution & Nested JSON Path Traversal
// ============================================================================

fn field_value_to_expr(tape: &EventTape, fv: FieldValue) -> ExprValue {
    match fv {
        FieldValue::Str(r) | FieldValue::Json(r) => {
            ExprValue::Str(String::from_utf8_lossy(tape.slice(r)).into_owned())
        }
        FieldValue::Int(n) => ExprValue::Int(n),
        FieldValue::Float(f) => ExprValue::Float(f),
        FieldValue::Bool(b) => ExprValue::Bool(b),
        FieldValue::Null => ExprValue::Null,
    }
}

fn resolve_field_path(tape: &EventTape, event_idx: usize, path: &str) -> ExprValue {
    let Some(ev) = tape.event(event_idx) else {
        return ExprValue::Null;
    };
    if let Some(source) = tape.source_part(ev, path.as_bytes()) {
        return ExprValue::Str(String::from_utf8_lossy(source).into_owned());
    }
    if let Some(fv) = tape.get_field(event_idx, path.as_bytes()) {
        return field_value_to_expr(tape, fv);
    }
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
        if let Some(FieldValue::Str(r) | FieldValue::Json(r)) =
            tape.get_field(event_idx, prefix.as_bytes())
        {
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

pub(crate) fn resolve_json_raw<'a>(json: &'a [u8], path: &str) -> Option<&'a [u8]> {
    let segs = parse_json_path(path)?;
    let mut current = trim_ascii_bytes(json);

    for seg in segs {
        match seg {
            PathSeg::Key(key) => {
                if !current.starts_with(b"{") {
                    return None;
                }
                let mut found = None;
                let ok = mini_json::for_each_object_field(current, |k, v| {
                    if k == key {
                        found = Some(v);
                    }
                });
                if !ok {
                    return None;
                }
                current = trim_ascii_bytes(found?);
            }
            PathSeg::Index(idx) => {
                if !current.starts_with(b"[") {
                    return None;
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
                    return None;
                }
                current = trim_ascii_bytes(found?);
            }
        }
    }
    Some(current)
}

fn resolve_json_path(json: &[u8], path: &str) -> ExprValue {
    resolve_json_raw(json, path).map_or(ExprValue::Null, json_raw_to_expr)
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
pub fn interpolate_template<T: AsRef<str>>(
    tmpl: &str,
    lookup: impl Fn(&str) -> Option<T>,
    fallback: &str,
) -> String {
    let mut out = String::with_capacity(tmpl.len());
    for part in template_parts(tmpl) {
        match part {
            TemplatePart::Text(text) => out.push_str(text),
            TemplatePart::Name(name) => {
                let value = lookup(name);
                let raw = value.as_ref().map_or("", AsRef::as_ref);
                out.push_str(&sanitize_template_segment(raw, fallback));
            }
        }
    }
    out
}

/// A piece of a text with `${name}` in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TemplatePart<'t> {
    Text(&'t str),
    Name(&'t str),
}

/// The pieces of `rest`, in their order.
pub(crate) fn template_parts(mut rest: &str) -> impl Iterator<Item = TemplatePart<'_>> {
    std::iter::from_fn(move || {
        if let Some((name, after)) = rest.strip_prefix("${").and_then(|it| it.split_once('}')) {
            let whole = &rest[..rest.len() - after.len()];
            rest = after;
            return Some(match name {
                "" => TemplatePart::Text(whole),
                name => TemplatePart::Name(name),
            });
        }
        // (a `${` without its end is text)
        let first = rest.chars().next()?.len_utf8();
        let end = rest[first..].find("${").map_or(rest.len(), |at| first + at);
        let (text, after) = rest.split_at(end);
        rest = after;
        Some(TemplatePart::Text(text))
    })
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
        assert_eq!(eval_src(r#""1" == 1"#, &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src(r#""1.5" > 1"#, &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src(r#""one" == 1"#, &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src(r#""10" < "9""#, &tape)?, ExprValue::Bool(true));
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
    fn a_name_can_have_any_sign() -> Result<(), ExprError> {
        let mut tape = sample_tape();
        for name in [
            "@type",
            "x-request-id",
            "app.kubernetes.io/name",
            "two words",
        ] {
            let _ = tape.set_str(0, name.as_bytes(), name.as_bytes());
        }
        for src in [
            "@type == '@type'",
            "`@type` == '@type'",
            "`x-request-id` == 'x-request-id'",
            "app.kubernetes.`io/name` == 'app.kubernetes.io/name'",
            "upper(`two words`) == 'TWO WORDS'",
        ] {
            assert_eq!(eval_src(src, &tape)?, ExprValue::Bool(true), "{src}");
        }
        // Without them a `-` takes away.
        assert_eq!(eval_src("severity-1", &tape)?, ExprValue::Int(16));
        for src in ["`x-request-id", "``", "a.`"] {
            assert!(eval_src(src, &tape).is_err(), "{src}");
        }
        Ok(())
    }

    #[test]
    fn a_long_chain_is_refused_before_it_is_too_deep() {
        for operator in ["+", "*", "||", "&&", "==", "<"] {
            let chain = |operators: usize| format!("1{}", format!("{operator}1").repeat(operators));
            let longest = CompiledExpr::compile(&chain(MAX_EXPR_OPERATORS)).unwrap();
            let mut tape = EventTape::default();
            let event = tape.push_event(EventKind::Log, 1, 9, b"svc", b"text");
            let _ = longest.eval(&tape, event);
            let error = CompiledExpr::compile(&chain(200_000)).unwrap_err();
            assert!(error.to_string().contains("more than 1000 operators"));
        }
    }

    #[test]
    fn a_template_has_texts_and_names() {
        use TemplatePart::{Name, Text};
        let parts = |template| template_parts(template).collect::<Vec<_>>();
        assert_eq!(parts(""), []);
        assert_eq!(
            parts("é-${service}${time:%H}/x"),
            [Text("é-"), Name("service"), Name("time:%H"), Text("/x")]
        );
        assert_eq!(parts("${}a${b"), [Text("${}"), Text("a"), Text("${b")]);
        assert_eq!(parts("$a$${b}"), [Text("$a$"), Name("b")]);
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

    #[test]
    fn conditionals_ternary_if_and_in_short_circuit() -> Result<(), ExprError> {
        let tape = sample_tape();
        assert_eq!(
            eval_src("true ? 'yes' : 'no'", &tape)?,
            ExprValue::Str("yes".to_owned())
        );
        assert_eq!(
            eval_src("false ? 'yes' : 'no'", &tape)?,
            ExprValue::Str("no".to_owned())
        );
        // Right-associative nested ternary & lower precedence than ||
        assert_eq!(
            eval_src("false || true ? 'first' : true ? 'second' : 'third'", &tape)?,
            ExprValue::Str("first".to_owned())
        );
        assert_eq!(
            eval_src("false ? 'a' : true ? 'b' : 'c'", &tape)?,
            ExprValue::Str("b".to_owned())
        );
        assert_eq!(
            eval_src("false ? 'a' : false ? 'b' : 'c'", &tape)?,
            ExprValue::Str("c".to_owned())
        );
        // Strictly short-circuiting untaken branch (invalid dynamic regex / div-by-zero not hit)
        assert_eq!(eval_src("true ? 42 : (1 / 0)", &tape)?, ExprValue::Int(42));
        assert_eq!(eval_src("false ? (1 / 0) : 99", &tape)?, ExprValue::Int(99));
        assert_eq!(
            eval_src("if(http.status_code >= 500, 'error', 'ok')", &tape)?,
            ExprValue::Str("error".to_owned())
        );
        assert_eq!(
            eval_src("if(false, 1 / 0, 'safe')", &tape)?,
            ExprValue::Str("safe".to_owned())
        );
        // Short-circuiting `in(...)`
        assert_eq!(
            eval_src("in(service, 'auth', 'payments', 'billing')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("in(503, 500, 502, 503.0)", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("in('a', 'a', 1 / 0)", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("in(service, 'auth', 'billing')", &tape)?,
            ExprValue::Bool(false)
        );
        // Error branches for ternary, if, in
        for bad in [
            "true ? 1",
            "true ? 1 :",
            "true ? : 2",
            "if(true, 1)",
            "if(true, 1, 2, 3)",
            "in(1)",
        ] {
            assert!(
                CompiledExpr::compile(bad).is_err(),
                "expected compile error for: {bad}"
            );
        }
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v2_string_and_regex_builtins() -> Result<(), ExprError> {
        let tape = sample_tape();
        assert_eq!(
            eval_src("trim_start('  hi  ')", &tape)?,
            ExprValue::Str("hi  ".to_owned())
        );
        assert_eq!(
            eval_src("trim_end('  hi  ')", &tape)?,
            ExprValue::Str("  hi".to_owned())
        );
        assert_eq!(
            eval_src("strip_prefix('http://a', 'http://')", &tape)?,
            ExprValue::Str("a".to_owned())
        );
        assert_eq!(
            eval_src("strip_prefix('abc', 'zzz')", &tape)?,
            ExprValue::Str("abc".to_owned())
        );
        assert_eq!(
            eval_src("strip_suffix('file.log', '.log')", &tape)?,
            ExprValue::Str("file".to_owned())
        );
        assert_eq!(
            eval_src("split_part('x:y:z', ':', 2)", &tape)?,
            ExprValue::Str("z".to_owned())
        );
        assert_eq!(
            eval_src("split_len('a,b,c', ',')", &tape)?,
            ExprValue::Int(3)
        );
        assert_eq!(eval_src("split_len('', ',')", &tape)?, ExprValue::Int(0));
        assert_eq!(eval_src("split_len('abc', '')", &tape)?, ExprValue::Int(1));
        assert_eq!(
            eval_src("join('-', 'a', 2, true)", &tape)?,
            ExprValue::Str("a-2-true".to_owned())
        );
        assert_eq!(
            eval_src("index_of('café-bar', 'bar')", &tape)?,
            ExprValue::Int(5)
        );
        assert_eq!(eval_src("index_of('abc', 'z')", &tape)?, ExprValue::Int(-1));
        assert_eq!(
            eval_src("last_index_of('ababa', 'ba')", &tape)?,
            ExprValue::Int(3)
        );
        assert_eq!(
            eval_src("last_index_of('abc', 'z')", &tape)?,
            ExprValue::Int(-1)
        );
        assert_eq!(
            eval_src("pad_left('42', 5, '0')", &tape)?,
            ExprValue::Str("00042".to_owned())
        );
        assert_eq!(
            eval_src("pad_right('hi', 5, '')", &tape)?,
            ExprValue::Str("hi   ".to_owned())
        );
        assert_eq!(
            eval_src("pad_left('already', 3, '0')", &tape)?,
            ExprValue::Str("already".to_owned())
        );
        assert_eq!(
            eval_src("pad_left('x', -1, '0')", &tape)?,
            ExprValue::Str("x".to_owned())
        );
        assert_eq!(
            eval_src("pad_left('x', 'bad', '0')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src("len(pad_left('x', 99999, '0'))", &tape)?,
            ExprValue::Int(4096)
        );
        assert_eq!(
            eval_src("repeat('ab', 3)", &tape)?,
            ExprValue::Str("ababab".to_owned())
        );
        assert_eq!(
            eval_src("repeat('ab', 0)", &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(eval_src("repeat('ab', 'x')", &tape)?, ExprValue::Null);
        assert_eq!(
            eval_src("len(repeat('abcd', 100000))", &tape)?,
            ExprValue::Int(16_384)
        );
        assert_eq!(
            eval_src("reverse('café')", &tape)?,
            ExprValue::Str("éfac".to_owned())
        );
        assert_eq!(
            eval_src("capitalize('hELLO')", &tape)?,
            ExprValue::Str("Hello".to_owned())
        );
        assert_eq!(
            eval_src("capitalize('')", &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(
            eval_src("title_case('hELLO  wORLD')", &tape)?,
            ExprValue::Str("Hello  World".to_owned())
        );
        assert_eq!(
            eval_src("slugify('  Hello, World! 2026  ')", &tape)?,
            ExprValue::Str("hello-world-2026".to_owned())
        );
        assert_eq!(
            eval_src("truncate('abcdef', 3)", &tape)?,
            ExprValue::Str("abc".to_owned())
        );
        assert_eq!(
            eval_src("truncate('abcdef', 0)", &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(eval_src("truncate('abc', 'x')", &tape)?, ExprValue::Null);
        assert_eq!(
            eval_src("word_count('  one   two\tthree ')", &tape)?,
            ExprValue::Int(3)
        );
        assert_eq!(eval_src("is_empty('')", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("is_empty(null)", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("is_empty('a')", &tape)?, ExprValue::Bool(false));
        assert_eq!(
            eval_src("is_ascii('abc123')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(eval_src("is_ascii('café')", &tape)?, ExprValue::Bool(false));
        assert_eq!(
            eval_src(r#"escape_html("<a href=\"x\" title='y'>&</a>")"#, &tape)?,
            ExprValue::Str(
                "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;".to_owned()
            )
        );
        assert_eq!(
            eval_src("mask_email('alice@domain.com')", &tape)?,
            ExprValue::Str("a***@domain.com".to_owned())
        );
        assert_eq!(
            eval_src("mask_email('not-an-email')", &tape)?,
            ExprValue::Str("not-an-email".to_owned())
        );
        assert_eq!(
            eval_src("mask_email('@domain.com')", &tape)?,
            ExprValue::Str("@domain.com".to_owned())
        );
        assert_eq!(
            eval_src("mask_email('a@')", &tape)?,
            ExprValue::Str("a@".to_owned())
        );
        assert_eq!(
            eval_src("redact_digits('card 4111-2222')", &tape)?,
            ExprValue::Str("card ****-****".to_owned())
        );

        // regex_match & regex_extract (literal eager compile + dynamic fallback)
        assert_eq!(
            eval_src(r"regex_match('err-503', '^err-\d+$')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src(r"regex_match('ok', '^err-\d+$')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("regex_match('abc123', concat('\\\\', 'd+'))", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("regex_match('abc', concat('[', 'bad'))", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src(r"regex_extract('user=alice id=7', 'user=(\w+)')", &tape)?,
            ExprValue::Str("alice".to_owned())
        );
        assert_eq!(
            eval_src(r"regex_extract('code 503', '\d+')", &tape)?,
            ExprValue::Str("503".to_owned())
        );
        assert_eq!(
            eval_src(r"regex_extract('a=1 b=2', 'a=(\d+) b=(\d+)', 2)", &tape)?,
            ExprValue::Str("2".to_owned())
        );
        assert_eq!(
            eval_src(r"regex_extract('no match', '\d+')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r"regex_extract('a=1', 'a=(\d+)', -1)", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r"regex_extract('a=1', 'a=(\d+)', 'bad')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src("regex_extract('id=99', concat('id=(\\\\', 'd+)'))", &tape)?,
            ExprValue::Str("99".to_owned())
        );
        assert_eq!(
            eval_src("regex_extract('x', concat('[', 'bad'))", &tape)?,
            ExprValue::Null
        );
        // Eager compile-time regex validation
        assert!(CompiledExpr::compile("regex_match('a', '[invalid')").is_err());
        assert!(CompiledExpr::compile("regex_match('a')").is_err());
        assert!(CompiledExpr::compile("regex_extract('a', '[invalid')").is_err());
        assert!(CompiledExpr::compile("regex_extract('a')").is_err());
        assert!(CompiledExpr::compile("regex_extract('a', 'b', 1, 2)").is_err());
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v2_json_kv_net_url_ua_and_crypto_builtins() -> Result<(), ExprError> {
        let tape = sample_tape();
        // JSON & KV
        assert_eq!(
            eval_src(r#"json_has('{"a":null,"b":1}', 'a')"#, &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src(r#"json_has('{"a":null}', 'missing')"#, &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src(r#"json_len('{"a":1,"b":2}')"#, &tape)?,
            ExprValue::Int(2)
        );
        assert_eq!(eval_src("json_len('[1,2,3]')", &tape)?, ExprValue::Int(3));
        assert_eq!(eval_src(r#"json_len('"café"')"#, &tape)?, ExprValue::Int(4));
        assert_eq!(eval_src("json_len('123')", &tape)?, ExprValue::Int(0));
        assert_eq!(eval_src("json_len('{bad')", &tape)?, ExprValue::Int(0));
        assert_eq!(eval_src("json_len('[bad')", &tape)?, ExprValue::Int(0));
        assert_eq!(
            eval_src(r#"json_keys('{"x":1,"y":2}')"#, &tape)?,
            ExprValue::Str("x,y".to_owned())
        );
        assert_eq!(
            eval_src("json_keys('[1,2]')", &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(
            eval_src("json_keys('{bad')", &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(
            eval_src(r#"json_type('{"a":1}')"#, &tape)?,
            ExprValue::Str("object".to_owned())
        );
        assert_eq!(
            eval_src("json_type('[1]')", &tape)?,
            ExprValue::Str("array".to_owned())
        );
        assert_eq!(
            eval_src(r#"json_type('"hi"')"#, &tape)?,
            ExprValue::Str("string".to_owned())
        );
        assert_eq!(
            eval_src("json_type('-3.14e+2')", &tape)?,
            ExprValue::Str("number".to_owned())
        );
        assert_eq!(
            eval_src("json_type('0')", &tape)?,
            ExprValue::Str("number".to_owned())
        );
        assert_eq!(
            eval_src("json_type('true')", &tape)?,
            ExprValue::Str("bool".to_owned())
        );
        assert_eq!(
            eval_src("json_type('null')", &tape)?,
            ExprValue::Str("null".to_owned())
        );
        for bad_json in ["", "{bad", "1 2", "1.", "1e", "abc", "-"] {
            assert_eq!(
                eval_src(&format!("json_type('{bad_json}')"), &tape)?,
                ExprValue::Str("invalid".to_owned()),
                "bad json: {bad_json}"
            );
        }
        assert_eq!(
            eval_src(r#"encode_json_str("a\"b\nc")"#, &tape)?,
            ExprValue::Str(r#""a\"b\nc""#.to_owned())
        );
        assert_eq!(
            eval_src(
                r#"kv_get('INFO service=auth msg="bad token\nline" empty= code=401', 'msg')"#,
                &tape
            )?,
            ExprValue::Str("bad token\nline".to_owned())
        );
        assert_eq!(
            eval_src(r#"kv_get('a="x=1" b=2', 'x')"#, &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src(r#"kv_get("k='v\\t\\r\\x' next=ok", 'k')"#, &tape)?,
            ExprValue::Str("v\t\rx".to_owned())
        );
        assert_eq!(
            eval_src(r#"kv_get('a=1, b="unterminated', 'b')"#, &tape)?,
            ExprValue::Str("unterminated".to_owned())
        );
        assert_eq!(
            eval_src("kv_get('a=', 'a')", &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(eval_src("kv_get('a=1', '')", &tape)?, ExprValue::Null);

        // URL
        let u = "https://user@api.example.com:8443/v1/logs?env=prod&q=hello+world&flag#frag";
        assert_eq!(
            eval_src("url_encode('a b/c~1')", &tape)?,
            ExprValue::Str("a%20b%2Fc~1".to_owned())
        );
        assert_eq!(
            eval_src(&format!("url_scheme('{u}')"), &tape)?,
            ExprValue::Str("https".to_owned())
        );
        assert_eq!(
            eval_src(&format!("url_host('{u}')"), &tape)?,
            ExprValue::Str("api.example.com".to_owned())
        );
        assert_eq!(
            eval_src(&format!("url_port('{u}')"), &tape)?,
            ExprValue::Int(8443)
        );
        assert_eq!(
            eval_src(&format!("url_path('{u}')"), &tape)?,
            ExprValue::Str("/v1/logs".to_owned())
        );
        assert_eq!(
            eval_src(&format!("url_query('{u}')"), &tape)?,
            ExprValue::Str("env=prod&q=hello+world&flag".to_owned())
        );
        assert_eq!(
            eval_src(&format!("url_param('{u}', 'q')"), &tape)?,
            ExprValue::Str("hello world".to_owned())
        );
        assert_eq!(
            eval_src(&format!("url_param('{u}', 'flag')"), &tape)?,
            ExprValue::Str(String::new())
        );
        assert_eq!(
            eval_src(&format!("url_param('{u}', 'missing')"), &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src("url_param('https://example.com', 'a')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src("url_host('http://[::1]:8080/ok')", &tape)?,
            ExprValue::Str("::1".to_owned())
        );
        assert_eq!(
            eval_src("url_port('http://[::1]:8080/ok')", &tape)?,
            ExprValue::Int(8080)
        );
        assert_eq!(
            eval_src("url_path('https://example.com')", &tape)?,
            ExprValue::Str("/".to_owned())
        );
        assert_eq!(
            eval_src("url_port('https://example.com')", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src("url_path('/rel/path?x=1')", &tape)?,
            ExprValue::Str("/rel/path".to_owned())
        );
        assert_eq!(
            eval_src("url_scheme('')", &tape)?,
            ExprValue::Str(String::new())
        );

        // IP & UA
        assert_eq!(
            eval_src("ip_version('10.0.0.1')", &tape)?,
            ExprValue::Int(4)
        );
        assert_eq!(eval_src("ip_version('::1')", &tape)?, ExprValue::Int(6));
        assert_eq!(eval_src("ip_version('bad')", &tape)?, ExprValue::Null);
        assert_eq!(
            eval_src("is_private_ip('10.1.2.3')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("is_private_ip('100.64.0.1')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("is_private_ip('fd00::1')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("is_private_ip('::ffff:192.168.1.1')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("is_private_ip('8.8.8.8')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("is_private_ip('bad')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("is_loopback_ip('127.0.0.1')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("is_loopback_ip('::1')", &tape)?,
            ExprValue::Bool(true)
        );
        for (src, wanted) in [
            ("is_loopback_ip('::ffff:127.0.0.1')", true),
            ("cidr_match('192.0.2.9', '::ffff:192.0.2.0/120')", true),
            ("cidr_match('::ffff:192.0.2.9', '192.0.2.0/24')", true),
            ("cidr_match('192.0.3.9', '::ffff:192.0.2.0/120')", false),
            ("cidr_match('192.0.2.9', '::/0')", false),
            ("cidr_match('2001:db8::1', '0.0.0.0/0')", false),
            ("cidr_match('192.0.2.9', '192.0.2.0/33')", false),
        ] {
            assert_eq!(eval_src(src, &tape)?, ExprValue::Bool(wanted), "{src}");
        }
        assert_eq!(
            eval_src("is_loopback_ip('8.8.8.8')", &tape)?,
            ExprValue::Bool(false)
        );
        assert_eq!(
            eval_src("is_ipv4('1.2.3.4')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(eval_src("is_ipv4('::1')", &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src("is_ipv6('::1')", &tape)?, ExprValue::Bool(true));
        assert_eq!(
            eval_src("is_ipv6('1.2.3.4')", &tape)?,
            ExprValue::Bool(false)
        );

        assert_eq!(
            eval_src("ua_browser('curl/8.4.0')", &tape)?,
            ExprValue::Str("curl".to_owned())
        );
        assert_eq!(
            eval_src("ua_browser('Go-http-client/2.0')", &tape)?,
            ExprValue::Str("Go-http-client".to_owned())
        );
        assert_eq!(
            eval_src("ua_browser('Googlebot/2.1')", &tape)?,
            ExprValue::Str("Bot".to_owned())
        );
        assert_eq!(
            eval_src(
                "ua_browser('Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36 Edg/120.0')",
                &tape
            )?,
            ExprValue::Str("Edge".to_owned())
        );
        assert_eq!(
            eval_src(
                "ua_browser('Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0')",
                &tape
            )?,
            ExprValue::Str("Firefox".to_owned())
        );
        assert_eq!(
            eval_src(
                "ua_browser('Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/120.0 Safari/537.36')",
                &tape
            )?,
            ExprValue::Str("Chrome".to_owned())
        );
        assert_eq!(
            eval_src(
                "ua_browser('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Safari/604.1')",
                &tape
            )?,
            ExprValue::Str("Safari".to_owned())
        );
        assert_eq!(
            eval_src("ua_browser('CustomApp/1.0')", &tape)?,
            ExprValue::Str("Other".to_owned())
        );
        assert_eq!(
            eval_src("ua_os('iPhone; CPU iPhone OS 17_0 like Mac OS X')", &tape)?,
            ExprValue::Str("iOS".to_owned())
        );
        assert_eq!(
            eval_src("ua_os('Mozilla/5.0 (Linux; Android 14)')", &tape)?,
            ExprValue::Str("Android".to_owned())
        );
        assert_eq!(
            eval_src("ua_os('Mozilla/5.0 (Windows NT 10.0; Win64)')", &tape)?,
            ExprValue::Str("Windows".to_owned())
        );
        assert_eq!(
            eval_src(
                "ua_os('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)')",
                &tape
            )?,
            ExprValue::Str("macOS".to_owned())
        );
        assert_eq!(
            eval_src("ua_os('Mozilla/5.0 (X11; Linux x86_64)')", &tape)?,
            ExprValue::Str("Linux".to_owned())
        );
        assert_eq!(
            eval_src("ua_os('CustomDevice/1.0')", &tape)?,
            ExprValue::Str("Other".to_owned())
        );
        assert_eq!(
            eval_src("ua_is_bot('Googlebot/2.1')", &tape)?,
            ExprValue::Bool(true)
        );
        assert_eq!(
            eval_src("ua_is_bot('Mozilla/5.0 Chrome/120.0')", &tape)?,
            ExprValue::Bool(false)
        );

        // Encoding & Crypto
        assert_eq!(
            eval_src("hex_encode('Hi')", &tape)?,
            ExprValue::Str("4869".to_owned())
        );
        assert_eq!(
            eval_src("hex_decode('4869')", &tape)?,
            ExprValue::Str("Hi".to_owned())
        );
        assert_eq!(eval_src("hex_decode('abc')", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("hex_decode('zzzz')", &tape)?, ExprValue::Null);
        let s512 = eval_src("sha512('abc')", &tape)?;
        assert!(
            matches!(s512, ExprValue::Str(ref h) if h.len() == 128 && h.starts_with("ddaf35a193617aba"))
        );
        assert_eq!(
            eval_src("fnv1a_64('foobar')", &tape)?,
            ExprValue::Str("85944171f73967e8".to_owned())
        );
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn v2_math_time_logic_and_catalog_completeness() -> Result<(), ExprError> {
        let tape = sample_tape();
        // Math & Numeric
        assert_eq!(eval_src("to_int('42')", &tape)?, ExprValue::Int(42));
        assert_eq!(eval_src("to_float('3.5')", &tape)?, ExprValue::Float(3.5));
        assert_eq!(
            eval_src("to_string(42)", &tape)?,
            ExprValue::Str("42".to_owned())
        );
        assert_eq!(eval_src("to_bool('true')", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("to_bool('false')", &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src("to_bool('0')", &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src("to_bool(1)", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("abs(-7)", &tape)?, ExprValue::Int(7));
        assert_eq!(eval_src("abs(-2.5)", &tape)?, ExprValue::Float(2.5));
        assert_eq!(eval_src("abs('bad')", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("min(9, 3, 5)", &tape)?, ExprValue::Int(3));
        assert_eq!(eval_src("max(9, 3, 5)", &tape)?, ExprValue::Int(9));
        assert_eq!(eval_src("min(2, 1.5, 4)", &tape)?, ExprValue::Float(1.5));
        assert_eq!(eval_src("max(2, 4.5, 3)", &tape)?, ExprValue::Float(4.5));
        assert_eq!(eval_src("min('bad', 1)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("round(3.6)", &tape)?, ExprValue::Float(4.0));
        assert_eq!(eval_src("round(4)", &tape)?, ExprValue::Int(4));
        assert_eq!(eval_src("floor(3.9)", &tape)?, ExprValue::Float(3.0));
        assert_eq!(eval_src("ceil(3.1)", &tape)?, ExprValue::Float(4.0));
        assert_eq!(eval_src("pow(2, 3)", &tape)?, ExprValue::Float(8.0));
        assert_eq!(eval_src("pow('bad', 2)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("pow(-1, 0.5)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("sqrt(9)", &tape)?, ExprValue::Float(3.0));
        assert_eq!(eval_src("sqrt(-1)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("log10(1000)", &tape)?, ExprValue::Float(3.0));
        assert_eq!(eval_src("log10(0)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("log10(-5)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("mod(10, 3)", &tape)?, ExprValue::Int(1));
        assert_eq!(eval_src("mod(5.5, 2.0)", &tape)?, ExprValue::Float(1.5));
        assert_eq!(eval_src("mod(10, 0)", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("sign(-5)", &tape)?, ExprValue::Int(-1));
        assert_eq!(eval_src("sign(0)", &tape)?, ExprValue::Int(0));
        assert_eq!(eval_src("sign(5)", &tape)?, ExprValue::Int(1));
        assert_eq!(eval_src("sign(-0.5)", &tape)?, ExprValue::Int(-1));
        assert_eq!(eval_src("sign(0.0)", &tape)?, ExprValue::Int(0));
        assert_eq!(eval_src("sign(0.5)", &tape)?, ExprValue::Int(1));
        assert_eq!(eval_src("sign('bad')", &tape)?, ExprValue::Null);
        assert_eq!(eval_src("is_number(42)", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("is_number(3.14)", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("is_number('12.5')", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("is_number('abc')", &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src("is_number(true)", &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src("is_number(null)", &tape)?, ExprValue::Bool(false));

        // Date / Time
        assert!(matches!(eval_src("now_ns()", &tape)?, ExprValue::Int(v) if v > 0));
        assert!(matches!(eval_src("now_secs()", &tape)?, ExprValue::Int(v) if v > 0));
        assert_eq!(
            eval_src("parse_rfc3339_ms('1970-01-01T00:00:00Z')", &tape)?,
            ExprValue::Int(0)
        );
        assert_eq!(
            eval_src("parse_rfc3339_ms('2000-02-29T12:34:56.789Z')", &tape)?,
            ExprValue::Int(951_827_696_789)
        );
        assert_eq!(
            eval_src("parse_rfc3339_ms('2026-06-15 10:00:00+02:00')", &tape)?,
            eval_src("parse_rfc3339_ms('2026-06-15T08:00:00.0Z')", &tape)?
        );
        assert_eq!(
            eval_src("parse_rfc3339_ms('2026-06-15T06:00:00-02:00')", &tape)?,
            eval_src("parse_rfc3339_ms('2026-06-15T08:00:00Z')", &tape)?
        );
        for bad_ts in [
            "short",
            "2026-13-01T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2026-01-01T25:00:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00+25:00",
            "2026-01-01T00:00:00*00:00",
            "2026-01-01T00:00:00+00",
        ] {
            assert_eq!(
                eval_src(&format!("parse_rfc3339_ms('{bad_ts}')"), &tape)?,
                ExprValue::Null,
                "expected Null for invalid timestamp {bad_ts}"
            );
        }
        assert_eq!(
            eval_src("format_epoch_iso(951827696789)", &tape)?,
            ExprValue::Str("2000-02-29T12:34:56.789Z".to_owned())
        );
        assert_eq!(
            eval_src("format_epoch_iso(-86400000)", &tape)?,
            ExprValue::Str("1969-12-31T00:00:00.000Z".to_owned())
        );
        assert_eq!(eval_src("format_epoch_iso('bad')", &tape)?, ExprValue::Null);
        assert_eq!(
            eval_src("epoch_year(951827696789)", &tape)?,
            ExprValue::Int(2000)
        );
        assert_eq!(
            eval_src("epoch_month(951827696789)", &tape)?,
            ExprValue::Int(2)
        );
        assert_eq!(
            eval_src("epoch_day(951827696789)", &tape)?,
            ExprValue::Int(29)
        );
        assert_eq!(
            eval_src("epoch_hour(951827696789)", &tape)?,
            ExprValue::Int(12)
        );
        assert_eq!(
            eval_src("date_trunc('second', 951827696789)", &tape)?,
            ExprValue::Int(951_827_696_000)
        );
        assert_eq!(
            eval_src("date_trunc('minute', 951827696789)", &tape)?,
            ExprValue::Int(951_827_640_000)
        );
        assert_eq!(
            eval_src("date_trunc('hour', 951827696789)", &tape)?,
            ExprValue::Int(951_825_600_000)
        );
        assert_eq!(
            eval_src("date_trunc('day', 951827696789)", &tape)?,
            ExprValue::Int(951_782_400_000)
        );
        assert_eq!(
            eval_src("date_trunc('week', 951827696789)", &tape)?,
            ExprValue::Null
        );
        assert_eq!(
            eval_src("date_trunc('day', 'bad')", &tape)?,
            ExprValue::Null
        );

        // Logic / Introspection
        assert_eq!(eval_src("exists(count)", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("exists(missing)", &tape)?, ExprValue::Bool(false));
        assert_eq!(eval_src("is_null(empty)", &tape)?, ExprValue::Bool(true));
        assert_eq!(eval_src("is_null(count)", &tape)?, ExprValue::Bool(false));
        assert_eq!(
            eval_src("type_of('x')", &tape)?,
            ExprValue::Str("string".to_owned())
        );
        assert_eq!(
            eval_src("type_of(1)", &tape)?,
            ExprValue::Str("int".to_owned())
        );
        assert_eq!(
            eval_src("type_of(1.5)", &tape)?,
            ExprValue::Str("float".to_owned())
        );
        assert_eq!(
            eval_src("type_of(true)", &tape)?,
            ExprValue::Str("bool".to_owned())
        );
        assert_eq!(
            eval_src("type_of(null)", &tape)?,
            ExprValue::Str("null".to_owned())
        );

        // Catalog assertion: >= 75 builtins, unique names, and EVERY single builtin compiles & evaluates!
        let names = builtin_function_names();
        assert!(
            names.len() >= 75,
            "expected >= 75 builtins, got {}",
            names.len()
        );
        let mut seen = std::collections::BTreeSet::new();
        for &name in names {
            assert!(seen.insert(name), "duplicate builtin name '{name}'");
            let probe = match name {
                "now_ns" | "now_ms" | "now_secs" => format!("{name}()"),
                "lower" | "upper" | "trim" | "trim_start" | "trim_end" | "len" | "reverse"
                | "capitalize" | "title_case" | "slugify" | "word_count" | "is_empty"
                | "is_ascii" | "is_health_check" | "is_static_file" | "is_debug"
                | "escape_html" | "mask_email" | "redact_digits" | "json_len" | "json_keys"
                | "json_type" | "encode_json_str" | "url_encode" | "url_decode" | "url_scheme"
                | "url_host" | "url_port" | "url_path" | "url_query" | "ip_version"
                | "is_private_ip" | "is_loopback_ip" | "is_ipv4" | "is_ipv6" | "ua_browser"
                | "ua_os" | "ua_is_bot" | "base64_encode" | "base64_decode" | "hex_encode"
                | "hex_decode" | "sha256" | "sha512" | "fnv1a_64" | "int" | "to_int" | "float"
                | "to_float" | "str" | "to_string" | "to_bool" | "abs" | "round" | "floor"
                | "ceil" | "sqrt" | "log10" | "sign" | "is_number" | "parse_rfc3339_ms"
                | "format_epoch_iso" | "epoch_year" | "epoch_month" | "epoch_day"
                | "epoch_hour" | "coalesce" | "exists" | "is_null" | "type_of" => {
                    format!("{name}('1')")
                }
                "concat" => "concat('a', 'b')".to_owned(),
                "substr" | "strip_prefix" | "strip_suffix" | "split_len" | "join" | "contains"
                | "starts_with" | "ends_with" | "index_of" | "last_index_of" | "repeat"
                | "truncate" | "regex_match" | "regex_extract" | "json_get" | "json_has"
                | "kv_get" | "url_param" | "cidr_match" | "hmac_sha256" | "min" | "max" | "pow"
                | "mod" | "date_trunc" | "in" => {
                    format!("{name}('1', '1')")
                }
                "replace" | "split" | "split_part" | "pad_left" | "pad_right" | "regex_replace"
                | "clamp" | "if" => format!("{name}('1', '1', '1')"),
                other => return Err(ExprError(format!("untested builtin in catalog: {other}"))),
            };
            let _ = eval_src(&probe, &tape)?;
        }
        Ok(())
    }
}
