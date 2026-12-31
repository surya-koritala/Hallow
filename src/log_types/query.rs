//! The search language of Datadog, in which log types say which logs a step is for.

use super::event::ParsedLogEvent;
use super::values::{find_tag_value, get_nested_value};
use serde_json::Value;

#[derive(Debug, Clone)]
pub(super) enum QueryExpr {
    MatchAll,
    Not(Box<QueryExpr>),
    And(Vec<QueryExpr>),
    Or(Vec<QueryExpr>),
    Term {
        field: Option<String>,
        is_attr: bool,
        matcher: TermMatcher,
    },
}

#[derive(Debug, Clone)]
pub(super) enum TermMatcher {
    Exists,
    Exact(String),
    Wildcard(String),
    Range {
        low: Option<f64>,
        low_inc: bool,
        high: Option<f64>,
        high_inc: bool,
    },
    Cmp {
        op: CmpOp,
        val: f64,
    },
}

#[derive(Debug, Clone, Copy)]
pub(super) enum CmpOp {
    Gt,
    Gte,
    Lt,
    Lte,
}

pub(super) fn parse_query(input: &str) -> QueryExpr {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return QueryExpr::MatchAll;
    }
    let toks = tokenize_query(trimmed);
    let mut pos = 0;
    parse_q_or(&toks, &mut pos)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum QTok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    Word(String),
    Range(String),
}

pub(super) fn tokenize_query(s: &str) -> Vec<QTok> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            out.push(QTok::LParen);
            i += 1;
            continue;
        }
        if b == b')' {
            out.push(QTok::RParen);
            i += 1;
            continue;
        }
        if b == b'[' || b == b'{' {
            let close = if b == b'[' { b']' } else { b'}' };
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != close {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            out.push(QTok::Range(s[start..i].to_owned()));
            continue;
        }
        // Read word (preserving quoted segments and `field:value` / `field:[a TO b]`).
        let mut word = String::new();
        while i < bytes.len() {
            let cur = bytes[i];
            if cur.is_ascii_whitespace() || cur == b')' {
                break;
            }
            if cur == b'(' && !word.ends_with(':') {
                break;
            }
            if cur == b'(' && word.ends_with(':') {
                // Keep `field:` as its own token followed by `(`.
                break;
            }
            if cur == b'"' {
                word.push('"');
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        word.push(bytes[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    let ch = s[i..].chars().next().unwrap_or(' ');
                    word.push(ch);
                    i += ch.len_utf8();
                    if ch == '"' {
                        break;
                    }
                }
                continue;
            }
            if (cur == b'[' || cur == b'{') && word.ends_with(':') {
                let close = if cur == b'[' { b']' } else { b'}' };
                let start = i;
                while i < bytes.len() && bytes[i] != close {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                word.push_str(&s[start..i]);
                break;
            }
            let ch = s[i..].chars().next().unwrap_or(' ');
            word.push(ch);
            i += ch.len_utf8();
        }
        match word.as_str() {
            "AND" | "&&" => out.push(QTok::And),
            "OR" | "||" => out.push(QTok::Or),
            "NOT" | "!" => out.push(QTok::Not),
            _ if !word.is_empty() => out.push(QTok::Word(word)),
            _ => {}
        }
    }
    out
}

pub(super) fn parse_q_or(toks: &[QTok], pos: &mut usize) -> QueryExpr {
    let mut items = vec![parse_q_and(toks, pos)];
    while matches!(toks.get(*pos), Some(QTok::Or)) {
        *pos += 1;
        items.push(parse_q_and(toks, pos));
    }
    if items.len() == 1 {
        items.pop().unwrap_or(QueryExpr::MatchAll)
    } else {
        QueryExpr::Or(items)
    }
}

pub(super) fn parse_q_and(toks: &[QTok], pos: &mut usize) -> QueryExpr {
    let mut items = vec![parse_q_not(toks, pos)];
    loop {
        match toks.get(*pos) {
            Some(QTok::And) => {
                *pos += 1;
                items.push(parse_q_not(toks, pos));
            }
            Some(QTok::Word(_) | QTok::LParen | QTok::Not | QTok::Range(_)) => {
                items.push(parse_q_not(toks, pos));
            }
            _ => break,
        }
    }
    if items.len() == 1 {
        items.pop().unwrap_or(QueryExpr::MatchAll)
    } else {
        QueryExpr::And(items)
    }
}

pub(super) fn parse_q_not(toks: &[QTok], pos: &mut usize) -> QueryExpr {
    if matches!(toks.get(*pos), Some(QTok::Not)) {
        *pos += 1;
        return QueryExpr::Not(Box::new(parse_q_not(toks, pos)));
    }
    if let Some(QTok::Word(w)) = toks.get(*pos)
        && let Some(stripped) = w.strip_prefix('-')
        && !stripped.is_empty()
    {
        // Rewrite `-term` as `Not(term)`.
        if stripped.ends_with(':') && matches!(toks.get(*pos + 1), Some(QTok::LParen)) {
            let field_tok = stripped.to_owned();
            *pos += 1;
            let inner = parse_field_group(&field_tok, toks, pos);
            return QueryExpr::Not(Box::new(inner));
        }
        *pos += 1;
        return QueryExpr::Not(Box::new(parse_single_word_term(stripped)));
    }
    parse_q_primary(toks, pos)
}

pub(super) fn parse_q_primary(toks: &[QTok], pos: &mut usize) -> QueryExpr {
    match toks.get(*pos) {
        Some(QTok::LParen) => {
            *pos += 1;
            let inner = parse_q_or(toks, pos);
            if matches!(toks.get(*pos), Some(QTok::RParen)) {
                *pos += 1;
            }
            inner
        }
        Some(QTok::Word(w)) => {
            let w_owned = w.clone();
            *pos += 1;
            if w_owned.ends_with(':') {
                if matches!(toks.get(*pos), Some(QTok::LParen)) {
                    return parse_field_group(&w_owned, toks, pos);
                }
                if let Some(QTok::Word(val_w)) = toks.get(*pos) {
                    let combined = format!("{w_owned}{val_w}");
                    *pos += 1;
                    return parse_single_word_term(&combined);
                }
                if let Some(QTok::Range(r)) = toks.get(*pos) {
                    let combined = format!("{w_owned}{r}");
                    *pos += 1;
                    return parse_single_word_term(&combined);
                }
            }
            parse_single_word_term(&w_owned)
        }
        Some(QTok::Range(_)) => {
            *pos += 1;
            QueryExpr::MatchAll
        }
        _ => QueryExpr::MatchAll,
    }
}

pub(super) fn parse_field_group(field_colon: &str, toks: &[QTok], pos: &mut usize) -> QueryExpr {
    let raw_field = field_colon.trim_end_matches(':');
    let (is_attr, field) = match raw_field.strip_prefix('@') {
        Some(f) => (true, f.to_owned()),
        None => (false, raw_field.to_owned()),
    };
    // Skip `(`
    *pos += 1;
    let inner = parse_q_or(toks, pos);
    if matches!(toks.get(*pos), Some(QTok::RParen)) {
        *pos += 1;
    }
    bind_field_to_expr(inner, &field, is_attr)
}

pub(super) fn bind_field_to_expr(expr: QueryExpr, field: &str, is_attr: bool) -> QueryExpr {
    match expr {
        QueryExpr::MatchAll => QueryExpr::Term {
            field: Some(field.to_owned()),
            is_attr,
            matcher: TermMatcher::Exists,
        },
        QueryExpr::Not(inner) => {
            QueryExpr::Not(Box::new(bind_field_to_expr(*inner, field, is_attr)))
        }
        QueryExpr::And(items) => QueryExpr::And(
            items
                .into_iter()
                .map(|e| bind_field_to_expr(e, field, is_attr))
                .collect(),
        ),
        QueryExpr::Or(items) => QueryExpr::Or(
            items
                .into_iter()
                .map(|e| bind_field_to_expr(e, field, is_attr))
                .collect(),
        ),
        QueryExpr::Term {
            field: None,
            matcher,
            ..
        } => QueryExpr::Term {
            field: Some(field.to_owned()),
            is_attr,
            matcher,
        },
        other @ QueryExpr::Term { .. } => other,
    }
}

pub(super) fn parse_single_word_term(word: &str) -> QueryExpr {
    if word == "*" {
        return QueryExpr::MatchAll;
    }
    if let Some((lhs, rhs)) = split_field_colon(word) {
        let (is_attr, field) = match lhs.strip_prefix('@') {
            Some(f) => (true, f.to_owned()),
            None => (false, lhs.to_owned()),
        };
        let matcher = parse_term_matcher(rhs);
        QueryExpr::Term {
            field: Some(field),
            is_attr,
            matcher,
        }
    } else {
        let matcher = parse_term_matcher(word);
        QueryExpr::Term {
            field: None,
            is_attr: false,
            matcher,
        }
    }
}

pub(super) fn split_field_colon(word: &str) -> Option<(&str, &str)> {
    if word.starts_with('"') {
        return None;
    }
    let idx = word.find(':')?;
    if idx == 0 {
        return None;
    }
    Some((&word[..idx], &word[idx + 1..]))
}

pub(super) fn parse_term_matcher(raw: &str) -> TermMatcher {
    let s = raw.trim();
    if s == "*" || s.is_empty() {
        return TermMatcher::Exists;
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let unquoted = &s[1..s.len() - 1];
        if unquoted == "*" || !unquoted.contains('*') {
            return TermMatcher::Exact(unquoted.to_owned());
        }
        return TermMatcher::Wildcard(unquoted.to_owned());
    }
    if (s.starts_with('[') && s.ends_with(']')) || (s.starts_with('{') && s.ends_with('}')) {
        let low_inc = s.starts_with('[');
        let high_inc = s.ends_with(']');
        let inner = &s[1..s.len() - 1];
        if let Some((lo, hi)) = inner.split_once(" TO ") {
            let low = if lo.trim() == "*" {
                None
            } else {
                lo.trim().parse::<f64>().ok()
            };
            let high = if hi.trim() == "*" {
                None
            } else {
                hi.trim().parse::<f64>().ok()
            };
            return TermMatcher::Range {
                low,
                low_inc,
                high,
                high_inc,
            };
        }
    }
    if let Some(rest) = s.strip_prefix(">=")
        && let Ok(v) = rest.parse::<f64>()
    {
        return TermMatcher::Cmp {
            op: CmpOp::Gte,
            val: v,
        };
    }
    if let Some(rest) = s.strip_prefix("<=")
        && let Ok(v) = rest.parse::<f64>()
    {
        return TermMatcher::Cmp {
            op: CmpOp::Lte,
            val: v,
        };
    }
    if let Some(rest) = s.strip_prefix('>')
        && let Ok(v) = rest.parse::<f64>()
    {
        return TermMatcher::Cmp {
            op: CmpOp::Gt,
            val: v,
        };
    }
    if let Some(rest) = s.strip_prefix('<')
        && let Ok(v) = rest.parse::<f64>()
    {
        return TermMatcher::Cmp {
            op: CmpOp::Lt,
            val: v,
        };
    }
    let unquoted = strip_quotes(s);
    TermMatcher::Wildcard(unquoted.to_owned())
}

pub(super) fn strip_quotes(s: &str) -> &str {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

pub(super) fn eval_query(expr: &QueryExpr, ev: &ParsedLogEvent) -> bool {
    match expr {
        QueryExpr::MatchAll => true,
        QueryExpr::Not(inner) => !eval_query(inner, ev),
        QueryExpr::And(items) => items.iter().all(|e| eval_query(e, ev)),
        QueryExpr::Or(items) => items.iter().any(|e| eval_query(e, ev)),
        QueryExpr::Term {
            field,
            is_attr,
            matcher,
        } => eval_term(field.as_deref(), *is_attr, matcher, ev),
    }
}

pub(super) fn eval_term(
    field: Option<&str>,
    is_attr: bool,
    matcher: &TermMatcher,
    ev: &ParsedLogEvent,
) -> bool {
    let Some(f) = field else {
        return match matcher {
            TermMatcher::Exists => true,
            TermMatcher::Exact(part) => contains_ci(&ev.message, part),
            TermMatcher::Wildcard(pat) => {
                if pat.contains('*') || pat.contains('?') {
                    wildcard_match_ci(pat, &ev.message)
                } else {
                    contains_ci(&ev.message, pat)
                }
            }
            TermMatcher::Range { .. } | TermMatcher::Cmp { .. } => false,
        };
    };

    if !is_attr {
        match f {
            "status" => {
                return ev
                    .status
                    .as_deref()
                    .is_some_and(|s| eval_str_matcher(s, matcher));
            }
            "service" => {
                return ev
                    .service
                    .as_deref()
                    .is_some_and(|s| eval_str_matcher(s, matcher));
            }
            "message" => return eval_str_matcher(&ev.message, matcher),
            "source" => {
                // In single-pipeline evaluation, `source:...` matches either a matching tag or is
                // handled by the outer pipeline selector.
                if let Some(tag_v) = find_tag_value(&ev.tags, "source") {
                    return eval_str_matcher(&tag_v, matcher);
                }
                return true;
            }
            _ => {
                if let Some(tag_v) = find_tag_value(&ev.tags, f) {
                    return eval_str_matcher(&tag_v, matcher);
                }
            }
        }
    }

    let Some(val) = get_nested_value(&ev.custom, f) else {
        return false;
    };
    eval_value_matcher(val, matcher)
}

pub(super) fn eval_value_matcher(val: &Value, matcher: &TermMatcher) -> bool {
    match val {
        Value::Null => false,
        Value::Array(items) => match matcher {
            TermMatcher::Exists => !items.is_empty(),
            _ => items.iter().any(|item| eval_value_matcher(item, matcher)),
        },
        Value::Object(map) => matches!(matcher, TermMatcher::Exists) && !map.is_empty(),
        Value::String(s) => eval_str_matcher(s, matcher),
        Value::Number(n) => match matcher {
            TermMatcher::Exists => true,
            TermMatcher::Range {
                low,
                low_inc,
                high,
                high_inc,
            } => n
                .as_f64()
                .is_some_and(|v| eval_range(v, *low, *low_inc, *high, *high_inc)),
            TermMatcher::Cmp { op, val: rhs } => n.as_f64().is_some_and(|v| eval_cmp(v, *op, *rhs)),
            TermMatcher::Exact(lit) => {
                if let (Some(a), Ok(b)) = (n.as_f64(), lit.parse::<f64>()) {
                    (a - b).abs() < f64::EPSILON
                } else {
                    n.to_string().eq_ignore_ascii_case(lit)
                }
            }
            TermMatcher::Wildcard(pat) => {
                if let (Some(a), Ok(b)) = (n.as_f64(), pat.parse::<f64>()) {
                    (a - b).abs() < f64::EPSILON
                } else {
                    wildcard_match_ci(pat, &n.to_string())
                }
            }
        },
        Value::Bool(b) => match matcher {
            TermMatcher::Exists => true,
            TermMatcher::Exact(lit) => lit.eq_ignore_ascii_case(if *b { "true" } else { "false" }),
            TermMatcher::Wildcard(pat) => wildcard_match_ci(pat, if *b { "true" } else { "false" }),
            _ => false,
        },
    }
}

pub(super) fn eval_str_matcher(s: &str, matcher: &TermMatcher) -> bool {
    match matcher {
        TermMatcher::Exists => !s.is_empty(),
        TermMatcher::Exact(lit) => s.eq_ignore_ascii_case(lit),
        TermMatcher::Wildcard(pat) => wildcard_match_ci(pat, s),
        TermMatcher::Range {
            low,
            low_inc,
            high,
            high_inc,
        } => s
            .trim()
            .parse::<f64>()
            .ok()
            .is_some_and(|v| eval_range(v, *low, *low_inc, *high, *high_inc)),
        TermMatcher::Cmp { op, val: rhs } => s
            .trim()
            .parse::<f64>()
            .ok()
            .is_some_and(|v| eval_cmp(v, *op, *rhs)),
    }
}

pub(super) fn eval_range(
    v: f64,
    low: Option<f64>,
    low_inc: bool,
    high: Option<f64>,
    high_inc: bool,
) -> bool {
    let ok_lo = match low {
        Some(l) => {
            if low_inc {
                v >= l
            } else {
                v > l
            }
        }
        None => true,
    };
    let ok_hi = match high {
        Some(h) => {
            if high_inc {
                v <= h
            } else {
                v < h
            }
        }
        None => true,
    };
    ok_lo && ok_hi
}

pub(super) fn eval_cmp(v: f64, op: CmpOp, rhs: f64) -> bool {
    match op {
        CmpOp::Gt => v > rhs,
        CmpOp::Gte => v >= rhs,
        CmpOp::Lt => v < rhs,
        CmpOp::Lte => v <= rhs,
    }
}

/// Whether `text` fits a pattern with `*` and `?`, in upper or lower case.
pub(super) fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let (mut p, mut t) = (pattern.chars(), text.chars());
    // What to go back to: the pattern after the last `*`, and the text it was tried on.
    let mut star = None;
    loop {
        let (before, rest) = (p.clone(), t.clone());
        match (p.next(), t.next()) {
            (Some('*'), _) => {
                star = Some((p.clone(), rest.clone()));
                t = rest;
            }
            (None, None) => return true,
            (Some(a), Some(b)) if a == '?' || a.eq_ignore_ascii_case(&b) => {}
            (_, None) => return before.as_str().bytes().all(|b| b == b'*'),
            _ => {
                let Some((after, on)) = &mut star else {
                    return false;
                };
                on.next();
                (p, t) = (after.clone(), on.clone());
            }
        }
    }
}

/// Whether `text` has `part` in it, in upper or lower case.
pub(super) fn contains_ci(text: &str, part: &str) -> bool {
    let (text, part) = (text.as_bytes(), part.as_bytes());
    let Some(&first) = part.first() else {
        return true;
    };
    let last = text.len().saturating_sub(part.len() - 1);
    memchr::memchr2_iter(
        first.to_ascii_lowercase(),
        first.to_ascii_uppercase(),
        &text[..last],
    )
    .any(|at| text[at..at + part.len()].eq_ignore_ascii_case(part))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_and_parts_fit_in_any_case() {
        for (pattern, text, fits) in [
            ("*bsd*", "FreeBSD 14", true),
            ("a*b*c", "aXXbYYbZc", true),
            ("a*b*c", "aXXbYY", false),
            ("?rror", "Error", true),
            ("?", "", false),
            ("?", "é", true),
            ("caf?*", "Café au lait", true),
            ("**", "", true),
            ("", "", true),
            ("", "a", false),
            ("ab*", "a", false),
        ] {
            assert_eq!(wildcard_match_ci(pattern, text), fits, "{pattern} {text}");
        }
        for (part, text, fits) in [
            ("denied", "Access DENIED", true),
            ("denied", "enied", false),
            ("ed", "denied", true),
            ("é", "Café", true),
            ("", "", true),
            ("long", "lon", false),
        ] {
            assert_eq!(contains_ci(text, part), fits, "{part} {text}");
        }
    }
}
