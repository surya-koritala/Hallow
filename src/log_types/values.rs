//! Paths in JSON, dates, levels, templates and arithmetic for the steps of log types.

use super::event::ParsedLogEvent;
use super::grok::{civil_from_days, resolve_yearless_date_ms};
use crate::tape::parse_timestamp_ns;
use serde_json::{Map, Number, Value};

/// Read a dotted path from a JSON object (checking literal dotted keys first).
#[must_use]
pub(super) fn get_nested_value<'a>(root: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    if let Some(direct) = root.get(path) {
        return Some(direct);
    }
    let mut cur = root;
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    while let Some(part) = parts.next() {
        let val = cur.get(part)?;
        if parts.peek().is_none() {
            return Some(val);
        }
        cur = val.as_object()?;
    }
    None
}

pub(super) fn get_nested_value_mut<'a>(
    root: &'a mut Map<String, Value>,
    path: &str,
) -> Option<&'a mut Value> {
    if root.contains_key(path) {
        return root.get_mut(path);
    }
    let mut cur = root;
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    while let Some(part) = parts.next() {
        let val = cur.get_mut(part)?;
        if parts.peek().is_none() {
            return Some(val);
        }
        cur = val.as_object_mut()?;
    }
    None
}

pub(super) fn remove_nested_value(root: &mut Map<String, Value>, path: &str) -> Option<Value> {
    if let Some(direct) = root.remove(path) {
        return Some(direct);
    }
    let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    remove_nested_rec(root, &parts)
}

pub(super) fn strip_json_nulls(map: &mut Map<String, Value>) {
    map.retain(|_, v| !v.is_null() && !matches!(v, Value::Array(a) if a.is_empty()));
    for v in map.values_mut() {
        if let Value::Object(child) = v {
            strip_json_nulls(child);
        }
    }
}

pub(super) fn is_generic_source_field(field: &str) -> bool {
    matches!(
        field,
        "timestamp"
            | "time"
            | "date"
            | "ts"
            | "level"
            | "status"
            | "severity"
            | "message"
            | "msg"
            | "service"
    )
}

pub(super) fn remove_nested_rec(map: &mut Map<String, Value>, parts: &[&str]) -> Option<Value> {
    if parts.len() == 1 {
        return map.remove(parts[0]);
    }
    let removed = if let Some(Value::Object(child)) = map.get_mut(parts[0]) {
        remove_nested_rec(child, &parts[1..])
    } else {
        None
    };
    if let Some(Value::Object(child)) = map.get(parts[0])
        && child.is_empty()
    {
        map.remove(parts[0]);
    }
    removed
}

pub(super) fn value_as_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(super) fn value_as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

pub(super) fn parse_value_to_epoch_ms(v: &Value, received_ms: i64) -> Option<i64> {
    match v {
        Value::Number(n) => {
            let raw = n.as_i64().or_else(|| {
                #[allow(clippy::cast_possible_truncation)]
                n.as_f64().map(|f| f as i64)
            })?;
            Some(raw)
        }
        Value::String(s) => parse_str_to_epoch_ms(s, received_ms),
        _ => None,
    }
}

pub(super) fn parse_str_to_epoch_ms(s: &str, received_ms: i64) -> Option<i64> {
    let t = s.trim();
    if let Ok(i) = t.parse::<i64>() {
        return Some(i);
    }
    if t.contains('.')
        && let Ok(f) = t.parse::<f64>()
        && f.is_finite()
        && f > 1e8
    {
        #[allow(clippy::cast_possible_truncation)]
        return Some((f * 1_000.0) as i64);
    }
    // Handle yearless BSD syslog strings around `received_ms` directly.
    if let Some(ms) = parse_bsd_syslog_ms(t, received_ms) {
        return Some(ms);
    }
    let (recv_year, _, _) = civil_from_days(received_ms.div_euclid(86_400_000));
    parse_timestamp_ns(t.as_bytes(), recv_year).map(|ns| (ns / 1_000_000).cast_signed())
}

pub(super) fn parse_bsd_syslog_ms(s: &str, received_ms: i64) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 15 || b[3] != b' ' || b[6] != b' ' || b[9] != b':' || b[12] != b':' {
        return None;
    }
    let month = match s.get(..3)?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    // (a letter of more than one byte may be where a digit should)
    let number = |at: std::ops::Range<usize>| s.get(at)?.trim().parse::<u32>().ok();
    let (day, hour) = (number(4..6)?, number(7..9)?);
    let (minute, second) = (number(10..12)?, number(13..15)?);
    resolve_yearless_date_ms(month, day, hour, minute, second, 0, 0, received_ms)
}

pub(crate) const fn epoch_to_unix_ns(raw: i64) -> u64 {
    let u = raw.cast_unsigned();
    if u > 100_000_000_000_000_000 {
        // Already nanoseconds
        u
    } else if u > 100_000_000_000_000 {
        // Microseconds -> ns
        u.saturating_mul(1_000)
    } else if u >= 10_000_000_000 {
        // Milliseconds -> ns
        u.saturating_mul(1_000_000)
    } else {
        // Seconds -> ns
        u.saturating_mul(1_000_000_000)
    }
}

pub(super) fn value_to_status(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) => {
            let code = n.as_i64()?;
            Some(
                match code {
                    0 => "emergency",
                    1 => "alert",
                    2 => "critical",
                    3 => "error",
                    4 => "warn",
                    5 => "notice",
                    6 => "info",
                    7 => "debug",
                    _ => return None,
                }
                .to_owned(),
            )
        }
        Value::String(s) => {
            if let Ok(code) = s.trim().parse::<i64>()
                && (0..=7).contains(&code)
            {
                return value_to_status(&Value::Number(Number::from(code)));
            }
            Some(normalize_status_str(s))
        }
        _ => None,
    }
}

pub(super) fn normalize_status_str(raw: &str) -> String {
    normalize_status_static(raw).to_owned()
}

pub(super) fn normalize_status_static(raw: &str) -> &'static str {
    let trimmed = raw.trim().as_bytes();
    let mut stack = [0u8; 16];
    let len = trimmed.len().min(stack.len());
    for (dst, &src) in stack[..len].iter_mut().zip(&trimmed[..len]) {
        *dst = src.to_ascii_lowercase();
    }
    let prefix = &stack[..len];
    if trimmed.len() <= stack.len() {
        match prefix {
            b"emerg" | b"emergency" | b"fatal" | b"panic" | b"f" | b"0" => return "emergency",
            b"alert" | b"a" | b"1" => return "alert",
            b"crit" | b"critical" | b"severe" | b"c" | b"2" => return "critical",
            b"err" | b"error" | b"e" | b"3" => return "error",
            b"warn" | b"warning" | b"w" | b"4" => return "warn",
            b"notice" | b"note" | b"n" | b"5" => return "notice",
            b"info" | b"information" | b"informational" | b"log" | b"i" | b"6" => return "info",
            b"debug" | b"trace" | b"verbose" | b"d" | b"7" => return "debug",
            b"ok" | b"success" | b"o" | b"s" => return "ok",
            _ => {}
        }
    }
    if prefix.starts_with(b"err") {
        "error"
    } else if prefix.starts_with(b"warn") {
        "warn"
    } else if prefix.starts_with(b"crit") || prefix.starts_with(b"sev") {
        "critical"
    } else if prefix.starts_with(b"emerg") || prefix.starts_with(b"fatal") {
        "emergency"
    } else if prefix.starts_with(b"alert") || prefix.starts_with(b"audit") {
        "alert"
    } else if prefix.starts_with(b"info") {
        "info"
    } else if prefix.starts_with(b"debug")
        || prefix.starts_with(b"dbg")
        || prefix.starts_with(b"diag")
        || prefix.starts_with(b"trac")
    {
        "debug"
    } else if prefix.starts_with(b"ok") || prefix.starts_with(b"sec") || prefix.starts_with(b"sys")
    {
        "ok"
    } else {
        // Datadog status-remapper falls back to "info" for unrecognized status values.
        "info"
    }
}

pub(super) fn eval_string_builder(
    template: &str,
    ev: &ParsedLogEvent,
    replace_missing: bool,
) -> Option<String> {
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(start) = rest.find("%{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Some(out);
        };
        let key = after[..end].trim();
        let val = if key == "message" {
            Some(ev.message.clone())
        } else if key == "status" {
            get_nested_value(&ev.custom, key)
                .and_then(value_as_template_str)
                .or_else(|| ev.status.clone())
        } else if key == "service" {
            get_nested_value(&ev.custom, key)
                .and_then(value_as_template_str)
                .or_else(|| ev.service.clone())
        } else {
            get_nested_value(&ev.custom, key)
                .and_then(value_as_template_str)
                .or_else(|| {
                    get_nested_through_arrays(&ev.custom, key)
                        .and_then(|v| value_as_template_str(&v))
                })
        };
        match val {
            Some(s) => out.push_str(&s),
            None if replace_missing => {}
            None => return None,
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

pub(super) fn eval_arithmetic(
    expr: &str,
    ev: &ParsedLogEvent,
    replace_missing: bool,
) -> Option<Value> {
    let tokens = tokenize_arith(expr)?;
    let mut pos = 0;
    let (val, all_ints) = parse_arith_add_sub(&tokens, &mut pos, ev, replace_missing)?;
    if pos != tokens.len() || !val.is_finite() {
        return None;
    }
    if all_ints && val.fract() == 0.0 && val.abs() < 9_007_199_254_740_992.0 {
        #[allow(clippy::cast_possible_truncation)]
        Some(Value::Number(Number::from(val as i64)))
    } else {
        Number::from_f64(val).map(Value::Number)
    }
}

#[derive(Debug, Clone)]
pub(super) enum ArithTok {
    Num(f64, bool),
    Field(String),
    Plus,
    Minus,
    Star,
    Slash,
    LParen,
    RParen,
}

pub(super) fn tokenize_arith(expr: &str) -> Option<Vec<ArithTok>> {
    let mut out = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'+' => {
                out.push(ArithTok::Plus);
                i += 1;
            }
            b'-' => {
                out.push(ArithTok::Minus);
                i += 1;
            }
            b'*' => {
                out.push(ArithTok::Star);
                i += 1;
            }
            b'/' => {
                out.push(ArithTok::Slash);
                i += 1;
            }
            b'(' => {
                out.push(ArithTok::LParen);
                i += 1;
            }
            b')' => {
                out.push(ArithTok::RParen);
                i += 1;
            }
            b'0'..=b'9' => {
                let start = i;
                let mut is_float = false;
                while i < bytes.len()
                    && (bytes[i].is_ascii_digit() || matches!(bytes[i], b'.' | b'e' | b'E'))
                {
                    if matches!(bytes[i], b'.' | b'e' | b'E') {
                        is_float = true;
                    }
                    i += 1;
                }
                let n = expr[start..i].parse::<f64>().ok()?;
                out.push(ArithTok::Num(n, !is_float));
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'+' | b'-' | b'*' | b'/' | b'(' | b')')
                {
                    i += 1;
                }
                let field = expr[start..i].trim_start_matches('@');
                out.push(ArithTok::Field(field.to_owned()));
            }
        }
    }
    Some(out)
}

pub(super) fn parse_arith_add_sub(
    toks: &[ArithTok],
    pos: &mut usize,
    ev: &ParsedLogEvent,
    replace_missing: bool,
) -> Option<(f64, bool)> {
    let (mut acc, mut is_int) = parse_arith_mul_div(toks, pos, ev, replace_missing)?;
    while let Some(tok) = toks.get(*pos) {
        match tok {
            ArithTok::Plus => {
                *pos += 1;
                let (rhs, r_int) = parse_arith_mul_div(toks, pos, ev, replace_missing)?;
                acc += rhs;
                is_int &= r_int;
            }
            ArithTok::Minus => {
                *pos += 1;
                let (rhs, r_int) = parse_arith_mul_div(toks, pos, ev, replace_missing)?;
                acc -= rhs;
                is_int &= r_int;
            }
            _ => break,
        }
    }
    Some((acc, is_int))
}

pub(super) fn parse_arith_mul_div(
    toks: &[ArithTok],
    pos: &mut usize,
    ev: &ParsedLogEvent,
    replace_missing: bool,
) -> Option<(f64, bool)> {
    let (mut acc, mut is_int) = parse_arith_unary(toks, pos, ev, replace_missing)?;
    while let Some(tok) = toks.get(*pos) {
        match tok {
            ArithTok::Star => {
                *pos += 1;
                let (rhs, r_int) = parse_arith_unary(toks, pos, ev, replace_missing)?;
                acc *= rhs;
                is_int &= r_int;
            }
            ArithTok::Slash => {
                *pos += 1;
                let (rhs, _) = parse_arith_unary(toks, pos, ev, replace_missing)?;
                if rhs == 0.0 {
                    return None;
                }
                acc /= rhs;
                is_int = false;
            }
            _ => break,
        }
    }
    Some((acc, is_int))
}

pub(super) fn parse_arith_unary(
    toks: &[ArithTok],
    pos: &mut usize,
    ev: &ParsedLogEvent,
    replace_missing: bool,
) -> Option<(f64, bool)> {
    match toks.get(*pos)? {
        ArithTok::Minus => {
            *pos += 1;
            let (v, i) = parse_arith_unary(toks, pos, ev, replace_missing)?;
            Some((-v, i))
        }
        ArithTok::Plus => {
            *pos += 1;
            parse_arith_unary(toks, pos, ev, replace_missing)
        }
        ArithTok::LParen => {
            *pos += 1;
            let res = parse_arith_add_sub(toks, pos, ev, replace_missing)?;
            if matches!(toks.get(*pos), Some(ArithTok::RParen)) {
                *pos += 1;
                Some(res)
            } else {
                None
            }
        }
        ArithTok::Num(n, i) => {
            *pos += 1;
            Some((*n, *i))
        }
        ArithTok::Field(name) => {
            *pos += 1;
            match get_nested_value(&ev.custom, name) {
                Some(Value::Number(n)) => {
                    let is_i = n.is_i64() || n.is_u64();
                    Some((n.as_f64()?, is_i))
                }
                Some(v) => Some((value_as_f64(v)?, false)),
                None if replace_missing => Some((0.0, true)),
                None => None,
            }
        }
        _ => None,
    }
}

pub(super) fn find_tag_value(tags: &[String], key: &str) -> Option<String> {
    let prefix = format!("{key}:");
    tags.iter()
        .find_map(|t| t.strip_prefix(&prefix).map(str::to_owned))
}

/// Traverse dotted `path` even when an intermediate segment is an array of objects,
/// collecting matching values (returning a single scalar if 1 match, or an array if multiple).
/// The value at `path`, where a list on the way stands for all its items.
pub(super) fn get_nested_through_arrays(root: &Map<String, Value>, path: &str) -> Option<Value> {
    let (first, rest) = path.split_once('.').unwrap_or((path, ""));
    let mut found = Vec::new();
    collect_path_values(root.get(first)?, rest, &mut found);
    match found.len() {
        0 => None,
        1 => found.pop().cloned(),
        _ => Some(found.into_iter().cloned().collect()),
    }
}

fn collect_path_values<'a>(value: &'a Value, path: &str, found: &mut Vec<&'a Value>) {
    match value {
        _ if path.is_empty() => {
            if !value.is_null() {
                found.push(value);
            }
        }
        Value::Object(map) => {
            let (first, rest) = path.split_once('.').unwrap_or((path, ""));
            if let Some(inner) = map.get(first) {
                collect_path_values(inner, rest, found);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_path_values(item, path, found);
            }
        }
        _ => {}
    }
}

pub(super) fn value_as_template_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().filter_map(value_as_template_str).collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(","))
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_without_a_year_is_near_the_time_the_log_came() {
        const JAN_2_2026: i64 = 1_767_312_000_000;
        const DAY: i64 = 86_400_000;
        let of = |text: &str| parse_bsd_syslog_ms(text, JAN_2_2026).map(|ms| ms - JAN_2_2026);
        assert_eq!(of("Jan  1 00:00:00"), Some(-DAY));
        assert_eq!(of("jan 02 10:20:30 host"), Some(37_230_000));
        assert_eq!(of("Dec 31 00:00:00"), Some(-2 * DAY));
        let months = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        for month in months {
            assert!(of(&format!("{month} 15 00:00:00")).is_some(), "{month}");
        }
        for wrong in [
            "",
            "Jan  1",
            "Foo  1 00:00:00",
            "Jan xx 00:00:00",
            "Jan  1 00-00-00",
            "Jan 01 10:00:€",
            "€ 01 10:00:000",
            "Jan € 0:00:00 0",
        ] {
            assert_eq!(of(wrong), None, "{wrong}");
        }
    }
}
