//! The JavaScript in Cribl's settings, as far as Hallow can say the same.

use super::cribl::MARK;
use super::looks::{place, with_times};
use super::vrl::{split_top_level_commas, strip_outer_parens};
use super::{
    MigratedStep, escape_regex_literal, is_condition, regex_groups, toml_quote,
    unquote_single_js_literal,
};

/// Gives the name in Hallow of a field of Cribl.
pub(super) type NameOf<'a> = &'a dyn Fn(&str) -> String;

/// Where the text ends that `js` starts with, after its closing quote.
fn end_of_quote(js: &str) -> usize {
    let bytes = js.as_bytes();
    let mut at = 1;
    while at < bytes.len() && bytes[at] != bytes[0] {
        at += if bytes[at] == b'\\' { 2 } else { 1 };
    }
    (at + 1).min(bytes.len())
}

const fn is_in_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$')
}

/// The length of a path such as `user.name` at the start of `js`.
fn path_len(js: &str) -> usize {
    let bytes = js.as_bytes();
    let mut end = 0;
    while end < bytes.len() {
        let is_dot = bytes[end] == b'.' && bytes.get(end + 1).copied().is_some_and(is_in_word);
        if !is_in_word(bytes[end]) && !is_dot {
            break;
        }
        end += 1;
    }
    end
}

/// `js` with the names that its fields have in Hallow.
pub(super) fn with_names(js: &str, of: NameOf<'_>) -> String {
    const WORDS: [&str; 17] = [
        "true",
        "false",
        "null",
        "undefined",
        "typeof",
        "new",
        "in",
        "instanceof",
        "C",
        "Math",
        "Date",
        "JSON",
        "Number",
        "String",
        "Boolean",
        "parseInt",
        "parseFloat",
    ];
    let mut out = String::with_capacity(js.len() + 16);
    let mut rest = js;
    while let Some(ch) = rest.chars().next() {
        let last = out.trim_end().bytes().last();
        let len = match ch {
            '"' | '\'' | '`' => end_of_quote(rest),
            // (after a value it divides)
            '/' if last.is_none_or(|b| matches!(b, b'(' | b',' | b'=' | b'&' | b'|' | b'!')) => {
                end_of_quote(rest)
            }
            '.' => 1 + path_len(&rest[1..]),
            _ if ch.is_ascii_digit() => path_len(rest),
            _ if ch.is_ascii() && is_in_word(ch as u8) => {
                let len = path_len(rest);
                let (path, after) = rest.split_at(len);
                let first = path.split('.').next().unwrap_or(path);
                let is_call = after.trim_start().starts_with('(');
                let is_known = WORDS.contains(&first) || (is_call && first == path);
                let is_length = path.ends_with(".length");
                let (field, method) = match path.rfind('.').filter(|_| is_call || is_length) {
                    Some(dot) => path.split_at(dot),
                    None => (path, ""),
                };
                // (`__e` is the log itself)
                let field = field.strip_prefix("__e.").unwrap_or(field);
                if is_known {
                    out.push_str(path);
                } else if is_length {
                    out.extend(["len(", &of(field), ")"]);
                } else {
                    out.push_str(&of(field));
                    out.push_str(method);
                }
                rest = after;
                continue;
            }
            _ => ch.len_utf8(),
        };
        out.push_str(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

/// The parts of a text in backticks: what stands there and what is filled in.
fn parts_of_template(js: &str) -> Option<Vec<Result<String, &str>>> {
    let mut rest = js.strip_prefix('`')?.strip_suffix('`')?;
    let mut parts = Vec::new();
    while let Some((text, after)) = rest.split_once("${") {
        let end = end_of_braces(after)?;
        parts.push(Ok(text.to_owned()));
        parts.push(Err(after[..end].trim()));
        rest = &after[end + 1..];
    }
    parts.push(Ok(rest.to_owned()));
    parts.retain(|part| part.as_deref() != Ok(""));
    let is_plain =
        |part: &Result<String, &str>| part.as_ref().is_ok_and(|s| s.contains(['`', '\\']));
    (!parts.iter().any(is_plain)).then_some(parts)
}

/// Where the `}` is that ends `js`.
fn end_of_braces(js: &str) -> Option<usize> {
    let mut depth = 0u32;
    let mut at = 0;
    while let Some(b) = js.as_bytes().get(at) {
        match b {
            b'"' | b'\'' | b'`' => {
                at += end_of_quote(&js[at..]);
                continue;
            }
            b'{' => depth += 1,
            b'}' if depth == 0 => return Some(at),
            b'}' => depth -= 1,
            _ => {}
        }
        at += 1;
    }
    None
}

/// `js` with `concat("a-", host)` for each text in backticks, or nothing if one cannot be read.
fn without_templates(js: &str) -> Option<String> {
    let mut out = String::with_capacity(js.len());
    let mut rest = js;
    while let Some(at) = rest.find(['"', '\'', '`']) {
        let end = at + end_of_quote(&rest[at..]);
        out.push_str(&rest[..at]);
        let text = &rest[at..end];
        if text.starts_with('`') {
            let mut parts = Vec::new();
            for part in parts_of_template(text)? {
                parts.push(match part {
                    Ok(text) => toml_quote(&text),
                    Err(js) => without_templates(js)?,
                });
            }
            match &parts[..] {
                [] => out.push_str("\"\""),
                _ => out.extend(["concat(", &parts.join(", "), ")"]),
            }
        } else {
            out.push_str(text);
        }
        rest = &rest[end..];
    }
    out.push_str(rest);
    Some(out)
}

/// The parts of `'a-' + host`.
fn added(js: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut from, mut at, mut depth) = (0, 0, 0i32);
    while let Some(b) = js.as_bytes().get(at) {
        match b {
            b'"' | b'\'' | b'`' => {
                at += end_of_quote(&js[at..]);
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'+' if depth == 0 => {
                parts.push(js[from..at].trim());
                from = at + 1;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(js[from..].trim());
    parts
}

/// A setting that is JavaScript, such as `'logs'`, `'a-' + host` or a text in backticks with fields
/// and times, as a text that Hallow fills in for each log. Nothing if Hallow cannot say the same.
pub(super) fn text_of(js: &str, of: NameOf<'_>) -> Option<String> {
    let parts = added(js.trim());
    if parts.len() > 1 {
        return parts.into_iter().map(|part| text_of(part, of)).collect();
    }
    let js = parts[0];
    if let Some(text) = unquote_single_js_literal(js) {
        return Some(text);
    }
    if js.starts_with('`') {
        let parts = parts_of_template(js)?.into_iter();
        return parts
            .map(|part| part.map_or_else(|js| text_of(js, of), Some))
            .collect();
    }
    if let Some(call) = js.strip_prefix("C.Time.strftime(") {
        let inside = call.strip_suffix(')')?;
        let [time, form, ..] = &split_top_level_commas(inside)[..] else {
            return None;
        };
        let form = unquote_single_js_literal(form)?;
        return time.contains("_time").then(|| with_times(&form));
    }
    if let Some(name) = js.strip_prefix("C.env.") {
        return is_simple_field_ident(name).then(|| format!("${{{name}}}"));
    }
    let field = js.strip_prefix("__e.").unwrap_or(js);
    let is_field = is_simple_field_ident(field)
        && !field.starts_with("C.")
        && !matches!(field, "_time" | "true" | "false" | "null" | "undefined");
    is_field.then(|| place(&of(field)))
}

/// A condition of Cribl as one of Hallow. `of` gives the names of its fields here.
pub(super) fn cribl_filter_to_hallow(raw: &str, of: NameOf<'_>) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("true") {
        return Some("true".to_owned());
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Some("false".to_owned());
    }

    let step1 = normalize_js_ops_and_quotes(&with_names(trimmed, of));
    let step2 = with_truth(&rewrite_js_method_predicates(&step1));
    if is_condition(&step2) {
        return Some(step2);
    }
    cribl_js_to_hallow_ql(trimmed, of).filter(|expr| is_condition(expr))
}

/// Convert `===`/`!==` to `==`/`!=` and single-quoted JS string literals to double-quoted
/// literals outside of already double-quoted strings.
fn normalize_js_ops_and_quotes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    let mut rest = raw;
    while let Some(ch) = rest.chars().next() {
        if matches!(ch, '"' | '\'') {
            let mut chars = rest[1..].chars();
            out.push('"');
            while let Some(inner) = chars.next() {
                match inner {
                    '\\' => match chars.next() {
                        Some('\'') => out.push('\''),
                        next => {
                            out.push('\\');
                            out.extend(next);
                        }
                    },
                    _ if inner == ch => {
                        out.push('"');
                        break;
                    }
                    '"' => out.push_str("\\\""),
                    _ => out.push(inner),
                }
            }
            rest = chars.as_str();
            continue;
        }
        let ops = ["===", "!==", "==", "!="];
        if let Some(op) = ops.into_iter().find(|op| rest.starts_with(op)) {
            rest = &rest[op.len()..];
            push_spaced_op(&mut out, &op[..2], rest.as_bytes().first());
            continue;
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}

fn push_spaced_op(out: &mut String, op: &str, next: Option<&u8>) {
    if !out.is_empty() && !out.ends_with(' ') {
        out.push(' ');
    }
    out.push_str(op);
    if !matches!(next, Some(b' ' | b'\t')) {
        out.push(' ');
    }
}

/// Say of each field that stands alone in a condition that it is there and not empty, 0 or false,
/// which is what JavaScript asks.
fn with_truth(js: &str) -> String {
    let js = js.trim();
    for op in ["||", "&&"] {
        let parts = split_outside(js, op);
        if parts.len() > 1 {
            let parts: Vec<String> = parts.into_iter().map(with_truth).collect();
            return parts.join(&format!(" {op} "));
        }
    }
    if let Some(inner) = js.strip_prefix('!').filter(|rest| !rest.starts_with('=')) {
        let inner = with_truth(inner);
        return match strip_outer_parens(&inner) {
            Some(_) => format!("!{inner}"),
            None => format!("!({inner})"),
        };
    }
    if let Some(inner) = strip_outer_parens(js) {
        let inner = with_truth(inner);
        return match strip_outer_parens(&inner) {
            Some(_) => inner,
            None => format!("({inner})"),
        };
    }
    if !is_simple_field_ident(js) || matches!(js, "true" | "false" | "null") {
        return js.to_owned();
    }
    if js.starts_with(MARK) {
        return format!("exists({js})");
    }
    format!("(exists({js}) && {js} != \"\" && {js} != 0 && {js} != false)")
}

/// The parts of `js` between these operators, where no quotes or brackets are around them.
fn split_outside<'a>(js: &'a str, op: &str) -> Vec<&'a str> {
    let (mut parts, mut from, mut at, mut depth) = (Vec::new(), 0, 0, 0i32);
    while let Some(b) = js.as_bytes().get(at) {
        match b {
            b'"' | b'\'' | b'`' => {
                at += end_of_quote(&js[at..]);
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ if depth == 0 && js.as_bytes()[at..].starts_with(op.as_bytes()) => {
                parts.push(&js[from..at]);
                at += op.len();
                from = at;
                continue;
            }
            _ => {}
        }
        at += 1;
    }
    parts.push(&js[from..]);
    parts
}

/// Rewrite simple JS predicate calls like `field.includes("x")`, `field.startsWith("x")`,
/// `Boolean(field)`, and `field.match(/pat/)` into Hallow filter syntax.
fn rewrite_js_method_predicates(input: &str) -> String {
    let mut s = input.to_owned();
    for (method, hallow_op) in [
        (".includes(", " contains "),
        (".startsWith(", " starts_with "),
    ] {
        while let Some(pos) = find_outside_double_quotes(&s, method, 0) {
            let after = &s[pos + method.len()..];
            let Some(close_rel) = find_closing_paren(after) else {
                break;
            };
            let arg = after[..close_rel].trim();
            let rest = &after[close_rel + 1..];
            s = format!("{}{hallow_op}{arg}{rest}", &s[..pos]);
        }
    }
    while let Some(pos) = find_outside_double_quotes(&s, "Boolean(", 0) {
        let after = &s[pos + "Boolean(".len()..];
        let Some(close_rel) = find_closing_paren(after) else {
            break;
        };
        let arg = after[..close_rel].trim();
        let rest = &after[close_rel + 1..];
        let is_field = is_simple_field_ident(arg);
        let (open, close) = if is_field { ("", "") } else { ("(", ")") };
        s = format!("{}{open}{arg}{close}{rest}", &s[..pos]);
    }
    while let Some(pos) = find_outside_double_quotes(&s, ".endsWith(", 0) {
        let after = &s[pos + ".endsWith(".len()..];
        let Some(close_rel) = find_closing_paren(after) else {
            break;
        };
        let arg = after[..close_rel].trim();
        let Some(lit) = unquote_single_js_literal(arg) else {
            break;
        };
        let pat = format!("{}$", escape_regex_literal(&lit));
        let rest = &after[close_rel + 1..];
        s = format!("{} ~= {}{rest}", &s[..pos], toml_quote(&pat));
    }
    while let Some(pos) = find_outside_double_quotes(&s, ".match(", 0) {
        let after = &s[pos + ".match(".len()..];
        let Some(close_rel) = find_closing_paren(after) else {
            break;
        };
        let arg = after[..close_rel].trim();
        let pat = strip_js_regex_delimiters(arg);
        let rest = &after[close_rel + 1..];
        s = format!("{} ~= {}{rest}", &s[..pos], toml_quote(&pat));
    }
    s
}

fn find_closing_paren(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_double = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' => in_double = !in_double,
            b'(' if !in_double => depth += 1,
            b')' if !in_double => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// A step that gives `field` a value.
pub(super) fn cribl_eval_value_to_step(
    field: &str,
    raw_value: &str,
    of: NameOf<'_>,
) -> Result<MigratedStep, String> {
    let t = raw_value.trim();
    if t.is_empty() {
        return Err(raw_value.to_owned());
    }
    if let Some(lit) = unquote_single_js_literal(t) {
        return Ok(MigratedStep::Set {
            field: field.to_owned(),
            value: lit,
        });
    }
    if is_simple_field_ident(t) && !matches!(t, "true" | "false" | "null") {
        return Ok(MigratedStep::CopyField {
            from: of(t),
            to: field.to_owned(),
        });
    }

    if let Some(expr) = cribl_js_to_hallow_ql(t, of) {
        Ok(MigratedStep::Eval {
            field: field.to_owned(),
            expr,
        })
    } else {
        Err(raw_value.to_owned())
    }
}

/// Auto-translate common Cribl Stream JS expressions into validated `Hallow-QL` v2.
fn cribl_js_to_hallow_ql(raw: &str, of: NameOf<'_>) -> Option<String> {
    let plain = without_templates(raw.trim())?;
    let normalized = normalize_js_ops_and_quotes(&with_names(&plain, of));
    let with_helpers = rewrite_cribl_c_helpers(&normalized)?;
    let translated = rewrite_js_postfix_methods(&with_helpers);
    crate::expr::CompiledExpr::compile(&translated)
        .ok()
        .map(|_| translated)
}

fn rewrite_cribl_c_helpers(input: &str) -> Option<String> {
    const DIRECT_MAP: &[(&str, &str)] = &[
        ("C.Text.slugify(", "slugify("),
        ("C.Crypto.sha256(", "sha256("),
        ("C.Crypto.sha512(", "sha512("),
        ("C.Mask.sha256(", "sha256("),
        ("C.Encode.base64(", "base64_encode("),
        ("C.Decode.base64(", "base64_decode("),
        ("C.Encode.hex(", "hex_encode("),
        ("C.Decode.hex(", "hex_decode("),
        ("Boolean(hallow_is_", "exists(hallow_is_"),
        ("Boolean(", "!!("),
        ("Date.now(", "now_ms("),
    ];

    let mut s = input.to_owned();
    for &(from, to) in DIRECT_MAP {
        let mut cursor = 0usize;
        while let Some(pos) = find_outside_double_quotes(&s, from, cursor) {
            let valid_start = pos == 0
                || !s.as_bytes()[pos - 1].is_ascii_alphanumeric() && s.as_bytes()[pos - 1] != b'_';
            if !valid_start {
                cursor = pos + from.len();
                continue;
            }
            s.replace_range(pos..pos + from.len(), to);
            cursor = pos + to.len();
        }
    }

    let mut cursor = 0usize;
    while let Some(pos) = find_outside_double_quotes(&s, "C.Net.cidrMatch(", cursor) {
        let after = &s[pos + "C.Net.cidrMatch(".len()..];
        let close_rel = find_closing_paren(after)?;
        let args = split_top_level_commas(&after[..close_rel]);
        if args.len() != 2 {
            return None;
        }
        let replacement = format!("cidr_match({}, {})", args[1], args[0]);
        let end = pos + "C.Net.cidrMatch(".len() + close_rel + 1;
        s.replace_range(pos..end, &replacement);
        cursor = pos + replacement.len();
    }
    Some(s)
}

fn rewrite_js_postfix_methods(input: &str) -> String {
    const METHODS: &[(&str, &str, bool)] = &[
        (".toLowerCase(", "lower", false),
        (".toUpperCase(", "upper", false),
        (".trim(", "trim", false),
        (".trimStart(", "trim_start", false),
        (".trimEnd(", "trim_end", false),
        (".startsWith(", "starts_with", true),
        (".endsWith(", "ends_with", true),
        (".includes(", "contains", true),
        (".replace(", "replace", true),
    ];

    let mut s = input.to_owned();
    for _ in 0..32 {
        let mut earliest: Option<(usize, &str, &str, bool)> = None;
        for &(needle, fn_name, takes_args) in METHODS {
            if let Some(pos) = find_outside_double_quotes(&s, needle, 0)
                && earliest.is_none_or(|(best, ..)| pos < best)
            {
                earliest = Some((pos, needle, fn_name, takes_args));
            }
        }
        let Some((dot_pos, needle, fn_name, takes_args)) = earliest else {
            break;
        };
        let Some(recv_start) = find_js_receiver_start(&s, dot_pos) else {
            break;
        };
        let after_open = &s[dot_pos + needle.len()..];
        let Some(close_rel) = find_closing_paren(after_open) else {
            break;
        };
        let args_raw = after_open[..close_rel].trim();
        let recv = s[recv_start..dot_pos].trim();
        let replacement = if takes_args {
            if args_raw.is_empty() {
                break;
            }
            format!("{fn_name}({recv}, {args_raw})")
        } else {
            if !args_raw.is_empty() {
                break;
            }
            format!("{fn_name}({recv})")
        };
        let end = dot_pos + needle.len() + close_rel + 1;
        s.replace_range(recv_start..end, &replacement);
    }
    s
}

fn find_outside_double_quotes(s: &str, needle: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && in_double {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_double && i >= start && s[i..].starts_with(needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_js_receiver_start(s: &str, dot_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut end = dot_pos;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let last = bytes[end - 1];
    if last == b')' {
        let mut depth = 0usize;
        let mut in_double = false;
        let mut i = end;
        while i > 0 {
            i -= 1;
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_double = !in_double;
            } else if !in_double {
                if bytes[i] == b')' {
                    depth += 1;
                } else if bytes[i] == b'(' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let mut fn_start = i;
                        while fn_start > 0
                            && (bytes[fn_start - 1].is_ascii_alphanumeric()
                                || matches!(bytes[fn_start - 1], b'_' | b'.'))
                        {
                            fn_start -= 1;
                        }
                        return Some(fn_start);
                    }
                }
            }
        }
        return None;
    }
    if last == b'"' {
        let mut i = end - 1;
        while i > 0 {
            i -= 1;
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                return Some(i);
            }
        }
        return None;
    }
    let mut i = end;
    while i > 0
        && (bytes[i - 1].is_ascii_alphanumeric()
            || matches!(bytes[i - 1], b'_' | b'.' | b'[' | b']'))
    {
        i -= 1;
    }
    if i == end || bytes[i] == b'.' {
        None
    } else {
        Some(i)
    }
}

pub(super) fn is_simple_field_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    // (`_raw.length` asks for something else)
    !s.ends_with(".length")
        && (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

pub(super) fn strip_js_regex_delimiters(raw: &str) -> String {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('/')
        && let Some(last_slash) = rest.rfind('/')
    {
        let body = &rest[..last_slash];
        let flags = &rest[last_slash + 1..];
        if flags
            .bytes()
            .all(|b| matches!(b, b'g' | b'i' | b'm' | b's' | b'u' | b'y'))
        {
            let flags: String = "ims".chars().filter(|f| flags.contains(*f)).collect();
            let flags = format!("(?{flags})");
            if flags == "(?)" || body.starts_with(&flags) {
                return body.to_owned();
            }
            return format!("{flags}{body}");
        }
    }
    t.to_owned()
}

pub(super) fn parse_cribl_regex(raw: &str) -> Option<(String, Vec<String>)> {
    regex_groups(&strip_js_regex_delimiters(raw), true)
}

pub(super) fn extract_cribl_suppress_key(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if is_simple_field_ident(t) {
        return Some(t.to_owned());
    }
    if let Some(lit) = unquote_single_js_literal(t)
        && is_simple_field_ident(lit.trim())
    {
        return Some(lit.trim().to_owned());
    }
    if let Some(inner) = t
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .and_then(|s| s.strip_prefix("${"))
        .and_then(|s| s.strip_suffix('}'))
        && is_simple_field_ident(inner.trim())
    {
        return Some(inner.trim().to_owned());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn same(name: &str) -> String {
        name.to_owned()
    }

    /// As for a log from syslog.
    fn other(name: &str) -> String {
        match name {
            "host" => "host.name",
            "appname" => "app_name",
            "level" => "field:level",
            _ => name,
        }
        .to_owned()
    }

    #[test]
    fn fields_get_the_names_of_hallow() {
        for (js, ours) in [
            ("host", "host.name"),
            ("host=='host' && appname", "host.name=='host' && app_name"),
            (
                "appname.startsWith('appname')",
                "app_name.startsWith('appname')",
            ),
            ("__e.host.toLowerCase()", "host.name.toLowerCase()"),
            ("/host/i.test(appname)", "/host/i.test(app_name)"),
            ("user.host / host", "user.host / host.name"),
            ("host.length > 3 && 1e5", "len(host.name) > 3 && 1e5"),
            (
                "Math.max(1, host) + C.Text.host",
                "Math.max(1, host.name) + C.Text.host",
            ),
            (
                "typeof host === \"host\" ? 'é' : ü",
                "typeof host.name === \"host\" ? 'é' : ü",
            ),
        ] {
            assert_eq!(with_names(js, &other), ours, "{js}");
        }
        assert_eq!(
            cribl_filter_to_hallow("appname != 'cron'", &other).as_deref(),
            Some("app_name != \"cron\"")
        );
        let step = cribl_eval_value_to_step("x", "`a-${host}-${appname.toUpperCase()}`", &other);
        assert_eq!(
            step,
            Ok(MigratedStep::Eval {
                field: "x".to_owned(),
                expr: r#"concat("a-", host.name, "-", upper(app_name))"#.to_owned(),
            })
        );
    }

    #[test]
    fn settings_in_javascript_become_texts() {
        let of = |js: &str| Some(text_of(js, &other)?.replace(super::super::looks::PLACE, "${"));
        for (js, text) in [
            ("'logs'", "logs"),
            ("`logs`", "logs"),
            ("``", ""),
            ("'a-' + appname + \"-b\"", "a-${app_name}-b"),
            ("level", "${field:level}"),
            (
                "`app-${C.Time.strftime(_time, '%Y.%m.%d')}`",
                "app-${time:%Y.%m.%d}",
            ),
            (
                "C.Time.strftime(_time ? _time : Date.now()/1000, '%Y/%m/%d')",
                "${time:%Y}/${time:%m}/${time:%d}",
            ),
            (
                "`${__e.host}/${'x'}/${C.env.STAGE}`",
                "${host.name}/x/${STAGE}",
            ),
        ] {
            assert_eq!(of(js).as_deref(), Some(text), "{js}");
        }
        for js in [
            "",
            "logs/2026",
            "`a-${host",
            "`a-${host || 'b'}`",
            "C.vars.index",
            "_time",
            "C.Time.strftime(Date.now(), '%Y')",
            "C.Time.strftime(_time)",
        ] {
            assert_eq!(of(js), None, "{js}");
        }
    }

    #[test]
    fn cribl_words_become_hallow_words() {
        let filter = |js: &str| cribl_filter_to_hallow(js, &same);
        let ql = |js: &str| cribl_js_to_hallow_ql(js, &same);
        assert_eq!(
            extract_cribl_suppress_key("'my_field'"),
            Some("my_field".to_owned())
        );
        assert_eq!(
            extract_cribl_suppress_key("bare_field"),
            Some("bare_field".to_owned())
        );
        assert_eq!(extract_cribl_suppress_key(""), None);
        assert_eq!(filter("false"), Some("false".to_owned()));
        assert_eq!(filter(""), Some("true".to_owned()));
        assert!(filter("msg.includes(\"a)b\")").is_some());
        assert_eq!(
            filter("name==='Zoë \"x\"' && a!==1").as_deref(),
            Some(r#"name == "Zoë \"x\"" && a != 1"#)
        );
        assert_eq!(find_closing_paren("(nested) rest"), None);
        assert_eq!(find_closing_paren("a(b)c)tail"), Some(5));
        assert!(parse_cribl_regex("/(?P<id>[0-9]+)(?:\\s+)([a-z]+)/").is_some());
        assert!(parse_cribl_regex("/[()]+(?<val>\\d+)/").is_some());
        assert!(parse_cribl_regex("").is_none());
        assert!(cribl_eval_value_to_step("u", "host.toUpperCase()", &same).is_ok());
        assert!(cribl_eval_value_to_step("t", "host.trim()", &same).is_ok());
        assert!(cribl_eval_value_to_step("e", "   ", &same).is_err());
        assert!(!is_simple_field_ident(""));
        assert!(find_js_receiver_start(".toLowerCase()", 0).is_none());
        assert!(find_js_receiver_start("unclosed).trim()", 9).is_none());
        assert!(find_js_receiver_start("unclosed\".trim()", 9).is_none());
        assert!(find_js_receiver_start("  .trim()", 2).is_none());
        assert!(ql("x.toLowerCase(1)").is_none());
        assert!(ql("x.includes()").is_none());
        assert!(ql("myC.Text.slugify(x)").is_none());
    }
}
