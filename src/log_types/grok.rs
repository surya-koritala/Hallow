//! Linear-time Grok compiler and evaluator targeting `regex-automata`.
//!
//! Supports both Datadog grok matcher syntax (including `supportRules`, `matchRules`,
//! parameterized `regex(...)` / `date(...)` / `boolean(...)`, and post-capture filters
//! such as `nullIf`, `scale`, `keyvalue`, `array`, `json`, `csv`, `querystring`,
//! `lowercase`, `uppercase`, `integer`, `number`, `boolean`, `xml`, `rubyhash`) and
//! Logstash `%{PATTERN:field[:type]}` syntax.
//!
//! All rules compile once at startup or live reload into linear-time
//! [`regex_automata::meta::Regex`] automata. Unsupported constructs (such as
//! backreferences or general lookbehinds) return a clear [`GrokError`] and are never
//! silently skipped.

use regex_automata::meta::Regex as MetaRegex;
use regex_automata::util::captures::Captures;
use regex_automata::util::syntax;
use regex_automata::{Anchored, Input};
use serde_json::{Map, Number, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum rule expansion depth to guard against cyclic or runaway support rules.
const MAX_EXPANSION_DEPTH: usize = 32;

/// Maximum regex NFA size in bytes when compiling complex grok rules (32 MiB).
const MAX_NFA_SIZE_BYTES: usize = 32 * 1024 * 1024;

/// Return current UTC wall-clock time as epoch milliseconds.
#[must_use]
pub fn current_utc_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Error returned when compiling a Datadog or Logstash grok rule set fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrokError {
    InvalidSyntax {
        rule: String,
        message: String,
    },
    UnknownMatcher {
        rule: String,
        matcher: String,
    },
    UnsupportedConstruct {
        rule: String,
        construct: String,
    },
    CyclicRule {
        rule: String,
    },
    InvalidFilter {
        rule: String,
        filter: String,
        message: String,
    },
    RegexCompile {
        rule: String,
        source: String,
    },
}

impl fmt::Display for GrokError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSyntax { rule, message } => {
                write!(f, "grok syntax error in rule '{rule}': {message}")
            }
            Self::UnknownMatcher { rule, matcher } => {
                write!(f, "unknown grok matcher '{matcher}' in rule '{rule}'")
            }
            Self::UnsupportedConstruct { rule, construct } => {
                write!(
                    f,
                    "unsupported regex construct '{construct}' in rule '{rule}'"
                )
            }
            Self::CyclicRule { rule } => write!(f, "cyclic grok rule reference involving '{rule}'"),
            Self::InvalidFilter {
                rule,
                filter,
                message,
            } => write!(
                f,
                "invalid grok filter '{filter}' in rule '{rule}': {message}"
            ),
            Self::RegexCompile { rule, source } => {
                write!(f, "failed to compile regex for rule '{rule}': {source}")
            }
        }
    }
}

impl std::error::Error for GrokError {}

/// Value coercion implied by the matcher itself.
#[derive(Debug, Clone)]
enum MatcherKind {
    Str,
    Integer,
    Number,
    Boolean {
        true_pat: Option<MetaRegex>,
        false_pat: Option<MetaRegex>,
    },
    Date(DateFormat),
}

/// Post-capture Datadog / Logstash filter applied to a matched field.
#[derive(Debug, Clone)]
enum GrokFilter {
    NullIf(String),
    Lowercase,
    Uppercase,
    Integer,
    Number,
    Boolean,
    Scale(f64),
    Json,
    Querystring,
    Xml,
    RubyHash,
    KeyValue(Box<KeyValue>),
    Array {
        open: Option<char>,
        close: Option<char>,
        sep: String,
    },
    Csv {
        headers: Vec<String>,
        sep: char,
        quote: char,
    },
}

/// Mapping from a regex capture group index to an output attribute path and conversions.
#[derive(Debug, Clone)]
struct CaptureBinding {
    group_idx: usize,
    dest: Option<String>,
    kind: MatcherKind,
    filter: Option<GrokFilter>,
}

/// Zero-width assertion evaluated in linear time after the base `MetaRegex` matches.
#[derive(Debug, Clone)]
struct ZeroWidthGuard {
    group_idx: usize,
    negate: bool,
    regex: MetaRegex,
}

/// Metadata about the matched grok rule, used by auto-detection to distinguish specific
/// structural rules from generic catch-all rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrokMatchInfo<'a> {
    pub rule_name: &'a str,
    pub is_catch_all: bool,
    pub has_literals: bool,
    pub extracted_fields: usize,
}

/// One compiled grok rule (or variant for guarded optional branches).
#[derive(Debug, Clone)]
struct CompiledGrokRule {
    name: String,
    regex: MetaRegex,
    bindings: Vec<CaptureBinding>,
    guards: Vec<ZeroWidthGuard>,
    literals: Vec<String>,
    is_catch_all: bool,
    /// Its only group starts here and has all of the rest, so it takes no regex.
    rest: Option<Rest>,
    /// Compiled positional single-pass matcher when the rule is literals + simple matchers.
    positional: Option<CompiledPositional>,
}

/// Where the text starts that a pattern for `key=value` pairs takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Rest {
    All,
    /// After the last space before the first `=`, if there is one, so without that key.
    AfterHeader,
}

impl Rest {
    /// The two forms, as [`expand_datadog_pattern`] writes them.
    fn of(pattern: &str) -> Option<Self> {
        match pattern {
            "((?s:.*?))" | "((?s:.*))" => Some(Self::All),
            r"(?:[^=]*\s)?((?s:.*?))"
            | r"(?:[^=]*\s)?((?s:.*))"
            | r"(?:(?:[^=]*\s)?)((?s:.*?))"
            | r"(?:(?:[^=]*\s)?)((?s:.*))" => Some(Self::AfterHeader),
            _ => None,
        }
    }

    #[inline]
    pub(super) fn start_bytes(self, bytes: &[u8]) -> usize {
        let Self::AfterHeader = self else {
            return 0;
        };
        let end = memchr::memchr(b'=', bytes).unwrap_or(bytes.len());
        let is_space = |b: &u8| matches!(b, b'\t'..=b'\r' | b' ');
        bytes[..end]
            .iter()
            .rposition(is_space)
            .map_or(0, |at| at + 1)
    }

    pub(super) fn start(self, text: &str) -> usize {
        self.start_bytes(text.as_bytes())
    }
}

/// What the groups of a pattern took.
enum Groups<'a> {
    Regex(&'a Captures),
    Rest(regex_automata::Span),
}

impl Groups<'_> {
    fn get(&self, group: usize) -> Option<regex_automata::Span> {
        match self {
            Self::Regex(caps) => caps.get_group(group),
            Self::Rest(span) => Some(*span),
        }
    }
}

/// Info about a direct `Rest` + root `KeyValue` rule in a [`CompiledGrokParser`].
#[derive(Debug, Clone, Copy)]
pub(super) struct KvRuleInfo<'a> {
    pub(super) rule_idx: usize,
    pub(super) rest: Rest,
    pub(super) kv: &'a KeyValue,
    pub(super) is_catch_all: bool,
}

/// Compiled linear-time Grok parser (Datadog or Logstash).
#[derive(Debug, Clone)]
pub struct CompiledGrokParser {
    rules: Vec<CompiledGrokRule>,
}

impl CompiledGrokParser {
    /// Compile Datadog `supportRules` and `matchRules` into linear-time `regex-automata` rules.
    ///
    /// # Errors
    /// Returns [`GrokError`] on syntax errors, unknown matchers, cyclic references,
    /// unsupported regex constructs, invalid filters, or regex compilation failures.
    pub fn compile_datadog(support_rules: &str, match_rules: &str) -> Result<Self, GrokError> {
        let mut rule_table: HashMap<String, String> = HashMap::new();
        for (name, body) in parse_rule_block(support_rules)? {
            rule_table.insert(name, body);
        }

        let match_defs = parse_rule_block(match_rules)?;
        // Pre-populate match rules so earlier match rules can reference later match rules
        // (e.g. `strimzi_raw_log` referencing `strimzi_k8s`).
        for (name, body) in &match_defs {
            rule_table
                .entry(name.clone())
                .or_insert_with(|| body.clone());
        }
        let mut compiled = Vec::with_capacity(match_defs.len());

        for (name, body) in match_defs {
            let variants = compile_datadog_rule(&name, &body, &rule_table)?;
            compiled.extend(variants);
        }

        Ok(Self { rules: compiled })
    }

    /// Compile Logstash grok rules (`%{PATTERN}` / `%{PATTERN:field}` / `%{PATTERN:field:type}`).
    ///
    /// # Errors
    /// Returns [`GrokError`] if any pattern is unknown, cyclic, or unsupported by linear-time regex.
    pub fn compile_logstash(
        extra_patterns: &[(String, String)],
        rules: &[(String, String)],
    ) -> Result<Self, GrokError> {
        let mut table = logstash_builtin_patterns();
        for (k, v) in extra_patterns {
            table.insert(k.clone(), v.clone());
        }
        let mut compiled = Vec::with_capacity(rules.len());
        for (name, pattern) in rules {
            compiled.push(compile_logstash_rule(name, pattern, &table)?);
        }
        Ok(Self { rules: compiled })
    }

    /// Compile a single unnamed Logstash grok pattern.
    ///
    /// # Errors
    /// Returns [`GrokError`] if the pattern fails to compile.
    pub fn compile_single_logstash(pattern: &str) -> Result<Self, GrokError> {
        Self::compile_logstash(&[], &[("rule".to_owned(), pattern.to_owned())])
    }

    /// The fields that the rules write.
    pub fn fields(&self) -> impl Iterator<Item = &str> {
        let bindings = self.rules.iter().flat_map(|rule| &rule.bindings);
        bindings.filter_map(|b| b.dest.as_deref())
    }

    /// Number of compiled rule automata.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Returns the first `Rest` + root `KeyValue` rule if no earlier `Rest` rule precedes it.
    pub(super) fn kv_rule_info(&self) -> Option<KvRuleInfo<'_>> {
        for (idx, rule) in self.rules.iter().enumerate() {
            if let Some(rest) = rule.rest {
                if rule.bindings.len() == 1
                    && matches!(rule.bindings[0].kind, MatcherKind::Str)
                    && rule.bindings[0].dest.as_deref().is_none_or(str::is_empty)
                    && let Some(GrokFilter::KeyValue(kv)) = &rule.bindings[0].filter
                {
                    return Some(KvRuleInfo {
                        rule_idx: idx,
                        rest,
                        kv,
                        is_catch_all: rule.is_catch_all,
                    });
                }
                return None;
            }
        }
        None
    }

    /// True if any rule before `rule_idx` might match `trimmed` (anchored regex precheck).
    pub(super) fn earlier_rule_may_match(&self, rule_idx: usize, trimmed: &[u8]) -> bool {
        if rule_idx == 0 {
            return false;
        }
        let search = Input::new(trimmed).anchored(Anchored::Yes);
        self.rules[..rule_idx]
            .iter()
            .any(|rule| rule.rest.is_some() || rule.regex.search_half(&search).is_some())
    }

    /// True if this parser has at least one compiled positional rule and is not a direct KV rule.
    pub(super) fn has_positional_rules(&self) -> bool {
        self.kv_rule_info().is_none() && self.rules.iter().any(|r| r.positional.is_some())
    }

    /// Returns the compiled positional rule at `rule_idx`, if present.
    pub(super) fn positional_rule(&self, rule_idx: usize) -> Option<&CompiledPositional> {
        self.rules.get(rule_idx)?.positional.as_ref()
    }

    /// Walk rules in strict order using compiled positional matchers (and anchored `search_half`
    /// fallback checks for non-positional rules) without heap allocations.
    #[cfg(test)]
    pub(super) fn match_positional(
        &self,
        input: &str,
        spans: &mut Vec<PosSpan>,
        unescape_buf: &mut Vec<u8>,
    ) -> PosMatchOutcome {
        self.match_positional_bytes(input.as_bytes(), spans, unescape_buf)
    }

    /// Byte-slice entry point for [`Self::match_positional`] that validates UTF-8 via the SIMD
    /// plain-ASCII check instead of a separate `from_utf8` pass when the body is printable ASCII.
    pub(super) fn match_positional_bytes(
        &self,
        input: &[u8],
        spans: &mut Vec<PosSpan>,
        unescape_buf: &mut Vec<u8>,
    ) -> PosMatchOutcome {
        if input.len() > u32::MAX as usize {
            return PosMatchOutcome::Fallback;
        }
        let mut end = input.len();
        while end > 0 && matches!(input[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
            end -= 1;
        }
        let src = &input[..end];
        let body_no_bs = crate::byte_marks::is_plain_ascii_no_bs(src);
        if !body_no_bs && std::str::from_utf8(src).is_err() {
            return PosMatchOutcome::Fallback;
        }
        let mut search: Option<Input<'_>> = None;

        for (rule_idx, rule) in self.rules.iter().enumerate() {
            if let Some(pos_rule) = &rule.positional {
                if let Some(present_mask) = pos_rule.execute(src, body_no_bs, spans, unescape_buf) {
                    return PosMatchOutcome::Matched {
                        rule_idx,
                        present_mask,
                        is_catch_all: rule.is_catch_all,
                    };
                }
            } else {
                let inp = search.get_or_insert_with(|| Input::new(src).anchored(Anchored::Yes));
                if rule.rest.is_some() || rule.regex.search_half(inp).is_some() {
                    return PosMatchOutcome::Fallback;
                }
            }
        }
        PosMatchOutcome::NoMatch
    }

    /// Collect constant literal substrings from all compiled rules for multi-pattern detection.
    #[must_use]
    pub fn anchor_literals(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for r in &self.rules {
            for lit in &r.literals {
                if seen.insert(lit.as_str()) {
                    out.push(lit.clone());
                }
            }
        }
        out
    }

    /// Parse `input` with the first matching rule, resolving yearless dates around the current UTC time.
    #[must_use]
    pub fn parse<'a>(&'a self, input: &str) -> Option<(&'a str, Map<String, Value>)> {
        self.parse_at(input, current_utc_epoch_ms())
    }

    /// Parse `input` resolving yearless dates to the nearest date around `received_ms` (UTC epoch ms).
    #[must_use]
    pub fn parse_at<'a>(
        &'a self,
        input: &str,
        received_ms: i64,
    ) -> Option<(&'a str, Map<String, Value>)> {
        let mut out = Map::new();
        let name = self.parse_into(input, received_ms, &mut out)?;
        Some((name, out))
    }

    /// Parse `input` into an existing `Map`, resolving yearless dates around `received_ms` (UTC epoch ms).
    pub fn parse_into<'a>(
        &'a self,
        input: &str,
        received_ms: i64,
        out: &mut Map<String, Value>,
    ) -> Option<&'a str> {
        self.parse_into_detailed(input, received_ms, out)
            .map(|info| info.rule_name)
    }

    /// Parse `input` into an existing `Map`, returning detailed rule metadata on match.
    pub fn parse_into_detailed<'a>(
        &'a self,
        input: &str,
        received_ms: i64,
        out: &mut Map<String, Value>,
    ) -> Option<GrokMatchInfo<'a>> {
        let trimmed = input.trim_end_matches([' ', '\t', '\r', '\n']);
        let search = Input::new(trimmed).anchored(Anchored::Yes);
        let mut caps;
        for rule in &self.rules {
            let groups = if let Some(rest) = rule.rest {
                Groups::Rest((rest.start(trimmed)..trimmed.len()).into())
            } else {
                // Most rules do not fit, and to see that takes no captures.
                if rule.regex.search_half(&search).is_none() {
                    continue;
                }
                caps = rule.regex.create_captures();
                rule.regex.captures(search.clone(), &mut caps);
                if !caps.is_match() || !check_guards(trimmed, &caps, &rule.guards) {
                    continue;
                }
                Groups::Regex(&caps)
            };
            let Some(extracted_fields) =
                apply_bindings(trimmed, &groups, &rule.bindings, received_ms, out)
            else {
                continue;
            };
            return Some(GrokMatchInfo {
                rule_name: rule.name.as_str(),
                is_catch_all: rule.is_catch_all,
                has_literals: !rule.literals.is_empty(),
                extracted_fields,
            });
        }
        None
    }
}

fn check_guards(input: &str, caps: &Captures, guards: &[ZeroWidthGuard]) -> bool {
    for g in guards {
        let Some(span) = caps.get_group(g.group_idx) else {
            continue;
        };
        let tail = &input[span.start..];
        let matched = g.regex.is_match(Input::new(tail).anchored(Anchored::Yes));
        if g.negate && matched {
            return false;
        }
        if !g.negate && !matched {
            return false;
        }
    }
    true
}

fn apply_bindings(
    input: &str,
    groups: &Groups<'_>,
    bindings: &[CaptureBinding],
    received_ms: i64,
    out: &mut Map<String, Value>,
) -> Option<usize> {
    // Stage into a temporary map so a failed date/integer/filter match doesn't pollute `out`
    // if a later rule could match.
    let mut staged = Map::new();
    let mut replace_paths: Vec<String> = Vec::new();
    for b in bindings {
        let Some(span) = groups.get(b.group_idx) else {
            continue;
        };
        let raw = &input[span.start..span.end];
        // (these read the text itself)
        let typed = match &b.filter {
            Some(GrokFilter::KeyValue(_) | GrokFilter::Json)
                if matches!(b.kind, MatcherKind::Str) =>
            {
                Value::Null
            }
            _ => coerce_matcher_value(raw, &b.kind, received_ms)?,
        };
        let final_val = match &b.filter {
            Some(flt) => match apply_filter(typed, raw, flt) {
                FilterOutcome::Value(v) => v,
                FilterOutcome::Skip => continue,
                FilterOutcome::Fail => return None,
                FilterOutcome::MergeRoot(map) => {
                    let to_root = b.dest.as_ref().is_none_or(String::is_empty);
                    if to_root && staged.is_empty() {
                        staged = map;
                        continue;
                    }
                    if let Some(dest) = &b.dest {
                        if dest.is_empty() {
                            merge_maps(&mut staged, map);
                        } else {
                            set_nested_value(&mut staged, dest, Value::Object(map));
                            replace_paths.push(dest.clone());
                        }
                    } else {
                        merge_maps(&mut staged, map);
                    }
                    continue;
                }
            },
            None => typed,
        };
        if let Some(dest) = &b.dest
            && !dest.is_empty()
        {
            if matches!(&final_val, Value::String(s) if s.is_empty()) {
                continue;
            }
            set_nested_value(&mut staged, dest, final_val);
        }
    }
    let extracted_count = staged.len();
    for path in &replace_paths {
        clear_nested_path(out, path);
    }
    if out.is_empty() {
        *out = staged;
    } else {
        merge_maps(out, staged);
    }
    Some(extracted_count)
}

fn coerce_matcher_value(raw: &str, kind: &MatcherKind, received_ms: i64) -> Option<Value> {
    match kind {
        MatcherKind::Str => Some(Value::String(raw.to_owned())),
        MatcherKind::Integer => parse_int_value(raw).map(|i| Value::Number(Number::from(i))),
        MatcherKind::Number => {
            parse_float_value(raw).and_then(|f| Number::from_f64(f).map(Value::Number))
        }
        MatcherKind::Boolean {
            true_pat,
            false_pat,
        } => {
            if let Some(tp) = true_pat
                && tp.is_match(Input::new(raw).anchored(Anchored::Yes))
            {
                return Some(Value::Bool(true));
            }
            if let Some(fp) = false_pat
                && fp.is_match(Input::new(raw).anchored(Anchored::Yes))
            {
                return Some(Value::Bool(false));
            }
            if raw.eq_ignore_ascii_case("true") {
                Some(Value::Bool(true))
            } else if raw.eq_ignore_ascii_case("false") {
                Some(Value::Bool(false))
            } else {
                None
            }
        }
        MatcherKind::Date(fmt) => fmt
            .parse_epoch_ms(raw, received_ms)
            .map(|ms| Value::Number(Number::from(ms))),
    }
}

fn parse_int_value(raw: &str) -> Option<i64> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return i64::from_str_radix(hex, 16).ok();
    }
    if let Ok(v) = s.parse::<i64>() {
        return Some(v);
    }
    if let Ok(f) = s.parse::<f64>()
        && f.is_finite()
    {
        #[allow(clippy::cast_possible_truncation)]
        return Some(f as i64);
    }
    None
}

fn parse_float_value(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.contains(',') {
        let cleaned = s.replace(',', "");
        cleaned.parse::<f64>().ok().filter(|f| f.is_finite())
    } else {
        s.parse::<f64>().ok().filter(|f| f.is_finite())
    }
}

enum FilterOutcome {
    Value(Value),
    Skip,
    Fail,
    MergeRoot(Map<String, Value>),
}

#[allow(clippy::too_many_lines)]
fn apply_filter(val: Value, raw: &str, filter: &GrokFilter) -> FilterOutcome {
    match filter {
        GrokFilter::NullIf(needle) => {
            if raw == needle {
                FilterOutcome::Skip
            } else {
                FilterOutcome::Value(val)
            }
        }
        GrokFilter::Lowercase => match val {
            Value::String(s) => FilterOutcome::Value(Value::String(s.to_lowercase())),
            other => FilterOutcome::Value(other),
        },
        GrokFilter::Uppercase => match val {
            Value::String(s) => FilterOutcome::Value(Value::String(s.to_uppercase())),
            other => FilterOutcome::Value(other),
        },
        GrokFilter::Integer => parse_int_value(raw).map_or(FilterOutcome::Skip, |i| {
            FilterOutcome::Value(Value::Number(Number::from(i)))
        }),
        GrokFilter::Number => parse_float_value(raw)
            .and_then(Number::from_f64)
            .map_or(FilterOutcome::Skip, |n| {
                FilterOutcome::Value(Value::Number(n))
            }),
        GrokFilter::Boolean => {
            if raw.eq_ignore_ascii_case("true") || raw == "1" {
                FilterOutcome::Value(Value::Bool(true))
            } else if raw.eq_ignore_ascii_case("false") || raw == "0" {
                FilterOutcome::Value(Value::Bool(false))
            } else {
                FilterOutcome::Skip
            }
        }
        GrokFilter::Scale(factor) => {
            let scaled = match &val {
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        #[allow(clippy::cast_precision_loss)]
                        let res = (i as f64) * factor;
                        #[allow(clippy::cast_precision_loss)]
                        let max_i64_f64 = i64::MAX as f64;
                        if factor.fract() == 0.0 && res.is_finite() && res.abs() < max_i64_f64 {
                            #[allow(clippy::cast_possible_truncation)]
                            Some(Value::Number(Number::from(res.round() as i64)))
                        } else {
                            Number::from_f64(res).map(Value::Number)
                        }
                    } else {
                        n.as_f64().and_then(|f| {
                            let res = f * factor;
                            Number::from_f64(res).map(Value::Number)
                        })
                    }
                }
                _ => parse_float_value(raw)
                    .and_then(|f| Number::from_f64(f * factor).map(Value::Number)),
            };
            scaled.map_or(FilterOutcome::Skip, FilterOutcome::Value)
        }
        GrokFilter::Json => match serde_json::from_str::<Value>(raw.trim()) {
            Ok(Value::Object(mut map)) => {
                strip_empty_json_values(&mut map);
                FilterOutcome::MergeRoot(map)
            }
            Ok(other) => FilterOutcome::Value(other),
            Err(_) => FilterOutcome::Fail,
        },
        GrokFilter::Querystring => {
            let map = parse_querystring_map(raw);
            if map.is_empty() {
                FilterOutcome::Skip
            } else {
                FilterOutcome::MergeRoot(map)
            }
        }
        GrokFilter::KeyValue(kv) => {
            let map = kv.read(raw);
            if map.is_empty() {
                FilterOutcome::Skip
            } else {
                FilterOutcome::MergeRoot(map)
            }
        }
        GrokFilter::Array { open, close, sep } => {
            let mut s = raw.trim();
            if let Some(o) = *open {
                s = s.strip_prefix(o).unwrap_or(s);
            }
            if let Some(c) = *close {
                s = s.strip_suffix(c).unwrap_or(s);
            }
            let s = s.trim();
            if s.is_empty() {
                return FilterOutcome::Skip;
            }
            let items: Vec<Value> = s
                .split(sep.as_str())
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(|item| Value::String(strip_matching_quotes(item).to_owned()))
                .collect();
            FilterOutcome::Value(Value::Array(items))
        }
        GrokFilter::Csv {
            headers,
            sep,
            quote,
        } => {
            let map = parse_csv_map(raw, headers, *sep, *quote);
            if map.is_empty() {
                FilterOutcome::Skip
            } else {
                FilterOutcome::MergeRoot(map)
            }
        }
        GrokFilter::Xml => {
            let map = parse_simple_xml_map(raw);
            if map.is_empty() {
                FilterOutcome::Skip
            } else {
                FilterOutcome::MergeRoot(map)
            }
        }
        GrokFilter::RubyHash => {
            let map = parse_ruby_hash_map(raw);
            if map.is_empty() {
                FilterOutcome::Skip
            } else {
                FilterOutcome::MergeRoot(map)
            }
        }
    }
}

/// Set a dotted attribute path inside a nested JSON object, creating intermediate maps.
pub fn set_nested_value(root: &mut Map<String, Value>, path: &str, value: Value) {
    if !path.is_empty() && !path.contains('.') {
        root.insert(path.to_owned(), value);
        return;
    }
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    let mut cur = root;
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            cur.insert(part.to_owned(), value);
            return;
        }
        let entry = cur
            .entry(part.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        if let Value::Object(next_map) = entry {
            cur = next_map;
        } else {
            return;
        }
    }
}

fn clear_nested_path(root: &mut Map<String, Value>, path: &str) {
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    let mut cur = root;
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            cur.remove(part);
            return;
        }
        let Some(Value::Object(next)) = cur.get_mut(part) else {
            return;
        };
        cur = next;
    }
}

fn strip_empty_json_values(map: &mut Map<String, Value>) {
    map.retain(|_, v| !v.is_null() && !matches!(v, Value::Array(a) if a.is_empty()));
    for v in map.values_mut() {
        if let Value::Object(child) = v {
            strip_empty_json_values(child);
        }
    }
}

/// Recursively merge `src` into `dst` (right-biased on leaf conflicts).
pub fn merge_maps(dst: &mut Map<String, Value>, src: Map<String, Value>) {
    for (k, v) in src {
        match (dst.get_mut(&k), v) {
            (Some(Value::Object(dst_child)), Value::Object(src_child)) => {
                merge_maps(dst_child, src_child);
            }
            (_, val) => {
                dst.insert(k, val);
            }
        }
    }
}

// ============================================================================
// Rule Block Parsing
// ============================================================================

fn parse_rule_block(block: &str) -> Result<Vec<(String, String)>, GrokError> {
    let mut out = Vec::new();
    for raw_line in block.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(ws_idx) = line.find(|c: char| c.is_ascii_whitespace()) else {
            return Err(GrokError::InvalidSyntax {
                rule: line.to_owned(),
                message: "expected '<rule_name> <pattern>'".to_owned(),
            });
        };
        let name = line[..ws_idx].trim();
        let pattern = line[ws_idx..].trim_start();
        if name.is_empty() || pattern.is_empty() {
            return Err(GrokError::InvalidSyntax {
                rule: name.to_owned(),
                message: "empty rule name or pattern".to_owned(),
            });
        }
        out.push((name.to_owned(), pattern.to_owned()));
    }
    Ok(out)
}

// ============================================================================
// Datadog Grok Compiler
// ============================================================================

struct CompileCtx<'a> {
    rule_name: &'a str,
    table: &'a HashMap<String, String>,
    next_group: usize,
    bindings: Vec<CaptureBinding>,
    guards: Vec<ZeroWidthGuard>,
    literals: Vec<String>,
}

fn compile_datadog_rule(
    name: &str,
    body: &str,
    table: &HashMap<String, String>,
) -> Result<Vec<CompiledGrokRule>, GrokError> {
    // Inline any support rules that contain negative lookahead `(?!)` before checking
    // for guarded optional branches `(?:... (?!...) ...)?` so rules like postgres `_pg_body`
    // expand cleanly into linear-time variants.
    let pre_inlined = inline_nla_support_rules(body, table, 0);
    let expanded_variants = split_guarded_optional_variants(&pre_inlined);
    let mut results = Vec::with_capacity(expanded_variants.len());

    for variant_body in expanded_variants {
        let mut ctx = CompileCtx {
            rule_name: name,
            table,
            next_group: 1,
            bindings: Vec::new(),
            guards: Vec::new(),
            literals: Vec::new(),
        };
        let mut stack = HashSet::new();
        stack.insert(name.to_owned());
        let expanded = expand_datadog_pattern(&variant_body, &mut ctx, &mut stack, 0)?;
        let anchored = format!("^(?:{expanded})$");
        let regex = compile_meta_regex(name, &anchored)?;
        let is_catch_all = probe_is_catch_all(&regex, &ctx.guards);
        let is_simple = ctx.guards.is_empty() && ctx.bindings.len() == 1;
        let rest = Rest::of(&expanded).filter(|_| is_simple);
        let positional = if ctx.guards.is_empty() && rest.is_none() {
            compile_positional_rule(&variant_body, table)
        } else {
            None
        };
        results.push(CompiledGrokRule {
            name: name.to_owned(),
            regex,
            bindings: ctx.bindings,
            guards: ctx.guards,
            literals: ctx.literals,
            is_catch_all,
            rest,
            positional,
        });
    }
    Ok(results)
}

/// Synthetic generic log lines used once at compile time to flag catch-all grok rules
/// (rules that accept generic text, syslog, JSON, key-value, CSV, or CLF access logs
/// without requiring format-specific markers).
const GENERIC_LOG_PROBES: &[&str] = &[
    "hello world",
    "2026-01-01T00:00:00Z INFO hello world",
    "2026-01-01T00:00:00.000Z INFO hello world",
    "2026-01-01 00:00:00 INFO hello world",
    "2026-01-01 00:00:00,000 INFO hello world",
    "2026/01/01 00:00:00 [info] hello world",
    "[2026-01-01 00:00:00] INFO hello world",
    "Jan  1 00:00:00 host app[123]: hello world",
    "<134>Jan  1 00:00:00 host app[123]: hello world",
    "<134>1 2026-01-01T00:00:00Z host app 123 - - hello world",
    "<134>2026-01-01T00:00:00Z host app: hello world",
    r#"{"message":"hello","level":"info","timestamp":1700000000000,"status":"ok"}"#,
    "{\n  \"message\" : \"hello\",\n  \"level\" : \"info\",\n  \"timestamp\" : 1700000000000\n}",
    "key1=val1 key2=val2 key3=val3",
    r#"127.0.0.1 - frank [13/Jul/2016:10:55:36 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0""#,
    r#"127.0.0.1 - frank "GET /index.html HTTP/1.1" 200"#,
    "1,2,3,4,5,6,7,8,9,10",
    "a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p",
    "I0101 00:00:00.000000       1 main.go:10] hello world",
];

fn probe_is_catch_all(regex: &MetaRegex, guards: &[ZeroWidthGuard]) -> bool {
    let mut caps = regex.create_captures();
    for &probe in GENERIC_LOG_PROBES {
        caps.clear();
        regex.captures(Input::new(probe).anchored(Anchored::Yes), &mut caps);
        if caps.is_match() && check_guards(probe, &caps, guards) {
            return true;
        }
    }
    false
}

fn rule_contains_nla(name: &str, table: &HashMap<String, String>, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    let Some(body) = table.get(name) else {
        return false;
    };
    if body.contains("(?!") {
        return true;
    }
    let Ok(toks) = tokenize_grok_pattern(body, name) else {
        return false;
    };
    toks.iter().any(|t| match t {
        GrokToken::Matcher(inv) if inv.args.is_none() => {
            rule_contains_nla(&inv.name, table, depth + 1)
        }
        _ => false,
    })
}

fn inline_nla_support_rules(body: &str, table: &HashMap<String, String>, depth: usize) -> String {
    if depth > 8 {
        return body.to_owned();
    }
    let Ok(toks) = tokenize_grok_pattern(body, "inline") else {
        return body.to_owned();
    };
    let mut changed = false;
    let mut out = String::with_capacity(body.len());
    for tok in toks {
        match tok {
            GrokToken::Raw(r) => out.push_str(&r),
            GrokToken::Matcher(inv)
                if inv.args.is_none()
                    && inv.dest.is_none()
                    && inv.filter.is_none()
                    && rule_contains_nla(&inv.name, table, 0) =>
            {
                if let Some(sub) = table.get(&inv.name) {
                    changed = true;
                    out.push_str(&inline_nla_support_rules(sub, table, depth + 1));
                }
            }
            GrokToken::Matcher(inv) => {
                out.push_str("%{");
                out.push_str(&inv.name);
                if let Some(a) = &inv.args {
                    out.push('(');
                    out.push_str(a);
                    out.push(')');
                }
                if let Some(d) = &inv.dest {
                    out.push(':');
                    out.push_str(d);
                }
                if let Some(f) = &inv.filter {
                    out.push(':');
                    out.push_str(f);
                }
                out.push('}');
            }
        }
    }
    if changed { out } else { body.to_owned() }
}

/// If `body` contains an optional non-capturing group `(?:... (?!...) ...)?` (directly or
/// inside a simple rule), expand into `[with_required_group, without_group]` so zero-width
/// negative lookahead guards preserve exact optionality in linear time.
fn split_guarded_optional_variants(body: &str) -> Vec<String> {
    // Quick check before scanning.
    if !body.contains("(?!") {
        return vec![body.to_owned()];
    }
    let bytes = body.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i..].starts_with(b"(?:")
            && let Some(close) = find_matching_paren(body, i)
            && bytes.get(close + 1) == Some(&b'?')
            && body[i..=close].contains("(?!")
        {
            let with_branch = format!("{}{}{}", &body[..i], &body[i..=close], &body[close + 2..]);
            let without_branch = format!("{}{}", &body[..i], &body[close + 2..]);
            return vec![with_branch, without_branch];
        }
        i += 1;
    }
    vec![body.to_owned()]
}

/// `pattern` with classes such as `\d` and `\w` that only have ASCII letters, as in the engines the
/// patterns were written for. Those of Unicode take a hundred times the memory.
fn ascii_classes(pattern: &str) -> String {
    const SPACE: &str = r"\t\n\x0B\f\r ";
    let mut out = String::with_capacity(pattern.len() * 2);
    let mut depth = 0usize;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let class = chars.next().unwrap_or('\\');
                let (not, members) = match class {
                    'd' => ("", "0-9"),
                    'w' => ("", "0-9A-Za-z_"),
                    's' => ("", SPACE),
                    'D' => ("^", "0-9"),
                    'W' => ("^", "0-9A-Za-z_"),
                    'S' => ("^", SPACE),
                    'b' if depth == 0 => {
                        out.push_str(r"(?-u:\b)");
                        continue;
                    }
                    _ => {
                        out.extend(['\\', class]);
                        continue;
                    }
                };
                if depth > 0 && not.is_empty() {
                    out.push_str(members);
                } else {
                    let _ = write!(out, "[{not}{members}]");
                }
            }
            '[' => {
                depth += 1;
                out.push(c);
                out.extend(chars.next_if_eq(&'^'));
                // (a bracket that stands first is only a bracket)
                if chars.next_if_eq(&']').is_some() {
                    out.push_str(r"\]");
                }
            }
            ']' => {
                depth = depth.saturating_sub(1);
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn compile_meta_regex(rule_name: &str, pattern: &str) -> Result<MetaRegex, GrokError> {
    MetaRegex::builder()
        .configure(MetaRegex::config().nfa_size_limit(Some(MAX_NFA_SIZE_BYTES)))
        .syntax(
            syntax::Config::new()
                .unicode(true)
                .dot_matches_new_line(true),
        )
        .build(&ascii_classes(pattern))
        .map_err(|e| {
            let detail = match e.syntax_error() {
                Some(se) => se.to_string(),
                None => e.to_string(),
            };
            GrokError::RegexCompile {
                rule: rule_name.to_owned(),
                source: format!("{detail} [pattern={pattern}]"),
            }
        })
}

fn expand_datadog_pattern(
    pattern: &str,
    ctx: &mut CompileCtx<'_>,
    stack: &mut HashSet<String>,
    depth: usize,
) -> Result<String, GrokError> {
    if depth > MAX_EXPANSION_DEPTH {
        return Err(GrokError::CyclicRule {
            rule: ctx.rule_name.to_owned(),
        });
    }
    // First, split the pattern into raw regex segments and `%{...}` matcher tokens so we can
    // inspect adjacent text when safely lowering trailing positive lookaheads.
    let tokens = tokenize_grok_pattern(pattern, ctx.rule_name)?;
    let mut out = String::with_capacity(pattern.len() * 2);

    for idx in 0..tokens.len() {
        match &tokens[idx] {
            GrokToken::Raw(raw) => {
                collect_anchor_literals(raw, &mut ctx.literals);
                let next_raw = tokens.get(idx + 1).and_then(GrokToken::as_raw);
                let prev_raw = idx
                    .checked_sub(1)
                    .and_then(|p| tokens.get(p))
                    .and_then(GrokToken::as_raw);
                // Datadog grok matchers are atomic: `%{regex("[^.]*")}` followed by bare `.`
                // can only match a literal `.` (since atomic `[^.]*` consumes all non-dot chars).
                let adjusted_raw;
                let effective_raw = if raw.starts_with('.')
                    && !raw.starts_with(".*")
                    && !raw.starts_with(".+")
                    && !raw.starts_with(".?")
                    && idx > 0
                    && matches!(
                        &tokens[idx - 1],
                        GrokToken::Matcher(m) if m.name == "regex" && m.args.as_deref() == Some("\"[^.]*\"")
                    ) {
                    adjusted_raw = format!("\\.{raw_rest}", raw_rest = &raw[1..]);
                    adjusted_raw.as_str()
                } else {
                    raw.as_str()
                };
                let lowered = lower_raw_regex(effective_raw, prev_raw, next_raw, ctx)?;
                out.push_str(&lowered);
            }
            GrokToken::Matcher(inv) => {
                let prev_raw = idx
                    .checked_sub(1)
                    .and_then(|p| tokens.get(p))
                    .and_then(GrokToken::as_raw);
                let next_raw = tokens.get(idx + 1).and_then(GrokToken::as_raw);
                let frag = expand_datadog_matcher(inv, prev_raw, next_raw, ctx, stack, depth)?;
                out.push_str(&frag);
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct MatcherInvocation {
    name: String,
    args: Option<String>,
    dest: Option<String>,
    filter: Option<String>,
}

#[derive(Debug, Clone)]
enum GrokToken {
    Raw(String),
    Matcher(MatcherInvocation),
}

impl GrokToken {
    fn as_raw(&self) -> Option<&str> {
        match self {
            Self::Raw(s) => Some(s.as_str()),
            Self::Matcher(_) => None,
        }
    }
}

fn tokenize_grok_pattern(pattern: &str, rule_name: &str) -> Result<Vec<GrokToken>, GrokError> {
    let mut tokens = Vec::new();
    let mut raw = String::new();
    let bytes = pattern.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            raw.push('\\');
            let ch = pattern[i + 1..].chars().next().unwrap_or(' ');
            raw.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        if bytes[i] == b'%' && bytes.get(i + 1) == Some(&b'{') {
            if !raw.is_empty() {
                tokens.push(GrokToken::Raw(std::mem::take(&mut raw)));
            }
            let (inv, end_idx) = parse_matcher_invocation(pattern, i, rule_name)?;
            tokens.push(GrokToken::Matcher(inv));
            i = end_idx;
            continue;
        }
        let ch = pattern[i..].chars().next().unwrap_or(' ');
        raw.push(ch);
        i += ch.len_utf8();
    }
    if !raw.is_empty() {
        tokens.push(GrokToken::Raw(raw));
    }
    Ok(tokens)
}

fn parse_matcher_invocation(
    pattern: &str,
    start: usize,
    rule_name: &str,
) -> Result<(MatcherInvocation, usize), GrokError> {
    // Starts at `%{`; skip optional Datadog atomic prefix `?>` (e.g. `%{?>notSpace:db.severity}`).
    let mut i = start + 2;
    let bytes = pattern.as_bytes();
    if bytes.get(i) == Some(&b'?') && bytes.get(i + 1) == Some(&b'>') {
        i += 2;
    }

    // Parse matcher name: `[A-Za-z0-9_.-]+`
    let name_start = i;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'.' | b'-'))
    {
        i += 1;
    }
    if i == name_start {
        return Err(GrokError::InvalidSyntax {
            rule: rule_name.to_owned(),
            message: format!("empty matcher name at byte {start}"),
        });
    }
    let name = pattern[name_start..i].to_owned();

    // Optional `(args)`
    let args = if bytes.get(i) == Some(&b'(') {
        let close =
            find_matching_paren_quoted(pattern, i).ok_or_else(|| GrokError::InvalidSyntax {
                rule: rule_name.to_owned(),
                message: format!("unclosed '(' in matcher '{name}'"),
            })?;
        let arg_str = pattern[i + 1..close].to_owned();
        i = close + 1;
        Some(arg_str)
    } else {
        None
    };

    // Optional `:dest` and `:filter`
    let mut dest = None;
    let mut filter = None;

    if bytes.get(i) == Some(&b':') {
        i += 1;
        let dest_start = i;
        while i < bytes.len() && bytes[i] != b':' && bytes[i] != b'}' {
            i += 1;
        }
        dest = Some(pattern[dest_start..i].trim().to_owned());

        if bytes.get(i) == Some(&b':') {
            i += 1;
            let flt_start = i;
            let close_brace =
                find_closing_brace_quoted(pattern, i).ok_or_else(|| GrokError::InvalidSyntax {
                    rule: rule_name.to_owned(),
                    message: format!("unclosed '{{' in filter of matcher '{name}'"),
                })?;
            filter = Some(pattern[flt_start..close_brace].trim().to_owned());
            i = close_brace;
        }
    }

    // Skip optional whitespace inside `%{name }` (from YAML folded block scalars).
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }

    if bytes.get(i) != Some(&b'}') {
        return Err(GrokError::InvalidSyntax {
            rule: rule_name.to_owned(),
            message: format!("expected '}}' closing matcher '{name}' at byte {i}"),
        });
    }
    Ok((
        MatcherInvocation {
            name,
            args,
            dest,
            filter,
        },
        i + 1,
    ))
}

fn find_matching_paren_quoted(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'(' => depth += 1,
                b')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn find_closing_brace_quoted(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut paren_depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => in_quote = Some(b),
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.saturating_sub(1),
                b'}' if paren_depth == 0 => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn expand_datadog_matcher(
    inv: &MatcherInvocation,
    prev_raw: Option<&str>,
    next_raw: Option<&str>,
    ctx: &mut CompileCtx<'_>,
    stack: &mut HashSet<String>,
    depth: usize,
) -> Result<String, GrokError> {
    let parsed_filter = match &inv.filter {
        Some(f) if !f.is_empty() => Some(parse_datadog_filter(f, ctx.rule_name)?),
        _ => None,
    };

    // Check user-defined support/match rules first (Datadog allows overriding names, though rarely).
    if inv.args.is_none()
        && let Some(rule_body) = ctx.table.get(&inv.name)
    {
        if !stack.insert(inv.name.clone()) {
            return Err(GrokError::CyclicRule {
                rule: inv.name.clone(),
            });
        }
        // If caller attaches a destination or filter to a support rule invocation, wrap in a
        // capture group so the whole match is captured too.
        let wants_capture = inv.dest.is_some() || parsed_filter.is_some();
        let group_idx = if wants_capture {
            let g = ctx.next_group;
            ctx.next_group += 1;
            Some(g)
        } else {
            None
        };
        let inner = expand_datadog_pattern(rule_body, ctx, stack, depth + 1)?;
        stack.remove(&inv.name);
        if let Some(g) = group_idx {
            ctx.bindings.push(CaptureBinding {
                group_idx: g,
                dest: inv.dest.clone(),
                kind: MatcherKind::Str,
                filter: parsed_filter,
            });
            return Ok(format!("({inner})"));
        }
        return Ok(format!("(?:{inner})"));
    }

    // Built-in Datadog matcher.
    let (inner_regex, kind) = build_datadog_builtin(inv, prev_raw, next_raw, ctx)?;
    let wants_capture = inv.dest.is_some() || parsed_filter.is_some();
    if wants_capture {
        let g = ctx.next_group;
        ctx.next_group += 1;
        // Count any capturing groups introduced inside `inner_regex`? We rewrite user regexes
        // so all internal groups are non-capturing `(?:...)` except zero-width guard groups.
        let (rebuilt, _) = lower_inner_regex(&inner_regex, prev_raw, next_raw, ctx)?;
        ctx.bindings.push(CaptureBinding {
            group_idx: g,
            dest: inv.dest.clone(),
            kind,
            filter: parsed_filter,
        });
        Ok(format!("({rebuilt})"))
    } else {
        let (rebuilt, _) = lower_inner_regex(&inner_regex, prev_raw, next_raw, ctx)?;
        Ok(format!("(?:{rebuilt})"))
    }
}

#[allow(clippy::too_many_lines)]
fn build_datadog_builtin(
    inv: &MatcherInvocation,
    prev_raw: Option<&str>,
    _next_raw: Option<&str>,
    ctx: &mut CompileCtx<'_>,
) -> Result<(String, MatcherKind), GrokError> {
    let preceded_by_greedy = prev_raw.is_some_and(|p| p.ends_with(".*") || p.ends_with(".+"));
    match inv.name.as_str() {
        "notSpace" => Ok((r"\S+".to_owned(), MatcherKind::Str)),
        "notEmpty" => Ok((r".+".to_owned(), MatcherKind::Str)),
        "space" => Ok((r"\s+".to_owned(), MatcherKind::Str)),
        "singleQuotedString" => Ok((r"'(?:\\.|[^'\\])*'".to_owned(), MatcherKind::Str)),
        "doubleQuotedString" => Ok((r#""(?:\\.|[^"\\])*""#.to_owned(), MatcherKind::Str)),
        "quotedString" => Ok((
            r#"(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#.to_owned(),
            MatcherKind::Str,
        )),
        "data" => Ok(("(?s:.*?)".to_owned(), MatcherKind::Str)),
        "greedyData" => Ok(("(?s:.*)".to_owned(), MatcherKind::Str)),
        "word" => Ok((r"\w+".to_owned(), MatcherKind::Str)),
        "integer" => Ok((r"[+-]?\d+".to_owned(), MatcherKind::Integer)),
        "integerStr" => Ok((r"[+-]?\d+".to_owned(), MatcherKind::Str)),
        "integerExt" => Ok((
            r"[+-]?(?:\d+(?:[eE][+-]?\d+)?|0[xX][0-9a-fA-F]+)".to_owned(),
            MatcherKind::Integer,
        )),
        "number" => Ok((
            r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?".to_owned(),
            MatcherKind::Number,
        )),
        "numberStr" => Ok((
            r"[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?".to_owned(),
            MatcherKind::Str,
        )),
        "numberExt" => Ok((
            r"[+-]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?(?:[eE][+-]?\d+)?".to_owned(),
            MatcherKind::Number,
        )),
        "ipv4" => {
            let re = if preceded_by_greedy {
                format!(r"(?-u:\b){IPV4_RE}")
            } else {
                IPV4_RE.to_owned()
            };
            Ok((re, MatcherKind::Str))
        }
        "ipv6" => Ok((IPV6_RE.to_owned(), MatcherKind::Str)),
        "ip" => {
            let re = if preceded_by_greedy {
                format!(r"(?:(?-u:\b){IPV4_RE}|{IPV6_RE})")
            } else {
                format!("(?:{IPV4_RE}|{IPV6_RE})")
            };
            Ok((re, MatcherKind::Str))
        }
        "hostname" => Ok((HOSTNAME_RE.to_owned(), MatcherKind::Str)),
        "ipOrHost" => Ok((
            format!(r"(?:{IPV4_RE}|{IPV6_RE}|\[[^\]]+\]|{HOSTNAME_RE})"),
            MatcherKind::Str,
        )),
        "port" => Ok((
            r"(?:6553[0-5]|655[0-2]\d|65[0-4]\d{2}|6[0-4]\d{3}|[1-5]\d{4}|[1-9]\d{0,3}|0)"
                .to_owned(),
            MatcherKind::Str,
        )),
        "mac" => Ok((
            r"(?:(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4})"
                .to_owned(),
            MatcherKind::Str,
        )),
        "uuid" => Ok((
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
                .to_owned(),
            MatcherKind::Str,
        )),
        "time" => Ok((
            r"[0-2]?\d:[0-5]\d:[0-5]\d(?:[.,]\d+)?".to_owned(),
            MatcherKind::Str,
        )),
        "boolean" => {
            if let Some(args) = &inv.args {
                let parsed = parse_arg_strings(args, ctx.rule_name)?;
                if parsed.len() == 2 {
                    let t_re = format!("^(?:{})$", parsed[0]);
                    let f_re = format!("^(?:{})$", parsed[1]);
                    let true_pat = compile_meta_regex(ctx.rule_name, &t_re)?;
                    let false_pat = compile_meta_regex(ctx.rule_name, &f_re)?;
                    return Ok((
                        format!("(?:{}|{})", parsed[0], parsed[1]),
                        MatcherKind::Boolean {
                            true_pat: Some(true_pat),
                            false_pat: Some(false_pat),
                        },
                    ));
                }
            }
            Ok((
                "(?i-u:true|false)".to_owned(),
                MatcherKind::Boolean {
                    true_pat: None,
                    false_pat: None,
                },
            ))
        }
        "regex" => {
            let args = inv
                .args
                .as_deref()
                .ok_or_else(|| GrokError::InvalidSyntax {
                    rule: ctx.rule_name.to_owned(),
                    message: "regex matcher requires a pattern argument".to_owned(),
                })?;
            let parsed = parse_arg_strings(args, ctx.rule_name)?;
            let pat = parsed
                .first()
                .ok_or_else(|| GrokError::InvalidSyntax {
                    rule: ctx.rule_name.to_owned(),
                    message: "regex matcher requires a string argument".to_owned(),
                })?
                .clone();
            collect_anchor_literals(&pat, &mut ctx.literals);
            Ok((pat, MatcherKind::Str))
        }
        "date" => {
            let args = inv
                .args
                .as_deref()
                .ok_or_else(|| GrokError::InvalidSyntax {
                    rule: ctx.rule_name.to_owned(),
                    message: "date matcher requires a format argument".to_owned(),
                })?;
            let parsed = parse_arg_strings(args, ctx.rule_name)?;
            let fmt_str = parsed.first().ok_or_else(|| GrokError::InvalidSyntax {
                rule: ctx.rule_name.to_owned(),
                message: "date matcher requires a format string".to_owned(),
            })?;
            let default_tz = parsed.get(1).map(String::as_str);
            let date_fmt = DateFormat::compile(fmt_str, default_tz).map_err(|msg| {
                GrokError::InvalidSyntax {
                    rule: ctx.rule_name.to_owned(),
                    message: format!("invalid date format '{fmt_str}': {msg}"),
                }
            })?;
            let re = date_fmt.regex_pattern().to_owned();
            Ok((re, MatcherKind::Date(date_fmt)))
        }
        other => Err(GrokError::UnknownMatcher {
            rule: ctx.rule_name.to_owned(),
            matcher: other.to_owned(),
        }),
    }
}

const IPV4_RE: &str = r"(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)";
const IPV6_RE: &str = r"(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,5}(?::[0-9a-fA-F]{1,4}){1,2}|(?:[0-9a-fA-F]{1,4}:){1,4}(?::[0-9a-fA-F]{1,4}){1,3}|(?:[0-9a-fA-F]{1,4}:){1,3}(?::[0-9a-fA-F]{1,4}){1,4}|(?:[0-9a-fA-F]{1,4}:){1,2}(?::[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:(?::[0-9a-fA-F]{1,4}){1,6}|:(?::[0-9a-fA-F]{1,4}){1,7}|::(?:[fF]{4}:)?(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)|::)";
const HOSTNAME_RE: &str =
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-_]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-_]*[a-zA-Z0-9])?)*";

// ============================================================================
// Regex Normalization & Linear-Time Lowering
// ============================================================================

/// Lower a raw regex segment outside `%{...}`:
/// - Converts user capturing groups `(...)` into non-capturing `(?:...)` so binding indices stay exact
/// - Converts atomic groups `(?>...)` into `(?:...)`
/// - Converts safe zero-width guards `(?!...)` into `()` capture + `ZeroWidthGuard`
/// - Converts safe trailing/boundary positive lookaheads `(?=...)` when algebraically equivalent
/// - Rejects backreferences `\1..9` and unsupported lookarounds with [`GrokError::UnsupportedConstruct`].
fn lower_raw_regex(
    raw: &str,
    prev_raw: Option<&str>,
    next_raw: Option<&str>,
    ctx: &mut CompileCtx<'_>,
) -> Result<String, GrokError> {
    let (out, _) = lower_regex_impl(raw, prev_raw, next_raw, ctx, true)?;
    Ok(out)
}

/// Lower regex inside a `%{regex("...")}` or built-in matcher.
fn lower_inner_regex(
    inner: &str,
    prev_raw: Option<&str>,
    next_raw: Option<&str>,
    ctx: &mut CompileCtx<'_>,
) -> Result<(String, bool), GrokError> {
    lower_regex_impl(inner, prev_raw, next_raw, ctx, false)
}

#[allow(clippy::too_many_lines)]
fn lower_regex_impl(
    src: &str,
    prev_raw: Option<&str>,
    next_raw: Option<&str>,
    ctx: &mut CompileCtx<'_>,
    _is_outer: bool,
) -> Result<(String, bool), GrokError> {
    // Strip safe leading positive lookbehind `(?<=LIT)` when immediately preceded by `LIT`.
    let mut work = src.to_owned();
    if let Some(prev) = prev_raw
        && work.starts_with("(?<=")
        && let Some(close) = find_matching_paren(&work, 0)
    {
        let lb = &work[4..close];
        if !lb.is_empty() && prev.ends_with(lb) {
            work = work[close + 1..].to_owned();
        }
    }

    // Rewrite safe trailing positive lookahead `.*(?=LIT)` / `(.+?)(?=LIT)` when `next_raw` starts
    // with a matching literal prefix or regex equivalent.
    work = lower_trailing_positive_lookahead(&work, next_raw);

    let bytes = work.as_bytes();
    let mut out = String::with_capacity(work.len() + 8);
    let mut in_class = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_class {
            if b == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if next == b'u' && i + 5 < bytes.len() && is_hex4(&bytes[i + 2..i + 6]) {
                    out.push_str("\\u{");
                    out.push_str(&work[i + 2..i + 6]);
                    out.push('}');
                    i += 6;
                    continue;
                }
                if next == b'p' && work[i..].starts_with("\\p{C}") {
                    out.push_str("\\x00-\\x1f\\x7f");
                    i += 5;
                    continue;
                }
                if next == b'v' {
                    out.push_str("\\x0b");
                    i += 2;
                    continue;
                }
                if next == b'0' {
                    out.push_str("\\x00");
                    i += 2;
                    continue;
                }
                out.push('\\');
                let ch = work[i + 1..].chars().next().unwrap_or(' ');
                out.push(ch);
                i += 1 + ch.len_utf8();
                // In Java regex `[\w\s-_]` treats `-` after a shorthand class as literal `-`,
                // whereas Rust regex-syntax rejects it as an invalid range boundary.
                if matches!(ch, 'w' | 'W' | 'd' | 'D' | 's' | 'S')
                    && bytes.get(i) == Some(&b'-')
                    && bytes.get(i + 1) != Some(&b']')
                {
                    out.push_str("\\-");
                    i += 1;
                }
                continue;
            }
            // Fix Java `[A-z]` range (contains `[\]^_\``) which regex-syntax accepts, or leave as-is.
            if b == b']' {
                in_class = false;
            }
            let ch = work[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next.is_ascii_digit() && next != b'0' {
                return Err(GrokError::UnsupportedConstruct {
                    rule: ctx.rule_name.to_owned(),
                    construct: format!("backreference \\{}", next as char),
                });
            }
            if next == b'p' && work[i..].starts_with("\\p{C}") {
                out.push_str("[\\x00-\\x1f\\x7f]");
                i += 5;
                continue;
            }
            if next == b'0' {
                out.push_str("\\x00");
                i += 2;
                continue;
            }
            if next == b'<' || next == b'>' {
                // In Java/Datadog regex `\<` and `\>` are literal angle brackets, whereas
                // Rust regex-syntax treats them as Unicode word boundaries.
                out.push(next as char);
                i += 2;
                continue;
            }
            if next == b'b' {
                out.push_str("(?-u:\\b)");
                i += 2;
                continue;
            }
            if next == b'B' {
                out.push_str("(?-u:\\B)");
                i += 2;
                continue;
            }
            if next == b'Z' {
                out.push_str("\\n?\\z");
                i += 2;
                continue;
            }
            if next == b'v' {
                out.push_str("\\x0b");
                i += 2;
                continue;
            }
            if next == b'u' && i + 5 < bytes.len() && is_hex4(&bytes[i + 2..i + 6]) {
                out.push_str("\\u{");
                out.push_str(&work[i + 2..i + 6]);
                out.push('}');
                i += 6;
                continue;
            }
            out.push('\\');
            let ch = work[i + 1..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }

        if b == b'[' {
            in_class = true;
            out.push('[');
            i += 1;
            // Handle leading `]` or `^]` inside character class.
            if bytes.get(i) == Some(&b'^') {
                out.push('^');
                i += 1;
            }
            if bytes.get(i) == Some(&b']') {
                out.push(']');
                i += 1;
            }
            continue;
        }

        if b == b'(' {
            if work[i..].starts_with("(?>") {
                // Atomic group -> non-capturing group (linear-time automata do not catastrophically backtrack).
                out.push_str("(?:");
                i += 3;
                continue;
            }
            if work[i..].starts_with("(?=") {
                let close =
                    find_matching_paren(&work, i).ok_or_else(|| GrokError::InvalidSyntax {
                        rule: ctx.rule_name.to_owned(),
                        message: "unclosed positive lookahead '(?='".to_owned(),
                    })?;
                let inner_la = &work[i + 3..close];
                // Evaluate as a linear-time zero-width guard!
                let guard_re = lower_guard_regex(inner_la, ctx.rule_name)?;
                let g = ctx.next_group;
                ctx.next_group += 1;
                ctx.guards.push(ZeroWidthGuard {
                    group_idx: g,
                    negate: false,
                    regex: guard_re,
                });
                out.push_str("()");
                i = close + 1;
                continue;
            }
            if work[i..].starts_with("(?!") {
                let close =
                    find_matching_paren(&work, i).ok_or_else(|| GrokError::InvalidSyntax {
                        rule: ctx.rule_name.to_owned(),
                        message: "unclosed negative lookahead '(?!'".to_owned(),
                    })?;
                let inner_la = &work[i + 3..close];
                // Check if immediately redundant (e.g. `(?!")` before `[^"]+`).
                if inner_la == "\"" && work[close + 1..].starts_with("[^\"]") {
                    i = close + 1;
                    continue;
                }
                let guard_re = lower_guard_regex(inner_la, ctx.rule_name)?;
                let g = ctx.next_group;
                ctx.next_group += 1;
                ctx.guards.push(ZeroWidthGuard {
                    group_idx: g,
                    negate: true,
                    regex: guard_re,
                });
                out.push_str("()");
                i = close + 1;
                continue;
            }
            if work[i..].starts_with("(?<=") || work[i..].starts_with("(?<!") {
                let kind = if work[i..].starts_with("(?<=") {
                    "positive lookbehind (?<=...)"
                } else {
                    "negative lookbehind (?<!...)"
                };
                return Err(GrokError::UnsupportedConstruct {
                    rule: ctx.rule_name.to_owned(),
                    construct: kind.to_owned(),
                });
            }
            if work[i..].starts_with("(?P<") || work[i..].starts_with("(?<") {
                // Convert named inner capturing groups to non-capturing so capture indices match bindings.
                if let Some(gt) = work[i..].find('>') {
                    out.push_str("(?:");
                    i += gt + 1;
                    continue;
                }
            }
            if bytes.get(i + 1) == Some(&b'?') {
                // Flag group `(?i:...)` or inline flags `(?i)` / `(?s)` or `(?:...)`.
                // Lower `(?i` to ASCII case-insensitivity `(?i-u` because Hallow's
                // `regex-automata` build intentionally omits the `unicode-case` table.
                if work[i..].starts_with("(?i:") {
                    out.push_str("(?i-u:");
                    i += 4;
                    continue;
                }
                if work[i..].starts_with("(?i)") {
                    out.push_str("(?i-u)");
                    i += 4;
                    continue;
                }
                out.push('(');
                i += 1;
                continue;
            }
            // Plain capturing group `(...)` -> convert to `(?:...)` so only explicit grok bindings capture.
            out.push_str("(?:");
            i += 1;
            continue;
        }

        // Convert Java possessive quantifiers `{m,n}+` -> `{m,n}` (safe in linear-time regex-automata).
        if b == b'}' && bytes.get(i + 1) == Some(&b'+') {
            out.push('}');
            i += 2;
            continue;
        }

        let ch = work[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok((out, false))
}

fn lower_trailing_positive_lookahead(work: &str, next_raw: Option<&str>) -> String {
    // Match patterns like `.*(?= using )`, `(.+?)(?=\s*\:)`, `.*(?=. Current burst rate)`,
    // `.*?(?= \(|$)`, `(.*)(?=,)`, etc.
    let Some(pos) = work.rfind("(?=") else {
        return work.to_owned();
    };
    let Some(close) = find_matching_paren(work, pos) else {
        return work.to_owned();
    };
    if close + 1 != work.len() {
        return work.to_owned();
    }
    let prefix = &work[..pos];
    let la_body = &work[pos + 3..close];
    let unescaped_la = unescape_simple_regex(la_body);

    // Check if the immediately following raw text starts with the lookahead literal or matches it.
    let matches_next = next_raw.is_some_and(|nxt| {
        !la_body.is_empty()
            && (nxt.starts_with(la_body)
                || (!unescaped_la.is_empty() && nxt.starts_with(&unescaped_la))
                || (la_body.contains('|')
                    && la_body.split('|').any(|alt| {
                        let a = alt.trim_matches(|c| c == '(' || c == ')');
                        !a.is_empty()
                            && (nxt.starts_with(a) || nxt.starts_with(&unescape_simple_regex(a)))
                    })))
    });

    if matches_next || la_body == "," || la_body == "/" || la_body == "\"" {
        // Make greedy `.*` / `(.*)` non-greedy `.*?` so it stops at the first occurrence of the lookahead!
        if prefix == ".*" || prefix == "(.*)" {
            return ".*?".to_owned();
        }
        if prefix.ends_with(".*") && !prefix.ends_with("\\.*") {
            return format!("{prefix}?");
        }
        return prefix.to_owned();
    }
    work.to_owned()
}

fn unescape_simple_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn lower_guard_regex(inner: &str, rule_name: &str) -> Result<MetaRegex, GrokError> {
    if inner.contains("(?=")
        || inner.contains("(?!")
        || inner.contains("(?<=")
        || inner.contains("(?<!")
    {
        return Err(GrokError::UnsupportedConstruct {
            rule: rule_name.to_owned(),
            construct: format!("nested lookaround inside guard '{inner}'"),
        });
    }
    let cleaned = inner.replace("(?>", "(?:").replace("\\Z", "\\n?\\z");
    compile_meta_regex(rule_name, &cleaned)
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut in_class = false;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => in_class = true,
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_hex4(bytes: &[u8]) -> bool {
    bytes.len() == 4 && bytes.iter().all(u8::is_ascii_hexdigit)
}

fn collect_anchor_literals(raw: &str, out: &mut Vec<String>) {
    // Extract unescaped constant literal runs outside character classes and quantifiers.
    let bytes = raw.as_bytes();
    let mut cur = String::new();
    let mut i = 0;
    let mut in_class = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if !in_class
                && matches!(
                    next,
                    b'[' | b']'
                        | b'('
                        | b')'
                        | b'.'
                        | b':'
                        | b'/'
                        | b'-'
                        | b'"'
                        | b'\''
                        | b'<'
                        | b'>'
                        | b'='
                        | b','
                        | b'#'
                        | b'%'
                )
            {
                cur.push(next as char);
            } else {
                flush_literal(&mut cur, out);
            }
            i += 2;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => {
                flush_literal(&mut cur, out);
                in_class = true;
            }
            b'(' => {
                flush_literal(&mut cur, out);
                // Skip lookarounds completely so negative/positive lookahead text is never
                // harvested as a required positive literal.
                if raw[i..].starts_with("(?!")
                    || raw[i..].starts_with("(?=")
                    || raw[i..].starts_with("(?<!")
                    || raw[i..].starts_with("(?<=")
                {
                    if let Some(close) = find_matching_paren(raw, i) {
                        i = close + 1;
                        continue;
                    }
                    break;
                }
                // Skip group header like `(?:`, `(?>`, `(?i:`
                if raw[i..].starts_with("(?:") || raw[i..].starts_with("(?>") {
                    i += 3;
                    continue;
                }
                if raw[i..].starts_with("(?") {
                    if let Some(colon) = raw[i..].find(':') {
                        i += colon + 1;
                        continue;
                    }
                    if let Some(close) = raw[i..].find(')') {
                        i += close + 1;
                        continue;
                    }
                }
            }
            b')' | b'.' | b'*' | b'+' | b'?' | b'^' | b'$' | b'|' | b'{' | b'}' => {
                // If `?` or `*` immediately follows a single char, drop that optional char from `cur`.
                if matches!(b, b'?' | b'*') && !cur.is_empty() {
                    cur.pop();
                }
                flush_literal(&mut cur, out);
            }
            _ => {
                let ch = raw[i..].chars().next().unwrap_or(' ');
                cur.push(ch);
                i += ch.len_utf8();
                continue;
            }
        }
        i += 1;
    }
    flush_literal(&mut cur, out);
}

fn flush_literal(cur: &mut String, out: &mut Vec<String>) {
    let trimmed = cur.trim();
    let has_marker = trimmed
        .bytes()
        .any(|b| matches!(b, b'=' | b':' | b'/' | b'%' | b'[' | b'(' | b'#'));
    let min_len = if has_marker { 4 } else { 5 };
    if trimmed.len() >= min_len
        && trimmed.chars().any(char::is_alphabetic)
        && !is_generic_grok_literal(trimmed)
        && !out.iter().any(|existing| existing == trimmed)
    {
        out.push(trimmed.to_owned());
    }
    cur.clear();
}

fn is_generic_grok_literal(s: &str) -> bool {
    matches!(
        s.to_ascii_lowercase().as_str(),
        "info"
            | "warn"
            | "warning"
            | "error"
            | "debug"
            | "trace"
            | "fatal"
            | "notice"
            | "critical"
            | "alert"
            | "emerg"
            | "emergency"
            | "severe"
            | "true"
            | "false"
            | "null"
            | "none"
            | "unknown"
            | "default"
            | "localhost"
            | "mozilla"
            | "timestamp"
            | "message"
            | "status"
            | "level"
            | "severity"
    )
}

// ============================================================================
// Filter Argument & Filter Parsing
// ============================================================================

#[allow(clippy::too_many_lines)]
fn parse_datadog_filter(raw: &str, rule_name: &str) -> Result<GrokFilter, GrokError> {
    let s = raw.trim();
    let (fname, fargs) = if let Some(open) = s.find('(') {
        let close = s.rfind(')').ok_or_else(|| GrokError::InvalidFilter {
            rule: rule_name.to_owned(),
            filter: s.to_owned(),
            message: "unclosed '('".to_owned(),
        })?;
        (s[..open].trim(), Some(s[open + 1..close].trim()))
    } else {
        (s, None)
    };

    match fname {
        "nullIf" => {
            let args = parse_arg_strings(fargs.unwrap_or(""), rule_name)?;
            let needle = args.first().cloned().unwrap_or_default();
            Ok(GrokFilter::NullIf(needle))
        }
        "lowercase" => Ok(GrokFilter::Lowercase),
        "uppercase" => Ok(GrokFilter::Uppercase),
        "integer" => Ok(GrokFilter::Integer),
        "number" => Ok(GrokFilter::Number),
        "boolean" => Ok(GrokFilter::Boolean),
        "json" => Ok(GrokFilter::Json),
        "querystring" => Ok(GrokFilter::Querystring),
        "xml" => Ok(GrokFilter::Xml),
        "rubyhash" => Ok(GrokFilter::RubyHash),
        "scale" => {
            let arg = fargs
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            let factor = arg.parse::<f64>().map_err(|_| GrokError::InvalidFilter {
                rule: rule_name.to_owned(),
                filter: s.to_owned(),
                message: format!("invalid numeric scale factor '{arg}'"),
            })?;
            Ok(GrokFilter::Scale(factor))
        }
        // (the second is our own: `logid=0000000013` stays text)
        "keyvalue" | "keyvalueText" => {
            let args = match fargs {
                Some(a) if !a.is_empty() => parse_arg_strings(a, rule_name)?,
                _ => Vec::new(),
            };
            let delim = args
                .first()
                .filter(|x| !x.is_empty())
                .cloned()
                .unwrap_or_else(|| "=".to_owned());
            let value_chars = args.get(1).cloned().unwrap_or_default();
            let quote_chars = args
                .get(2)
                .filter(|x| !x.is_empty())
                .cloned()
                .unwrap_or_else(|| "\"\"''<>".to_owned());
            let pair_delim = args
                .get(3)
                .filter(|x| !x.is_empty())
                .cloned()
                .unwrap_or_else(|| " ,;".to_owned());
            let mut kv = KeyValue::new(&delim, &value_chars, &quote_chars, &pair_delim);
            kv.keeps_zeros = fname == "keyvalueText";
            Ok(GrokFilter::KeyValue(Box::new(kv)))
        }
        "array" => {
            let args = match fargs {
                Some(a) if !a.is_empty() => parse_arg_strings(a, rule_name)?,
                _ => Vec::new(),
            };
            let (open, close, sep) = match args.len() {
                0 => (Some('['), Some(']'), ",".to_owned()),
                1 => (None, None, args[0].clone()),
                _ => {
                    let mut chars = args[0].chars();
                    let o = chars.next();
                    let c = chars.next();
                    (o, c, args[1].clone())
                }
            };
            Ok(GrokFilter::Array { open, close, sep })
        }
        "csv" => {
            let args = match fargs {
                Some(a) if !a.is_empty() => parse_arg_strings(a, rule_name)?,
                _ => Vec::new(),
            };
            let headers = args
                .first()
                .map(|h| {
                    h.split(',')
                        .map(|c| c.trim().to_owned())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let sep = args.get(1).and_then(|x| x.chars().next()).unwrap_or(',');
            let quote = args.get(2).and_then(|x| x.chars().next()).unwrap_or('"');
            Ok(GrokFilter::Csv {
                headers,
                sep,
                quote,
            })
        }
        other => Err(GrokError::InvalidFilter {
            rule: rule_name.to_owned(),
            filter: other.to_owned(),
            message: "unsupported Datadog grok filter".to_owned(),
        }),
    }
}

fn parse_arg_strings(args: &str, rule_name: &str) -> Result<Vec<String>, GrokError> {
    let mut out = Vec::new();
    let bytes = args.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    match next {
                        b'"' => val.push('"'),
                        b'\'' => val.push('\''),
                        b'\\' => val.push('\\'),
                        b'n' => val.push('\n'),
                        b'r' => val.push('\r'),
                        b't' => val.push('\t'),
                        _ => {
                            val.push('\\');
                            let ch = args[i + 1..].chars().next().unwrap_or(' ');
                            val.push(ch);
                            i += 1 + ch.len_utf8();
                            continue;
                        }
                    }
                    i += 2;
                    continue;
                }
                if b == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                let ch = args[i..].chars().next().unwrap_or(' ');
                val.push(ch);
                i += ch.len_utf8();
            }
            if !closed {
                return Err(GrokError::InvalidSyntax {
                    rule: rule_name.to_owned(),
                    message: format!("unterminated string argument in '{args}'"),
                });
            }
            out.push(val);
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            out.push(args[start..i].trim().to_owned());
        }
    }
    Ok(out)
}

// ============================================================================
// Filter Evaluators (keyvalue, csv, querystring, xml, rubyhash)
// ============================================================================

/// How to read `key=value` pairs.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(super) struct KeyValue {
    pub(super) delim: String,
    pub(super) finder: memchr::memmem::Finder<'static>,
    pub(super) pair_delim: String,
    /// What opens and closes a value with quotes.
    pub(super) quotes: Vec<(char, char)>,
    /// Characters that a value without quotes may have.
    pub(super) has_equals: bool,
    pub(super) has_brace: bool,
    pub(super) has_quote: bool,
    pub(super) has_comma: bool,
    pub(super) has_space: bool,
    /// What stands between pairs.
    pub(super) splits_at_comma: bool,
    pub(super) splits_at_space: bool,
    /// Bytes at which a value without quotes may end.
    pub(super) may_end: [bool; 256],
    /// Numbers that start with a zero stay text.
    pub(super) keeps_zeros: bool,
}

impl KeyValue {
    fn new(delim: &str, value_chars: &str, quote_chars: &str, pair_delim: &str) -> Self {
        let mut may_end = [false; 256];
        may_end[..0x20].fill(true);
        may_end[usize::from(b' ')] = true;
        may_end[usize::from(b',')] = pair_delim.contains(',');
        if let &[only] = pair_delim.as_bytes() {
            may_end[usize::from(only)] = true;
        }
        Self {
            delim: delim.to_owned(),
            finder: memchr::memmem::Finder::new(delim).into_owned(),
            pair_delim: pair_delim.to_owned(),
            quotes: parse_quote_pairs(quote_chars),
            has_equals: value_chars.contains('='),
            has_brace: value_chars.contains('{'),
            has_quote: value_chars.contains('"'),
            has_comma: value_chars.contains(','),
            has_space: value_chars.contains(' '),
            splits_at_comma: pair_delim.contains(','),
            splits_at_space: pair_delim.contains(' '),
            may_end,
            keeps_zeros: false,
        }
    }

    fn read(&self, input: &str) -> Map<String, Value> {
        let mut out = Map::new();
        let delim = self.delim.as_str();
        let mut rest = input;

        while !rest.is_empty() {
            // Skip leading pair delimiters / whitespace.
            rest = trim_leading_pair_delims(rest, &self.pair_delim);
            if rest.is_empty() {
                break;
            }
            let Some(d_pos) = self.finder.find(rest.as_bytes()) else {
                break;
            };
            let before_delim = rest[..d_pos].trim_end_matches([' ', '\t']);
            let key = extract_kv_key(before_delim);
            let after_delim = &rest[d_pos + delim.len()..];
            let after_ws = after_delim.trim_start_matches(' ');

            if key.is_empty() {
                rest = after_delim;
                continue;
            }

            let (val_str, quoted, remaining) = self.value(after_delim, after_ws);
            rest = remaining;
            let trimmed_val = val_str.trim();
            let invalid_unquoted_delim =
                (!quoted && delim == "=" && !self.has_equals && trimmed_val.contains('='))
                    || (!quoted && trimmed_val.starts_with('{') && !self.has_brace);
            if !val_str.is_empty() && (quoted || !trimmed_val.is_empty()) && !invalid_unquoted_delim
            {
                let has_zero =
                    || matches!(trimmed_val.as_bytes(), [b'0', next, ..] if next.is_ascii_digit());
                let typed = if quoted || self.keeps_zeros && has_zero() {
                    Value::String(trimmed_val.to_owned())
                } else {
                    auto_type_kv_scalar(trimmed_val)
                };
                set_nested_value(&mut out, key, typed);
            }
        }
        out
    }

    /// The value at the start, whether it has quotes, and what comes after it.
    fn value<'a>(&self, after_delim: &'a str, after_ws: &'a str) -> (Cow<'a, str>, bool, &'a str) {
        // Check for quoted value (unless doubled quotes followed by content like `""val""` when `"` is in `value_chars`).
        let is_doubled_quote_value = after_ws.starts_with("\"\"")
            && self.has_quote
            && after_ws
                .as_bytes()
                .get(2)
                .is_some_and(|&b| !matches!(b, b',' | b' ' | b'\t' | b'\r' | b'\n'));
        if !is_doubled_quote_value
            && let Some(first_ch) = after_ws.chars().next()
            && let Some(&(_, close_ch)) = self.quotes.iter().find(|(open, _)| *open == first_ch)
        {
            return quoted_value(&after_ws[first_ch.len_utf8()..], close_ch);
        }
        let pair_delim = self.pair_delim.as_str();
        if (after_delim.starts_with(pair_delim) && pair_delim != " ")
            || (after_delim.starts_with(',') && self.splits_at_comma)
            || (after_delim.starts_with([' ', '\t'])
                && looks_like_next_kv_pair(after_ws, &self.delim))
        {
            // Empty value like `usr.id=,` or `xff= referer=,`
            return (Cow::Borrowed(""), false, after_ws);
        }
        // Unquoted value: scan until pair_delim (or next `key<delim>` when value_chars allows spaces).
        let end = self.end_of_value(after_ws);
        (
            Cow::Borrowed(after_ws[..end].trim()),
            false,
            &after_ws[end..],
        )
    }

    /// Where a value without quotes ends:
    /// - If `pair_delim` contains `,` (and `,` isn't explicitly allowed in values), stop at `,`.
    /// - Even when `,` is the primary delimiter, Datadog logs like PAN-OS occasionally omit a comma
    ///   between two `k=v k2=v2` pairs (e.g. `natsport=24855 natdport=443`); detect ` <ident>=`!
    pub(super) fn end_of_value(&self, s: &str) -> usize {
        let bytes = s.as_bytes();
        let split = match self.pair_delim.as_bytes() {
            &[only] if !matches!(only, b' ' | b',') => Some(only),
            _ => None,
        };
        for (i, &b) in bytes.iter().enumerate() {
            if !self.may_end[usize::from(b)] {
                continue;
            }
            let is_space = b == b' ' || b == b'\t';
            if b < 0x20 && b != b'\t' || Some(b) == split {
                return i;
            }
            if b == b','
                && self.splits_at_comma
                && (!self.has_comma || looks_like_next_kv_pair(&s[i + 1..], &self.delim))
            {
                return i;
            }
            if is_space
                && (self.splits_at_space && !self.has_space
                    || looks_like_next_kv_pair(&s[i + 1..], &self.delim))
            {
                return i;
            }
        }
        s.len()
    }
}

/// The text up to the quote that ends it, and what comes after it.
pub(super) fn quoted_value(inner: &str, close_ch: char) -> (Cow<'_, str>, bool, &str) {
    // (most have nothing that is escaped)
    let end = inner.find([close_ch, '\\']);
    match end {
        None => return (Cow::Borrowed(inner), true, ""),
        Some(end) if inner[end..].starts_with(close_ch) => {
            let rest = &inner[end + close_ch.len_utf8()..];
            return (Cow::Borrowed(&inner[..end]), true, rest);
        }
        Some(_) => {}
    }
    let mut val = String::new();
    let mut idx = 0;
    let bytes = inner.as_bytes();
    while idx < bytes.len() {
        if bytes[idx] == b'\\' && idx + 1 < bytes.len() {
            let next_b = bytes[idx + 1];
            if next_b == b'\\' || next_b == close_ch as u8 {
                val.push(next_b as char);
                idx += 2;
                continue;
            }
        }
        let ch = inner[idx..].chars().next().unwrap_or(' ');
        idx += ch.len_utf8();
        if ch == close_ch {
            return (Cow::Owned(val), true, &inner[idx..]);
        }
        val.push(ch);
    }
    (Cow::Owned(val), true, "")
}

pub(super) fn extract_kv_key(before_delim: &str) -> &str {
    // Handle quoted key ending right before delimiter (e.g. `"my key"`).
    if before_delim.ends_with('"')
        && before_delim.len() >= 2
        && let Some(start) = before_delim[..before_delim.len() - 1].rfind('"')
    {
        return &before_delim[start + 1..before_delim.len() - 1];
    }
    if before_delim.ends_with('\'')
        && before_delim.len() >= 2
        && let Some(start) = before_delim[..before_delim.len() - 1].rfind('\'')
    {
        return &before_delim[start + 1..before_delim.len() - 1];
    }
    // Scan backwards over valid unquoted key characters (`[A-Za-z0-9_.\-@/$]`).
    let bytes = before_delim.as_bytes();
    let mut start = bytes.len();
    while start > 0 {
        let b = bytes[start - 1];
        if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@' | b'/' | b'$') {
            start -= 1;
        } else {
            break;
        }
    }
    &before_delim[start..]
}

fn parse_quote_pairs(spec: &str) -> Vec<(char, char)> {
    let chars: Vec<char> = spec.chars().collect();
    let mut pairs = Vec::new();
    let mut i = 0;
    while i + 1 < chars.len() {
        pairs.push((chars[i], chars[i + 1]));
        i += 2;
    }
    if pairs.is_empty() {
        pairs.push(('"', '"'));
        pairs.push(('\'', '\''));
        pairs.push(('<', '>'));
    }
    pairs
}

pub(super) fn trim_leading_pair_delims<'a>(mut s: &'a str, pair_delim: &str) -> &'a str {
    loop {
        let before = s;
        s = s.trim_start_matches([' ', '\t', '\r', '\n']);
        if !pair_delim.is_empty() {
            for ch in pair_delim.chars() {
                s = s.trim_start_matches(ch);
            }
        }
        if s.len() == before.len() {
            return s;
        }
    }
}

pub(super) fn looks_like_next_kv_pair(after_space: &str, delim: &str) -> bool {
    let trimmed = after_space.trim_start_matches([' ', '\t']).as_bytes();
    let is_key = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-');
    let len = trimmed.iter().take_while(|b| is_key(b)).count();
    len > 0 && trimmed[len..].starts_with(delim.as_bytes())
}

fn auto_type_kv_scalar(s: &str) -> Value {
    if s == "true" {
        return Value::Bool(true);
    }
    if s == "false" {
        return Value::Bool(false);
    }
    let digits = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    // Match Datadog's Java `NumberUtils.isCreatable` behavior: leading-zero digit strings
    // containing `8` or `9` (invalid octal, e.g. serial `0019206645`) stay strings, while
    // valid octal-digit numbers (e.g. audit file mode `0100000`) parse as integers.
    let invalid_leading_zero_int = digits.len() > 1
        && digits.starts_with('0')
        && digits.bytes().any(|b| b == b'8' || b == b'9');
    if !invalid_leading_zero_int && let Ok(i) = s.parse::<i64>() {
        return Value::Number(Number::from(i));
    }
    if s.contains('.')
        && !s.ends_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E'))
        && let Ok(f) = s.parse::<f64>()
        && let Some(n) = Number::from_f64(f)
    {
        return Value::Number(n);
    }
    Value::String(s.to_owned())
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

pub(super) fn parse_querystring_map(raw: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let trimmed = raw.strip_prefix('?').unwrap_or(raw);
    for pair in trimmed.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if !k.is_empty() {
            out.insert(k.to_owned(), Value::String(v.to_owned()));
        }
    }
    out
}

fn parse_csv_map(raw: &str, headers: &[String], sep: char, quote: char) -> Map<String, Value> {
    let mut out = Map::new();
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == quote {
                if chars.peek() == Some(&quote) {
                    let _ = chars.next();
                    cur.push(quote);
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == quote && cur.is_empty() {
            in_quotes = true;
        } else if c == sep {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);

    for (header, field) in headers.iter().zip(fields) {
        let h = header.trim();
        let f = field.trim();
        if !h.is_empty() && !f.is_empty() {
            set_nested_value(&mut out, h, auto_type_kv_scalar(f));
        }
    }
    out
}

fn parse_simple_xml_map(raw: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let mut rest = raw.trim();
    while let Some(lt) = rest.find('<') {
        let after_lt = &rest[lt + 1..];
        let Some(gt) = after_lt.find('>') else {
            break;
        };
        let tag_header = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];
        if tag_header.starts_with('/') || tag_header.starts_with('?') || tag_header.starts_with('!')
        {
            continue;
        }
        if tag_header.ends_with('/') {
            continue;
        }
        let tag_name = tag_header.split_whitespace().next().unwrap_or("");
        if tag_name.is_empty() {
            continue;
        }
        let close_tag = format!("</{tag_name}>");
        if let Some(end_pos) = rest.find(&close_tag) {
            let inner = rest[..end_pos].trim();
            if inner.contains('<') {
                let child = parse_simple_xml_map(inner);
                if !child.is_empty() {
                    out.insert(tag_name.to_owned(), Value::Object(child));
                }
            } else if !inner.is_empty() {
                out.insert(tag_name.to_owned(), Value::String(inner.to_owned()));
            }
            rest = &rest[end_pos + close_tag.len()..];
        }
    }
    out
}

fn parse_ruby_hash_map(raw: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let inner = raw
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    for pair in inner.split(',') {
        if let Some((k, v)) = pair.split_once("=>") {
            let key = strip_matching_quotes(k.trim().trim_start_matches(':'));
            let val_s = v.trim();
            if !key.is_empty() && val_s != "nil" {
                let val = if (val_s.starts_with('"') && val_s.ends_with('"'))
                    || (val_s.starts_with('\'') && val_s.ends_with('\''))
                {
                    Value::String(strip_matching_quotes(val_s).to_owned())
                } else {
                    auto_type_kv_scalar(val_s)
                };
                set_nested_value(&mut out, key, val);
            }
        }
    }
    out
}

// ============================================================================
// Java SimpleDateFormat Compiler & Parser (for Datadog `%{date("...")}`)
// ============================================================================

#[derive(Debug, Clone)]
enum DateToken {
    Literal(String),
    Year4,
    Year2,
    MonthNum,
    MonthShort,
    MonthLong,
    DayOfMonth { padded_space: bool },
    DayOfWeek,
    Hour24,
    Hour12,
    AmPm,
    Minute,
    Second,
    Fraction { digits: usize },
    TzOffset,     // Z / ZZ / X / XX / XXX (e.g. +0000, +00:00, Z)
    TzName,       // z / zzz (e.g. UTC, GMT, EST, PDT)
    EpochSeconds, // UNIX
    EpochMillis,  // UNIX_MS
}

/// Compiled Java `SimpleDateFormat` date matcher & UTC epoch-millisecond parser.
#[derive(Debug, Clone)]
pub struct DateFormat {
    tokens: Vec<DateToken>,
    regex: String,
    default_tz_offset_secs: i32,
}

impl DateFormat {
    /// Compile a Datadog / Java `SimpleDateFormat` pattern string.
    ///
    /// # Errors
    /// Returns a human-readable error string if the format contains an unknown directive.
    #[allow(clippy::too_many_lines)]
    pub fn compile(fmt: &str, default_tz: Option<&str>) -> Result<Self, String> {
        let default_tz_offset_secs = default_tz.and_then(parse_tz_name_offset_secs).unwrap_or(0);
        if fmt == "UNIX" {
            return Ok(Self {
                tokens: vec![DateToken::EpochSeconds],
                regex: r"\d{9,11}".to_owned(),
                default_tz_offset_secs,
            });
        }
        if fmt == "UNIX_MS" {
            return Ok(Self {
                tokens: vec![DateToken::EpochMillis],
                regex: r"\d{12,14}".to_owned(),
                default_tz_offset_secs,
            });
        }

        let mut tokens = Vec::new();
        let mut regex = String::new();
        let chars: Vec<char> = fmt.chars().collect();
        let mut i = 0;

        while i < chars.len() {
            let c = chars[i];
            if c == '\'' {
                i += 1;
                if i < chars.len() && chars[i] == '\'' {
                    push_date_literal(&mut tokens, &mut regex, "'");
                    i += 1;
                    continue;
                }
                let mut lit = String::new();
                while i < chars.len() {
                    if chars[i] == '\'' {
                        if chars.get(i + 1) == Some(&'\'') {
                            lit.push('\'');
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    lit.push(chars[i]);
                    i += 1;
                }
                push_date_literal(&mut tokens, &mut regex, &lit);
                continue;
            }
            if c.is_ascii_alphabetic() {
                let start = i;
                while i < chars.len() && chars[i] == c {
                    i += 1;
                }
                let count = i - start;
                match c {
                    'y' | 'Y' => {
                        if count == 2 {
                            tokens.push(DateToken::Year2);
                            regex.push_str(r"\d{2}");
                        } else {
                            tokens.push(DateToken::Year4);
                            regex.push_str(r"\d{4}");
                        }
                    }
                    'M' => match count {
                        1..=2 => {
                            tokens.push(DateToken::MonthNum);
                            regex.push_str(if count == 2 { r"\d{2}" } else { r"\d{1,2}" });
                        }
                        3 => {
                            tokens.push(DateToken::MonthShort);
                            regex
                                .push_str("(?i-u:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)");
                        }
                        _ => {
                            tokens.push(DateToken::MonthLong);
                            regex.push_str("[A-Za-z]{3,9}");
                        }
                    },
                    'd' | 'D' => {
                        // Datadog formats often write `MMM  d` (two spaces before `d`) for space-padded day,
                        // and some integrations write `MM-DD` / `MMDD` for day-of-month.
                        let padded = matches!(tokens.last(), Some(DateToken::Literal(l)) if l.ends_with("  "));
                        if padded && let Some(DateToken::Literal(l)) = tokens.last_mut() {
                            l.pop();
                            // Replace trailing two spaces in regex with single space + optional space.
                            if regex.ends_with("  ") {
                                regex.pop();
                            }
                            regex.push_str(r" ?\d{1,2}");
                        } else {
                            regex.push_str(if count == 2 { r"\d{2}" } else { r" ?\d{1,2}" });
                        }
                        tokens.push(DateToken::DayOfMonth {
                            padded_space: padded,
                        });
                    }
                    'E' => {
                        tokens.push(DateToken::DayOfWeek);
                        regex.push_str(if count <= 3 {
                            "(?i-u:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
                        } else {
                            "[A-Za-z]{3,9}"
                        });
                    }
                    'H' | 'k' => {
                        tokens.push(DateToken::Hour24);
                        regex.push_str(if count == 2 { r"\d{2}" } else { r"\d{1,2}" });
                    }
                    'h' | 'K' => {
                        tokens.push(DateToken::Hour12);
                        regex.push_str(if count == 2 { r"\d{2}" } else { r"\d{1,2}" });
                    }
                    'a' => {
                        tokens.push(DateToken::AmPm);
                        regex.push_str("(?i-u:AM|PM)");
                    }
                    'm' => {
                        tokens.push(DateToken::Minute);
                        regex.push_str(if count == 2 { r"\d{2}" } else { r"\d{1,2}" });
                    }
                    's' => {
                        tokens.push(DateToken::Second);
                        regex.push_str(if count == 2 { r"\d{2}" } else { r"\d{1,2}" });
                    }
                    'S' => {
                        tokens.push(DateToken::Fraction { digits: count });
                        let _ = write!(regex, r"\d{{1,{count}}}");
                    }
                    'Z' | 'X' => {
                        tokens.push(DateToken::TzOffset);
                        regex.push_str(r"(?:Z|[+-]\d{2}:?\d{2}|[+-]\d{2})");
                    }
                    'z' => {
                        tokens.push(DateToken::TzName);
                        regex.push_str(
                            r"(?:[A-Z]{2,5}(?:[+-]\d{1,2}(?::?\d{2})?)?|[+-]\d{2}:?\d{2})",
                        );
                    }
                    other => {
                        return Err(format!("unsupported date directive '{other}'"));
                    }
                }
            } else {
                let mut lit = String::new();
                while i < chars.len() && chars[i] != '\'' && !chars[i].is_ascii_alphabetic() {
                    lit.push(chars[i]);
                    i += 1;
                }
                push_date_literal(&mut tokens, &mut regex, &lit);
            }
        }

        Ok(Self {
            tokens,
            regex,
            default_tz_offset_secs,
        })
    }

    /// Underlying regex fragment matching this date format.
    #[must_use]
    pub fn regex_pattern(&self) -> &str {
        &self.regex
    }

    /// Parse a matched timestamp string into UTC epoch milliseconds, resolving yearless
    /// or time-only formats to the nearest date around `received_ms` (UTC epoch ms).
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn parse_epoch_ms(&self, input: &str, received_ms: i64) -> Option<i64> {
        let mut s = input;
        let mut year: i32 = 1970;
        let mut explicit_year = false;
        let mut explicit_month = false;
        let mut explicit_day = false;
        let mut month: u32 = 1;
        let mut day: u32 = 1;
        let mut hour: u32 = 0;
        let mut is_pm: Option<bool> = None;
        let mut minute: u32 = 0;
        let mut second: u32 = 0;
        let mut millis: i64 = 0;
        let mut tz_offset_secs = self.default_tz_offset_secs;

        for tok in &self.tokens {
            match tok {
                DateToken::EpochSeconds => {
                    return s.trim().parse::<i64>().ok().map(|v| v * 1_000);
                }
                DateToken::EpochMillis => {
                    return s.trim().parse::<i64>().ok();
                }
                DateToken::Literal(lit) => {
                    if let Some(rest) = s.strip_prefix(lit.as_str()) {
                        s = rest;
                    } else if lit == " " && s.starts_with("  ") {
                        s = &s[1..];
                    } else {
                        return None;
                    }
                }
                DateToken::Year4 => {
                    let (v, rest) = take_digits(s, 4, 4)?;
                    year = i32::try_from(v).ok()?;
                    explicit_year = true;
                    s = rest;
                }
                DateToken::Year2 => {
                    let (v, rest) = take_digits(s, 2, 2)?;
                    let y2 = i32::try_from(v).ok()?;
                    year = if y2 >= 70 { 1900 + y2 } else { 2000 + y2 };
                    explicit_year = true;
                    s = rest;
                }
                DateToken::MonthNum => {
                    let (v, rest) = take_digits(s, 1, 2)?;
                    month = u32::try_from(v).ok()?;
                    explicit_month = true;
                    s = rest;
                }
                DateToken::MonthShort => {
                    if s.len() < 3 {
                        return None;
                    }
                    month = parse_month_name(&s[..3])?;
                    explicit_month = true;
                    s = &s[3..];
                }
                DateToken::MonthLong => {
                    let end = s
                        .find(|c: char| !c.is_ascii_alphabetic())
                        .unwrap_or(s.len());
                    month = parse_month_name(&s[..end])?;
                    explicit_month = true;
                    s = &s[end..];
                }
                DateToken::DayOfMonth { padded_space } => {
                    let trimmed = if *padded_space || s.starts_with(' ') {
                        s.strip_prefix(' ').unwrap_or(s)
                    } else {
                        s
                    };
                    let (v, rest) = take_digits(trimmed, 1, 2)?;
                    day = u32::try_from(v).ok()?;
                    explicit_day = true;
                    s = rest;
                }
                DateToken::DayOfWeek => {
                    let end = s
                        .find(|c: char| !c.is_ascii_alphabetic())
                        .unwrap_or(s.len());
                    if end < 3 {
                        return None;
                    }
                    s = &s[end..];
                }
                DateToken::Hour24 => {
                    let (v, rest) = take_digits(s, 1, 2)?;
                    hour = u32::try_from(v).ok()?;
                    if hour == 24 {
                        hour = 0;
                    }
                    s = rest;
                }
                DateToken::Hour12 => {
                    let (v, rest) = take_digits(s, 1, 2)?;
                    hour = u32::try_from(v).ok()?;
                    s = rest;
                }
                DateToken::AmPm => {
                    if s.len() < 2 {
                        return None;
                    }
                    if s[..2].eq_ignore_ascii_case("PM") {
                        is_pm = Some(true);
                    } else if s[..2].eq_ignore_ascii_case("AM") {
                        is_pm = Some(false);
                    } else {
                        return None;
                    }
                    s = &s[2..];
                }
                DateToken::Minute => {
                    let (v, rest) = take_digits(s, 1, 2)?;
                    minute = u32::try_from(v).ok()?;
                    s = rest;
                }
                DateToken::Second => {
                    let (v, rest) = take_digits(s, 1, 2)?;
                    second = u32::try_from(v).ok()?;
                    s = rest;
                }
                DateToken::Fraction { digits } => {
                    let end = s
                        .bytes()
                        .take(*digits)
                        .take_while(u8::is_ascii_digit)
                        .count();
                    if end == 0 {
                        return None;
                    }
                    let frac_str = &s[..end];
                    let v = frac_str.parse::<u64>().ok()?;
                    millis = match end {
                        1 => (v * 100).cast_signed(),
                        2 => (v * 10).cast_signed(),
                        3 => v.cast_signed(),
                        n => {
                            let div = 10u64.pow(u32::try_from(n - 3).ok()?);
                            (v / div).cast_signed()
                        }
                    };
                    s = &s[end..];
                }
                DateToken::TzOffset => {
                    let (off, rest) = parse_tz_offset_secs(s)?;
                    tz_offset_secs = off;
                    s = rest;
                }
                DateToken::TzName => {
                    let end = s
                        .find(|c: char| {
                            !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | ':'))
                        })
                        .unwrap_or(s.len());
                    let tz_str = &s[..end];
                    if let Some(off) = parse_tz_name_offset_secs(tz_str) {
                        tz_offset_secs = off;
                    } else if let Some((off, "")) = parse_tz_offset_secs(tz_str) {
                        tz_offset_secs = off;
                    }
                    s = &s[end..];
                }
            }
        }

        if let Some(pm) = is_pm {
            if pm && hour < 12 {
                hour += 12;
            } else if !pm && hour == 12 {
                hour = 0;
            }
        }

        if hour > 23 || minute > 59 || second > 60 {
            return None;
        }
        let time_secs = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second)
            - i64::from(tz_offset_secs);

        if explicit_year {
            if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
                return None;
            }
            let days = days_from_civil(year, month, day);
            return Some((days * 86_400 + time_secs) * 1_000 + millis);
        }

        if explicit_month || explicit_day {
            return resolve_yearless_date_ms(
                month,
                day,
                hour,
                minute,
                second,
                millis,
                tz_offset_secs,
                received_ms,
            );
        }

        // Time-only format (no year, month, or day): pick the nearest calendar day around receive time.
        let recv_days = received_ms.div_euclid(86_400_000);
        let mut best: Option<(i64, i64)> = None;
        for cand_day in [recv_days - 1, recv_days, recv_days + 1] {
            let cand_ms = (cand_day * 86_400 + time_secs) * 1_000 + millis;
            let dist = (cand_ms - received_ms).abs();
            if best.is_none_or(|(best_dist, _)| dist < best_dist) {
                best = Some((dist, cand_ms));
            }
        }
        best.map(|(_, ms)| ms)
    }
}

fn push_date_literal(tokens: &mut Vec<DateToken>, regex: &mut String, lit: &str) {
    if lit.is_empty() {
        return;
    }
    if let Some(DateToken::Literal(prev)) = tokens.last_mut() {
        prev.push_str(lit);
    } else {
        tokens.push(DateToken::Literal(lit.to_owned()));
    }
    for ch in lit.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            regex.push('\\');
        }
        regex.push(ch);
    }
}

fn take_digits(s: &str, min_len: usize, max_len: usize) -> Option<(u64, &str)> {
    let count = s
        .bytes()
        .take(max_len)
        .take_while(u8::is_ascii_digit)
        .count();
    if count < min_len {
        return None;
    }
    let val = s[..count].parse::<u64>().ok()?;
    Some((val, &s[count..]))
}

fn parse_month_name(s: &str) -> Option<u32> {
    if s.len() < 3 {
        return None;
    }
    match s[..3].to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn parse_tz_offset_secs(s: &str) -> Option<(i32, &str)> {
    if let Some(rest) = s.strip_prefix('Z').or_else(|| s.strip_prefix('z')) {
        return Some((0, rest));
    }
    let sign = if s.starts_with('+') {
        1
    } else if s.starts_with('-') {
        -1
    } else {
        return None;
    };
    let rest = &s[1..];
    let (hh, rest) = take_digits(rest, 2, 2)?;
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    let (mm, rest) = if rest.len() >= 2
        && rest.as_bytes()[0].is_ascii_digit()
        && rest.as_bytes()[1].is_ascii_digit()
    {
        take_digits(rest, 2, 2)?
    } else {
        (0, rest)
    };
    let offset = sign * (i32::try_from(hh).ok()? * 3_600 + i32::try_from(mm).ok()? * 60);
    Some((offset, rest))
}

fn parse_tz_name_offset_secs(tz: &str) -> Option<i32> {
    match tz.to_ascii_uppercase().as_str() {
        "UTC" | "GMT" | "Z" | "WET" => Some(0),
        "CET" | "BST" | "IST_IE" | "WEST" => Some(3_600),
        "CEST" | "EET" | "CAT" | "SAST" => Some(7_200),
        "EEST" | "MSK" | "EAT" => Some(10_800),
        "IST" => Some(19_800),
        "CST_CN" | "HKT" | "SGT" | "AWST" => Some(28_800),
        "JST" | "KST" => Some(32_400),
        "AEST" => Some(36_000),
        "EDT" | "AST" => Some(-14_400),
        "EST" | "CDT" => Some(-18_000),
        "CST" | "MDT" => Some(-21_600),
        "MST" | "PDT" => Some(-25_200),
        "PST" | "AKDT" => Some(-28_800),
        "AKST" => Some(-32_400),
        "HST" => Some(-36_000),
        other => {
            if let Some(rest) = other
                .strip_prefix("GMT")
                .or_else(|| other.strip_prefix("UTC"))
                && let Some((off, "")) = parse_tz_offset_secs(rest)
            {
                return Some(off);
            }
            None
        }
    }
}

/// Resolve a yearless `(month, day, time)` timestamp to the nearest calendar date around
/// `received_ms` (UTC epoch ms), handling year rollovers in both directions (Dec 31 received on
/// Jan 1 -> prior year; Jan 1 received on Dec 31 by a slightly fast clock -> next year).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn resolve_yearless_date_ms(
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    millis: i64,
    tz_offset_secs: i32,
    received_ms: i64,
) -> Option<i64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let recv_days = received_ms.div_euclid(86_400_000);
    let (recv_year, _, _) = civil_from_days(recv_days);
    let time_secs = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second)
        - i64::from(tz_offset_secs);

    let mut best: Option<((i64, i64), i64)> = None;
    for y in [recv_year - 1, recv_year, recv_year + 1] {
        if day > days_in_month(y, month) {
            continue;
        }
        let cand_ms = (days_from_civil(y, month, day) * 86_400 + time_secs) * 1_000 + millis;
        let cand_days = cand_ms.div_euclid(86_400_000);
        let key = ((cand_days - recv_days).abs(), (cand_ms - received_ms).abs());
        if best.is_none_or(|(best_key, _)| key < best_key) {
            best = Some((key, cand_ms));
        }
    }
    best.map(|(_, ms)| ms)
}

const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
#[must_use]
pub fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's civil-from-days algorithm (inverse of [`days_from_civil`]).
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u32, d as u32)
}

// ============================================================================
// Logstash Grok Compiler (`%{PATTERN}`, `%{PATTERN:field}`, `%{PATTERN:field:type}`)
// ============================================================================

fn compile_logstash_rule(
    name: &str,
    pattern: &str,
    table: &HashMap<String, String>,
) -> Result<CompiledGrokRule, GrokError> {
    let mut ctx = CompileCtx {
        rule_name: name,
        table,
        next_group: 1,
        bindings: Vec::new(),
        guards: Vec::new(),
        literals: Vec::new(),
    };
    let mut stack = HashSet::new();
    let expanded = expand_logstash_pattern(pattern, &mut ctx, &mut stack, 0)?;
    let anchored = format!("^(?:{expanded})$");
    let regex = compile_meta_regex(name, &anchored)?;
    let is_catch_all = probe_is_catch_all(&regex, &ctx.guards);
    Ok(CompiledGrokRule {
        name: name.to_owned(),
        regex,
        bindings: ctx.bindings,
        guards: ctx.guards,
        literals: ctx.literals,
        is_catch_all,
        rest: None,
        positional: None,
    })
}

// ============================================================================
// Compiled Positional Grok Rules (Single-Pass `memchr` Matcher)
// ============================================================================

const MAX_POS_BINDINGS: usize = 64;
const MAX_POS_GROUP_DEPTH: usize = 3;

const POS_WORD_MASK: u128 = {
    let mut m = 0u128;
    let mut b = 0u8;
    while b < 128 {
        if b.is_ascii_alphanumeric() || b == b'_' {
            m |= 1u128 << b;
        }
        b += 1;
    }
    m
};

const POS_DIGIT_MASK: u128 = {
    let mut m = 0u128;
    let mut b = b'0';
    while b <= b'9' {
        m |= 1u128 << b;
        b += 1;
    }
    m
};

const POS_NUM_CONT_MASK: u128 = POS_DIGIT_MASK
    | (1u128 << b'.')
    | (1u128 << b'e')
    | (1u128 << b'E')
    | (1u128 << b'+')
    | (1u128 << b'-');

const POS_IPV4_MASK: u128 = POS_DIGIT_MASK | (1u128 << b'.');

const POS_IP_MASK: u128 = {
    let mut m = POS_IPV4_MASK | (1u128 << b':');
    let mut b = b'a';
    while b <= b'f' {
        m |= (1u128 << b) | (1u128 << (b - 32));
        b += 1;
    }
    m
};

const POS_HOST_MASK: u128 = POS_WORD_MASK | (1u128 << b'-') | (1u128 << b'.');
const POS_IP_OR_HOST_MASK: u128 =
    POS_HOST_MASK | (1u128 << b':') | (1u128 << b'[') | (1u128 << b']');

const POS_SPACE_MASK: u128 = (1u128 << b' ')
    | (1u128 << b'\t')
    | (1u128 << b'\n')
    | (1u128 << 0x0B)
    | (1u128 << 0x0C)
    | (1u128 << b'\r');

#[inline]
const fn is_ascii_grok_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PosMatchOutcome {
    Matched {
        rule_idx: usize,
        present_mask: u64,
        is_catch_all: bool,
    },
    NoMatch,
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PosValKind {
    Str,
    Integer,
    Number,
    Date,
}

#[derive(Debug, Clone)]
pub(super) enum PosFilter {
    None,
    NullIf(String),
    Scale(f64),
    Querystring,
    Lowercase,
    Uppercase,
    Integer,
    Number,
    Boolean,
}

#[derive(Debug, Clone)]
pub(super) struct PosBinding {
    pub(super) dest: String,
    pub(super) kind: PosValKind,
    pub(super) filter: PosFilter,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum PosVal {
    Str,
    Int(i64),
    Float(f64),
    Bool(bool),
    QueryString,
    UnescapedStr,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct PosSpan {
    pub(super) present: bool,
    pub(super) start: u32,
    pub(super) len: u32,
    pub(super) val: PosVal,
    pub(super) plain_val: bool,
}

impl Default for PosSpan {
    fn default() -> Self {
        Self {
            present: false,
            start: 0,
            len: 0,
            val: PosVal::Str,
            plain_val: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum PosDate {
    IsoSpaceSec,
    SlashSpaceSec,
    Clf,
}

#[derive(Debug, Clone, Copy)]
enum PosAtom {
    Word,
    Integer,
    Number,
    NotSpace,
    Ip,
    Ipv4,
    IpOrHost,
    Hostname,
    DigitsDotDigits,
    NotByte { byte: u8, non_empty: bool },
    Data { non_empty: bool },
    Date(PosDate),
}

#[derive(Debug, Clone)]
enum PosOp {
    Lit(Vec<u8>),
    OptLit(Vec<u8>),
    Match {
        atom: PosAtom,
        binding: Option<u16>,
        /// Next single stopping byte (or non-space stop byte for `NotSpace`), set at compile time.
        delim: Option<u8>,
        /// True when the immediately following op is a `Lit` starting with `delim`.
        next_is_lit: bool,
        /// Minimum mandatory `b' '` bytes in the remaining ops (for backwards `NotByte` jumps).
        min_tail_spaces: usize,
    },
    Alt {
        first: Vec<Self>,
        second: Vec<Self>,
    },
    RestAny {
        binding: Option<u16>,
    },
}

#[derive(Debug, Clone)]
pub(super) struct CompiledPositional {
    ops: Vec<PosOp>,
    pub(super) bindings: Vec<PosBinding>,
}

enum PosParseTok {
    LitByte(u8),
    GroupOpen,
    Pipe,
    GroupClose { optional: bool },
    DotStar,
    Matcher(MatcherInvocation),
}

fn compile_positional_rule(
    pattern: &str,
    table: &HashMap<String, String>,
) -> Option<CompiledPositional> {
    let mut toks = Vec::new();
    parse_pos_tokens(pattern, table, 0, &mut toks)?;
    let mut bindings = Vec::new();
    let mut idx = 0usize;
    let (mut ops, stop) = build_pos_ops(&toks, &mut idx, &mut bindings, 0)?;
    if stop != StopTok::End || idx != toks.len() || bindings.is_empty() {
        return None;
    }
    let end_bound = NextBound {
        can_end: true,
        only_byte: None,
        all_lit: true,
        ascii_first: 0,
        next_is_lit: false,
    };
    let _ = finalize_pos_ops(&mut ops, end_bound, 0)?;
    Some(CompiledPositional { ops, bindings })
}

#[allow(clippy::too_many_lines)]
fn parse_pos_tokens(
    pattern: &str,
    table: &HashMap<String, String>,
    depth: usize,
    out: &mut Vec<PosParseTok>,
) -> Option<()> {
    if depth > MAX_EXPANSION_DEPTH {
        return None;
    }
    let tokens = tokenize_grok_pattern(pattern, "pos").ok()?;
    for tok in tokens {
        match tok {
            GrokToken::Matcher(inv) => {
                if inv.args.is_none()
                    && let Some(sub) = table.get(&inv.name)
                {
                    if inv.dest.is_some() || inv.filter.is_some() {
                        return None;
                    }
                    parse_pos_tokens(sub, table, depth + 1, out)?;
                } else {
                    out.push(PosParseTok::Matcher(inv));
                }
            }
            GrokToken::Raw(raw) => {
                let bytes = raw.as_bytes();
                let mut i = 0usize;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'\\' {
                        let next = *bytes.get(i + 1)?;
                        let lit = match next {
                            b'[' | b']' | b'(' | b')' | b'.' | b'/' | b'?' | b'-' | b'"'
                            | b'\'' | b':' | b'\\' | b'+' | b'*' | b'|' | b'{' | b'}' | b'^'
                            | b'$' | b'<' | b'>' | b'=' | b',' | b'#' | b'%' => next,
                            b't' => b'\t',
                            b'n' => b'\n',
                            b'r' => b'\r',
                            _ => return None,
                        };
                        out.push(PosParseTok::LitByte(lit));
                        i += 2;
                        continue;
                    }
                    if b == b'(' {
                        if raw[i..].starts_with("(?:") || raw[i..].starts_with("(?>") {
                            out.push(PosParseTok::GroupOpen);
                            i += 3;
                            continue;
                        }
                        if bytes.get(i + 1) == Some(&b'?') {
                            return None;
                        }
                        out.push(PosParseTok::GroupOpen);
                        i += 1;
                        continue;
                    }
                    if b == b')' {
                        match bytes.get(i + 1) {
                            Some(b'?') => {
                                out.push(PosParseTok::GroupClose { optional: true });
                                i += 2;
                            }
                            Some(b'*' | b'+' | b'{') => return None,
                            _ => {
                                out.push(PosParseTok::GroupClose { optional: false });
                                i += 1;
                            }
                        }
                        continue;
                    }
                    if b == b'|' {
                        out.push(PosParseTok::Pipe);
                        i += 1;
                        continue;
                    }
                    if b == b'.' && bytes.get(i + 1) == Some(&b'*') {
                        if bytes.get(i + 2) == Some(&b'?') {
                            return None;
                        }
                        out.push(PosParseTok::DotStar);
                        i += 2;
                        continue;
                    }
                    if matches!(
                        b,
                        b'[' | b']' | b'.' | b'*' | b'+' | b'?' | b'{' | b'}' | b'^' | b'$'
                    ) {
                        return None;
                    }
                    out.push(PosParseTok::LitByte(b));
                    i += 1;
                }
            }
        }
    }
    Some(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopTok {
    End,
    Pipe,
    Close { optional: bool },
}

fn push_lit_byte(ops: &mut Vec<PosOp>, b: u8) {
    if let Some(PosOp::Lit(lit)) = ops.last_mut() {
        lit.push(b);
    } else {
        ops.push(PosOp::Lit(vec![b]));
    }
}

#[allow(clippy::too_many_lines)]
fn build_pos_ops(
    toks: &[PosParseTok],
    idx: &mut usize,
    bindings: &mut Vec<PosBinding>,
    group_depth: usize,
) -> Option<(Vec<PosOp>, StopTok)> {
    let mut ops = Vec::new();
    while *idx < toks.len() {
        match &toks[*idx] {
            PosParseTok::LitByte(b) => {
                push_lit_byte(&mut ops, *b);
                *idx += 1;
            }
            PosParseTok::Pipe => {
                *idx += 1;
                return Some((ops, StopTok::Pipe));
            }
            PosParseTok::GroupClose { optional } => {
                let opt = *optional;
                *idx += 1;
                return Some((ops, StopTok::Close { optional: opt }));
            }
            PosParseTok::GroupOpen => {
                if group_depth >= MAX_POS_GROUP_DEPTH {
                    return None;
                }
                *idx += 1;
                let (first, first_stop) = build_pos_ops(toks, idx, bindings, group_depth + 1)?;
                match first_stop {
                    StopTok::End => return None,
                    StopTok::Pipe => {
                        let (second, second_stop) =
                            build_pos_ops(toks, idx, bindings, group_depth + 1)?;
                        if second_stop != (StopTok::Close { optional: false }) {
                            return None;
                        }
                        if second.is_empty()
                            && first.len() == 1
                            && let PosOp::Lit(lit) = &first[0]
                        {
                            ops.push(PosOp::OptLit(lit.clone()));
                        } else {
                            ops.push(PosOp::Alt { first, second });
                        }
                    }
                    StopTok::Close { optional: false } => {
                        for op in first {
                            if let PosOp::Lit(lit) = op {
                                for b in lit {
                                    push_lit_byte(&mut ops, b);
                                }
                            } else {
                                ops.push(op);
                            }
                        }
                    }
                    StopTok::Close { optional: true } => {
                        if first.len() == 1
                            && let PosOp::Lit(lit) = &first[0]
                        {
                            ops.push(PosOp::OptLit(lit.clone()));
                        } else {
                            ops.push(PosOp::Alt {
                                first,
                                second: Vec::new(),
                            });
                        }
                    }
                }
            }
            PosParseTok::DotStar => {
                ops.push(PosOp::RestAny { binding: None });
                *idx += 1;
            }
            PosParseTok::Matcher(inv) => {
                let (atom_opt, val_kind) = compile_pos_matcher(inv)?;
                let filter = match &inv.filter {
                    Some(f) if !f.is_empty() => compile_pos_filter(f)?,
                    _ => PosFilter::None,
                };
                let binding = match &inv.dest {
                    Some(dest) if !dest.is_empty() => {
                        if bindings.len() >= MAX_POS_BINDINGS {
                            return None;
                        }
                        let b_idx = u16::try_from(bindings.len()).ok()?;
                        bindings.push(PosBinding {
                            dest: dest.clone(),
                            kind: val_kind,
                            filter,
                        });
                        Some(b_idx)
                    }
                    _ => {
                        if !matches!(filter, PosFilter::None) || val_kind == PosValKind::Date {
                            return None;
                        }
                        None
                    }
                };
                match atom_opt {
                    Some(atom) => ops.push(PosOp::Match {
                        atom,
                        binding,
                        delim: None,
                        next_is_lit: false,
                        min_tail_spaces: 0,
                    }),
                    None => ops.push(PosOp::RestAny { binding }),
                }
                *idx += 1;
            }
        }
    }
    Some((ops, StopTok::End))
}

fn compile_pos_matcher(inv: &MatcherInvocation) -> Option<(Option<PosAtom>, PosValKind)> {
    match inv.name.as_str() {
        "word" if inv.args.is_none() => Some((Some(PosAtom::Word), PosValKind::Str)),
        "integer" if inv.args.is_none() => Some((Some(PosAtom::Integer), PosValKind::Integer)),
        "integerStr" if inv.args.is_none() => Some((Some(PosAtom::Integer), PosValKind::Str)),
        "number" if inv.args.is_none() => Some((Some(PosAtom::Number), PosValKind::Number)),
        "numberStr" if inv.args.is_none() => Some((Some(PosAtom::Number), PosValKind::Str)),
        "notSpace" if inv.args.is_none() => Some((Some(PosAtom::NotSpace), PosValKind::Str)),
        "ip" if inv.args.is_none() => Some((Some(PosAtom::Ip), PosValKind::Str)),
        "ipv4" if inv.args.is_none() => Some((Some(PosAtom::Ipv4), PosValKind::Str)),
        "ipOrHost" if inv.args.is_none() => Some((Some(PosAtom::IpOrHost), PosValKind::Str)),
        "hostname" if inv.args.is_none() => Some((Some(PosAtom::Hostname), PosValKind::Str)),
        "data" if inv.args.is_none() => {
            Some((Some(PosAtom::Data { non_empty: false }), PosValKind::Str))
        }
        "notEmpty" if inv.args.is_none() => {
            Some((Some(PosAtom::Data { non_empty: true }), PosValKind::Str))
        }
        "greedyData" if inv.args.is_none() => Some((None, PosValKind::Str)),
        "regex" => {
            let args = parse_arg_strings(inv.args.as_deref()?, "pos").ok()?;
            let pat = args.first()?.as_str();
            let atom = match_simple_regex_arg(pat)?;
            Some((Some(atom), PosValKind::Str))
        }
        "date" => {
            let args = parse_arg_strings(inv.args.as_deref()?, "pos").ok()?;
            if args.len() != 1 {
                return None;
            }
            let pd = match args[0].as_str() {
                "yyyy-MM-dd HH:mm:ss" => PosDate::IsoSpaceSec,
                "yyyy/MM/dd HH:mm:ss" => PosDate::SlashSpaceSec,
                "dd/MMM/yyyy:HH:mm:ss Z" => PosDate::Clf,
                _ => return None,
            };
            Some((Some(PosAtom::Date(pd)), PosValKind::Date))
        }
        _ => None,
    }
}

fn match_simple_regex_arg(pat: &str) -> Option<PosAtom> {
    if pat == r"\d+\.\d+" {
        return Some(PosAtom::DigitsDotDigits);
    }
    let (inner, non_empty) =
        if let Some(s) = pat.strip_prefix("[^").and_then(|s| s.strip_suffix("]*")) {
            (s, false)
        } else {
            let s = pat.strip_prefix("[^").and_then(|s| s.strip_suffix("]+"))?;
            (s, true)
        };
    let bytes = inner.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii() && !matches!(bytes[0], b'\\' | b']' | b'-' | b'^') {
        return Some(PosAtom::NotByte {
            byte: bytes[0],
            non_empty,
        });
    }
    if bytes.len() == 2
        && bytes[0] == b'\\'
        && matches!(
            bytes[1],
            b'"' | b'\'' | b']' | b'[' | b'-' | b'\\' | b'/' | b'.' | b'?' | b':' | b',' | b';'
        )
    {
        return Some(PosAtom::NotByte {
            byte: bytes[1],
            non_empty,
        });
    }
    None
}

fn compile_pos_filter(raw: &str) -> Option<PosFilter> {
    match parse_datadog_filter(raw, "pos").ok()? {
        GrokFilter::NullIf(s) => Some(PosFilter::NullIf(s)),
        GrokFilter::Scale(f) => Some(PosFilter::Scale(f)),
        GrokFilter::Querystring => Some(PosFilter::Querystring),
        GrokFilter::Lowercase => Some(PosFilter::Lowercase),
        GrokFilter::Uppercase => Some(PosFilter::Uppercase),
        GrokFilter::Integer => Some(PosFilter::Integer),
        GrokFilter::Number => Some(PosFilter::Number),
        GrokFilter::Boolean => Some(PosFilter::Boolean),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct NextBound {
    can_end: bool,
    only_byte: Option<u8>,
    all_lit: bool,
    ascii_first: u128,
    next_is_lit: bool,
}

impl NextBound {
    const UNKNOWN: Self = Self {
        can_end: false,
        only_byte: None,
        all_lit: false,
        ascii_first: 0,
        next_is_lit: false,
    };

    fn union(a: Self, b: Self) -> Self {
        let ascii_first = a.ascii_first | b.ascii_first;
        let all_lit = a.all_lit && b.all_lit;
        let only_byte = if all_lit && ascii_first.is_power_of_two() {
            u8::try_from(ascii_first.trailing_zeros()).ok()
        } else {
            None
        };
        Self {
            can_end: a.can_end || b.can_end,
            only_byte,
            all_lit,
            ascii_first,
            next_is_lit: false,
        }
    }
}

/// Verify boundary safety for every op from right to left and populate `delim` / `min_tail_spaces`.
#[allow(clippy::too_many_lines)]
fn finalize_pos_ops(
    ops: &mut [PosOp],
    mut after: NextBound,
    mut min_spaces: usize,
) -> Option<(NextBound, usize)> {
    for op in ops.iter_mut().rev() {
        match op {
            PosOp::Lit(lit) => {
                let &first_b = lit.first()?;
                min_spaces += memchr::memchr_iter(b' ', lit).count();
                after = if first_b.is_ascii() {
                    NextBound {
                        can_end: false,
                        only_byte: Some(first_b),
                        all_lit: true,
                        ascii_first: 1u128 << first_b,
                        next_is_lit: true,
                    }
                } else {
                    NextBound::UNKNOWN
                };
            }
            PosOp::OptLit(lit) => {
                let &first_b = lit.first()?;
                let with = if first_b.is_ascii() {
                    NextBound {
                        can_end: false,
                        only_byte: Some(first_b),
                        all_lit: true,
                        ascii_first: 1u128 << first_b,
                        next_is_lit: true,
                    }
                } else {
                    NextBound::UNKNOWN
                };
                after = NextBound::union(with, after);
            }
            PosOp::RestAny { .. } => {
                if !after.can_end || after.ascii_first != 0 || !after.all_lit {
                    return None;
                }
                after = NextBound::UNKNOWN;
            }
            PosOp::Alt { first, second, .. } => {
                let (b1, s1) = finalize_pos_ops(first, after, min_spaces)?;
                let (b2, s2) = finalize_pos_ops(second, after, min_spaces)?;
                min_spaces = s1.min(s2);
                after = NextBound::union(b1, b2);
            }
            PosOp::Match {
                atom,
                delim,
                next_is_lit,
                min_tail_spaces,
                ..
            } => {
                *next_is_lit = after.next_is_lit;
                *min_tail_spaces = 0;
                *delim = None;
                match *atom {
                    PosAtom::Word => {
                        if !after.all_lit || (after.ascii_first & POS_WORD_MASK) != 0 {
                            return None;
                        }
                    }
                    PosAtom::Integer => {
                        if !after.all_lit || (after.ascii_first & POS_DIGIT_MASK) != 0 {
                            return None;
                        }
                    }
                    PosAtom::Number => {
                        if !after.all_lit || (after.ascii_first & POS_NUM_CONT_MASK) != 0 {
                            return None;
                        }
                    }
                    PosAtom::DigitsDotDigits => {
                        if !after.all_lit
                            || (after.ascii_first & (POS_DIGIT_MASK | (1u128 << b'.'))) != 0
                        {
                            return None;
                        }
                    }
                    PosAtom::Ipv4 => {
                        if !after.all_lit
                            || (after.ascii_first & POS_IPV4_MASK) != 0
                            || (after.ascii_first != 0 && after.only_byte.is_none())
                        {
                            return None;
                        }
                        *delim = after.only_byte;
                    }
                    PosAtom::Ip => {
                        if !after.all_lit
                            || (after.ascii_first & POS_IP_MASK) != 0
                            || (after.ascii_first != 0 && after.only_byte.is_none())
                        {
                            return None;
                        }
                        *delim = after.only_byte;
                    }
                    PosAtom::Hostname => {
                        if !after.all_lit
                            || (after.ascii_first & POS_HOST_MASK) != 0
                            || (after.ascii_first != 0 && after.only_byte.is_none())
                        {
                            return None;
                        }
                        *delim = after.only_byte;
                    }
                    PosAtom::IpOrHost => {
                        if !after.all_lit
                            || (after.ascii_first & POS_IP_OR_HOST_MASK) != 0
                            || (after.ascii_first != 0 && after.only_byte.is_none())
                        {
                            return None;
                        }
                        *delim = after.only_byte;
                    }
                    PosAtom::Date(PosDate::IsoSpaceSec | PosDate::SlashSpaceSec) => {}
                    PosAtom::Date(PosDate::Clf) => {
                        if !after.all_lit
                            || (after.ascii_first & (POS_DIGIT_MASK | (1u128 << b':'))) != 0
                        {
                            return None;
                        }
                    }
                    PosAtom::NotSpace => {
                        if after.can_end && after.ascii_first == 0 && after.all_lit {
                            *delim = None;
                        } else if after.only_byte.is_some_and(is_ascii_grok_space) {
                            *delim = after.only_byte;
                        } else if after.all_lit {
                            let non_space = after.ascii_first & !POS_SPACE_MASK;
                            if non_space.count_ones() != 1 {
                                return None;
                            }
                            *delim = u8::try_from(non_space.trailing_zeros()).ok();
                        } else {
                            return None;
                        }
                    }
                    PosAtom::NotByte { byte, .. } => {
                        if after.next_is_lit && after.only_byte == Some(byte) {
                            *delim = Some(byte);
                        } else if after.next_is_lit && after.only_byte.is_some() {
                            *delim = after.only_byte;
                            if after.only_byte == Some(b' ') {
                                *min_tail_spaces = min_spaces;
                            }
                        } else if after.can_end && after.ascii_first == 0 && after.all_lit {
                            *delim = None;
                        } else {
                            return None;
                        }
                    }
                    PosAtom::Data { .. } => {
                        if after.can_end && after.ascii_first == 0 && after.all_lit {
                            *delim = None;
                        } else if after.next_is_lit && after.only_byte.is_some() {
                            *delim = after.only_byte;
                        } else {
                            return None;
                        }
                    }
                }
                after = NextBound::UNKNOWN;
            }
        }
    }
    Some((after, min_spaces))
}

#[derive(Clone, Copy)]
struct PosCont<'a> {
    frames: [&'a [PosOp]; 4],
    len: usize,
}

impl<'a> PosCont<'a> {
    const EMPTY: Self = Self {
        frames: [&[]; 4],
        len: 0,
    };

    #[inline]
    fn push(mut self, slice: &'a [PosOp]) -> Option<Self> {
        if slice.is_empty() {
            return Some(self);
        }
        if self.len >= self.frames.len() {
            return None;
        }
        self.frames[self.len] = slice;
        self.len += 1;
        Some(self)
    }

    #[inline]
    fn pop(mut self) -> Option<(&'a [PosOp], Self)> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some((self.frames[self.len], self))
    }
}

struct PosExecCtx<'a> {
    src: &'a [u8],
    bindings: &'a [PosBinding],
    body_no_bs: bool,
}

struct PosMut<'a> {
    spans: &'a mut [PosSpan],
    unescape_buf: &'a mut Vec<u8>,
    present_mask: u64,
}

impl PosMut<'_> {
    #[inline]
    fn restore(&mut self, saved_mask: u64, saved_unesc: usize) {
        let mut diff = self.present_mask & !saved_mask;
        while diff != 0 {
            let idx = diff.trailing_zeros() as usize;
            self.spans[idx].present = false;
            diff &= diff - 1;
        }
        self.present_mask = saved_mask;
        self.unescape_buf.truncate(saved_unesc);
    }
}

impl CompiledPositional {
    fn execute(
        &self,
        src: &[u8],
        body_no_bs: bool,
        spans: &mut Vec<PosSpan>,
        unescape_buf: &mut Vec<u8>,
    ) -> Option<u64> {
        let saved_unesc = unescape_buf.len();
        spans.clear();
        spans.resize(self.bindings.len(), PosSpan::default());
        let ctx = PosExecCtx {
            src,
            bindings: &self.bindings,
            body_no_bs,
        };
        let mut st = PosMut {
            spans: spans.as_mut_slice(),
            unescape_buf,
            present_mask: 0,
        };
        if !match_pos_ops(&ctx, &self.ops, 0, PosCont::EMPTY, &mut st) {
            st.unescape_buf.truncate(saved_unesc);
            return None;
        }
        Some(st.present_mask)
    }
}

#[allow(clippy::too_many_lines)]
fn match_pos_ops<'a>(
    ctx: &PosExecCtx<'_>,
    mut ops: &'a [PosOp],
    mut pos: usize,
    mut cont: PosCont<'a>,
    st: &mut PosMut<'_>,
) -> bool {
    loop {
        let Some((head, rest)) = ops.split_first() else {
            let Some((next_ops, next_cont)) = cont.pop() else {
                return pos == ctx.src.len();
            };
            ops = next_ops;
            cont = next_cont;
            continue;
        };

        match head {
            PosOp::Lit(lit) => {
                if lit.len() == 1 {
                    if ctx.src.get(pos) != Some(&lit[0]) {
                        return false;
                    }
                    pos += 1;
                } else {
                    if !ctx.src[pos..].starts_with(lit) {
                        return false;
                    }
                    pos += lit.len();
                }
                ops = rest;
            }
            PosOp::OptLit(lit) => {
                if ctx.src[pos..].starts_with(lit) {
                    let saved_unesc = st.unescape_buf.len();
                    let saved_mask = st.present_mask;
                    if match_pos_ops(ctx, rest, pos + lit.len(), cont, st) {
                        return true;
                    }
                    st.restore(saved_mask, saved_unesc);
                }
                ops = rest;
            }
            PosOp::RestAny { binding } => {
                if let Some(b_idx) = *binding
                    && !bind_pos_span(ctx, b_idx, pos, ctx.src.len(), None, false, st)
                {
                    return false;
                }
                return true;
            }
            PosOp::Alt { first, second } => {
                let Some(next_cont) = cont.push(rest) else {
                    return false;
                };
                let saved_unesc = st.unescape_buf.len();
                let saved_mask = st.present_mask;
                if match_pos_ops(ctx, first, pos, next_cont, st) {
                    return true;
                }
                st.restore(saved_mask, saved_unesc);
                if match_pos_ops(ctx, second, pos, next_cont, st) {
                    return true;
                }
                st.restore(saved_mask, saved_unesc);
                return false;
            }
            PosOp::Match {
                atom,
                binding,
                delim,
                next_is_lit,
                min_tail_spaces,
            } => match *atom {
                PosAtom::Word => {
                    let mut end = pos;
                    while end < ctx.src.len()
                        && (ctx.src[end].is_ascii_alphanumeric() || ctx.src[end] == b'_')
                    {
                        end += 1;
                    }
                    if end == pos {
                        return false;
                    }
                    if let Some(b_idx) = *binding
                        && !bind_pos_span(ctx, b_idx, pos, end, None, true, st)
                    {
                        return false;
                    }
                    pos = end;
                    ops = rest;
                }
                PosAtom::Integer => {
                    let Some((end, parsed)) = match_pos_integer(ctx.src, pos) else {
                        return false;
                    };
                    if let Some(b_idx) = *binding {
                        let pre =
                            if matches!(ctx.bindings[usize::from(b_idx)].kind, PosValKind::Integer)
                            {
                                let Some(i) = parsed else {
                                    return false;
                                };
                                Some(PosVal::Int(i))
                            } else {
                                None
                            };
                        if !bind_pos_span(ctx, b_idx, pos, end, pre, true, st) {
                            return false;
                        }
                    }
                    pos = end;
                    ops = rest;
                }
                PosAtom::Number => {
                    let Some(end) = match_number_end(ctx.src, pos) else {
                        return false;
                    };
                    let parsed = std::str::from_utf8(&ctx.src[pos..end])
                        .ok()
                        .and_then(|s| s.parse::<f64>().ok())
                        .filter(|f| f.is_finite());
                    if let Some(b_idx) = *binding {
                        let pre = if matches!(
                            ctx.bindings[usize::from(b_idx)].kind,
                            PosValKind::Number
                        ) {
                            let Some(f) = parsed else {
                                return false;
                            };
                            Some(PosVal::Float(f))
                        } else {
                            None
                        };
                        if !bind_pos_span(ctx, b_idx, pos, end, pre, true, st) {
                            return false;
                        }
                    }
                    pos = end;
                    ops = rest;
                }
                PosAtom::DigitsDotDigits => {
                    let mut end = pos;
                    while end < ctx.src.len() && ctx.src[end].is_ascii_digit() {
                        end += 1;
                    }
                    if end == pos || ctx.src.get(end) != Some(&b'.') {
                        return false;
                    }
                    end += 1;
                    let frac_start = end;
                    while end < ctx.src.len() && ctx.src[end].is_ascii_digit() {
                        end += 1;
                    }
                    if end == frac_start {
                        return false;
                    }
                    if let Some(b_idx) = *binding
                        && !bind_pos_span(ctx, b_idx, pos, end, None, true, st)
                    {
                        return false;
                    }
                    pos = end;
                    ops = rest;
                }
                PosAtom::Ipv4 | PosAtom::Ip | PosAtom::Hostname | PosAtom::IpOrHost => {
                    let end =
                        if matches!(*atom, PosAtom::IpOrHost) && ctx.src.get(pos) == Some(&b'[') {
                            let Some(rel) = memchr::memchr(b']', &ctx.src[pos + 1..]) else {
                                return false;
                            };
                            if rel == 0 {
                                return false;
                            }
                            pos + 1 + rel + 1
                        } else if let Some(d) = *delim {
                            memchr::memchr(d, &ctx.src[pos..]).map_or(ctx.src.len(), |r| pos + r)
                        } else {
                            ctx.src.len()
                        };
                    let tok = &ctx.src[pos..end];
                    let ok = match *atom {
                        PosAtom::Ipv4 => is_exact_ipv4(tok),
                        PosAtom::Ip => is_exact_ipv4(tok) || is_exact_ipv6(tok),
                        PosAtom::Hostname => is_exact_hostname(tok),
                        PosAtom::IpOrHost => {
                            is_exact_hostname(tok)
                                || (tok.len() >= 3
                                    && tok[0] == b'['
                                    && tok[tok.len() - 1] == b']'
                                    && memchr::memchr(b']', &tok[1..tok.len() - 1]).is_none())
                                || is_exact_ipv6(tok)
                        }
                        _ => false,
                    };
                    if !ok {
                        return false;
                    }
                    let guaranteed_plain =
                        !matches!(*atom, PosAtom::IpOrHost) || tok.first() != Some(&b'[');
                    if let Some(b_idx) = *binding
                        && !bind_pos_span(ctx, b_idx, pos, end, None, guaranteed_plain, st)
                    {
                        return false;
                    }
                    pos = end;
                    ops = rest;
                }
                PosAtom::Date(pd) => {
                    let date = match pd {
                        PosDate::IsoSpaceSec => {
                            parse_pos_iso_sec(&ctx.src[pos..], b'-').map(|ms| (19usize, ms))
                        }
                        PosDate::SlashSpaceSec => {
                            parse_pos_iso_sec(&ctx.src[pos..], b'/').map(|ms| (19usize, ms))
                        }
                        PosDate::Clf => parse_pos_clf_date(&ctx.src[pos..]),
                    };
                    let Some((len, ms)) = date else {
                        return false;
                    };
                    let end = pos + len;
                    if let Some(b_idx) = *binding
                        && !bind_pos_span(ctx, b_idx, pos, end, Some(PosVal::Int(ms)), true, st)
                    {
                        return false;
                    }
                    pos = end;
                    ops = rest;
                }
                PosAtom::NotSpace => {
                    let max_end = find_grok_space(ctx.src, pos, ctx.body_no_bs);
                    if max_end == pos {
                        return false;
                    }
                    if delim.is_none_or(is_ascii_grok_space) {
                        if let Some(b_idx) = *binding
                            && !bind_pos_span(ctx, b_idx, pos, max_end, None, false, st)
                        {
                            return false;
                        }
                        pos = max_end;
                        ops = rest;
                    } else {
                        let Some(stop_b) = *delim else {
                            return false;
                        };
                        let saved_unesc = st.unescape_buf.len();
                        let saved_mask = st.present_mask;
                        if !*next_is_lit {
                            let ok = match *binding {
                                Some(b_idx) => {
                                    bind_pos_span(ctx, b_idx, pos, max_end, None, false, st)
                                }
                                None => true,
                            };
                            if ok && match_pos_ops(ctx, rest, max_end, cont, st) {
                                return true;
                            }
                            st.restore(saved_mask, saved_unesc);
                        }
                        let mut cur = max_end;
                        while cur > pos + 1 {
                            let Some(rel) = memchr::memrchr(stop_b, &ctx.src[pos + 1..cur]) else {
                                break;
                            };
                            let cand = pos + 1 + rel;
                            let ok = match *binding {
                                Some(b_idx) => {
                                    bind_pos_span(ctx, b_idx, pos, cand, None, false, st)
                                }
                                None => true,
                            };
                            if ok && match_pos_ops(ctx, rest, cand, cont, st) {
                                return true;
                            }
                            st.restore(saved_mask, saved_unesc);
                            cur = cand;
                        }
                        return false;
                    }
                }
                PosAtom::NotByte { byte, non_empty } => {
                    let limit =
                        memchr::memchr(byte, &ctx.src[pos..]).map_or(ctx.src.len(), |r| pos + r);
                    let guaranteed_plain = ctx.body_no_bs && byte == b'"';
                    if delim.is_none() || *delim == Some(byte) {
                        if non_empty && limit == pos {
                            return false;
                        }
                        if let Some(b_idx) = *binding
                            && !bind_pos_span(ctx, b_idx, pos, limit, None, guaranteed_plain, st)
                        {
                            return false;
                        }
                        pos = limit;
                        ops = rest;
                    } else {
                        let Some(delim_b) = *delim else {
                            return false;
                        };
                        let start_cand =
                            if delim_b == b' ' && limit == ctx.src.len() && *min_tail_spaces > 0 {
                                let mut cur = limit;
                                let mut steps = *min_tail_spaces;
                                while steps > 0 {
                                    let Some(rel) = memchr::memrchr(b' ', &ctx.src[pos..cur])
                                    else {
                                        return false;
                                    };
                                    cur = pos + rel;
                                    steps -= 1;
                                }
                                Some(cur)
                            } else {
                                memchr::memrchr(delim_b, &ctx.src[pos..limit]).map(|r| pos + r)
                            };
                        let Some(mut cand) = start_cand else {
                            return false;
                        };
                        let saved_unesc = st.unescape_buf.len();
                        let saved_mask = st.present_mask;
                        loop {
                            if !non_empty || cand > pos {
                                let ok = match *binding {
                                    Some(b_idx) => bind_pos_span(
                                        ctx,
                                        b_idx,
                                        pos,
                                        cand,
                                        None,
                                        guaranteed_plain,
                                        st,
                                    ),
                                    None => true,
                                };
                                if ok && match_pos_ops(ctx, rest, cand, cont, st) {
                                    return true;
                                }
                                st.restore(saved_mask, saved_unesc);
                            }
                            if cand <= pos {
                                break;
                            }
                            let Some(rel) = memchr::memrchr(delim_b, &ctx.src[pos..cand]) else {
                                break;
                            };
                            cand = pos + rel;
                        }
                        return false;
                    }
                }
                PosAtom::Data { non_empty } => {
                    if let Some(delim_b) = *delim {
                        let mut search_from = pos + usize::from(non_empty);
                        let saved_unesc = st.unescape_buf.len();
                        let saved_mask = st.present_mask;
                        while search_from < ctx.src.len() {
                            let Some(rel) = memchr::memchr(delim_b, &ctx.src[search_from..]) else {
                                break;
                            };
                            let cand = search_from + rel;
                            let ok = match *binding {
                                Some(b_idx) => {
                                    bind_pos_span(ctx, b_idx, pos, cand, None, false, st)
                                }
                                None => true,
                            };
                            if ok && match_pos_ops(ctx, rest, cand, cont, st) {
                                return true;
                            }
                            st.restore(saved_mask, saved_unesc);
                            search_from = cand + 1;
                        }
                        return false;
                    }
                    let end = ctx.src.len();
                    if non_empty && end == pos {
                        return false;
                    }
                    if let Some(b_idx) = *binding
                        && !bind_pos_span(ctx, b_idx, pos, end, None, false, st)
                    {
                        return false;
                    }
                    pos = end;
                    ops = rest;
                }
            },
        }
    }
}

#[inline]
fn find_grok_space(src: &[u8], pos: usize, only_space_ws: bool) -> usize {
    if only_space_ws {
        memchr::memchr(b' ', &src[pos..]).map_or(src.len(), |r| pos + r)
    } else {
        let mut i = pos;
        while i < src.len() && !is_ascii_grok_space(src[i]) {
            i += 1;
        }
        i
    }
}

#[inline]
fn match_pos_integer(src: &[u8], pos: usize) -> Option<(usize, Option<i64>)> {
    let mut i = pos;
    let neg = match src.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let digit_start = i;
    let mut acc = 0u64;
    while i < src.len() {
        let d = src[i].wrapping_sub(b'0');
        if d >= 10 {
            break;
        }
        acc = acc.wrapping_mul(10).wrapping_add(u64::from(d));
        i += 1;
    }
    let digits = i - digit_start;
    if digits == 0 {
        return None;
    }
    let val = if digits <= 18 {
        i64::try_from(acc).ok().map(|s| if neg { -s } else { s })
    } else {
        std::str::from_utf8(&src[pos..i])
            .ok()
            .and_then(parse_int_value)
    };
    Some((i, val))
}

fn match_number_end(src: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos;
    if matches!(src.get(i), Some(b'+' | b'-')) {
        i += 1;
    }
    let int_start = i;
    while i < src.len() && src[i].is_ascii_digit() {
        i += 1;
    }
    if i > int_start {
        if src.get(i) == Some(&b'.') && src.get(i + 1).is_some_and(u8::is_ascii_digit) {
            i += 2;
            while i < src.len() && src[i].is_ascii_digit() {
                i += 1;
            }
        }
    } else if src.get(i) == Some(&b'.') && src.get(i + 1).is_some_and(u8::is_ascii_digit) {
        i += 2;
        while i < src.len() && src[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return None;
    }
    if matches!(src.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        if matches!(src.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        let exp_start = j;
        while j < src.len() && src[j].is_ascii_digit() {
            j += 1;
        }
        if j > exp_start {
            i = j;
        }
    }
    Some(i)
}

#[inline]
fn is_exact_ipv4(s: &[u8]) -> bool {
    let mut dots = 0u8;
    let mut digits = 0u8;
    let mut val = 0u16;
    for &b in s {
        if b == b'.' {
            if digits == 0 || val > 255 || dots == 3 {
                return false;
            }
            dots += 1;
            digits = 0;
            val = 0;
        } else if b.is_ascii_digit() {
            if digits == 3 {
                return false;
            }
            digits += 1;
            val = val * 10 + u16::from(b - b'0');
        } else {
            return false;
        }
    }
    dots == 3 && digits > 0 && val <= 255
}

#[inline]
fn is_hex_group(s: &[u8]) -> bool {
    (1..=4).contains(&s.len()) && s.iter().all(u8::is_ascii_hexdigit)
}

fn count_hex_groups(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return Some(0);
    }
    let mut count = 0usize;
    for part in s.split(|&b| b == b':') {
        if !is_hex_group(part) {
            return None;
        }
        count += 1;
    }
    Some(count)
}

fn is_exact_ipv6(s: &[u8]) -> bool {
    if s == b"::" {
        return true;
    }
    let mut dcolon = None;
    for i in 0..s.len().saturating_sub(1) {
        if s[i] == b':' && s[i + 1] == b':' {
            if dcolon.is_some() {
                return false;
            }
            dcolon = Some(i);
        }
    }
    let Some(dc) = dcolon else {
        return count_hex_groups(s) == Some(8);
    };
    let left = &s[..dc];
    let right = &s[dc + 2..];
    if left.ends_with(b":") || right.starts_with(b":") {
        return false;
    }
    if left.is_empty() && right.contains(&b'.') {
        if is_exact_ipv4(right) {
            return true;
        }
        if right.len() > 5
            && right[4] == b':'
            && right[..4].iter().all(|&b| matches!(b, b'f' | b'F'))
        {
            return is_exact_ipv4(&right[5..]);
        }
        return false;
    }
    let Some(l) = count_hex_groups(left) else {
        return false;
    };
    let Some(r) = count_hex_groups(right) else {
        return false;
    };
    l + r <= 7
}

#[inline]
fn is_exact_hostname(s: &[u8]) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut label_len = 0usize;
    let mut last_alnum = false;
    for &b in s {
        if b == b'.' {
            if label_len == 0 || !last_alnum {
                return false;
            }
            label_len = 0;
            last_alnum = false;
        } else if b.is_ascii_alphanumeric() {
            label_len += 1;
            last_alnum = true;
        } else if (b == b'-' || b == b'_') && label_len > 0 {
            label_len += 1;
            last_alnum = false;
        } else {
            return false;
        }
    }
    label_len > 0 && last_alnum
}

#[inline]
fn parse_2digits(b: &[u8]) -> Option<u32> {
    let (d0, d1) = (b[0].wrapping_sub(b'0'), b[1].wrapping_sub(b'0'));
    if d0 < 10 && d1 < 10 {
        Some(u32::from(d0) * 10 + u32::from(d1))
    } else {
        None
    }
}

#[inline]
fn parse_4digits(b: &[u8]) -> Option<i32> {
    let hi = parse_2digits(&b[0..2])?;
    let lo = parse_2digits(&b[2..4])?;
    Some((hi * 100 + lo).cast_signed())
}

#[inline]
fn parse_month_3bytes(b: &[u8]) -> Option<u32> {
    let k = [
        b[0].to_ascii_lowercase(),
        b[1].to_ascii_lowercase(),
        b[2].to_ascii_lowercase(),
    ];
    match &k {
        b"jan" => Some(1),
        b"feb" => Some(2),
        b"mar" => Some(3),
        b"apr" => Some(4),
        b"may" => Some(5),
        b"jun" => Some(6),
        b"jul" => Some(7),
        b"aug" => Some(8),
        b"sep" => Some(9),
        b"oct" => Some(10),
        b"nov" => Some(11),
        b"dec" => Some(12),
        _ => None,
    }
}

#[inline]
fn parse_pos_iso_sec(src: &[u8], sep: u8) -> Option<i64> {
    if src.len() < 19
        || src[4] != sep
        || src[7] != sep
        || src[10] != b' '
        || src[13] != b':'
        || src[16] != b':'
    {
        return None;
    }
    let year = parse_4digits(&src[0..4])?;
    let month = parse_2digits(&src[5..7])?;
    let day = parse_2digits(&src[8..10])?;
    let mut hour = parse_2digits(&src[11..13])?;
    let minute = parse_2digits(&src[14..16])?;
    let second = parse_2digits(&src[17..19])?;
    if hour == 24 {
        hour = 0;
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let secs = days_from_civil(year, month, day) * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);
    Some(secs * 1_000)
}

#[inline]
fn parse_pos_clf_date(src: &[u8]) -> Option<(usize, i64)> {
    if src.len() < 22
        || src[2] != b'/'
        || src[6] != b'/'
        || src[11] != b':'
        || src[14] != b':'
        || src[17] != b':'
        || src[20] != b' '
    {
        return None;
    }
    let day = parse_2digits(&src[0..2])?;
    let month = parse_month_3bytes(&src[3..6])?;
    let year = parse_4digits(&src[7..11])?;
    let mut hour = parse_2digits(&src[12..14])?;
    let minute = parse_2digits(&src[15..17])?;
    let second = parse_2digits(&src[18..20])?;
    if hour == 24 {
        hour = 0;
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let (tz_len, tz_off) = match src[21] {
        b'Z' => (1usize, 0i32),
        b'+' | b'-' => {
            let sign = if src[21] == b'+' { 1i32 } else { -1i32 };
            if src.len() < 24 {
                return None;
            }
            let tz_hours = parse_2digits(&src[22..24])?;
            let (tz_len, tz_mins) = if src.len() >= 27
                && src[24] == b':'
                && let Some(m) = parse_2digits(&src[25..27])
            {
                (6usize, m)
            } else if src.len() >= 26
                && let Some(m) = parse_2digits(&src[24..26])
            {
                (5usize, m)
            } else {
                (3usize, 0u32)
            };
            (
                tz_len,
                sign * (tz_hours.cast_signed() * 3_600 + tz_mins.cast_signed() * 60),
            )
        }
        _ => return None,
    };
    let secs = days_from_civil(year, month, day) * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second)
        - i64::from(tz_off);
    Some((21 + tz_len, secs * 1_000))
}

#[inline]
fn has_querystring_key(raw: &[u8]) -> bool {
    let trimmed = raw.strip_prefix(b"?").unwrap_or(raw);
    trimmed
        .split(|&b| b == b'&')
        .any(|pair| !pair.is_empty() && pair.first() != Some(&b'='))
}

#[inline]
fn is_plain_pos_bytes(raw: &[u8]) -> bool {
    raw.iter()
        .all(|&b| b.wrapping_sub(0x20) < 0x60 && b != b'"' && b != b'\\')
}

#[allow(clippy::too_many_lines)]
fn bind_pos_span(
    ctx: &PosExecCtx<'_>,
    binding_idx: u16,
    start: usize,
    end: usize,
    pre_val: Option<PosVal>,
    guaranteed_plain: bool,
    st: &mut PosMut<'_>,
) -> bool {
    let binding = &ctx.bindings[usize::from(binding_idx)];
    let raw = &ctx.src[start..end];
    let mut val = match (binding.kind, pre_val) {
        (PosValKind::Str, _) => PosVal::Str,
        (PosValKind::Integer | PosValKind::Date | PosValKind::Number, Some(v)) => v,
        (PosValKind::Integer, None) => {
            let Some(i) = std::str::from_utf8(raw).ok().and_then(parse_int_value) else {
                return false;
            };
            PosVal::Int(i)
        }
        (PosValKind::Number, None) => {
            let Some(f) = std::str::from_utf8(raw).ok().and_then(parse_float_value) else {
                return false;
            };
            PosVal::Float(f)
        }
        (PosValKind::Date, None) => return false,
    };

    let mut span_start = start;
    let mut span_len = end - start;
    let mut present = true;

    match &binding.filter {
        PosFilter::None => {}
        PosFilter::NullIf(needle) => {
            if raw == needle.as_bytes() {
                present = false;
            }
        }
        PosFilter::Scale(factor) => match val {
            PosVal::Int(i) => {
                #[allow(clippy::cast_precision_loss)]
                let res = (i as f64) * factor;
                #[allow(clippy::cast_precision_loss)]
                let max_i64_f64 = i64::MAX as f64;
                if factor.fract() == 0.0 && res.is_finite() && res.abs() < max_i64_f64 {
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        val = PosVal::Int(res.round() as i64);
                    }
                } else if res.is_finite() {
                    val = PosVal::Float(res);
                } else {
                    present = false;
                }
            }
            PosVal::Float(f) => {
                let res = f * factor;
                if res.is_finite() {
                    val = PosVal::Float(res);
                } else {
                    present = false;
                }
            }
            _ => {
                if let Some(f) = std::str::from_utf8(raw).ok().and_then(parse_float_value)
                    && (f * factor).is_finite()
                {
                    val = PosVal::Float(f * factor);
                } else {
                    present = false;
                }
            }
        },
        PosFilter::Querystring => {
            if has_querystring_key(raw) {
                val = PosVal::QueryString;
            } else {
                present = false;
            }
        }
        PosFilter::Lowercase => {
            if matches!(val, PosVal::Str) {
                let s = std::str::from_utf8(raw).unwrap_or("");
                let lower = s.to_lowercase();
                span_start = st.unescape_buf.len();
                st.unescape_buf.extend_from_slice(lower.as_bytes());
                span_len = lower.len();
                val = PosVal::UnescapedStr;
            }
        }
        PosFilter::Uppercase => {
            if matches!(val, PosVal::Str) {
                let s = std::str::from_utf8(raw).unwrap_or("");
                let upper = s.to_uppercase();
                span_start = st.unescape_buf.len();
                st.unescape_buf.extend_from_slice(upper.as_bytes());
                span_len = upper.len();
                val = PosVal::UnescapedStr;
            }
        }
        PosFilter::Integer => {
            if let Some(i) = std::str::from_utf8(raw).ok().and_then(parse_int_value) {
                val = PosVal::Int(i);
            } else {
                present = false;
            }
        }
        PosFilter::Number => {
            if let Some(f) = std::str::from_utf8(raw).ok().and_then(parse_float_value) {
                val = PosVal::Float(f);
            } else {
                present = false;
            }
        }
        PosFilter::Boolean => {
            if raw.eq_ignore_ascii_case(b"true") || raw == b"1" {
                val = PosVal::Bool(true);
            } else if raw.eq_ignore_ascii_case(b"false") || raw == b"0" {
                val = PosVal::Bool(false);
            } else {
                present = false;
            }
        }
    }

    if present && matches!(val, PosVal::Str | PosVal::UnescapedStr) && span_len == 0 {
        present = false;
    }

    let plain_val = match val {
        PosVal::Int(_) | PosVal::Float(_) | PosVal::Bool(_) => true,
        PosVal::QueryString => false,
        PosVal::Str => {
            guaranteed_plain
                || (ctx.body_no_bs && memchr::memchr(b'"', raw).is_none())
                || (!ctx.body_no_bs && is_plain_pos_bytes(raw))
        }
        PosVal::UnescapedStr => {
            is_plain_pos_bytes(&st.unescape_buf[span_start..span_start + span_len])
        }
    };

    let Ok(start_u32) = u32::try_from(span_start) else {
        return false;
    };
    let Ok(len_u32) = u32::try_from(span_len) else {
        return false;
    };
    let idx = usize::from(binding_idx);
    let bit = 1u64 << idx;
    if present {
        st.present_mask |= bit;
    } else {
        st.present_mask &= !bit;
    }
    st.spans[idx] = PosSpan {
        present,
        start: start_u32,
        len: len_u32,
        val,
        plain_val,
    };
    true
}

fn expand_logstash_pattern(
    pattern: &str,
    ctx: &mut CompileCtx<'_>,
    stack: &mut HashSet<String>,
    depth: usize,
) -> Result<String, GrokError> {
    if depth > MAX_EXPANSION_DEPTH {
        return Err(GrokError::CyclicRule {
            rule: ctx.rule_name.to_owned(),
        });
    }
    let tokens = tokenize_grok_pattern(pattern, ctx.rule_name)?;
    let mut out = String::with_capacity(pattern.len() * 2);

    for tok in tokens {
        match tok {
            GrokToken::Raw(raw) => {
                collect_anchor_literals(&raw, &mut ctx.literals);
                let lowered = lower_raw_regex(&raw, None, None, ctx)?;
                out.push_str(&lowered);
            }
            GrokToken::Matcher(inv) => {
                let pat_body = ctx
                    .table
                    .get(&inv.name)
                    .ok_or_else(|| GrokError::UnknownMatcher {
                        rule: ctx.rule_name.to_owned(),
                        matcher: inv.name.clone(),
                    })?
                    .clone();
                if !stack.insert(inv.name.clone()) {
                    return Err(GrokError::CyclicRule {
                        rule: inv.name.clone(),
                    });
                }
                let kind = match inv.filter.as_deref() {
                    Some("int" | "integer") => MatcherKind::Integer,
                    Some("float" | "number") => MatcherKind::Number,
                    Some("boolean" | "bool") => MatcherKind::Boolean {
                        true_pat: None,
                        false_pat: None,
                    },
                    Some("string") | None => MatcherKind::Str,
                    Some(other) => {
                        return Err(GrokError::InvalidFilter {
                            rule: ctx.rule_name.to_owned(),
                            filter: other.to_owned(),
                            message: "unsupported Logstash type coercion".to_owned(),
                        });
                    }
                };
                let wants_capture = inv.dest.as_deref().is_some_and(|d| !d.is_empty());
                let group_idx = if wants_capture {
                    let g = ctx.next_group;
                    ctx.next_group += 1;
                    Some(g)
                } else {
                    None
                };
                let inner = expand_logstash_pattern(&pat_body, ctx, stack, depth + 1)?;
                stack.remove(&inv.name);
                if let Some(g) = group_idx {
                    ctx.bindings.push(CaptureBinding {
                        group_idx: g,
                        dest: inv.dest,
                        kind,
                        filter: None,
                    });
                    out.push('(');
                    out.push_str(&inner);
                    out.push(')');
                } else {
                    out.push_str("(?:");
                    out.push_str(&inner);
                    out.push(')');
                }
            }
        }
    }
    Ok(out)
}

fn logstash_builtin_patterns() -> HashMap<String, String> {
    let entries: &[(&str, &str)] = &[
        ("USERNAME", r"[a-zA-Z0-9._-]+"),
        ("USER", "%{USERNAME}"),
        ("EMAILLOCALPART", r"[a-zA-Z][a-zA-Z0-9_.+=\-:]+"),
        ("EMAILADDRESS", r"%{EMAILLOCALPART}@%{HOSTNAME}"),
        ("HTTPDUSER", r"%{EMAILADDRESS}|%{USER}"),
        ("INT", r"(?:[+-]?(?:[0-9]+))"),
        ("BASE10NUM", r"(?:[+-]?(?:[0-9]+(?:\.[0-9]+)?|\.[0-9]+))"),
        ("NUMBER", "(?:%{BASE10NUM})"),
        ("BASE16NUM", r"(?:0[xX])?[0-9a-fA-F]+"),
        ("POSINT", r"\b(?:[1-9][0-9]*)\b"),
        ("NONNEGINT", r"\b(?:[0-9]+)\b"),
        ("WORD", r"\b\w+\b"),
        ("NOTSPACE", r"\S+"),
        ("SPACE", r"\s*"),
        ("DATA", "(?s:.*?)"),
        ("GREEDYDATA", "(?s:.*)"),
        ("QUOTEDSTRING", r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"#),
        ("QS", "%{QUOTEDSTRING}"),
        (
            "UUID",
            r"[A-Fa-f0-9]{8}-(?:[A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}",
        ),
        ("CISCOMAC", r"(?:[A-Fa-f0-9]{4}\.){2}[A-Fa-f0-9]{4}"),
        ("WINDOWSMAC", r"(?:[A-Fa-f0-9]{2}-){5}[A-Fa-f0-9]{2}"),
        ("COMMONMAC", r"(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}"),
        ("MAC", "(?:%{CISCOMAC}|%{WINDOWSMAC}|%{COMMONMAC})"),
        ("IPV4", IPV4_RE),
        ("IPV6", IPV6_RE),
        ("IP", "(?:%{IPV6}|%{IPV4})"),
        ("HOSTNAME", HOSTNAME_RE),
        ("IPORHOST", "(?:%{IP}|%{HOSTNAME})"),
        ("HOSTPORT", "%{IPORHOST}:%{POSINT}"),
        ("UNIXPATH", r"(?:/[\w_%!$@:.,+~-]+)+/?"),
        ("PATH", "%{UNIXPATH}"),
        ("URIPROTO", r"[A-Za-z][A-Za-z0-9+\-.]+"),
        ("URIHOST", "%{IPORHOST}(?::%{POSINT:port})?"),
        ("URIPATH", r"(?:/[A-Za-z0-9$.+!*'(){},~:;=@#%_\-]*)+"),
        ("URIPARAM", r"\?[A-Za-z0-9$.+!*'|(){},~@#%&/=:;_?\-\[\]<>]*"),
        ("URIPATHPARAM", "%{URIPATH}(?:%{URIPARAM})?"),
        (
            "URI",
            "%{URIPROTO}://(?:%{USER}(?::[^@]*)?@)?(?:%{URIHOST})?(?:%{URIPATHPARAM})?",
        ),
        (
            "MONTH",
            r"\b(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\b",
        ),
        ("MONTHNUM", r"(?:0?[1-9]|1[0-2])"),
        ("MONTHNUM2", r"(?:0[1-9]|1[0-2])"),
        ("MONTHDAY", r"(?:(?:0[1-9])|(?:[12][0-9])|(?:3[01])|[1-9])"),
        (
            "DAY",
            r"(?:Mon(?:day)?|Tue(?:sday)?|Wed(?:nesday)?|Thu(?:rsday)?|Fri(?:day)?|Sat(?:urday)?|Sun(?:day)?)",
        ),
        ("YEAR", r"(?:\d\d){1,2}"),
        ("HOUR", r"(?:2[0123]|[01]?[0-9])"),
        ("MINUTE", r"(?:[0-5][0-9])"),
        ("SECOND", r"(?:(?:[0-5]?[0-9]|60)(?:[:.,][0-9]+)?)"),
        ("TIME", "%{HOUR}:%{MINUTE}:%{SECOND}"),
        ("ISO8601_TIMEZONE", r"(?:Z|[+-]%{HOUR}(?::?%{MINUTE}))"),
        ("ISO8601_SECOND", r"(?:%{SECOND}|60)"),
        (
            "TIMESTAMP_ISO8601",
            "%{YEAR}-%{MONTHNUM}-%{MONTHDAY}[T ]%{HOUR}:?%{MINUTE}(?::?%{SECOND})?%{ISO8601_TIMEZONE}?",
        ),
        ("SYSLOGTIMESTAMP", "%{MONTH} +%{MONTHDAY} %{TIME}"),
        ("HTTPDATE", "%{MONTHDAY}/%{MONTH}/%{YEAR}:%{TIME} %{INT}"),
        ("PROG", r"[\x21-\x5a\x5c\x5e-\x7e]+"),
        ("SYSLOGPROG", r"%{PROG:program}(?:\[%{POSINT:pid}\])?"),
        ("SYSLOGHOST", "%{IPORHOST}"),
        ("SYSLOGPRI", r"<%{NONNEGINT:syslog_pri}>"),
        (
            "SYSLOGBASE",
            "%{SYSLOGTIMESTAMP:timestamp} (?:%{SYSLOGHOST:logsource} )?%{SYSLOGPROG}:",
        ),
        (
            "LOGLEVEL",
            r"(?i-u:ALERT|TRACE|DEBUG|NOTICE|INFO|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|FATAL|SEVERE|EMERG(?:ENCY)?)",
        ),
        (
            "COMMONAPACHELOG",
            r#"%{IPORHOST:clientip} %{HTTPDUSER:ident} %{USER:auth} \[%{HTTPDATE:timestamp}\] "(?:%{WORD:verb} %{NOTSPACE:request}(?: HTTP/%{NUMBER:httpversion})?|%{DATA:rawrequest})" %{NUMBER:response} (?:%{NUMBER:bytes}|-)"#,
        ),
        (
            "COMBINEDAPACHELOG",
            r"%{COMMONAPACHELOG} %{QS:referrer} %{QS:agent}",
        ),
    ];
    entries
        .iter()
        .map(|&(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn datadog_nginx_access_and_error() {
        let support = r#"
_auth %{notSpace:http.auth:nullIf("-")}
_bytes_written %{integer:network.bytes_written}
_client_ip %{ipOrHost:network.client.ip}
_version HTTP\/%{regex("\\d+\\.\\d+"):http.version}
_url %{notSpace:http.url}
_ident %{notSpace:http.ident:nullIf("-")}
_user_agent %{regex("[^\\\"]*"):http.useragent}
_referer %{notSpace:http.referer}
_status_code %{integer:http.status_code}
_method %{word:http.method}
_date_access %{date("dd/MMM/yyyy:HH:mm:ss Z"):date_access}
_x_forwarded_for %{regex("[^\\\"]*"):http._x_forwarded_for:nullIf("-")}
"#;
        let match_rules = r#"
access.common %{_client_ip} %{_ident} %{_auth} \[%{_date_access}\] "(?>%{_method} |)%{_url}(?> %{_version}|)" %{_status_code} (?>%{_bytes_written}|-)
access.combined %{access.common} (%{number:duration:scale(1000000000)} )?"%{_referer}" "%{_user_agent}"( "%{_x_forwarded_for}")?.*
error.format %{date("yyyy/MM/dd HH:mm:ss"):date_access} \[%{word:level}\] %{data:error.message}(, %{data::keyvalue(": ",",")})?
"#;
        let parser = CompiledGrokParser::compile_datadog(support, match_rules).unwrap();

        let (rule, map) = parser
            .parse(r#"127.0.0.1 - frank [13/Jul/2016:10:55:36 +0000] "GET /apache_pb.gif HTTP/1.0" 200 2326"#)
            .unwrap();
        assert_eq!(rule, "access.common");
        assert_eq!(map["date_access"], Value::from(1_468_407_336_000_i64));
        assert_eq!(map["http"]["auth"], Value::from("frank"));
        assert_eq!(map["http"]["method"], Value::from("GET"));
        assert_eq!(map["http"]["status_code"], Value::from(200));
        assert_eq!(map["http"]["version"], Value::from("1.0"));
        assert_eq!(map["network"]["bytes_written"], Value::from(2326));
        assert_eq!(map["network"]["client"]["ip"], Value::from("127.0.0.1"));
        assert!(map["http"].get("ident").is_none());

        let (rule2, map2) = parser
            .parse(r#"2017/09/26 14:36:50 [error] 8409#8409: *317058 "/index.html" is not found, client: 217.92.148.44, server: localhost, request: "HEAD http://174.138.82.103:80/ HTTP/1.1", host: "174.138.82.103""#)
            .unwrap();
        assert_eq!(rule2, "error.format");
        assert_eq!(map2["level"], Value::from("error"));
        assert_eq!(map2["client"], Value::from("217.92.148.44"));
        assert_eq!(map2["server"], Value::from("localhost"));
        assert_eq!(map2["host"], Value::from("174.138.82.103"));
    }

    #[test]
    fn logstash_combined_apache() {
        let parser = CompiledGrokParser::compile_single_logstash("%{COMBINEDAPACHELOG}").unwrap();
        let (_, map) = parser
            .parse(r#"127.0.0.1 - frank [10/Oct/2000:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326 "http://www.example.com/start.html" "Mozilla/4.08""#)
            .unwrap();
        assert_eq!(map["clientip"], Value::from("127.0.0.1"));
        assert_eq!(map["verb"], Value::from("GET"));
        assert_eq!(map["request"], Value::from("/apache_pb.gif"));
        assert_eq!(map["response"], Value::from("200"));
        assert_eq!(map["bytes"], Value::from("2326"));
    }

    #[test]
    fn rejects_unsupported_backreference_and_lookbehind() {
        let err = CompiledGrokParser::compile_datadog("", r"r1 (foo)\1").unwrap_err();
        assert!(matches!(err, GrokError::UnsupportedConstruct { .. }));

        let err2 = CompiledGrokParser::compile_datadog("", r"r2 (?<!foo)bar").unwrap_err();
        assert!(matches!(err2, GrokError::UnsupportedConstruct { .. }));
    }

    #[test]
    fn supports_negative_lookahead_and_trailing_positive_lookahead() {
        let pg = r#"
_pg_body %{word:postgres.error_severity}:  (?:%{regex("(?!AUDIT: (?:SESSION|OBJECT),)[A-Z0-9]{5}"):postgres.state_code:nullIf("00000")}: )?%{data:postgres.message}
"#;
        let parser = CompiledGrokParser::compile_datadog(pg, "r %{_pg_body}").unwrap();
        let (_, m1) = parser
            .parse("LOG:  AUDIT: SESSION,1,1,READ,SELECT")
            .unwrap();
        assert!(m1["postgres"].get("state_code").is_none());
        assert_eq!(
            m1["postgres"]["message"],
            Value::from("AUDIT: SESSION,1,1,READ,SELECT")
        );

        let (_, m2) = parser.parse("ERROR:  42P01: relation missing").unwrap();
        assert_eq!(m2["postgres"]["state_code"], Value::from("42P01"));
        assert_eq!(m2["postgres"]["message"], Value::from("relation missing"));
    }

    #[test]
    fn yearless_dates_resolve_around_receive_time_both_ways() {
        let fmt = DateFormat::compile("MMM dd HH:mm:ss", None).unwrap();
        let recv_jan1_2027 = days_from_civil(2027, 1, 1) * 86_400_000 + 5_000;
        let recv_dec31_2026 =
            days_from_civil(2026, 12, 31) * 86_400_000 + (23 * 3600 + 59 * 60 + 50) * 1_000;
        let recv_mid_2027 = days_from_civil(2027, 6, 15) * 86_400_000 + 12 * 3_600_000;

        let dec31_2026 =
            days_from_civil(2026, 12, 31) * 86_400_000 + (23 * 3600 + 59 * 60 + 50) * 1_000;
        let jan01_2027 = days_from_civil(2027, 1, 1) * 86_400_000 + 5_000;
        let mid_2027 = days_from_civil(2027, 6, 15) * 86_400_000 + 12 * 3_600_000;

        // Dec 31 received on Jan 1 2027 belongs to 2026.
        assert_eq!(
            fmt.parse_epoch_ms("Dec 31 23:59:50", recv_jan1_2027),
            Some(dec31_2026)
        );
        // Jan 1 received on Dec 31 2026 (fast clock) belongs to 2027.
        assert_eq!(
            fmt.parse_epoch_ms("Jan 01 00:00:05", recv_dec31_2026),
            Some(jan01_2027)
        );
        // Normal date in 2027 gets year 2027 (never hardcoded 2026).
        assert_eq!(
            fmt.parse_epoch_ms("Jun 15 12:00:00", recv_mid_2027),
            Some(mid_2027)
        );

        // Passing 1971-01-01T00:00:00Z as receive time resolves nearest dates around it
        // with no special 1971 branch.
        let recv_1971 = days_from_civil(1971, 1, 1) * 86_400_000;
        let fmt_single_d = DateFormat::compile("MMM d HH:mm:ss", None).unwrap();
        assert_eq!(
            fmt_single_d.parse_epoch_ms("Jul  2 12:24:48", recv_1971),
            Some(47_305_488_000)
        );
        assert_eq!(
            fmt_single_d.parse_epoch_ms("Jul 12 12:24:48", recv_1971),
            Some(16_633_488_000)
        );

        // Time-only format resolves to nearest day around receive time.
        let time_fmt = DateFormat::compile("HH:mm:ss.SSS", None).unwrap();
        assert_eq!(
            time_fmt.parse_epoch_ms("13:42:21.560", recv_1971),
            Some(31_498_941_560)
        );
        assert_eq!(
            time_fmt.parse_epoch_ms("23:59:50.000", recv_jan1_2027),
            Some(dec31_2026)
        );
        assert_eq!(
            time_fmt.parse_epoch_ms("00:00:05.000", recv_dec31_2026),
            Some(jan01_2027)
        );
    }

    #[test]
    fn simple_patterns_take_what_the_regex_takes() {
        let rules = [
            "a %{data::keyvalue}",
            "b (?:[^=]*\\s)?%{data::keyvalue(\"=\", \":\")}",
            "c %{greedyData::json}",
        ];
        let texts = [
            "",
            "=",
            "a",
            "a b",
            " a=1",
            "<14>May  4 host a=1 b=2",
            "<14>May  4 no pairs",
            "x\ty\x0bk=v",
            "ä \u{a0}k=v ä=ö",
            "k=v\nsecond line a=b",
            "{\"a\":{\"b\":1}}",
        ];
        for rule in rules {
            let simple = CompiledGrokParser::compile_datadog("", rule).unwrap();
            assert!(simple.rules[0].rest.is_some(), "{rule}");
            let mut slow = simple.clone();
            slow.rules[0].rest = None;
            for text in texts {
                assert_eq!(simple.parse_at(text, 0), slow.parse_at(text, 0), "{text:?}");
            }
        }
        let other = CompiledGrokParser::compile_datadog("", "d %{word:a} %{data::keyvalue}");
        assert!(other.unwrap().rules[0].rest.is_none());
    }

    /// What a rule finds in a text.
    fn found(rule: &str, text: &str) -> Value {
        let rule = format!("r {rule}");
        let parser = CompiledGrokParser::compile_datadog("", &rule).unwrap();
        let map = parser.parse_at(text, 0);
        map.map_or(Value::Null, |(_, map)| Value::Object(map))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_matcher_and_filter_works() {
        let mut wrong = Vec::new();
        for (rule, text, wanted) in [
            (
                r"%{notSpace:a}%{space}%{word:b}",
                "x-1  y",
                r#"{"a":"x-1","b":"y"}"#,
            ),
            (r"%{notEmpty:a}", "x y", r#"{"a":"x y"}"#),
            (r"%{singleQuotedString:a}", "'x y'", r#"{"a":"'x y'"}"#),
            (r"%{doubleQuotedString:a}", r#""x y""#, r#"{"a":"\"x y\""}"#),
            (r"%{quotedString:a}", "'x'", r#"{"a":"'x'"}"#),
            (
                r"%{integer:a} %{integerStr:b}",
                "-5 07",
                r#"{"a":-5,"b":"07"}"#,
            ),
            (
                r"%{integerExt:a} %{integerExt:b}",
                "0x1F 2e3",
                r#"{"a":31,"b":2000}"#,
            ),
            (
                r"%{number:a} %{numberStr:b}",
                "1.5 .5",
                r#"{"a":1.5,"b":".5"}"#,
            ),
            (r"%{numberExt:a}", "1,234.5", r#"{"a":1234.5}"#),
            (
                r"%{ipv4:a} %{ipv6:b}",
                "10.0.0.1 ::1",
                r#"{"a":"10.0.0.1","b":"::1"}"#,
            ),
            (
                r"%{ip:a} %{hostname:b}",
                "10.0.0.1 a.b",
                r#"{"a":"10.0.0.1","b":"a.b"}"#,
            ),
            (
                r"%{ipOrHost:a}:%{port:b}",
                "h.x:443",
                r#"{"a":"h.x","b":"443"}"#,
            ),
            (
                r"%{mac:a}",
                "00:1b:44:11:3a:b7",
                r#"{"a":"00:1b:44:11:3a:b7"}"#,
            ),
            (r"%{time:a}", "10:11:12,5", r#"{"a":"10:11:12,5"}"#),
            (
                r"%{boolean:a} %{boolean:b}",
                "true FALSE",
                r#"{"a":true,"b":false}"#,
            ),
            (r#"%{boolean("yes", "no"):a}"#, "no", r#"{"a":false}"#),
            (r#"%{regex("[a-c]+"):a}%{data}"#, "abcd", r#"{"a":"abc"}"#),
            (
                r#"%{date("UNIX"):a}"#,
                "1700000000",
                r#"{"a":1700000000000}"#,
            ),
            (
                r#"%{date("UNIX_MS"):a}"#,
                "1700000000123",
                r#"{"a":1700000000123}"#,
            ),
            (
                r#"%{date("yyyy-MM-dd'T'HH:mm:ss''"):a}"#,
                "2023-11-14T22:13:20'",
                r#"{"a":1700000000000}"#,
            ),
            (
                r#"%{word:a:nullIf("x")} %{word:b:nullIf("x")}"#,
                "x y",
                r#"{"b":"y"}"#,
            ),
            (
                r"%{word:a:lowercase} %{word:b:uppercase}",
                "Ab Cd",
                r#"{"a":"ab","b":"CD"}"#,
            ),
            (
                r"%{integer:a:lowercase} %{integer:b:uppercase}",
                "1 2",
                r#"{"a":1,"b":2}"#,
            ),
            (
                r"%{data:a:integer} %{data:b:number}",
                "12 1.5",
                r#"{"a":12,"b":1.5}"#,
            ),
            (
                r"%{word:a:boolean} %{word:b:boolean} %{word:c:boolean}",
                "true 0 x",
                r#"{"a":true,"b":false}"#,
            ),
            (
                r"%{integer:a:scale(1000)} %{number:b:scale(0.5)}",
                "2 3.0",
                r#"{"a":2000,"b":1.5}"#,
            ),
            (r"%{word:a:scale(2)}", "4", r#"{"a":8.0}"#),
            (
                r"%{data:a:json}",
                r#"{"b":1,"c":null,"d":[]}"#,
                r#"{"a":{"b":1}}"#,
            ),
            (r"%{data:a:json}", "[1,2]", r#"{"a":[1,2]}"#),
            (r"%{data:a:json}", "no json", "null"),
            (
                r"%{data:a:querystring}",
                "?b=1&c=x",
                r#"{"a":{"b":"1","c":"x"}}"#,
            ),
            (r"%{data::querystring}", "", "{}"),
            (r"%{data:a:array}", "[1, 'b', ]", r#"{"a":["1","b"]}"#),
            (r#"%{data:a:array("|")}"#, "x|y", r#"{"a":["x","y"]}"#),
            (
                r#"%{data:a:array("()", ";")}"#,
                "(x;y)",
                r#"{"a":["x","y"]}"#,
            ),
            (r"%{data:a:array}", "[]", "{}"),
            (
                r#"%{data::csv("a,b,c")}"#,
                r#"1,"x ""y"", z",3"#,
                r#"{"a":1,"b":"x \"y\", z","c":3}"#,
            ),
            (
                r"%{data:a:rubyhash}",
                r#"{"b" => "c"}"#,
                r#"{"a":{"b":"c"}}"#,
            ),
            (
                r"%{data:a:xml}",
                "<b><c>1</c></b>",
                r#"{"a":{"b":{"c":"1"}}}"#,
            ),
            (r"%{word:a}(?=!)!", "x!", r#"{"a":"x"}"#),
            (r"%{word:a} (?!no)%{word:b}", "x no", "null"),
            (r"\<%{word:a}\>\v?", "<x>", r#"{"a":"x"}"#),
        ] {
            let got = found(rule, text);
            if got != serde_json::from_str::<Value>(wanted).unwrap() {
                wrong.push(format!("{rule} of {text:?}: {got}, not {wanted}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn wrong_rules_say_what_is_wrong() {
        for (rules, wanted) in [
            ("name_only", "expected '<rule_name> <pattern>'"),
            ("r %{no_such:a}", "no_such"),
            ("r %{data:a:no_such}", "unsupported Datadog grok filter"),
            ("r %{data:a:scale(x)}", "invalid numeric scale factor"),
            ("r %{data:a:array(\"x)}", "r"),
            ("r %{regex:a}", "regex matcher requires a pattern argument"),
            ("r %{date:a}", "date matcher requires a format argument"),
            ("r %{r}", "r"),
            ("r [unclosed", "r"),
        ] {
            let said = CompiledGrokParser::compile_datadog("", rules).unwrap_err();
            assert!(said.to_string().contains(wanted), "{rules}: {said}");
        }
    }

    #[test]
    fn logstash_types_and_errors() {
        let rule = "%{WORD:a} %{INT:b:int} %{NUMBER:c:float} %{WORD:d:bool}";
        let parser = CompiledGrokParser::compile_single_logstash(rule).unwrap();
        assert_eq!(parser.rule_count(), 1);
        let (_, map) = parser.parse("x 5 1.5 true").unwrap();
        let wanted = serde_json::json!({"a": "x", "b": 5, "c": 1.5, "d": true});
        assert_eq!(Value::Object(map), wanted);
        for wrong in ["%{NO_SUCH:a}", "%{WORD:a:date}"] {
            assert!(CompiledGrokParser::compile_single_logstash(wrong).is_err());
        }
        let own = [
            ("A".to_owned(), "%{B}".to_owned()),
            ("B".to_owned(), "%{A}".to_owned()),
        ];
        let rules = [("r".to_owned(), "%{A:x}".to_owned())];
        assert!(CompiledGrokParser::compile_logstash(&own, &rules).is_err());
    }

    #[test]
    fn keyvalue_reads_all_kinds_of_values() {
        let same = |filter: &str, text: &str, wanted: &str| {
            let rule = format!("r %{{data::{filter}}}");
            let parser = CompiledGrokParser::compile_datadog("", &rule).unwrap();
            let (_, map) = parser.parse_at(text, 0).unwrap();
            let wanted: Value = serde_json::from_str(wanted).unwrap();
            assert_eq!(Value::Object(map), wanted, "{filter} of {text:?}");
        };
        same("keyvalue", "a=1 b=x c=true", r#"{"a":1,"b":"x","c":true}"#);
        same("keyvalue", "a=1,b=-2 c=0.5", r#"{"a":1,"b":-2,"c":0.5}"#);
        same(
            "keyvalue",
            r#"a="x \"y\" z" b='q'"#,
            r#"{"a":"x \"y\" z","b":"q"}"#,
        );
        same("keyvalue", r#"a="no end"#, r#"{"a":"no end"}"#);
        same("keyvalue", "a= b=2", r#"{"b":2}"#);
        same("keyvalue", "a.b=1 a.c=äö", r#"{"a":{"b":1,"c":"äö"}}"#);
        same("keyvalue", "a=x=y b=1", r#"{"b":1}"#);
        same(
            "keyvalue(\"=\", \"=\")",
            "a=x=y b=1",
            r#"{"a":"x=y","b":1}"#,
        );
        same(
            "keyvalue(\"=\", \" \")",
            "a=x y b=1",
            r#"{"a":"x y","b":1}"#,
        );
        same(
            "keyvalue(\"=\", \"\", \"\", \"|\")",
            "a=1|b=x y|c=",
            r#"{"a":1,"b":"x y"}"#,
        );
        same(
            "keyvalue",
            "id=0013 z=0 f=0.5",
            r#"{"id":13,"z":0,"f":0.5}"#,
        );
        same(
            "keyvalueText",
            "id=0013 z=0 f=0.5",
            r#"{"id":"0013","z":0,"f":0.5}"#,
        );
    }

    #[test]
    fn keyvalue_preserves_leading_zeros_and_quoted_empty_strings() {
        let p_kv =
            CompiledGrokParser::compile_datadog("", r#"r %{greedyData::keyvalue("=")}"#).unwrap();
        let (_, m) = p_kv
            .parse(r#"sn=0019206645 mode=0100000 count=42 zero=0 empty="" ws=" ""#)
            .unwrap();
        assert_eq!(m["sn"], Value::from("0019206645"));
        assert_eq!(m["mode"], Value::from(100_000));
        assert_eq!(m["count"], Value::from(42));
        assert_eq!(m["zero"], Value::from(0));
        assert!(m.get("empty").is_none());
        assert_eq!(m["ws"], Value::from(""));
    }

    #[test]
    fn greedy_prefix_before_ip_preserves_full_ipv4() {
        let p = CompiledGrokParser::compile_datadog(
            "",
            r"r ipsec: %{notSpace:op}: .*%{ip:client_ip} -> %{ip:dst_ip}",
        )
        .unwrap();
        let (_, m) = p
            .parse("ipsec: InitSALocal: 127.0.0.1 -> 127.0.0.2")
            .unwrap();
        assert_eq!(m["client_ip"], Value::from("127.0.0.1"));
        assert_eq!(m["dst_ip"], Value::from("127.0.0.2"));
    }
}
