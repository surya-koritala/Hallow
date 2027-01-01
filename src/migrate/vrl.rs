//! The language of Vector (VRL) in the words of Hallow, as far as they mean the same.

use super::{
    MigratedStep, escape_regex_literal, is_condition, parse_named_groups, toml_quote,
    unquote_single_js_literal,
};
use crate::expr::CompiledExpr;
use crate::sources::{severity_named, severity_of_syslog};
use crate::tape::is_like;

/// What the fields of a log are called at one place in the graph.
#[derive(Debug, Clone, Default)]
pub(super) struct Names {
    /// What came with the log: its name in Hallow and there. Without a name there, the log does not
    /// have it any more.
    pub(super) fields: Vec<(String, String)>,
    /// Those that the text of the log may have too. Programs mean its own then.
    in_text: Vec<String>,
    /// The fields are in an object of their own.
    pub(super) is_nested: bool,
    /// Variables with fields, and what comes before the names of those in Hallow.
    variables: Vec<(String, String)>,
    /// The variables whose fields a log has only until the program ends.
    for_now: Vec<String>,
    /// Its text was read, so any name can be one of its fields.
    pub(super) is_read: bool,
    /// The log has no field with its time any more.
    pub(super) has_no_time: bool,
    /// The program that is read, without spaces.
    program: String,
}

/// Fields that programs often write themselves. After a text was read, these are its own.
const OFTEN_IN_TEXT: [&str; 11] = [
    "host", "hostname", "appname", "service", "status", "severity", "facility", "version", "tag",
    "region", "index",
];

impl Names {
    pub(super) fn new(fields: &[(&str, &str)]) -> Self {
        let mut names = Self::default();
        names.add(fields);
        names
    }

    /// The log has these fields too: their names in Hallow and there.
    pub(super) fn add(&mut self, fields: &[(&str, &str)]) {
        for (ours, theirs) in fields {
            self.set(ours, theirs);
        }
    }

    pub(super) fn set(&mut self, ours: &str, theirs: &str) {
        self.fields.retain(|(known, _)| known != ours);
        self.in_text.retain(|known| known != ours);
        self.fields.push((ours.to_owned(), theirs.to_owned()));
    }

    /// Its text was read and its fields are next to those that were there, or in their place.
    pub(super) fn read_text(&mut self, is_instead: bool) {
        self.is_read = true;
        self.has_no_time |= is_instead;
        for (ours, theirs) in &mut self.fields {
            if OFTEN_IN_TEXT.contains(&theirs.as_str()) {
                self.in_text.push(ours.clone());
            }
            if is_instead && ours != "body" {
                theirs.clear();
            }
        }
    }

    /// What is known when logs come from here and from `other`.
    pub(super) fn join(&mut self, other: &Self) {
        self.is_nested = other.is_nested && (self.is_nested || self.fields.is_empty());
        self.has_no_time = other.has_no_time && (self.has_no_time || self.fields.is_empty());
        self.is_read |= other.is_read;
        self.in_text.extend_from_slice(&other.in_text);
        self.for_now.extend_from_slice(&other.for_now);
        for (ours, theirs) in &other.fields {
            match self.fields.iter_mut().find(|(known, _)| known == ours) {
                Some((_, known)) if known.is_empty() => known.clone_from(theirs),
                Some(_) => {}
                None => self.fields.push((ours.clone(), theirs.clone())),
            }
        }
    }

    /// The name in Hallow of the field at `path`, which has no dot at its start.
    pub(super) fn of(&self, path: &str) -> String {
        for (name, prefix) in &self.variables {
            if let Some(rest) = path.strip_prefix(name.as_str())
                && let Some(field) = rest.strip_prefix('.')
            {
                return format!("{prefix}{field}");
            }
        }
        let mut known = self.fields.iter();
        let found = known.find(|(ours, theirs)| theirs == path && !self.in_text.contains(ours));
        found.map_or_else(|| path.to_owned(), |(ours, _)| ours.clone())
    }

    /// The name in Hallow of the field that a step writes as `path`. One that came with the log is
    /// written over.
    pub(super) fn target(&self, path: &str) -> String {
        let mut known = self.fields.iter();
        let found = known.find(|(_, theirs)| theirs == path);
        found.map_or_else(|| path.to_owned(), |(ours, _)| ours.clone())
    }

    /// Whether the field that Hallow calls `ours` has a name there.
    pub(super) fn has_ours(&self, ours: &str) -> bool {
        let mut fields = self.fields.iter();
        fields.any(|(known, theirs)| known == ours && !theirs.is_empty())
    }

    /// Whether a field is called `path` there.
    pub(super) fn has(&self, path: &str) -> bool {
        self.fields.iter().any(|(_, theirs)| theirs == path)
    }

    /// What the text of the log is called there.
    pub(super) fn text(&self) -> &str {
        let mut fields = self.fields.iter();
        let text = fields.find(|(ours, _)| ours == "body");
        text.map_or("", |(_, theirs)| theirs)
    }

    /// The fields in `place` are next to the others now, with `prefix`. `false` if none is known.
    pub(super) fn lift(&mut self, place: &str, prefix: &str) -> bool {
        let mut is_known = false;
        for (_, theirs) in &mut self.fields {
            let rest = theirs.strip_prefix(place);
            if let Some(field) = rest.and_then(|rest| rest.strip_prefix('.')) {
                *theirs = format!("{prefix}{field}");
                is_known = true;
            }
        }
        is_known
    }

    /// The names in Hallow of the field at `path`, or of all that is in it.
    pub(super) fn all_of(&self, path: &str) -> Vec<String> {
        if path.contains('*') {
            let is_hit = |name: &str| !name.is_empty() && is_like(name.as_bytes(), path.as_bytes());
            let ours = self
                .fields
                .iter()
                .filter(|(ours, theirs)| ours != "body" && is_hit(theirs) && !is_hit(ours));
            let ours = ours.map(|(ours, _)| ours.clone());
            return [path.to_owned()].into_iter().chain(ours).collect();
        }
        let inside = self.fields.iter().filter(|(_, theirs)| {
            let rest = theirs.strip_prefix(path);
            rest.is_some_and(|rest| rest.starts_with('.'))
        });
        let mut all: Vec<String> = inside.map(|(ours, _)| ours.clone()).collect();
        if all.is_empty() {
            all.push(self.of(path));
            // (it can come from the text or from the source)
            let mut hidden = self.fields.iter();
            let hidden = hidden.find(|(ours, theirs)| theirs == path && *ours != all[0]);
            all.extend(hidden.map(|(ours, _)| ours.clone()));
        }
        all
    }

    /// Whether the program adds all of the variable `name` to the log.
    fn adds_all_of(&self, name: &str) -> bool {
        self.has_after(&["merge(.,", ".|=", ".=", "object!(", "object("], name)
    }

    /// Whether the variable `name` takes the place of the log.
    fn is_all(&self, name: &str) -> bool {
        self.has_after(&[".=", ".=object!(", ".=object("], name)
    }

    fn has_after(&self, starts: &[&str], name: &str) -> bool {
        starts.iter().any(|start| {
            let whole = format!("{start}{name}");
            let mut found = self.program.match_indices(&whole);
            found.any(|(at, _)| {
                let next = self.program[at + whole.len()..].chars().next();
                !next.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '['))
            })
        })
    }

    /// A step gave the log this field, by its name in Hallow. A service or a severity is there only
    /// then.
    pub(super) fn was_set(&mut self, field: &str) {
        let is_part = matches!(field, "service" | "severity");
        if is_part && !self.has_ours(field) {
            self.set(field, field);
        }
    }

    /// The same text with the names of Hallow.
    fn rename(&self, vrl: &str) -> String {
        let mut out = String::with_capacity(vrl.len());
        let mut rest = vrl;
        let mut before = ' ';
        while let Some(first) = rest.chars().next() {
            if first == '"' || first == '\'' {
                let end = end_of_quote(rest);
                out.push_str(&rest[..end]);
                (rest, before) = (&rest[end..], first);
                continue;
            }
            let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
            let starts_field = first == '.'
                && !is_name(before)
                && !matches!(before, ')' | ']' | '"' | '.')
                && rest[1..].starts_with(|c: char| is_name(c) || matches!(c, '"' | '@'));
            let starts_word = !starts_field && (is_name(first)) && !is_name(before);
            if !starts_field && !starts_word {
                out.push(first);
                (rest, before) = (&rest[first.len_utf8()..], first);
                continue;
            }
            let (path, len) = read_path(&rest[usize::from(starts_field)..]);
            let len = len + usize::from(starts_field);
            let is_place = self.variables.iter().any(|(name, _)| {
                let inner = path.strip_prefix(name.as_str());
                inner.is_some_and(|field| field.starts_with('.'))
            });
            if starts_field || is_place {
                out.push('.');
                out.push_str(&self.of(&path));
            } else {
                out.push_str(&rest[..len]);
            }
            before = rest[..len].chars().next_back().unwrap_or(' ');
            rest = &rest[len..];
        }
        out
    }
}

/// How long the quoted text at the start is, with its quotes.
fn end_of_quote(text: &str) -> usize {
    let mut chars = text.char_indices();
    let Some((_, quote)) = chars.next() else {
        return 0;
    };
    let mut is_escaped = false;
    for (at, c) in chars {
        if is_escaped {
            is_escaped = false;
        } else if c == '\\' {
            is_escaped = true;
        } else if c == quote {
            return at + c.len_utf8();
        }
    }
    text.len()
}

/// The path at the start, such as `kubernetes.pod_labels."app"`, and how long it is there.
fn read_path(text: &str) -> (String, usize) {
    let mut path = String::new();
    let mut at = 0;
    loop {
        let rest = &text[at..];
        let len = if rest.starts_with('"') {
            let end = end_of_quote(rest);
            path.push_str(rest[..end].trim_matches('"'));
            end
        } else {
            let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '@');
            let end = rest.find(|c| !is_name(c)).unwrap_or(rest.len());
            path.push_str(&rest[..end]);
            end
        };
        at += len;
        let mut next = text[at..].chars();
        let goes_on = next.next() == Some('.')
            && next
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '@' | '"'));
        if len == 0 || !goes_on {
            return (path, at);
        }
        path.push('.');
        at += 1;
    }
}

/// The steps of a `remap` and the statements that have no match.
pub(super) fn steps_of(source: &str, names: &mut Names) -> (Vec<MigratedStep>, Vec<String>) {
    names.program = source.replace([' ', '\t', '\r'], "");
    let (mut steps, unknown) = block(source, names);
    // (what the program did not take out of its variables is not sent)
    names.variables.clear();
    let fields = std::mem::take(&mut names.for_now);
    if !fields.is_empty() {
        steps.push(MigratedStep::DropFields { fields });
    }
    names.program.clear();
    (steps, unknown)
}

fn block(source: &str, names: &mut Names) -> (Vec<MigratedStep>, Vec<String>) {
    let (mut steps, mut unknown) = (Vec::new(), Vec::new());
    for statement in statements(source) {
        if !add_statement(&statement, names, &mut steps) {
            unknown.push(statement);
        }
    }
    (steps, unknown)
}

/// The statements of a program, without comments. One can go over many lines.
fn statements(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut now = String::new();
    let mut depth = 0usize;
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        let mut len = c.len_utf8();
        match c {
            '"' | '\'' => {
                len = end_of_quote(rest);
                now.push_str(&rest[..len]);
            }
            '#' => len = rest.find('\n').unwrap_or(rest.len()),
            '\n' | ';' if depth == 0 => {
                let (last, next) = (now.trim_end(), rest[len..].trim_start());
                let goes_on = ["|", "&&", "??", "=", "+"]
                    .iter()
                    .any(|op| last.ends_with(op))
                    || ["|", "&&", "??", "else"]
                        .iter()
                        .any(|op| next.starts_with(op));
                if goes_on && c == '\n' {
                    now.push(' ');
                } else {
                    found.push(std::mem::take(&mut now));
                }
            }
            _ => {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                now.push(c);
            }
        }
        rest = &rest[len..];
    }
    found.push(now);
    let found = found.into_iter().map(|text| text.trim().to_owned());
    found.filter(|text| !text.is_empty()).collect()
}

/// Whether the statement could be added.
fn add_statement(statement: &str, names: &mut Names, steps: &mut Vec<MigratedStep>) -> bool {
    // (the last line of a program often gives the event back)
    if matches!(statement, "." | "true") {
        return true;
    }
    if let Some(rest) = statement.strip_prefix("if")
        && rest.starts_with([' ', '('])
    {
        let found = if_step(rest, names);
        let is_known = found.is_some();
        steps.extend(found.into_iter().flatten());
        return is_known;
    }
    let Some((target, value)) = split_vrl_assignment(statement) else {
        if let Some(inner) = call_of(statement, "del") {
            let Some(path) = clean_vrl_path(inner) else {
                return false;
            };
            let gone = names.all_of(&path);
            if let Some(MigratedStep::DropFields { fields }) = steps.last_mut() {
                fields.extend(gone);
            } else {
                steps.push(MigratedStep::DropFields { fields: gone });
            }
            return true;
        }
        if statement.starts_with("abort") {
            steps.push(MigratedStep::DropEvent);
            return true;
        }
        // (lines for the log of Vector itself)
        return ["log", "assert", "assert_eq"]
            .iter()
            .any(|name| call_of(statement, name).is_some());
    };
    let is_added = target.ends_with('|') || call_of(value, "merge").is_some();
    let target = target.trim_end_matches('|').trim();
    // `parsed, err = parse_json(.message)`
    let target = target.split(',').next().unwrap_or(target).trim();
    if let Some(done) = add_parse(target, value, is_added, names, steps) {
        return done;
    }
    if target == "." {
        // `. = merge(., parsed)` and `. = parsed`, which Hallow did in the step before
        let mut parts = match call_of(value, "merge") {
            Some(inner) => split_top_level_commas(inner),
            None => vec![value.to_owned()],
        };
        let is_variable = |part: &str| {
            let part = call_of(part, "object").unwrap_or(part);
            names.variables.iter().any(|(name, _)| name == part)
        };
        parts.retain(|part| part != "." && !is_variable(part) && part != "deep: true");
        if parts.is_empty() && !is_added {
            names.read_text(true);
        }
        return parts.is_empty();
    }
    let Some(field) = clean_vrl_path(&names.rename(target)) else {
        return false;
    };
    if matches!(target, ".timestamp" | ".@timestamp") {
        let Some((from, is_gone)) = time_field(value, names) else {
            let is_now = call_of(value, "now").is_some();
            names.has_no_time &= !is_now;
            return is_now;
        };
        let gone = is_gone.then(|| MigratedStep::DropFields {
            fields: vec![from.clone()],
        });
        steps.push(MigratedStep::AutoTimestamp { field: from });
        steps.extend(gone);
        names.has_no_time = false;
        return true;
    }
    match assignment(&field, &names.rename(value)) {
        Some(step) => {
            names.was_set(&field);
            steps.push(step);
            true
        }
        None => false,
    }
}

/// The field with the time in `parse_timestamp!(del(.time), "%+")`, and whether it is gone then.
fn time_field(value: &str, names: &Names) -> Option<(String, bool)> {
    let value = match split_vrl_binary(value) {
        Some((first, "??", _)) => first,
        _ => value,
    };
    let calls = ["parse_timestamp", "to_timestamp", "from_unix_timestamp"];
    let inner = calls.iter().find_map(|name| call_of(value, name));
    let args = split_top_level_commas(inner.unwrap_or(value));
    let from = plain_text(args.first()?);
    let deleted = call_of(from, "del");
    let field = clean_vrl_path(&names.rename(deleted.unwrap_or(from)))?;
    Some((field, deleted.is_some()))
}

/// `if condition { statements }`, with or without `else`. Nothing is left of one that has only lines
/// for the log of Vector itself.
fn if_step(rest: &str, names: &mut Names) -> Option<Vec<MigratedStep>> {
    let open = find_top_level_char(rest, b'{')?;
    let close = open + 1 + find_matching_brace(&rest[open + 1..])?;
    let condition = Condition::of(rest[..open].trim(), names);
    let before = names.clone();
    let inside = |program: &str, after: &mut Names| {
        let mut inner = before.clone();
        let (steps, unknown) = block(program, &mut inner);
        after.join(&inner);
        unknown.is_empty().then_some(steps)
    };
    let steps = inside(&rest[open + 1..close], names)?;
    let others = rest[close + 1..].trim();
    let otherwise = if others.is_empty() {
        Vec::new()
    } else {
        let others = others.strip_prefix("else")?.trim_start();
        match others.strip_prefix("if") {
            Some(next) => if_step(next, names)?,
            None => inside(others.strip_prefix('{')?.strip_suffix('}')?, names)?,
        }
    };
    if steps.is_empty() && otherwise.is_empty() {
        return Some(Vec::new());
    }
    if otherwise.is_empty() && steps == [MigratedStep::DropEvent] {
        return condition.not().into_step().map(|step| vec![step]);
    }
    let step = MigratedStep::When {
        expr: condition.0?,
        steps,
        otherwise,
    };
    Some(vec![step])
}

/// What `parse_syslog` calls the fields that the same step has in Hallow.
const OF_PARSE_SYSLOG: [(&str, &str); 10] = [
    ("host", "hostname"),
    ("app_name", "appname"),
    ("proc_id", "procid"),
    ("msg_id", "msgid"),
    ("syslog.facility", "facility"),
    ("syslog.severity", ""),
    ("severity", "severity"),
    ("syslog.version", "version"),
    ("syslog.priority", ""),
    ("body", "message"),
];

/// Reading fields from a text. `None` when `value` does something else.
fn add_parse(
    target: &str,
    value: &str,
    is_added: bool,
    names: &mut Names,
    steps: &mut Vec<MigratedStep>,
) -> Option<bool> {
    let value = match split_vrl_binary(value) {
        Some((first, "??", _)) => first,
        _ => value,
    };
    // `merge(., parse_json!(.message))`
    let merged = call_of(value, "merge").map(split_top_level_commas);
    let value = match merged.as_deref() {
        Some([into, from]) if into == "." => from.as_str(),
        _ => value,
    };
    let (name, inner) = split_vrl_call(value)?;
    if !name.starts_with("parse_") || name == "parse_timestamp" {
        return None;
    }
    let args = split_top_level_commas(inner);
    let Some(source) = clean_vrl_path(&names.rename(plain_text(args.first()?))) else {
        return Some(false);
    };
    let source = if source == "body" {
        String::new()
    } else {
        source
    };
    // Where the fields go: to the log itself, or to a name.
    let place = target.trim_start_matches('.');
    let is_log = place.is_empty() || (target == place && names.adds_all_of(place));
    let prefix = if is_log {
        String::new()
    } else {
        format!("{place}.")
    };
    let mut keeps_name = false;
    let mut more = Vec::new();
    let step = match name {
        "parse_json" => {
            keeps_name = !is_log;
            let is_whole = if place.is_empty() {
                !is_added
            } else {
                names.is_all(place)
            };
            MigratedStep::ParseJson {
                keeps_text: !(is_log && is_whole && source.is_empty()),
                source,
                as_log: is_log,
                into: if is_log {
                    String::new()
                } else {
                    place.to_owned()
                },
            }
        }
        "parse_key_value" | "parse_logfmt" => MigratedStep::ParseKv { source },
        "parse_syslog" => MigratedStep::ParseSyslog { source },
        "parse_cef" => MigratedStep::ParseCef { source },
        "parse_xml" => MigratedStep::ParseXml { source },
        "parse_regex" => {
            let pattern = args.get(1).map(|arg| arg.trim());
            let pattern = pattern.and_then(|p| p.strip_prefix("r'")?.strip_suffix('\''));
            let Some((pattern, fields)) = pattern.and_then(parse_named_groups) else {
                return Some(false);
            };
            keeps_name = !is_log;
            if is_log {
                more = parts_in(&fields, &["message"]);
            }
            MigratedStep::RegexExtract {
                source,
                pattern,
                fields: fields
                    .iter()
                    .map(|field| format!("{prefix}{field}"))
                    .collect(),
            }
        }
        _ => return Some(false),
    };
    let has_text = !matches!(step, MigratedStep::RegexExtract { .. })
        || more
            .iter()
            .any(|step| matches!(step, MigratedStep::Rename { .. }));
    let is_syslog = matches!(step, MigratedStep::ParseSyslog { .. });
    steps.push(step);
    steps.extend(more);
    if !place.is_empty() {
        let prefix = if keeps_name { prefix } else { String::new() };
        if keeps_name && target == place {
            names.for_now.push(place.to_owned());
        }
        names.variables.push((place.to_owned(), prefix));
    }
    let is_instead = target == "." && !is_added;
    if is_log || !keeps_name {
        names.read_text(is_instead);
    }
    if is_instead && !has_text {
        names.set("body", "");
    }
    if is_syslog {
        names.add(&OF_PARSE_SYSLOG);
    }
    Some(true)
}

/// The steps that make a message, by one of the names in `texts`, and a level among these fields those
/// of the log.
pub(super) fn parts_in(fields: &[String], texts: &[&str]) -> Vec<MigratedStep> {
    let find = |names: &[&str]| fields.iter().find(|field| names.contains(&field.as_str()));
    let text = find(texts).map(|from| MigratedStep::Rename {
        from: from.clone(),
        to: "body".to_owned(),
    });
    let level = find(&["level", "severity", "loglevel"]).map(|from| MigratedStep::CopyField {
        from: from.clone(),
        to: "severity".to_owned(),
    });
    text.into_iter().chain(level).collect()
}

/// `x` of `string!(x)`, `to_string(x)` and `x ?? "other"`.
fn plain_text(value: &str) -> &str {
    let value = value.trim();
    if let Some(inner) = strip_outer_parens(value) {
        return plain_text(inner);
    }
    if let Some((first, "??", _)) = split_vrl_binary(value) {
        return plain_text(first);
    }
    let inner = call_of(value, "string").or_else(|| call_of(value, "to_string"));
    inner.map_or(value, plain_text)
}

/// `x` of `string!(x)` and `x ?? ""`: the ways to say what the value is anyway.
fn plain_value(value: &str) -> &str {
    let value = value.trim();
    if let Some((first, "??", "\"\"")) = split_vrl_binary(value) {
        return plain_value(first);
    }
    call_of(value, "string").map_or(value, plain_value)
}

/// What is between the brackets of a call of `name`.
fn call_of<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let (called, inner) = split_vrl_call(text.trim())?;
    (called == name).then_some(inner.trim())
}

/// `field = value`, with the names of Hallow.
fn assignment(field: &str, value: &str) -> Option<MigratedStep> {
    let field = field.to_owned();
    if let Some(from) = call_of(value, "del").and_then(clean_vrl_path) {
        return Some(MigratedStep::Rename { from, to: field });
    }
    if let Some(value) = unquote_single_js_literal(value) {
        // (`"{{ x }}"` is a template)
        return (!value.contains("{{")).then_some(MigratedStep::Set { field, value });
    }
    let value = plain_value(value);
    if let Some(from) = clean_vrl_path(value) {
        if !from.contains('-') && CompiledExpr::compile(&from).is_ok() {
            return Some(MigratedStep::Eval { field, expr: from });
        }
        return Some(MigratedStep::CopyField { from, to: field });
    }
    let expr = translate_vrl_expr(value, 0)?;
    let is_valid = CompiledExpr::compile(&expr).is_ok();
    is_valid.then_some(MigratedStep::Eval { field, expr })
}

/// A condition in the words of Hallow, if it has one.
#[derive(Debug, Clone, Default)]
pub(super) struct Condition(Option<String>);

impl Condition {
    pub(super) fn of(vrl: &str, names: &Names) -> Self {
        // (a condition can be a program: the last statement counts)
        let all = statements(vrl);
        let [vrl] = &all[..] else {
            return Self::default();
        };
        let rule = rule_of(&names.rename(vrl), 0);
        Self(rule.filter(|rule| is_condition(rule)))
    }

    pub(super) fn always() -> Self {
        Self(Some("true".to_owned()))
    }

    pub(super) const fn is_known(&self) -> bool {
        self.0.is_some()
    }

    pub(super) fn not(self) -> Self {
        Self(self.0.map(|rule| format!("!({rule})")))
    }

    pub(super) fn and(self, other: Self) -> Self {
        let (Some(one), Some(other)) = (self.0, other.0) else {
            return Self::default();
        };
        Self(Some(match (one.as_str(), other.as_str()) {
            ("true", _) => other,
            (_, "true") => one,
            _ => format!("({one}) && ({other})"),
        }))
    }

    /// The step that drops a log for which it is not true.
    pub(super) fn into_step(self) -> Option<MigratedStep> {
        Some(MigratedStep::Filter {
            expr: self.0?,
            drop_on_false: true,
        })
    }

    /// The step with these steps, which run if it is true.
    pub(super) fn around(self, steps: Vec<MigratedStep>) -> Option<MigratedStep> {
        Some(MigratedStep::When {
            expr: self.0?,
            steps,
            otherwise: Vec::new(),
        })
    }
}

/// The names of the facilities of syslog, which are numbers in Hallow.
const SEVERITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];
const FACILITIES: [&str; 24] = [
    "kern",
    "user",
    "mail",
    "daemon",
    "auth",
    "syslog",
    "lpr",
    "news",
    "uucp",
    "cron",
    "authpriv",
    "ftp",
    "ntp",
    "security",
    "console",
    "solaris-cron",
    "local0",
    "local1",
    "local2",
    "local3",
    "local4",
    "local5",
    "local6",
    "local7",
];

/// A condition for a rule, with functions where it needs them.
fn rule_of(vrl: &str, depth: usize) -> Option<String> {
    plain_rule(vrl, depth).or_else(|| {
        let computed = translate_vrl_expr(vrl, depth)?;
        is_condition(&computed).then_some(computed)
    })
}

/// A condition without functions. The text has the names of Hallow already.
fn plain_rule(vrl: &str, depth: usize) -> Option<String> {
    let vrl = vrl.trim();
    if vrl.is_empty() || depth > 24 {
        return None;
    }
    if let Some(inner) = strip_outer_parens(vrl) {
        return Some(format!("({})", rule_of(inner, depth + 1)?));
    }
    if let Some((left, op, right)) = split_vrl_binary(vrl) {
        return match op {
            "||" | "&&" => {
                let (left, right) = (rule_of(left, depth + 1)?, rule_of(right, depth + 1)?);
                Some(format!("{left} {op} {right}"))
            }
            "??" if right.trim() == "false" => rule_of(left, depth + 1),
            "==" | "!=" | ">=" | "<=" | ">" | "<" => compare(left, op, right),
            _ => None,
        };
    }
    if let Some(inner) = vrl.strip_prefix('!') {
        return Some(format!("!({})", rule_of(inner, depth + 1)?));
    }
    if matches!(vrl, "true" | "false") {
        return Some(vrl.to_owned());
    }
    if let Some(field) = clean_vrl_path(vrl) {
        return Some(format!("{field} == true"));
    }
    let (name, inner) = split_vrl_call(vrl)?;
    let args = split_top_level_commas(inner);
    let field = |at: usize| clean_vrl_path(plain_text(args.get(at)?));
    let text = |at: usize| literal(args.get(at)?);
    let has_any_case = args
        .get(2)
        .is_some_and(|arg| arg.replace(' ', "") == "case_sensitive:false");
    let like = |field: String, pattern: &str| {
        let case = if has_any_case { "(?i)" } else { "" };
        format!("{field} ~= {}", toml_quote(&format!("{case}{pattern}")))
    };
    match name {
        "exists" => Some(format!("exists({})", field(0)?)),
        // (true for a field that is not there and for one that is null)
        "is_null" => Some(format!("{} == null", field(0)?)),
        "is_json" => Some(format!("json_type({}) != \"invalid\"", field(0)?)),
        "is_nullish" | "is_empty" => {
            let field = field(0)?;
            Some(format!("(!exists({field}) || {field} == \"\")"))
        }
        "contains" if has_any_case => Some(like(field(0)?, &escape_regex_literal(&text(1)?))),
        "contains" => Some(format!("{} contains {}", field(0)?, toml_quote(&text(1)?))),
        "starts_with" if has_any_case => {
            let start = escape_regex_literal(&text(1)?);
            Some(like(field(0)?, &format!("^{start}")))
        }
        "starts_with" => Some(format!(
            "{} starts_with {}",
            field(0)?,
            toml_quote(&text(1)?)
        )),
        "ends_with" => {
            let end = escape_regex_literal(&text(1)?);
            Some(like(field(0)?, &format!("{end}$")))
        }
        "match" => Some(like(field(0)?, &regex_literal(args.get(1)?)?)),
        "match_any" | "contains_all" | "includes" => {
            let (list, field) = if name == "includes" { (0, 1) } else { (1, 0) };
            let field = clean_vrl_path(plain_text(args.get(field)?))?;
            let list = args.get(list)?.trim();
            let list = split_top_level_commas(list.strip_prefix('[')?.strip_suffix(']')?);
            let each = list.iter().map(|item| match name {
                "match_any" => Some(like(field.clone(), &regex_literal(item)?)),
                "contains_all" => Some(format!("{field} contains {}", toml_quote(&literal(item)?))),
                _ => compare(&format!(".{field}"), "==", item),
            });
            let each = each.collect::<Option<Vec<String>>>()?;
            let op = if name == "contains_all" {
                " && "
            } else {
                " || "
            };
            (!each.is_empty()).then(|| format!("({})", each.join(op)))
        }
        _ => None,
    }
}

/// A quoted text without its quotes.
fn literal(vrl: &str) -> Option<String> {
    let vrl = vrl.trim();
    let raw = vrl
        .strip_prefix("s'")
        .and_then(|rest| rest.strip_suffix('\''));
    raw.map(str::to_owned)
        .or_else(|| unquote_single_js_literal(vrl))
}

/// The pattern in `r'...'`.
fn regex_literal(vrl: &str) -> Option<String> {
    let pattern = vrl.trim().strip_prefix("r'")?.strip_suffix('\'')?;
    Some(pattern.replace("\\'", "'"))
}

/// What stands after the `??` of `string(.level) ?? "info"`.
fn other_value(value: &str) -> Option<&str> {
    let value = value.trim();
    let value = strip_outer_parens(value).unwrap_or(value);
    if let Some((_, "??", other)) = split_vrl_binary(value) {
        return Some(other.trim());
    }
    let inner = call_of(value, "string").or_else(|| call_of(value, "to_string"));
    inner.and_then(other_value)
}

/// Whether two values that are known fit together.
fn fits(left: &str, op: &str, right: &str) -> Option<bool> {
    let order = match (left.parse::<f64>(), right.parse::<f64>()) {
        (Ok(left), Ok(right)) => left.partial_cmp(&right)?,
        _ => literal(left)?.cmp(&literal(right)?),
    };
    Some(match op {
        "==" => order.is_eq(),
        "!=" => order.is_ne(),
        ">" => order.is_gt(),
        "<" => order.is_lt(),
        ">=" => order.is_ge(),
        "<=" => order.is_le(),
        _ => return None,
    })
}

fn compare(left: &str, op: &str, right: &str) -> Option<String> {
    let (left, right) = (left.trim(), right.trim());
    let is_value = |text: &str| {
        literal(text).is_some()
            || matches!(text, "true" | "false" | "null")
            || text.parse::<f64>().is_ok()
    };
    if is_value(left) && !is_value(right) {
        let op = match op {
            ">" => "<",
            "<" => ">",
            ">=" => "<=",
            "<=" => ">=",
            _ => op,
        };
        return compare(right, op, left);
    }
    // `downcase(.level) == "error"`
    let any_case = ["downcase", "upcase"];
    let folded = any_case.iter().find_map(|name| {
        let inner = call_of(left, name)?;
        clean_vrl_path(plain_text(inner))
    });
    if let Some(field) = folded {
        let pattern = format!("(?i)^{}$", escape_regex_literal(&literal(right)?));
        let rule = format!("{field} ~= {}", toml_quote(&pattern));
        return match op {
            "==" => Some(rule),
            "!=" => Some(format!("!({rule})")),
            _ => None,
        };
    }
    let numbers = ["to_int", "int", "to_float", "float"];
    let left = numbers
        .iter()
        .find_map(|name| call_of(left, name))
        .unwrap_or(left);
    // (a log without the field has the other value, and with that it may fit)
    if let Some(other) = other_value(left)
        && fits(other, op, right) != Some(op == "!=")
    {
        return None;
    }
    let field = clean_vrl_path(plain_text(left))?;
    let facility = literal(right).filter(|_| field == "syslog.facility");
    if let Some(number) = facility.and_then(|name| FACILITIES.iter().position(|f| *f == name)) {
        return Some(format!("{field} {op} {number}"));
    }
    match (right, op) {
        ("null", "==" | "!=") => return Some(format!("{field} {op} null")),
        ("true" | "false", _) => return Some(format!("{field} {op} {right}")),
        _ => {}
    }
    if let Some(text) = literal(right) {
        // Vector has the word of syslog here, and Hallow a number.
        if field == "severity" {
            if !matches!(op, "==" | "!=") {
                return None;
            }
            let word = SEVERITIES.iter().position(|word| *word == text);
            if let Some(number) = word.and_then(|at| u8::try_from(at).ok()) {
                return Some(format!("severity {op} {}", severity_of_syslog(number)));
            }
            severity_named(&text)?;
        }
        return Some(format!("{field} {op} {}", toml_quote(&text)));
    }
    let is_number = right.parse::<f64>().is_ok() && !right.contains(['e', 'E', '_', '+']);
    is_number.then(|| format!("{field} {op} {right}"))
}

fn split_vrl_assignment(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren_depth += 1,
            b')' if !in_single && !in_double => paren_depth = paren_depth.saturating_sub(1),
            b'{' if !in_single && !in_double => brace_depth += 1,
            b'}' if !in_single && !in_double => brace_depth = brace_depth.saturating_sub(1),
            b'=' if !in_single && !in_double && paren_depth == 0 && brace_depth == 0 => {
                let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
                let next = bytes.get(i + 1).copied();
                if !matches!(prev, Some(b'!' | b'<' | b'>' | b'=')) && next != Some(b'=') {
                    return Some((line[..i].trim(), line[i + 1..].trim()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn translate_vrl_expr(raw: &str, depth: usize) -> Option<String> {
    if depth > 24 {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(inner) = strip_outer_parens(s) {
        let translated = translate_vrl_expr(inner, depth + 1)?;
        // (a condition cannot start with a call in brackets)
        let is_call = split_vrl_call(&translated).is_some();
        return Some(if is_call {
            translated
        } else {
            format!("({translated})")
        });
    }
    if s.starts_with("if")
        && s.as_bytes()
            .get(2)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'(')
    {
        return translate_vrl_if_expr(s, depth + 1);
    }
    if let Some((lhs, op, rhs)) = split_vrl_binary(s) {
        let l = translate_vrl_expr(lhs, depth + 1)?;
        let r = translate_vrl_expr(rhs, depth + 1)?;
        if op == "??" {
            return Some(format!("coalesce({l}, {r})"));
        }
        return Some(format!("{l} {op} {r}"));
    }
    if let Some(rest) = s.strip_prefix('!') {
        let inner = translate_vrl_expr(rest, depth + 1)?;
        return Some(format!("!{inner}"));
    }
    if let Some(rest) = s.strip_prefix('-')
        && !rest.trim().is_empty()
        && !rest.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        let inner = translate_vrl_expr(rest, depth + 1)?;
        return Some(format!("-{inner}"));
    }
    translate_vrl_atom(s, depth + 1)
}

fn translate_vrl_if_expr(s: &str, depth: usize) -> Option<String> {
    let after_if = s[2..].trim_start();
    let open_brace = find_top_level_char(after_if, b'{')?;
    let cond_raw = after_if[..open_brace].trim();
    let after_open = &after_if[open_brace + 1..];
    let close_brace = find_matching_brace(after_open)?;
    let then_raw = after_open[..close_brace].trim();
    let rest = after_open[close_brace + 1..].trim_start();
    let after_else = rest.strip_prefix("else")?;
    if !after_else
        .as_bytes()
        .first()
        .is_some_and(|&b| b.is_ascii_whitespace() || b == b'{')
    {
        return None;
    }
    let else_part = after_else.trim_start();
    let else_hql = if else_part.starts_with("if")
        && else_part
            .as_bytes()
            .get(2)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'(')
    {
        translate_vrl_if_expr(else_part, depth + 1)?
    } else {
        let inner_after = else_part.strip_prefix('{')?;
        let end_brace = find_matching_brace(inner_after)?;
        if !inner_after[end_brace + 1..].trim().is_empty() {
            return None;
        }
        translate_vrl_expr(inner_after[..end_brace].trim(), depth + 1)?
    };
    let cond_hql = translate_vrl_expr(cond_raw, depth + 1)?;
    let then_hql = translate_vrl_expr(then_raw, depth + 1)?;
    Some(format!("if({cond_hql}, {then_hql}, {else_hql})"))
}

fn translate_vrl_atom(s: &str, depth: usize) -> Option<String> {
    if let Some(raw_inner) = s
        .strip_prefix("r'")
        .and_then(|rest| rest.strip_suffix('\''))
        && !raw_inner.contains('\'')
    {
        return Some(toml_quote(raw_inner));
    }
    if let Some(lit) = unquote_single_js_literal(s) {
        return Some(toml_quote(&lit));
    }
    if matches!(s, "true" | "false" | "null")
        || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok()
    {
        return Some(s.to_owned());
    }
    if let Some(field) = clean_vrl_expr_path(s) {
        return Some(field);
    }
    if let Some((fn_name, arg_str)) = split_vrl_call(s) {
        return translate_vrl_call(fn_name, arg_str, depth);
    }
    None
}

fn split_vrl_call(s: &str) -> Option<(&str, &str)> {
    let open = s.find('(')?;
    let prefix = s[..open].trim();
    if prefix.is_empty() || !s.ends_with(')') {
        return None;
    }
    let inner = &s[open + 1..];
    if find_closing_paren_any_quote(inner)? + 1 != inner.len() {
        return None;
    }
    let fn_name = prefix.strip_suffix('!').unwrap_or(prefix);
    if fn_name.is_empty()
        || !fn_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some((fn_name, &inner[..inner.len() - 1]))
}

fn translate_vrl_call(fn_name: &str, arg_str: &str, depth: usize) -> Option<String> {
    let raw_args = split_top_level_commas(arg_str);
    if fn_name == "sha2" {
        return translate_vrl_sha2(&raw_args, depth);
    }
    if fn_name == "ip_cidr_contains" {
        if raw_args.len() != 2 {
            return None;
        }
        let cidr = translate_vrl_expr(&raw_args[0], depth + 1)?;
        let ip = translate_vrl_expr(&raw_args[1], depth + 1)?;
        return Some(format!("cidr_match({ip}, {cidr})"));
    }
    if fn_name == "replace" && raw_args.len() == 3 {
        let is_regex = raw_args[1].trim().starts_with("r'");
        let a0 = translate_vrl_expr(&raw_args[0], depth + 1)?;
        let a1 = translate_vrl_expr(&raw_args[1], depth + 1)?;
        let a2 = translate_vrl_expr(&raw_args[2], depth + 1)?;
        let target_fn = if is_regex { "regex_replace" } else { "replace" };
        return Some(format!("{target_fn}({a0}, {a1}, {a2})"));
    }
    if fn_name == "now" {
        // (a time is a text like 2026-12-01T08:00:00Z when it is sent)
        return raw_args
            .is_empty()
            .then(|| "format_epoch_iso(now_ms())".to_owned());
    }
    if fn_name == "encode_json" {
        // (of a field that is no text, Hallow would put the JSON into quotes)
        let arg = raw_args.first()?.trim();
        let is_text = ["string", "to_string", "downcase", "upcase"]
            .iter()
            .any(|name| call_of(arg, name).is_some())
            || matches!(arg, ".message" | "body" | ".body")
            || literal(arg).is_some();
        if raw_args.len() != 1 || !is_text {
            return None;
        }
    }
    let mapped = match fn_name {
        "downcase" => "lower",
        "upcase" => "upper",
        "trim" | "strip_whitespace" => "trim",
        "encode_base64" => "base64_encode",
        "decode_base64" => "base64_decode",
        "encode_percent" => "url_encode",
        "decode_percent" => "url_decode",
        "encode_json" => "encode_json_str",
        "to_int" => "to_int",
        "to_float" => "to_float",
        "to_string" => "to_string",
        "to_bool" => "to_bool",
        "strlen" | "length" => "len",
        "contains" => "contains",
        "starts_with" => "starts_with",
        "ends_with" => "ends_with",
        "match" => "regex_match",
        "truncate" => "truncate",
        "exists" => "exists",
        "is_null" => "is_null",
        "is_empty" => "is_empty",
        "abs" => "abs",
        "floor" => "floor",
        "ceil" => "ceil",
        "round" => "round",
        "coalesce" => "coalesce",
        _ => return None,
    };
    let mut translated = Vec::with_capacity(raw_args.len());
    for arg in &raw_args {
        translated.push(translate_vrl_expr(arg, depth + 1)?);
    }
    // (with a pattern from a field, a log without that field would fit neither way)
    if mapped == "regex_match" && !translated.get(1)?.starts_with(['"', '\'']) {
        return None;
    }
    Some(format!("{mapped}({})", translated.join(", ")))
}

fn translate_vrl_sha2(raw_args: &[String], depth: usize) -> Option<String> {
    if raw_args.is_empty() || raw_args.len() > 2 {
        return None;
    }
    let src = translate_vrl_expr(&raw_args[0], depth + 1)?;
    if raw_args.len() == 1 {
        return Some(format!("sha512({src})"));
    }
    let variant_raw = raw_args[1].trim();
    let variant_val = variant_raw
        .strip_prefix("variant:")
        .map_or(variant_raw, str::trim);
    let variant = unquote_single_js_literal(variant_val)?;
    match variant.trim().to_ascii_uppercase().as_str() {
        "SHA-256" | "SHA256" => Some(format!("sha256({src})")),
        "SHA-512" | "SHA512" => Some(format!("sha512({src})")),
        _ => None,
    }
}

fn split_vrl_binary(s: &str) -> Option<(&str, &'static str, &str)> {
    const PRECEDENCE: &[&[&str]] = &[
        &["??"],
        &["||"],
        &["&&"],
        &["==", "!="],
        &["<=", ">=", "<", ">"],
        &["+", "-"],
        &["*", "/", "%"],
    ];
    for group in PRECEDENCE {
        if let Some(found) = find_rightmost_top_level_op(s, group) {
            return Some(found);
        }
    }
    None
}

fn find_rightmost_top_level_op<'a>(
    s: &'a str,
    ops: &[&'static str],
) -> Option<(&'a str, &'static str, &'a str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut found: Option<(&'a str, &'static str, &'a str)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren += 1,
            b')' if !in_single && !in_double => paren = paren.saturating_sub(1),
            b'{' if !in_single && !in_double => brace += 1,
            b'}' if !in_single && !in_double => brace = brace.saturating_sub(1),
            _ if !in_single && !in_double && paren == 0 && brace == 0 => {
                let mut matched = false;
                for &op in ops {
                    if s[i..].starts_with(op) && is_valid_binary_op_boundary(bytes, i, op) {
                        let lhs = s[..i].trim();
                        let rhs = s[i + op.len()..].trim();
                        if !lhs.is_empty() && !rhs.is_empty() {
                            found = Some((lhs, op, rhs));
                        }
                        i += op.len();
                        matched = true;
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn is_valid_binary_op_boundary(bytes: &[u8], pos: usize, op: &str) -> bool {
    if (op == "<" || op == ">") && bytes.get(pos + 1) == Some(&b'=') {
        return false;
    }
    if op == "-" {
        let prev = bytes[..pos]
            .iter()
            .rev()
            .find(|b| !b.is_ascii_whitespace())
            .copied();
        if matches!(
            prev,
            None | Some(
                b'(' | b','
                    | b'='
                    | b'!'
                    | b'<'
                    | b'>'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'/'
                    | b'%'
                    | b'&'
                    | b'|'
                    | b'?'
            )
        ) {
            return false;
        }
    }
    true
}

pub(super) fn strip_outer_parens(s: &str) -> Option<&str> {
    if !s.starts_with('(') || !s.ends_with(')') {
        return None;
    }
    let inner = &s[1..];
    if find_closing_paren_any_quote(inner)? + 1 == inner.len() {
        Some(&inner[..inner.len() - 1])
    } else {
        None
    }
}

fn find_top_level_char(s: &str, target: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren += 1,
            b')' if !in_single && !in_double => paren = paren.saturating_sub(1),
            b if b == target && !in_single && !in_double && paren == 0 => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn find_matching_brace(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'{' if !in_single && !in_double => depth += 1,
            b'}' if !in_single && !in_double => {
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

fn find_closing_paren_any_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => depth += 1,
            b')' if !in_single && !in_double => {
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

pub(super) fn split_top_level_commas(s: &str) -> Vec<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren += 1,
            b')' if !in_single && !in_double => paren = paren.saturating_sub(1),
            b'{' | b'[' if !in_single && !in_double => brace += 1,
            b'}' | b']' if !in_single && !in_double => brace = brace.saturating_sub(1),
            b',' if !in_single && !in_double && paren == 0 && brace == 0 => {
                out.push(trimmed[start..i].trim().to_owned());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(trimmed[start..].trim().to_owned());
    out
}

fn clean_vrl_expr_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix('.')?;
    let first = trimmed.as_bytes().first()?;
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn clean_vrl_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix('.')?;
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_has_no_match_is_left_out() {
        assert!(translate_vrl_expr("", 0).is_none());
        assert!(translate_vrl_expr(".a", 25).is_none());
        assert!(translate_vrl_expr("if .a { 1 }", 0).is_none());
        assert!(translate_vrl_expr("if .a { 1 } elseX { 2 }", 0).is_none());
        assert!(translate_vrl_expr("if .a { 1 } else { 2 } trailing", 0).is_none());
        assert!(translate_vrl_expr("ip_cidr_contains!(.only_one)", 0).is_none());
        assert!(translate_vrl_expr("sha2()", 0).is_none());
        assert!(translate_vrl_expr("sha2(.a, .b, .c)", 0).is_none());
        assert!(clean_vrl_expr_path(".9bad").is_none());
        assert!(clean_vrl_expr_path(".bad$").is_none());
        assert_eq!(clean_vrl_path(".bad$field"), None);
        assert!(split_vrl_call("not_a_call").is_none());
        assert!(split_vrl_call("fn(a) + fn(b)").is_none());
        assert!(split_vrl_call("bad-fn(a)").is_none());
        assert!(strip_outer_parens("(a) + (b)").is_none());
        assert!(find_matching_brace("{unclosed").is_none());
        assert!(find_top_level_char("(a{b})", b'{').is_none());
        assert!(find_closing_paren_any_quote("(')' + (").is_none());
    }
}
