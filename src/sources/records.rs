//! Logs that come as objects with fields: from Filebeat, Logstash and other clients of
//! Elasticsearch as JSON, and from Fluent Bit and Fluentd as `MessagePack`.

use super::extra_protocols::gelf_syslog_level_to_otlp;
use super::wire_protocols::MsgPackVal;
use super::{OtlpLogBatchEncoder, mini_json, severity_of_level, severity_text_to_otlp};
use crate::destinations::fields::LogFields;
use crate::destinations::severity_num_to_text;
use crate::destinations::shape::time_in;
use crate::direct_path::DirectLogRecord;
use crate::tape::MAX_KEY_BYTES;
use crate::wire::{append_len_field, encode_varint};
use std::borrow::Cow;
use std::fmt::Write as _;

/// The fields that can have the text of a log, the likeliest first. The exporter of OpenTelemetry
/// writes `"body": {"text": "…"}`.
pub(crate) const TEXTS: [&str; 5] = ["message", "log", "MESSAGE", "msg", "body"];
const BODY: usize = 4;
/// Objects and lists inside each other are taken apart up to this depth, and until there are this
/// many fields.
const MAX_DEPTH: usize = 16;
const MAX_FIELDS: usize = 500;

/// What is known about a log besides its object.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Around<'a> {
    pub(super) sender: Sender,
    /// For a log that does not name its service.
    pub(super) service: &'a str,
    pub(super) time_ns: u64,
    pub(super) attributes: &'a [(&'a [u8], &'a [u8])],
}

/// Who has names of its own for what is in a log.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Sender {
    #[default]
    Any,
    /// The kind of agent says more than the service that is meant for all of them.
    Beats,
    Datadog,
    /// The exporter of the OpenTelemetry Collector for Elasticsearch, which puts the fields of a
    /// log and of its resource into objects.
    Collector,
}

/// How sure it is that a field names the service. The surest comes first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    Itself,
    Field,
    Container,
    Agent,
    #[default]
    NotYet,
}

/// Turns objects into logs. It keeps its buffers from one log to the next.
#[derive(Default)]
pub(super) struct Records {
    sender: Sender,
    /// There were fields that mean something else if the sender is [`Sender::Collector`].
    may_be_collector: bool,
    service: String,
    named: Named,
    severity: String,
    severity_number: u8,
    time_ns: u64,
    /// The time is in the field that is only for that.
    is_sure_of_time: bool,
    /// How many objects and lists the next value is in.
    depth: usize,
    /// The number of fields from inside those, and the length of their names. The names must not
    /// make a small log a huge one.
    inside: usize,
    names_len: usize,
    max_names_len: usize,
    attributes: Attributes,
    name: String,
}

impl Records {
    /// Add the log that is this JSON `object`: its message is the text, and all else are fields.
    /// One without a message has the object itself as its text.
    pub(super) fn push_json(
        &mut self,
        enc: &mut OtlpLogBatchEncoder,
        object: &[u8],
        around: &Around<'_>,
    ) {
        self.clear(around.sender, object.len());
        let mut texts = [&b""[..]; TEXTS.len()];
        let mut name = std::mem::take(&mut self.name);
        let is_object = mini_json::for_each_object_field(object, |field, value| {
            self.add_member(&mut name, field, value, &mut texts);
        });
        if self.may_be_collector && self.sender == Sender::Collector {
            // What says so came after the fields that it is about.
            self.name = name;
            let sender = Sender::Collector;
            return self.push_json(enc, object, &Around { sender, ..*around });
        }
        if !is_object {
            self.clear(around.sender, 0);
            texts = [b""; TEXTS.len()];
        }
        let is_text = |value: &&[u8]| value.starts_with(b"\"") && *value != b"\"\"";
        let at = texts.iter().position(is_text);
        for (n, value) in texts.iter().enumerate() {
            if Some(n) != at {
                TEXTS[n].clone_into(&mut name);
                self.add_json(&mut name, value);
            }
        }
        self.name = name;
        match at {
            Some(at) => self.push(enc, mini_json::value_text(texts[at]).as_bytes(), around),
            None => self.push(enc, object, around),
        }
    }

    /// Add a member of the whole object, or put it to the `texts` that it may have.
    fn add_member<'o>(
        &mut self,
        name: &mut String,
        field: &str,
        value: &'o [u8],
        texts: &mut [&'o [u8]; TEXTS.len()],
    ) {
        let field = match (self.sender, field) {
            (Sender::Datadog, "hostname") => "host",
            (Sender::Datadog, "ddsource") => "dd.source",
            (Sender::Datadog, "ddtags") => "dd.tags",
            // (the first is only for Logstash, which does not pass it on)
            (Sender::Beats, "@metadata")
            | (Sender::Collector, "severity_number" | "observed_timestamp") => return,
            (Sender::Any, "observed_timestamp") => {
                self.sender = Sender::Collector;
                return;
            }
            (Sender::Any, "attributes" | "resource" | "severity_number") => {
                self.may_be_collector = true;
                field
            }
            (Sender::Collector, "attributes") => return self.add_members(name, value),
            (Sender::Collector, "resource") => {
                let _ = mini_json::for_each_object_field(value, |inner, value| {
                    if inner == "attributes" {
                        self.add_members(name, value);
                    }
                });
                return;
            }
            (_, field) => field,
        };
        field.clone_into(name);
        match TEXTS.iter().position(|text| *text == field) {
            Some(BODY) if value.starts_with(b"{") => {
                let _ = mini_json::for_each_object_field(value, |inner, value| {
                    if inner == "text" {
                        texts[BODY] = value;
                    } else {
                        let _ = write!(name, ".{inner}");
                        self.add_json(name, value);
                        name.truncate(field.len());
                    }
                });
            }
            Some(at) => texts[at] = value,
            None => self.add_json(name, value),
        }
    }

    /// Add the members of an object as if they were not in it.
    fn add_members(&mut self, name: &mut String, object: &[u8]) {
        let _ = mini_json::for_each_object_field(object, |inner, value| {
            inner.clone_into(name);
            self.add_json(name, value);
        });
    }

    /// [`Self::push_json`] for a record of Fluent Bit or Fluentd.
    pub(super) fn push_fluent(
        &mut self,
        enc: &mut OtlpLogBatchEncoder,
        record: &MsgPackVal,
        around: &Around<'_>,
    ) {
        self.clear(around.sender, size_of(record));
        let mut texts = [&MsgPackVal::Nil; TEXTS.len()];
        let mut name = std::mem::take(&mut self.name);
        if let MsgPackVal::Map(pairs) = record {
            for (key, value) in pairs {
                name.clear();
                push_key(&mut name, key);
                match TEXTS.iter().position(|text| *text == name) {
                    Some(at) => texts[at] = value,
                    None => self.add_fluent(&mut name, value),
                }
            }
        }
        let at = texts.iter().position(|value| text_of(value).is_some());
        for (n, value) in texts.iter().enumerate() {
            if Some(n) != at {
                TEXTS[n].clone_into(&mut name);
                self.add_fluent(&mut name, value);
            }
        }
        self.name = name;
        match at.and_then(|at| text_of(texts[at])) {
            Some(text) => self.push(enc, text, around),
            None => self.push(enc, record.to_json_string().as_bytes(), around),
        }
    }

    /// Get ready for a log of `len` bytes.
    fn clear(&mut self, sender: Sender, len: usize) {
        self.sender = sender;
        self.may_be_collector = false;
        (self.inside, self.names_len) = (0, 0);
        self.max_names_len = 1024 + 8 * len;
        self.service.clear();
        self.named = Named::NotYet;
        self.severity.clear();
        self.time_ns = 0;
        self.is_sure_of_time = false;
        self.attributes.otlp.clear();
    }

    fn push(&self, enc: &mut OtlpLogBatchEncoder, text: &[u8], around: &Around<'_>) {
        let service = match self.named {
            Named::NotYet => around.service,
            Named::Agent if around.sender != Sender::Beats => around.service,
            _ => &self.service,
        };
        let (severity_number, severity_text) = match &*self.severity {
            "" => (9, "INFO"),
            severity => (self.severity_number, severity),
        };
        enc.push_direct(
            &DirectLogRecord {
                timestamp_ns: match around.time_ns {
                    0 => self.time_ns,
                    time => time,
                },
                severity_number,
                severity_text: severity_text.as_bytes(),
                service_name: service.as_bytes(),
                // (Docker keeps the end of the line)
                body: text.strip_suffix(b"\n").unwrap_or(text),
            },
            &LogFields {
                list: around.attributes,
                record: &self.attributes.otlp,
                ..LogFields::default()
            },
        );
    }

    /// Add the parts of an object or a list. They get names such as `host.name` and `tags.0`, like
    /// those of the step `parse_json`. If that is too much, the `whole` is one field.
    fn add_parts(
        &mut self,
        name: &mut String,
        add: impl FnOnce(&mut Self, &mut String),
        whole: impl FnOnce() -> String,
    ) {
        let before = (self.attributes.otlp.len(), self.inside, self.names_len);
        self.depth += 1;
        if self.depth <= MAX_DEPTH {
            add(self, name);
        }
        self.depth -= 1;
        if self.depth == MAX_DEPTH || self.has_too_much() {
            self.attributes.otlp.truncate(before.0);
            (self.inside, self.names_len) = (before.1, before.2);
            self.add_text(name, &whole());
        }
    }

    const fn has_too_much(&self) -> bool {
        self.inside > MAX_FIELDS || self.names_len > self.max_names_len
    }

    /// Add what is at `name`.
    fn add_json(&mut self, name: &mut String, value: &[u8]) {
        let whole = || mini_json::value_as_string(value);
        match value.first() {
            Some(b'{') => {
                let add = |log: &mut Self, name: &mut String| {
                    let end = name.len();
                    let _ = mini_json::for_each_object_field(value, |inner, value| {
                        let _ = write!(name, ".{inner}");
                        log.add_json(name, value);
                        name.truncate(end);
                    });
                };
                self.add_parts(name, add, whole);
            }
            Some(b'[') => {
                let add = |log: &mut Self, name: &mut String| {
                    let (end, mut at) = (name.len(), 0);
                    let _ = mini_json::for_each_array_item(value, |value| {
                        let _ = write!(name, ".{at}");
                        log.add_json(name, value);
                        name.truncate(end);
                        at += 1;
                    });
                };
                self.add_parts(name, add, whole);
            }
            Some(b'n') | None => {}
            Some(_) => match Simple::of(value) {
                Simple::Text(text) => self.add_text(name, &text),
                Simple::Int(_) | Simple::Float(_)
                    if self.is_time(name, &mini_json::value_text(value)) => {}
                simple => self.add(name, &simple),
            },
        }
    }

    fn add_fluent(&mut self, name: &mut String, value: &MsgPackVal) {
        let whole = || value.to_json_string();
        match value {
            MsgPackVal::Map(pairs) => {
                let add = |log: &mut Self, name: &mut String| {
                    let end = name.len();
                    for (inner, value) in pairs {
                        name.push('.');
                        push_key(name, inner);
                        log.add_fluent(name, value);
                        name.truncate(end);
                    }
                };
                self.add_parts(name, add, whole);
            }
            MsgPackVal::Array(items) => {
                let add = |log: &mut Self, name: &mut String| {
                    let end = name.len();
                    for (at, value) in items.iter().enumerate() {
                        let _ = write!(name, ".{at}");
                        log.add_fluent(name, value);
                        name.truncate(end);
                    }
                };
                self.add_parts(name, add, whole);
            }
            MsgPackVal::Nil => {}
            MsgPackVal::Bool(yes) => self.add(name, &Simple::Bool(*yes)),
            MsgPackVal::Int(number) => self.add(name, &Simple::Int(*number)),
            MsgPackVal::Uint(number) => match i64::try_from(*number) {
                Ok(number) => self.add(name, &Simple::Int(number)),
                Err(_) => self.add_text(name, &number.to_string()),
            },
            MsgPackVal::Float(number) => self.add(name, &Simple::Float(*number)),
            MsgPackVal::Str(text) => self.add_text(name, text),
            MsgPackVal::Bin(bytes) => self.add_text(name, &String::from_utf8_lossy(bytes)),
            MsgPackVal::Ext(..) => self.add_text(name, &whole()),
        }
    }

    /// Whether `name` is only there to say when it happened.
    fn is_time(&mut self, name: &str, text: &str) -> bool {
        let is_sure = name == "@timestamp";
        let may_be = matches!(name, "timestamp" | "time" | "date" | "ts") && self.time_ns == 0;
        if (is_sure || may_be)
            && !self.is_sure_of_time
            && let Some(time) = time_in(text.as_bytes())
        {
            self.time_ns = time;
            self.is_sure_of_time = is_sure;
            return is_sure;
        }
        false
    }

    /// Whether `name` only says which service it is.
    fn is_service(&mut self, name: &str, text: &str) -> bool {
        let named = match name {
            "service.name" => Named::Itself,
            "service" | "service_name" => Named::Field,
            "kubernetes.container_name"
            | "kubernetes.container.name"
            | "k8s.container.name"
            | "container.name"
            | "container_name" => Named::Container,
            "agent.type" => Named::Agent,
            _ => return false,
        };
        // (Docker writes `/name`)
        let text = text.strip_prefix('/').unwrap_or(text);
        if named < self.named && !text.is_empty() {
            self.named = named;
            text.clone_into(&mut self.service);
        }
        let is_only_that =
            name == "service.name" || (self.sender == Sender::Datadog && name == "service");
        is_only_that && !text.is_empty()
    }

    fn add_text(&mut self, name: &str, text: &str) {
        if self.is_time(name, text) || self.is_service(name, text) {
            return;
        }
        let is_only_severity = match self.sender {
            Sender::Datadog => name == "status",
            Sender::Collector => name == "severity_text",
            Sender::Any | Sender::Beats => false,
        };
        if is_only_severity {
            self.severity_number = severity_text_to_otlp(text);
            return text.clone_into(&mut self.severity);
        }
        match name {
            _ if self.severity.is_empty() && is_severity(name) => {
                self.severity_number = severity_text_to_otlp(text);
                text.clone_into(&mut self.severity);
            }
            // (of journald)
            "PRIORITY" if self.severity.is_empty() => {
                if let Ok(level) = text.parse() {
                    let (number, text) = gelf_syslog_level_to_otlp(level);
                    self.severity_number = number;
                    self.severity.push_str(&String::from_utf8_lossy(text));
                }
            }
            _ => {}
        }
        if self.has_place_for(name) {
            self.attributes.add_text(name, text);
        }
    }

    /// Add a number or yes / no.
    fn add(&mut self, name: &str, value: &Simple<'_>) {
        if let Simple::Int(level) = value
            && self.severity.is_empty()
            && is_severity(name)
            && let Some(number) = severity_of_level(*level)
        {
            self.severity_number = number;
            self.severity.push_str(severity_num_to_text(number));
        }
        if self.has_place_for(name) {
            self.attributes.add(name, value);
        }
    }

    fn has_place_for(&mut self, name: &str) -> bool {
        if self.depth > 0 {
            // (rules do not take a longer name)
            let is_too_long = name.len() > MAX_KEY_BYTES;
            self.inside += if is_too_long { MAX_FIELDS + 1 } else { 1 };
            self.names_len += name.len();
        }
        self.depth == 0 || !self.has_too_much()
    }
}

pub(crate) const SEVERITIES: [&str; 6] = [
    "log.level",
    "severity",
    "severity_text",
    "level",
    "loglevel",
    "otel.log.severity.text",
];

/// Whether a field with this name says how bad it is.
pub(crate) fn is_severity(name: &str) -> bool {
    SEVERITIES.contains(&name)
}

/// The attributes of a log in OTLP, on their way to one.
#[derive(Debug, Default)]
pub(crate) struct Attributes {
    pub(crate) otlp: Vec<u8>,
    value: Vec<u8>,
    pair: Vec<u8>,
}

impl Attributes {
    pub(crate) fn add_text(&mut self, name: &str, text: &str) {
        self.add(name, &Simple::Text(Cow::Borrowed(text)));
    }

    /// Add a value in JSON that is not taken apart.
    pub(crate) fn add_json(&mut self, name: &str, value: &[u8]) {
        self.add(name, &Simple::of(value));
    }

    fn add(&mut self, name: &str, value: &Simple<'_>) {
        self.value.clear();
        value.append_to(&mut self.value);
        self.pair.clear();
        append_len_field(1, name.as_bytes(), &mut self.pair);
        append_len_field(2, &self.value, &mut self.pair);
        append_len_field(6, &self.pair, &mut self.otlp);
    }
}

/// A value in JSON as OTLP can have it.
enum Simple<'j> {
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(Cow<'j, str>),
}

impl<'j> Simple<'j> {
    fn of(value: &'j [u8]) -> Self {
        let text = mini_json::value_text(value);
        match value.first() {
            Some(b't') => Self::Bool(true),
            Some(b'f') => Self::Bool(false),
            Some(b'-' | b'0'..=b'9') => {
                if let Ok(number) = text.parse() {
                    return Self::Int(number);
                }
                match text.parse() {
                    // (a larger whole number would lose digits)
                    Ok(number) if text.contains(['.', 'e', 'E']) => Self::Float(number),
                    _ => Self::Text(text),
                }
            }
            _ => Self::Text(text),
        }
    }

    /// Append it as an `AnyValue`.
    fn append_to(&self, any: &mut Vec<u8>) {
        match self {
            Self::Bool(yes) => any.extend_from_slice(&[2 << 3, u8::from(*yes)]),
            Self::Int(number) => {
                any.push(3 << 3);
                encode_varint(number.cast_unsigned(), any);
            }
            Self::Float(number) => {
                any.push((4 << 3) | 1);
                any.extend_from_slice(&number.to_le_bytes());
            }
            Self::Text(text) => append_len_field(1, text.as_bytes(), any),
        }
    }
}

/// Append the OTLP `AnyValue` of something in JSON.
pub(crate) fn append_json_as_any(json: &[u8], any: &mut Vec<u8>) {
    let mut inside = Vec::new();
    match json.first() {
        Some(b'{') => {
            mini_json::for_each_object_field(json, |name, value| {
                let (mut pair, mut any) = (Vec::new(), Vec::new());
                append_len_field(1, name.as_bytes(), &mut pair);
                append_json_as_any(value, &mut any);
                append_len_field(2, &any, &mut pair);
                append_len_field(1, &pair, &mut inside);
            });
            append_len_field(6, &inside, any);
        }
        Some(b'[') => {
            mini_json::for_each_array_item(json, |value| {
                let mut any = Vec::new();
                append_json_as_any(value, &mut any);
                append_len_field(1, &any, &mut inside);
            });
            append_len_field(5, &inside, any);
        }
        Some(b'n') | None => {}
        Some(_) => Simple::of(json).append_to(any),
    }
}

fn text_of(value: &MsgPackVal) -> Option<&[u8]> {
    match value {
        MsgPackVal::Str(text) if !text.is_empty() => Some(text.as_bytes()),
        MsgPackVal::Bin(text) if !text.is_empty() => Some(text),
        _ => None,
    }
}

/// About how many bytes `value` had on its way here./// About how many bytes `value` had on its way here.
fn size_of(value: &MsgPackVal) -> usize {
    1 + match value {
        MsgPackVal::Str(text) => text.len(),
        MsgPackVal::Bin(bytes) | MsgPackVal::Ext(_, bytes) => bytes.len(),
        MsgPackVal::Array(items) => items.iter().map(size_of).sum(),
        MsgPackVal::Map(pairs) => pairs.iter().map(|(k, v)| size_of(k) + size_of(v)).sum(),
        _ => 0,
    }
}

fn push_key(name: &mut String, key: &MsgPackVal) {
    match key {
        MsgPackVal::Str(key) => name.push_str(key),
        MsgPackVal::Bin(key) => name.push_str(&String::from_utf8_lossy(key)),
        other => name.push_str(&other.to_json_string()),
    }
}

/// The logs of a batch as `service severity text | fields`, with their times if they are old.
#[cfg(test)]
pub(super) fn seen(otlp: &[u8]) -> Vec<String> {
    let mut logs = Vec::new();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let _ = crate::wire::scan_export_logs_request(otlp, |log| {
        let mut line = [log.service_name, log.severity_text, log.body]
            .map(text)
            .join(" ");
        if log.time_unix_nano < 1_760_000_000_000_000_000 {
            let _ = write!(line, " @{}", log.time_unix_nano);
        }
        line.push_str(" |");
        LogFields::of(&log).for_each(|name, value| {
            if name != b"service.name" {
                let mut json = Vec::new();
                value.push_json(&mut json);
                let _ = write!(line, " {}={}", text(name), text(&json));
            }
        });
        logs.push(line);
    });
    logs
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn json(object: &str, around: &Around<'_>) -> String {
        let mut enc = OtlpLogBatchEncoder::new("hallow.test");
        Records::default().push_json(&mut enc, object.as_bytes(), around);
        seen(&enc.finish().unwrap().0).remove(0)
    }

    fn any(object: &str) -> String {
        let around = Around {
            service: "usual",
            ..Around::default()
        };
        json(object, &around)
    }

    #[test]
    fn an_object_becomes_a_text_with_fields() {
        // As Filebeat sends it.
        assert_eq!(
            any(
                r#"{"@timestamp":"2023-11-14T22:13:20.500Z","message":"paid\n","log":{"level":"warning","file":{"path":"/a"}},"service":{"name":"shop"},"tags":["x",7],"ok":true,"none":null,"ms":1.5,"big":18446744073709551615,"empty":[]}"#
            ),
            r#"shop warning paid @1700000000500000000 | tags.0="x" tags.1=7 ok=true ms=1.5 big="18446744073709551615" log.level="warning" log.file.path="/a""#
        );
        // Without a message the text is all of it.
        assert_eq!(
            any(r#"{"a":{"b":-1},"message":""}"#),
            r#"usual INFO {"a":{"b":-1},"message":""} | a.b=-1 message="""#
        );
        // Only one of them is the text.
        assert_eq!(
            any(r#"{"msg":"two","log":"one","level":"ERROR"}"#),
            r#"usual ERROR one | level="ERROR" msg="two""#
        );
        // As the exporter of OpenTelemetry writes it.
        assert_eq!(
            any(
                r#"{"@timestamp":"1700000000500.000007","observed_timestamp":"1","severity_text":"error","severity_number":17,"attributes":{"message":"no","n":{"m":1}},"resource":{"attributes":{"service.name":"web","host.name":"h"},"schema_url":"x"},"scope":{"name":"s"},"body":{"text":"hi","x":1}}"#
            ),
            r#"web error hi @1700000000500000007 | message="no" n.m=1 host.name="h" scope.name="s" body.x=1"#
        );
        assert_eq!(any("{\"a\":1,"), "usual INFO {\"a\":1, |");
        assert_eq!(any("7"), "usual INFO 7 |");
    }

    #[test]
    fn the_surest_name_and_time_win() {
        assert_eq!(
            any(
                r#"{"message":"a","timestamp":"2023-11-14T22:13:20Z","agent":{"type":"filebeat"},"kubernetes":{"container":{"name":"web"}}}"#
            ),
            r#"web INFO a @1700000000000000000 | timestamp="2023-11-14T22:13:20Z" agent.type="filebeat" kubernetes.container.name="web""#
        );
        assert_eq!(
            any(
                r#"{"message":"a","@timestamp":1700000000,"time":"1","service":"b","agent":{"type":"x"}}"#
            ),
            r#"b INFO a @1700000000000000000 | time="1" service="b" agent.type="x""#
        );
        assert_eq!(
            any(r#"{"message":"a","ts":1700000000.25,"container_name":"/box","PRIORITY":"3"}"#),
            r#"box ERROR a @1700000000250000000 | ts=1700000000.25 container_name="/box" PRIORITY="3""#
        );
        let agent = r#"{"message":"a","agent.type":"filebeat"}"#;
        assert!(any(agent).starts_with("usual INFO a |"));
        let beats = Around {
            sender: Sender::Beats,
            ..Around::default()
        };
        assert!(json(agent, &beats).starts_with("filebeat INFO a |"));
        let datadog = Around {
            sender: Sender::Datadog,
            attributes: &[(b"from", b"list")],
            ..Around::default()
        };
        assert_eq!(
            json(
                r#"{"message":"a","service":"b","status":"warn","hostname":"h","ddsource":"s","ddtags":"t:1","timestamp":1700000000000}"#,
                &datadog
            ),
            r#"b warn a @1700000000000000000 | from="list" host="h" dd.source="s" dd.tags="t:1" timestamp=1700000000000"#
        );
    }

    #[test]
    fn a_small_log_does_not_become_a_huge_one() {
        let name = "n".repeat(250);
        let many = vec!["1"; 5000].join(",");
        let log = any(&format!(
            r#"{{"message":"a","{name}":{{"b":[{many}],"c":2}},"d":[3]}}"#
        ));
        assert_eq!(
            log,
            format!(r#"usual INFO a | {name}.b="[{many}]" {name}.c=2 d.0=3"#)
        );
        let deep = format!("{}1{}", "[".repeat(20), "]".repeat(20));
        assert_eq!(
            any(&format!(r#"{{"message":"a","x":{deep}}}"#)),
            format!(r#"usual INFO a | x{}="[[[[1]]]]""#, ".0".repeat(16))
        );
        // (rules do not take such a name)
        let inner = "n".repeat(256);
        assert_eq!(
            any(&format!(r#"{{"message":"a","x":{{"{inner}":1}}}}"#)),
            format!(r#"usual INFO a | x="{{\"{inner}\":1}}""#)
        );
    }

    #[test]
    fn a_record_of_fluent_bit_becomes_a_text_with_fields() {
        let text = |text: &str| MsgPackVal::Str(text.to_owned());
        let map = |pairs: &[(&str, MsgPackVal)]| {
            let pairs = pairs
                .iter()
                .map(|(name, value)| (text(name), value.clone()));
            MsgPackVal::Map(pairs.collect())
        };
        let around = Around {
            service: "kube.app",
            time_ns: 1_700_000_000_000_000_000,
            attributes: &[(b"fluent.tag", b"kube.app")],
            ..Around::default()
        };
        let kubernetes = map(&[
            ("container_name", text("web")),
            ("labels", map(&[("app.kubernetes.io/name", text("shop"))])),
        ]);
        let list = MsgPackVal::Array(vec![MsgPackVal::Uint(1), MsgPackVal::Uint(u64::MAX)]);
        let mut enc = OtlpLogBatchEncoder::new("hallow.test");
        let mut records = Records::default();
        let whole = map(&[
            ("cpu", MsgPackVal::Float(0.5)),
            ("up", MsgPackVal::Bool(true)),
        ]);
        for record in [
            map(&[
                ("log", MsgPackVal::Bin(b"paid\n".to_vec())),
                ("time", text("2001-01-01T00:00:00Z")),
                ("kubernetes", kubernetes),
                ("list", list),
                ("none", MsgPackVal::Nil),
                ("less", MsgPackVal::Int(-2)),
            ]),
            whole,
            MsgPackVal::Nil,
        ] {
            records.push_fluent(&mut enc, &record, &around);
        }
        assert_eq!(
            seen(&enc.finish().unwrap().0),
            [
                r#"web INFO paid @1700000000000000000 | fluent.tag="kube.app" time="2001-01-01T00:00:00Z" kubernetes.container_name="web" kubernetes.labels.app.kubernetes.io/name="shop" list.0=1 list.1="18446744073709551615" less=-2"#,
                r#"kube.app INFO {"cpu":0.5,"up":true} @1700000000000000000 | fluent.tag="kube.app" cpu=0.5 up=true"#,
                r#"kube.app INFO null @1700000000000000000 | fluent.tag="kube.app""#,
            ]
        );
    }
}
