//! What a log looks like at its destination: the names of its parts and fields, its labels, and the
//! settings with `${…}` in them.

use super::fields::{LogFields, Value};
use super::http_sinks::format_iso8601_utc_ms;
use super::{
    DestinationConfig, DestinationKind, ExtractedLog, FieldsForm, severity_num_to_text, utf8_lossy,
};
use crate::direct_path::push_json_bytes_lossy;
use crate::expr::{TemplatePart, template_parts};
use crate::sources::elastic::service_of_index;
use crate::sources::{mini_json, unix_now_ns};
use crate::tape::{YEAR_FROM_CLOCK, is_inside, parse_timestamp_ns};
use crate::wire::{LogRecordView, scan_export_logs_request};
use chrono::DateTime;
use chrono::format::{Item, StrftimeItems};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::ops::Range;

/// The value of `attributes_field` for fields that stand next to the text.
pub(crate) const NEXT_TO_TEXT: &str = ".";
/// The value of `attributes_field` for a Loki that keeps them with each line.
pub(crate) const LOKI_METADATA: &str = "structured_metadata";
/// What a log from Splunk says about itself, which it keeps when it goes on to Splunk.
pub(crate) const SPLUNK_SOURCE: &str = "splunk.source";
pub(crate) const SPLUNK_SOURCETYPE: &str = "splunk.sourcetype";
/// What `names` calls the parts that every log has.
const PARTS: [&str; 5] = ["time", "service", "severity", "severity_number", "text"];

// ============================================================================
// 1. Settings with ${…}
// ============================================================================

fn is_blank(setting: &str) -> bool {
    setting.trim().is_empty()
}

/// How `${date}` and `${time:%Y.%m.%d}` write the time of a log.
pub(crate) fn time_form(name: &str) -> Option<&str> {
    match name {
        "date" => Some("%Y-%m-%d"),
        _ => name.strip_prefix("time:"),
    }
}

/// `${field:level}` is the field `level` of a log, and not its severity.
pub(crate) fn field_in(name: &str) -> &str {
    name.strip_prefix("field:").unwrap_or(name)
}

pub(crate) fn is_service_or_severity(name: &str) -> bool {
    matches!(name, "service" | "service.name" | "severity" | "level")
}

/// Whether `template` needs more of a log than its service and its severity.
pub(crate) fn needs_more_than_service(template: &str) -> bool {
    names_in(template).any(|name| !is_service_or_severity(name))
}

/// Whether `template` has a time in it.
pub(crate) fn has_time(template: &str) -> bool {
    names_in(template).any(|name| time_form(name).is_some())
}

pub(crate) fn names_in(template: &str) -> impl Iterator<Item = &str> {
    template_parts(template).filter_map(|part| match part {
        TemplatePart::Name(name) => Some(name),
        TemplatePart::Text(_) => None,
    })
}

/// `template` with what `value_of` says. Nothing if a value is missing.
pub(crate) fn fill<'v>(
    template: &str,
    value_of: impl Fn(&str) -> Option<Cow<'v, str>>,
) -> Option<String> {
    let mut out = String::with_capacity(template.len());
    for part in template_parts(template) {
        match part {
            TemplatePart::Text(text) => out.push_str(text),
            TemplatePart::Name(name) => {
                out.push_str(&value_of(name).filter(|value| !value.is_empty())?);
            }
        }
    }
    Some(out)
}

impl ExtractedLog {
    /// The value of `${name}`.
    pub(super) fn value_of(&self, name: &str) -> Option<Cow<'_, str>> {
        match name {
            "service" | "service.name" => return Some(Cow::Borrowed(&self.service_name)),
            "severity" | "level" => return Some(Cow::Borrowed(&self.severity_text)),
            _ => {}
        }
        if let Some(form) = time_form(name) {
            let time = i64::try_from(self.time_ns()).ok()?;
            let mut text = String::new();
            write!(
                text,
                "{}",
                DateTime::from_timestamp_nanos(time).format(form)
            )
            .ok()?;
            return Some(Cow::Owned(text));
        }
        let mut named = self.named.iter();
        named
            .find(|(field, _)| field == field_in(name))
            .map(|(_, value)| Cow::Borrowed(value.as_str()))
    }

    /// When it happened, or now if nobody knows.
    fn time_ns(&self) -> u64 {
        match self.timestamp_ns {
            0 => unix_now_ns(),
            time => time,
        }
    }
}

// ============================================================================
// 2. The logs of a batch
// ============================================================================

/// What a destination wants of each log.
pub(super) struct Wanted<'c> {
    fields: FieldsForm,
    document: Option<Document<'c>>,
    /// The fields that `${…}` in the settings names.
    named: Vec<&'c str>,
}

impl<'c> Wanted<'c> {
    pub(super) fn of(cfg: &'c DestinationConfig) -> Self {
        let of_splunk: &[&str] = match cfg.kind {
            DestinationKind::SplunkHec => cfg.kept_of_splunk(),
            DestinationKind::SplunkS2s => &[SPLUNK_SOURCE, SPLUNK_SOURCETYPE, "host", "host.name"],
            DestinationKind::Syslog => &super::wire_sinks::SYSLOG_HEADER,
            _ => &[],
        };
        let mut named: Vec<&str> = cfg
            .templates()
            .flat_map(|(_, template)| names_in(template))
            .filter(|name| !is_service_or_severity(name) && time_form(name).is_none())
            .map(field_in)
            .chain(of_splunk.iter().copied())
            .collect();
        named.sort_unstable();
        named.dedup();
        let document = Document::of(cfg);
        let fields = match FieldsForm::of(cfg) {
            // (they are in the document)
            FieldsForm::Json(_) if document.is_some() && cfg.kind != DestinationKind::Loki => {
                FieldsForm::None
            }
            _ if document.as_ref().is_some_and(|document| document.is_beside) => {
                FieldsForm::SplunkHost
            }
            form => form,
        };
        Self {
            fields,
            document,
            named,
        }
    }

    /// Only its time, severity, service and text.
    pub(super) const fn text_only() -> Self {
        Self {
            fields: FieldsForm::None,
            document: None,
            named: Vec::new(),
        }
    }

    /// What it takes to find out where each log goes.
    pub(super) fn to_name(cfg: &'c DestinationConfig) -> Self {
        Self {
            named: Self::of(cfg).named,
            ..Self::text_only()
        }
    }

    pub(super) fn logs(&self, otlp_wire: &[u8]) -> Vec<ExtractedLog> {
        let mut out = Vec::new();
        let _ = scan_export_logs_request(otlp_wire, |rec| out.push(self.log(&rec)));
        out
    }

    pub(super) fn log(&self, rec: &LogRecordView<'_>) -> ExtractedLog {
        let text_or = |text: &[u8], other: &str| match text {
            b"" => other.to_owned(),
            text => utf8_lossy(text).into_owned(),
        };
        let mut log = ExtractedLog {
            timestamp_ns: match rec.time_unix_nano {
                0 => rec.observed_time_unix_nano,
                time => time,
            },
            severity_number: rec.severity_number,
            severity_text: text_or(rec.severity_text, severity_num_to_text(rec.severity_number)),
            service_name: text_or(rec.service_name, "unknown"),
            body: utf8_lossy(rec.body).into_owned(),
            ..ExtractedLog::default()
        };
        let fields = LogFields::of(rec);
        log.fields = self.fields.encode(&fields);
        if !self.named.is_empty() {
            fields.for_each(|name, value| {
                if let Some(wanted) = self.named.iter().find(|wanted| wanted.as_bytes() == name) {
                    let value = utf8_lossy(&value.text()).into_owned();
                    log.named.push(((*wanted).to_owned(), value));
                }
            });
        }
        if let Some(document) = &self.document {
            let object = document.write(&log, &fields);
            if document.is_beside {
                if let Some(members) = object
                    .strip_prefix('{')
                    .and_then(|rest| rest.strip_suffix('}'))
                    && !members.is_empty()
                {
                    log.fields.splice(..0, format!(",{members}").into_bytes());
                }
            } else {
                log.document = object;
            }
        }
        log
    }
}

/// The logs of a batch, with what `cfg` wants of each.
pub(super) fn logs_for(cfg: &DestinationConfig, otlp_wire: &[u8]) -> Vec<ExtractedLog> {
    Wanted::of(cfg).logs(otlp_wire)
}

// ============================================================================
// 3. Each log as a JSON object
// ============================================================================

/// One JSON object for each log, with the names that its readers know.
struct Document<'c> {
    kind: DestinationKind,
    time: &'c str,
    time_form: TimeForm,
    service: &'c str,
    severity: &'c str,
    severity_number: &'c str,
    text: &'c str,
    /// The object that the fields are in, `.` if they stand next to the text, or nothing.
    fields: &'c str,
    /// The object for the fields that say where the log is from, or nothing if they are with the others.
    resource: &'c str,
    /// Other names for fields. One without a name is left out.
    renamed: Vec<(&'c [u8], &'c [u8])>,
    /// The settings say what it looks like.
    is_own: bool,
    /// Its members are the indexed fields of a Splunk event, next to the text. There a value is not
    /// an object.
    is_beside: bool,
    /// The name of a data stream of logs in Elasticsearch, whose parts are in each document too.
    stream: Option<&'c str>,
}

/// How the time of a log is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimeForm {
    /// `2026-12-29T08:12:34.443Z`
    Text,
    Seconds,
    Milliseconds,
}

impl TimeForm {
    fn of(setting: &str) -> Option<Self> {
        match setting.trim() {
            "" | "iso" => Some(Self::Text),
            "seconds" => Some(Self::Seconds),
            "milliseconds" => Some(Self::Milliseconds),
            _ => None,
        }
    }

    /// The time since 1970. Seconds have as many digits after the point as it has.
    fn number(self, ns: u64) -> String {
        if matches!(self, Self::Milliseconds) {
            return (ns / 1_000_000).to_string();
        }
        let text = format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000);
        text.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

/// The members of a JSON object. No name is there twice.
#[derive(Default)]
pub(crate) struct Members {
    /// A value that has others in it is a text, but for a list of simple ones.
    is_simple: bool,
    pub(crate) text: Vec<u8>,
    names: Vec<Range<usize>>,
    list: Option<List>,
}

/// A list that comes item by item, as the fields `tags.0` and `tags.1`.
struct List {
    name: Vec<u8>,
    /// What comes after the name, such as `0` or `0.id`, and the value.
    items: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The number at the start of a name, and what comes after the dot behind it.
pub(crate) fn number_first(name: &[u8]) -> Option<(usize, &[u8])> {
    let end = memchr::memchr(b'.', name).unwrap_or(name.len());
    let number = std::str::from_utf8(&name[..end]).ok()?;
    let is_number = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    let rest = name.get(end + 1..).unwrap_or(&[]);
    Some((number.parse().ok().filter(|_| is_number)?, rest))
}

/// Where the name of the list ends, if `name` is that of its first item.
fn start_of_list(name: &[u8]) -> Option<usize> {
    let end = memchr::memmem::find(name, b".0").filter(|end| *end > 0)?;
    let is_first = matches!(name.get(end + 2), None | Some(b'.'));
    // (a number before it is no name of a list: `10.0.0.1`)
    let last = name[..end].rsplit(|b| *b == b'.').next()?;
    (is_first && !last.iter().all(u8::is_ascii_digit)).then_some(end)
}

/// The JSON of a list, or nothing if these are not all its items.
fn list_json(mut items: &[(&[u8], &[u8])]) -> Option<Vec<u8>> {
    let mut out = vec![b'['];
    let mut next = 0;
    while let Some(((name, value), others)) = items.split_first() {
        let (at, rest) = number_first(name)?;
        if at != next {
            return None;
        }
        if at > 0 {
            out.push(b',');
        }
        next += 1;
        if rest.is_empty() {
            out.extend_from_slice(value);
            items = others;
            continue;
        }
        let same = |(name, _): &&(&[u8], &[u8])| number_first(name).is_some_and(|(n, _)| n == at);
        let count = items.iter().take_while(same).count();
        let inside: Vec<(&[u8], &[u8])> = items[..count]
            .iter()
            .map(|(name, value)| {
                (
                    number_first(name).map_or(&b""[..], |(_, rest)| rest),
                    *value,
                )
            })
            .collect();
        items = &items[count..];
        if let Some(list) = list_json(&inside) {
            out.extend_from_slice(&list);
            continue;
        }
        let mut object = Members::default();
        for (name, value) in inside {
            object.add(name, |out| out.extend_from_slice(value));
        }
        out.extend_from_slice(&object.into_object());
    }
    out.push(b']');
    Some(out)
}

/// The same JSON, or a text with it if there are objects or lists inside.
fn simple(json: Vec<u8>) -> Vec<u8> {
    let (mut is_text, mut is_escaped) = (false, false);
    let is_inner = |(at, b): (usize, &u8)| {
        if is_escaped {
            is_escaped = false;
        } else if is_text {
            is_escaped = *b == b'\\';
            is_text = *b != b'"';
        } else {
            is_text = *b == b'"';
            return *b == b'{' || (*b == b'[' && at > 0);
        }
        false
    };
    if !matches!(json.first(), Some(b'{' | b'[')) || !json.iter().enumerate().any(is_inner) {
        return json;
    }
    let mut text = Vec::with_capacity(json.len() + 16);
    push_json_bytes_lossy(&mut text, &json);
    text
}

impl Members {
    /// Add a member with the value that `write` appends. The items of a list become a list again.
    pub(crate) fn add(&mut self, name: &[u8], write: impl FnOnce(&mut Vec<u8>)) {
        if let Some(list) = &mut self.list {
            let rest = name.strip_prefix(&*list.name);
            let rest = rest.and_then(|rest| rest.strip_prefix(b"."));
            if let Some(rest) = rest.filter(|rest| number_first(rest).is_some()) {
                let mut value = Vec::new();
                write(&mut value);
                return list.items.push((rest.to_vec(), value));
            }
            self.end_list();
        }
        if let Some(end) = start_of_list(name) {
            let mut value = Vec::new();
            write(&mut value);
            self.list = Some(List {
                name: name[..end].to_vec(),
                items: vec![(name[end + 1..].to_vec(), value)],
            });
            return;
        }
        if self.is_simple {
            let mut value = Vec::new();
            write(&mut value);
            self.begin(name).extend_from_slice(&simple(value));
            return;
        }
        write(self.begin(name));
    }

    pub(crate) fn end_list(&mut self) {
        let Some(List { name, items }) = self.list.take() else {
            return;
        };
        let all: Vec<_> = items.iter().map(|(n, value)| (&**n, &**value)).collect();
        if let Some(json) = list_json(&all) {
            let json = if self.is_simple { simple(json) } else { json };
            self.begin(&name).extend_from_slice(&json);
            return;
        }
        for (rest, value) in all {
            self.begin(&[&name, &b"."[..], rest].concat())
                .extend_from_slice(value);
        }
    }

    /// Begin a member. If its name is taken, it goes on as `attributes.name`.
    pub(crate) fn begin(&mut self, name: &[u8]) -> &mut Vec<u8> {
        let mut name = Cow::Borrowed(name);
        loop {
            let start = self.text.len();
            self.text.push(b',');
            push_json_bytes_lossy(&mut self.text, &name);
            let new = start + 1..self.text.len();
            if !self.is_there(&self.text[new.clone()]) {
                self.names.push(new);
                break;
            }
            self.text.truncate(start);
            name = Cow::Owned([b"attributes.", &*name].concat());
        }
        self.text.push(b':');
        &mut self.text
    }

    pub(crate) fn add_text(&mut self, name: &str, text: &str) {
        push_json_bytes_lossy(self.begin(name.as_bytes()), text.as_bytes());
    }

    /// Add what a log says about itself, unless a field with the same name says it better. Something
    /// inside a name that is a value already, here or in `others`, goes next to it.
    pub(crate) fn add_if_new(&mut self, name: &str, text: &str, others: &Self) {
        let name = match name.split_once('.') {
            Some((outer, _)) if !self.has(outer) && !others.has(outer) => name,
            Some((_, "name")) => return,
            Some((_, inner)) => inner,
            None => name,
        };
        if !self.has(name) {
            self.add_text(name, text);
        }
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.text.is_empty() && self.list.is_none()
    }

    /// Whether there is a member with this name, which is JSON.
    fn is_there(&self, name: &[u8]) -> bool {
        self.names.iter().any(|at| self.text[at.clone()] == *name)
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        let mut json = Vec::with_capacity(name.len() + 2);
        push_json_bytes_lossy(&mut json, name.as_bytes());
        self.is_there(&json)
    }

    pub(crate) fn into_object(mut self) -> Vec<u8> {
        self.end_list();
        match self.text.first_mut() {
            Some(comma) => *comma = b'{',
            None => self.text.push(b'{'),
        }
        self.text.push(b'}');
        self.text
    }
}

impl<'c> Document<'c> {
    /// `None` if `cfg` gets its logs in another form.
    fn of(cfg: &'c DestinationConfig) -> Option<Self> {
        let fields = cfg.fields_name();
        let is_flat = fields == NEXT_TO_TEXT;
        let time_form = TimeForm::of(&cfg.time_format).unwrap_or(TimeForm::Text);
        let is_own = !cfg.names.is_empty()
            || !is_blank(&cfg.resource_field)
            || (is_flat && cfg.attributes_field.is_some())
            || time_form != TimeForm::Text;
        let is_always = match cfg.kind {
            DestinationKind::ElasticBulk
            | DestinationKind::Opensearch
            | DestinationKind::DatadogLogs
            | DestinationKind::GcpLogging => true,
            DestinationKind::SplunkHec
            | DestinationKind::Loki
            | DestinationKind::CloudwatchLogs => cfg.sends_json(),
            _ => false,
        };
        let is_beside = cfg.kind == DestinationKind::SplunkHec && !cfg.sends_json();
        let is_wanted = if is_beside {
            is_own && !fields.is_empty()
        } else {
            is_always || (is_own && cfg.sends_objects())
        };
        if !is_wanted {
            return None;
        }
        let [time, service, severity, text] = match cfg.kind {
            // (so that they fit next to what an agent of Elastic sends)
            DestinationKind::ElasticBulk if is_flat => {
                ["@timestamp", "service.name", "log.level", "message"]
            }
            DestinationKind::ElasticBulk => ["@timestamp", "service", "log.level", "message"],
            DestinationKind::Opensearch => ["@timestamp", "service", "severity", "body"],
            DestinationKind::DatadogLogs => ["timestamp", "service", "status", "message"],
            // These have other places for the rest.
            DestinationKind::GcpLogging => ["", "", "", "message"],
            DestinationKind::SplunkHec if is_beside => [""; 4],
            DestinationKind::SplunkHec => ["", "service", "severity", "message"],
            DestinationKind::Loki | DestinationKind::CloudwatchLogs => {
                ["timestamp", "service", "severity", "message"]
            }
            DestinationKind::AzureMonitor => ["TimeGenerated", "Service", "Severity", "Message"],
            _ => ["timestamp", "service", "severity", "body"],
        };
        let name = |part, usual: &'c str| cfg.names.get(part).map_or(usual, |name| name.trim());
        let renamed = cfg.names.iter();
        // (what a log from Datadog says about itself)
        let of_kind: &[(&[u8], &[u8])] = match cfg.kind {
            DestinationKind::DatadogLogs => &[(b"dd.source", b"ddsource"), (b"dd.tags", b"ddtags")],
            _ => &[],
        };
        Some(Self {
            kind: cfg.kind,
            time: name("time", time),
            time_form,
            service: name("service", service),
            severity: name("severity", severity),
            severity_number: name(
                "severity_number",
                match cfg.kind {
                    DestinationKind::Opensearch if !is_own => "severity_number",
                    _ => "",
                },
            ),
            text: name("text", text),
            // (Loki has another place for those)
            fields: match fields {
                LOKI_METADATA => "",
                _ if is_beside => NEXT_TO_TEXT,
                fields => fields,
            },
            resource: cfg.resource_field.trim(),
            renamed: renamed
                .filter(|(name, _)| !PARTS.contains(&name.as_str()))
                .map(|(name, new)| (name.trim().as_bytes(), new.trim().as_bytes()))
                .chain(
                    cfg.kept_of_splunk()
                        .iter()
                        .map(|name| (name.as_bytes(), &b""[..])),
                )
                .chain(of_kind.iter().copied())
                .collect(),
            is_own,
            is_beside,
            stream: Some(cfg.index.trim()).filter(|index| {
                is_own && cfg.kind == DestinationKind::ElasticBulk && index.starts_with("logs-")
            }),
        })
    }

    /// Nothing if the log is only a text and that is what the destination should get.
    fn write(&self, log: &ExtractedLog, fields: &LogFields<'_>) -> String {
        let is_datadog = self.kind == DestinationKind::DatadogLogs;
        let is_flat = self.fields == NEXT_TO_TEXT;
        let mut time = log.time_ns();
        let mut text = Some(&*log.body).filter(|body| !self.text.is_empty() && !body.is_empty());
        // The members of a text that is an object, as long as they may all be fields too.
        let mut members = Vec::new();
        if is_flat && log.body.starts_with('{') {
            members = members_of(&log.body);
        }
        let is_object = !members.is_empty();
        let taken = self.names_taken(fields);
        let mut row = Members {
            is_simple: self.is_beside,
            ..Members::default()
        };
        let mut inside = Members::default();
        let mut resource = Members::default();
        let mut host = String::new();
        let mut has_fields = false;
        // (some sources name the service after something that is a field already)
        let mut has_service = log.service_name != "unknown";
        fields.for_each(|name, value| {
            if is_datadog && host.is_empty() && matches!(name, b"host" | b"host.name") {
                host = utf8_lossy(&value.text()).into_owned();
            }
            if matches!(name, b"es.index" | b"fluent.tag" | b"agent.type") {
                let named_so = utf8_lossy(&value.text()).into_owned();
                has_service &= log.service_name != named_so
                    && (name != b"es.index" || log.service_name != service_of_index(&named_so));
            }
            members.retain(|member| !is_part_of(name, member.as_bytes()));
            let old = name;
            let Some(name) = self
                .name_of(name)
                .filter(|new| **new == *old || !taken.contains(&&**new))
            else {
                return;
            };
            if !self.resource.is_empty() && is_of_sender(old, value) {
                return resource.add(&name, |out| value.push_json(out));
            }
            let is_id = |name: &[u8]| matches!(name, b"trace_id" | b"span_id");
            let is_id = is_id(old) || is_id(&name);
            // (these two have a place of their own in an event of Splunk)
            let has_place = self.is_beside && matches!(&*name, b"host" | b"hallow_event_id");
            if has_place || (self.fields.is_empty() && !is_id) {
                return;
            }
            has_fields = true;
            if !is_id && !is_flat {
                return inside.add(&name, |out| value.push_json(out));
            }
            let is = |part: &str| *name == *part.as_bytes();
            if is(self.time)
                && let Some(own) = time_in(&value.text())
            {
                time = own;
                return;
            }
            if is(self.text) && text.is_some_and(|text| is_member(self.text, text)) {
                text = None;
            }
            // (Datadog knows these two names, so a field cannot have them)
            let is_taken = is(self.time)
                || (is(self.text) && text.is_some())
                || (is_datadog && (is(self.service) || is(self.severity)));
            let name = if is_taken {
                Cow::Owned([b"attributes.", &*name].concat())
            } else {
                name
            };
            row.add(&name, |out| value.push_json(out));
        });
        if is_object && members.is_empty() {
            text = None;
        }
        row.end_list();
        let mut first = Members::default();
        self.add_time(time, &mut first);
        if let Some(text) = text {
            first.add_text(self.text, text);
        }
        if !inside.is_empty() {
            let object = inside.into_object();
            row.begin(self.fields.as_bytes()).extend_from_slice(&object);
        }
        if !self.resource.is_empty() {
            if has_service && !resource.has("service.name") {
                resource.add_text("service.name", &log.service_name);
            }
            if !resource.is_empty() {
                let object = resource.into_object();
                row.begin(self.resource.as_bytes())
                    .extend_from_slice(&object);
            }
        }
        self.add_parts(log, has_service, &host, &mut first, &mut row);
        if self.kind == DestinationKind::GcpLogging && !has_fields && !self.is_own {
            return String::new();
        }
        first.text.append(&mut row.text);
        utf8_lossy(&first.into_object()).into_owned()
    }

    fn add_time(&self, time: u64, to: &mut Members) {
        if self.time.is_empty() {
            return;
        }
        match self.time_form {
            TimeForm::Text => to.add_text(self.time, &iso_time(time)),
            form => to
                .begin(self.time.as_bytes())
                .extend_from_slice(form.number(time).as_bytes()),
        }
    }

    /// Add what each log says about itself.
    fn add_parts(
        &self,
        log: &ExtractedLog,
        has_service: bool,
        host: &str,
        first: &mut Members,
        row: &mut Members,
    ) {
        let service = Some((self.service, &*log.service_name));
        let service = service.filter(|(name, _)| !name.is_empty() && (has_service || !self.is_own));
        let severity = Some((self.severity, &*log.severity_text));
        let severity = severity.filter(|(name, _)| !name.is_empty());
        let of_log = [service, severity].into_iter().flatten();
        if self.kind == DestinationKind::DatadogLogs {
            of_log.for_each(|(name, text)| first.add_text(name, text));
            for (name, text) in [("ddsource", "hallow"), ("hostname", host)] {
                if !text.is_empty() && !row.has(name) {
                    row.add_text(name, text);
                }
            }
        } else {
            of_log.for_each(|(name, text)| row.add_if_new(name, text, first));
        }
        let number = self.severity_number;
        if !number.is_empty() && !(self.is_own && (log.severity_number == 0 || row.has(number))) {
            row.begin(number.as_bytes())
                .extend_from_slice(log.severity_number.to_string().as_bytes());
        }
        if let Some(parts) = self.parts_of_stream(log)
            && !row.has("data_stream")
            && !row.has("data_stream.dataset")
        {
            row.begin(b"data_stream").extend_from_slice(&parts);
        }
    }

    /// The parts of the name of its data stream, by which Kibana finds logs.
    fn parts_of_stream(&self, log: &ExtractedLog) -> Option<Vec<u8>> {
        let name = fill(self.stream?, |name| log.value_of(name))?;
        let [kind, set, space] = name.split('-').collect::<Vec<_>>()[..] else {
            return None;
        };
        let mut parts = Members::default();
        for (name, text) in [("type", kind), ("dataset", set), ("namespace", space)] {
            parts.add_text(name, text);
        }
        Some(parts.into_object())
    }

    /// The new names that a field of this log has already. That field keeps it, and the one that
    /// would get it is left out.
    fn names_taken(&self, fields: &LogFields<'_>) -> Vec<&'c [u8]> {
        let mut taken = Vec::new();
        if self.renamed.iter().any(|(_, new)| !new.is_empty()) {
            fields.for_each(|name, _| {
                let same = |(old, new): &&(&[u8], &[u8])| *new == name && *old != name;
                let new = self.renamed.iter().find(same).map(|(_, new)| *new);
                // (it does not keep a name that it does not use)
                taken.extend(new.filter(|new| self.name_of(name).as_deref() == Some(*new)));
            });
        }
        taken
    }

    /// What the field `name` is called there, or nothing if it is left out.
    fn name_of<'n>(&self, name: &'n [u8]) -> Option<Cow<'n, [u8]>>
    where
        'c: 'n,
    {
        for (old, new) in &self.renamed {
            if name == *old {
                return Some(Cow::Borrowed(*new)).filter(|new| !new.is_empty());
            }
            if is_inside(name, old) {
                let rest = &name[old.len()..];
                if new.is_empty() {
                    return None;
                }
                // (the items of a list are called like the list)
                if number_first(&rest[1..]).is_some() {
                    return Some(Cow::Owned([new, rest].concat()));
                }
            }
        }
        // (documents that go on to another index should be the same there)
        let is_search = matches!(
            self.kind,
            DestinationKind::ElasticBulk | DestinationKind::Opensearch
        );
        let is_left_out = is_search && self.fields == NEXT_TO_TEXT && name == b"es.index";
        (!is_left_out && !name.is_empty()).then_some(Cow::Borrowed(name))
    }
}

/// The names of the members of `text` that have a value, if it is a JSON object. Its time and its
/// service have their own places in a log.
pub(crate) fn members_of(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    let is_object = mini_json::for_each_object_field(text.as_bytes(), |name, value| {
        let is_empty = matches!(value, b"null" | b"{}" | b"[]");
        let has_place = match name {
            "@timestamp" | "service.name" => true,
            "service" => {
                let mut others = 0;
                let is_object = mini_json::for_each_object_field(value, |name, _| {
                    others += usize::from(name != "name");
                });
                is_object && others == 0
            }
            _ => false,
        };
        if !is_empty && !has_place {
            names.push(name.to_owned());
        }
    });
    if is_object { names } else { Vec::new() }
}

/// Whether `field` is the member `name` or something inside it.
pub(crate) fn is_part_of(field: &[u8], name: &[u8]) -> bool {
    let rest = field.strip_prefix(name);
    rest.is_some_and(|rest| matches!(rest.first(), None | Some(b'.')))
}

/// Whether a field says where a log is from: it came with the `Resource` of the log, or has the name
/// that one has there (Hallow's own sources give it to the log).
fn is_of_sender(name: &[u8], value: Value<'_>) -> bool {
    const PLACES: [&[u8]; 4] = [b"k8s.", b"host.", b"container.", b"cloud."];
    // (a log of a batch has no other values that are masked already)
    matches!(value, Value::SafeAny(_)) || PLACES.iter().any(|place| name.starts_with(place))
}

/// When a log happened, if a field with that name says so.
pub(crate) fn time_in(text: &[u8]) -> Option<u64> {
    const YEAR_2000: u64 = 946_684_800_000_000_000;
    parse_timestamp_ns(text, YEAR_FROM_CLOCK).filter(|time| *time >= YEAR_2000)
}

/// Whether `text` is a JSON object that seems to have a member `name`.
pub(crate) fn is_member(name: &str, text: &str) -> bool {
    text.trim_start().starts_with('{') && text.contains(&format!("\"{name}\""))
}

/// `2026-12-29T08:12:34.443Z`, with more digits if the time has them.
fn iso_time(ns: u64) -> String {
    let mut text = format_iso8601_utc_ms(ns);
    let rest = ns % 1_000_000;
    if rest > 0 {
        text.pop();
        let _ = match rest % 1000 {
            0 => write!(text, "{:03}Z", rest / 1000),
            _ => write!(text, "{rest:06}Z"),
        };
    }
    text
}

// ============================================================================
// 4. The settings
// ============================================================================

impl DestinationConfig {
    /// The fields that Splunk gets back as the source and the source type of an event.
    pub(super) fn kept_of_splunk(&self) -> &'static [&'static str] {
        let is_free = |setting: &Option<String>| setting.as_deref().is_none_or(is_blank);
        match self.kind {
            DestinationKind::SplunkHec => {
                match (is_free(&self.source), is_free(&self.sourcetype)) {
                    (true, true) => &[SPLUNK_SOURCE, SPLUNK_SOURCETYPE],
                    (true, false) => &[SPLUNK_SOURCE],
                    (false, true) => &[SPLUNK_SOURCETYPE],
                    (false, false) => &[],
                }
            }
            _ => &[],
        }
    }

    /// The settings that can have `${…}` in them, with their names.
    fn templates(&self) -> impl Iterator<Item = (&str, &str)> {
        let one = [
            ("index", &*self.index),
            ("table", &self.table),
            ("topic", &self.topic),
            ("source", self.source.as_deref().unwrap_or_default()),
            ("sourcetype", self.sourcetype.as_deref().unwrap_or_default()),
        ];
        let folder = (self.kind == DestinationKind::ObjectStorage).then_some(&*self.endpoint);
        let labels = self.labels.values().map(|value| ("labels", value.as_str()));
        one.into_iter()
            .map(|(name, value)| (name, value.trim()))
            .chain(folder.map(|folder| ("endpoint", folder)))
            .chain(labels)
    }

    /// Whether each log can be a JSON object with other names than usual.
    fn sends_objects(&self) -> bool {
        let format = self.format.trim();
        self.sends_json()
            || (self.kind == DestinationKind::Clickhouse
                && (format.is_empty() || format.eq_ignore_ascii_case("json_each_row")))
            || matches!(
                self.kind,
                DestinationKind::ElasticBulk
                    | DestinationKind::Opensearch
                    | DestinationKind::Webhook
                    | DestinationKind::SumoLogic
                    | DestinationKind::DatadogLogs
                    | DestinationKind::GcpLogging
                    | DestinationKind::AzureMonitor
                    | DestinationKind::Sentinel
                    | DestinationKind::Snowflake
                    | DestinationKind::Bigquery
                    | DestinationKind::Kinesis
                    | DestinationKind::Pubsub
                    | DestinationKind::EventHubs
            )
    }

    /// Whether the settings ask for other rows than the ones that a destination of this kind gets.
    pub(crate) fn has_own_rows(&self) -> bool {
        let is_flat = self.fields_name() == NEXT_TO_TEXT;
        let is_json = self.kind == DestinationKind::SplunkHec && self.sends_json();
        let is_iso = TimeForm::of(&self.time_format) == Some(TimeForm::Text);
        let has_resource = !is_blank(&self.resource_field);
        is_flat || is_json || !is_iso || has_resource || !self.names.is_empty()
    }

    /// What is wrong with the settings for the look of a log, if anything.
    pub(crate) fn check_shape(&self) -> Result<(), String> {
        let (kind, name) = (self.kind.as_str(), self.name.trim());
        self.check_attributes_field()?;
        let is_event = self.kind == DestinationKind::SplunkHec && !self.fields_name().is_empty();
        if !self.names.is_empty() && !self.sends_objects() && !is_event {
            return Err(format!(
                "destination '{name}' has names, which {kind} does not take{}",
                self.format_hint()
            ));
        }
        let resource = self.resource_field.trim();
        if !resource.is_empty() && !self.sends_objects() {
            return Err(format!(
                "destination '{name}' has resource_field, which {kind} does not take{}",
                self.format_hint()
            ));
        }
        if !resource.is_empty() && resource == self.fields_name() {
            return Err(format!(
                "destination '{name}' has the name '{resource}' for attributes_field and for resource_field"
            ));
        }
        let new = self.names.values().map(|new| new.trim());
        let mut new: Vec<&str> = new.filter(|new| !new.is_empty()).collect();
        new.sort_unstable();
        let same = |pair: &[&str]| matches!(pair, [one, other] if one == other);
        if let Some([twice, _]) = new.windows(2).find(|pair| same(pair)) {
            return Err(format!(
                "destination '{name}' has the name '{twice}' for two things in names"
            ));
        }
        if !self.labels.is_empty() && self.kind != DestinationKind::Loki {
            return Err(format!(
                "destination '{name}' has labels, which only loki takes, not {kind}"
            ));
        }
        let is_label = |label: &str| {
            let mut bytes = label.bytes();
            bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        if let Some(label) = self.labels.keys().find(|label| !is_label(label)) {
            return Err(format!(
                "destination '{name}' has the label '{label}'; Loki takes only letters, digits and _ in the name of a label"
            ));
        }
        match TimeForm::of(&self.time_format) {
            Some(TimeForm::Text) => {}
            Some(_) if self.sends_objects() => {}
            Some(_) => {
                return Err(format!(
                    "destination '{name}' has time_format, which {kind} does not take{}",
                    self.format_hint()
                ));
            }
            None => {
                return Err(format!(
                    "destination '{name}' has time_format '{}', which must be iso, seconds or milliseconds",
                    self.time_format
                ));
            }
        }
        let of_splunk = [&self.source, &self.sourcetype].into_iter().flatten();
        if self.kind != DestinationKind::SplunkHec && !of_splunk.map(String::as_str).all(is_blank) {
            return Err(format!(
                "destination '{name}' has a source or a sourcetype, which only splunk_hec takes, not {kind}"
            ));
        }
        for (what, template) in self.templates() {
            for form in names_in(template).filter_map(time_form) {
                let is_known = StrftimeItems::new(form).all(|item| !matches!(item, Item::Error));
                if form.is_empty() || !is_known || form.contains('/') {
                    return Err(format!(
                        "destination '{name}' has a time in {what} that cannot be written: '${{time:{form}}}'. Use %Y, %m, %d or %H, and one ${{time:…}} for each folder"
                    ));
                }
            }
        }
        Ok(())
    }

    fn check_attributes_field(&self) -> Result<(), String> {
        let name = self.fields_name();
        let known = self.sends_objects()
            || match self.kind {
                DestinationKind::SplunkHec | DestinationKind::Clickhouse => true,
                // (it is the name of a column there)
                DestinationKind::Postgres | DestinationKind::Logscale => name == "attributes",
                DestinationKind::Loki => name == LOKI_METADATA,
                _ => false,
            };
        if !name.is_empty() && !known {
            let hint = match self.kind {
                DestinationKind::Loki => {
                    " (use \"structured_metadata\", or format = \"json\" to have them in the line)"
                }
                _ => self.format_hint(),
            };
            return Err(format!(
                "destination '{}' has attributes_field, which {} does not take{hint}",
                self.name,
                self.kind.as_str()
            ));
        }
        if name == NEXT_TO_TEXT && !self.sends_objects() {
            return Err(format!(
                "destination '{}' has attributes_field = \".\", which {} does not take{}",
                self.name,
                self.kind.as_str(),
                self.format_hint()
            ));
        }
        // (it is part of a SQL statement in a URL)
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        if self.kind == DestinationKind::Clickhouse
            && name != NEXT_TO_TEXT
            && !name.bytes().all(plain)
        {
            return Err(format!(
                "clickhouse destination '{}' has attributes_field '{name}', which may only have letters, digits and _",
                self.name
            ));
        }
        Ok(())
    }

    const fn format_hint(&self) -> &'static str {
        if self.kind.has_format() {
            " without format = \"json\""
        } else if matches!(self.kind, DestinationKind::Clickhouse) {
            " without format = \"json_each_row\""
        } else {
            ""
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::destinations::DestSignal;
    use crate::destinations::http_sinks::encode_http_destination_batch;
    use crate::wire::{append_len_field, encode_varint};
    use bytes::Bytes;

    fn text(value: &str) -> Vec<u8> {
        let mut any = Vec::new();
        append_len_field(1, value.as_bytes(), &mut any);
        any
    }

    fn number(value: u64) -> Vec<u8> {
        let mut any = vec![3 << 3];
        encode_varint(value, &mut any);
        any
    }

    fn pairs(list: &[(&str, Vec<u8>)], number: u32, out: &mut Vec<u8>) {
        for (name, value) in list {
            let mut pair = Vec::new();
            append_len_field(1, name.as_bytes(), &mut pair);
            append_len_field(2, value, &mut pair);
            append_len_field(number, &pair, out);
        }
    }

    /// One log of the service `shop`, from the host `web-1`.
    fn log_with(fields: &[(&str, Vec<u8>)]) -> Bytes {
        log_of("payment failed", fields)
    }

    fn log_of(body: &str, fields: &[(&str, Vec<u8>)]) -> Bytes {
        let mut record = vec![1 << 3 | 1];
        record.extend_from_slice(&1_798_531_954_443_000_000_u64.to_le_bytes());
        record.extend_from_slice(&[2 << 3, 17]);
        append_len_field(5, &text(body), &mut record);
        pairs(fields, 6, &mut record);
        append_len_field(9, &[1; 16], &mut record);
        let (mut resource, mut scope) = (Vec::new(), Vec::new());
        let of_all = [("service.name", text("shop")), ("host.name", text("web-1"))];
        pairs(&of_all, 1, &mut resource);
        append_len_field(2, &record, &mut scope);
        let (mut logs, mut request) = (Vec::new(), Vec::new());
        append_len_field(1, &resource, &mut logs);
        append_len_field(2, &scope, &mut logs);
        append_len_field(1, &logs, &mut request);
        request.into()
    }

    fn log() -> Bytes {
        let mut half = vec![4 << 3 | 1];
        half.extend_from_slice(&1.5_f64.to_le_bytes());
        log_with(&[
            ("status", number(500)),
            ("user", text("ann")),
            ("ok", vec![2 << 3, 0]),
            ("took", half),
        ])
    }

    fn settings(toml: &str) -> DestinationConfig {
        toml::from_str(&format!("name = \"d\"\nendpoint = \"http://h\"\n{toml}")).unwrap()
    }

    fn sent(toml: &str, log: &Bytes) -> String {
        let cfg = settings(toml);
        assert_eq!(cfg.validate(), Ok(()), "{toml}");
        let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, log).unwrap();
        String::from_utf8(batch.body.to_vec()).unwrap()
    }

    const TIME: &str = "2026-12-29T08:12:34.443Z";
    const TRACE: &str = r#""trace_id":"01010101010101010101010101010101""#;
    const FIELDS: &str = r#""status":500,"user":"ann","ok":false,"took":1.5,"host.name":"web-1""#;

    #[test]
    fn search_engines_get_all_fields() {
        let usual = sent("kind = \"elastic_bulk\"", &log());
        assert_eq!(
            usual,
            format!(
                "{{\"index\":{{\"_index\":\"hallow-logs\"}}}}\n{{\"@timestamp\":\"{TIME}\",\"message\":\"payment failed\",{TRACE},\"attributes\":{{{FIELDS}}},\"service\":\"shop\",\"log.level\":\"ERROR\"}}\n"
            )
        );
        let own = "kind = \"elastic_bulk\"\nattributes_field = \".\"\nindex = \"App-${user}-${date}\"
            names = { time = \"timestamp\", text = \"log\", service = \"\", \"host.name\" = \"host\", user = \"\" }";
        assert_eq!(
            sent(own, &log()),
            format!(
                "{{\"index\":{{\"_index\":\"app-ann-2026-12-29\"}}}}\n{{\"timestamp\":\"{TIME}\",\"log\":\"payment failed\",{TRACE},\"status\":500,\"ok\":false,\"took\":1.5,\"host\":\"web-1\",\"level\":\"ERROR\"}}\n"
            )
        );
        let none = sent("kind = \"opensearch\"\nattributes_field = \"\"", &log());
        assert!(
            !none.contains("status") && none.contains("\"severity_number\":17"),
            "{none}"
        );
    }

    #[test]
    fn a_name_is_free_when_its_field_is_left_out() {
        let names = |more: &str| {
            let own = format!(
                "kind = \"webhook\"\nattributes_field = \".\"\nnames = {{ time = \"\", service = \"\", severity = \"\", {more} }}"
            );
            let fields = [("host.name", text("a")), ("host", text("b"))];
            sent(&own, &log_of("hi", &fields)).trim_end().to_owned()
        };
        let own = names(r#""host.name" = "", host = "host.name""#);
        assert!(own.contains(r#""host.name":"b""#), "{own}");
        let own = names(r#""host.name" = "host", host = "host.name""#);
        assert!(own.contains(r#""host":"a","host.name":"b""#), "{own}");
        // (that field keeps its name)
        let own = names(r#"host = "host.name""#);
        assert!(
            own.contains(r#""host.name":"a""#) && !own.contains("\"b\""),
            "{own}"
        );
    }

    #[test]
    fn a_document_from_an_agent_stays_as_it_was() {
        let own = "kind = \"elastic_bulk\"\nattributes_field = \".\"\nindex = \"${es.index}\"
            names = { \"host.name\" = \"\", trace_id = \"\", \"tags\" = \"labels\", \"gone\" = \"\" }";
        let document = |fields: &[(&str, Vec<u8>)], body: &str| {
            let text = sent(own, &log_of(body, fields));
            let (action, document) = text.split_once('\n').unwrap();
            assert_eq!(action, r#"{"index":{"_index":"shop-2026.12.29"}}"#);
            let start = format!("{{\"@timestamp\":\"{TIME}\",");
            document.trim_end().strip_prefix(&start).unwrap().to_owned()
        };
        // (its service is only the name of the index)
        let index = ("es.index", text("shop-2026.12.29"));
        let lists = [
            index.clone(),
            ("tags.0", text("a")),
            ("tags.1", number(2)),
            ("gone.0", number(1)),
            ("items.0.id", number(7)),
            ("items.0.of.0", text("x")),
            ("items.1.id", number(8)),
            ("deep.0.0", number(1)),
            ("deep.0.1", number(2)),
            ("deep.1.0", number(3)),
            ("part.1", number(1)),
            ("hole.0", number(1)),
            ("hole.2", number(3)),
            ("peer.10.0.0.1", number(4)),
            ("log.file", text("/a")),
            ("last.0", number(9)),
        ];
        assert_eq!(
            document(&lists, "paid"),
            r#""message":"paid","labels":["a",2],"items":[{"id":7,"of":["x"]},{"id":8}],"deep":[[1,2],[3]],"part.1":1,"hole.0":1,"hole.2":3,"peer.10.0.0.1":4,"log.file":"/a","last":[9],"log.level":"ERROR"}"#
        );
        // A text that says only what the fields say is left out.
        let line = r#"{"a":{"b":1},"service":{"name":"shop"},"none":null,"log":"x"}"#;
        let fields = [index, ("a.b", number(1)), ("log", text("x"))];
        assert_eq!(
            document(&fields, line),
            r#""a.b":1,"log":"x","level":"ERROR"}"#
        );
        let less = document(&fields[..2], line);
        assert!(less.starts_with(r#""message":"{\"a\""#), "{less}");
        let named = [
            ("es.index", text("shop-2026.12.29")),
            ("service.type", text("x")),
        ];
        assert_eq!(
            document(&named, "paid"),
            r#""message":"paid","service.type":"x","log.level":"ERROR"}"#
        );
    }

    #[test]
    fn a_field_with_the_name_of_a_part_is_not_lost() {
        let fields = [
            ("service", text("own")),
            ("severity", text("notice")),
            ("body", number(7)),
        ];
        assert_eq!(
            sent(
                "kind = \"webhook\"\nattributes_field = \".\"",
                &log_with(&fields)
            ),
            format!(
                "[{{\"timestamp\":\"{TIME}\",\"body\":\"payment failed\",{TRACE},\"service\":\"own\",\"severity\":\"notice\",\"attributes.body\":7,\"host.name\":\"web-1\"}}]"
            )
        );
        // What was read from the text says the same as the text.
        let line = r#"{"message":"paid","@timestamp":"2026-12-29T07:00:00+01:00","n":1}"#;
        let read = [
            ("message", text("paid")),
            ("@timestamp", text("2026-12-29T07:00:00+01:00")),
            ("n", number(1)),
        ];
        let own = "kind = \"elastic_bulk\"\nattributes_field = \".\"\nnames = { service = \"\", severity = \"\", \"host.name\" = \"\" }";
        let document = sent(own, &log_of(line, &read));
        let document = document.lines().nth(1).unwrap();
        assert_eq!(
            document,
            format!(
                "{{\"@timestamp\":\"2026-12-29T06:00:00.000Z\",{TRACE},\"message\":\"paid\",\"n\":1}}"
            )
        );
        // (a time that is none does not take its place)
        let odd = sent(own, &log_with(&[("@timestamp", text("soon"))]));
        let both = format!(
            "\"@timestamp\":\"{TIME}\",\"message\":\"payment failed\",{TRACE},\"attributes.@timestamp\":\"soon\""
        );
        assert!(odd.contains(&both), "{odd}");
        // (the status of a log is its severity there)
        assert_eq!(
            sent("kind = \"datadog_logs\"", &log()),
            format!(
                "[{{\"timestamp\":\"{TIME}\",\"message\":\"payment failed\",\"service\":\"shop\",\"status\":\"ERROR\",{TRACE},\"attributes.{},\"ddsource\":\"hallow\",\"hostname\":\"web-1\"}}]",
                &FIELDS[1..]
            )
        );
    }

    #[test]
    fn loki_gets_labels_and_fields() {
        let ns = "1798531954443000000";
        assert_eq!(
            sent("kind = \"loki\"", &log()),
            format!(
                "{{\"streams\":[{{\"stream\":{{\"service\":\"shop\",\"level\":\"ERROR\"}},\"values\":[[\"{ns}\",\"payment failed\"]]}}]}}"
            )
        );
        let own = "kind = \"loki\"\nattributes_field = \"structured_metadata\"
            labels = { app = \"x\", who = \"${user}/${host.name}\", gone = \"${missing}\" }";
        assert_eq!(
            sent(own, &log()),
            format!(
                "{{\"streams\":[{{\"stream\":{{\"app\":\"x\",\"who\":\"ann/web-1\"}},\"values\":[[\"{ns}\",\"payment failed\",{{{TRACE},\"status\":\"500\",\"user\":\"ann\",\"ok\":\"false\",\"took\":\"1.5\",\"host.name\":\"web-1\"}}]]}}]}}"
            )
        );
        let line = sent("kind = \"loki\"\nformat = \"json\"", &log());
        assert!(line.contains(r#"\"message\":\"payment failed\""#), "{line}");
        assert!(line.contains(r#"\"status\":500,"#), "{line}");
    }

    #[test]
    fn splunk_gets_its_source_type_and_events_in_json() {
        let own = "kind = \"splunk_hec\"\nsourcetype = \"st:${user}\"\nsource = \"${gone}\"\nindex = \"main\"";
        let event = sent(own, &log());
        assert!(
            event.contains(r#""source":"shop","sourcetype":"st:ann","index":"main","fields":{"hallow_event_id":"#),
            "{event}"
        );
        assert!(
            event.ends_with("\"host\":\"web-1\",\"event\":\"payment failed\"}\n"),
            "{event}"
        );
        let json = sent(
            "kind = \"splunk_hec\"\nformat = \"json\"\nnames = { severity = \"level\" }",
            &log(),
        );
        let end = format!(
            "\"}},\"host\":\"web-1\",\"event\":{{\"message\":\"payment failed\",{TRACE},{FIELDS},\"service\":\"shop\",\"level\":\"ERROR\"}}}}\n"
        );
        assert!(json.ends_with(&end), "{json}");
    }

    #[test]
    fn indexed_fields_of_splunk_can_have_other_names() {
        let came = log_with(&[
            ("user", text("ann")),
            ("tags.0", text("a")),
            ("tags.1", text("b")),
            ("items.0.id", number(1)),
            ("host", text("web-2")),
            ("debug", text("x")),
        ]);
        let named = "kind = \"splunk_hec\"\nnames = { service = \"service.name\", severity = \"level\", \
                     severity_number = \"level_number\", user = \"user.name\", debug = \"\" }";
        let event = sent(named, &came);
        let end = format!(
            "\",{TRACE},\"user.name\":\"ann\",\"tags\":[\"a\",\"b\"],\"items\":\"[{{\\\"id\\\":1}}]\",\
             \"host.name\":\"web-1\",\"service.name\":\"shop\",\"level\":\"ERROR\",\"level_number\":17}},\
             \"host\":\"web-2\",\"event\":\"payment failed\"}}\n"
        );
        assert!(event.ends_with(&end), "{event}\n{end}");
        assert_eq!(simple(b"[\"{\",1]".to_vec()), b"[\"{\",1]");
        assert_eq!(simple(b"[[1]]".to_vec()), b"\"[[1]]\"");
    }

    #[test]
    fn the_time_can_be_a_number() {
        let own = |form: &str| {
            let names = "names = { time = \"_time\", text = \"_raw\" }";
            let sent = sent(
                &format!("kind = \"webhook\"\ntime_format = \"{form}\"\n{names}"),
                &log(),
            );
            let time = sent.split_once("\"_time\":").unwrap().1;
            time.split_once(',').unwrap().0.to_owned()
        };
        assert_eq!(own("iso"), format!("\"{TIME}\""));
        let (seconds, millis) = (own("seconds"), own("milliseconds"));
        assert_eq!(time_in(seconds.as_bytes()), time_in(TIME.as_bytes()));
        assert_eq!(time_in(millis.as_bytes()), time_in(TIME.as_bytes()));
        for (form, time, text) in [
            (
                TimeForm::Seconds,
                1_796_112_000_250_000_000,
                "1796112000.25",
            ),
            (TimeForm::Seconds, 1_796_112_000_000_000_000, "1796112000"),
            (
                TimeForm::Seconds,
                1_796_112_000_000_000_007,
                "1796112000.000000007",
            ),
            (
                TimeForm::Milliseconds,
                1_796_112_000_250_000_000,
                "1796112000250",
            ),
            (
                TimeForm::Milliseconds,
                1_796_112_000_250_400_000,
                "1796112000250",
            ),
        ] {
            assert_eq!(form.number(time), text);
        }
    }

    #[test]
    fn a_field_can_have_the_name_of_a_part() {
        let log = log_with(&[("level", text("notice"))]);
        for (index, name) in [
            ("a-${level}", "a-error"),
            ("a-${field:level}", "a-notice"),
            ("a-${field:gone}", "a-hallow-logs"),
        ] {
            let sent = sent(
                &format!("kind = \"elastic_bulk\"\nindex = \"{index}\""),
                &log,
            );
            assert!(
                sent.contains(&format!("\"_index\":\"{name}\"")),
                "{index}: {sent}"
            );
        }
    }

    #[test]
    fn logs_from_splunk_go_back_as_they_came() {
        let came = log_with(&[
            ("splunk.source", text("/var/log/nginx/access.log")),
            ("splunk.sourcetype", text("nginx:access")),
            ("splunk.index", text("web")),
            ("user", text("ann")),
        ]);
        let usual = "kind = \"splunk_hec\"\nindex = \"${splunk.index}\"";
        for format in ["text", "json"] {
            let event = sent(&format!("{usual}\nformat = \"{format}\""), &came);
            let start = r#""source":"/var/log/nginx/access.log","sourcetype":"nginx:access","index":"web","fields""#;
            assert!(event.contains(start), "{event}");
            assert!(!event.contains("splunk.source"), "{event}");
        }
        // (without a field for its index, a log goes to the index of the token)
        let other = sent(usual, &log());
        let start = r#""source":"shop","sourcetype":"hallow","fields""#;
        assert!(other.contains(start), "{other}");
        let own = sent("kind = \"splunk_hec\"\nsourcetype = \"web\"", &came);
        let kept = r#""splunk.sourcetype":"nginx:access""#;
        assert!(
            own.contains(r#""sourcetype":"web""#) && own.contains(kept),
            "{own}"
        );
    }

    /// The table that the exporter of the OpenTelemetry Collector makes.
    #[test]
    fn where_a_log_is_from_can_have_a_place_of_its_own() {
        let table = "kind = \"clickhouse\"\nattributes_field = \"LogAttributes\"
            resource_field = \"ResourceAttributes\"
            names = { service = \"ServiceName\", trace_id = \"TraceId\", span_id = \"SpanId\" }";
        let row = sent(
            table,
            &log_with(&[("k8s.pod.name", text("web-0")), ("user", text("ann"))]),
        );
        for part in [
            r#""TraceId":"01010101010101010101010101010101""#,
            r#""LogAttributes":{"user":"ann"}"#,
            r#""ResourceAttributes":{"k8s.pod.name":"web-0","host.name":"web-1","service.name":"shop"}"#,
            r#""ServiceName":"shop""#,
        ] {
            assert!(row.contains(part), "{part} is not in {row}");
        }
        let own = "kind = \"webhook\"\nattributes_field = \"\"\nresource_field = \"from\"
            names = { service = \"\", \"host.name\" = \"host\" }";
        let row = sent(own, &log_with(&[("user", text("ann"))]));
        assert!(
            row.contains(r#""from":{"host":"web-1","service.name":"shop"}"#),
            "{row}"
        );
        assert!(
            !row.contains("ann") && !row.contains(r#""service":"#),
            "{row}"
        );
    }

    #[test]
    fn logs_from_datadog_go_back_as_they_came() {
        let came = log_with(&[
            ("dd.source", text("nginx")),
            ("dd.tags", text("env:prod,team:web")),
        ]);
        let sent_on = sent("kind = \"datadog_logs\"", &came);
        let kept = r#""ddsource":"nginx","ddtags":"env:prod,team:web""#;
        assert!(sent_on.contains(kept), "{sent_on}");
        assert_eq!(sent_on.matches("ddsource").count(), 1, "{sent_on}");
        assert!(!sent_on.contains("dd.source"), "{sent_on}");
        let own = "kind = \"datadog_logs\"\nnames = { \"dd.tags\" = \"tags\" }";
        assert!(sent(own, &came).contains(r#""tags":"env:prod,team:web""#));
    }

    #[test]
    fn a_table_in_clickhouse_can_have_other_columns() {
        let own = "kind = \"clickhouse\"\ntable = \"web\"\nattributes_field = \".\"
            names = { time = \"at\", text = \"message\", service = \"\", \"host.name\" = \"host\" }";
        let cfg = settings(own);
        let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, &log()).unwrap();
        assert_eq!(
            batch.uri,
            "http://h/?database=default&query=INSERT+INTO+web+FORMAT+JSONEachRow&date_time_input_format=best_effort"
        );
        assert_eq!(
            sent(own, &log()),
            format!(
                "{{\"at\":\"{TIME}\",\"message\":\"payment failed\",{TRACE},\"status\":500,\"user\":\"ann\",\"ok\":false,\"took\":1.5,\"host\":\"web-1\",\"severity\":\"ERROR\"}}\n"
            )
        );
        let usual = sent("kind = \"clickhouse\"", &log());
        assert!(usual.starts_with("{\"timestamp_ns\":"), "{usual}");
    }

    #[test]
    fn a_data_stream_gets_new_documents() {
        let cfg = settings("kind = \"elastic_bulk\"\nindex = \"logs-shop-prod\"");
        let action = |cfg: &DestinationConfig| {
            let batch = encode_http_destination_batch(cfg, DestSignal::Logs, &log()).unwrap();
            let text = String::from_utf8(batch.body.to_vec()).unwrap();
            text.lines().next().unwrap().to_owned()
        };
        assert_eq!(action(&cfg), r#"{"index":{"_index":"logs-shop-prod"}}"#);
        // (what is learned while sending counts for all copies of the settings)
        cfg.clone().is_data_stream.learn();
        assert_eq!(action(&cfg), r#"{"create":{"_index":"logs-shop-prod"}}"#);

        // Kibana finds the logs of a stream by its parts.
        let parts = |settings: &str| {
            let settings = format!("kind = \"elastic_bulk\"\nattributes_field = \".\"\n{settings}");
            let sent = sent(&settings, &log());
            let at = sent.find("\"data_stream\"").map_or(sent.len(), |at| at);
            sent[at..].trim_end().to_owned()
        };
        assert_eq!(
            parts("index = \"logs-${service}-prod\""),
            r#""data_stream":{"type":"logs","dataset":"shop","namespace":"prod"}}"#
        );
        assert_eq!(parts("index = \"logs-shop\""), "");
        assert_eq!(parts("index = \"shop-a-b\""), "");
    }

    #[test]
    fn cloud_services_get_fields() {
        let gcp = "kind = \"gcp_logging\"";
        let with = sent(gcp, &log());
        let payload =
            format!("\"jsonPayload\":{{\"message\":\"payment failed\",{TRACE},{FIELDS}}}");
        assert!(with.contains(&payload), "{with}");
        let big = sent("kind = \"bigquery\"\nattributes_field = \"rest\"", &log());
        assert!(
            big.contains(r#""body":"payment failed","rest":"{\"trace_id\":\"0101"#),
            "{big}"
        );
        let own = sent(
            "kind = \"azure_monitor\"\nattributes_field = \"Attributes\"",
            &log(),
        );
        assert!(own.contains("\"Attributes\":{\"trace_id\""), "{own}");
        let scale = sent("kind = \"logscale\"", &log());
        assert!(
            scale.contains(&format!("\"severity\":\"ERROR\",{TRACE},{FIELDS}}}}}")),
            "{scale}"
        );
    }

    #[test]
    fn times_keep_all_their_digits() {
        assert_eq!(iso_time(1_798_531_954_443_000_000), TIME);
        assert_eq!(
            iso_time(1_798_531_954_443_007_000),
            "2026-12-29T08:12:34.443007Z"
        );
        assert_eq!(
            iso_time(1_798_531_954_443_000_070),
            "2026-12-29T08:12:34.443000070Z"
        );
        let log = ExtractedLog {
            timestamp_ns: 1_798_531_954_443_000_000,
            ..ExtractedLog::default()
        };
        assert_eq!(log.value_of("time:%Y.%m.%d-%H").unwrap(), "2026.12.29-08");
        assert_eq!(log.value_of("user"), None);
    }

    #[test]
    fn wrong_settings_are_explained() {
        for (wrong, why) in [
            (
                "kind = \"clickhouse\"\nformat = \"row_binary\"\nnames = { text = \"x\" }",
                "without format = \"json_each_row\"",
            ),
            (
                "kind = \"clickhouse\"\nattributes_field = \"a b\"",
                "only have letters",
            ),
            (
                "kind = \"kafka\"\nnames = { text = \"x\" }",
                "without format = \"json\"",
            ),
            (
                "kind = \"webhook\"\nnames = { text = \"x\", time = \"x\" }",
                "name 'x' for two things",
            ),
            ("kind = \"webhook\"\nlabels = { a = \"x\" }", "only loki"),
            (
                "kind = \"loki\"\nlabels = { \"a.b\" = \"x\" }",
                "label 'a.b'",
            ),
            (
                "kind = \"loki\"\nattributes_field = \"f\"",
                "structured_metadata",
            ),
            (
                "kind = \"loki\"\nresource_field = \"f\"",
                "without format = \"json\"",
            ),
            (
                "kind = \"webhook\"\nresource_field = \"attributes\"",
                "for attributes_field and for resource_field",
            ),
            (
                "kind = \"splunk_hec\"\nattributes_field = \".\"",
                "format = \"json\"",
            ),
            ("kind = \"webhook\"\nsourcetype = \"x\"", "only splunk_hec"),
            (
                "kind = \"webhook\"\ntime_format = \"unix\"",
                "must be iso, seconds or milliseconds",
            ),
            (
                "kind = \"loki\"\ntime_format = \"seconds\"",
                "without format = \"json\"",
            ),
            (
                "kind = \"elastic_bulk\"\nindex = \"a-${time:%Q}\"",
                "cannot be written",
            ),
            (
                "kind = \"elastic_bulk\"\nindex = \"a-${time:%Y/%m}\"",
                "for each folder",
            ),
        ] {
            let error = settings(wrong).validate().unwrap_err();
            assert!(error.contains(why), "{wrong}: {error}");
        }
    }
}
