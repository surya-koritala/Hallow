//! The fields of a log besides its time, severity, service and text: what its source knows about it
//! (host, file, pod, ...), what Hallow adds (`hallow.dedup.count`), and its trace.

use super::shape::{LOKI_METADATA, SPLUNK_SOURCE};
use super::{DestinationConfig, DestinationKind, utf8_lossy};
use crate::direct_path::{append_attribute, push_json_bytes_lossy, push_json_text};
use crate::stateful::encode_ch_string;
use crate::tape::{EventTape, FieldValue, PLAIN_KEY, PLAIN_VAL, TapeField, fmt_i64_buf};
use crate::wire::{
    LogRecordView, encode_varint, read_fixed64, read_len_delimited, read_tag, read_varint,
    skip_field,
};
use std::borrow::Cow;
use std::io::Write as _;

/// The fields of one log. Those that come first win over later ones with the same name.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct LogFields<'a> {
    pub trace_id: &'a [u8],
    pub span_id: &'a [u8],
    /// Names and texts that the source has at hand.
    pub list: &'a [(&'a [u8], &'a [u8])],
    /// What Hallow says about the log. It needs no masking.
    pub own: &'a [(&'static [u8], String)],
    pub syslog: Option<&'a SyslogHeader<'a>>,
    /// An OTLP `LogRecord`, or only its attributes.
    pub record: &'a [u8],
    /// What a pipeline made. It is masked already.
    pub tape: Option<(&'a EventTape, usize)>,
    /// A field on the tape may stand for one of the above with the same name.
    pub tape_replaces: bool,
    /// An OTLP `Resource`, which is masked as a whole.
    pub resource: &'a [u8],
    /// An OTLP `InstrumentationScope`, which only OTLP destinations get.
    pub scope: &'a [u8],
    /// The whole OTLP `LogRecord`, if the log came as one.
    pub whole: &'a [u8],
    /// A pipeline may have changed the log, so that `whole` is not what to send.
    pub is_changed: bool,
    /// When the log was seen, for one without a time of its own.
    pub observed_ns: u64,
}

/// The value of a field.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Value<'a> {
    /// Text that needs no masking.
    Safe(&'a [u8]),
    Text(&'a [u8]),
    /// An OTLP `AnyValue`.
    Any(&'a [u8]),
    /// An OTLP `AnyValue` that needs no masking.
    SafeAny(&'a [u8]),
    /// From a pipeline, masked already.
    Tape(&'a EventTape, FieldValue),
}

impl<'a> Value<'a> {
    #[inline]
    pub(crate) fn text(self) -> Cow<'a, [u8]> {
        match self {
            Self::Safe(text) | Self::Text(text) => Cow::Borrowed(text),
            Self::Any(value) | Self::SafeAny(value) => value_text(value),
            Self::Tape(tape, value) => match value {
                FieldValue::Str(text) | FieldValue::Json(text) => Cow::Borrowed(tape.slice(text)),
                FieldValue::Int(number) => Cow::Owned(number.to_string().into_bytes()),
                FieldValue::Float(number) => Cow::Owned(number.to_string().into_bytes()),
                FieldValue::Bool(true) => Cow::Borrowed(b"true"),
                FieldValue::Bool(false) => Cow::Borrowed(b"false"),
                FieldValue::Null => Cow::Borrowed(&[]),
            },
        }
    }
}

impl Value<'_> {
    /// Append it as JSON. Numbers and yes / no stay what they are.
    pub(crate) fn push_json(self, out: &mut Vec<u8>) {
        match self {
            Self::Any(value) | Self::SafeAny(value) => push_json_value(out, value, 1),
            Self::Tape(_, FieldValue::Int(_) | FieldValue::Bool(_) | FieldValue::Json(_)) => {
                out.extend_from_slice(&self.text());
            }
            Self::Tape(_, FieldValue::Float(number)) if number.is_finite() => {
                out.extend_from_slice(&self.text());
            }
            _ => push_json_bytes_lossy(out, &self.text()),
        }
    }

    /// Whether it is one text or number, and not a list, a map, bytes or nothing.
    pub(crate) fn is_simple(self) -> bool {
        let (Self::Any(value) | Self::SafeAny(value)) = self else {
            return true;
        };
        let mut at = 0;
        match read_tag(value, &mut at) {
            Ok((1, 2)) => read_len_delimited(value, &mut at).is_ok(),
            Ok((2 | 3, 0)) => read_varint(value, &mut at).is_ok(),
            Ok((4, 1)) => read_fixed64(value, &mut at).is_ok(),
            _ => false,
        }
    }
}

/// The numbers in the header of a syslog message.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SyslogNumbers {
    pub priority: u8,
    /// Only RFC 5424 has one.
    pub version: Option<u8>,
}

impl SyslogNumbers {
    pub(crate) fn for_each(self, mut f: impl FnMut(&'static [u8], &[u8])) {
        let numbers = [
            (b"syslog.priority".as_slice(), Some(self.priority)),
            (b"syslog.facility", Some(self.priority >> 3)),
            (b"syslog.severity", Some(self.priority & 7)),
            (b"syslog.version", self.version),
        ];
        for (name, number) in numbers {
            if let Some(number) = number {
                f(name, number.to_string().as_bytes());
            }
        }
    }
}

/// What the header of a syslog message has besides the time, severity and service. Texts that are
/// not there are `None`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SyslogHeader<'a> {
    pub numbers: Option<SyslogNumbers>,
    pub host: Option<&'a [u8]>,
    pub app: Option<&'a [u8]>,
    pub process: Option<&'a [u8]>,
    pub message: Option<&'a [u8]>,
    /// The part of the line that the texts are in. The same part means the same texts.
    pub words: &'a [u8],
    /// There is structured data (`[id name="value"]`) too.
    pub has_data: bool,
}

/// The 8 fixed field names a [`SyslogHeader`] can emit, in `for_each` order.
pub(crate) const SYSLOG_FIELD_NAMES: [&[u8]; 8] = [
    b"host",
    b"app_name",
    b"proc_id",
    b"msg_id",
    b"syslog.priority",
    b"syslog.facility",
    b"syslog.severity",
    b"syslog.version",
];

impl SyslogHeader<'_> {
    /// 8-bit mask of which [`SYSLOG_FIELD_NAMES`] are present in this header.
    #[inline]
    pub(crate) const fn name_mask(&self) -> u8 {
        let mut mask = 0u8;
        if self.host.is_some() {
            mask |= 1;
        }
        if self.app.is_some() {
            mask |= 1 << 1;
        }
        if self.process.is_some() {
            mask |= 1 << 2;
        }
        if self.message.is_some() {
            mask |= 1 << 3;
        }
        if let Some(n) = self.numbers {
            mask |= (1 << 4) | (1 << 5) | (1 << 6);
            if n.version.is_some() {
                mask |= 1 << 7;
            }
        }
        mask
    }

    /// Number of fields present in this header.
    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) const fn field_count(&self) -> u8 {
        self.name_mask().count_ones() as u8
    }

    /// The names of all fields that a header can have.
    pub(crate) fn names() -> Vec<&'static [u8]> {
        let mut names = Vec::new();
        let numbers = SyslogNumbers {
            priority: 0,
            version: Some(1),
        };
        let text = Some(&b"x"[..]);
        SyslogHeader {
            numbers: Some(numbers),
            host: text,
            app: text,
            process: text,
            message: text,
            ..Default::default()
        }
        .for_each(|name, _| names.push(name));
        names
    }

    pub(crate) fn for_each(&self, mut f: impl FnMut(&'static [u8], Value<'_>)) {
        for (name, text) in [
            (b"host".as_slice(), self.host),
            (b"app_name", self.app),
            (b"proc_id", self.process),
            (b"msg_id", self.message),
        ] {
            if let Some(text) = text {
                f(name, Value::Text(text));
            }
        }
        if let Some(numbers) = self.numbers {
            numbers.for_each(|name, number| f(name, Value::Text(number)));
        }
    }
}

/// The number of the attributes in a `LogRecord` and in a `Resource`.
pub(crate) const RECORD_ATTRIBUTES: u32 = 6;
pub(crate) const SCOPE_ATTRIBUTES: u32 = 3;
pub(crate) const RESOURCE_ATTRIBUTES: u32 = 1;

impl<'a> LogFields<'a> {
    pub(crate) fn of(log: &LogRecordView<'a>) -> Self {
        Self {
            trace_id: log.trace_id,
            span_id: log.span_id,
            record: log.raw_attributes,
            resource: log.raw_resource,
            scope: log.raw_scope,
            whole: log.raw_log_record,
            observed_ns: log.observed_time_unix_nano,
            ..Default::default()
        }
    }

    /// When the log was seen: at `time`, its own, unless it came as OTLP, which says so itself.
    pub(crate) const fn observed_ns_of(&self, time: u64) -> u64 {
        match self.observed_ns {
            0 if self.whole.is_empty() => time,
            seen => seen,
        }
    }

    /// Call `f` with the name and the value of each field.
    pub(crate) fn for_each(&self, mut f: impl FnMut(&[u8], Value<'_>)) {
        self.for_each_id(|name, id| f(name, Value::Safe(id)));
        self.for_each_of_source(|name, value| {
            if !self.has_id(name)
                && let Some(value) = self.replaced(name, value)
            {
                f(name, value);
            }
        });
        for (name, value) in self.of_tape() {
            let is_written = self.has_id(name) || (self.tape_replaces && self.source_has(name));
            if !is_written {
                f(name, value);
            }
        }
        for_each_resource_attribute(self.resource, |name, value| {
            if !self.has_id(name) && !self.has_own(name) {
                f(name, Value::SafeAny(value));
            }
        });
    }

    /// Call `f` with the fields that the source gave to this log.
    pub(crate) fn for_each_of_source(&self, mut f: impl FnMut(&'a [u8], Value<'_>)) {
        for (name, text) in self.own {
            f(name, Value::Safe(text.as_bytes()));
        }
        for (name, text) in self.list {
            f(name, Value::Text(text));
        }
        if let Some(header) = self.syslog {
            // (`&mut f` would need names that live as long as the header)
            #[allow(clippy::redundant_closure)]
            header.for_each(|name, value| f(name, value));
        }
        for_each_attribute(self.record, RECORD_ATTRIBUTES, |name, value| {
            f(name, Value::Any(value));
        });
    }

    /// Whether it has a source or a source type of Splunk.
    #[inline]
    pub(crate) fn is_from_splunk(&self) -> bool {
        let source = SPLUNK_SOURCE.as_bytes();
        // (the source type starts with the same letters)
        self.list.iter().any(|(name, _)| name.starts_with(source))
            || (!self.record.is_empty() && memchr::memmem::find(self.record, source).is_some())
            || self.of_tape().any(|(name, _)| name.starts_with(source))
    }

    /// Bytes of text in the fields that are not on the tape.
    pub(crate) fn text_len(&self) -> usize {
        let list = self.list.iter().map(|(name, text)| name.len() + text.len());
        let header = self.syslog.map_or(0, |header| header.words.len());
        let ids = self.trace_id.len() + self.span_id.len();
        ids + list.sum::<usize>() + header + self.record.len() + self.resource.len()
    }

    fn source_has(&self, name: &[u8]) -> bool {
        let mut found = false;
        self.for_each_of_source(|n, _| found |= n == name);
        found
    }

    /// The value of a field of the source, or what a pipeline put in its place.
    fn replaced<'v>(&self, name: &[u8], value: Value<'v>) -> Option<Value<'v>>
    where
        'a: 'v,
    {
        match self.tape {
            Some((tape, event)) if self.tape_replaces => match tape.get_field(event, name) {
                Some(FieldValue::Null) => None,
                Some(new) => Some(Value::Tape(tape, new)),
                None => Some(value),
            },
            _ => Some(value),
        }
    }

    /// The fields on the tape.
    pub(crate) fn of_tape(&self) -> impl Iterator<Item = (&'a [u8], Value<'a>)> {
        self.tape
            .into_iter()
            .flat_map(|(tape, event)| {
                tape.iter_fields(event)
                    .map(move |(name, value)| (name, Value::Tape(tape, value)))
            })
            .filter(|(_, value)| !matches!(value, Value::Tape(_, FieldValue::Null)))
    }

    #[inline]
    pub(crate) fn for_each_id(&self, mut f: impl FnMut(&'static [u8], &[u8])) {
        for (name, id) in [
            (b"trace_id".as_slice(), self.trace_id),
            (b"span_id", self.span_id),
        ] {
            if is_id(id) {
                f(name, &hex(id));
            }
        }
    }

    /// The id that the log has already, with the name of its field.
    pub(crate) fn event_id(&self) -> Option<(&'a [u8], Value<'a>)> {
        let is_event_id = |name: &[u8], id: Value<'_>| {
            matches!(name, b"hallow_event_id" | b"event.id") && !id.text().trim_ascii().is_empty()
        };
        let mut in_list = self.list.iter().filter_map(|&(name, id)| {
            let id = self.replaced(name, Value::Text(id))?;
            Some((name, id))
        });
        let mut found = in_list.find(|&(name, id)| is_event_id(name, id));
        if found.is_none() {
            for_each_attribute(self.record, RECORD_ATTRIBUTES, |name, value| {
                if found.is_none()
                    && matches!(name, b"hallow_event_id" | b"event.id")
                    && let Some(id) = self.replaced(name, Value::Any(value))
                    && is_event_id(name, id)
                {
                    found = Some((name, id));
                }
            });
        }
        found.or_else(|| self.of_tape().find(|&(name, id)| is_event_id(name, id)))
    }

    fn has_id(&self, name: &[u8]) -> bool {
        (name == b"trace_id" && is_id(self.trace_id)) || (name == b"span_id" && is_id(self.span_id))
    }

    fn has_own(&self, name: &[u8]) -> bool {
        self.source_has(name) || self.of_tape().any(|(n, _)| n == name)
    }

    /// Whether two of the fields that are not on the tape may have the same name.
    pub(crate) fn may_repeat(&self) -> bool {
        let is_id = |name: &[u8]| matches!(name, b"trace_id" | b"span_id");
        let mut repeats = false;
        for_each_attribute(self.record, RECORD_ATTRIBUTES, |name, _| {
            repeats |= is_id(name);
        });
        for_each_resource_attribute(self.resource, |name, _| {
            repeats |= is_id(name) || self.source_has(name);
        });
        repeats
    }

    /// Whether a field on the tape may have the name of another field.
    pub(crate) fn tape_may_repeat(&self) -> bool {
        let has_ids = is_id(self.trace_id) || is_id(self.span_id);
        if !has_ids && !self.tape_replaces && self.resource.is_empty() {
            return false;
        }
        self.tape.is_some_and(|(tape, event)| {
            tape.iter_fields(event).any(|(name, _)| {
                let mut repeats =
                    self.has_id(name) || (self.tape_replaces && self.source_has(name));
                for_each_resource_attribute(self.resource, |other, _| repeats |= other == name);
                repeats
            })
        })
    }
}

/// [`for_each_attribute`] of a `Resource`, without the service: that has a place of its own in
/// every row.
pub(crate) fn for_each_resource_attribute<'a>(
    resource: &'a [u8],
    mut f: impl FnMut(&'a [u8], &'a [u8]),
) {
    for_each_attribute(resource, RESOURCE_ATTRIBUTES, |name, value| {
        if name != b"service.name" {
            f(name, value);
        }
    });
}

/// An id of only zeros means that there is none.
fn is_id(id: &[u8]) -> bool {
    id.iter().any(|&b| b != 0)
}

fn hex(raw: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    raw.iter()
        .flat_map(|&b| [b >> 4, b & 15].map(|digit| DIGITS[usize::from(digit)]))
        .collect()
}

/// Call `f` with the name and the `AnyValue` of every attribute with this `number` in `message`, up
/// to the first thing that is not valid.
#[inline]
pub(crate) fn for_each_attribute<'a>(
    message: &'a [u8],
    number: u32,
    mut f: impl FnMut(&'a [u8], &'a [u8]),
) {
    let mut at = 0;
    while let Ok((field, wire)) = read_tag(message, &mut at) {
        if field != number || wire != 2 {
            if skip_field(message, &mut at, wire).is_err() {
                return;
            }
            continue;
        }
        let Ok(pair) = read_len_delimited(message, &mut at) else {
            return;
        };
        let (mut name, mut value) = (&[][..], &[][..]);
        let mut at = 0;
        while let Ok((field, wire)) = read_tag(pair, &mut at) {
            let part = match (field, wire) {
                (1, 2) => &mut name,
                (2, 2) => &mut value,
                _ if skip_field(pair, &mut at, wire).is_ok() => continue,
                _ => break,
            };
            let Ok(bytes) = read_len_delimited(pair, &mut at) else {
                break;
            };
            *part = bytes;
        }
        if !name.is_empty() {
            f(name, value);
        }
    }
}

/// Call `f` with every field of an OTLP `Resource`, tag included, and whether it is the name of the
/// service. What is not valid comes last, as one field.
pub(crate) fn for_each_resource_field(resource: &[u8], mut f: impl FnMut(&[u8], bool)) {
    let mut at = 0;
    while at < resource.len() {
        let start = at;
        if next_field(resource, &mut at).is_none() {
            at = resource.len();
        }
        let field = &resource[start..at];
        let mut is_service = false;
        for_each_attribute(field, RESOURCE_ATTRIBUTES, |name, _| {
            is_service = name == b"service.name";
        });
        f(field, is_service);
    }
}

/// Move `at` past the next field of a message. Its number and wire type, or `None` if it is not
/// valid.
pub(crate) fn next_field(message: &[u8], at: &mut usize) -> Option<(u32, u8)> {
    let (number, wire) = read_tag(message, at).ok()?;
    skip_field(message, at, wire).ok()?;
    Some((number, wire))
}

/// Whether an `AnyValue` is a number or yes / no. Those start with what [`value_text`] reads.
pub(crate) fn is_number(value: &[u8]) -> bool {
    matches!(read_tag(value, &mut 0), Ok((2 | 3, 0) | (4, 1)))
}

/// The text of an `AnyValue`. Lists and maps become JSON.
pub(crate) fn value_text(value: &[u8]) -> Cow<'_, [u8]> {
    let mut at = 0;
    while let Ok((field, wire)) = read_tag(value, &mut at) {
        match (field, wire) {
            (1, 2) => {
                return Cow::Borrowed(read_len_delimited(value, &mut at).unwrap_or_default());
            }
            (7, 2) => {
                return Cow::Owned(hex(read_len_delimited(value, &mut at).unwrap_or_default()));
            }
            (2 | 3, 0) | (4, 1) | (5 | 6, 2) => {
                let mut text = Vec::new();
                push_json_value(&mut text, value, 0);
                return Cow::Owned(text);
            }
            _ if skip_field(value, &mut at, wire).is_ok() => {}
            _ => break,
        }
    }
    Cow::Borrowed(&[])
}

/// Lists and maps inside each other are written up to this depth.
const MAX_DEPTH: usize = 16;

fn push_json_value(out: &mut Vec<u8>, value: &[u8], depth: usize) {
    let mut at = 0;
    while let Ok((field, wire)) = read_tag(value, &mut at) {
        match (field, wire) {
            (2, 0) => {
                let yes = read_varint(value, &mut at).is_ok_and(|v| v != 0);
                out.extend_from_slice(if yes { b"true" } else { b"false" });
                return;
            }
            (3, 0) => {
                let number = read_varint(value, &mut at).unwrap_or_default();
                let _ = write!(out, "{}", number.cast_signed());
                return;
            }
            (4, 1) => {
                let number = f64::from_bits(read_fixed64(value, &mut at).unwrap_or_default());
                // (inside JSON there is no number for these)
                let quote = if number.is_finite() || depth == 0 {
                    ""
                } else {
                    "\""
                };
                let _ = write!(out, "{quote}{number}{quote}");
                return;
            }
            (1 | 7, 2) => return push_json_bytes_lossy(out, &value_text(value)),
            (5 | 6, 2) if depth < MAX_DEPTH => {
                let inner = read_len_delimited(value, &mut at).unwrap_or_default();
                let start = out.len();
                if field == 6 {
                    for_each_attribute(inner, 1, |name, value| {
                        out.push(b',');
                        push_json_bytes_lossy(out, name);
                        out.push(b':');
                        push_json_value(out, value, depth + 1);
                    });
                    close(out, start, *b"{}");
                } else {
                    let mut at = 0;
                    while let Ok((1, 2)) = read_tag(inner, &mut at)
                        && let Ok(value) = read_len_delimited(inner, &mut at)
                    {
                        out.push(b',');
                        push_json_value(out, value, depth + 1);
                    }
                    close(out, start, *b"[]");
                }
                return;
            }
            _ if skip_field(value, &mut at, wire).is_ok() => {}
            _ => break,
        }
    }
    out.extend_from_slice(b"null");
}

/// Put brackets around what follows `start`: a list with a comma in front of each item.
fn close(out: &mut Vec<u8>, start: usize, brackets: [u8; 2]) {
    match out.get_mut(start) {
        Some(comma) => *comma = brackets[0],
        None => out.push(brackets[0]),
    }
    out.push(brackets[1]);
}

/// How a destination takes the fields of its logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldsForm {
    /// Not at all.
    None,
    /// At the end of a JSON object.
    Json(JsonFields),
    /// The rest of the `fields` of a Splunk HEC event, which has one already, and its `host`.
    Splunk {
        /// Fields that have a place of their own in the event.
        skip: &'static [&'static str],
    },
    /// The end of the `fields` of a Splunk HEC event, and its `host`. The rest is in the event, or
    /// not sent.
    SplunkHost,
    /// A `Map(String, String)` at the end of a `RowBinary` row.
    Binary,
    /// As the attributes of an OTLP `LogRecord`.
    Otlp,
}

/// How fields stand in a JSON object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JsonFields {
    /// What comes before the object with the fields: `,"name":`. Without it they are members of the
    /// row itself.
    before: Vec<u8>,
    /// Numbers and yes / no stay what they are.
    is_typed: bool,
    /// The object with the fields is a text.
    is_text: bool,
    /// Names that the row has already.
    taken: &'static [&'static [u8]],
}

impl FieldsForm {
    pub fn of(cfg: &DestinationConfig) -> Self {
        let name = cfg.fields_name();
        match cfg.kind {
            DestinationKind::OtlpHttp | DestinationKind::Databricks => Self::Otlp,
            DestinationKind::SplunkHec if cfg.sends_json() || name.is_empty() => Self::SplunkHost,
            DestinationKind::SplunkHec => Self::Splunk {
                skip: cfg.kept_of_splunk(),
            },
            _ if name.is_empty() => Self::None,
            DestinationKind::Clickhouse
                if !matches!(
                    cfg.format.trim().to_ascii_lowercase().as_str(),
                    "" | "json_each_row"
                ) =>
            {
                Self::Binary
            }
            // Both have a place for texts only.
            DestinationKind::Loki if name == LOKI_METADATA => Self::Json(JsonFields {
                before: b",".to_vec(),
                ..JsonFields::default()
            }),
            DestinationKind::Loki => Self::None,
            DestinationKind::Logscale => Self::Json(JsonFields {
                is_typed: true,
                taken: &[b"service", b"severity"],
                ..JsonFields::default()
            }),
            _ => {
                let mut before = vec![b','];
                push_json_bytes_lossy(&mut before, name.as_bytes());
                before.push(b':');
                Self::Json(JsonFields {
                    before,
                    is_typed: !matches!(
                        cfg.kind,
                        DestinationKind::Webhook
                            | DestinationKind::SumoLogic
                            | DestinationKind::Clickhouse
                            | DestinationKind::Kinesis
                            | DestinationKind::Pubsub
                            | DestinationKind::EventHubs
                    ),
                    // (BigQuery takes the value of a JSON column as text)
                    is_text: cfg.kind == DestinationKind::Bigquery,
                    taken: &[],
                })
            }
        }
    }

    /// Whether a destination takes any fields.
    pub(crate) const fn is_on(&self) -> bool {
        !matches!(self, Self::None)
    }

    /// Encode one more field.
    #[inline]
    pub(crate) fn add(&self, to: &mut FieldsText, name: &[u8], text: &[u8]) {
        self.add_plain(to, name, text, false, false);
    }

    /// Encode all active non-null fields of `event` on `tape`, skipping JSON escape and UTF-8
    /// checks where the tape already knows a key or value is plain JSON ASCII.
    pub(crate) fn add_tape_fields(&self, to: &mut FieldsText, tape: &EventTape, event: usize) {
        if matches!(self, Self::None) {
            return;
        }
        let raw = tape.raw_fields(event);
        let plain = tape.raw_plain(event);
        let bytes = tape.bytes();
        let (count, est) = estimate_tape_fields(raw);
        if count == 0 {
            return;
        }
        match self {
            Self::None => {}
            Self::Json(form) => {
                to.members.reserve(est);
                write_json_tape_members(form, raw, plain, bytes, &mut to.members);
            }
            Self::Splunk { skip } => {
                to.members.reserve(est);
                let host_idx = write_splunk_tape_members(
                    skip,
                    raw,
                    plain,
                    bytes,
                    to.host.is_empty(),
                    &mut to.members,
                );
                if let Some(hi) = host_idx {
                    write_splunk_tape_host(
                        &raw[hi],
                        plain.get(hi).copied().unwrap_or(0),
                        bytes,
                        &mut to.host,
                    );
                }
            }
            Self::SplunkHost => {
                if to.host.is_empty()
                    && let Some(hi) = find_splunk_tape_host(raw, bytes)
                {
                    write_splunk_tape_host(
                        &raw[hi],
                        plain.get(hi).copied().unwrap_or(0),
                        bytes,
                        &mut to.host,
                    );
                }
            }
            Self::Binary => {
                to.members.reserve(est);
                to.count += count as u64;
                write_binary_tape_members(raw, plain, bytes, &mut to.members);
            }
            Self::Otlp => {
                to.members.reserve(est + count * 6);
                write_otlp_tape_members(raw, plain, bytes, &mut to.members);
            }
        }
    }

    /// Encode all active non-null fields of `event` on `tape` straight into `out` (skipping the
    /// intermediate [`FieldsText`] copy) with a single reserve for the whole log.
    pub(crate) fn write_tape_fields_direct(
        &self,
        tape: &EventTape,
        event: usize,
        out: &mut Vec<u8>,
    ) {
        if matches!(self, Self::None) {
            return;
        }
        let raw = tape.raw_fields(event);
        let plain = tape.raw_plain(event);
        let bytes = tape.bytes();
        let (count, est) = estimate_tape_fields(raw);
        match self {
            Self::None => {}
            Self::Json(form) => {
                if count == 0 {
                    return;
                }
                if form.before.is_empty() {
                    out.reserve(est);
                    write_json_tape_members(form, raw, plain, bytes, out);
                } else {
                    out.reserve(form.before.len() + est + 2);
                    out.extend_from_slice(&form.before);
                    let first = out.len();
                    write_json_tape_members(form, raw, plain, bytes, out);
                    close(out, first, *b"{}");
                    if form.is_text {
                        let object = out.split_off(first);
                        push_json_bytes_lossy(out, &object);
                    }
                }
            }
            Self::Splunk { skip } => {
                out.reserve(est + 1);
                let host_idx = if count > 0 {
                    write_splunk_tape_members(skip, raw, plain, bytes, true, out)
                } else {
                    None
                };
                out.push(b'}');
                if let Some(hi) = host_idx {
                    out.extend_from_slice(b",\"host\":");
                    write_splunk_tape_host(
                        &raw[hi],
                        plain.get(hi).copied().unwrap_or(0),
                        bytes,
                        out,
                    );
                }
            }
            Self::SplunkHost => {
                out.push(b'}');
                if count > 0
                    && let Some(hi) = find_splunk_tape_host(raw, bytes)
                {
                    out.extend_from_slice(b",\"host\":");
                    write_splunk_tape_host(
                        &raw[hi],
                        plain.get(hi).copied().unwrap_or(0),
                        bytes,
                        out,
                    );
                }
            }
            Self::Binary => {
                out.reserve(est + 10);
                encode_varint(count as u64, out);
                if count > 0 {
                    write_binary_tape_members(raw, plain, bytes, out);
                }
            }
            Self::Otlp => {
                if count == 0 {
                    return;
                }
                out.reserve(est + count * 6);
                write_otlp_tape_members(raw, plain, bytes, out);
            }
        }
    }

    #[inline]
    #[allow(clippy::too_many_lines)]
    fn add_plain(
        &self,
        to: &mut FieldsText,
        name: &[u8],
        text: &[u8],
        plain_key: bool,
        plain_val: bool,
    ) {
        match self {
            Self::None => return,
            Self::Json(form) => {
                if plain_key && plain_val && (form.taken.is_empty() || !form.taken.contains(&name))
                {
                    let out = &mut to.members;
                    out.reserve(name.len() + text.len() + 6);
                    out.push(b',');
                    out.push(b'"');
                    out.extend_from_slice(name);
                    out.extend_from_slice(b"\":\"");
                    out.extend_from_slice(text);
                    out.push(b'"');
                    return;
                }
                if plain_key && (form.taken.is_empty() || !form.taken.contains(&name)) {
                    to.members.push(b',');
                    to.members.push(b'"');
                    to.members.extend_from_slice(name);
                    to.members.extend_from_slice(b"\":");
                } else {
                    form.begin(to, name);
                }
                if plain_val {
                    to.members.push(b'"');
                    to.members.extend_from_slice(text);
                    to.members.push(b'"');
                } else {
                    push_json_bytes_lossy(&mut to.members, text);
                }
                return;
            }
            Self::Splunk { skip } if skip.iter().any(|skip| skip.as_bytes() == name) => return,
            Self::Splunk { .. } | Self::SplunkHost => {
                let is_host = matches!(name, b"host" | b"host.name");
                if is_host && to.host.is_empty() && !text.is_empty() {
                    if plain_val {
                        to.host.push(b'"');
                        to.host.extend_from_slice(text);
                        to.host.push(b'"');
                    } else {
                        push_json_bytes_lossy(&mut to.host, text);
                    }
                }
                // (these two have a place of their own in the event)
                if matches!(self, Self::SplunkHost) || matches!(name, b"host" | b"hallow_event_id")
                {
                    return;
                }
            }
            Self::Binary => {
                to.count += 1;
                push_ch_bytes(name, plain_key, &mut to.members);
                push_ch_bytes(text, plain_val, &mut to.members);
                return;
            }
            Self::Otlp => {
                push_otlp_attr(name, text, plain_key, plain_val, &mut to.members);
                return;
            }
        }
        to.members.push(b',');
        if plain_key {
            to.members.push(b'"');
            to.members.extend_from_slice(name);
            to.members.extend_from_slice(b"\":");
        } else {
            push_json_bytes_lossy(&mut to.members, name);
            to.members.push(b':');
        }
        if plain_val {
            to.members.push(b'"');
            to.members.extend_from_slice(text);
            to.members.push(b'"');
        } else {
            push_json_bytes_lossy(&mut to.members, text);
        }
    }

    /// [`Self::add`] for a value that needs no masking.
    fn add_value(&self, to: &mut FieldsText, name: &[u8], value: Value<'_>) {
        match self {
            Self::Json(form) if form.is_typed => {
                form.begin(to, name);
                value.push_json(&mut to.members);
            }
            _ => self.add(to, name, &value.text()),
        }
    }

    /// Append encoded fields to a row.
    #[inline]
    pub(crate) fn write(&self, parts: &[&FieldsText], out: &mut Vec<u8>) {
        let members = |out: &mut Vec<u8>| {
            for part in parts {
                out.extend_from_slice(&part.members);
            }
        };
        match self {
            Self::None => {}
            Self::Json(form) => {
                if form.before.is_empty() {
                    members(out);
                } else if parts.iter().any(|part| !part.members.is_empty()) {
                    out.extend_from_slice(&form.before);
                    let first = out.len();
                    members(out);
                    close(out, first, *b"{}");
                    if form.is_text {
                        let object = out.split_off(first);
                        push_json_bytes_lossy(out, &object);
                    }
                }
            }
            Self::Splunk { .. } | Self::SplunkHost => {
                members(out);
                out.push(b'}');
                if let Some(part) = parts.iter().find(|part| !part.host.is_empty()) {
                    out.extend_from_slice(b",\"host\":");
                    out.extend_from_slice(&part.host);
                }
            }
            Self::Binary => {
                encode_varint(parts.iter().map(|part| part.count).sum(), out);
                members(out);
            }
            Self::Otlp => members(out),
        }
    }

    /// What a row gets for these `fields`.
    pub(crate) fn encode(&self, fields: &LogFields<'_>) -> Vec<u8> {
        let (mut text, mut out) = (FieldsText::default(), Vec::new());
        if self.is_on() {
            fields.for_each(|name, value| self.add_value(&mut text, name, value));
        }
        self.write(&[&text], &mut out);
        out
    }
}

impl JsonFields {
    #[inline]
    pub(crate) fn before(&self) -> &[u8] {
        &self.before
    }

    #[inline]
    pub(crate) const fn is_typed(&self) -> bool {
        self.is_typed
    }

    #[inline]
    pub(crate) const fn is_text(&self) -> bool {
        self.is_text
    }

    #[inline]
    pub(crate) const fn taken(&self) -> &'static [&'static [u8]] {
        self.taken
    }

    /// Append what comes before the value of a field.
    #[inline]
    fn begin(&self, to: &mut FieldsText, name: &[u8]) {
        to.members.push(b',');
        if self.taken.contains(&name) {
            to.members.extend_from_slice(b"\"attributes.");
            push_json_text(&mut to.members, name);
            to.members.push(b'"');
        } else {
            push_json_bytes_lossy(&mut to.members, name);
        }
        to.members.push(b':');
    }
}

#[inline]
fn estimate_tape_fields(raw: &[TapeField]) -> (usize, usize) {
    let mut count = 0usize;
    let mut est = 0usize;
    for field in raw {
        if !field.active {
            continue;
        }
        let val_len = match field.value {
            FieldValue::Null => continue,
            FieldValue::Str(r) | FieldValue::Json(r) => r.len as usize,
            FieldValue::Int(_) | FieldValue::Float(_) => 20,
            FieldValue::Bool(_) => 5,
        };
        count += 1;
        est += field.key.len as usize + val_len + 6;
    }
    (count, est)
}

#[inline]
fn tape_field_value<'a>(
    value: FieldValue,
    flags: u8,
    bytes: &'a [u8],
    num_buf: &'a mut [u8; 32],
    float_buf: &'a mut String,
) -> Option<(&'a [u8], bool)> {
    match value {
        FieldValue::Null => None,
        FieldValue::Str(r) => Some((r.as_slice(bytes), (flags & PLAIN_VAL) != 0)),
        FieldValue::Json(r) => Some((r.as_slice(bytes), false)),
        FieldValue::Int(n) => Some((fmt_i64_buf(n, num_buf), true)),
        FieldValue::Float(f) => {
            float_buf.clear();
            let _ = std::fmt::Write::write_fmt(float_buf, format_args!("{f}"));
            Some((float_buf.as_bytes(), true))
        }
        FieldValue::Bool(true) => Some((b"true", true)),
        FieldValue::Bool(false) => Some((b"false", true)),
    }
}

#[inline]
fn push_plain_json_pair_buffered(
    buf: &mut [u8; 512],
    pos: &mut usize,
    name: &[u8],
    text: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let need = name.len() + text.len() + 6;
    if need > buf.len() {
        return false;
    }
    if *pos + need > buf.len() {
        out.extend_from_slice(&buf[..*pos]);
        *pos = 0;
    }
    let dst = &mut buf[*pos..*pos + need];
    dst[0] = b',';
    dst[1] = b'"';
    let key_end = 2 + name.len();
    dst[2..key_end].copy_from_slice(name);
    dst[key_end..key_end + 3].copy_from_slice(b"\":\"");
    let val_start = key_end + 3;
    dst[val_start..val_start + text.len()].copy_from_slice(text);
    dst[need - 1] = b'"';
    *pos += need;
    true
}

fn write_json_tape_members(
    form: &JsonFields,
    raw: &[TapeField],
    plain: &[u8],
    bytes: &[u8],
    out: &mut Vec<u8>,
) {
    let has_taken = !form.taken.is_empty();
    let mut buf = [0u8; 512];
    let mut pos = 0usize;
    let mut num_buf = [0u8; 32];
    let mut float_buf = String::new();
    for (idx, field) in raw.iter().enumerate() {
        if !field.active {
            continue;
        }
        let flags = plain.get(idx).copied().unwrap_or(0);
        let Some((text, plain_val)) =
            tape_field_value(field.value, flags, bytes, &mut num_buf, &mut float_buf)
        else {
            continue;
        };
        let name = field.key.as_slice(bytes);
        let plain_key = (flags & PLAIN_KEY) != 0;
        let taken = has_taken && form.taken.contains(&name);
        if plain_key
            && plain_val
            && !taken
            && push_plain_json_pair_buffered(&mut buf, &mut pos, name, text, out)
        {
            continue;
        }
        if pos > 0 {
            out.extend_from_slice(&buf[..pos]);
            pos = 0;
        }
        if taken {
            out.extend_from_slice(b",\"attributes.");
            if plain_key {
                out.extend_from_slice(name);
            } else {
                push_json_text(out, name);
            }
            out.extend_from_slice(b"\":");
        } else if plain_key {
            out.push(b',');
            out.push(b'"');
            out.extend_from_slice(name);
            out.extend_from_slice(b"\":");
        } else {
            out.push(b',');
            push_json_bytes_lossy(out, name);
            out.push(b':');
        }
        if plain_val {
            out.push(b'"');
            out.extend_from_slice(text);
            out.push(b'"');
        } else {
            push_json_bytes_lossy(out, text);
        }
    }
    if pos > 0 {
        out.extend_from_slice(&buf[..pos]);
    }
}

fn write_splunk_tape_members(
    skip: &[&str],
    raw: &[TapeField],
    plain: &[u8],
    bytes: &[u8],
    want_host: bool,
    out: &mut Vec<u8>,
) -> Option<usize> {
    let mut host_idx = None;
    let mut buf = [0u8; 512];
    let mut pos = 0usize;
    let mut num_buf = [0u8; 32];
    let mut float_buf = String::new();
    for (idx, field) in raw.iter().enumerate() {
        if !field.active {
            continue;
        }
        let name = field.key.as_slice(bytes);
        if skip.iter().any(|s| s.as_bytes() == name) {
            continue;
        }
        let flags = plain.get(idx).copied().unwrap_or(0);
        let Some((text, plain_val)) =
            tape_field_value(field.value, flags, bytes, &mut num_buf, &mut float_buf)
        else {
            continue;
        };
        if want_host
            && host_idx.is_none()
            && matches!(name, b"host" | b"host.name")
            && !text.is_empty()
        {
            host_idx = Some(idx);
        }
        // (these two have a place of their own in the event)
        if matches!(name, b"host" | b"hallow_event_id") {
            continue;
        }
        let plain_key = (flags & PLAIN_KEY) != 0;
        if plain_key
            && plain_val
            && push_plain_json_pair_buffered(&mut buf, &mut pos, name, text, out)
        {
            continue;
        }
        if pos > 0 {
            out.extend_from_slice(&buf[..pos]);
            pos = 0;
        }
        out.push(b',');
        if plain_key {
            out.push(b'"');
            out.extend_from_slice(name);
            out.extend_from_slice(b"\":");
        } else {
            push_json_bytes_lossy(out, name);
            out.push(b':');
        }
        if plain_val {
            out.push(b'"');
            out.extend_from_slice(text);
            out.push(b'"');
        } else {
            push_json_bytes_lossy(out, text);
        }
    }
    if pos > 0 {
        out.extend_from_slice(&buf[..pos]);
    }
    host_idx
}

fn find_splunk_tape_host(raw: &[TapeField], bytes: &[u8]) -> Option<usize> {
    for (idx, field) in raw.iter().enumerate() {
        if !field.active {
            continue;
        }
        let name = field.key.as_slice(bytes);
        if !matches!(name, b"host" | b"host.name") {
            continue;
        }
        let non_empty = match field.value {
            FieldValue::Null => false,
            FieldValue::Str(r) | FieldValue::Json(r) => !r.is_empty(),
            FieldValue::Int(_) | FieldValue::Float(_) | FieldValue::Bool(_) => true,
        };
        if non_empty {
            return Some(idx);
        }
    }
    None
}

fn write_splunk_tape_host(field: &TapeField, flags: u8, bytes: &[u8], out: &mut Vec<u8>) {
    let mut num_buf = [0u8; 32];
    let mut float_buf = String::new();
    let Some((text, plain_val)) =
        tape_field_value(field.value, flags, bytes, &mut num_buf, &mut float_buf)
    else {
        return;
    };
    if plain_val {
        out.push(b'"');
        out.extend_from_slice(text);
        out.push(b'"');
    } else {
        push_json_bytes_lossy(out, text);
    }
}

#[inline]
fn push_ch_bytes(bytes: &[u8], plain: bool, out: &mut Vec<u8>) {
    if plain {
        encode_varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    } else {
        encode_ch_string(&utf8_lossy(bytes), out);
    }
}

fn write_binary_tape_members(raw: &[TapeField], plain: &[u8], bytes: &[u8], out: &mut Vec<u8>) {
    let mut num_buf = [0u8; 32];
    let mut float_buf = String::new();
    for (idx, field) in raw.iter().enumerate() {
        if !field.active {
            continue;
        }
        let flags = plain.get(idx).copied().unwrap_or(0);
        let Some((text, plain_val)) =
            tape_field_value(field.value, flags, bytes, &mut num_buf, &mut float_buf)
        else {
            continue;
        };
        let name = field.key.as_slice(bytes);
        let plain_key = (flags & PLAIN_KEY) != 0;
        push_ch_bytes(name, plain_key, out);
        push_ch_bytes(text, plain_val, out);
    }
}

#[inline]
fn push_otlp_attr(name: &[u8], text: &[u8], plain_key: bool, plain_val: bool, out: &mut Vec<u8>) {
    if plain_key && plain_val {
        append_attribute(RECORD_ATTRIBUTES, name, text, out);
    } else {
        let name = if plain_key {
            Cow::Borrowed(name)
        } else {
            match utf8_lossy(name) {
                Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
                Cow::Owned(s) => Cow::Owned(s.into_bytes()),
            }
        };
        let text = if plain_val {
            Cow::Borrowed(text)
        } else {
            match utf8_lossy(text) {
                Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
                Cow::Owned(s) => Cow::Owned(s.into_bytes()),
            }
        };
        append_attribute(RECORD_ATTRIBUTES, &name, &text, out);
    }
}

fn write_otlp_tape_members(raw: &[TapeField], plain: &[u8], bytes: &[u8], out: &mut Vec<u8>) {
    let mut num_buf = [0u8; 32];
    let mut float_buf = String::new();
    for (idx, field) in raw.iter().enumerate() {
        if !field.active {
            continue;
        }
        let flags = plain.get(idx).copied().unwrap_or(0);
        let Some((text, plain_val)) =
            tape_field_value(field.value, flags, bytes, &mut num_buf, &mut float_buf)
        else {
            continue;
        };
        let name = field.key.as_slice(bytes);
        let plain_key = (flags & PLAIN_KEY) != 0;
        push_otlp_attr(name, text, plain_key, plain_val, out);
    }
}

/// Encoded fields, to be put into a row together with others.
#[derive(Debug, Default)]
pub(crate) struct FieldsText {
    members: Vec<u8>,
    count: u64,
    /// The JSON text for the `host` of a Splunk HEC event.
    host: Vec<u8>,
}

impl FieldsText {
    #[inline]
    pub(crate) const fn is_empty(&self) -> bool {
        self.members.is_empty() && self.host.is_empty()
    }

    /// What is encoded so far.
    pub(crate) fn members(&self) -> &[u8] {
        &self.members
    }

    /// The encoded JSON `host` value for a Splunk HEC event, if any.
    #[inline]
    pub(crate) fn host(&self) -> &[u8] {
        &self.host
    }

    pub(crate) const fn members_mut(&mut self) -> &mut Vec<u8> {
        &mut self.members
    }

    pub(crate) fn clear(&mut self) {
        self.members.clear();
        self.count = 0;
        self.host.clear();
    }
}
