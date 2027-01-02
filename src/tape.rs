//! Universal zero-copy, arena-backed `EventTape` and `#![forbid(unsafe_code)]`
//! `memchr`-accelerated parsers (JSON, KV/logfmt, CSV, Syslog RFC 5424/3164,
//! CEF, LEEF, XML, Auto-Timestamp, and bounded Multiline stack-trace assembly).
//!
//! In steady state, a shard reuses one pre-allocated `EventTape` across batches via
//! `clear()`, performing **zero heap allocations** per event or per parsed field.

use crate::config::LogLevel;
use crate::destinations::severity_num_to_text;
use crate::obslog::RateLimitedLog;
use memchr::{memchr, memchr2, memchr3};
use std::borrow::Cow;
use std::fmt::Write as _;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard adversarial safety caps preventing stack overflow or field-explosion OOMs.
pub const MAX_NESTING_DEPTH: usize = 32;
pub const MAX_FIELDS_PER_EVENT: usize = 1024;
pub const MAX_KEY_BYTES: usize = 256;

/// Compact 8-byte byte-slice handle into [`EventTape`]'s flat byte slab.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ByteRange {
    pub start: u32,
    pub len: u32,
}

impl ByteRange {
    pub const EMPTY: Self = Self { start: 0, len: 0 };

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn as_slice(self, buf: &[u8]) -> &[u8] {
        let s = self.start as usize;
        let e = s.saturating_add(self.len as usize).min(buf.len());
        &buf[s..e]
    }
}

/// Typed field value stored inline or referencing [`EventTape`]'s byte arena.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FieldValue {
    Str(ByteRange),
    /// A list or an object, as JSON. For the rules it is text, for destinations it stays what it is.
    Json(ByteRange),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

/// `TapeField` key bytes are plain JSON ASCII (no control chars, quotes, backslashes, or non-ASCII).
pub(crate) const PLAIN_KEY: u8 = 1;
/// `TapeField` value bytes (when `Str`) are plain JSON ASCII.
pub(crate) const PLAIN_VAL: u8 = 2;

/// One flat key-value field belonging to a [`TapeEvent`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TapeField {
    pub key: ByteRange,
    pub value: FieldValue,
    /// Tombstone flag enabling O(1) zero-shift field deletion.
    pub active: bool,
}

/// Signal kind unified across OTLP and enterprise log/event sources.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EventKind {
    #[default]
    Log,
    TraceSpan,
    MetricPoint,
    Raw,
}

/// One event record inside an [`EventTape`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TapeEvent {
    pub kind: EventKind,
    pub timestamp_ns: u64,
    pub severity: u8,
    /// How a rule wrote the severity, if one did.
    pub severity_text: ByteRange,
    pub service: ByteRange,
    pub body: ByteRange,
    /// Where it came from, such as `syslog`. Only there when a rule asks for it.
    pub source: ByteRange,
    pub field_start: u32,
    pub field_len: u32,
    pub dropped: bool,
    /// The outputs of the pipeline routes that took it, one bit for each.
    pub outputs: u64,
    /// The text of the log gets masked where it is written, not by `redact_pii`.
    pub masks_body_late: bool,
    /// `redact_pii` has run.
    pub masked: bool,
}

#[cold]
fn say_field_is_left_out(name: &[u8]) {
    static LOG: RateLimitedLog = RateLimitedLog::new();
    let start = &name[..name.len().min(80)];
    LOG.emit(
        LogLevel::Warn,
        "field_left_out",
        &[
            ("field", &String::from_utf8_lossy(start)),
            (
                "message",
                "rules and masking take up to 1024 fields of a log, with names of up to 256 bytes; the others are left out",
            ),
        ],
    );
}

const MAX_KEPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_KEPT_FIELDS: usize = 64 * 1024;

static NEXT_TAPE_ID: AtomicU64 = AtomicU64::new(1);

fn next_tape_id() -> u64 {
    NEXT_TAPE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Reusable struct-of-arrays flat event arena (zero heap allocations after warmup).
#[derive(Debug)]
pub struct EventTape {
    id: u64,
    generation: u64,
    bytes: Vec<u8>,
    fields: Vec<TapeField>,
    /// Per-field plain-JSON ASCII bitmask (`PLAIN_KEY`, `PLAIN_VAL`), parallel to `fields`.
    field_plain: Vec<u8>,
    events: Vec<TapeEvent>,
    /// Bytes that every event has besides those on the tape.
    off_tape: usize,
}

impl Clone for EventTape {
    fn clone(&self) -> Self {
        Self {
            id: next_tape_id(),
            generation: 0,
            bytes: self.bytes.clone(),
            fields: self.fields.clone(),
            field_plain: self.field_plain.clone(),
            events: self.events.clone(),
            off_tape: self.off_tape,
        }
    }
}

impl Default for EventTape {
    fn default() -> Self {
        Self::with_capacity(64 * 1024, 1024, 128)
    }
}

impl EventTape {
    /// Pre-allocate flat byte, field, and event buffers.
    pub fn with_capacity(bytes_cap: usize, fields_cap: usize, events_cap: usize) -> Self {
        Self {
            id: next_tape_id(),
            generation: 0,
            bytes: Vec::with_capacity(bytes_cap),
            fields: Vec::with_capacity(fields_cap),
            field_plain: Vec::with_capacity(fields_cap),
            events: Vec::with_capacity(events_cap),
            off_tape: 0,
        }
    }

    /// Unique `(tape_id, clear_generation)` identifying the current append-only byte slab.
    #[inline]
    pub(crate) const fn batch_stamp(&self) -> (u64, u64) {
        (self.id, self.generation)
    }

    /// Set how much text every event has besides what is on the tape.
    pub(crate) const fn set_off_tape(&mut self, bytes: usize) {
        self.off_tape = bytes;
    }

    /// Reset lengths to zero while retaining backing capacity for zero-alloc reuse. What one very
    /// large event needed is given back.
    #[inline]
    pub fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.bytes.clear();
        self.fields.clear();
        self.field_plain.clear();
        self.events.clear();
        self.off_tape = 0;
        if self.bytes.capacity() > MAX_KEPT_BYTES || self.fields.capacity() > MAX_KEPT_FIELDS {
            self.bytes.shrink_to(MAX_KEPT_BYTES);
            self.fields.shrink_to(MAX_KEPT_FIELDS);
            self.field_plain.shrink_to(MAX_KEPT_FIELDS);
        }
    }

    /// Heap bytes currently reserved by the tape's arenas.
    #[inline]
    pub(crate) fn capacity_bytes(&self) -> usize {
        self.bytes.capacity()
            + self.fields.capacity() * size_of::<TapeField>()
            + self.field_plain.capacity()
            + self.events.capacity() * size_of::<TapeEvent>()
    }

    /// Number of events currently stored on the tape.
    #[inline]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// Returns `true` if no events are currently stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Access underlying flat byte slab.
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Resolve a [`ByteRange`] as raw bytes.
    #[inline]
    pub fn slice(&self, r: ByteRange) -> &[u8] {
        r.as_slice(&self.bytes)
    }

    /// Resolve a [`ByteRange`] as UTF-8 (lossy-free fast path returning `None` if invalid UTF-8).
    #[inline]
    pub fn str_slice(&self, r: ByteRange) -> Option<&str> {
        std::str::from_utf8(self.slice(r)).ok()
    }

    /// Copy bytes into the flat arena and return their compact [`ByteRange`].
    #[inline]
    pub fn push_bytes(&mut self, data: &[u8]) -> ByteRange {
        if data.is_empty() {
            return ByteRange::EMPTY;
        }
        let Ok(start) = u32::try_from(self.bytes.len()) else {
            return ByteRange::EMPTY;
        };
        let Ok(len) = u32::try_from(data.len()) else {
            return ByteRange::EMPTY;
        };
        self.bytes.extend_from_slice(data);
        ByteRange { start, len }
    }

    /// Begin a new event at the tail of the tape and return its index.
    pub fn push_event(
        &mut self,
        kind: EventKind,
        timestamp_ns: u64,
        severity: u8,
        service: &[u8],
        body: &[u8],
    ) -> usize {
        let svc_r = self.push_bytes(service);
        let body_r = self.push_bytes(body);
        let field_start = u32::try_from(self.fields.len()).unwrap_or(u32::MAX);
        let idx = self.events.len();
        self.events.push(TapeEvent {
            kind,
            timestamp_ns,
            severity,
            severity_text: ByteRange::EMPTY,
            service: svc_r,
            body: body_r,
            source: ByteRange::EMPTY,
            field_start,
            field_len: 0,
            dropped: false,
            outputs: 0,
            masks_body_late: false,
            masked: false,
        });
        idx
    }

    /// Append a copy of an event, which shares the texts of the first one.
    pub fn push_copy(&mut self, event_idx: usize) -> Option<usize> {
        let ev = *self.events.get(event_idx)?;
        let field_start = u32::try_from(self.fields.len()).ok()?;
        let start = ev.field_start as usize;
        let end = start
            .saturating_add(ev.field_len as usize)
            .min(self.fields.len());
        let mut field_len = 0;
        for idx in start..end {
            let field = self.fields[idx];
            if field.active {
                self.fields.push(field);
                self.field_plain.push(self.field_plain[idx]);
                field_len += 1;
            }
        }
        self.events.push(TapeEvent {
            field_start,
            field_len,
            ..ev
        });
        Some(self.events.len() - 1)
    }

    /// Bytes of text in an event and its fields, also those that are not on the tape.
    pub fn text_len(&self, event_idx: usize) -> usize {
        let Some(event) = self.events.get(event_idx) else {
            return 0;
        };
        let fields = self.iter_fields(event_idx).map(|(key, value)| {
            let text = match value {
                FieldValue::Str(text) | FieldValue::Json(text) => self.slice(text).len(),
                _ => 0,
            };
            key.len() + text
        });
        let texts = self.slice(event.service).len() + self.slice(event.body).len();
        self.off_tape + texts + fields.sum::<usize>()
    }

    /// The first event from `from` on that was not dropped.
    pub fn first_kept(&self, from: usize) -> Option<usize> {
        (from..self.events.len()).find(|&idx| !self.events[idx].dropped)
    }

    /// The events from `from` on that were not dropped.
    pub fn kept_from(&self, from: usize) -> impl Iterator<Item = (usize, &TapeEvent)> {
        let events = self.events.iter().enumerate().skip(from);
        events.filter(|(_, event)| !event.dropped)
    }

    /// Immutable view of an event by index.
    #[inline]
    pub fn event(&self, idx: usize) -> Option<&TapeEvent> {
        self.events.get(idx)
    }

    /// Mutable view of an event by index.
    #[inline]
    pub fn event_mut(&mut self, idx: usize) -> Option<&mut TapeEvent> {
        self.events.get_mut(idx)
    }

    /// All fields (active and tombstoned) for `event_idx`.
    #[inline]
    pub fn raw_fields(&self, event_idx: usize) -> &[TapeField] {
        let Some(ev) = self.events.get(event_idx) else {
            return &[];
        };
        let start = ev.field_start as usize;
        let end = start
            .saturating_add(ev.field_len as usize)
            .min(self.fields.len());
        &self.fields[start..end]
    }

    /// Plain-JSON flags parallel to [`Self::raw_fields`] for `event_idx`.
    #[inline]
    pub(crate) fn raw_plain(&self, event_idx: usize) -> &[u8] {
        let Some(ev) = self.events.get(event_idx) else {
            return &[];
        };
        let start = ev.field_start as usize;
        let end = start
            .saturating_add(ev.field_len as usize)
            .min(self.field_plain.len());
        &self.field_plain[start..end]
    }

    /// Begin a batched tail-append for `event_idx`: relocates an earlier event and reserves
    /// capacity for `additional` fields once, updating `TapeEvent::field_len` once on drop.
    pub(crate) fn begin_field_batch(
        &mut self,
        event_idx: usize,
        additional: usize,
    ) -> Option<TapeFieldBatch<'_>> {
        let ev = *self.events.get(event_idx)?;
        let mut start = ev.field_start as usize;
        let end = start
            .saturating_add(ev.field_len as usize)
            .min(self.fields.len());
        let mut initial_len = end.saturating_sub(start);
        let mut has_tombstones = initial_len > 0;

        if end == self.fields.len() {
            self.fields.reserve(additional);
            self.field_plain.reserve(additional);
        } else {
            self.fields.reserve(initial_len + additional);
            self.field_plain.reserve(initial_len + additional);
            let new_start = self.fields.len();
            let mut moved = 0usize;
            for idx in start..end {
                let f = self.fields[idx];
                if f.active {
                    self.fields.push(f);
                    self.field_plain.push(self.field_plain[idx]);
                    moved += 1;
                }
            }
            start = new_start;
            initial_len = moved;
            has_tombstones = false;
            if let Some(ev_mut) = self.events.get_mut(event_idx) {
                ev_mut.field_start = u32::try_from(new_start).unwrap_or(u32::MAX);
                ev_mut.field_len = u32::try_from(moved).unwrap_or(u32::MAX);
            }
        }

        let remaining = MAX_FIELDS_PER_EVENT.saturating_sub(initial_len);
        Some(TapeFieldBatch {
            tape: self,
            event_idx,
            start,
            initial_len,
            added: 0,
            remaining,
            has_tombstones,
        })
    }

    /// Iterate over active `(key_bytes, FieldValue)` entries of `event_idx`.
    pub fn iter_fields(&self, event_idx: usize) -> impl Iterator<Item = (&[u8], FieldValue)> {
        let bytes = &self.bytes;
        self.raw_fields(event_idx)
            .iter()
            .filter(|f| f.active)
            .map(move |f| (f.key.as_slice(bytes), f.value))
    }

    /// Look up the latest active value for `key` on `event_idx`.
    pub fn get_field(&self, event_idx: usize, key: &[u8]) -> Option<FieldValue> {
        let bytes = &self.bytes;
        self.raw_fields(event_idx)
            .iter()
            .rev()
            .find(|f| f.active && f.key.as_slice(bytes) == key)
            .map(|f| f.value)
    }

    /// Look up an active string field value as `&[u8]`.
    pub fn get_str(&self, event_idx: usize, key: &[u8]) -> Option<&[u8]> {
        match self.get_field(event_idx, key)? {
            FieldValue::Str(r) | FieldValue::Json(r) => Some(self.slice(r)),
            _ => None,
        }
    }

    /// What a field says as text, also one that is a number. `service` and `body` are those of the
    /// log.
    pub fn text_of(&self, event_idx: usize, key: &[u8]) -> Option<Cow<'_, [u8]>> {
        let of_log = |part: fn(&TapeEvent) -> ByteRange| {
            let text = self.event(event_idx).map(|event| self.slice(part(event)));
            text.filter(|text| !text.is_empty()).map(Cow::Borrowed)
        };
        let number = |text: String| Some(Cow::Owned(text.into_bytes()));
        match self.get_field(event_idx, key) {
            Some(FieldValue::Str(text) | FieldValue::Json(text)) => {
                Some(Cow::Borrowed(self.slice(text)))
            }
            Some(FieldValue::Int(value)) => number(value.to_string()),
            Some(FieldValue::Float(value)) => number(value.to_string()),
            Some(FieldValue::Bool(value)) => number(value.to_string()),
            Some(FieldValue::Null) => None,
            None => match key {
                b"service" | b"_service" | b"service.name" => of_log(|event| event.service),
                b"body" | b"_raw" => of_log(|event| event.body),
                _ => None,
            },
        }
    }

    /// Append a new field or overwrite an existing active field on `event_idx`.
    /// Enforces `MAX_FIELDS_PER_EVENT` and `MAX_KEY_BYTES`.
    pub fn set_field(&mut self, event_idx: usize, key: &[u8], value: FieldValue) -> bool {
        self.set_field_plain(event_idx, key, value, 0)
    }

    /// [`Self::set_field`] with known plain-JSON flags (`PLAIN_KEY`, `PLAIN_VAL`).
    pub(crate) fn set_field_plain(
        &mut self,
        event_idx: usize,
        key: &[u8],
        value: FieldValue,
        plain: u8,
    ) -> bool {
        if key.is_empty() {
            return false;
        }
        if key.len() > MAX_KEY_BYTES {
            say_field_is_left_out(key);
            return false;
        }
        let Some(ev) = self.events.get(event_idx).copied() else {
            return false;
        };
        let start = ev.field_start as usize;
        let end = start
            .saturating_add(ev.field_len as usize)
            .min(self.fields.len());

        // Fast in-place overwrite if key already exists.
        for idx in start..end {
            if self.fields[idx].active && self.fields[idx].key.as_slice(&self.bytes) == key {
                self.fields[idx].value = value;
                self.field_plain[idx] = (self.field_plain[idx] & PLAIN_KEY) | plain;
                return true;
            }
        }

        let key_r = self.push_bytes(key);
        self.append_field_range(event_idx, start, end, key_r, value, plain)
    }

    /// Append a field whose key is known not to exist on `event_idx`.
    /// Enforces `MAX_FIELDS_PER_EVENT` and `MAX_KEY_BYTES`.
    pub fn push_new_field(&mut self, event_idx: usize, key: &[u8], value: FieldValue) -> bool {
        self.push_new_field_plain(event_idx, key, value, 0)
    }

    /// [`Self::push_new_field`] with known plain-JSON flags (`PLAIN_KEY`, `PLAIN_VAL`).
    pub(crate) fn push_new_field_plain(
        &mut self,
        event_idx: usize,
        key: &[u8],
        value: FieldValue,
        plain: u8,
    ) -> bool {
        if key.is_empty() {
            return false;
        }
        if key.len() > MAX_KEY_BYTES {
            say_field_is_left_out(key);
            return false;
        }
        let Some(ev) = self.events.get(event_idx).copied() else {
            return false;
        };
        let start = ev.field_start as usize;
        let end = start
            .saturating_add(ev.field_len as usize)
            .min(self.fields.len());
        let key_r = self.push_bytes(key);
        self.append_field_range(event_idx, start, end, key_r, value, plain)
    }

    fn append_field_range(
        &mut self,
        event_idx: usize,
        start: usize,
        end: usize,
        key_r: ByteRange,
        value: FieldValue,
        plain: u8,
    ) -> bool {
        // Active fields cannot exceed the raw slot span, so only count once the span reaches the cap.
        if end.saturating_sub(start) >= MAX_FIELDS_PER_EVENT
            && self.fields[start..end].iter().filter(|f| f.active).count() >= MAX_FIELDS_PER_EVENT
        {
            say_field_is_left_out(key_r.as_slice(&self.bytes));
            return false;
        }

        let new_field = TapeField {
            key: key_r,
            value,
            active: true,
        };

        // O(1) tail-append fast path (always hit for single-event streaming or newest event).
        if end == self.fields.len() {
            self.fields.push(new_field);
            self.field_plain.push(plain);
            if let Some(ev_mut) = self.events.get_mut(event_idx) {
                ev_mut.field_len = ev_mut.field_len.saturating_add(1);
            }
            return true;
        }

        // Relocate active fields of an earlier event to tail (still 0 allocs within pre-sized Vec).
        let new_start = u32::try_from(self.fields.len()).unwrap_or(u32::MAX);
        let mut moved = 0u32;
        for idx in start..end {
            let f = self.fields[idx];
            if f.active {
                self.fields.push(f);
                self.field_plain.push(self.field_plain[idx]);
                moved += 1;
            }
        }
        self.fields.push(new_field);
        self.field_plain.push(plain);
        moved += 1;
        if let Some(ev_mut) = self.events.get_mut(event_idx) {
            ev_mut.field_start = new_start;
            ev_mut.field_len = moved;
        }
        true
    }

    /// Convenience helper to set a UTF-8/byte string field.
    pub fn set_str(&mut self, event_idx: usize, key: &[u8], val: &[u8]) -> bool {
        let vr = self.push_bytes(val);
        self.set_field(event_idx, key, FieldValue::Str(vr))
    }

    /// Update an event's raw body bytes in-place (appends new bytes into the arena).
    pub fn set_body(&mut self, event_idx: usize, new_body: &[u8]) {
        let r = self.push_bytes(new_body);
        if let Some(ev) = self.events.get_mut(event_idx) {
            ev.body = r;
        }
    }

    /// The kind or the name of the source of `event`, when `field` is for one of them and it is known.
    pub(crate) fn source_part(&self, event: &TapeEvent, field: &[u8]) -> Option<&[u8]> {
        if event.source.is_empty() || !field.starts_with(b"hallow.source") {
            return None;
        }
        let (kind, name) = crate::sources::split_source(self.slice(event.source));
        match field {
            crate::pipeline::SOURCE_FIELD => Some(kind),
            crate::pipeline::SOURCE_NAME_FIELD => name,
            _ => None,
        }
    }

    /// Say where an event came from: the kind of the source, and its name after a dot if it has one.
    pub fn set_source(&mut self, event_idx: usize, source: &[u8]) {
        let source = self.push_bytes(source);
        if let Some(event) = self.events.get_mut(event_idx) {
            event.source = source;
        }
    }

    /// Set the severity and how it is written. Without a text it gets the usual one.
    pub(crate) fn set_severity(&mut self, event_idx: usize, severity: u8, text: &[u8]) {
        let severity_text = self.push_bytes(text);
        if let Some(event) = self.events.get_mut(event_idx) {
            event.severity = severity;
            event.severity_text = severity_text;
        }
    }

    /// The text of the severity of an event that came with this severity and text.
    pub(crate) fn severity_text<'a>(
        &'a self,
        event: &TapeEvent,
        was: u8,
        text: &'a [u8],
    ) -> &'a [u8] {
        if !event.severity_text.is_empty() {
            self.slice(event.severity_text)
        } else if event.severity == was {
            text
        } else {
            severity_num_to_text(event.severity).as_bytes()
        }
    }

    /// Update an event's service name bytes.
    pub fn set_service(&mut self, event_idx: usize, new_service: &[u8]) {
        let r = self.push_bytes(new_service);
        if let Some(ev) = self.events.get_mut(event_idx) {
            ev.service = r;
        }
    }

    /// Tombstone-drop a field by key in `O(field_len)` with zero shifts. If there is no `key`, this
    /// drops what is in it, such as `key.id`.
    pub fn drop_field(&mut self, event_idx: usize, key: &[u8]) -> bool {
        if key.contains(&b'*') {
            // (what Hallow says about a log is not what somebody means by `h*`)
            let is_ours =
                |name: &[u8]| name.starts_with(b"hallow.") && !key.starts_with(b"hallow.");
            return self.drop_named(event_idx, |name| is_like(name, key) && !is_ours(name));
        }
        self.drop_named(event_idx, |name| name == key)
            || self.drop_named(event_idx, |name| is_inside(name, key))
    }

    fn drop_named(&mut self, event_idx: usize, is_named: impl Fn(&[u8]) -> bool) -> bool {
        let mut removed = false;
        for at in self.field_range(event_idx) {
            let field = &mut self.fields[at];
            if field.active && is_named(field.key.as_slice(&self.bytes)) {
                field.active = false;
                removed = true;
            }
        }
        removed
    }

    fn field_range(&self, event_idx: usize) -> Range<usize> {
        let event = self.events.get(event_idx).copied().unwrap_or_default();
        let start = event.field_start as usize;
        let end = start.saturating_add(event.field_len as usize);
        start..end.min(self.fields.len())
    }

    /// Whether there are fields in `name`, such as `name.id`.
    pub(crate) fn has_inside(&self, event_idx: usize, name: &[u8]) -> bool {
        let mut fields = self.fields[self.field_range(event_idx)].iter();
        fields.any(|field| field.active && is_inside(field.key.as_slice(&self.bytes), name))
    }

    /// Keep ONLY fields whose keys appear in `allowlist`; tombstone all others. If there is none with
    /// a name of the list, what is in it stays, such as `name.id`.
    pub fn keep_only_fields(&mut self, event_idx: usize, allowlist: &[Vec<u8>]) {
        for at in self.field_range(event_idx) {
            let key = self.fields[at].key.as_slice(&self.bytes);
            let is_kept = |name: &Vec<u8>| {
                name == key
                    || (is_inside(key, name) && self.get_field(event_idx, name).is_none())
                    || (name.contains(&b'*') && is_like(key, name))
            };
            if self.fields[at].active && !allowlist.iter().any(is_kept) {
                self.fields[at].active = false;
            }
        }
    }

    /// Rename a field key in-place without allocating outside the tape arena. If there is no `from`,
    /// this renames what is in it.
    pub fn rename_field(&mut self, event_idx: usize, from: &[u8], to: &[u8]) -> bool {
        if to.is_empty() || to.len() > MAX_KEY_BYTES || from == to {
            return false;
        }
        if let Some(val) = self.get_field(event_idx, from) {
            self.drop_field(event_idx, from);
            return self.set_field(event_idx, to, val);
        }
        // (`from.id` becomes `to.id`)
        let mut inside = Vec::new();
        for at in self.field_range(event_idx) {
            let field = self.fields[at];
            let key = field.key.as_slice(&self.bytes);
            if field.active && is_inside(key, from) {
                inside.push(([to, &key[from.len()..]].concat(), field.value));
            }
        }
        self.drop_named(event_idx, |name| is_inside(name, from));
        let mut is_renamed = false;
        for (name, value) in inside {
            is_renamed |= self.set_field(event_idx, &name, value);
        }
        is_renamed
    }

    /// Truncate a string field value to at most `max_bytes` (preserving valid UTF-8 boundaries).
    pub fn truncate_field(&mut self, event_idx: usize, key: &[u8], max_bytes: usize) -> bool {
        let Some(ev) = self.events.get(event_idx).copied() else {
            return false;
        };
        let start = ev.field_start as usize;
        let end = start
            .saturating_add(ev.field_len as usize)
            .min(self.fields.len());
        for idx in start..end {
            if self.fields[idx].active
                && self.fields[idx].key.as_slice(&self.bytes) == key
                && let FieldValue::Str(mut r) | FieldValue::Json(mut r) = self.fields[idx].value
                && (r.len as usize) > max_bytes
            {
                let raw = r.as_slice(&self.bytes);
                let mut cut = max_bytes;
                while cut > 0 && (raw[cut] & 0xC0) == 0x80 {
                    cut -= 1;
                }
                #[allow(clippy::cast_possible_truncation)]
                {
                    r.len = cut as u32;
                }
                self.fields[idx].value = FieldValue::Str(r);
                self.field_plain[idx] &= PLAIN_KEY;
                return true;
            }
        }
        false
    }

    /// Serialize an event's active fields as a compact JSON object into `out` (zero alloc on reuse).
    pub fn serialize_json_into(&self, event_idx: usize, out: &mut Vec<u8>) {
        out.push(b'{');
        let mut first = true;
        for (k, v) in self.iter_fields(event_idx) {
            if !first {
                out.push(b',');
            }
            first = false;
            write_json_escaped(k, out);
            out.push(b':');
            self.write_json_value(v, out);
        }
        out.push(b'}');
    }

    fn write_json_value(&self, value: FieldValue, out: &mut Vec<u8>) {
        match value {
            FieldValue::Str(r) => write_json_escaped(self.slice(r), out),
            FieldValue::Json(r) => out.extend_from_slice(self.slice(r)),
            FieldValue::Int(n) => {
                let mut buf = [0u8; 32];
                let s = fmt_i64_buf(n, &mut buf);
                out.extend_from_slice(s);
            }
            FieldValue::Float(x) => {
                if x.is_finite() {
                    let _ = write!(ByteFmt(out), "{x}");
                } else {
                    out.extend_from_slice(b"null");
                }
            }
            FieldValue::Bool(b) => out.extend_from_slice(if b { b"true" } else { b"false" }),
            FieldValue::Null => out.extend_from_slice(b"null"),
        }
    }

    /// The same with `{"user":{"id":1}}` for the field `user.id`, and a list for the fields
    /// `roles.0`, `roles.1` and so on.
    pub fn serialize_nested_json_into(&self, event_idx: usize, out: &mut Vec<u8>) {
        let fields = self.iter_fields(event_idx).collect::<Vec<_>>();
        self.write_nested_json(&fields, true, out);
    }

    fn write_nested_json(&self, fields: &[(&[u8], FieldValue)], is_top: bool, out: &mut Vec<u8>) {
        #[derive(Default)]
        struct Member<'a> {
            value: Option<FieldValue>,
            inner: Vec<(&'a [u8], FieldValue)>,
        }
        let mut members: Vec<(&[u8], Member<'_>)> = Vec::new();
        let mut places = std::collections::HashMap::new();
        for (name, value) in fields {
            let dot = name.iter().position(|b| *b == b'.');
            let split = dot.filter(|dot| *dot > 0 && dot + 1 < name.len());
            let member = split.map_or(*name, |dot| &name[..dot]);
            let place = *places.entry(member).or_insert_with(|| {
                members.push((member, Member::default()));
                members.len() - 1
            });
            match split {
                Some(dot) => members[place].1.inner.push((&name[dot + 1..], *value)),
                None => members[place].1.value = Some(*value),
            }
        }
        // (a name with a value of its own can have nothing in it, unless that was empty before)
        let is_empty = |value: &FieldValue| matches!(value, FieldValue::Json(r) if r.len == 2);
        let own_value = |member: &Member<'_>| {
            member
                .value
                .filter(|v| member.inner.is_empty() || !is_empty(v))
        };
        let mut number = [0u8; 32];
        let is_list = !is_top
            && (0i64..).zip(&members).all(|(at, (name, member))| {
                let has_both = own_value(member).is_some() && !member.inner.is_empty();
                *name == fmt_i64_buf(at, &mut number) && !has_both
            });
        out.push(if is_list { b'[' } else { b'{' });
        let mut is_first = true;
        let mut start = |name: &[&[u8]], out: &mut Vec<u8>| {
            if !std::mem::take(&mut is_first) {
                out.push(b',');
            }
            if !is_list {
                write_json_escaped(&name.concat(), out);
                out.push(b':');
            }
        };
        for (name, member) in &members {
            if let Some(value) = own_value(member) {
                start(&[name], out);
                self.write_json_value(value, out);
                for (inner, value) in &member.inner {
                    start(&[name, b".", inner], out);
                    self.write_json_value(*value, out);
                }
            } else {
                start(&[name], out);
                self.write_nested_json(&member.inner, false, out);
            }
        }
        out.push(if is_list { b']' } else { b'}' });
    }

    /// Serialize an event's active fields as `logfmt` `key=value` pairs into `out`.
    pub fn serialize_kv_into(&self, event_idx: usize, out: &mut Vec<u8>) {
        let mut first = true;
        for (k, v) in self.iter_fields(event_idx) {
            if !first {
                out.push(b' ');
            }
            first = false;
            out.extend_from_slice(k);
            out.push(b'=');
            match v {
                FieldValue::Str(r) | FieldValue::Json(r) => {
                    let s = self.slice(r);
                    if s.is_empty()
                        || s.iter()
                            .any(|&b| b <= b' ' || b == b'"' || b == b'=' || b == b'\\')
                    {
                        write_json_escaped(s, out);
                    } else {
                        out.extend_from_slice(s);
                    }
                }
                FieldValue::Int(n) => {
                    let mut buf = [0u8; 32];
                    out.extend_from_slice(fmt_i64_buf(n, &mut buf));
                }
                FieldValue::Float(x) => {
                    if x.is_finite() {
                        let _ = write!(ByteFmt(out), "{x}");
                    } else {
                        out.extend_from_slice(b"null");
                    }
                }
                FieldValue::Bool(b) => {
                    out.extend_from_slice(if b { b"true" } else { b"false" });
                }
                FieldValue::Null => out.extend_from_slice(b"null"),
            }
        }
    }
}

struct ByteFmt<'a>(&'a mut Vec<u8>);

/// Batched field appender returned by [`EventTape::begin_field_batch`].
#[derive(Debug)]
pub(crate) struct TapeFieldBatch<'a> {
    tape: &'a mut EventTape,
    event_idx: usize,
    start: usize,
    initial_len: usize,
    added: usize,
    remaining: usize,
    has_tombstones: bool,
}

impl TapeFieldBatch<'_> {
    #[inline]
    pub(crate) const fn cur_len(&self) -> usize {
        self.initial_len + self.added
    }

    #[inline]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.tape.bytes
    }

    #[inline]
    pub(crate) fn push_bytes(&mut self, data: &[u8]) -> ByteRange {
        self.tape.push_bytes(data)
    }

    #[inline]
    pub(crate) fn extend_template_start(
        &mut self,
        template_fields: &[TapeField],
        template_plain: &[u8],
    ) -> Option<usize> {
        let count = template_fields.len();
        if count != template_plain.len() {
            return None;
        }
        if count > self.remaining {
            let _ = self.recount_remaining();
            if count > self.remaining {
                return None;
            }
        }
        let dst_start = self.tape.fields.len();
        self.tape.fields.extend_from_slice(template_fields);
        self.tape.field_plain.extend_from_slice(template_plain);
        self.remaining -= count;
        self.added += count;
        Some(dst_start)
    }

    #[inline]
    pub(crate) fn split_for_fill(
        &mut self,
        dst_start: usize,
        count: usize,
    ) -> (&[u8], &mut [TapeField], &mut [u8]) {
        let end = dst_start + count;
        (
            &self.tape.bytes,
            &mut self.tape.fields[dst_start..end],
            &mut self.tape.field_plain[dst_start..end],
        )
    }

    #[inline]
    pub(crate) fn set_slot(&mut self, abs_idx: usize, value: FieldValue, plain: u8) {
        self.tape.fields[abs_idx].value = value;
        self.tape.field_plain[abs_idx] = plain;
    }

    #[inline]
    pub(crate) fn deactivate_slot(&mut self, abs_idx: usize) {
        if self.tape.fields[abs_idx].active {
            self.tape.fields[abs_idx].active = false;
            self.remaining += 1;
            self.has_tombstones = true;
        }
    }

    #[inline]
    pub(crate) fn has_field_in(&self, limit: usize, key: &[u8]) -> bool {
        let end = self.start + limit.min(self.initial_len + self.added);
        let bytes = &self.tape.bytes;
        self.tape.fields[self.start..end]
            .iter()
            .any(|f| f.active && f.key.as_slice(bytes) == key)
    }

    #[cold]
    fn recount_remaining(&mut self) -> bool {
        if !self.has_tombstones {
            return false;
        }
        self.has_tombstones = false;
        let end = self.start + self.initial_len + self.added;
        let active = self.tape.fields[self.start..end]
            .iter()
            .filter(|f| f.active)
            .count();
        self.remaining = MAX_FIELDS_PER_EVENT.saturating_sub(active);
        self.remaining > 0
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn push_range_plain(
        &mut self,
        key: ByteRange,
        value: FieldValue,
        plain: u8,
    ) -> bool {
        if key.len == 0 {
            return false;
        }
        if (key.len as usize) > MAX_KEY_BYTES {
            say_field_is_left_out(key.as_slice(&self.tape.bytes));
            return false;
        }
        if self.remaining == 0 && !self.recount_remaining() {
            say_field_is_left_out(key.as_slice(&self.tape.bytes));
            return false;
        }
        self.tape.fields.push(TapeField {
            key,
            value,
            active: true,
        });
        self.tape.field_plain.push(plain);
        self.remaining -= 1;
        self.added += 1;
        true
    }

    #[inline]
    pub(crate) fn push_new_plain(&mut self, key: &[u8], value: FieldValue, plain: u8) -> bool {
        if key.is_empty() {
            return false;
        }
        if key.len() > MAX_KEY_BYTES {
            say_field_is_left_out(key);
            return false;
        }
        if self.remaining == 0 && !self.recount_remaining() {
            say_field_is_left_out(key);
            return false;
        }
        let key_r = self.tape.push_bytes(key);
        self.tape.fields.push(TapeField {
            key: key_r,
            value,
            active: true,
        });
        self.tape.field_plain.push(plain);
        self.remaining -= 1;
        self.added += 1;
        true
    }
}

impl Drop for TapeFieldBatch<'_> {
    #[inline]
    fn drop(&mut self) {
        if self.added > 0
            && let Some(ev) = self.tape.events.get_mut(self.event_idx)
        {
            ev.field_len = u32::try_from(self.initial_len + self.added).unwrap_or(u32::MAX);
        }
    }
}

impl std::fmt::Write for ByteFmt<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

pub(crate) fn fmt_i64_buf(mut n: i64, buf: &mut [u8; 32]) -> &[u8] {
    if n == 0 {
        buf[31] = b'0';
        return &buf[31..];
    }
    let neg = n < 0;
    let mut mag = n.unsigned_abs();
    let mut pos = 32;
    while mag > 0 {
        pos -= 1;
        buf[pos] = b'0' + (mag % 10) as u8;
        mag /= 10;
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    let _ = &mut n;
    &buf[pos..]
}

fn write_json_escaped(raw: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1F => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0x0F) as usize]);
            }
            _ => out.push(b),
        }
        i += 1;
    }
    out.push(b'"');
}

// ============================================================================
// 1. Zero-Alloc JSON Parser (SIMD memchr2 string fast path + dot-path flatten)
// ============================================================================

/// Whether `key` is the name of something in `name`, as `user.id` is in `user`.
pub(crate) fn is_inside(key: &[u8], name: &[u8]) -> bool {
    let rest = key.strip_prefix(name);
    !name.is_empty() && rest.is_some_and(|rest| rest.first() == Some(&b'.'))
}

/// Whether the field `key`, or one that it is in, has a name like `pattern`, where `*` is any text.
pub(crate) fn is_like(key: &[u8], pattern: &[u8]) -> bool {
    let dots = (0..key.len()).filter(|at| key[*at] == b'.');
    let mut ends = dots.chain([key.len()]);
    ends.any(|end| is_all_like(&key[..end], pattern))
}

fn is_all_like(text: &[u8], pattern: &[u8]) -> bool {
    let (mut at, mut next) = (0, 0);
    // The last `*`, and where what it stands for ends.
    let mut star = None;
    while at < text.len() {
        if pattern.get(next) == Some(&b'*') {
            star = Some((next, at));
            next += 1;
        } else if pattern.get(next) == Some(&text[at]) {
            (at, next) = (at + 1, next + 1);
        } else if let Some((known, end)) = star {
            star = Some((known, end + 1));
            (at, next) = (end + 1, known + 1);
        } else {
            return false;
        }
    }
    pattern[next..].iter().all(|b| *b == b'*')
}

/// Structured parser errors returned on malformed untrusted payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    Syntax,
    DepthExceeded,
    NotMatched,
}

/// Stack-allocated dot-path key prefix (`[u8; MAX_KEY_BYTES]`) with zero heap allocations.
struct KeyStack {
    buf: [u8; MAX_KEY_BYTES],
    len: usize,
}

impl KeyStack {
    const fn new() -> Self {
        Self {
            buf: [0u8; MAX_KEY_BYTES],
            len: 0,
        }
    }

    fn push_segment(&mut self, seg: &[u8]) -> Option<usize> {
        let prev = self.len;
        let need_dot = usize::from(prev > 0);
        if prev + need_dot + seg.len() > MAX_KEY_BYTES {
            return None;
        }
        if need_dot == 1 {
            self.buf[self.len] = b'.';
            self.len += 1;
        }
        self.buf[self.len..self.len + seg.len()].copy_from_slice(seg);
        self.len += seg.len();
        Some(prev)
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Parse a JSON object (flattening nested objects & arrays with dot notation) directly
/// into `tape` for `event_idx` with **zero heap allocations** after tape warmup.
///
/// # Errors
/// Returns [`ParseError`] if `input` is not a valid JSON object or exceeds `MAX_NESTING_DEPTH`.
pub fn parse_json_into(
    tape: &mut EventTape,
    event_idx: usize,
    input: &[u8],
) -> Result<usize, ParseError> {
    parse_json_under(tape, event_idx, b"", input)
}

/// The same with fields called `name.member`, unless `name` is empty.
pub(crate) fn parse_json_under(
    tape: &mut EventTape,
    event_idx: usize,
    name: &[u8],
    input: &[u8],
) -> Result<usize, ParseError> {
    let mut p = JsonParser {
        src: input,
        pos: 0,
        fields_added: 0,
    };
    p.skip_ws();
    if p.peek() != Some(b'{') {
        return Err(ParseError::Syntax);
    }
    let mut ks = KeyStack::new();
    let _ = ks.push_segment(name);
    p.parse_object(tape, event_idx, &mut ks, 0)?;
    Ok(p.fields_added)
}

struct JsonParser<'a> {
    src: &'a [u8],
    pos: usize,
    fields_added: usize,
}

impl JsonParser<'_> {
    #[inline]
    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    #[inline]
    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    /// An object or a list with nothing in it has no fields of its own, so it is one.
    fn keep_empty(&mut self, tape: &mut EventTape, event_idx: usize, ks: &KeyStack, text: &[u8]) {
        if ks.len > 0 {
            let text = tape.push_bytes(text);
            if tape.set_field(event_idx, ks.as_slice(), FieldValue::Json(text)) {
                self.fields_added += 1;
            }
        }
    }

    fn parse_object(
        &mut self,
        tape: &mut EventTape,
        event_idx: usize,
        ks: &mut KeyStack,
        depth: usize,
    ) -> Result<(), ParseError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(ParseError::DepthExceeded);
        }
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.keep_empty(tape, event_idx, ks, b"{}");
            return Ok(());
        }
        loop {
            self.skip_ws();
            let mut key_buf = [0u8; MAX_KEY_BYTES];
            let key_len = self.parse_string_into_buf(&mut key_buf)?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(ParseError::Syntax);
            }
            self.pos += 1;
            self.skip_ws();

            if let Some(saved) = ks.push_segment(&key_buf[..key_len]) {
                self.parse_value(tape, event_idx, ks, depth + 1)?;
                ks.len = saved;
            } else {
                self.skip_value(depth + 1)?;
            }

            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(ParseError::Syntax),
            }
        }
    }

    fn parse_array(
        &mut self,
        tape: &mut EventTape,
        event_idx: usize,
        ks: &mut KeyStack,
        depth: usize,
    ) -> Result<(), ParseError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(ParseError::DepthExceeded);
        }
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.keep_empty(tape, event_idx, ks, b"[]");
            return Ok(());
        }
        let mut idx = 0i64;
        loop {
            self.skip_ws();
            let mut idx_buf = [0u8; 32];
            let seg = fmt_i64_buf(idx, &mut idx_buf);
            if let Some(saved) = ks.push_segment(seg) {
                self.parse_value(tape, event_idx, ks, depth + 1)?;
                ks.len = saved;
            } else {
                self.skip_value(depth + 1)?;
            }
            idx += 1;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(ParseError::Syntax),
            }
        }
    }

    fn parse_value(
        &mut self,
        tape: &mut EventTape,
        event_idx: usize,
        ks: &mut KeyStack,
        depth: usize,
    ) -> Result<(), ParseError> {
        match self.peek() {
            Some(b'{') => self.parse_object(tape, event_idx, ks, depth),
            Some(b'[') => self.parse_array(tape, event_idx, ks, depth),
            Some(b'"') => {
                let r = self.parse_string_into_tape(tape)?;
                if tape.set_field(event_idx, ks.as_slice(), FieldValue::Str(r)) {
                    self.fields_added += 1;
                }
                Ok(())
            }
            Some(b't') if self.src[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                if tape.set_field(event_idx, ks.as_slice(), FieldValue::Bool(true)) {
                    self.fields_added += 1;
                }
                Ok(())
            }
            Some(b'f') if self.src[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                if tape.set_field(event_idx, ks.as_slice(), FieldValue::Bool(false)) {
                    self.fields_added += 1;
                }
                Ok(())
            }
            Some(b'n') if self.src[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                if tape.set_field(event_idx, ks.as_slice(), FieldValue::Null) {
                    self.fields_added += 1;
                }
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                let val = self.parse_number()?;
                if tape.set_field(event_idx, ks.as_slice(), val) {
                    self.fields_added += 1;
                }
                Ok(())
            }
            _ => Err(ParseError::Syntax),
        }
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), ParseError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(ParseError::DepthExceeded);
        }
        match self.peek() {
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let mut dummy = [0u8; 8];
                    let _ = self.parse_string_into_buf(&mut dummy)?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(ParseError::Syntax);
                    }
                    self.pos += 1;
                    self.skip_ws();
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(ParseError::Syntax),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => return Err(ParseError::Syntax),
                    }
                }
            }
            Some(b'"') => {
                let mut dummy = [0u8; 8];
                let _ = self.parse_string_into_buf(&mut dummy)?;
                Ok(())
            }
            Some(b't') if self.src[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.src[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.src[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                let _ = self.parse_number()?;
                Ok(())
            }
            _ => Err(ParseError::Syntax),
        }
    }

    fn parse_string_into_buf(&mut self, dst: &mut [u8]) -> Result<usize, ParseError> {
        if self.peek() != Some(b'"') {
            return Err(ParseError::Syntax);
        }
        self.pos += 1;
        let mut out_len = 0usize;
        loop {
            let rem = self.src.get(self.pos..).ok_or(ParseError::Syntax)?;
            let hit = memchr2(b'"', b'\\', rem).ok_or(ParseError::Syntax)?;
            let plain = &rem[..hit];
            let copy = plain.len().min(dst.len().saturating_sub(out_len));
            dst[out_len..out_len + copy].copy_from_slice(&plain[..copy]);
            out_len += copy;
            self.pos += hit;
            if self.src[self.pos] == b'"' {
                self.pos += 1;
                return Ok(out_len);
            }
            self.pos += 1; // '\\'
            let mut esc_buf = [0u8; 4];
            let esc_slice = self.decode_escape(&mut esc_buf)?;
            let copy_e = esc_slice.len().min(dst.len().saturating_sub(out_len));
            dst[out_len..out_len + copy_e].copy_from_slice(&esc_slice[..copy_e]);
            out_len += copy_e;
        }
    }

    fn parse_string_into_tape(&mut self, tape: &mut EventTape) -> Result<ByteRange, ParseError> {
        if self.peek() != Some(b'"') {
            return Err(ParseError::Syntax);
        }
        self.pos += 1;
        let start = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
        loop {
            let rem = self.src.get(self.pos..).ok_or(ParseError::Syntax)?;
            let hit = memchr2(b'"', b'\\', rem).ok_or(ParseError::Syntax)?;
            tape.bytes.extend_from_slice(&rem[..hit]);
            self.pos += hit;
            if self.src[self.pos] == b'"' {
                self.pos += 1;
                let end = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
                return Ok(ByteRange {
                    start,
                    len: end.saturating_sub(start),
                });
            }
            self.pos += 1; // '\\'
            let mut esc_buf = [0u8; 4];
            let esc_slice = self.decode_escape(&mut esc_buf)?;
            tape.bytes.extend_from_slice(esc_slice);
        }
    }

    fn decode_escape<'b>(&mut self, buf: &'b mut [u8; 4]) -> Result<&'b [u8], ParseError> {
        let b = self.peek().ok_or(ParseError::Syntax)?;
        self.pos += 1;
        let single = match b {
            b'"' => b'"',
            b'\\' => b'\\',
            b'/' => b'/',
            b'b' => 0x08,
            b'f' => 0x0C,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let code = self.parse_hex4()?;
                let ch = if (0xD800..=0xDBFF).contains(&code) {
                    if !self.src[self.pos..].starts_with(b"\\u") {
                        return Err(ParseError::Syntax);
                    }
                    self.pos += 2;
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(ParseError::Syntax);
                    }
                    let cp =
                        0x1_0000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                    char::from_u32(cp).ok_or(ParseError::Syntax)?
                } else {
                    char::from_u32(u32::from(code)).ok_or(ParseError::Syntax)?
                };
                let encoded = ch.encode_utf8(buf);
                return Ok(encoded.as_bytes());
            }
            _ => return Err(ParseError::Syntax),
        };
        buf[0] = single;
        Ok(&buf[..1])
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        let slice = self
            .src
            .get(self.pos..self.pos + 4)
            .ok_or(ParseError::Syntax)?;
        let mut v = 0u16;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(ParseError::Syntax),
            };
            v = (v << 4) | d;
        }
        self.pos += 4;
        Ok(v)
    }

    fn parse_number(&mut self) -> Result<FieldValue, ParseError> {
        let start = self.pos;
        let mut is_float = false;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err(ParseError::Syntax);
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(ParseError::Syntax);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(ParseError::Syntax);
            }
        }
        let token =
            std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| ParseError::Syntax)?;
        if !is_float && let Ok(i) = token.parse::<i64>() {
            return Ok(FieldValue::Int(i));
        }
        let f = token.parse::<f64>().map_err(|_| ParseError::Syntax)?;
        Ok(FieldValue::Float(f))
    }
}

// ============================================================================
// 2. Key-Value (`logfmt`) Parser
// ============================================================================

/// Parse `logfmt` / `k=v` pairs (`key=val key2="quoted val"`) into `tape` with 0 heap allocs.
pub fn parse_kv_into(tape: &mut EventTape, event_idx: usize, input: &[u8]) -> usize {
    let mut pos = 0usize;
    let mut added = 0usize;
    let n = input.len();
    while pos < n {
        while pos < n && matches!(input[pos], b' ' | b'\t' | b'\r' | b'\n' | b',' | b';') {
            pos += 1;
        }
        if pos >= n {
            break;
        }
        let key_start = pos;
        while pos < n && !matches!(input[pos], b'=' | b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        let key = &input[key_start..pos];
        if pos >= n || input[pos] != b'=' || key.is_empty() {
            while pos < n && !matches!(input[pos], b' ' | b'\t' | b'\r' | b'\n') {
                pos += 1;
            }
            continue;
        }
        pos += 1; // '='
        if pos >= n {
            if tape.set_str(event_idx, key, b"") {
                added += 1;
            }
            break;
        }
        let val = if input[pos] == b'"' || input[pos] == b'\'' {
            let quote = input[pos];
            pos += 1;
            let r_start = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
            while pos < n {
                let rem = &input[pos..];
                if let Some(hit) = memchr2(quote, b'\\', rem) {
                    tape.bytes.extend_from_slice(&rem[..hit]);
                    pos += hit;
                    if input[pos] == quote {
                        pos += 1;
                        break;
                    }
                    pos += 1; // '\\'
                    if pos < n {
                        let escaped = match input[pos] {
                            b'n' => b'\n',
                            b't' => b'\t',
                            b'r' => b'\r',
                            other => other,
                        };
                        tape.bytes.push(escaped);
                        pos += 1;
                    }
                } else {
                    tape.bytes.extend_from_slice(rem);
                    pos = n;
                    break;
                }
            }
            let r_end = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
            FieldValue::Str(ByteRange {
                start: r_start,
                len: r_end.saturating_sub(r_start),
            })
        } else {
            let v_start = pos;
            while pos < n && !matches!(input[pos], b' ' | b'\t' | b'\r' | b'\n') {
                pos += 1;
            }
            let raw_v = &input[v_start..pos];
            // (`a=1, b=2`: what separates the pairs is not in the value)
            let raw_v = raw_v
                .strip_suffix(b",")
                .or_else(|| raw_v.strip_suffix(b";"))
                .unwrap_or(raw_v);
            classify_scalar(tape, raw_v)
        };
        if tape.set_field(event_idx, key, val) {
            added += 1;
        }
    }
    added
}

fn classify_scalar(tape: &mut EventTape, raw: &[u8]) -> FieldValue {
    if raw == b"true" {
        return FieldValue::Bool(true);
    }
    if raw == b"false" {
        return FieldValue::Bool(false);
    }
    if raw == b"null" {
        return FieldValue::Null;
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        if let Ok(i) = s.parse::<i64>() {
            return FieldValue::Int(i);
        }
        if raw.contains(&b'.')
            && let Ok(f) = s.parse::<f64>()
            && f.is_finite()
        {
            return FieldValue::Float(f);
        }
    }
    FieldValue::Str(tape.push_bytes(raw))
}

// ============================================================================
// 3. RFC 4180 CSV Parser
// ============================================================================

/// Parse one RFC 4180 CSV/TSV line into `tape` mapped onto `headers` (or `col_N` fallback).
pub fn parse_csv_into(
    tape: &mut EventTape,
    event_idx: usize,
    input: &[u8],
    headers: &[impl AsRef<str>],
    delimiter: u8,
) -> usize {
    let trimmed = trim_crlf(input);
    if trimmed.is_empty() {
        return 0;
    }
    let mut pos = 0usize;
    let mut col = 0usize;
    let mut added = 0usize;
    let n = trimmed.len();
    let mut col_key_buf = [0u8; 32];

    while pos <= n {
        let val_range = if pos < n && trimmed[pos] == b'"' {
            pos += 1;
            let r_start = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
            while pos < n {
                if let Some(hit) = memchr(b'"', &trimmed[pos..]) {
                    tape.bytes.extend_from_slice(&trimmed[pos..pos + hit]);
                    pos += hit + 1;
                    if pos < n && trimmed[pos] == b'"' {
                        tape.bytes.push(b'"');
                        pos += 1;
                    } else {
                        break;
                    }
                } else {
                    tape.bytes.extend_from_slice(&trimmed[pos..]);
                    pos = n;
                    break;
                }
            }
            if pos < n && trimmed[pos] == delimiter {
                pos += 1;
            } else {
                pos = n + 1; // done
            }
            let r_end = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
            ByteRange {
                start: r_start,
                len: r_end.saturating_sub(r_start),
            }
        } else {
            let start = pos;
            let next_delim = if pos < n {
                memchr(delimiter, &trimmed[pos..])
            } else {
                None
            };
            let end = if let Some(off) = next_delim {
                pos = start + off + 1;
                start + off
            } else {
                pos = n + 1;
                n
            };
            tape.push_bytes(&trimmed[start..end])
        };

        let key_bytes: &[u8] = if let Some(h) = headers.get(col) {
            h.as_ref().as_bytes()
        } else {
            let mut num_buf = [0u8; 32];
            #[allow(clippy::cast_possible_wrap)]
            let num_s = fmt_i64_buf(col as i64, &mut num_buf);
            col_key_buf[..4].copy_from_slice(b"col_");
            let klen = 4 + num_s.len();
            col_key_buf[4..klen].copy_from_slice(num_s);
            &col_key_buf[..klen]
        };

        if tape.set_field(event_idx, key_bytes, FieldValue::Str(val_range)) {
            added += 1;
        }
        col += 1;
    }
    added
}

// ============================================================================
// 4. Syslog RFC 5424 & RFC 3164 Parser
// ============================================================================

/// Parse an RFC 5424 or RFC 3164 Syslog message directly into `tape`.
///
/// Updates `ev.timestamp_ns`, `ev.severity`, `ev.service`, and `ev.body`, plus structured
/// `syslog.*` and `sd.*` fields.
///
/// # Errors
/// Returns [`ParseError::NotMatched`] if input does not begin with a valid `<PRI>` header.
pub fn parse_syslog_into(
    tape: &mut EventTape,
    event_idx: usize,
    input: &[u8],
    default_year: i32,
) -> Result<usize, ParseError> {
    let line = trim_crlf(input);
    if !line.starts_with(b"<") {
        return Err(ParseError::NotMatched);
    }
    let close = memchr(b'>', &line[1..]).ok_or(ParseError::NotMatched)? + 1;
    if close <= 1 || close > 4 {
        return Err(ParseError::NotMatched);
    }
    let pri_str = std::str::from_utf8(&line[1..close]).map_err(|_| ParseError::NotMatched)?;
    let pri: u16 = pri_str.parse().map_err(|_| ParseError::NotMatched)?;
    if pri > 191 {
        return Err(ParseError::NotMatched);
    }
    let facility = i64::from(pri >> 3);
    let sev = (pri & 0x07) as u8;
    let otlp_sev = crate::sources::severity_of_syslog(sev);

    let mut added = 0usize;
    if tape.set_field(
        event_idx,
        b"syslog.priority",
        FieldValue::Int(i64::from(pri)),
    ) {
        added += 1;
    }
    if tape.set_field(event_idx, b"syslog.facility", FieldValue::Int(facility)) {
        added += 1;
    }
    if tape.set_field(
        event_idx,
        b"syslog.severity",
        FieldValue::Int(i64::from(sev)),
    ) {
        added += 1;
    }
    if let Some(ev) = tape.event_mut(event_idx) {
        ev.severity = otlp_sev;
    }

    let rest = &line[close + 1..];
    // RFC 5424 starts with "<PRI>1 " (version digit + space).
    if rest.len() >= 2 && rest[0].is_ascii_digit() && rest[1] == b' ' {
        added += parse_syslog_5424(tape, event_idx, rest)?;
        return Ok(added);
    }
    // Otherwise parse RFC 3164 BSD Syslog: "Mmm dd hh:mm:ss HOST TAG[PID]: MSG"
    added += parse_syslog_3164(tape, event_idx, rest, default_year);
    Ok(added)
}

fn parse_syslog_5424(
    tape: &mut EventTape,
    event_idx: usize,
    rest: &[u8],
) -> Result<usize, ParseError> {
    let mut pos = 0usize;
    let mut added = 0usize;
    let version = next_ws_token(rest, &mut pos).ok_or(ParseError::Syntax)?;
    let ts = next_ws_token(rest, &mut pos).ok_or(ParseError::Syntax)?;
    let host = next_ws_token(rest, &mut pos).ok_or(ParseError::Syntax)?;
    let app = next_ws_token(rest, &mut pos).ok_or(ParseError::Syntax)?;
    let procid = next_ws_token(rest, &mut pos).ok_or(ParseError::Syntax)?;
    let msgid = next_ws_token(rest, &mut pos).ok_or(ParseError::Syntax)?;

    if let Ok(v) = std::str::from_utf8(version)
        && let Ok(vi) = v.parse::<i64>()
        && tape.set_field(event_idx, b"syslog.version", FieldValue::Int(vi))
    {
        added += 1;
    }
    if ts != b"-"
        && let Some(ns) = parse_timestamp_ns(ts, 1970)
        && let Some(ev) = tape.event_mut(event_idx)
    {
        ev.timestamp_ns = ns;
    }
    if host != b"-" && tape.set_str(event_idx, b"host", host) {
        added += 1;
    }
    if app != b"-" {
        tape.set_service(event_idx, app);
        if tape.set_str(event_idx, b"app_name", app) {
            added += 1;
        }
    }
    if procid != b"-" && tape.set_str(event_idx, b"proc_id", procid) {
        added += 1;
    }
    if msgid != b"-" && tape.set_str(event_idx, b"msg_id", msgid) {
        added += 1;
    }

    while pos < rest.len() && rest[pos] == b' ' {
        pos += 1;
    }
    // Structured Data: either "-" or one or more "[id k="v" ...]" blocks
    if pos < rest.len() {
        if rest[pos] == b'-' && (pos + 1 == rest.len() || rest[pos + 1] == b' ') {
            pos += 1;
        } else {
            added += parse_syslog_sd(tape, event_idx, rest, &mut pos);
        }
    }
    while pos < rest.len() && rest[pos] == b' ' {
        pos += 1;
    }
    let msg = rest.get(pos..).unwrap_or(b"");
    let msg = msg.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(msg);
    tape.set_body(event_idx, msg);
    Ok(added)
}

fn parse_syslog_sd(tape: &mut EventTape, event_idx: usize, src: &[u8], pos: &mut usize) -> usize {
    let mut added = 0usize;
    let mut ks = KeyStack::new();
    while *pos < src.len() && src[*pos] == b'[' {
        *pos += 1;
        let id_start = *pos;
        while *pos < src.len() && !matches!(src[*pos], b' ' | b']') {
            *pos += 1;
        }
        let sd_id = &src[id_start..*pos];
        ks.len = 0;
        let _ = ks.push_segment(b"sd");
        let _ = ks.push_segment(sd_id);

        while *pos < src.len() && src[*pos] != b']' {
            while *pos < src.len() && src[*pos] == b' ' {
                *pos += 1;
            }
            if *pos >= src.len() || src[*pos] == b']' {
                break;
            }
            let p_start = *pos;
            while *pos < src.len() && !matches!(src[*pos], b'=' | b']' | b' ') {
                *pos += 1;
            }
            let pname = &src[p_start..*pos];
            if *pos >= src.len() || src[*pos] != b'=' {
                break;
            }
            *pos += 1;
            if *pos >= src.len() || src[*pos] != b'"' {
                break;
            }
            *pos += 1;
            let v_start = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
            while *pos < src.len() {
                let rem = &src[*pos..];
                if let Some(hit) = memchr2(b'"', b'\\', rem) {
                    tape.bytes.extend_from_slice(&rem[..hit]);
                    *pos += hit;
                    if src[*pos] == b'"' {
                        *pos += 1;
                        break;
                    }
                    *pos += 1;
                    if *pos < src.len() {
                        tape.bytes.push(src[*pos]);
                        *pos += 1;
                    }
                } else {
                    tape.bytes.extend_from_slice(rem);
                    *pos = src.len();
                    break;
                }
            }
            let v_end = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
            if let Some(saved) = ks.push_segment(pname) {
                if tape.set_field(
                    event_idx,
                    ks.as_slice(),
                    FieldValue::Str(ByteRange {
                        start: v_start,
                        len: v_end.saturating_sub(v_start),
                    }),
                ) {
                    added += 1;
                }
                ks.len = saved;
            }
        }
        if *pos < src.len() && src[*pos] == b']' {
            *pos += 1;
        }
    }
    added
}

fn parse_syslog_3164(
    tape: &mut EventTape,
    event_idx: usize,
    rest: &[u8],
    default_year: i32,
) -> usize {
    let mut added = 0usize;
    let mut pos = 0usize;
    // BSD timestamp is 15 bytes: "Dec 23 19:14:53" or "Dec  3 19:14:53"
    if rest.len() >= 15
        && let Some(ns) = parse_bsd_syslog_ts(&rest[..15], default_year)
    {
        if let Some(ev) = tape.event_mut(event_idx) {
            ev.timestamp_ns = ns;
        }
        pos = 15;
        while pos < rest.len() && rest[pos] == b' ' {
            pos += 1;
        }
    }
    if let Some(host) = next_ws_token(rest, &mut pos)
        && tape.set_str(event_idx, b"host", host)
    {
        added += 1;
    }
    while pos < rest.len() && rest[pos] == b' ' {
        pos += 1;
    }
    let tail = rest.get(pos..).unwrap_or(b"");
    if let Some(colon) = memchr(b':', tail)
        && colon > 0
        && colon <= 64
        && !tail[..colon].contains(&b' ')
    {
        let tag = &tail[..colon];
        if let Some(lb) = memchr(b'[', tag)
            && tag.ends_with(b"]")
        {
            let app = &tag[..lb];
            let pid = &tag[lb + 1..tag.len() - 1];
            tape.set_service(event_idx, app);
            if tape.set_str(event_idx, b"app_name", app) {
                added += 1;
            }
            if tape.set_str(event_idx, b"proc_id", pid) {
                added += 1;
            }
        } else {
            tape.set_service(event_idx, tag);
            if tape.set_str(event_idx, b"app_name", tag) {
                added += 1;
            }
        }
        let msg = tail[colon + 1..]
            .strip_prefix(b" ")
            .unwrap_or(&tail[colon + 1..]);
        tape.set_body(event_idx, msg);
    } else {
        tape.set_body(event_idx, tail);
    }
    added
}

// ============================================================================
// 5. CEF (Common Event Format) & LEEF (IBM QRadar) Parsers
// ============================================================================

/// Parse an `ArcSight` CEF line (`CEF:0|Vendor|Product|Version|SigID|Name|Sev|ext...`).
///
/// # Errors
/// Returns [`ParseError::NotMatched`] if `CEF:` marker is absent or headers are incomplete.
pub fn parse_cef_into(
    tape: &mut EventTape,
    event_idx: usize,
    input: &[u8],
) -> Result<usize, ParseError> {
    let line = trim_crlf(input);
    let cef_idx = find_subslice(line, b"CEF:").ok_or(ParseError::NotMatched)?;
    let body = &line[cef_idx + 4..];

    let mut pos = 0usize;
    let mut header_ranges = [ByteRange::EMPTY; 7];
    for slot in &mut header_ranges {
        let r_start = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
        let mut found_pipe = false;
        while pos < body.len() {
            let rem = &body[pos..];
            if let Some(hit) = memchr2(b'|', b'\\', rem) {
                tape.bytes.extend_from_slice(&rem[..hit]);
                pos += hit;
                if body[pos] == b'|' {
                    pos += 1;
                    found_pipe = true;
                    break;
                }
                pos += 1;
                if pos < body.len() {
                    tape.bytes.push(body[pos]);
                    pos += 1;
                }
            } else {
                tape.bytes.extend_from_slice(rem);
                pos = body.len();
                break;
            }
        }
        if !found_pipe {
            return Err(ParseError::Syntax);
        }
        let r_end = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
        *slot = ByteRange {
            start: r_start,
            len: r_end.saturating_sub(r_start),
        };
    }

    let names: [&[u8]; 7] = [
        b"cef.version",
        b"cef.vendor",
        b"cef.product",
        b"cef.device_version",
        b"cef.signature_id",
        b"cef.name",
        b"cef.severity",
    ];
    let mut added = 0usize;
    for (k, r) in names.into_iter().zip(header_ranges) {
        if tape.set_field(event_idx, k, FieldValue::Str(r)) {
            added += 1;
        }
    }
    if !header_ranges[2].is_empty()
        && let Some(ev) = tape.event_mut(event_idx)
    {
        ev.service = header_ranges[2];
    }

    // Parse CEF extensions: multi-word values delimited by next ` <ident>=` boundary.
    let ext = body.get(pos..).unwrap_or(b"");
    added += parse_cef_extensions(tape, event_idx, ext);
    Ok(added)
}

fn parse_cef_extensions(tape: &mut EventTape, event_idx: usize, ext: &[u8]) -> usize {
    let mut added = 0usize;
    let mut pos = 0usize;
    let n = ext.len();

    while pos < n {
        while pos < n && ext[pos] == b' ' {
            pos += 1;
        }
        let Some(eq_rel) = memchr(b'=', &ext[pos..]) else {
            break;
        };
        let key = &ext[pos..pos + eq_rel];
        pos += eq_rel + 1;
        if key.is_empty() || key.contains(&b' ') {
            break;
        }

        // Scan forward for the next unescaped ` <key>=` boundary.
        let val_start = pos;
        let mut val_end = n;
        let mut scan = pos;
        while scan < n {
            if ext[scan] == b'\\' && scan + 1 < n {
                scan += 2;
                continue;
            }
            if ext[scan] == b' ' {
                let mut k_start = scan + 1;
                while k_start < n && ext[k_start] == b' ' {
                    k_start += 1;
                }
                let mut k_end = k_start;
                while k_end < n
                    && (ext[k_end].is_ascii_alphanumeric()
                        || ext[k_end] == b'_'
                        || ext[k_end] == b'.')
                {
                    k_end += 1;
                }
                if k_end > k_start && k_end < n && ext[k_end] == b'=' {
                    val_end = scan;
                    pos = k_start;
                    break;
                }
            }
            scan += 1;
        }
        if val_end == n {
            pos = n;
        }

        // Unescape `\=` and `\\` into tape bytes.
        let raw_val = &ext[val_start..val_end];
        let r_start = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
        let mut i = 0;
        while i < raw_val.len() {
            if raw_val[i] == b'\\' && i + 1 < raw_val.len() {
                let esc = match raw_val[i + 1] {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    other => other,
                };
                tape.bytes.push(esc);
                i += 2;
            } else {
                tape.bytes.push(raw_val[i]);
                i += 1;
            }
        }
        let r_end = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
        if tape.set_field(
            event_idx,
            key,
            FieldValue::Str(ByteRange {
                start: r_start,
                len: r_end.saturating_sub(r_start),
            }),
        ) {
            added += 1;
        }
    }
    added
}

/// Parse an IBM `QRadar` LEEF v1.0 or v2.0 line (`LEEF:1.0|Vendor|Product|Version|EventID|k=v\t...`).
///
/// # Errors
/// Returns [`ParseError::NotMatched`] if `LEEF:` header is absent or malformed.
pub fn parse_leef_into(
    tape: &mut EventTape,
    event_idx: usize,
    input: &[u8],
) -> Result<usize, ParseError> {
    let line = trim_crlf(input);
    let idx = find_subslice(line, b"LEEF:").ok_or(ParseError::NotMatched)?;
    let body = &line[idx + 5..];

    let mut parts = body.splitn(6, |&b| b == b'|');
    let version = parts.next().ok_or(ParseError::Syntax)?;
    let vendor = parts.next().ok_or(ParseError::Syntax)?;
    let product = parts.next().ok_or(ParseError::Syntax)?;
    let prod_ver = parts.next().ok_or(ParseError::Syntax)?;
    let event_id = parts.next().ok_or(ParseError::Syntax)?;
    let mut rest = parts.next().unwrap_or(b"");

    let mut delim = b'\t';
    if version.starts_with(b"2.")
        && let Some(p) = memchr(b'|', rest)
    {
        let d_spec = &rest[..p];
        if d_spec.len() == 1 {
            delim = d_spec[0];
        } else if let Some(hex) = d_spec
            .strip_prefix(b"0x")
            .or_else(|| d_spec.strip_prefix(b"x"))
            && let Ok(hs) = std::str::from_utf8(hex)
            && let Ok(v) = u8::from_str_radix(hs, 16)
        {
            delim = v;
        }
        rest = &rest[p + 1..];
    }

    let mut added = 0usize;
    for (k, v) in [
        (b"leef.version".as_slice(), version),
        (b"leef.vendor".as_slice(), vendor),
        (b"leef.product".as_slice(), product),
        (b"leef.product_version".as_slice(), prod_ver),
        (b"leef.event_id".as_slice(), event_id),
    ] {
        if tape.set_str(event_idx, k, v) {
            added += 1;
        }
    }
    if !product.is_empty() {
        tape.set_service(event_idx, product);
    }

    for item in rest.split(|&b| b == delim) {
        if let Some(eq) = memchr(b'=', item) {
            let k = trim_ascii(&item[..eq]);
            let v = &item[eq + 1..];
            if !k.is_empty() && tape.set_str(event_idx, k, v) {
                added += 1;
            }
        }
    }
    Ok(added)
}

// ============================================================================
// 6. Lightweight Flat XML Parser (with entity unescaping & depth guard)
// ============================================================================

/// Parse an XML snippet into dot-flattened fields (`Tag.Child`, `Tag.@attr`) with zero allocs.
///
/// # Errors
/// Returns [`ParseError`] if no XML root tag is present or depth exceeds `MAX_NESTING_DEPTH`.
pub fn parse_xml_into(
    tape: &mut EventTape,
    event_idx: usize,
    input: &[u8],
) -> Result<usize, ParseError> {
    let mut pos = 0usize;
    let n = input.len();
    let mut ks = KeyStack::new();
    let mut stack = [0usize; MAX_NESTING_DEPTH];
    let mut depth = 0usize;
    let mut added = 0usize;
    let mut saw_tag = false;
    let before = tape.raw_fields(event_idx).len();

    while pos < n {
        let Some(lt_rel) = memchr(b'<', &input[pos..]) else {
            break;
        };
        let text = trim_ascii(&input[pos..pos + lt_rel]);
        if !text.is_empty() && depth > 0 {
            let r = FieldValue::Str(push_xml_unescaped(tape, text));
            if set_xml_field(tape, event_idx, ks.as_slice(), r, before) {
                added += 1;
            }
        }
        pos += lt_rel + 1;
        if pos >= n {
            return Err(ParseError::Syntax);
        }

        // Skip comments, processing instructions, CDATA
        if input[pos..].starts_with(b"!--") {
            let end = find_subslice(&input[pos + 3..], b"-->").ok_or(ParseError::Syntax)?;
            pos += 3 + end + 3;
            continue;
        }
        if input[pos] == b'?' {
            let end = find_subslice(&input[pos + 1..], b"?>").ok_or(ParseError::Syntax)?;
            pos += 1 + end + 2;
            continue;
        }
        if input[pos..].starts_with(b"![CDATA[") {
            let end = find_subslice(&input[pos + 8..], b"]]>").ok_or(ParseError::Syntax)?;
            if depth > 0 {
                let cdata = &input[pos + 8..pos + 8 + end];
                let r = FieldValue::Str(tape.push_bytes(cdata));
                if set_xml_field(tape, event_idx, ks.as_slice(), r, before) {
                    added += 1;
                }
            }
            pos += 8 + end + 3;
            continue;
        }

        let gt_rel = end_of_tag(&input[pos..]).ok_or(ParseError::Syntax)?;
        let tag_inner = trim_ascii(&input[pos..pos + gt_rel]);
        pos += gt_rel + 1;
        if tag_inner.is_empty() {
            continue;
        }
        saw_tag = true;

        if tag_inner[0] == b'/' {
            if depth > 0 {
                depth -= 1;
                ks.len = stack[depth];
            }
            continue;
        }

        let self_closing = tag_inner.ends_with(b"/");
        let content = if self_closing {
            trim_ascii(&tag_inner[..tag_inner.len() - 1])
        } else {
            tag_inner
        };

        let name_end = content
            .iter()
            .position(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(content.len());
        let tag_name = &content[..name_end];
        let attrs = content.get(name_end..).unwrap_or(b"");

        if depth >= MAX_NESTING_DEPTH {
            return Err(ParseError::DepthExceeded);
        }
        let saved = ks.push_segment(tag_name).unwrap_or(ks.len);
        added += parse_xml_attrs(tape, event_idx, &mut ks, attrs, before);

        if self_closing {
            ks.len = saved;
        } else {
            stack[depth] = saved;
            depth += 1;
        }
    }

    if !saw_tag {
        return Err(ParseError::NotMatched);
    }
    Ok(added)
}

/// Where the `>` is that ends a tag. One in quotes does not.
fn end_of_tag(tag: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        at += memchr3(b'>', b'"', b'\'', &tag[at..])?;
        if tag[at] == b'>' {
            return Some(at);
        }
        at += memchr(tag[at], &tag[at + 1..])? + 2;
    }
}

/// Set a field that an element or an attribute has. An element can come several times: the second one
/// is `name.1`, and so on. `before` is how many fields there were at the start.
fn set_xml_field(
    tape: &mut EventTape,
    event_idx: usize,
    name: &[u8],
    value: FieldValue,
    before: usize,
) -> bool {
    let is_new = |tape: &EventTape, name: &[u8]| {
        let fields = tape.raw_fields(event_idx).get(before..).unwrap_or_default();
        let mut names = fields.iter().filter(|field| field.active);
        !names.any(|field| tape.slice(field.key) == name)
    };
    if is_new(tape, name) {
        return tape.set_field(event_idx, name, value);
    }
    let next = (1..MAX_FIELDS_PER_EVENT)
        .map(|n| [name, b".", n.to_string().as_bytes()].concat())
        .find(|name| is_new(tape, name));
    next.is_some_and(|name| tape.set_field(event_idx, &name, value))
}

fn parse_xml_attrs(
    tape: &mut EventTape,
    event_idx: usize,
    ks: &mut KeyStack,
    attrs: &[u8],
    before: usize,
) -> usize {
    let mut pos = 0usize;
    let n = attrs.len();
    let mut added = 0usize;
    let mut attr_key = [0u8; MAX_KEY_BYTES];
    while pos < n {
        while pos < n && matches!(attrs[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        let k_start = pos;
        while pos < n && !matches!(attrs[pos], b'=' | b' ' | b'\t') {
            pos += 1;
        }
        let name = &attrs[k_start..pos];
        while pos < n && matches!(attrs[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= n || attrs[pos] != b'=' || name.is_empty() {
            break;
        }
        pos += 1;
        while pos < n && matches!(attrs[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= n || (attrs[pos] != b'"' && attrs[pos] != b'\'') {
            break;
        }
        let q = attrs[pos];
        pos += 1;
        let Some(end_rel) = memchr(q, &attrs[pos..]) else {
            break;
        };
        let raw_v = &attrs[pos..pos + end_rel];
        pos += end_rel + 1;

        if name.len() + 1 < MAX_KEY_BYTES {
            attr_key[0] = b'@';
            attr_key[1..=name.len()].copy_from_slice(name);
            if let Some(saved) = ks.push_segment(&attr_key[..=name.len()]) {
                let r = FieldValue::Str(push_xml_unescaped(tape, raw_v));
                if set_xml_field(tape, event_idx, ks.as_slice(), r, before) {
                    added += 1;
                }
                ks.len = saved;
            }
        }
    }
    added
}

fn push_xml_unescaped(tape: &mut EventTape, raw: &[u8]) -> ByteRange {
    if memchr(b'&', raw).is_none() {
        return tape.push_bytes(raw);
    }
    let start = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'&' {
            let rem = &raw[i..];
            if rem.starts_with(b"&amp;") {
                tape.bytes.push(b'&');
                i += 5;
                continue;
            }
            if rem.starts_with(b"&lt;") {
                tape.bytes.push(b'<');
                i += 4;
                continue;
            }
            if rem.starts_with(b"&gt;") {
                tape.bytes.push(b'>');
                i += 4;
                continue;
            }
            if rem.starts_with(b"&quot;") {
                tape.bytes.push(b'"');
                i += 6;
                continue;
            }
            if rem.starts_with(b"&apos;") {
                tape.bytes.push(b'\'');
                i += 6;
                continue;
            }
        }
        tape.bytes.push(raw[i]);
        i += 1;
    }
    let end = u32::try_from(tape.bytes.len()).unwrap_or(u32::MAX);
    ByteRange {
        start,
        len: end.saturating_sub(start),
    }
}

// ============================================================================
// 7. Auto-Timestamp Parser (RFC 3339 / Epoch / Apache CLF / BSD Syslog)
// ============================================================================

/// Zero-alloc auto-timestamp parser returning nanoseconds since Unix epoch.
///
/// Supports RFC 3339 / ISO-8601 (with fractional seconds & `Z`/`±HH:MM`), Unix epoch
/// (s / ms / us / ns & fractional float seconds), Apache/Nginx CLF, and BSD Syslog, which has no year
/// (see [`YEAR_FROM_CLOCK`]).
pub fn parse_timestamp_ns(raw: &[u8], default_year: i32) -> Option<u64> {
    let s = trim_ascii(raw);
    if s.is_empty() {
        return None;
    }
    // 1. Numeric Unix epoch (s / ms / us / ns or fractional s.fff)
    if s[0].is_ascii_digit() && s.iter().all(|&b| b.is_ascii_digit() || b == b'.') {
        return parse_epoch_ns(s);
    }
    // 2. RFC 3339 / ISO-8601: YYYY-MM-DD[T| ]HH:MM:SS[.frac][Z|±HH:MM]
    if s.len() >= 19 && s[4] == b'-' && s[7] == b'-' && (s[10] == b'T' || s[10] == b' ') {
        return parse_rfc3339_ns(s);
    }
    // 3. Apache/Nginx CLF: DD/Mon/YYYY:HH:MM:SS +0000
    if s.len() >= 20 && s[2] == b'/' && s[6] == b'/' && s[11] == b':' {
        return parse_clf_ns(s);
    }
    // 4. BSD Syslog: Mmm dd hh:mm:ss
    if s.len() >= 15 && s[3] == b' ' {
        return parse_bsd_syslog_ts(s, default_year);
    }
    None
}

/// The first time in the start of a line, such as `10.0.0.1 - - [29/Dec/2026:08:00:00 +0000] "GET /"`
/// or `2026/12/29 08:00:00 [error] no`. A number counts only if it is all of `text`.
pub(crate) fn find_timestamp_ns(text: &[u8], default_year: i32) -> Option<u64> {
    const LOOK_IN: usize = 256;
    let start = &text[..text.len().min(LOOK_IN)];
    let is_new = |at: usize| at == 0 || !start[at - 1].is_ascii_alphanumeric();
    parse_timestamp_ns(text, default_year).or_else(|| {
        let mut places = (0..start.len().saturating_sub(14)).filter(|at| is_new(*at));
        places.find_map(|at| time_at_start(&start[at..], default_year))
    })
}

/// The time that `s` starts with, whatever comes after it.
fn time_at_start(s: &[u8], default_year: i32) -> Option<u64> {
    if !s[0].is_ascii_digit() {
        return (s[3] == b' ')
            .then(|| parse_bsd_syslog_ts(s, default_year))
            .flatten();
    }
    if s.len() >= 20 && s[2] == b'/' && s[6] == b'/' && s[11] == b':' {
        return parse_clf_ns(s);
    }
    let is_date = s.len() >= 19
        && matches!(s[4], b'-' | b'/')
        && s[7] == s[4]
        && matches!(s[10], b'T' | b' ')
        && s[13] == b':'
        && s[16] == b':';
    if !is_date {
        return None;
    }
    let digits = |from: usize| {
        let rest = s.get(from..).unwrap_or_default();
        rest.iter().take_while(|b| b.is_ascii_digit()).count()
    };
    let mut time = [0u8; 40];
    let mut len = 19;
    if matches!(s.get(19), Some(b'.' | b',')) && (1..=12).contains(&digits(20)) {
        len = 20 + digits(20);
    }
    time[..len].copy_from_slice(&s[..len]);
    (time[4], time[7]) = (b'-', b'-');
    // (`+0100`, `+01:00` or `+01`, also after a space)
    let zone = len + usize::from(s.get(len) == Some(&b' '));
    let zone_len = match digits(zone + 1) {
        4 => 5,
        2 if s.get(zone + 3) == Some(&b':') && digits(zone + 4) == 2 => 6,
        2 => 3,
        _ => 0,
    };
    if zone_len > 0 && matches!(s[zone], b'+' | b'-') {
        time[len..len + zone_len].copy_from_slice(&s[zone..zone + zone_len]);
        len += zone_len;
    }
    parse_rfc3339_ns(&time[..len])
}

fn parse_epoch_ns(s: &[u8]) -> Option<u64> {
    let whole = memchr(b'.', s).unwrap_or(s.len());
    let val = parse_u64_ascii(&s[..whole])?;
    let unit = match whole {
        1..=10 => 1_000_000_000,
        11..=13 => 1_000_000,
        14..=16 => 1_000,
        17..=20 => 1,
        _ => return None,
    };
    let rest = match s.get(whole + 1..) {
        Some(rest) => parse_frac_nanos(rest)? / (1_000_000_000 / unit),
        None => 0,
    };
    val.checked_mul(unit)?.checked_add(rest)
}

fn parse_rfc3339_ns(s: &[u8]) -> Option<u64> {
    let year = i32::try_from(parse_u64_ascii(&s[0..4])?).ok()?;
    let month = u32::try_from(parse_u64_ascii(&s[5..7])?).ok()?;
    let day = u32::try_from(parse_u64_ascii(&s[8..10])?).ok()?;
    let hour = parse_u64_ascii(&s[11..13])?;
    let min = parse_u64_ascii(&s[14..16])?;
    let sec = parse_u64_ascii(&s[17..19])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let mut pos = 19usize;
    let mut nanos = 0u64;
    if pos < s.len() && (s[pos] == b'.' || s[pos] == b',') {
        pos += 1;
        let f_start = pos;
        while pos < s.len() && s[pos].is_ascii_digit() {
            pos += 1;
        }
        nanos = parse_frac_nanos(&s[f_start..pos])?;
    }

    let mut tz_offset_secs = 0i64;
    if s.get(pos) == Some(&b' ') {
        pos += 1;
    }
    if pos < s.len() && &s[pos..] != b"UTC" {
        match s[pos] {
            b'Z' | b'z' => {}
            b'+' | b'-' => {
                let sign = if s[pos] == b'+' { 1i64 } else { -1i64 };
                pos += 1;
                if pos + 2 > s.len() {
                    return None;
                }
                let tz_h = i64::try_from(parse_u64_ascii(&s[pos..pos + 2])?).ok()?;
                pos += 2;
                if pos < s.len() && s[pos] == b':' {
                    pos += 1;
                }
                let tz_m = if pos + 2 <= s.len() {
                    i64::try_from(parse_u64_ascii(&s[pos..pos + 2])?).ok()?
                } else {
                    0
                };
                tz_offset_secs = sign * (tz_h * 3600 + tz_m * 60);
            }
            _ => return None,
        }
    }

    assemble_unix_ns(year, month, day, hour, min, sec, nanos, tz_offset_secs)
}

fn parse_clf_ns(s: &[u8]) -> Option<u64> {
    let day = u32::try_from(parse_u64_ascii(&s[0..2])?).ok()?;
    let month = parse_month_abbr(&s[3..6])?;
    let year = i32::try_from(parse_u64_ascii(&s[7..11])?).ok()?;
    let hour = parse_u64_ascii(&s[12..14])?;
    let min = parse_u64_ascii(&s[15..17])?;
    let sec = parse_u64_ascii(&s[18..20])?;

    let mut tz_offset_secs = 0i64;
    let rem = trim_ascii(s.get(20..).unwrap_or(b""));
    if rem.len() >= 5 && (rem[0] == b'+' || rem[0] == b'-') {
        let sign = if rem[0] == b'+' { 1i64 } else { -1i64 };
        let tz_h = i64::try_from(parse_u64_ascii(&rem[1..3])?).ok()?;
        let tz_m = i64::try_from(parse_u64_ascii(&rem[3..5])?).ok()?;
        tz_offset_secs = sign * (tz_h * 3600 + tz_m * 60);
    }
    assemble_unix_ns(year, month, day, hour, min, sec, 0, tz_offset_secs)
}

pub(crate) fn parse_bsd_syslog_ts(s: &[u8], default_year: i32) -> Option<u64> {
    if s.len() < 15 {
        return None;
    }
    let month = parse_month_abbr(&s[0..3])?;
    let day_slice = trim_ascii(&s[4..6]);
    let day = u32::try_from(parse_u64_ascii(day_slice)?).ok()?;
    let hour = parse_u64_ascii(&s[7..9])?;
    let min = parse_u64_ascii(&s[10..12])?;
    let sec = parse_u64_ascii(&s[13..15])?;
    let in_year = |year| assemble_unix_ns(year, month, day, hour, min, sec, 0, 0);
    if default_year != YEAR_FROM_CLOCK {
        return in_year(default_year);
    }
    // Reading the clock costs more than the rest, so the last reading is used for dates close to it.
    let seen = CLOCK_NS.load(Ordering::Relaxed);
    if seen > 0
        && let Some(ns) = in_latest_year(in_year, seen)
        && ns.abs_diff(seen) < 2 * DAY_NS
    {
        return Some(ns);
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let now = u64::try_from(now.as_nanos()).ok()?;
    CLOCK_NS.store(now, Ordering::Relaxed);
    in_latest_year(in_year, now)
}

/// Stands for the year of a date that came without one. It is the last year in which the date is
/// not in the future.
pub const YEAR_FROM_CLOCK: i32 = 0;
/// The last time that the clock was read for [`YEAR_FROM_CLOCK`].
static CLOCK_NS: AtomicU64 = AtomicU64::new(0);
const DAY_NS: u64 = 86_400 * 1_000_000_000;

/// The date in the last year in which it is at most two days ahead of `now`. The clock or the time
/// zone of a sender can be ahead.
fn in_latest_year(in_year: impl Fn(i32) -> Option<u64>, now: u64) -> Option<u64> {
    let newest = now + 2 * DAY_NS;
    // It can be one too high, which the comparison sorts out.
    let year = 1971 + i32::try_from(newest / (365 * DAY_NS)).ok()?;
    (0..4)
        .filter_map(|back| in_year(year - back))
        .find(|ns| *ns <= newest)
}

fn parse_month_abbr(m: &[u8]) -> Option<u32> {
    match m {
        b"Jan" | b"JAN" => Some(1),
        b"Feb" | b"FEB" => Some(2),
        b"Mar" | b"MAR" => Some(3),
        b"Apr" | b"APR" => Some(4),
        b"May" | b"MAY" => Some(5),
        b"Jun" | b"JUN" => Some(6),
        b"Jul" | b"JUL" => Some(7),
        b"Aug" | b"AUG" => Some(8),
        b"Sep" | b"SEP" => Some(9),
        b"Oct" | b"OCT" => Some(10),
        b"Nov" | b"NOV" => Some(11),
        b"Dec" | b"DEC" => Some(12),
        _ => None,
    }
}

/// Howard Hinnant's exact Gregorian civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 {
        i64::from(m) - 3
    } else {
        i64::from(m) + 9
    };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[allow(clippy::too_many_arguments)]
fn assemble_unix_ns(
    year: i32,
    month: u32,
    day: u32,
    hour: u64,
    min: u64,
    sec: u64,
    nanos: u64,
    tz_offset_secs: i64,
) -> Option<u64> {
    let days = days_from_civil(year, month, day);
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(i64::try_from(hour * 3600 + min * 60 + sec).ok()?)?;
    let utc_secs = local_secs.checked_sub(tz_offset_secs)?;
    let utc_u64 = u64::try_from(utc_secs).ok()?;
    utc_u64.checked_mul(1_000_000_000)?.checked_add(nanos)
}

fn parse_u64_ascii(s: &[u8]) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut v = 0u64;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    Some(v)
}

fn parse_frac_nanos(s: &[u8]) -> Option<u64> {
    let mut nanos = 0u64;
    let mut mult = 100_000_000u64;
    for &b in s.iter().take(9) {
        if !b.is_ascii_digit() {
            return None;
        }
        nanos += u64::from(b - b'0') * mult;
        mult /= 10;
    }
    Some(nanos)
}

// ============================================================================
// 8. Bounded Multiline Stack-Trace Breaker (`multiline_break`)
// ============================================================================

/// Stateful bounded multiline event assembler merging Java/Python/Go/Rust stack traces
/// into a single event without ever exceeding `max_lines` or `max_bytes`.
#[derive(Debug, Clone)]
pub struct MultilineAssembler {
    buf: Vec<u8>,
    lines: usize,
    max_lines: usize,
    max_bytes: usize,
}

impl MultilineAssembler {
    /// Construct a bounded assembler (`max_lines >= 1`, `max_bytes >= 256`).
    pub fn new(max_lines: usize, max_bytes: usize) -> Self {
        let cap = max_bytes.clamp(256, 4 * 1024 * 1024);
        Self {
            buf: Vec::with_capacity(cap.min(16 * 1024)),
            lines: 0,
            max_lines: max_lines.max(1),
            max_bytes: cap,
        }
    }

    /// Whether there is no event that could get more lines.
    pub const fn is_empty(&self) -> bool {
        self.lines == 0
    }

    /// Returns `true` if `line` looks like a stack-trace continuation (indented, Java `at `,
    /// `Caused by:`, Python `File "`, Go goroutine frame, or `... N more`).
    #[inline]
    pub fn is_continuation(line: &[u8]) -> bool {
        if line.is_empty() {
            return false;
        }
        matches!(line[0], b' ' | b'\t')
            || line.starts_with(b"at ")
            || line.starts_with(b"Caused by:")
            || line.starts_with(b"Suppressed:")
            || line.starts_with(b"Traceback ")
            || line.starts_with(b"File \"")
            || line.starts_with(b"... ")
    }

    /// Feed one line; invokes `on_complete` whenever a finished event is emitted.
    pub fn push_line<F>(&mut self, line: &[u8], mut on_complete: F)
    where
        F: FnMut(&[u8]),
    {
        let clean = trim_crlf(line);
        if self.lines == 0 {
            let take = clean.len().min(self.max_bytes);
            self.buf.extend_from_slice(&clean[..take]);
            self.lines = 1;
            if self.lines >= self.max_lines || self.buf.len() >= self.max_bytes {
                on_complete(&self.buf);
                self.buf.clear();
                self.lines = 0;
            }
            return;
        }

        if Self::is_continuation(clean)
            && self.lines < self.max_lines
            && self.buf.len().saturating_add(1).saturating_add(clean.len()) <= self.max_bytes
        {
            self.buf.push(b'\n');
            self.buf.extend_from_slice(clean);
            self.lines += 1;
            return;
        }

        // Flush accumulated event and start new one.
        on_complete(&self.buf);
        self.buf.clear();
        self.lines = 0;

        let take = clean.len().min(self.max_bytes);
        self.buf.extend_from_slice(&clean[..take]);
        self.lines = 1;
        if self.lines >= self.max_lines || self.buf.len() >= self.max_bytes {
            on_complete(&self.buf);
            self.buf.clear();
            self.lines = 0;
        }
    }

    /// Flush any pending buffered multiline event at EOF or idle timeout.
    pub fn flush<F>(&mut self, mut on_complete: F)
    where
        F: FnMut(&[u8]),
    {
        if self.lines > 0 {
            on_complete(&self.buf);
            self.buf.clear();
            self.lines = 0;
        }
    }
}

// ============================================================================
// Internal Byte Helpers
// ============================================================================

#[inline]
fn trim_crlf(s: &[u8]) -> &[u8] {
    let mut end = s.len();
    while end > 0 && matches!(s[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &s[..end]
}

#[inline]
fn trim_ascii(s: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < s.len() && s[start].is_ascii_whitespace() {
        start += 1;
    }
    let mut end = s.len();
    while end > start && s[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &s[start..end]
}

fn next_ws_token<'a>(src: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    while *pos < src.len() && src[*pos] == b' ' {
        *pos += 1;
    }
    if *pos >= src.len() {
        return None;
    }
    let start = *pos;
    let off = memchr3(b' ', b'\t', b'\n', &src[start..]).unwrap_or(src.len() - start);
    *pos = start + off;
    Some(&src[start..*pos])
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut pos = 0;
    while pos + needle.len() <= haystack.len() {
        let hit = memchr(first, &haystack[pos..])?;
        let idx = pos + hit;
        if idx + needle.len() > haystack.len() {
            return None;
        }
        if &haystack[idx..idx + needle.len()] == needle {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_tape_crud_relocation_truncate_and_serializers() {
        let mut tape = EventTape::default();
        assert!(tape.is_empty());

        let e0 = tape.push_event(EventKind::Log, 100, 9, b"api", b"hello");
        let e1 = tape.push_event(EventKind::TraceSpan, 200, 17, b"db", b"err");
        assert_eq!(tape.len(), 2);

        assert!(tape.set_str(e0, b"env", b"prod"));
        assert!(tape.set_field(e0, b"status", FieldValue::Int(200)));
        assert!(tape.set_str(e1, b"host", b"node-1"));

        // Mutating e0 after e1 triggers tail relocation cleanly without losing e0 fields.
        assert!(tape.set_str(e0, b"msg", b"hello world with \"quotes\" & \nnewline"));
        assert!(tape.set_field(e0, b"lat", FieldValue::Float(12.5)));
        assert!(tape.set_field(e0, b"ok", FieldValue::Bool(true)));
        assert!(tape.set_field(e0, b"empty", FieldValue::Null));
        assert_eq!(tape.get_str(e0, b"env"), Some(b"prod".as_slice()));
        assert_eq!(tape.get_field(e0, b"status"), Some(FieldValue::Int(200)));
        assert_eq!(tape.get_str(e1, b"host"), Some(b"node-1".as_slice()));

        // Rename, truncate UTF-8 safely, drop, keep_only
        assert!(tape.rename_field(e0, b"env", b"deployment.env"));
        assert!(tape.get_str(e0, b"env").is_none());
        assert_eq!(
            tape.get_str(e0, b"deployment.env"),
            Some(b"prod".as_slice())
        );

        assert!(tape.set_str(e0, b"utf8", "café-rust".as_bytes()));
        assert!(tape.truncate_field(e0, b"utf8", 4)); // cuts cleanly before 2-byte 'é' end
        assert_eq!(
            tape.str_slice(match tape.get_field(e0, b"utf8").unwrap() {
                FieldValue::Str(r) => r,
                _ => panic!("expected str"),
            }),
            Some("caf")
        );

        let mut json = Vec::new();
        tape.serialize_json_into(e0, &mut json);
        let js = String::from_utf8(json).unwrap();
        assert!(js.contains("\"deployment.env\":\"prod\""));
        assert!(js.contains("\"status\":200"));
        assert!(js.contains("\"ok\":true"));
        assert!(js.contains("\"empty\":null"));

        let mut kv = Vec::new();
        tape.serialize_kv_into(e0, &mut kv);
        let kvs = String::from_utf8(kv).unwrap();
        assert!(kvs.contains("deployment.env=prod"));
        assert!(kvs.contains("status=200"));

        tape.keep_only_fields(e0, &[b"deployment.env".to_vec(), b"status".to_vec()]);
        assert!(tape.get_field(e0, b"ok").is_none());
        assert!(tape.get_field(e0, b"status").is_some());

        tape.clear();
        assert!(tape.is_empty());
    }

    #[test]
    fn json_parser_handles_nested_arrays_escapes_surrogates_and_depth_guard() {
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", b"");
        let raw = br#"{
            "service": "checkout",
            "http": {"method": "POST", "status": 500, "latency_ms": 42.75},
            "tags": ["prod", "v2"],
            "ok": false,
            "err": null,
            "msg": "line1\n\"quoted\"\t\u0041\uD83D\uDE00"
        }"#;
        let cnt = parse_json_into(&mut tape, ev, raw).unwrap();
        assert!(cnt >= 8);
        assert_eq!(tape.get_str(ev, b"service"), Some(b"checkout".as_slice()));
        assert_eq!(tape.get_str(ev, b"http.method"), Some(b"POST".as_slice()));
        assert_eq!(
            tape.get_field(ev, b"http.status"),
            Some(FieldValue::Int(500))
        );
        assert_eq!(
            tape.get_field(ev, b"http.latency_ms"),
            Some(FieldValue::Float(42.75))
        );
        assert_eq!(tape.get_str(ev, b"tags.0"), Some(b"prod".as_slice()));
        assert_eq!(tape.get_str(ev, b"tags.1"), Some(b"v2".as_slice()));
        assert_eq!(tape.get_field(ev, b"ok"), Some(FieldValue::Bool(false)));
        assert_eq!(tape.get_field(ev, b"err"), Some(FieldValue::Null));
        let msg = std::str::from_utf8(tape.get_str(ev, b"msg").unwrap()).unwrap();
        assert!(msg.contains("line1\n\"quoted\"\tA"));

        // A list whose first item has a name of its own in it keeps all names.
        let mixed = tape.push_event(EventKind::Log, 0, 9, b"svc", b"");
        let raw = br#"{"list": ["x", "z"], "list.0.b": "y", "plain": ["v"]}"#;
        parse_json_into(&mut tape, mixed, raw).unwrap();
        let mut out = Vec::new();
        tape.serialize_nested_json_into(mixed, &mut out);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            r#"{"list":{"0":"x","0.b":"y","1":"z"},"plain":["v"]}"#
        );

        // Depth bomb must return DepthExceeded without panicking
        let mut deep = Vec::new();
        for _ in 0..40 {
            deep.extend_from_slice(br#"{"a":"#);
        }
        deep.push(b'1');
        deep.extend(std::iter::repeat_n(b'}', 40));
        assert_eq!(
            parse_json_into(&mut tape, ev, &deep),
            Err(ParseError::DepthExceeded)
        );
        assert_eq!(
            parse_json_into(&mut tape, ev, b"not-json"),
            Err(ParseError::Syntax)
        );

        let ev2 = tape.push_event(EventKind::Log, 0, 9, b"svc", b"");
        let long_key = "k".repeat(260);
        let big = format!(
            r#"{{"{long_key}":{{"nested":[1,true,false,null,"s"]}},"e":1.5e-2,"empty_obj":{{}},"empty_arr":[]}}"#
        );
        parse_json_into(&mut tape, ev2, big.as_bytes()).unwrap();
        assert_eq!(tape.get_field(ev2, b"e"), Some(FieldValue::Float(0.015)));

        for bad in [
            br#"{"a":1"#.as_slice(),
            br#"{"a" 1}"#,
            br#"{"a":"\z"}"#,
            br#"{"a":"\uZZZZ"}"#,
            br#"{"a":-}"#,
            br#"{"a":1.}"#,
            br#"{"a":1e}"#,
            br#"{"a":tru}"#,
        ] {
            assert!(parse_json_into(&mut tape, ev2, bad).is_err());
        }
    }

    #[test]
    fn kv_csv_syslog_cef_leef_and_xml_parsers_extract_exact_fields() {
        let mut tape = EventTape::default();

        // KV / logfmt
        let ev_kv = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        let n_kv = parse_kv_into(
            &mut tape,
            ev_kv,
            br#"ts=1700000000 level=error msg="db timeout \"primary\"" retries=3 ok=false lat=12.5"#,
        );
        assert_eq!(n_kv, 6);
        assert_eq!(tape.get_field(ev_kv, b"retries"), Some(FieldValue::Int(3)));
        assert_eq!(tape.get_field(ev_kv, b"ok"), Some(FieldValue::Bool(false)));
        assert_eq!(
            tape.get_str(ev_kv, b"msg"),
            Some(b"db timeout \"primary\"".as_slice())
        );

        // CSV RFC 4180
        let ev_csv = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        let n_csv = parse_csv_into(
            &mut tape,
            ev_csv,
            br#"alice,"hello, ""world""",42,extra"#,
            &["user", "msg", "code"],
            b',',
        );
        assert_eq!(n_csv, 4);
        assert_eq!(tape.get_str(ev_csv, b"user"), Some(b"alice".as_slice()));
        assert_eq!(
            tape.get_str(ev_csv, b"msg"),
            Some(b"hello, \"world\"".as_slice())
        );
        assert_eq!(tape.get_str(ev_csv, b"col_3"), Some(b"extra".as_slice()));

        // Syslog RFC 5424
        let ev_5424 = tape.push_event(EventKind::Log, 0, 0, b"", b"");
        let s5424 = br#"<165>1 2026-12-23T19:14:53.123Z web-01 nginx 4211 ID47 [meta env="prod" region="us-east-1"] upstream timed out"#;
        parse_syslog_into(&mut tape, ev_5424, s5424, 2026).unwrap();
        assert_eq!(tape.get_str(ev_5424, b"host"), Some(b"web-01".as_slice()));
        assert_eq!(
            tape.get_str(ev_5424, b"app_name"),
            Some(b"nginx".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_5424, b"sd.meta.env"),
            Some(b"prod".as_slice())
        );
        assert_eq!(
            tape.slice(tape.event(ev_5424).unwrap().body),
            b"upstream timed out"
        );
        assert!(tape.event(ev_5424).unwrap().timestamp_ns > 1_700_000_000_000_000_000);

        // Syslog RFC 3164
        let ev_3164 = tape.push_event(EventKind::Log, 0, 0, b"", b"");
        let s3164 = b"<34>Dec 23 19:14:53 prod-gw sshd[9123]: Failed password for root";
        parse_syslog_into(&mut tape, ev_3164, s3164, 2026).unwrap();
        assert_eq!(tape.get_str(ev_3164, b"host"), Some(b"prod-gw".as_slice()));
        assert_eq!(tape.get_str(ev_3164, b"app_name"), Some(b"sshd".as_slice()));
        assert_eq!(tape.get_str(ev_3164, b"proc_id"), Some(b"9123".as_slice()));
        assert_eq!(
            tape.slice(tape.event(ev_3164).unwrap().body),
            b"Failed password for root"
        );

        // CEF
        let ev_cef = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        let cef = br"Dec 23 19:14:53 fw01 CEF:0|PaloAlto|PAN-OS|10.2|THREAT|SQL Injection\|Test|8|src=10.0.1.5 msg=blocked bad query dst=10.0.2.9";
        parse_cef_into(&mut tape, ev_cef, cef).unwrap();
        assert_eq!(
            tape.get_str(ev_cef, b"cef.vendor"),
            Some(b"PaloAlto".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_cef, b"cef.name"),
            Some(b"SQL Injection|Test".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_cef, b"msg"),
            Some(b"blocked bad query".as_slice())
        );
        assert_eq!(tape.get_str(ev_cef, b"dst"), Some(b"10.0.2.9".as_slice()));

        // LEEF v2.0 with custom hex delimiter
        let ev_leef = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        let leef = b"LEEF:2.0|IBM|QRadar|7.5|LoginFail|0x7C|usrName=admin|src=192.0.2.10";
        parse_leef_into(&mut tape, ev_leef, leef).unwrap();
        assert_eq!(
            tape.get_str(ev_leef, b"leef.product"),
            Some(b"QRadar".as_slice())
        );
        assert_eq!(tape.get_str(ev_leef, b"usrName"), Some(b"admin".as_slice()));
        assert_eq!(
            tape.get_str(ev_leef, b"src"),
            Some(b"192.0.2.10".as_slice())
        );

        // XML
        let ev_xml = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        let xml = b"<?xml version=\"1.0\"?><!-- c --><Event id=\"42\"><User>a&amp;b</User><Empty/></Event>";
        parse_xml_into(&mut tape, ev_xml, xml).unwrap();
        assert_eq!(tape.get_str(ev_xml, b"Event.@id"), Some(b"42".as_slice()));
        assert_eq!(tape.get_str(ev_xml, b"Event.User"), Some(b"a&b".as_slice()));
    }

    #[test]
    fn a_name_can_stand_for_many() {
        let is_like = |key: &str, pattern: &str| super::is_like(key.as_bytes(), pattern.as_bytes());
        for (key, pattern) in [
            ("tags", "t*"),
            ("tags.0", "t*"),
            ("user.name", "u*r"),
            ("shop_id", "*_id"),
            ("shop_id.old", "*_id"),
            ("aXbXc", "a*b*c"),
            ("ababc", "*abc"),
            ("a", "a**"),
        ] {
            assert!(is_like(key, pattern), "{key} {pattern}");
        }
        for (key, pattern) in [
            ("at", "t*"),
            ("shop_ids", "*_id"),
            ("ab", "a*b*c"),
            ("", "a*"),
        ] {
            assert!(!is_like(key, pattern), "{key} {pattern}");
        }

        let mut tape = EventTape::default();
        let log = tape.push_event(EventKind::Log, 0, 9, b"svc", b"hi");
        for name in ["tags.0", "time", "hallow.kind", "host", "user.id"] {
            assert!(tape.set_str(log, name.as_bytes(), b"1"));
        }
        let names = |tape: &EventTape| {
            let names = tape.iter_fields(log).map(|(key, _)| key.to_vec());
            names
                .map(|key| String::from_utf8(key).unwrap())
                .collect::<Vec<_>>()
        };
        assert!(tape.drop_field(log, b"t*") && !tape.drop_field(log, b"t*"));
        assert_eq!(names(&tape), ["hallow.kind", "host", "user.id"]);
        // (that is something Hallow says about it)
        assert!(tape.drop_field(log, b"h*"));
        assert_eq!(names(&tape), ["hallow.kind", "user.id"]);
        tape.keep_only_fields(log, &[b"us*".to_vec()]);
        assert_eq!(names(&tape), ["user.id"]);
    }

    #[test]
    fn a_time_is_found_in_a_line() {
        let t_utc = parse_timestamp_ns(b"2026-12-23T19:14:53.500Z", 2026).unwrap();
        let clf = t_utc - 500_000_000;
        for (line, is_whole) in [
            ("2026-12-23T19:14:53.500Z ERROR no", false),
            ("2026-12-23 19:14:53,500 [main] ERROR no", false),
            ("2026-12-23 20:14:53.500 +0100 no", false),
            ("E, [2026-12-23T19:14:53.500000 #7] no", false),
            ("ts=2026-12-23T14:14:53.500-05:00 level=info", false),
            (r#"{"a":1,"time":"2026-12-23T19:14:53.5Z"}"#, false),
            ("2026/12/23 19:14:53 [error] 7#7: no", true),
            (r#"10.0.0.1 - - [23/Dec/2026:19:14:53 +0000] "GET /""#, true),
            ("<34>Dec 23 19:14:53 web-1 sshd: no", true),
            ("Dec 23 19:14:53 web-1 sshd: no", true),
        ] {
            let time = if is_whole { clf } else { t_utc };
            assert_eq!(
                find_timestamp_ns(line.as_bytes(), 2026),
                Some(time),
                "{line}"
            );
        }
        for line in [
            "",
            "no time in here, 1700000000 or 10:00:00",
            "id 12026-12-23T19:14:53Z",
            "2026-13-23 19:14:53 no",
            "2026-12-23 no time of day",
            "Dec 23",
            &format!("{}2026-12-23T19:14:53Z", "-".repeat(300)),
        ] {
            assert_eq!(find_timestamp_ns(line.as_bytes(), 2026), None, "{line}");
        }
    }

    #[test]
    fn auto_timestamp_and_multiline_assembler_handle_all_formats_and_caps() {
        // RFC 3339 UTC + offset
        let t_utc = parse_timestamp_ns(b"2026-12-23T19:14:53.500Z", 2026).unwrap();
        let t_off = parse_timestamp_ns(b"2026-12-23T14:14:53.500-05:00", 2026).unwrap();
        assert_eq!(t_utc, t_off);

        // Epoch s / ms / us / ns / float
        assert_eq!(
            parse_timestamp_ns(b"1700000000", 2026),
            Some(1_700_000_000_000_000_000)
        );
        assert_eq!(
            parse_timestamp_ns(b"1700000000123", 2026),
            Some(1_700_000_000_123_000_000)
        );
        assert_eq!(
            parse_timestamp_ns(b"1700000000.25", 2026),
            Some(1_700_000_000_250_000_000)
        );

        // Apache CLF
        // (milliseconds, with what is less than one)
        assert_eq!(
            parse_timestamp_ns(b"1700000000123.000456", 2026),
            Some(1_700_000_000_123_000_456)
        );
        let clf = parse_timestamp_ns(b"23/Dec/2026:19:14:53 +0000", 2026).unwrap();
        assert_eq!(clf, t_utc - 500_000_000);

        // BSD Syslog
        let bsd = parse_timestamp_ns(b"Dec 23 19:14:53", 2026).unwrap();
        assert_eq!(bsd, clf);
        assert!(parse_timestamp_ns(b"not-a-timestamp", 2026).is_none());

        // Multiline Java stack trace assembly
        let mut ml = MultilineAssembler::new(4, 1024);
        let mut emitted: Vec<String> = Vec::new();
        for line in [
            b"2026-12-23 ERROR NullPointerException".as_slice(),
            b"\tat com.app.Checkout.pay(Checkout.java:42)".as_slice(),
            b"Caused by: java.io.IOException: reset".as_slice(),
            b"2026-12-23 INFO recovered".as_slice(),
        ] {
            ml.push_line(line, |ev| {
                emitted.push(String::from_utf8_lossy(ev).into_owned());
            });
        }
        ml.flush(|ev| emitted.push(String::from_utf8_lossy(ev).into_owned()));
        assert_eq!(emitted.len(), 2);
        assert!(emitted[0].contains("NullPointerException"));
        assert!(emitted[0].contains("Caused by:"));
        assert_eq!(emitted[1], "2026-12-23 INFO recovered");

        let mut ml_cap = MultilineAssembler::new(2, 256);
        let mut out_cap = Vec::new();
        ml_cap.push_line(b"ERR root", |ev| out_cap.push(ev.len()));
        ml_cap.push_line(b"\tframe1", |ev| out_cap.push(ev.len()));
        ml_cap.push_line(b"\tframe2", |ev| out_cap.push(ev.len()));
        ml_cap.flush(|ev| out_cap.push(ev.len()));
        assert_eq!(out_cap.len(), 2);
        assert!(!MultilineAssembler::is_continuation(b""));

        let mut tape = EventTape::default();
        let e = tape.push_event(EventKind::Log, 0, 0, b"", b"");
        assert!(parse_syslog_into(&mut tape, e, b"no-pri", 2026).is_err());
        assert!(parse_syslog_into(&mut tape, e, b"<999>bad", 2026).is_err());
        for sev in 0u8..8 {
            let line = format!("<{}>Dec  3 08:00:00 host1 app: msg", 8 + sev);
            parse_syslog_into(&mut tape, e, line.as_bytes(), 2026).unwrap();
        }
        let xml_cdata = b"<Root><![CDATA[raw <tag>]]><Esc>&lt;&gt;&quot;&apos;</Esc></Root>";
        parse_xml_into(&mut tape, e, xml_cdata).unwrap();
        assert_eq!(tape.get_str(e, b"Root.Esc"), Some(b"<>\"'".as_slice()));
        assert!(parse_xml_into(&mut tape, e, b"plain text").is_err());
        assert!(parse_cef_into(&mut tape, e, b"not-cef").is_err());
        assert!(parse_leef_into(&mut tape, e, b"not-leef").is_err());

        let leef1 = b"LEEF:1.0|Vend|Prod|1.0|ID1|a=1\tb=2";
        parse_leef_into(&mut tape, e, leef1).unwrap();
        assert_eq!(tape.get_str(e, b"b"), Some(b"2".as_slice()));

        assert!(parse_timestamp_ns(b"2026-01-15T10:00:00+02:00", 2026).is_some());
        assert!(parse_timestamp_ns(b"1700000000123456", 2026).is_some());
        assert!(parse_timestamp_ns(b"1700000000123456789", 2026).is_some());
        assert!(parse_timestamp_ns(b"2026-13-40T99:99:99Z", 2026).is_none());
        for m in [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ] {
            let s = format!("{m} 05 12:00:00");
            assert!(parse_timestamp_ns(s.as_bytes(), 2026).is_some());
        }

        assert!(tape.set_field(e, b"nan", FieldValue::Float(f64::NAN)));
        assert!(tape.set_str(e, b"ctrl", b"\x01\r\t"));
        let mut j = Vec::new();
        let mut k = Vec::new();
        tape.serialize_json_into(e, &mut j);
        tape.serialize_kv_into(e, &mut k);
        assert!(String::from_utf8(j).unwrap().contains("\\u0001"));
        assert!(String::from_utf8(k).unwrap().contains("nan=null"));
    }

    #[test]
    fn parser_edge_cases_and_bounds_cover_all_error_and_skip_paths() {
        let mut tape = EventTape::default();
        assert!(tape.bytes().is_empty());
        assert!(tape.raw_fields(99).is_empty());
        assert!(!tape.set_field(99, b"k", FieldValue::Null));
        assert!(!tape.set_field(0, b"", FieldValue::Null));
        assert!(!tape.drop_field(99, b"k"));
        tape.keep_only_fields(99, &[b"k".to_vec()]);
        assert!(!tape.rename_field(99, b"a", b"b"));
        assert!(!tape.rename_field(0, b"a", b"a"));
        assert!(!tape.truncate_field(99, b"k", 4));

        // Fill up to MAX_FIELDS_PER_EVENT to prove hard cap holds
        let ev = tape.push_event(EventKind::Raw, 0, 9, b"s", b"b");
        for i in 0..=MAX_FIELDS_PER_EVENT {
            let k = format!("f{i}");
            let ok = tape.set_field(ev, k.as_bytes(), FieldValue::Int(i64::try_from(i).unwrap()));
            assert_eq!(ok, i < MAX_FIELDS_PER_EVENT);
        }

        // JSON skip_value across nested objects/arrays/bools/nulls/strings/numbers & surrogate errors
        let ev_j = tape.push_event(EventKind::Log, 0, 9, b"s", b"");
        let long = "x".repeat(260);
        let skip_doc = format!(
            r#"{{"{long}":{{"a":[{{"b":1}},"str",true,false,null,-2.5e1],"empty_o":{{}},"empty_a":[]}},"ok":1,"esc":"\/\\\b\f\r"}}"#
        );
        parse_json_into(&mut tape, ev_j, skip_doc.as_bytes()).unwrap();
        assert_eq!(tape.get_field(ev_j, b"ok"), Some(FieldValue::Int(1)));
        assert!(parse_json_into(&mut tape, ev_j, br#"{"s":"\uD83D"}"#).is_err());
        assert!(parse_json_into(&mut tape, ev_j, br#"{"s":"\uD83D\u0041"}"#).is_err());
        assert!(parse_json_into(&mut tape, ev_j, br#"{"a":[1 2]}"#).is_err());

        // KV: single quotes, trailing empty value, bare non-kv tokens, unclosed quote, escapes
        let ev_k = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        let n = parse_kv_into(
            &mut tape,
            ev_k,
            br#"bare_tok a='hello\n\t\r\\world' b=true c=null d="unclosed tail"#,
        );
        assert!(n >= 4);
        let _ = parse_kv_into(&mut tape, ev_k, b"trailing=");
        assert_eq!(tape.get_str(ev_k, b"trailing"), Some(b"".as_slice()));

        // CSV: empty line, unclosed quote, quoted last col
        assert_eq!(parse_csv_into(&mut tape, ev_k, b"\r\n", &[""; 0], b','), 0);
        assert_eq!(
            parse_csv_into(&mut tape, ev_k, b"\"unclosed", &["a"], b','),
            1
        );
        assert_eq!(
            parse_csv_into(&mut tape, ev_k, b"\"only\"", &["a"], b','),
            1
        );

        // Syslog 5424 with "-" SD, BOM, escaped SD quote; 3164 untagged & tag without PID
    }

    #[test]
    fn a_date_without_a_year_gets_the_last_one_that_fits() {
        let ns = |text: &str| parse_timestamp_ns(text.as_bytes(), 0).unwrap();
        for (now, date, want) in [
            ("2026-12-28T09:00:00Z", (12, 28), 2026),
            ("2026-12-28T09:00:00Z", (1, 5), 2026),
            ("2026-12-31T23:00:00Z", (1, 1), 2027),
            ("2027-01-01T00:00:01Z", (1, 1), 2027),
            ("2027-01-01T00:00:01Z", (12, 31), 2026),
            ("2027-01-02T10:00:00Z", (1, 2), 2027),
            ("2028-02-29T10:00:00Z", (2, 29), 2028),
            ("2028-12-31T10:00:00Z", (2, 29), 2028),
            ("2099-07-01T10:00:00Z", (7, 1), 2099),
            ("2099-07-01T10:00:00Z", (7, 4), 2098),
        ] {
            let (month, day) = date;
            let got = in_latest_year(
                |year| assemble_unix_ns(year, month, day, 10, 0, 0, 0, 0),
                ns(now),
            );
            let want = format!("{want}-{month:02}-{day:02}T10:00:00Z");
            assert_eq!(got, Some(ns(&want)), "{date:?} at {now}");
        }

        // An old reading of the clock changes nothing.
        let now = || {
            let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            u64::try_from(since.as_nanos()).unwrap()
        };
        let months: [&[u8]; 12] = [
            b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
            b"Dec",
        ];
        for clock in [0, ns("2026-01-10T00:00:00Z"), now()] {
            for month in months {
                CLOCK_NS.store(clock, Ordering::Relaxed);
                let text = [month, b" 15 10:00:00"].concat();
                let got = parse_bsd_syslog_ts(&text, YEAR_FROM_CLOCK).unwrap();
                let age = (now() + 2 * DAY_NS).checked_sub(got).unwrap();
                assert!(age <= 366 * DAY_NS, "{age} with the clock at {clock}");
            }
        }
        assert_eq!(
            parse_bsd_syslog_ts(b"Xyz 15 10:00:00", YEAR_FROM_CLOCK),
            None
        );
    }

    #[test]
    fn syslog_cef_leef_xml_timestamp_and_multiline_edge_cases() {
        let mut tape = EventTape::default();
        let ev_s = tape.push_event(EventKind::Log, 0, 0, b"", b"");
        let mut bom_5424 = b"<14>1 - - - - - - ".to_vec();
        bom_5424.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        bom_5424.extend_from_slice(b"hello bom");
        parse_syslog_into(&mut tape, ev_s, &bom_5424, 2026).unwrap();
        assert_eq!(tape.slice(tape.event(ev_s).unwrap().body), b"hello bom");

        let sd_esc = br#"<14>1 2026-12-23T00:00:00Z h a p m [id k="a\"b" broken] msg"#;
        parse_syslog_into(&mut tape, ev_s, sd_esc, 2026).unwrap();
        assert_eq!(tape.get_str(ev_s, b"sd.id.k"), Some(b"a\"b".as_slice()));

        parse_syslog_into(
            &mut tape,
            ev_s,
            b"<14>Dec 23 10:00:00 h1 untagged line here",
            2026,
        )
        .unwrap();
        assert_eq!(
            tape.slice(tape.event(ev_s).unwrap().body),
            b"untagged line here"
        );

        // CEF escaped newline/carriage return/equals & incomplete header error
        let ev_c = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        parse_cef_into(&mut tape, ev_c, br"CEF:0|V|P|1|S|N|3|msg=a\nb\rc\=d").unwrap();
        assert_eq!(tape.get_str(ev_c, b"msg"), Some(b"a\nb\rc=d".as_slice()));
        assert!(parse_cef_into(&mut tape, ev_c, b"CEF:0|only|two").is_err());

        // LEEF v2 single-char delimiter
        parse_leef_into(&mut tape, ev_c, b"LEEF:2.0|V|P|1|E|^|k1=v1^k2=v2").unwrap();
        assert_eq!(tape.get_str(ev_c, b"k2"), Some(b"v2".as_slice()));

        // XML single-quoted attrs, unclosed tag error, depth bomb
        let ev_x = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        parse_xml_into(&mut tape, ev_x, b"<A k='v' bare><B>ok</B></A>").unwrap();
        assert_eq!(tape.get_str(ev_x, b"A.@k"), Some(b"v".as_slice()));
        assert!(parse_xml_into(&mut tape, ev_x, b"<A>unclosed<").is_err());
        let mut deep_xml = Vec::new();
        for _ in 0..40 {
            deep_xml.extend_from_slice(b"<a>");
        }
        assert_eq!(
            parse_xml_into(&mut tape, ev_x, &deep_xml),
            Err(ParseError::DepthExceeded)
        );

        // Timestamps: negative TZ, CLF offset, invalid digits, empty
        assert!(parse_timestamp_ns(b"", 2026).is_none());
        assert!(parse_timestamp_ns(b"2026-12-23T10:00:00+0530", 2026).is_some());
        assert!(parse_timestamp_ns(b"23/Dec/2026:10:00:00 -0500", 2026).is_some());
        assert!(parse_timestamp_ns(b"12345678901234567890123", 2026).is_none());
        assert!(parse_timestamp_ns(b"2026-12-23T10:00:00X", 2026).is_none());

        // Multiline single-line cap (max_lines=1) and oversized single line
        let mut ml1 = MultilineAssembler::new(1, 256);
        let mut cnt = 0usize;
        ml1.push_line(&vec![b'a'; 400], |ev| {
            assert_eq!(ev.len(), 256);
            cnt += 1;
        });
        assert_eq!(cnt, 1);

        // Negative integer formatting & KV quoting
        let ev_n = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        assert!(tape.set_field(ev_n, b"neg", FieldValue::Int(-42)));
        assert!(tape.set_field(ev_n, b"zero", FieldValue::Int(0)));
        assert!(tape.set_field(ev_n, b"f", FieldValue::Float(3.5)));
        assert!(tape.set_field(ev_n, b"b", FieldValue::Bool(false)));
        let mut kv_out = Vec::new();
        tape.serialize_kv_into(ev_n, &mut kv_out);
        let kvs = String::from_utf8(kv_out).unwrap();
        assert!(kvs.contains("neg=-42"));
        assert!(kvs.contains("zero=0"));
        assert!(kvs.contains("f=3.5"));
        assert!(kvs.contains("b=false"));

        // Escaped JSON key name exercises decode_escape inside key parser
        let ev_k = tape.push_event(EventKind::Log, 0, 9, b"", b"");
        parse_json_into(&mut tape, ev_k, br#"{"k\"1":123,"a\tb":"ok"}"#).unwrap();
        assert_eq!(tape.get_str(ev_k, b"a\tb"), Some(b"ok".as_slice()));
    }
}
