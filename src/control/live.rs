//! Live logs: what comes in right now, for the people who watch.
//!
//! Nothing happens while nobody watches, apart from one look at a number for each log. While
//! somebody does, logs take the same way as always, and only as many are copied as a person can
//! read. Everything personal is hidden first, as it is for the destinations.

use crate::destinations::fields::{LogFields, Value, for_each_attribute};
use crate::destinations::push_json_str;
use crate::pii::{PiiCache, PiiFirewall, RedactOutcome};
use crate::pipeline::text_regex;
use crate::sources::{full_source_of, split_source, unix_now_ns};
use crate::wire::{SpanView, scan_export_logs_request, scan_export_trace_request};
use regex_automata::meta::Regex;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc;

const DEFAULT_RECENT: usize = 512;
const MAX_RECENT: usize = 16_384;
/// The longest text and field value that is shown.
const MAX_TEXT: usize = 16 * 1024;
const MAX_FIELDS: usize = 200;
/// How often a watcher gets room for more.
const TICK: Duration = Duration::from_millis(100);
const TICKS_PER_SECOND: i64 = 10;
/// How many logs a second are prepared for one watcher, to search in them.
const LOOKS_PER_SECOND: i64 = 20_000;
const DEFAULT_PER_SECOND: u32 = 100;
const MAX_PER_SECOND: u32 = 1000;
/// The attributes of an OTLP `Span`.
const SPAN_ATTRIBUTES: u32 = 9;

/// One log or span as it came in, with everything personal hidden.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedEvent {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub signal: &'static str,
    pub service: String,
    pub severity: u8,
    pub body: String,
    pub raw_bytes: usize,
    pub attributes: Vec<(String, String)>,
}

const CUT: &str = "...[truncated]";

impl CapturedEvent {
    /// Whether some of the text is missing here.
    pub(crate) fn is_cut(&self) -> bool {
        self.body.len() + 4 > MAX_TEXT && self.body.ends_with(CUT)
    }

    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.body.len() + 192);
        self.write_json(&mut out);
        out
    }

    pub fn write_json(&self, out: &mut String) {
        let _ = write!(
            out,
            "{{\"seq\":{},\"timestamp_ns\":{},\"signal\":\"{}\",\"service\":",
            self.seq, self.timestamp_ns, self.signal
        );
        push_json_str(out, &self.service);
        let _ = write!(out, ",\"severity\":{},\"body\":", self.severity);
        push_json_str(out, &self.body);
        let _ = write!(out, ",\"raw_bytes\":{},\"attributes\":{{", self.raw_bytes);
        for (i, (name, value)) in self.attributes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(out, name);
            out.push(':');
            push_json_str(out, value);
        }
        out.push_str("}}");
    }
}

/// What a watcher wants to see.
#[derive(Debug, Clone, Default)]
pub struct CaptureFilter {
    /// `logs` or `traces`
    pub signal: Option<String>,
    /// A service, or the start of its name (`pay*`).
    pub service: Option<String>,
    /// 0 = all
    pub min_severity: u8,
    /// Looked for in the text, the service and the fields.
    pub regex: Option<Regex>,
    pub max_events: usize,
}

impl CaptureFilter {
    /// # Errors
    /// When `pattern` is not a valid regular expression.
    pub fn parse(
        signal: Option<&str>,
        service: Option<&str>,
        min_severity: u8,
        pattern: Option<&str>,
        max_events: usize,
    ) -> Result<Self, String> {
        let given = |text: Option<&str>| {
            text.map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*")
                .map(str::to_owned)
        };
        let compile = |pattern: &str| {
            text_regex(pattern)
                .map_err(|why| format!("this is not a valid regular expression: {pattern} ({why})"))
        };
        let pattern = pattern.map(str::trim).filter(|s| !s.is_empty());
        Ok(Self {
            signal: given(signal).map(|s| s.to_ascii_lowercase()),
            service: given(service),
            min_severity,
            regex: pattern.map(compile).transpose()?,
            max_events: max_events.clamp(1, MAX_RECENT),
        })
    }

    /// Everything but the search, which needs the log prepared.
    fn takes(&self, signal: &str, service: &[u8], severity: u8) -> bool {
        let service_fits = match self.service.as_deref() {
            None => true,
            Some(name) => match name.strip_suffix('*') {
                Some(start) => service.starts_with(start.as_bytes()),
                None => service == name.as_bytes(),
            },
        };
        severity >= self.min_severity
            && service_fits
            && self.signal.as_deref().is_none_or(|want| want == signal)
    }

    fn finds(&self, event: &CapturedEvent) -> bool {
        self.regex.as_ref().is_none_or(|regex| {
            let fields = event.attributes.iter();
            regex.is_match(event.body.as_bytes())
                || regex.is_match(event.service.as_bytes())
                || fields
                    .flat_map(|(name, value)| [name, value])
                    .any(|text| regex.is_match(text.as_bytes()))
        })
    }

    pub fn matches(&self, event: &CapturedEvent) -> bool {
        self.takes(event.signal, event.service.as_bytes(), event.severity) && self.finds(event)
    }
}

/// Somebody who watches, with the room for what they still get.
#[derive(Debug)]
struct Watcher {
    filter: CaptureFilter,
    /// Not Hallow itself, which looks at some logs too.
    is_person: bool,
    /// The most events a second. All of them may come at once.
    per_second: i64,
    room: AtomicI64,
    looks: AtomicI64,
    /// There was more than there is room for.
    more: AtomicBool,
    out: mpsc::Sender<Arc<CapturedEvent>>,
}

impl Watcher {
    /// Make room again, every [`TICK`].
    fn refill(&self) {
        let left = self.room.load(Ordering::Relaxed).max(0);
        let more = (self.per_second / TICKS_PER_SECOND).max(1);
        let room = (left + more).min(self.per_second);
        self.room.store(room, Ordering::Relaxed);
        let looks = LOOKS_PER_SECOND / TICKS_PER_SECOND;
        self.looks.store(looks, Ordering::Relaxed);
    }

    /// Whether to prepare a log, which takes one of the `looks`.
    fn has_room(&self) -> bool {
        // (only read first: every core gets here with every log)
        let has_room = self.room.load(Ordering::Relaxed) > 0
            && self.looks.load(Ordering::Relaxed) > 0
            && self.looks.fetch_sub(1, Ordering::Relaxed) > 0;
        if !has_room && !self.more.load(Ordering::Relaxed) {
            self.more.store(true, Ordering::Relaxed);
        }
        has_room
    }

    fn offer(&self, event: &Arc<CapturedEvent>) {
        let is_sent = self.room.fetch_sub(1, Ordering::Relaxed) > 0
            && self.out.try_send(Arc::clone(event)).is_ok();
        if !is_sent {
            self.more.store(true, Ordering::Relaxed);
        }
    }
}

/// The watchers as one core knows them.
#[derive(Debug, Default)]
pub(crate) struct Watchers {
    version: u64,
    list: Vec<Arc<Watcher>>,
}

/// Where logs meet the people who watch them.
#[derive(Debug)]
pub struct LiveCaptureHub {
    /// Changes with every new or leaving watcher. 0 = nobody watches.
    version: AtomicU64,
    watchers: Mutex<Vec<Arc<Watcher>>>,
    /// Logs and spans that came in while somebody watched.
    came_in: AtomicU64,
    shown: AtomicU64,
    capacity: usize,
    recent: Mutex<VecDeque<Arc<CapturedEvent>>>,
}

impl Default for LiveCaptureHub {
    fn default() -> Self {
        Self::new(DEFAULT_RECENT)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl LiveCaptureHub {
    /// `capacity` is how many of the last shown events are kept.
    pub fn new(capacity: usize) -> Self {
        Self {
            version: AtomicU64::new(0),
            watchers: Mutex::default(),
            came_in: AtomicU64::new(0),
            shown: AtomicU64::new(0),
            capacity: capacity.clamp(16, MAX_RECENT),
            recent: Mutex::default(),
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.version.load(Ordering::Relaxed) != 0
    }

    /// How many people watch.
    pub fn watcher_count(&self) -> usize {
        let watchers = lock(&self.watchers);
        watchers.iter().filter(|watcher| watcher.is_person).count()
    }

    /// Events shown since the start.
    pub fn total_captured(&self) -> u64 {
        self.shown.load(Ordering::Relaxed)
    }

    /// Get up to `per_second` events that fit `filter`, until the returned [`Watch`] is dropped.
    pub fn watch(self: &Arc<Self>, filter: CaptureFilter, per_second: Option<u32>) -> Watch {
        self.watch_as(filter, per_second, true)
    }

    fn watch_as(
        self: &Arc<Self>,
        filter: CaptureFilter,
        per_second: Option<u32>,
        is_person: bool,
    ) -> Watch {
        let per_second = per_second.map_or(DEFAULT_PER_SECOND, |n| n.clamp(1, MAX_PER_SECOND));
        let (out, events) = mpsc::channel(per_second as usize);
        let watcher = Arc::new(Watcher {
            filter,
            is_person,
            per_second: i64::from(per_second),
            room: AtomicI64::new(i64::from(per_second)),
            looks: AtomicI64::new(0),
            more: AtomicBool::new(false),
            out,
        });
        watcher.refill();
        self.change(|list| list.push(Arc::clone(&watcher)));
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Watch {
            hub: Arc::clone(self),
            watcher,
            events,
            tick,
            ticks: 0,
            came_in: self.came_in.load(Ordering::Relaxed),
        }
    }

    fn change(&self, change: impl FnOnce(&mut Vec<Arc<Watcher>>)) {
        // Never the same number again, so that every core sees every change.
        static VERSIONS: AtomicU64 = AtomicU64::new(1);
        let mut watchers = lock(&self.watchers);
        change(&mut watchers);
        let version = if watchers.is_empty() {
            0
        } else {
            VERSIONS.fetch_add(1, Ordering::Relaxed)
        };
        self.version.store(version, Ordering::Release);
    }

    /// Show an event to those who want it. `prepare` makes it, and only runs when somebody does.
    pub(crate) fn show(
        &self,
        known: &mut Watchers,
        (signal, service, severity): (&'static str, &[u8], u8),
        prepare: impl FnOnce() -> CapturedEvent,
    ) {
        let version = self.version.load(Ordering::Acquire);
        if version != known.version {
            known.version = version;
            known.list.clone_from(&lock(&self.watchers));
        }
        let mut wanted = known.list.iter().filter(|watcher| {
            watcher.filter.takes(signal, service, severity) && watcher.has_room()
        });
        let Some(first) = wanted.next() else {
            return;
        };
        let event = Arc::new(CapturedEvent {
            seq: self.shown.fetch_add(1, Ordering::Relaxed) + 1,
            ..prepare()
        });
        let mut is_shown = false;
        for watcher in std::iter::once(first).chain(wanted) {
            if watcher.filter.finds(&event) {
                watcher.offer(&event);
                is_shown = true;
            }
        }
        if is_shown {
            let mut recent = lock(&self.recent);
            if recent.len() >= self.capacity {
                recent.pop_front();
            }
            recent.push_back(event);
        }
    }

    /// Count events that came in, watched or not.
    pub(crate) fn count(&self, events: u64) {
        if self.is_active() {
            self.came_in.fetch_add(events, Ordering::Relaxed);
        }
    }

    /// Show the logs of an OTLP request.
    pub fn tap_otlp_logs(&self, payload: &[u8], pii: &PiiFirewall) {
        if !self.is_active() {
            return;
        }
        let (mut known, mut cache) = (Watchers::default(), pii.new_cache());
        let mut count = 0;
        let _ = scan_export_logs_request(payload, |log| {
            count += 1;
            let about = ("logs", log.service_name, log.severity_number);
            self.show(&mut known, about, || {
                let text = (log.severity_text, log.body);
                let fields = LogFields::of(&log);
                cache.uncounted(|cache| {
                    log_event(log.time_unix_nano, about, text, &fields, pii, cache)
                })
            });
        });
        self.count(count);
    }

    /// Show the spans of an OTLP request.
    pub fn tap_otlp_traces(&self, payload: &[u8], pii: &PiiFirewall) {
        if !self.is_active() {
            return;
        }
        let (mut known, mut cache) = (Watchers::default(), pii.new_cache());
        let mut count = 0;
        let _ = scan_export_trace_request(payload, |span| {
            count += 1;
            let severity = if span.status_code == 2 { 17 } else { 9 };
            let about = ("traces", span.service_name, severity);
            self.show(&mut known, about, || {
                cache.uncounted(|cache| span_event(&span, severity, pii, cache))
            });
        });
        self.count(count);
    }

    /// The last events that were shown to somebody and fit `filter`, oldest first.
    pub fn recent(&self, filter: &CaptureFilter) -> Vec<Arc<CapturedEvent>> {
        let mut found: Vec<_> = lock(&self.recent)
            .iter()
            .rev()
            .filter(|event| filter.matches(event))
            .take(filter.max_events.max(1))
            .cloned()
            .collect();
        found.reverse();
        found
    }

    /// The first events that come in from now on and fit `filter`, after waiting for `wait` at
    /// most.
    pub async fn collect(
        self: &Arc<Self>,
        filter: CaptureFilter,
        wait: Duration,
    ) -> Vec<Arc<CapturedEvent>> {
        let max = filter.max_events;
        let watch = self.watch(filter, Some(MAX_PER_SECOND));
        Self::first_of(watch, max, wait).await
    }

    /// The same for up to `max` logs that Hallow looks at itself.
    pub(crate) async fn sample(
        self: &Arc<Self>,
        max: usize,
        wait: Duration,
    ) -> Vec<Arc<CapturedEvent>> {
        let filter = CaptureFilter {
            signal: Some("logs".to_owned()),
            max_events: max,
            ..CaptureFilter::default()
        };
        let watch = self.watch_as(filter, Some(MAX_PER_SECOND), false);
        Self::first_of(watch, max, wait).await
    }

    async fn first_of(mut watch: Watch, max: usize, wait: Duration) -> Vec<Arc<CapturedEvent>> {
        let mut found = Vec::new();
        let _ = tokio::time::timeout(wait, async {
            while found.len() < max {
                if let Seen::Event(event) = watch.next().await {
                    found.push(event);
                }
            }
        })
        .await;
        found
    }

    pub fn events_json(&self, events: &[Arc<CapturedEvent>]) -> String {
        let mut out = String::with_capacity(events.len() * 256 + 96);
        let _ = write!(
            out,
            "{{\"active\":{},\"subscribers\":{},\"total_captured\":{},\"events\":[",
            self.is_active(),
            self.watcher_count(),
            self.total_captured()
        );
        for (i, event) in events.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            event.write_json(&mut out);
        }
        out.push_str("]}");
        out
    }
}

/// What a watcher gets.
#[derive(Debug)]
pub enum Seen {
    Event(Arc<CapturedEvent>),
    /// Once a second: how many events came in since the last time, and whether there were more that
    /// fit than there was room for.
    Rate {
        came_in: u64,
        more: bool,
    },
}

/// Watching goes on until this is dropped.
#[derive(Debug)]
pub struct Watch {
    hub: Arc<LiveCaptureHub>,
    watcher: Arc<Watcher>,
    events: mpsc::Receiver<Arc<CapturedEvent>>,
    tick: tokio::time::Interval,
    ticks: i64,
    came_in: u64,
}

impl Watch {
    /// The next event, or the rate.
    pub async fn next(&mut self) -> Seen {
        loop {
            tokio::select! {
                biased;
                _ = self.tick.tick() => {
                    self.watcher.refill();
                    self.ticks += 1;
                    if self.ticks % TICKS_PER_SECOND == 0 {
                        let total = self.hub.came_in.load(Ordering::Relaxed);
                        return Seen::Rate {
                            came_in: total - std::mem::replace(&mut self.came_in, total),
                            more: self.watcher.more.swap(false, Ordering::Relaxed),
                        };
                    }
                }
                Some(event) = self.events.recv() => return Seen::Event(event),
            }
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.hub
            .change(|list| list.retain(|other| !Arc::ptr_eq(other, &self.watcher)));
    }
}

fn cut(text: &[u8]) -> String {
    let text = String::from_utf8_lossy(text);
    if text.len() <= MAX_TEXT {
        return text.into_owned();
    }
    format!("{}{CUT}", &text[..text.floor_char_boundary(MAX_TEXT)])
}

/// A service with everything personal hidden.
fn service_name(service: &[u8], pii: &PiiFirewall, cache: &mut PiiCache) -> String {
    match pii.mask_field(b"service.name", service, cache) {
        Some(name) if name.is_empty() => "unknown".to_owned(),
        name => cut(&name.unwrap_or_default()),
    }
}

fn masked_text(text: &[u8], pii: &PiiFirewall, cache: &mut PiiCache) -> String {
    let mut masked = Vec::new();
    match pii.mask_body(text, cache, &mut masked) {
        RedactOutcome::Clean(text) => cut(&text),
        RedactOutcome::Redacted { .. } => cut(&masked),
        RedactOutcome::DropField => String::new(),
    }
}

/// A log as people see it. `text` is the text of its severity and its own.
pub(crate) fn log_event(
    timestamp_ns: u64,
    (signal, service, severity): (&'static str, &[u8], u8),
    (severity_text, body): (&[u8], &[u8]),
    fields: &LogFields<'_>,
    pii: &PiiFirewall,
    cache: &mut PiiCache,
) -> CapturedEvent {
    let resource = pii.redact_resource(fields.resource, cache);
    let fields = LogFields {
        resource: &resource,
        ..*fields
    };
    let (kind, name) = split_source(full_source_of(fields.scope));
    let mut attributes = vec![("hallow.source".to_owned(), cut(kind))];
    if let Some(name) = name {
        attributes.push(("hallow.source_name".to_owned(), cut(name)));
    }
    if !severity_text.is_empty() {
        let text = pii.mask_severity(severity_text, cache);
        attributes.push(("severity_text".to_owned(), cut(&text)));
    }
    fields.for_each(|name, value| {
        if attributes.len() < MAX_FIELDS
            && let Some(value) = pii.mask_value(name, value, cache)
        {
            attributes.push((cut(name), cut(&value)));
        }
    });
    CapturedEvent {
        seq: 0,
        timestamp_ns: match timestamp_ns {
            0 if fields.observed_ns == 0 => unix_now_ns(),
            0 => fields.observed_ns,
            time => time,
        },
        signal,
        service: service_name(service, pii, cache),
        severity,
        body: masked_text(body, pii, cache),
        raw_bytes: fields.whole.len().max(body.len()),
        attributes,
    }
}

fn span_event(
    span: &SpanView<'_>,
    severity: u8,
    pii: &PiiFirewall,
    cache: &mut PiiCache,
) -> CapturedEvent {
    let end_ns = span.end_time_unix_nano;
    let took_ms = end_ns.saturating_sub(span.start_time_unix_nano) / 1_000_000;
    let mut attributes = vec![
        ("trace_id".to_owned(), super::hex_encode(&span.trace_id)),
        ("span_id".to_owned(), super::hex_encode(&span.span_id)),
        ("duration_ms".to_owned(), took_ms.to_string()),
        ("status_code".to_owned(), span.status_code.to_string()),
    ];
    let fields = LogFields {
        resource: &pii.redact_resource(span.raw_resource, cache),
        ..Default::default()
    };
    let mut add = |name: &[u8], value: Option<Cow<'_, [u8]>>| {
        if attributes.len() < MAX_FIELDS
            && let Some(value) = value
        {
            attributes.push((cut(name), cut(&value)));
        }
    };
    for_each_attribute(span.raw_span, SPAN_ATTRIBUTES, |name, value| {
        add(name, pii.mask_value(name, Value::Any(value), cache));
    });
    fields.for_each(|name, value| add(name, Some(value.text())));
    let name = masked_text(span.span_name, pii, cache);
    CapturedEvent {
        seq: 0,
        timestamp_ns: span.start_time_unix_nano,
        signal: "traces",
        service: service_name(span.service_name, pii, cache),
        severity,
        body: format!("{name} ({took_ms} ms)"),
        raw_bytes: span.raw_span.len(),
        attributes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pii::PiiConfig;
    use crate::sources::OtlpLogBatchEncoder;
    use bytes::Bytes;
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value::Value as Any;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue};
    use opentelemetry_proto::tonic::resource::v1::Resource;
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
    use prost::Message as _;

    fn masking() -> PiiFirewall {
        let cfg = PiiConfig {
            enabled: true,
            ..Default::default()
        };
        PiiFirewall::compile(&cfg).unwrap()
    }

    /// A request with logs: service, severity, text and one field.
    fn logs(list: &[(&str, u8, &str, &str)]) -> Bytes {
        let mut request = OtlpLogBatchEncoder::new("test");
        for (service, severity, text, user) in list {
            let fields: [(&[u8], &[u8]); 1] = [(b"user", user.as_bytes())];
            request.push_record(
                service.as_bytes(),
                7,
                *severity,
                b"",
                text.as_bytes(),
                &fields,
            );
        }
        request.finish().unwrap().0
    }

    fn all() -> CaptureFilter {
        CaptureFilter::parse(None, None, 0, None, 100).unwrap()
    }

    async fn next_event(watch: &mut Watch) -> Arc<CapturedEvent> {
        loop {
            if let Seen::Event(event) = watch.next().await {
                return event;
            }
        }
    }

    #[tokio::test]
    async fn people_see_what_they_asked_for_without_personal_data() {
        let hub = Arc::new(LiveCaptureHub::new(16));
        let pii = masking();
        let request = logs(&[
            ("auth", 17, "wrong password for bob@example.com", "bob"),
            ("payments", 9, "paid", "eve"),
            (
                "payments",
                17,
                "card 4111 1111 1111 1111 refused",
                "amy@example.com",
            ),
        ]);
        hub.tap_otlp_logs(&request, &pii);
        assert_eq!((hub.total_captured(), hub.is_active()), (0, false));

        let errors = CaptureFilter::parse(Some("logs"), Some("pay*"), 17, None, 100).unwrap();
        let (mut errors, mut everything) = (hub.watch(errors, None), hub.watch(all(), None));
        assert_eq!(hub.watcher_count(), 2);
        hub.tap_otlp_logs(&request, &pii);
        let event = next_event(&mut errors).await;
        assert_eq!((&*event.service, event.severity), ("payments", 17));
        for _ in 0..3 {
            let json = next_event(&mut everything).await.to_json();
            for hidden in ["4111", "bob@", "amy@"] {
                assert!(!json.contains(hidden), "{json}");
            }
        }
        // (what people look at is not counted as masked)
        let counted = pii.metrics().redactions_total.load(Ordering::Relaxed);
        assert_eq!(counted, 0);

        // Nobody can find out what is hidden by searching for it.
        for (pattern, found) in [("4111", 0), ("bob", 1), ("refused", 1), ("eve", 1)] {
            let filter = CaptureFilter::parse(None, None, 0, Some(pattern), 100).unwrap();
            assert_eq!(hub.recent(&filter).len(), found, "{pattern}");
        }
        assert!(CaptureFilter::parse(None, None, 0, Some("[open"), 10).is_err());

        drop(errors);
        assert!(hub.is_active());
        drop(everything);
        assert!(!hub.is_active());
    }

    #[tokio::test]
    async fn more_logs_than_a_person_can_read_are_counted_and_not_copied() {
        let hub = Arc::new(LiveCaptureHub::new(1000));
        let pii = masking();
        let request = logs(&vec![("api", 9, "GET /", "eve"); 500]);
        let mut watch = hub.watch(all(), Some(50));
        for _ in 0..20 {
            hub.tap_otlp_logs(&request, &pii);
        }
        let mut shown = 0;
        let (came_in, more) = loop {
            match watch.next().await {
                Seen::Event(_) => shown += 1,
                Seen::Rate { came_in, more } => break (came_in, more),
            }
        };
        assert!((50..=60).contains(&shown), "{shown}");
        assert_eq!((came_in, more), (10_000, true));

        // There is room again, and now for everything.
        hub.tap_otlp_logs(&logs(&[("api", 9, "GET /", "eve")]), &pii);
        next_event(&mut watch).await;
        let Seen::Rate { came_in, more } = watch.next().await else {
            panic!("another log");
        };
        assert_eq!((came_in, more), (1, false));
    }

    #[tokio::test]
    async fn spans_and_long_texts_are_shown_too() {
        let text = |text: &str| {
            Some(AnyValue {
                value: Some(Any::StringValue(text.to_owned())),
            })
        };
        let field = |key: &str, value: &str| KeyValue {
            key: key.to_owned(),
            value: text(value),
            ..Default::default()
        };
        let spans = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![field("service.name", "gateway"), field("host", "h1")],
                    ..Default::default()
                }),
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        trace_id: vec![1; 16],
                        span_id: vec![2; 8],
                        name: "POST /checkout".to_owned(),
                        start_time_unix_nano: 1_000_000,
                        end_time_unix_nano: 25_000_000,
                        attributes: vec![field("user", "amy@example.com")],
                        status: Some(Status {
                            code: 2,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let (hub, pii) = (Arc::new(LiveCaptureHub::default()), masking());
        let mut watch = hub.watch(all(), None);
        hub.tap_otlp_traces(&spans.encode_to_vec(), &pii);
        let span = next_event(&mut watch).await;
        assert_eq!((span.signal, span.severity), ("traces", 17));
        assert_eq!(span.body, "POST /checkout (24 ms)");
        let json = span.to_json();
        assert!(json.contains(r#""host":"h1""#) && json.contains(r#""duration_ms":"24""#));
        assert!(!json.contains("amy@"), "{json}");

        hub.tap_otlp_logs(&logs(&[("", 9, &"é".repeat(MAX_TEXT), "eve")]), &pii);
        let long = next_event(&mut watch).await;
        assert!(long.body.len() < MAX_TEXT + 20 && long.body.ends_with("...[truncated]"));
        assert_eq!(long.service, "unknown");
        let list = hub.recent(&all());
        assert!(hub.events_json(&list).contains(r#""subscribers":1"#));
    }
}
