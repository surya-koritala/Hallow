#![forbid(unsafe_code)]
//! Live Windows Event Log channel subscriber (`[sources.windows_events]`).
//!
//! Each configured channel runs on its own OS thread using blocking `wevtapi.dll` pull
//! subscriptions from `hallow-winevents`. Events are converted through `build_evtx_record`
//! and `encode_evtx_record` so live subscriptions and `.evtx` files produce the same fields.
//! Bookmarks are written to disk only after the pipeline accepts the batch.

#[cfg(windows)]
use crate::config::LogLevel;
#[cfg(windows)]
use crate::obslog;
#[cfg(any(windows, test))]
use crate::sources::TCP_SHUTDOWN_DRAIN_TIMEOUT;
use crate::sources::cloud_streams::{load_string_map_checkpoint, save_string_map_checkpoint};
use crate::sources::evtx::{
    EvtxRecord, build_evtx_record, encode_evtx_record, extract_xml_attr, find_xml_element,
};
use crate::sources::{OtlpLogBatchEncoder, SourceMetrics, SourceSink};
#[cfg(any(windows, test))]
use bytes::Bytes;
use chrono::DateTime;
use serde::Deserialize;
use std::collections::HashMap;
#[cfg(any(windows, test))]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
#[cfg(any(windows, test))]
use std::time::{Duration, Instant};
use tokio::sync::watch;

const WIN_ERROR_ACCESS_DENIED: i32 = 5;
const WIN_ERROR_EVT_INVALID_CHANNEL_PATH: i32 = 15_000;
const WIN_ERROR_EVT_CHANNEL_NOT_FOUND: i32 = 15_007;

#[cfg(windows)]
const CHANNEL_RETRY_INTERVAL: Duration = Duration::from_secs(60);
#[cfg(windows)]
const POLL_TIMEOUT: Duration = Duration::from_millis(500);
#[cfg(windows)]
const MAX_BATCH_EVENTS: usize = 512;
#[cfg(windows)]
const MAX_BATCH_BYTES: usize = 1024 * 1024;
/// While there are always more events, the position is saved this often. So after a crash, at most
/// the events of this time come twice.
#[cfg(windows)]
const SAVE_INTERVAL: Duration = Duration::from_millis(200);

/// Declarative `[sources.windows_events]` configuration for live Windows Event Log collection.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct WindowsEventsSourceConfig {
    pub enabled: bool,
    /// Windows Event Log channels to subscribe to (default `["Application", "System", "Security"]`).
    pub channels: Vec<String>,
    /// `XPath` event filter query passed to `EvtSubscribe` (default `"*"`).
    pub query: String,
    /// Read existing records on first run when no bookmark is saved (`false` = new events only).
    pub read_existing: bool,
    /// Format human-readable event message text with `EvtFormatMessage` (default `true`).
    pub include_message: bool,
    /// Attach the rendered XML (`evtx.xml` attribute when a message is present, or body otherwise).
    pub include_xml: bool,
    /// `service.name` attached to emitted OTLP log records (default `"windows-events"`).
    pub service_name: String,
    /// File that remembers each channel's bookmark so a restart continues there without loss.
    /// Empty = `%ProgramData%\Hallow\windows-events.json`.
    pub checkpoint_path: String,
}

impl Default for WindowsEventsSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            channels: vec![
                "Application".to_owned(),
                "System".to_owned(),
                "Security".to_owned(),
            ],
            query: "*".to_owned(),
            read_existing: false,
            include_message: true,
            include_xml: false,
            service_name: "windows-events".to_owned(),
            checkpoint_path: String::new(),
        }
    }
}

impl WindowsEventsSourceConfig {
    /// Validate `[sources.windows_events]` settings.
    ///
    /// # Errors
    /// Returns an error string when `enabled` is `true` and `channels` has no non-empty entry.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.active_channels().is_empty() {
            return Err(
                "sources.windows_events.channels must contain at least one channel when enabled"
                    .to_owned(),
            );
        }
        Ok(())
    }

    fn active_channels(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for raw in &self.channels {
            let name = raw.trim();
            if !name.is_empty()
                && !out
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(name))
            {
                out.push(name.to_owned());
            }
        }
        out
    }
}

/// Handle to the running live Windows Event Log channel threads.
#[derive(Debug)]
pub struct WindowsEventsSourceHandle {
    #[cfg(windows)]
    stop: Option<winevents::StopEvent>,
    #[cfg(windows)]
    watcher: Option<tokio::task::JoinHandle<()>>,
    #[cfg(windows)]
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl WindowsEventsSourceHandle {
    const fn empty() -> Self {
        Self {
            #[cfg(windows)]
            stop: None,
            #[cfg(windows)]
            watcher: None,
            #[cfg(windows)]
            threads: Vec::new(),
        }
    }

    /// Signal all channel threads to stop and wait for them to exit.
    #[cfg(windows)]
    pub async fn join(mut self) {
        if let Some(stop) = self.stop.take() {
            stop.signal();
        }
        if let Some(watcher) = self.watcher.take() {
            let _ = watcher.await;
        }
        let threads = std::mem::take(&mut self.threads);
        if !threads.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for thread in threads {
                    let _ = thread.join();
                }
            })
            .await;
        }
    }

    /// Signal all channel threads to stop and wait for them to exit.
    #[cfg(not(windows))]
    #[allow(clippy::unused_async)]
    pub async fn join(self) {}
}

/// The last bookmark of each channel, in memory and in a file.
#[derive(Debug)]
pub struct BookmarkStore {
    path: String,
    /// By the name of the channel in lowercase.
    bookmarks: Mutex<HashMap<String, String>>,
    /// Whoever reads a channel has its lock.
    turns: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl BookmarkStore {
    /// Load saved channel bookmarks from `path` (empty path keeps bookmarks in memory only).
    pub fn load(path: &str) -> Self {
        let path = path.trim().to_owned();
        let saved = load_string_map_checkpoint(&path).into_iter();
        Self {
            path,
            bookmarks: Mutex::new(saved.map(|(k, v)| (k.to_ascii_lowercase(), v)).collect()),
            turns: Mutex::default(),
        }
    }

    /// The store for `path` that is in use, or a new one. After a change of the settings, the old
    /// threads still save their last bookmarks while the new ones start.
    pub fn shared(path: &str) -> Arc<Self> {
        static IN_USE: Mutex<Vec<Weak<BookmarkStore>>> = Mutex::new(Vec::new());
        let mut in_use = lock(&IN_USE);
        in_use.retain(|store| store.strong_count() > 0);
        let mut stores = in_use.iter().filter_map(Weak::upgrade);
        if let Some(store) = stores.find(|store| store.path == path.trim()) {
            return store;
        }
        let store = Arc::new(Self::load(path));
        in_use.push(Arc::downgrade(&store));
        store
    }

    /// The lock of a channel, so that only one thread reads it.
    pub fn turn(&self, channel: &str) -> Arc<Mutex<()>> {
        let mut turns = lock(&self.turns);
        Arc::clone(turns.entry(channel.to_ascii_lowercase()).or_default())
    }

    /// Returns `true` when bookmarks are persisted to disk.
    pub const fn has_path(&self) -> bool {
        !self.path.is_empty()
    }

    /// Return the last saved bookmark XML for `channel`, if any.
    pub fn get(&self, channel: &str) -> Option<String> {
        lock(&self.bookmarks)
            .get(&channel.to_ascii_lowercase())
            .cloned()
    }

    /// Record `bookmark` for `channel` and atomically persist the full map when configured.
    pub fn save(&self, channel: &str, bookmark: String) {
        if bookmark.is_empty() {
            return;
        }
        let mut bookmarks = lock(&self.bookmarks);
        bookmarks.insert(channel.to_ascii_lowercase(), bookmark);
        save_string_map_checkpoint(&self.path, &bookmarks);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn parse_event_xml_meta(xml: &str) -> (u64, u64) {
    let record_id = find_xml_element(xml, "EventRecordID")
        .and_then(|(_, inner, _)| inner.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let timestamp_unix_ns = find_xml_element(xml, "TimeCreated")
        .and_then(|(attrs, _, _)| extract_xml_attr(attrs, "SystemTime"))
        .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
        .and_then(|dt| dt.timestamp_nanos_opt())
        .and_then(|ns| u64::try_from(ns).ok())
        .unwrap_or(0);
    (record_id, timestamp_unix_ns)
}

/// Build an [`EvtxRecord`] from live Windows Event Log XML and optional formatted message text.
///
/// When `message` is present, it becomes the log body (`rendered_xml`) and the raw XML is added
/// as the `evtx.xml` attribute only when `include_xml` is `true`. When `message` is absent,
/// the raw XML is the body.
pub fn live_event_to_record(xml: String, message: Option<String>, include_xml: bool) -> EvtxRecord {
    let (record_id, timestamp_unix_ns) = parse_event_xml_meta(&xml);
    let mut record = build_evtx_record(record_id, timestamp_unix_ns, xml);
    // (without a text, the XML is all there is)
    if let Some(msg) = message.filter(|m| !m.is_empty()) {
        let raw_xml = std::mem::replace(&mut record.rendered_xml, msg);
        if include_xml {
            record.attributes.push(("evtx.xml".to_owned(), raw_xml));
        }
    }
    record
}

/// Convert one live Windows event into an [`EvtxRecord`] and push it into `enc`.
pub fn encode_live_event(
    xml: String,
    message: Option<String>,
    cfg: &WindowsEventsSourceConfig,
    enc: &mut OtlpLogBatchEncoder,
) {
    let record = live_event_to_record(xml, message, cfg.include_xml);
    encode_evtx_record(&record, &cfg.service_name, None, enc);
}

/// Format an operator-facing message when a Windows Event Log channel cannot be opened or read.
pub fn channel_error_message(channel: &str, err: &std::io::Error) -> String {
    let code = err.raw_os_error();
    let denied =
        code == Some(WIN_ERROR_ACCESS_DENIED) || err.kind() == std::io::ErrorKind::PermissionDenied;
    let missing = matches!(
        code,
        Some(WIN_ERROR_EVT_CHANNEL_NOT_FOUND | WIN_ERROR_EVT_INVALID_CHANNEL_PATH)
    ) || err.kind() == std::io::ErrorKind::NotFound;

    if denied {
        return format!(
            "cannot read channel {channel}: access denied; the service user must be in \
             the \"Event Log Readers\" group or run as LocalSystem"
        );
    }
    if missing {
        return format!("channel {channel} does not exist");
    }
    if channel.eq_ignore_ascii_case("Security") {
        return format!(
            "cannot read channel Security ({err}); the service user must be in \
             the \"Event Log Readers\" group or run as LocalSystem"
        );
    }
    format!("cannot read channel {channel}: {err}")
}

/// Block until the pipeline accepts `payload`, matching `StreamStop::retry` on shutdown.
///
/// Returns `true` only when the batch was accepted so callers never advance a bookmark on loss.
#[cfg(any(windows, test))]
fn deliver_batch_blocking(
    payload: &Bytes,
    count: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    has_checkpoint: bool,
    shutdown_rx: &watch::Receiver<bool>,
) -> bool {
    let added = u64::try_from(count).unwrap_or(u64::MAX);
    if sink.send_logs(payload.clone()) {
        metrics.windows_events.fetch_add(added, Ordering::Relaxed);
        return true;
    }
    while !*shutdown_rx.borrow() {
        std::thread::sleep(Duration::from_millis(2));
        if sink.send_logs(payload.clone()) {
            metrics.windows_events.fetch_add(added, Ordering::Relaxed);
            return true;
        }
    }
    let deadline = Instant::now() + TCP_SHUTDOWN_DRAIN_TIMEOUT;
    while Instant::now() < deadline {
        if sink.send_logs(payload.clone()) {
            metrics.windows_events.fetch_add(added, Ordering::Relaxed);
            return true;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    if !has_checkpoint {
        metrics.record_backpressure_drop("windows_events", added, "shutdown_timeout");
    }
    false
}

#[cfg(windows)]
fn log_bookmark_reset(channel: &str, code: u32) {
    let code_str = code.to_string();
    obslog::log_event(
        LogLevel::Warn,
        "windows_events_bookmark_reset",
        &[
            ("channel", channel),
            ("error_code", &code_str),
            (
                "message",
                "saved bookmark is no longer available; subscribing again from the oldest record",
            ),
        ],
    );
}

#[cfg(windows)]
fn open_channel(
    channel: &str,
    cfg: &WindowsEventsSourceConfig,
    bookmarks: &BookmarkStore,
) -> std::io::Result<winevents::Subscription> {
    let saved = bookmarks.get(channel);
    let start = match saved.as_deref() {
        Some(bm) if !bm.is_empty() => winevents::Start::AfterBookmark(bm),
        _ if cfg.read_existing => winevents::Start::Oldest,
        _ => winevents::Start::Future,
    };
    let mut sub = winevents::Subscription::open(channel, &cfg.query, start)?;
    sub.set_include_message(cfg.include_message);
    if let Some(code) = sub.take_bookmark_reset() {
        log_bookmark_reset(channel, code);
    } else if saved.is_none() && sub.has_bookmark() {
        // (events that come while Hallow is off are not lost, even if it has not read one yet)
        save_bookmark(&mut sub, channel, bookmarks);
    }
    Ok(sub)
}

#[cfg(windows)]
fn log_channel_error(
    event: &str,
    channel: &str,
    err: &std::io::Error,
    last_err: &mut Option<String>,
) {
    let msg = channel_error_message(channel, err);
    if last_err.as_deref() != Some(msg.as_str()) {
        obslog::log_event(
            LogLevel::Warn,
            event,
            &[
                ("channel", channel),
                ("message", &msg),
                ("retry_secs", "60"),
            ],
        );
        *last_err = Some(msg);
    }
}

#[cfg(windows)]
fn run_channel_thread(
    channel: &str,
    cfg: &WindowsEventsSourceConfig,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    bookmarks: &BookmarkStore,
    stop: &winevents::StopEvent,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.windows_events");
    let mut batch = Vec::with_capacity(31);
    let mut last_err: Option<String> = None;
    // (after a change of the settings, the thread before this one first sends and saves what it has)
    let turn = bookmarks.turn(channel);
    let _turn = lock(&turn);

    while !*shutdown_rx.borrow() {
        let mut sub = match open_channel(channel, cfg, bookmarks) {
            Ok(sub) => {
                last_err = None;
                sub
            }
            Err(err) => {
                log_channel_error(
                    "windows_events_channel_unavailable",
                    channel,
                    &err,
                    &mut last_err,
                );
                if stop.wait(CHANNEL_RETRY_INTERVAL) {
                    break;
                }
                continue;
            }
        };

        let (mut events, mut bytes) = (0, 0);
        let (mut is_saved, mut saved_at) = (true, Instant::now());
        loop {
            // (wait for the first event of a batch, and then only take what is there)
            let wait = if events == 0 {
                POLL_TIMEOUT
            } else {
                Duration::ZERO
            };
            let (is_running, failed) = match sub.next(stop, wait, &mut batch) {
                Ok(is_running) => (is_running, None),
                Err(err) => {
                    // (these come again, as the bookmark is still before them)
                    batch.clear();
                    (true, Some(err))
                }
            };
            if let Some(code) = sub.take_bookmark_reset() {
                log_bookmark_reset(channel, code);
            }
            if let Some((count, err)) = sub.take_unreadable() {
                log_unreadable(channel, count, &err);
                is_saved = false;
            }
            let is_end = batch.is_empty() || !is_running;
            events += batch.len();
            for ev in batch.drain(..) {
                bytes += ev.xml.len() + ev.message.as_ref().map_or(0, String::len);
                encode_live_event(ev.xml, ev.message, cfg, &mut enc);
            }
            if is_end || events >= MAX_BATCH_EVENTS || bytes >= MAX_BATCH_BYTES {
                (events, bytes) = (0, 0);
                if let Some((payload, count)) = enc.finish() {
                    let has_path = bookmarks.has_path();
                    if !deliver_batch_blocking(
                        &payload,
                        count,
                        sink,
                        metrics,
                        has_path,
                        shutdown_rx,
                    ) {
                        return;
                    }
                    is_saved = false;
                }
                // (the bookmark is behind all events that were read, so none may wait here)
                if !is_saved && (is_end || saved_at.elapsed() >= SAVE_INTERVAL) {
                    save_bookmark(&mut sub, channel, bookmarks);
                    (is_saved, saved_at) = (true, Instant::now());
                }
            }
            if let Some(err) = failed {
                log_channel_error("windows_events_read_error", channel, &err, &mut last_err);
                drop(sub);
                if stop.wait(CHANNEL_RETRY_INTERVAL) {
                    return;
                }
                break;
            }
            if !is_running {
                return;
            }
        }
    }
}

#[cfg(windows)]
fn log_unreadable(channel: &str, count: usize, err: &std::io::Error) {
    obslog::log_event(
        LogLevel::Warn,
        "windows_events_unreadable",
        &[
            ("channel", channel),
            ("events", &count.to_string()),
            ("error", &err.to_string()),
            (
                "message",
                "Windows cannot show these events; they are left out",
            ),
        ],
    );
}

#[cfg(windows)]
fn save_bookmark(sub: &mut winevents::Subscription, channel: &str, bookmarks: &BookmarkStore) {
    match sub.bookmark() {
        Ok(bookmark) => bookmarks.save(channel, bookmark),
        Err(err) => obslog::log_event(
            LogLevel::Warn,
            "windows_events_bookmark_error",
            &[("channel", channel), ("error", &err.to_string())],
        ),
    }
}

#[cfg(windows)]
fn default_checkpoint_path() -> String {
    std::env::var("ProgramData").map_or_else(
        |_| String::new(),
        |dir| format!("{dir}\\Hallow\\windows-events.json"),
    )
}

/// Spawn live Windows Event Log subscription threads, one OS thread per channel.
///
/// On non-Windows systems, enabling this source returns `ErrorKind::Unsupported` with a clear
/// message explaining that live Windows Event Log collection only works on Windows.
///
/// # Errors
/// Returns `std::io::Error` if configuration validation fails, the platform is not Windows when
/// enabled, or thread/event setup fails.
#[cfg(windows)]
pub fn spawn_windows_events_source(
    cfg: &WindowsEventsSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<WindowsEventsSourceHandle> {
    if !cfg.enabled {
        return Ok(WindowsEventsSourceHandle::empty());
    }
    cfg.validate()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

    let channels = cfg.active_channels();
    let stop = winevents::StopEvent::new()?;
    let path = Some(cfg.checkpoint_path.trim()).filter(|path| !path.is_empty());
    let path = path.map_or_else(default_checkpoint_path, str::to_owned);
    let bookmarks = BookmarkStore::shared(&path);

    let stop_for_watch = stop.clone();
    let mut watch_rx = shutdown_rx.clone();
    let watcher = tokio::spawn(async move {
        while !*watch_rx.borrow() {
            if watch_rx.changed().await.is_err() {
                break;
            }
        }
        stop_for_watch.signal();
    });

    let mut threads = Vec::with_capacity(channels.len());
    for (idx, channel) in channels.into_iter().enumerate() {
        let cfg_t = cfg.clone();
        let sink_t = Arc::clone(&sink);
        let metrics_t = Arc::clone(&metrics);
        let bookmarks_t = Arc::clone(&bookmarks);
        let stop_t = stop.clone();
        let shutdown_t = shutdown_rx.clone();
        let handle = std::thread::Builder::new()
            .name(format!("hallow-winevt-{idx}"))
            .spawn(move || {
                run_channel_thread(
                    &channel,
                    &cfg_t,
                    &sink_t,
                    &metrics_t,
                    &bookmarks_t,
                    &stop_t,
                    &shutdown_t,
                );
            });
        match handle {
            Ok(th) => threads.push(th),
            Err(err) => {
                stop.signal();
                for th in threads {
                    let _ = th.join();
                }
                watcher.abort();
                return Err(err);
            }
        }
    }

    Ok(WindowsEventsSourceHandle {
        stop: Some(stop),
        watcher: Some(watcher),
        threads,
    })
}

/// Spawn live Windows Event Log subscription threads.
///
/// On non-Windows systems, enabling this source fails immediately with a clear message stating
/// that it only works on Windows.
///
/// # Errors
/// Returns `ErrorKind::Unsupported` when `cfg.enabled` is `true` on non-Windows platforms.
#[cfg(not(windows))]
pub fn spawn_windows_events_source(
    cfg: &WindowsEventsSourceConfig,
    _sink: Arc<dyn SourceSink>,
    _metrics: Arc<SourceMetrics>,
    _shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<WindowsEventsSourceHandle> {
    if !cfg.enabled {
        return Ok(WindowsEventsSourceHandle::empty());
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "sources.windows_events only works on Windows",
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use std::sync::atomic::AtomicBool;
    use std::time::{SystemTime, UNIX_EPOCH};

    const SECURITY_4624_XML: &str = "\
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>\
<System>\
<Provider Name='Microsoft-Windows-Security-Auditing' \
Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>\
<EventID>4624</EventID>\
<Version>2</Version>\
<Level>0</Level>\
<Task>12544</Task>\
<Opcode>0</Opcode>\
<Keywords>0x8020000000000000</Keywords>\
<TimeCreated SystemTime='2026-04-10T14:22:33.123456700Z'/>\
<EventRecordID>98765</EventRecordID>\
<Correlation ActivityID='{11111111-2222-3333-4444-555555555555}'/>\
<Execution ProcessID='640' ThreadID='1280'/>\
<Channel>Security</Channel>\
<Computer>DC01.corp.example</Computer>\
<Security/>\
</System>\
<EventData>\
<Data Name='SubjectUserSid'>S-1-5-18</Data>\
<Data Name='SubjectUserName'>DC01$</Data>\
<Data Name='SubjectDomainName'>CORP</Data>\
<Data Name='TargetUserSid'>S-1-5-21-100-200-300-1001</Data>\
<Data Name='TargetUserName'>alice</Data>\
<Data Name='TargetDomainName'>CORP</Data>\
<Data Name='LogonType'>3</Data>\
<Data Name='IpAddress'>10.20.30.40</Data>\
<Data Name='IpPort'>54321</Data>\
</EventData>\
</Event>";

    const SECURITY_4624_MSG: &str = "\
An account was successfully logged on.\n\n\
Subject:\n\tSecurity ID: S-1-5-18\n\tAccount Name: DC01$\n\n\
New Logon:\n\tAccount Name: alice";

    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
        reject: AtomicBool,
    }

    impl CaptureSink {
        fn new(reject: bool) -> Arc<Self> {
            Arc::new(Self {
                logs: Mutex::new(Vec::new()),
                reject: AtomicBool::new(reject),
            })
        }
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            if self.reject.load(Ordering::Relaxed) {
                return false;
            }
            self.logs.lock().unwrap().push(otlp_payload);
            true
        }

        fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
            true
        }
    }

    fn attr<'a>(r: &'a EvtxRecord, key: &str) -> Option<&'a str> {
        let found = r.attributes.iter().find(|(k, _)| k == key);
        found.map(|(_, v)| v.as_str())
    }

    #[test]
    fn settings_defaults_parsing_and_validation() {
        let cfg = WindowsEventsSourceConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.channels, ["Application", "System", "Security"]);
        assert_eq!(cfg.query, "*");
        assert!(!cfg.read_existing);
        assert!(cfg.include_message);
        assert!(!cfg.include_xml);
        assert_eq!(cfg.service_name, "windows-events");
        assert!(cfg.checkpoint_path.is_empty());
        assert!(cfg.validate().is_ok());

        let parsed: WindowsEventsSourceConfig = toml::from_str(
            r#"
enabled = true
channels = ["Security", "security", "  Application  ", ""]
query = "*[System[(Level=1 or Level=2)]]"
read_existing = true
include_message = false
include_xml = true
service_name = "win-sec"
checkpoint_path = "/tmp/win-bookmarks.json"
"#,
        )
        .unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.active_channels(), ["Security", "Application"]);
        assert_eq!(parsed.query, "*[System[(Level=1 or Level=2)]]");
        assert!(parsed.read_existing);
        assert!(!parsed.include_message);
        assert!(parsed.include_xml);
        assert_eq!(parsed.service_name, "win-sec");
        assert_eq!(parsed.checkpoint_path, "/tmp/win-bookmarks.json");
        assert!(parsed.validate().is_ok());

        let empty_channels = WindowsEventsSourceConfig {
            enabled: true,
            channels: vec!["  ".to_owned()],
            ..Default::default()
        };
        assert!(empty_channels.validate().is_err());

        let unknown: Result<WindowsEventsSourceConfig, _> = toml::from_str("unknown_key = true");
        assert!(unknown.is_err());
    }

    #[test]
    fn security_4624_xml_builds_same_fields_and_respects_message_and_xml_flags() {
        let rec = live_event_to_record(
            SECURITY_4624_XML.to_owned(),
            Some(SECURITY_4624_MSG.to_owned()),
            false,
        );
        assert_eq!(rec.record_id, 98_765);
        assert_eq!(rec.event_id, 4624);
        assert_eq!(rec.level, 0);
        assert_eq!(rec.provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!(rec.channel, "Security");
        assert_eq!(rec.computer, "DC01.corp.example");
        assert_eq!(rec.timestamp_unix_ns, 1_775_830_953_123_456_700);
        assert_eq!(rec.rendered_xml, SECURITY_4624_MSG);

        assert_eq!(attr(&rec, "evtx.record_id"), Some("98765"));
        assert_eq!(attr(&rec, "evtx.event_id"), Some("4624"));
        assert_eq!(attr(&rec, "evtx.level"), Some("0"));
        assert_eq!(
            attr(&rec, "evtx.provider"),
            Some("Microsoft-Windows-Security-Auditing")
        );
        assert_eq!(
            attr(&rec, "evtx.provider_guid"),
            Some("{54849625-5478-4994-a5ba-3e3b0328c30d}")
        );
        assert_eq!(attr(&rec, "evtx.channel"), Some("Security"));
        assert_eq!(attr(&rec, "evtx.computer"), Some("DC01.corp.example"));
        assert_eq!(attr(&rec, "evtx.process_id"), Some("640"));
        assert_eq!(attr(&rec, "evtx.thread_id"), Some("1280"));
        assert_eq!(attr(&rec, "SubjectUserSid"), Some("S-1-5-18"));
        assert_eq!(attr(&rec, "TargetUserName"), Some("alice"));
        assert_eq!(attr(&rec, "LogonType"), Some("3"));
        assert_eq!(attr(&rec, "IpAddress"), Some("10.20.30.40"));
        assert_eq!(attr(&rec, "evtx.xml"), None);

        // With include_xml = true and a message: body is message, XML is in evtx.xml.
        let with_xml = live_event_to_record(
            SECURITY_4624_XML.to_owned(),
            Some(SECURITY_4624_MSG.to_owned()),
            true,
        );
        assert_eq!(with_xml.rendered_xml, SECURITY_4624_MSG);
        assert_eq!(attr(&with_xml, "evtx.xml"), Some(SECURITY_4624_XML));

        for include_xml in [false, true] {
            let no_msg = live_event_to_record(SECURITY_4624_XML.to_owned(), None, include_xml);
            assert_eq!(no_msg.rendered_xml, SECURITY_4624_XML);
            assert_eq!(attr(&no_msg, "evtx.xml"), None);
        }

        // OTLP wire encoding roundtrip through encode_evtx_record.
        let cfg = WindowsEventsSourceConfig::default();
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.windows_events");
        encode_live_event(
            SECURITY_4624_XML.to_owned(),
            Some(SECURITY_4624_MSG.to_owned()),
            &cfg,
            &mut enc,
        );
        let (wire, count) = enc.finish().unwrap();
        assert_eq!(count, 1);
        let mut decoded = Vec::new();
        scan_export_logs_request(&wire, |view| {
            decoded.push((
                String::from_utf8_lossy(view.service_name).into_owned(),
                view.time_unix_nano,
                view.severity_number,
                String::from_utf8_lossy(view.body).into_owned(),
            ));
        })
        .unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0, "windows-events");
        assert_eq!(decoded[0].1, 1_775_830_953_123_456_700);
        assert_eq!(decoded[0].2, 9);
        assert_eq!(decoded[0].3, SECURITY_4624_MSG);
    }

    #[test]
    fn bookmark_store_persists_atomically_across_restarts() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir_name = format!("hallow-winevt-ckpt-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(dir_name);
        let path = dir.join("bookmarks.json");
        let path_str = path.to_string_lossy().into_owned();

        let mem = BookmarkStore::load("");
        assert!(!mem.has_path());
        mem.save("Application", String::new());
        assert_eq!(mem.get("Application"), None);
        mem.save("Application", "<BookmarkList/>".to_owned());
        assert_eq!(mem.get("Application").as_deref(), Some("<BookmarkList/>"));

        let store = BookmarkStore::load(&path_str);
        assert!(store.has_path());
        let bm_sec = "<BookmarkList><Bookmark Channel=\"Security\" \
                      RecordId=\"98765\" IsCurrent=\"true\"/></BookmarkList>";
        let bm_sys = "<BookmarkList><Bookmark Channel=\"System\" \
                      RecordId=\"42\" IsCurrent=\"true\"/></BookmarkList>";
        store.save("Security", bm_sec.to_owned());
        store.save("System", bm_sys.to_owned());

        let reloaded = BookmarkStore::load(&path_str);
        assert_eq!(reloaded.get("Security").as_deref(), Some(bm_sec));
        assert_eq!(reloaded.get("System").as_deref(), Some(bm_sys));

        let bm_sec_next = "<BookmarkList><Bookmark Channel=\"Security\" \
                           RecordId=\"98800\" IsCurrent=\"true\"/></BookmarkList>";
        reloaded.save("Security", bm_sec_next.to_owned());
        let reloaded_again = BookmarkStore::load(&path_str);
        assert_eq!(reloaded_again.get("Security").as_deref(), Some(bm_sec_next));
        assert_eq!(reloaded_again.get("system").as_deref(), Some(bm_sys));

        // While somebody uses it, all get the same one. Then it is read again.
        let shared = BookmarkStore::shared(&path_str);
        shared.save("Setup", "<BookmarkList/>".to_owned());
        assert!(Arc::ptr_eq(&shared, &BookmarkStore::shared(&path_str)));
        assert!(Arc::ptr_eq(&shared.turn("Setup"), &shared.turn("setup")));
        drop(shared);
        let again = BookmarkStore::shared(&path_str);
        assert_eq!(again.get("Setup").as_deref(), Some("<BookmarkList/>"));
        assert!(!dir.join("bookmarks.json.tmp").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn channel_error_messages_guide_security_permissions_and_missing_channels() {
        let denied = std::io::Error::from_raw_os_error(WIN_ERROR_ACCESS_DENIED);
        let msg = channel_error_message("Security", &denied);
        assert!(msg.contains("Event Log Readers"), "{msg}");
        assert!(msg.contains("LocalSystem"), "{msg}");

        let perm = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");
        let msg_perm = channel_error_message("Security", &perm);
        assert!(msg_perm.contains("Event Log Readers"), "{msg_perm}");

        let missing = std::io::Error::from_raw_os_error(WIN_ERROR_EVT_CHANNEL_NOT_FOUND);
        let msg_missing = channel_error_message("NoSuchLog", &missing);
        assert!(msg_missing.contains("does not exist"), "{msg_missing}");

        let other = std::io::Error::other("rpc busy");
        let msg_sec = channel_error_message("Security", &other);
        assert!(msg_sec.contains("Event Log Readers"), "{msg_sec}");
        let msg_app = channel_error_message("Application", &other);
        assert!(msg_app.contains("Application"), "{msg_app}");
    }

    #[test]
    fn deliver_batch_blocking_waits_for_pipeline_and_respects_shutdown() {
        let sink_dyn: Arc<dyn SourceSink> = CaptureSink::new(false);
        let metrics = Arc::new(SourceMetrics::default());
        let (_tx, rx) = watch::channel(false);
        assert!(deliver_batch_blocking(
            &Bytes::from_static(b"ok"),
            3,
            &sink_dyn,
            &metrics,
            true,
            &rx,
        ));
        assert_eq!(metrics.windows_events.load(Ordering::Relaxed), 3);

        // Backpressure while running blocks until room opens, never dropping.
        let slow_sink = CaptureSink::new(true);
        let release = Arc::clone(&slow_sink);
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            release.reject.store(false, Ordering::Relaxed);
        });
        let slow_dyn: Arc<dyn SourceSink> = slow_sink;
        assert!(deliver_batch_blocking(
            &Bytes::from_static(b"wait"),
            2,
            &slow_dyn,
            &metrics,
            true,
            &rx,
        ));
        releaser.join().unwrap();
        assert_eq!(metrics.windows_events.load(Ordering::Relaxed), 5);

        // Backpressure during shutdown returns false so the bookmark is not advanced.
        let full_sink: Arc<dyn SourceSink> = CaptureSink::new(true);
        let (stop_tx, stop_rx) = watch::channel(true);
        assert!(!deliver_batch_blocking(
            &Bytes::from_static(b"drop"),
            4,
            &full_sink,
            &metrics,
            false,
            &stop_rx,
        ));
        assert_eq!(
            metrics.backpressure_dropped_events.load(Ordering::Relaxed),
            4
        );
        drop(stop_tx);
    }

    #[tokio::test]
    async fn spawn_disabled_and_platform_error_behavior() {
        let sink: Arc<dyn SourceSink> = CaptureSink::new(false);
        let metrics = Arc::new(SourceMetrics::default());
        let (_tx, rx) = watch::channel(false);

        let disabled = spawn_windows_events_source(
            &WindowsEventsSourceConfig::default(),
            Arc::clone(&sink),
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        disabled.join().await;

        let empty = WindowsEventsSourceConfig {
            enabled: true,
            channels: Vec::new(),
            ..Default::default()
        };
        let res = spawn_windows_events_source(&empty, sink, metrics, rx);
        let err = res.unwrap_err();
        #[cfg(not(windows))]
        {
            assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
            assert!(err.to_string().contains("Windows"), "{err}");
        }
        #[cfg(windows)]
        {
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}
