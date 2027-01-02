//! Direct single-pass log path: read bytes -> parse -> mask -> write destination wire format
//! in one pass, handing finished encoded HTTP batches to `DestinationRouter`'s existing delivery,
//! backpressure, retry, WAL, DLQ, quarantine, metrics, and shutdown machinery. Its sources are
//! syslog, OTLP, Splunk HEC and files (`src/sources/tail.rs`).
//! Which logs are new for routes that only want those is decided in `src/patterns.rs`.
//!
//! # Today's Standard Log Path (Step by Step)
//!
//! 1. **Source framing & parsing (`src/sources/syslog.rs`, `src/tape.rs`)**:
//!    - `read_syslog_stream` reads 16 KiB TCP/TLS chunks into `SyslogStreamFramer::push_bytes`,
//!      supporting both RFC 6587 octet-counting (`<LEN> <MSG>`) and `\n`/`\r\n` framing with
//!      `max_line_bytes.max(256)` cap and EOF flush via `finish`.
//!    - `encode_syslog_frame` trims trailing `\r`/`\n` (dropping empty lines), pushes a base
//!      event (`timestamp_ns = 0`, `severity = 9`, `service = default_service`, `body = line`)
//!      onto `EventTape`, and runs `parse_syslog_into(..., YEAR_FROM_CLOCK)`:
//!      - Parses `<PRI>` (`0..=191`), maps `pri & 7` to OTLP severity (`0->21`, `1->19`, `2->18`,
//!        `3->17`, `4->13`, `5->10`, `6->9`, `7->5`) and text (`21..=24->FATAL`, `17..=20->ERROR`,
//!        `13..=16->WARN`, `9..=12->INFO`, `_->DEBUG`).
//!      - RFC 5424 (`<digit> ` after `>`): parses `version`, `timestamp` (RFC 3339/epoch/CLF/BSD),
//!        `host`, `app` (sets `service`), `procid`, `msgid`, structured data `[id k="v" ...]`,
//!        and strips a leading UTF-8 BOM from `msg` (sets `body`).
//!      - RFC 3164 (otherwise): optional 15-byte BSD timestamp, `host`, optional `tag[pid]:`
//!        (sets `service`), and `msg` (strips one leading space after `:`).
//!    - `OtlpLogBatchEncoder::push_record` substitutes `unix_now_ns()` when `timestamp_ns == 0`,
//!      replaces empty `service` with `"unknown"`, serializes a full OTLP `ExportLogsServiceRequest`
//!      protobuf batch (grouping consecutive records by `service.name`) up to `batch_max_records`
//!      or `flush_interval_ms`, and sends it through `send_logs_blocking_until_shutdown`.
//! 2. **Ingress routing (`src/server.rs`)**:
//!    - `ServerSourceSink::send_logs` taps `LiveCaptureHub` when active, then calls
//!      `LogIngestRouter::try_send`, which checks `DestinationRouter::would_reject_wal_full`
//!      (using the first `ResourceLogs`'s `service.name`), acquires `max_ingest_queue_bytes`
//!      permits, enqueues to `cold_tap` if enabled, and sends `LogShardBatch` to a log shard.
//! 3. **Log shard processing (`src/server.rs::process_log_shard_batch`, `src/tape.rs`, `src/pii.rs`)**:
//!    - `scan_export_logs_request` re-parses the OTLP protobuf into `LogRecordView`s.
//!    - When `pipelines` or `pii` is active: loads each record and its OTLP attributes back into
//!      `EventTape`, runs `pipelines.execute_event` and/or `pii.redact_event_cached` (redacting
//!      `ev.body` and active string attributes not in `skip_fields`, leaving `ev.service` intact;
//!      `DropField` on `body` replaces it with `""`), then re-encodes each record to OTLP protobuf
//!      via `encode_transformed_log_record`.
//!    - If a route has `only_new = true`, `src/patterns.rs` finds the logs that are like others before
//!      them. They go into batches of their own, which those routes leave out.
//!    - `LogBatchFramer::push` re-packs records into another OTLP `ExportLogsServiceRequest` up to
//!      `logs.batch_max_records` and calls `HotExporterHandle::enqueue_backpressured`.
//! 4. **Hot export & destination routing (`src/exporter.rs`, `src/destinations/router.rs`)**:
//!    - `HotExporterHandle::enqueue_backpressured` dispatches to `DestinationRouter` (peeking the
//!      first `ResourceLogs`'s `service.name`) and, if `hot_export.enabled`, also enqueues to the
//!      hot OTLP exporter.
//!    - `DestinationRouter::dispatch_backpressured` evaluates `routes` (`match_signal`,
//!      `match_service` exact or `prefix*`, `pool_mode` fanout/weighted/failover, `final_route`)
//!      or fans out to every log destination when `routes` is empty.
//!    - Each destination worker (`run_destination_worker`) enforces `max_queue_bytes`,
//!      `queue_capacity`, `on_backpressure` (`block`/`drop`), `wal_mode`, and `OpenBatch`
//!      combining (`batch_max_rows`, `batch_max_bytes`, `batch_max_wait_ms`), then calls
//!      `deliver_batch_items`.
//! 5. **Vendor encoding & HTTP delivery (`src/destinations/http_sinks.rs`)**:
//!    - `encode_http_batches_within_vendor_cap` scans the OTLP protobuf again (`extract_otlp_logs`
//!      or `scan_export_logs_request`), validates UTF-8 lossily, encodes the vendor payload
//!      (Webhook JSON array, `ClickHouse` `JSONEachRow` NDJSON, Splunk HEC NDJSON with
//!      `fields.hallow_event_id`, etc.), applies `compression` (`none`/`gzip`/`zstd`), and
//!      recursively splits batches that exceed `vendor_payload_cap` (e.g., Splunk HEC 5 MiB).
//!    - `send_http_destination_batch` sends the HTTP POST with retries, auth, circuit breaker,
//!      WAL spill/replay, failover, DLQ, and bounded quarantine on 400/413/422.
//!
//! # Settings That Change Log Output
//!
//! - **Source parsing**: `sources.syslog.{max_line_bytes, default_service, batch_max_records,
//!   flush_interval_ms}`; `sources.http.{default_service, splunk_hec_token*}`.
//! - **Log pipeline features**: `logs.always_send_severity` and `logs.quiet_after` (what is new),
//!   `logs.direct_path` (explicit switch to force standard path), `pipelines.enabled` / `routes`
//!   (arbitrary transforms/drops/schema normalization), `lookups` (used by pipelines),
//!   `hot_export.enabled` (OTLP hot export), `cold_tap.enabled` (Parquet archival).
//! - **PII redaction**: `pii.enabled`, `pii.default_action` (`mask`, `sha256_hash`, `ff1_encrypt`,
//!   `drop_field`), built-in detector flags (`detect_ssn`, `detect_credit_card`, `detect_email`,
//!   `detect_jwt`, `detect_aws_key`, `detect_gcp_key`, `detect_github_token`, `detect_ipv4`,
//!   `detect_phone`), `mask_keep_last`, `hash_hex_len`, `hash_salt`/`hash_salt_env`,
//!   `ff1_key_hex`/`ff1_key_env`, `ff1_tweak`, `skip_fields`, `custom_rules`.
//! - **Destination routing & encoding**: `destinations.enabled`, `destinations.routes`
//!   (`match_signal`, `match_service`, `targets`, `pool_mode`, `final_route`), and per-destination
//!   `kind`, `enabled`, `endpoint`, `signals`, `compression`, `format` (`ClickHouse` `json_each_row`
//!   or `row_binary` vs `arrow_stream`), `index` (Splunk HEC static or `${service}`/`${severity}`
//!   template), `database`, `table` (`ClickHouse` static or template), `weight`, `failover_to`,
//!   `batch_max_rows`, `batch_max_bytes`, `batch_max_wait_ms`, `max_queue_bytes`, `queue_capacity`,
//!   `on_backpressure`, `wal_mode`, `wal_dir`, `dlq_uri`, `quarantine_dir`, `max_retries`,
//!   `splunk_hec_ack_*`, `auth_*`, `extra_headers`.

use crate::byte_marks::{ByteMarks, EMAIL_MARK, SEPARATOR, SPECIAL, copy_plain_json};
use crate::cold::LogArchive;
use crate::config::HallowConfig;
use crate::control::live::{LiveCaptureHub, Watchers, log_event};
use crate::destinations::fields::{
    FieldsText, LogFields, RECORD_ATTRIBUTES, RESOURCE_ATTRIBUTES, SYSLOG_FIELD_NAMES,
    SyslogHeader, SyslogNumbers, Value, for_each_attribute, for_each_resource_attribute,
    for_each_resource_field, is_number, value_text,
};
use crate::destinations::http_sinks::{
    EncodedHttpBatch, append_path_if_missing, civil_from_days, clickhouse_insert_uri,
    splunk_event_id, splunk_source,
};
use crate::destinations::router::{SMALL_BATCH_BYTES, next_batch_uid};
use crate::destinations::shape::{
    LOKI_METADATA, Members, NEXT_TO_TEXT, SPLUNK_SOURCE, SPLUNK_SOURCETYPE, field_in, fill,
    has_time, is_member, is_part_of, is_service_or_severity, members_of, names_in,
    needs_more_than_service, number_first, time_form, time_in,
};
use crate::destinations::{
    DestSignal, DestinationConfig, DestinationKind, DestinationRouter, FieldsForm, Learned,
    RouteLists, compress_outbound, name_matches, severity_num_to_text, takes_all, utf8_lossy,
};
use crate::exporter::LogExporter;
use crate::expr::interpolate_template;
use crate::log_types::{
    DirectEval, DirectFormMode, DirectLogMeta, DirectMatched, DirectPii, epoch_to_unix_ns,
};
use crate::logs::{EmittedLog, LogBatchFramer};
use crate::lookup::LookupRegistry;
use crate::patterns::{LogOf, Patterns, Seen, Session};
use crate::pii::{
    DirectBodyMask, DirectFieldMask, MaskOut, PiiCache, PiiFirewall, RedactOutcome, match_email_at,
};
use crate::pipeline::{AlwaysSendFilters, PipelineEngine, PipelineVmState, Uses};
use crate::server::{RuntimeMetrics, append_otlp_attr_kv, load_otlp_log_attrs_into_tape};
use crate::sources::elastic::service_of_index;
use crate::sources::records::{Attributes, is_severity};
use crate::sources::syslog::MAX_SYSLOG_TEXTS;
use crate::sources::{
    decompress_http_body, full_source_of, mini_json, severity_text_to_otlp, unix_now_ns,
};
use crate::stateful::encode_ch_string;
use crate::tape::{
    ByteRange, EventKind, EventTape, FieldValue, MAX_KEY_BYTES, YEAR_FROM_CLOCK, is_inside,
    parse_syslog_into, parse_timestamp_ns,
};
use crate::wire::{
    append_len_field, encode_varint, read_len_delimited, read_tag, read_varint,
    scan_export_logs_request, skip_field,
};
use bytes::Bytes;
use chrono::DateTime;
use memchr::{memchr, memchr2, memchr3};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::Future as _;
use std::io::Write as _;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use wide::u8x64;

const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const MAX_DIRECT_BATCH_BYTES: usize = 256 * 1024;
const COMPRESSION_HEADROOM_BYTES: usize = 4096;
/// Pooled output buffers leave headroom above [`MAX_DIRECT_BATCH_BYTES`] so 256 KiB archive
/// batches (plus OTLP envelope prefix and the final record) fit without reallocating.
const DEFAULT_OUT_POOL_BUF_BYTES: usize = MAX_DIRECT_BATCH_BYTES + 16 * 1024;
const DEFAULT_OUT_POOL_MAX_BUFS: usize = 32;
/// Enough retained buffers to recycle a full 32 MiB `cold_tap` Parquet flush alongside active
/// destination batches when memory is not tightly capped.
const ARCHIVE_OUT_POOL_MAX_BUFS: usize = 160;
/// Batches up to this size are written to a buffer of their own.
const MAX_OWN_BUF_BYTES: usize = 128 * 1024;
const MIN_OWN_BUF_BYTES: usize = 4096;
const DEFAULT_OUT_POOL_MAX_RETAIN: usize = 1024 * 1024;

// ============================================================================
// Fixed-Capacity Reusable Output Buffer Pool (Zero-Unsafe, Zero-Copy)
// ============================================================================

/// Snapshot of [`BufferPool`] reuse and peak memory statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferPoolStats {
    pub allocated: u64,
    pub reused: u64,
    pub pooled: usize,
    pub in_use: usize,
    pub in_use_bytes: usize,
    pub peak_in_use_bytes: usize,
}

/// Bounded lock-free-metered pool of reusable `Vec<u8>` buffers.
///
/// Checked-out output buffers transfer zero-copy into [`bytes::Bytes`] via `Bytes::from_owner`
/// and recycle automatically on drop once HTTP delivery (or WAL spill) finishes. Oversized
/// buffers grown for a huge single log are dropped instead of retained so steady-state RSS
/// stays strictly bounded.
#[derive(Debug)]
pub struct BufferPool {
    free: Mutex<Vec<Vec<u8>>>,
    max_buffers: usize,
    default_cap: usize,
    max_retain_cap: usize,
    allocated: AtomicU64,
    reused: AtomicU64,
    in_use: AtomicUsize,
    in_use_bytes: AtomicUsize,
    peak_in_use_bytes: AtomicUsize,
}

impl BufferPool {
    /// Create a bounded buffer pool retaining up to `max_buffers` idle buffers of capacity up to
    /// `max_retain_cap` (allocating `default_cap` on misses).
    pub fn new(max_buffers: usize, default_cap: usize, max_retain_cap: usize) -> Self {
        let cap = default_cap.max(1024);
        Self {
            free: Mutex::new(Vec::with_capacity(max_buffers)),
            max_buffers,
            default_cap: cap,
            max_retain_cap: max_retain_cap.max(cap),
            allocated: AtomicU64::new(0),
            reused: AtomicU64::new(0),
            in_use: AtomicUsize::new(0),
            in_use_bytes: AtomicUsize::new(0),
            peak_in_use_bytes: AtomicUsize::new(0),
        }
    }

    /// Check out an empty reusable buffer (pre-sized to at least `min_cap`) and its tracked byte
    /// accounting token.
    pub fn checkout(&self, min_cap: usize) -> (Vec<u8>, usize) {
        self.checkout_inner(min_cap, false)
    }

    /// Check out an initialized buffer (`len == capacity`, at least `min_cap`) so slice writers
    /// avoid zero-filling warm recycled buffers.
    fn checkout_ready(&self, min_cap: usize) -> (Vec<u8>, usize) {
        self.checkout_inner(min_cap, true)
    }

    fn checkout_inner(&self, min_cap: usize, ready: bool) -> (Vec<u8>, usize) {
        let mut buf = self
            .free
            .lock()
            .ok()
            .and_then(|mut guard| guard.pop())
            .map_or_else(
                || {
                    self.allocated.fetch_add(1, Ordering::Relaxed);
                    let cap = self.default_cap.max(min_cap);
                    if ready {
                        vec![0u8; cap]
                    } else {
                        Vec::with_capacity(cap)
                    }
                },
                |mut reused_buf| {
                    self.reused.fetch_add(1, Ordering::Relaxed);
                    if reused_buf.capacity() < min_cap {
                        reused_buf.reserve(min_cap - reused_buf.len());
                    }
                    if ready && reused_buf.len() < reused_buf.capacity() {
                        reused_buf.resize(reused_buf.capacity(), 0);
                    }
                    reused_buf
                },
            );
        if !ready {
            buf.clear();
        }
        let tracked = buf.capacity();
        self.in_use.fetch_add(1, Ordering::Relaxed);
        let now_bytes = self
            .in_use_bytes
            .fetch_add(tracked, Ordering::Relaxed)
            .saturating_add(tracked);
        self.peak_in_use_bytes
            .fetch_max(now_bytes, Ordering::Relaxed);
        (buf, tracked)
    }

    /// Return a buffer to the pool, dropping it if the pool is full or the buffer grew beyond
    /// `max_retain_cap`.
    pub fn recycle(&self, buf: Vec<u8>, tracked_cap: usize) {
        self.in_use.fetch_sub(1, Ordering::Relaxed);
        self.in_use_bytes.fetch_sub(tracked_cap, Ordering::Relaxed);
        if buf.capacity() == 0 || buf.capacity() > self.max_retain_cap {
            return;
        }
        if let Ok(mut guard) = self.free.lock()
            && guard.len() < self.max_buffers
        {
            guard.push(buf);
        }
    }

    /// Return a point-in-time snapshot of pool allocations, reuses, and peak bytes in use.
    pub fn stats(&self) -> BufferPoolStats {
        let pooled = self.free.lock().map_or(0, |g| g.len());
        BufferPoolStats {
            allocated: self.allocated.load(Ordering::Relaxed),
            reused: self.reused.load(Ordering::Relaxed),
            pooled,
            in_use: self.in_use.load(Ordering::Relaxed),
            in_use_bytes: self.in_use_bytes.load(Ordering::Relaxed),
            peak_in_use_bytes: self.peak_in_use_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Zero-copy `Bytes::from_owner` backing wrapper that recycles an output buffer when the last
/// `Bytes` handle is dropped after HTTP delivery completes.
struct PooledOutputBytes {
    buf: Vec<u8>,
    start: usize,
    end: usize,
    tracked_cap: usize,
    pool: Arc<BufferPool>,
}

impl AsRef<[u8]> for PooledOutputBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buf[self.start..self.end]
    }
}

impl Drop for PooledOutputBytes {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        self.pool.recycle(buf, self.tracked_cap);
    }
}

/// Fixed-capacity output buffer pool shared across direct-path sources.
#[derive(Debug)]
pub struct DirectBufferPools {
    pub output_pool: Arc<BufferPool>,
}

impl Default for DirectBufferPools {
    fn default() -> Self {
        let max_bufs = if crate::doctor::memory_limit().is_some_and(|m| m < 512 * 1024 * 1024) {
            DEFAULT_OUT_POOL_MAX_BUFS
        } else {
            ARCHIVE_OUT_POOL_MAX_BUFS
        };
        Self {
            output_pool: Arc::new(BufferPool::new(
                max_bufs,
                DEFAULT_OUT_POOL_BUF_BYTES,
                DEFAULT_OUT_POOL_MAX_RETAIN,
            )),
        }
    }
}

/// Result of evaluating whether a [`HallowConfig`] is eligible for the direct log path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectPathDecision {
    /// Every enabled log feature is supported by the direct path.
    Active,
    /// One or more settings require the standard OTLP / shard / tape path.
    Fallback(&'static str),
}

impl DirectPathDecision {
    /// Returns `true` when the direct path is active.
    #[inline]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Short machine-readable reason tag for logs and diagnostics.
    #[inline]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Active => "eligible",
            Self::Fallback(reason) => reason,
        }
    }
}

/// Whether the direct path can write logs in the form that `d` gets (Webhook JSON, Sumo Logic
/// NDJSON, `ClickHouse` `JSONEachRow` or `RowBinary`, Splunk HEC, OTLP, Datadog Logs,
/// Elasticsearch bulk, `OpenSearch`, or Grafana Loki).
pub fn is_supported_direct_destination(d: &DestinationConfig) -> bool {
    d.failover_to.trim().is_empty() && direct_format(d).is_some()
}

/// Evaluate at startup or live reload whether the direct log path can handle `cfg` without
/// changing output or bypassing any enabled feature.
pub fn evaluate_direct_path_eligibility(cfg: &HallowConfig) -> DirectPathDecision {
    if !cfg.logs.direct_path {
        return DirectPathDecision::Fallback("disabled_by_config");
    }
    if cfg.pipelines.enabled && !cfg.pipelines.routes.is_empty() && cfg.pipelines.keeps_state() {
        return DirectPathDecision::Fallback("pipeline_keeps_state");
    }
    if cfg.only_new_from().is_some()
        && !cfg.logs.always_send.is_empty()
        && !AlwaysSendFilters::is_direct_eligible(&cfg.logs.always_send)
    {
        return DirectPathDecision::Fallback("always_send_filter");
    }
    // (`[hot_export]` and the archive get all logs, whatever the destinations are)
    let without_destinations = |reason| {
        if cfg.hot_export.enabled || cfg.cold_tap.enabled {
            DirectPathDecision::Active
        } else {
            DirectPathDecision::Fallback(reason)
        }
    };
    if !cfg.destinations.enabled {
        return without_destinations("destinations_disabled");
    }

    let enabled_dests: Vec<&DestinationConfig> = cfg
        .destinations
        .destinations
        .iter()
        .filter(|d| d.enabled)
        .collect();
    if enabled_dests.is_empty() {
        return without_destinations("no_enabled_destinations");
    }

    let mut supported_log_targets = 0usize;
    let mut unsupported_log_targets = 0usize;
    if cfg.destinations.routes.is_empty() {
        for d in &enabled_dests {
            if !d.accepts_signal(DestSignal::Logs) {
                continue;
            }
            if is_supported_direct_destination(d) {
                supported_log_targets += 1;
            } else {
                unsupported_log_targets += 1;
            }
        }
    } else {
        for route in &cfg.destinations.routes {
            let sig = route.match_signal.trim().to_ascii_lowercase();
            if !sig.is_empty() && sig != "*" && sig != "logs" {
                continue;
            }
            let mode = route.pool_mode.trim().to_ascii_lowercase();
            if mode == "failover" && route.targets.len() > 1 {
                return DirectPathDecision::Fallback("route_failover_pool");
            }
            for target_name in &route.targets {
                let Some(dest) = enabled_dests
                    .iter()
                    .copied()
                    .find(|d| d.name.trim() == target_name.trim())
                else {
                    continue; // switched off
                };
                if !dest.accepts_signal(DestSignal::Logs) {
                    continue;
                }
                if is_supported_direct_destination(dest) {
                    supported_log_targets += 1;
                } else {
                    unsupported_log_targets += 1;
                }
            }
        }
    }

    if supported_log_targets > 0 {
        DirectPathDecision::Active
    } else if unsupported_log_targets > 0 {
        DirectPathDecision::Fallback("unsupported_destination")
    } else {
        without_destinations("no_log_destinations")
    }
}

// ============================================================================
// Direct Destination Format & Routing Plan
// ============================================================================

/// Supported direct-path HTTP log encoding formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectDestFormat {
    WebhookJson,
    SumoLogic,
    ClickhouseJsonEachRow,
    ClickhouseRowBinary,
    SplunkHec,
    OtlpHttp,
    DatadogLogs,
    ElasticBulk,
    Opensearch,
    Loki,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IndexMode {
    Static,
    ServiceOnly,
    WithTime,
    WithFields,
}

#[derive(Debug, Clone)]
struct DirectDocConfig {
    kind: DestinationKind,
    fields_name: String,
    is_flat: bool,
    is_own: bool,
    /// Plain syslog rows (or logs without extra fields) can skip `Members` construction.
    fast_ok: bool,
    bulk_index: String,
    /// Pre-encoded `"<index>"}}\n` for static Elasticsearch/`OpenSearch` bulk action lines.
    static_index_tail: Vec<u8>,
    index_mode: IndexMode,
    /// Shared live flag learned from Elasticsearch/`OpenSearch` data-stream responses.
    is_data_stream: Learned,
    /// Elasticsearch `logs-*-*` data stream template when `is_own` (`attributes_field = "."`).
    stream_template: Option<String>,
}

#[derive(Debug, Clone)]
struct DirectLokiConfig {
    labels: Vec<(String, String)>,
    labels_need_time: bool,
    labels_need_fields: bool,
    sends_json: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectDestTarget {
    pub(crate) dest_idx: usize,
    pub(crate) format: DirectDestFormat,
    pub(crate) static_uri: String,
    pub(crate) index: String,
    pub(crate) index_has_template: bool,
    source: Option<String>,
    sourcetype: Option<String>,
    pub(crate) compression: String,
    pub(crate) max_rows: usize,
    pub(crate) max_bytes: usize,
    pub(crate) vendor_cap_bytes: Option<usize>,
    fields: FieldsForm,
    /// The next batches wait and are sent together, see [`DestinationRouter::busy_flag`].
    is_busy: Arc<AtomicBool>,
    /// Unsupported destination on a mixed route: send uncompressed OTLP to the normal worker.
    send_as_otlp: bool,
    doc: Option<DirectDocConfig>,
    loki: Option<DirectLokiConfig>,
}

fn has_custom_shape(cfg: &DestinationConfig) -> bool {
    !cfg.names.is_empty()
        || !cfg.resource_field.trim().is_empty()
        || !matches!(cfg.time_format.trim(), "" | "iso")
}

/// Whether `template` references any field other than service, severity, or time.
fn template_needs_fields(template: &str) -> bool {
    names_in(template).any(|name| !is_service_or_severity(name) && time_form(name).is_none())
}

/// The form in which logs can go straight to `cfg`. The rest is written from OTLP, which has all
/// fields of a log at hand.
fn direct_format(cfg: &DestinationConfig) -> Option<DirectDestFormat> {
    let is_simple = |template: &str| !needs_more_than_service(template);
    let format = match cfg.kind {
        DestinationKind::Webhook if !cfg.has_own_rows() => DirectDestFormat::WebhookJson,
        DestinationKind::SumoLogic if !cfg.has_own_rows() => DirectDestFormat::SumoLogic,
        DestinationKind::SplunkHec
            if !cfg.has_own_rows()
                && is_simple(&cfg.index)
                && is_simple(cfg.source.as_deref().unwrap_or_default())
                && is_simple(cfg.sourcetype.as_deref().unwrap_or_default()) =>
        {
            DirectDestFormat::SplunkHec
        }
        DestinationKind::OtlpHttp | DestinationKind::Databricks => DirectDestFormat::OtlpHttp,
        // (one insert is for one table)
        DestinationKind::Clickhouse
            if !cfg.has_own_rows()
                && (cfg.endpoint.contains("query=")
                    || !crate::expr::has_template_vars(&cfg.table)) =>
        {
            let format = cfg.format.trim();
            if format.is_empty() || format.eq_ignore_ascii_case("json_each_row") {
                DirectDestFormat::ClickhouseJsonEachRow
            } else if format.eq_ignore_ascii_case("row_binary") {
                DirectDestFormat::ClickhouseRowBinary
            } else {
                return None;
            }
        }
        DestinationKind::DatadogLogs if !has_custom_shape(cfg) => DirectDestFormat::DatadogLogs,
        DestinationKind::ElasticBulk if !has_custom_shape(cfg) => DirectDestFormat::ElasticBulk,
        DestinationKind::Opensearch if !has_custom_shape(cfg) => DirectDestFormat::Opensearch,
        DestinationKind::Loki if !has_custom_shape(cfg) => DirectDestFormat::Loki,
        _ => return None,
    };
    Some(format)
}

impl DirectDestTarget {
    #[allow(clippy::too_many_lines)]
    fn from_config(dest_idx: usize, cfg: &DestinationConfig) -> Option<Self> {
        let format = direct_format(cfg)?;
        let limits = cfg.effective_batch_limits();
        let compression = cfg.effective_compression().to_owned();
        let compressed =
            compression.eq_ignore_ascii_case("gzip") || compression.eq_ignore_ascii_case("zstd");
        let vendor_cap = cfg.kind.vendor_payload_cap();
        let vendor_cap_bytes = vendor_cap.map(|cap| {
            let base = cap.max_uncompressed_bytes.min(cap.max_wire_bytes);
            if compressed {
                base.saturating_sub(COMPRESSION_HEADROOM_BYTES)
            } else {
                base
            }
        });
        let vendor_max_rows = vendor_cap
            .and_then(|cap| cap.max_records)
            .unwrap_or(usize::MAX);
        // Several batches fill a request for a slow destination. (a batch is full when it has this
        // size, so each leaves room for its last log)
        let request_bytes =
            vendor_cap_bytes.map_or(limits.max_bytes, |cap| limits.max_bytes.min(cap));
        let parts = request_bytes.div_ceil(MAX_DIRECT_BATCH_BYTES).max(1);
        let max_bytes = (request_bytes / parts / 32 * 31).max(4096);
        let max_rows = if cfg.batch_max_rows == 0 {
            vendor_max_rows
        } else {
            limits.max_rows.min(vendor_max_rows)
        };

        let endpoint_base = cfg.endpoint.trim_end_matches('/').to_owned();
        let database = if cfg.database.trim().is_empty() {
            "default".to_owned()
        } else {
            cfg.database.trim().to_owned()
        };
        let raw_table = if cfg.table.trim().is_empty() {
            "hallow_logs".to_owned()
        } else {
            cfg.table.trim().to_owned()
        };
        let endpoint_has_query = endpoint_base.contains("query=");
        let static_uri = match format {
            DirectDestFormat::WebhookJson | DirectDestFormat::SumoLogic => cfg.endpoint.clone(),
            DirectDestFormat::OtlpHttp => append_path_if_missing(&cfg.endpoint, "/v1/logs"),
            DirectDestFormat::SplunkHec => {
                append_path_if_missing(&cfg.endpoint, "/services/collector/event")
            }
            DirectDestFormat::ClickhouseJsonEachRow | DirectDestFormat::ClickhouseRowBinary => {
                if endpoint_has_query {
                    endpoint_base.clone()
                } else {
                    let format = clickhouse_format_name(format);
                    let fields = cfg.fields_name();
                    clickhouse_insert_uri(&endpoint_base, &database, &raw_table, fields, format)
                }
            }
            DirectDestFormat::DatadogLogs => append_path_if_missing(&cfg.endpoint, "/api/v2/logs"),
            DirectDestFormat::ElasticBulk | DirectDestFormat::Opensearch => {
                append_path_if_missing(&cfg.endpoint, "/_bulk")
            }
            DirectDestFormat::Loki => append_path_if_missing(&cfg.endpoint, "/loki/api/v1/push"),
        };
        let index = cfg.index.trim().to_owned();
        let index_has_template =
            format == DirectDestFormat::SplunkHec && crate::expr::has_template_vars(&index);
        let fields_name = cfg.fields_name().to_owned();
        let loki = (format == DirectDestFormat::Loki).then(|| {
            let labels: Vec<(String, String)> = cfg
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let labels_need_time = labels.iter().any(|(_, v)| has_time(v));
            let labels_need_fields = labels.iter().any(|(_, v)| template_needs_fields(v));
            DirectLokiConfig {
                labels,
                labels_need_time,
                labels_need_fields,
                sends_json: cfg.sends_json(),
            }
        });
        let needs_doc = matches!(
            format,
            DirectDestFormat::DatadogLogs
                | DirectDestFormat::ElasticBulk
                | DirectDestFormat::Opensearch
        ) || loki.as_ref().is_some_and(|l| l.sends_json);
        let doc = needs_doc.then(|| {
            let is_flat = fields_name == NEXT_TO_TEXT;
            let is_own = is_flat && cfg.attributes_field.is_some();
            let bulk_index = if index.is_empty() {
                "hallow-logs".to_owned()
            } else {
                index.clone()
            };
            let index_mode = if !crate::expr::has_template_vars(&bulk_index) {
                IndexMode::Static
            } else if template_needs_fields(&bulk_index) {
                IndexMode::WithFields
            } else if has_time(&bulk_index) {
                IndexMode::WithTime
            } else {
                IndexMode::ServiceOnly
            };
            let mut static_index_tail = Vec::new();
            if index_mode == IndexMode::Static {
                push_json_bytes_lossy(&mut static_index_tail, bulk_index.as_bytes());
                static_index_tail.extend_from_slice(b"}}\n");
            }
            let fast_ok = match cfg.kind {
                DestinationKind::DatadogLogs => {
                    !is_own && !matches!(fields_name.as_str(), "ddsource" | "hostname")
                }
                DestinationKind::ElasticBulk => {
                    !is_own
                        && !is_flat
                        && !matches!(fields_name.as_str(), "service" | "log" | "log.level")
                }
                DestinationKind::Opensearch => {
                    !is_own
                        && !is_flat
                        && !matches!(
                            fields_name.as_str(),
                            "service" | "severity" | "severity_number"
                        )
                }
                _ => false,
            };
            let stream_template =
                (is_own && cfg.kind == DestinationKind::ElasticBulk && index.starts_with("logs-"))
                    .then(|| index.clone());
            DirectDocConfig {
                kind: cfg.kind,
                fields_name: fields_name.clone(),
                is_flat,
                is_own,
                fast_ok,
                bulk_index,
                static_index_tail,
                index_mode,
                is_data_stream: cfg.is_data_stream.clone(),
                stream_template,
            }
        });

        Some(Self {
            dest_idx,
            format,
            static_uri,
            index,
            index_has_template,
            source: cfg.source.clone(),
            sourcetype: cfg.sourcetype.clone(),
            compression,
            max_rows,
            max_bytes,
            vendor_cap_bytes,
            fields: FieldsForm::of(cfg),
            is_busy: Arc::default(),
            send_as_otlp: false,
            doc,
            loki,
        })
    }

    /// Target for an unsupported log destination on a mixed route: encodes uncompressed OTLP
    /// protobuf and hands it to `DestinationRouter::send_logs_to` (the normal destination path).
    fn normal_path(dest_idx: usize, cfg: &DestinationConfig) -> Self {
        let limits = cfg.effective_batch_limits();
        let max_rows = limits.max_rows.clamp(1, 2_048);
        let max_bytes = limits.max_bytes.clamp(4096, MAX_DIRECT_BATCH_BYTES);
        let none = String::new;
        Self {
            dest_idx,
            format: DirectDestFormat::OtlpHttp,
            static_uri: none(),
            index: none(),
            index_has_template: false,
            source: None,
            sourcetype: None,
            compression: none(),
            max_rows,
            max_bytes,
            vendor_cap_bytes: None,
            fields: FieldsForm::Otlp,
            is_busy: Arc::default(),
            send_as_otlp: true,
            doc: None,
            loki: None,
        }
    }

    /// What the archive gets, as if it were destination `dest_idx`.
    fn archive(dest_idx: usize) -> Self {
        Self::exporter(dest_idx, usize::MAX)
    }

    /// What `[hot_export]` gets, as if it were destination `dest_idx`.
    fn exporter(dest_idx: usize, batch_max_records: usize) -> Self {
        let none = String::new;
        Self {
            dest_idx,
            format: DirectDestFormat::OtlpHttp,
            static_uri: none(),
            index: none(),
            index_has_template: false,
            source: None,
            sourcetype: None,
            compression: none(),
            max_rows: batch_max_records.max(1),
            max_bytes: MAX_DIRECT_BATCH_BYTES,
            vendor_cap_bytes: None,
            fields: FieldsForm::Otlp,
            is_busy: Arc::default(),
            send_as_otlp: false,
            doc: None,
            loki: None,
        }
    }

    fn wants_fields(&self) -> bool {
        self.fields.is_on()
            || self.doc.is_some()
            || self.loki.as_ref().is_some_and(|l| l.labels_need_fields)
    }

    #[inline]
    fn direct_form_mode(&self) -> DirectFormMode {
        match &self.fields {
            FieldsForm::None | FieldsForm::Binary | FieldsForm::Otlp => DirectFormMode::None,
            FieldsForm::Json(_) => DirectFormMode::Json,
            FieldsForm::Splunk { skip } => DirectFormMode::Splunk {
                skip_source: skip.contains(&SPLUNK_SOURCE),
                skip_sourcetype: skip.contains(&SPLUNK_SOURCETYPE),
            },
            FieldsForm::SplunkHost => DirectFormMode::SplunkHost,
        }
    }
}

fn clickhouse_format_name(format: DirectDestFormat) -> &'static str {
    if format == DirectDestFormat::ClickhouseRowBinary {
        "RowBinary"
    } else {
        "JSONEachRow"
    }
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
struct DirectRoute {
    match_service: String,
    /// The outputs of the pipelines that it takes, one bit for each. `None` takes all logs.
    outputs: Option<u64>,
    targets: Vec<usize>,
    weighted_ring: Vec<usize>,
    is_weighted: bool,
    only_new: bool,
    final_route: bool,
    own: bool,
    cursor: AtomicUsize,
}

impl DirectRoute {
    /// The route of the settings, without targets.
    fn new(
        route: &crate::destinations::DestinationRouteConfig,
        pipelines: &PipelineEngine,
    ) -> Self {
        Self {
            match_service: route.match_service.trim().to_owned(),
            outputs: (!takes_all(&route.match_output))
                .then(|| pipelines.outputs_like(route.match_output.trim())),
            targets: Vec::new(),
            weighted_ring: Vec::new(),
            is_weighted: route.pool_mode.trim().eq_ignore_ascii_case("weighted"),
            only_new: route.only_new,
            final_route: route.final_route,
            own: route.own,
            cursor: AtomicUsize::new(0),
        }
    }

    fn add(&mut self, target: usize, weight: u32) {
        self.targets.push(target);
        for _ in 0..weight.clamp(1, 100) {
            self.weighted_ring.push(target);
        }
    }
}

/// The targets of a log.
#[derive(Debug, Clone, Default)]
struct Places {
    all: Vec<usize>,
    /// Those that get it also when it is like others before it.
    always: Vec<usize>,
}

impl Places {
    /// Whether it matters if the log is new.
    #[inline]
    const fn ask_for_new(&self) -> bool {
        self.all.len() > self.always.len()
    }
}

/// Precompiled direct-path routing table and per-destination encoder descriptors.
#[derive(Debug)]
pub struct DirectRoutingPlan {
    targets: Vec<Option<DirectDestTarget>>,
    routes: Vec<DirectRoute>,
    static_places: Places,
    is_per_batch_static: bool,
    /// Without routes every destination gets all logs.
    has_routes: bool,
    /// The target for `[hot_export]`, which comes after those of the router and gets all logs.
    exporter: Option<usize>,
    /// The target for the archive, which gets all logs before the pipelines and folding.
    archive: Option<usize>,
}

impl DirectRoutingPlan {
    fn compile(
        cfg: &HallowConfig,
        router: &DestinationRouter,
        taps: &LogTaps,
        pipelines: &PipelineEngine,
    ) -> Option<Self> {
        let dest_count = router.dest_count();
        let mut targets = Vec::with_capacity(dest_count + 2);
        let mut has_direct_dest = false;
        for idx in 0..dest_count {
            let dcfg = router.dest_config(idx)?;
            if dcfg.accepts_signal(DestSignal::Logs) {
                let target = if is_supported_direct_destination(dcfg) {
                    DirectDestTarget::from_config(idx, dcfg).map(|target| {
                        has_direct_dest = true;
                        DirectDestTarget {
                            is_busy: router.busy_flag(idx),
                            ..target
                        }
                    })
                } else {
                    Some(DirectDestTarget::normal_path(idx, dcfg))
                };
                targets.push(target);
            } else {
                targets.push(None);
            }
        }

        let exporter = taps.exporter.is_some().then_some(dest_count);
        if exporter.is_some() {
            let batch_max = cfg.logs.batch_max_records;
            targets.push(Some(DirectDestTarget::exporter(dest_count, batch_max)));
        }
        let every_target: Vec<usize> = (0..targets.len())
            .filter(|&idx| targets[idx].is_some())
            .collect();
        let archive = taps.archive.is_some().then_some(targets.len());
        targets.extend(archive.map(|idx| Some(DirectDestTarget::archive(idx))));

        let has_routes = !cfg.destinations.routes.is_empty();
        if !has_routes || dest_count == 0 {
            if !has_direct_dest && exporter.is_none() && archive.is_none() {
                return None;
            }
            return Some(Self {
                targets,
                routes: Vec::new(),
                static_places: Places {
                    all: every_target.clone(),
                    always: every_target,
                },
                is_per_batch_static: true,
                has_routes: false,
                exporter,
                archive,
            });
        }

        let mut compiled_routes = Vec::new();
        let mut has_routed_direct = false;
        for r in &cfg.destinations.routes {
            let sig = r.match_signal.trim().to_ascii_lowercase();
            if !sig.is_empty() && sig != "*" && sig != "logs" {
                continue;
            }
            let mut route = DirectRoute::new(r, pipelines);
            for idx in r.targets.iter().filter_map(|name| router.dest_index(name)) {
                if let Some(target) = targets[idx].as_ref() {
                    has_routed_direct |= !target.send_as_otlp;
                    let weight = router.dest_config(idx).map_or(1, |d| d.weight);
                    route.add(idx, weight);
                }
            }
            compiled_routes.push(route);
        }
        if !has_routed_direct && exporter.is_none() && archive.is_none() {
            return None;
        }

        let is_per_batch_static = compiled_routes
            .iter()
            .all(|r| takes_all(&r.match_service) && r.outputs.is_none() && !r.is_weighted);
        let mut plan = Self {
            targets,
            routes: compiled_routes,
            static_places: Places::default(),
            is_per_batch_static,
            has_routes: true,
            exporter,
            archive,
        };
        if is_per_batch_static {
            let mut places = Places::default();
            plan.find_places("", 0, &mut places);
            plan.static_places = places;
        }
        Some(plan)
    }

    #[inline]
    pub(crate) fn dest_count(&self) -> usize {
        self.targets.len()
    }

    #[inline]
    pub(crate) fn target(&self, idx: usize) -> Option<&DirectDestTarget> {
        self.targets.get(idx).and_then(Option::as_ref)
    }

    fn asks_for_new(&self) -> bool {
        self.routes.iter().any(|r| r.only_new)
    }

    /// Where a log of `service` goes that rules sent to `outputs`.
    fn find_places(&self, service: &str, outputs: u64, places: &mut Places) {
        places.all.clear();
        places.always.clear();
        let mut lists = RouteLists::default();
        for route in &self.routes {
            let matches = name_matches(&route.match_service, service)
                && route.outputs.is_none_or(|takes| takes & outputs != 0);
            if !lists.takes(route.own, matches, route.final_route) {
                continue;
            }
            if route.is_weighted {
                if !route.weighted_ring.is_empty() {
                    let slot =
                        route.cursor.fetch_add(1, Ordering::Relaxed) % route.weighted_ring.len();
                    add_new(places, route.only_new, &route.weighted_ring[slot..=slot]);
                }
            } else {
                add_new(places, route.only_new, &route.targets);
            }
        }
        places.all.extend(self.exporter);
        places.always.extend(self.exporter);
    }
}

/// Add the `targets` that are not there yet. A log goes to a destination once, however many routes
/// lead there.
#[inline]
fn add_new(places: &mut Places, only_new: bool, targets: &[usize]) {
    for target in targets {
        for out in [&mut places.all, &mut places.always]
            .into_iter()
            .take(2 - usize::from(only_new))
        {
            if !out.contains(target) {
                out.push(*target);
            }
        }
    }
}

/// What gets all logs, whatever the routes are.
#[derive(Debug, Clone, Default)]
pub struct LogTaps {
    /// `[hot_export]`
    pub exporter: Option<LogExporter>,
    /// `[cold_tap]`
    pub archive: Option<LogArchive>,
    /// The people who watch.
    pub live: Option<Arc<LiveCaptureHub>>,
}

/// Immutable snapshot of direct-path runtime state swapped atomically on startup and live reload.
#[derive(Debug)]
pub struct DirectLogState {
    pub decision: DirectPathDecision,
    pub pii: Arc<PiiFirewall>,
    pub destinations: Arc<DestinationRouter>,
    pub plan: Option<DirectRoutingPlan>,
    taps: LogTaps,
    pipelines: Option<LogPipelines>,
    /// Decided once per state: engine has only log types (no other rules, no `replace_body`,
    /// no `only_new`, no hot exporter) and every active target writes JSON, NDJSON or Splunk HEC
    /// with directly writable fields.
    direct_types_eligible: bool,
    patterns: Arc<Patterns>,
    /// Logs with at least this severity are always new. 0 = none are.
    always_new_from: u8,
    /// Idle sessions reused across HTTP requests and connections for this state.
    #[allow(clippy::vec_box)]
    sessions: Mutex<Vec<Box<DirectBatchSession>>>,
}

/// The pipelines, and what running them takes.
#[derive(Debug)]
struct LogPipelines {
    engine: Arc<PipelineEngine>,
    lookups: Arc<LookupRegistry>,
    /// Sessions only have one of these while they have logs. (They are too large to move for each
    /// log.)
    #[allow(clippy::vec_box)]
    idle: Mutex<Vec<Box<PipelineRun>>>,
    /// The fields of a syslog header do not have to be on the tape.
    leaves_syslog: bool,
}

#[derive(Debug)]
struct PipelineRun {
    tape: EventTape,
    vm: PipelineVmState,
    clock_ms: u64,
    /// The last attributes that did not have to be on the tape.
    left_alone: Vec<u8>,
}

impl PipelineRun {
    /// Put a log on the tape, without what is `left`. Returns its place there and its text.
    #[allow(clippy::too_many_arguments)]
    fn load(
        &mut self,
        engine: &PipelineEngine,
        uses: &Uses,
        rec: &DirectLogRecord<'_>,
        body: &[u8],
        fields: &LogFields<'_>,
        left: bool,
        masking: (&PiiFirewall, &mut PiiCache),
    ) -> (usize, Option<ByteRange>) {
        let tape = &mut self.tape;
        tape.clear();
        let event = tape.push_event(
            EventKind::Log,
            rec.timestamp_ns,
            rec.severity_number,
            rec.service_name,
            if uses.reads_body() { body } else { b"" },
        );
        if engine.reads_source() {
            tape.set_source(event, full_source_of(fields.scope));
        }
        let mut whole = None;
        if let Some(event) = tape.event_mut(event) {
            event.masks_body_late = uses.can_mask_body_late();
            whole = Some(event.body);
        }
        if !left {
            for (name, text) in fields.list {
                let _ = tape.set_str(event, name, text);
            }
            if let Some(header) = fields.syslog {
                header.for_each(|name, value| {
                    let _ = tape.set_str(event, name, &value.text());
                });
            }
            if !fields.record.is_empty() {
                load_otlp_log_attrs_into_tape(fields.record, tape, event, Some(masking));
            }
        }
        tape.set_off_tape(body.len() + rec.severity_text.len() + fields.text_len());
        (event, whole)
    }

    /// Whether the `fields` of a log can go past the pipelines: no step uses them, and they come out
    /// as on the tape.
    fn can_leave(&mut self, pipelines: &LogPipelines, uses: &Uses, fields: &LogFields<'_>) -> bool {
        if fields.list.is_empty() {
            let any_field = uses.all_fields();
            if fields.record.is_empty() {
                return fields.syslog.is_none() || (pipelines.leaves_syslog && !any_field);
            }
            if fields.syslog.is_none() && !any_field && self.left_alone == fields.record {
                return true;
            }
        }
        let mut names: [&[u8]; 32] = [&[]; 32];
        let (mut count, mut fits) = (0, true);
        fields.for_each_of_source(|name, value| {
            fits = fits
                && count < names.len()
                && name.len() <= MAX_KEY_BYTES
                && !names[..count].iter().any(|other| same_name(other, name))
                && value.is_simple()
                && uses.leaves_alone(name);
            if fits {
                names[count] = name;
                count += 1;
            }
        });
        if fits && fields.list.is_empty() && fields.syslog.is_none() {
            self.left_alone.clear();
            if fields.record.len() <= KeptFields::MAX_BYTES {
                self.left_alone.extend_from_slice(fields.record);
            }
        }
        fits
    }
}

impl LogPipelines {
    const MAX_IDLE: usize = 64;

    #[allow(clippy::vec_box)]
    fn idle(&self) -> MutexGuard<'_, Vec<Box<PipelineRun>>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn start(&self, pii: &PiiFirewall) -> Box<PipelineRun> {
        let idle = self.idle().pop();
        let mut run = idle.unwrap_or_else(|| {
            Box::new(PipelineRun {
                tape: EventTape::with_capacity(16 * 1024, 128, 4),
                vm: PipelineVmState::new(&self.engine, Some(pii)),
                clock_ms: 0,
                left_alone: Vec::new(),
            })
        });
        run.clock_ms = unix_now_ns() / 1_000_000;
        run
    }

    fn finish(&self, mut run: Box<PipelineRun>, pii: &PiiFirewall) {
        self.engine.flush_tally(&mut run.vm, Some(pii));
        let mut idle = self.idle();
        if idle.len() < Self::MAX_IDLE {
            idle.push(run);
        }
    }
}

impl DirectLogState {
    /// Build a live direct-path snapshot from a validated configuration, compiled PII firewall,
    /// live destination router, and what else gets logs.
    pub fn build(
        cfg: &HallowConfig,
        pii: Arc<PiiFirewall>,
        pipelines: Arc<PipelineEngine>,
        lookups: Arc<LookupRegistry>,
        destinations: Arc<DestinationRouter>,
        taps: LogTaps,
        patterns: &Arc<Patterns>,
    ) -> Self {
        let decision = evaluate_direct_path_eligibility(cfg);
        let eligible = !matches!(decision, DirectPathDecision::Fallback(_));
        let plan = eligible
            .then(|| DirectRoutingPlan::compile(cfg, &destinations, &taps, &pipelines))
            .flatten();
        let effective_decision = if eligible && plan.is_none() {
            DirectPathDecision::Fallback("no_active_log_plan")
        } else {
            decision
        };
        let pipelines = pipelines.is_enabled().then(|| LogPipelines {
            leaves_syslog: SyslogHeader::names()
                .iter()
                .all(|name| pipelines.uses(false).leaves_alone(name)),
            engine: pipelines,
            lookups,
            idle: Mutex::default(),
        });
        let direct_types_eligible =
            compute_direct_types_eligible(plan.as_ref(), pipelines.as_ref());
        Self {
            decision: effective_decision,
            pii,
            destinations,
            plan,
            taps,
            pipelines,
            direct_types_eligible,
            patterns: Arc::clone(patterns),
            always_new_from: cfg.logs.always_send_severity,
            sessions: Mutex::default(),
        }
    }

    const MAX_IDLE_SESSIONS: usize = 64;

    /// Take a reusable session for this state, or build a new one.
    fn take_session(&self, output_pool: Option<Arc<BufferPool>>) -> Box<DirectBatchSession> {
        let idle = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        if let Some(mut session) = idle {
            session.set_output_pool(output_pool);
            return session;
        }
        Box::new(DirectBatchSession::new_with_pool(self, output_pool))
    }

    /// Return a session to the idle pool for the next request or connection.
    pub(crate) fn return_session(&self, mut session: Box<DirectBatchSession>) {
        if let (Some(run), Some(pipelines)) = (session.run.take(), &self.pipelines) {
            pipelines.finish(run, &self.pii);
        }
        session.reset_for_reuse();
        let mut idle = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if idle.len() < Self::MAX_IDLE_SESSIONS {
            idle.push(session);
        }
    }

    /// Whether something takes logs that are not masked yet.
    pub(crate) const fn takes_unmasked(&self) -> bool {
        self.pipelines.is_some() || self.archives_raw()
    }

    const fn archives_raw(&self) -> bool {
        matches!(&self.taps.archive, Some(archive) if archive.is_raw())
    }

    /// Returns `true` when the direct path is active and has a compiled routing plan.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.decision.is_active() && self.plan.is_some()
    }

    /// Whether more than the time, severity, service and text of a log is of use.
    pub(crate) fn wants_fields(&self) -> bool {
        self.pipelines.is_some()
            || (self
                .plan
                .as_ref()
                .is_some_and(DirectRoutingPlan::asks_for_new)
                && self.patterns.always_send_reads_fields())
            || self.plan.as_ref().is_some_and(|plan| {
                let mut targets = plan.targets.iter().flatten();
                targets.any(DirectDestTarget::wants_fields)
            })
    }

    /// Whether `dest_idx` is an unsupported destination fed uncompressed OTLP on a mixed route.
    fn is_normal_path(&self, dest_idx: usize) -> bool {
        self.plan
            .as_ref()
            .and_then(|plan| plan.target(dest_idx))
            .is_some_and(|target| target.send_as_otlp)
    }

    /// The exporter, if `batch` is for it.
    fn exporter_for(&self, batch: &ReadyDirectBatch) -> Option<&LogExporter> {
        let is_for_it = self.plan.as_ref()?.exporter == Some(batch.dest_idx);
        self.taps.exporter.as_ref().filter(|_| is_for_it)
    }

    /// The archive, if `batch` is for it.
    fn archive_for(&self, batch: &ReadyDirectBatch) -> Option<&LogArchive> {
        let is_for_it = self.plan.as_ref()?.archive == Some(batch.dest_idx);
        self.taps.archive.as_ref().filter(|_| is_for_it)
    }

    /// Put the batches for the archive first, so that no slow destination keeps them from the disk.
    pub(crate) fn sort_batches(&self, ready: &mut [ReadyDirectBatch]) {
        if self.taps.archive.is_some() {
            ready.sort_by_key(|batch| self.archive_for(batch).is_none());
        }
    }

    /// Send `batch` at once if its destination allows it, see
    /// [`DestinationRouter::send_at_once`].
    #[cfg(all(feature = "own-net", target_os = "linux"))]
    pub(crate) fn send_at_once(
        &self,
        batch: ReadyDirectBatch,
    ) -> Result<impl Future<Output = ()> + Send + 'static, Box<ReadyDirectBatch>> {
        if self.exporter_for(&batch).is_some()
            || self.archive_for(&batch).is_some()
            || self.is_normal_path(batch.dest_idx)
        {
            return Err(Box::new(batch));
        }
        let (dest_idx, batch_uid) = (batch.dest_idx, batch.batch_uid);
        let sent = self
            .destinations
            .send_at_once(dest_idx, batch.batch, batch_uid);
        sent.map_err(|batch| {
            Box::new(ReadyDirectBatch {
                dest_idx,
                batch: *batch,
                batch_uid,
            })
        })
    }

    /// Hand `batch` to its destination as soon as that has room. Returns `false` if the sender
    /// should send it again: the disk did not take it safely, or Hallow stops.
    pub(crate) async fn deliver(&self, batch: ReadyDirectBatch) -> bool {
        let (count, to) = (batch.batch.event_count, batch.dest_idx);
        if let Some(exporter) = self.exporter_for(&batch) {
            exporter.send(batch.batch.body, count).await;
            return true;
        }
        if let Some(archive) = self.archive_for(&batch) {
            archive.send(batch.batch.body, count).await;
            return true;
        }
        let is_taken = if self.is_normal_path(to) {
            self.destinations.send_logs_to(to, &batch.batch.body).await
        } else {
            self.destinations
                .enqueue_preencoded_backpressured(to, batch.batch, batch.batch_uid)
                .await
        };
        is_taken || self.destinations.may_drop(to)
    }

    /// Keep a batch that was not handed over: in the WAL or dead letter store of its destination if
    /// it has one, and otherwise count it as dropped.
    pub(crate) async fn persist(&self, batch: ReadyDirectBatch) {
        if let Some(exporter) = self.exporter_for(&batch) {
            exporter.count_dropped();
        } else if let Some(archive) = self.archive_for(&batch) {
            let batch = batch.batch;
            archive.send_last(batch.body, batch.event_count).await;
        } else if self.is_normal_path(batch.dest_idx) {
            self.destinations
                .persist_logs(batch.dest_idx, batch.batch.body, batch.batch_uid)
                .await;
        } else {
            self.destinations
                .persist_preencoded(batch.dest_idx, batch.batch, batch.batch_uid)
                .await;
        }
    }

    /// The name of the path that logs take, for messages.
    pub(crate) const fn path_name(&self) -> &'static str {
        match self.decision {
            DirectPathDecision::Active => "direct",
            DirectPathDecision::Fallback(_) => "standard",
        }
    }
}

/// Shared handle passed to log sources so they can observe live reloads and metrics.
#[derive(Debug, Clone)]
pub struct DirectLogContext {
    pub state_rx: watch::Receiver<Arc<DirectLogState>>,
    pub runtime_metrics: Arc<RuntimeMetrics>,
    pub pools: Arc<DirectBufferPools>,
    /// Limits the bytes of accepted requests that are not with their destinations yet
    /// (`ingress.max_ingest_queue_bytes`), together with the standard path.
    pub ingest_budget: Arc<Semaphore>,
    pub max_ingest_bytes: usize,
    /// For sources under `[sources.more]`.
    pub scopes: Option<&'static NamedScopes>,
}

/// How long a request waits for its logs to reach their destinations before it is answered.
const MAX_REQUEST_WAIT: Duration = Duration::from_secs(1);

impl DirectLogContext {
    /// A session for the logs of this source.
    pub(crate) fn session(&self, state: &DirectLogState) -> Box<DirectBatchSession> {
        let mut session = state.take_session(Some(Arc::clone(&self.pools.output_pool)));
        session.scopes = self.scopes;
        session
    }

    fn waiting_bytes(&self) -> usize {
        self.max_ingest_bytes
            .saturating_sub(self.ingest_budget.available_permits())
    }

    /// Room for `bytes` more, unless too much is waiting already.
    fn room(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let cost = u32::try_from(bytes.clamp(1, self.max_ingest_bytes.max(1))).unwrap_or(u32::MAX);
        Arc::clone(&self.ingest_budget)
            .try_acquire_many_owned(cost)
            .ok()
    }

    fn count_request(&self, accepted: bool) {
        let requests = if accepted {
            &self.runtime_metrics.requests_accepted
        } else {
            &self.runtime_metrics.requests_rejected_backpressure
        };
        requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Encode a request and hand its batches to their destinations. That is a task of its own, so
    /// an accepted request arrives even when the client goes away. Waiting for it slows down
    /// clients that send faster than the destinations take, but only up to [`MAX_REQUEST_WAIT`]:
    /// a client that gives up would send everything again.
    ///
    /// Rows can be much larger than the logs they come from (each one names its service), so a
    /// request that grows too much is encoded in parts, each one after the last is delivered.
    async fn dispatch(
        &self,
        mut request: RequestLogs,
        state: &Arc<DirectLogState>,
    ) -> HecDirectOutcome {
        let size = request.body.len();
        let Some(mut room) = self.room(size) else {
            self.count_request(false);
            return HecDirectOutcome::Backpressure;
        };
        let mut session = self.session(state);
        session.refusable = true;
        session.expect(size);
        let mut ready = Vec::with_capacity(4);
        let Some((count, finished)) = request.encode_part(state, &mut session, &mut ready) else {
            state.return_session(session);
            return HecDirectOutcome::Invalid;
        };
        if request.broken {
            let errors = &self.runtime_metrics.wire_scan_errors;
            errors.fetch_add(1, Ordering::Relaxed);
        }
        let mut total = count;
        if !finished {
            // Nothing is sent yet, so a request with an error further on can still be refused.
            let Some(rest) = request.count_rest() else {
                state.return_session(session);
                return HecDirectOutcome::Invalid;
            };
            total += rest;
        }
        let encoded: usize = ready.iter().map(|item| item.batch.body.len()).sum();
        let more = encoded.min(self.max_ingest_bytes).saturating_sub(size);
        let more = (more > 0).then(|| self.room(more));
        let full = ready.iter().any(|item| {
            let bytes = item.batch.body.len();
            match state.archive_for(item) {
                Some(archive) => archive.would_refuse(bytes),
                None => {
                    request.format != RequestFormat::Otlp
                        && state
                            .destinations
                            .is_wal_full_for_dest(item.dest_idx, bytes)
                }
            }
        });
        if full || matches!(more, Some(None)) {
            state.return_session(session);
            self.count_request(false);
            return HecDirectOutcome::Backpressure;
        }
        if let Some(Some(more)) = more {
            room.merge(more);
        }
        self.count_request(true);
        session.accept();
        let counts = session.take_counts(state);

        let rest = if finished {
            state.return_session(session);
            None
        } else {
            Some((request, session))
        };
        if ready.is_empty() && rest.is_none() {
            self.runtime_metrics.count_direct_logs(counts);
            drop(room);
            return HecDirectOutcome::Accepted(total);
        }

        // Poll once inline before spawning: when queues have room right away, delivery finishes
        // without a task allocation or timeout timer. There is no `.await` before spawning, so
        // client cancellation cannot interrupt an accepted request.
        let mut deliver = Box::pin(deliver_request(
            Arc::clone(&self.runtime_metrics),
            Arc::clone(state),
            counts,
            ready,
            rest,
            room,
        ));
        let first_try = deliver
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        let is_safe = match first_try {
            Poll::Ready(is_safe) => is_safe,
            Poll::Pending => {
                let delivery = tokio::spawn(deliver);
                let delivered = tokio::time::timeout(MAX_REQUEST_WAIT, delivery).await;
                !matches!(delivered, Ok(Ok(false)))
            }
        };
        if is_safe {
            HecDirectOutcome::Accepted(total)
        } else {
            HecDirectOutcome::Backpressure
        }
    }

    /// Resolves once every accepted request is with its destinations.
    pub(crate) async fn all_delivered(&self) {
        let all = u32::try_from(self.max_ingest_bytes).unwrap_or(u32::MAX);
        let _ = self.ingest_budget.acquire_many(all).await;
    }
}

/// Returns `false` if something of it has to be sent again.
async fn deliver_request(
    metrics: Arc<RuntimeMetrics>,
    state: Arc<DirectLogState>,
    mut counts: LogCounts,
    mut ready: Vec<ReadyDirectBatch>,
    mut rest: Option<(RequestLogs, Box<DirectBatchSession>)>,
    room: OwnedSemaphorePermit,
) -> bool {
    let mut is_safe = true;
    loop {
        metrics.count_direct_logs(counts);
        state.sort_batches(&mut ready);
        for item in ready.drain(..) {
            is_safe &= state.deliver(item).await;
        }
        let Some((request, session)) = rest.as_mut() else {
            break;
        };
        let Some((_, finished)) = request.encode_part(&state, session, &mut ready) else {
            break;
        };
        counts = session.take_counts(&state);
        if finished && let Some((_, session)) = rest.take() {
            state.return_session(session);
        }
    }
    if let Some((_, session)) = rest.take() {
        state.return_session(session);
    }
    drop(room);
    is_safe
}

// ============================================================================
// Direct Zero-Tape Syslog Parser (RFC 5424 & RFC 3164, 100% Parity with EventTape)
// ============================================================================

/// Lightweight borrowed log record parsed directly from source wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectLogRecord<'a> {
    pub timestamp_ns: u64,
    pub severity_number: u8,
    pub severity_text: &'a [u8],
    pub service_name: &'a [u8],
    pub body: &'a [u8],
}

const fn service_of<'a>(rec: &DirectLogRecord<'a>) -> &'a [u8] {
    match rec.service_name {
        [] => b"unknown",
        name => name,
    }
}

/// Text together with the marks of the buffer it was received in, when that buffer has any.
#[derive(Clone, Copy)]
pub(crate) struct LogText<'a> {
    text: &'a [u8],
    marks: Option<(&'a ByteMarks, usize)>,
    /// True when `text` is already known to have no `SPECIAL` bytes (plain printable ASCII with
    /// no quotes, backslashes, control characters, or non-ASCII bytes).
    plain_ascii: bool,
}

impl<'a> LogText<'a> {
    pub(crate) const fn text(self) -> &'a [u8] {
        self.text
    }

    pub(crate) const fn unmarked(text: &'a [u8]) -> Self {
        Self {
            text,
            marks: None,
            plain_ascii: false,
        }
    }

    /// `data[part]`, where `marks` belong to `data`.
    pub(crate) fn marked(data: &'a [u8], part: Range<usize>, marks: &'a ByteMarks) -> Self {
        Self {
            marks: Some((marks, part.start)),
            text: &data[part],
            plain_ascii: false,
        }
    }

    /// Same as [`Self::marked`], when `data[part]` is already known to have no `SPECIAL` bytes.
    fn marked_plain(data: &'a [u8], part: Range<usize>, marks: &'a ByteMarks) -> Self {
        Self {
            marks: Some((marks, part.start)),
            text: &data[part],
            plain_ascii: true,
        }
    }

    /// `text`, with the marks it has when it lies inside this one.
    pub(crate) fn part(self, text: &'a [u8]) -> Self {
        let skip = text.as_ptr().addr().wrapping_sub(self.text.as_ptr().addr());
        let inside = skip <= self.text.len() && text.len() <= self.text.len() - skip;
        Self {
            text,
            marks: self
                .marks
                .filter(|_| inside)
                .map(|(marks, at)| (marks, at + skip)),
            plain_ascii: self.plain_ascii && inside,
        }
    }
}

/// Per-connection UTC calendar day cache avoiding `days_from_civil` recomputation on RFC 3339 logs.
#[derive(Debug, Default, Clone, Copy)]
pub struct DayCache {
    /// The last time seen, down to the second, and its value. Most logs share it.
    second_txt: [u8; 19],
    second_ns: u64,
    day_txt: [u8; 10],
    day_secs: u64,
}

impl DayCache {
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn parse_rfc3339_fast(&mut self, s: &[u8]) -> Option<u64> {
        let (b'Z' | b'z') = *s.last()? else {
            return None;
        };
        let (second, rest) = s.split_first_chunk::<19>()?;
        if *second != self.second_txt || self.second_ns == 0 {
            self.second_ns = self.parse_second(second)?;
            self.second_txt = *second;
        }
        let mut nanos = 0u64;
        if let [b'.', frac @ .., _] = rest {
            let mut mult = 100_000_000u64;
            for (i, &b) in frac.iter().enumerate() {
                if !b.is_ascii_digit() {
                    return None;
                }
                if i < 9 {
                    nanos += u64::from(b - b'0') * mult;
                    mult /= 10;
                }
            }
        } else if rest.len() != 1 {
            return None;
        }
        self.second_ns.checked_add(nanos)
    }

    /// Nanoseconds of `YYYY-MM-DDTHH:MM:SS`.
    #[inline(never)]
    fn parse_second(&mut self, s: &[u8; 19]) -> Option<u64> {
        if s[4] != b'-' || s[7] != b'-' || s[10] != b'T' || s[13] != b':' || s[16] != b':' {
            return None;
        }
        let day_secs = if s[..10] == self.day_txt && self.day_secs > 0 {
            self.day_secs
        } else {
            let year = i32::try_from(parse_digits_exact(&s[0..4])?).ok()?;
            let month = u32::try_from(parse_digits_exact(&s[5..7])?).ok()?;
            let day = u32::try_from(parse_digits_exact(&s[8..10])?).ok()?;
            if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
                return None;
            }
            let days = days_from_civil(year, month, day);
            let secs = u64::try_from(days.checked_mul(86_400)?).ok()?;
            self.day_txt.copy_from_slice(&s[..10]);
            self.day_secs = secs;
            secs
        };
        let hour = parse_digits_exact(&s[11..13])?;
        let min = parse_digits_exact(&s[14..16])?;
        let sec = parse_digits_exact(&s[17..19])?;
        if hour > 23 || min > 59 || sec > 60 {
            return None;
        }
        day_secs
            .checked_add(hour * 3600 + min * 60 + sec)?
            .checked_mul(1_000_000_000)
    }
}

#[inline]
fn parse_digits_exact(s: &[u8]) -> Option<u64> {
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

#[inline]
const fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = (y as i64) - (m <= 2) as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 {
        (m as i64) - 3
    } else {
        (m as i64) + 9
    };
    let doy = (153 * mp + 2) / 5 + (d as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[inline]
const fn syslog_otlp_sev_text(sev: u8) -> &'static [u8] {
    match sev {
        21..=24 => b"FATAL",
        17..=20 => b"ERROR",
        13..=16 => b"WARN",
        9..=12 => b"INFO",
        _ => b"DEBUG",
    }
}

#[inline]
fn trim_crlf(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if b == b'\r' || b == b'\n' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

/// One bit for each of the first 64 bytes that is a space, a tab or a newline.
#[inline]
fn separator_mask(src: &[u8]) -> u64 {
    let mut block = [0u8; 64];
    let n = src.len().min(64);
    block[..n].copy_from_slice(&src[..n]);
    let (lanes, _) = block.as_chunks::<8>();
    lanes.iter().enumerate().fold(0u64, |mask, (i, lane)| {
        const LOW7: u64 = 0x7f7f_7f7f_7f7f_7f7f;
        let word = u64::from_le_bytes(*lane);
        let hit = b" \t\n".iter().fold(0u64, |hit, &sep| {
            let x = word ^ (u64::from(sep) * 0x0101_0101_0101_0101);
            hit | !(((x & LOW7) + LOW7) | x | LOW7)
        });
        // Gather the high bit of each byte into the low 8 bits.
        let bits = (hit >> 7).wrapping_mul(0x0102_0408_1020_4080) >> 56;
        mask | (bits << (i * 8))
    })
}

/// Where the words of a message end.
#[derive(Clone, Copy)]
enum Separators<'a> {
    /// Marks, and where the message starts in them.
    Marked(&'a ByteMarks, usize),
    /// One bit for each of the first 64 bytes.
    Near(u64),
}

impl Separators<'_> {
    /// First space, tab or line end in `src[start..]`, or the end of `src`.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn word_end(self, src: &[u8], start: usize) -> usize {
        let hit = match self {
            Self::Marked(marks, at) => marks
                .next::<SEPARATOR>(at + start, at + src.len())
                .map(|hit| hit - at),
            Self::Near(bits) if start < 64 && bits >> start != 0 => {
                Some(start + (bits >> start).trailing_zeros() as usize)
            }
            Self::Near(_) => memchr3(b' ', b'\t', b'\n', &src[start..]).map(|hit| start + hit),
        };
        hit.unwrap_or(src.len())
    }
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn next_ws_token<'a>(
    src: &'a [u8],
    pos: &mut usize,
    separators: Separators<'_>,
) -> Option<&'a [u8]> {
    while *pos < src.len() && src[*pos] == b' ' {
        *pos += 1;
    }
    if *pos >= src.len() {
        return None;
    }
    let start = *pos;
    *pos = separators.word_end(src, start);
    Some(&src[start..*pos])
}

/// The time, host, application, process and message id in an RFC 5424 header, whose version is one
/// digit, and where they end.
fn header_words<'a>(rest: &'a [u8], separators: Separators<'_>) -> Option<([&'a [u8]; 5], usize)> {
    let mut pos = 0;
    let _version = next_ws_token(rest, &mut pos, separators)?;
    let mut words = [&[][..]; 5];
    for word in &mut words {
        *word = next_ws_token(rest, &mut pos, separators)?;
    }
    Some((words, pos))
}

/// Same as [`header_words`] when the words are at most 128 bytes long together and have exactly one
/// space between them, without a branch for each word. Otherwise `None`.
#[inline(always)]
#[allow(clippy::inline_always)]
fn usual_header_words<'a>(
    rest: &'a [u8],
    marks: &ByteMarks,
    at: usize,
) -> Option<([&'a [u8]; 5], usize)> {
    const TS: usize = 2; // after the version and a space
    let ends = u128::from(marks.window::<SEPARATOR>(at + TS))
        | (u128::from(marks.window::<SEPARATOR>(at + TS + 64)) << 64);
    let mut left = ends;
    let [ts, host, app, process, msgid] = [(); 5].map(|()| {
        let end = left.trailing_zeros();
        left &= left.wrapping_sub(1);
        end as usize
    });
    if msgid >= 128 || TS + msgid >= rest.len() {
        return None;
    }
    let empty = ends & ((ends << 1) | 1);
    let spec_lo = marks.window::<SPECIAL>(at + TS);
    let spec_hi = if msgid >= 64 {
        marks.window::<SPECIAL>(at + TS + 64)
    } else {
        0
    };
    let not_space = ends & (u128::from(spec_lo) | (u128::from(spec_hi) << 64));
    if (empty | not_space) << (127 - msgid) != 0 {
        return None;
    }
    let words = &rest[TS..TS + msgid];
    Some((
        [
            &words[..ts],
            &words[ts + 1..host],
            &words[host + 1..app],
            &words[app + 1..process],
            &words[process + 1..],
        ],
        TS + msgid,
    ))
}

/// Call `f` with all fields of the message `line`, which starts with `header`.
fn with_syslog_fields(
    line: &[u8],
    header: &SyslogHeader<'_>,
    tape: &mut Option<EventTape>,
    f: impl FnOnce(&LogFields<'_>),
) {
    if header.has_data {
        return with_structured_data(line, header, tape, f);
    }
    f(&LogFields {
        syslog: Some(header),
        scope: SYSLOG_SCOPE,
        ..Default::default()
    });
}

/// Structured data is rare, so such a message is read like on the standard path.
#[cold]
fn with_structured_data(
    line: &[u8],
    header: &SyslogHeader<'_>,
    tape: &mut Option<EventTape>,
    f: impl FnOnce(&LogFields<'_>),
) {
    let tape = tape.get_or_insert_with(|| EventTape::with_capacity(8 * 1024, 64, 4));
    tape.clear();
    let event = tape.push_event(EventKind::Log, 0, 9, b"", b"");
    let _ = parse_syslog_into(tape, event, line, YEAR_FROM_CLOCK);
    let list: Vec<_> = tape
        .iter_fields(event)
        .filter_map(|(name, value)| match value {
            FieldValue::Str(text) | FieldValue::Json(text) => Some((name, tape.slice(text))),
            _ => None,
        })
        .take(MAX_SYSLOG_TEXTS)
        .collect();
    f(&LogFields {
        list: &list,
        syslog: Some(&SyslogHeader {
            numbers: header.numbers,
            ..Default::default()
        }),
        scope: SYSLOG_SCOPE,
        ..Default::default()
    });
}

fn skip_syslog_sd(src: &[u8], pos: &mut usize) {
    while *pos < src.len() && src[*pos] == b'[' {
        *pos += 1;
        while *pos < src.len() && !matches!(src[*pos], b' ' | b']') {
            *pos += 1;
        }
        while *pos < src.len() && src[*pos] != b']' {
            while *pos < src.len() && src[*pos] == b' ' {
                *pos += 1;
            }
            if *pos >= src.len() || src[*pos] == b']' {
                break;
            }
            while *pos < src.len() && !matches!(src[*pos], b'=' | b']' | b' ') {
                *pos += 1;
            }
            if *pos >= src.len() || src[*pos] != b'=' {
                break;
            }
            *pos += 1;
            if *pos >= src.len() || src[*pos] != b'"' {
                break;
            }
            *pos += 1;
            while *pos < src.len() {
                let rem = &src[*pos..];
                if let Some(hit) = memchr2(b'"', b'\\', rem) {
                    *pos += hit;
                    if src[*pos] == b'"' {
                        *pos += 1;
                        break;
                    }
                    *pos += 1;
                    if *pos < src.len() {
                        *pos += 1;
                    }
                } else {
                    *pos = src.len();
                    break;
                }
            }
        }
        if *pos < src.len() && src[*pos] == b']' {
            *pos += 1;
        }
    }
}

/// Parse one raw Syslog frame (RFC 5424, RFC 3164, or raw fallback) directly into a borrowed
/// [`DirectLogRecord`] with zero heap allocations and exact parity with `encode_syslog_frame`.
///
/// Returns `None` for empty/CRLF-only frames. When the frame lacks a timestamp, `timestamp_ns`
/// is returned as `0` so callers can substitute `unix_now_ns()` (matching `OtlpLogBatchEncoder`).
pub fn parse_syslog_direct<'a>(
    raw: &'a [u8],
    default_service: &'a [u8],
    day_cache: &mut DayCache,
) -> Option<DirectLogRecord<'a>> {
    let mut header = SyslogHeader::default();
    parse_syslog_text(
        LogText::unmarked(raw),
        default_service,
        day_cache,
        &mut header,
    )
}

// Copying the parsed record between calls would cost more than parsing it.
#[inline(always)]
#[allow(clippy::inline_always, clippy::too_many_lines)]
fn parse_syslog_text<'a>(
    raw: LogText<'a>,
    default_service: &'a [u8],
    day_cache: &mut DayCache,
    header: &mut SyslogHeader<'a>,
) -> Option<DirectLogRecord<'a>> {
    let line = trim_crlf(raw.text);
    if line.is_empty() {
        return None;
    }

    let fallback_svc = if default_service.is_empty() {
        b"unknown".as_slice()
    } else {
        default_service
    };

    if !line.starts_with(b"<") {
        return Some(DirectLogRecord {
            timestamp_ns: 0,
            severity_number: 9,
            severity_text: b"INFO",
            service_name: fallback_svc,
            body: line,
        });
    }
    // (a `>` further away than this is not the end of a priority)
    let Some(close_rel) = line[1..].iter().take(4).position(|&b| b == b'>') else {
        return Some(DirectLogRecord {
            timestamp_ns: 0,
            severity_number: 9,
            severity_text: b"INFO",
            service_name: fallback_svc,
            body: line,
        });
    };
    let close = close_rel + 1;
    if close <= 1 || close > 4 {
        return Some(DirectLogRecord {
            timestamp_ns: 0,
            severity_number: 9,
            severity_text: b"INFO",
            service_name: fallback_svc,
            body: line,
        });
    }
    let pri_bytes = &line[1..close];
    let priority = match pri_bytes {
        [a @ b'0'..=b'9'] => a - b'0',
        [a @ b'0'..=b'9', b @ b'0'..=b'9'] => (a - b'0') * 10 + (b - b'0'),
        [a @ b'0'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9'] => {
            let p = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
            let Ok(p @ ..=191) = u8::try_from(p) else {
                return Some(DirectLogRecord {
                    timestamp_ns: 0,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: fallback_svc,
                    body: line,
                });
            };
            p
        }
        // (as text, because "+13" also counts as a number on the standard path)
        _ => match std::str::from_utf8(pri_bytes)
            .ok()
            .and_then(|s| s.parse::<u8>().ok())
        {
            Some(p @ ..=191) => p,
            _ => {
                return Some(DirectLogRecord {
                    timestamp_ns: 0,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: fallback_svc,
                    body: line,
                });
            }
        },
    };

    header.numbers = Some(SyslogNumbers {
        priority,
        version: None,
    });
    let otlp_sev = crate::sources::severity_of_syslog(priority & 0x07);
    let sev_text = syslog_otlp_sev_text(otlp_sev);
    let rest = &line[close + 1..];
    let separators = match raw.marks {
        Some((marks, at)) => Separators::Marked(marks, at + close + 1),
        None => Separators::Near(separator_mask(rest)),
    };

    // RFC 5424: "<PRI><digit> ..."
    if rest.len() >= 2 && rest[0].is_ascii_digit() && rest[1] == b' ' {
        let words = match separators {
            Separators::Marked(marks, at) => usual_header_words(rest, marks, at),
            Separators::Near(_) => None,
        };
        let Some(([ts, host, app, process, message], mut pos)) =
            words.or_else(|| header_words(rest, separators))
        else {
            return Some(DirectLogRecord {
                timestamp_ns: 0,
                severity_number: otlp_sev,
                severity_text: sev_text,
                service_name: fallback_svc,
                body: line,
            });
        };
        let ts_ns = if ts == b"-" {
            0
        } else {
            day_cache
                .parse_rfc3339_fast(ts)
                .or_else(|| crate::tape::parse_timestamp_ns(ts, 1970))
                .unwrap_or(0)
        };
        let given = |word: &'a [u8]| Some(word).filter(|word| *word != b"-");
        header.numbers = Some(SyslogNumbers {
            priority,
            version: Some(rest[0] - b'0'),
        });
        header.host = given(host);
        header.app = given(app);
        header.process = given(process);
        header.message = given(message);
        header.words = &rest[host.as_ptr().addr() - rest.as_ptr().addr()..pos];
        let svc = if app == b"-" || app.is_empty() {
            fallback_svc
        } else {
            app
        };
        while pos < rest.len() && rest[pos] == b' ' {
            pos += 1;
        }
        if pos < rest.len() {
            if rest[pos] == b'-' && (pos + 1 == rest.len() || rest[pos + 1] == b' ') {
                pos += 1;
            } else {
                header.has_data = rest[pos] == b'[';
                skip_syslog_sd(rest, &mut pos);
            }
        }
        while pos < rest.len() && rest[pos] == b' ' {
            pos += 1;
        }
        let msg = rest.get(pos..).unwrap_or(b"");
        let body = match msg {
            [0xEF, 0xBB, 0xBF, body @ ..] => body,
            _ => msg,
        };
        return Some(DirectLogRecord {
            timestamp_ns: ts_ns,
            severity_number: otlp_sev,
            severity_text: sev_text,
            service_name: svc,
            body,
        });
    }

    // RFC 3164 BSD Syslog
    let mut pos = 0usize;
    let mut ts_ns = 0u64;
    if rest.len() >= 15
        && let Some(ns) = crate::tape::parse_bsd_syslog_ts(&rest[..15], YEAR_FROM_CLOCK)
    {
        ts_ns = ns;
        pos = 15;
        while pos < rest.len() && rest[pos] == b' ' {
            pos += 1;
        }
    }
    header.host = next_ws_token(rest, &mut pos, separators);
    let host_at = pos - header.host.map_or(0, <[u8]>::len);
    header.words = &rest[host_at..pos];
    while pos < rest.len() && rest[pos] == b' ' {
        pos += 1;
    }
    let tail = rest.get(pos..).unwrap_or(b"");
    let (svc, body) = if let Some(colon) = memchr(b':', tail)
        && colon > 0
        && colon <= 64
        && !tail[..colon].contains(&b' ')
    {
        let tag = &tail[..colon];
        let app = if let Some(lb) = memchr(b'[', tag)
            && tag.ends_with(b"]")
        {
            header.process = Some(&tag[lb + 1..tag.len() - 1]);
            &tag[..lb]
        } else {
            tag
        };
        header.app = Some(app);
        header.words = &rest[host_at..=pos + colon];
        let svc = if app.is_empty() { fallback_svc } else { app };
        let msg = tail[colon + 1..]
            .strip_prefix(b" ")
            .unwrap_or(&tail[colon + 1..]);
        (svc, msg)
    } else {
        (fallback_svc, tail)
    };

    Some(DirectLogRecord {
        timestamp_ns: ts_ns,
        severity_number: otlp_sev,
        severity_text: sev_text,
        service_name: svc,
        body,
    })
}

// ============================================================================
// Single-Pass JSON Byte Encoder (Byte-Identical to destinations::push_json_str)
// ============================================================================

#[inline]
fn find_json_escape(raw: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    for chunk in raw.chunks_exact(32) {
        let hits = chunk.iter().fold(0u8, |hits, &b| {
            hits | u8::from(b < 0x20) | u8::from(b == b'"') | u8::from(b == b'\\')
        });
        if hits != 0 {
            break;
        }
        off += 32;
    }
    raw[off..]
        .iter()
        .position(|&b| b < 0x20 || b == b'"' || b == b'\\')
        .map(|p| off + p)
}

/// ASCII without anything JSON has to escape, so it can be copied as it is.
#[inline]
pub(crate) fn is_plain_json_text(raw: &[u8]) -> bool {
    if raw.len() < 32 {
        return raw
            .iter()
            .all(|&b| b.wrapping_sub(0x20) < 0x60 && b != b'"' && b != b'\\');
    }
    let plain = |chunk: &[u8; 32]| {
        chunk.iter().fold(0u8, |hits, &b| {
            hits | u8::from(b.wrapping_sub(0x20) >= 0x60)
                | u8::from(b == b'"')
                | u8::from(b == b'\\')
        }) == 0
    };
    let (chunks, rest) = raw.as_chunks::<32>();
    chunks.iter().all(plain)
        && rest
            .iter()
            .all(|&b| b.wrapping_sub(0x20) < 0x60 && b != b'"' && b != b'\\')
}

/// Append one quote, backslash or control character as JSON writes it.
#[inline(always)]
#[allow(clippy::inline_always)]
fn push_json_escape(out: &mut Vec<u8>, b: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    match b {
        b'"' => out.extend_from_slice(b"\\\""),
        b'\\' => out.extend_from_slice(b"\\\\"),
        b'\n' => out.extend_from_slice(b"\\n"),
        b'\r' => out.extend_from_slice(b"\\r"),
        b'\t' => out.extend_from_slice(b"\\t"),
        b => {
            out.extend_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[usize::from(b >> 4)],
                HEX[usize::from(b & 0x0F)],
            ]);
        }
    }
}

#[inline]
fn push_json_escaped_valid_utf8(out: &mut Vec<u8>, mut rest: &[u8]) {
    while let Some(at) = find_json_escape(rest) {
        out.extend_from_slice(&rest[..at]);
        push_json_escape(out, rest[at]);
        rest = &rest[at + 1..];
    }
    out.extend_from_slice(rest);
}

struct PushJsonAscii<'a> {
    raw: &'a [u8],
    out: &'a mut Vec<u8>,
}

impl crate::byte_marks::Work for PushJsonAscii<'_> {
    type Output = usize;

    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn run(self) -> usize {
        let Self { raw, out } = self;
        let (chunks, rest) = raw.as_chunks::<64>();
        let mut flushed = 0usize;
        for (ci, chunk) in chunks.iter().enumerate() {
            let v = u8x64::from(*chunk);
            let non_ascii = v.to_bitmask();
            let esc = (v.simd_lt(u8x64::splat(0x20))
                | v.simd_eq(u8x64::splat(b'"'))
                | v.simd_eq(u8x64::splat(b'\\')))
            .to_bitmask();
            if (non_ascii | esc) == 0 {
                continue;
            }
            let base = ci * 64;
            let stop = if non_ascii == 0 {
                64
            } else {
                non_ascii.trailing_zeros() as usize
            };
            let mut bits = if stop < 64 {
                esc & ((1u64 << stop) - 1)
            } else {
                esc
            };
            while bits != 0 {
                let hit = base + bits.trailing_zeros() as usize;
                out.extend_from_slice(&raw[flushed..hit]);
                push_json_escape(out, raw[hit]);
                flushed = hit + 1;
                bits &= bits - 1;
            }
            if non_ascii != 0 {
                let stop_at = base + stop;
                out.extend_from_slice(&raw[flushed..stop_at]);
                return stop_at;
            }
        }
        let tail_base = chunks.len() * 64;
        for (i, &b) in rest.iter().enumerate() {
            if !b.is_ascii() {
                let stop_at = tail_base + i;
                out.extend_from_slice(&raw[flushed..stop_at]);
                return stop_at;
            }
            if b < 0x20 || b == b'"' || b == b'\\' {
                let hit = tail_base + i;
                out.extend_from_slice(&raw[flushed..hit]);
                push_json_escape(out, b);
                flushed = hit + 1;
            }
        }
        out.extend_from_slice(&raw[flushed..]);
        raw.len()
    }
}

#[inline]
fn push_json_ascii_short(out: &mut Vec<u8>, raw: &[u8]) -> usize {
    let mut flushed = 0usize;
    for (i, &b) in raw.iter().enumerate() {
        if !b.is_ascii() {
            out.extend_from_slice(&raw[flushed..i]);
            return i;
        }
        if b < 0x20 || b == b'"' || b == b'\\' {
            out.extend_from_slice(&raw[flushed..i]);
            push_json_escape(out, b);
            flushed = i + 1;
        }
    }
    out.extend_from_slice(&raw[flushed..]);
    raw.len()
}

#[cold]
#[inline(never)]
fn push_json_utf8_slow(out: &mut Vec<u8>, raw: &[u8]) {
    for chunk in raw.utf8_chunks() {
        push_json_escaped_valid_utf8(out, chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            out.extend_from_slice("\u{FFFD}".as_bytes());
        }
    }
}

/// Append `raw` to an open JSON string in `out`, replacing invalid UTF-8.
#[inline]
pub(crate) fn push_json_text(out: &mut Vec<u8>, raw: &[u8]) {
    let extra = if raw.len() >= 64 {
        (raw.len() >> 3).max(32)
    } else {
        0
    };
    out.reserve(raw.len() + extra);
    let done = if raw.len() >= 64 {
        crate::byte_marks::with_newest(PushJsonAscii { raw, out })
    } else {
        push_json_ascii_short(out, raw)
    };
    if done < raw.len() {
        push_json_utf8_slow(out, &raw[done..]);
    }
}

/// Append a quoted JSON string literal to `out`, matching `push_json_str(&mut s, &utf8_lossy(raw))`
/// byte-for-byte with zero intermediate heap allocations.
#[inline]
pub fn push_json_bytes_lossy(out: &mut Vec<u8>, raw: &[u8]) {
    out.push(b'"');
    push_json_text(out, raw);
    out.push(b'"');
}

/// Copy `len` bytes from `src[off..]` into `dst[*pos..]` with fixed vector moves to avoid libc
/// `memmove` overhead on short and medium slices.
#[inline(always)]
#[allow(clippy::inline_always)]
pub(crate) fn copy_slice_fast(dst: &mut [u8], pos: &mut usize, src: &[u8], off: usize, len: usize) {
    if len == 0 {
        return;
    }
    let p = *pos;
    if len <= 16 {
        if let (Some(d), Some(s)) = (dst.get_mut(p..p + 16), src.get(off..off + 16)) {
            d.copy_from_slice(s);
            *pos = p + len;
            return;
        }
        if len >= 8 {
            dst[p..p + 8].copy_from_slice(&src[off..off + 8]);
            dst[p + len - 8..p + len].copy_from_slice(&src[off + len - 8..off + len]);
        } else if len >= 4 {
            dst[p..p + 4].copy_from_slice(&src[off..off + 4]);
            dst[p + len - 4..p + len].copy_from_slice(&src[off + len - 4..off + len]);
        } else if len >= 2 {
            dst[p..p + 2].copy_from_slice(&src[off..off + 2]);
            dst[p + len - 1] = src[off + len - 1];
        } else {
            dst[p] = src[off];
        }
        *pos = p + len;
        return;
    }
    if len <= 32 {
        if let (Some(d), Some(s)) = (dst.get_mut(p..p + 32), src.get(off..off + 32)) {
            d.copy_from_slice(s);
            *pos = p + len;
            return;
        }
        dst[p..p + 16].copy_from_slice(&src[off..off + 16]);
        dst[p + len - 16..p + len].copy_from_slice(&src[off + len - 16..off + len]);
        *pos = p + len;
        return;
    }
    if len <= 64 {
        if let (Some(d), Some(s)) = (dst.get_mut(p..p + 64), src.get(off..off + 64)) {
            d.copy_from_slice(s);
            *pos = p + len;
            return;
        }
        dst[p..p + 32].copy_from_slice(&src[off..off + 32]);
        dst[p + len - 32..p + len].copy_from_slice(&src[off + len - 32..off + len]);
        *pos = p + len;
        return;
    }
    if len <= 512 {
        let mut i = 0usize;
        while i + 64 < len {
            dst[p + i..p + i + 64].copy_from_slice(&src[off + i..off + i + 64]);
            i += 64;
        }
        dst[p + len - 64..p + len].copy_from_slice(&src[off + len - 64..off + len]);
        *pos = p + len;
        return;
    }
    let end = p + len;
    dst[p..end].copy_from_slice(&src[off..off + len]);
    *pos = end;
}

/// Copy `len` bytes from a padded slab `src_padded[off..]` into `dst[*pos..]` using fixed
/// 16/32/64-byte moves.
#[inline(always)]
#[allow(clippy::inline_always)]
pub(crate) fn copy_padded_fast(
    dst: &mut [u8],
    pos: &mut usize,
    src_padded: &[u8],
    off: usize,
    len: usize,
) {
    let p = *pos;
    if len <= 16
        && let (Some(d), Some(s)) = (dst.get_mut(p..p + 16), src_padded.get(off..off + 16))
    {
        d.copy_from_slice(s);
        *pos = p + len;
        return;
    }
    if len <= 32
        && let (Some(d), Some(s)) = (dst.get_mut(p..p + 32), src_padded.get(off..off + 32))
    {
        d.copy_from_slice(s);
        *pos = p + len;
        return;
    }
    if len <= 64
        && let (Some(d), Some(s)) = (dst.get_mut(p..p + 64), src_padded.get(off..off + 64))
    {
        d.copy_from_slice(s);
        *pos = p + len;
        return;
    }
    copy_slice_fast(dst, pos, src_padded, off, len);
}

struct WriteJsonAsciiSlice<'a> {
    raw: &'a [u8],
    dst: &'a mut [u8],
    pos: usize,
}

impl crate::byte_marks::Work for WriteJsonAsciiSlice<'_> {
    type Output = (usize, usize);

    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn run(self) -> (usize, usize) {
        let Self { raw, dst, mut pos } = self;
        let (chunks, rest) = raw.as_chunks::<64>();
        let mut flushed = 0usize;
        for (ci, chunk) in chunks.iter().enumerate() {
            let v = u8x64::from(*chunk);
            let non_ascii = v.to_bitmask();
            let esc = (v.simd_lt(u8x64::splat(0x20))
                | v.simd_eq(u8x64::splat(b'"'))
                | v.simd_eq(u8x64::splat(b'\\')))
            .to_bitmask();
            if (non_ascii | esc) == 0 {
                continue;
            }
            let base = ci * 64;
            let stop = if non_ascii == 0 {
                64
            } else {
                non_ascii.trailing_zeros() as usize
            };
            let mut bits = if stop < 64 {
                esc & ((1u64 << stop) - 1)
            } else {
                esc
            };
            while bits != 0 {
                let hit = base + bits.trailing_zeros() as usize;
                let esc_second = match raw[hit] {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'\n' => b'n',
                    b'\r' => b'r',
                    b'\t' => b't',
                    _ => {
                        copy_slice_fast(dst, &mut pos, raw, flushed, hit - flushed);
                        return (hit, pos);
                    }
                };
                copy_slice_fast(dst, &mut pos, raw, flushed, hit - flushed);
                dst[pos] = b'\\';
                dst[pos + 1] = esc_second;
                pos += 2;
                flushed = hit + 1;
                bits &= bits - 1;
            }
            if non_ascii != 0 {
                let stop_at = base + stop;
                copy_slice_fast(dst, &mut pos, raw, flushed, stop_at - flushed);
                return (stop_at, pos);
            }
        }
        let tail_base = chunks.len() * 64;
        for (i, &b) in rest.iter().enumerate() {
            if !b.is_ascii() {
                let stop_at = tail_base + i;
                copy_slice_fast(dst, &mut pos, raw, flushed, stop_at - flushed);
                return (stop_at, pos);
            }
            if b < 0x20 || b == b'"' || b == b'\\' {
                let hit = tail_base + i;
                let esc_second = match b {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'\n' => b'n',
                    b'\r' => b'r',
                    b'\t' => b't',
                    _ => {
                        copy_slice_fast(dst, &mut pos, raw, flushed, hit - flushed);
                        return (hit, pos);
                    }
                };
                copy_slice_fast(dst, &mut pos, raw, flushed, hit - flushed);
                dst[pos] = b'\\';
                dst[pos + 1] = esc_second;
                pos += 2;
                flushed = hit + 1;
            }
        }
        copy_slice_fast(dst, &mut pos, raw, flushed, raw.len() - flushed);
        (raw.len(), pos)
    }
}

#[inline]
fn write_json_ascii_short_slice(raw: &[u8], dst: &mut [u8], mut pos: usize) -> (usize, usize) {
    let mut flushed = 0usize;
    for (i, &b) in raw.iter().enumerate() {
        if !b.is_ascii() {
            copy_slice_fast(dst, &mut pos, raw, flushed, i - flushed);
            return (i, pos);
        }
        if b < 0x20 || b == b'"' || b == b'\\' {
            let esc_second = match b {
                b'"' => b'"',
                b'\\' => b'\\',
                b'\n' => b'n',
                b'\r' => b'r',
                b'\t' => b't',
                _ => {
                    copy_slice_fast(dst, &mut pos, raw, flushed, i - flushed);
                    return (i, pos);
                }
            };
            copy_slice_fast(dst, &mut pos, raw, flushed, i - flushed);
            dst[pos] = b'\\';
            dst[pos + 1] = esc_second;
            pos += 2;
            flushed = i + 1;
        }
    }
    copy_slice_fast(dst, &mut pos, raw, flushed, raw.len() - flushed);
    (raw.len(), pos)
}

/// Safe slice-based writer into a pre-sized `Vec<u8>` using fixed vector copies for short pieces.
pub(crate) struct FastOut<'a> {
    buf: &'a mut Vec<u8>,
    pos: usize,
}

impl<'a> FastOut<'a> {
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn new(buf: &'a mut Vec<u8>, pos: usize) -> Self {
        Self { buf, pos }
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) const fn pos(&self) -> usize {
        self.pos
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn raw_parts_mut(&mut self) -> (&mut [u8], usize) {
        (self.buf.as_mut_slice(), self.pos)
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn rewind(&mut self, pos: usize) {
        self.pos = pos;
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn set_byte(&mut self, at: usize, b: u8) {
        if let Some(slot) = self.buf.get_mut(at) {
            *slot = b;
        }
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self, extra: usize) {
        let want = self.pos.saturating_add(extra).saturating_add(64);
        if want > self.buf.len() {
            let cap = self.buf.capacity();
            let doubled = self.buf.len().saturating_mul(2).max(want);
            let next = if want <= cap {
                doubled.min(cap)
            } else {
                doubled
            };
            self.buf.resize(next, 0);
        }
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn ensure(&mut self, extra: usize) {
        if self.pos.saturating_add(extra).saturating_add(64) > self.buf.len() {
            self.grow(extra);
        }
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn push(&mut self, b: u8) {
        if self.pos >= self.buf.len() {
            self.grow(1);
        }
        self.buf[self.pos] = b;
        self.pos += 1;
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn write_bytes(&mut self, src: &[u8]) {
        let len = src.len();
        if len == 0 {
            return;
        }
        if self.pos.saturating_add(len).saturating_add(64) > self.buf.len() {
            self.grow(len);
        }
        copy_slice_fast(self.buf.as_mut_slice(), &mut self.pos, src, 0, len);
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn write_padded_32(&mut self, src_padded: &[u8], off: usize, len: usize) {
        if self.pos.saturating_add(len).saturating_add(64) > self.buf.len() {
            self.grow(len);
        }
        copy_padded_fast(self.buf.as_mut_slice(), &mut self.pos, src_padded, off, len);
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn write_plain_kv(
        &mut self,
        slab: &[u8],
        slab_off: usize,
        slab_len: usize,
        val_src: &[u8],
        val_off: usize,
        val_len: usize,
    ) {
        let total = slab_len.saturating_add(val_len).saturating_add(1);
        if self.pos.saturating_add(total).saturating_add(64) > self.buf.len() {
            self.grow(total);
        }
        let dst = self.buf.as_mut_slice();
        copy_padded_fast(dst, &mut self.pos, slab, slab_off, slab_len);
        copy_slice_fast(dst, &mut self.pos, val_src, val_off, val_len);
        dst[self.pos] = b'"';
        self.pos += 1;
    }

    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn write_plain_kv_bytes(
        &mut self,
        slab: &[u8],
        slab_off: usize,
        slab_len: usize,
        val: &[u8],
    ) {
        self.write_plain_kv(slab, slab_off, slab_len, val, 0, val.len());
    }

    #[cold]
    #[inline(never)]
    fn write_json_text_slow(&mut self, raw: &[u8]) {
        let mut tmp = Vec::with_capacity(raw.len() + 16);
        push_json_utf8_slow(&mut tmp, raw);
        self.write_bytes(&tmp);
    }

    #[inline]
    pub(crate) fn write_json_text(&mut self, raw: &[u8]) {
        if raw.is_empty() {
            return;
        }
        self.ensure(raw.len().saturating_mul(2));
        let (done, new_pos) = if raw.len() >= 64 {
            crate::byte_marks::with_newest(WriteJsonAsciiSlice {
                raw,
                dst: self.buf.as_mut_slice(),
                pos: self.pos,
            })
        } else {
            write_json_ascii_short_slice(raw, self.buf.as_mut_slice(), self.pos)
        };
        self.pos = new_pos;
        if done < raw.len() {
            self.write_json_text_slow(&raw[done..]);
        }
    }

    /// Append `body.text[part]` to an open JSON string, walking precomputed `SPECIAL` bitmasks
    /// instead of re-scanning the slice.
    #[inline]
    pub(crate) fn write_json_text_marked(&mut self, body: LogText<'_>, mut part: Range<usize>) {
        self.ensure(part.len().saturating_mul(2).saturating_add(64));
        let text = &body.text[part.clone()];
        if let Some((read, written)) = hwide::escape::<false>(text, &mut self.buf[self.pos..]) {
            self.pos += written;
            part.start += read;
        }
        if part.is_empty() {
            return;
        }
        let Some((marks, at)) = body.marks else {
            self.write_json_text(&body.text[part]);
            return;
        };
        let Some((first_blk, head_mask, tail_mask, blocks)) =
            marks.block_span(at + part.start, at + part.end)
        else {
            self.write_json_text(&body.text[part]);
            return;
        };
        let Some(last_i) = blocks.len().checked_sub(1) else {
            return;
        };
        let src = body.text;
        self.ensure(part.len().saturating_mul(2));
        let dst = self.buf.as_mut_slice();
        let mut pos = self.pos;
        let mut flushed = part.start;
        for (i, blk) in blocks.iter().enumerate() {
            let mut bits = blk[SPECIAL];
            if i == 0 {
                bits &= head_mask;
            }
            if i == last_i {
                bits &= tail_mask;
            }
            if bits == 0 {
                continue;
            }
            let blk_base = (first_blk + i) * 64;
            while bits != 0 {
                let hit = blk_base + bits.trailing_zeros() as usize - at;
                let esc_second = match src[hit] {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'\n' => b'n',
                    b'\r' => b'r',
                    b'\t' => b't',
                    _ => {
                        copy_slice_fast(dst, &mut pos, src, flushed, hit - flushed);
                        self.pos = pos;
                        self.write_json_text_slow(&src[hit..part.end]);
                        return;
                    }
                };
                copy_slice_fast(dst, &mut pos, src, flushed, hit - flushed);
                dst[pos] = b'\\';
                dst[pos + 1] = esc_second;
                pos += 2;
                flushed = hit + 1;
                bits &= bits - 1;
            }
        }
        copy_slice_fast(dst, &mut pos, src, flushed, part.end - flushed);
        self.pos = pos;
    }

    #[inline]
    pub(crate) fn write_json_kv_escaped(
        &mut self,
        slab: &[u8],
        slab_off: usize,
        slab_len: usize,
        raw: &[u8],
    ) {
        self.write_padded_32(slab, slab_off, slab_len);
        self.write_json_text(raw);
        self.push(b'"');
    }

    #[inline]
    pub(crate) fn write_json_quoted(&mut self, raw: &[u8]) {
        self.push(b'"');
        self.write_json_text(raw);
        self.push(b'"');
    }

    #[inline]
    pub(crate) fn write_raw_kv(
        &mut self,
        name: &[u8],
        plain_key: bool,
        val: &[u8],
        plain_val: bool,
    ) {
        if plain_key && plain_val {
            let total = name.len().saturating_add(val.len()).saturating_add(6);
            if self.pos.saturating_add(total).saturating_add(64) > self.buf.len() {
                self.grow(total);
            }
            let dst = self.buf.as_mut_slice();
            dst[self.pos] = b',';
            dst[self.pos + 1] = b'"';
            self.pos += 2;
            copy_slice_fast(dst, &mut self.pos, name, 0, name.len());
            dst[self.pos] = b'"';
            dst[self.pos + 1] = b':';
            dst[self.pos + 2] = b'"';
            self.pos += 3;
            copy_slice_fast(dst, &mut self.pos, val, 0, val.len());
            dst[self.pos] = b'"';
            self.pos += 1;
            return;
        }
        self.push(b',');
        if plain_key {
            self.push(b'"');
            self.write_bytes(name);
            self.write_bytes(b"\":");
        } else {
            self.write_json_quoted(name);
            self.push(b':');
        }
        if plain_val {
            self.push(b'"');
            self.write_bytes(val);
            self.push(b'"');
        } else {
            self.write_json_quoted(val);
        }
    }

    #[inline]
    pub(crate) fn write_row_start(&mut self, lead: Option<u8>, ts_ns: u64) {
        const E8: u64 = 100_000_000;
        let mut start = *b",{\"timestamp_ns\":0000000000000000000";
        if (1_000_000_000_000_000_000..10_000_000_000_000_000_000).contains(&ts_ns) {
            start[17..20].copy_from_slice(&eight_digits(ts_ns / E8 / E8)[5..]);
            start[20..28].copy_from_slice(&eight_digits(ts_ns / E8 % E8));
            start[28..].copy_from_slice(&eight_digits(ts_ns % E8));
            if let Some(lead) = lead {
                start[0] = lead;
                self.write_bytes(&start);
            } else {
                self.write_bytes(&start[1..]);
            }
        } else {
            if let Some(lead) = lead {
                self.push(lead);
            }
            self.write_bytes(&start[1..17]);
            let mut tmp = Vec::with_capacity(24);
            push_u64_ascii(&mut tmp, ts_ns);
            self.write_bytes(&tmp);
        }
    }

    #[inline]
    pub(crate) fn write_seconds(&mut self, ts_ns: u64) {
        #[allow(clippy::cast_precision_loss)]
        let secs = (ts_ns as f64) / 1_000_000_000.0;
        if (1e9..9e9).contains(&secs) {
            let bits = secs.to_bits();
            let mantissa = (bits & (u64::MAX >> 12)) | (1 << 52);
            let shift = 1075 - (bits >> 52);
            let (thousandths, rest) = (
                (mantissa * 1000) >> shift,
                (mantissa * 1000) & !(u64::MAX << shift),
            );
            let half = 1 << (shift - 1);
            if rest != half {
                let rounded = thousandths + u64::from(rest > half);
                let end = eight_digits(rounded % 100_000);
                let mut text = [0u8; 14];
                text[..8].copy_from_slice(&eight_digits(rounded / 100_000));
                text[8..10].copy_from_slice(&end[3..5]);
                text[10] = b'.';
                text[11..].copy_from_slice(&end[5..]);
                self.write_bytes(&text);
                return;
            }
        }
        let mut tmp = Vec::with_capacity(32);
        let _ = write!(tmp, "{secs:.3}");
        self.write_bytes(&tmp);
    }
}

/// Same as [`push_json_text`] for `body.text[part]`, going from mark to mark.
#[inline]
fn push_json_part(out: &mut Vec<u8>, body: LogText<'_>, mut part: Range<usize>) {
    if let Some(read) = hwide::escape_to(&body.text[part.clone()], out) {
        part.start += read;
        if part.is_empty() {
            return;
        }
    }
    let Some((marks, at)) = body.marks else {
        push_json_text(out, &body.text[part]);
        return;
    };
    out.reserve(part.len() + (part.len() >> 3).max(16));
    let mut from = part.start;
    while let Some(hit) = marks.next::<SPECIAL>(at + from, at + part.end) {
        let hit = hit - at;
        let b = body.text[hit];
        if !b.is_ascii() {
            out.extend_from_slice(&body.text[from..hit]);
            push_json_utf8_slow(out, &body.text[hit..part.end]);
            return;
        }
        out.extend_from_slice(&body.text[from..hit]);
        push_json_escape(out, b);
        from = hit + 1;
    }
    out.extend_from_slice(&body.text[from..part.end]);
}

/// Append `body.text[part]` to an open JSON string, or as it is.
#[inline]
fn push_part<const JSON: bool>(out: &mut Vec<u8>, body: LogText<'_>, part: Range<usize>) {
    if body.plain_ascii {
        out.extend_from_slice(&body.text[part]);
    } else if JSON {
        push_json_part(out, body, part);
    } else if let Some((marks, at)) = body.marks
        && !marks.any::<SPECIAL>(at + part.start, at + part.end)
    {
        out.extend_from_slice(&body.text[part]);
    } else {
        let slice = &body.text[part];
        if slice.is_ascii() {
            out.extend_from_slice(slice);
        } else {
            out.extend_from_slice(utf8_lossy(slice).as_bytes());
        }
    }
}

/// Writes masked text straight into the row, inside an open JSON string or as it is. Everything
/// masked is ASCII, so cutting the text there never splits a character.
struct MaskedBody<'a, const JSON: bool> {
    out: &'a mut Vec<u8>,
    start: usize,
    body: LogText<'a>,
}

impl<const JSON: bool> MaskOut for MaskedBody<'_, JSON> {
    fn begin(&mut self) {
        self.start = self.out.len();
    }
    fn rewind(&mut self) {
        self.out.truncate(self.start);
    }
    fn keep(&mut self, _input: &[u8], part: Range<usize>) {
        push_part::<JSON>(self.out, self.body, part);
    }
    fn mask(&mut self, plain: bool, write: impl FnOnce(&mut Vec<u8>)) {
        let start = self.out.len();
        write(self.out);
        if JSON && !plain && !is_plain_json_text(&self.out[start..]) {
            let token = self.out.split_off(start);
            push_json_text(self.out, &token);
        }
    }
    #[inline]
    fn find_email_mark(&self, input: &[u8], from: usize) -> Option<usize> {
        match self.body.marks {
            Some((marks, at)) => marks
                .next::<EMAIL_MARK>(at + from, at + input.len())
                .map(|hit| hit - at),
            None => memchr2(b'@', b'%', &input[from..]).map(|hit| from + hit),
        }
    }
    #[inline]
    fn has_web_email(&self, input: &[u8]) -> bool {
        let Some((marks, at)) = self.body.marks else {
            return crate::pii::has_web_email(input);
        };
        let end = at + input.len();
        let mut from = 0;
        while let Some(hit) = marks.next::<EMAIL_MARK>(at + from, end) {
            let pos = hit - at;
            if input[pos] == b'%' && input[pos + 1..].starts_with(b"40") {
                return true;
            }
            from = pos + 1;
        }
        false
    }
}

/// The `body` as it may be sent. What is masked goes to `masked`.
#[inline]
fn mask_first<'a>(
    body: LogText<'a>,
    pii: &PiiFirewall,
    cache: &mut PiiCache,
    masked: &'a mut Vec<u8>,
) -> LogText<'a> {
    if pii.is_email_only()
        && let Some((marks, at)) = body.marks
        && !marks.any::<EMAIL_MARK>(at, at + body.text.len())
    {
        cache.count_clean_body(body.text);
        return body;
    }
    masked.clear();
    let mut out = MaskedBody::<false> {
        out: &mut *masked,
        start: 0,
        body,
    };
    match pii.mask_body(body.text, cache, &mut out) {
        RedactOutcome::Clean(_) => body,
        RedactOutcome::Redacted { .. } => LogText::unmarked(masked),
        RedactOutcome::DropField => LogText::unmarked(b""),
    }
}

/// The body of one row: finished text, or text to mask while it is written.
enum RowBody<'a, 'c> {
    Text(LogText<'a>),
    Mask(LogText<'a>, &'c PiiFirewall, &'c mut PiiCache),
}

impl RowBody<'_, '_> {
    #[inline]
    fn write<const JSON: bool>(self, out: &mut Vec<u8>) {
        let start = out.len();
        let body = match self {
            Self::Text(body) => body,
            Self::Mask(mut body, pii, cache) => {
                if let Some((marks, at)) = body.marks {
                    let end = at + body.text.len();
                    if pii.is_email_only() {
                        if body.plain_ascii {
                            if !marks.any::<EMAIL_MARK>(at, end) {
                                cache.count_clean_body(body.text);
                                out.extend_from_slice(body.text);
                                return;
                            }
                        } else {
                            let (has_special, has_email) =
                                marks.any_two::<SPECIAL, EMAIL_MARK>(at, end);
                            if !has_special {
                                body.plain_ascii = true;
                                if !has_email {
                                    cache.count_clean_body(body.text);
                                    out.extend_from_slice(body.text);
                                    return;
                                }
                            } else if !has_email {
                                cache.count_clean_body(body.text);
                                push_part::<JSON>(out, body, 0..body.text.len());
                                return;
                            }
                        }
                    } else if !body.plain_ascii && !marks.any::<SPECIAL>(at, end) {
                        body.plain_ascii = true;
                    }
                }
                let mut masked = MaskedBody::<JSON> {
                    out: &mut *out,
                    start,
                    body,
                };
                match pii.mask_body(body.text, cache, &mut masked) {
                    RedactOutcome::Clean(_) => body,
                    RedactOutcome::Redacted { .. } => return,
                    RedactOutcome::DropField => return out.truncate(start),
                }
            }
        };
        push_part::<JSON>(out, body, 0..body.text.len());
    }

    /// Append the body as a `RowBinary` string: its length, then the text.
    #[inline]
    fn write_binary(self, out: &mut Vec<u8>) {
        let (Self::Text(body) | Self::Mask(body, ..)) = &self;
        let (start, likely) = (out.len(), body.text.len());
        encode_varint(likely as u64, out);
        let text = out.len();
        self.write::<false>(out);
        let end = out.len();
        if end - text == likely {
            return;
        }
        // Masking changed the length: put the right one in front.
        encode_varint((end - text) as u64, out);
        if out.len() - end == text - start {
            out.copy_within(end.., start);
            out.truncate(end);
        } else {
            let right = out.split_off(end);
            out.splice(start..text, right);
        }
    }
}

/// `a == b`, without a call for the short names and syslog headers that most logs have.
#[inline]
fn same_name(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.len() > 64 {
        return a == b;
    }
    if let (Some(a0), Some(b0), Some(a1), Some(b1)) = (
        a.first_chunk::<32>(),
        b.first_chunk::<32>(),
        a.last_chunk::<32>(),
        b.last_chunk::<32>(),
    ) {
        return a0 == b0 && a1 == b1;
    }
    if let (Some(a0), Some(b0), Some(a1), Some(b1)) = (
        a.first_chunk::<16>(),
        b.first_chunk::<16>(),
        a.last_chunk::<16>(),
        b.last_chunk::<16>(),
    ) {
        return a0 == b0 && a1 == b1;
    }
    if let (Some(a0), Some(b0), Some(a1), Some(b1)) = (
        a.first_chunk::<8>(),
        b.first_chunk::<8>(),
        a.last_chunk::<8>(),
        b.last_chunk::<8>(),
    ) {
        return a0 == b0 && a1 == b1;
    }
    a.iter().zip(b).all(|(a, b)| a == b)
}

/// Eight decimal digits of `v`, which is below 10^8.
#[inline]
const fn eight_digits(v: u64) -> [u8; 8] {
    let halves = (v / 10_000) | ((v % 10_000) << 32);
    let top = ((halves * 10_486) >> 20) & 0x0000_007f_0000_007f;
    let pairs = top + ((halves - top * 100) << 16);
    let tens = ((pairs * 103) >> 10) & 0x000f_000f_000f_000f;
    (tens + ((pairs - tens * 10) << 8) + 0x3030_3030_3030_3030).to_le_bytes()
}

#[inline]
fn push_u64_ascii(out: &mut Vec<u8>, v: u64) {
    const E8: u64 = 100_000_000;
    let mut digits = [b'0'; 24];
    digits[..8].copy_from_slice(&eight_digits(v / E8 / E8));
    digits[8..16].copy_from_slice(&eight_digits(v / E8 % E8));
    digits[16..].copy_from_slice(&eight_digits(v % E8));
    let first = digits.iter().position(|&d| d != b'0').unwrap_or(23);
    out.extend_from_slice(&digits[first..]);
}

/// Start a row with `{"timestamp_ns":` and the time, after `lead` if there is one.
#[inline]
fn push_row_start(out: &mut Vec<u8>, lead: Option<u8>, ts_ns: u64) {
    const E8: u64 = 100_000_000;
    let mut start = *b",{\"timestamp_ns\":0000000000000000000";
    // Any time from 2001 to 2286 has 19 digits.
    if (1_000_000_000_000_000_000..10_000_000_000_000_000_000).contains(&ts_ns) {
        start[17..20].copy_from_slice(&eight_digits(ts_ns / E8 / E8)[5..]);
        start[20..28].copy_from_slice(&eight_digits(ts_ns / E8 % E8));
        start[28..].copy_from_slice(&eight_digits(ts_ns % E8));
        if let Some(lead) = lead {
            start[0] = lead;
            out.extend_from_slice(&start);
        } else {
            out.extend_from_slice(&start[1..]);
        }
    } else {
        out.extend(lead);
        out.extend_from_slice(&start[1..17]);
        push_u64_ascii(out, ts_ns);
    }
}

/// Append a time in seconds with three decimals: the text that `{:.3}` gives for it as `f64`.
#[inline]
fn push_seconds(out: &mut Vec<u8>, ts_ns: u64) {
    #[allow(clippy::cast_precision_loss)]
    let secs = (ts_ns as f64) / 1_000_000_000.0;
    // With ten digits before the point, `secs` is `mantissa >> shift`.
    if (1e9..9e9).contains(&secs) {
        let bits = secs.to_bits();
        let mantissa = (bits & (u64::MAX >> 12)) | (1 << 52);
        let shift = 1075 - (bits >> 52);
        let (thousandths, rest) = (
            (mantissa * 1000) >> shift,
            (mantissa * 1000) & !(u64::MAX << shift),
        );
        let half = 1 << (shift - 1);
        if rest != half {
            let rounded = thousandths + u64::from(rest > half);
            let end = eight_digits(rounded % 100_000);
            let mut text = [0u8; 14];
            text[..8].copy_from_slice(&eight_digits(rounded / 100_000));
            text[8..10].copy_from_slice(&end[3..5]);
            text[10] = b'.';
            text[11..].copy_from_slice(&end[5..]);
            out.extend_from_slice(&text);
            return;
        }
    }
    let _ = write!(out, "{secs:.3}");
}

/// Cached UTC `YYYY-MM-DDTHH:MM:SS.` prefix matching `shape::iso_time` byte-for-byte.
#[derive(Debug, Default, Clone, Copy)]
struct IsoTimeCache {
    day: u64,
    sec: u64,
    prefix: [u8; 20],
    day_valid: bool,
    sec_valid: bool,
}

impl IsoTimeCache {
    #[inline]
    fn ensure_sec(&mut self, secs: u64) {
        if self.sec_valid && self.sec == secs {
            return;
        }
        let days = secs / 86_400;
        let rem = secs % 86_400;
        if !self.day_valid || self.day != days {
            let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
            let y = u64::try_from(y).unwrap_or(0);
            self.prefix[0] = b'0' + u8::try_from((y / 1000) % 10).unwrap_or(0);
            self.prefix[1] = b'0' + u8::try_from((y / 100) % 10).unwrap_or(0);
            self.prefix[2] = b'0' + u8::try_from((y / 10) % 10).unwrap_or(0);
            self.prefix[3] = b'0' + u8::try_from(y % 10).unwrap_or(0);
            self.prefix[4] = b'-';
            self.prefix[5] = b'0' + u8::try_from((m / 10) % 10).unwrap_or(0);
            self.prefix[6] = b'0' + u8::try_from(m % 10).unwrap_or(0);
            self.prefix[7] = b'-';
            self.prefix[8] = b'0' + u8::try_from((d / 10) % 10).unwrap_or(0);
            self.prefix[9] = b'0' + u8::try_from(d % 10).unwrap_or(0);
            self.prefix[10] = b'T';
            self.prefix[13] = b':';
            self.prefix[16] = b':';
            self.prefix[19] = b'.';
            self.day = days;
            self.day_valid = true;
        }
        let hh = rem / 3600;
        let mm = (rem % 3600) / 60;
        let ss = rem % 60;
        self.prefix[11] = b'0' + u8::try_from(hh / 10).unwrap_or(0);
        self.prefix[12] = b'0' + u8::try_from(hh % 10).unwrap_or(0);
        self.prefix[14] = b'0' + u8::try_from(mm / 10).unwrap_or(0);
        self.prefix[15] = b'0' + u8::try_from(mm % 10).unwrap_or(0);
        self.prefix[17] = b'0' + u8::try_from(ss / 10).unwrap_or(0);
        self.prefix[18] = b'0' + u8::try_from(ss % 10).unwrap_or(0);
        self.sec = secs;
        self.sec_valid = true;
    }

    /// Format `ns` into `dst` (at least 30 bytes) and return the written length (24, 27, or 30).
    #[inline]
    fn write_slice(&mut self, dst: &mut [u8], ns: u64) -> usize {
        let secs = ns / 1_000_000_000;
        let sub = ns % 1_000_000_000;
        let millis = sub / 1_000_000;
        let rest = sub % 1_000_000;
        self.ensure_sec(secs);
        dst[..20].copy_from_slice(&self.prefix);
        dst[20] = b'0' + u8::try_from(millis / 100).unwrap_or(0);
        dst[21] = b'0' + u8::try_from((millis / 10) % 10).unwrap_or(0);
        dst[22] = b'0' + u8::try_from(millis % 10).unwrap_or(0);
        if rest == 0 {
            dst[23] = b'Z';
            return 24;
        }
        if rest.is_multiple_of(1000) {
            let us = rest / 1000;
            dst[23] = b'0' + u8::try_from(us / 100).unwrap_or(0);
            dst[24] = b'0' + u8::try_from((us / 10) % 10).unwrap_or(0);
            dst[25] = b'0' + u8::try_from(us % 10).unwrap_or(0);
            dst[26] = b'Z';
            27
        } else {
            let hi = rest / 1000;
            let lo = rest % 1000;
            dst[23] = b'0' + u8::try_from(hi / 100).unwrap_or(0);
            dst[24] = b'0' + u8::try_from((hi / 10) % 10).unwrap_or(0);
            dst[25] = b'0' + u8::try_from(hi % 10).unwrap_or(0);
            dst[26] = b'0' + u8::try_from(lo / 100).unwrap_or(0);
            dst[27] = b'0' + u8::try_from((lo / 10) % 10).unwrap_or(0);
            dst[28] = b'0' + u8::try_from(lo % 10).unwrap_or(0);
            dst[29] = b'Z';
            30
        }
    }

    #[inline]
    fn push(&mut self, ns: u64, out: &mut Vec<u8>) {
        let mut buf = [0u8; 30];
        let len = self.write_slice(&mut buf, ns);
        out.extend_from_slice(&buf[..len]);
    }

    #[inline]
    fn date_bytes(&mut self, ns: u64) -> [u8; 10] {
        self.ensure_sec(ns / 1_000_000_000);
        let mut date = [0u8; 10];
        date.copy_from_slice(&self.prefix[..10]);
        date
    }
}

/// Owned masked field value used by document and template encoders on the general path.
enum MaskedField {
    Text(Vec<u8>),
    Any(Vec<u8>),
    RawJson { text: Vec<u8>, json: Vec<u8> },
}

impl MaskedField {
    fn text(&self) -> Cow<'_, [u8]> {
        match self {
            Self::Text(b) => Cow::Borrowed(b),
            Self::Any(a) => value_text(a),
            Self::RawJson { text, .. } => Cow::Borrowed(text),
        }
    }

    fn push_json(&self, out: &mut Vec<u8>) {
        match self {
            Self::Text(b) => push_json_bytes_lossy(out, b),
            Self::Any(a) => Value::Any(a).push_json(out),
            Self::RawJson { json, .. } => out.extend_from_slice(json),
        }
    }
}

fn collect_masked_fields(
    fields: &LogFields<'_>,
    masking: &mut Masking<'_>,
) -> Vec<(Vec<u8>, MaskedField)> {
    let masked_resource = masking.resource(fields.resource);
    let scoped = LogFields {
        resource: &masked_resource,
        ..*fields
    };
    let mut out = Vec::new();
    scoped.for_each(|name, value| match value {
        Value::Safe(b) => out.push((name.to_vec(), MaskedField::Text(b.to_vec()))),
        Value::Text(b) => {
            if let Some(text) = masking.field(name, Value::Text(b)) {
                out.push((name.to_vec(), MaskedField::Text(text.into_owned())));
            }
        }
        Value::Any(a) => {
            if let Some(any) = masking.any(name, a) {
                out.push((name.to_vec(), MaskedField::Any(any.into_owned())));
            }
        }
        Value::SafeAny(a) => out.push((name.to_vec(), MaskedField::Any(a.to_vec()))),
        Value::Tape(tape, fv) => {
            let text = Value::Tape(tape, fv).text().into_owned();
            let mut json = Vec::new();
            Value::Tape(tape, fv).push_json(&mut json);
            out.push((name.to_vec(), MaskedField::RawJson { text, json }));
        }
    });
    out
}

/// Resolve `${name}` matching `ExtractedLog::value_of` (`shape.rs`).
fn template_value<'a>(
    name: &str,
    ts_ns: u64,
    date_str: &'a str,
    svc: &'a str,
    sev: &'a str,
    masked_fields: &'a [(Vec<u8>, MaskedField)],
) -> Option<Cow<'a, str>> {
    match name {
        "service" | "service.name" => return Some(Cow::Borrowed(svc)),
        "severity" | "level" => return Some(Cow::Borrowed(sev)),
        _ => {}
    }
    if let Some(form) = time_form(name) {
        if form == "%Y-%m-%d" && !date_str.is_empty() {
            return Some(Cow::Borrowed(date_str));
        }
        let time = i64::try_from(ts_ns).ok()?;
        let mut text = String::new();
        std::fmt::Write::write_fmt(
            &mut text,
            format_args!("{}", DateTime::from_timestamp_nanos(time).format(form)),
        )
        .ok()?;
        return Some(Cow::Owned(text));
    }
    let field = field_in(name).as_bytes();
    masked_fields
        .iter()
        .find(|(k, _)| k.as_slice() == field)
        .map(|(_, val)| Cow::Owned(utf8_lossy(&val.text()).into_owned()))
}

fn direct_name_of(
    kind: DestinationKind,
    is_flat: bool,
    old: &[u8],
    taken_ddsource: bool,
    taken_ddtags: bool,
) -> Option<Cow<'_, [u8]>> {
    if old.is_empty() {
        return None;
    }
    if kind == DestinationKind::DatadogLogs {
        for &(from, to, taken) in &[
            (&b"dd.source"[..], &b"ddsource"[..], taken_ddsource),
            (&b"dd.tags"[..], &b"ddtags"[..], taken_ddtags),
        ] {
            if old == from {
                return (!taken).then_some(Cow::Borrowed(to));
            }
            if is_inside(old, from) {
                let rest = &old[from.len()..];
                if number_first(&rest[1..]).is_some() {
                    return Some(Cow::Owned([to, rest].concat()));
                }
            }
        }
    }
    let is_search = matches!(
        kind,
        DestinationKind::ElasticBulk | DestinationKind::Opensearch
    );
    if is_search && is_flat && old == b"es.index" {
        return None;
    }
    Some(Cow::Borrowed(old))
}

fn write_bulk_action(
    doc: &DirectDocConfig,
    ts_ns: u64,
    svc: &[u8],
    sev_text: &[u8],
    masked_fields: &[(Vec<u8>, MaskedField)],
    iso: &mut IsoTimeCache,
    out: &mut Vec<u8>,
) {
    let prefix: &[u8] = if doc.is_data_stream.is_so() {
        b"{\"create\":{\"_index\":"
    } else {
        b"{\"index\":{\"_index\":"
    };
    out.extend_from_slice(prefix);
    if doc.index_mode == IndexMode::Static {
        out.extend_from_slice(&doc.static_index_tail);
        return;
    }
    let svc_str = utf8_lossy(if svc.is_empty() { b"unknown" } else { svc });
    let sev_str = utf8_lossy(sev_text);
    let date_buf = (doc.index_mode != IndexMode::ServiceOnly).then(|| iso.date_bytes(ts_ns));
    let date_str = date_buf
        .as_ref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let resolved = interpolate_template(
        &doc.bulk_index,
        |k| template_value(k, ts_ns, date_str, &svc_str, &sev_str, masked_fields),
        "hallow-logs",
    )
    .to_lowercase();
    push_json_bytes_lossy(out, resolved.as_bytes());
    out.extend_from_slice(b"}}\n");
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn write_direct_document(
    doc: &DirectDocConfig,
    doc_ts_ns: u64,
    sev_num: u8,
    sev_text: &[u8],
    svc: &[u8],
    body: &[u8],
    masked_fields: &[(Vec<u8>, MaskedField)],
    iso: &mut IsoTimeCache,
    out: &mut Vec<u8>,
) {
    let is_datadog = doc.kind == DestinationKind::DatadogLogs;
    let is_flat = doc.is_flat;
    let [time_key, svc_key, sev_key, text_key] = match doc.kind {
        DestinationKind::ElasticBulk if is_flat => {
            ["@timestamp", "service.name", "log.level", "message"]
        }
        DestinationKind::ElasticBulk => ["@timestamp", "service", "log.level", "message"],
        DestinationKind::Opensearch => ["@timestamp", "service", "severity", "body"],
        DestinationKind::DatadogLogs => ["timestamp", "service", "status", "message"],
        _ => ["timestamp", "service", "severity", "message"],
    };
    let sev_num_key = if doc.kind == DestinationKind::Opensearch && !doc.is_own {
        "severity_number"
    } else {
        ""
    };
    let doc_fields = if doc.kind == DestinationKind::Loki && doc.fields_name == LOKI_METADATA {
        ""
    } else {
        doc.fields_name.as_str()
    };

    let mut time = doc_ts_ns;
    let body_str = utf8_lossy(body);
    let svc_str = utf8_lossy(if svc.is_empty() { b"unknown" } else { svc });
    let sev_str = utf8_lossy(sev_text);
    let mut text = (!text_key.is_empty() && !body_str.is_empty()).then_some(&*body_str);
    let mut members = if is_flat && body_str.starts_with('{') {
        members_of(&body_str)
    } else {
        Vec::new()
    };
    let is_object = !members.is_empty();
    let taken_ddsource = is_datadog && masked_fields.iter().any(|(n, _)| n == b"ddsource");
    let taken_ddtags = is_datadog && masked_fields.iter().any(|(n, _)| n == b"ddtags");

    let mut row = Members::default();
    let mut inside = Members::default();
    let mut host = String::new();
    let mut has_service = svc_str != "unknown";

    for (old, val) in masked_fields {
        let old = old.as_slice();
        if is_datadog && host.is_empty() && matches!(old, b"host" | b"host.name") {
            host = utf8_lossy(&val.text()).into_owned();
        }
        if matches!(old, b"es.index" | b"fluent.tag" | b"agent.type") {
            let text = val.text();
            let named_so = utf8_lossy(&text);
            has_service &= svc_str != named_so
                && (old != b"es.index" || svc_str != service_of_index(&named_so));
        }
        members.retain(|member| !is_part_of(old, member.as_bytes()));
        let Some(name) = direct_name_of(doc.kind, is_flat, old, taken_ddsource, taken_ddtags)
        else {
            continue;
        };
        let is_id = matches!(old, b"trace_id" | b"span_id")
            || matches!(name.as_ref(), b"trace_id" | b"span_id");
        if doc_fields.is_empty() && !is_id {
            continue;
        }
        if !is_id && !is_flat {
            inside.add(&name, |dst| val.push_json(dst));
            continue;
        }
        let is = |part: &str| name.as_ref() == part.as_bytes();
        if is(time_key)
            && let Some(own) = time_in(&val.text())
        {
            time = own;
            continue;
        }
        if is(text_key) && text.is_some_and(|t| is_member(text_key, t)) {
            text = None;
        }
        let is_taken = is(time_key)
            || (is(text_key) && text.is_some())
            || (is_datadog && (is(svc_key) || is(sev_key)));
        let name = if is_taken {
            Cow::Owned([b"attributes.", name.as_ref()].concat())
        } else {
            name
        };
        row.add(&name, |dst| val.push_json(dst));
    }
    if is_object && members.is_empty() {
        text = None;
    }
    row.end_list();

    let mut first = Members::default();
    if !time_key.is_empty() {
        let dst = first.begin(time_key.as_bytes());
        dst.push(b'"');
        iso.push(time, dst);
        dst.push(b'"');
    }
    if let Some(text) = text {
        first.add_text(text_key, text);
    }
    if !inside.is_empty() {
        let object = inside.into_object();
        row.begin(doc_fields.as_bytes()).extend_from_slice(&object);
    }

    let svc_part =
        (!svc_key.is_empty() && (has_service || !doc.is_own)).then_some((svc_key, &*svc_str));
    let sev_part = (!sev_key.is_empty()).then_some((sev_key, &*sev_str));
    let of_log = [svc_part, sev_part].into_iter().flatten();
    if is_datadog {
        for (name, val) in of_log {
            first.add_text(name, val);
        }
        for (name, val) in [("ddsource", "hallow"), ("hostname", host.as_str())] {
            if !val.is_empty() && !row.has(name) {
                row.add_text(name, val);
            }
        }
    } else {
        for (name, val) in of_log {
            row.add_if_new(name, val, &first);
        }
    }
    if !sev_num_key.is_empty() && !(doc.is_own && (sev_num == 0 || row.has(sev_num_key))) {
        push_u64_ascii(row.begin(sev_num_key.as_bytes()), u64::from(sev_num));
    }
    if let Some(stream_tmpl) = &doc.stream_template
        && !row.has("data_stream")
        && !row.has("data_stream.dataset")
    {
        let date_buf = iso.date_bytes(doc_ts_ns);
        let date_str = std::str::from_utf8(&date_buf).unwrap_or("");
        if let Some(name) = fill(stream_tmpl, |k| {
            template_value(k, doc_ts_ns, date_str, &svc_str, &sev_str, masked_fields)
        }) {
            let parts: Vec<&str> = name.split('-').collect();
            if let [kind, set, space] = parts.as_slice() {
                let mut ds = Members::default();
                for (k, v) in [("type", *kind), ("dataset", *set), ("namespace", *space)] {
                    ds.add_text(k, v);
                }
                row.begin(b"data_stream")
                    .extend_from_slice(&ds.into_object());
            }
        }
    }
    first.text.append(&mut row.text);
    out.extend_from_slice(&first.into_object());
}

// ============================================================================
// Direct Per-Destination Batch Session
// ============================================================================

/// A finished, encoded HTTP batch ready to hand directly to `DestinationRouter`.
#[derive(Debug, Clone)]
pub struct ReadyDirectBatch {
    pub dest_idx: usize,
    pub batch: EncodedHttpBatch,
    pub batch_uid: u64,
}

/// The encoded part of a row that depends only on the service and the severity. Logs repeat
/// these all the time, so each destination keeps a few.
#[derive(Debug, Default)]
struct RowMiddle {
    /// The source and the source type of a log from Splunk.
    of_splunk: [Vec<u8>; 2],
    service: Vec<u8>,
    severity_text: Vec<u8>,
    severity_number: u8,
    /// The encoded part, filled up to at least 64 bytes.
    encoded: Vec<u8>,
    /// Bytes of `encoded` that belong to the row.
    len: usize,
}

impl RowMiddle {
    /// Append the encoded part. Short ones are copied as one block, which needs no call.
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        let end = out.len() + self.len;
        match self.encoded.first_chunk::<64>() {
            Some(block) if self.len <= 64 => out.extend_from_slice(block),
            _ => out.extend_from_slice(&self.encoded),
        }
        out.truncate(end);
    }
}

const ROW_MIDDLES: usize = 16;
/// Longer names are encoded every time, so that they do not hold on to memory.
const MAX_KEPT_NAME_BYTES: usize = 128;

/// What of a log is not masked yet.
#[derive(Clone, Copy, Default)]
struct Unmasked {
    body: bool,
    fields: bool,
}

/// What masks a row while it is written.
#[derive(Default)]
struct Masking<'c> {
    with: Option<(&'c PiiFirewall, &'c mut PiiCache)>,
    body: bool,
    fields: bool,
}

impl Masking<'_> {
    /// The text of a field as it may be sent, or nothing when it has to go.
    #[inline]
    fn field<'a>(&mut self, name: &[u8], value: Value<'a>) -> Option<Cow<'a, [u8]>> {
        match &mut self.with {
            Some((pii, cache)) if self.fields => pii.mask_value(name, value, cache),
            _ => Some(value.text()),
        }
    }

    /// Whether an OTLP `AnyValue` is a number that needs no masking.
    #[inline]
    fn is_safe(&self, value: &[u8]) -> bool {
        match &self.with {
            Some((pii, _)) if self.fields => pii.is_safe_number(value),
            _ => is_number(value),
        }
    }

    /// The same for an OTLP `AnyValue`, which stays one.
    #[inline]
    fn any<'a>(&mut self, name: &[u8], value: &'a [u8]) -> Option<Cow<'a, [u8]>> {
        match &mut self.with {
            Some((pii, cache)) if self.fields => pii.mask_any(name, value, cache),
            _ => Some(Cow::Borrowed(value)),
        }
    }

    fn resource<'a>(&mut self, resource: &'a [u8]) -> Cow<'a, [u8]> {
        match &mut self.with {
            Some((pii, cache)) => Cow::Owned(pii.redact_resource(resource, cache)),
            _ => Cow::Borrowed(resource),
        }
    }

    fn scope<'a>(&mut self, scope: &'a [u8]) -> Cow<'a, [u8]> {
        match &mut self.with {
            Some((pii, cache)) => Cow::Owned(pii.redact_scope(scope, cache)),
            _ => Cow::Borrowed(scope),
        }
    }
}

/// Fields that many logs have in common, as they are and encoded.
#[derive(Debug, Default)]
struct KeptFields {
    raw: Vec<u8>,
    text: FieldsText,
    kept: bool,
    masked: bool,
}

impl KeptFields {
    /// More than this is encoded every time, so that it does not hold on to memory.
    const MAX_BYTES: usize = 8192;

    /// Whether `raw` has to be encoded.
    #[inline]
    fn is_new(&mut self, raw: &[u8], masked: bool) -> bool {
        // (`==` is very slow for two empty slices on some processors)
        if self.kept && self.masked == masked && same_name(&self.raw, raw) {
            return false;
        }
        self.masked = masked;
        self.text.clear();
        self.raw.clear();
        self.kept = raw.len() <= Self::MAX_BYTES;
        if self.kept {
            self.raw.extend_from_slice(raw);
        }
        true
    }
}

/// The fields in a syslog header, as they are and encoded.
#[derive(Debug, Default)]
struct KeptHeader {
    raw: Vec<u8>,
    numbers: Option<SyslogNumbers>,
    masked: bool,
    /// Non-empty header fields not in `pii.skip_fields` (for `tally.fields` on cache hits).
    pii_fields: u8,
    text: FieldsText,
    /// What a row gets when it has no other fields.
    alone: Vec<u8>,
}

/// The headers of logs that came before. Most logs have one that is among them.
#[derive(Debug, Default)]
struct KeptHeaders {
    /// A header is in one of two places next to each other.
    places: Vec<KeptHeader>,
    /// How many had to go for another one since `places` became this long.
    replaced: usize,
    /// Place of the last header, which consecutive logs often repeat.
    last: usize,
}

#[derive(Clone, Copy)]
enum HeaderStyle<'a> {
    Form(&'a FieldsForm),
    Datadog(&'a str),
}

impl KeptHeaders {
    const FEWEST: usize = 16;
    const MOST: usize = 2048;

    #[inline]
    #[allow(clippy::cast_possible_truncation)]
    fn hash(raw: &[u8]) -> usize {
        let (words, rest) = raw.as_chunks::<8>();
        let mut last = [0; 8];
        last[..rest.len()].copy_from_slice(rest);
        let hash = words
            .iter()
            .chain([&last])
            .fold(raw.len() as u64, |hash, word| {
                (hash.rotate_left(23) ^ u64::from_le_bytes(*word))
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            });
        (hash >> 32) as usize
    }

    /// Where `header` is, with its fields encoded.
    #[inline]
    fn find(
        &mut self,
        form: &FieldsForm,
        header: &SyslogHeader<'_>,
        masking: &mut Masking<'_>,
    ) -> usize {
        self.find_styled(HeaderStyle::Form(form), header, masking).0
    }

    /// Same as [`Self::find`], also returning whether the entry came from cache.
    #[inline]
    fn find_with_hit(
        &mut self,
        form: &FieldsForm,
        header: &SyslogHeader<'_>,
        masking: &mut Masking<'_>,
    ) -> (usize, bool) {
        self.find_styled(HeaderStyle::Form(form), header, masking)
    }

    /// Where `header` is, encoded with Datadog fields, `ddsource`, and `hostname`.
    #[inline]
    fn find_datadog(
        &mut self,
        fields_name: &str,
        header: &SyslogHeader<'_>,
        masking: &mut Masking<'_>,
    ) -> usize {
        self.find_styled(HeaderStyle::Datadog(fields_name), header, masking)
            .0
    }

    #[inline]
    fn find_styled(
        &mut self,
        style: HeaderStyle<'_>,
        header: &SyslogHeader<'_>,
        masking: &mut Masking<'_>,
    ) -> (usize, bool) {
        if let Some(kept) = self.places.get(self.last)
            && same_name(&kept.raw, header.words)
            && kept.numbers == header.numbers
            && kept.masked == masking.fields
        {
            return (self.last, true);
        }
        let hash = Self::hash(header.words);
        let first = hash & self.places.len().wrapping_sub(1);
        let found = [first, first ^ 1].into_iter().find(|&at| {
            self.places.get(at).is_some_and(|kept| {
                same_name(&kept.raw, header.words)
                    && kept.numbers == header.numbers
                    && kept.masked == masking.fields
            })
        });
        let (at, hit) = match found {
            Some(at) => (at, true),
            None => (self.add_styled(hash, style, header, masking), false),
        };
        self.last = at;
        (at, hit)
    }

    #[cold]
    fn add_styled(
        &mut self,
        hash: usize,
        style: HeaderStyle<'_>,
        header: &SyslogHeader<'_>,
        masking: &mut Masking<'_>,
    ) -> usize {
        if self.places.is_empty() || self.replaced > self.places.len() {
            self.replaced = 0;
            if self.places.len() < Self::MOST {
                let more = (self.places.len() * 2).max(Self::FEWEST);
                let old = std::mem::take(&mut self.places);
                self.places.resize_with(more, KeptHeader::default);
                for kept in old {
                    let at = self.place(Self::hash(&kept.raw));
                    self.places[at] = kept;
                }
            }
        }
        let at = self.place(hash);
        self.replaced += usize::from(!self.places[at].raw.is_empty());
        Self::encode_styled(&mut self.places[at], style, header, masking);
        at
    }

    /// Where a new header goes: to a free place if there is one.
    fn place(&self, hash: usize) -> usize {
        let first = hash & (self.places.len() - 1);
        [first, first ^ 1]
            .into_iter()
            .find(|&at| self.places[at].raw.is_empty())
            .unwrap_or(first ^ (self.replaced & 1))
    }

    #[cold]
    fn encode_styled(
        kept: &mut KeptHeader,
        style: HeaderStyle<'_>,
        header: &SyslogHeader<'_>,
        masking: &mut Masking<'_>,
    ) {
        kept.text.clear();
        kept.alone.clear();
        kept.pii_fields = 0;
        let mut keep = true;
        match style {
            HeaderStyle::Form(form) => {
                let mut pii_fields = 0u8;
                header.for_each(|name, value| {
                    if !value.text().is_empty()
                        && masking
                            .with
                            .as_ref()
                            .is_some_and(|(pii, _)| !pii.is_skipped_key(name))
                    {
                        pii_fields = pii_fields.saturating_add(1);
                    }
                    let text = masking.field(name, value);
                    // (what was masked is masked and counted again for the next log)
                    keep &= matches!(text, Some(Cow::Borrowed(_)));
                    if let Some(text) = text {
                        form.add(&mut kept.text, name, &text);
                    }
                });
                kept.pii_fields = pii_fields;
                form.write(&[&kept.text], &mut kept.alone);
            }
            HeaderStyle::Datadog(fields_name) => {
                let is_flat = fields_name == NEXT_TO_TEXT;
                let mut host = Vec::new();
                let mut inside = Vec::new();
                header.for_each(|name, value| {
                    let text = masking.field(name, value);
                    keep &= matches!(text, Some(Cow::Borrowed(_)));
                    let Some(text) = text else {
                        return;
                    };
                    if host.is_empty() && matches!(name, b"host" | b"host.name") && !text.is_empty()
                    {
                        host.extend_from_slice(&text);
                    }
                    if is_flat {
                        kept.alone.push(b',');
                        push_json_bytes_lossy(&mut kept.alone, name);
                        kept.alone.push(b':');
                        push_json_bytes_lossy(&mut kept.alone, &text);
                    } else if !fields_name.is_empty() {
                        inside.push(if inside.is_empty() { b'{' } else { b',' });
                        push_json_bytes_lossy(&mut inside, name);
                        inside.push(b':');
                        push_json_bytes_lossy(&mut inside, &text);
                    }
                });
                if !inside.is_empty() {
                    inside.push(b'}');
                    kept.alone.push(b',');
                    push_json_bytes_lossy(&mut kept.alone, fields_name.as_bytes());
                    kept.alone.push(b':');
                    kept.alone.extend_from_slice(&inside);
                }
                kept.alone.extend_from_slice(b",\"ddsource\":\"hallow\"");
                if !host.is_empty() {
                    kept.alone.extend_from_slice(b",\"hostname\":");
                    push_json_bytes_lossy(&mut kept.alone, &host);
                }
            }
        }
        kept.raw.clear();
        kept.numbers = header.numbers;
        kept.masked = masking.fields;
        if keep {
            kept.raw.extend_from_slice(header.words);
        }
    }
}

/// Encodes the fields of the rows of one destination.
#[derive(Debug, Default)]
struct RowFields {
    /// Those that only this row has.
    own: FieldsText,
    headers: KeptHeaders,
    /// Separate syslog header cache for direct typed rows so cached headers do not mask
    /// first-seen scans on unmatched rows that use `RowFields::write`.
    typed_headers: KeptHeaders,
    record: KeptFields,
    /// Those that pipelines made.
    made: FieldsText,
    resource: KeptFields,
    /// Two of the fields in `record` and `resource` may have the same name.
    may_repeat: bool,
}

impl RowFields {
    #[inline]
    fn write(
        &mut self,
        form: &FieldsForm,
        fields: &LogFields<'_>,
        masking: &mut Masking<'_>,
        out: &mut Vec<u8>,
    ) {
        if !form.is_on() {
            form.write(&[], out);
            return;
        }
        // Plain syslog rows have distinct header names and nothing else to merge or deduplicate.
        if let Some(syslog) = fields.syslog
            && (1..=MAX_KEPT_NAME_BYTES).contains(&syslog.words.len())
            && fields.trace_id.is_empty()
            && fields.span_id.is_empty()
            && fields.list.is_empty()
            && fields.own.is_empty()
            && fields.record.is_empty()
            && fields.resource.is_empty()
            && fields.tape.is_none()
        {
            let at = self.headers.find(form, syslog, masking);
            out.extend_from_slice(&self.headers.places[at].alone);
            return;
        }
        // Tape-only rows (e.g. log_types / pipelines) write straight to `out` with one reserve.
        if let Some((tape, event)) = fields.tape
            && fields.trace_id.is_empty()
            && fields.span_id.is_empty()
            && fields.list.is_empty()
            && fields.own.is_empty()
            && fields.syslog.is_none()
            && fields.record.is_empty()
            && fields.resource.is_empty()
        {
            form.write_tape_fields_direct(tape, event, out);
            return;
        }
        self.write_all(form, fields, masking, out);
    }

    fn write_all(
        &mut self,
        form: &FieldsForm,
        fields: &LogFields<'_>,
        masking: &mut Masking<'_>,
        out: &mut Vec<u8>,
    ) {
        self.own.clear();
        self.made.clear();
        let new_record = self.record.is_new(fields.record, masking.fields);
        let new_resource = self.resource.is_new(fields.resource, true);
        if new_record || new_resource {
            self.may_repeat = fields.may_repeat();
        }
        if self.may_repeat || fields.tape_may_repeat() {
            (self.record.kept, self.resource.kept) = (false, false);
            let resource = &masking.resource(fields.resource);
            LogFields {
                resource,
                ..*fields
            }
            .for_each(|name, value| {
                if let Some(text) = masking.field(name, value) {
                    form.add(&mut self.own, name, &text);
                }
            });
            return form.write(&[&self.own], out);
        }

        fields.for_each_id(|name, id| form.add(&mut self.own, name, id));
        if let Some((tape, event)) = fields.tape {
            form.add_tape_fields(&mut self.made, tape, event);
        }
        let header = self.add_own(form, fields, masking);
        let header = header.map(|at| &self.headers.places[at]);
        if new_record {
            for_each_attribute(fields.record, RECORD_ATTRIBUTES, |name, value| {
                let text = masking.field(name, Value::Any(value));
                // (what was masked is masked and counted again for the next log)
                self.record.kept &=
                    masking.is_safe(value) || matches!(text, Some(Cow::Borrowed(_)));
                if let Some(text) = text {
                    form.add(&mut self.record.text, name, &text);
                }
            });
        }
        if new_resource {
            for_each_resource_attribute(&masking.resource(fields.resource), |name, value| {
                form.add(&mut self.resource.text, name, &value_text(value));
            });
        }
        let others = [
            &self.own,
            &self.record.text,
            &self.made,
            &self.resource.text,
        ];
        match header {
            Some(header) if others.iter().all(|text| text.is_empty()) => {
                out.extend_from_slice(&header.alone);
            }
            Some(header) => {
                let [own, record, made, resource] = others;
                form.write(&[own, &header.text, record, made, resource], out);
            }
            None => form.write(&others, out),
        }
    }

    /// Encode what the source has at hand. Returns where the syslog header is if that is kept.
    #[inline]
    fn add_own(
        &mut self,
        form: &FieldsForm,
        fields: &LogFields<'_>,
        masking: &mut Masking<'_>,
    ) -> Option<usize> {
        for (name, text) in fields.own {
            form.add(&mut self.own, name, text.as_bytes());
        }
        for (name, text) in fields.list {
            if let Some(text) = masking.field(name, Value::Text(text)) {
                form.add(&mut self.own, name, &text);
            }
        }
        let syslog = fields.syslog?;
        if (1..=MAX_KEPT_NAME_BYTES).contains(&syslog.words.len()) {
            return Some(self.headers.find(form, syslog, masking));
        }
        syslog.for_each(|name, value| {
            if let Some(text) = masking.field(name, value) {
                form.add(&mut self.own, name, &text);
            }
        });
        None
    }

    /// The attributes of an OTLP `LogRecord`, in parts because many logs have some in common.
    #[inline]
    fn attributes(&mut self, fields: &LogFields<'_>, masking: &mut Masking<'_>) -> [&[u8]; 3] {
        self.own.clear();
        if fields.tape.is_some() {
            append_attributes(fields, masking, self.own.members_mut());
            return [self.own.members(), &[], &[]];
        }
        let header = self.add_own(&FieldsForm::Otlp, fields, masking);
        if self.record.is_new(fields.record, masking.fields) {
            for_each_attribute(fields.record, RECORD_ATTRIBUTES, |name, value| {
                let value = masking.any(name, value);
                // (what was masked is masked and counted again for the next log)
                self.record.kept &= matches!(value, Some(Cow::Borrowed(_)));
                if let Some(value) = value {
                    append_any(name, &value, self.record.text.members_mut());
                }
            });
        }
        let header = header.map(|at| self.headers.places[at].text.members());
        [
            self.own.members(),
            header.unwrap_or_default(),
            self.record.text.members(),
        ]
    }
}

/// Maximum open streams in the flat cache-hot table before switching to `BTreeMap` grouping.
const MAX_SMALL_LOKI_STREAMS: usize = 32;
/// Hard ceiling on distinct open streams in one Loki batch to bound memory.
const MAX_LOKI_BATCH_STREAMS: usize = 512;

#[derive(Debug, Clone, Copy)]
struct LokiEntry {
    ts_ns: u64,
    start: usize,
    end: usize,
}

#[derive(Debug, Default)]
struct LokiStreamBody {
    stream_json: Vec<u8>,
    entries: Vec<LokiEntry>,
    last_ts: u64,
    is_sorted: bool,
    active: bool,
}

impl LokiStreamBody {
    fn new(stream_json: Vec<u8>) -> Self {
        Self {
            stream_json,
            entries: Vec::new(),
            last_ts: 0,
            is_sorted: true,
            active: false,
        }
    }

    fn push(&mut self, entry: LokiEntry) {
        if !self.entries.is_empty() && entry.ts_ns < self.last_ts {
            self.is_sorted = false;
        }
        self.last_ts = entry.ts_ns;
        self.entries.push(entry);
        self.active = true;
    }
}

#[derive(Debug)]
struct LokiSmallStream {
    labels: Vec<(String, String)>,
    body: LokiStreamBody,
}

#[derive(Debug)]
enum LokiUndoTarget {
    Small(usize),
    Overflow(Vec<(String, String)>),
}

#[derive(Debug)]
struct LokiUndo {
    target: LokiUndoTarget,
    was_new_stream: bool,
    prev_last_ts: u64,
    prev_sorted: bool,
    prev_exact_bytes: usize,
}

/// Bounded per-batch stream grouper for Grafana Loki `/loki/api/v1/push`.
#[derive(Debug, Default)]
struct LokiStreams {
    small: Vec<LokiSmallStream>,
    overflow: Option<BTreeMap<Vec<(String, String)>, LokiStreamBody>>,
    active_streams: usize,
    last_small: usize,
    exact_bytes: usize,
    last_undo: Option<LokiUndo>,
    fast_active: bool,
    fast_labels: Vec<(String, String)>,
    fast_stream_json: Vec<u8>,
    fast_entries: Vec<LokiEntry>,
    fast_last_ts: u64,
}

#[inline]
const fn u64_digits_or_now(ts_ns: u64) -> usize {
    if ts_ns == 0 {
        19
    } else {
        (ts_ns.ilog10() as usize) + 1
    }
}

fn encode_loki_stream_json(labels: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(labels.len() * 24 + 2);
    for (i, (k, v)) in labels.iter().enumerate() {
        out.push(if i == 0 { b'{' } else { b',' });
        push_json_bytes_lossy(&mut out, k.as_bytes());
        out.push(b':');
        push_json_bytes_lossy(&mut out, v.as_bytes());
    }
    out.push(b'}');
    out
}

fn loki_default_labels(svc: &str, sev: &str) -> Vec<(String, String)> {
    let svc = if svc.is_empty() { "hallow" } else { svc };
    let sev = if sev.is_empty() { "INFO" } else { sev };
    vec![
        ("service".to_owned(), svc.to_owned()),
        ("level".to_owned(), sev.to_owned()),
    ]
}

fn resolve_loki_labels(
    loki: &DirectLokiConfig,
    ts_ns: u64,
    svc: &str,
    sev: &str,
    masked_fields: &[(Vec<u8>, MaskedField)],
    iso: &mut IsoTimeCache,
) -> Vec<(String, String)> {
    if loki.labels.is_empty() {
        return loki_default_labels(svc, sev);
    }
    let time = if ts_ns == 0 && loki.labels_need_time {
        unix_now_ns()
    } else {
        ts_ns
    };
    let date_buf = loki.labels_need_time.then(|| iso.date_bytes(time));
    let date_str = date_buf
        .as_ref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let mut named = Vec::with_capacity(loki.labels.len());
    for (k, tmpl) in &loki.labels {
        if let Some(val) = fill(tmpl, |name| {
            template_value(name, time, date_str, svc, sev, masked_fields)
        }) {
            named.push((k.clone(), val));
        }
    }
    if named.is_empty() {
        return loki_default_labels(svc, sev);
    }
    named
}

impl LokiStreams {
    #[inline]
    const fn is_fast_active(&self) -> bool {
        self.fast_active
    }

    #[inline]
    fn is_fast_same_stream(&self, labels: &[(String, String)]) -> bool {
        self.fast_active && self.fast_labels.as_slice() == labels
    }

    #[inline]
    const fn stream_count(&self) -> usize {
        if self.fast_active {
            1
        } else {
            self.active_streams
        }
    }

    #[inline]
    const fn exact_bytes(&self) -> usize {
        self.exact_bytes
    }

    fn begin_fast(&mut self, labels: &[(String, String)], stream_json: &[u8]) {
        self.fast_active = true;
        self.fast_labels.clear();
        self.fast_labels.extend_from_slice(labels);
        self.fast_stream_json.clear();
        self.fast_stream_json.extend_from_slice(stream_json);
        self.fast_entries.clear();
        self.fast_last_ts = 0;
    }

    #[inline]
    fn push_fast_entry(&mut self, ts_ns: u64, start: usize, end: usize) {
        self.fast_last_ts = ts_ns;
        self.fast_entries.push(LokiEntry { ts_ns, start, end });
    }

    fn finish_fast(&mut self) {
        self.fast_active = false;
        self.fast_entries.clear();
        self.fast_last_ts = 0;
    }

    /// Move single-stream fast entries into the multi-stream table without copying payload bytes.
    #[cold]
    fn demote_fast_to_slow(&mut self) {
        if !self.fast_active {
            return;
        }
        self.fast_active = false;
        let entries = std::mem::take(&mut self.fast_entries);
        if entries.is_empty() {
            return;
        }
        let labels = std::mem::take(&mut self.fast_labels);
        let stream_json = std::mem::take(&mut self.fast_stream_json);
        let stream_len = stream_json.len();
        let last_ts = self.fast_last_ts;
        let mut bytes = 14 + 23 + stream_len;
        for (i, e) in entries.iter().enumerate() {
            bytes += usize::from(i > 0) + 5 + u64_digits_or_now(e.ts_ns) + (e.end - e.start);
        }
        let idx = if let Some(idx) = self.small.iter().position(|s| s.labels == labels) {
            idx
        } else {
            if self.small.len() >= MAX_SMALL_LOKI_STREAMS {
                self.small.clear();
            }
            self.small.push(LokiSmallStream {
                labels,
                body: LokiStreamBody::new(stream_json),
            });
            self.small.len() - 1
        };
        let body = &mut self.small[idx].body;
        body.entries = entries;
        body.last_ts = last_ts;
        body.is_sorted = true;
        body.active = true;
        self.last_small = idx;
        self.active_streams = 1;
        self.exact_bytes = bytes;
        self.last_undo = None;
    }

    #[inline]
    fn matches_default(labels: &[(String, String)], svc: &str, sev: &str) -> bool {
        matches!(
            labels,
            [(k0, v0), (k1, v1)] if k0 == "service" && v0 == svc && k1 == "level" && v1 == sev
        )
    }

    fn add_default(&mut self, svc: &str, sev: &str, entry: LokiEntry) {
        let svc = if svc.is_empty() { "hallow" } else { svc };
        let sev = if sev.is_empty() { "INFO" } else { sev };
        if self.overflow.is_none() {
            if let Some(s) = self.small.get(self.last_small)
                && Self::matches_default(&s.labels, svc, sev)
            {
                self.push_small(self.last_small, entry);
                return;
            }
            if let Some(idx) = self
                .small
                .iter()
                .position(|s| Self::matches_default(&s.labels, svc, sev))
            {
                self.last_small = idx;
                self.push_small(idx, entry);
                return;
            }
        }
        self.add_labels(loki_default_labels(svc, sev), entry);
    }

    fn add_labels(&mut self, labels: Vec<(String, String)>, entry: LokiEntry) {
        if self.overflow.is_none() {
            if let Some(s) = self.small.get(self.last_small)
                && s.labels == labels
            {
                self.push_small(self.last_small, entry);
                return;
            }
            if let Some(idx) = self.small.iter().position(|s| s.labels == labels) {
                self.last_small = idx;
                self.push_small(idx, entry);
                return;
            }
            if self.small.len() < MAX_SMALL_LOKI_STREAMS {
                let stream_json = encode_loki_stream_json(&labels);
                self.small.push(LokiSmallStream {
                    labels,
                    body: LokiStreamBody::new(stream_json),
                });
                let idx = self.small.len() - 1;
                self.last_small = idx;
                self.push_small(idx, entry);
                return;
            }
            // Drop any stale inactive stream slot from previous batches before falling back.
            if let Some(slot) = self.small.iter().position(|s| !s.body.active) {
                let stream_json = encode_loki_stream_json(&labels);
                self.small[slot] = LokiSmallStream {
                    labels,
                    body: LokiStreamBody::new(stream_json),
                };
                self.last_small = slot;
                self.push_small(slot, entry);
                return;
            }
            self.promote_to_overflow();
        }
        self.push_overflow(labels, entry);
    }

    fn push_small(&mut self, idx: usize, entry: LokiEntry) {
        let prev_exact_bytes = self.exact_bytes;
        let body = &mut self.small[idx].body;
        let was_new_stream = !body.active;
        let prev_last_ts = body.last_ts;
        let prev_sorted = body.is_sorted;
        let first_entry = body.entries.is_empty();
        if was_new_stream {
            if self.active_streams == 0 {
                self.exact_bytes = 14 + 23 + body.stream_json.len();
            } else {
                self.exact_bytes += 24 + body.stream_json.len();
            }
            self.active_streams += 1;
        }
        self.exact_bytes += usize::from(!first_entry)
            + 5
            + u64_digits_or_now(entry.ts_ns)
            + (entry.end - entry.start);
        body.push(entry);
        self.last_undo = Some(LokiUndo {
            target: LokiUndoTarget::Small(idx),
            was_new_stream,
            prev_last_ts,
            prev_sorted,
            prev_exact_bytes,
        });
    }

    #[cold]
    fn promote_to_overflow(&mut self) {
        let mut map = BTreeMap::new();
        for stream in self.small.drain(..) {
            if stream.body.active {
                map.insert(stream.labels, stream.body);
            }
        }
        self.last_small = 0;
        self.overflow = Some(map);
    }

    fn push_overflow(&mut self, labels: Vec<(String, String)>, entry: LokiEntry) {
        let prev_exact_bytes = self.exact_bytes;
        let map = self.overflow.get_or_insert_with(BTreeMap::new);
        let was_new_stream = !map.contains_key(&labels);
        let key_for_undo = labels.clone();
        let body = map
            .entry(labels)
            .or_insert_with(|| LokiStreamBody::new(encode_loki_stream_json(&key_for_undo)));
        let prev_last_ts = body.last_ts;
        let prev_sorted = body.is_sorted;
        let first_entry = body.entries.is_empty();
        if was_new_stream {
            if self.active_streams == 0 {
                self.exact_bytes = 14 + 23 + body.stream_json.len();
            } else {
                self.exact_bytes += 24 + body.stream_json.len();
            }
            self.active_streams += 1;
        }
        self.exact_bytes += usize::from(!first_entry)
            + 5
            + u64_digits_or_now(entry.ts_ns)
            + (entry.end - entry.start);
        body.push(entry);
        self.last_undo = Some(LokiUndo {
            target: LokiUndoTarget::Overflow(key_for_undo),
            was_new_stream,
            prev_last_ts,
            prev_sorted,
            prev_exact_bytes,
        });
    }

    fn pop_last(&mut self) {
        let Some(undo) = self.last_undo.take() else {
            return;
        };
        self.exact_bytes = undo.prev_exact_bytes;
        if undo.was_new_stream {
            self.active_streams = self.active_streams.saturating_sub(1);
        }
        match undo.target {
            LokiUndoTarget::Small(idx) => {
                if let Some(stream) = self.small.get_mut(idx) {
                    let _ = stream.body.entries.pop();
                    stream.body.last_ts = undo.prev_last_ts;
                    stream.body.is_sorted = undo.prev_sorted;
                    if undo.was_new_stream {
                        stream.body.active = false;
                    }
                }
            }
            LokiUndoTarget::Overflow(key) => {
                if let Some(map) = &mut self.overflow {
                    if undo.was_new_stream {
                        map.remove(&key);
                    } else if let Some(body) = map.get_mut(&key) {
                        let _ = body.entries.pop();
                        body.last_ts = undo.prev_last_ts;
                        body.is_sorted = undo.prev_sorted;
                    }
                }
            }
        }
    }

    fn write_stream(
        body: &mut LokiStreamBody,
        first_stream: bool,
        logs: &[u8],
        now_ns: &mut u64,
        out: &mut Vec<u8>,
    ) {
        if !first_stream {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"stream\":");
        out.extend_from_slice(&body.stream_json);
        out.extend_from_slice(b",\"values\":[");
        if !body.is_sorted {
            body.entries.sort_by_key(|e| e.ts_ns);
        }
        for (i, entry) in body.entries.iter().enumerate() {
            if i > 0 {
                out.push(b',');
            }
            let ts = if entry.ts_ns == 0 {
                if *now_ns == 0 {
                    *now_ns = unix_now_ns();
                }
                *now_ns
            } else {
                entry.ts_ns
            };
            out.extend_from_slice(b"[\"");
            push_u64_ascii(out, ts);
            out.extend_from_slice(b"\",");
            out.extend_from_slice(&logs[entry.start..entry.end]);
            out.push(b']');
        }
        out.extend_from_slice(b"]}");
        body.entries.clear();
        body.last_ts = 0;
        body.is_sorted = true;
        body.active = false;
    }

    fn finish(&mut self, logs: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(b"{\"streams\":[");
        let mut now_ns = 0u64;
        if let Some(map) = self.overflow.take() {
            for (i, (_, mut body)) in map.into_iter().enumerate() {
                Self::write_stream(&mut body, i == 0, logs, &mut now_ns, out);
            }
        } else {
            let mut order: Vec<usize> = (0..self.small.len())
                .filter(|&i| self.small[i].body.active)
                .collect();
            order.sort_by(|&a, &b| self.small[a].labels.cmp(&self.small[b].labels));
            for (i, idx) in order.into_iter().enumerate() {
                Self::write_stream(&mut self.small[idx].body, i == 0, logs, &mut now_ns, out);
            }
            if self
                .small
                .iter()
                .any(|s| s.body.stream_json.len() > MAX_KEPT_NAME_BYTES * 2)
            {
                self.small.clear();
                self.last_small = 0;
            }
        }
        out.extend_from_slice(b"]}");
        self.active_streams = 0;
        self.exact_bytes = 0;
        self.last_undo = None;
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

#[derive(Debug)]
struct DirectDestBuffer {
    /// The last one is for long names and is emptied after each row.
    middles: [RowMiddle; ROW_MIDDLES + 1],
    buf: Vec<u8>,
    /// Written length when `buf` is kept initialized for slice writes (`None` in normal `Vec` mode).
    fast_len: Option<usize>,
    /// Size of `buf` if it is from the pool.
    tracked_cap: usize,
    output_pool: Option<Arc<BufferPool>>,
    /// Bytes that the next batch will likely take: those of the last one.
    expected: usize,
    rows: usize,
    batch_uid: u64,
    otlp: OtlpGroups,
    fields: RowFields,
    iso: IsoTimeCache,
    loki: LokiStreams,
    /// Scratch buffer for Loki `format = "json"` documents before JSON-string escaping.
    scratch: Vec<u8>,
}

/// A tag and a length take at most this many bytes.
const MAX_LEN_BYTES: usize = 11;

/// The logs of an OTLP batch that belong together. While the batch is made, its buffer only has the
/// logs, in the order they came.
#[derive(Debug, Default)]
struct OtlpGroups {
    /// These two stay for the next batch, which often has the same ones.
    resources: Vec<OtlpResource>,
    groups: Vec<OtlpGroup>,
    runs: Vec<OtlpRun>,
    /// The group of the last log.
    last: usize,
    /// Whether the logs are in one request that stays where it is.
    in_request: bool,
    /// Where the resource and the scope of the last log are in that request. Comparing long ones for
    /// each log would take too long.
    place: Option<[Range<usize>; 2]>,
    /// Bytes of the resources and scopes in this batch.
    around: usize,
    /// Those of its first resource.
    first_resource: usize,
    /// Byte offset in `buf` where run 0 starts (non-zero when prefix headroom is reserved).
    base: usize,
    /// Incremented whenever `groups`/`resources` are cleared so cached group indices re-resolve.
    generation: u64,
}

/// A resource, and the service that a pipeline may have given to its logs.
#[derive(Debug)]
struct OtlpResource {
    service: Vec<u8>,
    raw: Vec<u8>,
    /// The start of its `ResourceLogs`, masked.
    start: Vec<u8>,
    /// Its groups in this batch.
    first_group: usize,
    last_group: usize,
}

/// The logs with the same resource and scope.
#[derive(Debug)]
struct OtlpGroup {
    resource: usize,
    raw_scope: Vec<u8>,
    /// The start of its `ScopeLogs`, masked.
    start: Vec<u8>,
    /// How long its logs in this batch are together.
    bytes: usize,
    first_run: usize,
    last_run: usize,
    /// The next group of the resource in this batch.
    next: usize,
}

/// Logs of one group next to each other. They start where the run before ends.
#[derive(Debug)]
struct OtlpRun {
    end: usize,
    /// The next run of the same group.
    next: usize,
}

impl OtlpGroup {
    /// How long its `ScopeLogs` is, without the length itself.
    const fn len(&self) -> usize {
        self.start.len() + self.bytes
    }
}

impl OtlpGroups {
    /// A new log is only compared with this many groups.
    const COMPARED: usize = 64;
    /// No run or no group.
    const NONE: usize = usize::MAX;

    /// The group of a log.
    #[inline]
    fn find(&mut self, service: &[u8], fields: &LogFields<'_>, masking: &mut Masking<'_>) -> usize {
        if let Some(group) = self.groups.get(self.last) {
            let resource = &self.resources[group.resource];
            let is_there = || {
                self.place == Some(Self::place_of(fields))
                    || same_name(&group.raw_scope, fields.scope)
                        && same_name(&resource.raw, fields.resource)
            };
            if same_name(&resource.service, service) && is_there() {
                return self.last;
            }
        }
        self.find_other(service, fields, masking)
    }

    fn place_of(fields: &LogFields<'_>) -> [Range<usize>; 2] {
        [fields.resource, fields.scope].map(|part| {
            let start = part.as_ptr().addr();
            start..start + part.len()
        })
    }

    fn set_in_request(&mut self, is_in: bool) {
        (self.in_request, self.place) = (is_in, None);
    }

    /// Clear cached resources, groups, and any unfinished batch state before session reuse.
    fn reset(&mut self) {
        let next_gen = self.generation.wrapping_add(1);
        *self = Self::default();
        self.generation = next_gen;
    }

    /// Upper bound on the `ResourceLogs` + `ScopeLogs` prefix bytes for a single-group batch,
    /// or `0` if the prefix is too large to reserve inline.
    #[inline]
    fn headroom(&self, group_idx: usize) -> usize {
        const MAX_INLINE_HEADROOM: usize = 4096;
        let Some(group) = self.groups.get(group_idx) else {
            return 0;
        };
        let Some(resource) = self.resources.get(group.resource) else {
            return 0;
        };
        let need = resource.start.len() + group.start.len() + 2 * MAX_LEN_BYTES;
        if need <= MAX_INLINE_HEADROOM { need } else { 0 }
    }

    #[cold]
    fn find_other(
        &mut self,
        service: &[u8],
        fields: &LogFields<'_>,
        masking: &mut Masking<'_>,
    ) -> usize {
        let first = self.resources.len().saturating_sub(Self::COMPARED);
        let resource = self.resources[first..]
            .iter()
            .rposition(|of| same_name(&of.service, service) && same_name(&of.raw, fields.resource))
            .map(|at| first + at);
        let resource = resource.unwrap_or_else(|| {
            let (mut resource, mut start) = (Vec::new(), Vec::new());
            append_resource(service, fields, masking, &mut resource);
            if !resource.is_empty() {
                append_len_field(1, &resource, &mut start);
            }
            self.resources.push(OtlpResource {
                service: service.to_vec(),
                raw: fields.resource.to_vec(),
                start,
                first_group: Self::NONE,
                last_group: Self::NONE,
            });
            self.resources.len() - 1
        });
        let first = self.groups.len().saturating_sub(Self::COMPARED);
        let group = self.groups[first..].iter().rposition(|group| {
            group.resource == resource && same_name(&group.raw_scope, fields.scope)
        });
        let group = group.map(|at| first + at);
        let group = group.unwrap_or_else(|| {
            let mut start = Vec::new();
            if !fields.scope.is_empty() {
                append_len_field(1, &masking.scope(fields.scope), &mut start);
            }
            self.groups.push(OtlpGroup {
                resource,
                raw_scope: fields.scope.to_vec(),
                start,
                bytes: 0,
                first_run: Self::NONE,
                last_run: Self::NONE,
                next: Self::NONE,
            });
            self.groups.len() - 1
        });
        self.place = self.in_request.then(|| Self::place_of(fields));
        group
    }

    /// Add the log at `place` in the buffer to `group`.
    #[inline]
    fn add(&mut self, group: usize, place: Range<usize>) {
        if group == self.last
            && let Some(run) = self.runs.last_mut()
        {
            run.end = place.end;
            self.groups[group].bytes += place.len();
            return;
        }
        self.start_run(group, &place);
    }

    #[cold]
    fn start_run(&mut self, at: usize, place: &Range<usize>) {
        let run = self.runs.len();
        self.runs.push(OtlpRun {
            end: place.end,
            next: Self::NONE,
        });
        self.last = at;
        let group = &mut self.groups[at];
        group.bytes += place.len();
        let before = std::mem::replace(&mut group.last_run, run);
        if let Some(before) = self.runs.get_mut(before) {
            before.next = run;
            return;
        }
        // The first log of this group in the batch.
        group.first_run = run;
        self.around += group.start.len() + 2 * MAX_LEN_BYTES;
        let resource = &mut self.resources[group.resource];
        let before = std::mem::replace(&mut resource.last_group, at);
        if let Some(before) = self.groups.get_mut(before) {
            before.next = at;
            return;
        }
        resource.first_group = at;
        self.around += resource.start.len();
        if run == 0 {
            self.first_resource = resource.start.len();
        }
    }

    /// Take the last log out again. It starts at `start`, and it is not the only one.
    #[cold]
    fn take_last(&mut self, start: usize) {
        let Some(at) = self.runs.len().checked_sub(1) else {
            return;
        };
        let (group, end) = (self.last, self.runs[at].end);
        self.groups[group].bytes -= end - start;
        let run_start = at.checked_sub(1).map_or(self.base, |it| self.runs[it].end);
        if start > run_start {
            self.runs[at].end = start;
            return;
        }
        self.runs.pop();
        // The log before it is of another group.
        let last_run = |group: &OtlpGroup| at > 0 && group.last_run == at - 1;
        self.last = self.groups.iter().position(last_run).unwrap_or_default();
        if let Some(before) = self.runs.iter().position(|run| run.next == at) {
            self.runs[before].next = Self::NONE;
            self.groups[group].last_run = before;
            return;
        }
        let of = &mut self.groups[group];
        (of.first_run, of.last_run) = (Self::NONE, Self::NONE);
        self.around -= of.start.len() + 2 * MAX_LEN_BYTES;
        let resource = of.resource;
        let before = self.groups.iter().position(|other| other.next == group);
        let of = &mut self.resources[resource];
        of.last_group = before.unwrap_or(Self::NONE);
        if let Some(before) = before {
            self.groups[before].next = Self::NONE;
        } else {
            of.first_group = Self::NONE;
            self.around -= of.start.len();
        }
    }

    /// Bytes that count for the size of a batch besides its logs. The first resource does not, or
    /// a very long one would be sent again for each log.
    const fn extra(&self) -> usize {
        self.around - self.first_resource
    }

    /// Write the `ResourceLogs` + `ScopeLogs` envelope directly into reserved headroom before
    /// `self.base` when all records in this batch belong to one group, avoiding a full-batch copy.
    fn finish_in_place(&mut self, buf: &mut [u8], end: usize) -> Option<usize> {
        if self.runs.len() != 1 || self.base == 0 || self.runs[0].end != end || end > buf.len() {
            return None;
        }
        let group_idx = self.last;
        let group = self.groups.get(group_idx)?;
        let resource_idx = group.resource;
        let resource = self.resources.get(resource_idx)?;
        let scope_len = group.len();
        let res_len = resource.start.len() + 1 + varint_len(scope_len) + scope_len;
        let prefix_len = 1
            + varint_len(res_len)
            + resource.start.len()
            + 1
            + varint_len(scope_len)
            + group.start.len();
        if prefix_len > self.base {
            return None;
        }
        let start = self.base - prefix_len;
        let mut p = start;
        buf[p] = 1 << 3 | WIRE_LEN;
        p += 1;
        write_varint_slice(res_len as u64, buf, &mut p);
        buf[p..p + resource.start.len()].copy_from_slice(&resource.start);
        p += resource.start.len();
        buf[p] = 2 << 3 | WIRE_LEN;
        p += 1;
        write_varint_slice(scope_len as u64, buf, &mut p);
        buf[p..p + group.start.len()].copy_from_slice(&group.start);
        self.resources[resource_idx].first_group = Self::NONE;
        self.resources[resource_idx].last_group = Self::NONE;
        self.clear_batch();
        Some(start)
    }

    /// Append the batch that the `logs` in the buffer make, and start a new one.
    fn finish(&mut self, logs: &[u8], out: &mut Vec<u8>) {
        for resource in &mut self.resources {
            let first = std::mem::replace(&mut resource.first_group, Self::NONE);
            resource.last_group = Self::NONE;
            let groups = || {
                std::iter::successors(self.groups.get(first), |group| self.groups.get(group.next))
            };
            let fields = groups().map(|group| 1 + varint_len(group.len()) + group.len());
            let len = resource.start.len() + fields.sum::<usize>();
            if groups().next().is_some() {
                out.push(1 << 3 | WIRE_LEN);
                encode_varint(len as u64, out);
                out.extend_from_slice(&resource.start);
            }
            for group in groups() {
                out.push(2 << 3 | WIRE_LEN);
                encode_varint(group.len() as u64, out);
                out.extend_from_slice(&group.start);
                let mut at = group.first_run;
                while let Some(run) = self.runs.get(at) {
                    let start = at
                        .checked_sub(1)
                        .map_or(self.base, |before| self.runs[before].end);
                    out.extend_from_slice(&logs[start..run.end]);
                    at = run.next;
                }
            }
        }
        self.clear_batch();
    }

    fn clear_batch(&mut self) {
        self.runs.clear();
        (self.around, self.first_resource, self.base) = (0, 0, 0);
        let is_long = |text: &[&Vec<u8>]| {
            text.iter().map(|part| part.len()).sum::<usize>() > KeptFields::MAX_BYTES
        };
        if self.groups.len() > Self::COMPARED
            || self
                .resources
                .iter()
                .any(|of| is_long(&[&of.service, &of.raw]))
            || self.groups.iter().any(|group| is_long(&[&group.raw_scope]))
        {
            self.groups.clear();
            self.resources.clear();
            self.generation = self.generation.wrapping_add(1);
        }
        for group in &mut self.groups {
            group.bytes = 0;
            (group.first_run, group.last_run, group.next) = (Self::NONE, Self::NONE, Self::NONE);
        }
    }
}

/// The OTLP scopes of the sources, encoded.
/// The scopes of a source with a name of its own, such as `hallow.source.syslog.dmz`.
#[derive(Debug)]
pub struct NamedScopes {
    name: String,
    files: Vec<u8>,
    syslog: Vec<u8>,
    hec: Vec<u8>,
}

impl NamedScopes {
    /// The scopes for `name`. They stay for as long as Hallow runs, because a log only points to them,
    /// and there is one for each name.
    pub(crate) fn of(name: &str) -> &'static Self {
        static KNOWN: Mutex<Vec<&'static NamedScopes>> = Mutex::new(Vec::new());
        let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(scopes) = known.iter().find(|scopes| scopes.name == name) {
            return scopes;
        }
        let with_name = |scope: &[u8]| {
            let mut out = Vec::new();
            append_len_field(1, &[&scope[2..], b".", name.as_bytes()].concat(), &mut out);
            out
        };
        let scopes: &'static Self = Box::leak(Box::new(Self {
            name: name.to_owned(),
            files: with_name(FILES_SCOPE),
            syslog: with_name(SYSLOG_SCOPE),
            hec: with_name(HEC_SCOPE),
        }));
        known.push(scopes);
        scopes
    }

    /// The scope with the name instead of the `scope` of its kind.
    fn instead_of<'a>(&'static self, scope: &'a [u8]) -> &'a [u8] {
        if scope == SYSLOG_SCOPE {
            &self.syslog
        } else if scope == FILES_SCOPE {
            &self.files
        } else if scope == HEC_SCOPE {
            &self.hec
        } else {
            scope
        }
    }
}

pub(crate) const FILES_SCOPE: &[u8] = b"\x0a\x13hallow.source.files";
pub(crate) const SYSLOG_SCOPE: &[u8] = b"\x0a\x14hallow.source.syslog";
pub(crate) const HEC_SCOPE: &[u8] = b"\x0a\x18hallow.source.splunk_hec";

/// Append an OTLP attribute with this text.
pub(crate) fn append_attribute(number: u32, key: &[u8], value: &[u8], out: &mut Vec<u8>) {
    let any = 1 + varint_len(value.len()) + value.len();
    start_attribute(number, key, any, out);
    append_len_field(1, value, out);
}

/// Append an attribute of a `LogRecord` with this `AnyValue`.
fn append_any(key: &[u8], any: &[u8], out: &mut Vec<u8>) {
    start_attribute(RECORD_ATTRIBUTES, key, any.len(), out);
    out.extend_from_slice(any);
}

fn start_attribute(number: u32, key: &[u8], value_len: usize, out: &mut Vec<u8>) {
    let pair = 2 + varint_len(key.len()) + key.len() + varint_len(value_len) + value_len;
    encode_varint(u64::from(number) << 3 | u64::from(WIRE_LEN), out);
    encode_varint(pair as u64, out);
    append_len_field(1, key, out);
    out.push(2 << 3 | WIRE_LEN);
    encode_varint(value_len as u64, out);
}

/// Bytes that `len` takes as a varint.
#[inline]
pub(crate) const fn varint_len(len: usize) -> usize {
    ((len | 1).ilog2() / 7 + 1) as usize
}

#[inline]
const fn varint_len_u64(v: u64) -> usize {
    ((v | 1).ilog2() / 7 + 1) as usize
}

/// Write a base-128 protobuf varint into `dst[*pos..]` and advance `*pos`.
#[inline]
fn write_varint_slice(mut value: u64, dst: &mut [u8], pos: &mut usize) {
    let mut i = *pos;
    while value >= 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        {
            dst[i] = ((value as u8) & 0x7F) | 0x80;
        }
        i += 1;
        value >>= 7;
    }
    #[allow(clippy::cast_possible_truncation)]
    {
        dst[i] = value as u8;
    }
    *pos = i + 1;
}

impl DirectDestBuffer {
    fn new(cap: usize, output_pool: Option<Arc<BufferPool>>) -> Self {
        let buf = if output_pool.is_some() {
            // Lazy checkout on first record so idle destinations hold zero buffer memory.
            Vec::new()
        } else {
            Vec::with_capacity(cap.min(64 * 1024))
        };
        Self {
            middles: Default::default(),
            buf,
            fast_len: None,
            tracked_cap: 0,
            output_pool,
            expected: 0,
            rows: 0,
            batch_uid: 0,
            otlp: OtlpGroups::default(),
            fields: RowFields::default(),
            iso: IsoTimeCache::default(),
            loki: LokiStreams::default(),
            scratch: Vec::new(),
        }
    }

    #[inline]
    fn exit_fast(&mut self) {
        if let Some(len) = self.fast_len.take() {
            if self.rows == 0 {
                self.buf.clear();
                self.otlp.base = 0;
            } else {
                self.buf.truncate(len);
            }
        }
        if self.loki.is_fast_active() {
            self.loki.demote_fast_to_slow();
        }
    }

    /// Initial buffer capacity for a fresh batch: reserve the last batch's size at once so
    /// steady-state batches do not grow step by step, while staying bounded.
    #[inline]
    fn batch_cap_hint(&self, target: &DirectDestTarget) -> usize {
        let cap = target
            .max_bytes
            .saturating_add(64 * 1024)
            .min(DEFAULT_OUT_POOL_MAX_RETAIN);
        self.expected
            .saturating_add((self.expected / 8).min(8 * 1024))
            .max(MIN_OWN_BUF_BYTES)
            .min(cap)
    }

    /// Prepare `self.buf` for slice writes at `self.fast_len`, returning the write offset.
    #[inline]
    fn enter_fast(&mut self, target: &DirectDestTarget) -> usize {
        if let Some(len) = self.fast_len {
            return len;
        }
        let len = if self.rows == 0 { 0 } else { self.buf.len() };
        if self.rows == 0 {
            let want = self.batch_cap_hint(target);
            if self.buf.capacity() < want {
                if self.tracked_cap > 0
                    && let Some(pool) = &self.output_pool
                {
                    let old = std::mem::take(&mut self.buf);
                    let tracked = std::mem::take(&mut self.tracked_cap);
                    pool.recycle(old, tracked);
                }
                if want > MAX_OWN_BUF_BYTES
                    && let Some(pool) = &self.output_pool
                {
                    (self.buf, self.tracked_cap) = pool.checkout_ready(want);
                } else {
                    self.buf = vec![0u8; want];
                }
            }
            if self.batch_uid == 0 {
                self.batch_uid = next_batch_uid();
            }
        }
        if self.buf.len() < len {
            self.buf.resize(len, 0);
        }
        self.fast_len = Some(len);
        len
    }

    /// Same as [`Self::enter_fast`] for an OTLP buffer, reserving prefix headroom on a fresh batch
    /// so single-group batches finish in place without copying.
    #[inline]
    fn enter_fast_otlp(&mut self, target: &DirectDestTarget, group: usize) -> usize {
        if let Some(len) = self.fast_len {
            return len;
        }
        let start = self.enter_fast(target);
        if self.rows == 0 {
            let headroom = self.otlp.headroom(group);
            if headroom > 0 {
                self.ensure_fast_room(0, headroom);
                self.otlp.base = headroom;
                self.fast_len = Some(headroom);
                return headroom;
            }
        }
        start
    }

    #[inline]
    fn ensure_fast_room(&mut self, written: usize, need: usize) {
        let want = written.saturating_add(need);
        if want > self.buf.len() {
            let cap = self.buf.capacity();
            let doubled = self.buf.len().saturating_mul(2).max(want);
            let next = if want <= cap {
                doubled.min(cap)
            } else {
                doubled
            };
            self.buf.resize(next, 0);
        }
    }

    /// Room for `expected` bytes. Only a large batch gets a buffer from the pool: with thousands of
    /// connections that send little, one for each would take gigabytes.
    fn ensure_buf(&mut self, expected: usize) {
        if self.buf.capacity() >= expected {
            return;
        }
        if self.tracked_cap > 0
            && let Some(pool) = &self.output_pool
        {
            let old = std::mem::take(&mut self.buf);
            let tracked = std::mem::take(&mut self.tracked_cap);
            pool.recycle(old, tracked);
        }
        if expected > MAX_OWN_BUF_BYTES
            && let Some(pool) = &self.output_pool
        {
            (self.buf, self.tracked_cap) = pool.checkout(expected);
        } else {
            self.buf.clear();
            self.buf.reserve_exact(expected);
        }
    }

    /// The encoded batch in `range`. Its buffer goes back to the pool when it is delivered, or now
    /// if the batch is small, because it may wait for others.
    fn take_body_range(&mut self, range: Range<usize>) -> Bytes {
        let mut buf = std::mem::take(&mut self.buf);
        let tracked_cap = std::mem::take(&mut self.tracked_cap);
        let len = range.len();
        self.expected = len;
        if let Some(pool) = self.output_pool.as_ref().filter(|_| tracked_cap > 0) {
            if len >= SMALL_BATCH_BYTES {
                return Bytes::from_owner(PooledOutputBytes {
                    buf,
                    start: range.start,
                    end: range.end,
                    tracked_cap,
                    pool: Arc::clone(pool),
                });
            }
            let body = Bytes::copy_from_slice(&buf[range]);
            pool.recycle(buf, tracked_cap);
            body
        } else if buf.capacity() > 2 * len {
            let body = Bytes::copy_from_slice(&buf[range]);
            if buf.capacity() <= MAX_OWN_BUF_BYTES {
                buf.clear();
                self.buf = buf;
            }
            body
        } else {
            buf.truncate(range.end);
            let bytes = Bytes::from(buf);
            if range.start > 0 {
                bytes.slice(range)
            } else {
                bytes
            }
        }
    }

    /// Discard any unfinished batch and release pooled memory so a session can be reused.
    fn reset_for_reuse(&mut self) {
        self.fast_len = None;
        if let Some(ref pool) = self.output_pool
            && self.tracked_cap > 0
        {
            let buf = std::mem::take(&mut self.buf);
            let tracked = std::mem::take(&mut self.tracked_cap);
            pool.recycle(buf, tracked);
        } else {
            self.buf.clear();
            if self.buf.capacity() > MAX_OWN_BUF_BYTES {
                self.buf = Vec::new();
            }
        }
        self.expected = 0;
        self.rows = 0;
        self.batch_uid = 0;
        self.otlp.reset();
        self.fields = RowFields::default();
        self.middles = Default::default();
        self.iso = IsoTimeCache::default();
        self.loki.reset();
        self.scratch.clear();
        if self.scratch.capacity() > 64 * 1024 {
            self.scratch = Vec::new();
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// Index of the encoded middle part for this service and severity.
    #[inline]
    fn middle(
        &mut self,
        target: &DirectDestTarget,
        sev_num: u8,
        sev_text: &[u8],
        svc: &[u8],
        of_splunk: &[Vec<u8>; 2],
    ) -> usize {
        let [source, sourcetype] = of_splunk;
        let longest = svc.len().max(sev_text.len());
        if longest.max(source.len()).max(sourcetype.len()) > MAX_KEPT_NAME_BYTES {
            Self::encode_middle(
                &mut self.middles[ROW_MIDDLES],
                target,
                sev_num,
                sev_text,
                svc,
                of_splunk,
            );
            return ROW_MIDDLES;
        }
        let edge = |b: Option<&u8>| usize::from(b.copied().unwrap_or(0));
        let slot = (svc.len() * 31 + edge(svc.first()) * 7 + edge(svc.last()) * 3)
            .wrapping_add(usize::from(sev_num) + source.len() * 5 + edge(source.last()))
            % ROW_MIDDLES;
        let m = &mut self.middles[slot];
        if m.encoded.is_empty()
            || m.severity_number != sev_num
            || !same_name(&m.service, svc)
            || !same_name(&m.severity_text, sev_text)
            || !same_name(&m.of_splunk[0], source)
            || !same_name(&m.of_splunk[1], sourcetype)
        {
            Self::encode_middle(m, target, sev_num, sev_text, svc, of_splunk);
        }
        slot
    }

    #[cold]
    fn encode_middle(
        m: &mut RowMiddle,
        target: &DirectDestTarget,
        sev_num: u8,
        sev_text: &[u8],
        svc: &[u8],
        of_splunk: &[Vec<u8>; 2],
    ) {
        m.of_splunk.clone_from(of_splunk);
        m.encoded.clear();
        m.service.clear();
        m.severity_text.clear();
        m.service.extend_from_slice(svc);
        m.severity_text.extend_from_slice(sev_text);
        m.severity_number = sev_num;
        let out = &mut m.encoded;
        match target.format {
            DirectDestFormat::WebhookJson | DirectDestFormat::SumoLogic => {
                out.extend_from_slice(b",\"service\":");
                push_json_bytes_lossy(out, svc);
                out.extend_from_slice(b",\"severity\":");
                push_json_bytes_lossy(out, sev_text);
                out.extend_from_slice(b",\"body\":\"");
            }
            DirectDestFormat::ClickhouseJsonEachRow => {
                out.extend_from_slice(b",\"severity_num\":");
                push_u64_ascii(out, u64::from(sev_num));
                out.extend_from_slice(b",\"severity\":");
                push_json_bytes_lossy(out, sev_text);
                out.extend_from_slice(b",\"service\":");
                push_json_bytes_lossy(out, svc);
                out.extend_from_slice(b",\"body\":\"");
            }
            DirectDestFormat::ClickhouseRowBinary => {
                out.push(sev_num);
                encode_ch_string(&utf8_lossy(sev_text), out);
                encode_ch_string(&utf8_lossy(svc), out);
            }
            DirectDestFormat::SplunkHec => {
                let value_of = |name: &str| match name {
                    "service" | "service.name" => Some(utf8_lossy(svc)),
                    "severity" | "level" => Some(utf8_lossy(sev_text)),
                    SPLUNK_SOURCE => Some(utf8_lossy(&of_splunk[0])),
                    SPLUNK_SOURCETYPE => Some(utf8_lossy(&of_splunk[1])),
                    _ => None,
                };
                let settings = [&target.source, &target.sourcetype].map(Option::as_deref);
                for (name, value) in splunk_source(settings, value_of) {
                    out.push(b',');
                    push_json_bytes_lossy(out, name.as_bytes());
                    out.push(b':');
                    push_json_bytes_lossy(out, value.as_bytes());
                }
                // (without one it is the index of the token)
                if target.index_has_template {
                    out.extend_from_slice(b",\"index\":");
                    let index = interpolate_template(&target.index, value_of, "hallow-logs");
                    push_json_bytes_lossy(out, index.as_bytes());
                } else if !target.index.is_empty() {
                    out.extend_from_slice(b",\"index\":");
                    push_json_bytes_lossy(out, target.index.as_bytes());
                }
                out.extend_from_slice(b",\"fields\":{\"hallow_event_id\":");
            }
            DirectDestFormat::OtlpHttp => {
                out.push(2 << 3);
                encode_varint(u64::from(sev_num), out);
                if !sev_text.is_empty() {
                    append_len_field(3, sev_text, out);
                }
            }
            DirectDestFormat::DatadogLogs => {
                out.extend_from_slice(b",\"service\":");
                push_json_bytes_lossy(out, svc);
                out.extend_from_slice(b",\"status\":");
                push_json_bytes_lossy(out, sev_text);
            }
            DirectDestFormat::ElasticBulk => {
                out.extend_from_slice(b",\"service\":");
                push_json_bytes_lossy(out, svc);
                out.extend_from_slice(b",\"log.level\":");
                push_json_bytes_lossy(out, sev_text);
                out.extend_from_slice(b"}\n");
            }
            DirectDestFormat::Opensearch => {
                out.extend_from_slice(b",\"service\":");
                push_json_bytes_lossy(out, svc);
                out.extend_from_slice(b",\"severity\":");
                push_json_bytes_lossy(out, sev_text);
                out.extend_from_slice(b",\"severity_number\":");
                push_u64_ascii(out, u64::from(sev_num));
                out.extend_from_slice(b"}\n");
            }
            DirectDestFormat::Loki => {}
        }
        m.len = out.len();
        out.resize(m.len + 64, 0);
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn append_encoded(
        &mut self,
        target: &DirectDestTarget,
        ts_ns: u64,
        sev_num: u8,
        sev_text: &[u8],
        svc: &[u8],
        body: LogText<'_>,
        fields: &LogFields<'_>,
        mut masking: Masking<'_>,
    ) {
        let fast_pos = if self.rows > 0
            && matches!(
                target.format,
                DirectDestFormat::WebhookJson
                    | DirectDestFormat::SumoLogic
                    | DirectDestFormat::ClickhouseJsonEachRow
                    | DirectDestFormat::SplunkHec
            ) {
            self.fast_len.take()
        } else {
            self.exit_fast();
            None
        };
        let mut fast_buf = Vec::new();
        if fast_pos.is_some() {
            // Keep the pooled output buffer in fast mode so an occasional fallback row does not
            // truncate it and force the next fast row to zero-fill the tail.
            self.scratch.clear();
            fast_buf = std::mem::replace(&mut self.buf, std::mem::take(&mut self.scratch));
        }
        let sev_text = match sev_text {
            b"" if target.format != DirectDestFormat::OtlpHttp => {
                severity_num_to_text(sev_num).as_bytes()
            }
            text => text,
        };
        if self.rows == 0 {
            let expected = self.batch_cap_hint(target);
            self.ensure_buf(expected);
            self.buf.clear();
            self.otlp.base = 0;
            if self.batch_uid == 0 {
                self.batch_uid = next_batch_uid();
            }
        }
        match target.format {
            DirectDestFormat::DatadogLogs
            | DirectDestFormat::ElasticBulk
            | DirectDestFormat::Opensearch => {
                self.append_document_row(
                    target, ts_ns, sev_num, sev_text, svc, body, fields, masking,
                );
                return;
            }
            DirectDestFormat::Loki => {
                self.append_loki_row(target, ts_ns, sev_num, sev_text, svc, body, fields, masking);
                return;
            }
            _ => {}
        }
        let of_splunk = names_of_splunk(target.format, fields, &mut masking);
        let middle = self.middle(target, sev_num, sev_text, svc, &of_splunk);
        let row_id = self.rows;
        let buf = &mut self.buf;
        match target.format {
            DirectDestFormat::WebhookJson => {
                push_row_start(buf, Some(if row_id == 0 { b'[' } else { b',' }), ts_ns);
            }
            DirectDestFormat::SumoLogic | DirectDestFormat::ClickhouseJsonEachRow => {
                push_row_start(buf, None, ts_ns);
            }
            DirectDestFormat::ClickhouseRowBinary => buf.extend_from_slice(&ts_ns.to_le_bytes()),
            DirectDestFormat::SplunkHec => {
                buf.extend_from_slice(b"{\"time\":");
                push_seconds(buf, ts_ns);
            }
            DirectDestFormat::OtlpHttp => {
                let group = self.otlp.find(svc, fields, &mut masking);
                if row_id == 0 {
                    let headroom = self.otlp.headroom(group);
                    if headroom > 0 {
                        self.otlp.base = headroom;
                        buf.resize(headroom, 0);
                    }
                }
                let start = buf.len();
                if fields.whole.is_empty() || fields.is_changed {
                    let attributes = self.fields.attributes(fields, &mut masking);
                    let middle = &self.middles[middle];
                    push_otlp_record(buf, ts_ns, middle, body, attributes, fields);
                } else {
                    push_whole_record(buf, fields.whole, body.text, &mut masking);
                }
                self.otlp.add(group, start..buf.len());
                if middle == ROW_MIDDLES {
                    self.middles[middle] = RowMiddle::default();
                }
                self.rows += 1;
                return;
            }
            DirectDestFormat::DatadogLogs
            | DirectDestFormat::ElasticBulk
            | DirectDestFormat::Opensearch
            | DirectDestFormat::Loki => return,
        }
        self.middles[middle].write(buf);
        if target.format == DirectDestFormat::SplunkHec {
            // Always finished text here, so the id is made from what is sent.
            let id = fields.event_id();
            if let Some(id) = id.and_then(|(name, id)| masking.field(name, id)) {
                push_json_bytes_lossy(buf, &id);
            } else {
                buf.push(b'"');
                buf.extend_from_slice(&splunk_event_id(
                    self.batch_uid,
                    row_id,
                    ts_ns,
                    sev_num,
                    svc,
                    body.text,
                ));
                buf.push(b'"');
            }
            self.fields.write(&target.fields, fields, &mut masking, buf);
            buf.extend_from_slice(b",\"event\":\"");
        }
        let row_body = match &mut masking.with {
            Some((pii, cache)) if masking.body => RowBody::Mask(body, pii, cache),
            _ => RowBody::Text(body),
        };
        if target.format == DirectDestFormat::ClickhouseRowBinary {
            row_body.write_binary(buf);
        } else {
            row_body.write::<true>(buf);
            buf.push(b'"');
        }
        if target.format != DirectDestFormat::SplunkHec {
            self.fields.write(&target.fields, fields, &mut masking, buf);
        }
        match target.format {
            DirectDestFormat::WebhookJson => buf.push(b'}'),
            DirectDestFormat::ClickhouseRowBinary => {}
            _ => buf.extend_from_slice(b"}\n"),
        }
        if middle == ROW_MIDDLES {
            self.middles[middle] = RowMiddle::default();
        }
        self.rows += 1;
        if let Some(pos) = fast_pos {
            let mut row = std::mem::replace(&mut self.buf, fast_buf);
            let row_len = row.len();
            self.ensure_fast_room(pos, row_len + 64);
            self.buf[pos..pos + row_len].copy_from_slice(&row);
            self.fast_len = Some(pos + row_len);
            row.clear();
            if row.capacity() <= 64 * 1024 {
                self.scratch = row;
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn append_document_row(
        &mut self,
        target: &DirectDestTarget,
        ts_ns: u64,
        sev_num: u8,
        sev_text: &[u8],
        svc: &[u8],
        body: LogText<'_>,
        fields: &LogFields<'_>,
        mut masking: Masking<'_>,
    ) {
        let Some(doc) = &target.doc else {
            return;
        };
        let mut masked_body = Vec::new();
        let body = match &mut masking.with {
            Some((pii, cache)) if masking.body => mask_first(body, pii, cache, &mut masked_body),
            _ => body,
        };
        let svc = if svc.is_empty() { b"unknown" } else { svc };
        let doc_ts_ns = if ts_ns == 0 { unix_now_ns() } else { ts_ns };
        let has_extra = !fields.trace_id.is_empty()
            || !fields.span_id.is_empty()
            || !fields.list.is_empty()
            || !fields.own.is_empty()
            || !fields.record.is_empty()
            || !fields.resource.is_empty()
            || fields.tape.is_some();
        let plain_syslog = !has_extra
            && fields
                .syslog
                .is_none_or(|s| (1..=MAX_KEPT_NAME_BYTES).contains(&s.words.len()));
        let can_fast = doc.fast_ok
            && plain_syslog
            && doc.index_mode != IndexMode::WithFields
            && (!doc.is_flat || !body.text.starts_with(b"{"));

        if can_fast {
            let middle = self.middle(target, sev_num, sev_text, svc, &[Vec::new(), Vec::new()]);
            let buf = &mut self.buf;
            match target.format {
                DirectDestFormat::DatadogLogs => {
                    buf.push(if self.rows == 0 { b'[' } else { b',' });
                    buf.extend_from_slice(b"{\"timestamp\":\"");
                    self.iso.push(doc_ts_ns, buf);
                    buf.push(b'"');
                    if !body.text.is_empty() {
                        buf.extend_from_slice(b",\"message\":\"");
                        RowBody::Text(body).write::<true>(buf);
                        buf.push(b'"');
                    }
                    self.middles[middle].write(buf);
                    if let Some(syslog) = fields.syslog {
                        let at = self.fields.headers.find_datadog(
                            &doc.fields_name,
                            syslog,
                            &mut masking,
                        );
                        buf.extend_from_slice(&self.fields.headers.places[at].alone);
                    } else {
                        buf.extend_from_slice(b",\"ddsource\":\"hallow\"");
                    }
                    buf.push(b'}');
                }
                DirectDestFormat::ElasticBulk | DirectDestFormat::Opensearch => {
                    write_bulk_action(doc, doc_ts_ns, svc, sev_text, &[], &mut self.iso, buf);
                    buf.extend_from_slice(b"{\"@timestamp\":\"");
                    self.iso.push(doc_ts_ns, buf);
                    buf.push(b'"');
                    if !body.text.is_empty() {
                        let key = if target.format == DirectDestFormat::ElasticBulk {
                            &b",\"message\":\""[..]
                        } else {
                            &b",\"body\":\""[..]
                        };
                        buf.extend_from_slice(key);
                        RowBody::Text(body).write::<true>(buf);
                        buf.push(b'"');
                    }
                    self.fields.write(&target.fields, fields, &mut masking, buf);
                    self.middles[middle].write(buf);
                }
                _ => {}
            }
            if middle == ROW_MIDDLES {
                self.middles[middle] = RowMiddle::default();
            }
            self.rows += 1;
            return;
        }

        let masked_fields = collect_masked_fields(fields, &mut masking);
        match target.format {
            DirectDestFormat::DatadogLogs => {
                self.buf.push(if self.rows == 0 { b'[' } else { b',' });
                write_direct_document(
                    doc,
                    doc_ts_ns,
                    sev_num,
                    sev_text,
                    svc,
                    body.text,
                    &masked_fields,
                    &mut self.iso,
                    &mut self.buf,
                );
            }
            DirectDestFormat::ElasticBulk | DirectDestFormat::Opensearch => {
                write_bulk_action(
                    doc,
                    doc_ts_ns,
                    svc,
                    sev_text,
                    &masked_fields,
                    &mut self.iso,
                    &mut self.buf,
                );
                write_direct_document(
                    doc,
                    doc_ts_ns,
                    sev_num,
                    sev_text,
                    svc,
                    body.text,
                    &masked_fields,
                    &mut self.iso,
                    &mut self.buf,
                );
                self.buf.push(b'\n');
            }
            _ => {}
        }
        self.rows += 1;
    }

    #[allow(clippy::too_many_arguments)]
    fn append_loki_row(
        &mut self,
        target: &DirectDestTarget,
        ts_ns: u64,
        sev_num: u8,
        sev_text: &[u8],
        svc: &[u8],
        body: LogText<'_>,
        fields: &LogFields<'_>,
        mut masking: Masking<'_>,
    ) {
        let Some(loki) = &target.loki else {
            return;
        };
        let mut masked_body = Vec::new();
        let body = match &mut masking.with {
            Some((pii, cache)) if masking.body => mask_first(body, pii, cache, &mut masked_body),
            _ => body,
        };
        let svc = if svc.is_empty() { b"unknown" } else { svc };
        let svc_str = utf8_lossy(svc);
        let sev_str = utf8_lossy(sev_text);
        let start = self.buf.len();

        let needs_collect = loki.sends_json || loki.labels_need_fields;
        let masked_fields = needs_collect.then(|| collect_masked_fields(fields, &mut masking));

        if let (Some(doc), Some(collected)) = (&target.doc, &masked_fields)
            && loki.sends_json
        {
            let doc_ts_ns = if ts_ns == 0 { unix_now_ns() } else { ts_ns };
            self.scratch.clear();
            write_direct_document(
                doc,
                doc_ts_ns,
                sev_num,
                sev_text,
                svc,
                body.text,
                collected,
                &mut self.iso,
                &mut self.scratch,
            );
            push_json_bytes_lossy(&mut self.buf, &self.scratch);
        } else {
            self.buf.push(b'"');
            RowBody::Text(body).write::<true>(&mut self.buf);
            self.buf.push(b'"');
        }

        if target.fields.is_on() {
            if let Some(collected) = &masked_fields {
                if !collected.is_empty() {
                    self.buf.extend_from_slice(b",{");
                    for (i, (k, val)) in collected.iter().enumerate() {
                        if i > 0 {
                            self.buf.push(b',');
                        }
                        push_json_bytes_lossy(&mut self.buf, k);
                        self.buf.push(b':');
                        push_json_bytes_lossy(&mut self.buf, &val.text());
                    }
                    self.buf.push(b'}');
                }
            } else {
                self.fields
                    .write(&target.fields, fields, &mut masking, &mut self.buf);
            }
        }

        let entry = LokiEntry {
            ts_ns,
            start,
            end: self.buf.len(),
        };
        if loki.labels.is_empty() {
            self.loki.add_default(&svc_str, &sev_str, entry);
        } else {
            let labels = resolve_loki_labels(
                loki,
                ts_ns,
                &svc_str,
                &sev_str,
                masked_fields.as_deref().unwrap_or(&[]),
                &mut self.iso,
            );
            self.loki.add_labels(labels, entry);
        }
        self.rows += 1;
    }

    #[inline]
    fn encoded_bytes(&self, target: &DirectDestTarget) -> usize {
        match target.format {
            DirectDestFormat::OtlpHttp => {
                self.fast_len
                    .unwrap_or(self.buf.len())
                    .saturating_sub(self.otlp.base)
                    + self.otlp.extra()
            }
            DirectDestFormat::WebhookJson | DirectDestFormat::DatadogLogs => {
                self.fast_len.unwrap_or(self.buf.len()) + usize::from(self.rows > 0)
            }
            DirectDestFormat::Loki => {
                if self.loki.is_fast_active() {
                    self.fast_len.unwrap_or(self.buf.len()) + 4
                } else {
                    self.loki.exact_bytes()
                }
            }
            _ => self.fast_len.unwrap_or(self.buf.len()),
        }
    }

    fn rollback_last(&mut self, target: &DirectDestTarget, prev_len: usize) {
        match target.format {
            DirectDestFormat::Loki => self.loki.pop_last(),
            DirectDestFormat::OtlpHttp => self.otlp.take_last(prev_len),
            _ => {}
        }
        if self.fast_len.is_some() {
            self.fast_len = Some(prev_len);
        } else {
            self.buf.truncate(prev_len);
        }
        self.rows -= 1;
    }

    #[inline]
    fn finish_if_full(
        &mut self,
        target: &DirectDestTarget,
        source_max_rows: usize,
    ) -> Option<ReadyDirectBatch> {
        let len = self.encoded_bytes(target);
        let is_full = self.rows >= target.max_rows.min(source_max_rows.max(1))
            || (target.format == DirectDestFormat::Loki
                && self.loki.stream_count() >= MAX_LOKI_BATCH_STREAMS);
        let max_bytes = target.max_bytes.min(crate::sources::stream_batch_bytes());
        (is_full || len >= max_bytes).then(|| self.finish(target))?
    }

    #[allow(clippy::too_many_lines)]
    fn finish(&mut self, target: &DirectDestTarget) -> Option<ReadyDirectBatch> {
        if self.rows == 0 {
            self.fast_len = None;
            self.otlp.base = 0;
            return None;
        }
        let mut fast_len = self.fast_len.take();
        let mut body_start = 0usize;
        let mut spare: Option<Vec<u8>> = None;
        if matches!(
            target.format,
            DirectDestFormat::WebhookJson | DirectDestFormat::DatadogLogs
        ) {
            match &mut fast_len {
                Some(len) if *len < self.buf.len() => {
                    self.buf[*len] = b']';
                    *len += 1;
                }
                Some(len) => {
                    self.buf.push(b']');
                    *len = self.buf.len();
                }
                None => self.buf.push(b']'),
            }
        } else if target.format == DirectDestFormat::Loki {
            if self.loki.is_fast_active() {
                let len = fast_len.unwrap_or(self.buf.len());
                let need = len + 4;
                if self.buf.len() < need {
                    self.buf.resize(need, 0);
                }
                self.buf[len..need].copy_from_slice(b"]}]}");
                fast_len = Some(need);
                self.loki.finish_fast();
            } else {
                if let Some(len) = fast_len.take() {
                    self.buf.truncate(len);
                }
                let logs = std::mem::take(&mut self.buf);
                let tracked = std::mem::take(&mut self.tracked_cap);
                let out_cap = self.loki.exact_bytes();
                self.ensure_buf(out_cap);
                self.buf.clear();
                self.loki.finish(&logs, &mut self.buf);
                if let Some(pool) = self.output_pool.as_ref().filter(|_| tracked > 0) {
                    pool.recycle(logs, tracked);
                }
            }
        } else if target.format == DirectDestFormat::OtlpHttp {
            let end = fast_len.unwrap_or(self.buf.len());
            if let Some(start) = self.otlp.finish_in_place(&mut self.buf, end) {
                body_start = start;
                fast_len = Some(end);
            } else {
                fast_len = None;
                let logs = std::mem::take(&mut self.buf);
                let tracked = std::mem::take(&mut self.tracked_cap);
                let log_bytes = end.saturating_sub(self.otlp.base);
                self.ensure_buf(log_bytes + self.otlp.around);
                self.buf.clear();
                self.otlp.finish(&logs[..end], &mut self.buf);
                if let Some(pool) = self.output_pool.as_ref().filter(|_| tracked > 0) {
                    pool.recycle(logs, tracked);
                } else if (self.output_pool.is_none() || logs.capacity() <= MAX_OWN_BUF_BYTES)
                    && logs.capacity() <= DEFAULT_OUT_POOL_MAX_RETAIN
                {
                    spare = Some(logs);
                }
            }
        }
        let rows = self.rows;
        let batch_uid = self.batch_uid;
        self.rows = 0;
        self.batch_uid = 0;
        let uri = target.static_uri.clone();
        let body_end = fast_len.unwrap_or(self.buf.len());
        let raw_encoded_bytes = body_end - body_start;
        let needs_compression = target.compression.eq_ignore_ascii_case("gzip")
            || target.compression.eq_ignore_ascii_case("zstd");
        let is_clickhouse = matches!(
            target.format,
            DirectDestFormat::ClickhouseJsonEachRow | DirectDestFormat::ClickhouseRowBinary
        );
        let waits = !target.send_as_otlp
            && target.format != DirectDestFormat::Loki
            && (raw_encoded_bytes < SMALL_BATCH_BYTES || target.is_busy.load(Ordering::Relaxed));
        let raw = self.take_body_range(body_start..body_end);
        if let Some(mut buf) = spare
            && self.buf.capacity() == 0
        {
            buf.clear();
            self.buf = buf;
        }
        let (body, content_encoding) = if waits && !(needs_compression && is_clickhouse) {
            // It is compressed together with the others that it is sent with.
            (raw, None)
        } else {
            compress_outbound(&target.compression, raw)
        };
        let content_type = match target.format {
            DirectDestFormat::WebhookJson
            | DirectDestFormat::SplunkHec
            | DirectDestFormat::DatadogLogs
            | DirectDestFormat::Loki => "application/json",
            DirectDestFormat::SumoLogic
            | DirectDestFormat::ClickhouseJsonEachRow
            | DirectDestFormat::ElasticBulk
            | DirectDestFormat::Opensearch => "application/x-ndjson",
            DirectDestFormat::ClickhouseRowBinary => BINARY,
            DirectDestFormat::OtlpHttp => PROTOBUF,
        };
        Some(ReadyDirectBatch {
            dest_idx: target.dest_idx,
            batch: EncodedHttpBatch {
                uri,
                content_type,
                content_encoding,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: rows,
            },
            batch_uid,
        })
    }
}

/// The content type of `RowBinary` batches.
const BINARY: &str = "application/octet-stream";
/// The content type of OTLP batches.
const PROTOBUF: &str = "application/x-protobuf";

/// The source and the source type of a log from Splunk, if it goes back there.
#[inline]
fn names_of_splunk(
    format: DirectDestFormat,
    fields: &LogFields<'_>,
    masking: &mut Masking<'_>,
) -> [Vec<u8>; 2] {
    let mut names = <[Vec<u8>; 2]>::default();
    if format != DirectDestFormat::SplunkHec || !fields.is_from_splunk() {
        return names;
    }
    fields.for_each(|name, value| {
        let mut places = [SPLUNK_SOURCE, SPLUNK_SOURCETYPE].iter();
        if let Some(at) = places.position(|kept| kept.as_bytes() == name)
            && let Some(text) = masking.field(name, value)
        {
            names[at] = text.into_owned();
        }
    });
    names
}

/// Append the fields of a log as attributes of an OTLP `LogRecord`, which has other places for the
/// ids and the resource.
fn append_attributes(fields: &LogFields<'_>, masking: &mut Masking<'_>, out: &mut Vec<u8>) {
    let of_source = LogFields {
        trace_id: &[],
        span_id: &[],
        resource: &[],
        tape: None,
        ..*fields
    };
    let made = |name: &[u8]| {
        let (tape, event) = fields.tape?;
        tape.get_field(event, name)
    };
    of_source.for_each(|name, value| {
        if made(name).is_some() {
        } else if let Value::Any(value) = value {
            if let Some(value) = masking.any(name, value) {
                append_any(name, &value, out);
            }
        } else if let Some(text) = masking.field(name, value) {
            let (name, text) = (utf8_lossy(name), utf8_lossy(&text));
            append_attribute(RECORD_ATTRIBUTES, name.as_bytes(), text.as_bytes(), out);
        }
    });
    append_tape_attributes(fields, out);
}

/// Append the fields of the OTLP `Resource` for a log of `service`.
fn append_resource(
    service: &[u8],
    fields: &LogFields<'_>,
    masking: &mut Masking<'_>,
    out: &mut Vec<u8>,
) {
    let resource = masking.resource(fields.resource);
    let mut named = None;
    for_each_attribute(&resource, RESOURCE_ATTRIBUTES, |name, value| {
        if name == b"service.name" {
            named = Some(value_text(value) == service);
        }
    });
    // (an OTLP log may come without a service, which has a name in rows only)
    let came_without = !fields.whole.is_empty() || !fields.resource.is_empty();
    let as_it_came = named.unwrap_or(match service {
        b"" => true,
        b"unknown" => came_without,
        _ => false,
    });
    if as_it_came {
        return out.extend_from_slice(&resource);
    }
    if !service.is_empty() {
        let service = utf8_lossy(service);
        append_attribute(
            RESOURCE_ATTRIBUTES,
            b"service.name",
            service.as_bytes(),
            out,
        );
    }
    for_each_resource_field(&resource, |field, is_service| {
        if !is_service {
            out.extend_from_slice(field);
        }
    });
}

/// Append what pipelines made as attributes of an OTLP `LogRecord`.
fn append_tape_attributes(fields: &LogFields<'_>, out: &mut Vec<u8>) {
    let Some((tape, event)) = fields.tape else {
        return;
    };
    let raw = tape.raw_fields(event);
    let bytes = tape.bytes();
    let mut est = 0usize;
    for field in raw {
        if !field.active {
            continue;
        }
        let val_len = match field.value {
            FieldValue::Null => continue,
            FieldValue::Str(r) | FieldValue::Json(r) => r.len as usize,
            FieldValue::Int(_) | FieldValue::Float(_) | FieldValue::Bool(_) => 12,
        };
        est += field.key.len as usize + val_len + 12;
    }
    out.reserve(est);
    let (mut any, mut pair) = (Vec::new(), Vec::new());
    for field in raw {
        if !field.active {
            continue;
        }
        let name = field.key.as_slice(bytes);
        match field.value {
            FieldValue::Null => {}
            FieldValue::Str(r) => {
                append_attribute(RECORD_ATTRIBUTES, name, r.as_slice(bytes), out);
            }
            FieldValue::Bool(b) => {
                start_attribute(RECORD_ATTRIBUTES, name, 2, out);
                out.push(2 << 3);
                out.push(u8::from(b));
            }
            FieldValue::Int(i) => {
                let u = i.cast_unsigned();
                start_attribute(RECORD_ATTRIBUTES, name, 1 + varint_len_u64(u), out);
                out.push(3 << 3);
                encode_varint(u, out);
            }
            FieldValue::Float(f) => {
                start_attribute(RECORD_ATTRIBUTES, name, 9, out);
                out.push((4 << 3) | WIRE_I64);
                out.extend_from_slice(&f.to_le_bytes());
            }
            FieldValue::Json(_) => {
                append_otlp_attr_kv(
                    RECORD_ATTRIBUTES,
                    name,
                    field.value,
                    tape,
                    &mut any,
                    &mut pair,
                    out,
                );
            }
        }
    }
}

/// Append one OTLP `LogRecord`. Its text is finished, so that all lengths are known.
#[inline]
fn push_otlp_record(
    out: &mut Vec<u8>,
    ts_ns: u64,
    middle: &RowMiddle,
    body: LogText<'_>,
    attributes: [&[u8]; 3],
    fields: &LogFields<'_>,
) {
    let text = if body.plain_ascii
        || body
            .marks
            .is_some_and(|(marks, at)| !marks.any::<SPECIAL>(at, at + body.text.len()))
    {
        Cow::Borrowed(body.text)
    } else {
        match utf8_lossy(body.text) {
            Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
            Cow::Owned(s) => Cow::Owned(s.into_bytes()),
        }
    };
    let value = 1 + varint_len(text.len()) + text.len();
    let observed = fields.observed_ns_of(ts_ns).to_le_bytes();
    let has_observed = observed != [0; 8];
    let mut record = 9 + middle.len + 1 + varint_len(value) + value;
    record += if has_observed { 1 + observed.len() } else { 0 };
    for part in attributes {
        record += part.len();
    }
    let ids = [(9, fields.trace_id), (10, fields.span_id)].map(|(number, id)| {
        if !id.is_empty() {
            record += 1 + varint_len(id.len()) + id.len();
        }
        (number, id)
    });
    out.push(2 << 3 | WIRE_LEN);
    encode_varint(record as u64, out);
    out.push(1 << 3 | WIRE_I64);
    out.extend_from_slice(&ts_ns.to_le_bytes());
    middle.write(out);
    out.push(5 << 3 | WIRE_LEN);
    encode_varint(value as u64, out);
    append_len_field(1, &text, out);
    for part in attributes {
        out.extend_from_slice(part);
    }
    for (number, id) in ids {
        if !id.is_empty() {
            append_len_field(number, id, out);
        }
    }
    if has_observed {
        out.push(11 << 3 | WIRE_I64);
        out.extend_from_slice(&observed);
    }
}

/// Append an OTLP `LogRecord` as it came, but with its `text`, which is masked, and with its
/// attributes masked.
fn push_whole_record(out: &mut Vec<u8>, record: &[u8], text: &[u8], masking: &mut Masking<'_>) {
    if masking.with.is_none() {
        return append_len_field(2, record, out);
    }
    let mut masked = Vec::with_capacity(record.len() + 64);
    let mut at = 0;
    while at < record.len() {
        let start = at;
        let Ok((number, wire)) = read_tag(record, &mut at) else {
            break;
        };
        let value = at;
        if skip_field(record, &mut at, wire).is_err() {
            break;
        }
        let field = &record[start..at];
        let inside = |at: usize| read_len_delimited(record, &mut { at }).unwrap_or_default();
        match (number, wire) {
            (5, WIRE_LEN) => {
                let body = inside(value);
                if matches!(read_tag(body, &mut 0), Ok((1, WIRE_LEN))) {
                    let len = 1 + varint_len(text.len()) + text.len();
                    masked.push(5 << 3 | WIRE_LEN);
                    encode_varint(len as u64, &mut masked);
                    append_len_field(1, text, &mut masked);
                } else if let Some(body) = masking.any(b"body", body) {
                    append_len_field(5, &body, &mut masked);
                }
            }
            (6, WIRE_LEN) => for_each_attribute(field, RECORD_ATTRIBUTES, |name, value| {
                if let Some(value) = masking.any(name, value) {
                    append_any(name, &value, &mut masked);
                }
            }),
            (3, WIRE_LEN) => {
                if let Some((pii, cache)) = &mut masking.with {
                    let text = pii.mask_severity(inside(value), cache);
                    append_len_field(3, &text, &mut masked);
                }
            }
            // The name of the event is text that the sender chose.
            (12, WIRE_LEN) => {
                if let Some(name) = masking.field(b"event_name", Value::Text(inside(value))) {
                    append_len_field(12, &name, &mut masked);
                }
            }
            // (nothing says what is in fields that do not exist yet)
            (1 | 2 | 7..=11, _) => masked.extend_from_slice(field),
            _ => {}
        }
    }
    append_len_field(2, &masked, out);
}

/// The first `rows` logs of an OTLP batch, and the rest.
fn split_otlp(raw: &[u8], rows: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut halves = [(); 2].map(|()| LogBatchFramer::new(usize::MAX));
    let mut seen = 0;
    scan_export_logs_request(raw, |log| {
        halves[usize::from(seen >= rows)].push(&EmittedLog {
            raw_resource: log.raw_resource,
            raw_scope: log.raw_scope,
            raw_log_record: log.raw_log_record,
            again: None,
        });
        seen += 1;
    })
    .ok()?;
    let [left, right] = halves.map(|mut half| half.take_batch());
    Some((left?.0.to_vec(), right?.0.to_vec()))
}

/// Where the first `rows` rows of a `RowBinary` batch end. Rows may have a map of other fields.
fn end_of_binary_rows(raw: &[u8], rows: usize, has_fields: bool) -> Option<usize> {
    fn skip_text(raw: &[u8], at: &mut usize) -> Option<()> {
        let len = read_varint(raw, at).ok()?;
        *at = at.checked_add(usize::try_from(len).ok()?)?;
        Some(())
    }
    let mut at = 0usize;
    for _ in 0..rows {
        at += 9; // time and severity number
        for _ in 0..3 {
            skip_text(raw, &mut at)?;
        }
        if has_fields {
            for _ in 0..read_varint(raw, &mut at).ok()? {
                skip_text(raw, &mut at)?;
                skip_text(raw, &mut at)?;
            }
        }
    }
    (at <= raw.len()).then_some(at)
}

/// Where the first `rows` rows (at least one) of a JSON batch end.
fn end_of_rows(json: &[u8], rows: usize) -> Option<usize> {
    let (mut depth, mut in_text, mut escaped, mut seen) = (0usize, false, false, 0usize);
    for (at, &b) in json.iter().enumerate() {
        if in_text {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_text = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_text = true,
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                seen += usize::from(depth == 0);
                if seen == rows {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Several batches of the same form as one. JSON lines, `RowBinary` rows, OTLP requests and
/// compressed bodies can simply follow each other.
pub(crate) fn merge_encoded_batches(
    batches: &[&EncodedHttpBatch],
) -> Option<(EncodedHttpBatch, Vec<Bytes>)> {
    let (first, rest) = batches.split_first()?;
    let mut merged = EncodedHttpBatch::clone(first);
    let mut parts = Vec::with_capacity(2 * batches.len());
    parts.push(std::mem::take(&mut merged.body));
    let is_list = is_json_list(first);
    for batch in rest {
        let mut part = batch.body.clone();
        if is_list && let Some(before) = parts.last_mut() {
            // (the "]" of the one before, and the "[" of this one)
            before.truncate(before.len() - 1);
            parts.push(Bytes::from_static(b","));
            part = part.slice(1..);
        }
        parts.push(part);
        merged.raw_encoded_bytes += batch.raw_encoded_bytes.saturating_sub(usize::from(is_list));
        merged.event_count += batch.event_count;
    }
    Some((merged, parts))
}

/// Whether the rows are a JSON list, not lines.
pub(crate) fn is_json_list(batch: &EncodedHttpBatch) -> bool {
    batch.content_encoding.is_none()
        && batch.content_type == "application/json"
        && batch.body.len() > 2
        && batch.body.starts_with(b"[")
        && batch.body.ends_with(b"]")
}

/// Whether `raw` is an Elasticsearch/`OpenSearch` `_bulk` NDJSON payload (two lines per event).
fn is_bulk_ndjson(raw: &[u8]) -> bool {
    raw.starts_with(b"{\"index\":{\"_index\":") || raw.starts_with(b"{\"create\":{\"_index\":")
}

/// Byte offset immediately after `rows` bulk `(action\ndoc\n)` pairs.
fn end_of_bulk_rows(raw: &[u8], rows: usize) -> Option<usize> {
    let mut at = 0usize;
    let lines = rows.checked_mul(2)?;
    for _ in 0..lines {
        let rel = memchr(b'\n', raw.get(at..)?)?;
        at += rel + 1;
    }
    Some(at)
}

/// Split a Grafana Loki `{"streams":[...]}` JSON push payload into two valid push payloads holding
/// the first `first_rows` entries and the remaining entries.
fn split_loki_push(raw: &[u8], first_rows: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut streams_arr: &[u8] = &[];
    if !mini_json::for_each_object_field(raw, |k, v| {
        if k == "streams" {
            streams_arr = v;
        }
    }) || streams_arr.is_empty()
    {
        return None;
    }
    let mut left = b"{\"streams\":[".to_vec();
    let mut right = b"{\"streams\":[".to_vec();
    let (mut left_streams, mut right_streams) = (0usize, 0usize);
    let mut seen = 0usize;
    let ok = mini_json::for_each_array_item(streams_arr, |stream_obj| {
        let (mut labels, mut values) = (&b""[..], &b""[..]);
        let _ = mini_json::for_each_object_field(stream_obj, |k, v| match k {
            "stream" => labels = v,
            "values" => values = v,
            _ => {}
        });
        if labels.is_empty() || values.is_empty() {
            return;
        }
        let (mut left_open, mut right_open) = (false, false);
        let _ = mini_json::for_each_array_item(values, |entry| {
            let (dst, open, streams) = if seen < first_rows {
                (&mut left, &mut left_open, &mut left_streams)
            } else {
                (&mut right, &mut right_open, &mut right_streams)
            };
            if *open {
                dst.push(b',');
            } else {
                if *streams > 0 {
                    dst.push(b',');
                }
                dst.extend_from_slice(b"{\"stream\":");
                dst.extend_from_slice(labels);
                dst.extend_from_slice(b",\"values\":[");
                *open = true;
                *streams += 1;
            }
            dst.extend_from_slice(entry);
            seen += 1;
        });
        if left_open {
            left.extend_from_slice(b"]}");
        }
        if right_open {
            right.extend_from_slice(b"]}");
        }
    });
    if !ok || seen <= first_rows || left_streams == 0 || right_streams == 0 {
        return None;
    }
    left.extend_from_slice(b"]}");
    right.extend_from_slice(b"]}");
    Some((left, right))
}

/// Partition a pre-encoded Elasticsearch/`OpenSearch` `_bulk` request into `[again, refused]`
/// batches by 0-based row index, rewriting `{"index":` to `{"create":` on `again` rows when
/// `to_create` is set (learned data stream).
pub(crate) fn partition_encoded_bulk_rows(
    batch: &EncodedHttpBatch,
    parts: &[Bytes],
    again: &[usize],
    refused: &[usize],
    to_create: bool,
) -> [Option<EncodedHttpBatch>; 2] {
    if again.is_empty() && refused.is_empty() {
        return [None, None];
    }
    let wire = if parts.len() == 1 {
        parts[0].clone()
    } else {
        Bytes::from(parts.concat())
    };
    let encoding = batch.content_encoding.unwrap_or("");
    let Ok(raw) = decompress_http_body(encoding, &wire, batch.raw_encoded_bytes) else {
        return [None, None];
    };
    let mut tags = vec![0u8; batch.event_count];
    for &idx in again {
        if let Some(slot) = tags.get_mut(idx) {
            *slot = 1;
        }
    }
    for &idx in refused {
        if let Some(slot) = tags.get_mut(idx) {
            *slot = 2;
        }
    }
    let (mut again_buf, mut refused_buf) = (Vec::new(), Vec::new());
    let (mut again_count, mut refused_count) = (0usize, 0usize);
    let mut at = 0usize;
    for tag in tags {
        let Some(action_nl) = memchr(b'\n', &raw[at..]) else {
            return [None, None];
        };
        let action_end = at + action_nl + 1;
        let Some(doc_nl) = memchr(b'\n', &raw[action_end..]) else {
            return [None, None];
        };
        let doc_end = action_end + doc_nl + 1;
        match tag {
            1 => {
                let action = &raw[at..action_end];
                if to_create && let Some(rest) = action.strip_prefix(b"{\"index\":") {
                    again_buf.extend_from_slice(b"{\"create\":");
                    again_buf.extend_from_slice(rest);
                } else {
                    again_buf.extend_from_slice(action);
                }
                again_buf.extend_from_slice(&raw[action_end..doc_end]);
                again_count += 1;
            }
            2 => {
                refused_buf.extend_from_slice(&raw[at..doc_end]);
                refused_count += 1;
            }
            _ => {}
        }
        at = doc_end;
    }
    let wrap = |buf: Vec<u8>, count: usize| -> Option<EncodedHttpBatch> {
        if count == 0 {
            return None;
        }
        let raw_encoded_bytes = buf.len();
        Some(EncodedHttpBatch {
            content_encoding: None,
            body: Bytes::from(buf),
            raw_encoded_bytes,
            event_count: count,
            ..batch.clone()
        })
    };
    [
        wrap(again_buf, again_count),
        wrap(refused_buf, refused_count),
    ]
}

/// The two halves of a batch with at least two rows, each a complete batch.
pub(crate) fn split_encoded_batch(
    batch: &EncodedHttpBatch,
) -> Option<(EncodedHttpBatch, EncodedHttpBatch)> {
    let first_rows = batch.event_count / 2;
    if first_rows == 0 {
        return None;
    }
    let encoding = batch.content_encoding.unwrap_or("");
    let raw = decompress_http_body(encoding, &batch.body, batch.raw_encoded_bytes).ok()?;
    let (left, right) = if batch.content_type == PROTOBUF {
        split_otlp(&raw, first_rows)?
    } else if batch.content_type == BINARY {
        let has_fields = end_of_binary_rows(&raw, batch.event_count, false) != Some(raw.len());
        let (left, right) = raw.split_at(end_of_binary_rows(&raw, first_rows, has_fields)?);
        (left.to_vec(), right.to_vec())
    } else if batch.content_type == "application/json" && raw.starts_with(b"{\"streams\":[") {
        split_loki_push(&raw, first_rows)?
    } else if is_bulk_ndjson(&raw) {
        let split = end_of_bulk_rows(&raw, first_rows)?;
        let (left, right) = raw.split_at(split);
        if right.is_empty() {
            return None;
        }
        (left.to_vec(), right.to_vec())
    } else {
        let (left, right) = raw.split_at(end_of_rows(&raw, first_rows)?);
        // The rows are a JSON list or lines.
        if raw.starts_with(b"[") {
            let right = right.strip_prefix(b",")?;
            ([left, b"]"].concat(), [b"[", right].concat())
        } else {
            let right = right.strip_prefix(b"\n")?;
            ([left, b"\n"].concat(), right.to_vec())
        }
    };
    let half = |raw: Vec<u8>, event_count| {
        let raw_encoded_bytes = raw.len();
        let (body, content_encoding) = compress_outbound(encoding, raw.into());
        EncodedHttpBatch {
            content_encoding,
            body,
            raw_encoded_bytes,
            event_count,
            ..batch.clone()
        }
    };
    Some((
        half(left, first_rows),
        half(right, batch.event_count - first_rows),
    ))
}

impl Drop for DirectDestBuffer {
    fn drop(&mut self) {
        if let Some(ref pool) = self.output_pool
            && self.tracked_cap > 0
        {
            let buf = std::mem::take(&mut self.buf);
            let tracked = std::mem::take(&mut self.tracked_cap);
            pool.recycle(buf, tracked);
        }
    }
}

/// Cached OTLP archive framing for the active [`FastSyslogHeader`].
#[derive(Debug, Default)]
struct FastArchiveHeader {
    archive_idx: Option<usize>,
    /// Encoded `severity_number` and `severity_text` fields (fields 2 and 3 of `LogRecord`).
    middle: Vec<u8>,
    /// Encoded `LogRecord.attributes` for the syslog header (field 6).
    attrs: Vec<u8>,
    /// Masked `service.name` used to group records in `OtlpGroups`.
    service: Vec<u8>,
    scope: &'static [u8],
    group: usize,
    otlp_gen: u64,
}

impl FastArchiveHeader {
    /// Return the active `OtlpGroups` group index, re-resolving if `abuf.otlp` cleared its table.
    #[inline]
    fn group(
        &mut self,
        abuf: &mut DirectDestBuffer,
        pii: &PiiFirewall,
        pii_cache: &mut PiiCache,
    ) -> usize {
        if abuf.otlp.generation != self.otlp_gen || self.group >= abuf.otlp.groups.len() {
            self.resolve_group(abuf, pii, pii_cache);
        }
        self.group
    }

    #[cold]
    fn resolve_group(
        &mut self,
        abuf: &mut DirectDestBuffer,
        pii: &PiiFirewall,
        pii_cache: &mut PiiCache,
    ) {
        let fields = LogFields {
            scope: self.scope,
            ..Default::default()
        };
        let group = pii_cache.uncounted(|cache| {
            let mut masking = Masking {
                with: Some((pii, cache)).filter(|(p, _)| p.is_enabled()),
                body: false,
                fields: true,
            };
            abuf.otlp.find(&self.service, &fields, &mut masking)
        });
        self.group = group;
        self.otlp_gen = abuf.otlp.generation;
    }
}

/// Cached RFC 5424 header and pre-encoded framing reused across matching logs.
#[derive(Debug, Default)]
struct FastSyslogHeader {
    dest_idx: usize,
    default_service: Vec<u8>,
    pri: [u8; 8],
    pri_len: u8,
    ts_len: u8,
    after_ts: Vec<u8>,
    head: Vec<u8>,
    /// Static text written immediately after the ISO timestamp (Datadog, Elastic, `OpenSearch`).
    after_iso: &'static [u8],
    iso: IsoTimeCache,
    last_ns: u64,
    last_sec: u64,
    suffix: Vec<u8>,
    /// Learned `is_data_stream` state baked into `head` for Elastic/`OpenSearch`.
    is_data_stream: bool,
    /// Pre-encoded `{"streams":[{"stream":{...},"values":[` prefix for Loki fast mode.
    loki_prefix: Vec<u8>,
    loki_stream_json: Vec<u8>,
    loki_labels: Vec<(String, String)>,
    archive: FastArchiveHeader,
}

impl FastSyslogHeader {
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn match_header(&mut self, rem: &[u8], day_cache: &mut DayCache) -> Option<(u64, usize)> {
        let (pri_len, after_len) = (usize::from(self.pri_len), self.after_ts.len());
        if pri_len == 0
            || rem.len() < pri_len + 20 + after_len
            || rem[..pri_len] != self.pri[..pri_len]
        {
            return None;
        }
        let ts_end = if rem.get(pri_len + usize::from(self.ts_len)) == Some(&b' ') {
            pri_len + usize::from(self.ts_len)
        } else {
            let rel = memchr(b' ', &rem[pri_len..(pri_len + 36).min(rem.len())])?;
            self.ts_len = u8::try_from(rel).ok()?;
            pri_len + rel
        };
        let after_end = ts_end + after_len;
        if rem.len() < after_end
            || !same_name(&self.after_ts, &rem[ts_end..after_end])
            || matches!(rem.get(after_end), Some(b' ' | 0xEF))
        {
            return None;
        }
        day_cache
            .parse_rfc3339_fast(&rem[pri_len..ts_end])
            .filter(|&ns| ns != 0)
            .map(|ns| (ns, after_end))
    }
}

#[derive(Clone, Copy)]
enum FastEmail<'a> {
    Off,
    Static(&'a [u8]),
    SlowOnHit,
}

#[derive(Clone, Copy)]
struct FastPlan<'a> {
    dest_idx: usize,
    target: &'a DirectDestTarget,
    archive: Option<(usize, &'a DirectDestTarget)>,
    email: FastEmail<'a>,
}

#[inline]
fn fast_plan(state: &DirectLogState) -> Option<FastPlan<'_>> {
    let plan = state.plan.as_ref()?;
    let &[dest_idx] = plan.static_places.all.as_slice() else {
        return None;
    };
    if state.pipelines.is_some()
        || plan.exporter.is_some()
        || (state.archives_raw() && state.pii.is_enabled())
        || state.taps.live.as_ref().is_some_and(|l| l.is_active())
        || !plan.is_per_batch_static
        || plan.static_places.ask_for_new()
    {
        return None;
    }
    let archive = match plan.archive {
        Some(idx) => Some((idx, plan.target(idx)?)),
        None => None,
    };
    let target = plan.target(dest_idx).filter(|t| {
        !t.send_as_otlp
            && match t.format {
                DirectDestFormat::WebhookJson => t.vendor_cap_bytes.is_none(),
                DirectDestFormat::SumoLogic => true,
                DirectDestFormat::DatadogLogs => t.doc.as_ref().is_some_and(|d| d.fast_ok),
                DirectDestFormat::ElasticBulk | DirectDestFormat::Opensearch => {
                    t.doc.as_ref().is_some_and(|d| {
                        d.fast_ok
                            && matches!(d.index_mode, IndexMode::Static | IndexMode::ServiceOnly)
                    })
                }
                DirectDestFormat::Loki => t
                    .loki
                    .as_ref()
                    .is_some_and(|l| !l.sends_json && !l.labels_need_time && !l.labels_need_fields),
                _ => false,
            }
    })?;
    let email = if !state.pii.is_enabled() {
        FastEmail::Off
    } else if let Some(repl) = state.pii.email_static_replacement() {
        FastEmail::Static(repl)
    } else if state.pii.is_email_only() {
        FastEmail::SlowOnHit
    } else {
        return None;
    };
    Some(FastPlan {
        dest_idx,
        target,
        archive,
        email,
    })
}

enum FastStep {
    Done(usize, usize, usize, usize),
    Incomplete,
    SlowPath,
}

#[inline]
fn copy_body_fast(
    src: &[u8],
    max_body: usize,
    at_end: bool,
    dst: &mut [u8],
    email: FastEmail<'_>,
) -> FastStep {
    let check_email = !matches!(email, FastEmail::Off);
    let (mut s, mut d, mut cursor, mut hits) = (0, 0, 0, 0);
    loop {
        let (from, to) = (&src[s..], &mut dst[d..]);
        let copied = if check_email {
            hwide::escape::<true>(from, to)
        } else {
            hwide::escape::<false>(from, to)
        };
        let (read, written) = copied.unwrap_or_default();
        (s, d) = (s + read, d + written);
        // (at the end of `dst`, or on another processor)
        let is_plain =
            |b: &u8| (0x20..0x80).contains(b) && !matches!(b, b'"' | b'\\' | b'@' | b'%');
        if src.get(s).is_some_and(is_plain) {
            let n = copy_plain_json(&src[s..], &mut dst[d..], check_email);
            (s, d) = (s + n, d + n);
        }
        if s == src.len() {
            return if at_end {
                FastStep::Incomplete
            } else {
                FastStep::SlowPath
            };
        }
        if d >= dst.len() {
            return FastStep::SlowPath;
        }
        match src[s] {
            b'\n' if s <= max_body => return FastStep::Done(d, s, s + 1, hits),
            b'\r' if src.get(s + 1) == Some(&b'\n') && s <= max_body => {
                return FastStep::Done(d, s, s + 2, hits);
            }
            b'@' if check_email => {
                let FastEmail::Static(repl) = email else {
                    return FastStep::SlowPath;
                };
                if let Some((start, end)) = match_email_at(src, cursor, s) {
                    d -= s - start;
                    if d + repl.len() > dst.len() {
                        return FastStep::SlowPath;
                    }
                    dst[d..d + repl.len()].copy_from_slice(repl);
                    (d, hits, cursor, s) = (d + repl.len(), hits + 1, end, end);
                } else {
                    (dst[d], d, s, cursor) = (b'@', d + 1, s + 1, s + 1);
                }
            }
            b'%' if check_email => {
                if src[s + 1..].starts_with(b"40") {
                    return FastStep::SlowPath;
                }
                (dst[d], d, s) = (b'%', d + 1, s + 1);
            }
            b @ (b'"' | b'\\') if d + 2 <= dst.len() => {
                (dst[d], dst[d + 1], d, s) = (b'\\', b, d + 2, s + 1);
            }
            _ => return FastStep::SlowPath,
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn encode_fast_webhook(
    dbuf: &mut DirectDestBuffer,
    h: &mut FastSyslogHeader,
    target: &DirectDestTarget,
    start: usize,
    ts_ns: u64,
    src: &[u8],
    max_body: usize,
    at_end: bool,
    email: FastEmail<'_>,
) -> FastStep {
    const E8: u64 = 100_000_000;
    const E9: u64 = 1_000_000_000;
    if !(1_000_000_000_000_000_000..10_000_000_000_000_000_000).contains(&ts_ns) {
        return FastStep::SlowPath;
    }
    let is_list = target.format == DirectDestFormat::WebhookJson;
    let ts_off = usize::from(is_list) + 16;
    let Some(slot) = h.head.get_mut(ts_off..ts_off + 19) else {
        return FastStep::SlowPath;
    };
    if ts_ns != h.last_ns {
        let sec = ts_ns / E9;
        if sec == h.last_sec {
            let sub = ts_ns - sec * E9;
            slot[10] = b'0' + u8::try_from(sub / E8).unwrap_or(0);
            slot[11..19].copy_from_slice(&eight_digits(sub % E8));
        } else {
            slot[..3].copy_from_slice(&eight_digits(ts_ns / E8 / E8)[5..]);
            slot[3..11].copy_from_slice(&eight_digits(ts_ns / E8 % E8));
            slot[11..19].copy_from_slice(&eight_digits(ts_ns % E8));
            h.last_sec = sec;
        }
        h.last_ns = ts_ns;
    }
    if is_list {
        h.head[0] = if dbuf.rows == 0 { b'[' } else { b',' };
    }
    let (head, suf) = (&h.head[..], &h.suffix[..]);
    dbuf.ensure_fast_room(start, head.len() + suf.len() + 4096);
    let (body_dst, lim) = (start + head.len(), dbuf.buf.len().saturating_sub(suf.len()));
    if body_dst >= lim {
        return FastStep::SlowPath;
    }
    dbuf.buf[start..body_dst].copy_from_slice(head);
    match copy_body_fast(src, max_body, at_end, &mut dbuf.buf[body_dst..lim], email) {
        FastStep::Done(w, blen, next, hits) => {
            let end = body_dst + w + suf.len();
            if dbuf.rows > 0
                && let Some(vcap) = target.vendor_cap_bytes
                && end + usize::from(is_list) > vcap
            {
                return FastStep::SlowPath;
            }
            dbuf.buf[body_dst + w..end].copy_from_slice(suf);
            FastStep::Done(end, blen, next, hits)
        }
        other => other,
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn encode_fast_iso(
    dbuf: &mut DirectDestBuffer,
    h: &mut FastSyslogHeader,
    target: &DirectDestTarget,
    start: usize,
    ts_ns: u64,
    src: &[u8],
    max_body: usize,
    at_end: bool,
    email: FastEmail<'_>,
) -> FastStep {
    let is_datadog = target.format == DirectDestFormat::DatadogLogs;
    if is_datadog && target.doc.as_ref().is_some_and(|d| d.is_flat) && src.first() == Some(&b'{') {
        return FastStep::SlowPath;
    }
    if is_datadog && !h.head.is_empty() {
        h.head[0] = if dbuf.rows == 0 { b'[' } else { b',' };
    }
    let (head, after_iso, suf) = (&h.head[..], h.after_iso, &h.suffix[..]);
    dbuf.ensure_fast_room(start, head.len() + 30 + after_iso.len() + suf.len() + 4096);
    let ts_pos = start + head.len();
    let lim = dbuf.buf.len().saturating_sub(suf.len());
    if ts_pos + 30 + after_iso.len() >= lim {
        return FastStep::SlowPath;
    }
    dbuf.buf[start..ts_pos].copy_from_slice(head);
    let ts_len = h.iso.write_slice(&mut dbuf.buf[ts_pos..], ts_ns);
    let body_dst = ts_pos + ts_len + after_iso.len();
    dbuf.buf[ts_pos + ts_len..body_dst].copy_from_slice(after_iso);
    match copy_body_fast(src, max_body, at_end, &mut dbuf.buf[body_dst..lim], email) {
        FastStep::Done(0, ..) => FastStep::SlowPath,
        FastStep::Done(w, blen, next, hits) => {
            let end = body_dst + w + suf.len();
            let close_extra = usize::from(is_datadog);
            if dbuf.rows > 0
                && let Some(vcap) = target.vendor_cap_bytes
                && end + close_extra > vcap
            {
                return FastStep::SlowPath;
            }
            dbuf.buf[body_dst + w..end].copy_from_slice(suf);
            FastStep::Done(end, blen, next, hits)
        }
        other => other,
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn encode_fast_loki(
    dbuf: &mut DirectDestBuffer,
    h: &mut FastSyslogHeader,
    target: &DirectDestTarget,
    start: usize,
    ts_ns: u64,
    src: &[u8],
    max_body: usize,
    at_end: bool,
    email: FastEmail<'_>,
) -> FastStep {
    const E8: u64 = 100_000_000;
    const E9: u64 = 1_000_000_000;
    if !(1_000_000_000_000_000_000..10_000_000_000_000_000_000).contains(&ts_ns) {
        return FastStep::SlowPath;
    }
    if dbuf.rows > 0
        && (!dbuf.loki.is_fast_same_stream(&h.loki_labels) || ts_ns < dbuf.loki.fast_last_ts)
    {
        return FastStep::SlowPath;
    }
    let Some(slot) = h.head.get_mut(3..22) else {
        return FastStep::SlowPath;
    };
    if ts_ns != h.last_ns {
        let sec = ts_ns / E9;
        if sec == h.last_sec {
            let sub = ts_ns - sec * E9;
            slot[10] = b'0' + u8::try_from(sub / E8).unwrap_or(0);
            slot[11..19].copy_from_slice(&eight_digits(sub % E8));
        } else {
            slot[..3].copy_from_slice(&eight_digits(ts_ns / E8 / E8)[5..]);
            slot[3..11].copy_from_slice(&eight_digits(ts_ns / E8 % E8));
            slot[11..19].copy_from_slice(&eight_digits(ts_ns % E8));
            h.last_sec = sec;
        }
        h.last_ns = ts_ns;
    }
    let prefix = if dbuf.rows == 0 {
        &h.loki_prefix[..]
    } else {
        &[][..]
    };
    let head = if dbuf.rows == 0 {
        &h.head[1..]
    } else {
        &h.head[..]
    };
    let suf = &h.suffix[..];
    dbuf.ensure_fast_room(start, prefix.len() + head.len() + suf.len() + 4096);
    let head_pos = start + prefix.len();
    let body_dst = head_pos + head.len();
    let lim = dbuf.buf.len().saturating_sub(suf.len());
    if body_dst >= lim {
        return FastStep::SlowPath;
    }
    if !prefix.is_empty() {
        dbuf.buf[start..head_pos].copy_from_slice(prefix);
    }
    dbuf.buf[head_pos..body_dst].copy_from_slice(head);
    match copy_body_fast(src, max_body, at_end, &mut dbuf.buf[body_dst..lim], email) {
        FastStep::Done(w, blen, next, hits) => {
            let end = body_dst + w + suf.len();
            if dbuf.rows > 0
                && let Some(vcap) = target.vendor_cap_bytes
                && end + 4 > vcap
            {
                return FastStep::SlowPath;
            }
            dbuf.buf[body_dst + w..end].copy_from_slice(suf);
            if dbuf.rows == 0 {
                dbuf.loki.begin_fast(&h.loki_labels, &h.loki_stream_json);
            }
            dbuf.loki.push_fast_entry(ts_ns, body_dst - 1, end - 1);
            FastStep::Done(end, blen, next, hits)
        }
        other => other,
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn encode_fast_row(
    dbuf: &mut DirectDestBuffer,
    h: &mut FastSyslogHeader,
    target: &DirectDestTarget,
    start: usize,
    ts_ns: u64,
    src: &[u8],
    max_body: usize,
    at_end: bool,
    email: FastEmail<'_>,
) -> FastStep {
    match target.format {
        DirectDestFormat::WebhookJson | DirectDestFormat::SumoLogic => {
            encode_fast_webhook(dbuf, h, target, start, ts_ns, src, max_body, at_end, email)
        }
        DirectDestFormat::DatadogLogs
        | DirectDestFormat::ElasticBulk
        | DirectDestFormat::Opensearch => {
            encode_fast_iso(dbuf, h, target, start, ts_ns, src, max_body, at_end, email)
        }
        DirectDestFormat::Loki => {
            encode_fast_loki(dbuf, h, target, start, ts_ns, src, max_body, at_end, email)
        }
        _ => FastStep::SlowPath,
    }
}

/// Append one OTLP `ScopeLogs.log_records` entry directly into `abuf` in slice mode.
#[inline]
fn encode_fast_archive(
    abuf: &mut DirectDestBuffer,
    ah: &FastArchiveHeader,
    target: &DirectDestTarget,
    group: usize,
    ts_ns: u64,
    body: &[u8],
) -> usize {
    let start = abuf.enter_fast_otlp(target, group);
    let body_len = body.len();
    let any_len = 1 + varint_len(body_len) + body_len;
    let record_len = 9 + ah.middle.len() + 1 + varint_len(any_len) + any_len + ah.attrs.len() + 9;
    let total_len = 1 + varint_len(record_len) + record_len;
    abuf.ensure_fast_room(start, total_len);
    let end = start + total_len;
    let dst = &mut abuf.buf[start..end];
    let mut p = 0;
    dst[p] = 2 << 3 | WIRE_LEN;
    p += 1;
    write_varint_slice(record_len as u64, dst, &mut p);
    let ts_le = ts_ns.to_le_bytes();
    dst[p] = 1 << 3 | WIRE_I64;
    p += 1;
    dst[p..p + 8].copy_from_slice(&ts_le);
    p += 8;
    dst[p..p + ah.middle.len()].copy_from_slice(&ah.middle);
    p += ah.middle.len();
    dst[p] = 5 << 3 | WIRE_LEN;
    p += 1;
    write_varint_slice(any_len as u64, dst, &mut p);
    dst[p] = 1 << 3 | WIRE_LEN;
    p += 1;
    write_varint_slice(body_len as u64, dst, &mut p);
    dst[p..p + body_len].copy_from_slice(body);
    p += body_len;
    dst[p..p + ah.attrs.len()].copy_from_slice(&ah.attrs);
    p += ah.attrs.len();
    dst[p] = 11 << 3 | WIRE_I64;
    p += 1;
    dst[p..p + 8].copy_from_slice(&ts_le);
    abuf.otlp.add(group, start..end);
    abuf.rows += 1;
    abuf.fast_len = Some(end);
    end
}

/// Reusable per-connection / per-request direct-path batch encoder session.
#[derive(Debug)]
pub struct DirectBatchSession {
    buffers: Vec<DirectDestBuffer>,
    output_pool: Option<Arc<BufferPool>>,
    pii_cache: PiiCache,
    masked: Vec<u8>,
    /// The text for the archive, if something in it was masked.
    archived: Vec<u8>,
    /// Reads the structured data of syslog messages.
    tape: Option<EventTape>,
    /// Reusable marks for HTTP request bodies (Splunk HEC JSON / raw).
    marks: ByteMarks,
    /// Reusable attribute buffer for Splunk HEC JSON `fields`.
    hec_attrs: Attributes,
    day_cache: DayCache,
    places: Places,
    /// Where rules sent the log that is encoded now, as in `TapeEvent`.
    outputs: u64,
    counts: LogCounts,
    /// Runs the pipelines, from the first log until the counts are taken.
    run: Option<Box<PipelineRun>>,
    /// Finds the logs that are new, since the counts were taken.
    news: Option<Session>,
    /// How many logs each target did not get, because it only gets new ones.
    held_back: Vec<u64>,
    /// The logs are those of a request that may still be refused.
    refusable: bool,
    /// Some logs were not encoded for `[hot_export]`, since nothing answers there.
    is_export_skipped: bool,
    watchers: Watchers,
    fast_header: FastSyslogHeader,
    /// For logs of a source with a name.
    scopes: Option<&'static NamedScopes>,
    /// Reusable buffer for Splunk HEC `"host"` value on the direct type-output path.
    splunk_host: Vec<u8>,
    /// Private switch for tests to compare direct type output against the tape path.
    #[cfg(test)]
    disable_direct_type_output: bool,
}

/// Logs since the counts were taken last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogCounts {
    pub received: u64,
    /// Those that a pipeline did not drop.
    pub sent: u64,
    /// Those of them that went to no destination, because all that they are for only get new ones.
    pub held_back: u64,
    /// Those of them that no destination takes, because of the routes.
    pub unrouted: u64,
}

impl DirectBatchSession {
    /// Create a new reusable session sized for `state`.
    pub fn new(state: &DirectLogState) -> Self {
        Self::new_with_pool(state, None)
    }

    /// Create a new reusable session backed by a shared fixed-capacity output [`BufferPool`].
    pub fn new_with_pool(state: &DirectLogState, output_pool: Option<Arc<BufferPool>>) -> Self {
        let count = state.plan.as_ref().map_or(0, DirectRoutingPlan::dest_count);
        let buffers = (0..count)
            .map(|idx| {
                let cap = state
                    .plan
                    .as_ref()
                    .and_then(|p| p.target(idx))
                    .map_or(16 * 1024, |t| t.max_bytes.min(64 * 1024));
                DirectDestBuffer::new(cap, output_pool.clone())
            })
            .collect();
        Self {
            buffers,
            output_pool,
            pii_cache: state.pii.new_cache(),
            masked: Vec::new(),
            archived: Vec::new(),
            tape: None,
            marks: ByteMarks::default(),
            hec_attrs: Attributes::default(),
            day_cache: DayCache::default(),
            places: Places::default(),
            outputs: 0,
            counts: LogCounts::default(),
            run: None,
            news: None,
            held_back: vec![0; count],
            refusable: false,
            is_export_skipped: false,
            watchers: Watchers::default(),
            fast_header: FastSyslogHeader::default(),
            scopes: None,
            splunk_host: Vec::new(),
            #[cfg(test)]
            disable_direct_type_output: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn set_direct_type_output_disabled(&mut self, disabled: bool) {
        self.disable_direct_type_output = disabled;
    }

    #[cfg(test)]
    pub(crate) fn direct_layout_hits(&mut self) -> u64 {
        self.run
            .as_mut()
            .map_or(0, |r| r.vm.log_shapes_mut().layout_hits())
    }

    /// About how many bytes the first batch of each destination will take.
    fn expect(&mut self, bytes: usize) {
        let hint = bytes.min(MAX_DIRECT_BATCH_BYTES);
        for buffer in &mut self.buffers {
            buffer.expected = hint;
        }
    }

    /// The request that the logs came with is accepted.
    fn accept(&mut self) {
        self.refusable = false;
        if let Some(news) = &mut self.news {
            news.refusable = false;
        }
    }

    fn set_output_pool(&mut self, output_pool: Option<Arc<BufferPool>>) {
        let same = match (&self.output_pool, &output_pool) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if !same {
            for dbuf in &mut self.buffers {
                dbuf.output_pool.clone_from(&output_pool);
            }
            self.output_pool = output_pool;
        }
    }

    /// Clear transient request/connection state while keeping reusable caches warm.
    fn reset_for_reuse(&mut self) {
        for dbuf in &mut self.buffers {
            dbuf.reset_for_reuse();
        }
        self.pii_cache.trim();
        self.masked.clear();
        if self.masked.capacity() > 64 * 1024 {
            self.masked = Vec::new();
        }
        self.archived.clear();
        if self.archived.capacity() > 64 * 1024 {
            self.archived = Vec::new();
        }
        self.splunk_host.clear();
        if self.splunk_host.capacity() > 4096 {
            self.splunk_host = Vec::new();
        }
        if let Some(tape) = &mut self.tape {
            if tape.capacity_bytes() > 64 * 1024 {
                self.tape = None;
            } else {
                tape.clear();
            }
        }
        self.marks.shrink_if_large();
        self.hec_attrs = Attributes::default();
        self.day_cache = DayCache::default();
        self.watchers = Watchers::default();
        self.fast_header = FastSyslogHeader::default();
        self.scopes = None;
        self.outputs = 0;
        self.counts = LogCounts::default();
        self.run = None;
        self.news = None;
        self.held_back.fill(0);
        self.refusable = false;
        self.is_export_skipped = false;
    }

    /// Re-initialize buffers & PII cache after a live configuration reload.
    pub fn reset_for_state(&mut self, state: &DirectLogState) {
        let count = state.plan.as_ref().map_or(0, DirectRoutingPlan::dest_count);
        self.buffers.clear();
        for idx in 0..count {
            let cap = state
                .plan
                .as_ref()
                .and_then(|p| p.target(idx))
                .map_or(16 * 1024, |t| t.max_bytes.min(64 * 1024));
            self.buffers
                .push(DirectDestBuffer::new(cap, self.output_pool.clone()));
        }
        self.pii_cache = state.pii.new_cache();
        self.fast_header.pri_len = 0;
        self.fast_header.archive.archive_idx = None;
        self.counts = LogCounts::default();
        self.run = None;
        self.news = None;
        self.held_back = vec![0; count];
    }

    /// Whether `state` is eligible for [`Self::push_syslog_chunk_fast`].
    #[inline]
    pub(crate) fn can_fast_syslog(&self, state: &DirectLogState) -> bool {
        fast_plan(state).is_some_and(|p| {
            p.dest_idx < self.buffers.len()
                && p.archive
                    .is_none_or(|(idx, _)| idx < self.buffers.len() && idx != p.dest_idx)
        })
    }

    /// Single-pass batch encoder for newline-delimited TCP syslog to a single static fast-path
    /// destination, optionally writing an OTLP copy to the `[cold_tap]` archive in the same pass.
    #[allow(clippy::too_many_lines)]
    pub(crate) fn push_syslog_chunk_fast(
        &mut self,
        data: &[u8],
        max_line_bytes: usize,
        default_service: &[u8],
        state: &DirectLogState,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> usize {
        let Some(fast) = fast_plan(state) else {
            return 0;
        };
        let (dest_idx, target, email) = (fast.dest_idx, fast.target, fast.email);
        if dest_idx >= self.buffers.len()
            || fast
                .archive
                .is_some_and(|(idx, _)| idx >= self.buffers.len() || idx == dest_idx)
        {
            return 0;
        }
        let archive_idx = fast.archive.map(|(idx, _)| idx);
        let live_data_stream = target
            .doc
            .as_ref()
            .is_some_and(|d| d.is_data_stream.is_so());
        if self.fast_header.pri_len > 0
            && (self.fast_header.dest_idx != dest_idx
                || self.fast_header.archive.archive_idx != archive_idx
                || self.fast_header.is_data_stream != live_data_stream
                || self.fast_header.default_service.as_slice() != default_service)
        {
            self.fast_header.pri_len = 0;
        }
        let stream_max = crate::sources::stream_batch_bytes();
        let (max_rows, max_bytes) = (
            target.max_rows.min(source_max_rows.max(1)),
            target.max_bytes.min(stream_max),
        );
        let archive_max_bytes = fast
            .archive
            .map_or(usize::MAX, |(_, t)| t.max_bytes.min(stream_max));
        let pii_on = !matches!(email, FastEmail::Off);
        let (mut pos, mut now_ns, mut last_retried) = (0usize, 0u64, usize::MAX);
        let (mut received, mut p_ev, mut p_fld, mut p_red) = (0u64, 0u64, 0u64, 0u64);

        while pos < data.len() {
            let b = data[pos];
            if matches!(b, b'\n' | b'\r') {
                pos += 1;
                continue;
            }
            if b.is_ascii_digit() {
                break;
            }
            let mut matched = false;
            if b == b'<'
                && let Some((ts_ns, hdr_len)) = self
                    .fast_header
                    .match_header(&data[pos..], &mut self.day_cache)
            {
                matched = true;
                let body_start = pos + hdr_len;
                let can_enter = target.format != DirectDestFormat::Loki
                    || self.buffers[dest_idx].rows == 0
                    || self.buffers[dest_idx].loki.is_fast_active();
                if hdr_len <= max_line_bytes && can_enter {
                    let start = self.buffers[dest_idx].enter_fast(target);
                    let max_body = max_line_bytes - hdr_len;
                    let limit = body_start.saturating_add(max_body).saturating_add(2);
                    match encode_fast_row(
                        &mut self.buffers[dest_idx],
                        &mut self.fast_header,
                        target,
                        start,
                        ts_ns,
                        &data[body_start..limit.min(data.len())],
                        max_body,
                        limit > data.len(),
                        email,
                    ) {
                        FastStep::Done(new_written, body_len, next_src, hits) => {
                            {
                                let dbuf = &mut self.buffers[dest_idx];
                                dbuf.rows += 1;
                                dbuf.fast_len = Some(new_written);
                            }
                            received += 1;
                            pos = body_start + next_src;
                            if pii_on {
                                (p_ev, p_fld, p_red) = (
                                    p_ev + 1,
                                    p_fld + u64::from(body_len > 0),
                                    p_red + hits as u64,
                                );
                            }
                            if let Some((archive_idx, archive_target)) = fast.archive {
                                let raw_body = &data[body_start..body_start + body_len];
                                let archive_body = if hits == 0 {
                                    raw_body
                                } else {
                                    let archived = &mut self.archived;
                                    let outcome = self.pii_cache.uncounted(|cache| {
                                        archived.clear();
                                        state.pii.mask_body(raw_body, cache, archived)
                                    });
                                    match outcome {
                                        RedactOutcome::Clean(_) => raw_body,
                                        RedactOutcome::Redacted { .. } => self.archived.as_slice(),
                                        RedactOutcome::DropField => b"",
                                    }
                                };
                                let abuf = &mut self.buffers[archive_idx];
                                let group = self.fast_header.archive.group(
                                    abuf,
                                    &state.pii,
                                    &mut self.pii_cache,
                                );
                                let a_end = encode_fast_archive(
                                    abuf,
                                    &self.fast_header.archive,
                                    archive_target,
                                    group,
                                    ts_ns,
                                    archive_body,
                                );
                                if a_end.saturating_sub(abuf.otlp.base) + abuf.otlp.extra()
                                    >= archive_max_bytes
                                {
                                    ready.extend(abuf.finish(archive_target));
                                }
                                if hits > 0 && self.archived.capacity() > 64 * 1024 {
                                    self.archived = Vec::new();
                                }
                            }
                            let dbuf = &mut self.buffers[dest_idx];
                            let batch_bytes = match target.format {
                                DirectDestFormat::WebhookJson | DirectDestFormat::DatadogLogs => {
                                    new_written + 1
                                }
                                DirectDestFormat::Loki => new_written + 4,
                                _ => new_written,
                            };
                            if dbuf.rows >= max_rows || batch_bytes >= max_bytes {
                                ready.extend(dbuf.finish(target));
                            }
                            continue;
                        }
                        FastStep::Incomplete => {
                            self.buffers[dest_idx].fast_len = Some(start);
                            break;
                        }
                        FastStep::SlowPath => self.buffers[dest_idx].fast_len = Some(start),
                    }
                }
            }
            (self.counts.received, self.counts.sent, received) = (
                self.counts.received + received,
                self.counts.sent + received,
                0,
            );
            if pii_on {
                self.pii_cache.add_fast_counts(p_ev, p_fld, p_red);
                (p_ev, p_fld, p_red) = (0, 0, 0);
            }
            let Some(nl_rel) = memchr(b'\n', &data[pos..]) else {
                break;
            };
            let nl = pos + nl_rel;
            let end = nl - usize::from(nl > pos && data[nl - 1] == b'\r');
            if end - pos > max_line_bytes {
                break;
            }
            if b == b'<'
                && !matched
                && last_retried != pos
                && self.populate_fast_header(&data[pos..end], default_service, fast, &state.pii)
            {
                last_retried = pos;
                continue;
            }
            self.push_syslog_text_at(
                LogText::unmarked(&data[pos..end]),
                default_service,
                state,
                source_max_rows,
                &mut now_ns,
                ready,
            );
            pos = nl + 1;
        }
        (self.counts.received, self.counts.sent) =
            (self.counts.received + received, self.counts.sent + received);
        if pii_on {
            self.pii_cache.add_fast_counts(p_ev, p_fld, p_red);
        }
        pos
    }

    #[cold]
    #[allow(clippy::too_many_lines)]
    fn populate_fast_header(
        &mut self,
        frame: &[u8],
        default_service: &[u8],
        fast: FastPlan<'_>,
        pii: &PiiFirewall,
    ) -> bool {
        let line = trim_crlf(frame);
        let mut header = SyslogHeader::default();
        let Some(rec) = (line.len() == frame.len() && line.starts_with(b"<"))
            .then(|| {
                parse_syslog_text(
                    LogText::unmarked(line),
                    default_service,
                    &mut self.day_cache,
                    &mut header,
                )
            })
            .flatten()
        else {
            return false;
        };
        if header.numbers.is_none_or(|n| n.version.is_none())
            || header.has_data
            || rec.timestamp_ns == 0
            || !(1..=MAX_KEPT_NAME_BYTES).contains(&header.words.len())
            || rec.service_name.len() > MAX_KEPT_NAME_BYTES
            || (pii.is_enabled() && memchr2(b'@', b'%', header.words).is_some())
        {
            return false;
        }
        let Some(close) = memchr(b'>', &line[..5.min(line.len())]).filter(|&c| c > 1) else {
            return false;
        };
        let (base, pri_len) = (line.as_ptr().addr(), close + 3);
        let (body_start, words_start) = (
            rec.body.as_ptr().addr().wrapping_sub(base),
            header.words.as_ptr().addr().wrapping_sub(base),
        );
        let words_end = words_start + header.words.len();
        if body_start > line.len()
            || words_end > body_start
            || pri_len >= words_start
            || line[pri_len] == b' '
        {
            return false;
        }
        let Some(ts_rel) = memchr(b' ', &line[pri_len..words_start]) else {
            return false;
        };
        let (ts_end, Ok(ts_len)) = (pri_len + ts_rel, u8::try_from(ts_rel)) else {
            return false;
        };
        let (tail, after_ts) = (&line[words_end..body_start], &line[ts_end..body_start]);
        let s1 = tail.iter().take_while(|&&b| b == b' ').count();
        if self.day_cache.parse_rfc3339_fast(&line[pri_len..ts_end]) != Some(rec.timestamp_ns)
            || !line[ts_end..words_start].iter().all(|&b| b == b' ')
            || s1 == 0
            || !tail[s1..]
                .strip_prefix(b"- ")
                .is_some_and(|s| s.iter().all(|&b| b == b' '))
            || line.get(body_start) == Some(&0xEF)
            || !(1..=MAX_KEPT_NAME_BYTES).contains(&after_ts.len())
        {
            return false;
        }
        let (dest_idx, target) = (fast.dest_idx, fast.target);
        let (svc, fh) = (service_of(&rec), &mut self.fast_header);
        fh.pri_len = 0;
        fh.head.clear();
        fh.suffix.clear();
        fh.after_iso = b"";
        fh.is_data_stream = false;
        fh.loki_prefix.clear();
        fh.loki_stream_json.clear();
        fh.loki_labels.clear();
        {
            let dbuf = &mut self.buffers[dest_idx];
            let mut masking = Masking {
                with: Some((pii, &mut self.pii_cache)).filter(|(p, _)| p.is_enabled()),
                body: false,
                fields: true,
            };
            match target.format {
                DirectDestFormat::WebhookJson | DirectDestFormat::SumoLogic => {
                    let mid_idx = dbuf.middle(
                        target,
                        rec.severity_number,
                        rec.severity_text,
                        svc,
                        &[Vec::new(), Vec::new()],
                    );
                    let mid = &dbuf.middles[mid_idx];
                    if target.format == DirectDestFormat::WebhookJson {
                        fh.head.push(b',');
                    }
                    fh.head
                        .extend_from_slice(b"{\"timestamp_ns\":0000000000000000000");
                    fh.head.extend_from_slice(&mid.encoded[..mid.len]);
                    fh.suffix.push(b'"');
                    if target.fields.is_on() {
                        let at = dbuf
                            .fields
                            .headers
                            .find(&target.fields, &header, &mut masking);
                        fh.suffix
                            .extend_from_slice(&dbuf.fields.headers.places[at].alone);
                    }
                    fh.suffix.push(b'}');
                    if target.format == DirectDestFormat::SumoLogic {
                        fh.suffix.push(b'\n');
                    }
                }
                DirectDestFormat::DatadogLogs => {
                    let Some(doc) = &target.doc else {
                        return false;
                    };
                    let mid_idx = dbuf.middle(
                        target,
                        rec.severity_number,
                        rec.severity_text,
                        svc,
                        &[Vec::new(), Vec::new()],
                    );
                    let mid = &dbuf.middles[mid_idx];
                    fh.head.extend_from_slice(b",{\"timestamp\":\"");
                    fh.after_iso = b"\",\"message\":\"";
                    fh.suffix.push(b'"');
                    fh.suffix.extend_from_slice(&mid.encoded[..mid.len]);
                    let at =
                        dbuf.fields
                            .headers
                            .find_datadog(&doc.fields_name, &header, &mut masking);
                    fh.suffix
                        .extend_from_slice(&dbuf.fields.headers.places[at].alone);
                    fh.suffix.push(b'}');
                }
                DirectDestFormat::ElasticBulk | DirectDestFormat::Opensearch => {
                    let Some(doc) = &target.doc else {
                        return false;
                    };
                    fh.is_data_stream = doc.is_data_stream.is_so();
                    write_bulk_action(
                        doc,
                        rec.timestamp_ns,
                        svc,
                        rec.severity_text,
                        &[],
                        &mut fh.iso,
                        &mut fh.head,
                    );
                    fh.head.extend_from_slice(b"{\"@timestamp\":\"");
                    fh.after_iso = if target.format == DirectDestFormat::ElasticBulk {
                        b"\",\"message\":\""
                    } else {
                        b"\",\"body\":\""
                    };
                    let mid_idx = dbuf.middle(
                        target,
                        rec.severity_number,
                        rec.severity_text,
                        svc,
                        &[Vec::new(), Vec::new()],
                    );
                    fh.suffix.push(b'"');
                    if target.fields.is_on() {
                        let at = dbuf
                            .fields
                            .headers
                            .find(&target.fields, &header, &mut masking);
                        fh.suffix
                            .extend_from_slice(&dbuf.fields.headers.places[at].alone);
                    }
                    let mid = &dbuf.middles[mid_idx];
                    fh.suffix.extend_from_slice(&mid.encoded[..mid.len]);
                }
                DirectDestFormat::Loki => {
                    let Some(loki) = &target.loki else {
                        return false;
                    };
                    let svc_str = utf8_lossy(svc);
                    let sev_str = utf8_lossy(rec.severity_text);
                    let labels = resolve_loki_labels(
                        loki,
                        rec.timestamp_ns,
                        &svc_str,
                        &sev_str,
                        &[],
                        &mut fh.iso,
                    );
                    let stream_json = encode_loki_stream_json(&labels);
                    fh.loki_prefix
                        .extend_from_slice(b"{\"streams\":[{\"stream\":");
                    fh.loki_prefix.extend_from_slice(&stream_json);
                    fh.loki_prefix.extend_from_slice(b",\"values\":[");
                    fh.loki_stream_json = stream_json;
                    fh.loki_labels = labels;
                    fh.head.extend_from_slice(b",[\"0000000000000000000\",\"");
                    fh.suffix.push(b'"');
                    if target.fields.is_on() {
                        let at = dbuf
                            .fields
                            .headers
                            .find(&target.fields, &header, &mut masking);
                        fh.suffix
                            .extend_from_slice(&dbuf.fields.headers.places[at].alone);
                    }
                    fh.suffix.push(b']');
                }
                _ => return false,
            }
        }
        let ah = &mut fh.archive;
        ah.archive_idx = fast.archive.map(|(idx, _)| idx);
        ah.middle.clear();
        ah.attrs.clear();
        ah.service.clear();
        if let Some((archive_idx, archive_target)) = fast.archive {
            let abuf = &mut self.buffers[archive_idx];
            ah.scope = self
                .scopes
                .map_or(SYSLOG_SCOPE, |scopes| scopes.syslog.as_slice());
            let archive_fields = LogFields {
                syslog: Some(&header),
                scope: ah.scope,
                ..Default::default()
            };
            let active_pii = Some(pii).filter(|p| p.is_enabled());
            let (group, otlp_gen) = self.pii_cache.uncounted(|cache| {
                let (service, severity_text) = match active_pii {
                    Some(pii) => (
                        pii.mask_field(b"service.name", rec.service_name, cache)
                            .unwrap_or_default(),
                        pii.mask_severity(rec.severity_text, cache),
                    ),
                    None => (
                        Cow::Borrowed(rec.service_name),
                        Cow::Borrowed(rec.severity_text),
                    ),
                };
                let mut archive_masking = Masking {
                    with: active_pii.map(|p| (p, cache)),
                    body: false,
                    fields: true,
                };
                let mid_idx = abuf.middle(
                    archive_target,
                    rec.severity_number,
                    &severity_text,
                    &service,
                    &[Vec::new(), Vec::new()],
                );
                let mid = &abuf.middles[mid_idx];
                ah.middle.extend_from_slice(&mid.encoded[..mid.len]);
                if mid_idx == ROW_MIDDLES {
                    abuf.middles[mid_idx] = RowMiddle::default();
                }
                let at = abuf
                    .fields
                    .headers
                    .find(&FieldsForm::Otlp, &header, &mut archive_masking);
                ah.attrs
                    .extend_from_slice(abuf.fields.headers.places[at].text.members());
                ah.service.extend_from_slice(&service);
                let group = abuf
                    .otlp
                    .find(&service, &archive_fields, &mut archive_masking);
                (group, abuf.otlp.generation)
            });
            ah.group = group;
            ah.otlp_gen = otlp_gen;
        }
        (fh.last_ns, fh.last_sec, fh.dest_idx, fh.ts_len) = (0, 0, dest_idx, ts_len);
        fh.pri[..pri_len].copy_from_slice(&line[..pri_len]);
        fh.pri_len = u8::try_from(pri_len).unwrap_or(0);
        fh.default_service.clear();
        fh.default_service.extend_from_slice(default_service);
        fh.after_ts.clear();
        fh.after_ts.extend_from_slice(after_ts);
        true
    }

    /// Parse one raw Syslog frame, mask its body via `state.pii`, and encode directly into every
    /// matching destination buffer in one pass.
    pub fn push_syslog_frame(
        &mut self,
        raw: &[u8],
        default_service: &[u8],
        state: &DirectLogState,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> bool {
        let raw = LogText::unmarked(raw);
        self.push_syslog_text(raw, default_service, state, source_max_rows, ready)
    }

    /// Same as [`Self::push_syslog_frame`] for a message that may have marks.
    #[inline]
    pub(crate) fn push_syslog_text(
        &mut self,
        raw: LogText<'_>,
        default_service: &[u8],
        state: &DirectLogState,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> bool {
        let mut now_ns = 0;
        self.push_syslog_text_at(
            raw,
            default_service,
            state,
            source_max_rows,
            &mut now_ns,
            ready,
        )
    }

    /// Same as [`Self::push_syslog_text`], lazily reading `unix_now_ns()` at most once across a
    /// read chunk when messages have no timestamp.
    #[inline]
    pub(crate) fn push_syslog_text_at(
        &mut self,
        raw: LogText<'_>,
        default_service: &[u8],
        state: &DirectLogState,
        source_max_rows: usize,
        now_ns: &mut u64,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> bool {
        let mut header = SyslogHeader::default();
        let Some(mut rec) =
            parse_syslog_text(raw, default_service, &mut self.day_cache, &mut header)
        else {
            return false;
        };
        if rec.timestamp_ns == 0 {
            if *now_ns == 0 {
                *now_ns = unix_now_ns();
            }
            rec.timestamp_ns = *now_ns;
        }
        let body = raw.part(rec.body);
        if header.has_data {
            let mut tape = self.tape.take();
            with_structured_data(raw.text, &header, &mut tape, |fields| {
                self.push_with_body(&rec, body, fields, true, state, source_max_rows, ready);
            });
            self.tape = tape;
        } else {
            let fields = LogFields {
                syslog: Some(&header),
                scope: SYSLOG_SCOPE,
                ..Default::default()
            };
            self.push_with_body(&rec, body, &fields, true, state, source_max_rows, ready);
        }
        true
    }

    /// Mask and encode one parsed [`DirectLogRecord`] directly into every matching destination
    /// buffer in `state`.
    fn push_record(
        &mut self,
        rec: &DirectLogRecord<'_>,
        fields: &LogFields<'_>,
        state: &DirectLogState,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        let body = LogText::unmarked(rec.body);
        self.push_with_body(rec, body, fields, true, state, usize::MAX, ready);
    }

    /// Mask and encode one log from a file. `attributes` are those of the file, encoded, and masked
    /// already unless there are pipelines.
    #[inline]
    pub(crate) fn push_file_log(
        &mut self,
        timestamp_ns: u64,
        service_name: &[u8],
        body: LogText<'_>,
        attributes: &[u8],
        state: &DirectLogState,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        let rec = DirectLogRecord {
            timestamp_ns,
            severity_number: 9,
            severity_text: b"INFO",
            service_name,
            body: body.text,
        };
        let fields = LogFields {
            record: attributes,
            scope: FILES_SCOPE,
            ..Default::default()
        };
        let mask_fields = state.takes_unmasked();
        self.push_with_body(&rec, body, &fields, mask_fields, state, usize::MAX, ready);
    }

    /// `body` is `rec.body`, with marks if it has any. With `mask_fields` the `fields` are not masked
    /// yet.
    #[inline(always)]
    #[allow(clippy::inline_always, clippy::too_many_arguments)]
    fn push_with_body(
        &mut self,
        rec: &DirectLogRecord<'_>,
        body: LogText<'_>,
        fields: &LogFields<'_>,
        mask_fields: bool,
        state: &DirectLogState,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        let Some(plan) = &state.plan else {
            return;
        };
        let named = self.scopes.map(|scopes| LogFields {
            scope: scopes.instead_of(fields.scope),
            ..*fields
        });
        let fields = named.as_ref().unwrap_or(fields);
        self.counts.received += 1;
        if let Some(live) = &state.taps.live
            && live.is_active()
        {
            self.show(live, rec, fields, &state.pii);
        }
        let mut unmasked = Unmasked {
            body: true,
            fields: mask_fields,
        };
        let mut body = body;
        let mut masked = Vec::new();
        if let Some(archive) = plan.archive.and_then(|at| plan.target(at)) {
            masked = std::mem::take(&mut self.archived);
            let archived = self.archive(
                rec,
                body,
                fields,
                mask_fields,
                state,
                archive,
                &mut masked,
                ready,
            );
            if state.pipelines.is_none() && !state.archives_raw() {
                (body, unmasked.body) = (archived, false);
            }
        }
        let severity_text = state
            .pii
            .mask_severity(rec.severity_text, &mut self.pii_cache);
        let rec = &DirectLogRecord {
            severity_text: &severity_text,
            ..*rec
        };
        if let Some(pipelines) = &state.pipelines {
            let max = source_max_rows;
            self.push_through(
                pipelines, rec, body, fields, unmasked, state, plan, max, ready,
            );
        } else {
            self.encode_log(
                rec,
                body,
                fields,
                unmasked,
                state,
                plan,
                source_max_rows,
                ready,
            );
        }
        if plan.archive.is_some() {
            self.archived = masked;
        }
    }

    /// Show a log to the people who watch, if they want to see it.
    #[inline(never)]
    fn show(
        &mut self,
        live: &LiveCaptureHub,
        rec: &DirectLogRecord<'_>,
        fields: &LogFields<'_>,
        pii: &PiiFirewall,
    ) {
        let cache = &mut self.pii_cache;
        let about = ("logs", rec.service_name, rec.severity_number);
        live.show(&mut self.watchers, about, || {
            let text = (rec.severity_text, rec.body);
            cache.uncounted(|cache| log_event(rec.timestamp_ns, about, text, fields, pii, cache))
        });
    }

    /// Encode a log for the archive as it came, and masked unless the archive wants it raw. Returns
    /// the text it got, which is in `masked` if something in it was masked.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn archive<'a>(
        &mut self,
        rec: &DirectLogRecord<'_>,
        body: LogText<'a>,
        fields: &LogFields<'_>,
        mask_fields: bool,
        state: &DirectLogState,
        target: &DirectDestTarget,
        masked: &'a mut Vec<u8>,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> LogText<'a> {
        let pii = Some(&*state.pii).filter(|pii| pii.is_enabled() && !state.archives_raw());
        let body = match pii {
            Some(pii) => mask_first(body, pii, &mut self.pii_cache, masked),
            None => body,
        };
        let Some(buffer) = self.buffers.get_mut(target.dest_idx) else {
            return body;
        };
        self.pii_cache.uncounted(|cache| {
            // (destinations get the service as it is, for routes and tables)
            let (service, severity_text) = match pii {
                Some(pii) => (
                    pii.mask_field(b"service.name", rec.service_name, cache)
                        .unwrap_or_default(),
                    pii.mask_severity(rec.severity_text, cache),
                ),
                None => (rec.service_name.into(), rec.severity_text.into()),
            };
            let masking = Masking {
                with: pii.map(|pii| (pii, cache)),
                body: false,
                fields: mask_fields,
            };
            buffer.append_encoded(
                target,
                match rec.timestamp_ns {
                    0 => fields.observed_ns,
                    time => time,
                },
                rec.severity_number,
                &severity_text,
                &service,
                body,
                fields,
                masking,
            );
        });
        ready.extend(buffer.finish_if_full(target, usize::MAX));
        body
    }

    /// Run the pipelines on a log and encode what comes out.
    #[inline(never)]
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn push_through(
        &mut self,
        pipelines: &LogPipelines,
        rec: &DirectLogRecord<'_>,
        body: LogText<'_>,
        fields: &LogFields<'_>,
        unmasked: Unmasked,
        state: &DirectLogState,
        plan: &DirectRoutingPlan,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        let pii = &*state.pii;
        let mut run = match self.run.take() {
            Some(mut run) => {
                if run.clock_ms == 0 {
                    run.clock_ms = unix_now_ns() / 1_000_000;
                }
                run
            }
            None => pipelines.start(pii),
        };
        #[cfg(test)]
        let allow_direct_types = state.direct_types_eligible && !self.disable_direct_type_output;
        #[cfg(not(test))]
        let allow_direct_types = state.direct_types_eligible;
        if allow_direct_types
            && self.push_direct_typed(
                pipelines,
                &mut run,
                rec,
                body,
                fields,
                unmasked,
                state,
                plan,
                source_max_rows,
                ready,
            )
        {
            self.run = Some(run);
            return;
        }
        let (engine, lookups) = (&pipelines.engine, Some(&*pipelines.lookups));
        let typed = engine.may_know_type(rec.service_name, fields, body.text, &mut run.vm);
        if !typed && engine.has_only_types() {
            run.vm.pass();
            self.run = Some(run);
            self.encode_log(
                rec,
                body,
                fields,
                unmasked,
                state,
                plan,
                source_max_rows,
                ready,
            );
            return;
        }
        let uses = engine.uses(typed);
        let left = run.can_leave(pipelines, uses, fields);
        let late = uses.can_mask_body_late();
        let masking = (pii, &mut self.pii_cache);
        let (event, whole) = run.load(engine, uses, rec, body.text, fields, left, masking);
        let PipelineRun {
            tape, vm, clock_ms, ..
        } = &mut *run;

        let outcome = engine.execute_event_tallied(tape, event, vm, Some(pii), lookups, *clock_ms);
        if outcome.dropped {
        } else if outcome.changed {
            let observed_ns = fields.observed_ns_of(rec.timestamp_ns);
            for at in 0..tape.len() {
                let Some(event) = tape.event(at).filter(|event| !event.dropped) else {
                    continue;
                };
                self.outputs = event.outputs;
                let same_body = late || Some(event.body) == whole;
                let rec = DirectLogRecord {
                    timestamp_ns: event.timestamp_ns,
                    severity_number: event.severity,
                    severity_text: tape.severity_text(
                        event,
                        rec.severity_number,
                        rec.severity_text,
                    ),
                    service_name: tape.slice(event.service),
                    body: if same_body {
                        rec.body
                    } else {
                        tape.slice(event.body)
                    },
                };
                let body = if same_body {
                    body
                } else {
                    LogText::unmarked(rec.body)
                };
                let unmasked = Unmasked {
                    body: late && event.masked,
                    fields: left && event.masked,
                };
                let mut fields = LogFields {
                    tape: (event.field_len > 0).then_some((&*tape, at)),
                    tape_replaces: left && uses.adds_fields(),
                    is_changed: true,
                    observed_ns,
                    ..*fields
                };
                if !left {
                    (fields.list, fields.syslog, fields.record) = (&[], None, &[]);
                }
                self.encode_log(
                    &rec,
                    body,
                    &fields,
                    unmasked,
                    state,
                    plan,
                    source_max_rows,
                    ready,
                );
            }
            self.outputs = 0;
        } else {
            self.encode_log(
                rec,
                body,
                fields,
                unmasked,
                state,
                plan,
                source_max_rows,
                ready,
            );
        }
        self.run = Some(run);
    }

    /// Zero-tape log-types path: evaluate the compiled plan directly on the record body and emit
    /// pre-encoded fields straight into the destination row buffer. Returns `false` to fall back
    /// to the tape path (with no side effects on counters).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn push_direct_typed(
        &mut self,
        pipelines: &LogPipelines,
        run: &mut PipelineRun,
        rec: &DirectLogRecord<'_>,
        body: LogText<'_>,
        fields: &LogFields<'_>,
        unmasked: Unmasked,
        state: &DirectLogState,
        plan: &DirectRoutingPlan,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> bool {
        if !can_direct_incoming(fields) {
            return false;
        }
        let Some(types) = pipelines.engine.log_types() else {
            return false;
        };
        let received_ms = i64::try_from(run.clock_ms).unwrap_or(i64::MAX);
        let log_shapes = run.vm.log_shapes_mut();
        let matched = match types.eval_direct(
            rec.service_name,
            body.text,
            body.marks,
            fields.syslog,
            fields.list,
            received_ms,
            log_shapes,
        ) {
            DirectEval::Matched(m) => m,
            DirectEval::NotMatched => {
                run.vm.pass();
                self.encode_log(
                    rec,
                    body,
                    fields,
                    unmasked,
                    state,
                    plan,
                    source_max_rows,
                    ready,
                );
                return true;
            }
            DirectEval::Fallback => return false,
        };

        let incoming_count =
            fields.list.len() + fields.syslog.map_or(0, |h| usize::from(h.field_count()));
        let Some(meta) =
            log_shapes.prepare_direct(&matched.plan, body.text, rec.service_name, incoming_count)
        else {
            return false;
        };

        let eff_service_bytes = match &meta.service_override {
            Some(s) if rec.service_name.is_empty() => s.as_slice(),
            _ => rec.service_name,
        };
        let eff_svc = if eff_service_bytes.is_empty() {
            b"unknown".as_slice()
        } else {
            eff_service_bytes
        };

        let mut found = Places::default();
        let places = if plan.is_per_batch_static {
            &plan.static_places
        } else {
            found = std::mem::take(&mut self.places);
            plan.find_places(&utf8_lossy(eff_svc), 0, &mut found);
            &found
        };
        let dests = places.all.as_slice();
        let has_splunk_dest = dests.iter().any(|&idx| {
            plan.target(idx)
                .is_some_and(|t| t.format == DirectDestFormat::SplunkHec)
        });
        let must_fallback = (dests.is_empty() && state.pii.is_enabled())
            || (has_splunk_dest
                && (meta.has_splunk_special || list_has_splunk_special(fields.list)));
        if must_fallback {
            if !plan.is_per_batch_static {
                self.places = found;
            }
            return false;
        }

        // Accepted: commit plan caches, log_type counters, and pipeline events_in.
        types.commit_direct(&matched, rec.service_name, body.text, log_shapes);
        run.vm.pass();
        let log_shapes = run.vm.log_shapes_mut();
        self.counts.sent += 1;
        if plan.has_routes {
            self.counts.unrouted += u64::from(dests.is_empty());
        }
        if dests.is_empty() {
            if !plan.is_per_batch_static {
                self.places = found;
            }
            return true;
        }

        let observed_ns = fields.observed_ns_of(rec.timestamp_ns);
        let eff_ts_ns = match meta.timestamp_ms.filter(|&t| t > 0) {
            Some(ms) => epoch_to_unix_ns(ms),
            None => rec.timestamp_ns,
        };
        let ts_ns = match eff_ts_ns {
            0 => observed_ns,
            time => time,
        };
        let eff_sev_num = match meta.status {
            Some((_, sev)) => sev,
            None => rec.severity_number,
        };
        let eff_sev_text = if eff_sev_num == rec.severity_number {
            if rec.severity_text.is_empty() {
                severity_num_to_text(eff_sev_num).as_bytes()
            } else {
                rec.severity_text
            }
        } else {
            severity_num_to_text(eff_sev_num).as_bytes()
        };

        let pii = &*state.pii;
        let pii_on = pii.is_enabled();
        let pii_opt = pii_on.then_some(pii);
        let mut masked_buf = std::mem::take(&mut self.masked);
        let mut splunk_host = std::mem::take(&mut self.splunk_host);

        if dests.len() == 1 && !has_splunk_dest {
            let dest_idx = dests[0];
            if let Some(target) = plan.target(dest_idx)
                && let Some(dbuf) = self.buffers.get_mut(dest_idx)
            {
                let prev_len =
                    dbuf.fast_len
                        .unwrap_or(if dbuf.rows == 0 { 0 } else { dbuf.buf.len() });
                let had_rows = dbuf.rows > 0;
                let body_plain_no_pii = !pii_on
                    && (body.plain_ascii
                        || meta.body_plain_ascii.unwrap_or_else(|| {
                            body.marks
                                .is_some_and(|(m, at)| !m.any::<SPECIAL>(at, at + body.text.len()))
                        }));
                let body_in = if pii_on {
                    DirectBodyInput::MaskInline {
                        body,
                        pii,
                        tmp: &mut masked_buf,
                    }
                } else {
                    DirectBodyInput::Ready(LogText {
                        text: body.text,
                        marks: body.marks,
                        plain_ascii: body_plain_no_pii,
                    })
                };
                write_direct_typed_row(
                    dbuf,
                    target,
                    ts_ns,
                    eff_sev_num,
                    eff_sev_text,
                    eff_svc,
                    body.text,
                    rec.service_name,
                    body_in,
                    fields,
                    &matched,
                    &meta,
                    log_shapes,
                    pii_opt,
                    &mut self.pii_cache,
                    false,
                    &mut splunk_host,
                );
                if had_rows
                    && let Some(vcap) = target.vendor_cap_bytes
                    && dbuf.encoded_bytes(target) > vcap
                {
                    dbuf.fast_len = Some(prev_len);
                    dbuf.rows -= 1;
                    if let Some(batch) = dbuf.finish(target) {
                        ready.push(batch);
                    }
                    self.pii_cache.uncounted(|cache| {
                        let retry_body = if pii_on {
                            DirectBodyInput::MaskInline {
                                body,
                                pii,
                                tmp: &mut masked_buf,
                            }
                        } else {
                            DirectBodyInput::Ready(LogText {
                                text: body.text,
                                marks: body.marks,
                                plain_ascii: body_plain_no_pii,
                            })
                        };
                        write_direct_typed_row(
                            dbuf,
                            target,
                            ts_ns,
                            eff_sev_num,
                            eff_sev_text,
                            eff_svc,
                            body.text,
                            rec.service_name,
                            retry_body,
                            fields,
                            &matched,
                            &meta,
                            log_shapes,
                            pii_opt,
                            cache,
                            false,
                            &mut splunk_host,
                        );
                    });
                }
                ready.extend(dbuf.finish_if_full(target, source_max_rows));
            }
        } else {
            let (body_plain_orig, no_email_marks) = if let (Some(plain), Some(no_email)) =
                (meta.body_plain_ascii, meta.no_email_marks)
            {
                (body.plain_ascii || plain, no_email)
            } else if let Some((m, at)) = body.marks {
                let end = at + body.text.len();
                if body.plain_ascii {
                    (true, !m.any::<EMAIL_MARK>(at, end))
                } else {
                    let (has_special, has_email) = m.any_two::<SPECIAL, EMAIL_MARK>(at, end);
                    (!has_special, !has_email)
                }
            } else {
                (body.plain_ascii, false)
            };
            let (ready_body, body_windows_ready) = if pii_on {
                masked_buf.clear();
                let mut sink = MarkedVecOut {
                    out: &mut masked_buf,
                    body,
                };
                let (outcome, win_ready) =
                    pii.mask_body_direct(body.text, no_email_marks, &mut self.pii_cache, &mut sink);
                let out_body = match outcome {
                    DirectBodyMask::Clean => LogText {
                        text: body.text,
                        marks: body.marks,
                        plain_ascii: body_plain_orig,
                    },
                    DirectBodyMask::Redacted => LogText::unmarked(masked_buf.as_slice()),
                    DirectBodyMask::DropField => LogText {
                        text: b"",
                        marks: None,
                        plain_ascii: true,
                    },
                };
                (out_body, win_ready)
            } else {
                (
                    LogText {
                        text: body.text,
                        marks: body.marks,
                        plain_ascii: body_plain_orig,
                    },
                    false,
                )
            };

            for (dest_pos, &dest_idx) in dests.iter().enumerate() {
                let Some(target) = plan.target(dest_idx) else {
                    continue;
                };
                let Some(dbuf) = self.buffers.get_mut(dest_idx) else {
                    continue;
                };
                let prev_len =
                    dbuf.fast_len
                        .unwrap_or(if dbuf.rows == 0 { 0 } else { dbuf.buf.len() });
                let had_rows = dbuf.rows > 0;
                if dest_pos == 0 {
                    write_direct_typed_row(
                        dbuf,
                        target,
                        ts_ns,
                        eff_sev_num,
                        eff_sev_text,
                        eff_svc,
                        body.text,
                        rec.service_name,
                        DirectBodyInput::Ready(ready_body),
                        fields,
                        &matched,
                        &meta,
                        log_shapes,
                        pii_opt,
                        &mut self.pii_cache,
                        body_windows_ready,
                        &mut splunk_host,
                    );
                } else {
                    self.pii_cache.uncounted(|cache| {
                        write_direct_typed_row(
                            dbuf,
                            target,
                            ts_ns,
                            eff_sev_num,
                            eff_sev_text,
                            eff_svc,
                            body.text,
                            rec.service_name,
                            DirectBodyInput::Ready(ready_body),
                            fields,
                            &matched,
                            &meta,
                            log_shapes,
                            pii_opt,
                            cache,
                            body_windows_ready,
                            &mut splunk_host,
                        );
                    });
                }
                if had_rows
                    && let Some(vcap) = target.vendor_cap_bytes
                    && dbuf.encoded_bytes(target) > vcap
                {
                    dbuf.fast_len = Some(prev_len);
                    dbuf.rows -= 1;
                    if let Some(batch) = dbuf.finish(target) {
                        ready.push(batch);
                    }
                    self.pii_cache.uncounted(|cache| {
                        write_direct_typed_row(
                            dbuf,
                            target,
                            ts_ns,
                            eff_sev_num,
                            eff_sev_text,
                            eff_svc,
                            body.text,
                            rec.service_name,
                            DirectBodyInput::Ready(ready_body),
                            fields,
                            &matched,
                            &meta,
                            log_shapes,
                            pii_opt,
                            cache,
                            body_windows_ready,
                            &mut splunk_host,
                        );
                    });
                }
                ready.extend(dbuf.finish_if_full(target, source_max_rows));
            }
        }

        self.masked = masked_buf;
        self.splunk_host = splunk_host;
        if !plan.is_per_batch_static {
            self.places = found;
        }
        true
    }

    /// Encode a log for each of its destinations, and mask what is `unmasked`.
    #[inline(always)]
    #[allow(clippy::inline_always, clippy::too_many_arguments)]
    fn encode_log(
        &mut self,
        rec: &DirectLogRecord<'_>,
        body: LogText<'_>,
        fields: &LogFields<'_>,
        unmasked: Unmasked,
        state: &DirectLogState,
        plan: &DirectRoutingPlan,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        self.counts.sent += 1;
        let max = source_max_rows;
        let mut found = Places::default();
        let places = if plan.is_per_batch_static {
            &plan.static_places
        } else {
            found = std::mem::take(&mut self.places);
            plan.find_places(&utf8_lossy(service_of(rec)), self.outputs, &mut found);
            &found
        };
        if places.ask_for_new() {
            self.encode_new(rec, body, fields, unmasked, state, places, max, ready);
        } else {
            self.encode_rows(rec, body, fields, unmasked, state, &places.all, max, ready);
        }
        if !plan.is_per_batch_static {
            self.places = found;
        }
    }

    /// Encode a log of which some destinations only want new ones.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn encode_new(
        &mut self,
        rec: &DirectLogRecord<'_>,
        body: LogText<'_>,
        fields: &LogFields<'_>,
        unmasked: Unmasked,
        state: &DirectLogState,
        places: &Places,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        // Like on the standard path, logs are compared as they are sent.
        let mut masked = std::mem::take(&mut self.masked);
        let mut body = body;
        if state.pii.is_enabled() && unmasked.body {
            body = mask_first(body, &state.pii, &mut self.pii_cache, &mut masked);
        }
        let unmasked = Unmasked {
            body: false,
            ..unmasked
        };
        let (always_from, refusable) = (state.always_new_from, self.refusable);
        let news = self
            .news
            .get_or_insert_with(|| Session::new(&state.patterns, always_from, refusable));
        let ts_ns = match rec.timestamp_ns {
            0 => fields.observed_ns,
            time => time,
        };
        let seen = news.see(&LogOf {
            service: rec.service_name,
            severity: rec.severity_number,
            timestamp_ns: ts_ns,
            text: body.text,
            fields,
            outputs: self.outputs,
        });
        let (mut fields, mut dests) = (*fields, &places.all);
        let own;
        match seen {
            Seen::New => {}
            Seen::Again(again) => {
                own = again.fields();
                (fields.own, fields.is_changed) = (&own, true);
            }
            Seen::Repeat => {
                dests = &places.always;
                self.counts.held_back += u64::from(dests.is_empty());
                for idx in places.all.iter().filter(|idx| !dests.contains(idx)) {
                    self.held_back[*idx] += 1;
                }
            }
        }
        if !dests.is_empty() {
            let max = source_max_rows;
            self.encode_rows(rec, body, &fields, unmasked, state, dests, max, ready);
        }
        self.masked = masked;
    }

    #[inline(always)]
    #[allow(
        clippy::inline_always,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    fn encode_rows(
        &mut self,
        rec: &DirectLogRecord<'_>,
        body: LogText<'_>,
        fields: &LogFields<'_>,
        unmasked: Unmasked,
        state: &DirectLogState,
        dests: &[usize],
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        let Some(plan) = &state.plan else {
            return;
        };
        let ts_ns = match rec.timestamp_ns {
            0 => fields.observed_ns,
            time => time,
        };
        let svc = service_of(rec);
        let mut dests = dests;
        if let Some(exporter) = &state.taps.exporter
            && exporter.has_no_answer()
            && let [others @ .., _] = dests
            && !others.is_empty()
        {
            // (it comes last)
            dests = others;
            self.is_export_skipped = true;
        }
        if plan.has_routes {
            let is_taken = match (dests, &state.taps.exporter) {
                ([], _) => false,
                ([only], Some(exporter)) if plan.exporter == Some(*only) => {
                    !exporter.has_no_answer()
                }
                _ => true,
            };
            self.counts.unrouted += u64::from(!is_taken);
        }

        // One destination is the common case: mask while writing the row. Splunk needs the masked
        // text first for its event id and OTLP for its lengths, and a payload cap may write the row
        // a second time.
        let mask_in_place = match dests[..] {
            [only] => plan.target(only).is_some_and(|t| {
                !matches!(
                    t.format,
                    DirectDestFormat::SplunkHec | DirectDestFormat::OtlpHttp
                ) && t.vendor_cap_bytes.is_none()
            }),
            _ => false,
        } && state.pii.is_enabled()
            && unmasked.body;
        let mut masked = std::mem::take(&mut self.masked);
        let mut body = body;
        if state.pii.is_enabled() && unmasked.body && !mask_in_place {
            body = mask_first(body, &state.pii, &mut self.pii_cache, &mut masked);
        }

        for &dest_idx in dests {
            let Some(target) = plan.target(dest_idx) else {
                continue;
            };
            let Some(dbuf) = self.buffers.get_mut(dest_idx) else {
                continue;
            };
            let prev_len = dbuf
                .fast_len
                .unwrap_or(if dbuf.rows == 0 { 0 } else { dbuf.buf.len() });
            let had_rows = dbuf.rows > 0;
            dbuf.append_encoded(
                target,
                ts_ns,
                rec.severity_number,
                rec.severity_text,
                svc,
                body,
                fields,
                Masking {
                    with: Some((&*state.pii, &mut self.pii_cache))
                        .filter(|(pii, _)| pii.is_enabled()),
                    body: mask_in_place,
                    fields: unmasked.fields,
                },
            );

            // Enforce hard vendor payload cap (e.g. Datadog 5 MiB, Loki 4 MiB, Elastic 10 MiB)
            // before emitting.
            if had_rows
                && let Some(vcap) = target.vendor_cap_bytes
                && dbuf.encoded_bytes(target) > vcap
            {
                dbuf.rollback_last(target, prev_len);
                if let Some(batch) = dbuf.finish(target) {
                    ready.push(batch);
                }
                self.pii_cache.uncounted(|cache| {
                    dbuf.append_encoded(
                        target,
                        ts_ns,
                        rec.severity_number,
                        rec.severity_text,
                        svc,
                        body,
                        fields,
                        Masking {
                            with: Some((&*state.pii, cache)).filter(|(pii, _)| pii.is_enabled()),
                            body: false,
                            fields: unmasked.fields,
                        },
                    );
                });
            }

            ready.extend(dbuf.finish_if_full(target, source_max_rows));
        }
        self.masked = masked;
    }

    /// Flush every non-empty destination buffer into `ready` and return the count of incoming
    /// log records represented since the last drain.
    pub fn flush_all(
        &mut self,
        state: &DirectLogState,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> LogCounts {
        self.finish_batches(state, ready);
        self.take_counts(state)
    }

    /// Say whether the logs that follow are in one request that stays where it is.
    fn set_in_request(&mut self, is_in: bool) {
        for buffer in &mut self.buffers {
            buffer.otlp.set_in_request(is_in);
        }
    }

    /// Move every batch that is not empty into `ready`.
    pub(crate) fn finish_batches(
        &mut self,
        state: &DirectLogState,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        if std::mem::take(&mut self.is_export_skipped)
            && let Some(exporter) = &state.taps.exporter
        {
            exporter.count_dropped();
        }
        if let Some(ref plan) = state.plan {
            for (idx, dbuf) in self.buffers.iter_mut().enumerate() {
                if !dbuf.is_empty()
                    && let Some(target) = plan.target(idx)
                    && let Some(batch) = dbuf.finish(target)
                {
                    ready.push(batch);
                }
            }
        }
    }

    /// Take the counts of the logs so far, and publish those of masking and of the pipelines.
    pub fn take_counts(&mut self, state: &DirectLogState) -> LogCounts {
        state.pii.flush_tally(&mut self.pii_cache);
        if let (Some(run), Some(pipelines)) = (self.run.as_mut(), &state.pipelines) {
            pipelines.engine.flush_tally(&mut run.vm, Some(&state.pii));
            run.clock_ms = 0;
        }
        self.news = None;
        for (idx, held_back) in self.held_back.iter_mut().enumerate() {
            if *held_back > 0 {
                state
                    .destinations
                    .add_held_back(idx, std::mem::take(held_back));
            }
        }
        if let Some(live) = &state.taps.live {
            live.count(self.counts.received);
        }
        std::mem::take(&mut self.counts)
    }

    /// Returns `true` if there are unflushed records or records that are not counted yet.
    pub fn has_buffered(&self) -> bool {
        self.counts.received > 0 || self.buffers.iter().any(|b| !b.is_empty())
    }
}

/// Decide once per state whether log-types-only batches can bypass `EventTape` and emit directly
/// into destination buffers.
fn compute_direct_types_eligible(
    plan: Option<&DirectRoutingPlan>,
    pipelines: Option<&LogPipelines>,
) -> bool {
    let (Some(plan), Some(pipelines)) = (plan, pipelines) else {
        return false;
    };
    let engine = &pipelines.engine;
    if !engine.has_only_types() {
        return false;
    }
    let Some(types) = engine.log_types() else {
        return false;
    };
    if !types.is_enabled() || types.replace_body() {
        return false;
    }
    if plan.exporter.is_some() {
        return false;
    }
    if plan.routes.iter().any(|r| r.only_new) {
        return false;
    }
    let target_ok = |t: &DirectDestTarget| {
        if t.send_as_otlp {
            return false;
        }
        let fmt_ok = matches!(
            t.format,
            DirectDestFormat::WebhookJson
                | DirectDestFormat::SumoLogic
                | DirectDestFormat::ClickhouseJsonEachRow
                | DirectDestFormat::SplunkHec
        );
        if !fmt_ok {
            return false;
        }
        match &t.fields {
            FieldsForm::None | FieldsForm::Splunk { .. } | FieldsForm::SplunkHost => true,
            FieldsForm::Json(f) => !f.is_typed() && !f.is_text() && f.taken().is_empty(),
            FieldsForm::Binary | FieldsForm::Otlp => false,
        }
    };
    if plan.is_per_batch_static {
        plan.static_places
            .all
            .iter()
            .all(|&idx| plan.target(idx).is_some_and(target_ok))
    } else {
        plan.targets
            .iter()
            .enumerate()
            .filter(|&(idx, _)| plan.archive != Some(idx))
            .filter_map(|(_, slot)| slot.as_ref())
            .all(target_ok)
    }
}

#[inline]
fn can_direct_incoming(fields: &LogFields<'_>) -> bool {
    if !fields.record.is_empty()
        || !fields.resource.is_empty()
        || !fields.trace_id.is_empty()
        || !fields.span_id.is_empty()
        || !fields.own.is_empty()
        || fields.tape.is_some()
    {
        return false;
    }
    if let Some(h) = fields.syslog
        && (h.host == Some(b"")
            || h.app == Some(b"")
            || h.process == Some(b"")
            || h.message == Some(b""))
    {
        return false;
    }
    if fields.list.is_empty() {
        return true;
    }
    let smask = fields.syslog.map_or(0, SyslogHeader::name_mask);
    for (i, &(k, _)) in fields.list.iter().enumerate() {
        if k.is_empty() || k.len() > MAX_KEY_BYTES || k == b"hallow.log_type" {
            return false;
        }
        if fields.list[..i].iter().any(|&(prev, _)| prev == k) {
            return false;
        }
        if smask != 0
            && SYSLOG_FIELD_NAMES
                .iter()
                .enumerate()
                .any(|(bit, &sname)| (smask & (1u8 << bit)) != 0 && sname == k)
        {
            return false;
        }
    }
    true
}

#[inline]
fn list_has_splunk_special(list: &[(&[u8], &[u8])]) -> bool {
    list.iter().any(|&(k, _)| {
        matches!(
            k,
            b"splunk.source" | b"splunk.sourcetype" | b"hallow_event_id" | b"event.id"
        )
    })
}

/// `MaskOut` writing raw masked body bytes into a `Vec<u8>` while using `ByteMarks` email marks.
struct MarkedVecOut<'a, 'b> {
    out: &'a mut Vec<u8>,
    body: LogText<'b>,
}

impl MaskOut for MarkedVecOut<'_, '_> {
    fn begin(&mut self) {
        self.out.clear();
    }
    fn rewind(&mut self) {
        self.out.clear();
    }
    fn keep(&mut self, input: &[u8], part: Range<usize>) {
        self.out.extend_from_slice(&input[part]);
    }
    fn mask(&mut self, _plain: bool, write: impl FnOnce(&mut Vec<u8>)) {
        write(self.out);
    }
    #[inline]
    fn find_email_mark(&self, input: &[u8], from: usize) -> Option<usize> {
        match self.body.marks {
            Some((marks, at)) => marks
                .next::<EMAIL_MARK>(at + from, at + input.len())
                .map(|hit| hit - at),
            None => memchr2(b'@', b'%', &input[from..]).map(|hit| from + hit),
        }
    }
    #[inline]
    fn has_web_email(&self, input: &[u8]) -> bool {
        let Some((marks, at)) = self.body.marks else {
            return crate::pii::has_web_email(input);
        };
        let end = at + input.len();
        let mut from = 0;
        while let Some(hit) = marks.next::<EMAIL_MARK>(at + from, end) {
            let pos = hit - at;
            if input[pos] == b'%' && input[pos + 1..].starts_with(b"40") {
                return true;
            }
            from = pos + 1;
        }
        false
    }
}

/// `MaskOut` masking and JSON-escaping body bytes directly into [`FastOut`] in one pass.
struct FastJsonBodyOut<'buf, 'body, 'out> {
    out: &'out mut FastOut<'buf>,
    start: usize,
    body: LogText<'body>,
    tmp: &'out mut Vec<u8>,
}

impl MaskOut for FastJsonBodyOut<'_, '_, '_> {
    fn begin(&mut self) {
        self.start = self.out.pos();
    }
    fn rewind(&mut self) {
        self.out.rewind(self.start);
    }
    fn keep(&mut self, input: &[u8], part: Range<usize>) {
        if self.body.plain_ascii {
            self.out.write_bytes(&input[part]);
        } else {
            self.out.write_json_text_marked(self.body, part);
        }
    }
    fn mask(&mut self, plain: bool, write: impl FnOnce(&mut Vec<u8>)) {
        self.tmp.clear();
        write(self.tmp);
        if plain {
            self.out.write_bytes(self.tmp);
        } else {
            self.out.write_json_text(self.tmp);
        }
    }
    #[inline]
    fn find_email_mark(&self, input: &[u8], from: usize) -> Option<usize> {
        match self.body.marks {
            Some((marks, at)) => marks
                .next::<EMAIL_MARK>(at + from, at + input.len())
                .map(|hit| hit - at),
            None => memchr2(b'@', b'%', &input[from..]).map(|hit| from + hit),
        }
    }
    #[inline]
    fn has_web_email(&self, input: &[u8]) -> bool {
        let Some((marks, at)) = self.body.marks else {
            return crate::pii::has_web_email(input);
        };
        let end = at + input.len();
        let mut from = 0;
        while let Some(hit) = marks.next::<EMAIL_MARK>(at + from, end) {
            let pos = hit - at;
            if input[pos] == b'%' && input[pos + 1..].starts_with(b"40") {
                return true;
            }
            from = pos + 1;
        }
        false
    }
}

enum DirectBodyInput<'body, 'pii, 'tmp> {
    MaskInline {
        body: LogText<'body>,
        pii: &'pii PiiFirewall,
        tmp: &'tmp mut Vec<u8>,
    },
    Ready(LogText<'body>),
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn emit_incoming_kv(
    name: &[u8],
    raw_val: &[u8],
    form_mode: DirectFormMode,
    pii_for_fields: Option<&PiiFirewall>,
    pii_cache: &mut PiiCache,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    let write_one = |val: &[u8], out: &mut FastOut<'_>, splunk_host: &mut Vec<u8>| match form_mode {
        DirectFormMode::None => {}
        DirectFormMode::Json => {
            out.write_raw_kv(name, is_plain_json_text(name), val, is_plain_json_text(val));
        }
        DirectFormMode::Splunk {
            skip_source,
            skip_sourcetype,
        } => {
            if (skip_source && name == SPLUNK_SOURCE.as_bytes())
                || (skip_sourcetype && name == SPLUNK_SOURCETYPE.as_bytes())
            {
                return;
            }
            if splunk_host.is_empty() && matches!(name, b"host" | b"host.name") && !val.is_empty() {
                push_json_bytes_lossy(splunk_host, val);
            }
            if matches!(name, b"host" | b"hallow_event_id") {
                return;
            }
            out.write_raw_kv(name, is_plain_json_text(name), val, is_plain_json_text(val));
        }
        DirectFormMode::SplunkHost => {
            if splunk_host.is_empty() && matches!(name, b"host" | b"host.name") && !val.is_empty() {
                push_json_bytes_lossy(splunk_host, val);
            }
        }
    };
    if let Some(fw) = pii_for_fields
        && !raw_val.is_empty()
        && !fw.is_skipped_key(name)
    {
        pii_cache.add_scanned_fields(1);
        match fw.redact_value_into_scratch(raw_val, pii_cache) {
            DirectFieldMask::Clean => write_one(raw_val, out, splunk_host),
            DirectFieldMask::Redacted => write_one(&pii_cache.scratch, out, splunk_host),
            DirectFieldMask::DropField => {}
        }
    } else {
        write_one(raw_val, out, splunk_host);
    }
}

#[allow(clippy::too_many_arguments)]
fn write_incoming_direct(
    form: &FieldsForm,
    form_mode: DirectFormMode,
    fields: &LogFields<'_>,
    headers: &mut KeptHeaders,
    pii_for_fields: Option<&PiiFirewall>,
    pii_cache: &mut PiiCache,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    if form_mode == DirectFormMode::None && pii_for_fields.is_none() {
        return;
    }

    if form_mode != DirectFormMode::None && fields.list.is_empty() {
        let Some(syslog) = fields.syslog else {
            return;
        };
        if (1..=MAX_KEPT_NAME_BYTES).contains(&syslog.words.len()) {
            let mut masking = Masking {
                with: pii_for_fields.map(|fw| (fw, &mut *pii_cache)),
                body: false,
                fields: true,
            };
            let (at, was_hit) = headers.find_with_hit(form, syslog, &mut masking);
            let kept = &headers.places[at];
            if was_hit && let Some((_, cache)) = &mut masking.with {
                cache.add_scanned_fields(u64::from(kept.pii_fields));
            }
            if matches!(
                form_mode,
                DirectFormMode::Json | DirectFormMode::Splunk { .. }
            ) {
                out.write_bytes(kept.text.members());
            }
            if matches!(
                form_mode,
                DirectFormMode::Splunk { .. } | DirectFormMode::SplunkHost
            ) && splunk_host.is_empty()
                && !kept.text.host().is_empty()
            {
                splunk_host.extend_from_slice(kept.text.host());
            }
        } else {
            syslog.for_each(|name, value| {
                emit_incoming_kv(
                    name,
                    &value.text(),
                    form_mode,
                    pii_for_fields,
                    pii_cache,
                    out,
                    splunk_host,
                );
            });
        }
        return;
    }

    for &(name, val) in fields.list {
        emit_incoming_kv(
            name,
            val,
            form_mode,
            pii_for_fields,
            pii_cache,
            out,
            splunk_host,
        );
    }
    if let Some(syslog) = fields.syslog {
        syslog.for_each(|name, value| {
            emit_incoming_kv(
                name,
                &value.text(),
                form_mode,
                pii_for_fields,
                pii_cache,
                out,
                splunk_host,
            );
        });
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn write_direct_typed_row(
    dbuf: &mut DirectDestBuffer,
    target: &DirectDestTarget,
    ts_ns: u64,
    sev_num: u8,
    sev_text: &[u8],
    svc: &[u8],
    orig_body: &[u8],
    orig_service: &[u8],
    body_in: DirectBodyInput<'_, '_, '_>,
    fields: &LogFields<'_>,
    matched: &DirectMatched,
    meta: &DirectLogMeta,
    log_shapes: &mut crate::log_types::LogShapeCache,
    pii_for_fields: Option<&PiiFirewall>,
    pii_cache: &mut PiiCache,
    mut body_windows_ready: bool,
    splunk_host: &mut Vec<u8>,
) {
    let start = dbuf.enter_fast(target);
    let middle = dbuf.middle(target, sev_num, sev_text, svc, &[Vec::new(), Vec::new()]);
    let row_id = dbuf.rows;
    let batch_uid = dbuf.batch_uid;

    let DirectDestBuffer {
        buf,
        middles,
        fields: row_fields,
        ..
    } = dbuf;
    let mut out = FastOut::new(buf, start);
    out.ensure(
        128 + middles[middle].len + orig_body.len().saturating_mul(2) + meta.est_fields_bytes,
    );

    if target.format == DirectDestFormat::SplunkHec {
        let DirectBodyInput::Ready(ready_body) = body_in else {
            return;
        };
        out.write_bytes(b"{\"time\":");
        out.write_seconds(ts_ns);
        out.write_padded_32(&middles[middle].encoded, 0, middles[middle].len);
        out.push(b'"');
        let eid = splunk_event_id(batch_uid, row_id, ts_ns, sev_num, svc, ready_body.text);
        out.write_bytes(&eid);
        out.push(b'"');
        splunk_host.clear();
        let form_mode = target.direct_form_mode();
        write_incoming_direct(
            &target.fields,
            form_mode,
            fields,
            &mut row_fields.typed_headers,
            pii_for_fields,
            pii_cache,
            &mut out,
            splunk_host,
        );
        let mut direct_pii = pii_for_fields.map(|fw| DirectPii {
            fw,
            cache: pii_cache,
            body_windows_ready,
            only_builtin: fw.has_only_builtin(),
            skip_mode: fw.skip_mode(),
        });
        log_shapes.write_direct_fields(
            &matched.plan,
            form_mode,
            orig_body,
            orig_service,
            fields.syslog,
            fields.list,
            direct_pii.as_mut(),
            &mut out,
            splunk_host,
        );
        out.push(b'}');
        if !splunk_host.is_empty() {
            out.write_bytes(b",\"host\":");
            out.write_bytes(splunk_host);
        }
        out.write_bytes(b",\"event\":\"");
        if ready_body.plain_ascii {
            out.write_bytes(ready_body.text);
        } else {
            out.write_json_text_marked(ready_body, 0..ready_body.text.len());
        }
        out.write_bytes(b"\"}\n");
    } else {
        let lead = (target.format == DirectDestFormat::WebhookJson).then_some(if row_id == 0 {
            b'['
        } else {
            b','
        });
        out.write_row_start(lead, ts_ns);
        out.write_padded_32(&middles[middle].encoded, 0, middles[middle].len);
        match body_in {
            DirectBodyInput::MaskInline { mut body, pii, tmp } => {
                let body_pos = out.pos();
                if let Some(plain) = meta.body_plain_ascii {
                    body.plain_ascii |= plain;
                }
                let no_email_marks = if let Some(no_email) = meta.no_email_marks {
                    no_email
                } else if let Some((m, at)) = body.marks {
                    let end = at + body.text.len();
                    if body.plain_ascii {
                        !m.any::<EMAIL_MARK>(at, end)
                    } else {
                        let (has_special, has_email) = m.any_two::<SPECIAL, EMAIL_MARK>(at, end);
                        if !has_special {
                            body.plain_ascii = true;
                        }
                        !has_email
                    }
                } else {
                    false
                };
                let (outcome, win_ready) = {
                    let mut sink = FastJsonBodyOut {
                        out: &mut out,
                        start: body_pos,
                        body,
                        tmp,
                    };
                    pii.mask_body_direct(body.text, no_email_marks, pii_cache, &mut sink)
                };
                body_windows_ready = win_ready;
                match outcome {
                    DirectBodyMask::Clean => {
                        if body.plain_ascii {
                            out.write_bytes(body.text);
                        } else {
                            out.write_json_text_marked(body, 0..body.text.len());
                        }
                    }
                    DirectBodyMask::Redacted => {}
                    DirectBodyMask::DropField => out.rewind(body_pos),
                }
            }
            DirectBodyInput::Ready(ready_body) => {
                if ready_body.plain_ascii {
                    out.write_bytes(ready_body.text);
                } else {
                    out.write_json_text_marked(ready_body, 0..ready_body.text.len());
                }
            }
        }
        out.push(b'"');
        let form_mode = target.direct_form_mode();
        match &target.fields {
            FieldsForm::Json(jform) => {
                let before = jform.before();
                let before_start = out.pos();
                if !before.is_empty() {
                    out.write_bytes(before);
                }
                let members_start = out.pos();
                write_incoming_direct(
                    &target.fields,
                    form_mode,
                    fields,
                    &mut row_fields.typed_headers,
                    pii_for_fields,
                    pii_cache,
                    &mut out,
                    splunk_host,
                );
                let mut direct_pii = pii_for_fields.map(|fw| DirectPii {
                    fw,
                    cache: pii_cache,
                    body_windows_ready,
                    only_builtin: fw.has_only_builtin(),
                    skip_mode: fw.skip_mode(),
                });
                log_shapes.write_direct_fields(
                    &matched.plan,
                    form_mode,
                    orig_body,
                    orig_service,
                    fields.syslog,
                    fields.list,
                    direct_pii.as_mut(),
                    &mut out,
                    splunk_host,
                );
                if out.pos() == members_start {
                    out.rewind(before_start);
                } else if !before.is_empty() {
                    out.set_byte(members_start, b'{');
                    out.push(b'}');
                }
            }
            FieldsForm::None if pii_for_fields.is_some() => {
                write_incoming_direct(
                    &target.fields,
                    form_mode,
                    fields,
                    &mut row_fields.typed_headers,
                    pii_for_fields,
                    pii_cache,
                    &mut out,
                    splunk_host,
                );
                let mut direct_pii = pii_for_fields.map(|fw| DirectPii {
                    fw,
                    cache: pii_cache,
                    body_windows_ready,
                    only_builtin: fw.has_only_builtin(),
                    skip_mode: fw.skip_mode(),
                });
                log_shapes.write_direct_fields(
                    &matched.plan,
                    form_mode,
                    orig_body,
                    orig_service,
                    fields.syslog,
                    fields.list,
                    direct_pii.as_mut(),
                    &mut out,
                    splunk_host,
                );
            }
            _ => {}
        }
        if target.format == DirectDestFormat::WebhookJson {
            out.push(b'}');
        } else {
            out.write_bytes(b"}\n");
        }
    }

    let end_pos = out.pos();
    if middle == ROW_MIDDLES {
        middles[middle] = RowMiddle::default();
    }
    dbuf.rows += 1;
    dbuf.fast_len = Some(end_pos);
}

/// Scan an OTLP `ExportLogsServiceRequest` wire payload, mask PII, encode directly into pooled
/// destination HTTP batches, and enqueue them to `state.destinations` in one pass.
///
/// Returns `false` if a matching `on_backpressure = "block"` destination WAL is full or too much
/// is waiting already (so callers can return HTTP `429` / gRPC `RESOURCE_EXHAUSTED` immediately
/// without accepting new data).
pub async fn dispatch_otlp_logs_direct(
    otlp_wire: &Bytes,
    state: &Arc<DirectLogState>,
    ctx: &DirectLogContext,
) -> bool {
    let full =
        state
            .destinations
            .would_reject_batch(DestSignal::Logs, otlp_wire, ctx.waiting_bytes());
    if full {
        ctx.count_request(false);
        return false;
    }
    let request = RequestLogs {
        body: otlp_wire.clone(),
        format: RequestFormat::Otlp,
        done: 0,
        broken: false,
    };
    ctx.dispatch(request, state).await != HecDirectOutcome::Backpressure
}

/// The logs of one request, which may be encoded in parts.
struct RequestLogs {
    body: Bytes,
    format: RequestFormat,
    /// What is encoded already: a number of logs for OTLP, or else bytes of `body`.
    done: usize,
    /// The OTLP message ends in something that is not valid. The logs before that count.
    broken: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum RequestFormat {
    Otlp,
    HecEvents { service: String },
    HecRaw(HecRawFields),
}

/// How much finished batches of a request may hold before they have to be delivered.
struct PartLimit {
    counted: usize,
    left: usize,
}

impl PartLimit {
    /// Small requests get this much, so that they stay in one part.
    const MIN_BYTES: usize = 1024 * 1024;

    fn new(request_bytes: usize) -> Self {
        Self {
            counted: 0,
            left: request_bytes.max(Self::MIN_BYTES),
        }
    }

    fn reached(&mut self, ready: &[ReadyDirectBatch]) -> bool {
        for item in &ready[self.counted..] {
            self.left = self.left.saturating_sub(item.batch.body.len());
        }
        self.counted = ready.len();
        self.left == 0
    }
}

impl RequestLogs {
    /// Encode logs until the request ends or enough batches are `ready`. Returns the number of logs
    /// and whether that was the last part, or `None` for a request without valid logs.
    fn encode_part(
        &mut self,
        state: &DirectLogState,
        session: &mut DirectBatchSession,
        ready: &mut Vec<ReadyDirectBatch>,
    ) -> Option<(usize, bool)> {
        let mut limit = PartLimit::new(self.body.len());
        let before = self.done;
        let count = match &self.format {
            RequestFormat::Otlp => {
                (self.done, self.broken) = encode_otlp_logs_into_session(
                    &self.body, before, state, session, ready, &mut limit,
                );
                self.done - before
            }
            RequestFormat::HecEvents { service } => encode_splunk_hec_events_into_session(
                &self.body,
                &mut self.done,
                service,
                state,
                session,
                ready,
                &mut limit,
            )?,
            RequestFormat::HecRaw(common) => encode_splunk_hec_raw_into_session(
                &self.body,
                &mut self.done,
                common,
                state,
                session,
                ready,
                &mut limit,
            ),
        };
        if count == 0 && before == 0 && self.format != RequestFormat::Otlp {
            return None;
        }
        // (a part that ends exactly at the last log is followed by an empty one)
        let finished = !limit.reached(ready);
        if finished {
            session.finish_batches(state, ready);
        }
        Some((count, finished))
    }

    /// The number of logs that are not encoded yet, or `None` if they are not valid.
    fn count_rest(&self) -> Option<usize> {
        match self.format {
            RequestFormat::Otlp => Some(0),
            RequestFormat::HecEvents { .. } => {
                let (mut pos, mut count) = (self.done, 0);
                while next_hec_event(&self.body, &mut pos, |_, _| {})? {
                    count += 1;
                }
                Some(count)
            }
            RequestFormat::HecRaw(_) => Some(
                self.body[self.done..]
                    .split(|&b| b == b'\n')
                    .filter(|line| !matches!(*line, b"" | b"\r"))
                    .count(),
            ),
        }
    }
}

/// Encode the logs after the first `skip` until the end or the `limit`. Returns how many logs are
/// encoded by now, the skipped ones included, and whether the message is broken.
fn encode_otlp_logs_into_session(
    otlp_wire: &[u8],
    skip: usize,
    state: &DirectLogState,
    session: &mut DirectBatchSession,
    ready: &mut Vec<ReadyDirectBatch>,
    limit: &mut PartLimit,
) -> (usize, bool) {
    let (mut seen, mut done, mut full) = (0usize, skip, false);
    session.set_in_request(true);

    let scanned = scan_export_logs_request(otlp_wire, |rec| {
        seen += 1;
        if full || seen <= skip {
            return;
        }
        let direct_rec = DirectLogRecord {
            timestamp_ns: rec.time_unix_nano,
            severity_number: rec.severity_number,
            severity_text: rec.severity_text,
            service_name: rec.service_name,
            body: rec.body,
        };
        session.push_record(&direct_rec, &LogFields::of(&rec), state, ready);
        done = seen;
        full = limit.reached(ready);
    });
    session.set_in_request(false);
    (done, scanned.is_err())
}

/// Outcome of handling a Splunk HEC HTTP intake request on the direct path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HecDirectOutcome {
    Accepted(usize),
    Invalid,
    Backpressure,
}

fn parse_splunk_epoch_ns(raw: &[u8]) -> u64 {
    let s = mini_json::value_text(raw);
    // (as a number it would lose some of its digits)
    let digits = s.trim().as_bytes();
    if digits.iter().take_while(|b| b.is_ascii_digit()).count() == 10
        && let Some(time) = parse_timestamp_ns(digits, YEAR_FROM_CLOCK)
    {
        // With this many digits the sender had it as a floating-point number, which is not exact
        // below a microsecond.
        let is_float = digits.len() == "1796112100.2499998".len();
        return if is_float {
            (time + 500) / 1000 * 1000
        } else {
            time
        };
    }
    let Ok(secs) = s.trim().parse::<f64>() else {
        return 0;
    };
    if !secs.is_finite() || secs <= 0.0 {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        (secs * 1_000_000_000.0) as u64
    }
}

/// Pass the fields of the next event to `field` and move `pos` past it. False at the end of the
/// request, `None` if what follows is not a JSON object.
pub(crate) fn next_hec_event<'a>(
    body: &'a [u8],
    pos: &mut usize,
    field: impl FnMut(&str, &'a [u8]),
) -> Option<bool> {
    mini_json::skip_ws(body, pos);
    if *pos >= body.len() {
        return Some(false);
    }
    mini_json::object_fields(body, pos, 1, field)?;
    Some(true)
}

/// One event of a Splunk HEC request.
#[derive(Debug, Default)]
pub(crate) struct HecEvent<'a> {
    text: Option<Cow<'a, str>>,
    host: Cow<'a, str>,
    source: Cow<'a, str>,
    sourcetype: Cow<'a, str>,
    index: Cow<'a, str>,
    timestamp_ns: u64,
    fields: Attributes,
    /// What its `fields` say about these.
    service: Cow<'a, str>,
    severity: Cow<'a, str>,
}

impl<'a> HecEvent<'a> {
    pub(crate) fn set(&mut self, name: &str, value: &'a [u8]) {
        match name {
            "event" => self.text = Some(mini_json::value_text(value)),
            "host" => self.host = mini_json::value_text(value),
            "source" => self.source = mini_json::value_text(value),
            "sourcetype" => self.sourcetype = mini_json::value_text(value),
            "index" => self.index = mini_json::value_text(value),
            "time" => self.timestamp_ns = parse_splunk_epoch_ns(value),
            "fields" => self.set_fields(value),
            _ => {}
        }
    }

    fn set_fields(&mut self, object: &'a [u8]) {
        mini_json::for_each_object_field(object, |name, value| {
            if name.is_empty() {
                return;
            }
            self.fields.add_json(name, value);
            if name == "service.name" {
                self.service = mini_json::value_text(value);
            } else if self.severity.is_empty() && value.starts_with(b"\"") && is_severity(name) {
                self.severity = mini_json::value_text(value);
            }
        });
    }

    /// Call `f` with the event, which is `raw` in the request.
    pub(crate) fn push(
        &self,
        raw: &[u8],
        default_service: &str,
        f: impl FnOnce(DirectLogRecord<'_>, &LogFields<'_>),
    ) {
        let text = match &self.text {
            Some(text) => Cow::Borrowed(&**text),
            None => utf8_lossy(raw),
        };
        let service = [&*self.service, &*self.sourcetype, &*self.source]
            .into_iter()
            .find(|name| !name.is_empty())
            .unwrap_or(default_service);
        let (severity_number, severity_text) = match &*self.severity {
            "" => (9, "INFO"),
            severity => (severity_text_to_otlp(severity), severity),
        };
        let rec = DirectLogRecord {
            timestamp_ns: self.timestamp_ns,
            severity_number,
            severity_text: severity_text.as_bytes(),
            service_name: service.as_bytes(),
            body: text.as_bytes(),
        };
        let (list, len) = hec_list([&self.host, &self.source, &self.sourcetype, &self.index]);
        let fields = LogFields {
            list: &list[..len],
            record: &self.fields.otlp,
            scope: HEC_SCOPE,
            ..Default::default()
        };
        f(rec, &fields);
    }
}

/// Names and texts, of which the first ones are in use.
type HecList<'a> = ([(&'static [u8], &'a [u8]); 4], usize);

/// The host, source, source type and index of a Splunk HEC event, as far as there are any, with the
/// names that they get here.
fn hec_list(values: [&str; 4]) -> HecList<'_> {
    hec_list_bytes(values.map(str::as_bytes))
}

fn hec_list_bytes(values: [&[u8]; 4]) -> HecList<'_> {
    let mut list = [(&[][..], &[][..]); 4];
    let mut len = 0;
    for (name, value) in HEC_FIELDS.into_iter().zip(values) {
        if !value.is_empty() {
            list[len] = (name, value);
            len += 1;
        }
    }
    (list, len)
}

const HEC_FIELDS: [&[u8]; 4] = [
    b"host",
    b"splunk.source",
    b"splunk.sourcetype",
    b"splunk.index",
];

/// The value of the last `name` in a URL query.
fn query_value<'a>(query: &'a str, name: &str) -> &'a str {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .filter_map(|(key, value)| (key == name).then_some(value))
        .next_back()
        .unwrap_or("")
}

/// What all lines of a raw Splunk HEC request have in common.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HecRawFields {
    pub(crate) service: String,
    /// See [`HEC_FIELDS`].
    values: [String; 4],
}

impl HecRawFields {
    pub(crate) fn new(query: &str, default_service: &str) -> Self {
        let values = ["host", "source", "sourcetype", "index"].map(|name| query_value(query, name));
        let service = if values[2].is_empty() {
            default_service
        } else {
            values[2]
        };
        Self {
            service: service.to_owned(),
            values: values.map(str::to_owned),
        }
    }

    pub(crate) fn list(&self) -> HecList<'_> {
        hec_list(self.values.each_ref().map(String::as_str))
    }
}

/// A JSON string read with [`ByteMarks`].
enum MarkedStr<'a> {
    /// Printable ASCII inside `src[range]` with no escapes, control chars, or non-ASCII bytes.
    Plain(Range<usize>),
    /// Unescaped or non-ASCII text decoded by `mini_json::string_text`.
    Other(Cow<'a, str>),
}

impl<'a> MarkedStr<'a> {
    #[inline]
    fn as_bytes<'s>(&'s self, src: &'a [u8]) -> &'s [u8]
    where
        'a: 's,
    {
        match self {
            Self::Plain(range) => &src[range.clone()],
            Self::Other(text) => text.as_bytes(),
        }
    }

    #[inline]
    fn into_bytes(self, src: &'a [u8]) -> Cow<'a, [u8]> {
        match self {
            Self::Plain(range) => Cow::Borrowed(&src[range]),
            Self::Other(Cow::Borrowed(text)) => Cow::Borrowed(text.as_bytes()),
            Self::Other(Cow::Owned(text)) => Cow::Owned(text.into_bytes()),
        }
    }
}

/// Read a JSON string at `src[*pos] == b'"'` using `marks`, advancing `*pos` past the closing
/// quote. Returns `Plain` when the first `SPECIAL` byte is the closing quote.
#[inline]
fn read_marked_string<'a>(
    src: &'a [u8],
    pos: &mut usize,
    marks: &mut ByteMarks,
) -> Option<MarkedStr<'a>> {
    if src.get(*pos) != Some(&b'"') {
        return None;
    }
    let start = *pos + 1;
    if let Some(hit) = marks.next_covering::<SPECIAL>(src, start)
        && src[hit] == b'"'
    {
        *pos = hit + 1;
        return Some(MarkedStr::Plain(start..hit));
    }
    mini_json::string_text(src, pos).map(MarkedStr::Other)
}

#[inline]
fn read_marked_value_bytes<'a>(
    src: &'a [u8],
    pos: &mut usize,
    marks: &mut ByteMarks,
) -> Option<Cow<'a, [u8]>> {
    if src.get(*pos) == Some(&b'"') {
        return read_marked_string(src, pos, marks).map(|s| s.into_bytes(src));
    }
    let (vs, ve) = mini_json::skip_value(src, pos, 1)?;
    Some(match mini_json::value_text(&src[vs..ve]) {
        Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
        Cow::Owned(s) => Cow::Owned(s.into_bytes()),
    })
}

enum MarkedHecBody<'a> {
    Plain(Range<usize>),
    Text(Cow<'a, str>),
}

struct MarkedHecEvent<'a> {
    body: Option<MarkedHecBody<'a>>,
    raw: Range<usize>,
    host: Cow<'a, [u8]>,
    source: Cow<'a, [u8]>,
    sourcetype: Cow<'a, [u8]>,
    index: Cow<'a, [u8]>,
    timestamp_ns: u64,
    service: Cow<'a, [u8]>,
    severity: Cow<'a, str>,
}

fn parse_hec_fields<'a>(
    object: &'a [u8],
    attrs: &mut Attributes,
    service: &mut Cow<'a, [u8]>,
    severity: &mut Cow<'a, str>,
) {
    mini_json::for_each_object_field(object, |name, value| {
        if name.is_empty() {
            return;
        }
        attrs.add_json(name, value);
        if name == "service.name" {
            *service = match mini_json::value_text(value) {
                Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
                Cow::Owned(s) => Cow::Owned(s.into_bytes()),
            };
        } else if severity.is_empty() && value.starts_with(b"\"") && is_severity(name) {
            *severity = mini_json::value_text(value);
        }
    });
}

/// Parse one Splunk HEC JSON object from `src[*pos..]` using `marks` in a single pass.
/// Returns `None` on malformed JSON.
fn read_marked_hec_event<'a>(
    src: &'a [u8],
    pos: &mut usize,
    marks: &mut ByteMarks,
    attrs: &mut Attributes,
) -> Option<MarkedHecEvent<'a>> {
    let obj_start = *pos;
    if src.get(*pos) != Some(&b'{') {
        return None;
    }
    *pos += 1;
    attrs.otlp.clear();
    let mut ev = MarkedHecEvent {
        body: None,
        raw: obj_start..obj_start,
        host: Cow::Borrowed(b""),
        source: Cow::Borrowed(b""),
        sourcetype: Cow::Borrowed(b""),
        index: Cow::Borrowed(b""),
        timestamp_ns: 0,
        service: Cow::Borrowed(b""),
        severity: Cow::Borrowed(""),
    };
    mini_json::skip_ws(src, pos);
    if src.get(*pos) == Some(&b'}') {
        *pos += 1;
        ev.raw = obj_start..*pos;
        return Some(ev);
    }
    loop {
        mini_json::skip_ws(src, pos);
        let key = read_marked_string(src, pos, marks)?;
        mini_json::skip_ws(src, pos);
        if src.get(*pos) != Some(&b':') {
            return None;
        }
        *pos += 1;
        mini_json::skip_ws(src, pos);
        match key.as_bytes(src) {
            b"event" => {
                if src.get(*pos) == Some(&b'"') {
                    ev.body = Some(match read_marked_string(src, pos, marks)? {
                        MarkedStr::Plain(range) => MarkedHecBody::Plain(range),
                        MarkedStr::Other(text) => MarkedHecBody::Text(text),
                    });
                } else {
                    let (vs, ve) = mini_json::skip_value(src, pos, 1)?;
                    ev.body = Some(MarkedHecBody::Text(mini_json::value_text(&src[vs..ve])));
                }
            }
            b"host" => ev.host = read_marked_value_bytes(src, pos, marks)?,
            b"source" => ev.source = read_marked_value_bytes(src, pos, marks)?,
            b"sourcetype" => ev.sourcetype = read_marked_value_bytes(src, pos, marks)?,
            b"index" => ev.index = read_marked_value_bytes(src, pos, marks)?,
            b"time" => {
                let (vs, ve) = mini_json::skip_value(src, pos, 1)?;
                ev.timestamp_ns = parse_splunk_epoch_ns(&src[vs..ve]);
            }
            b"fields" => {
                let (vs, ve) = mini_json::skip_value(src, pos, 1)?;
                parse_hec_fields(&src[vs..ve], attrs, &mut ev.service, &mut ev.severity);
            }
            _ => {
                let _ = mini_json::skip_value(src, pos, 1)?;
            }
        }
        mini_json::skip_ws(src, pos);
        match src.get(*pos) {
            Some(&b',') => *pos += 1,
            Some(&b'}') => {
                *pos += 1;
                ev.raw = obj_start..*pos;
                return Some(ev);
            }
            _ => return None,
        }
    }
}

fn encode_splunk_hec_events_into_session(
    body: &[u8],
    pos: &mut usize,
    default_service: &str,
    state: &DirectLogState,
    session: &mut DirectBatchSession,
    ready: &mut Vec<ReadyDirectBatch>,
    limit: &mut PartLimit,
) -> Option<usize> {
    let part_start = *pos;
    let slice = &body[part_start..];
    let mut marks = std::mem::take(&mut session.marks);
    let mut attrs = std::mem::take(&mut session.hec_attrs);
    marks.keep(0);
    let mut off = 0usize;
    let mut now_ns = 0u64;
    let mut count = 0usize;
    let mut ok = true;
    while !limit.reached(ready) {
        mini_json::skip_ws(slice, &mut off);
        if off >= slice.len() {
            break;
        }
        let Some(mut ev) = read_marked_hec_event(slice, &mut off, &mut marks, &mut attrs) else {
            ok = false;
            break;
        };
        if ev.timestamp_ns == 0 {
            if now_ns == 0 {
                now_ns = unix_now_ns();
            }
            ev.timestamp_ns = now_ns;
        }
        let owned_fallback;
        let body_text = match &ev.body {
            Some(MarkedHecBody::Plain(range)) => {
                LogText::marked_plain(slice, range.clone(), &marks)
            }
            Some(MarkedHecBody::Text(text)) => LogText::unmarked(text.as_bytes()),
            None => {
                owned_fallback = utf8_lossy(&slice[ev.raw.clone()]);
                LogText::unmarked(owned_fallback.as_bytes())
            }
        };
        let service = [&*ev.service, &*ev.sourcetype, &*ev.source]
            .into_iter()
            .find(|name| !name.is_empty())
            .unwrap_or(default_service.as_bytes());
        let (severity_number, severity_text) = match &*ev.severity {
            "" => (9, b"INFO".as_slice()),
            severity => (severity_text_to_otlp(severity), severity.as_bytes()),
        };
        let rec = DirectLogRecord {
            timestamp_ns: ev.timestamp_ns,
            severity_number,
            severity_text,
            service_name: service,
            body: body_text.text(),
        };
        let (list, len) = hec_list_bytes([&ev.host, &ev.source, &ev.sourcetype, &ev.index]);
        let fields = LogFields {
            list: &list[..len],
            record: &attrs.otlp,
            scope: HEC_SCOPE,
            ..Default::default()
        };
        session.push_with_body(&rec, body_text, &fields, true, state, usize::MAX, ready);
        count += 1;
    }
    *pos = part_start + off;
    session.marks = marks;
    session.hec_attrs = attrs;
    ok.then_some(count)
}

fn encode_splunk_hec_raw_into_session(
    body: &[u8],
    pos: &mut usize,
    common: &HecRawFields,
    state: &DirectLogState,
    session: &mut DirectBatchSession,
    ready: &mut Vec<ReadyDirectBatch>,
    limit: &mut PartLimit,
) -> usize {
    let (list, len) = common.list();
    let fields = LogFields {
        list: &list[..len],
        scope: HEC_SCOPE,
        ..Default::default()
    };
    let part_start = *pos;
    let slice = &body[part_start..];
    let mut marks = std::mem::take(&mut session.marks);
    marks.keep(0);
    let mut off = 0usize;
    let mut now_ns = 0u64;
    let mut count = 0usize;
    while off < slice.len() && !limit.reached(ready) {
        let end = marks.next_line_end(slice, off).unwrap_or(slice.len());
        let line_start = off;
        off = (end + 1).min(slice.len());
        let trimmed_end = if end > line_start && slice[end - 1] == b'\r' {
            end - 1
        } else {
            end
        };
        if trimmed_end == line_start {
            continue;
        }
        if now_ns == 0 {
            now_ns = unix_now_ns();
        }
        let body_text = LogText::marked(slice, line_start..trimmed_end, &marks);
        let rec = DirectLogRecord {
            timestamp_ns: now_ns,
            severity_number: 9,
            severity_text: b"INFO",
            service_name: common.service.as_bytes(),
            body: body_text.text(),
        };
        session.push_with_body(&rec, body_text, &fields, true, state, usize::MAX, ready);
        count += 1;
    }
    *pos = part_start + off;
    session.marks = marks;
    count
}

/// Parse Splunk HEC (`/services/collector`, `/services/collector/event`, or
/// `/services/collector/raw`), mask PII, encode directly into pooled destination HTTP batches,
/// and enqueue them to `state.destinations` in one pass.
pub async fn dispatch_splunk_hec_direct(
    body: &Bytes,
    query: &str,
    is_raw: bool,
    default_service: &str,
    state: &Arc<DirectLogState>,
    ctx: &DirectLogContext,
) -> HecDirectOutcome {
    let request = RequestLogs {
        body: body.clone(),
        format: if is_raw {
            RequestFormat::HecRaw(HecRawFields::new(query, default_service))
        } else {
            RequestFormat::HecEvents {
                service: default_service.to_owned(),
            }
        },
        done: 0,
        broken: false,
    };
    ctx.dispatch(request, state).await
}

/// Encodes logs for one destination with a batch id that is given, for tests that compare the
/// direct path with the standard one.
struct OneDestination<'p> {
    target: DirectDestTarget,
    buffer: DirectDestBuffer,
    pii: &'p PiiFirewall,
    cache: PiiCache,
}

impl<'p> OneDestination<'p> {
    fn new(cfg: &DestinationConfig, pii: &'p PiiFirewall, batch_uid: u64) -> Option<Self> {
        let mut buffer = DirectDestBuffer::new(4096, None);
        buffer.batch_uid = batch_uid;
        Some(Self {
            target: DirectDestTarget::from_config(0, cfg)?,
            buffer,
            pii,
            cache: pii.new_cache(),
        })
    }

    fn push(&mut self, rec: &DirectLogRecord<'_>, fields: &LogFields<'_>) {
        let body = match self.pii.redact_slice_cached(rec.body, &mut self.cache) {
            RedactOutcome::Clean(_) => rec.body.to_vec(),
            RedactOutcome::Redacted { .. } => self.cache.scratch.clone(),
            RedactOutcome::DropField => Vec::new(),
        };
        let service = match rec.service_name {
            b"" => b"unknown",
            name => name,
        };
        let severity_text = self.pii.mask_severity(rec.severity_text, &mut self.cache);
        self.buffer.append_encoded(
            &self.target,
            rec.timestamp_ns,
            rec.severity_number,
            &severity_text,
            service,
            LogText::unmarked(&body),
            fields,
            Masking {
                with: Some((self.pii, &mut self.cache)).filter(|(pii, _)| pii.is_enabled()),
                body: false,
                fields: true,
            },
        );
    }

    fn finish(mut self) -> Option<EncodedHttpBatch> {
        self.buffer.finish(&self.target).map(|ready| ready.batch)
    }
}

/// Encode a Splunk HEC `/services/collector/event` or `/services/collector/raw` payload directly
/// for one destination, for tests. Events without a time get `fallback_ts_ns`.
#[allow(clippy::too_many_arguments)]
pub fn encode_splunk_hec_direct_for_dest(
    body: &[u8],
    query: &str,
    is_raw: bool,
    default_service: &str,
    fallback_ts_ns: u64,
    pii: &PiiFirewall,
    dest_cfg: &DestinationConfig,
    batch_uid: u64,
) -> Option<EncodedHttpBatch> {
    let mut dest = OneDestination::new(dest_cfg, pii, batch_uid)?;
    if is_raw {
        let common = HecRawFields::new(query, default_service);
        let (list, len) = common.list();
        let fields = LogFields {
            list: &list[..len],
            scope: HEC_SCOPE,
            ..Default::default()
        };
        for line in body.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if !line.is_empty() {
                let rec = DirectLogRecord {
                    timestamp_ns: fallback_ts_ns,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: common.service.as_bytes(),
                    body: line,
                };
                dest.push(&rec, &fields);
            }
        }
        return dest.finish();
    }
    let mut pos = 0;
    loop {
        let mut event = HecEvent::default();
        mini_json::skip_ws(body, &mut pos);
        let start = pos;
        if !next_hec_event(body, &mut pos, |name, value| event.set(name, value))? {
            return dest.finish();
        }
        if event.timestamp_ns == 0 {
            event.timestamp_ns = fallback_ts_ns;
        }
        event.push(&body[start..pos], default_service, |rec, fields| {
            dest.push(&rec, fields);
        });
    }
}

/// Encode an OTLP `ExportLogsServiceRequest` directly for one destination, for tests.
pub fn encode_otlp_logs_direct_for_dest(
    otlp_wire: &[u8],
    pii: &PiiFirewall,
    dest_cfg: &DestinationConfig,
    batch_uid: u64,
) -> Option<EncodedHttpBatch> {
    let mut dest = OneDestination::new(dest_cfg, pii, batch_uid)?;
    let _ = scan_export_logs_request(otlp_wire, |log| {
        let rec = DirectLogRecord {
            timestamp_ns: match log.time_unix_nano {
                0 => log.observed_time_unix_nano,
                time => time,
            },
            severity_number: log.severity_number,
            severity_text: log.severity_text,
            service_name: log.service_name,
            body: log.body,
        };
        dest.push(&rec, &LogFields::of(&log));
    });
    dest.finish()
}

/// Encode syslog messages directly for one destination, for tests. Messages without a time get
/// `fallback_ts_ns`.
pub fn encode_syslog_frames_direct_for_dest(
    frames: &[&[u8]],
    default_service: &[u8],
    fallback_ts_ns: u64,
    pii: &PiiFirewall,
    dest_cfg: &DestinationConfig,
    batch_uid: u64,
) -> Option<EncodedHttpBatch> {
    let mut dest = OneDestination::new(dest_cfg, pii, batch_uid)?;
    let mut day_cache = DayCache::default();
    for raw in frames {
        let mut header = SyslogHeader::default();
        let line = LogText::unmarked(raw);
        let Some(mut rec) = parse_syslog_text(line, default_service, &mut day_cache, &mut header)
        else {
            continue;
        };
        if rec.timestamp_ns == 0 {
            rec.timestamp_ns = fallback_ts_ns;
        }
        with_syslog_fields(raw, &header, &mut None, |fields| dest.push(&rec, fields));
    }
    dest.finish()
}

/// Check that a message gives the same row with its marks as without them.
#[cfg(test)]
pub(crate) fn assert_marks_change_nothing(line: LogText<'_>, pii: &PiiFirewall) {
    let target = DirectDestTarget::from_config(
        0,
        &DestinationConfig {
            enabled: true,
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:1/logs".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        },
    )
    .unwrap();
    let mut rows = [line, LogText::unmarked(line.text)].map(|line| {
        let mut header = SyslogHeader::default();
        let rec = parse_syslog_text(line, b"syslog", &mut DayCache::default(), &mut header)?;
        let mut cache = pii.new_cache();
        let mut d = DirectDestBuffer::new(4096, None);
        with_syslog_fields(line.text, &header, &mut None, |fields| {
            d.append_encoded(
                &target,
                rec.timestamp_ns,
                rec.severity_number,
                rec.severity_text,
                rec.service_name,
                line.part(rec.body),
                fields,
                Masking {
                    with: Some((pii, &mut cache)),
                    body: true,
                    fields: true,
                },
            );
        });
        Some(std::mem::take(&mut d.buf))
    });
    assert_eq!(rows[0].take(), rows[1].take());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cold::ArchiveProof;
    use crate::destinations::http_sinks::encode_http_destination_batch_with_uid;
    use crate::destinations::{DestinationRouteConfig, DestinationsConfig};
    use crate::pii::{CustomPiiRule, PiiAction, PiiConfig};
    use crate::pipeline::{PipelineDef, PipelinesConfig, RouteConfig, TransformStep};
    use crate::server::run_log_worker;
    use crate::sources::OtlpLogBatchEncoder;
    use crate::sources::http_intake::{decode_splunk_hec_events, decode_splunk_hec_raw};
    use crate::sources::syslog::encode_syslog_frame;
    use crate::wire::scan_export_logs_request;
    use std::collections::HashMap;

    fn minimal_eligible_config() -> HallowConfig {
        let mut cfg = HallowConfig::default();
        cfg.hot_export.enabled = false;
        cfg.cold_tap.enabled = false;
        cfg.logs.direct_path = true;
        cfg.destinations.enabled = true;
        cfg.destinations.destinations.push(DestinationConfig {
            name: "http_out".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:19080/logs".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        cfg
    }

    fn state_for(
        cfg: &HallowConfig,
        pii: Arc<PiiFirewall>,
        router: Arc<DestinationRouter>,
        before: Option<&PipelineEngine>,
    ) -> DirectLogState {
        let pipelines = Arc::new(PipelineEngine::for_config(cfg, before).unwrap());
        let lookups = Arc::new(LookupRegistry::load(&cfg.lookups).unwrap());
        let taps = LogTaps::default();
        DirectLogState::build(
            cfg,
            pii,
            pipelines,
            lookups,
            router,
            taps,
            &patterns_for(cfg),
        )
    }

    fn state_with_taps(
        cfg: &HallowConfig,
        pii: Arc<PiiFirewall>,
        router: Arc<DestinationRouter>,
        taps: LogTaps,
    ) -> DirectLogState {
        let pipelines = Arc::new(PipelineEngine::for_config(cfg, None).unwrap());
        let lookups = Arc::new(LookupRegistry::load(&cfg.lookups).unwrap());
        DirectLogState::build(
            cfg,
            pii,
            pipelines,
            lookups,
            router,
            taps,
            &patterns_for(cfg),
        )
    }

    fn spawn_test_archive(
        tag: &str,
        archive_raw: bool,
    ) -> (
        crate::cold::ColdTapHandle,
        tokio::task::JoinHandle<()>,
        std::path::PathBuf,
    ) {
        let dir = std::env::temp_dir().join(format!(
            "hallow-direct-archive-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cold_cfg = crate::config::ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            archive_raw,
            flush_interval: crate::config::HumanDuration::from_duration(Duration::from_mins(1)),
            ..Default::default()
        };
        let (handle, worker) = crate::cold::spawn_cold_tap(cold_cfg).unwrap();
        (handle, worker, dir)
    }

    #[allow(clippy::too_many_arguments)]
    fn assert_fast_matches_slow(
        label: &str,
        state_fast: &DirectLogState,
        counts_fast: LogCounts,
        counts_slow: LogCounts,
        ready_fast: &[ReadyDirectBatch],
        ready_slow: &[ReadyDirectBatch],
        pii_fast: &PiiFirewall,
        pii_slow: &PiiFirewall,
    ) {
        assert_eq!(counts_fast, counts_slow, "{label}: counts");
        assert_eq!(ready_fast.len(), ready_slow.len(), "{label}: batch count");
        for (idx, (f, s)) in ready_fast.iter().zip(ready_slow).enumerate() {
            assert_eq!(f.dest_idx, s.dest_idx, "{label} batch {idx}: dest_idx");
            assert_eq!(f.batch.uri, s.batch.uri, "{label} batch {idx}: uri");
            assert_eq!(
                f.batch.content_type, s.batch.content_type,
                "{label} batch {idx}: content_type"
            );
            assert_eq!(
                f.batch.event_count, s.batch.event_count,
                "{label} batch {idx}: event_count"
            );
            assert_eq!(
                f.batch.raw_encoded_bytes, s.batch.raw_encoded_bytes,
                "{label} batch {idx}: raw_encoded_bytes"
            );
            assert_eq!(
                f.batch.body, s.batch.body,
                "{label} batch {idx} (dest_idx={}): body",
                f.dest_idx
            );
            if state_fast.archive_for(f).is_some() {
                let stats = scan_export_logs_request(&f.batch.body, |_| {}).unwrap();
                assert_eq!(
                    stats.logs_scanned, f.batch.event_count as u64,
                    "{label} batch {idx}: scanned archive rows"
                );
            }
        }
        assert_eq!(
            pii_fast.metrics().events_scanned.load(Ordering::Relaxed),
            pii_slow.metrics().events_scanned.load(Ordering::Relaxed),
            "{label}: events_scanned"
        );
        assert_eq!(
            pii_fast.metrics().fields_scanned.load(Ordering::Relaxed),
            pii_slow.metrics().fields_scanned.load(Ordering::Relaxed),
            "{label}: fields_scanned"
        );
        assert_eq!(
            pii_fast.metrics().redactions_total.load(Ordering::Relaxed),
            pii_slow.metrics().redactions_total.load(Ordering::Relaxed),
            "{label}: redactions_total"
        );
        assert_eq!(
            pii_fast.metrics().fields_dropped.load(Ordering::Relaxed),
            pii_slow.metrics().fields_dropped.load(Ordering::Relaxed),
            "{label}: fields_dropped"
        );
    }

    /// For an archive that works.
    fn patterns_for(cfg: &HallowConfig) -> Arc<Patterns> {
        let proof = ArchiveProof::new(Duration::from_mins(1));
        proof.renew();
        Arc::new(Patterns::new(&cfg.logs, 1, Some(proof)))
    }

    /// What the standard path sends for `payload`. Logs without a time, of which `has_time` tells,
    /// get `fallback_ts_ns`.
    fn encode_standard_path(
        payload: &[u8],
        has_time: &[bool],
        fallback_ts_ns: u64,
        pii: &Arc<PiiFirewall>,
        dest_cfg: &DestinationConfig,
        batch_uid: u64,
    ) -> Option<EncodedHttpBatch> {
        let [logs, _] = run_log_worker(payload, pii, &HallowConfig::default(), None, &mut None);
        let mut logs = logs.to_vec();
        let start = logs.as_ptr().addr();
        let (mut times, mut has_time) = (Vec::new(), has_time.iter());
        scan_export_logs_request(&logs, |log| {
            if has_time.next() == Some(&false) {
                // The time comes first in a record, after one byte, and when it was seen last.
                let record = log.raw_log_record.as_ptr().addr() - start;
                times.extend([record + 1, record + log.raw_log_record.len() - 8]);
            }
        })
        .unwrap();
        for at in times {
            logs[at..at + 8].copy_from_slice(&fallback_ts_ns.to_le_bytes());
        }
        encode_http_destination_batch_with_uid(dest_cfg, DestSignal::Logs, &logs.into(), batch_uid)
    }

    fn encode_syslog_frames_standard_path(
        frames: &[&[u8]],
        default_service: &[u8],
        fallback_ts_ns: u64,
        pii: &Arc<PiiFirewall>,
        dest_cfg: &DestinationConfig,
        batch_uid: u64,
    ) -> Option<EncodedHttpBatch> {
        let mut tape = EventTape::with_capacity(8 * 1024, 64, 4);
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.syslog");
        let mut has_time = Vec::with_capacity(frames.len());
        for raw in frames {
            if !trim_crlf(raw).is_empty() {
                encode_syslog_frame(raw, default_service, &mut tape, &mut enc);
                has_time.push(tape.event(0).is_some_and(|e| e.timestamp_ns != 0));
            }
        }
        let (payload, _) = enc.finish()?;
        encode_standard_path(
            &payload,
            &has_time,
            fallback_ts_ns,
            pii,
            dest_cfg,
            batch_uid,
        )
    }

    #[test]
    fn eligibility_accepts_webhook_clickhouse_json_and_splunk_hec() {
        let mut cfg = minimal_eligible_config();
        for only_new in [true, false] {
            cfg.destinations.routes = vec![DestinationRouteConfig {
                targets: vec!["http_out".to_owned()],
                only_new,
                ..Default::default()
            }];
            assert_eq!(
                evaluate_direct_path_eligibility(&cfg),
                DirectPathDecision::Active
            );
        }
        cfg.destinations.routes.clear();

        cfg.pii.enabled = true;
        cfg.pii.detect_email = true;
        cfg.pii.detect_credit_card = true;
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg),
            DirectPathDecision::Active
        );

        cfg.destinations.destinations.push(DestinationConfig {
            name: "ch_out".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: "http://127.0.0.1:8123".to_owned(),
            format: "json_each_row".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        cfg.destinations.destinations.push(DestinationConfig {
            name: "hec_out".to_owned(),
            kind: DestinationKind::SplunkHec,
            endpoint: "http://127.0.0.1:8088".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        cfg.destinations.routes.push(DestinationRouteConfig {
            name: "r1".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "pay*".to_owned(),
            targets: vec!["http_out".to_owned(), "ch_out".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
            ..Default::default()
        });
        cfg.destinations.routes.push(DestinationRouteConfig {
            name: "r2".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["hec_out".to_owned()],
            pool_mode: "weighted".to_owned(),
            final_route: true,
            ..Default::default()
        });
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg),
            DirectPathDecision::Active
        );
    }

    #[test]
    fn eligibility_accepts_otlp_destinations_without_failover() {
        let mut cfg = minimal_eligible_config();
        cfg.destinations.destinations.push(DestinationConfig {
            name: "otlp_out".to_owned(),
            kind: DestinationKind::OtlpHttp,
            endpoint: "http://127.0.0.1:4318".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        let decide = evaluate_direct_path_eligibility;
        assert_eq!(decide(&cfg), DirectPathDecision::Active);

        let route = DestinationRouteConfig {
            name: "r1".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["otlp_out".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
            ..Default::default()
        };
        cfg.destinations.routes.push(route);
        assert_eq!(decide(&cfg), DirectPathDecision::Active);

        cfg.destinations.routes[0].targets = vec!["otlp_out".to_owned()];
        cfg.destinations.destinations[1].failover_to = "http_out".to_owned();
        assert_eq!(
            decide(&cfg),
            DirectPathDecision::Fallback("unsupported_destination")
        );
        // Traces to an OTLP destination say nothing about logs.
        cfg.destinations.routes.clear();
        cfg.destinations.destinations[1].signals = vec!["traces".to_owned()];
        assert_eq!(decide(&cfg), DirectPathDecision::Active);
    }

    #[test]
    fn eligibility_accepts_pipelines_that_keep_no_state() {
        let mut c = minimal_eligible_config();
        c.pipelines.enabled = true;
        c.pipelines.pipelines.push(PipelineDef {
            name: "p1".to_owned(),
            steps: Vec::new(),
        });
        c.pipelines.routes.push(RouteConfig {
            name: "r1".to_owned(),
            filter: "true".to_owned(),
            pipeline: "p1".to_owned(),
            output: "default".to_owned(),
            final_route: true,
            copy: false,
        });
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Active
        );
        c.pipelines.pipelines[0]
            .steps
            .push(TransformStep::Suppress {
                key_field: "body".to_owned(),
                window_ms: 1000,
                max_keys: 10,
            });
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("pipeline_keeps_state")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn eligibility_falls_back_for_every_unsupported_setting() {
        let base = minimal_eligible_config();

        let mut c = base.clone();
        c.logs.direct_path = false;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("disabled_by_config")
        );

        let mut c = base.clone();
        c.pii.enabled = true;
        c.pii.custom_rules.push(CustomPiiRule {
            name: "secret".to_owned(),
            pattern: "SECRET-[0-9]+".to_owned(),
            action: PiiAction::Mask,
            replacement: String::new(),
            keep_last: 0,
        });
        assert!(evaluate_direct_path_eligibility(&c).is_active());

        let mut c = base.clone();
        c.destinations.enabled = false;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("destinations_disabled")
        );
        c.cold_tap.enabled = true;
        assert!(evaluate_direct_path_eligibility(&c).is_active());

        let mut c = base.clone();
        c.destinations.destinations[0].kind = DestinationKind::Clickhouse;
        c.destinations.destinations[0].format = "arrow_stream".to_owned();
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("unsupported_destination")
        );

        // Custom-shape destination alone falls back; next to a supported one it stays active.
        for own in ["resource_field = \"from\"", "names = { text = \"m\" }"] {
            let mut c = base.clone();
            let own_cfg: DestinationConfig = toml::from_str(&format!(
                "name = \"own\"\nkind = \"webhook\"\nendpoint = \"http://h\"\n{own}"
            ))
            .unwrap();
            c.destinations.destinations = vec![own_cfg.clone()];
            assert_eq!(
                evaluate_direct_path_eligibility(&c),
                DirectPathDecision::Fallback("unsupported_destination")
            );
            let mut mixed = base.clone();
            mixed.destinations.destinations.push(own_cfg);
            assert_eq!(
                evaluate_direct_path_eligibility(&mixed),
                DirectPathDecision::Active
            );
        }

        let mut c = base.clone();
        c.destinations.destinations[0].kind = DestinationKind::Snowflake;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("unsupported_destination")
        );

        for kind in [
            DestinationKind::SumoLogic,
            DestinationKind::DatadogLogs,
            DestinationKind::ElasticBulk,
            DestinationKind::Opensearch,
            DestinationKind::Loki,
        ] {
            let mut c = base.clone();
            c.destinations.destinations[0].kind = kind;
            assert_eq!(
                evaluate_direct_path_eligibility(&c),
                DirectPathDecision::Active,
                "{kind:?}"
            );
            c.destinations.destinations[0]
                .names
                .insert("text".to_owned(), "m".to_owned());
            assert_eq!(
                evaluate_direct_path_eligibility(&c),
                DirectPathDecision::Fallback("unsupported_destination"),
                "{kind:?} with custom names"
            );
        }

        let mut c = base.clone();
        c.destinations.destinations[0].failover_to = "backup".to_owned();
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("unsupported_destination")
        );

        let mut c = base.clone();
        c.destinations.destinations.push(DestinationConfig {
            name: "http_out_2".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:19081/logs".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        c.destinations.routes.push(DestinationRouteConfig {
            name: "fo".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["http_out".to_owned(), "http_out_2".to_owned()],
            pool_mode: "failover".to_owned(),
            final_route: true,
            ..Default::default()
        });
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("route_failover_pool")
        );
    }

    #[test]
    fn speed_test_config_is_eligible_and_switch_parses_from_toml() {
        let toml_on = r#"
[hot_export]
enabled = false
[logs]
enabled = false
[pii]
enabled = true
detect_email = true
detect_credit_card = false
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false
[destinations]
enabled = true
[[destinations.destinations]]
name = "http_out"
kind = "webhook"
endpoint = "http://127.0.0.1:19080/logs"
signals = ["logs"]
[[destinations.routes]]
name = "r_logs"
match_signal = "logs"
match_service = "*"
targets = ["http_out"]
final_route = true
"#;
        let cfg_on = HallowConfig::from_toml_str(toml_on).unwrap();
        assert!(cfg_on.logs.direct_path);
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg_on),
            DirectPathDecision::Active
        );

        let toml_off = toml_on.replacen("[logs]\n", "[logs]\ndirect_path = false\n", 1);
        let cfg_off = HallowConfig::from_toml_str(&toml_off).unwrap();
        assert!(!cfg_off.logs.direct_path);
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg_off),
            DirectPathDecision::Fallback("disabled_by_config")
        );
    }

    #[test]
    fn service_matcher_matches_router_semantics() {}

    #[test]
    #[allow(clippy::too_many_lines)]
    fn syslog_direct_vs_standard_byte_identical_across_all_formats_and_hostile_inputs() {
        let invalid_utf8_frame: Vec<u8> = [
            b"<131>1 2026-04-12T10:00:01.123456Z h1 svc-bad 1 - - bad=\xff\xfe\"quote\"\\\x00\x08\x0c\t\r\n"
                .as_slice(),
            b"alice@example.com",
        ]
        .concat();
        let bom_frame: Vec<u8> = [
            b"<165>1 2026-04-12T10:00:02Z h2 bom-svc 42 msg1 [meta a=\"b\\\"c\"] ".as_slice(),
            &[0xEF, 0xBB, 0xBF],
            b"hello bom ssn=123-45-6789",
        ]
        .concat();
        let huge_body = format!(
            "<134>1 2026-04-12T10:00:03Z edge huge 1 - - {} user=bob@test.org",
            "x".repeat(40_000)
        );
        let frames: Vec<&[u8]> = vec![
            b"<134>1 2026-04-12T10:00:00Z edge-01 checkout 42 - - user=alice@example.com ok",
            b"<128>1 2026-04-12T10:00:00.5Z h1 emerg 1 - - emergency",
            b"<129>1 2026-04-12T10:00:00+02:00 h1 alert 1 - - alert sev=1",
            b"<130>1 2026-04-12T10:00:00-05:30 h1 crit 1 - - critical sev=2",
            b"<132>1 2026-04-12T10:00:00Z h1 warn 1 - [sd1 k=\"v\"][sd2 x=\"1\"] warning",
            b"<135>1 2026-04-12T10:00:00Z h1 - 1 - - dash app uses default",
            b"<134>1 2026-04-12T10:00:00Z h1 emptymsg 1 - - ",
            b"<134>May  1 12:00:11 app-01 api[99]: bsd format user=c@d.co",
            b"<134>May 12 12:00:11 app-01 plain: no pid \"quoted\" \\slash",
            b"<134>May 12 12:00:11 app-01 no colon here",
            b"<134>May-12 12:00:11 app-01 odd: separators",
            b"<134>May112 12.00.11 app-01 odd: separators",
            b"<134>2026-04-12 10:00 app-01 not: a BSD time",
            b"<134>2026 04 12T10:0 app-01 not: a BSD time",
            b"<134>May 42 12:00:11 app-01 no: such day",
            &invalid_utf8_frame,
            &bom_frame,
            huge_body.as_bytes(),
            b"\r\n",
        ];

        let pii_cfgs = [
            PiiConfig {
                enabled: false,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: true,
                detect_credit_card: true,
                detect_jwt: true,
                detect_aws_key: true,
                detect_gcp_key: true,
                detect_github_token: true,
                detect_ipv4: true,
                detect_phone: true,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                default_action: PiiAction::DropField,
                detect_email: true,
                ..Default::default()
            },
        ];

        let dest_cfgs = vec![
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: "http://127.0.0.1:19080/logs".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                database: "logs_db".to_owned(),
                table: "logs_shop".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "ch_binary".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                table: "logs_shop".to_owned(),
                format: "Row_Binary".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:8088".to_owned(),
                index: "idx-${severity}".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "wh_gz".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: "http://127.0.0.1:19080/gz".to_owned(),
                compression: "gzip".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "sumo".to_owned(),
                kind: DestinationKind::SumoLogic,
                endpoint: "http://127.0.0.1:19080/receiver/v1/http/code".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "sumo_gz".to_owned(),
                kind: DestinationKind::SumoLogic,
                endpoint: "http://127.0.0.1:19080/receiver/v1/http/code".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "sentinelone".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "https://ingest.us1.sentinelone.net/services/collector/event".to_owned(),
                auth_mode: "bearer".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "dd".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: "http://127.0.0.1:19081".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "es".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: "http://127.0.0.1:9200".to_owned(),
                index: "logs-${service}-${severity}".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "os".to_owned(),
                kind: DestinationKind::Opensearch,
                endpoint: "http://127.0.0.1:9201".to_owned(),
                index: "Os-Logs".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_gz".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                compression: "gzip".to_owned(),
                ..Default::default()
            },
        ];

        let fixed_ts = 1_776_000_000_000_000_000u64;
        for pii_cfg in &pii_cfgs {
            let pii = Arc::new(PiiFirewall::compile(pii_cfg).unwrap());
            for dest_cfg in &dest_cfgs {
                let std_batch = encode_syslog_frames_standard_path(
                    &frames, b"syslog", fixed_ts, &pii, dest_cfg, 777,
                )
                .unwrap();
                let mut dir_batch = encode_syslog_frames_direct_for_dest(
                    &frames, b"syslog", fixed_ts, &pii, dest_cfg, 777,
                )
                .unwrap();
                if dir_batch.content_encoding.is_none() {
                    // A small batch is compressed when it is sent.
                    (dir_batch.body, dir_batch.content_encoding) =
                        compress_outbound(dest_cfg.effective_compression(), dir_batch.body);
                }
                assert_eq!(
                    dir_batch.uri, std_batch.uri,
                    "uri mismatch for {}",
                    dest_cfg.name
                );
                assert_eq!(
                    dir_batch.content_type, std_batch.content_type,
                    "content_type mismatch for {}",
                    dest_cfg.name
                );
                assert_eq!(
                    dir_batch.content_encoding, std_batch.content_encoding,
                    "content_encoding mismatch for {}",
                    dest_cfg.name
                );
                assert_eq!(
                    dir_batch.event_count, std_batch.event_count,
                    "event_count mismatch for {}",
                    dest_cfg.name
                );
                assert_eq!(
                    dir_batch.raw_encoded_bytes, std_batch.raw_encoded_bytes,
                    "raw_encoded_bytes mismatch for {}",
                    dest_cfg.name
                );
                assert_eq!(
                    dir_batch.body, std_batch.body,
                    "body byte mismatch for {} (pii enabled={})",
                    dest_cfg.name, pii_cfg.enabled
                );
            }
        }
    }

    #[test]
    fn direct_routing_plan_routes_service_globs_and_fanout() {
        let mut cfg = minimal_eligible_config();
        cfg.destinations = DestinationsConfig {
            enabled: true,
            destinations: vec![
                DestinationConfig {
                    name: "pay_wh".to_owned(),
                    kind: DestinationKind::Webhook,
                    endpoint: "http://127.0.0.1:19081/pay".to_owned(),
                    signals: vec!["logs".to_owned()],
                    ..Default::default()
                },
                DestinationConfig {
                    name: "all_ch".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: "http://127.0.0.1:8123".to_owned(),
                    signals: vec!["logs".to_owned()],
                    ..Default::default()
                },
            ],
            routes: vec![
                DestinationRouteConfig {
                    name: "pay_only".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "pay*".to_owned(),
                    targets: vec!["pay_wh".to_owned()],
                    pool_mode: "fanout".to_owned(),
                    final_route: true,
                    ..Default::default()
                },
                DestinationRouteConfig {
                    name: "rest".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "*".to_owned(),
                    targets: vec!["all_ch".to_owned()],
                    pool_mode: "fanout".to_owned(),
                    final_route: true,
                    ..Default::default()
                },
            ],
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let state = state_for(&cfg, pii, Arc::clone(&router), None);
            assert!(state.is_active());

            let mut session = DirectBatchSession::new(&state);
            let mut ready = Vec::new();
            session.push_syslog_frame(
                b"<134>1 2026-04-12T10:00:00Z h1 payments-api 1 - - pay1",
                b"syslog",
                &state,
                16,
                &mut ready,
            );
            session.push_syslog_frame(
                b"<134>1 2026-04-12T10:00:01Z h1 checkout 1 - - chk1",
                b"syslog",
                &state,
                16,
                &mut ready,
            );
            let count = session.flush_all(&state, &mut ready);
            assert_eq!([count.received, count.sent], [2, 2]);
            assert_eq!(ready.len(), 2);
            let pay_idx = router.dest_index("pay_wh").unwrap();
            let ch_idx = router.dest_index("all_ch").unwrap();
            assert_eq!(ready[0].dest_idx, pay_idx);
            assert_eq!(ready[0].batch.event_count, 1);
            assert!(
                std::str::from_utf8(&ready[0].batch.body)
                    .unwrap()
                    .contains("pay1")
            );
            assert_eq!(ready[1].dest_idx, ch_idx);
            assert_eq!(ready[1].batch.event_count, 1);
            assert!(
                std::str::from_utf8(&ready[1].batch.body)
                    .unwrap()
                    .contains("chk1")
            );
            router.shutdown().await;
        });
    }

    #[tokio::test]
    async fn a_leader_and_a_machine_keep_their_own_routes() {
        for (destinations, expected) in crate::destinations::next_to_each_other() {
            let cfg = HallowConfig {
                destinations,
                ..minimal_eligible_config()
            };
            let decision = evaluate_direct_path_eligibility(&cfg);
            if !cfg.destinations.destinations.iter().any(|d| d.enabled) {
                assert_ne!(decision, DirectPathDecision::Active);
                continue;
            }
            assert_eq!(decision, DirectPathDecision::Active);
            assert_eq!(cfg.validate().map_err(|e| e.to_string()), Ok(()));
            let router = DestinationRouter::spawn(&cfg.destinations).unwrap();
            let pipelines = PipelineEngine::compile(&cfg.pipelines).unwrap();
            let plan = DirectRoutingPlan::compile(&cfg, &router, &LogTaps::default(), &pipelines);
            let plan = plan.unwrap();
            let mut places = Places::default();
            for (service, expected) in ["payments", "web"].into_iter().zip(expected) {
                if plan.is_per_batch_static {
                    places = plan.static_places.clone();
                } else {
                    plan.find_places(service, 0, &mut places);
                }
                assert_eq!(places.all, places.always);
                let name = |&i: &usize| router.dest_config(i).unwrap().name.as_str();
                let mut names: Vec<&str> = places.all.iter().map(name).collect();
                names.sort_unstable();
                assert_eq!(names, expected, "{service}: {:?}", cfg.destinations.routes);
            }
            router.shutdown().await;
        }
    }

    #[test]
    fn splunk_hec_direct_matches_standard_byte_for_byte_across_all_sinks() {
        let hec_events = concat!(
            r#"{"time":1776000020.25,"source":"auth-svc","sourcetype":"payments-api","event":"user=alice@example.com \"q\"\\"}"#,
            "\n",
            r#"{"time":1776000021,"source":"fallback-src","event":"ssn=123-45-6789 card=4111-1111-1111-1111"}"#,
            "\n",
            r#"{"time":1776000022,"event":{"nested":"ok","email":"bob@corp.io"}}"#,
        );
        let pii = Arc::new(
            PiiFirewall::compile(&PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: true,
                detect_credit_card: true,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            })
            .unwrap(),
        );

        let (std_otlp, _) =
            crate::sources::http_intake::decode_splunk_hec_events(hec_events.as_bytes(), "hec-def")
                .unwrap();

        let dests = [
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: "http://127.0.0.1:19080/logs".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                table: "tbl_shop".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:8088".to_owned(),
                index: "idx-${service}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "dd".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: "http://127.0.0.1:19081".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "es".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: "http://127.0.0.1:9200".to_owned(),
                index: "idx-${service}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "os".to_owned(),
                kind: DestinationKind::Opensearch,
                endpoint: "http://127.0.0.1:9201".to_owned(),
                index: "idx-${severity}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                ..Default::default()
            },
        ];

        for dcfg in &dests {
            let std_batch = encode_standard_path(&std_otlp, &[], 0, &pii, dcfg, 555).unwrap();
            let dir_batch = encode_splunk_hec_direct_for_dest(
                hec_events.as_bytes(),
                "",
                false,
                "hec-def",
                0,
                &pii,
                dcfg,
                555,
            )
            .unwrap();
            assert_eq!(dir_batch.uri, std_batch.uri);
            assert_eq!(dir_batch.content_type, std_batch.content_type);
            assert_eq!(dir_batch.event_count, std_batch.event_count);
            assert_eq!(dir_batch.body, std_batch.body);
        }

        // Malformed JSON object rejects atomically with None (matching decode_splunk_hec_events).
        let bad = br#"{"time":1776000020,"event":"ok"} not-json"#;
        assert!(
            encode_splunk_hec_direct_for_dest(bad, "", false, "hec-def", 1, &pii, &dests[0], 1)
                .is_none()
        );
    }

    #[test]
    fn otlp_logs_direct_matches_standard_byte_for_byte_across_all_sinks() {
        let mut enc = OtlpLogBatchEncoder::new("otlp-test");
        enc.push_record(
            b"payments-api",
            1_776_000_000_123_456_789,
            17,
            b"ERROR",
            b"user=alice@example.com ssn=123-45-6789 \"q\"\\\x08\xff",
            &[(b"hallow_event_id", b"custom-eid-001")],
        );
        enc.push_record(
            b"checkout",
            1_776_000_001_000_000_000,
            9,
            b"",
            b"card=4111-1111-1111-1111 ok",
            &[],
        );
        enc.push_record(b"", 1_776_000_002_000_000_000, 5, b"DEBUG", b"", &[]);
        let (wire, _) = enc.finish().unwrap();

        let pii = Arc::new(
            PiiFirewall::compile(&PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: true,
                detect_credit_card: true,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            })
            .unwrap(),
        );

        let dests = [
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: "http://127.0.0.1:19080/logs".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                table: "tbl_shop".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:8088".to_owned(),
                index: "idx-${severity}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "dd".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: "http://127.0.0.1:19081".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "es".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: "http://127.0.0.1:9200".to_owned(),
                index: "logs-${service}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "os".to_owned(),
                kind: DestinationKind::Opensearch,
                endpoint: "http://127.0.0.1:9201".to_owned(),
                index: "logs-${severity}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                ..Default::default()
            },
        ];

        for dcfg in &dests {
            let std_batch = encode_standard_path(&wire, &[], 0, &pii, dcfg, 321).unwrap();
            let dir_batch = encode_otlp_logs_direct_for_dest(&wire, &pii, dcfg, 321).unwrap();
            assert_eq!(dir_batch.uri, std_batch.uri);
            assert_eq!(dir_batch.content_type, std_batch.content_type);
            assert_eq!(dir_batch.event_count, std_batch.event_count);
            assert_eq!(dir_batch.body, std_batch.body);
        }
    }

    fn replaced(text: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        match text.strip_prefix(from) {
            Some(rest) => [to, rest].concat(),
            None => text.to_vec(),
        }
    }

    /// An OTLP request with every kind of field.
    fn otlp_with_all_fields() -> Bytes {
        fn any(field: u32, value: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            append_len_field(field, value, &mut out);
            out
        }
        fn pair(number: u32, name: &[u8], value: &[u8]) -> Vec<u8> {
            let mut inner = any(1, name);
            append_len_field(2, value, &mut inner);
            any(number, &inner)
        }
        fn number(tag: u8, value: &[u8]) -> Vec<u8> {
            [&[tag], value].concat()
        }
        let text = |text: &str| any(1, text.as_bytes());
        let float = |v: f64| number(4 << 3 | 1, &v.to_le_bytes());
        let list = [
            any(1, &text("bob@example.com \"x\"")),
            any(1, &number(3 << 3, &[7])),
            any(1, &float(f64::NAN)),
        ]
        .concat();
        let map = [
            pair(1, b"to", &text("carl@example.com")),
            pair(1, b"inner", &any(5, &list)),
            pair(1, b"none", b""),
            pair(1, b"line", &text("\t123-45-6789\n123-45-6789")),
        ]
        .concat();
        // Names and numbers inside a map are only text in the end.
        let mut card = vec![3 << 3];
        encode_varint(4_111_111_111_111_111, &mut card);
        let names = any(6, &pair(1, b"ann@example.com", &any(5, &any(1, &card))));
        let resource = [
            pair(1, b"names", &names),
            pair(1, b"host.name", &text("pc-of-dora@example.com")),
            pair(1, b"service.name", &text("shop")),
            pair(1, b"region", &text("ca")),
        ]
        .concat();
        let attributes = [
            pair(6, b"user \"\n\xff", &text("eve@example.com \\ \u{e9}")),
            pair(6, b"code", &number(3 << 3, &[0xF6, 3])),
            pair(6, b"card", &card),
            pair(6, b"ratio", &float(0.1)),
            pair(6, b"ok", &number(2 << 3, &[1])),
            pair(6, b"list", &any(5, &list)),
            pair(6, b"map", &any(6, &map)),
            pair(6, b"own names", &names),
            pair(6, b"raw", &any(7, b"\x00\xab")),
            pair(6, b"raw text", &any(7, b"\x00 123-45-6789")),
            // (what comes first is not a number, although it has the place of one)
            pair(6, b"odd", &[any(2, b"x"), text("123-45-6789")].concat()),
        ]
        .concat();
        let library = [
            any(1, b"lib of yan@example.com"),
            any(2, b"1.0"),
            pair(3, b"owner", &text("zoe@example.com")),
            pair(3, b"names", &names),
        ]
        .concat();
        let mut request = Vec::new();
        // The same name in two places, an id that the log has already, and nothing at all.
        for (resource, attributes, ids) in [
            (&resource[..], attributes.clone(), true),
            (&resource, attributes, false),
            (&resource, pair(6, b"region", &text("eu")), true),
            (&resource, pair(6, b"trace_id", &text("mine")), true),
            (
                &resource,
                pair(6, b"event.id", &text("id of f@example.com")),
                false,
            ),
            (
                &resource,
                pair(6, b"event.id", &number(3 << 3, &[5])),
                false,
            ),
            (&resource, Vec::new(), false),
            (&[], Vec::new(), false),
        ] {
            let mut record = number(1 << 3 | 1, &1_776_000_000_123_000_000u64.to_le_bytes());
            record.extend([2 << 3, 17]);
            if ids {
                append_len_field(3, b"bad for ida@example.com", &mut record);
            }
            append_len_field(5, &text("paid by gus@example.com"), &mut record);
            record.extend_from_slice(&attributes);
            if ids {
                append_len_field(9, &[0xA1; 16], &mut record);
                append_len_field(10, &[0x0B; 8], &mut record);
            }
            let mut logs = any(2, &record);
            if ids {
                logs.splice(..0, any(1, &library));
            }
            append_len_field(1, &[any(1, resource), any(2, &logs)].concat(), &mut request);
        }
        request.into()
    }

    fn own_rules(patterns: &[&str], action: PiiAction) -> Vec<CustomPiiRule> {
        let rule = |&pattern: &&str| CustomPiiRule {
            name: "own".to_owned(),
            pattern: pattern.to_owned(),
            action,
            ..Default::default()
        };
        patterns.iter().map(rule).collect()
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn all_fields_match_the_standard_path() {
        const HEC: &[u8] = br#"{"time":1776000020,"host":"h@example.com","source":"/var/log/a","index":"main","event":"a","fields":{"user":"b@example.com","n":7,"x":{"y":[1,"c@example.com"]}}}
            {"time":1776000021,"fields":{"hallow_event_id":"id-1"},"event":{"k":"d@example.com"}}
            {"time":1776000022,"sourcetype":"st","event":"","fields":{}}"#;
        const RAW: &[u8] = b"one a@example.com\r\n\ntwo";
        const RAW_QUERY: &str = "host=h@example.com&index=main&sourcetype=st&source=";
        let frames: [&[u8]; 6] = [
            b"<165>1 2026-04-12T10:00:00Z h@example.com app 77 ID1 [ex@1 user=\"b@example.com\" q=\"\\\"\"][event id=\"e-1\"] hi",
            b"<165>1 2026-04-12T10:00:00Z h app 77 ID1 - c@example.com",
            b"<13>1 2026-04-12T10:00:00Z - - - - - -",
            b"<34>Oct 11 22:14:15 h2 su[230]: failed for d@example.com",
            b"<34>Oct 11 22:14:15 h2 no tag",
            b"plain e@example.com",
        ];
        // (each header comes again, and once more with another priority)
        let again: Vec<_> = frames
            .iter()
            .map(|frame| replaced(frame, b"<165>", b"<14>"))
            .collect();
        let again = again.iter().map(Vec::as_slice);
        let frames: Vec<&[u8]> = frames.iter().chain(&frames).copied().chain(again).collect();
        let masking = |default_action| PiiConfig {
            enabled: true,
            default_action,
            ..Default::default()
        };
        let keep_host = PiiConfig {
            skip_fields: vec!["host".to_owned()],
            ..masking(PiiAction::Mask)
        };
        let custom = |patterns: &[&str], action| PiiConfig {
            custom_rules: own_rules(patterns, action),
            ..masking(PiiAction::Mask)
        };
        let otlp = otlp_with_all_fields();
        let fixed_ts = 1_776_000_000_000_000_000;
        for pii_cfg in [
            PiiConfig {
                enabled: false,
                ..Default::default()
            },
            keep_host,
            custom(&["[a-z]+@", "1"], PiiAction::Mask),
            custom(&["(?i)i[nd]"], PiiAction::Sha256Hash),
            custom(&["2026|h2|\\\"", "7"], PiiAction::DropField),
            masking(PiiAction::Mask),
            masking(PiiAction::Sha256Hash),
            masking(PiiAction::DropField),
        ] {
            let pii = Arc::new(PiiFirewall::compile(&pii_cfg).unwrap());
            for (kind, format, fields) in [
                (DestinationKind::Webhook, "", None),
                (DestinationKind::Webhook, "", Some("my \"fields\"")),
                (DestinationKind::Webhook, "", Some("")),
                (DestinationKind::SplunkHec, "", None),
                (DestinationKind::SplunkHec, "", Some("")),
                (DestinationKind::Clickhouse, "", None),
                (DestinationKind::Clickhouse, "", Some("fields")),
                (DestinationKind::Clickhouse, "row_binary", None),
                (DestinationKind::Clickhouse, "row_binary", Some("fields")),
                (DestinationKind::OtlpHttp, "", None),
                (DestinationKind::DatadogLogs, "", None),
                (DestinationKind::DatadogLogs, "", Some(".")),
                (DestinationKind::DatadogLogs, "", Some("attributes")),
                (DestinationKind::DatadogLogs, "", Some("")),
                (DestinationKind::ElasticBulk, "", None),
                (DestinationKind::ElasticBulk, "", Some("custom")),
                (DestinationKind::ElasticBulk, "", Some(".")),
                (DestinationKind::ElasticBulk, "", Some("")),
                (DestinationKind::Opensearch, "", None),
                (DestinationKind::Opensearch, "", Some(".")),
                (DestinationKind::Opensearch, "", Some("")),
                (DestinationKind::Loki, "", None),
                (DestinationKind::Loki, "", Some("structured_metadata")),
                (DestinationKind::Loki, "json", None),
                (DestinationKind::Loki, "json", Some("structured_metadata")),
            ] {
                let dest = DestinationConfig {
                    name: "out".to_owned(),
                    kind,
                    endpoint: "http://127.0.0.1:1".to_owned(),
                    format: format.to_owned(),
                    attributes_field: fields.map(str::to_owned),
                    ..Default::default()
                };
                let what = format!("{kind:?} {format} {fields:?} {:?}", pii_cfg.default_action);
                let check = |direct: Option<EncodedHttpBatch>,
                             standard: Option<EncodedHttpBatch>| {
                    let (direct, standard) = (direct.unwrap(), standard.unwrap());
                    let text = |batch: &EncodedHttpBatch| {
                        String::from_utf8_lossy(&batch.body).into_owned()
                    };
                    assert_eq!(direct.uri, standard.uri, "{what}");
                    let sent = if kind == DestinationKind::OtlpHttp {
                        assert_same_otlp_logs(&direct.body, &standard.body, &what)
                    } else {
                        assert_eq!(text(&direct), text(&standard), "{what}");
                        assert_eq!(direct.body, standard.body, "{what}");
                        text(&direct)
                    };
                    let sent = sent.replace("h@example.com", "");
                    assert_eq!(sent.contains("@example.com"), !pii_cfg.enabled, "{what}");
                    if pii_cfg.enabled {
                        // (as text and as hex digits)
                        assert!(!sent.contains("123-45-6789"), "{what}");
                        assert!(!sent.contains("4111111111111111"), "{what}");
                        assert!(!sent.contains("3132332d34352d36373839"), "{what}");
                    }
                };

                let direct = encode_otlp_logs_direct_for_dest(&otlp, &pii, &dest, 5);
                if kind == DestinationKind::OtlpHttp && !pii_cfg.enabled {
                    // The records stay as they came, also with fields that do not exist yet.
                    let records = |batch: &[u8]| {
                        let mut records = Vec::new();
                        scan_export_logs_request(batch, |log| {
                            records.push(log.raw_log_record.to_vec());
                        })
                        .unwrap();
                        records.sort_unstable();
                        records
                    };
                    assert_eq!(records(&direct.as_ref().unwrap().body), records(&otlp));
                }
                check(direct, encode_standard_path(&otlp, &[], 0, &pii, &dest, 5));
                check(
                    encode_syslog_frames_direct_for_dest(&frames, b"s", fixed_ts, &pii, &dest, 5),
                    encode_syslog_frames_standard_path(&frames, b"s", fixed_ts, &pii, &dest, 5),
                );
                let events = decode_splunk_hec_events(HEC, "s").unwrap().0;
                check(
                    encode_splunk_hec_direct_for_dest(HEC, "", false, "s", 0, &pii, &dest, 5),
                    encode_standard_path(&events, &[], 0, &pii, &dest, 5),
                );
                let (lines, count) = decode_splunk_hec_raw(RAW, RAW_QUERY, "s").unwrap();
                check(
                    encode_splunk_hec_direct_for_dest(
                        RAW, RAW_QUERY, true, "s", fixed_ts, &pii, &dest, 5,
                    ),
                    encode_standard_path(&lines, &vec![false; count], fixed_ts, &pii, &dest, 5),
                );
            }
        }
    }

    #[tokio::test]
    async fn what_goes_past_the_pipelines_counts_for_the_limit_of_unwind() {
        let mut cfg = minimal_eligible_config();
        cfg.pipelines = toml::from_str(
            r#"enabled = true
            routes = [{ name = "r", filter = "true", pipeline = "p" }]
            pipelines = [{ name = "p", steps = [{ type = "unwind", field = "body", target = "n", max_items = 1024 }] }]"#,
        )
        .unwrap();
        let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, pii, router, None);
        let large = "x".repeat(1024 * 1024);
        let ones = "1,".repeat(1000);
        for (host, last) in [(large.as_str(), "1"), ("h", large.as_str())] {
            let body = format!(r#"{{"host":"{host}","event":[{ones}"{last}"]}}"#);
            let mut request = RequestLogs {
                body: body.into(),
                format: RequestFormat::HecEvents {
                    service: "s".to_owned(),
                },
                done: 0,
                broken: false,
            };
            let mut session = DirectBatchSession::new(&state);
            let mut ready = Vec::new();
            request
                .encode_part(&state, &mut session, &mut ready)
                .unwrap();
            let sent = session.flush_all(&state, &mut ready).sent;
            assert!((20..70).contains(&sent), "{sent}");
        }
    }

    #[test]
    fn otlp_batches_have_each_group_of_logs_once() {
        let mut cfg = minimal_eligible_config()
            .destinations
            .destinations
            .remove(0);
        cfg.kind = DestinationKind::OtlpHttp;
        let target = DirectDestTarget::from_config(0, &cfg).unwrap();
        let mut buffer = DirectDestBuffer::new(4096, None);
        for (scope, name) in [
            (FILES_SCOPE, "files"),
            (SYSLOG_SCOPE, "syslog"),
            (HEC_SCOPE, "splunk_hec"),
        ] {
            let mut encoded = Vec::new();
            append_len_field(1, format!("hallow.source.{name}").as_bytes(), &mut encoded);
            assert_eq!(scope, encoded);
        }
        let mut resources = [Vec::new(), Vec::new()];
        append_attribute(RESOURCE_ATTRIBUTES, b"region", b"ca", &mut resources[1]);
        let mut seed = 7u32;
        for services in [1, 3, 40, 64, 5] {
            let mut pushed = HashMap::<_, Vec<_>>::new();
            for i in 0..2000 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let of = seed >> 16;
                let service = format!("svc-{}", of % services / 2);
                let resource = &resources[(of % services % 2) as usize];
                let body = format!("log {i}{}", "x".repeat(i % 300));
                let fields = LogFields {
                    resource,
                    scope: SYSLOG_SCOPE,
                    ..Default::default()
                };
                buffer.append_encoded(
                    &target,
                    7,
                    9,
                    b"INFO",
                    service.as_bytes(),
                    LogText::unmarked(body.as_bytes()),
                    &fields,
                    Masking::default(),
                );
                let place = (service, !resource.is_empty());
                pushed.entry(place).or_default().push(body);
            }
            let batch = buffer.finish(&target).unwrap().batch.body;
            let (mut sent, mut order) = (HashMap::<_, Vec<_>>::new(), Vec::new());
            scan_export_logs_request(&batch, |log| {
                let text = |part: &[u8]| String::from_utf8(part.to_vec()).unwrap();
                let mut has_region = false;
                for_each_attribute(log.raw_resource, RESOURCE_ATTRIBUTES, |name, _| {
                    has_region |= name == b"region";
                });
                assert_eq!(log.raw_scope, SYSLOG_SCOPE);
                let place = (text(log.service_name), has_region);
                if order.last() != Some(&place) {
                    order.push(place.clone());
                }
                sent.entry(place).or_default().push(text(log.body));
            })
            .unwrap();
            assert_eq!(sent, pushed);
            assert_eq!(order.len(), pushed.len());
        }
    }

    #[tokio::test]
    async fn a_long_resource_does_not_make_otlp_batches_long() {
        const LONG: usize = 200_000;
        let mut cfg = minimal_eligible_config();
        cfg.pii.enabled = true;
        cfg.logs.enabled = false;
        cfg.destinations.destinations[0].kind = DestinationKind::OtlpHttp;
        let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, pii, router, None);
        let resource = |letter: u8| {
            let mut resource = Vec::new();
            append_attribute(
                RESOURCE_ATTRIBUTES,
                b"a",
                &vec![letter; LONG],
                &mut resource,
            );
            resource
        };
        let read = |batch: &[u8]| {
            let mut logs = Vec::new();
            scan_export_logs_request(batch, |log| {
                let letter = log.raw_resource.last().copied();
                logs.push((letter, log.raw_scope.to_vec(), log.body.to_vec()));
            })
            .unwrap();
            logs
        };

        // Many scopes of one resource, and two resources in turn.
        let mut request = Vec::new();
        for (letter, scopes) in [(b'x', 2000), (b'y', 3), (b'x', 3), (b'y', 3)] {
            let mut of = Vec::new();
            append_len_field(1, &resource(letter), &mut of);
            for scope in 0..scopes {
                let (mut name, mut logs) = (Vec::new(), Vec::new());
                append_len_field(1, format!("scope {scope}").as_bytes(), &mut name);
                append_len_field(1, &name, &mut logs);
                for log in 0..3 {
                    let (mut body, mut record) = (Vec::new(), Vec::new());
                    append_len_field(1, format!("log {log}").as_bytes(), &mut body);
                    append_len_field(5, &body, &mut record);
                    append_len_field(2, &record, &mut logs);
                }
                append_len_field(2, &logs, &mut of);
            }
            append_len_field(1, &of, &mut request);
        }
        let mut logs = RequestLogs {
            body: request.clone().into(),
            format: RequestFormat::Otlp,
            done: 0,
            broken: false,
        };
        let mut session = DirectBatchSession::new(&state);
        let mut ready = Vec::new();
        while !logs
            .encode_part(&state, &mut session, &mut ready)
            .unwrap()
            .1
        {}
        let sizes = ready.iter().map(|item| item.batch.body.len());
        assert!(sizes.sum::<usize>() < request.len() * 11 / 10);
        let mut sent: Vec<_> = ready
            .drain(..)
            .flat_map(|item| read(&item.batch.body))
            .collect();
        let mut pushed = read(&request);
        sent.sort_unstable();
        pushed.sort_unstable();
        assert_eq!(sent, pushed);

        // Pipelines can give each log its own service. Here the resource also changes in its place.
        let mut long = resource(b'x');
        let services: Vec<_> = (0..100).map(|at| format!("svc-{}", at / 2)).collect();
        for (at, service) in services.iter().enumerate() {
            *long.last_mut().unwrap() = b'a' + u8::from(at % 2 == 1);
            let rec = DirectLogRecord {
                timestamp_ns: 1,
                severity_number: 9,
                severity_text: b"INFO",
                service_name: service.as_bytes(),
                body: b"text",
            };
            let fields = LogFields {
                resource: &long,
                ..Default::default()
            };
            session.push_record(&rec, &fields, &state, &mut ready);
        }
        session.flush_all(&state, &mut ready);
        let max = state.plan.as_ref().unwrap().target(0).unwrap().max_bytes;
        let mut letters = Vec::new();
        for item in &ready {
            assert!(item.batch.body.len() < max + 2 * LONG + 10_000);
            letters.extend(read(&item.batch.body).into_iter().map(|log| log.0));
        }
        letters.sort_unstable();
        assert_eq!(letters, [[Some(b'a'); 50], [Some(b'b'); 50]].concat());
    }

    /// Both batches have the same logs with the same resources and scopes, and those of one resource
    /// are in the same order. That of attributes may differ, and the standard path makes every
    /// attribute a text when it masks. Returns all as text.
    fn assert_same_otlp_logs(direct: &[u8], standard: &[u8], what: &str) -> String {
        let logs = |batch: &[u8]| {
            let mut logs = Vec::new();
            scan_export_logs_request(batch, |log| {
                let mut fields = Vec::new();
                for (part, number) in [
                    (log.raw_resource, RESOURCE_ATTRIBUTES),
                    (log.raw_attributes, RECORD_ATTRIBUTES),
                ] {
                    for_each_attribute(part, number, |name, value| {
                        let text = |part| String::from_utf8_lossy(part).into_owned();
                        fields.push((number, text(name), text(&value_text(value))));
                    });
                }
                fields.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
                let texts = [
                    log.severity_text,
                    log.service_name,
                    log.body,
                    log.trace_id,
                    log.span_id,
                    log.raw_scope,
                ];
                let texts = texts.map(|text| String::from_utf8_lossy(text).into_owned());
                let times = (log.time_unix_nano, log.observed_time_unix_nano);
                let of = (log.raw_resource.to_vec(), log.raw_scope.to_vec());
                logs.push((of, (times, log.severity_number, texts, fields)));
            })
            .unwrap();
            logs.sort_by(|a, b| a.0.cmp(&b.0));
            logs
        };
        let (direct, standard) = (logs(direct), logs(standard));
        for ((_, direct), (_, standard)) in direct.iter().zip(&standard) {
            assert_eq!(direct, standard, "{what}");
        }
        assert_eq!(direct.len(), standard.len(), "{what}");
        format!("{direct:?}")
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pipelines_give_the_same_logs_as_on_the_standard_path() {
        const ROUTES: [&str; 6] = [
            "",
            r#"{ name = "r", filter = "true", pipeline = "p" }"#,
            r#"{ name = "r", filter = "false", pipeline = "p" }"#,
            r#"{ name = "r", filter = "severity >= 17", pipeline = "p" }"#,
            r#"{ name = "r", filter = "severity >= 17", pipeline = "p", final_route = false }, { name = "m", filter = "timestamp_ns > 3", pipeline = "mask" }"#,
            r#"{ name = "m", filter = 'body contains "a"', pipeline = "mask", final_route = false }, { name = "r", filter = "severity < 17", pipeline = "p" }"#,
        ];
        const STEPS: [&str; 23] = [
            r#"{ type = "filter", expr = 'body contains "example"' }, { type = "redact_pii" }, { type = "set", field = "team", value = "a" }"#,
            r#"{ type = "redact_pii" }, { type = "eval", field = "words", expr = "lower(body)" }"#,
            r#"{ type = "redact_pii" }, { type = "eval", field = "to", expr = "message.to" }"#,
            r#"{ type = "copy_field", from = "body", to = "copy" }, { type = "redact_pii" }"#,
            r#"{ type = "parse_json" }, { type = "eval", field = "where", expr = "upper(host)" }, { type = "redact_pii" }"#,
            r#"{ type = "regex_extract", pattern = "([a-z]+)@([a-z.]+)", fields = ["user", "host"] }, { type = "redact_pii" }"#,
            r#"{ type = "redact_pii" }, { type = "truncate", field = "body", max_bytes = 9 }"#,
            r#"{ type = "sample", rate = 2, key_field = "host" }, { type = "parse_kv" }, { type = "redact_pii" }"#,
            r#"{ type = "redact_pii" }, { type = "eval", field = "is_err", expr = "severity >= 17" }"#,
            r#"{ type = "eval", field = "late", expr = "timestamp_ns > 1776000020500000000" }"#,
            r#"{ type = "filter", expr = 'body contains "example"', drop_on_false = true }, { type = "redact_pii" }"#,
            r#"{ type = "parse_json" }, { type = "redact_pii" }, { type = "serialize_json" }"#,
            r#"{ type = "parse_json" }, { type = "unwind", field = "items", target = "item" }, { type = "redact_pii" }"#,
            r#"{ type = "parse_json" }, { type = "unwind", field = "items", target = "body" }, { type = "filter", expr = 'body contains "three"', drop_on_false = true }"#,
            r#"{ type = "set", field = "service", value = "x@example.com" }, { type = "set", field = "body", value = "é \"new\" \\ text" }"#,
            r#"{ type = "set", field = "host.name", value = "h1" }, { type = "set", field = "trace_id", value = "t" }, { type = "set", field = "event.id", value = "e" }"#,
            r#"{ type = "rename", from = "host", to = "node" }, { type = "drop_fields", fields = ["app_name", "n"] }, { type = "redact_pii" }"#,
            r#"{ type = "keep_fields", fields = ["host", "k8s.pod"] }, { type = "redact_pii" }"#,
            r#"{ type = "sample", rate = 2 }, { type = "redact_pii" }"#,
            r#"{ type = "auto_timestamp" }, { type = "parse_kv" }"#,
            r#"{ type = "copy_field", from = "body", to = "copy" }, { type = "truncate", field = "copy", max_bytes = 5 }"#,
            r#"{ type = "drop_event" }"#,
            r#"{ type = "normalize_schema", schema = "ocsf" }, { type = "redact_pii" }"#,
        ];
        const HEC: &[u8] = br#"{"time":1776000020,"host":"h@example.com","source":"/var/log/a","event":"a","fields":{"user":"b@example.com","n":7,"x":{"y":[1,"c@example.com"]}}}
            {"time":1776000021,"fields":{"hallow_event_id":"id-1"},"event":{"k":"d@example.com","n":1.5,"yes":true,"no":null}}
            {"time":1776000022,"event":{"items":[{"id":1,"to":"d@example.com"},{"id":2},"three"],"host":"inside"}}
            {"time":1776000023,"sourcetype":"st","event":"2026-04-12T11:00:00Z a=1 b=\"two e@example.com\"","fields":{}}"#;
        const LINES: [&[u8]; 9] = [
            b"<165>1 2026-04-12T10:00:00Z h@example.com app 77 ID1 [ex@1 user=\"b@example.com\" q=\"\\\"\"][event id=\"e-1\"] hi",
            b"<163>1 2026-04-12T10:00:00Z h app 77 ID1 - {\"to\":\"c@example.com\",\"proc_id\":null,\"host\":\"in@example.com\",\"items\":[1,2]}",
            b"<163>1 2026-04-12T10:00:00Z h app 77 ID1 - {\"to\":\"c@example.com\",\"items\":[1,2]}",
            b"<13>1 2026-04-12T10:00:00Z - - - - - -",
            b"<34>1 2026-04-12T10:00:00Z h2 su 1 - - failed \"for\" d@example.com \xff\xfe",
            b"<34>1 2026-04-12T10:00:01Z h2 su 1 - - a=1 b=2 ts=2026-04-12T11:00:00Z",
            b"<14>1 2026-04-12T10:00:00Z h app 77 ID1 - 4111 1111 1111 1111",
            b"<14>1 2026-04-12T10:00:00Z h nginx 77 - - 10.0.0.1 - c@example.com [12/Apr/2026:10:00:00 +0000] \"GET /in?to=d@example.com HTTP/1.1\" 500 65 \"-\" \"curl/8.9\"",
            b"<14>1 2026-04-12T10:00:00Z h app 77 - - 2026-04-12 10:00:00.123 UTC [65] LOG:  duration: 1.5 ms  statement: SELECT 'c@example.com'",
        ];
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        let otlp = otlp_with_all_fields();
        let no_marks = |line| LogText::unmarked(line);
        let file_fields: [(&[u8], &[u8]); 3] = [
            (b"log.file.path", b"/var/log/a@example.com.log"),
            (b"k8s.pod", b"p"),
            (b"empty", b""),
        ];
        let engines = [false, true].map(|replace_body| {
            let mut cfg = HallowConfig::default();
            cfg.log_types.enabled = true;
            cfg.log_types.allow = ["nginx", "postgresql"].map(str::to_owned).to_vec();
            cfg.log_types.replace_body = replace_body;
            let engine = PipelineEngine::for_config(&cfg, None).unwrap();
            (cfg.log_types, engine)
        });
        let (mut sent_by_all, mut held_back_by_all, mut typed) = (0, 0, 0);
        for steps in STEPS {
            for (route, routes) in ROUTES.into_iter().enumerate() {
                if routes.is_empty() && steps != STEPS[0] {
                    continue;
                }
                let pipelines = format!(
                    "enabled = true
                    routes = [{routes}]
                    pipelines = [
                        {{ name = \"p\", steps = [{steps}] }},
                        {{ name = \"mask\", steps = [{{ type = \"redact_pii\" }}] }}
                    ]"
                );
                let pipelines: PipelinesConfig = toml::from_str(&pipelines).unwrap();
                let outputs = [
                    (DestinationKind::Webhook, "", None, true, false),
                    (DestinationKind::Webhook, "", Some("own rules"), true, false),
                    (DestinationKind::OtlpHttp, "", Some("own rules"), true, true),
                    (DestinationKind::Webhook, "", None, false, false),
                    (DestinationKind::Webhook, "", Some(""), true, false),
                    (DestinationKind::Webhook, "", Some(""), true, true),
                    (DestinationKind::Webhook, "", Some(""), false, true),
                    (DestinationKind::SplunkHec, "", None, true, false),
                    (DestinationKind::SplunkHec, "", None, true, true),
                    (DestinationKind::Clickhouse, "", Some("f"), true, false),
                    (
                        DestinationKind::Clickhouse,
                        "row_binary",
                        Some("f"),
                        true,
                        false,
                    ),
                    (DestinationKind::OtlpHttp, "", None, true, false),
                    (DestinationKind::OtlpHttp, "", None, true, true),
                ];
                for (output, (kind, format, fields, masks, only_new)) in
                    outputs.into_iter().enumerate()
                {
                    let is_otlp = kind == DestinationKind::OtlpHttp;
                    let dest = DestinationConfig {
                        name: "out".to_owned(),
                        kind,
                        enabled: true,
                        endpoint: "http://127.0.0.1:1".to_owned(),
                        format: format.to_owned(),
                        attributes_field: fields.map(str::to_owned),
                        ..Default::default()
                    };
                    let mut cfg = minimal_eligible_config();
                    cfg.pii.enabled = masks;
                    if fields == Some("own rules") {
                        cfg.pii.custom_rules =
                            own_rules(&["[a-z]+ 1|65", "(?i)i[nd]"], PiiAction::Mask);
                        let drops = own_rules(&["su|two"], PiiAction::DropField);
                        cfg.pii.custom_rules.extend(drops);
                    }
                    cfg.pipelines = pipelines.clone();
                    let has_types = routes.is_empty() || (route + output) % 2 == 1;
                    let (settings, engine) = &engines[usize::from(output % 3 == 1)];
                    let before = has_types.then_some(engine);
                    if has_types {
                        cfg.log_types = settings.clone();
                    }
                    let rules = HallowConfig {
                        pipelines: cfg.pipelines.clone(),
                        log_types: cfg.log_types.clone(),
                        ..Default::default()
                    };
                    cfg.destinations.destinations = vec![dest.clone()];
                    if only_new {
                        cfg.destinations.routes = vec![DestinationRouteConfig {
                            targets: vec!["out".to_owned()],
                            only_new,
                            ..Default::default()
                        }];
                    }
                    let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
                    let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                    let state = state_for(&cfg, Arc::clone(&pii), router, before);
                    assert!(state.is_active());
                    let mut session = DirectBatchSession::new(&state);
                    let patterns = patterns_for(&cfg);
                    let mut news = only_new
                        .then(|| Session::new(&patterns, cfg.logs.always_send_severity, false));
                    let what = format!(
                        "{steps} for {routes}: {kind:?} {format} {fields:?} {masks} {only_new} {has_types}"
                    );
                    let encode = |logs: &Bytes| {
                        let signal = DestSignal::Logs;
                        encode_http_destination_batch_with_uid(&dest, signal, logs, 5).unwrap()
                    };
                    let text = |batch: &EncodedHttpBatch| {
                        String::from_utf8_lossy(&batch.body).into_owned()
                    };
                    let mut check_once = |standard: Bytes, push: &dyn Fn(&mut _, &mut _)| {
                        let mut ready = Vec::new();
                        for buffer in &mut session.buffers {
                            buffer.batch_uid = 5;
                        }
                        push(&mut session, &mut ready);
                        let counts = session.flush_all(&state, &mut ready);
                        let [logs, repeats] =
                            run_log_worker(&standard, &pii, &rules, before, &mut news);
                        let [count, held_back] = [&logs, &repeats].map(|logs| {
                            let mut count = 0;
                            scan_export_logs_request(logs, |_| count += 1).unwrap();
                            count
                        });
                        assert_eq!(counts.sent, count + held_back, "{what}");
                        assert_eq!(counts.held_back, held_back, "{what}");
                        assert_eq!(ready.len(), usize::from(count > 0), "{what}");
                        sent_by_all += count;
                        held_back_by_all += held_back;
                        let Some(direct) = ready.pop().map(|item| item.batch) else {
                            return;
                        };
                        let standard = encode(&logs);
                        let bodies = [&direct, &standard].map(|batch| {
                            if masks {
                                without_pattern_ids(&batch.body)
                            } else {
                                batch.body.to_vec()
                            }
                        });
                        if is_otlp {
                            assert_same_otlp_logs(&bodies[0], &bodies[1], &what);
                        } else {
                            let texts = bodies.each_ref().map(|body| String::from_utf8_lossy(body));
                            assert_eq!(texts[0], texts[1], "{what}");
                            assert_eq!(bodies[0], bodies[1], "{what}");
                        }
                        typed += usize::from(text(&direct).contains("hallow.log_type"));
                        // (the name of a service is never masked)
                        if masks && !steps.contains(r#"field = "service""#) {
                            assert!(!text(&direct).contains("@example.com"), "{what}");
                        }
                    };
                    // (the tenth log of a pattern says how many there were)
                    let mut check = |standard: Bytes, push: &dyn Fn(&mut _, &mut _)| {
                        for _ in 0..if only_new { 10 } else { 1 } {
                            check_once(standard.clone(), push);
                        }
                    };

                    // (OTLP texts are made valid UTF-8 only on the direct path, and there texts can be
                    // that before they are compared)
                    let lines = LINES.map(|line| match line {
                        line if (is_otlp || only_new) && std::str::from_utf8(line).is_err() => b"",
                        line => line,
                    });
                    let mut files = OtlpLogBatchEncoder::new("hallow.source.files");
                    for (time, body) in (1..).zip(lines) {
                        files.push_record(b"svc", time, 9, b"INFO", body, &file_fields);
                    }
                    check(
                        files.finish().unwrap().0,
                        &|session: &mut DirectBatchSession, ready| {
                            let mut attributes = Vec::new();
                            for (name, value) in file_fields {
                                append_attribute(RECORD_ATTRIBUTES, name, value, &mut attributes);
                            }
                            for (time, body) in (1..).zip(lines) {
                                let body = no_marks(body);
                                session.push_file_log(
                                    time,
                                    b"svc",
                                    body,
                                    &attributes,
                                    &state,
                                    ready,
                                );
                            }
                        },
                    );
                    let mut syslog = OtlpLogBatchEncoder::new("hallow.source.syslog");
                    let mut tape = EventTape::default();
                    for line in lines.iter().filter(|line| !line.is_empty()) {
                        encode_syslog_frame(line, b"s", &mut tape, &mut syslog);
                    }
                    check(
                        syslog.finish().unwrap().0,
                        &|session: &mut DirectBatchSession, ready| {
                            for line in lines {
                                session.push_syslog_frame(line, b"s", &state, usize::MAX, ready);
                            }
                        },
                    );
                    let events = decode_splunk_hec_events(HEC, "s").unwrap().0;
                    for (logs, body) in [
                        (otlp.clone(), otlp.clone()),
                        (events, Bytes::from_static(HEC)),
                    ] {
                        check(logs, &|session: &mut DirectBatchSession, ready| {
                            let format = if body == HEC {
                                RequestFormat::HecEvents {
                                    service: "s".to_owned(),
                                }
                            } else {
                                RequestFormat::Otlp
                            };
                            let mut request = RequestLogs {
                                body: body.clone(),
                                format,
                                done: 0,
                                broken: false,
                            };
                            assert!(request.encode_part(&state, session, ready).unwrap().1);
                        });
                    }
                }
            }
        }
        assert!(sent_by_all > 1000 && held_back_by_all > 1000 && typed > 100);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn only_new_always_send_works_on_direct_path_and_with_log_types() {
        async fn run_direct(cfg: &HallowConfig, records: &[(&[u8], &[u8])]) -> (LogCounts, usize) {
            let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state = state_for(cfg, pii, Arc::clone(&router), None);
            assert!(state.is_active());
            let mut sess = DirectBatchSession::new(&state);
            let mut ready = Vec::new();
            let fields = LogFields::default();
            for (idx, &(svc, body)) in records.iter().enumerate() {
                let rec = DirectLogRecord {
                    timestamp_ns: 1_767_225_600_000_000_000 + idx as u64,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: svc,
                    body,
                };
                sess.push_record(&rec, &fields, &state, &mut ready);
            }
            let counts = sess.flush_all(&state, &mut ready);
            let emitted: usize = ready.iter().map(|b| b.batch.event_count).sum();
            router.shutdown().await;
            (counts, emitted)
        }

        let base_cfg = |log_types: bool, always_send: Vec<String>| {
            let mut cfg = minimal_eligible_config();
            cfg.destinations.routes = vec![DestinationRouteConfig {
                targets: vec!["http_out".to_owned()],
                only_new: true,
                ..Default::default()
            }];
            cfg.logs.always_send = always_send;
            if log_types {
                cfg.log_types.enabled = true;
                cfg.log_types.allow = vec!["nginx".to_owned()];
            }
            cfg
        };

        // 1. Eligibility: cheap filters stay on direct path, computed filters fall back.
        let cheap = base_cfg(false, vec![r#"service == "payments""#.to_owned()]);
        assert_eq!(
            evaluate_direct_path_eligibility(&cheap),
            DirectPathDecision::Active
        );
        let computed = base_cfg(false, vec![r#"lower(service) == "payments""#.to_owned()]);
        assert_eq!(
            evaluate_direct_path_eligibility(&computed),
            DirectPathDecision::Fallback("always_send_filter")
        );
        let mut no_only_new = computed;
        no_only_new.destinations.routes.clear();
        assert_eq!(
            evaluate_direct_path_eligibility(&no_only_new),
            DirectPathDecision::Active
        );

        // 2. Direct path without log types: held back without always_send, sent with it.
        let mut plain = Vec::new();
        for _ in 0..5 {
            plain.push((b"payments".as_slice(), b"charged order 1".as_slice()));
            plain.push((b"other".as_slice(), b"charged order 1".as_slice()));
        }
        let (c_off, e_off) = run_direct(&base_cfg(false, Vec::new()), &plain).await;
        assert_eq!((c_off.sent, c_off.held_back, e_off), (10, 8, 2));

        let (c_on, e_on) = run_direct(
            &base_cfg(false, vec![r#"service == "payments""#.to_owned()]),
            &plain,
        )
        .await;
        assert_eq!((c_on.sent, c_on.held_back, e_on), (10, 4, 6));

        // 3. Direct path WITH log types on: held back without always_send, sent with it
        //    (matching both an extracted log_types field and a plain service filter).
        let nginx_line = br#"10.0.0.1 - - [12/Apr/2026:10:00:00 +0000] "GET /ok HTTP/1.1" 200 65 "-" "curl/8.9""#;
        let mut typed = Vec::new();
        for _ in 0..5 {
            typed.push((b"nginx".as_slice(), nginx_line.as_slice()));
            typed.push((b"payments".as_slice(), b"charged order 1".as_slice()));
            typed.push((b"other".as_slice(), b"charged order 1".as_slice()));
        }
        let (typed_off, out_off) = run_direct(&base_cfg(true, Vec::new()), &typed).await;
        assert_eq!((typed_off.sent, typed_off.held_back, out_off), (15, 12, 3));

        let (typed_on, out_on) = run_direct(
            &base_cfg(
                true,
                vec![
                    r#"http.status_code == 200 && hallow.log_type == "nginx""#.to_owned(),
                    r#"service == "payments""#.to_owned(),
                ],
            ),
            &typed,
        )
        .await;
        assert_eq!((typed_on.sent, typed_on.held_back, out_on), (15, 4, 11));
    }

    /// The standard path compares logs after all of their fields are masked, so there the patterns
    /// have other ids.
    fn without_pattern_ids(logs: &[u8]) -> Vec<u8> {
        let mut out = logs.to_vec();
        for at in memchr::memmem::find_iter(logs, b"hallow.pattern") {
            let is_id = |id: &[u8]| id.iter().all(u8::is_ascii_hexdigit);
            let id = logs[at..].windows(16).position(is_id).unwrap();
            out[at + id..][..16].fill(b'0');
        }
        out
    }

    #[test]
    fn numbers_and_header_words_match_the_simple_way() {
        let mut out = Vec::new();
        for shift in 0..64 {
            for v in [1u64 << shift, (1 << shift) - 1, u64::MAX >> shift] {
                out.clear();
                push_u64_ascii(&mut out, v);
                assert_eq!(out, v.to_string().as_bytes());
            }
        }
        let text = b"a b\tc\nd  e!\"\x20\xa0\x00 \x1f\x21 \x89\x8a \x0b\x0a";
        for len in 0..text.len() {
            let name = &text[..len];
            assert!(same_name(name, &text.to_vec()[..len]));
            assert!(!same_name(name, &text[..=len]));
            for at in 0..len {
                let mut other = name.to_vec();
                other[at] ^= 1;
                assert!(!same_name(name, &other), "{len} {at}");
            }
        }
        for len in 0..100 {
            let src: Vec<u8> = text.iter().copied().cycle().take(len).collect();
            let mask = separator_mask(&src);
            for bit in 0..64 {
                let is_sep = src.get(bit).is_some_and(|b| b" \t\n".contains(b));
                assert_eq!(mask >> bit & 1 == 1, is_sep, "{len} {bit}");
            }
        }
    }

    #[test]
    fn long_service_names_are_written_but_not_kept() {
        let cfg = minimal_eligible_config();
        let target = DirectDestTarget::from_config(0, &cfg.destinations.destinations[0]).unwrap();
        let mut d = DirectDestBuffer::new(4096, None);
        for i in 0..64u8 {
            let long = vec![b'a' + i % 26; 60_000 + usize::from(i)];
            d.append_encoded(
                &target,
                7,
                9,
                b"INFO",
                &long,
                LogText::unmarked(b"x"),
                &LogFields::default(),
                Masking::default(),
            );
            assert!(d.buf.len() > long.len());
            d.buf.clear();
            d.append_encoded(
                &target,
                7,
                i % 24,
                b"INFO",
                b"svc",
                LogText::unmarked(b"x"),
                &LogFields::default(),
                Masking::default(),
            );
        }
        let kept: usize = d
            .middles
            .iter()
            .map(|m| m.encoded.capacity() + m.service.capacity())
            .sum();
        assert!(kept < 16 * 1024, "{kept}");
    }

    #[test]
    fn long_syslog_headers_are_written_but_not_kept() {
        let cfg = minimal_eligible_config();
        let target = DirectDestTarget::from_config(0, &cfg.destinations.destinations[0]).unwrap();
        let mut d = DirectDestBuffer::new(4096, None);
        for i in 0..KeptHeaders::MOST * 4 {
            for host in [format!("host-{i}"), format!("{i}-{}", "x".repeat(5000))] {
                let line = format!("<134>1 2026-04-12T10:00:00Z {host} checkout 42 - - ok");
                let mut header = SyslogHeader::default();
                let line = LogText::unmarked(line.as_bytes());
                let rec = parse_syslog_text(line, b"syslog", &mut DayCache::default(), &mut header)
                    .unwrap();
                d.buf.clear();
                d.append_encoded(
                    &target,
                    7,
                    9,
                    b"INFO",
                    rec.service_name,
                    LogText::unmarked(rec.body),
                    &LogFields {
                        syslog: Some(&header),
                        ..Default::default()
                    },
                    Masking::default(),
                );
                let row = String::from_utf8(d.buf.clone()).unwrap();
                assert!(row.contains(&format!("\"host\":\"{host}\"")), "{row}");
            }
        }
        let places = &d.fields.headers.places;
        assert_eq!(places.len(), KeptHeaders::MOST);
        let kept: usize = places
            .iter()
            .map(|header| header.raw.capacity() + header.alone.capacity())
            .sum();
        assert!(kept < 1024 * 1024, "{kept}");
    }

    /// Masking while the row is written must give the same bytes as masking first.
    #[test]
    fn masking_in_place_matches_masking_first() {
        let cfg = minimal_eligible_config();
        // A replacement that JSON has to escape.
        let quoted = CustomPiiRule {
            name: "quoted".to_owned(),
            pattern: "tail|text|h".to_owned(),
            action: PiiAction::Mask,
            replacement: "\"\u{e9}\"\n".to_owned(),
            keep_last: 0,
        };
        for (action, mask_keep_last, custom_rules) in [
            (PiiAction::Mask, 0, vec![]),
            (PiiAction::Mask, 4, vec![]),
            (PiiAction::Mask, 0, vec![quoted]),
            (PiiAction::Sha256Hash, 0, vec![]),
            (PiiAction::DropField, 0, vec![]),
        ] {
            let pii = PiiFirewall::compile(&crate::pii::PiiConfig {
                enabled: true,
                default_action: action,
                mask_keep_last,
                custom_rules,
                detect_ipv4: true,
                detect_phone: true,
                ..Default::default()
            })
            .unwrap();
            let target =
                DirectDestTarget::from_config(0, &cfg.destinations.destinations[0]).unwrap();
            for body in [
                b"plain text".as_slice(),
                b"",
                b"a@example.com",
                b"x \"a@example.com\" \\ 123-45-6789 \n tail",
                b"\xe2\x82a@example.com\x82\xac \xff b@example.com \xf0\x9f\x98\x80",
                "h\u{e9}llo 10.1.2.3 caf\u{e9} (555) 123-4567".as_bytes(),
            ] {
                let row = |body: LogText<'_>, masking: Masking<'_>| {
                    let mut d = DirectDestBuffer::new(4096, None);
                    let fields = LogFields::default();
                    d.append_encoded(&target, 7, 9, b"INFO", b"svc", body, &fields, masking);
                    d.finish(&target).unwrap().batch.body
                };
                let mut cache = pii.new_cache();
                let mut first = Vec::new();
                let text = match pii.mask_body(body, &mut cache, &mut first) {
                    RedactOutcome::Clean(_) => body,
                    RedactOutcome::Redacted { .. } => &first,
                    RedactOutcome::DropField => b"",
                };
                let want = row(LogText::unmarked(text), Masking::default());
                let mut data = vec![b'@'; 61];
                data.extend_from_slice(body);
                data.extend_from_slice(b"\"@");
                let mut marks = ByteMarks::default();
                marks.cover(&data, data.len());
                for body in [
                    LogText::unmarked(body),
                    LogText::marked(&data, 61..61 + body.len(), &marks),
                ] {
                    let masking = Masking {
                        with: Some((&pii, &mut cache)),
                        body: true,
                        fields: false,
                    };
                    assert_eq!(row(body, masking), want);
                }
            }
        }
    }

    #[tokio::test]
    async fn a_request_that_grows_is_encoded_in_parts() {
        const LOGS: usize = 1500;
        const LONG: usize = 20_000;
        let long = "s".repeat(LONG);
        let cfg = minimal_eligible_config();
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let state = state_for(&cfg, pii, router, None);
        let batch_bytes = state.plan.as_ref().unwrap().target(0).unwrap().max_bytes;

        let mut otlp = OtlpLogBatchEncoder::new("test");
        let (mut raw, mut events) = (String::new(), String::new());
        for i in 0..LOGS {
            let text = format!("log-{i}-");
            otlp.push_record(long.as_bytes(), 5, 9, b"INFO", text.as_bytes(), &[]);
            raw.extend([&*text, "\r\n\n"]);
            events.extend(["{\"event\":\"", &*text, "\"} "]);
        }
        let otlp = otlp.finish().unwrap().0;
        for (body, format) in [
            (otlp, RequestFormat::Otlp),
            (
                raw.into(),
                RequestFormat::HecRaw(HecRawFields {
                    service: long.clone(),
                    ..Default::default()
                }),
            ),
            (
                events.into(),
                RequestFormat::HecEvents {
                    service: long.clone(),
                },
            ),
        ] {
            let name = format!("{format:.8?}");
            let mut request = RequestLogs {
                body,
                format,
                done: 0,
                broken: false,
            };
            let mut session = DirectBatchSession::new(&state);
            let (mut texts, mut counted, mut parts) = (Vec::new(), 0, 0);
            loop {
                let mut ready = Vec::new();
                let (count, finished) = request
                    .encode_part(&state, &mut session, &mut ready)
                    .unwrap();
                counted += count;
                parts += 1;
                let held: usize = ready.iter().map(|item| item.batch.body.len()).sum();
                let limit = request.body.len().max(PartLimit::MIN_BYTES);
                assert!(
                    held <= limit + 2 * (batch_bytes + 2 * LONG),
                    "{name}: {held}"
                );
                for item in &ready {
                    let rows = std::str::from_utf8(&item.batch.body).unwrap();
                    let found = rows.split("\"log-").skip(1);
                    texts.extend(found.map(|rest| rest.split('-').next().unwrap().to_owned()));
                }
                if finished {
                    break;
                }
                if !matches!(request.format, RequestFormat::Otlp) {
                    assert_eq!(request.count_rest(), Some(LOGS - counted), "{name}");
                }
            }
            assert!(parts > 2, "{name}: {parts}");
            assert_eq!(counted, LOGS, "{name}");
            let expected: Vec<String> = (0..LOGS).map(|i| i.to_string()).collect();
            assert_eq!(texts, expected, "{name}");
            session.take_counts(&state);
            assert!(!session.has_buffered());
        }

        let mut bad = RequestLogs {
            body: Bytes::from_static(b"{\"event\":\"a\"} {\"event\":"),
            format: RequestFormat::HecEvents { service: long },
            done: 0,
            broken: false,
        };
        assert_eq!(bad.count_rest(), None);
        let mut session = DirectBatchSession::new(&state);
        assert!(
            bad.encode_part(&state, &mut session, &mut Vec::new())
                .is_none()
        );
    }

    #[test]
    fn push_seconds_matches_the_float_text() {
        let check = |ts_ns: u64| {
            let mut out = Vec::new();
            push_seconds(&mut out, ts_ns);
            #[allow(clippy::cast_precision_loss)]
            let secs = (ts_ns as f64) / 1_000_000_000.0;
            assert_eq!(String::from_utf8(out).unwrap(), format!("{secs:.3}"));
        };
        for ts_ns in [0, 5, 999_999_999, 1_000_000_000_000_000_000, u64::MAX] {
            check(ts_ns);
        }
        // Exactly between two thousandths, close to it, and just below a whole second.
        for secs in [
            1_000_000_000u64,
            1_776_000_000,
            2_147_483_647,
            8_999_999_999,
        ] {
            for sixteenth in 0..16 {
                let ts_ns = secs * 1_000_000_000 + sixteenth * 62_500_000;
                for near in [0, 1, 100, 200, 500, 499_999, 500_000, 500_001, 999_999] {
                    check(ts_ns + near);
                    check(ts_ns - near);
                }
            }
        }
        let mut ts_ns = 1_000_000_000_000_000_007u64;
        for _ in 0..200_000 {
            check(ts_ns);
            ts_ns += 41_987_654_321_987;
        }
    }

    #[test]
    fn a_split_batch_has_the_same_rows() {
        fn rows(batch: &EncodedHttpBatch, out: &mut Vec<Vec<u8>>) {
            if let Some((left, right)) = split_encoded_batch(batch) {
                assert_eq!(left.event_count, batch.event_count / 2);
                assert_eq!(left.event_count + right.event_count, batch.event_count);
                assert_eq!(left.uri, batch.uri);
                rows(&left, out);
                rows(&right, out);
                return;
            }
            assert_eq!(batch.event_count, 1);
            let encoding = batch.content_encoding.unwrap_or("");
            let row = decompress_http_body(encoding, &batch.body, usize::MAX >> 1).unwrap();
            assert_eq!(row.len(), batch.raw_encoded_bytes);
            out.push(row);
        }

        const TEXTS: [&str; 9] = [
            "plain", "},{", "\"},{\"", "\\", "\\\"}", "{{{", "}}}\\\\", "[1,2]", "",
        ];
        for (kind, format, first) in [
            (DestinationKind::Webhook, "", b'['),
            (DestinationKind::Clickhouse, "", b'{'),
            (DestinationKind::Clickhouse, "row_binary", 5),
            (DestinationKind::SplunkHec, "", b'{'),
        ] {
            for compression in ["none", "gzip", "zstd"] {
                let mut cfg = minimal_eligible_config();
                cfg.destinations.destinations = vec![DestinationConfig {
                    name: "out".to_owned(),
                    kind,
                    format: format.to_owned(),
                    endpoint: "http://127.0.0.1:1".to_owned(),
                    compression: compression.to_owned(),
                    attributes_field: Some("a".to_owned()),
                    ..Default::default()
                }];
                cfg.destinations.routes.clear();
                let target =
                    DirectDestTarget::from_config(0, &cfg.destinations.destinations[0]).unwrap();
                let mut buffer = DirectDestBuffer::new(1024, None);
                let (mut single, mut parts) = (Vec::new(), Vec::new());
                for (i, text) in TEXTS.iter().enumerate() {
                    let id = i.to_string();
                    let list = [
                        (b"hallow_event_id".as_slice(), id.as_bytes()),
                        (b"}{\"", text.as_bytes()),
                    ];
                    // (one has no fields)
                    let fields = LogFields {
                        list: &list[..if i == 4 && first == 5 { 0 } else { 2 }],
                        ..Default::default()
                    };
                    let mut alone = DirectDestBuffer::new(1024, None);
                    for buffer in [&mut buffer, &mut alone] {
                        buffer.append_encoded(
                            &target,
                            5,
                            9,
                            b"INFO",
                            b"a{b",
                            LogText::unmarked(text.as_bytes()),
                            &fields,
                            Masking::default(),
                        );
                    }
                    parts.push(alone.finish(&target).unwrap().batch);
                    rows(&parts[i], &mut single);
                }
                let (mut merged, bodies) =
                    merge_encoded_batches(&parts.iter().collect::<Vec<_>>()).unwrap();
                merged.body = bodies.concat().into();
                assert!(!is_json_list(&merged) || merged.body.len() == merged.raw_encoded_bytes);
                let mut split = Vec::new();
                rows(&merged, &mut split);
                assert_eq!(split, single, "merged {kind:?} {format} {compression}");
                let batch = buffer.finish(&target).unwrap().batch;
                let mut split = Vec::new();
                rows(&batch, &mut split);
                assert_eq!(split, single, "{kind:?} {format} {compression}");
                assert!(split.iter().all(|row| row[0] == first));
            }
        }
        // Text that is not what it says it is stays whole.
        for (content_type, body) in [
            ("application/json", &b"[{\"a\":1}"[..]),
            (BINARY, b"\x05\0\0\0\0\0\0\0\x09\x01a\x01b\x7fshort"),
            (
                BINARY,
                b"\x05\0\0\0\0\0\0\0\x09\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
            ),
        ] {
            let broken = EncodedHttpBatch {
                uri: String::new(),
                content_type,
                content_encoding: None,
                extra_header: None,
                body: Bytes::from_static(body),
                raw_encoded_bytes: body.len(),
                event_count: 5,
            };
            assert!(split_encoded_batch(&broken).is_none());
        }
    }

    #[test]
    fn row_binary_lengths_are_right_when_masking_changes_them() {
        let dest = DestinationConfig {
            name: "ch".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: "http://127.0.0.1:8123".to_owned(),
            format: "row_binary".to_owned(),
            ..Default::default()
        };
        // Around the sizes where the length takes one byte more.
        for around in [128usize, 16_384] {
            for size in around - 24..around + 24 {
                let text = |tail: &[u8]| {
                    let mut frame = b"<14>1 2026-04-12T10:00:00Z h app 1 - - ".to_vec();
                    frame.resize(frame.len() + size - tail.len(), b'x');
                    frame.extend_from_slice(tail);
                    frame
                };
                let frames = [
                    text(b" a.long.name@example.com"),
                    text(b"\xff\xfe"),
                    text(b""),
                ];
                let frames: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
                for default_action in [PiiAction::Mask, PiiAction::Sha256Hash, PiiAction::DropField]
                {
                    let pii = Arc::new(
                        PiiFirewall::compile(&PiiConfig {
                            enabled: true,
                            default_action,
                            ..Default::default()
                        })
                        .unwrap(),
                    );
                    let standard =
                        encode_syslog_frames_standard_path(&frames, b"syslog", 5, &pii, &dest, 7)
                            .unwrap();
                    let direct =
                        encode_syslog_frames_direct_for_dest(&frames, b"syslog", 5, &pii, &dest, 7)
                            .unwrap();
                    assert_eq!(direct.body, standard.body, "{size} {default_action:?}");
                    let rows = crate::stateful::decode_clickhouse_row_binary(&direct.body);
                    assert_eq!(rows.unwrap().len(), 3);
                }
            }
        }
    }

    #[test]
    fn buffer_pool_reuses_buffers_and_drops_oversized_allocations() {
        let pool = Arc::new(BufferPool::new(2, 4096, 8192));
        // Checkout 3 buffers -> 3 allocations, peak in_use = 3
        let (b1, t1) = pool.checkout(4096);
        let (b2, t2) = pool.checkout(4096);
        let (mut b3, t3) = pool.checkout(4096);
        assert_eq!(pool.stats().allocated, 3);
        assert_eq!(pool.stats().in_use, 3);

        // Recycle all 3 -> max_buffers=2 retains only 2
        pool.recycle(b1, t1);
        pool.recycle(b2, t2);
        b3.resize(16_384, b'x'); // grows beyond max_retain_cap=8192 -> dropped
        pool.recycle(b3, t3);
        let st = pool.stats();
        assert_eq!(st.in_use, 0);
        assert_eq!(st.in_use_bytes, 0);
        assert_eq!(st.pooled, 2);

        // Next 2 checkouts reuse pooled buffers with zero new allocations!
        let (r1, tr1) = pool.checkout(4096);
        let (r2, tr2) = pool.checkout(4096);
        assert_eq!(pool.stats().allocated, 3);
        assert_eq!(pool.stats().reused, 2);

        // Zero-copy Bytes::from_owner automatically recycles on Drop
        let owner = PooledOutputBytes {
            buf: r1,
            start: 0,
            end: 0,
            tracked_cap: tr1,
            pool: Arc::clone(&pool),
        };
        let bytes = Bytes::from_owner(owner);
        assert_eq!(pool.stats().in_use, 2);
        drop(bytes);
        assert_eq!(pool.stats().in_use, 1);
        assert_eq!(pool.stats().pooled, 1);
        pool.recycle(r2, tr2);
        assert_eq!(pool.stats().in_use, 0);
        assert_eq!(pool.stats().pooled, 2);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn marked_splunk_hec_json_and_raw_match_plain_path_on_tricky_inputs() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();

        let mut payload = Vec::new();
        // Mix of plain, emails (%20 / %40 / rewind), escapes, surrogates, UTF-8, invalid UTF-8,
        // empty/missing/non-string event, escaped key, and block-boundary lengths.
        let mut events: Vec<Vec<u8>> = vec![
            br#"{"time":1776000020,"host":"h1","source":"src","sourcetype":"st","index":"idx","event":"plain ascii log line"}"#.to_vec(),
            br#"{"time":1776000021,"event":""}"#.to_vec(),
            br#"{"time":1776000022,"host":"no-event"}"#.to_vec(),
            br#"{"time":1776000023,"event":{"nested":"alice@example.com","n":42}}"#.to_vec(),
            br#"{"time":1776000024,"event":12345}"#.to_vec(),
            br#"{"time":1776000025,"ev\u0065nt":"escaped key user=a@b.co"}"#.to_vec(),
            br#"{"time":1776000026,"event":"escapes \" \\ \n \t \u0041 \ud83e\udd85 user%20x@example.com"}"#.to_vec(),
            br#"{"time":1776000027,"event":"first=alice@example.com then=bob%40example.org 100%"}"#.to_vec(),
            b"{\"time\":1776000028,\"event\":\"caf\xc3\xa9 user=c@d.org\",\"fields\":{\"service.name\":\"svc-f\",\"level\":\"ERROR\",\"k\":\"v\"}}".to_vec(),
            b"{\"time\":1776000029,\"event\":\"raw\x00ctrl bad\xff\xfeutf8 alice@example.com\"}".to_vec(),
        ];
        for len in [62usize, 63, 64, 65, 127, 128, 4094, 4095, 4096, 4097, 5000] {
            let mut ev = br#"{"time":1776000030,"event":""#.to_vec();
            ev.extend(std::iter::repeat_n(b'a', len));
            ev.extend_from_slice(br#""}"#);
            events.push(ev);

            let mut ev_mail = br#"{"time":1776000031,"event":""#.to_vec();
            ev_mail.extend(std::iter::repeat_n(b'b', len));
            ev_mail.extend_from_slice(br#" alice@example.com""#);
            ev_mail.extend_from_slice(b"}");
            events.push(ev_mail);
        }
        for ev in &events {
            payload.extend_from_slice(ev);
            payload.push(b'\n');
        }

        let pii_configs = [
            PiiConfig {
                enabled: false,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                default_action: PiiAction::DropField,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: true,
                detect_credit_card: true,
                ..Default::default()
            },
        ];

        let dests = [
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: "http://127.0.0.1:19080/logs".to_owned(),
                attributes_field: Some("fields".to_owned()),
                ..Default::default()
            },
            DestinationConfig {
                name: "ch_json".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                format: "json_each_row".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "ch_bin".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                format: "row_binary".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:8088".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "otlp".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: "http://127.0.0.1:4318".to_owned(),
                ..Default::default()
            },
        ];

        for pii_cfg in &pii_configs {
            let pii = Arc::new(PiiFirewall::compile(pii_cfg).unwrap());
            for dest in &dests {
                let mut cfg = minimal_eligible_config();
                cfg.pii = pii_cfg.clone();
                cfg.destinations.destinations = vec![dest.clone()];
                let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let state = state_for(&cfg, Arc::clone(&pii), router, None);
                let mut session = DirectBatchSession::new(&state);
                session.buffers[0].batch_uid = 42;
                let mut req = RequestLogs {
                    body: Bytes::from(payload.clone()),
                    format: RequestFormat::HecEvents {
                        service: "hec-default".to_owned(),
                    },
                    done: 0,
                    broken: false,
                };
                let mut ready = Vec::new();
                let (cnt, finished) = req.encode_part(&state, &mut session, &mut ready).unwrap();
                assert!(finished);
                assert_eq!(cnt, events.len());
                assert_eq!(ready.len(), 1);
                let want = encode_splunk_hec_direct_for_dest(
                    &payload,
                    "",
                    false,
                    "hec-default",
                    0,
                    &pii,
                    dest,
                    42,
                )
                .unwrap();
                if dest.kind == DestinationKind::OtlpHttp {
                    assert_same_otlp_logs(&ready[0].batch.body, &want.body, &dest.name);
                } else {
                    assert_eq!(
                        ready[0].batch.body, want.body,
                        "HEC JSON mismatch for dest={} pii={pii_cfg:?}",
                        dest.name
                    );
                }
            }
        }

        // Marked HEC raw across empty lines, CRLF, UTF-8, invalid UTF-8, emails, and >4096 bytes.
        let mut raw_body = Vec::new();
        raw_body.extend_from_slice(b"plain line 1\r\n\r\n");
        raw_body.extend_from_slice(b"user=alice@example.com bob%40example.org\n");
        raw_body.extend_from_slice(b"quote\"slash\\ctrl\x01bad\xff\n");
        raw_body.extend(std::iter::repeat_n(b'z', 5000));
        raw_body.extend_from_slice(b" tail");

        let pii_cfg = PiiConfig {
            enabled: true,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };
        let pii = Arc::new(PiiFirewall::compile(&pii_cfg).unwrap());
        let mut cfg = minimal_eligible_config();
        cfg.pii = pii_cfg;
        let dest = cfg.destinations.destinations[0].clone();
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, Arc::clone(&pii), router, None);
        let mut session = DirectBatchSession::new(&state);
        let mut req = RequestLogs {
            body: Bytes::from(raw_body.clone()),
            format: RequestFormat::HecRaw(HecRawFields::new("host=h1&sourcetype=rawst", "def")),
            done: 0,
            broken: false,
        };
        let mut ready = Vec::new();
        let (cnt, finished) = req.encode_part(&state, &mut session, &mut ready).unwrap();
        assert!(finished);
        assert_eq!(cnt, 4);
        assert_eq!(ready.len(), 1);
        // Extract the single timestamp used across all 4 raw lines and verify byte-for-byte parity.
        let first_ts_str = std::str::from_utf8(&ready[0].batch.body)
            .unwrap()
            .strip_prefix("[{\"timestamp_ns\":")
            .unwrap()
            .split(',')
            .next()
            .unwrap();
        let ts_ns: u64 = first_ts_str.parse().unwrap();
        let want = encode_splunk_hec_direct_for_dest(
            &raw_body,
            "host=h1&sourcetype=rawst",
            true,
            "def",
            ts_ns,
            &pii,
            &dest,
            1,
        )
        .unwrap();
        assert_eq!(ready[0].batch.body, want.body);
    }

    #[test]
    fn syslog_pri_fast_path_and_kept_headers_match_plain_path() {
        let frames: &[&[u8]] = &[
            b"<0>1 2026-04-12T10:00:00Z h app 1 - - zero",
            b"<007>1 2026-04-12T10:00:00Z h app 1 - - leading zeros",
            b"<+13>1 2026-04-12T10:00:00Z h app 1 - - plus sign",
            b"<+0>1 2026-04-12T10:00:00Z h app 1 - - plus zero",
            b"<191>1 2026-04-12T10:00:00Z h app 1 - - max pri",
            b"<192>1 2026-04-12T10:00:00Z h app 1 - - over max",
            b"<999>1 2026-04-12T10:00:00Z h app 1 - - huge pri",
            b"<-1>1 2026-04-12T10:00:00Z h app 1 - - negative",
            b"<>1 2026-04-12T10:00:00Z h app 1 - - empty pri",
            b"<\xff>1 2026-04-12T10:00:00Z h app 1 - - bad utf8 pri",
            // Repeated and changing headers + PII in header to exercise KeptHeaders.last.
            b"<134>1 2026-04-12T10:00:00Z h1 app 1 - - first",
            b"<134>1 2026-04-12T10:00:00Z h1 app 1 - - second same header",
            b"<134>1 2026-04-12T10:00:00Z h2 app 2 - - different header",
            b"<134>1 2026-04-12T10:00:00Z h2 app 2 - - repeated different",
            b"<134>1 2026-04-12T10:00:00Z alice@example.com app 1 - - masked host 1",
            b"<134>1 2026-04-12T10:00:00Z alice@example.com app 1 - - masked host 2",
        ];
        let pii = Arc::new(
            PiiFirewall::compile(&PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            })
            .unwrap(),
        );
        let dest = DestinationConfig {
            name: "wh".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:19080/logs".to_owned(),
            attributes_field: Some("fields".to_owned()),
            ..Default::default()
        };
        let std_out =
            encode_syslog_frames_standard_path(frames, b"syslog", 55, &pii, &dest, 7).unwrap();
        let dir_out =
            encode_syslog_frames_direct_for_dest(frames, b"syslog", 55, &pii, &dest, 7).unwrap();
        assert_eq!(dir_out.body, std_out.body);

        // Verify marked vs unmarked parity across block boundaries and `%40` / `%20` / escapes.
        let mut buf = Vec::new();
        let mut spans = Vec::new();
        for pad in [0usize, 23, 24, 25, 63, 64, 65, 1024] {
            for suffix in [
                b"plain text no special".as_slice(),
                b"user%20a@example.com ok",
                b"alice@example.com bob%40example.org",
                b"\"quoted\" \\slash \x01 \xff\xfe",
                b"\"quoted\" alice@example.com",
            ] {
                let start = buf.len();
                buf.extend_from_slice(b"<134>1 2026-04-12T10:00:00Z h app 1 - - ");
                buf.extend(std::iter::repeat_n(b'x', pad));
                buf.extend_from_slice(suffix);
                spans.push(start..buf.len());
                buf.push(b'\n');
            }
        }
        let mut marks = ByteMarks::default();
        marks.cover(&buf, buf.len());
        for span in spans {
            assert_marks_change_nothing(LogText::marked(&buf, span, &marks), &pii);
        }
    }

    #[tokio::test]
    async fn logs_that_nobody_takes_are_not_confirmed() {
        let mut cfg = minimal_eligible_config();
        for may_drop in [false, true] {
            let mode = if may_drop { "drop" } else { "block" };
            mode.clone_into(&mut cfg.destinations.destinations[0].on_backpressure);
            let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state = Arc::new(state_for(&cfg, pii, Arc::clone(&router), None));
            let (_tx, state_rx) = watch::channel(Arc::clone(&state));
            let ctx = DirectLogContext {
                state_rx,
                runtime_metrics: Arc::default(),
                pools: Arc::default(),
                ingest_budget: Arc::new(Semaphore::new(1024 * 1024)),
                max_ingest_bytes: 1024 * 1024,
                scopes: None,
            };
            router.shutdown().await;
            let body = Bytes::from_static(br#"{"time":1776000020,"event":"hello"}"#);
            let answer = dispatch_splunk_hec_direct(&body, "", false, "svc", &state, &ctx).await;
            let expected = if may_drop {
                HecDirectOutcome::Accepted(1)
            } else {
                HecDirectOutcome::Backpressure
            };
            assert_eq!(answer, expected, "{mode}");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn session_pooling_and_dispatch_handle_inline_invalid_and_reuse() {
        let mut cfg = minimal_eligible_config();
        cfg.pii.enabled = true;
        cfg.pii.detect_email = true;
        cfg.pii.detect_ssn = false;
        cfg.pii.detect_credit_card = false;
        cfg.pii.detect_jwt = false;
        cfg.pii.detect_aws_key = false;
        cfg.pii.detect_gcp_key = false;
        cfg.pii.detect_github_token = false;
        let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = Arc::new(state_for(&cfg, Arc::clone(&pii), router, None));
        let (_tx, state_rx) = watch::channel(Arc::clone(&state));
        let ctx = DirectLogContext {
            state_rx,
            runtime_metrics: Arc::new(RuntimeMetrics::default()),
            pools: Arc::new(DirectBufferPools::default()),
            ingest_budget: Arc::new(Semaphore::new(4 * 1024 * 1024)),
            max_ingest_bytes: 4 * 1024 * 1024,
            scopes: None,
        };

        // 1. Valid request completes inline (queue has room) and returns session to pool.
        let ok_body =
            Bytes::from_static(br#"{"time":1776000020,"event":"hello alice@example.com"}"#);
        assert_eq!(
            dispatch_splunk_hec_direct(&ok_body, "", false, "svc", &state, &ctx).await,
            HecDirectOutcome::Accepted(1)
        );
        assert_eq!(
            state
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
        assert_eq!(pii.metrics().events_scanned.load(Ordering::Relaxed), 1);
        assert_eq!(pii.metrics().redactions_total.load(Ordering::Relaxed), 1);

        // 2. Malformed second event rolls back uncommitted PII counts and partial buffers cleanly.
        let bad_body =
            Bytes::from_static(br#"{"time":1776000021,"event":"leak bob@example.com"}{"broken"#);
        assert_eq!(
            dispatch_splunk_hec_direct(&bad_body, "", false, "svc", &state, &ctx).await,
            HecDirectOutcome::Invalid
        );
        assert_eq!(
            state
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
        assert_eq!(pii.metrics().events_scanned.load(Ordering::Relaxed), 1);
        assert_eq!(pii.metrics().redactions_total.load(Ordering::Relaxed), 1);

        // 3. Backpressure after encoding (encoded > request size exceeds remaining budget)
        //    returns the session cleanly without leaking counts.
        let bp_body = Bytes::from_static(br#"{"time":1776000022,"event":"a@b.co"}"#);
        let held = ctx
            .ingest_budget
            .acquire_many(u32::try_from(ctx.max_ingest_bytes - bp_body.len()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            dispatch_splunk_hec_direct(&bp_body, "", false, "svc", &state, &ctx).await,
            HecDirectOutcome::Backpressure
        );
        drop(held);
        assert_eq!(
            state
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .len(),
            1
        );
        assert_eq!(pii.metrics().events_scanned.load(Ordering::Relaxed), 1);

        // 4. Reused session processes next valid request with exact counts and no leaked rows.
        let clean_body = Bytes::from_static(br#"{"time":1776000023,"event":"clean log"}"#);
        assert_eq!(
            dispatch_splunk_hec_direct(&clean_body, "", false, "svc", &state, &ctx).await,
            HecDirectOutcome::Accepted(1)
        );
        assert_eq!(pii.metrics().events_scanned.load(Ordering::Relaxed), 2);
        assert_eq!(pii.metrics().redactions_total.load(Ordering::Relaxed), 1);
        assert_eq!(
            ctx.runtime_metrics
                .requests_accepted
                .load(Ordering::Relaxed),
            2
        );
        assert_eq!(
            ctx.runtime_metrics
                .requests_rejected_backpressure
                .load(Ordering::Relaxed),
            1
        );
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]

        #[test]
        fn proptest_syslog_direct_matches_standard_byte_for_byte(
            raw_frames in proptest::collection::vec(
                proptest::collection::vec(proptest::prelude::any::<u8>(), 0..96),
                1..8,
            ),
            pri in 0u16..200,
            use_5424 in proptest::prelude::any::<bool>(),
            kind_idx in 0usize..8,
        ) {
            let mut frames: Vec<Vec<u8>> = Vec::with_capacity(raw_frames.len() + 1);
            for mut f in raw_frames {
                // Keep each frame single-line for frame-level comparison.
                f.retain(|&b| b != b'\n' && b != b'\r');
                frames.push(f);
            }
            let synth = if use_5424 {
                format!("<{pri}>1 2026-04-12T10:00:00Z h1 app 1 - - user=a@b.co")
            } else {
                format!("<{pri}>May  1 12:00:00 h1 app[1]: user=a@b.co")
            };
            frames.push(synth.into_bytes());
            let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();

            let pii = Arc::new(PiiFirewall::compile(&PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: true,
                detect_credit_card: true,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            }).unwrap());

            let dest_cfg = match kind_idx {
                0 => DestinationConfig {
                    name: "wh".to_owned(),
                    kind: DestinationKind::Webhook,
                    endpoint: "http://127.0.0.1:19080/logs".to_owned(),
                    ..Default::default()
                },
                1 | 2 => DestinationConfig {
                    name: "ch".to_owned(),
                    attributes_field: Some("fields".to_owned()),
                    kind: DestinationKind::Clickhouse,
                    endpoint: "http://127.0.0.1:8123".to_owned(),
                    format: ["json_each_row", "row_binary"][kind_idx - 1].to_owned(),
                    ..Default::default()
                },
                3 => DestinationConfig {
                    name: "hec".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: "http://127.0.0.1:8088".to_owned(),
                    ..Default::default()
                },
                4 => DestinationConfig {
                    name: "dd".to_owned(),
                    kind: DestinationKind::DatadogLogs,
                    endpoint: "http://127.0.0.1:19081".to_owned(),
                    ..Default::default()
                },
                5 => DestinationConfig {
                    name: "es".to_owned(),
                    kind: DestinationKind::ElasticBulk,
                    endpoint: "http://127.0.0.1:9200".to_owned(),
                    index: "logs-${service}".to_owned(),
                    ..Default::default()
                },
                6 => DestinationConfig {
                    name: "os".to_owned(),
                    kind: DestinationKind::Opensearch,
                    endpoint: "http://127.0.0.1:9201".to_owned(),
                    ..Default::default()
                },
                _ => DestinationConfig {
                    name: "loki".to_owned(),
                    kind: DestinationKind::Loki,
                    endpoint: "http://127.0.0.1:3100".to_owned(),
                    ..Default::default()
                },
            };

            let fixed_ts = 1_776_000_000_000_000_000u64;
            let std_out = encode_syslog_frames_standard_path(&refs, b"syslog", fixed_ts, &pii, &dest_cfg, 99);
            let dir_out = encode_syslog_frames_direct_for_dest(&refs, b"syslog", fixed_ts, &pii, &dest_cfg, 99);
            proptest::prop_assert_eq!(std_out.is_some(), dir_out.is_some());
            if let (Some(s), Some(d)) = (std_out, dir_out) {
                proptest::prop_assert_eq!(d.uri, s.uri);
                proptest::prop_assert_eq!(d.content_type, s.content_type);
                proptest::prop_assert_eq!(d.event_count, s.event_count);
                proptest::prop_assert_eq!(d.body, s.body);
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn syslog_chunk_fast_matches_present_path_byte_for_byte_and_counters() {
        let mut corpus = Vec::new();
        // Repeated header across same-second, fractional, changing-second, and pre-2001 timestamps.
        let h1 = b"<134>1 2026-04-12T10:00:00Z web-01 checkout-api 4242 - - ";
        let h1_frac1 = b"<134>1 2026-04-12T10:00:00.000001Z web-01 checkout-api 4242 - - ";
        let h1_frac2 = b"<134>1 2026-04-12T10:00:00.999999999Z web-01 checkout-api 4242 - - ";
        let h1_next = b"<134>1 2026-04-12T10:00:01Z web-01 checkout-api 4242 - - ";
        let h1_old = b"<134>1 1999-12-31T23:59:59Z web-01 checkout-api 4242 - - ";
        let h2 = b"<131>1 2026-04-12T10:00:01.5Z web-02 billing-svc 99 - - ";

        // Empty lines, CRLF, double-CR, empty body, no-space empty body.
        corpus.extend_from_slice(b"\n\r\n");
        corpus.extend_from_slice(h1);
        corpus.extend_from_slice(b"plain first line\n");
        corpus.extend_from_slice(h1);
        corpus.extend_from_slice(b"same second plain crlf\r\n");
        corpus.extend_from_slice(h1_frac1);
        corpus.extend_from_slice(b"subsecond 1\n");
        corpus.extend_from_slice(h1_frac2);
        corpus.extend_from_slice(b"subsecond 2\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"\n");
        corpus.extend_from_slice(b"<134>1 2026-04-12T10:00:01Z web-01 checkout-api 4242 - -\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"double cr\r\r\n");
        corpus.extend_from_slice(h1_old);
        corpus.extend_from_slice(b"pre-2001 ts\n");

        // Escapes, control bytes, UTF-8, invalid UTF-8, BOM, structured data, email in header, RFC 3164.
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"quote=\"a\\b\" and email=\"foo\\nbob@example.com\" end\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"tab\tctrl\x00\x1f end\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice("utf8 caf\u{e9} \u{1f600} alice@example.com\n".as_bytes());
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"bad utf8 \xff\xfe alice@example.com\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"\xef\xbb\xbfbom body\n");
        corpus.extend_from_slice(
            b"<134>1 2026-04-12T10:00:01Z web-01 checkout-api 4242 - [sd k=\"v\"] with sd\n",
        );
        corpus.extend_from_slice(
            b"<134>1 2026-04-12T10:00:01Z u@e.co checkout-api 4242 - - email in host\n",
        );
        corpus.extend_from_slice(b"<+13>1 2026-04-12T10:00:01Z web-01 api 7 - - plus pri\n");
        corpus.extend_from_slice(b"<134>May  1 12:00:00 h3 sshd[5]: bsd line a@b.co\n");

        // Emails at start, end, block edges (63/64/65/127/128/1024/3072), %20, %40, non-email @.
        for pad in [0usize, 1, 55, 62, 63, 64, 65, 126, 127, 128, 1000, 3050] {
            corpus.extend_from_slice(h1_next);
            corpus.extend(std::iter::repeat_n(b'x', pad));
            corpus.extend_from_slice(b" a.b+c@example.com tail\n");
        }
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"user=a%20b@example.com non=a@b@example.com ok=a@b\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"web=bob%40example.org after=ann@example.com\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"a@b.co c@d.co e@f.co g@h.co i@j.co\n");

        // Header switch + 10 KB long body + 1 KB plain batch stream to force multi-batch pool reuse.
        corpus.extend_from_slice(h2);
        corpus.extend(std::iter::repeat_n(b'm', 10_000));
        corpus.extend_from_slice(b"\n");
        for i in 0..24u32 {
            corpus.extend_from_slice(h2);
            corpus.extend(std::iter::repeat_n(b'p', 950));
            corpus.extend_from_slice(format!(" req={i} user=u{i}@example.com\n").as_bytes());
        }

        let complete_len = corpus.len();
        // Trailing incomplete frame with no newline: fast path must stop before it.
        corpus.extend_from_slice(h2);
        corpus.extend_from_slice(b"incomplete trailing line without newline");

        let pii_configs = [
            PiiConfig {
                enabled: false,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                default_action: PiiAction::DropField,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            },
            PiiConfig {
                enabled: true,
                mask_keep_last: 4,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            },
        ];

        for attrs in [None, Some(String::new())] {
            for pii_cfg in &pii_configs {
                let mut cfg = minimal_eligible_config();
                cfg.pii = pii_cfg.clone();
                cfg.destinations.destinations[0].attributes_field = attrs.clone();
                cfg.destinations.destinations[0].batch_max_bytes = 8 * 1024;

                let pii_fast = Arc::new(PiiFirewall::compile(pii_cfg).unwrap());
                let pii_slow = Arc::new(PiiFirewall::compile(pii_cfg).unwrap());
                let router_fast = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let router_slow = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let state_fast = state_for(&cfg, Arc::clone(&pii_fast), router_fast, None);
                let state_slow = state_for(&cfg, Arc::clone(&pii_slow), router_slow, None);

                let pool = Arc::new(BufferPool::new(4, 16 * 1024, 64 * 1024));
                let mut sess_fast =
                    DirectBatchSession::new_with_pool(&state_fast, Some(Arc::clone(&pool)));
                let mut sess_slow = DirectBatchSession::new(&state_slow);
                assert!(sess_fast.can_fast_syslog(&state_fast));

                let mut ready_fast = Vec::new();
                let used = sess_fast.push_syslog_chunk_fast(
                    &corpus,
                    1024 * 1024,
                    b"syslog",
                    &state_fast,
                    10_000,
                    &mut ready_fast,
                );
                assert_eq!(used, complete_len);
                let counts_fast = sess_fast.flush_all(&state_fast, &mut ready_fast);

                let mut ready_slow = Vec::new();
                let mut now_ns = 0;
                for raw_line in corpus[..complete_len].split(|&b| b == b'\n') {
                    let frame = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                    if frame.is_empty() {
                        continue;
                    }
                    sess_slow.push_syslog_text_at(
                        LogText::unmarked(frame),
                        b"syslog",
                        &state_slow,
                        10_000,
                        &mut now_ns,
                        &mut ready_slow,
                    );
                }
                let counts_slow = sess_slow.flush_all(&state_slow, &mut ready_slow);

                assert_eq!(counts_fast, counts_slow, "attrs={attrs:?} pii={pii_cfg:?}");
                assert_eq!(ready_fast.len(), ready_slow.len());
                assert!(ready_fast.len() >= 2);
                for (idx, (f, s)) in ready_fast.iter().zip(&ready_slow).enumerate() {
                    assert_eq!(f.batch.uri, s.batch.uri, "batch {idx}");
                    assert_eq!(f.batch.content_type, s.batch.content_type, "batch {idx}");
                    assert_eq!(f.batch.event_count, s.batch.event_count, "batch {idx}");
                    assert_eq!(
                        f.batch.raw_encoded_bytes, s.batch.raw_encoded_bytes,
                        "batch {idx}"
                    );
                    assert_eq!(
                        f.batch.body, s.batch.body,
                        "batch {idx} attrs={attrs:?} pii={pii_cfg:?}"
                    );
                }
                assert_eq!(
                    pii_fast.metrics().events_scanned.load(Ordering::Relaxed),
                    pii_slow.metrics().events_scanned.load(Ordering::Relaxed),
                );
                assert_eq!(
                    pii_fast.metrics().fields_scanned.load(Ordering::Relaxed),
                    pii_slow.metrics().fields_scanned.load(Ordering::Relaxed),
                );
                assert_eq!(
                    pii_fast.metrics().redactions_total.load(Ordering::Relaxed),
                    pii_slow.metrics().redactions_total.load(Ordering::Relaxed),
                );
                assert_eq!(
                    pii_fast.metrics().fields_dropped.load(Ordering::Relaxed),
                    pii_slow.metrics().fields_dropped.load(Ordering::Relaxed),
                );
            }
        }

        // Exercise pooled 256 KB LIFO checkout_ready reuse across multiple large batches.
        let mut cfg = minimal_eligible_config();
        cfg.pii = pii_configs[1].clone();
        cfg.destinations.destinations[0].batch_max_bytes = 256 * 1024;
        let pii_fast = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let pii_slow = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let state_fast = state_for(
            &cfg,
            Arc::clone(&pii_fast),
            Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap()),
            None,
        );
        let state_slow = state_for(
            &cfg,
            Arc::clone(&pii_slow),
            Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap()),
            None,
        );
        let pool = Arc::new(BufferPool::new(
            4,
            DEFAULT_OUT_POOL_BUF_BYTES,
            DEFAULT_OUT_POOL_MAX_RETAIN,
        ));
        let mut sess_fast = DirectBatchSession::new_with_pool(&state_fast, Some(Arc::clone(&pool)));
        let mut sess_slow = DirectBatchSession::new(&state_slow);
        let mut chunk = Vec::new();
        for i in 0..300u32 {
            chunk.extend_from_slice(h1);
            chunk.extend(std::iter::repeat_n(b'k', 900));
            chunk.extend_from_slice(format!(" i={i} u=a{i}@example.com\n").as_bytes());
        }
        for _ in 0..3 {
            let mut rf = Vec::new();
            let used = sess_fast.push_syslog_chunk_fast(
                &chunk,
                1024 * 1024,
                b"syslog",
                &state_fast,
                10_000,
                &mut rf,
            );
            assert_eq!(used, chunk.len());
            let mut rs = Vec::new();
            let mut now_ns = 0;
            for line in chunk.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                sess_slow.push_syslog_text_at(
                    LogText::unmarked(line),
                    b"syslog",
                    &state_slow,
                    10_000,
                    &mut now_ns,
                    &mut rs,
                );
            }
            assert_eq!(rf.len(), rs.len());
            for (f, s) in rf.iter().zip(&rs) {
                assert_eq!(f.batch.body, s.batch.body);
            }
            drop(rf); // recycles pooled 256 KB buffers LIFO while initialized
        }
        let mut rf = Vec::new();
        let mut rs = Vec::new();
        assert_eq!(
            sess_fast.flush_all(&state_fast, &mut rf),
            sess_slow.flush_all(&state_slow, &mut rs),
        );
        assert_eq!(rf.len(), rs.len());
        for (f, s) in rf.iter().zip(&rs) {
            assert_eq!(f.batch.body, s.batch.body);
        }
        assert!(pool.stats().reused > 0);
    }

    #[tokio::test]
    async fn session_and_dest_buffer_reset_for_reuse_clears_all_state() {
        // Verify same_name across 0..=80 byte edges.
        for len in 0..=80usize {
            let a: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 7 + 1) % 251).unwrap())
                .collect();
            let mut b = a.clone();
            assert!(same_name(&a, &b), "equal len={len}");
            for pos in 0..len {
                b[pos] ^= 1;
                assert!(!same_name(&a, &b), "diff len={len} pos={pos}");
                b[pos] ^= 1;
            }
        }

        let mut cfg = minimal_eligible_config();
        cfg.destinations.destinations.push(DestinationConfig {
            name: "otlp_out".to_owned(),
            kind: DestinationKind::OtlpHttp,
            endpoint: "http://127.0.0.1:4318".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        let pii = Arc::new(PiiFirewall::compile(&PiiConfig::default()).unwrap());
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, Arc::clone(&pii), router, None);
        let mut sess = DirectBatchSession::new(&state);
        let mut ready = Vec::new();
        sess.push_syslog_frame(
            b"<134>1 2026-04-12T10:00:00Z h1 svc 1 - - plain body",
            b"syslog",
            &state,
            100,
            &mut ready,
        );
        sess.push_syslog_frame(
            b"<134>1 2026-04-12T10:00:00Z h1 svc 1 - [sd a=\"b\"] body",
            b"syslog",
            &state,
            100,
            &mut ready,
        );
        assert!(sess.tape.is_some());
        assert!(!sess.buffers[0].fields.headers.places.is_empty());
        assert!(
            sess.buffers[0]
                .middles
                .iter()
                .any(|m| !m.encoded.is_empty())
        );
        assert!(!sess.buffers[1].otlp.resources.is_empty());
        assert!(!sess.buffers[1].otlp.groups.is_empty());
        assert!(sess.day_cache.second_ns > 0);
        sess.fast_header.pri_len = 5;

        // Small tape (<= 64 KB) is cleared and kept; dest buffer caches and day_cache are reset.
        sess.reset_for_reuse();
        assert!(sess.tape.as_ref().is_some_and(EventTape::is_empty));
        assert_eq!(sess.day_cache.second_ns, 0);
        assert_eq!(sess.fast_header.pri_len, 0);
        for dbuf in &sess.buffers {
            assert!(dbuf.fast_len.is_none());
            assert!(dbuf.fields.headers.places.is_empty());
            assert!(dbuf.middles.iter().all(|m| m.encoded.is_empty()));
            assert!(dbuf.otlp.resources.is_empty());
            assert!(dbuf.otlp.groups.is_empty());
        }

        // Oversized tape (> 64 KB) is dropped on reset_for_reuse.
        sess.tape = Some(EventTape::with_capacity(128 * 1024, 16, 4));
        assert!(sess.tape.as_ref().unwrap().capacity_bytes() > 64 * 1024);
        sess.reset_for_reuse();
        assert!(sess.tape.is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn new_formats_templates_labels_tags_flat_mode_and_data_stream_match_standard() {
        let mut enc = OtlpLogBatchEncoder::new("rich-test");
        // Datadog tags/source/host/collisions/list reconstruction/JSON-body elision/timestamp override
        enc.push_record(
            b"checkout",
            1_776_000_005_123_456_789,
            17,
            b"ERROR",
            br#"{"k":"v","email":"alice@example.com"}"#,
            &[
                (b"k", b"v"),
                (b"email", b"alice@example.com"),
                (b"dd.source", b"custom-src"),
                (b"dd.tags", b"env:prod,team:pay"),
                (b"host.name", b"node-7"),
                (b"service", b"collide-svc"),
                (b"status", b"collide-status"),
                (b"tags.0", b"alpha"),
                (b"tags.1", b"beta"),
                (b"env", b"Prod-US"),
            ],
        );
        // Existing ddsource wins over dd.source; timestamp field overrides @timestamp/timestamp
        enc.push_record(
            b"billing",
            1_776_000_001_000_000_000,
            13,
            b"WARN",
            b"plain utf8 caf\xc3\xa9 \"q\"\\\t\n user=bob@example.com",
            &[
                (b"ddsource", b"kept-src"),
                (b"dd.source", b"ignored-src"),
                (b"timestamp", b"2026-04-12T10:05:00.500Z"),
                (b"@timestamp", b"2026-04-12T10:05:00.500Z"),
                (b"es.index", b"billing-2026.04.12"),
                (b"env", b"staging"),
            ],
        );
        // Empty body + unknown service + missing template fields
        enc.push_record(
            b"",
            1_776_000_003_000_000_000,
            9,
            b"INFO",
            b"",
            &[(b"host", b"edge-1")],
        );
        // Many services (> MAX_SMALL_LOKI_STREAMS = 32) & out-of-order timestamps
        for i in (0..45u64).rev() {
            let svc = format!("svc-{i:02}");
            let body = format!("msg-{i} user=u{i}@example.com");
            let env = if i.is_multiple_of(2) { "prod" } else { "" };
            let (sev_num, sev_text): (u8, &[u8]) = if i.is_multiple_of(3) {
                (17, b"ERROR")
            } else {
                (9, b"INFO")
            };
            let env_attr = [(b"env".as_slice(), env.as_bytes())];
            let attrs: &[(&[u8], &[u8])] = if env.is_empty() { &[] } else { &env_attr };
            enc.push_record(
                svc.as_bytes(),
                1_776_000_010_000_000_000 + i * 1_000_000,
                sev_num,
                sev_text,
                body.as_bytes(),
                attrs,
            );
        }
        let (wire, _) = enc.finish().unwrap();

        let pii = Arc::new(
            PiiFirewall::compile(&PiiConfig {
                enabled: true,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            })
            .unwrap(),
        );

        let mut custom_labels = BTreeMap::new();
        custom_labels.insert("app".to_owned(), "${service}".to_owned());
        custom_labels.insert("env".to_owned(), "${env}".to_owned());
        custom_labels.insert("day".to_owned(), "${date}".to_owned());

        let mut fallback_labels = BTreeMap::new();
        fallback_labels.insert("missing".to_owned(), "${no_such_field}".to_owned());

        let es_data_stream = DestinationConfig {
            name: "es_ds".to_owned(),
            kind: DestinationKind::ElasticBulk,
            endpoint: "http://127.0.0.1:9200".to_owned(),
            index: "logs-${service}-${env}".to_owned(),
            attributes_field: Some(".".to_owned()),
            ..Default::default()
        };
        es_data_stream.is_data_stream.learn();

        let dests = vec![
            DestinationConfig {
                name: "dd_default".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: "http://127.0.0.1:19081".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "dd_nested".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: "http://127.0.0.1:19081".to_owned(),
                attributes_field: Some("attributes".to_owned()),
                ..Default::default()
            },
            DestinationConfig {
                name: "dd_empty".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: "http://127.0.0.1:19081".to_owned(),
                attributes_field: Some(String::new()),
                ..Default::default()
            },
            DestinationConfig {
                name: "es_tmpl".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: "http://127.0.0.1:9200".to_owned(),
                index: "logs-${service}-${date}-${env}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "es_log_field".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: "http://127.0.0.1:9200".to_owned(),
                index: "Static-Case".to_owned(),
                attributes_field: Some("log".to_owned()),
                ..Default::default()
            },
            es_data_stream,
            DestinationConfig {
                name: "os_tmpl".to_owned(),
                kind: DestinationKind::Opensearch,
                endpoint: "http://127.0.0.1:9201".to_owned(),
                index: "os-${severity}-${time:%Y.%m}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "os_flat".to_owned(),
                kind: DestinationKind::Opensearch,
                endpoint: "http://127.0.0.1:9201".to_owned(),
                attributes_field: Some(".".to_owned()),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_many_default".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_custom_labels".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                labels: custom_labels,
                attributes_field: Some("structured_metadata".to_owned()),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_fallback_labels".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                labels: fallback_labels,
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_json".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: "http://127.0.0.1:3100".to_owned(),
                format: "json".to_owned(),
                ..Default::default()
            },
        ];

        for dcfg in &dests {
            let std_batch = encode_standard_path(&wire, &[], 0, &pii, dcfg, 11).unwrap();
            let dir_batch = encode_otlp_logs_direct_for_dest(&wire, &pii, dcfg, 11).unwrap();
            assert_eq!(dir_batch.uri, std_batch.uri, "uri {}", dcfg.name);
            assert_eq!(
                dir_batch.content_type, std_batch.content_type,
                "ct {}",
                dcfg.name
            );
            assert_eq!(
                dir_batch.event_count, std_batch.event_count,
                "count {}",
                dcfg.name
            );
            assert_eq!(
                String::from_utf8_lossy(&dir_batch.body),
                String::from_utf8_lossy(&std_batch.body),
                "body {}",
                dcfg.name
            );
        }
    }

    #[tokio::test]
    async fn the_cap_of_datadog_splits_batches_cleanly() {
        // 1. Datadog Logs 1,000-record hard cap splits 1,050 logs into <= 1,000-row valid arrays.
        let mut cfg = minimal_eligible_config();
        cfg.destinations.destinations[0] = DestinationConfig {
            name: "dd".to_owned(),
            kind: DestinationKind::DatadogLogs,
            endpoint: "http://127.0.0.1:19081".to_owned(),
            signals: vec!["logs".to_owned()],
            batch_max_rows: 5_000,
            batch_max_bytes: 5 * 1024 * 1024,
            ..Default::default()
        };
        let pii = Arc::new(PiiFirewall::compile(&PiiConfig::default()).unwrap());
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, Arc::clone(&pii), Arc::clone(&router), None);
        assert_eq!(
            state.plan.as_ref().unwrap().target(0).unwrap().max_rows,
            1_000
        );
        let mut sess = DirectBatchSession::new(&state);
        let mut ready = Vec::new();
        for i in 0..1_050u64 {
            let line = format!("<134>1 2026-04-12T10:00:00Z h1 app 1 - - m{i}");
            sess.push_syslog_frame(line.as_bytes(), b"syslog", &state, 5_000, &mut ready);
        }
        sess.flush_all(&state, &mut ready);
        let total: usize = ready.iter().map(|b| b.batch.event_count).sum();
        assert_eq!(total, 1_050);
        for b in &ready {
            assert!(b.batch.event_count <= 1_000);
            assert!(b.batch.raw_encoded_bytes <= 5 * 1024 * 1024);
            let parsed: serde_json::Value = serde_json::from_slice(&b.batch.body).unwrap();
            assert_eq!(parsed.as_array().unwrap().len(), b.batch.event_count);
        }
        router.shutdown().await;
    }

    /// The logs of an OTLP batch are in groups until it is full.
    #[tokio::test]
    async fn the_cap_of_databricks_loses_no_logs() {
        let pii = Arc::new(PiiFirewall::compile(&PiiConfig::default()).unwrap());
        let mut cfg = minimal_eligible_config();
        cfg.destinations.destinations[0] = DestinationConfig {
            name: "lake".to_owned(),
            kind: DestinationKind::Databricks,
            endpoint: "http://127.0.0.1:19081".to_owned(),
            signals: vec!["logs".to_owned()],
            batch_max_bytes: 64 * 1024 * 1024,
            batch_max_rows: 100_000,
            ..Default::default()
        };
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, Arc::clone(&pii), Arc::clone(&router), None);
        let cap = state
            .plan
            .as_ref()
            .unwrap()
            .target(0)
            .unwrap()
            .vendor_cap_bytes;
        let (small, large) = ("s".repeat(1_000), "L".repeat(cap.unwrap() - 300_000));
        // The large log is of a new service, of the one before it, or of one from before that.
        for order in ["aaBa", "aaAa", "abAb", "abBcA", "aCcC", "abCabCab"] {
            let mut sess = DirectBatchSession::new(&state);
            let (mut ready, mut sent) = (Vec::new(), Vec::new());
            for (n, service) in order.chars().cycle().take(order.len() * 400).enumerate() {
                let is_large = service.is_ascii_uppercase() && n >= order.len() * 399;
                let body = format!("{n} {}", if is_large { &large } else { &small });
                let service = service.to_ascii_lowercase().to_string();
                let rec = DirectLogRecord {
                    timestamp_ns: 1_776_000_000_000_000_000,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: service.as_bytes(),
                    body: body.as_bytes(),
                };
                sess.push_record(&rec, &LogFields::default(), &state, &mut ready);
                sent.push((service, body));
            }
            sess.flush_all(&state, &mut ready);
            assert!(ready.len() > 1, "{order}");
            let mut got = Vec::new();
            for batch in &ready {
                assert!(batch.batch.body.len() <= cap.unwrap(), "{order}");
                let logs = crate::destinations::extract_otlp_logs(&batch.batch.body);
                assert_eq!(logs.len(), batch.batch.event_count, "{order}");
                got.extend(logs.into_iter().map(|log| (log.service_name, log.body)));
            }
            got.sort();
            sent.sort();
            assert!(got == sent, "{order}");
        }
        router.shutdown().await;
    }

    #[tokio::test]
    async fn the_loki_cap_keeps_every_batch_valid() {
        let pii = Arc::new(PiiFirewall::compile(&PiiConfig::default()).unwrap());
        let mut cfg = minimal_eligible_config();
        cfg.destinations.destinations[0] = DestinationConfig {
            name: "loki".to_owned(),
            kind: DestinationKind::Loki,
            endpoint: "http://127.0.0.1:3100".to_owned(),
            signals: vec!["logs".to_owned()],
            batch_max_bytes: 4 * 1024 * 1024,
            ..Default::default()
        };
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, Arc::clone(&pii), Arc::clone(&router), None);
        let mut sess = DirectBatchSession::new(&state);
        let mut ready = Vec::new();
        let small = "s".repeat(150_000);
        let big = "a".repeat(4_100_000);
        for (i, payload) in [(0u64, &small), (1, &big), (2, &small)] {
            let svc = format!("svc-{i}");
            let rec = DirectLogRecord {
                timestamp_ns: 1_776_000_000_000_000_000 + i,
                severity_number: 9,
                severity_text: b"INFO",
                service_name: svc.as_bytes(),
                body: payload.as_bytes(),
            };
            sess.push_record(&rec, &LogFields::default(), &state, &mut ready);
        }
        sess.flush_all(&state, &mut ready);
        assert_eq!(ready.len(), 3);
        let total: usize = ready.iter().map(|b| b.batch.event_count).sum();
        assert_eq!(total, 3);
        for b in &ready {
            assert_eq!(b.batch.event_count, 1);
            assert!(b.batch.raw_encoded_bytes <= 4 * 1024 * 1024);
            let parsed: serde_json::Value = serde_json::from_slice(&b.batch.body).unwrap();
            assert_eq!(parsed["streams"].as_array().unwrap().len(), 1);
        }
        router.shutdown().await;
    }

    #[test]
    fn split_encoded_batch_and_partition_bulk_rows_preserve_every_log() {
        let pii = PiiFirewall::compile(&PiiConfig::default()).unwrap();
        let mut enc = OtlpLogBatchEncoder::new("split-test");
        for i in 0..5u64 {
            enc.push_record(
                if i < 3 { b"svc-a" } else { b"svc-b" },
                1_776_000_000_000_000_000 + i,
                9,
                b"INFO",
                format!("row-{i}").as_bytes(),
                &[],
            );
        }
        let (wire, _) = enc.finish().unwrap();

        for (kind, compression) in [
            (DestinationKind::SumoLogic, "none"),
            (DestinationKind::SumoLogic, "gzip"),
            (DestinationKind::DatadogLogs, "none"),
            (DestinationKind::ElasticBulk, "none"),
            (DestinationKind::Opensearch, "gzip"),
            (DestinationKind::Loki, "none"),
            (DestinationKind::Loki, "gzip"),
        ] {
            let cfg = DestinationConfig {
                name: "d".to_owned(),
                kind,
                endpoint: "http://127.0.0.1:9999".to_owned(),
                compression: compression.to_owned(),
                ..Default::default()
            };
            let mut batch = encode_otlp_logs_direct_for_dest(&wire, &pii, &cfg, 1).unwrap();
            if batch.content_encoding.is_none() && compression != "none" {
                (batch.body, batch.content_encoding) = compress_outbound(compression, batch.body);
            }
            let (left, right) = split_encoded_batch(&batch).unwrap();
            assert_eq!(left.event_count, 2, "{kind:?}");
            assert_eq!(right.event_count, 3, "{kind:?}");
            for half in [&left, &right] {
                let raw = decompress_http_body(
                    half.content_encoding.unwrap_or(""),
                    &half.body,
                    half.raw_encoded_bytes,
                )
                .unwrap();
                match kind {
                    DestinationKind::SumoLogic => {
                        let lines: Vec<&str> = std::str::from_utf8(&raw).unwrap().lines().collect();
                        assert_eq!(lines.len(), half.event_count);
                        for line in lines {
                            let _: serde_json::Value = serde_json::from_str(line).unwrap();
                        }
                    }
                    DestinationKind::DatadogLogs => {
                        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                        assert_eq!(v.as_array().unwrap().len(), half.event_count);
                    }
                    DestinationKind::ElasticBulk | DestinationKind::Opensearch => {
                        let lines: Vec<&str> = std::str::from_utf8(&raw).unwrap().lines().collect();
                        assert_eq!(lines.len(), half.event_count * 2);
                        for line in lines {
                            let _: serde_json::Value = serde_json::from_str(line).unwrap();
                        }
                    }
                    DestinationKind::Loki => {
                        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                        let count: usize = v["streams"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|s| s["values"].as_array().unwrap().len())
                            .sum();
                        assert_eq!(count, half.event_count);
                    }
                    _ => {}
                }
            }
        }

        // Partial Elasticsearch bulk partitioning + data-stream create rewrite.
        let es_cfg = DestinationConfig {
            name: "es".to_owned(),
            kind: DestinationKind::ElasticBulk,
            endpoint: "http://127.0.0.1:9200".to_owned(),
            index: "logs-app".to_owned(),
            ..Default::default()
        };
        let bulk = encode_otlp_logs_direct_for_dest(&wire, &pii, &es_cfg, 1).unwrap();
        let parts = vec![bulk.body.clone()];
        let [again, refused] = partition_encoded_bulk_rows(&bulk, &parts, &[1, 4], &[2], true);
        let again = again.unwrap();
        let refused = refused.unwrap();
        assert_eq!(again.event_count, 2);
        assert_eq!(refused.event_count, 1);
        let again_s = std::str::from_utf8(&again.body).unwrap();
        assert!(again_s.contains("{\"create\":{\"_index\":\"logs-app\"}}"));
        assert!(!again_s.contains("{\"index\":"));
        assert!(again_s.contains("row-1") && again_s.contains("row-4"));
        let refused_s = std::str::from_utf8(&refused.body).unwrap();
        assert!(refused_s.contains("{\"index\":{\"_index\":\"logs-app\"}}"));
        assert!(refused_s.contains("row-2"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn syslog_chunk_fast_matches_slow_path_for_datadog_elastic_opensearch_and_loki() {
        let mut corpus = Vec::new();
        let h1 = b"<134>1 2026-04-12T10:00:00Z web-01 checkout 42 - - ";
        let h1_earlier = b"<134>1 2026-04-12T09:59:59.5Z web-01 checkout 42 - - ";
        let h1_next = b"<134>1 2026-04-12T10:00:01.123456Z web-01 checkout 42 - - ";
        let h2 = b"<131>1 2026-04-12T10:00:02Z web-02 billing 99 - - ";
        corpus.extend_from_slice(h1);
        corpus.extend_from_slice(b"first plain alice@example.com\n");
        corpus.extend_from_slice(h1);
        corpus.extend_from_slice(b"second plain \"q\"\\path\r\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"subsecond bob@example.com\n");
        // Empty body & JSON body (must fall back cleanly for Datadog/Elastic/OpenSearch)
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(br#"{"host":"web-01","app_name":"checkout"}"#);
        corpus.extend_from_slice(b"\n");
        // Out-of-order timestamp (must demote Loki fast mode cleanly and sort)
        corpus.extend_from_slice(h1_earlier);
        corpus.extend_from_slice(b"earlier line\n");
        // Switch header/service (multi-stream Loki batch + new cached header)
        corpus.extend_from_slice(h2);
        corpus.extend_from_slice(b"billing line carol@example.com\n");
        corpus.extend_from_slice(h2);
        corpus.extend_from_slice(b"bad utf8 \xff\xfe and ctrl \x01\n");
        for i in 0..20u32 {
            corpus.extend_from_slice(h2);
            corpus.extend(std::iter::repeat_n(b'z', 900));
            corpus.extend_from_slice(format!(" i={i} u=u{i}@example.com\n").as_bytes());
        }

        let pii_cfg = PiiConfig {
            enabled: true,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };

        for (kind, attrs, index) in [
            (DestinationKind::SumoLogic, None, "hallow-logs"),
            (DestinationKind::SumoLogic, Some(""), "hallow-logs"),
            (DestinationKind::DatadogLogs, None, "hallow-logs"),
            (DestinationKind::DatadogLogs, Some(""), "hallow-logs"),
            (DestinationKind::ElasticBulk, None, "logs-${service}"),
            (DestinationKind::Opensearch, None, "os-logs"),
            (DestinationKind::Loki, None, "hallow-logs"),
            (
                DestinationKind::Loki,
                Some("structured_metadata"),
                "hallow-logs",
            ),
        ] {
            let mut cfg = minimal_eligible_config();
            cfg.pii = pii_cfg.clone();
            cfg.destinations.destinations[0] = DestinationConfig {
                name: "out".to_owned(),
                kind,
                endpoint: "http://127.0.0.1:19090".to_owned(),
                signals: vec!["logs".to_owned()],
                attributes_field: attrs.map(str::to_owned),
                index: index.to_owned(),
                batch_max_bytes: 12 * 1024,
                ..Default::default()
            };
            let pii_fast = Arc::new(PiiFirewall::compile(&pii_cfg).unwrap());
            let pii_slow = Arc::new(PiiFirewall::compile(&pii_cfg).unwrap());
            let router_fast = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_slow = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_fast = state_for(&cfg, Arc::clone(&pii_fast), Arc::clone(&router_fast), None);
            let state_slow = state_for(&cfg, Arc::clone(&pii_slow), Arc::clone(&router_slow), None);
            let mut sess_fast = DirectBatchSession::new(&state_fast);
            let mut sess_slow = DirectBatchSession::new(&state_slow);
            assert!(sess_fast.can_fast_syslog(&state_fast), "{kind:?} {attrs:?}");

            let mut rf = Vec::new();
            let used = sess_fast.push_syslog_chunk_fast(
                &corpus,
                1024 * 1024,
                b"syslog",
                &state_fast,
                10_000,
                &mut rf,
            );
            assert_eq!(used, corpus.len(), "{kind:?}");
            let cf = sess_fast.flush_all(&state_fast, &mut rf);

            let mut rs = Vec::new();
            let mut now_ns = 0;
            for line in corpus.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                let frame = line.strip_suffix(b"\r").unwrap_or(line);
                sess_slow.push_syslog_text_at(
                    LogText::unmarked(frame),
                    b"syslog",
                    &state_slow,
                    10_000,
                    &mut now_ns,
                    &mut rs,
                );
            }
            let cs = sess_slow.flush_all(&state_slow, &mut rs);

            assert_eq!(cf, cs, "{kind:?} {attrs:?}");
            assert_eq!(rf.len(), rs.len(), "{kind:?} {attrs:?}");
            for (idx, (f, s)) in rf.iter().zip(&rs).enumerate() {
                assert_eq!(
                    String::from_utf8_lossy(&f.batch.body),
                    String::from_utf8_lossy(&s.batch.body),
                    "{kind:?} {attrs:?} batch {idx}"
                );
            }
            assert_eq!(
                pii_fast.metrics().events_scanned.load(Ordering::Relaxed),
                pii_slow.metrics().events_scanned.load(Ordering::Relaxed),
                "{kind:?} {attrs:?} events_scanned"
            );
            assert_eq!(
                pii_fast.metrics().fields_scanned.load(Ordering::Relaxed),
                pii_slow.metrics().fields_scanned.load(Ordering::Relaxed),
                "{kind:?} {attrs:?} fields_scanned"
            );
            assert_eq!(
                pii_fast.metrics().redactions_total.load(Ordering::Relaxed),
                pii_slow.metrics().redactions_total.load(Ordering::Relaxed),
                "{kind:?} {attrs:?} redactions_total"
            );
            router_fast.shutdown().await;
            router_slow.shutdown().await;
        }
    }

    #[tokio::test]
    async fn mixed_supported_and_unsupported_destinations_route_each_log_once() {
        let mut cfg = minimal_eligible_config();
        let mut custom_wh = DestinationConfig {
            name: "custom_wh".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:19082/logs".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        };
        custom_wh.names.insert("text".to_owned(), "msg".to_owned());
        cfg.destinations.destinations = vec![
            DestinationConfig {
                name: "dd_direct".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: "http://127.0.0.1:19081".to_owned(),
                signals: vec!["logs".to_owned()],
                ..Default::default()
            },
            custom_wh,
        ];
        cfg.destinations.routes = vec![DestinationRouteConfig {
            name: "mixed".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["dd_direct".to_owned(), "custom_wh".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
            ..Default::default()
        }];
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg),
            DirectPathDecision::Active
        );
        let pii = Arc::new(PiiFirewall::compile(&PiiConfig::default()).unwrap());
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, Arc::clone(&pii), Arc::clone(&router), None);
        let plan = state.plan.as_ref().unwrap();
        assert!(!plan.target(0).unwrap().send_as_otlp);
        assert!(plan.target(1).unwrap().send_as_otlp);

        let mut sess = DirectBatchSession::new(&state);
        let mut ready = Vec::new();
        for i in 0..4u64 {
            let line = format!("<134>1 2026-04-12T10:00:0{i}Z h1 app 1 - - mixed-{i}");
            sess.push_syslog_frame(line.as_bytes(), b"syslog", &state, 16, &mut ready);
        }
        sess.flush_all(&state, &mut ready);
        assert_eq!(ready.len(), 2);
        assert_eq!(ready[0].dest_idx, 0);
        assert_eq!(ready[0].batch.content_type, "application/json");
        assert_eq!(ready[0].batch.event_count, 4);
        assert_eq!(ready[1].dest_idx, 1);
        assert_eq!(ready[1].batch.content_type, PROTOBUF);
        assert_eq!(ready[1].batch.event_count, 4);
        router.shutdown().await;
    }

    #[tokio::test]
    async fn sumo_logic_direct_path_enforces_1mb_cap_and_matches_standard_otlp() {
        let ep = "https://collectors.us2.sumologic.com/receiver/v1/http/ZaVnC4_secret_code";
        let pii = Arc::new(
            PiiFirewall::compile(&PiiConfig {
                enabled: true,
                detect_email: true,
                ..Default::default()
            })
            .unwrap(),
        );
        let mut enc = OtlpLogBatchEncoder::new("sumo-direct");
        for i in 0..4u64 {
            let msg = format!("order {i} for alice{i}@example.com \"ok\"\\n");
            enc.push_record(
                b"checkout",
                1_776_000_000_000_000_000 + i,
                17,
                b"ERROR",
                msg.as_bytes(),
                &[(b"host.name", b"web-01"), (b"env", b"prod")],
            );
        }
        let wire = enc.finish().unwrap().0;

        for (name, compression, attrs) in [
            ("sumo_plain", "none", None),
            ("sumo_default_gz", "", None),
            ("sumo_no_attrs", "none", Some("")),
        ] {
            let dcfg = DestinationConfig {
                name: name.to_owned(),
                kind: DestinationKind::SumoLogic,
                endpoint: ep.to_owned(),
                compression: compression.to_owned(),
                attributes_field: attrs.map(str::to_owned),
                ..Default::default()
            };
            let std_batch = encode_standard_path(&wire, &[], 0, &pii, &dcfg, 5).unwrap();
            let mut dir_batch = encode_otlp_logs_direct_for_dest(&wire, &pii, &dcfg, 5).unwrap();
            if dir_batch.content_encoding.is_none() {
                (dir_batch.body, dir_batch.content_encoding) =
                    compress_outbound(dcfg.effective_compression(), dir_batch.body);
            }
            assert_eq!(dir_batch.uri, std_batch.uri, "{name}");
            assert_eq!(dir_batch.content_type, "application/x-ndjson", "{name}");
            assert_eq!(dir_batch.content_type, std_batch.content_type, "{name}");
            assert_eq!(
                dir_batch.content_encoding, std_batch.content_encoding,
                "{name}"
            );
            assert_eq!(dir_batch.event_count, std_batch.event_count, "{name}");
            assert_eq!(dir_batch.body, std_batch.body, "{name}");
        }

        // Direct path 1,000,000-byte uncompressed cap rolls back cleanly and splits oversized runs.
        let mut cfg = minimal_eligible_config();
        cfg.destinations.destinations[0] = DestinationConfig {
            name: "sumo_cap".to_owned(),
            kind: DestinationKind::SumoLogic,
            endpoint: ep.to_owned(),
            signals: vec!["logs".to_owned()],
            compression: "none".to_owned(),
            batch_max_bytes: 2 * 1024 * 1024,
            ..Default::default()
        };
        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
        let state = state_for(&cfg, Arc::clone(&pii), Arc::clone(&router), None);
        let mut sess = DirectBatchSession::new(&state);
        let mut ready = Vec::new();
        let small = "s".repeat(150_000);
        let big = "a".repeat(900_000);
        for (i, payload) in [(0u64, &small), (1, &big), (2, &small)] {
            let rec = DirectLogRecord {
                timestamp_ns: 1_776_000_000_000_000_000 + i,
                severity_number: 9,
                severity_text: b"INFO",
                service_name: b"svc",
                body: payload.as_bytes(),
            };
            sess.push_record(&rec, &LogFields::default(), &state, &mut ready);
        }
        sess.flush_all(&state, &mut ready);
        assert_eq!(ready.len(), 3);
        assert_eq!(ready.iter().map(|b| b.batch.event_count).sum::<usize>(), 3);
        for b in &ready {
            assert_eq!(b.batch.content_type, "application/x-ndjson");
            assert_eq!(b.batch.event_count, 1);
            assert!(b.batch.raw_encoded_bytes <= 1_000_000);
            let text = std::str::from_utf8(&b.batch.body).unwrap();
            assert_eq!(text.lines().count(), 1);
            let _: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
        }
        router.shutdown().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn syslog_chunk_fast_with_archive_matches_general_path_all_cases() {
        let (cold_masked, cold_masked_worker, cold_masked_dir) =
            spawn_test_archive("fast-masked", false);
        let (cold_raw, cold_raw_worker, cold_raw_dir) = spawn_test_archive("fast-raw", true);

        let pii_off = PiiConfig {
            enabled: false,
            ..Default::default()
        };
        let pii_email = PiiConfig {
            enabled: true,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };
        let pii_drop = PiiConfig {
            default_action: PiiAction::DropField,
            ..pii_email.clone()
        };
        let pii_keep4 = PiiConfig {
            mask_keep_last: 4,
            ..pii_email.clone()
        };
        let pii_email_ssn = PiiConfig {
            detect_ssn: true,
            ..pii_email.clone()
        };

        // 1. Verify fast_plan eligibility with archive: raw + masking on stays on general path;
        //    raw + masking off and masked + email-only/off use fast path.
        for (archive_raw, pii_cfg, want_fast) in [
            (false, &pii_off, true),
            (true, &pii_off, true),
            (false, &pii_email, true),
            (false, &pii_drop, true),
            (false, &pii_keep4, true),
            (true, &pii_email, false),
            (false, &pii_email_ssn, false),
        ] {
            let mut cfg = minimal_eligible_config();
            cfg.cold_tap.enabled = true;
            cfg.cold_tap.archive_raw = archive_raw;
            cfg.pii = pii_cfg.clone();
            let pii = Arc::new(PiiFirewall::compile(pii_cfg).unwrap());
            let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let archive = if archive_raw {
                cold_raw.logs()
            } else {
                cold_masked.logs()
            };
            let state = state_with_taps(
                &cfg,
                pii,
                Arc::clone(&router),
                LogTaps {
                    archive: Some(archive),
                    ..Default::default()
                },
            );
            let sess = DirectBatchSession::new(&state);
            assert_eq!(
                sess.can_fast_syslog(&state),
                want_fast,
                "archive_raw={archive_raw} pii={pii_cfg:?}"
            );
            router.shutdown().await;
        }

        // 2. Build a corpus exercising every fast-path and fallback header/body case.
        let mut corpus = Vec::new();
        let h1 = b"<134>1 2026-04-12T10:00:00Z web-01 checkout-api 4242 - - ";
        let h1_frac1 = b"<134>1 2026-04-12T10:00:00.000001Z web-01 checkout-api 4242 - - ";
        let h1_frac2 = b"<134>1 2026-04-12T10:00:00.999999999z web-01 checkout-api 4242 - - ";
        let h1_next = b"<134>1 2026-04-12T10:00:01Z web-01 checkout-api 4242 - - ";
        let h1_old = b"<134>1 1999-12-31T23:59:59Z web-01 checkout-api 4242 - - ";
        let h1_off = b"<134>1 2026-04-12T10:00:01+02:00 web-01 checkout-api 4242 - - ";
        let h2 = b"<131>1 2026-04-12T10:00:01.5Z web-02 billing-svc 99 msg7 - ";
        let h_pri1 = b"<0>1 2026-04-12T10:00:02Z h0 emerg 1 - - ";
        let h_pri2 = b"<14>1 2026-04-12T10:00:02Z h14 info-svc 2 - - ";
        let h_pri3 = b"<191>1 2026-04-12T10:00:02Z h191 dbg-svc 3 - - ";
        let h_dash = b"<134>1 2026-04-12T10:00:02Z - - - - - ";
        let h_spaces = b"<134>1 2026-04-12T10:00:02Z  host-sp  svc-sp  10  m1  -  ";
        let h_bad_host = b"<134>1 2026-04-12T10:00:02Z host\xff bad-host-svc 1 - - ";

        corpus.extend_from_slice(b"\n\r\n");
        corpus.extend_from_slice(h1);
        corpus.extend_from_slice(b"plain first line\n");
        corpus.extend_from_slice(h1);
        corpus.extend_from_slice(b"same second crlf\r\n");
        corpus.extend_from_slice(h1_frac1);
        corpus.extend_from_slice(b"subsecond 1\n");
        corpus.extend_from_slice(h1_frac2);
        corpus.extend_from_slice(b"lowercase z subsecond 2\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"\n");
        corpus.extend_from_slice(b"<134>1 2026-04-12T10:00:01Z web-01 checkout-api 4242 - -\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"double cr\r\r\n");
        corpus.extend_from_slice(h1_old);
        corpus.extend_from_slice(b"pre-2001 ts\n");
        corpus.extend_from_slice(h1_off);
        corpus.extend_from_slice(b"offset ts\n");
        let hdr_variants: [&[u8]; 6] = [h_pri1, h_pri2, h_pri3, h_dash, h_spaces, h_bad_host];
        for hdr in hdr_variants {
            corpus.extend_from_slice(hdr);
            corpus.extend_from_slice(b"hdr variant plain\n");
            corpus.extend_from_slice(hdr);
            corpus.extend_from_slice(b"hdr variant user=ann@example.com\n");
        }
        // Quotes, escapes, control chars, UTF-8, invalid UTF-8, BOM, SD, email in host, RFC 3164.
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"quote=\"a\\b\" and email=\"foo\\nbob@example.com\" end\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"tab\tctrl\x00\x01\x1f end\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice("utf8 caf\u{e9} \u{1f600} alice@example.com\n".as_bytes());
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"bad utf8 \xff\xfe alice@example.com\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"\xef\xbb\xbfbom body\n");
        corpus.extend_from_slice(
            b"<134>1 2026-04-12T10:00:01Z web-01 checkout-api 4242 - [sd k=\"v\"] with sd\n",
        );
        corpus.extend_from_slice(
            b"<134>1 2026-04-12T10:00:01Z u@e.co checkout-api 4242 - - email in host\n",
        );
        corpus.extend_from_slice(b"<+13>1 2026-04-12T10:00:01Z web-01 api 7 - - plus pri\n");
        corpus.extend_from_slice(b"<134>May  1 12:00:00 h3 sshd[5]: bsd line a@b.co\n");

        // Emails at block boundaries, %20, %40, non-email @, multiple emails.
        for pad in [0usize, 1, 55, 62, 63, 64, 65, 126, 127, 128, 1000, 3050] {
            corpus.extend_from_slice(h1_next);
            corpus.extend(std::iter::repeat_n(b'x', pad));
            corpus.extend_from_slice(b" a.b+c@example.com tail\n");
        }
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"user=a%20b@example.com non=a@b@example.com ok=a@b\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"web=bob%40example.org after=ann@example.com\n");
        corpus.extend_from_slice(h1_next);
        corpus.extend_from_slice(b"a@b.co c@d.co e@f.co g@h.co i@j.co\n");

        // Return to h1, switch to h2, long body, and repeated medium lines.
        corpus.extend_from_slice(h2);
        corpus.extend(std::iter::repeat_n(b'm', 10_000));
        corpus.extend_from_slice(b"\n");
        for i in 0..24u32 {
            corpus.extend_from_slice(h2);
            corpus.extend(std::iter::repeat_n(b'p', 950));
            corpus.extend_from_slice(format!(" req={i} user=u{i}@example.com\n").as_bytes());
        }
        let complete_len = corpus.len();
        corpus.extend_from_slice(h2);
        corpus.extend_from_slice(b"incomplete trailing line without newline");

        // 3. Compare fast vs slow across PII configs, archive_raw (when pii off), default_service,
        //    and all fast-path destination formats with small dest limits (different from archive).
        let format_cases = [
            (
                DestinationKind::Webhook,
                None,
                "hallow-logs",
                8 * 1024,
                10_000,
            ),
            (
                DestinationKind::Webhook,
                Some(""),
                "hallow-logs",
                8 * 1024,
                3,
            ),
            (
                DestinationKind::SumoLogic,
                None,
                "hallow-logs",
                12 * 1024,
                10_000,
            ),
            (
                DestinationKind::DatadogLogs,
                None,
                "hallow-logs",
                12 * 1024,
                10_000,
            ),
            (
                DestinationKind::ElasticBulk,
                None,
                "logs-${service}",
                12 * 1024,
                10_000,
            ),
            (
                DestinationKind::Opensearch,
                None,
                "os-logs",
                12 * 1024,
                10_000,
            ),
            (
                DestinationKind::Loki,
                None,
                "hallow-logs",
                12 * 1024,
                10_000,
            ),
        ];
        let pii_cases = [
            ("off", &pii_off, false, b"syslog".as_slice()),
            ("off_raw", &pii_off, true, b"syslog".as_slice()),
            ("email", &pii_email, false, b"ops@example.com".as_slice()),
            ("drop", &pii_drop, false, b"ops@example.com".as_slice()),
            ("keep4", &pii_keep4, false, b"syslog".as_slice()),
        ];
        for (pii_name, pii_cfg, archive_raw, def_svc) in pii_cases {
            for (kind, attrs, index, dest_max_bytes, source_max_rows) in format_cases {
                if pii_name != "email" && kind != DestinationKind::Webhook {
                    continue;
                }
                let mut cfg = minimal_eligible_config();
                cfg.cold_tap.enabled = true;
                cfg.cold_tap.archive_raw = archive_raw;
                cfg.pii = pii_cfg.clone();
                cfg.destinations.destinations[0] = DestinationConfig {
                    name: "out".to_owned(),
                    kind,
                    endpoint: "http://127.0.0.1:19090".to_owned(),
                    signals: vec!["logs".to_owned()],
                    attributes_field: attrs.map(str::to_owned),
                    index: index.to_owned(),
                    batch_max_bytes: dest_max_bytes,
                    ..Default::default()
                };
                let pii_fast = Arc::new(PiiFirewall::compile(pii_cfg).unwrap());
                let pii_slow = Arc::new(PiiFirewall::compile(pii_cfg).unwrap());
                let router_fast = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let router_slow = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let arch = if archive_raw {
                    cold_raw.logs()
                } else {
                    cold_masked.logs()
                };
                let state_fast = state_with_taps(
                    &cfg,
                    Arc::clone(&pii_fast),
                    Arc::clone(&router_fast),
                    LogTaps {
                        archive: Some(arch.clone()),
                        ..Default::default()
                    },
                );
                let state_slow = state_with_taps(
                    &cfg,
                    Arc::clone(&pii_slow),
                    Arc::clone(&router_slow),
                    LogTaps {
                        archive: Some(arch),
                        ..Default::default()
                    },
                );
                let pool = Arc::new(BufferPool::new(8, 16 * 1024, 64 * 1024));
                let mut sess_fast =
                    DirectBatchSession::new_with_pool(&state_fast, Some(Arc::clone(&pool)));
                let mut sess_slow = DirectBatchSession::new(&state_slow);
                assert!(sess_fast.can_fast_syslog(&state_fast));

                let mut ready_fast = Vec::new();
                let used = sess_fast.push_syslog_chunk_fast(
                    &corpus,
                    1024 * 1024,
                    def_svc,
                    &state_fast,
                    source_max_rows,
                    &mut ready_fast,
                );
                assert_eq!(used, complete_len);
                // When source_max_rows is tiny, destination flushed mid-chunk while archive stayed buffered.
                if source_max_rows == 3 {
                    assert!(sess_fast.has_buffered());
                }
                let counts_fast = sess_fast.flush_all(&state_fast, &mut ready_fast);

                let mut ready_slow = Vec::new();
                let mut now_ns = 0;
                for raw_line in corpus[..complete_len].split(|&b| b == b'\n') {
                    let frame = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
                    if frame.is_empty() {
                        continue;
                    }
                    sess_slow.push_syslog_text_at(
                        LogText::unmarked(frame),
                        def_svc,
                        &state_slow,
                        source_max_rows,
                        &mut now_ns,
                        &mut ready_slow,
                    );
                }
                let counts_slow = sess_slow.flush_all(&state_slow, &mut ready_slow);

                let label = format!("{pii_name} {kind:?} attrs={attrs:?} rows={source_max_rows}");
                assert_fast_matches_slow(
                    &label,
                    &state_fast,
                    counts_fast,
                    counts_slow,
                    &ready_fast,
                    &ready_slow,
                    &pii_fast,
                    &pii_slow,
                );
                assert!(
                    ready_fast
                        .iter()
                        .any(|b| state_fast.archive_for(b).is_some()),
                    "{label}: expected archive batch"
                );
                // Verify sort_batches puts archive batches first without dropping any batch.
                let mut sorted = ready_fast.clone();
                state_fast.sort_batches(&mut sorted);
                let first_dest = sorted
                    .iter()
                    .position(|b| state_fast.archive_for(b).is_none())
                    .unwrap_or(sorted.len());
                assert!(
                    sorted[first_dest..]
                        .iter()
                        .all(|b| state_fast.archive_for(b).is_none()),
                    "{label}: sort_batches ordering"
                );

                router_fast.shutdown().await;
                router_slow.shutdown().await;
            }
        }

        // 4. Multi-batch full 256 KiB archive & destination batches: exercise BOTH "archive fills
        //    first" (Webhook without attrs) and "destination fills first" (Webhook with attrs),
        //    pooled buffer reuse without growing past DEFAULT_OUT_POOL_BUF_BYTES, >64 services
        //    OtlpGroups table clear + generation bump, and real ColdTapHandle delivery.
        let mut delivered_logs = 0u64;
        for attrs in [Some(String::new()), None] {
            let mut cfg = minimal_eligible_config();
            cfg.cold_tap.enabled = true;
            cfg.pii = pii_email.clone();
            cfg.destinations.destinations[0].attributes_field = attrs.clone();
            cfg.destinations.destinations[0].batch_max_bytes = 256 * 1024;
            let pii_fast = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_slow = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_fast = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_slow = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_fast = state_with_taps(
                &cfg,
                Arc::clone(&pii_fast),
                Arc::clone(&router_fast),
                LogTaps {
                    archive: Some(cold_masked.logs()),
                    ..Default::default()
                },
            );
            let state_slow = state_with_taps(
                &cfg,
                Arc::clone(&pii_slow),
                Arc::clone(&router_slow),
                LogTaps {
                    archive: Some(cold_masked.logs()),
                    ..Default::default()
                },
            );
            let archive_idx = state_fast.plan.as_ref().unwrap().archive.unwrap();
            let pool = Arc::new(BufferPool::new(
                8,
                DEFAULT_OUT_POOL_BUF_BYTES,
                DEFAULT_OUT_POOL_MAX_RETAIN,
            ));
            let mut sess_fast =
                DirectBatchSession::new_with_pool(&state_fast, Some(Arc::clone(&pool)));
            let mut sess_slow = DirectBatchSession::new(&state_slow);

            let mut chunk = Vec::new();
            for i in 0..450u32 {
                chunk.extend_from_slice(h1);
                chunk.extend(std::iter::repeat_n(b'k', 550));
                if i.is_multiple_of(10) {
                    chunk.extend_from_slice(format!(" i={i} u=a{i}@example.com\n").as_bytes());
                } else {
                    chunk.extend_from_slice(format!(" i={i} ok\n").as_bytes());
                }
            }
            // Add >64 distinct services in round 2 to trigger OtlpGroups eviction + generation bump,
            // then return to h1 to verify cached header group re-resolution.
            let mut many_services = Vec::new();
            for svc_i in 0..70u32 {
                many_services.extend_from_slice(
                    format!("<134>1 2026-04-12T10:00:05Z h1 svc-{svc_i:02} 1 - - msg-{svc_i}\n")
                        .as_bytes(),
                );
            }
            many_services.extend_from_slice(&chunk);

            let rounds: [&[u8]; 3] = [&chunk, &many_services, &chunk];
            for (round, data) in rounds.iter().enumerate() {
                let mut rf = Vec::new();
                let used = sess_fast.push_syslog_chunk_fast(
                    data,
                    1024 * 1024,
                    b"syslog",
                    &state_fast,
                    10_000,
                    &mut rf,
                );
                assert_eq!(used, data.len());
                let cf = sess_fast.take_counts(&state_fast);

                let mut rs = Vec::new();
                let mut now_ns = 0;
                for line in data.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                    sess_slow.push_syslog_text_at(
                        LogText::unmarked(line),
                        b"syslog",
                        &state_slow,
                        10_000,
                        &mut now_ns,
                        &mut rs,
                    );
                }
                let cs = sess_slow.take_counts(&state_slow);
                assert_fast_matches_slow(
                    &format!("full attrs={attrs:?} round={round}"),
                    &state_fast,
                    cf,
                    cs,
                    &rf,
                    &rs,
                    &pii_fast,
                    &pii_slow,
                );
                // Steady-state archive buffer must fit within the pooled size without growing.
                if round >= 1 && sess_fast.buffers[archive_idx].rows > 0 {
                    assert_eq!(
                        sess_fast.buffers[archive_idx].buf.capacity(),
                        DEFAULT_OUT_POOL_BUF_BYTES
                    );
                }
                for batch in rf {
                    if state_fast.archive_for(&batch).is_some() {
                        delivered_logs += batch.batch.event_count as u64;
                        state_fast.deliver(batch).await;
                    }
                }
            }
            let mut rf = Vec::new();
            let mut rs = Vec::new();
            let cf = sess_fast.flush_all(&state_fast, &mut rf);
            let cs = sess_slow.flush_all(&state_slow, &mut rs);
            assert_fast_matches_slow(
                &format!("full flush attrs={attrs:?}"),
                &state_fast,
                cf,
                cs,
                &rf,
                &rs,
                &pii_fast,
                &pii_slow,
            );
            for batch in rf {
                if state_fast.archive_for(&batch).is_some() {
                    delivered_logs += batch.batch.event_count as u64;
                    state_fast.deliver(batch).await;
                }
            }
            sess_fast.reset_for_reuse();
            assert_eq!(sess_fast.fast_header.archive.archive_idx, None);
            assert!(pool.stats().reused > 0, "attrs={attrs:?} pool reuse");
            router_fast.shutdown().await;
            router_slow.shutdown().await;
        }

        // 5. Non-syslog and timestamp-less lines fall back cleanly for both destination and archive
        //    while preserving arrival order, masking, fields, and PII counts.
        {
            let mut cfg = minimal_eligible_config();
            cfg.cold_tap.enabled = true;
            cfg.pii = pii_email.clone();
            let pii_fast = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_slow = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_fast = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_slow = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_fast = state_with_taps(
                &cfg,
                Arc::clone(&pii_fast),
                Arc::clone(&router_fast),
                LogTaps {
                    archive: Some(cold_masked.logs()),
                    ..Default::default()
                },
            );
            let state_slow = state_with_taps(
                &cfg,
                Arc::clone(&pii_slow),
                Arc::clone(&router_slow),
                LogTaps {
                    archive: Some(cold_masked.logs()),
                    ..Default::default()
                },
            );
            let mut mixed = Vec::new();
            mixed.extend_from_slice(h1);
            mixed.extend_from_slice(b"before plain ok\n");
            mixed.extend_from_slice(b"plain non-syslog line with user=raw@example.com\n");
            mixed.extend_from_slice(
                b"<134>1 - web-01 checkout-api 4242 - - dash ts user=dash@example.com\n",
            );
            mixed.extend_from_slice(h1);
            mixed.extend_from_slice(b"after plain user=end@example.com\n");

            let mut sess_fast = DirectBatchSession::new(&state_fast);
            let mut sess_slow = DirectBatchSession::new(&state_slow);
            let mut rf = Vec::new();
            let used = sess_fast.push_syslog_chunk_fast(
                &mixed,
                1024 * 1024,
                b"syslog",
                &state_fast,
                1000,
                &mut rf,
            );
            assert_eq!(used, mixed.len());
            let cf = sess_fast.flush_all(&state_fast, &mut rf);

            let mut rs = Vec::new();
            let mut now_ns = 0;
            for line in mixed.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
                sess_slow.push_syslog_text_at(
                    LogText::unmarked(line),
                    b"syslog",
                    &state_slow,
                    1000,
                    &mut now_ns,
                    &mut rs,
                );
            }
            let cs = sess_slow.flush_all(&state_slow, &mut rs);

            assert_eq!(cf, cs);
            assert_eq!(rf.len(), rs.len());
            assert_eq!(rf.len(), 2);
            assert_eq!(
                pii_fast.metrics().events_scanned.load(Ordering::Relaxed),
                pii_slow.metrics().events_scanned.load(Ordering::Relaxed)
            );
            assert_eq!(
                pii_fast.metrics().fields_scanned.load(Ordering::Relaxed),
                pii_slow.metrics().fields_scanned.load(Ordering::Relaxed)
            );
            assert_eq!(
                pii_fast.metrics().redactions_total.load(Ordering::Relaxed),
                pii_slow.metrics().redactions_total.load(Ordering::Relaxed)
            );
            for (f, s) in rf.iter().zip(&rs) {
                assert_eq!(f.dest_idx, s.dest_idx);
                assert_eq!(f.batch.event_count, s.batch.event_count);
                if state_fast.archive_for(f).is_some() {
                    let decode_otlp = |wire: &[u8]| {
                        let mut rows = Vec::new();
                        scan_export_logs_request(wire, |log| {
                            assert!(log.time_unix_nano > 0);
                            assert_eq!(log.time_unix_nano, log.observed_time_unix_nano);
                            assert!(
                                !String::from_utf8_lossy(log.body).contains("@example.com"),
                                "unmasked archive body"
                            );
                            rows.push((
                                log.service_name.to_vec(),
                                log.severity_number,
                                log.severity_text.to_vec(),
                                log.body.to_vec(),
                                log.raw_attributes.to_vec(),
                                log.raw_resource.to_vec(),
                                log.raw_scope.to_vec(),
                            ));
                        })
                        .unwrap();
                        rows
                    };
                    assert_eq!(decode_otlp(&f.batch.body), decode_otlp(&s.batch.body));
                } else {
                    let decode_json = |raw: &[u8]| {
                        let mut arr: Vec<serde_json::Value> = serde_json::from_slice(raw).unwrap();
                        for row in &mut arr {
                            let obj = row.as_object_mut().unwrap();
                            assert!(obj["timestamp_ns"].as_u64().unwrap() > 0);
                            assert!(
                                !obj["body"].as_str().unwrap().contains("@example.com"),
                                "unmasked dest body"
                            );
                            obj.remove("timestamp_ns");
                        }
                        arr
                    };
                    assert_eq!(decode_json(&f.batch.body), decode_json(&s.batch.body));
                }
            }
            router_fast.shutdown().await;
            router_slow.shutdown().await;
        }

        let cold_metrics = Arc::clone(cold_masked.metrics());
        drop(cold_masked);
        cold_masked_worker.await.unwrap();
        drop(cold_raw);
        cold_raw_worker.await.unwrap();
        assert_eq!(
            cold_metrics.logs_written.load(Ordering::Relaxed),
            delivered_logs
        );
        assert_eq!(cold_metrics.failed_flushes.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&cold_masked_dir);
        let _ = std::fs::remove_dir_all(&cold_raw_dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn syslog_chunk_fast_with_archive_chunk_splits_and_size_limit() {
        const MAX_LINE: usize = 256;
        let (cold, cold_worker, cold_dir) = spawn_test_archive("fast-splits", false);
        let mut cfg = minimal_eligible_config();
        cfg.cold_tap.enabled = true;
        cfg.pii = PiiConfig {
            enabled: true,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };
        cfg.destinations.destinations[0].batch_max_bytes = 4 * 1024;

        let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());

        // Build a stream with lines right up to max_line_bytes = 256 (including exact 255 & 256
        // with both LF and CRLF), emails, quotes, invalid UTF-8, control chars, empty body,
        // header switch, RFC 3164, and header-email fallback.
        let hdr = b"<134>1 2026-04-12T10:00:00Z h1 svc-a 1 - - ";
        let exact_body_len = MAX_LINE - hdr.len();
        let mut stream = Vec::new();
        stream.extend_from_slice(hdr);
        stream.extend(std::iter::repeat_n(b'a', exact_body_len - 1));
        stream.push(b'\n');
        stream.extend_from_slice(hdr);
        stream.extend(std::iter::repeat_n(b'b', exact_body_len));
        stream.push(b'\n');
        stream.extend_from_slice(hdr);
        stream.extend(std::iter::repeat_n(b'c', exact_body_len - 18));
        stream.extend_from_slice(b" a@example.com ok!");
        stream.extend_from_slice(b"\r\n");
        stream.extend_from_slice(hdr);
        stream.extend_from_slice(b"quote=\"x\" \\ bad=\xff\xfe ctrl=\x01\t alice@example.com\n");
        stream.extend_from_slice(hdr);
        stream.extend_from_slice(b"\n");
        stream.extend_from_slice(b"<131>1 2026-04-12T10:00:01Z h2 svc-b 2 - - switched\n");
        stream.extend_from_slice(b"<134>May  1 12:00:00 h3 sshd[5]: bsd bob@example.com\n");
        stream.extend_from_slice(
            b"<134>1 2026-04-12T10:00:01Z u@e.co svc-a 1 - - email in host fallback\n",
        );
        stream.extend_from_slice(hdr);
        stream.extend_from_slice(b"back to svc-a final\n");

        // Reference output from the general path.
        let pii_ref = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let state_ref = state_with_taps(
            &cfg,
            Arc::clone(&pii_ref),
            Arc::clone(&router),
            LogTaps {
                archive: Some(cold.logs()),
                ..Default::default()
            },
        );
        let mut sess_ref = DirectBatchSession::new(&state_ref);
        let mut ready_ref = Vec::new();
        let mut now_ns = 0;
        for line in stream.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let frame = line.strip_suffix(b"\r").unwrap_or(line);
            sess_ref.push_syslog_text_at(
                LogText::unmarked(frame),
                b"syslog",
                &state_ref,
                1000,
                &mut now_ns,
                &mut ready_ref,
            );
        }
        let counts_ref = sess_ref.flush_all(&state_ref, &mut ready_ref);

        // 1. Fixed chunk sizes down to 1 byte.
        for step in [1usize, 2, 7, 13, 31, 64, 127, 256, stream.len()] {
            let pii_fast = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let state_fast = state_with_taps(
                &cfg,
                Arc::clone(&pii_fast),
                Arc::clone(&router),
                LogTaps {
                    archive: Some(cold.logs()),
                    ..Default::default()
                },
            );
            let mut sess_fast = DirectBatchSession::new(&state_fast);
            let mut ready_fast = Vec::new();
            let mut carry = Vec::new();
            for chunk in stream.chunks(step) {
                carry.extend_from_slice(chunk);
                let used = sess_fast.push_syslog_chunk_fast(
                    &carry,
                    MAX_LINE,
                    b"syslog",
                    &state_fast,
                    1000,
                    &mut ready_fast,
                );
                carry.drain(..used);
            }
            assert!(carry.is_empty(), "step={step} left unconsumed bytes");
            let counts_fast = sess_fast.flush_all(&state_fast, &mut ready_fast);
            assert_fast_matches_slow(
                &format!("chunk step={step}"),
                &state_fast,
                counts_fast,
                counts_ref,
                &ready_fast,
                &ready_ref,
                &pii_fast,
                &pii_ref,
            );
        }

        // 2. Two-part split at EVERY byte boundary across a multi-header/mixed slice.
        let mut short_stream = Vec::new();
        short_stream.extend_from_slice(hdr);
        short_stream.extend_from_slice(b"first plain\n");
        short_stream.extend_from_slice(hdr);
        short_stream.extend_from_slice(b"mail a@example.com \"q\"\r\n");
        short_stream.extend_from_slice(hdr);
        short_stream.extend_from_slice(b"bad\xff\x01\n");
        short_stream.extend_from_slice(b"<131>1 2026-04-12T10:00:01Z h2 svc-b 2 - - other\n");

        let pii_short_ref = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let state_short_ref = state_with_taps(
            &cfg,
            Arc::clone(&pii_short_ref),
            Arc::clone(&router),
            LogTaps {
                archive: Some(cold.logs()),
                ..Default::default()
            },
        );
        let mut sess_short_ref = DirectBatchSession::new(&state_short_ref);
        let mut ready_short_ref = Vec::new();
        let mut now_ns = 0;
        for line in short_stream
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
        {
            let frame = line.strip_suffix(b"\r").unwrap_or(line);
            sess_short_ref.push_syslog_text_at(
                LogText::unmarked(frame),
                b"syslog",
                &state_short_ref,
                1000,
                &mut now_ns,
                &mut ready_short_ref,
            );
        }
        let counts_short_ref = sess_short_ref.flush_all(&state_short_ref, &mut ready_short_ref);

        for split in 1..short_stream.len() {
            let pii_fast = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let state_fast = state_with_taps(
                &cfg,
                Arc::clone(&pii_fast),
                Arc::clone(&router),
                LogTaps {
                    archive: Some(cold.logs()),
                    ..Default::default()
                },
            );
            let mut sess_fast = DirectBatchSession::new(&state_fast);
            let mut ready_fast = Vec::new();
            let mut carry = Vec::new();
            for part in [&short_stream[..split], &short_stream[split..]] {
                carry.extend_from_slice(part);
                let used = sess_fast.push_syslog_chunk_fast(
                    &carry,
                    MAX_LINE,
                    b"syslog",
                    &state_fast,
                    1000,
                    &mut ready_fast,
                );
                carry.drain(..used);
            }
            assert!(carry.is_empty(), "split={split} left unconsumed bytes");
            let counts_fast = sess_fast.flush_all(&state_fast, &mut ready_fast);
            assert_fast_matches_slow(
                &format!("split={split}"),
                &state_fast,
                counts_fast,
                counts_short_ref,
                &ready_fast,
                &ready_short_ref,
                &pii_fast,
                &pii_short_ref,
            );
        }

        // 3. A line 1 byte over max_line_bytes stops the fast path cleanly right before it
        //    without losing or doubling the preceding lines in destination or archive.
        let mut over = Vec::new();
        over.extend_from_slice(hdr);
        over.extend_from_slice(b"before oversized\n");
        let over_at = over.len();
        over.extend_from_slice(hdr);
        over.extend(std::iter::repeat_n(b'z', exact_body_len + 1));
        over.push(b'\n');
        let pii_over = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let state_over = state_with_taps(
            &cfg,
            Arc::clone(&pii_over),
            Arc::clone(&router),
            LogTaps {
                archive: Some(cold.logs()),
                ..Default::default()
            },
        );
        let mut sess_over = DirectBatchSession::new(&state_over);
        let mut ready_over = Vec::new();
        let used = sess_over.push_syslog_chunk_fast(
            &over,
            MAX_LINE,
            b"syslog",
            &state_over,
            1000,
            &mut ready_over,
        );
        assert_eq!(used, over_at);
        let counts_over = sess_over.flush_all(&state_over, &mut ready_over);
        assert_eq!([counts_over.received, counts_over.sent], [1, 1]);
        assert_eq!(ready_over.len(), 2);
        assert_eq!(ready_over[0].batch.event_count, 1);
        assert_eq!(ready_over[1].batch.event_count, 1);

        // 4. An octet-counted frame stops the fast path cleanly at its leading digit without
        //    losing or doubling preceding records in destination or archive.
        let mut octet = Vec::new();
        octet.extend_from_slice(hdr);
        octet.extend_from_slice(b"before octet\n");
        let octet_at = octet.len();
        let counted_msg = b"<134>1 2026-04-12T10:00:02Z h1 svc-a 1 - - counted";
        octet.extend_from_slice(format!("{} ", counted_msg.len()).as_bytes());
        octet.extend_from_slice(counted_msg);
        let pii_oct = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
        let state_oct = state_with_taps(
            &cfg,
            Arc::clone(&pii_oct),
            Arc::clone(&router),
            LogTaps {
                archive: Some(cold.logs()),
                ..Default::default()
            },
        );
        let mut sess_oct = DirectBatchSession::new(&state_oct);
        let mut ready_oct = Vec::new();
        let used_oct = sess_oct.push_syslog_chunk_fast(
            &octet,
            MAX_LINE,
            b"syslog",
            &state_oct,
            1000,
            &mut ready_oct,
        );
        assert_eq!(used_oct, octet_at);
        assert!(sess_oct.has_buffered());
        let counts_oct = sess_oct.flush_all(&state_oct, &mut ready_oct);
        assert_eq!([counts_oct.received, counts_oct.sent], [1, 1]);
        assert_eq!(ready_oct.len(), 2);
        let archive_batch = ready_oct
            .iter()
            .find(|b| state_oct.archive_for(b).is_some())
            .unwrap();
        assert_eq!(archive_batch.batch.event_count, 1);
        assert!(
            !state_oct
                .archive_for(archive_batch)
                .unwrap()
                .would_refuse(1)
        );

        router.shutdown().await;
        drop(cold);
        cold_worker.await.unwrap();
        let _ = std::fs::remove_dir_all(&cold_dir);
    }

    #[derive(serde::Deserialize)]
    struct DirectFixtureFile {
        id: String,
        tests: Vec<DirectFixtureCase>,
    }

    #[derive(serde::Deserialize)]
    struct DirectFixtureCase {
        sample: String,
    }

    struct DirectTestRng(u64);

    impl DirectTestRng {
        const fn new(seed: u64) -> Self {
            Self(seed)
        }
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % (n as u64)).unwrap_or(0)
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[self.below(items.len())]
        }
    }

    fn pin_empty_batch_uids(
        sess_a: &mut DirectBatchSession,
        sess_b: &mut DirectBatchSession,
        next_uid: &mut u64,
    ) {
        for (a, b) in sess_a.buffers.iter_mut().zip(sess_b.buffers.iter_mut()) {
            if a.rows == 0 && b.rows == 0 {
                *next_uid += 1;
                a.batch_uid = *next_uid;
                b.batch_uid = *next_uid;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn assert_direct_types_batches_equal(
        label: &str,
        counts_direct: LogCounts,
        counts_tape: LogCounts,
        ready_direct: &[ReadyDirectBatch],
        ready_tape: &[ReadyDirectBatch],
        pii_direct: &PiiFirewall,
        pii_tape: &PiiFirewall,
        state_direct: &DirectLogState,
        state_tape: &DirectLogState,
    ) {
        assert_eq!(counts_direct, counts_tape, "{label}: counts");
        assert_eq!(ready_direct.len(), ready_tape.len(), "{label}: batch count");
        for (idx, (f, s)) in ready_direct.iter().zip(ready_tape).enumerate() {
            assert_eq!(f.dest_idx, s.dest_idx, "{label} batch {idx}: dest_idx");
            assert_eq!(f.batch.uri, s.batch.uri, "{label} batch {idx}: uri");
            assert_eq!(
                f.batch.content_type, s.batch.content_type,
                "{label} batch {idx}: content_type"
            );
            assert_eq!(
                f.batch.event_count, s.batch.event_count,
                "{label} batch {idx}: event_count"
            );
            assert_eq!(
                f.batch.raw_encoded_bytes, s.batch.raw_encoded_bytes,
                "{label} batch {idx}: raw_encoded_bytes"
            );
            if f.batch.body != s.batch.body {
                let diff_at = f
                    .batch
                    .body
                    .iter()
                    .zip(s.batch.body.iter())
                    .position(|(a, b)| a != b)
                    .unwrap_or_else(|| f.batch.body.len().min(s.batch.body.len()));
                let lo = diff_at.saturating_sub(60);
                let hi_f = (diff_at + 120).min(f.batch.body.len());
                let hi_s = (diff_at + 120).min(s.batch.body.len());
                assert_eq!(
                    f.batch.body,
                    s.batch.body,
                    "{label} batch {idx} (dest_idx={}) differs at byte {diff_at} (len direct={} tape={}):\n  direct: {:?}\n  tape:   {:?}",
                    f.dest_idx,
                    f.batch.body.len(),
                    s.batch.body.len(),
                    String::from_utf8_lossy(&f.batch.body[lo..hi_f]),
                    String::from_utf8_lossy(&s.batch.body[lo..hi_s]),
                );
            }
        }
        assert_eq!(
            pii_direct.metrics().events_scanned.load(Ordering::Relaxed),
            pii_tape.metrics().events_scanned.load(Ordering::Relaxed),
            "{label}: pii events_scanned"
        );
        assert_eq!(
            pii_direct.metrics().fields_scanned.load(Ordering::Relaxed),
            pii_tape.metrics().fields_scanned.load(Ordering::Relaxed),
            "{label}: pii fields_scanned"
        );
        assert_eq!(
            pii_direct
                .metrics()
                .redactions_total
                .load(Ordering::Relaxed),
            pii_tape.metrics().redactions_total.load(Ordering::Relaxed),
            "{label}: pii redactions_total"
        );
        assert_eq!(
            pii_direct.metrics().fields_dropped.load(Ordering::Relaxed),
            pii_tape.metrics().fields_dropped.load(Ordering::Relaxed),
            "{label}: pii fields_dropped"
        );
        let st_d = state_direct
            .pipelines
            .as_ref()
            .and_then(|p| p.engine.log_types())
            .map(crate::log_types::LogTypeRegistry::stats_snapshot);
        let st_t = state_tape
            .pipelines
            .as_ref()
            .and_then(|p| p.engine.log_types())
            .map(crate::log_types::LogTypeRegistry::stats_snapshot);
        // (what was found has to be the same, but not how: a known layout saves some comparisons)
        let found = |st: Option<crate::log_types::LogTypesStatsSnapshot>| {
            st.map(|st| (st.parsed_total, st.unknown_total, st.ambiguous_total))
        };
        assert_eq!(found(st_d), found(st_t), "{label}: log_types stats");
    }

    fn load_all_log_type_fixtures() -> (Vec<String>, Vec<(String, String)>) {
        let dir = std::path::Path::new("tests/fixtures/log_types");
        let mut paths: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| {
                let p = e.ok()?.path();
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with("_tests.json"))
                    .then_some(p)
            })
            .collect();
        paths.sort();
        let mut ids = Vec::new();
        let mut samples = Vec::new();
        for path in paths {
            let raw = std::fs::read_to_string(&path).unwrap();
            let fixture: DirectFixtureFile = serde_json::from_str(&raw).unwrap();
            ids.push(fixture.id.clone());
            for case in fixture.tests {
                samples.push((fixture.id.clone(), case.sample));
            }
        }
        (ids, samples)
    }

    fn make_direct_type_cfg(
        dests: Vec<DestinationConfig>,
        allow: Vec<String>,
        pii: PiiConfig,
    ) -> HallowConfig {
        let mut cfg = HallowConfig::default();
        cfg.hot_export.enabled = false;
        cfg.cold_tap.enabled = false;
        cfg.logs.direct_path = true;
        cfg.destinations.enabled = true;
        cfg.destinations.destinations = dests;
        cfg.log_types = crate::log_types::LogTypesConfig {
            enabled: true,
            only_sure: false,
            allow,
            replace_body: false,
            ..Default::default()
        };
        cfg.pii = pii;
        cfg
    }

    fn test_dest(name: &str, kind: DestinationKind, endpoint: &str) -> DestinationConfig {
        DestinationConfig {
            name: name.to_owned(),
            kind,
            endpoint: endpoint.to_owned(),
            signals: vec!["logs".to_owned()],
            compression: "none".to_owned(),
            ..Default::default()
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_type_output_all_fixtures_all_dest_forms_match_tape() {
        let (all_ids, all_samples) = load_all_log_type_fixtures();
        assert!(!all_ids.is_empty());
        assert!(!all_samples.is_empty());

        // 1. Verify batch-level eligibility gate for supported vs excluded configurations.
        {
            let mut excluded_cases: Vec<(&str, HallowConfig)> = Vec::new();
            let mut c_rep = make_direct_type_cfg(
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
                vec!["suricata".to_owned()],
                PiiConfig::default(),
            );
            c_rep.log_types.replace_body = true;
            excluded_cases.push(("replace_body", c_rep));

            let mut c_only_new = make_direct_type_cfg(
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
                vec!["suricata".to_owned()],
                PiiConfig::default(),
            );
            c_only_new.destinations.routes.push(DestinationRouteConfig {
                targets: vec!["w".to_owned()],
                only_new: true,
                ..Default::default()
            });
            excluded_cases.push(("only_new", c_only_new));

            let mut c_rule = make_direct_type_cfg(
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
                vec!["suricata".to_owned()],
                PiiConfig::default(),
            );
            c_rule.pipelines = PipelinesConfig {
                enabled: true,
                pipelines: vec![PipelineDef {
                    name: "p".to_owned(),
                    steps: vec![TransformStep::Set {
                        field: "x".to_owned(),
                        value: "1".to_owned(),
                    }],
                }],
                routes: vec![RouteConfig {
                    name: "r".to_owned(),
                    filter: "true".to_owned(),
                    pipeline: "p".to_owned(),
                    output: "default".to_owned(),
                    final_route: true,
                    copy: false,
                }],
            };
            excluded_cases.push(("pipeline_route", c_rule));

            let mut d_rb = test_dest("ch", DestinationKind::Clickhouse, "http://127.0.0.1:1");
            d_rb.format = "row_binary".to_owned();
            excluded_cases.push((
                "clickhouse_row_binary",
                make_direct_type_cfg(
                    vec![d_rb],
                    vec!["suricata".to_owned()],
                    PiiConfig::default(),
                ),
            ));

            excluded_cases.push((
                "otlp_http",
                make_direct_type_cfg(
                    vec![test_dest(
                        "o",
                        DestinationKind::OtlpHttp,
                        "http://127.0.0.1:1",
                    )],
                    vec!["suricata".to_owned()],
                    PiiConfig::default(),
                ),
            ));

            excluded_cases.push((
                "datadog",
                make_direct_type_cfg(
                    vec![test_dest(
                        "dd",
                        DestinationKind::DatadogLogs,
                        "http://127.0.0.1:1",
                    )],
                    vec!["suricata".to_owned()],
                    PiiConfig::default(),
                ),
            ));

            let mut d_own = test_dest("w", DestinationKind::Webhook, "http://127.0.0.1:1/w");
            d_own.names.insert("text".to_owned(), "msg".to_owned());
            excluded_cases.push((
                "own_names",
                make_direct_type_cfg(
                    vec![d_own],
                    vec!["suricata".to_owned()],
                    PiiConfig::default(),
                ),
            ));

            for (name, cfg) in excluded_cases {
                let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
                let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let state = state_for(&cfg, pii, Arc::clone(&router), None);
                assert!(
                    !state.direct_types_eligible,
                    "expected direct_types_eligible == false for {name}"
                );
                router.shutdown().await;
            }
        }

        // 2. Test all supported destination forms across every fixture (with warmup + repeated hits,
        //    plain records, ByteMarks-marked syslog headers, and incoming list fields).
        let mut webhook_custom_attr =
            test_dest("wh_f", DestinationKind::Webhook, "http://127.0.0.1:1/w");
        webhook_custom_attr.attributes_field = Some("fields".to_owned());

        let mut webhook_no_attr =
            test_dest("wh_n", DestinationKind::Webhook, "http://127.0.0.1:1/w");
        webhook_no_attr.attributes_field = Some(String::new());

        let mut ch_json_attr = test_dest("ch_a", DestinationKind::Clickhouse, "http://127.0.0.1:1");
        ch_json_attr.format = "json_each_row".to_owned();
        ch_json_attr.attributes_field = Some("attributes".to_owned());

        let mut ch_json_tmpl = test_dest("ch_t", DestinationKind::Clickhouse, "http://127.0.0.1:1");
        ch_json_tmpl.format = "json_each_row".to_owned();
        ch_json_tmpl.table = "logs_shop".to_owned();

        let mut splunk_fields = test_dest("sp_f", DestinationKind::SplunkHec, "http://127.0.0.1:1");
        splunk_fields.source = Some("hallow-${service}".to_owned());
        splunk_fields.sourcetype = Some("st-${severity}".to_owned());

        let mut splunk_host_only =
            test_dest("sp_h", DestinationKind::SplunkHec, "http://127.0.0.1:1");
        splunk_host_only.attributes_field = Some(String::new());

        let dest_forms: Vec<(&str, Vec<DestinationConfig>)> = vec![
            (
                "webhook_default",
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
            ),
            ("webhook_fields_name", vec![webhook_custom_attr]),
            ("webhook_none_fields", vec![webhook_no_attr]),
            (
                "sumo_logic",
                vec![test_dest(
                    "sumo",
                    DestinationKind::SumoLogic,
                    "http://127.0.0.1:1/s",
                )],
            ),
            ("clickhouse_json_attr", vec![ch_json_attr.clone()]),
            ("clickhouse_json_tmpl_none", vec![ch_json_tmpl]),
            ("splunk_fields", vec![splunk_fields.clone()]),
            ("splunk_host_only", vec![splunk_host_only]),
            (
                "multi_fanout",
                vec![
                    test_dest("w", DestinationKind::Webhook, "http://127.0.0.1:1/w"),
                    splunk_fields,
                    ch_json_attr,
                ],
            ),
        ];

        for (form_label, dests) in dest_forms {
            let cfg = make_direct_type_cfg(dests, all_ids.clone(), PiiConfig::default());
            let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
            let state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
            assert!(
                state_d.direct_types_eligible,
                "{form_label}: expected direct_types_eligible == true"
            );

            let mut sess_d = DirectBatchSession::new(&state_d);
            let mut sess_t = DirectBatchSession::new(&state_t);
            sess_t.set_direct_type_output_disabled(true);

            let mut ready_d = Vec::new();
            let mut ready_t = Vec::new();
            let mut uid_seq = 100u64;
            let mut marks = ByteMarks::default();
            let mut now_ns_d = 1_767_225_600_000_000_000u64;
            let mut now_ns_t = 1_767_225_600_000_000_000u64;

            for (idx, (type_id, sample)) in all_samples.iter().enumerate() {
                // 3 rounds per fixture: round 0 learns, rounds 1 & 2 exercise direct zero-tape path.
                for round in 0..3 {
                    pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                    match (idx + round) % 3 {
                        0 => {
                            let rec = DirectLogRecord {
                                timestamp_ns: 1_767_225_600_000_000_000 + (idx as u64) * 1000,
                                severity_number: 9,
                                severity_text: b"INFO",
                                service_name: b"",
                                body: sample.as_bytes(),
                            };
                            let fields = LogFields::default();
                            sess_d.push_record(&rec, &fields, &state_d, &mut ready_d);
                            sess_t.push_record(&rec, &fields, &state_t, &mut ready_t);
                        }
                        1 => {
                            let line = format!(
                                "<134>1 2026-04-12T10:00:00Z fw-01 edge-app 4242 - - {sample}"
                            );
                            let raw = line.as_bytes();
                            marks.keep(0);
                            marks.cover(raw, raw.len());
                            let text = LogText::marked(raw, 0..raw.len(), &marks);
                            sess_d.push_syslog_text_at(
                                text,
                                b"syslog",
                                &state_d,
                                10_000,
                                &mut now_ns_d,
                                &mut ready_d,
                            );
                            sess_t.push_syslog_text_at(
                                text,
                                b"syslog",
                                &state_t,
                                10_000,
                                &mut now_ns_t,
                                &mut ready_t,
                            );
                        }
                        _ => {
                            let list: &[(&[u8], &[u8])] = if round == 2 && idx % 5 == 0 {
                                &[
                                    (b"hallow.log_type", type_id.as_bytes()),
                                    (b"host", b"incoming-host"),
                                    (b"status", b"custom-status"),
                                ]
                            } else {
                                &[
                                    (b"host", b"incoming-host"),
                                    (b"src_ip", b"198.51.100.9"),
                                    (b"custom.tag", b"keep-me"),
                                ]
                            };
                            let rec = DirectLogRecord {
                                timestamp_ns: 1_767_225_600_000_000_000 + (idx as u64) * 1000,
                                severity_number: 9,
                                severity_text: b"INFO",
                                service_name: b"edge-svc",
                                body: sample.as_bytes(),
                            };
                            let fields = LogFields {
                                list,
                                ..Default::default()
                            };
                            sess_d.push_record(&rec, &fields, &state_d, &mut ready_d);
                            sess_t.push_record(&rec, &fields, &state_t, &mut ready_t);
                        }
                    }
                }
            }

            let counts_d = sess_d.flush_all(&state_d, &mut ready_d);
            let counts_t = sess_t.flush_all(&state_t, &mut ready_t);
            assert_direct_types_batches_equal(
                form_label, counts_d, counts_t, &ready_d, &ready_t, &pii_d, &pii_t, &state_d,
                &state_t,
            );
            router_d.shutdown().await;
            router_t.shutdown().await;
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_type_output_all_pii_modes_and_incoming_fields_match_tape() {
        let allow = vec![
            "fortinet-fortigate".to_owned(),
            "suricata".to_owned(),
            "nginx".to_owned(),
            "cisco-asa".to_owned(),
        ];

        // Diverse corpus: clean, 1-email (benchmark case), multi-PII, %40 web email, 15-digit
        // Luhn CC flow_id, non-plain body fallback, WebHit URL/UA, unknown log, incoming collisions.
        let fg_clean = r#"date=2025-05-10 time=12:00:00 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" eventtime=1746878400000000000 srcip=10.1.2.3 srcport=54321 srcintf="port1" dstip=198.51.100.10 dstport=443 dstintf="wan1" sessionid=123456 proto=6 action="close" policyid=7 user="bob" sentbyte=1024 rcvdbyte=4096 duration=12"#;
        let fg_email = r#"date=2025-05-10 time=12:00:01 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" eventtime=1746878401000000000 srcip=10.1.2.4 srcport=54322 srcintf="port1" dstip=198.51.100.11 dstport=443 dstintf="wan1" sessionid=123457 proto=6 action="close" policyid=7 user="alice@example.com" sentbyte=2048 rcvdbyte=8192 duration=25"#;
        let fg_multi = r#"date=2025-05-10 time=12:00:02 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="warning" vd="root" eventtime=1746878402000000000 srcip=10.1.2.5 srcport=54323 srcintf="port1" dstip=198.51.100.12 dstport=443 dstintf="wan1" sessionid=123458 proto=6 action="deny" policyid=9 user="carol@corp.org" msg="ssn 123-45-6789 card 4111-1111-1111-1111 web=bob%40example.com aws=AKIAIOSFODNN7EXAMPLE phone=415-555-0199" sentbyte=512 rcvdbyte=0 duration=1"#;
        let fg_nonplain = "date=2025-05-10 time=12:00:03 devname=\"fw-01\" devid=\"FG100F0000000001\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"root\" user=\"alice@example.com\" msg=\"caf\u{00e9} \\\"quoted\\\" \\\\ end\"";
        let suri_clean = r#"{"timestamp":"2024-04-25T03:06:41.058582+0000","flow_id":123456789012345,"in_iface":"ens160","event_type":"flow","src_ip":"10.0.0.1","src_port":51000,"dest_ip":"20.0.0.1","dest_port":443,"proto":"TCP","flow":{"pkts_toserver":3,"pkts_toclient":4,"bytes_toserver":240,"bytes_toclient":512,"state":"closed"}}"#;
        // 16-digit Luhn-valid Visa PAN in `flow_id` exercises Int >= 10^12 credit-card redaction!
        let suri_luhn_int = r#"{"timestamp":"2024-04-25T03:06:42.058582+0000","flow_id":4111111111111111,"in_iface":"ens160","event_type":"flow","src_ip":"10.0.0.2","src_port":51001,"dest_ip":"20.0.0.2","dest_port":443,"proto":"TCP","user":"dave@example.com","flow":{"pkts_toserver":1,"pkts_toclient":1,"bytes_toserver":64,"bytes_toclient":64,"state":"closed"}}"#;
        let nginx_web = r#"10.1.2.3 - alice@example.com [10/May/2025:12:00:00 +0000] "GET /api/v1/users?email=bob@example.com&id=7 HTTP/1.1" 200 1234 "https://app.example.com/" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0""#;
        let unknown_log = "plain unstructured message without known type alice@example.com";

        let samples: &[&str] = &[
            fg_clean,
            fg_email,
            fg_email,
            fg_multi,
            fg_nonplain,
            suri_clean,
            suri_luhn_int,
            suri_luhn_int,
            nginx_web,
            nginx_web,
            unknown_log,
        ];

        let pii_all_builtins = |action: PiiAction| PiiConfig {
            enabled: true,
            default_action: action,
            detect_ssn: true,
            detect_credit_card: true,
            detect_email: true,
            detect_jwt: true,
            detect_aws_key: true,
            detect_gcp_key: true,
            detect_github_token: true,
            detect_ipv4: true,
            detect_phone: true,
            hash_salt: "test-salt".to_owned(),
            ff1_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
            ff1_tweak: "tweak-1".to_owned(),
            ..Default::default()
        };

        let pii_email_only = |action: PiiAction, keep_last: usize| PiiConfig {
            enabled: true,
            default_action: action,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            detect_ipv4: false,
            detect_phone: false,
            mask_keep_last: keep_last,
            ..Default::default()
        };

        let mut pii_custom = pii_email_only(PiiAction::Mask, 0);
        pii_custom.skip_fields = vec!["user".to_owned(), "src_ip".to_owned()];
        pii_custom.custom_rules = vec![
            CustomPiiRule {
                name: "devid".to_owned(),
                pattern: r"FG100F\d+".to_owned(),
                action: PiiAction::Mask,
                replacement: r#"DEV-"MASK"\X"#.to_owned(),
                keep_last: 0,
            },
            CustomPiiRule {
                name: "drop_notice".to_owned(),
                pattern: r"\bnotice\b".to_owned(),
                action: PiiAction::DropField,
                replacement: String::new(),
                keep_last: 0,
            },
        ];

        let pii_drop_all = PiiConfig {
            enabled: true,
            default_action: PiiAction::DropField,
            detect_email: false,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            skip_fields: Vec::new(),
            custom_rules: vec![CustomPiiRule {
                name: "everything".to_owned(),
                pattern: ".+".to_owned(),
                action: PiiAction::DropField,
                replacement: String::new(),
                keep_last: 0,
            }],
            ..Default::default()
        };

        let pii_modes: Vec<(&str, PiiConfig)> = vec![
            ("pii_off", PiiConfig::default()),
            ("email_mask", pii_email_only(PiiAction::Mask, 0)),
            ("email_keep_last_4", pii_email_only(PiiAction::Mask, 4)),
            ("email_drop", pii_email_only(PiiAction::DropField, 0)),
            ("all_mask", pii_all_builtins(PiiAction::Mask)),
            ("all_sha256", pii_all_builtins(PiiAction::Sha256Hash)),
            ("all_ff1", pii_all_builtins(PiiAction::Ff1Encrypt)),
            ("all_drop", pii_all_builtins(PiiAction::DropField)),
            ("custom_rules_and_skips", pii_custom),
            ("drop_every_field", pii_drop_all),
        ];

        let mut ch_attr = test_dest("ch", DestinationKind::Clickhouse, "http://127.0.0.1:1");
        ch_attr.format = "json_each_row".to_owned();
        ch_attr.attributes_field = Some("attributes".to_owned());

        let mut sp_host = test_dest("sph", DestinationKind::SplunkHec, "http://127.0.0.1:1");
        sp_host.attributes_field = Some(String::new());

        let dest_sets: Vec<(&str, Vec<DestinationConfig>)> = vec![
            (
                "webhook",
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
            ),
            (
                "sumo",
                vec![test_dest(
                    "s",
                    DestinationKind::SumoLogic,
                    "http://127.0.0.1:1/s",
                )],
            ),
            ("clickhouse", vec![ch_attr]),
            (
                "splunk",
                vec![test_dest(
                    "sp",
                    DestinationKind::SplunkHec,
                    "http://127.0.0.1:1",
                )],
            ),
            ("splunk_host", vec![sp_host]),
            (
                "webhook_and_splunk",
                vec![
                    test_dest("w", DestinationKind::Webhook, "http://127.0.0.1:1/w"),
                    test_dest("sp", DestinationKind::SplunkHec, "http://127.0.0.1:1"),
                ],
            ),
        ];

        let mut marks = ByteMarks::default();
        for (pii_name, pii_cfg) in &pii_modes {
            for (dest_name, dests) in &dest_sets {
                let label = format!("{pii_name}/{dest_name}");
                let cfg = make_direct_type_cfg(dests.clone(), allow.clone(), pii_cfg.clone());
                let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
                let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
                let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                let state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
                let state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
                assert!(state_d.direct_types_eligible, "{label}");

                let mut sess_d = DirectBatchSession::new(&state_d);
                let mut sess_t = DirectBatchSession::new(&state_t);
                sess_t.set_direct_type_output_disabled(true);

                let mut ready_d = Vec::new();
                let mut ready_t = Vec::new();
                let mut uid_seq = 1_000u64;
                let mut now_d = 1_767_225_600_000_000_000u64;
                let mut now_t = 1_767_225_600_000_000_000u64;

                // Warmup + steady-state across plain, RFC 5424 marked, RFC 5424 with PII in host,
                // RFC 3164, and incoming list with collisions.
                for round in 0..2 {
                    for (i, &sample) in samples.iter().enumerate() {
                        // A. Marked RFC 5424 syslog (same header repeated to exercise KeptHeaders cache)
                        pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                        let line = format!(
                            "<134>1 2026-04-12T10:00:00Z fw-host-01 edge-fw 4242 - - {sample}"
                        );
                        let raw = line.as_bytes();
                        marks.keep(0);
                        marks.cover(raw, raw.len());
                        let text = LogText::marked(raw, 0..raw.len(), &marks);
                        sess_d.push_syslog_text_at(
                            text,
                            b"syslog",
                            &state_d,
                            10_000,
                            &mut now_d,
                            &mut ready_d,
                        );
                        sess_t.push_syslog_text_at(
                            text,
                            b"syslog",
                            &state_t,
                            10_000,
                            &mut now_t,
                            &mut ready_t,
                        );

                        // B. RFC 5424 with email inside incoming `host` header + RFC 3164
                        if round == 1 && i < 4 {
                            pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                            let pii_hdr = format!(
                                "<134>1 2026-04-12T10:00:01Z admin@host.org edge-fw 7 - - {sample}"
                            );
                            sess_d.push_syslog_text_at(
                                LogText::unmarked(pii_hdr.as_bytes()),
                                b"syslog",
                                &state_d,
                                10_000,
                                &mut now_d,
                                &mut ready_d,
                            );
                            sess_t.push_syslog_text_at(
                                LogText::unmarked(pii_hdr.as_bytes()),
                                b"syslog",
                                &state_t,
                                10_000,
                                &mut now_t,
                                &mut ready_t,
                            );

                            pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                            let bsd = format!("<134>May  1 12:00:00 bsd-host fw[9]: {sample}");
                            sess_d.push_syslog_text_at(
                                LogText::unmarked(bsd.as_bytes()),
                                b"syslog",
                                &state_d,
                                10_000,
                                &mut now_d,
                                &mut ready_d,
                            );
                            sess_t.push_syslog_text_at(
                                LogText::unmarked(bsd.as_bytes()),
                                b"syslog",
                                &state_t,
                                10_000,
                                &mut now_t,
                                &mut ready_t,
                            );
                        }

                        // C. Incoming `list` fields colliding with plan outputs
                        if round == 1 && (i == 1 || i == 6) {
                            pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                            let rec = DirectLogRecord {
                                timestamp_ns: 1_767_225_600_000_000_000 + (i as u64) * 1000,
                                severity_number: 9,
                                severity_text: b"INFO",
                                service_name: b"edge-svc",
                                body: sample.as_bytes(),
                            };
                            let list: &[(&[u8], &[u8])] = &[
                                (b"host", b"list-host"),
                                (b"user", b"incoming@example.com"),
                                (b"status", b"preset"),
                                (b"trace_id", b"0123456789abcdef"),
                                (b"extra", b"v1"),
                            ];
                            let fields = LogFields {
                                list,
                                ..Default::default()
                            };
                            sess_d.push_record(&rec, &fields, &state_d, &mut ready_d);
                            sess_t.push_record(&rec, &fields, &state_t, &mut ready_t);
                        }
                    }
                }

                let counts_d = sess_d.flush_all(&state_d, &mut ready_d);
                let counts_t = sess_t.flush_all(&state_t, &mut ready_t);
                assert_direct_types_batches_equal(
                    &label, counts_d, counts_t, &ready_d, &ready_t, &pii_d, &pii_t, &state_d,
                    &state_t,
                );
                router_d.shutdown().await;
                router_t.shutdown().await;
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_type_output_twenty_thousand_mutated_logs_match_tape() {
        const KV_MUT_VALS: &[&str] = &[
            r#""alice@example.com""#,
            r#""bob@corp.org""#,
            r#""""#,
            "0",
            "443",
            "65535",
            "-7",
            "1.5",
            "0000000013",
            "4111111111111111",
            "true",
            "false",
            "notice",
            "error",
            "10.20.30.40",
            r#""hello \"quoted\" \\ end""#,
            r#""café""#,
        ];
        const JSON_MUT_VALS: &[&str] = &[
            r#""alice@example.com""#,
            r#""plain-val""#,
            r#""""#,
            "0",
            "443",
            "-42",
            "3.14",
            "4111111111111111",
            "true",
            "false",
            "null",
            r#"["a","b"]"#,
            r#""escaped \"q\" \\ end""#,
        ];

        let candidates = [
            "fortinet-fortigate",
            "suricata",
            "nginx",
            "cisco-asa",
            "pan.firewall",
            "juniper-srx-firewall",
            "microsoft-sysmon",
            "microsoft-dns",
            "iis",
            "auth0",
            "azure.activedirectory",
            "keycloak",
            "aws_neuron",
            "cloudtrail",
            "okta",
        ];
        let dir = std::path::Path::new("tests/fixtures/log_types");
        let mut loaded_ids = Vec::new();
        let mut seeds: Vec<(String, String)> = Vec::new();
        for id in candidates {
            let path = dir.join(format!("{id}_tests.json"));
            if !path.exists() {
                continue;
            }
            let raw = std::fs::read_to_string(&path).unwrap();
            let fixture: DirectFixtureFile = serde_json::from_str(&raw).unwrap();
            loaded_ids.push(fixture.id.clone());
            for case in fixture.tests {
                seeds.push((fixture.id.clone(), case.sample));
            }
        }
        assert!(loaded_ids.len() >= 8, "loaded only {loaded_ids:?}");

        let mut rng = DirectTestRng::new(0xA32D_1CEC_7001_CAFE);
        let mut mutated: Vec<String> = Vec::with_capacity(20_000);
        for i in 0..20_000usize {
            let (_, base) = &seeds[i % seeds.len()];
            if i < seeds.len() {
                mutated.push(base.clone());
                continue;
            }
            if base.trim_start().starts_with('{')
                && let Ok(serde_json::Value::Object(mut obj)) =
                    serde_json::from_str::<serde_json::Value>(base.trim())
            {
                let keys: Vec<String> = obj.keys().cloned().collect();
                if !keys.is_empty() {
                    let k = rng.pick(&keys).clone();
                    let raw_v = *rng.pick(JSON_MUT_VALS);
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(raw_v) {
                        obj.insert(k, v);
                    }
                    if rng.below(5) == 0 {
                        obj.insert(
                            "user".to_owned(),
                            serde_json::Value::String("u@e.co".to_owned()),
                        );
                    }
                    if rng.below(8) == 0 && obj.len() > 2 {
                        let rm = rng.pick(&keys);
                        obj.remove(rm);
                    }
                }
                mutated.push(serde_json::Value::Object(obj).to_string());
            } else if base.contains('=') {
                let mut parts: Vec<String> = base.split(' ').map(str::to_owned).collect();
                if !parts.is_empty() {
                    let edits = 1 + rng.below(2);
                    for _ in 0..edits {
                        let idx = rng.below(parts.len());
                        if let Some((k, _)) = parts[idx].split_once('=')
                            && !k.is_empty()
                        {
                            let new_v = *rng.pick(KV_MUT_VALS);
                            parts[idx] = format!("{k}={new_v}");
                        }
                    }
                    if rng.below(6) == 0 {
                        parts.push(format!("extra_{}={}", rng.below(4), rng.pick(KV_MUT_VALS)));
                    }
                }
                mutated.push(parts.join(" "));
            } else {
                let mut parts: Vec<String> = base.split(' ').map(str::to_owned).collect();
                if !parts.is_empty() {
                    let idx = rng.below(parts.len());
                    parts[idx] = (*rng.pick(&[
                        "200",
                        "404",
                        "500",
                        "alice@example.com",
                        "10.1.2.3",
                        "/api/v1/ok",
                    ]))
                    .to_owned();
                }
                mutated.push(parts.join(" "));
            }
        }
        assert_eq!(mutated.len(), 20_000);

        // Pass A: Webhook + email-only PII + ByteMarks-marked RFC 5424 syslog frames.
        {
            let pii = PiiConfig {
                enabled: true,
                default_action: PiiAction::Mask,
                detect_email: true,
                detect_ssn: false,
                detect_credit_card: false,
                detect_jwt: false,
                detect_aws_key: false,
                detect_gcp_key: false,
                detect_github_token: false,
                ..Default::default()
            };
            let mut wh = test_dest("wh", DestinationKind::Webhook, "http://127.0.0.1:1/w");
            wh.batch_max_bytes = 64 * 1024;
            let cfg = make_direct_type_cfg(vec![wh], loaded_ids.clone(), pii);
            let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
            let state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
            assert!(state_d.direct_types_eligible);

            let mut sess_d = DirectBatchSession::new(&state_d);
            let mut sess_t = DirectBatchSession::new(&state_t);
            sess_t.set_direct_type_output_disabled(true);

            let mut ready_d = Vec::new();
            let mut ready_t = Vec::new();
            let mut marks = ByteMarks::default();
            let mut now_d = 1_767_225_600_000_000_000u64;
            let mut now_t = 1_767_225_600_000_000_000u64;
            let headers = [
                "<134>1 2026-04-12T10:00:00Z fw-01 edge-fw 4242 - - ",
                "<134>1 2026-04-12T10:00:01Z ids-02 sensor 101 - - ",
                "<131>1 2026-04-12T10:00:02Z web-03 proxy 88 - - ",
            ];
            let mut line = Vec::with_capacity(1024);

            for (i, sample) in mutated.iter().enumerate() {
                line.clear();
                line.extend_from_slice(headers[i % headers.len()].as_bytes());
                line.extend_from_slice(sample.as_bytes());
                marks.keep(0);
                marks.cover(&line, line.len());
                let text = LogText::marked(&line, 0..line.len(), &marks);
                sess_d.push_syslog_text_at(
                    text,
                    b"syslog",
                    &state_d,
                    10_000,
                    &mut now_d,
                    &mut ready_d,
                );
                sess_t.push_syslog_text_at(
                    text,
                    b"syslog",
                    &state_t,
                    10_000,
                    &mut now_t,
                    &mut ready_t,
                );
                if ready_d.len() >= 8 || ready_t.len() >= 8 {
                    let cd = sess_d.take_counts(&state_d);
                    let ct = sess_t.take_counts(&state_t);
                    assert_direct_types_batches_equal(
                        &format!("20k_webhook_email@{i}"),
                        cd,
                        ct,
                        &ready_d,
                        &ready_t,
                        &pii_d,
                        &pii_t,
                        &state_d,
                        &state_t,
                    );
                    ready_d.clear();
                    ready_t.clear();
                }
            }
            let cd = sess_d.flush_all(&state_d, &mut ready_d);
            let ct = sess_t.flush_all(&state_t, &mut ready_t);
            assert_direct_types_batches_equal(
                "20k_webhook_email_final",
                cd,
                ct,
                &ready_d,
                &ready_t,
                &pii_d,
                &pii_t,
                &state_d,
                &state_t,
            );
            router_d.shutdown().await;
            router_t.shutdown().await;
        }

        // Pass B: Multi-destination (Splunk HEC + ClickHouse JSONEachRow) + all built-ins PII
        // across all 20,000 mutated logs with rotating incoming fields.
        {
            let pii = PiiConfig {
                enabled: true,
                detect_ssn: true,
                detect_credit_card: true,
                detect_email: true,
                detect_jwt: true,
                detect_aws_key: true,
                detect_gcp_key: true,
                detect_github_token: true,
                ..Default::default()
            };
            let mut sp = test_dest("sp", DestinationKind::SplunkHec, "http://127.0.0.1:1");
            sp.batch_max_bytes = 64 * 1024;
            let mut ch = test_dest("ch", DestinationKind::Clickhouse, "http://127.0.0.1:1");
            ch.format = "json_each_row".to_owned();
            ch.attributes_field = Some("attributes".to_owned());
            ch.batch_max_bytes = 64 * 1024;

            let cfg = make_direct_type_cfg(vec![sp, ch], loaded_ids, pii);
            let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
            let state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
            assert!(state_d.direct_types_eligible);

            let mut sess_d = DirectBatchSession::new(&state_d);
            let mut sess_t = DirectBatchSession::new(&state_t);
            sess_t.set_direct_type_output_disabled(true);

            let mut ready_d = Vec::new();
            let mut ready_t = Vec::new();
            let mut uid_seq = 50_000u64;

            for (i, sample) in mutated.iter().enumerate() {
                pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                let rec = DirectLogRecord {
                    timestamp_ns: 1_767_225_600_000_000_000 + (i as u64) * 1000,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: b"edge-svc",
                    body: sample.as_bytes(),
                };
                let list_a: &[(&[u8], &[u8])] = &[(b"host", b"h-a"), (b"env", b"prod")];
                let list_b: &[(&[u8], &[u8])] = &[(b"src_ip", b"192.0.2.1"), (b"status", b"keep")];
                let fields = match i % 3 {
                    0 => LogFields::default(),
                    1 => LogFields {
                        list: list_a,
                        ..Default::default()
                    },
                    _ => LogFields {
                        list: list_b,
                        ..Default::default()
                    },
                };
                sess_d.push_record(&rec, &fields, &state_d, &mut ready_d);
                sess_t.push_record(&rec, &fields, &state_t, &mut ready_t);
                if ready_d.len() >= 16 || ready_t.len() >= 16 {
                    let cd = sess_d.take_counts(&state_d);
                    let ct = sess_t.take_counts(&state_t);
                    assert_direct_types_batches_equal(
                        &format!("20k_multi_all_pii@{i}"),
                        cd,
                        ct,
                        &ready_d,
                        &ready_t,
                        &pii_d,
                        &pii_t,
                        &state_d,
                        &state_t,
                    );
                    ready_d.clear();
                    ready_t.clear();
                }
            }
            let cd = sess_d.flush_all(&state_d, &mut ready_d);
            let ct = sess_t.flush_all(&state_t, &mut ready_t);
            assert_direct_types_batches_equal(
                "20k_multi_all_pii_final",
                cd,
                ct,
                &ready_d,
                &ready_t,
                &pii_d,
                &pii_t,
                &state_d,
                &state_t,
            );
            router_d.shutdown().await;
            router_t.shutdown().await;
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_type_output_sumo_vendor_cap_rollback_matches_tape() {
        let pii = PiiConfig {
            enabled: true,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };
        let pad = "x".repeat(400);
        let fg = format!(
            r#"<134>1 2026-04-12T10:00:00Z fw-01 edge-fw 4242 - - date=2025-05-10 time=12:00:00 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 dstip=198.51.100.10 dstport=443 proto=6 action="close" user="alice@example.com" msg="{pad}""#
        );

        // Test both single-dest (MaskInline) and multi-dest (SumoLogic + ClickHouse) vendor-cap rollback.
        let mut sumo = test_dest("sumo", DestinationKind::SumoLogic, "http://127.0.0.1:1/s");
        sumo.batch_max_bytes = 256 * 1024;
        let mut ch = test_dest("ch", DestinationKind::Clickhouse, "http://127.0.0.1:1");
        ch.format = "json_each_row".to_owned();
        ch.attributes_field = Some("attributes".to_owned());
        ch.batch_max_bytes = 256 * 1024;

        for (label, dests) in [
            ("sumo_single_vcap_rollback", vec![sumo.clone()]),
            ("sumo_ch_multi_vcap_rollback", vec![sumo, ch]),
        ] {
            let cfg = make_direct_type_cfg(
                dests,
                vec!["fortinet-fortigate".to_owned(), "suricata".to_owned()],
                pii.clone(),
            );
            let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let mut state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
            let mut state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
            assert!(state_d.direct_types_eligible, "{label}");

            // Force vendor_cap_bytes (8 KiB) well below max_bytes (~247 KiB) so every ~5 rows
            // genuinely triggers rollback-and-retry on both direct and tape paths.
            for st in [&mut state_d, &mut state_t] {
                for slot in &mut st.plan.as_mut().unwrap().targets {
                    if let Some(t) = slot.as_mut() {
                        t.vendor_cap_bytes = Some(8 * 1024);
                    }
                }
            }

            let mut sess_d = DirectBatchSession::new(&state_d);
            let mut sess_t = DirectBatchSession::new(&state_t);
            sess_t.set_direct_type_output_disabled(true);

            let mut ready_d = Vec::new();
            let mut ready_t = Vec::new();
            let mut now_d = 1_767_225_600_000_000_000u64;
            let mut now_t = 1_767_225_600_000_000_000u64;

            for _ in 0..80 {
                sess_d.push_syslog_text_at(
                    LogText::unmarked(fg.as_bytes()),
                    b"syslog",
                    &state_d,
                    10_000,
                    &mut now_d,
                    &mut ready_d,
                );
                sess_t.push_syslog_text_at(
                    LogText::unmarked(fg.as_bytes()),
                    b"syslog",
                    &state_t,
                    10_000,
                    &mut now_t,
                    &mut ready_t,
                );
            }
            let cd = sess_d.flush_all(&state_d, &mut ready_d);
            let ct = sess_t.flush_all(&state_t, &mut ready_t);
            assert!(
                ready_d.len() >= 10,
                "{label}: expected vendor cap rollbacks"
            );
            assert_direct_types_batches_equal(
                label, cd, ct, &ready_d, &ready_t, &pii_d, &pii_t, &state_d, &state_t,
            );
            router_d.shutdown().await;
            router_t.shutdown().await;
        }
    }

    #[tokio::test]
    async fn direct_type_interleaved_unmatched_syslog_fields_scanned_matches_tape() {
        let fg = "<134>1 2026-04-12T10:00:00Z fw-host-01 edge-fw 4242 - - \
                  date=2025-05-10 time=12:00:00 devname=\"fw-01\" devid=\"FGT1\" \
                  logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" \
                  srcip=10.0.0.1 dstip=10.0.0.2 action=\"accept\" user=\"alice@example.com\"";
        let unknown = "<134>1 2026-04-12T10:00:00Z fw-host-01 edge-fw 4242 - - \
                       completely unrelated plain text log line without any type markers";

        let email_mask = PiiConfig {
            enabled: true,
            default_action: PiiAction::Mask,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            detect_ipv4: false,
            detect_phone: false,
            ..Default::default()
        };
        let all_mask = PiiConfig {
            enabled: true,
            default_action: PiiAction::Mask,
            detect_ipv4: true,
            detect_phone: true,
            ..Default::default()
        };

        for (label, pii_cfg) in [("email_mask", email_mask), ("all_mask", all_mask)] {
            let dests = vec![test_dest(
                "w",
                DestinationKind::Webhook,
                "http://127.0.0.1:1/w",
            )];
            let cfg = make_direct_type_cfg(dests, vec!["fortinet-fortigate".to_owned()], pii_cfg);
            let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
            let state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
            assert!(state_d.direct_types_eligible, "{label}");

            let mut sess_d = DirectBatchSession::new(&state_d);
            let mut sess_t = DirectBatchSession::new(&state_t);
            sess_t.set_direct_type_output_disabled(true);

            let mut ready_d = Vec::new();
            let mut ready_t = Vec::new();
            let mut now_d = 1_767_225_600_000_000_000u64;
            let mut now_t = 1_767_225_600_000_000_000u64;

            for line in [fg, fg, unknown, fg, unknown] {
                sess_d.push_syslog_text_at(
                    LogText::unmarked(line.as_bytes()),
                    b"syslog",
                    &state_d,
                    10_000,
                    &mut now_d,
                    &mut ready_d,
                );
                sess_t.push_syslog_text_at(
                    LogText::unmarked(line.as_bytes()),
                    b"syslog",
                    &state_t,
                    10_000,
                    &mut now_t,
                    &mut ready_t,
                );
            }
            let cd = sess_d.flush_all(&state_d, &mut ready_d);
            let ct = sess_t.flush_all(&state_t, &mut ready_t);
            assert_direct_types_batches_equal(
                label, cd, ct, &ready_d, &ready_t, &pii_d, &pii_t, &state_d, &state_t,
            );
            router_d.shutdown().await;
            router_t.shutdown().await;
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_type_output_whole_layout_parity_and_edge_cases() {
        let fg_base = r#"date=2025-05-10 time=12:00:00 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 srcintf="lan1" dstip=198.51.100.10 dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 user="jdoe" msg="ok""#;
        let fg_same_1 = r#"date=2025-05-10 time=12:00:01 devname="fw-02" devid="FG100F0000000002" logid="0000000013" type="traffic" subtype="forward" level="warning" vd="root" srcip=10.9.8.7 srcport=12345 srcintf="lan2" dstip=203.0.113.55 dstport=8443 dstintf="wan2" sessionid=999111 proto=17 action="deny" policyid=22 service="DNS" duration=12 sentbyte=512 rcvdbyte=1024 user="asmith" msg="allowed""#;
        let fg_same_2 = r#"date=2025-05-10 time=12:00:02 devname="fw-03" devid="FG100F0000000003" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.2.3.4 srcport=49152 srcintf="lan1" dstip=198.51.100.20 dstport=80 dstintf="wan1" sessionid=713999 proto=6 action="accept" policyid=11 service="HTTP" duration=5 sentbyte=100 rcvdbyte=200 user="bwayne" msg="clean""#;
        // Missing key (`dstport` and `user` removed).
        let fg_missing = r#"date=2025-05-10 time=12:00:03 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 srcintf="lan1" dstip=198.51.100.10 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 msg="ok""#;
        // Extra key (`extra_tag` and `extra_num` added).
        let fg_extra = r#"date=2025-05-10 time=12:00:04 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 srcintf="lan1" dstip=198.51.100.10 dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 user="jdoe" msg="ok" extra_tag="bonus" extra_num=77"#;
        // Different key order (`dstip`/`srcip` and `level`/`action` swapped).
        let fg_reordered = r#"date=2025-05-10 time=12:00:05 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" action="close" vd="root" dstip=198.51.100.10 srcport=54321 srcintf="lan1" srcip=10.1.2.3 dstport=443 dstintf="wan1" sessionid=713111 proto=6 level="notice" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 user="jdoe" msg="ok""#;
        // Empty values (both empty quoted `user=""` and empty unquoted `srcport= `).
        let fg_empty_val = r#"date=2025-05-10 time=12:00:06 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport= srcintf="" dstip=198.51.100.10 dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 user="" msg="""#;
        // Quoted value with escaped quotes and backslashes.
        let fg_escaped_quote = r#"date=2025-05-10 time=12:00:07 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 srcintf="lan1" dstip=198.51.100.10 dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 user="jdoe" msg="say \"hello\" \\ world""#;
        // Values with one email address (single-email fast splice) and two email addresses.
        let fg_one_email = r#"date=2025-05-10 time=12:00:08 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 srcintf="lan1" dstip=198.51.100.10 dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 user="alice@example.com" msg="login ok""#;
        let fg_two_emails = r#"date=2025-05-10 time=12:00:09 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 srcintf="lan1" dstip=198.51.100.10 dstport=443 dstintf="wan1" sessionid=713111 proto=6 action="close" policyid=10 service="HTTPS" duration=61 sentbyte=2190 rcvdbyte=4632 user="alice@example.com" msg="notify bob@corp.org now""#;
        // Numbers that are not canonical integers (text, leading zero, overflow, float, +sign, -0).
        let fg_bad_nums = r#"date=2025-05-10 time=12:00:10 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=notaport srcintf="lan1" dstip=198.51.100.10 dstport=08 dstintf="wan1" sessionid=999999999999999999999 proto=+6 action="close" policyid=-0 service="HTTPS" duration=1.5 sentbyte=1e5 rcvdbyte=4632 user="jdoe" msg="ok""#;
        // Cut / truncated KV logs (mid-quote and mid-value).
        let fg_cut_quote = r#"date=2025-05-10 time=12:00:11 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip=10.1.2.3 srcport=54321 msg="unterminated"#;
        let fg_cut_val = r#"date=2025-05-10 time=12:00:12 devname="fw-01" devid="FG100F0000000001" logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip="#;

        // Suricata EVE JSON with nested objects (`alert`, `alert.metadata`, `http`, `flow`) and lists.
        let suri_base = r#"{"timestamp":"2024-04-25T03:06:32.258446+0530","flow_id":2192789171815790,"in_iface":"ens160","event_type":"alert","src_ip":"10.10.10.10","src_port":39952,"dest_ip":"20.20.20.20","dest_port":80,"proto":"TCP","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY test","category":"Not Suspicious Traffic","severity":3,"metadata":{"updated_at":["2020_04_22"],"former_category":["POLICY"],"tags":["net","edge"]}},"http":{"hostname":"in.archive.ubuntu.com","url":"/pool/main/pkg.deb","http_user_agent":"APT-HTTP/1.3","http_content_type":"application/octet-stream","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":1158},"flow":{"pkts_toserver":4,"pkts_toclient":10,"bytes_toserver":442,"bytes_toclient":12252,"start":"2024-04-25T03:06:31.576084+0530"}}"#;
        let suri_same_1 = r#"{"timestamp":"2024-04-25T03:06:33.100000+0530","flow_id":2192789171815791,"in_iface":"ens161","event_type":"alert","src_ip":"10.10.10.11","src_port":40001,"dest_ip":"20.20.20.21","dest_port":443,"proto":"TCP","tx_id":1,"alert":{"action":"blocked","gid":1,"signature_id":2013505,"rev":7,"signature":"ET SCAN probe","category":"Attempted Recon","severity":1,"metadata":{"updated_at":["2021_01_01"],"former_category":["SCAN"],"tags":["ids","alert","high"]}},"http":{"hostname":"api.example.net","url":"/v1/check","http_user_agent":"curl/8.0","http_content_type":"text/plain","http_method":"POST","protocol":"HTTP/1.1","status":404,"length":64},"flow":{"pkts_toserver":2,"pkts_toclient":3,"bytes_toserver":120,"bytes_toclient":340,"start":"2024-04-25T03:06:33.000000+0530"}}"#;
        // Same JSON layout with a different branch guard (`event_type` = `"http"`) and status 500.
        let suri_same_diff_branch = r#"{"timestamp":"2024-04-25T03:06:34.200000+0530","flow_id":2192789171815792,"in_iface":"ens160","event_type":"http","src_ip":"10.10.10.12","src_port":40002,"dest_ip":"20.20.20.22","dest_port":8080,"proto":"TCP","tx_id":2,"alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY test","category":"Not Suspicious Traffic","severity":2,"metadata":{"updated_at":["2022_02_02"],"former_category":["WEB"],"tags":["web"]}},"http":{"hostname":"svc.internal","url":"/health","http_user_agent":"probe/1.0","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":500,"length":32},"flow":{"pkts_toserver":1,"pkts_toclient":1,"bytes_toserver":80,"bytes_toclient":90,"start":"2024-04-25T03:06:34.100000+0530"}}"#;
        // JSON with missing key (`in_iface` removed).
        let suri_missing = r#"{"timestamp":"2024-04-25T03:06:35.000000+0530","flow_id":2192789171815793,"event_type":"alert","src_ip":"10.10.10.10","src_port":39952,"dest_ip":"20.20.20.20","dest_port":80,"proto":"TCP","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY test","category":"Not Suspicious Traffic","severity":3,"metadata":{"updated_at":["2020_04_22"],"former_category":["POLICY"],"tags":["net","edge"]}},"http":{"hostname":"in.archive.ubuntu.com","url":"/pool/main/pkg.deb","http_user_agent":"APT-HTTP/1.3","http_content_type":"application/octet-stream","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":1158},"flow":{"pkts_toserver":4,"pkts_toclient":10,"bytes_toserver":442,"bytes_toclient":12252,"start":"2024-04-25T03:06:31.576084+0530"}}"#;
        // JSON with extra key.
        let suri_extra = r#"{"timestamp":"2024-04-25T03:06:36.000000+0530","flow_id":2192789171815794,"in_iface":"ens160","event_type":"alert","src_ip":"10.10.10.10","src_port":39952,"dest_ip":"20.20.20.20","dest_port":80,"proto":"TCP","tx_id":0,"extra_field":"hello","alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY test","category":"Not Suspicious Traffic","severity":3,"metadata":{"updated_at":["2020_04_22"],"former_category":["POLICY"],"tags":["net","edge"]}},"http":{"hostname":"in.archive.ubuntu.com","url":"/pool/main/pkg.deb","http_user_agent":"APT-HTTP/1.3","http_content_type":"application/octet-stream","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":1158},"flow":{"pkts_toserver":4,"pkts_toclient":10,"bytes_toserver":442,"bytes_toclient":12252,"start":"2024-04-25T03:06:31.576084+0530"}}"#;
        // JSON with reordered keys (`dest_ip` before `src_ip`).
        let suri_reordered = r#"{"timestamp":"2024-04-25T03:06:37.000000+0530","flow_id":2192789171815795,"in_iface":"ens160","event_type":"alert","dest_ip":"20.20.20.20","src_port":39952,"src_ip":"10.10.10.10","dest_port":80,"proto":"TCP","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY test","category":"Not Suspicious Traffic","severity":3,"metadata":{"updated_at":["2020_04_22"],"former_category":["POLICY"],"tags":["net","edge"]}},"http":{"hostname":"in.archive.ubuntu.com","url":"/pool/main/pkg.deb","http_user_agent":"APT-HTTP/1.3","http_content_type":"application/octet-stream","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":1158},"flow":{"pkts_toserver":4,"pkts_toclient":10,"bytes_toserver":442,"bytes_toclient":12252,"start":"2024-04-25T03:06:31.576084+0530"}}"#;
        // JSON with empty string value + escaped quotes + email addresses.
        let suri_empty_escaped_email = r#"{"timestamp":"2024-04-25T03:06:38.000000+0530","flow_id":2192789171815796,"in_iface":"","event_type":"alert","src_ip":"10.10.10.10","src_port":39952,"dest_ip":"20.20.20.20","dest_port":80,"proto":"TCP","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET \"QUOTED\" \\ slash","category":"Not Suspicious Traffic","severity":3,"metadata":{"updated_at":["2020_04_22"],"former_category":["POLICY"],"tags":["a","b"]}},"http":{"hostname":"alice@example.com","url":"/u?contact=bob@corp.org","http_user_agent":"APT-HTTP/1.3","http_content_type":"text/plain","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":1158},"flow":{"pkts_toserver":4,"pkts_toclient":10,"bytes_toserver":442,"bytes_toclient":12252,"start":"2024-04-25T03:06:31.576084+0530"}}"#;
        // JSON with single email address in same layout as `suri_base`.
        let suri_one_email = r#"{"timestamp":"2024-04-25T03:06:39.000000+0530","flow_id":2192789171815797,"in_iface":"ens160","event_type":"alert","src_ip":"10.10.10.10","src_port":39952,"dest_ip":"20.20.20.20","dest_port":80,"proto":"TCP","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY test","category":"Not Suspicious Traffic","severity":3,"metadata":{"updated_at":["2020_04_22"],"former_category":["POLICY"],"tags":["net","edge"]}},"http":{"hostname":"in.archive.ubuntu.com","url":"/users/alice@example.com/profile","http_user_agent":"APT-HTTP/1.3","http_content_type":"application/octet-stream","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":1158},"flow":{"pkts_toserver":4,"pkts_toclient":10,"bytes_toserver":442,"bytes_toclient":12252,"start":"2024-04-25T03:06:31.576084+0530"}}"#;
        // JSON with non-canonical numbers (string in port slot, float in port slot, -0).
        let suri_bad_nums = r#"{"timestamp":"2024-04-25T03:06:40.000000+0530","flow_id":-0,"in_iface":"ens160","event_type":"alert","src_ip":"10.10.10.10","src_port":"notaport","dest_ip":"20.20.20.20","dest_port":80.5,"proto":"TCP","tx_id":0,"alert":{"action":"allowed","gid":1,"signature_id":2013504,"rev":6,"signature":"ET POLICY test","category":"Not Suspicious Traffic","severity":3,"metadata":{"updated_at":["2020_04_22"],"former_category":["POLICY"],"tags":["net","edge"]}},"http":{"hostname":"in.archive.ubuntu.com","url":"/pool/main/pkg.deb","http_user_agent":"APT-HTTP/1.3","http_content_type":"application/octet-stream","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":1158},"flow":{"pkts_toserver":4,"pkts_toclient":10,"bytes_toserver":442,"bytes_toclient":12252,"start":"2024-04-25T03:06:31.576084+0530"}}"#;
        // JSON with nested object containing a list of objects (Suricata DNS).
        let suri_nested_list_obj_1 = r#"{"timestamp":"2024-04-25T03:06:41.000000+0530","flow_id":2192789171815798,"in_iface":"ens160","event_type":"dns","src_ip":"10.10.10.10","src_port":53001,"dest_ip":"8.8.8.8","dest_port":53,"proto":"UDP","dns":{"version":2,"type":"answer","id":101,"flags":"8180","qr":true,"aa":false,"rd":true,"ra":true,"rrname":"example.org","rrtype":"A","rcode":"NOERROR","answers":[{"rrname":"example.org","rrtype":"A","ttl":300,"rdata":"93.184.216.34"}]}}"#;
        let suri_nested_list_obj_2 = r#"{"timestamp":"2024-04-25T03:06:42.000000+0530","flow_id":2192789171815799,"in_iface":"ens161","event_type":"dns","src_ip":"10.10.10.11","src_port":53002,"dest_ip":"1.1.1.1","dest_port":53,"proto":"UDP","dns":{"version":2,"type":"answer","id":102,"flags":"8180","qr":true,"aa":false,"rd":true,"ra":true,"rrname":"corp.test","rrtype":"A","rcode":"NOERROR","answers":[{"rrname":"corp.test","rrtype":"A","ttl":60,"rdata":"198.51.100.77"}]}}"#;
        // Cut / truncated JSON logs (mid-object and mid-string).
        let suri_cut_obj = r#"{"timestamp":"2024-04-25T03:06:43.000000+0530","flow_id":2192789171815800,"event_type":"alert","src_ip":"10.10.10.10","alert":{"action":"allowed""#;
        let suri_cut_str = r#"{"timestamp":"2024-04-25T03:06:44.000000+0530","flow_id":2192789171815801,"event_type":"ale"#;
        // Interleaved IIS fallback row (exercises fast-buffer keep without memset truncation).
        let iis_fallback = "2025-05-10 12:00:15 10.0.0.5 GET /api/v1/items id=42 443 - 198.51.100.2 Mozilla/5.0 - 200 0 0 18";

        let bodies: &[&str] = &[
            fg_base,
            fg_same_1,
            fg_same_2,
            fg_one_email,
            iis_fallback,
            fg_same_1,
            fg_missing,
            fg_extra,
            fg_reordered,
            fg_empty_val,
            fg_escaped_quote,
            fg_two_emails,
            fg_bad_nums,
            fg_cut_quote,
            fg_cut_val,
            fg_same_2,
            suri_base,
            suri_same_1,
            suri_same_diff_branch,
            suri_one_email,
            iis_fallback,
            suri_same_1,
            suri_missing,
            suri_extra,
            suri_reordered,
            suri_empty_escaped_email,
            suri_bad_nums,
            suri_nested_list_obj_1,
            suri_nested_list_obj_2,
            suri_cut_obj,
            suri_cut_str,
            suri_same_diff_branch,
        ];

        // Long RFC 5424 headers (> 64 bytes, < 128 bytes) test both Route (generic app name) and
        // ForType (source-named app name) scopes plus widened `usual_header_words`.
        let hdr_route = "<134>1 2026-04-12T10:00:00.123456Z edge-fw-prod-01.internal.corp edge-sensor 42421 - - ";
        let hdr_fg =
            "<134>1 2026-04-12T10:00:01.654321Z edge-fw-prod-02.internal.corp fortigate 42422 - - ";
        let hdr_suri = "<134>1 2026-04-12T10:00:02.987654Z ids-sensor-prod-01.internal.corp suricata 42423 - - ";

        let email_mask = PiiConfig {
            enabled: true,
            default_action: PiiAction::Mask,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };
        let email_drop = PiiConfig {
            enabled: true,
            default_action: PiiAction::DropField,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };

        let mut ch = test_dest("ch", DestinationKind::Clickhouse, "http://127.0.0.1:1");
        ch.format = "json_each_row".to_owned();
        ch.attributes_field = Some("attributes".to_owned());

        let scenarios: Vec<(&str, Vec<DestinationConfig>, PiiConfig, bool)> = vec![
            (
                "webhook_email_mask_marked",
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
                email_mask.clone(),
                true,
            ),
            (
                "webhook_email_mask_unmarked",
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
                email_mask.clone(),
                false,
            ),
            (
                "webhook_email_drop_marked",
                vec![test_dest(
                    "w",
                    DestinationKind::Webhook,
                    "http://127.0.0.1:1/w",
                )],
                email_drop,
                true,
            ),
            (
                "multi_splunk_ch_email_mask_marked",
                vec![
                    test_dest("sp", DestinationKind::SplunkHec, "http://127.0.0.1:1"),
                    ch,
                ],
                email_mask,
                true,
            ),
        ];

        for (label, dests, pii_cfg, use_marks) in scenarios {
            let cfg = make_direct_type_cfg(
                dests,
                vec![
                    "fortinet-fortigate".to_owned(),
                    "suricata".to_owned(),
                    "iis".to_owned(),
                ],
                pii_cfg,
            );
            let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
            let state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
            assert!(state_d.direct_types_eligible, "{label}");

            let mut sess_d = DirectBatchSession::new(&state_d);
            let mut sess_t = DirectBatchSession::new(&state_t);
            sess_t.set_direct_type_output_disabled(true);

            let mut ready_d = Vec::new();
            let mut ready_t = Vec::new();
            let mut marks = ByteMarks::default();
            let mut now_d = 1_767_225_600_000_000_000u64;
            let mut now_t = 1_767_225_600_000_000_000u64;
            let mut uid_seq = 90_000u64;
            let mut line = Vec::with_capacity(2048);

            // Run both Route (generic header) and ForType (source-named header) scopes.
            for scope_pass in 0..2 {
                for &body in bodies {
                    pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                    let hdr = if scope_pass == 0 {
                        hdr_route
                    } else if body.starts_with('{') {
                        hdr_suri
                    } else if body.starts_with("date=") {
                        hdr_fg
                    } else {
                        hdr_route
                    };
                    line.clear();
                    line.extend_from_slice(hdr.as_bytes());
                    line.extend_from_slice(body.as_bytes());
                    let text = if use_marks {
                        marks.keep(0);
                        marks.cover(&line, line.len());
                        LogText::marked(&line, 0..line.len(), &marks)
                    } else {
                        LogText::unmarked(&line)
                    };
                    sess_d.push_syslog_text_at(
                        text,
                        b"syslog",
                        &state_d,
                        10_000,
                        &mut now_d,
                        &mut ready_d,
                    );
                    sess_t.push_syslog_text_at(
                        text,
                        b"syslog",
                        &state_t,
                        10_000,
                        &mut now_t,
                        &mut ready_t,
                    );
                }
            }

            let layout_hits = sess_d.direct_layout_hits();
            assert!(
                layout_hits >= 10,
                "{label}: expected whole-layout hits >= 10, got {layout_hits}"
            );

            let cd = sess_d.flush_all(&state_d, &mut ready_d);
            let ct = sess_t.flush_all(&state_t, &mut ready_t);
            assert_direct_types_batches_equal(
                label, cd, ct, &ready_d, &ready_t, &pii_d, &pii_t, &state_d, &state_t,
            );
            for batch in &ready_d {
                assert!(
                    !batch.batch.body.windows(12).any(|w| w == b"@example.com")
                        && !batch.batch.body.windows(9).any(|w| w == b"@corp.org"),
                    "{label}: unmasked email leaked into output"
                );
            }
            router_d.shutdown().await;
            router_t.shutdown().await;
        }
    }

    /// Steps that turn values into other kinds. Each is a type for `name=value` and one for JSON.
    const VALUE_STEPS: &[&str] = &[
        r#"{"type":"attribute-remapper","sources":["code"],"target":"code_text","preserve_source":true,"target_format":"string"},
            {"type":"attribute-remapper","sources":["ratio"],"target":"ratio","override_on_conflict":true,"target_format":"string"},
            {"type":"attribute-remapper","sources":["flag","other"],"target":"net.flag"}"#,
        r#"{"type":"service-remapper","sources":["app"]},{"type":"status-remapper","sources":["lvl"]}"#,
        r#"{"type":"trace-id-remapper","sources":["trace"]},{"type":"span-id-remapper","sources":["span"]}"#,
        r#"{"type":"string-builder-processor","target":"summary","template":"%{code}/%{amount}/%{n} %{who}","replace_missing":true}"#,
        r#"{"type":"string-builder-processor","target":"team","template":"ops@example.com","replace_missing":true},
            {"type":"string-builder-processor","target":"place","template":"here","replace_missing":true}"#,
        r#"{"type":"lookup-processor","source":"amount","target":"amount_name","lookup_table":[["42","answer"],["7","ann@example.com"]],"default_lookup":"other"}"#,
        r#"{"type":"category-processor","target":"size","categories":[{"name":"small","query":"@n:[0 TO 99]"},{"name":"large","query":"@n:>=100"}]}"#,
        r#"{"type":"attribute-remapper","sources":["amount"],"target":"amount_whole","target_format":"integer","preserve_source":true},
            {"type":"attribute-remapper","sources":["code"],"target":"code_number","target_format":"double","preserve_source":true},
            {"type":"arithmetic-processor","expression":"n * 1000","target":"n_milli"},
            {"type":"message-remapper","sources":["msg"]}"#,
    ];

    fn write_value_types() -> std::path::PathBuf {
        const PAIRS: &str = r#"{"type":"grok-parser","match_rules":"pairs %{data::keyvalueText(\"=\", \"/:=,{\")}"},"#;
        let dir = std::env::temp_dir().join(format!("hallow-values-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (at, steps) in VALUE_STEPS.iter().enumerate() {
            for (kind, is_json, first) in [("pairs", false, PAIRS), ("json", true, "")] {
                let id = format!("{kind}-{at}");
                let def = format!(
                    r#"{{"id":"{id}","name":"{id}","upstream_repo":"","upstream_commit":"","upstream_path":"","license":"","sources":["{id}"],"detect_literals":["zz_marker"],"json_hint":{is_json},"processors":[{first}{steps}]}}"#
                );
                std::fs::write(dir.join(format!("{id}.json")), def).unwrap();
            }
        }
        dir
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn values_of_every_kind_are_written_as_on_the_slow_path() {
        const PLAIN: &[&str] = &[
            "0",
            "7",
            "443",
            "-7",
            "1.5",
            "-0.25",
            "013",
            "1e5",
            "+6",
            "true",
            "false",
            "word",
            "10.1.2.3",
            "1234567890123",
            "1234567890123456789",
            "99999999999999999999",
            "a@example.com",
        ];
        const QUOTED: &[&str] = &[
            r#""plain""#,
            r#""two words""#,
            r#""ann@example.com""#,
            r#""say \"hi\" \\ ann@example.com end""#,
            r#""4111111111111111""#,
        ];
        const JSON: &[&str] = &[
            "0",
            "7",
            "443",
            "-7",
            "1.5",
            "1e5",
            "true",
            "false",
            "null",
            "1234567890123",
            r#""word""#,
            r#""013""#,
            r#""12""#,
            r#""ann@example.com""#,
            r#"["a","b"]"#,
            r#"{"in":1}"#,
        ];
        const NAMES: [&str; 12] = [
            "code", "amount", "ratio", "flag", "app", "trace", "span", "lvl", "n", "who", "msg",
            "proc_id",
        ];
        let dir = write_value_types();
        let mut rng = DirectTestRng::new(0x5EED_0FA1_1C1A_5500);
        let mut logs: Vec<(bool, String)> = Vec::new();
        for round in 0..8_400 {
            // (most logs have the values of the first one, but for two, so that layouts are learned)
            let is_json = round % 2 == 0;
            let mut values: Vec<&str> = NAMES
                .iter()
                .map(|name| match (*name, is_json) {
                    ("trace", _) => r#""4bf92f3577b34da6a3ce929d0e0e4736""#,
                    ("span", _) => r#""00f067aa0ba902b7""#,
                    ("who" | "msg", _) => r#""ann""#,
                    ("app" | "lvl", false) => "info",
                    ("app" | "lvl", true) => r#""info""#,
                    _ => "42",
                })
                .collect();
            for _ in 0..rng.below(3) {
                let pool = match (is_json, rng.below(3)) {
                    (true, _) => JSON,
                    (false, 0) => QUOTED,
                    (false, _) => PLAIN,
                };
                let at = rng.below(NAMES.len());
                values[at] = rng.pick(pool);
            }
            let pairs = NAMES.iter().zip(&values);
            // (now and then a name that no other log has)
            let extra = format!("only_{round}");
            let extra = (round % 7 == 0).then_some((&extra[..], "42"));
            let pairs = pairs.map(|(n, v)| (*n, *v)).chain(extra);
            logs.push((
                is_json,
                if is_json {
                    let all: Vec<String> = pairs.map(|(n, v)| format!(r#""{n}":{v}"#)).collect();
                    format!(r#"{{"zz_marker":1,{}}}"#, all.join(","))
                } else {
                    let all: Vec<String> = pairs.map(|(n, v)| format!("{n}={v}")).collect();
                    format!("zz_marker=1 {}", all.join(" "))
                },
            ));
        }

        let only_email = PiiConfig {
            enabled: true,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };
        let all_kinds = PiiConfig {
            enabled: true,
            ..Default::default()
        };
        // A rule for values that Hallow writes by itself too: the type, the severity and the ids.
        let own_rule = |action| PiiConfig {
            skip_fields: Vec::new(),
            custom_rules: vec![crate::pii::CustomPiiRule {
                name: "own".to_owned(),
                pattern: "json-[0-4]|info|4bf92f[0-9a-f]+|here".to_owned(),
                action,
                ..Default::default()
            }],
            ..all_kinds.clone()
        };
        let mut table = test_dest("ch", DestinationKind::Clickhouse, "http://127.0.0.1:1");
        table.format = "json_each_row".to_owned();
        table.attributes_field = Some("attributes".to_owned());
        let splunk = || test_dest("sp", DestinationKind::SplunkHec, "http://127.0.0.1:1");
        let webhook = || test_dest("wh", DestinationKind::Webhook, "http://127.0.0.1:1/w");
        for (label, dests, pii) in [
            ("webhook, no rules", vec![webhook()], PiiConfig::default()),
            ("webhook, email", vec![webhook()], only_email.clone()),
            ("splunk, email", vec![splunk()], only_email),
            ("splunk, all rules", vec![splunk()], all_kinds.clone()),
            (
                "webhook, own rule",
                vec![webhook()],
                own_rule(PiiAction::Mask),
            ),
            (
                "splunk, own rule",
                vec![splunk()],
                own_rule(PiiAction::DropField),
            ),
            (
                "table and splunk, all rules",
                vec![table, splunk()],
                all_kinds.clone(),
            ),
        ] {
            let mut cfg = make_direct_type_cfg(dests, Vec::new(), pii);
            cfg.log_types.definitions_dir = dir.display().to_string();
            let pii_d = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let pii_t = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
            let router_d = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let router_t = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
            let state_d = state_for(&cfg, Arc::clone(&pii_d), Arc::clone(&router_d), None);
            let state_t = state_for(&cfg, Arc::clone(&pii_t), Arc::clone(&router_t), None);
            let mut sess_d = DirectBatchSession::new(&state_d);
            let mut sess_t = DirectBatchSession::new(&state_t);
            sess_t.set_direct_type_output_disabled(true);
            let (mut ready_d, mut ready_t) = (Vec::new(), Vec::new());
            let mut marks = ByteMarks::default();
            let (mut now_d, mut now_t) = (1_767_225_600_000_000_000u64, 1_767_225_600_000_000_000);
            let mut uid_seq = 200_000u64;
            for (at, (is_json, log)) in logs.iter().enumerate() {
                pin_empty_batch_uids(&mut sess_d, &mut sess_t, &mut uid_seq);
                let kind = if *is_json { "json" } else { "pairs" };
                let app = &format!("{kind}-{}", at / 2 % VALUE_STEPS.len());
                if at % 4 < 2 {
                    let line = format!("<134>1 2026-04-12T10:00:00Z host-1 {app} 42 - - {log}");
                    marks.keep(0);
                    marks.cover(line.as_bytes(), line.len());
                    let text = LogText::marked(line.as_bytes(), 0..line.len(), &marks);
                    for (sess, state, now, ready) in [
                        (&mut sess_d, &state_d, &mut now_d, &mut ready_d),
                        (&mut sess_t, &state_t, &mut now_t, &mut ready_t),
                    ] {
                        sess.push_syslog_text_at(text, b"syslog", state, 10_000, now, ready);
                    }
                } else {
                    // (a log without a service gets the one that a field of it says)
                    let named = at % 3 == 0;
                    let rec = DirectLogRecord {
                        timestamp_ns: 1_767_225_600_000_000_000 + at as u64,
                        severity_number: 9,
                        severity_text: b"INFO",
                        service_name: if named { b"" } else { app.as_bytes() },
                        body: log.as_bytes(),
                    };
                    let has: [(&[u8], &[u8]); 4] = [
                        (b"hallow.log_type", app.as_bytes()),
                        (b"host", b"h-1"),
                        (b"ratio", b"kept"),
                        (b"trace_id", b"kept too"),
                    ];
                    let fields = LogFields {
                        list: match (named, at % 8 < 4) {
                            (true, true) => &has,
                            (true, false) => &has[..1],
                            (false, true) => &has[1..],
                            (false, false) => &[],
                        },
                        ..Default::default()
                    };
                    sess_d.push_record(&rec, &fields, &state_d, &mut ready_d);
                    sess_t.push_record(&rec, &fields, &state_t, &mut ready_t);
                }
                if ready_d.len() >= 8 || at % 100 == 99 || at + 1 == logs.len() {
                    let cd = sess_d.flush_all(&state_d, &mut ready_d);
                    let ct = sess_t.flush_all(&state_t, &mut ready_t);
                    assert_direct_types_batches_equal(
                        &format!("{label}, up to log {at}"),
                        cd,
                        ct,
                        &ready_d,
                        &ready_t,
                        &pii_d,
                        &pii_t,
                        &state_d,
                        &state_t,
                    );
                    ready_d.clear();
                    ready_t.clear();
                }
            }
            let by_layout = sess_d.direct_layout_hits();
            assert!(
                by_layout > 1_500,
                "{label}: {by_layout} logs by their layout"
            );
            router_d.shutdown().await;
            router_t.shutdown().await;
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
