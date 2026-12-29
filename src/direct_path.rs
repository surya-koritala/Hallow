//! Direct single-pass log path: read bytes -> parse -> mask -> write destination wire format
//! in one pass, handing finished encoded HTTP batches to `DestinationRouter`'s existing delivery,
//! backpressure, retry, WAL, DLQ, quarantine, metrics, and shutdown machinery. Its sources are
//! syslog, OTLP, Splunk HEC and files (`src/sources/tail.rs`).
//! Repeated logs are folded before they are written (`src/fold.rs`).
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
//!      - Parses `<PRI>` (`0..=191`), maps `pri & 7` to OTLP severity (`0->21`, `1->20`, `2->19`,
//!        `3->17`, `4->13`, `5|6->9`, `7->5`) and text (`21..=24->FATAL`, `17..=20->ERROR`,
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
//!    - `DrainLogFolder::ingest_log` passes records through untouched when `logs.enabled == false`
//!      (or folds templates into window summaries when `logs.enabled == true`).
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
//! - **Log pipeline features**: `logs.enabled` (Drain folding + `hallow.dedup.count` summaries),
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

use crate::byte_marks::{AT_SIGN, ByteMarks, SEPARATOR, SPECIAL};
use crate::cold::LogArchive;
use crate::config::HallowConfig;
use crate::control::preview::LiveCaptureHub;
use crate::destinations::fields::{
    FieldsText, LogFields, RECORD_ATTRIBUTES, RESOURCE_ATTRIBUTES, SyslogHeader, SyslogNumbers,
    Value, for_each_attribute, for_each_resource_attribute, for_each_resource_field, is_number,
    value_text,
};
use crate::destinations::http_sinks::{
    EncodedHttpBatch, append_path_if_missing, clickhouse_insert_uri, splunk_event_id,
};
use crate::destinations::router::{SMALL_BATCH_BYTES, next_batch_uid};
use crate::destinations::{
    DestSignal, DestinationConfig, DestinationKind, DestinationRouter, FieldsForm,
    compress_outbound, severity_num_to_text, utf8_lossy,
};
use crate::exporter::LogExporter;
use crate::fold::{Fate, LogFolders, SessionFolds};
use crate::logs::{EmittedLog, LogBatchFramer, LogSample, MAX_SAMPLE_BYTES, cut_sample};
use crate::lookup::LookupRegistry;
use crate::pii::{MaskOut, PiiCache, PiiFirewall, RedactOutcome};
use crate::pipeline::{PipelineEngine, PipelineVmState, utf8_floor_boundary};
use crate::server::{RuntimeMetrics, append_otlp_attr_kv, load_otlp_log_attrs_into_tape};
use crate::sources::syslog::MAX_SYSLOG_TEXTS;
use crate::sources::{decompress_http_body, mini_json, unix_now_ns};
use crate::stateful::encode_ch_string;
use crate::tape::{
    ByteRange, EventKind, EventTape, FieldValue, MAX_KEY_BYTES, YEAR_FROM_CLOCK, parse_syslog_into,
};
use crate::wire::{
    append_len_field, encode_varint, peek_first_resource_service_name, read_len_delimited,
    read_tag, read_varint, scan_export_logs_request, skip_field,
};
use bytes::Bytes;
use memchr::{memchr, memchr2, memchr3};
use std::borrow::Cow;
use std::io::Write as _;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;
const MAX_DIRECT_BATCH_BYTES: usize = 512 * 1024;
const COMPRESSION_HEADROOM_BYTES: usize = 4096;
const DEFAULT_OUT_POOL_BUF_BYTES: usize = 256 * 1024;
const DEFAULT_OUT_POOL_MAX_BUFS: usize = 32;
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
        let mut buf = self
            .free
            .lock()
            .ok()
            .and_then(|mut guard| guard.pop())
            .map_or_else(
                || {
                    self.allocated.fetch_add(1, Ordering::Relaxed);
                    Vec::with_capacity(self.default_cap.max(min_cap))
                },
                |mut reused_buf| {
                    self.reused.fetch_add(1, Ordering::Relaxed);
                    reused_buf.clear();
                    if reused_buf.capacity() < min_cap {
                        reused_buf.reserve(min_cap - reused_buf.capacity());
                    }
                    reused_buf
                },
            );
        buf.clear();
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
    pub fn recycle(&self, mut buf: Vec<u8>, tracked_cap: usize) {
        self.in_use.fetch_sub(1, Ordering::Relaxed);
        self.in_use_bytes.fetch_sub(tracked_cap, Ordering::Relaxed);
        buf.clear();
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
    len: usize,
    tracked_cap: usize,
    pool: Arc<BufferPool>,
}

impl AsRef<[u8]> for PooledOutputBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buf[..self.len]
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
        Self {
            output_pool: Arc::new(BufferPool::new(
                DEFAULT_OUT_POOL_MAX_BUFS,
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

/// Returns `true` when `d` is an HTTP log destination format supported natively by the direct path
/// (Webhook JSON, `ClickHouse` `JSONEachRow` or `RowBinary`, Splunk HEC, or OTLP).
pub fn is_supported_direct_destination(d: &DestinationConfig) -> bool {
    if !d.failover_to.trim().is_empty() {
        return false;
    }
    match d.kind {
        DestinationKind::Webhook | DestinationKind::SplunkHec | DestinationKind::OtlpHttp => true,
        DestinationKind::Clickhouse => {
            let fmt = d.format.trim();
            ["", "json_each_row", "row_binary"]
                .iter()
                .any(|known| fmt.eq_ignore_ascii_case(known))
        }
        _ => false,
    }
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

    let mut has_log_target = false;
    if cfg.destinations.routes.is_empty() {
        for d in &enabled_dests {
            if !d.accepts_signal(DestSignal::Logs) {
                continue;
            }
            has_log_target = true;
            if !is_supported_direct_destination(d) {
                return DirectPathDecision::Fallback("unsupported_destination");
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
                    return DirectPathDecision::Fallback("unknown_route_target");
                };
                if !dest.accepts_signal(DestSignal::Logs) {
                    continue;
                }
                has_log_target = true;
                if !is_supported_direct_destination(dest) {
                    return DirectPathDecision::Fallback("unsupported_destination");
                }
            }
        }
    }

    if has_log_target {
        DirectPathDecision::Active
    } else {
        without_destinations("no_log_destinations")
    }
}

/// Service name matcher identical to `DestinationRouter`'s `service_matches`
/// (`""`, `"*"`, trailing-`*` prefix glob, or exact match).
#[inline]
pub fn service_matches(pattern: &str, service: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        service.starts_with(prefix)
    } else {
        service == pattern
    }
}

// ============================================================================
// Direct Destination Format & Routing Plan
// ============================================================================

/// Supported direct-path HTTP log encoding formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectDestFormat {
    WebhookJson,
    ClickhouseJsonEachRow,
    ClickhouseRowBinary,
    SplunkHec,
    OtlpHttp,
}

#[derive(Debug, Clone)]
pub(crate) struct DirectDestTarget {
    pub(crate) dest_idx: usize,
    pub(crate) format: DirectDestFormat,
    pub(crate) static_uri: String,
    pub(crate) endpoint_base: String,
    pub(crate) database: String,
    pub(crate) raw_table: String,
    pub(crate) table_has_template: bool,
    pub(crate) index: String,
    pub(crate) index_has_template: bool,
    pub(crate) compression: String,
    pub(crate) max_rows: usize,
    pub(crate) max_bytes: usize,
    pub(crate) vendor_cap_bytes: Option<usize>,
    fields: FieldsForm,
    fields_name: String,
}

impl DirectDestTarget {
    fn from_config(dest_idx: usize, cfg: &DestinationConfig) -> Option<Self> {
        let format = match cfg.kind {
            DestinationKind::Webhook => DirectDestFormat::WebhookJson,
            DestinationKind::SplunkHec => DirectDestFormat::SplunkHec,
            DestinationKind::OtlpHttp => DirectDestFormat::OtlpHttp,
            DestinationKind::Clickhouse => {
                let fmt = cfg.format.trim();
                if fmt.is_empty() || fmt.eq_ignore_ascii_case("json_each_row") {
                    DirectDestFormat::ClickhouseJsonEachRow
                } else if fmt.eq_ignore_ascii_case("row_binary") {
                    DirectDestFormat::ClickhouseRowBinary
                } else {
                    return None;
                }
            }
            _ => return None,
        };
        let limits = cfg.effective_batch_limits();
        let compression = cfg.compression.trim().to_owned();
        let compressed =
            compression.eq_ignore_ascii_case("gzip") || compression.eq_ignore_ascii_case("zstd");
        let vendor_cap_bytes = cfg.kind.vendor_payload_cap().map(|cap| {
            let base = cap.max_uncompressed_bytes.min(cap.max_wire_bytes);
            if compressed {
                base.saturating_sub(COMPRESSION_HEADROOM_BYTES)
            } else {
                base
            }
        });
        let queue_cap = cfg.max_queue_bytes.clamp(64 * 1024, 512 * 1024 * 1024);
        let mut max_bytes = limits
            .max_bytes
            .min(MAX_DIRECT_BATCH_BYTES)
            .min(queue_cap / 2)
            .max(4096);
        if let Some(vcap) = vendor_cap_bytes {
            max_bytes = max_bytes.min(vcap);
        }
        let max_rows = if cfg.batch_max_rows == 0 {
            usize::MAX
        } else {
            limits.max_rows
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
        let table_has_template = cfg.kind == DestinationKind::Clickhouse
            && !endpoint_has_query
            && crate::expr::has_template_vars(&raw_table);
        let static_uri = match format {
            DirectDestFormat::WebhookJson => cfg.endpoint.clone(),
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
        };
        let index = cfg.index.clone();
        let index_has_template =
            format == DirectDestFormat::SplunkHec && crate::expr::has_template_vars(&index);

        Some(Self {
            dest_idx,
            format,
            static_uri,
            endpoint_base,
            database,
            raw_table,
            table_has_template,
            index,
            index_has_template,
            compression,
            max_rows,
            max_bytes,
            vendor_cap_bytes,
            fields: FieldsForm::of(cfg),
            fields_name: cfg.fields_name().to_owned(),
        })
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
            endpoint_base: none(),
            database: none(),
            raw_table: none(),
            table_has_template: false,
            index: none(),
            index_has_template: false,
            compression: none(),
            max_rows: batch_max_records.max(1),
            max_bytes: MAX_DIRECT_BATCH_BYTES,
            vendor_cap_bytes: None,
            fields: FieldsForm::Otlp,
            fields_name: none(),
        }
    }

    fn resolve_clickhouse_uri(&self, service: &str, severity_text: &str) -> String {
        if !self.table_has_template {
            return self.static_uri.clone();
        }
        let tbl = crate::expr::interpolate_template(
            &self.raw_table,
            |k| match k {
                "service" | "service.name" => Some(service),
                "severity" | "level" => Some(severity_text),
                _ => None,
            },
            "hallow_logs",
        );
        clickhouse_insert_uri(
            &self.endpoint_base,
            &self.database,
            &tbl,
            &self.fields_name,
            clickhouse_format_name(self.format),
        )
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
struct DirectRoute {
    match_service: String,
    is_wildcard: bool,
    targets: Vec<usize>,
    weighted_ring: Vec<usize>,
    is_weighted: bool,
    final_route: bool,
    cursor: AtomicUsize,
}

/// Precompiled direct-path routing table and per-destination encoder descriptors.
#[derive(Debug)]
pub struct DirectRoutingPlan {
    targets: Vec<Option<DirectDestTarget>>,
    routes: Vec<DirectRoute>,
    static_targets: Vec<usize>,
    is_per_batch_static: bool,
    /// The target for `[hot_export]`, which comes after those of the router and gets all logs.
    exporter: Option<usize>,
    /// The target for the archive, which gets all logs before the pipelines and folding.
    archive: Option<usize>,
}

impl DirectRoutingPlan {
    fn compile(cfg: &HallowConfig, router: &DestinationRouter, taps: &LogTaps) -> Option<Self> {
        let dest_count = router.dest_count();
        let mut targets = Vec::with_capacity(dest_count + 2);
        for idx in 0..dest_count {
            let dcfg = router.dest_config(idx)?;
            if dcfg.accepts_signal(DestSignal::Logs) {
                targets.push(DirectDestTarget::from_config(idx, dcfg));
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

        if cfg.destinations.routes.is_empty() || dest_count == 0 {
            let static_targets = every_target;
            if static_targets.is_empty() && archive.is_none() {
                return None;
            }
            return Some(Self {
                targets,
                routes: Vec::new(),
                static_targets,
                is_per_batch_static: true,
                exporter,
                archive,
            });
        }

        let mut compiled_routes = Vec::new();
        for r in &cfg.destinations.routes {
            let sig = r.match_signal.trim().to_ascii_lowercase();
            if !sig.is_empty() && sig != "*" && sig != "logs" {
                continue;
            }
            let is_weighted = r.pool_mode.trim().eq_ignore_ascii_case("weighted");
            let mut r_targets = Vec::new();
            let mut weighted_ring = Vec::new();
            for tname in &r.targets {
                let idx = router.dest_index(tname)?;
                if targets.get(idx).and_then(Option::as_ref).is_none() {
                    continue;
                }
                r_targets.push(idx);
                let w = router
                    .dest_config(idx)
                    .map_or(1, |d| d.weight.clamp(1, 100));
                for _ in 0..w {
                    weighted_ring.push(idx);
                }
            }
            let pat = r.match_service.trim().to_owned();
            let is_wildcard = pat.is_empty() || pat == "*";
            compiled_routes.push(DirectRoute {
                match_service: pat,
                is_wildcard,
                targets: r_targets,
                weighted_ring,
                is_weighted,
                final_route: r.final_route,
                cursor: AtomicUsize::new(0),
            });
        }

        let is_per_batch_static = compiled_routes
            .iter()
            .all(|r| r.is_wildcard && !r.is_weighted);
        let mut static_targets = Vec::new();
        if is_per_batch_static {
            for r in &compiled_routes {
                static_targets.extend_from_slice(&r.targets);
                if r.final_route {
                    break;
                }
            }
            static_targets.extend(exporter);
        }

        Some(Self {
            targets,
            routes: compiled_routes,
            static_targets,
            is_per_batch_static,
            exporter,
            archive,
        })
    }

    #[inline]
    pub(crate) fn dest_count(&self) -> usize {
        self.targets.len()
    }

    #[inline]
    pub(crate) fn target(&self, idx: usize) -> Option<&DirectDestTarget> {
        self.targets.get(idx).and_then(Option::as_ref)
    }

    fn resolve_dests_into(&self, service: &str, out: &mut Vec<usize>) {
        out.clear();
        if self.is_per_batch_static {
            out.extend_from_slice(&self.static_targets);
            return;
        }
        for route in &self.routes {
            if !route.is_wildcard && !service_matches(&route.match_service, service) {
                continue;
            }
            if route.is_weighted {
                if !route.weighted_ring.is_empty() {
                    let slot =
                        route.cursor.fetch_add(1, Ordering::Relaxed) % route.weighted_ring.len();
                    out.push(route.weighted_ring[slot]);
                }
            } else {
                out.extend_from_slice(&route.targets);
            }
            if route.final_route {
                break;
            }
        }
        out.extend(self.exporter);
    }
}

/// What gets all logs, whatever the routes are.
#[derive(Debug, Clone, Default)]
pub struct LogTaps {
    /// `[hot_export]`
    pub exporter: Option<LogExporter>,
    /// `[cold_tap]`
    pub archive: Option<LogArchive>,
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
    folding: Option<LogFolding>,
}

/// How repeated logs are folded.
#[derive(Debug)]
struct LogFolding {
    folders: Arc<LogFolders>,
    /// Logs with at least this severity are never folded. 0 = fold all.
    passthrough_severity_min: u8,
}

impl LogFolding {
    #[inline]
    const fn takes(&self, severity: u8) -> bool {
        self.passthrough_severity_min == 0 || severity < self.passthrough_severity_min
    }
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
    fn load(
        &mut self,
        engine: &PipelineEngine,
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
            if engine.reads_body() { body } else { b"" },
        );
        let mut whole = None;
        if let Some(event) = tape.event_mut(event) {
            event.masks_body_late = engine.can_mask_body_late();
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
    fn can_leave(&mut self, pipelines: &LogPipelines, fields: &LogFields<'_>) -> bool {
        if fields.list.is_empty() {
            if fields.record.is_empty() {
                return fields.syslog.is_none() || pipelines.leaves_syslog;
            }
            if fields.syslog.is_none() && self.left_alone == fields.record {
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
                && pipelines.engine.leaves_alone(name);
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
        folders: &Arc<LogFolders>,
    ) -> Self {
        let decision = evaluate_direct_path_eligibility(cfg);
        let eligible = !matches!(decision, DirectPathDecision::Fallback(_));
        let plan = eligible
            .then(|| DirectRoutingPlan::compile(cfg, &destinations, &taps))
            .flatten();
        let effective_decision = if eligible && plan.is_none() {
            DirectPathDecision::Fallback("no_active_log_plan")
        } else {
            decision
        };
        Self {
            decision: effective_decision,
            pii,
            destinations,
            plan,
            taps,
            pipelines: pipelines.is_enabled().then(|| LogPipelines {
                leaves_syslog: SyslogHeader::names()
                    .iter()
                    .all(|name| pipelines.leaves_alone(name)),
                engine: pipelines,
                lookups,
                idle: Mutex::default(),
            }),
            folding: cfg.logs.enabled.then(|| LogFolding {
                folders: Arc::clone(folders),
                passthrough_severity_min: cfg.logs.passthrough_severity_min,
            }),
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
            || self.plan.as_ref().is_some_and(|plan| {
                let mut targets = plan.targets.iter().flatten();
                targets.any(|target| target.fields.is_on())
            })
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

    /// Hand `batch` to its destination as soon as that has room.
    pub(crate) async fn deliver(&self, batch: ReadyDirectBatch) {
        let count = batch.batch.event_count;
        if let Some(exporter) = self.exporter_for(&batch) {
            exporter.send(batch.batch.body, count).await;
        } else if let Some(archive) = self.archive_for(&batch) {
            archive.send(batch.batch.body, count).await;
        } else {
            self.destinations
                .enqueue_preencoded_backpressured(batch.dest_idx, batch.batch, batch.batch_uid)
                .await;
        }
    }

    /// Keep a batch that was not handed over: in the WAL or dead letter store of its destination if
    /// it has one, and otherwise count it as dropped.
    pub(crate) async fn persist(&self, batch: ReadyDirectBatch) {
        if let Some(exporter) = self.exporter_for(&batch) {
            exporter.count_dropped();
        } else if let Some(archive) = self.archive_for(&batch) {
            archive.send_now(batch.batch.body, batch.batch.event_count);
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

/// Shared handle passed to log sources so they can observe live reloads, metrics, and capture.
#[derive(Debug, Clone)]
pub struct DirectLogContext {
    pub state_rx: watch::Receiver<Arc<DirectLogState>>,
    pub runtime_metrics: Arc<RuntimeMetrics>,
    pub capture: Arc<LiveCaptureHub>,
    pub pools: Arc<DirectBufferPools>,
    /// Limits the bytes of accepted requests that are not with their destinations yet
    /// (`ingress.max_ingest_queue_bytes`), together with the standard path.
    pub ingest_budget: Arc<Semaphore>,
    pub max_ingest_bytes: usize,
}

/// How long a request waits for its logs to reach their destinations before it is answered.
const MAX_REQUEST_WAIT: Duration = Duration::from_secs(1);

impl DirectLogContext {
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
        let mut session =
            DirectBatchSession::new_with_pool(state, Some(Arc::clone(&self.pools.output_pool)));
        session.refusable = true;
        session.expect(size);
        let mut ready = Vec::with_capacity(4);
        let Some((count, finished)) = request.encode_part(state, &mut session, &mut ready) else {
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
            self.count_request(false);
            return HecDirectOutcome::Backpressure;
        }
        if let Some(Some(more)) = more {
            room.merge(more);
        }
        self.count_request(true);
        session.accept();
        let mut counts = session.take_counts(state);

        let metrics = Arc::clone(&self.runtime_metrics);
        let state = Arc::clone(state);
        let mut rest = (!finished).then_some((request, session));
        let delivery = tokio::spawn(async move {
            loop {
                metrics.count_direct_logs(counts);
                for item in ready.drain(..) {
                    state.deliver(item).await;
                }
                let Some((request, session)) = rest.as_mut() else {
                    break;
                };
                let Some((_, finished)) = request.encode_part(&state, session, &mut ready) else {
                    break;
                };
                counts = session.take_counts(&state);
                if finished {
                    rest = None;
                }
            }
            drop(room);
        });
        let _ = tokio::time::timeout(MAX_REQUEST_WAIT, delivery).await;
        HecDirectOutcome::Accepted(total)
    }

    /// Resolves once every accepted request is with its destinations.
    pub(crate) async fn all_delivered(&self) {
        let all = u32::try_from(self.max_ingest_bytes).unwrap_or(u32::MAX);
        let _ = self.ingest_budget.acquire_many(all).await;
    }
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

/// Text together with the marks of the buffer it was received in, when that buffer has any.
#[derive(Clone, Copy)]
pub(crate) struct LogText<'a> {
    text: &'a [u8],
    marks: Option<(&'a ByteMarks, usize)>,
}

impl<'a> LogText<'a> {
    pub(crate) const fn text(self) -> &'a [u8] {
        self.text
    }

    pub(crate) const fn unmarked(text: &'a [u8]) -> Self {
        Self { text, marks: None }
    }

    /// `data[part]`, where `marks` belong to `data`.
    pub(crate) fn marked(data: &'a [u8], part: Range<usize>, marks: &'a ByteMarks) -> Self {
        Self {
            marks: Some((marks, part.start)),
            text: &data[part],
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
const fn syslog_severity_to_otlp(sev: u8) -> u8 {
    match sev {
        0 => 21,
        1 => 20,
        2 => 19,
        3 => 17,
        4 => 13,
        5 | 6 => 9,
        _ => 5,
    }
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

/// Same as [`header_words`] when the words are at most 64 bytes long together and have exactly one
/// space between them, without a branch for each word. Otherwise `None`.
#[inline(always)]
#[allow(clippy::inline_always)]
fn usual_header_words<'a>(
    rest: &'a [u8],
    marks: &ByteMarks,
    at: usize,
) -> Option<([&'a [u8]; 5], usize)> {
    const TS: usize = 2; // after the version and a space
    let ends = marks.window::<SEPARATOR>(at + TS);
    let mut left = ends;
    let [ts, host, app, process, msgid] = [(); 5].map(|()| {
        let end = left.trailing_zeros();
        left &= left.wrapping_sub(1);
        end as usize
    });
    if msgid >= 64 || TS + msgid >= rest.len() {
        return None;
    }
    let empty = ends & ((ends << 1) | 1);
    let not_space = ends & marks.window::<SPECIAL>(at + TS);
    if (empty | not_space) << (63 - msgid) != 0 {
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
            FieldValue::Str(text) => Some((name, tape.slice(text))),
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
    // (as text, because "+13" also counts as a number on the standard path)
    let Ok(pri_str) = std::str::from_utf8(&line[1..close]) else {
        return Some(DirectLogRecord {
            timestamp_ns: 0,
            severity_number: 9,
            severity_text: b"INFO",
            service_name: fallback_svc,
            body: line,
        });
    };
    let Ok(priority @ ..=191) = pri_str.parse::<u8>() else {
        return Some(DirectLogRecord {
            timestamp_ns: 0,
            severity_number: 9,
            severity_text: b"INFO",
            service_name: fallback_svc,
            body: line,
        });
    };

    header.numbers = Some(SyslogNumbers {
        priority,
        version: None,
    });
    let otlp_sev = syslog_severity_to_otlp(priority & 0x07);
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
    let plain = |chunk: &[u8; 32]| {
        chunk.iter().fold(0u8, |hits, &b| {
            hits | u8::from(b.wrapping_sub(0x20) >= 0x60)
                | u8::from(b == b'"')
                | u8::from(b == b'\\')
        }) == 0
    };
    let (chunks, rest) = raw.as_chunks::<32>();
    let mut last = [b' '; 32];
    last[..rest.len()].copy_from_slice(rest);
    chunks.iter().all(plain) && plain(&last)
}

/// Append one quote, backslash or control character as JSON writes it.
#[inline]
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

/// Append `raw` to an open JSON string in `out`, replacing invalid UTF-8.
#[inline]
fn push_json_text(out: &mut Vec<u8>, raw: &[u8]) {
    if is_plain_json_text(raw) {
        out.extend_from_slice(raw);
        return;
    }
    for chunk in raw.utf8_chunks() {
        push_json_escaped_valid_utf8(out, chunk.valid().as_bytes());
        if !chunk.invalid().is_empty() {
            out.extend_from_slice("\u{FFFD}".as_bytes());
        }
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

/// Same as [`push_json_text`] for `body.text[part]`, going from mark to mark.
#[inline]
fn push_json_part(out: &mut Vec<u8>, body: LogText<'_>, part: Range<usize>) {
    let Some((marks, at)) = body.marks else {
        push_json_text(out, &body.text[part]);
        return;
    };
    let mut from = part.start;
    while let Some(hit) = marks.next::<SPECIAL>(at + from, at + part.end) {
        let hit = hit - at;
        let b = body.text[hit];
        if !b.is_ascii() {
            push_json_text(out, &body.text[from..part.end]);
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
    if JSON {
        push_json_part(out, body, part);
    } else {
        out.extend_from_slice(utf8_lossy(&body.text[part]).as_bytes());
    }
}

/// Writes masked text straight into the row, inside an open JSON string or as it is. Everything
/// masked is ASCII, so cutting the text there never splits a character.
struct MaskedBody<'a, const JSON: bool> {
    out: &'a mut Vec<u8>,
    body: LogText<'a>,
}

impl<const JSON: bool> MaskOut for MaskedBody<'_, JSON> {
    fn begin(&mut self) {}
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
    fn find_at_sign(&self, input: &[u8], from: usize) -> Option<usize> {
        match self.body.marks {
            Some((marks, at)) => marks
                .next::<AT_SIGN>(at + from, at + input.len())
                .map(|hit| hit - at),
            None => memchr(b'@', &input[from..]).map(|hit| from + hit),
        }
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
    masked.clear();
    let mut out = MaskedBody::<false> {
        out: &mut *masked,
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
            Self::Mask(body, pii, cache) => {
                let mut masked = MaskedBody::<JSON> {
                    out: &mut *out,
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

/// `a == b`, without a call for the short names that most logs have.
#[inline]
fn same_name(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.len() > 16 {
        return a == b;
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
            let mut text = *b"0000000000.000";
            let end = eight_digits(rounded % 100_000);
            text[..8].copy_from_slice(&eight_digits(rounded / 100_000));
            text[8..10].copy_from_slice(&end[3..5]);
            text[11..].copy_from_slice(&end[5..]);
            out.extend_from_slice(&text);
            return;
        }
    }
    let _ = write!(out, "{secs:.3}");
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
        let hash = Self::hash(header.words);
        let first = hash & self.places.len().wrapping_sub(1);
        let found = [first, first ^ 1].into_iter().find(|&at| {
            self.places.get(at).is_some_and(|kept| {
                same_name(&kept.raw, header.words)
                    && kept.numbers == header.numbers
                    && kept.masked == masking.fields
            })
        });
        found.unwrap_or_else(|| self.add(hash, form, header, masking))
    }

    #[cold]
    fn add(
        &mut self,
        hash: usize,
        form: &FieldsForm,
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
        Self::encode(&mut self.places[at], form, header, masking);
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
    fn encode(
        kept: &mut KeptHeader,
        form: &FieldsForm,
        header: &SyslogHeader<'_>,
        masking: &mut Masking<'_>,
    ) {
        kept.text.clear();
        let mut keep = true;
        header.for_each(|name, value| {
            let text = masking.field(name, value);
            // (what was masked is masked and counted again for the next log)
            keep &= matches!(text, Some(Cow::Borrowed(_)));
            if let Some(text) = text {
                form.add(&mut kept.text, name, &text);
            }
        });
        kept.alone.clear();
        form.write(&[&kept.text], &mut kept.alone);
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
        if form.is_on() {
            self.write_all(form, fields, masking, out);
        } else {
            form.write(&[], out);
        }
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
        for (name, value) in fields.of_tape() {
            form.add(&mut self.made, name, &value.text());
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

#[derive(Debug)]
struct DirectDestBuffer {
    /// The last one is for long names and is emptied after each row.
    middles: [RowMiddle; ROW_MIDDLES + 1],
    buf: Vec<u8>,
    /// Size of `buf` if it is from the pool.
    tracked_cap: usize,
    output_pool: Option<Arc<BufferPool>>,
    /// Bytes that the next batch will likely take: those of the last one.
    expected: usize,
    rows: usize,
    batch_uid: u64,
    resolved_uri: Option<String>,
    otlp: OtlpGroups,
    fields: RowFields,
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

    /// Bytes that count for the size of a batch besides its logs. The first resource does not, or
    /// a very long one would be sent again for each log.
    const fn extra(&self) -> usize {
        self.around - self.first_resource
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
                    let start = at.checked_sub(1).map_or(0, |before| self.runs[before].end);
                    out.extend_from_slice(&logs[start..run.end]);
                    at = run.next;
                }
            }
        }
        self.runs.clear();
        (self.around, self.first_resource) = (0, 0);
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
        }
        for group in &mut self.groups {
            group.bytes = 0;
            (group.first_run, group.last_run, group.next) = (Self::NONE, Self::NONE, Self::NONE);
        }
    }
}

/// The OTLP scopes of the sources, encoded.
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
const fn varint_len(len: usize) -> usize {
    ((len | 1).ilog2() / 7 + 1) as usize
}

impl DirectDestBuffer {
    fn new(cap: usize, output_pool: Option<Arc<BufferPool>>) -> Self {
        if output_pool.is_some() {
            // Lazy checkout on first record so idle destinations hold zero buffer memory.
            Self {
                middles: Default::default(),
                buf: Vec::new(),
                tracked_cap: 0,
                output_pool,
                expected: 0,
                rows: 0,
                batch_uid: 0,
                resolved_uri: None,
                otlp: OtlpGroups::default(),
                fields: RowFields::default(),
            }
        } else {
            Self {
                middles: Default::default(),
                buf: Vec::with_capacity(cap.min(64 * 1024)),
                tracked_cap: 0,
                output_pool: None,
                expected: 0,
                rows: 0,
                batch_uid: 0,
                resolved_uri: None,
                otlp: OtlpGroups::default(),
                fields: RowFields::default(),
            }
        }
    }

    /// Room for `expected` bytes. Only a large batch gets a buffer from the pool: with thousands of
    /// connections that send little, one for each would take gigabytes.
    fn ensure_buf(&mut self, expected: usize) {
        if self.buf.capacity() > 0 {
            return;
        }
        if expected > MAX_OWN_BUF_BYTES
            && let Some(ref pool) = self.output_pool
        {
            (self.buf, self.tracked_cap) = pool.checkout(expected);
        } else {
            self.buf.reserve_exact(expected);
        }
    }

    /// The encoded batch. Its buffer goes back to the pool when it is delivered, or now if the
    /// batch is small, because it may wait for others.
    fn take_body(&mut self) -> Bytes {
        let buf = std::mem::take(&mut self.buf);
        let tracked_cap = std::mem::take(&mut self.tracked_cap);
        let len = buf.len();
        self.expected = len;
        if let Some(pool) = self.output_pool.as_ref().filter(|_| tracked_cap > 0) {
            if len >= SMALL_BATCH_BYTES {
                return Bytes::from_owner(PooledOutputBytes {
                    buf,
                    len,
                    tracked_cap,
                    pool: Arc::clone(pool),
                });
            }
            let body = Bytes::copy_from_slice(&buf);
            pool.recycle(buf, tracked_cap);
            body
        } else if buf.capacity() > 2 * len {
            Bytes::copy_from_slice(&buf)
        } else {
            Bytes::from(buf)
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
    ) -> usize {
        if svc.len().max(sev_text.len()) > MAX_KEPT_NAME_BYTES {
            Self::encode_middle(
                &mut self.middles[ROW_MIDDLES],
                target,
                sev_num,
                sev_text,
                svc,
            );
            return ROW_MIDDLES;
        }
        let edge = |b: Option<&u8>| usize::from(b.copied().unwrap_or(0));
        let slot = (svc.len() * 31 + edge(svc.first()) * 7 + edge(svc.last()) * 3)
            .wrapping_add(usize::from(sev_num))
            % ROW_MIDDLES;
        let m = &mut self.middles[slot];
        if m.encoded.is_empty()
            || m.severity_number != sev_num
            || !same_name(&m.service, svc)
            || !same_name(&m.severity_text, sev_text)
        {
            Self::encode_middle(m, target, sev_num, sev_text, svc);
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
    ) {
        m.encoded.clear();
        m.service.clear();
        m.severity_text.clear();
        m.service.extend_from_slice(svc);
        m.severity_text.extend_from_slice(sev_text);
        m.severity_number = sev_num;
        let out = &mut m.encoded;
        match target.format {
            DirectDestFormat::WebhookJson => {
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
                out.extend_from_slice(b",\"source\":");
                push_json_bytes_lossy(out, svc);
                out.extend_from_slice(b",\"sourcetype\":\"hallow\",\"index\":");
                if target.index_has_template {
                    let (svc, sev) = (utf8_lossy(svc), utf8_lossy(sev_text));
                    let index = crate::expr::interpolate_template(
                        &target.index,
                        |k| match k {
                            "service" | "service.name" => Some(&*svc),
                            "severity" | "level" => Some(&*sev),
                            _ => None,
                        },
                        "hallow-logs",
                    );
                    push_json_bytes_lossy(out, index.as_bytes());
                } else {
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
        }
        m.len = out.len();
        out.resize(m.len.max(64), 0);
    }

    #[allow(clippy::too_many_arguments)]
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
        let sev_text = match sev_text {
            b"" if target.format != DirectDestFormat::OtlpHttp => {
                severity_num_to_text(sev_num).as_bytes()
            }
            text => text,
        };
        if self.rows == 0 {
            let expected = (self.expected + self.expected / 4).max(MIN_OWN_BUF_BYTES);
            self.ensure_buf(
                expected
                    .min(target.max_bytes)
                    .min(DEFAULT_OUT_POOL_BUF_BYTES),
            );
            self.buf.clear();
            if self.batch_uid == 0 {
                self.batch_uid = next_batch_uid();
            }
            if target.table_has_template {
                let svc_s = utf8_lossy(svc);
                let sev_s = utf8_lossy(sev_text);
                self.resolved_uri = Some(target.resolve_clickhouse_uri(&svc_s, &sev_s));
            }
        }
        let middle = self.middle(target, sev_num, sev_text, svc);
        let row_id = self.rows;
        let buf = &mut self.buf;
        match target.format {
            DirectDestFormat::WebhookJson => {
                push_row_start(buf, Some(if row_id == 0 { b'[' } else { b',' }), ts_ns);
            }
            DirectDestFormat::ClickhouseJsonEachRow => push_row_start(buf, None, ts_ns),
            DirectDestFormat::ClickhouseRowBinary => buf.extend_from_slice(&ts_ns.to_le_bytes()),
            DirectDestFormat::SplunkHec => {
                buf.extend_from_slice(b"{\"time\":");
                push_seconds(buf, ts_ns);
            }
            DirectDestFormat::OtlpHttp => {
                let group = self.otlp.find(svc, fields, &mut masking);
                let start = buf.len();
                if fields.whole.is_empty() || fields.is_changed {
                    let attributes = self.fields.attributes(fields, &mut masking);
                    let middle = &self.middles[middle];
                    push_otlp_record(buf, ts_ns, middle, body.text, attributes, fields);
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
    }

    #[inline]
    fn finish_if_full(
        &mut self,
        target: &DirectDestTarget,
        source_max_rows: usize,
    ) -> Option<ReadyDirectBatch> {
        let len = self.buf.len() + self.otlp.extra();
        let is_full = self.rows >= target.max_rows.min(source_max_rows.max(1));
        let max_bytes = target.max_bytes.min(crate::sources::stream_batch_bytes());
        (is_full || len >= max_bytes).then(|| self.finish(target))?
    }

    fn finish(&mut self, target: &DirectDestTarget) -> Option<ReadyDirectBatch> {
        if self.rows == 0 {
            return None;
        }
        if target.format == DirectDestFormat::WebhookJson {
            self.buf.push(b']');
        }
        if target.format == DirectDestFormat::OtlpHttp {
            let logs = std::mem::take(&mut self.buf);
            let tracked = std::mem::take(&mut self.tracked_cap);
            self.ensure_buf(logs.len() + self.otlp.around);
            self.buf.clear();
            self.otlp.finish(&logs, &mut self.buf);
            if let Some(pool) = self.output_pool.as_ref().filter(|_| tracked > 0) {
                pool.recycle(logs, tracked);
            }
        }
        let rows = self.rows;
        let batch_uid = self.batch_uid;
        self.rows = 0;
        self.batch_uid = 0;
        let uri = self
            .resolved_uri
            .take()
            .unwrap_or_else(|| target.static_uri.clone());
        let raw_encoded_bytes = self.buf.len();
        let needs_compression = target.compression.eq_ignore_ascii_case("gzip")
            || target.compression.eq_ignore_ascii_case("zstd");
        let is_clickhouse = matches!(
            target.format,
            DirectDestFormat::ClickhouseJsonEachRow | DirectDestFormat::ClickhouseRowBinary
        );
        let is_small = raw_encoded_bytes < SMALL_BATCH_BYTES;
        let raw = self.take_body();
        let (body, content_encoding) = if is_small && !(needs_compression && is_clickhouse) {
            // It is compressed together with the others that it is sent with.
            (raw, None)
        } else {
            compress_outbound(&target.compression, raw)
        };
        let content_type = match target.format {
            DirectDestFormat::WebhookJson | DirectDestFormat::SplunkHec => "application/json",
            DirectDestFormat::ClickhouseJsonEachRow => "application/x-ndjson",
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
    let (mut any, mut pair) = (Vec::new(), Vec::new());
    for (name, value) in tape.iter_fields(event) {
        append_otlp_attr_kv(
            RECORD_ATTRIBUTES,
            name,
            value,
            tape,
            &mut any,
            &mut pair,
            out,
        );
    }
}

/// Write a log with this `text` as OTLP, for the record that stands for others like it.
fn write_sample(
    rec: &DirectLogRecord<'_>,
    text: &[u8],
    fields: &LogFields<'_>,
    mut masking: Masking<'_>,
    sample: &mut LogSample,
) {
    // (what does not fit is cut before it is masked)
    let (resource, scope) = (cut_sample(fields.resource), cut_sample(fields.scope));
    let of = LogFields {
        resource: &resource,
        ..*fields
    };
    append_resource(rec.service_name, &of, &mut masking, &mut sample.resource);
    sample.scope.extend_from_slice(&masking.scope(&scope));

    let out = &mut sample.record;
    let add_time = |number: u8, time: u64, out: &mut Vec<u8>| {
        if time != 0 {
            out.push(number << 3 | WIRE_I64);
            out.extend_from_slice(&time.to_le_bytes());
        }
    };
    add_time(1, rec.timestamp_ns, out);
    out.push(2 << 3);
    encode_varint(u64::from(rec.severity_number), out);
    if !rec.severity_text.is_empty() {
        append_len_field(3, rec.severity_text, out);
    }
    let text = utf8_lossy(&text[..utf8_floor_boundary(text, MAX_SAMPLE_BYTES)]);
    let mut value = Vec::with_capacity(text.len() + 8);
    append_len_field(1, text.as_bytes(), &mut value);
    append_len_field(5, &value, out);
    append_attributes(fields, &mut masking, out);
    for (number, id) in [(9, fields.trace_id), (10, fields.span_id)] {
        if !id.is_empty() {
            append_len_field(number, id, out);
        }
    }
    add_time(11, fields.observed_ns_of(rec.timestamp_ns), out);
}

/// Append one OTLP `LogRecord`. Its text is finished, so that all lengths are known.
#[inline]
fn push_otlp_record(
    out: &mut Vec<u8>,
    ts_ns: u64,
    middle: &RowMiddle,
    text: &[u8],
    attributes: [&[u8]; 3],
    fields: &LogFields<'_>,
) {
    let text = utf8_lossy(text);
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
    append_len_field(1, text.as_bytes(), out);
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
            folded_summary: None,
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
pub(crate) fn merge_encoded_batches(batches: &[&EncodedHttpBatch]) -> Option<EncodedHttpBatch> {
    let (first, rest) = batches.split_first()?;
    let mut merged = EncodedHttpBatch::clone(first);
    if rest.is_empty() {
        return Some(merged);
    }
    let is_list = is_json_list(first);
    let mut body = Vec::with_capacity(batches.iter().map(|batch| batch.body.len()).sum());
    body.extend_from_slice(&first.body);
    for batch in rest {
        let mut part = &batch.body[..];
        if is_list && let Some(rows) = part.strip_prefix(b"[") {
            body.pop();
            body.push(b',');
            part = rows;
        }
        body.extend_from_slice(part);
        merged.raw_encoded_bytes += batch.raw_encoded_bytes - usize::from(is_list);
        merged.event_count += batch.event_count;
    }
    merged.body = body.into();
    Some(merged)
}

/// Whether the rows are a JSON list, not lines.
pub(crate) fn is_json_list(batch: &EncodedHttpBatch) -> bool {
    batch.content_encoding.is_none()
        && batch.content_type == "application/json"
        && batch.body.starts_with(b"[")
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
    day_cache: DayCache,
    route_scratch: Vec<usize>,
    counts: LogCounts,
    /// Runs the pipelines, from the first log until the counts are taken.
    run: Option<Box<PipelineRun>>,
    /// What was folded since the counts were taken.
    folds: Option<SessionFolds>,
    /// The logs are those of a request that may still be refused.
    refusable: bool,
    /// Some logs were not encoded for `[hot_export]`, since nothing answers there.
    is_export_skipped: bool,
}

/// Logs since the counts were taken last.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogCounts {
    pub received: u64,
    /// Those that a pipeline did not drop. The log folders count the logs that they know of.
    pub sent: u64,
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
            day_cache: DayCache::default(),
            route_scratch: Vec::with_capacity(8),
            counts: LogCounts::default(),
            run: None,
            folds: None,
            refusable: false,
            is_export_skipped: false,
        }
    }

    /// About how many bytes the first batch of each destination will take.
    fn expect(&mut self, bytes: usize) {
        for buffer in &mut self.buffers {
            buffer.expected = bytes;
        }
    }

    /// The request that the logs came with is accepted.
    fn accept(&mut self) {
        self.refusable = false;
        if let Some(folds) = &mut self.folds {
            folds.refusable = false;
        }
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
        self.counts = LogCounts::default();
        self.run = None;
        self.folds = None;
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
        let mut header = SyslogHeader::default();
        let Some(mut rec) =
            parse_syslog_text(raw, default_service, &mut self.day_cache, &mut header)
        else {
            return false;
        };
        if rec.timestamp_ns == 0 {
            rec.timestamp_ns = unix_now_ns();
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
        self.counts.received += 1;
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
    #[allow(clippy::too_many_arguments)]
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
            Some(run) => run,
            None => pipelines.start(pii),
        };
        let (engine, lookups) = (&pipelines.engine, Some(&*pipelines.lookups));
        let left = run.can_leave(pipelines, fields);
        let late = engine.can_mask_body_late();
        let masking = (pii, &mut self.pii_cache);
        let (event, whole) = run.load(engine, rec, body.text, fields, left, masking);
        let PipelineRun {
            tape, vm, clock_ms, ..
        } = &mut *run;

        let outcome = engine.execute_event_tallied(tape, event, vm, Some(pii), lookups, *clock_ms);
        if outcome.dropped {
        } else if outcome.matched_any_route {
            let observed_ns = fields.observed_ns_of(rec.timestamp_ns);
            for at in 0..tape.len() {
                let Some(event) = tape.event(at).filter(|event| !event.dropped) else {
                    continue;
                };
                let same_body = late || Some(event.body) == whole;
                let rec = DirectLogRecord {
                    timestamp_ns: event.timestamp_ns,
                    severity_number: event.severity,
                    severity_text: rec.severity_text,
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
                    tape_replaces: left && engine.adds_fields(),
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

    /// Encode a log for each of its destinations, unless it is folded, and mask what is `unmasked`.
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
        let max = source_max_rows;
        if let Some(folding) = &state.folding
            && folding.takes(rec.severity_number)
        {
            self.fold_log(
                folding, rec, body, fields, unmasked, state, plan, max, ready,
            );
        } else {
            self.counts.sent += 1;
            self.encode_rows(rec, body, fields, unmasked, state, plan, max, ready);
        }
    }

    /// Encode a log if it is the first of its kind in the fold window, and only count it otherwise.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn fold_log(
        &mut self,
        folding: &LogFolding,
        rec: &DirectLogRecord<'_>,
        body: LogText<'_>,
        fields: &LogFields<'_>,
        unmasked: Unmasked,
        state: &DirectLogState,
        plan: &DirectRoutingPlan,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        // Like on the standard path, logs are compared as they are sent.
        let mut masked = std::mem::take(&mut self.masked);
        let mut body = body;
        if state.pii.is_enabled() && unmasked.body {
            body = mask_first(body, &state.pii, &mut self.pii_cache, &mut masked);
        }
        let (folders, refusable) = (&folding.folders, self.refusable);
        let folds = self
            .folds
            .get_or_insert_with(|| SessionFolds::new(folders, refusable));
        let unmasked = Unmasked {
            body: false,
            ..unmasked
        };
        let of = (rec.service_name, rec.severity_number, body.text);
        let (pii, cache) = (&*state.pii, &mut self.pii_cache);
        let fate = folds.fold(of, |sample| {
            cache.uncounted(|cache| {
                let masking = Masking {
                    with: Some((pii, cache)).filter(|(pii, _)| pii.is_enabled()),
                    body: false,
                    fields: unmasked.fields,
                };
                write_sample(rec, body.text, fields, masking, sample);
            });
        });
        self.counts.sent += u64::from(fate == Fate::SendUncounted);
        if fate != Fate::Fold {
            let max = source_max_rows;
            self.encode_rows(rec, body, fields, unmasked, state, plan, max, ready);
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
        plan: &DirectRoutingPlan,
        source_max_rows: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        let ts_ns = match rec.timestamp_ns {
            0 => fields.observed_ns,
            time => time,
        };
        let svc = if rec.service_name.is_empty() {
            b"unknown".as_slice()
        } else {
            rec.service_name
        };

        let mut dests = if plan.is_per_batch_static {
            &plan.static_targets[..]
        } else {
            plan.resolve_dests_into(&utf8_lossy(svc), &mut self.route_scratch);
            &self.route_scratch
        };
        if let Some(exporter) = &state.taps.exporter
            && exporter.has_no_answer()
            && let [others @ .., _] = dests
            && !others.is_empty()
        {
            // (it comes last)
            dests = others;
            self.is_export_skipped = true;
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
            let prev_len = dbuf.buf.len();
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

            // Enforce hard vendor payload cap (e.g. Splunk HEC 5 MiB) before emitting.
            if had_rows
                && let Some(vcap) = target.vendor_cap_bytes
                && dbuf.buf.len() > vcap
            {
                dbuf.buf.truncate(prev_len);
                dbuf.rows -= 1;
                if let Some(batch) = dbuf.finish(target) {
                    ready.push(batch);
                }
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
                        body: false,
                        fields: unmasked.fields,
                    },
                );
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
        if let (Some(run), Some(pipelines)) = (self.run.take(), &state.pipelines) {
            pipelines.finish(run, &state.pii);
        }
        self.folds = None;
        std::mem::take(&mut self.counts)
    }

    /// Returns `true` if there are unflushed records or records that are not counted yet.
    pub fn has_buffered(&self) -> bool {
        self.counts.received > 0 || self.buffers.iter().any(|b| !b.is_empty())
    }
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
    let first_svc = std::str::from_utf8(peek_first_resource_service_name(otlp_wire)).unwrap_or("");
    let full = state.destinations.would_reject_wal_full(
        DestSignal::Logs,
        first_svc,
        otlp_wire.len(),
        ctx.waiting_bytes(),
    );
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
    /// Its `fields`, as OTLP attributes.
    fields: Vec<u8>,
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
            "fields" => append_hec_fields(value, &mut self.fields),
            _ => {}
        }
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
        let service = [&*self.sourcetype, &*self.source]
            .into_iter()
            .find(|name| !name.is_empty())
            .unwrap_or(default_service);
        let rec = DirectLogRecord {
            timestamp_ns: self.timestamp_ns,
            severity_number: 9,
            severity_text: b"INFO",
            service_name: service.as_bytes(),
            body: text.as_bytes(),
        };
        let (list, len) = hec_list([&self.host, &self.source, &self.sourcetype, &self.index]);
        let fields = LogFields {
            list: &list[..len],
            record: &self.fields,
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
    let mut list = [(&[][..], &[][..]); 4];
    let mut len = 0;
    for (name, value) in HEC_FIELDS.into_iter().zip(values) {
        if !value.is_empty() {
            list[len] = (name, value.as_bytes());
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

/// Append the `fields` object of a Splunk HEC event as OTLP attributes.
fn append_hec_fields(object: &[u8], out: &mut Vec<u8>) {
    mini_json::for_each_object_field(object, |name, value| {
        if !name.is_empty() {
            let text = mini_json::value_text(value);
            append_attribute(RECORD_ATTRIBUTES, name.as_bytes(), text.as_bytes(), out);
        }
    });
}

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

fn encode_splunk_hec_events_into_session(
    body: &[u8],
    pos: &mut usize,
    default_service: &str,
    state: &DirectLogState,
    session: &mut DirectBatchSession,
    ready: &mut Vec<ReadyDirectBatch>,
    limit: &mut PartLimit,
) -> Option<usize> {
    let mut count = 0usize;
    while !limit.reached(ready) {
        let mut event = HecEvent::default();
        mini_json::skip_ws(body, pos);
        let start = *pos;
        if !next_hec_event(body, pos, |name, value| event.set(name, value))? {
            break;
        }
        if event.timestamp_ns == 0 {
            event.timestamp_ns = unix_now_ns();
        }
        event.push(&body[start..*pos], default_service, |rec, fields| {
            session.push_record(&rec, fields, state, ready);
        });
        count += 1;
    }
    Some(count)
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
    let mut count = 0usize;
    while *pos < body.len() && !limit.reached(ready) {
        let rest = &body[*pos..];
        let end = memchr(b'\n', rest).unwrap_or(rest.len());
        let line = &rest[..end];
        *pos = (*pos + end + 1).min(body.len());
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            continue;
        }
        let rec = DirectLogRecord {
            timestamp_ns: unix_now_ns(),
            severity_number: 9,
            severity_text: b"INFO",
            service_name: common.service.as_bytes(),
            body: trimmed,
        };
        session.push_record(&rec, &fields, state, ready);
        count += 1;
    }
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
    use crate::destinations::http_sinks::encode_http_destination_batch_with_uid;
    use crate::destinations::{DestinationRouteConfig, DestinationsConfig};
    use crate::fold::lock;
    use crate::logs::{DrainLogFolder, LogBatchFramer};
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
        cfg.logs.enabled = false;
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
    ) -> DirectLogState {
        let pipelines = Arc::new(PipelineEngine::compile(&cfg.pipelines).unwrap());
        let lookups = Arc::new(LookupRegistry::load(&cfg.lookups).unwrap());
        let folders = Arc::new(LogFolders::new(&cfg.logs, 1));
        let taps = LogTaps::default();
        DirectLogState::build(cfg, pii, pipelines, lookups, router, taps, &folders)
    }

    /// What the standard path sends for `payload`. Logs without a time, of which `has_time` tells,
    /// get `fallback_ts_ns`.
    fn encode_standard_path(
        payload: Bytes,
        has_time: &[bool],
        fallback_ts_ns: u64,
        pii: &Arc<PiiFirewall>,
        dest_cfg: &DestinationConfig,
        batch_uid: u64,
    ) -> Option<EncodedHttpBatch> {
        let folder = LogFolders::new(&minimal_eligible_config().logs, 1);
        let pipelines = PipelinesConfig::default();
        let mut logs = run_log_worker(payload, pii, pipelines, folder.shard(0)).to_vec();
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
        encode_standard_path(payload, &has_time, fallback_ts_ns, pii, dest_cfg, batch_uid)
    }

    #[test]
    fn eligibility_accepts_webhook_clickhouse_json_and_splunk_hec() {
        let mut cfg = minimal_eligible_config();
        for folds in [false, true] {
            cfg.logs.enabled = folds;
            assert_eq!(
                evaluate_direct_path_eligibility(&cfg),
                DirectPathDecision::Active
            );
        }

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
        });
        cfg.destinations.routes.push(DestinationRouteConfig {
            name: "r2".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["hec_out".to_owned()],
            pool_mode: "weighted".to_owned(),
            final_route: true,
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

        let mut c = base.clone();
        c.destinations.destinations[0].kind = DestinationKind::DatadogLogs;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("unsupported_destination")
        );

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
    fn service_matcher_matches_router_semantics() {
        assert!(service_matches("", "anything"));
        assert!(service_matches("*", "anything"));
        assert!(service_matches("pay*", "payments-api"));
        assert!(service_matches("pay*", "pay"));
        assert!(!service_matches("pay*", "checkout"));
        assert!(service_matches("checkout", "checkout"));
        assert!(!service_matches("checkout", "checkout-v2"));
    }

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

        let dest_cfgs = [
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
                table: "logs_${service}".to_owned(),
                compression: "none".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "ch_binary".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                table: "logs_${service}".to_owned(),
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
                        compress_outbound(&dest_cfg.compression, dir_batch.body);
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
                },
                DestinationRouteConfig {
                    name: "rest".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "*".to_owned(),
                    targets: vec!["all_ch".to_owned()],
                    pool_mode: "fanout".to_owned(),
                    final_route: true,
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
            let state = state_for(&cfg, pii, Arc::clone(&router));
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
                table: "tbl_${service}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:8088".to_owned(),
                index: "idx-${service}".to_owned(),
                ..Default::default()
            },
        ];

        for dcfg in &dests {
            let std_batch =
                encode_standard_path(std_otlp.clone(), &[], 0, &pii, dcfg, 555).unwrap();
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
                table: "tbl_${service}".to_owned(),
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:8088".to_owned(),
                index: "idx-${severity}".to_owned(),
                ..Default::default()
            },
        ];

        for dcfg in &dests {
            let std_batch = encode_standard_path(wire.clone(), &[], 0, &pii, dcfg, 321).unwrap();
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
                check(
                    direct,
                    encode_standard_path(otlp.clone(), &[], 0, &pii, &dest, 5),
                );
                check(
                    encode_syslog_frames_direct_for_dest(&frames, b"s", fixed_ts, &pii, &dest, 5),
                    encode_syslog_frames_standard_path(&frames, b"s", fixed_ts, &pii, &dest, 5),
                );
                let events = decode_splunk_hec_events(HEC, "s").unwrap().0;
                check(
                    encode_splunk_hec_direct_for_dest(HEC, "", false, "s", 0, &pii, &dest, 5),
                    encode_standard_path(events, &[], 0, &pii, &dest, 5),
                );
                let (lines, count) = decode_splunk_hec_raw(RAW, RAW_QUERY, "s").unwrap();
                check(
                    encode_splunk_hec_direct_for_dest(
                        RAW, RAW_QUERY, true, "s", fixed_ts, &pii, &dest, 5,
                    ),
                    encode_standard_path(lines, &vec![false; count], fixed_ts, &pii, &dest, 5),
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
        let state = state_for(&cfg, pii, router);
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
        let state = state_for(&cfg, pii, router);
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
        const ROUTES: [&str; 5] = [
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
        const LINES: [&[u8]; 7] = [
            b"<165>1 2026-04-12T10:00:00Z h@example.com app 77 ID1 [ex@1 user=\"b@example.com\" q=\"\\\"\"][event id=\"e-1\"] hi",
            b"<163>1 2026-04-12T10:00:00Z h app 77 ID1 - {\"to\":\"c@example.com\",\"proc_id\":null,\"host\":\"in@example.com\",\"items\":[1,2]}",
            b"<163>1 2026-04-12T10:00:00Z h app 77 ID1 - {\"to\":\"c@example.com\",\"items\":[1,2]}",
            b"<13>1 2026-04-12T10:00:00Z - - - - - -",
            b"<34>1 2026-04-12T10:00:00Z h2 su 1 - - failed \"for\" d@example.com \xff\xfe",
            b"<34>1 2026-04-12T10:00:01Z h2 su 1 - - a=1 b=2 ts=2026-04-12T11:00:00Z",
            b"<14>1 2026-04-12T10:00:00Z h app 77 ID1 - 4111 1111 1111 1111",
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
        let (mut sent_by_all, mut folded_by_all) = (0, 0);
        for steps in STEPS {
            for routes in ROUTES {
                let pipelines = format!(
                    "enabled = true
                    routes = [{routes}]
                    pipelines = [
                        {{ name = \"p\", steps = [{steps}] }},
                        {{ name = \"mask\", steps = [{{ type = \"redact_pii\" }}] }}
                    ]"
                );
                let pipelines: PipelinesConfig = toml::from_str(&pipelines).unwrap();
                for (kind, format, fields, masks, folds) in [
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
                ] {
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
                    cfg.logs.enabled = folds;
                    cfg.pipelines = pipelines.clone();
                    cfg.destinations.destinations = vec![dest.clone()];
                    let pii = Arc::new(PiiFirewall::compile(&cfg.pii).unwrap());
                    let router = Arc::new(DestinationRouter::spawn(&cfg.destinations).unwrap());
                    let state = state_for(&cfg, Arc::clone(&pii), router);
                    assert!(state.is_active());
                    let mut session = DirectBatchSession::new(&state);
                    let folder = LogFolders::new(&cfg.logs, 1);
                    let what = format!(
                        "{steps} for {routes}: {kind:?} {format} {fields:?} {masks} {folds}"
                    );
                    let encode = |logs: &Bytes| {
                        let signal = DestSignal::Logs;
                        encode_http_destination_batch_with_uid(&dest, signal, logs, 5).unwrap()
                    };
                    let text = |batch: &EncodedHttpBatch| {
                        String::from_utf8_lossy(&batch.body).into_owned()
                    };
                    let summaries = |folder: &Mutex<DrainLogFolder>| {
                        let mut framer = LogBatchFramer::new(usize::MAX);
                        let mut folder = lock(folder);
                        folder.drain_all(&mut |log| framer.push(&log));
                        let batch = framer.take_batch();
                        (batch.map(|(logs, _)| encode(&logs)), folder.stats())
                    };

                    let same =
                        |direct: Option<&EncodedHttpBatch>, standard: Option<&EncodedHttpBatch>| {
                            if let (true, Some(direct), Some(standard)) =
                                (is_otlp, direct, standard)
                            {
                                assert_same_otlp_logs(&direct.body, &standard.body, &what);
                            } else {
                                assert_eq!(direct.map(text), standard.map(text), "{what}");
                                let body = |batch: &EncodedHttpBatch| batch.body.clone();
                                assert_eq!(direct.map(body), standard.map(body), "{what}");
                            }
                        };

                    let mut check = |standard: Bytes, push: &dyn Fn(&mut _, &mut _)| {
                        let mut ready = Vec::new();
                        for buffer in &mut session.buffers {
                            buffer.batch_uid = 5;
                        }
                        let mut logs = Vec::new();
                        for _ in 0..=usize::from(folds) {
                            push(&mut session, &mut ready);
                            let (steps, folder) = (pipelines.clone(), folder.shard(0));
                            logs.extend(run_log_worker(standard.clone(), &pii, steps, folder));
                        }
                        let logs = Bytes::from(logs);
                        let counts = session.flush_all(&state, &mut ready);
                        if let Some(folding) = &state.folding {
                            let direct = summaries(folding.folders.shard(0));
                            let standard = summaries(folder.shard(0));
                            assert_eq!(direct.1, standard.1, "{what}");
                            same(direct.0.as_ref(), standard.0.as_ref());
                            folded_by_all += direct.1.logs_folded_suppressed;
                        }
                        let mut count = 0;
                        scan_export_logs_request(&logs, |_| count += 1).unwrap();
                        assert_eq!(counts.sent, if folds { 0 } else { count }, "{what}");
                        assert_eq!(ready.len(), usize::from(count > 0), "{what}");
                        sent_by_all += count;
                        let Some(direct) = ready.pop().map(|item| item.batch) else {
                            return;
                        };
                        same(Some(&direct), Some(&encode(&logs)));
                        // (the name of a service is never masked)
                        if masks && !steps.contains(r#"field = "service""#) {
                            assert!(!text(&direct).contains("@example.com"), "{what}");
                        }
                    };

                    // (OTLP texts are made valid UTF-8 only on the direct path, and there texts can be
                    // that before they get the id of a template)
                    let lines = LINES.map(|line| match line {
                        line if (is_otlp || folds) && std::str::from_utf8(line).is_err() => b"",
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
        assert!(sent_by_all > 1000 && folded_by_all > 1000);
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
        let state = state_for(&cfg, pii, router);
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
                let merged = merge_encoded_batches(&parts.iter().collect::<Vec<_>>()).unwrap();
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
            len: 0,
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
            kind_idx in 0usize..4,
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
                _ => DestinationConfig {
                    name: "hec".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: "http://127.0.0.1:8088".to_owned(),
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
}
