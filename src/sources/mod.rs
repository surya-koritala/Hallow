//! Enterprise telemetry source connectors (`#![forbid(unsafe_code)]`, zero C bloat).
//!
//! All sources normalize incoming events directly into compact OTLP wire batches
//! (`ExportLogsServiceRequest` / `ExportMetricsServiceRequest`) so every protocol
//! automatically inherits Hallow's compiled zero-alloc pipelines, single-pass PII FF1
//! firewall, CSV/`GeoIP2`/IOC lookups, Drain log folding, HLL cardinality firewall,
//! multi-destination routing, and lossless S3 Parquet cold archival.

pub mod beats;
pub mod cloud_streams;
pub mod collectors;
pub mod http_intake;
pub mod streaming;
pub mod syslog;
pub mod wire_protocols;

use crate::wire::{append_len_field, encode_varint};
use bytes::Bytes;
use flate2::read::GzDecoder;
use serde::Deserialize;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::fmt::Write as _;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, UdpSocket};

pub use beats::{BeatsSourceConfig, BeatsSourceHandle, spawn_beats_source};
pub use cloud_streams::{
    EventHubsSourceConfig, KinesisSourceConfig, KinesisSourceHandle, PubSubSourceConfig,
    PubSubSourceHandle, spawn_kinesis_source, spawn_pubsub_source,
};
pub use collectors::{CollectorsHandle, RestCollectorConfig, spawn_rest_collectors};
pub use http_intake::{HttpIntakeConfig, HttpIntakeHandle, spawn_http_intake_source};
pub use streaming::{
    FileTailConfig, FileTailHandle, KafkaSourceConfig, KafkaSourceHandle, S3SqsSourceConfig,
    S3SqsSourceHandle, spawn_file_tail_source, spawn_kafka_source, spawn_s3_sqs_source,
};
pub use syslog::{SyslogSourceConfig, SyslogSourceHandle, spawn_syslog_source};
pub use wire_protocols::{
    FluentSourceConfig, FluentSourceHandle, NetflowSourceConfig, NetflowSourceHandle,
    SplunkS2sSourceConfig, SplunkS2sSourceHandle, StatsdSourceConfig, StatsdSourceHandle,
    decode_prom_remote_write, spawn_fluent_source, spawn_netflow_source, spawn_splunk_s2s_source,
    spawn_statsd_source,
};

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const LISTEN_BACKLOG: i32 = 4096;

/// Top-level `[sources]` configuration block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SourcesConfig {
    pub syslog: SyslogSourceConfig,
    pub http: HttpIntakeConfig,
    pub statsd: StatsdSourceConfig,
    pub fluent: FluentSourceConfig,
    pub splunk_s2s: SplunkS2sSourceConfig,
    pub netflow: NetflowSourceConfig,
    pub beats: BeatsSourceConfig,
    pub kafka: KafkaSourceConfig,
    pub kinesis: KinesisSourceConfig,
    pub pubsub: PubSubSourceConfig,
    pub event_hubs: EventHubsSourceConfig,
    pub s3_sqs: S3SqsSourceConfig,
    pub files: FileTailConfig,
    pub collectors: Vec<RestCollectorConfig>,
}

/// Bound network addresses for every enabled push/network source listener.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceAddresses {
    pub syslog_udp: Option<SocketAddr>,
    pub syslog_tcp: Option<SocketAddr>,
    pub http_intake: Option<SocketAddr>,
    pub statsd_udp: Option<SocketAddr>,
    pub statsd_tcp: Option<SocketAddr>,
    pub fluent_tcp: Option<SocketAddr>,
    pub splunk_s2s_tcp: Option<SocketAddr>,
    pub netflow_udp: Option<SocketAddr>,
    pub beats_tcp: Option<SocketAddr>,
}

/// Bundle of all live spawned source listener/puller handles owned by `RunningServer`.
#[derive(Debug)]
pub struct SpawnedSources {
    pub addrs: SourceAddresses,
    syslog: SyslogSourceHandle,
    http: HttpIntakeHandle,
    statsd: StatsdSourceHandle,
    fluent: FluentSourceHandle,
    splunk_s2s: SplunkS2sSourceHandle,
    netflow: NetflowSourceHandle,
    beats: BeatsSourceHandle,
    kafka: KafkaSourceHandle,
    kinesis: KinesisSourceHandle,
    pubsub: PubSubSourceHandle,
    event_hubs: KafkaSourceHandle,
    s3_sqs: S3SqsSourceHandle,
    files: FileTailHandle,
    collectors: CollectorsHandle,
}

impl SpawnedSources {
    /// Spawn all enabled telemetry sources configured under `[sources]`.
    ///
    /// # Errors
    /// Returns `std::io::Error` if any enabled source fails address validation, bind, or TLS setup.
    #[allow(clippy::too_many_lines)]
    pub fn spawn(
        cfg: &SourcesConfig,
        sink: &std::sync::Arc<dyn SourceSink>,
        metrics: &std::sync::Arc<SourceMetrics>,
        shutdown_rx: &tokio::sync::watch::Receiver<bool>,
    ) -> std::io::Result<Self> {
        let syslog = spawn_syslog_source(
            &cfg.syslog,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let http = spawn_http_intake_source(
            &cfg.http,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let statsd = spawn_statsd_source(
            &cfg.statsd,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let fluent = spawn_fluent_source(
            &cfg.fluent,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let splunk_s2s = spawn_splunk_s2s_source(
            &cfg.splunk_s2s,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let netflow = spawn_netflow_source(
            &cfg.netflow,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let beats = spawn_beats_source(
            &cfg.beats,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let kafka = spawn_kafka_source(
            &cfg.kafka,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let kinesis = spawn_kinesis_source(
            &cfg.kinesis,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let pubsub = spawn_pubsub_source(
            &cfg.pubsub,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let event_hubs = if cfg.event_hubs.enabled {
            let eh_kafka = cfg
                .event_hubs
                .to_kafka_source_config()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            spawn_kafka_source(
                &eh_kafka,
                std::sync::Arc::clone(sink),
                std::sync::Arc::clone(metrics),
                shutdown_rx.clone(),
            )?
        } else {
            spawn_kafka_source(
                &KafkaSourceConfig::default(),
                std::sync::Arc::clone(sink),
                std::sync::Arc::clone(metrics),
                shutdown_rx.clone(),
            )?
        };
        let s3_sqs = spawn_s3_sqs_source(
            &cfg.s3_sqs,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let files = spawn_file_tail_source(
            &cfg.files,
            std::sync::Arc::clone(sink),
            std::sync::Arc::clone(metrics),
            shutdown_rx.clone(),
        )?;
        let collectors = spawn_rest_collectors(&cfg.collectors, sink, metrics, shutdown_rx)?;

        let addrs = SourceAddresses {
            syslog_udp: syslog.udp_addr,
            syslog_tcp: syslog.tcp_addr,
            http_intake: http.addr,
            statsd_udp: statsd.udp_addr,
            statsd_tcp: statsd.tcp_addr,
            fluent_tcp: fluent.addr,
            splunk_s2s_tcp: splunk_s2s.addr,
            netflow_udp: netflow.udp_addr,
            beats_tcp: beats.addr,
        };
        Ok(Self {
            addrs,
            syslog,
            http,
            statsd,
            fluent,
            splunk_s2s,
            netflow,
            beats,
            kafka,
            kinesis,
            pubsub,
            event_hubs,
            s3_sqs,
            files,
            collectors,
        })
    }

    /// Gracefully wait for every spawned source task to drain and stop after shutdown is signaled.
    pub async fn join(self) {
        self.syslog.join().await;
        self.http.join().await;
        self.statsd.join().await;
        self.fluent.join().await;
        self.splunk_s2s.join().await;
        self.netflow.join().await;
        self.beats.join().await;
        self.kafka.join().await;
        self.kinesis.join().await;
        self.pubsub.join().await;
        self.event_hubs.join().await;
        self.s3_sqs.join().await;
        self.files.join().await;
        self.collectors.join().await;
    }
}

/// Sink abstraction connecting any source listener/puller to Hallow's live ingestion routers.
pub trait SourceSink: Send + Sync + 'static {
    /// Enqueue a pre-encoded OTLP `ExportLogsServiceRequest` wire batch (`false` on backpressure).
    fn send_logs(&self, otlp_payload: Bytes) -> bool;
    /// Enqueue a pre-encoded OTLP `ExportMetricsServiceRequest` wire batch (`false` on backpressure).
    fn send_metrics(&self, otlp_payload: Bytes) -> bool;
}

/// Lock-free Prometheus counters shared across all non-OTLP telemetry sources.
#[derive(Debug, Default)]
pub struct SourceMetrics {
    pub syslog_events: AtomicU64,
    pub splunk_hec_events: AtomicU64,
    pub datadog_logs: AtomicU64,
    pub datadog_series: AtomicU64,
    pub elastic_bulk_events: AtomicU64,
    pub loki_events: AtomicU64,
    pub webhook_events: AtomicU64,
    pub prom_rw_samples: AtomicU64,
    pub statsd_metrics: AtomicU64,
    pub fluent_events: AtomicU64,
    pub splunk_s2s_events: AtomicU64,
    pub netflow_records: AtomicU64,
    pub kafka_records: AtomicU64,
    pub beats_events: AtomicU64,
    pub kinesis_records: AtomicU64,
    pub pubsub_messages: AtomicU64,
    pub s3_sqs_events: AtomicU64,
    pub file_lines: AtomicU64,
    pub collector_events: AtomicU64,
    pub rejected_auth: AtomicU64,
    pub rejected_bad_payload: AtomicU64,
    pub backpressure_drops: AtomicU64,
}

impl SourceMetrics {
    /// Append Prometheus exposition lines for all source connectors.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 22] = [
            (
                "hallow_source_events_total{source=\"syslog\"}",
                &self.syslog_events,
            ),
            (
                "hallow_source_events_total{source=\"splunk_hec\"}",
                &self.splunk_hec_events,
            ),
            (
                "hallow_source_events_total{source=\"datadog_logs\"}",
                &self.datadog_logs,
            ),
            (
                "hallow_source_events_total{source=\"datadog_series\"}",
                &self.datadog_series,
            ),
            (
                "hallow_source_events_total{source=\"elastic_bulk\"}",
                &self.elastic_bulk_events,
            ),
            (
                "hallow_source_events_total{source=\"loki\"}",
                &self.loki_events,
            ),
            (
                "hallow_source_events_total{source=\"webhook\"}",
                &self.webhook_events,
            ),
            (
                "hallow_source_events_total{source=\"prom_rw\"}",
                &self.prom_rw_samples,
            ),
            (
                "hallow_source_events_total{source=\"statsd\"}",
                &self.statsd_metrics,
            ),
            (
                "hallow_source_events_total{source=\"fluent\"}",
                &self.fluent_events,
            ),
            (
                "hallow_source_events_total{source=\"splunk_s2s\"}",
                &self.splunk_s2s_events,
            ),
            (
                "hallow_source_events_total{source=\"netflow\"}",
                &self.netflow_records,
            ),
            (
                "hallow_source_events_total{source=\"kafka\"}",
                &self.kafka_records,
            ),
            (
                "hallow_source_events_total{source=\"beats\"}",
                &self.beats_events,
            ),
            (
                "hallow_source_events_total{source=\"kinesis\"}",
                &self.kinesis_records,
            ),
            (
                "hallow_source_events_total{source=\"pubsub\"}",
                &self.pubsub_messages,
            ),
            (
                "hallow_source_events_total{source=\"s3_sqs\"}",
                &self.s3_sqs_events,
            ),
            (
                "hallow_source_events_total{source=\"files\"}",
                &self.file_lines,
            ),
            (
                "hallow_source_events_total{source=\"collectors\"}",
                &self.collector_events,
            ),
            (
                "hallow_source_rejected_total{reason=\"auth\"}",
                &self.rejected_auth,
            ),
            (
                "hallow_source_rejected_total{reason=\"bad_payload\"}",
                &self.rejected_bad_payload,
            ),
            (
                "hallow_source_backpressure_drops_total",
                &self.backpressure_drops,
            ),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

// ============================================================================
// Shared Compact OTLP Log & Metric Wire Encoders (Zero External Protobuf Deps)
// ============================================================================

/// Reusable compact OTLP `ExportLogsServiceRequest` encoder grouping consecutive records
/// by `service.name` into a single `ResourceLogs -> ScopeLogs` envelope.
#[derive(Debug)]
pub struct OtlpLogBatchEncoder {
    scope_name: &'static str,
    cur_service: Vec<u8>,
    cur_records: Vec<u8>,
    has_group: bool,
    out: Vec<u8>,
    rec_buf: Vec<u8>,
    sl_buf: Vec<u8>,
    rl_buf: Vec<u8>,
    tmp_any: Vec<u8>,
    tmp_kv: Vec<u8>,
    count: usize,
}

impl OtlpLogBatchEncoder {
    /// Create a new reusable OTLP log batch encoder tagged with `scope_name`.
    pub fn new(scope_name: &'static str) -> Self {
        Self {
            scope_name,
            cur_service: Vec::with_capacity(64),
            cur_records: Vec::with_capacity(16 * 1024),
            has_group: false,
            out: Vec::with_capacity(16 * 1024),
            rec_buf: Vec::with_capacity(1024),
            sl_buf: Vec::with_capacity(16 * 1024),
            rl_buf: Vec::with_capacity(16 * 1024),
            tmp_any: Vec::with_capacity(256),
            tmp_kv: Vec::with_capacity(256),
            count: 0,
        }
    }

    /// Number of encoded log records currently buffered.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when no log records are buffered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Append one log record with optional string attributes.
    pub fn push_record(
        &mut self,
        service: &[u8],
        timestamp_ns: u64,
        severity_number: u8,
        severity_text: &[u8],
        body: &[u8],
        attrs: &[(&[u8], &[u8])],
    ) {
        let svc = if service.is_empty() {
            b"unknown".as_slice()
        } else {
            service
        };
        if !self.has_group || self.cur_service.as_slice() != svc {
            self.flush_group();
            self.cur_service.clear();
            self.cur_service.extend_from_slice(svc);
            self.has_group = true;
        }

        let ts = if timestamp_ns == 0 {
            unix_now_ns()
        } else {
            timestamp_ns
        };
        self.rec_buf.clear();
        encode_varint((1u64 << 3) | u64::from(WIRE_I64), &mut self.rec_buf);
        self.rec_buf.extend_from_slice(&ts.to_le_bytes());
        encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut self.rec_buf);
        encode_varint(u64::from(severity_number), &mut self.rec_buf);
        if !severity_text.is_empty() {
            append_len_field(3, severity_text, &mut self.rec_buf);
        }
        self.tmp_any.clear();
        append_len_field(1, body, &mut self.tmp_any);
        append_len_field(5, &self.tmp_any, &mut self.rec_buf);
        for &(k, v) in attrs {
            if !k.is_empty() {
                append_kv_str_buf(
                    6,
                    k,
                    v,
                    &mut self.tmp_any,
                    &mut self.tmp_kv,
                    &mut self.rec_buf,
                );
            }
        }
        encode_varint((11u64 << 3) | u64::from(WIRE_I64), &mut self.rec_buf);
        self.rec_buf.extend_from_slice(&ts.to_le_bytes());

        append_len_field(2, &self.rec_buf, &mut self.cur_records);
        self.count += 1;
    }

    fn flush_group(&mut self) {
        if !self.has_group || self.cur_records.is_empty() {
            self.has_group = false;
            self.cur_records.clear();
            return;
        }
        self.sl_buf.clear();
        self.tmp_any.clear();
        append_len_field(1, self.scope_name.as_bytes(), &mut self.tmp_any);
        append_len_field(1, &self.tmp_any, &mut self.sl_buf);
        self.sl_buf.extend_from_slice(&self.cur_records);

        self.rl_buf.clear();
        self.tmp_any.clear();
        append_kv_str_buf(
            1,
            b"service.name",
            &self.cur_service,
            &mut self.tmp_kv,
            &mut self.rec_buf,
            &mut self.tmp_any,
        );
        append_len_field(1, &self.tmp_any, &mut self.rl_buf);
        append_len_field(2, &self.sl_buf, &mut self.rl_buf);
        append_len_field(1, &self.rl_buf, &mut self.out);

        self.cur_records.clear();
        self.has_group = false;
    }

    /// Finalize exact-sized OTLP wire `Bytes` and reset encoder buffers for reuse.
    pub fn finish(&mut self) -> Option<(Bytes, usize)> {
        if self.count == 0 {
            return None;
        }
        self.flush_group();
        let n = self.count;
        self.count = 0;
        let bytes = Bytes::copy_from_slice(&self.out);
        self.out.clear();
        Some((bytes, n))
    }
}

/// Reusable OTLP `ExportMetricsServiceRequest` encoder for Prometheus Remote Write,
/// `StatsD`, and Datadog series sources.
#[derive(Debug)]
pub struct OtlpMetricBatchEncoder {
    scope_name: &'static str,
    service: Vec<u8>,
    metrics_buf: Vec<u8>,
    tmp_dp: Vec<u8>,
    tmp_any: Vec<u8>,
    tmp_kv: Vec<u8>,
    count: usize,
}

impl OtlpMetricBatchEncoder {
    /// Create a new OTLP metrics wire encoder.
    pub fn new(scope_name: &'static str, service: &[u8]) -> Self {
        Self {
            scope_name,
            service: service.to_vec(),
            metrics_buf: Vec::with_capacity(8 * 1024),
            tmp_dp: Vec::with_capacity(256),
            tmp_any: Vec::with_capacity(128),
            tmp_kv: Vec::with_capacity(128),
            count: 0,
        }
    }

    /// Number of metric datapoints currently encoded.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no datapoints are buffered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Push one double-valued Gauge or Monotonic Sum datapoint.
    pub fn push_gauge_or_sum(
        &mut self,
        name: &[u8],
        is_sum: bool,
        timestamp_ns: u64,
        value: f64,
        labels: &[(&[u8], &[u8])],
    ) {
        let ts = if timestamp_ns == 0 {
            unix_now_ns()
        } else {
            timestamp_ns
        };
        self.tmp_dp.clear();
        for &(k, v) in labels {
            if !k.is_empty() {
                append_kv_str_buf(
                    7,
                    k,
                    v,
                    &mut self.tmp_any,
                    &mut self.tmp_kv,
                    &mut self.tmp_dp,
                );
            }
        }
        encode_varint((3u64 << 3) | u64::from(WIRE_I64), &mut self.tmp_dp);
        self.tmp_dp.extend_from_slice(&ts.to_le_bytes());
        // field 4: as_double (fixed64)
        encode_varint((4u64 << 3) | u64::from(WIRE_I64), &mut self.tmp_dp);
        self.tmp_dp.extend_from_slice(&value.to_le_bytes());

        let mut metric_msg = Vec::with_capacity(name.len() + self.tmp_dp.len() + 32);
        append_len_field(1, name, &mut metric_msg);
        if is_sum {
            let mut sum_msg = Vec::with_capacity(self.tmp_dp.len() + 16);
            append_len_field(1, &self.tmp_dp, &mut sum_msg);
            encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut sum_msg);
            encode_varint(1, &mut sum_msg); // DELTA temporality
            encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut sum_msg);
            encode_varint(1, &mut sum_msg); // is_monotonic = true
            append_len_field(7, &sum_msg, &mut metric_msg);
        } else {
            let mut gauge_msg = Vec::with_capacity(self.tmp_dp.len() + 8);
            append_len_field(1, &self.tmp_dp, &mut gauge_msg);
            append_len_field(5, &gauge_msg, &mut metric_msg);
        }
        append_len_field(2, &metric_msg, &mut self.metrics_buf);
        self.count += 1;
    }

    /// Finalize exact-sized `ExportMetricsServiceRequest` protobuf bytes.
    pub fn finish(&mut self) -> Option<(Bytes, usize)> {
        if self.count == 0 {
            return None;
        }
        let n = self.count;
        self.count = 0;

        let mut scope = Vec::with_capacity(32);
        append_len_field(1, self.scope_name.as_bytes(), &mut scope);
        let mut sm = Vec::with_capacity(self.metrics_buf.len() + scope.len() + 16);
        append_len_field(1, &scope, &mut sm);
        sm.extend_from_slice(&self.metrics_buf);
        self.metrics_buf.clear();

        let mut resource = Vec::with_capacity(64);
        append_kv_str_buf(
            1,
            b"service.name",
            &self.service,
            &mut self.tmp_any,
            &mut self.tmp_kv,
            &mut resource,
        );
        let mut rm = Vec::with_capacity(sm.len() + resource.len() + 16);
        append_len_field(1, &resource, &mut rm);
        append_len_field(2, &sm, &mut rm);

        let mut req = Vec::with_capacity(rm.len() + 8);
        append_len_field(1, &rm, &mut req);
        Some((Bytes::from(req), n))
    }
}

fn append_kv_str_buf(
    field_num: u32,
    key: &[u8],
    val: &[u8],
    tmp_any: &mut Vec<u8>,
    tmp_kv: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    tmp_any.clear();
    append_len_field(1, val, tmp_any);
    tmp_kv.clear();
    append_len_field(1, key, tmp_kv);
    append_len_field(2, tmp_any, tmp_kv);
    append_len_field(field_num, tmp_kv, out);
}

// ============================================================================
// Shared Network, Compression, Auth & Lightweight JSON Helpers
// ============================================================================

/// Current wall-clock timestamp in Unix nanoseconds.
#[inline]
pub fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Resolve a secret string preferring environment variable `env_name` over literal fallback.
pub fn resolve_secret(env_name: &str, literal: &str) -> Option<String> {
    let env_k = env_name.trim();
    if !env_k.is_empty()
        && let Ok(val) = std::env::var(env_k)
        && !val.trim().is_empty()
    {
        return Some(val);
    }
    let lit = literal.trim();
    if lit.is_empty() {
        None
    } else {
        Some(lit.to_owned())
    }
}

/// Constant-time byte comparison for HTTP token / API-key verification.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Bounded HTTP request decompression (`identity`, `gzip`, `zstd`) preventing zip-bomb OOMs.
///
/// # Errors
/// Returns an error string on unknown encoding, corrupt stream, or exceeded `max_bytes`.
pub fn decompress_http_body(
    encoding: &str,
    raw: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    if encoding.is_empty() || encoding.eq_ignore_ascii_case("identity") {
        if raw.len() > max_bytes {
            return Err("payload exceeds max size");
        }
        return Ok(raw.to_vec());
    }
    if encoding.eq_ignore_ascii_case("gzip") {
        let mut dec = GzDecoder::new(raw);
        let mut out = Vec::with_capacity((raw.len().saturating_mul(3)).min(max_bytes));
        let mut limited = dec.by_ref().take((max_bytes as u64).saturating_add(1));
        limited
            .read_to_end(&mut out)
            .map_err(|_| "invalid gzip payload")?;
        if out.len() > max_bytes {
            return Err("decompressed gzip payload exceeds limit");
        }
        return Ok(out);
    }
    if encoding.eq_ignore_ascii_case("zstd") {
        let mut dec = zstd::stream::read::Decoder::new(raw).map_err(|_| "invalid zstd payload")?;
        let mut out = Vec::with_capacity((raw.len().saturating_mul(3)).min(max_bytes));
        let mut limited = dec.by_ref().take((max_bytes as u64).saturating_add(1));
        limited
            .read_to_end(&mut out)
            .map_err(|_| "invalid zstd payload")?;
        if out.len() > max_bytes {
            return Err("decompressed zstd payload exceeds limit");
        }
        return Ok(out);
    }
    Err("unsupported Content-Encoding")
}

/// Bind a non-blocking TCP listener with optional `SO_REUSEPORT`.
///
/// # Errors
/// Returns `std::io::Error` if socket creation, bind, or listen fails.
pub fn bind_source_tcp(addr: SocketAddr, reuse_port: bool) -> std::io::Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    sock.listen(LISTEN_BACKLOG)?;
    TcpListener::from_std(sock.into())
}

/// Bind a non-blocking UDP socket with optional `SO_REUSEPORT` and 4 MiB receive buffer hint.
///
/// # Errors
/// Returns `std::io::Error` if socket creation or bind fails.
pub fn bind_source_udp(addr: SocketAddr, reuse_port: bool) -> std::io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    UdpSocket::from_std(sock.into())
}

/// Lightweight pure-Rust JSON value parser helpers (no `serde_json` dependency bloat).
pub(crate) mod mini_json {
    #[inline]
    pub(crate) fn skip_ws(src: &[u8], pos: &mut usize) {
        while *pos < src.len() && src[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
    }

    /// Decode a JSON string literal starting at `src[*pos] == b'"'`, advancing `*pos` past closing quote.
    pub(crate) fn parse_string(src: &[u8], pos: &mut usize) -> Option<String> {
        if src.get(*pos) != Some(&b'"') {
            return None;
        }
        *pos += 1;
        let mut out = String::new();
        while *pos < src.len() {
            let b = src[*pos];
            *pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *src.get(*pos)?;
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0C'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = src.get(*pos..*pos + 4)?;
                            *pos += 4;
                            let code = std::str::from_utf8(hex)
                                .ok()
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .and_then(char::from_u32)
                                .unwrap_or('\u{FFFD}');
                            out.push(code);
                        }
                        other => out.push(other as char),
                    }
                }
                _ => {
                    // Preserve raw UTF-8 slice cleanly.
                    let start = *pos - 1;
                    while *pos < src.len() && src[*pos] != b'"' && src[*pos] != b'\\' {
                        *pos += 1;
                    }
                    out.push_str(&String::from_utf8_lossy(&src[start..*pos]));
                }
            }
        }
        None
    }

    /// Skip any JSON value and return its exact raw byte span `(start, end)` in `src`.
    pub(crate) fn skip_value(src: &[u8], pos: &mut usize, depth: usize) -> Option<(usize, usize)> {
        if depth > 32 {
            return None;
        }
        skip_ws(src, pos);
        let start = *pos;
        let first = *src.get(*pos)?;
        match first {
            b'"' => {
                let _ = parse_string(src, pos)?;
                Some((start, *pos))
            }
            b'{' => {
                *pos += 1;
                skip_ws(src, pos);
                if src.get(*pos) == Some(&b'}') {
                    *pos += 1;
                    return Some((start, *pos));
                }
                loop {
                    skip_ws(src, pos);
                    let _ = parse_string(src, pos)?;
                    skip_ws(src, pos);
                    if src.get(*pos) != Some(&b':') {
                        return None;
                    }
                    *pos += 1;
                    let _ = skip_value(src, pos, depth + 1)?;
                    skip_ws(src, pos);
                    match src.get(*pos) {
                        Some(&b',') => *pos += 1,
                        Some(&b'}') => {
                            *pos += 1;
                            return Some((start, *pos));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                *pos += 1;
                skip_ws(src, pos);
                if src.get(*pos) == Some(&b']') {
                    *pos += 1;
                    return Some((start, *pos));
                }
                loop {
                    let _ = skip_value(src, pos, depth + 1)?;
                    skip_ws(src, pos);
                    match src.get(*pos) {
                        Some(&b',') => *pos += 1,
                        Some(&b']') => {
                            *pos += 1;
                            return Some((start, *pos));
                        }
                        _ => return None,
                    }
                }
            }
            _ => {
                while *pos < src.len()
                    && !matches!(src[*pos], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    *pos += 1;
                }
                if *pos == start {
                    return None;
                }
                Some((start, *pos))
            }
        }
    }

    /// Iterate top-level `(key, raw_value_slice)` pairs of a JSON object `{...}`.
    pub(crate) fn for_each_object_field<'a, F>(obj: &'a [u8], mut f: F) -> bool
    where
        F: FnMut(&str, &'a [u8]),
    {
        let mut pos = 0;
        skip_ws(obj, &mut pos);
        if obj.get(pos) != Some(&b'{') {
            return false;
        }
        pos += 1;
        skip_ws(obj, &mut pos);
        if obj.get(pos) == Some(&b'}') {
            return true;
        }
        loop {
            skip_ws(obj, &mut pos);
            let Some(key) = parse_string(obj, &mut pos) else {
                return false;
            };
            skip_ws(obj, &mut pos);
            if obj.get(pos) != Some(&b':') {
                return false;
            }
            pos += 1;
            let Some((vs, ve)) = skip_value(obj, &mut pos, 0) else {
                return false;
            };
            f(&key, &obj[vs..ve]);
            skip_ws(obj, &mut pos);
            match obj.get(pos) {
                Some(&b',') => pos += 1,
                Some(&b'}') => return true,
                _ => return false,
            }
        }
    }

    /// Iterate top-level raw element slices of a JSON array `[...]`.
    pub(crate) fn for_each_array_item<'a, F>(arr: &'a [u8], mut f: F) -> bool
    where
        F: FnMut(&'a [u8]),
    {
        let mut pos = 0;
        skip_ws(arr, &mut pos);
        if arr.get(pos) != Some(&b'[') {
            return false;
        }
        pos += 1;
        skip_ws(arr, &mut pos);
        if arr.get(pos) == Some(&b']') {
            return true;
        }
        loop {
            let Some((vs, ve)) = skip_value(arr, &mut pos, 0) else {
                return false;
            };
            f(&arr[vs..ve]);
            skip_ws(arr, &mut pos);
            match arr.get(pos) {
                Some(&b',') => pos += 1,
                Some(&b']') => return true,
                _ => return false,
            }
        }
    }

    /// Decode a JSON string literal slice into an unescaped `String`, or return raw UTF-8 text.
    pub(crate) fn value_as_string(raw: &[u8]) -> String {
        if raw.starts_with(b"\"") {
            let mut p = 0;
            if let Some(s) = parse_string(raw, &mut p) {
                return s;
            }
        }
        String::from_utf8_lossy(raw).into_owned()
    }
}

/// Map standard log level text (`error`, `warn`, `info`, `debug`, `fatal`) to OTLP `severity_number`.
pub fn severity_text_to_otlp(text: &str) -> u8 {
    let t = text.trim();
    if t.eq_ignore_ascii_case("fatal")
        || t.eq_ignore_ascii_case("crit")
        || t.eq_ignore_ascii_case("critical")
        || t.eq_ignore_ascii_case("emerg")
    {
        21
    } else if t.eq_ignore_ascii_case("error") || t.eq_ignore_ascii_case("err") {
        17
    } else if t.eq_ignore_ascii_case("warn") || t.eq_ignore_ascii_case("warning") {
        13
    } else if t.eq_ignore_ascii_case("debug") {
        5
    } else if t.eq_ignore_ascii_case("trace") {
        1
    } else {
        9
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{scan_export_logs_request, scan_export_metrics_request};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn otlp_log_and_metric_encoders_and_decompression_roundtrip() {
        let mut log_enc = OtlpLogBatchEncoder::new("hallow.test");
        assert!(log_enc.is_empty());
        assert!(log_enc.finish().is_none());
        log_enc.push_record(
            b"svc-a",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"disk full",
            &[(b"host", b"web-01")],
        );
        log_enc.push_record(b"", 0, 9, b"INFO", b"ok", &[]);
        assert_eq!(log_enc.len(), 2);
        let (wire, cnt) = log_enc.finish().unwrap();
        assert_eq!(cnt, 2);
        let stats = scan_export_logs_request(&wire, |_| {}).unwrap();
        assert_eq!(stats.logs_scanned, 2);

        let mut met_enc = OtlpMetricBatchEncoder::new("hallow.test", b"metrics-src");
        assert!(met_enc.is_empty());
        assert!(met_enc.finish().is_none());
        met_enc.push_gauge_or_sum(b"cpu_usage", false, 0, 0.75, &[(b"host", b"n1")]);
        met_enc.push_gauge_or_sum(b"req_total", true, 123, 42.0, &[(b"env", b"prod")]);
        assert_eq!(met_enc.len(), 2);
        let (mwire, mcnt) = met_enc.finish().unwrap();
        assert_eq!(mcnt, 2);
        let mstats = scan_export_metrics_request(&mwire, |_| {}).unwrap();
        assert_eq!(mstats.datapoints_scanned, 2);

        // Compression & zip-bomb bounds
        let raw = b"hello-compression-test-payload-1234567890";
        assert_eq!(decompress_http_body("", raw, 1024).unwrap(), raw);
        assert!(decompress_http_body("identity", raw, 4).is_err());

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(raw).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(decompress_http_body("gzip", &gz_bytes, 1024).unwrap(), raw);
        assert!(decompress_http_body("gzip", &gz_bytes, 8).is_err());
        assert!(decompress_http_body("gzip", b"not-gzip", 1024).is_err());

        let zstd_bytes = zstd::bulk::compress(raw, 1).unwrap();
        assert_eq!(
            decompress_http_body("zstd", &zstd_bytes, 1024).unwrap(),
            raw
        );
        assert!(decompress_http_body("zstd", &zstd_bytes, 8).is_err());
        assert!(decompress_http_body("br", raw, 1024).is_err());

        // Secrets & metrics & severity helpers
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"ab", b"abc"));
        assert_eq!(resolve_secret("", "tok"), Some("tok".to_owned()));
        assert_eq!(resolve_secret("", ""), None);
        assert_eq!(severity_text_to_otlp("fatal"), 21);
        assert_eq!(severity_text_to_otlp("error"), 17);
        assert_eq!(severity_text_to_otlp("warn"), 13);
        assert_eq!(severity_text_to_otlp("debug"), 5);
        assert_eq!(severity_text_to_otlp("trace"), 1);
        assert_eq!(severity_text_to_otlp("info"), 9);

        let sm = SourceMetrics::default();
        let mut prom = String::new();
        sm.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_source_events_total{source=\"syslog\"} 0"));
        assert!(prom.contains("hallow_source_backpressure_drops_total 0"));
    }

    #[test]
    fn mini_json_handles_escapes_nested_objects_arrays_and_malformed_inputs() {
        let raw = br#"{"a":"hi\n\"\\\/\b\f\r\t\u0041","b":[1,{"c":true},null],"d":-42.5}"#;
        let mut keys = Vec::new();
        assert!(mini_json::for_each_object_field(raw, |k, v| {
            keys.push((k.to_owned(), mini_json::value_as_string(v)));
        }));
        assert_eq!(keys[0].0, "a");
        assert!(keys[0].1.ends_with('A'));
        assert_eq!(keys[2], ("d".to_owned(), "-42.5".to_owned()));

        let mut items = Vec::new();
        assert!(mini_json::for_each_array_item(b"[1,2,3]", |v| {
            items.push(mini_json::value_as_string(v));
        }));
        assert_eq!(items, vec!["1", "2", "3"]);
        assert!(mini_json::for_each_array_item(b"[]", |_| {}));
        assert!(mini_json::for_each_object_field(b"{}", |_, _| {}));
        assert!(!mini_json::for_each_object_field(b"not-obj", |_, _| {}));
        assert!(!mini_json::for_each_array_item(b"not-arr", |_| {}));
        assert!(mini_json::skip_value(b"\"unterminated", &mut 0, 0).is_none());
        assert!(mini_json::skip_value(b"{}", &mut 0, 33).is_none());
    }
}
