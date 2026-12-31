//! Cold-to-Hot Data Lake Replay Engine (`#![forbid(unsafe_code)]`, 0 new deps).
//!
//! Streams archived Zstd Parquet (`traces/` and `logs/` written by [`crate::cold`]) or
//! raw/Gzip/Zstd NDJSON objects from local disk (`file://`), AWS S3 / `MinIO` / R2 (`s3://`),
//! Google Cloud Storage (`gs://`), or Azure Blob Storage (`az://`), prunes Hive UTC partitions
//! outside `[from_ns, to_ns]`, applies pushdown filters (`service`, `trace_id`, `min_severity`,
//! linear-time `body_regex`), rate-limits outbound batches, and replays matching telemetry into
//! any Hallow destination (`OTLP`, `Splunk HEC/S2S`, `Datadog`, `Elastic`, `Loki`, `ClickHouse`,
//! `Kafka/Redpanda`, `Syslog`, `Webhook`, etc.).

use crate::arena::KeptSpan;
use crate::cold::{LOG_BODY_ELIDED_META_KEY, build_object_store, restore_log_body};
use crate::config::ColdTapConfig;
use crate::destinations::tryout::send_once;
use crate::destinations::wire_sinks::Wires;
use crate::destinations::{DestSignal, DestinationConfig, DestinationKind};
use crate::framer::TraceBatchFramer;
use crate::logs::{EmittedLog, LogBatchFramer};
use crate::sources::{OtlpLogBatchEncoder, mini_json};
use crate::tls::build_http_client;
use crate::wire::append_len_field;
use arrow_array::cast::AsArray;
use arrow_array::types::Int32Type;
use arrow_array::{Array, BinaryArray, FixedSizeBinaryArray, RecordBatch, StringArray, UInt8Array};
use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use regex_automata::meta::Regex;
use serde::Deserialize;
use std::io::Read as _;
use std::time::{Duration, Instant};

mod stored;

pub(crate) use self::stored::RuledLogs;
pub use self::stored::{SendStored, StoredReport, StoredSender};

/// Declarative cold-to-hot replay job accepted by `hallow replay` CLI and `POST /-/replay`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplayRequest {
    /// Cold storage URI (`file:///...`, `s3://bucket/prefix`, `gs://bucket/prefix`, `az://container/prefix`).
    pub source: String,
    /// Optional cloud region (e.g., `us-east-1`).
    pub region: String,
    /// Optional custom S3/GCS/Azure endpoint (e.g., `http://127.0.0.1:9000` for `MinIO`).
    pub endpoint: String,
    /// Allow plaintext HTTP for custom endpoints (`MinIO`/local emulators).
    pub allow_http: bool,
    /// Signal to replay: `"logs"` (default) or `"traces"`.
    pub signal: String,
    /// Inclusive UTC start timestamp filter in nanoseconds since Unix epoch.
    pub from_ns: Option<u64>,
    /// Inclusive UTC end timestamp filter in nanoseconds since Unix epoch.
    pub to_ns: Option<u64>,
    /// Optional exact or prefix (`"pay*"`) service filter.
    pub service: String,
    /// Optional hex `trace_id` filter (exact or prefix, case-insensitive).
    pub trace_id_hex: String,
    /// Optional minimum OTLP log severity number (`0` = all; `17` = ERROR+).
    pub min_severity: u8,
    /// Optional linear-time regex matched against log `body` (or trace `span_name`).
    pub body_regex: String,
    /// Optional rate limit in events/sec (`0` = full wire speed).
    pub max_events_per_sec: u64,
    /// Records packed per outbound destination batch (`1..=8192`).
    pub batch_size: usize,
    /// Destination connector receiving the replayed telemetry.
    pub target: DestinationConfig,
}

impl Default for ReplayRequest {
    fn default() -> Self {
        Self {
            source: String::new(),
            region: String::new(),
            endpoint: String::new(),
            allow_http: false,
            signal: "logs".to_owned(),
            from_ns: None,
            to_ns: None,
            service: String::new(),
            trace_id_hex: String::new(),
            min_severity: 0,
            body_regex: String::new(),
            max_events_per_sec: 0,
            batch_size: 512,
            target: DestinationConfig::default(),
        }
    }
}

/// Deterministic summary returned after completing a cold-to-hot replay job.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReplayReport {
    pub files_scanned: u64,
    pub files_pruned: u64,
    pub rows_scanned: u64,
    pub rows_matched: u64,
    pub rows_replayed: u64,
    pub batches_sent: u64,
    pub bytes_sent: u64,
    pub failures: u64,
    pub elapsed_ms: u64,
}

impl ReplayReport {
    /// Average matched-event replay rate across wall-clock duration.
    #[allow(clippy::cast_precision_loss)]
    pub fn events_per_sec(&self) -> f64 {
        let secs = (self.elapsed_ms as f64 / 1000.0).max(0.001);
        self.rows_replayed as f64 / secs
    }

    /// Serialize report as compact JSON for CLI output and `POST /-/replay`.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"files_scanned\":{},\"files_pruned\":{},\"rows_scanned\":{},\"rows_matched\":{},\"rows_replayed\":{},\"batches_sent\":{},\"bytes_sent\":{},\"failures\":{},\"elapsed_ms\":{},\"events_per_sec\":{:.1}}}",
            self.files_scanned,
            self.files_pruned,
            self.rows_scanned,
            self.rows_matched,
            self.rows_replayed,
            self.batches_sent,
            self.bytes_sent,
            self.failures,
            self.elapsed_ms,
            self.events_per_sec()
        )
    }
}

/// Parse a `ReplayRequest` from either TOML or JSON (auto-detected by leading `{`).
///
/// # Errors
/// Returns a diagnostic error string on invalid JSON/TOML syntax or unknown fields.
pub fn parse_replay_request(raw: &str) -> Result<ReplayRequest, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("replay request body must not be empty".to_owned());
    }
    if trimmed.starts_with('{') {
        parse_replay_request_json(trimmed)
    } else {
        toml::from_str::<ReplayRequest>(trimmed).map_err(|e| format!("invalid replay TOML: {e}"))
    }
}

fn parse_replay_request_json(raw: &str) -> Result<ReplayRequest, String> {
    let mut req = ReplayRequest::default();
    if !mini_json::for_each_object_field(raw.as_bytes(), |k, v| match k {
        "source" => req.source = mini_json::value_as_string(v),
        "region" => req.region = mini_json::value_as_string(v),
        "endpoint" => req.endpoint = mini_json::value_as_string(v),
        "allow_http" => req.allow_http = v == b"true",
        "signal" => req.signal = mini_json::value_as_string(v),
        "from_ns" => req.from_ns = std::str::from_utf8(v).ok().and_then(|s| s.parse().ok()),
        "to_ns" => req.to_ns = std::str::from_utf8(v).ok().and_then(|s| s.parse().ok()),
        "service" => req.service = mini_json::value_as_string(v),
        "trace_id_hex" => req.trace_id_hex = mini_json::value_as_string(v),
        "min_severity" => {
            req.min_severity = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
        "body_regex" => req.body_regex = mini_json::value_as_string(v),
        "max_events_per_sec" => {
            req.max_events_per_sec = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
        "batch_size" => {
            req.batch_size = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(512);
        }
        "target" => parse_target_json(v, &mut req.target),
        _ => {}
    }) {
        return Err("invalid replay JSON object".to_owned());
    }
    Ok(req)
}

fn parse_target_json(raw: &[u8], target: &mut DestinationConfig) {
    let _ = mini_json::for_each_object_field(raw, |k, v| match k {
        "name" => target.name = mini_json::value_as_string(v),
        "kind" => {
            let s = mini_json::value_as_string(v);
            if let Some(kind) = parse_destination_kind(&s) {
                target.kind = kind;
            }
        }
        "endpoint" => target.endpoint = mini_json::value_as_string(v),
        "auth_mode" => target.auth_mode = mini_json::value_as_string(v),
        "auth_header" => target.auth_header = mini_json::value_as_string(v),
        "token" => target.token = mini_json::value_as_string(v),
        "token_env" => target.token_env = mini_json::value_as_string(v),
        "username" => target.username = mini_json::value_as_string(v),
        "password" => target.password = mini_json::value_as_string(v),
        "oauth_token_url" => target.oauth_token_url = mini_json::value_as_string(v),
        "oauth_client_id" => target.oauth_client_id = mini_json::value_as_string(v),
        "oauth_client_secret_env" => {
            target.oauth_client_secret_env = mini_json::value_as_string(v);
        }
        "oauth_scope" => target.oauth_scope = mini_json::value_as_string(v),
        "compression" => target.compression = mini_json::value_as_string(v),
        "format" => target.format = mini_json::value_as_string(v),
        "index" => target.index = mini_json::value_as_string(v),
        "table" => target.table = mini_json::value_as_string(v),
        "database" => target.database = mini_json::value_as_string(v),
        "topic" => target.topic = mini_json::value_as_string(v),
        "syslog_protocol" => target.syslog_protocol = mini_json::value_as_string(v),
        "max_retries" => {
            target.max_retries = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(3);
        }
        "timeout_ms" => {
            target.timeout_ms = std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(5_000);
        }
        _ => {}
    });
}

/// Resolve a snake-case CLI/JSON destination kind identifier into [`DestinationKind`].
pub fn parse_destination_kind(raw: &str) -> Option<DestinationKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "otlp_http" | "otlp" => Some(DestinationKind::OtlpHttp),
        "otlp_grpc" | "grpc" => Some(DestinationKind::OtlpGrpc),
        "splunk_hec" | "splunk" => Some(DestinationKind::SplunkHec),
        "splunk_s2s" => Some(DestinationKind::SplunkS2s),
        "datadog_logs" | "datadog" => Some(DestinationKind::DatadogLogs),
        "datadog_series" => Some(DestinationKind::DatadogSeries),
        "elastic_bulk" | "elastic" | "elasticsearch" => Some(DestinationKind::ElasticBulk),
        "opensearch" => Some(DestinationKind::Opensearch),
        "loki" => Some(DestinationKind::Loki),
        "clickhouse" => Some(DestinationKind::Clickhouse),
        "prom_remote_write" | "promrw" => Some(DestinationKind::PromRemoteWrite),
        "kafka" | "redpanda" => Some(DestinationKind::Kafka),
        "nats" | "jetstream" => Some(DestinationKind::Nats),
        "kinesis" => Some(DestinationKind::Kinesis),
        "pubsub" => Some(DestinationKind::Pubsub),
        "event_hubs" | "eventhubs" => Some(DestinationKind::EventHubs),
        "syslog" => Some(DestinationKind::Syslog),
        "snowflake" => Some(DestinationKind::Snowflake),
        "bigquery" => Some(DestinationKind::Bigquery),
        "sentinel" => Some(DestinationKind::Sentinel),
        "logscale" => Some(DestinationKind::Logscale),
        "google_secops" | "secops" => Some(DestinationKind::GoogleSecops),
        "slack" => Some(DestinationKind::Slack),
        "pagerduty" => Some(DestinationKind::Pagerduty),
        "cloudwatch_logs" | "cloudwatch" => Some(DestinationKind::CloudwatchLogs),
        "gcp_logging" | "cloud_logging" => Some(DestinationKind::GcpLogging),
        "azure_monitor" => Some(DestinationKind::AzureMonitor),
        "webhook" => Some(DestinationKind::Webhook),
        "sumo_logic" | "sumologic" => Some(DestinationKind::SumoLogic),
        "object_storage" | "s3" => Some(DestinationKind::ObjectStorage),
        "postgres" | "postgresql" => Some(DestinationKind::Postgres),
        "redis" | "valkey" => Some(DestinationKind::Redis),
        "firehose" => Some(DestinationKind::Firehose),
        "sqs" => Some(DestinationKind::Sqs),
        "databricks" => Some(DestinationKind::Databricks),
        _ => None,
    }
}

struct CompiledFilter {
    signal: DestSignal,
    from_ns: Option<u64>,
    to_ns: Option<u64>,
    service: String,
    trace_id_hex: String,
    min_severity: u8,
    regex: Option<Regex>,
}

impl CompiledFilter {
    fn from_req(req: &ReplayRequest) -> Result<Self, String> {
        let signal = match req.signal.trim().to_ascii_lowercase().as_str() {
            "" | "logs" => DestSignal::Logs,
            "traces" => DestSignal::Traces,
            other => {
                return Err(format!(
                    "unsupported replay signal '{other}' (expected 'logs' or 'traces')"
                ));
            }
        };
        if let (Some(lo), Some(hi)) = (req.from_ns, req.to_ns)
            && lo > hi
        {
            return Err(format!("invalid time range: from_ns ({lo}) > to_ns ({hi})"));
        }
        let regex = if req.body_regex.is_empty() {
            None
        } else {
            Some(
                Regex::new(&req.body_regex)
                    .map_err(|e| format!("invalid replay body_regex: {e}"))?,
            )
        };
        Ok(Self {
            signal,
            from_ns: req.from_ns,
            to_ns: req.to_ns,
            service: req.service.trim().to_owned(),
            trace_id_hex: req.trace_id_hex.trim().to_ascii_lowercase(),
            min_severity: req.min_severity,
            regex,
        })
    }

    fn matches_time(&self, ts_ns: u64) -> bool {
        if let Some(lo) = self.from_ns
            && ts_ns < lo
        {
            return false;
        }
        if let Some(hi) = self.to_ns
            && ts_ns > hi
        {
            return false;
        }
        true
    }

    fn matches_service(&self, svc: &str) -> bool {
        if self.service.is_empty() || self.service == "*" {
            return true;
        }
        if let Some(prefix) = self.service.strip_suffix('*') {
            svc.starts_with(prefix)
        } else {
            svc == self.service
        }
    }

    fn matches_trace_id_bytes(&self, trace_id: &[u8]) -> bool {
        if self.trace_id_hex.is_empty() {
            return true;
        }
        if trace_id.is_empty() {
            return false;
        }
        let hex = encode_hex_lower(trace_id);
        hex.starts_with(&self.trace_id_hex)
    }

    fn matches_trace_id_hex(&self, trace_hex: &str) -> bool {
        if self.trace_id_hex.is_empty() {
            return true;
        }
        trace_hex
            .to_ascii_lowercase()
            .starts_with(&self.trace_id_hex)
    }

    fn matches_text(&self, text: &str) -> bool {
        self.regex
            .as_ref()
            .is_none_or(|re| re.is_match(text.as_bytes()))
    }
}

/// Execute a full cold-to-hot replay job from `req.source` into `req.target`.
///
/// # Errors
/// Returns a diagnostic error string on invalid config, unreachable object store, or invalid TLS.
#[allow(clippy::too_many_lines)]
pub async fn execute_replay(req: &ReplayRequest) -> Result<ReplayReport, String> {
    if req.source.trim().is_empty() {
        return Err("replay source URI must not be empty".to_owned());
    }
    if req.target.endpoint.trim().is_empty() && req.target.brokers.is_empty() {
        return Err("replay target endpoint must not be empty".to_owned());
    }
    let filter = CompiledFilter::from_req(req)?;
    let allow_http = req.allow_http || req.endpoint.trim().starts_with("http://");
    let store_cfg = ColdTapConfig {
        enabled: true,
        destination: req.source.trim().to_owned(),
        region: req.region.trim().to_owned(),
        endpoint: req.endpoint.trim().to_owned(),
        allow_http,
        ..Default::default()
    };
    let (store, prefix) =
        build_object_store(&store_cfg).map_err(|e| format!("replay source store error: {e}"))?;
    let client = build_http_client(
        &req.target.tls,
        req.target.kind == DestinationKind::OtlpGrpc,
    )
    .map_err(|e| format!("replay target TLS error: {e}"))?;
    let wires = Wires::default();

    let started = Instant::now();
    let batch_size = req.batch_size.clamp(1, 8_192);
    let mut report = ReplayReport::default();

    let objects = list_candidate_objects(&store, &prefix, &filter, &mut report).await;
    let mut pacer = RatePacer::new(req.max_events_per_sec);

    for path in objects {
        let lower = path.as_ref().to_ascii_lowercase();
        let Ok(get_res) = store.get(&path).await else {
            report.failures += 1;
            continue;
        };
        let Ok(raw) = get_res.bytes().await else {
            report.failures += 1;
            continue;
        };
        report.files_scanned += 1;

        let batches = if lower.ends_with(".parquet") {
            match filter.signal {
                DestSignal::Logs => {
                    extract_parquet_log_batches(raw, &filter, batch_size, &mut report)
                }
                DestSignal::Traces => {
                    extract_parquet_trace_batches(raw, &filter, batch_size, &mut report)
                }
                DestSignal::Metrics => Vec::new(),
            }
        } else {
            extract_ndjson_log_batches(&lower, &raw, &filter, batch_size, &mut report)
        };

        for (payload, count) in batches {
            pacer.pace(count as u64).await;
            match send_once(&client, &wires, &req.target, filter.signal, &payload).await {
                Ok((_, bytes)) => {
                    report.rows_replayed += count as u64;
                    report.batches_sent += 1;
                    report.bytes_sent += bytes as u64;
                }
                Err(_) => {
                    report.failures += 1;
                }
            }
        }
    }

    report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(report)
}

struct RatePacer {
    max_per_sec: u64,
    started: Instant,
    sent: u64,
}

impl RatePacer {
    fn new(max_per_sec: u64) -> Self {
        Self {
            max_per_sec,
            started: Instant::now(),
            sent: 0,
        }
    }

    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    async fn pace(&mut self, batch_events: u64) {
        if self.max_per_sec == 0 || batch_events == 0 {
            return;
        }
        self.sent = self.sent.saturating_add(batch_events);
        let expected_secs = self.sent as f64 / self.max_per_sec as f64;
        let elapsed_secs = self.started.elapsed().as_secs_f64();
        if expected_secs > elapsed_secs {
            let sleep_ms = ((expected_secs - elapsed_secs) * 1000.0).ceil() as u64;
            if sleep_ms > 0 {
                tokio::time::sleep(Duration::from_millis(sleep_ms.min(5_000))).await;
            }
        }
    }
}

async fn list_candidate_objects(
    store: &std::sync::Arc<dyn ObjectStore>,
    prefix: &str,
    filter: &CompiledFilter,
    report: &mut ReplayReport,
) -> Vec<ObjPath> {
    let mut stack: Vec<Option<ObjPath>> = vec![if prefix.is_empty() {
        None
    } else {
        Some(ObjPath::from(prefix))
    }];
    let mut out = Vec::new();
    let other_signal_dir = match filter.signal {
        DestSignal::Logs => "traces",
        DestSignal::Traces => "logs",
        DestSignal::Metrics => "",
    };

    while let Some(dir) = stack.pop() {
        let Ok(listed) = store.list_with_delimiter(dir.as_ref()).await else {
            report.failures += 1;
            continue;
        };
        for sub in listed.common_prefixes {
            let sub_str = sub.as_ref();
            // Prune opposite signal directory (`traces/` when replaying `logs`, etc.)
            if !other_signal_dir.is_empty()
                && sub_str
                    .split('/')
                    .any(|seg| seg.eq_ignore_ascii_case(other_signal_dir))
            {
                report.files_pruned += 1;
                continue;
            }
            if !partition_prefix_overlaps_range(sub_str, filter.from_ns, filter.to_ns) {
                report.files_pruned += 1;
                continue;
            }
            stack.push(Some(sub));
        }
        for meta in listed.objects {
            let p = meta.location.as_ref();
            if !is_replayable_extension(p) {
                continue;
            }
            if !partition_prefix_overlaps_range(p, filter.from_ns, filter.to_ns) {
                report.files_pruned += 1;
                continue;
            }
            out.push(meta.location);
        }
    }
    out.sort();
    out
}

fn is_replayable_extension(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    let ext = std::path::Path::new(&low)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    matches!(ext, "parquet" | "ndjson" | "jsonl" | "json")
        || low.ends_with(".ndjson.gz")
        || low.ends_with(".jsonl.gz")
        || low.ends_with(".ndjson.zst")
        || low.ends_with(".jsonl.zst")
}

/// Before 0.29 a file could have events that are this much later than the hour in its path, because it
/// was filed under the hour of the first one.
const LATER_NS: u64 = 600 * 1_000_000_000;

/// When an archive file was written, in ns. Its name ends with that and a number.
fn written_ns(path: &str) -> Option<u64> {
    let name = path.rsplit('/').next()?.strip_suffix(".parquet")?;
    let ms: u64 = name.rsplit('-').nth(1)?.parse().ok()?;
    ms.checked_mul(1_000_000)
}

/// Checks whether a Hive UTC partition prefix (`year=YYYY/month=MM/day=DD/hour=HH`) overlaps `[from_ns, to_ns]`.
pub fn partition_prefix_overlaps_range(
    path: &str,
    from_ns: Option<u64>,
    to_ns: Option<u64>,
) -> bool {
    if from_ns.is_none() && to_ns.is_none() {
        return true;
    }
    let mut year: Option<i64> = None;
    let mut month: Option<u32> = None;
    let mut day: Option<u32> = None;
    let mut hour: Option<u32> = None;
    for seg in path.split('/') {
        if let Some(v) = seg.strip_prefix("year=") {
            year = v.parse().ok();
        } else if let Some(v) = seg.strip_prefix("month=") {
            month = v.parse().ok();
        } else if let Some(v) = seg.strip_prefix("day=") {
            day = v.parse().ok();
        } else if let Some(v) = seg.strip_prefix("hour=") {
            hour = v.parse().ok();
        }
    }
    let Some(yr) = year else {
        return true;
    };
    let (lo_secs, hi_secs) = match (month, day, hour) {
        (Some(mo), Some(dy), Some(hr)) => {
            let base = utc_ymdh_to_unix_secs(yr, mo, dy, hr);
            (base, base.saturating_add(3_600))
        }
        (Some(mo), Some(dy), None) => {
            let base = utc_ymdh_to_unix_secs(yr, mo, dy, 0);
            (base, base.saturating_add(86_400))
        }
        (Some(mo), None, None) => {
            let base = utc_ymdh_to_unix_secs(yr, mo, 1, 0);
            let (ny, nm) = if mo == 12 { (yr + 1, 1) } else { (yr, mo + 1) };
            (base, utc_ymdh_to_unix_secs(ny, nm, 1, 0))
        }
        _ => (
            utc_ymdh_to_unix_secs(yr, 1, 1, 0),
            utc_ymdh_to_unix_secs(yr + 1, 1, 1, 0),
        ),
    };
    let start_ns = lo_secs.saturating_mul(1_000_000_000);
    let end_ns = hi_secs.saturating_mul(1_000_000_000).saturating_sub(1);
    if let Some(lo) = from_ns
        && end_ns < lo
    {
        let is_older = written_ns(path).is_some_and(|written| written < lo);
        if is_older || end_ns.saturating_add(LATER_NS) < lo {
            return false;
        }
    }
    if let Some(hi) = to_ns
        && start_ns > hi
    {
        return false;
    }
    true
}

/// Howard Hinnant's exact civil-to-days algorithm converting UTC `(Y, M, D, H)` to Unix seconds.
#[allow(clippy::cast_sign_loss)]
fn utc_ymdh_to_unix_secs(year: i64, month: u32, day: u32, hour: u32) -> u64 {
    let m = i64::from(month.clamp(1, 12));
    let d = i64::from(day.clamp(1, 31));
    let h = u64::from(hour.min(23));
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 {
        (m - 3) as u64
    } else {
        (m + 9) as u64
    };
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + i64::try_from(doe).unwrap_or(0) - 719_468;
    if days < 0 {
        return 0;
    }
    (days as u64) * 86_400 + h * 3_600
}

/// A resource with nothing but the name of the service, for files that do not have the whole one.
fn resource_of(service: &str) -> Vec<u8> {
    let mut any = Vec::with_capacity(service.len() + 8);
    append_len_field(1, service.as_bytes(), &mut any);
    let mut kv = Vec::with_capacity(any.len() + 20);
    append_len_field(1, b"service.name", &mut kv);
    append_len_field(2, &any, &mut kv);
    let mut resource = Vec::with_capacity(kv.len() + 8);
    append_len_field(1, &kv, &mut resource);
    resource
}

fn dict_str_at(batch: &RecordBatch, col_name: &str, row: usize) -> Option<String> {
    let col = batch.column_by_name(col_name)?;
    if let Some(dict) = col.as_dictionary_opt::<Int32Type>() {
        if dict.is_null(row) {
            return None;
        }
        let key = usize::try_from(dict.keys().value(row)).ok()?;
        let vals = dict.values().as_any().downcast_ref::<StringArray>()?;
        return Some(vals.value(key).to_owned());
    }
    if let Some(arr) = col.as_any().downcast_ref::<StringArray>() {
        if arr.is_null(row) {
            return None;
        }
        return Some(arr.value(row).to_owned());
    }
    None
}

fn dict_bytes_at<'a>(batch: &'a RecordBatch, col_name: &str, row: usize) -> &'a [u8] {
    let Some(col) = batch.column_by_name(col_name) else {
        return b"";
    };
    if let Some(dict) = col.as_dictionary_opt::<Int32Type>() {
        if dict.is_null(row) {
            return b"";
        }
        let Ok(key) = usize::try_from(dict.keys().value(row)) else {
            return b"";
        };
        if let Some(vals) = dict.values().as_any().downcast_ref::<BinaryArray>() {
            return vals.value(key);
        }
    }
    if let Some(arr) = col.as_any().downcast_ref::<BinaryArray>()
        && !arr.is_null(row)
    {
        return arr.value(row);
    }
    b""
}

#[allow(clippy::cast_sign_loss, clippy::too_many_lines)]
fn extract_parquet_log_batches(
    raw: Bytes,
    filter: &CompiledFilter,
    batch_size: usize,
    report: &mut ReplayReport,
) -> Vec<(Bytes, usize)> {
    let Ok(builder) = ParquetRecordBatchReaderBuilder::try_new(raw) else {
        report.failures += 1;
        return Vec::new();
    };
    let body_elided = builder
        .metadata()
        .file_metadata()
        .key_value_metadata()
        .is_some_and(|kvs| {
            kvs.iter()
                .any(|kv| kv.key == LOG_BODY_ELIDED_META_KEY && kv.value.as_deref() == Some("1"))
        });
    let Ok(reader) = builder.with_batch_size(4096).build() else {
        report.failures += 1;
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut packer = LogBatchFramer::new(batch_size);
    let mut restored_buf = Vec::new();

    for batch_res in reader {
        let Ok(batch) = batch_res else {
            report.failures += 1;
            continue;
        };
        let rows = batch.num_rows();
        let ts_col = batch
            .column_by_name("time_unix_nano")
            .and_then(|c| c.as_primitive_opt::<arrow_array::types::TimestampNanosecondType>());
        let sev_col = batch
            .column_by_name("severity_number")
            .and_then(|c| c.as_any().downcast_ref::<UInt8Array>());
        let body_col = batch
            .column_by_name("body")
            .and_then(|c| c.as_any().downcast_ref::<StringArray>());
        let tid_col = batch
            .column_by_name("trace_id")
            .and_then(|c| c.as_any().downcast_ref::<BinaryArray>());
        let raw_col = batch
            .column_by_name("raw_otlp_log")
            .and_then(|c| c.as_any().downcast_ref::<BinaryArray>());

        let Some(raw_col) = raw_col else {
            continue;
        };

        for row in 0..rows {
            report.rows_scanned += 1;
            let ts_ns = ts_col
                .filter(|c| !c.is_null(row))
                .map_or(0, |c| c.value(row).max(0) as u64);
            if !filter.matches_time(ts_ns) {
                continue;
            }
            let sev = sev_col
                .filter(|c| !c.is_null(row))
                .map_or(0, |c| c.value(row));
            if sev < filter.min_severity {
                continue;
            }
            let svc = dict_str_at(&batch, "service_name", row).unwrap_or_default();
            if !filter.matches_service(&svc) {
                continue;
            }
            let tid = tid_col
                .filter(|c| !c.is_null(row))
                .map_or(&[][..], |c| c.value(row));
            if !filter.matches_trace_id_bytes(tid) {
                continue;
            }
            let body = body_col
                .filter(|c| !c.is_null(row))
                .map_or("", |c| c.value(row));
            if !filter.matches_text(body) {
                continue;
            }
            if raw_col.is_null(row) {
                continue;
            }
            report.rows_matched += 1;
            let raw_log_record = if body_elided {
                restore_log_body(raw_col.value(row), body.as_bytes(), &mut restored_buf)
            } else {
                raw_col.value(row)
            };
            let of_service;
            packer.push(&EmittedLog {
                raw_resource: match dict_bytes_at(&batch, "raw_resource", row) {
                    [] => {
                        of_service = resource_of(&svc);
                        &of_service
                    }
                    resource => resource,
                },
                raw_scope: dict_bytes_at(&batch, "raw_scope", row),
                raw_log_record,
                again: None,
            });
            if packer.should_flush()
                && let Some(b) = packer.take_batch()
            {
                out.push(b);
            }
        }
    }

    if let Some(b) = packer.take_batch() {
        out.push(b);
    }
    out
}

#[allow(clippy::cast_sign_loss)]
fn extract_parquet_trace_batches(
    raw: Bytes,
    filter: &CompiledFilter,
    batch_size: usize,
    report: &mut ReplayReport,
) -> Vec<(Bytes, usize)> {
    let Ok(builder) = ParquetRecordBatchReaderBuilder::try_new(raw) else {
        report.failures += 1;
        return Vec::new();
    };
    let Ok(reader) = builder.with_batch_size(4096).build() else {
        report.failures += 1;
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut framer = TraceBatchFramer::new(batch_size);

    for batch_res in reader {
        let Ok(batch) = batch_res else {
            report.failures += 1;
            continue;
        };
        let rows = batch.num_rows();
        let ts_col = batch
            .column_by_name("start_time_unix_nano")
            .and_then(|c| c.as_primitive_opt::<arrow_array::types::TimestampNanosecondType>());
        let tid_col = batch
            .column_by_name("trace_id")
            .and_then(|c| c.as_any().downcast_ref::<FixedSizeBinaryArray>());
        let raw_span_col = batch
            .column_by_name("raw_otlp_span")
            .and_then(|c| c.as_any().downcast_ref::<BinaryArray>());
        let Some(raw_span_col) = raw_span_col else {
            continue;
        };

        for row in 0..rows {
            report.rows_scanned += 1;
            let ts_ns = ts_col
                .filter(|c| !c.is_null(row))
                .map_or(0, |c| c.value(row).max(0) as u64);
            if !filter.matches_time(ts_ns) {
                continue;
            }
            let svc = dict_str_at(&batch, "service_name", row).unwrap_or_default();
            if !filter.matches_service(&svc) {
                continue;
            }
            let span_name = dict_str_at(&batch, "span_name", row).unwrap_or_default();
            if !filter.matches_text(&span_name) {
                continue;
            }
            let tid_slice = tid_col
                .filter(|c| !c.is_null(row))
                .map_or(&[][..], |c| c.value(row));
            if !filter.matches_trace_id_bytes(tid_slice) {
                continue;
            }
            if raw_span_col.is_null(row) {
                continue;
            }
            let mut tid = [0u8; 16];
            if tid_slice.len() == 16 {
                tid.copy_from_slice(tid_slice);
            }
            let raw_res = dict_bytes_at(&batch, "raw_resource", row);
            report.rows_matched += 1;
            framer.push(&KeptSpan {
                trace_id: tid,
                raw_resource: raw_res,
                raw_scope: b"",
                raw_span: raw_span_col.value(row),
                is_error: false,
                is_slow: false,
            });
            if framer.should_flush()
                && let Some(b) = framer.take_batch()
            {
                out.push(b);
            }
        }
    }

    if let Some(b) = framer.take_batch() {
        out.push(b);
    }
    out
}

fn decompress_if_needed<'a>(lower_path: &str, raw: &'a [u8]) -> Option<std::borrow::Cow<'a, [u8]>> {
    let ext = std::path::Path::new(lower_path)
        .extension()
        .and_then(|e| e.to_str());
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("gz")) {
        let mut dec = MultiGzDecoder::new(raw);
        let mut buf = Vec::with_capacity(raw.len() * 3);
        dec.read_to_end(&mut buf).ok()?;
        Some(std::borrow::Cow::Owned(buf))
    } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("zst")) {
        let mut dec = zstd::stream::read::Decoder::new(raw).ok()?;
        let mut buf = Vec::with_capacity(raw.len() * 3);
        dec.read_to_end(&mut buf).ok()?;
        Some(std::borrow::Cow::Owned(buf))
    } else {
        Some(std::borrow::Cow::Borrowed(raw))
    }
}

fn extract_ndjson_log_batches(
    lower_path: &str,
    raw: &[u8],
    filter: &CompiledFilter,
    batch_size: usize,
    report: &mut ReplayReport,
) -> Vec<(Bytes, usize)> {
    let Some(data) = decompress_if_needed(lower_path, raw) else {
        report.failures += 1;
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut enc = OtlpLogBatchEncoder::new("replay");
    let mut buffered = 0usize;

    for line in data.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        report.rows_scanned += 1;
        let mut ts_ns = 0u64;
        let mut sev_num = 9u8;
        let mut sev_txt = String::from("INFO");
        let mut service = String::from("unknown");
        let mut body = String::new();
        let mut trace_hex = String::new();

        let _ = mini_json::for_each_object_field(trimmed, |k, v| match k {
            "time_unix_nano" | "timestamp_ns" => {
                if let Some(n) = std::str::from_utf8(v).ok().and_then(|s| s.parse().ok()) {
                    ts_ns = n;
                }
            }
            "timestamp" | "ts" | "time" => {
                if let Some(n) = std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
                {
                    ts_ns = if n > 10_000_000_000_000_000 {
                        n
                    } else if n > 10_000_000_000 {
                        n.saturating_mul(1_000_000)
                    } else {
                        n.saturating_mul(1_000_000_000)
                    };
                }
            }
            "service" | "service_name" => service = mini_json::value_as_string(v),
            "severity_number" => {
                if let Some(n) = std::str::from_utf8(v).ok().and_then(|s| s.parse().ok()) {
                    sev_num = n;
                }
            }
            "severity" | "level" | "severity_text" => {
                sev_txt = mini_json::value_as_string(v);
                sev_num = severity_from_label(&sev_txt);
            }
            "body" | "message" | "msg" | "event" => body = mini_json::value_as_string(v),
            "trace_id" => trace_hex = mini_json::value_as_string(v),
            _ => {}
        });
        if body.is_empty() {
            body = String::from_utf8_lossy(trimmed).into_owned();
        }
        if !filter.matches_time(ts_ns)
            || sev_num < filter.min_severity
            || !filter.matches_service(&service)
            || !filter.matches_trace_id_hex(&trace_hex)
            || !filter.matches_text(&body)
        {
            continue;
        }
        report.rows_matched += 1;
        enc.push_record(
            service.as_bytes(),
            ts_ns,
            sev_num,
            sev_txt.as_bytes(),
            body.as_bytes(),
            &[],
        );
        buffered += 1;
        if buffered >= batch_size {
            if let Some(b) = enc.finish() {
                out.push(b);
            }
            enc = OtlpLogBatchEncoder::new("replay");
            buffered = 0;
        }
    }

    if let Some(b) = enc.finish() {
        out.push(b);
    }
    out
}

fn severity_from_label(s: &str) -> u8 {
    match s.trim().to_ascii_uppercase().as_str() {
        "TRACE" => 1,
        "DEBUG" => 5,
        "WARN" | "WARNING" => 13,
        "ERROR" | "ERR" => 17,
        "FATAL" | "CRIT" | "CRITICAL" => 21,
        _ => 9,
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cold::{
        LogArrowBatcher, SpanArrowBatcher, encode_parquet_zstd, format_signal_partition_key,
    };
    use crate::wire::{scan_export_logs_request, scan_export_trace_request};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::io::Write as _;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    async fn spawn_capture_server() -> (
        std::net::SocketAddr,
        Arc<Mutex<Vec<Vec<u8>>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bodies: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let b_clone = Arc::clone(&bodies);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let b_inner = Arc::clone(&b_clone);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let b_req = Arc::clone(&b_inner);
                        async move {
                            let bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            b_req.lock().unwrap().push(bytes.to_vec());
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::OK;
                            Ok::<_, Infallible>(r)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, bodies, task)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_end_to_end_parquet_and_ndjson_replay_with_pruning_and_filters() {
        let dir = std::env::temp_dir().join(format!("hallow-replay-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Write 2 Hive-partitioned Parquet log files (2025-01-15T10:00Z and 2025-01-16T10:00Z)
        let ts_day1 = utc_ymdh_to_unix_secs(2025, 1, 15, 10) * 1_000_000_000 + 500;
        let ts_day2 = utc_ymdh_to_unix_secs(2025, 1, 16, 10) * 1_000_000_000 + 500;

        let mut enc1 = OtlpLogBatchEncoder::new("s");
        enc1.push_record(
            b"payments",
            ts_day1,
            17,
            b"ERROR",
            b"card declined gateway=stripe",
            &[],
        );
        enc1.push_record(b"payments", ts_day1 + 10, 9, b"INFO", b"health ok", &[]);
        enc1.push_record(
            b"auth",
            ts_day1 + 20,
            17,
            b"ERROR",
            b"card declined wrong svc",
            &[],
        );
        let (wire1, _) = enc1.finish().unwrap();

        let now = Instant::now();
        let mut log_batcher = LogArrowBatcher::new(100, 1024 * 1024, Duration::from_secs(10));
        let _ = scan_export_logs_request(&wire1, |l| log_batcher.push_log(&l, now));
        let fb1 = log_batcher.finish_batch(ts_day1).unwrap().unwrap();
        let pq1 = encode_parquet_zstd(&fb1.batch, 3).unwrap();
        let key1 = format_signal_partition_key("", "logs", "n1", ts_day1, 1000, 1);
        let full1 = dir.join(&key1);
        std::fs::create_dir_all(full1.parent().unwrap()).unwrap();
        std::fs::write(&full1, &pq1).unwrap();

        // Day 2 file (will be partition-pruned when querying Day 1 only!)
        let mut enc2 = OtlpLogBatchEncoder::new("s");
        enc2.push_record(b"payments", ts_day2, 17, b"ERROR", b"day2 error", &[]);
        let (wire2, _) = enc2.finish().unwrap();
        let _ = scan_export_logs_request(&wire2, |l| log_batcher.push_log(&l, now));
        let fb2 = log_batcher.finish_batch(ts_day2).unwrap().unwrap();
        let pq2 = encode_parquet_zstd(&fb2.batch, 3).unwrap();
        let key2 = format_signal_partition_key("", "logs", "n1", ts_day2, 2000, 2);
        let full2 = dir.join(&key2);
        std::fs::create_dir_all(full2.parent().unwrap()).unwrap();
        std::fs::write(&full2, &pq2).unwrap();

        // 2. Write a real Parquet traces file under traces/
        let mut raw_span = Vec::new();
        let tid = [0xAAu8; 16];
        append_len_field(1, &tid, &mut raw_span);
        append_len_field(2, &[0xBB; 8], &mut raw_span);
        append_len_field(5, b"checkout_charge", &mut raw_span);
        let mut span_batcher = SpanArrowBatcher::new(100, 1024 * 1024, Duration::from_secs(10));
        let mut framed = TraceBatchFramer::new(10);
        framed.push(&KeptSpan {
            trace_id: tid,
            raw_resource: b"",
            raw_scope: b"",
            raw_span: &raw_span,
            is_error: true,
            is_slow: false,
        });
        let (trace_wire, _) = framed.take_batch().unwrap();
        let _ = scan_export_trace_request(&trace_wire, |s| {
            span_batcher.push_span(&s, now).unwrap();
        });
        let tfb = span_batcher.finish_batch(ts_day1).unwrap().unwrap();
        let tpq = encode_parquet_zstd(&tfb.batch, 3).unwrap();
        let tkey = format_signal_partition_key("", "traces", "n1", ts_day1, 3000, 3);
        let tfull = dir.join(&tkey);
        std::fs::create_dir_all(tfull.parent().unwrap()).unwrap();
        std::fs::write(&tfull, &tpq).unwrap();

        // 3. Write a Gzipped NDJSON log file inside Day 1 partition
        let ndjson_line = format!(
            "{{\"time_unix_nano\":{},\"service\":\"payments\",\"level\":\"ERROR\",\"body\":\"card declined ndjson\"}}\n",
            ts_day1 + 50
        );
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(ndjson_line.as_bytes()).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let nd_path = full1.parent().unwrap().join("extra.ndjson.gz");
        std::fs::write(&nd_path, &gz_bytes).unwrap();

        // 4. Replay Day 1 `payments` ERROR logs matching `card declined` live into ClickHouse HTTP sink!
        let (addr, bodies, srv) = spawn_capture_server().await;
        let req = ReplayRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            from_ns: Some(utc_ymdh_to_unix_secs(2025, 1, 15, 0) * 1_000_000_000),
            to_ns: Some(utc_ymdh_to_unix_secs(2025, 1, 15, 23) * 1_000_000_000 + 3_599_000_000_000),
            service: "pay*".to_owned(),
            min_severity: 17,
            body_regex: "card declined".to_owned(),
            max_events_per_sec: 50_000,
            batch_size: 16,
            target: DestinationConfig {
                name: "ch_replay".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{addr}"),
                max_retries: 0,
                ..Default::default()
            },
            ..Default::default()
        };

        let report = execute_replay(&req).await.unwrap();
        assert_eq!(report.files_scanned, 2); // Day 1 parquet + extra.ndjson.gz
        assert!(report.files_pruned >= 2); // Day 2 directory + traces/ directory pruned!
        assert_eq!(report.rows_scanned, 4); // 3 from Day 1 parquet + 1 from ndjson.gz
        assert_eq!(report.rows_matched, 2); // 1 parquet + 1 ndjson.gz (auth & INFO filtered out!)
        assert_eq!(report.rows_replayed, 2);
        assert_eq!(report.failures, 0);
        assert!(report.to_json().contains("\"rows_replayed\":2"));

        let received = bodies
            .lock()
            .unwrap()
            .iter()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(received.contains("card declined gateway=stripe"));
        assert!(received.contains("card declined ndjson"));
        assert!(!received.contains("health ok"));
        assert!(!received.contains("wrong svc"));
        assert!(!received.contains("day2 error"));

        // 5. Replay traces filtered by trace_id_hex + span_name regex live into OTLP HTTP sink!
        bodies.lock().unwrap().clear();
        let treq = ReplayRequest {
            source: format!("file://{}", dir.display()),
            signal: "traces".to_owned(),
            trace_id_hex: "aaaaaaaa".to_owned(),
            body_regex: "checkout".to_owned(),
            target: DestinationConfig {
                name: "otlp_traces".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: format!("http://{addr}"),
                max_retries: 0,
                ..Default::default()
            },
            ..Default::default()
        };
        let treport = execute_replay(&treq).await.unwrap();
        assert_eq!(treport.rows_matched, 1);
        assert_eq!(treport.rows_replayed, 1);
        assert_eq!(treport.failures, 0);
        let wire_out = bodies.lock().unwrap()[0].clone();
        let stats = scan_export_trace_request(&wire_out, |s| {
            assert_eq!(s.trace_id, tid);
            assert_eq!(s.span_name, b"checkout_charge");
        })
        .unwrap();
        assert_eq!(stats.spans_scanned, 1);

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stored_log_keeps_what_it_belongs_to() {
        let filter = CompiledFilter::from_req(&ReplayRequest::default()).unwrap();
        let mut resource = resource_of("shop");
        let host = b"\x0a\x0d\x0a\x04host\x12\x05\x0a\x03web";
        resource.extend_from_slice(host);
        let mut framer = LogBatchFramer::new(10);
        framer.push(&EmittedLog {
            raw_resource: &resource,
            raw_scope: b"\x0a\x03lib",
            raw_log_record: b"\x2a\x04\x0a\x02hi",
            again: None,
        });
        let (logs, _) = framer.take_batch().unwrap();
        let mut columns = LogArrowBatcher::new(10, 1024, Duration::ZERO);
        let _ = scan_export_logs_request(&logs, |log| columns.push_log(&log, Instant::now()));
        let stored = columns.finish_batch(1).unwrap().unwrap().batch;
        let read = |batch: &RecordBatch| {
            let file = encode_parquet_zstd(batch, 3).unwrap();
            let mut report = ReplayReport::default();
            let batches = extract_parquet_log_batches(file, &filter, 10, &mut report);
            assert_eq!((batches.len(), report.failures), (1, 0));
            batches[0].0.clone()
        };
        assert_eq!(read(&stored), logs);
        // A file from before 0.29 only has the service.
        let old: Vec<usize> = (0..9).collect();
        let mut found = Vec::new();
        let _ = scan_export_logs_request(&read(&stored.project(&old).unwrap()), |log| {
            found.push((log.service_name.to_vec(), log.body.to_vec()));
        });
        assert_eq!(found, [(b"shop".to_vec(), b"hi".to_vec())]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn old_unelided_and_new_elided_parquet_files_replay_identical_bytes() {
        let filter = CompiledFilter::from_req(&ReplayRequest::default()).unwrap();
        let resource = resource_of("firewall");
        let mut lr_valid = vec![(1u8 << 3) | 1];
        lr_valid.extend_from_slice(&1_736_935_200_000_000_000u64.to_le_bytes());
        let mut any_valid = Vec::new();
        append_len_field(
            1,
            "allow src=10.0.0.1 caf\u{00e9}".as_bytes(),
            &mut any_valid,
        );
        append_len_field(5, &any_valid, &mut lr_valid);

        let mut lr_odd = vec![(1u8 << 3) | 1];
        lr_odd.extend_from_slice(&1_736_935_200_000_000_001u64.to_le_bytes());
        let mut any_odd = Vec::new();
        append_len_field(1, b"odd \xff\xfe bytes", &mut any_odd);
        append_len_field(5, &any_odd, &mut lr_odd);

        let mut framer = LogBatchFramer::new(10);
        framer.push(&EmittedLog {
            raw_resource: &resource,
            raw_scope: b"\x0a\x02fw",
            raw_log_record: &lr_valid,
            again: None,
        });
        framer.push(&EmittedLog {
            raw_resource: &resource,
            raw_scope: b"\x0a\x02fw",
            raw_log_record: &lr_odd,
            again: None,
        });
        let (expected_wire, _) = framer.take_batch().unwrap();

        // 1. New format (body elided in raw_otlp_log + LOG_BODY_ELIDED_META_KEY = "1").
        let mut batcher = LogArrowBatcher::new(10, 4096, Duration::ZERO);
        let _ =
            scan_export_logs_request(&expected_wire, |log| batcher.push_log(&log, Instant::now()));
        let new_batch = batcher.finish_batch(1).unwrap().unwrap().batch;
        let new_pq = encode_parquet_zstd(&new_batch, 1).unwrap();
        let mut new_rep = ReplayReport::default();
        let new_out = extract_parquet_log_batches(new_pq, &filter, 10, &mut new_rep);
        assert_eq!((new_out.len(), new_rep.failures), (1, 0));
        assert_eq!(new_out[0].0, expected_wire);

        // 2. Old format (full raw_otlp_log, no LOG_BODY_ELIDED_META_KEY metadata).
        let schema = crate::cold::log_arrow_schema();
        let mut ts =
            arrow_array::builder::TimestampNanosecondBuilder::with_capacity(2).with_timezone("UTC");
        let mut obs =
            arrow_array::builder::TimestampNanosecondBuilder::with_capacity(2).with_timezone("UTC");
        let mut sev = arrow_array::builder::UInt8Builder::with_capacity(2);
        let mut sev_t =
            arrow_array::builder::StringDictionaryBuilder::<Int32Type>::with_capacity(2, 2, 16);
        let mut svc =
            arrow_array::builder::StringDictionaryBuilder::<Int32Type>::with_capacity(2, 2, 16);
        let mut tid = arrow_array::builder::BinaryBuilder::with_capacity(2, 0);
        let mut sid = arrow_array::builder::BinaryBuilder::with_capacity(2, 0);
        let mut body = arrow_array::builder::StringBuilder::with_capacity(2, 64);
        let mut raw_col = arrow_array::builder::BinaryBuilder::with_capacity(2, 128);
        let mut res_col =
            arrow_array::builder::BinaryDictionaryBuilder::<Int32Type>::with_capacity(2, 2, 64);
        let mut scp_col =
            arrow_array::builder::BinaryDictionaryBuilder::<Int32Type>::with_capacity(2, 2, 16);
        for (t, b, r) in [
            (
                1_736_935_200_000_000_000i64,
                "allow src=10.0.0.1 caf\u{00e9}",
                lr_valid.as_slice(),
            ),
            (
                1_736_935_200_000_000_001i64,
                "odd \u{FFFD}\u{FFFD} bytes",
                lr_odd.as_slice(),
            ),
        ] {
            ts.append_value(t);
            obs.append_value(0);
            sev.append_value(0);
            sev_t.append_value("");
            svc.append_value("firewall");
            tid.append_null();
            sid.append_null();
            body.append_value(b);
            raw_col.append_value(r);
            res_col.append_value(&resource);
            scp_col.append_value(b"\x0a\x02fw");
        }
        let old_batch = RecordBatch::try_new(
            std::sync::Arc::clone(&schema),
            vec![
                std::sync::Arc::new(ts.finish()),
                std::sync::Arc::new(obs.finish()),
                std::sync::Arc::new(sev.finish()),
                std::sync::Arc::new(sev_t.finish()),
                std::sync::Arc::new(svc.finish()),
                std::sync::Arc::new(tid.finish()),
                std::sync::Arc::new(sid.finish()),
                std::sync::Arc::new(body.finish()),
                std::sync::Arc::new(raw_col.finish()),
                std::sync::Arc::new(res_col.finish()),
                std::sync::Arc::new(scp_col.finish()),
            ],
        )
        .unwrap();
        let mut old_buf = Vec::new();
        let mut writer = parquet::arrow::ArrowWriter::try_new(&mut old_buf, schema, None).unwrap();
        writer.write(&old_batch).unwrap();
        writer.close().unwrap();
        let mut old_rep = ReplayReport::default();
        let old_out = extract_parquet_log_batches(Bytes::from(old_buf), &filter, 10, &mut old_rep);
        assert_eq!((old_out.len(), old_rep.failures), (1, 0));
        assert_eq!(old_out[0].0, expected_wire);
    }

    #[test]
    fn files_that_reach_into_the_next_hour_are_read() {
        let eleven = utc_ymdh_to_unix_secs(2025, 1, 15, 11) * 1_000_000_000;
        let at = |minute: u64| Some(eleven + minute * 60_000_000_000);
        let ms = |from: Option<u64>| from.unwrap() / 1_000_000;
        let hour = "logs/year=2025/month=01/day=15/hour=10";
        let reads = |path: &str, minute| partition_prefix_overlaps_range(path, at(minute), None);
        assert!(reads(hour, 0) && reads(hour, 9) && !reads(hour, 11));
        assert!(reads("logs/year=2025/month=01/day=15", 0));
        let file = |minute| format!("{hour}/web-1.0a1b2c-{}-000007.parquet", ms(at(minute)));
        assert!(reads(&file(5), 5) && !reads(&file(4), 5) && !reads(&file(30), 20));
        assert!(!partition_prefix_overlaps_range(
            "logs/year=2024",
            at(0),
            None
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parser_partition_pruning_and_validation_edge_cases() {
        // JSON & TOML parsers
        let json_req = parse_replay_request(
            r#"{"source":"file:///tmp/x","signal":"logs","min_severity":17,"service":"api","body_regex":"err","max_events_per_sec":1000,"batch_size":64,"target":{"kind":"splunk_hec","endpoint":"http://127.0.0.1:8088","token":"t"}}"#,
        )
        .unwrap();
        assert_eq!(json_req.target.kind, DestinationKind::SplunkHec);
        assert_eq!(json_req.min_severity, 17);
        assert_eq!(json_req.batch_size, 64);

        let toml_req = parse_replay_request(
            "source = \"file:///tmp/x\"\nsignal = \"traces\"\n[target]\nkind = \"loki\"\nendpoint = \"http://127.0.0.1:3100\"\n",
        )
        .unwrap();
        assert_eq!(toml_req.target.kind, DestinationKind::Loki);
        assert!(parse_replay_request("   ").is_err());

        // Partition pruning boundaries
        let d1_ns = utc_ymdh_to_unix_secs(2025, 1, 15, 10) * 1_000_000_000;
        let d2_ns = utc_ymdh_to_unix_secs(2025, 1, 16, 10) * 1_000_000_000;
        assert!(partition_prefix_overlaps_range(
            "logs/year=2025/month=01/day=15/hour=10",
            Some(d1_ns),
            Some(d1_ns + 100)
        ));
        assert!(!partition_prefix_overlaps_range(
            "logs/year=2025/month=01/day=16/hour=10",
            Some(d1_ns),
            Some(d1_ns + 100)
        ));
        assert!(partition_prefix_overlaps_range(
            "logs/year=2025/month=12",
            Some(d2_ns),
            None
        ));
        assert!(!partition_prefix_overlaps_range(
            "logs/year=2024",
            Some(d1_ns),
            None
        ));
        assert!(partition_prefix_overlaps_range(
            "logs/year=2025/month=01/day=15",
            Some(d1_ns),
            Some(d2_ns)
        ));
        assert!(!partition_prefix_overlaps_range(
            "logs/year=2025/month=02/day=01",
            None,
            Some(d2_ns)
        ));
        assert!(partition_prefix_overlaps_range(
            "no-hive-prefix",
            Some(1),
            Some(2)
        ));
        assert_eq!(utc_ymdh_to_unix_secs(1960, 1, 1, 0), 0);

        // Plain non-dictionary Arrow column helpers (`dict_str_at` + `dict_bytes_at`)
        let schema = std::sync::Arc::new(arrow_schema::Schema::new(vec![
            arrow_schema::Field::new("s", arrow_schema::DataType::Utf8, true),
            arrow_schema::Field::new("b", arrow_schema::DataType::Binary, true),
        ]));
        let rb = RecordBatch::try_new(
            schema,
            vec![
                std::sync::Arc::new(StringArray::from(vec![Some("plain"), None])),
                std::sync::Arc::new(BinaryArray::from(vec![Some(&b"raw"[..]), None])),
            ],
        )
        .unwrap();
        assert_eq!(dict_str_at(&rb, "s", 0).as_deref(), Some("plain"));
        assert_eq!(dict_str_at(&rb, "s", 1), None);
        assert_eq!(dict_bytes_at(&rb, "b", 0), b"raw");
        assert_eq!(dict_bytes_at(&rb, "b", 1), b"");
        assert_eq!(dict_bytes_at(&rb, "missing", 0), b"");

        // Destination kind parsing
        for (name, expected) in [
            ("otlp_http", DestinationKind::OtlpHttp),
            ("splunk_hec", DestinationKind::SplunkHec),
            ("splunk_s2s", DestinationKind::SplunkS2s),
            ("datadog_logs", DestinationKind::DatadogLogs),
            ("datadog_series", DestinationKind::DatadogSeries),
            ("elastic", DestinationKind::ElasticBulk),
            ("loki", DestinationKind::Loki),
            ("clickhouse", DestinationKind::Clickhouse),
            ("promrw", DestinationKind::PromRemoteWrite),
            ("kafka", DestinationKind::Kafka),
            ("kinesis", DestinationKind::Kinesis),
            ("pubsub", DestinationKind::Pubsub),
            ("event_hubs", DestinationKind::EventHubs),
            ("syslog", DestinationKind::Syslog),
            ("snowflake", DestinationKind::Snowflake),
            ("bigquery", DestinationKind::Bigquery),
            ("sentinel", DestinationKind::Sentinel),
            ("logscale", DestinationKind::Logscale),
            ("secops", DestinationKind::GoogleSecops),
            ("slack", DestinationKind::Slack),
            ("pagerduty", DestinationKind::Pagerduty),
            ("webhook", DestinationKind::Webhook),
            ("sumo_logic", DestinationKind::SumoLogic),
            ("sumologic", DestinationKind::SumoLogic),
        ] {
            assert_eq!(parse_destination_kind(name), Some(expected));
        }
        assert_eq!(parse_destination_kind("nope"), None);
        assert_eq!(severity_from_label("FATAL"), 21);
        assert_eq!(severity_from_label("WARN"), 13);
        assert_eq!(severity_from_label("DEBUG"), 5);
        assert_eq!(severity_from_label("TRACE"), 1);

        // Filter validation errors
        let mut bad = ReplayRequest {
            signal: "invalid".to_owned(),
            ..Default::default()
        };
        assert!(CompiledFilter::from_req(&bad).is_err());
        bad.signal = "logs".to_owned();
        bad.from_ns = Some(200);
        bad.to_ns = Some(100);
        assert!(CompiledFilter::from_req(&bad).is_err());
        bad.from_ns = None;
        bad.to_ns = None;
        bad.body_regex = "[unclosed".to_owned();
        assert!(CompiledFilter::from_req(&bad).is_err());

        // Intentional leading/trailing spaces in body_regex MUST be preserved (Bug #8 regression)
        let spaced = ReplayRequest {
            signal: "logs".to_owned(),
            body_regex: " seq=([1-9]|1[0-5]) ".to_owned(),
            ..Default::default()
        };
        let compiled_spaced = CompiledFilter::from_req(&spaced).unwrap();
        assert!(compiled_spaced.matches_text("worker=w1 seq=1 user=a"));
        assert!(compiled_spaced.matches_text("worker=w2 seq=15 user=b"));
        assert!(!compiled_spaced.matches_text("worker=w1 seq=16 user=c"));
        assert!(!compiled_spaced.matches_text("worker=w1 seq=150 user=d"));
    }

    #[tokio::test]
    async fn replay_zstd_plain_ndjson_wire_sinks_rate_pacer_and_error_paths() {
        // Error validation checks
        assert!(execute_replay(&ReplayRequest::default()).await.is_err());
        assert!(
            execute_replay(&ReplayRequest {
                source: "file:///tmp/x".to_owned(),
                ..Default::default()
            })
            .await
            .is_err()
        );

        // Full JSON parser field coverage + invalid JSON
        let full_json = r#"{"source":"file:///tmp/x","region":"us-east-1","endpoint":"http://127.0.0.1:9000","allow_http":true,"signal":"logs","from_ns":1,"to_ns":9999999999999999999,"service":"exact","trace_id_hex":"abcd","min_severity":9,"body_regex":"hi","max_events_per_sec":500,"batch_size":32,"target":{"name":"t1","kind":"kafka","endpoint":"127.0.0.1:9092","auth_mode":"basic","auth_header":"X-K","token":"tok","token_env":"ENV","username":"u","password":"p","compression":"gzip","index":"idx","table":"tbl","database":"db","topic":"tp","syslog_protocol":"udp","max_retries":1,"timeout_ms":500}}"#;
        let parsed = parse_replay_request(full_json).unwrap();
        assert_eq!(parsed.target.kind, DestinationKind::Kafka);
        assert_eq!(parsed.target.topic, "tp");
        assert!(parsed.allow_http);
        assert!(parse_replay_request("{not-json").is_err());

        // Create zstd ndjson + plain jsonl + corrupt parquet/gz/zst in temp dir
        let dir = std::env::temp_dir().join(format!("hallow-replay-zst-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let zst_payload = zstd::stream::encode_all(
            &b"{\"ts\":1700000000,\"service\":\"svc\",\"severity\":\"WARN\",\"trace_id\":\"deadbeef\",\"message\":\"zst-msg\"}\n"[..],
            1,
        )
        .unwrap();
        std::fs::write(dir.join("a.ndjson.zst"), &zst_payload).unwrap();
        std::fs::write(
            dir.join("b.jsonl"),
            b"{\"timestamp\":1700000000123,\"service\":\"svc\",\"severity_number\":17,\"trace_id\":\"deadbeef\"}\n",
        )
        .unwrap();
        std::fs::write(dir.join("c.parquet"), b"corrupt-parquet").unwrap();
        std::fs::write(dir.join("d.ndjson.gz"), b"corrupt-gz").unwrap();
        std::fs::write(dir.join("e.ndjson.zst"), b"corrupt-zst").unwrap();
        std::fs::write(dir.join("ignore.txt"), b"skip me").unwrap();

        // Live replay into real UDP Syslog socket with active rate pacer!
        let udp_rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_rx.local_addr().unwrap();
        let req = ReplayRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            service: "svc".to_owned(),
            trace_id_hex: "DEAD".to_owned(),
            max_events_per_sec: 100, // exercises pacer sleep!
            batch_size: 1,
            target: DestinationConfig {
                name: "udp_sys".to_owned(),
                kind: DestinationKind::Syslog,
                endpoint: udp_addr.to_string(),
                syslog_protocol: "udp".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        let rep = execute_replay(&req).await.unwrap();
        assert_eq!(rep.rows_matched, 2);
        assert_eq!(rep.rows_replayed, 2);
        assert_eq!(rep.failures, 3); // 3 corrupt files counted honestly!

        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("zst-msg"));

        // Exercise Kafka / Splunk S2S wire error branches cleanly
        let client = build_http_client(&crate::config::ClientTlsConfig::default(), false).unwrap();
        let mut lenc = OtlpLogBatchEncoder::new("s");
        lenc.push_record(b"s", 1, 9, b"INFO", b"m", &[]);
        let (wire, _) = lenc.finish().unwrap();
        let dead_k = DestinationConfig {
            kind: DestinationKind::Kafka,
            endpoint: "127.0.0.1:1".to_owned(),
            timeout_ms: 150,
            ..Default::default()
        };
        assert!(
            send_once(&client, &Wires::default(), &dead_k, DestSignal::Logs, &wire)
                .await
                .is_err()
        );
        let dead_s = DestinationConfig {
            kind: DestinationKind::SplunkS2s,
            endpoint: "127.0.0.1:1".to_owned(),
            timeout_ms: 150,
            ..Default::default()
        };
        assert!(
            send_once(&client, &Wires::default(), &dead_s, DestSignal::Logs, &wire)
                .await
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
