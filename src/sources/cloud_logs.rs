#![forbid(unsafe_code)]
//! Pure-Rust AWS `CloudWatch` Logs pull source (`[sources.cloudwatch_logs]`) and
//! Unix Domain Socket (`SOCK_STREAM` / `SOCK_DGRAM`) ingress (`[sources.unix_socket]`).
//!
//! 1. **AWS `CloudWatch` Logs Pull Source (`[sources.cloudwatch_logs]`):**
//!    Calls AWS `CloudWatch` Logs JSON-1.1 RPC `POST /` (`X-Amz-Target:
//!    Logs_20140328.FilterLogEvents`) signed with pure-Rust AWS `SigV4` (`logs`
//!    service, optional `STS` session token, and `cloud_auth` IAM provider chain
//!    fallback), follows `nextToken` pagination, deduplicates same-millisecond
//!    `eventId`s via a bounded FIFO ring, encodes OTLP `ExportLogsServiceRequest`
//!    batches, and atomically persists `{"start_time_ms": <u64>}` checkpoints.
//! 2. **Unix Domain Socket Source (`[sources.unix_socket]`):**
//!    Cross-platform Unix domain socket listener supporting both newline-delimited
//!    `SOCK_STREAM` (`mode = "stream"`) and per-datagram `SOCK_DGRAM`
//!    (`mode = "dgram"`) ingestion with optional JSON `service`/`message`/`severity`
//!    unwrapping, stale socket cleanup, and graceful socket-file removal on shutdown.

use crate::config::ClientTlsConfig;
use crate::destinations::push_json_str;
use crate::sources::cloud_streams::sign_aws_json_rpc;
use crate::sources::records::{Around, Records};
use crate::sources::{OtlpLogBatchEncoder, SourceSink, mini_json, resolve_secret, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use serde::Deserialize;
use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const CW_CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const CW_FILTER_TARGET: &str = "Logs_20140328.FilterLogEvents";
const CW_DEFAULT_REGION: &str = "us-east-1";
const CW_DEFAULT_POLL_MS: u64 = 2_000;
const CW_MIN_POLL_MS: u64 = 50;
const CW_MAX_POLL_MS: u64 = 300_000;
const CW_DEFAULT_MAX_EVENTS: usize = 1_000;
const CW_MAX_LIMIT: usize = 10_000;
const CW_MAX_PAGES_PER_POLL: usize = 64;
const CW_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const CW_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
/// Logs can come in later than others with a newer time, so each look goes back this far.
const CW_LATE_MS: u64 = 120_000;
/// The logs of that time, so that none is sent twice.
const CW_SEEN_RING_CAPACITY: usize = 200_000;

const UNIX_DEFAULT_MAX_LINE_BYTES: usize = 262_144;
#[cfg(unix)]
const UNIX_MIN_LINE_BYTES: usize = 256;
#[cfg(unix)]
const UNIX_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
#[cfg(unix)]
const UNIX_MAX_DGRAM_BYTES: usize = 65_535;

// ============================================================================
// Shared Lock-Free Prometheus Metrics
// ============================================================================

/// Lock-free Prometheus telemetry counters for AWS `CloudWatch` Logs and Unix domain socket sources.
#[derive(Debug, Default)]
pub struct CloudLogsSourceMetrics {
    pub cloudwatch_events: AtomicU64,
    pub cloudwatch_polls: AtomicU64,
    pub cloudwatch_errors: AtomicU64,
    pub unix_socket_events: AtomicU64,
    pub unix_socket_errors: AtomicU64,
    pub backpressure_drops: AtomicU64,
    pub backpressure_dropped_events: AtomicU64,
}

static CLOUD_LOGS_DROP_LOG: crate::obslog::RateLimitedLog = crate::obslog::RateLimitedLog::new();

impl CloudLogsSourceMetrics {
    /// Record a drop in both batch and event counters and emit a rate-limited error log.
    pub fn record_backpressure_drop(&self, source: &str, events: u64, reason: &str) {
        let ev = events.max(1);
        self.backpressure_drops.fetch_add(1, Ordering::Relaxed);
        let prev = self
            .backpressure_dropped_events
            .fetch_add(ev, Ordering::Relaxed);
        let total = prev.saturating_add(ev);
        let ev_s = ev.to_string();
        let total_s = total.to_string();
        CLOUD_LOGS_DROP_LOG.emit(
            crate::config::LogLevel::Error,
            "source_events_dropped",
            &[
                ("source", source),
                ("dropped_events", &ev_s),
                ("total_dropped_events", &total_s),
                ("reason", reason),
            ],
        );
    }

    /// Append Prometheus exposition lines for `CloudWatch` Logs and Unix socket sources.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 7] = [
            (
                "hallow_source_events_total{source=\"cloudwatch_logs\"}",
                &self.cloudwatch_events,
            ),
            (
                "hallow_source_cloudwatch_polls_total",
                &self.cloudwatch_polls,
            ),
            (
                "hallow_source_cloudwatch_errors_total",
                &self.cloudwatch_errors,
            ),
            (
                "hallow_source_events_total{source=\"unix_socket\"}",
                &self.unix_socket_events,
            ),
            (
                "hallow_source_unix_socket_errors_total",
                &self.unix_socket_errors,
            ),
            (
                "hallow_source_cloud_logs_backpressure_drops_total",
                &self.backpressure_drops,
            ),
            (
                "hallow_source_cloud_logs_backpressure_dropped_events_total",
                &self.backpressure_dropped_events,
            ),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

// ============================================================================
// 1. AWS CloudWatch Logs Pull Source (`[sources.cloudwatch_logs]`)
// ============================================================================

/// Declarative `[sources.cloudwatch_logs]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudWatchLogsSourceConfig {
    pub enabled: bool,
    pub log_group_name: String,
    pub log_stream_prefix: String,
    pub filter_pattern: String,
    pub region: String,
    pub endpoint: String,
    pub poll_interval_ms: u64,
    pub max_events_per_poll: usize,
    pub checkpoint_path: String,
    pub default_service: String,
    pub start_from_head: bool,
    pub access_key_id: String,
    pub access_key_id_env: String,
    pub secret_access_key: String,
    pub secret_access_key_env: String,
    pub session_token: String,
    pub session_token_env: String,
    pub tls: ClientTlsConfig,
}

impl Default for CloudWatchLogsSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            log_group_name: String::new(),
            log_stream_prefix: String::new(),
            filter_pattern: String::new(),
            region: CW_DEFAULT_REGION.to_owned(),
            endpoint: String::new(),
            poll_interval_ms: CW_DEFAULT_POLL_MS,
            max_events_per_poll: CW_DEFAULT_MAX_EVENTS,
            checkpoint_path: String::new(),
            default_service: "aws-cloudwatch".to_owned(),
            start_from_head: false,
            access_key_id: String::new(),
            access_key_id_env: String::new(),
            secret_access_key: String::new(),
            secret_access_key_env: String::new(),
            session_token: String::new(),
            session_token_env: String::new(),
            tls: ClientTlsConfig::default(),
        }
    }
}

impl CloudWatchLogsSourceConfig {
    /// Validate `CloudWatch` Logs pull source settings when enabled.
    ///
    /// # Errors
    /// Returns a diagnostic message when required fields (`log_group_name`, or `region`
    /// without a custom `endpoint`) are missing.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.log_group_name.trim().is_empty() {
            return Err("cloudwatch_logs source requires non-empty log_group_name".to_owned());
        }
        if self.region.trim().is_empty() && self.endpoint.trim().is_empty() {
            return Err(
                "cloudwatch_logs source requires non-empty region (or custom endpoint)".to_owned(),
            );
        }
        Ok(())
    }

    fn effective_region(&self) -> &str {
        let trimmed = self.region.trim();
        if trimmed.is_empty() {
            CW_DEFAULT_REGION
        } else {
            trimmed
        }
    }

    fn effective_endpoint(&self) -> String {
        let trimmed = self.endpoint.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
        format!("https://logs.{}.amazonaws.com/", self.effective_region())
    }

    fn effective_poll_interval(&self) -> Duration {
        Duration::from_millis(self.poll_interval_ms.clamp(CW_MIN_POLL_MS, CW_MAX_POLL_MS))
    }

    fn effective_limit(&self) -> usize {
        if self.max_events_per_poll == 0 {
            CW_DEFAULT_MAX_EVENTS
        } else {
            self.max_events_per_poll.clamp(1, CW_MAX_LIMIT)
        }
    }

    fn effective_service(&self) -> &str {
        let trimmed = self.default_service.trim();
        if trimmed.is_empty() {
            "aws-cloudwatch"
        } else {
            trimmed
        }
    }
}

/// Handle to a live AWS `CloudWatch` Logs pull worker task.
#[derive(Debug)]
pub struct CloudWatchLogsSourceHandle {
    task: Option<JoinHandle<()>>,
}

impl CloudWatchLogsSourceHandle {
    /// Wait for the `CloudWatch` Logs pull worker to finish after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Single log event decoded from an AWS `CloudWatch` Logs `FilterLogEvents` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudWatchLogEvent {
    pub log_stream_name: String,
    pub timestamp_ms: u64,
    pub message: String,
    pub event_id: String,
}

/// Parsed page from an AWS `CloudWatch` Logs `FilterLogEvents` JSON response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterLogEventsPage {
    pub events: Vec<CloudWatchLogEvent>,
    pub next_token: Option<String>,
}

/// Build an AWS `CloudWatch` Logs `Logs_20140328.FilterLogEvents` JSON request body.
pub fn build_filter_log_events_body(
    log_group_name: &str,
    start_time_ms: u64,
    limit: usize,
    log_stream_prefix: &str,
    filter_pattern: &str,
    next_token: Option<&str>,
) -> String {
    let clamped_limit = limit.clamp(1, CW_MAX_LIMIT);
    let mut out = String::with_capacity(128 + log_group_name.len());
    out.push_str("{\"logGroupName\":");
    push_json_str(&mut out, log_group_name.trim());
    let _ = write!(
        out,
        ",\"startTime\":{start_time_ms},\"limit\":{clamped_limit}"
    );
    let prefix = log_stream_prefix.trim();
    if !prefix.is_empty() {
        out.push_str(",\"logStreamNamePrefix\":");
        push_json_str(&mut out, prefix);
    }
    let pattern = filter_pattern.trim();
    if !pattern.is_empty() {
        out.push_str(",\"filterPattern\":");
        push_json_str(&mut out, pattern);
    }
    if let Some(tok) = next_token.map(str::trim).filter(|t| !t.is_empty()) {
        out.push_str(",\"nextToken\":");
        push_json_str(&mut out, tok);
    }
    out.push('}');
    out
}

/// Parse an AWS `CloudWatch` Logs `FilterLogEvents` JSON response body.
///
/// # Errors
/// Returns an error description if `body` is not a valid JSON object.
pub fn parse_filter_log_events_response(body: &[u8]) -> Result<FilterLogEventsPage, String> {
    let mut page = FilterLogEventsPage::default();
    let ok = mini_json::for_each_object_field(body, |key, val| match key {
        "events" => {
            let _ = mini_json::for_each_array_item(val, |item| {
                if let Some(ev) = parse_single_cw_event(item) {
                    page.events.push(ev);
                }
            });
        }
        "nextToken" if val != b"null" => {
            let tok = mini_json::value_as_string(val);
            if !tok.is_empty() {
                page.next_token = Some(tok);
            }
        }
        _ => {}
    });
    if !ok {
        return Err("invalid CloudWatch FilterLogEvents JSON response".to_owned());
    }
    Ok(page)
}

fn parse_single_cw_event(item: &[u8]) -> Option<CloudWatchLogEvent> {
    let mut log_stream_name = String::new();
    let mut timestamp_ms = 0u64;
    let mut message = String::new();
    let mut event_id = String::new();
    let ok = mini_json::for_each_object_field(item, |key, val| match key {
        "logStreamName" => log_stream_name = mini_json::value_as_string(val),
        "timestamp" => {
            timestamp_ms = mini_json::value_as_string(val)
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
        }
        "message" => message = mini_json::value_as_string(val),
        "eventId" => event_id = mini_json::value_as_string(val),
        _ => {}
    });
    if !ok {
        return None;
    }
    Some(CloudWatchLogEvent {
        log_stream_name,
        timestamp_ms,
        message,
        event_id,
    })
}

/// Spawn the AWS `CloudWatch` Logs `FilterLogEvents` pull source worker.
///
/// # Errors
/// Returns `std::io::Error` if `cfg.enabled` is true and validation or TLS client setup fails.
pub fn spawn_cloudwatch_logs_source(
    cfg: &CloudWatchLogsSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<CloudLogsSourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<CloudWatchLogsSourceHandle> {
    if !cfg.enabled {
        return Ok(CloudWatchLogsSourceHandle { task: None });
    }
    cfg.validate()
        .map_err(|msg| io::Error::new(ErrorKind::InvalidInput, msg))?;
    let client = build_http_client(&cfg.tls, false)
        .map_err(|msg| io::Error::new(ErrorKind::InvalidInput, msg))?;
    let owned_cfg = cfg.clone();

    let task = tokio::spawn(async move {
        let mut poller = CloudWatchLogsPoller::new(client, owned_cfg, sink, metrics);
        let interval = poller.cfg.effective_poll_interval();
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            poller.poll_once(&shutdown_rx).await;
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(interval) => {}
            }
        }
    });

    Ok(CloudWatchLogsSourceHandle { task: Some(task) })
}

struct SeenEventRing {
    capacity: usize,
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl SeenEventRing {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, id: &str) -> bool {
        !id.is_empty() && self.set.contains(id)
    }

    fn insert(&mut self, id: String) {
        if id.is_empty() || self.set.contains(&id) {
            return;
        }
        if self.order.len() >= self.capacity
            && let Some(oldest) = self.order.pop_front()
        {
            self.set.remove(&oldest);
        }
        self.set.insert(id.clone());
        self.order.push_back(id);
    }
}

struct ResolvedAwsCreds {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

struct CloudWatchLogsPoller {
    client: HallowHttpClient,
    cfg: CloudWatchLogsSourceConfig,
    endpoint: String,
    region: String,
    /// The next look starts there.
    start_time_ms: u64,
    /// The newest time so far, and one more.
    done_until_ms: u64,
    seen_ids: SeenEventRing,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<CloudLogsSourceMetrics>,
}

impl CloudWatchLogsPoller {
    fn new(
        client: HallowHttpClient,
        cfg: CloudWatchLogsSourceConfig,
        sink: Arc<dyn SourceSink>,
        metrics: Arc<CloudLogsSourceMetrics>,
    ) -> Self {
        let endpoint = cfg.effective_endpoint();
        let region = cfg.effective_region().to_owned();
        let start_time_ms = load_cw_checkpoint(&cfg.checkpoint_path).unwrap_or_else(|| {
            if cfg.start_from_head {
                0
            } else {
                unix_now_ns() / 1_000_000
            }
        });
        Self {
            client,
            cfg,
            endpoint,
            region,
            start_time_ms,
            done_until_ms: start_time_ms,
            seen_ids: SeenEventRing::new(CW_SEEN_RING_CAPACITY),
            sink,
            metrics,
        }
    }

    async fn resolve_creds(&self) -> Option<ResolvedAwsCreds> {
        if let (Some(ak), Some(sk)) = (
            resolve_secret(&self.cfg.access_key_id_env, &self.cfg.access_key_id),
            resolve_secret(&self.cfg.secret_access_key_env, &self.cfg.secret_access_key),
        ) {
            return Some(ResolvedAwsCreds {
                access_key: ak,
                secret_key: sk,
                session_token: resolve_secret(&self.cfg.session_token_env, &self.cfg.session_token),
            });
        }
        if let (Some(ak), Some(sk)) = (
            resolve_secret("AWS_ACCESS_KEY_ID", ""),
            resolve_secret("AWS_SECRET_ACCESS_KEY", ""),
        ) {
            return Some(ResolvedAwsCreds {
                access_key: ak,
                secret_key: sk,
                session_token: resolve_secret("AWS_SESSION_TOKEN", ""),
            });
        }
        // Skip IMDS fallback for local loopback custom endpoints without ambient IAM env vars
        // so local test / LocalStack mock endpoints run unsigned without waiting on 169.254.169.254.
        if !self.cfg.endpoint.trim().is_empty()
            && is_loopback_endpoint(&self.endpoint)
            && !has_ambient_aws_iam_env()
        {
            return None;
        }
        crate::cloud_auth::global_aws_provider()
            .get_credentials(&self.client)
            .await
            .map(|c| ResolvedAwsCreds {
                access_key: c.access_key_id,
                secret_key: c.secret_access_key,
                session_token: c.session_token,
            })
    }

    async fn poll_once(&mut self, shutdown_rx: &watch::Receiver<bool>) {
        let creds = self.resolve_creds().await;
        let limit = self.cfg.effective_limit();
        let mut next_token: Option<String> = None;
        let mut poll_max_ts: Option<u64> = None;
        let mut has_all = false;

        for _ in 0..CW_MAX_PAGES_PER_POLL {
            if *shutdown_rx.borrow() {
                return;
            }
            self.metrics
                .cloudwatch_polls
                .fetch_add(1, Ordering::Relaxed);
            let body = build_filter_log_events_body(
                &self.cfg.log_group_name,
                self.start_time_ms,
                limit,
                &self.cfg.log_stream_prefix,
                &self.cfg.filter_pattern,
                next_token.as_deref(),
            );
            let Some(resp_bytes) = self.post_filter_request(body, creds.as_ref()).await else {
                self.metrics
                    .cloudwatch_errors
                    .fetch_add(1, Ordering::Relaxed);
                return;
            };
            let Ok(page) = parse_filter_log_events_response(&resp_bytes) else {
                self.metrics
                    .cloudwatch_errors
                    .fetch_add(1, Ordering::Relaxed);
                return;
            };
            if !self.emit_page(&page.events, &mut poll_max_ts) {
                return;
            }
            match page.next_token {
                Some(tok) if next_token.as_deref() != Some(tok.as_str()) => {
                    next_token = Some(tok);
                }
                _ => {
                    has_all = true;
                    break;
                }
            }
        }

        if let Some(max_ts) = poll_max_ts {
            if max_ts >= self.done_until_ms {
                self.done_until_ms = max_ts.saturating_add(1);
                save_cw_checkpoint(&self.cfg.checkpoint_path, self.done_until_ms);
            }
            // The oldest come first, so with more pages than this the rest is newer.
            let next = if has_all {
                self.done_until_ms.saturating_sub(CW_LATE_MS)
            } else {
                max_ts
            };
            self.start_time_ms = self.start_time_ms.max(next);
        }
    }

    fn emit_page(&mut self, events: &[CloudWatchLogEvent], poll_max_ts: &mut Option<u64>) -> bool {
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.cloudwatch_logs");
        let svc = self.cfg.effective_service().as_bytes();
        let group = self.cfg.log_group_name.trim().as_bytes();
        let mut page_ids: Vec<String> = Vec::new();
        let mut page_seen: HashSet<&str> = HashSet::new();
        let mut page_max_ts: Option<u64> = None;

        for ev in events {
            if !ev.event_id.is_empty()
                && (self.seen_ids.contains(&ev.event_id) || !page_seen.insert(&ev.event_id))
            {
                continue;
            }
            let ts_ns = ev.timestamp_ms.saturating_mul(1_000_000);
            enc.push_record(
                svc,
                ts_ns,
                9,
                b"INFO",
                ev.message.as_bytes(),
                &[
                    (b"aws.log_group", group),
                    (b"aws.log_stream", ev.log_stream_name.as_bytes()),
                    (b"aws.event_id", ev.event_id.as_bytes()),
                ],
            );
            if !ev.event_id.is_empty() {
                page_ids.push(ev.event_id.clone());
            }
            page_max_ts = Some(page_max_ts.map_or(ev.timestamp_ms, |m| m.max(ev.timestamp_ms)));
        }

        if let Some((wire, count)) = enc.finish() {
            if !self.sink.send_logs(wire) {
                // (not lost: the next look finds them again)
                self.metrics
                    .backpressure_drops
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            self.metrics
                .cloudwatch_events
                .fetch_add(count as u64, Ordering::Relaxed);
            for id in page_ids {
                self.seen_ids.insert(id);
            }
            if let Some(ts) = page_max_ts {
                *poll_max_ts = Some(poll_max_ts.map_or(ts, |m| m.max(ts)));
            }
        }
        true
    }

    async fn post_filter_request(
        &self,
        body: String,
        creds: Option<&ResolvedAwsCreds>,
    ) -> Option<Bytes> {
        let (host, canonical_uri) = parse_endpoint_host_and_path(&self.endpoint);
        let amz_date = format_amz_date_now();
        let payload = body.into_bytes();

        let mut rb = Request::builder()
            .method(Method::POST)
            .uri(&self.endpoint)
            .header(CONTENT_TYPE, CW_CONTENT_TYPE)
            .header("x-amz-target", CW_FILTER_TARGET)
            .header(HOST, &host)
            .header("x-amz-date", &amz_date)
            .header(
                USER_AGENT,
                concat!("hallow-cloudwatch/", env!("CARGO_PKG_VERSION")),
            );

        if let Some(c) = creds {
            let auth = sign_aws_json_rpc(
                &host,
                &canonical_uri,
                &self.region,
                "logs",
                &amz_date,
                CW_FILTER_TARGET,
                CW_CONTENT_TYPE,
                &payload,
                &c.access_key,
                &c.secret_key,
                c.session_token.as_deref(),
            );
            rb = rb.header(AUTHORIZATION, auth);
            if let Some(tok) = c.session_token.as_deref().filter(|t| !t.is_empty()) {
                rb = rb.header("x-amz-security-token", tok);
            }
        }

        let req = rb.body(Full::new(Bytes::from(payload))).ok()?;
        let resp = tokio::time::timeout(CW_HTTP_TIMEOUT, self.client.request(req))
            .await
            .ok()?
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let limited = Limited::new(resp.into_body(), CW_MAX_RESPONSE_BYTES);
        let collected = tokio::time::timeout(CW_HTTP_TIMEOUT, limited.collect())
            .await
            .ok()?
            .ok()?;
        Some(collected.to_bytes())
    }
}

fn load_cw_checkpoint(path: &str) -> Option<u64> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw = std::fs::read(trimmed).ok()?;
    let mut start_time_ms: Option<u64> = None;
    let ok = mini_json::for_each_object_field(&raw, |key, val| {
        if key == "start_time_ms" {
            start_time_ms = mini_json::value_as_string(val).trim().parse::<u64>().ok();
        }
    });
    if ok { start_time_ms } else { None }
}

fn save_cw_checkpoint(path: &str, start_time_ms: u64) {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(parent) = Path::new(trimmed).parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let content = format!("{{\"start_time_ms\":{start_time_ms}}}");
    let tmp = format!("{trimmed}.tmp");
    if std::fs::write(&tmp, content.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, trimmed);
    }
}

fn parse_endpoint_host_and_path(endpoint: &str) -> (String, String) {
    if let Ok(uri) = endpoint.trim().parse::<Uri>() {
        let host = uri.authority().map_or_else(String::new, |a| {
            let h = a.host().to_ascii_lowercase();
            match (uri.scheme_str(), a.port_u16()) {
                (Some("https"), Some(443)) | (Some("http"), Some(80)) | (_, None) => h,
                (_, Some(p)) => format!("{h}:{p}"),
            }
        });
        let path = if uri.path().is_empty() {
            "/".to_owned()
        } else {
            uri.path().to_owned()
        };
        return (host, path);
    }
    (endpoint.trim().to_owned(), "/".to_owned())
}

fn is_loopback_endpoint(endpoint: &str) -> bool {
    endpoint
        .trim()
        .parse::<Uri>()
        .ok()
        .and_then(|u| u.host().map(str::to_ascii_lowercase))
        .is_some_and(|h| h == "127.0.0.1" || h == "localhost" || h == "[::1]" || h == "::1")
}

fn has_ambient_aws_iam_env() -> bool {
    [
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    ]
    .iter()
    .any(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
}

fn format_amz_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (y + i64::from(m <= 2), m, d)
}

// ============================================================================
// 2. Unix Domain Socket Source (`[sources.unix_socket]`)
// ============================================================================

/// Declarative `[sources.unix_socket]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UnixSocketSourceConfig {
    pub enabled: bool,
    /// Filesystem path to bind (e.g. `"/var/run/hallow.sock"`).
    pub path: String,
    /// Socket mode: `"stream"` (`SOCK_STREAM`, newline-delimited, default) or `"dgram"` (`SOCK_DGRAM`, 1 datagram = 1 event).
    pub mode: String,
    pub default_service: String,
    pub max_line_bytes: usize,
    pub unlink_existing: bool,
}

impl Default for UnixSocketSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: String::new(),
            mode: "stream".to_owned(),
            default_service: "unix-socket".to_owned(),
            max_line_bytes: UNIX_DEFAULT_MAX_LINE_BYTES,
            unlink_existing: true,
        }
    }
}

impl UnixSocketSourceConfig {
    /// Validate Unix domain socket source settings when enabled.
    ///
    /// # Errors
    /// Returns a diagnostic message when `path` is empty or `mode` is not `"stream"` or `"dgram"`.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.path.trim().is_empty() {
            return Err("unix_socket source requires non-empty path".to_owned());
        }
        let mode = self.mode.trim().to_ascii_lowercase();
        if mode != "stream" && mode != "dgram" {
            return Err(format!(
                "unix_socket source has invalid mode '{}' (expected 'stream' or 'dgram')",
                self.mode
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn effective_max_line_bytes(&self) -> usize {
        if self.max_line_bytes == 0 {
            UNIX_DEFAULT_MAX_LINE_BYTES
        } else {
            self.max_line_bytes
                .clamp(UNIX_MIN_LINE_BYTES, UNIX_MAX_LINE_BYTES)
        }
    }

    #[cfg(unix)]
    fn effective_service(&self) -> String {
        let trimmed = self.default_service.trim();
        if trimmed.is_empty() {
            "unix-socket".to_owned()
        } else {
            trimmed.to_owned()
        }
    }
}

/// Handle to a live Unix domain socket source task.
#[derive(Debug)]
pub struct UnixSocketSourceHandle {
    pub path: Option<String>,
    task: Option<JoinHandle<()>>,
}

impl UnixSocketSourceHandle {
    /// Wait for the Unix domain socket listener to stop and remove its socket file.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// A line or a datagram as OTLP. Of a JSON object, the message is the text, and all else are fields.
fn encode_unix_log(
    raw: &[u8],
    socket_path: &str,
    mode: &str,
    default_service: &str,
) -> Option<(Bytes, usize)> {
    let text = raw.trim_ascii();
    let service = match default_service.trim() {
        "" => "unix-socket",
        service => service,
    };
    let attributes: [(&[u8], &[u8]); 2] = [
        (b"unix.socket.path", socket_path.as_bytes()),
        (b"unix.socket.mode", mode.as_bytes()),
    ];
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.unix_socket");
    if text.starts_with(b"{") && mini_json::for_each_object_field(text, |_, _| {}) {
        let around = Around {
            service,
            attributes: &attributes,
            ..Around::default()
        };
        Records::default().push_json(&mut enc, text, &around);
    } else if !text.is_empty() {
        enc.push_record(
            service.as_bytes(),
            unix_now_ns(),
            9,
            b"INFO",
            text,
            &attributes,
        );
    }
    enc.finish()
}

#[cfg(unix)]
fn emit_unix_socket_event(
    raw: &[u8],
    socket_path: &str,
    mode: &str,
    default_service: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<CloudLogsSourceMetrics>,
) {
    if let Some((wire, count)) = encode_unix_log(raw, socket_path, mode, default_service) {
        if sink.send_logs(wire) {
            metrics
                .unix_socket_events
                .fetch_add(count as u64, Ordering::Relaxed);
        } else {
            metrics.record_backpressure_drop(
                "unix_socket_dgram",
                count as u64,
                "dgram_backpressure",
            );
        }
    }
}

#[cfg(unix)]
async fn emit_unix_stream_event_blocking(
    raw: &[u8],
    socket_path: &str,
    default_service: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<CloudLogsSourceMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let encoded = encode_unix_log(raw, socket_path, "stream", default_service);
    let Some((wire, count)) = encoded else {
        return;
    };
    let added = count as u64;
    if sink.send_logs(wire.clone()) {
        metrics
            .unix_socket_events
            .fetch_add(added, Ordering::Relaxed);
        return;
    }
    let mut rx = shutdown_rx.clone();
    while !*rx.borrow() {
        tokio::select! {
            biased;
            _ = rx.changed() => {}
            () = tokio::time::sleep(Duration::from_millis(2)) => {}
        }
        if sink.send_logs(wire.clone()) {
            metrics
                .unix_socket_events
                .fetch_add(added, Ordering::Relaxed);
            return;
        }
    }
    let deadline = tokio::time::Instant::now() + crate::sources::TCP_SHUTDOWN_DRAIN_TIMEOUT;
    loop {
        if sink.send_logs(wire.clone()) {
            metrics
                .unix_socket_events
                .fetch_add(added, Ordering::Relaxed);
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            metrics.record_backpressure_drop("unix_socket_stream", added, "shutdown_timeout");
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[cfg(unix)]
async fn read_bounded_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    use tokio::io::AsyncBufReadExt;

    out.clear();
    let mut total_read = 0usize;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(total_read);
        }
        if let Some(nl) = memchr::memchr(b'\n', buf) {
            let take = nl.min(max_bytes.saturating_sub(out.len()));
            out.extend_from_slice(&buf[..take]);
            let consumed = nl + 1;
            reader.consume(consumed);
            total_read += consumed;
            return Ok(total_read);
        }
        let take = buf.len().min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&buf[..take]);
        let consumed = buf.len();
        reader.consume(consumed);
        total_read += consumed;
    }
}

#[cfg(unix)]
async fn handle_unix_stream_conn(
    stream: tokio::net::UnixStream,
    socket_path: Arc<String>,
    default_service: Arc<String>,
    max_line_bytes: usize,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<CloudLogsSourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut reader = tokio::io::BufReader::new(stream);
    let mut line_buf = Vec::with_capacity(max_line_bytes.min(4_096));
    loop {
        let read_res = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = read_bounded_line(&mut reader, &mut line_buf, max_line_bytes) => res,
        };
        match read_res {
            Ok(0) => break,
            Ok(_) => {
                while line_buf.ends_with(b"\r") || line_buf.ends_with(b"\n") {
                    line_buf.pop();
                }
                if !line_buf.is_empty() {
                    emit_unix_stream_event_blocking(
                        &line_buf,
                        &socket_path,
                        &default_service,
                        &sink,
                        &metrics,
                        &shutdown_rx,
                    )
                    .await;
                }
            }
            Err(_) => {
                metrics.unix_socket_errors.fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
    }
}

#[cfg(unix)]
async fn run_unix_stream_loop(
    listener: tokio::net::UnixListener,
    shared_path: Arc<String>,
    default_service: Arc<String>,
    max_line_bytes: usize,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<CloudLogsSourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let own_file = file_at(&shared_path);
    let mut conns = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _)) => {
                        conns.spawn(handle_unix_stream_conn(
                            stream,
                            Arc::clone(&shared_path),
                            Arc::clone(&default_service),
                            max_line_bytes,
                            Arc::clone(&sink),
                            Arc::clone(&metrics),
                            shutdown_rx.clone(),
                        ));
                    }
                    Err(e) => {
                        metrics.unix_socket_errors.fetch_add(1, Ordering::Relaxed);
                        crate::accept::after_error(&e).await;
                    }
                }
            }
        }
        while conns.try_join_next().is_some() {}
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
    remove_socket(&shared_path, own_file);
}

/// Which file a path leads to.
#[cfg(unix)]
fn file_at(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Removes the file of a socket, unless another one has its place now, as after a change of the
/// settings.
#[cfg(unix)]
fn remove_socket(path: &str, own_file: Option<(u64, u64)>) {
    if own_file.is_some() && file_at(path) == own_file {
        let _ = std::fs::remove_file(path);
    }
}

#[cfg(unix)]
async fn run_unix_dgram_loop(
    dgram: tokio::net::UnixDatagram,
    shared_path: Arc<String>,
    default_service: Arc<String>,
    buf_len: usize,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<CloudLogsSourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let own_file = file_at(&shared_path);
    let mut buf = vec![0u8; buf_len];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            recv_res = dgram.recv(&mut buf) => {
                match recv_res {
                    Ok(n) => {
                        let mut slice = &buf[..n];
                        while slice.ends_with(b"\n") || slice.ends_with(b"\r") {
                            slice = &slice[..slice.len() - 1];
                        }
                        if !slice.is_empty() {
                            emit_unix_socket_event(
                                slice,
                                &shared_path,
                                "dgram",
                                &default_service,
                                &sink,
                                &metrics,
                            );
                        }
                    }
                    Err(_) => {
                        metrics.unix_socket_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
    drop(dgram);
    remove_socket(&shared_path, own_file);
}

/// Spawn the Unix domain socket (`SOCK_STREAM` or `SOCK_DGRAM`) log source.
///
/// On non-Unix platforms (e.g. Windows), returns `ErrorKind::Unsupported` when `cfg.enabled`
/// is true and an inert handle when disabled.
///
/// # Errors
/// Returns `std::io::Error` if validation fails, the platform is unsupported, stale socket
/// unlinking fails, or binding the socket fails.
#[cfg(unix)]
pub fn spawn_unix_socket_source(
    cfg: &UnixSocketSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<CloudLogsSourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<UnixSocketSourceHandle> {
    if !cfg.enabled {
        return Ok(UnixSocketSourceHandle {
            path: None,
            task: None,
        });
    }
    cfg.validate()
        .map_err(|msg| io::Error::new(ErrorKind::InvalidInput, msg))?;

    let sock_path = cfg.path.trim().to_owned();
    if cfg.unlink_existing && std::fs::symlink_metadata(&sock_path).is_ok() {
        std::fs::remove_file(&sock_path)?;
    }

    let mode = cfg.mode.trim().to_ascii_lowercase();
    let max_line_bytes = cfg.effective_max_line_bytes();
    let default_service = Arc::new(cfg.effective_service());
    let shared_path = Arc::new(sock_path.clone());

    let task = if mode == "stream" {
        let listener = tokio::net::UnixListener::bind(&sock_path)?;
        tokio::spawn(run_unix_stream_loop(
            listener,
            shared_path,
            default_service,
            max_line_bytes,
            sink,
            metrics,
            shutdown_rx,
        ))
    } else {
        let dgram = tokio::net::UnixDatagram::bind(&sock_path)?;
        let buf_len = max_line_bytes.min(UNIX_MAX_DGRAM_BYTES);
        tokio::spawn(run_unix_dgram_loop(
            dgram,
            shared_path,
            default_service,
            buf_len,
            sink,
            metrics,
            shutdown_rx,
        ))
    };

    Ok(UnixSocketSourceHandle {
        path: Some(sock_path),
        task: Some(task),
    })
}

/// Spawn the Unix domain socket (`SOCK_STREAM` or `SOCK_DGRAM`) log source.
///
/// On non-Unix platforms (e.g. Windows), returns `ErrorKind::Unsupported` when `cfg.enabled`
/// is true and an inert handle when disabled.
///
/// # Errors
/// Returns `ErrorKind::Unsupported` when `cfg.enabled` is true on non-Unix platforms.
#[cfg(not(unix))]
pub fn spawn_unix_socket_source(
    cfg: &UnixSocketSourceConfig,
    _sink: Arc<dyn SourceSink>,
    _metrics: Arc<CloudLogsSourceMetrics>,
    _shutdown_rx: watch::Receiver<bool>,
) -> io::Result<UnixSocketSourceHandle> {
    if cfg.enabled {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "unix_socket source is only supported on Unix platforms",
        ));
    }
    Ok(UnixSocketSourceHandle {
        path: None,
        task: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destinations::{extract_otlp_log_attributes, extract_otlp_logs};
    use crate::wire::scan_export_logs_request;
    use http::{Response, StatusCode};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::collections::{BTreeMap, BTreeSet};
    use std::convert::Infallible;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
        reject: AtomicBool,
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

    fn unique_temp_path(prefix: &str, ext: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("hallow-{prefix}-{}-{id}.{ext}", std::process::id()))
    }

    type DecodedLogTuple = (String, u64, String, Vec<(String, String)>);

    fn collect_log_records_and_attrs(batches: &[Bytes]) -> Vec<DecodedLogTuple> {
        let mut out = Vec::new();
        for batch in batches {
            let _ = scan_export_logs_request(batch, |rec| {
                let svc = String::from_utf8_lossy(rec.service_name).into_owned();
                let body = String::from_utf8_lossy(rec.body).into_owned();
                let attrs = extract_otlp_log_attributes(rec.raw_log_record);
                out.push((svc, rec.time_unix_nano, body, attrs));
            });
        }
        out
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cloudwatch_body_parser_validation_checkpoints_and_metrics_work() {
        // Request body construction with all optional fields
        let body = build_filter_log_events_body(
            "/aws/lambda/checkout",
            1_700_000_000_000,
            500,
            "2026/12/25",
            "ERROR",
            Some("tok-page-2"),
        );
        assert!(body.contains(r#""logGroupName":"/aws/lambda/checkout""#));
        assert!(body.contains(r#""startTime":1700000000000"#));
        assert!(body.contains(r#""limit":500"#));
        assert!(body.contains(r#""logStreamNamePrefix":"2026/12/25""#));
        assert!(body.contains(r#""filterPattern":"ERROR""#));
        assert!(body.contains(r#""nextToken":"tok-page-2""#));

        // Minimal body omits empty optional fields and clamps limit
        let min_body = build_filter_log_events_body("grp", 0, 99_999, "", "", None);
        assert!(min_body.contains(r#""limit":10000"#));
        assert!(!min_body.contains("logStreamNamePrefix"));
        assert!(!min_body.contains("filterPattern"));
        assert!(!min_body.contains("nextToken"));

        // Response parser: valid events + non-object element skipped + nextToken + invalid JSON error
        let raw_resp = br#"{
            "events": [
                123,
                {"logStreamName": "s1", "timestamp": 1700000001000, "message": "hello \"world\"", "eventId": "ev-1", "extra": true},
                {"logStreamName": "s2", "timestamp": 1700000002000, "message": "ok", "eventId": "ev-2"}
            ],
            "nextToken": "page-2",
            "searchedLogStreams": []
        }"#;
        let parsed = parse_filter_log_events_response(raw_resp).unwrap();
        assert_eq!(parsed.events.len(), 2);
        assert_eq!(parsed.events[0].log_stream_name, "s1");
        assert_eq!(parsed.events[0].timestamp_ms, 1_700_000_001_000);
        assert_eq!(parsed.events[0].message, "hello \"world\"");
        assert_eq!(parsed.events[0].event_id, "ev-1");
        assert_eq!(parsed.next_token.as_deref(), Some("page-2"));
        assert!(parse_filter_log_events_response(b"not-json").is_err());

        // Validation & defaults
        let def = CloudWatchLogsSourceConfig::default();
        assert_eq!(def.region, "us-east-1");
        assert_eq!(def.poll_interval_ms, 2_000);
        assert_eq!(def.max_events_per_poll, 1_000);
        assert_eq!(def.default_service, "aws-cloudwatch");
        assert!(!def.start_from_head);
        assert!(def.validate().is_ok());

        let missing_group = CloudWatchLogsSourceConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(missing_group.validate().is_err());

        let missing_region = CloudWatchLogsSourceConfig {
            enabled: true,
            log_group_name: "/app".to_owned(),
            region: String::new(),
            ..Default::default()
        };
        assert!(missing_region.validate().is_err());

        let custom_ep_ok = CloudWatchLogsSourceConfig {
            enabled: true,
            log_group_name: "/app".to_owned(),
            region: String::new(),
            endpoint: "http://127.0.0.1:4566/".to_owned(),
            poll_interval_ms: 1,
            max_events_per_poll: 0,
            default_service: String::new(),
            ..Default::default()
        };
        assert!(custom_ep_ok.validate().is_ok());
        assert_eq!(custom_ep_ok.effective_region(), "us-east-1");
        assert_eq!(
            custom_ep_ok.effective_poll_interval(),
            Duration::from_millis(50)
        );
        assert_eq!(custom_ep_ok.effective_limit(), 1_000);
        assert_eq!(custom_ep_ok.effective_service(), "aws-cloudwatch");
        assert_eq!(
            CloudWatchLogsSourceConfig {
                region: "eu-west-1".to_owned(),
                ..Default::default()
            }
            .effective_endpoint(),
            "https://logs.eu-west-1.amazonaws.com/"
        );

        // SeenEventRing eviction & dedup
        let mut ring = SeenEventRing::new(2);
        assert!(!ring.contains(""));
        ring.insert(String::new());
        ring.insert("a".to_owned());
        ring.insert("b".to_owned());
        ring.insert("b".to_owned());
        assert!(ring.contains("a"));
        assert!(ring.contains("b"));
        ring.insert("c".to_owned());
        assert!(!ring.contains("a"));
        assert!(ring.contains("b"));
        assert!(ring.contains("c"));

        // Checkpoint load/save roundtrip
        let ckpt = unique_temp_path("cw-ckpt", "json");
        let ckpt_str = ckpt.to_string_lossy().into_owned();
        assert_eq!(load_cw_checkpoint(""), None);
        assert_eq!(load_cw_checkpoint(&ckpt_str), None);
        save_cw_checkpoint("", 123);
        save_cw_checkpoint(&ckpt_str, 1_700_000_005_555);
        assert_eq!(load_cw_checkpoint(&ckpt_str), Some(1_700_000_005_555));
        let _ = std::fs::remove_file(&ckpt);

        // Host & URI helpers + Prometheus rendering
        assert_eq!(
            parse_endpoint_host_and_path("https://logs.us-east-1.amazonaws.com:443"),
            ("logs.us-east-1.amazonaws.com".to_owned(), "/".to_owned())
        );
        assert_eq!(
            parse_endpoint_host_and_path("http://127.0.0.1:4566/custom"),
            ("127.0.0.1:4566".to_owned(), "/custom".to_owned())
        );
        assert_eq!(
            parse_endpoint_host_and_path("http://[bad-uri"),
            ("http://[bad-uri".to_owned(), "/".to_owned())
        );
        assert!(is_loopback_endpoint("http://127.0.0.1:9999/"));
        assert!(is_loopback_endpoint("http://localhost:9999/"));
        assert!(!is_loopback_endpoint(
            "https://logs.us-east-1.amazonaws.com/"
        ));

        // Invalid CloudWatch config returns InvalidInput from spawner
        let (_bad_tx, bad_rx) = watch::channel(false);
        assert_eq!(
            spawn_cloudwatch_logs_source(
                &CloudWatchLogsSourceConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::new(CaptureSink::default()),
                Arc::new(CloudLogsSourceMetrics::default()),
                bad_rx,
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidInput
        );

        // Poller start_from_head = false defaults start_time_ms to current time
        let client_tmp = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let tail_poller = CloudWatchLogsPoller::new(
            client_tmp,
            CloudWatchLogsSourceConfig {
                enabled: true,
                log_group_name: "/tail".to_owned(),
                start_from_head: false,
                ..Default::default()
            },
            Arc::new(CaptureSink::default()),
            Arc::new(CloudLogsSourceMetrics::default()),
        );
        assert!(tail_poller.start_time_ms > 1_600_000_000_000);

        let metrics = CloudLogsSourceMetrics::default();
        metrics.cloudwatch_events.store(7, Ordering::Relaxed);
        metrics.cloudwatch_polls.store(3, Ordering::Relaxed);
        metrics.cloudwatch_errors.store(1, Ordering::Relaxed);
        metrics.unix_socket_events.store(9, Ordering::Relaxed);
        metrics.unix_socket_errors.store(2, Ordering::Relaxed);
        metrics.backpressure_drops.store(4, Ordering::Relaxed);
        let mut prom = String::new();
        metrics.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_source_events_total{source=\"cloudwatch_logs\"} 7"));
        assert!(prom.contains("hallow_source_cloudwatch_polls_total 3"));
        assert!(prom.contains("hallow_source_cloudwatch_errors_total 1"));
        assert!(prom.contains("hallow_source_events_total{source=\"unix_socket\"} 9"));
        assert!(prom.contains("hallow_source_unix_socket_errors_total 2"));
        assert!(prom.contains("hallow_source_cloud_logs_backpressure_drops_total 4"));
    }

    #[derive(Debug, Clone)]
    struct CapturedCwRequest {
        headers: BTreeMap<String, String>,
        body: String,
    }

    #[tokio::test]
    async fn cloudwatch_logs_that_come_late_are_not_missed() {
        const T: u64 = 1_700_000_000_000;
        let event = |id: &str, ms: u64| {
            format!(r#"{{"logStreamName":"s","timestamp":{ms},"message":"{id}","eventId":"{id}"}}"#)
        };
        let page = |events: &[String], more: &str| {
            (200, format!(r#"{{"events":[{}]{more}}}"#, events.join(",")))
        };
        let mut script = vec![
            page(&[event("a", T)], ""),
            // (one from before, and one that was there already)
            page(&[event("late", T - 60_000), event("a", T)], ""),
        ];
        // More than one look can take.
        for n in 0..CW_MAX_PAGES_PER_POLL as u64 {
            let more = format!(r#","nextToken":"{n}""#);
            script.push(page(&[event(&format!("n{n}"), T + 1_000 * n)], &more));
        }
        script.push(page(&[event("rest", T + 100_000)], ""));
        let (endpoint, requests) = crate::test_server::start(script).await;
        let sink = Arc::new(CaptureSink::default());
        let cfg = CloudWatchLogsSourceConfig {
            enabled: true,
            log_group_name: "g".to_owned(),
            endpoint,
            start_from_head: true,
            ..Default::default()
        };
        let client = build_http_client(&cfg.tls, false).unwrap();
        let to = Arc::clone(&sink) as Arc<dyn SourceSink>;
        let mut poller = CloudWatchLogsPoller::new(client, cfg, to, Arc::default());
        let (_stop, stopped) = watch::channel(false);
        for _ in 0..4 {
            poller.poll_once(&stopped).await;
        }
        let logs = collect_log_records_and_attrs(&sink.logs.lock().unwrap());
        let texts: Vec<&str> = logs.iter().map(|(_, _, text, _)| text.as_str()).collect();
        assert_eq!(texts[..3], ["a", "late", "n0"]);
        assert_eq!(texts.len(), 2 + CW_MAX_PAGES_PER_POLL + 1);
        assert_eq!(texts.last(), Some(&"rest"));
        let starts: BTreeSet<u64> = requests
            .lock()
            .unwrap()
            .iter()
            .map(|(_, body)| {
                let body: serde_json::Value = serde_json::from_str(body).unwrap();
                body["startTime"].as_u64().unwrap_or(0)
            })
            .collect();
        // After many pages it goes on with the newest, because the rest is newer.
        let newest = T + 1_000 * (CW_MAX_PAGES_PER_POLL as u64 - 1);
        assert_eq!(starts, BTreeSet::from([0, T + 1 - CW_LATE_MS, newest]));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_new_socket_stays_when_the_old_one_goes() {
        let path = unique_temp_path("swap", "sock")
            .to_string_lossy()
            .into_owned();
        for mode in ["stream", "dgram"] {
            let open = |stop: watch::Receiver<bool>| {
                let cfg = UnixSocketSourceConfig {
                    enabled: true,
                    path: path.clone(),
                    mode: mode.to_owned(),
                    unlink_existing: true,
                    ..Default::default()
                };
                let sink = Arc::new(CaptureSink::default());
                spawn_unix_socket_source(&cfg, sink, Arc::default(), stop).unwrap()
            };
            let (stop_old, stopped) = watch::channel(false);
            let old = open(stopped);
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (stop_new, stopped) = watch::channel(false);
            let new = open(stopped);
            stop_old.send(true).unwrap();
            old.join().await;
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{mode}");
            tokio::time::sleep(Duration::from_millis(50)).await;
            stop_new.send(true).unwrap();
            new.join().await;
            assert!(std::fs::symlink_metadata(&path).is_err(), "{mode}");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_cloudwatch_logs_sigv4_pagination_checkpoint_dedup_and_error_metrics() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<CapturedCwRequest>::new()));
        let mode = Arc::new(Mutex::new(String::from("normal")));
        let cap_c = Arc::clone(&captured);
        let mode_c = Arc::clone(&mode);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let cap_i = Arc::clone(&cap_c);
                let mode_i = Arc::clone(&mode_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let cap_r = Arc::clone(&cap_i);
                        let mode_r = Arc::clone(&mode_i);
                        async move {
                            let mut headers = BTreeMap::new();
                            for (k, v) in req.headers() {
                                if let Ok(s) = v.to_str() {
                                    headers.insert(k.as_str().to_owned(), s.to_owned());
                                }
                            }
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
                            cap_r.lock().unwrap().push(CapturedCwRequest {
                                headers,
                                body: body_str.clone(),
                            });

                            let cur_mode = mode_r.lock().unwrap().clone();
                            if cur_mode == "http_500" {
                                let mut r = Response::new(Full::new(Bytes::from_static(b"err")));
                                *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                                return Ok::<_, Infallible>(r);
                            }
                            if cur_mode == "bad_json" {
                                return Ok(Response::new(Full::new(Bytes::from_static(
                                    b"{broken",
                                ))));
                            }

                            // Parse startTime and nextToken from request body
                            let mut start_time = 0u64;
                            let mut next_tok = String::new();
                            let _ = mini_json::for_each_object_field(&body_bytes, |k, v| match k {
                                "startTime" => {
                                    start_time =
                                        mini_json::value_as_string(v).parse::<u64>().unwrap_or(0);
                                }
                                "nextToken" => next_tok = mini_json::value_as_string(v),
                                _ => {}
                            });

                            let resp_json = if next_tok == "p2" {
                                // Page 2 includes a duplicate same-ms eventId (ev-2) AND a new same-ms event (ev-3)
                                r#"{"events":[
                                    {"logStreamName":"stream-a","timestamp":1700000001000,"message":"dup-same-ms","eventId":"ev-2"},
                                    {"logStreamName":"stream-b","timestamp":1700000001000,"message":"third-same-ms","eventId":"ev-3"},
                                    {"logStreamName":"stream-b","timestamp":1700000002500,"message":"fourth-event","eventId":"ev-4"}
                                ]}"#
                            } else if start_time == 0 {
                                // Page 1 of initial poll
                                r#"{"events":[
                                    {"logStreamName":"stream-a","timestamp":1700000000500,"message":"first-event","eventId":"ev-1"},
                                    {"logStreamName":"stream-a","timestamp":1700000001000,"message":"second-event","eventId":"ev-2"}
                                ],"nextToken":"p2"}"#
                            } else if (1_700_000_002_501..1_700_000_005_000).contains(&start_time) {
                                // Resumed from checkpoint: only emit post-checkpoint event
                                r#"{"events":[
                                    {"logStreamName":"stream-c","timestamp":1700000005000,"message":"resumed-event","eventId":"ev-5"}
                                ]}"#
                            } else {
                                r#"{"events":[]}"#
                            };

                            Ok(Response::new(Full::new(Bytes::from(resp_json.as_bytes()))))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let ckpt_path = unique_temp_path("cw-live", "json");
        let ckpt_str = ckpt_path.to_string_lossy().into_owned();

        // Disabled handle is a no-op
        let (_dtx, drx) = watch::channel(false);
        let disabled = spawn_cloudwatch_logs_source(
            &CloudWatchLogsSourceConfig::default(),
            Arc::new(CaptureSink::default()),
            Arc::new(CloudLogsSourceMetrics::default()),
            drx,
        )
        .unwrap();
        disabled.join().await;

        // Run 1: SigV4 + STS session token + multi-page nextToken + same-ms dedup + atomic checkpoint!
        let sink1 = Arc::new(CaptureSink::default());
        let metrics1 = Arc::new(CloudLogsSourceMetrics::default());
        let (tx1, rx1) = watch::channel(false);
        let cfg1 = CloudWatchLogsSourceConfig {
            enabled: true,
            log_group_name: "/prod/payments".to_owned(),
            log_stream_prefix: "stream-".to_owned(),
            filter_pattern: "event".to_owned(),
            region: "us-west-2".to_owned(),
            endpoint: format!("http://{addr}/"),
            poll_interval_ms: 50,
            max_events_per_poll: 100,
            checkpoint_path: ckpt_str.clone(),
            default_service: "cw-payments".to_owned(),
            start_from_head: true,
            access_key_id: "AKIACWTEST".to_owned(),
            secret_access_key: "SECRETCWKEY".to_owned(),
            session_token: "STS-CW-TOKEN".to_owned(),
            ..Default::default()
        };
        let handle1 = spawn_cloudwatch_logs_source(
            &cfg1,
            Arc::clone(&sink1) as Arc<dyn SourceSink>,
            Arc::clone(&metrics1),
            rx1,
        )
        .unwrap();

        for _ in 0..40 {
            if metrics1.cloudwatch_events.load(Ordering::Relaxed) >= 4
                && load_cw_checkpoint(&ckpt_str) == Some(1_700_000_002_501)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = tx1.send(true);
        handle1.join().await;

        assert_eq!(metrics1.cloudwatch_events.load(Ordering::Relaxed), 4);
        assert!(metrics1.cloudwatch_polls.load(Ordering::Relaxed) >= 2);
        assert_eq!(metrics1.cloudwatch_errors.load(Ordering::Relaxed), 0);
        assert_eq!(load_cw_checkpoint(&ckpt_str), Some(1_700_000_002_501));

        // Verify emitted OTLP records + attributes + same-ms eventId dedup (ev-2 emitted only once!)
        let emitted1 = collect_log_records_and_attrs(&sink1.logs.lock().unwrap());
        assert_eq!(emitted1.len(), 4);
        let bodies1: Vec<&str> = emitted1.iter().map(|(_, _, b, _)| b.as_str()).collect();
        assert_eq!(
            bodies1,
            vec![
                "first-event",
                "second-event",
                "third-same-ms",
                "fourth-event"
            ]
        );
        assert!(emitted1.iter().all(|(svc, _, _, _)| svc == "cw-payments"));
        assert!(
            emitted1[0]
                .3
                .contains(&("aws.log_group".to_owned(), "/prod/payments".to_owned()))
        );
        assert!(
            emitted1[0]
                .3
                .contains(&("aws.log_stream".to_owned(), "stream-a".to_owned()))
        );
        assert!(
            emitted1[0]
                .3
                .contains(&("aws.event_id".to_owned(), "ev-1".to_owned()))
        );

        // Cryptographically re-verify SigV4 signature (`logs` service + STS session token) on request 0
        {
            let reqs = captured.lock().unwrap();
            assert!(reqs.len() >= 2);
            let r0 = &reqs[0];
            assert_eq!(r0.headers["content-type"], CW_CONTENT_TYPE);
            assert_eq!(r0.headers["x-amz-target"], CW_FILTER_TARGET);
            assert_eq!(r0.headers["x-amz-security-token"], "STS-CW-TOKEN");
            let expected_auth = sign_aws_json_rpc(
                &addr.to_string(),
                "/",
                "us-west-2",
                "logs",
                &r0.headers["x-amz-date"],
                CW_FILTER_TARGET,
                CW_CONTENT_TYPE,
                r0.body.as_bytes(),
                "AKIACWTEST",
                "SECRETCWKEY",
                Some("STS-CW-TOKEN"),
            );
            assert_eq!(r0.headers["authorization"], expected_auth);
            assert!(r0.headers["authorization"].contains("/us-west-2/logs/aws4_request"));
        }

        // Run 2: Resume from checkpoint WITHOUT credentials (unsigned custom endpoint) -> no duplicates!
        let sink2 = Arc::new(CaptureSink::default());
        let metrics2 = Arc::new(CloudLogsSourceMetrics::default());
        let (tx2, rx2) = watch::channel(false);
        let cfg2 = CloudWatchLogsSourceConfig {
            enabled: true,
            log_group_name: "/prod/payments".to_owned(),
            region: "us-west-2".to_owned(),
            endpoint: format!("http://{addr}/"),
            poll_interval_ms: 50,
            checkpoint_path: ckpt_str.clone(),
            start_from_head: true,
            ..Default::default()
        };
        let handle2 = spawn_cloudwatch_logs_source(
            &cfg2,
            Arc::clone(&sink2) as Arc<dyn SourceSink>,
            Arc::clone(&metrics2),
            rx2,
        )
        .unwrap();

        for _ in 0..40 {
            if metrics2.cloudwatch_events.load(Ordering::Relaxed) >= 1
                && load_cw_checkpoint(&ckpt_str) == Some(1_700_000_005_001)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let _ = tx2.send(true);
        handle2.join().await;

        assert_eq!(metrics2.cloudwatch_events.load(Ordering::Relaxed), 1);
        let emitted2 = collect_log_records_and_attrs(&sink2.logs.lock().unwrap());
        assert_eq!(emitted2[0].2, "resumed-event");
        assert_eq!(load_cw_checkpoint(&ckpt_str), Some(1_700_000_005_001));

        // Run 3: Backpressure drop metrics + HTTP 500 & malformed JSON error metrics
        let sink3 = Arc::new(CaptureSink::default());
        sink3.reject.store(true, Ordering::Relaxed);
        let metrics3 = Arc::new(CloudLogsSourceMetrics::default());
        let (tx3, rx3) = watch::channel(false);
        let cfg3 = CloudWatchLogsSourceConfig {
            enabled: true,
            log_group_name: "/prod/payments".to_owned(),
            endpoint: format!("http://{addr}/"),
            poll_interval_ms: 50,
            start_from_head: true,
            ..Default::default()
        };
        let handle3 = spawn_cloudwatch_logs_source(
            &cfg3,
            Arc::clone(&sink3) as Arc<dyn SourceSink>,
            Arc::clone(&metrics3),
            rx3,
        )
        .unwrap();
        for _ in 0..30 {
            if metrics3.backpressure_drops.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(metrics3.backpressure_drops.load(Ordering::Relaxed) >= 2);
        assert_eq!(metrics3.cloudwatch_events.load(Ordering::Relaxed), 0);

        // Trigger HTTP 500 error metric
        *mode.lock().unwrap() = "http_500".to_owned();
        for _ in 0..30 {
            if metrics3.cloudwatch_errors.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let errs_after_500 = metrics3.cloudwatch_errors.load(Ordering::Relaxed);
        assert!(errs_after_500 >= 1);

        // Trigger malformed JSON error metric
        *mode.lock().unwrap() = "bad_json".to_owned();
        for _ in 0..30 {
            if metrics3.cloudwatch_errors.load(Ordering::Relaxed) > errs_after_500 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(metrics3.cloudwatch_errors.load(Ordering::Relaxed) > errs_after_500);

        let _ = tx3.send(true);
        handle3.join().await;
        let _ = std::fs::remove_file(&ckpt_path);
        srv.abort();
    }

    #[test]
    fn unix_socket_config_validation_and_payload_decoding_work() {
        let def = UnixSocketSourceConfig::default();
        assert_eq!(def.mode, "stream");
        assert_eq!(def.default_service, "unix-socket");
        assert_eq!(def.max_line_bytes, 262_144);
        assert!(def.unlink_existing);
        assert!(def.validate().is_ok());

        assert!(
            UnixSocketSourceConfig {
                enabled: true,
                path: String::new(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            UnixSocketSourceConfig {
                enabled: true,
                path: "/tmp/h.sock".to_owned(),
                mode: "seqpacket".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            UnixSocketSourceConfig {
                enabled: true,
                path: "/tmp/h.sock".to_owned(),
                mode: "dgram".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_ok()
        );

        let read = |raw: &str, service: &str| {
            let (otlp, _) = encode_unix_log(raw.as_bytes(), "/s", "stream", service).unwrap();
            let log = extract_otlp_logs(&otlp).remove(0);
            let fields = String::from_utf8_lossy(&otlp).into_owned();
            assert!(fields.contains("unix.socket.mode"));
            let time = log.timestamp_ns / 1_000_000_000;
            let text = [log.service_name, log.severity_text, log.body].join("|");
            (text, log.severity_number, time, fields)
        };
        let (text, severity, time, fields) = read(
            r#"{"service":"auth-api","level":"error","message":"jwt expired","trace_id":"abc","user":{"id":42},"time":"2026-12-25T10:15:30Z"}"#,
            "unix-socket",
        );
        assert_eq!(text.to_lowercase(), "auth-api|error|jwt expired");
        assert_eq!((severity, time), (17, 1_798_193_730));
        assert!(
            fields.contains("abc") && fields.contains("user.id"),
            "{fields}"
        );
        let now = unix_now_ns() / 1_000_000_000;
        let (text, severity, time, _) = read(" plain text log line\n", "fallback-svc");
        assert_eq!(text, "fallback-svc|INFO|plain text log line");
        assert_eq!(severity, 9);
        assert!(time >= now);
        let whole = r#"{"service":"orders","code":500,"extra":null}"#;
        assert_eq!(read(whole, "").0, format!("orders|INFO|{whole}"));
        let (text, ..) = read(r#"{"service":null,"message":"ok"}"#, "");
        assert_eq!(text, "unix-socket|INFO|ok");
        assert_eq!(read("{not json}", "").0, "unix-socket|INFO|{not json}");
        assert!(encode_unix_log(b" \n", "/s", "dgram", "").is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_unix_socket_stream_and_dgram_ingestion_unlink_and_clean_shutdown() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{UnixDatagram, UnixStream};

        // Disabled handle is a no-op
        let (_dtx, drx) = watch::channel(false);
        let disabled = spawn_unix_socket_source(
            &UnixSocketSourceConfig::default(),
            Arc::new(CaptureSink::default()),
            Arc::new(CloudLogsSourceMetrics::default()),
            drx,
        )
        .unwrap();
        assert!(disabled.path.is_none());
        disabled.join().await;

        // Invalid config returns InvalidInput
        let (_itx, irx) = watch::channel(false);
        assert_eq!(
            spawn_unix_socket_source(
                &UnixSocketSourceConfig {
                    enabled: true,
                    path: "/tmp/bad.sock".to_owned(),
                    mode: "bogus".to_owned(),
                    ..Default::default()
                },
                Arc::new(CaptureSink::default()),
                Arc::new(CloudLogsSourceMetrics::default()),
                irx,
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidInput
        );

        // 1. SOCK_STREAM test: pre-existing stale file unlinked + multi-line + JSON unwrap + clean file removal
        let stream_path = unique_temp_path("us", "sock");
        let stream_str = stream_path.to_string_lossy().into_owned();
        std::fs::write(&stream_path, b"stale").unwrap();
        assert!(stream_path.exists());

        let sink_stream = Arc::new(CaptureSink::default());
        let metrics_stream = Arc::new(CloudLogsSourceMetrics::default());
        let (tx_s, rx_s) = watch::channel(false);
        let stream_handle = spawn_unix_socket_source(
            &UnixSocketSourceConfig {
                enabled: true,
                path: stream_str.clone(),
                mode: "stream".to_owned(),
                default_service: "local-daemon".to_owned(),
                max_line_bytes: 1_024,
                unlink_existing: true,
            },
            Arc::clone(&sink_stream) as Arc<dyn SourceSink>,
            Arc::clone(&metrics_stream),
            rx_s,
        )
        .unwrap();
        assert_eq!(stream_handle.path.as_deref(), Some(stream_str.as_str()));

        let mut client = UnixStream::connect(&stream_path).await.unwrap();
        client
            .write_all(
                b"raw line one\n{\"service\":\"checkout\",\"severity\":\"warn\",\"message\":\"slow db\"}\r\n\ntrailing-without-nl",
            )
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        drop(client);

        for _ in 0..40 {
            if metrics_stream.unix_socket_events.load(Ordering::Relaxed) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(metrics_stream.unix_socket_events.load(Ordering::Relaxed), 3);

        let stream_recs = collect_log_records_and_attrs(&sink_stream.logs.lock().unwrap());
        assert_eq!(stream_recs.len(), 3);
        assert_eq!(stream_recs[0].0, "local-daemon");
        assert_eq!(stream_recs[0].2, "raw line one");
        assert!(
            stream_recs[0]
                .3
                .contains(&("unix.socket.path".to_owned(), stream_str.clone()))
        );
        assert!(
            stream_recs[0]
                .3
                .contains(&("unix.socket.mode".to_owned(), "stream".to_owned()))
        );
        assert_eq!(stream_recs[1].0, "checkout");
        assert_eq!(stream_recs[1].2, "slow db");
        assert_eq!(stream_recs[2].2, "trailing-without-nl");

        // Keep an idle peer open across shutdown to verify graceful connection drain
        let _idle_peer = UnixStream::connect(&stream_path).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = tx_s.send(true);
        stream_handle.join().await;
        assert!(
            !stream_path.exists(),
            "stream socket file must be removed cleanly on shutdown"
        );

        // Verify empty default_service falls back cleanly and bounded line reader truncates oversized lines
        let mut cursor =
            tokio::io::BufReader::new(std::io::Cursor::new(b"abcdefghij\n".as_slice()));
        let mut bounded = Vec::new();
        let n_read = read_bounded_line(&mut cursor, &mut bounded, 4)
            .await
            .unwrap();
        assert_eq!(n_read, 11);
        assert_eq!(bounded, b"abcd");
        assert_eq!(
            UnixSocketSourceConfig {
                default_service: String::new(),
                ..Default::default()
            }
            .effective_service(),
            "unix-socket"
        );

        // 2. SOCK_DGRAM test: datagram ingestion + backpressure drop + clean file removal
        let dgram_path = unique_temp_path("ud", "sock");
        let dgram_str = dgram_path.to_string_lossy().into_owned();
        let sink_dgram = Arc::new(CaptureSink::default());
        let metrics_dgram = Arc::new(CloudLogsSourceMetrics::default());
        let (tx_d, rx_d) = watch::channel(false);
        let dgram_handle = spawn_unix_socket_source(
            &UnixSocketSourceConfig {
                enabled: true,
                path: dgram_str.clone(),
                mode: "dgram".to_owned(),
                default_service: "dgram-agent".to_owned(),
                max_line_bytes: 0,
                unlink_existing: true,
            },
            Arc::clone(&sink_dgram) as Arc<dyn SourceSink>,
            Arc::clone(&metrics_dgram),
            rx_d,
        )
        .unwrap();

        let sender = UnixDatagram::unbound().unwrap();
        sender
            .send_to(
                b"{\"service\":\"edge-gw\",\"message\":\"udp-like dgram\"}\r\n",
                &dgram_path,
            )
            .await
            .unwrap();
        sender.send_to(b"plain dgram\n", &dgram_path).await.unwrap();

        for _ in 0..40 {
            if metrics_dgram.unix_socket_events.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(metrics_dgram.unix_socket_events.load(Ordering::Relaxed), 2);
        let dgram_recs = collect_log_records_and_attrs(&sink_dgram.logs.lock().unwrap());
        assert_eq!(dgram_recs.len(), 2);
        assert_eq!(dgram_recs[0].0, "edge-gw");
        assert_eq!(dgram_recs[0].2, "udp-like dgram");
        assert!(
            dgram_recs[0]
                .3
                .contains(&("unix.socket.path".to_owned(), dgram_str.clone()))
        );
        assert!(
            dgram_recs[0]
                .3
                .contains(&("unix.socket.mode".to_owned(), "dgram".to_owned()))
        );
        assert_eq!(dgram_recs[1].0, "dgram-agent");
        assert_eq!(dgram_recs[1].2, "plain dgram");

        // Verify backpressure drop path
        sink_dgram.reject.store(true, Ordering::Relaxed);
        sender.send_to(b"dropped dgram", &dgram_path).await.unwrap();
        for _ in 0..40 {
            if metrics_dgram.backpressure_drops.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(metrics_dgram.backpressure_drops.load(Ordering::Relaxed), 1);

        // Verify extract_otlp_logs sanity on captured batch
        let extracted = extract_otlp_logs(&sink_dgram.logs.lock().unwrap()[0]);
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].service_name, "edge-gw");

        let _ = tx_d.send(true);
        dgram_handle.join().await;
        assert!(
            !dgram_path.exists(),
            "dgram socket file must be removed cleanly on shutdown"
        );
    }
}
