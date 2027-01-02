//! HTTP handlers the standalone console and the leader share: live capture,
//! saved queries, connection tests and pack previews.

use crate::config::HallowConfig;
use crate::control::live::{CaptureFilter, LiveCaptureHub, Seen};
use crate::control::secrets::save_private;
use crate::control::{ControlBody, json_error, parse_query_params, ui_assets};
use crate::destinations::{push_json_str, tryout};
use crate::sources::collectors::{dry_run_collector, parse_collector_dry_run_request};
use crate::sources::{mini_json, unix_now_ns};
use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderValue, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use http::{Response, StatusCode};
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;

pub(crate) const MAX_SAVED_QUERIES: usize = 200;

/// Persisted cold-lake Pipe Query preset managed via `/api/v1/search/saved`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedLakeQuery {
    pub id: String,
    pub name: String,
    pub query: String,
    pub source: String,
    pub signal: String,
    pub distributed: bool,
    pub created_at_ms: u64,
}

impl SavedLakeQuery {
    fn write_json(&self, out: &mut String) {
        out.push_str("{\"id\":");
        push_json_str(out, &self.id);
        out.push_str(",\"name\":");
        push_json_str(out, &self.name);
        out.push_str(",\"query\":");
        push_json_str(out, &self.query);
        out.push_str(",\"source\":");
        push_json_str(out, &self.source);
        out.push_str(",\"signal\":");
        push_json_str(out, &self.signal);
        let _ = write!(
            out,
            ",\"distributed\":{},\"created_at_ms\":{}}}",
            self.distributed, self.created_at_ms
        );
    }
}

/// Thread-safe, bounded store for saved cold-lake search queries with optional atomic JSON persistence.
#[derive(Debug)]
pub struct SavedQueryStore {
    persist_path: Option<PathBuf>,
    items: RwLock<Vec<SavedLakeQuery>>,
}

impl Default for SavedQueryStore {
    fn default() -> Self {
        Self {
            persist_path: None,
            items: RwLock::new(Vec::new()),
        }
    }
}

impl SavedQueryStore {
    /// Open a saved query store, reloading any persisted queries from `persist_path` when present.
    ///
    /// # Errors
    /// Returns an error if an existing saved queries file cannot be read.
    pub fn open(persist_path: Option<PathBuf>) -> Result<Self, String> {
        let mut loaded = Vec::new();
        if let Some(ref path) = persist_path
            && path.exists()
        {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed reading saved queries '{}': {e}", path.display()))?;
            loaded = Self::parse(&raw);
        }
        Ok(Self {
            persist_path,
            items: RwLock::new(loaded),
        })
    }

    fn parse(raw: &str) -> Vec<SavedLakeQuery> {
        let mut loaded = Vec::new();
        let _ = mini_json::for_each_object_field(raw.as_bytes(), |k, v| {
            if k == "queries" {
                let _ = mini_json::for_each_array_item(v, |item| {
                    if loaded.len() >= MAX_SAVED_QUERIES {
                        return;
                    }
                    let mut q = SavedLakeQuery {
                        id: String::new(),
                        name: String::new(),
                        query: String::new(),
                        source: String::new(),
                        signal: "logs".to_owned(),
                        distributed: false,
                        created_at_ms: 0,
                    };
                    let _ = mini_json::for_each_object_field(item, |fk, fv| match fk {
                        "id" => q.id = mini_json::value_as_string(fv),
                        "name" => q.name = mini_json::value_as_string(fv),
                        "query" => q.query = mini_json::value_as_string(fv),
                        "source" => q.source = mini_json::value_as_string(fv),
                        "signal" => q.signal = mini_json::value_as_string(fv),
                        "distributed" => q.distributed = fv == b"true",
                        "created_at_ms" => q.created_at_ms = parse_u64_slice(fv),
                        _ => {}
                    });
                    if !q.id.is_empty() && !q.name.is_empty() {
                        loaded.push(q);
                    }
                });
            }
        });
        loaded
    }

    /// Take the searches of another leader, in the form of [`Self::list_json`].
    ///
    /// # Errors
    /// Returns a message if `raw` is damaged or cannot be saved here.
    #[cfg(feature = "enterprise")]
    pub(crate) fn replace(&self, raw: &str) -> Result<(), String> {
        serde_json::from_str::<serde::de::IgnoredAny>(raw).map_err(|e| e.to_string())?;
        let items = Self::parse(raw);
        let mut now = self
            .items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.persist_locked(&items)?;
        *now = items;
        Ok(())
    }

    fn format_list_json(items: &[SavedLakeQuery]) -> String {
        let mut out = String::with_capacity(64 + items.len() * 192);
        out.push_str("{\"queries\":[");
        for (i, q) in items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            q.write_json(&mut out);
        }
        out.push_str("]}");
        out
    }

    fn persist_locked(&self, items: &[SavedLakeQuery]) -> Result<(), String> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        save_private(path, Self::format_list_json(items).as_bytes())
    }

    /// Render all saved queries as `{"queries":[...]}`.
    pub fn list_json(&self) -> String {
        let guard = self
            .items
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::format_list_json(&guard)
    }

    /// Where the saved query with this `id` reads.
    pub fn source_of(&self, id: &str) -> Option<String> {
        let items = self
            .items
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        items.iter().find(|q| q.id == id).map(|q| q.source.clone())
    }

    /// Create or update a saved lake query from a JSON request body.
    ///
    /// # Errors
    /// Returns a validation or persistence error string.
    pub fn upsert_from_json(&self, raw_json: &str) -> Result<(SavedLakeQuery, String), String> {
        let trimmed = raw_json.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return Err("saved query payload must be a JSON object".to_owned());
        }
        let mut id = String::new();
        let mut name = String::new();
        let mut query = String::new();
        let mut source = String::new();
        let mut signal = String::from("logs");
        let mut distributed = false;
        let ok = mini_json::for_each_object_field(trimmed.as_bytes(), |k, v| match k {
            "id" => mini_json::value_as_string(v).trim().clone_into(&mut id),
            "name" => mini_json::value_as_string(v).trim().clone_into(&mut name),
            "query" => query = mini_json::value_as_string(v),
            "source" => mini_json::value_as_string(v).trim().clone_into(&mut source),
            "signal" => {
                let s = mini_json::value_as_string(v).trim().to_ascii_lowercase();
                if !s.is_empty() {
                    signal = s;
                }
            }
            "distributed" => distributed = v == b"true",
            _ => {}
        });
        if !ok {
            return Err("invalid JSON in saved query payload".to_owned());
        }
        if name.is_empty() || name.len() > 120 {
            return Err("saved query 'name' must be 1..=120 characters".to_owned());
        }
        if !matches!(signal.as_str(), "logs" | "traces" | "metrics") {
            return Err(format!(
                "invalid signal '{signal}' (expected logs, traces, or metrics)"
            ));
        }
        if query.len() > 4096 || source.len() > 2048 {
            return Err("saved query or source exceeds maximum length".to_owned());
        }

        let now_ms = unix_now_ns() / 1_000_000;
        let clean_id = if id.is_empty() {
            let slug: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .take(40)
                .collect();
            format!("{slug}-{now_ms}")
        } else {
            id
        };

        let saved = SavedLakeQuery {
            id: clean_id,
            name,
            query,
            source,
            signal,
            distributed,
            created_at_ms: now_ms,
        };

        let mut guard = self
            .items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // (two archives can each have one with the same name)
        let is_same = |old: &SavedLakeQuery| {
            old.id == saved.id
                || old.source == saved.source && old.name.eq_ignore_ascii_case(&saved.name)
        };
        if let Some(slot) = guard.iter_mut().find(|old| is_same(old)) {
            *slot = saved.clone();
        } else {
            if guard.len() >= MAX_SAVED_QUERIES {
                return Err(format!("saved queries limit reached ({MAX_SAVED_QUERIES})"));
            }
            guard.insert(0, saved.clone());
        }
        self.persist_locked(&guard)?;

        let mut out = String::with_capacity(256 + guard.len() * 192);
        out.push_str("{\"saved\":");
        saved.write_json(&mut out);
        out.push_str(",\"queries\":[");
        for (i, q) in guard.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            q.write_json(&mut out);
        }
        out.push_str("]}");
        Ok((saved, out))
    }

    /// Delete a saved query by `id`, returning updated `{"queries":[...]}` JSON.
    ///
    /// # Errors
    /// Returns an error if `id` is empty, not found, or persistence fails.
    pub fn delete_by_id(&self, id: &str) -> Result<String, String> {
        let needle = id.trim();
        if needle.is_empty() {
            return Err("missing 'id' query parameter".to_owned());
        }
        let mut guard = self
            .items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|q| q.id != needle);
        if guard.len() == before {
            return Err(format!("saved query '{needle}' not found"));
        }
        self.persist_locked(&guard)?;
        Ok(Self::format_list_json(&guard))
    }
}

/// Extract and percent-decode a query parameter value from a URL query string.
pub fn extract_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_simple(v));
        }
    }
    None
}

pub(crate) fn percent_decode_simple(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    #[allow(clippy::cast_possible_truncation)]
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What somebody wants to see of the live logs.
#[derive(Debug)]
pub struct LiveQuery {
    pub filter: CaptureFilter,
    /// The most events a second.
    pub per_second: Option<u32>,
    /// How long to wait for new events, instead of answering with recent ones.
    pub wait: Option<Duration>,
}

impl LiveQuery {
    const MAX_WAIT: Duration = Duration::from_secs(10);

    /// # Errors
    /// The answer to a query that is not valid.
    pub fn parse(query: Option<&str>) -> Result<Self, Response<ControlBody>> {
        let q = parse_query_params(query);
        let text = |name: &str| q.get(name).map(String::as_str);
        let filter = CaptureFilter::parse(
            text("signal"),
            text("service"),
            text("min_severity")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            text("regex"),
            text("max_events")
                .and_then(|s| s.parse().ok())
                .unwrap_or(100),
        )
        .map_err(|msg| json_resp(StatusCode::BAD_REQUEST, json_error(&msg)))?;
        let wait = text("wait_ms").and_then(|s| s.parse().ok());
        Ok(Self {
            filter,
            per_second: text("per_second").and_then(|s| s.parse().ok()),
            wait: wait.map(|ms| Duration::from_millis(ms).min(Self::MAX_WAIT)),
        })
    }
}

/// Answer `GET /api/v1/capture`: recent events, or with `wait_ms` the next ones.
pub async fn handle_capture_snapshot(
    hub: &Arc<LiveCaptureHub>,
    query: Option<&str>,
) -> Response<ControlBody> {
    let query = match LiveQuery::parse(query) {
        Ok(query) => query,
        Err(resp) => return resp,
    };
    let events = match query.wait {
        Some(wait) => hub.collect(query.filter, wait).await,
        None => hub.recent(&query.filter),
    };
    json_resp(StatusCode::OK, hub.events_json(&events))
}

/// Live connectivity probe outcome returned by `POST /api/v1/connections/test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionProbeResult {
    pub reachable: bool,
    pub latency_ms: u64,
    pub protocol: String,
    pub status_code: u16,
    pub message: String,
    /// Whether a test log arrived, if one was sent.
    pub delivered: Option<bool>,
}

impl ConnectionProbeResult {
    /// Serialize probe result to compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"reachable\":{},\"latency_ms\":{},\"status_code\":{},\"protocol\":",
            self.reachable, self.latency_ms, self.status_code
        );
        push_json_str(&mut out, &self.protocol);
        out.push_str(",\"message\":");
        push_json_str(&mut out, &self.message);
        if let Some(delivered) = self.delivered {
            let _ = write!(out, ",\"delivered\":{delivered}");
        }
        out.push('}');
        out
    }
}

pub(crate) fn parse_probe_target(
    kind: &str,
    raw_endpoint: &str,
) -> Result<(&'static str, String, String), String> {
    let first = raw_endpoint
        .split(',')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if first.is_empty() {
        return Err("endpoint must not be empty".to_owned());
    }
    // (the path goes into a request as it is)
    if first.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err("endpoint must not have spaces or line breaks".to_owned());
    }
    let (scheme, rest) = if let Some(r) = first.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = first.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = first.strip_prefix("tcp://") {
        ("tcp", r)
    } else if let Some(r) = first.strip_prefix("udp://") {
        ("tcp", r)
    } else {
        ("tcp", first)
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp)
        .trim();
    if host_port.is_empty() {
        return Err("endpoint host must not be empty".to_owned());
    }

    let has_port = if host_port.starts_with('[') {
        host_port.contains("]:")
    } else {
        host_port.contains(':')
    };
    let addr = if has_port {
        host_port.to_owned()
    } else {
        let default_port = match (scheme, kind) {
            ("https", _) => 443,
            ("http", _) => 80,
            (_, "kafka") => 9092,
            (_, "syslog") => 514,
            (_, "splunk_s2s") => 9997,
            (_, "clickhouse") => 8123,
            _ => 80,
        };
        format!("{host_port}:{default_port}")
    };
    Ok((scheme, addr, path.to_owned()))
}

/// Probe live TCP (and HTTP status line for `http://`) reachability within a strict 2.5s timeout.
pub async fn probe_connection(kind: &str, endpoint: &str) -> ConnectionProbeResult {
    let started = std::time::Instant::now();
    let (scheme, addr, path) = match parse_probe_target(kind, endpoint) {
        Ok(t) => t,
        Err(msg) => {
            return ConnectionProbeResult {
                reachable: false,
                latency_ms: 0,
                protocol: "invalid".to_owned(),
                status_code: 0,
                message: msg,
                delivered: None,
            };
        }
    };

    let conn = tokio::time::timeout(
        Duration::from_millis(2500),
        tokio::net::TcpStream::connect(&addr),
    )
    .await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut stream = match conn {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return ConnectionProbeResult {
                reachable: false,
                latency_ms,
                protocol: scheme.to_owned(),
                status_code: 0,
                message: format!("TCP connect to {addr} failed: {err}"),
                delivered: None,
            };
        }
        Err(_) => {
            return ConnectionProbeResult {
                reachable: false,
                latency_ms,
                protocol: scheme.to_owned(),
                status_code: 0,
                message: format!("Connection to {addr} timed out after 2500 ms"),
                delivered: None,
            };
        }
    };

    if scheme == "http" {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let host_hdr = addr.clone();
        let req_bytes = format!(
            "HEAD {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Hallow-Probe/{}\r\nConnection: close\r\n\r\n",
            crate::VERSION
        );
        let mut status_code = 0u16;
        if stream.write_all(req_bytes.as_bytes()).await.is_ok() {
            let mut buf = [0u8; 256];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(1200), stream.read(&mut buf)).await
                && n > 0
                && let Ok(line) = std::str::from_utf8(&buf[..n])
            {
                status_code = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
            }
        }
        let total_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let message = if status_code > 0 {
            format!("HTTP {status_code} from {addr} ({total_ms} ms)")
        } else {
            format!("HTTP socket reachable on {addr} ({total_ms} ms)")
        };
        return ConnectionProbeResult {
            reachable: true,
            latency_ms: total_ms,
            protocol: "http".to_owned(),
            status_code,
            message,
            delivered: None,
        };
    }

    ConnectionProbeResult {
        reachable: true,
        latency_ms,
        protocol: if scheme == "https" {
            "https+tcp".to_owned()
        } else {
            "tcp".to_owned()
        },
        status_code: 0,
        message: format!("Socket reachable on {addr} ({latency_ms} ms)"),
        delivered: None,
    }
}

/// Parse `POST /api/v1/packs/preview` JSON body and run the Pack through `PreviewEngine`.
pub fn handle_pack_preview_body(body: &[u8]) -> Response<ControlBody> {
    let mut id = String::new();
    let mut cost_per_gb = 2.50f64;
    let mut daily_gb = 1000.0f64;
    let _ = mini_json::for_each_object_field(body, |k, v| match k {
        "id" => id = mini_json::value_as_string(v),
        "cost_per_gb_usd" => {
            if let Ok(s) = std::str::from_utf8(v)
                && let Ok(n) = s.trim().parse::<f64>()
                && n.is_finite()
                && n >= 0.0
            {
                cost_per_gb = n;
            }
        }
        "daily_gb" => {
            if let Ok(s) = std::str::from_utf8(v)
                && let Ok(n) = s.trim().parse::<f64>()
                && n.is_finite()
                && n >= 0.0
            {
                daily_gb = n;
            }
        }
        _ => {}
    });
    match crate::control::packs::preview_pack_json(id.trim(), cost_per_gb, daily_gb) {
        Ok(json) => json_resp(StatusCode::OK, json),
        Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
    }
}

/// Handle `POST /api/v1/collectors/test` body for both Leader and Standalone Worker.
pub async fn handle_collector_test_body(body: &[u8]) -> (Response<ControlBody>, String) {
    let (cfg, max_records) = match parse_collector_dry_run_request(body) {
        Ok(parsed) => parsed,
        Err(msg) => {
            return (
                json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
                format!("invalid collector dry-run request: {msg}"),
            );
        }
    };
    let report = dry_run_collector(&cfg, max_records).await;
    let summary = format!(
        "preset={} ok={} status={} records={}",
        report.preset, report.ok, report.status_code, report.records_found
    );
    (json_resp(StatusCode::OK, report.to_json()), summary)
}

/// What someone asks for with `POST /api/v1/connections/test`.
#[derive(Debug, Default)]
pub(crate) struct ConnectionTest {
    kind: String,
    endpoint: String,
    /// A destination as TOML, to send a test log to.
    pub settings: String,
    /// The name of a running destination, to send a test log to.
    pub name: String,
}

impl ConnectionTest {
    pub(crate) fn parse(body: &[u8]) -> Self {
        let mut asked = Self::default();
        let _ = mini_json::for_each_object_field(body, |k, v| {
            let field = match k {
                "kind" => &mut asked.kind,
                "endpoint" => &mut asked.endpoint,
                "settings" => &mut asked.settings,
                "name" => &mut asked.name,
                _ => return,
            };
            *field = mini_json::value_as_string(v);
        });
        asked
    }

    /// Whether a machine has to send a log, and not only look if there is an answer.
    fn sends_a_log(&self) -> bool {
        !self.settings.trim().is_empty() || !self.name.trim().is_empty()
    }

    async fn send_a_log(&self, running: &HallowConfig) -> ConnectionProbeResult {
        let started = std::time::Instant::now();
        let sent = match tryout::wanted(&self.settings, &self.name, &running.destinations) {
            Ok(dest) => tryout::try_out(&dest, &running.secrets).await,
            Err(e) => Err(e),
        };
        let took = started.elapsed().as_millis();
        ConnectionProbeResult {
            reachable: sent.is_ok(),
            latency_ms: u64::try_from(took).unwrap_or(u64::MAX),
            protocol: "log".to_owned(),
            status_code: 0,
            delivered: Some(sent.is_ok()),
            message: sent.map_or_else(
                |why| why,
                |what| format!("a test {what} arrived ({took} ms)"),
            ),
        }
    }
}

/// Handle `POST /api/v1/connections/test` on a machine and on the leader. Only a machine has
/// `running` destinations and can send a test log.
pub async fn handle_connection_test_body(
    body: &[u8],
    running: Option<&HallowConfig>,
) -> (Response<ControlBody>, String) {
    let asked = ConnectionTest::parse(body);
    if asked.sends_a_log() {
        let Some(running) = running else {
            let msg = "none of the machines of this group is running, so nothing was sent";
            return (
                json_resp(StatusCode::BAD_REQUEST, json_error(msg)),
                msg.to_owned(),
            );
        };
        let res = Box::pin(asked.send_a_log(running)).await;
        let summary = format!("delivered={} latency_ms={}", res.reachable, res.latency_ms);
        return (json_resp(StatusCode::OK, res.to_json()), summary);
    }
    let ConnectionTest { kind, endpoint, .. } = asked;
    if endpoint.trim().is_empty() {
        return (
            json_resp(StatusCode::BAD_REQUEST, json_error("endpoint is required")),
            "invalid empty endpoint".to_owned(),
        );
    }
    let res = probe_connection(kind.trim(), endpoint.trim()).await;
    let summary = format!(
        "kind={} reachable={} latency_ms={}",
        kind.trim(),
        res.reachable,
        res.latency_ms
    );
    (json_resp(StatusCode::OK, res.to_json()), summary)
}

/// Serve real `text/event-stream` SSE (`GET /api/v1/capture/stream`) tapping live traffic.
pub fn handle_capture_sse(hub: &Arc<LiveCaptureHub>, query: Option<&str>) -> Response<ControlBody> {
    let query = match LiveQuery::parse(query) {
        Ok(query) => query,
        Err(resp) => return resp,
    };
    let hub = Arc::clone(hub);
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let mut watch = hub.watch(query.filter, query.per_second);
        let mut frame = ": connected\n\n".to_owned();
        while tx.send(Bytes::from(frame)).await.is_ok() {
            let seen = tokio::select! {
                () = tx.closed() => break,
                seen = watch.next() => seen,
            };
            frame = match seen {
                Seen::Event(event) => {
                    let json = event.to_json();
                    format!("id: {}\nevent: telemetry\ndata: {json}\n\n", event.seq)
                }
                Seen::Rate { came_in, more } => {
                    format!("event: rate\ndata: {{\"came_in\":{came_in},\"more\":{more}}}\n\n")
                }
            };
        }
    });
    sse_resp(rx)
}

/// Build a JSON `Response<ControlBody>`.
pub fn json_resp(status: StatusCode, body: String) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::full(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

pub(crate) fn sse_resp(rx: mpsc::Receiver<Bytes>) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::stream(rx));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

/// Build a static asset response for the embedded `SolidJS` UI.
pub fn static_asset_resp(
    content_type: &'static str,
    bytes: &'static [u8],
    _immutable: bool,
) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::static_bytes(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(etag) =
        HeaderValue::from_str(&format!("\"hallow-{}-{}\"", crate::VERSION, bytes.len()))
    {
        resp.headers_mut().insert(http::header::ETAG, etag);
    }
    protect(resp.headers_mut());
    resp
}

/// Tell the browser to run only the console's own code and never to show it inside another site.
fn protect(headers: &mut http::HeaderMap) {
    static POLICY: LazyLock<Option<HeaderValue>> = LazyLock::new(|| {
        HeaderValue::from_str(&format!(
            "default-src 'self'; script-src 'self'{}; style-src 'self' 'unsafe-inline'; \
             img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; \
             frame-ancestors 'none'",
            ui_assets::inline_script_hashes()
        ))
        .ok()
    });
    if let Some(policy) = POLICY.as_ref() {
        headers.insert(CONTENT_SECURITY_POLICY, policy.clone());
    }
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
}
pub(crate) fn parse_u64_slice(raw: &[u8]) -> u64 {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}
