#![forbid(unsafe_code)]
//! Pure-safe enterprise ingestion protocols for Hallow (`M14` / `v0.13.0`, zero new crates):
//!
//! 1. **NATS / `JetStream`** (`NatsSourceConfig`, `spawn_nats_source`, `NatsPublisher`):
//!    native text-protocol client (`INFO`, `CONNECT`, `SUB`, `PING`/`PONG`, `MSG`, `HMSG`, `PUB`)
//!    with optional `TLS`/`mTLS`, auth token, and username/password credentials.
//! 2. **`InfluxDB` Line Protocol & `Graphite` Plaintext** (`MetricsLineSourceConfig`,
//!    `spawn_metrics_line_source`, `decode_influx_line_protocol`, `decode_graphite_plaintext`):
//!    HTTP `/write` & `/api/v2/write` plus `TCP` plaintext metrics into `OTLP` metrics batches.
//! 3. **`GELF` (`Graylog` Extended Log Format)** (`GelfSourceConfig`, `spawn_gelf_source`,
//!    `decode_gelf_payload`): `UDP` (single + bounded chunked `0x1e 0x0f` reassembly),
//!    `TCP` `\0`-delimited frames, and `HTTP` `POST /gelf`, with bounded gzip/zlib decoding.
//! 4. **`SNMP` Traps v1/v2c (`ASN.1` `BER`)** (`SnmpTrapSourceConfig`, `spawn_snmp_trap_source`,
//!    `decode_snmp_trap_ber`): pure-Rust `BER` decoder emitting structured `JSON` `OTLP` logs.
//! 5. **Windows Event Forwarding (`WEF` / `EVTX` `XML`)** (`decode_wef_xml_events`):
//!    pure-Rust `XML` scanner handling standalone `<Event>`, `<Events>`, and `WinRM` `SOAP`
//!    envelopes with entity-bomb rejection.

use crate::config::{ClientTlsConfig, LogLevel, ServerTlsConfig};
use crate::destinations::push_json_str;
use crate::obslog::RateLimitedLog;
use crate::sources::{
    OtlpLogBatchEncoder, OtlpMetricBatchEncoder, SourceMetrics, SourceSink, StreamStop,
    bind_source_tcp, bind_source_udp, decompress_http_body, mini_json, resolve_secret,
    send_logs_blocking_until_shutdown, send_metrics_blocking_until_shutdown,
};
use crate::tls::{ReloadableServerTls, build_client_config};
use bytes::Bytes;
use flate2::read::{MultiGzDecoder, ZlibDecoder};
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde::Deserialize;
use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::future::Future;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

const MAX_NATS_LINE_BYTES: usize = 64 * 1024;
const MAX_NATS_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const NATS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const NATS_INFO_TIMEOUT: Duration = Duration::from_secs(1);
/// After this time without a word from the server we ask if it is still there.
const NATS_SILENCE: Duration = Duration::from_mins(1);
/// The largest message a server takes, if it does not say so.
const NATS_MAX_PAYLOAD: usize = 1024 * 1024;
static NATS_LOG: RateLimitedLog = RateLimitedLog::new();
const DEFAULT_MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_GELF_BYTES: usize = 1_048_576;
const MAX_GRAPHITE_LINE_BYTES: usize = 64 * 1024;
const MAX_UDP_PACKET_BYTES: usize = 65_535;
const MAX_GELF_INFLIGHT: usize = 256;
const MAX_GELF_CHUNKS: usize = 128;
const GELF_CHUNK_TTL: Duration = Duration::from_secs(5);
const MAX_SNMP_VARBINDS: usize = 256;
const MAX_WEF_EVENTS: usize = 10_000;
const MAX_WEF_DATA_FIELDS: usize = 128;

// ============================================================================
// Shared HTTP/TLS Server Helper
// ============================================================================

fn spawn_proto_http_server<F>(
    listener: tokio::net::TcpListener,
    tls: ReloadableServerTls,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: F,
) -> JoinHandle<()>
where
    F: Fn(Request<Incoming>) -> Pin<Box<dyn Future<Output = Response<Full<Bytes>>> + Send>>
        + Send
        + Sync
        + 'static,
{
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let acceptor = tls.load();
                    let h = Arc::clone(&handler);
                    let mut conn_shutdown = shutdown_rx.clone();
                    conns.retain(|t| !t.is_finished());
                    conns.push(tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            let h = Arc::clone(&h);
                            async move { Ok::<_, Infallible>(h(req).await) }
                        });
                        if let Some(acc) = acceptor {
                            if let Ok(tls_s) = acc.accept(stream).await {
                                let builder = AutoServerBuilder::new(TokioExecutor::new());
                                let conn = builder.serve_connection(TokioIo::new(tls_s), svc);
                                drive_http_conn(conn, &mut conn_shutdown).await;
                            }
                        } else {
                            let builder = AutoServerBuilder::new(TokioExecutor::new());
                            let conn = builder.serve_connection(TokioIo::new(stream), svc);
                            drive_http_conn(conn, &mut conn_shutdown).await;
                        }
                    }));
                }
            }
        }
        for mut task in conns {
            if tokio::time::timeout(Duration::from_millis(500), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
    })
}

async fn drive_http_conn<C>(conn: C, shutdown_rx: &mut watch::Receiver<bool>)
where
    C: Future,
{
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = shutdown_rx.changed() => {}
    }
}

fn plain_resp(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, HeaderValue::from_static("text/plain"))
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

async fn read_body_bounded(body: Incoming, max_bytes: usize) -> Result<Vec<u8>, StatusCode> {
    let mut collected = body;
    let mut out = Vec::new();
    while let Some(frame_res) = collected.frame().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(out)
}

fn parse_socket_addr(raw: &str, field: &str) -> std::io::Result<SocketAddr> {
    raw.trim().parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid {field}: {e}"),
        )
    })
}

// ============================================================================
// 1. NATS / JetStream Source & Publisher Helper
// ============================================================================

/// Declarative `[sources.nats]` configuration for native `NATS` / `JetStream` ingestion.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NatsSourceConfig {
    pub enabled: bool,
    pub addr: String,
    pub subjects: Vec<String>,
    pub queue_group: String,
    pub auth_token: String,
    pub auth_token_env: String,
    pub username: String,
    pub password: String,
    pub password_env: String,
    pub default_service: String,
    pub tls: ClientTlsConfig,
    /// Enable outbound `TLS` / `mTLS` using `tls` (`ClientTlsConfig` carries cert/CA paths).
    pub tls_enabled: bool,
}

impl Default for NatsSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            addr: "127.0.0.1:4222".to_owned(),
            subjects: Vec::new(),
            queue_group: String::new(),
            auth_token: String::new(),
            auth_token_env: String::new(),
            username: String::new(),
            password: String::new(),
            password_env: String::new(),
            default_service: "nats".to_owned(),
            tls: ClientTlsConfig::default(),
            tls_enabled: false,
        }
    }
}

/// Handle to the running `NATS` subscriber background task.
#[derive(Debug)]
pub struct NatsSourceHandle {
    pub task: Option<JoinHandle<()>>,
}

impl NatsSourceHandle {
    /// Wait for the `NATS` subscriber task to exit after shutdown is signaled.
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

trait NatsIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> NatsIo for T {}

struct NatsConn {
    stream: Box<dyn NatsIo>,
    buf: Vec<u8>,
    pos: usize,
}

impl NatsConn {
    fn new(stream: Box<dyn NatsIo>) -> Self {
        Self {
            stream,
            buf: Vec::with_capacity(8 * 1024),
            pos: 0,
        }
    }

    async fn read_more(&mut self) -> std::io::Result<usize> {
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 4096];
        let n = self.stream.read(&mut tmp).await?;
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    async fn read_line(&mut self, max_len: usize) -> std::io::Result<Option<String>> {
        loop {
            if let Some(rel) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + rel;
                let line_bytes = &self.buf[self.pos..end];
                let trimmed = line_bytes.strip_suffix(b"\r").unwrap_or(line_bytes);
                let line = String::from_utf8(trimmed.to_vec()).map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid utf-8 nats line")
                })?;
                self.pos = end + 1;
                return Ok(Some(line));
            }
            if self.buf.len().saturating_sub(self.pos) > max_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "nats control line exceeds max length",
                ));
            }
            if self.read_more().await? == 0 {
                return Ok(None);
            }
        }
    }

    async fn read_payload_crlf(&mut self, len: usize) -> std::io::Result<Vec<u8>> {
        let need = len.checked_add(2).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "nats payload overflow")
        })?;
        while self.buf.len().saturating_sub(self.pos) < need {
            if self.read_more().await? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated nats payload",
                ));
            }
        }
        let start = self.pos;
        let end = start + len;
        if self.buf[end..end + 2] != *b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing CRLF after nats payload",
            ));
        }
        let payload = self.buf[start..end].to_vec();
        self.pos = end + 2;
        Ok(payload)
    }

    async fn write_all_flush(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.stream.write_all(data).await?;
        self.stream.flush().await
    }
}

pub(crate) fn validate_nats_token(tok: &str, label: &str) -> Result<(), String> {
    if tok.is_empty() || tok.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return Err(format!("invalid NATS {label}"));
    }
    Ok(())
}

async fn connect_nats(
    addr: &str,
    tls: &ClientTlsConfig,
    tls_enabled: bool,
) -> Result<NatsConn, String> {
    let mut tcp = tokio::time::timeout(NATS_CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| format!("NATS connect timed out for '{addr}'"))?
        .map_err(|e| format!("NATS TCP connect failed for '{addr}': {e}"))?;
    let _ = tcp.set_nodelay(true);
    if !tls_enabled {
        return Ok(NatsConn::new(Box::new(tcp)));
    }
    // A server says INFO first and starts TLS after it, unless it is set to start with TLS.
    let mut info = Vec::new();
    let _ = tokio::time::timeout(NATS_INFO_TIMEOUT, async {
        while !info.ends_with(b"\n") && info.len() < MAX_NATS_LINE_BYTES {
            if !matches!(tcp.read_buf(&mut info).await, Ok(1..)) {
                break;
            }
        }
    })
    .await;
    let cfg = build_client_config(tls).map_err(|e| e.to_string())?;
    let sni =
        crate::tls::server_name(addr).map_err(|e| format!("invalid NATS TLS server name: {e}"))?;
    let tls_stream = tokio::time::timeout(
        NATS_CONNECT_TIMEOUT,
        TlsConnector::from(Arc::new(cfg)).connect(sni, tcp),
    )
    .await
    .map_err(|_| format!("NATS TLS handshake timed out for '{addr}'"))?
    .map_err(|e| format!("NATS TLS handshake failed: {e}"))?;
    let mut conn = NatsConn::new(Box::new(tls_stream));
    conn.buf = info;
    Ok(conn)
}

fn build_nats_connect_cmd(token: Option<&str>, user: &str, pass: Option<&str>) -> String {
    let mut cmd = String::from(
        "CONNECT {\"verbose\":false,\"pedantic\":false,\"lang\":\"rust\",\"version\":\"hallow\"",
    );
    if let Some(tok) = token
        && !tok.is_empty()
    {
        cmd.push_str(",\"auth_token\":");
        push_json_str(&mut cmd, tok);
    }
    if !user.is_empty() {
        cmd.push_str(",\"user\":");
        push_json_str(&mut cmd, user);
    }
    if let Some(p) = pass
        && !p.is_empty()
    {
        cmd.push_str(",\"pass\":");
        push_json_str(&mut cmd, p);
    }
    cmd.push_str("}\r\n");
    cmd
}

/// Returns the size of the largest message that the server takes.
async fn nats_handshake(
    conn: &mut NatsConn,
    token: Option<&str>,
    user: &str,
    pass: Option<&str>,
) -> Result<usize, String> {
    let deadline = tokio::time::Instant::now() + NATS_CONNECT_TIMEOUT;
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("timed out waiting for NATS INFO".to_owned());
        }
        let line = tokio::time::timeout(rem, conn.read_line(MAX_NATS_LINE_BYTES))
            .await
            .map_err(|_| "timed out reading NATS INFO".to_owned())?
            .map_err(|e| format!("NATS read error during handshake: {e}"))?
            .ok_or_else(|| "NATS server closed before INFO".to_owned())?;
        if line.starts_with("INFO ") || line == "INFO" {
            let connect_cmd = build_nats_connect_cmd(token, user, pass);
            conn.write_all_flush(connect_cmd.as_bytes())
                .await
                .map_err(|e| format!("NATS CONNECT write failed: {e}"))?;
            let max_payload = line.split_once("\"max_payload\":").map(|(_, rest)| rest);
            let digits = max_payload.and_then(|rest| rest.split([',', '}']).next());
            return Ok(digits
                .and_then(|digits| digits.trim().parse().ok())
                .unwrap_or(NATS_MAX_PAYLOAD));
        }
        if line == "PING" {
            conn.write_all_flush(b"PONG\r\n")
                .await
                .map_err(|e| format!("NATS PONG write failed: {e}"))?;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn emit_nats_log_blocking(
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    default_service: &str,
    subject: &str,
    reply: Option<&str>,
    headers: Option<&[u8]>,
    payload: &[u8],
    stop: &mut StreamStop,
) {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.nats");
    let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(3);
    attrs.push((b"nats.subject", subject.as_bytes()));
    if let Some(r) = reply {
        attrs.push((b"nats.reply", r.as_bytes()));
    }
    let trimmed_hdrs = headers.map(|h| {
        let mut s = h;
        while let Some(rest) = s.strip_suffix(b"\r\n") {
            s = rest;
        }
        s
    });
    if let Some(h) = trimmed_hdrs
        && !h.is_empty()
    {
        attrs.push((b"nats.headers", h));
    }
    enc.push_record(default_service.as_bytes(), 0, 9, b"INFO", payload, &attrs);
    if let Some((batch, n)) = enc.finish() {
        let _ = send_logs_blocking_until_shutdown(
            batch,
            n,
            "nats_tcp",
            sink,
            metrics,
            &metrics.nats_messages,
            stop,
        )
        .await;
    }
}

#[cfg(test)]
fn emit_nats_log(
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    default_service: &str,
    subject: &str,
    reply: Option<&str>,
    headers: Option<&[u8]>,
    payload: &[u8],
) {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.nats");
    let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(3);
    attrs.push((b"nats.subject", subject.as_bytes()));
    if let Some(r) = reply {
        attrs.push((b"nats.reply", r.as_bytes()));
    }
    let trimmed_hdrs = headers.map(|h| {
        let mut s = h;
        while let Some(rest) = s.strip_suffix(b"\r\n") {
            s = rest;
        }
        s
    });
    if let Some(h) = trimmed_hdrs
        && !h.is_empty()
    {
        attrs.push((b"nats.headers", h));
    }
    enc.push_record(default_service.as_bytes(), 0, 9, b"INFO", payload, &attrs);
    if let Some((batch, n)) = enc.finish() {
        if sink.send_logs(batch) {
            metrics
                .nats_messages
                .fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        } else {
            metrics.record_backpressure_drop(
                "nats_tcp",
                u64::try_from(n).unwrap_or(u64::MAX),
                "backpressure",
            );
        }
    }
}

fn parse_nats_msg_header(line: &str) -> Result<(&str, Option<&str>, usize), &'static str> {
    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
    let (subj, reply, len_s) = match parts.as_slice() {
        ["MSG", subj, _sid, len_s] => (*subj, None, *len_s),
        ["MSG", subj, _sid, reply, len_s] => (*subj, Some(*reply), *len_s),
        _ => return Err("malformed NATS MSG header"),
    };
    let nbytes: usize = len_s.parse().map_err(|_| "invalid NATS MSG byte count")?;
    if nbytes > MAX_NATS_PAYLOAD_BYTES {
        return Err("NATS MSG payload exceeds limit");
    }
    Ok((subj, reply, nbytes))
}

fn parse_nats_hmsg_header(line: &str) -> Result<(&str, Option<&str>, usize, usize), &'static str> {
    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
    let (subj, reply, hdr_s, total_s) = match parts.as_slice() {
        ["HMSG", subj, _sid, hdr_s, total_s] => (*subj, None, *hdr_s, *total_s),
        ["HMSG", subj, _sid, reply, hdr_s, total_s] => (*subj, Some(*reply), *hdr_s, *total_s),
        _ => return Err("malformed NATS HMSG header"),
    };
    let hdr_bytes: usize = hdr_s
        .parse()
        .map_err(|_| "invalid NATS HMSG header byte count")?;
    let total_bytes: usize = total_s
        .parse()
        .map_err(|_| "invalid NATS HMSG total byte count")?;
    if total_bytes > MAX_NATS_PAYLOAD_BYTES || hdr_bytes > total_bytes {
        return Err("NATS HMSG byte counts out of bounds");
    }
    Ok((subj, reply, hdr_bytes, total_bytes))
}

async fn read_nats_payload(
    conn: &mut NatsConn,
    len: usize,
    wait: Duration,
) -> Result<Vec<u8>, String> {
    tokio::time::timeout(wait, conn.read_payload_crlf(len))
        .await
        .map_err(|_| "NATS message without its end".to_owned())?
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn run_nats_session(
    cfg: &NatsSourceConfig,
    subjects: &[String],
    token: Option<&str>,
    password: Option<&str>,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &mut watch::Receiver<bool>,
    silence: Duration,
) -> Result<(), String> {
    let mut conn = connect_nats(cfg.addr.trim(), &cfg.tls, cfg.tls_enabled).await?;
    nats_handshake(&mut conn, token, cfg.username.trim(), password).await?;

    let mut subs = String::new();
    for (idx, subj) in subjects.iter().enumerate() {
        if cfg.queue_group.trim().is_empty() {
            let _ = write!(subs, "SUB {subj} {}\r\n", idx + 1);
        } else {
            let _ = write!(
                subs,
                "SUB {subj} {} {}\r\n",
                cfg.queue_group.trim(),
                idx + 1
            );
        }
    }
    conn.write_all_flush(subs.as_bytes())
        .await
        .map_err(|e| format!("NATS SUB write failed: {e}"))?;

    let mut stop = StreamStop::new(shutdown_rx);
    let mut asked = false;
    loop {
        let maybe_line = tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            res = conn.read_line(MAX_NATS_LINE_BYTES) => res.map_err(|e| e.to_string())?,
            () = tokio::time::sleep(silence) => {
                if asked {
                    return Err("NATS server does not answer".to_owned());
                }
                asked = true;
                conn.write_all_flush(b"PING\r\n")
                    .await
                    .map_err(|e| e.to_string())?;
                continue;
            }
        };
        asked = false;
        let Some(line) = maybe_line else {
            return Err("NATS connection closed by peer".to_owned());
        };
        if line == "PING" {
            conn.write_all_flush(b"PONG\r\n")
                .await
                .map_err(|e| e.to_string())?;
        } else if line.starts_with("MSG ") {
            let (topic, reply, nbytes) = parse_nats_msg_header(&line).map_err(str::to_owned)?;
            let payload = read_nats_payload(&mut conn, nbytes, silence).await?;
            emit_nats_log_blocking(
                sink,
                metrics,
                &cfg.default_service,
                topic,
                reply,
                None,
                &payload,
                &mut stop,
            )
            .await;
        } else if line.starts_with("HMSG ") {
            let (topic, reply, hdr_bytes, total_bytes) =
                parse_nats_hmsg_header(&line).map_err(str::to_owned)?;
            let raw = read_nats_payload(&mut conn, total_bytes, silence).await?;
            emit_nats_log_blocking(
                sink,
                metrics,
                &cfg.default_service,
                topic,
                reply,
                Some(&raw[..hdr_bytes]),
                &raw[hdr_bytes..],
                &mut stop,
            )
            .await;
        } else if line.starts_with("-ERR") {
            return Err(format!("NATS server error: {line}"));
        } else if !line.starts_with("+OK")
            && !line.starts_with("INFO")
            && line != "PONG"
            && !line.is_empty()
        {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Spawn the native `NATS` / `JetStream` subscriber source.
///
/// # Errors
/// Returns `std::io::Error` if enabled with an empty address, empty `subjects`, or invalid
/// subject/queue-group tokens.
pub fn spawn_nats_source(
    cfg: &NatsSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<NatsSourceHandle> {
    if !cfg.enabled {
        return Ok(NatsSourceHandle { task: None });
    }
    if cfg.addr.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.nats.addr must not be empty",
        ));
    }
    let subjects: Vec<String> = cfg
        .subjects
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if subjects.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.nats.subjects must not be empty",
        ));
    }
    for s in &subjects {
        validate_nats_token(s, "subject")
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    }
    let queue = cfg.queue_group.trim();
    if !queue.is_empty() {
        validate_nats_token(queue, "queue_group")
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    }

    let cfg_owned = cfg.clone();
    let token = resolve_secret(&cfg.auth_token_env, &cfg.auth_token);
    let password = resolve_secret(&cfg.password_env, &cfg.password);

    let task = tokio::spawn(async move {
        let mut backoff = Duration::from_millis(100);
        while !*shutdown_rx.borrow() {
            let start = Instant::now();
            let res = run_nats_session(
                &cfg_owned,
                &subjects,
                token.as_deref(),
                password.as_deref(),
                &sink,
                &metrics,
                &mut shutdown_rx,
                NATS_SILENCE,
            )
            .await;
            if *shutdown_rx.borrow() {
                break;
            }
            if start.elapsed() > Duration::from_secs(5) {
                backoff = Duration::from_millis(100);
            }
            if let Err(reason) = res {
                let fields = [("addr", cfg_owned.addr.trim()), ("message", &reason)];
                NATS_LOG.emit(LogLevel::Warn, "nats_source_failed", &fields);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(2));
            }
        }
    });

    Ok(NatsSourceHandle { task: Some(task) })
}

/// A connection to publish messages with.
pub(crate) struct NatsPublisher {
    conn: NatsConn,
    /// The size of the largest message that the server takes.
    pub(crate) max_payload: usize,
}

/// How to reach a `NATS` server, and who we are.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct NatsServer<'a> {
    pub(crate) addr: &'a str,
    pub(crate) tls: Option<&'a ClientTlsConfig>,
    pub(crate) token: Option<&'a str>,
    pub(crate) user: &'a str,
    pub(crate) password: Option<&'a str>,
}

impl NatsPublisher {
    pub(crate) async fn connect(server: NatsServer<'_>) -> Result<Self, String> {
        let no_tls = ClientTlsConfig::default();
        let tls = server.tls.unwrap_or(&no_tls);
        let mut conn = connect_nats(server.addr, tls, server.tls.is_some()).await?;
        let max_payload =
            nats_handshake(&mut conn, server.token, server.user, server.password).await?;
        Ok(Self { conn, max_payload })
    }

    /// Send `PUB` commands, and wait until the server has handled them.
    pub(crate) async fn publish(
        &mut self,
        commands: &[u8],
        timeout: Duration,
    ) -> Result<(), String> {
        let done = async {
            self.conn.write_all_flush(commands).await?;
            // (its PONG comes after the errors of all that was sent before)
            self.conn.write_all_flush(b"PING\r\n").await?;
            while let Some(line) = self.conn.read_line(MAX_NATS_LINE_BYTES).await? {
                match line.as_str() {
                    "PONG" => return Ok(()),
                    "PING" => self.conn.write_all_flush(b"PONG\r\n").await?,
                    line if line.starts_with("-ERR") => {
                        return Err(std::io::Error::other(line.to_owned()));
                    }
                    _ => {}
                }
            }
            Err(std::io::ErrorKind::UnexpectedEof.into())
        };
        tokio::time::timeout(timeout, done)
            .await
            .map_err(|_| format!("NATS publish timed out after {timeout:?}"))?
            .map_err(|e| format!("NATS publish failed: {e}"))
    }
}

// ============================================================================
// 2. InfluxDB Line Protocol & Graphite Plaintext Metrics Source
// ============================================================================

/// Declarative `[sources.metrics_line]` configuration for `InfluxDB` line protocol & `Graphite`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsLineSourceConfig {
    pub enabled: bool,
    /// Optional `HTTP` bind address serving `InfluxDB` `/write` & `/api/v2/write`. Empty disables.
    pub http_addr: String,
    /// Optional `TCP` bind address serving `Graphite` plaintext metrics. Empty disables.
    pub graphite_tcp_addr: String,
    pub max_request_bytes: usize,
    pub default_service: String,
    pub reuse_port: bool,
    pub tls: ServerTlsConfig,
}

impl Default for MetricsLineSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            http_addr: String::new(),
            graphite_tcp_addr: String::new(),
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            default_service: "metrics-line".to_owned(),
            reuse_port: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Handle to running `InfluxDB` `HTTP` and `Graphite` `TCP` listeners.
#[derive(Debug)]
pub struct MetricsLineSourceHandle {
    pub http_addr: Option<SocketAddr>,
    pub graphite_tcp_addr: Option<SocketAddr>,
    http_task: Option<JoinHandle<()>>,
    graphite_task: Option<JoinHandle<()>>,
}

impl MetricsLineSourceHandle {
    /// Wait for both `InfluxDB` `HTTP` and `Graphite` `TCP` tasks to stop.
    pub async fn join(mut self) {
        if let Some(t) = self.http_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.graphite_task.take() {
            let _ = t.await;
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum InfluxPrecision {
    Ns,
    Us,
    Ms,
    S,
}

impl InfluxPrecision {
    fn from_query(query: &str) -> Self {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "precision"
            {
                return match v {
                    "s" => Self::S,
                    "ms" => Self::Ms,
                    "us" | "u" => Self::Us,
                    _ => Self::Ns,
                };
            }
        }
        Self::Ns
    }

    fn scale_ns(self, ts: u64) -> u64 {
        match self {
            Self::Ns => ts,
            Self::Us => ts.saturating_mul(1_000),
            Self::Ms => ts.saturating_mul(1_000_000),
            Self::S => ts.saturating_mul(1_000_000_000),
        }
    }
}

fn unescape_influx(raw: &str, escape_quotes: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && let Some(next) = chars.next()
        {
            let keep = matches!(next, ' ' | ',' | '=' | '\\') || (escape_quotes && next == '"');
            if !keep {
                out.push('\\');
            }
            out.push(next);
        } else {
            out.push(ch);
        }
    }
    out
}

fn split_influx_sections(line: &str) -> Option<(&str, &str, Option<&str>)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b' ' || b == b'\t' {
            break;
        }
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let meas_tags = &line[..i];
    while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    let f_start = i;
    let mut in_quotes = false;
    escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && (b == b' ' || b == b'\t') {
            break;
        }
        i += 1;
    }
    if in_quotes || i == f_start {
        return None;
    }
    let fields = &line[f_start..i];
    let rest = line[i..].trim();
    if rest.is_empty() {
        Some((meas_tags, fields, None))
    } else if rest.bytes().any(|b| b == b' ' || b == b'\t') {
        None
    } else {
        Some((meas_tags, fields, Some(rest)))
    }
}

fn split_unescaped(input: &str, delim: u8, respect_quotes: bool) -> Vec<&str> {
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    let mut in_quotes = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if respect_quotes && b == b'"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && b == delim {
            parts.push(&input[start..i]);
            start = i + 1;
        }
    }
    parts.push(&input[start..]);
    parts
}

fn split_first_unescaped_eq(input: &str) -> Option<(&str, &str)> {
    let bytes = input.as_bytes();
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
        } else if b == b'=' {
            return Some((&input[..i], &input[i + 1..]));
        }
    }
    None
}

#[allow(clippy::cast_precision_loss)]
fn parse_influx_field_value(raw: &str) -> Result<Option<f64>, ()> {
    if raw.is_empty() {
        return Err(());
    }
    if raw.starts_with('"') {
        if raw.len() >= 2 && raw.ends_with('"') {
            return Ok(None);
        }
        return Err(());
    }
    if let Some(int_s) = raw.strip_suffix('i') {
        let v: i64 = int_s.parse().map_err(|_| ())?;
        return Ok(Some(v as f64));
    }
    if let Some(uint_s) = raw.strip_suffix('u') {
        let v: u64 = uint_s.parse().map_err(|_| ())?;
        return Ok(Some(v as f64));
    }
    match raw {
        "t" | "T" | "true" | "True" | "TRUE" => return Ok(Some(1.0)),
        "f" | "F" | "false" | "False" | "FALSE" => return Ok(Some(0.0)),
        _ => {}
    }
    let v: f64 = raw.parse().map_err(|_| ())?;
    if v.is_finite() { Ok(Some(v)) } else { Err(()) }
}

fn decode_influx_line(
    line: &str,
    precision: InfluxPrecision,
    enc: &mut OtlpMetricBatchEncoder,
) -> bool {
    let Some((meas_tags, fields_part, ts_part)) = split_influx_sections(line) else {
        return false;
    };
    let ts_ns = match ts_part {
        None => 0,
        Some(s) => match s.parse::<u64>() {
            Ok(v) => precision.scale_ns(v),
            Err(_) => return false,
        },
    };
    let mt_parts = split_unescaped(meas_tags, b',', false);
    let measurement = unescape_influx(mt_parts[0], false);
    if measurement.is_empty() {
        return false;
    }
    let mut tags: Vec<(String, String)> = Vec::with_capacity(mt_parts.len().saturating_sub(1));
    for tag_pair in &mt_parts[1..] {
        let Some((k, v)) = split_first_unescaped_eq(tag_pair) else {
            return false;
        };
        let uk = unescape_influx(k, false);
        let uv = unescape_influx(v, false);
        if uk.is_empty() || uv.is_empty() {
            return false;
        }
        tags.push((uk, uv));
    }

    let field_items = split_unescaped(fields_part, b',', true);
    let mut parsed_fields: Vec<(String, f64)> = Vec::new();
    let mut saw_string_field = false;
    for item in field_items {
        let Some((fk, fv)) = split_first_unescaped_eq(item) else {
            return false;
        };
        let key = unescape_influx(fk, false);
        if key.is_empty() {
            return false;
        }
        match parse_influx_field_value(fv) {
            Ok(Some(num)) => parsed_fields.push((key, num)),
            Ok(None) => saw_string_field = true,
            Err(()) => return false,
        }
    }
    if parsed_fields.is_empty() && !saw_string_field {
        return false;
    }

    let label_refs: Vec<(&[u8], &[u8])> = tags
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    for (fk, val) in parsed_fields {
        let metric_name = if fk == "value" {
            measurement.clone()
        } else {
            format!("{measurement}_{fk}")
        };
        enc.push_gauge_or_sum(metric_name.as_bytes(), false, ts_ns, val, &label_refs);
    }
    true
}

fn decode_influx_with_precision(
    raw: &[u8],
    default_service: &str,
    precision: InfluxPrecision,
) -> (Option<(Bytes, usize)>, usize) {
    let Ok(text) = std::str::from_utf8(raw) else {
        return (None, 1);
    };
    let svc = if default_service.is_empty() {
        "metrics-line"
    } else {
        default_service
    };
    let mut enc = OtlpMetricBatchEncoder::new("hallow.source.influx", svc.as_bytes());
    let mut bad_lines = 0usize;
    for line in text.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !decode_influx_line(trimmed, precision, &mut enc) {
            bad_lines += 1;
        }
    }
    (enc.finish(), bad_lines)
}

/// Decode `InfluxDB` line protocol payload (nanosecond precision) into an `OTLP` metrics batch
/// plus count of malformed lines skipped.
pub fn decode_influx_line_protocol(
    raw: &[u8],
    default_service: &str,
) -> (Option<(Bytes, usize)>, usize) {
    decode_influx_with_precision(raw, default_service, InfluxPrecision::Ns)
}

/// The same for a request to `/write`, whose `query` can say what unit the times have.
pub(crate) fn decode_influx_write(
    raw: &[u8],
    query: &str,
    default_service: &str,
) -> (Option<(Bytes, usize)>, usize) {
    decode_influx_with_precision(raw, default_service, InfluxPrecision::from_query(query))
}

/// Decode `Graphite` plaintext lines (`metric.path[;tag=val...] value [unix_sec]`) into an `OTLP`
/// metrics batch plus count of malformed lines skipped.
pub fn decode_graphite_plaintext(
    raw: &[u8],
    default_service: &str,
) -> (Option<(Bytes, usize)>, usize) {
    let Ok(text) = std::str::from_utf8(raw) else {
        return (None, 1);
    };
    let svc = if default_service.is_empty() {
        "metrics-line"
    } else {
        default_service
    };
    let mut enc = OtlpMetricBatchEncoder::new("hallow.source.graphite", svc.as_bytes());
    let mut bad_lines = 0usize;
    for line in text.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !decode_graphite_line(trimmed, &mut enc) {
            bad_lines += 1;
        }
    }
    (enc.finish(), bad_lines)
}

fn decode_graphite_line(line: &str, enc: &mut OtlpMetricBatchEncoder) -> bool {
    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
    if parts.len() != 2 && parts.len() != 3 {
        return false;
    }
    let mut segments = parts[0].split(';');
    let Some(name) = segments.next() else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let mut labels: Vec<(&[u8], &[u8])> = Vec::new();
    for seg in segments {
        let Some((k, v)) = seg.split_once('=') else {
            return false;
        };
        if k.is_empty() || v.is_empty() {
            return false;
        }
        labels.push((k.as_bytes(), v.as_bytes()));
    }
    let Ok(val) = parts[1].parse::<f64>() else {
        return false;
    };
    if !val.is_finite() {
        return false;
    }
    let ts_ns = if let Some(ts_s) = parts.get(2) {
        let Ok(secs) = ts_s.parse::<u64>() else {
            return false;
        };
        secs.saturating_mul(1_000_000_000)
    } else {
        0
    };
    enc.push_gauge_or_sum(name.as_bytes(), false, ts_ns, val, &labels);
    true
}

async fn handle_influx_http(
    req: Request<Incoming>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    default_service: Arc<str>,
    max_bytes: usize,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let method = req.method().clone();
    if method == Method::GET && path == "/ping" {
        return plain_resp(StatusCode::NO_CONTENT, "");
    }
    if method == Method::GET && path == "/health" {
        return plain_resp(StatusCode::OK, "ok");
    }
    if path != "/write" && path != "/api/v2/write" {
        return plain_resp(StatusCode::NOT_FOUND, "not found");
    }
    if method != Method::POST {
        return plain_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let encoding = req
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let raw = match read_body_bounded(req.into_body(), max_bytes).await {
        Ok(b) => b,
        Err(status) => {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            return plain_resp(status, "invalid request body");
        }
    };
    let Ok(payload) = decompress_http_body(&encoding, &raw, max_bytes) else {
        metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
        return plain_resp(StatusCode::BAD_REQUEST, "decompression failed");
    };
    let precision = InfluxPrecision::from_query(&query);
    let (batch, bad_lines) = decode_influx_with_precision(&payload, &default_service, precision);
    if bad_lines > 0 {
        metrics.rejected_bad_payload.fetch_add(
            u64::try_from(bad_lines).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
    if let Some((wire, count)) = batch {
        if sink.send_metrics(wire) {
            metrics
                .influx_graphite_samples
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
            plain_resp(StatusCode::NO_CONTENT, "")
        } else {
            // HTTP returns 503 so the sender can retry (not a silent drop).
            metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
            plain_resp(StatusCode::SERVICE_UNAVAILABLE, "backpressure")
        }
    } else if bad_lines > 0 {
        plain_resp(StatusCode::BAD_REQUEST, "invalid line protocol")
    } else {
        plain_resp(StatusCode::NO_CONTENT, "")
    }
}

async fn run_graphite_conn<S>(
    mut stream: S,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    default_service: Arc<str>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + Unpin,
{
    let mut carry = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut dropping_line = false;
    let mut stop = StreamStop::new(&shutdown_rx);
    loop {
        let read_n = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = stream.read(&mut chunk) => match res {
                Ok(n) => n,
                Err(_) => break,
            },
        };
        if read_n == 0 {
            if !dropping_line && !carry.is_empty() {
                flush_graphite_bytes_blocking(&carry, &sink, &metrics, &default_service, &mut stop)
                    .await;
            }
            break;
        }
        let mut slice = &chunk[..read_n];
        while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
            if dropping_line {
                dropping_line = false;
            } else if carry.len().saturating_add(pos) <= MAX_GRAPHITE_LINE_BYTES {
                carry.extend_from_slice(&slice[..pos]);
                flush_graphite_bytes_blocking(&carry, &sink, &metrics, &default_service, &mut stop)
                    .await;
            } else {
                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            }
            carry.clear();
            slice = &slice[pos + 1..];
        }
        if !dropping_line && !slice.is_empty() {
            if carry.len().saturating_add(slice.len()) > MAX_GRAPHITE_LINE_BYTES {
                carry.clear();
                dropping_line = true;
                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            } else {
                carry.extend_from_slice(slice);
            }
        }
    }
}

async fn flush_graphite_bytes_blocking(
    line: &[u8],
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    default_service: &str,
    stop: &mut StreamStop,
) {
    let (batch, bad_lines) = decode_graphite_plaintext(line, default_service);
    if bad_lines > 0 {
        metrics.rejected_bad_payload.fetch_add(
            u64::try_from(bad_lines).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
    if let Some((wire, count)) = batch {
        let _ = send_metrics_blocking_until_shutdown(
            wire,
            count,
            "graphite_tcp",
            sink,
            metrics,
            &metrics.influx_graphite_samples,
            stop,
        )
        .await;
    }
}

#[cfg(test)]
fn flush_graphite_bytes(
    line: &[u8],
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    default_service: &str,
) {
    let (batch, bad_lines) = decode_graphite_plaintext(line, default_service);
    if bad_lines > 0 {
        metrics.rejected_bad_payload.fetch_add(
            u64::try_from(bad_lines).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
    if let Some((wire, count)) = batch {
        if sink.send_metrics(wire) {
            metrics
                .influx_graphite_samples
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
        } else {
            metrics.record_backpressure_drop(
                "graphite_tcp",
                u64::try_from(count).unwrap_or(u64::MAX),
                "backpressure",
            );
        }
    }
}

fn spawn_graphite_tcp(
    listener: tokio::net::TcpListener,
    tls: ReloadableServerTls,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    default_service: Arc<str>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let acceptor = tls.load();
                    let sink_c = Arc::clone(&sink);
                    let met_c = Arc::clone(&metrics);
                    let svc_c = Arc::clone(&default_service);
                    let conn_rx = shutdown_rx.clone();
                    conns.retain(|t| !t.is_finished());
                    conns.push(tokio::spawn(async move {
                        if let Some(acc) = acceptor {
                            if let Ok(tls_s) = acc.accept(stream).await {
                                run_graphite_conn(tls_s, sink_c, met_c, svc_c, conn_rx).await;
                            }
                        } else {
                            run_graphite_conn(stream, sink_c, met_c, svc_c, conn_rx).await;
                        }
                    }));
                }
            }
        }
        for mut t in conns {
            if tokio::time::timeout(Duration::from_millis(500), &mut t)
                .await
                .is_err()
            {
                t.abort();
            }
        }
    })
}

/// Bind and spawn the `InfluxDB` line protocol `HTTP` and `Graphite` plaintext `TCP` listeners.
///
/// # Errors
/// Returns `std::io::Error` if any configured bind address is invalid or `TLS` setup fails.
pub fn spawn_metrics_line_source(
    cfg: &MetricsLineSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<MetricsLineSourceHandle> {
    if !cfg.enabled {
        return Ok(MetricsLineSourceHandle {
            http_addr: None,
            graphite_tcp_addr: None,
            http_task: None,
            graphite_task: None,
        });
    }
    let tls = ReloadableServerTls::new(&cfg.tls, &[b"h2", b"http/1.1"])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let default_service: Arc<str> = Arc::from(cfg.default_service.as_str());
    let max_bytes = cfg.max_request_bytes.max(1024);

    let (http_addr, http_task) = if cfg.http_addr.trim().is_empty() {
        (None, None)
    } else {
        let addr = parse_socket_addr(&cfg.http_addr, "sources.metrics_line.http_addr")?;
        let listener = bind_source_tcp(addr, cfg.reuse_port)?;
        let bound = listener.local_addr()?;
        let s = Arc::clone(&sink);
        let m = Arc::clone(&metrics);
        let svc = Arc::clone(&default_service);
        let task =
            spawn_proto_http_server(listener, tls.clone(), shutdown_rx.clone(), move |req| {
                let s = Arc::clone(&s);
                let m = Arc::clone(&m);
                let svc = Arc::clone(&svc);
                Box::pin(handle_influx_http(req, s, m, svc, max_bytes))
            });
        (Some(bound), Some(task))
    };

    let (graphite_tcp_addr, graphite_task) = if cfg.graphite_tcp_addr.trim().is_empty() {
        (None, None)
    } else {
        let addr = parse_socket_addr(
            &cfg.graphite_tcp_addr,
            "sources.metrics_line.graphite_tcp_addr",
        )?;
        let listener = bind_source_tcp(addr, cfg.reuse_port)?;
        let bound = listener.local_addr()?;
        let task = spawn_graphite_tcp(listener, tls, sink, metrics, default_service, shutdown_rx);
        (Some(bound), Some(task))
    };

    Ok(MetricsLineSourceHandle {
        http_addr,
        graphite_tcp_addr,
        http_task,
        graphite_task,
    })
}

// ============================================================================
// 3. GELF (Graylog Extended Log Format) Source
// ============================================================================

/// Declarative `[sources.gelf]` configuration for `UDP`, `TCP`, and `HTTP` `GELF` intake.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GelfSourceConfig {
    pub enabled: bool,
    pub udp_addr: String,
    pub tcp_addr: String,
    pub http_addr: String,
    pub max_payload_bytes: usize,
    pub default_service: String,
    pub reuse_port: bool,
    pub tls: ServerTlsConfig,
}

impl Default for GelfSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            udp_addr: String::new(),
            tcp_addr: String::new(),
            http_addr: String::new(),
            max_payload_bytes: DEFAULT_MAX_GELF_BYTES,
            default_service: "gelf".to_owned(),
            reuse_port: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Handle to running `GELF` `UDP`, `TCP`, and `HTTP` listener tasks.
#[derive(Debug)]
pub struct GelfSourceHandle {
    pub udp_addr: Option<SocketAddr>,
    pub tcp_addr: Option<SocketAddr>,
    pub http_addr: Option<SocketAddr>,
    udp_task: Option<JoinHandle<()>>,
    tcp_task: Option<JoinHandle<()>>,
    http_task: Option<JoinHandle<()>>,
}

impl GelfSourceHandle {
    /// Wait for all enabled `GELF` listeners to stop after shutdown is signaled.
    pub async fn join(mut self) {
        if let Some(t) = self.udp_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.tcp_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.http_task.take() {
            let _ = t.await;
        }
    }
}

fn decompress_gelf(raw: &[u8], max_decompressed: usize) -> Result<Vec<u8>, &'static str> {
    if raw.is_empty() {
        return Err("empty gelf payload");
    }
    let limit = u64::try_from(max_decompressed)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let mut dec = MultiGzDecoder::new(raw);
        let mut out = Vec::with_capacity(raw.len().saturating_mul(2).min(max_decompressed));
        dec.by_ref()
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|_| "invalid gzip gelf payload")?;
        if out.len() > max_decompressed {
            return Err("decompressed gelf gzip payload exceeds limit");
        }
        Ok(out)
    } else if raw[0] == 0x78 {
        let mut dec = ZlibDecoder::new(raw);
        let mut out = Vec::with_capacity(raw.len().saturating_mul(2).min(max_decompressed));
        dec.by_ref()
            .take(limit)
            .read_to_end(&mut out)
            .map_err(|_| "invalid zlib gelf payload")?;
        if out.len() > max_decompressed {
            return Err("decompressed gelf zlib payload exceeds limit");
        }
        Ok(out)
    } else if raw.len() > max_decompressed {
        Err("gelf payload exceeds max size")
    } else {
        Ok(raw.to_vec())
    }
}

pub(super) const fn gelf_syslog_level_to_otlp(level: i64) -> (u8, &'static [u8]) {
    match level {
        0..=2 => (21, b"FATAL"),
        3 => (17, b"ERROR"),
        4 => (13, b"WARN"),
        7 => (5, b"DEBUG"),
        _ => (9, b"INFO"),
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn parse_gelf_timestamp_ns(raw: &[u8]) -> u64 {
    let Ok(s) = std::str::from_utf8(raw) else {
        return 0;
    };
    let Ok(secs) = s.trim().parse::<f64>() else {
        return 0;
    };
    if !secs.is_finite() || secs <= 0.0 {
        return 0;
    }
    let ns = secs * 1_000_000_000.0;
    if ns >= 1.844_674_407_370_955_2e19 {
        u64::MAX
    } else {
        ns as u64
    }
}

/// Decode a raw, gzip-compressed, or zlib-compressed `GELF` `JSON` payload into an `OTLP` log batch.
///
/// # Errors
/// Returns a static error string on oversized/corrupt compression, malformed `JSON`, or missing
/// `short_message`.
pub fn decode_gelf_payload(
    raw: &[u8],
    max_decompressed: usize,
    default_service: &str,
) -> Result<(Bytes, usize), &'static str> {
    let data = decompress_gelf(raw, max_decompressed)?;
    let mut host = String::new();
    let mut short_message = String::new();
    let mut full_message = String::new();
    let mut timestamp_ns = 0u64;
    let mut level = 6i64;
    let mut attrs: Vec<(String, String)> = Vec::new();

    let ok = mini_json::for_each_object_field(&data, |key, val| match key {
        "host" => host = mini_json::value_as_string(val),
        "short_message" => short_message = mini_json::value_as_string(val),
        "full_message" => full_message = mini_json::value_as_string(val),
        "timestamp" => timestamp_ns = parse_gelf_timestamp_ns(val),
        "level" => {
            if let Ok(n) = mini_json::value_as_string(val).trim().parse::<i64>() {
                level = n;
            }
        }
        k if k.len() > 1 && k.starts_with('_') && k != "_id" => {
            attrs.push((k[1..].to_owned(), mini_json::value_as_string(val)));
        }
        _ => {}
    });
    if !ok {
        return Err("malformed gelf json");
    }
    if short_message.is_empty() {
        return Err("missing gelf short_message");
    }

    let (sev_num, sev_text) = gelf_syslog_level_to_otlp(level);
    let mut kv_refs: Vec<(&[u8], &[u8])> = Vec::with_capacity(attrs.len() + 2);
    if !host.is_empty() {
        kv_refs.push((b"host", host.as_bytes()));
    }
    if !full_message.is_empty() {
        kv_refs.push((b"full_message", full_message.as_bytes()));
    }
    for (k, v) in &attrs {
        kv_refs.push((k.as_bytes(), v.as_bytes()));
    }

    let svc = if default_service.is_empty() {
        "gelf"
    } else {
        default_service
    };
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.gelf");
    enc.push_record(
        svc.as_bytes(),
        timestamp_ns,
        sev_num,
        sev_text,
        short_message.as_bytes(),
        &kv_refs,
    );
    enc.finish().ok_or("empty gelf batch")
}

#[derive(Debug)]
struct PendingGelf {
    created: Instant,
    seq_count: usize,
    received: usize,
    total_bytes: usize,
    chunks: Vec<Option<Vec<u8>>>,
}

/// Bounded UDP chunk reassembler for multi-packet GELF datagrams (`0x1e 0x0f`).
#[derive(Debug)]
pub struct GelfChunkAssembler {
    inflight: HashMap<[u8; 8], PendingGelf>,
    max_payload_bytes: usize,
}

impl GelfChunkAssembler {
    /// Create a new bounded GELF chunk assembler capping reassembled payload size.
    pub fn new(max_payload_bytes: usize) -> Self {
        Self {
            inflight: HashMap::new(),
            max_payload_bytes,
        }
    }

    /// Ingest one GELF UDP chunk packet (`0x1e 0x0f` header + 8-byte ID + seq + count + data).
    ///
    /// # Errors
    /// Returns a static error string on truncated headers, invalid sequence numbers,
    /// inflight table overflow, mismatched chunk counts, or oversized reassembled payloads.
    pub fn ingest(&mut self, packet: &[u8]) -> Result<Option<Vec<u8>>, &'static str> {
        let now = Instant::now();
        self.inflight
            .retain(|_, v| now.duration_since(v.created) <= GELF_CHUNK_TTL);
        if packet.len() < 12 {
            return Err("truncated gelf chunk header");
        }
        let mut msg_id = [0u8; 8];
        msg_id.copy_from_slice(&packet[2..10]);
        let seq_num = usize::from(packet[10]);
        let seq_count = usize::from(packet[11]);
        if seq_count == 0 || seq_count > MAX_GELF_CHUNKS || seq_num >= seq_count {
            return Err("invalid gelf chunk sequence");
        }
        let body = &packet[12..];
        if !self.inflight.contains_key(&msg_id) {
            if self.inflight.len() >= MAX_GELF_INFLIGHT {
                return Err("gelf chunk reassembly table full");
            }
            self.inflight.insert(
                msg_id,
                PendingGelf {
                    created: now,
                    seq_count,
                    received: 0,
                    total_bytes: 0,
                    chunks: vec![None; seq_count],
                },
            );
        }
        let Some(entry) = self.inflight.get_mut(&msg_id) else {
            return Err("gelf chunk entry missing");
        };
        if entry.seq_count != seq_count {
            self.inflight.remove(&msg_id);
            return Err("mismatched gelf chunk count");
        }
        if entry.chunks[seq_num].is_none() {
            let next_total = entry.total_bytes.saturating_add(body.len());
            if next_total > self.max_payload_bytes {
                self.inflight.remove(&msg_id);
                return Err("reassembled gelf payload exceeds limit");
            }
            entry.chunks[seq_num] = Some(body.to_vec());
            entry.total_bytes = next_total;
            entry.received += 1;
        }
        if entry.received == entry.seq_count
            && let Some(done) = self.inflight.remove(&msg_id)
        {
            let mut merged = Vec::with_capacity(done.total_bytes);
            for part in done.chunks.into_iter().flatten() {
                merged.extend_from_slice(&part);
            }
            return Ok(Some(merged));
        }
        Ok(None)
    }
}

fn dispatch_gelf_bytes(
    raw: &[u8],
    max_bytes: usize,
    default_service: &str,
    source: &str,
    reason: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) -> Result<(), &'static str> {
    let (batch, count) = decode_gelf_payload(raw, max_bytes, default_service)?;
    if sink.send_logs(batch) {
        metrics
            .gelf_events
            .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
        Ok(())
    } else {
        metrics.record_backpressure_drop(source, u64::try_from(count).unwrap_or(u64::MAX), reason);
        Err("backpressure")
    }
}

async fn dispatch_gelf_tcp_blocking(
    raw: &[u8],
    max_bytes: usize,
    default_service: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    stop: &mut StreamStop,
) -> Result<(), &'static str> {
    let (batch, count) = decode_gelf_payload(raw, max_bytes, default_service)?;
    let _ = send_logs_blocking_until_shutdown(
        batch,
        count,
        "gelf_tcp",
        sink,
        metrics,
        &metrics.gelf_events,
        stop,
    )
    .await;
    Ok(())
}

fn spawn_gelf_udp(
    sock: tokio::net::UdpSocket,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    default_service: Arc<str>,
    max_bytes: usize,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
        let mut assembler = GelfChunkAssembler::new(max_bytes);
        loop {
            let n = tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = sock.recv(&mut buf) => match res {
                    Ok(n) => n,
                    Err(_) => continue,
                },
            };
            let pkt = &buf[..n];
            let payload = if pkt.len() >= 2 && pkt[0] == 0x1e && pkt[1] == 0x0f {
                match assembler.ingest(pkt) {
                    Ok(Some(data)) => data,
                    Ok(None) => continue,
                    Err(_) => {
                        metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
            } else {
                pkt.to_vec()
            };
            if let Err(err) = dispatch_gelf_bytes(
                &payload,
                max_bytes,
                &default_service,
                "gelf_udp",
                "udp_backpressure",
                &sink,
                &metrics,
            ) && err != "backpressure"
            {
                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            }
        }
    })
}

async fn run_gelf_tcp_conn<S>(
    mut stream: S,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    default_service: Arc<str>,
    max_bytes: usize,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + Unpin,
{
    let mut frame = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut dropping = false;
    let mut stop = StreamStop::new(&shutdown_rx);
    loop {
        let n = tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = stream.read(&mut chunk) => match res {
                Ok(n) => n,
                Err(_) => break,
            },
        };
        if n == 0 {
            break;
        }
        let mut slice = &chunk[..n];
        while let Some(pos) = slice.iter().position(|&b| b == 0) {
            if dropping {
                dropping = false;
            } else if frame.len().saturating_add(pos) <= max_bytes {
                frame.extend_from_slice(&slice[..pos]);
                if !frame.is_empty()
                    && dispatch_gelf_tcp_blocking(
                        &frame,
                        max_bytes,
                        &default_service,
                        &sink,
                        &metrics,
                        &mut stop,
                    )
                    .await
                    .is_err()
                {
                    metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            }
            frame.clear();
            slice = &slice[pos + 1..];
        }
        if !dropping && !slice.is_empty() {
            if frame.len().saturating_add(slice.len()) > max_bytes {
                frame.clear();
                dropping = true;
                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            } else {
                frame.extend_from_slice(slice);
            }
        }
    }
}

fn spawn_gelf_tcp(
    listener: tokio::net::TcpListener,
    tls: ReloadableServerTls,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    default_service: Arc<str>,
    max_bytes: usize,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let acc = tls.load();
                    let s = Arc::clone(&sink);
                    let m = Arc::clone(&metrics);
                    let svc = Arc::clone(&default_service);
                    let rx = shutdown_rx.clone();
                    conns.retain(|t| !t.is_finished());
                    conns.push(tokio::spawn(async move {
                        if let Some(a) = acc {
                            if let Ok(ts) = a.accept(stream).await {
                                run_gelf_tcp_conn(ts, s, m, svc, max_bytes, rx).await;
                            }
                        } else {
                            run_gelf_tcp_conn(stream, s, m, svc, max_bytes, rx).await;
                        }
                    }));
                }
            }
        }
        for mut t in conns {
            if tokio::time::timeout(Duration::from_millis(500), &mut t)
                .await
                .is_err()
            {
                t.abort();
            }
        }
    })
}

async fn handle_gelf_http(
    req: Request<Incoming>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    default_service: Arc<str>,
    max_bytes: usize,
) -> Response<Full<Bytes>> {
    if req.uri().path() != "/gelf" {
        return plain_resp(StatusCode::NOT_FOUND, "not found");
    }
    if req.method() != Method::POST {
        return plain_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let encoding = req
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let raw = match read_body_bounded(req.into_body(), max_bytes).await {
        Ok(b) => b,
        Err(status) => {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            return plain_resp(status, "invalid gelf request");
        }
    };
    let payload = if encoding.eq_ignore_ascii_case("zstd") {
        if let Ok(d) = decompress_http_body(&encoding, &raw, max_bytes) {
            d
        } else {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            return plain_resp(StatusCode::BAD_REQUEST, "decompression failed");
        }
    } else {
        raw
    };
    if let Ok((batch, count)) = decode_gelf_payload(&payload, max_bytes, &default_service) {
        if sink.send_logs(batch) {
            metrics
                .gelf_events
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
            plain_resp(StatusCode::ACCEPTED, "")
        } else {
            // HTTP returns 503 so the sender can retry (not a silent drop).
            metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
            plain_resp(StatusCode::SERVICE_UNAVAILABLE, "backpressure")
        }
    } else {
        metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
        plain_resp(StatusCode::BAD_REQUEST, "invalid gelf payload")
    }
}

/// Bind and spawn enabled `GELF` listeners (`UDP`, `TCP`, `HTTP` `POST /gelf`).
///
/// # Errors
/// Returns `std::io::Error` if any enabled address fails parsing/binding or `TLS` fails to load.
pub fn spawn_gelf_source(
    cfg: &GelfSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<GelfSourceHandle> {
    if !cfg.enabled {
        return Ok(GelfSourceHandle {
            udp_addr: None,
            tcp_addr: None,
            http_addr: None,
            udp_task: None,
            tcp_task: None,
            http_task: None,
        });
    }
    let tls = ReloadableServerTls::new(&cfg.tls, &[b"h2", b"http/1.1"])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let default_service: Arc<str> = Arc::from(cfg.default_service.as_str());
    let max_bytes = cfg.max_payload_bytes.max(1024);

    let (udp_addr, udp_task) = if cfg.udp_addr.trim().is_empty() {
        (None, None)
    } else {
        let addr = parse_socket_addr(&cfg.udp_addr, "sources.gelf.udp_addr")?;
        let sock = bind_source_udp(addr, cfg.reuse_port)?;
        let bound = sock.local_addr()?;
        let task = spawn_gelf_udp(
            sock,
            Arc::clone(&sink),
            Arc::clone(&metrics),
            Arc::clone(&default_service),
            max_bytes,
            shutdown_rx.clone(),
        );
        (Some(bound), Some(task))
    };

    let (tcp_addr, tcp_task) = if cfg.tcp_addr.trim().is_empty() {
        (None, None)
    } else {
        let addr = parse_socket_addr(&cfg.tcp_addr, "sources.gelf.tcp_addr")?;
        let listener = bind_source_tcp(addr, cfg.reuse_port)?;
        let bound = listener.local_addr()?;
        let task = spawn_gelf_tcp(
            listener,
            tls.clone(),
            Arc::clone(&sink),
            Arc::clone(&metrics),
            Arc::clone(&default_service),
            max_bytes,
            shutdown_rx.clone(),
        );
        (Some(bound), Some(task))
    };

    let (http_addr, http_task) = if cfg.http_addr.trim().is_empty() {
        (None, None)
    } else {
        let addr = parse_socket_addr(&cfg.http_addr, "sources.gelf.http_addr")?;
        let listener = bind_source_tcp(addr, cfg.reuse_port)?;
        let bound = listener.local_addr()?;
        let task = spawn_proto_http_server(listener, tls, shutdown_rx, move |req| {
            let s = Arc::clone(&sink);
            let m = Arc::clone(&metrics);
            let svc = Arc::clone(&default_service);
            Box::pin(handle_gelf_http(req, s, m, svc, max_bytes))
        });
        (Some(bound), Some(task))
    };

    Ok(GelfSourceHandle {
        udp_addr,
        tcp_addr,
        http_addr,
        udp_task,
        tcp_task,
        http_task,
    })
}

// ============================================================================
// 4. SNMP Traps v1 / v2c (Pure-Rust ASN.1 BER Decoder)
// ============================================================================

/// Declarative `[sources.snmp_trap]` configuration for `UDP` `SNMPv1` / `SNMPv2c` trap intake.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnmpTrapSourceConfig {
    pub enabled: bool,
    pub udp_addr: String,
    pub default_service: String,
    pub reuse_port: bool,
}

impl Default for SnmpTrapSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            udp_addr: String::new(),
            default_service: "snmp".to_owned(),
            reuse_port: true,
        }
    }
}

/// Handle to the running `SNMP` trap `UDP` listener task.
#[derive(Debug)]
pub struct SnmpTrapSourceHandle {
    pub udp_addr: Option<SocketAddr>,
    task: Option<JoinHandle<()>>,
}

impl SnmpTrapSourceHandle {
    /// Wait for the `SNMP` trap listener task to stop after shutdown is signaled.
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

fn read_ber_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let &tag = data.first().ok_or_else(|| "truncated BER tag".to_owned())?;
    let &len_b = data
        .get(1)
        .ok_or_else(|| "truncated BER length".to_owned())?;
    let (val_len, hdr_len) = if len_b < 0x80 {
        (usize::from(len_b), 2usize)
    } else {
        let count = usize::from(len_b & 0x7f);
        if count == 0 || count > 4 {
            return Err("unsupported BER length encoding".to_owned());
        }
        let len_bytes = data
            .get(2..2 + count)
            .ok_or_else(|| "truncated BER long length".to_owned())?;
        let mut n = 0usize;
        for &b in len_bytes {
            n = (n << 8) | usize::from(b);
        }
        (n, 2 + count)
    };
    let end = hdr_len
        .checked_add(val_len)
        .ok_or_else(|| "BER length overflow".to_owned())?;
    let val = data
        .get(hdr_len..end)
        .ok_or_else(|| "truncated BER value".to_owned())?;
    Ok((tag, val, &data[end..]))
}

fn expect_ber_tag(data: &[u8], expected: u8) -> Result<(&[u8], &[u8]), String> {
    let (tag, val, rest) = read_ber_tlv(data)?;
    if tag != expected {
        return Err(format!(
            "unexpected BER tag 0x{tag:02x}, expected 0x{expected:02x}"
        ));
    }
    Ok((val, rest))
}

fn decode_ber_i64(val: &[u8]) -> Result<i64, String> {
    if val.is_empty() || val.len() > 8 {
        return Err("invalid BER integer length".to_owned());
    }
    let fill = if val[0] & 0x80 != 0 { 0xffu8 } else { 0x00u8 };
    let mut buf = [fill; 8];
    let start = 8 - val.len();
    buf[start..].copy_from_slice(val);
    Ok(i64::from_be_bytes(buf))
}

fn decode_ber_u64(val: &[u8]) -> Result<u64, String> {
    if val.is_empty() {
        return Err("empty BER unsigned integer".to_owned());
    }
    let trimmed = if val.len() > 1 && val[0] == 0x00 {
        &val[1..]
    } else {
        val
    };
    if trimmed.len() > 8 {
        return Err("BER unsigned integer overflows u64".to_owned());
    }
    let mut buf = [0u8; 8];
    let start = 8 - trimmed.len();
    buf[start..].copy_from_slice(trimmed);
    Ok(u64::from_be_bytes(buf))
}

fn read_oid_subid(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut value = 0u64;
    let mut seen = false;
    while let Some(&b) = data.get(*pos) {
        *pos += 1;
        seen = true;
        value = value
            .checked_mul(128)
            .and_then(|v| v.checked_add(u64::from(b & 0x7f)))
            .ok_or_else(|| "OID sub-identifier overflow".to_owned())?;
        if b & 0x80 == 0 {
            return Ok(value);
        }
    }
    if seen {
        Err("truncated OID sub-identifier".to_owned())
    } else {
        Err("empty OID".to_owned())
    }
}

fn decode_ber_oid(val: &[u8]) -> Result<String, String> {
    let mut pos = 0usize;
    let first = read_oid_subid(val, &mut pos)?;
    let (arc0, arc1) = if first < 40 {
        (0u64, first)
    } else if first < 80 {
        (1u64, first - 40)
    } else {
        (2u64, first - 80)
    };
    let mut out = format!("{arc0}.{arc1}");
    while pos < val.len() {
        let sub = read_oid_subid(val, &mut pos)?;
        let _ = write!(out, ".{sub}");
    }
    Ok(out)
}

fn format_hex_prefixed(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2 + 2);
    s.push_str("0x");
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn write_ber_value_json(tag: u8, val: &[u8], out: &mut String) -> Result<(), String> {
    match tag {
        0x02 => {
            let n = decode_ber_i64(val)?;
            let _ = write!(out, "{n}");
        }
        0x04 => {
            let printable = std::str::from_utf8(val).ok().filter(|s| {
                s.chars()
                    .all(|c| !c.is_control() || matches!(c, '\t' | '\r' | '\n'))
            });
            if let Some(s) = printable {
                push_json_str(out, s);
            } else {
                push_json_str(out, &format_hex_prefixed(val));
            }
        }
        0x05 => out.push_str("null"),
        0x06 => push_json_str(out, &decode_ber_oid(val)?),
        0x40 => {
            if val.len() != 4 {
                return Err("invalid SNMP IpAddress length".to_owned());
            }
            let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
            push_json_str(out, &ip.to_string());
        }
        0x41..=0x43 | 0x46 => {
            let n = decode_ber_u64(val)?;
            let _ = write!(out, "{n}");
        }
        0x44 => push_json_str(out, &format_hex_prefixed(val)),
        _ => return Err(format!("unsupported BER varbind tag 0x{tag:02x}")),
    }
    Ok(())
}

fn write_snmp_varbinds(data: &[u8], out: &mut String) -> Result<(), String> {
    let (mut rem, tail) = expect_ber_tag(data, 0x30)?;
    if !tail.is_empty() {
        return Err("trailing bytes after SNMP VarBindList".to_owned());
    }
    out.push('{');
    let mut count = 0usize;
    while !rem.is_empty() {
        if count >= MAX_SNMP_VARBINDS {
            return Err("SNMP VarBind count exceeds limit".to_owned());
        }
        let (vb, next) = expect_ber_tag(rem, 0x30)?;
        rem = next;
        let (oid_bytes, val_tlv) = expect_ber_tag(vb, 0x06)?;
        let oid = decode_ber_oid(oid_bytes)?;
        let (vtag, vval, vrest) = read_ber_tlv(val_tlv)?;
        if !vrest.is_empty() {
            return Err("trailing bytes inside SNMP VarBind".to_owned());
        }
        if count > 0 {
            out.push(',');
        }
        push_json_str(out, &oid);
        out.push(':');
        write_ber_value_json(vtag, vval, out)?;
        count += 1;
    }
    out.push('}');
    Ok(())
}

fn decode_snmp_v1_pdu(community: &str, pdu: &[u8]) -> Result<String, String> {
    let (ent_b, r) = expect_ber_tag(pdu, 0x06)?;
    let enterprise = decode_ber_oid(ent_b)?;
    let (ip_b, r) = expect_ber_tag(r, 0x40)?;
    if ip_b.len() != 4 {
        return Err("invalid SNMPv1 agent address length".to_owned());
    }
    let agent = Ipv4Addr::new(ip_b[0], ip_b[1], ip_b[2], ip_b[3]);
    let (gen_b, r) = expect_ber_tag(r, 0x02)?;
    let generic = decode_ber_i64(gen_b)?;
    let (spec_b, r) = expect_ber_tag(r, 0x02)?;
    let specific = decode_ber_i64(spec_b)?;
    let (ticks_b, r) = expect_ber_tag(r, 0x43)?;
    let ticks = decode_ber_u64(ticks_b)?;

    let mut out = String::from("{\"version\":\"v1\",\"community\":");
    push_json_str(&mut out, community);
    out.push_str(",\"pdu_type\":\"trap_v1\",\"enterprise_oid\":");
    push_json_str(&mut out, &enterprise);
    out.push_str(",\"agent_addr\":");
    push_json_str(&mut out, &agent.to_string());
    let _ = write!(
        out,
        ",\"generic_trap\":{generic},\"specific_trap\":{specific},\"time_ticks\":{ticks},\"varbinds\":"
    );
    write_snmp_varbinds(r, &mut out)?;
    out.push('}');
    Ok(out)
}

fn decode_snmp_v2_pdu(community: &str, pdu_type: &str, pdu: &[u8]) -> Result<String, String> {
    let (req_b, r) = expect_ber_tag(pdu, 0x02)?;
    let req_id = decode_ber_i64(req_b)?;
    let (status_b, r) = expect_ber_tag(r, 0x02)?;
    let err_status = decode_ber_i64(status_b)?;
    let (index_b, r) = expect_ber_tag(r, 0x02)?;
    let err_index = decode_ber_i64(index_b)?;

    let mut out = String::from("{\"version\":\"v2c\",\"community\":");
    push_json_str(&mut out, community);
    let _ = write!(
        out,
        ",\"pdu_type\":\"{pdu_type}\",\"request_id\":{req_id},\"error_status\":{err_status},\"error_index\":{err_index},\"varbinds\":"
    );
    write_snmp_varbinds(r, &mut out)?;
    out.push('}');
    Ok(out)
}

/// Decode an `ASN.1` `BER`-encoded `SNMPv1` trap (`0xA4`) or `SNMPv2c` trap/inform (`0xA7`/`0xA6`)
/// into a structured `JSON` string.
///
/// # Errors
/// Returns an error string on truncated/malformed `BER`, unsupported version or PDU tag,
/// invalid `OID`/`IpAddress`, or excessive `VarBind` count.
pub fn decode_snmp_trap_ber(raw: &[u8]) -> Result<String, String> {
    let (msg, trailing) = expect_ber_tag(raw, 0x30)?;
    if !trailing.is_empty() {
        return Err("trailing bytes after SNMP message".to_owned());
    }
    let (ver_b, r) = expect_ber_tag(msg, 0x02)?;
    let version = decode_ber_i64(ver_b)?;
    let (comm_b, r) = expect_ber_tag(r, 0x04)?;
    let community = String::from_utf8_lossy(comm_b);
    let (pdu_tag, pdu_val, pdu_rest) = read_ber_tlv(r)?;
    if !pdu_rest.is_empty() {
        return Err("trailing bytes after SNMP PDU".to_owned());
    }
    match (version, pdu_tag) {
        (0, 0xA4) => decode_snmp_v1_pdu(&community, pdu_val),
        (1, 0xA7) => decode_snmp_v2_pdu(&community, "trap_v2c", pdu_val),
        (1, 0xA6) => decode_snmp_v2_pdu(&community, "inform_v2c", pdu_val),
        (0 | 1, _) => Err(format!("unsupported SNMP PDU tag 0x{pdu_tag:02x}")),
        _ => Err(format!("unsupported SNMP version {version}")),
    }
}

/// Bind and spawn the `UDP` `SNMP` trap receiver emitting structured `JSON` `OTLP` log records.
///
/// # Errors
/// Returns `std::io::Error` if enabled with an invalid bind address or socket bind fails.
pub fn spawn_snmp_trap_source(
    cfg: &SnmpTrapSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<SnmpTrapSourceHandle> {
    if !cfg.enabled || cfg.udp_addr.trim().is_empty() {
        return Ok(SnmpTrapSourceHandle {
            udp_addr: None,
            task: None,
        });
    }
    let addr = parse_socket_addr(&cfg.udp_addr, "sources.snmp_trap.udp_addr")?;
    let sock = bind_source_udp(addr, cfg.reuse_port)?;
    let bound = sock.local_addr()?;
    let default_service: Arc<str> = Arc::from(cfg.default_service.as_str());

    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_PACKET_BYTES];
        loop {
            let (n, peer) = tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = sock.recv_from(&mut buf) => match res {
                    Ok(pair) => pair,
                    Err(_) => continue,
                },
            };
            match decode_snmp_trap_ber(&buf[..n]) {
                Ok(json) => {
                    let peer_s = peer.to_string();
                    let svc = if default_service.is_empty() {
                        "snmp"
                    } else {
                        &default_service
                    };
                    let mut enc = OtlpLogBatchEncoder::new("hallow.source.snmp");
                    enc.push_record(
                        svc.as_bytes(),
                        0,
                        9,
                        b"INFO",
                        json.as_bytes(),
                        &[(b"snmp.peer", peer_s.as_bytes())],
                    );
                    if let Some((batch, cnt)) = enc.finish() {
                        if sink.send_logs(batch) {
                            metrics.snmp_traps.fetch_add(
                                u64::try_from(cnt).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                        } else {
                            metrics.record_backpressure_drop(
                                "snmp_udp",
                                u64::try_from(cnt).unwrap_or(u64::MAX),
                                "udp_backpressure",
                            );
                        }
                    }
                }
                Err(_) => {
                    metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    Ok(SnmpTrapSourceHandle {
        udp_addr: Some(bound),
        task: Some(task),
    })
}

// ============================================================================
// 5. Windows Event Forwarding (WEF / EVTX XML) Pure-Rust Scanner
// ============================================================================

fn contains_xml_bomb_marker(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    bytes
        .windows(8)
        .any(|w| w.eq_ignore_ascii_case(b"<!entity"))
        || bytes
            .windows(9)
            .any(|w| w.eq_ignore_ascii_case(b"<!doctype"))
}

fn unescape_xml(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            let ent = &after[..semi];
            let decoded = match ent {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn extract_xml_attr(tag_attrs: &str, name: &str) -> Option<String> {
    let mut rest = tag_attrs;
    while let Some(eq_idx) = rest.find('=') {
        let key = rest[..eq_idx].split_ascii_whitespace().next_back()?;
        let after_eq = rest[eq_idx + 1..].trim_start();
        let quote = after_eq.as_bytes().first().copied()?;
        if quote != b'"' && quote != b'\'' {
            rest = after_eq;
            continue;
        }
        let val_start = &after_eq[1..];
        let close = val_start.find(char::from(quote))?;
        let val = &val_start[..close];
        if key == name || key.rsplit_once(':').is_some_and(|(_, local)| local == name) {
            return Some(unescape_xml(val));
        }
        rest = &val_start[close + 1..];
    }
    None
}

fn find_next_element<'a>(xml: &'a str, local_name: &str) -> Option<(&'a str, &'a str, &'a str)> {
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find('<') {
        let lt = pos + rel;
        let after_lt = &xml[lt + 1..];
        if after_lt.starts_with('/') || after_lt.starts_with('!') || after_lt.starts_with('?') {
            pos = lt + 1;
            continue;
        }
        let name_end = after_lt
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(after_lt.len());
        let full_name = &after_lt[..name_end];
        let local = full_name.rsplit_once(':').map_or(full_name, |(_, loc)| loc);
        if local != local_name {
            pos = lt + 1;
            continue;
        }
        let tag_rest = &after_lt[name_end..];
        let gt_rel = tag_rest.find('>')?;
        let raw_attrs = &tag_rest[..gt_rel];
        let after_open = &tag_rest[gt_rel + 1..];
        if let Some(stripped) = raw_attrs.trim_end().strip_suffix('/') {
            return Some((stripped, "", after_open));
        }
        let close_tok = format!("</{full_name}>");
        let close_idx = after_open.find(&close_tok)?;
        let inner = &after_open[..close_idx];
        let tail = &after_open[close_idx + close_tok.len()..];
        return Some((raw_attrs, inner, tail));
    }
    None
}

const fn windows_level_to_otlp(level: u8) -> (u8, &'static [u8]) {
    match level {
        1 => (21, b"FATAL"),
        2 => (17, b"ERROR"),
        3 => (13, b"WARN"),
        5 => (5, b"DEBUG"),
        _ => (9, b"INFO"),
    }
}

fn days_from_civil(year: i64, month: u64, day: u64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = u64::try_from(y - era * 400).ok()?;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let doe_i = i64::try_from(doe).ok()?;
    Some(era * 146_097 + doe_i - 719_468)
}

fn parse_rfc3339_utc_ns(raw: &str) -> u64 {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 19 || !b[..19].is_ascii() {
        return 0;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return 0;
    }
    let (Ok(year), Ok(month), Ok(day), Ok(hour), Ok(min), Ok(sec)) = (
        s[0..4].parse::<i64>(),
        s[5..7].parse::<u64>(),
        s[8..10].parse::<u64>(),
        s[11..13].parse::<u64>(),
        s[14..16].parse::<u64>(),
        s[17..19].parse::<u64>(),
    ) else {
        return 0;
    };
    if hour > 23 || min > 59 || sec > 59 {
        return 0;
    }
    let Some(days) = days_from_civil(year, month, day) else {
        return 0;
    };
    if days < 0 {
        return 0;
    }
    let mut frac_ns = 0u64;
    if let Some(after_dot) = s.get(19..).and_then(|r| r.strip_prefix('.')) {
        let mut scale = 100_000_000u64;
        for ch in after_dot.bytes() {
            if !ch.is_ascii_digit() {
                break;
            }
            if scale > 0 {
                frac_ns += u64::from(ch - b'0') * scale;
                scale /= 10;
            }
        }
    }
    let secs = u64::try_from(days)
        .unwrap_or(0)
        .saturating_mul(86_400)
        .saturating_add(hour * 3_600 + min * 60 + sec);
    secs.saturating_mul(1_000_000_000).saturating_add(frac_ns)
}

fn parse_wef_event(event_xml: &str, default_service: &str, enc: &mut OtlpLogBatchEncoder) {
    let provider = find_next_element(event_xml, "Provider")
        .and_then(|(attrs, _, _)| extract_xml_attr(attrs, "Name"))
        .unwrap_or_default();
    let event_id = find_next_element(event_xml, "EventID")
        .map(|(_, inner, _)| unescape_xml(inner.trim()))
        .unwrap_or_default();
    let level_num = find_next_element(event_xml, "Level")
        .and_then(|(_, inner, _)| inner.trim().parse::<u8>().ok())
        .unwrap_or(4);
    let time_created = find_next_element(event_xml, "TimeCreated")
        .and_then(|(attrs, _, _)| extract_xml_attr(attrs, "SystemTime"))
        .unwrap_or_default();
    let channel = find_next_element(event_xml, "Channel")
        .map(|(_, inner, _)| unescape_xml(inner.trim()))
        .unwrap_or_default();
    let computer = find_next_element(event_xml, "Computer")
        .map(|(_, inner, _)| unescape_xml(inner.trim()))
        .unwrap_or_default();

    let mut data_fields: Vec<(String, String)> = Vec::new();
    if let Some((_, ed_inner, _)) = find_next_element(event_xml, "EventData") {
        let mut rem = ed_inner;
        let mut idx = 0usize;
        while let Some((attrs, inner, tail)) = find_next_element(rem, "Data") {
            if data_fields.len() >= MAX_WEF_DATA_FIELDS {
                break;
            }
            let key = extract_xml_attr(attrs, "Name").unwrap_or_else(|| format!("data_{idx}"));
            let val = unescape_xml(inner.trim());
            data_fields.push((key, val));
            rem = tail;
            idx += 1;
        }
    }

    let mut body = String::from("{\"provider\":");
    push_json_str(&mut body, &provider);
    body.push_str(",\"event_id\":");
    push_json_str(&mut body, &event_id);
    let _ = write!(body, ",\"level\":{level_num},\"time_created\":");
    push_json_str(&mut body, &time_created);
    body.push_str(",\"channel\":");
    push_json_str(&mut body, &channel);
    body.push_str(",\"computer\":");
    push_json_str(&mut body, &computer);
    body.push_str(",\"event_data\":{");
    for (i, (k, v)) in data_fields.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        push_json_str(&mut body, k);
        body.push(':');
        push_json_str(&mut body, v);
    }
    body.push_str("}}");

    let (sev_num, sev_text) = windows_level_to_otlp(level_num);
    let ts_ns = parse_rfc3339_utc_ns(&time_created);
    let svc = if default_service.is_empty() {
        "wef"
    } else {
        default_service
    };
    let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(4);
    if !provider.is_empty() {
        attrs.push((b"wef.provider", provider.as_bytes()));
    }
    if !event_id.is_empty() {
        attrs.push((b"wef.event_id", event_id.as_bytes()));
    }
    if !channel.is_empty() {
        attrs.push((b"wef.channel", channel.as_bytes()));
    }
    if !computer.is_empty() {
        attrs.push((b"wef.computer", computer.as_bytes()));
    }
    enc.push_record(
        svc.as_bytes(),
        ts_ns,
        sev_num,
        sev_text,
        body.as_bytes(),
        &attrs,
    );
}

/// Parse single `<Event>`, `<Events>`, or `WinRM`/`SOAP`-wrapped Windows Event Forwarding `XML`
/// into an `OTLP` `ExportLogsServiceRequest` wire batch and event count.
pub fn decode_wef_xml_events(raw: &[u8], default_service: &str) -> Option<(Bytes, usize)> {
    let xml = std::str::from_utf8(raw).ok()?;
    if xml.trim().is_empty() || contains_xml_bomb_marker(xml) {
        return None;
    }
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.wef");
    let mut rem = xml;
    let mut count = 0usize;
    while let Some((_, inner, tail)) = find_next_element(rem, "Event") {
        if count >= MAX_WEF_EVENTS {
            break;
        }
        parse_wef_event(inner, default_service, &mut enc);
        rem = tail;
        count += 1;
    }
    enc.finish()
}

// ============================================================================
// Tests (Live Socket & Protocol Edge-Case Coverage)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{scan_export_logs_request, scan_export_metrics_request};
    use flate2::Compression;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use tokio::net::{TcpListener, UdpSocket};

    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
        metrics: Mutex<Vec<Bytes>>,
        reject: AtomicBool,
    }

    impl CaptureSink {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                logs: Mutex::new(Vec::new()),
                metrics: Mutex::new(Vec::new()),
                reject: AtomicBool::new(false),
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
        fn send_metrics(&self, otlp_payload: Bytes) -> bool {
            if self.reject.load(Ordering::Relaxed) {
                return false;
            }
            self.metrics.lock().unwrap().push(otlp_payload);
            true
        }
    }

    async fn http_raw(
        addr: SocketAddr,
        method: &str,
        path: &str,
        content_encoding: Option<&str>,
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        if let Some(enc) = content_encoding {
            let _ = write!(req, "Content-Encoding: {enc}\r\n");
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status = text
            .split_ascii_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, text)
    }

    fn ber_wrap(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if payload.len() < 0x80 {
            out.push(u8::try_from(payload.len()).unwrap());
        } else if payload.len() <= 0xff {
            out.push(0x81);
            out.push(u8::try_from(payload.len()).unwrap());
        } else {
            out.push(0x82);
            let len_b = u16::try_from(payload.len()).unwrap().to_be_bytes();
            out.extend_from_slice(&len_b);
        }
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn nats_source_handles_handshake_ping_msg_hmsg_and_publish_batch() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker_addr = listener.local_addr().unwrap();
        let observed = Arc::new(Mutex::new(Vec::<String>::new()));
        let obs_srv = Arc::clone(&observed);

        let broker = tokio::spawn(async move {
            // Connection 1: subscriber
            let (sock1, _) = listener.accept().await.unwrap();
            let mut c1 = NatsConn::new(Box::new(sock1));
            c1.write_all_flush(b"PING\r\nINFO {\"server_id\":\"mock\"}\r\n")
                .await
                .unwrap();
            let pong0 = c1.read_line(4096).await.unwrap().unwrap();
            assert_eq!(pong0, "PONG");
            let connect = c1.read_line(4096).await.unwrap().unwrap();
            let sub1 = c1.read_line(4096).await.unwrap().unwrap();
            let sub2 = c1.read_line(4096).await.unwrap().unwrap();
            obs_srv.lock().unwrap().extend([connect, sub1, sub2]);

            c1.write_all_flush(
                b"PING\r\nMSG app.logs 1 reply.inbox 5\r\nhello\r\nHMSG app.hdr 2 15 20\r\nNATS/1.0\r\nX:1\r\nworld\r\n+OK\r\nGARBAGE\r\n",
            )
            .await
            .unwrap();
            let pong = c1.read_line(4096).await.unwrap().unwrap();
            assert_eq!(pong, "PONG");

            // Connection 2: a publisher (keep c1 alive so subscriber doesn't reconnect)
            let (sock2, _) = listener.accept().await.unwrap();
            let mut c2 = NatsConn::new(Box::new(sock2));
            c2.write_all_flush(b"INFO {\"server_id\":\"mock\",\"max_payload\":2048}\r\n")
                .await
                .unwrap();
            let p_conn = c2.read_line(4096).await.unwrap().unwrap();
            let p_hdr = c2.read_line(4096).await.unwrap().unwrap();
            let nbytes: usize = p_hdr
                .split_ascii_whitespace()
                .last()
                .unwrap()
                .parse()
                .unwrap();
            let p_body = c2.read_payload_crlf(nbytes).await.unwrap();
            assert_eq!(c2.read_line(4096).await.unwrap().unwrap(), "PING");
            c2.write_all_flush(b"+OK\r\nPING\r\nPONG\r\n")
                .await
                .unwrap();
            assert_eq!(c2.read_line(4096).await.unwrap().unwrap(), "PONG");
            // Another message is not allowed.
            c2.read_line(4096).await.unwrap().unwrap();
            c2.write_all_flush(b"-ERR 'Permissions Violation for Publish'\r\nPONG\r\n")
                .await
                .unwrap();
            obs_srv.lock().unwrap().push(p_conn);
            obs_srv.lock().unwrap().push(p_hdr);
            obs_srv
                .lock()
                .unwrap()
                .push(String::from_utf8(p_body).unwrap());
            drop(c1);
        });

        let sink = CaptureSink::new();
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = NatsSourceConfig {
            enabled: true,
            addr: broker_addr.to_string(),
            subjects: vec!["app.logs".to_owned(), "app.hdr".to_owned()],
            queue_group: "workers".to_owned(),
            auth_token: "secret-tok".to_owned(),
            username: "alice".to_owned(),
            password: "pw".to_owned(),
            default_service: "nats-svc".to_owned(),
            ..Default::default()
        };
        let handle = spawn_nats_source(&cfg, sink.clone(), Arc::clone(&metrics), rx).unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            while metrics.nats_messages.load(Ordering::Relaxed) < 2
                || metrics.rejected_bad_payload.load(Ordering::Relaxed) < 1
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let addr = broker_addr.to_string();
        let mut publisher = NatsPublisher::connect(NatsServer {
            addr: &addr,
            token: Some("pub-tok"),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(publisher.max_payload, 2048);
        let wait = Duration::from_secs(2);
        let body = "{\"body\":\"boom\"}";
        let command = format!("PUB out.logs {}\r\n{body}\r\n", body.len());
        publisher.publish(command.as_bytes(), wait).await.unwrap();
        let refused = publisher.publish(command.as_bytes(), wait).await;
        assert!(refused.unwrap_err().contains("Permissions Violation"));

        let _ = tx.send(true);
        handle.join().await;
        broker.await.unwrap();

        {
            let obs = observed.lock().unwrap();
            assert!(obs[0].contains("\"auth_token\":\"secret-tok\""));
            assert!(obs[0].contains("\"user\":\"alice\""));
            assert_eq!(obs[1], "SUB app.logs workers 1");
            assert_eq!(obs[2], "SUB app.hdr workers 2");
            assert!(obs[3].contains("\"auth_token\":\"pub-tok\""));
            assert!(obs[4].starts_with("PUB out.logs "));
            assert!(obs[5].contains("\"body\":\"boom\""));
        }

        let mut bodies = Vec::new();
        {
            let captured = sink.logs.lock().unwrap();
            for b in captured.iter() {
                let _ = scan_export_logs_request(b, |rec| {
                    bodies.push(String::from_utf8_lossy(rec.body).into_owned());
                })
                .unwrap();
            }
        }
        assert_eq!(bodies, vec!["hello", "world"]);

        // Validation & empty-batch & disabled edge cases
        let (_tx2, rx2) = watch::channel(false);
        assert!(
            spawn_nats_source(
                &NatsSourceConfig::default(),
                sink.clone(),
                metrics.clone(),
                rx2.clone()
            )
            .unwrap()
            .task
            .is_none()
        );
        assert!(
            spawn_nats_source(
                &NatsSourceConfig {
                    enabled: true,
                    addr: String::new(),
                    subjects: vec!["a".to_owned()],
                    ..Default::default()
                },
                sink.clone(),
                metrics.clone(),
                rx2.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_nats_source(
                &NatsSourceConfig {
                    enabled: true,
                    subjects: Vec::new(),
                    ..Default::default()
                },
                sink.clone(),
                metrics.clone(),
                rx2.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_nats_source(
                &NatsSourceConfig {
                    enabled: true,
                    subjects: vec!["bad\r\nsubj".to_owned()],
                    ..Default::default()
                },
                sink.clone(),
                metrics.clone(),
                rx2.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_nats_source(
                &NatsSourceConfig {
                    enabled: true,
                    subjects: vec!["ok".to_owned()],
                    queue_group: "bad group".to_owned(),
                    ..Default::default()
                },
                sink,
                metrics,
                rx2,
            )
            .is_err()
        );
        assert!(parse_nats_msg_header("MSG a 1").is_err());
        assert!(parse_nats_hmsg_header("HMSG a 1 20 10").is_err());
        assert!(parse_nats_hmsg_header("HMSG a 1 r 5 9").is_ok());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn influx_http_and_graphite_tcp_live_roundtrip_and_parsers() {
        let influx = concat!(
            "# comment\n",
            "\n",
            "cpu,host=srv\\ 1,env=prod value=0.75,cores=8i,seq=9u,active=true,off=f,note=\"hi, \\\"ok\\\"\" 1700000000000000000\n",
            "mem,host=n1 used=512.5\n",
            "bad_no_fields\n",
            "bad_tag,konly v=1\n",
            "bad_num v=nan\n",
            "bad_ts v=1 -5\n",
        );
        let (wire, bad) = decode_influx_line_protocol(influx.as_bytes(), "inf-svc");
        let (bytes, count) = wire.unwrap();
        assert_eq!(count, 6);
        assert_eq!(bad, 4);
        let stats = scan_export_metrics_request(&bytes, |_| {}).unwrap();
        assert_eq!(stats.datapoints_scanned, 6);
        assert_eq!(decode_influx_line_protocol(&[0xff], "s"), (None, 1));
        for (query, time) in [
            ("db=x&precision=s", "1700000000"),
            ("precision=ms", "1700000000000"),
            ("precision=us&db=x", "1700000000000000"),
            ("db=x", "1700000000000000000"),
        ] {
            let line = format!("cpu value=1 {time}");
            let (wire, bad) = decode_influx_write(line.as_bytes(), query, "s");
            assert_eq!(bad, 0);
            let points = crate::destinations::extract_otlp_metrics(&wire.unwrap().0);
            assert_eq!(points[0].timestamp_ns, 1_700_000_000_000_000_000, "{query}");
        }
        assert_eq!(decode_graphite_plaintext(&[0xff], "s"), (None, 1));
        let (g_wire, g_bad) = decode_graphite_plaintext(
            b"# c\n\nsys.cpu;env=prod;region=us 0.42 1700000001\nsys.mem 128\nbad\nbad;tag 1\nbad2 nan\nbad3 1 -2\n",
            "gr-svc",
        );
        assert_eq!(g_bad, 4);
        assert_eq!(g_wire.unwrap().1, 2);

        let sink = CaptureSink::new();
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = MetricsLineSourceConfig {
            enabled: true,
            http_addr: "127.0.0.1:0".to_owned(),
            graphite_tcp_addr: "127.0.0.1:0".to_owned(),
            default_service: "ml".to_owned(),
            reuse_port: false,
            ..Default::default()
        };
        let handle =
            spawn_metrics_line_source(&cfg, sink.clone(), Arc::clone(&metrics), rx).unwrap();
        let http_addr = handle.http_addr.unwrap();
        let gr_addr = handle.graphite_tcp_addr.unwrap();

        assert_eq!(http_raw(http_addr, "GET", "/ping", None, b"").await.0, 204);
        assert_eq!(
            http_raw(http_addr, "GET", "/health", None, b"").await.0,
            200
        );
        assert_eq!(http_raw(http_addr, "GET", "/write", None, b"").await.0, 405);
        assert_eq!(http_raw(http_addr, "POST", "/nope", None, b"").await.0, 404);
        assert_eq!(
            http_raw(http_addr, "POST", "/write", None, b"bad_only")
                .await
                .0,
            400
        );
        assert_eq!(
            http_raw(http_addr, "POST", "/write", Some("gzip"), b"not-gz")
                .await
                .0,
            400
        );

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(b"disk,dev=sda1 free=99i 1700000000\n")
            .unwrap();
        let gz_body = gz.finish().unwrap();
        assert_eq!(
            http_raw(
                http_addr,
                "POST",
                "/api/v2/write?precision=s",
                Some("gzip"),
                &gz_body
            )
            .await
            .0,
            204
        );
        sink.reject.store(true, Ordering::Relaxed);
        assert_eq!(
            http_raw(http_addr, "POST", "/write?precision=ms", None, b"a v=1 100")
                .await
                .0,
            503
        );
        sink.reject.store(false, Ordering::Relaxed);

        let mut tcp = TcpStream::connect(gr_addr).await.unwrap();
        tcp.write_all(b"app.req;env=dev 12 ").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        tcp.write_all(b"1700000005\napp.err 3").await.unwrap();
        drop(tcp);

        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.influx_graphite_samples.load(Ordering::Relaxed) < 3 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let _ = tx.send(true);
        handle.join().await;

        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);
        assert!(metrics.rejected_bad_payload.load(Ordering::Relaxed) >= 2);
        assert_eq!(
            spawn_metrics_line_source(
                &MetricsLineSourceConfig::default(),
                sink,
                metrics,
                watch::channel(false).1
            )
            .unwrap()
            .http_addr,
            None
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn gelf_udp_chunked_gzip_tcp_and_http_roundtrip_and_limits() {
        let sample = br#"{"version":"1.1","host":"web-1","short_message":"login ok","full_message":"user logged in","timestamp":1700000000.25,"level":3,"_user":"alice","_id":"ignored"}"#;
        let (wire, cnt) = decode_gelf_payload(sample, 4096, "gelf-svc").unwrap();
        assert_eq!(cnt, 1);
        let mut saw_body = String::new();
        let mut saw_sev = 0u8;
        let _ = scan_export_logs_request(&wire, |r| {
            saw_body = String::from_utf8_lossy(r.body).into_owned();
            saw_sev = r.severity_number;
        })
        .unwrap();
        assert_eq!(saw_body, "login ok");
        assert_eq!(saw_sev, 17);

        // Zlib + bomb/error checks
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::fast());
        zl.write_all(sample).unwrap();
        let zl_bytes = zl.finish().unwrap();
        assert!(decode_gelf_payload(&zl_bytes, 4096, "g").is_ok());
        assert!(decode_gelf_payload(&zl_bytes, 16, "g").is_err());
        assert!(decode_gelf_payload(b"", 4096, "g").is_err());
        assert!(decode_gelf_payload(b"{}", 4096, "g").is_err());
        assert!(decode_gelf_payload(b"not-json", 4096, "g").is_err());

        // Gzip bomb check
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(sample).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert!(decode_gelf_payload(&gz_bytes, 16, "g").is_err());
        assert_eq!(gelf_syslog_level_to_otlp(0).0, 21);
        assert_eq!(gelf_syslog_level_to_otlp(4).0, 13);
        assert_eq!(gelf_syslog_level_to_otlp(7).0, 5);
        assert_eq!(gelf_syslog_level_to_otlp(6).0, 9);

        // Assembler validation
        let mut asm = GelfChunkAssembler::new(20);
        assert!(asm.ingest(&[0x1e, 0x0f, 1]).is_err());
        assert!(
            asm.ingest(&[0x1e, 0x0f, 1, 2, 3, 4, 5, 6, 7, 8, 2, 2])
                .is_err()
        );
        assert!(
            asm.ingest(&[0x1e, 0x0f, 1, 2, 3, 4, 5, 6, 7, 8, 0, 2, b'a'])
                .unwrap()
                .is_none()
        );
        assert!(
            asm.ingest(&[0x1e, 0x0f, 1, 2, 3, 4, 5, 6, 7, 8, 1, 3, b'b'])
                .is_err()
        );

        let sink = CaptureSink::new();
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = GelfSourceConfig {
            enabled: true,
            udp_addr: "127.0.0.1:0".to_owned(),
            tcp_addr: "127.0.0.1:0".to_owned(),
            http_addr: "127.0.0.1:0".to_owned(),
            max_payload_bytes: 8192,
            default_service: "gelf".to_owned(),
            reuse_port: false,
            ..Default::default()
        };
        let handle = spawn_gelf_source(&cfg, sink.clone(), Arc::clone(&metrics), rx).unwrap();
        let udp_addr = handle.udp_addr.unwrap();
        let tcp_addr = handle.tcp_addr.unwrap();
        let http_addr = handle.http_addr.unwrap();

        // UDP chunked gzip out-of-order (3 chunks) + duplicate chunk
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mid = gz_bytes.len() / 3;
        let parts = [
            &gz_bytes[..mid],
            &gz_bytes[mid..mid * 2],
            &gz_bytes[mid * 2..],
        ];
        for seq in [2u8, 0u8, 0u8, 1u8] {
            let mut pkt = vec![0x1e, 0x0f, 10, 20, 30, 40, 50, 60, 70, 80, seq, 3];
            pkt.extend_from_slice(parts[usize::from(seq)]);
            client.send_to(&pkt, udp_addr).await.unwrap();
        }
        client.send_to(sample, udp_addr).await.unwrap();

        // TCP null-delimited frame
        let mut tcp = TcpStream::connect(tcp_addr).await.unwrap();
        tcp.write_all(sample).await.unwrap();
        tcp.write_all(&[0]).await.unwrap();
        tcp.write_all(b"not-json\0").await.unwrap();

        // HTTP endpoints
        assert_eq!(http_raw(http_addr, "GET", "/gelf", None, b"").await.0, 405);
        assert_eq!(http_raw(http_addr, "POST", "/bad", None, b"").await.0, 404);
        assert_eq!(
            http_raw(http_addr, "POST", "/gelf", None, b"bad").await.0,
            400
        );
        assert_eq!(
            http_raw(http_addr, "POST", "/gelf", None, sample).await.0,
            202
        );
        let zstd_body = zstd::bulk::compress(sample, 1).unwrap();
        assert_eq!(
            http_raw(http_addr, "POST", "/gelf", Some("zstd"), &zstd_body)
                .await
                .0,
            202
        );
        assert_eq!(
            http_raw(http_addr, "POST", "/gelf", None, &vec![b'a'; 9000])
                .await
                .0,
            413
        );

        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.gelf_events.load(Ordering::Relaxed) < 5 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        sink.reject.store(true, Ordering::Relaxed);
        assert_eq!(
            http_raw(http_addr, "POST", "/gelf", None, sample).await.0,
            503
        );

        let _ = tx.send(true);
        handle.join().await;
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);
        assert!(metrics.rejected_bad_payload.load(Ordering::Relaxed) >= 2);
        assert_eq!(
            spawn_gelf_source(
                &GelfSourceConfig::default(),
                sink,
                metrics,
                watch::channel(false).1
            )
            .unwrap()
            .udp_addr,
            None
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn snmp_v1_v2c_ber_decoder_and_live_udp_listener() {
        // SNMPv1 Trap-PDU (0xA4)
        let mut vb1 = Vec::new();
        vb1.extend_from_slice(&ber_wrap(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0xbf, 0x08]));
        vb1.extend_from_slice(&ber_wrap(0x04, b"linkDown"));
        let mut vb2 = Vec::new();
        vb2.extend_from_slice(&ber_wrap(0x06, &[0x2b, 0x06, 0x01, 0x01]));
        vb2.extend_from_slice(&ber_wrap(0x46, &[0x00, 0x80, 0, 0, 0, 0, 0, 0, 1]));
        let mut vb3 = Vec::new();
        vb3.extend_from_slice(&ber_wrap(0x06, &[0x58, 0x01])); // arc 2.8
        vb3.extend_from_slice(&ber_wrap(0x02, &[0xd6])); // -42
        let mut vb4 = Vec::new();
        vb4.extend_from_slice(&ber_wrap(0x06, &[0x01, 0x02]));
        vb4.extend_from_slice(&ber_wrap(0x05, &[]));
        let mut vb5 = Vec::new();
        vb5.extend_from_slice(&ber_wrap(0x06, &[0x01, 0x03]));
        vb5.extend_from_slice(&ber_wrap(0x40, &[10, 0, 0, 1]));
        let mut vb6 = Vec::new();
        vb6.extend_from_slice(&ber_wrap(0x06, &[0x01, 0x04]));
        vb6.extend_from_slice(&ber_wrap(0x44, &[0xde, 0xad]));
        let mut vb7 = Vec::new();
        vb7.extend_from_slice(&ber_wrap(0x06, &[0x01, 0x05]));
        vb7.extend_from_slice(&ber_wrap(0x04, &[0xff, 0x00]));
        let mut vb_list_inner = Vec::new();
        for vb in [vb1, vb2, vb3, vb4, vb5, vb6, vb7] {
            vb_list_inner.extend_from_slice(&ber_wrap(0x30, &vb));
        }

        let mut pdu_v1 = Vec::new();
        pdu_v1.extend_from_slice(&ber_wrap(0x06, &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x01]));
        pdu_v1.extend_from_slice(&ber_wrap(0x40, &[192, 168, 1, 10]));
        pdu_v1.extend_from_slice(&ber_wrap(0x02, &[6]));
        pdu_v1.extend_from_slice(&ber_wrap(0x02, &[42]));
        pdu_v1.extend_from_slice(&ber_wrap(0x43, &[0x01, 0x02]));
        pdu_v1.extend_from_slice(&ber_wrap(0x30, &vb_list_inner));

        let mut msg_v1_inner = Vec::new();
        msg_v1_inner.extend_from_slice(&ber_wrap(0x02, &[0]));
        msg_v1_inner.extend_from_slice(&ber_wrap(0x04, b"public"));
        msg_v1_inner.extend_from_slice(&ber_wrap(0xA4, &pdu_v1));
        let msg_v1 = ber_wrap(0x30, &msg_v1_inner);

        let j1 = decode_snmp_trap_ber(&msg_v1).unwrap();
        assert!(j1.contains("\"version\":\"v1\""));
        assert!(j1.contains("\"enterprise_oid\":\"1.3.6.1.4.1.1\""));
        assert!(j1.contains("\"agent_addr\":\"192.168.1.10\""));
        assert!(j1.contains("\"generic_trap\":6"));
        assert!(j1.contains("\"specific_trap\":42"));
        assert!(j1.contains("\"1.3.6.1.4.1.8072\":\"linkDown\""));
        assert!(j1.contains("\"2.8.1\":-42"));
        assert!(j1.contains("\"0xdead\""));
        assert!(j1.contains("\"0xff00\""));
        assert!(j1.contains("null"));

        // SNMPv2c Trap (0xA7) & Inform (0xA6)
        let mut pdu_v2 = Vec::new();
        pdu_v2.extend_from_slice(&ber_wrap(0x02, &[7]));
        pdu_v2.extend_from_slice(&ber_wrap(0x02, &[0]));
        pdu_v2.extend_from_slice(&ber_wrap(0x02, &[0]));
        pdu_v2.extend_from_slice(&ber_wrap(0x30, &[]));
        let mut m2 = Vec::new();
        m2.extend_from_slice(&ber_wrap(0x02, &[1]));
        m2.extend_from_slice(&ber_wrap(0x04, b"priv"));
        m2.extend_from_slice(&ber_wrap(0xA7, &pdu_v2));
        let msg_v2 = ber_wrap(0x30, &m2);
        assert!(
            decode_snmp_trap_ber(&msg_v2)
                .unwrap()
                .contains("\"trap_v2c\"")
        );

        let mut m2i = Vec::new();
        m2i.extend_from_slice(&ber_wrap(0x02, &[1]));
        m2i.extend_from_slice(&ber_wrap(0x04, b"priv"));
        m2i.extend_from_slice(&ber_wrap(0xA6, &pdu_v2));
        assert!(
            decode_snmp_trap_ber(&ber_wrap(0x30, &m2i))
                .unwrap()
                .contains("\"inform_v2c\"")
        );

        // Long-form length + error paths
        let big_str = vec![b'x'; 300];
        let mut vb_big = ber_wrap(0x06, &[0x2b, 0x06]);
        vb_big.extend_from_slice(&ber_wrap(0x04, &big_str));
        let vb_seq = ber_wrap(0x30, &ber_wrap(0x30, &vb_big));
        let mut p2b = ber_wrap(0x02, &[1]);
        p2b.extend_from_slice(&ber_wrap(0x02, &[0]));
        p2b.extend_from_slice(&ber_wrap(0x02, &[0]));
        p2b.extend_from_slice(&vb_seq);
        let mut m2b = ber_wrap(0x02, &[1]);
        m2b.extend_from_slice(&ber_wrap(0x04, b"c"));
        m2b.extend_from_slice(&ber_wrap(0xA7, &p2b));
        assert!(decode_snmp_trap_ber(&ber_wrap(0x30, &m2b)).is_ok());

        assert!(decode_snmp_trap_ber(&[0x30, 0x80]).is_err());
        assert!(decode_snmp_trap_ber(&[0x30, 0x01, 0x00, 0x00]).is_err());
        assert!(decode_snmp_trap_ber(&[0x04, 0x00]).is_err());
        assert!(decode_ber_oid(&[]).is_err());
        assert!(decode_ber_oid(&[0x81]).is_err());
        assert!(decode_ber_i64(&[]).is_err());
        assert!(decode_ber_u64(&[1; 9]).is_err());
        let mut bad_ver = ber_wrap(0x02, &[3]);
        bad_ver.extend_from_slice(&ber_wrap(0x04, b"p"));
        bad_ver.extend_from_slice(&ber_wrap(0xA7, &pdu_v2));
        assert!(decode_snmp_trap_ber(&ber_wrap(0x30, &bad_ver)).is_err());
        let mut bad_pdu = ber_wrap(0x02, &[1]);
        bad_pdu.extend_from_slice(&ber_wrap(0x04, b"p"));
        bad_pdu.extend_from_slice(&ber_wrap(0xA0, &pdu_v2));
        assert!(decode_snmp_trap_ber(&ber_wrap(0x30, &bad_pdu)).is_err());

        // Live UDP test
        let sink = CaptureSink::new();
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = SnmpTrapSourceConfig {
            enabled: true,
            udp_addr: "127.0.0.1:0".to_owned(),
            default_service: "snmp".to_owned(),
            reuse_port: false,
        };
        let handle = spawn_snmp_trap_source(&cfg, sink.clone(), Arc::clone(&metrics), rx).unwrap();
        let udp_addr = handle.udp_addr.unwrap();
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.send_to(&msg_v1, udp_addr).await.unwrap();
        cli.send_to(&msg_v2, udp_addr).await.unwrap();
        cli.send_to(b"\x30\x01", udp_addr).await.unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.snmp_traps.load(Ordering::Relaxed) < 2
                || metrics.rejected_bad_payload.load(Ordering::Relaxed) < 1
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let _ = tx.send(true);
        handle.join().await;
        assert_eq!(
            spawn_snmp_trap_source(
                &SnmpTrapSourceConfig::default(),
                sink,
                metrics,
                watch::channel(false).1
            )
            .unwrap()
            .udp_addr,
            None
        );
    }

    #[test]
    fn wef_xml_scanner_handles_soap_entities_levels_and_rejects_bombs() {
        let soap = concat!(
            r#"<?xml version="1.0"?><s:Envelope><s:Body><Events>"#,
            r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">"#,
            r#"<System><Provider Name="Microsoft-Windows-Security-Auditing"/>"#,
            r#"<EventID>4624</EventID><Level>2</Level>"#,
            r#"<TimeCreated SystemTime="2026-12-24T19:00:00.123456Z"/>"#,
            r#"<Channel>Security</Channel><Computer>DC01.local</Computer></System>"#,
            r#"<EventData><Data Name="TargetUser">admin&amp;ops</Data>"#,
            r#"<Data Name="Note">&lt;ok&gt; &quot;&#65;&#x42;&apos;</Data>"#,
            r#"<Data Name="Empty"/><Data>unnamed</Data></EventData></Event>"#,
            r#"<Event><System><Provider Name="App"/><EventID>100</EventID><Level>1</Level></System></Event>"#,
            r#"<Event><System><EventID>101</EventID><Level>3</Level></System></Event>"#,
            r#"<Event><System><EventID>102</EventID><Level>5</Level></System></Event>"#,
            r#"</Events></s:Body></s:Envelope>"#,
        );
        let (wire, count) = decode_wef_xml_events(soap.as_bytes(), "wef-win").unwrap();
        assert_eq!(count, 4);
        let mut records = Vec::new();
        let _ = scan_export_logs_request(&wire, |r| {
            records.push((
                r.severity_number,
                r.time_unix_nano,
                String::from_utf8_lossy(r.body).into_owned(),
            ));
        })
        .unwrap();
        assert_eq!(records[0].0, 17);
        assert!(records[0].1 > 1_700_000_000_000_000_000);
        assert!(records[0].2.contains("\"TargetUser\":\"admin&ops\""));
        assert!(records[0].2.contains("\"Note\":\"<ok> \\\"AB'\""));
        assert!(records[0].2.contains("\"data_3\":\"unnamed\""));
        assert_eq!(records[1].0, 21);
        assert_eq!(records[2].0, 13);
        assert_eq!(records[3].0, 5);

        // XML bombs, invalid UTF-8, unclosed tags, and empty payloads rejected
        assert!(
            decode_wef_xml_events(br#"<!DOCTYPE x [<!ENTITY lol "lol">]><Event/>"#, "wef")
                .is_none()
        );
        assert!(decode_wef_xml_events(b"<!ENTITY a 'b'><Event/>", "wef").is_none());
        assert!(decode_wef_xml_events(&[0xff, 0xfe], "wef").is_none());
        assert!(decode_wef_xml_events(b"   ", "wef").is_none());
        assert!(decode_wef_xml_events(b"<Event><System></System>", "wef").is_none());
        assert_eq!(parse_rfc3339_utc_ns("invalid"), 0);
        assert_eq!(parse_rfc3339_utc_ns("2026-13-01T00:00:00Z"), 0);
        assert_eq!(parse_rfc3339_utc_ns("1960-01-01T00:00:00Z"), 0);
    }

    #[tokio::test]
    async fn waiting_messages_share_one_time_limit_after_a_shutdown() {
        struct FullSink;
        impl SourceSink for FullSink {
            fn send_logs(&self, _: Bytes) -> bool {
                false
            }
            fn send_metrics(&self, _: Bytes) -> bool {
                false
            }
        }
        let sink: Arc<dyn SourceSink> = Arc::new(FullSink);
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let (mut client, server) = tokio::io::duplex(4096);
        let message = b"{\"version\":\"1.1\",\"host\":\"h\",\"short_message\":\"m\"}\0";
        client.write_all(&message.repeat(20)).await.unwrap();
        let conn = tokio::spawn(run_gelf_tcp_conn(
            server,
            sink,
            Arc::clone(&metrics),
            Arc::from("gelf"),
            1024,
            rx,
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let stopped = Instant::now();
        tx.send(true).unwrap();
        conn.await.unwrap();
        // One limit for each message would be 5 seconds.
        assert!(stopped.elapsed() < Duration::from_secs(2));
        assert_eq!(
            metrics.backpressure_dropped_events.load(Ordering::Relaxed),
            20
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn extra_protocols_backpressure_and_bad_frame_paths() {
        struct DropSink;
        impl SourceSink for DropSink {
            fn send_logs(&self, _: Bytes) -> bool {
                false
            }
            fn send_metrics(&self, _: Bytes) -> bool {
                false
            }
        }
        let sink: Arc<dyn SourceSink> = Arc::new(DropSink);
        let metrics = Arc::new(SourceMetrics::default());

        // NATS backpressure + bad host/TLS connect failure
        emit_nats_log(&sink, &metrics, "n", "subj", None, None, b"hi");
        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 1);
        assert!(
            connect_nats("127.0.0.1:1", &ClientTlsConfig::default(), false)
                .await
                .is_err()
        );
        assert!(parse_socket_addr("not-an-addr", "test").is_err());

        // GELF backpressure + bad UDP chunk + oversized TCP frame
        let gelf_ok = br#"{"version":"1.1","host":"h","short_message":"msg"}"#;
        assert_eq!(
            dispatch_gelf_bytes(
                gelf_ok,
                1024,
                "g",
                "gelf_udp",
                "udp_backpressure",
                &sink,
                &metrics,
            ),
            Err("backpressure")
        );
        let (tx, rx) = watch::channel(false);
        let gcfg = GelfSourceConfig {
            enabled: true,
            udp_addr: "127.0.0.1:0".to_owned(),
            tcp_addr: "127.0.0.1:0".to_owned(),
            http_addr: String::new(),
            max_payload_bytes: 32,
            ..Default::default()
        };
        let gh =
            spawn_gelf_source(&gcfg, Arc::clone(&sink), Arc::clone(&metrics), rx.clone()).unwrap();
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _ = udp.send_to(b"\x1e\x0fshort", gh.udp_addr.unwrap()).await;
        let _ = udp.send_to(b"{bad", gh.udp_addr.unwrap()).await;
        let mut tcp = TcpStream::connect(gh.tcp_addr.unwrap()).await.unwrap();
        // Send oversized frame > 32 bytes followed by \0, then bad frame followed by \0
        let _ = tcp.write_all(&[b'x'; 48]).await;
        let _ = tcp.write_all(b"\0{bad\0").await;
        let _ = tcp.shutdown().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = tx.send(true);
        gh.join().await;
        assert!(metrics.rejected_bad_payload.load(Ordering::Relaxed) >= 2);
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 2);

        // Graphite backpressure & malformed line
        flush_graphite_bytes(b"app.cpu 1.5 1700000000", &sink, &metrics, "g");
        flush_graphite_bytes(b"malformed", &sink, &metrics, "g");

        // Influx HTTP backpressure (503), empty (204), bad gzip (400), 405, 404
        let (tx_m, rx_m) = watch::channel(false);
        let mh = spawn_metrics_line_source(
            &MetricsLineSourceConfig {
                enabled: true,
                http_addr: "127.0.0.1:0".to_owned(),
                graphite_tcp_addr: String::new(),
                ..Default::default()
            },
            Arc::clone(&sink),
            Arc::clone(&metrics),
            rx_m,
        )
        .unwrap();
        let maddr = mh.http_addr.unwrap();
        let cli = crate::tls::build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let r503 = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{maddr}/write"))
                    .body(Full::new(Bytes::from_static(b"m v=1.0")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r503.status(), StatusCode::SERVICE_UNAVAILABLE);
        let r204 = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{maddr}/write"))
                    .body(Full::new(Bytes::from_static(b"# comment only\n")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r204.status(), StatusCode::NO_CONTENT);
        let r400 = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{maddr}/write"))
                    .header(CONTENT_ENCODING, "gzip")
                    .body(Full::new(Bytes::from_static(b"not-gzip")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r400.status(), StatusCode::BAD_REQUEST);
        let r405 = cli
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{maddr}/write"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r405.status(), StatusCode::METHOD_NOT_ALLOWED);
        let r404 = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{maddr}/unknown"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r404.status(), StatusCode::NOT_FOUND);
        let _ = tx_m.send(true);
        mh.join().await;

        // NATS TLS handshake failure against plain TCP acceptor + reconnect backoff loop
        let plain_nats = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain_nats.local_addr().unwrap();
        let drop_nats = tokio::spawn(async move {
            if let Ok((s, _)) = plain_nats.accept().await {
                drop(s);
            }
        });
        assert!(
            connect_nats(&plain_addr.to_string(), &ClientTlsConfig::default(), true)
                .await
                .is_err()
        );
        let _ = drop_nats.await;

        // NATS reconnect backoff loop against dead port
        let (tx_n, rx_n) = watch::channel(false);
        let nh = spawn_nats_source(
            &NatsSourceConfig {
                enabled: true,
                addr: "127.0.0.1:1".to_owned(),
                subjects: vec!["s".to_owned()],
                ..Default::default()
            },
            Arc::clone(&sink),
            Arc::clone(&metrics),
            rx_n,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(130)).await;
        let _ = tx_n.send(true);
        nh.join().await;

        // SNMP backpressure path on DropSink
        let (tx_s, rx_s) = watch::channel(false);
        let sh = spawn_snmp_trap_source(
            &SnmpTrapSourceConfig {
                enabled: true,
                udp_addr: "127.0.0.1:0".to_owned(),
                ..Default::default()
            },
            sink,
            Arc::clone(&metrics),
            rx_s,
        )
        .unwrap();
        let v2_trap = ber_wrap(
            0x30,
            &[
                ber_wrap(0x02, &[1]),
                ber_wrap(0x04, b"public"),
                ber_wrap(
                    0xA7,
                    &[
                        ber_wrap(0x02, &[1]),
                        ber_wrap(0x02, &[0]),
                        ber_wrap(0x02, &[0]),
                        ber_wrap(0x30, &[]),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        let _ = udp.send_to(&v2_trap, sh.udp_addr.unwrap()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx_s.send(true);
        sh.join().await;
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 5);
    }

    #[test]
    fn wef_xml_non_ascii_timestamp_does_not_panic() {
        // Byte 18..20 is a 2-byte UTF-8 sequence ('é'), putting byte index 19 inside a char.
        let xml = b"<Event><System><Provider Name=\"Sec\"/><EventID>4625</EventID><TimeCreated SystemTime=\"2026-01-01T00:00:0\xc3\xa9\"/></System></Event>";
        let decoded = decode_wef_xml_events(xml, "wef");
        assert!(decoded.is_some());
        assert_eq!(parse_rfc3339_utc_ns("2026-01-01T00:00:0\u{00e9}"), 0);
    }
}
