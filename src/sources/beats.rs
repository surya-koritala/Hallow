//! Pure-safe Elastic Beats / Lumberjack v2 TCP/TLS source (`#![forbid(unsafe_code)]`,
//! zero external crate additions).
//!
//! Supports:
//! - `2W`: Window size negotiation frame (`u32` BE)
//! - `2J`: JSON event frame (`seq: u32`, `len: u32`, UTF-8 JSON payload)
//! - `2D`: Data KV map frame (`seq: u32`, `pair_count: u32`, `[klen: u32, key, vlen: u32, val]*`)
//! - `2C`: Bounded zlib-compressed batch frame (`len: u32`, zlib sub-frames `2J`/`2D`)
//! - `2A`: Mandatory sequence ACK (`[b'2', b'A', max_seq: u32 BE]`) emitted only after
//!   `SourceSink::send_logs` succeeds.

use crate::config::ServerTlsConfig;
use crate::sources::{
    OtlpLogBatchEncoder, SourceMetrics, SourceSink, StreamStop, bind_source_tcp, mini_json,
    send_logs_blocking_until_shutdown,
};
use crate::tls::ReloadableServerTls;
use flate2::read::ZlibDecoder;
use serde::Deserialize;
use std::fmt::Write as _;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const LUMBERJACK_VERSION: u8 = b'2';
const FRAME_WINDOW: u8 = b'W';
const FRAME_JSON: u8 = b'J';
const FRAME_DATA: u8 = b'D';
const FRAME_COMPRESSED: u8 = b'C';
const FRAME_ACK: u8 = b'A';
const DEFAULT_MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_SERVICE_NAME: &str = "beats";
const FRAME_HEADER_OVERHEAD: usize = 10;

/// Declarative `[sources.beats]` configuration for the Elastic Beats / Lumberjack v2 listener.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BeatsSourceConfig {
    pub enabled: bool,
    pub addr: String,
    pub max_frame_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub default_service: String,
    pub reuse_port: bool,
    pub tls: ServerTlsConfig,
}

impl Default for BeatsSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            addr: "0.0.0.0:5044".to_owned(),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES,
            default_service: DEFAULT_SERVICE_NAME.to_owned(),
            reuse_port: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Handle to the live Elastic Beats / Lumberjack v2 TCP/TLS listener task.
#[derive(Debug)]
pub struct BeatsSourceHandle {
    pub addr: Option<SocketAddr>,
    pub task: Option<JoinHandle<()>>,
}

impl BeatsSourceHandle {
    /// Wait for the Beats listener task to exit after shutdown is signaled.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Decoded Lumberjack v2 batch containing the highest sequence number and `(service, json_body)` events.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LumberjackBatch {
    pub max_seq: u32,
    pub events: Vec<(String, String)>,
}

/// Pure Lumberjack v2 frame decoder handling `2W`, `2J`, `2D`, and bounded zlib `2C` batches.
///
/// Extracts each event's service name from `service.name` or `agent.type` (flat or nested JSON
/// object fields), falling back to `"beats"` when neither is present.
///
/// # Errors
/// Returns a static error string on unsupported version, unknown frame type, truncated frame,
/// invalid UTF-8, invalid zlib stream, nested `2C` frame, or decompressed size overflow.
pub fn decode_lumberjack_v2_frames(
    buf: &[u8],
    max_decompressed: usize,
) -> Result<LumberjackBatch, &'static str> {
    decode_lumberjack_v2_frames_with_default(buf, max_decompressed, DEFAULT_SERVICE_NAME)
}

fn decode_lumberjack_v2_frames_with_default(
    buf: &[u8],
    max_decompressed: usize,
    default_service: &str,
) -> Result<LumberjackBatch, &'static str> {
    let mut batch = LumberjackBatch::default();
    decode_lumberjack_inner(buf, max_decompressed, default_service, true, &mut batch)?;
    Ok(batch)
}

fn decode_lumberjack_inner(
    buf: &[u8],
    max_decompressed: usize,
    default_service: &str,
    allow_compressed: bool,
    out: &mut LumberjackBatch,
) -> Result<(), &'static str> {
    let mut pos = 0usize;
    while pos < buf.len() {
        let hdr_end = pos
            .checked_add(2)
            .ok_or("truncated lumberjack frame header")?;
        let header = buf
            .get(pos..hdr_end)
            .ok_or("truncated lumberjack frame header")?;
        if header[0] != LUMBERJACK_VERSION {
            return Err("unsupported lumberjack protocol version");
        }
        let kind = header[1];
        pos = hdr_end;

        match kind {
            FRAME_WINDOW => {
                let _window_size = read_u32_be(buf, pos)?;
                pos = pos
                    .checked_add(4)
                    .ok_or("lumberjack window offset overflow")?;
            }
            FRAME_JSON => {
                let seq = read_u32_be(buf, pos)?;
                pos = pos
                    .checked_add(4)
                    .ok_or("lumberjack json offset overflow")?;
                let payload_len = usize::try_from(read_u32_be(buf, pos)?)
                    .map_err(|_| "lumberjack json length overflow")?;
                pos = pos
                    .checked_add(4)
                    .ok_or("lumberjack json offset overflow")?;
                let end = pos
                    .checked_add(payload_len)
                    .ok_or("lumberjack json offset overflow")?;
                let payload = buf.get(pos..end).ok_or("truncated lumberjack json frame")?;
                pos = end;
                let body = std::str::from_utf8(payload)
                    .map_err(|_| "invalid utf-8 in lumberjack json frame")?;
                let service = extract_service_from_json(payload, default_service);
                out.max_seq = out.max_seq.max(seq);
                out.events.push((service, body.to_owned()));
            }
            FRAME_DATA => {
                let (seq, service, json_body, next_pos) =
                    decode_data_frame(buf, pos, default_service)?;
                pos = next_pos;
                out.max_seq = out.max_seq.max(seq);
                out.events.push((service, json_body));
            }
            FRAME_COMPRESSED => {
                if !allow_compressed {
                    return Err("nested compressed lumberjack frame not allowed");
                }
                let comp_len = usize::try_from(read_u32_be(buf, pos)?)
                    .map_err(|_| "lumberjack compressed length overflow")?;
                pos = pos
                    .checked_add(4)
                    .ok_or("lumberjack compressed offset overflow")?;
                if comp_len == 0 {
                    return Err("empty lumberjack compressed frame");
                }
                let end = pos
                    .checked_add(comp_len)
                    .ok_or("lumberjack compressed offset overflow")?;
                let compressed = buf
                    .get(pos..end)
                    .ok_or("truncated lumberjack compressed frame")?;
                pos = end;
                let decompressed = decompress_zlib_bounded(compressed, max_decompressed)?;
                decode_lumberjack_inner(
                    &decompressed,
                    max_decompressed,
                    default_service,
                    false,
                    out,
                )?;
            }
            _ => return Err("unknown lumberjack frame type"),
        }
    }
    Ok(())
}

fn decode_data_frame(
    buf: &[u8],
    start: usize,
    default_service: &str,
) -> Result<(u32, String, String, usize), &'static str> {
    let seq = read_u32_be(buf, start)?;
    let count_pos = start
        .checked_add(4)
        .ok_or("lumberjack data offset overflow")?;
    let pair_count = usize::try_from(read_u32_be(buf, count_pos)?)
        .map_err(|_| "lumberjack data pair count overflow")?;
    let mut pos = count_pos
        .checked_add(4)
        .ok_or("lumberjack data offset overflow")?;
    let remaining = buf.len().saturating_sub(pos);
    if pair_count > remaining / 8 {
        return Err("truncated lumberjack data frame");
    }

    let mut json = String::with_capacity(remaining.min(1024).saturating_add(2));
    json.push('{');
    let mut svc_name: Option<String> = None;
    let mut agent_type: Option<String> = None;

    for i in 0..pair_count {
        let (key, next_pos) = read_len_utf8(buf, pos, "key")?;
        let (val, end_pos) = read_len_utf8(buf, next_pos, "value")?;
        pos = end_pos;

        if key == "service.name" && !val.is_empty() {
            svc_name = Some(val.to_owned());
        } else if key == "agent.type" && !val.is_empty() && agent_type.is_none() {
            agent_type = Some(val.to_owned());
        }

        if i > 0 {
            json.push(',');
        }
        write_json_escaped(key, &mut json);
        json.push(':');
        write_json_escaped(val, &mut json);
    }
    json.push('}');

    let service = svc_name
        .or(agent_type)
        .unwrap_or_else(|| default_service.to_owned());
    Ok((seq, service, json, pos))
}

fn read_u32_be(buf: &[u8], pos: usize) -> Result<u32, &'static str> {
    let end = pos
        .checked_add(4)
        .ok_or("lumberjack integer offset overflow")?;
    let slice = buf
        .get(pos..end)
        .ok_or("truncated lumberjack frame header")?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_len_utf8<'a>(
    buf: &'a [u8],
    pos: usize,
    field: &'static str,
) -> Result<(&'a str, usize), &'static str> {
    let len = usize::try_from(read_u32_be(buf, pos)?).map_err(|_| {
        if field == "key" {
            "lumberjack key length overflow"
        } else {
            "lumberjack value length overflow"
        }
    })?;
    let start = pos
        .checked_add(4)
        .ok_or("lumberjack data offset overflow")?;
    let end = start
        .checked_add(len)
        .ok_or("lumberjack data offset overflow")?;
    let bytes = buf.get(start..end).ok_or_else(|| {
        if field == "key" {
            "truncated lumberjack data key"
        } else {
            "truncated lumberjack data value"
        }
    })?;
    let s = std::str::from_utf8(bytes).map_err(|_| {
        if field == "key" {
            "invalid utf-8 in lumberjack data key"
        } else {
            "invalid utf-8 in lumberjack data value"
        }
    })?;
    Ok((s, end))
}

fn decompress_zlib_bounded(raw: &[u8], max_decompressed: usize) -> Result<Vec<u8>, &'static str> {
    let mut dec = ZlibDecoder::new(raw);
    let cap = raw
        .len()
        .saturating_mul(2)
        .min(max_decompressed)
        .min(64 * 1024);
    let mut out = Vec::with_capacity(cap);
    let limit = u64::try_from(max_decompressed)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    dec.by_ref()
        .take(limit)
        .read_to_end(&mut out)
        .map_err(|_| "invalid zlib compressed frame")?;
    if out.len() > max_decompressed {
        return Err("lumberjack decompressed payload exceeds limit");
    }
    Ok(out)
}

fn extract_service_from_json(payload: &[u8], default_service: &str) -> String {
    let mut svc_name: Option<String> = None;
    let mut agent_type: Option<String> = None;
    let _ = mini_json::for_each_object_field(payload, |key, raw_val| match key {
        "service.name" => {
            if raw_val.starts_with(b"\"") {
                let s = mini_json::value_as_string(raw_val);
                if !s.is_empty() {
                    svc_name = Some(s);
                }
            }
        }
        "service" if svc_name.is_none() && raw_val.starts_with(b"{") => {
            let _ = mini_json::for_each_object_field(raw_val, |k, v| {
                if k == "name" && v.starts_with(b"\"") {
                    let s = mini_json::value_as_string(v);
                    if !s.is_empty() {
                        svc_name = Some(s);
                    }
                }
            });
        }
        "agent.type" if agent_type.is_none() => {
            if raw_val.starts_with(b"\"") {
                let s = mini_json::value_as_string(raw_val);
                if !s.is_empty() {
                    agent_type = Some(s);
                }
            }
        }
        "agent" if agent_type.is_none() && raw_val.starts_with(b"{") => {
            let _ = mini_json::for_each_object_field(raw_val, |k, v| {
                if k == "type" && v.starts_with(b"\"") {
                    let s = mini_json::value_as_string(v);
                    if !s.is_empty() {
                        agent_type = Some(s);
                    }
                }
            });
        }
        _ => {}
    });
    svc_name
        .or(agent_type)
        .unwrap_or_else(|| default_service.to_owned())
}

fn write_json_escaped(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

const fn encode_ack(seq: u32) -> [u8; 6] {
    let b = seq.to_be_bytes();
    [LUMBERJACK_VERSION, FRAME_ACK, b[0], b[1], b[2], b[3]]
}

/// Result of inspecting the leading bytes of a Lumberjack v2 TCP buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameStatus {
    Complete(usize),
    Incomplete,
    Invalid,
}

/// Inspect the leading Lumberjack v2 frame in `buf` without decoding payloads.
pub fn inspect_lumberjack_frame(buf: &[u8], max_frame_bytes: usize) -> FrameStatus {
    if buf.len() < 2 {
        return FrameStatus::Incomplete;
    }
    if buf[0] != LUMBERJACK_VERSION {
        return FrameStatus::Invalid;
    }
    match buf[1] {
        FRAME_WINDOW => {
            if buf.len() < 6 {
                FrameStatus::Incomplete
            } else {
                FrameStatus::Complete(6)
            }
        }
        FRAME_JSON => inspect_len_frame(buf, 10, 6, max_frame_bytes, false),
        FRAME_DATA => inspect_data_frame(buf, max_frame_bytes),
        FRAME_COMPRESSED => inspect_len_frame(buf, 6, 2, max_frame_bytes, true),
        _ => FrameStatus::Invalid,
    }
}

fn inspect_len_frame(
    buf: &[u8],
    header_len: usize,
    len_offset: usize,
    max_frame_bytes: usize,
    reject_zero: bool,
) -> FrameStatus {
    if buf.len() < header_len {
        return FrameStatus::Incomplete;
    }
    let Ok(payload_len) = usize::try_from(u32::from_be_bytes([
        buf[len_offset],
        buf[len_offset + 1],
        buf[len_offset + 2],
        buf[len_offset + 3],
    ])) else {
        return FrameStatus::Invalid;
    };
    if reject_zero && payload_len == 0 {
        return FrameStatus::Invalid;
    }
    if payload_len > max_frame_bytes {
        return FrameStatus::Invalid;
    }
    let Some(total) = header_len.checked_add(payload_len) else {
        return FrameStatus::Invalid;
    };
    if buf.len() < total {
        FrameStatus::Incomplete
    } else {
        FrameStatus::Complete(total)
    }
}

fn inspect_data_frame(buf: &[u8], max_frame_bytes: usize) -> FrameStatus {
    if buf.len() < FRAME_HEADER_OVERHEAD {
        return FrameStatus::Incomplete;
    }
    let Ok(pair_count) = usize::try_from(u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]))
    else {
        return FrameStatus::Invalid;
    };
    if pair_count > max_frame_bytes / 8 {
        return FrameStatus::Invalid;
    }
    let mut pos = FRAME_HEADER_OVERHEAD;
    for _ in 0..pair_count {
        for _ in 0..2 {
            let Some(len_end) = pos.checked_add(4) else {
                return FrameStatus::Invalid;
            };
            if len_end > buf.len() {
                return FrameStatus::Incomplete;
            }
            let Ok(flen) = usize::try_from(u32::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ])) else {
                return FrameStatus::Invalid;
            };
            let Some(next) = len_end.checked_add(flen) else {
                return FrameStatus::Invalid;
            };
            if next.saturating_sub(FRAME_HEADER_OVERHEAD) > max_frame_bytes {
                return FrameStatus::Invalid;
            }
            if next > buf.len() {
                return FrameStatus::Incomplete;
            }
            pos = next;
        }
    }
    FrameStatus::Complete(pos)
}

/// Bind and spawn the Elastic Beats / Lumberjack v2 TCP/TLS listener.
///
/// # Errors
/// Returns `std::io::Error` if `cfg.addr` fails to parse, socket binding fails,
/// or TLS certificate/key loading fails.
pub fn spawn_beats_source(
    cfg: &BeatsSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<BeatsSourceHandle> {
    if !cfg.enabled {
        return Ok(BeatsSourceHandle {
            addr: None,
            task: None,
        });
    }

    let addr: SocketAddr = cfg.addr.trim().parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid sources.beats.addr: {e}"),
        )
    })?;
    let tls = ReloadableServerTls::new(&cfg.tls, &[])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let listener = bind_source_tcp(addr, cfg.reuse_port)?;
    let bound = listener.local_addr()?;

    let default_service: Arc<str> = Arc::from(if cfg.default_service.trim().is_empty() {
        DEFAULT_SERVICE_NAME
    } else {
        cfg.default_service.trim()
    });
    let max_frame = cfg.max_frame_bytes;
    let max_decompressed = cfg.max_decompressed_bytes;

    let task = tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        while !*shutdown_rx.borrow() {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let acceptor = tls.load();
                    let svc = Arc::clone(&default_service);
                    let sink_c = Arc::clone(&sink);
                    let metrics_c = Arc::clone(&metrics);
                    let mut conn_shutdown = shutdown_rx.clone();
                    conns.retain(|h| !h.is_finished());
                    conns.push(tokio::spawn(async move {
                        if let Some(acc) = acceptor {
                            if let Ok(tls_stream) = acc.accept(stream).await {
                                serve_beats_stream(
                                    tls_stream,
                                    &svc,
                                    max_frame,
                                    max_decompressed,
                                    &sink_c,
                                    &metrics_c,
                                    &mut conn_shutdown,
                                )
                                .await;
                            }
                        } else {
                            serve_beats_stream(
                                stream,
                                &svc,
                                max_frame,
                                max_decompressed,
                                &sink_c,
                                &metrics_c,
                                &mut conn_shutdown,
                            )
                            .await;
                        }
                    }));
                }
            }
        }
        for mut c in conns {
            if tokio::time::timeout(Duration::from_millis(500), &mut c)
                .await
                .is_err()
            {
                c.abort();
            }
        }
    });

    Ok(BeatsSourceHandle {
        addr: Some(bound),
        task: Some(task),
    })
}

async fn serve_beats_stream<S>(
    mut stream: S,
    default_service: &str,
    max_frame_bytes: usize,
    max_decompressed_bytes: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut stop = StreamStop::new(shutdown_rx);
    let mut read_buf = vec![0u8; 16 * 1024];
    let max_acc = max_frame_bytes
        .saturating_mul(2)
        .saturating_add(FRAME_HEADER_OVERHEAD * 2);
    let mut acc = Vec::with_capacity(16 * 1024);
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.beats");

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            res = stream.read(&mut read_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if acc.len().saturating_add(n) > max_acc {
                            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        acc.extend_from_slice(&read_buf[..n]);
                        let Some((ack_seq, has_events)) = drain_complete_frames(
                            &mut acc,
                            max_frame_bytes,
                            max_decompressed_bytes,
                            default_service,
                            &mut enc,
                            metrics,
                        ) else {
                            break;
                        };
                        if has_events
                            && let Some((wire, count)) = enc.finish()
                        {
                            if send_logs_blocking_until_shutdown(
                                wire,
                                count,
                                "beats_tcp",
                                sink,
                                metrics,
                                &metrics.beats_events,
                                &mut stop,
                            )
                            .await
                            {
                                let ack = encode_ack(ack_seq);
                                if stream.write_all(&ack).await.is_err()
                                    || stream.flush().await.is_err()
                                {
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
}

fn drain_complete_frames(
    acc: &mut Vec<u8>,
    max_frame_bytes: usize,
    max_decompressed_bytes: usize,
    default_service: &str,
    enc: &mut OtlpLogBatchEncoder,
    metrics: &Arc<SourceMetrics>,
) -> Option<(u32, bool)> {
    let mut max_seq = 0u32;
    let mut has_events = false;

    loop {
        match inspect_lumberjack_frame(acc, max_frame_bytes) {
            FrameStatus::Complete(consumed) => {
                let decoded = decode_lumberjack_v2_frames_with_default(
                    &acc[..consumed],
                    max_decompressed_bytes,
                    default_service,
                );
                acc.drain(..consumed);
                let Ok(batch) = decoded else {
                    metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                    return None;
                };
                if !batch.events.is_empty() {
                    max_seq = max_seq.max(batch.max_seq);
                    has_events = true;
                    for (service, json_body) in batch.events {
                        enc.push_record(
                            service.as_bytes(),
                            0,
                            9,
                            b"INFO",
                            json_body.as_bytes(),
                            &[(b"beats.protocol", b"lumberjack_v2")],
                        );
                    }
                }
            }
            FrameStatus::Incomplete => break,
            FrameStatus::Invalid => {
                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }
    }

    if acc.len() > max_frame_bytes.saturating_add(FRAME_HEADER_OVERHEAD) {
        metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
        return None;
    }

    Some((max_seq, has_events))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use bytes::Bytes;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpStream;

    fn frame_window(size: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(6);
        out.extend_from_slice(b"2W");
        out.extend_from_slice(&size.to_be_bytes());
        out
    }

    fn frame_json(seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + payload.len());
        out.extend_from_slice(b"2J");
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn frame_data(seq: u32, pairs: &[(&str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"2D");
        out.extend_from_slice(&seq.to_be_bytes());
        out.extend_from_slice(&u32::try_from(pairs.len()).unwrap().to_be_bytes());
        for &(k, v) in pairs {
            out.extend_from_slice(&u32::try_from(k.len()).unwrap().to_be_bytes());
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(&u32::try_from(v.len()).unwrap().to_be_bytes());
            out.extend_from_slice(v.as_bytes());
        }
        out
    }

    fn frame_compressed(subframes: &[u8]) -> Vec<u8> {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(subframes).unwrap();
        let compressed = z.finish().unwrap();
        let mut out = Vec::with_capacity(6 + compressed.len());
        out.extend_from_slice(b"2C");
        out.extend_from_slice(&u32::try_from(compressed.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&compressed);
        out
    }

    #[test]
    fn decode_handles_window_json_data_and_compressed_batches() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&frame_window(4));
        wire.extend_from_slice(&frame_json(
            1,
            br#"{"service":{"name":"checkout"},"message":"paid"}"#,
        ));
        wire.extend_from_slice(&frame_data(
            2,
            &[
                ("agent.type", "filebeat"),
                ("message", "line1\n\"quoted\"\\end"),
            ],
        ));
        let mut inner = Vec::new();
        inner.extend_from_slice(&frame_json(
            3,
            br#"{"service.name":"auth-api","agent.type":"metricbeat","ok":true}"#,
        ));
        inner.extend_from_slice(&frame_data(
            4,
            &[("host", "node-1"), ("service.name", "worker")],
        ));
        wire.extend_from_slice(&frame_compressed(&inner));

        let batch = decode_lumberjack_v2_frames(&wire, 64 * 1024).unwrap();
        assert_eq!(batch.max_seq, 4);
        assert_eq!(batch.events.len(), 4);
        assert_eq!(batch.events[0].0, "checkout");
        assert_eq!(batch.events[1].0, "filebeat");
        assert_eq!(
            batch.events[1].1,
            r#"{"agent.type":"filebeat","message":"line1\n\"quoted\"\\end"}"#
        );
        assert_eq!(batch.events[2].0, "auth-api");
        assert_eq!(batch.events[3].0, "worker");
        assert_eq!(
            batch.events[3].1,
            r#"{"host":"node-1","service.name":"worker"}"#
        );

        // Fallback default service when absent
        let plain = frame_json(7, br#"{"message":"no service"}"#);
        let fallback = decode_lumberjack_v2_frames(&plain, 1024).unwrap();
        assert_eq!(fallback.max_seq, 7);
        assert_eq!(fallback.events[0].0, "beats");

        // Nested agent.type + flat empty service.name ignored
        let nested_agent = frame_json(8, br#"{"service.name":"","agent":{"type":"packetbeat"}}"#);
        let res = decode_lumberjack_v2_frames(&nested_agent, 1024).unwrap();
        assert_eq!(res.events[0].0, "packetbeat");

        // Empty input yields empty batch cleanly
        let empty = decode_lumberjack_v2_frames(&[], 1024).unwrap();
        assert_eq!(empty, LumberjackBatch::default());
    }

    #[test]
    fn decode_rejects_bomb_bad_version_opcode_truncation_and_nested_compression() {
        // Decompression bomb exceeding cap
        let big = frame_json(1, &vec![b'a'; 8192]);
        let bomb = frame_compressed(&big);
        let err = decode_lumberjack_v2_frames(&bomb, 1024).unwrap_err();
        assert!(err.contains("limit"));

        // Nested 2C inside 2C is disallowed
        let inner_c = frame_compressed(&frame_json(1, br#"{"ok":1}"#));
        let outer_c = frame_compressed(&inner_c);
        assert!(decode_lumberjack_v2_frames(&outer_c, 64 * 1024).is_err());

        // Unknown version
        assert!(decode_lumberjack_v2_frames(&[b'1', b'W', 0, 0, 0, 1], 1024).is_err());
        // Unknown opcode
        assert!(decode_lumberjack_v2_frames(&[b'2', b'X', 0, 0, 0, 1], 1024).is_err());
        // Truncated header / frames
        assert!(decode_lumberjack_v2_frames(b"2", 1024).is_err());
        assert!(decode_lumberjack_v2_frames(&[b'2', b'W', 0, 0], 1024).is_err());
        assert!(
            decode_lumberjack_v2_frames(&[b'2', b'J', 0, 0, 0, 1, 0, 0, 0, 10, b'{'], 1024)
                .is_err()
        );
        let bad_data = [b'2', b'D', 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 5, b'a', b'b'];
        assert!(decode_lumberjack_v2_frames(&bad_data, 1024).is_err());
        // Empty compressed frame + invalid zlib bytes
        assert!(decode_lumberjack_v2_frames(&[b'2', b'C', 0, 0, 0, 0], 1024).is_err());
        assert!(decode_lumberjack_v2_frames(&[b'2', b'C', 0, 0, 0, 4, 1, 2, 3, 4], 1024).is_err());
        // Invalid UTF-8 in 2J and 2D
        let bad_utf8_j = frame_json(1, &[0xFF, 0xFE]);
        assert!(decode_lumberjack_v2_frames(&bad_utf8_j, 1024).is_err());
        let mut bad_utf8_d = vec![b'2', b'D', 0, 0, 0, 1, 0, 0, 0, 1];
        bad_utf8_d.extend_from_slice(&1u32.to_be_bytes());
        bad_utf8_d.push(0xFF);
        bad_utf8_d.extend_from_slice(&1u32.to_be_bytes());
        bad_utf8_d.push(b'v');
        assert!(decode_lumberjack_v2_frames(&bad_utf8_d, 1024).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_tcp_tls_ack_backpressure_and_config_errors() {
        struct ToggleSink {
            logs: Mutex<Vec<Bytes>>,
            reject: AtomicBool,
        }
        impl SourceSink for ToggleSink {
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

        let sink = Arc::new(ToggleSink {
            logs: Mutex::new(Vec::new()),
            reject: AtomicBool::new(false),
        });
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        // Disabled config is a clean no-op
        let disabled = spawn_beats_source(
            &BeatsSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(disabled.addr.is_none());
        assert!(disabled.task.is_none());
        disabled.join().await;

        // Invalid bind address returns InvalidInput error
        let err = spawn_beats_source(
            &BeatsSourceConfig {
                enabled: true,
                addr: "not-an-addr".to_owned(),
                ..BeatsSourceConfig::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // Live plaintext TCP listener with 2W + 2J + 2D + zlib 2C split across chunks
        let handle = spawn_beats_source(
            &BeatsSourceConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                default_service: "filebeat-default".to_owned(),
                ..BeatsSourceConfig::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        let addr = handle.addr.unwrap();
        let mut cli = TcpStream::connect(addr).await.unwrap();

        let mut payload = Vec::new();
        payload.extend_from_slice(&frame_window(4));
        payload.extend_from_slice(&frame_json(10, br#"{"message":"plain json"}"#));
        payload.extend_from_slice(&frame_data(
            11,
            &[("service.name", "edge-gw"), ("status", "200")],
        ));
        let mut nested = Vec::new();
        nested.extend_from_slice(&frame_json(
            12,
            br#"{"agent.type":"auditbeat","ev":"open"}"#,
        ));
        nested.extend_from_slice(&frame_data(13, &[("msg", "ok")]));
        payload.extend_from_slice(&frame_compressed(&nested));

        // Send all but the last 5 bytes first to exercise partial TCP framing, then finish
        let split = payload.len() - 5;
        cli.write_all(&payload[..split]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        cli.write_all(&payload[split..]).await.unwrap();

        // Read ACK frames until max_seq == 13 is acknowledged (partial write may ACK 11 then 13)
        let mut acked_max = 0u32;
        while acked_max < 13 {
            let mut ack = [0u8; 6];
            tokio::time::timeout(Duration::from_secs(2), cli.read_exact(&mut ack))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&ack[..2], b"2A");
            acked_max = acked_max.max(u32::from_be_bytes([ack[2], ack[3], ack[4], ack[5]]));
        }
        assert_eq!(acked_max, 13);

        // Verify backpressure blocks socket reads and omits 2A ACK without dropping while stalled,
        // then delivers and ACKs once downstream resumes (0 drops).
        sink.reject.store(true, Ordering::Relaxed);
        cli.write_all(&frame_json(14, br#"{"message":"stalled-then-resumed"}"#))
            .await
            .unwrap();
        let mut ack_14 = [0u8; 6];
        let timeout_res =
            tokio::time::timeout(Duration::from_millis(80), cli.read_exact(&mut ack_14)).await;
        assert!(timeout_res.is_err(), "no ACK while downstream stalled");
        assert_eq!(
            metrics.backpressure_drops.load(Ordering::Relaxed),
            0,
            "TCP Beats source must never drop while running"
        );
        sink.reject.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(2), cli.read_exact(&mut ack_14))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&ack_14[..2], b"2A");
        assert_eq!(
            u32::from_be_bytes([ack_14[2], ack_14[3], ack_14[4], ack_14[5]]),
            14
        );

        // Invalid frame closes connection and increments rejected_bad_payload
        cli.write_all(b"2X\x00\x00\x00\x01").await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(metrics.rejected_bad_payload.load(Ordering::Relaxed), 1);

        // Bounded shutdown while stalled counts and logs dropped event
        let mut cli2 = TcpStream::connect(addr).await.unwrap();
        sink.reject.store(true, Ordering::Relaxed);
        cli2.write_all(&frame_json(15, br#"{"message":"shutdown-drop"}"#))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;

        let _ = tx.send(true);
        handle.join().await;

        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 1);
        assert_eq!(
            metrics.backpressure_dropped_events.load(Ordering::Relaxed),
            1
        );
        assert_eq!(metrics.beats_events.load(Ordering::Relaxed), 5);
        let mut decoded_total = 0u64;
        for batch in sink.logs.lock().unwrap().iter() {
            let st = scan_export_logs_request(batch, |_| {}).unwrap();
            decoded_total += st.logs_scanned;
        }
        assert_eq!(decoded_total, 5);

        // Live TLS Lumberjack v2 test with ephemeral self-signed certificate
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let dir = std::env::temp_dir().join(format!("hallow-beats-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        sink.reject.store(false, Ordering::Relaxed);
        let (tls_tx, tls_rx) = watch::channel(false);
        let tls_handle = spawn_beats_source(
            &BeatsSourceConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                tls: ServerTlsConfig {
                    enabled: true,
                    cert_path: cert_path.to_string_lossy().into_owned(),
                    key_path: key_path.to_string_lossy().into_owned(),
                    client_ca_path: String::new(),
                },
                ..BeatsSourceConfig::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            tls_rx,
        )
        .unwrap();

        let client_cfg = crate::tls::build_client_config(&crate::config::ClientTlsConfig {
            ca_path: cert_path.to_string_lossy().into_owned(),
            ..Default::default()
        })
        .unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let raw_tcp = TcpStream::connect(tls_handle.addr.unwrap()).await.unwrap();
        let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_cli = connector.connect(sni, raw_tcp).await.unwrap();
        let mut tls_payload = frame_window(1);
        tls_payload.extend_from_slice(&frame_json(99, br#"{"service.name":"tls-beat"}"#));
        tls_cli.write_all(&tls_payload).await.unwrap();
        tls_cli.flush().await.unwrap();

        let mut tls_ack = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(2), tls_cli.read_exact(&mut tls_ack))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tls_ack, [b'2', b'A', 0, 0, 0, 99]);

        tls_cli.shutdown().await.unwrap();
        let _ = tls_tx.send(true);
        tls_handle.join().await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(metrics.beats_events.load(Ordering::Relaxed), 6);

        // Edge cases: JSON control char escaping, truncated data value, invalid UTF-8 value,
        // disabled no-op, invalid bind addr, and oversized frame rejection.
        let ctrl_frame = frame_data(10, &[("k", "a\x08\x0c\r\t\x01b")]);
        let ctrl_batch = decode_lumberjack_v2_frames(&ctrl_frame, 4096).unwrap();
        assert!(ctrl_batch.events[0].1.contains(r"\b\f\r\t\u0001"));

        let trunc_val = [
            b'2', b'D', 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, b'k', 0, 0, 0, 9, b'x',
        ];
        assert!(decode_lumberjack_v2_frames(&trunc_val, 1024).is_err());

        let mut bad_utf8_val = vec![b'2', b'D', 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, b'k'];
        bad_utf8_val.extend_from_slice(&1u32.to_be_bytes());
        bad_utf8_val.push(0xFF);
        assert!(decode_lumberjack_v2_frames(&bad_utf8_val, 1024).is_err());

        // Disabled spawn is a clean no-op; bad addr returns Err
        let (_dtx, drx) = watch::channel(false);
        let disabled = spawn_beats_source(
            &BeatsSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            drx.clone(),
        )
        .unwrap();
        assert!(disabled.addr.is_none());
        disabled.join().await;

        assert!(
            spawn_beats_source(
                &BeatsSourceConfig {
                    enabled: true,
                    addr: "not-a-valid-addr".to_owned(),
                    ..BeatsSourceConfig::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                drx,
            )
            .is_err()
        );

        // Oversized buffer / frame cap closes connection cleanly
        let (cap_tx, cap_rx) = watch::channel(false);
        let cap_handle = spawn_beats_source(
            &BeatsSourceConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                max_frame_bytes: 64,
                max_decompressed_bytes: 64,
                ..BeatsSourceConfig::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            cap_rx,
        )
        .unwrap();
        let mut cap_cli = TcpStream::connect(cap_handle.addr.unwrap()).await.unwrap();
        let huge = frame_json(1, &[b'z'; 512]);
        let _ = cap_cli.write_all(&huge).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = cap_tx.send(true);
        cap_handle.join().await;
    }
}
