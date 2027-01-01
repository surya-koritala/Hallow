//! Pure-safe binary & network wire protocol sources (`#![forbid(unsafe_code)]`, 0 new crates):
//!
//! 1. **Prometheus Remote Write** (`POST /api/v1/write`): Snappy block decompressor +
//!    zero-copy `prompb.WriteRequest` protobuf decoder -> OTLP metrics.
//! 2. **`StatsD` / `DogStatsD`** (UDP/TCP): counters, gauges, timers, histograms, sets,
//!    `@sample_rate`, and `#tags` -> batched OTLP metrics.
//! 3. **`Fluentd` / `Fluent Bit` Forward** (TCP/TLS): pure-Rust `MessagePack` decoder for
//!    `Message`, `Forward`, `PackedForward`, and gzip `CompressedPackedForward` with
//!    `EventTime` ext support and mandatory chunk ACK.
//! 4. **Splunk S2S v3/v4** (TCP/TLS): optional 128-byte signature + binary KV frame decoder.
//! 5. **`NetFlow` v5 / v9 & `IPFIX`** (UDP): v5 fixed 48-byte records + bounded template-cached
//!    v9/IPFIX data decoding -> structured JSON flow logs ready for IOC/OCSF pipelines.

use crate::accept;
use crate::config::{LogLevel, ServerTlsConfig};
use crate::io_uring_transport::{
    IoUringConfig, IoUringMetrics, TcpChunkEvent, TcpStreamHandler, TransportBackend,
    UdpWorkerEvent, spawn_tcp_stream_ingress_backpressured, spawn_udp_per_worker_ingress,
};
use crate::obslog::RateLimitedLog;
use crate::sources::records::{Around, Records};
use crate::sources::{
    OtlpLogBatchEncoder, OtlpMetricBatchEncoder, SourceMetrics, SourceSink, StreamStop,
    bind_source_tcp, bind_source_udp, decompress_http_body, send_logs_blocking_until_shutdown,
    send_metrics_blocking_until_shutdown,
};
use crate::tls::ReloadableServerTls;
use bytes::Bytes;
use memchr::memchr;
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const MAX_UDP_PACKET: usize = 65_535;
const MAX_NETFLOW_TEMPLATES: usize = 4_096;
const MAX_FLUENT_FRAME: usize = 16 * 1024 * 1024;
const MAX_S2S_FRAME: usize = 8 * 1024 * 1024;
const S2S_SIG_LEN: usize = 128;
const S2S_SIGNATURE: &[u8] = b"--splunk-cooked-mode-";

// ============================================================================
// 1. Prometheus Remote Write (Pure-Rust Snappy + prompb.WriteRequest)
// ============================================================================

/// Pure-safe Snappy block decompressor with strict upper bound to prevent decompression bombs.
///
/// # Errors
/// Returns a static error description on malformed varint, out-of-bounds offset, or size limit.
pub fn snappy_decompress(src: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    let (uncompressed_len, mut pos) = decode_varint_u64(src).ok_or("invalid snappy header")?;
    let expected = usize::try_from(uncompressed_len).map_err(|_| "snappy length overflow")?;
    if expected > max_out {
        return Err("snappy decompressed payload exceeds limit");
    }
    // (64 bytes are the most that three can stand for, whatever the header says)
    let mut out = Vec::with_capacity(expected.min(src.len().saturating_mul(22)));

    while pos < src.len() {
        let tag = src[pos];
        pos += 1;
        match tag & 0x03 {
            0 => {
                // Literal bytes
                let len_tag = usize::from(tag >> 2);
                let lit_len = if len_tag < 60 {
                    len_tag + 1
                } else {
                    let extra = len_tag - 59;
                    let slice = src
                        .get(pos..pos.saturating_add(extra))
                        .ok_or("truncated snappy literal len")?;
                    pos += extra;
                    let mut n = 0usize;
                    for (i, &b) in slice.iter().enumerate() {
                        n |= usize::from(b) << (i * 8);
                    }
                    n.checked_add(1).ok_or("snappy literal len overflow")?
                };
                let lit = src
                    .get(pos..pos.saturating_add(lit_len))
                    .ok_or("truncated snappy literal")?;
                if out.len().saturating_add(lit_len) > expected {
                    return Err("snappy literal exceeds uncompressed length");
                }
                out.extend_from_slice(lit);
                pos += lit_len;
            }
            1 => {
                // Copy with 1-byte offset (len 4..=11)
                let len = usize::from((tag >> 2) & 0x07) + 4;
                let lo = *src.get(pos).ok_or("truncated snappy copy1")?;
                pos += 1;
                let offset = (usize::from(tag & 0xE0) << 3) | usize::from(lo);
                snappy_copy(&mut out, offset, len, expected)?;
            }
            2 => {
                // Copy with 2-byte LE offset (len 1..=64)
                let len = usize::from(tag >> 2) + 1;
                let bytes = src
                    .get(pos..pos.saturating_add(2))
                    .ok_or("truncated snappy copy2")?;
                pos += 2;
                let offset = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
                snappy_copy(&mut out, offset, len, expected)?;
            }
            _ => {
                // Copy with 4-byte LE offset (len 1..=64)
                let len = usize::from(tag >> 2) + 1;
                let bytes = src
                    .get(pos..pos.saturating_add(4))
                    .ok_or("truncated snappy copy4")?;
                pos += 4;
                let offset =
                    usize::try_from(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                        .map_err(|_| "snappy copy4 offset overflow")?;
                snappy_copy(&mut out, offset, len, expected)?;
            }
        }
    }

    if out.len() != expected {
        return Err("snappy decompressed length mismatch");
    }
    Ok(out)
}

fn snappy_copy(
    out: &mut Vec<u8>,
    offset: usize,
    len: usize,
    expected: usize,
) -> Result<(), &'static str> {
    if offset == 0 || offset > out.len() {
        return Err("invalid snappy copy offset");
    }
    if out.len().saturating_add(len) > expected {
        return Err("snappy copy exceeds uncompressed length");
    }
    for _ in 0..len {
        let b = out[out.len() - offset];
        out.push(b);
    }
    Ok(())
}

/// Decompress LZ4 frames, up to `max_out` bytes.
///
/// # Errors
/// Returns a static error description on malformed data or when it is larger.
pub fn lz4_decompress(mut src: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    fn take<'a>(src: &mut &'a [u8], n: usize) -> Result<&'a [u8], &'static str> {
        let (head, rest) = src.split_at_checked(n).ok_or("truncated lz4 frame")?;
        *src = rest;
        Ok(head)
    }
    fn size(src: &mut &[u8]) -> Result<u32, &'static str> {
        let bytes = take(src, 4)?.try_into();
        bytes
            .map(u32::from_le_bytes)
            .map_err(|_| "truncated lz4 frame")
    }

    let mut out = Vec::new();
    while !src.is_empty() {
        match size(&mut src)? {
            0x184D_2204 => {}
            // (frames for other uses)
            0x184D_2A50..=0x184D_2A5F => {
                let len = size(&mut src)? as usize;
                take(&mut src, len)?;
                continue;
            }
            _ => return Err("not an lz4 frame"),
        }
        let flags = take(&mut src, 2)?[0];
        if flags >> 6 != 1 {
            return Err("unknown lz4 frame version");
        }
        let has = |bit: u8| usize::from(flags & bit != 0);
        // (content size, dictionary id, header checksum)
        take(&mut src, 8 * has(0x08) + 4 * has(0x01) + 1)?;
        let start = out.len();
        loop {
            let len = size(&mut src)?;
            if len == 0 {
                break;
            }
            let block = take(&mut src, (len & 0x7FFF_FFFF) as usize)?;
            if len >> 31 == 0 {
                lz4_block(block, start, max_out, &mut out)?;
            } else if out.len() + block.len() > max_out {
                return Err("lz4 content exceeds limit");
            } else {
                out.extend_from_slice(block);
            }
            take(&mut src, 4 * has(0x10))?;
        }
        take(&mut src, 4 * has(0x04))?;
    }
    Ok(out)
}

/// Append an LZ4 block to `out`. Its copies may go back to `start`.
fn lz4_block(
    mut src: &[u8],
    start: usize,
    max_out: usize,
    out: &mut Vec<u8>,
) -> Result<(), &'static str> {
    const CUT: &str = "truncated lz4 block";
    /// The rest of a length that does not fit into its four bits.
    fn length(bits: u8, src: &mut &[u8]) -> Result<usize, &'static str> {
        let mut len = usize::from(bits);
        let mut more = bits == 15;
        while more {
            let (&byte, rest) = src.split_first().ok_or(CUT)?;
            *src = rest;
            len += usize::from(byte);
            more = byte == 255;
        }
        Ok(len)
    }

    loop {
        let (&token, rest) = src.split_first().ok_or(CUT)?;
        src = rest;
        let len = length(token >> 4, &mut src)?;
        let (literals, rest) = src.split_at_checked(len).ok_or(CUT)?;
        if out.len() + len > max_out {
            return Err("lz4 content exceeds limit");
        }
        out.extend_from_slice(literals);
        // (the last sequence has no copy)
        if rest.is_empty() {
            return Ok(());
        }
        let (offset, rest) = rest.split_first_chunk().ok_or(CUT)?;
        src = rest;
        let offset = usize::from(u16::from_le_bytes(*offset));
        let mut len = length(token & 15, &mut src)? + 4;
        if offset == 0 || offset > out.len() - start {
            return Err("invalid lz4 copy offset");
        }
        if out.len() + len > max_out {
            return Err("lz4 content exceeds limit");
        }
        // (a copy may repeat what it wrote itself)
        let from = out.len() - offset;
        while len > 0 {
            let part = len.min(out.len() - from);
            out.extend_from_within(from..from + part);
            len -= part;
        }
    }
}

/// Decode a Snappy-compressed (or raw protobuf) `prompb.WriteRequest` into an OTLP
/// `ExportMetricsServiceRequest` wire batch plus total sample count.
pub fn decode_prom_remote_write(
    raw: &[u8],
    snappy_encoded: bool,
    max_decompressed: usize,
) -> Option<(Bytes, usize)> {
    let decompressed;
    let proto = if snappy_encoded {
        decompressed = snappy_decompress(raw, max_decompressed).ok()?;
        decompressed.as_slice()
    } else {
        raw
    };

    let mut enc = OtlpMetricBatchEncoder::new("hallow.source.prom_rw", b"prometheus");
    let mut pos = 0usize;
    let mut labels: Vec<(&[u8], &[u8])> = Vec::with_capacity(16);
    let mut samples: Vec<(f64, i64)> = Vec::with_capacity(8);

    while pos < proto.len() {
        let (tag, next) = decode_varint_u64(&proto[pos..])?;
        pos += next;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 1 && wire_type == 2 {
            let (len, n2) = decode_varint_u64(&proto[pos..])?;
            pos += n2;
            let len = usize::try_from(len).ok()?;
            let ts_bytes = proto.get(pos..pos.checked_add(len)?)?;
            pos += len;
            decode_prom_timeseries(ts_bytes, &mut labels, &mut samples, &mut enc)?;
        } else {
            pos = skip_proto_field(proto, pos, wire_type)?;
        }
    }

    enc.finish()
}

fn decode_prom_timeseries<'a>(
    ts: &'a [u8],
    labels: &mut Vec<(&'a [u8], &'a [u8])>,
    samples: &mut Vec<(f64, i64)>,
    enc: &mut OtlpMetricBatchEncoder,
) -> Option<()> {
    labels.clear();
    samples.clear();
    let mut metric_name: &[u8] = b"";
    let mut pos = 0usize;

    while pos < ts.len() {
        let (tag, n1) = decode_varint_u64(&ts[pos..])?;
        pos += n1;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 1 && wire_type == 2 {
            let (len, n2) = decode_varint_u64(&ts[pos..])?;
            pos += n2;
            let len = usize::try_from(len).ok()?;
            let lbl = ts.get(pos..pos.checked_add(len)?)?;
            pos += len;
            let (k, v) = decode_prom_label(lbl)?;
            if k == b"__name__" {
                metric_name = v;
            } else if !k.is_empty() {
                labels.push((k, v));
            }
        } else if field_num == 2 && wire_type == 2 {
            let (len, n2) = decode_varint_u64(&ts[pos..])?;
            pos += n2;
            let len = usize::try_from(len).ok()?;
            let smp = ts.get(pos..pos.checked_add(len)?)?;
            pos += len;
            let (val, ts_ms) = decode_prom_sample(smp)?;
            samples.push((val, ts_ms));
        } else {
            pos = skip_proto_field(ts, pos, wire_type)?;
        }
    }

    if metric_name.is_empty() || samples.is_empty() {
        return Some(());
    }
    let is_sum = metric_name.ends_with(b"_total")
        || metric_name.ends_with(b"_count")
        || metric_name.ends_with(b"_sum");
    for &(val, ts_ms) in samples.iter() {
        let ts_ns = u64::try_from(ts_ms).unwrap_or(0).saturating_mul(1_000_000);
        enc.push_gauge_or_sum(metric_name, is_sum, ts_ns, val, labels);
    }
    Some(())
}

fn decode_prom_label(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut name: &[u8] = b"";
    let mut value: &[u8] = b"";
    let mut pos = 0usize;
    while pos < buf.len() {
        let (tag, n1) = decode_varint_u64(&buf[pos..])?;
        pos += n1;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if (field_num == 1 || field_num == 2) && wire_type == 2 {
            let (len, n2) = decode_varint_u64(&buf[pos..])?;
            pos += n2;
            let len = usize::try_from(len).ok()?;
            let s = buf.get(pos..pos.checked_add(len)?)?;
            pos += len;
            if field_num == 1 {
                name = s;
            } else {
                value = s;
            }
        } else {
            pos = skip_proto_field(buf, pos, wire_type)?;
        }
    }
    Some((name, value))
}

fn decode_prom_sample(buf: &[u8]) -> Option<(f64, i64)> {
    let mut value = 0.0f64;
    let mut ts_ms = 0i64;
    let mut pos = 0usize;
    while pos < buf.len() {
        let (tag, n1) = decode_varint_u64(&buf[pos..])?;
        pos += n1;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 1 && wire_type == 1 {
            let bytes = buf.get(pos..pos.checked_add(8)?)?;
            pos += 8;
            value = f64::from_le_bytes(bytes.try_into().ok()?);
        } else if field_num == 2 && wire_type == 0 {
            let (v, n2) = decode_varint_u64(&buf[pos..])?;
            pos += n2;
            ts_ms = i64::from_ne_bytes(v.to_ne_bytes());
        } else {
            pos = skip_proto_field(buf, pos, wire_type)?;
        }
    }
    Some((value, ts_ms))
}

fn decode_varint_u64(src: &[u8]) -> Option<(u64, usize)> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for (i, &b) in src.iter().take(10).enumerate() {
        out |= u64::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some((out, i + 1));
        }
        shift += 7;
    }
    None
}

fn skip_proto_field(buf: &[u8], pos: usize, wire_type: u8) -> Option<usize> {
    match wire_type {
        0 => {
            let (_, n) = decode_varint_u64(&buf[pos..])?;
            Some(pos + n)
        }
        1 => pos.checked_add(8).filter(|&p| p <= buf.len()),
        2 => {
            let (len, n) = decode_varint_u64(&buf[pos..])?;
            let len = usize::try_from(len).ok()?;
            pos.checked_add(n)?
                .checked_add(len)
                .filter(|&p| p <= buf.len())
        }
        5 => pos.checked_add(4).filter(|&p| p <= buf.len()),
        _ => None,
    }
}

// ============================================================================
// 2. StatsD / DogStatsD Source (UDP + TCP)
// ============================================================================

/// Declarative `[sources.statsd]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatsdSourceConfig {
    pub enabled: bool,
    pub udp_addr: String,
    pub tcp_addr: String,
    pub default_service: String,
    pub batch_max_metrics: usize,
    pub flush_interval_ms: u64,
    pub reuse_port: bool,
}

impl Default for StatsdSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            udp_addr: "0.0.0.0:8125".to_owned(),
            tcp_addr: String::new(),
            default_service: "statsd".to_owned(),
            batch_max_metrics: 256,
            flush_interval_ms: 50,
            reuse_port: true,
        }
    }
}

/// Handle to live `StatsD` UDP/TCP listener tasks.
#[derive(Debug)]
pub struct StatsdSourceHandle {
    pub udp_addr: Option<SocketAddr>,
    pub tcp_addr: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl StatsdSourceHandle {
    /// Wait for all `StatsD` listener tasks to exit after shutdown is signaled.
    pub async fn join(mut self) {
        for t in self.tasks.drain(..) {
            let _ = t.await;
        }
    }
}

/// Parse one `StatsD` / `DogStatsD` metric line (`metric:val|type[|@rate][|#k:v,k2:v2]`)
/// and push it into `enc`. Returns `true` if a valid metric was decoded.
pub fn encode_statsd_line(line: &[u8], enc: &mut OtlpMetricBatchEncoder) -> bool {
    let s = match std::str::from_utf8(line) {
        Ok(v) => v.trim(),
        Err(_) => return false,
    };
    if s.is_empty() {
        return false;
    }
    let Some((name, rest)) = s.split_once(':') else {
        return false;
    };
    if name.is_empty() {
        return false;
    }
    let mut parts = rest.split('|');
    let Some(val_str) = parts.next() else {
        return false;
    };
    let Some(kind) = parts.next() else {
        return false;
    };
    let Ok(mut val) = val_str.trim().parse::<f64>() else {
        return false;
    };
    if !val.is_finite() {
        return false;
    }
    let is_sum = match kind.trim() {
        "c" => true,
        "g" | "ms" | "h" | "d" | "s" => false,
        _ => return false,
    };

    let mut sample_rate = 1.0f64;
    let mut tags: [(&[u8], &[u8]); 16] = [(&[], &[]); 16];
    let mut tag_len = 0usize;

    for part in parts {
        if let Some(rate_str) = part.strip_prefix('@') {
            if let Ok(r) = rate_str.parse::<f64>()
                && r > 0.0
                && r <= 1.0
            {
                sample_rate = r;
            }
        } else if let Some(tag_list) = part.strip_prefix('#') {
            for t in tag_list.split(',') {
                if tag_len >= tags.len() {
                    break;
                }
                let t = t.trim();
                if t.is_empty() {
                    continue;
                }
                if let Some((k, v)) = t.split_once(':') {
                    tags[tag_len] = (k.as_bytes(), v.as_bytes());
                } else {
                    tags[tag_len] = (t.as_bytes(), b"true");
                }
                tag_len += 1;
            }
        }
    }

    if is_sum && sample_rate < 1.0 {
        val /= sample_rate;
    }
    enc.push_gauge_or_sum(name.as_bytes(), is_sum, 0, val, &tags[..tag_len]);
    true
}

/// Bind and spawn configured `StatsD` / `DogStatsD` UDP and/or TCP listeners.
///
/// # Errors
/// Returns `std::io::Error` if any bind address is invalid or socket bind fails.
pub fn spawn_statsd_source(
    cfg: &StatsdSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<StatsdSourceHandle> {
    spawn_statsd_source_with_transport(cfg, sink, metrics, shutdown_rx, None, None)
}

/// Bind and spawn configured `StatsD` / `DogStatsD` UDP and/or TCP listeners, dispatching
/// through `io_uring_transport` when `io_uring` resolves to [`TransportBackend::IoUring`].
///
/// # Errors
/// Returns `std::io::Error` if any bind address, transport config, or socket bind fails.
#[allow(clippy::too_many_lines)]
pub fn spawn_statsd_source_with_transport(
    cfg: &StatsdSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    io_uring: Option<&IoUringConfig>,
    io_uring_metrics: Option<Arc<IoUringMetrics>>,
) -> std::io::Result<StatsdSourceHandle> {
    if !cfg.enabled {
        return Ok(StatsdSourceHandle {
            udp_addr: None,
            tcp_addr: None,
            tasks: Vec::new(),
        });
    }
    let mut tasks = Vec::new();
    let mut udp_bound = None;
    let mut tcp_bound = None;
    let svc: Arc<[u8]> = Arc::from(cfg.default_service.as_bytes());
    let batch_max = cfg.batch_max_metrics.max(1);
    let flush_dur = Duration::from_millis(cfg.flush_interval_ms.clamp(10, 5_000));
    let active_uring = io_uring.filter(|u| u.effective_backend() == TransportBackend::IoUring);
    let uring_metrics = io_uring_metrics.unwrap_or_else(|| Arc::new(IoUringMetrics::default()));

    if !cfg.udp_addr.trim().is_empty() {
        let addr: SocketAddr = cfg.udp_addr.trim().parse().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid sources.statsd.udp_addr: {e}"),
            )
        })?;
        if let Some(ucfg) = active_uring {
            let (bound, task) = spawn_statsd_udp_transport(
                addr,
                cfg.reuse_port,
                ucfg,
                Arc::clone(&uring_metrics),
                &svc,
                batch_max,
                flush_dur,
                Arc::clone(&sink),
                Arc::clone(&metrics),
                shutdown_rx.clone(),
            )?;
            udp_bound = Some(bound);
            tasks.push(task);
        } else {
            let sock = bind_source_udp(addr, cfg.reuse_port)?;
            udp_bound = Some(sock.local_addr()?);
            let svc_c = Arc::clone(&svc);
            let sink_c = Arc::clone(&sink);
            let metrics_c = Arc::clone(&metrics);
            let mut srx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_UDP_PACKET];
                let mut enc = OtlpMetricBatchEncoder::new("hallow.source.statsd", &svc_c);
                let mut tick = tokio::time::interval(flush_dur);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = srx.changed() => break,
                        res = sock.recv(&mut buf) => {
                            let Ok(n) = res else { continue };
                            for line in buf[..n].split(|&b| b == b'\n') {
                                let _ = encode_statsd_line(line, &mut enc);
                            }
                            if enc.len() >= batch_max {
                                flush_metric_enc(&mut enc, &sink_c, &metrics_c, &metrics_c.statsd_metrics);
                            }
                        }
                        _ = tick.tick() => {
                            flush_metric_enc(&mut enc, &sink_c, &metrics_c, &metrics_c.statsd_metrics);
                        }
                    }
                }
                flush_metric_enc(&mut enc, &sink_c, &metrics_c, &metrics_c.statsd_metrics);
            }));
        }
    }

    if !cfg.tcp_addr.trim().is_empty() {
        let addr: SocketAddr = cfg.tcp_addr.trim().parse().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid sources.statsd.tcp_addr: {e}"),
            )
        })?;
        if let Some(ucfg) = active_uring {
            let (bound, task) = spawn_statsd_tcp_transport(
                addr,
                cfg.reuse_port,
                ucfg,
                uring_metrics,
                &svc,
                batch_max,
                flush_dur,
                sink,
                metrics,
                shutdown_rx,
            )?;
            tcp_bound = Some(bound);
            tasks.push(task);
        } else {
            let listener = bind_source_tcp(addr, cfg.reuse_port)?;
            tcp_bound = Some(listener.local_addr()?);
            let mut srx = shutdown_rx;
            tasks.push(tokio::spawn(async move {
                let mut conns: Vec<JoinHandle<()>> = Vec::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = srx.changed() => break,
                        (mut stream, _, place) = accept::client(&listener) => {
                            let svc_c = Arc::clone(&svc);
                            let sink_c = Arc::clone(&sink);
                            let metrics_c = Arc::clone(&metrics);
                            let mut crx = srx.clone();
                            conns.retain(|h| !h.is_finished());
                            conns.push(tokio::spawn(async move {
                                let _place = place;
                                let mut enc = OtlpMetricBatchEncoder::new("hallow.source.statsd", &svc_c);
                                let mut read_buf = [0u8; 8192];
                                let mut acc_buf = Vec::with_capacity(8192);
                                let mut tick = tokio::time::interval(flush_dur);
                                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                                let mut stop = StreamStop::new(&crx);
                                loop {
                                    tokio::select! {
                                        _ = crx.changed() => break,
                                        r = stream.read(&mut read_buf) => {
                                            match r {
                                                Ok(0) | Err(_) => break,
                                                Ok(n) => {
                                                    push_statsd_tcp_chunk_blocking(
                                                        &read_buf[..n],
                                                        &mut acc_buf,
                                                        &mut enc,
                                                        batch_max,
                                                        &sink_c,
                                                        &metrics_c,
                                                        &mut stop,
                                                    )
                                                    .await;
                                                }
                                            }
                                        }
                                        _ = tick.tick() => {
                                            flush_metric_enc_blocking(
                                                &mut enc,
                                                "statsd_tcp",
                                                &sink_c,
                                                &metrics_c,
                                                &metrics_c.statsd_metrics,
                                                &mut stop,
                                            )
                                            .await;
                                        }
                                    }
                                }
                                if !acc_buf.is_empty() {
                                    let _ = encode_statsd_line(&acc_buf, &mut enc);
                                }
                                flush_metric_enc_blocking(
                                    &mut enc,
                                    "statsd_tcp",
                                    &sink_c,
                                    &metrics_c,
                                    &metrics_c.statsd_metrics,
                                    &mut stop,
                                )
                                .await;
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
            }));
        }
    }

    Ok(StatsdSourceHandle {
        udp_addr: udp_bound,
        tcp_addr: tcp_bound,
        tasks,
    })
}

fn deliver_metric_batch(
    payload: Bytes,
    n: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    counter: &std::sync::atomic::AtomicU64,
) {
    if sink.send_metrics(payload) {
        counter.fetch_add(n as u64, Ordering::Relaxed);
    } else {
        metrics.record_backpressure_drop("statsd_udp", n as u64, "udp_backpressure");
    }
}

fn flush_metric_enc(
    enc: &mut OtlpMetricBatchEncoder,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    counter: &std::sync::atomic::AtomicU64,
) {
    if let Some((payload, n)) = enc.finish() {
        deliver_metric_batch(payload, n, sink, metrics, counter);
    }
}

async fn flush_metric_enc_blocking(
    enc: &mut OtlpMetricBatchEncoder,
    source: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    counter: &std::sync::atomic::AtomicU64,
    stop: &mut StreamStop,
) {
    if let Some((payload, n)) = enc.finish() {
        let _ =
            send_metrics_blocking_until_shutdown(payload, n, source, sink, metrics, counter, stop)
                .await;
    }
}

async fn push_statsd_tcp_chunk_blocking(
    chunk: &[u8],
    acc_buf: &mut Vec<u8>,
    enc: &mut OtlpMetricBatchEncoder,
    batch_max: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    stop: &mut StreamStop,
) {
    if acc_buf.is_empty() {
        let mut pos = 0usize;
        while let Some(rel) = memchr(b'\n', &chunk[pos..]) {
            let line_end = pos + rel;
            let _ = encode_statsd_line(&chunk[pos..line_end], enc);
            pos = line_end + 1;
            if enc.len() >= batch_max {
                flush_metric_enc_blocking(
                    enc,
                    "statsd_tcp",
                    sink,
                    metrics,
                    &metrics.statsd_metrics,
                    stop,
                )
                .await;
            }
        }
        if pos < chunk.len() {
            let rem = &chunk[pos..];
            if rem.len() <= 64 * 1024 {
                acc_buf.extend_from_slice(rem);
            }
        }
        return;
    }

    acc_buf.extend_from_slice(chunk);
    let mut pos = 0usize;
    while let Some(rel) = memchr(b'\n', &acc_buf[pos..]) {
        let line_end = pos + rel;
        let _ = encode_statsd_line(&acc_buf[pos..line_end], enc);
        pos = line_end + 1;
        if enc.len() >= batch_max {
            flush_metric_enc_blocking(
                enc,
                "statsd_tcp",
                sink,
                metrics,
                &metrics.statsd_metrics,
                stop,
            )
            .await;
        }
    }
    if pos >= acc_buf.len() {
        acc_buf.clear();
    } else if pos > 0 {
        acc_buf.drain(..pos);
    }
    if acc_buf.len() > 64 * 1024 {
        acc_buf.clear();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_statsd_udp_transport(
    addr: SocketAddr,
    reuse_port: bool,
    uring_cfg: &IoUringConfig,
    uring_metrics: Arc<IoUringMetrics>,
    svc: &[u8],
    batch_max: usize,
    flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let svc_f: Arc<[u8]> = Arc::from(svc);

    let transport = spawn_udp_per_worker_ingress(
        addr,
        reuse_port,
        uring_cfg,
        uring_metrics,
        flush_dur,
        shutdown_rx,
        move || {
            let mut enc = OtlpMetricBatchEncoder::new("hallow.source.statsd", &svc_f);
            let w_sink = Arc::clone(&sink);
            let w_metrics = Arc::clone(&metrics);
            move |ev: UdpWorkerEvent<'_>| match ev {
                UdpWorkerEvent::Datagram(pkt) => {
                    for line in pkt.split(|&b| b == b'\n') {
                        let _ = encode_statsd_line(line, &mut enc);
                    }
                    if enc.len() >= batch_max {
                        flush_metric_enc(&mut enc, &w_sink, &w_metrics, &w_metrics.statsd_metrics);
                    }
                }
                UdpWorkerEvent::Flush => {
                    flush_metric_enc(&mut enc, &w_sink, &w_metrics, &w_metrics.statsd_metrics);
                }
            }
        },
    )?;

    let local_addr = transport.local_addr();
    let task = tokio::spawn(async move {
        let _ = transport.join().await;
    });

    Ok((local_addr, task))
}

struct StatsdTcpStreamHandler {
    acc_buf: Vec<u8>,
    enc: OtlpMetricBatchEncoder,
    batch_max: usize,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    pending: std::collections::VecDeque<(Bytes, usize)>,
}

impl StatsdTcpStreamHandler {
    fn queue_or_send(&mut self, payload: Bytes, count: usize) {
        if self.pending.is_empty() && self.sink.send_metrics(payload.clone()) {
            self.metrics
                .statsd_metrics
                .fetch_add(count as u64, Ordering::Relaxed);
        } else {
            self.pending.push_back((payload, count));
        }
    }

    fn flush_encoder(&mut self) {
        if let Some((payload, count)) = self.enc.finish() {
            self.queue_or_send(payload, count);
        }
    }
}

impl TcpStreamHandler for StatsdTcpStreamHandler {
    fn on_event(&mut self, ev: TcpChunkEvent<'_>) {
        match ev {
            TcpChunkEvent::Data(chunk) => {
                if self.acc_buf.is_empty() {
                    let mut pos = 0usize;
                    while let Some(rel) = memchr(b'\n', &chunk[pos..]) {
                        let line_end = pos + rel;
                        let _ = encode_statsd_line(&chunk[pos..line_end], &mut self.enc);
                        pos = line_end + 1;
                        if self.enc.len() >= self.batch_max {
                            self.flush_encoder();
                        }
                    }
                    if pos < chunk.len() {
                        let rem = &chunk[pos..];
                        if rem.len() <= 64 * 1024 {
                            self.acc_buf.extend_from_slice(rem);
                        }
                    }
                } else {
                    self.acc_buf.extend_from_slice(chunk);
                    let mut pos = 0usize;
                    while let Some(rel) = memchr(b'\n', &self.acc_buf[pos..]) {
                        let line_end = pos + rel;
                        let _ = encode_statsd_line(&self.acc_buf[pos..line_end], &mut self.enc);
                        pos = line_end + 1;
                        if self.enc.len() >= self.batch_max {
                            self.flush_encoder();
                        }
                    }
                    if pos >= self.acc_buf.len() {
                        self.acc_buf.clear();
                    } else if pos > 0 {
                        self.acc_buf.drain(..pos);
                    }
                    if self.acc_buf.len() > 64 * 1024 {
                        self.acc_buf.clear();
                    }
                }
                self.flush_encoder();
            }
            TcpChunkEvent::Eof => {
                if !self.acc_buf.is_empty() {
                    let _ = encode_statsd_line(&self.acc_buf, &mut self.enc);
                    self.acc_buf.clear();
                }
                self.flush_encoder();
            }
        }
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    fn flush_pending(&mut self) -> bool {
        while let Some((payload, count)) = self.pending.front() {
            if self.sink.send_metrics(payload.clone()) {
                let count = *count;
                self.pending.pop_front();
                self.metrics
                    .statsd_metrics
                    .fetch_add(count as u64, Ordering::Relaxed);
            } else {
                return false;
            }
        }
        true
    }

    fn on_shutdown_drop(&mut self) {
        let mut dropped = 0u64;
        while let Some((_, count)) = self.pending.pop_front() {
            dropped = dropped.saturating_add(count as u64);
        }
        if dropped > 0 {
            self.metrics
                .record_backpressure_drop("statsd_tcp", dropped, "shutdown_timeout");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_statsd_tcp_transport(
    addr: SocketAddr,
    reuse_port: bool,
    uring_cfg: &IoUringConfig,
    uring_metrics: Arc<IoUringMetrics>,
    svc: &[u8],
    batch_max: usize,
    _flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let svc_f: Arc<[u8]> = Arc::from(svc);

    let transport = spawn_tcp_stream_ingress_backpressured(
        addr,
        reuse_port,
        uring_cfg,
        uring_metrics,
        shutdown_rx,
        move |_peer| StatsdTcpStreamHandler {
            acc_buf: Vec::with_capacity(8192),
            enc: OtlpMetricBatchEncoder::new("hallow.source.statsd", &svc_f),
            batch_max,
            sink: Arc::clone(&sink),
            metrics: Arc::clone(&metrics),
            pending: std::collections::VecDeque::new(),
        },
    )?;

    let local_addr = transport.local_addr();
    let task = tokio::spawn(async move {
        let _ = transport.join().await;
    });

    Ok((local_addr, task))
}

// ============================================================================
// 3. Fluentd / Fluent Bit Forward (Pure-Rust MessagePack + Chunk ACK)
// ============================================================================

/// Declarative `[sources.fluent]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FluentSourceConfig {
    pub enabled: bool,
    pub addr: String,
    pub default_service: String,
    pub max_frame_bytes: usize,
    pub reuse_port: bool,
    pub tls: ServerTlsConfig,
}

impl Default for FluentSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            addr: "0.0.0.0:24224".to_owned(),
            default_service: "fluent".to_owned(),
            max_frame_bytes: MAX_FLUENT_FRAME,
            reuse_port: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Handle to live `Fluentd` / `Fluent Bit` Forward listener task.
#[derive(Debug)]
pub struct FluentSourceHandle {
    pub addr: Option<SocketAddr>,
    task: Option<JoinHandle<()>>,
}

impl FluentSourceHandle {
    /// Wait for the Fluent Forward listener task to exit after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Minimal pure-safe `MessagePack` AST used by the Fluent Forward v1 protocol decoder.
#[derive(Debug, Clone, PartialEq)]
pub enum MsgPackVal {
    Nil,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Str(String),
    Bin(Vec<u8>),
    Array(Vec<MsgPackVal>),
    Map(Vec<(MsgPackVal, MsgPackVal)>),
    /// Fluentd `EventTime` (`ext type=0`, 8 bytes: BE u32 sec + BE u32 nsec).
    Ext(i8, Vec<u8>),
}

const MAX_MSGPACK_NODES: usize = 16_384;

impl MsgPackVal {
    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_timestamp_ns(&self) -> u64 {
        match self {
            Self::Uint(s) => s.saturating_mul(1_000_000_000),
            Self::Int(s) if *s > 0 => u64::try_from(*s).unwrap_or(0).saturating_mul(1_000_000_000),
            Self::Ext(0, b) if b.len() == 8 => {
                let sec = u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
                let nsec = u64::from(u32::from_be_bytes([b[4], b[5], b[6], b[7]]));
                sec.saturating_mul(1_000_000_000).saturating_add(nsec)
            }
            _ => 0,
        }
    }

    pub(super) fn to_json_string(&self) -> String {
        let mut out = String::new();
        // (a frame is not larger, and what is cut is not JSON)
        self.write_json(&mut out, 8 * MAX_FLUENT_FRAME);
        out
    }

    fn write_json(&self, out: &mut String, max_bytes: usize) {
        if out.len() >= max_bytes {
            return;
        }
        match self {
            Self::Nil => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Uint(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Float(f) => {
                if f.is_finite() {
                    let _ = write!(out, "{f}");
                } else {
                    out.push_str("null");
                }
            }
            Self::Str(s) => write_json_escaped(s, out, max_bytes),
            Self::Bin(b) => {
                let slice = &b[..b.len().min(max_bytes.saturating_sub(out.len()))];
                write_json_escaped(&String::from_utf8_lossy(slice), out, max_bytes);
            }
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if out.len() >= max_bytes {
                        break;
                    }
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out, max_bytes);
                }
                out.push(']');
            }
            Self::Map(pairs) => {
                out.push('{');
                for (i, (k, v)) in pairs.iter().enumerate() {
                    if out.len() >= max_bytes {
                        break;
                    }
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_map_key(k, out, max_bytes);
                    out.push(':');
                    v.write_json(out, max_bytes);
                }
                out.push('}');
            }
            Self::Ext(t, b) => {
                let _ = write!(out, "{{\"ext_type\":{t},\"len\":{}}}", b.len());
            }
        }
    }
}

fn write_json_map_key(key: &MsgPackVal, out: &mut String, max_bytes: usize) {
    match key {
        MsgPackVal::Str(ks) => write_json_escaped(ks, out, max_bytes),
        MsgPackVal::Int(n) => {
            let _ = write!(out, "\"{n}\"");
        }
        MsgPackVal::Uint(n) => {
            let _ = write!(out, "\"{n}\"");
        }
        MsgPackVal::Bool(b) => out.push_str(if *b { "\"true\"" } else { "\"false\"" }),
        MsgPackVal::Nil => out.push_str("\"null\""),
        MsgPackVal::Float(f) => {
            if f.is_finite() {
                let _ = write!(out, "\"{f}\"");
            } else {
                out.push_str("\"null\"");
            }
        }
        MsgPackVal::Bin(b) => {
            let slice = &b[..b.len().min(256)];
            write_json_escaped(&String::from_utf8_lossy(slice), out, max_bytes);
        }
        // Never recursively re-escape compound map keys; nested maps-as-keys
        // cause 2^depth exponential backslash amplification under adversarial input.
        MsgPackVal::Array(_) => out.push_str("\"[array]\""),
        MsgPackVal::Map(_) => out.push_str("\"[map]\""),
        MsgPackVal::Ext(t, _) => {
            let _ = write!(out, "\"ext:{t}\"");
        }
    }
}

fn write_json_escaped(s: &str, out: &mut String, max_bytes: usize) {
    out.push('"');
    for ch in s.chars() {
        if out.len() >= max_bytes {
            break;
        }
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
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

/// Outcome of attempting to decode one `MessagePack` object from a TCP stream buffer.
#[derive(Debug, PartialEq)]
pub enum MsgPackDecode {
    /// Complete value decoded along with total bytes consumed.
    Ok(MsgPackVal, usize),
    /// Buffer ended mid-value; wait for more TCP bytes.
    Incomplete,
    /// Invalid or overly nested `MessagePack` stream.
    Invalid,
}

/// Decode one complete `MessagePack` value starting at `src[0]` with recursion and node caps.
pub fn decode_msgpack(src: &[u8]) -> MsgPackDecode {
    let mut pos = 0usize;
    let mut nodes_left = MAX_MSGPACK_NODES;
    match decode_mp_inner(src, &mut pos, 0, &mut nodes_left) {
        Ok(v) => MsgPackDecode::Ok(v, pos),
        Err(true) => MsgPackDecode::Incomplete,
        Err(false) => MsgPackDecode::Invalid,
    }
}

fn mp_take<'a>(src: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], bool> {
    let end = pos.checked_add(n).ok_or(false)?;
    if end > src.len() {
        return Err(true);
    }
    let slice = &src[*pos..end];
    *pos = end;
    Ok(slice)
}

#[allow(clippy::too_many_lines)]
fn decode_mp_inner(
    src: &[u8],
    pos: &mut usize,
    depth: usize,
    nodes_left: &mut usize,
) -> Result<MsgPackVal, bool> {
    if depth > 24 || *nodes_left == 0 {
        return Err(false);
    }
    *nodes_left -= 1;
    let tag = *mp_take(src, pos, 1)?.first().ok_or(true)?;
    match tag {
        0x00..=0x7F => Ok(MsgPackVal::Uint(u64::from(tag))),
        0xE0..=0xFF => Ok(MsgPackVal::Int(i64::from(i8::from_ne_bytes([tag])))),
        0x80..=0x8F => decode_mp_map(src, pos, usize::from(tag & 0x0F), depth, nodes_left),
        0x90..=0x9F => decode_mp_array(src, pos, usize::from(tag & 0x0F), depth, nodes_left),
        0xA0..=0xBF => decode_mp_str(src, pos, usize::from(tag & 0x1F)),
        0xC0 => Ok(MsgPackVal::Nil),
        0xC2 => Ok(MsgPackVal::Bool(false)),
        0xC3 => Ok(MsgPackVal::Bool(true)),
        0xC4 => {
            let n = usize::from(mp_take(src, pos, 1)?[0]);
            Ok(MsgPackVal::Bin(mp_take(src, pos, n)?.to_vec()))
        }
        0xC5 => {
            let b = mp_take(src, pos, 2)?;
            let n = usize::from(u16::from_be_bytes([b[0], b[1]]));
            Ok(MsgPackVal::Bin(mp_take(src, pos, n)?.to_vec()))
        }
        0xC6 => {
            let b = mp_take(src, pos, 4)?;
            let n =
                usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| false)?;
            if n > MAX_FLUENT_FRAME {
                return Err(false);
            }
            Ok(MsgPackVal::Bin(mp_take(src, pos, n)?.to_vec()))
        }
        0xCA => {
            let b = mp_take(src, pos, 4)?;
            Ok(MsgPackVal::Float(f64::from(f32::from_be_bytes([
                b[0], b[1], b[2], b[3],
            ]))))
        }
        0xCB => {
            let b = mp_take(src, pos, 8)?;
            Ok(MsgPackVal::Float(f64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])))
        }
        0xCC => Ok(MsgPackVal::Uint(u64::from(mp_take(src, pos, 1)?[0]))),
        0xCD => {
            let b = mp_take(src, pos, 2)?;
            Ok(MsgPackVal::Uint(u64::from(u16::from_be_bytes([
                b[0], b[1],
            ]))))
        }
        0xCE => {
            let b = mp_take(src, pos, 4)?;
            Ok(MsgPackVal::Uint(u64::from(u32::from_be_bytes([
                b[0], b[1], b[2], b[3],
            ]))))
        }
        0xCF => {
            let b = mp_take(src, pos, 8)?;
            Ok(MsgPackVal::Uint(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])))
        }
        0xD0 => {
            let b = mp_take(src, pos, 1)?[0];
            Ok(MsgPackVal::Int(i64::from(i8::from_ne_bytes([b]))))
        }
        0xD1 => {
            let b = mp_take(src, pos, 2)?;
            Ok(MsgPackVal::Int(i64::from(i16::from_be_bytes([b[0], b[1]]))))
        }
        0xD2 => {
            let b = mp_take(src, pos, 4)?;
            Ok(MsgPackVal::Int(i64::from(i32::from_be_bytes([
                b[0], b[1], b[2], b[3],
            ]))))
        }
        0xD3 => {
            let b = mp_take(src, pos, 8)?;
            Ok(MsgPackVal::Int(i64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])))
        }
        0xD4..=0xD8 => {
            let len = 1usize << usize::from(tag - 0xD4);
            let ext_type = i8::from_ne_bytes([mp_take(src, pos, 1)?[0]]);
            let data = mp_take(src, pos, len)?.to_vec();
            Ok(MsgPackVal::Ext(ext_type, data))
        }
        0xD9 => {
            let n = usize::from(mp_take(src, pos, 1)?[0]);
            decode_mp_str(src, pos, n)
        }
        0xDA => {
            let b = mp_take(src, pos, 2)?;
            let n = usize::from(u16::from_be_bytes([b[0], b[1]]));
            decode_mp_str(src, pos, n)
        }
        0xDB => {
            let b = mp_take(src, pos, 4)?;
            let n =
                usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| false)?;
            if n > MAX_FLUENT_FRAME {
                return Err(false);
            }
            decode_mp_str(src, pos, n)
        }
        0xDC => {
            let b = mp_take(src, pos, 2)?;
            decode_mp_array(
                src,
                pos,
                usize::from(u16::from_be_bytes([b[0], b[1]])),
                depth,
                nodes_left,
            )
        }
        0xDD => {
            let b = mp_take(src, pos, 4)?;
            let n =
                usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| false)?;
            if n > MAX_MSGPACK_NODES {
                return Err(false);
            }
            decode_mp_array(src, pos, n, depth, nodes_left)
        }
        0xDE => {
            let b = mp_take(src, pos, 2)?;
            decode_mp_map(
                src,
                pos,
                usize::from(u16::from_be_bytes([b[0], b[1]])),
                depth,
                nodes_left,
            )
        }
        0xDF => {
            let b = mp_take(src, pos, 4)?;
            let n =
                usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])).map_err(|_| false)?;
            if n > MAX_MSGPACK_NODES {
                return Err(false);
            }
            decode_mp_map(src, pos, n, depth, nodes_left)
        }
        _ => Err(false),
    }
}

fn decode_mp_str(src: &[u8], pos: &mut usize, n: usize) -> Result<MsgPackVal, bool> {
    let bytes = mp_take(src, pos, n)?.to_vec();
    // (Fluentd sends its packed entries as a string, and those are no text)
    Ok(match String::from_utf8(bytes) {
        Ok(text) => MsgPackVal::Str(text),
        Err(other) => MsgPackVal::Bin(other.into_bytes()),
    })
}

fn decode_mp_array(
    src: &[u8],
    pos: &mut usize,
    n: usize,
    depth: usize,
    nodes_left: &mut usize,
) -> Result<MsgPackVal, bool> {
    if n > *nodes_left {
        return Err(false);
    }
    let mut items = Vec::with_capacity(n.min(256));
    for _ in 0..n {
        items.push(decode_mp_inner(src, pos, depth + 1, nodes_left)?);
    }
    Ok(MsgPackVal::Array(items))
}

fn decode_mp_map(
    src: &[u8],
    pos: &mut usize,
    n: usize,
    depth: usize,
    nodes_left: &mut usize,
) -> Result<MsgPackVal, bool> {
    if n.saturating_mul(2) > *nodes_left {
        return Err(false);
    }
    let mut pairs = Vec::with_capacity(n.min(64));
    for _ in 0..n {
        let k = decode_mp_inner(src, pos, depth + 1, nodes_left)?;
        let v = decode_mp_inner(src, pos, depth + 1, nodes_left)?;
        pairs.push((k, v));
    }
    Ok(MsgPackVal::Map(pairs))
}

/// Encode a Fluent Forward chunk ACK `{"ack": chunk}` in `MessagePack` wire format.
pub fn encode_fluent_ack(chunk: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(chunk.len() + 12);
    out.push(0x81); // fixmap(1)
    out.push(0xA3); // fixstr(3)
    out.extend_from_slice(b"ack");
    let len = chunk.len();
    if len <= 31 {
        out.push(0xA0 | u8::try_from(len).unwrap_or(0));
    } else if len <= 255 {
        out.push(0xD9);
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0xDA);
        let l16 = u16::try_from(len).unwrap_or(u16::MAX);
        out.extend_from_slice(&l16.to_be_bytes());
    }
    out.extend_from_slice(chunk.as_bytes());
    out
}

/// Goes through a `MessagePack` value, which may come in parts, without making anything of it.
#[derive(Debug, Clone, Copy)]
struct MsgPackScan {
    /// How much of it is there.
    at: usize,
    /// How many values are to come, also those inside others.
    left: u64,
}

impl MsgPackScan {
    const fn new() -> Self {
        Self { at: 0, left: 1 }
    }

    /// Whether the value is whole in `raw`, which has more at its end each time. `None` if it is no
    /// `MessagePack`.
    fn is_whole(&mut self, raw: &[u8]) -> Option<bool> {
        while self.left > 0 {
            let Some((&marker, rest)) = raw.get(self.at..).and_then(<[u8]>::split_first) else {
                return Some(false);
            };
            let length = |bytes: usize| -> Option<usize> {
                let digits = rest.get(..bytes)?.iter();
                Some(digits.fold(0, |all, digit| all << 8 | usize::from(*digit)))
            };
            // (the bytes that belong to it, and the values inside)
            let parts = match marker {
                0x00..=0x7F | 0xE0..=0xFF | 0xC0 | 0xC2 | 0xC3 => Some((0, 0)),
                0x80..=0x8F => Some((0, 2 * usize::from(marker & 0x0F))),
                0x90..=0x9F => Some((0, usize::from(marker & 0x0F))),
                0xA0..=0xBF => Some((usize::from(marker & 0x1F), 0)),
                0xC1 => return None,
                0xC4 | 0xD9 => length(1).map(|len| (1 + len, 0)),
                0xC5 | 0xDA => length(2).map(|len| (2 + len, 0)),
                0xC6 | 0xDB => length(4).map(|len| (4 + len, 0)),
                0xC7 => length(1).map(|len| (2 + len, 0)),
                0xC8 => length(2).map(|len| (3 + len, 0)),
                0xC9 => length(4).map(|len| (5 + len, 0)),
                0xCC | 0xD0 => Some((1, 0)),
                0xCD | 0xD1 | 0xD4 => Some((2, 0)),
                0xD5 => Some((3, 0)),
                0xCA | 0xCE | 0xD2 => Some((4, 0)),
                0xD6 => Some((5, 0)),
                0xCB | 0xCF | 0xD3 => Some((8, 0)),
                0xD7 => Some((9, 0)),
                0xD8 => Some((17, 0)),
                0xDC => length(2).map(|len| (2, len)),
                0xDD => length(4).map(|len| (4, len)),
                0xDE => length(2).map(|len| (2, 2 * len)),
                0xDF => length(4).map(|len| (4, 2 * len)),
            };
            let Some((bytes, inside)) = parts.filter(|(bytes, _)| *bytes <= rest.len()) else {
                return Some(false);
            };
            self.at += 1 + bytes;
            self.left = self.left - 1 + inside as u64;
        }
        Some(true)
    }

    /// Take the first value off `raw`.
    fn split<'a>(raw: &mut &'a [u8]) -> Option<&'a [u8]> {
        let mut scan = Self::new();
        scan.is_whole(raw)?.then(|| {
            let (value, rest) = raw.split_at(scan.at);
            *raw = rest;
            value
        })
    }
}

/// How many values are in the array that `raw` starts with, and where they start.
fn msgpack_array(raw: &[u8]) -> Option<(usize, &[u8])> {
    let (marker, rest) = raw.split_first()?;
    let (len, rest) = match marker {
        0x90..=0x9F => (usize::from(marker & 0x0F), rest),
        0xDC => {
            let (len, rest) = rest.split_first_chunk()?;
            (usize::from(u16::from_be_bytes(*len)), rest)
        }
        0xDD => {
            let (len, rest) = rest.split_first_chunk()?;
            (usize::try_from(u32::from_be_bytes(*len)).ok()?, rest)
        }
        _ => return None,
    };
    Some((len, rest))
}

/// What a sender put into one message.
#[derive(Debug, Default)]
pub struct FluentMessage {
    /// As OTLP, and how many there are.
    pub logs: Option<(Bytes, usize)>,
    /// Logs that are broken or far too large.
    pub bad: u64,
    /// The sender wants to hear this when its logs are here.
    pub ack: Option<String>,
}

/// Read a message of Fluent Forward v1: one log (`Message`), a list (`Forward`), or logs one after
/// the other in a binary value (`PackedForward`), which can be compressed. Each log is read for itself,
/// so that one that is broken does not take the others with it.
pub fn read_fluent_message(
    message: &[u8],
    default_service: &str,
    max_decompressed: usize,
) -> Option<FluentMessage> {
    let value_of = |raw: &[u8]| match decode_msgpack(raw) {
        MsgPackDecode::Ok(value, _) => Some(value),
        _ => None,
    };
    let (len, mut rest) = msgpack_array(message).filter(|(len, _)| (2..=8).contains(len))?;
    let mut parts = [&b""[..]; 8];
    for part in &mut parts[..len] {
        *part = MsgPackScan::split(&mut rest)?;
    }
    let tag = value_of(parts[0])?;
    let tag = tag.as_str().unwrap_or(default_service);
    let svc = if tag.is_empty() { default_service } else { tag };

    let mut out = FluentMessage::default();
    let mut compressed_gzip = false;
    if len >= 3
        && let Some(MsgPackVal::Map(opts)) = value_of(parts[len - 1])
    {
        for (k, v) in &opts {
            match (k.as_str(), v.as_str()) {
                (Some("chunk"), Some(chunk)) => out.ack = Some(chunk.to_owned()),
                (Some("compressed"), Some(kind)) => {
                    compressed_gzip = kind.eq_ignore_ascii_case("gzip");
                }
                _ => {}
            }
        }
    }

    let mut enc = OtlpLogBatchEncoder::new("hallow.source.fluent");
    let mut push = {
        let (enc, mut records) = (&mut enc, Records::default());
        move |time: &MsgPackVal, record: &MsgPackVal| {
            // (Fluent Bit can have the time in a list with what it knows besides the record)
            let time = match time {
                MsgPackVal::Array(items) => items.first().unwrap_or(&MsgPackVal::Nil),
                time => time,
            };
            let around = Around {
                service: svc,
                time_ns: time.as_timestamp_ns(),
                attributes: &[(b"fluent.tag", tag.as_bytes())],
                ..Around::default()
            };
            records.push_fluent(enc, record, &around);
        }
    };
    if let Some((_, entries)) = msgpack_array(parts[1]) {
        out.bad = read_fluent_entries(entries, &mut push);
    } else {
        match value_of(parts[1])? {
            packed @ (MsgPackVal::Bin(_) | MsgPackVal::Str(_)) if len <= 3 => {
                let packed = match packed {
                    MsgPackVal::Str(text) => text.into_bytes(),
                    MsgPackVal::Bin(bytes) => bytes,
                    _ => Vec::new(),
                };
                let packed = if compressed_gzip {
                    decompress_http_body("gzip", &packed, max_decompressed).ok()?
                } else {
                    packed
                };
                out.bad = read_fluent_entries(&packed, &mut push);
            }
            time if len >= 3 => push(&time, &value_of(parts[2])?),
            _ => return None,
        }
    }
    out.logs = enc.finish();
    Some(out)
}

/// Read `[time, record]` pairs that come one after the other. Returns how many could not be read.
fn read_fluent_entries(mut entries: &[u8], push: &mut impl FnMut(&MsgPackVal, &MsgPackVal)) -> u64 {
    let mut bad = 0;
    while !entries.is_empty() {
        let (value, len) = match decode_msgpack(entries) {
            MsgPackDecode::Ok(value, len) => (Some(value), len),
            // (if its end is not known, nothing after it is either)
            _ => (
                None,
                MsgPackScan::split(&mut &*entries).map_or(entries.len(), <[u8]>::len),
            ),
        };
        entries = &entries[len..];
        match value {
            Some(MsgPackVal::Array(pair)) if pair.len() >= 2 => push(&pair[0], &pair[1]),
            _ => bad += 1,
        }
    }
    bad
}

/// Bind and spawn the `Fluentd` / `Fluent Bit` Forward TCP/TLS listener.
///
/// # Errors
/// Returns `std::io::Error` on invalid bind address or TLS cert error.
pub fn spawn_fluent_source(
    cfg: &FluentSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<FluentSourceHandle> {
    if !cfg.enabled {
        return Ok(FluentSourceHandle {
            addr: None,
            task: None,
        });
    }
    let addr: SocketAddr = cfg.addr.trim().parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid sources.fluent.addr: {e}"),
        )
    })?;
    let tls = ReloadableServerTls::new(&cfg.tls, &[])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let listener = bind_source_tcp(addr, cfg.reuse_port)?;
    let bound = listener.local_addr()?;
    let default_svc: Arc<str> = Arc::from(cfg.default_service.as_str());
    let max_frame = cfg.max_frame_bytes.max(4096);

    let task = tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                (stream, _, place) = accept::client(&listener) => {
                    let acceptor = tls.load();
                    let svc = Arc::clone(&default_svc);
                    let sink_c = Arc::clone(&sink);
                    let metrics_c = Arc::clone(&metrics);
                    let mut crx = shutdown_rx.clone();
                    conns.retain(|h| !h.is_finished());
                    conns.push(tokio::spawn(async move {
                        let _place = place;
                        if let Some(acc) = acceptor {
                            if let Some(ts) = accept::tls(&acc, stream, "fluent").await {
                                serve_fluent_stream(ts, &svc, max_frame, &sink_c, &metrics_c, &mut crx).await;
                            }
                        } else {
                            serve_fluent_stream(stream, &svc, max_frame, &sink_c, &metrics_c, &mut crx).await;
                        }
                    }));
                }
            }
        }
        for c in conns {
            let _ = tokio::time::timeout(Duration::from_millis(500), c).await;
        }
    });

    Ok(FluentSourceHandle {
        addr: Some(bound),
        task: Some(task),
    })
}

async fn serve_fluent_stream<S>(
    mut stream: S,
    default_service: &str,
    max_frame: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut read_buf = vec![0u8; 16 * 1024];
    let mut acc = Vec::with_capacity(16 * 1024);
    let mut scan = MsgPackScan::new();
    let mut stop = StreamStop::new(shutdown_rx);
    loop {
        let n = tokio::select! {
            _ = shutdown_rx.changed() => break,
            read = stream.read(&mut read_buf) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            },
        };
        if acc.len().saturating_add(n) > max_frame {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            log_bad_fluent("message larger than max_frame_bytes", 1);
            break;
        }
        acc.extend_from_slice(&read_buf[..n]);
        while !acc.is_empty() {
            match scan.is_whole(&acc) {
                Some(true) => {}
                Some(false) => break,
                None => {
                    metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                    log_bad_fluent("not MessagePack", 1);
                    return;
                }
            }
            let message = read_fluent_message(&acc[..scan.at], default_service, max_frame);
            acc.drain(..scan.at);
            scan = MsgPackScan::new();
            let Some(message) = message else {
                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                log_bad_fluent("message of an unknown form", 1);
                continue;
            };
            if message.bad > 0 {
                let bad = &metrics.rejected_bad_payload;
                bad.fetch_add(message.bad, Ordering::Relaxed);
                log_bad_fluent("logs that are broken or too large", message.bad);
            }
            if let Some((wire, count)) = message.logs {
                let is_sent = send_logs_blocking_until_shutdown(
                    wire,
                    count,
                    "fluent_tcp",
                    sink,
                    metrics,
                    &metrics.fluent_events,
                    &mut stop,
                )
                .await;
                if !is_sent {
                    continue;
                }
            }
            // (sending what is broken again would not mend it)
            if let Some(chunk) = message.ack {
                let ack = encode_fluent_ack(&chunk);
                if stream.write_all(&ack).await.is_err() || stream.flush().await.is_err() {
                    return;
                }
            }
        }
    }
}

fn log_bad_fluent(what: &str, count: u64) {
    static LOG: RateLimitedLog = RateLimitedLog::new();
    let count = count.to_string();
    let fields = [("what", what), ("count", count.as_str())];
    LOG.emit(LogLevel::Error, "fluent_logs_not_read", &fields);
}

// ============================================================================
// 4. Splunk S2S v3/v4 Binary Forwarder Source (TCP/TLS)
// ============================================================================

/// Declarative `[sources.splunk_s2s]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SplunkS2sSourceConfig {
    pub enabled: bool,
    pub addr: String,
    pub default_service: String,
    pub max_frame_bytes: usize,
    pub reuse_port: bool,
    pub tls: ServerTlsConfig,
}

impl Default for SplunkS2sSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            addr: "0.0.0.0:9997".to_owned(),
            default_service: "splunk-s2s".to_owned(),
            max_frame_bytes: MAX_S2S_FRAME,
            reuse_port: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Handle to live Splunk S2S listener task.
#[derive(Debug)]
pub struct SplunkS2sSourceHandle {
    pub addr: Option<SocketAddr>,
    task: Option<JoinHandle<()>>,
}

impl SplunkS2sSourceHandle {
    /// Wait for the Splunk S2S listener task to exit after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Decode one Splunk S2S v3/v4 binary event payload (after the 4-byte length prefix)
/// into an OTLP log record.
pub fn decode_s2s_event_frame(
    frame: &[u8],
    default_service: &str,
    enc: &mut OtlpLogBatchEncoder,
) -> bool {
    if frame.len() < 4 {
        return false;
    }
    let map_count = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if map_count == 0 || map_count > 1024 {
        return false;
    }
    let mut pos = 4usize;
    let mut host = "";
    let mut source = "";
    let mut sourcetype = "";
    let mut index = "";
    let mut raw_body = "";
    let mut ts_ns = 0u64;

    for _ in 0..map_count {
        let Some((k, p1)) = read_s2s_cstr(frame, pos) else {
            return false;
        };
        let Some((v, p2)) = read_s2s_cstr(frame, p1) else {
            return false;
        };
        pos = p2;
        match k {
            "MetaData:Host" | "host" => host = v.strip_prefix("host::").unwrap_or(v),
            "MetaData:Source" | "source" => source = v.strip_prefix("source::").unwrap_or(v),
            "MetaData:Sourcetype" | "sourcetype" => {
                sourcetype = v.strip_prefix("sourcetype::").unwrap_or(v);
            }
            "_MetaData:Index" | "index" => index = v,
            "_raw" => raw_body = v,
            "_time" => {
                if let Ok(sec) = v.parse::<f64>()
                    && sec.is_finite()
                    && sec > 0.0
                {
                    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                    {
                        ts_ns = (sec * 1_000_000_000.0) as u64;
                    }
                }
            }
            _ => {}
        }
    }

    if raw_body.is_empty() && source.is_empty() && host.is_empty() {
        return false;
    }
    let svc = if !sourcetype.is_empty() {
        sourcetype
    } else if !source.is_empty() {
        source
    } else {
        default_service
    };
    let mut attrs: [(&[u8], &[u8]); 4] = [(&[], &[]); 4];
    let mut alen = 0usize;
    if !host.is_empty() {
        attrs[alen] = (b"host.name", host.as_bytes());
        alen += 1;
    }
    if !source.is_empty() {
        attrs[alen] = (b"splunk.source", source.as_bytes());
        alen += 1;
    }
    if !sourcetype.is_empty() {
        attrs[alen] = (b"splunk.sourcetype", sourcetype.as_bytes());
        alen += 1;
    }
    if !index.is_empty() {
        attrs[alen] = (b"splunk.index", index.as_bytes());
        alen += 1;
    }
    enc.push_record(
        svc.as_bytes(),
        ts_ns,
        9,
        b"INFO",
        raw_body.as_bytes(),
        &attrs[..alen],
    );
    true
}

fn read_s2s_cstr(buf: &[u8], pos: usize) -> Option<(&str, usize)> {
    let hdr = buf.get(pos..pos.checked_add(4)?)?;
    let len = usize::try_from(u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]])).ok()?;
    let start = pos + 4;
    let end = start.checked_add(len)?;
    let raw = buf.get(start..end)?;
    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    let s = std::str::from_utf8(trimmed).ok()?;
    Some((s, end))
}

/// Bind and spawn the Splunk S2S v3/v4 TCP/TLS listener.
///
/// # Errors
/// Returns `std::io::Error` on invalid bind address or TLS cert error.
pub fn spawn_splunk_s2s_source(
    cfg: &SplunkS2sSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<SplunkS2sSourceHandle> {
    if !cfg.enabled {
        return Ok(SplunkS2sSourceHandle {
            addr: None,
            task: None,
        });
    }
    let addr: SocketAddr = cfg.addr.trim().parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid sources.splunk_s2s.addr: {e}"),
        )
    })?;
    let tls = ReloadableServerTls::new(&cfg.tls, &[])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let listener = bind_source_tcp(addr, cfg.reuse_port)?;
    let bound = listener.local_addr()?;
    let default_svc: Arc<str> = Arc::from(cfg.default_service.as_str());
    let max_frame = cfg.max_frame_bytes.max(1024);

    let task = tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                (stream, _, place) = accept::client(&listener) => {
                    let acceptor = tls.load();
                    let svc = Arc::clone(&default_svc);
                    let sink_c = Arc::clone(&sink);
                    let metrics_c = Arc::clone(&metrics);
                    let mut crx = shutdown_rx.clone();
                    conns.retain(|h| !h.is_finished());
                    conns.push(tokio::spawn(async move {
                        let _place = place;
                        if let Some(acc) = acceptor {
                            if let Some(ts) = accept::tls(&acc, stream, "splunk_s2s").await {
                                serve_s2s_stream(ts, &svc, max_frame, &sink_c, &metrics_c, &mut crx).await;
                            }
                        } else {
                            serve_s2s_stream(stream, &svc, max_frame, &sink_c, &metrics_c, &mut crx).await;
                        }
                    }));
                }
            }
        }
        for c in conns {
            let _ = tokio::time::timeout(Duration::from_millis(500), c).await;
        }
    });

    Ok(SplunkS2sSourceHandle {
        addr: Some(bound),
        task: Some(task),
    })
}

async fn serve_s2s_stream<S>(
    mut stream: S,
    default_service: &str,
    max_frame: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut read_buf = vec![0u8; 16 * 1024];
    let mut acc = Vec::with_capacity(16 * 1024);
    let mut stop = StreamStop::new(shutdown_rx);
    let mut checked_sig = false;
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.splunk_s2s");

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            r = stream.read(&mut read_buf) => {
                match r {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        acc.extend_from_slice(&read_buf[..n]);
                        if !checked_sig {
                            // (the first part may only have the start of it)
                            let start = acc.len().min(S2S_SIGNATURE.len());
                            if acc[..start] == S2S_SIGNATURE[..start] {
                                if acc.len() < S2S_SIG_LEN {
                                    continue;
                                }
                                acc.drain(..S2S_SIG_LEN);
                            }
                            checked_sig = true;
                        }
                        while acc.len() >= 4 {
                            let frame_len = u32::from_be_bytes([acc[0], acc[1], acc[2], acc[3]]) as usize;
                            if frame_len == 0 || frame_len > max_frame {
                                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                                return;
                            }
                            if acc.len() < 4 + frame_len {
                                break;
                            }
                            let ok = decode_s2s_event_frame(&acc[4..4 + frame_len], default_service, &mut enc);
                            acc.drain(..4 + frame_len);
                            if !ok {
                                metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                            }
                            if enc.len() >= 128 {
                                flush_log_enc_blocking(
                                    &mut enc,
                                    "splunk_s2s_tcp",
                                    sink,
                                    metrics,
                                    &metrics.splunk_s2s_events,
                                    &mut stop,
                                )
                                .await;
                            }
                        }
                        flush_log_enc_blocking(
                            &mut enc,
                            "splunk_s2s_tcp",
                            sink,
                            metrics,
                            &metrics.splunk_s2s_events,
                            &mut stop,
                        )
                        .await;
                    }
                }
            }
        }
    }
    flush_log_enc_blocking(
        &mut enc,
        "splunk_s2s_tcp",
        sink,
        metrics,
        &metrics.splunk_s2s_events,
        &mut stop,
    )
    .await;
}

async fn flush_log_enc_blocking(
    enc: &mut OtlpLogBatchEncoder,
    source: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    counter: &std::sync::atomic::AtomicU64,
    stop: &mut StreamStop,
) {
    if let Some((payload, n)) = enc.finish() {
        let _ = send_logs_blocking_until_shutdown(payload, n, source, sink, metrics, counter, stop)
            .await;
    }
}

fn flush_log_enc(
    enc: &mut OtlpLogBatchEncoder,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    counter: &std::sync::atomic::AtomicU64,
) {
    if let Some((payload, n)) = enc.finish() {
        if sink.send_logs(payload) {
            counter.fetch_add(n as u64, Ordering::Relaxed);
        } else {
            metrics.record_backpressure_drop("netflow_udp", n as u64, "udp_backpressure");
        }
    }
}

// ============================================================================
// 5. NetFlow v5 / v9 & IPFIX Source (UDP + Bounded Template Cache)
// ============================================================================

/// Declarative `[sources.netflow]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetflowSourceConfig {
    pub enabled: bool,
    pub udp_addr: String,
    pub default_service: String,
    pub reuse_port: bool,
}

impl Default for NetflowSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            udp_addr: "0.0.0.0:2055".to_owned(),
            default_service: "netflow".to_owned(),
            reuse_port: true,
        }
    }
}

/// Handle to live `NetFlow` / `IPFIX` UDP listener task.
#[derive(Debug)]
pub struct NetflowSourceHandle {
    pub udp_addr: Option<SocketAddr>,
    task: Option<JoinHandle<()>>,
}

impl NetflowSourceHandle {
    /// Wait for the `NetFlow` UDP listener task to exit after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Bounded template cache shared by `NetFlow` v9 (RFC 3954) and `IPFIX` (RFC 7011).
#[derive(Debug, Default)]
pub struct NetflowTemplateCache {
    templates: HashMap<TemplateOf, Vec<(u16, u16)>>,
}

/// Each device numbers its templates for itself: its address, its domain, and the number.
type TemplateOf = (Option<IpAddr>, u32, u16);

impl NetflowTemplateCache {
    fn insert(&mut self, template: TemplateOf, fields: Vec<(u16, u16)>) {
        if self.templates.len() >= MAX_NETFLOW_TEMPLATES && !self.templates.contains_key(&template)
        {
            self.templates.clear();
        }
        self.templates.insert(template, fields);
    }

    fn get(&self, template: TemplateOf) -> Option<&[(u16, u16)]> {
        self.templates.get(&template).map(Vec::as_slice)
    }
}

/// Decode one UDP datagram carrying `NetFlow` v5, `NetFlow` v9, or `IPFIX` flow records
/// into structured JSON OTLP logs. `from` is the device that sent it. Returns the number of flow
/// records decoded.
pub fn decode_netflow_packet(
    pkt: &[u8],
    from: Option<IpAddr>,
    default_service: &str,
    cache: &mut NetflowTemplateCache,
    enc: &mut OtlpLogBatchEncoder,
) -> usize {
    if pkt.len() < 4 {
        return 0;
    }
    let version = u16::from_be_bytes([pkt[0], pkt[1]]);
    match version {
        5 => decode_netflow_v5(pkt, default_service, enc),
        9 | 10 => decode_netflow_v9_or_ipfix(pkt, from, version, default_service, cache, enc),
        _ => 0,
    }
}

fn decode_netflow_v5(pkt: &[u8], svc: &str, enc: &mut OtlpLogBatchEncoder) -> usize {
    if pkt.len() < 24 {
        return 0;
    }
    let count = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let unix_secs = u64::from(u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]));
    let subsec_ns = u64::from(u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]));
    let ts_ns = unix_secs
        .saturating_mul(1_000_000_000)
        .saturating_add(subsec_ns);

    let mut emitted = 0usize;
    let mut off = 24usize;
    for _ in 0..count {
        if off + 48 > pkt.len() {
            break;
        }
        let r = &pkt[off..off + 48];
        off += 48;
        let src_ip = Ipv4Addr::new(r[0], r[1], r[2], r[3]);
        let dst_ip = Ipv4Addr::new(r[4], r[5], r[6], r[7]);
        let pkts = u32::from_be_bytes([r[16], r[17], r[18], r[19]]);
        let octets = u32::from_be_bytes([r[20], r[21], r[22], r[23]]);
        let src_port = u16::from_be_bytes([r[32], r[33]]);
        let dst_port = u16::from_be_bytes([r[34], r[35]]);
        let tcp_flags = r[37];
        let proto = r[38];
        let body = format!(
            "{{\"netflow_version\":5,\"src_ip\":\"{src_ip}\",\"dst_ip\":\"{dst_ip}\",\"src_port\":{src_port},\"dst_port\":{dst_port},\"proto\":{proto},\"packets\":{pkts},\"bytes\":{octets},\"tcp_flags\":{tcp_flags}}}"
        );
        enc.push_record(
            svc.as_bytes(),
            ts_ns,
            9,
            b"INFO",
            body.as_bytes(),
            &[(b"network.protocol", b"netflow_v5")],
        );
        emitted += 1;
    }
    emitted
}

fn decode_netflow_v9_or_ipfix(
    pkt: &[u8],
    from: Option<IpAddr>,
    version: u16,
    svc: &str,
    cache: &mut NetflowTemplateCache,
    enc: &mut OtlpLogBatchEncoder,
) -> usize {
    let (hdr_len, ts_ns, domain_id, template_set_id) = if version == 9 {
        if pkt.len() < 20 {
            return 0;
        }
        let secs = u64::from(u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]));
        let src_id = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
        (20usize, secs.saturating_mul(1_000_000_000), src_id, 0u16)
    } else {
        if pkt.len() < 16 {
            return 0;
        }
        let secs = u64::from(u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]));
        let obs_id = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
        (16usize, secs.saturating_mul(1_000_000_000), obs_id, 2u16)
    };

    let mut off = hdr_len;
    let mut emitted = 0usize;
    while off + 4 <= pkt.len() {
        let set_id = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let set_len = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
        if set_len < 4 || off + set_len > pkt.len() {
            break;
        }
        let set_body = &pkt[off + 4..off + set_len];
        off += set_len;

        if set_id == template_set_id {
            parse_netflow_templates(set_body, version == 10, (from, domain_id), cache);
        } else if set_id >= 256
            && let Some(fields) = cache.get((from, domain_id, set_id))
        {
            let mut rest = set_body;
            while let Some(values) = take_flow_record(fields, &mut rest) {
                let body = format_template_flow_json(version, &values);
                let proto_tag: &[u8] = if version == 9 {
                    b"netflow_v9"
                } else {
                    b"ipfix"
                };
                enc.push_record(
                    svc.as_bytes(),
                    ts_ns,
                    9,
                    b"INFO",
                    body.as_bytes(),
                    &[(b"network.protocol", proto_tag)],
                );
                emitted += 1;
            }
        }
    }
    emitted
}

/// The values of the next record in `rest`, with their types. Nothing if it has no whole one.
fn take_flow_record<'a>(
    fields: &[(u16, u16)],
    rest: &mut &'a [u8],
) -> Option<Vec<(u16, &'a [u8])>> {
    /// The record says itself how long this field is.
    const ANY_LENGTH: u16 = 65535;
    let mut left = *rest;
    let mut take = |len: usize| {
        let (value, after) = left.split_at_checked(len)?;
        left = after;
        Some(value)
    };
    let mut values = Vec::with_capacity(fields.len());
    for &(kind, len) in fields {
        let len = match len {
            ANY_LENGTH => match take(1)?[0] {
                255 => take(2)?.iter().fold(0, |all, b| all << 8 | usize::from(*b)),
                len => usize::from(len),
            },
            len => usize::from(len),
        };
        values.push((kind, take(len)?));
    }
    // (a record of nothing would never end)
    let is_some = left.len() < rest.len();
    *rest = left;
    is_some.then_some(values)
}

/// An enterprise has its own meaning for the number of a field.
const OF_ENTERPRISE: u16 = 0x8000;

fn parse_netflow_templates(
    body: &[u8],
    is_ipfix: bool,
    (from, domain_id): (Option<IpAddr>, u32),
    cache: &mut NetflowTemplateCache,
) {
    let mut pos = 0usize;
    while pos + 4 <= body.len() {
        let tid = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let fcount = usize::from(u16::from_be_bytes([body[pos + 2], body[pos + 3]]));
        pos += 4;
        if fcount == 0 || fcount > 128 {
            break;
        }
        let mut fields = Vec::with_capacity(fcount);
        for _ in 0..fcount {
            if pos + 4 > body.len() {
                return;
            }
            let raw_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let flen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]);
            pos += 4;
            if is_ipfix && raw_type & OF_ENTERPRISE != 0 {
                // Skip 4-byte IPFIX enterprise number
                if pos + 4 > body.len() {
                    return;
                }
                pos += 4;
            }
            fields.push((raw_type, flen));
        }
        cache.insert((from, domain_id, tid), fields);
    }
}

fn format_template_flow_json(version: u16, values: &[(u16, &[u8])]) -> String {
    let mut out = String::with_capacity(192);
    let _ = write!(out, "{{\"netflow_version\":{version}");
    for &(ftype, val) in values {
        match (ftype, val.len()) {
            (8, 4) => {
                let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                let _ = write!(out, ",\"src_ip\":\"{ip}\"");
            }
            (12, 4) => {
                let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                let _ = write!(out, ",\"dst_ip\":\"{ip}\"");
            }
            (27, 16) => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(val);
                let _ = write!(out, ",\"src_ip\":\"{}\"", Ipv6Addr::from(arr));
            }
            (28, 16) => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(val);
                let _ = write!(out, ",\"dst_ip\":\"{}\"", Ipv6Addr::from(arr));
            }
            (7, 2) => {
                let _ = write!(
                    out,
                    ",\"src_port\":{}",
                    u16::from_be_bytes([val[0], val[1]])
                );
            }
            (11, 2) => {
                let _ = write!(
                    out,
                    ",\"dst_port\":{}",
                    u16::from_be_bytes([val[0], val[1]])
                );
            }
            (4, 1) => {
                let _ = write!(out, ",\"proto\":{}", val[0]);
            }
            (1, 4 | 8) => {
                let _ = write!(out, ",\"bytes\":{}", read_be_uint(val));
            }
            (2, 4 | 8) => {
                let _ = write!(out, ",\"packets\":{}", read_be_uint(val));
            }
            (_, len) => {
                let own = if version == 10 && ftype & OF_ENTERPRISE != 0 {
                    "enterprise_"
                } else {
                    ""
                };
                let _ = write!(out, ",\"{own}ie_{}\":", ftype & !OF_ENTERPRISE);
                // (a number has up to 8 bytes, and what is longer is a name or an address)
                let text = std::str::from_utf8(val).map(|text| text.trim_end_matches('\0'));
                match text {
                    _ if len <= 8 => {
                        let _ = write!(out, "{}", read_be_uint(val));
                    }
                    Ok(text) if !text.contains(char::is_control) => {
                        write_json_escaped(text, &mut out, usize::MAX);
                    }
                    _ => {
                        out.push('"');
                        for byte in val {
                            let _ = write!(out, "{byte:02x}");
                        }
                        out.push('"');
                    }
                }
            }
        }
    }
    out.push('}');
    out
}

fn read_be_uint(b: &[u8]) -> u64 {
    let mut v = 0u64;
    for &byte in b.iter().take(8) {
        v = (v << 8) | u64::from(byte);
    }
    v
}

/// Bind and spawn the `NetFlow` v5/v9 & `IPFIX` UDP listener.
///
/// # Errors
/// Returns `std::io::Error` on invalid bind address or socket bind failure.
pub fn spawn_netflow_source(
    cfg: &NetflowSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<NetflowSourceHandle> {
    spawn_netflow_source_with_transport(cfg, sink, metrics, shutdown_rx, None, None)
}

/// Bind and spawn the `NetFlow` v5/v9 & `IPFIX` UDP listener, dispatching through
/// `io_uring_transport` when `io_uring` resolves to [`TransportBackend::IoUring`].
///
/// # Errors
/// Returns `std::io::Error` on invalid bind address, transport config, or socket bind failure.
pub fn spawn_netflow_source_with_transport(
    cfg: &NetflowSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    io_uring: Option<&IoUringConfig>,
    io_uring_metrics: Option<Arc<IoUringMetrics>>,
) -> std::io::Result<NetflowSourceHandle> {
    if !cfg.enabled {
        return Ok(NetflowSourceHandle {
            udp_addr: None,
            task: None,
        });
    }
    let addr: SocketAddr = cfg.udp_addr.trim().parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid sources.netflow.udp_addr: {e}"),
        )
    })?;
    let svc: Arc<str> = Arc::from(cfg.default_service.as_str());
    if let Some(ucfg) = io_uring.filter(|u| u.effective_backend() == TransportBackend::IoUring) {
        let uring_metrics = io_uring_metrics.unwrap_or_else(|| Arc::new(IoUringMetrics::default()));
        let (bound, task) = spawn_netflow_udp_transport(
            addr,
            cfg.reuse_port,
            ucfg,
            uring_metrics,
            svc,
            sink,
            metrics,
            shutdown_rx,
        )?;
        return Ok(NetflowSourceHandle {
            udp_addr: Some(bound),
            task: Some(task),
        });
    }

    let sock = bind_source_udp(addr, cfg.reuse_port)?;
    let bound = sock.local_addr()?;

    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_PACKET];
        let mut cache = NetflowTemplateCache::default();
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.netflow");
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, from)) = res else { continue };
                    let from = Some(from.ip());
                    let count = decode_netflow_packet(&buf[..n], from, &svc, &mut cache, &mut enc);
                    if count > 0 {
                        flush_log_enc(&mut enc, &sink, &metrics, &metrics.netflow_records);
                    }
                }
            }
        }
    });

    Ok(NetflowSourceHandle {
        udp_addr: Some(bound),
        task: Some(task),
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_netflow_udp_transport(
    addr: SocketAddr,
    reuse_port: bool,
    uring_cfg: &IoUringConfig,
    uring_metrics: Arc<IoUringMetrics>,
    svc: Arc<str>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let transport = spawn_udp_per_worker_ingress(
        addr,
        reuse_port,
        uring_cfg,
        uring_metrics,
        Duration::ZERO,
        shutdown_rx,
        move || {
            let mut cache = NetflowTemplateCache::default();
            let mut enc = OtlpLogBatchEncoder::new("hallow.source.netflow");
            let w_svc = Arc::clone(&svc);
            let w_sink = Arc::clone(&sink);
            let w_metrics = Arc::clone(&metrics);
            move |ev: UdpWorkerEvent<'_>| match ev {
                UdpWorkerEvent::Datagram(pkt) => {
                    let count = decode_netflow_packet(pkt, None, &w_svc, &mut cache, &mut enc);
                    if count > 0 {
                        flush_log_enc(&mut enc, &w_sink, &w_metrics, &w_metrics.netflow_records);
                    }
                }
                UdpWorkerEvent::Flush => {
                    flush_log_enc(&mut enc, &w_sink, &w_metrics, &w_metrics.netflow_records);
                }
            }
        },
    )?;
    let local_addr = transport.local_addr();
    let task = tokio::spawn(async move {
        let _ = transport.join().await;
    });
    Ok((local_addr, task))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{
        append_len_field, encode_varint, scan_export_logs_request, scan_export_metrics_request,
    };
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use tokio::net::{TcpStream, UdpSocket};

    #[derive(Default)]
    struct TestSink {
        logs: Mutex<Vec<Bytes>>,
        metrics: Mutex<Vec<Bytes>>,
        reject: AtomicBool,
    }

    impl SourceSink for TestSink {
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

    fn snappy_encode_literal(raw: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(raw.len() as u64, &mut out);
        let len = raw.len();
        if len <= 60 {
            out.push(u8::try_from(len - 1).unwrap() << 2);
        } else {
            let l = u16::try_from(len - 1).unwrap();
            out.push(61 << 2);
            out.extend_from_slice(&l.to_le_bytes());
        }
        out.extend_from_slice(raw);
        out
    }

    #[test]
    fn lz4_frames_are_decompressed_up_to_the_limit() {
        let block = [b"\x3Babc\x03\x00".as_slice(), b"\x50XYZ12"].concat();
        let mut frame = b"\x04\x22\x4D\x18\x60\x40\x82".to_vec();
        frame.extend(u32::try_from(block.len()).unwrap().to_le_bytes());
        frame.extend(&block);
        // (a block that is stored as it is)
        frame.extend((2u32 | 1 << 31).to_le_bytes());
        frame.extend(b"ok\0\0\0\0");
        let text = [b"abc".repeat(6).as_slice(), b"XYZ12ok"].concat();
        assert_eq!(lz4_decompress(&frame, 25).unwrap(), text);
        assert_eq!(
            lz4_decompress(&frame.repeat(2), 50).unwrap(),
            text.repeat(2)
        );
        assert!(lz4_decompress(&frame, 24).is_err());
        for len in 1..frame.len() {
            assert!(lz4_decompress(&frame[..len], 25).is_err(), "cut at {len}");
        }
        // A copy from before the start.
        frame[15..17].copy_from_slice(&[4, 0]);
        assert!(lz4_decompress(&frame, 25).is_err());
    }

    #[test]
    fn snappy_and_prometheus_remote_write_decode_all_tag_types_and_bounds() {
        // Test literal + copy1 + copy2 + copy4 Snappy tags explicitly
        let mut snappy_stream = Vec::new();
        encode_varint(20, &mut snappy_stream); // expected 20 bytes
        snappy_stream.push((5u8) << 2); // 6-byte literal "abcdef"
        snappy_stream.extend_from_slice(b"abcdef");
        // copy1: len=4 (0<<2 | 1), offset=6 -> "abcd"
        snappy_stream.push(0x01);
        snappy_stream.push(6);
        // copy2: len=5 (4<<2 | 2), offset=10 (LE u16) -> "abcde"
        snappy_stream.push((4u8 << 2) | 2);
        snappy_stream.extend_from_slice(&10u16.to_le_bytes());
        // copy4: len=5 (4<<2 | 3), offset=5 (LE u32) -> "abcde"
        snappy_stream.push((4u8 << 2) | 3);
        snappy_stream.extend_from_slice(&5u32.to_le_bytes());
        let dec = snappy_decompress(&snappy_stream, 64).unwrap();
        assert_eq!(dec, b"abcdefabcdabcdeabcde");

        // Error & zip-bomb bounds
        assert!(snappy_decompress(&snappy_stream, 8).is_err());
        assert!(snappy_decompress(&[5, 0x01, 0x00], 64).is_err()); // offset 0
        assert!(snappy_decompress(&[10, 0x00, b'a'], 64).is_err()); // length mismatch

        // Build real prompb.WriteRequest protobuf
        let mut lbl1 = Vec::new();
        append_len_field(1, b"__name__", &mut lbl1);
        append_len_field(2, b"http_requests_total", &mut lbl1);
        let mut lbl2 = Vec::new();
        append_len_field(1, b"method", &mut lbl2);
        append_len_field(2, b"GET", &mut lbl2);
        let mut smp = Vec::new();
        encode_varint((1 << 3) | 1, &mut smp);
        smp.extend_from_slice(&42.5f64.to_le_bytes());
        encode_varint(2 << 3, &mut smp);
        encode_varint(1_700_000_000_000, &mut smp);
        let mut ts = Vec::new();
        append_len_field(1, &lbl1, &mut ts);
        append_len_field(1, &lbl2, &mut ts);
        append_len_field(2, &smp, &mut ts);
        let mut wr = Vec::new();
        append_len_field(1, &ts, &mut wr);

        let compressed = snappy_encode_literal(&wr);
        let (otlp, count) = decode_prom_remote_write(&compressed, true, 1024 * 1024).unwrap();
        assert_eq!(count, 1);
        let mstats = scan_export_metrics_request(&otlp, |_| {}).unwrap();
        assert_eq!(mstats.datapoints_scanned, 1);

        // Raw (non-snappy) mode also works; corrupt returns None
        assert!(decode_prom_remote_write(&wr, false, 1024).is_some());
        assert!(decode_prom_remote_write(b"\xff\xff", true, 1024).is_none());
    }

    #[tokio::test]
    async fn live_statsd_udp_and_tcp_emit_otlp_metrics() {
        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        let off = spawn_statsd_source(
            &StatsdSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(off.udp_addr.is_none() && off.tcp_addr.is_none());
        assert!(
            spawn_statsd_source(
                &StatsdSourceConfig {
                    enabled: true,
                    udp_addr: "bad".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let handle = spawn_statsd_source(
            &StatsdSourceConfig {
                enabled: true,
                udp_addr: "127.0.0.1:0".to_owned(),
                tcp_addr: "127.0.0.1:0".to_owned(),
                batch_max_metrics: 2,
                flush_interval_ms: 20,
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(
            b"req.count:5|c|@0.5|#env:prod,singleton\nmem.used:42.5|g\nbadline\nreq:nan|z\n",
            handle.udp_addr.unwrap(),
        )
        .await
        .unwrap();

        let mut tcp = TcpStream::connect(handle.tcp_addr.unwrap()).await.unwrap();
        tcp.write_all(b"api.lat:12.3|ms|#svc:pay\ncache.hit:1|h\nuniq.u:7|s")
            .await
            .unwrap();
        tcp.shutdown().await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
        handle.join().await;

        assert_eq!(metrics.statsd_metrics.load(Ordering::Relaxed), 5);
        let dp_total: u64 = sink
            .metrics
            .lock()
            .unwrap()
            .iter()
            .map(|b| {
                scan_export_metrics_request(b, |_| {})
                    .unwrap()
                    .datapoints_scanned
            })
            .sum();
        assert_eq!(dp_total, 5);
    }

    #[tokio::test]
    async fn live_fluent_forward_decodes_message_forward_packed_gzip_and_sends_ack() {
        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        let off = spawn_fluent_source(
            &FluentSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(off.addr.is_none());

        let handle = spawn_fluent_source(
            &FluentSourceConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        // 1. Message mode with EventTime ext + chunk option: ["app", EventTime(1700000000, 5), {"k":"v","ok":true,"n":1}, {"chunk":"c1"}]
        let mut msg1 = vec![0x94, 0xA3];
        msg1.extend_from_slice(b"app");
        msg1.push(0xD7); // fixext 8
        msg1.push(0x00); // EventTime type 0
        msg1.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        msg1.extend_from_slice(&5u32.to_be_bytes());
        msg1.extend_from_slice(&[
            0x83, 0xA1, b'k', 0xA1, b'v', 0xA2, b'o', b'k', 0xC3, 0xA1, b'n', 0x01,
        ]);
        msg1.extend_from_slice(&[0x81, 0xA5, b'c', b'h', b'u', b'n', b'k', 0xA2, b'c', b'1']);

        // 2. Forward mode: ["fwd", [[1700000001, {"a":null}]]]
        let mut msg2 = vec![0x92, 0xA3];
        msg2.extend_from_slice(b"fwd");
        msg2.extend_from_slice(&[0x91, 0x92, 0xCE]);
        msg2.extend_from_slice(&1_700_000_001u32.to_be_bytes());
        msg2.extend_from_slice(&[0x81, 0xA1, b'a', 0xC0]);

        // 3. CompressedPackedForward (gzip): ["gz", bin(gzip([1700000002, {"z":-1}])), {"compressed":"gzip"}]
        let mut packed_entry = vec![0x92, 0xCE];
        packed_entry.extend_from_slice(&1_700_000_002u32.to_be_bytes());
        packed_entry.extend_from_slice(&[0x81, 0xA1, b'z', 0xFF]); // -1 negative fixint
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&packed_entry).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let mut msg3 = vec![
            0x93,
            0xA2,
            b'g',
            b'z',
            0xC4,
            u8::try_from(gz_bytes.len()).unwrap(),
        ];
        msg3.extend_from_slice(&gz_bytes);
        msg3.extend_from_slice(&[0x81, 0xAA]);
        msg3.extend_from_slice(b"compressed");
        msg3.push(0xA4);
        msg3.extend_from_slice(b"gzip");

        let mut tcp = TcpStream::connect(handle.addr.unwrap()).await.unwrap();
        tcp.write_all(&msg1).await.unwrap();
        // Verify mandatory Fluent Forward ACK response `{"ack":"c1"}`!
        let mut ack_buf = [0u8; 64];
        let ack_n = tcp.read(&mut ack_buf).await.unwrap();
        assert_eq!(&ack_buf[..ack_n], encode_fluent_ack("c1").as_slice());

        tcp.write_all(&msg2).await.unwrap();
        tcp.write_all(&msg3).await.unwrap();
        tcp.shutdown().await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
        handle.join().await;

        assert_eq!(metrics.fluent_events.load(Ordering::Relaxed), 3);
        let decoded: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert_eq!(decoded, 3);

        // Exercise remaining MessagePack scalar encodings & json escaping
        assert_eq!(
            MsgPackVal::Str("a\"b\\c\n\r\t\x01".to_owned()).to_json_string(),
            r#""a\"b\\c\n\r\t\u0001""#
        );
        assert_eq!(MsgPackVal::Float(f64::NAN).to_json_string(), "null");
        assert!(matches!(decode_msgpack(&[0xC1]), MsgPackDecode::Invalid));
        assert!(matches!(
            decode_msgpack(&[0xCE, 0x01]),
            MsgPackDecode::Incomplete
        ));
    }

    /// A text with up to 31 letters.
    fn short_text(text: &str) -> Vec<u8> {
        let mut out = vec![0xA0 | u8::try_from(text.len()).unwrap()];
        out.extend_from_slice(text.as_bytes());
        out
    }

    /// `[1700000000, {"log": text, "n": 1, ...}]` with so many fields
    fn fluent_entry(text: &str, fields: u16) -> Vec<u8> {
        let mut out = vec![0x92, 0xCE];
        out.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        out.push(0xDE);
        out.extend_from_slice(&(fields + 1).to_be_bytes());
        out.extend([short_text("log"), short_text(text)].concat());
        for field in 0..fields {
            out.extend(short_text(&format!("f{field}")));
            out.push(0x01);
        }
        out
    }

    /// `[tag, entries, {"chunk": "c1"}]`
    fn fluent_message(entries: &[Vec<u8>], is_packed: bool) -> Vec<u8> {
        let mut out = vec![0x93];
        out.extend(short_text("shop"));
        let all = entries.concat();
        let (marker, len) = if is_packed {
            (0xC6, all.len())
        } else {
            (0xDD, entries.len())
        };
        out.push(marker);
        out.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
        out.extend(all);
        out.push(0x81);
        out.extend([short_text("chunk"), short_text("c1")].concat());
        out
    }

    #[test]
    fn one_bad_log_of_a_fluent_message_does_not_take_the_others_with_it() {
        let texts = |message: &[u8]| {
            let message = read_fluent_message(message, "d", 1024 * 1024).unwrap();
            assert_eq!(message.ack.as_deref(), Some("c1"));
            let logs = message.logs.map_or_else(Vec::new, |(otlp, count)| {
                let logs = crate::destinations::extract_otlp_logs(&otlp);
                assert_eq!(logs.len(), count);
                logs
            });
            let texts: Vec<String> = logs.into_iter().map(|log| log.body).collect();
            (texts.join(" "), message.bad)
        };
        let log = |text: &str| fluent_entry(text, 2);
        let huge = || fluent_entry("huge", 30_000);
        for is_packed in [false, true] {
            let read = |entries: &[Vec<u8>]| texts(&fluent_message(entries, is_packed));
            assert_eq!(read(&[]), (String::new(), 0));
            assert_eq!(read(&[log("one"), log("two")]), ("one two".to_owned(), 0));
            let mixed = [log("one"), huge(), vec![0xC0], log("two")];
            assert_eq!(read(&mixed), ("one two".to_owned(), 2));
        }
        // Nobody knows where this one ends.
        let broken = [log("one"), vec![0xC1], log("two")];
        assert_eq!(texts(&fluent_message(&broken, true)), ("one".to_owned(), 1));
    }

    /// An IPFIX packet with sets, each with its number.
    fn ipfix(sets: &[(u16, &[u8])]) -> Vec<u8> {
        let mut packet = vec![0u8; 16];
        packet[..2].copy_from_slice(&10u16.to_be_bytes());
        for (id, body) in sets {
            packet.extend_from_slice(&id.to_be_bytes());
            packet.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
            packet.extend_from_slice(body);
        }
        packet
    }

    #[test]
    fn every_device_has_its_own_templates_and_fields_can_have_any_length() {
        let template = |fields: &[(u16, u16)]| -> Vec<u8> {
            let count = u16::try_from(fields.len()).unwrap();
            let all = [256, count].into_iter();
            let all = all.chain(fields.iter().flat_map(|(kind, len)| [*kind, *len]));
            all.flat_map(u16::to_be_bytes).collect()
        };
        let (mut cache, mut enc) = (
            NetflowTemplateCache::default(),
            OtlpLogBatchEncoder::new("t"),
        );
        let device = |n: u8| Some(IpAddr::from([10, 0, 0, n]));
        // The same number, and another meaning
        let one = ipfix(&[(2, &template(&[(7, 2), (11, 2)]))]);
        let two = ipfix(&[(2, &template(&[(82, 65535), (7, 2)]))]);
        decode_netflow_packet(&one, device(1), "f", &mut cache, &mut enc);
        decode_netflow_packet(&two, device(2), "f", &mut cache, &mut enc);
        let long = "x".repeat(300);
        let mut values = b"\x09GigEth0/1\0\x50\xFF\x01\x2C".to_vec();
        values.extend_from_slice(long.as_bytes());
        values.extend_from_slice(b"\0\x51\0");
        let mut read = |packet: &[u8], from| {
            let count = decode_netflow_packet(packet, from, "f", &mut cache, &mut enc);
            let logs = enc.finish().map(|(otlp, _)| {
                let logs = crate::destinations::extract_otlp_logs(&otlp);
                logs.into_iter().map(|log| log.body).collect::<Vec<_>>()
            });
            assert_eq!(count, logs.as_ref().map_or(0, Vec::len));
            logs.unwrap_or_default().join(" ")
        };
        assert_eq!(
            read(&ipfix(&[(256, &[0, 80, 0, 81])]), device(1)),
            r#"{"netflow_version":10,"src_port":80,"dst_port":81}"#
        );
        assert_eq!(
            read(&ipfix(&[(256, &values)]), device(2)),
            format!(
                r#"{{"netflow_version":10,"ie_82":"GigEth0/1","src_port":80}} {{"netflow_version":10,"ie_82":"{long}","src_port":81}}"#
            )
        );
        assert_eq!(read(&ipfix(&[(256, &[0, 80, 0, 81])]), device(3)), "");
    }

    #[tokio::test]
    async fn fluent_bit_can_send_many_logs_in_one_message() {
        let (sink, metrics) = (
            Arc::new(TestSink::default()),
            Arc::<SourceMetrics>::default(),
        );
        let (stop, mut stopped) = watch::channel(false);
        let (mut sender, stream) = tokio::io::duplex(64 * 1024);
        let server = {
            let sink = Arc::clone(&sink) as Arc<dyn SourceSink>;
            let metrics = Arc::clone(&metrics);
            tokio::spawn(async move {
                serve_fluent_stream(stream, "d", 8 << 20, &sink, &metrics, &mut stopped).await;
            })
        };
        // (30,000 values, and each part of it comes for itself)
        let logs: Vec<_> = (0..1_000).map(|_| fluent_entry("a log", 12)).collect();
        for is_packed in [false, true] {
            sender
                .write_all(&fluent_message(&logs, is_packed))
                .await
                .unwrap();
            let mut ack = [0u8; 8];
            sender.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack.to_vec(), encode_fluent_ack("c1"));
        }
        assert_eq!(metrics.fluent_events.load(Ordering::Relaxed), 2_000);
        assert_eq!(metrics.rejected_bad_payload.load(Ordering::Relaxed), 0);
        stop.send(true).unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_splunk_forwarder_can_send_its_first_bytes_one_by_one() {
        let (sink, metrics) = (
            Arc::new(TestSink::default()),
            Arc::<SourceMetrics>::default(),
        );
        let (_stop, mut stopped) = watch::channel(false);
        let (mut sender, stream) = tokio::io::duplex(1);
        let server = {
            let sink = Arc::clone(&sink) as Arc<dyn SourceSink>;
            let metrics = Arc::clone(&metrics);
            tokio::spawn(async move {
                serve_s2s_stream(stream, "d", 8 << 20, &sink, &metrics, &mut stopped).await;
            })
        };
        let mut hello = vec![0u8; S2S_SIG_LEN];
        hello[..25].copy_from_slice(b"--splunk-cooked-mode-v3--");
        sender.write_all(&hello).await.unwrap();
        // A frame that is too long ends the connection, and one that is not would wait for more.
        sender.write_all(&[0, 0, 0, 9, 1]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!server.is_finished());
        drop(sender);
        server.await.unwrap();
        assert_eq!(metrics.rejected_bad_payload.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_splunk_s2s_and_netflow_v5_v9_ipfix_decode_end_to_end() {
        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        let s2s = spawn_splunk_s2s_source(
            &SplunkS2sSourceConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();

        // Build S2S 128-byte signature + 1 cooked event frame
        let mut s2s_stream = vec![0u8; S2S_SIG_LEN];
        let sig = b"--splunk-cooked-mode-v3--";
        s2s_stream[..sig.len()].copy_from_slice(sig);
        let mut frame = Vec::new();
        frame.extend_from_slice(&6u32.to_be_bytes());
        for (k, v) in [
            ("MetaData:Host", "host::web-09"),
            ("MetaData:Source", "source::/var/log/app.log"),
            ("MetaData:Sourcetype", "sourcetype::nginx"),
            ("_MetaData:Index", "prod"),
            ("_time", "1700000000.25"),
            ("_raw", "GET /checkout 200 ok"),
        ] {
            frame.extend_from_slice(&u32::try_from(k.len() + 1).unwrap().to_be_bytes());
            frame.extend_from_slice(k.as_bytes());
            frame.push(0);
            frame.extend_from_slice(&u32::try_from(v.len() + 1).unwrap().to_be_bytes());
            frame.extend_from_slice(v.as_bytes());
            frame.push(0);
        }
        s2s_stream.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_be_bytes());
        s2s_stream.extend_from_slice(&frame);

        let mut tcp = TcpStream::connect(s2s.addr.unwrap()).await.unwrap();
        tcp.write_all(&s2s_stream).await.unwrap();
        tcp.shutdown().await.unwrap();

        // Live NetFlow v5 + v9 + IPFIX UDP test
        let nf = spawn_netflow_source(
            &NetflowSourceConfig {
                enabled: true,
                udp_addr: "127.0.0.1:0".to_owned(),
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. NetFlow v5 packet (24-byte hdr + 1x 48-byte record)
        let mut v5 = vec![0u8; 72];
        v5[0..2].copy_from_slice(&5u16.to_be_bytes());
        v5[2..4].copy_from_slice(&1u16.to_be_bytes());
        v5[8..12].copy_from_slice(&1_700_000_000u32.to_be_bytes());
        v5[24..28].copy_from_slice(&[10, 0, 0, 1]);
        v5[28..32].copy_from_slice(&[198, 51, 100, 9]);
        v5[40..44].copy_from_slice(&12u32.to_be_bytes()); // packets
        v5[44..48].copy_from_slice(&1500u32.to_be_bytes()); // octets
        v5[56..58].copy_from_slice(&54321u16.to_be_bytes()); // src port
        v5[58..60].copy_from_slice(&443u16.to_be_bytes()); // dst port
        v5[62] = 6; // TCP
        udp.send_to(&v5, nf.udp_addr.unwrap()).await.unwrap();

        // 2. NetFlow v9 packet containing Template FlowSet (id=0, tid=256) + Data FlowSet (id=256)
        let mut v9 = vec![0u8; 20];
        v9[0..2].copy_from_slice(&9u16.to_be_bytes());
        v9[2..4].copy_from_slice(&2u16.to_be_bytes());
        v9[8..12].copy_from_slice(&1_700_000_001u32.to_be_bytes());
        v9[16..20].copy_from_slice(&42u32.to_be_bytes()); // source_id=42
        // Template FlowSet: set_id=0, len=4+4+5*4=28
        v9.extend_from_slice(&0u16.to_be_bytes());
        v9.extend_from_slice(&28u16.to_be_bytes());
        v9.extend_from_slice(&256u16.to_be_bytes()); // tid=256
        v9.extend_from_slice(&5u16.to_be_bytes()); // 5 fields
        for (ft, fl) in [(8u16, 4u16), (12, 4), (7, 2), (11, 2), (1, 4)] {
            v9.extend_from_slice(&ft.to_be_bytes());
            v9.extend_from_slice(&fl.to_be_bytes());
        }
        // Data FlowSet: set_id=256, len=4+16=20
        v9.extend_from_slice(&256u16.to_be_bytes());
        v9.extend_from_slice(&20u16.to_be_bytes());
        v9.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
        v9.extend_from_slice(&1234u16.to_be_bytes());
        v9.extend_from_slice(&80u16.to_be_bytes());
        v9.extend_from_slice(&9000u32.to_be_bytes());
        udp.send_to(&v9, nf.udp_addr.unwrap()).await.unwrap();

        // 3. IPFIX packet (version=10, template set_id=2 with IPv6 + proto + packets)
        let mut ipfix = vec![0u8; 16];
        ipfix[0..2].copy_from_slice(&10u16.to_be_bytes());
        ipfix[4..8].copy_from_slice(&1_700_000_002u32.to_be_bytes());
        ipfix[12..16].copy_from_slice(&7u32.to_be_bytes());
        // Template set_id=2, len=4+4+4*4=24
        ipfix.extend_from_slice(&2u16.to_be_bytes());
        ipfix.extend_from_slice(&24u16.to_be_bytes());
        ipfix.extend_from_slice(&300u16.to_be_bytes());
        ipfix.extend_from_slice(&4u16.to_be_bytes());
        for (ft, fl) in [(27u16, 16u16), (28, 16), (4, 1), (2, 4)] {
            ipfix.extend_from_slice(&ft.to_be_bytes());
            ipfix.extend_from_slice(&fl.to_be_bytes());
        }
        // Data set_id=300, len=4+37=41
        ipfix.extend_from_slice(&300u16.to_be_bytes());
        ipfix.extend_from_slice(&41u16.to_be_bytes());
        ipfix.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ipfix.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        ipfix.push(17); // UDP
        ipfix.extend_from_slice(&5u32.to_be_bytes());
        let tot_len = u16::try_from(ipfix.len()).unwrap();
        ipfix[2..4].copy_from_slice(&tot_len.to_be_bytes());
        udp.send_to(&ipfix, nf.udp_addr.unwrap()).await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
        s2s.join().await;
        nf.join().await;

        assert_eq!(metrics.splunk_s2s_events.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.netflow_records.load(Ordering::Relaxed), 3);
        let decoded: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert_eq!(decoded, 4);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wire_protocol_edge_cases_msgpack_types_proto_skips_and_error_paths() {
        // Exercise every MessagePack wire type tag & JSON serializer branch
        let mp_samples: &[&[u8]] = &[
            &[0xC2],                               // false
            &[0xC5, 0x00, 0x02, b'h', b'i'],       // bin16
            &[0xC6, 0, 0, 0, 1, b'z'],             // bin32
            &[0xCA, 0x3F, 0x80, 0x00, 0x00],       // f32 = 1.0
            &[0xCB, 0x40, 0x00, 0, 0, 0, 0, 0, 0], // f64 = 2.0
            &[0xCC, 200],                          // u8
            &[0xCD, 0x01, 0x02],                   // u16
            &[0xCF, 0, 0, 0, 0, 0, 0, 0, 9],       // u64
            &[0xD0, 0xFE],                         // i8 = -2
            &[0xD1, 0xFF, 0xF0],                   // i16
            &[0xD2, 0xFF, 0xFF, 0xFF, 0xFC],       // i32
            &[0xD3, 0, 0, 0, 0, 0, 0, 0, 5],       // i64
            &[0xD4, 0x05, 0xAA],                   // fixext1
            &[0xD9, 0x02, b'a', b'b'],             // str8
            &[0xDA, 0x00, 0x02, b'c', b'd'],       // str16
            &[0xDB, 0, 0, 0, 2, b'e', b'f'],       // str32
            &[0xDC, 0x00, 0x02, 0x01, 0x02],       // array16
            &[0xDD, 0, 0, 0, 1, 0x03],             // array32
            &[0xDE, 0x00, 0x01, 0x01, 0x02],       // map16 (int key!)
            &[0xDF, 0, 0, 0, 1, 0xA1, b'k', 0x04], // map32
        ];
        for sample in mp_samples {
            let MsgPackDecode::Ok(val, n) = decode_msgpack(sample) else {
                panic!("failed to decode sample {sample:?}");
            };
            assert_eq!(n, sample.len());
            assert!(!val.to_json_string().is_empty());
        }
        assert_eq!(MsgPackVal::Int(10).as_timestamp_ns(), 10_000_000_000);
        assert_eq!(MsgPackVal::Nil.as_timestamp_ns(), 0);
        assert!(
            encode_fluent_ack(&"x".repeat(40)).starts_with(&[0x81, 0xA3, b'a', b'c', b'k', 0xD9])
        );
        assert!(
            encode_fluent_ack(&"x".repeat(300)).starts_with(&[0x81, 0xA3, b'a', b'c', b'k', 0xDA])
        );

        for sample in mp_samples {
            let mut scan = MsgPackScan::new();
            for end in 0..sample.len() {
                assert_eq!(scan.is_whole(&sample[..end]), Some(false), "{sample:?}");
            }
            assert_eq!(scan.is_whole(sample), Some(true), "{sample:?}");
            assert_eq!(scan.at, sample.len());
        }
        assert_eq!(MsgPackScan::new().is_whole(&[0x92, 0x01, 0xC1]), None);
        for message in [&[0xC0][..], &[0x91, 0xC0], &[0x92, 0xC0, 0xC0]] {
            assert!(read_fluent_message(message, "d", 4096).is_none());
        }

        // Regression for ASan fuzzer OOM: 24-deep nested Map-as-Map-key exponential escaping bomb
        let mut bomb = vec![0x81; 24]; // fixmap(1) where key is another fixmap(1)
        bomb.push(0xA1);
        bomb.push(b'"');
        bomb.extend(std::iter::repeat_n(0xC0, 24)); // nil value for each enclosing map
        let MsgPackDecode::Ok(bomb_val, consumed) = decode_msgpack(&bomb) else {
            panic!("nested map bomb should decode within depth=24");
        };
        assert_eq!(consumed, bomb.len());
        let bomb_json = bomb_val.to_json_string();
        assert!(
            bomb_json.len() < 1024,
            "nested map-as-key JSON amplified to {} bytes!",
            bomb_json.len()
        );
        // Exercise all scalar + compound map key variants cleanly
        let multi_key_map = MsgPackVal::Map(vec![
            (MsgPackVal::Int(-5), MsgPackVal::Uint(1)),
            (MsgPackVal::Bool(true), MsgPackVal::Bool(false)),
            (MsgPackVal::Nil, MsgPackVal::Nil),
            (MsgPackVal::Float(1.5), MsgPackVal::Float(f64::NAN)),
            (MsgPackVal::Float(f64::INFINITY), MsgPackVal::Uint(0)),
            (MsgPackVal::Bin(b"raw".to_vec()), MsgPackVal::Uint(2)),
            (
                MsgPackVal::Array(vec![MsgPackVal::Nil]),
                MsgPackVal::Uint(3),
            ),
            (MsgPackVal::Map(vec![]), MsgPackVal::Uint(4)),
            (MsgPackVal::Ext(7, vec![1]), MsgPackVal::Uint(5)),
        ]);
        let multi_json = multi_key_map.to_json_string();
        assert!(multi_json.contains("\"[array]\":3"));
        assert!(multi_json.contains("\"[map]\":4"));
        assert!(multi_json.contains("\"ext:7\":5"));

        // Protobuf skip_proto_field for all 4 valid wire types + invalid wire type
        assert_eq!(skip_proto_field(&[0x05], 0, 0), Some(1));
        assert_eq!(skip_proto_field(&[0u8; 8], 0, 1), Some(8));
        assert_eq!(skip_proto_field(&[2, b'a', b'b'], 0, 2), Some(3));
        assert_eq!(skip_proto_field(&[0u8; 4], 0, 5), Some(4));
        assert_eq!(skip_proto_field(&[0u8; 4], 0, 3), None);

        // Snappy extra-byte literal (>60 bytes) + copy bounds
        let big = vec![b'Q'; 80];
        let sn = snappy_encode_literal(&big);
        assert_eq!(snappy_decompress(&sn, 256).unwrap(), big);

        // S2S & NetFlow malformed & edge cases (enterprise IE, unknown version, template cache wrap)
        let mut lenc = OtlpLogBatchEncoder::new("t");
        assert!(!decode_s2s_event_frame(b"12", "d", &mut lenc));
        assert!(!decode_s2s_event_frame(&0u32.to_be_bytes(), "d", &mut lenc));
        assert!(!decode_s2s_event_frame(&1u32.to_be_bytes(), "d", &mut lenc));

        let mut cache = NetflowTemplateCache::default();
        for tid in 0..=MAX_NETFLOW_TEMPLATES {
            cache.insert((None, 1, u16::try_from(tid).unwrap()), vec![(99, 2)]);
        }
        assert_eq!(
            decode_netflow_packet(b"hi", None, "nf", &mut cache, &mut lenc),
            0
        );
        assert_eq!(
            decode_netflow_packet(&[0, 1, 0, 0], None, "nf", &mut cache, &mut lenc),
            0
        );
        // IPFIX enterprise field flag (0x8000) + unknown IE fallback
        let mut ipfix_ent = vec![0u8; 16];
        ipfix_ent[0..2].copy_from_slice(&10u16.to_be_bytes());
        ipfix_ent.extend_from_slice(&2u16.to_be_bytes()); // template set
        ipfix_ent.extend_from_slice(&16u16.to_be_bytes()); // len = 4+4+8
        ipfix_ent.extend_from_slice(&400u16.to_be_bytes()); // tid
        ipfix_ent.extend_from_slice(&1u16.to_be_bytes()); // 1 field
        ipfix_ent.extend_from_slice(&(0x8000u16 | 0x0063).to_be_bytes());
        ipfix_ent.extend_from_slice(&2u16.to_be_bytes());
        ipfix_ent.extend_from_slice(&12345u32.to_be_bytes()); // enterprise number
        ipfix_ent.extend_from_slice(&400u16.to_be_bytes()); // data set
        ipfix_ent.extend_from_slice(&6u16.to_be_bytes());
        ipfix_ent.extend_from_slice(&77u16.to_be_bytes());
        assert_eq!(
            decode_netflow_packet(&ipfix_ent, None, "nf", &mut cache, &mut lenc),
            1
        );

        // Disabled & invalid bind checks for S2S, Fluent, NetFlow, StatsD
        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (_tx, rx) = watch::channel(false);
        assert!(
            spawn_splunk_s2s_source(
                &SplunkS2sSourceConfig::default(),
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .unwrap()
            .addr
            .is_none()
        );
        assert!(
            spawn_splunk_s2s_source(
                &SplunkS2sSourceConfig {
                    enabled: true,
                    addr: "bad".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_fluent_source(
                &FluentSourceConfig {
                    enabled: true,
                    addr: "bad".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_netflow_source(
                &NetflowSourceConfig::default(),
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .unwrap()
            .udp_addr
            .is_none()
        );
        assert!(
            spawn_netflow_source(
                &NetflowSourceConfig {
                    enabled: true,
                    udp_addr: "bad".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_statsd_source(
                &StatsdSourceConfig {
                    enabled: true,
                    udp_addr: String::new(),
                    tcp_addr: "bad".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx,
            )
            .is_err()
        );

        // Backpressure drops on log & metric flush helpers
        sink.reject.store(true, Ordering::Relaxed);
        let mut menc = OtlpMetricBatchEncoder::new("t", b"s");
        menc.push_gauge_or_sum(b"m", false, 1, 1.0, &[]);
        flush_metric_enc(
            &mut menc,
            &(Arc::clone(&sink) as Arc<dyn SourceSink>),
            &metrics,
            &metrics.statsd_metrics,
        );
        flush_log_enc(
            &mut lenc,
            &(Arc::clone(&sink) as Arc<dyn SourceSink>),
            &metrics,
            &metrics.netflow_records,
        );
        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn statsd_and_netflow_transport_ingress_match_tokio_semantics() {
        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let uring_metrics = Arc::new(IoUringMetrics::default());
        let uring_cfg = IoUringConfig {
            enabled: true,
            fixed_buffer_bytes: 4_096,
            ..Default::default()
        };

        // 1. Public *_with_transport wrappers
        let (api_tx, api_rx) = watch::channel(false);
        let sd_api = spawn_statsd_source_with_transport(
            &StatsdSourceConfig {
                enabled: true,
                udp_addr: "127.0.0.1:0".to_owned(),
                tcp_addr: "127.0.0.1:0".to_owned(),
                batch_max_metrics: 2,
                flush_interval_ms: 20,
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            api_rx.clone(),
            Some(&uring_cfg),
            Some(Arc::clone(&uring_metrics)),
        )
        .unwrap();
        let nf_api = spawn_netflow_source_with_transport(
            &NetflowSourceConfig {
                enabled: true,
                udp_addr: "127.0.0.1:0".to_owned(),
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            api_rx,
            Some(&uring_cfg),
            Some(Arc::clone(&uring_metrics)),
        )
        .unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp.send_to(b"api.req:1|c", sd_api.udp_addr.unwrap())
            .await
            .unwrap();
        let mut v5 = vec![0u8; 72];
        v5[0..2].copy_from_slice(&5u16.to_be_bytes());
        v5[2..4].copy_from_slice(&1u16.to_be_bytes());
        v5[8..12].copy_from_slice(&1_700_000_000u32.to_be_bytes());
        v5[24..28].copy_from_slice(&[10, 0, 0, 1]);
        v5[28..32].copy_from_slice(&[198, 51, 100, 9]);
        udp.send_to(&v5, nf_api.udp_addr.unwrap()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = api_tx.send(true);
        sd_api.join().await;
        nf_api.join().await;

        assert_eq!(metrics.statsd_metrics.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.netflow_records.load(Ordering::Relaxed), 1);

        // 2. Direct transport helpers for StatsD UDP/TCP + NetFlow UDP
        let (tx, rx) = watch::channel(false);
        let (sd_udp_addr, sd_udp_task) = spawn_statsd_udp_transport(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &uring_cfg,
            Arc::clone(&uring_metrics),
            b"statsd",
            2,
            Duration::from_millis(20),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        let (sd_tcp_addr, sd_tcp_task) = spawn_statsd_tcp_transport(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &uring_cfg,
            Arc::clone(&uring_metrics),
            b"statsd",
            2,
            Duration::from_millis(20),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        let (nf_udp_addr, nf_udp_task) = spawn_netflow_udp_transport(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &uring_cfg,
            Arc::clone(&uring_metrics),
            Arc::from("netflow"),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        udp.send_to(b"u.one:2|c|@0.5|#env:prod\nu.two:9|g\n", sd_udp_addr)
            .await
            .unwrap();
        udp.send_to(b"u.three:4|ms", sd_udp_addr).await.unwrap();

        let mut tcp = TcpStream::connect(sd_tcp_addr).await.unwrap();
        tcp.write_all(b"t.one:3|c\nt.tw").await.unwrap();
        tcp.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        tcp.write_all(b"o:8|g\nt.eof:1|h").await.unwrap();
        tcp.shutdown().await.unwrap();

        udp.send_to(&v5, nf_udp_addr).await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(metrics.statsd_metrics.load(Ordering::Relaxed), 7);

        // Exercise StatsD TCP transport backpressure (blocks while stalled, resumes cleanly)
        // and bounded shutdown drop accounting.
        sink.reject.store(true, Ordering::Relaxed);
        let mut tcp_bp = TcpStream::connect(sd_tcp_addr).await.unwrap();
        tcp_bp.write_all(b"t.bp1:1|c\nt.bp2:2|c\n").await.unwrap();
        tcp_bp.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        sink.reject.store(false, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(metrics.statsd_metrics.load(Ordering::Relaxed), 9);
        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 0);

        sink.reject.store(true, Ordering::Relaxed);
        let mut tcp_drop = TcpStream::connect(sd_tcp_addr).await.unwrap();
        tcp_drop
            .write_all(b"t.drop1:1|c\nt.drop2:2|c\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let _ = tx.send(true);
        let _ = sd_udp_task.await;
        let _ = sd_tcp_task.await;
        let _ = nf_udp_task.await;

        assert_eq!(metrics.statsd_metrics.load(Ordering::Relaxed), 9);
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);
        assert!(metrics.backpressure_dropped_events.load(Ordering::Relaxed) >= 1);
        assert_eq!(metrics.netflow_records.load(Ordering::Relaxed), 2);
        assert!(uring_metrics.udp_datagrams.load(Ordering::Relaxed) >= 3);
        assert!(uring_metrics.tcp_connections.load(Ordering::Relaxed) >= 3);
    }
}
