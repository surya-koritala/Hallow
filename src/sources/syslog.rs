//! Pure-safe Syslog source supporting UDP, TCP, and TLS/mTLS with automatic RFC 6587
//! octet-counting (`<LEN> <MSG>`) and newline framing detection plus RFC 5424 / RFC 3164 parsing.

use crate::byte_marks::ByteMarks;
use crate::config::ServerTlsConfig;
use crate::direct_path::{
    DirectBatchSession, DirectLogContext, DirectLogState, LogText, ReadyDirectBatch,
};
use crate::io_uring_transport::{
    IoUringConfig, IoUringMetrics, TcpChunkEvent, TcpStreamHandler, TransportBackend,
    UdpWorkerEvent, spawn_tcp_stream_ingress_backpressured, spawn_udp_per_worker_ingress,
};
use crate::sources::{
    OtlpLogBatchEncoder, SourceMetrics, SourceSink, TCP_SHUTDOWN_DRAIN_TIMEOUT, bind_source_tcp,
    bind_source_udp, send_logs_blocking_until_shutdown,
};
use crate::tape::{EventKind, EventTape, FieldValue, parse_syslog_into};
use crate::tls::ReloadableServerTls;
use memchr::memchr;
use serde::Deserialize;
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DEFAULT_SYSLOG_YEAR: i32 = 2026;
const MAX_UDP_DATAGRAM: usize = 65_535;

/// Declarative `[sources.syslog]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyslogSourceConfig {
    pub enabled: bool,
    /// Optional UDP bind address (e.g. `"0.0.0.0:5140"`). Empty disables UDP listener.
    pub udp_addr: String,
    /// Optional TCP/TLS bind address (e.g. `"0.0.0.0:6514"`). Empty disables TCP listener.
    pub tcp_addr: String,
    /// Maximum single syslog frame length before truncation/drop (prevents OOM).
    pub max_line_bytes: usize,
    /// Fallback `service.name` when the message lacks an RFC 5424/3164 APP-NAME.
    pub default_service: String,
    /// Maximum log records packed into one OTLP batch before flushing to `LogIngestRouter`.
    pub batch_max_records: usize,
    /// Maximum flush latency in milliseconds for low-volume streams.
    pub flush_interval_ms: u64,
    /// Enable `SO_REUSEPORT` on bound sockets.
    pub reuse_port: bool,
    /// Optional TLS / mTLS configuration for the TCP listener (RFC 5425).
    pub tls: ServerTlsConfig,
}

impl Default for SyslogSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            udp_addr: "0.0.0.0:5140".to_owned(),
            tcp_addr: "0.0.0.0:6514".to_owned(),
            max_line_bytes: 64 * 1024,
            default_service: "syslog".to_owned(),
            batch_max_records: 256,
            flush_interval_ms: 50,
            reuse_port: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Handle to live UDP and/or TCP Syslog listener tasks.
#[derive(Debug)]
pub struct SyslogSourceHandle {
    pub udp_addr: Option<SocketAddr>,
    pub tcp_addr: Option<SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl SyslogSourceHandle {
    /// Wait for all Syslog listener tasks to exit after shutdown is signaled.
    pub async fn join(mut self) {
        for t in self.tasks.drain(..) {
            let _ = t.await;
        }
    }
}

/// Stateful streaming Syslog frame extractor supporting BOTH RFC 6587 octet-counting
/// (`<LEN> <MSG>`) and newline-delimited (`\n` / `\r\n`) TCP/TLS streams.
#[derive(Debug)]
pub struct SyslogStreamFramer {
    buf: Vec<u8>,
    max_line_bytes: usize,
}

impl SyslogStreamFramer {
    /// Create a new bounded stream framer.
    pub fn new(max_line_bytes: usize) -> Self {
        let cap = max_line_bytes.max(256);
        Self {
            buf: Vec::with_capacity(cap.min(64 * 1024)),
            max_line_bytes: cap,
        }
    }

    /// Push freshly read bytes and invoke `on_frame` for each complete syslog message.
    ///
    /// Scans linearly with a zero-copy fast path when no partial frame is buffered, avoiding
    /// quadratic front-drains on large TCP chunks.
    pub fn push_bytes<F>(&mut self, chunk: &[u8], mut on_frame: F)
    where
        F: FnMut(&[u8]),
    {
        if self.buf.is_empty() {
            let consumed = Self::scan_text(chunk, self.max_line_bytes, &mut on_frame);
            if consumed < chunk.len() {
                self.buf.extend_from_slice(&chunk[consumed..]);
            }
            return;
        }
        self.buf.extend_from_slice(chunk);
        let consumed = Self::scan_text(&self.buf, self.max_line_bytes, &mut on_frame);
        if consumed >= self.buf.len() {
            self.buf.clear();
        } else if consumed > 0 {
            self.buf.drain(..consumed);
        }
    }

    /// [`Self::scan_frames`] for text without marks.
    fn scan_text(data: &[u8], max_line_bytes: usize, on_frame: &mut impl FnMut(&[u8])) -> usize {
        struct Plain<'a, F>(&'a [u8], F);
        impl<F: FnMut(&[u8])> FrameScan for Plain<'_, F> {
            fn next_line_end(&mut self, from: usize) -> Option<usize> {
                memchr(b'\n', &self.0[from..]).map(|at| from + at)
            }
            fn on_frame(&mut self, frame: Range<usize>) {
                (self.1)(&self.0[frame]);
            }
        }
        Self::scan_frames(data, max_line_bytes, &mut Plain(data, on_frame))
    }

    /// Find every complete message in `data` and return how many bytes are done.
    #[inline]
    fn scan_frames(data: &[u8], max_line_bytes: usize, scan: &mut impl FrameScan) -> usize {
        let mut pos = 0usize;
        while pos < data.len() {
            if matches!(data[pos], b'\r' | b'\n') {
                pos += 1;
                continue;
            }

            // RFC 6587 octet-counting detection: starts with ASCII digit followed by space `<len> <msg>`.
            if data[pos].is_ascii_digit()
                && let Some((hdr_end, msg_len)) = parse_octet_count_prefix(&data[pos..])
            {
                if msg_len == 0 || msg_len > max_line_bytes {
                    // Reject absurd/hostile length prefix by falling back to next newline.
                    if let Some(line_end) = scan.next_line_end(pos) {
                        pos = line_end + 1;
                        continue;
                    }
                    return data.len();
                }
                let start = pos + hdr_end;
                let end = start.saturating_add(msg_len);
                if data.len() < end {
                    break; // wait for more TCP bytes
                }
                scan.on_frame(start..end);
                pos = end;
                continue;
            }

            // Newline-delimited framing (`\n` or `\r\n`).
            if let Some(line_end) = scan.next_line_end(pos) {
                let end = line_end - usize::from(data[line_end - 1] == b'\r');
                scan.on_frame(pos..end.min(pos + max_line_bytes));
                pos = line_end + 1;
                continue;
            }

            // Guard against unbounded single line without newline.
            if data.len() - pos > max_line_bytes {
                scan.on_frame(pos..pos + max_line_bytes);
                return data.len();
            }
            break;
        }
        pos
    }

    /// Flush any trailing non-empty incomplete frame on EOF.
    pub fn finish<F>(&mut self, mut on_frame: F)
    where
        F: FnMut(&[u8]),
    {
        let trimmed = trim_crlf(&self.buf);
        if !trimmed.is_empty() {
            let capped = trimmed.len().min(self.max_line_bytes);
            on_frame(&trimmed[..capped]);
        }
        self.buf.clear();
    }
}

/// What [`SyslogStreamFramer::scan_frames`] needs from the text it scans.
trait FrameScan {
    /// The first line end at or after `from`.
    fn next_line_end(&mut self, from: usize) -> Option<usize>;
    fn on_frame(&mut self, frame: Range<usize>);
}

/// Text that is marked while it is scanned.
struct MarkedScan<'a, F> {
    data: &'a [u8],
    marks: &'a mut ByteMarks,
    on_frame: F,
}

impl<F: FnMut(LogText<'_>)> FrameScan for MarkedScan<'_, F> {
    #[inline]
    fn next_line_end(&mut self, from: usize) -> Option<usize> {
        self.marks.next_line_end(self.data, from)
    }
    #[inline]
    fn on_frame(&mut self, frame: Range<usize>) {
        self.marks.cover(self.data, frame.end);
        (self.on_frame)(LogText::marked(self.data, frame, self.marks));
    }
}

/// Most bytes taken from a connection in one read. Quiet connections stay at `MIN_READ_BYTES`.
const MAX_READ_BYTES: usize = 128 * 1024;
const MIN_READ_BYTES: usize = 16 * 1024;

/// Reads a stream straight into the buffer that the frames are taken from, so that a message cut
/// off at the end of one read costs a small move instead of a second copy of everything.
struct FrameReader {
    buf: Vec<u8>,
    have: usize,
    read: usize,
    max_line_bytes: usize,
    marks: ByteMarks,
}

impl FrameReader {
    fn new(max_line_bytes: usize) -> Self {
        Self {
            buf: vec![0; MIN_READ_BYTES],
            have: 0,
            read: MIN_READ_BYTES,
            max_line_bytes: max_line_bytes.max(256),
            marks: ByteMarks::default(),
        }
    }

    /// Room for the next read.
    fn space(&mut self) -> &mut [u8] {
        let end = self.have + self.read;
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        &mut self.buf[self.have..end]
    }

    /// Pass on every complete message after `n` more bytes were read into [`Self::space`].
    fn frames<F: FnMut(&[u8])>(&mut self, n: usize, mut on_frame: F) {
        self.received(n);
        let data = &self.buf[..self.have];
        let used = SyslogStreamFramer::scan_text(data, self.max_line_bytes, &mut on_frame);
        self.done(used);
    }

    /// Same as [`Self::frames`], but marks the text and passes the marks on.
    fn marked_frames<F: FnMut(LogText<'_>)>(&mut self, n: usize, on_frame: F) {
        self.received(n);
        let data = &self.buf[..self.have];
        let mut scan = MarkedScan {
            data,
            marks: &mut self.marks,
            on_frame,
        };
        let used = SyslogStreamFramer::scan_frames(data, self.max_line_bytes, &mut scan);
        self.done(used);
    }

    fn received(&mut self, n: usize) {
        if n == self.read {
            self.read = (2 * self.read).min(MAX_READ_BYTES);
        }
        self.have += n;
    }

    /// Drop the first `used` bytes.
    fn done(&mut self, used: usize) {
        self.buf.copy_within(used..self.have, 0);
        self.have -= used;
        self.marks.keep(if used == 0 { self.have } else { 0 });
    }

    /// Pass on a last message that has no line end.
    fn finish<F: FnMut(&[u8])>(&mut self, mut on_frame: F) {
        let last = trim_crlf(&self.buf[..self.have]);
        if !last.is_empty() {
            on_frame(&last[..last.len().min(self.max_line_bytes)]);
        }
        self.have = 0;
    }
}

fn parse_octet_count_prefix(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    let mut len = 0usize;
    while i < buf.len() && i < 10 && buf[i].is_ascii_digit() {
        len = len
            .checked_mul(10)?
            .checked_add(usize::from(buf[i] - b'0'))?;
        i += 1;
    }
    if i > 0 && buf.get(i) == Some(&b' ') {
        Some((i + 1, len))
    } else {
        None
    }
}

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

/// Parse one raw Syslog message (RFC 5424 / RFC 3164 / raw fallback) via `EventTape`
/// and push it into `encoder` with zero per-field heap allocations.
pub fn encode_syslog_frame(
    raw: &[u8],
    default_service: &[u8],
    tape: &mut EventTape,
    encoder: &mut OtlpLogBatchEncoder,
) {
    let line = trim_crlf(raw);
    if line.is_empty() {
        return;
    }
    tape.clear();
    let ev_idx = tape.push_event(EventKind::Log, 0, 9, default_service, line);
    let _ = parse_syslog_into(tape, ev_idx, line, DEFAULT_SYSLOG_YEAR);

    let Some(ev) = tape.event(ev_idx).copied() else {
        return;
    };
    let svc = {
        let s = tape.slice(ev.service);
        if s.is_empty() { default_service } else { s }
    };
    let body = tape.slice(ev.body);
    let mut attr_refs: [(&[u8], &[u8]); 24] = [(&[], &[]); 24];
    let mut attr_len = 0usize;
    let mut int_keys: [&[u8]; 4] = [&[]; 4];
    let mut int_bufs = [[0u8; 24]; 4];
    let mut int_spans = [(0usize, 0usize); 4];
    let mut int_len = 0usize;
    for (k, v) in tape.iter_fields(ev_idx) {
        match v {
            FieldValue::Str(r) if attr_len < attr_refs.len() => {
                attr_refs[attr_len] = (k, tape.slice(r));
                attr_len += 1;
            }
            FieldValue::Int(n) if int_len < int_bufs.len() => {
                let span = fmt_i64_span(n, &mut int_bufs[int_len]);
                int_keys[int_len] = k;
                int_spans[int_len] = span;
                int_len += 1;
            }
            _ => {}
        }
    }
    for i in 0..int_len {
        if attr_len >= attr_refs.len() {
            break;
        }
        let (s, e) = int_spans[i];
        attr_refs[attr_len] = (int_keys[i], &int_bufs[i][s..e]);
        attr_len += 1;
    }
    let sev_text = otlp_sev_text(ev.severity);
    encoder.push_record(
        svc,
        ev.timestamp_ns,
        ev.severity,
        sev_text,
        body,
        &attr_refs[..attr_len],
    );
}

fn fmt_i64_span(n: i64, buf: &mut [u8; 24]) -> (usize, usize) {
    if n == 0 {
        buf[0] = b'0';
        return (0, 1);
    }
    let neg = n < 0;
    let mut u = n.unsigned_abs();
    let mut pos = buf.len();
    while u > 0 {
        pos -= 1;
        buf[pos] = b'0' + u8::try_from(u % 10).unwrap_or(0);
        u /= 10;
    }
    if neg {
        pos -= 1;
        buf[pos] = b'-';
    }
    (pos, buf.len())
}

const fn otlp_sev_text(sev: u8) -> &'static [u8] {
    match sev {
        21..=24 => b"FATAL",
        17..=20 => b"ERROR",
        13..=16 => b"WARN",
        9..=12 => b"INFO",
        _ => b"DEBUG",
    }
}

/// Bind and spawn configured UDP and/or TCP/TLS Syslog listeners.
///
/// # Errors
/// Returns `std::io::Error` if any configured bind address or TLS cert fails.
pub fn spawn_syslog_source(
    cfg: &SyslogSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<SyslogSourceHandle> {
    spawn_syslog_source_with_transport(cfg, sink, metrics, shutdown_rx, None, None)
}

/// Bind and spawn configured UDP and/or TCP/TLS Syslog listeners, dispatching UDP and
/// plain (non-TLS) TCP ingress through `io_uring_transport` when `io_uring` resolves to
/// [`TransportBackend::IoUring`]. TLS TCP listeners stay on Tokio (`tokio-rustls`).
///
/// # Errors
/// Returns `std::io::Error` if any configured bind address, transport config, or TLS cert fails.
pub fn spawn_syslog_source_with_transport(
    cfg: &SyslogSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    io_uring: Option<&IoUringConfig>,
    io_uring_metrics: Option<Arc<IoUringMetrics>>,
) -> std::io::Result<SyslogSourceHandle> {
    spawn_syslog_source_with_direct(
        cfg,
        sink,
        metrics,
        shutdown_rx,
        io_uring,
        io_uring_metrics,
        None,
    )
}

/// Bind and spawn configured UDP and/or TCP/TLS Syslog listeners with optional single-pass
/// direct log path support for TCP/TLS connections.
///
/// # Errors
/// Returns `std::io::Error` if any configured bind address, transport config, or TLS cert fails.
#[allow(clippy::too_many_lines)]
pub fn spawn_syslog_source_with_direct(
    cfg: &SyslogSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    io_uring: Option<&IoUringConfig>,
    io_uring_metrics: Option<Arc<IoUringMetrics>>,
    direct_ctx: Option<DirectLogContext>,
) -> std::io::Result<SyslogSourceHandle> {
    if !cfg.enabled {
        return Ok(SyslogSourceHandle {
            udp_addr: None,
            tcp_addr: None,
            tasks: Vec::new(),
        });
    }

    let mut tasks = Vec::new();
    let mut udp_bound = None;
    let mut tcp_bound = None;
    let default_service: Arc<[u8]> = Arc::from(cfg.default_service.as_bytes());
    let batch_max = cfg.batch_max_records.max(1);
    let flush_dur = Duration::from_millis(cfg.flush_interval_ms.clamp(10, 5_000));
    let active_uring = io_uring.filter(|u| u.effective_backend() == TransportBackend::IoUring);
    let uring_metrics = io_uring_metrics.unwrap_or_else(|| Arc::new(IoUringMetrics::default()));

    if !cfg.udp_addr.trim().is_empty() {
        let addr: SocketAddr = cfg.udp_addr.trim().parse().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid sources.syslog.udp_addr: {e}"),
            )
        })?;
        if let Some(ucfg) = active_uring {
            let (bound, task) = spawn_syslog_udp_transport(
                addr,
                cfg.reuse_port,
                ucfg,
                Arc::clone(&uring_metrics),
                &default_service,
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
            tasks.push(spawn_udp_loop(
                sock,
                Arc::clone(&default_service),
                batch_max,
                flush_dur,
                Arc::clone(&sink),
                Arc::clone(&metrics),
                shutdown_rx.clone(),
            ));
        }
    }

    if !cfg.tcp_addr.trim().is_empty() {
        let addr: SocketAddr = cfg.tcp_addr.trim().parse().map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid sources.syslog.tcp_addr: {e}"),
            )
        })?;
        if !cfg.tls.enabled
            && let Some(ucfg) = active_uring
        {
            let (bound, task) = spawn_syslog_tcp_transport(
                addr,
                cfg.reuse_port,
                cfg.max_line_bytes.max(256),
                ucfg,
                uring_metrics,
                &default_service,
                batch_max,
                flush_dur,
                sink,
                metrics,
                shutdown_rx,
            )?;
            tcp_bound = Some(bound);
            tasks.push(task);
        } else {
            let tls = ReloadableServerTls::new(&cfg.tls, &[]).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
            })?;
            let listener = bind_source_tcp(addr, cfg.reuse_port)?;
            tcp_bound = Some(listener.local_addr()?);
            tasks.push(spawn_tcp_loop(
                listener,
                tls,
                cfg.max_line_bytes.max(256),
                default_service,
                batch_max,
                flush_dur,
                sink,
                metrics,
                direct_ctx,
                shutdown_rx,
            ));
        }
    }

    Ok(SyslogSourceHandle {
        udp_addr: udp_bound,
        tcp_addr: tcp_bound,
        tasks,
    })
}

fn deliver_syslog_udp_batch(
    payload: bytes::Bytes,
    count: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) {
    if sink.send_logs(payload) {
        metrics
            .syslog_events
            .fetch_add(count as u64, Ordering::Relaxed);
    } else {
        metrics.record_backpressure_drop("syslog_udp", count as u64, "udp_backpressure");
    }
}

fn flush_syslog_encoder(
    enc: &mut OtlpLogBatchEncoder,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) {
    if let Some((payload, count)) = enc.finish() {
        deliver_syslog_udp_batch(payload, count, sink, metrics);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_syslog_udp_transport(
    addr: SocketAddr,
    reuse_port: bool,
    uring_cfg: &IoUringConfig,
    uring_metrics: Arc<IoUringMetrics>,
    default_service: &Arc<[u8]>,
    batch_max: usize,
    flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let svc_f = Arc::clone(default_service);

    let transport = spawn_udp_per_worker_ingress(
        addr,
        reuse_port,
        uring_cfg,
        uring_metrics,
        flush_dur,
        shutdown_rx,
        move || {
            let mut tape = EventTape::with_capacity(8 * 1024, 64, 4);
            let mut enc = OtlpLogBatchEncoder::new("hallow.source.syslog");
            let w_svc = Arc::clone(&svc_f);
            let w_sink = Arc::clone(&sink);
            let w_metrics = Arc::clone(&metrics);
            move |ev: UdpWorkerEvent<'_>| match ev {
                UdpWorkerEvent::Datagram(pkt) => {
                    encode_syslog_frame(pkt, &w_svc, &mut tape, &mut enc);
                    if enc.len() >= batch_max {
                        flush_syslog_encoder(&mut enc, &w_sink, &w_metrics);
                    }
                }
                UdpWorkerEvent::Flush => {
                    flush_syslog_encoder(&mut enc, &w_sink, &w_metrics);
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

struct SyslogTcpStreamHandler {
    framer: SyslogStreamFramer,
    tape: EventTape,
    enc: OtlpLogBatchEncoder,
    batch_max: usize,
    svc: Arc<[u8]>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    pending: std::collections::VecDeque<(bytes::Bytes, usize)>,
}

impl SyslogTcpStreamHandler {
    fn queue_or_send(&mut self, payload: bytes::Bytes, count: usize) {
        if self.pending.is_empty() && self.sink.send_logs(payload.clone()) {
            self.metrics
                .syslog_events
                .fetch_add(count as u64, Ordering::Relaxed);
        } else {
            self.pending.push_back((payload, count));
        }
    }
}

impl TcpStreamHandler for SyslogTcpStreamHandler {
    fn on_event(&mut self, ev: TcpChunkEvent<'_>) {
        match ev {
            TcpChunkEvent::Data(chunk) => {
                let svc = Arc::clone(&self.svc);
                let batch_max = self.batch_max;
                let mut ready: Vec<(bytes::Bytes, usize)> = Vec::new();
                self.framer.push_bytes(chunk, |frame| {
                    encode_syslog_frame(frame, &svc, &mut self.tape, &mut self.enc);
                    if self.enc.len() >= batch_max
                        && let Some(pair) = self.enc.finish()
                    {
                        ready.push(pair);
                    }
                });
                if let Some(pair) = self.enc.finish() {
                    ready.push(pair);
                }
                for (payload, count) in ready {
                    self.queue_or_send(payload, count);
                }
            }
            TcpChunkEvent::Eof => {
                let svc = Arc::clone(&self.svc);
                self.framer.finish(|frame| {
                    encode_syslog_frame(frame, &svc, &mut self.tape, &mut self.enc);
                });
                if let Some((payload, count)) = self.enc.finish() {
                    self.queue_or_send(payload, count);
                }
            }
        }
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    fn flush_pending(&mut self) -> bool {
        while let Some((payload, count)) = self.pending.front() {
            if self.sink.send_logs(payload.clone()) {
                let count = *count;
                self.pending.pop_front();
                self.metrics
                    .syslog_events
                    .fetch_add(count as u64, Ordering::Relaxed);
            } else {
                return false;
            }
        }
        true
    }

    fn on_shutdown_drop(&mut self) {
        let mut dropped_events = 0u64;
        while let Some((_, count)) = self.pending.pop_front() {
            dropped_events = dropped_events.saturating_add(count as u64);
        }
        if dropped_events > 0 {
            self.metrics
                .record_backpressure_drop("syslog_tcp", dropped_events, "shutdown_timeout");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_syslog_tcp_transport(
    addr: SocketAddr,
    reuse_port: bool,
    max_line_bytes: usize,
    uring_cfg: &IoUringConfig,
    uring_metrics: Arc<IoUringMetrics>,
    default_service: &Arc<[u8]>,
    batch_max: usize,
    _flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let svc_f = Arc::clone(default_service);

    let transport = spawn_tcp_stream_ingress_backpressured(
        addr,
        reuse_port,
        uring_cfg,
        uring_metrics,
        shutdown_rx,
        move |_peer| SyslogTcpStreamHandler {
            framer: SyslogStreamFramer::new(max_line_bytes),
            tape: EventTape::with_capacity(8 * 1024, 64, 4),
            enc: OtlpLogBatchEncoder::new("hallow.source.syslog"),
            batch_max,
            svc: Arc::clone(&svc_f),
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

async fn send_syslog_batch_tcp(
    payload: bytes::Bytes,
    count: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let _ = send_logs_blocking_until_shutdown(
        payload,
        count,
        "syslog_tcp",
        sink,
        metrics,
        &metrics.syslog_events,
        shutdown_rx,
    )
    .await;
}

fn spawn_udp_loop(
    sock: tokio::net::UdpSocket,
    default_service: Arc<[u8]>,
    batch_max: usize,
    flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_DATAGRAM];
        let mut tape = EventTape::with_capacity(8 * 1024, 64, 4);
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.syslog");
        let mut tick = tokio::time::interval(flush_dur);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                res = sock.recv(&mut buf) => {
                    let Ok(n) = res else { continue };
                    if n == 0 { continue; }
                    encode_syslog_frame(&buf[..n], &default_service, &mut tape, &mut enc);
                    // Opportunistically drain queued UDP datagrams without syscalls to timer.
                    for _ in 0..31 {
                        if enc.len() >= batch_max {
                            break;
                        }
                        match sock.try_recv(&mut buf) {
                            Ok(m) if m > 0 => {
                                encode_syslog_frame(&buf[..m], &default_service, &mut tape, &mut enc);
                            }
                            _ => break,
                        }
                    }
                    if enc.len() >= batch_max {
                        flush_syslog_encoder(&mut enc, &sink, &metrics);
                    }
                }
                _ = tick.tick() => {
                    flush_syslog_encoder(&mut enc, &sink, &metrics);
                }
            }
        }
        flush_syslog_encoder(&mut enc, &sink, &metrics);
    })
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_loop(
    listener: tokio::net::TcpListener,
    tls: ReloadableServerTls,
    max_line_bytes: usize,
    default_service: Arc<[u8]>,
    batch_max: usize,
    flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    direct_ctx: Option<DirectLogContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let acceptor = tls.load();
                    let svc = Arc::clone(&default_service);
                    let sink_c = Arc::clone(&sink);
                    let metrics_c = Arc::clone(&metrics);
                    let direct_c = direct_ctx.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    conns.retain(|h| !h.is_finished());
                    conns.push(tokio::spawn(async move {
                        if let Some(acc) = acceptor {
                            if let Ok(tls_stream) = acc.accept(stream).await {
                                read_syslog_stream(
                                    tls_stream,
                                    max_line_bytes,
                                    &svc,
                                    batch_max,
                                    flush_dur,
                                    &sink_c,
                                    &metrics_c,
                                    direct_c,
                                    &mut conn_shutdown,
                                )
                                .await;
                            }
                        } else {
                            read_syslog_stream(
                                stream,
                                max_line_bytes,
                                &svc,
                                batch_max,
                                flush_dur,
                                &sink_c,
                                &metrics_c,
                                direct_c,
                                &mut conn_shutdown,
                            )
                            .await;
                        }
                    }));
                }
            }
        }
        // Each connection gives up waiting for a destination soon after the shutdown began and then
        // stores or counts what it still has, so this limit is only for one that hangs.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        for mut c in conns {
            if tokio::time::timeout_at(deadline, &mut c).await.is_err() {
                c.abort();
            }
        }
    })
}

/// Count `input_records` and hand the batches to their destinations. When one has no room for them
/// [`TCP_SHUTDOWN_DRAIN_TIMEOUT`] after a shutdown began, they go to its WAL or dead letter store,
/// and without those they are counted as dropped.
async fn deliver_direct_batches(
    ready: &mut Vec<ReadyDirectBatch>,
    input_records: u64,
    state: &DirectLogState,
    source_metrics: &Arc<SourceMetrics>,
    runtime_metrics: &Arc<crate::server::RuntimeMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    if input_records > 0 {
        source_metrics
            .syslog_events
            .fetch_add(input_records, Ordering::Relaxed);
        runtime_metrics
            .logs_ingested
            .fetch_add(input_records, Ordering::Relaxed);
        runtime_metrics
            .logs_emitted_immediate
            .fetch_add(input_records, Ordering::Relaxed);
    }
    runtime_metrics
        .requests_accepted
        .fetch_add(ready.len() as u64, Ordering::Relaxed);
    let mut shutdown_rx = shutdown_rx.clone();
    let give_up = async {
        let _ = shutdown_rx.wait_for(|stopping| *stopping).await;
        tokio::time::sleep(TCP_SHUTDOWN_DRAIN_TIMEOUT).await;
    };
    tokio::pin!(give_up);
    let mut waiting = true;
    for ReadyDirectBatch {
        dest_idx,
        batch,
        batch_uid,
    } in ready.drain(..)
    {
        if waiting {
            let sent = state.destinations.enqueue_preencoded_backpressured(
                dest_idx,
                batch.clone(),
                batch_uid,
            );
            tokio::select! {
                biased;
                _ = sent => continue,
                () = &mut give_up => waiting = false,
            }
        }
        state
            .destinations
            .persist_preencoded(dest_idx, batch, batch_uid)
            .await;
    }
}

/// Resolves when a reload has put another state in place.
async fn state_replaced(ctx: Option<&mut DirectLogContext>) {
    if let Some(ctx) = ctx
        && ctx.state_rx.changed().await.is_ok()
    {
        return;
    }
    std::future::pending::<()>().await;
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn read_syslog_stream<S>(
    mut stream: S,
    max_line_bytes: usize,
    default_service: &[u8],
    batch_max: usize,
    flush_dur: Duration,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    mut direct_ctx: Option<DirectLogContext>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut reader = FrameReader::new(max_line_bytes);
    let mut tape: Option<EventTape> = None;
    let mut enc: Option<OtlpLogBatchEncoder> = None;
    let mut pending_batches: Vec<(bytes::Bytes, usize)> = Vec::with_capacity(8);
    let mut direct_state: Option<Arc<DirectLogState>> = direct_ctx
        .as_mut()
        .map(|ctx| Arc::clone(&*ctx.state_rx.borrow_and_update()));
    let output_pool = direct_ctx
        .as_ref()
        .map(|ctx| Arc::clone(&ctx.pools.output_pool));
    let mut direct_session: Option<DirectBatchSession> = direct_state
        .as_deref()
        .map(|st| DirectBatchSession::new_with_pool(st, output_pool.clone()));
    let mut pending_direct: Vec<ReadyDirectBatch> = Vec::with_capacity(8);
    let mut tick = tokio::time::interval(flush_dur);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // In this order, so that nothing read after a reload is masked with the old rules.
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            () = state_replaced(direct_ctx.as_mut()) => {
                let Some(ctx) = direct_ctx.as_ref() else {
                    continue;
                };
                if let (Some(old_state), Some(sess)) =
                    (direct_state.as_deref(), direct_session.as_mut())
                {
                    let recs = sess.flush_all(old_state, &mut pending_direct);
                    deliver_direct_batches(
                        &mut pending_direct,
                        recs,
                        old_state,
                        metrics,
                        &ctx.runtime_metrics,
                        shutdown_rx,
                    )
                    .await;
                }
                let next = Arc::clone(&*ctx.state_rx.borrow());
                if let Some(sess) = direct_session.as_mut() {
                    sess.reset_for_state(&next);
                } else {
                    direct_session =
                        Some(DirectBatchSession::new_with_pool(&next, output_pool.clone()));
                }
                direct_state = Some(next);
            }
            _ = tick.tick() => {
                if let (Some(ctx), Some(dstate), Some(sess)) = (
                    direct_ctx.as_ref(),
                    direct_state.as_deref(),
                    direct_session.as_mut(),
                ) && sess.has_buffered()
                {
                    let recs = sess.flush_all(dstate, &mut pending_direct);
                    deliver_direct_batches(
                        &mut pending_direct,
                        recs,
                        dstate,
                        metrics,
                        &ctx.runtime_metrics,
                        shutdown_rx,
                    )
                    .await;
                }
                if let Some(std_enc) = enc.as_mut()
                    && let Some((payload, count)) = std_enc.finish()
                {
                    send_syslog_batch_tcp(payload, count, sink, metrics, shutdown_rx).await;
                }
            }
            read_res = stream.read(reader.space()) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let use_direct = direct_ctx.as_ref().is_some_and(|ctx| {
                            !ctx.capture.is_active()
                                && direct_state.as_deref().is_some_and(DirectLogState::is_active)
                        });

                        if use_direct
                            && let (Some(ctx), Some(dstate), Some(sess)) = (
                                direct_ctx.as_ref(),
                                direct_state.as_deref(),
                                direct_session.as_mut(),
                            )
                        {
                            if let Some(std_enc) = enc.as_mut()
                                && let Some((payload, count)) = std_enc.finish()
                            {
                                send_syslog_batch_tcp(payload, count, sink, metrics, shutdown_rx)
                                    .await;
                            }
                            reader.marked_frames(n, |frame| {
                                sess.push_syslog_text(
                                    frame,
                                    default_service,
                                    dstate,
                                    batch_max,
                                    &mut pending_direct,
                                );
                            });
                            if !pending_direct.is_empty() {
                                let recs = sess.take_input_records(dstate);
                                deliver_direct_batches(
                                    &mut pending_direct,
                                    recs,
                                    dstate,
                                    metrics,
                                    &ctx.runtime_metrics,
                                    shutdown_rx,
                                )
                                .await;
                            }
                        } else {
                            if let (Some(ctx), Some(dstate), Some(sess)) = (
                                direct_ctx.as_ref(),
                                direct_state.as_deref(),
                                direct_session.as_mut(),
                            ) && sess.has_buffered()
                            {
                                let recs = sess.flush_all(dstate, &mut pending_direct);
                                deliver_direct_batches(
                                    &mut pending_direct,
                                    recs,
                                    dstate,
                                    metrics,
                                    &ctx.runtime_metrics,
                                    shutdown_rx,
                                )
                                .await;
                            }
                            let t = tape
                                .get_or_insert_with(|| EventTape::with_capacity(8 * 1024, 64, 4));
                            let e = enc
                                .get_or_insert_with(|| OtlpLogBatchEncoder::new("hallow.source.syslog"));
                            reader.frames(n, |frame| {
                                encode_syslog_frame(frame, default_service, t, e);
                                if e.len() >= batch_max
                                    && let Some(batch) = e.finish()
                                {
                                    pending_batches.push(batch);
                                }
                            });
                            for (payload, count) in pending_batches.drain(..) {
                                send_syslog_batch_tcp(payload, count, sink, metrics, shutdown_rx)
                                    .await;
                            }
                        }
                    }
                }
            }
        }
    }

    let use_direct = direct_ctx.as_ref().is_some_and(|ctx| {
        !ctx.capture.is_active()
            && direct_state
                .as_deref()
                .is_some_and(DirectLogState::is_active)
    });
    if use_direct
        && let (Some(ctx), Some(dstate), Some(sess)) = (
            direct_ctx.as_ref(),
            direct_state.as_deref(),
            direct_session.as_mut(),
        )
    {
        reader.finish(|frame| {
            sess.push_syslog_frame(
                frame,
                default_service,
                dstate,
                batch_max,
                &mut pending_direct,
            );
        });
        let recs = sess.flush_all(dstate, &mut pending_direct);
        deliver_direct_batches(
            &mut pending_direct,
            recs,
            dstate,
            metrics,
            &ctx.runtime_metrics,
            shutdown_rx,
        )
        .await;
    } else {
        if let (Some(ctx), Some(dstate), Some(sess)) = (
            direct_ctx.as_ref(),
            direct_state.as_deref(),
            direct_session.as_mut(),
        ) && sess.has_buffered()
        {
            let recs = sess.flush_all(dstate, &mut pending_direct);
            deliver_direct_batches(
                &mut pending_direct,
                recs,
                dstate,
                metrics,
                &ctx.runtime_metrics,
                shutdown_rx,
            )
            .await;
        }
        let t = tape.get_or_insert_with(|| EventTape::with_capacity(8 * 1024, 64, 4));
        let e = enc.get_or_insert_with(|| OtlpLogBatchEncoder::new("hallow.source.syslog"));
        reader.finish(|frame| {
            encode_syslog_frame(frame, default_service, t, e);
        });
    }
    if let Some(std_enc) = enc.as_mut()
        && let Some((payload, count)) = std_enc.finish()
    {
        send_syslog_batch_tcp(payload, count, sink, metrics, shutdown_rx).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use bytes::Bytes;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpStream, UdpSocket};

    /// Streams made of random pieces, received in random amounts.
    #[test]
    fn marked_frames_match_unmarked_frames() {
        const PIECES: [&[u8]; 24] = [
            b"<134>1 2026-04-12T10:00:00.123Z h1 api 1 - - ",
            b"<13>1 2026-04-12T10:00:01Z - - - - [a b=\"c\\\"]\"] ",
            b"<11>Oct 11 22:14:15 host sshd[4]: ",
            b"<34>",
            b"\n",
            b"\r\n",
            b" ",
            b"\t",
            b"@",
            b"a.b+c@example.com",
            b"x_@y-z.co.uk_",
            b"123-45-6789",
            b"4111 1111 1111 1111",
            b"\"",
            b"\\",
            b"\xff",
            b"\xe2\x82",
            "caf\u{e9} \u{1f600}".as_bytes(),
            b"\0",
            b"\x7f",
            b"12 ",
            b"70 ",
            b"abcdefghijklmnopqrstuvwxyz0123456789",
            b"-",
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = move |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % below as u64).unwrap()
        };
        let firewall = |all: bool| {
            crate::pii::PiiFirewall::compile(&crate::pii::PiiConfig {
                enabled: true,
                detect_credit_card: all,
                detect_ssn: all,
                detect_aws_key: all,
                detect_gcp_key: all,
                detect_github_token: all,
                detect_jwt: all,
                ..Default::default()
            })
            .unwrap()
        };
        let firewalls = [firewall(false), firewall(true)];
        let mut messages = 0;
        for round in 0..400 {
            let stream: Vec<u8> = (0..200).flat_map(|_| PIECES[random(24)].to_vec()).collect();
            let (mut plain, mut marked) = (FrameReader::new(256), FrameReader::new(256));
            let mut rest = stream.as_slice();
            while !rest.is_empty() {
                let (chunk, later) = rest.split_at((1 + random(600)).min(rest.len()));
                rest = later;
                let mut want = Vec::new();
                plain.space()[..chunk.len()].copy_from_slice(chunk);
                plain.frames(chunk.len(), |frame| want.push(frame.to_vec()));
                let mut got = Vec::new();
                marked.space()[..chunk.len()].copy_from_slice(chunk);
                marked.marked_frames(chunk.len(), |frame| {
                    crate::direct_path::assert_marks_change_nothing(frame, &firewalls[round % 2]);
                    got.push(frame.text().to_vec());
                });
                assert_eq!(got, want);
                messages += got.len();
            }
        }
        assert!(messages > 1000, "{messages}");
    }

    #[test]
    fn syslog_stream_framer_handles_octet_counting_newline_partials_and_caps() {
        let mut framer = SyslogStreamFramer::new(256);
        let mut out_msgs = Vec::new();
        // Mix RFC 6587 octet counting split across TCP chunks + newline CRLF + hostile giant length.
        let m1 = b"<165>1 2026-05-01T12:00:00Z fw1 sshd 42 - - login ok";
        let prefix = format!("{} ", m1.len());
        framer.push_bytes(prefix.as_bytes(), |f| out_msgs.push(f.to_vec()));
        framer.push_bytes(&m1[..10], |f| out_msgs.push(f.to_vec()));
        assert!(out_msgs.is_empty());
        framer.push_bytes(&m1[10..], |f| out_msgs.push(f.to_vec()));
        assert_eq!(out_msgs.len(), 1);
        assert_eq!(out_msgs[0], m1);

        framer.push_bytes(
            b"\r\n<134>May  1 12:00:01 host app: hi\r\n999999999 bad\n",
            |f| {
                out_msgs.push(f.to_vec());
            },
        );
        assert_eq!(out_msgs.len(), 2);
        assert!(out_msgs[1].starts_with(b"<134>May"));

        // Unterminated oversized line gets bounded & flushed cleanly
        let giant = vec![b'x'; 400];
        framer.push_bytes(&giant, |f| out_msgs.push(f.to_vec()));
        assert_eq!(out_msgs.len(), 3);
        assert_eq!(out_msgs[2].len(), 256);

        // Trailing EOF fragment without newline
        framer.push_bytes(b"<13>trailing eof line", |f| out_msgs.push(f.to_vec()));
        framer.finish(|f| out_msgs.push(f.to_vec()));
        assert_eq!(out_msgs.len(), 4);
        assert_eq!(out_msgs[3], b"<13>trailing eof line");

        let mut buf = [0u8; 24];
        let s0 = fmt_i64_span(0, &mut buf);
        assert_eq!(&buf[s0.0..s0.1], b"0");
        let s1 = fmt_i64_span(-42, &mut buf);
        assert_eq!(&buf[s1.0..s1.1], b"-42");
        assert_eq!(otlp_sev_text(21), b"FATAL");
        assert_eq!(otlp_sev_text(17), b"ERROR");
        assert_eq!(otlp_sev_text(13), b"WARN");
        assert_eq!(otlp_sev_text(9), b"INFO");
        assert_eq!(otlp_sev_text(5), b"DEBUG");

        // Empty frame is a clean no-op
        let mut tape = EventTape::default();
        let mut enc = OtlpLogBatchEncoder::new("t");
        encode_syslog_frame(b"\r\n", b"svc", &mut tape, &mut enc);
        assert!(enc.is_empty());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_udp_tcp_tls_errors_and_backpressure() {
        use std::sync::atomic::AtomicBool;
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

        // Disabled no-op check + invalid bind address errors
        let off = spawn_syslog_source(
            &SyslogSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(off.udp_addr.is_none() && off.tcp_addr.is_none());

        assert!(
            spawn_syslog_source(
                &SyslogSourceConfig {
                    enabled: true,
                    udp_addr: "bad-addr".to_owned(),
                    tcp_addr: String::new(),
                    ..SyslogSourceConfig::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_syslog_source(
                &SyslogSourceConfig {
                    enabled: true,
                    udp_addr: String::new(),
                    tcp_addr: "bad-addr".to_owned(),
                    ..SyslogSourceConfig::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let cfg = SyslogSourceConfig {
            enabled: true,
            udp_addr: "127.0.0.1:0".to_owned(),
            tcp_addr: "127.0.0.1:0".to_owned(),
            batch_max_records: 2,
            flush_interval_ms: 20,
            ..SyslogSourceConfig::default()
        };
        let handle = spawn_syslog_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        let udp_addr = handle.udp_addr.unwrap();
        let tcp_addr = handle.tcp_addr.unwrap();

        // Send 8 UDP RFC 5424 datagrams back-to-back (triggers batch_max_records + try_recv drain)
        let udp_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..8 {
            let msg = format!(
                "<131>1 2026-05-01T12:00:0{i}Z web-01 nginx 100 - [meta env=\"prod\"] err={i}"
            );
            udp_cli.send_to(msg.as_bytes(), udp_addr).await.unwrap();
        }

        // Send 3 TCP messages (1 octet-counted + 2 newline-delimited -> hits batch_max_records + timer flush)
        let mut tcp_cli = TcpStream::connect(tcp_addr).await.unwrap();
        let octet_msg = b"<165>1 2026-05-01T12:00:10Z fw-01 sshd 77 - - accepted publickey";
        let payload = format!(
            "{} {}<134>May  1 12:00:11 app-01 api: health ok\n<134>May  1 12:00:12 app-01 api: ok2\n",
            octet_msg.len(),
            std::str::from_utf8(octet_msg).unwrap()
        );
        tcp_cli.write_all(payload.as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        tcp_cli.shutdown().await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;

        // Exercise backpressure drop branch
        sink.reject.store(true, Ordering::Relaxed);
        udp_cli
            .send_to(b"<134>May  1 12:00:13 h1 app: drop me", udp_addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);

        let _ = tx.send(true);
        handle.join().await;

        assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 11);
        let mut decoded_total = 0u64;
        for batch in sink.logs.lock().unwrap().iter() {
            let st = scan_export_logs_request(batch, |_| {}).unwrap();
            decoded_total += st.logs_scanned;
        }
        assert_eq!(decoded_total, 11);

        // TLS RFC 5425 Syslog TCP test with ephemeral self-signed certificate
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let dir = std::env::temp_dir().join(format!("hallow-syslog-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let (tls_tx, tls_rx) = watch::channel(false);
        sink.reject.store(false, Ordering::Relaxed);
        let tls_handle = spawn_syslog_source(
            &SyslogSourceConfig {
                enabled: true,
                udp_addr: String::new(),
                tcp_addr: "127.0.0.1:0".to_owned(),
                batch_max_records: 4,
                flush_interval_ms: 20,
                tls: ServerTlsConfig {
                    enabled: true,
                    cert_path: cert_path.to_string_lossy().into_owned(),
                    key_path: key_path.to_string_lossy().into_owned(),
                    client_ca_path: String::new(),
                },
                ..SyslogSourceConfig::default()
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
        let raw_tcp = TcpStream::connect(tls_handle.tcp_addr.unwrap())
            .await
            .unwrap();
        let sni = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls_cli = connector.connect(sni, raw_tcp).await.unwrap();
        tls_cli
            .write_all(b"<165>1 2026-05-01T12:00:20Z tls-gw app 1 - - hello tls\n")
            .await
            .unwrap();
        tls_cli.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tls_tx.send(true);
        tls_handle.join().await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 12);

        // Exercise TCP backpressure retry & shutdown bailout cleanly
        let (bp_tx, bp_rx) = watch::channel(false);
        sink.reject.store(true, Ordering::Relaxed);
        let sink_c = Arc::clone(&sink);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(6)).await;
            sink_c.reject.store(false, Ordering::Relaxed);
        });
        send_syslog_batch_tcp(
            Bytes::from_static(b"ok"),
            1,
            &(Arc::clone(&sink) as Arc<dyn SourceSink>),
            &metrics,
            &bp_rx,
        )
        .await;
        assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 13);

        // Shutdown cancels backpressure retry and increments backpressure_drops
        sink.reject.store(true, Ordering::Relaxed);
        let _ = bp_tx.send(true);
        send_syslog_batch_tcp(
            Bytes::from_static(b"drop"),
            1,
            &(Arc::clone(&sink) as Arc<dyn SourceSink>),
            &metrics,
            &bp_rx,
        )
        .await;
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn syslog_transport_udp_and_tcp_octet_counting_and_newline_parity() {
        use std::sync::atomic::AtomicBool;
        struct RecSink {
            logs: Mutex<Vec<Bytes>>,
            reject: AtomicBool,
        }
        impl SourceSink for RecSink {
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

        let sink = Arc::new(RecSink {
            logs: Mutex::new(Vec::new()),
            reject: AtomicBool::new(false),
        });
        let metrics = Arc::new(SourceMetrics::default());
        let uring_metrics = Arc::new(IoUringMetrics::default());
        let uring_cfg = IoUringConfig {
            enabled: true,
            fixed_buffer_bytes: 4_096,
            ..Default::default()
        };

        // 1. Exercise public spawn_syslog_source_with_transport API directly
        let (api_tx, api_rx) = watch::channel(false);
        let api_handle = spawn_syslog_source_with_transport(
            &SyslogSourceConfig {
                enabled: true,
                udp_addr: "127.0.0.1:0".to_owned(),
                tcp_addr: "127.0.0.1:0".to_owned(),
                batch_max_records: 2,
                flush_interval_ms: 20,
                ..SyslogSourceConfig::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            api_rx,
            Some(&uring_cfg),
            Some(Arc::clone(&uring_metrics)),
        )
        .unwrap();
        let udp_cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        udp_cli
            .send_to(
                b"<134>May  1 12:00:01 h1 app: via-api",
                api_handle.udp_addr.unwrap(),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = api_tx.send(true);
        api_handle.join().await;
        assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 1);

        // 2. Exercise io_uring_transport UDP + raw-chunk TCP helpers directly (runs on both macOS & Linux)
        let (tx, rx) = watch::channel(false);
        let default_svc: Arc<[u8]> = Arc::from(b"syslog".as_slice());
        let (udp_addr, udp_task) = spawn_syslog_udp_transport(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &uring_cfg,
            Arc::clone(&uring_metrics),
            &default_svc,
            2,
            Duration::from_millis(20),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        let (tcp_addr, tcp_task) = spawn_syslog_tcp_transport(
            "127.0.0.1:0".parse().unwrap(),
            true,
            4_096,
            &uring_cfg,
            Arc::clone(&uring_metrics),
            &default_svc,
            2,
            Duration::from_millis(20),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        for i in 0..3 {
            let msg = format!("<131>1 2026-05-01T12:00:0{i}Z n1 web 10 - - udp-t-{i}");
            udp_cli.send_to(msg.as_bytes(), udp_addr).await.unwrap();
        }

        // Split RFC 6587 octet-counted message + newline-delimited message + EOF trailing fragment
        let mut tcp_cli = TcpStream::connect(tcp_addr).await.unwrap();
        let octet_msg = b"<165>1 2026-05-01T12:00:10Z fw-01 sshd 77 - - octet-uring";
        let prefix = format!("{} ", octet_msg.len());
        tcp_cli.write_all(prefix.as_bytes()).await.unwrap();
        tcp_cli.write_all(&octet_msg[..12]).await.unwrap();
        tcp_cli.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
        tcp_cli.write_all(&octet_msg[12..]).await.unwrap();
        tcp_cli
            .write_all(b"<134>May  1 12:00:11 n1 api: nl-1\n<134>May  1 12:00:12 n1 api: eof-tail")
            .await
            .unwrap();
        tcp_cli.shutdown().await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;

        // Exercise TCP backpressure (> 300 batches, exceeding old 256-slot retry cap) and resume.
        sink.reject.store(true, Ordering::Relaxed);
        let mut tcp_bp = TcpStream::connect(tcp_addr).await.unwrap();
        for i in 0..320u32 {
            let line = format!("<134>May  1 12:00:13 n1 api: retry-ok-{i}\n");
            tcp_bp.write_all(line.as_bytes()).await.unwrap();
        }
        tcp_bp.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        sink.reject.store(false, Ordering::Relaxed);
        let bp_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while metrics.syslog_events.load(Ordering::Relaxed) < 327
            && tokio::time::Instant::now() < bp_deadline
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 327);
        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 0);

        // Exercise bounded shutdown drop accounting while stalled on the transport path.
        sink.reject.store(true, Ordering::Relaxed);
        let mut tcp_drop = TcpStream::connect(tcp_addr).await.unwrap();
        tcp_drop
            .write_all(b"<134>May  1 12:00:14 n1 api: drop-on-shutdown-1\n<134>May  1 12:00:15 n1 api: drop-on-shutdown-2\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let _ = tx.send(true);
        let _ = udp_task.await;
        let _ = tcp_task.await;

        assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 327);
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);
        assert!(metrics.backpressure_dropped_events.load(Ordering::Relaxed) >= 1);
        assert!(uring_metrics.udp_datagrams.load(Ordering::Relaxed) >= 3);
        assert!(uring_metrics.tcp_connections.load(Ordering::Relaxed) >= 3);
        let mut decoded_total = 0u64;
        for batch in sink.logs.lock().unwrap().iter() {
            let st = scan_export_logs_request(batch, |_| {}).unwrap();
            decoded_total += st.logs_scanned;
        }
        assert_eq!(decoded_total, 327);
    }
}
