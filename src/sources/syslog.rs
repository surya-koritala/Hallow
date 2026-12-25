//! Pure-safe Syslog source supporting UDP, TCP, and TLS/mTLS with automatic RFC 6587
//! octet-counting (`<LEN> <MSG>`) and newline framing detection plus RFC 5424 / RFC 3164 parsing.

use crate::config::ServerTlsConfig;
use crate::io_uring_transport::{
    IoUringConfig, IoUringMetrics, TcpChunkEvent, TransportBackend, spawn_tcp_stream_ingress,
    spawn_udp_datagram_ingress,
};
use crate::sources::{
    OtlpLogBatchEncoder, SourceMetrics, SourceSink, bind_source_tcp, bind_source_udp,
};
use crate::tape::{EventKind, EventTape, FieldValue, parse_syslog_into};
use crate::tls::ReloadableServerTls;
use memchr::memchr;
use serde::Deserialize;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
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
    pub fn push_bytes<F>(&mut self, chunk: &[u8], mut on_frame: F)
    where
        F: FnMut(&[u8]),
    {
        self.buf.extend_from_slice(chunk);
        loop {
            // Skip any leading blank newlines between frames.
            let mut skip = 0usize;
            while skip < self.buf.len() && matches!(self.buf[skip], b'\r' | b'\n') {
                skip += 1;
            }
            if skip > 0 {
                self.buf.drain(..skip);
            }
            if self.buf.is_empty() {
                break;
            }

            // RFC 6587 octet-counting detection: starts with ASCII digit followed by space `<len> <msg>`.
            if self.buf[0].is_ascii_digit()
                && let Some((hdr_end, msg_len)) = parse_octet_count_prefix(&self.buf)
            {
                if msg_len == 0 || msg_len > self.max_line_bytes {
                    // Reject absurd/hostile length prefix by falling back to next newline.
                    if let Some(nl) = memchr(b'\n', &self.buf) {
                        self.buf.drain(..=nl);
                        continue;
                    }
                    self.buf.clear();
                    break;
                }
                let total = hdr_end.saturating_add(msg_len);
                if self.buf.len() < total {
                    break; // wait for more TCP bytes
                }
                let frame = &self.buf[hdr_end..total];
                if !frame.is_empty() {
                    on_frame(frame);
                }
                self.buf.drain(..total);
                continue;
            }

            // Newline-delimited framing (`\n` or `\r\n`).
            if let Some(nl) = memchr(b'\n', &self.buf) {
                let mut end = nl;
                if end > 0 && self.buf[end - 1] == b'\r' {
                    end -= 1;
                }
                if end > 0 {
                    let capped = end.min(self.max_line_bytes);
                    on_frame(&self.buf[..capped]);
                }
                self.buf.drain(..=nl);
                continue;
            }

            // Guard against unbounded single line without newline.
            if self.buf.len() > self.max_line_bytes {
                let capped = self.max_line_bytes;
                on_frame(&self.buf[..capped]);
                self.buf.clear();
            }
            break;
        }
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
        metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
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
    let state = Arc::new(Mutex::new((
        EventTape::with_capacity(8 * 1024, 64, 4),
        OtlpLogBatchEncoder::new("hallow.source.syslog"),
    )));
    let state_cb = Arc::clone(&state);
    let svc_cb = Arc::clone(default_service);
    let sink_cb = Arc::clone(&sink);
    let metrics_cb = Arc::clone(&metrics);

    let transport = spawn_udp_datagram_ingress(
        addr,
        reuse_port,
        uring_cfg,
        uring_metrics,
        shutdown_rx,
        move |pkt| {
            let ready = {
                let mut g = state_cb
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (tape, enc) = &mut *g;
                encode_syslog_frame(pkt, &svc_cb, tape, enc);
                if enc.len() >= batch_max {
                    enc.finish()
                } else {
                    None
                }
            };
            if let Some((payload, count)) = ready {
                deliver_syslog_udp_batch(payload, count, &sink_cb, &metrics_cb);
            }
        },
    )?;

    let local_addr = transport.local_addr();
    let task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(flush_dur);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut transport_fut = std::pin::pin!(transport.join());
        loop {
            tokio::select! {
                _ = &mut transport_fut => break,
                _ = tick.tick() => {
                    let batch = state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .1
                        .finish();
                    if let Some((payload, count)) = batch {
                        deliver_syslog_udp_batch(payload, count, &sink, &metrics);
                    }
                }
            }
        }
        let final_batch = state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .1
            .finish();
        if let Some((payload, count)) = final_batch {
            deliver_syslog_udp_batch(payload, count, &sink, &metrics);
        }
    });

    Ok((local_addr, task))
}

fn push_syslog_frame_locked(
    state: &Mutex<(EventTape, OtlpLogBatchEncoder)>,
    frame: &[u8],
    default_service: &[u8],
    batch_max: usize,
    pending: &mut Vec<(bytes::Bytes, usize)>,
) {
    let mut g = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (tape, enc) = &mut *g;
    encode_syslog_frame(frame, default_service, tape, enc);
    if enc.len() >= batch_max
        && let Some(batch) = enc.finish()
    {
        pending.push(batch);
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
    flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let state = Arc::new(Mutex::new((
        EventTape::with_capacity(8 * 1024, 64, 4),
        OtlpLogBatchEncoder::new("hallow.source.syslog"),
    )));
    let (retry_tx, retry_rx) = tokio::sync::mpsc::channel::<(bytes::Bytes, usize)>(256);

    let state_f = Arc::clone(&state);
    let svc_f = Arc::clone(default_service);
    let sink_f = Arc::clone(&sink);
    let metrics_f = Arc::clone(&metrics);
    let retry_f = retry_tx;

    let transport = spawn_tcp_stream_ingress(
        addr,
        reuse_port,
        uring_cfg,
        uring_metrics,
        shutdown_rx.clone(),
        move |_peer| {
            let mut framer = SyslogStreamFramer::new(max_line_bytes);
            let mut pending: Vec<(bytes::Bytes, usize)> = Vec::with_capacity(8);
            let conn_state = Arc::clone(&state_f);
            let conn_svc = Arc::clone(&svc_f);
            let conn_sink = Arc::clone(&sink_f);
            let conn_metrics = Arc::clone(&metrics_f);
            let conn_retry = retry_f.clone();
            move |ev: TcpChunkEvent<'_>| {
                match ev {
                    TcpChunkEvent::Data(chunk) => {
                        framer.push_bytes(chunk, |frame| {
                            push_syslog_frame_locked(
                                &conn_state,
                                frame,
                                &conn_svc,
                                batch_max,
                                &mut pending,
                            );
                        });
                    }
                    TcpChunkEvent::Eof => {
                        framer.finish(|frame| {
                            push_syslog_frame_locked(
                                &conn_state,
                                frame,
                                &conn_svc,
                                batch_max,
                                &mut pending,
                            );
                        });
                        if let Some(batch) = conn_state
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .1
                            .finish()
                        {
                            pending.push(batch);
                        }
                    }
                }
                for (payload, count) in pending.drain(..) {
                    if conn_sink.send_logs(payload.clone()) {
                        conn_metrics
                            .syslog_events
                            .fetch_add(count as u64, Ordering::Relaxed);
                    } else if conn_retry.try_send((payload, count)).is_err() {
                        conn_metrics
                            .backpressure_drops
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        },
    )?;

    let local_addr = transport.local_addr();
    let task = tokio::spawn(drive_syslog_tcp_transport(
        transport,
        state,
        retry_rx,
        flush_dur,
        sink,
        metrics,
        shutdown_rx,
    ));

    Ok((local_addr, task))
}

async fn drive_syslog_tcp_transport(
    transport: crate::io_uring_transport::TransportHandle,
    state: Arc<Mutex<(EventTape, OtlpLogBatchEncoder)>>,
    mut retry_rx: tokio::sync::mpsc::Receiver<(bytes::Bytes, usize)>,
    flush_dur: Duration,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let mut tick = tokio::time::interval(flush_dur);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut transport_fut = std::pin::pin!(transport.join());
    loop {
        tokio::select! {
            _ = &mut transport_fut => break,
            Some((payload, count)) = retry_rx.recv() => {
                send_syslog_batch_tcp(payload, count, &sink, &metrics, &shutdown_rx).await;
            }
            _ = tick.tick() => {
                let batch = state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .1
                    .finish();
                if let Some((payload, count)) = batch {
                    send_syslog_batch_tcp(payload, count, &sink, &metrics, &shutdown_rx).await;
                }
            }
        }
    }
    while let Ok((payload, count)) = retry_rx.try_recv() {
        send_syslog_batch_tcp(payload, count, &sink, &metrics, &shutdown_rx).await;
    }
    let final_batch = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .1
        .finish();
    if let Some((payload, count)) = final_batch {
        send_syslog_batch_tcp(payload, count, &sink, &metrics, &shutdown_rx).await;
    }
}

async fn send_syslog_batch_tcp(
    payload: bytes::Bytes,
    count: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    if sink.send_logs(payload.clone()) {
        metrics
            .syslog_events
            .fetch_add(count as u64, Ordering::Relaxed);
        return;
    }
    for _ in 0..250 {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
        if sink.send_logs(payload.clone()) {
            metrics
                .syslog_events
                .fetch_add(count as u64, Ordering::Relaxed);
            return;
        }
    }
    metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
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
                                &mut conn_shutdown,
                            )
                            .await;
                        }
                    }));
                }
            }
        }
        for mut c in conns {
            if tokio::time::timeout(Duration::from_millis(250), &mut c)
                .await
                .is_err()
            {
                c.abort();
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn read_syslog_stream<S>(
    mut stream: S,
    max_line_bytes: usize,
    default_service: &[u8],
    batch_max: usize,
    flush_dur: Duration,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &mut watch::Receiver<bool>,
) where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut read_buf = vec![0u8; 16 * 1024];
    let mut framer = SyslogStreamFramer::new(max_line_bytes);
    let mut tape = EventTape::with_capacity(8 * 1024, 64, 4);
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.syslog");
    let mut pending_batches: Vec<(bytes::Bytes, usize)> = Vec::with_capacity(8);
    let mut tick = tokio::time::interval(flush_dur);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            read_res = stream.read(&mut read_buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        framer.push_bytes(&read_buf[..n], |frame| {
                            encode_syslog_frame(frame, default_service, &mut tape, &mut enc);
                            if enc.len() >= batch_max
                                && let Some(batch) = enc.finish()
                            {
                                pending_batches.push(batch);
                            }
                        });
                        for (payload, count) in pending_batches.drain(..) {
                            send_syslog_batch_tcp(payload, count, sink, metrics, shutdown_rx).await;
                        }
                    }
                }
            }
            _ = tick.tick() => {
                if let Some((payload, count)) = enc.finish() {
                    send_syslog_batch_tcp(payload, count, sink, metrics, shutdown_rx).await;
                }
            }
        }
    }
    framer.finish(|frame| {
        encode_syslog_frame(frame, default_service, &mut tape, &mut enc);
    });
    if let Some((payload, count)) = enc.finish() {
        send_syslog_batch_tcp(payload, count, sink, metrics, shutdown_rx).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use bytes::Bytes;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpStream, UdpSocket};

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

        // Exercise TCP retry queue on transient backpressure
        sink.reject.store(true, Ordering::Relaxed);
        let mut tcp_bp = TcpStream::connect(tcp_addr).await.unwrap();
        tcp_bp
            .write_all(b"<134>May  1 12:00:13 n1 api: retry-ok\n")
            .await
            .unwrap();
        tcp_bp.shutdown().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        sink.reject.store(false, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(60)).await;

        let _ = tx.send(true);
        let _ = udp_task.await;
        let _ = tcp_task.await;

        assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 8);
        assert!(uring_metrics.udp_datagrams.load(Ordering::Relaxed) >= 3);
        assert!(uring_metrics.tcp_connections.load(Ordering::Relaxed) >= 2);
        let mut decoded_total = 0u64;
        for batch in sink.logs.lock().unwrap().iter() {
            let st = scan_export_logs_request(batch, |_| {}).unwrap();
            decoded_total += st.logs_scanned;
        }
        assert_eq!(decoded_total, 8);
    }
}
