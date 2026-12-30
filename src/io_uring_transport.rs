//! Optional Linux `io_uring` registered-buffer network transport (`#![forbid(unsafe_code)]`)
//! with a clean cross-platform Tokio default backend.
//!
//! When compiled on Linux with `--features io-uring` and enabled via [`IoUringConfig`],
//! UDP datagram and TCP ingress loops run across `N` per-core `SO_REUSEPORT` `tokio-uring`
//! OS threads (optionally pinned to distinct CPU cores via `core_affinity`), each backed by
//! kernel-registered fixed buffers (`IORING_REGISTER_BUFFERS` via
//! `tokio_uring::buf::fixed::FixedBufRegistry`), falling back cleanly to owned ring buffers
//! if `RLIMIT_MEMLOCK` rejects buffer registration. UDP rings pipeline `udp_inflight`
//! concurrent fixed-buffer receive tasks per core. On macOS and default Linux builds,
//! identical framing and telemetry semantics execute on standard Tokio sockets.

use crate::control::handover;
use serde::Deserialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::fmt::{self, Write as _};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const MIN_RING_ENTRIES: u32 = 16;
const MAX_RING_ENTRIES: u32 = 32_768;
const MIN_FIXED_BUFFERS: usize = 1;
const MAX_FIXED_BUFFERS: usize = 2_048;
const MIN_FIXED_BUFFER_BYTES: usize = 512;
const MAX_FIXED_BUFFER_BYTES: usize = 1_048_576;
const MIN_MAX_LINE_BYTES: usize = 64;
const MAX_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RING_WORKERS: usize = 64;
const MAX_TOKIO_UDP_WORKERS: usize = 16;
const MIN_UDP_INFLIGHT: usize = 1;
const MAX_UDP_INFLIGHT: usize = 512;
const UDP_BURST_MAX: usize = 64;
const UDP_RECV_BUF_LADDER: [usize; 4] = [
    32 * 1024 * 1024,
    16 * 1024 * 1024,
    8 * 1024 * 1024,
    4 * 1024 * 1024,
];
#[cfg(all(target_os = "linux", feature = "io-uring"))]
const URING_METRIC_FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(25);
const TCP_LISTEN_BACKLOG: i32 = 1_024;

/// Declarative configuration for optional Linux `io_uring` registered-buffer transport.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IoUringConfig {
    /// Enable Linux `io_uring` backend when compiled with `--features io-uring`.
    pub enabled: bool,
    /// Submission queue entries (power of two in `16..=32768`, default `256`).
    pub ring_entries: u32,
    /// Number of kernel-registered fixed I/O buffers per ring (`1..=2048`, default `64`).
    pub fixed_buffer_count: usize,
    /// Capacity in bytes of each fixed I/O buffer (`512..=1_048_576`, default `65_536`).
    pub fixed_buffer_bytes: usize,
    /// Enable kernel submission-queue polling (`IORING_SETUP_SQPOLL`).
    pub sqpoll: bool,
    /// Maximum accepted TCP line length in bytes (`64..=16_777_216`, default `65_536`).
    pub max_line_bytes: usize,
    /// Number of per-core `SO_REUSEPORT` `io_uring` worker threads (`0` = auto-detect available
    /// CPU parallelism capped to `1..=64`; explicit `1..=64` honored; default `0`).
    pub ring_workers: usize,
    /// Concurrent in-flight UDP receive tasks submitted per ring thread (`1..=512`, default `32`).
    pub udp_inflight: usize,
    /// Pin each `io_uring` worker thread to a distinct CPU core via `core_affinity` (default `true`).
    pub pin_ring_cores: bool,
}

impl Default for IoUringConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ring_entries: 256,
            fixed_buffer_count: 64,
            fixed_buffer_bytes: 65_536,
            sqpoll: false,
            max_line_bytes: 65_536,
            ring_workers: 0,
            udp_inflight: 32,
            pin_ring_cores: true,
        }
    }
}

impl IoUringConfig {
    /// Resolve the active `io_uring` per-core worker thread count (`1..=64`).
    ///
    /// When `ring_workers == 0`, auto-detects `std::thread::available_parallelism()` and clamps
    /// to `1..=64`. Explicit non-zero values are clamped to `1..=64`.
    pub fn resolved_ring_workers(&self) -> usize {
        if self.ring_workers == 0 {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZeroUsize::get)
                .clamp(1, MAX_RING_WORKERS)
        } else {
            self.ring_workers.clamp(1, MAX_RING_WORKERS)
        }
    }

    /// Validate ring sizing, fixed-buffer dimensions, worker counts, and framing bounds.
    ///
    /// # Errors
    /// Returns a human-readable validation error if any field falls outside safe limits.
    pub fn validate(&self) -> Result<(), String> {
        if !self.ring_entries.is_power_of_two()
            || !(MIN_RING_ENTRIES..=MAX_RING_ENTRIES).contains(&self.ring_entries)
        {
            return Err(format!(
                "io_uring.ring_entries ({}) must be a power of two in {MIN_RING_ENTRIES}..={MAX_RING_ENTRIES}",
                self.ring_entries
            ));
        }
        if !(MIN_FIXED_BUFFERS..=MAX_FIXED_BUFFERS).contains(&self.fixed_buffer_count) {
            return Err(format!(
                "io_uring.fixed_buffer_count ({}) must be in {MIN_FIXED_BUFFERS}..={MAX_FIXED_BUFFERS}",
                self.fixed_buffer_count
            ));
        }
        if !(MIN_FIXED_BUFFER_BYTES..=MAX_FIXED_BUFFER_BYTES).contains(&self.fixed_buffer_bytes) {
            return Err(format!(
                "io_uring.fixed_buffer_bytes ({}) must be in {MIN_FIXED_BUFFER_BYTES}..={MAX_FIXED_BUFFER_BYTES}",
                self.fixed_buffer_bytes
            ));
        }
        if !(MIN_MAX_LINE_BYTES..=MAX_MAX_LINE_BYTES).contains(&self.max_line_bytes) {
            return Err(format!(
                "io_uring.max_line_bytes ({}) must be in {MIN_MAX_LINE_BYTES}..={MAX_MAX_LINE_BYTES}",
                self.max_line_bytes
            ));
        }
        if self.ring_workers > MAX_RING_WORKERS {
            return Err(format!(
                "io_uring.ring_workers ({}) must be in 0..={MAX_RING_WORKERS}",
                self.ring_workers
            ));
        }
        if !(MIN_UDP_INFLIGHT..=MAX_UDP_INFLIGHT).contains(&self.udp_inflight) {
            return Err(format!(
                "io_uring.udp_inflight ({}) must be in {MIN_UDP_INFLIGHT}..={MAX_UDP_INFLIGHT}",
                self.udp_inflight
            ));
        }
        Ok(())
    }

    /// Resolve the transport backend that will execute for this configuration on the current build.
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    pub const fn effective_backend(&self) -> TransportBackend {
        if self.enabled {
            TransportBackend::IoUring
        } else {
            TransportBackend::Tokio
        }
    }

    /// Resolve the transport backend that will execute for this configuration on the current build.
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    pub const fn effective_backend(&self) -> TransportBackend {
        TransportBackend::Tokio
    }
}

/// Active network transport backend implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportBackend {
    /// Standard cross-platform Tokio async reactor (`epoll` / `kqueue` / `IOCP`).
    Tokio,
    /// Linux `io_uring` completion-based transport with kernel-registered fixed buffers.
    IoUring,
}

impl TransportBackend {
    /// Short lowercase identifier suitable for version banners and Prometheus labels.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tokio => "tokio",
            Self::IoUring => "io_uring",
        }
    }
}

impl fmt::Display for TransportBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Returns `true` when Hallow was compiled on Linux with `--features io-uring`.
pub const fn is_io_uring_enabled() -> bool {
    cfg!(all(target_os = "linux", feature = "io-uring"))
}

/// Returns the compiled transport backend name (`"io_uring"` on Linux with `--features io-uring`,
/// `"tokio"` otherwise).
pub const fn transport_backend_name() -> &'static str {
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    {
        "io_uring"
    }
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    {
        "tokio"
    }
}

/// Lock-free runtime counters shared across UDP and TCP transport ingress loops.
#[derive(Debug, Default)]
pub struct IoUringMetrics {
    pub udp_datagrams: AtomicU64,
    pub udp_bytes: AtomicU64,
    pub tcp_connections: AtomicU64,
    pub tcp_lines: AtomicU64,
    pub tcp_bytes: AtomicU64,
    pub fixed_buf_reuses: AtomicU64,
    pub dropped_oversize: AtomicU64,
    pub ring_workers: AtomicU64,
    pub udp_inflight: AtomicU64,
}

/// Backwards-compatible alias for [`IoUringMetrics`].
pub type IoUringStats = IoUringMetrics;

impl IoUringMetrics {
    /// Append Prometheus text exposition metrics for the active transport backend and counters.
    pub fn render_prometheus(&self, backend: TransportBackend, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP hallow_transport_backend Active network transport backend (1 = active)"
        );
        let _ = writeln!(out, "# TYPE hallow_transport_backend gauge");
        let _ = writeln!(
            out,
            "hallow_transport_backend{{backend=\"{}\"}} 1",
            backend.as_str()
        );

        let gauges: [(&str, &str, &AtomicU64); 2] = [
            (
                "hallow_transport_ring_workers",
                "Active per-core io_uring worker threads",
                &self.ring_workers,
            ),
            (
                "hallow_transport_udp_inflight",
                "Active concurrent UDP receive tasks per io_uring ring",
                &self.udp_inflight,
            ),
        ];

        for (name, help, gauge) in gauges {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} gauge");
            let _ = writeln!(out, "{name} {}", gauge.load(Ordering::Relaxed));
        }

        let metrics: [(&str, &str, &AtomicU64); 7] = [
            (
                "hallow_transport_udp_datagrams_total",
                "UDP datagrams received by transport ingress",
                &self.udp_datagrams,
            ),
            (
                "hallow_transport_udp_bytes_total",
                "UDP payload bytes received by transport ingress",
                &self.udp_bytes,
            ),
            (
                "hallow_transport_tcp_connections_total",
                "TCP connections accepted by transport ingress",
                &self.tcp_connections,
            ),
            (
                "hallow_transport_tcp_lines_total",
                "Newline-framed TCP lines emitted by transport ingress",
                &self.tcp_lines,
            ),
            (
                "hallow_transport_tcp_bytes_total",
                "TCP payload bytes emitted by transport ingress",
                &self.tcp_bytes,
            ),
            (
                "hallow_transport_fixed_buf_reuses_total",
                "Kernel-registered io_uring fixed buffer read completions",
                &self.fixed_buf_reuses,
            ),
            (
                "hallow_transport_dropped_oversize_total",
                "TCP lines dropped for exceeding max_line_bytes",
                &self.dropped_oversize,
            ),
        ];

        for (name, help, counter) in metrics {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {}", counter.load(Ordering::Relaxed));
        }
    }
}

/// Event delivered to a per-worker UDP handler by [`spawn_udp_per_worker_ingress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpWorkerEvent<'a> {
    /// Non-empty UDP datagram payload received on this worker's socket.
    Datagram(&'a [u8]),
    /// Periodic flush tick or final graceful-shutdown flush on this worker.
    Flush,
}

/// Raw chunk event emitted per accepted TCP connection by [`spawn_tcp_stream_ingress`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpChunkEvent<'a> {
    /// Non-empty raw bytes read from the peer TCP socket.
    Data(&'a [u8]),
    /// Connection closed (EOF, peer error, or graceful listener shutdown).
    Eof,
}

#[derive(Debug)]
enum DriverHandle {
    Tokio(JoinHandle<io::Result<()>>),
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    IoUring(Vec<std::thread::JoinHandle<io::Result<()>>>),
}

/// Live handle to a running UDP or TCP transport ingress loop.
#[derive(Debug)]
pub struct TransportHandle {
    local_addr: SocketAddr,
    backend: TransportBackend,
    driver: DriverHandle,
}

impl TransportHandle {
    /// Concrete bound socket address (useful when binding ephemeral port `0`).
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Active transport backend serving this listener.
    pub const fn backend(&self) -> TransportBackend {
        self.backend
    }

    /// Wait for the transport loop to exit cleanly after shutdown is signaled.
    ///
    /// # Errors
    /// Propagates any fatal I/O or worker join error encountered by the transport loop.
    pub async fn join(self) -> io::Result<()> {
        match self.driver {
            DriverHandle::Tokio(handle) => handle
                .await
                .map_err(|err| io::Error::other(format!("transport task join failed: {err}")))?,
            #[cfg(all(target_os = "linux", feature = "io-uring"))]
            DriverHandle::IoUring(threads) => tokio::task::spawn_blocking(move || {
                let mut first_err: Option<io::Error> = None;
                for thread in threads {
                    match thread.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            if first_err.is_none() {
                                first_err = Some(err);
                            }
                        }
                        Err(_) => {
                            if first_err.is_none() {
                                first_err =
                                    Some(io::Error::other("io_uring worker thread panicked"));
                            }
                        }
                    }
                }
                first_err.map_or(Ok(()), Err)
            })
            .await
            .map_err(|err| io::Error::other(format!("io_uring thread join failed: {err}")))?,
        }
    }
}

/// Start a reusable UDP datagram ingress loop using Linux `io_uring` with kernel-registered
/// fixed buffers when `cfg.effective_backend() == TransportBackend::IoUring`, and Tokio otherwise.
///
/// # Errors
/// Returns an `io::Error` if configuration validation, socket binding, or runtime initialization fails.
pub fn spawn_udp_datagram_ingress<F>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    metrics: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_datagram: F,
) -> io::Result<TransportHandle>
where
    F: FnMut(&[u8]) + Send + 'static,
{
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if cfg.effective_backend() == TransportBackend::IoUring {
        return serve_udp_io_uring_fnmut(addr, reuse_port, cfg, metrics, shutdown_rx, on_datagram);
    }
    serve_udp_tokio_with_reuse(addr, reuse_port, cfg, metrics, shutdown_rx, on_datagram)
}

/// Start a lock-free per-worker UDP datagram ingress loop using Linux `io_uring` with
/// kernel-registered fixed buffers when `cfg.effective_backend() == TransportBackend::IoUring`,
/// and Tokio otherwise.
///
/// Unlike [`spawn_udp_datagram_ingress`], each `SO_REUSEPORT` `io_uring` worker thread invokes
/// `on_worker()` once to construct its own thread-local stateful handler (such as a local
/// `EventTape` + OTLP encoder), eliminating cross-core mutex contention on hot UDP paths.
/// When `flush_interval` is non-zero, each worker also receives periodic [`UdpWorkerEvent::Flush`]
/// notifications plus a guaranteed final flush on shutdown.
///
/// # Errors
/// Returns an `io::Error` if configuration validation, socket binding, or runtime initialization fails.
#[allow(clippy::needless_pass_by_value)]
pub fn spawn_udp_per_worker_ingress<F, C>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    metrics: Arc<IoUringMetrics>,
    flush_interval: std::time::Duration,
    shutdown_rx: watch::Receiver<bool>,
    on_worker: F,
) -> io::Result<TransportHandle>
where
    F: Fn() -> C + Send + Sync + 'static,
    C: FnMut(UdpWorkerEvent<'_>) + Send + 'static,
{
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if cfg.effective_backend() == TransportBackend::IoUring {
        return serve_udp_io_uring_per_worker(
            addr,
            reuse_port,
            cfg,
            &metrics,
            flush_interval,
            &shutdown_rx,
            on_worker,
        );
    }
    serve_udp_per_worker_tokio(
        addr,
        reuse_port,
        cfg,
        &metrics,
        flush_interval,
        &shutdown_rx,
        on_worker,
    )
}

/// Start a reusable raw-chunk TCP stream ingress loop using Linux `io_uring` with kernel-registered
/// fixed buffers when `cfg.effective_backend() == TransportBackend::IoUring`, and Tokio otherwise.
///
/// Each accepted connection invokes `on_connection(peer)` to instantiate a stateful per-connection
/// framer (such as `SyslogStreamFramer` supporting RFC 6587 octet-counting and newline framing, or
/// a `StatsD` line accumulator). The returned callback receives every [`TcpChunkEvent::Data`] slice
/// followed by a guaranteed [`TcpChunkEvent::Eof`] flush on peer close or shutdown.
///
/// Connection-scoped TCP stream handler supporting true transport-level backpressure across
/// both Tokio and Linux `io_uring` backends.
///
/// While [`Self::has_pending`] returns `true`, the connection driver stops issuing `read` /
/// `read_fixed` syscalls so the kernel TCP receive window fills and throttles the sender,
/// retrying [`Self::flush_pending`] until clear or bounded shutdown timeout.
pub trait TcpStreamHandler: Send + 'static {
    /// Process incoming chunk bytes or peer EOF.
    fn on_event(&mut self, ev: TcpChunkEvent<'_>);

    /// Returns `true` when unsent batches are queued inside this connection handler.
    fn has_pending(&self) -> bool {
        false
    }

    /// Attempt to deliver pending batches; returns `true` once all pending batches are drained.
    fn flush_pending(&mut self) -> bool {
        true
    }

    /// Invoked once if bounded shutdown drain expires with undelivered batches remaining,
    /// allowing the caller to record exact lost event counts and emit an error log.
    fn on_shutdown_drop(&mut self) {}
}

struct FnTcpHandler<C>(C);

impl<C: FnMut(TcpChunkEvent<'_>) + Send + 'static> TcpStreamHandler for FnTcpHandler<C> {
    fn on_event(&mut self, ev: TcpChunkEvent<'_>) {
        (self.0)(ev);
    }
}

async fn drain_tcp_handler_pending<H: TcpStreamHandler>(
    handler: &mut H,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    if !handler.has_pending() {
        return;
    }
    while handler.has_pending() && !*shutdown_rx.borrow() {
        if handler.flush_pending() {
            return;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(shutdown_rx) => break,
            () = tokio::time::sleep(Duration::from_millis(2)) => {}
        }
    }
    if !handler.has_pending() {
        return;
    }
    let deadline = tokio::time::Instant::now() + crate::sources::TCP_SHUTDOWN_DRAIN_TIMEOUT;
    while handler.has_pending() {
        if handler.flush_pending() {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            handler.on_shutdown_drop();
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// # Errors
/// Returns an `io::Error` if configuration validation, socket binding, or runtime initialization fails.
pub fn spawn_tcp_stream_ingress<F, C>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    metrics: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_connection: F,
) -> io::Result<TransportHandle>
where
    F: Fn(SocketAddr) -> C + Send + Sync + 'static,
    C: FnMut(TcpChunkEvent<'_>) + Send + 'static,
{
    spawn_tcp_stream_ingress_backpressured(
        addr,
        reuse_port,
        cfg,
        metrics,
        shutdown_rx,
        move |peer| FnTcpHandler(on_connection(peer)),
    )
}

/// Start a TCP stream ingress loop (Tokio or Linux `io_uring`) with true socket-read
/// backpressure via [`TcpStreamHandler`].
///
/// # Errors
/// Returns an `io::Error` if configuration validation, socket binding, or runtime initialization fails.
pub fn spawn_tcp_stream_ingress_backpressured<F, H>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    metrics: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_connection: F,
) -> io::Result<TransportHandle>
where
    F: Fn(SocketAddr) -> H + Send + Sync + 'static,
    H: TcpStreamHandler,
{
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if cfg.effective_backend() == TransportBackend::IoUring {
        return serve_tcp_stream_io_uring(
            addr,
            reuse_port,
            cfg,
            &metrics,
            &shutdown_rx,
            on_connection,
        );
    }
    serve_tcp_stream_tokio(addr, reuse_port, cfg, metrics, shutdown_rx, on_connection)
}

/// Start a UDP datagram ingress loop using Linux `io_uring` when compiled with
/// `--features io-uring` and `cfg.enabled` is `true`, otherwise using the standard Tokio backend.
///
/// # Errors
/// Returns an `io::Error` if configuration validation, socket binding, or runtime initialization fails.
pub fn serve_udp<F>(
    addr: SocketAddr,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_datagram: F,
) -> io::Result<TransportHandle>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if cfg.effective_backend() == TransportBackend::IoUring {
        return serve_udp_io_uring_shared(
            addr,
            true,
            cfg,
            &stats,
            &shutdown_rx,
            &Arc::new(on_datagram),
        );
    }
    serve_udp_tokio_with_reuse(addr, true, cfg, stats, shutdown_rx, on_datagram)
}

/// Start a TCP newline-framed ingress loop using Linux `io_uring` when compiled with
/// `--features io-uring` and `cfg.enabled` is `true`, otherwise using the standard Tokio backend.
///
/// # Errors
/// Returns an `io::Error` if configuration validation, socket binding, or runtime initialization fails.
pub fn serve_tcp_lines<F>(
    addr: SocketAddr,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_line: F,
) -> io::Result<TransportHandle>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if cfg.enabled {
        return serve_tcp_lines_io_uring(addr, cfg, stats, shutdown_rx, on_line);
    }
    serve_tcp_lines_tokio(addr, cfg, stats, shutdown_rx, on_line)
}

/// Start a standard Tokio async UDP datagram ingress loop invoking `on_datagram` for each
/// non-empty datagram and updating `stats` until `shutdown_rx` signals `true`.
///
/// # Errors
/// Returns an `io::Error` if `cfg` fails validation or UDP socket binding fails.
pub fn serve_udp_tokio<F>(
    addr: SocketAddr,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_datagram: F,
) -> io::Result<TransportHandle>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    serve_udp_tokio_with_reuse(addr, true, cfg, stats, shutdown_rx, on_datagram)
}

/// Stack-local UDP counter batcher that coalesces up to [`Self::FLUSH_THRESHOLD`] datagrams
/// before flushing into shared [`IoUringMetrics`] atomics, cutting cross-core cache-line
/// bouncing under high packet rates.
#[derive(Debug, Default)]
struct UdpMetricBatch {
    reuses: u64,
    dgrams: u64,
    bytes: u64,
}

impl UdpMetricBatch {
    const FLUSH_THRESHOLD: u64 = 64;

    #[cfg(any(all(target_os = "linux", feature = "io-uring"), test))]
    #[inline]
    fn record_fixed(&mut self, n: usize) {
        self.reuses = self.reuses.saturating_add(1);
        self.record(n);
    }

    #[inline]
    fn record(&mut self, n: usize) {
        self.dgrams = self.dgrams.saturating_add(1);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }

    #[inline]
    fn maybe_flush(&mut self, stats: &IoUringMetrics) {
        if self.dgrams >= Self::FLUSH_THRESHOLD {
            self.flush(stats);
        }
    }

    #[inline]
    fn flush(&mut self, stats: &IoUringMetrics) {
        if self.reuses > 0 {
            stats
                .fixed_buf_reuses
                .fetch_add(self.reuses, Ordering::Relaxed);
            self.reuses = 0;
        }
        if self.dgrams > 0 {
            stats
                .udp_datagrams
                .fetch_add(self.dgrams, Ordering::Relaxed);
            self.dgrams = 0;
        }
        if self.bytes > 0 {
            stats.udp_bytes.fetch_add(self.bytes, Ordering::Relaxed);
            self.bytes = 0;
        }
    }
}

fn tokio_udp_worker_count(cfg: &IoUringConfig, reuse_port: bool) -> usize {
    #[cfg(unix)]
    if reuse_port {
        return cfg.resolved_ring_workers().clamp(1, MAX_TOKIO_UDP_WORKERS);
    }
    #[cfg(not(unix))]
    let _ = (cfg, reuse_port);
    1
}

/// Drain up to [`UDP_BURST_MAX`] ready datagrams from a non-blocking Tokio UDP socket in a tight
/// zero-allocation loop, batching metrics and flushing once per burst.
///
/// Returns `false` if a fatal I/O error terminates the receive loop.
fn drain_udp_burst(
    socket: &tokio::net::UdpSocket,
    buf: &mut [u8],
    stats: &IoUringMetrics,
    metric_batch: &mut UdpMetricBatch,
    on_datagram: &mut impl FnMut(&[u8]),
) -> bool {
    let mut keep_running = true;
    for _ in 0..UDP_BURST_MAX {
        match socket.try_recv(buf) {
            Ok(n) if n > 0 => {
                metric_batch.record(n);
                metric_batch.maybe_flush(stats);
                on_datagram(&buf[..n]);
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                keep_running = false;
                break;
            }
        }
    }
    metric_batch.flush(stats);
    keep_running
}

fn serve_udp_tokio_with_reuse<F>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut on_datagram: F,
) -> io::Result<TransportHandle>
where
    F: FnMut(&[u8]) + Send + 'static,
{
    validate_config_io(cfg)?;
    let std_sock = bind_udp_socket(addr, reuse_port, true)?;
    let local_addr = std_sock.local_addr()?;
    let socket = tokio::net::UdpSocket::from_std(std_sock)?;
    let buf_len = cfg.fixed_buffer_bytes;

    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; buf_len];
        let mut metric_batch = UdpMetricBatch::default();
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
                res = socket.readable() => {
                    if res.is_err()
                        || !drain_udp_burst(
                            &socket,
                            &mut buf,
                            &stats,
                            &mut metric_batch,
                            &mut on_datagram,
                        )
                    {
                        break;
                    }
                }
            }
        }
        metric_batch.flush(&stats);
        Ok(())
    });

    Ok(TransportHandle {
        local_addr,
        backend: TransportBackend::Tokio,
        driver: DriverHandle::Tokio(task),
    })
}

async fn drive_tokio_udp_per_worker_task<C>(
    socket: tokio::net::UdpSocket,
    buf_len: usize,
    stats: Arc<IoUringMetrics>,
    flush_interval: std::time::Duration,
    mut shutdown_rx: watch::Receiver<bool>,
    mut handler: C,
) where
    C: FnMut(UdpWorkerEvent<'_>) + Send + 'static,
{
    let mut buf = vec![0u8; buf_len];
    let mut metric_batch = UdpMetricBatch::default();
    let flush_enabled = !flush_interval.is_zero();
    let mut tick = tokio::time::interval(if flush_enabled {
        flush_interval
    } else {
        std::time::Duration::from_hours(1)
    });
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            _ = tick.tick(), if flush_enabled => {
                metric_batch.flush(&stats);
                handler(UdpWorkerEvent::Flush);
            }
            res = socket.readable() => {
                if res.is_err() {
                    break;
                }
                let mut dispatch = |pkt: &[u8]| handler(UdpWorkerEvent::Datagram(pkt));
                if !drain_udp_burst(
                    &socket,
                    &mut buf,
                    &stats,
                    &mut metric_batch,
                    &mut dispatch,
                ) {
                    break;
                }
            }
        }
    }
    metric_batch.flush(&stats);
    handler(UdpWorkerEvent::Flush);
}

fn serve_udp_per_worker_tokio<F, C>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: &Arc<IoUringMetrics>,
    flush_interval: std::time::Duration,
    shutdown_rx: &watch::Receiver<bool>,
    on_worker: F,
) -> io::Result<TransportHandle>
where
    F: Fn() -> C + Send + Sync + 'static,
    C: FnMut(UdpWorkerEvent<'_>) + Send + 'static,
{
    validate_config_io(cfg)?;
    let first_sock = bind_udp_socket(addr, reuse_port, true)?;
    let local_addr = first_sock.local_addr()?;
    let worker_count = tokio_udp_worker_count(cfg, reuse_port);
    let mut sockets = Vec::with_capacity(worker_count);
    sockets.push(tokio::net::UdpSocket::from_std(first_sock)?);
    for _ in 1..worker_count {
        let extra = bind_udp_socket(local_addr, true, true)?;
        sockets.push(tokio::net::UdpSocket::from_std(extra)?);
    }
    let buf_len = cfg.fixed_buffer_bytes;
    let factory = Arc::new(on_worker);

    let mut workers = Vec::with_capacity(sockets.len());
    for socket in sockets {
        let w_stats = Arc::clone(stats);
        let w_shutdown = shutdown_rx.clone();
        let w_factory = Arc::clone(&factory);
        workers.push(tokio::spawn(async move {
            let handler = w_factory();
            drive_tokio_udp_per_worker_task(
                socket,
                buf_len,
                w_stats,
                flush_interval,
                w_shutdown,
                handler,
            )
            .await;
        }));
    }

    let task = tokio::spawn(async move {
        for worker in workers {
            let _ = worker.await;
        }
        Ok(())
    });

    Ok(TransportHandle {
        local_addr,
        backend: TransportBackend::Tokio,
        driver: DriverHandle::Tokio(task),
    })
}

fn serve_tcp_stream_tokio<F, H>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_connection: F,
) -> io::Result<TransportHandle>
where
    F: Fn(SocketAddr) -> H + Send + Sync + 'static,
    H: TcpStreamHandler,
{
    validate_config_io(cfg)?;
    let std_listener = bind_tcp_listener(addr, reuse_port, true)?;
    let local_addr = std_listener.local_addr()?;
    let listener = tokio::net::TcpListener::from_std(std_listener)?;
    let buf_len = cfg.fixed_buffer_bytes;
    let factory = Arc::new(on_connection);

    let task = tokio::spawn(async move {
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((mut stream, peer)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    stats.tcp_connections.fetch_add(1, Ordering::Relaxed);
                    let c_stats = Arc::clone(&stats);
                    let mut c_handler = factory(peer);
                    let mut c_shutdown = shutdown_rx.clone();
                    conn_tasks.retain(|t| !t.is_finished());
                    conn_tasks.push(tokio::spawn(async move {
                        let mut buf = vec![0u8; buf_len];
                        loop {
                            if *c_shutdown.borrow() {
                                break;
                            }
                            tokio::select! {
                                read_res = stream.read(&mut buf) => {
                                    match read_res {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            c_stats.tcp_bytes.fetch_add(
                                                u64::try_from(n).unwrap_or(u64::MAX),
                                                Ordering::Relaxed,
                                            );
                                            c_handler.on_event(TcpChunkEvent::Data(&buf[..n]));
                                            drain_tcp_handler_pending(&mut c_handler, &mut c_shutdown).await;
                                        }
                                    }
                                }
                                () = wait_for_shutdown(&mut c_shutdown) => {
                                    break;
                                }
                            }
                        }
                        c_handler.on_event(TcpChunkEvent::Eof);
                        drain_tcp_handler_pending(&mut c_handler, &mut c_shutdown).await;
                    }));
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
        for t in conn_tasks {
            let _ = t.await;
        }
        Ok(())
    });

    Ok(TransportHandle {
        local_addr,
        backend: TransportBackend::Tokio,
        driver: DriverHandle::Tokio(task),
    })
}

/// Start a standard Tokio async TCP newline-framed ingress loop invoking `on_line` for each
/// complete non-empty line within `cfg.max_line_bytes` and updating `stats` until shutdown.
///
/// # Errors
/// Returns an `io::Error` if `cfg` fails validation or TCP listener binding fails.
pub fn serve_tcp_lines_tokio<F>(
    addr: SocketAddr,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_line: F,
) -> io::Result<TransportHandle>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    validate_config_io(cfg)?;
    let std_listener = bind_tcp_listener(addr, true, true)?;
    let local_addr = std_listener.local_addr()?;
    let listener = tokio::net::TcpListener::from_std(std_listener)?;
    let max_line_bytes = cfg.max_line_bytes;
    let buf_len = cfg.fixed_buffer_bytes;
    let handler = Arc::new(on_line);

    let task = tokio::spawn(async move {
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((mut stream, _peer)) = accepted else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    stats.tcp_connections.fetch_add(1, Ordering::Relaxed);
                    let c_stats = Arc::clone(&stats);
                    let c_handler = Arc::clone(&handler);
                    let mut c_shutdown = shutdown_rx.clone();
                    conn_tasks.retain(|t| !t.is_finished());
                    conn_tasks.push(tokio::spawn(async move {
                        let mut buf = vec![0u8; buf_len];
                        let mut acc = LineAccumulator::new(max_line_bytes);
                        let mut emit = |line: &[u8]| c_handler(line);
                        loop {
                            if *c_shutdown.borrow() {
                                break;
                            }
                            tokio::select! {
                                read_res = stream.read(&mut buf) => {
                                    match read_res {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => acc.push_chunk(&buf[..n], &c_stats, &mut emit),
                                    }
                                }
                                () = wait_for_shutdown(&mut c_shutdown) => {
                                    break;
                                }
                            }
                        }
                        acc.finish(&c_stats, &mut emit);
                    }));
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
        for t in conn_tasks {
            let _ = t.await;
        }
        Ok(())
    });

    Ok(TransportHandle {
        local_addr,
        backend: TransportBackend::Tokio,
        driver: DriverHandle::Tokio(task),
    })
}

/// Start a Linux `io_uring` UDP datagram ingress loop across `N` per-core `SO_REUSEPORT`
/// OS threads with `udp_inflight` concurrent pipelined receive tasks per ring backed by
/// kernel-registered fixed buffers (`IORING_REGISTER_BUFFERS`), automatically falling back
/// to owned ring buffers if `RLIMIT_MEMLOCK` rejects registration.
///
/// # Errors
/// Returns an `io::Error` if `cfg` fails validation, socket binding fails, or `io_uring` setup fails.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
#[allow(clippy::needless_pass_by_value)]
pub fn serve_udp_io_uring<F>(
    addr: SocketAddr,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_datagram: F,
) -> io::Result<TransportHandle>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    serve_udp_io_uring_shared(
        addr,
        true,
        cfg,
        &stats,
        &shutdown_rx,
        &Arc::new(on_datagram),
    )
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
struct WorkerStartSync {
    ready_tx: std::sync::mpsc::SyncSender<io::Result<()>>,
    gate_rx: watch::Receiver<Option<bool>>,
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
impl WorkerStartSync {
    fn fail(&self, err: &io::Error) {
        let _ = self
            .ready_tx
            .send(Err(io::Error::new(err.kind(), err.to_string())));
    }

    async fn ready_and_wait(mut self) -> bool {
        let _ = self.ready_tx.send(Ok(()));
        loop {
            if let Some(go) = *self.gate_rx.borrow() {
                return go;
            }
            if self.gate_rx.changed().await.is_err() {
                return false;
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn effective_ring_workers(cfg: &IoUringConfig, reuse_port: bool) -> usize {
    if reuse_port {
        cfg.resolved_ring_workers()
    } else {
        1
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn available_ring_cores(pin_ring_cores: bool) -> Arc<[core_affinity::CoreId]> {
    if !pin_ring_cores {
        return Arc::from([]);
    }
    Arc::from(core_affinity::get_core_ids().unwrap_or_default())
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn pin_ring_worker_core(pin_ring_cores: bool, worker_idx: usize, cores: &[core_affinity::CoreId]) {
    if !pin_ring_cores || cores.is_empty() {
        return;
    }
    if let Some(&core_id) = cores.get(worker_idx % cores.len()) {
        let _ = core_affinity::set_for_current(core_id);
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn serve_udp_io_uring_fnmut<F>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_datagram: F,
) -> io::Result<TransportHandle>
where
    F: FnMut(&[u8]) + Send + 'static,
{
    validate_config_io(cfg)?;
    if effective_ring_workers(cfg, reuse_port) == 1 {
        return serve_udp_io_uring_single_fnmut(
            addr,
            reuse_port,
            cfg,
            stats,
            shutdown_rx,
            on_datagram,
        );
    }
    let shared_cb = std::sync::Mutex::new(on_datagram);
    let dispatch = Arc::new(move |pkt: &[u8]| {
        let mut guard = shared_cb
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard(pkt);
    });
    serve_udp_io_uring_shared(addr, reuse_port, cfg, &stats, &shutdown_rx, &dispatch)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
struct UringFlushHook {
    tick_rx: Option<watch::Receiver<u64>>,
    periodic_flush: Option<std::rc::Rc<dyn Fn()>>,
    final_flush: Option<std::rc::Rc<dyn Fn()>>,
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn spawn_uring_tick_watch(
    interval: std::time::Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Option<watch::Receiver<u64>> {
    let (tick_tx, tick_rx) = watch::channel(0u64);
    let handle = tokio::runtime::Handle::try_current().ok()?;
    handle.spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut seq = 0u64;
        loop {
            tokio::select! {
                () = wait_for_shutdown(&mut shutdown_rx) => break,
                () = tick_tx.closed() => break,
                _ = tick.tick() => {
                    seq = seq.wrapping_add(1);
                    if tick_tx.send(seq).is_err() {
                        break;
                    }
                }
            }
        }
    });
    Some(tick_rx)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn serve_udp_io_uring_single_fnmut<F>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_datagram: F,
) -> io::Result<TransportHandle>
where
    F: FnMut(&[u8]) + Send + 'static,
{
    let std_sock = bind_udp_socket(addr, reuse_port, false)?;
    let local_addr = std_sock.local_addr()?;
    stats.ring_workers.fetch_max(1, Ordering::Relaxed);
    let cfg_owned = cfg.clone();
    let cores = available_ring_cores(cfg.pin_ring_cores);
    let metric_tick_rx = spawn_uring_tick_watch(URING_METRIC_FLUSH_INTERVAL, shutdown_rx.clone());
    let (gate_tx, gate_rx) = watch::channel(None::<bool>);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
    let start = WorkerStartSync { ready_tx, gate_rx };

    let thread = std::thread::Builder::new()
        .name("hallow-uring-udp-0".to_owned())
        .spawn(move || {
            pin_ring_worker_core(cfg_owned.pin_ring_cores, 0, &cores);
            let rt = match build_uring_runtime(&cfg_owned) {
                Ok(rt) => rt,
                Err(err) => {
                    start.fail(&err);
                    return Err(err);
                }
            };
            rt.block_on(async move {
                let cell = std::cell::RefCell::new(on_datagram);
                let cb = std::rc::Rc::new(move |pkt: &[u8]| (cell.borrow_mut())(pkt));
                let flush_hook = UringFlushHook {
                    tick_rx: metric_tick_rx,
                    periodic_flush: None,
                    final_flush: None,
                };
                drive_io_uring_udp_worker(
                    std_sock,
                    &cfg_owned,
                    stats,
                    shutdown_rx,
                    cb,
                    flush_hook,
                    start,
                )
                .await
            })
        })?;

    finalize_uring_workers(local_addr, vec![thread], &[ready_rx], &gate_tx, None)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn serve_udp_io_uring_per_worker<F, C>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: &Arc<IoUringMetrics>,
    flush_interval: std::time::Duration,
    shutdown_rx: &watch::Receiver<bool>,
    on_worker: F,
) -> io::Result<TransportHandle>
where
    F: Fn() -> C + Send + Sync + 'static,
    C: FnMut(UdpWorkerEvent<'_>) + Send + 'static,
{
    validate_config_io(cfg)?;
    let first_sock = bind_udp_socket(addr, reuse_port, false)?;
    let local_addr = first_sock.local_addr()?;
    let worker_count = effective_ring_workers(cfg, reuse_port);
    stats.ring_workers.fetch_max(
        u64::try_from(worker_count).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    let cores = available_ring_cores(cfg.pin_ring_cores);
    let factory = Arc::new(on_worker);
    let (tick_rx_proto, has_periodic_flush) = if flush_interval.is_zero() {
        (
            spawn_uring_tick_watch(URING_METRIC_FLUSH_INTERVAL, shutdown_rx.clone()),
            false,
        )
    } else {
        (
            spawn_uring_tick_watch(flush_interval, shutdown_rx.clone()),
            true,
        )
    };

    let (gate_tx, gate_rx) = watch::channel(None::<bool>);
    let mut sock0 = Some(first_sock);
    let mut threads = Vec::with_capacity(worker_count);
    let mut ready_rxs = Vec::with_capacity(worker_count);
    let mut spawn_err = None;

    for idx in 0..worker_count {
        let initial_sock = if idx == 0 { sock0.take() } else { None };
        let cfg_owned = cfg.clone();
        let w_stats = Arc::clone(stats);
        let w_shutdown = shutdown_rx.clone();
        let w_factory = Arc::clone(&factory);
        let w_cores = Arc::clone(&cores);
        let w_tick_rx = tick_rx_proto.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
        let start = WorkerStartSync {
            ready_tx,
            gate_rx: gate_rx.clone(),
        };

        let spawned = std::thread::Builder::new()
            .name(format!("hallow-uring-udp-{idx}"))
            .spawn(move || {
                pin_ring_worker_core(cfg_owned.pin_ring_cores, idx, &w_cores);
                let std_sock = if let Some(s) = initial_sock {
                    s
                } else {
                    match bind_udp_socket(local_addr, true, false) {
                        Ok(s) => s,
                        Err(err) => {
                            start.fail(&err);
                            return Err(err);
                        }
                    }
                };
                let rt = match build_uring_runtime(&cfg_owned) {
                    Ok(rt) => rt,
                    Err(err) => {
                        start.fail(&err);
                        return Err(err);
                    }
                };
                rt.block_on(async move {
                    let cell = std::rc::Rc::new(std::cell::RefCell::new(w_factory()));
                    let dgram_cell = std::rc::Rc::clone(&cell);
                    let cb = std::rc::Rc::new(move |pkt: &[u8]| {
                        (dgram_cell.borrow_mut())(UdpWorkerEvent::Datagram(pkt));
                    });
                    let flush_cell = std::rc::Rc::clone(&cell);
                    let on_flush: std::rc::Rc<dyn Fn()> = std::rc::Rc::new(move || {
                        (flush_cell.borrow_mut())(UdpWorkerEvent::Flush);
                    });
                    let flush_hook = UringFlushHook {
                        tick_rx: w_tick_rx,
                        periodic_flush: has_periodic_flush.then(|| std::rc::Rc::clone(&on_flush)),
                        final_flush: Some(on_flush),
                    };
                    drive_io_uring_udp_worker(
                        std_sock, &cfg_owned, w_stats, w_shutdown, cb, flush_hook, start,
                    )
                    .await
                })
            });

        match spawned {
            Ok(thread) => {
                threads.push(thread);
                ready_rxs.push(ready_rx);
            }
            Err(err) => {
                spawn_err = Some(err);
                break;
            }
        }
    }

    finalize_uring_workers(local_addr, threads, &ready_rxs, &gate_tx, spawn_err)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn serve_udp_io_uring_shared<F>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: &Arc<IoUringMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
    on_datagram: &Arc<F>,
) -> io::Result<TransportHandle>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    validate_config_io(cfg)?;
    let first_sock = bind_udp_socket(addr, reuse_port, false)?;
    let local_addr = first_sock.local_addr()?;
    let worker_count = effective_ring_workers(cfg, reuse_port);
    stats.ring_workers.fetch_max(
        u64::try_from(worker_count).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    let cores = available_ring_cores(cfg.pin_ring_cores);
    let metric_tick_rx = spawn_uring_tick_watch(URING_METRIC_FLUSH_INTERVAL, shutdown_rx.clone());
    let (gate_tx, gate_rx) = watch::channel(None::<bool>);
    let mut sock0 = Some(first_sock);
    let mut threads = Vec::with_capacity(worker_count);
    let mut ready_rxs = Vec::with_capacity(worker_count);
    let mut spawn_err = None;

    for idx in 0..worker_count {
        let initial_sock = if idx == 0 { sock0.take() } else { None };
        let cfg_owned = cfg.clone();
        let w_stats = Arc::clone(stats);
        let w_shutdown = shutdown_rx.clone();
        let w_handler = Arc::clone(on_datagram);
        let w_cores = Arc::clone(&cores);
        let w_tick_rx = metric_tick_rx.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
        let start = WorkerStartSync {
            ready_tx,
            gate_rx: gate_rx.clone(),
        };

        let spawned = std::thread::Builder::new()
            .name(format!("hallow-uring-udp-{idx}"))
            .spawn(move || {
                pin_ring_worker_core(cfg_owned.pin_ring_cores, idx, &w_cores);
                let std_sock = if let Some(s) = initial_sock {
                    s
                } else {
                    match bind_udp_socket(local_addr, true, false) {
                        Ok(s) => s,
                        Err(err) => {
                            start.fail(&err);
                            return Err(err);
                        }
                    }
                };
                let rt = match build_uring_runtime(&cfg_owned) {
                    Ok(rt) => rt,
                    Err(err) => {
                        start.fail(&err);
                        return Err(err);
                    }
                };
                rt.block_on(async move {
                    let cb = std::rc::Rc::new(move |pkt: &[u8]| w_handler(pkt));
                    let flush_hook = UringFlushHook {
                        tick_rx: w_tick_rx,
                        periodic_flush: None,
                        final_flush: None,
                    };
                    drive_io_uring_udp_worker(
                        std_sock, &cfg_owned, w_stats, w_shutdown, cb, flush_hook, start,
                    )
                    .await
                })
            });

        match spawned {
            Ok(thread) => {
                threads.push(thread);
                ready_rxs.push(ready_rx);
            }
            Err(err) => {
                spawn_err = Some(err);
                break;
            }
        }
    }

    finalize_uring_workers(local_addr, threads, &ready_rxs, &gate_tx, spawn_err)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn serve_tcp_stream_io_uring<F, H>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: &Arc<IoUringMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
    on_connection: F,
) -> io::Result<TransportHandle>
where
    F: Fn(SocketAddr) -> H + Send + Sync + 'static,
    H: TcpStreamHandler,
{
    validate_config_io(cfg)?;
    let first_listener = bind_tcp_listener(addr, reuse_port, false)?;
    let local_addr = first_listener.local_addr()?;
    let worker_count = effective_ring_workers(cfg, reuse_port);
    stats.ring_workers.fetch_max(
        u64::try_from(worker_count).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    let cores = available_ring_cores(cfg.pin_ring_cores);
    let factory = Arc::new(on_connection);
    let (gate_tx, gate_rx) = watch::channel(None::<bool>);
    let mut listener0 = Some(first_listener);
    let mut threads = Vec::with_capacity(worker_count);
    let mut ready_rxs = Vec::with_capacity(worker_count);
    let mut spawn_err = None;

    for idx in 0..worker_count {
        let initial_listener = if idx == 0 { listener0.take() } else { None };
        let cfg_owned = cfg.clone();
        let w_stats = Arc::clone(stats);
        let w_shutdown = shutdown_rx.clone();
        let w_factory = Arc::clone(&factory);
        let w_cores = Arc::clone(&cores);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
        let start = WorkerStartSync {
            ready_tx,
            gate_rx: gate_rx.clone(),
        };

        let spawned = std::thread::Builder::new()
            .name(format!("hallow-uring-tcp-{idx}"))
            .spawn(move || {
                pin_ring_worker_core(cfg_owned.pin_ring_cores, idx, &w_cores);
                let std_listener = if let Some(l) = initial_listener {
                    l
                } else {
                    match bind_tcp_listener(local_addr, true, false) {
                        Ok(l) => l,
                        Err(err) => {
                            start.fail(&err);
                            return Err(err);
                        }
                    }
                };
                let rt = match build_uring_runtime(&cfg_owned) {
                    Ok(rt) => rt,
                    Err(err) => {
                        start.fail(&err);
                        return Err(err);
                    }
                };
                rt.block_on(async move {
                    drive_io_uring_tcp_stream(
                        std_listener,
                        &cfg_owned,
                        w_stats,
                        w_shutdown,
                        w_factory,
                        start,
                    )
                    .await
                })
            });

        match spawned {
            Ok(thread) => {
                threads.push(thread);
                ready_rxs.push(ready_rx);
            }
            Err(err) => {
                spawn_err = Some(err);
                break;
            }
        }
    }

    finalize_uring_workers(local_addr, threads, &ready_rxs, &gate_tx, spawn_err)
}

/// Start a Linux `io_uring` TCP newline-framed ingress loop across `N` per-core `SO_REUSEPORT`
/// OS threads with per-connection kernel-registered fixed buffer reads.
///
/// # Errors
/// Returns an `io::Error` if `cfg` fails validation, socket binding fails, or `io_uring` setup fails.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
#[allow(clippy::needless_pass_by_value)]
pub fn serve_tcp_lines_io_uring<F>(
    addr: SocketAddr,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_line: F,
) -> io::Result<TransportHandle>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    validate_config_io(cfg)?;
    let first_listener = bind_tcp_listener(addr, true, false)?;
    let local_addr = first_listener.local_addr()?;
    let worker_count = cfg.resolved_ring_workers();
    stats.ring_workers.fetch_max(
        u64::try_from(worker_count).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    let cores = available_ring_cores(cfg.pin_ring_cores);
    let handler = Arc::new(on_line);
    let (gate_tx, gate_rx) = watch::channel(None::<bool>);
    let mut listener0 = Some(first_listener);
    let mut threads = Vec::with_capacity(worker_count);
    let mut ready_rxs = Vec::with_capacity(worker_count);
    let mut spawn_err = None;

    for idx in 0..worker_count {
        let initial_listener = if idx == 0 { listener0.take() } else { None };
        let cfg_owned = cfg.clone();
        let w_stats = Arc::clone(&stats);
        let w_shutdown = shutdown_rx.clone();
        let w_handler = Arc::clone(&handler);
        let w_cores = Arc::clone(&cores);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);
        let start = WorkerStartSync {
            ready_tx,
            gate_rx: gate_rx.clone(),
        };

        let spawned = std::thread::Builder::new()
            .name(format!("hallow-uring-tcp-{idx}"))
            .spawn(move || {
                pin_ring_worker_core(cfg_owned.pin_ring_cores, idx, &w_cores);
                let std_listener = if let Some(l) = initial_listener {
                    l
                } else {
                    match bind_tcp_listener(local_addr, true, false) {
                        Ok(l) => l,
                        Err(err) => {
                            start.fail(&err);
                            return Err(err);
                        }
                    }
                };
                let rt = match build_uring_runtime(&cfg_owned) {
                    Ok(rt) => rt,
                    Err(err) => {
                        start.fail(&err);
                        return Err(err);
                    }
                };
                rt.block_on(async move {
                    drive_io_uring_tcp(
                        std_listener,
                        &cfg_owned,
                        w_stats,
                        w_shutdown,
                        w_handler,
                        start,
                    )
                    .await
                })
            });

        match spawned {
            Ok(thread) => {
                threads.push(thread);
                ready_rxs.push(ready_rx);
            }
            Err(err) => {
                spawn_err = Some(err);
                break;
            }
        }
    }

    finalize_uring_workers(local_addr, threads, &ready_rxs, &gate_tx, spawn_err)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn build_uring_runtime(cfg: &IoUringConfig) -> io::Result<tokio_uring::Runtime> {
    let mut urb = tokio_uring::uring_builder();
    if cfg.sqpoll {
        urb.setup_sqpoll(1_000);
    }
    let mut builder = tokio_uring::builder();
    builder.entries(cfg.ring_entries);
    builder.uring_builder(&urb);
    tokio_uring::Runtime::new(&builder)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn finalize_uring_workers(
    local_addr: SocketAddr,
    threads: Vec<std::thread::JoinHandle<io::Result<()>>>,
    ready_rxs: &[std::sync::mpsc::Receiver<io::Result<()>>],
    gate_tx: &watch::Sender<Option<bool>>,
    spawn_err: Option<io::Error>,
) -> io::Result<TransportHandle> {
    let mut first_err = spawn_err;
    if first_err.is_none() {
        for ready_rx in ready_rxs {
            match ready_rx.recv() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    first_err = Some(err);
                    break;
                }
                Err(_) => {
                    first_err = Some(io::Error::other(
                        "io_uring worker thread exited before ready",
                    ));
                    break;
                }
            }
        }
    }

    if let Some(err) = first_err {
        let _ = gate_tx.send(Some(false));
        for thread in threads {
            let _ = thread.join();
        }
        return Err(err);
    }

    let _ = gate_tx.send(Some(true));
    Ok(TransportHandle {
        local_addr,
        backend: TransportBackend::IoUring,
        driver: DriverHandle::IoUring(threads),
    })
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_udp_worker<F>(
    std_sock: std::net::UdpSocket,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_datagram: std::rc::Rc<F>,
    flush_hook: UringFlushHook,
    start: WorkerStartSync,
) -> io::Result<()>
where
    F: Fn(&[u8]) + 'static,
{
    let socket = std::rc::Rc::new(tokio_uring::net::UdpSocket::from_std(std_sock));
    let reg_buf_count = cfg.fixed_buffer_count;
    let registry = tokio_uring::buf::fixed::FixedBufRegistry::new(
        std::iter::repeat_with(|| Vec::with_capacity(cfg.fixed_buffer_bytes)).take(reg_buf_count),
    );
    let registered = registry.register().is_ok();
    let ring_cap = usize::try_from(cfg.ring_entries)
        .unwrap_or(usize::MAX)
        .max(1);
    let max_inflight = cfg.udp_inflight.min(ring_cap);
    let inflight = if registered {
        max_inflight.min(reg_buf_count.max(1))
    } else {
        max_inflight
    };

    let mut task_bufs = Vec::with_capacity(inflight);
    for slot in 0..inflight {
        let fixed = if registered {
            registry.check_out(slot)
        } else {
            None
        };
        task_bufs.push(fixed);
    }

    stats.udp_inflight.fetch_max(
        u64::try_from(inflight).unwrap_or(u64::MAX),
        Ordering::Relaxed,
    );
    if !start.ready_and_wait().await || *shutdown_rx.borrow() {
        return Ok(());
    }

    let buf_bytes = cfg.fixed_buffer_bytes;
    let metric_batch = std::rc::Rc::new(std::cell::RefCell::new(UdpMetricBatch::default()));
    let mut tasks: Vec<JoinHandle<()>> = Vec::with_capacity(inflight + 1);
    for fixed_buf in task_bufs {
        tasks.push(tokio_uring::spawn(drive_io_uring_udp_slot(
            std::rc::Rc::clone(&socket),
            fixed_buf,
            buf_bytes,
            Arc::clone(&stats),
            shutdown_rx.clone(),
            std::rc::Rc::clone(&on_datagram),
            std::rc::Rc::clone(&metric_batch),
        )));
    }
    if let Some(mut tick_rx) = flush_hook.tick_rx {
        let mut f_shutdown = shutdown_rx.clone();
        let tick_stats = Arc::clone(&stats);
        let tick_batch = std::rc::Rc::clone(&metric_batch);
        let tick_flush = flush_hook.periodic_flush;
        tasks.push(tokio_uring::spawn(async move {
            loop {
                if *f_shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    biased;
                    () = wait_for_shutdown(&mut f_shutdown) => break,
                    res = tick_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        tick_batch.borrow_mut().flush(&tick_stats);
                        if let Some(on_flush) = &tick_flush {
                            on_flush();
                        }
                    }
                }
            }
        }));
    }
    for task in tasks {
        let _ = task.await;
    }
    metric_batch.borrow_mut().flush(&stats);
    if let Some(on_flush) = flush_hook.final_flush {
        on_flush();
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_udp_slot<F>(
    socket: std::rc::Rc<tokio_uring::net::UdpSocket>,
    fixed_buf: Option<tokio_uring::buf::fixed::FixedBuf>,
    buf_bytes: usize,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_datagram: std::rc::Rc<F>,
    metric_batch: std::rc::Rc<std::cell::RefCell<UdpMetricBatch>>,
) where
    F: Fn(&[u8]) + 'static,
{
    if let Some(mut fbuf) = fixed_buf {
        let mut fallback_to_owned = false;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
                (res, returned) = socket.read_fixed(fbuf) => {
                    fbuf = returned;
                    match res {
                        Ok(n) => {
                            if n > 0 {
                                {
                                    let mut batch = metric_batch.borrow_mut();
                                    batch.record_fixed(n);
                                    batch.maybe_flush(&stats);
                                }
                                on_datagram(&fbuf[..n]);
                            }
                        }
                        Err(err) if matches!(
                            err.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                        ) => {
                            fallback_to_owned = true;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            }
        }
        metric_batch.borrow_mut().flush(&stats);
        if !fallback_to_owned {
            return;
        }
    }

    let mut owned_buf = Vec::with_capacity(buf_bytes);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            (res, returned) = socket.recv_from(owned_buf) => {
                owned_buf = returned;
                match res {
                    Ok((n, _peer)) => {
                        if n > 0 {
                            {
                                let mut batch = metric_batch.borrow_mut();
                                batch.record(n);
                                batch.maybe_flush(&stats);
                            }
                            on_datagram(&owned_buf[..n]);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        }
    }
    metric_batch.borrow_mut().flush(&stats);
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
#[derive(Clone, Copy)]
struct TcpConnLimits {
    buf_bytes: usize,
    max_line_bytes: usize,
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_tcp_stream<F, H>(
    std_listener: std::net::TcpListener,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    factory: Arc<F>,
    start: WorkerStartSync,
) -> io::Result<()>
where
    F: Fn(SocketAddr) -> H + Send + Sync + 'static,
    H: TcpStreamHandler,
{
    let listener = tokio_uring::net::TcpListener::from_std(std_listener);
    let registry = tokio_uring::buf::fixed::FixedBufRegistry::new(
        std::iter::repeat_with(|| Vec::with_capacity(cfg.fixed_buffer_bytes))
            .take(cfg.fixed_buffer_count),
    );
    let registered = registry.register().is_ok();
    if !start.ready_and_wait().await || *shutdown_rx.borrow() {
        return Ok(());
    }

    let buf_bytes = cfg.fixed_buffer_bytes;
    let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::WouldBlock
                    ) => continue,
                    Err(_) => break,
                };
                let _ = stream.set_nodelay(true);
                stats.tcp_connections.fetch_add(1, Ordering::Relaxed);
                let fixed_buf = if registered {
                    (0..cfg.fixed_buffer_count).find_map(|idx| registry.check_out(idx))
                } else {
                    None
                };
                let conn_handler = factory(peer);
                conn_tasks.retain(|t| !t.is_finished());
                conn_tasks.push(tokio_uring::spawn(drive_io_uring_tcp_stream_conn(
                    stream,
                    fixed_buf,
                    buf_bytes,
                    Arc::clone(&stats),
                    conn_handler,
                    shutdown_rx.clone(),
                )));
            }
        }
    }
    for task in conn_tasks {
        let _ = task.await;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_tcp_stream_conn<H>(
    stream: tokio_uring::net::TcpStream,
    fixed_buf: Option<tokio_uring::buf::fixed::FixedBuf>,
    buf_bytes: usize,
    stats: Arc<IoUringMetrics>,
    mut conn_handler: H,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    H: TcpStreamHandler,
{
    if let Some(mut fbuf) = fixed_buf {
        let mut fallback_to_owned = false;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
                (res, returned) = stream.read_fixed(fbuf) => {
                    fbuf = returned;
                    match res {
                        Ok(n) if n > 0 => {
                            stats.fixed_buf_reuses.fetch_add(1, Ordering::Relaxed);
                            stats.tcp_bytes.fetch_add(
                                u64::try_from(n).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                            conn_handler.on_event(TcpChunkEvent::Data(&fbuf[..n]));
                            drain_tcp_handler_pending(&mut conn_handler, &mut shutdown_rx).await;
                        }
                        Err(err) if matches!(
                            err.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                        ) => {
                            fallback_to_owned = true;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Ok(_) | Err(_) => break,
                    }
                }
            }
        }
        if !fallback_to_owned {
            conn_handler.on_event(TcpChunkEvent::Eof);
            drain_tcp_handler_pending(&mut conn_handler, &mut shutdown_rx).await;
            return;
        }
    }

    let mut buf = Vec::with_capacity(buf_bytes);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            (res, returned) = stream.read(buf) => {
                buf = returned;
                match res {
                    Ok(n) if n > 0 => {
                        stats.tcp_bytes.fetch_add(
                            u64::try_from(n).unwrap_or(u64::MAX),
                            Ordering::Relaxed,
                        );
                        conn_handler.on_event(TcpChunkEvent::Data(&buf[..n]));
                        drain_tcp_handler_pending(&mut conn_handler, &mut shutdown_rx).await;
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Ok(_) | Err(_) => break,
                }
            }
        }
    }
    conn_handler.on_event(TcpChunkEvent::Eof);
    drain_tcp_handler_pending(&mut conn_handler, &mut shutdown_rx).await;
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_tcp<F>(
    std_listener: std::net::TcpListener,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: Arc<F>,
    start: WorkerStartSync,
) -> io::Result<()>
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    let listener = tokio_uring::net::TcpListener::from_std(std_listener);
    let registry = tokio_uring::buf::fixed::FixedBufRegistry::new(
        std::iter::repeat_with(|| Vec::with_capacity(cfg.fixed_buffer_bytes))
            .take(cfg.fixed_buffer_count),
    );
    let registered = registry.register().is_ok();
    if !start.ready_and_wait().await || *shutdown_rx.borrow() {
        return Ok(());
    }

    let limits = TcpConnLimits {
        buf_bytes: cfg.fixed_buffer_bytes,
        max_line_bytes: cfg.max_line_bytes,
    };
    let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) if matches!(
                        err.kind(),
                        io::ErrorKind::Interrupted
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                            | io::ErrorKind::WouldBlock
                    ) => continue,
                    Err(_) => break,
                };
                let _ = stream.set_nodelay(true);
                stats.tcp_connections.fetch_add(1, Ordering::Relaxed);
                let fixed_buf = if registered {
                    (0..cfg.fixed_buffer_count).find_map(|idx| registry.check_out(idx))
                } else {
                    None
                };
                conn_tasks.retain(|t| !t.is_finished());
                conn_tasks.push(tokio_uring::spawn(drive_io_uring_tcp_conn(
                    stream,
                    fixed_buf,
                    limits,
                    Arc::clone(&stats),
                    Arc::clone(&handler),
                    shutdown_rx.clone(),
                )));
            }
        }
    }
    for task in conn_tasks {
        let _ = task.await;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_tcp_conn<F>(
    stream: tokio_uring::net::TcpStream,
    fixed_buf: Option<tokio_uring::buf::fixed::FixedBuf>,
    limits: TcpConnLimits,
    stats: Arc<IoUringMetrics>,
    handler: Arc<F>,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    let mut acc = LineAccumulator::new(limits.max_line_bytes);
    let mut emit = |line: &[u8]| handler(line);

    if let Some(mut fbuf) = fixed_buf {
        let mut fallback_to_owned = false;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
                (res, returned) = stream.read_fixed(fbuf) => {
                    fbuf = returned;
                    match res {
                        Ok(n) if n > 0 => {
                            stats.fixed_buf_reuses.fetch_add(1, Ordering::Relaxed);
                            acc.push_chunk(&fbuf[..n], &stats, &mut emit);
                        }
                        Err(err) if matches!(
                            err.kind(),
                            io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
                        ) => {
                            fallback_to_owned = true;
                            break;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                        Ok(_) | Err(_) => break,
                    }
                }
            }
        }
        if !fallback_to_owned {
            acc.finish(&stats, &mut emit);
            return;
        }
    }

    let mut buf = Vec::with_capacity(limits.buf_bytes);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
            (res, returned) = stream.read(buf) => {
                buf = returned;
                match res {
                    Ok(n) if n > 0 => acc.push_chunk(&buf[..n], &stats, &mut emit),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Ok(_) | Err(_) => break,
                }
            }
        }
    }
    acc.finish(&stats, &mut emit);
}

fn validate_config_io(cfg: &IoUringConfig) -> io::Result<()> {
    cfg.validate()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))
}

fn bind_udp_socket(
    addr: SocketAddr,
    reuse_port: bool,
    nonblocking: bool,
) -> io::Result<std::net::UdpSocket> {
    if let Some(open) = handover::port(addr, Type::DGRAM) {
        open.set_nonblocking(nonblocking)?;
        return Ok(open.into());
    }
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    for buf_bytes in UDP_RECV_BUF_LADDER {
        if sock.set_recv_buffer_size(buf_bytes).is_ok() {
            break;
        }
    }
    sock.set_nonblocking(nonblocking)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

fn bind_tcp_listener(
    addr: SocketAddr,
    reuse_port: bool,
    nonblocking: bool,
) -> io::Result<std::net::TcpListener> {
    if let Some(open) = handover::port(addr, Type::STREAM) {
        open.set_nonblocking(nonblocking)?;
        return Ok(open.into());
    }
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    let _ = sock.set_tcp_nodelay(true);
    crate::sources::limit_network_buffers(&sock);
    sock.set_nonblocking(nonblocking)?;
    sock.bind(&addr.into())?;
    sock.listen(TCP_LISTEN_BACKLOG)?;
    Ok(sock.into())
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        if shutdown_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Bounded streaming newline framer shared identically between Tokio and `io_uring` TCP loops.
#[derive(Debug)]
struct LineAccumulator {
    buf: Vec<u8>,
    max_line_bytes: usize,
    discarding_oversize: bool,
}

impl LineAccumulator {
    fn new(max_line_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_line_bytes.min(8_192)),
            max_line_bytes,
            discarding_oversize: false,
        }
    }

    fn emit_checked(&self, raw_line: &[u8], stats: &IoUringStats, on_line: &mut impl FnMut(&[u8])) {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.len() > self.max_line_bytes {
            stats.dropped_oversize.fetch_add(1, Ordering::Relaxed);
        } else if !line.is_empty() {
            stats.tcp_lines.fetch_add(1, Ordering::Relaxed);
            stats.tcp_bytes.fetch_add(
                u64::try_from(line.len()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
            on_line(line);
        }
    }

    fn push_chunk(
        &mut self,
        mut chunk: &[u8],
        stats: &IoUringStats,
        on_line: &mut impl FnMut(&[u8]),
    ) {
        while !chunk.is_empty() {
            if self.discarding_oversize {
                if let Some(nl) = memchr::memchr(b'\n', chunk) {
                    self.discarding_oversize = false;
                    chunk = &chunk[nl + 1..];
                    continue;
                }
                return;
            }

            if let Some(nl) = memchr::memchr(b'\n', chunk) {
                let piece = &chunk[..nl];
                chunk = &chunk[nl + 1..];
                if self.buf.is_empty() {
                    self.emit_checked(piece, stats, on_line);
                } else if self.buf.len().saturating_add(piece.len())
                    > self.max_line_bytes.saturating_add(1)
                {
                    self.buf.clear();
                    stats.dropped_oversize.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.buf.extend_from_slice(piece);
                    let line = self.buf.strip_suffix(b"\r").unwrap_or(&self.buf);
                    if line.len() > self.max_line_bytes {
                        stats.dropped_oversize.fetch_add(1, Ordering::Relaxed);
                    } else if !line.is_empty() {
                        stats.tcp_lines.fetch_add(1, Ordering::Relaxed);
                        stats.tcp_bytes.fetch_add(
                            u64::try_from(line.len()).unwrap_or(u64::MAX),
                            Ordering::Relaxed,
                        );
                        on_line(line);
                    }
                    self.buf.clear();
                }
            } else {
                if self.buf.len().saturating_add(chunk.len())
                    > self.max_line_bytes.saturating_add(1)
                {
                    self.buf.clear();
                    self.discarding_oversize = true;
                    stats.dropped_oversize.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                self.buf.extend_from_slice(chunk);
                return;
            }
        }
    }

    fn finish(&mut self, stats: &IoUringStats, on_line: &mut impl FnMut(&[u8])) {
        if !self.discarding_oversize && !self.buf.is_empty() {
            self.emit_checked(&self.buf, stats, on_line);
        }
        self.buf.clear();
        self.discarding_oversize = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn config_defaults_validation_backend_names_and_prometheus_rendering() {
        let cfg = IoUringConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.ring_entries, 256);
        assert_eq!(cfg.fixed_buffer_count, 64);
        assert_eq!(cfg.fixed_buffer_bytes, 65_536);
        assert!(!cfg.sqpoll);
        assert_eq!(cfg.max_line_bytes, 65_536);
        assert_eq!(cfg.ring_workers, 0);
        assert_eq!(cfg.udp_inflight, 32);
        assert!(cfg.pin_ring_cores);
        assert!(cfg.validate().is_ok());

        // TOML deserialization with legacy partial fields uses safe defaults for new fields.
        let parsed: IoUringConfig =
            toml::from_str("enabled = true\nring_entries = 512\nsqpoll = true\n").unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.ring_entries, 512);
        assert!(parsed.sqpoll);
        assert_eq!(parsed.ring_workers, 0);
        assert_eq!(parsed.udp_inflight, 32);
        assert!(parsed.pin_ring_cores);
        assert!(parsed.validate().is_ok());

        // Validation error branches
        for bad in [
            IoUringConfig {
                ring_entries: 0,
                ..Default::default()
            },
            IoUringConfig {
                ring_entries: 8,
                ..Default::default()
            },
            IoUringConfig {
                ring_entries: 100,
                ..Default::default()
            },
            IoUringConfig {
                ring_entries: 65_536,
                ..Default::default()
            },
            IoUringConfig {
                fixed_buffer_count: 0,
                ..Default::default()
            },
            IoUringConfig {
                fixed_buffer_count: 2_049,
                ..Default::default()
            },
            IoUringConfig {
                fixed_buffer_bytes: 256,
                ..Default::default()
            },
            IoUringConfig {
                fixed_buffer_bytes: 2 * 1024 * 1024,
                ..Default::default()
            },
            IoUringConfig {
                max_line_bytes: 32,
                ..Default::default()
            },
            IoUringConfig {
                max_line_bytes: 32 * 1024 * 1024,
                ..Default::default()
            },
        ] {
            assert!(
                bad.validate().is_err(),
                "expected validation failure for {bad:?}"
            );
        }

        // Backend identifiers & feature reporting
        assert_eq!(TransportBackend::Tokio.as_str(), "tokio");
        assert_eq!(TransportBackend::IoUring.as_str(), "io_uring");
        assert_eq!(format!("{}", TransportBackend::Tokio), "tokio");
        assert_eq!(format!("{}", TransportBackend::IoUring), "io_uring");
        assert_eq!(
            is_io_uring_enabled(),
            cfg!(all(target_os = "linux", feature = "io-uring"))
        );
        if is_io_uring_enabled() {
            assert_eq!(transport_backend_name(), "io_uring");
            assert_eq!(parsed.effective_backend(), TransportBackend::IoUring);
            assert_eq!(cfg.effective_backend(), TransportBackend::Tokio);
        } else {
            assert_eq!(transport_backend_name(), "tokio");
            assert_eq!(parsed.effective_backend(), TransportBackend::Tokio);
            assert_eq!(cfg.effective_backend(), TransportBackend::Tokio);
        }
    }

    #[test]
    fn prometheus_rendering_includes_backend_gauges_and_counters() {
        let stats = IoUringMetrics::default();
        stats.ring_workers.store(8, Ordering::Relaxed);
        stats.udp_inflight.store(32, Ordering::Relaxed);
        stats.udp_datagrams.store(11, Ordering::Relaxed);
        stats.udp_bytes.store(220, Ordering::Relaxed);
        stats.tcp_connections.store(3, Ordering::Relaxed);
        stats.tcp_lines.store(17, Ordering::Relaxed);
        stats.tcp_bytes.store(890, Ordering::Relaxed);
        stats.fixed_buf_reuses.store(28, Ordering::Relaxed);
        stats.dropped_oversize.store(2, Ordering::Relaxed);

        let mut prom = String::new();
        stats.render_prometheus(TransportBackend::Tokio, &mut prom);
        assert!(prom.contains("hallow_transport_backend{backend=\"tokio\"} 1"));
        assert!(prom.contains("hallow_transport_ring_workers 8"));
        assert!(prom.contains("hallow_transport_udp_inflight 32"));
        assert!(prom.contains("hallow_transport_udp_datagrams_total 11"));
        assert!(prom.contains("hallow_transport_udp_bytes_total 220"));
        assert!(prom.contains("hallow_transport_tcp_connections_total 3"));
        assert!(prom.contains("hallow_transport_tcp_lines_total 17"));
        assert!(prom.contains("hallow_transport_tcp_bytes_total 890"));
        assert!(prom.contains("hallow_transport_fixed_buf_reuses_total 28"));
        assert!(prom.contains("hallow_transport_dropped_oversize_total 2"));

        let mut prom_uring = String::new();
        stats.render_prometheus(TransportBackend::IoUring, &mut prom_uring);
        assert!(prom_uring.contains("hallow_transport_backend{backend=\"io_uring\"} 1"));
    }

    #[test]
    fn multi_ring_config_resolution_toml_and_validation_bounds() {
        let default_cfg = IoUringConfig::default();
        assert!((1..=MAX_RING_WORKERS).contains(&default_cfg.resolved_ring_workers()));

        // Explicit ring_workers resolution and clamping
        for (configured, expected) in [(1, 1), (8, 8), (64, 64), (128, 64)] {
            let cfg = IoUringConfig {
                ring_workers: configured,
                ..Default::default()
            };
            assert_eq!(cfg.resolved_ring_workers(), expected);
        }

        // Explicit TOML deserialization + deny_unknown_fields preservation
        let parsed: IoUringConfig = toml::from_str(
            "enabled = true\nring_workers = 8\nudp_inflight = 64\npin_ring_cores = false\n",
        )
        .unwrap();
        assert_eq!(parsed.ring_workers, 8);
        assert_eq!(parsed.resolved_ring_workers(), 8);
        assert_eq!(parsed.udp_inflight, 64);
        assert!(!parsed.pin_ring_cores);
        assert!(parsed.validate().is_ok());
        assert!(toml::from_str::<IoUringConfig>("unknown_key = true\n").is_err());

        // Valid lower/upper bounds pass
        for good in [
            IoUringConfig {
                ring_workers: 0,
                udp_inflight: 1,
                ..Default::default()
            },
            IoUringConfig {
                ring_workers: 64,
                fixed_buffer_count: 2_048,
                udp_inflight: 512,
                pin_ring_cores: false,
                ..Default::default()
            },
        ] {
            assert!(
                good.validate().is_ok(),
                "expected validation success for {good:?}"
            );
        }

        // Out-of-range ring_workers and udp_inflight fail validation
        for bad in [
            IoUringConfig {
                ring_workers: 65,
                ..Default::default()
            },
            IoUringConfig {
                udp_inflight: 0,
                ..Default::default()
            },
            IoUringConfig {
                udp_inflight: 513,
                ..Default::default()
            },
        ] {
            assert!(
                bad.validate().is_err(),
                "expected validation failure for {bad:?}"
            );
        }
    }

    #[test]
    fn line_accumulator_handles_multiline_partial_crlf_oversize_and_eof() {
        let stats = IoUringStats::default();
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut acc = LineAccumulator::new(10);
        let mut push = |bytes: &[u8]| {
            acc.push_chunk(bytes, &stats, &mut |line| out.push(line.to_vec()));
        };

        // Multi-line chunk with LF, CRLF, empty lines, and single-chunk oversize
        push(b"one\ntwo\r\n\n\r\n01234567890\nthree\n");
        // Partial line across chunks matching exact max_line_bytes with split CRLF
        push(b"01234");
        push(b"56789\r");
        push(b"\n");
        // Partial line whose combined_len == max + 1 without trailing '\r' (oversize on newline)
        push(b"abcdef");
        push(b"ghijk\n");
        // Partial line exceeding max + 1 on newline completion
        push(b"abc");
        push(b"defghijklmno\n");
        // Streaming oversize across multiple chunks with no newline until later, followed by valid line
        push(b"123456789012");
        push(b"still-too-long");
        push(b"end\nrecovered\n");
        // Trailing partial line flushed cleanly on EOF
        push(b"tail\r");
        acc.finish(&stats, &mut |line| out.push(line.to_vec()));

        assert_eq!(
            out,
            vec![
                b"one".to_vec(),
                b"two".to_vec(),
                b"three".to_vec(),
                b"0123456789".to_vec(),
                b"recovered".to_vec(),
                b"tail".to_vec(),
            ]
        );
        assert_eq!(stats.tcp_lines.load(Ordering::Relaxed), 6);
        assert_eq!(stats.dropped_oversize.load(Ordering::Relaxed), 4);

        // EOF while discarding oversize drops cleanly without double-counting
        let mut eof_out = Vec::new();
        acc.push_chunk(b"12345678901234", &stats, &mut |l| eof_out.push(l.to_vec()));
        acc.finish(&stats, &mut |l| eof_out.push(l.to_vec()));
        assert!(eof_out.is_empty());
        assert_eq!(stats.dropped_oversize.load(Ordering::Relaxed), 5);

        // EOF with max + 1 bytes (no '\r') drops as oversize in finish()
        acc.push_chunk(b"12345678901", &stats, &mut |l| eof_out.push(l.to_vec()));
        acc.finish(&stats, &mut |l| eof_out.push(l.to_vec()));
        assert!(eof_out.is_empty());
        assert_eq!(stats.dropped_oversize.load(Ordering::Relaxed), 6);
    }

    #[tokio::test]
    async fn serve_udp_tokio_and_unified_dispatch_receive_datagrams_and_shutdown() {
        let cfg = IoUringConfig {
            enabled: false,
            fixed_buffer_bytes: 2_048,
            ..Default::default()
        };
        let stats = Arc::new(IoUringStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let recv_cb = Arc::clone(&received);

        let handle = serve_udp(
            "127.0.0.1:0".parse().unwrap(),
            &cfg,
            Arc::clone(&stats),
            shutdown_rx,
            move |pkt| {
                recv_cb.lock().unwrap().push(pkt.to_vec());
            },
        )
        .unwrap();
        assert_eq!(handle.backend(), TransportBackend::Tokio);
        assert!(format!("{handle:?}").contains("TransportHandle"));
        let addr = handle.local_addr();

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payloads: [&[u8]; 3] = [
            b"<165>1 2026-12-24T00:00:00Z host app - - - hello",
            b"{\"service\":\"edge\",\"status\":200}",
            b"metric.counter:1|c",
        ];
        // Send an empty datagram too (ignored without incrementing counters).
        let _ = client.send_to(b"", addr).await;
        for p in payloads {
            client.send_to(p, addr).await.unwrap();
        }

        // Send a false update first to exercise non-shutdown watch wakeup.
        let _ = shutdown_tx.send(false);

        for _ in 0..100 {
            if stats.udp_datagrams.load(Ordering::Relaxed) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let _ = shutdown_tx.send(true);
        handle.join().await.unwrap();

        let got = received.lock().unwrap().clone();
        assert_eq!(got.len(), 3);
        for (actual, expected) in got.iter().zip(payloads.iter()) {
            assert_eq!(actual.as_slice(), *expected);
        }
        let expected_bytes: u64 = payloads.iter().map(|p| p.len() as u64).sum();
        assert_eq!(stats.udp_datagrams.load(Ordering::Relaxed), 3);
        assert_eq!(stats.udp_bytes.load(Ordering::Relaxed), expected_bytes);

        // Pre-signaled shutdown exits immediately without blocking; invalid config errors cleanly.
        let (_tx2, rx2) = watch::channel(true);
        let h2 = serve_udp_tokio(
            "127.0.0.1:0".parse().unwrap(),
            &cfg,
            Arc::new(IoUringStats::default()),
            rx2,
            |_| {},
        )
        .unwrap();
        h2.join().await.unwrap();

        let bad_cfg = IoUringConfig {
            ring_entries: 3,
            ..Default::default()
        };
        let (_tx3, rx3) = watch::channel(false);
        assert!(
            serve_udp(
                "127.0.0.1:0".parse().unwrap(),
                &bad_cfg,
                Arc::new(IoUringStats::default()),
                rx3,
                |_| {}
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn serve_tcp_lines_tokio_handles_multiline_partial_oversize_and_shutdown() {
        let cfg = IoUringConfig {
            enabled: false,
            fixed_buffer_bytes: 1_024,
            max_line_bytes: 64,
            ..Default::default()
        };
        let stats = Arc::new(IoUringStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let lines = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let lines_cb = Arc::clone(&lines);

        let handle = serve_tcp_lines(
            "127.0.0.1:0".parse().unwrap(),
            &cfg,
            Arc::clone(&stats),
            shutdown_rx,
            move |line| {
                lines_cb.lock().unwrap().push(line.to_vec());
            },
        )
        .unwrap();
        assert_eq!(handle.backend(), TransportBackend::Tokio);
        let addr = handle.local_addr();

        // Connection 1: multi-line, CRLF, blank line, partial split read, oversize drop + recovery, EOF tail
        {
            let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
            s1.write_all(b"alpha\nbeta\r\n\ngam").await.unwrap();
            s1.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;

            let mut second_chunk = Vec::new();
            second_chunk.extend_from_slice(b"ma\n");
            second_chunk.extend_from_slice(&[b'X'; 128]);
            second_chunk.push(b'\n');
            second_chunk.extend_from_slice(b"delta\nepsilon");
            s1.write_all(&second_chunk).await.unwrap();
            s1.shutdown().await.unwrap();
        }

        // Connection 2: held open until shutdown triggers active-connection shutdown wakeup
        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"zeta\n").await.unwrap();
        s2.flush().await.unwrap();

        for _ in 0..100 {
            if stats.tcp_lines.load(Ordering::Relaxed) >= 6 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let _ = shutdown_tx.send(true);
        handle.join().await.unwrap();
        drop(s2);

        let mut got = lines.lock().unwrap().clone();
        got.sort();
        let mut expected = vec![
            b"alpha".to_vec(),
            b"beta".to_vec(),
            b"gamma".to_vec(),
            b"delta".to_vec(),
            b"epsilon".to_vec(),
            b"zeta".to_vec(),
        ];
        expected.sort();
        assert_eq!(got, expected);
        assert_eq!(stats.tcp_connections.load(Ordering::Relaxed), 2);
        assert_eq!(stats.tcp_lines.load(Ordering::Relaxed), 6);
        assert_eq!(stats.dropped_oversize.load(Ordering::Relaxed), 1);
        let expected_bytes: u64 = expected.iter().map(|l| l.len() as u64).sum();
        assert_eq!(stats.tcp_bytes.load(Ordering::Relaxed), expected_bytes);

        // Dropped shutdown sender also cleanly shuts down the TCP accept loop.
        let (tx_drop, rx_drop) = watch::channel(false);
        let h_drop = serve_tcp_lines_tokio(
            "127.0.0.1:0".parse().unwrap(),
            &cfg,
            Arc::new(IoUringStats::default()),
            rx_drop,
            |_| {},
        )
        .unwrap();
        drop(tx_drop);
        h_drop.join().await.unwrap();

        // Pre-signaled shutdown exits immediately.
        let (_tx_pre, rx_pre) = watch::channel(true);
        let h_pre = serve_tcp_lines_tokio(
            "127.0.0.1:0".parse().unwrap(),
            &cfg,
            Arc::new(IoUringMetrics::default()),
            rx_pre,
            |_| {},
        )
        .unwrap();
        h_pre.join().await.unwrap();
    }

    #[tokio::test]
    async fn spawn_udp_datagram_ingress_supports_fnmut_and_shutdown() {
        let cfg = IoUringConfig {
            enabled: false,
            fixed_buffer_bytes: 1_024,
            ..Default::default()
        };
        let metrics = Arc::new(IoUringMetrics::default());

        let (udp_tx, udp_rx) = watch::channel(false);
        let udp_out = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let udp_out_cb = Arc::clone(&udp_out);
        let mut seq = 0u8;
        let udp_h = spawn_udp_datagram_ingress(
            "127.0.0.1:0".parse().unwrap(),
            false,
            &cfg,
            Arc::clone(&metrics),
            udp_rx,
            move |pkt| {
                seq = seq.wrapping_add(1);
                let mut tagged = vec![seq];
                tagged.extend_from_slice(pkt);
                udp_out_cb.lock().unwrap().push(tagged);
            },
        )
        .unwrap();
        let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        cli.send_to(b"raw-a", udp_h.local_addr()).await.unwrap();
        cli.send_to(b"raw-b", udp_h.local_addr()).await.unwrap();
        for _ in 0..100 {
            if metrics.udp_datagrams.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = udp_tx.send(true);
        udp_h.join().await.unwrap();
        assert_eq!(
            *udp_out.lock().unwrap(),
            vec![b"\x01raw-a".to_vec(), b"\x02raw-b".to_vec()]
        );
    }

    #[tokio::test]
    async fn spawn_tcp_stream_ingress_preserves_raw_chunks_and_eof() {
        let cfg = IoUringConfig {
            enabled: false,
            fixed_buffer_bytes: 1_024,
            ..Default::default()
        };
        let metrics = Arc::new(IoUringMetrics::default());

        // Raw-chunk TCP stream ingress (preserves binary/octet-counted boundaries + EOF)
        let (tcp_tx, tcp_rx) = watch::channel(false);
        let streams = Arc::new(Mutex::new(Vec::<(SocketAddr, Vec<u8>, bool)>::new()));
        let streams_cb = Arc::clone(&streams);
        let tcp_h = spawn_tcp_stream_ingress(
            "127.0.0.1:0".parse().unwrap(),
            false,
            &cfg,
            Arc::clone(&metrics),
            tcp_rx,
            move |peer| {
                let mut acc = Vec::new();
                let out = Arc::clone(&streams_cb);
                move |ev: TcpChunkEvent<'_>| match ev {
                    TcpChunkEvent::Data(bytes) => acc.extend_from_slice(bytes),
                    TcpChunkEvent::Eof => {
                        out.lock()
                            .unwrap()
                            .push((peer, std::mem::take(&mut acc), true));
                    }
                }
            },
        )
        .unwrap();

        {
            let mut s1 = tokio::net::TcpStream::connect(tcp_h.local_addr())
                .await
                .unwrap();
            s1.write_all(b"11 hello").await.unwrap();
            s1.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            s1.write_all(b" world").await.unwrap();
            s1.shutdown().await.unwrap();
        }
        // Keep second connection open across shutdown to test active-conn shutdown + Eof
        let mut s2 = tokio::net::TcpStream::connect(tcp_h.local_addr())
            .await
            .unwrap();
        s2.write_all(b"stay-open").await.unwrap();
        s2.flush().await.unwrap();

        for _ in 0..100 {
            if metrics.tcp_bytes.load(Ordering::Relaxed) >= 23 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = tcp_tx.send(true);
        tcp_h.join().await.unwrap();
        drop(s2);

        let recorded = streams.lock().unwrap().clone();
        assert_eq!(recorded.len(), 2);
        assert!(recorded.iter().all(|(_, _, eof)| *eof));
        let mut payloads: Vec<Vec<u8>> = recorded.into_iter().map(|(_, b, _)| b).collect();
        payloads.sort();
        assert_eq!(
            payloads,
            vec![b"11 hello world".to_vec(), b"stay-open".to_vec()]
        );
        assert_eq!(metrics.tcp_connections.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.tcp_bytes.load(Ordering::Relaxed), 23);

        // Pre-signaled shutdown exits cleanly; invalid config returns error
        let (_pre_tx, pre_rx) = watch::channel(true);
        let pre_h = spawn_tcp_stream_ingress(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &cfg,
            Arc::new(IoUringMetrics::default()),
            pre_rx,
            |_| |_| {},
        )
        .unwrap();
        pre_h.join().await.unwrap();

        let bad_cfg = IoUringConfig {
            fixed_buffer_count: 0,
            ..Default::default()
        };
        let (_bad_tx, bad_rx) = watch::channel(false);
        assert!(
            spawn_tcp_stream_ingress(
                "127.0.0.1:0".parse().unwrap(),
                true,
                &bad_cfg,
                Arc::new(IoUringMetrics::default()),
                bad_rx,
                |_| |_| {},
            )
            .is_err()
        );
    }

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[tokio::test]
    async fn differential_tcp_stream_io_uring_matches_tokio_byte_for_byte() {
        let base_cfg = IoUringConfig {
            enabled: true,
            ring_entries: 64,
            fixed_buffer_count: 8,
            fixed_buffer_bytes: 4_096,
            sqpoll: false,
            max_line_bytes: 64,
            ring_workers: 2,
            udp_inflight: 8,
            pin_ring_cores: true,
        };

        let run_stream = |use_uring: bool| {
            let cfg_c = IoUringConfig {
                enabled: use_uring,
                ..base_cfg.clone()
            };
            async move {
                let metrics = Arc::new(IoUringMetrics::default());
                let (tx, rx) = watch::channel(false);
                let out = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
                let out_cb = Arc::clone(&out);

                let handle = spawn_tcp_stream_ingress(
                    "127.0.0.1:0".parse().unwrap(),
                    true,
                    &cfg_c,
                    Arc::clone(&metrics),
                    rx,
                    move |_peer| {
                        let mut acc = Vec::new();
                        let dst = Arc::clone(&out_cb);
                        move |ev: TcpChunkEvent<'_>| match ev {
                            TcpChunkEvent::Data(b) => acc.extend_from_slice(b),
                            TcpChunkEvent::Eof => {
                                dst.lock().unwrap().push(std::mem::take(&mut acc))
                            }
                        }
                    },
                )?;
                assert_eq!(
                    handle.backend(),
                    if use_uring {
                        TransportBackend::IoUring
                    } else {
                        TransportBackend::Tokio
                    }
                );

                let mut stream = tokio::net::TcpStream::connect(handle.local_addr()).await?;
                stream.write_all(b"15 <165>1 octet-a").await?;
                stream.flush().await?;
                tokio::time::sleep(Duration::from_millis(20)).await;
                stream.write_all(b"\nplain-line\r\n").await?;
                stream.shutdown().await?;

                for _ in 0..100 {
                    if !out.lock().unwrap().is_empty() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let _ = tx.send(true);
                handle.join().await?;
                Ok::<_, io::Error>((
                    out.lock().unwrap().clone(),
                    metrics.tcp_connections.load(Ordering::Relaxed),
                    metrics.tcp_bytes.load(Ordering::Relaxed),
                ))
            }
        };

        let tokio_res = run_stream(false).await.unwrap();
        let uring_res = run_stream(true).await.unwrap();
        assert_eq!(uring_res, tokio_res);
    }

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[tokio::test]
    async fn differential_udp_io_uring_matches_tokio_byte_for_byte() {
        let base_cfg = IoUringConfig {
            enabled: true,
            ring_entries: 64,
            fixed_buffer_count: 8,
            fixed_buffer_bytes: 4_096,
            sqpoll: false,
            max_line_bytes: 64,
            ring_workers: 2,
            udp_inflight: 8,
            pin_ring_cores: true,
        };
        let udp_payloads: Vec<Vec<u8>> = vec![
            b"<134>1 2026-12-24T12:00:00Z node-1 hallow 100 - - udp-one".to_vec(),
            b"{\"service\":\"checkout\",\"latency_ms\":14,\"ok\":true}".to_vec(),
            vec![0x00, 0x01, 0xFE, 0xFF, b'x', b'y'],
        ];

        let run_udp = |use_uring: bool| {
            let cfg_c = IoUringConfig {
                enabled: use_uring,
                ..base_cfg.clone()
            };
            let payloads = udp_payloads.clone();
            async move {
                let stats = Arc::new(IoUringStats::default());
                let (tx, rx) = watch::channel(false);
                let out = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
                let out_cb = Arc::clone(&out);

                let handle = serve_udp(
                    "127.0.0.1:0".parse().unwrap(),
                    &cfg_c,
                    Arc::clone(&stats),
                    rx,
                    move |pkt| out_cb.lock().unwrap().push(pkt.to_vec()),
                )?;
                let expected_backend = if use_uring {
                    TransportBackend::IoUring
                } else {
                    TransportBackend::Tokio
                };
                assert_eq!(handle.backend(), expected_backend);

                let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
                for p in &payloads {
                    client.send_to(p, handle.local_addr()).await?;
                }
                for _ in 0..100 {
                    if stats.udp_datagrams.load(Ordering::Relaxed) >= payloads.len() as u64 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let _ = tx.send(true);
                handle.join().await?;
                let mut collected = out.lock().unwrap().clone();
                collected.sort();
                Ok::<_, io::Error>((
                    collected,
                    stats.udp_datagrams.load(Ordering::Relaxed),
                    stats.udp_bytes.load(Ordering::Relaxed),
                ))
            }
        };

        let (tokio_udp, tokio_udp_cnt, tokio_udp_bytes) = run_udp(false).await.unwrap();
        let (uring_udp, uring_udp_cnt, uring_udp_bytes) = run_udp(true).await.unwrap();
        assert_eq!(uring_udp, tokio_udp);
        assert_eq!(uring_udp_cnt, tokio_udp_cnt);
        assert_eq!(uring_udp_bytes, tokio_udp_bytes);
    }

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[tokio::test]
    async fn differential_tcp_lines_io_uring_matches_tokio_byte_for_byte() {
        let base_cfg = IoUringConfig {
            enabled: true,
            ring_entries: 64,
            fixed_buffer_count: 8,
            fixed_buffer_bytes: 4_096,
            sqpoll: false,
            max_line_bytes: 64,
            ring_workers: 2,
            udp_inflight: 8,
            pin_ring_cores: true,
        };

        let run_tcp = |use_uring: bool| {
            let cfg_c = IoUringConfig {
                enabled: use_uring,
                ..base_cfg.clone()
            };
            async move {
                let stats = Arc::new(IoUringStats::default());
                let (tx, rx) = watch::channel(false);
                let out = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
                let out_cb = Arc::clone(&out);

                let handle = serve_tcp_lines(
                    "127.0.0.1:0".parse().unwrap(),
                    &cfg_c,
                    Arc::clone(&stats),
                    rx,
                    move |line| out_cb.lock().unwrap().push(line.to_vec()),
                )?;
                let expected_backend = if use_uring {
                    TransportBackend::IoUring
                } else {
                    TransportBackend::Tokio
                };
                assert_eq!(handle.backend(), expected_backend);

                let mut stream = tokio::net::TcpStream::connect(handle.local_addr()).await?;
                stream.write_all(b"line-1\nline-2\r\n\npart-").await?;
                stream.flush().await?;
                tokio::time::sleep(Duration::from_millis(20)).await;
                let mut rest = Vec::new();
                rest.extend_from_slice(b"3\n");
                rest.extend_from_slice(&[b'Z'; 120]);
                rest.push(b'\n');
                rest.extend_from_slice(b"line-4\nfinal-eof");
                stream.write_all(&rest).await?;
                stream.shutdown().await?;

                for _ in 0..100 {
                    if stats.tcp_lines.load(Ordering::Relaxed) >= 5 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let _ = tx.send(true);
                handle.join().await?;
                Ok::<_, io::Error>((
                    out.lock().unwrap().clone(),
                    stats.tcp_connections.load(Ordering::Relaxed),
                    stats.tcp_lines.load(Ordering::Relaxed),
                    stats.tcp_bytes.load(Ordering::Relaxed),
                    stats.dropped_oversize.load(Ordering::Relaxed),
                ))
            }
        };

        let tokio_tcp = run_tcp(false).await.unwrap();
        let uring_tcp = run_tcp(true).await.unwrap();
        assert_eq!(uring_tcp, tokio_tcp);
        assert_eq!(uring_tcp.0.len(), 5);
        assert_eq!(uring_tcp.4, 1);
    }

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[tokio::test]
    async fn multi_ring_tcp_and_pipelined_udp_io_uring_scale_and_shutdown_cleanly() {
        let cfg = IoUringConfig {
            enabled: true,
            ring_entries: 128,
            fixed_buffer_count: 16,
            fixed_buffer_bytes: 4_096,
            sqpoll: false,
            max_line_bytes: 256,
            ring_workers: 2,
            udp_inflight: 8,
            pin_ring_cores: true,
        };

        // 1. Multi-ring SO_REUSEPORT + pipelined UDP
        let udp_metrics = Arc::new(IoUringMetrics::default());
        let (udp_tx, udp_rx) = watch::channel(false);
        let udp_count = Arc::new(AtomicU64::new(0));
        let udp_count_cb = Arc::clone(&udp_count);
        let udp_h = spawn_udp_datagram_ingress(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &cfg,
            Arc::clone(&udp_metrics),
            udp_rx,
            move |_pkt| {
                udp_count_cb.fetch_add(1, Ordering::Relaxed);
            },
        )
        .unwrap();
        assert_eq!(udp_h.backend(), TransportBackend::IoUring);
        assert_eq!(udp_metrics.ring_workers.load(Ordering::Relaxed), 2);
        assert_eq!(udp_metrics.udp_inflight.load(Ordering::Relaxed), 8);

        for i in 0u32..16 {
            let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let msg = format!("datagram-{i}");
            cli.send_to(msg.as_bytes(), udp_h.local_addr())
                .await
                .unwrap();
        }
        for _ in 0..100 {
            if udp_count.load(Ordering::Relaxed) >= 16 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = udp_tx.send(true);
        udp_h.join().await.unwrap();
        assert_eq!(udp_count.load(Ordering::Relaxed), 16);
        assert_eq!(udp_metrics.udp_datagrams.load(Ordering::Relaxed), 16);

        // 2. Multi-ring SO_REUSEPORT TCP across multiple concurrent client connections
        let tcp_metrics = Arc::new(IoUringMetrics::default());
        let (tcp_tx, tcp_rx) = watch::channel(false);
        let tcp_lines = Arc::new(AtomicU64::new(0));
        let tcp_lines_cb = Arc::clone(&tcp_lines);
        let tcp_h = serve_tcp_lines(
            "127.0.0.1:0".parse().unwrap(),
            &cfg,
            Arc::clone(&tcp_metrics),
            tcp_rx,
            move |_line| {
                tcp_lines_cb.fetch_add(1, Ordering::Relaxed);
            },
        )
        .unwrap();
        assert_eq!(tcp_h.backend(), TransportBackend::IoUring);
        assert_eq!(tcp_metrics.ring_workers.load(Ordering::Relaxed), 2);

        let mut clients = Vec::new();
        for c in 0u32..8 {
            let addr = tcp_h.local_addr();
            clients.push(tokio::spawn(async move {
                let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
                let payload = format!("conn-{c}-a\nconn-{c}-b\nconn-{c}-c\n");
                stream.write_all(payload.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }));
        }
        for c in clients {
            c.await.unwrap();
        }
        for _ in 0..100 {
            if tcp_lines.load(Ordering::Relaxed) >= 24 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = tcp_tx.send(true);
        tcp_h.join().await.unwrap();
        assert_eq!(tcp_metrics.tcp_connections.load(Ordering::Relaxed), 8);
        assert_eq!(tcp_lines.load(Ordering::Relaxed), 24);
    }

    #[tokio::test]
    async fn udp_per_worker_ingress_delivers_datagrams_and_flushes() {
        let cfg = IoUringConfig {
            enabled: true,
            ring_workers: 2,
            udp_inflight: 4,
            fixed_buffer_count: 8,
            ..IoUringConfig::default()
        };
        let metrics = Arc::new(IoUringMetrics::default());
        let (tx, rx) = watch::channel(false);
        let received = Arc::new(AtomicU64::new(0));
        let flushes = Arc::new(AtomicU64::new(0));
        let r_f = Arc::clone(&received);
        let f_f = Arc::clone(&flushes);
        let handle = spawn_udp_per_worker_ingress(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &cfg,
            Arc::clone(&metrics),
            Duration::from_millis(15),
            rx,
            move || {
                let mut local_pending = 0u64;
                let r_c = Arc::clone(&r_f);
                let f_c = Arc::clone(&f_f);
                move |ev: UdpWorkerEvent<'_>| match ev {
                    UdpWorkerEvent::Datagram(pkt) => {
                        if !pkt.is_empty() {
                            local_pending += 1;
                        }
                    }
                    UdpWorkerEvent::Flush => {
                        if local_pending > 0 {
                            r_c.fetch_add(local_pending, Ordering::Relaxed);
                            local_pending = 0;
                        }
                        f_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            },
        )
        .unwrap();

        for i in 0u32..8 {
            let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let msg = format!("worker-dgram-{i}");
            cli.send_to(msg.as_bytes(), handle.local_addr())
                .await
                .unwrap();
        }
        for _ in 0..100 {
            if received.load(Ordering::Relaxed) >= 8 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let _ = tx.send(true);
        handle.join().await.unwrap();
        assert_eq!(received.load(Ordering::Relaxed), 8);
        assert!(flushes.load(Ordering::Relaxed) >= 1);
        assert_eq!(metrics.udp_datagrams.load(Ordering::Relaxed), 8);
    }

    #[test]
    fn udp_metric_batch_coalesces_threshold_and_flushes_fixed_and_owned() {
        let stats = IoUringMetrics::default();
        let mut batch = UdpMetricBatch::default();
        assert!(format!("{batch:?}").contains("UdpMetricBatch"));

        // Empty flush performs zero updates.
        batch.flush(&stats);
        assert_eq!(stats.udp_datagrams.load(Ordering::Relaxed), 0);
        assert_eq!(stats.udp_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(stats.fixed_buf_reuses.load(Ordering::Relaxed), 0);

        // Below threshold (63 packets): stays local without bouncing shared atomics.
        for _ in 0..(UdpMetricBatch::FLUSH_THRESHOLD - 1) {
            batch.record(10);
            batch.maybe_flush(&stats);
        }
        assert_eq!(stats.udp_datagrams.load(Ordering::Relaxed), 0);
        assert_eq!(stats.udp_bytes.load(Ordering::Relaxed), 0);

        // Reaching FLUSH_THRESHOLD (64) flushes all 64 packets in one atomic batch.
        batch.record(10);
        batch.maybe_flush(&stats);
        assert_eq!(stats.udp_datagrams.load(Ordering::Relaxed), 64);
        assert_eq!(stats.udp_bytes.load(Ordering::Relaxed), 640);
        assert_eq!(stats.fixed_buf_reuses.load(Ordering::Relaxed), 0);

        // Fixed-buffer records coalesce reuses + dgrams + bytes until explicit flush.
        for _ in 0..5 {
            batch.record_fixed(20);
            batch.maybe_flush(&stats);
        }
        assert_eq!(stats.udp_datagrams.load(Ordering::Relaxed), 64);
        assert_eq!(stats.fixed_buf_reuses.load(Ordering::Relaxed), 0);

        batch.flush(&stats);
        assert_eq!(stats.udp_datagrams.load(Ordering::Relaxed), 69);
        assert_eq!(stats.udp_bytes.load(Ordering::Relaxed), 740);
        assert_eq!(stats.fixed_buf_reuses.load(Ordering::Relaxed), 5);

        // Repeated flush on empty batch is a no-op.
        batch.flush(&stats);
        assert_eq!(stats.udp_datagrams.load(Ordering::Relaxed), 69);
        assert_eq!(stats.udp_bytes.load(Ordering::Relaxed), 740);
        assert_eq!(stats.fixed_buf_reuses.load(Ordering::Relaxed), 5);
    }

    #[tokio::test]
    async fn tokio_udp_burst_drain_and_multi_worker_reuseport_scale_and_flush() {
        let multi_cfg = IoUringConfig {
            enabled: false,
            ring_workers: 4,
            fixed_buffer_bytes: 2_048,
            ..Default::default()
        };
        let multi_metrics = Arc::new(IoUringMetrics::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let received = Arc::new(AtomicU64::new(0));
        let flushes = Arc::new(AtomicU64::new(0));
        let workers_created = Arc::new(AtomicU64::new(0));
        let recv_factory = Arc::clone(&received);
        let flush_factory = Arc::clone(&flushes);
        let worker_factory = Arc::clone(&workers_created);

        let handle = spawn_udp_per_worker_ingress(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &multi_cfg,
            Arc::clone(&multi_metrics),
            Duration::from_millis(15),
            shutdown_rx,
            move || {
                worker_factory.fetch_add(1, Ordering::Relaxed);
                let mut local = 0u64;
                let recv_count = Arc::clone(&recv_factory);
                let flush_count = Arc::clone(&flush_factory);
                move |ev: UdpWorkerEvent<'_>| match ev {
                    UdpWorkerEvent::Datagram(pkt) => {
                        if !pkt.is_empty() {
                            local += 1;
                        }
                    }
                    UdpWorkerEvent::Flush => {
                        if local > 0 {
                            recv_count.fetch_add(local, Ordering::Relaxed);
                            local = 0;
                        }
                        flush_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            },
        )
        .unwrap();

        let burst_count: u64 = 150;
        let payload = b"burst-pkt-012345";
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for _ in 0..burst_count {
            client.send_to(payload, handle.local_addr()).await.unwrap();
        }
        let extra_clients: u64 = 8;
        for _ in 0..extra_clients {
            let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            peer.send_to(payload, handle.local_addr()).await.unwrap();
        }
        let total = burst_count + extra_clients;
        for _ in 0..200 {
            if multi_metrics.udp_datagrams.load(Ordering::Relaxed) >= total
                && received.load(Ordering::Relaxed) >= total
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = shutdown_tx.send(true);
        handle.join().await.unwrap();

        assert_eq!(multi_metrics.udp_datagrams.load(Ordering::Relaxed), total);
        assert_eq!(
            multi_metrics.udp_bytes.load(Ordering::Relaxed),
            total * payload.len() as u64
        );
        assert_eq!(received.load(Ordering::Relaxed), total);
        if cfg!(unix) {
            assert_eq!(workers_created.load(Ordering::Relaxed), 4);
            assert!(flushes.load(Ordering::Relaxed) >= 4);
        }
    }

    #[tokio::test]
    async fn tokio_udp_single_worker_zero_flush_and_pre_shutdown() {
        let single_cfg = IoUringConfig {
            enabled: false,
            ring_workers: 0,
            fixed_buffer_bytes: 1_024,
            ..Default::default()
        };
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. Single-worker (!reuse_port) + Duration::ZERO flush_interval + immediate live metrics.
        let single_metrics = Arc::new(IoUringMetrics::default());
        let (single_tx, single_rx) = watch::channel(false);
        let single_seen = Arc::new(AtomicU64::new(0));
        let single_flushes = Arc::new(AtomicU64::new(0));
        let seen_factory = Arc::clone(&single_seen);
        let flush_factory = Arc::clone(&single_flushes);
        let single_handle = spawn_udp_per_worker_ingress(
            "127.0.0.1:0".parse().unwrap(),
            false,
            &single_cfg,
            Arc::clone(&single_metrics),
            Duration::ZERO,
            single_rx,
            move || {
                let seen = Arc::clone(&seen_factory);
                let flushed = Arc::clone(&flush_factory);
                move |ev: UdpWorkerEvent<'_>| match ev {
                    UdpWorkerEvent::Datagram(_) => {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                    UdpWorkerEvent::Flush => {
                        flushed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            },
        )
        .unwrap();

        let _ = client.send_to(b"", single_handle.local_addr()).await;
        client
            .send_to(b"low-1", single_handle.local_addr())
            .await
            .unwrap();
        client
            .send_to(b"low-2", single_handle.local_addr())
            .await
            .unwrap();
        for _ in 0..100 {
            if single_metrics.udp_datagrams.load(Ordering::Relaxed) >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(single_metrics.udp_datagrams.load(Ordering::Relaxed), 2);
        assert_eq!(single_metrics.udp_bytes.load(Ordering::Relaxed), 10);
        assert_eq!(single_seen.load(Ordering::Relaxed), 2);
        let _ = single_tx.send(true);
        single_handle.join().await.unwrap();
        assert_eq!(single_flushes.load(Ordering::Relaxed), 1);

        // 2. Pre-signaled shutdown exits immediately and invokes final Flush on each worker.
        let (_pre_tx, pre_rx) = watch::channel(true);
        let pre_flushes = Arc::new(AtomicU64::new(0));
        let pre_factory = Arc::clone(&pre_flushes);
        let pre_handle = spawn_udp_per_worker_ingress(
            "127.0.0.1:0".parse().unwrap(),
            true,
            &IoUringConfig {
                enabled: false,
                ring_workers: 2,
                ..Default::default()
            },
            Arc::new(IoUringMetrics::default()),
            Duration::from_millis(20),
            pre_rx,
            move || {
                let flushed = Arc::clone(&pre_factory);
                move |ev: UdpWorkerEvent<'_>| {
                    if matches!(ev, UdpWorkerEvent::Flush) {
                        flushed.fetch_add(1, Ordering::Relaxed);
                    }
                }
            },
        )
        .unwrap();
        pre_handle.join().await.unwrap();
        assert_eq!(
            pre_flushes.load(Ordering::Relaxed),
            if cfg!(unix) { 2 } else { 1 }
        );
    }

    #[tokio::test]
    async fn tokio_udp_serve_burst_flushes_threshold_and_remainder() {
        let cfg = IoUringConfig {
            enabled: false,
            ring_workers: 0,
            fixed_buffer_bytes: 1_024,
            ..Default::default()
        };
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tokio_metrics = Arc::new(IoUringMetrics::default());
        let (tokio_tx, tokio_rx) = watch::channel(false);
        let tokio_seen = Arc::new(AtomicU64::new(0));
        let seen_cb = Arc::clone(&tokio_seen);
        let tokio_handle = serve_udp_tokio(
            "127.0.0.1:0".parse().unwrap(),
            &cfg,
            Arc::clone(&tokio_metrics),
            tokio_rx,
            move |_| {
                seen_cb.fetch_add(1, Ordering::Relaxed);
            },
        )
        .unwrap();
        for _ in 0..130u64 {
            client
                .send_to(b"01234567", tokio_handle.local_addr())
                .await
                .unwrap();
        }
        for _ in 0..200 {
            if tokio_metrics.udp_datagrams.load(Ordering::Relaxed) >= 130 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let _ = tokio_tx.send(true);
        tokio_handle.join().await.unwrap();
        assert_eq!(tokio_seen.load(Ordering::Relaxed), 130);
        assert_eq!(tokio_metrics.udp_datagrams.load(Ordering::Relaxed), 130);
        assert_eq!(tokio_metrics.udp_bytes.load(Ordering::Relaxed), 130 * 8);
    }
}
