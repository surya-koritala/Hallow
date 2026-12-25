//! Optional Linux `io_uring` registered-buffer network transport (`#![forbid(unsafe_code)]`)
//! with a clean cross-platform Tokio default backend.
//!
//! When compiled on Linux with `--features io-uring` and enabled via [`IoUringConfig`],
//! UDP datagram and TCP newline-framed ingress loops run on a dedicated `tokio-uring`
//! thread backed by kernel-registered fixed buffers (`IORING_REGISTER_BUFFERS` via
//! `tokio_uring::buf::fixed::FixedBufRegistry`), falling back cleanly to owned ring buffers
//! if `RLIMIT_MEMLOCK` rejects buffer registration. On macOS and default Linux builds,
//! identical framing and telemetry semantics execute on standard Tokio sockets.

use serde::Deserialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::fmt::{self, Write as _};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::AsyncReadExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const MIN_RING_ENTRIES: u32 = 16;
const MAX_RING_ENTRIES: u32 = 32_768;
const MIN_FIXED_BUFFERS: usize = 1;
const MAX_FIXED_BUFFERS: usize = 1_024;
const MIN_FIXED_BUFFER_BYTES: usize = 512;
const MAX_FIXED_BUFFER_BYTES: usize = 1_048_576;
const MIN_MAX_LINE_BYTES: usize = 64;
const MAX_MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
const TCP_LISTEN_BACKLOG: i32 = 1_024;

/// Declarative configuration for optional Linux `io_uring` registered-buffer transport.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IoUringConfig {
    /// Enable Linux `io_uring` backend when compiled with `--features io-uring`.
    pub enabled: bool,
    /// Submission queue entries (power of two in `16..=32768`, default `256`).
    pub ring_entries: u32,
    /// Number of kernel-registered fixed I/O buffers (`1..=1024`, default `64`).
    pub fixed_buffer_count: usize,
    /// Capacity in bytes of each fixed I/O buffer (`512..=1_048_576`, default `65_536`).
    pub fixed_buffer_bytes: usize,
    /// Enable kernel submission-queue polling (`IORING_SETUP_SQPOLL`).
    pub sqpoll: bool,
    /// Maximum accepted TCP line length in bytes (`64..=16_777_216`, default `65_536`).
    pub max_line_bytes: usize,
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
        }
    }
}

impl IoUringConfig {
    /// Validate ring sizing, fixed-buffer dimensions, and framing bounds.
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
    IoUring(std::thread::JoinHandle<io::Result<()>>),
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
            DriverHandle::IoUring(thread) => tokio::task::spawn_blocking(move || {
                thread
                    .join()
                    .map_err(|_| io::Error::other("io_uring worker thread panicked"))?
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
        return serve_udp_io_uring_with_reuse(
            addr,
            reuse_port,
            cfg,
            metrics,
            shutdown_rx,
            on_datagram,
        );
    }
    serve_udp_tokio_with_reuse(addr, reuse_port, cfg, metrics, shutdown_rx, on_datagram)
}

/// Start a reusable raw-chunk TCP stream ingress loop using Linux `io_uring` with kernel-registered
/// fixed buffers when `cfg.effective_backend() == TransportBackend::IoUring`, and Tokio otherwise.
///
/// Each accepted connection invokes `on_connection(peer)` to instantiate a stateful per-connection
/// framer (such as `SyslogStreamFramer` supporting RFC 6587 octet-counting and newline framing, or
/// a `StatsD` line accumulator). The returned callback receives every [`TcpChunkEvent::Data`] slice
/// followed by a guaranteed [`TcpChunkEvent::Eof`] flush on peer close or shutdown.
///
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
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    if cfg.effective_backend() == TransportBackend::IoUring {
        return serve_tcp_stream_io_uring(
            addr,
            reuse_port,
            cfg,
            metrics,
            shutdown_rx,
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
    spawn_udp_datagram_ingress(addr, true, cfg, stats, shutdown_rx, on_datagram)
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
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                res = socket.recv_from(&mut buf) => {
                    let Ok((n, _peer)) = res else {
                        break;
                    };
                    if n > 0 {
                        stats.udp_datagrams.fetch_add(1, Ordering::Relaxed);
                        stats.udp_bytes.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
                        on_datagram(&buf[..n]);
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
        Ok(())
    });

    Ok(TransportHandle {
        local_addr,
        backend: TransportBackend::Tokio,
        driver: DriverHandle::Tokio(task),
    })
}

fn serve_tcp_stream_tokio<F, C>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    on_connection: F,
) -> io::Result<TransportHandle>
where
    F: Fn(SocketAddr) -> C + Send + Sync + 'static,
    C: FnMut(TcpChunkEvent<'_>) + Send + 'static,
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
                                            c_handler(TcpChunkEvent::Data(&buf[..n]));
                                        }
                                    }
                                }
                                () = wait_for_shutdown(&mut c_shutdown) => {
                                    break;
                                }
                            }
                        }
                        c_handler(TcpChunkEvent::Eof);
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

/// Start a Linux `io_uring` UDP datagram ingress loop on a dedicated OS thread with
/// `SO_REUSEPORT` binding and kernel-registered fixed buffers (`IORING_REGISTER_BUFFERS`),
/// automatically falling back to owned ring buffers if `RLIMIT_MEMLOCK` rejects registration.
///
/// # Errors
/// Returns an `io::Error` if `cfg` fails validation, socket binding fails, or `io_uring` setup fails.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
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
    serve_udp_io_uring_with_reuse(addr, true, cfg, stats, shutdown_rx, on_datagram)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn serve_udp_io_uring_with_reuse<F>(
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
    let std_sock = bind_udp_socket(addr, reuse_port, false)?;
    let local_addr = std_sock.local_addr()?;
    let cfg_owned = cfg.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);

    let thread = std::thread::Builder::new()
        .name("hallow-io-uring-udp".to_owned())
        .spawn(move || {
            let rt = match build_uring_runtime(&cfg_owned) {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(io::Error::new(err.kind(), err.to_string())));
                    return Err(err);
                }
            };
            rt.block_on(async move {
                drive_io_uring_udp(
                    std_sock,
                    &cfg_owned,
                    stats,
                    shutdown_rx,
                    on_datagram,
                    &ready_tx,
                )
                .await
            })
        })?;

    await_uring_ready(local_addr, thread, &ready_rx)
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
fn serve_tcp_stream_io_uring<F, C>(
    addr: SocketAddr,
    reuse_port: bool,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    on_connection: F,
) -> io::Result<TransportHandle>
where
    F: Fn(SocketAddr) -> C + Send + Sync + 'static,
    C: FnMut(TcpChunkEvent<'_>) + Send + 'static,
{
    validate_config_io(cfg)?;
    let std_listener = bind_tcp_listener(addr, reuse_port, false)?;
    let local_addr = std_listener.local_addr()?;
    let cfg_owned = cfg.clone();
    let factory = Arc::new(on_connection);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);

    let thread = std::thread::Builder::new()
        .name("hallow-io-uring-tcp-stream".to_owned())
        .spawn(move || {
            let rt = match build_uring_runtime(&cfg_owned) {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(io::Error::new(err.kind(), err.to_string())));
                    return Err(err);
                }
            };
            rt.block_on(async move {
                drive_io_uring_tcp_stream(
                    std_listener,
                    &cfg_owned,
                    stats,
                    shutdown_rx,
                    factory,
                    &ready_tx,
                )
                .await
            })
        })?;

    await_uring_ready(local_addr, thread, &ready_rx)
}

/// Start a Linux `io_uring` TCP newline-framed ingress loop on a dedicated OS thread with
/// `SO_REUSEPORT` listening and per-connection kernel-registered fixed buffer reads.
///
/// # Errors
/// Returns an `io::Error` if `cfg` fails validation, socket binding fails, or `io_uring` setup fails.
#[cfg(all(target_os = "linux", feature = "io-uring"))]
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
    let std_listener = bind_tcp_listener(addr, true, false)?;
    let local_addr = std_listener.local_addr()?;
    let cfg_owned = cfg.clone();
    let handler = Arc::new(on_line);
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<io::Result<()>>(1);

    let thread = std::thread::Builder::new()
        .name("hallow-io-uring-tcp".to_owned())
        .spawn(move || {
            let rt = match build_uring_runtime(&cfg_owned) {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(io::Error::new(err.kind(), err.to_string())));
                    return Err(err);
                }
            };
            rt.block_on(async move {
                drive_io_uring_tcp(
                    std_listener,
                    &cfg_owned,
                    stats,
                    shutdown_rx,
                    handler,
                    &ready_tx,
                )
                .await
            })
        })?;

    await_uring_ready(local_addr, thread, &ready_rx)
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
fn await_uring_ready(
    local_addr: SocketAddr,
    thread: std::thread::JoinHandle<io::Result<()>>,
    ready_rx: &std::sync::mpsc::Receiver<io::Result<()>>,
) -> io::Result<TransportHandle> {
    match ready_rx.recv() {
        Ok(Ok(())) => Ok(TransportHandle {
            local_addr,
            backend: TransportBackend::IoUring,
            driver: DriverHandle::IoUring(thread),
        }),
        Ok(Err(err)) => {
            let _ = thread.join();
            Err(err)
        }
        Err(_) => {
            let _ = thread.join();
            Err(io::Error::other(
                "io_uring worker thread exited before ready",
            ))
        }
    }
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_udp<F>(
    std_sock: std::net::UdpSocket,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut on_datagram: F,
    ready_tx: &std::sync::mpsc::SyncSender<io::Result<()>>,
) -> io::Result<()>
where
    F: FnMut(&[u8]) + Send + 'static,
{
    let socket = tokio_uring::net::UdpSocket::from_std(std_sock);
    let registry = tokio_uring::buf::fixed::FixedBufRegistry::new(
        std::iter::repeat_with(|| Vec::with_capacity(cfg.fixed_buffer_bytes))
            .take(cfg.fixed_buffer_count),
    );
    let registered_buf = if registry.register().is_ok() {
        registry.check_out(0)
    } else {
        None
    };
    let _ = ready_tx.send(Ok(()));

    if let Some(mut fixed_buf) = registered_buf {
        let mut fallback_to_owned = false;
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                (res, returned) = socket.read_fixed(fixed_buf) => {
                    fixed_buf = returned;
                    match res {
                        Ok(n) if n > 0 => {
                            stats.fixed_buf_reuses.fetch_add(1, Ordering::Relaxed);
                            stats.udp_datagrams.fetch_add(1, Ordering::Relaxed);
                            stats.udp_bytes.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
                            on_datagram(&fixed_buf[..n]);
                        }
                        Ok(_) => {}
                        Err(err) if matches!(err.kind(), io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported) => {
                            fallback_to_owned = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
        if !fallback_to_owned {
            return Ok(());
        }
    }

    let mut owned_buf = Vec::with_capacity(cfg.fixed_buffer_bytes);
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            (res, returned) = socket.recv_from(owned_buf) => {
                owned_buf = returned;
                let Ok((n, _peer)) = res else {
                    break;
                };
                if n > 0 {
                    stats.udp_datagrams.fetch_add(1, Ordering::Relaxed);
                    stats.udp_bytes.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
                    on_datagram(&owned_buf[..n]);
                }
            }
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
#[derive(Clone, Copy)]
struct TcpConnLimits {
    buf_bytes: usize,
    max_line_bytes: usize,
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_tcp_stream<F, C>(
    std_listener: std::net::TcpListener,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    factory: Arc<F>,
    ready_tx: &std::sync::mpsc::SyncSender<io::Result<()>>,
) -> io::Result<()>
where
    F: Fn(SocketAddr) -> C + Send + Sync + 'static,
    C: FnMut(TcpChunkEvent<'_>) + Send + 'static,
{
    let listener = tokio_uring::net::TcpListener::from_std(std_listener);
    let registry = tokio_uring::buf::fixed::FixedBufRegistry::new(
        std::iter::repeat_with(|| Vec::with_capacity(cfg.fixed_buffer_bytes))
            .take(cfg.fixed_buffer_count),
    );
    let registered = registry.register().is_ok();
    let _ = ready_tx.send(Ok(()));

    let buf_bytes = cfg.fixed_buffer_bytes;
    let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else {
                    break;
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
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
            }
        }
    }
    for task in conn_tasks {
        let _ = task.await;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_tcp_stream_conn<C>(
    stream: tokio_uring::net::TcpStream,
    fixed_buf: Option<tokio_uring::buf::fixed::FixedBuf>,
    buf_bytes: usize,
    stats: Arc<IoUringMetrics>,
    mut conn_handler: C,
    mut shutdown_rx: watch::Receiver<bool>,
) where
    C: FnMut(TcpChunkEvent<'_>) + Send + 'static,
{
    if let Some(mut fbuf) = fixed_buf {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                (res, returned) = stream.read_fixed(fbuf) => {
                    fbuf = returned;
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            stats.fixed_buf_reuses.fetch_add(1, Ordering::Relaxed);
                            stats.tcp_bytes.fetch_add(
                                u64::try_from(n).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                            conn_handler(TcpChunkEvent::Data(&fbuf[..n]));
                        }
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
    } else {
        let mut buf = Vec::with_capacity(buf_bytes);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                (res, returned) = stream.read(buf) => {
                    buf = returned;
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            stats.tcp_bytes.fetch_add(
                                u64::try_from(n).unwrap_or(u64::MAX),
                                Ordering::Relaxed,
                            );
                            conn_handler(TcpChunkEvent::Data(&buf[..n]));
                        }
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
    }
    conn_handler(TcpChunkEvent::Eof);
}

#[cfg(all(target_os = "linux", feature = "io-uring"))]
async fn drive_io_uring_tcp<F>(
    std_listener: std::net::TcpListener,
    cfg: &IoUringConfig,
    stats: Arc<IoUringMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    handler: Arc<F>,
    ready_tx: &std::sync::mpsc::SyncSender<io::Result<()>>,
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
    let _ = ready_tx.send(Ok(()));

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
            accepted = listener.accept() => {
                let Ok((stream, _peer)) = accepted else {
                    break;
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
            () = wait_for_shutdown(&mut shutdown_rx) => {
                break;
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
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                (res, returned) = stream.read_fixed(fbuf) => {
                    fbuf = returned;
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            stats.fixed_buf_reuses.fetch_add(1, Ordering::Relaxed);
                            acc.push_chunk(&fbuf[..n], &stats, &mut emit);
                        }
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
            }
        }
    } else {
        let mut buf = Vec::with_capacity(limits.buf_bytes);
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                (res, returned) = stream.read(buf) => {
                    buf = returned;
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => acc.push_chunk(&buf[..n], &stats, &mut emit),
                    }
                }
                () = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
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
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(nonblocking)?;
    sock.bind(&addr.into())?;
    Ok(sock.into())
}

fn bind_tcp_listener(
    addr: SocketAddr,
    reuse_port: bool,
    nonblocking: bool,
) -> io::Result<std::net::TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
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
        assert!(cfg.validate().is_ok());

        // TOML deserialization with partial fields uses safe defaults.
        let parsed: IoUringConfig =
            toml::from_str("enabled = true\nring_entries = 512\nsqpoll = true\n").unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.ring_entries, 512);
        assert!(parsed.sqpoll);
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
                fixed_buffer_count: 2_048,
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

        // Prometheus rendering across backend label + all 7 counters
        let stats = IoUringMetrics::default();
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
                Ok::<_, io::Error>((
                    out.lock().unwrap().clone(),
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
}
