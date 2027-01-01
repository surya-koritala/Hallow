//! Pure-safe Syslog source supporting UDP, TCP, and TLS/mTLS with automatic RFC 6587
//! octet-counting (`<LEN> <MSG>`) and newline framing detection plus RFC 5424 / RFC 3164 parsing.

use crate::byte_marks::ByteMarks;
use crate::config::ServerTlsConfig;
use crate::direct_path::{
    DirectBatchSession, DirectLogContext, DirectLogState, LogCounts, LogText, ReadyDirectBatch,
};
use crate::io_uring_transport::{
    IoUringConfig, IoUringMetrics, TcpChunkEvent, TcpStreamHandler, TransportBackend,
    UdpWorkerEvent, spawn_tcp_stream_ingress_backpressured, spawn_udp_per_worker_ingress,
};
use crate::sources::{
    OpenStream, OtlpLogBatchEncoder, SourceMetrics, SourceSink, StreamStop, bind_source_tcp,
    bind_source_udp, hand_over_direct_batches, persist_direct_batches,
    send_logs_blocking_until_shutdown,
};
use crate::tape::{EventKind, EventTape, FieldValue, YEAR_FROM_CLOCK, parse_syslog_into};
use crate::tls::ReloadableServerTls;
use memchr::memchr;
use serde::Deserialize;
use std::cell::RefCell;
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::sync::watch;
use tokio::task::JoinHandle;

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
    /// Longest TCP message. A longer one is cut, and the rest of it is dropped and counted.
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
            max_line_bytes: 1024 * 1024,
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
    framing: Framing,
}

impl SyslogStreamFramer {
    /// Create a new bounded stream framer.
    pub fn new(max_line_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            framing: Framing::new(max_line_bytes),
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
            let consumed = self.framing.scan_text(chunk, 0, usize::MAX, &mut on_frame);
            self.buf.extend_from_slice(&chunk[consumed..]);
            return;
        }
        self.buf.extend_from_slice(chunk);
        let consumed = self
            .framing
            .scan_text(&self.buf, 0, usize::MAX, &mut on_frame);
        self.buf.drain(..consumed);
    }

    /// Flush any trailing non-empty incomplete frame on EOF.
    pub fn finish<F>(&mut self, mut on_frame: F)
    where
        F: FnMut(&[u8]),
    {
        let trimmed = trim_crlf(&self.buf);
        if !trimmed.is_empty() {
            on_frame(trimmed);
        }
        self.buf.clear();
    }

    /// Messages that were cut since the last call.
    pub(crate) fn take_cut(&mut self) -> u64 {
        std::mem::take(&mut self.framing.cut)
    }
}

/// Counted messages longer than this are taken for lines that happen to start with a number.
const MAX_COUNTED_BYTES: usize = 64 * 1024 * 1024;
/// How far before the limit a long message may be cut to find the end of a word.
const CUT_SEARCH_BYTES: usize = 256;

/// The rest of a message that was cut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Skip {
    Nothing,
    /// Up to the next line end.
    Line,
    Bytes(usize),
}

/// Finds the messages in a stream.
#[derive(Debug)]
struct Framing {
    max_line_bytes: usize,
    skip: Skip,
    /// This many bytes at the start of the text were searched for a line end before.
    searched: usize,
    /// Messages that were cut.
    cut: u64,
}

impl Framing {
    fn new(max_line_bytes: usize) -> Self {
        Self {
            max_line_bytes: max_line_bytes.max(256),
            skip: Skip::Nothing,
            searched: 0,
            cut: 0,
        }
    }

    /// [`Self::scan`] for text without marks.
    fn scan_text(
        &mut self,
        data: &[u8],
        from: usize,
        hold: usize,
        on_frame: &mut impl FnMut(&[u8]),
    ) -> usize {
        struct Plain<'a, F>(&'a [u8], usize, F);
        impl<F: FnMut(&[u8])> FrameScan for Plain<'_, F> {
            fn next_line_end(&mut self, from: usize) -> Option<usize> {
                let from = from.max(self.1);
                memchr(b'\n', &self.0[from..]).map(|at| from + at)
            }
            fn on_frame(&mut self, frame: Range<usize>) {
                (self.2)(&self.0[frame]);
            }
        }
        let used = self.scan(data, from, hold, &mut Plain(data, self.searched, on_frame));
        self.searched = if used == 0 { data.len() } else { 0 };
        used
    }

    /// Find every complete message in `data[from..]` and return where the rest starts. A message
    /// that is not complete yet is cut when it already has more than `hold` bytes, and the rest of
    /// it is dropped.
    #[inline]
    fn scan(&mut self, data: &[u8], from: usize, hold: usize, scan: &mut impl FrameScan) -> usize {
        let mut pos = match self.skip {
            Skip::Nothing => from,
            Skip::Line => match scan.next_line_end(from) {
                Some(line_end) => line_end + 1,
                None => return data.len(),
            },
            Skip::Bytes(rest) if rest > data.len() - from => {
                self.skip = Skip::Bytes(rest - (data.len() - from));
                return data.len();
            }
            Skip::Bytes(rest) => from + rest,
        };
        self.skip = Skip::Nothing;
        let max = self.max_line_bytes;
        let hold = hold.min(max);
        while pos < data.len() {
            if matches!(data[pos], b'\r' | b'\n') {
                pos += 1;
                continue;
            }

            // RFC 6587 octet counting: `<len> <msg>`.
            if data[pos].is_ascii_digit()
                && let Some((header, len)) = parse_octet_count_prefix(&data[pos..])
            {
                let start = pos + header;
                let end = start + len;
                if end <= data.len() {
                    scan.on_frame(start..start + self.cut_end(&data[start..end], max));
                    pos = end;
                    continue;
                }
                if data.len() - start > hold {
                    scan.on_frame(start..start + self.cut_end(&data[start..], hold));
                    self.skip = Skip::Bytes(end - data.len());
                    return data.len();
                }
                break; // wait for more TCP bytes
            }

            // Newline-delimited framing (`\n` or `\r\n`).
            if let Some(line_end) = scan.next_line_end(pos) {
                let end = line_end - usize::from(data[line_end - 1] == b'\r');
                scan.on_frame(pos..pos + self.cut_end(&data[pos..end], max));
                pos = line_end + 1;
                continue;
            }

            if data.len() - pos > hold {
                scan.on_frame(pos..pos + self.cut_end(&data[pos..], hold));
                self.skip = Skip::Line;
                return data.len();
            }
            break;
        }
        pos
    }

    /// Where `text` ends when it may have `max` bytes. A longer one is cut between two words if
    /// possible, because nothing would recognize and mask the first half of an address or a number.
    #[inline]
    fn cut_end(&mut self, text: &[u8], max: usize) -> usize {
        if text.len() <= max {
            return text.len();
        }
        self.cut += 1;
        (max - CUT_SEARCH_BYTES.min(max - 1)..max)
            .rev()
            .find(|&at| {
                matches!(text[at], b' ' | b'\t' | b'"' | b',') && !text[at - 1].is_ascii_digit()
            })
            .unwrap_or(max)
    }
}

/// What [`Framing::scan`] needs from the text it scans.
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

/// Most bytes taken from a connection in one read.
const READ_BYTES: usize = 128 * 1024;
/// Text of a connection between two reads. Usually it is the start of one message.
const READ_BUF_BYTES: usize = 160 * 1024;
const MIN_ROOM_BYTES: usize = 16 * 1024;
/// A connection that waits keeps this much itself instead of a whole read buffer.
const MAX_REST_BYTES: usize = 16 * 1024;
/// Every connection may have a message of this size, no matter how many connections there are.
const SMALL_LINE_BYTES: usize = 64 * 1024;
/// What all connections together may use for longer messages.
const SHARED_READ_BYTES: usize = 64 * 1024 * 1024;
static SHARED_READ_BYTES_LEFT: AtomicUsize = AtomicUsize::new(SHARED_READ_BYTES);

/// What one connection has of [`SHARED_READ_BYTES`].
struct SharedBytes(usize);

impl SharedBytes {
    /// Whether a message may go on that has `len` bytes already. The buffer has `size` bytes.
    fn allows(&mut self, len: usize, size: usize) -> bool {
        len <= SMALL_LINE_BYTES || self.grow(size.max(2 * len))
    }

    /// Have `size` bytes in all. Returns false if too few are left.
    fn grow(&mut self, size: usize) -> bool {
        let more = size.saturating_sub(self.0);
        let take = |left: usize| left.checked_sub(more);
        if more > 0
            && SHARED_READ_BYTES_LEFT
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, take)
                .is_err()
        {
            return false;
        }
        self.0 += more;
        true
    }

    fn give_back(&mut self) {
        if self.0 > 0 {
            SHARED_READ_BYTES_LEFT.fetch_add(std::mem::take(&mut self.0), Ordering::Relaxed);
        }
    }
}

/// Text and its marks. Only a connection that is reading has one, because thousands may be open.
#[derive(Debug, Default)]
struct ReadBuffer {
    text: Vec<u8>,
    marks: ByteMarks,
}

const SPARE_READ_BUFFERS: usize = 4;
thread_local! {
    static READ_BUFFERS: RefCell<Vec<ReadBuffer>> = const { RefCell::new(Vec::new()) };
}

/// Says that a request has its answer, or that its time is over.
#[cfg(all(feature = "own-net", target_os = "linux"))]
#[derive(Default)]
struct Woken(std::sync::atomic::AtomicBool);

#[cfg(all(feature = "own-net", target_os = "linux"))]
impl std::task::Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[cfg(all(feature = "own-net", target_os = "linux"))]
type Sending = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The syslog source of one thread of our own network layer, until everything is sent after a
/// shutdown began. The threads go on, because destinations send over them until the end, but the
/// program waits for all else to be let go.
#[cfg(all(feature = "own-net", target_os = "linux"))]
struct NetSource(Option<NetSyslog>);

#[cfg(all(feature = "own-net", target_os = "linux"))]
impl hnet::Handler for NetSource {
    type Conn = FrameReader;

    fn open(&mut self, from: std::net::SocketAddrV4) -> FrameReader {
        let on = self.0.as_mut();
        on.map_or_else(|| FrameReader::new(256), |on| on.open(from))
    }

    fn data(&mut self, conn: &mut FrameReader, data: &[u8]) {
        if let Some(on) = &mut self.0 {
            on.data(conn, data);
        }
    }

    fn round(&mut self, conn: &mut FrameReader) {
        if let Some(on) = &mut self.0 {
            on.round(conn);
        }
    }

    fn close(&mut self, conn: FrameReader) {
        if let Some(on) = &mut self.0 {
            on.close(conn);
        }
    }

    fn stopping(&mut self) -> bool {
        self.0.as_mut().is_none_or(NetSyslog::stopping)
    }

    fn takes_more(&mut self) -> bool {
        let Some(on) = &mut self.0 else {
            return false;
        };
        let takes_more = on.takes_more();
        if on.is_drained {
            let drained = Arc::clone(&on.drained);
            self.0 = None;
            drained.fetch_add(1, Ordering::Release);
        }
        takes_more
    }
}

/// The syslog source on our own network layer. All connections of a thread share one session.
#[cfg(all(feature = "own-net", target_os = "linux"))]
struct NetSyslog {
    ctx: DirectLogContext,
    state: Arc<DirectLogState>,
    session: Box<DirectBatchSession>,
    ready: Vec<ReadyDirectBatch>,
    marks: ByteMarks,
    default_service: Arc<[u8]>,
    max_line_bytes: usize,
    batch_max: usize,
    flush_dur: Duration,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    runtime: tokio::runtime::Handle,
    /// Deliveries that wait for room at a destination.
    waiting: Arc<AtomicUsize>,
    /// Requests of this thread that have no answer yet.
    sending: Vec<(Arc<Woken>, Sending)>,
    sink: Arc<dyn SourceSink>,
    /// For settings that the direct path cannot do.
    standard: Option<Box<(EventTape, OtlpLogBatchEncoder)>>,
    /// Everything is sent after a shutdown began, and how many threads are that far.
    is_drained: bool,
    drained: Arc<AtomicUsize>,
    since: std::time::Instant,
    calls: u32,
}

#[cfg(all(feature = "own-net", target_os = "linux"))]
impl NetSyslog {
    /// Keep text whose log is not complete.
    fn append(&mut self, conn: &mut FrameReader, mut data: &[u8]) {
        while !data.is_empty() {
            conn.take_buffer();
            let room = conn.buf.text.len() - conn.have;
            let (now, later) = data.split_at(room.min(data.len()));
            conn.buf.text[conn.have..conn.have + now.len()].copy_from_slice(now);
            conn.have += now.len();
            data = later;
            if !data.is_empty() {
                self.frames(conn);
            }
        }
    }

    /// Hand over what the standard path has, if it is `full` or in any case.
    fn standard_batch(&mut self, only_full: bool) {
        let Some(standard) = &mut self.standard else {
            return;
        };
        if only_full && !standard.1.is_full(self.batch_max) {
            return;
        }
        let Some((payload, count)) = standard.1.finish() else {
            return;
        };
        let (sink, metrics) = (Arc::clone(&self.sink), Arc::clone(&self.metrics));
        let (shutdown_rx, waiting) = (self.shutdown_rx.clone(), Arc::clone(&self.waiting));
        waiting.fetch_add(1, Ordering::Relaxed);
        self.runtime.spawn(async move {
            let mut stop = StreamStop::new(&shutdown_rx);
            send_syslog_batch_tcp(payload, count, &sink, &metrics, &mut stop).await;
            waiting.fetch_sub(1, Ordering::Relaxed);
        });
    }

    /// Encode the complete logs in `data`. Returns how much of it they are.
    fn frames_in(&mut self, conn: &mut FrameReader, data: &[u8]) -> usize {
        if !self.state.is_active() {
            return 0;
        }
        let mut now_ns = 0;
        let (session, state, ready) = (&mut self.session, &self.state, &mut self.ready);
        let framing = &conn.framing;
        let mut fast = 0;
        if framing.skip == Skip::Nothing && framing.searched == 0 && session.can_fast_syslog(state)
        {
            fast = session.push_syslog_chunk_fast(
                data,
                framing.max_line_bytes,
                &self.default_service,
                state,
                self.batch_max,
                ready,
            );
        }
        let data = &data[fast..];
        let is_digit = data.first().is_some_and(u8::is_ascii_digit);
        if fast > 0 && !is_digit && memchr(b'\n', data).is_none() {
            if !self.ready.is_empty() {
                let logs = self.session.take_counts(&self.state);
                self.deliver(logs);
            }
            return fast;
        }
        self.marks.keep(0);
        let mut marked = MarkedScan {
            data,
            marks: &mut self.marks,
            on_frame: |frame: LogText<'_>| {
                session.push_syslog_text_at(
                    frame,
                    &self.default_service,
                    state,
                    self.batch_max,
                    &mut now_ns,
                    ready,
                );
            },
        };
        let used = conn.framing.scan(data, 0, usize::MAX, &mut marked);
        conn.framing.searched = 0;
        if !self.ready.is_empty() {
            let logs = self.session.take_counts(&self.state);
            self.deliver(logs);
        }
        fast + used
    }

    fn frames(&mut self, conn: &mut FrameReader) {
        if !self.state.is_active() {
            let mut standard = self.standard.take().unwrap_or_else(|| {
                let tape = EventTape::with_capacity(8 * 1024, 64, 4);
                Box::new((tape, OtlpLogBatchEncoder::new("hallow.source.syslog")))
            });
            conn.frames(|frame| {
                encode_syslog_frame(
                    frame,
                    &self.default_service,
                    &mut standard.0,
                    &mut standard.1,
                );
            });
            self.standard = Some(standard);
            return self.standard_batch(true);
        }
        conn.push_direct(
            &mut self.session,
            &self.default_service,
            &self.state,
            self.batch_max,
            &mut self.ready,
        );
        if !self.ready.is_empty() {
            let logs = self.session.take_counts(&self.state);
            self.deliver(logs);
        }
    }

    fn deliver(&mut self, logs: LogCounts) {
        self.since = std::time::Instant::now();
        let _runtime = self.runtime.enter();
        let mut ready = Vec::new();
        for batch in self.ready.drain(..) {
            match self.state.send_at_once(batch) {
                Ok(sending) => {
                    let mut sending: Sending = Box::pin(sending);
                    let woken = Arc::new(Woken::default());
                    if poll_with(&woken, &mut sending) {
                        self.sending.push((woken, sending));
                    }
                }
                Err(batch) => ready.push(*batch),
            }
        }
        let through_queue = !ready.is_empty();
        let (state, metrics) = (Arc::clone(&self.state), Arc::clone(&self.metrics));
        let runtime_metrics = Arc::clone(&self.ctx.runtime_metrics);
        let (shutdown_rx, waiting) = (self.shutdown_rx.clone(), Arc::clone(&self.waiting));
        waiting.fetch_add(1, Ordering::Relaxed);
        let mut delivery = Box::pin(async move {
            deliver_direct_batches(
                &mut ready,
                logs,
                &state,
                &metrics,
                &runtime_metrics,
                &shutdown_rx,
            )
            .await;
            waiting.fetch_sub(1, Ordering::Relaxed);
        });
        let first_try = delivery
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()));
        if first_try.is_pending() {
            self.runtime.spawn(delivery);
        }
        if through_queue {
            // The batch goes out while it is still in the cache, if its task runs now.
            std::thread::yield_now();
        }
    }

    fn flush(&mut self) {
        self.standard_batch(false);
        if self.session.has_buffered() {
            let logs = self.session.flush_all(&self.state, &mut self.ready);
            self.deliver(logs);
        }
    }
}

/// Whether `sending` is still not over.
#[cfg(all(feature = "own-net", target_os = "linux"))]
fn poll_with(woken: &Arc<Woken>, sending: &mut Sending) -> bool {
    let waker = std::task::Waker::from(Arc::clone(woken));
    let mut cx = std::task::Context::from_waker(&waker);
    sending.as_mut().poll(&mut cx).is_pending()
}

#[cfg(all(feature = "own-net", target_os = "linux"))]
impl NetSyslog {
    fn open(&mut self, _: std::net::SocketAddrV4) -> FrameReader {
        FrameReader::new(self.max_line_bytes)
    }

    fn data(&mut self, conn: &mut FrameReader, mut data: &[u8]) {
        if conn.have > 0 || !conn.rest.is_empty() {
            // First the rest of a log that began in the last packet.
            let end = memchr(b'\n', data).map_or(data.len(), |end| end + 1);
            self.append(conn, &data[..end]);
            self.frames(conn);
            data = &data[end..];
            if conn.have > 0 {
                self.append(conn, data);
                return self.frames(conn);
            }
        }
        // The others straight from the packet.
        let used = self.frames_in(conn, data);
        self.append(conn, &data[used..]);
        if !self.state.is_active() && conn.have > 0 {
            self.frames(conn);
        }
    }

    fn round(&mut self, conn: &mut FrameReader) {
        self.metrics.record_cut("syslog", conn.take_cut());
    }

    fn close(&mut self, mut conn: FrameReader) {
        if conn.have > 0 {
            self.frames(&mut conn);
        }
        let mut last = Vec::new();
        conn.finish(|frame| last.extend_from_slice(frame));
        if !last.is_empty() {
            last.push(b'\n');
            self.append(&mut conn, &last);
            self.frames(&mut conn);
        }
        self.flush();
    }

    fn stopping(&mut self) -> bool {
        self.flush();
        self.takes_more();
        self.sending.is_empty() && self.waiting.load(Ordering::Relaxed) == 0
    }

    fn takes_more(&mut self) -> bool {
        self.calls = self.calls.wrapping_add(1);
        if self
            .sending
            .iter()
            .any(|(woken, _)| woken.0.load(Ordering::Acquire))
        {
            let _runtime = self.runtime.enter();
            self.sending.retain_mut(|(woken, sending)| {
                !woken.0.swap(false, Ordering::AcqRel) || poll_with(woken, sending)
            });
        }
        // (at once, so that nothing read after a reload is masked with the old rules)
        if self.ctx.state_rx.has_changed().unwrap_or(false) {
            self.flush();
            self.state = Arc::clone(&*self.ctx.state_rx.borrow_and_update());
            let pool = Arc::clone(&self.ctx.pools.output_pool);
            self.session = self.state.take_session(Some(pool));
        }
        if self.calls.is_multiple_of(256) && self.since.elapsed() >= self.flush_dur {
            self.since = std::time::Instant::now();
            self.flush();
        }
        if *self.shutdown_rx.borrow() {
            self.flush();
            self.is_drained = self.sending.is_empty() && self.waiting.load(Ordering::Relaxed) == 0;
            return false;
        }
        self.waiting.load(Ordering::Relaxed) == 0
    }
}

/// Reads a stream straight into the buffer that the frames are taken from, so that a message cut
/// off at the end of one read costs a small move instead of a second copy of everything.
struct FrameReader {
    /// Empty while the connection waits.
    buf: ReadBuffer,
    /// Text in `buf`.
    have: usize,
    /// The text while there is no `buf`.
    rest: Vec<u8>,
    framing: Framing,
    shared: SharedBytes,
}

impl FrameReader {
    fn new(max_line_bytes: usize) -> Self {
        Self {
            buf: ReadBuffer::default(),
            have: 0,
            rest: Vec::new(),
            framing: Framing::new(max_line_bytes),
            shared: SharedBytes(0),
        }
    }

    /// Read more. Returns 0 at the end of the stream.
    async fn read<S: AsyncRead + Unpin>(&mut self, stream: &mut S) -> std::io::Result<usize> {
        let n = poll_fn(|cx| {
            self.take_buffer();
            let end = self.buf.text.len().min(self.have + READ_BYTES);
            let mut room = ReadBuf::new(&mut self.buf.text[self.have..end]);
            let done = Pin::new(&mut *stream).poll_read(cx, &mut room);
            let n = room.filled().len();
            if done.is_pending() {
                self.park();
            }
            done.map_ok(|()| n)
        })
        .await?;
        self.have += n;
        Ok(n)
    }

    /// Pass on every complete message.
    fn frames<F: FnMut(&[u8])>(&mut self, mut on_frame: F) {
        let data = &self.buf.text[..self.have];
        let mut scan = |from, hold| self.framing.scan_text(data, from, hold, &mut on_frame);
        let mut used = scan(0, usize::MAX);
        if !self.shared.allows(data.len() - used, self.buf.text.len()) {
            used = scan(used, SMALL_LINE_BYTES);
        }
        self.done(used);
    }

    /// Same as [`Self::frames`], but marks the text and passes the marks on.
    fn marked_frames<F: FnMut(LogText<'_>)>(&mut self, on_frame: F) {
        let data = &self.buf.text[..self.have];
        let mut marked = MarkedScan {
            data,
            marks: &mut self.buf.marks,
            on_frame,
        };
        let mut scan = |from, hold| self.framing.scan(data, from, hold, &mut marked);
        let mut used = scan(0, usize::MAX);
        if !self.shared.allows(data.len() - used, self.buf.text.len()) {
            used = scan(used, SMALL_LINE_BYTES);
        }
        self.done(used);
    }

    /// Direct-path ingestion using the fused batch loop when eligible, with tail fallback.
    fn push_direct(
        &mut self,
        sess: &mut DirectBatchSession,
        default_service: &[u8],
        state: &DirectLogState,
        batch_max: usize,
        ready: &mut Vec<ReadyDirectBatch>,
    ) {
        let mut now_ns = 0;
        let data = &self.buf.text[..self.have];
        if self.framing.skip == Skip::Nothing
            && self.framing.searched == 0
            && !data.first().is_some_and(u8::is_ascii_digit)
            && sess.can_fast_syslog(state)
        {
            let mut used = sess.push_syslog_chunk_fast(
                data,
                self.framing.max_line_bytes,
                default_service,
                state,
                batch_max,
                ready,
            );
            if used < data.len() {
                let tail = &data[used..];
                let mut on_frame = |frame: &[u8]| {
                    sess.push_syslog_text_at(
                        LogText::unmarked(frame),
                        default_service,
                        state,
                        batch_max,
                        &mut now_ns,
                        ready,
                    );
                };
                let mut t = self.framing.scan_text(tail, 0, usize::MAX, &mut on_frame);
                if !self.shared.allows(tail.len() - t, self.buf.text.len()) {
                    t = self
                        .framing
                        .scan_text(tail, t, SMALL_LINE_BYTES, &mut on_frame);
                }
                used += t;
            }
            return self.done(used);
        }
        self.marked_frames(|frame| {
            sess.push_syslog_text_at(frame, default_service, state, batch_max, &mut now_ns, ready);
        });
    }

    /// Drop the first `used` bytes.
    fn done(&mut self, used: usize) {
        self.buf.text.copy_within(used..self.have, 0);
        self.have -= used;
        self.buf.marks.keep(if used == 0 { self.have } else { 0 });
        if used > 0 {
            self.framing.searched = 0;
        }
        if self.have <= SMALL_LINE_BYTES {
            self.shared.give_back();
        }
    }

    /// Have a buffer with room for the next read.
    fn take_buffer(&mut self) {
        if self.buf.text.is_empty() {
            self.buf = READ_BUFFERS
                .with_borrow_mut(Vec::pop)
                .unwrap_or_else(|| ReadBuffer {
                    text: vec![0; READ_BUF_BYTES],
                    marks: ByteMarks::default(),
                });
            self.buf.marks.keep(0);
            self.have = self.rest.len();
            self.buf.text[..self.have].copy_from_slice(&self.rest);
            self.rest = Vec::new();
        } else if self.buf.text.len() < self.have + MIN_ROOM_BYTES {
            self.buf.text.resize(2 * self.have, 0);
        }
    }

    /// Give the buffer back, because the connection may have to wait. One in the middle of a long
    /// message keeps it if possible, since copying that again and again would take long.
    fn park(&mut self) {
        let size = self.buf.text.len();
        if size == 0 || self.have > MAX_REST_BYTES && self.shared.grow(size) {
            return;
        }
        self.rest = self.buf.text[..self.have].to_vec();
        self.have = 0;
        self.shared.give_back();
        let mut buf = std::mem::take(&mut self.buf);
        if size > READ_BUF_BYTES {
            buf.text.truncate(READ_BUF_BYTES);
            buf.text.shrink_to_fit();
            buf.marks = ByteMarks::default();
        }
        // (There is no pool any more when the thread ends.)
        let _ = READ_BUFFERS.try_with(|spare| {
            let mut spare = spare.borrow_mut();
            if spare.len() < SPARE_READ_BUFFERS {
                spare.push(buf);
            }
        });
    }

    /// Messages that were cut since the last call.
    fn take_cut(&mut self) -> u64 {
        std::mem::take(&mut self.framing.cut)
    }

    /// Pass on a last message that has no line end.
    fn finish<F: FnMut(&[u8])>(&mut self, mut on_frame: F) {
        self.take_buffer();
        let last = trim_crlf(&self.buf.text[..self.have]);
        if !last.is_empty() {
            on_frame(last);
        }
        self.have = 0;
    }
}

impl Drop for FrameReader {
    fn drop(&mut self) {
        self.have = 0;
        self.park();
    }
}

/// Length of the header and of the message that it announces. A syslog message starts with `<`, and
/// some senders count JSON. Without one of these the text is a line that starts with a number.
fn parse_octet_count_prefix(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    let mut len = 0usize;
    while i < buf.len() && i < 10 && buf[i].is_ascii_digit() {
        len = len
            .checked_mul(10)?
            .checked_add(usize::from(buf[i] - b'0'))?;
        i += 1;
    }
    let counted = i > 0
        && (1..=MAX_COUNTED_BYTES).contains(&len)
        && buf.get(i) == Some(&b' ')
        && matches!(buf.get(i + 1), Some(b'<' | b'{'));
    counted.then_some((i + 1, len))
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

/// A message keeps this many fields with text, and all of its numbers.
pub(crate) const MAX_SYSLOG_TEXTS: usize = 24;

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
    let _ = parse_syslog_into(tape, ev_idx, line, YEAR_FROM_CLOCK);

    let Some(ev) = tape.event(ev_idx).copied() else {
        return;
    };
    let svc = {
        let s = tape.slice(ev.service);
        if s.is_empty() { default_service } else { s }
    };
    let body = tape.slice(ev.body);
    let mut attr_refs: [(&[u8], &[u8]); MAX_SYSLOG_TEXTS + 4] = [(&[], &[]); MAX_SYSLOG_TEXTS + 4];
    let mut attr_len = 0usize;
    let mut int_keys: [&[u8]; 4] = [&[]; 4];
    let mut int_bufs = [[0u8; 24]; 4];
    let mut int_spans = [(0usize, 0usize); 4];
    let mut int_len = 0usize;
    for (k, v) in tape.iter_fields(ev_idx) {
        match v {
            FieldValue::Str(r) | FieldValue::Json(r) if attr_len < MAX_SYSLOG_TEXTS => {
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
                    if enc.is_full(batch_max) {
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
                    if self.enc.is_full(batch_max)
                        && let Some(pair) = self.enc.finish()
                    {
                        ready.push(pair);
                    }
                });
                self.metrics.record_cut("syslog", self.framer.take_cut());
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
    stop: &mut StreamStop,
) {
    let _ = send_logs_blocking_until_shutdown(
        payload,
        count,
        "syslog_tcp",
        sink,
        metrics,
        &metrics.syslog_events,
        stop,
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
                        if enc.is_full(batch_max) {
                            break;
                        }
                        match sock.try_recv(&mut buf) {
                            Ok(m) if m > 0 => {
                                encode_syslog_frame(&buf[..m], &default_service, &mut tape, &mut enc);
                            }
                            _ => break,
                        }
                    }
                    if enc.is_full(batch_max) {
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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
    // Our own layer has no TLS, and does not open what is only for this machine.
    #[cfg(all(feature = "own-net", target_os = "linux"))]
    let drained: Arc<AtomicUsize> = Arc::default();
    #[cfg(all(feature = "own-net", target_os = "linux"))]
    let mut threads = 0;
    #[cfg(all(feature = "own-net", target_os = "linux"))]
    if let (Some((interface, cores)), Some(ctx), Ok(SocketAddr::V4(address))) =
        (crate::own_net::wanted(), &direct_ctx, listener.local_addr())
        && tls.load().is_none()
        && !address.ip().is_loopback()
    {
        let count = cores.len();
        let config = hnet::Config {
            interface,
            listen: address.port(),
            bind: (!address.ip().is_unspecified()).then(|| *address.ip()),
            cores,
            ports: (61000, 65000),
            most_out: 256,
        };
        let started = hnet::Net::start(config, |_, _| {
            let state = Arc::clone(&*ctx.state_rx.borrow());
            NetSource(Some(NetSyslog {
                session: state.take_session(Some(Arc::clone(&ctx.pools.output_pool))),
                state,
                ctx: ctx.clone(),
                ready: Vec::new(),
                marks: ByteMarks::default(),
                default_service: Arc::clone(&default_service),
                max_line_bytes,
                batch_max,
                flush_dur,
                metrics: Arc::clone(&metrics),
                shutdown_rx: shutdown_rx.clone(),
                runtime: tokio::runtime::Handle::current(),
                waiting: Arc::default(),
                sending: Vec::new(),
                sink: Arc::clone(&sink),
                standard: None,
                is_drained: false,
                drained: Arc::clone(&drained),
                since: std::time::Instant::now(),
                calls: 0,
            }))
        });
        match started {
            Ok(net) => {
                println!("own network layer on, zero copy: {}", net.is_zero_copy);
                threads = count;
                crate::own_net::keep(net);
            }
            Err(e) => println!("own network layer off: {e}"),
        }
    }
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
        #[cfg(all(feature = "own-net", target_os = "linux"))]
        while drained.load(Ordering::Acquire) < threads && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
    logs: LogCounts,
    state: &DirectLogState,
    source_metrics: &Arc<SourceMetrics>,
    runtime_metrics: &Arc<crate::server::RuntimeMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    source_metrics
        .syslog_events
        .fetch_add(logs.received, Ordering::Relaxed);
    hand_over_direct_batches(ready, logs, state, runtime_metrics, shutdown_rx).await;
    persist_direct_batches(ready, state).await;
}

/// Deliver batches, parking `reader`'s buffer only if delivery actually yields on backpressure.
async fn deliver_direct_batches_or_park(
    reader: &mut FrameReader,
    ready: &mut Vec<ReadyDirectBatch>,
    logs: LogCounts,
    state: &DirectLogState,
    source_metrics: &Arc<SourceMetrics>,
    runtime_metrics: &Arc<crate::server::RuntimeMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let mut fut = pin!(deliver_direct_batches(
        ready,
        logs,
        state,
        source_metrics,
        runtime_metrics,
        shutdown_rx,
    ));
    poll_fn(|cx| {
        let done = fut.as_mut().poll(cx);
        if done.is_pending() {
            reader.park();
        }
        done
    })
    .await;
}

/// Resolves when a reload has put another state in place.
pub(super) async fn state_replaced(ctx: Option<&mut DirectLogContext>) {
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
    let _open = OpenStream::new();
    let mut stop = StreamStop::new(shutdown_rx);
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
    let mut direct_session: Option<Box<DirectBatchSession>> = direct_state
        .as_deref()
        .map(|st| st.take_session(output_pool.clone()));
    let mut pending_direct: Vec<ReadyDirectBatch> = Vec::with_capacity(8);
    // Runs only while something is buffered: with thousands of quiet connections, one timer for each
    // would keep a core busy.
    let mut is_due = pin!(tokio::time::sleep(flush_dur));
    let mut waits = false;

    loop {
        let buffered = direct_session
            .as_deref()
            .is_some_and(DirectBatchSession::has_buffered)
            || enc.as_ref().is_some_and(|enc| !enc.is_empty());
        if buffered && !waits {
            is_due
                .as_mut()
                .reset(tokio::time::Instant::now() + flush_dur);
            waits = true;
        }
        // In this order, so that nothing read after a reload is masked with the old rules.
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => break,
            () = state_replaced(direct_ctx.as_mut()) => {
                let Some(ctx) = direct_ctx.as_ref() else {
                    continue;
                };
                if let (Some(old_state), Some(sess)) =
                    (direct_state.as_deref(), direct_session.as_deref_mut())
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
                direct_session = Some(next.take_session(output_pool.clone()));
                direct_state = Some(next);
            }
            () = &mut is_due, if waits => {
                waits = false;
                if let (Some(ctx), Some(dstate), Some(sess)) = (
                    direct_ctx.as_ref(),
                    direct_state.as_deref(),
                    direct_session.as_deref_mut(),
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
                    send_syslog_batch_tcp(payload, count, sink, metrics, &mut stop).await;
                }
            }
            read_res = reader.read(&mut stream) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let use_direct = direct_state
                            .as_deref()
                            .is_some_and(DirectLogState::is_active);

                        if use_direct
                            && let (Some(ctx), Some(dstate), Some(sess)) = (
                                direct_ctx.as_ref(),
                                direct_state.as_deref(),
                                direct_session.as_deref_mut(),
                            )
                        {
                            if let Some(std_enc) = enc.as_mut()
                                && let Some((payload, count)) = std_enc.finish()
                            {
                                send_syslog_batch_tcp(payload, count, sink, metrics, &mut stop)
                                    .await;
                            }
                            reader.push_direct(sess, default_service, dstate, batch_max, &mut pending_direct);
                            if !pending_direct.is_empty() {
                                let recs = sess.take_counts(dstate);
                                deliver_direct_batches_or_park(
                                    &mut reader,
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
                                direct_session.as_deref_mut(),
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
                            reader.frames(|frame| {
                                encode_syslog_frame(frame, default_service, t, e);
                                if e.is_full(batch_max)
                                    && let Some(batch) = e.finish()
                                {
                                    pending_batches.push(batch);
                                }
                            });
                            if !pending_batches.is_empty() {
                                reader.park();
                            }
                            for (payload, count) in pending_batches.drain(..) {
                                send_syslog_batch_tcp(payload, count, sink, metrics, &mut stop)
                                    .await;
                            }
                        }
                        metrics.record_cut("syslog", reader.take_cut());
                    }
                }
            }
        }
    }

    let use_direct = direct_state
        .as_deref()
        .is_some_and(DirectLogState::is_active);
    if use_direct
        && let (Some(ctx), Some(dstate), Some(sess)) = (
            direct_ctx.as_ref(),
            direct_state.as_deref(),
            direct_session.as_deref_mut(),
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
            direct_session.as_deref_mut(),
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
    if let (Some(dstate), Some(sess)) = (direct_state.as_deref(), direct_session.take()) {
        dstate.return_session(sess);
    }
    if let Some(std_enc) = enc.as_mut()
        && let Some((payload, count)) = std_enc.finish()
    {
        send_syslog_batch_tcp(payload, count, sink, metrics, &mut stop).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use bytes::Bytes;
    use futures_util::FutureExt as _;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpStream, UdpSocket};

    /// Streams made of random pieces, received in random amounts.
    #[test]
    fn marked_frames_match_unmarked_frames() {
        const PIECES: [&[u8]; 27] = [
            b"<134>1 2026-04-12T10:00:00.123Z h1 api 1 - - ",
            b"<13>1 2026-04-12T10:00:01Z - - - - [a b=\"c\\\"]\"] ",
            b"<11>Oct 11 22:14:15 host sshd[4]: ",
            b"<34>",
            b"\n",
            b"\r\n",
            b" ",
            b"\t",
            b"@",
            b"%",
            b"a.b+c@example.com",
            b"a%20b@example.com",
            b"bob%40example.org",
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
            let stream: Vec<u8> = (0..200)
                .flat_map(|_| PIECES[random(PIECES.len())].to_vec())
                .collect();
            let (mut plain, mut marked) = (FrameReader::new(256), FrameReader::new(256));
            let mut parks = false;
            let mut rest = stream.as_slice();
            while !rest.is_empty() {
                let (chunk, later) = rest.split_at((1 + random(600)).min(rest.len()));
                rest = later;
                let mut want = Vec::new();
                receive(&mut plain, chunk);
                plain.frames(|frame| want.push(frame.to_vec()));
                let mut got = Vec::new();
                if parks {
                    marked.park();
                }
                parks = !parks;
                receive(&mut marked, chunk);
                marked.marked_frames(|frame| {
                    crate::direct_path::assert_marks_change_nothing(frame, &firewalls[round % 2]);
                    got.push(frame.text().to_vec());
                });
                assert_eq!(got, want);
                messages += got.len();
            }
        }
        assert!(messages > 1000, "{messages}");
    }

    /// Every way of receiving a stream gives the same logs.
    #[test]
    fn long_messages_are_cut_once() {
        let long = "word ".repeat(100);
        let stream = [
            "<1>first\n".to_owned(),
            format!("<2>{long}ann@example.com\n"),
            "200 is how this line starts\n".to_owned(),
            format!("{} <3>{long}", long.len() + 3),
            format!("<4>{}\r\n", "x".repeat(900)),
            "8 <5>a\nb\nc".to_owned(),
            "9 {\"a\":\"b\"}\n".to_owned(),
            format!("<6>{}ann@example.com and more\n", "y".repeat(245)),
            "<7>last\n".to_owned(),
        ]
        .concat();
        for step in [1, 7, 255, 256, 257, stream.len()] {
            let mut reader = FrameReader::new(256);
            let mut framer = SyslogStreamFramer::new(256);
            let (mut got, mut same) = (Vec::new(), Vec::new());
            let mut cut = 0;
            for chunk in stream.as_bytes().chunks(step) {
                receive(&mut reader, chunk);
                reader.marked_frames(|frame| {
                    got.push(String::from_utf8_lossy(frame.text()).into_owned());
                });
                cut += reader.take_cut();
                framer.push_bytes(chunk, |frame| {
                    same.push(String::from_utf8_lossy(frame).into_owned());
                });
            }
            assert_eq!(got, same, "{step}");
            let short: Vec<&str> = got.iter().map(|log| &log[..3]).collect();
            let want = [
                "<1>", "<2>", "200", "<3>", "<4>", "<5>", "{\"a", "<6>", "<7>",
            ];
            assert_eq!(short, want, "{step}");
            assert!(got.iter().all(|log| log.len() <= 256), "{step}");
            assert_eq!(got[1], format!("<2>{}", "word ".repeat(50).trim_end()));
            assert_eq!(got[4].len(), 256);
            assert_eq!(got[5], "<5>a\nb\nc");
            assert_eq!(cut, 4);
        }
    }

    /// Read `chunk` from a connection.
    fn receive(reader: &mut FrameReader, mut chunk: &[u8]) {
        let size = chunk.len();
        let read = reader.read(&mut chunk).now_or_never().unwrap().unwrap();
        assert_eq!(read, size);
    }

    #[test]
    fn readers_share_the_memory_for_long_messages() {
        const LONG: usize = 5 << 20;
        let line = [vec![b'z'; LONG], b"\n".to_vec()].concat();
        let send = |reader: &mut FrameReader| {
            let mut sizes = Vec::new();
            for chunk in line.chunks(MIN_ROOM_BYTES) {
                receive(reader, chunk);
                reader.frames(|frame| sizes.push(frame.len()));
                reader.park();
            }
            sizes
        };
        let mut reader = FrameReader::new(8 << 20);
        assert_eq!(send(&mut reader), [LONG]);
        assert_eq!(reader.shared.0, 0);
        assert!(reader.buf.text.is_empty() && reader.rest.is_empty());

        // Without shared memory a message may still have the size that everyone gets.
        let left = SHARED_READ_BYTES_LEFT.load(Ordering::Relaxed);
        let mut all = SharedBytes(0);
        assert!(all.grow(left.saturating_sub(1024)));
        let mut other = FrameReader::new(8 << 20);
        assert_eq!(send(&mut other), [SMALL_LINE_BYTES]);
        assert_eq!(other.take_cut(), 1);
        all.give_back();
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
        assert_eq!(out_msgs.len(), 3);
        assert!(out_msgs[1].starts_with(b"<134>May"));
        assert_eq!(out_msgs[2], b"999999999 bad");
        out_msgs.truncate(2);

        // Unterminated oversized line gets bounded & flushed cleanly
        let giant = vec![b'x'; 400];
        framer.push_bytes(&giant, |f| out_msgs.push(f.to_vec()));
        assert_eq!(out_msgs.len(), 3);
        assert_eq!(out_msgs[2].len(), 256);
        // Its rest is not a log of its own.
        framer.push_bytes(b"xxxx", |f| out_msgs.push(f.to_vec()));
        framer.push_bytes(b"xxxx\n", |f| out_msgs.push(f.to_vec()));
        assert_eq!(out_msgs.len(), 3);
        assert_eq!(framer.take_cut(), 1);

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
            &mut StreamStop::new(&bp_rx),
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
            &mut StreamStop::new(&bp_rx),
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn frame_reader_push_direct_matches_marked_frames_and_cuts() {
        let mut cfg = crate::config::HallowConfig::default();
        cfg.hot_export.enabled = false;
        cfg.cold_tap.enabled = false;
        cfg.logs.direct_path = true;
        cfg.destinations.enabled = true;
        cfg.destinations
            .destinations
            .push(crate::destinations::DestinationConfig {
                name: "wh".to_owned(),
                kind: crate::destinations::DestinationKind::Webhook,
                endpoint: "http://127.0.0.1:19080/logs".to_owned(),
                signals: vec!["logs".to_owned()],
                ..Default::default()
            });
        let pii_cfg = crate::pii::PiiConfig {
            enabled: true,
            detect_email: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            ..Default::default()
        };
        cfg.pii = pii_cfg.clone();

        let h = "<134>1 2026-04-12T10:00:00Z h1 api 42 - - ";
        let octet = format!("{h}octet user=a@b.co");
        let stream = [
            format!("{h}first user=alice@example.com\n"),
            format!("{h}{} second\r\n", "a".repeat(300)),
            format!(
                "{h}{} oversized line that must be cut at word\n",
                "word ".repeat(140)
            ),
            format!("{} {octet}", octet.len()),
            format!("{h}after octet \"quote\" bob%40example.org\r\r\n"),
            format!("{h}caf\u{e9} end\n"),
            format!("{h}trailing eof without newline"),
        ]
        .concat();

        for step in [1usize, 13, 64, 257, 1024, stream.len()] {
            let make_state = || {
                let pii = Arc::new(crate::pii::PiiFirewall::compile(&pii_cfg).unwrap());
                let pipelines =
                    Arc::new(crate::pipeline::PipelineEngine::for_config(&cfg, None).unwrap());
                let lookups = Arc::new(crate::lookup::LookupRegistry::load(&cfg.lookups).unwrap());
                let router = Arc::new(
                    crate::destinations::DestinationRouter::spawn(&cfg.destinations).unwrap(),
                );
                let patterns = Arc::new(crate::patterns::Patterns::new(&cfg.logs, 1, None));
                let state = DirectLogState::build(
                    &cfg,
                    Arc::clone(&pii),
                    pipelines,
                    lookups,
                    router,
                    crate::direct_path::LogTaps::default(),
                    &patterns,
                );
                (pii, state)
            };
            let (pii_fast, state_fast) = make_state();
            let (pii_slow, state_slow) = make_state();
            let (mut sess_fast, mut sess_slow) = (
                DirectBatchSession::new(&state_fast),
                DirectBatchSession::new(&state_slow),
            );
            let (mut r_fast, mut r_slow) = (FrameReader::new(512), FrameReader::new(512));
            let (mut out_fast, mut out_slow) = (Vec::new(), Vec::new());
            let (mut cut_fast, mut cut_slow) = (0u64, 0u64);

            for chunk in stream.as_bytes().chunks(step) {
                receive(&mut r_fast, chunk);
                r_fast.push_direct(&mut sess_fast, b"syslog", &state_fast, 256, &mut out_fast);
                cut_fast += r_fast.take_cut();

                receive(&mut r_slow, chunk);
                let mut now_ns = 0;
                r_slow.marked_frames(|frame| {
                    sess_slow.push_syslog_text_at(
                        frame,
                        b"syslog",
                        &state_slow,
                        256,
                        &mut now_ns,
                        &mut out_slow,
                    );
                });
                cut_slow += r_slow.take_cut();
            }
            r_fast.finish(|frame| {
                sess_fast.push_syslog_frame(frame, b"syslog", &state_fast, 256, &mut out_fast);
            });
            r_slow.finish(|frame| {
                sess_slow.push_syslog_frame(frame, b"syslog", &state_slow, 256, &mut out_slow);
            });
            let c_fast = sess_fast.flush_all(&state_fast, &mut out_fast);
            let c_slow = sess_slow.flush_all(&state_slow, &mut out_slow);

            assert_eq!(cut_fast, cut_slow, "step={step}");
            assert_eq!(cut_fast, 1, "step={step}");
            assert_eq!(c_fast, c_slow, "step={step}");
            assert_eq!(out_fast.len(), out_slow.len(), "step={step}");
            for (f, s) in out_fast.iter().zip(&out_slow) {
                assert_eq!(f.batch.body, s.batch.body, "step={step}");
                assert_eq!(f.batch.event_count, s.batch.event_count, "step={step}");
            }
            assert_eq!(
                pii_fast.metrics().events_scanned.load(Ordering::Relaxed),
                pii_slow.metrics().events_scanned.load(Ordering::Relaxed),
                "step={step}"
            );
            assert_eq!(
                pii_fast.metrics().fields_scanned.load(Ordering::Relaxed),
                pii_slow.metrics().fields_scanned.load(Ordering::Relaxed),
                "step={step}"
            );
            assert_eq!(
                pii_fast.metrics().redactions_total.load(Ordering::Relaxed),
                pii_slow.metrics().redactions_total.load(Ordering::Relaxed),
                "step={step}"
            );
        }
    }
}
