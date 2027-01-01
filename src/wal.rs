//! Zero-dependency, `#![forbid(unsafe_code)]`, bounded CRC-32 segmented disk Write-Ahead Log
//! so kept error traces, metrics, and log summaries survive downstream vendor outages
//! and pod restarts without violating Hallow's OOM-proof or disk-bounded guarantees.

use crate::config::LogLevel;
use crate::destinations::compress_outbound;
use crate::exporter::{ExportJob, ExportKind};
use crate::obslog::{RateLimitedLog, log_event};
use bytes::Bytes;
use flate2::Crc;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::watch;

const WAL_MAGIC: [u8; 4] = *b"HWL1";
const WAL_MAGIC_V2: [u8; 4] = *b"HWL2";
/// Versions before 0.29 cannot read these.
const WAL_MAGIC_V3: [u8; 4] = *b"HWL3";
const PROGRESS_MAGIC: [u8; 4] = *b"HWP1";
const FRAME_HEADER_LEN: usize = 20;
const FRAME_HEADER_LEN_V2: usize = 28;
const FRAME_HEADER_LEN_V3: usize = 32;
/// How the payload of an `HWL3` frame is compressed.
const CODEC_ZSTD: u8 = 1;
const PROGRESS_FILE_LEN: usize = 16;
const MAX_FRAME_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// A single CRC-verified WAL record carrying an [`ExportJob`] and its optional stable `batch_uid`
/// (`0` for legacy `HWL1` frames).
#[derive(Debug, Clone)]
pub struct WalFrame {
    pub job: ExportJob,
    pub batch_uid: u64,
}

impl WalFrame {
    /// The frames in the bytes of a segment, up to the first that is damaged.
    pub(crate) fn all_of(segment: &[u8]) -> Vec<Self> {
        decode_frames(&Bytes::copy_from_slice(segment)).0
    }
}

/// An [`ExportJob`] in the form that goes to the disk.
#[derive(Debug)]
pub(crate) struct Frame {
    header: Vec<u8>,
    payload: Bytes,
    /// Its size on the disk if it were not compressed.
    raw_bytes: usize,
    item_count: usize,
}

impl Frame {
    /// Every version can read it.
    pub(crate) fn plain(job: &ExportJob, batch_uid: u64) -> Self {
        let (kind, items, payload) = (job.kind, job.item_count, &job.payload);
        let header = if batch_uid == 0 {
            encode_frame_header(kind, items, payload).to_vec()
        } else {
            encode_frame_header_v2(kind, items, batch_uid, payload).to_vec()
        };
        Self {
            raw_bytes: header.len() + payload.len(),
            header,
            payload: payload.clone(),
            item_count: items,
        }
    }

    /// Takes several times less room for text.
    pub(crate) fn compressed(job: &ExportJob, batch_uid: u64) -> Self {
        let raw = &job.payload;
        if raw.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Self::plain(job, batch_uid);
        }
        let (packed, codec) = compress_outbound("zstd", raw.clone());
        if codec.is_none() || packed.len() >= raw.len() {
            return Self::plain(job, batch_uid);
        }
        let header = encode_frame_header_v3(job, batch_uid, &packed);
        Self {
            header: header.to_vec(),
            payload: packed,
            raw_bytes: FRAME_HEADER_LEN_V3 + raw.len(),
            item_count: job.item_count,
        }
    }

    const fn len(&self) -> usize {
        self.header.len() + self.payload.len()
    }
}

/// Lock-free WAL counters published on `/metrics`.
#[derive(Debug, Default)]
pub struct WalMetrics {
    pub spilled_batches: AtomicU64,
    pub replayed_batches: AtomicU64,
    pub evicted_segments: AtomicU64,
    pub corrupt_records: AtomicU64,
    pub disk_bytes: AtomicU64,
}

impl WalMetrics {
    /// Render WAL metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 5] = [
            ("hallow_wal_spilled_batches_total", &self.spilled_batches),
            ("hallow_wal_replayed_batches_total", &self.replayed_batches),
            ("hallow_wal_evicted_segments_total", &self.evicted_segments),
            ("hallow_wal_corrupt_records_total", &self.corrupt_records),
            ("hallow_wal_disk_bytes", &self.disk_bytes),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

#[derive(Debug)]
struct ActiveWriter {
    seg_id: u64,
    file: Arc<File>,
    bytes: u64,
    /// The same without compression, so that a segment read back into memory has the usual size.
    raw_bytes: u64,
}

/// What is known of a segment on the disk.
#[derive(Debug, Default)]
struct Segment {
    bytes: u64,
    raw_bytes: u64,
    /// `0` for one of an earlier run that was not read yet. The same goes for `events`.
    frames: u64,
    events: u64,
    /// So many of its first frames have arrived, and are not sent again after a restart either.
    progress: usize,
    /// Others that have arrived.
    arrived: BTreeSet<usize>,
    /// Somebody sends it, see [`DiskWal::take_oldest`].
    is_taken: bool,
}

/// A segment for one sender alone, until it is given back or deleted.
#[derive(Debug)]
pub(crate) struct TakenSegment {
    pub(crate) id: u64,
    pub(crate) progress: usize,
    pub(crate) arrived: BTreeSet<usize>,
    path: PathBuf,
}

/// What is in a segment.
#[derive(Debug)]
pub(crate) struct SegmentFrames {
    /// Those that still have to be sent, with their place in the segment.
    pub(crate) left: Vec<(usize, WalFrame)>,
    pub(crate) total: usize,
    corrupt: u64,
}

impl TakenSegment {
    /// Reads megabytes, so nobody should wait for this with the queue locked. `None` if the file is
    /// gone.
    pub(crate) fn read(&self) -> io::Result<Option<SegmentFrames>> {
        let raw = match fs::read(&self.path) {
            Ok(raw) => Bytes::from(raw),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let (frames, corrupt) = decode_frames(&raw);
        let total = frames.len();
        let is_left = |i: usize| i >= self.progress && !self.arrived.contains(&i);
        let left = frames.into_iter().enumerate().filter(|(i, _)| is_left(*i));
        Ok(Some(SegmentFrames {
            left: left.collect(),
            total,
            corrupt,
        }))
    }
}

/// Policy governing what [`DiskWal`] does when appending a frame would exceed `max_disk_bytes`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WalFullPolicy {
    /// Evict the oldest segment(s) to stay within `max_disk_bytes` (used by `on_backpressure = "drop"`).
    #[default]
    EvictOldest,
    /// Refuse the append with [`WalAppendError::DiskFull`] and never delete already-accepted segments
    /// (used by `on_backpressure = "block"`).
    RejectWhenFull,
    /// Persist already-accepted shutdown/in-flight overflow frames even if disk usage temporarily
    /// exceeds `max_disk_bytes`, without deleting any existing segments so everything replays on restart.
    AllowOverflow,
}

/// Statistics returned when a WAL append succeeds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalAppendStats {
    pub evicted_segments: u64,
    pub evicted_events: u64,
    /// The number of this append, see [`WalSync::wait`].
    pub append: u64,
}

/// Failure modes for [`DiskWal::append_with_policy`].
#[derive(Debug)]
pub enum WalAppendError {
    /// WAL is at `max_disk_bytes` under [`WalFullPolicy::RejectWhenFull`]; no data was deleted.
    DiskFull,
    /// Underlying filesystem I/O or frame-size validation error.
    Io(io::Error),
}

impl From<io::Error> for WalAppendError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

static FLUSH_LOG: RateLimitedLog = RateLimitedLog::new();

/// Brings what was appended safely to the disk. That takes milliseconds, so one flush serves all
/// that wait for it, and nobody has to hold the lock of the queue meanwhile.
#[derive(Debug)]
pub struct WalSync {
    pending: Mutex<PendingSync>,
    /// Held by the one that flushes.
    turn: Mutex<()>,
    /// Appends that are safely on the disk.
    synced: watch::Sender<u64>,
}

#[derive(Debug, Default)]
struct PendingSync {
    appended: u64,
    /// The last append that a failed flush may have lost.
    failed: u64,
    /// Files with appends that are not flushed.
    files: Vec<Arc<File>>,
    /// The file of the last failed flush. What follows in it cannot be read after a crash.
    broken: Option<Arc<File>>,
    is_running: bool,
}

impl WalSync {
    fn new() -> Self {
        Self {
            pending: Mutex::default(),
            turn: Mutex::default(),
            synced: watch::Sender::new(0),
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, PendingSync> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns the number of the append.
    fn appended(&self, file: &Arc<File>) -> u64 {
        let mut pending = self.pending();
        pending.appended += 1;
        let is = |other: &Arc<File>| Arc::ptr_eq(other, file);
        if pending.broken.as_ref().is_some_and(is) {
            pending.failed = pending.appended;
        } else if !pending.files.last().is_some_and(is) {
            pending.files.push(Arc::clone(file));
        }
        pending.appended
    }

    fn is_broken(&self, file: &Arc<File>) -> bool {
        let broken = &self.pending().broken;
        broken.as_ref().is_some_and(|b| Arc::ptr_eq(b, file))
    }

    /// Flush what was appended so far. Returns whether this append is safely on the disk.
    pub fn flush(&self, append: u64) -> bool {
        self.flush_all();
        append > self.pending().failed
    }

    fn flush_all(&self) {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        let (appended, files) = {
            let mut pending = self.pending();
            (pending.appended, std::mem::take(&mut pending.files))
        };
        for file in files {
            if let Err(err) = file.sync_data() {
                let error = err.to_string();
                FLUSH_LOG.emit(LogLevel::Error, "wal_flush_failed", &[("error", &error)]);
                let mut pending = self.pending();
                pending.failed = pending.appended;
                pending.broken = Some(file);
            }
        }
        self.synced.send_replace(appended);
    }

    /// Wait until this append is safely on the disk. Returns `false` if that failed.
    pub async fn wait(self: Arc<Self>, append: u64) -> bool {
        let mut synced = self.synced.subscribe();
        let is_running = {
            let mut pending = self.pending();
            if append <= pending.failed || *synced.borrow() >= append {
                return append > pending.failed;
            }
            std::mem::replace(&mut pending.is_running, true)
        };
        if !is_running {
            let sync = Arc::clone(&self);
            tokio::task::spawn_blocking(move || sync.run());
        }
        synced.wait_for(|synced| *synced >= append).await.is_ok() && append > self.pending().failed
    }

    /// Flush until nothing is left.
    fn run(&self) {
        loop {
            self.flush_all();
            let mut pending = self.pending();
            if pending.files.is_empty() {
                pending.is_running = false;
                return;
            }
        }
    }
}

/// Bounded CRC-32 segmented disk queue owned exclusively by one per-signal exporter worker.
#[derive(Debug)]
pub struct DiskWal {
    dir: PathBuf,
    max_disk_bytes: u64,
    segment_bytes: u64,
    /// Set if what is appended has to survive a crash of the machine.
    sync: Option<Arc<WalSync>>,
    full_policy: WalFullPolicy,
    next_seg_id: u64,
    /// All segments on the disk, the oldest first.
    segments: BTreeMap<u64, Segment>,
    total_bytes: u64,
    active: Option<ActiveWriter>,
    metrics: Arc<WalMetrics>,
}

impl DiskWal {
    /// Open or create a WAL directory, recovering any existing `seg-*.wal` segments across restarts.
    ///
    /// Uses relaxed durability (`fsync_on_write = false`). Use [`Self::open_with_options`]
    /// to enable per-append `sync_data` durability.
    ///
    /// # Errors
    /// Returns `io::Error` if the directory cannot be created or listed.
    pub fn open(
        dir: PathBuf,
        max_disk_bytes: u64,
        segment_bytes: u64,
        metrics: Arc<WalMetrics>,
    ) -> io::Result<Self> {
        Self::open_with_options(dir, max_disk_bytes, segment_bytes, false, metrics)
    }

    /// Open or create a WAL directory with explicit durability options, recovering any
    /// existing `seg-*.wal` segments across restarts (defaults to [`WalFullPolicy::EvictOldest`]).
    ///
    /// # Errors
    /// Returns `io::Error` if the directory cannot be created or listed.
    pub fn open_with_options(
        dir: PathBuf,
        max_disk_bytes: u64,
        segment_bytes: u64,
        fsync_on_write: bool,
        metrics: Arc<WalMetrics>,
    ) -> io::Result<Self> {
        Self::open_with_policy(
            dir,
            max_disk_bytes,
            segment_bytes,
            fsync_on_write,
            WalFullPolicy::EvictOldest,
            metrics,
        )
    }

    /// Open or create a WAL directory with explicit durability and full-disk eviction policy,
    /// recovering any existing `seg-*.wal` segments across restarts.
    ///
    /// # Errors
    /// Returns `io::Error` if the directory cannot be created or listed.
    pub fn open_with_policy(
        dir: PathBuf,
        max_disk_bytes: u64,
        segment_bytes: u64,
        fsync_on_write: bool,
        full_policy: WalFullPolicy,
        metrics: Arc<WalMetrics>,
    ) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;

        let mut segments: BTreeMap<u64, Segment> = BTreeMap::new();
        let mut raw_progress: Vec<(u64, PathBuf)> = Vec::new();
        let mut total_bytes = 0u64;
        let mut max_id = 0u64;

        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(seg_id) = parse_segment_id(&path) {
                let len = entry.metadata().map_or(0, |m| m.len());
                if len == 0 {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                let segment = Segment {
                    bytes: len,
                    raw_bytes: len,
                    ..Segment::default()
                };
                segments.insert(seg_id, segment);
                total_bytes = total_bytes.saturating_add(len);
                max_id = max_id.max(seg_id);
            } else if let Some(seg_id) = parse_progress_segment_id(&path) {
                raw_progress.push((seg_id, path));
            } else if is_temp_progress_file(&path) {
                let _ = fs::remove_file(&path);
            }
        }

        for (seg_id, path) in raw_progress {
            let Some(segment) = segments.get_mut(&seg_id) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            if let Ok(bytes) = fs::read(&path)
                && let Some(completed) = decode_progress_file(&bytes)
            {
                segment.progress = completed;
            } else {
                // Corrupt progress sidecar: discard and fall back to frame 0 (at-least-once).
                let _ = fs::remove_file(&path);
            }
        }

        metrics.disk_bytes.fetch_add(total_bytes, Ordering::Relaxed);

        let max_disk = max_disk_bytes.max(64 * 1024);
        let mut wal = Self {
            dir,
            max_disk_bytes: max_disk,
            segment_bytes: segment_bytes.clamp(4 * 1024, max_disk),
            sync: fsync_on_write.then(|| Arc::new(WalSync::new())),
            full_policy,
            next_seg_id: max_id.saturating_add(1),
            segments,
            total_bytes,
            active: None,
            metrics,
        };
        if full_policy == WalFullPolicy::EvictOldest {
            let _ = wal.enforce_disk_budget(0);
        }
        Ok(wal)
    }

    /// Returns `true` if one or more buffered segments await replay.
    #[inline]
    pub fn has_pending(&self) -> bool {
        !self.segments.is_empty()
    }

    /// Current bytes held by this WAL on disk.
    #[inline]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// The oldest and the newest segment on disk.
    pub fn segment_ids(&self) -> Option<(u64, u64)> {
        let mut ids = self.segments.keys();
        let oldest = *ids.next()?;
        Some((oldest, ids.next_back().copied().unwrap_or(oldest)))
    }

    /// All segments on disk, the oldest first.
    pub(crate) fn segments(&self) -> impl Iterator<Item = u64> {
        self.segments.keys().copied()
    }

    /// Change the limits, and whether what is appended has to survive a crash of the machine.
    pub(crate) fn set_limits(&mut self, max_disk_bytes: u64, segment_bytes: u64, flushes: bool) {
        self.max_disk_bytes = max_disk_bytes.max(64 * 1024);
        self.segment_bytes = segment_bytes.clamp(4 * 1024, self.max_disk_bytes);
        if flushes != self.sync.is_some() {
            self.seal_active();
            self.sync = flushes.then(|| Arc::new(WalSync::new()));
        }
    }

    /// The oldest segment that nobody sends.
    pub(crate) fn oldest_waiting(&self) -> Option<u64> {
        let mut segments = self.segments.iter();
        Some(*segments.find(|(_, segment)| !segment.is_taken)?.0)
    }

    /// Whether what nobody sends yet has at least so many bytes or events, or fills a segment.
    pub(crate) fn has_batch(&self, bytes: u64, events: u64) -> bool {
        let bytes = bytes.min(self.segment_bytes).min(self.max_disk_bytes / 2);
        let (mut has_bytes, mut has_events) = (0, 0);
        self.segments.values().any(|segment| {
            if !segment.is_taken {
                has_bytes += segment.raw_bytes;
                has_events += segment.events;
            }
            has_bytes >= bytes || has_events >= events
        })
    }

    /// Configured maximum disk capacity in bytes.
    #[inline]
    pub const fn max_disk_bytes(&self) -> u64 {
        self.max_disk_bytes
    }

    /// Whether there is no room at all.
    #[inline]
    pub(crate) const fn is_full(&self) -> bool {
        self.total_bytes >= self.max_disk_bytes
    }

    /// Returns `true` if appending `incoming_bytes` would exceed `max_disk_bytes`.
    #[inline]
    pub const fn is_full_for(&self, incoming_bytes: u64) -> bool {
        self.total_bytes.saturating_add(incoming_bytes) > self.max_disk_bytes
    }

    /// Append one failed/spilled [`ExportJob`] framed with magic + CRC-32 to disk.
    ///
    /// Automatically rotates segments at `segment_bytes` and evicts the oldest segment(s)
    /// whenever appending would exceed `max_disk_bytes` (physically disk-full-proof).
    ///
    /// # Errors
    /// Returns `io::Error` if writing to disk fails.
    pub fn append(&mut self, job: &ExportJob) -> io::Result<()> {
        self.append_with_uid(job, 0)
    }

    /// Append one [`ExportJob`] together with a stable `batch_uid` (`HWL2` when `batch_uid != 0`,
    /// or backwards-compatible `HWL1` when `batch_uid == 0`) so retries and crash replays
    /// regenerate identical per-event IDs.
    ///
    /// # Errors
    /// Returns `io::Error` if writing to disk fails.
    pub fn append_with_uid(&mut self, job: &ExportJob, batch_uid: u64) -> io::Result<()> {
        match self.append_with_policy(job, batch_uid, self.full_policy) {
            Ok(_) => Ok(()),
            Err(WalAppendError::DiskFull) => Err(io::Error::other("WAL disk budget exhausted")),
            Err(WalAppendError::Io(e)) => Err(e),
        }
    }

    /// Append one [`ExportJob`] using an explicit [`WalFullPolicy`], returning exact
    /// evicted segment/event counts under [`WalFullPolicy::EvictOldest`] or
    /// [`WalAppendError::DiskFull`] without deleting any accepted data under
    /// [`WalFullPolicy::RejectWhenFull`].
    ///
    /// # Errors
    /// Returns [`WalAppendError::DiskFull`] if full under `RejectWhenFull`, or
    /// [`WalAppendError::Io`] on I/O or frame-size error.
    pub fn append_with_policy(
        &mut self,
        job: &ExportJob,
        batch_uid: u64,
        policy: WalFullPolicy,
    ) -> Result<WalAppendStats, WalAppendError> {
        self.append_frame(&Frame::plain(job, batch_uid), policy)
    }

    /// The same for a frame that was made without the lock.
    pub(crate) fn append_frame(
        &mut self,
        frame: &Frame,
        policy: WalFullPolicy,
    ) -> Result<WalAppendStats, WalAppendError> {
        if frame.payload.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(WalAppendError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WAL payload exceeds 64MiB frame limit",
            )));
        }
        let frame_len = frame.len() as u64;
        let raw_len = frame.raw_bytes as u64;
        if policy != WalFullPolicy::AllowOverflow && frame_len > self.max_disk_bytes {
            return Err(WalAppendError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WAL frame exceeds max_disk_bytes ceiling",
            )));
        }

        let (evicted_segments, evicted_events) = match policy {
            WalFullPolicy::RejectWhenFull => {
                if self.is_full_for(frame_len) {
                    return Err(WalAppendError::DiskFull);
                }
                (0, 0)
            }
            WalFullPolicy::AllowOverflow => (0, 0),
            WalFullPolicy::EvictOldest => {
                // Rotate active segment before evicting so active segment isn't partially truncated.
                if let Some(ref act) = self.active
                    && act.bytes > 0
                    && act.raw_bytes.saturating_add(raw_len) > self.segment_bytes
                {
                    self.seal_active();
                }
                self.enforce_disk_budget(frame_len)
            }
        };

        // Rotate active segment if adding this frame would exceed target segment_bytes.
        if let Some(ref act) = self.active
            && act.bytes > 0
            && (act.raw_bytes.saturating_add(raw_len) > self.segment_bytes
                || self.sync.as_ref().is_some_and(|s| s.is_broken(&act.file)))
        {
            self.seal_active();
        }

        if self.active.is_none() {
            let seg_id = self.next_seg_id;
            self.next_seg_id = self.next_seg_id.saturating_add(1);
            let path = self.segment_path(seg_id);
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            if self.sync.is_some() {
                sync_folder(&self.dir)?;
            }
            self.segments.insert(seg_id, Segment::default());
            self.active = Some(ActiveWriter {
                seg_id,
                file: Arc::new(file),
                bytes: 0,
                raw_bytes: 0,
            });
        }

        let mut append = 0;
        if let Some(ref mut act) = self.active {
            let mut file: &File = &act.file;
            let written = file.write_all(&frame.header);
            if let Err(err) = written.and_then(|()| file.write_all(&frame.payload)) {
                // Nothing after half a frame could be read.
                let _ = file.set_len(act.bytes);
                let empty = (act.bytes == 0).then_some(act.seg_id);
                self.seal_active();
                if let Some(seg_id) = empty {
                    self.segments.remove(&seg_id);
                    let _ = fs::remove_file(self.segment_path(seg_id));
                }
                return Err(err.into());
            }
            if let Some(sync) = &self.sync {
                append = sync.appended(&act.file);
            }
            act.bytes = act.bytes.saturating_add(frame_len);
            act.raw_bytes = act.raw_bytes.saturating_add(raw_len);
            if let Some(segment) = self.segments.get_mut(&act.seg_id) {
                segment.bytes = act.bytes;
                segment.raw_bytes = act.raw_bytes;
                segment.frames += 1;
                segment.events += frame.item_count.max(1) as u64;
            }
            self.total_bytes = self.total_bytes.saturating_add(frame_len);
            self.metrics
                .disk_bytes
                .fetch_add(frame_len, Ordering::Relaxed);
            self.metrics.spilled_batches.fetch_add(1, Ordering::Relaxed);
        }

        Ok(WalAppendStats {
            evicted_segments,
            evicted_events,
            append,
        })
    }

    /// Seal the active segment writer if it has buffered bytes so it becomes immediately
    /// readable without waiting for `segment_bytes` to fill.
    pub fn seal_if_nonempty(&mut self) {
        if self.active.as_ref().is_some_and(|act| act.bytes > 0) {
            self.seal_active();
        }
    }

    /// Give the oldest segment that nobody sends to one sender. It has to be read then, see
    /// [`TakenSegment::read`], and given back or deleted in the end.
    pub(crate) fn take_oldest(&mut self) -> Option<TakenSegment> {
        let id = self.oldest_waiting()?;
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.seg_id == id)
        {
            self.seal_active();
        }
        let path = self.segment_path(id);
        let segment = self.segments.get_mut(&id)?;
        segment.is_taken = true;
        Some(TakenSegment {
            id,
            progress: segment.progress,
            arrived: segment.arrived.clone(),
            path,
        })
    }

    /// What was found in a segment that was taken.
    pub(crate) fn note_frames(&mut self, seg_id: u64, frames: &SegmentFrames) {
        self.note_damage(seg_id, frames.corrupt, frames.total);
        if let Some(segment) = self.segments.get_mut(&seg_id) {
            segment.frames = frames.total as u64;
        }
    }

    /// Says that a part of a segment cannot be read, as after a crash or on a broken disk.
    fn note_damage(&self, seg_id: u64, places: u64, readable: usize) {
        if places == 0 {
            return;
        }
        self.metrics
            .corrupt_records
            .fetch_add(places, Ordering::Relaxed);
        log_event(
            LogLevel::Error,
            "wal_segment_damaged",
            &[
                ("file", &self.segment_path(seg_id).display().to_string()),
                ("damaged_places", &places.to_string()),
                ("readable_batches", &readable.to_string()),
            ],
        );
    }

    /// Others may take the segment again. The `arrived` frames are not sent again.
    pub(crate) fn give_back(&mut self, seg_id: u64, arrived: BTreeSet<usize>) {
        if let Some(segment) = self.segments.get_mut(&seg_id) {
            segment.is_taken = false;
            segment.arrived = arrived;
        }
    }

    /// Atomically persist replay progress (`completed_frames` frames finished) for `seg_id`
    /// so a downstream outage or `SIGKILL` mid-segment resumes from frame `completed_frames`
    /// instead of resending earlier frames in the same segment.
    ///
    /// # Errors
    /// Returns `io::Error` if writing or renaming the `.progress` sidecar fails.
    pub fn checkpoint_segment_progress(
        &mut self,
        seg_id: u64,
        completed_frames: usize,
    ) -> io::Result<()> {
        let Some(prev) = self.segments.get(&seg_id).map(|s| s.progress) else {
            return Ok(());
        };
        if completed_frames <= prev {
            return Ok(());
        }
        let tmp_path = self.progress_tmp_path(seg_id);
        let final_path = self.progress_path(seg_id);
        let encoded = encode_progress_file(completed_frames);
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            // Without a flush. If a crash of the machine loses it, some logs are sent twice.
            f.write_all(&encoded)?;
        }
        fs::rename(&tmp_path, &final_path)?;
        if let Some(segment) = self.segments.get_mut(&seg_id) {
            segment.progress = completed_frames;
        }
        let delta = u64::try_from(completed_frames.saturating_sub(prev)).unwrap_or(u64::MAX);
        self.metrics
            .replayed_batches
            .fetch_add(delta, Ordering::Relaxed);
        Ok(())
    }

    /// Acknowledge and delete `seg_id` only after upstream delivery succeeds, reclaiming
    /// disk accounting and advancing `replayed_batches`.
    ///
    /// # Errors
    /// Returns `io::Error` if removing the segment file fails for a reason other than `NotFound`.
    pub fn ack_segment(&mut self, seg_id: u64) -> io::Result<()> {
        if self.active.as_ref().is_some_and(|a| a.seg_id == seg_id) {
            self.seal_active();
        }
        let path = self.segment_path(seg_id);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        self.remove_progress_files(seg_id);
        let remaining = self.segments.get(&seg_id).map_or(0, |segment| {
            segment
                .frames
                .max(1)
                .saturating_sub(segment.progress as u64)
        });
        self.remove_segment_bookkeeping(seg_id);
        self.metrics
            .replayed_batches
            .fetch_add(remaining, Ordering::Relaxed);
        Ok(())
    }

    /// Seal active writer and read every CRC-verified record from the oldest pending segment.
    ///
    /// Corrupt or truncated trailing bytes increment `wal_corrupt_records_total` and stop
    /// scanning that segment cleanly without panicking or stalling replay.
    ///
    /// # Errors
    /// Returns `io::Error` if reading the segment file fails.
    pub fn read_oldest_segment(&mut self) -> io::Result<Option<(u64, Vec<ExportJob>)>> {
        let Some(&oldest_id) = self.segments.keys().next() else {
            return Ok(None);
        };
        // If oldest segment is currently open for writing, seal it cleanly first.
        if self.active.as_ref().is_some_and(|a| a.seg_id == oldest_id) {
            self.seal_active();
        }

        let path = self.segment_path(oldest_id);
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.remove_segment_bookkeeping(oldest_id);
                return Ok(None);
            }
            Err(err) => return Err(err),
        };

        let (jobs, corrupt) = decode_segment_frames(&raw);
        self.note_damage(oldest_id, corrupt, jobs.len());
        if let Some(segment) = self.segments.get_mut(&oldest_id) {
            segment.frames = jobs.len() as u64;
        }
        Ok(Some((oldest_id, jobs)))
    }

    /// How many frames of a segment have arrived already.
    pub(crate) fn progress_of(&self, seg_id: u64) -> usize {
        self.segments.get(&seg_id).map_or(0, |s| s.progress)
    }

    /// Delete a fully replayed (or empty corrupt) segment and reclaim its disk accounting.
    pub fn commit_segment(&mut self, seg_id: u64) {
        if self.active.as_ref().is_some_and(|a| a.seg_id == seg_id) {
            self.seal_active();
        }
        let path = self.segment_path(seg_id);
        let _ = fs::remove_file(path);
        self.remove_progress_files(seg_id);
        self.remove_segment_bookkeeping(seg_id);
    }

    fn seal_active(&mut self) {
        self.active = None;
    }

    /// Brings what was appended safely to the disk, if that is asked for.
    pub fn sync(&self) -> Option<Arc<WalSync>> {
        self.sync.clone()
    }

    fn count_remaining_events_in_segment(&self, seg_id: u64) -> u64 {
        let Some(segment) = self.segments.get(&seg_id) else {
            return 1;
        };
        let completed = segment.progress;
        if completed == 0 && segment.arrived.is_empty() && segment.events > 0 {
            return segment.events;
        }
        let Ok(raw) = fs::read(self.segment_path(seg_id)) else {
            return segment.events.max(1);
        };
        let (frames, _) = decode_segment_frames(&raw);
        let sum: u64 = frames
            .into_iter()
            .enumerate()
            .filter(|(i, _)| *i >= completed && !segment.arrived.contains(i))
            .map(|(_, f)| u64::try_from(f.item_count.max(1)).unwrap_or(u64::MAX))
            .fold(0u64, u64::saturating_add);
        sum.max(1)
    }

    fn enforce_disk_budget(&mut self, incoming_bytes: u64) -> (u64, u64) {
        let mut evicted_segments = 0u64;
        let mut evicted_events = 0u64;
        while self.total_bytes.saturating_add(incoming_bytes) > self.max_disk_bytes {
            // One that is on its way may well arrive.
            let oldest = || self.segments.keys().next().copied();
            let Some(oldest_id) = self.oldest_waiting().or_else(oldest) else {
                break;
            };
            if self.active.as_ref().is_some_and(|a| a.seg_id == oldest_id) {
                self.seal_active();
            }
            let ev = self.count_remaining_events_in_segment(oldest_id);
            let path = self.segment_path(oldest_id);
            let _ = fs::remove_file(path);
            self.remove_progress_files(oldest_id);
            self.remove_segment_bookkeeping(oldest_id);
            self.metrics
                .evicted_segments
                .fetch_add(1, Ordering::Relaxed);
            evicted_segments = evicted_segments.saturating_add(1);
            evicted_events = evicted_events.saturating_add(ev);
        }
        (evicted_segments, evicted_events)
    }

    fn remove_segment_bookkeeping(&mut self, seg_id: u64) {
        if let Some(Segment { bytes: sz, .. }) = self.segments.remove(&seg_id) {
            self.total_bytes = self.total_bytes.saturating_sub(sz);
            // Saturating atomic subtraction on global disk_bytes gauge.
            let _ =
                self.metrics
                    .disk_bytes
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        Some(cur.saturating_sub(sz))
                    });
        }
    }

    pub(crate) fn segment_path(&self, seg_id: u64) -> PathBuf {
        self.dir.join(format!("seg-{seg_id:016}.wal"))
    }

    fn progress_path(&self, seg_id: u64) -> PathBuf {
        self.dir.join(format!("seg-{seg_id:016}.progress"))
    }

    fn progress_tmp_path(&self, seg_id: u64) -> PathBuf {
        self.dir.join(format!("seg-{seg_id:016}.progress.tmp"))
    }

    fn remove_progress_files(&self, seg_id: u64) {
        let _ = fs::remove_file(self.progress_path(seg_id));
        let _ = fs::remove_file(self.progress_tmp_path(seg_id));
    }
}

fn parse_segment_id(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix("seg-")?.strip_suffix(".wal")?;
    rest.parse::<u64>().ok()
}

fn parse_progress_segment_id(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix("seg-")?.strip_suffix(".progress")?;
    rest.parse::<u64>().ok()
}

fn is_temp_progress_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.starts_with("seg-") && n.ends_with(".progress.tmp"))
}

fn encode_progress_file(completed_frames: usize) -> [u8; PROGRESS_FILE_LEN] {
    let mut out = [0u8; PROGRESS_FILE_LEN];
    out[0..4].copy_from_slice(&PROGRESS_MAGIC);
    let count = u64::try_from(completed_frames).unwrap_or(u64::MAX);
    out[4..12].copy_from_slice(&count.to_le_bytes());
    let mut crc = Crc::new();
    crc.update(&out[0..12]);
    out[12..16].copy_from_slice(&crc.sum().to_le_bytes());
    out
}

fn decode_progress_file(raw: &[u8]) -> Option<usize> {
    if raw.len() != PROGRESS_FILE_LEN || raw[0..4] != PROGRESS_MAGIC {
        return None;
    }
    let expected = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let mut crc = Crc::new();
    crc.update(&raw[0..12]);
    if crc.sum() != expected {
        return None;
    }
    let count = u64::from_le_bytes([
        raw[4], raw[5], raw[6], raw[7], raw[8], raw[9], raw[10], raw[11],
    ]);
    usize::try_from(count).ok()
}

fn kind_to_u8(kind: ExportKind) -> u8 {
    match kind {
        ExportKind::Traces => 0,
        ExportKind::Metrics => 1,
        ExportKind::Logs => 2,
        ExportKind::EncodedLogs => 3,
    }
}

fn u8_to_kind(code: u8) -> Option<ExportKind> {
    match code {
        0 => Some(ExportKind::Traces),
        1 => Some(ExportKind::Metrics),
        2 => Some(ExportKind::Logs),
        3 => Some(ExportKind::EncodedLogs),
        _ => None,
    }
}

fn encode_frame_header(
    kind: ExportKind,
    item_count: usize,
    payload: &[u8],
) -> [u8; FRAME_HEADER_LEN] {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    hdr[0..4].copy_from_slice(&WAL_MAGIC);
    hdr[4] = kind_to_u8(kind);
    let items_u32 = u32::try_from(item_count).unwrap_or(u32::MAX);
    let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    hdr[8..12].copy_from_slice(&items_u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&len_u32.to_le_bytes());

    let mut crc = Crc::new();
    crc.update(&hdr[4..16]);
    crc.update(payload);
    hdr[16..20].copy_from_slice(&crc.sum().to_le_bytes());
    hdr
}

fn encode_frame_header_v2(
    kind: ExportKind,
    item_count: usize,
    batch_uid: u64,
    payload: &[u8],
) -> [u8; FRAME_HEADER_LEN_V2] {
    let mut hdr = [0u8; FRAME_HEADER_LEN_V2];
    hdr[0..4].copy_from_slice(&WAL_MAGIC_V2);
    hdr[4] = kind_to_u8(kind);
    let items_u32 = u32::try_from(item_count).unwrap_or(u32::MAX);
    let len_u32 = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    hdr[8..12].copy_from_slice(&items_u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&len_u32.to_le_bytes());
    hdr[16..24].copy_from_slice(&batch_uid.to_le_bytes());

    let mut crc = Crc::new();
    crc.update(&hdr[4..24]);
    crc.update(payload);
    hdr[24..28].copy_from_slice(&crc.sum().to_le_bytes());
    hdr
}

/// With the size before compression after the fields of `HWL2`.
fn encode_frame_header_v3(
    job: &ExportJob,
    batch_uid: u64,
    packed: &[u8],
) -> [u8; FRAME_HEADER_LEN_V3] {
    let size = |n: usize| u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes();
    let mut hdr = [0u8; FRAME_HEADER_LEN_V3];
    hdr[0..4].copy_from_slice(&WAL_MAGIC_V3);
    hdr[4] = kind_to_u8(job.kind);
    hdr[5] = CODEC_ZSTD;
    hdr[8..12].copy_from_slice(&size(job.item_count));
    hdr[12..16].copy_from_slice(&size(packed.len()));
    hdr[16..24].copy_from_slice(&batch_uid.to_le_bytes());
    hdr[24..28].copy_from_slice(&size(job.payload.len()));
    let mut crc = Crc::new();
    crc.update(&hdr[4..28]);
    crc.update(packed);
    hdr[28..32].copy_from_slice(&crc.sum().to_le_bytes());
    hdr
}

fn decode_segment_frames(raw: &[u8]) -> (Vec<ExportJob>, u64) {
    let (frames, corrupt) = decode_frames(&Bytes::copy_from_slice(raw));
    (frames.into_iter().map(|f| f.job).collect(), corrupt)
}

/// The frames of a segment, and how many places in it cannot be read. After such a place it goes on
/// with the next whole frame.
fn decode_frames(raw: &Bytes) -> (Vec<WalFrame>, u64) {
    let (mut frames, mut damaged) = (Vec::new(), 0);
    let mut rest = raw.clone();
    while !rest.is_empty() {
        if let Some((frame, len)) = decode_frame(&rest) {
            frames.push(frame);
            rest = rest.slice(len..);
            continue;
        }
        damaged += 1;
        let starts = memchr::memmem::find_iter(&rest[1..], &WAL_MAGIC[..3]);
        let is_whole = |at: &usize| decode_frame(&rest.slice(at + 1..)).is_some();
        match starts.into_iter().find(is_whole) {
            Some(at) => rest = rest.slice(at + 1..),
            None => break,
        }
    }
    (frames, damaged)
}

/// Brings new names in a folder safely to the disk. Without it, a file can be gone after a power
/// cut although its content was flushed.
pub(crate) fn sync_folder(dir: &Path) -> io::Result<()> {
    if cfg!(unix) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// The first frame in `raw`, and its size.
fn decode_frame(raw: &Bytes) -> Option<(WalFrame, usize)> {
    let header_len = match *raw.first_chunk::<4>()? {
        WAL_MAGIC => FRAME_HEADER_LEN,
        WAL_MAGIC_V2 => FRAME_HEADER_LEN_V2,
        WAL_MAGIC_V3 => FRAME_HEADER_LEN_V3,
        _ => return None,
    };
    let header = raw.get(..header_len)?;
    let number = |at: usize| Some(u32::from_le_bytes(*header.get(at..)?.first_chunk()?));
    let payload_len = number(12)? as usize;
    if payload_len > MAX_FRAME_PAYLOAD_BYTES || raw.len() - header_len < payload_len {
        return None;
    }
    let len = header_len + payload_len;
    let mut payload = raw.slice(header_len..len);
    let mut crc = Crc::new();
    crc.update(&header[4..header_len - 4]);
    crc.update(&payload);
    if crc.sum() != number(header_len - 4)? {
        return None;
    }
    if header_len == FRAME_HEADER_LEN_V3 {
        let raw_len = number(24)? as usize;
        if header[5] != CODEC_ZSTD || raw_len > MAX_FRAME_PAYLOAD_BYTES {
            return None;
        }
        payload = zstd::bulk::decompress(&payload, raw_len).ok()?.into();
    }
    let batch_uid = if header_len == FRAME_HEADER_LEN {
        0
    } else {
        u64::from_le_bytes(*header[16..].first_chunk()?)
    };
    let job = ExportJob {
        kind: u8_to_kind(header[4])?,
        payload,
        item_count: number(8)? as usize,
    };
    Some((WalFrame { job, batch_uid }, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    impl DiskWal {
        /// The oldest segment as the next sender gets it: how many of its frames have arrived, and
        /// all of them.
        fn peek_oldest_segment_with_progress(
            &mut self,
        ) -> io::Result<Option<(u64, usize, Vec<WalFrame>)>> {
            while let Some(taken) = self.take_oldest() {
                let found = taken.read()?.unwrap();
                self.note_frames(taken.id, &found);
                if found.left.is_empty() {
                    self.commit_segment(taken.id);
                    continue;
                }
                let all = WalFrame::all_of(&fs::read(&taken.path)?);
                self.give_back(taken.id, taken.arrived);
                return Ok(Some((taken.id, taken.progress, all)));
            }
            Ok(None)
        }

        fn peek_oldest_segment(&mut self) -> io::Result<Option<(u64, Vec<ExportJob>)>> {
            let found = self.peek_oldest_segment_with_progress()?;
            Ok(found.map(|(id, done, frames)| {
                (id, frames.into_iter().skip(done).map(|f| f.job).collect())
            }))
        }
    }

    #[test]
    fn taken_segments_belong_to_one_sender_and_what_arrived_is_not_sent_again() {
        let dir = temp_wal_dir("taken");
        let open = || DiskWal::open(dir.clone(), 1 << 20, 64 * 1024, Arc::default()).unwrap();
        let mut wal = open();
        let text = |i: usize| Bytes::from(format!("log {i} ").repeat(3_000));
        for i in 0..8 {
            let job = ExportJob {
                kind: ExportKind::Logs,
                payload: text(i),
                item_count: 10,
            };
            let frame = Frame::compressed(&job, 100 + i as u64);
            assert!(frame.len() * 10 < frame.raw_bytes);
            wal.append_frame(&frame, WalFullPolicy::RejectWhenFull)
                .unwrap();
        }
        // The size before compression counts: 64 KB have room for 3 of them.
        assert_eq!(wal.segment_ids(), Some((1, 3)));

        let first = wal.take_oldest().unwrap();
        let second = wal.take_oldest().unwrap();
        // Only what nobody sends counts.
        assert!(wal.has_batch(1 << 30, 20));
        assert!(!wal.has_batch(1 << 30, 21));
        assert_eq!((first.id, second.id, wal.oldest_waiting()), (1, 2, Some(3)));
        let found = first.read().unwrap().unwrap();
        assert_eq!((found.left.len(), found.total), (3, 3));
        assert_eq!(found.left[1].1.job.payload, text(1));
        assert_eq!(found.left[1].1.batch_uid, 101);
        // The first and the last arrived.
        wal.checkpoint_segment_progress(1, 1).unwrap();
        wal.give_back(1, BTreeSet::from([2]));
        let again = wal.take_oldest().unwrap();
        let left = again.read().unwrap().unwrap().left;
        assert_eq!(left.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [1]);
        assert_eq!(wal.count_remaining_events_in_segment(1), 10);
        // Only the one that nobody sends is deleted to make room.
        assert_eq!(wal.oldest_waiting(), Some(3));
        wal.max_disk_bytes = wal.total_bytes() - 1;
        assert_eq!(wal.enforce_disk_budget(0), (1, 20));
        assert_eq!(wal.segment_ids(), Some((1, 2)));
        wal.ack_segment(2).unwrap();
        drop(wal);
        // After a restart nobody has it, and only the first frame is known to have arrived.
        let mut wal = open();
        let after = wal.take_oldest().unwrap();
        assert_eq!(
            (after.id, after.read().unwrap().unwrap().left.len()),
            (1, 2)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn temp_wal_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hallow-wal-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn wal_roundtrip_crash_recovery_disk_cap_and_crc_corruption_guard() {
        let dir = temp_wal_dir("unit");
        let metrics = Arc::new(WalMetrics::default());

        // 1) Append 3 jobs across all 3 signal kinds and verify crash recovery on reopen!
        {
            let mut wal =
                DiskWal::open(dir.clone(), 128 * 1024, 16 * 1024, Arc::clone(&metrics)).unwrap();
            assert!(!wal.has_pending());
            wal.append(&ExportJob {
                kind: ExportKind::Traces,
                payload: Bytes::from_static(b"trace-batch-1"),
                item_count: 4,
            })
            .unwrap();
            wal.append(&ExportJob {
                kind: ExportKind::Metrics,
                payload: Bytes::from_static(b"metric-batch-1"),
                item_count: 1,
            })
            .unwrap();
            wal.append(&ExportJob {
                kind: ExportKind::Logs,
                payload: Bytes::from_static(b"log-batch-1"),
                item_count: 7,
            })
            .unwrap();
            assert!(wal.has_pending());
            assert!(wal.total_bytes() > 60);
        }

        // Re-open fresh DiskWal simulating process restart!
        let metrics2 = Arc::new(WalMetrics::default());
        let mut wal2 =
            DiskWal::open(dir.clone(), 128 * 1024, 16 * 1024, Arc::clone(&metrics2)).unwrap();
        assert!(wal2.has_pending());
        let (seg_id, jobs) = wal2.read_oldest_segment().unwrap().unwrap();
        assert_eq!(jobs.len(), 3);
        assert_eq!(jobs[0].kind, ExportKind::Traces);
        assert_eq!(jobs[0].item_count, 4);
        assert_eq!(jobs[1].kind, ExportKind::Metrics);
        assert_eq!(jobs[2].kind, ExportKind::Logs);
        assert_eq!(jobs[2].item_count, 7);
        wal2.commit_segment(seg_id);
        assert!(!wal2.has_pending());
        assert_eq!(wal2.total_bytes(), 0);
        assert_eq!(metrics2.disk_bytes.load(Ordering::Relaxed), 0);

        // 2) Strict max_disk_bytes ceiling evicts oldest segments cleanly!
        let big_payload = Bytes::from(vec![b'X'; 4096]);
        for _ in 0..40 {
            wal2.append(&ExportJob {
                kind: ExportKind::Traces,
                payload: big_payload.clone(),
                item_count: 1,
            })
            .unwrap();
        }
        assert!(wal2.total_bytes() <= 128 * 1024);
        assert!(metrics2.evicted_segments.load(Ordering::Relaxed) >= 1);

        // 3) Oversized frame exceeding max_disk_bytes rejected cleanly!
        assert!(
            wal2.append(&ExportJob {
                kind: ExportKind::Traces,
                payload: Bytes::from(vec![0u8; 200 * 1024]),
                item_count: 1,
            })
            .is_err()
        );

        // 4) Bit-flip CRC corruption & truncated tail handling!
        let mut raw = Vec::new();
        let hdr = encode_frame_header(ExportKind::Traces, 2, b"good");
        raw.extend_from_slice(&hdr);
        raw.extend_from_slice(b"good");
        // Append second frame with corrupted payload byte -> CRC mismatch!
        let hdr2 = encode_frame_header(ExportKind::Traces, 1, b"bad!");
        raw.extend_from_slice(&hdr2);
        raw.extend_from_slice(b"BAD!");
        let (decoded, corrupt) = decode_segment_frames(&raw);
        assert_eq!(decoded.len(), 1);
        assert_eq!(corrupt, 1);
        // What comes after a damaged place is still read.
        for after in [b"late".as_slice(), b"HWL1 is a name"] {
            let header = encode_frame_header(ExportKind::Logs, 3, after);
            raw.extend_from_slice(&[&header[..], after].concat());
        }
        raw.extend_from_slice(b"HWL1 cut");
        let (decoded, corrupt) = decode_segment_frames(&raw);
        let texts: Vec<&[u8]> = decoded.iter().map(|job| &*job.payload).collect();
        assert_eq!(texts, [&b"good"[..], b"late", b"HWL1 is a name"]);
        assert_eq!(corrupt, 2);

        // Truncated header & bad magic & bad kind
        assert_eq!(decode_segment_frames(&[0u8; 5]).1, 1);
        assert_eq!(decode_segment_frames(&[0u8; 20]).1, 1);
        let mut bad_kind = encode_frame_header(ExportKind::Traces, 1, b"a");
        bad_kind[4] = 99;
        assert_eq!(decode_segment_frames(&bad_kind).1, 1);

        let mut prom = String::new();
        metrics2.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_wal_spilled_batches_total"));
        assert!(prom.contains("hallow_wal_evicted_segments_total"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_peek_preserves_segment_until_ack_and_skips_corrupt_segments() {
        let dir = temp_wal_dir("peek-ack");
        let metrics = Arc::new(WalMetrics::default());

        let mut wal = DiskWal::open_with_options(
            dir.clone(),
            256 * 1024,
            16 * 1024,
            false,
            Arc::clone(&metrics),
        )
        .unwrap();

        wal.append(&ExportJob {
            kind: ExportKind::Logs,
            payload: Bytes::from_static(b"batch-alpha"),
            item_count: 2,
        })
        .unwrap();
        wal.append(&ExportJob {
            kind: ExportKind::Traces,
            payload: Bytes::from_static(b"batch-beta"),
            item_count: 3,
        })
        .unwrap();

        // Seal non-empty active writer so segment is immediately readable.
        wal.seal_if_nonempty();
        // Calling seal_if_nonempty again on empty active writer is a safe no-op.
        wal.seal_if_nonempty();

        // First peek simulates failed upstream delivery: segment MUST remain on disk!
        let (seg_id_1, jobs_1) = wal.peek_oldest_segment().unwrap().unwrap();
        assert_eq!(jobs_1.len(), 2);
        assert_eq!(jobs_1[0].payload, Bytes::from_static(b"batch-alpha"));
        assert_eq!(jobs_1[1].payload, Bytes::from_static(b"batch-beta"));
        assert!(wal.has_pending());
        assert!(wal.total_bytes() > 0);
        assert_eq!(metrics.replayed_batches.load(Ordering::Relaxed), 0);

        // Second peek returns the exact same un-acknowledged segment!
        let (seg_id_2, jobs_2) = wal.peek_oldest_segment().unwrap().unwrap();
        assert_eq!(seg_id_1, seg_id_2);
        assert_eq!(jobs_2.len(), 2);

        // Acknowledge after delivery succeeds: deletes segment and zeroes disk_bytes!
        wal.ack_segment(seg_id_1).unwrap();
        assert!(!wal.has_pending());
        assert_eq!(wal.total_bytes(), 0);
        assert_eq!(metrics.disk_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.replayed_batches.load(Ordering::Relaxed), 2);
        // Double ack is idempotent and does not double-count replayed_batches.
        wal.ack_segment(seg_id_1).unwrap();
        assert_eq!(metrics.replayed_batches.load(Ordering::Relaxed), 2);

        // Write a wholly corrupt oldest segment followed by a valid segment:
        // peek_oldest_segment deletes the corrupt segment and advances cleanly!
        let corrupt_path = dir.join("seg-0000000000000001.wal");
        fs::write(&corrupt_path, b"not-a-valid-hwl1-frame-at-all").unwrap();
        wal.append(&ExportJob {
            kind: ExportKind::Metrics,
            payload: Bytes::from_static(b"metric-after-corrupt"),
            item_count: 5,
        })
        .unwrap();
        wal.seal_if_nonempty();
        drop(wal);

        let metrics_reopen = Arc::new(WalMetrics::default());
        let mut wal_reopen = DiskWal::open_with_options(
            dir.clone(),
            256 * 1024,
            16 * 1024,
            false,
            Arc::clone(&metrics_reopen),
        )
        .unwrap();
        let (valid_seg, valid_jobs) = wal_reopen.peek_oldest_segment().unwrap().unwrap();
        assert_eq!(valid_jobs.len(), 1);
        assert_eq!(
            valid_jobs[0].payload,
            Bytes::from_static(b"metric-after-corrupt")
        );
        assert!(metrics_reopen.corrupt_records.load(Ordering::Relaxed) >= 1);
        assert!(!corrupt_path.exists());

        wal_reopen.ack_segment(valid_seg).unwrap();
        assert_eq!(wal_reopen.total_bytes(), 0);
        assert_eq!(metrics_reopen.disk_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(metrics_reopen.replayed_batches.load(Ordering::Relaxed), 1);
        assert!(wal_reopen.peek_oldest_segment().unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn one_flush_serves_all_that_wait() {
        let dir = temp_wal_dir("sync");
        let metrics = Arc::new(WalMetrics::default());
        let wal = DiskWal::open_with_options(dir.clone(), 1 << 20, 8 * 1024, true, metrics);
        let wal = Arc::new(Mutex::new(wal.unwrap()));
        let sync = wal.lock().unwrap().sync().unwrap();
        let mut writers = Vec::new();
        for _ in 0..200 {
            let (wal, sync) = (Arc::clone(&wal), Arc::clone(&sync));
            writers.push(tokio::spawn(async move {
                let job = ExportJob {
                    kind: ExportKind::Logs,
                    payload: Bytes::from(vec![1; 500]),
                    item_count: 1,
                };
                let policy = WalFullPolicy::RejectWhenFull;
                let stats = wal.lock().unwrap().append_with_policy(&job, 7, policy);
                assert!(sync.wait(stats.unwrap().append).await);
            }));
        }
        for writer in writers {
            writer.await.unwrap();
        }
        assert_eq!(*sync.synced.borrow(), 200);
        assert!(sync.pending().files.is_empty());
        // Nothing to wait for.
        assert!(sync.wait(200).await);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn failed_flush_is_not_reported_as_safe() {
        let sync = Arc::new(WalSync::new());
        // Such a file cannot be flushed.
        let bad = Arc::new(File::open("/dev/null").unwrap());
        let first = sync.appended(&bad);
        assert!(!Arc::clone(&sync).wait(first).await);
        assert!(sync.is_broken(&bad));
        let next = sync.appended(&bad);
        assert!(!Arc::clone(&sync).wait(next).await);
        assert!(!sync.flush(next));

        let dir = temp_wal_dir("bad-flush");
        fs::create_dir_all(&dir).unwrap();
        let good = Arc::new(File::create(dir.join("good")).unwrap());
        let after = sync.appended(&good);
        assert!(Arc::clone(&sync).wait(after).await);
        assert!(sync.flush(after));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn wal_fsync_mode_writes_and_recovers_cleanly() {
        let dir = temp_wal_dir("fsync");
        let metrics = Arc::new(WalMetrics::default());

        {
            let mut wal = DiskWal::open_with_options(
                dir.clone(),
                128 * 1024,
                4 * 1024,
                true,
                Arc::clone(&metrics),
            )
            .unwrap();
            for i in 0..5u32 {
                wal.append(&ExportJob {
                    kind: ExportKind::Logs,
                    payload: Bytes::from(format!("fsync-batch-{i}")),
                    item_count: 1,
                })
                .unwrap();
            }
            assert!(wal.total_bytes() > 0);
            // Drop without explicit seal to simulate crash after fsynced appends.
        }

        let metrics2 = Arc::new(WalMetrics::default());
        let mut recovered = DiskWal::open_with_options(
            dir.clone(),
            128 * 1024,
            4 * 1024,
            true,
            Arc::clone(&metrics2),
        )
        .unwrap();
        assert!(recovered.has_pending());
        assert_eq!(
            metrics2.disk_bytes.load(Ordering::Relaxed),
            recovered.total_bytes()
        );

        let mut got = Vec::new();
        while let Some((seg_id, jobs)) = recovered.peek_oldest_segment().unwrap() {
            for j in jobs {
                got.push(String::from_utf8(j.payload.to_vec()).unwrap());
            }
            recovered.ack_segment(seg_id).unwrap();
        }
        assert_eq!(
            got,
            vec![
                "fsync-batch-0",
                "fsync-batch-1",
                "fsync-batch-2",
                "fsync-batch-3",
                "fsync-batch-4",
            ]
        );
        assert_eq!(recovered.total_bytes(), 0);
        assert_eq!(metrics2.disk_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(metrics2.replayed_batches.load(Ordering::Relaxed), 5);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn wal_segment_progress_checkpoint_survives_restart_preserves_uid_and_handles_corruption() {
        let dir = temp_wal_dir("progress-ckpt");
        let metrics = Arc::new(WalMetrics::default());

        // Write 4 frames (mixing HWL1 uid=0 and HWL2 non-zero batch_uids) into one segment,
        // checkpoint progress after frame 2, and simulate crash before finishing segment.
        let seg_id = {
            let mut wal = DiskWal::open_with_options(
                dir.clone(),
                256 * 1024,
                64 * 1024,
                true,
                Arc::clone(&metrics),
            )
            .unwrap();
            wal.append(&ExportJob {
                kind: ExportKind::Logs,
                payload: Bytes::from_static(b"f0-v1"),
                item_count: 1,
            })
            .unwrap();
            for i in 1..=3u64 {
                wal.append_with_uid(
                    &ExportJob {
                        kind: ExportKind::Logs,
                        payload: Bytes::from(format!("f{i}-v2")),
                        item_count: 1,
                    },
                    10_000 + i,
                )
                .unwrap();
            }
            let (sid, start_idx, frames) =
                wal.peek_oldest_segment_with_progress().unwrap().unwrap();
            assert_eq!(start_idx, 0);
            assert_eq!(frames.len(), 4);
            assert_eq!(frames[0].batch_uid, 0);
            assert_eq!(frames[1].batch_uid, 10_001);
            assert_eq!(frames[2].batch_uid, 10_002);
            assert_eq!(frames[3].batch_uid, 10_003);

            // Simulate delivering frames 0 and 1, then failing on frame 2 + process crash.
            wal.checkpoint_segment_progress(sid, 2).unwrap();
            // Idempotent/backward checkpoint is ignored.
            wal.checkpoint_segment_progress(sid, 1).unwrap();
            assert_eq!(metrics.replayed_batches.load(Ordering::Relaxed), 2);
            sid
        };

        // Leave an orphan .progress and .progress.tmp to confirm open cleans them up.
        fs::write(dir.join("seg-0000000000009999.progress"), b"orphan").unwrap();
        fs::write(dir.join("seg-0000000000009999.progress.tmp"), b"orphan").unwrap();

        // Reopen WAL after simulated crash: must resume at frame index 2!
        let metrics2 = Arc::new(WalMetrics::default());
        let mut wal2 = DiskWal::open_with_options(
            dir.clone(),
            256 * 1024,
            64 * 1024,
            true,
            Arc::clone(&metrics2),
        )
        .unwrap();
        assert!(!dir.join("seg-0000000000009999.progress").exists());
        assert!(!dir.join("seg-0000000000009999.progress.tmp").exists());

        let (sid2, start_idx2, frames2) =
            wal2.peek_oldest_segment_with_progress().unwrap().unwrap();
        assert_eq!(sid2, seg_id);
        assert_eq!(start_idx2, 2);
        assert_eq!(
            frames2[start_idx2].job.payload,
            Bytes::from_static(b"f2-v2")
        );
        assert_eq!(frames2[start_idx2].batch_uid, 10_002);

        // Deliver frame 2 & checkpoint, then ack segment (only 1 remaining frame counted!).
        wal2.checkpoint_segment_progress(sid2, 3).unwrap();
        assert_eq!(metrics2.replayed_batches.load(Ordering::Relaxed), 1);
        wal2.ack_segment(sid2).unwrap();
        assert_eq!(metrics2.replayed_batches.load(Ordering::Relaxed), 2);
        assert!(!dir.join(format!("seg-{seg_id:016}.progress")).exists());
        assert!(!wal2.has_pending());

        // Corrupt progress file falls back safely to frame 0 (at-least-once, never drops).
        wal2.append_with_uid(
            &ExportJob {
                kind: ExportKind::Logs,
                payload: Bytes::from_static(b"after-corrupt-ckpt"),
                item_count: 1,
            },
            777,
        )
        .unwrap();
        let (sid3, _, _) = wal2.peek_oldest_segment_with_progress().unwrap().unwrap();
        drop(wal2);
        fs::write(dir.join(format!("seg-{sid3:016}.progress")), b"corrupt!").unwrap();

        let metrics3 = Arc::new(WalMetrics::default());
        let mut wal3 = DiskWal::open_with_options(
            dir.clone(),
            256 * 1024,
            64 * 1024,
            false,
            Arc::clone(&metrics3),
        )
        .unwrap();
        let (sid3_b, start3, frames3) = wal3.peek_oldest_segment_with_progress().unwrap().unwrap();
        assert_eq!(sid3_b, sid3);
        assert_eq!(start3, 0);
        assert_eq!(frames3[0].batch_uid, 777);

        // Crash right after checkpointing final frame before ack_segment: reopen auto-cleans.
        wal3.checkpoint_segment_progress(sid3_b, frames3.len())
            .unwrap();
        drop(wal3);
        let metrics4 = Arc::new(WalMetrics::default());
        let mut wal4 = DiskWal::open_with_options(
            dir.clone(),
            256 * 1024,
            64 * 1024,
            false,
            Arc::clone(&metrics4),
        )
        .unwrap();
        assert!(wal4.peek_oldest_segment_with_progress().unwrap().is_none());
        assert!(!wal4.has_pending());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_full_reject_when_full_preserves_segments_and_evict_oldest_counts_exact_events() {
        let dir_block = temp_wal_dir("full-block");
        let m_block = Arc::new(WalMetrics::default());
        let mut wal_b = DiskWal::open_with_policy(
            dir_block.clone(),
            64 * 1024,
            16 * 1024,
            false,
            WalFullPolicy::RejectWhenFull,
            Arc::clone(&m_block),
        )
        .unwrap();

        let payload = Bytes::from(vec![b'A'; 15 * 1024]);
        let mut accepted = 0u64;
        let mut rejected = 0u64;
        for i in 0..10u64 {
            let job = ExportJob {
                kind: ExportKind::Logs,
                payload: payload.clone(),
                item_count: 25,
            };
            match wal_b.append_with_policy(&job, 100 + i, WalFullPolicy::RejectWhenFull) {
                Ok(stats) => {
                    assert_eq!(stats.evicted_segments, 0);
                    assert_eq!(stats.evicted_events, 0);
                    accepted += 1;
                }
                Err(WalAppendError::DiskFull) => {
                    rejected += 1;
                }
                Err(WalAppendError::Io(e)) => panic!("unexpected io error: {e}"),
            }
        }
        assert!(accepted >= 4);
        assert!(rejected >= 1);
        assert_eq!(m_block.evicted_segments.load(Ordering::Relaxed), 0);

        // Drain every accepted segment and confirm ZERO accepted batches were deleted!
        let mut recovered_uids = Vec::new();
        while let Some((sid, _, frames)) = wal_b.peek_oldest_segment_with_progress().unwrap() {
            for f in frames {
                recovered_uids.push(f.batch_uid);
            }
            wal_b.ack_segment(sid).unwrap();
        }
        assert_eq!(recovered_uids.len() as u64, accepted);
        assert_eq!(recovered_uids[0], 100, "oldest accepted batch preserved");
        let _ = fs::remove_dir_all(&dir_block);

        // Now test EvictOldest: evicts oldest segment(s) and reports exact evicted_events!
        let dir_drop = temp_wal_dir("full-drop");
        let m_drop = Arc::new(WalMetrics::default());
        let mut wal_d = DiskWal::open_with_policy(
            dir_drop.clone(),
            64 * 1024,
            16 * 1024,
            false,
            WalFullPolicy::EvictOldest,
            Arc::clone(&m_drop),
        )
        .unwrap();
        let mut total_evicted_segs = 0u64;
        let mut total_evicted_events = 0u64;
        for i in 0..8u64 {
            let job = ExportJob {
                kind: ExportKind::Logs,
                payload: payload.clone(),
                item_count: 17,
            };
            let stats = wal_d
                .append_with_policy(&job, 200 + i, WalFullPolicy::EvictOldest)
                .unwrap();
            total_evicted_segs += stats.evicted_segments;
            total_evicted_events += stats.evicted_events;
        }
        assert!(total_evicted_segs >= 4);
        assert_eq!(total_evicted_events, total_evicted_segs * 17);
        assert_eq!(
            m_drop.evicted_segments.load(Ordering::Relaxed),
            total_evicted_segs
        );
        let _ = fs::remove_dir_all(&dir_drop);
    }
}
