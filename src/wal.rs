//! Zero-dependency, `#![forbid(unsafe_code)]`, bounded CRC-32 segmented disk Write-Ahead Log
//! so kept error traces, metrics, and log summaries survive downstream vendor outages
//! and pod restarts without violating Hallow's OOM-proof or disk-bounded guarantees.

use crate::config::LogLevel;
use crate::exporter::{ExportJob, ExportKind};
use crate::obslog::RateLimitedLog;
use bytes::Bytes;
use flate2::Crc;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::watch;

const WAL_MAGIC: [u8; 4] = *b"HWL1";
const WAL_MAGIC_V2: [u8; 4] = *b"HWL2";
const PROGRESS_MAGIC: [u8; 4] = *b"HWP1";
const FRAME_HEADER_LEN: usize = 20;
const FRAME_HEADER_LEN_V2: usize = 28;
const PROGRESS_FILE_LEN: usize = 16;
const MAX_FRAME_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

/// A single CRC-verified WAL record carrying an [`ExportJob`] and its optional stable `batch_uid`
/// (`0` for legacy `HWL1` frames).
#[derive(Debug, Clone)]
pub struct WalFrame {
    pub job: ExportJob,
    pub batch_uid: u64,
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
    /// All segments currently on disk (`seg_id -> size_bytes`), ordered oldest-first.
    segments: BTreeMap<u64, u64>,
    /// Tracked frame count per segment (`seg_id -> frame_count`) for accurate replay accounting.
    segment_frames: BTreeMap<u64, u64>,
    /// Tracked total event count per segment (`seg_id -> event_count`) for exact eviction drop metrics.
    segment_events: BTreeMap<u64, u64>,
    /// Persisted replay progress per segment (`seg_id -> completed_frames`) so a failure
    /// mid-segment resumes from the failing frame rather than resending already-acked frames.
    segment_progress: BTreeMap<u64, usize>,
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

        let mut segments = BTreeMap::new();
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
                segments.insert(seg_id, len);
                total_bytes = total_bytes.saturating_add(len);
                max_id = max_id.max(seg_id);
            } else if let Some(seg_id) = parse_progress_segment_id(&path) {
                raw_progress.push((seg_id, path));
            } else if is_temp_progress_file(&path) {
                let _ = fs::remove_file(&path);
            }
        }

        let mut segment_progress = BTreeMap::new();
        for (seg_id, path) in raw_progress {
            if !segments.contains_key(&seg_id) {
                let _ = fs::remove_file(&path);
                continue;
            }
            if let Ok(bytes) = fs::read(&path)
                && let Some(completed) = decode_progress_file(&bytes)
            {
                segment_progress.insert(seg_id, completed);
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
            segment_frames: BTreeMap::new(),
            segment_events: BTreeMap::new(),
            segment_progress,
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

    /// Events in all segments on disk.
    pub fn pending_events(&self) -> u64 {
        self.segment_events.values().sum()
    }

    /// Whether waiting for more bytes would not make the oldest segment any larger.
    #[inline]
    pub fn has_full_segment(&self) -> bool {
        self.total_bytes >= self.segment_bytes.min(self.max_disk_bytes / 2)
    }

    /// Configured maximum disk capacity in bytes.
    #[inline]
    pub const fn max_disk_bytes(&self) -> u64 {
        self.max_disk_bytes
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
        let payload = job.payload.as_ref();
        if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(WalAppendError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WAL payload exceeds 64MiB frame limit",
            )));
        }

        let header_len = if batch_uid == 0 {
            FRAME_HEADER_LEN
        } else {
            FRAME_HEADER_LEN_V2
        };
        let frame_len = (header_len + payload.len()) as u64;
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
                    && act.bytes.saturating_add(frame_len) > self.segment_bytes
                {
                    self.seal_active();
                }
                self.enforce_disk_budget(frame_len)
            }
        };

        // Rotate active segment if adding this frame would exceed target segment_bytes.
        if let Some(ref act) = self.active
            && act.bytes > 0
            && (act.bytes.saturating_add(frame_len) > self.segment_bytes
                || self.sync.as_ref().is_some_and(|s| s.is_broken(&act.file)))
        {
            self.seal_active();
        }

        if self.active.is_none() {
            let seg_id = self.next_seg_id;
            self.next_seg_id = self.next_seg_id.saturating_add(1);
            let path = self.segment_path(seg_id);
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            self.segments.insert(seg_id, 0);
            self.active = Some(ActiveWriter {
                seg_id,
                file: Arc::new(file),
                bytes: 0,
            });
        }

        let mut append = 0;
        if let Some(ref mut act) = self.active {
            let mut file: &File = &act.file;
            let written = if batch_uid == 0 {
                file.write_all(&encode_frame_header(job.kind, job.item_count, payload))
            } else {
                let header = encode_frame_header_v2(job.kind, job.item_count, batch_uid, payload);
                file.write_all(&header)
            };
            if let Err(err) = written.and_then(|()| file.write_all(payload)) {
                // Nothing after half a frame could be read.
                let _ = file.set_len(act.bytes);
                self.seal_active();
                return Err(err.into());
            }
            if let Some(sync) = &self.sync {
                append = sync.appended(&act.file);
            }
            act.bytes = act.bytes.saturating_add(frame_len);
            if let Some(entry) = self.segments.get_mut(&act.seg_id) {
                *entry = act.bytes;
            }
            let frames = self.segment_frames.entry(act.seg_id).or_insert(0);
            *frames = frames.saturating_add(1);
            let ev_add = u64::try_from(job.item_count.max(1)).unwrap_or(u64::MAX);
            let evs = self.segment_events.entry(act.seg_id).or_insert(0);
            *evs = evs.saturating_add(ev_add);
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

    /// Inspect the oldest pending segment without deleting it, verifying every CRC-32 frame.
    ///
    /// If a segment contains zero valid frames (empty or wholly corrupt), it is deleted
    /// immediately and scanning advances to the next oldest segment.
    ///
    /// # Errors
    /// Returns `io::Error` if reading a segment file fails.
    pub fn peek_oldest_segment(&mut self) -> io::Result<Option<(u64, Vec<ExportJob>)>> {
        let Some((seg_id, start_idx, frames)) = self.peek_oldest_segment_with_progress()? else {
            return Ok(None);
        };
        let remaining = frames.into_iter().skip(start_idx).map(|f| f.job).collect();
        Ok(Some((seg_id, remaining)))
    }

    /// Inspect the oldest pending segment together with its persisted frame-level replay
    /// progress (`completed_frames`) and each frame's `batch_uid`.
    ///
    /// If a segment contains zero valid frames or its persisted progress already covers all
    /// frames (e.g., crash occurred after checkpointing the final frame before segment delete),
    /// the segment and its `.progress` sidecar are cleaned up and scanning advances cleanly.
    ///
    /// # Errors
    /// Returns `io::Error` if reading a segment file fails.
    pub fn peek_oldest_segment_with_progress(
        &mut self,
    ) -> io::Result<Option<(u64, usize, Vec<WalFrame>)>> {
        loop {
            let Some(&oldest_id) = self.segments.keys().next() else {
                return Ok(None);
            };
            if self.active.as_ref().is_some_and(|a| a.seg_id == oldest_id) {
                self.seal_active();
            }

            let path = self.segment_path(oldest_id);
            let raw = match fs::read(&path) {
                Ok(b) => b,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    self.remove_progress_files(oldest_id);
                    self.remove_segment_bookkeeping(oldest_id);
                    continue;
                }
                Err(err) => return Err(err),
            };

            let (frames, corrupt) = decode_segment_frames_v2(&raw);
            if corrupt > 0 {
                self.metrics
                    .corrupt_records
                    .fetch_add(corrupt, Ordering::Relaxed);
            }
            let completed = self.segment_progress.get(&oldest_id).copied().unwrap_or(0);
            if frames.is_empty() || completed >= frames.len() {
                let _ = fs::remove_file(&path);
                self.remove_progress_files(oldest_id);
                self.remove_segment_bookkeeping(oldest_id);
                continue;
            }
            self.segment_frames
                .insert(oldest_id, u64::try_from(frames.len()).unwrap_or(u64::MAX));
            return Ok(Some((oldest_id, completed, frames)));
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
        if !self.segments.contains_key(&seg_id) {
            return Ok(());
        }
        let prev = self.segment_progress.get(&seg_id).copied().unwrap_or(0);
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
        self.segment_progress.insert(seg_id, completed_frames);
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
        let existed = self.segments.contains_key(&seg_id);
        let already_checkpointed =
            u64::try_from(self.segment_progress.remove(&seg_id).unwrap_or(0)).unwrap_or(u64::MAX);
        let total_frames = self.segment_frames.remove(&seg_id).unwrap_or(1);
        let remaining_replayed = total_frames.saturating_sub(already_checkpointed);
        self.remove_segment_bookkeeping(seg_id);
        if existed && remaining_replayed > 0 {
            self.metrics
                .replayed_batches
                .fetch_add(remaining_replayed, Ordering::Relaxed);
        }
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
        if corrupt > 0 {
            self.metrics
                .corrupt_records
                .fetch_add(corrupt, Ordering::Relaxed);
        }
        Ok(Some((oldest_id, jobs)))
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
        let completed = self.segment_progress.get(&seg_id).copied().unwrap_or(0);
        if completed == 0
            && let Some(&cached) = self.segment_events.get(&seg_id)
            && cached > 0
        {
            return cached;
        }
        let path = self.segment_path(seg_id);
        let Ok(raw) = fs::read(&path) else {
            return self.segment_events.get(&seg_id).copied().unwrap_or(1);
        };
        let (frames, _) = decode_segment_frames(&raw);
        let sum: u64 = frames
            .into_iter()
            .skip(completed)
            .map(|f| u64::try_from(f.item_count.max(1)).unwrap_or(u64::MAX))
            .fold(0u64, u64::saturating_add);
        sum.max(1)
    }

    fn enforce_disk_budget(&mut self, incoming_bytes: u64) -> (u64, u64) {
        let mut evicted_segments = 0u64;
        let mut evicted_events = 0u64;
        while self.total_bytes.saturating_add(incoming_bytes) > self.max_disk_bytes {
            let Some(&oldest_id) = self.segments.keys().next() else {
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
        self.segment_frames.remove(&seg_id);
        self.segment_events.remove(&seg_id);
        self.segment_progress.remove(&seg_id);
        if let Some(sz) = self.segments.remove(&seg_id) {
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

    fn segment_path(&self, seg_id: u64) -> PathBuf {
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

fn decode_segment_frames(raw: &[u8]) -> (Vec<ExportJob>, u64) {
    let (frames, corrupt) = decode_segment_frames_v2(raw);
    (frames.into_iter().map(|f| f.job).collect(), corrupt)
}

fn decode_segment_frames_v2(raw: &[u8]) -> (Vec<WalFrame>, u64) {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    let mut corrupt = 0u64;

    while pos < raw.len() {
        if pos + 4 > raw.len() {
            corrupt += 1;
            break;
        }
        let magic = &raw[pos..pos + 4];
        let is_v2 = if magic == WAL_MAGIC_V2 {
            true
        } else if magic == WAL_MAGIC {
            false
        } else {
            corrupt += 1;
            break;
        };
        let hdr_len = if is_v2 {
            FRAME_HEADER_LEN_V2
        } else {
            FRAME_HEADER_LEN
        };
        if pos + hdr_len > raw.len() {
            corrupt += 1;
            break;
        }
        let hdr = &raw[pos..pos + hdr_len];
        let Some(kind) = u8_to_kind(hdr[4]) else {
            corrupt += 1;
            break;
        };
        let item_count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let payload_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
        let (batch_uid, crc_hdr_end, expected_crc) = if is_v2 {
            let uid = u64::from_le_bytes([
                hdr[16], hdr[17], hdr[18], hdr[19], hdr[20], hdr[21], hdr[22], hdr[23],
            ]);
            let crc_val = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
            (uid, 24usize, crc_val)
        } else {
            let crc_val = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
            (0u64, 16usize, crc_val)
        };

        let payload_start = pos + hdr_len;
        let Some(payload_end) = payload_start.checked_add(payload_len) else {
            corrupt += 1;
            break;
        };
        if payload_len > MAX_FRAME_PAYLOAD_BYTES || payload_end > raw.len() {
            corrupt += 1;
            break;
        }
        let payload = &raw[payload_start..payload_end];
        let mut crc = Crc::new();
        crc.update(&hdr[4..crc_hdr_end]);
        crc.update(payload);
        if crc.sum() != expected_crc {
            corrupt += 1;
            break;
        }

        frames.push(WalFrame {
            job: ExportJob {
                kind,
                payload: Bytes::copy_from_slice(payload),
                item_count,
            },
            batch_uid,
        });
        pos = payload_end;
    }

    (frames, corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;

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
