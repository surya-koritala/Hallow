//! Zero-dependency, `#![forbid(unsafe_code)]`, bounded CRC-32 segmented disk Write-Ahead Log
//! so kept error traces, metrics, and log summaries survive downstream vendor outages
//! and pod restarts without violating Hallow's OOM-proof or disk-bounded guarantees.

use crate::exporter::{ExportJob, ExportKind};
use bytes::Bytes;
use flate2::Crc;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const WAL_MAGIC: [u8; 4] = *b"HWL1";
const FRAME_HEADER_LEN: usize = 20;
const MAX_FRAME_PAYLOAD_BYTES: usize = 64 * 1024 * 1024;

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
    file: File,
    bytes: u64,
}

/// Bounded CRC-32 segmented disk queue owned exclusively by one per-signal exporter worker.
#[derive(Debug)]
pub struct DiskWal {
    dir: PathBuf,
    max_disk_bytes: u64,
    segment_bytes: u64,
    fsync_on_write: bool,
    next_seg_id: u64,
    /// All segments currently on disk (`seg_id -> size_bytes`), ordered oldest-first.
    segments: BTreeMap<u64, u64>,
    /// Tracked frame count per segment (`seg_id -> frame_count`) for accurate replay accounting.
    segment_frames: BTreeMap<u64, u64>,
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
    /// existing `seg-*.wal` segments across restarts.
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
        fs::create_dir_all(&dir)?;

        let mut segments = BTreeMap::new();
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
            }
        }

        metrics.disk_bytes.fetch_add(total_bytes, Ordering::Relaxed);

        let max_disk = max_disk_bytes.max(64 * 1024);
        let mut wal = Self {
            dir,
            max_disk_bytes: max_disk,
            segment_bytes: segment_bytes.clamp(4 * 1024, max_disk),
            fsync_on_write,
            next_seg_id: max_id.saturating_add(1),
            segments,
            segment_frames: BTreeMap::new(),
            total_bytes,
            active: None,
            metrics,
        };
        wal.enforce_disk_budget(0);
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

    /// Append one failed/spilled [`ExportJob`] framed with magic + CRC-32 to disk.
    ///
    /// Automatically rotates segments at `segment_bytes` and evicts the oldest segment(s)
    /// whenever appending would exceed `max_disk_bytes` (physically disk-full-proof).
    ///
    /// # Errors
    /// Returns `io::Error` if writing to disk fails.
    pub fn append(&mut self, job: &ExportJob) -> io::Result<()> {
        let payload = job.payload.as_ref();
        if payload.len() > MAX_FRAME_PAYLOAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WAL payload exceeds 64MiB frame limit",
            ));
        }

        let frame_len = (FRAME_HEADER_LEN + payload.len()) as u64;
        if frame_len > self.max_disk_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WAL frame exceeds max_disk_bytes ceiling",
            ));
        }

        // Rotate active segment if adding this frame would exceed target segment_bytes.
        if let Some(ref act) = self.active
            && act.bytes > 0
            && act.bytes.saturating_add(frame_len) > self.segment_bytes
        {
            self.seal_active();
        }

        self.enforce_disk_budget(frame_len);

        if self.active.is_none() {
            let seg_id = self.next_seg_id;
            self.next_seg_id = self.next_seg_id.saturating_add(1);
            let path = self.segment_path(seg_id);
            let file = OpenOptions::new().create(true).append(true).open(path)?;
            self.segments.insert(seg_id, 0);
            self.active = Some(ActiveWriter {
                seg_id,
                file,
                bytes: 0,
            });
        }

        let header = encode_frame_header(job.kind, job.item_count, payload);
        if let Some(ref mut act) = self.active {
            act.file.write_all(&header)?;
            act.file.write_all(payload)?;
            act.file.flush()?;
            if self.fsync_on_write {
                act.file.sync_data()?;
            }
            act.bytes = act.bytes.saturating_add(frame_len);
            if let Some(entry) = self.segments.get_mut(&act.seg_id) {
                *entry = act.bytes;
            }
            let frames = self.segment_frames.entry(act.seg_id).or_insert(0);
            *frames = frames.saturating_add(1);
            self.total_bytes = self.total_bytes.saturating_add(frame_len);
            self.metrics
                .disk_bytes
                .fetch_add(frame_len, Ordering::Relaxed);
            self.metrics.spilled_batches.fetch_add(1, Ordering::Relaxed);
        }

        Ok(())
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
                    self.remove_segment_bookkeeping(oldest_id);
                    continue;
                }
                Err(err) => return Err(err),
            };

            let (jobs, corrupt) = decode_segment_frames(&raw);
            if corrupt > 0 {
                self.metrics
                    .corrupt_records
                    .fetch_add(corrupt, Ordering::Relaxed);
            }
            if jobs.is_empty() {
                let _ = fs::remove_file(&path);
                self.remove_segment_bookkeeping(oldest_id);
                continue;
            }
            self.segment_frames
                .insert(oldest_id, u64::try_from(jobs.len()).unwrap_or(u64::MAX));
            return Ok(Some((oldest_id, jobs)));
        }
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
        let existed = self.segments.contains_key(&seg_id);
        let replayed = self.segment_frames.remove(&seg_id).unwrap_or(1);
        self.remove_segment_bookkeeping(seg_id);
        if existed {
            self.metrics
                .replayed_batches
                .fetch_add(replayed, Ordering::Relaxed);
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
        self.remove_segment_bookkeeping(seg_id);
    }

    fn seal_active(&mut self) {
        if let Some(mut act) = self.active.take() {
            let _ = act.file.flush();
            if self.fsync_on_write {
                let _ = act.file.sync_data();
            }
        }
    }

    fn enforce_disk_budget(&mut self, incoming_bytes: u64) {
        while self.total_bytes.saturating_add(incoming_bytes) > self.max_disk_bytes {
            let Some(&oldest_id) = self.segments.keys().next() else {
                break;
            };
            if self.active.as_ref().is_some_and(|a| a.seg_id == oldest_id) {
                self.seal_active();
            }
            let path = self.segment_path(oldest_id);
            let _ = fs::remove_file(path);
            self.remove_segment_bookkeeping(oldest_id);
            self.metrics
                .evicted_segments
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    fn remove_segment_bookkeeping(&mut self, seg_id: u64) {
        self.segment_frames.remove(&seg_id);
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
}

fn parse_segment_id(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix("seg-")?.strip_suffix(".wal")?;
    rest.parse::<u64>().ok()
}

fn kind_to_u8(kind: ExportKind) -> u8 {
    match kind {
        ExportKind::Traces => 0,
        ExportKind::Metrics => 1,
        ExportKind::Logs => 2,
    }
}

fn u8_to_kind(code: u8) -> Option<ExportKind> {
    match code {
        0 => Some(ExportKind::Traces),
        1 => Some(ExportKind::Metrics),
        2 => Some(ExportKind::Logs),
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

fn decode_segment_frames(raw: &[u8]) -> (Vec<ExportJob>, u64) {
    let mut jobs = Vec::new();
    let mut pos = 0usize;
    let mut corrupt = 0u64;

    while pos < raw.len() {
        if pos + FRAME_HEADER_LEN > raw.len() {
            corrupt += 1;
            break;
        }
        let hdr = &raw[pos..pos + FRAME_HEADER_LEN];
        if hdr[0..4] != WAL_MAGIC {
            corrupt += 1;
            break;
        }
        let Some(kind) = u8_to_kind(hdr[4]) else {
            corrupt += 1;
            break;
        };
        let item_count = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let payload_len = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
        let expected_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);

        let payload_start = pos + FRAME_HEADER_LEN;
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
        crc.update(&hdr[4..16]);
        crc.update(payload);
        if crc.sum() != expected_crc {
            corrupt += 1;
            break;
        }

        jobs.push(ExportJob {
            kind,
            payload: Bytes::copy_from_slice(payload),
            item_count,
        });
        pos = payload_end;
    }

    (jobs, corrupt)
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
}
