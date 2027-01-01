//! Keeps on disk what the archive took and has not stored yet, so that a crash does not lose it, and
//! knows whether the archive works.

use super::arrived::{Arrivals, Arrived};
use crate::config::LogLevel;
use crate::exporter::{ExportJob, ExportKind};
use crate::obslog::{RateLimitedLog, log_event};
use crate::wal::{DiskWal, WalFrame, WalFullPolicy, WalMetrics, WalSync};
use bytes::Bytes;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

static JOURNAL_LOG: RateLimitedLog = RateLimitedLog::new();

/// Whether the archive takes what it gets: it stored something not long ago, and what waits for it
/// is on disk. Only then may a log be left out somewhere else.
#[derive(Debug, Clone)]
pub struct ArchiveProof {
    origin: Instant,
    /// In milliseconds since `origin`.
    good_until: Arc<AtomicU64>,
    /// How long one stored file is proof.
    period: Duration,
    /// The last batch could be written to the disk.
    is_kept: Arc<AtomicBool>,
    arrivals: Arc<Mutex<Arrivals>>,
}

impl ArchiveProof {
    pub(crate) fn new(flush_interval: Duration) -> Self {
        Self {
            origin: Instant::now(),
            good_until: Arc::default(),
            period: 2 * flush_interval + Duration::from_mins(1),
            is_kept: Arc::new(AtomicBool::new(true)),
            arrivals: Arc::default(),
        }
    }

    fn at(&self, after: Duration) -> u64 {
        u64::try_from((self.origin.elapsed() + after).as_millis()).unwrap_or(u64::MAX)
    }

    pub fn holds(&self) -> bool {
        self.is_kept.load(Ordering::Acquire) && self.is_good()
    }

    fn is_good(&self) -> bool {
        self.at(Duration::ZERO) < self.good_until.load(Ordering::Acquire)
    }

    fn arrivals(&self) -> MutexGuard<'_, Arrivals> {
        self.arrivals.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Logs that come in from now on go to these destinations.
    pub(crate) fn logs_go_to(&self, now: Arrived) {
        self.arrivals().set(now, self.is_good());
    }

    /// Where the logs of the next file went. Ask once for each file.
    pub(super) fn next_file(&self) -> Option<Arrived> {
        self.arrivals().next_file(self.is_good())
    }

    /// A file was stored.
    pub(crate) fn renew(&self) {
        let until = self.at(self.period);
        self.good_until.store(until, Ordering::Release);
        self.arrivals().note(true);
    }

    /// Something could not be stored.
    pub(crate) fn end(&self) {
        self.good_until.store(0, Ordering::Release);
    }
}

/// Batches that wait for the archive, in files that go away when all of their batches are stored.
#[derive(Debug)]
pub(super) struct Journal {
    files: Mutex<Files>,
    proof: ArchiveProof,
}

#[derive(Debug)]
struct Files {
    wal: DiskWal,
    /// How many batches of each file are not stored.
    waiting: BTreeMap<u64, usize>,
}

/// Batches are masked for the archive, or it wants them as they are.
const MASKED: u64 = 1;

/// The file a batch is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KeptIn(u64);

fn log_file_error(event: &str, path: &Path, error: &str) {
    let path = path.display().to_string();
    log_event(LogLevel::Error, event, &[("file", &path), ("error", error)]);
}

impl Journal {
    /// Returns the files that the last run left behind too.
    pub(super) fn open(
        dir: PathBuf,
        max_bytes: u64,
        sync: bool,
        proof: ArchiveProof,
    ) -> io::Result<(Self, Vec<KeptIn>)> {
        const MIB: u64 = 1024 * 1024;
        let wal = DiskWal::open_with_policy(
            dir,
            max_bytes,
            (max_bytes / 32).clamp(MIB, 32 * MIB),
            sync,
            WalFullPolicy::RejectWhenFull,
            Arc::new(WalMetrics::default()),
        )?;
        let left = wal.segments().map(KeptIn).collect();
        let files = Mutex::new(Files {
            wal,
            waiting: BTreeMap::new(),
        });
        Ok((Self { files, proof }, left))
    }

    fn files(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Write a batch down. Returns `None` if that did not work: then it only waits in memory, and
    /// nothing may count on the archive.
    pub(super) fn keep(
        &self,
        kind: ExportKind,
        batch: &Bytes,
        count: usize,
        is_masked: bool,
    ) -> Option<(KeptIn, Option<Synced>)> {
        let job = ExportJob {
            kind,
            payload: batch.clone(),
            item_count: count,
        };
        // (frames without a number are of another form)
        let marks = 2 | if is_masked { MASKED } else { 0 };
        let mut files = self.files();
        let policy = WalFullPolicy::RejectWhenFull;
        let appended = files.wal.append_with_policy(&job, marks, policy);
        let (stats, (_, newest)) = match (appended, files.wal.segment_ids()) {
            (Ok(stats), Some(ids)) => (stats, ids),
            (other, _) => {
                drop(files);
                self.proof.is_kept.store(false, Ordering::Release);
                let error = other.err().map_or_else(String::new, |e| format!("{e:?}"));
                JOURNAL_LOG.emit(
                    LogLevel::Warn,
                    "cold_tap_spool_write_failed",
                    &[("error", &error)],
                );
                return None;
            }
        };
        self.proof.is_kept.store(true, Ordering::Release);
        *files.waiting.entry(newest).or_default() += 1;
        let synced = files.wal.sync().map(|sync| Synced {
            sync,
            append: stats.append,
        });
        Some((KeptIn(newest), synced))
    }

    /// The batches in `files` are stored, each named once for each of them.
    pub(super) fn stored(&self, batches: &[KeptIn]) {
        let mut files = self.files();
        for KeptIn(file) in batches {
            let Some(waiting) = files.waiting.get_mut(file) else {
                continue;
            };
            *waiting -= 1;
            if *waiting == 0 {
                files.waiting.remove(file);
                files.wal.commit_segment(*file);
            }
        }
    }

    /// The batches in a file of the last run, and whether they are masked.
    pub(super) fn read(&self, file: KeptIn) -> Vec<(ExportJob, bool)> {
        let path = self.files().wal.segment_path(file.0);
        let raw = match std::fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                // The next start tries again.
                log_file_error("cold_tap_spool_file_not_read", &path, &error.to_string());
                return Vec::new();
            }
        };
        let frames = WalFrame::all_of(&raw);
        let mut files = self.files();
        if frames.is_empty() {
            if !raw.is_empty() {
                log_file_error(
                    "cold_tap_spool_file_damaged",
                    &path,
                    "no batch in it is whole",
                );
            }
            files.wal.commit_segment(file.0);
        } else {
            files.waiting.insert(file.0, frames.len());
        }
        let batch = |frame: WalFrame| (frame.job, frame.batch_uid & MASKED != 0);
        frames.into_iter().map(batch).collect()
    }

    #[cfg(test)]
    pub(super) fn bytes(&self) -> u64 {
        self.files().wal.total_bytes()
    }
}

/// Brings a batch safely to the disk, if that is asked for.
#[derive(Debug)]
pub(super) struct Synced {
    sync: Arc<WalSync>,
    append: u64,
}

impl Synced {
    pub(super) async fn wait(self) -> bool {
        self.sync.wait(self.append).await
    }

    pub(super) fn wait_here(&self) -> bool {
        self.sync.flush(self.append)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn open(dir: &std::path::Path, max: u64) -> (Journal, Vec<KeptIn>) {
        let proof = ArchiveProof::new(Duration::from_secs(1));
        Journal::open(dir.to_owned(), max, true, proof).unwrap()
    }

    fn keep(journal: &Journal, text: &str) -> KeptIn {
        let batch = Bytes::copy_from_slice(text.as_bytes());
        let (file, synced) = journal.keep(ExportKind::Logs, &batch, 1, true).unwrap();
        assert!(synced.unwrap().wait_here());
        file
    }

    #[test]
    fn what_was_not_stored_is_there_after_a_crash() {
        let dir = std::env::temp_dir().join(format!("hallow-journal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (journal, left) = open(&dir, 64 * 1024 * 1024);
        assert_eq!(left, []);
        let large = "x".repeat(2 * 1024 * 1024);
        let first = [keep(&journal, "one"), keep(&journal, "two")];
        let second = keep(&journal, &large);
        let third = keep(&journal, &large);
        assert!(first[0] == first[1] && first[1] != second && second != third);
        // (a file stays until all of its batches are stored)
        journal.stored(&[first[0], second]);
        drop(journal);

        let (journal, left) = open(&dir, 64 * 1024 * 1024);
        assert_eq!(left, [first[0], third]);
        let texts = |file| {
            let batches = journal.read(file).into_iter();
            let text = |(job, is_masked): (ExportJob, bool)| {
                assert!(is_masked);
                String::from_utf8(job.payload.to_vec()).unwrap()
            };
            batches.map(text).collect::<Vec<_>>()
        };
        assert_eq!(texts(first[0]), ["one", "two"]);
        assert_eq!(texts(third), [large]);
        let new = keep(&journal, "three");
        assert!(new != first[0] && new != third);
        journal.stored(&[first[0], third, first[0], new]);
        assert_eq!(journal.bytes(), 0);
        assert_eq!(open(&dir, 64 * 1024 * 1024).1, []);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_full_disk_ends_the_proof() {
        let dir = std::env::temp_dir().join(format!("hallow-journal-full-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (journal, _) = open(&dir, 64 * 1024);
        assert!(!journal.proof.holds());
        journal.proof.renew();
        assert!(journal.proof.holds());
        let batch = Bytes::from(vec![b'x'; 40 * 1024]);
        let keep = || journal.keep(ExportKind::Logs, &batch, 1, true);
        let (file, _) = keep().unwrap();
        assert!(journal.proof.holds());
        assert!(keep().is_none() && !journal.proof.holds());
        // (what was stored before does not say that there is room now)
        journal.proof.renew();
        assert!(!journal.proof.holds());
        journal.stored(&[file]);
        assert!(keep().is_some() && journal.proof.holds());
        journal.proof.end();
        assert!(!journal.proof.holds());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
