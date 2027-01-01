//! The disk buffer of a destination: batches wait here while the destination cannot take them.

use crate::exporter::ExportJob;
use crate::wal::{
    DiskWal, Frame, TakenSegment, WalAppendError, WalFrame, WalFullPolicy, WalMetrics, WalSync,
};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use tokio::sync::Notify;

/// The buffers that are open, by folder. After a change of the settings the new destinations start
/// while the old ones still send, and both have to use the same buffer.
static OPEN: Mutex<BTreeMap<PathBuf, Weak<DiskBuffer>>> = Mutex::new(BTreeMap::new());

#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub max_bytes: u64,
    pub segment_bytes: u64,
    /// What is stored has to survive a crash of the machine.
    pub flushes: bool,
    pub policy: WalFullPolicy,
}

#[derive(Debug)]
pub(super) struct DiskBuffer {
    wal: Mutex<DiskWal>,
    metrics: Arc<WalMetrics>,
    /// It takes no more until something was sent.
    is_full: AtomicBool,
    /// Something new waits here.
    pub filled: Notify,
    /// Something was sent, so there is room.
    pub room: Notify,
}

/// A batch that was put here.
#[derive(Debug)]
pub(super) struct Stored {
    sync: Option<Arc<WalSync>>,
    append: u64,
    /// What was deleted for it.
    pub evicted_segments: u64,
    pub evicted_events: u64,
}

impl Stored {
    /// Flush it and all before it, if that is asked for. The thread waits. Returns whether it is
    /// safe.
    pub(super) fn flush(&self) -> bool {
        let sync = self.sync.as_ref();
        sync.is_none_or(|sync| sync.flush(self.append))
    }

    /// The same without keeping the thread waiting.
    pub(super) async fn flushed(self) -> bool {
        match self.sync {
            Some(sync) => sync.wait(self.append).await,
            None => true,
        }
    }
}

impl DiskBuffer {
    /// Open the buffer in this folder, or share it with who has it open.
    pub(super) fn open(dir: &Path, limits: Limits) -> io::Result<Arc<Self>> {
        std::fs::create_dir_all(dir)?;
        let dir = std::fs::canonicalize(dir)?;
        let mut open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
        open.retain(|_, buffer| buffer.strong_count() > 0);
        let Limits {
            max_bytes,
            segment_bytes,
            flushes,
            policy,
        } = limits;
        if let Some(buffer) = open.get(&dir).and_then(Weak::upgrade) {
            buffer.wal().set_limits(max_bytes, segment_bytes, flushes);
            buffer.note_room();
            return Ok(buffer);
        }
        let metrics = Arc::new(WalMetrics::default());
        let folder = dir.clone();
        let wal = DiskWal::open_with_policy(
            folder,
            max_bytes,
            segment_bytes,
            flushes,
            policy,
            Arc::clone(&metrics),
        )?;
        let is_full = policy == WalFullPolicy::RejectWhenFull && wal.is_full();
        let buffer = Arc::new(Self {
            wal: Mutex::new(wal),
            metrics,
            is_full: AtomicBool::new(is_full),
            filled: Notify::new(),
            room: Notify::new(),
        });
        open.insert(dir, Arc::downgrade(&buffer));
        Ok(buffer)
    }

    /// The buffer in this folder if somebody uses it, or if something was left there.
    pub(super) fn left_over(dir: &Path, limits: Limits) -> io::Result<Option<Arc<Self>>> {
        let Ok(folder) = std::fs::canonicalize(dir) else {
            return Ok(None);
        };
        let is_open = || {
            let open = OPEN.lock().unwrap_or_else(PoisonError::into_inner);
            open.get(&folder).is_some_and(|b| b.strong_count() > 0)
        };
        let is_segment = |entry: io::Result<std::fs::DirEntry>| {
            entry.is_ok_and(|entry| entry.path().extension().is_some_and(|ext| ext == "wal"))
        };
        if is_open() || std::fs::read_dir(&folder)?.any(is_segment) {
            return Self::open(dir, limits).map(Some);
        }
        Ok(None)
    }

    fn wal(&self) -> MutexGuard<'_, DiskWal> {
        self.wal.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn store(
        &self,
        frame: &Frame,
        policy: WalFullPolicy,
    ) -> Result<Stored, WalAppendError> {
        let mut wal = self.wal();
        let appended = wal.append_frame(frame, policy);
        if policy == WalFullPolicy::RejectWhenFull
            && (matches!(appended, Err(WalAppendError::DiskFull)) || wal.is_full())
        {
            self.is_full.store(true, Ordering::Release);
        }
        let sync = wal.sync();
        drop(wal);
        let appended = appended?;
        self.filled.notify_one();
        Ok(Stored {
            sync,
            append: appended.append,
            evicted_segments: appended.evicted_segments,
            evicted_events: appended.evicted_events,
        })
    }

    pub(super) fn is_full(&self) -> bool {
        self.is_full.load(Ordering::Acquire)
    }

    /// Whether so many bytes more would be too many. `on_the_way` counts only if something is here
    /// already.
    pub(super) fn is_full_for(&self, bytes: u64, on_the_way: u64) -> bool {
        let wal = self.wal();
        let on_the_way = if wal.has_pending() { on_the_way } else { 0 };
        wal.is_full_for(bytes.saturating_add(on_the_way))
    }

    fn note_room(&self) {
        if !self.wal().is_full() {
            self.is_full.store(false, Ordering::Release);
            self.room.notify_waiters();
        }
    }

    pub(super) fn bytes(&self) -> u64 {
        self.wal().total_bytes()
    }

    /// How many places in its files could not be read.
    pub(super) fn damaged(&self) -> u64 {
        self.metrics.corrupt_records.load(Ordering::Relaxed)
    }

    pub(super) fn is_empty(&self) -> bool {
        !self.wal().has_pending()
    }

    /// Whether something is here that nobody sends yet.
    pub(super) fn has_waiting(&self) -> bool {
        self.wal().oldest_waiting().is_some()
    }

    /// Whether this is enough for a batch, see [`DiskWal::has_batch`].
    pub(super) fn has_batch(&self, bytes: u64, events: u64) -> bool {
        self.wal().has_batch(bytes, events)
    }

    /// The newest segment. What comes in from now on goes to another one.
    pub(super) fn close_newest(&self) -> Option<u64> {
        let mut wal = self.wal();
        wal.seal_if_nonempty();
        Some(wal.segment_ids()?.1)
    }

    pub(super) fn oldest_waiting(&self) -> Option<u64> {
        self.wal().oldest_waiting()
    }

    /// The oldest segment that nobody sends yet, for the caller alone.
    pub(super) async fn take(self: &Arc<Self>) -> io::Result<Option<Taken>> {
        loop {
            let Some(segment) = self.wal().take_oldest() else {
                return Ok(None);
            };
            let mut taken = Taken {
                buffer: Arc::clone(self),
                segment,
                total: usize::MAX,
                frames: Vec::new(),
            };
            let (read, found) = tokio::task::spawn_blocking(move || {
                let found = taken.segment.read();
                (taken, found)
            })
            .await
            .map_err(io::Error::other)?;
            taken = read;
            match found? {
                Some(found) => {
                    self.wal().note_frames(taken.segment.id, &found);
                    taken.total = found.total;
                    taken.frames = found.left;
                }
                None => taken.total = 0,
            }
            if taken.frames.is_empty() {
                // Damaged, or all of it had arrived before a crash.
                taken.segment.progress = taken.total;
                continue;
            }
            return Ok(Some(taken));
        }
    }
}

/// A segment that is on its way. When this is dropped, the segment is deleted if all of it has
/// arrived, and otherwise others can take the rest.
#[derive(Debug)]
pub(super) struct Taken {
    buffer: Arc<DiskBuffer>,
    segment: TakenSegment,
    total: usize,
    /// What has to be sent, with the place in the segment.
    pub frames: Vec<(usize, WalFrame)>,
}

impl Taken {
    pub(super) const fn id(&self) -> u64 {
        self.segment.id
    }

    /// These frames need not be sent again.
    pub(super) fn note_arrived(&mut self, frames: impl IntoIterator<Item = usize>) {
        let TakenSegment {
            id,
            progress,
            arrived,
            ..
        } = &mut self.segment;
        arrived.extend(frames);
        let before = *progress;
        while arrived.remove(progress) {
            *progress += 1;
        }
        if *progress > before && *progress < self.total {
            // (without it, some are sent twice after a crash)
            let _ = self
                .buffer
                .wal()
                .checkpoint_segment_progress(*id, *progress);
        }
    }

    pub(super) const fn is_done(&self) -> bool {
        self.segment.progress >= self.total
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        let id = self.segment.id;
        if !self.is_done() {
            let arrived = std::mem::take(&mut self.segment.arrived);
            self.buffer.wal().give_back(id, arrived);
            self.buffer.filled.notify_one();
            return;
        }
        if self.buffer.wal().ack_segment(id).is_err() {
            // It cannot be deleted, so it stays taken. It is sent again after a restart.
            return;
        }
        self.buffer.note_room();
    }
}

/// The folder for the buffer of destination `name`, in `parent`.
pub(super) fn folder_of(parent: &Path, name: &str) -> PathBuf {
    let mut folder = String::new();
    for byte in name.trim().bytes() {
        if byte.is_ascii_alphanumeric() || b"-_".contains(&byte) {
            folder.push(char::from(byte));
        } else {
            let _ = std::fmt::Write::write_fmt(&mut folder, format_args!("%{byte:02X}"));
        }
    }
    parent.join(folder)
}

/// Batches in the form that goes to the disk. Text is compressed, unless it is already.
pub(super) fn frame_of(job: &ExportJob, batch_uid: u64, is_compressed: bool) -> Frame {
    if is_compressed {
        Frame::plain(job, batch_uid)
    } else {
        Frame::compressed(job, batch_uid)
    }
}
