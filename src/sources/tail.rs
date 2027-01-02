//! Checkpointed file and directory tailer (`[sources.files]`).
//!
//! One reader follows the watched files and hands out chunks of whole lines. Worker threads each
//! take a chunk, split it into logs and pass these on: encoded for their destinations on the direct
//! path, or as OTLP for the log shards on the standard path. What is not complete yet at the end of
//! a chunk stays in the file, so a checkpoint only has to say how far each file was read.

use crate::byte_marks::ByteMarks;
use crate::direct_path::{
    DirectBatchSession, DirectLogContext, DirectLogState, LogText, ReadyDirectBatch,
    append_attribute,
};
use crate::sources::edge::{
    ContainerLogFormat, CriPartialAssembler, K8sPodLogMeta, parse_k8s_pod_log_path,
    split_cri_line_ref,
};
use crate::sources::syslog::state_replaced;
use crate::sources::{
    OtlpLogBatchEncoder, SourceMetrics, SourceSink, StreamStop, hand_over_direct_batches,
    mini_json, persist_direct_batches, send_logs_blocking_until_shutdown, unix_now_ns,
};
use crate::tape::MultilineAssembler;
use bytes::Bytes;
use memchr::memrchr;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::{JoinHandle, spawn_blocking};

/// Text that is read and passed on at a time.
const CHUNK_BYTES: usize = 512 * 1024;
/// A longer line becomes several logs.
const MAX_LINE_BYTES: usize = 1024 * 1024;
/// A line that a container runtime wrote in parts becomes several logs when it takes more than this.
const MAX_SPLIT_LINE_BYTES: usize = 4 * 1024 * 1024;
const MAX_WORKERS: usize = 16;
/// Threads that read at the same time unless `tail_workers` says how many.
const MAX_AUTO_WORKERS: usize = 8;
/// Longest time between a log being read and its batch being sent and its checkpoint being saved.
const FLUSH_INTERVAL: Duration = Duration::from_millis(250);
/// Programs may write to a file for some time after it was moved away.
const MOVED_GRACE: Duration = Duration::from_secs(5);
/// Files that stay open while nothing is written to them.
const MAX_IDLE_OPEN: usize = 256;
/// How long the position in a file is kept after the file has gone.
const KEEP_POSITION: Duration = Duration::from_hours(24);

/// Declarative `[sources.files]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileTailConfig {
    pub enabled: bool,
    /// Exact paths or directory globs (e.g. `["/var/log/app/*.log"]`).
    pub paths: Vec<String>,
    /// Crash-safe JSON file storing `{path -> {inode, offset}}` checkpoints.
    pub checkpoint_path: String,
    /// The service of logs is the name of their container or file, and this when the name of the
    /// file is not UTF-8. The step `set` can give them any other.
    pub default_service: String,
    pub poll_interval_ms: u64,
    pub multiline: bool,
    pub multiline_max_lines: usize,
    /// Most lines in one OTLP batch on the standard path.
    pub batch_max_lines: usize,
    /// Whether to read what is in the files when Hallow sees them for the first time. Files that
    /// are made later are always read from the start.
    pub start_at_beginning: bool,
    /// Container log envelope auto-unwrapping mode (`"auto"`, `"none"`, `"cri"`, `"docker"`).
    pub container_log_format: ContainerLogFormat,
    /// Maximum buffered bytes per stream when reassembling CRI partial (`P`) lines.
    pub cri_max_partial_bytes: usize,
    /// Threads that read files at the same time. `0` is one thread on the standard path, and as
    /// many as there is work for (up to 8, one per core) on the direct path.
    pub tail_workers: usize,
    /// What `host.name` says in each log. The name of this machine when not set, and no such field
    /// when empty. Logs of pods say `k8s.node.name` instead, from the variable `NODE_NAME`.
    pub host: Option<String>,
}

impl Default for FileTailConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
            checkpoint_path: String::new(),
            default_service: "file-tail".to_owned(),
            poll_interval_ms: 100,
            multiline: false,
            multiline_max_lines: 64,
            batch_max_lines: 256,
            start_at_beginning: true,
            container_log_format: ContainerLogFormat::Auto,
            cri_max_partial_bytes: 256 * 1024,
            tail_workers: 0,
            host: None,
        }
    }
}

impl FileTailConfig {
    /// The machine that the files are on.
    fn machine(&self) -> Machine {
        let own = || gethostname::gethostname().to_string_lossy().into_owned();
        let host = self.host.as_ref().map(|name| name.trim().to_owned());
        let node = std::env::var("NODE_NAME").unwrap_or_default();
        Machine {
            host: host.unwrap_or_else(own).into(),
            node: node.trim().into(),
        }
    }
}

/// The names of the machine that the files are on, or nothing.
#[derive(Debug, Clone, Default)]
struct Machine {
    host: Arc<str>,
    node: Arc<str>,
}

/// What a file source leaves for the one that replaces it when the settings change. That one waits
/// until the lock is free.
#[derive(Debug, Clone, Default)]
pub struct FileTailTurn(Arc<tokio::sync::Mutex<Option<Left>>>);

/// The files, and how far they were read.
#[derive(Debug)]
struct Left {
    files: Vec<Watched>,
    /// Where they were looked for.
    paths: Vec<String>,
}

/// Handle to live file tailer task.
#[derive(Debug)]
pub struct FileTailHandle {
    task: Option<JoinHandle<()>>,
}

impl FileTailHandle {
    /// Wait for the file tailer to flush checkpoints and exit after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// A position in a checkpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FileCursor {
    inode: u64,
    offset: u64,
}

/// Pure-Rust wildcard matcher supporting `*` and `?` against a file name.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// `*` and `?` stay in one folder, and `**` is any number of folders.
const PATTERN_RULES: glob::MatchOptions = glob::MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

/// `**` at the end finds the files too, not only the folders.
fn file_pattern(raw: &str) -> String {
    let inner = if raw.ends_with("**") { "/*" } else { "" };
    format!("{raw}{inner}")
}

/// Why a pattern in `paths` cannot be used.
pub(crate) fn pattern_error(raw: &str) -> Option<String> {
    let err = glob::Pattern::new(&file_pattern(raw)).err()?;
    Some(format!("sources.files.paths has '{raw}': {}", err.msg))
}

pub(crate) fn expand_watch_paths(patterns: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw in patterns {
        let path = Path::new(raw);
        if path.is_file() {
            out.push(path.to_path_buf());
        } else if raw.contains(['*', '?', '['])
            && let Ok(found) = glob::glob_with(&file_pattern(raw), PATTERN_RULES)
        {
            out.extend(found.flatten().filter(|path| path.is_file()));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn load_checkpoints(path: &str) -> HashMap<String, FileCursor> {
    let mut map = HashMap::new();
    if path.trim().is_empty() {
        return map;
    }
    let Ok(raw) = std::fs::read(path) else {
        return map;
    };
    let _ = mini_json::for_each_object_field(&raw, |k, v| {
        let mut cur = FileCursor::default();
        let _ = mini_json::for_each_object_field(v, |fk, fv| {
            let s = mini_json::value_as_string(fv);
            if fk == "inode" {
                cur.inode = s.parse().unwrap_or(0);
            } else if fk == "offset" {
                cur.offset = s.parse().unwrap_or(0);
            }
        });
        map.insert(k.to_owned(), cur);
    });
    map
}

fn save_checkpoints_atomic(path: &str, map: &HashMap<String, FileCursor>) {
    if path.trim().is_empty() {
        return;
    }
    let mut out = String::from("{");
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let c = map[*k];
        let esc = k.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = write!(
            out,
            "\"{esc}\":{{\"inode\":{},\"offset\":{}}}",
            c.inode, c.offset
        );
    }
    out.push('}');
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, out.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

// ============================================================================
// Watched files
// ============================================================================

/// What all logs of a file have in common.
#[derive(Debug)]
struct Origin {
    path: String,
    service: String,
    pod: Option<K8sPodLogMeta>,
    machine: Machine,
}

/// The name of the container that writes this file, in the folders of Kubernetes and Docker.
pub(crate) fn container_name(path: &Path) -> Option<String> {
    if let Some(pod) = parse_k8s_pod_log_path(&path.to_string_lossy()) {
        return Some(pod.container);
    }
    // containers/<id>/<id>-json.log, and the name is in a file next to it
    let id = path.file_name()?.to_str()?.split_once("-json.log")?.0;
    let folder = path.parent()?;
    if id.is_empty() || folder.file_name()? != id {
        return None;
    }
    let about = std::fs::read(folder.join("config.v2.json")).ok()?;
    let mut name = String::new();
    let _ = mini_json::for_each_object_field(&about, |key, value| {
        if key == "Name" {
            name = mini_json::value_as_string(value);
        }
    });
    let name = name.trim_start_matches('/');
    (!name.is_empty()).then(|| name.to_owned())
}

impl Origin {
    fn new(path: &Path, default_service: &str, machine: Machine) -> Self {
        let key = path.to_string_lossy().into_owned();
        let pod = parse_k8s_pod_log_path(&key);
        let service = container_name(path).unwrap_or_else(|| {
            let name = path.file_name().and_then(|name| name.to_str());
            name.unwrap_or(default_service).to_owned()
        });
        Self {
            path: key,
            service,
            pod,
            machine,
        }
    }

    /// The attributes of its logs from `stream`. Those without a key are not there.
    fn attributes<'a>(&'a self, stream: &'a str) -> [(&'static [u8], &'a [u8]); 7] {
        let mut all: [(&[u8], &[u8]); 7] = [(b"", b""); 7];
        all[0] = (b"log.file.path", self.path.as_bytes());
        if !stream.is_empty() {
            all[1] = (b"log.iostream", stream.as_bytes());
        }
        if let Some(pod) = &self.pod {
            all[2] = (b"k8s.namespace.name", pod.namespace.as_bytes());
            all[3] = (b"k8s.pod.name", pod.pod.as_bytes());
            all[4] = (b"k8s.pod.uid", pod.uid.as_bytes());
            all[5] = (b"k8s.container.name", pod.container.as_bytes());
        }
        let (name, machine) = match &self.pod {
            Some(_) => (&b"k8s.node.name"[..], &self.machine.node),
            None => (&b"host.name"[..], &self.machine.host),
        };
        if !machine.is_empty() {
            all[6] = (name, machine.as_bytes());
        }
        all
    }
}

/// Tells files apart whatever their paths are. The device is not in checkpoints, and file systems
/// without such numbers have 0 for all files.
#[derive(Debug, Clone, Copy)]
struct FileId {
    device: Option<u64>,
    inode: u64,
}

impl FileId {
    /// The file that `path` names now, and its length.
    fn at(path: &Path) -> Option<(Self, u64)> {
        #[cfg(unix)]
        {
            let meta = std::fs::metadata(path).ok()?;
            meta.is_file().then(|| (Self::of(&meta), meta.len()))
        }
        // (Windows only tells it for an open file)
        #[cfg(not(unix))]
        {
            let file = File::open(path).ok()?;
            let meta = file.metadata().ok()?;
            meta.is_file().then(|| (Self::of_open(&file), meta.len()))
        }
    }

    #[cfg(unix)]
    fn of(meta: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: Some(meta.dev()),
            inode: meta.ino(),
        }
    }

    fn of_open(file: &File) -> Self {
        let unknown = Self {
            device: None,
            inode: 0,
        };
        #[cfg(unix)]
        return file.metadata().map_or(unknown, |meta| Self::of(&meta));
        #[cfg(not(unix))]
        return winevents::files::id_of(file).map_or(unknown, |(device, inode)| Self {
            device: Some(device),
            inode,
        });
    }

    fn is_same(self, other: Self) -> bool {
        self.inode != 0 && self.may_be(other)
    }

    fn may_be(self, other: Self) -> bool {
        let same_device = match (self.device, other.device) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        self.inode == 0 || other.inode == 0 || (self.inode == other.inode && same_device)
    }
}

/// Whether `new` is what log rotation makes of `old`, such as `app.log.1` or `app-20261225.log`
/// for `app.log`.
fn is_rotated_name(old: &Path, new: &Path) -> bool {
    let text =
        |name: Option<&std::ffi::OsStr>| name.and_then(|name| name.to_str().map(str::to_owned));
    let (Some(stem), Some(name)) = (text(old.file_stem()), text(new.file_name())) else {
        return false;
    };
    old != new
        && old.parent() == new.parent()
        && name
            .strip_prefix(&stem)
            .is_some_and(|rest| rest.starts_with(['.', '-', '_']))
}

/// What there is to read in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rest {
    Nothing,
    Lines,
    /// Not a whole line yet.
    Incomplete,
    /// Nothing will be added any more, so whole lines or not.
    Last,
}

/// A file and how far it was read.
#[derive(Debug)]
struct Watched {
    path: PathBuf,
    origin: Arc<Origin>,
    id: FileId,
    offset: u64,
    len: u64,
    /// Stays open, so that the file can be read to its end when its path names another one.
    file: Option<File>,
    rest: Rest,
    /// A worker has the last chunk of it.
    busy: bool,
    changed: Instant,
    /// Since when its path does not name it.
    moved: Option<Instant>,
    /// Another file is read under its path.
    replaced: bool,
}

impl Watched {
    fn new(path: PathBuf, id: FileId, offset: u64, cfg: &FileTailConfig, on: &Machine) -> Self {
        let origin = Origin::new(&path, &cfg.default_service, on.clone());
        Self {
            origin: Arc::new(origin),
            path,
            id,
            offset,
            len: offset,
            file: None,
            rest: Rest::Nothing,
            busy: false,
            changed: Instant::now(),
            moved: None,
            replaced: false,
        }
    }

    fn is_pending(&self) -> bool {
        matches!(self.rest, Rest::Lines | Rest::Last)
    }

    fn set_len(&mut self, len: u64, now: Instant) {
        if len < self.offset {
            // It was emptied and is written from the start again.
            self.offset = 0;
        }
        let is_new = len != self.len;
        if is_new {
            self.len = len;
            self.changed = now;
        }
        if len == self.offset {
            self.rest = Rest::Nothing;
        } else if is_new || self.rest != Rest::Incomplete {
            self.rest = Rest::Lines;
        }
    }

    /// Its path names it, and it has `len` bytes.
    fn is_there(&mut self, id: FileId, len: u64, now: Instant) {
        self.id = id;
        self.moved = None;
        self.set_len(len, now);
    }

    /// Its path does not name it any more. Returns whether there is more to read. It is closed some
    /// time after the last log.
    fn is_gone(&mut self, now: Instant) -> bool {
        if self.moved.is_none() {
            self.moved = Some(now);
            if self.file.is_none() {
                self.file = self.find_moved();
            }
        }
        let Some(len) = self
            .file
            .as_ref()
            .map(|file| file.metadata().map_or(0, |meta| meta.len()))
        else {
            self.rest = Rest::Nothing;
            return false;
        };
        self.set_len(len.max(self.offset), now);
        let since = self.moved.map_or(self.changed, |at| at.max(self.changed));
        if now.duration_since(since) >= MOVED_GRACE {
            match self.rest {
                Rest::Incomplete => self.rest = Rest::Last,
                Rest::Nothing => self.file = None,
                Rest::Lines | Rest::Last => {}
            }
        }
        self.is_pending()
    }

    /// Find it after it was renamed while it was not open.
    fn find_moved(&self) -> Option<File> {
        let entries = std::fs::read_dir(self.path.parent()?).ok()?;
        entries.flatten().find_map(|entry| {
            let path = entry.path();
            if !is_rotated_name(&self.path, &path) {
                return None;
            }
            let (id, len) = FileId::at(&path)?;
            let same = self.id.is_same(id) && len >= self.offset;
            same.then(|| File::open(&path).ok()).flatten()
        })
    }

    fn open(&mut self) -> Option<&mut File> {
        if self.file.is_none() {
            let file = File::open(&self.path).ok()?;
            // The path may name another file by now.
            let same = self.id.may_be(FileId::of_open(&file));
            self.file = same.then_some(file);
        }
        self.file.as_mut()
    }

    /// Add the next whole lines to `chunk`. Returns `false` when they need an empty one.
    fn read(&mut self, index: usize, chunk: &mut Chunk, split_lines: bool) -> bool {
        let start = chunk.used;
        let mut want = CHUNK_BYTES.saturating_sub(start);
        loop {
            let left = usize::try_from(self.len - self.offset).unwrap_or(usize::MAX);
            let want_now = want.min(left);
            let offset = self.offset;
            let Some(got) = self
                .open()
                .and_then(|file| chunk.read(start, want_now, file, offset).ok())
            else {
                // Maybe next time.
                self.rest = Rest::Nothing;
                return true;
            };
            let text = &chunk.data[start..start + got];
            let mut end = memrchr(b'\n', text).map_or(0, |at| at + 1);
            if self.rest == Rest::Last && got == left {
                end = got;
            } else if end == 0 && got >= MAX_LINE_BYTES {
                end = MAX_LINE_BYTES;
            } else if split_lines {
                let whole = whole_lines(&text[..end]);
                if whole > 0 || got < MAX_SPLIT_LINE_BYTES {
                    end = whole;
                }
            }
            if end > 0 {
                self.offset += end as u64;
                if self.offset == self.len {
                    self.rest = Rest::Nothing;
                }
                chunk.used += end;
                chunk.parts.push(Part {
                    file: index,
                    origin: Arc::clone(&self.origin),
                    range: start..start + end,
                    offset,
                    read_ns: unix_now_ns(),
                });
                return true;
            }
            if got < want_now || want_now == left {
                // The rest is not written yet.
                self.rest = Rest::Incomplete;
                return true;
            }
            if start > 0 {
                return false;
            }
            want = (want * 2).min(MAX_SPLIT_LINE_BYTES);
        }
    }
}

/// How much of `text` is whole when container runtimes split long lines: parts (`P`) without their
/// last one (`F`) are left for later, with everything after them.
fn whole_lines(text: &[u8]) -> usize {
    let mut end = text.len();
    while end > 0 {
        // For each stream: where an unfinished line starts, and whether that is known.
        let (mut open, mut known) = ([None; 2], [false; 2]);
        let mut at = end;
        while at > 0 && known != [true; 2] {
            let start = memrchr(b'\n', &text[..at - 1]).map_or(0, |nl| nl + 1);
            let line = &text[start..at - 1];
            match split_cri_line_ref(line.strip_suffix(b"\r").unwrap_or(line)) {
                Some((_, stream, is_part, _)) => {
                    let stream = usize::from(stream == "stderr");
                    if !known[stream] {
                        known[stream] = !is_part;
                        open[stream] = is_part.then_some(start).or(open[stream]);
                    }
                }
                // Not such a file.
                None if at == text.len() => return end,
                None => {}
            }
            at = start;
        }
        match open.into_iter().flatten().min() {
            Some(start) => end = start,
            None => break,
        }
    }
    end
}

/// Whole lines of one or more files.
#[derive(Debug, Default)]
struct Chunk {
    data: Vec<u8>,
    used: usize,
    parts: Vec<Part>,
}

/// The lines of one file in a chunk.
#[derive(Debug)]
struct Part {
    file: usize,
    origin: Arc<Origin>,
    range: Range<usize>,
    /// Where they start in the file.
    offset: u64,
    /// When they were read, for lines without a time.
    read_ns: u64,
}

impl Chunk {
    /// Read up to `want` bytes at `offset` into `data[start..]`.
    fn read(
        &mut self,
        start: usize,
        want: usize,
        file: &mut File,
        offset: u64,
    ) -> std::io::Result<usize> {
        if self.data.len() < start + want {
            self.data.resize(start + want, 0);
        }
        let space = &mut self.data[start..start + want];
        file.seek(SeekFrom::Start(offset))?;
        let mut got = 0;
        while got < want {
            match file.read(&mut space[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(got)
    }
}

/// Reads all watched files, one chunk at a time.
#[derive(Debug, Default)]
struct Reader {
    files: Vec<Watched>,
    /// The file whose turn it is.
    next: usize,
    /// Only give out more of a file when its last chunk is done, to keep its logs in order.
    in_order: bool,
    machine: Machine,
    /// Files that are not known now were made after the start.
    has_looked: bool,
}

impl Reader {
    fn new(cfg: &FileTailConfig) -> Self {
        let machine = cfg.machine();
        let saved = load_checkpoints(&cfg.checkpoint_path).into_iter();
        let files = saved.map(|(path, cursor)| {
            let id = FileId {
                device: None,
                inode: cursor.inode,
            };
            Watched::new(path.into(), id, cursor.offset, cfg, &machine)
        });
        Self {
            files: files.collect(),
            machine: machine.clone(),
            ..Self::default()
        }
    }

    /// Look at what the paths name now. Returns how many bytes there are to read.
    fn refresh(&mut self, cfg: &FileTailConfig) -> u64 {
        let now = Instant::now();
        let mut known = HashMap::with_capacity(self.files.len());
        let mut files = Vec::with_capacity(self.files.len());
        for mut file in self.files.drain(..) {
            file.busy = false;
            if !file.replaced {
                known.insert(file.path.clone(), file);
            } else if file.is_gone(now) || file.file.is_some() {
                files.push(file);
            }
        }
        let mut arrivals = Vec::new();
        let mut gone = Vec::new();
        for path in expand_watch_paths(&cfg.paths) {
            let Some((id, len)) = FileId::at(&path) else {
                continue;
            };
            match known.remove(&path) {
                Some(mut file) if file.id.may_be(id) => {
                    file.is_there(id, len, now);
                    files.push(file);
                }
                before => {
                    arrivals.push((path, id, len, before.is_some()));
                    gone.extend(before);
                }
            }
        }
        gone.extend(known.into_values());

        // A file that was renamed goes on under its new path.
        arrivals.retain(|(path, id, len, _)| {
            let renamed = gone.iter().position(|old| {
                old.id.is_same(*id) && (old.file.is_some() || is_rotated_name(&old.path, path))
            });
            let Some(renamed) = renamed else { return true };
            let mut file = gone.swap_remove(renamed);
            file.path.clone_from(path);
            file.is_there(*id, *len, now);
            files.push(file);
            false
        });
        for (path, id, len, was_known) in arrivals {
            let from_start = was_known || cfg.start_at_beginning || self.has_looked;
            if let Some(before) = gone.iter().position(|old| old.path == path) {
                let mut old = gone.swap_remove(before);
                if old.is_gone(now) {
                    // First the rest of the old file.
                    files.push(old);
                    continue;
                }
                old.replaced = true;
                files.extend(old.file.is_some().then_some(old));
            }
            let offset = if from_start { 0 } else { len };
            let mut file = Watched::new(path, id, offset, cfg, &self.machine);
            file.set_len(len, now);
            files.push(file);
        }
        for mut file in gone {
            file.is_gone(now);
            let since = file.moved.unwrap_or(now);
            if file.file.is_some() || now.duration_since(since) < KEEP_POSITION {
                files.push(file);
            }
        }
        self.files = files;
        self.has_looked = true;
        self.close_idle();
        self.files
            .iter()
            .filter(|file| file.is_pending())
            .map(|file| file.len - file.offset)
            .sum()
    }

    fn close_idle(&mut self) {
        let open = self.files.iter().filter(|file| file.file.is_some()).count();
        if open <= MAX_IDLE_OPEN {
            return;
        }
        let mut idle: Vec<&mut Watched> = self
            .files
            .iter_mut()
            .filter(|file| file.file.is_some() && !file.is_pending() && file.moved.is_none())
            .collect();
        idle.sort_by_key(|file| file.changed);
        for file in idle.into_iter().take(open - MAX_IDLE_OPEN) {
            file.file = None;
        }
    }

    /// Fill `chunk` with the next lines. It stays empty when there are none.
    fn fill(&mut self, chunk: &mut Chunk, split_lines: bool) {
        for done in chunk.parts.drain(..) {
            if let Some(file) = self.files.get_mut(done.file) {
                file.busy = false;
            }
        }
        chunk.used = 0;
        for _ in 0..self.files.len() {
            let index = self.next % self.files.len();
            let file = &mut self.files[index];
            if file.is_pending() && !file.busy {
                if !file.read(index, chunk, split_lines) {
                    return;
                }
                file.busy = self.in_order && chunk.parts.last().is_some_and(|p| p.file == index);
            }
            self.next = index + 1;
            if chunk.used >= CHUNK_BYTES / 2 {
                return;
            }
        }
    }

    /// Its files, for a reader with other settings. That one has to open them again to go on, except
    /// for those that no path names any more.
    fn take_files(&mut self) -> Vec<Watched> {
        for file in &mut self.files {
            if file.moved.is_none() {
                file.file = None;
            }
        }
        std::mem::take(&mut self.files)
    }

    /// Go on with what a reader with other settings left.
    fn go_on(&mut self, left: Left, cfg: &FileTailConfig) {
        // (a new path can have files that were there before)
        self.has_looked = left.paths == cfg.paths;
        if left.files.is_empty() {
            return;
        }
        self.files = left.files;
        for file in &mut self.files {
            let path = Path::new(&file.origin.path);
            let origin = Origin::new(path, &cfg.default_service, self.machine.clone());
            file.origin = Arc::new(origin);
        }
    }

    /// `open` says for each path where a log starts that is read, but can still get more lines.
    fn save(&self, path: &str, open: &HashMap<String, u64>) {
        let cursors = self.files.iter().filter(|file| !file.replaced).map(|file| {
            let start = open.get(&file.origin.path).copied().unwrap_or(u64::MAX);
            let cursor = FileCursor {
                inode: file.id.inode,
                offset: file.offset.min(start),
            };
            (file.path.to_string_lossy().into_owned(), cursor)
        });
        save_checkpoints_atomic(path, &cursors.collect());
    }
}

// ============================================================================
// Splitting into logs and passing them on
// ============================================================================

/// The streams of container logs. Other files have none.
const STREAMS: [&str; 3] = ["", "stdout", "stderr"];

/// The attributes of a file's logs as OTLP has them, for each of [`STREAMS`]. They are masked,
/// unless something wants them as they are, such as pipelines.
#[derive(Debug, Default)]
struct EncodedAttributes {
    origin: Option<Arc<Origin>>,
    encoded: [Vec<u8>; 3],
}

impl EncodedAttributes {
    fn encode(origin: &Origin, stream: &str, state: &DirectLogState) -> Vec<u8> {
        let mut cache = state.pii.new_cache();
        let mut out = Vec::with_capacity(384);
        for (key, value) in origin.attributes(stream) {
            let value = if state.takes_unmasked() {
                Some(Cow::Borrowed(value))
            } else {
                state.pii.mask_field(key, value, &mut cache)
            };
            if !key.is_empty()
                && let Some(value) = value
            {
                append_attribute(6, key, &value, &mut out);
            }
        }
        state.pii.flush_tally(&mut cache);
        out
    }

    fn set_file(&mut self, origin: &Arc<Origin>, state: &DirectLogState) {
        let same = self
            .origin
            .as_ref()
            .is_some_and(|old| Arc::ptr_eq(old, origin));
        if !same && state.wants_fields() {
            self.encoded = STREAMS.map(|stream| Self::encode(origin, stream, state));
            self.origin = Some(Arc::clone(origin));
        }
    }
}

/// Counts of one chunk.
#[derive(Debug, Default)]
struct LineCounts {
    unwrapped: u64,
    joined: u64,
}

/// The lines of one file in a chunk, and what is needed to split them.
struct Lines<'a> {
    text: &'a [u8],
    range: Range<usize>,
    marks: &'a mut ByteMarks,
    cri: &'a mut CriPartialAssembler,
    format: ContainerLogFormat,
    /// Empty lines mean something when lines are joined.
    keep_empty: bool,
    counts: &'a mut LineCounts,
}

impl Lines<'_> {
    /// Call `emit` with the place in `text`, the time (0 if it has none), the stream and the text of
    /// each log.
    #[inline]
    fn for_each(self, mut emit: impl FnMut(usize, u64, &str, LogText<'_>)) {
        let Self {
            text,
            range,
            marks,
            cri,
            format,
            keep_empty,
            counts,
        } = self;
        let mut from = range.start;
        // Where the first line is with a part of a log that still waits for its end.
        let mut first_part = None;
        while from < range.end {
            let start = from;
            let end = marks.next_line_end(text, from).unwrap_or(range.end);
            let end = end.min(range.end);
            let line = &text[from..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let whole = LogText::marked(text, from..from + line.len(), marks);
            from = end + 1;
            let in_envelope = cri.push_line_ref(line, format, |ts_ns, stream, message, parts| {
                counts.unwrapped += 1;
                counts.joined += u64::from(parts > 0);
                if keep_empty || !message.is_empty() {
                    let at = first_part.filter(|_| parts > 0).unwrap_or(start);
                    emit(at, ts_ns, stream, whole.part(message));
                }
            });
            if !in_envelope {
                if keep_empty || !line.is_empty() {
                    emit(start, 0, "", whole);
                }
            } else if cri.is_empty() {
                first_part = None;
            } else {
                first_part.get_or_insert(start);
            }
        }
        // Only when a line has more parts than fit, or its end never came.
        cri.flush(|log| {
            counts.unwrapped += 1;
            if keep_empty || !log.message.is_empty() {
                emit(
                    first_part.unwrap_or(range.start),
                    log.timestamp_ns,
                    &log.stream,
                    LogText::unmarked(&log.message),
                );
            }
        });
    }
}

/// Where logs go.
enum Output {
    /// To the log shards, as OTLP.
    Standard {
        encoder: OtlpLogBatchEncoder,
        ready: Vec<(Bytes, usize)>,
        /// The last log of each file, which may get more lines.
        open_events: HashMap<String, OpenEvent>,
    },
    /// To their destinations, encoded for them.
    Direct {
        state: Arc<DirectLogState>,
        session: Box<DirectBatchSession>,
        ready: Vec<ReadyDirectBatch>,
        attributes: EncodedAttributes,
    },
}

struct OpenEvent {
    origin: Arc<Origin>,
    lines: MultilineAssembler,
    first: FirstLine,
}

/// What the first line of a log with several lines says about it.
#[derive(Debug, Clone, Copy, Default)]
struct FirstLine {
    /// Where it is in the file.
    start: u64,
    ts_ns: u64,
    stream: &'static str,
}

fn push_otlp(
    encoder: &mut OtlpLogBatchEncoder,
    ready: &mut Vec<(Bytes, usize)>,
    batch_max: usize,
    origin: &Origin,
    (ts_ns, stream, body): (u64, &str, &[u8]),
) {
    let service = origin.service.as_bytes();
    let attributes = origin.attributes(stream);
    let body = &body[..body.len().min(MAX_LINE_BYTES)];
    encoder.push_record(service, ts_ns, 9, b"INFO", body, &attributes);
    if encoder.is_full(batch_max.max(1)) {
        ready.extend(encoder.finish());
    }
}

/// What the task and its workers share.
struct Shared {
    cfg: FileTailConfig,
    reader: Mutex<Reader>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    direct: Option<DirectLogContext>,
    shutdown_rx: watch::Receiver<bool>,
    runtime: Handle,
}

impl Shared {
    /// The state of the direct path, when logs from files can take it now.
    fn direct_state(&self) -> Option<Arc<DirectLogState>> {
        let ctx = self.direct.as_ref()?;
        if self.cfg.multiline {
            return None;
        }
        let state = Arc::clone(&ctx.state_rx.borrow());
        state.is_active().then_some(state)
    }

    fn keeps_position(&self) -> bool {
        !self.cfg.checkpoint_path.trim().is_empty()
    }

    fn with_reader<T>(&self, act: impl FnOnce(&mut Reader) -> T) -> T {
        act(&mut self.reader.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn max_workers(&self, direct: bool) -> usize {
        match self.cfg.tail_workers {
            _ if self.cfg.multiline => 1,
            0 if direct => std::thread::available_parallelism()
                .map_or(1, |cores| cores.get().min(MAX_AUTO_WORKERS)),
            n => n.clamp(1, MAX_WORKERS),
        }
    }
}

struct Worker {
    chunk: Chunk,
    marks: ByteMarks,
    cri: CriPartialAssembler,
    output: Output,
    /// Some logs found no room before the shutdown. They are read again after the next start.
    left_some: bool,
}

impl Worker {
    fn new(shared: &Shared, state: Option<&Arc<DirectLogState>>) -> Self {
        let output = match (state, &shared.direct) {
            (Some(state), Some(ctx)) => Output::Direct {
                state: Arc::clone(state),
                session: Box::new(DirectBatchSession::new_with_pool(
                    state,
                    Some(Arc::clone(&ctx.pools.output_pool)),
                )),
                ready: Vec::new(),
                attributes: EncodedAttributes::default(),
            },
            _ => Output::Standard {
                encoder: OtlpLogBatchEncoder::new("hallow.source.files"),
                ready: Vec::new(),
                open_events: HashMap::new(),
            },
        };
        let max_joined = shared.cfg.cri_max_partial_bytes;
        Self {
            chunk: Chunk::default(),
            marks: ByteMarks::default(),
            cri: CriPartialAssembler::new(max_joined.clamp(1024, MAX_LINE_BYTES)),
            output,
            left_some: false,
        }
    }

    /// Whether its logs go where `state` says.
    fn fits(&self, state: Option<&Arc<DirectLogState>>) -> bool {
        match (&self.output, state) {
            (Output::Direct { state: own, .. }, Some(state)) => Arc::ptr_eq(own, state),
            (Output::Standard { .. }, None) => true,
            _ => false,
        }
    }

    /// Read and pass on logs until there are none left, or until `until`. Returns whether there
    /// were any.
    fn run(&mut self, shared: &Shared, until: Instant) -> bool {
        let split_lines = matches!(
            shared.cfg.container_log_format,
            ContainerLogFormat::Auto | ContainerLogFormat::Cri
        );
        let mut any = false;
        loop {
            shared.with_reader(|reader| reader.fill(&mut self.chunk, split_lines));
            if self.chunk.parts.is_empty() {
                return any;
            }
            any = true;
            self.split(shared);
            shared.runtime.block_on(self.deliver(shared));
            if self.left_some
                || Instant::now() >= until
                || *shared.shutdown_rx.borrow()
                || !self.fits(shared.direct_state().as_ref())
            {
                return true;
            }
        }
    }

    fn split(&mut self, shared: &Shared) {
        let cfg = &shared.cfg;
        let text = &self.chunk.data[..self.chunk.used];
        let mut counts = LineCounts::default();
        self.marks.keep(0);
        for part in &self.chunk.parts {
            let origin = &part.origin;
            let lines = Lines {
                text,
                range: part.range.clone(),
                marks: &mut self.marks,
                cri: &mut self.cri,
                format: cfg.container_log_format,
                keep_empty: cfg.multiline,
                counts: &mut counts,
            };
            match &mut self.output {
                Output::Direct {
                    state,
                    session,
                    ready,
                    attributes,
                } => {
                    attributes.set_file(origin, state);
                    let service = origin.service.as_bytes();
                    let mut read_ns = part.read_ns;
                    lines.for_each(|_, ts_ns, stream, body| {
                        let ts_ns = if ts_ns == 0 {
                            // Later lines get later times, so that they stay in order.
                            read_ns += 1;
                            read_ns
                        } else {
                            ts_ns
                        };
                        let other;
                        let attributes = match STREAMS.iter().position(|name| *name == stream) {
                            Some(at) => &attributes.encoded[at],
                            None if state.wants_fields() => {
                                other = EncodedAttributes::encode(origin, stream, state);
                                &other
                            }
                            None => &[][..],
                        };
                        session.push_file_log(ts_ns, service, body, attributes, state, ready);
                    });
                }
                Output::Standard {
                    encoder,
                    ready,
                    open_events,
                } if cfg.multiline => {
                    if !open_events.contains_key(&origin.path) {
                        let max_lines = cfg.multiline_max_lines.max(2);
                        let event = OpenEvent {
                            origin: Arc::clone(origin),
                            lines: MultilineAssembler::new(max_lines, 128 * 1024),
                            first: FirstLine::default(),
                        };
                        open_events.insert(origin.path.clone(), event);
                    }
                    let Some(event) = open_events.get_mut(&origin.path) else {
                        continue;
                    };
                    lines.for_each(|at, ts_ns, stream, line| {
                        let this = FirstLine {
                            start: part.offset + (at - part.range.start) as u64,
                            ts_ns,
                            stream: STREAMS.into_iter().find(|s| *s == stream).unwrap_or(""),
                        };
                        if event.lines.is_empty() {
                            event.first = this;
                        }
                        let first = &mut event.first;
                        event.lines.push_line(line.text(), |event| {
                            if !event.is_empty() {
                                let log = (first.ts_ns, first.stream, event);
                                push_otlp(encoder, ready, cfg.batch_max_lines, origin, log);
                            }
                            *first = this;
                        });
                    });
                }
                Output::Standard { encoder, ready, .. } => {
                    lines.for_each(|_, ts_ns, stream, body| {
                        let log = (ts_ns, stream, body.text());
                        push_otlp(encoder, ready, cfg.batch_max_lines, origin, log);
                    });
                }
            }
        }
        let edge = &shared.metrics.edge;
        edge.container_logs_unwrapped
            .fetch_add(counts.unwrapped, Ordering::Relaxed);
        edge.cri_partials_reassembled
            .fetch_add(counts.joined, Ordering::Relaxed);
    }

    /// Pass on all full batches.
    async fn deliver(&mut self, shared: &Shared) {
        match &mut self.output {
            Output::Standard { ready, .. } => {
                for (payload, count) in ready.drain(..) {
                    if self.left_some {
                        let dropped = u64::try_from(count).unwrap_or(u64::MAX);
                        let metrics = &shared.metrics;
                        metrics.record_backpressure_drop("files", dropped, "shutdown_timeout");
                        continue;
                    }
                    self.left_some = !send_logs_blocking_until_shutdown(
                        payload,
                        count,
                        "files",
                        &shared.sink,
                        &shared.metrics,
                        &shared.metrics.file_lines,
                        &mut StreamStop::new(&shared.shutdown_rx),
                    )
                    .await;
                }
            }
            Output::Direct {
                state,
                session,
                ready,
                ..
            } => {
                let Some(ctx) = &shared.direct else { return };
                let logs = session.take_counts(state);
                let lines = &shared.metrics.file_lines;
                lines.fetch_add(logs.received, Ordering::Relaxed);
                let metrics = &ctx.runtime_metrics;
                hand_over_direct_batches(ready, logs, state, metrics, &shared.shutdown_rx).await;
                if ready.is_empty() {
                } else if shared.keeps_position() {
                    self.left_some = true;
                    ready.clear();
                } else {
                    persist_direct_batches(ready, state).await;
                }
            }
        }
    }

    /// Where the logs start that may get more lines, and the paths of their files.
    fn open_events(&self) -> impl Iterator<Item = (String, u64)> {
        let open = match &self.output {
            Output::Standard { open_events, .. } => Some(open_events),
            Output::Direct { .. } => None,
        };
        let open = open.into_iter().flatten();
        open.filter(|(_, event)| !event.lines.is_empty())
            .map(|(path, event)| (path.clone(), event.first.start))
    }

    /// Pass on everything. With `idle`, events that could still go on are taken as complete.
    async fn flush(&mut self, shared: &Shared, idle: bool) {
        match &mut self.output {
            Output::Standard {
                encoder,
                ready,
                open_events,
            } => {
                if idle {
                    for (_, mut event) in open_events.drain() {
                        let first = event.first;
                        event.lines.flush(|text| {
                            if !text.is_empty() {
                                let log = (first.ts_ns, first.stream, text);
                                push_otlp(encoder, ready, usize::MAX, &event.origin, log);
                            }
                        });
                    }
                }
                ready.extend(encoder.finish());
            }
            Output::Direct {
                state,
                session,
                ready,
                ..
            } => session.finish_batches(state, ready),
        }
        self.deliver(shared).await;
    }
}

/// Spawn the checkpointed file & directory tailer.
///
/// # Errors
/// Returns `std::io::Error` if enabled with empty `paths`.
pub fn spawn_file_tail_source(
    cfg: &FileTailConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<FileTailHandle> {
    let turn = FileTailTurn::default();
    spawn_file_tail_source_with_direct(cfg, sink, metrics, shutdown_rx, None, turn)
}

/// [`spawn_file_tail_source`] with the single-pass direct log path, for as long as it is active. It
/// goes on where the last source with the same `turn` stopped.
///
/// # Errors
/// Returns `std::io::Error` if enabled with empty `paths`.
pub fn spawn_file_tail_source_with_direct(
    cfg: &FileTailConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
    direct: Option<DirectLogContext>,
    turn: FileTailTurn,
) -> std::io::Result<FileTailHandle> {
    if !cfg.enabled {
        return Ok(FileTailHandle { task: None });
    }
    if cfg.paths.is_empty() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "sources.files.paths must be non-empty when enabled",
        ));
    }
    let shared = Shared {
        reader: Mutex::default(),
        cfg: cfg.clone(),
        sink,
        metrics,
        direct,
        shutdown_rx,
        runtime: Handle::current(),
    };
    let shared = Arc::new(shared);
    let task = tokio::spawn(async move {
        let mut turn = turn.0.lock().await;
        shared.with_reader(|reader| {
            *reader = Reader::new(&shared.cfg);
            if let Some(left) = turn.take() {
                reader.go_on(left, &shared.cfg);
            }
        });
        if follow_files(&shared).await {
            *turn = Some(Left {
                files: shared.with_reader(Reader::take_files),
                paths: shared.cfg.paths.clone(),
            });
        }
    });
    Ok(FileTailHandle { task: Some(task) })
}

/// Returns whether the next source can go on from here, and not from the checkpoint.
async fn follow_files(shared: &Arc<Shared>) -> bool {
    let mut shutdown_rx = shared.shutdown_rx.clone();
    let mut direct = shared.direct.clone();
    let poll = Duration::from_millis(shared.cfg.poll_interval_ms.clamp(20, 10_000));
    let mut workers: Vec<Worker> = Vec::new();
    // Since when there are logs that are read but not all sent, and not in the checkpoint.
    let mut held: Option<Instant> = None;
    let mut stopping = false;
    loop {
        stopping |= *shutdown_rx.borrow();
        let state = shared.direct_state();
        let outdated = !workers.iter().all(|worker| worker.fits(state.as_ref()));
        let mut idle = true;
        if !stopping && !outdated {
            let direct = state.is_some();
            let look = Arc::clone(shared);
            let unread = spawn_blocking(move || {
                look.with_reader(|reader| {
                    reader.in_order = !direct;
                    reader.refresh(&look.cfg)
                })
            });
            let chunks = unread.await.unwrap_or(0).div_ceil(CHUNK_BYTES as u64);
            let count = usize::try_from(chunks).unwrap_or(usize::MAX);
            let count = count.min(shared.max_workers(direct));
            while workers.len() < count {
                workers.push(Worker::new(shared, state.as_ref()));
            }
            if count > 0 {
                let until = *held.get_or_insert_with(Instant::now) + FLUSH_INTERVAL;
                idle = !run_workers(shared, &mut workers, count, until).await;
            }
        }

        let due = held.is_some_and(|since| since.elapsed() >= FLUSH_INTERVAL);
        if stopping || outdated || due || (idle && held.is_some() && state.is_none()) {
            for worker in &mut workers {
                worker.flush(shared, idle).await;
            }
            if workers.iter().any(|worker| worker.left_some) {
                return !shared.keeps_position();
            }
            if shared.keeps_position() {
                let open = workers.iter().flat_map(Worker::open_events).collect();
                shared.with_reader(|reader| reader.save(&shared.cfg.checkpoint_path, &open));
            }
            // Joined lines are sent once nothing more comes.
            held = (!idle && shared.cfg.multiline).then(Instant::now);
            workers.truncate(if outdated { 0 } else { workers.len() });
            if idle {
                workers.truncate(1);
            }
        }
        if stopping {
            return true;
        }
        if idle && !outdated {
            let rest = held.map_or(poll, |since| FLUSH_INTERVAL.saturating_sub(since.elapsed()));
            tokio::select! {
                res = shutdown_rx.changed() => stopping = res.is_err(),
                () = state_replaced(direct.as_mut()) => {}
                () = tokio::time::sleep(poll.min(rest)) => {}
            }
        }
    }
}

/// Let the first `count` workers read at the same time. Returns whether there was anything.
async fn run_workers(
    shared: &Arc<Shared>,
    workers: &mut Vec<Worker>,
    count: usize,
    until: Instant,
) -> bool {
    let idle = workers.split_off(count);
    let jobs: Vec<_> = std::mem::take(workers)
        .into_iter()
        .map(|mut worker| {
            let shared = Arc::clone(shared);
            spawn_blocking(move || {
                let any = worker.run(&shared, until);
                (worker, any)
            })
        })
        .collect();
    let mut any = false;
    for job in jobs {
        if let Ok((worker, found)) = job.await {
            any |= found;
            workers.push(worker);
        }
    }
    workers.extend(idle);
    any
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[derive(Default)]
    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            self.logs.lock().unwrap().push(otlp_payload);
            true
        }
        fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
            true
        }
    }

    async fn wait_until<F: Fn() -> bool>(cond: F, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        while !cond() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// An empty directory that is removed at the end.
    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("hallow-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn cfg(&self, pattern: &str) -> FileTailConfig {
            FileTailConfig {
                enabled: true,
                paths: vec![self.0.join(pattern).to_string_lossy().into_owned()],
                checkpoint_path: self.0.join("positions.json").to_string_lossy().into_owned(),
                poll_interval_ms: 20,
                ..Default::default()
            }
        }

        fn append(&self, name: &str, text: impl AsRef<[u8]>) {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.0.join(name))
                .unwrap();
            file.write_all(text.as_ref()).unwrap();
        }

        fn rename(&self, from: &str, to: &str) {
            std::fs::rename(self.0.join(from), self.0.join(to)).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Takes nothing for as long as `full` is set.
    #[derive(Default)]
    struct FullSink {
        full: std::sync::atomic::AtomicBool,
        taken: CaptureSink,
    }

    impl SourceSink for FullSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            !self.full.load(Ordering::Relaxed) && self.taken.send_logs(otlp_payload)
        }
        fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn logs_wait_in_the_file_while_the_shards_are_full() {
        let dir = Dir::new("tail-full");
        let cfg = dir.cfg("*.log");
        dir.append("app.log", "one\ntwo\n");
        let sink = Arc::new(FullSink::default());
        sink.full.store(true, Ordering::Relaxed);
        let start = |rx| {
            let metrics = Arc::new(SourceMetrics::default());
            let sink = Arc::clone(&sink) as Arc<dyn SourceSink>;
            let handle = spawn_file_tail_source(&cfg, sink, Arc::clone(&metrics), rx);
            (handle.unwrap(), metrics)
        };
        // Stopped before there is room: nothing is lost, the next start reads it again.
        let (tx, rx) = watch::channel(false);
        let (handle, metrics) = start(rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(true).unwrap();
        handle.join().await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 0);
        assert!(!Path::new(&cfg.checkpoint_path).exists());

        let (tx, rx) = watch::channel(false);
        let (handle, metrics) = start(rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        sink.full.store(false, Ordering::Relaxed);
        let lines = || metrics.file_lines.load(Ordering::Relaxed);
        wait_until(|| lines() >= 2, Duration::from_secs(5)).await;
        tx.send(true).unwrap();
        handle.join().await;
        assert_eq!(lines(), 2);
        assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 0);
        assert!(Path::new(&cfg.checkpoint_path).exists());
    }

    /// Everything there is to read now, as `file name: text`.
    fn read_all(reader: &mut Reader, cfg: &FileTailConfig) -> Vec<String> {
        let (mut chunk, mut marks) = (Chunk::default(), ByteMarks::default());
        let mut cri = CriPartialAssembler::new(cfg.cri_max_partial_bytes);
        let mut logs = Vec::new();
        while reader.refresh(cfg) > 0 {
            reader.fill(&mut chunk, true);
            if chunk.parts.is_empty() {
                break;
            }
            marks.keep(0);
            for part in &chunk.parts {
                let name = &part.origin.service;
                Lines {
                    text: &chunk.data[..chunk.used],
                    range: part.range.clone(),
                    marks: &mut marks,
                    cri: &mut cri,
                    format: ContainerLogFormat::Auto,
                    keep_empty: false,
                    counts: &mut LineCounts::default(),
                }
                .for_each(|_, _, _, body| {
                    logs.push(format!("{name}: {}", String::from_utf8_lossy(body.text())));
                });
            }
        }
        logs
    }

    #[test]
    fn logs_say_which_machine_they_are_from() {
        let machine_of = |host: Option<&str>| {
            let cfg = FileTailConfig {
                host: host.map(str::to_owned),
                ..FileTailConfig::default()
            };
            cfg.machine().host.to_string()
        };
        assert!(!machine_of(None).is_empty());
        assert_eq!(machine_of(Some(" web-1 ")), "web-1");
        assert_eq!(machine_of(Some("")), "");

        let said = |path: &str, host: &str, node: &str| {
            let machine = Machine {
                host: host.into(),
                node: node.into(),
            };
            let origin = Origin::new(Path::new(path), "files", machine);
            let [.., (name, value)] = origin.attributes("");
            [name, value].map(|text| String::from_utf8_lossy(text).into_owned())
        };
        let pod = "/var/log/pods/shop_api-7d4_0f9c2f6e-1b1a-4c58-9d5e-5b8f3f1c2a77/api/0.log";
        assert_eq!(
            said("/var/log/app.log", "web-1", "node-1"),
            ["host.name", "web-1"]
        );
        assert_eq!(said("/var/log/app.log", "", "node-1"), ["", ""]);
        assert_eq!(said(pod, "web-1", "node-1"), ["k8s.node.name", "node-1"]);
        assert_eq!(said(pod, "web-1", ""), ["", ""]);
    }

    #[test]
    fn logs_of_docker_have_the_name_of_the_container() {
        let dir = Dir::new("tail-docker");
        let id = "ab".repeat(32);
        let folder = dir.0.join(&id);
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join(format!("{id}-json.log"));
        let service = |path: &Path| Origin::new(path, "files", Machine::default()).service;
        assert_eq!(service(&file), format!("{id}-json.log"));
        let about = r#"{"State":{"Name":"no"},"ID":"x","Name":"/shop-api"}"#;
        std::fs::write(folder.join("config.v2.json"), about).unwrap();
        assert_eq!(service(&file), "shop-api");
        assert_eq!(service(&folder.join("other-json.log")), "other-json.log");
    }

    #[test]
    fn files_that_are_made_later_are_read_from_their_start() {
        let dir = Dir::new("tail-later");
        let cfg = FileTailConfig {
            start_at_beginning: false,
            ..dir.cfg("*.log")
        };
        dir.append("old.log", "before\n");
        let mut reader = Reader::new(&cfg);
        assert!(read_all(&mut reader, &cfg).is_empty());
        dir.append("new.log", "first\n");
        dir.append("old.log", "after\n");
        let mut logs = read_all(&mut reader, &cfg);
        logs.sort();
        assert_eq!(logs, ["new.log: first", "old.log: after"]);
    }

    #[test]
    fn other_settings_do_not_lose_the_machine_or_new_files() {
        let dir = Dir::new("tail-reload");
        let cfg = FileTailConfig {
            start_at_beginning: false,
            host: Some("old-name".to_owned()),
            ..dir.cfg("*.log")
        };
        dir.append("app.log", "before\n");
        let mut reader = Reader::new(&cfg);
        assert_eq!(read_all(&mut reader, &cfg), [""; 0]);
        let mut left = Left {
            files: reader.take_files(),
            paths: cfg.paths.clone(),
        };
        let mut cfg = FileTailConfig {
            host: Some("web-1".to_owned()),
            ..cfg
        };
        dir.append("app.log", "one\n");
        dir.append("new.log", "two\n");
        let mut reader = Reader::new(&cfg);
        reader.go_on(left, &cfg);
        let mut logs = read_all(&mut reader, &cfg);
        logs.sort();
        assert_eq!(logs, ["app.log: one", "new.log: two"]);
        let hosts = reader.files.iter().map(|file| &*file.origin.machine.host);
        assert_eq!(hosts.collect::<Vec<_>>(), ["web-1"; 2]);

        // What is in a folder that was not looked at before is not new.
        left = Left {
            files: reader.take_files(),
            paths: cfg.paths.clone(),
        };
        dir.append("other.txt", "old\n");
        cfg.paths.extend(dir.cfg("*.txt").paths);
        let mut reader = Reader::new(&cfg);
        reader.go_on(left, &cfg);
        assert_eq!(read_all(&mut reader, &cfg), [""; 0]);
    }

    #[tokio::test]
    async fn a_log_that_can_get_more_lines_is_read_again_after_a_crash() {
        let dir = Dir::new("tail-open");
        let cfg = FileTailConfig {
            multiline: true,
            ..dir.cfg("*.log")
        };
        let at = |second: u32| format!("2026-12-25T10:15:{second}.5Z stdout");
        let text = format!(
            "{} F one\n{} P Error: \n{} F two\n{} F \tat a\n",
            at(30),
            at(31),
            at(32),
            at(33)
        );
        dir.append("app.log", text);
        let (_stop, shutdown_rx) = watch::channel(false);
        let sink = Arc::new(CaptureSink::default());
        let shared = Shared {
            reader: Mutex::new(Reader::new(&cfg)),
            sink: Arc::clone(&sink) as Arc<dyn SourceSink>,
            metrics: Arc::new(SourceMetrics::default()),
            direct: None,
            shutdown_rx,
            runtime: Handle::current(),
            cfg,
        };
        let cfg = &shared.cfg;
        let mut worker = Worker::new(&shared, None);
        shared.with_reader(|reader| {
            reader.refresh(cfg);
            reader.fill(&mut worker.chunk, true);
        });
        worker.split(&shared);
        worker.flush(&shared, false).await;
        let open = worker.open_events().collect();
        shared.with_reader(|reader| reader.save(&cfg.checkpoint_path, &open));
        let mut reader = Reader::new(cfg);
        let left = ["app.log: Error: two", "app.log: \tat a"];
        assert_eq!(read_all(&mut reader, cfg), left);

        // It has the time of its first line.
        worker.flush(&shared, true).await;
        assert_eq!(worker.open_events().count(), 0);
        let sent = sink.logs.lock().unwrap();
        let logs = sent
            .iter()
            .flat_map(|otlp| crate::destinations::extract_otlp_logs(otlp));
        let logs: Vec<_> = logs
            .map(|log| (log.timestamp_ns % 60_000_000_000 / 1_000_000, log.body))
            .collect();
        let text = |body: &str| body.to_owned();
        assert_eq!(
            logs,
            [(30_500, text("one")), (31_500, text("Error: two\n\tat a"))]
        );
    }

    #[test]
    fn a_rotated_file_is_read_to_its_end_and_not_again() {
        let dir = Dir::new("tail-rotate");
        // The pattern also matches the new name of the old file.
        let cfg = dir.cfg("app.log*");
        let mut reader = Reader::new(&cfg);
        dir.append("app.log", "one\n");
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: one"]);
        dir.append("app.log", "two\n");
        dir.rename("app.log", "app.log.1");
        dir.append("app.log", "three\n");
        let mut logs = read_all(&mut reader, &cfg);
        logs.sort();
        assert_eq!(logs, ["app.log: three", "app.log: two"]);
        dir.append("app.log", "four\n");
        dir.rename("app.log.1", "app.log.2");
        dir.rename("app.log", "app.log.1");
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: four"]);
        assert_eq!(read_all(&mut reader, &cfg), [""; 0]);
    }

    #[test]
    fn files_that_no_pattern_matches_any_more_are_still_read_to_their_end() {
        let dir = Dir::new("tail-moved");
        let cfg = FileTailConfig {
            start_at_beginning: false,
            ..dir.cfg("*.log")
        };
        dir.append("app.log", "before the start\n");
        let mut reader = Reader::new(&cfg);
        assert_eq!(read_all(&mut reader, &cfg), [""; 0]);
        dir.append("app.log", "one\n");
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: one"]);
        // Moved away, written to by the program that still has it open, and written anew.
        dir.append("app.log", "two\nthr");
        dir.rename("app.log", "app.log.1");
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: two"]);
        dir.append("app.log", "four\n");
        dir.append("app.log.1", "ee\n");
        let mut logs = read_all(&mut reader, &cfg);
        logs.extend(read_all(&mut reader, &cfg));
        logs.sort();
        assert_eq!(logs, ["app.log: four", "app.log: three"]);
        // Deleted before its last logs were read.
        dir.append("app.log", "five\n");
        std::fs::remove_file(dir.0.join("app.log")).unwrap();
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: five"]);
        // Emptied in place.
        dir.append("app.log", "six and a bit more\n");
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: six and a bit more"]);
        std::fs::write(dir.0.join("app.log"), "seven\n").unwrap();
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: seven"]);
    }

    #[test]
    fn a_file_that_was_rotated_while_nothing_ran_is_found_again() {
        let dir = Dir::new("tail-restart");
        let cfg = dir.cfg("*.log");
        let mut reader = Reader::new(&cfg);
        dir.append("app.log", "one\n");
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: one"]);
        reader.save(&cfg.checkpoint_path, &HashMap::new());
        drop(reader);
        dir.append("app.log", "two\n");
        dir.rename("app.log", "app.log.20261227-101530");
        dir.append("app.log", "three\n");
        let mut reader = Reader::new(&cfg);
        assert_eq!(
            read_all(&mut reader, &cfg),
            ["app.log: two", "app.log: three"]
        );
        reader.save(&cfg.checkpoint_path, &HashMap::new());
        let mut reader = Reader::new(&cfg);
        assert_eq!(read_all(&mut reader, &cfg), [""; 0]);
        assert!(is_rotated_name(
            "/a/app.log".as_ref(),
            "/a/app-2026.log".as_ref()
        ));
        assert!(!is_rotated_name(
            "/a/app.log".as_ref(),
            "/a/app2.log".as_ref()
        ));
        assert!(!is_rotated_name(
            "/a/app.log".as_ref(),
            "/b/app.log.1".as_ref()
        ));
    }

    #[test]
    fn what_is_left_of_a_moved_file_is_taken_after_a_while() {
        let dir = Dir::new("tail-last");
        let cfg = dir.cfg("*.log");
        let mut reader = Reader::new(&cfg);
        dir.append("app.log", "one\nno line end");
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: one"]);
        dir.rename("app.log", "app.log.1");
        assert_eq!(read_all(&mut reader, &cfg), [""; 0]);
        let long_ago = Instant::now().checked_sub(MOVED_GRACE).unwrap();
        reader.files[0].changed = long_ago;
        reader.files[0].moved = Some(long_ago);
        assert_eq!(read_all(&mut reader, &cfg), ["app.log: no line end"]);
        reader.refresh(&cfg);
        assert!(reader.files[0].file.is_none());
    }

    #[test]
    fn whole_lines_ends_before_unfinished_ones() {
        let line =
            |stream: &str, tag: &str| format!("2026-12-25T10:15:30.1234Z {stream} {tag} x\n");
        let whole = |tags: &[(&str, &str)]| {
            let lines: Vec<String> = tags.iter().map(|(s, t)| line(s, t)).collect();
            let end = whole_lines(lines.concat().as_bytes());
            (0..=lines.len())
                .find(|&n| lines[..n].concat().len() == end)
                .unwrap()
        };
        let (out, err) = ("stdout", "stderr");
        assert_eq!(whole(&[]), 0);
        assert_eq!(whole(&[(out, "F"), (err, "F"), (out, "F")]), 3);
        assert_eq!(whole(&[(out, "F"), (out, "P")]), 1);
        assert_eq!(whole(&[(out, "F"), (out, "P"), (out, "P"), (err, "F")]), 1);
        assert_eq!(whole(&[(out, "P"), (out, "F"), (err, "P"), (err, "F")]), 4);
        assert_eq!(whole(&[(err, "P"), (out, "F"), (out, "F")]), 0);
        // Leaving one unfinished line for later leaves another one unfinished.
        let mixed = [(out, "F"), (err, "P"), (out, "P"), (err, "F"), (out, "P")];
        assert_eq!(whole(&mixed), 1);
        assert_eq!(whole_lines(b"plain\ntext\n"), 11);
    }

    #[test]
    fn long_lines_and_lines_in_many_parts_are_kept_together_up_to_a_limit() {
        let dir = Dir::new("tail-long");
        let cfg = FileTailConfig {
            cri_max_partial_bytes: MAX_LINE_BYTES,
            ..dir.cfg("*.log")
        };
        let mut reader = Reader::new(&cfg);
        // Longer than a chunk, longer than the limit, and one after that.
        dir.append("long.log", vec![b'x'; CHUNK_BYTES + 2048]);
        dir.append("long.log", "\n");
        dir.append("long.log", vec![b'y'; MAX_LINE_BYTES + 100]);
        dir.append("long.log", "\nend\n");
        let lengths: Vec<_> = read_all(&mut reader, &cfg)
            .iter()
            .map(|log| log.len() - "long.log: ".len())
            .collect();
        assert_eq!(lengths, [CHUNK_BYTES + 2048, MAX_LINE_BYTES, 100, 3]);

        // One log in parts that take more than a chunk, whose last part comes later.
        let part = "z".repeat(16_000);
        for _ in 0..40 {
            dir.append(
                "parts.log",
                format!("2026-12-25T10:15:30.1Z stdout P {part}\n"),
            );
        }
        assert_eq!(read_all(&mut reader, &cfg), [""; 0]);
        dir.append("parts.log", "2026-12-25T10:15:30.1Z stdout F end\n");
        let logs = read_all(&mut reader, &cfg);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].len(), "parts.log: ".len() + 40 * 16_000 + 3);
    }

    #[test]
    fn a_log_in_parts_begins_where_its_own_first_part_is() {
        let lines = [
            ("stdout P", "a"),
            ("stdout F", "b"),
            ("stdout F", "whole"),
            ("stdout P", "c"),
            ("stderr P", "x"),
            ("stdout F", "d"),
            ("stderr F", "y"),
            ("stdout F", "last"),
        ]
        .map(|(kind, text)| format!("2026-12-25T10:15:30.1Z {kind} {text}\n"));
        let start_of = |line: usize| lines[..line].concat().len();
        let text = lines.concat();
        let mut marks = ByteMarks::default();
        marks.keep(0);
        let mut found = Vec::new();
        Lines {
            text: text.as_bytes(),
            range: 0..text.len(),
            marks: &mut marks,
            cri: &mut CriPartialAssembler::default(),
            format: ContainerLogFormat::Auto,
            keep_empty: false,
            counts: &mut LineCounts::default(),
        }
        .for_each(|at, _, _, body| {
            found.push((at, String::from_utf8_lossy(body.text()).into_owned()));
        });
        // (a log that began before another one ended goes on counting from there)
        let expected = [(0, "ab"), (2, "whole"), (3, "cd"), (3, "xy"), (7, "last")]
            .map(|(line, text)| (start_of(line), text.to_owned()));
        assert_eq!(found, expected);
    }

    #[test]
    fn many_files_share_a_chunk_and_idle_ones_are_closed() {
        let dir = Dir::new("tail-many");
        let cfg = dir.cfg("*.log");
        let mut reader = Reader::new(&cfg);
        for n in 0..MAX_IDLE_OPEN + 4 {
            dir.append(&format!("{n:03}.log"), format!("log {n}\n"));
        }
        assert_eq!(read_all(&mut reader, &cfg).len(), MAX_IDLE_OPEN + 4);
        reader.refresh(&cfg);
        let open = |reader: &Reader| reader.files.iter().filter(|f| f.file.is_some()).count();
        assert_eq!(open(&reader), MAX_IDLE_OPEN);
        dir.append("001.log", "more\n");
        assert_eq!(read_all(&mut reader, &cfg), ["001.log: more"]);
        std::fs::remove_file(dir.0.join("002.log")).unwrap();
        reader.refresh(&cfg);
        assert_eq!(reader.files.len(), MAX_IDLE_OPEN + 4);
    }

    #[tokio::test]
    async fn live_file_tailer_handles_globs_multiline_rotation_and_checkpoint_restart() {
        let dir = std::env::temp_dir().join(format!("hallow-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("app.log");
        let ckpt_file = dir.join("ckpt.json");

        std::fs::write(
            &log_file,
            "2026-12-23 ERROR NullPointerException\n\tat com.app.Main.run(Main.java:10)\nCaused by: io.Err\n2026-12-23 INFO recovered\n",
        )
        .unwrap();

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        assert!(
            spawn_file_tail_source(
                &FileTailConfig::default(),
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .unwrap()
            .task
            .is_none()
        );
        assert!(
            spawn_file_tail_source(
                &FileTailConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let cfg = FileTailConfig {
            enabled: true,
            paths: vec![format!("{}/*.log", dir.display())],
            checkpoint_path: ckpt_file.to_string_lossy().into_owned(),
            poll_interval_ms: 25,
            multiline: true,
            ..Default::default()
        };
        let handle = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= 2,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 2);

        // Append + verify live follow
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_file)
                .unwrap();
            writeln!(f, "2026-12-23 INFO line3").unwrap();
        }
        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= 3,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 3);

        // Shut down & restart with SAME checkpoint -> must NOT re-emit the 3 previous events!
        let _ = tx.send(true);
        handle.join().await;
        assert!(ckpt_file.exists());

        let (tx2, rx2) = watch::channel(false);
        let handle2 = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx2,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 3);

        // Simulate copytruncate rotation (shrink file below checkpoint offset) -> resets to 0!
        std::fs::write(&log_file, "rotated-line\n").unwrap();
        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= 4,
            Duration::from_secs(3),
        )
        .await;
        let _ = tx2.send(true);
        handle2.join().await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 4);
        assert!(glob_matches("app-*.log", "app-01.log"));
        assert!(glob_matches("a?c", "abc"));
        assert!(!glob_matches("*.txt", "app.log"));

        let root = std::env::temp_dir().join(format!("hallow-patterns-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for name in [
            "a/1/x.log",
            "a/2/y.log",
            "a/2/deep/z.log",
            "a/2/y.txt",
            "b/x.log",
        ] {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        let found = |pattern: &str| {
            let paths = expand_watch_paths(&[format!("{}/{pattern}", root.display())]);
            let names = paths.iter().map(|path| path.strip_prefix(&root).unwrap());
            names
                .map(|name| name.display().to_string().replace('\\', "/"))
                .collect::<Vec<_>>()
        };
        assert_eq!(found("a/*/*.log"), ["a/1/x.log", "a/2/y.log"]);
        assert_eq!(found("*/2/y.*"), ["a/2/y.log", "a/2/y.txt"]);
        assert_eq!(
            found("a/**/*.log"),
            ["a/1/x.log", "a/2/deep/z.log", "a/2/y.log"]
        );
        assert_eq!(found("**/2/**/*.log"), ["a/2/deep/z.log", "a/2/y.log"]);
        assert_eq!(found("a/2/**").len(), 3);
        assert_eq!(found("b/x.log"), ["b/x.log"]);
        assert!(found("c/*.log").is_empty());
        assert!(pattern_error("/var/log/a**/x").is_some());
        assert_eq!(pattern_error("/var/log/**/*.log"), None);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn file_tailer_drains_multi_chunk_cri_log_without_poll_sleeps_and_handles_long_lines() {
        let dir = std::env::temp_dir().join(format!("hallow-tail-fast-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pod_dir = dir.join("var/log/pods/prod_checkout-0_uid99/api");
        std::fs::create_dir_all(&pod_dir).unwrap();
        let log_file = pod_dir.join("0.log");
        let ckpt_file = dir.join("fast.ckpt.json");

        // Write > 4.2 MiB (> 8 chunks of 512 KiB) of CRI lines (with 10% P+F partials) so both
        // zero-sleep catchup AND periodic 8-chunk checkpointing are exercised.
        let mut payload = Vec::with_capacity(4_500_000);
        let mut expected_events = 0u64;
        for i in 0..45_000u32 {
            if i % 10 == 0 {
                let _ = writeln!(
                    payload,
                    "2026-12-25T10:15:30.{i:09}Z stdout P part1-event-{i:06}-padding-abcdefghijkl"
                );
                let _ = writeln!(
                    payload,
                    "2026-12-25T10:15:30.{i:09}Z stdout F -part2-tail-mnopqrstuvwxyz"
                );
            } else {
                let _ = writeln!(
                    payload,
                    "2026-12-25T10:15:30.{i:09}Z stdout F full-event-{i:06}-payload-0123456789abcdef0123456789"
                );
            }
            expected_events += 1;
        }
        assert!(payload.len() > CHUNK_BYTES * 8);
        std::fs::write(&log_file, &payload).unwrap();

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = FileTailConfig {
            enabled: true,
            paths: vec![format!("{}/var/log/pods/**/*.log", dir.display())],
            checkpoint_path: ckpt_file.to_string_lossy().into_owned(),
            poll_interval_ms: 2_000, // Huge poll sleep: must NOT be hit between chunks!
            batch_max_lines: 256,
            start_at_beginning: true,
            ..Default::default()
        };

        let started = Instant::now();
        let handle = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= expected_events,
            Duration::from_secs(5),
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), expected_events);
        assert_eq!(
            metrics
                .edge
                .container_logs_unwrapped
                .load(Ordering::Relaxed),
            expected_events
        );
        assert_eq!(
            metrics
                .edge
                .cri_partials_reassembled
                .load(Ordering::Relaxed),
            4_500
        );
        // Must have streamed many per-batch_max_lines OTLP payloads rather than 1 giant blob
        let batch_count = sink.logs.lock().unwrap().len();
        assert!(
            batch_count >= 170,
            "expected streamed batches, got {batch_count}"
        );
        // Must finish in far less than 9 * 2_000ms = 18s (zero poll sleeps during catchup!)
        assert!(
            elapsed < Duration::from_millis(1_800),
            "multi-chunk drain took too long ({elapsed:?}), poll sleep likely hit"
        );

        let _ = tx.send(true);
        handle.join().await;
        assert!(ckpt_file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_tailer_concurrent_tail_workers_partitions_files_rotates_and_resumes_checkpoints()
    {
        let dir = std::env::temp_dir().join(format!("hallow-tail-workers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ckpt_file = dir.join("workers.ckpt.json");

        // Create 4 files (> 600 KiB each) so tail_workers=2 drains them concurrently across chunks.
        let mut expected_total = 0u64;
        let mut paths = Vec::new();
        for f_idx in 0..4usize {
            let fp = dir.join(format!("pod-{f_idx}.log"));
            let mut buf = Vec::with_capacity(650_000);
            for line_idx in 0..7_000u32 {
                let _ = writeln!(
                    buf,
                    "2026-12-25T10:15:30.{line_idx:09}Z stdout F worker-file-{f_idx}-line-{line_idx:05}-payload-0123456789abcdef"
                );
                expected_total += 1;
            }
            std::fs::write(&fp, &buf).unwrap();
            paths.push(fp);
        }

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = FileTailConfig {
            enabled: true,
            paths: vec![format!("{}/*.log", dir.display())],
            checkpoint_path: ckpt_file.to_string_lossy().into_owned(),
            poll_interval_ms: 25,
            batch_max_lines: 256,
            tail_workers: 2,
            ..Default::default()
        };

        let handle = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= expected_total,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), expected_total);

        // Shut down and restart with the same checkpoint -> must NOT re-emit any lines!
        let _ = tx.send(true);
        handle.join().await;
        assert!(ckpt_file.exists());

        let (tx2, rx2) = watch::channel(false);
        let handle2 = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx2,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), expected_total);

        // Rotate one file via copytruncate and append to another -> both workers pick up changes
        std::fs::write(
            &paths[0],
            "2026-12-25T10:15:35.000000001Z stdout F rotated-worker-0\n",
        )
        .unwrap();
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&paths[1])
                .unwrap();
            writeln!(
                f,
                "2026-12-25T10:15:35.000000002Z stderr F appended-worker-1"
            )
            .unwrap();
        }
        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= expected_total + 2,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(
            metrics.file_lines.load(Ordering::Relaxed),
            expected_total + 2
        );
        let _ = tx2.send(true);
        handle2.join().await;

        // Also exercise tail_workers > 1 with a single file (inline fast path, active_count <= 1)
        let solo_dir = dir.join("solo");
        std::fs::create_dir_all(&solo_dir).unwrap();
        let solo_file = solo_dir.join("only.log");
        std::fs::write(&solo_file, "solo-1\nsolo-2\n").unwrap();
        let solo_metrics = Arc::new(SourceMetrics::default());
        let (stx, srx) = watch::channel(false);
        let solo_handle = spawn_file_tail_source(
            &FileTailConfig {
                enabled: true,
                paths: vec![solo_file.to_string_lossy().into_owned()],
                poll_interval_ms: 25,
                tail_workers: 4,
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&solo_metrics),
            srx,
        )
        .unwrap();
        wait_until(
            || solo_metrics.file_lines.load(Ordering::Relaxed) >= 2,
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(solo_metrics.file_lines.load(Ordering::Relaxed), 2);
        let _ = stx.send(true);
        solo_handle.join().await;

        let _ = std::fs::remove_dir_all(&dir);
    }
}
