//! End-to-end backpressure and crash/restart durability tests for local pull/tail sources:
//!   1. File tailer (`sources.files`)
//!   2. Binary Windows Event Log tailer (`sources.evtx`)
//!   3. `systemd-journald` collector (`sources.journald`)
//!   4. Kubernetes Events collector (`sources.k8s_events`)
//!
//! Each test holds the downstream ingestion queue full (`send_logs -> false`) for a full
//! 30 seconds while new events continue arriving, verifies zero loss upon live recovery,
//! then stalls the queue again, shuts down and restarts the source from its on-disk
//! checkpoint, and verifies zero lost events across the restart as well.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use bytes::Bytes;
use flate2::Crc;
use hallow::sources::edge::{
    EdgeSourcesMetrics, JournaldSourceConfig, K8sEventsSourceConfig, spawn_k8s_events_source,
};
use hallow::sources::evtx::{EvtxSourceConfig, FILETIME_UNIX_EPOCH_TICKS, spawn_evtx_source};
use hallow::sources::streaming::{FileTailConfig, spawn_file_tail_source};
use hallow::sources::{SourceMetrics, SourceSink};
use hallow::wire::scan_export_logs_request;
use http::header::AUTHORIZATION;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::collections::{BTreeSet, HashMap};
use std::convert::Infallible;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;

const STALL_DURATION: Duration = Duration::from_secs(30);

const EVTX_FILE_MAGIC: &[u8; 8] = b"ElfFile\0";
const EVTX_CHUNK_MAGIC: &[u8; 8] = b"ElfChnk\0";
const EVTX_FILE_HEADER_SIZE: usize = 4096;
const EVTX_CHUNK_SIZE: usize = 65_536;
const EVTX_CHUNK_HEADER_SIZE: usize = 512;
const EVTX_RECORD_MAGIC: u32 = 0x0000_2a2a;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path =
            std::env::temp_dir().join(format!("{prefix}-{}-{seq}-{nanos}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp test directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ToggleBackpressureSink {
    accept: AtomicBool,
    bodies: Mutex<Vec<String>>,
    refused_calls: AtomicU64,
}

impl ToggleBackpressureSink {
    fn new(accept: bool) -> Arc<Self> {
        Arc::new(Self {
            accept: AtomicBool::new(accept),
            bodies: Mutex::new(Vec::new()),
            refused_calls: AtomicU64::new(0),
        })
    }

    fn set_accept(&self, accept: bool) {
        self.accept.store(accept, Ordering::SeqCst);
    }

    fn extract_marker_ids(&self, prefix: &str) -> BTreeSet<u64> {
        let mut ids = BTreeSet::new();
        for text in self.bodies.lock().unwrap().iter() {
            let mut rest = text.as_str();
            while let Some(idx) = rest.find(prefix) {
                let after = &rest[idx + prefix.len()..];
                let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(id) = digits.parse::<u64>() {
                    ids.insert(id);
                }
                rest = after;
            }
        }
        ids
    }
}

impl SourceSink for ToggleBackpressureSink {
    fn send_logs(&self, otlp_payload: Bytes) -> bool {
        if !self.accept.load(Ordering::SeqCst) {
            self.refused_calls.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let mut bodies = Vec::new();
        let _ = scan_export_logs_request(&otlp_payload, |rec| {
            bodies.push(String::from_utf8_lossy(rec.body).into_owned());
        });
        self.bodies.lock().unwrap().extend(bodies);
        true
    }

    fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
        self.accept.load(Ordering::SeqCst)
    }
}

async fn wait_for_ids(
    sink: &ToggleBackpressureSink,
    prefix: &str,
    expected_range: std::ops::RangeInclusive<u64>,
    timeout: Duration,
) {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let got = sink.extract_marker_ids(prefix);
        if expected_range.clone().all(|id| got.contains(&id)) {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {prefix}{expected_range:?}; received {} unique ids: {got:?}",
            got.len()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_until(cond: impl Fn() -> bool, timeout: Duration, label: &str) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for condition: {label}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

// ============================================================================
// 1. File Tailer: 30s queue-full stall + restart -> 0 lost lines
// ============================================================================

fn append_lines(path: &Path, ids: std::ops::RangeInclusive<u64>) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open log file for append");
    for id in ids {
        writeln!(f, "file-seq-{id} level=info service=checkout msg=ok").expect("write log line");
    }
    f.flush().expect("flush log file");
}

#[tokio::test]
async fn file_tailer_queue_full_30s_and_restart_zero_loss() {
    let dir = TempDirGuard::create("hallow-file-bp30");
    let log_path = dir.path().join("app.log");
    let ckpt_path = dir.path().join("file.ckpt");

    append_lines(&log_path, 1..=10);

    let cfg = FileTailConfig {
        enabled: true,
        paths: vec![log_path.to_string_lossy().into_owned()],
        poll_interval_ms: 25,
        start_at_beginning: true,
        checkpoint_path: ckpt_path.to_string_lossy().into_owned(),
        batch_max_lines: 4,
        ..Default::default()
    };
    let sink = ToggleBackpressureSink::new(true);
    let metrics = Arc::new(SourceMetrics::default());
    let (tx1, rx1) = watch::channel(false);
    let h1 = spawn_file_tail_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx1,
    )
    .expect("spawn file tailer 1");

    // Phase 1: baseline delivery and checkpoint persistence.
    wait_for_ids(&sink, "file-seq-", 1..=10, Duration::from_secs(5)).await;
    wait_until(
        || ckpt_path.is_file(),
        Duration::from_secs(5),
        "file checkpoint created",
    )
    .await;
    let ckpt_before_stall = fs::read_to_string(&ckpt_path).expect("read checkpoint before stall");

    // Phase 2: queue full for 30 full seconds while lines continue arriving.
    sink.set_accept(false);
    let stall_t0 = Instant::now();
    append_lines(&log_path, 11..=25);
    tokio::time::sleep(Duration::from_secs(10)).await;
    append_lines(&log_path, 26..=45);
    tokio::time::sleep(Duration::from_secs(10)).await;
    append_lines(&log_path, 46..=60);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let stall_elapsed = stall_t0.elapsed();
    assert!(
        stall_elapsed >= STALL_DURATION,
        "stall elapsed {stall_elapsed:?} < {STALL_DURATION:?}"
    );
    assert!(
        sink.refused_calls.load(Ordering::Relaxed) > 0,
        "expected backpressure refusals during 30s stall"
    );
    assert_eq!(
        fs::read_to_string(&ckpt_path).expect("read checkpoint during stall"),
        ckpt_before_stall,
        "file checkpoint must not advance while batches are refused"
    );
    assert_eq!(
        sink.extract_marker_ids("file-seq-").len(),
        10,
        "no new lines should be delivered while queue is full"
    );

    // Recover queue live -> all 60 lines must arrive with 0 lost.
    sink.set_accept(true);
    wait_for_ids(&sink, "file-seq-", 1..=60, Duration::from_secs(10)).await;
    wait_until(
        || fs::read_to_string(&ckpt_path).ok().as_deref() != Some(ckpt_before_stall.as_str()),
        Duration::from_secs(5),
        "file checkpoint advanced after recovery",
    )
    .await;
    let ckpt_after_recovery =
        fs::read_to_string(&ckpt_path).expect("read checkpoint after recovery");

    // Phase 3: stall queue again, append lines 61..=100, shut down while stalled, then restart.
    sink.set_accept(false);
    let refused_before = sink.refused_calls.load(Ordering::Relaxed);
    append_lines(&log_path, 61..=100);
    wait_until(
        || sink.refused_calls.load(Ordering::Relaxed) > refused_before,
        Duration::from_secs(5),
        "file tailer observed refusal before restart",
    )
    .await;
    let _ = tx1.send(true);
    h1.join().await;
    assert_eq!(
        fs::read_to_string(&ckpt_path).expect("read checkpoint after stalled shutdown"),
        ckpt_after_recovery,
        "file checkpoint must remain at last accepted offset after stalled shutdown"
    );

    // Restart from on-disk checkpoint with accepting sink -> all 1..=100 must be delivered.
    sink.set_accept(true);
    let (tx2, rx2) = watch::channel(false);
    let h2 = spawn_file_tail_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx2,
    )
    .expect("spawn file tailer 2");
    wait_for_ids(&sink, "file-seq-", 1..=100, Duration::from_secs(10)).await;
    let _ = tx2.send(true);
    h2.join().await;

    let got = sink.extract_marker_ids("file-seq-");
    let expected: BTreeSet<u64> = (1..=100).collect();
    assert_eq!(got, expected, "file tailer delivered set mismatch");
    eprintln!(
        "PASS file_tailer: stall={:.2}s expected=100 unique_delivered={} missing=0 refused_calls={}",
        stall_elapsed.as_secs_f64(),
        got.len(),
        sink.refused_calls.load(Ordering::Relaxed)
    );
}

// ============================================================================
// 2. EVTX Tailer: 30s queue-full stall + restart -> 0 lost records
// ============================================================================

fn crc32_of(parts: &[&[u8]]) -> u32 {
    let mut crc = Crc::new();
    for part in parts {
        crc.update(part);
    }
    crc.sum()
}

struct EvtxChunkBuilder {
    buf: Vec<u8>,
    strings: HashMap<String, u32>,
}

impl EvtxChunkBuilder {
    fn new() -> Self {
        let mut buf = vec![0u8; EVTX_CHUNK_HEADER_SIZE];
        buf[0..8].copy_from_slice(EVTX_CHUNK_MAGIC);
        buf[40..44].copy_from_slice(&128u32.to_le_bytes());
        Self {
            buf,
            strings: HashMap::new(),
        }
    }

    fn push_name(&mut self, name: &str, buf: &mut Vec<u8>, base_offset: usize) {
        if let Some(&existing) = self.strings.get(name) {
            buf.extend_from_slice(&existing.to_le_bytes());
            return;
        }
        let inline_off = u32::try_from(base_offset + buf.len() + 4).unwrap();
        self.strings.insert(name.to_owned(), inline_off);
        buf.extend_from_slice(&inline_off.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        let units: Vec<u16> = name.encode_utf16().collect();
        buf.extend_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes());
    }

    fn push_utf16_value_token(buf: &mut Vec<u8>, text: &str) {
        buf.push(0x05);
        buf.push(0x01);
        let units: Vec<u16> = text.encode_utf16().collect();
        buf.extend_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
    }

    fn push_open_el(&mut self, buf: &mut Vec<u8>, base_offset: usize, name: &str, has_attrs: bool) {
        buf.push(if has_attrs { 0x41 } else { 0x01 });
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        self.push_name(name, buf, base_offset);
    }

    fn push_attr_list(
        &mut self,
        buf: &mut Vec<u8>,
        base_offset: usize,
        write_attrs: impl FnOnce(&mut Self, &mut Vec<u8>, usize),
    ) {
        let size_pos = buf.len();
        buf.extend_from_slice(&0u32.to_le_bytes());
        let attrs_start = buf.len();
        write_attrs(self, buf, base_offset);
        let attrs_len = u32::try_from(buf.len() - attrs_start).unwrap();
        buf[size_pos..size_pos + 4].copy_from_slice(&attrs_len.to_le_bytes());
    }

    fn build_security_template_body(&mut self, base_offset: usize) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        self.push_open_el(&mut t, base_offset, "Event", false);
        t.push(0x02);
        self.push_open_el(&mut t, base_offset, "System", false);
        t.push(0x02);
        self.push_open_el(&mut t, base_offset, "Provider", true);
        self.push_attr_list(&mut t, base_offset, |cb, b, base| {
            b.push(0x06);
            cb.push_name("Name", b, base);
            b.extend_from_slice(&[0x0D, 0x00, 0x00, 0x01]);
        });
        t.push(0x03);
        self.push_open_el(&mut t, base_offset, "EventID", false);
        t.push(0x02);
        t.extend_from_slice(&[0x0D, 0x01, 0x00, 0x08]);
        t.push(0x04);
        self.push_open_el(&mut t, base_offset, "Level", false);
        t.push(0x02);
        t.extend_from_slice(&[0x0D, 0x02, 0x00, 0x04]);
        t.push(0x04);
        self.push_open_el(&mut t, base_offset, "TimeCreated", true);
        self.push_attr_list(&mut t, base_offset, |cb, b, base| {
            b.push(0x06);
            cb.push_name("SystemTime", b, base);
            b.extend_from_slice(&[0x0D, 0x03, 0x00, 0x11]);
        });
        t.push(0x03);
        self.push_open_el(&mut t, base_offset, "Channel", false);
        t.push(0x02);
        t.extend_from_slice(&[0x0D, 0x04, 0x00, 0x01]);
        t.push(0x04);
        self.push_open_el(&mut t, base_offset, "Computer", false);
        t.push(0x02);
        t.extend_from_slice(&[0x0D, 0x05, 0x00, 0x01]);
        t.push(0x04);
        t.push(0x04);
        self.push_open_el(&mut t, base_offset, "EventData", false);
        t.push(0x02);
        t.extend_from_slice(&[0x0D, 0x06, 0x00, 0x21]);
        t.push(0x04);
        t.push(0x04);
        t.push(0x00);
        t
    }

    fn add_security_event(&mut self, record_id: u64, filetime: u64, marker: &str) {
        let rec_binxml_base = self.buf.len() + 24;
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        payload.push(0x0C);
        payload.push(0x01);
        payload.extend_from_slice(&0x1122_3344u32.to_le_bytes());

        let inline_tmpl_off = u32::try_from(rec_binxml_base + payload.len() + 4).unwrap();
        payload.extend_from_slice(&inline_tmpl_off.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[0xAAu8; 16]);
        let body_chunk_base = rec_binxml_base + payload.len() + 4;
        let tmpl_body = self.build_security_template_body(body_chunk_base);
        payload.extend_from_slice(&u32::try_from(tmpl_body.len()).unwrap().to_le_bytes());
        payload.extend_from_slice(&tmpl_body);

        let utf16_nul = |s: &str| -> Vec<u8> {
            let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            v.extend_from_slice(&0u16.to_le_bytes());
            v
        };

        let mut subs_data: Vec<(u8, Vec<u8>)> = vec![
            (0x01, utf16_nul("Microsoft-Windows-Security-Auditing")),
            (0x08, 4624u32.to_le_bytes().to_vec()),
            (0x04, vec![4u8]),
            (0x11, filetime.to_le_bytes().to_vec()),
            (0x01, utf16_nul("Security")),
            (0x01, utf16_nul("WIN-BP-01")),
        ];

        let num_subs = subs_data.len() + 1;
        let pre_nested_len: usize = subs_data.iter().map(|(_, b)| b.len()).sum();
        let nested_chunk_base = rec_binxml_base + payload.len() + 4 + num_subs * 4 + pre_nested_len;
        let mut nested = Vec::new();
        nested.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        self.push_open_el(&mut nested, nested_chunk_base, "Data", true);
        self.push_attr_list(&mut nested, nested_chunk_base, |cb, b, base| {
            b.push(0x06);
            cb.push_name("Name", b, base);
            Self::push_utf16_value_token(b, "AuditMarker");
        });
        nested.push(0x02);
        Self::push_utf16_value_token(&mut nested, marker);
        nested.push(0x04);
        nested.push(0x00);
        subs_data.push((0x21, nested));

        payload.extend_from_slice(&u32::try_from(subs_data.len()).unwrap().to_le_bytes());
        for (vt, data) in &subs_data {
            payload.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
            payload.push(*vt);
            payload.push(0);
        }
        for (_, data) in &subs_data {
            payload.extend_from_slice(data);
        }
        payload.push(0x00);

        let total_size = u32::try_from(24 + payload.len() + 4).unwrap();
        self.buf.extend_from_slice(&EVTX_RECORD_MAGIC.to_le_bytes());
        self.buf.extend_from_slice(&total_size.to_le_bytes());
        self.buf.extend_from_slice(&record_id.to_le_bytes());
        self.buf.extend_from_slice(&filetime.to_le_bytes());
        self.buf.extend_from_slice(&payload);
        self.buf.extend_from_slice(&total_size.to_le_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let free_space = self.buf.len();
        assert!(free_space <= EVTX_CHUNK_SIZE);
        self.buf.resize(EVTX_CHUNK_SIZE, 0);
        self.buf[48..52].copy_from_slice(&u32::try_from(free_space).unwrap().to_le_bytes());
        let data_crc = crc32_of(&[&self.buf[EVTX_CHUNK_HEADER_SIZE..free_space]]);
        self.buf[52..56].copy_from_slice(&data_crc.to_le_bytes());
        let hdr_crc = crc32_of(&[&self.buf[0..120], &self.buf[128..EVTX_CHUNK_HEADER_SIZE]]);
        self.buf[124..128].copy_from_slice(&hdr_crc.to_le_bytes());
        self.buf
    }
}

fn write_evtx_records_atomic(path: &Path, count: u64) {
    let base_ft = FILETIME_UNIX_EPOCH_TICKS + 1_736_944_496u64 * 10_000_000;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut next_id = 1u64;
    while next_id <= count {
        let mut cb = EvtxChunkBuilder::new();
        let chunk_end = (next_id + 14).min(count);
        for id in next_id..=chunk_end {
            let marker = format!("evtx-seq-{id}");
            cb.add_security_event(id, base_ft + id * 10_000_000, &marker);
        }
        chunks.push(cb.finish());
        next_id = chunk_end + 1;
    }

    let mut out = vec![0u8; EVTX_FILE_HEADER_SIZE];
    out[0..8].copy_from_slice(EVTX_FILE_MAGIC);
    let last_chunk = u64::try_from(chunks.len().saturating_sub(1)).unwrap();
    out[16..24].copy_from_slice(&last_chunk.to_le_bytes());
    out[32..36].copy_from_slice(&128u32.to_le_bytes());
    out[36..38].copy_from_slice(&1u16.to_le_bytes());
    out[38..40].copy_from_slice(&3u16.to_le_bytes());
    out[40..42].copy_from_slice(&4096u16.to_le_bytes());
    out[42..44].copy_from_slice(&u16::try_from(chunks.len()).unwrap().to_le_bytes());
    let hdr_crc = crc32_of(&[&out[0..120]]);
    out[124..128].copy_from_slice(&hdr_crc.to_le_bytes());
    for c in chunks {
        out.extend_from_slice(&c);
    }

    let tmp = path.with_extension("evtx.tmp");
    fs::write(&tmp, &out).expect("write temp evtx");
    fs::rename(&tmp, path).expect("rename temp evtx");
}

#[tokio::test]
async fn evtx_queue_full_30s_and_restart_zero_loss() {
    let dir = TempDirGuard::create("hallow-evtx-bp30");
    let evtx_path = dir.path().join("Security.evtx");
    let ckpt_path = dir.path().join("evtx.ckpt");

    write_evtx_records_atomic(&evtx_path, 5);

    let cfg = EvtxSourceConfig {
        enabled: true,
        paths: vec![evtx_path.to_string_lossy().into_owned()],
        poll_interval_ms: 50,
        default_service: "win-sec".to_owned(),
        batch_max_records: 2,
        max_file_bytes: 16 * 1024 * 1024,
        read_from_beginning: true,
        checkpoint_path: ckpt_path.to_string_lossy().into_owned(),
    };
    let sink = ToggleBackpressureSink::new(true);
    let metrics = Arc::new(SourceMetrics::default());
    let (tx1, rx1) = watch::channel(false);
    let h1 = spawn_evtx_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx1,
    )
    .expect("spawn evtx 1");

    // Phase 1: baseline delivery + checkpoint saved at record 5.
    wait_for_ids(&sink, "evtx-seq-", 1..=5, Duration::from_secs(5)).await;
    wait_until(
        || ckpt_path.is_file(),
        Duration::from_secs(5),
        "evtx checkpoint created",
    )
    .await;
    let ckpt_before_stall = fs::read_to_string(&ckpt_path).expect("read evtx ckpt before stall");
    assert!(
        ckpt_before_stall.contains(":5"),
        "expected evtx checkpoint at record 5, got {ckpt_before_stall}"
    );

    // Phase 2: queue full for 30 full seconds while new records arrive in Security.evtx.
    sink.set_accept(false);
    let stall_t0 = Instant::now();
    write_evtx_records_atomic(&evtx_path, 10);
    tokio::time::sleep(Duration::from_secs(10)).await;
    write_evtx_records_atomic(&evtx_path, 15);
    tokio::time::sleep(Duration::from_secs(10)).await;
    write_evtx_records_atomic(&evtx_path, 20);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let stall_elapsed = stall_t0.elapsed();
    assert!(stall_elapsed >= STALL_DURATION);
    assert!(sink.refused_calls.load(Ordering::Relaxed) > 0);
    assert_eq!(
        fs::read_to_string(&ckpt_path).expect("read evtx ckpt during stall"),
        ckpt_before_stall,
        "evtx last_record_ids/checkpoint must not advance while queue is full"
    );

    // Recover queue live -> records 6..=20 must all arrive.
    sink.set_accept(true);
    wait_for_ids(&sink, "evtx-seq-", 1..=20, Duration::from_secs(10)).await;
    wait_until(
        || fs::read_to_string(&ckpt_path).is_ok_and(|s| s.contains(":20")),
        Duration::from_secs(5),
        "evtx checkpoint reached 20",
    )
    .await;
    let ckpt_after_recovery = fs::read_to_string(&ckpt_path).expect("read evtx ckpt at 20");

    // Phase 3: stall queue again, add records 21..=30, shut down while stalled, then restart.
    sink.set_accept(false);
    let refused_before = sink.refused_calls.load(Ordering::Relaxed);
    write_evtx_records_atomic(&evtx_path, 30);
    wait_until(
        || sink.refused_calls.load(Ordering::Relaxed) > refused_before,
        Duration::from_secs(5),
        "evtx observed refusal before restart",
    )
    .await;
    let _ = tx1.send(true);
    h1.join().await;
    assert_eq!(
        fs::read_to_string(&ckpt_path).expect("read evtx ckpt after stalled shutdown"),
        ckpt_after_recovery,
        "evtx checkpoint must remain at 20 after stalled shutdown"
    );

    // Restart from on-disk checkpoint -> records 21..=30 must all arrive with 0 loss.
    sink.set_accept(true);
    let (tx2, rx2) = watch::channel(false);
    let h2 = spawn_evtx_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx2,
    )
    .expect("spawn evtx 2");
    wait_for_ids(&sink, "evtx-seq-", 1..=30, Duration::from_secs(10)).await;
    let _ = tx2.send(true);
    h2.join().await;

    let got = sink.extract_marker_ids("evtx-seq-");
    let expected: BTreeSet<u64> = (1..=30).collect();
    assert_eq!(got, expected, "evtx tailer delivered set mismatch");
    eprintln!(
        "PASS evtx: stall={:.2}s expected=30 unique_delivered={} missing=0 refused_calls={}",
        stall_elapsed.as_secs_f64(),
        got.len(),
        sink.refused_calls.load(Ordering::Relaxed)
    );
}

// ============================================================================
// 3. Journald Collector: 30s queue-full stall + restart -> 0 lost records
// ============================================================================

fn append_journal_records(path: &Path, ids: std::ops::RangeInclusive<u64>) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open journal backing file");
    for id in ids {
        writeln!(
            f,
            r#"{{"__CURSOR":"cur-{id}","__REALTIME_TIMESTAMP":"{}","_SYSTEMD_UNIT":"app.service","SYSLOG_IDENTIFIER":"app","PRIORITY":"6","MESSAGE":"journald-seq-{id}"}}"#,
            1_766_657_730_000_000u64 + id
        )
        .expect("write journal json line");
    }
    f.flush().expect("flush journal backing file");
}

#[cfg(unix)]
#[tokio::test]
async fn journald_queue_full_30s_and_restart_zero_loss() {
    use hallow::sources::edge::spawn_journald_source;
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDirGuard::create("hallow-journald-bp30");
    let backing = dir.path().join("journal.jsonl");
    let ckpt_path = dir.path().join("journald.ckpt");
    let fake_bin = dir.path().join("fake-journalctl.sh");

    append_journal_records(&backing, 1..=5);

    let script = format!(
        concat!(
            "#!/bin/sh\n",
            "AFTER=\"\"\n",
            "for arg in \"$@\"; do\n",
            "  case \"$arg\" in\n",
            "    --after-cursor=*) AFTER=\"${{arg#--after-cursor=}}\" ;;\n",
            "  esac\n",
            "done\n",
            "BACKING=\"{}\"\n",
            "SENT=0\n",
            "if [ -n \"$AFTER\" ]; then\n",
            "  FOUND=$(awk -v target=\"\\\"__CURSOR\\\":\\\"${{AFTER}}\\\"\" 'index($0, target) > 0 {{ print NR; exit }}' \"$BACKING\" 2>/dev/null)\n",
            "  if [ -n \"$FOUND\" ]; then\n",
            "    SENT=\"$FOUND\"\n",
            "  fi\n",
            "fi\n",
            "while true; do\n",
            "  TOTAL=$(wc -l < \"$BACKING\" 2>/dev/null | tr -d ' ')\n",
            "  [ -z \"$TOTAL\" ] && TOTAL=0\n",
            "  if [ \"$TOTAL\" -gt \"$SENT\" ]; then\n",
            "    NEXT=$((SENT + 1))\n",
            "    sed -n \"${{NEXT}},${{TOTAL}}p\" \"$BACKING\"\n",
            "    SENT=\"$TOTAL\"\n",
            "  fi\n",
            "  sleep 0.05\n",
            "done\n",
        ),
        backing.to_string_lossy()
    );
    fs::write(&fake_bin, script).expect("write fake journalctl script");
    let mut perms = fs::metadata(&fake_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_bin, perms).unwrap();

    let cfg = JournaldSourceConfig {
        enabled: true,
        checkpoint_path: ckpt_path.to_string_lossy().into_owned(),
        journalctl_bin: fake_bin.to_string_lossy().into_owned(),
        batch_size: 2,
        flush_interval_ms: 25,
        ..Default::default()
    };
    let sink = ToggleBackpressureSink::new(true);
    let metrics = Arc::new(EdgeSourcesMetrics::default());
    let (tx1, rx1) = watch::channel(false);
    let h1 = spawn_journald_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx1,
    )
    .expect("spawn journald 1");

    // Phase 1: baseline delivery + cursor checkpoint saved at cur-5.
    wait_for_ids(&sink, "journald-seq-", 1..=5, Duration::from_secs(5)).await;
    wait_until(
        || fs::read_to_string(&ckpt_path).is_ok_and(|s| s.trim() == "cur-5"),
        Duration::from_secs(5),
        "journald cursor saved at cur-5",
    )
    .await;

    // Phase 2: queue full for 30 full seconds while new records arrive in journald.
    sink.set_accept(false);
    let stall_t0 = Instant::now();
    append_journal_records(&backing, 6..=12);
    tokio::time::sleep(Duration::from_secs(10)).await;
    append_journal_records(&backing, 13..=19);
    tokio::time::sleep(Duration::from_secs(10)).await;
    append_journal_records(&backing, 20..=25);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let stall_elapsed = stall_t0.elapsed();
    assert!(stall_elapsed >= STALL_DURATION);
    assert!(sink.refused_calls.load(Ordering::Relaxed) > 0);
    assert_eq!(
        fs::read_to_string(&ckpt_path)
            .expect("read journald cursor during stall")
            .trim(),
        "cur-5",
        "journald cursor must not advance while queue is full"
    );

    // Recover queue live -> records 6..=25 must all arrive and cursor reaches cur-25.
    sink.set_accept(true);
    wait_for_ids(&sink, "journald-seq-", 1..=25, Duration::from_secs(10)).await;
    wait_until(
        || fs::read_to_string(&ckpt_path).is_ok_and(|s| s.trim() == "cur-25"),
        Duration::from_secs(5),
        "journald cursor reached cur-25",
    )
    .await;

    // Phase 3: stall queue again, append 26..=40, shut down while stalled, then restart.
    sink.set_accept(false);
    let refused_before = sink.refused_calls.load(Ordering::Relaxed);
    append_journal_records(&backing, 26..=40);
    wait_until(
        || sink.refused_calls.load(Ordering::Relaxed) > refused_before,
        Duration::from_secs(5),
        "journald observed refusal before restart",
    )
    .await;
    let _ = tx1.send(true);
    h1.join().await;
    assert_eq!(
        fs::read_to_string(&ckpt_path)
            .expect("read journald cursor after stalled shutdown")
            .trim(),
        "cur-25",
        "journald cursor must remain at cur-25 after stalled shutdown"
    );

    // Restart from on-disk cursor cur-25 -> records 26..=40 must all arrive with 0 loss.
    sink.set_accept(true);
    let (tx2, rx2) = watch::channel(false);
    let h2 = spawn_journald_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx2,
    )
    .expect("spawn journald 2");
    wait_for_ids(&sink, "journald-seq-", 1..=40, Duration::from_secs(10)).await;
    let _ = tx2.send(true);
    h2.join().await;

    let got = sink.extract_marker_ids("journald-seq-");
    let expected: BTreeSet<u64> = (1..=40).collect();
    assert_eq!(got, expected, "journald collector delivered set mismatch");
    eprintln!(
        "PASS journald: stall={:.2}s expected=40 unique_delivered={} missing=0 refused_calls={}",
        stall_elapsed.as_secs_f64(),
        got.len(),
        sink.refused_calls.load(Ordering::Relaxed)
    );
}

#[cfg(not(unix))]
#[tokio::test]
async fn journald_queue_full_30s_and_restart_zero_loss() {
    use hallow::sources::edge::{JournaldCursorStore, ingest_journald_lines};
    use tokio::io::{AsyncWriteExt, BufReader};

    let dir = TempDirGuard::create("hallow-journald-bp30-win");
    let backing = dir.path().join("journal.jsonl");
    let ckpt_path = dir.path().join("journald.ckpt");
    append_journal_records(&backing, 1..=5);

    let cfg = JournaldSourceConfig {
        enabled: true,
        checkpoint_path: ckpt_path.to_string_lossy().into_owned(),
        batch_size: 2,
        flush_interval_ms: 25,
        ..Default::default()
    };
    let store = JournaldCursorStore::new(&cfg.checkpoint_path);
    let sink = ToggleBackpressureSink::new(true);
    let metrics = Arc::new(EdgeSourcesMetrics::default());

    let (mut writer, reader) = tokio::io::duplex(64 * 1024);
    let (tx1, rx1) = watch::channel(false);
    let sink_dyn: Arc<dyn SourceSink> = Arc::clone(&sink);
    let cfg_c = cfg.clone();
    let metrics_c = Arc::clone(&metrics);
    let store_c = JournaldCursorStore::new(&cfg.checkpoint_path);
    let task1 = tokio::spawn(async move {
        ingest_journald_lines(
            BufReader::new(reader),
            &cfg_c,
            &sink_dyn,
            &metrics_c,
            &store_c,
            rx1,
        )
        .await
    });

    let initial = fs::read(&backing).expect("read initial journal lines");
    writer.write_all(&initial).await.unwrap();
    wait_for_ids(&sink, "journald-seq-", 1..=5, Duration::from_secs(5)).await;
    wait_until(
        || store.load().as_deref() == Some("cur-5"),
        Duration::from_secs(5),
        "journald cursor cur-5",
    )
    .await;

    // 30s full-queue stall with live recovery.
    sink.set_accept(false);
    let stall_t0 = Instant::now();
    for range in [6..=12, 13..=19, 20..=25] {
        let mut buf = Vec::new();
        for id in range {
            writeln!(
                buf,
                r#"{{"__CURSOR":"cur-{id}","__REALTIME_TIMESTAMP":"{}","_SYSTEMD_UNIT":"app.service","PRIORITY":"6","MESSAGE":"journald-seq-{id}"}}"#,
                1_766_657_730_000_000u64 + id
            )
            .unwrap();
        }
        writer.write_all(&buf).await.unwrap();
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    let stall_elapsed = stall_t0.elapsed();
    assert!(stall_elapsed >= STALL_DURATION);
    assert_eq!(store.load().as_deref(), Some("cur-5"));

    sink.set_accept(true);
    wait_for_ids(&sink, "journald-seq-", 1..=25, Duration::from_secs(10)).await;
    wait_until(
        || store.load().as_deref() == Some("cur-25"),
        Duration::from_secs(5),
        "journald cursor cur-25",
    )
    .await;

    // Stall, send 26..=40, shut down while stalled, then resume from saved cursor cur-25.
    sink.set_accept(false);
    let refused_before = sink.refused_calls.load(Ordering::Relaxed);
    let mut tail_buf = Vec::new();
    for id in 26..=40 {
        writeln!(
            tail_buf,
            r#"{{"__CURSOR":"cur-{id}","__REALTIME_TIMESTAMP":"{}","_SYSTEMD_UNIT":"app.service","PRIORITY":"6","MESSAGE":"journald-seq-{id}"}}"#,
            1_766_657_730_000_000u64 + id
        )
        .unwrap();
    }
    writer.write_all(&tail_buf).await.unwrap();
    wait_until(
        || sink.refused_calls.load(Ordering::Relaxed) > refused_before,
        Duration::from_secs(5),
        "journald refusal before restart",
    )
    .await;
    let _ = tx1.send(true);
    let _ = task1.await;
    assert_eq!(store.load().as_deref(), Some("cur-25"));

    sink.set_accept(true);
    let (_tx2, rx2) = watch::channel(false);
    let sink_dyn2: Arc<dyn SourceSink> = Arc::clone(&sink);
    let last = ingest_journald_lines(
        BufReader::new(std::io::Cursor::new(tail_buf)),
        &cfg,
        &sink_dyn2,
        &metrics,
        &store,
        rx2,
    )
    .await;
    assert_eq!(last.as_deref(), Some("cur-40"));

    let got = sink.extract_marker_ids("journald-seq-");
    let expected: BTreeSet<u64> = (1..=40).collect();
    assert_eq!(got, expected, "journald collector delivered set mismatch");
}

// ============================================================================
// 4. Kubernetes Events Collector: 30s queue-full stall + restart -> 0 lost events
// ============================================================================

fn k8s_event_json(id: u64) -> String {
    format!(
        r#"{{"metadata":{{"uid":"uid-{id}","namespace":"prod","name":"ev-{id}","resourceVersion":"{id}"}},"type":"Warning","reason":"BackOff","message":"k8s-seq-{id}","count":1,"lastTimestamp":"2026-12-25T10:15:30Z","involvedObject":{{"kind":"Pod","name":"worker-{id}","namespace":"prod"}}}}"#
    )
}

#[tokio::test]
async fn k8s_events_queue_full_30s_and_restart_zero_loss() {
    let dir = TempDirGuard::create("hallow-k8s-bp30");
    let ckpt_path = dir.path().join("k8s_events.ckpt");

    let events: Arc<Mutex<Vec<String>>> =
        Arc::new(Mutex::new((1..=5).map(k8s_event_json).collect()));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock k8s api");
    let addr = listener.local_addr().unwrap();
    let events_srv = Arc::clone(&events);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let evs = Arc::clone(&events_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let evs = Arc::clone(&evs);
                    async move {
                        let auth = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bearer k8s-bp-tok" {
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::UNAUTHORIZED;
                            return Ok::<_, Infallible>(r);
                        }
                        let items = evs.lock().unwrap().join(",");
                        let body = format!(r#"{{"kind":"EventList","items":[{items}]}}"#);
                        Ok(Response::new(Full::new(Bytes::from(body))))
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let cfg = K8sEventsSourceConfig {
        enabled: true,
        api_url: format!("http://{addr}"),
        namespace: "prod".to_owned(),
        bearer_token: "k8s-bp-tok".to_owned(),
        poll_interval_ms: 500,
        max_dedup_entries: 1024,
        checkpoint_path: ckpt_path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let sink = ToggleBackpressureSink::new(true);
    let metrics = Arc::new(EdgeSourcesMetrics::default());
    let (tx1, rx1) = watch::channel(false);
    let h1 = spawn_k8s_events_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx1,
    )
    .expect("spawn k8s events 1");

    // Phase 1: baseline delivery + dedup checkpoint persisted.
    wait_for_ids(&sink, "k8s-seq-", 1..=5, Duration::from_secs(5)).await;
    wait_until(
        || ckpt_path.is_file(),
        Duration::from_secs(5),
        "k8s checkpoint created",
    )
    .await;
    let ckpt_before_stall = fs::read_to_string(&ckpt_path).expect("read k8s ckpt before stall");

    // Phase 2: queue full for 30 full seconds while new K8s events appear on the API server.
    sink.set_accept(false);
    let stall_t0 = Instant::now();
    events.lock().unwrap().extend((6..=10).map(k8s_event_json));
    tokio::time::sleep(Duration::from_secs(10)).await;
    events.lock().unwrap().extend((11..=15).map(k8s_event_json));
    tokio::time::sleep(Duration::from_secs(10)).await;
    events.lock().unwrap().extend((16..=20).map(k8s_event_json));
    tokio::time::sleep(Duration::from_secs(10)).await;
    let stall_elapsed = stall_t0.elapsed();
    assert!(stall_elapsed >= STALL_DURATION);
    assert!(sink.refused_calls.load(Ordering::Relaxed) > 0);
    assert_eq!(
        fs::read_to_string(&ckpt_path).expect("read k8s ckpt during stall"),
        ckpt_before_stall,
        "k8s events must not be marked seen while queue is full"
    );

    // Recover queue live -> events 6..=20 must all arrive.
    sink.set_accept(true);
    wait_for_ids(&sink, "k8s-seq-", 1..=20, Duration::from_secs(10)).await;
    wait_until(
        || fs::read_to_string(&ckpt_path).is_ok_and(|s| s.contains("uid-20\t20\t1")),
        Duration::from_secs(5),
        "k8s checkpoint persisted uid-20",
    )
    .await;
    let ckpt_after_recovery = fs::read_to_string(&ckpt_path).expect("read k8s ckpt at 20");

    // Phase 3: stall queue again, publish 21..=30, shut down while stalled, then restart.
    sink.set_accept(false);
    let refused_before = sink.refused_calls.load(Ordering::Relaxed);
    events.lock().unwrap().extend((21..=30).map(k8s_event_json));
    wait_until(
        || sink.refused_calls.load(Ordering::Relaxed) > refused_before,
        Duration::from_secs(5),
        "k8s events observed refusal before restart",
    )
    .await;
    let _ = tx1.send(true);
    h1.join().await;
    assert_eq!(
        fs::read_to_string(&ckpt_path).expect("read k8s ckpt after stalled shutdown"),
        ckpt_after_recovery,
        "k8s events checkpoint must not include unaccepted events 21..=30"
    );

    // Restart from on-disk checkpoint -> events 21..=30 must all arrive with 0 loss.
    sink.set_accept(true);
    let (tx2, rx2) = watch::channel(false);
    let h2 = spawn_k8s_events_source(
        &cfg,
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx2,
    )
    .expect("spawn k8s events 2");
    wait_for_ids(&sink, "k8s-seq-", 1..=30, Duration::from_secs(10)).await;
    let _ = tx2.send(true);
    h2.join().await;
    server_task.abort();

    let got = sink.extract_marker_ids("k8s-seq-");
    let expected: BTreeSet<u64> = (1..=30).collect();
    assert_eq!(got, expected, "k8s events collector delivered set mismatch");
    eprintln!(
        "PASS k8s_events: stall={:.2}s expected=30 unique_delivered={} missing=0 refused_calls={}",
        stall_elapsed.as_secs_f64(),
        got.len(),
        sink.refused_calls.load(Ordering::Relaxed)
    );
}
