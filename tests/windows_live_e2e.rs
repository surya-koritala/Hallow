//! Cross-platform real-binary live end-to-end verification (`#![forbid(unsafe_code)]`).
//!
//! Spawns the real compiled `hallow` binary (`hallow.exe` on Windows, `hallow` on Linux/macOS)
//! with `--profile edge` using zero Unix-only syscalls and proves end-to-end:
//!   1. `hallow version`, `hallow validate -c <cfg>`, and `hallow doctor -c <cfg>`.
//!   2. Live `GET /healthz` and `GET /readyz` (`200 OK`).
//!   3. Live HTTP NDJSON log ingestion (`[sources.http]`) with email + credit-card PII
//!      delivered to a live loopback HTTP webhook sink with `0` raw PII leaks.
//!   4. Live binary Windows Event Log (`.evtx`) ingestion (`[sources.evtx]`) from a genuine
//!      synthetic `ElfFile` + `ElfChnk` + `BinXML` `.evtx` file delivered to the sink and
//!      counted on `GET /metrics` with `0` raw PII leaks.
//!   5. Live `POST /api/v1/test` against the running binary returning `200 OK` (`"all_passed":true`).
//!   6. Clean child process termination and temporary directory cleanup even on panic.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use flate2::Crc;
use hallow::config::ClientTlsConfig;
use hallow::sources::evtx::{FILETIME_UNIX_EPOCH_TICKS, parse_evtx_file_bytes};
use hallow::tls::{HallowHttpClient, build_http_client};
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::collections::HashMap;
use std::convert::Infallible;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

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

struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    const fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn toml_escape_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

fn pick_ephemeral_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("local addr").port()
}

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
        buf.extend_from_slice(&0u32.to_le_bytes()); // next_offset
        buf.extend_from_slice(&0u16.to_le_bytes()); // hash
        let units: Vec<u16> = name.encode_utf16().collect();
        buf.extend_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator
    }

    fn push_utf16_value_token(buf: &mut Vec<u8>, text: &str) {
        buf.push(0x05);
        buf.push(0x01); // StringType
        let units: Vec<u16> = text.encode_utf16().collect();
        buf.extend_from_slice(&u16::try_from(units.len()).unwrap().to_le_bytes());
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
    }

    fn push_open_el(&mut self, buf: &mut Vec<u8>, base_offset: usize, name: &str, has_attrs: bool) {
        buf.push(if has_attrs { 0x41 } else { 0x01 });
        buf.extend_from_slice(&0u16.to_le_bytes()); // dependency_id
        buf.extend_from_slice(&0u32.to_le_bytes()); // data_size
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
        t.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]); // FragmentHeader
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
        t.push(0x04); // </System>
        self.push_open_el(&mut t, base_offset, "EventData", false);
        t.push(0x02);
        t.extend_from_slice(&[0x0D, 0x06, 0x00, 0x21]);
        t.push(0x04);
        t.push(0x04); // </Event>
        t.push(0x00); // EOF
        t
    }

    #[allow(clippy::too_many_arguments)]
    fn add_security_event(
        &mut self,
        record_id: u64,
        filetime: u64,
        provider: &str,
        event_id: u32,
        level: u8,
        channel: &str,
        computer: &str,
        extra_data: &[(&str, &str)],
    ) {
        let rec_binxml_base = self.buf.len() + 24;
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]); // FragmentHeader
        payload.push(0x0C); // TemplateInstance
        payload.push(0x01);
        payload.extend_from_slice(&0x1122_3344u32.to_le_bytes()); // template_id

        let inline_tmpl_off = u32::try_from(rec_binxml_base + payload.len() + 4).unwrap();
        payload.extend_from_slice(&inline_tmpl_off.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes()); // next_template_offset
        payload.extend_from_slice(&[0xAAu8; 16]); // template GUID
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
            (0x01, utf16_nul(provider)),
            (0x08, event_id.to_le_bytes().to_vec()),
            (0x04, vec![level]),
            (0x11, filetime.to_le_bytes().to_vec()),
            (0x01, utf16_nul(channel)),
            (0x01, utf16_nul(computer)),
        ];

        let num_subs = subs_data.len() + 1;
        let pre_nested_len: usize = subs_data.iter().map(|(_, b)| b.len()).sum();
        let nested_chunk_base = rec_binxml_base + payload.len() + 4 + num_subs * 4 + pre_nested_len;
        let mut nested = Vec::new();
        nested.extend_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        for &(k, v) in extra_data {
            self.push_open_el(&mut nested, nested_chunk_base, "Data", true);
            self.push_attr_list(&mut nested, nested_chunk_base, |cb, b, base| {
                b.push(0x06);
                cb.push_name("Name", b, base);
                Self::push_utf16_value_token(b, k);
            });
            nested.push(0x02);
            Self::push_utf16_value_token(&mut nested, v);
            nested.push(0x04);
        }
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
        payload.push(0x00); // EOF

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

fn build_synthetic_evtx_file(email_pii: &str, marker: &str) -> Vec<u8> {
    let ft = FILETIME_UNIX_EPOCH_TICKS + 1_736_944_496u64 * 10_000_000;
    let mut cb = EvtxChunkBuilder::new();
    cb.add_security_event(
        1,
        ft,
        "Microsoft-Windows-Security-Auditing",
        4624,
        2,
        "Security",
        "WIN-E2E-01.corp.local",
        &[("TargetUserName", email_pii), ("AuditMarker", marker)],
    );
    let chunk = cb.finish();

    let mut out = vec![0u8; EVTX_FILE_HEADER_SIZE];
    out[0..8].copy_from_slice(EVTX_FILE_MAGIC);
    out[16..24].copy_from_slice(&0u64.to_le_bytes()); // last_chunk = 0
    out[32..36].copy_from_slice(&128u32.to_le_bytes()); // header_size
    out[36..38].copy_from_slice(&1u16.to_le_bytes()); // minor
    out[38..40].copy_from_slice(&3u16.to_le_bytes()); // major
    out[40..42].copy_from_slice(&4096u16.to_le_bytes()); // header_block_size
    out[42..44].copy_from_slice(&1u16.to_le_bytes()); // chunk_count = 1
    let hdr_crc = crc32_of(&[&out[0..120]]);
    out[124..128].copy_from_slice(&hdr_crc.to_le_bytes());
    out.extend_from_slice(&chunk);
    out
}

fn parse_admin_addr_from_banner(line: &str) -> Option<SocketAddr> {
    let after = line.split("admin=").nth(1)?;
    let raw = after.split([')', ',', ' ', '\r', '\n']).next()?;
    raw.parse().ok()
}

fn parse_prom_metric_u64(metrics_text: &str, metric_key: &str) -> Option<u64> {
    for line in metrics_text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(metric_key) {
            let val_str = rest.split_whitespace().next()?;
            if let Ok(v) = val_str.parse::<u64>() {
                return Some(v);
            }
        }
    }
    None
}

async fn start_loopback_http_sink() -> (
    SocketAddr,
    Arc<Mutex<Vec<String>>>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback HTTP sink");
    let addr = listener.local_addr().expect("sink local addr");
    let payloads = Arc::new(Mutex::new(Vec::<String>::new()));
    let payloads_srv = Arc::clone(&payloads);
    let (shut_tx, mut shut_rx) = oneshot::channel::<()>();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shut_rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let store = Arc::clone(&payloads_srv);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let store = Arc::clone(&store);
                            async move {
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
                                let text = String::from_utf8_lossy(&body_bytes).into_owned();
                                if !text.is_empty() {
                                    store.lock().unwrap().push(text);
                                }
                                let mut resp = Response::new(Full::new(Bytes::from_static(b"{}")));
                                *resp.status_mut() = StatusCode::OK;
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let builder = AutoServerBuilder::new(TokioExecutor::new());
                        let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
                    });
                }
            }
        }
    });

    (addr, payloads, shut_tx, handle)
}

async fn http_request(
    client: &HallowHttpClient,
    method: Method,
    url: &str,
    content_type: Option<&str>,
    body: &str,
) -> Result<(StatusCode, String), String> {
    let mut builder = Request::builder().method(method).uri(url);
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    let req = builder
        .body(Full::new(Bytes::from(body.to_owned())))
        .map_err(|e| e.to_string())?;
    let resp = client.request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn real_hallow_binary_edge_http_evtx_pii_and_test_api_live_e2e() {
    let bin = env!("CARGO_BIN_EXE_hallow");

    // Declare TempDirGuard BEFORE ChildGuard so Rust's reverse drop order always terminates
    // the child process before deleting the temporary directory (critical on Windows).
    let temp_dir = TempDirGuard::create("hallow-win-live-e2e");
    let evtx_dir = temp_dir.path().join("evtx");
    fs::create_dir_all(&evtx_dir).expect("create evtx dir");

    let evtx_email = "evtx.admin@corp.example";
    let evtx_marker = "EVTX-LIVE-4624-MARKER";
    let evtx_bytes = build_synthetic_evtx_file(evtx_email, evtx_marker);
    let parsed_check = parse_evtx_file_bytes(&evtx_bytes).expect("synthetic evtx must parse");
    assert_eq!(parsed_check.len(), 1);
    assert!(parsed_check[0].rendered_xml.contains(evtx_email));
    assert!(parsed_check[0].rendered_xml.contains(evtx_marker));
    fs::write(evtx_dir.join("Security.evtx"), &evtx_bytes).expect("write Security.evtx");

    let (sink_addr, sink_payloads, sink_shut_tx, sink_task) = start_loopback_http_sink().await;
    let http_intake_port = pick_ephemeral_port();

    let cfg_path = temp_dir.path().join("hallow-edge-live.toml");
    let cfg_toml = format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
reuse_port = false

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
mask_keep_last = 4

[sources.http]
enabled = true
addr = "127.0.0.1:{http_intake_port}"
reuse_port = false
default_service = "win-http"

[sources.evtx]
enabled = true
paths = ["{}"]
poll_interval_ms = 50
default_service = "win-evtx"
read_from_beginning = true

[destinations]
enabled = true

[[destinations.destinations]]
name = "loopback_sink"
kind = "webhook"
endpoint = "http://{sink_addr}/ingest"
compression = "none"
max_retries = 2
timeout_ms = 3000

[[destinations.routes]]
name = "all_logs"
match_signal = "logs"
match_service = "*"
targets = ["loopback_sink"]
final_route = true
"#,
        toml_escape_path(&evtx_dir)
    );
    fs::write(&cfg_path, &cfg_toml).expect("write temp config");

    // 1. CLI checks: `hallow version`, `hallow validate -c <cfg>`, `hallow doctor -c <cfg>`
    let ver_out = Command::new(bin)
        .arg("version")
        .output()
        .expect("execute hallow version");
    assert!(
        ver_out.status.success(),
        "hallow version failed: {}",
        String::from_utf8_lossy(&ver_out.stderr)
    );
    let ver_text = String::from_utf8_lossy(&ver_out.stdout).trim().to_owned();
    assert_eq!(ver_text, hallow::version_banner());

    let val_out = Command::new(bin)
        .args(["validate", "-c"])
        .arg(&cfg_path)
        .output()
        .expect("execute hallow validate");
    assert!(
        val_out.status.success(),
        "hallow validate failed: stdout={} stderr={}",
        String::from_utf8_lossy(&val_out.stdout),
        String::from_utf8_lossy(&val_out.stderr)
    );

    let doc_out = Command::new(bin)
        .args(["doctor", "-c"])
        .arg(&cfg_path)
        .output()
        .expect("execute hallow doctor");
    assert_ne!(
        doc_out.status.code(),
        Some(2),
        "hallow doctor failed to parse config: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(
        !doc_stdout.trim().is_empty(),
        "hallow doctor produced empty output"
    );

    // 2. Spawn REAL `hallow run --profile edge -c <cfg>` child process & parse live admin addr
    let mut child = Command::new(bin)
        .args(["run", "--profile", "edge", "-c"])
        .arg(&cfg_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hallow run --profile edge");

    let child_stdout = child.stdout.take().expect("piped stdout");
    let child_stderr = child.stderr.take().expect("piped stderr");
    let mut child_guard = ChildGuard::new(child);

    let captured_stdout = Arc::new(Mutex::new(String::new()));
    let captured_stderr = Arc::new(Mutex::new(String::new()));
    let (ready_tx, ready_rx) = mpsc::sync_channel::<String>(1);

    let stdout_buf = Arc::clone(&captured_stdout);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut line = String::new();
        let mut sent_ready = false;
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if !sent_ready && line.contains("listening (") {
                let _ = ready_tx.send(line.clone());
                sent_ready = true;
            }
            stdout_buf.lock().unwrap().push_str(&line);
            line.clear();
        }
    });

    let stderr_buf = Arc::clone(&captured_stderr);
    std::thread::spawn(move || {
        let mut reader = BufReader::new(child_stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            stderr_buf.lock().unwrap().push_str(&line);
            line.clear();
        }
    });

    let ready_line = ready_rx.recv_timeout(Duration::from_secs(15));
    assert!(
        ready_line.is_ok(),
        "hallow binary did not emit ready banner ({ready_line:?}): stdout={} stderr={}",
        captured_stdout.lock().unwrap(),
        captured_stderr.lock().unwrap()
    );
    let ready_line = ready_line.unwrap();
    let parsed_admin = parse_admin_addr_from_banner(&ready_line);
    assert!(
        parsed_admin.is_some(),
        "could not parse admin_addr from banner: {ready_line}"
    );
    let admin_addr = parsed_admin.unwrap();

    let client = build_http_client(&ClientTlsConfig::default(), false).expect("build http client");

    // 3. Verify live GET /healthz and GET /readyz return 200 OK
    let ready_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok((st, _)) = http_request(
            &client,
            Method::GET,
            &format!("http://{admin_addr}/readyz"),
            None,
            "",
        )
        .await
            && st == StatusCode::OK
        {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "hallow /readyz did not return 200 OK in time: stderr={}",
            captured_stderr.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let (health_status, health_body) = http_request(
        &client,
        Method::GET,
        &format!("http://{admin_addr}/healthz"),
        None,
        "",
    )
    .await
    .expect("GET /healthz");
    assert_eq!(health_status, StatusCode::OK, "healthz body={health_body}");

    let (ready_status, ready_body) = http_request(
        &client,
        Method::GET,
        &format!("http://{admin_addr}/readyz"),
        None,
        "",
    )
    .await
    .expect("GET /readyz");
    assert_eq!(ready_status, StatusCode::OK, "readyz body={ready_body}");

    // 4. Live HTTP NDJSON log ingestion with email + credit-card PII
    let http_email = "alice.win@example.com";
    let http_card = "4111-1111-1111-1111";
    let ndjson_payload = format!(
        "{{\"msg\":\"HTTP-LIVE-NDJSON-1\",\"email\":\"{http_email}\",\"card\":\"{http_card}\"}}\n\
         {{\"msg\":\"HTTP-LIVE-NDJSON-2\",\"email\":\"{http_email}\",\"status\":\"ok\"}}\n"
    );
    let (ingest_status, ingest_body) = http_request(
        &client,
        Method::POST,
        &format!("http://127.0.0.1:{http_intake_port}/webhook"),
        Some("application/x-ndjson"),
        &ndjson_payload,
    )
    .await
    .expect("POST /webhook NDJSON");
    assert_eq!(
        ingest_status,
        StatusCode::OK,
        "HTTP intake rejected NDJSON: {ingest_body}"
    );

    // 5. Wait for BOTH HTTP NDJSON events AND binary .evtx event to arrive at the loopback sink
    let sink_deadline = Instant::now() + Duration::from_secs(10);
    let mut joined_sink = String::new();
    while Instant::now() < sink_deadline {
        joined_sink = sink_payloads.lock().unwrap().join("\n");
        if joined_sink.contains("HTTP-LIVE-NDJSON-1")
            && joined_sink.contains("HTTP-LIVE-NDJSON-2")
            && joined_sink.contains(evtx_marker)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    assert!(
        joined_sink.contains("HTTP-LIVE-NDJSON-1") && joined_sink.contains("HTTP-LIVE-NDJSON-2"),
        "HTTP NDJSON logs did not arrive at loopback sink: {joined_sink}"
    );
    assert!(
        joined_sink.contains(evtx_marker),
        "binary .evtx event did not arrive at loopback sink: {joined_sink}"
    );

    // Zero raw PII leaks across both HTTP NDJSON and binary .evtx paths
    assert!(
        !joined_sink.contains(http_email),
        "raw HTTP email PII leaked to sink: {joined_sink}"
    );
    assert!(
        !joined_sink.contains(http_card),
        "raw HTTP credit card PII leaked to sink: {joined_sink}"
    );
    assert!(
        !joined_sink.contains(evtx_email),
        "raw EVTX email PII leaked to sink: {joined_sink}"
    );

    // Verify Prometheus /metrics reports both webhook and EVTX/WEF source counters
    let (metrics_status, metrics_text) = http_request(
        &client,
        Method::GET,
        &format!("http://{admin_addr}/metrics"),
        None,
        "",
    )
    .await
    .expect("GET /metrics");
    assert_eq!(metrics_status, StatusCode::OK);

    let webhook_events = parse_prom_metric_u64(
        &metrics_text,
        "hallow_source_events_total{source=\"webhook\"}",
    )
    .unwrap_or(0);
    let evtx_or_wef_events =
        parse_prom_metric_u64(&metrics_text, "hallow_source_events_total{source=\"evtx\"}")
            .unwrap_or(0)
            + parse_prom_metric_u64(&metrics_text, "hallow_source_events_total{source=\"wef\"}")
                .unwrap_or(0);
    assert!(
        webhook_events >= 2,
        "expected webhook source events >= 2, got {webhook_events}"
    );
    assert!(
        evtx_or_wef_events >= 1,
        "expected evtx/wef source events >= 1, got {evtx_or_wef_events}"
    );

    // 6. Live POST /api/v1/test against running binary returns 200 OK with "all_passed":true
    let test_req = r#"{"suite_toml":"[[tests]]\nname = \"live_edge_pii_mask\"\n[tests.input]\nservice = \"win-http\"\nbody = \"user=alice.win@example.com card=4111-1111-1111-1111\"\n[tests.expect]\nbody_not_contains = [\"alice.win@example.com\", \"4111-1111-1111-1111\"]\npii_redactions_min = 2\n"}"#;
    let (api_test_status, api_test_body) = http_request(
        &client,
        Method::POST,
        &format!("http://{admin_addr}/api/v1/test"),
        Some("application/json"),
        test_req,
    )
    .await
    .expect("POST /api/v1/test");
    assert_eq!(
        api_test_status,
        StatusCode::OK,
        "POST /api/v1/test failed: {api_test_body}"
    );
    assert!(
        api_test_body.contains("\"all_passed\":true"),
        "expected all_passed=true from /api/v1/test: {api_test_body}"
    );

    let sink_batches = sink_payloads.lock().unwrap().len();
    println!(
        "WINDOWS_LIVE_E2E PASS: version=\"{ver_text}\" admin={admin_addr} \
         webhook_events={webhook_events} evtx_events={evtx_or_wef_events} \
         sink_batches={sink_batches} pii_leaks=0 api_test=all_passed"
    );

    // 7. Clean child termination + sink shutdown before temp dir guard drops
    child_guard.stop();
    let _ = sink_shut_tx.send(());
    let _ = sink_task.await;
}
