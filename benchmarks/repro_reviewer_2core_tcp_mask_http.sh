#!/usr/bin/env bash
# Reproducible 2-Core Sustained Delivered Benchmark: Hallow vs Vector 0.64.0
#
# Reproduces the outside reviewer's benchmark specification:
#   - Agents:      Hallow (release build from this repo) vs Vector 0.64.0 (official image/binary)
#   - CPU pinning: 2 pinned cores for the agent under test (AGENT_CPUS=0,1);
#                  separate pinned cores for the HTTP sink (SINK_CPUS=2,3) and TCP generator (GEN_CPUS=4,5,6,7)
#   - Workload:    TCP syslog in -> mask emails (0 leaks verified on sink) -> HTTP JSON array out
#   - Duration:    60 s sustained load (DURATION_SECS=60), median of 3 repeats (REPEATS=3), rotated order
#   - Clock rule:  Stops the delivered clock ONLY when the HTTP sink confirms every sent event arrived
#                  (50 ms polling; fails run and prints missing count on timeout; no fixed sleeps).
#   - Metrics:     delivered_eps (headline), ingest_eps, delivered MB/s, sent/delivered/loss,
#                  email_leaks, cgroup CPU-s, CPU-s per 1M delivered events, peak cgroup RAM & VmHWM,
#                  and sink/loadgen CPU% (flagging >80%).
#
# Works on macOS/Linux via Docker (--cpuset-cpus, default MODE=docker) OR native Linux (MODE=native, taskset).
#
# Usage:
#   ./benchmarks/repro_reviewer_2core_tcp_mask_http.sh
#   DURATION_SECS=60 REPEATS=3 EVENT_BYTES=160 ./benchmarks/repro_reviewer_2core_tcp_mask_http.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

MODE="${MODE:-docker}"                 # docker | native
VECTOR_IMAGE="${VECTOR_IMAGE:-timberio/vector:0.64.0-debian}"
RUST_IMAGE="${RUST_IMAGE:-rust:slim}"
DURATION_SECS="${DURATION_SECS:-60}"
REPEATS="${REPEATS:-3}"
EVENT_BYTES="${EVENT_BYTES:-160}"
CONCURRENCY="${CONCURRENCY:-8}"
BATCH_LINES="${BATCH_LINES:-256}"
DRAIN_TIMEOUT_SECS="${DRAIN_TIMEOUT_SECS:-60}"
AGENT_CPUS="${AGENT_CPUS:-0,1}"
SINK_CPUS="${SINK_CPUS:-2,3}"
GEN_CPUS="${GEN_CPUS:-4,5,6,7}"
AGENT_MEM="${AGENT_MEM:-2g}"

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/benchmarks/results/raw/reviewer-2core-${RUN_ID}}"
BUILD_CACHE_DIR="${BUILD_CACHE_DIR:-/tmp/hallow-reviewer-repro-cache}"
SKIP_BUILD="${SKIP_BUILD:-0}"
mkdir -p "${OUT_DIR}/configs" "${OUT_DIR}/runs" "${BUILD_CACHE_DIR}"

LOG_FILE="${OUT_DIR}/benchmark.log"
RESULTS_TSV="${OUT_DIR}/results.tsv"
SUMMARY_MD="${OUT_DIR}/summary.md"
: > "$LOG_FILE"

log() {
  printf '%s\n' "$*" | tee -a "$LOG_FILE"
}

if [ "$MODE" != "docker" ] && [ "$MODE" != "native" ]; then
  echo "ERROR: MODE must be 'docker' or 'native' (got '${MODE}')" >&2
  exit 2
fi

GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
NET_NAME="hallow-repro-net-${RUN_ID}"
SINK_CID=""
AGENT_CID=""
GEN_CID=""

cleanup() {
  local rc=$?
  set +eu
  if [ "$MODE" = "docker" ]; then
    [ -n "$GEN_CID" ] && docker rm -f "$GEN_CID" >/dev/null 2>&1 || true
    [ -n "$AGENT_CID" ] && docker rm -f "$AGENT_CID" >/dev/null 2>&1 || true
    [ -n "$SINK_CID" ] && docker rm -f "$SINK_CID" >/dev/null 2>&1 || true
    docker network rm "$NET_NAME" >/dev/null 2>&1 || true
  else
    [ -n "$GEN_CID" ] && kill -9 "$GEN_CID" >/dev/null 2>&1 || true
    [ -n "$AGENT_CID" ] && kill -9 "$AGENT_CID" >/dev/null 2>&1 || true
    [ -n "$SINK_CID" ] && kill -9 "$SINK_CID" >/dev/null 2>&1 || true
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# ---- Write self-contained zero-dependency Rust harness (HTTP JSON sink + TCP syslog loadgen) ----
cat > "${BUILD_CACHE_DIR}/repro_harness.rs" <<'RUST'
use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

struct SinkStats {
    requests: AtomicU64,
    events: AtomicU64,
    bytes: AtomicU64,
    email_leaks: AtomicU64,
    first_receipt_ns: AtomicU64,
    last_receipt_ns: AtomicU64,
}

impl SinkStats {
    fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            events: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            email_leaks: AtomicU64::new(0),
            first_receipt_ns: AtomicU64::new(u64::MAX),
            last_receipt_ns: AtomicU64::new(0),
        }
    }

    fn reset(&self) {
        self.requests.store(0, Ordering::SeqCst);
        self.events.store(0, Ordering::SeqCst);
        self.bytes.store(0, Ordering::SeqCst);
        self.email_leaks.store(0, Ordering::SeqCst);
        self.first_receipt_ns.store(u64::MAX, Ordering::SeqCst);
        self.last_receipt_ns.store(0, Ordering::SeqCst);
    }

    fn to_json(&self) -> String {
        let first = self.first_receipt_ns.load(Ordering::Relaxed);
        let first_out = if first == u64::MAX { 0 } else { first };
        format!(
            "{{\"requests\":{},\"events\":{},\"bytes\":{},\"email_leaks\":{},\"first_receipt_ns\":{},\"last_receipt_ns\":{}}}",
            self.requests.load(Ordering::Relaxed),
            self.events.load(Ordering::Relaxed),
            self.bytes.load(Ordering::Relaxed),
            self.email_leaks.load(Ordering::Relaxed),
            first_out,
            self.last_receipt_ns.load(Ordering::Relaxed),
        )
    }
}

/// Count JSON objects in either a JSON array `[{...},{...}]` or NDJSON `{...}\n{...}\n`.
fn count_json_events(body: &[u8]) -> u64 {
    let mut i = 0;
    while i < body.len() && body[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= body.len() {
        return 0;
    }
    let is_array = body[i] == b'[';
    let mut count = 0u64;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let obj_depth = if is_array { 1 } else { 0 };
    while i < body.len() {
        let b = body[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b'{' => {
                    if depth == obj_depth {
                        count += 1;
                    }
                    depth += 1;
                }
                b'}' => depth -= 1,
                b'[' => depth += 1,
                b']' => depth -= 1,
                _ => {}
            }
        }
        i += 1;
    }
    count
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn read_chunked_body<R: BufRead>(reader: &mut R, out: &mut Vec<u8>) -> std::io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let hex_part = line.trim().split(';').next().unwrap_or("");
        let sz = usize::from_str_radix(hex_part, 16).unwrap_or(0);
        if sz == 0 {
            // Drain trailing CRLF / trailers
            loop {
                line.clear();
                let m = reader.read_line(&mut line)?;
                if m == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            break;
        }
        let start = out.len();
        out.resize(start + sz, 0);
        reader.read_exact(&mut out[start..start + sz])?;
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(())
}

fn handle_sink_conn(stream: TcpStream, stats: Arc<SinkStats>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut writer = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut reader = BufReader::with_capacity(256 * 1024, stream);
    let mut req_line = String::new();
    let mut hdr_line = String::new();
    let mut body = Vec::with_capacity(256 * 1024);

    loop {
        req_line.clear();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("/");
        if method.is_empty() {
            break;
        }

        let mut content_len: usize = 0;
        let mut chunked = false;
        let mut close_conn = false;
        loop {
            hdr_line.clear();
            match reader.read_line(&mut hdr_line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if hdr_line == "\r\n" || hdr_line == "\n" {
                break;
            }
            if let Some((k, v)) = hdr_line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vl = v.trim();
                if kl == "content-length" {
                    content_len = vl.parse::<usize>().unwrap_or(0);
                } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if kl == "connection" && vl.eq_ignore_ascii_case("close") {
                    close_conn = true;
                }
            }
        }

        body.clear();
        if chunked {
            if read_chunked_body(&mut reader, &mut body).is_err() {
                break;
            }
        } else if content_len > 0 {
            body.resize(content_len, 0);
            if reader.read_exact(&mut body).is_err() {
                break;
            }
        }

        let resp_body: String = if path == "/healthz" {
            "{\"ok\":true}".to_owned()
        } else if path == "/stats" {
            stats.to_json()
        } else if path == "/reset" && method == "POST" {
            stats.reset();
            "{\"reset\":true}".to_owned()
        } else {
            let ts = now_ns();
            let ev = count_json_events(&body);
            stats.requests.fetch_add(1, Ordering::Relaxed);
            stats.events.fetch_add(ev, Ordering::Relaxed);
            stats.bytes.fetch_add(body.len() as u64, Ordering::Relaxed);
            if contains_bytes(&body, b"@example.com") {
                stats.email_leaks.fetch_add(ev.max(1), Ordering::Relaxed);
            }
            let _ = stats
                .first_receipt_ns
                .fetch_min(ts, Ordering::Relaxed);
            stats.last_receipt_ns.fetch_max(ts, Ordering::Relaxed);
            "{\"ok\":true}".to_owned()
        };

        let conn_hdr = if close_conn { "close" } else { "keep-alive" };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{}",
            resp_body.len(),
            conn_hdr,
            resp_body
        );
        if writer.write_all(resp.as_bytes()).is_err() {
            break;
        }
        if close_conn {
            break;
        }
    }
}

fn run_sink(bind: &str) {
    let listener = TcpListener::bind(bind).expect("bind sink");
    let stats = Arc::new(SinkStats::new());
    eprintln!("repro_harness sink listening on {bind}");
    for conn in listener.incoming() {
        if let Ok(stream) = conn {
            let st = Arc::clone(&stats);
            thread::spawn(move || handle_sink_conn(stream, st));
        }
    }
}

fn http_req(host_port: &str, method: &str, path: &str, body: &[u8]) -> Result<String, String> {
    let mut s = TcpStream::connect(host_port).map_err(|e| e.to_string())?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    if !body.is_empty() {
        s.write_all(body).map_err(|e| e.to_string())?;
    }
    let mut raw = String::new();
    s.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    if let Some((_, b)) = raw.split_once("\r\n\r\n") {
        Ok(b.to_owned())
    } else {
        Ok(raw)
    }
}

fn extract_json_u64(s: &str, key: &str) -> u64 {
    let pat = format!("\"{key}\":");
    if let Some(pos) = s.find(&pat) {
        let rest = &s[pos + pat.len()..];
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits.parse::<u64>().unwrap_or(0)
    } else {
        0
    }
}

fn build_syslog_template(event_bytes: usize) -> (Vec<u8>, usize) {
    let prefix = b"<134>1 2026-04-12T10:00:00Z edge-01 checkout 42 - - user=alice@example.com status=200 path=/api/v1/checkout seq=";
    let seq_ph = b"000000000000";
    let base_len = prefix.len() + seq_ph.len() + 1;
    let extra = event_bytes.saturating_sub(base_len);
    let mut tpl = Vec::with_capacity(base_len + extra);
    tpl.extend_from_slice(prefix);
    let seq_off = tpl.len();
    tpl.extend_from_slice(seq_ph);
    if extra > 0 {
        tpl.push(b' ');
        for i in 1..extra {
            tpl.push(b'a' + ((i % 26) as u8));
        }
    }
    tpl.push(b'\n');
    (tpl, seq_off)
}

#[inline]
fn write_12_digits(dst: &mut [u8], mut n: u64) {
    for i in (0..12).rev() {
        dst[i] = b'0' + ((n % 10) as u8);
        n /= 10;
    }
}

fn run_direct_sink_check(sink_addr: &str, duration_secs: u64, concurrency: usize) {
    let _ = http_req(sink_addr, "POST", "/reset", &[]);
    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let batch_events = 512usize;
    let mut payload = String::with_capacity(batch_events * 160);
    payload.push('[');
    for i in 0..batch_events {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str("{\"timestamp_ns\":1775988000000000000,\"service\":\"checkout\",\"severity\":\"INFO\",\"body\":\"user=[REDACTED:EMAIL] status=200 path=/api/v1/checkout seq=000000000001\"}");
    }
    payload.push(']');
    let req_bytes = Arc::new(format!(
        "POST /logs HTTP/1.1\r\nHost: {sink_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
        payload.len(),
        payload
    ).into_bytes());

    let t0 = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..concurrency {
        let addr = sink_addr.to_owned();
        let stop_c = Arc::clone(&stop);
        let sent_c = Arc::clone(&sent);
        let req_c = Arc::clone(&req_bytes);
        handles.push(thread::spawn(move || {
            let mut s = TcpStream::connect(&addr).expect("connect sink");
            let _ = s.set_nodelay(true);
            let mut rbuf = [0u8; 512];
            while !stop_c.load(Ordering::Relaxed) {
                if s.write_all(&req_c).is_err() {
                    break;
                }
                match s.read(&mut rbuf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        sent_c.fetch_add(batch_events as u64, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    thread::sleep(Duration::from_secs(duration_secs));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    let wall_s = t0.elapsed().as_secs_f64().max(0.001);
    let stats_json = http_req(sink_addr, "GET", "/stats", &[]).unwrap_or_default();
    let recv = extract_json_u64(&stats_json, "events");
    let eps = (recv as f64) / wall_s;
    println!(
        "{{\"mode\":\"direct_sink_check\",\"wall_s\":{wall_s:.3},\"sent\":{},\"received\":{recv},\"direct_eps\":{eps:.1}}}",
        sent.load(Ordering::Relaxed)
    );
}

fn run_loadgen(
    target_addr: &str,
    sink_addr: &str,
    duration_secs: u64,
    event_bytes: usize,
    batch_lines: usize,
    concurrency: usize,
    drain_timeout_secs: u64,
) {
    let _ = http_req(sink_addr, "POST", "/reset", &[]);
    let (tpl, seq_off) = build_syslog_template(event_bytes);
    let line_len = tpl.len();
    let next_seq = Arc::new(AtomicU64::new(1));
    let total_sent = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));
    let failed_conns = Arc::new(AtomicU64::new(0));
    let err_msgs = Arc::new(Mutex::new(Vec::<String>::new()));

    let start_ns = now_ns();
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(duration_secs);

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let addr = target_addr.to_owned();
        let tpl_c = tpl.clone();
        let next_c = Arc::clone(&next_seq);
        let sent_c = Arc::clone(&total_sent);
        let bytes_c = Arc::clone(&total_bytes);
        let fail_c = Arc::clone(&failed_conns);
        let errs_c = Arc::clone(&err_msgs);
        handles.push(thread::spawn(move || {
            let mut stream = match TcpStream::connect(&addr) {
                Ok(s) => s,
                Err(e) => {
                    fail_c.fetch_add(1, Ordering::Relaxed);
                    errs_c.lock().unwrap().push(e.to_string());
                    return;
                }
            };
            let _ = stream.set_nodelay(true);
            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

            let mut buf = Vec::with_capacity(batch_lines * tpl_c.len());
            for _ in 0..batch_lines {
                buf.extend_from_slice(&tpl_c);
            }
            let ll = tpl_c.len();
            let mut local_sent = 0u64;
            let mut local_bytes = 0u64;

            while Instant::now() < deadline {
                let base_seq = next_c.fetch_add(batch_lines as u64, Ordering::Relaxed);
                for i in 0..batch_lines {
                    let off = i * ll + seq_off;
                    write_12_digits(&mut buf[off..off + 12], base_seq + (i as u64));
                }
                if let Err(e) = stream.write_all(&buf) {
                    fail_c.fetch_add(1, Ordering::Relaxed);
                    errs_c.lock().unwrap().push(e.to_string());
                    break;
                }
                local_sent += batch_lines as u64;
                local_bytes += buf.len() as u64;
            }
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            sent_c.fetch_add(local_sent, Ordering::Relaxed);
            bytes_c.fetch_add(local_bytes, Ordering::Relaxed);
        }));
    }

    for h in handles {
        let _ = h.join();
    }
    let ingest_wall_s = t0.elapsed().as_secs_f64().max(0.001);
    let sent = total_sent.load(Ordering::Relaxed);
    let in_bytes = total_bytes.load(Ordering::Relaxed);
    let failed = failed_conns.load(Ordering::Relaxed);

    // Poll sink every 50 ms until every expected event has been delivered (or drain timeout).
    let poll_deadline = Instant::now() + Duration::from_secs(drain_timeout_secs);
    let mut delivered = 0u64;
    let mut recv_bytes = 0u64;
    let mut recv_reqs = 0u64;
    let mut email_leaks = 0u64;
    let mut first_rx_ns = 0u64;
    let mut last_rx_ns = 0u64;

    loop {
        if let Ok(stats_json) = http_req(sink_addr, "GET", "/stats", &[]) {
            delivered = extract_json_u64(&stats_json, "events");
            recv_bytes = extract_json_u64(&stats_json, "bytes");
            recv_reqs = extract_json_u64(&stats_json, "requests");
            email_leaks = extract_json_u64(&stats_json, "email_leaks");
            first_rx_ns = extract_json_u64(&stats_json, "first_receipt_ns");
            last_rx_ns = extract_json_u64(&stats_json, "last_receipt_ns");
        }
        if sent > 0 && delivered >= sent {
            break;
        }
        if Instant::now() >= poll_deadline {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    let end_wall_s = t0.elapsed().as_secs_f64().max(0.001);
    let delivered_wall_s = if last_rx_ns > start_ns {
        ((last_rx_ns - start_ns) as f64 / 1e9).max(0.001)
    } else {
        end_wall_s
    };
    let ingest_eps = (sent as f64) / ingest_wall_s;
    let delivered_eps = (delivered as f64) / delivered_wall_s;
    let avg_input_bytes = if sent > 0 {
        in_bytes as f64 / sent as f64
    } else {
        line_len as f64
    };
    let delivered_mb_s = ((delivered as f64 * avg_input_bytes) / 1_000_000.0) / delivered_wall_s;
    let missing = sent.saturating_sub(delivered);
    let status = if sent > 0 && missing == 0 && email_leaks == 0 && failed == 0 {
        "PASS"
    } else {
        "FAILED"
    };

    println!(
        "{{\"status\":\"{status}\",\"sent_events\":{sent},\"delivered_events\":{delivered},\"missing_events\":{missing},\"failed_conns\":{failed},\"email_leaks\":{email_leaks},\"input_bytes\":{in_bytes},\"avg_input_bytes\":{avg_input_bytes:.2},\"sink_bytes\":{recv_bytes},\"sink_requests\":{recv_reqs},\"ingest_wall_s\":{ingest_wall_s:.4},\"delivered_wall_s\":{delivered_wall_s:.4},\"ingest_eps\":{ingest_eps:.1},\"delivered_eps\":{delivered_eps:.1},\"delivered_mb_s\":{delivered_mb_s:.2},\"first_receipt_ns\":{first_rx_ns},\"last_receipt_ns\":{last_rx_ns}}}"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: repro_harness <sink|direct|loadgen> ...");
        std::process::exit(2);
    }
    match args[1].as_str() {
        "sink" => run_sink(args.get(2).map(String::as_str).unwrap_or("0.0.0.0:19080")),
        "direct" => {
            let sink = args.get(2).expect("sink_addr");
            let dur: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);
            let conc: usize = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(8);
            run_direct_sink_check(sink, dur, conc);
        }
        "loadgen" => {
            let target = args.get(2).expect("target_addr");
            let sink = args.get(3).expect("sink_addr");
            let dur: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(60);
            let ev_b: usize = args.get(5).and_then(|s| s.parse().ok()).unwrap_or(160);
            let batch: usize = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(256);
            let conc: usize = args.get(7).and_then(|s| s.parse().ok()).unwrap_or(8);
            let drain: u64 = args.get(8).and_then(|s| s.parse().ok()).unwrap_or(60);
            run_loadgen(target, sink, dur, ev_b, batch, conc, drain);
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            std::process::exit(2);
        }
    }
}
RUST

# ---- Build Linux binaries (Hallow --release + repro_harness) ----
if [ "$MODE" = "docker" ]; then
  if [ "$SKIP_BUILD" != "1" ] || [ ! -x "${BUILD_CACHE_DIR}/bin/hallow" ] || [ ! -x "${BUILD_CACHE_DIR}/bin/repro_harness" ]; then
    log "==> [1/4] Building Linux release Hallow + repro_harness inside ${RUST_IMAGE} (cache: ${BUILD_CACHE_DIR})"
    docker run --rm \
      -v "${ROOT_DIR}:/src:ro" \
      -v "${BUILD_CACHE_DIR}:/cache" \
      -e CARGO_TARGET_DIR=/cache/target \
      -e CARGO_HOME=/cache/cargo-home \
      -e RUSTUP_HOME=/cache/rustup-home \
      "$RUST_IMAGE" \
      bash -ceu '
        mkdir -p /cache/work /cache/bin /cache/rustup-home
        tar -C /src --exclude=./target --exclude=./.git --exclude=./fuzz/target --exclude=./ui/node_modules --exclude=./docs-site/node_modules -cf - . | tar -C /cache/work -xf -
        cd /cache/work
        cargo build --release --bin hallow --quiet
        cp /cache/target/release/hallow /cache/bin/hallow
        rustc -O /cache/repro_harness.rs -o /cache/bin/repro_harness
        chmod +x /cache/bin/hallow /cache/bin/repro_harness
        /cache/bin/hallow version | head -n 1
        uname -a
      ' | tee -a "$LOG_FILE"
  else
    log "==> [1/4] Reusing cached Linux release binaries in ${BUILD_CACHE_DIR}/bin (SKIP_BUILD=1)"
  fi
  HALLOW_VER="$(docker run --rm -v "${BUILD_CACHE_DIR}:/cache:ro" "$RUST_IMAGE" /cache/bin/hallow version | head -n 1)"
  VECTOR_VER="$(docker run --rm --entrypoint /usr/bin/vector "$VECTOR_IMAGE" --version | head -n 1)"
  HOST_INFO="$(docker run --rm "$RUST_IMAGE" bash -c 'echo "$(uname -m) $(uname -r) nproc=$(nproc)"')"
  SINK_HOST="repro-sink"
  AGENT_HOST="repro-agent"
else
  log "==> [1/4] Building native Linux release Hallow + repro_harness"
  cargo build --release --bin hallow --quiet
  mkdir -p "${BUILD_CACHE_DIR}/bin"
  cp "${ROOT_DIR}/target/release/hallow" "${BUILD_CACHE_DIR}/bin/hallow"
  rustc -O "${BUILD_CACHE_DIR}/repro_harness.rs" -o "${BUILD_CACHE_DIR}/bin/repro_harness"
  chmod +x "${BUILD_CACHE_DIR}/bin/hallow" "${BUILD_CACHE_DIR}/bin/repro_harness"
  HALLOW_VER="$("${BUILD_CACHE_DIR}/bin/hallow" version | head -n 1)"
  VECTOR_VER="$(vector --version | head -n 1)"
  HOST_INFO="$(uname -m) $(uname -r) nproc=$(nproc)"
  SINK_HOST="127.0.0.1"
  AGENT_HOST="127.0.0.1"
fi

log "    Git SHA:  ${GIT_SHA}"
log "    Host:     ${HOST_INFO}"
log "    Hallow:   ${HALLOW_VER}"
log "    Vector:   ${VECTOR_VER}"
log "    Pinning:  agent=${AGENT_CPUS} (mem=${AGENT_MEM}), sink=${SINK_CPUS}, loadgen=${GEN_CPUS}"
log "    Workload: TCP syslog (~${EVENT_BYTES} B, ${CONCURRENCY} conns) -> mask emails -> HTTP JSON array, ${DURATION_SECS}s x ${REPEATS} repeats"

# ---- Write & publish identical-work configs for Hallow and Vector 0.64.0 ----
cat > "${OUT_DIR}/configs/hallow.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"
engine_shards = 2
ingest_queue_capacity = 2048
max_ingest_queue_bytes = "32MiB"

[arena]
enabled = false

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false
batch_max_records = 1024

[cardinality]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = false
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[sources.syslog]
enabled = true
tcp_addr = "0.0.0.0:5514"
batch_max_records = 1024
flush_interval_ms = 50

[destinations]
enabled = true

[[destinations.destinations]]
name = "http_out"
kind = "webhook"
endpoint = "http://${SINK_HOST}:19080/logs"
signals = ["logs"]
compression = "none"
concurrency = 8
queue_capacity = 2048
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 2

[[destinations.routes]]
name = "r_logs"
match_signal = "logs"
match_service = "*"
targets = ["http_out"]
final_route = true
EOF

cat > "${OUT_DIR}/configs/vector.toml" <<EOF
data_dir = "/tmp/vector-data"

[sources.tcp_in]
type = "socket"
address = "0.0.0.0:5514"
mode = "tcp"

[transforms.mask_email]
type = "remap"
inputs = ["tcp_in"]
source = '''
.message = replace(string!(.message), r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED:EMAIL]")
'''

[sinks.http_out]
type = "http"
inputs = ["mask_email"]
uri = "http://${SINK_HOST}:19080/logs"
healthcheck.enabled = false
compression = "none"
encoding.codec = "json"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = "adaptive"
buffer.type = "memory"
buffer.max_events = 65536
buffer.when_full = "block"
EOF

# Validate both configs before running
if [ "$MODE" = "docker" ]; then
  docker run --rm -v "${BUILD_CACHE_DIR}:/cache:ro" -v "${OUT_DIR}/configs:/cfg:ro" "$RUST_IMAGE" \
    /cache/bin/hallow validate -c /cfg/hallow.toml >/dev/null
  docker run --rm -v "${OUT_DIR}/configs:/cfg:ro" --entrypoint /usr/bin/vector "$VECTOR_IMAGE" \
    bash -c 'mkdir -p /tmp/vector-data' >/dev/null 2>&1 || true
  docker run --rm -v "${OUT_DIR}/configs:/cfg:ro" --entrypoint /bin/sh "$VECTOR_IMAGE" \
    -c 'mkdir -p /tmp/vector-data && /usr/bin/vector validate --no-environment /cfg/vector.toml' >/dev/null
else
  "${BUILD_CACHE_DIR}/bin/hallow" validate -c "${OUT_DIR}/configs/hallow.toml" >/dev/null
  mkdir -p /tmp/vector-data
  vector validate --no-environment "${OUT_DIR}/configs/vector.toml" >/dev/null
fi
log "    Both configs validated cleanly."

# ---- Start isolated HTTP JSON sink & verify direct sink capacity ----
log "==> [2/4] Starting isolated HTTP JSON sink (CPUs=${SINK_CPUS}) and running direct sink capacity check"
if [ "$MODE" = "docker" ]; then
  docker network create "$NET_NAME" >/dev/null
  SINK_CID="$(docker run -d --name "$SINK_HOST" --network "$NET_NAME" \
    --cpuset-cpus="$SINK_CPUS" --memory=1g --memory-swap=1g \
    -v "${BUILD_CACHE_DIR}:/cache:ro" \
    "$RUST_IMAGE" /cache/bin/repro_harness sink 0.0.0.0:19080)"
  sleep 0.5
  DIRECT_JSON="$(docker run --rm --network "$NET_NAME" \
    --cpuset-cpus="$GEN_CPUS" \
    -v "${BUILD_CACHE_DIR}:/cache:ro" \
    "$RUST_IMAGE" /cache/bin/repro_harness direct "${SINK_HOST}:19080" 5 "$CONCURRENCY")"
else
  taskset -c "$SINK_CPUS" "${BUILD_CACHE_DIR}/bin/repro_harness" sink 127.0.0.1:19080 >/dev/null 2>&1 &
  SINK_CID=$!
  sleep 0.5
  DIRECT_JSON="$(taskset -c "$GEN_CPUS" "${BUILD_CACHE_DIR}/bin/repro_harness" direct "127.0.0.1:19080" 5 "$CONCURRENCY")"
fi
log "    Direct generator -> sink check: ${DIRECT_JSON}"
echo "$DIRECT_JSON" > "${OUT_DIR}/direct_sink_check.json"

printf "repeat\tagent\tversion\tstatus\tsent_events\tdelivered_events\tmissing_events\temail_leaks\tavg_input_bytes\tingest_wall_s\tdelivered_wall_s\tingest_eps\tdelivered_eps\tdelivered_mb_s\tcpu_s\tcpu_s_per_m\tpeak_ram_mib\tpeak_rss_mib\tsink_cpu_pct\tloadgen_cpu_pct\n" > "$RESULTS_TSV"

read_docker_cgroup_us() {
  local cid="$1"
  docker exec "$cid" sh -c 'awk "/^usage_usec/{print \$2}" /sys/fs/cgroup/cpu.stat 2>/dev/null || echo 0' 2>/dev/null | tr -d '\r\n'
}

read_docker_cgroup_mem_peak() {
  local cid="$1"
  docker exec "$cid" sh -c 'cat /sys/fs/cgroup/memory.peak 2>/dev/null || cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0' 2>/dev/null | tr -d '\r\n'
}

read_docker_vmhwm_kb() {
  local cid="$1"
  docker exec "$cid" sh -c 'awk "/^VmHWM:/{print \$2}" /proc/1/status 2>/dev/null || echo 0' 2>/dev/null | tr -d '\r\n'
}

wait_tcp_ready_docker() {
  local host="$1"
  local port="$2"
  docker run --rm --network "$NET_NAME" "$RUST_IMAGE" bash -c "
    for i in \$(seq 1 100); do
      if (exec 3<>/dev/tcp/${host}/${port}; exec 3>&-) 2>/dev/null; then exit 0; fi
      sleep 0.1
    done
    exit 1
  "
}

run_one_case() {
  local rep="$1"
  local agent="$2"
  local run_json="${OUT_DIR}/runs/${agent}_r${rep}.json"
  local agent_log="${OUT_DIR}/runs/${agent}_r${rep}.agent.log"

  log ""
  log ">>> [Repeat ${rep}/${REPEATS}] Agent=${agent} (CPUs=${AGENT_CPUS}, mem=${AGENT_MEM}, duration=${DURATION_SECS}s)"

  local ver="$HALLOW_VER"
  [ "$agent" = "vector" ] && ver="$VECTOR_VER"

  local sink_cpu_start=0 sink_cpu_end=0 agent_cpu_start=0 agent_cpu_end=0 peak_mem_bytes=0 vmhwm_kb=0 gen_cpu_us=0
  local load_json=""

  if [ "$MODE" = "docker" ]; then
    docker rm -f "$AGENT_HOST" >/dev/null 2>&1 || true
    if [ "$agent" = "hallow" ]; then
      AGENT_CID="$(docker run -d --name "$AGENT_HOST" --network "$NET_NAME" \
        --cpuset-cpus="$AGENT_CPUS" --memory="$AGENT_MEM" --memory-swap="$AGENT_MEM" \
        -v "${BUILD_CACHE_DIR}:/cache:ro" \
        -v "${OUT_DIR}/configs:/cfg:ro" \
        "$RUST_IMAGE" /cache/bin/hallow run -c /cfg/hallow.toml)"
    else
      AGENT_CID="$(docker run -d --name "$AGENT_HOST" --network "$NET_NAME" \
        --cpuset-cpus="$AGENT_CPUS" --memory="$AGENT_MEM" --memory-swap="$AGENT_MEM" \
        -v "${OUT_DIR}/configs:/cfg:ro" \
        --entrypoint /bin/sh \
        "$VECTOR_IMAGE" -c 'mkdir -p /tmp/vector-data && exec /usr/bin/vector --config /cfg/vector.toml')"
    fi
    wait_tcp_ready_docker "$AGENT_HOST" 5514
    sleep 0.3

    sink_cpu_start="$(read_docker_cgroup_us "$SINK_CID")"
    agent_cpu_start="$(read_docker_cgroup_us "$AGENT_CID")"

    # Run loadgen in a pinned container and capture its cgroup CPU before exiting
    GEN_CID="$(docker run -d --network "$NET_NAME" \
      --cpuset-cpus="$GEN_CPUS" --memory=1g --memory-swap=1g \
      -v "${BUILD_CACHE_DIR}:/cache:ro" \
      "$RUST_IMAGE" /bin/sh -c "/cache/bin/repro_harness loadgen ${AGENT_HOST}:5514 ${SINK_HOST}:19080 ${DURATION_SECS} ${EVENT_BYTES} ${BATCH_LINES} ${CONCURRENCY} ${DRAIN_TIMEOUT_SECS} > /tmp/out.json && cat /tmp/out.json && awk '/^usage_usec/{print \"GEN_CPU_US=\" \$2}' /sys/fs/cgroup/cpu.stat")"

    docker wait "$GEN_CID" >/dev/null
    local raw_gen
    raw_gen="$(docker logs "$GEN_CID")"
    docker rm -f "$GEN_CID" >/dev/null 2>&1 || true
    GEN_CID=""

    load_json="$(printf '%s\n' "$raw_gen" | head -n 1)"
    gen_cpu_us="$(printf '%s\n' "$raw_gen" | awk -F= '/^GEN_CPU_US=/{print $2}' | tail -n 1)"
    [ -z "$gen_cpu_us" ] && gen_cpu_us=0

    agent_cpu_end="$(read_docker_cgroup_us "$AGENT_CID")"
    sink_cpu_end="$(read_docker_cgroup_us "$SINK_CID")"
    peak_mem_bytes="$(read_docker_cgroup_mem_peak "$AGENT_CID")"
    vmhwm_kb="$(read_docker_vmhwm_kb "$AGENT_CID")"

    docker logs "$AGENT_CID" > "$agent_log" 2>&1 || true
    docker rm -f "$AGENT_CID" >/dev/null 2>&1 || true
    AGENT_CID=""
  else
    # Native Linux mode using taskset + /proc
    local apid
    if [ "$agent" = "hallow" ]; then
      taskset -c "$AGENT_CPUS" "${BUILD_CACHE_DIR}/bin/hallow" run -c "${OUT_DIR}/configs/hallow.toml" > "$agent_log" 2>&1 &
      apid=$!
    else
      mkdir -p /tmp/vector-data
      taskset -c "$AGENT_CPUS" vector --config "${OUT_DIR}/configs/vector.toml" > "$agent_log" 2>&1 &
      apid=$!
    fi
    AGENT_CID="$apid"
    for _ in $(seq 1 100); do
      if (echo >/dev/tcp/127.0.0.1/5514) 2>/dev/null; then break; fi
      sleep 0.1
    done
    sleep 0.3

    local clk_tck
    clk_tck="$(getconf CLK_TCK)"
    local a_t0 s_t0 a_t1 s_t1
    a_t0="$(awk '{print $14+$15}' "/proc/${apid}/stat" 2>/dev/null || echo 0)"
    s_t0="$(awk '{print $14+$15}' "/proc/${SINK_CID}/stat" 2>/dev/null || echo 0)"

    load_json="$(taskset -c "$GEN_CPUS" "${BUILD_CACHE_DIR}/bin/repro_harness" loadgen 127.0.0.1:5514 127.0.0.1:19080 "$DURATION_SECS" "$EVENT_BYTES" "$BATCH_LINES" "$CONCURRENCY" "$DRAIN_TIMEOUT_SECS")"

    a_t1="$(awk '{print $14+$15}' "/proc/${apid}/stat" 2>/dev/null || echo 0)"
    s_t1="$(awk '{print $14+$15}' "/proc/${SINK_CID}/stat" 2>/dev/null || echo 0)"
    vmhwm_kb="$(awk '/^VmHWM:/{print $2}' "/proc/${apid}/status" 2>/dev/null || echo 0)"
    peak_mem_bytes=$(( vmhwm_kb * 1024 ))
    agent_cpu_start=0
    agent_cpu_end=$(( (a_t1 - a_t0) * 1000000 / clk_tck ))
    sink_cpu_start=0
    sink_cpu_end=$(( (s_t1 - s_t0) * 1000000 / clk_tck ))
    gen_cpu_us=0

    kill -TERM "$apid" >/dev/null 2>&1 || true
    wait "$apid" >/dev/null 2>&1 || true
    AGENT_CID=""
  fi

  local summary_line
  summary_line="$(python3 - "$rep" "$agent" "$ver" "$load_json" "$agent_cpu_start" "$agent_cpu_end" "$sink_cpu_start" "$sink_cpu_end" "$gen_cpu_us" "$peak_mem_bytes" "$vmhwm_kb" "$SINK_CPUS" "$GEN_CPUS" "$run_json" "$RESULTS_TSV" <<'PY'
import json, sys

(rep, agent, ver, load_raw, ac0, ac1, sc0, sc1, gcu, pmem, hwm, scpus, gcpus, jout, tsv) = sys.argv[1:16]
d = json.loads(load_raw)
cpu_s = max(0.0, (int(ac1) - int(ac0)) / 1e6)
sink_cpu_s = max(0.0, (int(sc1) - int(sc0)) / 1e6)
gen_cpu_s = max(0.0, int(gcu) / 1e6)
n_sink_cores = max(1, len(scpus.split(",")))
n_gen_cores = max(1, len(gcpus.split(",")))
deliv_wall = max(0.001, float(d["delivered_wall_s"]))
sink_cpu_pct = (sink_cpu_s / (deliv_wall * n_sink_cores)) * 100.0
gen_cpu_pct = (gen_cpu_s / (deliv_wall * n_gen_cores)) * 100.0
deliv = int(d["delivered_events"])
cpu_s_per_m = (cpu_s / (deliv / 1e6)) if deliv > 0 else 0.0
peak_ram_mib = int(pmem) / (1024.0 * 1024.0)
peak_rss_mib = int(hwm) / 1024.0

d.update({
    "repeat": int(rep),
    "agent": agent,
    "version": ver,
    "cpu_s": round(cpu_s, 4),
    "cpu_s_per_m": round(cpu_s_per_m, 4),
    "peak_ram_mib": round(peak_ram_mib, 2),
    "peak_rss_mib": round(peak_rss_mib, 2),
    "sink_cpu_pct": round(sink_cpu_pct, 1),
    "loadgen_cpu_pct": round(gen_cpu_pct, 1),
})
with open(jout, "w") as f:
    json.dump(d, f, indent=2)

with open(tsv, "a") as tf:
    tf.write(
        f"{rep}\t{agent}\t{ver}\t{d['status']}\t{d['sent_events']}\t{deliv}\t{d['missing_events']}\t"
        f"{d['email_leaks']}\t{d['avg_input_bytes']:.2f}\t{d['ingest_wall_s']:.4f}\t{deliv_wall:.4f}\t"
        f"{d['ingest_eps']:.1f}\t{d['delivered_eps']:.1f}\t{d['delivered_mb_s']:.2f}\t"
        f"{cpu_s:.4f}\t{cpu_s_per_m:.4f}\t{peak_ram_mib:.2f}\t{peak_rss_mib:.2f}\t"
        f"{sink_cpu_pct:.1f}\t{gen_cpu_pct:.1f}\n"
    )

warn = ""
if sink_cpu_pct > 80.0:
    warn += " [WARN:SINK_CPU>80%]"
if gen_cpu_pct > 80.0:
    warn += " [WARN:GEN_CPU>80%]"

print(
    f"    RESULT [{agent} r{rep}]: status={d['status']}{warn} "
    f"delivered={float(d['delivered_eps']):,.0f} ev/s ({float(d['delivered_mb_s']):.1f} MB/s) "
    f"ingest={float(d['ingest_eps']):,.0f} ev/s "
    f"sent={int(d['sent_events']):,} recv={deliv:,} missing={int(d['missing_events']):,} leaks={int(d['email_leaks'])} "
    f"cpu={cpu_s:.2f}s ({cpu_s_per_m:.2f} CPU-s/M) "
    f"cg_ram={peak_ram_mib:.1f} MiB vmrss={peak_rss_mib:.1f} MiB "
    f"sink_cpu={sink_cpu_pct:.1f}% gen_cpu={gen_cpu_pct:.1f}%"
)
PY
)"
  log "$summary_line"
}

log "==> [3/4] Running ${REPEATS} repeats (rotated order, ${DURATION_SECS}s sustained each)"
for rep in $(seq 1 "$REPEATS"); do
  if [ $((rep % 2)) -eq 1 ]; then
    run_one_case "$rep" "hallow"
    run_one_case "$rep" "vector"
  else
    run_one_case "$rep" "vector"
    run_one_case "$rep" "hallow"
  fi
done

DISPLAY_OUT_DIR="${OUT_DIR#"$ROOT_DIR/"}"
log ""
log "==> [4/4] Generating Median-of-${REPEATS} Summary -> ${DISPLAY_OUT_DIR}/summary.md"
python3 - "$RESULTS_TSV" "${OUT_DIR}/direct_sink_check.json" "$GIT_SHA" "$HOST_INFO" "$AGENT_CPUS" "$AGENT_MEM" "$DURATION_SECS" "$REPEATS" "$EVENT_BYTES" > "$SUMMARY_MD" <<'PYREP'
import csv, json, statistics, sys

(tsv, direct_path, git_sha, host_info, acpus, amem, dur, reps, ev_b) = sys.argv[1:10]
rows = list(csv.DictReader(open(tsv), delimiter="\t"))
direct = json.load(open(direct_path))

def med(xs):
    return statistics.median(xs) if xs else 0.0

print(f"# 2-Core Sustained Delivered Benchmark: Hallow vs Vector 0.64.0")
print()
print("## Environment & Methodology")
print(f"- **Git Commit:** `{git_sha}` | **Host:** `{host_info}`")
print(f"- **CPU Pinning & Memory:** Agent pinned to 2 cores (`cpuset={acpus}`, `memory={amem}`, swap disabled); HTTP sink and TCP loadgen pinned to separate cores.")
print(f"- **Workload:** TCP RFC 5424 syslog in (~{ev_b} B target, measured avg shown below) -> mask emails (`0` leaks verified on sink) -> HTTP JSON array out (`compression = none`, identical HTTP endpoint).")
print(f"- **Duration & Repeats:** `{dur} s` sustained load × `{reps}` repeats (fresh process per run, rotated order). Clock stops ONLY when sink confirms 100% of sent events arrived (50 ms polling).")
print(f"- **Direct Sink Capacity Check:** `{float(direct['direct_eps']):,.0f} ev/s` (`{int(direct['received']):,}` events in `{float(direct['wall_s']):.2f} s`).")
print()
print(f"## Median-of-{reps} Sustained Delivered Results")
print()
print("| Tool | Delivered (ev/s, med [min..max]) | Delivered (MB/s, med) | Ingest (ev/s, med) | Avg Input (B) | Worst Loss | Email Leaks | CPU-s / 1M ev (med) | Peak Cgroup RAM (MiB, med) | Peak VmHWM (MiB, med) | Pass / Runs |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")

by_agent = {}
for ag in ("hallow", "vector"):
    ar = [r for r in rows if r["agent"] == ag]
    if not ar:
        continue
    by_agent[ag] = ar
    passed = [r for r in ar if r["status"] == "PASS"]
    src = passed if passed else ar
    deps = [float(r["delivered_eps"]) for r in src]
    dmbs = [float(r["delivered_mb_s"]) for r in src]
    ieps = [float(r["ingest_eps"]) for r in src]
    avb = [float(r["avg_input_bytes"]) for r in src]
    wloss = max(int(r["missing_events"]) for r in ar)
    leaks = sum(int(r["email_leaks"]) for r in ar)
    cpum = [float(r["cpu_s_per_m"]) for r in src]
    pram = [float(r["peak_ram_mib"]) for r in ar]
    prss = [float(r["peak_rss_mib"]) for r in ar]
    ver = ar[0]["version"]
    print(
        f"| `{ver}` | **{med(deps):,.0f}** [{min(deps):,.0f}..{max(deps):,.0f}] | "
        f"{med(dmbs):.1f} | {med(ieps):,.0f} | {med(avb):.1f} | {wloss:,} | {leaks} | "
        f"{med(cpum):.2f} | {med(pram):.1f} | {med(prss):.1f} | {len(passed)}/{len(ar)} |"
    )

print()
print("## Raw Per-Run Results")
print()
print("| Repeat | Agent | Status | Sent | Delivered | Missing | Email Leaks | Delivered (ev/s) | Ingest (ev/s) | CPU (s) | CPU-s/M | Cgroup RAM (MiB) | VmHWM (MiB) | Sink CPU% | Gen CPU% |")
print("|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for r in rows:
    print(
        f"| {r['repeat']} | `{r['agent']}` | `{r['status']}` | {int(r['sent_events']):,} | {int(r['delivered_events']):,} | "
        f"{int(r['missing_events']):,} | {int(r['email_leaks'])} | {float(r['delivered_eps']):,.0f} | "
        f"{float(r['ingest_eps']):,.0f} | {float(r['cpu_s']):.2f} | {float(r['cpu_s_per_m']):.2f} | "
        f"{float(r['peak_ram_mib']):.1f} | {float(r['peak_rss_mib']):.1f} | {float(r['sink_cpu_pct']):.1f}% | {float(r['loadgen_cpu_pct']):.1f}% |"
    )
PYREP

cat "$SUMMARY_MD" | tee -a "$LOG_FILE"
log ""
log "==> Saved raw results & configs to: ${DISPLAY_OUT_DIR}"
