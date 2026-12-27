#![forbid(unsafe_code)]

//! Cold archive search benchmark: generates a realistic multi-signal Zstd Parquet archive via the
//! real `cold_tap` writer and times four representative queries as compact JSON:
//! 1. `rare_trace_id`: exact 32-hex `trace_id` present in 1 log row across the archive
//! 2. `rare_word`: exact literal word present in 1 log row across the archive
//! 3. `regex`: regex with a mandatory literal word matching 2 log rows
//! 4. `group_by_all`: `group_by = "service"` across all signals (`logs`, `traces`, `metrics`)

use bytes::Bytes;
use hallow::arena::KeptSpan;
use hallow::cold::spawn_cold_tap;
use hallow::config::{ByteSize, ColdTapConfig, HumanDuration, SearchConfig};
use hallow::framer::TraceBatchFramer;
use hallow::search::{SearchRequest, execute_search_with_config_and_cache};
use hallow::search_cache::DiskRangeCache;
use hallow::wire::{append_len_field, encode_varint};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

const LOG_FILES: usize = 64;
const LOGS_PER_FILE: usize = 1000;
const TRACE_FILES: usize = 16;
const SPANS_PER_FILE: usize = 500;
const METRIC_FILES: usize = 8;
const METRICS_PER_FILE: usize = 500;

const NEEDLE_FILE: usize = 42;
const NEEDLE_ROW: usize = 317;
const RARE_TRACE_ID_BYTES: [u8; 16] = [
    0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
];
const RARE_TRACE_ID_HEX: &str = "deadbeefcafebabe0102030405060708";
const RARE_WORD: &str = "kestrel_circuit_breaker_tripped";
const REGEX_PATTERN: &str = "fraud_alert code=[0-9]{3} declined";

const SERVICES: [&str; 16] = [
    "payments-api",
    "payments-worker",
    "checkout-api",
    "auth-svc",
    "ledger-core",
    "fraud-engine",
    "edge-gateway",
    "orders-api",
    "inventory-svc",
    "shipping-worker",
    "search-indexer",
    "billing-cron",
    "notify-email",
    "notify-sms",
    "webhooks-out",
    "profile-svc",
];

// 2025-01-15T10:00:00Z
const BASE_TS_NS: u64 = 1_736_935_200_000_000_000;
const HOUR_NS: u64 = 3_600_000_000_000;

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

fn push_otlp_kv_str(field_num: u32, key: &[u8], val: &[u8], out: &mut Vec<u8>) {
    let mut any = Vec::with_capacity(val.len() + 8);
    append_len_field(1, val, &mut any);
    let mut kv = Vec::with_capacity(key.len() + any.len() + 8);
    append_len_field(1, key, &mut kv);
    append_len_field(2, &any, &mut kv);
    append_len_field(field_num, &kv, out);
}

fn build_log_batch(file_idx: usize, rng: &mut Rng) -> Bytes {
    let hour_offset = (file_idx % 4) as u64;
    let svc = SERVICES[file_idx % SERVICES.len()];
    let mut res = Vec::with_capacity(64);
    push_otlp_kv_str(1, b"service.name", svc.as_bytes(), &mut res);
    push_otlp_kv_str(1, b"deployment.environment", b"prod-us-east-1", &mut res);

    let mut sl = Vec::with_capacity(LOGS_PER_FILE * 280);
    for row in 0..LOGS_PER_FILE {
        let ts_ns = BASE_TS_NS
            + hour_offset * HOUR_NS
            + (file_idx as u64) * 1_000_000_000
            + (row as u64) * 100_000;
        let r = rng.next_u64();
        let (sev_num, sev_text): (u8, &[u8]) = match r % 20 {
            0 => (21, b"FATAL"),
            1..=3 => (17, b"ERROR"),
            4..=7 => (13, b"WARN"),
            _ => (9, b"INFO"),
        };

        let mut trace_id = [0u8; 16];
        let mut span_id = [0u8; 8];
        if file_idx == NEEDLE_FILE && row == NEEDLE_ROW {
            trace_id = RARE_TRACE_ID_BYTES;
        } else {
            let hi = rng.next_u64();
            let lo = rng.next_u64();
            trace_id[..8].copy_from_slice(&hi.to_le_bytes());
            trace_id[8..].copy_from_slice(&lo.to_le_bytes());
            if trace_id[0] == 0xDE {
                trace_id[0] = 0xAA;
            }
        }
        span_id.copy_from_slice(&rng.next_u64().to_le_bytes());

        let body = if file_idx == NEEDLE_FILE && row == NEEDLE_ROW {
            format!("req={r:016x} upstream timeout {RARE_WORD} shard=42 retries=3")
        } else if file_idx == NEEDLE_FILE && (row == 100 || row == 200) {
            format!("req={r:016x} fraud_alert code=402 declined card_bin=411111")
        } else {
            format!(
                "req={r:016x} handled http request path=/v1/orders/{} status=200 latency_ms={} region=us-east-1",
                r % 10_000,
                (r >> 16) % 250
            )
        };

        let mut rec = Vec::with_capacity(320);
        encode_varint((1u64 << 3) | 1, &mut rec);
        rec.extend_from_slice(&ts_ns.to_le_bytes());
        encode_varint(2u64 << 3, &mut rec);
        encode_varint(u64::from(sev_num), &mut rec);
        append_len_field(3, sev_text, &mut rec);

        let mut body_any = Vec::with_capacity(body.len() + 8);
        append_len_field(1, body.as_bytes(), &mut body_any);
        append_len_field(5, &body_any, &mut rec);

        push_otlp_kv_str(6, b"http.method", b"POST", &mut rec);
        push_otlp_kv_str(6, b"http.route", b"/v1/orders/:id", &mut rec);
        push_otlp_kv_str(6, b"k8s.pod.name", b"orders-api-7f8d9c6b4-x9k2p", &mut rec);
        let a1 = rng.next_u64();
        let a2 = rng.next_u64();
        let a3 = rng.next_u64();
        let a4 = rng.next_u64();
        let audit = format!(
            "session={a1:016x}-{a2:016x} client_ip=10.{}.{}.{} user_agent=hallow-client/{}.{} digest={a3:016x}{a4:016x}",
            (a1 >> 8) & 0xFF,
            (a1 >> 16) & 0xFF,
            (a1 >> 24) & 0xFF,
            (a2 & 0x0F),
            (a2 >> 4) & 0x3F,
        );
        push_otlp_kv_str(6, b"payload.audit", audit.as_bytes(), &mut rec);

        append_len_field(9, &trace_id, &mut rec);
        append_len_field(10, &span_id, &mut rec);
        append_len_field(2, &rec, &mut sl);
    }

    let mut rl = Vec::with_capacity(res.len() + sl.len() + 16);
    append_len_field(1, &res, &mut rl);
    append_len_field(2, &sl, &mut rl);
    let mut req = Vec::with_capacity(rl.len() + 16);
    append_len_field(1, &rl, &mut req);
    Bytes::from(req)
}

fn build_trace_batch(file_idx: usize, rng: &mut Rng) -> Bytes {
    let hour_offset = (file_idx % 4) as u64;
    let svc = SERVICES[file_idx % SERVICES.len()];
    let mut res = Vec::with_capacity(64);
    push_otlp_kv_str(1, b"service.name", svc.as_bytes(), &mut res);

    let mut framer = TraceBatchFramer::new(SPANS_PER_FILE);
    for row in 0..SPANS_PER_FILE {
        let start_ns = BASE_TS_NS
            + hour_offset * HOUR_NS
            + (file_idx as u64) * 2_000_000_000
            + (row as u64) * 200_000;
        let dur_ns = ((rng.next_u64() % 200) + 1) * 1_000_000;
        let mut trace_id = [0u8; 16];
        trace_id[..8].copy_from_slice(&rng.next_u64().to_le_bytes());
        trace_id[8..].copy_from_slice(&rng.next_u64().to_le_bytes());
        if trace_id[0] == 0xDE {
            trace_id[0] = 0xBB;
        }
        let span_id = rng.next_u64().to_le_bytes();
        let status_code = if row % 17 == 0 { 2u8 } else { 1u8 };

        let mut span = Vec::with_capacity(192);
        append_len_field(1, &trace_id, &mut span);
        append_len_field(2, &span_id, &mut span);
        append_len_field(5, b"POST /v1/orders", &mut span);
        encode_varint((7u64 << 3) | 1, &mut span);
        span.extend_from_slice(&start_ns.to_le_bytes());
        encode_varint((8u64 << 3) | 1, &mut span);
        span.extend_from_slice(&(start_ns + dur_ns).to_le_bytes());
        push_otlp_kv_str(9, b"http.method", b"POST", &mut span);
        push_otlp_kv_str(9, b"db.system", b"postgresql", &mut span);
        let mut st = Vec::new();
        encode_varint(3u64 << 3, &mut st);
        encode_varint(u64::from(status_code), &mut st);
        append_len_field(15, &st, &mut span);

        framer.push(&KeptSpan {
            trace_id,
            raw_resource: &res,
            raw_scope: b"",
            raw_span: &span,
            is_error: status_code == 2,
            is_slow: dur_ns > 100_000_000,
        });
    }
    framer.take_batch().map_or_else(Bytes::new, |(b, _)| b)
}

fn build_metric_batch(file_idx: usize, rng: &mut Rng) -> Bytes {
    let hour_offset = (file_idx % 4) as u64;
    let svc = SERVICES[file_idx % SERVICES.len()];
    let mut res = Vec::with_capacity(64);
    push_otlp_kv_str(1, b"service.name", svc.as_bytes(), &mut res);

    let mut gauge = Vec::with_capacity(METRICS_PER_FILE * 96);
    for row in 0..METRICS_PER_FILE {
        let ts_ns = BASE_TS_NS
            + hour_offset * HOUR_NS
            + (file_idx as u64) * 3_000_000_000
            + (row as u64) * 300_000;
        let val = f64::from(u32::try_from(rng.next_u64() % 1000).unwrap_or(0)) / 10.0;
        let mut dp = Vec::with_capacity(80);
        encode_varint((3u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&ts_ns.to_le_bytes());
        encode_varint((4u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&val.to_bits().to_le_bytes());
        push_otlp_kv_str(7, b"env", b"prod", &mut dp);
        append_len_field(1, &dp, &mut gauge);
    }

    let mut metric = Vec::with_capacity(gauge.len() + 32);
    append_len_field(1, b"http_request_duration_ms", &mut metric);
    append_len_field(5, &gauge, &mut metric);

    let mut sm = Vec::with_capacity(metric.len() + 16);
    append_len_field(2, &metric, &mut sm);

    let mut rm = Vec::with_capacity(res.len() + sm.len() + 16);
    append_len_field(1, &res, &mut rm);
    append_len_field(2, &sm, &mut rm);

    let mut req = Vec::with_capacity(rm.len() + 16);
    append_len_field(1, &rm, &mut req);
    Bytes::from(req)
}

fn dir_stats(dir: &Path, signal_filter: Option<&str>) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("parquet") {
                if let Some(sig) = signal_filter {
                    let s = path.to_string_lossy();
                    if !s.contains(&format!("/{sig}/")) {
                        continue;
                    }
                }
                files += 1;
                bytes += entry.metadata().map_or(0, |m| m.len());
            }
        }
    }
    (files, bytes)
}

async fn generate_archive(dir: &Path) -> Result<u64, String> {
    if dir.exists() {
        fs::remove_dir_all(dir).map_err(|e| format!("failed clearing archive dir: {e}"))?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("failed creating archive dir: {e}"))?;

    let started = Instant::now();
    let cfg = ColdTapConfig {
        enabled: true,
        destination: format!("file://{}", dir.display()),
        node_id: "bench".to_owned(),
        zstd_level: 3,
        max_rows: LOGS_PER_FILE,
        max_bytes: ByteSize::bytes(64 * 1024 * 1024),
        flush_interval: HumanDuration::from_duration(Duration::from_mins(1)),
        queue_capacity: 256,
        max_queue_bytes: ByteSize::bytes(128 * 1024 * 1024),
        ..Default::default()
    };
    let (handle, worker) =
        spawn_cold_tap(cfg).map_err(|e| format!("spawn_cold_tap failed: {e}"))?;

    let mut rng = Rng::new(0x5EED_CAFE_BABE_0001);
    for i in 0..LOG_FILES {
        let wire = build_log_batch(i, &mut rng);
        loop {
            if let Some(res) = handle.try_reserve_logs(wire.len()) {
                res.commit(wire);
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    drop(handle);
    worker
        .await
        .map_err(|e| format!("cold_tap log worker failed: {e}"))?;

    let trace_cfg = ColdTapConfig {
        enabled: true,
        destination: format!("file://{}", dir.display()),
        node_id: "bench-tr".to_owned(),
        zstd_level: 3,
        max_rows: SPANS_PER_FILE,
        max_bytes: ByteSize::bytes(64 * 1024 * 1024),
        flush_interval: HumanDuration::from_duration(Duration::from_mins(1)),
        queue_capacity: 256,
        max_queue_bytes: ByteSize::bytes(128 * 1024 * 1024),
        ..Default::default()
    };
    let (th, tw) =
        spawn_cold_tap(trace_cfg).map_err(|e| format!("spawn_cold_tap traces failed: {e}"))?;
    for i in 0..TRACE_FILES {
        let wire = build_trace_batch(i, &mut rng);
        loop {
            if let Some(res) = th.try_reserve_traces(wire.len()) {
                res.commit(wire);
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    for i in 0..METRIC_FILES {
        let wire = build_metric_batch(i, &mut rng);
        loop {
            if let Some(res) = th.try_reserve_metrics(wire.len()) {
                res.commit(wire);
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    drop(th);
    tw.await
        .map_err(|e| format!("cold_tap trace/metric worker failed: {e}"))?;

    Ok(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
}

#[allow(clippy::too_many_lines)]
async fn run() -> Result<(), String> {
    let mut archive_dir = PathBuf::from("/tmp/hallow-search-bench-archive");
    let mut regenerate = false;
    let mut cache_dir = String::new();
    let mut cache_max_bytes = ByteSize::bytes(1024 * 1024 * 1024);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--archive" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--archive requires a path".to_owned())?;
                archive_dir = PathBuf::from(p);
            }
            "--regenerate" => regenerate = true,
            "--cache-dir" => {
                cache_dir = args
                    .next()
                    .ok_or_else(|| "--cache-dir requires a path".to_owned())?;
            }
            "--cache-max-bytes" => {
                let raw = args
                    .next()
                    .ok_or_else(|| "--cache-max-bytes requires a size".to_owned())?;
                cache_max_bytes = ByteSize::parse(&raw)?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let (existing_files, _) = dir_stats(&archive_dir, None);
    let write_ms = if regenerate || existing_files == 0 {
        Some(generate_archive(&archive_dir).await?)
    } else {
        None
    };

    let (archive_files, archive_bytes) = dir_stats(&archive_dir, None);
    let source = format!("file://{}", archive_dir.display());

    let queries: [(&str, SearchRequest); 4] = [
        (
            "rare_trace_id",
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                trace_id_hex: RARE_TRACE_ID_HEX.to_owned(),
                ..Default::default()
            },
        ),
        (
            "rare_word",
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                body_regex: RARE_WORD.to_owned(),
                ..Default::default()
            },
        ),
        (
            "regex",
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                body_regex: REGEX_PATTERN.to_owned(),
                ..Default::default()
            },
        ),
        (
            "group_by_all",
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                group_by: "service".to_owned(),
                ..Default::default()
            },
        ),
    ];

    let mut out = String::from("{");
    let _ = write!(
        out,
        "\"archive_files\":{archive_files},\"archive_bytes\":{archive_bytes},"
    );
    match write_ms {
        Some(ms) => {
            let _ = write!(out, "\"write_ms\":{ms},");
        }
        None => out.push_str("\"write_ms\":null,"),
    }
    out.push_str("\"queries\":[");

    let search_cfg = SearchConfig {
        cache_dir: cache_dir.clone(),
        cache_max_bytes,
        ..Default::default()
    };
    let shared_cache = if cache_dir.is_empty() {
        None
    } else {
        Some(std::sync::Arc::new(DiskRangeCache::open(
            &cache_dir,
            cache_max_bytes.as_u64(),
        )?))
    };

    for (idx, (name, req)) in queries.iter().enumerate() {
        let t0 = Instant::now();
        let rep =
            execute_search_with_config_and_cache(req, &search_cfg, shared_cache.clone(), None)
                .await?;
        let wall_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"name\":\"{name}\",\"files_scanned\":{},\"files_pruned\":{},\"bytes_read\":{},\"rows_scanned\":{},\"rows_matched\":{},\"wall_ms\":{wall_ms}}}",
            rep.files_scanned, rep.files_pruned, rep.bytes_read, rep.rows_scanned, rep.rows_matched
        );
    }
    out.push_str("]}");
    println!("{out}");
    Ok(())
}

fn main() -> ExitCode {
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        eprintln!("failed to create tokio runtime");
        return ExitCode::FAILURE;
    };
    match rt.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("search_bench error: {e}");
            ExitCode::FAILURE
        }
    }
}
