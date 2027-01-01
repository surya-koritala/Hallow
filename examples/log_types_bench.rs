//! Single-core benchmark for automatic log type compilation, memory footprint, and parsing
//! throughput over all shipped fixture samples.
//!
//! Run in release mode:
//!   `cargo run --release -j 4 --example log_types_bench`

#![forbid(unsafe_code)]

use hallow::log_types::{LogShapeCache, LogTypeRegistry, LogTypesConfig};
use serde::{Deserialize, Serialize};
use std::hint::black_box;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

const REFERENCE_RECEIVED_MS: i64 = 1_767_225_600_000; // 2026-01-01T00:00:00Z
const MIN_BENCH_DURATION: Duration = Duration::from_secs(1);

#[derive(Debug, Deserialize)]
struct FixtureFile {
    id: String,
    tests: Vec<FixtureCase>,
}

#[derive(Debug, Deserialize)]
struct FixtureCase {
    sample: String,
}

#[derive(Debug)]
struct BenchSample {
    type_id: String,
    line: String,
}

#[derive(Debug, Serialize)]
struct BenchReport {
    types_compiled: usize,
    fixture_samples: usize,
    compile_ms: f64,
    rss_before_bytes: u64,
    rss_after_bytes: u64,
    memory_added_bytes: u64,
    memory_added_mib: f64,
    hinted_logs_per_sec: f64,
    cached_shape_samples: usize,
    cached_shape_logs_per_sec: f64,
    warm_cache_all_samples_logs_per_sec: f64,
    first_seen_logs_per_sec: f64,
}

fn load_fixture_samples(dir: &Path) -> Result<Vec<BenchSample>, String> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read '{}': {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.ends_with("_tests.json"))
        })
        .collect();
    paths.sort();

    let mut samples = Vec::new();
    for path in paths {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        let file: FixtureFile = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse '{}': {e}", path.display()))?;
        for tc in file.tests {
            samples.push(BenchSample {
                type_id: file.id.clone(),
                line: tc.sample,
            });
        }
    }
    Ok(samples)
}

fn current_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm")
            && let Some(res_pages) = statm.split_whitespace().nth(1)
            && let Ok(pages) = res_pages.parse::<u64>()
        {
            return pages.saturating_mul(4096);
        }
    }
    let pid = std::process::id().to_string();
    if let Ok(out) = Command::new("ps").args(["-o", "rss=", "-p", &pid]).output()
        && out.status.success()
        && let Ok(text) = std::str::from_utf8(&out.stdout)
        && let Ok(kib) = text.trim().parse::<u64>()
    {
        return kib.saturating_mul(1024);
    }
    0
}

#[allow(clippy::cast_precision_loss)]
fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[allow(clippy::cast_precision_loss)]
fn measure_throughput<F>(count_per_iter: usize, mut run_pass: F) -> f64
where
    F: FnMut(),
{
    let mut total_logs = 0u64;
    let start = Instant::now();
    loop {
        run_pass();
        total_logs = total_logs.saturating_add(count_per_iter as u64);
        if start.elapsed() >= MIN_BENCH_DURATION {
            break;
        }
    }
    let secs = start.elapsed().as_secs_f64().max(1e-9);
    round2((total_logs as f64) / secs)
}

/// Prints the time one log of each type takes, the slowest first.
#[allow(clippy::cast_precision_loss)]
fn per_type(reg: &LogTypeRegistry, samples: &[BenchSample], time: Duration) {
    let mut cache = LogShapeCache::default();
    let mut rows: Vec<(f64, usize, &str)> = Vec::new();
    for same in samples.chunk_by(|a, b| a.type_id == b.type_id) {
        let start = Instant::now();
        let mut logs = 0u32;
        while start.elapsed() < time {
            for s in same {
                black_box(reg.detect_and_parse(
                    Some(s.type_id.as_str()),
                    b"",
                    &s.line,
                    REFERENCE_RECEIVED_MS,
                    &mut cache,
                ));
                logs += 1;
            }
        }
        let bytes = same.iter().map(|s| s.line.len()).sum::<usize>() / same.len();
        let micros = start.elapsed().as_secs_f64() * 1e6 / f64::from(logs);
        rows.push((micros, bytes, same[0].type_id.as_str()));
    }
    rows.sort_by(|a, b| b.0.total_cmp(&a.0));
    for (micros, bytes, name) in rows {
        println!("{micros:9.1} us {bytes:6} bytes  {name}");
    }
}

#[allow(clippy::cast_precision_loss)]
fn run() -> Result<(), String> {
    // Load fixtures before measuring compile RSS so fixture buffers are excluded from the delta.
    let samples = load_fixture_samples(Path::new("tests/fixtures/log_types"))?;
    if samples.is_empty() {
        return Err("no fixture samples found under tests/fixtures/log_types".to_owned());
    }

    let rss_before_bytes = current_rss_bytes();
    let cfg = LogTypesConfig {
        enabled: true,
        only_sure: false,
        ..LogTypesConfig::default()
    };
    let t0 = Instant::now();
    let reg = LogTypeRegistry::compile(&cfg)?;
    let compile_ms = round2(t0.elapsed().as_secs_f64() * 1_000.0);
    let rss_after_bytes = current_rss_bytes();
    let memory_added_bytes = rss_after_bytes.saturating_sub(rss_before_bytes);
    let memory_added_mib = round2((memory_added_bytes as f64) / (1024.0 * 1024.0));

    // 1. Hinted throughput (explicit source hint, one core).
    let mut hint_cache = LogShapeCache::default();
    let hinted_logs_per_sec = measure_throughput(samples.len(), || {
        for s in &samples {
            let res = reg.detect_and_parse(
                Some(s.type_id.as_str()),
                b"",
                &s.line,
                REFERENCE_RECEIVED_MS,
                &mut hint_cache,
            );
            black_box(res.is_some());
        }
    });

    if std::env::var_os("PER_TYPE").is_some() {
        per_type(&reg, &samples, Duration::from_millis(20));
    }
    if let Ok(only) = std::env::var("ONLY") {
        let one: Vec<BenchSample> = samples
            .into_iter()
            .filter(|s| only.split(',').any(|name| name == s.type_id))
            .collect();
        per_type(&reg, &one, Duration::from_secs(4));
        return Ok(());
    }

    // 2. Warm shape cache once and identify all samples that populate & hit the shape cache.
    let mut warm_cache = LogShapeCache::with_capacity(samples.len().max(4096));
    let mut cached_indices = Vec::new();
    for (idx, s) in samples.iter().enumerate() {
        let res = reg.detect_and_parse(None, b"", &s.line, REFERENCE_RECEIVED_MS, &mut warm_cache);
        if res.is_some() {
            cached_indices.push(idx);
        }
    }

    let cached_shape_logs_per_sec = if cached_indices.is_empty() {
        0.0
    } else {
        measure_throughput(cached_indices.len(), || {
            for &idx in &cached_indices {
                let s = &samples[idx];
                let res = reg.detect_and_parse(
                    None,
                    b"",
                    &s.line,
                    REFERENCE_RECEIVED_MS,
                    &mut warm_cache,
                );
                black_box(res.is_some());
            }
        })
    };

    let warm_cache_all_samples_logs_per_sec = measure_throughput(samples.len(), || {
        for s in &samples {
            let res =
                reg.detect_and_parse(None, b"", &s.line, REFERENCE_RECEIVED_MS, &mut warm_cache);
            black_box(res.is_some());
        }
    });

    // 3. First-seen throughput (no hint, empty cache for every line).
    let mut cold_cache = LogShapeCache::default();
    let first_seen_logs_per_sec = measure_throughput(samples.len(), || {
        for s in &samples {
            cold_cache.clear();
            let res =
                reg.detect_and_parse(None, b"", &s.line, REFERENCE_RECEIVED_MS, &mut cold_cache);
            black_box(res.is_some());
        }
    });

    let report = BenchReport {
        types_compiled: reg.len(),
        fixture_samples: samples.len(),
        compile_ms,
        rss_before_bytes,
        rss_after_bytes,
        memory_added_bytes,
        memory_added_mib,
        hinted_logs_per_sec,
        cached_shape_samples: cached_indices.len(),
        cached_shape_logs_per_sec,
        warm_cache_all_samples_logs_per_sec,
        first_seen_logs_per_sec,
    };

    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize benchmark report: {e}"))?;
    println!("{json}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
