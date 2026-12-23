# Hallow Local Release Storm Benchmark Report

Reproducible locally with `./scripts/bench_m1_local.sh` and `./scripts/check.sh`.

## 1. Environment & Binary Footprint

| Item | Value |
| :--- | :--- |
| Host | Apple M1 Max (10 cores, 32 GiB RAM, macOS) |
| Toolchain | `rustc 1.97.1 (8bab26f4f 2026-07-14)` |
| Release profile | `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"` |
| `target/release/hallow` | **2,413,856 bytes (2.30 MiB)** |
| `target/release/hallow-benchgen` | **1,796,000 bytes (1.71 MiB)** |
| `unsafe` code in production | **0** (`#![forbid(unsafe_code)]`) |
| Production direct dependencies | 11 (`bytes`, `clap`, `flate2`, `http`, `http-body-util`, `hyper`, `hyper-util`, `serde`, `tokio`, `toml`, `zstd`) |

## 2. Radical Honesty Catch: Byte-Bounded Ingress Backpressure

The initial live `--release` storm run honestly exposed a **194 MiB peak RSS** spike on a **64 MiB** fixed arena: `ingest_queue_capacity = 4096` bounded the queue by *batch count* rather than *bytes*, allowing 977 raw OTLP batches (~130 MiB) to queue in RAM in 46 ms ahead of the engine worker.

**Fix implemented (`src/config.rs`, `src/server.rs`):**
- Added `ingress.max_ingest_queue_bytes` (validated `>= max_request_bytes` and `<= 512MiB`, set to `16MiB` in the 64 MiB arena benchmark).
- Wrapped ingress handoff in an RAII `OwnedSemaphorePermit` byte budget (`IngestSender`). When saturated, Hallow immediately rejects excess batches with HTTP `429 Too Many Requests` / gRPC `RESOURCE_EXHAUSTED (8)` instead of growing heap.
- **Measured impact:** Peak RSS during the 500,000-span (~130 MiB wire) storm dropped from **194 MiB → 100 MiB (HTTP)** and **172 MiB → 91 MiB (gRPC)**, and measured throughput now reflects true end-to-end backpressure-paced processing rather than burst-into-RAM buffering.

## 3. Live `--release` Benchmark Results (64 MiB Arena + 16 MiB Ingest Byte Budget)

All runs use `seed = 42`, `spans_per_trace = 4`, `spans_per_batch = 512`, `concurrency = 8`, `error_rate = 0.02`, `slow_rate = 0.01`, `probabilistic_rate = 0.05`, `padding_bytes = 128`, `decision_wait = 1s`, `red_metrics.enabled = true`.

| Metric | Steady-State HTTP (`steady-http`) | 2.5x Outage Storm HTTP (`storm-http`) | 2.5x Outage Storm gRPC (`storm-grpc`) |
| :--- | ---: | ---: | ---: |
| Traces sent | 30,000 | 125,000 | 125,000 |
| Spans sent | 120,000 | 500,000 | 500,000 |
| Raw OTLP wire volume | ~31 MiB | ~130 MiB (>2.0x arena) | ~130 MiB (>2.0x arena) |
| Batches / Failed requests | 235 / **0** | 977 / **0** | 977 / **0** |
| Backpressure retries (`429`/gRPC `8`) | 47 | 470 | 447 |
| End-to-end elapsed time | 32 ms | 245 ms | 231 ms |
| **True processed throughput** | **3,750,000 spans/s** | **2,040,816 spans/s** | **2,164,502 spans/s** |
| Batch latency p50 / p95 | 0.42 ms / 0.62 ms | 0.42 ms / 0.63 ms | 0.48 ms / 0.84 ms |
| Batch latency p99 / p99.9 | 1.50 ms / 1.57 ms | 1.19 ms / 3.63 ms | 1.20 ms / 2.45 ms |
| **Baseline / Peak / Post RSS** | 11 / **76** / 76 MiB | 11 / **100** / 100 MiB | 11 / **91** / 91 MiB |
| **Error trace recall** | **631 / 631 (100.00%)** | **2,600 / 2,600 (100.00%)** | **2,600 / 2,600 (100.00%)** |
| **Slow-tail trace recall** | **315 / 315 (100.00%)** | **1,246 / 1,246 (100.00%)** | **1,246 / 1,246 (100.00%)** |
| Kept spans / unique traces | 9,604 / 2,401 (**4.00 spans/trace**) | 6,041 / 6,041 (1.00 under 2.5x flood) | 5,948 / 5,948 (1.00 under 2.5x flood) |
| **Hot span reduction** | **92.00%** | **98.79%** | **98.81%** |
| Pre-sampling RED spans / errors | **120,000 / 631 (100.00%)** | **500,000 / 2,600 (100.00%)** | **500,000 / 2,600 (100.00%)** |
| `SIGTERM` graceful exit code | **0** | **0** | **0** |

Raw JSON and Prometheus `/metrics` dumps are stored alongside this report in `benchmarks/results/m1-local-*.{json,rss.json,metrics.txt}`.

> **Scope Note:** These benchmarks measure local loopback execution on Apple M1 Max. For multi-host AWS EC2 (`c7g.2xlarge`) results against Go `otelcol-contrib` and live S3 Parquet archival, see [`v0.1-aws-shootout.md`](v0.1-aws-shootout.md) and [`v0.3-aws-multinode.md`](v0.3-aws-multinode.md).

## 4. Chaos Matrix (`tests/chaos_matrix.rs`) — 5 / 5 Passed

1. **(a) Sustained downstream 503 outage:** Retries with exponential backoff + jitter (`retries >= 3`), recovers automatically, delivers 100.0% error/slow traces and 100.0% exact RED metric sums verified via official `opentelemetry-proto` decode.
2. **(b) Slow downstream (450 ms vs 60 ms timeout):** OTLP ingress remains completely decoupled (0 failed ingress requests, fast completion) while the background exporter times out and circuit-breaks via non-blocking `dropped_queue_full`.
3. **(c) Mixed valid + corrupted protobuf garbage (HTTP & gRPC):** Every malformed frame is safely rejected (`wire_scan_errors == 20`, 0 panics) while concurrent valid traffic achieves 100.0% error/slow recall and 100.0% exact RED counts (2,000/2,000 spans).
4. **(d) Live 5x outage burst at >2.3x fixed arena size (16 MiB arena, 140,000 spans / ~38 MiB wire):** Physical healthy eviction confirmed (`traces_early_evicted_healthy > 0`), 100.0% error recall, 100.0% slow recall, >= 94% hot span reduction, 140,000/140,000 RED spans recorded.
5. **(e) Mid-flight Unix `SIGTERM` graceful drain:** Real compiled `hallow` binary with `decision_wait = "30s"` and `red_metrics.flush_interval = "30s"` receives `SIGTERM` while traces sit buffered; exits cleanly with code `0` after draining 100.0% of buffered error traces and RED metrics to the downstream sink.

## 5. Hot-Path & Memory Safety Audit Summary

- **Deleted dead code:** Removed unused `struct MockGrpcBody` from `tests/server_e2e.rs`.
- **Eliminated hot-path memcpy:** Updated `decode_content` in `src/server.rs` to consume `Bytes` directly, making uncompressed OTLP HTTP zero-copy (`Ok(raw)`).
- **Fixed connection-churn handle leak:** Added `conn_tasks.retain(|h| !h.is_finished())` to HTTP, gRPC, Admin, and `GroundTruthSink` accept loops.
- **Deduplicated engine emit closure:** Extracted `emit_kept_span` in `src/server.rs` (removing 3x duplicated 12-line emit blocks) and `send_bench_batch` in `src/bench.rs`.
- **Closed memory-safety gap:** Replaced count-only ingress channel with RAII byte-budgeted `IngestSender`.
- **Corrected late-rescue trace accounting:** Late-arriving error/slow spans upgrading a `DECISION_DROP` cache entry now increment `traces_kept_error` / `traces_kept_slow` so Prometheus counters reconcile 1:1 with ground truth.

## 6. Quality Gate & Coverage (`./scripts/check.sh`)

- `cargo fmt --all -- --check`: **PASS**
- `cargo clippy --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --all-targets`: **61 passed, 0 failed** (41 unit + 20 integration/chaos/proptest/zero-alloc)
- `tests/zero_alloc.rs`: **0 heap allocations** on `scan_export_trace_request` + `TraceArena::ingest_span` + `TraceArena::tick`
- `fuzz_trace_wire_scanner`: **10,000,000 libFuzzer + ASan runs, 0 crashes**
- `cargo llvm-cov --all-targets --fail-under-lines 95 --summary-only`: **96.31% TOTAL line coverage** (`95.49%` regions, `97.55%` functions)

| File | Regions | Functions | Lines |
| :--- | ---: | ---: | ---: |
| `arena.rs` | 95.59% | 100.00% | **95.62%** |
| `bench.rs` | 94.46% | 95.74% | **93.53%** |
| `bin/hallow-benchgen.rs` | 100.00% | 100.00% | **100.00%** |
| `config.rs` | 98.11% | 98.00% | **99.09%** |
| `exporter.rs` | 95.34% | 88.24% | **97.03%** |
| `framer.rs` | 98.72% | 100.00% | **100.00%** |
| `lib.rs` | 89.80% | 100.00% | **88.57%** |
| `main.rs` | 100.00% | 100.00% | **100.00%** |
| `red.rs` | 98.38% | 100.00% | **99.22%** |
| `server.rs` | 96.70% | 98.28% | **96.19%** |
| `wire.rs` | 92.22% | 92.86% | **97.46%** |
| **TOTAL** | **95.49%** | **97.55%** | **96.31%** |
