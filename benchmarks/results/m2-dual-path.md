# Hallow Dual-Path Benchmark Report: Hot Tail-Sampling + Zstd Parquet Cold Tap (on_backpressure=block)

Reproducible locally with `./scripts/bench_m2_dual_path.sh` and `./scripts/check.sh`.

## 1. Release Binary Footprint & Architecture

| Item | M1 (Hot-Only) | M2 (Hot + Adaptive EMA + Arrow/Zstd Parquet + AWS S3 `object_store`) |
| :--- | ---: | ---: |
| Stripped release binary (`target/release/hallow`) | 2.30 MiB | **9.37 MiB** (`9,825,376` bytes) |
| `unsafe` code in production | 0 (`#![forbid(unsafe_code)]`) | 0 (`#![forbid(unsafe_code)]`) |
| Hot-path allocations (`wire` + `adaptive` + `arena`) | **0** | **0** |
| Cold-path handoff | N/A | Zero-copy `Bytes::clone` + byte-budgeted semaphore + 2-way pipelined Zstd Parquet flushes |

## 2. Live `--release` Dual-Path Benchmark Results (Apple M1 Max, 64 MiB Arena + 16 MiB Ingest + Cold Zstd Parquet)

| Metric | Steady-State Dual-Path (`steady-http`) | 2.5x Outage Storm Dual-Path (`storm-grpc`) |
| :--- | ---: | ---: |
| Traces / Spans ingested | 30,000 / **120,000** | 125,000 / **500,000** |
| **True End-to-End Throughput** | **4,800,000 spans/s** (25 ms) | **2,380,952 spans/s** (210 ms) |
| Batch Latency p50 / p95 / p99 | 0.41 / 1.36 / 3.19 ms | 0.65 / 2.52 / 9.01 ms |
| Failed Requests / `SIGTERM` Exit | **0** / **0** | **0** / **0** |
| **Hot Path: Span Reduction** | **92.00%** (4.00 spans/trace) | **98.79%** |
| **Hot Path: Error Recall** | **100.00%** (631 / 631) | **100.00%** (2,600 / 2,600) |
| **Hot Path: Slow-Tail Recall** | **100.00%** (315 / 315) | **100.00%** (1,246 / 1,246) |
| **Cold Path: Raw Spans Archived to Parquet** | **120,000 / 120,000 (100.00%, 0 drops)** | **500,000 / 500,000 (100.00%, 0 drops)** |
| **Cold Path: Raw Bytes → Parquet Bytes** | 39.96 MB → **3.89 MB** (2 files) | 166.50 MB → **20.40 MB** (8 files) |
| **Cold Path: Zstd Compression Ratio** | **10.27x** | **8.16x** |
| **Peak RSS (Hot Arena + Ingest + Pipelined Arrow/Zstd)** | **142 MiB** | **306 MiB** |

> **Optimization Note (Measured A/B):** Serializing `flush_one().await` inside the cold receiver loop originally peaked at **375 MiB RSS** and **1.90M spans/s** on the 500k storm (and dropped 213 batches under tighter `32 MiB` buffering). Adding Arrow dictionary encoding (`Dictionary(Int32, Utf8)` / `Dictionary(Int32, Binary)`) + bounded 2-way pipelined concurrent flushes (`Semaphore::new(2)`) raised dual-path throughput to **4.80M spans/s (steady)** and **2.38M spans/s (storm)** with **0 dropped cold batches** and **-69 MiB lower peak RSS (306 MiB)**.

## 3. Quality Gate & Coverage (`./scripts/check.sh`)

- `cargo fmt` + `cargo clippy --all-targets -- -D warnings`: **PASS (0 warnings)**
- `cargo test --all-targets`: **68 passed, 0 failed** (plus 1 `#[ignore]` live AWS S3 E2E test in `tests/aws_s3_e2e.rs`)
- `cargo llvm-cov --all-targets --fail-under-lines 95`: **96.26% TOTAL line coverage** (`src/cold.rs` = **96.05%**, `src/config.rs` = **99.13%**, `src/red.rs` = **98.02%**, `src/wire.rs` = **97.50%**, `src/exporter.rs` = **97.03%**, `src/server.rs` = **96.12%**, `src/arena.rs` = **95.66%**, `src/framer.rs` = **100.00%**).
