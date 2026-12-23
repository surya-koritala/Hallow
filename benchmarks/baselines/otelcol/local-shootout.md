# Local Native ARM64 Shootout: Hallow vs Official Go OpenTelemetry Collector

Reproducible locally with `./scripts/bench_shootout_local.sh`.

## 1. Test Methodology & Fairness Controls

| Parameter | Value |
| :--- | :--- |
| Host | Apple M1 Max (10 cores, 32 GiB RAM, macOS, native ARM64) |
| SUT 1 | **Hallow `0.1.0-dev`** (`target/release/hallow`, stripped **9.37 MiB** / `9,825,376` B incl. Arrow/Parquet/S3) |
| SUT 2 | **Official Go `otelcol-contrib v0.167.0`** (`darwin_arm64`, SHA-256 verified, **340.61 MiB** / `357,156,642` B) |
| Load Generator & Sink | Identical `target/release/hallow-benchgen` (`seed = 42`, `spans_per_trace = 4`, `spans_per_batch = 512`, `concurrency = 8`, `padding = 128B`, `drain_wait = 2500ms`) |
| Sampling Policies (Identical) | `decision_wait = 1s`, `status_code = ERROR` (100%), `http.response.status_code >= 500` (100%), `latency >= 2000ms` (100%), `probabilistic = 5%`, plus 100% pre-sampling RED metrics (`spanmetrics` connector vs Hallow `red_metrics`) |
| Retry Fairness | `hallow-benchgen` retries all OTLP retryable status codes equally for both SUTs (HTTP `429` & `503`, gRPC `RESOURCE_EXHAUSTED (8)` & `UNAVAILABLE (14)`); **0 failed requests across all 10 runs** |
| Go Tuning | Official `memory_limiter` + `tail_sampling` + `spanmetrics` + `forward` + `batch` (`send_batch_size: 1024`, `timeout: 200ms`), uncompressed loopback export, logs `warn`, internal metrics `none` |

## 2. Footprint & Startup Baseline

| Metric | Go `otelcol-contrib v0.167.0` | **Hallow `0.1.0-dev`** | Ratio |
| :--- | ---: | ---: | ---: |
| Binary size on disk | **340.61 MiB** | **9.37 MiB** *(2.30 MiB hot-only)* | **36.4x smaller** |
| Idle startup RSS (0 spans) | **161–162 MiB** | **15 MiB** (64 MiB arena) / **39 MiB** (256 MiB arena) | **10.7x less idle RAM** |

## 3. Head-to-Head Results (All 10 Runs: 0 Failed Requests)

### A. Steady-State HTTP (`30,000` traces x 4 spans = `120,000` spans)

| Metric | Go `otelcol-contrib` (2 GiB limit) | **Hallow** (64 MiB arena) | Hallow Gain |
| :--- | ---: | ---: | ---: |
| Throughput | 508,475 spans/s (236 ms) | **2,727,273 spans/s** (44 ms) | **5.36x faster** |
| Latency p50 / p99 / p99.9 | 5.62 / 24.97 / 26.29 ms | **0.44 / 3.86 / 4.59 ms** | **6.47x lower p99** |
| Peak RSS | **386 MiB** | **82 MiB** | **4.71x less RAM** |
| Error / Slow Recall | 100.00% / 100.00% | **100.00% / 100.00%** | Equal (100%) |
| Trace Completeness / Hot Reduction | 4.00 spans/trace (92.14%) | **4.00 spans/trace (92.00%)** | Equal |

### B. 500,000-Span Storm over HTTP (`125,000` concurrent traces x 4 spans, ~130 MiB wire)

| Metric | Go `otelcol-contrib` (`256 MiB` limit) | Go `otelcol-contrib` (`2 GiB` limit) | **Hallow** (`256 MiB` arena) | **Hallow** (`64 MiB` arena) |
| :--- | ---: | ---: | ---: | ---: |
| **Throughput** | 69,051 spans/s (7,241 ms) | 461,681 spans/s (1,083 ms) | **2,173,913 spans/s** (230 ms) | **2,525,253 spans/s** (198 ms) |
| **Speedup vs Equal 256 MiB Go** | 1.0x | 6.7x | **31.5x faster** | **36.6x faster** |
| **Speedup vs Generous 2 GiB Go** | — | 1.0x | **4.71x faster** | **5.47x faster** |
| **Latency p50 / p99 / p99.9** | 10.20 / **231.62** / 289.03 ms | 6.25 / **40.57** / 52.94 ms | **0.42 / 1.37 / 1.60 ms** | **0.41 / 1.09 / 1.60 ms** |
| **Peak RSS** | **373 MiB** *(exceeded 256 MiB cap)* | **971 MiB** | **223 MiB** *(under 256 MiB cap)* | **104 MiB** |
| **Error Trace Recall (2,600)** | **89.77%** *(lost 266 errors!)* | 100.00% | **100.00%** | **100.00%** |
| **Slow-Tail Recall (1,246)** | **90.37%** *(lost 120 slow!)* | 100.00% | **100.00%** | **100.00%** |
| **Kept Spans / Trace** | 2.16 *(truncated)* | 4.00 *(full)* | **4.00 *(full, 39,548 spans)*** | 1.00 *(sheds healthy prefix under 2.5x flood)* |

### C. 500,000-Span Storm over HTTP/2 gRPC (`125,000` concurrent traces x 4 spans, ~130 MiB wire)

| Metric | Go `otelcol-contrib` (`256 MiB` limit) | Go `otelcol-contrib` (`2 GiB` limit) | **Hallow** (`256 MiB` arena) | **Hallow** (`64 MiB` arena) |
| :--- | ---: | ---: | ---: | ---: |
| **Throughput** | 109,170 spans/s (4,580 ms) | 378,788 spans/s (1,320 ms) | **1,457,726 spans/s** (343 ms) | **1,432,665 spans/s** (349 ms) |
| **Speedup vs Equal 256 MiB Go** | 1.0x | 3.5x | **13.4x faster** | **13.1x faster** |
| **Speedup vs Generous 2 GiB Go** | — | 1.0x | **3.85x faster** | **3.78x faster** |
| **Latency p50 / p99 / p99.9** | 7.51 / **102.96** / 347.50 ms | 7.14 / **48.67** / 71.80 ms | **0.83 / 9.30 / 13.46 ms** | **1.02 / 5.09 / 8.30 ms** |
| **Peak RSS** | **388 MiB** *(exceeded 256 MiB cap)* | **862 MiB** | **221 MiB** *(under 256 MiB cap)* | **97 MiB** |
| **Error Trace Recall (2,600)** | 100.00% | 100.00% | **100.00%** | **100.00%** |
| **Slow-Tail Recall (1,246)** | 100.00% | 100.00% | **100.00%** | **100.00%** |
| **Kept Spans / Trace** | 1.84 *(lost >50% of spans)* | 4.00 *(full)* | **4.00 *(full, 39,548 spans)*** | 1.00 *(sheds healthy prefix under 2.5x flood)* |

## 4. Honest Scope & Notes

1. **Trade-off on the 64 MiB Hallow tier:** When 125,000 simultaneous traces (~130 MiB raw wire) flood a 64 MiB arena, Hallow deliberately sheds early healthy prefixes to hold Peak RSS at **97–104 MiB** while retaining **100.00% of error and slow traces** (1 span/trace on late-failing traces). When given a **256 MiB arena** (still **~4x less RAM** than Go's 862–971 MiB), Hallow retains **4.00/4.00 complete spans per trace** (`39,548 / 9,887` traces) while still beating Go `otelcol-contrib` (256 MiB) by **13.4x–31.5x** and Go `otelcol-contrib` (2 GiB) by **3.85x–4.71x**.
2. **Local vs Cloud:** All 10 runs ran back-to-back on local loopback (Apple M1 Max, macOS). For multi-host AWS EC2 (`c7g.2xlarge`) verification over real VPC networking with Linux cgroup v2 memory caps, see [`benchmarks/results/v0.1-aws-shootout.md`](../../results/v0.1-aws-shootout.md).
3. **Raw artifacts:** Exact per-run JSON and RSS files are committed under `benchmarks/baselines/otelcol/results/`.
