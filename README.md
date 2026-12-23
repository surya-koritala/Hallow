<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hallow-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hallow-banner-light.svg" />
    <img alt="Hallow — Zero-GC Rust OTLP Observability Firewall" src="docs/assets/hallow-banner-light.svg" width="340" />
  </picture>
</p>

<p align="center">
  <strong>Drop-in Rust OTLP proxy that cuts observability ingestion bills by 90–97% while preserving 100% of errors, slow traces, exact RED metrics, and lossless S3 Parquet archives.</strong>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.5.0-6366f1.svg" alt="Release v0.5.0" /></a>
</p>

<p align="center">
  <a href="#why-hallow">Why Hallow</a> •
  <a href="#capabilities">Capabilities</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#benchmarks">Benchmarks</a> •
  <a href="#quickstart">Quickstart</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#verification--safety">Safety</a>
</p>

---

## Why Hallow

Modern OpenTelemetry pipelines fail at the exact moment you need them most—during traffic surges and production incidents:

- **Tail-sampling collectors OOM or silently drop errors.** General-purpose Go collectors deserialize every OTLP span into heap structs and buffer traces in unbounded GC maps. Under tight container memory limits (`256 MiB–512 MiB`), Go `otelcol-contrib` silently drops **20%–60% of error traces** right in the middle of an outage.
- **One bad deploy triggers a metric cardinality explosion.** Accidentally attaching `user_id` or `request_id` to a metric can leak 1,000,000+ active series into Datadog or Grafana Cloud before an alert even fires.
- **Outage log storms bury root causes.** A database timeout can emit millions of identical error lines in minutes, blowing through log ingestion quotas.
- **Two-tier collector topologies add operational drag.** Traditional tail-sampling requires a separate load-balancer tier plus a stateful sampler tier.

**Hallow** solves all four inside a single **~12 MiB** static Rust binary (`25.5 MB` Distroless container, `#![forbid(unsafe_code)]`) that sits drop-in on `:4317` (HTTP/2 gRPC) and `:4318` (HTTP/protobuf) in front of Datadog, Grafana Tempo/Mimir/Loki, Jaeger, Honeycomb, New Relic, or any OTLP backend.

---

## Capabilities

| Layer | What Hallow Does |
| :--- | :--- |
| **Traces — OOM-Proof Tail Sampling & 100% RED Metrics** | Scans raw OTLP protobuf wire bytes with **0 heap allocations** and buffers traces in a fixed, pre-allocated slab arena (`64B` cache-aligned `TraceSlot` + isolated `PrioritySlab`). Cuts hot trace volume **90–95%** (static or per-route EMA adaptive budgets) while guaranteeing **100.0% error, HTTP 5xx, and slow-tail recall** plus exact 100% pre-sampling RED metrics. |
| **Metrics — Lock-Free Cardinality Firewall** | Zero-alloc metrics wire scanner + fixed-memory lock-free `AtomicHll` (`p=10`) + 32-slot heavy-hitter set automatically catches exploding labels, rewrites excess values to `__overflow__` (or `drop_tag` / `audit_only`), and emits `< 1s` Prometheus breach alerts (**99.89%** series cut on a 1M-tag explosion). Clean batches pass through with **zero copies (`Cow::Borrowed`)**. |
| **Logs — SIMD Drain Storm Folder** | Stack-allocated `memchr` SIMD tokenizer (`3.41M` lines/sec single-core, `0` allocs) + bounded depth-4 Drain prefix tree with O(1) LRU collapses repetitive outage storms (**99.99%** hot cut), forwards the 1st occurrence immediately (`< 1ms` alert latency), and emits `hallow.dedup.count` + `hallow.template_id` summaries at window close. |
| **Built-In Maglev Peer Ring** | Single-tier horizontal tail-sampling via an L1-resident Maglev consistent-hash ring on 128-bit `trace_id`, single-hop `x-hallow-forwarded: 1` loop prevention, active `/readyz` peer exclusion, graceful local fallback, and Kubernetes headless DNS discovery. |
| **100% Lossless Cold Parquet Tap** | Zero-copy decoupled tap with fixed-capacity Arrow batchers and a dedicated Parquet encoder thread archives **100% of raw spans and logs** to Hive-partitioned **Zstd Parquet** (`8–16x` compression) on local disk (`file://`) or S3 / R2 / MinIO (`s3://`)—immediately queryable via DuckDB, AWS Athena, Trino, or ClickHouse. |
| **Production Hardening (`v0.5.0`)** | Per-signal hot routing (`[hot_export.traces\|metrics\|logs]`) with isolated queues · Pure-Rust TLS & strict mTLS (`rustls` + `ring`, zero OpenSSL) with **zero-downtime PEM & client-CA rotation** · Live `SIGHUP` & `POST /-/reload` with optional constant-time Bearer auth · Graceful HTTP/2 `GOAWAY` connection draining · Zero-dependency structured JSON operational logs on `stderr` · Bounded **CRC-32 segmented disk WAL** (`[hot_export.wal]`) so kept error traces survive vendor outages and pod restarts. |

---

## Architecture

```mermaid
flowchart LR
  Apps["Apps / OTel SDKs"] -->|"OTLP gRPC :4317 / HTTP :4318\n(TLS / mTLS + gzip/zstd)"| Ingest["Byte-Bounded Ingest\n& Maglev Peer Ring"]
  Ingest -->|"Traces (0-alloc scan)"| RED["100% Pre-Sampling\nRED Metrics"]
  Ingest -->|"Traces (0-alloc scan)"| Arena["Fixed Slab Arena\nHealthySlab + PrioritySlab\n+ EMA Adaptive"]
  Ingest -->|"Metrics (0-alloc scan)"| Card["Lock-Free AtomicHLL\nCardinality Firewall"]
  Ingest -->|"Logs (SIMD memchr)"| Drain["Bounded Depth-4\nDrain Storm Folder"]
  Ingest -.->|"Zero-Copy Tap (100% raw)"| Cold["Fixed-Capacity Arrow ->\nDedicated Zstd Parquet Thread"]
  RED --> HotM["Metrics Exporter\n(Mimir / Datadog / OTLP)"]
  Card --> HotM
  Arena -->|"100% Errors + Slow + Budget"| HotT["Traces Exporter + Disk WAL\n(Tempo / Jaeger / OTLP)"]
  Drain -->|"1st Alert + Summaries"| HotL["Logs Exporter\n(Loki / Datadog / OTLP)"]
  Cold -->|"8–16x Zstd Parquet"| Lake["S3 / R2 / MinIO / Local Disk\n(DuckDB / Athena)"]
```

Deep-dive design documents:
- [`docs/rfcs/0001-arena-and-wire-scanner.md`](docs/rfcs/0001-arena-and-wire-scanner.md) — Fixed-memory slab arena, 64B `TraceSlot` layout, and zero-copy protobuf wire scanner.
- [`docs/adr/0002-iceberg-rest-catalog.md`](docs/adr/0002-iceberg-rest-catalog.md) — Why Iceberg catalog registration belongs out-of-band rather than embedded in the OTLP edge proxy.

---

## Benchmarks

All performance numbers are measured end-to-end with reproducible scripts and raw JSON/cgroup/DuckDB artifacts committed under [`benchmarks/`](benchmarks/).

### 1. AWS EC2 3-Node Cluster Scale Proof (`v0.3.0`)

Measured on **4× AWS `c7g.2xlarge`** (3× Hallow Maglev peers + 1× Loadgen/Sink/DuckDB over 12.5 Gbps VPC → real AWS S3) driving **3,250,000 simultaneous tri-signal events** (`1.2M` trace spans + `1.05M` metric datapoints with 1M-tag bomb + `1.0M` storm logs). Full report: [`benchmarks/results/v0.3-aws-multinode.md`](benchmarks/results/v0.3-aws-multinode.md) · Script: [`benchmarks/aws/run_v03_multinode_scale.sh`](benchmarks/aws/run_v03_multinode_scale.sh).

| Signal / Dimension | Measured 3-Node AWS Result |
| :--- | :--- |
| **Combined 3-Node Throughput** | **9,502,924 events/sec** (`3.25M` events in `342 ms`, `0` failed requests, `0` retries) |
| **Traces (`1.2M` spans sprayed across 3 peers)** | **100.00% error recall** (`6,030/6,030`) · **100.00% slow recall** · **92.16% hot cut** · Maglev `33.4% / 33.3% / 33.2%` |
| **Metrics (`1.0M` unique `user_id` bomb + `50k` healthy)** | **99.193% series cut** (`1,000,000` → `8,069`) · **100.00% healthy recall** |
| **Logs (`1.0M` repetitive outage storm logs)** | **99.997% hot cut** (`1,000,000` → `30` hot records) · `< 1ms` 1st-occurrence alert |
| **Combined Hot SaaS Volume Cut** | **96.81%** |
| **Real AWS S3 Parquet (DuckDB `v1.2.1` SQL Verified)** | **1,200,000 / 1,200,000** spans + **1,000,000 / 1,000,000** logs (`12.33x` Zstd, `61.75 MB`, `0` OOMs) |

### 2. AWS EC2 Head-to-Head vs Official Go OpenTelemetry Collector

Measured on **2× AWS `c7g.2xlarge`** (Graviton3 ARM64, Amazon Linux 2023 Linux `6.18` cgroup v2, separate loadgen & SUT over 12.5 Gbps VPC) against SHA-256 verified **`otelcol-contrib v0.167.0`** tuned with production `GOMEMLIMIT`, `memory_limiter`, `tail_sampling`, `spanmetrics`, and `batch`. **0 failed requests across all 11 scenarios.** Full report: [`benchmarks/results/v0.1-aws-shootout.md`](benchmarks/results/v0.1-aws-shootout.md) · Script: [`benchmarks/aws/run_ec2_shootout.sh`](benchmarks/aws/run_ec2_shootout.sh).

| Scenario (Multi-Host AWS VPC) | Go `otelcol-contrib v0.167.0` | **Hallow** | **Measured Gain** |
| :--- | :--- | :--- | :--- |
| **Linux ARM64 Binary Size** | `360.88 MiB` | **`11.08–12.9 MiB`** *(incl. Arrow/Parquet/S3)* | **~30x smaller** |
| **Steady HTTP (`120k` spans, `2G` cgroup)** | 745k spans/s · 12.75 ms p99 · `260.1 MiB` peak | **3.43M spans/s** · 3.04 ms p99 · **`64.5 MiB`** peak | **4.60x faster · 4.03x less RAM** |
| **500k HTTP Storm (`2G` cgroup, 4/4 spans)** | 700k spans/s · 11.75 ms p99 · `877.7 MiB` peak | **2.15M spans/s** · 0.74 ms p99 · **`209.4 MiB`** peak | **3.06x faster · 15.9x lower p99 · 4.19x less RAM** |
| **500k HTTP Storm (`MemoryMax=512M`)** | 435k spans/s · 20.44 ms p99 · **79.81% error recall** *(525 lost)* | **2.06M spans/s** · 0.72 ms p99 · **100.00% error recall** · `4.00/4.00` spans | **4.73x faster · 28.5x lower p99 · 0 errors lost** |
| **500k gRPC Storm (`MemoryMax=256M`)** | 481k spans/s · 18.33 ms p99 · **39.88% error recall** *(1,563 lost)* | **2.11M spans/s** · 0.74 ms p99 · **100.00% error recall** · `147.6 MiB` peak | **4.38x faster · 24.8x lower p99 · 2.5x more errors saved** |
| **Dual-Path EC2 → Real AWS S3 (`1G` cgroup)** | N/A | **2.06M spans/s** · 100% hot error recall · **8.16x Zstd Parquet** to S3 (`383.7 MiB` peak) | Lossless S3 lake + 92% hot cut |

### 3. Sustained Multi-Minute Soak & Memory Stability (`v0.4.0+`)

Measured via [`scripts/soak_test.sh`](scripts/soak_test.sh) across **18 continuous tri-signal waves (`2,970,000` events, `8.80M` ev/s avg, `9.71M` ev/s peak)** including a live mid-soak `POST /-/reload`:
- **Flat RSS:** `245.86 MiB` warm steady-state → `252.64 MiB` final (**`+2.76%` drift**, zero memory leaks)
- **Zero data loss:** **100.00%** error recall (`5,349/5,349`), **100.00%** slow recall (`2,650/2,650`), **0** failed requests, **100.00%** lossless DuckDB Parquet verification (`1,080,000/1,080,000` spans + `900,000/900,000` logs, `16.6x` Zstd).
- Full time-series report: [`benchmarks/results/v0.4-soak-and-prod-proof.md`](benchmarks/results/v0.4-soak-and-prod-proof.md).

---

## Quickstart

### 1. Live End-to-End Demo (Official OpenTelemetry SDK + Real Jaeger + DuckDB)

```bash
./scripts/demo_real_jaeger.sh
```

Launches `jaegertracing/all-in-one:1.60`, runs the standalone Rust OpenTelemetry SDK app ([`examples/otel-sdk-demo/`](examples/otel-sdk-demo/), `opentelemetry-otlp 0.33.1`) emitting 200 multi-span traces + a 250-tag metric bomb + a 501-log storm through Hallow, verifies **20/20 error & 10/10 slow traces intact in Jaeger (`95.9%` healthy cut)**, and queries **100% lossless cold Parquet (`600/600` spans + `501/501` logs)** with DuckDB SQL.

### 2. Build & Run Locally from Source

```bash
cargo build --release
./target/release/hallow validate -c deploy/hallow.example.toml
./target/release/hallow run -c deploy/hallow.example.toml
```

### 3. Run via Docker Compose (Hallow + Jaeger + Cold Parquet)

```bash
docker compose -f deploy/docker-compose.yml up --build
```

Point any OpenTelemetry SDK to:
- **gRPC:** `OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317`
- **HTTP:** `OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318`

### 4. Deploy to Kubernetes (Helm)

```bash
helm install hallow deploy/helm/hallow/ \
  --set config.hotExport.endpoint=http://tempo:4317 \
  --set config.coldTap.enabled=true \
  --set config.coldTap.destination=s3://your-bucket/hallow
```

### 5. Query Cold Parquet Directly with DuckDB or AWS Athena

```sql
SELECT service_name, span_name, count(*) AS spans, avg(duration_ns) / 1e6 AS avg_ms
FROM read_parquet('s3://your-bucket/hallow/traces/year=*/month=*/day=*/hour=*/*.parquet')
WHERE status_code = 2
GROUP BY 1, 2
ORDER BY spans DESC;
```

---

## Configuration

See [`deploy/hallow.example.toml`](deploy/hallow.example.toml) for a complete annotated reference. Key production sections:

```toml
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "127.0.0.1:9090"      # Loopback-only by default
shutdown_grace_period = "5s"        # HTTP/2 GOAWAY + HTTP/1.1 connection drain
admin_auth_token_env = "HALLOW_ADMIN_TOKEN"

[arena]
max_trace_mem = "256MiB"            # Pre-allocated fixed ceiling (50–65% of container limit)
decision_wait = "10s"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = 0.05           # Or set target_traces_per_sec > 0 for EMA adaptive budgets

[hot_export]
endpoint = "http://tempo:4317"
protocol = "grpc"

[hot_export.metrics]                # Optional per-signal destination override
endpoint = "https://mimir.example.com/otlp"
protocol = "http"

[hot_export.logs]                   # Isolated queue — slow logs never block error traces
endpoint = "https://loki.example.com/otlp"
protocol = "http"

[hot_export.wal]                    # Optional bounded CRC-32 disk spill queue
enabled = true
dir = "/data/hallow-wal"
max_disk_bytes = "2GiB"

[cold_tap]
enabled = true
destination = "s3://your-bucket/hallow"
zstd_level = 3
```

### Admin Endpoints & Zero-Downtime Reload

| Endpoint / Signal | Purpose |
| :--- | :--- |
| `GET /healthz` | Liveness probe (`200 ok`) |
| `GET /readyz` | Readiness probe (`200 ready` after arena pre-allocation; `503` during graceful shutdown drain) |
| `GET /metrics` | Prometheus text exposition (arena, RED, cardinality breaches, log folder, Maglev peers, cold tap, WAL, reload counters) |
| `POST /-/reload` / `SIGHUP` | Atomically reloads sampling, cardinality, log-folding, logging level, and TLS/mTLS PEM certificates & client CAs with automatic rollback on invalid configs or corrupt PEMs. Protected by optional constant-time `Authorization: Bearer <token>`. |

---

## Verification & Safety

Run the full local quality gate (formatting, pedantic Clippy with `-D warnings`, all unit/integration/TLS-rotation/routing/WAL/reload/chaos/zero-alloc/differential tests, and `>= 95%` line coverage):

```bash
./scripts/check.sh
```

- **Memory safety:** `#![forbid(unsafe_code)]` enforced crate-wide (`0` `unsafe` blocks).
- **Zero-allocation hot path:** Proven via a custom counting `#[global_allocator]` in [`tests/zero_alloc.rs`](tests/zero_alloc.rs) across trace, metrics, and log wire scanners, trace arena ingestion, and log tokenization.
- **Differential & fuzz verification:** `proptest` differential validation against `opentelemetry-proto 0.33` plus **30,000,000+ ASan `libFuzzer` runs** across trace, metrics, and logs wire scanners (`0` crashes).
- **Test coverage:** **112 / 112 tests passing** at **95.3% line coverage** (`cargo-llvm-cov`, enforced in CI).
- **Container footprint:** **25.5 MB** static Distroless `nonroot` image (`gcr.io/distroless/static-debian12:nonroot`, UID `65532`, zero shell, zero OpenSSL).

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
