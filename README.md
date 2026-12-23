<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hallow-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hallow-banner-light.svg" />
    <img alt="Hallow" src="docs/assets/hallow-banner-light.svg" width="280" />
  </picture>
</p>

<p align="center">
  <strong>Zero-GC Rust OTLP firewall. Cut telemetry spend 95%.</strong>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.5.0-111111.svg" alt="v0.5.0" /></a>
</p>

---

**Hallow** is a drop-in OTLP proxy (`:4317` gRPC / `:4318` HTTP) in a single **~12 MiB** Rust binary (`25.5 MB` Distroless image) that sits in front of Datadog, Grafana Tempo/Mimir/Loki, Jaeger, or Honeycomb:

- **Traces (OOM-proof tail sampling + 100% RED):** Pre-allocated slab arena + isolated `PrioritySlab` cuts hot volume 90–95% with **100% error & slow recall** and exact pre-sampling RED metrics.
- **Metrics (lock-free cardinality firewall):** Zero-alloc wire scanner + `AtomicHll` quarantines runaway tags (`__overflow__` / `drop_tag` / `audit_only`), cutting 1M-tag explosions by **99.89%** with `< 1s` Prometheus alerts.
- **Logs (SIMD Drain storm folder):** Stack-allocated `memchr` tokenizer + bounded depth-4 Drain tree folds repetitive storms by **99.99%** while forwarding 1st occurrences in `< 1ms`.
- **Single-tier cluster & lossless cold lake:** Built-in Maglev `trace_id` peer ring + decoupled **100% lossless Zstd Parquet** tap to S3 / R2 / MinIO / disk (DuckDB & Athena ready).
- **Production-ready (`v0.5.0`):** Per-signal routing with isolated queues, pure-Rust TLS/mTLS (`rustls`) with live cert/CA rotation, zero-downtime `SIGHUP` / `POST /-/reload` with Bearer auth, HTTP/2 `GOAWAY` drain, JSON `stderr` logs, and bounded CRC-32 disk WAL.

---

## Architecture

```mermaid
flowchart LR
  Apps["Apps / OTel SDKs"] -->|":4317 gRPC / :4318 HTTP"| Ingest["Ingest + Maglev Ring"]
  Ingest --> Arena["Traces: Fixed Slab Arena + 100% RED"]
  Ingest --> Card["Metrics: AtomicHLL Firewall"]
  Ingest --> Drain["Logs: SIMD Drain Folder"]
  Ingest -.->|"100% raw"| Cold["Zstd Parquet Tap"]
  Arena --> HotT["Traces Backend + Disk WAL"]
  Card --> HotM["Metrics Backend"]
  Drain --> HotL["Logs Backend"]
  Cold --> Lake["S3 / R2 / Disk (DuckDB · Athena)"]
```

---

## Benchmarks

Reproducible AWS EC2 `c7g.2xlarge` (Graviton3, Linux cgroup v2, 12.5 Gbps VPC) shootouts vs official SHA-256 verified Go **`otelcol-contrib v0.167.0`** (`GOMEMLIMIT` + `memory_limiter` + `tail_sampling` + `spanmetrics`). **0 failed requests across all runs.**

| Benchmark | Go `otelcol-contrib v0.167.0` | **Hallow** | Gain |
| :--- | :--- | :--- | :--- |
| **Linux ARM64 Binary** | `360.88 MiB` | **`11.1–12.9 MiB`** | **~30× smaller** |
| **Steady HTTP (`120k` spans, `2G`)** | 745k/s · 12.8 ms p99 · 260 MiB | **3.43M/s** · 3.0 ms p99 · **64.5 MiB** | **4.6× faster · 4.0× less RAM** |
| **500k Storm (`MemoryMax=512M`)** | 435k/s · 20.4 ms p99 · **79.8% err recall** | **2.06M/s** · 0.72 ms p99 · **100% err recall** | **4.7× faster · 0 errors lost** |
| **500k Storm (`MemoryMax=256M`)** | 481k/s · 18.3 ms p99 · **39.9% err recall** | **2.11M/s** · 0.74 ms p99 · **100% err recall** | **4.4× faster · 2.5× more errors saved** |
| **3-Node AWS Cluster (Tri-Signal + S3)** | — | **9.50M ev/s** · **96.8% hot cut** · **100% DuckDB S3** | 3.25M events in 342 ms, 0 OOMs |

Full reports & reproducible scripts: [AWS EC2 Shootout](benchmarks/results/v0.1-aws-shootout.md) · [3-Node Cluster Scale](benchmarks/results/v0.3-aws-multinode.md) · [Cardinality Bomb](benchmarks/results/v0.2-cardinality-firewall.md) · [Sustained Soak](benchmarks/results/v0.4-soak-and-prod-proof.md).

---

## Quickstart

### 1. Live Demo (Official OTel SDK + Jaeger + DuckDB)
```bash
./scripts/demo_real_jaeger.sh
```

### 2. Docker Compose / Source
```bash
# Docker Compose (Hallow + Jaeger + Cold Parquet)
docker compose -f deploy/docker-compose.yml up --build

# Or build from source
cargo build --release
./target/release/hallow run -c deploy/hallow.example.toml
```

### 3. Kubernetes (Helm) & DuckDB Cold Query
```bash
helm install hallow deploy/helm/hallow/ \
  --set config.hotExport.endpoint=http://tempo:4317 \
  --set config.coldTap.enabled=true \
  --set config.coldTap.destination=s3://your-bucket/hallow
```

```sql
SELECT service_name, span_name, count(*) AS spans
FROM read_parquet('s3://your-bucket/hallow/traces/year=*/month=*/day=*/hour=*/*.parquet')
WHERE status_code = 2
GROUP BY 1, 2 ORDER BY spans DESC;
```

---

## Operations & Docs

- **Config reference:** [`deploy/hallow.example.toml`](deploy/hallow.example.toml)
- **Admin endpoints (`:9090`):** `GET /healthz`, `GET /readyz`, `GET /metrics`, `POST /-/reload` (plus `SIGHUP`, optional Bearer auth)
- **Design docs:** [RFC-0001: Slab Arena & Wire Scanner](docs/rfcs/0001-arena-and-wire-scanner.md) · [ADR-0002: Iceberg Registration](docs/adr/0002-iceberg-rest-catalog.md)
- **Verify locally:** `./scripts/check.sh` — `#![forbid(unsafe_code)]`, 30M+ ASan fuzz runs, 112 tests, **95.4% line coverage**.

---

## License

[Apache-2.0](LICENSE)
