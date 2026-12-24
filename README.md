<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hallow-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hallow-banner-light.svg" />
    <img alt="Hallow" src="docs/assets/hallow-banner-light.svg" width="280" />
  </picture>
</p>

<p align="center">
  <strong>Ultra-fast Rust telemetry router that cuts Datadog, Splunk, and OTel bills up to 95%.</strong>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.7.0-111111.svg" alt="v0.7.0" /></a>
</p>

---

**Hallow** is a drop-in OTLP proxy (`:4317` gRPC / `:4318` HTTP) in a single **~14.6 MiB** Rust binary (`~26 MiB` Distroless image) that sits in front of Datadog, Splunk, Grafana Tempo/Mimir/Loki, Jaeger, or Honeycomb:

- **Hardware-limit silicon engine:** Shared-nothing core-pinned OS trace shards, kernel `SO_REUSEPORT` multi-accept listeners, `mimalloc v3`, pure-Rust SIMD `zlib-rs` (NEON/AVX2), and reusable Zstd decoders — hitting **12.05M spans/s** on a single 8-vCPU VM (**103×–154× faster** than Cribl Stream `v4.21.2` and **11×–21× faster** than Go `otelcol-contrib v0.167.0`) and **8.27M events/s** tri-signal on one node.
- **Zero-alloc transform pipelines, PII firewall & lookups (`v0.7.0`):** Flat `EventTape` (JSON, KV/logfmt, CSV, Syslog 5424/3164, CEF, LEEF, XML, multiline), compiled bytecode VM with metrics-from-logs & **OCSF / ECS / Splunk CIM** presets, single-pass `regex-automata` PII redaction (**Mask, salted SHA-256, NIST SP 800-38G FF1 FPE, DropField**), and zero-copy CSV, pure-Rust `MaxMind` `GeoIP2` MMDB & Threat-Intel IOC lookups — **4.4×–8.5× faster** (`5.3×` less CPU) than **Vector `v0.64.0`** and **54.6× faster** (`44×` less CPU) than **Cribl Stream `v4.21.2`** on identical security pipelines with **0 PII leaks**.
- **Traces (OOM-proof tail sampling + 100% RED):** Pre-allocated slab arena + isolated `PrioritySlab` cuts hot volume 90–95% with **100% error & slow recall** and exact pre-sampling RED metrics.
- **Metrics (lock-free cardinality firewall):** Zero-alloc wire scanner + `AtomicHll` quarantines runaway tags (`__overflow__` / `drop_tag` / `audit_only`), cutting 1M-tag explosions by **99.89%** with `< 1s` Prometheus alerts.
- **Logs (JSON-aware SIMD Drain storm folder):** Stack-allocated `memchr` tokenizer + bounded depth-4 Drain tree folds repetitive plain-text and JSON storms by **99.96%–99.99%** while forwarding 1st occurrences in `< 1ms`.
- **Single-tier cluster & lossless cold lake:** Built-in Maglev `trace_id` peer ring + decoupled **100% lossless Zstd Parquet** tap to S3 / R2 / MinIO / disk (DuckDB & Athena ready).
- **Production-ready:** Per-signal routing with bounded byte backpressure, pure-Rust TLS/mTLS (`rustls`) with live cert/CA rotation, zero-downtime `SIGHUP` / `POST /-/reload` (pipelines, PII, lookups, sampling, cardinality, logs), HTTP/2 `GOAWAY` drain, JSON `stderr` logs, and bounded CRC-32 disk WAL.

---

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg" />
    <img alt="Hallow Architecture" src="docs/assets/architecture-light.svg" width="100%" />
  </picture>
</p>

---

## Benchmarks

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmarks-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/benchmarks-light.svg" />
    <img alt="Hallow v0.6.0 vs Go OpenTelemetry Collector vs Cribl Stream AWS EC2 Benchmarks" src="docs/assets/benchmarks-light.svg" width="100%" />
  </picture>
</p>

Full reports & reproducible scripts: [**v0.7.0 3-Way Transform & PII Shootout vs Vector & Cribl**](benchmarks/results/v0.7-transform-shootout.md) · [**v0.6.0 4-Way Silicon Shootout vs Cribl & OTel**](benchmarks/results/v0.6-silicon-shootout.md) · [v0.1 OOM Shootout](benchmarks/results/v0.1-aws-shootout.md) · [3-Node Cluster Scale](benchmarks/results/v0.3-aws-multinode.md) · [Cardinality Bomb](benchmarks/results/v0.2-cardinality-firewall.md) · [Sustained Soak](benchmarks/results/v0.4-soak-and-prod-proof.md).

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
- **Verify locally:** `./scripts/check.sh` — `#![forbid(unsafe_code)]`, 30M+ ASan fuzz runs, 141 tests, **95.3%+ line coverage**.

---

## License

[Apache-2.0](LICENSE)
