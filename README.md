<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hallow-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hallow-banner-light.svg" />
    <img alt="Hallow" src="docs/assets/hallow-banner-light.svg" width="280" />
  </picture>
</p>

<p align="center">
  <strong>Ultra-fast telemetry router that cuts observability &amp; SIEM bills up to 95%.</strong>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.15.0-111111.svg" alt="v0.15.0" /></a>
</p>

---

**Hallow** is a universal telemetry router & drop-in OTLP/Syslog/HEC/PromRW proxy in a single **~21.1 MiB** binary (`~35 MB` Distroless image) that sits in front of any SIEM, observability platform, or data lake:

- **Pre-1.0 Production Hardening, 160M ASan Fuzzing, `io_uring`, Production Helm Umbrella Stack & 1-Hour Flat-RSS Soak (`v0.15.0`):** **16 ASan `libFuzzer` harnesses** covering every untrusted wire/text parser (**160,000,000 executions on Graviton3 Linux, `0` crashes**; found & fixed 4 real parser bugs including WEF UTF-8 boundary panic, Kafka `i64::MAX` overflow/EOF DoS loops, and Fluentd MessagePack nested-map-key exponential OOM), **0-alloc hot-path counting-allocator proof** (`0 allocs / 0 B` across `EventTape`, `PiiFirewall`, `DrainLogFolder`, `CardinalityFirewall`, `K8sPodIndex`, and full `PipelineEngine` + `Hallow-QL`), opt-in Linux **`--features io-uring`** registered-buffer UDP/TCP transport (`#![forbid(unsafe_code)]`, differentially verified byte-for-byte vs Tokio), **Production Helm Umbrella Stack** (`Leader StatefulSet` + PVC, `Worker Deployment` / `DaemonSet` + `enrich_k8s` RBAC, `HPA`, `ServiceMonitor`) + 46-metric **Grafana Overview Dashboard** (`deploy/grafana/hallow-overview-dashboard.json`), and verified **AWS EC2 Mixed-Pipeline Shootout & 1-Hour Soak** (**2.53M in-ev/s / 5.06M fanned-out ev/s, `$0.18/TB`, `3.2×` faster than Vector `v0.64.0`, `13.3×` faster & `23.6×` less CPU than Cribl Stream `v4.21.2`**, plus **491M mixed events over 60 minutes inside `512 MiB` RAM with `+0.68 MiB/hr` RSS drift and `0` OOMs**).
- **Enterprise Security, SaaS Collector Wizards, Async Redis/HTTP Enrichment & FIPS 140-3 (`v0.14.0`, 0 C deps default):** Pure-Rust **SAML 2.0 SSO** (`GET /api/v1/auth/saml/metadata|login`, `POST /api/v1/auth/saml/acs` with RSA-SHA256 XML-DSig verification & group-to-RBAC JWT minting), **mTLS X.509 Client-Certificate RBAC** (`CN` / `OU` / `SPIFFE` SAN URI rules on `hallow leader`), **Kubernetes Secrets (`k8s-secret://`)** & **AWS KMS (`aws-kms://`)** resolvers, **10 Turnkey SaaS Collector Presets** (`Okta`, `CrowdStrike Falcon`, `M365/Entra`, `GitHub Audit`, `Wiz`, `Palo Alto Cortex`, `Salesforce`, `Workday`, `Cloudflare`, `Generic REST`) with live single-page **Dry-Run Preview (`POST /api/v1/collectors/test`)** in the Web Console, non-blocking **Async Redis (`RESP2`/`RESP3`) & HTTP JSON Enrichment** (`enrich_redis`, `enrich_http` with bounded LRU TTL cache, negative caching & circuit breaker), and an opt-in **FIPS 140-3 TLS crypto build profile** (`--features fips` via `rustls` + `aws-lc-rs`).
- **Hallow-QL, Stateful Pipelines, Binary Formats & Zero-Downtime Source Hot-Reload (`v0.13.0`, 0 C deps):** Compiled `Hallow-QL` expression VM (`eval` with 25+ string/crypto/JSON/CIDR builtins + bounded JSON array `unwind`), safe dynamic `${service}`/`${severity}` destination routing (Splunk/Elastic index, ClickHouse table, Kafka/Kinesis/NATS topic), bounded stateful `window_aggregate` (tumbling `p50`/`p95`/`p99` reservoir rollups) & `correlate` (LRU/TTL session stitching), **OTLP/HTTP JSON** (`application/json` for traces, logs & metrics), **Apache Avro + Confluent Schema Registry**, **ClickHouse `RowBinary`**, **NATS / JetStream** (source + sink), **InfluxDB Line Protocol & Graphite**, **GELF** (chunked UDP/TCP/HTTP), **SNMP Traps v1/v2c** (ASN.1 BER), **Windows Event Forwarding (WEF XML / WinRM SOAP)**, and **Zero-Downtime Source Hot-Reload** (`SourceSupervisor` + live **Save & Apply Live** on Source cards).
- **Cloud Streaming, Elastic Beats, K8s Enrichment & GitOps (`v0.12.0`, 0 C deps):** Pure-Rust **Elastic Beats / Lumberjack v2** TCP/TLS receiver (`:5044` with bounded zlib & ACK), **AWS Kinesis Data Streams** (SigV4 consumer + `PutRecords` sink), **Google Cloud Pub/Sub** (OAuth2 RS256 Service Account pull/ack + `:publish` sink), **Azure Event Hubs** (Kafka TLS consumer + HMAC-SHA256 SAS batch sink), lock-free **Kubernetes Pod & Cloud Instance Metadata** enrichment (`enrich_k8s`, `enrich_cloud_meta` in pipelines & Visual Builder), and pure-Rust HTTPS **GitOps Bundle Sync** (`GitHub`, `GitLab`, `GenericHttp` — `/api/v1/gitops/status|sync|push` + live Fleet Console bar).
- **Zero-Downtime Destination Hot-Reload, Visual Pipeline Builder & Solution Packs (`v0.11.0`):** Add, update, or swap live destination pools (`[[destinations.destinations]]`) via `POST /api/v1/config/apply`, `POST /-/reload`, `SIGHUP`, or Fleet Leader bundles with zero dropped events and graceful background drain; build & test rules visually in the Workbench **Visual Route & Pipeline Builder** (bidirectional TOML sync + 1-click live deploy); and install **8 built-in Solution Packs** (`GET /api/v1/packs` — AWS CloudTrail, VPC Flow, Nginx/Envoy, Kubernetes Logs, Okta OCSF, Palo Alto Firewall, PCI/HIPAA PII Firewall, OTel Noise Cut) in 1 click.
- **Control Plane, Connections Hub, Live Capture, Pipeline Preview & Embedded Web Console (`v0.10.0`, zero Node.js runtime):** Built-in `hallow leader` (`:9095`) and standalone node console (`:9090`) serving a **57 KB gzipped** zero-VDOM SolidJS + TypeScript web UI directly from the binary — with an interactive **Connections Hub** (brand-recognized catalog, connector settings, live `POST /api/v1/connections/test` reachability probe, syntax-highlighted TOML generator), zero-overhead live SSE wire capture (`/api/v1/capture/stream`), interactive Before/After Pipeline Preview & nanosecond stage profiler with annual cost-savings estimator (`/api/v1/preview`), HMAC-SHA256 signed Worker Group bundles, deterministic progressive Canary rollouts (`10% -> 50% -> 100%`) with 1-click Rollback, RBAC + pure-Rust OIDC/JWT (`HS256`/`RS256` JWKS via `ring`), tamper-evident SHA-256 hash-chained audit log (`/api/v1/audit/verify`), Webhook/Slack/PagerDuty alerting, and external secrets resolution (`env://`, `file://`, HashiCorp `vault://`, AWS Secrets Manager `aws-sm://`).
- **Full enterprise destination parity, isolated fan-out, DLQ & cold-to-hot replay (`v0.9.0`, 0 C deps):** Native pure-Rust connectors for **19 enterprise destinations** (**Splunk HEC & S2S v3**, **Datadog Logs & Series**, **Elasticsearch/OpenSearch `_bulk`**, **Grafana Loki**, **ClickHouse `JSONEachRow`**, **Prometheus Remote Write**, **pure-Rust Kafka/Redpanda Producer (`Produce v3` Zstd/Gzip `RecordBatch v2` + SASL PLAIN)**, **Syslog RFC 5424/6587**, **Snowflake**, **BigQuery**, **Microsoft Sentinel**, **CrowdStrike LogScale**, **Google SecOps**, **Slack**, **PagerDuty**, **Webhooks**, **OTLP HTTP**), multi-cloud lakes (**S3 / GCS / Azure Blob**, Parquet / NDJSON / CSV / CEF / LEEF, decoupled **Iceberg REST Catalog**), isolated fan-out/weighted/failover routing pools, disk/S3 **Dead-Letter Queues (`POST /-/dlq/replay`)**, and **`hallow replay` / `POST /-/replay`** cold-to-hot Parquet/NDJSON replay — hitting **4.10M–6.02M logs/s** on 3-way simultaneous fan-out (`1.5M / 1.5M` zero-drop delivery, **4.8×–7.1× faster** & **2.9× less CPU** than Vector `v0.64.0`, **29×–43× faster** & **35.6× less CPU** than Cribl Stream `v4.21.2`), **5.49M logs/s** with 100% DLQ isolation inside `512 MiB`, and **904k events/sec** live cold Parquet replay.

- **Hardware-limit silicon engine:** Shared-nothing core-pinned OS trace shards, kernel `SO_REUSEPORT` multi-accept listeners, `mimalloc v3`, pure-Rust SIMD `zlib-rs` (NEON/AVX2), and reusable Zstd decoders — hitting **12.05M spans/s** on a single 8-vCPU VM (**103×–154× faster** than Cribl Stream `v4.21.2` and **11×–21× faster** than Go `otelcol-contrib v0.167.0`) and **8.27M events/s** tri-signal on one node.
- **Full enterprise source parity (`v0.8.0`, 0 C deps):** Native pure-Rust connectors for **Syslog UDP/TCP/TLS (RFC 5424/3164/6587)**, **Splunk HEC**, **Datadog Logs & Series**, **Elasticsearch/OpenSearch `_bulk`**, **Grafana Loki**, **Webhooks**, **Prometheus Remote Write (Snappy)**, **StatsD/DogStatsD**, **Fluentd/Fluent Bit Forward (MessagePack + ACK)**, **Splunk S2S v3/v4**, **NetFlow v5/v9 & IPFIX**, **pure-Rust Kafka/Redpanda consumer**, **AWS S3+SQS (CloudTrail, VPC Flow Logs, ALB)**, **checkpointed multiline File Tailer**, and **scheduled SaaS REST collectors** (`Okta`, `CrowdStrike`, `GitHub Audit`, `M365/Entra`, `Palo Alto`, `Salesforce`) — hitting **6.25M–6.33M logs/s** on Syslog TCP (**5.6× faster** than Vector), **3.09M–3.16M logs/s** on Splunk HEC (**3.2× faster** than Vector), and **2.73M samples/s** on PromRW Snappy (**25.9× faster**, **41.6× less CPU** than Cribl Stream) with **0 PII leaks** and **0 OOMs** inside `512 MiB`.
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

Full reports & reproducible scripts: [**v0.15.0 160M Fuzzing, Mixed Shootout vs Vector & Cribl & 1-Hour Soak**](benchmarks/results/v0.15-aws-mixed-shootout.md) · [**v0.9.0 3-Way Destination Fan-Out, Chaos & Replay Shootout vs Vector & Cribl**](benchmarks/results/v0.9-destinations-shootout.md) · [**v0.8.0 3-Way Multi-Protocol Sources Shootout vs Vector & Cribl**](benchmarks/results/v0.8-sources-shootout.md) · [**v0.7.0 3-Way Transform & PII Shootout vs Vector & Cribl**](benchmarks/results/v0.7-transform-shootout.md) · [**v0.6.0 4-Way Silicon Shootout vs Cribl & OTel**](benchmarks/results/v0.6-silicon-shootout.md) · [v0.1 OOM Shootout](benchmarks/results/v0.1-aws-shootout.md) · [3-Node Cluster Scale](benchmarks/results/v0.3-aws-multinode.md) · [Cardinality Bomb](benchmarks/results/v0.2-cardinality-firewall.md) · [Sustained Soak](benchmarks/results/v0.4-soak-and-prod-proof.md).

---

## Quickstart

### 1. Install Prebuilt Binary (Linux amd64/arm64 & macOS arm64, SHA-256 Verified)
```bash
curl -fsSL https://raw.githubusercontent.com/surya-koritala/Hallow/main/scripts/install.sh | sh

# Start a standalone node (Web Console at http://127.0.0.1:9090)
hallow run -c deploy/hallow.example.toml

# Or start a Fleet Leader (Web Console at http://127.0.0.1:9095)
hallow leader --bind 0.0.0.0:9095 --data-dir ./hallow-leader-data
```

### 2. Docker / Docker Compose / Build from Source
```bash
# Live Demo (Official OTel SDK + Jaeger + DuckDB Cold Query)
./scripts/demo_real_jaeger.sh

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
- **Admin & Control Plane (`:9090` / `:9095`):** Embedded Web UI (`/`), `GET /healthz`, `GET /readyz`, `GET /metrics`, `POST /-/reload`, `POST /-/dlq/replay`, `POST /-/replay`, `GET/POST /api/v1/config[/apply]`, `GET/POST /api/v1/packs[/preview|/install]`, `GET/POST /api/v1/gitops/status|sync|push`, `POST /api/v1/connections/test`, `GET /api/v1/capture/stream`, `POST /api/v1/preview`, `/api/v1/groups`, `/api/v1/workers`, `/api/v1/audit/verify`
- **Live real-backend E2E suite:** `./scripts/live_backends_e2e.sh` (real ClickHouse + Grafana Loki + Redpanda + RustFS S3 + live outage DLQ + S3 Parquet replay)
- **Design docs:** [RFC-0001: Slab Arena & Wire Scanner](docs/rfcs/0001-arena-and-wire-scanner.md) · [ADR-0002: Iceberg Registration](docs/adr/0002-iceberg-rest-catalog.md)
- **Verify locally:** `./scripts/check.sh` — `#![forbid(unsafe_code)]`, 160M ASan fuzz runs across 16 targets, 210+ unit tests + 20 integration suites, **95.0%+ line coverage**.
- **Community & Security:** [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md)

---

## License

[Apache-2.0](LICENSE)
