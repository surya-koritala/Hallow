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
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-free_under_%24100M_revenue-blue.svg" alt="License: free under $100M revenue" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.28.0-111111.svg" alt="v0.28.0" /></a>
</p>

---

**Hallow** is a single **~21 MiB** pure-Rust telemetry router (`~35 MB` Distroless image, zero C dependencies by default) that sits in front of any SIEM, observability vendor, or data lake. It ingests logs, metrics, and traces from any source, cuts hot vendor spend up to **95%** without losing a single error, and archives **100%** of raw telemetry to Zstd Parquet on S3, GCS, or Azure.

### Why Hallow

| Metric | Verified Result |
| :--- | :--- |
| **Throughput & Cloud Cost** | **14.97M spans/s** (`46.83 Gbps`, **$0.047/TB**) on `c7gn.4xlarge` (93.7% of 50G NIC); **1.11M ev/s** `syslog_udp` via 8-ring `io_uring` (`1.77×` faster / `-23.8 pp` fewer drops than Tokio); **2.53M ev/s** (ingest, 1M-event burst, ~160 B events) mixed Syslog+HEC+PII at **$0.20/TB** ingest-based (**3.2×** faster ingest speed than Vector, **13.3×** faster ingest speed / `23.6×` less CPU than Cribl Stream); **907.6k ev/s** delivered (0.25 s burst) Kubernetes CRI+PII edge tailing in **`26.7 MiB` cgroup RAM** via `--profile edge` (**15.1×** faster than Fluent Bit `v3.2.10` with lower RAM, **10.5×** faster / `8.5×` less RAM than Vector `v0.64.0`, **14.5×** faster / `6.0×` less RAM than OTel Collector `v0.167.0`, `0` OOMs at `128 MiB`). |
| **Bounded Memory & Durability** | **0 B** steady-state hot-path allocations; **491M-event 1-hr soak** inside `512 MiB` RAM (`+0.68 MiB/hr` drift, `0` OOMs). Verified live on **k3s Kubernetes Helm** (`1.92 s` forced pod `SIGKILL` HA failover), **zero-downtime rolling upgrades** (`v0.25 → v0.26`: `100.0%` sequenced delivery, `153 ms` leader handoff, `0` drops), & 6-node AWS chaos soak (**`2.70M / 2.70M`** ClickHouse WAL durability). |
| **Telemetry Volume Firewall** | **90–95%** trace cut with **100% error & slow recall** + exact RED metrics; **99.89%** metric cardinality quarantine; **99.99%** Drain log storm folding (off by default); single-pass PII redaction (Mask, SHA-256, NIST FF1 FPE). |
| **Hardening & Safety** | `#![forbid(unsafe_code)]`, **160M ASan fuzz executions** across 16 untrusted parsers (`0` crashes), **95%+ line coverage**, optional Linux `--features io-uring` and `--features fips` (FIPS 140-3). |

---

### Capabilities

| Layer | Built-In Support |
| :--- | :--- |
| **Sources (31+)** | OTLP (gRPC, HTTP Protobuf & JSON), Prometheus Pull Scraper (K8s Pod Discovery + OpenMetrics), Host Metrics (`/proc`), Linux `systemd-journald`, K8s Events, CRI/Docker Container Log Tailer, Unix Domain Socket (`SOCK_STREAM`/`SOCK_DGRAM`), Syslog (UDP/TCP/TLS), Splunk HEC & S2S v3/v4, Datadog, Elastic Beats (Lumberjack v2) & `_bulk`, Fluentd/Fluent Bit (MessagePack), Loki, PromRW (Snappy), StatsD/DogStatsD, InfluxDB Line, Graphite, NetFlow/IPFIX, GELF, SNMP Traps, Kafka/Redpanda (+ Avro & SASL `SCRAM-SHA-256`/`512`, `OAUTHBEARER`, `AWS_MSK_IAM`), NATS JetStream, AWS CloudWatch Logs, Kinesis & S3+SQS, GCP Pub/Sub, Azure Event Hubs, Windows WEF XML & native binary `.evtx`, 10 SaaS REST Collectors (`Okta`, `CrowdStrike`, `M365`, `GitHub`, `Wiz`, `Cloudflare`, ...). |
| **Transform & Firewall** | Zero-alloc `EventTape` (JSON, KV, CSV, Syslog, CEF, LEEF, XML, multiline), compiled **`Hallow-QL` v2** (**105** builtins, `if`/`? :`/`in`, IPv4/IPv6 CIDR, URL, UA, JSON/KV, crypto, dates), OCSF/ECS/CIM presets, stateful `window_aggregate` & `correlate`, compiled OTLP `[metric_transforms]` (drop/keep/rename/relabel/downsample), single-pass PII firewall, `GeoIP2` MMDB / IOC / K8s / Cloud / Async Redis & HTTP enrichment, tail sampling, HLL cardinality firewall, SIMD Drain log folding. |
| **Destinations & Lakes (30+)** | ClickHouse (`ArrowStream`, `RowBinary` & `JSONEachRow`), OTLP (`otlp_grpc` HTTP/2 & `otlp_http`), OpenSearch & AWS CloudWatch Logs (native AWS SigV4 + IRSA/IMDSv2/ECS IAM chain), GCP Cloud Logging (auto Metadata OAuth2), Azure Monitor DCR (auto IMDS OAuth2), Elasticsearch, Splunk (HEC & S2S), Datadog (Logs & Series), Grafana Loki, Prometheus Remote Write, Kafka/Redpanda (`RecordBatch v2` Zstd, SASL `PLAIN`/`SCRAM-SHA-256`/`512`/`OAUTHBEARER`/`AWS_MSK_IAM` + TLS/mTLS), NATS, Kinesis, Pub/Sub, Event Hubs, Syslog, Snowflake, BigQuery, Microsoft Sentinel, LogScale, Google SecOps, Slack, PagerDuty, Webhooks (all with `HTTP_PROXY`/`HTTPS_PROXY`/`CONNECT` tunnel support), Tri-Signal S3/GCS/Azure Zstd Parquet + Iceberg REST + **Distributed Pipe Cold Lake Search (`hallow search --query`)** + `hallow replay`. |
| **Control Plane & Ops** | Embedded SolidJS Web Console (`:9090` standalone / `:9095` `hallow leader`, mobile drawer), Distributed Pipe Lake Search + **Scheduled Cold-Lake Alerts** (Webhook/Slack/PagerDuty) + Saved Queries + CSV/JSON Export & SVG Timechart, **Pure-Rust Kubernetes CRD Operator (`hallow operator`, `HallowPipeline`/`HallowSource`/`HallowDestination`)**, **OpenTelemetry OpAMP** server (`POST /v1/opamp`) & Fleet tab, in-browser `hallow test` runner (`POST /api/v1/test`), Visual Pipeline Builder, 8 1-click Solution Packs, Live SSE Capture & Before/After Preview, Active-Standby HA Leader (object-store CAS), Canary rollouts & 1-click Rollback, GitOps sync, RBAC + OIDC/SAML 2.0/mTLS X.509, hash-chained audit log, Vault/AWS SM/KMS/K8s secrets, zero-downtime hot-reload, `hallow doctor`, `hallow test`, `hallow migrate` (`cribl`/`vector`/`otel`/`fluent-bit`), Helm umbrella stack, Windows Service installer & Grafana dashboard. |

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
    <img alt="Hallow AWS EC2 Benchmarks vs Vector, Cribl Stream & OpenTelemetry Collector" src="docs/assets/benchmarks-light.svg" width="100%" />
  </picture>
</p>

Reproducible AWS EC2 & K8s reports & scripts:
[**K8s CRD Operator & Cold-Lake Alerts (v0.27)**](benchmarks/results/v0.27-k8s-operator-and-cold-alerts-proof.md) · [**Kafka OAUTH/MSK IAM, Rolling Upgrade & Windows E2E (v0.26)**](benchmarks/results/v0.26-auth-upgrade-and-windows-proof.md) · [**K8s Helm Chaos, UDP `io_uring` & Console (v0.25)**](benchmarks/results/v0.25-k8s-and-udp-proof.md) · [**`Hallow-QL` v2, Dist Search & CloudWatch (v0.24)**](benchmarks/results/v0.24-hallowql-v2-dist-search-cloud-logs-proof.md) · [**Edge `--profile edge` & Auth Proof (v0.23)**](benchmarks/results/v0.23-edge-profile-and-enterprise-auth.md) · [**4-Agent Edge & Tri-Signal/OpAMP (v0.22)**](benchmarks/results/v0.22-edge-shootout-and-trisignal-proof.md) · [**Cold Search & Metrics (v0.21)**](benchmarks/results/v0.21-search-test-cribl-metrics-proof.md) · [**Edge & Multi-Ring `io_uring` (v0.20)**](benchmarks/results/v0.20-edge-agent-and-multiring-iouring.md) · [**46.8 Gbps Ceiling & 6-Node Chaos (v0.19)**](benchmarks/results/v0.19-scale-and-chaos-proof.md) · [**Mixed Pipeline & 1-Hr Soak (v0.15)**](benchmarks/results/v0.15-aws-mixed-shootout.md) · [**3-Way Fan-Out & Replay**](benchmarks/results/v0.9-destinations-shootout.md) · [**Multi-Protocol Sources**](benchmarks/results/v0.8-sources-shootout.md) · [**PII & Transforms**](benchmarks/results/v0.7-transform-shootout.md) · [**12M Spans/s Silicon**](benchmarks/results/v0.6-silicon-shootout.md) · [OOM Storm](benchmarks/results/v0.1-aws-shootout.md) · [Cardinality Bomb](benchmarks/results/v0.2-cardinality-firewall.md) · [3-Node Cluster](benchmarks/results/v0.3-aws-multinode.md)

---

## Quickstart

### Binary (Linux amd64/arm64, macOS arm64, Windows amd64)
```bash
curl -fsSL https://raw.githubusercontent.com/surya-koritala/Hallow/main/scripts/install.sh | sh

# Preflight check host limits, memory sizing & config
hallow doctor -c deploy/hallow.example.toml

# Run standalone node (Web Console at http://127.0.0.1:9090)
hallow run -c deploy/hallow.example.toml

# Or run an HA Fleet Leader (Web Console at http://127.0.0.1:9095)
hallow leader --bind 0.0.0.0:9095 --ha-store-uri s3://your-bucket/hallow-ha
```

### Docker, Kubernetes (Helm) & Cold Lake Query
```bash
# Live demo with official OTel SDK + Jaeger + DuckDB cold query
./scripts/demo_real_jaeger.sh

# Helm umbrella stack (Workers + HA Leader + HPA + ServiceMonitor)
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

## Links & Docs

- **Docs & Migration Site:** [Hallow Docs, Cribl/Vector Guides & Sizing Calculator](https://surya-koritala.github.io/Hallow/) · [JSON Schema](docs/schema/hallow-config.schema.json) · [Compatibility Policy](docs/COMPATIBILITY_POLICY.md)
- **Configuration:** [`deploy/hallow.example.toml`](deploy/hallow.example.toml) · [RFC-0001: Slab Arena](docs/rfcs/0001-arena-and-wire-scanner.md) · [ADR-0002: Iceberg REST](docs/adr/0002-iceberg-rest-catalog.md)
- **Live Verification:** `./scripts/check.sh` (`>=95%` coverage) · [`v0.17` Live Vendor & AWS E2E Report](benchmarks/results/v0.17-live-ecosystem-and-aws-e2e.md) · CI runs live ClickHouse, Loki, Redis & S3 HA containers on every PR
- **Project:** [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE) (free under $100M yearly revenue, commercial license above that)
