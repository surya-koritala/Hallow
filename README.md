<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hallow-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hallow-banner-light.svg" />
    <img alt="Hallow" src="docs/assets/hallow-banner-light.svg" width="280" />
  </picture>
</p>

<p align="center">
  <strong>High-throughput Rust telemetry router for filtering, PII masking, and Parquet archival.</strong>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.27.0-111111.svg" alt="v0.27.0" /></a>
</p>

---

**Hallow** is a single **~21 MiB** Rust telemetry router (`~35 MB` Distroless image) that sits in front of any SIEM, observability backend, or object-storage data lake. The `hallow` crate enforces `#![forbid(unsafe_code)]`; the default build links native C/assembly dependencies via `zstd-sys`, `libmimalloc-sys`, `ring`, and `aws-lc-sys`. It ingests logs, metrics, and traces from 31+ protocols, cuts trace volume up to **95%** via tail sampling (plus cardinality quarantine and Drain log folding), and writes PII-masked Zstd Parquet archives to S3, GCS, or Azure.

### Delivery & Archival Guarantees by Mode

| Subsystem | Default Mode | Behavior & Trade-offs |
| :--- | :--- | :--- |
| **Destinations (`[destinations]`)** | `wal_mode = "off"`, `on_backpressure = "block"` | Without WAL, DLQ, or failover, a batch that exhausts `max_retries` during a downstream outage is dropped, counted in `hallow_dest_dropped_events_total`, and logged (`dest_events_dropped` + startup warning `dest_no_durability_fallback`). Enable `wal_mode = "on_backpressure"` or `"always"` with `wal_sync_mode = "fsync"` for at-least-once disk spooling across outages and crashes. |
| **Cold Archive (`[cold_tap]`)** | `archive_raw = false`, `on_backpressure = "block"` | Masks PII across logs, traces, and metrics (including `raw_otlp_*` columns) before Parquet encoding (`archive_raw = true` is opt-in with startup warning). In `"block"` mode, Hallow pushes back on HTTP (`429`), gRPC (`RESOURCE_EXHAUSTED`), and TCP senders when full and spools failed S3/GCS/Azure uploads to `spool_dir`; **without `spool_dir`, `"block"` mode pushes back on all ingestion during an S3/GCS/Azure outage until storage recovers**. Opt-in `"drop"` counts lost events in `hallow_cold_tap_dropped_events_total` with rate-limited logs. |
| **Sources (`[sources.*]`)** | TCP/HTTP pushback · UDP & local pull caveats | TCP/stream sources pause socket reads under backpressure (bounded 250 ms shutdown drain logs/counts any leftover events); HTTP push sources return `429`/`503`. UDP/datagram sources cannot push back and count lost events in `hallow_source_backpressure_dropped_events_total` with rate-limited `source_events_dropped` error logs. File, `journald`, `evtx`, and `k8s_events` sources can lose data when the ingestion queue is full. |

---

## Benchmarks

### Sustained Delivered Throughput (60 s+, Verified Delivery)

Two 2-core sustained delivered runs (TCP syslog in → email PII masking → **identical HTTP JSON output format** on both sides, 60 s sustained, median of 3 runs, `0.00%` event loss and `0` PII leaks):
1. **Independent benchmark ([Issue #35](https://github.com/surya-koritala/Hallow/issues/35)):** bare-metal/VM x86_64 Linux 6.12, 2 pinned cores per router, `184.5 B/line`, HTTP NDJSON out.
2. **Local Docker run ([repro script](benchmarks/repro_reviewer_2core_tcp_mask_http.sh) · [raw results & summary](benchmarks/results/raw/reviewer-2core-tcp-mask-http/summary.md)):** local ARM64 Docker (`aarch64 7.0.14-linuxkit`, `cpuset=0,1`, `memory=2g`), `160.0 B/line`, HTTP JSON array out, rotated order, sink-confirmed completion timer.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmarks-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/benchmarks-light.svg" />
    <img alt="Hallow vs Vector Sustained Delivered Benchmarks (Issue #35)" src="docs/assets/benchmarks-light.svg" width="100%" />
  </picture>
</p>

| Run & Environment | Engine | Delivered (ev/s, med) | CPU-s / 1M Events | Peak Memory | Event Loss | Relative vs Vector |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **Independent ([Issue #35](https://github.com/surya-koritala/Hallow/issues/35), x86_64 Linux, 2 cores)** | **Hallow `v0.27.0`** | **347k ev/s** | **4.90 CPU-s/M** | 228 MiB RSS | 0.00% | **1.36×** delivered · **1.39×** less CPU · **1.32× more RAM** |
| **Independent ([Issue #35](https://github.com/surya-koritala/Hallow/issues/35), x86_64 Linux, 2 cores)** | **Vector `0.64.0`** | 255k ev/s | 6.81 CPU-s/M | **173 MiB RSS** | 0.00% | baseline (lower peak RSS) |
| **Local Docker run (ARM64 `linuxkit`, 2 cores · [summary](benchmarks/results/raw/reviewer-2core-tcp-mask-http/summary.md))** | **Hallow `v0.27.0`** | **551k ev/s** (`528k–588k`) | **3.62 CPU-s/M** | **184.1 MiB** cgroup (`141.6 MiB` VmHWM) | 0.00% | **1.30×** delivered · **1.28×** less CPU · `0.83×` cgroup RAM |
| **Local Docker run (ARM64 `linuxkit`, 2 cores · [summary](benchmarks/results/raw/reviewer-2core-tcp-mask-http/summary.md))** | **Vector `0.64.0`** | 424k ev/s (`303k–432k`) | 4.64 CPU-s/M | 222.0 MiB cgroup (`211.7 MiB` VmHWM) | 0.00% | baseline (local Docker run) |

**Where Hallow is worse (trade-offs):**
- **Memory vs Vector:** Hallow used **1.32× more peak RSS** (`228 MiB` vs `173 MiB`) in the independent x86_64 2-core sustained test ([Issue #35](https://github.com/surya-koritala/Hallow/issues/35)), and `332 MiB` vs `299 MiB` in the `v0.15` 14 GiB cgroup run.
- **Footprint vs Fluent Bit:** Fluent Bit has a smaller Linux binary (`~13–15 MiB` vs Hallow's `~21–24 MiB`) and lower idle/edge VmRSS on minimal log forwarding (`34.5 MiB` vs `37.1 MiB` in `v0.23` `MemoryMax=512M`).

**Sustained Soak, Durability & Hardening:**
- **1-Hour 512 MiB Soak (`v0.15`):** `491.0M` events inside `512 MiB` cgroup RAM (`+0.68 MiB/hr` RSS drift, `0` OOMs, `34.55×` Parquet compression).
- **Live Outage & Chaos Recovery:** `2.70M / 2.70M` ClickHouse WAL durability across 6-node AWS chaos soak (`v0.19`); `1.92 s` forced pod `SIGKILL` HA failover on k3s Helm (`v0.25`); zero-downtime rolling upgrade `v0.25 → v0.26` (`4,000 / 4,000` sequenced delivery, `153 ms` leader handoff).
- **Hardening:** `#![forbid(unsafe_code)]` in the `hallow` crate, **160M ASan `libFuzzer` runs** across 16 untrusted parsers (`0` crashes), **95%+ line coverage**, optional Linux `--features io-uring` and `--features fips` (FIPS 140-3).

**Published Competitor Configs & Reproducible Suites:**
- Published reference configs (same HTTP JSON output format on both sides): [`benchmarks/configs/`](benchmarks/configs/README.md) ([`edge/`](benchmarks/configs/edge/), [`mixed/`](benchmarks/configs/mixed/)) · 2-core local Docker repro: [`benchmarks/repro_reviewer_2core_tcp_mask_http.sh`](benchmarks/repro_reviewer_2core_tcp_mask_http.sh) ([raw results](benchmarks/results/raw/reviewer-2core-tcp-mask-http/)).
- Sustained delivered scripts (awaiting AWS run): [`run_mixed_delivered_shootout.sh`](benchmarks/aws/run_mixed_delivered_shootout.sh) · [`run_v023_edge_ram_shootout.sh`](benchmarks/aws/run_v023_edge_ram_shootout.sh) · [`run_k8s_edge_sustained.sh`](benchmarks/aws/run_k8s_edge_sustained.sh) · [`run_crash_wal_durability.sh`](benchmarks/aws/run_crash_wal_durability.sh).

### Short Burst, Ingest Only (Historical Archive)

> [!NOTE]
> The figures below are historical short-burst or ingest-only measurements preserved for reference. They are **not** sustained end-to-end delivered comparisons; see the linked reports for caveats (burst length, format differences, and pre-drain timers).

- **Mixed Pipeline (`v0.15`, 1M-event burst, ~160 B events, ingest only):** Hallow `2.53M ev/s` (`395 ms` burst, `$0.20/TB` ingest-based, `RowBinary` ClickHouse + HEC JSON) vs Vector `784k ev/s` (`$0.63/TB` ingest-based, JSON) vs Cribl `186k ev/s` (`$2.67/TB` ingest-based, JSON) — [report](benchmarks/results/v0.15-aws-mixed-shootout.md).
- **Edge CRI + PII (`v0.23`, 0.25 s burst, pre-readiness timer, OTLP vs JSON):** Hallow `--profile edge` `907.6k ev/s` delivered in `26.7 MiB` cgroup peak (`MemoryMax=512M`, `0` OOMs at `128M`) — [report](benchmarks/results/v0.23-edge-profile-and-enterprise-auth.md) (redesign with `>= 5M` events, first-to-last delivered timing excluding startup, identical NDJSON output, and Fluent Bit native C `parser`+`modify` is ready in [`run_v023_edge_ram_shootout.sh`](benchmarks/aws/run_v023_edge_ram_shootout.sh)).
- **NIC & UDP Ceilings (`v0.19`, `v0.25`):** `14.97M spans/s` (`46.83 Gbps`) OTLP ceiling on `c7gn.4xlarge` ([report](benchmarks/results/v0.19-scale-and-chaos-proof.md)); `1.11M ev/s` `syslog_udp` via 8-ring `io_uring` (`1.77×` Tokio, `-23.8 pp` fewer drops — [report](benchmarks/results/v0.25-k8s-and-udp-proof.md)).

Full historical reports:
[K8s CRD Operator & Cold Alerts (v0.27)](benchmarks/results/v0.27-k8s-operator-and-cold-alerts-proof.md) · [Kafka OAUTH/MSK IAM & Rolling Upgrade (v0.26)](benchmarks/results/v0.26-auth-upgrade-and-windows-proof.md) · [K8s Helm Chaos & UDP `io_uring` (v0.25)](benchmarks/results/v0.25-k8s-and-udp-proof.md) · [`Hallow-QL` v2 & Dist Search (v0.24)](benchmarks/results/v0.24-hallowql-v2-dist-search-cloud-logs-proof.md) · [Edge Profile (v0.23)](benchmarks/results/v0.23-edge-profile-and-enterprise-auth.md) · [4-Agent Edge (v0.22)](benchmarks/results/v0.22-edge-shootout-and-trisignal-proof.md) · [Cold Search & Metrics (v0.21)](benchmarks/results/v0.21-search-test-cribl-metrics-proof.md) · [Scale & Chaos (v0.19)](benchmarks/results/v0.19-scale-and-chaos-proof.md) · [Mixed & 1-Hr Soak (v0.15)](benchmarks/results/v0.15-aws-mixed-shootout.md) · [3-Way Fan-Out](benchmarks/results/v0.9-destinations-shootout.md) · [Sources](benchmarks/results/v0.8-sources-shootout.md) · [PII & Transforms](benchmarks/results/v0.7-transform-shootout.md) · [OOM Storm](benchmarks/results/v0.1-aws-shootout.md)

---

### Capabilities

| Layer | Built-In Support |
| :--- | :--- |
| **Sources (31+)** | OTLP (gRPC, HTTP Protobuf & JSON), Prometheus Pull Scraper (K8s Pod Discovery + OpenMetrics), Host Metrics (`/proc`), Linux `systemd-journald`, K8s Events, CRI/Docker Container Log Tailer, Unix Domain Socket (`SOCK_STREAM`/`SOCK_DGRAM`), Syslog (UDP/TCP/TLS), Splunk HEC & S2S v3/v4, Datadog, Elastic Beats (Lumberjack v2) & `_bulk`, Fluentd/Fluent Bit (MessagePack), Loki, PromRW (Snappy), StatsD/DogStatsD, InfluxDB Line, Graphite, NetFlow/IPFIX, GELF, SNMP Traps, Kafka/Redpanda (+ Avro & SASL `SCRAM-SHA-256`/`512`, `OAUTHBEARER`, `AWS_MSK_IAM`), NATS JetStream, AWS CloudWatch Logs, Kinesis & S3+SQS, GCP Pub/Sub, Azure Event Hubs, Windows WEF XML & native binary `.evtx`, 10 SaaS REST Collectors (`Okta`, `CrowdStrike`, `M365`, `GitHub`, `Wiz`, `Cloudflare`, ...). |
| **Transform & Firewall** | Zero-alloc `EventTape` (JSON, KV, CSV, Syslog, CEF, LEEF, XML, multiline), compiled **`Hallow-QL` v2** (**105** builtins, `if`/`? :`/`in`, IPv4/IPv6 CIDR, URL, UA, JSON/KV, crypto, dates), OCSF/ECS/CIM presets, stateful `window_aggregate` & `correlate`, compiled OTLP `[metric_transforms]` (drop/keep/rename/relabel/downsample), single-pass PII firewall (Mask, SHA-256, NIST FF1 FPE), `GeoIP2` MMDB / IOC / K8s / Cloud / Async Redis & HTTP enrichment, tail sampling, HLL cardinality firewall, SIMD Drain log folding. |
| **Destinations & Lakes (30+)** | ClickHouse (`ArrowStream`, `RowBinary` & `JSONEachRow`), OTLP (`otlp_grpc` HTTP/2 & `otlp_http`), OpenSearch & AWS CloudWatch Logs (native AWS SigV4 + IRSA/IMDSv2/ECS IAM chain), GCP Cloud Logging (auto Metadata OAuth2), Azure Monitor DCR (auto IMDS OAuth2), Elasticsearch, Splunk (HEC & S2S), Datadog (Logs & Series), Grafana Loki, Prometheus Remote Write, Kafka/Redpanda (`RecordBatch v2` Zstd, SASL `PLAIN`/`SCRAM-SHA-256`/`512`/`OAUTHBEARER`/`AWS_MSK_IAM` + TLS/mTLS), NATS, Kinesis, Pub/Sub, Event Hubs, Syslog, Snowflake, BigQuery, Microsoft Sentinel, LogScale, Google SecOps, Slack, PagerDuty, Webhooks (all with `HTTP_PROXY`/`HTTPS_PROXY`/`CONNECT` tunnel support), Tri-Signal S3/GCS/Azure Zstd Parquet + Iceberg REST + **Distributed Pipe Cold Lake Search (`hallow search --query`)** + `hallow replay`. |
| **Control Plane & Ops** | Embedded SolidJS Web Console (`:9090` standalone / `:9095` `hallow leader`, mobile drawer), Distributed Pipe Lake Search + **Scheduled Cold-Lake Alerts** (Webhook/Slack/PagerDuty) + Saved Queries + CSV/JSON Export & SVG Timechart, **Kubernetes CRD Operator (`hallow operator`, `HallowPipeline`/`HallowSource`/`HallowDestination`)**, **OpenTelemetry OpAMP** server (`POST /v1/opamp`) & Fleet tab, in-browser `hallow test` runner (`POST /api/v1/test`), Visual Pipeline Builder, 8 1-click Solution Packs, Live SSE Capture & Before/After Preview, Active-Standby HA Leader (object-store CAS), Canary rollouts & 1-click Rollback, GitOps sync, RBAC + OIDC/SAML 2.0/mTLS X.509, hash-chained audit log, Vault/AWS SM/KMS/K8s secrets, zero-downtime hot-reload, `hallow doctor`, `hallow test`, `hallow migrate` (`cribl`/`vector`/`otel`/`fluent-bit`), Helm umbrella stack, Windows Service installer & Grafana dashboard. |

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
- **Configuration:** [`deploy/hallow.example.toml`](deploy/hallow.example.toml) · [Published Benchmark Configs](benchmarks/configs/README.md) · [RFC-0001: Slab Arena](docs/rfcs/0001-arena-and-wire-scanner.md) · [ADR-0002: Iceberg REST](docs/adr/0002-iceberg-rest-catalog.md)
- **Live Verification:** `./scripts/check.sh` (`>=95%` coverage) · [`v0.17` Live Vendor & AWS E2E Report](benchmarks/results/v0.17-live-ecosystem-and-aws-e2e.md) · CI runs live ClickHouse, Loki, Redis & S3 HA containers on every PR
- **Project:** [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache-2.0 License](LICENSE)
