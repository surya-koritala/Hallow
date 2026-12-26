<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hallow-banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/hallow-banner-light.svg" />
    <img alt="Hallow" src="docs/assets/hallow-banner-light.svg" width="280" />
  </picture>
</p>

<p align="center">
  <strong>Telemetry router in Rust that cuts observability &amp; SIEM bills up to 95%.</strong>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.27.0-111111.svg" alt="v0.27.0" /></a>
</p>

---

**Hallow** is a single **~21 MiB** Rust telemetry router (`#![forbid(unsafe_code)]` in the `hallow` crate; default build links C/assembly dependencies via `zstd-sys`, `libmimalloc-sys`, and `ring`; `~35 MB` Distroless image) that sits in front of any SIEM, observability vendor, or data lake. It ingests logs, metrics, and traces from 31+ protocols, cuts hot vendor spend up to **95%** while keeping error/slow traces, and archives **PII-masked** telemetry by default to Zstd Parquet on S3, GCS, or Azure (`cold_tap.on_full = "block"` pushes back on HTTP/gRPC/TCP senders; UDP cannot push back and counts drops explicitly).

---

## Sustained Delivered Benchmarks (`>= 60 s`, Median of 3)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/benchmarks-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/benchmarks-light.svg" />
    <img alt="Hallow vs Vector 0.64.0 2-Core 60s Sustained Delivered Benchmark" src="docs/assets/benchmarks-light.svg" width="100%" />
  </picture>
</p>

**Workload:** TCP RFC 5424 syslog in (`160.0 B` measured avg, 8 conns) → mask emails (`0` leaks verified on sink) → HTTP JSON array out (`compression = none`, identical HTTP sink on separate pinned cores). **2 pinned ARM64 cores** (`cpuset=0,1`, `memory=2g`, swap disabled, Linux `7.0.14-linuxkit`), **60 s sustained × 3 repeats** in rotated order. Clock stops **only** when the sink confirms 100% of sent events arrived (`50 ms` polling; direct sink check `4.27M ev/s`, sink CPU `13.6–17.9%`, loadgen CPU `0.8–1.0%`).

| Tool (`cpuset=0,1`, 60 s × 3) | Delivered (ev/s, med [min..max]) | Delivered (MB/s) | Worst Loss | Email Leaks | CPU-s / 1M ev | Peak Cgroup RAM | Peak VmHWM |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Hallow `0.27.0`** (`arena.enabled = false`) | **550,925** `[528k..588k]` | **88.2** | **0** | **0** | **3.62** | **184.1 MiB** | **141.6 MiB** |
| **Vector `0.64.0`** | 424,087 `[303k..432k]` | 67.8 | 0 | 0 | 4.64 | 222.0 MiB | 211.7 MiB |

- **Reproduce & inspect raw files:** [`benchmarks/repro_reviewer_2core_tcp_mask_http.sh`](benchmarks/repro_reviewer_2core_tcp_mask_http.sh) · [`raw median-of-3 report & configs`](benchmarks/results/raw/reviewer-2core-tcp-mask-http/summary.md)
- **Other sustained (`>= 60 s`) proofs:**
  - **1-Hour Mixed Soak (`c7g.2xlarge`, `MemoryMax=512M`):** `490.97M` events over `3,609 s` (`+0.68 MiB/hr` RSS drift, `0` OOMs, `34.55×` Parquet compression) — [`v0.15 soak`](benchmarks/results/v0.15-aws-mixed-shootout.md).
  - **60 s Slow-Archive Durability (`tests/cold_parquet_e2e.rs`):** `on_full = "block"`: `19,465` accepted == `19,465` archived (`0` drops, `9,337` HTTP `429` pushbacks); `on_full = "drop"`: `1,293,080` accepted == `19,540` archived + `1,273,540` counted drops.
  - **6-Node AWS Chaos Soak (`900 s`):** `2,695,100 / 2,695,100` ClickHouse WAL durability across `SIGKILL` (`3.40 s` S3 HA leader failover, `0` PII leaks) — [`v0.19 chaos`](benchmarks/results/v0.19-scale-and-chaos-proof.md).

### Where Hallow Is Worse & Known Trade-Offs

- **Memory with default trace arena enabled:** Hallow's default config enables `[arena] max_trace_mem = "256MiB"`, pre-allocating a fixed trace slab even on log-only workloads. In our AWS `v0.15` `14 GiB` cgroup test, **Vector `0.64.0` used less peak RAM (`299.0 MiB` vs Hallow `332.0 MiB`) and lower HEC p99 latency (`18.6 ms` vs `21.0 ms`)**. Set `[arena] enabled = false` (as in the 2-core config above) or `--profile edge` for log-only deployments.
- **Edge VmRSS & binary size vs Fluent Bit:** In our `v0.23` `512 MiB` CRI edge run, **Fluent Bit `v3.2.10` had lower peak VmRSS (`34.5 MiB` vs Hallow `--profile edge` `37.1 MiB`)** and a smaller binary (`10.1 MiB` vs `~21–24 MiB`).
- **Native C/assembly dependencies:** The default build links `zstd-sys`, `libmimalloc-sys`, and `ring`; `#![forbid(unsafe_code)]` applies to the `hallow` crate itself.
- **Default destination & UDP drop behavior:** Destinations default to `wal_mode = "off"` (batches drop after retries with `hallow_dest_dropped_events_total` and a startup warning unless `wal_mode`, `dlq_uri`, or `failover_to` is configured). UDP sources cannot push back under backpressure and count drops in `hallow_source_backpressure_dropped_events_total`.

---

### Short Burst, Ingest Only

The historical AWS EC2 numbers below were **short bursts** (`< 1 s` to `15 s`) and/or **ingest-only** (measured before sink delivery confirmation). Comparative multipliers against Vector, Cribl, and Fluent Bit are omitted here until the sustained (`>= 60 s`, median of 3–5, delivered) AWS EC2 suites run.

| Workload (Historical Short Burst / Ingest Only) | Measured Result | Caveat | Report |
| :--- | :--- | :--- | :--- |
| **OTLP HTTP/gRPC 50G NIC Ceiling (`2× c7gn.4xlarge`)** | `14.97M spans/s` (`46.83 Gbps`, `$0.047/TB`) | Short burst (`16M` spans, ~1.07 s) | [`v0.19 ceiling`](benchmarks/results/v0.19-scale-and-chaos-proof.md) |
| **Mixed Syslog+HEC+PII (`2× c7g.2xlarge`)** | `2.53M ev/s` (`$0.20/TB` ingest-based) | **Ingest only**, 1M-event burst (`395 ms`), ~160 B events, `RowBinary` vs JSON | [`v0.15 mixed`](benchmarks/results/v0.15-aws-mixed-shootout.md) |
| **Kubernetes CRI+PII Edge (`2× c7g.2xlarge`, `--profile edge`)** | `907.6k ev/s` delivered (`26.7 MiB` cgroup peak) | **0.25 s burst**, `t0` before `systemd-run`, Lua-only Fluent Bit; multiplier retracted pending `>= 60 s` rerun | [`v0.23 edge`](benchmarks/results/v0.23-edge-profile-and-enterprise-auth.md) |
| **Multi-Ring `io_uring` `syslog_udp` (`2× c7g.2xlarge`)** | `1.11M ev/s` (`-23.8 pp` fewer drops vs Tokio) | Short UDP burst (`--features io-uring`) | [`v0.25 udp`](benchmarks/results/v0.25-k8s-and-udp-proof.md) |

---

### Capabilities

| Layer | Built-In Support |
| :--- | :--- |
| **Sources (31+)** | OTLP (gRPC, HTTP Protobuf & JSON), Prometheus Pull Scraper (K8s Pod Discovery + OpenMetrics), Host Metrics (`/proc`), Linux `systemd-journald`, K8s Events, CRI/Docker Container Log Tailer, Unix Domain Socket (`SOCK_STREAM`/`SOCK_DGRAM`), Syslog (UDP/TCP/TLS), Splunk HEC & S2S v3/v4, Datadog, Elastic Beats (Lumberjack v2) & `_bulk`, Fluentd/Fluent Bit (MessagePack), Loki, PromRW (Snappy), StatsD/DogStatsD, InfluxDB Line, Graphite, NetFlow/IPFIX, GELF, SNMP Traps, Kafka/Redpanda (+ Avro & SASL `SCRAM-SHA-256`/`512`, `OAUTHBEARER`, `AWS_MSK_IAM`), NATS JetStream, AWS CloudWatch Logs, Kinesis & S3+SQS, GCP Pub/Sub, Azure Event Hubs, Windows WEF XML & native binary `.evtx`, 10 SaaS REST Collectors (`Okta`, `CrowdStrike`, `M365`, `GitHub`, `Wiz`, `Cloudflare`, ...). |
| **Transform & Firewall** | Reusable `EventTape` (JSON, KV, CSV, Syslog, CEF, LEEF, XML, multiline), compiled **`Hallow-QL` v2** (**105** builtins, `if`/`? :`/`in`, IPv4/IPv6 CIDR, URL, UA, JSON/KV, crypto, dates), OCSF/ECS/CIM presets, stateful `window_aggregate` & `correlate`, compiled OTLP `[metric_transforms]` (drop/keep/rename/relabel/downsample), single-pass PII firewall (applied before cold archival by default), `GeoIP2` MMDB / IOC / K8s / Cloud / Async Redis & HTTP enrichment, tail sampling, HLL cardinality firewall, SIMD Drain log folding. |
| **Destinations & Lakes (30+)** | ClickHouse (`ArrowStream`, `RowBinary` & `JSONEachRow`), OTLP (`otlp_grpc` HTTP/2 & `otlp_http`), OpenSearch & AWS CloudWatch Logs (native AWS SigV4 + IRSA/IMDSv2/ECS IAM chain), GCP Cloud Logging (auto Metadata OAuth2), Azure Monitor DCR (auto IMDS OAuth2), Elasticsearch, Splunk (HEC & S2S), Datadog (Logs & Series), Grafana Loki, Prometheus Remote Write, Kafka/Redpanda (`RecordBatch v2` Zstd, SASL `PLAIN`/`SCRAM-SHA-256`/`512`/`OAUTHBEARER`/`AWS_MSK_IAM` + TLS/mTLS), NATS, Kinesis, Pub/Sub, Event Hubs, Syslog, Snowflake, BigQuery, Microsoft Sentinel, LogScale, Google SecOps, Slack, PagerDuty, Webhooks (all with `HTTP_PROXY`/`HTTPS_PROXY`/`CONNECT` tunnel support), Tri-Signal S3/GCS/Azure Zstd Parquet (`on_full = "block"` + `spool_dir`) + **Distributed Pipe Cold Lake Search (`hallow search --query`)** + `hallow replay`. |
| **Control Plane & Ops** | Embedded SolidJS Web Console (`:9090` standalone / `:9095` `hallow leader`, mobile drawer), Distributed Pipe Lake Search + **Scheduled Cold-Lake Alerts** (Webhook/Slack/PagerDuty) + Saved Queries + CSV/JSON Export & SVG Timechart, **Kubernetes CRD Operator (`hallow operator`, `HallowPipeline`/`HallowSource`/`HallowDestination`)**, **OpenTelemetry OpAMP** server (`POST /v1/opamp`) & Fleet tab, in-browser `hallow test` runner (`POST /api/v1/test`), Visual Pipeline Builder, 8 1-click Solution Packs, Live SSE Capture & Before/After Preview, Active-Standby HA Leader (object-store CAS), Canary rollouts & 1-click Rollback, GitOps sync, RBAC + OIDC/SAML 2.0/mTLS X.509, hash-chained audit log, Vault/AWS SM/KMS/K8s secrets, zero-downtime hot-reload, `hallow doctor`, `hallow test`, `hallow migrate` (`cribl`/`vector`/`otel`/`fluent-bit`), Helm umbrella stack, Windows Service installer & Grafana dashboard. |
| **Hardening & Safety** | `#![forbid(unsafe_code)]` in `hallow` crate, **160M ASan fuzz executions** across 16 untrusted parsers (`0` crashes), **95%+ line coverage**, optional Linux `--features io-uring` and `--features fips` (FIPS 140-3). |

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
- **Configuration:** [`deploy/hallow.example.toml`](deploy/hallow.example.toml) · [RFC-0001: Slab Arena](docs/rfcs/0001-arena-and-wire-scanner.md) · [ADR-0002: Iceberg REST](docs/adr/0002-iceberg-rest-catalog.md)
- **All Reports:** [`2-Core 60s Sustained Delivered`](benchmarks/results/raw/reviewer-2core-tcp-mask-http/summary.md) · [`v0.27 Operator & Alerts`](benchmarks/results/v0.27-k8s-operator-and-cold-alerts-proof.md) · [`v0.26 Auth & Upgrade`](benchmarks/results/v0.26-auth-upgrade-and-windows-proof.md) · [`v0.25 K8s & UDP`](benchmarks/results/v0.25-k8s-and-udp-proof.md) · [`v0.24 Hallow-QL v2`](benchmarks/results/v0.24-hallowql-v2-dist-search-cloud-logs-proof.md) · [`v0.23 Edge (burst retracted)`](benchmarks/results/v0.23-edge-profile-and-enterprise-auth.md) · [`v0.19 Ceiling & Chaos`](benchmarks/results/v0.19-scale-and-chaos-proof.md) · [`v0.17 Live AWS & Vendor E2E`](benchmarks/results/v0.17-live-ecosystem-and-aws-e2e.md) · [`v0.15 Mixed & 1-Hr Soak`](benchmarks/results/v0.15-aws-mixed-shootout.md)
- **Project:** [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Apache-2.0 License](LICENSE)
