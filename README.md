<p align="center">
  <a href="https://hallow.to/benchmarks/"><img alt="Hallow delivers 16 million logs a second on two CPU cores over a 50 Gbps network, with its own network layer, and Vector 1.04 million. The normal download delivers 11,335,677 a second on one machine. With the same job, Fluent Bit delivers 878,014, Vector 784,399 and the OpenTelemetry Collector 309,069. On Kubernetes logs Hallow delivers 3,494,738 a second, 32 times the speed of Vector. A million of these logs take 1.1 seconds of CPU time, against 14.2 for Fluent Bit, 17.8 for the OpenTelemetry Collector and 35.2 for Vector. At full speed Hallow uses 63 MB of memory, Vector 162, Fluent Bit 260 and the OpenTelemetry Collector 366. In one hour it moved 4.8 billion logs and lost none." src="docs/assets/speed.svg" width="100%" /></a>
</p>

<p align="center">
  <strong>Ultra-fast telemetry router that cuts observability &amp; SIEM bills up to 95%.</strong>
</p>

<p align="center">
  <a href="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml"><img src="https://github.com/surya-koritala/Hallow/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSING.md"><img src="https://img.shields.io/badge/license-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.97%2B-orange.svg" alt="Rust 1.97+" />
  <img src="https://img.shields.io/badge/unsafe-forbidden-brightgreen.svg" alt="#![forbid(unsafe_code)]" />
  <a href="https://github.com/surya-koritala/Hallow/releases"><img src="https://img.shields.io/badge/release-v0.29.0-111111.svg" alt="v0.29.0" /></a>
</p>

<p align="center">
  <a href="https://hallow.to/install/">Install</a> &nbsp;&nbsp;
  <a href="https://hallow.to/docs/">Docs</a> &nbsp;&nbsp;
  <a href="https://hallow.to/benchmarks/">Benchmarks</a> &nbsp;&nbsp;
  <a href="https://hallow.to/">Website</a>
</p>

```bash
curl -fsSL https://hallow.to/install.sh | sh
```

---

**Hallow** is an open source telemetry router written in Rust. It is a single **51 MiB** program that sits in front of any SIEM, observability vendor, or data lake. It ingests logs, metrics, and traces from any source, cuts hot vendor spend up to **95%** without losing a single error, and archives **100%** of raw telemetry to Zstd Parquet on S3, GCS, or Azure.

### Why Hallow

| Metric | Verified Result |
| :--- | :--- |
| **Speed** | **11.3M syslog messages/s** on two cores: Fluent Bit `5.2.2` delivers 878k, Vector `0.64.0` 784k and OTel Collector `0.167.0` 309k with the same job. **16.0M/s** with our own network layer, an experiment that is off by default. **3.49M logs/s** from Kubernetes files on 8 cores: Vector delivers 110k, Fluent Bit 75k and OTel Collector 66k. [All results](https://hallow.to/benchmarks/). |
| **Bounded Memory & Durability** | **0 B** steady-state hot-path allocations; **491M-event 1-hr soak** inside `512 MiB` RAM (`+0.68 MiB/hr` drift, `0` OOMs). Verified live on **k3s Kubernetes Helm** (`1.92 s` forced pod `SIGKILL` HA failover), **zero-downtime rolling upgrades** (`v0.25 → v0.26`: `100.0%` sequenced delivery, `153 ms` leader handoff, `0` drops), & 6-node AWS chaos soak (**`2.70M / 2.70M`** ClickHouse WAL durability). |
| **Telemetry Volume Firewall** | **90–95%** trace cut with **100% error & slow recall** + exact RED metrics; **99.89%** metric cardinality quarantine; only new logs for the tools that bill by volume, all of them in your archive (`only_new`); single-pass PII redaction (Mask, SHA-256, NIST FF1 FPE). |
| **Hardening & Safety** | `#![forbid(unsafe_code)]`, **160M ASan fuzz executions** across 16 untrusted parsers (`0` crashes), **95%+ line coverage**, optional Linux `--features io-uring` and `--features fips` (FIPS 140-3). |

---

### Capabilities

| Layer | Built-In Support |
| :--- | :--- |
| **Sources (31+)** | OTLP (gRPC, HTTP Protobuf & JSON), Prometheus Pull Scraper (K8s Pod Discovery + OpenMetrics), Host Metrics (`/proc`), Linux `systemd-journald`, K8s Events, CRI/Docker Container Log Tailer, Unix Domain Socket (`SOCK_STREAM`/`SOCK_DGRAM`), Syslog (UDP/TCP/TLS), Splunk HEC & S2S v3/v4, Datadog, Elastic Beats (Lumberjack v2) & `_bulk`, Fluentd/Fluent Bit (MessagePack), Loki, PromRW (Snappy), StatsD/DogStatsD, InfluxDB Line, Graphite, NetFlow/IPFIX, GELF, SNMP Traps, Kafka/Redpanda (+ Avro & SASL `SCRAM-SHA-256`/`512`, `OAUTHBEARER`, `AWS_MSK_IAM`), NATS JetStream, AWS CloudWatch Logs, Kinesis & S3+SQS, GCP Pub/Sub, Azure Event Hubs, Windows WEF XML & native binary `.evtx`, 10 SaaS REST Collectors (`Okta`, `CrowdStrike`, `M365`, `GitHub`, `Wiz`, `Cloudflare`, ...). |
| **Transform & Firewall** | Zero-alloc `EventTape` (JSON, KV, CSV, Syslog, CEF, LEEF, XML, multiline), compiled **`Hallow-QL` v2** (**105** builtins, `if`/`? :`/`in`, IPv4/IPv6 CIDR, URL, UA, JSON/KV, crypto, dates), OCSF/ECS/CIM presets, stateful `window_aggregate` & `correlate`, compiled OTLP `[metric_transforms]` (drop/keep/rename/relabel/downsample), single-pass PII firewall, `GeoIP2` MMDB / IOC / K8s / Cloud / Async Redis & HTTP enrichment, tail sampling, HLL cardinality firewall. |
| **Destinations & Lakes (30+)** | ClickHouse (`ArrowStream`, `RowBinary` & `JSONEachRow`), OTLP (`otlp_grpc` HTTP/2 & `otlp_http`), OpenSearch & AWS CloudWatch Logs (native AWS SigV4 + IRSA/IMDSv2/ECS IAM chain), GCP Cloud Logging (auto Metadata OAuth2), Azure Monitor DCR (auto IMDS OAuth2), Elasticsearch, Splunk (HEC & S2S), Datadog (Logs & Series), Grafana Loki, Prometheus Remote Write, Kafka/Redpanda (`RecordBatch v2` Zstd, SASL `PLAIN`/`SCRAM-SHA-256`/`512`/`OAUTHBEARER`/`AWS_MSK_IAM` + TLS/mTLS), NATS, Kinesis, Data Firehose, SQS, Pub/Sub, Event Hubs, Redis, Postgres, JSON files in S3/GCS/Azure/MinIO, Syslog, Snowflake, BigQuery, Microsoft Sentinel, LogScale, Google SecOps, Slack, PagerDuty, Webhooks (all with `HTTP_PROXY`/`HTTPS_PROXY`/`CONNECT` tunnel support), Tri-Signal S3/GCS/Azure Zstd Parquet + Iceberg REST + **Distributed Pipe Cold Lake Search (`hallow search --query`)** + `hallow replay`. |
| **Control Plane & Ops** | Embedded SolidJS Web Console (`:9090` standalone / `:9095` `hallow leader`, mobile drawer), Distributed Pipe Lake Search + **Scheduled Cold-Lake Alerts** (Webhook/Slack/PagerDuty) + Saved Queries + CSV/JSON Export & SVG Timechart, **Kubernetes CRD Operator (`hallow operator`, `HallowPipeline`/`HallowSource`/`HallowDestination`)**, **OpenTelemetry OpAMP** server (`POST /v1/opamp`) & Fleet tab, in-browser `hallow test` runner (`POST /api/v1/test`), Visual Pipeline Builder, 8 1-click Solution Packs, Live SSE Capture & Before/After Preview, Active-Standby HA Leader (object-store CAS), Canary rollouts & 1-click Rollback, GitOps sync, RBAC with access tokens, JWT or client certificates, hash-chained audit log, AWS SM/KMS/K8s secrets, zero-downtime hot-reload, `hallow doctor`, `hallow test`, `hallow migrate` (`cribl`/`vector`/`otel`/`fluent-bit`), Helm umbrella stack, Windows Service installer & Grafana dashboard. |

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

December 2026. Logs are counted where they arrive, and each number is the middle of three runs.

**Kubernetes log files**, one AWS `c7gd.2xlarge` (8 cores), 512 MB memory limit, personal data masked:

| | Logs per second | Memory | CPU seconds per 1M logs |
| :--- | ---: | ---: | ---: |
| **Hallow 0.28.4** | **3,494,738** | 48 MB | 1.1 |
| Vector 0.64.0 | 109,790 | 334 MB | 35.2 |
| Fluent Bit 5.2.2 | 74,868 | 43 MB | 14.2 |
| OpenTelemetry Collector 0.167.0 | 66,027 | 227 MB | 17.8 |

**Syslog**, messages per second on two cores of an AWS `c7a.4xlarge`, email addresses masked, 60 seconds, no message lost:

| Message size | Hallow 0.29.0 | Fluent Bit 5.2.2 | Vector 0.64.0 | OpenTelemetry Collector 0.167.0 |
| :--- | ---: | ---: | ---: | ---: |
| 160 bytes | **11,335,677** | 878,014 | 784,399 | 309,069 |
| 1 KB | **3,445,890** | – | 443,652 | 70,389 |
| 3 KB | **1,266,952** | – | 254,246 | 25,224 |

At 1 KB and 3 KB Fluent Bit did not deliver every message at full speed, so it has no number there. The script and all settings are in [`benchmarks/syslog-race`](benchmarks/syslog-race).

**Our own network layer (experiment).** Hallow can take packets straight from the network card, without the network code of Linux. Over a 50 Gbps network it delivered **16.0 million** logs of 160 bytes per second on two cores, and Vector delivered 1.04 million. It is in the Linux downloads and off by default. How to turn it on, its limits and all results: [`benchmarks/network-layer`](benchmarks/network-layer).

**Crash test** (`v0.28.0`) with the disk queue always on: the process was killed three times, and all 2,405,600 confirmed logs arrived.

These numbers use the direct path, which is on by default. Steps that have to remember earlier logs take the normal path, which is slower: 693,000 logs per second at 160 bytes with `v0.28.0`. The [benchmarks page](https://hallow.to/benchmarks/) shows both, along with a case where Vector is faster. Scripts are in [`benchmarks/aws`](benchmarks/aws), and reports for older versions in [`benchmarks/results`](benchmarks/results).

---

## Quickstart

### Binary (Linux amd64/arm64, macOS arm64, Windows amd64)
```bash
curl -fsSL https://hallow.to/install.sh | sh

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
helm install hallow oci://ghcr.io/surya-koritala/charts/hallow --version 0.29.0 \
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

- **Docs:** [Quickstart](https://hallow.to/docs/quickstart/) · [All settings](https://hallow.to/docs/settings/) · [Move from Vector, Cribl, OTel or Fluent Bit](https://hallow.to/docs/migrate/) · [Sizing](https://hallow.to/docs/sizing/) · [Articles](https://hallow.to/articles/) · [JSON Schema](docs/schema/hallow-config.schema.json) · [Compatibility Policy](docs/COMPATIBILITY_POLICY.md)
- **Configuration:** [`deploy/hallow.example.toml`](deploy/hallow.example.toml) · [RFC-0001: Slab Arena](docs/rfcs/0001-arena-and-wire-scanner.md) · [ADR-0002: Iceberg REST](docs/adr/0002-iceberg-rest-catalog.md)
- **Live Verification:** `./scripts/check.sh` (`>=95%` coverage) · [`v0.17` Live Vendor & AWS E2E Report](benchmarks/results/v0.17-live-ecosystem-and-aws-e2e.md) · CI runs live ClickHouse, Loki, Redis & S3 HA containers on every PR
- **Project:** [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

---

## License

The router is open source under the [Apache License 2.0](LICENSE), for every company. That covers every source, destination and rule, search, the web console and the Kubernetes operator.

The leader, which manages many machines, is in [`src/enterprise`](src/enterprise) and has [its own license](src/enterprise/LICENSE). It is free for companies up to US $100M in yearly revenue. Larger companies get a 90-day free trial and then need a commercial license. [Questions and answers](LICENSING.md)
