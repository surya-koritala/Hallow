# Changelog

All notable changes to **Hallow** are documented in this file.

## [0.11.0] - 2026-12-24
### Added
- **Zero-Downtime Hot-Reload for Destination Pools:** Live atomic swap of `[[destinations.destinations]]` and `[[destinations.routes]]` with graceful background drain of superseded pools (`0` dropped events, `0` restarts).
- **Live Config Apply API:** `GET /api/v1/config`, `POST /api/v1/config/apply` (upsert-by-name `merge_destinations` in standalone mode and signed bundle upload + deploy in leader mode), plus `HEAD` support on `/healthz`, `/readyz`, and `/assets/*`.
- **8 Built-In Telemetry Solution Packs (`GET /api/v1/packs`, `POST /api/v1/packs/preview`, `POST /api/v1/packs/install`):** AWS CloudTrail, AWS VPC Flow Logs, Nginx/Envoy Access Logs, Kubernetes Container Logs, Okta OCSF Audit, Palo Alto Firewall, PCI/HIPAA PII Firewall, and OpenTelemetry Noise & Log Fold.
- **Visual Route & Pipeline Builder + Packs Catalog UI:** Bidirectional Visual ↔ TOML editor inside Workbench, Packs catalog page with 1-click live install, and 1-click **Save & Apply Live** in Connection Settings (`57 KB` gzipped total, zero Node.js runtime).

## [0.10.0] - 2026-12-24
### Added
- **Control Plane & Fleet Leader (`hallow leader`):** Multi-node Worker Group orchestration, HMAC-SHA256 signed bundles, unified LCS diffing, deterministic progressive Canary rollouts (`10% -> 25% -> 50% -> 100%`), 1-click Rollback, and Webhook/Slack/PagerDuty alerting.
- **Enterprise Governance:** RBAC (`Viewer`, `Operator`, `Editor`, `Admin`) with Worker Group isolation, pure-Rust OIDC/JWT (`HS256`/`RS256` JWKS via `ring`), tamper-evident SHA-256 hash-chained audit ledger (`/api/v1/audit/verify`), and external secrets resolution (`env://`, `file://`, HashiCorp `vault://`, AWS Secrets Manager `aws-sm://`).
- **Live Capture & Pipeline Preview:** Zero-overhead atomic SSE wire tap (`/api/v1/capture/stream`) and nanosecond stage profiler with Before/After diffs and `$/yr` cost savings (`/api/v1/preview`).
- **Embedded SolidJS + TypeScript Web Console:** Obsidian Instrument design with Inter / SF Pro + JetBrains Mono typography, official inline SVG brand logos across 27 connectors, live `POST /api/v1/connections/test` reachability probe, and syntax-highlighted JSON/TOML/Diff/structured log rendering.

## [0.9.0] - 2026-12-24
### Added
- **19 Pure-Rust Enterprise Destinations:** Splunk HEC & S2S v3, Datadog Logs & Series, Elasticsearch/OpenSearch `_bulk`, Grafana Loki, ClickHouse `JSONEachRow`, Prometheus Remote Write, Kafka/Redpanda (`Produce v3` Zstd/Gzip `RecordBatch v2` + SASL PLAIN), Syslog RFC 5424/6587, Snowflake, BigQuery, Microsoft Sentinel, CrowdStrike LogScale, Google SecOps, Slack, PagerDuty, Custom Webhooks, OTLP HTTP.
- **Multi-Cloud Cold Lakes, DLQ & Replay:** S3 / GCS / Azure Blob lakes (Parquet, NDJSON, CSV, CEF, LEEF, Iceberg REST Catalog), isolated fan-out/weighted/failover pools, Dead-Letter Queues (`POST /-/dlq/replay`), and multi-GB/s cold-to-hot `hallow replay` / `POST /-/replay`.

## [0.8.0] - 2026-12-23
### Added
- **12 Pure-Rust Enterprise Sources:** Syslog UDP/TCP/TLS, Unified HTTP Intake (Splunk HEC, Datadog, Elastic `_bulk`, Loki, Webhooks), Prometheus Remote Write (Snappy), StatsD/DogStatsD, Fluent Forward (MessagePack + ACK), Splunk S2S v3/v4, NetFlow v5/v9 & IPFIX, pure-Rust Kafka/Redpanda Consumer, AWS S3 + SQS puller, Checkpointed Multiline File Tailer, and Scheduled SaaS REST Collectors.

## [0.7.0] - 2026-12-23
### Added
- **Zero-Alloc `EventTape` & Compiled Pipeline Bytecode VM:** JSON, KV/logfmt, CSV, Syslog, CEF, LEEF, XML, Regex/Grok extraction, AutoTimestamp, metrics-from-logs, and OCSF / ECS / Splunk CIM normalization.
- **Single-Pass PII Firewall & Zero-Copy Lookups:** Multi-pattern DFA (`mask`, salted `sha256_hash`, NIST SP 800-38G `ff1_encrypt`, `drop_field`), flat-arena CSV lookups, pure-Rust MaxMind GeoIP2 MMDB reader, and Threat-Intel IOC CIDR/domain matching.

## [0.6.0] - 2026-12-23
### Added
- **Thread-Per-Core Silicon Engine:** Shared-nothing core-pinned shards, kernel `SO_REUSEPORT` multi-accept listeners, `mimalloc v3`, SIMD `zlib-rs` (NEON/AVX2), and reusable Zstd contexts — hitting `12.05M` spans/s on 8-vCPU Graviton3.

## [0.1.0] - [0.5.0] - 2026-12-22
### Added
- Core OOM-proof slab arena tail sampler with 100% error recall and pre-sampling RED metrics, lock-free `AtomicHll` metric cardinality firewall, JSON-aware SIMD Drain log storm folder, Maglev consistent-hash cluster ring, lossless S3 Zstd Parquet cold tap, pure-Rust TLS/mTLS with live cert rotation, CRC-32 disk WAL, and zero-downtime `SIGHUP` / `POST /-/reload`.
