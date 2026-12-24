# Changelog

All notable changes to **Hallow** are documented in this file.

## [0.14.0] - 2026-12-24
### Added
- **Pure-Rust SAML 2.0 SSO & mTLS X.509 Client-Certificate RBAC:** Native Service Provider metadata (`GET /api/v1/auth/saml/metadata`), Deflate-compressed `HTTP-Redirect` login (`GET /api/v1/auth/saml/login`), and RSA-SHA256 XML-DSig ACS verification (`POST /api/v1/auth/saml/acs`) minting group-mapped RBAC session JWTs; plus native inbound HTTPS/mTLS on `hallow leader` (`server_tls`) with pure-Rust ASN.1 DER extraction of client certificate `CN`, `OU`, and `SPIFFE` SAN URIs (`[[auth.mtls_rules]]`).
- **Kubernetes Secrets & AWS KMS Resolvers:** Extended `SecretsResolver` with `k8s-secret://namespace/name/key` (projected volume mount fast-path + live Kubernetes API Base64 decode) and `aws-kms://[key_id#]ciphertext_b64` (pure-Rust AWS SigV4 `TrentService.Decrypt`), automatically scrubbed by `SecretRedactor`.
- **10 Turnkey SaaS Collector Presets & Live Dry-Run API (`POST /api/v1/collectors/test`):** Added `wiz`, `workday`, and `cloudflare` presets alongside `okta_system_log`, `crowdstrike_falcon`, `m365_entra`, `github_audit`, `palo_alto`, `salesforce`, and `generic_rest`, plus bounded 1-page live dry-run preview (`dry_run_collector`) in both standalone and leader modes.
- **Non-Blocking Async Redis (`RESP2`/`RESP3`) & HTTP JSON Enrichment:** Added `[[lookups.redis]]`, `[[lookups.http]]`, and pipeline steps `enrich_redis` / `enrich_http` backed by a bounded LRU TTL cache, negative caching, circuit breaker, background prefetch pool, and Prometheus `hallow_async_enrich_*` counters.
- **Optional FIPS 140-3 TLS Crypto Profile (`--features fips`):** Switches `rustls` from default pure-Rust `ring` to FIPS 140-3 validated `aws-lc-rs` (`hallow version` & `/api/v1/whoami` report active `crypto_provider`).
- **Embedded Web Console (`v0.14.0`):** 9 turnkey SaaS Collector Wizard cards with brand SVG marks and interactive **Test Collector** live dry-run preview, `enrich_redis`/`enrich_http` stages in the Visual Pipeline Builder, and SAML 2.0 / mTLS / OIDC / crypto provider visibility in Audit & Access.

## [0.13.0] - 2026-12-24
### Added
- **Compiled `Hallow-QL` Expression VM (`eval`) & Bounded JSON Array `unwind`:** Panic-free recursive-descent compiler with 25+ builtins (`lower`, `upper`, `trim`, `substr`, `replace`, linear-time `regex_replace`, `split`, `concat`, `len`, `starts_with`, `ends_with`, `contains`, `base64_encode`/`decode`, `url_decode`, `sha256`, `hmac_sha256`, `json_get`, `int`, `float`, `str`, `coalesce`, `clamp`, `now_ms`, `cidr_match`) plus bounded `unwind` array fan-out directly on `EventTape`.
- **Dynamic Interpolated Routing & Stateful Streaming Operators:** Safe sanitized `${service}`/`${severity}` interpolation for Splunk/Elastic index, ClickHouse table, Kafka/Kinesis topic, and NATS subject; bounded tumbling-window `window_aggregate` (`count`/`sum`/`avg`/`p50`/`p95`/`p99` reservoir sampling with `__overflow__` cap -> OTLP metrics); and bounded LRU/TTL `correlate` multi-event session stitching.
- **OTLP/HTTP JSON, Apache Avro & ClickHouse `RowBinary`:** Full `Content-Type: application/json` OTLP/HTTP transcoder for `/v1/traces`, `/v1/logs`, and `/v1/metrics` (`camelCase` + `snake_case`), pure-Rust Apache Avro binary decoder (`parse_avro` step + Confluent Schema Registry client in `[sources.kafka]` with `value_format = "avro"`), and ClickHouse LEB128 native `RowBinary` encoder (`format = "row_binary"`).
- **5 Additional Enterprise Protocols (Zero New Crates):** Native **NATS / JetStream** source (`[sources.nats]`) and destination (`kind = "nats"`), **InfluxDB Line Protocol & Graphite Plaintext** (`[sources.metrics_line]` + `/write` & `/api/v2/write`), **GELF** (`[sources.gelf]` chunked UDP/TCP/HTTP + `/gelf`), **SNMP Traps v1/v2c** (`[sources.snmp]` ASN.1 BER), and **Windows Event Forwarding (`WEF` / `EVTX` XML & WinRM SOAP)** (`/wef`, `/wsman`).
- **Zero-Downtime Source Hot-Reload (`SourceSupervisor`):** Differential per-source hot-reload across all 18 telemetry sources via `POST /api/v1/config/apply` & `POST /-/reload` with partial `[sources.<name>]` merging so unchanged listeners stay live with zero drops.
- **Embedded Web Console (`v0.13.0`):** 6 new brand-recognized connectors (`NATS` source/sink, `InfluxDB/Graphite`, `GELF`, `SNMP Traps`, `WEF`), ClickHouse `JSONEachRow` vs `RowBinary` selector, **Save & Apply Live** on Source cards, and `eval`/`unwind`/`window_aggregate`/`correlate` stages in the Visual Pipeline Builder.

## [0.12.0] - 2026-12-24
### Added
- **Pure-Rust Elastic Beats / Lumberjack v2 Receiver (`[sources.beats]`):** Native TCP/TLS server supporting Window (`2W`), JSON (`2J`), Key/Value Data (`2D`), bounded zlib-compressed (`2C`) frames with decompression-bomb protection, and mandatory ACK (`2A`) handshakes for Filebeat, Metricbeat, and Winlogbeat.
- **Cloud Streaming Sources & Sinks (Zero C Dependencies):**
  - **AWS Kinesis Data Streams:** Pure-Rust AWS SigV4 JSON-RPC source (`ListShards`, `GetShardIterator`, `GetRecords` with atomic shard sequence checkpoints) and SigV4 `PutRecords` destination (`kind = "kinesis"`).
  - **Google Cloud Pub/Sub:** Pure-Rust OAuth2 Service Account RS256 JWT authentication + token caching, `:pull`/`:acknowledge` source (`[sources.pubsub]`), and `:publish` destination (`kind = "pubsub"`).
  - **Azure Event Hubs:** Native TLS `SASL/PLAIN` Kafka-wire consumer (`[sources.event_hubs]`) and pure-Rust HMAC-SHA256 `SharedAccessSignature` batch JSON sink (`kind = "event_hubs"`).
- **Lock-Free Kubernetes Pod & Cloud Metadata Enrichment:** Background `/api/v1/pods` poller & offline snapshot (`[lookups.k8s]`) + AWS IMDSv2 / GCP / Azure / static metadata cache (`[lookups.cloud_meta]`), exposed as `enrich_k8s` and `enrich_cloud_meta` pipeline steps and in the Visual Pipeline Builder.
- **Pure-Rust HTTPS GitOps Bundle Sync (`[gitops]` in `hallow leader`):** Pull, drift-detect, auto-deploy, and push TOML policy bundles directly over HTTPS against GitHub Contents API, GitLab Repository Files API, or Generic HTTP (`GET /api/v1/gitops/status`, `POST /api/v1/gitops/sync`, `POST /api/v1/gitops/push`) with a live GitOps sync bar in the embedded Fleet Console and 7 new brand-recognized connectors in the Connections Hub.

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
