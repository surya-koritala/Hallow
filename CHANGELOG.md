# Changelog

All notable changes to **Hallow** are documented in this file.

## [0.18.0] - 2026-12-25
### Added
- **Supply-Chain Signing, OS Packaging & OCI Helm Charts (`.github/workflows/release.yml`, `deploy/`):** Keyless Cosign signing for multi-arch GHCR Distroless images and all release archives/packages (`.sigstore.json`), GitHub SLSA Build Provenance attestations (`actions/attest-build-provenance`), CycloneDX SBOM (`hallow-v*.cdx.json`), native `.deb` & `.rpm` Linux packages (`deploy/nfpm.yaml`) with hardened `systemd` unit (`deploy/systemd/hallow.service`), OCI Helm chart publishing (`oci://ghcr.io/surya-koritala/charts/hallow`), SHA-256-stamped Homebrew formula (`deploy/homebrew/hallow.rb`), and CI `cargo package --locked` verification.
- **Draft 2020-12 Config JSON Schema & Parity Tests (`docs/schema/hallow-config.schema.json`, `tests/schema_parity.rs`):** Full IDE autocompletion/validation schema covering all 17 `HallowConfig` sections, 19 sources, 23 destination kinds, and 38 transform steps with automated CI parity tests against `deploy/hallow.example.toml` and all 8 built-in Solution Packs.
- **Pure-Rust Config Migration CLI (`src/migrate.rs`, `hallow migrate`):** Converts Vector TOML (including automatic `buffer.type = "disk"` → persistent FIFO WAL), OpenTelemetry Collector YAML (`receivers`/`processors`/`exporters`), and Fluent Bit INI (`[INPUT]`/`[FILTER]`/`[OUTPUT]`) directly into strictly validated `hallow.toml`, plus documented `v0.x` evolution rules in `docs/COMPATIBILITY_POLICY.md`.
- **GitHub Pages Documentation & Migration Site (`docs-site/`, `.github/workflows/docs.yml`):** Editorial static site deployed to `https://surya-koritala.github.io/Hallow/` featuring tabbed multi-OS installation, Cribl Stream & Vector migration guides, an interactive container memory & sizing calculator backed by Hallow's empirical `512 MiB` cgroup rule, CLI/schema reference, `Cmd+K` instant offline search, Light/Dark modes, and the complete verified Proof & Security Ledger.

## [0.17.0] - 2026-12-25
### Added
- **Real-Vendor Sources & Wire Protocol Live E2E (`scripts/live_sources_e2e.sh`):** Live Docker proof across real Elastic Filebeat 8.17 (`Lumberjack v2` zlib → ClickHouse 25.1 `RowBinary` with 0 PII leaks), Fluent Bit 3.2 (`MessagePack Forward` + ACK → OpenSearch 2.18 `_bulk`), OpenTelemetry Collector 0.120 (`OTLP gRPC` + `HTTP Protobuf` + `HTTP JSON`) & Prometheus 3.2 (`Snappy Remote Write`) → Jaeger 2.4 + Grafana Loki 3.3 + VictoriaMetrics 1.110, Redpanda 24.3 + Schema Registry (binary Apache Avro + Snappy `RecordBatch v2` → Kafka Zstd sink), and NATS JetStream 2.11 round-trip.
- **Live Resilience, `SIGKILL` Zero-Loss WAL & Auth E2E (`scripts/live_resilience_and_auth_e2e.sh`):** Real ClickHouse 25.1 `RowBinary` & `JSONEachRow`, `100,000`-event live vendor outage + hard `kill -9` (`SIGKILL`) persistent FIFO disk buffer SQL reconciliation (`100,000/100,000` distinct rows), Redis 7 `enrich_redis` + live outage circuit breaker, 2-node RustFS S3 HA Leader `307` redirect & `SIGKILL` failover, real Dex OIDC `jwks_url` + RSA-SHA256 signed SAML 2.0 XML-DSig & hash-chained audit verification, plus DuckDB S3 Parquet SQL & `hallow replay`.
- **Real Live AWS Cloud Services E2E (`benchmarks/aws/run_live_aws_services_e2e.sh`):** Live AWS (`us-east-2`) proof of AWS Kinesis Data Streams (`PutRecords` → `GetRecords` `500/500`), AWS S3 native `If-Match` HA Leader `SIGKILL` failover (`3,057 ms`) + Cold Zstd Parquet + `hallow replay` (`1,000/1,000`), and live AWS Secrets Manager (`aws-sm://`) + AWS KMS (`aws-kms://`) resolution with zero plaintext leaks and verified zero-leftover cleanup.
- **Permanent GitHub Actions `live-container-e2e` CI Gate (`scripts/ci_live_container_e2e.sh`, `.github/workflows/ci.yml`):** Every PR now runs real ClickHouse 25.1 (`RowBinary` + `SIGKILL` WAL zero-loss test), Grafana Loki 3.3, Redis 7, and RustFS S3 (Parquet replay + 2-node HA failover) containers before merge.
### Fixed
- **Kafka `RecordBatch v2` Snappy Decompression (`src/sources/streaming.rs`):** Added codec `2` (`decompress_kafka_snappy`) supporting both raw Snappy blocks (`rpk`/`franz-go`/`librdkafka`) and Xerial `\x82SNAPPY\x00` chunk framing (`kafka-clients`).
- **AWS Kinesis `x-amz-target` & STS Credentials (`src/sources/cloud_streams.rs`, `src/destinations/http_sinks.rs`):** Fixed target prefix from `AmazonKinesis_20131202.*` to real AWS `Kinesis_20131202.*` and added `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN`/`AWS_REGION` fallback for Kinesis destinations.
- **Live Destination Secret URI Resolution & AWS SigV4 (`src/destinations/router.rs`, `src/control/auth.rs`):** Wired `SecretsResolver` (`aws-sm://`, `aws-kms://`, `vault://`, `k8s-secret://`, `file://`, `env://`) into `DestRuntime` via cached `OnceCell`, added `AWS_REGION`/`AWS_DEFAULT_REGION` fallback, and signed `x-amz-security-token` in canonical AWS SigV4 headers.
- **OIDC `jwks_url` Startup/Periodic Refresh & SAML+OIDC Coexistence (`src/control/fleet.rs`, `src/control/auth.rs`):** Eagerly fetches & refreshes `jwks_url` in `start_leader()`, and reads literal `"role"`/`"groups"` on SAML-minted session JWTs even when OIDC uses custom claim names.
- **Async Enrichment Clock Domain Alignment (`src/server.rs`):** Aligned `process_log_shard_batch` pipeline clock to Unix epoch milliseconds matching `src/async_enrich.rs` TTL expiry & circuit-breaker cooldown recovery.

## [0.16.0] - 2026-12-25
### Added
- **Per-Destination Persistent FIFO Disk Buffers & Circuit Breakers (`src/wal.rs`, `src/destinations/`):** Upgraded `DiskWal` with `peek_oldest_segment`, delivery-confirmed `ack_segment`, `seal_if_nonempty`, and optional `wal_sync_mode = "fsync"`, wired directly into `DestinationRouter` (`wal_max_bytes` up to `64 GiB`, `wal_segment_bytes`, token-bucket `wal_drain_max_bps`, lock-free `Closed`/`Open`/`HalfOpen` circuit breaker, automatic startup recovery + FIFO background drain across vendor outages and `SIGKILL` crashes, plus `hallow_dest_disk_buffer_*` & `hallow_dest_circuit_open` metrics and Grafana panels).
- **Active-Standby HA Control Plane Leader (`src/control/ha.rs`, `src/control/fleet.rs`, Helm):** Zero-new-dependency object-store atomic CAS leader election (`s3://`, `gs://`, `az://`, `file://`), remote group/bundle state replication, `GET /api/v1/ha/status`, standby `307 Temporary Redirect` / `503` write fencing, multi-leader worker failover (`leader_urls`), CLI `--ha-store-uri`/`--ha-node-id`/`--ha-advertise-url`, and multi-replica HA Helm Leader StatefulSet (`< 5s` failover verified live).
- **Live Linux `--features io-uring` Source Wiring & `hallow doctor` CLI (`src/io_uring_transport.rs`, `src/sources/syslog.rs`, `src/sources/wire_protocols.rs`, `src/doctor.rs`):** Wired `[io_uring]` directly into live Syslog UDP/TCP, StatsD UDP/TCP, and NetFlow UDP listeners with Prometheus transport metrics (`hallow_transport_backend`, `hallow_transport_*_total`), and added `hallow doctor [-c ...] [--json]` preflight checks for cgroup memory sizing, storage writability/`tmpfs` hazards, `RLIMIT_MEMLOCK`/`RLIMIT_NOFILE`, TLS cert readability, and secret references.
- **Native Pure-Rust Binary Windows `.evtx` Tailer & Windows x86_64 Release Target (`src/sources/evtx.rs`, `.github/workflows/`):** `#![forbid(unsafe_code)]` binary `ElfFile`/`ElfChnk` + BinXML template/substitution decoder and checkpointed `.evtx` directory/file tailer, native `windows-latest` CI verification job, and `hallow-windows-amd64.zip` release artifacts.
### Fixed
- **Dependabot Rust Toolchain Pin (`.github/dependabot.yml`):** Added explicit `ignore` for `dtolnay/rust-toolchain` so Dependabot updates GitHub Actions cleanly without proposing nonexistent Rust toolchain tags, and updated CI/Release workflow actions to current versions.

## [0.15.0] - 2026-12-25
### Added
- **16-Target Untrusted Parser ASan `libFuzzer` Suite (`160,000,000` Runs, `0` Crashes):** Added 13 new fuzz targets in `fuzz/fuzz_targets/` (`fuzz_syslog_parser`, `fuzz_http_intake_decoders`, `fuzz_splunk_s2s_decoder`, `fuzz_fluent_msgpack`, `fuzz_netflow_ipfix`, `fuzz_prom_rw_snappy`, `fuzz_beats_lumberjack`, `fuzz_event_tape_parsers`, `fuzz_kafka_record_batch`, `fuzz_otlp_json_and_avro`, `fuzz_snmp_and_wef`, `fuzz_pii_and_expr`, `fuzz_auth_jwt_saml`) for 16 total targets verified across 10M runs each on Linux ARM64.
- **Zero-Allocation Hot-Path Counting Allocator Suite (`tests/zero_alloc_hot_path.rs`):** Proves `0` steady-state heap allocations (`0 B`) across `EventTape` parsers/serializers, `PiiFirewall` (clean, Mask, NIST FF1), `DrainLogFolder`, `CardinalityFirewall`, `K8sPodIndex` (`ip`, `pod`, `ns/pod`, `enrich_k8s`), and full compiled `PipelineEngine` + `Hallow-QL`.
- **Opt-In Linux `--features io-uring` Registered-Buffer Transport (`src/io_uring_transport.rs`):** Safe `#![forbid(unsafe_code)]` Linux `tokio-uring` UDP/TCP transport using `IORING_REGISTER_BUFFERS` (`FixedBufRegistry`) with automatic `RLIMIT_MEMLOCK` fallback and byte-for-byte differential verification against Tokio (`hallow version` now reports `crypto` and `transport`).
- **Production Helm Umbrella Stack & Grafana Overview Dashboard:** Upgraded `deploy/helm/hallow/` with `leader-statefulset.yaml` + PVC, `leader-service.yaml`, `leader-configmap.yaml`, `worker-daemonset.yaml`, `rbac.yaml` (`enrich_k8s` ClusterRole), `hpa.yaml` (`autoscaling/v2`), `servicemonitor.yaml`, and import-ready 46-metric `deploy/grafana/hallow-overview-dashboard.json`.
- **AWS EC2 Mixed-Pipeline Shootout & 1-Hour Flat-RSS Soak (`benchmarks/results/v0.15-aws-mixed-shootout.md`):** Reproducible `2x c7g.2xlarge` shootout vs Vector `v0.64.0` (`3.2×` faster, `3.0×` less CPU, `$0.18/TB` vs `$0.59/TB`) and Cribl Stream `v4.21.2` (`13.3×` faster, `23.6×` less CPU, `10.9×` less RAM), plus a 3,609s sustained mixed-signal soak processing `491.0M` events inside `512 MiB` RAM with `0` OOMs and `+0.68 MiB/hr` RSS drift.
### Fixed
- **WEF XML UTF-8 boundary panic** in `parse_rfc3339_utc_ns` (`src/sources/extra_protocols.rs`) when multi-byte UTF-8 appears at byte 18.
- **Kafka RecordBatch v2 `i64::MAX` overflow & EOF DoS loops** in `src/sources/streaming.rs` on hostile/truncated wire responses.
- **Fluentd MessagePack exponential nested-map-key JSON OOM** in `src/sources/wire_protocols.rs` (fixed with non-recursive compound map key rendering, `256 KiB` JSON output cap, and `16,384` node decode budget).
- **Zero-alloc `K8sPodIndex::lookup_by_ns_pod` & `enrich_event`** in `src/k8s_enrich.rs` (eliminated temporary tuple `String` and `K8sPodRecord` clones on the hot path).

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
