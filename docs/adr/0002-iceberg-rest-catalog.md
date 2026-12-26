# ADR 0002: Apache Iceberg REST Catalog Registration (`iceberg-rust`) — Go/No-Go Evaluation

**Status:** Decided — **NO-GO** for in-process embedding in the `hallow` proxy binary (recommend out-of-band / decoupled registration)  
**Date:** 2026-12-23  
**Release:** `v0.3.0`

---

## Context

Hallow's Cold Parquet Tap (`src/cold.rs`) writes Zstd-compressed Apache Parquet files (PII-masked by default; raw opt-in via `archive_raw = true`, with `on_backpressure = "block"` backpressure on TCP/HTTP/gRPC) partitioned cleanly by UTC date and hour:
- Spans: `s3://<bucket>/<prefix>/traces/year=YYYY/month=MM/day=DD/hour=HH/<node_id>-<ts>-<seq>.parquet`
- Logs: `s3://<bucket>/<prefix>/logs/year=YYYY/month=MM/day=DD/hour=HH/<node_id>-<ts>-<seq>.parquet`

These files are immediately queryable via **DuckDB**, **AWS Athena**, **Trino**, **ClickHouse**, and **Spark** with zero catalog overhead. During `v0.3.0` development, we evaluated whether to embed `iceberg` + `iceberg-catalog-rest` (`apache/iceberg-rust`) directly inside the `hallow` OTLP proxy binary to auto-commit Parquet files into an Apache Iceberg REST catalog (Apache Polaris, AWS Glue Iceberg REST, Tabular, etc.).

---

## Measured Spike Findings (2026-12-23, Rust 1.97.1)

Resolved `iceberg = "0.11"` + `iceberg-catalog-rest = "0.11"` directly against `crates.io` in an isolated scratch manifest:

| Metric | Hallow v0.3 Core | Adding `iceberg 0.11` + `iceberg-catalog-rest 0.11` |
|---|---|---|
| **Direct Dependencies** | 15 minimal crates | +2 crates (`iceberg`, `iceberg-catalog-rest`) |
| **Locked Transitive Crates** | Lean (`hyper 1`, `arrow 60`, `object_store 0.14`) | **+322 packages** (`apache-avro 0.21.0`, `reqwest 0.12.28`, `arrow-arith/cast/ipc/ord/select/string`) |
| **Arrow / Parquet Major Version** | **`arrow 60.2.0` / `parquet 60.2.0`** | **`arrow 58.4.2` / `parquet 58.4.2` (INCOMPATIBLE MAJOR VERSION)** |
| **HTTP Client Stack** | `hyper 1.13` + `hyper-util 0.1` | Adds duplicate `reqwest 0.12.28` stack |
| **Pre-1.0 API Stability** | Stable OTLP/Parquet wire formats | Pre-1.0 (`0.11.0`, rapid MSRV/API churn) |

### Key Technical Blockers for In-Process Embedding
1. **Arrow/Parquet Major-Version Split (`58.x` vs `60.x`):** `iceberg 0.11.0` pins `arrow-array 58.4.2` and `parquet 58.4.2`, whereas Hallow uses `arrow-array 60.2.0`, `parquet 60.2.0`, and `object_store 0.14.3`. Embedding `iceberg-catalog-rest` would force double-linking two complete major versions of Apache Arrow & Parquet into the same static binary — inflating compile times, binary size (`11 MiB` → >`25 MiB` Distroless budget breach), and memory footprint.
2. **Duplicate Network & Serialization Stacks:** Pulls `reqwest 0.12.28` and `apache-avro 0.21.0` (plus 300+ transitive crates) into a latency-critical OTLP edge proxy designed around minimal dependencies.
3. **Multi-Node Commit Contention (Architectural Anti-Pattern):** In a horizontal Hallow cluster (3–100+ nodes writing Parquet every 1–15 seconds), having every edge proxy issue concurrent Iceberg `FastAppend` REST commits creates optimistic-concurrency commit conflicts (`409 Conflict` manifest-list retries) and small-file metadata explosion on the Iceberg catalog.

---

## Decision

**NO-GO** on embedding `iceberg-rust` inside the core `hallow` proxy binary.

### Sanctioned Production Architecture for Iceberg Users
1. **Core `hallow` binary stays stateless & lock-free:** Continues writing Hive-partitioned Zstd Parquet directly to S3/R2/GCS (`object_store`) with zero catalog coordination, zero retry storms, and sub-25 MB Distroless footprint.
2. **Zero-Config Queryability Today:** Hive-partitioned `traces/year=YYYY/month=MM/day=DD/hour=HH/*.parquet` and `logs/year=YYYY/month=MM/day=DD/hour=HH/*.parquet` are natively read by DuckDB (`read_parquet('s3://.../traces/year=*/month=*/day=*/hour=*/*.parquet', hive_partitioning=true)`), AWS Athena (`MSCK REPAIR TABLE` / partition projection), and ClickHouse S3 table functions.
3. **Decoupled Iceberg Registration (Future Optional Sidecar / Job):** Organizations running Apache Polaris or AWS Glue Iceberg catalogs should register S3 objects asynchronously via an S3 Event / SQS batch committer (e.g., AWS Glue Crawler, Snowflake Snowpipe/Iceberg auto-refresh, or a separate optional `hallow-iceberg-sync` worker binary in a decoupled crate) that batches 1–5 minutes of files from all Hallow nodes into a single atomic Iceberg snapshot commit without touching the hot OTLP proxy.

---

## Consequences

- **Positive:** Preserves Hallow's `~11 MiB` static binary / `< 25 MB` Distroless container, zero duplicate Arrow/HTTP stacks, zero catalog commit contention under 1M+ events/sec multi-node bursts, and a minimal dependency graph.
- **Trade-off:** Users wanting Iceberg snapshot metadata (time-travel/ACID table catalog) attach an external S3-event or periodic batch committer rather than configuring a REST catalog URL directly in `hallow.toml`.
