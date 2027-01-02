# Hallow Compatibility & Deprecation Policy

This document defines Hallow's backwards-compatibility engineering contract across the `v0.x` release line and the transition toward `v1.0.0`. Hallow is designed to operate in production telemetry critical paths where silent schema breaks, dropped metrics, or unreadable cold archives are unacceptable.

---

## 1. Versioning & Release Cadence

Hallow follows Semantic Versioning (`MAJOR.MINOR.PATCH`) with heightened stability guarantees during `v0.x`:

- **Patch releases (`0.y.Z`)**: Bug fixes, security advisories, performance optimizations, and additive documentation/packaging improvements only. Zero breaking changes to configuration, REST APIs, CLI flags, Prometheus metrics, or Parquet schemas.
- **Minor releases (`0.Y.0`)**: New connectors, pipeline steps, control-plane capabilities, and performance features. Additive by default; any breaking change is gated behind the deprecation windows defined below and documented explicitly in `CHANGELOG.md` under **Breaking Changes**.
- **Pre-`v1.0` contract**: Even prior to `v1.0.0`, Hallow treats production configuration, cold Parquet archives, and `/api/v1/*` operational endpoints as stable contracts rather than experimental internals.

---

## 2. `hallow.toml` Configuration Stability

- **Strict unknown-field rejection**: Hallow deserializes configuration with `#[serde(deny_unknown_fields)]` so typos fail fast during `hallow validate` and `POST /-/reload`.
- **Additive evolution**: New sections, fields, destination kinds, and pipeline step variants MUST have safe defaults so every valid `hallow.toml` from release `0.Y` continues to parse and validate cleanly on `0.(Y+1)`.
- **Deprecation window (minimum 2 minor releases)**:
  - Before renaming or removing a configuration key or enum value, Hallow retains the legacy key as an accepted alias for at least **2 minor releases** (or 90 days, whichever is longer).
  - Deprecated keys emit a structured warning in `hallow validate`, `hallow doctor`, and startup stderr logs specifying the replacement key and removal version.
- **Automated Schema Parity**: The canonical Draft `2020-12` JSON Schema at [docs/schema/hallow-config.schema.json](schema/hallow-config.schema.json) is CI-enforced against `HallowConfig`, `deploy/hallow.example.toml`, all built-in Solution Packs, and `DestinationKind` via `cargo test --test schema_parity`.
- **Live-reload contract (`SIGHUP` / `POST /-/reload`)**: Policy sections (`[logging]`, `[sampling]`, `[pii]`, `[lookups]`, `[pipelines]`, `[sources]`, `[destinations]`, and TLS certificates) reload atomically without dropping active listeners. Startup-bound fields (socket bind addresses, fixed slab sizes, `io_uring` ring sizing) reject live changes with an explicit diff rather than partially applying state.

---

## 3. REST API (`/api/v1/*`) & Operational Endpoints

- **Health & metrics probes**: `/healthz`, `/readyz`, `/metrics`, and `/-/reload` are permanent operational endpoints and will not change path or success HTTP status codes (`200 OK` / `503 Service Unavailable`).
- **Versioned API stability (`/api/v1/*`)**:
  - Endpoints under `/api/v1/*` (including `/api/v1/overview`, `/api/v1/config`, `/api/v1/config/apply`, `/api/v1/destinations`, `/api/v1/packs`, `/api/v1/packs/preview`, `/api/v1/packs/install`, `/api/v1/preview`, `/api/v1/capture`, `/api/v1/capture/stream`, `/api/v1/replay`, `/api/v1/dlq/replay`, `/api/v1/connections/test`, `/api/v1/collectors/test`, `/api/v1/workers`, `/api/v1/groups`, `/api/v1/ha/status`, `/api/v1/gitops/*`, and `/api/v1/auth/saml/*`) preserve backwards compatibility within `v1`.
  - **Additive JSON responses**: Clients MUST ignore unknown JSON object keys so new telemetry fields can be added safely without bumping the API version.
  - **Breaking payload changes**: Removing a field, changing a field's JSON type, or altering required request semantics requires introducing `/api/v2/*` while maintaining `/api/v1/*` for at least **2 minor releases**.

---

## 4. Prometheus Metric Naming Stability

- **Prefix & conventions**: All Hallow metrics use the `hallow_` prefix and adhere to OpenMetrics/Prometheus naming conventions (`_total` for monotonic counters, `_bytes` / `_seconds` for base units).
- **Protected metric families**: Existing metric names and existing label keys (for example `hallow_source_events_total{source=...}`, `hallow_dest_events_sent_total{dest=...,kind=...}`, `hallow_dest_disk_buffer_bytes{dest=...,kind=...}`, `hallow_pii_redactions_total`, `hallow_transport_*`, and arena/sampling/cardinality/log-folding series) will not be silently renamed or have label keys removed.
- **Deprecation window**: If a metric name or label must be superseded, Hallow emits both the legacy series and the replacement series in parallel for at least **2 minor releases** with a deprecation note in release notes before removing the legacy series.
- **Additive labels & metrics**: New metric families may be introduced in any minor release. New high-cardinality label dimensions are prohibited on existing alert-bearing series.

---

## 5. Cold Zstd Parquet Schema Compatibility

Cold archives written by `[cold_tap]` represent long-term compliance and replay records queried by DuckDB, AWS Athena, ClickHouse, Snowflake, and `hallow replay`. Spark reads them with `spark.sql.legacy.parquet.nanosAsLong=true`, because the times have nanoseconds.

- **Canonical Logs Parquet columns** (immutable names and Arrow types):
  - `time_unix_nano` (`Timestamp(Nanosecond, UTC)`, non-null)
  - `observed_time_unix_nano` (`Timestamp(Nanosecond, UTC)`, non-null)
  - `severity_number` (`UInt8`, non-null)
  - `severity_text` (`Dictionary<Int32, Utf8>`, non-null)
  - `service_name` (`Dictionary<Int32, Utf8>`, non-null)
  - `trace_id` (`Binary`, nullable)
  - `span_id` (`Binary`, nullable)
  - `body` (`Utf8`, non-null)
  - `raw_otlp_log` (`Binary`, non-null — the OTLP protobuf bytes of the log; its text is left out where it stands in `body`, and `hallow replay` puts it back)
  - `raw_resource` and `raw_scope` (`Dictionary<Int32, Binary>`, nullable, since 0.29 — OTLP protobuf bytes of the resource and the scope of the log)
- **Canonical Traces/Spans Parquet columns** (immutable names and Arrow types):
  - `trace_id` (`FixedSizeBinary(16)`, non-null)
  - `span_id` (`FixedSizeBinary(8)`, non-null)
  - `parent_span_id` (`Binary`, nullable)
  - `service_name` (`Dictionary<Int32, Utf8>`, non-null)
  - `span_name` (`Dictionary<Int32, Utf8>`, non-null)
  - `start_time_unix_nano` (`Timestamp(Nanosecond, UTC)`, non-null)
  - `duration_ns` (`Int64`, non-null)
  - `status_code` (`Int8`, non-null)
  - `span_kind` (`Int8`, non-null)
  - `http_status_code` (`UInt16`, nullable)
  - `raw_resource` (`Dictionary<Int32, Binary>`, nullable)
  - `raw_otlp_span` (`Binary`, non-null — exact lossless OTLP protobuf bytes)
- **Evolution rules**:
  - Existing columns are **never** removed, renamed, or narrowed in type.
  - Any future metadata columns MUST be appended as **nullable** columns so SQL engines scanning historical and new Parquet partitions together (`UNION BY NAME` / schema merge) succeed transparently.
  - `hallow replay` guarantees forward-compatible reading of all Parquet files produced by every prior `v0.x` Hallow release.

---

## 6. CLI Subcommand & Flag Stability

- **Stable subcommands**: `hallow run`, `hallow leader`, `hallow validate`, `hallow doctor`, `hallow replay`, `hallow migrate`, and `hallow version`.
- **Exit code contract**:
  - `0`: Success (healthy startup/shutdown, valid config, zero doctor failures, zero replay failures, clean migration).
  - `1`: Runtime failure, failed preflight check (`hallow doctor`), or partial delivery failure (`hallow replay`).
  - `2`: Usage error, invalid CLI flag, unreadable input file, or configuration syntax/validation failure.
- **Flag stability**: Existing long flags (`--config`, `--json`, `--source`, `--target-kind`, `--from`, etc.) and short flags (`-c`, `-o`) will not be repurposed or removed without a **2 minor release** deprecation period keeping the old flag as a hidden alias.
- **Machine-readable output**: JSON output from `hallow doctor --json`, `hallow replay`, and `hallow migrate` summary reports follows additive-only evolution so automation and CI pipelines remain stable across upgrades.
