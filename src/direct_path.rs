//! Direct single-pass log path: read bytes -> parse -> mask -> write destination wire format
//! in one pass, handing finished encoded HTTP batches to `DestinationRouter`'s existing delivery,
//! backpressure, retry, WAL, DLQ, quarantine, metrics, and shutdown machinery.
//!
//! # Today's Standard Log Path (Step by Step)
//!
//! 1. **Source framing & parsing (`src/sources/syslog.rs`, `src/tape.rs`)**:
//!    - `read_syslog_stream` reads 16 KiB TCP/TLS chunks into `SyslogStreamFramer::push_bytes`,
//!      supporting both RFC 6587 octet-counting (`<LEN> <MSG>`) and `\n`/`\r\n` framing with
//!      `max_line_bytes.max(256)` cap and EOF flush via `finish`.
//!    - `encode_syslog_frame` trims trailing `\r`/`\n` (dropping empty lines), pushes a base
//!      event (`timestamp_ns = 0`, `severity = 9`, `service = default_service`, `body = line`)
//!      onto `EventTape`, and runs `parse_syslog_into(..., DEFAULT_SYSLOG_YEAR = 2026)`:
//!      - Parses `<PRI>` (`0..=191`), maps `pri & 7` to OTLP severity (`0->21`, `1->20`, `2->19`,
//!        `3->17`, `4->13`, `5|6->9`, `7->5`) and text (`21..=24->FATAL`, `17..=20->ERROR`,
//!        `13..=16->WARN`, `9..=12->INFO`, `_->DEBUG`).
//!      - RFC 5424 (`<digit> ` after `>`): parses `version`, `timestamp` (RFC 3339/epoch/CLF/BSD),
//!        `host`, `app` (sets `service`), `procid`, `msgid`, structured data `[id k="v" ...]`,
//!        and strips a leading UTF-8 BOM from `msg` (sets `body`).
//!      - RFC 3164 (otherwise): optional 15-byte BSD timestamp, `host`, optional `tag[pid]:`
//!        (sets `service`), and `msg` (strips one leading space after `:`).
//!    - `OtlpLogBatchEncoder::push_record` substitutes `unix_now_ns()` when `timestamp_ns == 0`,
//!      replaces empty `service` with `"unknown"`, serializes a full OTLP `ExportLogsServiceRequest`
//!      protobuf batch (grouping consecutive records by `service.name`) up to `batch_max_records`
//!      or `flush_interval_ms`, and sends it through `send_logs_blocking_until_shutdown`.
//! 2. **Ingress routing (`src/server.rs`)**:
//!    - `ServerSourceSink::send_logs` taps `LiveCaptureHub` when active, then calls
//!      `LogIngestRouter::try_send`, which checks `DestinationRouter::would_reject_wal_full`
//!      (using the first `ResourceLogs`'s `service.name`), acquires `max_ingest_queue_bytes`
//!      permits, enqueues to `cold_tap` if enabled, and sends `LogShardBatch` to a log shard.
//! 3. **Log shard processing (`src/server.rs::process_log_shard_batch`, `src/tape.rs`, `src/pii.rs`)**:
//!    - `scan_export_logs_request` re-parses the OTLP protobuf into `LogRecordView`s.
//!    - When `pipelines` or `pii` is active: loads each record and its OTLP attributes back into
//!      `EventTape`, runs `pipelines.execute_event` and/or `pii.redact_event_cached` (redacting
//!      `ev.body` and active string attributes not in `skip_fields`, leaving `ev.service` intact;
//!      `DropField` on `body` replaces it with `""`), then re-encodes each record to OTLP protobuf
//!      via `encode_transformed_log_record`.
//!    - `DrainLogFolder::ingest_log` passes records through untouched when `logs.enabled == false`
//!      (or folds templates into window summaries when `logs.enabled == true`).
//!    - `LogBatchFramer::push` re-packs records into another OTLP `ExportLogsServiceRequest` up to
//!      `logs.batch_max_records` and calls `HotExporterHandle::enqueue_backpressured`.
//! 4. **Hot export & destination routing (`src/exporter.rs`, `src/destinations/router.rs`)**:
//!    - `HotExporterHandle::enqueue_backpressured` dispatches to `DestinationRouter` (peeking the
//!      first `ResourceLogs`'s `service.name`) and, if `hot_export.enabled`, also enqueues to the
//!      hot OTLP exporter.
//!    - `DestinationRouter::dispatch_backpressured` evaluates `routes` (`match_signal`,
//!      `match_service` exact or `prefix*`, `pool_mode` fanout/weighted/failover, `final_route`)
//!      or fans out to every log destination when `routes` is empty.
//!    - Each destination worker (`run_destination_worker`) enforces `max_queue_bytes`,
//!      `queue_capacity`, `on_backpressure` (`block`/`drop`), `wal_mode`, and `OpenBatch`
//!      combining (`batch_max_rows`, `batch_max_bytes`, `batch_max_wait_ms`), then calls
//!      `deliver_batch_items`.
//! 5. **Vendor encoding & HTTP delivery (`src/destinations/http_sinks.rs`)**:
//!    - `encode_http_batches_within_vendor_cap` scans the OTLP protobuf again (`extract_otlp_logs`
//!      or `scan_export_logs_request`), validates UTF-8 lossily, encodes the vendor payload
//!      (Webhook JSON array, `ClickHouse` `JSONEachRow` NDJSON, Splunk HEC NDJSON with
//!      `fields.hallow_event_id`, etc.), applies `compression` (`none`/`gzip`/`zstd`), and
//!      recursively splits batches that exceed `vendor_payload_cap` (e.g., Splunk HEC 5 MiB).
//!    - `send_http_destination_batch` sends the HTTP POST with retries, auth, circuit breaker,
//!      WAL spill/replay, failover, DLQ, and bounded quarantine on 400/413/422.
//!
//! # Settings That Change Log Output
//!
//! - **Source parsing**: `sources.syslog.{max_line_bytes, default_service, batch_max_records,
//!   flush_interval_ms}`; `sources.http.{default_service, splunk_hec_token*}`.
//! - **Log pipeline features**: `logs.enabled` (Drain folding + `hallow.dedup.count` summaries),
//!   `logs.direct_path` (explicit switch to force standard path), `pipelines.enabled` / `routes`
//!   (arbitrary transforms/drops/schema normalization), `lookups` (used by pipelines),
//!   `hot_export.enabled` (OTLP hot export), `cold_tap.enabled` (Parquet archival).
//! - **PII redaction**: `pii.enabled`, `pii.default_action` (`mask`, `sha256_hash`, `ff1_encrypt`,
//!   `drop_field`), built-in detector flags (`detect_ssn`, `detect_credit_card`, `detect_email`,
//!   `detect_jwt`, `detect_aws_key`, `detect_gcp_key`, `detect_github_token`, `detect_ipv4`,
//!   `detect_phone`), `mask_keep_last`, `hash_hex_len`, `hash_salt`/`hash_salt_env`,
//!   `ff1_key_hex`/`ff1_key_env`, `ff1_tweak`, `skip_fields`, `custom_rules`.
//! - **Destination routing & encoding**: `destinations.enabled`, `destinations.routes`
//!   (`match_signal`, `match_service`, `targets`, `pool_mode`, `final_route`), and per-destination
//!   `kind`, `enabled`, `endpoint`, `signals`, `compression`, `format` (`ClickHouse` `json_each_row`
//!   vs `row_binary`/`arrow_stream`), `index` (Splunk HEC static or `${service}`/`${severity}`
//!   template), `database`, `table` (`ClickHouse` static or template), `weight`, `failover_to`,
//!   `batch_max_rows`, `batch_max_bytes`, `batch_max_wait_ms`, `max_queue_bytes`, `queue_capacity`,
//!   `on_backpressure`, `wal_mode`, `wal_dir`, `dlq_uri`, `quarantine_dir`, `max_retries`,
//!   `splunk_hec_ack_*`, `auth_*`, `extra_headers`.

use crate::config::HallowConfig;
use crate::destinations::{DestSignal, DestinationConfig, DestinationKind};

/// Result of evaluating whether a [`HallowConfig`] is eligible for the direct log path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectPathDecision {
    /// Every enabled log feature is supported by the direct path.
    Active,
    /// One or more settings require the standard OTLP / shard / tape path.
    Fallback(&'static str),
}

impl DirectPathDecision {
    /// Returns `true` when the direct path is active.
    #[inline]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Short machine-readable reason tag for logs and diagnostics.
    #[inline]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Active => "eligible",
            Self::Fallback(reason) => reason,
        }
    }
}

/// Returns `true` when `d` is an HTTP log destination format supported natively by the direct path
/// (Webhook JSON, `ClickHouse` `JSONEachRow`, or Splunk HEC).
pub fn is_supported_direct_destination(d: &DestinationConfig) -> bool {
    if !d.failover_to.trim().is_empty() {
        return false;
    }
    match d.kind {
        DestinationKind::Webhook | DestinationKind::SplunkHec => true,
        DestinationKind::Clickhouse => {
            let fmt = d.format.trim();
            fmt.is_empty() || fmt.eq_ignore_ascii_case("json_each_row")
        }
        _ => false,
    }
}

/// Evaluate at startup or live reload whether the direct log path can handle `cfg` without
/// changing output or bypassing any enabled feature.
pub fn evaluate_direct_path_eligibility(cfg: &HallowConfig) -> DirectPathDecision {
    if !cfg.logs.direct_path {
        return DirectPathDecision::Fallback("disabled_by_config");
    }
    if cfg.logs.enabled {
        return DirectPathDecision::Fallback("drain_folding_enabled");
    }
    if cfg.hot_export.enabled {
        return DirectPathDecision::Fallback("hot_export_enabled");
    }
    if cfg.cold_tap.enabled {
        return DirectPathDecision::Fallback("cold_tap_enabled");
    }
    if cfg.pipelines.enabled && !cfg.pipelines.routes.is_empty() {
        return DirectPathDecision::Fallback("pipelines_enabled");
    }
    if cfg.pii.enabled && !cfg.pii.custom_rules.is_empty() {
        return DirectPathDecision::Fallback("pii_custom_rules");
    }
    if !cfg.destinations.enabled {
        return DirectPathDecision::Fallback("destinations_disabled");
    }

    let enabled_dests: Vec<&DestinationConfig> = cfg
        .destinations
        .destinations
        .iter()
        .filter(|d| d.enabled)
        .collect();
    if enabled_dests.is_empty() {
        return DirectPathDecision::Fallback("no_enabled_destinations");
    }

    let mut has_log_target = false;
    if cfg.destinations.routes.is_empty() {
        for d in &enabled_dests {
            if !d.accepts_signal(DestSignal::Logs) {
                continue;
            }
            has_log_target = true;
            if !is_supported_direct_destination(d) {
                return DirectPathDecision::Fallback("unsupported_destination");
            }
        }
    } else {
        for route in &cfg.destinations.routes {
            let sig = route.match_signal.trim().to_ascii_lowercase();
            if !sig.is_empty() && sig != "*" && sig != "logs" {
                continue;
            }
            let mode = route.pool_mode.trim().to_ascii_lowercase();
            if mode == "failover" && route.targets.len() > 1 {
                return DirectPathDecision::Fallback("route_failover_pool");
            }
            for target_name in &route.targets {
                let Some(dest) = enabled_dests
                    .iter()
                    .copied()
                    .find(|d| d.name.trim() == target_name.trim())
                else {
                    return DirectPathDecision::Fallback("unknown_route_target");
                };
                if !dest.accepts_signal(DestSignal::Logs) {
                    continue;
                }
                has_log_target = true;
                if !is_supported_direct_destination(dest) {
                    return DirectPathDecision::Fallback("unsupported_destination");
                }
            }
        }
    }

    if !has_log_target {
        return DirectPathDecision::Fallback("no_log_destinations");
    }

    DirectPathDecision::Active
}

/// Service name matcher identical to `DestinationRouter`'s `service_matches`
/// (`""`, `"*"`, trailing-`*` prefix glob, or exact match).
#[inline]
pub fn service_matches(pattern: &str, service: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        service.starts_with(prefix)
    } else {
        service == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destinations::DestinationRouteConfig;
    use crate::pii::CustomPiiRule;
    use crate::pipeline::{PipelineDef, RouteConfig};

    fn minimal_eligible_config() -> HallowConfig {
        let mut cfg = HallowConfig::default();
        cfg.hot_export.enabled = false;
        cfg.cold_tap.enabled = false;
        cfg.logs.enabled = false;
        cfg.logs.direct_path = true;
        cfg.destinations.enabled = true;
        cfg.destinations.destinations.push(DestinationConfig {
            name: "http_out".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:19080/logs".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        cfg
    }

    #[test]
    fn eligibility_accepts_webhook_clickhouse_json_and_splunk_hec() {
        let mut cfg = minimal_eligible_config();
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg),
            DirectPathDecision::Active
        );

        // Built-in PII detectors are supported.
        cfg.pii.enabled = true;
        cfg.pii.detect_email = true;
        cfg.pii.detect_credit_card = true;
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg),
            DirectPathDecision::Active
        );

        // ClickHouse JSONEachRow (empty or explicit) and Splunk HEC are supported.
        cfg.destinations.destinations.push(DestinationConfig {
            name: "ch_out".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: "http://127.0.0.1:8123".to_owned(),
            format: "json_each_row".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        cfg.destinations.destinations.push(DestinationConfig {
            name: "hec_out".to_owned(),
            kind: DestinationKind::SplunkHec,
            endpoint: "http://127.0.0.1:8088".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        cfg.destinations.routes.push(DestinationRouteConfig {
            name: "r1".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "pay*".to_owned(),
            targets: vec!["http_out".to_owned(), "ch_out".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
        });
        cfg.destinations.routes.push(DestinationRouteConfig {
            name: "r2".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["hec_out".to_owned()],
            pool_mode: "weighted".to_owned(),
            final_route: true,
        });
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg),
            DirectPathDecision::Active
        );
    }

    #[test]
    fn eligibility_falls_back_for_every_unsupported_setting() {
        let base = minimal_eligible_config();

        let mut c = base.clone();
        c.logs.direct_path = false;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("disabled_by_config")
        );

        let mut c = base.clone();
        c.logs.enabled = true;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("drain_folding_enabled")
        );

        let mut c = base.clone();
        c.hot_export.enabled = true;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("hot_export_enabled")
        );

        let mut c = base.clone();
        c.cold_tap.enabled = true;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("cold_tap_enabled")
        );

        let mut c = base.clone();
        c.pipelines.enabled = true;
        c.pipelines.pipelines.push(PipelineDef {
            name: "p1".to_owned(),
            steps: Vec::new(),
        });
        c.pipelines.routes.push(RouteConfig {
            name: "r1".to_owned(),
            filter: "true".to_owned(),
            pipeline: "p1".to_owned(),
            output: "default".to_owned(),
            final_route: true,
        });
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("pipelines_enabled")
        );

        let mut c = base.clone();
        c.pii.enabled = true;
        c.pii.custom_rules.push(CustomPiiRule {
            name: "secret".to_owned(),
            pattern: "SECRET-[0-9]+".to_owned(),
            action: crate::pii::PiiAction::Mask,
            replacement: String::new(),
            keep_last: 0,
        });
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("pii_custom_rules")
        );

        let mut c = base.clone();
        c.destinations.enabled = false;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("destinations_disabled")
        );

        let mut c = base.clone();
        c.destinations.destinations[0].kind = DestinationKind::Clickhouse;
        c.destinations.destinations[0].format = "row_binary".to_owned();
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("unsupported_destination")
        );

        let mut c = base.clone();
        c.destinations.destinations[0].kind = DestinationKind::DatadogLogs;
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("unsupported_destination")
        );

        let mut c = base.clone();
        c.destinations.destinations[0].failover_to = "backup".to_owned();
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("unsupported_destination")
        );

        let mut c = base.clone();
        c.destinations.destinations.push(DestinationConfig {
            name: "http_out_2".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:19081/logs".to_owned(),
            signals: vec!["logs".to_owned()],
            ..Default::default()
        });
        c.destinations.routes.push(DestinationRouteConfig {
            name: "fo".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["http_out".to_owned(), "http_out_2".to_owned()],
            pool_mode: "failover".to_owned(),
            final_route: true,
        });
        assert_eq!(
            evaluate_direct_path_eligibility(&c),
            DirectPathDecision::Fallback("route_failover_pool")
        );
    }

    #[test]
    fn speed_test_config_is_eligible_and_switch_parses_from_toml() {
        let toml_on = r#"
[hot_export]
enabled = false
[logs]
enabled = false
[pii]
enabled = true
detect_email = true
detect_credit_card = false
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false
[destinations]
enabled = true
[[destinations.destinations]]
name = "http_out"
kind = "webhook"
endpoint = "http://127.0.0.1:19080/logs"
signals = ["logs"]
[[destinations.routes]]
name = "r_logs"
match_signal = "logs"
match_service = "*"
targets = ["http_out"]
final_route = true
"#;
        let cfg_on = HallowConfig::from_toml_str(toml_on).unwrap();
        assert!(cfg_on.logs.direct_path);
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg_on),
            DirectPathDecision::Active
        );

        let toml_off = toml_on.replacen("[logs]\n", "[logs]\ndirect_path = false\n", 1);
        let cfg_off = HallowConfig::from_toml_str(&toml_off).unwrap();
        assert!(!cfg_off.logs.direct_path);
        assert_eq!(
            evaluate_direct_path_eligibility(&cfg_off),
            DirectPathDecision::Fallback("disabled_by_config")
        );
    }

    #[test]
    fn service_matcher_matches_router_semantics() {
        assert!(service_matches("", "anything"));
        assert!(service_matches("*", "anything"));
        assert!(service_matches("pay*", "payments-api"));
        assert!(service_matches("pay*", "pay"));
        assert!(!service_matches("pay*", "checkout"));
        assert!(service_matches("checkout", "checkout"));
        assert!(!service_matches("checkout", "checkout-v2"));
    }
}
