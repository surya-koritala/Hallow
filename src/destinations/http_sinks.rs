//! Pure-safe HTTP/SIEM/Analytics destination encoders & async pipelined senders
//! (`#![forbid(unsafe_code)]`, 0 new crates).
//!
//! Encodes OTLP wire batches natively for:
//! - **Splunk HEC** (`POST /services/collector/event`)
//! - **Datadog** (`POST /api/v2/logs`, `POST /api/v2/series`)
//! - **Elasticsearch / `OpenSearch`** (`POST /_bulk`)
//! - **Grafana Loki** (`POST /loki/api/v1/push`)
//! - **`ClickHouse`** (`POST /?query=INSERT+INTO+<table>+FORMAT+JSONEachRow`)
//! - **Prometheus Remote Write** (`POST /api/v1/write`, Snappy `prompb.WriteRequest`)
//! - **Snowflake / `BigQuery` / Microsoft Sentinel / `CrowdStrike` `LogScale` / Google `SecOps` /
//!   Slack / `PagerDuty` / Generic Webhook / OTLP HTTP**.

use crate::destinations::{
    DestSignal, DestinationConfig, DestinationKind, ExtractedLog, ExtractedMetric,
    compress_outbound, extract_otlp_logs, extract_otlp_metrics, push_json_str, snappy_compress,
};
use crate::sources::collectors::encode_base64;
use crate::sources::resolve_secret;
use crate::tls::HallowHttpClient;
use crate::wire::{append_len_field, encode_varint};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, USER_AGENT};
use http::{HeaderName, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

/// Encoded outbound HTTP request ready to transmit to a destination endpoint.
#[derive(Debug, Clone)]
pub struct EncodedHttpBatch {
    pub uri: String,
    pub content_type: &'static str,
    pub content_encoding: Option<&'static str>,
    pub extra_header: Option<(&'static str, &'static str)>,
    pub body: Bytes,
    pub event_count: usize,
}

/// Outcome of delivering one batch to an HTTP destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpDeliverOutcome {
    Delivered {
        events: usize,
        bytes: usize,
        retries: u32,
    },
    Failed {
        reason: String,
        retries: u32,
    },
}

/// Encode an OTLP wire payload into the native HTTP wire format for `cfg.kind`.
#[allow(clippy::too_many_lines)]
pub fn encode_http_destination_batch(
    cfg: &DestinationConfig,
    signal: DestSignal,
    otlp_payload: &Bytes,
) -> Option<EncodedHttpBatch> {
    match cfg.kind {
        DestinationKind::OtlpHttp => {
            if otlp_payload.is_empty() {
                return None;
            }
            let suffix = match signal {
                DestSignal::Traces => "/v1/traces",
                DestSignal::Metrics => "/v1/metrics",
                DestSignal::Logs => "/v1/logs",
            };
            let uri = append_path_if_missing(&cfg.endpoint, suffix);
            let (body, enc) = compress_outbound(&cfg.compression, otlp_payload.clone());
            Some(EncodedHttpBatch {
                uri,
                content_type: "application/x-protobuf",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: 1,
            })
        }
        DestinationKind::SplunkHec => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_splunk_hec_ndjson(&logs, &cfg.index);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/services/collector/event"),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::DatadogLogs => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_datadog_logs_json(&logs);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/api/v2/logs"),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::DatadogSeries => {
            let mets = extract_otlp_metrics(otlp_payload);
            if mets.is_empty() {
                return None;
            }
            let raw = encode_datadog_series_json(&mets);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/api/v2/series"),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: mets.len(),
            })
        }
        DestinationKind::ElasticBulk => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_elastic_bulk_ndjson(&logs, &cfg.index);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/_bulk"),
                content_type: "application/x-ndjson",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::Loki => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_loki_push_json(&logs);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/loki/api/v1/push"),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::Clickhouse => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let is_row_binary = cfg.format.trim().eq_ignore_ascii_case("row_binary");
            let (raw_bytes, fmt_name, content_type) = if is_row_binary {
                (
                    crate::stateful::encode_clickhouse_row_binary(&logs),
                    "RowBinary",
                    "application/octet-stream",
                )
            } else {
                (
                    encode_clickhouse_json_each_row(&logs).into_bytes(),
                    "JSONEachRow",
                    "application/x-ndjson",
                )
            };
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw_bytes));
            let base = cfg.endpoint.trim_end_matches('/');
            let uri = if base.contains("query=") {
                base.to_owned()
            } else {
                let db = if cfg.database.trim().is_empty() {
                    "default"
                } else {
                    cfg.database.trim()
                };
                let raw_tbl = if cfg.table.trim().is_empty() {
                    "hallow_logs"
                } else {
                    cfg.table.trim()
                };
                let tbl = resolve_log_template(raw_tbl, &logs[0], "hallow_logs");
                format!("{base}/?database={db}&query=INSERT+INTO+{tbl}+FORMAT+{fmt_name}")
            };
            Some(EncodedHttpBatch {
                uri,
                content_type,
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::PromRemoteWrite => {
            let mets = extract_otlp_metrics(otlp_payload);
            if mets.is_empty() {
                return None;
            }
            let wr = encode_prom_write_request(&mets);
            let body = Bytes::from(snappy_compress(&wr));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/api/v1/write"),
                content_type: "application/x-protobuf",
                content_encoding: Some("snappy"),
                extra_header: Some(("x-prometheus-remote-write-version", "0.1.0")),
                body,
                event_count: mets.len(),
            })
        }
        DestinationKind::Kinesis => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw_stream = if cfg.topic.trim().is_empty() {
                "hallow-stream"
            } else {
                cfg.topic.trim()
            };
            let stream = resolve_log_template(raw_stream, &logs[0], "hallow-stream");
            let raw =
                crate::sources::cloud_streams::encode_kinesis_put_records_json(&stream, &logs);
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/x-amz-json-1.1",
                content_encoding: None,
                extra_header: Some(("x-amz-target", "Kinesis_20131202.PutRecords")),
                body: Bytes::from(raw),
                event_count: logs.len(),
            })
        }
        DestinationKind::Pubsub => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = crate::sources::cloud_streams::encode_pubsub_publish_json(&logs);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::EventHubs => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = crate::sources::cloud_streams::encode_event_hubs_batch_json(&logs);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/vnd.microsoft.servicebus.json",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::Snowflake
        | DestinationKind::Bigquery
        | DestinationKind::Sentinel
        | DestinationKind::Logscale
        | DestinationKind::GoogleSecops
        | DestinationKind::Slack
        | DestinationKind::Pagerduty
        | DestinationKind::Webhook => {
            let logs = extract_otlp_logs(otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_cloud_or_alert_json(cfg.kind, &logs, &cfg.index);
            let (body, enc) = compress_outbound(&cfg.compression, Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                event_count: logs.len(),
            })
        }
        DestinationKind::Kafka
        | DestinationKind::Nats
        | DestinationKind::Syslog
        | DestinationKind::SplunkS2s => None,
    }
}

fn resolve_log_template(tmpl: &str, log: &ExtractedLog, fallback: &str) -> String {
    if !crate::expr::has_template_vars(tmpl) {
        return tmpl.to_owned();
    }
    crate::expr::interpolate_template(
        tmpl,
        |k| match k {
            "service" | "service.name" => Some(log.service_name.as_str()),
            "severity" | "level" => Some(log.severity_text.as_str()),
            _ => None,
        },
        fallback,
    )
}

fn append_path_if_missing(endpoint: &str, default_path: &str) -> String {
    let trimmed = endpoint.trim().trim_end_matches('/');
    if trimmed.ends_with(default_path) {
        return trimmed.to_owned();
    }
    if let Ok(uri) = trimmed.parse::<http::Uri>()
        && uri.path() != "/"
        && !uri.path().is_empty()
    {
        return trimmed.to_owned();
    }
    format!("{trimmed}{default_path}")
}

/// Encode logs as Splunk HEC NDJSON (`{"time":...,"source":...,"sourcetype":...,"index":...,"event":...}`).
pub fn encode_splunk_hec_ndjson(logs: &[ExtractedLog], index: &str) -> String {
    let dynamic_idx = crate::expr::has_template_vars(index);
    let mut out = String::with_capacity(logs.len() * 160);
    for l in logs {
        #[allow(clippy::cast_precision_loss)]
        let time_sec = (l.timestamp_ns as f64) / 1_000_000_000.0;
        let _ = write!(out, "{{\"time\":{time_sec:.3},\"source\":");
        push_json_str(&mut out, &l.service_name);
        out.push_str(",\"sourcetype\":\"hallow\",\"index\":");
        if dynamic_idx {
            let resolved = resolve_log_template(index, l, "hallow-logs");
            push_json_str(&mut out, &resolved);
        } else {
            push_json_str(&mut out, index);
        }
        out.push_str(",\"event\":");
        push_json_str(&mut out, &l.body);
        out.push_str("}\n");
    }
    out
}

/// Encode logs as Datadog Logs Intake v2 JSON array.
pub fn encode_datadog_logs_json(logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.len() * 160 + 4);
    out.push('[');
    for (i, l) in logs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ts_ms = l.timestamp_ns / 1_000_000;
        let _ = write!(
            out,
            "{{\"ddsource\":\"hallow\",\"timestamp\":{ts_ms},\"service\":"
        );
        push_json_str(&mut out, &l.service_name);
        out.push_str(",\"status\":");
        push_json_str(&mut out, &l.severity_text);
        out.push_str(",\"message\":");
        push_json_str(&mut out, &l.body);
        out.push('}');
    }
    out.push(']');
    out
}

/// Encode metrics as Datadog Series v2 JSON payload.
pub fn encode_datadog_series_json(mets: &[ExtractedMetric]) -> String {
    let mut out = String::with_capacity(mets.len() * 140 + 16);
    out.push_str("{\"series\":[");
    for (i, m) in mets.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ts_sec = m.timestamp_ns / 1_000_000_000;
        let mtype = if m.is_sum { 1 } else { 3 };
        out.push_str("{\"metric\":");
        push_json_str(&mut out, &m.name);
        let _ = write!(
            out,
            ",\"type\":{mtype},\"points\":[{{\"timestamp\":{ts_sec},\"value\":{}}}],\"tags\":[",
            m.value
        );
        for (ti, (k, v)) in m.labels.iter().enumerate() {
            if ti > 0 {
                out.push(',');
            }
            push_json_str(&mut out, &format!("{k}:{v}"));
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

/// Encode logs as Elasticsearch / `OpenSearch` `_bulk` NDJSON action + document pairs.
pub fn encode_elastic_bulk_ndjson(logs: &[ExtractedLog], index: &str) -> String {
    let idx = if index.trim().is_empty() {
        "hallow-logs"
    } else {
        index.trim()
    };
    let dynamic_idx = crate::expr::has_template_vars(idx);
    let mut out = String::with_capacity(logs.len() * 200);
    for l in logs {
        out.push_str("{\"index\":{\"_index\":");
        if dynamic_idx {
            let resolved = resolve_log_template(idx, l, "hallow-logs");
            push_json_str(&mut out, &resolved);
        } else {
            push_json_str(&mut out, idx);
        }
        out.push_str("}}\n{\"@timestamp\":");
        let _ = write!(out, "{},\"service\":", l.timestamp_ns / 1_000_000);
        push_json_str(&mut out, &l.service_name);
        out.push_str(",\"log.level\":");
        push_json_str(&mut out, &l.severity_text);
        out.push_str(",\"message\":");
        push_json_str(&mut out, &l.body);
        out.push_str("}\n");
    }
    out
}

/// Encode logs as Grafana Loki `/loki/api/v1/push` JSON grouping lines by `(service, level)`.
pub fn encode_loki_push_json(logs: &[ExtractedLog]) -> String {
    let mut groups: BTreeMap<(&str, &str), Vec<&ExtractedLog>> = BTreeMap::new();
    for l in logs {
        let svc = if l.service_name.is_empty() {
            "hallow"
        } else {
            l.service_name.as_str()
        };
        let lvl = if l.severity_text.is_empty() {
            "INFO"
        } else {
            l.severity_text.as_str()
        };
        groups.entry((svc, lvl)).or_default().push(l);
    }
    let mut out = String::with_capacity(logs.len() * 140 + 32);
    out.push_str("{\"streams\":[");
    let now_ns = crate::sources::unix_now_ns();
    for (gi, ((svc, lvl), mut items)) in groups.into_iter().enumerate() {
        if gi > 0 {
            out.push(',');
        }
        items.sort_by_key(|it| it.timestamp_ns);
        out.push_str("{\"stream\":{\"service\":");
        push_json_str(&mut out, svc);
        out.push_str(",\"level\":");
        push_json_str(&mut out, lvl);
        out.push_str("},\"values\":[");
        for (vi, item) in items.iter().enumerate() {
            if vi > 0 {
                out.push(',');
            }
            let ts = if item.timestamp_ns > 0 {
                item.timestamp_ns
            } else {
                now_ns
            };
            let _ = write!(out, "[\"{ts}\",");
            push_json_str(&mut out, &item.body);
            out.push(']');
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

/// Encode logs as `ClickHouse` `JSONEachRow` NDJSON rows matching the canonical Hallow table schema.
pub fn encode_clickhouse_json_each_row(logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.len() * 160);
    for l in logs {
        let _ = write!(
            out,
            "{{\"timestamp_ns\":{},\"severity_num\":{},\"severity\":",
            l.timestamp_ns, l.severity_number
        );
        push_json_str(&mut out, &l.severity_text);
        out.push_str(",\"service\":");
        push_json_str(&mut out, &l.service_name);
        out.push_str(",\"body\":");
        push_json_str(&mut out, &l.body);
        out.push_str("}\n");
    }
    out
}

/// Encode metrics as raw `prompb.WriteRequest` protobuf bytes (ready for Snappy compression).
pub fn encode_prom_write_request(mets: &[ExtractedMetric]) -> Vec<u8> {
    let mut wr = Vec::with_capacity(mets.len() * 72);
    let mut ts_buf = Vec::with_capacity(128);
    let mut lbl_buf = Vec::with_capacity(64);
    let mut smp_buf = Vec::with_capacity(32);

    for m in mets {
        ts_buf.clear();
        // __name__ label
        lbl_buf.clear();
        append_len_field(1, b"__name__", &mut lbl_buf);
        append_len_field(2, m.name.as_bytes(), &mut lbl_buf);
        append_len_field(1, &lbl_buf, &mut ts_buf);

        // service label if absent
        if !m.service_name.is_empty() && !m.labels.iter().any(|(k, _)| k == "service") {
            lbl_buf.clear();
            append_len_field(1, b"service", &mut lbl_buf);
            append_len_field(2, m.service_name.as_bytes(), &mut lbl_buf);
            append_len_field(1, &lbl_buf, &mut ts_buf);
        }

        for (k, v) in &m.labels {
            lbl_buf.clear();
            append_len_field(1, k.as_bytes(), &mut lbl_buf);
            append_len_field(2, v.as_bytes(), &mut lbl_buf);
            append_len_field(1, &lbl_buf, &mut ts_buf);
        }

        // Sample: field 1 = double value (fixed64), field 2 = int64 timestamp_ms (varint)
        smp_buf.clear();
        encode_varint((1 << 3) | 1, &mut smp_buf);
        smp_buf.extend_from_slice(&m.value.to_le_bytes());
        encode_varint(2 << 3, &mut smp_buf);
        let ts_ms = if m.timestamp_ns > 0 {
            m.timestamp_ns / 1_000_000
        } else {
            crate::sources::unix_now_ns() / 1_000_000
        };
        encode_varint(ts_ms, &mut smp_buf);
        append_len_field(2, &smp_buf, &mut ts_buf);

        append_len_field(1, &ts_buf, &mut wr);
    }
    wr
}

/// Encode cloud warehouse, SIEM, and alerting payloads (`Snowflake`, `BigQuery`, `Sentinel`,
/// `LogScale`, `Google SecOps`, `Slack`, `PagerDuty`, `Webhook`).
#[allow(clippy::too_many_lines)]
pub fn encode_cloud_or_alert_json(
    kind: DestinationKind,
    logs: &[ExtractedLog],
    routing_or_index: &str,
) -> String {
    let mut out = String::with_capacity(logs.len() * 140 + 64);
    match kind {
        DestinationKind::Bigquery => {
            out.push_str("{\"rows\":[");
            for (i, l) in logs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"json\":{{\"timestamp_ns\":{},\"service\":",
                    l.timestamp_ns
                );
                push_json_str(&mut out, &l.service_name);
                out.push_str(",\"severity\":");
                push_json_str(&mut out, &l.severity_text);
                out.push_str(",\"body\":");
                push_json_str(&mut out, &l.body);
                out.push_str("}}");
            }
            out.push_str("]}");
        }
        DestinationKind::Logscale => {
            out.push_str("[{\"events\":[");
            for (i, l) in logs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"timestamp\":{},\"rawstring\":",
                    l.timestamp_ns / 1_000_000
                );
                push_json_str(&mut out, &l.body);
                out.push_str(",\"attributes\":{\"service\":");
                push_json_str(&mut out, &l.service_name);
                out.push_str(",\"severity\":");
                push_json_str(&mut out, &l.severity_text);
                out.push_str("}}");
            }
            out.push_str("]}]");
        }
        DestinationKind::GoogleSecops => {
            out.push_str("{\"entries\":[");
            for (i, l) in logs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str("{\"logText\":");
                push_json_str(&mut out, &l.body);
                let _ = write!(out, ",\"tsEpochMs\":{}}}", l.timestamp_ns / 1_000_000);
            }
            out.push_str("]}");
        }
        DestinationKind::Slack => {
            let first = &logs[0];
            let summary = if logs.len() == 1 {
                format!(
                    "[{}] {}: {}",
                    first.severity_text, first.service_name, first.body
                )
            } else {
                format!(
                    "[{}] {} (+{} more): {}",
                    first.severity_text,
                    first.service_name,
                    logs.len() - 1,
                    first.body
                )
            };
            out.push_str("{\"text\":");
            push_json_str(&mut out, &summary);
            out.push('}');
        }
        DestinationKind::Pagerduty => {
            let first = &logs[0];
            let pd_sev = match first.severity_number {
                21..=24 => "critical",
                17..=20 => "error",
                13..=16 => "warning",
                _ => "info",
            };
            out.push_str("{\"routing_key\":");
            push_json_str(&mut out, routing_or_index);
            out.push_str(",\"event_action\":\"trigger\",\"payload\":{\"summary\":");
            push_json_str(&mut out, &first.body);
            out.push_str(",\"source\":");
            push_json_str(&mut out, &first.service_name);
            let _ = write!(out, ",\"severity\":\"{pd_sev}\"}}}}");
        }
        // Snowflake, Sentinel, Webhook -> clean structured JSON array
        _ => {
            out.push('[');
            for (i, l) in logs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{{\"timestamp_ns\":{},\"service\":", l.timestamp_ns);
                push_json_str(&mut out, &l.service_name);
                out.push_str(",\"severity\":");
                push_json_str(&mut out, &l.severity_text);
                out.push_str(",\"body\":");
                push_json_str(&mut out, &l.body);
                out.push('}');
            }
            out.push(']');
        }
    }
    out
}

/// Transmit an encoded batch to an HTTP destination with bounded timeout and exponential backoff.
pub async fn send_http_destination_batch(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
) -> HttpDeliverOutcome {
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 120_000));
    let max_retries = cfg.max_retries.min(10);
    let token = resolve_secret(&cfg.token_env, &cfg.token);
    let password = resolve_secret(&cfg.password_env, &cfg.password);

    let mut attempt = 0u32;
    loop {
        let mut rb = Request::builder()
            .method(Method::POST)
            .uri(&batch.uri)
            .header(CONTENT_TYPE, batch.content_type)
            .header(USER_AGENT, concat!("hallow/", env!("CARGO_PKG_VERSION")));
        if let Some(enc) = batch.content_encoding {
            rb = rb.header(CONTENT_ENCODING, enc);
        }
        if let Some((hk, hv)) = batch.extra_header {
            rb = rb.header(hk, hv);
        }
        for (hk, hv) in &cfg.extra_headers {
            if let Ok(name) = HeaderName::from_bytes(hk.trim().as_bytes()) {
                rb = rb.header(name, hv.as_str());
            }
        }

        // Apply configured or connector-default authentication header (including AWS SigV4 for Kinesis)
        rb = apply_dest_auth_or_sigv4(rb, cfg, batch, token.as_deref(), password.as_deref());

        let Ok(req) = rb.body(Full::new(batch.body.clone())) else {
            return HttpDeliverOutcome::Failed {
                reason: "invalid HTTP request".to_owned(),
                retries: attempt,
            };
        };

        let res = tokio::time::timeout(timeout, client.request(req)).await;
        match res {
            Ok(Ok(resp)) if resp.status().is_success() => {
                let _ = resp.into_body().collect().await;
                return HttpDeliverOutcome::Delivered {
                    events: batch.event_count,
                    bytes: batch.body.len(),
                    retries: attempt,
                };
            }
            Ok(Ok(resp)) => {
                let status = resp.status();
                let _ = resp.into_body().collect().await;
                let retryable = status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error();
                if !retryable || attempt >= max_retries {
                    return HttpDeliverOutcome::Failed {
                        reason: format!("HTTP {status}"),
                        retries: attempt,
                    };
                }
            }
            Ok(Err(e)) => {
                if attempt >= max_retries {
                    return HttpDeliverOutcome::Failed {
                        reason: format!("transport error: {e}"),
                        retries: attempt,
                    };
                }
            }
            Err(_) => {
                if attempt >= max_retries {
                    return HttpDeliverOutcome::Failed {
                        reason: "request timeout".to_owned(),
                        retries: attempt,
                    };
                }
            }
        }
        attempt += 1;
        let backoff_ms = 25u64.saturating_mul(1u64 << attempt.min(5)).min(1_000);
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
    }
}

fn apply_dest_auth_or_sigv4(
    mut rb: http::request::Builder,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
    token: Option<&str>,
    password: Option<&str>,
) -> http::request::Builder {
    if cfg.kind == DestinationKind::Kinesis
        && (cfg.auth_mode.is_empty()
            || cfg.auth_mode.eq_ignore_ascii_case("auto")
            || cfg.auth_mode.eq_ignore_ascii_case("aws_sigv4"))
    {
        let access_key = if cfg.username.trim().is_empty() {
            std::env::var("AWS_ACCESS_KEY_ID")
                .ok()
                .filter(|v| !v.trim().is_empty())
        } else {
            Some(cfg.username.trim().to_owned())
        };
        let secret_key = password.or(token).map(str::to_owned).or_else(|| {
            std::env::var("AWS_SECRET_ACCESS_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty())
        });
        let session_token = std::env::var("AWS_SESSION_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty());
        if let (Some(ak), Some(sk)) = (access_key, secret_key) {
            let region = if cfg.dlq_region.trim().is_empty() {
                std::env::var("AWS_REGION")
                    .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                    .ok()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| "us-east-1".to_owned())
            } else {
                cfg.dlq_region.trim().to_owned()
            };
            for (hk, hv) in crate::sources::cloud_streams::sign_kinesis_put_headers(
                &batch.uri,
                &region,
                &batch.body,
                &ak,
                &sk,
                session_token.as_deref(),
            ) {
                if hk != "content-type"
                    && hk != "x-amz-target"
                    && let Ok(name) = HeaderName::from_bytes(hk.as_bytes())
                {
                    rb = rb.header(name, hv);
                }
            }
            return rb;
        }
    }
    apply_dest_auth(rb, cfg, token, password)
}

fn apply_dest_auth(
    mut rb: http::request::Builder,
    cfg: &DestinationConfig,
    token: Option<&str>,
    password: Option<&str>,
) -> http::request::Builder {
    let mode = if cfg.auth_mode.eq_ignore_ascii_case("auto") || cfg.auth_mode.is_empty() {
        match cfg.kind {
            DestinationKind::SplunkHec => "splunk",
            DestinationKind::DatadogLogs | DestinationKind::DatadogSeries => "datadog",
            DestinationKind::Clickhouse => "clickhouse",
            DestinationKind::ElasticBulk
            | DestinationKind::Loki
            | DestinationKind::Snowflake
            | DestinationKind::Bigquery
            | DestinationKind::Sentinel
            | DestinationKind::Logscale
            | DestinationKind::GoogleSecops
            | DestinationKind::PromRemoteWrite
            | DestinationKind::Pubsub
            | DestinationKind::OtlpHttp
            | DestinationKind::Webhook => {
                if cfg.username.is_empty() {
                    "bearer"
                } else {
                    "basic"
                }
            }
            DestinationKind::EventHubs => "event_hubs_sas",
            _ => "none",
        }
    } else {
        cfg.auth_mode.as_str()
    };

    match mode {
        "splunk" => {
            if let Some(t) = token {
                rb = rb.header(AUTHORIZATION, format!("Splunk {t}"));
            }
        }
        "datadog" => {
            if let Some(t) = token {
                rb = rb.header("dd-api-key", t);
            }
        }
        "clickhouse" => {
            if !cfg.username.is_empty() {
                rb = rb.header("x-clickhouse-user", cfg.username.as_str());
            } else if password.or(token).is_some() {
                rb = rb.header("x-clickhouse-user", "default");
            }
            if let Some(p) = password.or(token) {
                rb = rb.header("x-clickhouse-key", p);
            }
        }
        "bearer" => {
            if let Some(t) = token {
                rb = rb.header(AUTHORIZATION, format!("Bearer {t}"));
            }
        }
        "api_key" => {
            if let Some(t) = token
                && let Ok(name) = HeaderName::from_bytes(cfg.auth_header.trim().as_bytes())
            {
                rb = rb.header(name, t);
            }
        }
        "basic" => {
            let p = password.or(token).unwrap_or("");
            let raw = format!("{}:{p}", cfg.username);
            rb = rb.header(
                AUTHORIZATION,
                format!("Basic {}", encode_base64(raw.as_bytes())),
            );
        }
        "event_hubs_sas" => {
            if !cfg.username.is_empty()
                && let Some(key) = password.or(token)
            {
                let expiry = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(3600, |d| d.as_secs().saturating_add(3600));
                let sas = crate::sources::cloud_streams::build_event_hubs_sas_token(
                    &cfg.endpoint,
                    &cfg.username,
                    key,
                    expiry,
                );
                rb = rb.header(AUTHORIZATION, sas);
            } else if let Some(t) = token {
                rb = rb.header(AUTHORIZATION, t);
            }
        }
        _ => {}
    }
    rb
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::{
        HttpIntakeConfig, OtlpLogBatchEncoder, OtlpMetricBatchEncoder, SourceMetrics, SourceSink,
        spawn_http_intake_source,
    };
    use http::Response;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    #[derive(Default)]
    struct SinkCapture {
        logs: Mutex<Vec<Bytes>>,
        metrics: Mutex<Vec<Bytes>>,
    }

    impl SourceSink for SinkCapture {
        fn send_logs(&self, b: Bytes) -> bool {
            self.logs.lock().unwrap().push(b);
            true
        }
        fn send_metrics(&self, b: Bytes) -> bool {
            self.metrics.lock().unwrap().push(b);
            true
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_roundtrip_http_destinations_against_real_intake_and_vendor_receivers() {
        // 1. Live end-to-end round-trip: encode with Hallow destinations -> transmit over TCP HTTP
        // -> decode with Hallow's OWN live HTTP intake (Splunk HEC, Datadog Logs/Series, Elastic _bulk, Loki, PromRW)!
        let cap = Arc::new(SinkCapture::default());
        let src_metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let intake = spawn_http_intake_source(
            &HttpIntakeConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                splunk_hec_token: "live-hec".to_owned(),
                datadog_api_key: "live-dd".to_owned(),
                bearer_token: "live-bearer".to_owned(),
                ..Default::default()
            },
            Arc::clone(&cap) as Arc<dyn SourceSink>,
            Arc::clone(&src_metrics),
            rx,
        )
        .unwrap();
        let intake_addr = intake.addr.unwrap();
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        let mut lenc = OtlpLogBatchEncoder::new("test");
        lenc.push_record(
            b"checkout",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"payment failed",
            &[],
        );
        lenc.push_record(
            b"auth",
            1_700_000_001_000_000_000,
            9,
            b"INFO",
            b"token ok",
            &[],
        );
        let (log_wire, _) = lenc.finish().unwrap();

        let mut menc = OtlpMetricBatchEncoder::new("test", b"checkout");
        menc.push_gauge_or_sum(
            b"http_requests_total",
            true,
            1_700_000_000_000_000_000,
            42.0,
            &[(b"env", b"prod")],
        );
        let (metric_wire, _) = menc.finish().unwrap();

        let cases = [
            (
                DestinationConfig {
                    name: "hec".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: format!("http://{intake_addr}"),
                    token: "live-hec".to_owned(),
                    compression: "gzip".to_owned(),
                    ..Default::default()
                },
                DestSignal::Logs,
                &log_wire,
            ),
            (
                DestinationConfig {
                    name: "dd-logs".to_owned(),
                    kind: DestinationKind::DatadogLogs,
                    endpoint: format!("http://{intake_addr}"),
                    token: "live-dd".to_owned(),
                    compression: "gzip".to_owned(),
                    ..Default::default()
                },
                DestSignal::Logs,
                &log_wire,
            ),
            (
                DestinationConfig {
                    name: "dd-series".to_owned(),
                    kind: DestinationKind::DatadogSeries,
                    endpoint: format!("http://{intake_addr}"),
                    token: "live-dd".to_owned(),
                    ..Default::default()
                },
                DestSignal::Metrics,
                &metric_wire,
            ),
            (
                DestinationConfig {
                    name: "es".to_owned(),
                    kind: DestinationKind::ElasticBulk,
                    endpoint: format!("http://{intake_addr}"),
                    token: "live-bearer".to_owned(),
                    ..Default::default()
                },
                DestSignal::Logs,
                &log_wire,
            ),
            (
                DestinationConfig {
                    name: "loki".to_owned(),
                    kind: DestinationKind::Loki,
                    endpoint: format!("http://{intake_addr}"),
                    token: "live-bearer".to_owned(),
                    ..Default::default()
                },
                DestSignal::Logs,
                &log_wire,
            ),
            (
                DestinationConfig {
                    name: "prw".to_owned(),
                    kind: DestinationKind::PromRemoteWrite,
                    endpoint: format!("http://{intake_addr}"),
                    token: "live-bearer".to_owned(),
                    ..Default::default()
                },
                DestSignal::Metrics,
                &metric_wire,
            ),
        ];

        for (cfg, sig, wire) in &cases {
            let batch = encode_http_destination_batch(cfg, *sig, wire).unwrap();
            let res = send_http_destination_batch(&client, cfg, &batch).await;
            assert!(
                matches!(res, HttpDeliverOutcome::Delivered { .. }),
                "destination {} failed: {res:?}",
                cfg.name
            );
        }

        assert_eq!(src_metrics.splunk_hec_events.load(Ordering::Relaxed), 2);
        assert_eq!(src_metrics.datadog_logs.load(Ordering::Relaxed), 2);
        assert_eq!(src_metrics.datadog_series.load(Ordering::Relaxed), 1);
        assert_eq!(src_metrics.elastic_bulk_events.load(Ordering::Relaxed), 2);
        assert_eq!(src_metrics.loki_events.load(Ordering::Relaxed), 2);
        assert_eq!(src_metrics.prom_rw_samples.load(Ordering::Relaxed), 1);
        let _ = tx.send(true);
        intake.join().await;

        // 2. Live HTTP receiver checking ClickHouse, BigQuery, LogScale, SecOps, Slack, PagerDuty,
        //    Snowflake, Sentinel, OtlpHttp + retry on transient 503 + permanent 400 failure!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let reqs = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let flaky_hits = Arc::new(AtomicUsize::new(0));
        let reqs_c = Arc::clone(&reqs);
        let flaky_c = Arc::clone(&flaky_hits);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let r_c = Arc::clone(&reqs_c);
                let f_c = Arc::clone(&flaky_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let r_i = Arc::clone(&r_c);
                        let f_i = Arc::clone(&f_c);
                        async move {
                            let uri_s = req.uri().to_string();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            if uri_s == "/flaky" && f_i.fetch_add(1, Ordering::Relaxed) == 0 {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                                return Ok::<_, Infallible>(r);
                            }
                            if uri_s == "/bad" {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::BAD_REQUEST;
                                return Ok(r);
                            }
                            r_i.lock()
                                .unwrap()
                                .push((uri_s, String::from_utf8_lossy(&body).into_owned()));
                            Ok(Response::new(Full::new(Bytes::new())))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        for (kind, path) in [
            (DestinationKind::Clickhouse, ""),
            (DestinationKind::Bigquery, "/bq"),
            (DestinationKind::Logscale, "/ls"),
            (DestinationKind::GoogleSecops, "/secops"),
            (DestinationKind::Slack, "/slack"),
            (DestinationKind::Pagerduty, "/pd"),
            (DestinationKind::Snowflake, "/sf"),
            (DestinationKind::Sentinel, "/sentinel"),
            (DestinationKind::Kinesis, "/kinesis"),
            (DestinationKind::Pubsub, "/pubsub"),
            (DestinationKind::EventHubs, "/eventhubs"),
            (DestinationKind::Webhook, "/flaky"),
            (DestinationKind::OtlpHttp, ""),
        ] {
            let cfg = DestinationConfig {
                name: kind.as_str().to_owned(),
                kind,
                endpoint: format!("http://{mock_addr}{path}"),
                username: "default".to_owned(),
                password: "pw".to_owned(),
                topic: "hallow-events".to_owned(),
                index: "routing-key".to_owned(),
                ..Default::default()
            };
            let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, &log_wire).unwrap();
            let outcome = send_http_destination_batch(&client, &cfg, &batch).await;
            assert!(
                matches!(outcome, HttpDeliverOutcome::Delivered { .. }),
                "{kind:?}: {outcome:?}"
            );
        }

        // Permanent 400 fails immediately without looping forever
        let bad_cfg = DestinationConfig {
            name: "bad".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: format!("http://{mock_addr}/bad"),
            auth_mode: "api_key".to_owned(),
            token: "k".to_owned(),
            ..Default::default()
        };
        let bad_batch =
            encode_http_destination_batch(&bad_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch(&client, &bad_cfg, &bad_batch).await,
            HttpDeliverOutcome::Failed { retries: 0, .. }
        ));

        {
            let seen = reqs.lock().unwrap();
            assert!(seen.iter().any(|(u, b)| {
                u.contains("INSERT+INTO+hallow_logs+FORMAT+JSONEachRow")
                    && b.contains("payment failed")
            }));
            assert!(
                seen.iter()
                    .any(|(u, b)| u == "/bq" && b.contains("\"rows\""))
            );
            assert!(
                seen.iter()
                    .any(|(u, b)| u == "/ls" && b.contains("\"rawstring\""))
            );
            assert!(
                seen.iter()
                    .any(|(u, b)| u == "/secops" && b.contains("\"logText\""))
            );
            assert!(
                seen.iter()
                    .any(|(u, b)| u == "/slack" && b.contains("(+1 more)"))
            );
            assert!(
                seen.iter()
                    .any(|(u, b)| u == "/pd" && b.contains("\"routing_key\":\"routing-key\""))
            );
            assert!(seen.iter().any(|(u, b)| u == "/kinesis"
                && b.contains("\"StreamName\":\"hallow-events\"")
                && b.contains("\"Records\":[")));
            assert!(
                seen.iter()
                    .any(|(u, b)| u == "/pubsub" && b.contains("\"messages\":["))
            );
            assert!(
                seen.iter()
                    .any(|(u, b)| u == "/eventhubs" && b.contains("\"Body\":"))
            );
        }
        assert_eq!(flaky_hits.load(Ordering::Relaxed), 2);

        // Empty / undecodable payloads return None across every sink kind
        let empty_otlp = DestinationConfig {
            kind: DestinationKind::OtlpHttp,
            endpoint: format!("http://{mock_addr}"),
            ..Default::default()
        };
        assert!(
            encode_http_destination_batch(&empty_otlp, DestSignal::Logs, &Bytes::new()).is_none()
        );
        for kind in [
            DestinationKind::SplunkHec,
            DestinationKind::DatadogLogs,
            DestinationKind::DatadogSeries,
            DestinationKind::ElasticBulk,
            DestinationKind::Loki,
            DestinationKind::Clickhouse,
            DestinationKind::PromRemoteWrite,
            DestinationKind::Kinesis,
            DestinationKind::Pubsub,
            DestinationKind::EventHubs,
            DestinationKind::Webhook,
            DestinationKind::Kafka,
        ] {
            let empty_cfg = DestinationConfig {
                kind,
                endpoint: format!("http://{mock_addr}"),
                ..Default::default()
            };
            assert!(
                encode_http_destination_batch(&empty_cfg, DestSignal::Logs, &Bytes::new())
                    .is_none()
            );
        }
        for mode in ["none", "bearer", "splunk", "api_key", "basic"] {
            let mut mcfg = DestinationConfig {
                name: format!("auth_{mode}"),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{mock_addr}/auth"),
                auth_mode: mode.to_owned(),
                token: "tok".to_owned(),
                username: "u".to_owned(),
                password: "p".to_owned(),
                compression: "gzip".to_owned(),
                ..Default::default()
            };
            mcfg.extra_headers
                .insert("X-Custom".to_owned(), "val".to_owned());
            let b = encode_http_destination_batch(&mcfg, DestSignal::Logs, &log_wire).unwrap();
            assert!(matches!(
                send_http_destination_batch(&client, &mcfg, &b).await,
                HttpDeliverOutcome::Delivered { .. }
            ));
        }
        // OtlpHttp trace & metric routing + ClickHouse custom query URL
        let otlp_cfg = DestinationConfig {
            kind: DestinationKind::OtlpHttp,
            endpoint: format!("http://{mock_addr}"),
            ..Default::default()
        };
        assert!(
            encode_http_destination_batch(&otlp_cfg, DestSignal::Traces, &Bytes::from_static(b"x"))
                .unwrap()
                .uri
                .ends_with("/v1/traces")
        );
        assert!(
            encode_http_destination_batch(
                &otlp_cfg,
                DestSignal::Metrics,
                &Bytes::from_static(b"x")
            )
            .unwrap()
            .uri
            .ends_with("/v1/metrics")
        );
        let ch_custom = DestinationConfig {
            kind: DestinationKind::Clickhouse,
            endpoint: format!("http://{mock_addr}/?query=INSERT+INTO+custom+FORMAT+JSONEachRow"),
            ..Default::default()
        };
        assert!(
            encode_http_destination_batch(&ch_custom, DestSignal::Logs, &log_wire)
                .unwrap()
                .uri
                .contains("INSERT+INTO+custom")
        );

        // Transport error retry exhaustion + invalid URI failure path
        let dead_cfg = DestinationConfig {
            name: "dead".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:1/dead".to_owned(),
            max_retries: 1,
            timeout_ms: 200,
            ..Default::default()
        };
        let dead_b = encode_http_destination_batch(&dead_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch(&client, &dead_cfg, &dead_b).await,
            HttpDeliverOutcome::Failed { retries: 1, .. }
        ));
        let invalid_uri_batch = EncodedHttpBatch {
            uri: "http://[invalid-uri".to_owned(),
            content_type: "application/json",
            content_encoding: None,
            extra_header: None,
            body: Bytes::from_static(b"{}"),
            event_count: 1,
        };
        assert!(matches!(
            send_http_destination_batch(&client, &dead_cfg, &invalid_uri_batch).await,
            HttpDeliverOutcome::Failed { .. }
        ));
        srv.abort();
    }

    #[test]
    fn clickhouse_row_binary_and_dynamic_template_interpolation() {
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("t");
        enc.push_record(
            b"payments/v1",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"declined",
            &[],
        );
        let (log_wire, _) = enc.finish().unwrap();

        // ClickHouse RowBinary + sanitized dynamic table name
        let ch_bin = DestinationConfig {
            name: "ch-bin".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: "http://127.0.0.1:8123".to_owned(),
            database: "otel".to_owned(),
            table: "logs_${service}".to_owned(),
            format: "row_binary".to_owned(),
            compression: "none".to_owned(),
            ..Default::default()
        };
        let encoded = encode_http_destination_batch(&ch_bin, DestSignal::Logs, &log_wire).unwrap();
        assert_eq!(encoded.content_type, "application/octet-stream");
        assert!(
            encoded
                .uri
                .contains("INSERT+INTO+logs_payments_v1+FORMAT+RowBinary")
        );
        let decoded = crate::stateful::decode_clickhouse_row_binary(&encoded.body).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].service_name, "payments/v1");
        assert_eq!(decoded[0].body, "declined");

        // Dynamic Splunk HEC index, Elastic _bulk _index, and Kinesis stream interpolation
        let splunk_cfg = DestinationConfig {
            kind: DestinationKind::SplunkHec,
            endpoint: "http://127.0.0.1:8088".to_owned(),
            index: "idx-${service}-${severity}".to_owned(),
            ..Default::default()
        };
        let sp = encode_http_destination_batch(&splunk_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(String::from_utf8_lossy(&sp.body).contains("\"index\":\"idx-payments_v1-ERROR\""));

        let es_cfg = DestinationConfig {
            kind: DestinationKind::ElasticBulk,
            endpoint: "http://127.0.0.1:9200".to_owned(),
            index: "logs-${severity}".to_owned(),
            ..Default::default()
        };
        let es = encode_http_destination_batch(&es_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(String::from_utf8_lossy(&es.body).contains("\"_index\":\"logs-ERROR\""));

        let kin_cfg = DestinationConfig {
            kind: DestinationKind::Kinesis,
            endpoint: "http://127.0.0.1:4566".to_owned(),
            topic: "stream-${service}".to_owned(),
            ..Default::default()
        };
        let kin = encode_http_destination_batch(&kin_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(
            String::from_utf8_lossy(&kin.body).contains("\"StreamName\":\"stream-payments_v1\"")
        );

        // NATS is a wire sink (not HTTP)
        let nats_cfg = DestinationConfig {
            kind: DestinationKind::Nats,
            ..Default::default()
        };
        assert!(encode_http_destination_batch(&nats_cfg, DestSignal::Logs, &log_wire).is_none());
    }

    #[test]
    fn clickhouse_auth_defaults_username_when_key_present() {
        let cfg_token_only = DestinationConfig {
            kind: DestinationKind::Clickhouse,
            ..Default::default()
        };
        let req = apply_dest_auth(
            Request::builder().uri("http://127.0.0.1:8123/"),
            &cfg_token_only,
            Some("ch-secret"),
            None,
        )
        .body(())
        .unwrap();
        assert_eq!(req.headers().get("x-clickhouse-user").unwrap(), "default");
        assert_eq!(req.headers().get("x-clickhouse-key").unwrap(), "ch-secret");

        let cfg_explicit = DestinationConfig {
            kind: DestinationKind::Clickhouse,
            username: "analyst".to_owned(),
            ..Default::default()
        };
        let req2 = apply_dest_auth(
            Request::builder().uri("http://127.0.0.1:8123/"),
            &cfg_explicit,
            None,
            Some("pw2"),
        )
        .body(())
        .unwrap();
        assert_eq!(req2.headers().get("x-clickhouse-user").unwrap(), "analyst");
        assert_eq!(req2.headers().get("x-clickhouse-key").unwrap(), "pw2");

        let req_anon = apply_dest_auth(
            Request::builder().uri("http://127.0.0.1:8123/"),
            &cfg_token_only,
            None,
            None,
        )
        .body(())
        .unwrap();
        assert!(req_anon.headers().get("x-clickhouse-user").is_none());
        assert!(req_anon.headers().get("x-clickhouse-key").is_none());
    }
}
