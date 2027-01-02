//! Pure-safe HTTP/SIEM/Analytics destination encoders & async pipelined senders
//! (`#![forbid(unsafe_code)]`, 0 new crates).
//!
//! Encodes OTLP wire batches natively for:
//! - **OTLP/gRPC (`HTTP/2`)** (`POST /opentelemetry.proto.collector.<signal>.v1.<Svc>/Export`)
//! - **Splunk HEC** (`POST /services/collector/event`)
//! - **Datadog** (`POST /api/v2/logs`, `POST /api/v2/series`)
//! - **Elasticsearch / `OpenSearch`** (`POST /_bulk`, with native AWS `SigV4` `es`/`aoss` signing)
//! - **Grafana Loki** (`POST /loki/api/v1/push`)
//! - **`ClickHouse`** (`POST /?query=INSERT+INTO+<table>+FORMAT+(JSONEachRow|RowBinary|ArrowStream)`)
//! - **Prometheus Remote Write** (`POST /api/v1/write`, Snappy `prompb.WriteRequest`)
//! - **AWS `CloudWatch` Logs, Kinesis, Data Firehose and SQS** (`POST /` with AWS `SigV4` signing)
//! - **GCP Cloud Logging** (`POST /v2/entries:write`, automatic cached Metadata Server Bearer auth)
//! - **Azure Monitor Logs Ingestion** (`POST <dce>/dataCollectionRules/.../streams/...`, automatic IMDS Bearer auth)
//! - **Snowflake / `BigQuery` / Microsoft Sentinel / `CrowdStrike` `LogScale` / Google `SecOps` /
//!   Slack / `PagerDuty` / Generic Webhook / OTLP HTTP**.

use crate::cloud_auth::{AwsAuthEndpoints, AwsCredentials, assume_role};
use crate::destinations::answers::{self, NotTaken};
use crate::destinations::fields::RECORD_ATTRIBUTES;
use crate::destinations::router::count_otlp_batch_events;
use crate::destinations::shape::{SPLUNK_SOURCE, SPLUNK_SOURCETYPE, Wanted, fill, logs_for};
use crate::destinations::{
    DestSignal, DestinationConfig, DestinationKind, ExtractedLog, ExtractedMetric,
    combine_otlp_items, compress_outbound, encode_extracted_metrics_otlp, extract_messages,
    extract_otlp_metrics, find_otlp_log_event_id, push_json_str, snappy_compress,
    split_repeated_proto_field_in_half, utf8_lossy,
};
use crate::direct_path::append_attribute;
use crate::logs::{EmittedLog, LogBatchFramer};
use crate::sources::collectors::encode_base64;
use crate::sources::{mini_json, resolve_secret};
use crate::tls::{HallowHttpClient, RequestBody, full_error, read_body, sumo_secret_range};
use crate::wire::{LogRecordView, append_len_field, encode_varint, scan_export_logs_request};
use arrow_array::builder::{MapBuilder, StringBuilder};
use arrow_array::{Array as _, ArrayRef, RecordBatch, StringArray, UInt8Array, UInt64Array};
use arrow_schema::{DataType, Field, Schema};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HOST, USER_AGENT};
use http::{HeaderName, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, hmac};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// An answer about thousands of rows can have a long error for each.
const MAX_ANSWER_BYTES: usize = 64 * 1024 * 1024;

/// Encoded outbound HTTP request ready to transmit to a destination endpoint.
#[derive(Debug, Clone)]
pub struct EncodedHttpBatch {
    pub uri: String,
    pub content_type: &'static str,
    pub content_encoding: Option<&'static str>,
    pub extra_header: Option<(&'static str, &'static str)>,
    pub body: Bytes,
    /// Exact uncompressed encoded payload size in bytes (before gzip/zstd/snappy).
    pub raw_encoded_bytes: usize,
    pub event_count: usize,
}

impl EncodedHttpBatch {
    /// Returns `true` when this encoded batch exceeds the documented hard payload or record
    /// cap for `kind` (checked against both uncompressed encoded size and wire body size).
    pub fn exceeds_vendor_cap(&self, kind: DestinationKind) -> bool {
        let Some(cap) = kind.vendor_payload_cap() else {
            return false;
        };
        if self.raw_encoded_bytes > cap.max_uncompressed_bytes {
            return true;
        }
        let wire_cap = if self.content_encoding.is_some() {
            cap.max_compressed_wire_bytes.unwrap_or(cap.max_wire_bytes)
        } else {
            cap.max_wire_bytes
        };
        if self.body.len() > wire_cap {
            return true;
        }
        cap.max_records.is_some_and(|mr| self.event_count > mr)
    }
}

/// Classification of an outbound HTTP/gRPC delivery failure driving WAL vs. DLQ/quarantine routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpFailureClass {
    /// Transient transport/timeout/429/5xx or Splunk indexer ack timeout (retry / retain in WAL).
    Retryable,
    /// Permanent client rejection (e.g. HTTP 400/413/422) — route to DLQ or bounded quarantine, never block WAL.
    Permanent,
    /// Authentication or authorization failure (HTTP 401/403, gRPC 7/16) — retain in WAL and alert.
    Auth,
    /// Missing upstream resource (HTTP 404, e.g. `ClickHouse` missing table/DB) — retain in WAL, retry, and alert.
    NotFound,
}

/// Outcome of delivering one batch to an HTTP destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpDeliverOutcome {
    Delivered {
        events: usize,
        bytes: usize,
        retries: u32,
        ack_timeouts: u32,
        /// `true` when `splunk_hec_ack_enabled = true` but the HTTP 200 response omitted `ackId`
        /// (server accepted the data without indexer ack — treated as a config error, not resent).
        ack_config_error: bool,
        /// Those of `events` that the destination did not take, although it answered with success.
        not_taken: NotTaken,
    },
    Failed {
        reason: String,
        retries: u32,
        class: HttpFailureClass,
        ack_timeouts: u32,
        status_code: Option<u16>,
    },
}

/// Encode an OTLP wire payload into the native HTTP wire format for `cfg.kind`.
pub fn encode_http_destination_batch(
    cfg: &DestinationConfig,
    signal: DestSignal,
    otlp_payload: &Bytes,
) -> Option<EncodedHttpBatch> {
    encode_http_destination_batch_with_uid(cfg, signal, otlp_payload, 0)
}

/// Encode an OTLP wire payload into the native HTTP wire format for `cfg.kind`, incorporating
/// a stable `batch_uid` so per-event IDs (e.g. Splunk HEC `fields.hallow_event_id`) remain
/// identical across retries and WAL replays while staying unique across distinct batches.
pub fn encode_http_destination_batch_with_uid(
    cfg: &DestinationConfig,
    signal: DestSignal,
    otlp_payload: &Bytes,
    batch_uid: u64,
) -> Option<EncodedHttpBatch> {
    encode_http_destination_batch_from_items(cfg, signal, &[(batch_uid, otlp_payload.clone())])
}

/// Split a single OTLP wire payload in half so an oversized single batch can fit under a
/// vendor's hard encoded payload cap. For `Logs`, every record's `hallow_event_id` is
/// stamped explicitly before splitting so event IDs stay identical across splits.
pub fn split_otlp_payload_in_half(
    signal: DestSignal,
    payload: &Bytes,
    batch_uid: u64,
) -> Option<(Bytes, Bytes)> {
    match signal {
        DestSignal::Logs => split_otlp_logs_payload_in_half(payload, batch_uid),
        DestSignal::Metrics => {
            if let Some(halves) = split_repeated_proto_field_in_half(payload, 1) {
                return Some(halves);
            }
            let mets = extract_otlp_metrics(payload);
            if mets.len() < 2 {
                return None;
            }
            let mid = mets.len() / 2;
            Some((
                encode_extracted_metrics_otlp(&mets[..mid]),
                encode_extracted_metrics_otlp(&mets[mid..]),
            ))
        }
        DestSignal::Traces => split_repeated_proto_field_in_half(payload, 1),
    }
}

fn split_otlp_logs_payload_in_half(payload: &Bytes, batch_uid: u64) -> Option<(Bytes, Bytes)> {
    let mut total = 0;
    let _ = scan_export_logs_request(payload, |_| total += 1);
    if total < 2 {
        return None;
    }
    let half = |i| Some(usize::from(i >= total / 2));
    let [left, right] = part_otlp_logs(payload, Some(batch_uid), half);
    Some((left?, right?))
}

/// The logs of `payload` in `N` parts. `part` says which one a log goes to by its place, or that it
/// is left out. With a `batch_uid` the logs keep the `hallow_event_id` they have in `payload`.
pub(crate) fn part_otlp_logs<const N: usize>(
    payload: &[u8],
    batch_uid: Option<u64>,
    mut part: impl FnMut(usize) -> Option<usize>,
) -> [Option<Bytes>; N] {
    let mut parts = [(); N].map(|()| LogBatchFramer::new(usize::MAX));
    let mut seen = 0;
    let mut record = Vec::new();
    let _ = scan_export_logs_request(payload, |log| {
        let at = seen;
        seen += 1;
        let Some(to) = part(at) else {
            return;
        };
        record.clear();
        record.extend_from_slice(log.raw_log_record);
        // (the id depends on the place in the batch, which changes here)
        if let Some(batch_uid) = batch_uid
            && find_otlp_log_event_id(log.raw_log_record).is_none()
        {
            let id = made_event_id(batch_uid, at, &log);
            append_attribute(
                RECORD_ATTRIBUTES,
                b"hallow_event_id",
                id.as_bytes(),
                &mut record,
            );
        }
        parts[to].push(&EmittedLog {
            raw_resource: log.raw_resource,
            raw_scope: log.raw_scope,
            raw_log_record: &record,
            again: None,
        });
    });
    parts.map(|mut part| part.take_batch().map(|(logs, _)| logs))
}

/// The settings of `cfg` that can differ from log to log, although one request has only one of each.
fn names_per_request(cfg: &DestinationConfig) -> Vec<&str> {
    let names = match cfg.kind {
        DestinationKind::Kafka
        | DestinationKind::Nats
        | DestinationKind::Redis
        | DestinationKind::Kinesis
        | DestinationKind::Firehose => vec![&cfg.topic],
        DestinationKind::CloudwatchLogs => vec![&cfg.index, &cfg.topic],
        DestinationKind::Clickhouse | DestinationKind::Postgres => vec![&cfg.table],
        DestinationKind::ObjectStorage => vec![&cfg.endpoint],
        _ => Vec::new(),
    };
    names
        .into_iter()
        .map(|name| name.trim())
        .filter(|name| crate::expr::has_template_vars(name))
        .collect()
}

/// The logs of `payload` for each topic, stream, group, table or folder they go to. `None` if all go
/// to the same.
pub(crate) fn logs_by_name(
    cfg: &DestinationConfig,
    payload: &Bytes,
) -> Option<Vec<(String, Bytes)>> {
    let templates = names_per_request(cfg);
    if templates.is_empty() {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    let of_log: Vec<usize> = Wanted::to_name(cfg)
        .logs(payload)
        .iter()
        .map(|log| {
            let resolved = templates.iter().map(|t| resolve_log_template(t, log, ""));
            let name = resolved.collect::<Vec<_>>().join("\n");
            names.iter().position(|n| *n == name).unwrap_or_else(|| {
                names.push(name);
                names.len() - 1
            })
        })
        .collect();
    let logs_of = |at| {
        let [logs] = part_otlp_logs(payload, None, |i| (of_log.get(i) == Some(&at)).then_some(0));
        logs
    };
    let parts = names.into_iter().enumerate();
    Some(
        parts
            .filter_map(|(at, name)| Some((name, logs_of(at)?)))
            .collect(),
    )
}

/// The time in milliseconds and the place of each log, in the order in which `CloudWatch` gets them.
pub(crate) fn cloudwatch_order(logs: &[ExtractedLog]) -> Vec<(u64, usize)> {
    let now_ms = crate::sources::unix_now_ns() / 1_000_000;
    let time_of = |log: &ExtractedLog| match log.timestamp_ns {
        0 => now_ms,
        ns => ns / 1_000_000,
    };
    let mut order: Vec<_> = logs.iter().map(time_of).zip(0..).collect();
    order.sort_unstable();
    order
}

/// Encode one or more `(batch_uid, otlp_payload)` items into one or more [`EncodedHttpBatch`]es,
/// checking every encoded payload against `cfg.kind.vendor_payload_cap()` and splitting in half
/// recursively whenever the encoded size (uncompressed or wire) or record count exceeds the cap.
pub fn encode_http_batches_within_vendor_cap(
    cfg: &DestinationConfig,
    signal: DestSignal,
    items: &[(u64, Bytes)],
) -> Vec<EncodedHttpBatch> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut stack: Vec<Vec<(u64, Bytes)>> = vec![items.to_vec()];
    while let Some(mut chunk) = stack.pop() {
        let Some(batch) = encode_http_destination_batch_from_items(cfg, signal, &chunk) else {
            continue;
        };
        if !batch.exceeds_vendor_cap(cfg.kind) {
            out.push(batch);
            continue;
        }
        if chunk.len() > 1 {
            let mid = chunk.len() / 2;
            let right = chunk.split_off(mid);
            stack.push(right);
            stack.push(chunk);
            continue;
        }
        let (uid, ref payload) = chunk[0];
        if let Some((left, right)) = split_otlp_payload_in_half(signal, payload, uid) {
            stack.push(vec![(uid, right)]);
            stack.push(vec![(uid, left)]);
        } else {
            // Unsplittable single record: emit as-is so upstream returns 413 -> DLQ/quarantine.
            out.push(batch);
        }
    }
    out
}

/// Encode one or more `(batch_uid, otlp_payload)` items into a single [`EncodedHttpBatch`]
/// while preserving per-item `batch_uid` and local record indices for stable event IDs.
#[allow(clippy::too_many_lines)]
pub fn encode_http_destination_batch_from_items(
    cfg: &DestinationConfig,
    signal: DestSignal,
    items: &[(u64, Bytes)],
) -> Option<EncodedHttpBatch> {
    if items.is_empty() {
        return None;
    }
    if cfg.kind == DestinationKind::SplunkHec {
        let (raw, count) = encode_splunk_hec_ndjson_from_items(items, cfg);
        if count == 0 {
            return None;
        }
        let raw_encoded_bytes = raw.len();
        let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
        return Some(EncodedHttpBatch {
            uri: append_path_if_missing(&cfg.endpoint, "/services/collector/event"),
            content_type: "application/json",
            content_encoding: enc,
            extra_header: None,
            body,
            raw_encoded_bytes,
            event_count: count,
        });
    }

    let combined = combine_otlp_items(items);
    let otlp_payload = &combined;
    match cfg.kind {
        DestinationKind::OtlpHttp | DestinationKind::Databricks => {
            if otlp_payload.is_empty() {
                return None;
            }
            let suffix = match signal {
                DestSignal::Traces => "/v1/traces",
                DestSignal::Metrics => "/v1/metrics",
                DestSignal::Logs => "/v1/logs",
            };
            let uri = append_path_if_missing(&cfg.endpoint, suffix);
            let raw_encoded_bytes = otlp_payload.len();
            let event_count = usize::try_from(count_otlp_batch_events(signal, otlp_payload))
                .unwrap_or(usize::MAX);
            let (body, enc) = compress_outbound(cfg.effective_compression(), otlp_payload.clone());
            Some(EncodedHttpBatch {
                uri,
                content_type: "application/x-protobuf",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count,
            })
        }
        DestinationKind::OtlpGrpc => {
            if otlp_payload.is_empty() {
                return None;
            }
            let suffix = match signal {
                DestSignal::Traces => "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
                DestSignal::Metrics => {
                    "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"
                }
                DestSignal::Logs => "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
            };
            let uri = append_path_if_missing(&cfg.endpoint, suffix);
            let raw_encoded_bytes = 5usize.saturating_add(otlp_payload.len());
            let event_count = usize::try_from(count_otlp_batch_events(signal, otlp_payload))
                .unwrap_or(usize::MAX);
            let (body, grpc_enc) =
                encode_grpc_frame_with_compression(otlp_payload, cfg.effective_compression());
            Some(EncodedHttpBatch {
                uri,
                content_type: "application/grpc",
                content_encoding: None,
                extra_header: grpc_enc.map(|enc| ("grpc-encoding", enc)),
                body,
                raw_encoded_bytes,
                event_count,
            })
        }
        DestinationKind::SplunkHec => unreachable!("handled above"),
        DestinationKind::DatadogLogs => {
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_documents(&logs);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/api/v2/logs"),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::DatadogSeries => {
            let mets = extract_otlp_metrics(otlp_payload);
            if mets.is_empty() {
                return None;
            }
            let raw = encode_datadog_series_json(&mets);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/api/v2/series"),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: mets.len(),
            })
        }
        DestinationKind::ElasticBulk | DestinationKind::Opensearch => {
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_bulk_ndjson(&logs, &cfg.index, cfg.is_data_stream.is_so());
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/_bulk"),
                content_type: "application/x-ndjson",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::Loki => {
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_loki_push_json(&logs, &cfg.labels);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/loki/api/v1/push"),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::Clickhouse => {
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let fmt_trim = cfg.format.trim();
            let (raw_bytes, fmt_name, content_type) =
                if fmt_trim.eq_ignore_ascii_case("arrow_stream") {
                    let raw = encode_clickhouse_arrow_stream(&logs, cfg.fields_name()).ok()?;
                    (raw, "ArrowStream", "application/octet-stream")
                } else if fmt_trim.eq_ignore_ascii_case("row_binary") {
                    (
                        crate::stateful::encode_clickhouse_row_binary(&logs),
                        "RowBinary",
                        "application/octet-stream",
                    )
                } else {
                    let raw = if cfg.has_own_rows() {
                        encode_document_lines(&logs)
                    } else {
                        encode_clickhouse_json_each_row(&logs)
                    };
                    (raw.into_bytes(), "JSONEachRow", "application/x-ndjson")
                };
            let raw_encoded_bytes = raw_bytes.len();
            let (body, enc) =
                compress_outbound(cfg.effective_compression(), Bytes::from(raw_bytes));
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
                if cfg.has_own_rows() {
                    // (the rows name the columns, and the time is a text)
                    let uri = clickhouse_insert_uri(base, db, &tbl, "", fmt_name);
                    format!("{uri}&date_time_input_format=best_effort")
                } else {
                    clickhouse_insert_uri(base, db, &tbl, cfg.fields_name(), fmt_name)
                }
            };
            Some(EncodedHttpBatch {
                uri,
                content_type,
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::PromRemoteWrite => {
            let mets = extract_otlp_metrics(otlp_payload);
            if mets.is_empty() {
                return None;
            }
            let wr = encode_prom_write_request(&mets);
            let raw_encoded_bytes = wr.len();
            let body = Bytes::from(snappy_compress(&wr));
            Some(EncodedHttpBatch {
                uri: append_path_if_missing(&cfg.endpoint, "/api/v1/write"),
                content_type: "application/x-protobuf",
                content_encoding: Some("snappy"),
                extra_header: Some(("x-prometheus-remote-write-version", "0.1.0")),
                body,
                raw_encoded_bytes,
                event_count: mets.len(),
            })
        }
        DestinationKind::Kinesis => {
            let logs = extract_messages(cfg, otlp_payload);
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
            let raw_encoded_bytes = raw.len();
            Some(EncodedHttpBatch {
                uri: cfg.aws_endpoint("kinesis"),
                content_type: "application/x-amz-json-1.1",
                content_encoding: None,
                extra_header: Some(("x-amz-target", "Kinesis_20131202.PutRecords")),
                body: Bytes::from(raw),
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::Firehose => {
            let logs = extract_messages(cfg, otlp_payload);
            let raw = encode_firehose_put_record_batch_json(&cfg.topic, &logs)?;
            Some(EncodedHttpBatch {
                uri: cfg.aws_endpoint("firehose"),
                content_type: "application/x-amz-json-1.1",
                content_encoding: None,
                extra_header: Some(("x-amz-target", "Firehose_20150804.PutRecordBatch")),
                raw_encoded_bytes: raw.len(),
                body: Bytes::from(raw),
                event_count: logs.len(),
            })
        }
        DestinationKind::Sqs => {
            let logs = extract_messages(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let queue = cfg.endpoint.trim();
            let is_fifo = cfg.is_fifo_queue();
            let ids = is_fifo.then(|| deduplication_ids(items));
            let raw = encode_sqs_send_message_batch_json(queue, &logs, ids.as_deref());
            Some(EncodedHttpBatch {
                uri: root_of(queue),
                content_type: "application/x-amz-json-1.0",
                content_encoding: None,
                extra_header: Some(("x-amz-target", "AmazonSQS.SendMessageBatch")),
                raw_encoded_bytes: raw.len(),
                body: Bytes::from(raw),
                event_count: logs.len(),
            })
        }
        DestinationKind::Pubsub => {
            let logs = extract_messages(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = crate::sources::cloud_streams::encode_pubsub_publish_json(&logs);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::EventHubs => {
            let logs = extract_messages(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = crate::sources::cloud_streams::encode_event_hubs_batch_json(&logs);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/vnd.microsoft.servicebus.json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::CloudwatchLogs => {
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw_group = if cfg.index.trim().is_empty() {
                "hallow-logs"
            } else {
                cfg.index.trim()
            };
            let group = resolve_log_template(raw_group, &logs[0], "hallow-logs");
            let raw_stream = if cfg.topic.trim().is_empty() {
                "hallow-events"
            } else {
                cfg.topic.trim()
            };
            let stream = resolve_log_template(raw_stream, &logs[0], "hallow-events");
            let raw = encode_cloudwatch_put_log_events_json(&group, &stream, &logs);
            let raw_encoded_bytes = raw.len();
            Some(EncodedHttpBatch {
                uri: cfg.aws_endpoint("logs"),
                content_type: "application/x-amz-json-1.1",
                content_encoding: None,
                extra_header: Some(("x-amz-target", "Logs_20140328.PutLogEvents")),
                body: Bytes::from(raw),
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::GcpLogging => {
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let log_name = resolve_gcp_log_name(cfg);
            let raw = encode_gcp_logging_entries_json(&log_name, &logs);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            let uri = if cfg.endpoint.trim().is_empty() {
                "https://logging.googleapis.com/v2/entries:write".to_owned()
            } else {
                cfg.endpoint.trim().to_owned()
            };
            Some(EncodedHttpBatch {
                uri,
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::AzureMonitor => {
            let (raw, count) = encode_azure_monitor_logs_json(cfg, otlp_payload);
            if count == 0 {
                return None;
            }
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.trim().to_owned(),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: count,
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
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let key = resolve_secret(&cfg.token_env, &cfg.token).filter(|_| token_is_in_body(cfg));
            let key = key.as_deref().unwrap_or(&cfg.index);
            let raw = encode_cloud_or_alert_json(cfg.kind, &logs, key);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/json",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::SumoLogic => {
            if signal != DestSignal::Logs {
                return None;
            }
            let logs = logs_for(cfg, otlp_payload);
            if logs.is_empty() {
                return None;
            }
            let raw = encode_sumo_logic_ndjson(&logs);
            let raw_encoded_bytes = raw.len();
            let (body, enc) = compress_outbound(cfg.effective_compression(), Bytes::from(raw));
            Some(EncodedHttpBatch {
                uri: cfg.endpoint.clone(),
                content_type: "application/x-ndjson",
                content_encoding: enc,
                extra_header: None,
                body,
                raw_encoded_bytes,
                event_count: logs.len(),
            })
        }
        DestinationKind::Kafka
        | DestinationKind::Nats
        | DestinationKind::Syslog
        | DestinationKind::SplunkS2s
        | DestinationKind::ObjectStorage
        | DestinationKind::Postgres
        | DestinationKind::Redis => None,
    }
}

/// The URL that rows are sent to. The columns are named when there is one more than usual, so that
/// it can be anywhere in the table.
pub(crate) fn clickhouse_insert_uri(
    base: &str,
    database: &str,
    table: &str,
    fields_name: &str,
    format: &str,
) -> String {
    let columns = if fields_name.is_empty() {
        String::new()
    } else {
        format!("+(timestamp_ns,severity_num,severity,service,body,{fields_name})")
    };
    format!("{base}/?database={database}&query=INSERT+INTO+{table}{columns}+FORMAT+{format}")
}

pub(super) fn resolve_log_template(tmpl: &str, log: &ExtractedLog, fallback: &str) -> String {
    if !crate::expr::has_template_vars(tmpl) {
        return tmpl.to_owned();
    }
    crate::expr::interpolate_template(tmpl, |name| log.value_of(name), fallback)
}

/// `endpoint` with `default_path`, unless it has a path of that kind already. What stands before one
/// (as in `https://otlp.example.com/otlp`, or behind a proxy) stays.
pub(crate) fn append_path_if_missing(endpoint: &str, default_path: &str) -> String {
    const OTLP: [&str; 3] = ["/v1/logs", "/v1/metrics", "/v1/traces"];
    let mut trimmed = endpoint.trim().trim_end_matches('/');
    let is_otlp = OTLP.contains(&default_path);
    if is_otlp && let Some(base) = OTLP.iter().find_map(|path| trimmed.strip_suffix(path)) {
        trimmed = base;
    }
    let uri = trimmed.parse::<http::Uri>().ok();
    let path = uri.as_ref().map_or("", http::Uri::path);
    let has_query = uri.as_ref().is_some_and(|uri| uri.query().is_some());
    let is_whole = match default_path {
        "/_bulk" => path.contains("_bulk"),
        "/loki/api/v1/push" => path.ends_with("/push"),
        // (such as `/opentelemetry/api/v1/push`)
        _ if is_otlp => {
            let mut parts = path.rsplit('/');
            parts.next().is_some_and(|last| last != "otlp") && parts.next() == Some("v1")
        }
        _ => !matches!(path, "" | "/"),
    };
    if trimmed.ends_with(default_path) || is_whole || has_query {
        return trimmed.to_owned();
    }
    format!("{trimmed}{default_path}")
}

/// Wrap an OTLP protobuf payload into a 5-byte gRPC length-prefixed wire frame
/// (`[compressed_flag: u8, payload_len_be: [u8; 4], payload_bytes...]`), optionally applying
/// `gzip` message compression (`grpc-encoding: gzip`, compressed flag `0x01`).
pub fn encode_grpc_frame_with_compression(
    payload: &[u8],
    compression: &str,
) -> (Bytes, Option<&'static str>) {
    if compression.trim().eq_ignore_ascii_case("gzip")
        && let (compressed, Some(_)) = compress_outbound("gzip", Bytes::copy_from_slice(payload))
    {
        let mut out = Vec::with_capacity(5 + compressed.len());
        out.push(1u8);
        let len = u32::try_from(compressed.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&compressed);
        return (Bytes::from(out), Some("gzip"));
    }
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0u8);
    let len = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    (Bytes::from(out), None)
}

/// The documents of `logs` for `_bulk` of Elasticsearch and `OpenSearch`, each after the name of its
/// index. A data stream only takes them with `create`, which old servers do not know without an id.
pub fn encode_bulk_ndjson(logs: &[ExtractedLog], index: &str, is_data_stream: bool) -> String {
    let action = if is_data_stream {
        "{\"create\":{\"_index\":"
    } else {
        "{\"index\":{\"_index\":"
    };
    let index = match index.trim() {
        "" => "hallow-logs",
        index => index,
    };
    let is_dynamic = crate::expr::has_template_vars(index);
    let mut out = String::with_capacity(logs.iter().map(|log| log.document.len() + 64).sum());
    for log in logs {
        out.push_str(action);
        if is_dynamic {
            // (no index has a name with large letters)
            let index = resolve_log_template(index, log, "hallow-logs").to_lowercase();
            push_json_str(&mut out, &index);
        } else {
            push_json_str(&mut out, index);
        }
        out.push_str("}}\n");
        out.push_str(&log.document);
        out.push('\n');
    }
    out
}

/// The documents of `logs`, each on a line.
fn encode_document_lines(logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.iter().map(|log| log.document.len() + 1).sum());
    for log in logs {
        out.push_str(&log.document);
        out.push('\n');
    }
    out
}

/// The documents of `logs` as a JSON list.
fn encode_documents(logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.iter().map(|log| log.document.len() + 1).sum());
    for log in logs {
        out.push(if out.is_empty() { '[' } else { ',' });
        out.push_str(&log.document);
    }
    out.push(']');
    out
}

/// Encode logs into an Apache Arrow IPC Stream (`ClickHouse` `FORMAT ArrowStream`) matching
/// Hallow's canonical `ClickHouse` schema:
/// `(timestamp_ns UInt64, severity_num UInt8, severity Utf8, service Utf8, body Utf8)`.
///
/// # Errors
/// Returns a descriptive error string if Arrow `RecordBatch` construction or IPC stream
/// serialization fails.
pub fn encode_clickhouse_arrow_stream(
    logs: &[ExtractedLog],
    fields_name: &str,
) -> Result<Vec<u8>, String> {
    let mut schema = vec![
        Field::new("timestamp_ns", DataType::UInt64, false),
        Field::new("severity_num", DataType::UInt8, false),
        Field::new("severity", DataType::Utf8, false),
        Field::new("service", DataType::Utf8, false),
        Field::new("body", DataType::Utf8, false),
    ];

    let ts = UInt64Array::from_iter_values(logs.iter().map(|l| l.timestamp_ns));
    let sev_num = UInt8Array::from_iter_values(logs.iter().map(|l| l.severity_number));
    let sev = StringArray::from_iter_values(logs.iter().map(|l| l.severity_text.as_str()));
    let svc = StringArray::from_iter_values(logs.iter().map(|l| l.service_name.as_str()));
    let body = StringArray::from_iter_values(logs.iter().map(|l| l.body.as_str()));

    let mut columns: Vec<ArrayRef> = vec![
        Arc::new(ts),
        Arc::new(sev_num),
        Arc::new(sev),
        Arc::new(svc),
        Arc::new(body),
    ];
    if !fields_name.is_empty() {
        let mut maps = MapBuilder::new(None, StringBuilder::new(), StringBuilder::new());
        for log in logs {
            for (name, text) in crate::stateful::decode_ch_map(&log.fields)? {
                maps.keys().append_value(name);
                maps.values().append_value(text);
            }
            maps.append(true)
                .map_err(|e| format!("arrow map build failed: {e}"))?;
        }
        let maps = maps.finish();
        schema.push(Field::new(fields_name, maps.data_type().clone(), false));
        columns.push(Arc::new(maps));
    }
    let schema = Arc::new(Schema::new(schema));
    let batch = RecordBatch::try_new(Arc::clone(&schema), columns)
        .map_err(|e| format!("arrow RecordBatch build failed: {e}"))?;

    let mut buf = Vec::with_capacity(logs.len().saturating_mul(128).saturating_add(512));
    let mut writer = arrow_ipc::writer::StreamWriter::try_new(&mut buf, &schema)
        .map_err(|e| format!("arrow StreamWriter init failed: {e}"))?;
    writer
        .write(&batch)
        .map_err(|e| format!("arrow StreamWriter write failed: {e}"))?;
    writer
        .finish()
        .map_err(|e| format!("arrow StreamWriter finish failed: {e}"))?;
    Ok(buf)
}

/// Input parameters for pure-Rust AWS `SigV4` signing of `OpenSearch` (`es` / `aoss`) HTTP requests.
#[derive(Debug, Clone, Copy)]
pub struct OpensearchSigV4Input<'a> {
    pub endpoint_uri: &'a str,
    pub region: &'a str,
    pub content_type: &'a str,
    pub payload: &'a [u8],
    pub access_key: &'a str,
    pub secret_key: &'a str,
    pub session_token: Option<&'a str>,
}

/// Resolve AWS `SigV4` signing service name for an `OpenSearch` host: `"aoss"` for
/// `OpenSearch` Serverless (`*.aoss.amazonaws.com`) or `"es"` for managed `OpenSearch` Service.
pub fn opensearch_sigv4_service(host: &str) -> &'static str {
    let host_only = host
        .split(':')
        .next()
        .unwrap_or(host)
        .trim()
        .to_ascii_lowercase();
    if host_only.contains(".aoss.amazonaws.com") {
        "aoss"
    } else {
        "es"
    }
}

/// Compute pure-Rust AWS `SigV4` signed HTTP headers (`host`, `x-amz-content-sha256`,
/// `x-amz-date`, optional `x-amz-security-token`, `authorization`) for `OpenSearch` (`es` / `aoss`).
pub fn sign_opensearch_sigv4_headers(input: &OpensearchSigV4Input<'_>) -> Vec<(String, String)> {
    let amz_date = format_amz_date_now();
    sign_opensearch_sigv4_headers_at(input, &amz_date)
}

/// Deterministic variant of [`sign_opensearch_sigv4_headers`] accepting an explicit UTC
/// `amz_date` (`YYYYMMDDTHHMMSSZ`).
pub fn sign_opensearch_sigv4_headers_at(
    input: &OpensearchSigV4Input<'_>,
    amz_date: &str,
) -> Vec<(String, String)> {
    let (host, canonical_uri, canonical_query) = parse_sigv4_uri(input.endpoint_uri);
    let service = opensearch_sigv4_service(&host);
    let dt = amz_date.trim();
    let date_stamp = &dt[..dt.len().min(8)];
    let region = input.region.trim();
    let payload_hash = hex_lower(digest::digest(&digest::SHA256, input.payload).as_ref());
    let ct = input.content_type.trim();
    let tok = input.session_token.map(str::trim).filter(|t| !t.is_empty());

    let mut hdr_map: BTreeMap<&str, &str> = BTreeMap::new();
    hdr_map.insert("content-type", ct);
    hdr_map.insert("host", &host);
    hdr_map.insert("x-amz-content-sha256", &payload_hash);
    hdr_map.insert("x-amz-date", dt);
    if let Some(st) = tok {
        hdr_map.insert("x-amz-security-token", st);
    }

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (i, (k, v)) in hdr_map.iter().enumerate() {
        let _ = writeln!(canonical_headers, "{k}:{v}");
        if i > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
    }

    let canonical_req = format!(
        "POST\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let req_hash = hex_lower(digest::digest(&digest::SHA256, canonical_req.as_bytes()).as_ref());
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{dt}\n{scope}\n{req_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{}", input.secret_key.trim()).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        input.access_key.trim()
    );

    let mut out = vec![
        ("host".to_owned(), host),
        ("x-amz-content-sha256".to_owned(), payload_hash),
        ("x-amz-date".to_owned(), dt.to_owned()),
    ];
    if let Some(st) = tok {
        out.push(("x-amz-security-token".to_owned(), st.to_owned()));
    }
    out.push(("authorization".to_owned(), auth));
    out
}

fn parse_sigv4_uri(endpoint_uri: &str) -> (String, String, String) {
    if let Ok(uri) = endpoint_uri.trim().parse::<Uri>() {
        let host = uri.authority().map_or_else(String::new, |a| {
            let h = a.host().to_ascii_lowercase();
            match (uri.scheme_str(), a.port_u16()) {
                (Some("https"), Some(443)) | (Some("http"), Some(80)) | (_, None) => h,
                (_, Some(p)) => format!("{h}:{p}"),
            }
        });
        let path = if uri.path().is_empty() {
            "/".to_owned()
        } else {
            uri.path().to_owned()
        };
        let query = uri.query().map_or_else(String::new, canonicalize_query);
        return (host, path, query);
    }
    (
        endpoint_uri.trim().to_ascii_lowercase(),
        "/".to_owned(),
        String::new(),
    )
}

fn canonicalize_query(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(&str, &str)> = raw
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| part.split_once('=').unwrap_or((part, "")))
        .collect();
    pairs.sort_unstable();
    let mut out = String::with_capacity(raw.len());
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (y + i64::from(m <= 2), m, d)
}

fn format_amz_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

pub(crate) fn format_iso8601_utc_ms(ts_ns: u64) -> String {
    let secs = ts_ns / 1_000_000_000;
    let millis = (ts_ns % 1_000_000_000) / 1_000_000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

/// The `hallow_event_id` of a log, which looks like a UUID. Retries and WAL replays give a log the
/// same id again, so that logs can be counted and duplicates found in Splunk.
pub fn stable_splunk_event_id(
    batch_uid: u64,
    record_idx: usize,
    timestamp_ns: u64,
    severity_number: u8,
    service_name: &[u8],
    body: &[u8],
) -> String {
    let id = splunk_event_id(
        batch_uid,
        record_idx,
        timestamp_ns,
        severity_number,
        service_name,
        body,
    );
    id.iter().copied().map(char::from).collect()
}

/// The `hallow_event_id` of the log `at` this place of a batch, if it does not have one yet.
fn made_event_id(batch_uid: u64, at: usize, log: &LogRecordView<'_>) -> String {
    let ts_ns = match log.time_unix_nano {
        0 => log.observed_time_unix_nano,
        ns => ns,
    };
    let service = match log.service_name {
        b"" => b"unknown",
        name => name,
    };
    stable_splunk_event_id(batch_uid, at, ts_ns, log.severity_number, service, log.body)
}

/// What a FIFO queue tells each log of `items` apart by. It stays the same when a log is sent
/// again, and two logs only share it if they have the same id (which a program may have set to the
/// same text for all of its logs), time, service and text.
fn deduplication_ids(items: &[(u64, Bytes)]) -> Vec<String> {
    let mut ids = Vec::new();
    for (batch_uid, payload) in items {
        let mut at = 0;
        let _ = scan_export_logs_request(payload, |log| {
            let id = find_otlp_log_event_id(log.raw_log_record)
                .unwrap_or_else(|| made_event_id(*batch_uid, at, &log));
            at += 1;
            let mut ctx = digest::Context::new(&digest::SHA256);
            for part in [id.as_bytes(), log.service_name, log.body] {
                ctx.update(&(part.len() as u64).to_le_bytes());
                ctx.update(part);
            }
            ctx.update(&log.time_unix_nano.to_le_bytes());
            ctx.update(&log.observed_time_unix_nano.to_le_bytes());
            ids.push(hex_lower(ctx.finish().as_ref()));
        });
    }
    ids
}

/// [`stable_splunk_event_id`] as ASCII text.
///
/// It is the batch, the place in it and a check of the time. The text of a log does not count, so
/// nobody can write logs that get the same id. Batches without an id of their own (from old WAL
/// files) have ids made from all of the log.
#[inline]
pub(crate) fn splunk_event_id(
    batch_uid: u64,
    record_idx: usize,
    timestamp_ns: u64,
    severity_number: u8,
    service_name: &[u8],
    body: &[u8],
) -> [u8; 36] {
    let place = u32::try_from(record_idx);
    let raw = match place {
        Ok(place) if batch_uid != 0 => {
            let time = timestamp_ns.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
            let rest = (u64::from(place) << 32) | time;
            (u128::from(batch_uid) << 64 | u128::from(rest)).to_be_bytes()
        }
        _ => hash_of_log(
            batch_uid,
            record_idx,
            timestamp_ns,
            severity_number,
            service_name,
            body,
        ),
    };
    let mut id = [b'-'; 36];
    let mut at = 0;
    for (i, byte) in raw.iter().enumerate() {
        at += usize::from(matches!(i, 4 | 6 | 8 | 10));
        id[at] = HEX_LOWER[usize::from(byte >> 4)];
        id[at + 1] = HEX_LOWER[usize::from(byte & 0x0F)];
        at += 2;
    }
    id
}

#[cold]
fn hash_of_log(
    batch_uid: u64,
    record_idx: usize,
    timestamp_ns: u64,
    severity_number: u8,
    service_name: &[u8],
    body: &[u8],
) -> [u8; 16] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"hallow-event-id-v1");
    ctx.update(&batch_uid.to_le_bytes());
    ctx.update(&(record_idx as u64).to_le_bytes());
    ctx.update(&timestamp_ns.to_le_bytes());
    ctx.update(&[severity_number]);
    ctx.update(&(service_name.len() as u64).to_le_bytes());
    ctx.update(service_name);
    ctx.update(&(body.len() as u64).to_le_bytes());
    ctx.update(body);
    let mut id = [0; 16];
    id.copy_from_slice(&ctx.finish().as_ref()[..16]);
    id
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Generate a random RFC 4122 `UUIDv4` string for Splunk HEC `X-Splunk-Request-Channel`.
pub fn generate_splunk_hec_channel() -> String {
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    let rng = SystemRandom::new();
    if rng.fill(&mut bytes).is_err() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(0));
        let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
        bytes[0..8].copy_from_slice(&now.to_le_bytes());
        bytes[8..16].copy_from_slice(&seq.to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Resolve the Splunk HEC indexer acknowledgement endpoint (`/services/collector/ack`) from
/// a Splunk HEC event URI.
pub fn resolve_splunk_ack_uri(event_uri: &str) -> String {
    let without_query = event_uri.split('?').next().unwrap_or(event_uri).trim();
    let trimmed = without_query.trim_end_matches('/');
    for suffix in [
        "/services/collector/event/1.0",
        "/services/collector/event",
        "/services/collector/raw/1.0",
        "/services/collector/raw",
        "/services/collector/ack",
        "/services/collector",
    ] {
        if let Some(base) = trimmed.strip_suffix(suffix) {
            return format!("{base}/services/collector/ack");
        }
    }
    format!("{trimmed}/services/collector/ack")
}

/// Parsed outcome of a Splunk HEC HTTP 200 JSON body when indexer ack is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplunkHec200Body {
    /// Server returned `ackId` (`{"text":"Success","code":0,"ackId":42}`).
    AckId(u64),
    /// Server returned HTTP 200 (`code == 0` or omitted) with NO `ackId` — data was accepted,
    /// so HEC indexer ack is not enabled on the server token (config error; must NOT resend).
    AcceptedWithoutAckId,
    /// Server returned HTTP 200 with a non-zero Splunk error code.
    ErrorCode(u64),
}

/// Parse a Splunk HEC HTTP 200 response body to distinguish a valid `ackId`, an accepted
/// response lacking `ackId` (server ack disabled), and an explicit non-zero Splunk error code.
pub fn parse_splunk_hec_200_body(body: &[u8]) -> SplunkHec200Body {
    let mut ack_id: Option<u64> = None;
    let mut code: Option<u64> = None;
    let _ = mini_json::for_each_object_field(body, |k, v| match k {
        "ackId" => {
            if let Ok(n) = mini_json::value_as_string(v).trim().parse::<u64>() {
                ack_id = Some(n);
            }
        }
        "code" => {
            if let Ok(n) = mini_json::value_as_string(v).trim().parse::<u64>() {
                code = Some(n);
            }
        }
        _ => {}
    });
    if let Some(c) = code
        && c != 0
    {
        return SplunkHec200Body::ErrorCode(c);
    }
    match ack_id {
        Some(id) => SplunkHec200Body::AckId(id),
        None => SplunkHec200Body::AcceptedWithoutAckId,
    }
}

/// Parse `ackId` from a Splunk HEC HTTP 200 JSON response (`{"text":"Success","code":0,"ackId":42}`).
pub fn parse_splunk_ack_id(body: &[u8]) -> Option<u64> {
    match parse_splunk_hec_200_body(body) {
        SplunkHec200Body::AckId(id) => Some(id),
        SplunkHec200Body::AcceptedWithoutAckId | SplunkHec200Body::ErrorCode(_) => None,
    }
}

/// Parse `acks["<ack_id>"]` boolean status from a Splunk `/services/collector/ack` response
/// (`{"acks":{"42":true}}`).
pub fn parse_splunk_ack_status(body: &[u8], ack_id: u64) -> Option<bool> {
    let target = ack_id.to_string();
    let mut result: Option<bool> = None;
    let _ = mini_json::for_each_object_field(body, |k, v| {
        if k == "acks" {
            let _ = mini_json::for_each_object_field(v, |ak, av| {
                if ak == target {
                    let s = mini_json::value_as_string(av);
                    let norm = s.trim();
                    if norm.eq_ignore_ascii_case("true") {
                        result = Some(true);
                    } else if norm.eq_ignore_ascii_case("false") {
                        result = Some(false);
                    }
                }
            });
        }
    });
    result
}

/// Encode one or more `(batch_uid, otlp_payload)` items as Splunk HEC NDJSON, hashing each
/// item with its own `(batch_uid, local_record_idx)` so splitting a combined batch preserves
/// bit-for-bit identical `fields.hallow_event_id` values for every event.
pub fn encode_splunk_hec_ndjson_from_items(
    items: &[(u64, Bytes)],
    cfg: &DestinationConfig,
) -> (String, usize) {
    let wanted = Wanted::of(cfg);
    let index = cfg.index.trim();
    let dynamic_idx = crate::expr::has_template_vars(index);
    let total_in: usize = items.iter().map(|(_, p)| p.len()).sum();
    let mut out = String::with_capacity(total_in.saturating_mul(2).max(256));
    let mut total_count = 0usize;

    for (batch_uid, otlp_payload) in items {
        let mut local_idx = 0usize;
        let _ = scan_export_logs_request(otlp_payload, |rec| {
            let idx = local_idx;
            local_idx += 1;
            total_count += 1;
            let log = wanted.log(&rec);
            let event_id = find_otlp_log_event_id(rec.raw_log_record)
                .unwrap_or_else(|| made_event_id(*batch_uid, idx, &rec));

            #[allow(clippy::cast_precision_loss)]
            let time_sec = (log.timestamp_ns as f64) / 1_000_000_000.0;
            let _ = write!(out, "{{\"time\":{time_sec:.3}");
            let settings = [&cfg.source, &cfg.sourcetype].map(Option::as_deref);
            for (name, value) in splunk_source(settings, |name| log.value_of(name)) {
                let _ = write!(out, ",\"{name}\":");
                push_json_str(&mut out, &value);
            }
            // (without one it is the index of the token)
            let has_index = !index.is_empty()
                && (!dynamic_idx || fill(index, |name| log.value_of(name)).is_some());
            if has_index {
                out.push_str(",\"index\":");
                push_json_str(&mut out, &resolve_log_template(index, &log, "hallow-logs"));
            }
            out.push_str(",\"fields\":{\"hallow_event_id\":");
            push_json_str(&mut out, &event_id);
            out.push_str(&utf8_lossy(&log.fields));
            out.push_str(",\"event\":");
            if log.document.is_empty() {
                push_json_str(&mut out, &log.body);
            } else {
                out.push_str(&log.document);
            }
            out.push_str("}\n");
        });
    }

    (out, total_count)
}

/// The `source` and the `sourcetype` of an event: as the settings say, as it came from Splunk, or
/// the usual ones. One with an empty setting is up to the token.
pub(crate) fn splunk_source<'v>(
    settings: [Option<&str>; 2],
    value_of: impl Fn(&str) -> Option<Cow<'v, str>>,
) -> impl Iterator<Item = (&'static str, String)> {
    let [source, sourcetype] = settings.map(|setting| setting.map(str::trim));
    let one = |setting: Option<&str>, kept: &str, usual: &dyn Fn() -> Option<String>| {
        let template = setting.filter(|text| !text.is_empty());
        let kept = || value_of(kept).filter(|value| !value.is_empty());
        let text = template.and_then(|template| fill(template, &value_of));
        let text = text.or_else(|| kept().map(Cow::into_owned));
        text.or_else(|| if setting == Some("") { None } else { usual() })
    };
    let service = || value_of("service").map(Cow::into_owned);
    let source = one(source, SPLUNK_SOURCE, &service);
    let sourcetype = one(sourcetype, SPLUNK_SOURCETYPE, &|| Some("hallow".to_owned()));
    let both = [("source", source), ("sourcetype", sourcetype)];
    both.into_iter()
        .filter_map(|(name, value)| Some((name, value?)))
}

/// Encode OTLP log wire bytes as Splunk HEC NDJSON including a stable indexed
/// `fields.hallow_event_id` for duplicate detection and `| dedup hallow_event_id` in Splunk.
pub fn encode_splunk_hec_ndjson_from_otlp(
    otlp_payload: &[u8],
    index: &str,
    batch_uid: u64,
) -> (String, usize) {
    let cfg = DestinationConfig {
        kind: DestinationKind::SplunkHec,
        index: index.to_owned(),
        ..DestinationConfig::default()
    };
    encode_splunk_hec_ndjson_from_items(&[(batch_uid, Bytes::copy_from_slice(otlp_payload))], &cfg)
}

/// Encode metrics as Datadog Series v2 JSON payload.
pub fn encode_datadog_series_json(mets: &[ExtractedMetric]) -> String {
    let mut out = String::with_capacity(mets.len() * 140 + 16);
    out.push_str("{\"series\":[");
    // (JSON has no NaN, and one would make all of it invalid)
    for (i, m) in mets.iter().filter(|m| m.value.is_finite()).enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ts_sec = m.timestamp_ns / 1_000_000_000;
        // A count is added up there, which only works for what changed.
        let mtype = if m.is_sum && !m.is_total { 1 } else { 3 };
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

/// Encode logs for `/loki/api/v1/push` of Grafana Loki, those with the same `labels` in one stream.
/// A label is left out where the log has no value for it.
pub fn encode_loki_push_json(logs: &[ExtractedLog], labels: &BTreeMap<String, String>) -> String {
    let usual = |log: &ExtractedLog| {
        let text_or = |text: &str, other: &str| match text {
            "" => other.to_owned(),
            text => text.to_owned(),
        };
        vec![
            ("service".to_owned(), text_or(&log.service_name, "hallow")),
            ("level".to_owned(), text_or(&log.severity_text, "INFO")),
        ]
    };
    let mut streams: BTreeMap<Vec<(String, String)>, Vec<&ExtractedLog>> = BTreeMap::new();
    for log in logs {
        let named = labels.iter().filter_map(|(name, template)| {
            Some((name.clone(), fill(template, |name| log.value_of(name))?))
        });
        let mut named: Vec<_> = named.collect();
        // (Loki takes no stream without a label)
        if named.is_empty() {
            named = usual(log);
        }
        streams.entry(named).or_default().push(log);
    }
    let mut out = String::with_capacity(logs.len() * 140 + 32);
    let now_ns = crate::sources::unix_now_ns();
    for (labels, mut logs) in streams {
        out.push_str(if out.is_empty() {
            "{\"streams\":["
        } else {
            ","
        });
        out.push_str("{\"stream\":");
        for (i, (name, value)) in labels.iter().enumerate() {
            out.push(if i == 0 { '{' } else { ',' });
            push_json_str(&mut out, name);
            out.push(':');
            push_json_str(&mut out, value);
        }
        out.push_str("},\"values\":");
        logs.sort_by_key(|log| log.timestamp_ns);
        for (i, log) in logs.into_iter().enumerate() {
            let time = match log.timestamp_ns {
                0 => now_ns,
                time => time,
            };
            let _ = write!(out, "{}[\"{time}\",", if i == 0 { '[' } else { ',' });
            if log.document.is_empty() {
                push_json_str(&mut out, &log.body);
            } else {
                push_json_str(&mut out, &log.document);
            }
            out.push_str(&utf8_lossy(&log.fields));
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
        out.push_str(&utf8_lossy(&l.fields));
        out.push_str("}\n");
    }
    out
}

/// `name` as Prometheus takes it: letters, digits and `_`, and `:` in the name of a metric.
fn prom_name(name: &str, is_metric: bool) -> Cow<'_, str> {
    let is_known = |c: char| c.is_ascii_alphanumeric() || c == '_' || (is_metric && c == ':');
    let has_digit = name.starts_with(|c: char| c.is_ascii_digit());
    if !has_digit && name.chars().all(is_known) {
        return Cow::Borrowed(name);
    }
    let start = if has_digit { "_" } else { "" };
    let clean = name.chars().map(|c| if is_known(c) { c } else { '_' });
    Cow::Owned(start.chars().chain(clean).collect())
}

/// Encode metrics as raw `prompb.WriteRequest` protobuf bytes (ready for Snappy compression).
pub fn encode_prom_write_request(mets: &[ExtractedMetric]) -> Vec<u8> {
    let mut wr = Vec::with_capacity(mets.len() * 72);
    let mut ts_buf = Vec::with_capacity(128);
    let mut lbl_buf = Vec::with_capacity(64);
    let mut smp_buf = Vec::with_capacity(32);

    for m in mets {
        ts_buf.clear();
        let name = prom_name(&m.name, true);
        let labels = m
            .labels
            .iter()
            .map(|(k, v)| (prom_name(k, false), v.as_str()));
        let service = (Cow::Borrowed("service"), m.service_name.as_str());
        let first = [(Cow::Borrowed("__name__"), &*name)];
        let all = first.into_iter().chain(labels).chain([service]);
        // (an empty label is the same as none)
        let mut all: Vec<_> = all.filter(|(_, value)| !value.is_empty()).collect();
        // Receivers want them in order, and each only once.
        all.sort_by(|(a, _), (b, _)| a.cmp(b));
        all.dedup_by(|(a, _), (b, _)| a == b);
        for (k, v) in &all {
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
                out.push_str("{\"json\":");
                push_row(&mut out, l);
                out.push('}');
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
                out.push_str(&utf8_lossy(&l.fields));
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
            const MOST_LINES: usize = 20;
            const MOST_BYTES: usize = 1_000;
            let mut text = String::new();
            for log in logs.iter().take(MOST_LINES) {
                let body = &log.body[..log.body.floor_char_boundary(MOST_BYTES)];
                let _ = writeln!(text, "[{}] {}: {body}", log.severity_text, log.service_name);
            }
            if logs.len() > MOST_LINES {
                let _ = write!(text, "and {} more", logs.len() - MOST_LINES);
            }
            out.push_str("{\"text\":");
            push_json_str(&mut out, text.trim_end());
            out.push('}');
        }
        DestinationKind::Pagerduty => {
            // PagerDuty refuses a longer one.
            const MOST_SUMMARY_BYTES: usize = 1_024;
            const MOST_DETAILS: usize = 50;
            let worst = logs.iter().rev().max_by_key(|log| log.severity_number);
            let first = worst.unwrap_or(&logs[0]);
            let pd_sev = match first.severity_number {
                21..=24 => "critical",
                17..=20 => "error",
                13..=16 => "warning",
                _ => "info",
            };
            out.push_str("{\"routing_key\":");
            push_json_str(&mut out, routing_or_index);
            out.push_str(",\"event_action\":\"trigger\",\"payload\":{\"summary\":");
            let end = first.body.floor_char_boundary(MOST_SUMMARY_BYTES);
            push_json_str(&mut out, &first.body[..end]);
            out.push_str(",\"source\":");
            push_json_str(&mut out, &first.service_name);
            let _ = write!(out, ",\"severity\":\"{pd_sev}\"");
            if logs.len() > 1 {
                let _ = write!(
                    out,
                    ",\"custom_details\":{{\"count\":{},\"logs\":[",
                    logs.len()
                );
                for (i, log) in logs.iter().take(MOST_DETAILS).enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let text =
                        format!("[{}] {}: {}", log.severity_text, log.service_name, log.body);
                    push_json_str(
                        &mut out,
                        &text[..text.floor_char_boundary(MOST_SUMMARY_BYTES)],
                    );
                }
                out.push_str("]}");
            }
            out.push_str("}}");
        }
        // Snowflake, Sentinel, Webhook -> clean structured JSON array
        _ => {
            out.push('[');
            for (i, l) in logs.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                push_row(&mut out, l);
            }
            out.push(']');
        }
    }
    out
}

/// Encode logs as NDJSON for Sumo Logic HTTP Source: one webhook JSON object per line.
pub fn encode_sumo_logic_ndjson(logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.len() * 140);
    for l in logs {
        push_row(&mut out, l);
        out.push('\n');
    }
    out
}

/// A log as a row of a table: what the settings make of it, or the usual columns.
fn push_row(out: &mut String, log: &ExtractedLog) {
    if !log.document.is_empty() {
        return out.push_str(&log.document);
    }
    let _ = write!(out, "{{\"timestamp_ns\":{},\"service\":", log.timestamp_ns);
    push_json_str(out, &log.service_name);
    out.push_str(",\"severity\":");
    push_json_str(out, &log.severity_text);
    out.push_str(",\"body\":");
    push_json_str(out, &log.body);
    out.push_str(&utf8_lossy(&log.fields));
    out.push('}');
}

/// The scheme and the host of a URL, without its path.
fn root_of(url: &str) -> String {
    let host_at = url.find("://").map_or(0, |at| at + 3);
    let host_len = url[host_at..].find(['/', '?']);
    let end = host_len.map_or(url.len(), |len| host_at + len);
    format!("{}/", &url[..end])
}

/// Logs for `PutRecordBatch` of Amazon Data Firehose. Each record ends with a new line, because
/// Firehose writes them to a file one right after the other.
fn encode_firehose_put_record_batch_json(stream: &str, logs: &[ExtractedLog]) -> Option<String> {
    let stream = resolve_log_template(stream.trim(), logs.first()?, "hallow-events");
    let mut out = String::with_capacity(logs.len() * 256 + 64);
    out.push_str("{\"DeliveryStreamName\":");
    push_json_str(&mut out, &stream);
    out.push_str(",\"Records\":[");
    let mut line = Vec::new();
    for (i, log) in logs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        line.clear();
        line.extend_from_slice(log.body.as_bytes());
        line.push(b'\n');
        let _ = write!(out, "{{\"Data\":\"{}\"}}", encode_base64(&line));
    }
    out.push_str("]}");
    Some(out)
}

/// Logs for `SendMessageBatch` of Amazon SQS. `ids` is there for a FIFO queue, which keeps the logs
/// of a service in their order.
fn encode_sqs_send_message_batch_json(
    queue: &str,
    logs: &[ExtractedLog],
    ids: Option<&[String]>,
) -> String {
    let mut out = String::with_capacity(logs.len() * 256 + 64);
    out.push_str("{\"QueueUrl\":");
    push_json_str(&mut out, queue);
    out.push_str(",\"Entries\":[");
    for (i, log) in logs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"Id\":\"{i}\",\"MessageBody\":");
        push_json_str(&mut out, &log.body);
        if let Some(id) = ids.and_then(|ids| ids.get(i)) {
            let service = log.service_name.chars().take(128);
            let group = service.map(|c| if c.is_ascii_graphic() { c } else { '_' });
            out.push_str(",\"MessageGroupId\":");
            push_json_str(&mut out, &group.collect::<String>());
            let _ = write!(out, ",\"MessageDeduplicationId\":\"{id}\"");
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

/// Resolve GCP Cloud Logging `logName` (`projects/{project}/logs/{log}` or verbatim `projects/...`).
fn resolve_gcp_log_name(cfg: &DestinationConfig) -> String {
    let idx = cfg.index.trim();
    if idx.starts_with("projects/") {
        return idx.to_owned();
    }
    let project = if cfg.database.trim().is_empty() {
        "default"
    } else {
        cfg.database.trim()
    };
    let log = if idx.is_empty() { "hallow-logs" } else { idx };
    format!("projects/{project}/logs/{log}")
}

/// Encode OTLP logs into an AWS `CloudWatch` Logs `Logs_20140328.PutLogEvents` JSON payload
/// with `logEvents` strictly sorted ascending by Unix millisecond timestamp.
pub fn encode_cloudwatch_put_log_events_json(
    log_group: &str,
    log_stream: &str,
    logs: &[ExtractedLog],
) -> String {
    let mut out = String::with_capacity(
        logs.len().saturating_mul(128) + log_group.len() + log_stream.len() + 64,
    );
    out.push_str("{\"logGroupName\":");
    push_json_str(&mut out, log_group);
    out.push_str(",\"logStreamName\":");
    push_json_str(&mut out, log_stream);
    out.push_str(",\"logEvents\":[");
    for (i, (ts_ms, at)) in cloudwatch_order(logs).into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"timestamp\":{ts_ms},\"message\":");
        let log = &logs[at];
        let is_text = log.document.is_empty();
        push_json_str(&mut out, if is_text { &log.body } else { &log.document });
        out.push('}');
    }
    out.push_str("]}");
    out
}

/// The name of the AWS service that takes the requests of `kind`, if it has a JSON API.
pub(super) const fn aws_json_service(kind: DestinationKind) -> Option<&'static str> {
    match kind {
        DestinationKind::Kinesis => Some("kinesis"),
        DestinationKind::CloudwatchLogs => Some("logs"),
        DestinationKind::Firehose => Some("firehose"),
        DestinationKind::Sqs => Some("sqs"),
        _ => None,
    }
}

/// The headers that sign a request to an AWS service with a JSON API.
fn sign_aws_json_headers(
    service: &str,
    region: &str,
    batch: &EncodedHttpBatch,
    (access_key, secret_key, session_token): (&str, &str, Option<&str>),
    amz_date: &str,
) -> Vec<(&'static str, String)> {
    let (host, path, _) = parse_sigv4_uri(&batch.uri);
    let session_token = session_token.map(str::trim).filter(|t| !t.is_empty());
    let authorization = crate::sources::cloud_streams::sign_aws_json_rpc(
        &host,
        &path,
        region.trim(),
        service,
        amz_date,
        batch.extra_header.map_or("", |(_, target)| target),
        batch.content_type,
        &batch.body,
        access_key.trim(),
        secret_key.trim(),
        session_token,
    );
    let mut out = vec![("host", host), ("x-amz-date", amz_date.to_owned())];
    if let Some(token) = session_token {
        out.push(("x-amz-security-token", token.to_owned()));
    }
    out.push(("authorization", authorization));
    out
}

fn gcp_logging_severity(severity_number: u8, severity_text: &str) -> &'static str {
    match severity_number {
        17..=20 => "ERROR",
        13..=16 => "WARNING",
        9..=12 => "INFO",
        1..=8 => "DEBUG",
        0 => {
            let t = severity_text.trim();
            if t.eq_ignore_ascii_case("fatal") || t.eq_ignore_ascii_case("critical") {
                "CRITICAL"
            } else if t.eq_ignore_ascii_case("error") || t.eq_ignore_ascii_case("err") {
                "ERROR"
            } else if t.eq_ignore_ascii_case("warn") || t.eq_ignore_ascii_case("warning") {
                "WARNING"
            } else if t.eq_ignore_ascii_case("debug") || t.eq_ignore_ascii_case("trace") {
                "DEBUG"
            } else {
                "INFO"
            }
        }
        _ => "CRITICAL",
    }
}

/// Encode OTLP logs into a GCP Cloud Logging v2 `entries:write` JSON payload.
pub fn encode_gcp_logging_entries_json(log_name: &str, logs: &[ExtractedLog]) -> String {
    let now_ns = crate::sources::unix_now_ns();
    let res_svc = logs
        .first()
        .map(|l| l.service_name.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("hallow");
    let mut out = String::with_capacity(logs.len().saturating_mul(180) + log_name.len() + 96);
    out.push_str("{\"logName\":");
    push_json_str(&mut out, log_name);
    out.push_str(",\"resource\":{\"type\":\"global\",\"labels\":{\"service\":");
    push_json_str(&mut out, res_svc);
    out.push_str("}},\"entries\":[");
    for (i, l) in logs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ts_ns = if l.timestamp_ns > 0 {
            l.timestamp_ns
        } else {
            now_ns
        };
        let sev = gcp_logging_severity(l.severity_number, &l.severity_text);
        let svc = if l.service_name.is_empty() {
            "hallow"
        } else {
            l.service_name.as_str()
        };
        out.push_str("{\"severity\":");
        push_json_str(&mut out, sev);
        out.push_str(",\"timestamp\":");
        push_json_str(&mut out, &format_iso8601_utc_ms(ts_ns));
        if l.document.is_empty() {
            out.push_str(",\"textPayload\":");
            push_json_str(&mut out, &l.body);
        } else {
            out.push_str(",\"jsonPayload\":");
            out.push_str(&l.document);
        }
        out.push_str(",\"labels\":{\"service\":");
        push_json_str(&mut out, svc);
        out.push_str("}}");
    }
    out.push_str("]}");
    out
}

/// Encode OTLP log wire bytes into an Azure Monitor Logs Ingestion DCE JSON array
/// (`[{"TimeGenerated","Service","Severity","SeverityNumber","Message","TraceId"}]`).
pub fn encode_azure_monitor_logs_json(
    cfg: &DestinationConfig,
    otlp_payload: &[u8],
) -> (String, usize) {
    let now_ns = crate::sources::unix_now_ns();
    let wanted = Wanted::of(cfg);
    let mut out = String::with_capacity(otlp_payload.len().saturating_mul(2).max(128));
    let mut count = 0usize;
    let _ = scan_export_logs_request(otlp_payload, |rec| {
        let log = wanted.log(&rec);
        out.push(if count == 0 { '[' } else { ',' });
        count += 1;
        if !log.document.is_empty() {
            return out.push_str(&log.document);
        }
        let ts_ns = match log.timestamp_ns {
            0 => now_ns,
            time => time,
        };
        out.push_str("{\"TimeGenerated\":");
        push_json_str(&mut out, &format_iso8601_utc_ms(ts_ns));
        out.push_str(",\"Service\":");
        push_json_str(&mut out, &log.service_name);
        out.push_str(",\"Severity\":");
        push_json_str(&mut out, &log.severity_text);
        let _ = write!(
            out,
            ",\"SeverityNumber\":{},\"Message\":",
            log.severity_number
        );
        push_json_str(&mut out, &log.body);
        out.push_str(",\"TraceId\":");
        push_json_str(&mut out, &hex_lower(rec.trace_id));
        out.push_str(&utf8_lossy(&log.fields));
        out.push('}');
    });
    out.push(']');
    (out, count)
}

#[derive(Debug, Clone, Default)]
struct AwsEnvCreds {
    access_key: Option<String>,
    secret_key: Option<String>,
    session_token: Option<String>,
    region: Option<String>,
}

impl AwsEnvCreds {
    fn from_env() -> Self {
        let non_empty = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self {
            access_key: non_empty("AWS_ACCESS_KEY_ID"),
            secret_key: non_empty("AWS_SECRET_ACCESS_KEY"),
            session_token: non_empty("AWS_SESSION_TOKEN"),
            region: non_empty("AWS_REGION").or_else(|| non_empty("AWS_DEFAULT_REGION")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GrpcCheckOutcome {
    Ok,
    Retryable(String),
    Permanent(String),
    Auth(String),
}

fn classify_grpc_status_header(raw: Option<&str>, msg: Option<&str>) -> GrpcCheckOutcome {
    // Every answer has one. Without it the request was cut off on its way.
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return GrpcCheckOutcome::Retryable("no gRPC status in the answer".to_owned());
    };
    let Ok(code) = val.parse::<u32>() else {
        return GrpcCheckOutcome::Permanent(format!("invalid gRPC status '{val}'"));
    };
    if code == 0 {
        return GrpcCheckOutcome::Ok;
    }
    let detail = match msg.map(str::trim).filter(|s| !s.is_empty()) {
        Some(m) => format!("gRPC status {code} ({m})"),
        None => format!("gRPC status {code}"),
    };
    // PERMISSION_DENIED(7), UNAUTHENTICATED(16) -> Auth (retain in WAL + alert)
    if matches!(code, 7 | 16) {
        GrpcCheckOutcome::Auth(detail)
    // UNAVAILABLE(14), RESOURCE_EXHAUSTED(8), DEADLINE_EXCEEDED(4), ABORTED(10), INTERNAL(13)
    } else if matches!(code, 4 | 8 | 10 | 13 | 14) {
        GrpcCheckOutcome::Retryable(detail)
    } else {
        GrpcCheckOutcome::Permanent(detail)
    }
}

/// Classify a non-2xx HTTP status into retryable, auth (`401`/`403`), missing resource (`404`),
/// or permanent client rejection (`400`/`413`/`422`/other `4xx`).
pub fn classify_http_failure_status(status: StatusCode) -> HttpFailureClass {
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        HttpFailureClass::Auth
    } else if status == StatusCode::NOT_FOUND {
        HttpFailureClass::NotFound
    } else if status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
    {
        HttpFailureClass::Retryable
    } else {
        HttpFailureClass::Permanent
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SplunkAckPollResult {
    Acked,
    TimedOut(String),
    AuthFailed(String),
}

#[allow(clippy::too_many_arguments)]
async fn poll_splunk_hec_ack(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    ack_uri: &str,
    channel: &str,
    token: Option<&str>,
    password: Option<&str>,
    ack_id: u64,
    req_timeout: Duration,
) -> SplunkAckPollResult {
    let ack_timeout_ms = if cfg.splunk_hec_ack_timeout_ms == 0 {
        30_000
    } else {
        cfg.splunk_hec_ack_timeout_ms.clamp(50, 600_000)
    };
    let poll_interval_ms = if cfg.splunk_hec_ack_poll_interval_ms == 0 {
        250
    } else {
        cfg.splunk_hec_ack_poll_interval_ms.clamp(10, 30_000)
    };
    let deadline = Instant::now() + Duration::from_millis(ack_timeout_ms);
    let poll_interval = Duration::from_millis(poll_interval_ms);
    let ack_body = Bytes::from(format!("{{\"acks\":[{ack_id}]}}"));
    let mut last_err = format!("Splunk HEC indexer ack timeout (ackId={ack_id})");

    loop {
        let now = Instant::now();
        if now >= deadline {
            return SplunkAckPollResult::TimedOut(last_err);
        }
        let remaining = deadline.saturating_duration_since(now);
        let call_timeout = req_timeout.min(remaining).max(Duration::from_millis(25));

        let mut rb = Request::builder()
            .method(Method::POST)
            .uri(ack_uri)
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, concat!("hallow/", env!("CARGO_PKG_VERSION")))
            .header("x-splunk-request-channel", channel);
        rb = apply_dest_auth(rb, cfg, token, password);

        let Ok(req) = rb.body(Full::new(ack_body.clone())) else {
            return SplunkAckPollResult::TimedOut(format!(
                "invalid Splunk HEC ack request URI '{ack_uri}'"
            ));
        };

        match tokio::time::timeout(call_timeout, client.request(req)).await {
            Ok(Ok(resp)) if resp.status().is_success() => {
                let body_bytes =
                    match tokio::time::timeout(call_timeout, resp.into_body().collect()).await {
                        Ok(Ok(c)) => c.to_bytes(),
                        _ => Bytes::new(),
                    };
                if parse_splunk_ack_status(&body_bytes, ack_id) == Some(true) {
                    return SplunkAckPollResult::Acked;
                }
                last_err = format!("Splunk HEC indexer ack pending/false (ackId={ack_id})");
            }
            Ok(Ok(resp)) => {
                let status = resp.status();
                let _ = read_body(resp, MAX_ANSWER_BYTES, call_timeout).await;
                if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
                    return SplunkAckPollResult::AuthFailed(format!(
                        "Splunk HEC ack HTTP {status}"
                    ));
                }
                last_err = format!("Splunk HEC ack HTTP {status} (ackId={ack_id})");
            }
            Ok(Err(e)) => {
                last_err = format!("Splunk HEC ack transport error (ackId={ack_id}): {e}");
            }
            Err(_) => {
                last_err = format!("Splunk HEC ack poll timeout (ackId={ack_id})");
            }
        }

        let now2 = Instant::now();
        if now2 >= deadline {
            return SplunkAckPollResult::TimedOut(last_err);
        }
        let sleep_for = poll_interval.min(deadline.saturating_duration_since(now2));
        tokio::time::sleep(sleep_for).await;
    }
}

const AZURE_MONITOR_RESOURCE: &str = "https://monitor.azure.com/";

async fn resolve_cloud_bearer_token(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    explicit_token: Option<&str>,
    gcp_metadata_base: Option<&str>,
    azure_imds_base: Option<&str>,
) -> Option<String> {
    if explicit_token.is_some() {
        return None;
    }
    let mode_trim = cfg.auth_mode.trim();
    let wants_bearer = mode_trim.is_empty()
        || mode_trim.eq_ignore_ascii_case("auto")
        || mode_trim.eq_ignore_ascii_case("bearer");
    if !wants_bearer {
        return None;
    }
    match cfg.kind {
        DestinationKind::GcpLogging => crate::cloud_auth::global_cloud_token_cache()
            .get_gcp_token(client, gcp_metadata_base)
            .await
            .ok()
            .map(|t| t.token),
        DestinationKind::AzureMonitor => crate::cloud_auth::global_cloud_token_cache()
            .get_azure_token(client, AZURE_MONITOR_RESOURCE, None, azure_imds_base)
            .await
            .ok()
            .map(|t| t.token),
        _ => None,
    }
}

/// Whether the requests of a destination are signed with AWS keys.
pub(super) fn signs_for_aws(cfg: &DestinationConfig) -> bool {
    let mode = cfg.auth_mode.trim();
    let has_json_api = aws_json_service(cfg.kind).is_some();
    let is_opensearch = cfg.kind == DestinationKind::Opensearch;
    if mode.eq_ignore_ascii_case("aws_sigv4") {
        return has_json_api || is_opensearch;
    }
    // (without a region, `OpenSearch` is not the one of AWS)
    let is_at_aws = has_json_api
        || is_opensearch && !cfg.region.trim().is_empty() && cfg.username.trim().is_empty();
    is_at_aws && (mode.is_empty() || mode.eq_ignore_ascii_case("auto"))
}

/// The keys of the role that a destination uses, and its settings without the keys that assumed it.
async fn as_role(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    machine: AwsEnvCreds,
    endpoints: &AwsAuthEndpoints,
) -> Result<(DestinationConfig, AwsEnvCreds), String> {
    let region = resolve_aws_region(cfg, &machine);
    let secret = resolve_secret(&cfg.password_env, &cfg.password)
        .or_else(|| resolve_secret(&cfg.token_env, &cfg.token));
    let own = Some(cfg.username.trim().to_owned()).filter(|key| !key.is_empty());
    let (key, secret, session_token) = match own {
        Some(key) => (Some(key), secret, None),
        None => (
            machine.access_key,
            machine.secret_key,
            machine.session_token,
        ),
    };
    let base = key
        .zip(secret)
        .map(|(access_key_id, secret_access_key)| AwsCredentials {
            access_key_id,
            secret_access_key,
            session_token,
            region: None,
            expires_at_epoch_secs: None,
        });
    let role = assume_role(client, endpoints, base, &region, &cfg.aws_role_arn).await?;
    let cfg = DestinationConfig {
        username: String::new(),
        password: String::new(),
        password_env: String::new(),
        token: String::new(),
        token_env: String::new(),
        ..cfg.clone()
    };
    let keys = AwsEnvCreds {
        access_key: Some(role.access_key_id),
        secret_key: Some(role.secret_access_key),
        session_token: role.session_token,
        region: Some(region),
    };
    Ok((cfg, keys))
}

/// Transmit an encoded batch to an HTTP or `HTTP/2` gRPC destination with bounded timeout and
/// exponential backoff.
pub async fn send_http_destination_batch(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
) -> HttpDeliverOutcome {
    send_http_destination_parts(client, cfg, batch, std::slice::from_ref(&batch.body), None).await
}

/// The same with a body in several parts, which are sent one after the other. The body of `batch`
/// is only used for signatures, which no kind has that sends parts.
pub(super) async fn send_http_destination_parts(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
    parts: &[Bytes],
    shutdown: Option<&tokio::sync::watch::Receiver<bool>>,
) -> HttpDeliverOutcome {
    let mut aws_env = AwsEnvCreds::from_env();
    let signs_for_aws = signs_for_aws(cfg);
    let has_keys = aws_env.access_key.is_some() && aws_env.secret_key.is_some();
    if signs_for_aws
        && !has_keys
        && cfg.username.trim().is_empty()
        && let Some(resolved) = crate::cloud_auth::global_aws_provider()
            .get_credentials(client)
            .await
    {
        aws_env.access_key = Some(resolved.access_key_id);
        aws_env.secret_key = Some(resolved.secret_access_key);
        aws_env.session_token = resolved.session_token;
        if aws_env.region.is_none() {
            aws_env.region = resolved.region;
        }
    }
    if signs_for_aws && !cfg.aws_role_arn.trim().is_empty() {
        return match as_role(client, cfg, aws_env, &AwsAuthEndpoints::default()).await {
            Ok((cfg, keys)) => {
                send_http_destination_batch_with_auth(
                    client, &cfg, batch, parts, &keys, None, shutdown,
                )
                .await
            }
            Err(reason) => HttpDeliverOutcome::Failed {
                reason,
                retries: 0,
                class: HttpFailureClass::Auth,
                ack_timeouts: 0,
                status_code: None,
            },
        };
    }
    let explicit_token = resolve_secret(&cfg.token_env, &cfg.token);
    let cloud_bearer =
        resolve_cloud_bearer_token(client, cfg, explicit_token.as_deref(), None, None).await;
    let bearer = cloud_bearer.as_deref();
    send_http_destination_batch_with_auth(client, cfg, batch, parts, &aws_env, bearer, shutdown)
        .await
}

#[cfg(test)]
async fn send_http_destination_batch_with_env(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
    aws_env: &AwsEnvCreds,
) -> HttpDeliverOutcome {
    let parts = std::slice::from_ref(&batch.body);
    send_http_destination_batch_with_auth(client, cfg, batch, parts, aws_env, None, None).await
}

pub(super) fn retry_after_delay(status: StatusCode, headers: &http::HeaderMap) -> Option<Duration> {
    if !matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE
    ) {
        return None;
    }
    let raw = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if raw.is_empty() || !raw.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(Duration::from_secs(raw.parse().unwrap_or(u64::MAX)).min(Duration::from_secs(30)))
}
async fn sleep_retry(
    backoff: Duration,
    retry_after: Option<Duration>,
    shutdown: Option<&tokio::sync::watch::Receiver<bool>>,
) {
    let mut wait = retry_after.unwrap_or(backoff).max(backoff);
    if let Some(mut rx) = shutdown.filter(|_| wait > backoff).cloned() {
        if *rx.borrow_and_update() {
            wait = backoff;
        } else {
            let sleep = tokio::time::sleep(wait);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    () = &mut sleep => return,
                    r = rx.changed() => { if r.is_err() || *rx.borrow_and_update() { return; } }
                }
            }
        }
    }
    tokio::time::sleep(wait).await;
}

#[allow(clippy::too_many_lines)]
async fn send_http_destination_batch_with_auth(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
    parts: &[Bytes],
    aws_env: &AwsEnvCreds,
    cloud_bearer: Option<&str>,
    shutdown: Option<&tokio::sync::watch::Receiver<bool>>,
) -> HttpDeliverOutcome {
    let bytes_sent = parts.iter().map(Bytes::len).sum();
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 120_000));
    let max_retries = cfg.max_retries.min(10);
    let token =
        resolve_secret(&cfg.token_env, &cfg.token).or_else(|| cloud_bearer.map(str::to_owned));
    let password = resolve_secret(&cfg.password_env, &cfg.password);
    let is_grpc = cfg.kind == DestinationKind::OtlpGrpc;
    let is_databricks = cfg.kind == DestinationKind::Databricks;
    let mut databricks_auth: Option<(String, String)> = None;
    let mut databricks_failed_token: Option<String> = None;
    let mut databricks_refreshed_401 = false;
    let splunk_ack_active = cfg.kind == DestinationKind::SplunkHec && cfg.splunk_hec_ack_enabled;
    let splunk_channel = if splunk_ack_active {
        let ch = cfg.splunk_hec_channel.trim();
        if ch.is_empty() {
            Some(generate_splunk_hec_channel())
        } else {
            Some(ch.to_owned())
        }
    } else {
        None
    };
    let splunk_ack_uri = if splunk_ack_active {
        Some(resolve_splunk_ack_uri(&batch.uri))
    } else {
        None
    };

    let mut attempt = 0u32;
    let mut ack_timeouts = 0u32;
    loop {
        if is_databricks && databricks_auth.is_none() {
            match crate::destinations::databricks::prepare_request(
                client,
                cfg,
                &batch.uri,
                databricks_failed_token.as_deref(),
            )
            .await
            {
                Ok(auth) => {
                    databricks_auth = Some(auth);
                    databricks_failed_token = None;
                }
                Err(err) => {
                    if err.class != HttpFailureClass::Retryable || attempt >= max_retries {
                        return HttpDeliverOutcome::Failed {
                            reason: err.reason,
                            retries: attempt,
                            class: err.class,
                            ack_timeouts,
                            status_code: err.status_code,
                        };
                    }
                    attempt += 1;
                    let backoff_ms = 25u64.saturating_mul(1u64 << attempt.min(5)).min(1_000);
                    let delay = Duration::from_millis(backoff_ms);
                    sleep_retry(delay, err.retry_after, shutdown).await;
                    continue;
                }
            }
        }

        let mut rb = Request::builder()
            .method(Method::POST)
            .uri(&batch.uri)
            .header(CONTENT_TYPE, batch.content_type)
            .header(USER_AGENT, concat!("hallow/", env!("CARGO_PKG_VERSION")));
        if is_grpc {
            rb = rb.header("te", "trailers");
        }
        if let Some(ref channel) = splunk_channel {
            rb = rb.header("x-splunk-request-channel", channel.as_str());
        }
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

        if let Some((ref table_name, ref dbx_token)) = databricks_auth {
            let Ok(mut auth_val) = http::HeaderValue::from_str(&format!("Bearer {dbx_token}"))
            else {
                return HttpDeliverOutcome::Failed {
                    reason: "Databricks OAuth token contains invalid header characters".to_owned(),
                    retries: attempt,
                    class: HttpFailureClass::Auth,
                    ack_timeouts,
                    status_code: None,
                };
            };
            auth_val.set_sensitive(true);
            rb = rb
                .header(
                    crate::destinations::databricks::DATABRICKS_TABLE_HEADER,
                    table_name.as_str(),
                )
                .header(AUTHORIZATION, auth_val);
        } else {
            // Apply configured or connector-default authentication header (including AWS SigV4 for Kinesis & OpenSearch)
            rb = apply_dest_auth_or_sigv4(
                rb,
                cfg,
                batch,
                token.as_deref(),
                password.as_deref(),
                aws_env,
            );
        }

        let Ok(req) = rb.body(RequestBody::from(parts)) else {
            return HttpDeliverOutcome::Failed {
                reason: "invalid HTTP request".to_owned(),
                retries: attempt,
                class: HttpFailureClass::Permanent,
                ack_timeouts,
                status_code: None,
            };
        };

        let mut retry_after = None;
        let res = tokio::time::timeout(timeout, client.send_logs(req)).await;
        match res {
            Ok(Ok(resp)) if is_grpc && resp.status() == StatusCode::OK => {
                let hdr_status = resp
                    .headers()
                    .get("grpc-status")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let hdr_msg = resp
                    .headers()
                    .get("grpc-message")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                match tokio::time::timeout(timeout, resp.into_body().collect()).await {
                    Ok(Ok(collected)) => {
                        let trl_status = collected
                            .trailers()
                            .and_then(|t| t.get("grpc-status"))
                            .and_then(|v| v.to_str().ok());
                        let trl_msg = collected
                            .trailers()
                            .and_then(|t| t.get("grpc-message"))
                            .and_then(|v| v.to_str().ok());
                        match classify_grpc_status_header(
                            hdr_status.as_deref().or(trl_status),
                            hdr_msg.as_deref().or(trl_msg),
                        ) {
                            GrpcCheckOutcome::Ok => {
                                // (a byte that says whether it is compressed, and the length)
                                let answer = collected.to_bytes();
                                let message = match answer.first() {
                                    Some(0) => answer.get(5..).unwrap_or_default(),
                                    _ => &[],
                                };
                                return HttpDeliverOutcome::Delivered {
                                    events: batch.event_count,
                                    bytes: bytes_sent,
                                    retries: attempt,
                                    ack_timeouts,
                                    ack_config_error: false,
                                    not_taken: answers::not_taken(
                                        cfg.kind,
                                        message,
                                        batch.event_count,
                                    ),
                                };
                            }
                            GrpcCheckOutcome::Permanent(reason) => {
                                return HttpDeliverOutcome::Failed {
                                    reason,
                                    retries: attempt,
                                    class: HttpFailureClass::Permanent,
                                    ack_timeouts,
                                    status_code: None,
                                };
                            }
                            GrpcCheckOutcome::Auth(reason) => {
                                return HttpDeliverOutcome::Failed {
                                    reason,
                                    retries: attempt,
                                    class: HttpFailureClass::Auth,
                                    ack_timeouts,
                                    status_code: None,
                                };
                            }
                            GrpcCheckOutcome::Retryable(reason) => {
                                if attempt >= max_retries {
                                    return HttpDeliverOutcome::Failed {
                                        reason,
                                        retries: attempt,
                                        class: HttpFailureClass::Retryable,
                                        ack_timeouts,
                                        status_code: None,
                                    };
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        match classify_grpc_status_header(hdr_status.as_deref(), hdr_msg.as_deref())
                        {
                            GrpcCheckOutcome::Permanent(reason) => {
                                return HttpDeliverOutcome::Failed {
                                    reason,
                                    retries: attempt,
                                    class: HttpFailureClass::Permanent,
                                    ack_timeouts,
                                    status_code: None,
                                };
                            }
                            GrpcCheckOutcome::Auth(reason) => {
                                return HttpDeliverOutcome::Failed {
                                    reason,
                                    retries: attempt,
                                    class: HttpFailureClass::Auth,
                                    ack_timeouts,
                                    status_code: None,
                                };
                            }
                            GrpcCheckOutcome::Ok | GrpcCheckOutcome::Retryable(_) => {}
                        }
                        if attempt >= max_retries {
                            return HttpDeliverOutcome::Failed {
                                reason: format!("gRPC body error: {e}"),
                                retries: attempt,
                                class: HttpFailureClass::Retryable,
                                ack_timeouts,
                                status_code: None,
                            };
                        }
                    }
                    Err(_) => {
                        if attempt >= max_retries {
                            return HttpDeliverOutcome::Failed {
                                reason: "gRPC response timeout".to_owned(),
                                retries: attempt,
                                class: HttpFailureClass::Retryable,
                                ack_timeouts,
                                status_code: None,
                            };
                        }
                    }
                }
            }
            Ok(Ok(resp)) if !is_grpc && resp.status().is_success() => {
                if let (Some(channel), Some(ack_uri)) =
                    (splunk_channel.as_deref(), splunk_ack_uri.as_deref())
                {
                    let body_bytes =
                        match tokio::time::timeout(timeout, resp.into_body().collect()).await {
                            Ok(Ok(c)) => c.to_bytes(),
                            Ok(Err(e)) => {
                                if attempt >= max_retries {
                                    return HttpDeliverOutcome::Failed {
                                        reason: format!("Splunk HEC response body error: {e}"),
                                        retries: attempt,
                                        class: HttpFailureClass::Retryable,
                                        ack_timeouts,
                                        status_code: Some(StatusCode::OK.as_u16()),
                                    };
                                }
                                attempt += 1;
                                let backoff_ms =
                                    25u64.saturating_mul(1u64 << attempt.min(5)).min(1_000);
                                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                                continue;
                            }
                            Err(_) => {
                                if attempt >= max_retries {
                                    return HttpDeliverOutcome::Failed {
                                        reason: "Splunk HEC response body timeout".to_owned(),
                                        retries: attempt,
                                        class: HttpFailureClass::Retryable,
                                        ack_timeouts,
                                        status_code: Some(StatusCode::OK.as_u16()),
                                    };
                                }
                                attempt += 1;
                                let backoff_ms =
                                    25u64.saturating_mul(1u64 << attempt.min(5)).min(1_000);
                                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                                continue;
                            }
                        };
                    let ack_id = match parse_splunk_hec_200_body(&body_bytes) {
                        SplunkHec200Body::AckId(id) => id,
                        SplunkHec200Body::AcceptedWithoutAckId => {
                            // Server already accepted the batch (HTTP 200) without returning ackId
                            // (indexer ack disabled on HEC token). Never resend or loop in WAL;
                            // surface a clear config error metric and log instead.
                            return HttpDeliverOutcome::Delivered {
                                events: batch.event_count,
                                bytes: bytes_sent,
                                retries: attempt,
                                ack_timeouts,
                                ack_config_error: true,
                                not_taken: NotTaken::default(),
                            };
                        }
                        SplunkHec200Body::ErrorCode(code) => {
                            return HttpDeliverOutcome::Failed {
                                reason: format!("Splunk HEC JSON error code {code}"),
                                retries: attempt,
                                class: HttpFailureClass::Permanent,
                                ack_timeouts,
                                status_code: Some(StatusCode::BAD_REQUEST.as_u16()),
                            };
                        }
                    };
                    match poll_splunk_hec_ack(
                        client,
                        cfg,
                        ack_uri,
                        channel,
                        token.as_deref(),
                        password.as_deref(),
                        ack_id,
                        timeout,
                    )
                    .await
                    {
                        SplunkAckPollResult::Acked => {
                            return HttpDeliverOutcome::Delivered {
                                events: batch.event_count,
                                bytes: bytes_sent,
                                retries: attempt,
                                ack_timeouts,
                                ack_config_error: false,
                                not_taken: NotTaken::default(),
                            };
                        }
                        SplunkAckPollResult::AuthFailed(reason) => {
                            return HttpDeliverOutcome::Failed {
                                reason,
                                retries: attempt,
                                class: HttpFailureClass::Auth,
                                ack_timeouts,
                                status_code: Some(StatusCode::UNAUTHORIZED.as_u16()),
                            };
                        }
                        SplunkAckPollResult::TimedOut(reason) => {
                            ack_timeouts = ack_timeouts.saturating_add(1);
                            if attempt >= max_retries {
                                return HttpDeliverOutcome::Failed {
                                    reason,
                                    retries: attempt,
                                    class: HttpFailureClass::Retryable,
                                    ack_timeouts,
                                    status_code: None,
                                };
                            }
                        }
                    }
                } else {
                    let rows = batch.event_count;
                    let not_taken = match read_body(resp, MAX_ANSWER_BYTES, timeout).await {
                        Some(body) => answers::not_taken(cfg.kind, &body, rows),
                        None if answers::names_rows(cfg.kind) => {
                            NotTaken::all(rows, "the answer was cut off")
                        }
                        None => NotTaken::default(),
                    };
                    if not_taken.is_data_stream {
                        cfg.is_data_stream.learn();
                    }
                    return HttpDeliverOutcome::Delivered {
                        events: rows,
                        bytes: bytes_sent,
                        retries: attempt,
                        ack_timeouts,
                        ack_config_error: false,
                        not_taken,
                    };
                }
            }
            Ok(Ok(resp))
                if is_databricks
                    && resp.status() == StatusCode::UNAUTHORIZED
                    && !databricks_refreshed_401 =>
            {
                let _ = read_body(resp, MAX_ANSWER_BYTES, timeout).await;
                databricks_refreshed_401 = true;
                databricks_failed_token = databricks_auth.take().map(|(_, tok)| tok);
                continue;
            }
            Ok(Ok(resp)) => {
                let status = resp.status();
                retry_after = retry_after_delay(status, resp.headers());
                let answer = read_body(resp, MAX_ANSWER_BYTES, timeout).await;
                let class = answers::class_of(cfg.kind, status, answer.as_deref());
                if class != HttpFailureClass::Retryable || attempt >= max_retries {
                    return HttpDeliverOutcome::Failed {
                        reason: answers::refusal(
                            status,
                            answer.as_deref().unwrap_or_default(),
                            |text| scrub_endpoint_secret(cfg, text),
                        ),
                        retries: attempt,
                        class,
                        ack_timeouts,
                        status_code: Some(status.as_u16()),
                    };
                }
            }
            Ok(Err(e)) => {
                if attempt >= max_retries {
                    return HttpDeliverOutcome::Failed {
                        reason: scrub_endpoint_secret(
                            cfg,
                            format!("transport error: {}", full_error(&e)),
                        ),
                        retries: attempt,
                        class: HttpFailureClass::Retryable,
                        ack_timeouts,
                        status_code: None,
                    };
                }
            }
            Err(_) => {
                if attempt >= max_retries {
                    return HttpDeliverOutcome::Failed {
                        reason: "request timeout".to_owned(),
                        retries: attempt,
                        class: HttpFailureClass::Retryable,
                        ack_timeouts,
                        status_code: None,
                    };
                }
            }
        }
        attempt += 1;
        let backoff_ms = 25u64.saturating_mul(1u64 << attempt.min(5)).min(1_000);
        sleep_retry(Duration::from_millis(backoff_ms), retry_after, shutdown).await;
    }
}

/// Hide the secret code of a Sumo Logic HTTP Source address if an error echoes it back.
fn scrub_endpoint_secret(cfg: &DestinationConfig, text: String) -> String {
    if cfg.kind != DestinationKind::SumoLogic {
        return text;
    }
    let mut text = redact_sumo_paths(&text);
    let Some(range) = sumo_secret_range(&cfg.endpoint) else {
        return text;
    };
    let code = &cfg.endpoint[range];
    if code.len() >= 4 {
        if text.contains(code) {
            text = text.replace(code, "***");
        }
        hide_truncated_tail(&mut text, code);
    }
    text
}

fn redact_sumo_paths(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(range) = sumo_secret_range(rest) {
        out.push_str(&rest[..range.start]);
        out.push_str("***");
        rest = &rest[range.end..];
    }
    if out.is_empty() {
        text.to_owned()
    } else {
        out.push_str(rest);
        out
    }
}

fn hide_truncated_tail(text: &mut String, secret: &str) {
    const MIN_PREFIX: usize = 4;
    let max = secret.len().min(text.len());
    for len in (MIN_PREFIX..=max).rev() {
        if secret.is_char_boundary(len)
            && text.is_char_boundary(text.len() - len)
            && text.ends_with(&secret[..len])
        {
            text.truncate(text.len() - len);
            text.push_str("***");
            return;
        }
    }
}

/// `eu-west-1` of `https://sqs.eu-west-1.amazonaws.com/…`
fn region_in_url(url: &str) -> Option<&str> {
    let host = url.trim().split("://").nth(1)?.split(['/', ':']).next()?;
    let (service_and_region, _) = host.split_once(".amazonaws.com")?;
    let (_, region) = service_and_region.split_once('.')?;
    (region.contains('-') && !region.contains('.')).then_some(region)
}

fn resolve_aws_region(cfg: &DestinationConfig, aws_env: &AwsEnvCreds) -> String {
    if !cfg.region.trim().is_empty() {
        cfg.region.trim().to_owned()
    } else if !cfg.dlq_region.trim().is_empty() {
        cfg.dlq_region.trim().to_owned()
    } else if let Some(region) = region_in_url(&cfg.endpoint) {
        region.to_owned()
    } else {
        aws_env
            .region
            .clone()
            .unwrap_or_else(|| "us-east-1".to_owned())
    }
}

fn apply_dest_auth_or_sigv4(
    mut rb: http::request::Builder,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
    token: Option<&str>,
    password: Option<&str>,
    aws_env: &AwsEnvCreds,
) -> http::request::Builder {
    let mode_trim = cfg.auth_mode.trim();
    let is_auto = mode_trim.is_empty() || mode_trim.eq_ignore_ascii_case("auto");
    let is_explicit_sigv4 = mode_trim.eq_ignore_ascii_case("aws_sigv4");
    // (the session of this machine belongs to its own keys)
    let session_token = aws_env.session_token.as_deref();
    let session_token = session_token.filter(|_| cfg.username.trim().is_empty());

    if cfg.kind == DestinationKind::Opensearch {
        let should_sigv4 = is_explicit_sigv4
            || (is_auto
                && !cfg.region.trim().is_empty()
                && token.is_none()
                && cfg.username.trim().is_empty()
                && aws_env.access_key.is_some()
                && aws_env.secret_key.is_some());
        if should_sigv4 {
            let access_key = if cfg.username.trim().is_empty() {
                aws_env.access_key.clone()
            } else {
                Some(cfg.username.trim().to_owned())
            };
            let secret_key = password
                .or(token)
                .map(str::to_owned)
                .or_else(|| aws_env.secret_key.clone());
            if let (Some(ak), Some(sk)) = (access_key, secret_key) {
                let region = resolve_aws_region(cfg, aws_env);
                let signed = sign_opensearch_sigv4_headers(&OpensearchSigV4Input {
                    endpoint_uri: &batch.uri,
                    region: &region,
                    content_type: batch.content_type,
                    payload: &batch.body,
                    access_key: &ak,
                    secret_key: &sk,
                    session_token,
                });
                for (hk, hv) in signed {
                    if hk == "host" {
                        rb = rb.header(HOST, hv);
                    } else if let Ok(name) = HeaderName::from_bytes(hk.as_bytes()) {
                        rb = rb.header(name, hv);
                    }
                }
                return rb;
            }
        }
    }

    if let Some(service) = aws_json_service(cfg.kind)
        && (is_auto || is_explicit_sigv4)
    {
        let access_key = if cfg.username.trim().is_empty() {
            aws_env.access_key.clone()
        } else {
            Some(cfg.username.trim().to_owned())
        };
        let secret_key = password
            .or(token)
            .map(str::to_owned)
            .or_else(|| aws_env.secret_key.clone());
        if let (Some(ak), Some(sk)) = (access_key, secret_key) {
            let region = resolve_aws_region(cfg, aws_env);
            let keys = (&*ak, &*sk, session_token);
            let signed =
                sign_aws_json_headers(service, &region, batch, keys, &format_amz_date_now());
            for (name, value) in signed {
                rb = rb.header(name, value);
            }
            return rb;
        }
    }
    apply_dest_auth(rb, cfg, token, password)
}

/// Where a service wants its API key, and what stands before it. The usual header, which goes out too,
/// is for a gateway in front of it.
fn own_key_header(cfg: &DestinationConfig) -> Option<(HeaderName, &'static str)> {
    if !cfg.auth_header.eq_ignore_ascii_case("x-api-key") {
        return None;
    }
    match cfg.kind {
        DestinationKind::DatadogLogs | DestinationKind::DatadogSeries => {
            Some((HeaderName::from_static("dd-api-key"), ""))
        }
        DestinationKind::ElasticBulk => Some((AUTHORIZATION, "ApiKey ")),
        _ => None,
    }
}

/// The console and the other destinations call the key of `PagerDuty` a token. With an `auth_mode`
/// of its own, such as `bearer`, the token is for a proxy and the key is in `index`.
fn token_is_in_body(cfg: &DestinationConfig) -> bool {
    let has_index = !matches!(cfg.index.trim(), "" | "hallow-logs");
    cfg.kind == DestinationKind::Pagerduty
        && match cfg.auth_mode.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "none" => !has_index,
            mode => mode == "api_key",
        }
}

fn apply_dest_auth(
    mut rb: http::request::Builder,
    cfg: &DestinationConfig,
    token: Option<&str>,
    password: Option<&str>,
) -> http::request::Builder {
    let token = token.filter(|_| !token_is_in_body(cfg));
    let trimmed = cfg.auth_mode.trim();
    let owned_mode;
    let mode = if trimmed.eq_ignore_ascii_case("auto") || trimmed.is_empty() {
        match cfg.kind {
            DestinationKind::SplunkHec => "splunk",
            DestinationKind::DatadogLogs | DestinationKind::DatadogSeries => "datadog",
            DestinationKind::Clickhouse => "clickhouse",
            DestinationKind::GcpLogging | DestinationKind::AzureMonitor => "bearer",
            DestinationKind::ElasticBulk
            | DestinationKind::Opensearch
            | DestinationKind::Loki
            | DestinationKind::Snowflake
            | DestinationKind::Bigquery
            | DestinationKind::Sentinel
            | DestinationKind::Logscale
            | DestinationKind::GoogleSecops
            | DestinationKind::PromRemoteWrite
            | DestinationKind::Pubsub
            | DestinationKind::OtlpHttp
            | DestinationKind::OtlpGrpc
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
        owned_mode = trimmed.to_ascii_lowercase();
        owned_mode.as_str()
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
            if let Some(t) = token {
                if let Some((name, before)) = own_key_header(cfg) {
                    rb = rb.header(name, format!("{before}{t}"));
                }
                if let Ok(name) = HeaderName::from_bytes(cfg.auth_header.trim().as_bytes()) {
                    rb = rb.header(name, t);
                }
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
    use crate::destinations::extract_otlp_logs;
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

    #[test]
    fn chat_and_pager_get_all_logs_of_a_batch() {
        let logs: Vec<ExtractedLog> = (0..60)
            .map(|n| ExtractedLog {
                severity_number: if n == 3 { 21 } else { 9 },
                severity_text: "INFO".to_owned(),
                service_name: "shop".to_owned(),
                body: format!("log {n} {}", "é".repeat(2_000)),
                ..ExtractedLog::default()
            })
            .collect();
        let encode = |kind, logs: &[ExtractedLog]| {
            let text = encode_cloud_or_alert_json(kind, logs, "key");
            serde_json::from_str::<serde_json::Value>(&text).unwrap()
        };
        let slack = encode(DestinationKind::Slack, &logs);
        let text = slack["text"].as_str().unwrap();
        assert!(text.starts_with("[INFO] shop: log 0 ") && text.contains("\n[INFO] shop: log 19 "));
        assert!(text.ends_with("\nand 40 more"));
        let one = encode(DestinationKind::Slack, &logs[..1]);
        assert!(!one["text"].as_str().unwrap().contains('\n'));

        // The key may be a token, as the console saves it.
        let usual = DestinationConfig::default().index;
        for (index, auth_mode, token, wanted, header) in [
            ("in-index", "auto", "", "in-index", None),
            (&*usual, "auto", "in-token", "in-token", None),
            // (the console does not show `index`, so a new token has to count)
            ("in-index", "api_key", "in-token", "in-token", None),
            (
                "in-index",
                "bearer",
                "proxy",
                "in-index",
                Some("Bearer proxy"),
            ),
            (&*usual, "bearer", "proxy", &*usual, Some("Bearer proxy")),
        ] {
            let cfg = DestinationConfig {
                kind: DestinationKind::Pagerduty,
                index: index.to_owned(),
                token: token.to_owned(),
                auth_mode: auth_mode.to_owned(),
                compression: "none".to_owned(),
                ..DestinationConfig::default()
            };
            let batch =
                encode_http_destination_batch(&cfg, DestSignal::Logs, &three_logs()).unwrap();
            let sent: serde_json::Value = serde_json::from_slice(&batch.body).unwrap();
            assert_eq!(sent["routing_key"], wanted);
            let req = apply_dest_auth(Request::builder(), &cfg, Some(token), None);
            let req = req.body(()).unwrap();
            let has = req
                .headers()
                .get(AUTHORIZATION)
                .map(http::HeaderValue::as_bytes);
            assert_eq!(has, header.map(str::as_bytes));
        }

        let pager = encode(DestinationKind::Pagerduty, &logs);
        let payload = &pager["payload"];
        // The worst one is what it is about.
        assert!(payload["summary"].as_str().unwrap().starts_with("log 3 "));
        assert!(payload["summary"].as_str().unwrap().len() <= 1_024);
        assert_eq!(payload["severity"], "critical");
        assert_eq!(payload["custom_details"]["count"], 60);
        assert_eq!(
            payload["custom_details"]["logs"].as_array().unwrap().len(),
            50
        );
        let one = encode(DestinationKind::Pagerduty, &logs[..1]);
        assert!(one["payload"].get("custom_details").is_none());
    }

    #[test]
    fn a_destination_only_takes_what_it_has_a_form_for() {
        let dest = |kind, signals: &[&str]| DestinationConfig {
            name: "a".to_owned(),
            kind,
            signals: signals.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        };
        let takes = |dest: &DestinationConfig| {
            let all = [DestSignal::Logs, DestSignal::Metrics, DestSignal::Traces];
            all.map(|signal| dest.accepts_signal(signal))
        };
        for (kind, signals, expected, in_vain) in [
            (
                DestinationKind::SplunkHec,
                &["logs", "traces"][..],
                [true, false, false],
                &["traces"][..],
            ),
            (
                DestinationKind::Loki,
                &["metrics"],
                [false; 3],
                &["metrics"],
            ),
            (DestinationKind::Webhook, &["*"], [true, false, false], &[]),
            (
                DestinationKind::DatadogSeries,
                &[],
                [false, true, false],
                &[],
            ),
            (
                DestinationKind::OtlpHttp,
                &["Traces"],
                [false, false, true],
                &[],
            ),
            (DestinationKind::OtlpGrpc, &[], [true; 3], &[]),
        ] {
            let dest = dest(kind, signals);
            assert_eq!(takes(&dest), expected, "{kind:?} {signals:?}");
            assert_eq!(dest.signals_in_vain(), in_vain, "{kind:?} {signals:?}");
        }
    }

    #[test]
    fn stable_splunk_event_id_text_format_is_pinned() {
        // (computed with another program)
        let id = |batch| {
            stable_splunk_event_id(batch, 3, 1_700_000_000_000_000_000, 9, b"pay", b"hello")
        };
        assert_eq!(
            id(0x1234_5678_90ab_cdef),
            "12345678-90ab-cdef-0000-0003dc2f813a"
        );
        // What versions up to 0.27 made of a batch without an id.
        assert_eq!(id(0), "1842c76a-7343-e70c-c3a3-866f3954298d");
    }

    fn three_logs() -> Bytes {
        let mut enc = OtlpLogBatchEncoder::new("queues");
        for (body, id) in [("one", "same"), ("two \"2\"", "same"), ("three", "")] {
            let fields = [(&b"event.id"[..], id.as_bytes())];
            let fields = if id.is_empty() { &[][..] } else { &fields[..] };
            enc.push_record(
                b"shop 1",
                1_798_520_400_000_000_000,
                9,
                b"INFO",
                body.as_bytes(),
                fields,
            );
        }
        enc.finish().unwrap().0
    }

    fn json_of(batch: &EncodedHttpBatch) -> serde_json::Value {
        serde_json::from_slice(&batch.body).unwrap()
    }

    #[test]
    fn firehose_gets_a_line_for_each_log() {
        let cfg = DestinationConfig {
            kind: DestinationKind::Firehose,
            topic: "to-s3".to_owned(),
            region: "eu-west-1".to_owned(),
            ..DestinationConfig::default()
        };
        let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, &three_logs()).unwrap();
        assert_eq!(batch.uri, "https://firehose.eu-west-1.amazonaws.com/");
        assert_eq!(batch.event_count, 3);
        let sent = json_of(&batch);
        assert_eq!(sent["DeliveryStreamName"], "to-s3");
        let lines: Vec<String> = sent["Records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| {
                let data = record["Data"].as_str().unwrap();
                String::from_utf8(crate::sources::cloud_streams::decode_base64(data).unwrap())
                    .unwrap()
            })
            .collect();
        assert!(lines.iter().all(|line| line.ends_with("}\n")), "{lines:?}");
        let second: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(
            second,
            serde_json::json!({
                "timestamp": "2026-12-29T05:00:00.000Z",
                "timestamp_ns": 1_798_520_400_000_000_000_u64,
                "service": "shop 1", "severity": "INFO", "severity_number": 9,
                "body": "two \"2\"", "attributes": { "event.id": "same" }
            })
        );
        assert_eq!(encode_firehose_put_record_batch_json("s", &[]), None);
    }

    #[test]
    fn sqs_gets_messages_and_a_fifo_queue_can_tell_them_apart() {
        let mut cfg = DestinationConfig {
            kind: DestinationKind::Sqs,
            endpoint: "https://sqs.eu-west-1.amazonaws.com/123/logs".to_owned(),
            format: "text".to_owned(),
            ..DestinationConfig::default()
        };
        let encode = |cfg: &DestinationConfig, uid, logs: &Bytes| {
            encode_http_destination_batch_with_uid(cfg, DestSignal::Logs, logs, uid).unwrap()
        };
        let batch = encode(&cfg, 5, &three_logs());
        assert_eq!(batch.uri, "https://sqs.eu-west-1.amazonaws.com/");
        let sent = json_of(&batch);
        assert_eq!(sent["QueueUrl"], cfg.endpoint);
        assert_eq!(
            sent["Entries"][1],
            serde_json::json!({ "Id": "1", "MessageBody": "two \"2\"" })
        );
        assert_eq!(
            resolve_aws_region(&cfg, &AwsEnvCreds::default()),
            "eu-west-1"
        );

        cfg.endpoint += ".fifo";
        let ids = |uid, logs: &Bytes| -> Vec<String> {
            let sent = json_of(&encode(&cfg, uid, logs));
            let entries = sent["Entries"].as_array().unwrap();
            assert!(
                entries
                    .iter()
                    .all(|entry| entry["MessageGroupId"] == "shop_1")
            );
            let id = |entry: &serde_json::Value| {
                entry["MessageDeduplicationId"].as_str().unwrap().to_owned()
            };
            entries.iter().map(id).collect()
        };
        let first = ids(5, &three_logs());
        let different: std::collections::HashSet<_> = first.iter().collect();
        assert_eq!(different.len(), 3);
        // sent again, also in two parts, they are the same messages
        let (left, right) = split_otlp_payload_in_half(DestSignal::Logs, &three_logs(), 5).unwrap();
        assert_eq!([ids(5, &left), ids(5, &right)].concat(), first);
        // (the last one has no id of its own, so it is another message in another batch)
        assert_ne!(ids(6, &three_logs())[2], first[2]);
    }

    #[test]
    fn the_region_of_an_aws_address_is_found() {
        for (url, region) in [
            ("https://sqs.us-west-2.amazonaws.com/1/q", Some("us-west-2")),
            (
                "https://sqs.cn-north-1.amazonaws.com.cn/1/q",
                Some("cn-north-1"),
            ),
            ("https://queue.amazonaws.com/1/q", None),
            ("http://localhost:4566/1/q", None),
            ("", None),
        ] {
            assert_eq!(region_in_url(url), region, "{url}");
        }
        assert_eq!(root_of("http://localhost:4566"), "http://localhost:4566/");
        assert_eq!(root_of("http://localhost:4566?x"), "http://localhost:4566/");
    }

    #[test]
    fn splunk_event_ids_do_not_depend_on_the_text() {
        let mut seen = std::collections::HashSet::new();
        for batch in 1..50 {
            for place in 0..200 {
                assert!(seen.insert(splunk_event_id(batch, place, 5, 9, b"pay", b"a")));
            }
        }
        let first = splunk_event_id(1, 0, 5, 9, b"pay", b"a");
        assert_eq!(first, splunk_event_id(1, 0, 5, 9, b"pay", b"b"));
        assert_ne!(first, splunk_event_id(1, 0, 6, 9, b"pay", b"a"));
        // Without a batch id everything counts.
        let old = splunk_event_id(0, 0, 5, 9, b"pay", b"a");
        assert_ne!(old, splunk_event_id(0, 0, 5, 9, b"pay", b"b"));
        assert_ne!(old, splunk_event_id(0, 0, 5, 9, b"paya", b""));
    }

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
                    .any(|(u, b)| u == "/slack" && b.contains("payment failed"))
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
            raw_encoded_bytes: 2,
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
        assert!(String::from_utf8_lossy(&es.body).contains("\"_index\":\"logs-error\""));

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
    fn an_api_key_goes_into_the_header_of_the_service() {
        let sent = |kind, header: Option<&str>| {
            let mut cfg = DestinationConfig {
                kind,
                auth_mode: "api_key".to_owned(),
                ..Default::default()
            };
            if let Some(header) = header {
                header.clone_into(&mut cfg.auth_header);
            }
            let req = Request::builder().uri("http://127.0.0.1/");
            let req = apply_dest_auth(req, &cfg, Some("k1"), None);
            let headers = req.body(()).unwrap().headers().clone();
            move |name: &str| Some(headers.get(name)?.to_str().unwrap().to_owned())
        };
        let datadog = sent(DestinationKind::DatadogLogs, None);
        assert_eq!(datadog("dd-api-key").as_deref(), Some("k1"));
        let elastic = sent(DestinationKind::ElasticBulk, None);
        assert_eq!(elastic("authorization").as_deref(), Some("ApiKey k1"));
        let own = sent(DestinationKind::ElasticBulk, Some("authorization"));
        assert_eq!(own("authorization").as_deref(), Some("k1"));
        let other = sent(DestinationKind::Webhook, None);
        assert_eq!(other("x-api-key").as_deref(), Some("k1"));
        assert_eq!(other("authorization"), None);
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

    struct GrpcTestBody {
        data: Option<Bytes>,
        trailers: Option<http::HeaderMap>,
    }

    impl hyper::body::Body for GrpcTestBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if let Some(d) = self.data.take() {
                return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(d))));
            }
            if let Some(t) = self.trailers.take() {
                return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::trailers(t))));
            }
            std::task::Poll::Ready(None)
        }
    }

    #[derive(Debug, Clone)]
    struct CapturedGrpcReq {
        version: http::Version,
        path: String,
        content_type: String,
        te: String,
        grpc_encoding: Option<String>,
        authorization: Option<String>,
        custom_auth: Option<String>,
        body: Bytes,
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_otlp_grpc_http2_traces_logs_metrics_gzip_and_grpc_status_handling() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(Mutex::new(Vec::<CapturedGrpcReq>::new()));
        let flaky_unavail_hits = Arc::new(AtomicUsize::new(0));
        let cap_c = Arc::clone(&captured);
        let flaky_c = Arc::clone(&flaky_unavail_hits);

        // Strict HTTP/2-only gRPC loopback server proving cleartext h2c prior-knowledge works!
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let cap_i = Arc::clone(&cap_c);
                let flaky_i = Arc::clone(&flaky_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let cap_r = Arc::clone(&cap_i);
                        let flaky_r = Arc::clone(&flaky_i);
                        async move {
                            let version = req.version();
                            let path = req.uri().path().to_owned();
                            let hdr = |k: &str| {
                                req.headers()
                                    .get(k)
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_owned)
                            };
                            let content_type = hdr("content-type").unwrap_or_default();
                            let te = hdr("te").unwrap_or_default();
                            let grpc_encoding = hdr("grpc-encoding");
                            let authorization = hdr("authorization");
                            let custom_auth = hdr("x-otlp-key");
                            let mode = hdr("x-test-mode").unwrap_or_default();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            cap_r.lock().unwrap().push(CapturedGrpcReq {
                                version,
                                path,
                                content_type,
                                te,
                                grpc_encoding,
                                authorization,
                                custom_auth,
                                body,
                            });

                            let make_trailers = |status: &str, msg: Option<&str>| {
                                let mut map = http::HeaderMap::new();
                                map.insert(
                                    HeaderName::from_static("grpc-status"),
                                    http::HeaderValue::from_str(status).unwrap(),
                                );
                                if let Some(m) = msg {
                                    map.insert(
                                        HeaderName::from_static("grpc-message"),
                                        http::HeaderValue::from_str(m).unwrap(),
                                    );
                                }
                                map
                            };

                            let resp = match mode.as_str() {
                                "missing_status" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .body(GrpcTestBody {
                                        data: Some(Bytes::from_static(&[0, 0, 0, 0, 0])),
                                        trailers: None,
                                    })
                                    .unwrap(),
                                "flaky_unavail" => {
                                    let hit = flaky_r.fetch_add(1, Ordering::Relaxed);
                                    let trl = if hit == 0 {
                                        make_trailers("14", Some("backend busy"))
                                    } else {
                                        make_trailers("0", None)
                                    };
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header(CONTENT_TYPE, "application/grpc")
                                        .body(GrpcTestBody {
                                            data: Some(Bytes::from_static(&[0, 0, 0, 0, 0])),
                                            trailers: Some(trl),
                                        })
                                        .unwrap()
                                }
                                "always_unavail" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .body(GrpcTestBody {
                                        data: None,
                                        trailers: Some(make_trailers("14", None)),
                                    })
                                    .unwrap(),
                                "invalid_arg" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .body(GrpcTestBody {
                                        data: None,
                                        trailers: Some(make_trailers("3", Some("bad span"))),
                                    })
                                    .unwrap(),
                                "header_perm_denied" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .header("grpc-status", "7")
                                    .header("grpc-message", "denied")
                                    .body(GrpcTestBody {
                                        data: None,
                                        trailers: None,
                                    })
                                    .unwrap(),
                                "invalid_status_str" => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .header("grpc-status", "not-a-number")
                                    .body(GrpcTestBody {
                                        data: None,
                                        trailers: None,
                                    })
                                    .unwrap(),
                                "http_503" => Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .body(GrpcTestBody {
                                        data: None,
                                        trailers: None,
                                    })
                                    .unwrap(),
                                "http_400" => Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(GrpcTestBody {
                                        data: None,
                                        trailers: None,
                                    })
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .body(GrpcTestBody {
                                        data: Some(Bytes::from_static(&[0, 0, 0, 0, 0])),
                                        trailers: Some(make_trailers("0", None)),
                                    })
                                    .unwrap(),
                            };
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let h2_client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), true)
                .unwrap();

        // Empty payload returns None
        let base_cfg = DestinationConfig {
            name: "jaeger_grpc".to_owned(),
            kind: DestinationKind::OtlpGrpc,
            endpoint: format!("http://{addr}"),
            token: "grpc-bearer-tok".to_owned(),
            max_retries: 2,
            ..Default::default()
        };
        assert!(
            encode_http_destination_batch(&base_cfg, DestSignal::Traces, &Bytes::new()).is_none()
        );

        let trace_payload = Bytes::from_static(b"\x0a\x04span");
        let log_payload = Bytes::from_static(b"\x0a\x03log");
        let metric_payload = Bytes::from_static(b"\x0a\x06metric");

        // 1. Plain Traces, Logs, and Metrics over HTTP/2 gRPC with Bearer auth
        for (sig, payload) in [
            (DestSignal::Traces, &trace_payload),
            (DestSignal::Logs, &log_payload),
            (DestSignal::Metrics, &metric_payload),
        ] {
            let batch = encode_http_destination_batch(&base_cfg, sig, payload).unwrap();
            assert_eq!(batch.content_type, "application/grpc");
            assert!(batch.content_encoding.is_none());
            assert!(batch.extra_header.is_none());
            assert_eq!(batch.body[0], 0u8);
            let frame_len = u32::from_be_bytes(batch.body[1..5].try_into().unwrap()) as usize;
            assert_eq!(frame_len, payload.len());
            assert_eq!(&batch.body[5..], payload.as_ref());

            let out = send_http_destination_batch(&h2_client, &base_cfg, &batch).await;
            assert_eq!(
                out,
                HttpDeliverOutcome::Delivered {
                    events: 1,
                    bytes: batch.body.len(),
                    retries: 0,
                    ack_timeouts: 0,
                    ack_config_error: false,
                    not_taken: NotTaken::default(),
                }
            );
        }

        // 2. Gzip-compressed gRPC frame (flag 0x01 + grpc-encoding: gzip) + custom api_key auth_header
        let mut gz_cfg = DestinationConfig {
            name: "grpc_gz".to_owned(),
            kind: DestinationKind::OtlpGrpc,
            endpoint: format!("http://{addr}"),
            compression: "gzip".to_owned(),
            auth_mode: "api_key".to_owned(),
            auth_header: "X-OTLP-Key".to_owned(),
            token: "secret-key-99".to_owned(),
            ..Default::default()
        };
        let gz_payload = Bytes::from(vec![b'T'; 512]);
        let gz_batch =
            encode_http_destination_batch(&gz_cfg, DestSignal::Traces, &gz_payload).unwrap();
        assert_eq!(gz_batch.extra_header, Some(("grpc-encoding", "gzip")));
        assert_eq!(gz_batch.body[0], 1u8);
        let gz_len = u32::from_be_bytes(gz_batch.body[1..5].try_into().unwrap()) as usize;
        assert_eq!(gz_len, gz_batch.body.len() - 5);
        let mut decoder = flate2::read::GzDecoder::new(&gz_batch.body[5..]);
        let mut decompressed = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut decompressed).unwrap();
        assert_eq!(decompressed, gz_payload.as_ref());

        let gz_out = send_http_destination_batch(&h2_client, &gz_cfg, &gz_batch).await;
        assert!(matches!(
            gz_out,
            HttpDeliverOutcome::Delivered { retries: 0, .. }
        ));

        // 3. An answer without a grpc-status is not a success
        gz_cfg.max_retries = 1;
        gz_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "missing_status".to_owned());
        assert!(matches!(
            send_http_destination_batch(&h2_client, &gz_cfg, &gz_batch).await,
            HttpDeliverOutcome::Failed {
                retries: 1,
                class: HttpFailureClass::Retryable,
                ..
            }
        ));

        // 4. Transient grpc-status: 14 (Unavailable) retries and succeeds on retry #1
        let mut mode_cfg = base_cfg.clone();
        mode_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "flaky_unavail".to_owned());
        let trace_batch =
            encode_http_destination_batch(&mode_cfg, DestSignal::Traces, &trace_payload).unwrap();
        assert!(matches!(
            send_http_destination_batch(&h2_client, &mode_cfg, &trace_batch).await,
            HttpDeliverOutcome::Delivered { retries: 1, .. }
        ));
        assert_eq!(flaky_unavail_hits.load(Ordering::Relaxed), 2);

        // 5. Persistent grpc-status: 14 exhausts max_retries
        mode_cfg.max_retries = 1;
        mode_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "always_unavail".to_owned());
        assert!(matches!(
            send_http_destination_batch(&h2_client, &mode_cfg, &trace_batch).await,
            HttpDeliverOutcome::Failed {
                retries: 1,
                ref reason,
                class: HttpFailureClass::Retryable,
                ..
            } if reason == "gRPC status 14"
        ));

        // 6. Permanent grpc-status: 3 (InvalidArgument) fails without retry
        mode_cfg.max_retries = 3;
        mode_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "invalid_arg".to_owned());
        assert!(matches!(
            send_http_destination_batch(&h2_client, &mode_cfg, &trace_batch).await,
            HttpDeliverOutcome::Failed {
                retries: 0,
                ref reason,
                class: HttpFailureClass::Permanent,
                ..
            } if reason == "gRPC status 3 (bad span)"
        ));

        // 7. Trailers-Only header grpc-status: 7 (PermissionDenied) fails as Auth without retry
        mode_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "header_perm_denied".to_owned());
        assert!(matches!(
            send_http_destination_batch(&h2_client, &mode_cfg, &trace_batch).await,
            HttpDeliverOutcome::Failed {
                retries: 0,
                ref reason,
                class: HttpFailureClass::Auth,
                ..
            } if reason == "gRPC status 7 (denied)"
        ));

        // 8. Invalid non-numeric grpc-status fails without retry
        mode_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "invalid_status_str".to_owned());
        assert!(matches!(
            send_http_destination_batch(&h2_client, &mode_cfg, &trace_batch).await,
            HttpDeliverOutcome::Failed {
                retries: 0,
                ref reason,
                class: HttpFailureClass::Permanent,
                ..
            } if reason.contains("invalid gRPC status")
        ));

        // 9. Non-200 HTTP 503 retries; HTTP 400 fails permanently
        mode_cfg.max_retries = 1;
        mode_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "http_503".to_owned());
        assert!(matches!(
            send_http_destination_batch(&h2_client, &mode_cfg, &trace_batch).await,
            HttpDeliverOutcome::Failed {
                retries: 1,
                ref reason,
                class: HttpFailureClass::Retryable,
                ..
            } if reason.contains("503")
        ));
        mode_cfg
            .extra_headers
            .insert("x-test-mode".to_owned(), "http_400".to_owned());
        assert!(matches!(
            send_http_destination_batch(&h2_client, &mode_cfg, &trace_batch).await,
            HttpDeliverOutcome::Failed {
                retries: 0,
                ref reason,
                class: HttpFailureClass::Permanent,
                ..
            } if reason.contains("400")
        ));

        // Verify captured wire requests on the strict HTTP/2 server
        {
            let seen = captured.lock().unwrap();
            assert!(seen.iter().all(|r| r.version == http::Version::HTTP_2));
            assert!(seen.iter().all(|r| r.content_type == "application/grpc"));
            assert!(seen.iter().all(|r| r.te == "trailers"));
            assert!(seen.iter().any(|r| {
                r.path == "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
                    && r.authorization.as_deref() == Some("Bearer grpc-bearer-tok")
                    && r.grpc_encoding.is_none()
            }));
            assert!(seen.iter().any(|r| {
                r.path == "/opentelemetry.proto.collector.logs.v1.LogsService/Export"
                    && r.body.as_ref() == [0, 0, 0, 0, 5, b'\x0a', b'\x03', b'l', b'o', b'g']
            }));
            assert!(seen.iter().any(|r| {
                r.path == "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"
                    && r.body.len() == 5 + metric_payload.len()
            }));
            assert!(seen.iter().any(|r| {
                r.grpc_encoding.as_deref() == Some("gzip")
                    && r.custom_auth.as_deref() == Some("secret-key-99")
                    && r.body[0] == 1
            }));
        }

        srv.abort();
    }

    fn build_rich_otlp_log_wire() -> Bytes {
        // Construct a spec-compliant ExportLogsServiceRequest with trace_id, span_id, and attributes.
        let mut attr1 = Vec::new();
        append_len_field(1, b"http.method", &mut attr1);
        let mut av1 = Vec::new();
        append_len_field(1, b"POST", &mut av1);
        append_len_field(2, &av1, &mut attr1);

        let mut attr2 = Vec::new();
        append_len_field(1, b"env", &mut attr2);
        let mut av2 = Vec::new();
        append_len_field(1, b"prod", &mut av2);
        append_len_field(2, &av2, &mut attr2);

        let mut lr1 = Vec::new();
        // time_unix_nano (field 1, fixed64): 2023-11-14T22:13:20.123Z
        let ts1: u64 = 1_700_000_000_123_000_000;
        encode_varint((1 << 3) | 1, &mut lr1);
        lr1.extend_from_slice(&ts1.to_le_bytes());
        // severity_number (field 2, varint): 17 (ERROR)
        encode_varint(2 << 3, &mut lr1);
        encode_varint(17, &mut lr1);
        // severity_text (field 3)
        append_len_field(3, b"ERROR", &mut lr1);
        // body AnyValue { string_value = "payment failed" } (field 5)
        let mut body1 = Vec::new();
        append_len_field(1, b"payment failed", &mut body1);
        append_len_field(5, &body1, &mut lr1);
        // attributes (field 6)
        append_len_field(6, &attr1, &mut lr1);
        append_len_field(6, &attr2, &mut lr1);
        // trace_id (field 9, 16 bytes) & span_id (field 10, 8 bytes)
        append_len_field(9, &[0xAB; 16], &mut lr1);
        append_len_field(10, &[0xCD; 8], &mut lr1);

        // Second log record with observed_time_unix_nano fallback and no severity_text/ids/attrs
        let mut lr2 = Vec::new();
        let ts2: u64 = 1_700_000_001_500_000_000;
        encode_varint((11 << 3) | 1, &mut lr2);
        lr2.extend_from_slice(&ts2.to_le_bytes());
        encode_varint(2 << 3, &mut lr2);
        encode_varint(9, &mut lr2);
        let mut body2 = Vec::new();
        append_len_field(1, b"retry ok", &mut body2);
        append_len_field(5, &body2, &mut lr2);

        let mut scope_logs1 = Vec::new();
        append_len_field(2, &lr1, &mut scope_logs1);
        let mut res1 = Vec::new();
        let mut svc_kv = Vec::new();
        append_len_field(1, b"service.name", &mut svc_kv);
        let mut svc_any = Vec::new();
        append_len_field(1, b"checkout/api", &mut svc_any);
        append_len_field(2, &svc_any, &mut svc_kv);
        append_len_field(1, &svc_kv, &mut res1);
        let mut rl1 = Vec::new();
        append_len_field(1, &res1, &mut rl1);
        append_len_field(2, &scope_logs1, &mut rl1);

        let mut scope_logs2 = Vec::new();
        append_len_field(2, &lr2, &mut scope_logs2);
        let mut rl2 = Vec::new();
        append_len_field(2, &scope_logs2, &mut rl2);

        let mut req = Vec::new();
        append_len_field(1, &rl1, &mut req);
        append_len_field(1, &rl2, &mut req);
        Bytes::from(req)
    }

    #[derive(Debug, Clone)]
    struct CapturedHttpReq {
        uri: String,
        headers: BTreeMap<String, String>,
        body: Bytes,
    }

    #[test]
    fn an_address_can_have_a_path_before_the_usual_one() {
        for (endpoint, usual, whole) in [
            ("http://h", "/v1/logs", "http://h/v1/logs"),
            ("http://h/v1/logs", "/v1/logs", "http://h/v1/logs"),
            ("http://h/v1/logs/", "/v1/metrics", "http://h/v1/metrics"),
            ("https://h/otlp", "/v1/logs", "https://h/otlp/v1/logs"),
            (
                "https://h/api/v1/otlp",
                "/v1/metrics",
                "https://h/api/v1/otlp/v1/metrics",
            ),
            (
                "http://h/api/v1/push",
                "/v1/metrics",
                "http://h/api/v1/push",
            ),
            ("https://h/in?key=a", "/v1/logs", "https://h/in?key=a"),
            ("https://h/es/", "/_bulk", "https://h/es/_bulk"),
            (
                "https://h/_bulk?pipeline=a",
                "/_bulk",
                "https://h/_bulk?pipeline=a",
            ),
            (
                "https://h/team",
                "/loki/api/v1/push",
                "https://h/team/loki/api/v1/push",
            ),
            (
                "https://h/api/push",
                "/loki/api/v1/push",
                "https://h/api/push",
            ),
            (
                "https://h/hec",
                "/services/collector/event",
                "https://h/hec",
            ),
        ] {
            assert_eq!(append_path_if_missing(endpoint, usual), whole);
        }
    }

    #[tokio::test]
    async fn requests_are_signed_with_the_keys_of_the_role() {
        use crate::cloud_auth::tests::{fake_sts, test_http_client};
        let (endpoints, _) = fake_sts(1).await;
        let client = test_http_client();
        let own = DestinationConfig {
            name: "q".to_owned(),
            kind: DestinationKind::Sqs,
            endpoint: "https://sqs.eu-west-1.amazonaws.com/1/q".to_owned(),
            username: "OWNKEY".to_owned(),
            password: "own-secret".to_owned(),
            aws_role_arn: "arn:aws:iam::1:role/signs".to_owned(),
            ..DestinationConfig::default()
        };
        let machine = || AwsEnvCreds {
            access_key: Some("MACHINE".to_owned()),
            secret_key: Some("machine-secret".to_owned()),
            session_token: Some("machine-session".to_owned()),
            region: None,
        };
        let batch = EncodedHttpBatch {
            uri: own.endpoint.clone(),
            content_type: "application/x-amz-json-1.0",
            content_encoding: None,
            extra_header: None,
            body: Bytes::from_static(b"{}"),
            raw_encoded_bytes: 2,
            event_count: 1,
        };
        let signed = |cfg: &DestinationConfig, keys: &AwsEnvCreds| {
            let password = resolve_secret("", &cfg.password);
            let request = Request::post(&batch.uri);
            let request =
                apply_dest_auth_or_sigv4(request, cfg, &batch, None, password.as_deref(), keys);
            let request = request.body(()).unwrap();
            let header = |name: &str| {
                let value = request.headers().get(name);
                value.map(|value| value.to_str().unwrap().to_owned())
            };
            let signature = header("authorization").unwrap();
            let key = signature.split("Credential=").nth(1).unwrap();
            let key = key.split('/').next().unwrap().to_owned();
            (key, header("x-amz-security-token"))
        };
        // (the session of the machine is not the one of the own keys)
        assert!(signs_for_aws(&own));
        assert_eq!(signed(&own, &machine()), ("OWNKEY".to_owned(), None));

        let (cfg, keys) = as_role(&client, &own, machine(), &endpoints).await.unwrap();
        assert_eq!(keys.region.as_deref(), Some("eu-west-1"));
        let session = Some("role-session".to_owned());
        assert_eq!(signed(&cfg, &keys), ("KEY-1".to_owned(), session));

        // A role that nobody may assume is a reason to wait, not to send without it.
        let other = DestinationConfig {
            aws_role_arn: "arn:aws:iam::1:role/refused".to_owned(),
            ..own
        };
        let refused = as_role(&client, &other, machine(), &endpoints).await;
        assert!(refused.unwrap_err().contains("role/refused"));
        let hook = DestinationConfig {
            kind: DestinationKind::Webhook,
            ..other
        };
        assert!(!signs_for_aws(&hook));
        assert_eq!(hook.settings_in_vain().len(), 1);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_opensearch_bulk_ndjson_auth_modes_and_aws_sigv4_es_and_aoss() {
        let log_wire = build_rich_otlp_log_wire();

        // 1. Verify deterministic OpenSearch AWS SigV4 signing for both `es` and `aoss`
        assert_eq!(
            opensearch_sigv4_service("search-prod.us-east-1.es.amazonaws.com"),
            "es"
        );
        assert_eq!(
            opensearch_sigv4_service("ABC123.US-WEST-2.AOSS.AMAZONAWS.COM:443"),
            "aoss"
        );
        assert_eq!(opensearch_sigv4_service("127.0.0.1:9200"), "es");

        let payload = b"{\"index\":{\"_index\":\"logs\"}}\n{\"body\":\"hi\"}\n";
        let expected_sha = hex_lower(digest::digest(&digest::SHA256, payload).as_ref());

        let es_hdrs: BTreeMap<String, String> = sign_opensearch_sigv4_headers_at(
            &OpensearchSigV4Input {
                endpoint_uri: "https://search-logs.us-east-1.es.amazonaws.com:443/_bulk",
                region: "us-east-1",
                content_type: "application/x-ndjson",
                payload,
                access_key: "AKIATESTKEY",
                secret_key: "SECRETKEYVALUE",
                session_token: None,
            },
            "20261225T120000Z",
        )
        .into_iter()
        .collect();
        assert_eq!(es_hdrs["host"], "search-logs.us-east-1.es.amazonaws.com");
        assert_eq!(es_hdrs["x-amz-date"], "20261225T120000Z");
        assert_eq!(es_hdrs["x-amz-content-sha256"], expected_sha);
        assert!(!es_hdrs.contains_key("x-amz-security-token"));
        assert!(es_hdrs["authorization"].starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIATESTKEY/20261225/us-east-1/es/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature="
        ));

        let aoss_hdrs: BTreeMap<String, String> = sign_opensearch_sigv4_headers_at(
            &OpensearchSigV4Input {
                endpoint_uri: "https://col99.us-west-2.aoss.amazonaws.com/_bulk?refresh=true&a=1",
                region: "us-west-2",
                content_type: "application/x-ndjson",
                payload,
                access_key: "AKIAAOSS",
                secret_key: "SECRETAOSS",
                session_token: Some("STS-TOKEN-XYZ"),
            },
            "20261225T120000Z",
        )
        .into_iter()
        .collect();
        assert_eq!(aoss_hdrs["host"], "col99.us-west-2.aoss.amazonaws.com");
        assert_eq!(aoss_hdrs["x-amz-content-sha256"], expected_sha);
        assert_eq!(aoss_hdrs["x-amz-security-token"], "STS-TOKEN-XYZ");
        assert!(aoss_hdrs["authorization"].starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAAOSS/20261225/us-west-2/aoss/aws4_request, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token, Signature="
        ));
        assert_eq!(
            parse_sigv4_uri("http://os.local:80"),
            ("os.local".to_owned(), "/".to_owned(), String::new())
        );
        assert_eq!(
            parse_sigv4_uri("http://[bad-uri"),
            ("http://[bad-uri".to_owned(), "/".to_owned(), String::new())
        );
        assert_eq!(canonicalize_query(""), "");
        assert_eq!(
            resolve_aws_region(
                &DestinationConfig {
                    dlq_region: "ap-south-1".to_owned(),
                    ..Default::default()
                },
                &AwsEnvCreds::default()
            ),
            "ap-south-1"
        );
        assert_eq!(
            resolve_aws_region(&DestinationConfig::default(), &AwsEnvCreds::default()),
            "us-east-1"
        );

        // 2. Live HTTP loopback server verifying local unauth, Basic, Bearer, gzip, explicit aws_sigv4,
        //    and auto-detected aws_sigv4 (with STS session token)!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<CapturedHttpReq>::new()));
        let seen_c = Arc::clone(&seen);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let s_i = Arc::clone(&seen_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let s_r = Arc::clone(&s_i);
                        async move {
                            let uri = req.uri().to_string();
                            let mut headers = BTreeMap::new();
                            for (k, v) in req.headers() {
                                if let Ok(vs) = v.to_str() {
                                    headers.insert(k.as_str().to_owned(), vs.to_owned());
                                }
                            }
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            s_r.lock()
                                .unwrap()
                                .push(CapturedHttpReq { uri, headers, body });
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                                br#"{"took":1,"errors":false,"items":[]}"#,
                            ))))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        // Empty OTLP payload returns None
        let empty_os = DestinationConfig {
            kind: DestinationKind::Opensearch,
            endpoint: format!("http://{addr}"),
            ..Default::default()
        };
        assert!(
            encode_http_destination_batch(&empty_os, DestSignal::Logs, &Bytes::new()).is_none()
        );

        // 2a. Local unauthenticated OpenSearch + dynamic index template + all 8 rich document fields
        let local_cfg = DestinationConfig {
            name: "os_local".to_owned(),
            kind: DestinationKind::Opensearch,
            endpoint: format!("http://{addr}"),
            index: "otel-${service}-${severity}".to_owned(),
            ..Default::default()
        };
        let local_batch =
            encode_http_destination_batch(&local_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert_eq!(local_batch.event_count, 2);
        assert_eq!(local_batch.content_type, "application/x-ndjson");
        assert!(local_batch.uri.ends_with("/_bulk"));
        assert!(matches!(
            send_http_destination_batch_with_env(
                &client,
                &local_cfg,
                &local_batch,
                &AwsEnvCreds::default()
            )
            .await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));

        // 2b. Gzip-compressed OpenSearch + Basic Auth
        let basic_cfg = DestinationConfig {
            name: "os_basic".to_owned(),
            kind: DestinationKind::Opensearch,
            endpoint: format!("http://{addr}"),
            index: String::new(),
            username: "admin".to_owned(),
            password: "os-password".to_owned(),
            compression: "gzip".to_owned(),
            ..Default::default()
        };
        let basic_batch =
            encode_http_destination_batch(&basic_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert_eq!(basic_batch.content_encoding, Some("gzip"));
        assert!(matches!(
            send_http_destination_batch_with_env(
                &client,
                &basic_cfg,
                &basic_batch,
                &AwsEnvCreds::default()
            )
            .await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));

        // 2c. Bearer token OpenSearch
        let bearer_cfg = DestinationConfig {
            name: "os_bearer".to_owned(),
            kind: DestinationKind::Opensearch,
            endpoint: format!("http://{addr}"),
            token: "os-bearer-secret".to_owned(),
            ..Default::default()
        };
        let bearer_batch =
            encode_http_destination_batch(&bearer_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch_with_env(
                &client,
                &bearer_cfg,
                &bearer_batch,
                &AwsEnvCreds::default()
            )
            .await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));

        // 2d. Explicit auth_mode = "aws_sigv4" with STS session token
        let sigv4_cfg = DestinationConfig {
            name: "os_sigv4".to_owned(),
            kind: DestinationKind::Opensearch,
            endpoint: format!("http://{addr}"),
            auth_mode: "aws_sigv4".to_owned(),
            region: "us-west-2".to_owned(),
            ..Default::default()
        };
        let env_creds = AwsEnvCreds {
            access_key: Some("AKIACRED123".to_owned()),
            secret_key: Some("SECRETCRED456".to_owned()),
            session_token: Some("STS-LIVE-TOKEN".to_owned()),
            region: Some("us-east-1".to_owned()),
        };
        let sigv4_batch =
            encode_http_destination_batch(&sigv4_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch_with_env(&client, &sigv4_cfg, &sigv4_batch, &env_creds)
                .await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));

        // 2e. Auto-detected SigV4 (auth_mode = "auto", region non-empty, empty token & username, AWS creds exist)
        let auto_sigv4_cfg = DestinationConfig {
            name: "os_auto_sigv4".to_owned(),
            kind: DestinationKind::Opensearch,
            endpoint: format!("http://{addr}"),
            auth_mode: "auto".to_owned(),
            region: "eu-central-1".to_owned(),
            ..Default::default()
        };
        let auto_batch =
            encode_http_destination_batch(&auto_sigv4_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch_with_env(&client, &auto_sigv4_cfg, &auto_batch, &env_creds)
                .await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));

        // Verify all 5 captured requests at the loopback OpenSearch server
        {
            let reqs = seen.lock().unwrap();
            assert_eq!(reqs.len(), 5);

            // Request 0: unauth local + rich NDJSON fields
            assert_eq!(reqs[0].uri, "/_bulk");
            assert_eq!(reqs[0].headers["content-type"], "application/x-ndjson");
            assert!(!reqs[0].headers.contains_key("authorization"));
            let ndjson = String::from_utf8(reqs[0].body.to_vec()).unwrap();
            let lines: Vec<&str> = ndjson.lines().collect();
            assert_eq!(lines.len(), 4);
            assert_eq!(
                lines[0],
                r#"{"index":{"_index":"otel-checkout_api-error"}}"#
            );
            assert!(lines[1].contains(r#""@timestamp":"2023-11-14T22:13:20.123Z""#));
            assert!(lines[1].contains(r#""service":"checkout/api""#));
            assert!(lines[1].contains(r#""severity":"ERROR""#));
            assert!(lines[1].contains(r#""severity_number":17"#));
            assert!(lines[1].contains(r#""trace_id":"abababababababababababababababab""#));
            assert!(lines[1].contains(r#""span_id":"cdcdcdcdcdcdcdcd""#));
            assert!(lines[1].contains(r#""body":"payment failed""#));
            assert!(lines[1].contains(r#""attributes":{"http.method":"POST","env":"prod"}"#));
            assert_eq!(lines[2], r#"{"index":{"_index":"otel-unknown-info"}}"#);
            assert!(lines[3].contains(r#""@timestamp":"2023-11-14T22:13:21.500Z""#));
            assert!(!lines[3].contains("attributes"));

            // Request 1: Basic Auth + gzip
            assert_eq!(reqs[1].headers["content-encoding"], "gzip");
            assert!(reqs[1].headers["authorization"].starts_with("Basic "));
            let mut dec = flate2::read::GzDecoder::new(reqs[1].body.as_ref());
            let mut plain = String::new();
            std::io::Read::read_to_string(&mut dec, &mut plain).unwrap();
            assert!(plain.contains(r#""_index":"hallow-logs""#));

            // Request 2: Bearer token
            assert_eq!(reqs[2].headers["authorization"], "Bearer os-bearer-secret");

            // Request 3: Explicit aws_sigv4 (us-west-2/es) — cryptographically re-verified!
            let amz_date_3 = reqs[3].headers["x-amz-date"].as_str();
            let body_sha_3 = hex_lower(digest::digest(&digest::SHA256, &reqs[3].body).as_ref());
            assert_eq!(reqs[3].headers["x-amz-content-sha256"], body_sha_3);
            assert_eq!(reqs[3].headers["x-amz-security-token"], "STS-LIVE-TOKEN");
            let expected_3: BTreeMap<String, String> = sign_opensearch_sigv4_headers_at(
                &OpensearchSigV4Input {
                    endpoint_uri: &format!("http://{addr}/_bulk"),
                    region: "us-west-2",
                    content_type: "application/x-ndjson",
                    payload: &reqs[3].body,
                    access_key: "AKIACRED123",
                    secret_key: "SECRETCRED456",
                    session_token: Some("STS-LIVE-TOKEN"),
                },
                amz_date_3,
            )
            .into_iter()
            .collect();
            assert_eq!(
                reqs[3].headers["authorization"],
                expected_3["authorization"]
            );

            // Request 4: Auto-detected aws_sigv4 (eu-central-1/es) — cryptographically re-verified!
            let amz_date_4 = reqs[4].headers["x-amz-date"].as_str();
            let expected_4: BTreeMap<String, String> = sign_opensearch_sigv4_headers_at(
                &OpensearchSigV4Input {
                    endpoint_uri: &format!("http://{addr}/_bulk"),
                    region: "eu-central-1",
                    content_type: "application/x-ndjson",
                    payload: &reqs[4].body,
                    access_key: "AKIACRED123",
                    secret_key: "SECRETCRED456",
                    session_token: Some("STS-LIVE-TOKEN"),
                },
                amz_date_4,
            )
            .into_iter()
            .collect();
            assert_eq!(
                reqs[4].headers["authorization"],
                expected_4["authorization"]
            );
            assert!(reqs[4].headers["authorization"].contains("/eu-central-1/es/aws4_request"));
        }

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn clickhouse_arrow_stream_ipc_roundtrip_compression_and_live_delivery() {
        use arrow_array::cast::AsArray;

        let mut enc = crate::sources::OtlpLogBatchEncoder::new("ch-arrow-test");
        enc.push_record(
            b"checkout",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"card \"declined\" \xe2\x9c\x93",
            &[],
        );
        enc.push_record(
            b"billing",
            1_700_000_001_234_567_890,
            9,
            b"INFO",
            b"invoice settled",
            &[],
        );
        let (log_wire, _) = enc.finish().unwrap();

        let ch_arrow_cfg = DestinationConfig {
            name: "ch_arrow".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: "http://127.0.0.1:8123".to_owned(),
            database: "otel".to_owned(),
            table: "logs_${service}".to_owned(),
            format: "arrow_stream".to_owned(),
            compression: "none".to_owned(),
            ..Default::default()
        };
        let encoded =
            encode_http_destination_batch(&ch_arrow_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert_eq!(encoded.content_type, "application/octet-stream");
        assert!(encoded.content_encoding.is_none());
        assert_eq!(encoded.event_count, 2);
        assert_eq!(
            encoded.uri,
            "http://127.0.0.1:8123/?database=otel&query=INSERT+INTO+logs_checkout+FORMAT+ArrowStream"
        );

        // Decode with arrow_ipc::reader::StreamReader and compare row-for-row with RowBinary & JSONEachRow
        let reader =
            arrow_ipc::reader::StreamReader::try_new(std::io::Cursor::new(&encoded.body), None)
                .unwrap();
        let schema = reader.schema();
        assert_eq!(schema.fields().len(), 5);
        assert_eq!(schema.field(0).name(), "timestamp_ns");
        assert_eq!(schema.field(0).data_type(), &DataType::UInt64);
        assert!(!schema.field(0).is_nullable());
        assert_eq!(schema.field(1).name(), "severity_num");
        assert_eq!(schema.field(1).data_type(), &DataType::UInt8);
        assert_eq!(schema.field(2).name(), "severity");
        assert_eq!(schema.field(2).data_type(), &DataType::Utf8);
        assert_eq!(schema.field(3).name(), "service");
        assert_eq!(schema.field(3).data_type(), &DataType::Utf8);
        assert_eq!(schema.field(4).name(), "body");
        assert_eq!(schema.field(4).data_type(), &DataType::Utf8);

        let batches: Vec<RecordBatch> = reader.map(Result::unwrap).collect();
        assert_eq!(batches.len(), 1);
        let rb = &batches[0];
        assert_eq!(rb.num_rows(), 2);

        let row_bin_logs = crate::stateful::decode_clickhouse_row_binary(
            &crate::stateful::encode_clickhouse_row_binary(&extract_otlp_logs(&log_wire)),
        )
        .unwrap();
        let ts_col = rb
            .column(0)
            .as_primitive::<arrow_array::types::UInt64Type>();
        let sn_col = rb.column(1).as_primitive::<arrow_array::types::UInt8Type>();
        let sev_text_col = rb.column(2).as_string::<i32>();
        let svc_col = rb.column(3).as_string::<i32>();
        let body_col = rb.column(4).as_string::<i32>();
        for (idx, expected) in row_bin_logs.iter().enumerate() {
            assert_eq!(ts_col.value(idx), expected.timestamp_ns);
            assert_eq!(sn_col.value(idx), expected.severity_number);
            assert_eq!(sev_text_col.value(idx), expected.severity_text);
            assert_eq!(svc_col.value(idx), expected.service_name);
            assert_eq!(body_col.value(idx), expected.body);
        }

        // The fields go into a map column when it has a name.
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("ch-arrow-test");
        let attributes: [&[(&[u8], &[u8])]; 2] = [&[(b"host", b"h1"), (b"count", b"7")], &[]];
        for attributes in attributes {
            enc.push_record(b"checkout", 5, 9, b"INFO", b"x", attributes);
        }
        let with_map = DestinationConfig {
            attributes_field: Some("attributes".to_owned()),
            ..ch_arrow_cfg.clone()
        };
        let payload = enc.finish().unwrap().0;
        let encoded = encode_http_destination_batch(&with_map, DestSignal::Logs, &payload).unwrap();
        let mut reader =
            arrow_ipc::reader::StreamReader::try_new(std::io::Cursor::new(&encoded.body), None)
                .unwrap();
        assert_eq!(reader.schema().field(5).name(), "attributes");
        let rows = reader.next().unwrap().unwrap();
        let maps = rows.column(5).as_map();
        assert_eq!((maps.value_length(0), maps.value_length(1)), (2, 0));
        let texts = |column: usize| {
            let first = maps.value(0);
            let texts = first.column(column).as_string::<i32>();
            [texts.value(0).to_owned(), texts.value(1).to_owned()]
        };
        assert_eq!(texts(0), ["host", "count"]);
        assert_eq!(texts(1), ["h1", "7"]);

        // Gzip & Zstd compressed ArrowStream round-trip cleanly
        for comp in ["gzip", "zstd"] {
            let mut ccfg = ch_arrow_cfg.clone();
            ccfg.compression = comp.to_owned();
            let enc_b = encode_http_destination_batch(&ccfg, DestSignal::Logs, &log_wire).unwrap();
            assert_eq!(enc_b.content_encoding, Some(comp));
            let raw_ipc = if comp == "gzip" {
                let mut dec = flate2::read::GzDecoder::new(enc_b.body.as_ref());
                let mut v = Vec::new();
                std::io::Read::read_to_end(&mut dec, &mut v).unwrap();
                v
            } else {
                zstd::bulk::decompress(&enc_b.body, 1024 * 1024).unwrap()
            };
            let rdr =
                arrow_ipc::reader::StreamReader::try_new(std::io::Cursor::new(&raw_ipc), None)
                    .unwrap();
            let bs: Vec<RecordBatch> = rdr.map(Result::unwrap).collect();
            assert_eq!(bs[0].num_rows(), 2);
        }

        // Live loopback HTTP delivery verifying x-clickhouse-user, x-clickhouse-key & FORMAT+ArrowStream
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<CapturedHttpReq>::new()));
        let seen_c = Arc::clone(&seen);
        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let s_r = Arc::clone(&seen_c);
                    async move {
                        let uri = req.uri().to_string();
                        let mut headers = BTreeMap::new();
                        for (k, v) in req.headers() {
                            if let Ok(vs) = v.to_str() {
                                headers.insert(k.as_str().to_owned(), vs.to_owned());
                            }
                        }
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();
                        s_r.lock()
                            .unwrap()
                            .push(CapturedHttpReq { uri, headers, body });
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });

        let live_cfg = DestinationConfig {
            name: "ch_arrow_live".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: format!("http://{addr}"),
            database: "default".to_owned(),
            table: "hallow_logs".to_owned(),
            format: "arrow_stream".to_owned(),
            username: "writer".to_owned(),
            password: "ch-secret-pw".to_owned(),
            ..Default::default()
        };
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();
        let live_batch =
            encode_http_destination_batch(&live_cfg, DestSignal::Logs, &log_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch(&client, &live_cfg, &live_batch).await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));
        {
            let reqs = seen.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert_eq!(
                reqs[0].uri,
                "/?database=default&query=INSERT+INTO+hallow_logs+FORMAT+ArrowStream"
            );
            assert_eq!(reqs[0].headers["x-clickhouse-user"], "writer");
            assert_eq!(reqs[0].headers["x-clickhouse-key"], "ch-secret-pw");
            assert_eq!(reqs[0].headers["content-type"], "application/octet-stream");
            let rdr =
                arrow_ipc::reader::StreamReader::try_new(std::io::Cursor::new(&reqs[0].body), None)
                    .unwrap();
            let bs: Vec<RecordBatch> = rdr.map(Result::unwrap).collect();
            assert_eq!(bs[0].num_rows(), 2);
        }

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_cloudwatch_logs_gcp_logging_and_azure_monitor_destinations() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<CapturedHttpReq>::new()));
        let seen_c = Arc::clone(&seen);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let s_i = Arc::clone(&seen_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let s_r = Arc::clone(&s_i);
                        async move {
                            let uri = req.uri().to_string();
                            let mut headers = BTreeMap::new();
                            for (k, v) in req.headers() {
                                if let Ok(vs) = v.to_str() {
                                    headers.insert(k.as_str().to_owned(), vs.to_owned());
                                }
                            }
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();

                            // Serve loopback GCP Metadata Server & Azure IMDS endpoints too
                            if uri == "/computeMetadata/v1/instance/service-accounts/default/token"
                                && headers.get("metadata-flavor").map(String::as_str)
                                    == Some("Google")
                            {
                                return Ok::<_, Infallible>(Response::new(Full::new(
                                    Bytes::from_static(
                                        br#"{"access_token":"gcp-imds-tok","expires_in":3600}"#,
                                    ),
                                )));
                            }
                            if uri.starts_with("/metadata/identity/oauth2/token?")
                                && uri.contains("monitor.azure.com")
                                && headers.get("metadata").map(String::as_str) == Some("true")
                            {
                                return Ok(Response::new(Full::new(Bytes::from_static(
                                    br#"{"access_token":"az-imds-tok","expires_in":"3600"}"#,
                                ))));
                            }

                            s_r.lock()
                                .unwrap()
                                .push(CapturedHttpReq { uri, headers, body });
                            Ok(Response::new(Full::new(Bytes::from_static(b"{}"))))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        // Empty OTLP payloads return None for all 3 new cloud log sinks
        for kind in [
            DestinationKind::CloudwatchLogs,
            DestinationKind::GcpLogging,
            DestinationKind::AzureMonitor,
        ] {
            let empty_cfg = DestinationConfig {
                kind,
                endpoint: format!("http://{addr}"),
                ..Default::default()
            };
            assert!(
                encode_http_destination_batch(&empty_cfg, DestSignal::Logs, &Bytes::new())
                    .is_none()
            );
        }

        // Build OTLP logs with deliberately OUT-OF-ORDER timestamps & all severity tiers
        let mut lenc = OtlpLogBatchEncoder::new("cloud-sink-test");
        lenc.push_record(
            b"payments/v2",
            1_700_000_003_000_000_000,
            21,
            b"FATAL",
            b"third-ts-fatal",
            &[],
        );
        lenc.push_record(
            b"payments/v2",
            1_700_000_001_000_000_000,
            13,
            b"WARN",
            b"first-ts-warn",
            &[],
        );
        lenc.push_record(
            b"payments/v2",
            1_700_000_002_000_000_000,
            5,
            b"DEBUG",
            b"second-ts-debug",
            &[],
        );
        let (unsorted_wire, _) = lenc.finish().unwrap();

        // 1. AWS CloudWatch Logs: default endpoint URLs + ascending timestamp sort + ${service} + SigV4 (logs + STS)
        assert_eq!(
            DestinationConfig {
                kind: DestinationKind::CloudwatchLogs,
                ..Default::default()
            }
            .aws_endpoint("logs"),
            "https://logs.us-east-1.amazonaws.com/"
        );
        assert_eq!(
            DestinationConfig {
                kind: DestinationKind::CloudwatchLogs,
                region: "eu-central-1".to_owned(),
                ..Default::default()
            }
            .aws_endpoint("logs"),
            "https://logs.eu-central-1.amazonaws.com/"
        );
        // Zero-timestamp fallback check
        let zero_ts_json = encode_cloudwatch_put_log_events_json(
            "/app",
            "s",
            &[ExtractedLog {
                timestamp_ns: 0,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: "svc".to_owned(),
                body: "now-ts".to_owned(),
                ..Default::default()
            }],
        );
        assert!(!zero_ts_json.contains("\"timestamp\":0"));

        let cw_cfg = DestinationConfig {
            name: "cw_sink".to_owned(),
            kind: DestinationKind::CloudwatchLogs,
            endpoint: format!("http://{addr}/"),
            region: "us-west-2".to_owned(),
            index: "/prod/payments".to_owned(),
            topic: "svc-${service}".to_owned(),
            ..Default::default()
        };
        let cw_batch =
            encode_http_destination_batch(&cw_cfg, DestSignal::Logs, &unsorted_wire).unwrap();
        assert_eq!(cw_batch.content_type, "application/x-amz-json-1.1");
        assert_eq!(
            cw_batch.extra_header,
            Some(("x-amz-target", "Logs_20140328.PutLogEvents"))
        );
        let cw_env = AwsEnvCreds {
            access_key: Some("AKIACWSINK".to_owned()),
            secret_key: Some("SECRETCWSINK".to_owned()),
            session_token: Some("STS-CW-SINK-TOK".to_owned()),
            region: Some("us-east-1".to_owned()),
        };
        assert!(matches!(
            send_http_destination_batch_with_env(&client, &cw_cfg, &cw_batch, &cw_env).await,
            HttpDeliverOutcome::Delivered { events: 3, .. }
        ));

        // 2. GCP Cloud Logging: default URL + logName forms + severity mapping + explicit & IMDS Bearer auth
        let gcp_default = DestinationConfig {
            kind: DestinationKind::GcpLogging,
            database: "prod-proj".to_owned(),
            index: "hallow-app".to_owned(),
            ..Default::default()
        };
        let gcp_def_batch =
            encode_http_destination_batch(&gcp_default, DestSignal::Logs, &unsorted_wire).unwrap();
        assert_eq!(
            gcp_def_batch.uri,
            "https://logging.googleapis.com/v2/entries:write"
        );
        assert!(
            String::from_utf8_lossy(&gcp_def_batch.body)
                .contains(r#""logName":"projects/prod-proj/logs/hallow-app""#)
        );
        assert_eq!(
            resolve_gcp_log_name(&DestinationConfig {
                index: "projects/direct/logs/custom".to_owned(),
                ..Default::default()
            }),
            "projects/direct/logs/custom"
        );
        assert_eq!(
            resolve_gcp_log_name(&DestinationConfig {
                database: String::new(),
                index: String::new(),
                ..Default::default()
            }),
            "projects/default/logs/hallow-logs"
        );
        // Exercise zero-ts & empty-service fallbacks for GCP Logging and CloudWatch empty index/topic
        let gcp_fallback_json = encode_gcp_logging_entries_json(
            "projects/p/logs/l",
            &[ExtractedLog {
                timestamp_ns: 0,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: String::new(),
                body: "anon".to_owned(),
                ..Default::default()
            }],
        );
        assert!(gcp_fallback_json.contains(r#""service":"hallow""#));
        let cw_empty_names = encode_http_destination_batch(
            &DestinationConfig {
                kind: DestinationKind::CloudwatchLogs,
                index: String::new(),
                topic: String::new(),
                ..Default::default()
            },
            DestSignal::Logs,
            &unsorted_wire,
        )
        .unwrap();
        assert!(
            String::from_utf8_lossy(&cw_empty_names.body)
                .contains(r#""logGroupName":"hallow-logs","logStreamName":"hallow-events""#)
        );
        // Exercise auth_mode="none" and non-cloud kinds in resolve_cloud_bearer_token
        assert!(
            resolve_cloud_bearer_token(
                &client,
                &DestinationConfig {
                    kind: DestinationKind::GcpLogging,
                    auth_mode: "none".to_owned(),
                    ..Default::default()
                },
                None,
                None,
                None,
            )
            .await
            .is_none()
        );
        assert!(
            resolve_cloud_bearer_token(
                &client,
                &DestinationConfig {
                    kind: DestinationKind::Webhook,
                    ..Default::default()
                },
                None,
                None,
                None,
            )
            .await
            .is_none()
        );
        assert_eq!(gcp_logging_severity(0, "fatal"), "CRITICAL");
        assert_eq!(gcp_logging_severity(0, "error"), "ERROR");
        assert_eq!(gcp_logging_severity(0, "warn"), "WARNING");
        assert_eq!(gcp_logging_severity(0, "debug"), "DEBUG");
        assert_eq!(gcp_logging_severity(0, "other"), "INFO");
        assert_eq!(gcp_logging_severity(17, ""), "ERROR");
        assert_eq!(gcp_logging_severity(9, ""), "INFO");

        let gcp_live_cfg = DestinationConfig {
            name: "gcp_sink".to_owned(),
            kind: DestinationKind::GcpLogging,
            endpoint: format!("http://{addr}/v2/entries:write"),
            database: "my-gcp-project".to_owned(),
            index: "payments".to_owned(),
            token: "explicit-gcp-bearer".to_owned(),
            ..Default::default()
        };
        let gcp_batch =
            encode_http_destination_batch(&gcp_live_cfg, DestSignal::Logs, &unsorted_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch(&client, &gcp_live_cfg, &gcp_batch).await,
            HttpDeliverOutcome::Delivered { events: 3, .. }
        ));

        // GCP Metadata Server auto-fetch Bearer token
        let gcp_auto_cfg = DestinationConfig {
            name: "gcp_auto".to_owned(),
            kind: DestinationKind::GcpLogging,
            endpoint: format!("http://{addr}/v2/entries:write"),
            ..Default::default()
        };
        let gcp_base = format!("http://{addr}");
        let gcp_tok =
            resolve_cloud_bearer_token(&client, &gcp_auto_cfg, None, Some(&gcp_base), None).await;
        assert_eq!(gcp_tok.as_deref(), Some("gcp-imds-tok"));
        assert!(matches!(
            send_http_destination_batch_with_auth(
                &client,
                &gcp_auto_cfg,
                &gcp_batch,
                std::slice::from_ref(&gcp_batch.body),
                &AwsEnvCreds::default(),
                gcp_tok.as_deref(),
                None,
            )
            .await,
            HttpDeliverOutcome::Delivered { events: 3, .. }
        ));

        // 3. Azure Monitor Logs Ingestion: rich JSON array + TraceId + gzip + explicit & IMDS Bearer auth
        let rich_wire = build_rich_otlp_log_wire();
        let az_cfg = DestinationConfig {
            name: "az_sink".to_owned(),
            kind: DestinationKind::AzureMonitor,
            endpoint: format!(
                "http://{addr}/dataCollectionRules/dcr-1/streams/Custom-Hallow?api-version=2023-01-01"
            ),
            token: "explicit-az-bearer".to_owned(),
            compression: "gzip".to_owned(),
            ..Default::default()
        };
        let az_batch =
            encode_http_destination_batch(&az_cfg, DestSignal::Logs, &rich_wire).unwrap();
        assert_eq!(az_batch.content_type, "application/json");
        assert_eq!(az_batch.content_encoding, Some("gzip"));
        assert_eq!(az_batch.event_count, 2);
        assert!(matches!(
            send_http_destination_batch(&client, &az_cfg, &az_batch).await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));

        // Azure IMDS auto-fetch Bearer token
        let az_auto_cfg = DestinationConfig {
            name: "az_auto".to_owned(),
            kind: DestinationKind::AzureMonitor,
            endpoint: format!(
                "http://{addr}/dataCollectionRules/dcr-1/streams/Custom-Hallow?api-version=2023-01-01"
            ),
            ..Default::default()
        };
        let az_tok =
            resolve_cloud_bearer_token(&client, &az_auto_cfg, None, None, Some(&gcp_base)).await;
        assert_eq!(az_tok.as_deref(), Some("az-imds-tok"));
        let az_plain_batch =
            encode_http_destination_batch(&az_auto_cfg, DestSignal::Logs, &rich_wire).unwrap();
        assert!(matches!(
            send_http_destination_batch_with_auth(
                &client,
                &az_auto_cfg,
                &az_plain_batch,
                std::slice::from_ref(&az_plain_batch.body),
                &AwsEnvCreds::default(),
                az_tok.as_deref(),
                None,
            )
            .await,
            HttpDeliverOutcome::Delivered { events: 2, .. }
        ));

        // Verify all 5 captured requests on the loopback server
        {
            let reqs = seen.lock().unwrap();
            assert_eq!(reqs.len(), 5);

            // Request 0: CloudWatch PutLogEvents + ascending timestamps + SigV4 (logs + STS)
            assert_eq!(
                reqs[0].headers["x-amz-target"],
                "Logs_20140328.PutLogEvents"
            );
            assert_eq!(
                reqs[0].headers["content-type"],
                "application/x-amz-json-1.1"
            );
            assert_eq!(reqs[0].headers["x-amz-security-token"], "STS-CW-SINK-TOK");
            let amz_date = reqs[0].headers["x-amz-date"].as_str();
            let sent = EncodedHttpBatch {
                uri: format!("http://{addr}/"),
                content_type: "application/x-amz-json-1.1",
                content_encoding: None,
                extra_header: Some(("x-amz-target", "Logs_20140328.PutLogEvents")),
                body: reqs[0].body.clone(),
                raw_encoded_bytes: 0,
                event_count: 0,
            };
            let expected_cw: BTreeMap<_, _> = sign_aws_json_headers(
                "logs",
                "us-west-2",
                &sent,
                ("AKIACWSINK", "SECRETCWSINK", Some("STS-CW-SINK-TOK")),
                amz_date,
            )
            .into_iter()
            .collect();
            assert_eq!(
                reqs[0].headers["authorization"],
                expected_cw["authorization"]
            );
            assert!(reqs[0].headers["authorization"].contains("/us-west-2/logs/aws4_request"));

            let cw_body = String::from_utf8(reqs[0].body.to_vec()).unwrap();
            assert!(cw_body.contains(r#""logGroupName":"/prod/payments""#));
            assert!(cw_body.contains(r#""logStreamName":"svc-payments_v2""#));
            let pos1 = cw_body.find("first-ts-warn").unwrap();
            let pos2 = cw_body.find("second-ts-debug").unwrap();
            let pos3 = cw_body.find("third-ts-fatal").unwrap();
            assert!(
                pos1 < pos2 && pos2 < pos3,
                "CloudWatch logEvents must be strictly sorted ascending: {cw_body}"
            );

            // Request 1: GCP Cloud Logging explicit Bearer
            assert_eq!(reqs[1].uri, "/v2/entries:write");
            assert_eq!(
                reqs[1].headers["authorization"],
                "Bearer explicit-gcp-bearer"
            );
            let gcp_body = String::from_utf8(reqs[1].body.to_vec()).unwrap();
            assert!(gcp_body.contains(r#""logName":"projects/my-gcp-project/logs/payments""#));
            assert!(
                gcp_body
                    .contains(r#""resource":{"type":"global","labels":{"service":"payments/v2"}}"#)
            );
            assert!(gcp_body.contains(r#""severity":"CRITICAL""#));
            assert!(gcp_body.contains(r#""severity":"WARNING""#));
            assert!(gcp_body.contains(r#""severity":"DEBUG""#));
            assert!(gcp_body.contains(r#""textPayload":"first-ts-warn""#));
            assert!(gcp_body.contains(r#""timestamp":"2023-11-14T22:13:21.000Z""#));

            // Request 2: GCP Cloud Logging auto-fetched IMDS Bearer
            assert_eq!(reqs[2].headers["authorization"], "Bearer gcp-imds-tok");

            // Request 3: Azure Monitor gzip + explicit Bearer + JSON array schema + TraceId
            assert_eq!(
                reqs[3].headers["authorization"],
                "Bearer explicit-az-bearer"
            );
            assert_eq!(reqs[3].headers["content-encoding"], "gzip");
            let mut dec = flate2::read::GzDecoder::new(reqs[3].body.as_ref());
            let mut az_plain = String::new();
            std::io::Read::read_to_string(&mut dec, &mut az_plain).unwrap();
            assert!(az_plain.starts_with('[') && az_plain.ends_with(']'));
            assert!(az_plain.contains(r#""TimeGenerated":"2023-11-14T22:13:20.123Z""#));
            assert!(az_plain.contains(r#""Service":"checkout/api""#));
            assert!(az_plain.contains(r#""Severity":"ERROR""#));
            assert!(az_plain.contains(r#""SeverityNumber":17"#));
            assert!(az_plain.contains(r#""Message":"payment failed""#));
            assert!(az_plain.contains(r#""TraceId":"abababababababababababababababab""#));

            // Request 4: Azure Monitor auto-fetched IMDS Bearer
            assert_eq!(reqs[4].headers["authorization"], "Bearer az-imds-tok");
        }

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn splunk_hec_indexer_ack_polls_until_true_resends_on_timeout_and_preserves_event_id() {
        assert_eq!(
            resolve_splunk_ack_uri("https://splunk:8088/services/collector/event"),
            "https://splunk:8088/services/collector/ack"
        );
        assert_eq!(
            resolve_splunk_ack_uri("https://splunk:8088/services/collector/raw?sourcetype=x"),
            "https://splunk:8088/services/collector/ack"
        );
        assert_eq!(
            parse_splunk_ack_id(br#"{"text":"Success","code":0,"ackId":42}"#),
            Some(42)
        );
        assert_eq!(
            parse_splunk_ack_id(br#"{"text":"Invalid data","code":6,"ackId":42}"#),
            None
        );
        assert_eq!(
            parse_splunk_ack_status(br#"{"acks":{"42":true,"43":false}}"#, 42),
            Some(true)
        );
        assert_eq!(
            parse_splunk_ack_status(br#"{"acks":{"42":false}}"#, 42),
            Some(false)
        );
        assert_eq!(
            classify_http_failure_status(StatusCode::BAD_REQUEST),
            HttpFailureClass::Permanent
        );
        assert_eq!(
            classify_http_failure_status(StatusCode::UNAUTHORIZED),
            HttpFailureClass::Auth
        );
        assert_eq!(
            classify_http_failure_status(StatusCode::FORBIDDEN),
            HttpFailureClass::Auth
        );
        assert_eq!(
            classify_http_failure_status(StatusCode::NOT_FOUND),
            HttpFailureClass::NotFound
        );
        assert_eq!(
            parse_splunk_hec_200_body(br#"{"text":"Success","code":0}"#),
            SplunkHec200Body::AcceptedWithoutAckId
        );
        assert_eq!(
            parse_splunk_hec_200_body(br#"{"text":"Invalid","code":6}"#),
            SplunkHec200Body::ErrorCode(6)
        );
        assert_eq!(
            classify_http_failure_status(StatusCode::SERVICE_UNAVAILABLE),
            HttpFailureClass::Retryable
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let event_posts = Arc::new(AtomicUsize::new(0));
        let ack_polls = Arc::new(AtomicUsize::new(0));
        let seen_channels = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_bodies = Arc::new(Mutex::new(Vec::<String>::new()));

        let ep_c = Arc::clone(&event_posts);
        let ap_c = Arc::clone(&ack_polls);
        let ch_c = Arc::clone(&seen_channels);
        let bd_c = Arc::clone(&seen_bodies);

        // Mock Splunk HEC server:
        // - Post #1 gets ackId=1, whose /services/collector/ack ALWAYS returns false -> triggers ack timeout + resend!
        // - Post #2 gets ackId=2, whose /services/collector/ack returns false on first poll, then true on second poll!
        let srv = tokio::spawn(async move {
            let second_ack_polls = Arc::new(AtomicUsize::new(0));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let ep_i = Arc::clone(&ep_c);
                let ap_i = Arc::clone(&ap_c);
                let ch_i = Arc::clone(&ch_c);
                let bd_i = Arc::clone(&bd_c);
                let second_i = Arc::clone(&second_ack_polls);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let ep_r = Arc::clone(&ep_i);
                        let ap_r = Arc::clone(&ap_i);
                        let ch_r = Arc::clone(&ch_i);
                        let bd_r = Arc::clone(&bd_i);
                        let second_r = Arc::clone(&second_i);
                        async move {
                            let path = req.uri().path().to_owned();
                            let chan = req
                                .headers()
                                .get("x-splunk-request-channel")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            assert!(
                                !chan.is_empty(),
                                "X-Splunk-Request-Channel header must be set on {path}"
                            );
                            ch_r.lock().unwrap().push(chan);
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let body_str = String::from_utf8_lossy(&body).into_owned();
                            if path == "/services/collector/event" {
                                let n = ep_r.fetch_add(1, Ordering::Relaxed) + 1;
                                bd_r.lock().unwrap().push(body_str);
                                let resp =
                                    format!("{{\"text\":\"Success\",\"code\":0,\"ackId\":{n}}}");
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(resp)))
                                        .unwrap(),
                                )
                            } else if path == "/services/collector/ack" {
                                ap_r.fetch_add(1, Ordering::Relaxed);
                                let resp = if body_str.contains("[1]") {
                                    "{\"acks\":{\"1\":false}}".to_owned()
                                } else {
                                    let p = second_r.fetch_add(1, Ordering::Relaxed);
                                    if p == 0 {
                                        "{\"acks\":{\"2\":false}}".to_owned()
                                    } else {
                                        "{\"acks\":{\"2\":true}}".to_owned()
                                    }
                                };
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(resp)))
                                    .unwrap())
                            } else {
                                Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let mut enc = OtlpLogBatchEncoder::new("splunk-ack");
        enc.push_record(
            b"payments",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"charge timeout",
            &[],
        );
        let (wire, _) = enc.finish().unwrap();

        let cfg = DestinationConfig {
            name: "splunk_ack".to_owned(),
            kind: DestinationKind::SplunkHec,
            endpoint: format!("http://{addr}"),
            token: "hec-secret".to_owned(),
            index: "prod".to_owned(),
            max_retries: 2,
            timeout_ms: 1_000,
            splunk_hec_ack_enabled: true,
            splunk_hec_channel: generate_splunk_hec_channel(),
            splunk_hec_ack_timeout_ms: 90,
            splunk_hec_ack_poll_interval_ms: 20,
            ..Default::default()
        };
        let client = crate::tls::build_http_client(&cfg.tls, false).unwrap();

        // Same batch_uid -> identical encoded payload & hallow_event_id; different batch_uid -> unique ID.
        let batch_a =
            encode_http_destination_batch_with_uid(&cfg, DestSignal::Logs, &wire, 555).unwrap();
        let batch_a_again =
            encode_http_destination_batch_with_uid(&cfg, DestSignal::Logs, &wire, 555).unwrap();
        let batch_b =
            encode_http_destination_batch_with_uid(&cfg, DestSignal::Logs, &wire, 556).unwrap();
        assert_eq!(batch_a.body, batch_a_again.body);
        assert_ne!(batch_a.body, batch_b.body);
        assert!(String::from_utf8_lossy(&batch_a.body).contains("\"hallow_event_id\":"));

        let outcome = send_http_destination_batch(&client, &cfg, &batch_a).await;
        assert_eq!(
            outcome,
            HttpDeliverOutcome::Delivered {
                events: 1,
                bytes: batch_a.body.len(),
                retries: 1,
                ack_timeouts: 1,
                ack_config_error: false,
                not_taken: NotTaken::default(),
            }
        );
        assert_eq!(event_posts.load(Ordering::Relaxed), 2);
        assert!(ack_polls.load(Ordering::Relaxed) >= 3);
        {
            let chans = seen_channels.lock().unwrap();
            assert!(chans.iter().all(|c| c == &cfg.splunk_hec_channel));
            let bodies = seen_bodies.lock().unwrap();
            assert_eq!(bodies.len(), 2);
            assert_eq!(
                bodies[0], bodies[1],
                "resend must preserve exact hallow_event_id"
            );
        }

        srv.abort();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn every_capped_vendor_splits_oversized_encoded_batches_under_hard_cap() {
        use crate::destinations::wire_sinks::{
            encode_kafka_batches_within_cap, split_nats_logs_within_cap,
        };

        let pseudo_ascii = |mut state: u64, len: usize| -> Vec<u8> {
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                out.push(b'!' + u8::try_from(z % 90).unwrap_or(0));
            }
            out
        };

        let make_log_item = |uid: u64, n_recs: usize, body_len: usize| -> (u64, Bytes) {
            let mut enc = OtlpLogBatchEncoder::new("cap-test");
            for i in 0..n_recs {
                let body = pseudo_ascii(uid.wrapping_mul(100_003).wrapping_add(i as u64), body_len);
                enc.push_record(
                    b"svc-cap",
                    1_700_000_000_000_000_000 + (i as u64),
                    9,
                    b"INFO",
                    &body,
                    &[],
                );
            }
            (uid, enc.finish().unwrap().0)
        };

        let make_metric_item = |uid: u64, n_pts: usize, label_len: usize| -> (u64, Bytes) {
            let mut mets = Vec::with_capacity(n_pts);
            for i in 0..n_pts {
                let pad_bytes =
                    pseudo_ascii(uid.wrapping_mul(100_019).wrapping_add(i as u64), label_len);
                let pad = String::from_utf8(pad_bytes).unwrap();
                mets.push(ExtractedMetric {
                    name: format!("metric_series_{uid}_{i}"),
                    service_name: "svc-metrics".to_owned(),
                    timestamp_ns: 1_700_000_000_000_000_000 + (i as u64) * 1_000_000_000,
                    value: f64::from(u32::try_from(i).unwrap_or(0)) + 1.5,
                    is_sum: false,
                    is_total: false,
                    labels: vec![("pad".to_owned(), pad)],
                });
            }
            (uid, encode_extracted_metrics_otlp(&mets))
        };

        let mut tested_capped = 0usize;
        for &kind in DestinationKind::all_variants() {
            let Some(cap) = kind.vendor_payload_cap() else {
                continue;
            };
            tested_capped += 1;

            // Verify default pre-encoding byte limit is strictly below the vendor hard cap.
            let defaults = kind.default_batch_limits();
            assert!(
                defaults.max_bytes <= cap.max_uncompressed_bytes,
                "{}: default_batch_limits().max_bytes ({}) > vendor cap ({})",
                kind.as_str(),
                defaults.max_bytes,
                cap.max_uncompressed_bytes
            );

            match kind {
                DestinationKind::Kafka => {
                    let item = make_log_item(1, 200, 8 * 1024);
                    let logs = extract_otlp_logs(&item.1);
                    let chunks = encode_kafka_batches_within_cap(&logs, "none");
                    assert!(chunks.len() >= 2, "kafka must split >1MiB batch");
                    let total_ev: usize = chunks.iter().map(|(n, _)| *n).sum();
                    assert_eq!(total_ev, logs.len());
                    for (_, wire) in &chunks {
                        assert!(wire.len() <= cap.max_wire_bytes, "kafka chunk > 1MiB");
                    }
                }
                DestinationKind::Nats => {
                    let item = make_log_item(2, 200, 8 * 1024);
                    let logs = extract_otlp_logs(&item.1);
                    let (chunks, too_large) =
                        split_nats_logs_within_cap("hallow.events", &logs, 1024 * 1024);
                    assert!(too_large.is_empty());
                    assert!(chunks.len() >= 2, "nats must split >1MiB batch");
                    let total_ev: usize = chunks.iter().map(|(places, _)| places.len()).sum();
                    assert_eq!(total_ev, logs.len());
                    for (_, wire) in &chunks {
                        assert!(wire.len() <= cap.max_wire_bytes, "nats chunk > 1MiB");
                    }
                }
                DestinationKind::DatadogSeries | DestinationKind::PromRemoteWrite => {
                    // Build metrics items whose uncompressed/wire encoded size exceeds vendor cap.
                    let target = cap.max_wire_bytes.min(cap.max_uncompressed_bytes);
                    let per_item_pts = 80;
                    let label_len = (target / (per_item_pts * 3)).max(256);
                    let items: Vec<(u64, Bytes)> = (0..6u64)
                        .map(|u| make_metric_item(100 + u, per_item_pts, label_len))
                        .collect();
                    let cfg = DestinationConfig {
                        name: kind.as_str().to_owned(),
                        kind,
                        endpoint: "http://127.0.0.1:9999".to_owned(),
                        compression: "none".to_owned(),
                        ..Default::default()
                    };
                    let unsplit =
                        encode_http_destination_batch_from_items(&cfg, DestSignal::Metrics, &items)
                            .unwrap();
                    assert!(
                        unsplit.exceeds_vendor_cap(kind),
                        "{}: test setup should exceed vendor cap (raw={}, wire={}, cap={:?})",
                        kind.as_str(),
                        unsplit.raw_encoded_bytes,
                        unsplit.body.len(),
                        cap
                    );
                    let split =
                        encode_http_batches_within_vendor_cap(&cfg, DestSignal::Metrics, &items);
                    assert!(
                        split.len() >= 2,
                        "{}: expected split into >=2 batches",
                        kind.as_str()
                    );
                    let total_ev: usize = split.iter().map(|b| b.event_count).sum();
                    assert_eq!(total_ev, 6 * per_item_pts);
                    for b in &split {
                        assert!(
                            !b.exceeds_vendor_cap(kind),
                            "{}: split batch still exceeds cap (raw={}, wire={}, cap={:?})",
                            kind.as_str(),
                            b.raw_encoded_bytes,
                            b.body.len(),
                            cap
                        );
                    }
                    // Also verify DatadogSeries enforces its stricter 512 KiB compressed wire cap.
                    if kind == DestinationKind::DatadogSeries {
                        let gz_items: Vec<(u64, Bytes)> = (0..4u64)
                            .map(|u| make_metric_item(900 + u, 40, 6_000))
                            .collect();
                        let gz_cfg = DestinationConfig {
                            name: "dd_series_gz".to_owned(),
                            kind,
                            endpoint: "http://127.0.0.1:9999".to_owned(),
                            compression: "gzip".to_owned(),
                            ..Default::default()
                        };
                        let gz_unsplit = encode_http_destination_batch_from_items(
                            &gz_cfg,
                            DestSignal::Metrics,
                            &gz_items,
                        )
                        .unwrap();
                        assert!(gz_unsplit.body.len() > 512 * 1024);
                        assert!(gz_unsplit.exceeds_vendor_cap(kind));
                        let gz_split = encode_http_batches_within_vendor_cap(
                            &gz_cfg,
                            DestSignal::Metrics,
                            &gz_items,
                        );
                        assert!(gz_split.len() >= 2);
                        for b in &gz_split {
                            assert!(b.body.len() <= 512 * 1024);
                            assert!(!b.exceeds_vendor_cap(kind));
                        }
                    }
                }
                DestinationKind::Slack | DestinationKind::Pagerduty => {
                    // Alert webhooks summarize logs[0] with max_records = 100 hard cap.
                    let items: Vec<(u64, Bytes)> =
                        (0..4u64).map(|u| make_log_item(200 + u, 40, 64)).collect();
                    let cfg = DestinationConfig {
                        name: kind.as_str().to_owned(),
                        kind,
                        endpoint: "http://127.0.0.1:9999".to_owned(),
                        ..Default::default()
                    };
                    let unsplit =
                        encode_http_destination_batch_from_items(&cfg, DestSignal::Logs, &items)
                            .unwrap();
                    assert!(unsplit.exceeds_vendor_cap(kind));
                    let split =
                        encode_http_batches_within_vendor_cap(&cfg, DestSignal::Logs, &items);
                    assert!(
                        split.len() >= 2,
                        "{}: expected record-cap split",
                        kind.as_str()
                    );
                    assert_eq!(split.iter().map(|b| b.event_count).sum::<usize>(), 160);
                    for b in &split {
                        assert!(!b.exceeds_vendor_cap(kind));
                    }
                }
                _ => {
                    // Build 4 combined log items whose encoded payload exceeds cap.max_uncompressed_bytes.
                    let per_item_recs = 20usize;
                    let body_len = (cap.max_uncompressed_bytes / (per_item_recs * 3)).max(1024);
                    let items: Vec<(u64, Bytes)> = (0..4u64)
                        .map(|u| make_log_item(300 + u, per_item_recs, body_len))
                        .collect();
                    // Enable gzip on DatadogLogs/SumoLogic to prove uncompressed cap is STILL enforced!
                    let comp = if matches!(
                        kind,
                        DestinationKind::DatadogLogs | DestinationKind::SumoLogic
                    ) {
                        "gzip"
                    } else {
                        "none"
                    };
                    let cfg = DestinationConfig {
                        name: kind.as_str().to_owned(),
                        kind,
                        endpoint: "http://127.0.0.1:9999".to_owned(),
                        index: "bench-idx".to_owned(),
                        topic: "bench-stream".to_owned(),
                        compression: comp.to_owned(),
                        ..Default::default()
                    };
                    let unsplit =
                        encode_http_destination_batch_from_items(&cfg, DestSignal::Logs, &items)
                            .unwrap();
                    assert!(
                        unsplit.exceeds_vendor_cap(kind),
                        "{}: unsplit raw={} wire={} should exceed {:?}",
                        kind.as_str(),
                        unsplit.raw_encoded_bytes,
                        unsplit.body.len(),
                        cap
                    );
                    let split =
                        encode_http_batches_within_vendor_cap(&cfg, DestSignal::Logs, &items);
                    assert!(
                        split.len() >= 2,
                        "{}: expected split into >=2 batches",
                        kind.as_str()
                    );
                    for b in &split {
                        assert!(
                            !b.exceeds_vendor_cap(kind),
                            "{}: emitted batch exceeded cap (raw={}, wire={}, ev={}, cap={:?})",
                            kind.as_str(),
                            b.raw_encoded_bytes,
                            b.body.len(),
                            b.event_count,
                            cap
                        );
                    }
                    let total_ev: usize = split.iter().map(|b| b.event_count).sum();
                    assert_eq!(
                        total_ev,
                        4 * per_item_recs,
                        "{}: event count conserved",
                        kind.as_str()
                    );
                    if kind == DestinationKind::OtlpGrpc {
                        let wire_ev: usize = split
                            .iter()
                            .map(|b| extract_otlp_logs(&b.body[5..]).len())
                            .sum();
                        assert_eq!(wire_ev, 4 * per_item_recs, "otlp_grpc wire count conserved");
                    } else if kind == DestinationKind::Databricks {
                        let wire_ev: usize =
                            split.iter().map(|b| extract_otlp_logs(&b.body).len()).sum();
                        assert_eq!(
                            wire_ev,
                            4 * per_item_recs,
                            "databricks wire count conserved"
                        );
                    }
                    // For SplunkHec, also verify every single hallow_event_id is identical after splitting!
                    if kind == DestinationKind::SplunkHec {
                        let extract_ids = |raw: &[u8]| -> Vec<String> {
                            String::from_utf8_lossy(raw)
                                .lines()
                                .filter_map(|line| {
                                    let marker = "\"hallow_event_id\":\"";
                                    let pos = line.find(marker)?;
                                    let rest = &line[pos + marker.len()..];
                                    let end = rest.find('"')?;
                                    Some(rest[..end].to_owned())
                                })
                                .collect()
                        };
                        let unsplit_ids = extract_ids(&unsplit.body);
                        let mut split_ids = Vec::new();
                        for b in &split {
                            split_ids.extend(extract_ids(&b.body));
                        }
                        assert_eq!(unsplit_ids.len(), 4 * per_item_recs);
                        assert_eq!(
                            unsplit_ids, split_ids,
                            "SplunkHec cap split must preserve bit-for-bit identical hallow_event_id"
                        );
                    }
                }
            }
        }
        assert_eq!(
            tested_capped, 27,
            "expected all 27 capped DestinationKind variants to be tested"
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn retry_after_is_honored_and_bounded_on_shutdown() {
        let hdr = |v: &[u8]| {
            let mut m = http::HeaderMap::new();
            m.insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_bytes(v).unwrap(),
            );
            m
        };
        for (st, val, want) in [
            (
                StatusCode::TOO_MANY_REQUESTS,
                &b"2"[..],
                Some(Duration::from_secs(2)),
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                b" 10 ",
                Some(Duration::from_secs(10)),
            ),
            (StatusCode::TOO_MANY_REQUESTS, b"0", Some(Duration::ZERO)),
            (
                StatusCode::TOO_MANY_REQUESTS,
                b"120",
                Some(Duration::from_secs(30)),
            ),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                b"999999999999999999999999",
                Some(Duration::from_secs(30)),
            ),
            (StatusCode::INTERNAL_SERVER_ERROR, b"5", None),
        ] {
            assert_eq!(retry_after_delay(st, &hdr(val)), want);
        }
        assert_eq!(
            retry_after_delay(StatusCode::TOO_MANY_REQUESTS, &http::HeaderMap::new()),
            None
        );
        for bad in [
            &b""[..],
            b"   ",
            b"-1",
            b"+2",
            b"1.5",
            b"Wed, 21 Oct 2015 07:28:00 GMT",
            b"\xff",
        ] {
            assert_eq!(
                retry_after_delay(StatusCode::TOO_MANY_REQUESTS, &hdr(bad)),
                None
            );
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let h = Arc::clone(&hits);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let h = Arc::clone(&h);
                        async move {
                            let path = req.uri().path().to_owned();
                            let _ = req.into_body().collect().await;
                            let resp = if path == "/ra1" && h.fetch_add(1, Ordering::Relaxed) == 0 {
                                Response::builder()
                                    .status(StatusCode::TOO_MANY_REQUESTS)
                                    .header("retry-after", "1")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            } else if path == "/ra30" {
                                Response::builder()
                                    .status(StatusCode::SERVICE_UNAVAILABLE)
                                    .header("retry-after", "30")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            } else {
                                Response::new(Full::new(Bytes::new()))
                            };
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();
        let mk = |p: &str| EncodedHttpBatch {
            uri: format!("http://{addr}{p}"),
            content_type: "application/json",
            content_encoding: None,
            extra_header: None,
            body: Bytes::from_static(b"{}"),
            raw_encoded_bytes: 2,
            event_count: 1,
        };
        let cfg = DestinationConfig {
            kind: DestinationKind::Webhook,
            max_retries: 1,
            ..Default::default()
        };
        let t0 = Instant::now();
        assert!(matches!(
            send_http_destination_batch(&client, &cfg, &mk("/ra1")).await,
            HttpDeliverOutcome::Delivered { retries: 1, .. }
        ));
        assert!(t0.elapsed() >= Duration::from_millis(900));
        let (tx, rx) = watch::channel(false);
        let b30 = mk("/ra30");
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = tx.send(true);
        });
        let t1 = Instant::now();
        assert!(matches!(
            send_http_destination_parts(
                &client,
                &cfg,
                &b30,
                std::slice::from_ref(&b30.body),
                Some(&rx)
            )
            .await,
            HttpDeliverOutcome::Failed { retries: 1, .. }
        ));
        assert!(t1.elapsed() < Duration::from_secs(2));
        srv.abort();
    }

    #[test]
    fn sumo_logic_ndjson_matches_webhook_objects_defaults_gzip_and_caps_at_1mb() {
        let ep = "https://collectors.us2.sumologic.com/receiver/v1/http/ZaVnC4_secret_code";
        let wh_cfg = DestinationConfig {
            name: "wh".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: ep.to_owned(),
            compression: "none".to_owned(),
            ..Default::default()
        };
        let sumo_plain = DestinationConfig {
            name: "sumo".to_owned(),
            kind: DestinationKind::SumoLogic,
            endpoint: ep.to_owned(),
            compression: "none".to_owned(),
            ..Default::default()
        };
        let sumo_gz = DestinationConfig {
            name: "sumo_gz".to_owned(),
            kind: DestinationKind::SumoLogic,
            endpoint: ep.to_owned(),
            ..Default::default()
        };

        let logs = three_logs();
        let wh = encode_http_destination_batch(&wh_cfg, DestSignal::Logs, &logs).unwrap();
        let plain = encode_http_destination_batch(&sumo_plain, DestSignal::Logs, &logs).unwrap();
        let gz = encode_http_destination_batch(&sumo_gz, DestSignal::Logs, &logs).unwrap();

        assert_eq!(plain.uri, ep);
        assert_eq!(plain.content_type, "application/x-ndjson");
        assert_eq!(plain.content_encoding, None);
        assert_eq!(plain.event_count, 3);
        let ndjson = std::str::from_utf8(&plain.body).unwrap();
        assert!(!ndjson.starts_with('[') && ndjson.ends_with('\n'));
        let lines: Vec<serde_json::Value> = ndjson
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let wh_arr: Vec<serde_json::Value> = serde_json::from_slice(&wh.body).unwrap();
        assert_eq!(lines, wh_arr);

        // Default compression is gzip and decompresses to the exact same NDJSON bytes.
        assert_eq!(gz.content_type, "application/x-ndjson");
        assert_eq!(gz.content_encoding, Some("gzip"));
        assert!(gz.body.starts_with(&[0x1F, 0x8B]));
        assert_eq!(gz.raw_encoded_bytes, plain.body.len());
        let mut decoded = Vec::new();
        let mut dec = flate2::read::GzDecoder::new(gz.body.as_ref());
        std::io::Read::read_to_end(&mut dec, &mut decoded).unwrap();
        assert_eq!(decoded, plain.body.as_ref());

        // Metrics and traces are not supported: logs only.
        assert!(encode_http_destination_batch(&sumo_gz, DestSignal::Metrics, &logs).is_none());
        assert!(encode_http_destination_batch(&sumo_gz, DestSignal::Traces, &logs).is_none());

        // Hard 1 MB (1,000,000 bytes) cap before compression splits oversized batches cleanly.
        let mut big = OtlpLogBatchEncoder::new("sumo-cap");
        let payload = "x".repeat(40_000);
        for i in 0..30u64 {
            big.push_record(
                b"svc",
                1_798_520_400_000_000_000 + i,
                9,
                b"INFO",
                payload.as_bytes(),
                &[],
            );
        }
        let wire = big.finish().unwrap().0;
        let items = [(1, wire)];
        let parts = encode_http_batches_within_vendor_cap(&sumo_gz, DestSignal::Logs, &items);
        assert!(parts.len() >= 2);
        assert_eq!(parts.iter().map(|b| b.event_count).sum::<usize>(), 30);
        for part in &parts {
            assert!(part.raw_encoded_bytes <= 1_000_000);
            assert_eq!(part.content_encoding, Some("gzip"));
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sumo_logic_headers_retries_and_secret_redaction_work() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::<(String, http::HeaderMap, Bytes)>::new()));
        let hits_srv = Arc::clone(&hits);
        let seen_srv = Arc::clone(&seen);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_srv);
                let seen = Arc::clone(&seen_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hits = Arc::clone(&hits);
                        let seen = Arc::clone(&seen);
                        async move {
                            let path = req.uri().path().to_owned();
                            let hdrs = req.headers().clone();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            seen.lock().unwrap().push((path.clone(), hdrs, body));
                            let resp = if path.ends_with("/bad-secret-code") {
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from(format!(
                                        "unknown source {path} (bad-secret-code)"
                                    ))))
                                    .unwrap()
                            } else {
                                match hits.fetch_add(1, Ordering::Relaxed) {
                                    0 => Response::builder()
                                        .status(StatusCode::REQUEST_TIMEOUT)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                    1 => Response::builder()
                                        .status(StatusCode::TOO_MANY_REQUESTS)
                                        .header("retry-after", "0")
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                    2 => Response::builder()
                                        .status(StatusCode::SERVICE_UNAVAILABLE)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                    _ => Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                }
                            };
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();
        let mut extra = BTreeMap::new();
        extra.insert("X-Sumo-Category".to_owned(), "prod/checkout".to_owned());
        extra.insert("X-Sumo-Name".to_owned(), "hallow-edge".to_owned());
        extra.insert("X-Sumo-Host".to_owned(), "web-01".to_owned());
        let cfg = DestinationConfig {
            name: "sumo".to_owned(),
            kind: DestinationKind::SumoLogic,
            endpoint: format!("http://{addr}/receiver/v1/http/ZaVnC4_secret_99"),
            max_retries: 4,
            extra_headers: extra,
            ..Default::default()
        };
        let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, &three_logs()).unwrap();
        let outcome = send_http_destination_batch(&client, &cfg, &batch).await;
        let HttpDeliverOutcome::Delivered {
            events, retries, ..
        } = outcome
        else {
            panic!("expected delivery: {outcome:?}");
        };
        assert_eq!((events, retries), (3, 3));
        let recorded = seen.lock().unwrap().clone();
        assert_eq!(recorded.len(), 4);
        let (path, hdrs, body) = recorded.last().unwrap();
        assert_eq!(path, "/receiver/v1/http/ZaVnC4_secret_99");
        assert_eq!(hdrs.get(CONTENT_TYPE).unwrap(), "application/x-ndjson");
        assert_eq!(hdrs.get(CONTENT_ENCODING).unwrap(), "gzip");
        assert_eq!(hdrs.get("x-sumo-category").unwrap(), "prod/checkout");
        assert_eq!(hdrs.get("x-sumo-name").unwrap(), "hallow-edge");
        assert_eq!(hdrs.get("x-sumo-host").unwrap(), "web-01");
        assert!(hdrs.get(AUTHORIZATION).is_none());
        let mut decoded = Vec::new();
        let mut dec = flate2::read::GzDecoder::new(body.as_ref());
        std::io::Read::read_to_end(&mut dec, &mut decoded).unwrap();
        assert_eq!(std::str::from_utf8(&decoded).unwrap().lines().count(), 3);

        // An upstream error echoing the source code must never surface the secret.
        let bad_cfg = DestinationConfig {
            name: "sumo_bad".to_owned(),
            kind: DestinationKind::SumoLogic,
            endpoint: format!("http://{addr}/receiver/v1/http/bad-secret-code"),
            max_retries: 0,
            ..Default::default()
        };
        let bad_batch =
            encode_http_destination_batch(&bad_cfg, DestSignal::Logs, &three_logs()).unwrap();
        let HttpDeliverOutcome::Failed { reason, class, .. } =
            send_http_destination_batch(&client, &bad_cfg, &bad_batch).await
        else {
            panic!("expected 404 failure");
        };
        assert_eq!(class, HttpFailureClass::NotFound);
        assert!(!reason.contains("bad-secret-code"), "{reason}");
        assert!(reason.contains("***"), "{reason}");
        srv.abort();
    }

    #[tokio::test]
    async fn sentinelone_uses_splunk_hec_with_bearer_auth_and_keeps_path() {
        for region in ["us1", "ca1", "eu1", "ap1", "aps1", "apse2"] {
            let url = format!("https://ingest.{region}.sentinelone.net/services/collector/event");
            let got = append_path_if_missing(&url, "/services/collector/event");
            assert_eq!(got, url);
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::<(String, http::HeaderMap, Bytes)>::new()));
        let seen_srv = Arc::clone(&seen);
        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let seen = Arc::clone(&seen_srv);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    async move {
                        let path = req.uri().path().to_owned();
                        let hdrs = req.headers().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        seen.lock().unwrap().push((path, hdrs, body));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            br#"{"text":"Success","code":0}"#,
                        ))))
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });

        let endpoint = format!("http://{addr}/services/collector/event");
        let cfg = DestinationConfig {
            name: "sentinelone".to_owned(),
            kind: DestinationKind::SplunkHec,
            endpoint: endpoint.clone(),
            auth_mode: "bearer".to_owned(),
            token: "s1-api-key-123".to_owned(),
            ..Default::default()
        };
        assert_eq!(cfg.validate(), Ok(()));
        let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, &three_logs()).unwrap();
        assert_eq!(batch.uri, endpoint);

        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();
        let outcome = send_http_destination_batch(&client, &cfg, &batch).await;
        let HttpDeliverOutcome::Delivered { events, .. } = outcome else {
            panic!("expected delivery: {outcome:?}");
        };
        assert_eq!(events, 3);
        let recorded = seen.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].0, "/services/collector/event");
        assert_eq!(
            recorded[0].1.get(AUTHORIZATION).unwrap(),
            "Bearer s1-api-key-123"
        );
        assert_eq!(
            std::str::from_utf8(&recorded[0].2).unwrap().lines().count(),
            3
        );
        srv.abort();
    }

    #[test]
    fn otlp_event_counts_match_records_across_all_otlp_kinds_and_signals() {
        let logs = three_logs();

        let mut span = Vec::new();
        append_len_field(1, &[1u8; 16], &mut span);
        append_len_field(2, &[2u8; 8], &mut span);
        append_len_field(5, b"op", &mut span);
        let mut scope_spans = Vec::new();
        append_len_field(2, &span, &mut scope_spans);
        append_len_field(2, &span, &mut scope_spans);
        let mut res_spans = Vec::new();
        append_len_field(2, &scope_spans, &mut res_spans);
        let mut traces_buf = Vec::new();
        append_len_field(1, &res_spans, &mut traces_buf);
        let traces = Bytes::from(traces_buf);

        let mut scope_metrics = Vec::new();
        for field in [5u32, 7, 9, 10, 11] {
            let mut container = Vec::new();
            append_len_field(1, b"", &mut container);
            let mut metric = Vec::new();
            append_len_field(1, b"m", &mut metric);
            append_len_field(field, &container, &mut metric);
            append_len_field(2, &metric, &mut scope_metrics);
        }
        let mut res_metrics = Vec::new();
        append_len_field(2, &scope_metrics, &mut res_metrics);
        let mut metrics_buf = Vec::new();
        append_len_field(1, &res_metrics, &mut metrics_buf);
        let metrics = Bytes::from(metrics_buf);

        for kind in [
            DestinationKind::OtlpHttp,
            DestinationKind::OtlpGrpc,
            DestinationKind::Databricks,
        ] {
            let cfg = DestinationConfig {
                name: kind.as_str().to_owned(),
                kind,
                endpoint: "http://127.0.0.1:4318".to_owned(),
                ..Default::default()
            };
            assert_eq!(
                encode_http_destination_batch(&cfg, DestSignal::Logs, &logs)
                    .unwrap()
                    .event_count,
                3,
                "{kind:?} logs"
            );
            assert_eq!(
                encode_http_destination_batch(&cfg, DestSignal::Traces, &traces)
                    .unwrap()
                    .event_count,
                2,
                "{kind:?} traces"
            );
            assert_eq!(
                encode_http_destination_batch(&cfg, DestSignal::Metrics, &metrics)
                    .unwrap()
                    .event_count,
                5,
                "{kind:?} metrics"
            );
        }
    }

    #[tokio::test]
    async fn sumo_secret_is_hidden_before_truncation_with_case_variants_and_cut_tails() {
        let long_code = "ZaVnC4dhaV1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_sumo_secret_end==";
        assert!(long_code.len() >= 96);
        let prefix = "rejected by upstream gateway while routing request for tenant prod-edge-us2: invalid collector address or disabled token -> ";
        assert!((110..=140).contains(&prefix.len()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body_url = format!(
            "{prefix}https://collectors.us2.sumologic.com/Receiver/v1/HTTP/{long_code} not found"
        );
        let body_bare = format!("{prefix}{long_code} rejected");
        let body_cut_tail = format!("upstream cut response mid-token: {}", &long_code[..24]);
        let responses = Arc::new(Mutex::new(std::collections::VecDeque::from([
            body_url,
            body_bare,
            body_cut_tail,
        ])));
        let resps_srv = Arc::clone(&responses);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let resps = Arc::clone(&resps_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let resps = Arc::clone(&resps);
                        async move {
                            let _ = req.into_body().collect().await;
                            let body = resps.lock().unwrap().pop_front().unwrap_or_default();
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();
        let cfg = DestinationConfig {
            name: "sumo_case".to_owned(),
            kind: DestinationKind::SumoLogic,
            endpoint: format!("http://{addr}/Receiver/v1/HTTP/{long_code}"),
            max_retries: 0,
            ..Default::default()
        };
        let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, &three_logs()).unwrap();

        for case in [
            "echoed url past 200 chars",
            "echoed bare code past 200 chars",
            "server cut tail mid-code",
        ] {
            let HttpDeliverOutcome::Failed { reason, .. } =
                send_http_destination_batch(&client, &cfg, &batch).await
            else {
                panic!("expected 404 failure for {case}");
            };
            assert!(
                !reason.contains(&long_code[..8]),
                "{case}: secret prefix leaked in reason: {reason}"
            );
            assert!(
                reason.contains("***"),
                "{case}: missing redaction marker: {reason}"
            );
        }

        // Direct unit check on already-truncated strings (e.g., transport errors or cut tails).
        let cut_path = scrub_endpoint_secret(
            &cfg,
            format!(
                "transport error: http://{addr}/Receiver/V1/http/{}",
                &long_code[..12]
            ),
        );
        assert!(!cut_path.contains(&long_code[..4]), "{cut_path}");
        assert!(cut_path.ends_with("/Receiver/V1/http/***"), "{cut_path}");

        let cut_bare = scrub_endpoint_secret(&cfg, format!("bad code {}", &long_code[..10]));
        assert_eq!(cut_bare, "bad code ***");

        srv.abort();
    }
}
