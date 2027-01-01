//! Pure-Rust OTLP/HTTP JSON (`application/json`) to OTLP Protobuf wire transcoder.
//!
//! Converts `ExportTraceServiceRequest`, `ExportLogsServiceRequest`, and
//! `ExportMetricsServiceRequest` payloads (accepting both proto3 camelCase and
//! `snake_case` field names) directly into canonical Protobuf wire bytes compatible
//! with Hallow's zero-copy [`crate::wire`] scanners.

#![forbid(unsafe_code)]

use crate::sources::mini_json;
use crate::wire::{append_len_field, encode_varint};
use bytes::Bytes;

const WIRE_VARINT: u64 = 0;
const WIRE_I64: u64 = 1;
const WIRE_I32: u64 = 5;

const MAX_JSON_DEPTH: usize = 16;

/// Transcode an OTLP/HTTP JSON `ExportTraceServiceRequest` into Protobuf wire bytes.
///
/// Supports both camelCase (`resourceSpans`, `scopeSpans`, `traceId`, …) and
/// `snake_case` (`resource_spans`, `scope_spans`, `trace_id`, …) field names.
///
/// # Errors
/// Returns an error string if the JSON is malformed, exceeds nesting limits,
/// or contains invalid field values (e.g., malformed hex trace/span IDs or unknown enums).
pub fn transcode_otlp_json_traces(json: &[u8]) -> Result<Bytes, String> {
    let root = validate_json_object(json, "ExportTraceServiceRequest")?;
    let mut out = Vec::with_capacity(root.len());
    for_each_obj(root, "ExportTraceServiceRequest", |key, val| match key {
        "resourceSpans" | "resource_spans" => for_each_arr(val, "resourceSpans", |rs_raw| {
            let rs_buf = encode_resource_spans(rs_raw)?;
            append_len_field(1, &rs_buf, &mut out);
            Ok(())
        }),
        _ => Ok(()),
    })?;
    Ok(Bytes::from(out))
}

/// Transcode an OTLP/HTTP JSON `ExportLogsServiceRequest` into Protobuf wire bytes.
///
/// Supports both camelCase (`resourceLogs`, `scopeLogs`, `logRecords`, …) and
/// `snake_case` (`resource_logs`, `scope_logs`, `log_records`, …) field names.
///
/// # Errors
/// Returns an error string if the JSON is malformed, exceeds nesting limits,
/// or contains invalid field values (e.g., invalid timestamps, severity, or hex IDs).
pub fn transcode_otlp_json_logs(json: &[u8]) -> Result<Bytes, String> {
    let root = validate_json_object(json, "ExportLogsServiceRequest")?;
    let mut out = Vec::with_capacity(root.len());
    for_each_obj(root, "ExportLogsServiceRequest", |key, val| match key {
        "resourceLogs" | "resource_logs" => for_each_arr(val, "resourceLogs", |rl_raw| {
            let rl_buf = encode_resource_logs(rl_raw)?;
            append_len_field(1, &rl_buf, &mut out);
            Ok(())
        }),
        _ => Ok(()),
    })?;
    Ok(Bytes::from(out))
}

/// Transcode an OTLP/HTTP JSON `ExportMetricsServiceRequest` into Protobuf wire bytes.
///
/// Supports both camelCase (`resourceMetrics`, `scopeMetrics`, `dataPoints`, …) and
/// `snake_case` (`resource_metrics`, `scope_metrics`, `data_points`, …) field names.
///
/// # Errors
/// Returns an error string if the JSON is malformed, exceeds nesting limits,
/// or contains invalid metric values or enum strings.
pub fn transcode_otlp_json_metrics(json: &[u8]) -> Result<Bytes, String> {
    let root = validate_json_object(json, "ExportMetricsServiceRequest")?;
    let mut out = Vec::with_capacity(root.len());
    for_each_obj(root, "ExportMetricsServiceRequest", |key, val| match key {
        "resourceMetrics" | "resource_metrics" => for_each_arr(val, "resourceMetrics", |rm_raw| {
            let rm_buf = encode_resource_metrics(rm_raw)?;
            append_len_field(1, &rm_buf, &mut out);
            Ok(())
        }),
        _ => Ok(()),
    })?;
    Ok(Bytes::from(out))
}

// ============================================================================
// Traces
// ============================================================================

fn encode_resource_spans(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ResourceSpans", |key, val| match key {
        "resource" => {
            let res_buf = encode_resource(val)?;
            append_len_field(1, &res_buf, &mut out);
            Ok(())
        }
        "scopeSpans" | "scope_spans" => for_each_arr(val, "scopeSpans", |ss_raw| {
            let ss_buf = encode_scope_spans(ss_raw)?;
            append_len_field(2, &ss_buf, &mut out);
            Ok(())
        }),
        "schemaUrl" | "schema_url" => {
            let s = parse_json_str(val, "ResourceSpans.schemaUrl")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_scope_spans(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ScopeSpans", |key, val| match key {
        "scope" => {
            let scope_buf = encode_scope(val)?;
            append_len_field(1, &scope_buf, &mut out);
            Ok(())
        }
        "spans" => for_each_arr(val, "spans", |span_raw| {
            let span_buf = encode_span(span_raw)?;
            append_len_field(2, &span_buf, &mut out);
            Ok(())
        }),
        "schemaUrl" | "schema_url" => {
            let s = parse_json_str(val, "ScopeSpans.schemaUrl")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_span(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Span", |key, val| match key {
        "traceId" | "trace_id" => {
            let s = parse_json_str(val, "Span.traceId")?;
            if !s.is_empty() {
                let id = decode_hex_exact::<16>(&s, "Span.traceId")?;
                append_len_field(1, &id, &mut out);
            }
            Ok(())
        }
        "spanId" | "span_id" => {
            let s = parse_json_str(val, "Span.spanId")?;
            if !s.is_empty() {
                let id = decode_hex_exact::<8>(&s, "Span.spanId")?;
                append_len_field(2, &id, &mut out);
            }
            Ok(())
        }
        "traceState" | "trace_state" => {
            let s = parse_json_str(val, "Span.traceState")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        "parentSpanId" | "parent_span_id" => {
            let s = parse_json_str(val, "Span.parentSpanId")?;
            if !s.is_empty() {
                let id = decode_hex_exact::<8>(&s, "Span.parentSpanId")?;
                append_len_field(4, &id, &mut out);
            }
            Ok(())
        }
        "name" => {
            let s = parse_json_str(val, "Span.name")?;
            append_str_if_nonempty(5, &s, &mut out);
            Ok(())
        }
        "kind" => {
            let k = parse_span_kind(val)?;
            if k != 0 {
                append_varint_field(6, u64::from(k), &mut out);
            }
            Ok(())
        }
        "startTimeUnixNano" | "start_time_unix_nano" => {
            let ts = parse_u64_value(val, "Span.startTimeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(7, ts, &mut out);
            }
            Ok(())
        }
        "endTimeUnixNano" | "end_time_unix_nano" => {
            let ts = parse_u64_value(val, "Span.endTimeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(8, ts, &mut out);
            }
            Ok(())
        }
        "attributes" => encode_kv_list(9, val, 0, &mut out),
        "droppedAttributesCount" | "dropped_attributes_count" => {
            let c = parse_u32_value(val, "Span.droppedAttributesCount")?;
            if c != 0 {
                append_varint_field(10, u64::from(c), &mut out);
            }
            Ok(())
        }
        "events" => append_each(11, val, "Span.events", encode_span_event, &mut out),
        "droppedEventsCount" | "dropped_events_count" => {
            append_count(12, val, "Span.droppedEventsCount", &mut out)
        }
        "links" => append_each(13, val, "Span.links", encode_span_link, &mut out),
        "droppedLinksCount" | "dropped_links_count" => {
            append_count(14, val, "Span.droppedLinksCount", &mut out)
        }
        "status" => {
            let status_buf = encode_status(val)?;
            append_len_field(15, &status_buf, &mut out);
            Ok(())
        }
        "flags" => {
            let f = parse_u32_value(val, "Span.flags")?;
            if f != 0 {
                append_fixed32_field(16, f, &mut out);
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_span_event(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Span.Event", |key, val| match key {
        "timeUnixNano" | "time_unix_nano" => append_time(1, val, "Event.timeUnixNano", &mut out),
        "name" => {
            append_str_if_nonempty(2, &parse_json_str(val, "Event.name")?, &mut out);
            Ok(())
        }
        "attributes" => encode_kv_list(3, val, 0, &mut out),
        "droppedAttributesCount" | "dropped_attributes_count" => {
            append_count(4, val, "Event.droppedAttributesCount", &mut out)
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_span_link(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Span.Link", |key, val| match key {
        "traceId" | "trace_id" => append_id::<16>(1, val, "Link.traceId", &mut out),
        "spanId" | "span_id" => append_id::<8>(2, val, "Link.spanId", &mut out),
        "traceState" | "trace_state" => {
            append_str_if_nonempty(3, &parse_json_str(val, "Link.traceState")?, &mut out);
            Ok(())
        }
        "attributes" => encode_kv_list(4, val, 0, &mut out),
        "droppedAttributesCount" | "dropped_attributes_count" => {
            append_count(5, val, "Link.droppedAttributesCount", &mut out)
        }
        "flags" => {
            append_fixed32_field(6, parse_u32_value(val, "Link.flags")?, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_status(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Status", |key, val| match key {
        "message" => {
            let s = parse_json_str(val, "Status.message")?;
            append_str_if_nonempty(2, &s, &mut out);
            Ok(())
        }
        "code" => {
            let c = parse_status_code(val)?;
            if c != 0 {
                append_varint_field(3, u64::from(c), &mut out);
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

// ============================================================================
// Logs
// ============================================================================

fn encode_resource_logs(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ResourceLogs", |key, val| match key {
        "resource" => {
            let res_buf = encode_resource(val)?;
            append_len_field(1, &res_buf, &mut out);
            Ok(())
        }
        "scopeLogs" | "scope_logs" => for_each_arr(val, "scopeLogs", |sl_raw| {
            let sl_buf = encode_scope_logs(sl_raw)?;
            append_len_field(2, &sl_buf, &mut out);
            Ok(())
        }),
        "schemaUrl" | "schema_url" => {
            let s = parse_json_str(val, "ResourceLogs.schemaUrl")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_scope_logs(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ScopeLogs", |key, val| match key {
        "scope" => {
            let scope_buf = encode_scope(val)?;
            append_len_field(1, &scope_buf, &mut out);
            Ok(())
        }
        "logRecords" | "log_records" => for_each_arr(val, "logRecords", |lr_raw| {
            let lr_buf = encode_log_record(lr_raw)?;
            append_len_field(2, &lr_buf, &mut out);
            Ok(())
        }),
        "schemaUrl" | "schema_url" => {
            let s = parse_json_str(val, "ScopeLogs.schemaUrl")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_log_record(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "LogRecord", |key, val| match key {
        "timeUnixNano" | "time_unix_nano" => {
            let ts = parse_u64_value(val, "LogRecord.timeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(1, ts, &mut out);
            }
            Ok(())
        }
        "severityNumber" | "severity_number" => {
            let sev = parse_severity_number(val)?;
            if sev != 0 {
                append_varint_field(2, u64::from(sev), &mut out);
            }
            Ok(())
        }
        "severityText" | "severity_text" => {
            let s = parse_json_str(val, "LogRecord.severityText")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        "body" => {
            let body_buf = encode_any_value(val, 0)?;
            append_len_field(5, &body_buf, &mut out);
            Ok(())
        }
        "attributes" => encode_kv_list(6, val, 0, &mut out),
        "droppedAttributesCount" | "dropped_attributes_count" => {
            let c = parse_u32_value(val, "LogRecord.droppedAttributesCount")?;
            if c != 0 {
                append_varint_field(7, u64::from(c), &mut out);
            }
            Ok(())
        }
        "flags" => {
            let f = parse_u32_value(val, "LogRecord.flags")?;
            if f != 0 {
                append_fixed32_field(8, f, &mut out);
            }
            Ok(())
        }
        "traceId" | "trace_id" => {
            let s = parse_json_str(val, "LogRecord.traceId")?;
            if !s.is_empty() {
                let id = decode_hex_exact::<16>(&s, "LogRecord.traceId")?;
                append_len_field(9, &id, &mut out);
            }
            Ok(())
        }
        "spanId" | "span_id" => {
            let s = parse_json_str(val, "LogRecord.spanId")?;
            if !s.is_empty() {
                let id = decode_hex_exact::<8>(&s, "LogRecord.spanId")?;
                append_len_field(10, &id, &mut out);
            }
            Ok(())
        }
        "observedTimeUnixNano" | "observed_time_unix_nano" => {
            let ts = parse_u64_value(val, "LogRecord.observedTimeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(11, ts, &mut out);
            }
            Ok(())
        }
        "eventName" | "event_name" => {
            let s = parse_json_str(val, "LogRecord.eventName")?;
            append_str_if_nonempty(12, &s, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

// ============================================================================
// Metrics
// ============================================================================

fn encode_resource_metrics(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ResourceMetrics", |key, val| match key {
        "resource" => {
            let res_buf = encode_resource(val)?;
            append_len_field(1, &res_buf, &mut out);
            Ok(())
        }
        "scopeMetrics" | "scope_metrics" => for_each_arr(val, "scopeMetrics", |sm_raw| {
            let sm_buf = encode_scope_metrics(sm_raw)?;
            append_len_field(2, &sm_buf, &mut out);
            Ok(())
        }),
        "schemaUrl" | "schema_url" => {
            let s = parse_json_str(val, "ResourceMetrics.schemaUrl")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_scope_metrics(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ScopeMetrics", |key, val| match key {
        "scope" => {
            let scope_buf = encode_scope(val)?;
            append_len_field(1, &scope_buf, &mut out);
            Ok(())
        }
        "metrics" => for_each_arr(val, "metrics", |m_raw| {
            let m_buf = encode_metric(m_raw)?;
            append_len_field(2, &m_buf, &mut out);
            Ok(())
        }),
        "schemaUrl" | "schema_url" => {
            let s = parse_json_str(val, "ScopeMetrics.schemaUrl")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_metric(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Metric", |key, val| match key {
        "name" => {
            let s = parse_json_str(val, "Metric.name")?;
            append_str_if_nonempty(1, &s, &mut out);
            Ok(())
        }
        "description" => {
            let s = parse_json_str(val, "Metric.description")?;
            append_str_if_nonempty(2, &s, &mut out);
            Ok(())
        }
        "unit" => {
            let s = parse_json_str(val, "Metric.unit")?;
            append_str_if_nonempty(3, &s, &mut out);
            Ok(())
        }
        "gauge" => {
            let g_buf = encode_gauge(val)?;
            append_len_field(5, &g_buf, &mut out);
            Ok(())
        }
        "sum" => {
            let s_buf = encode_sum(val)?;
            append_len_field(7, &s_buf, &mut out);
            Ok(())
        }
        "histogram" => {
            let h_buf = encode_histogram(val)?;
            append_len_field(9, &h_buf, &mut out);
            Ok(())
        }
        "exponentialHistogram" | "exponential_histogram" => {
            append_len_field(10, &encode_exponential_histogram(val)?, &mut out);
            Ok(())
        }
        "summary" => {
            append_len_field(11, &encode_summary(val)?, &mut out);
            Ok(())
        }
        "metadata" => encode_kv_list(12, val, 0, &mut out),
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_gauge(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Gauge", |key, val| match key {
        "dataPoints" | "data_points" => for_each_arr(val, "Gauge.dataPoints", |dp_raw| {
            let dp_buf = encode_number_data_point(dp_raw)?;
            append_len_field(1, &dp_buf, &mut out);
            Ok(())
        }),
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_sum(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Sum", |key, val| match key {
        "dataPoints" | "data_points" => for_each_arr(val, "Sum.dataPoints", |dp_raw| {
            let dp_buf = encode_number_data_point(dp_raw)?;
            append_len_field(1, &dp_buf, &mut out);
            Ok(())
        }),
        "aggregationTemporality" | "aggregation_temporality" => {
            let t = parse_aggregation_temporality(val)?;
            if t != 0 {
                append_varint_field(2, u64::from(t), &mut out);
            }
            Ok(())
        }
        "isMonotonic" | "is_monotonic" => {
            let m = parse_bool_value(val, "Sum.isMonotonic")?;
            if m {
                append_varint_field(3, 1, &mut out);
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_number_data_point(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "NumberDataPoint", |key, val| match key {
        "startTimeUnixNano" | "start_time_unix_nano" => {
            let ts = parse_u64_value(val, "NumberDataPoint.startTimeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(2, ts, &mut out);
            }
            Ok(())
        }
        "timeUnixNano" | "time_unix_nano" => {
            let ts = parse_u64_value(val, "NumberDataPoint.timeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(3, ts, &mut out);
            }
            Ok(())
        }
        "asDouble" | "as_double" => {
            let v = parse_f64_value(val, "NumberDataPoint.asDouble")?;
            append_double_field(4, v, &mut out);
            Ok(())
        }
        "asInt" | "as_int" => {
            let v = parse_i64_value(val, "NumberDataPoint.asInt")?;
            append_sfixed64_field(6, v, &mut out);
            Ok(())
        }
        "exemplars" => append_each(5, val, "exemplars", encode_exemplar, &mut out),
        "attributes" => encode_kv_list(7, val, 0, &mut out),
        "flags" => {
            let f = parse_u32_value(val, "NumberDataPoint.flags")?;
            if f != 0 {
                append_varint_field(8, u64::from(f), &mut out);
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_histogram(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Histogram", |key, val| match key {
        "dataPoints" | "data_points" => for_each_arr(val, "Histogram.dataPoints", |dp_raw| {
            let dp_buf = encode_histogram_data_point(dp_raw)?;
            append_len_field(1, &dp_buf, &mut out);
            Ok(())
        }),
        "aggregationTemporality" | "aggregation_temporality" => {
            let t = parse_aggregation_temporality(val)?;
            if t != 0 {
                append_varint_field(2, u64::from(t), &mut out);
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_histogram_data_point(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "HistogramDataPoint", |key, val| match key {
        "startTimeUnixNano" | "start_time_unix_nano" => {
            let ts = parse_u64_value(val, "HistogramDataPoint.startTimeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(2, ts, &mut out);
            }
            Ok(())
        }
        "timeUnixNano" | "time_unix_nano" => {
            let ts = parse_u64_value(val, "HistogramDataPoint.timeUnixNano")?;
            if ts != 0 {
                append_fixed64_field(3, ts, &mut out);
            }
            Ok(())
        }
        "count" => {
            let c = parse_u64_value(val, "HistogramDataPoint.count")?;
            if c != 0 {
                append_fixed64_field(4, c, &mut out);
            }
            Ok(())
        }
        "sum" => {
            let s = parse_f64_value(val, "HistogramDataPoint.sum")?;
            append_double_field(5, s, &mut out);
            Ok(())
        }
        "bucketCounts" | "bucket_counts" => {
            let mut packed = Vec::new();
            for_each_arr(val, "HistogramDataPoint.bucketCounts", |item| {
                let c = parse_u64_value(item, "bucketCounts item")?;
                packed.extend_from_slice(&c.to_le_bytes());
                Ok(())
            })?;
            if !packed.is_empty() {
                append_len_field(6, &packed, &mut out);
            }
            Ok(())
        }
        "explicitBounds" | "explicit_bounds" => {
            let mut packed = Vec::new();
            for_each_arr(val, "HistogramDataPoint.explicitBounds", |item| {
                let b = parse_f64_value(item, "explicitBounds item")?;
                packed.extend_from_slice(&b.to_le_bytes());
                Ok(())
            })?;
            if !packed.is_empty() {
                append_len_field(7, &packed, &mut out);
            }
            Ok(())
        }
        "exemplars" => append_each(8, val, "exemplars", encode_exemplar, &mut out),
        "attributes" => encode_kv_list(9, val, 0, &mut out),
        "flags" => {
            let f = parse_u32_value(val, "HistogramDataPoint.flags")?;
            if f != 0 {
                append_varint_field(10, u64::from(f), &mut out);
            }
            Ok(())
        }
        "min" => {
            let v = parse_f64_value(val, "HistogramDataPoint.min")?;
            append_double_field(11, v, &mut out);
            Ok(())
        }
        "max" => {
            let v = parse_f64_value(val, "HistogramDataPoint.max")?;
            append_double_field(12, v, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_exemplar(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Exemplar", |key, val| match key {
        "timeUnixNano" | "time_unix_nano" => append_time(2, val, "Exemplar.timeUnixNano", &mut out),
        "asDouble" | "as_double" => append_double(3, val, "Exemplar.asDouble", &mut out),
        "spanId" | "span_id" => append_id::<8>(4, val, "Exemplar.spanId", &mut out),
        "traceId" | "trace_id" => append_id::<16>(5, val, "Exemplar.traceId", &mut out),
        "asInt" | "as_int" => {
            append_sfixed64_field(6, parse_i64_value(val, "Exemplar.asInt")?, &mut out);
            Ok(())
        }
        "filteredAttributes" | "filtered_attributes" => encode_kv_list(7, val, 0, &mut out),
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_exponential_histogram(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ExponentialHistogram", |key, val| match key {
        "dataPoints" | "data_points" => {
            append_each(1, val, "dataPoints", encode_exponential_point, &mut out)
        }
        "aggregationTemporality" | "aggregation_temporality" => {
            append_varint_field(2, parse_aggregation_temporality(val)?.into(), &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_exponential_point(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ExponentialHistogramDataPoint", |key, val| match key {
        "attributes" => encode_kv_list(1, val, 0, &mut out),
        "startTimeUnixNano" | "start_time_unix_nano" => {
            append_time(2, val, "startTimeUnixNano", &mut out)
        }
        "timeUnixNano" | "time_unix_nano" => append_time(3, val, "timeUnixNano", &mut out),
        "count" => append_time(4, val, "count", &mut out),
        "sum" => append_double(5, val, "sum", &mut out),
        "scale" => append_sint32(6, val, "scale", &mut out),
        "zeroCount" | "zero_count" => append_time(7, val, "zeroCount", &mut out),
        "positive" => {
            append_len_field(8, &encode_buckets(val)?, &mut out);
            Ok(())
        }
        "negative" => {
            append_len_field(9, &encode_buckets(val)?, &mut out);
            Ok(())
        }
        "flags" => append_count(10, val, "flags", &mut out),
        "exemplars" => append_each(11, val, "exemplars", encode_exemplar, &mut out),
        "min" => append_double(12, val, "min", &mut out),
        "max" => append_double(13, val, "max", &mut out),
        "zeroThreshold" | "zero_threshold" => append_double(14, val, "zeroThreshold", &mut out),
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_buckets(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Buckets", |key, val| match key {
        "offset" => append_sint32(1, val, "offset", &mut out),
        "bucketCounts" | "bucket_counts" => {
            let mut packed = Vec::new();
            for_each_arr(val, "Buckets.bucketCounts", |item| {
                encode_varint(parse_u64_value(item, "bucketCounts item")?, &mut packed);
                Ok(())
            })?;
            append_len_field(2, &packed, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_summary(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Summary", |key, val| match key {
        "dataPoints" | "data_points" => {
            append_each(1, val, "dataPoints", encode_summary_point, &mut out)
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_summary_point(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "SummaryDataPoint", |key, val| match key {
        "startTimeUnixNano" | "start_time_unix_nano" => {
            append_time(2, val, "startTimeUnixNano", &mut out)
        }
        "timeUnixNano" | "time_unix_nano" => append_time(3, val, "timeUnixNano", &mut out),
        "count" => append_time(4, val, "count", &mut out),
        "sum" => append_double(5, val, "sum", &mut out),
        "quantileValues" | "quantile_values" => {
            append_each(6, val, "quantileValues", encode_quantile, &mut out)
        }
        "attributes" => encode_kv_list(7, val, 0, &mut out),
        "flags" => append_count(8, val, "flags", &mut out),
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_quantile(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "ValueAtQuantile", |key, val| match key {
        "quantile" => append_double(1, val, "quantile", &mut out),
        "value" => append_double(2, val, "value", &mut out),
        _ => Ok(()),
    })?;
    Ok(out)
}

// ============================================================================
// Common OTLP Messages
// ============================================================================

/// Each item of a list as a message of its own.
fn append_each(
    field_number: u32,
    list: &[u8],
    ctx: &str,
    encode: fn(&[u8]) -> Result<Vec<u8>, String>,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    for_each_arr(list, ctx, |item| {
        append_len_field(field_number, &encode(item)?, out);
        Ok(())
    })
}

fn append_id<const N: usize>(
    field_number: u32,
    raw: &[u8],
    ctx: &str,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let hex = parse_json_str(raw, ctx)?;
    if !hex.is_empty() {
        append_len_field(field_number, &decode_hex_exact::<N>(&hex, ctx)?, out);
    }
    Ok(())
}

/// A time or a count with 8 bytes.
fn append_time(field_number: u32, raw: &[u8], ctx: &str, out: &mut Vec<u8>) -> Result<(), String> {
    append_fixed64_field(field_number, parse_u64_value(raw, ctx)?, out);
    Ok(())
}

fn append_count(field_number: u32, raw: &[u8], ctx: &str, out: &mut Vec<u8>) -> Result<(), String> {
    append_varint_field(field_number, parse_u32_value(raw, ctx)?.into(), out);
    Ok(())
}

fn append_double(
    field_number: u32,
    raw: &[u8],
    ctx: &str,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    append_double_field(field_number, parse_f64_value(raw, ctx)?, out);
    Ok(())
}

fn append_sint32(
    field_number: u32,
    raw: &[u8],
    ctx: &str,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let number =
        i32::try_from(parse_i64_value(raw, ctx)?).map_err(|_| format!("{ctx}: out of range"))?;
    let zigzag = ((number << 1) ^ (number >> 31)).cast_unsigned();
    append_varint_field(field_number, zigzag.into(), out);
    Ok(())
}

fn encode_resource(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "Resource", |key, val| match key {
        "attributes" => encode_kv_list(1, val, 0, &mut out),
        "droppedAttributesCount" | "dropped_attributes_count" => {
            let c = parse_u32_value(val, "Resource.droppedAttributesCount")?;
            if c != 0 {
                append_varint_field(2, u64::from(c), &mut out);
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_scope(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "InstrumentationScope", |key, val| match key {
        "name" => {
            let s = parse_json_str(val, "InstrumentationScope.name")?;
            append_str_if_nonempty(1, &s, &mut out);
            Ok(())
        }
        "version" => {
            let s = parse_json_str(val, "InstrumentationScope.version")?;
            append_str_if_nonempty(2, &s, &mut out);
            Ok(())
        }
        "attributes" => encode_kv_list(3, val, 0, &mut out),
        "droppedAttributesCount" | "dropped_attributes_count" => {
            let c = parse_u32_value(val, "InstrumentationScope.droppedAttributesCount")?;
            if c != 0 {
                append_varint_field(4, u64::from(c), &mut out);
            }
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_kv_list(
    field_num: u32,
    raw: &[u8],
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if depth >= MAX_JSON_DEPTH {
        return Err(format!(
            "OTLP JSON exceeded max nesting depth {MAX_JSON_DEPTH}"
        ));
    }
    for_each_arr(raw, "attributes", |item| {
        let kv_buf = encode_key_value(item, depth + 1)?;
        append_len_field(field_num, &kv_buf, out);
        Ok(())
    })
}

fn encode_key_value(raw: &[u8], depth: usize) -> Result<Vec<u8>, String> {
    if depth >= MAX_JSON_DEPTH {
        return Err(format!(
            "OTLP JSON exceeded max nesting depth {MAX_JSON_DEPTH}"
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "KeyValue", |key, val| match key {
        "key" => {
            let s = parse_json_str(val, "KeyValue.key")?;
            append_str_if_nonempty(1, &s, &mut out);
            Ok(())
        }
        "value" => {
            let any_buf = encode_any_value(val, depth + 1)?;
            append_len_field(2, &any_buf, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

fn encode_any_value(raw: &[u8], depth: usize) -> Result<Vec<u8>, String> {
    if depth >= MAX_JSON_DEPTH {
        return Err(format!(
            "OTLP JSON exceeded max nesting depth {MAX_JSON_DEPTH}"
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    for_each_obj(raw, "AnyValue", |key, val| match key {
        "stringValue" | "string_value" => {
            let s = parse_json_str(val, "AnyValue.stringValue")?;
            append_len_field(1, s.as_bytes(), &mut out);
            Ok(())
        }
        "boolValue" | "bool_value" => {
            let b = parse_bool_value(val, "AnyValue.boolValue")?;
            append_varint_field(2, u64::from(b), &mut out);
            Ok(())
        }
        "intValue" | "int_value" => {
            let v = parse_i64_value(val, "AnyValue.intValue")?;
            append_i64_field(3, v, &mut out);
            Ok(())
        }
        "doubleValue" | "double_value" => {
            let v = parse_f64_value(val, "AnyValue.doubleValue")?;
            append_double_field(4, v, &mut out);
            Ok(())
        }
        "arrayValue" | "array_value" => {
            let mut arr_buf = Vec::new();
            for_each_obj(val, "ArrayValue", |ak, av| match ak {
                "values" => for_each_arr(av, "ArrayValue.values", |elem| {
                    let elem_buf = encode_any_value(elem, depth + 1)?;
                    append_len_field(1, &elem_buf, &mut arr_buf);
                    Ok(())
                }),
                _ => Ok(()),
            })?;
            append_len_field(5, &arr_buf, &mut out);
            Ok(())
        }
        "kvlistValue" | "kvlist_value" => {
            let mut list_buf = Vec::new();
            for_each_obj(val, "KeyValueList", |lk, lv| match lk {
                "values" => encode_kv_list(1, lv, depth + 1, &mut list_buf),
                _ => Ok(()),
            })?;
            append_len_field(6, &list_buf, &mut out);
            Ok(())
        }
        "bytesValue" | "bytes_value" => {
            let s = parse_json_str(val, "AnyValue.bytesValue")?;
            let decoded = decode_base64(&s)?;
            append_len_field(7, &decoded, &mut out);
            Ok(())
        }
        _ => Ok(()),
    })?;
    Ok(out)
}

// ============================================================================
// Protobuf Wire Framing Helpers
// ============================================================================

#[inline]
fn append_varint_field(field_number: u32, value: u64, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | WIRE_VARINT, out);
    encode_varint(value, out);
}

#[inline]
fn append_i64_field(field_number: u32, value: i64, out: &mut Vec<u8>) {
    #[allow(clippy::cast_sign_loss)]
    append_varint_field(field_number, value as u64, out);
}

#[inline]
fn append_fixed64_field(field_number: u32, value: u64, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | WIRE_I64, out);
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn append_sfixed64_field(field_number: u32, value: i64, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | WIRE_I64, out);
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn append_double_field(field_number: u32, value: f64, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | WIRE_I64, out);
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn append_fixed32_field(field_number: u32, value: u32, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | WIRE_I32, out);
    out.extend_from_slice(&value.to_le_bytes());
}

#[inline]
fn append_str_if_nonempty(field_number: u32, value: &str, out: &mut Vec<u8>) {
    if !value.is_empty() {
        append_len_field(field_number, value.as_bytes(), out);
    }
}

// ============================================================================
// JSON Validation & Value Parsers
// ============================================================================

fn validate_json_object<'a>(raw: &'a [u8], ctx: &str) -> Result<&'a [u8], String> {
    let trimmed = raw.trim_ascii();
    if !trimmed.starts_with(b"{") {
        return Err(format!("{ctx}: expected JSON object"));
    }
    let mut pos = 0;
    let (start, end) = mini_json::skip_value(trimmed, &mut pos, 0)
        .ok_or_else(|| format!("{ctx}: malformed JSON payload"))?;
    mini_json::skip_ws(trimmed, &mut pos);
    if pos != trimmed.len() {
        return Err(format!("{ctx}: unexpected trailing data after JSON object"));
    }
    Ok(&trimmed[start..end])
}

fn for_each_obj<'a, F>(raw: &'a [u8], ctx: &str, mut f: F) -> Result<(), String>
where
    F: FnMut(&str, &'a [u8]) -> Result<(), String>,
{
    let mut first_err: Option<String> = None;
    // (in the JSON of Protobuf `null` is the same as a field that is not there)
    let ok = mini_json::for_each_object_field(raw, |key, val| {
        if first_err.is_none()
            && val != b"null"
            && let Err(e) = f(key, val)
        {
            first_err = Some(e);
        }
    });
    if let Some(err) = first_err {
        return Err(err);
    }
    if !ok {
        return Err(format!("{ctx}: invalid JSON object"));
    }
    Ok(())
}

fn for_each_arr<'a, F>(raw: &'a [u8], ctx: &str, mut f: F) -> Result<(), String>
where
    F: FnMut(&'a [u8]) -> Result<(), String>,
{
    let mut first_err: Option<String> = None;
    let ok = mini_json::for_each_array_item(raw, |item| {
        if first_err.is_none()
            && let Err(e) = f(item)
        {
            first_err = Some(e);
        }
    });
    if let Some(err) = first_err {
        return Err(err);
    }
    if !ok {
        return Err(format!("{ctx}: invalid JSON array"));
    }
    Ok(())
}

fn parse_json_str(raw: &[u8], ctx: &str) -> Result<String, String> {
    let t = raw.trim_ascii();
    if !t.starts_with(b"\"") {
        return Err(format!("{ctx}: expected JSON string"));
    }
    let mut pos = 0;
    let s = mini_json::parse_string(t, &mut pos)
        .ok_or_else(|| format!("{ctx}: invalid JSON string"))?;
    mini_json::skip_ws(t, &mut pos);
    if pos != t.len() {
        return Err(format!("{ctx}: trailing bytes after JSON string"));
    }
    Ok(s)
}

fn parse_scalar_token(raw: &[u8], ctx: &str) -> Result<String, String> {
    let t = raw.trim_ascii();
    if t.starts_with(b"\"") {
        parse_json_str(t, ctx)
    } else {
        std::str::from_utf8(t)
            .map(str::to_owned)
            .map_err(|_| format!("{ctx}: invalid UTF-8 scalar"))
    }
}

fn parse_u64_value(raw: &[u8], ctx: &str) -> Result<u64, String> {
    let tok = parse_scalar_token(raw, ctx)?;
    tok.parse::<u64>()
        .map_err(|_| format!("{ctx}: invalid u64 value '{tok}'"))
}

fn parse_u32_value(raw: &[u8], ctx: &str) -> Result<u32, String> {
    let tok = parse_scalar_token(raw, ctx)?;
    tok.parse::<u32>()
        .map_err(|_| format!("{ctx}: invalid u32 value '{tok}'"))
}

fn parse_i64_value(raw: &[u8], ctx: &str) -> Result<i64, String> {
    let tok = parse_scalar_token(raw, ctx)?;
    tok.parse::<i64>()
        .map_err(|_| format!("{ctx}: invalid i64 value '{tok}'"))
}

fn parse_f64_value(raw: &[u8], ctx: &str) -> Result<f64, String> {
    let tok = parse_scalar_token(raw, ctx)?;
    match tok.as_str() {
        "NaN" => Ok(f64::NAN),
        "Infinity" => Ok(f64::INFINITY),
        "-Infinity" => Ok(f64::NEG_INFINITY),
        other => other
            .parse::<f64>()
            .map_err(|_| format!("{ctx}: invalid f64 value '{other}'")),
    }
}

fn parse_bool_value(raw: &[u8], ctx: &str) -> Result<bool, String> {
    match raw.trim_ascii() {
        b"true" => Ok(true),
        b"false" => Ok(false),
        _ => Err(format!("{ctx}: expected JSON boolean")),
    }
}

fn parse_span_kind(raw: &[u8]) -> Result<u8, String> {
    let tok = parse_scalar_token(raw, "Span.kind")?;
    match tok.as_str() {
        "SPAN_KIND_UNSPECIFIED" | "0" => Ok(0),
        "SPAN_KIND_INTERNAL" | "1" => Ok(1),
        "SPAN_KIND_SERVER" | "2" => Ok(2),
        "SPAN_KIND_CLIENT" | "3" => Ok(3),
        "SPAN_KIND_PRODUCER" | "4" => Ok(4),
        "SPAN_KIND_CONSUMER" | "5" => Ok(5),
        other => Err(format!("Span.kind: unknown value '{other}'")),
    }
}

fn parse_status_code(raw: &[u8]) -> Result<u8, String> {
    let tok = parse_scalar_token(raw, "Status.code")?;
    match tok.as_str() {
        "STATUS_CODE_UNSET" | "0" => Ok(0),
        "STATUS_CODE_OK" | "1" => Ok(1),
        "STATUS_CODE_ERROR" | "2" => Ok(2),
        other => Err(format!("Status.code: unknown value '{other}'")),
    }
}

fn parse_severity_number(raw: &[u8]) -> Result<u8, String> {
    let tok = parse_scalar_token(raw, "LogRecord.severityNumber")?;
    if let Ok(n) = tok.parse::<u8>() {
        if n <= 24 {
            return Ok(n);
        }
        return Err(format!("LogRecord.severityNumber: out of range ({n})"));
    }
    match tok.as_str() {
        "SEVERITY_NUMBER_UNSPECIFIED" => Ok(0),
        "SEVERITY_NUMBER_TRACE" => Ok(1),
        "SEVERITY_NUMBER_TRACE2" => Ok(2),
        "SEVERITY_NUMBER_TRACE3" => Ok(3),
        "SEVERITY_NUMBER_TRACE4" => Ok(4),
        "SEVERITY_NUMBER_DEBUG" => Ok(5),
        "SEVERITY_NUMBER_DEBUG2" => Ok(6),
        "SEVERITY_NUMBER_DEBUG3" => Ok(7),
        "SEVERITY_NUMBER_DEBUG4" => Ok(8),
        "SEVERITY_NUMBER_INFO" => Ok(9),
        "SEVERITY_NUMBER_INFO2" => Ok(10),
        "SEVERITY_NUMBER_INFO3" => Ok(11),
        "SEVERITY_NUMBER_INFO4" => Ok(12),
        "SEVERITY_NUMBER_WARN" => Ok(13),
        "SEVERITY_NUMBER_WARN2" => Ok(14),
        "SEVERITY_NUMBER_WARN3" => Ok(15),
        "SEVERITY_NUMBER_WARN4" => Ok(16),
        "SEVERITY_NUMBER_ERROR" => Ok(17),
        "SEVERITY_NUMBER_ERROR2" => Ok(18),
        "SEVERITY_NUMBER_ERROR3" => Ok(19),
        "SEVERITY_NUMBER_ERROR4" => Ok(20),
        "SEVERITY_NUMBER_FATAL" => Ok(21),
        "SEVERITY_NUMBER_FATAL2" => Ok(22),
        "SEVERITY_NUMBER_FATAL3" => Ok(23),
        "SEVERITY_NUMBER_FATAL4" => Ok(24),
        other => Err(format!("LogRecord.severityNumber: unknown value '{other}'")),
    }
}

fn parse_aggregation_temporality(raw: &[u8]) -> Result<u8, String> {
    let tok = parse_scalar_token(raw, "aggregationTemporality")?;
    match tok.as_str() {
        "AGGREGATION_TEMPORALITY_UNSPECIFIED" | "0" => Ok(0),
        "AGGREGATION_TEMPORALITY_DELTA" | "1" => Ok(1),
        "AGGREGATION_TEMPORALITY_CUMULATIVE" | "2" => Ok(2),
        other => Err(format!("aggregationTemporality: unknown value '{other}'")),
    }
}

fn decode_hex_exact<const N: usize>(hex: &str, ctx: &str) -> Result<[u8; N], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return Err(format!(
            "{ctx}: expected {} hex chars, got {}",
            N * 2,
            bytes.len()
        ));
    }
    let mut out = [0u8; N];
    for (i, dst) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2], ctx)?;
        let lo = hex_nibble(bytes[i * 2 + 1], ctx)?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8, ctx: &str) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("{ctx}: invalid hex digit")),
    }
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut saw_pad = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return Err("AnyValue.bytesValue: invalid base64 padding".to_owned());
        }
        let val = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a' + 26),
            b'0'..=b'9' => u32::from(b - b'0' + 52),
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err("AnyValue.bytesValue: invalid base64 character".to_owned()),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            #[allow(clippy::cast_possible_truncation)]
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value::Value as AnyVal;
    use opentelemetry_proto::tonic::metrics::v1::{
        exponential_histogram_data_point, metric::Data, number_data_point::Value as NumVal,
    };
    use prost::Message;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn traces_camel_and_snake_case_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let trace_hex = "0102030405060708090a0b0c0d0e0f10";
        let span_hex = "1112131415161718";
        let parent_hex = "2122232425262728";

        let camel = format!(
            r#"{{
              "resourceSpans": [{{
                "resource": {{
                  "attributes": [
                    {{"key": "service.name", "value": {{"stringValue": "checkout"}}}},
                    {{"key": "http.status_code", "value": {{"intValue": "503"}}}},
                    {{"key": "sampled", "value": {{"boolValue": true}}}},
                    {{"key": "ratio", "value": {{"doubleValue": 0.25}}}}
                  ]
                }},
                "scopeSpans": [{{
                  "scope": {{"name": "hallow.tracer", "version": "1.2.3"}},
                  "spans": [{{
                    "traceId": "{trace_hex}",
                    "spanId": "{span_hex}",
                    "parentSpanId": "{parent_hex}",
                    "name": "POST /pay",
                    "kind": "SPAN_KIND_SERVER",
                    "startTimeUnixNano": "1700000000000000000",
                    "endTimeUnixNano": 1700000000005000000,
                    "attributes": [
                      {{"key": "region", "value": {{"stringValue": "us-east-1"}}}},
                      {{"key": "raw", "value": {{"bytesValue": "aGVsbG8="}}}}
                    ],
                    "status": {{"code": "STATUS_CODE_ERROR", "message": "boom"}}
                  }}]
                }}]
              }}]
            }}"#
        );

        let snake = format!(
            r#"{{
              "resource_spans": [{{
                "resource": {{
                  "attributes": [
                    {{"key": "service.name", "value": {{"string_value": "checkout"}}}},
                    {{"key": "http.status_code", "value": {{"int_value": 503}}}},
                    {{"key": "sampled", "value": {{"bool_value": true}}}},
                    {{"key": "ratio", "value": {{"double_value": 0.25}}}}
                  ]
                }},
                "scope_spans": [{{
                  "scope": {{"name": "hallow.tracer", "version": "1.2.3"}},
                  "spans": [{{
                    "trace_id": "{trace_hex}",
                    "span_id": "{span_hex}",
                    "parent_span_id": "{parent_hex}",
                    "name": "POST /pay",
                    "kind": 2,
                    "start_time_unix_nano": 1700000000000000000,
                    "end_time_unix_nano": "1700000000005000000",
                    "attributes": [
                      {{"key": "region", "value": {{"string_value": "us-east-1"}}}},
                      {{"key": "raw", "value": {{"bytes_value": "aGVsbG8="}}}}
                    ],
                    "status": {{"code": 2, "message": "boom"}}
                  }}]
                }}]
              }}]
            }}"#
        );

        let b1 = transcode_otlp_json_traces(camel.as_bytes())?;
        let b2 = transcode_otlp_json_traces(snake.as_bytes())?;
        assert_eq!(b1, b2);

        let req = ExportTraceServiceRequest::decode(b1)?;
        assert_eq!(req.resource_spans.len(), 1);
        let rs = &req.resource_spans[0];
        let res = rs.resource.as_ref().ok_or("missing resource")?;
        assert_eq!(res.attributes.len(), 4);
        assert_eq!(
            res.attributes[0]
                .value
                .as_ref()
                .and_then(|v| v.value.clone()),
            Some(AnyVal::StringValue("checkout".to_owned()))
        );
        assert_eq!(
            res.attributes[1]
                .value
                .as_ref()
                .and_then(|v| v.value.clone()),
            Some(AnyVal::IntValue(503))
        );
        assert_eq!(
            res.attributes[2]
                .value
                .as_ref()
                .and_then(|v| v.value.clone()),
            Some(AnyVal::BoolValue(true))
        );
        assert_eq!(
            res.attributes[3]
                .value
                .as_ref()
                .and_then(|v| v.value.clone()),
            Some(AnyVal::DoubleValue(0.25))
        );

        let ss = &rs.scope_spans[0];
        let scope = ss.scope.as_ref().ok_or("missing scope")?;
        assert_eq!(scope.name, "hallow.tracer");
        assert_eq!(scope.version, "1.2.3");

        let span = &ss.spans[0];
        assert_eq!(
            span.trace_id,
            vec![
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10
            ]
        );
        assert_eq!(
            span.span_id,
            vec![0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]
        );
        assert_eq!(
            span.parent_span_id,
            vec![0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28]
        );
        assert_eq!(span.name, "POST /pay");
        assert_eq!(span.kind, 2);
        assert_eq!(span.start_time_unix_nano, 1_700_000_000_000_000_000);
        assert_eq!(span.end_time_unix_nano, 1_700_000_000_005_000_000);
        assert_eq!(
            span.attributes[1]
                .value
                .as_ref()
                .and_then(|v| v.value.clone()),
            Some(AnyVal::BytesValue(b"hello".to_vec()))
        );
        let status = span.status.as_ref().ok_or("missing status")?;
        assert_eq!(status.code, 2);
        assert_eq!(status.message, "boom");
        Ok(())
    }

    #[test]
    fn logs_roundtrip_all_body_types_and_cases() -> Result<(), Box<dyn std::error::Error>> {
        let json = r#"{
          "resource_logs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "auth"}}]},
            "scope_logs": [{
              "scope": {"name": "logger", "version": "2.0"},
              "log_records": [
                {
                  "timeUnixNano": "1700000001000000000",
                  "observed_time_unix_nano": "1700000002000000000",
                  "severityNumber": "SEVERITY_NUMBER_ERROR",
                  "severityText": "ERROR",
                  "body": {"stringValue": "login failed"},
                  "attributes": [{"key": "user.id", "value": {"intValue": "42"}}],
                  "traceId": "AABBCCDDEEFF00112233445566778899",
                  "spanId": "0011223344556677"
                },
                {
                  "time_unix_nano": 1700000003000000000,
                  "severity_number": 9,
                  "body": {"intValue": "-7"}
                },
                {
                  "body": {"doubleValue": 3.5}
                },
                {
                  "body": {"boolValue": false}
                }
              ]
            }]
          }]
        }"#;

        let encoded = transcode_otlp_json_logs(json.as_bytes())?;
        let req = ExportLogsServiceRequest::decode(encoded)?;
        let recs = &req.resource_logs[0].scope_logs[0].log_records;
        assert_eq!(recs.len(), 4);

        let r0 = &recs[0];
        assert_eq!(r0.time_unix_nano, 1_700_000_001_000_000_000);
        assert_eq!(r0.observed_time_unix_nano, 1_700_000_002_000_000_000);
        assert_eq!(r0.severity_number, 17);
        assert_eq!(r0.severity_text, "ERROR");
        assert_eq!(
            r0.body.as_ref().and_then(|v| v.value.clone()),
            Some(AnyVal::StringValue("login failed".to_owned()))
        );
        assert_eq!(r0.trace_id.len(), 16);
        assert_eq!(r0.span_id.len(), 8);
        assert_eq!(
            recs[1].body.as_ref().and_then(|v| v.value.clone()),
            Some(AnyVal::IntValue(-7))
        );
        assert_eq!(
            recs[2].body.as_ref().and_then(|v| v.value.clone()),
            Some(AnyVal::DoubleValue(3.5))
        );
        assert_eq!(
            recs[3].body.as_ref().and_then(|v| v.value.clone()),
            Some(AnyVal::BoolValue(false))
        );
        Ok(())
    }

    #[test]
    fn metrics_gauge_sum_histogram_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let json = r#"{
          "resourceMetrics": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "edge"}}]},
            "scopeMetrics": [{
              "scope": {"name": "meter", "version": "0.1"},
              "metrics": [
                {
                  "name": "cpu.util",
                  "description": "CPU usage",
                  "unit": "1",
                  "gauge": {
                    "dataPoints": [{
                      "startTimeUnixNano": "100",
                      "timeUnixNano": "200",
                      "asDouble": 0.0,
                      "attributes": [{"key": "core", "value": {"intValue": "0"}}]
                    }]
                  }
                },
                {
                  "name": "req.count",
                  "unit": "1",
                  "sum": {
                    "aggregationTemporality": "AGGREGATION_TEMPORALITY_CUMULATIVE",
                    "isMonotonic": true,
                    "dataPoints": [{
                      "time_unix_nano": "300",
                      "as_int": "0"
                    }]
                  }
                },
                {
                  "name": "req.latency",
                  "unit": "ms",
                  "histogram": {
                    "aggregation_temporality": "AGGREGATION_TEMPORALITY_DELTA",
                    "data_points": [{
                      "start_time_unix_nano": "1000",
                      "time_unix_nano": "2000",
                      "count": "5",
                      "sum": 42.5,
                      "bucket_counts": ["1", 2, "2"],
                      "explicit_bounds": [10.0, 25.0],
                      "attributes": [{"key": "route", "value": {"stringValue": "/ok"}}],
                      "min": 1.0,
                      "max": 30.0
                    }]
                  }
                }
              ]
            }]
          }]
        }"#;

        let encoded = transcode_otlp_json_metrics(json.as_bytes())?;
        let req = ExportMetricsServiceRequest::decode(encoded)?;
        let metrics = &req.resource_metrics[0].scope_metrics[0].metrics;
        assert_eq!(metrics.len(), 3);

        assert_eq!(metrics[0].name, "cpu.util");
        assert_eq!(metrics[0].description, "CPU usage");
        assert_eq!(metrics[0].unit, "1");
        let Some(Data::Gauge(ref g)) = metrics[0].data else {
            return Err("expected gauge".into());
        };
        assert_eq!(g.data_points[0].start_time_unix_nano, 100);
        assert_eq!(g.data_points[0].time_unix_nano, 200);
        assert_eq!(g.data_points[0].value, Some(NumVal::AsDouble(0.0)));

        let Some(Data::Sum(ref s)) = metrics[1].data else {
            return Err("expected sum".into());
        };
        assert_eq!(s.aggregation_temporality, 2);
        assert!(s.is_monotonic);
        assert_eq!(s.data_points[0].value, Some(NumVal::AsInt(0)));

        let Some(Data::Histogram(ref h)) = metrics[2].data else {
            return Err("expected histogram".into());
        };
        assert_eq!(h.aggregation_temporality, 1);
        let dp = &h.data_points[0];
        assert_eq!(dp.count, 5);
        assert_eq!(dp.sum, Some(42.5));
        assert_eq!(dp.bucket_counts, vec![1, 2, 2]);
        assert_eq!(dp.explicit_bounds, vec![10.0, 25.0]);
        assert_eq!(dp.min, Some(1.0));
        assert_eq!(dp.max, Some(30.0));
        Ok(())
    }

    #[test]
    fn nested_array_and_kvlist_values_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
        let json = r#"{
          "resourceLogs": [{
            "scopeLogs": [{
              "logRecords": [{
                "body": {
                  "kvlistValue": {
                    "values": [{
                      "key": "tags",
                      "value": {
                        "arrayValue": {
                          "values": [
                            {"stringValue": "a"},
                            {"intValue": "2"}
                          ]
                        }
                      }
                    }]
                  }
                }
              }]
            }]
          }]
        }"#;
        let encoded = transcode_otlp_json_logs(json.as_bytes())?;
        let req = ExportLogsServiceRequest::decode(encoded)?;
        let body = req.resource_logs[0].scope_logs[0].log_records[0]
            .body
            .as_ref()
            .and_then(|v| v.value.as_ref())
            .ok_or("missing body")?;
        let AnyVal::KvlistValue(list) = body else {
            return Err("expected kvlist".into());
        };
        assert_eq!(list.values.len(), 1);
        assert_eq!(list.values[0].key, "tags");
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn invalid_inputs_are_rejected() {
        assert!(transcode_otlp_json_traces(b"").is_err());
        assert!(transcode_otlp_json_traces(b"[]").is_err());
        assert!(transcode_otlp_json_traces(b"{} trailing").is_err());
        assert!(
            transcode_otlp_json_traces(
                br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"abcd"}]}]}]}"#
            )
            .is_err()
        );
        assert!(
            transcode_otlp_json_traces(
                br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"kind":"SPAN_KIND_BOGUS"}]}]}]}"#
            )
            .is_err()
        );
        assert!(
            transcode_otlp_json_traces(
                br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"status":{"code":"BAD"}}]}]}]}"#
            )
            .is_err()
        );
        assert!(
            transcode_otlp_json_logs(
                br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"severityNumber":"NOPE"}]}]}]}"#
            )
            .is_err()
        );
        assert!(
            transcode_otlp_json_metrics(
                br#"{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"sum":{"aggregationTemporality":"BAD"}}]}]}]}"#
            )
            .is_err()
        );
        // Exercise all SpanKind, StatusCode, SeverityNumber, AggregationTemporality, float specials & base64 variants
        for sk in [
            "SPAN_KIND_UNSPECIFIED",
            "SPAN_KIND_INTERNAL",
            "SPAN_KIND_SERVER",
            "SPAN_KIND_CLIENT",
            "SPAN_KIND_PRODUCER",
            "SPAN_KIND_CONSUMER",
        ] {
            let p = format!(
                r#"{{"resourceSpans":[{{"schemaUrl":"https://otel","scopeSpans":[{{"schemaUrl":"https://s","spans":[{{"kind":"{sk}","status":{{"code":"STATUS_CODE_OK","message":"ok"}}}}]}}]}}]}}"#
            );
            assert!(transcode_otlp_json_traces(p.as_bytes()).is_ok());
        }
        assert!(transcode_otlp_json_traces(br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"status":{"code":"STATUS_CODE_UNSET"}}]}]}]}"#).is_ok());
        for sev in [
            "SEVERITY_NUMBER_UNSPECIFIED",
            "SEVERITY_NUMBER_TRACE",
            "SEVERITY_NUMBER_TRACE2",
            "SEVERITY_NUMBER_TRACE3",
            "SEVERITY_NUMBER_TRACE4",
            "SEVERITY_NUMBER_DEBUG",
            "SEVERITY_NUMBER_DEBUG2",
            "SEVERITY_NUMBER_DEBUG3",
            "SEVERITY_NUMBER_DEBUG4",
            "SEVERITY_NUMBER_INFO",
            "SEVERITY_NUMBER_INFO2",
            "SEVERITY_NUMBER_INFO3",
            "SEVERITY_NUMBER_INFO4",
            "SEVERITY_NUMBER_WARN",
            "SEVERITY_NUMBER_WARN2",
            "SEVERITY_NUMBER_WARN3",
            "SEVERITY_NUMBER_WARN4",
            "SEVERITY_NUMBER_ERROR",
            "SEVERITY_NUMBER_ERROR2",
            "SEVERITY_NUMBER_ERROR3",
            "SEVERITY_NUMBER_ERROR4",
            "SEVERITY_NUMBER_FATAL",
            "SEVERITY_NUMBER_FATAL2",
            "SEVERITY_NUMBER_FATAL3",
            "SEVERITY_NUMBER_FATAL4",
        ] {
            let p = format!(
                r#"{{"resourceLogs":[{{"scopeLogs":[{{"logRecords":[{{"severityNumber":"{sev}","body":{{"bytesValue":"aGVsbG8="}}}}]}}]}}]}}"#
            );
            assert!(transcode_otlp_json_logs(p.as_bytes()).is_ok());
        }
        assert!(
            transcode_otlp_json_logs(
                br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"severityNumber":99}]}]}]}"#
            )
            .is_err()
        );
        assert!(transcode_otlp_json_logs(br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"bytesValue":"==="}}]}]}]}"#).is_ok());
        assert!(transcode_otlp_json_logs(br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"bytesValue":"ab=c"}}]}]}]}"#).is_err());
        assert!(transcode_otlp_json_logs(br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"bytesValue":"@@!!"}}]}]}]}"#).is_err());
        for agg in [
            "AGGREGATION_TEMPORALITY_UNSPECIFIED",
            "AGGREGATION_TEMPORALITY_DELTA",
            "AGGREGATION_TEMPORALITY_CUMULATIVE",
        ] {
            let p = format!(
                r#"{{"resourceMetrics":[{{"schemaUrl":"u","scopeMetrics":[{{"schemaUrl":"u2","metrics":[{{"name":"m","sum":{{"aggregationTemporality":"{agg}","isMonotonic":false,"dataPoints":[{{"asDouble":"NaN"}},{{"asDouble":"Infinity"}},{{"asDouble":"-Infinity"}}]}}}},{{"name":"s","summary":{{"dataPoints":[{{"count":"2","sum":3.5,"quantileValues":[{{"quantile":0.5,"value":1.5}}]}}]}}}}]}}]}}]}}"#
            );
            assert!(transcode_otlp_json_metrics(p.as_bytes()).is_ok());
        }
        assert!(transcode_otlp_json_logs(br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"boolValue":"notbool"}}]}]}]}"#).is_err());
        assert!(transcode_otlp_json_logs(br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"doubleValue":"notf64"}}]}]}]}"#).is_err());
        assert!(transcode_otlp_json_logs(br#"{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"body":{"intValue":"noti64"}}]}]}]}"#).is_err());

        // Exercise droppedAttributesCount, flags, eventName, schemaUrl, Scope attributes & malformed containers
        let rich_trace = br#"{"resourceSpans":[{"resource":{"droppedAttributesCount":2,"attributes":[{"key":"svc","value":{"stringValue":"a"}}]},"scopeSpans":[{"scope":{"name":"sc","version":"1","droppedAttributesCount":1,"attributes":[{"key":"k","value":{"intValue":"5"}}]},"spans":[{"name":"op","droppedAttributesCount":3,"flags":1,"status":{"code":"STATUS_CODE_OK","message":"m"}}]}]}]}"#;
        assert!(transcode_otlp_json_traces(rich_trace).is_ok());

        let rich_log = br#"{"resourceLogs":[{"schemaUrl":"https://rl","resource":{"droppedAttributesCount":1},"scopeLogs":[{"schemaUrl":"https://sl","scope":{"name":"ls","version":"2","attributes":[{"key":"env","value":{"boolValue":true}}]},"logRecords":[{"timeUnixNano":"10","observedTimeUnixNano":"11","severityNumber":9,"severityText":"INFO","droppedAttributesCount":2,"flags":1,"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","eventName":"auth.ok","body":{"stringValue":"hi"}}]}]}]}"#;
        assert!(transcode_otlp_json_logs(rich_log).is_ok());

        let rich_met = br#"{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"g","gauge":{"dataPoints":[{"asInt":"7","flags":1}]}},{"name":"h","histogram":{"aggregationTemporality":"AGGREGATION_TEMPORALITY_DELTA","dataPoints":[{"startTimeUnixNano":"1","timeUnixNano":"2","count":"3","sum":6.0,"bucketCounts":["1","2"],"explicitBounds":[1.0,5.0],"flags":1,"min":0.5,"max":4.5,"attributes":[{"key":"r","value":{"stringValue":"us"}}]}]}}]}]}]}"#;
        assert!(transcode_otlp_json_metrics(rich_met).is_ok());

        assert!(transcode_otlp_json_traces(br#"{"resourceSpans":"not-arr"}"#).is_err());
        assert!(transcode_otlp_json_logs(br#"{"resourceLogs":[123]}"#).is_err());
        assert!(
            transcode_otlp_json_metrics(
                br#"{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":123}]}]}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn exceptions_and_links_of_spans_are_kept() -> Result<(), Box<dyn std::error::Error>> {
        let trace = "0102030405060708090a0b0c0d0e0f10";
        let span = "1112131415161718";
        let json = format!(
            r#"{{"resourceSpans":[{{"resource":null,"scopeSpans":[{{"schemaUrl":null,"spans":[{{
              "traceId":"{trace}","spanId":"{span}","parentSpanId":null,"name":"pay","status":null,
              "events":[{{"timeUnixNano":"5","name":"exception","droppedAttributesCount":1,
                "attributes":[{{"key":"exception.type","value":{{"stringValue":"Timeout"}}}}]}}],
              "droppedEventsCount":2,
              "links":[{{"traceId":"{trace}","spanId":"{span}","traceState":"a=b","flags":1,
                "attributes":[{{"key":"why","value":null}}],"droppedAttributesCount":4}}],
              "droppedLinksCount":3}}]}}]}}]}}"#
        );
        let wire = transcode_otlp_json_traces(json.as_bytes())?;
        let request = ExportTraceServiceRequest::decode(wire)?;
        let found = &request.resource_spans[0].scope_spans[0].spans[0];
        assert!(found.parent_span_id.is_empty() && found.status.is_none());
        let (event, link) = (&found.events[0], &found.links[0]);
        assert_eq!(
            (event.time_unix_nano, event.name.as_str()),
            (5, "exception")
        );
        assert_eq!(event.attributes[0].key, "exception.type");
        assert_eq!(event.dropped_attributes_count, 1);
        assert_eq!(
            (&link.trace_id, &link.span_id),
            (&found.trace_id, &found.span_id)
        );
        assert_eq!((link.trace_state.as_str(), link.flags), ("a=b", 1));
        assert_eq!(
            (
                link.attributes[0].key.as_str(),
                link.dropped_attributes_count
            ),
            ("why", 4)
        );
        assert_eq!(
            (found.dropped_events_count, found.dropped_links_count),
            (2, 3)
        );

        Ok(())
    }

    #[test]
    #[allow(clippy::float_cmp)]
    fn examples_and_all_kinds_of_metrics_are_kept() -> Result<(), Box<dyn std::error::Error>> {
        let trace = "0102030405060708090a0b0c0d0e0f10";
        let span = "1112131415161718";
        let exemplar = format!(
            r#"{{"timeUnixNano":"6","asDouble":0.5,"traceId":"{trace}","spanId":"{span}",
              "filteredAttributes":[{{"key":"user","value":{{"intValue":"7"}}}}]}}"#
        );
        let json = format!(
            r#"{{"resourceMetrics":[{{"scopeMetrics":[{{"metrics":[
              {{"name":"g","gauge":{{"dataPoints":[{{"asInt":"1","exemplars":[{exemplar}]}}]}}}},
              {{"name":"h","histogram":{{"dataPoints":[{{"count":"1","exemplars":[{exemplar}]}}]}}}},
              {{"name":"e","exponentialHistogram":{{"aggregationTemporality":1,"dataPoints":[{{
                "startTimeUnixNano":"1","timeUnixNano":"2","count":"9","sum":4.5,"scale":-2,
                "zeroCount":"3","positive":{{"offset":-1,"bucketCounts":["1","300"]}},
                "negative":{{"offset":2,"bucketCounts":[4]}},"flags":1,"exemplars":[{exemplar}],
                "min":0.1,"max":2,"zeroThreshold":0.01,
                "attributes":[{{"key":"k","value":{{"stringValue":"v"}}}}]}}]}}}},
              {{"name":"s","summary":{{"dataPoints":[{{"startTimeUnixNano":"1","timeUnixNano":"2",
                "count":"9","sum":4.5,"quantileValues":[{{"quantile":0.99,"value":1.5}}],"flags":1,
                "attributes":[{{"key":"k","value":{{"stringValue":"v"}}}}]}}]}}}}
            ]}}]}}]}}"#
        );
        let wire = transcode_otlp_json_metrics(json.as_bytes())?;
        let request = ExportMetricsServiceRequest::decode(wire)?;
        let metrics = &request.resource_metrics[0].scope_metrics[0].metrics;
        let data = metrics.iter().filter_map(|metric| metric.data.as_ref());
        let [
            Data::Gauge(gauge),
            Data::Histogram(histogram),
            Data::ExponentialHistogram(powers),
            Data::Summary(summary),
        ] = data.collect::<Vec<_>>()[..]
        else {
            return Err("a metric is missing".into());
        };
        let power = &powers.data_points[0];
        for exemplar in [
            &gauge.data_points[0].exemplars[0],
            &histogram.data_points[0].exemplars[0],
            &power.exemplars[0],
        ] {
            assert_eq!(exemplar.time_unix_nano, 6);
            assert_eq!((exemplar.trace_id.len(), exemplar.span_id.len()), (16, 8));
            assert_eq!(exemplar.filtered_attributes[0].key, "user");
            assert!(exemplar.value.is_some());
        }
        assert_eq!(powers.aggregation_temporality, 1);
        assert_eq!((power.count, power.zero_count, power.scale), (9, 3, -2));
        assert_eq!((power.start_time_unix_nano, power.time_unix_nano), (1, 2));
        assert_eq!(
            (power.sum, power.min, power.max),
            (Some(4.5), Some(0.1), Some(2.0))
        );
        assert_eq!((power.flags, power.attributes.len()), (1, 1));
        let buckets = |of: &Option<_>| {
            let of: &exponential_histogram_data_point::Buckets = of.as_ref().expect("buckets");
            (of.offset, of.bucket_counts.clone())
        };
        assert_eq!(buckets(&power.positive), (-1, vec![1, 300]));
        assert_eq!(buckets(&power.negative), (2, vec![4]));
        let point = &summary.data_points[0];
        assert_eq!(
            (point.count, point.flags, point.attributes.len()),
            (9, 1, 1)
        );
        assert_eq!((point.start_time_unix_nano, point.time_unix_nano), (1, 2));
        let quantile = &point.quantile_values[0];
        assert_eq!(
            [point.sum, quantile.quantile, quantile.value],
            [4.5, 0.99, 1.5]
        );
        Ok(())
    }
}
