//! A log while the steps of its type run on it.

use super::grok::current_utc_epoch_ms;
use super::values::{normalize_status_str, parse_value_to_epoch_ms, strip_json_nulls};
use serde_json::{Map, Value};

/// Structured result of executing a compiled log type pipeline on one raw log record.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedLogEvent {
    pub message: String,
    pub timestamp_ms: Option<i64>,
    pub status: Option<String>,
    pub service: Option<String>,
    pub trace_id: Option<String>,
    pub span_id: Option<String>,
    pub tags: Vec<String>,
    pub custom: Map<String, Value>,
    /// True if at least one grok rule matched or a structured JSON body produced mapped fields.
    pub matched: bool,
}

impl ParsedLogEvent {
    /// Construct a fresh event seeded with raw `message` using the current UTC time.
    #[must_use]
    pub fn new(raw_message: &str) -> Self {
        Self::new_at(raw_message, current_utc_epoch_ms())
    }

    /// Construct a fresh event seeded with raw `message` and explicit receive time (`received_ms`).
    ///
    /// If `message` is a JSON object (`{...}`), its fields are parsed into `custom` up front
    /// (matching Datadog log ingestion semantics).
    #[must_use]
    pub fn new_at(raw_message: &str, received_ms: i64) -> Self {
        let mut custom = Map::new();
        let mut message = raw_message.to_owned();
        let mut status = None;
        let mut service = None;
        let mut timestamp_ms = None;
        let trimmed = raw_message.trim();
        if trimmed.starts_with('{')
            && trimmed.ends_with('}')
            && let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(trimmed)
        {
            if let Some(Value::String(m)) = obj.get("message") {
                message.clone_from(m);
                obj.remove("message");
            }
            if let Some(Value::String(s)) = obj.get("status") {
                status = Some(normalize_status_str(s));
            }
            if let Some(Value::String(s)) = obj.get("service") {
                service = Some(s.clone());
            }
            if let Some(ts) = obj
                .get("timestamp")
                .and_then(|v| parse_value_to_epoch_ms(v, received_ms))
            {
                timestamp_ms = Some(ts);
            }
            strip_json_nulls(&mut obj);
            custom = obj;
        }
        Self {
            message,
            timestamp_ms,
            status,
            service,
            trace_id: None,
            span_id: None,
            tags: Vec::new(),
            custom,
            matched: false,
        }
    }

    /// Map Datadog canonical status string to OTLP severity number (`1..=24`).
    #[must_use]
    pub fn otlp_severity(&self) -> Option<u8> {
        let s = self.status.as_deref()?;
        Some(match s {
            "debug" | "trace" => 5,
            "notice" => 10,
            "warn" | "warning" => 13,
            "error" | "err" => 17,
            "crit" | "critical" => 21,
            "alert" => 22,
            "emerg" | "emergency" | "fatal" => 23,
            _ => 9,
        })
    }
}
