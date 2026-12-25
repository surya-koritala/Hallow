#![no_main]

use hallow::avro::{AvroSchema, parse_confluent_wire_header};
use hallow::otlp_json::{
    transcode_otlp_json_logs, transcode_otlp_json_metrics, transcode_otlp_json_traces,
};
use hallow::tape::{EventKind, EventTape};
use hallow::wire::{
    scan_export_logs_request, scan_export_metrics_request, scan_export_trace_request,
};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static RICH_AVRO_SCHEMA: LazyLock<AvroSchema> = LazyLock::new(|| {
    const SCHEMA_JSON: &[u8] = br#"{
        "type": "record",
        "name": "FuzzEvent",
        "namespace": "io.hallow",
        "fields": [
            {"name": "ok", "type": "boolean"},
            {"name": "code", "type": "int"},
            {"name": "ts", "type": "long"},
            {"name": "ratio", "type": "float"},
            {"name": "score", "type": "double"},
            {"name": "raw", "type": "bytes"},
            {"name": "msg", "type": "string"},
            {"name": "sev", "type": {"type": "enum", "name": "Sev", "symbols": ["DEBUG", "INFO", "WARN", "ERROR"]}},
            {"name": "id4", "type": {"type": "fixed", "name": "Id4", "size": 4}},
            {"name": "tags", "type": {"type": "array", "items": "string"}},
            {"name": "attrs", "type": {"type": "map", "values": ["null", "string", "long"]}},
            {"name": "opt_note", "type": ["null", "string"]}
        ]
    }"#;
    AvroSchema::parse_json(SCHEMA_JSON).expect("static avro schema parses")
});

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    match sel % 6 {
        0 => {
            if let Ok(wire) = transcode_otlp_json_traces(payload) {
                let _ = scan_export_trace_request(&wire, |span| {
                    std::hint::black_box(span.trace_id);
                });
            }
        }
        1 => {
            if let Ok(wire) = transcode_otlp_json_logs(payload) {
                let _ = scan_export_logs_request(&wire, |log| {
                    std::hint::black_box(log.body.len());
                });
            }
        }
        2 => {
            if let Ok(wire) = transcode_otlp_json_metrics(payload) {
                let _ = scan_export_metrics_request(&wire, |lbl| {
                    std::hint::black_box(lbl.label_key_hash);
                });
            }
        }
        3 => {
            // Untrusted Avro JSON schema parser + binary decoding against the parsed schema.
            let (schema_bytes, bin_bytes) = match payload.iter().position(|&b| b == 0) {
                Some(idx) => (&payload[..idx], &payload[idx + 1..]),
                None => (payload, &[][..]),
            };
            if let Ok(schema) = AvroSchema::parse_json(schema_bytes) {
                let _ = std::hint::black_box(schema.decode_to_json(bin_bytes));
                let mut tape = EventTape::with_capacity(2048, 32, 2);
                let ev = tape.push_event(EventKind::Log, 0, 9, b"avro", b"");
                let _ = std::hint::black_box(schema.decode_into_tape(bin_bytes, &mut tape, ev));
            }
        }
        4 => {
            // Direct binary Avro decoding against a rich composite schema.
            let body = parse_confluent_wire_header(payload).map_or(payload, |(id, rest)| {
                std::hint::black_box(id);
                rest
            });
            let _ = std::hint::black_box(RICH_AVRO_SCHEMA.decode_to_json(body));
            let mut tape = EventTape::with_capacity(2048, 32, 2);
            let ev = tape.push_event(EventKind::Log, 0, 9, b"avro", b"");
            let _ = std::hint::black_box(RICH_AVRO_SCHEMA.decode_into_tape(body, &mut tape, ev));
        }
        _ => {
            // Confluent 5-byte wire header framing + arbitrary schema parse.
            if let Some((schema_id, body)) = parse_confluent_wire_header(payload) {
                std::hint::black_box(schema_id);
                let _ = std::hint::black_box(RICH_AVRO_SCHEMA.decode_to_json(body));
            }
        }
    }
});
