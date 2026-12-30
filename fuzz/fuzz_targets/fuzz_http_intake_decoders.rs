#![no_main]

use hallow::sources::decompress_http_body;
use hallow::sources::elastic::decode_elastic_bulk;
use hallow::sources::extra_protocols::decode_wef_xml_events;
use hallow::sources::http_intake::{
    decode_datadog_logs, decode_datadog_series, decode_splunk_hec_events, decode_splunk_hec_raw,
    decode_webhook_payload,
};
use hallow::sources::loki::{decode_loki_protobuf, decode_loki_push};
use libfuzzer_sys::fuzz_target;

const MAX_DECOMP: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    match sel % 11 {
        0 => {
            let _ = std::hint::black_box(decode_splunk_hec_events(payload, "hec"));
        }
        1 => {
            // Split optional query metadata on the first newline to fuzz both query & body.
            let (query, body) = match payload.iter().position(|&b| b == b'\n') {
                Some(idx) => (
                    std::str::from_utf8(&payload[..idx]).unwrap_or(""),
                    &payload[idx + 1..],
                ),
                None => ("host=h&source=s&sourcetype=st&index=idx", payload),
            };
            let _ = std::hint::black_box(decode_splunk_hec_raw(body, query, "hec-raw"));
        }
        2 => {
            let _ = std::hint::black_box(decode_datadog_logs(payload, "dd-logs"));
        }
        3 => {
            let _ = std::hint::black_box(decode_datadog_series(payload));
        }
        4 => {
            let _ = std::hint::black_box(decode_elastic_bulk(payload, "logs", "es-bulk"));
        }
        5 => {
            let _ = std::hint::black_box(decode_loki_push(payload, "loki"));
            let _ = std::hint::black_box(decode_loki_protobuf(payload, MAX_DECOMP, "loki"));
        }
        6 => {
            // Covers generic HTTP webhooks, CloudEvents, and Azure EventGrid JSON arrays.
            let _ = std::hint::black_box(decode_webhook_payload(payload, "webhook"));
        }
        7 => {
            let _ = std::hint::black_box(decode_wef_xml_events(payload, "wef"));
        }
        8 => {
            if let Ok(decompressed) = decompress_http_body("gzip", payload, MAX_DECOMP) {
                let _ = std::hint::black_box(decode_splunk_hec_events(&decompressed, "hec"));
                let _ = std::hint::black_box(decode_webhook_payload(&decompressed, "webhook"));
            }
        }
        9 => {
            if let Ok(decompressed) = decompress_http_body("zstd", payload, MAX_DECOMP) {
                let _ = std::hint::black_box(decode_datadog_logs(&decompressed, "dd-logs"));
                let _ = std::hint::black_box(decode_loki_push(&decompressed, "loki"));
            }
        }
        _ => {
            if let Ok(decompressed) = decompress_http_body("deflate", payload, MAX_DECOMP) {
                let _ = std::hint::black_box(decode_elastic_bulk(&decompressed, "logs", "es"));
            }
        }
    }
});
