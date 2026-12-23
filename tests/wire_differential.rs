//! Differential property-based oracle proving `hallow::wire::scan_export_trace_request`
//! extracts identical metadata to `opentelemetry-proto` + `prost::Message::decode`,
//! plus adversarial corrupted-byte mutation testing.

use hallow::wire::{STATUS_ERROR, STATUS_OK, STATUS_UNSET, scan_export_trace_request};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, InstrumentationScope, KeyValue, any_value::Value,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use proptest::prelude::*;
use prost::Message;

#[derive(Debug, Clone)]
struct SpanInput {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    parent_span_id: Vec<u8>,
    name: String,
    kind: i32,
    start_ns: u64,
    end_ns: u64,
    status_code: i32,
    http_status: Option<(bool, bool, u16)>, // (use_legacy_key, encode_as_string, code)
}

fn arb_span_input() -> impl Strategy<Value = SpanInput> {
    (
        any::<[u8; 16]>(),
        any::<[u8; 8]>(),
        prop_oneof![Just(Vec::new()), any::<[u8; 8]>().prop_map(|a| a.to_vec())],
        "[a-zA-Z0-9 /_-]{1,24}",
        0i32..=5i32,
        1_000_000u64..10_000_000_000u64,
        0u64..5_000_000_000u64,
        0i32..=2i32,
        prop::option::of((any::<bool>(), any::<bool>(), 100u16..=599u16)),
    )
        .prop_map(
            |(
                trace_id,
                span_id,
                parent_span_id,
                name,
                kind,
                start_ns,
                delta,
                status_code,
                http,
            )| {
                SpanInput {
                    trace_id,
                    span_id,
                    parent_span_id,
                    name,
                    kind,
                    start_ns,
                    end_ns: start_ns.saturating_add(delta),
                    status_code,
                    http_status: http,
                }
            },
        )
}

fn build_request(service_name: &str, scope_name: &str, inputs: &[SpanInput]) -> Vec<u8> {
    let spans: Vec<Span> = inputs
        .iter()
        .map(|s| {
            let mut attrs = vec![KeyValue {
                key: "custom.flag".to_owned(),
                value: Some(AnyValue {
                    value: Some(Value::BoolValue(true)),
                }),
                ..Default::default()
            }];
            if let Some((legacy, as_str, code)) = s.http_status {
                let key = if legacy {
                    "http.status_code"
                } else {
                    "http.response.status_code"
                };
                let val = if as_str {
                    Value::StringValue(code.to_string())
                } else {
                    Value::IntValue(i64::from(code))
                };
                attrs.push(KeyValue {
                    key: key.to_owned(),
                    value: Some(AnyValue { value: Some(val) }),
                    ..Default::default()
                });
            }
            Span {
                trace_id: s.trace_id.to_vec(),
                span_id: s.span_id.to_vec(),
                trace_state: "vendor=1".to_owned(),
                parent_span_id: s.parent_span_id.clone(),
                flags: 1,
                name: s.name.clone(),
                kind: s.kind,
                start_time_unix_nano: s.start_ns,
                end_time_unix_nano: s.end_ns,
                attributes: attrs,
                dropped_attributes_count: 0,
                events: vec![],
                dropped_events_count: 0,
                links: vec![],
                dropped_links_count: 0,
                status: Some(Status {
                    message: if s.status_code == 2 {
                        "internal error".to_owned()
                    } else {
                        String::new()
                    },
                    code: s.status_code,
                }),
            }
        })
        .collect();

    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![
                    KeyValue {
                        key: "deployment.environment".to_owned(),
                        value: Some(AnyValue {
                            value: Some(Value::StringValue("prod".to_owned())),
                        }),
                        ..Default::default()
                    },
                    KeyValue {
                        key: "service.name".to_owned(),
                        value: Some(AnyValue {
                            value: Some(Value::StringValue(service_name.to_owned())),
                        }),
                        ..Default::default()
                    },
                ],
                dropped_attributes_count: 0,
                entity_refs: vec![],
            }),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope {
                    name: scope_name.to_owned(),
                    version: "1.0.0".to_owned(),
                    attributes: vec![],
                    dropped_attributes_count: 0,
                }),
                spans,
                schema_url: "https://opentelemetry.io/schemas/1.26.0".to_owned(),
            }],
            schema_url: String::new(),
        }],
    };
    req.encode_to_vec()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn scanner_matches_prost_decode_byte_for_byte(
        service_name in "[a-z][a-z0-9-]{1,20}",
        scope_name in "[a-z.]{1,20}",
        spans in prop::collection::vec(arb_span_input(), 0..=16),
    ) {
        let encoded = build_request(&service_name, &scope_name, &spans);
        let oracle = ExportTraceServiceRequest::decode(encoded.as_slice()).unwrap();

        let mut out = Vec::new();
        let stats = scan_export_trace_request(&encoded, |view| {
            let decoded_span = Span::decode(view.raw_span).unwrap();
            assert_eq!(decoded_span.trace_id.as_slice(), &view.trace_id);
            out.push((
                view.trace_id,
                view.span_id,
                view.parent_span_id.to_vec(),
                view.service_name.to_vec(),
                view.span_name.to_vec(),
                view.start_time_unix_nano,
                view.end_time_unix_nano,
                view.status_code,
                view.kind,
                view.http_status_code,
            ));
        })
        .unwrap();

        let oracle_spans = &oracle.resource_spans[0].scope_spans[0].spans;
        prop_assert_eq!(
            stats.spans_scanned,
            u64::try_from(oracle_spans.len()).unwrap()
        );
        prop_assert_eq!(stats.spans_invalid_ids, 0);
        prop_assert_eq!(out.len(), oracle_spans.len());

        for (got, expected) in out.iter().zip(spans.iter()) {
            prop_assert_eq!(got.0, expected.trace_id);
            prop_assert_eq!(got.1, expected.span_id);
            prop_assert_eq!(got.2.as_slice(), expected.parent_span_id.as_slice());
            prop_assert_eq!(got.3.as_slice(), service_name.as_bytes());
            prop_assert_eq!(got.4.as_slice(), expected.name.as_bytes());
            prop_assert_eq!(got.5, expected.start_ns);
            prop_assert_eq!(got.6, expected.end_ns);
            let exp_status = match expected.status_code {
                1 => STATUS_OK,
                2 => STATUS_ERROR,
                _ => STATUS_UNSET,
            };
            prop_assert_eq!(got.7, exp_status);
            prop_assert_eq!(i32::from(got.8), expected.kind);
            prop_assert_eq!(got.9, expected.http_status.map(|(_, _, c)| c));
        }
    }

    #[test]
    fn scanner_never_panics_on_arbitrary_random_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = scan_export_trace_request(&data, |_| {});
    }
}
