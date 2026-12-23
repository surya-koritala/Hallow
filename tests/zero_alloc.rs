//! Proves `hallow::wire::scan_export_trace_request` performs ZERO heap allocations
//! on the hot path using a counting global allocator wrapper.

#![allow(unsafe_code, clippy::too_many_lines)]

use hallow::wire::scan_export_trace_request;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, InstrumentationScope, KeyValue, any_value::Value,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use prost::Message;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

#[test]
fn hot_path_wire_scan_performs_zero_heap_allocations() {
    let mut spans = Vec::with_capacity(64);
    for i in 0u8..64 {
        spans.push(Span {
            trace_id: [i.wrapping_add(1); 16].to_vec(),
            span_id: [i.wrapping_add(1); 8].to_vec(),
            trace_state: String::new(),
            parent_span_id: vec![],
            flags: 1,
            name: format!("GET /items/{i}"),
            kind: 2,
            start_time_unix_nano: 1_000_000,
            end_time_unix_nano: 2_500_000,
            attributes: vec![KeyValue {
                key: "http.response.status_code".to_owned(),
                value: Some(AnyValue {
                    value: Some(Value::IntValue(if i % 10 == 0 { 500 } else { 200 })),
                }),
                ..Default::default()
            }],
            dropped_attributes_count: 0,
            events: vec![],
            dropped_events_count: 0,
            links: vec![],
            dropped_links_count: 0,
            status: Some(Status {
                message: String::new(),
                code: if i % 10 == 0 { 2 } else { 1 },
            }),
        });
    }

    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![KeyValue {
                    key: "service.name".to_owned(),
                    value: Some(AnyValue {
                        value: Some(Value::StringValue("checkout".to_owned())),
                    }),
                    ..Default::default()
                }],
                dropped_attributes_count: 0,
                entity_refs: vec![],
            }),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope {
                    name: "otel-rust".to_owned(),
                    version: "0.1".to_owned(),
                    attributes: vec![],
                    dropped_attributes_count: 0,
                }),
                spans,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };
    let wire_bytes = req.encode_to_vec();

    // Measure allocations strictly inside scan_export_trace_request.
    let before = ALLOC_COUNT.load(Ordering::SeqCst);
    let mut errors = 0u64;
    let stats = scan_export_trace_request(&wire_bytes, |span| {
        if span.status_code == 2 || span.http_status_code.is_some_and(|c| c >= 500) {
            errors += 1;
        }
    })
    .unwrap();
    let after = ALLOC_COUNT.load(Ordering::SeqCst);

    assert_eq!(stats.spans_scanned, 64);
    assert_eq!(errors, 7);
    assert_eq!(
        after - before,
        0,
        "wire scanner allocated {} time(s) on hot path!",
        after - before
    );

    // Also prove TraceArena::ingest_span + TraceArena::tick perform ZERO heap allocations after init!
    let a_cfg = hallow::config::ArenaConfig {
        max_trace_mem: hallow::config::ByteSize::bytes(16 * 1024 * 1024),
        decision_wait: hallow::config::HumanDuration::from_duration(
            std::time::Duration::from_millis(100),
        ),
        ..Default::default()
    };
    let s_cfg = hallow::config::SamplingConfig {
        target_traces_per_sec: 500,
        ..Default::default()
    };
    let mut arena = hallow::arena::TraceArena::new(&a_cfg, &s_cfg);

    let before_arena = ALLOC_COUNT.load(Ordering::SeqCst);
    let mut emitted = 0u64;
    let mut on_emit = |_: hallow::arena::KeptSpan<'_>| emitted += 1;
    arena.begin_wire_batch();
    let _ = scan_export_trace_request(&wire_bytes, |span| {
        arena.ingest_span(&span, 1_000_000_000, &mut on_emit);
    })
    .unwrap();
    arena.end_wire_batch();
    arena.tick(1_500_000_000, &mut on_emit);
    let after_arena = ALLOC_COUNT.load(Ordering::SeqCst);

    assert!(emitted >= 7);
    assert_eq!(
        after_arena - before_arena,
        0,
        "wire scan + adaptive sampler + arena ingest/tick allocated {} time(s) on hot path!",
        after_arena - before_arena
    );

    // Also prove OTLP Metrics wire scan + clean CardinalityFirewall pass-through do ZERO heap allocs!
    let clean_attrs: [(&[u8], &[u8]); 3] = [
        (b"env", b"prod"),
        (b"route", b"/v1/pay"),
        (b"status", b"200"),
    ];
    let dps: Vec<hallow::cardinality::SyntheticDataPoint<'_>> =
        (0..64).map(|i| (clean_attrs.as_slice(), i)).collect();
    let metrics_wire = hallow::cardinality::encode_synthetic_metrics_batch(
        b"checkout",
        b"http.server.requests",
        &dps,
    );
    let firewall = hallow::cardinality::CardinalityFirewall::new(
        &hallow::config::CardinalityConfig::default(),
    );

    let before_metrics = ALLOC_COUNT.load(Ordering::SeqCst);
    let mut attrs = 0u64;
    let mstats = hallow::wire::scan_export_metrics_request(&metrics_wire, |_| {
        attrs += 1;
    })
    .unwrap();
    let forwarded = firewall
        .process_otlp_metrics(&metrics_wire, 1_700_000_000)
        .unwrap();
    let after_metrics = ALLOC_COUNT.load(Ordering::SeqCst);

    assert_eq!(mstats.datapoints_scanned, 64);
    assert_eq!(attrs, 192);
    assert!(matches!(forwarded, std::borrow::Cow::Borrowed(_)));
    assert_eq!(
        after_metrics - before_metrics,
        0,
        "metrics wire scan + clean CardinalityFirewall allocated {} time(s) on hot path!",
        after_metrics - before_metrics
    );

    // Also prove OTLP Logs wire scan + SIMD memchr tokenizer perform ZERO heap allocations!
    let log_bodies: [&[u8]; 4] = [
        b"2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id=98234 ip=10.0.14.22:5432 latency=5002ms",
        b"2026-12-23T05:14:54Z WARN retry attempt=3 req=550e8400-e29b-41d4-a716-446655440000",
        b"INFO request completed status=200 duration=14ms bytes=4096",
        b"ERROR upstream_reset host=2001:db8::1 ptr=0x7ffee123 hash=deadbeef01",
    ];
    let logs_wire =
        hallow::logs::encode_synthetic_logs_batch(b"checkout", 17, b"ERROR", &log_bodies);

    let before_logs = ALLOC_COUNT.load(Ordering::SeqCst);
    let mut tok_total = 0usize;
    let lstats = hallow::wire::scan_export_logs_request(&logs_wire, |view| {
        let tok = hallow::logs::tokenize_log_body(view.body);
        tok_total += tok.len();
    })
    .unwrap();
    let after_logs = ALLOC_COUNT.load(Ordering::SeqCst);

    assert_eq!(lstats.logs_scanned, 4);
    assert!(tok_total >= 20);
    assert_eq!(
        after_logs - before_logs,
        0,
        "logs wire scan + SIMD memchr tokenizer allocated {} time(s) on hot path!",
        after_logs - before_logs
    );
}
