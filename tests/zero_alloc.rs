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

    let mut emitted = 0u64;
    let mut on_emit = |_: hallow::arena::KeptSpan<'_>| emitted += 1;
    let mut before_arena = 0;
    // (the first request brings a resource that is new, and that is kept)
    for now in [1_000_000_000, 2_000_000_000] {
        before_arena = ALLOC_COUNT.load(Ordering::SeqCst);
        arena.begin_wire_batch();
        let _ = scan_export_trace_request(&wire_bytes, |span| {
            arena.ingest_span(&span, now, &mut on_emit);
        })
        .unwrap();
        arena.end_wire_batch();
        arena.tick(now + 500_000_000, &mut on_emit);
    }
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

    // Also prove EventTape steady-state reuse + JSON / Syslog / CEF / KV parsing perform ZERO heap allocs!
    let mut tape = hallow::tape::EventTape::with_capacity(64 * 1024, 512, 32);
    let mut out_buf = Vec::with_capacity(4096);
    let json_sample = br#"{"service":"checkout","http":{"method":"POST","status":200},"ok":true}"#;
    let syslog_sample =
        br#"<165>1 2026-12-23T19:14:53.123Z web-01 nginx 4211 ID47 [meta env="prod"] request ok"#;
    let cef_sample = b"CEF:0|Vendor|App|1.0|100|Login|5|src=10.0.0.1 dst=10.0.0.2 msg=ok";

    let before_tape = ALLOC_COUNT.load(Ordering::SeqCst);
    for _ in 0..8 {
        tape.clear();
        out_buf.clear();
        let e0 = tape.push_event(hallow::tape::EventKind::Log, 0, 9, b"svc", b"");
        let _ = hallow::tape::parse_json_into(&mut tape, e0, json_sample).unwrap();
        tape.serialize_json_into(e0, &mut out_buf);

        let e1 = tape.push_event(hallow::tape::EventKind::Log, 0, 9, b"", b"");
        let _ = hallow::tape::parse_syslog_into(&mut tape, e1, syslog_sample, 2026).unwrap();

        let e2 = tape.push_event(hallow::tape::EventKind::Log, 0, 9, b"", b"");
        let _ = hallow::tape::parse_cef_into(&mut tape, e2, cef_sample).unwrap();
    }
    let after_tape = ALLOC_COUNT.load(Ordering::SeqCst);
    assert!(!out_buf.is_empty());
    assert_eq!(
        after_tape - before_tape,
        0,
        "EventTape steady-state JSON/Syslog/CEF parsing allocated {} time(s)!",
        after_tape - before_tape
    );

    // Also prove single-pass PII firewall clean fast-path AND FF1 format-preserving encryption perform 0 allocs!
    let pii_fw = hallow::pii::PiiFirewall::compile(&hallow::pii::PiiConfig {
        enabled: true,
        default_action: hallow::pii::PiiAction::Ff1Encrypt,
        ff1_key_hex: "2B7E151628AED2A6ABF7158809CF4F3C".to_owned(),
        ..Default::default()
    })
    .unwrap();
    let mut pii_cache = pii_fw.new_cache();
    let clean_msg = b"POST /v1/checkout status=200 duration_ms=14 region=us-east-1";
    let pan_msg = b"card=4111-1111-1111-1111 status=authorized";
    // One warmup pass populates the lazy DFA state cache (steady-state production behavior).
    let _ = pii_fw.redact_slice_cached(clean_msg, &mut pii_cache);
    let _ = pii_fw.redact_slice_cached(pan_msg, &mut pii_cache);

    let before_pii = ALLOC_COUNT.load(Ordering::SeqCst);
    for _ in 0..8 {
        assert!(matches!(
            pii_fw.redact_slice_cached(clean_msg, &mut pii_cache),
            hallow::pii::RedactOutcome::Clean(_)
        ));
        assert!(matches!(
            pii_fw.redact_slice_cached(pan_msg, &mut pii_cache),
            hallow::pii::RedactOutcome::Redacted { matches: 1 }
        ));
    }
    let after_pii = ALLOC_COUNT.load(Ordering::SeqCst);
    assert_eq!(
        after_pii - before_pii,
        0,
        "PiiFirewall clean pass-through + NIST FF1 redaction allocated {} time(s)!",
        after_pii - before_pii
    );

    // Also prove CSV lookup + Threat-Intel IOC CIDR & domain lookup perform ZERO heap allocs!
    let csv_tbl = hallow::lookup::CsvLookupTable::from_csv_bytes(
        "hosts",
        b"host,env,tier\nweb-01,prod,1\nweb-02,staging,2\n",
        "host",
        b',',
    )
    .unwrap();
    let ioc_tbl = hallow::lookup::IocTable::from_feed_bytes(
        b"198.51.100.0/24,high,c2\nevil.example.com,critical,phishing\n",
    );
    let before_lookup = ALLOC_COUNT.load(Ordering::SeqCst);
    for _ in 0..8 {
        assert!(csv_tbl.find_row(b"web-01").is_some());
        assert!(ioc_tbl.match_indicator(b"198.51.100.42").is_some());
        assert!(ioc_tbl.match_indicator(b"sub.evil.example.com").is_some());
    }
    let after_lookup = ALLOC_COUNT.load(Ordering::SeqCst);
    assert_eq!(
        after_lookup - before_lookup,
        0,
        "CsvLookupTable + IocTable lookups allocated {} time(s)!",
        after_lookup - before_lookup
    );

    // Also prove full compiled PipelineEngine VM (JSON parse + PII FF1 + CSV + IOC + OCSF + serialize)
    // performs ZERO heap allocations in steady state!
    let mut lookups_reg = hallow::lookup::LookupRegistry::default();
    lookups_reg.csv_tables.insert("hosts".to_owned(), csv_tbl);
    lookups_reg.ioc_tables.insert("threat".to_owned(), ioc_tbl);
    let pipe_cfg: hallow::pipeline::PipelinesConfig = toml::from_str(
        r#"
        enabled = true
        [[routes]]
        name = "sec"
        filter = 'service == "edge" && severity >= 9'
        pipeline = "sec-pipe"
        [[pipelines]]
        name = "sec-pipe"
        steps = [
          { type = "parse_json" },
          { type = "redact_pii" },
          { type = "enrich_csv", table = "hosts", match_field = "host", prefix = "asset." },
          { type = "enrich_ioc", table = "threat", field = "src_ip" },
          { type = "normalize_schema", schema = "ocsf" },
          { type = "serialize_json" }
        ]
        "#,
    )
    .unwrap();
    let pipe_engine = hallow::pipeline::PipelineEngine::compile(&pipe_cfg).unwrap();
    let mut vm_state = hallow::pipeline::PipelineVmState::new(&pipe_engine, Some(&pii_fw));
    let pipe_body =
        br#"{"host":"web-01","src_ip":"198.51.100.7","card":"4111-1111-1111-1111","status":200}"#;
    // 1-event warmup for lazy regex DFA cache
    tape.clear();
    let warm_ev = tape.push_event(hallow::tape::EventKind::Log, 0, 9, b"edge", pipe_body);
    let _ = pipe_engine.execute_event(
        &mut tape,
        warm_ev,
        &mut vm_state,
        Some(&pii_fw),
        Some(&lookups_reg),
        1_000,
    );

    let before_pipe = ALLOC_COUNT.load(Ordering::SeqCst);
    for _ in 0..8 {
        tape.clear();
        let ev = tape.push_event(hallow::tape::EventKind::Log, 0, 9, b"edge", pipe_body);
        let outcome = pipe_engine.execute_event(
            &mut tape,
            ev,
            &mut vm_state,
            Some(&pii_fw),
            Some(&lookups_reg),
            1_000,
        );
        assert!(!outcome.dropped && outcome.matched_any_route);
    }
    let after_pipe = ALLOC_COUNT.load(Ordering::SeqCst);
    assert_eq!(
        after_pipe - before_pipe,
        0,
        "Full PipelineEngine VM (JSON+PII+CSV+IOC+OCSF+Serialize) allocated {} time(s)!",
        after_pipe - before_pipe
    );
}
