//! Dedicated zero-allocation hot-path verification suite.
//!
//! Uses a custom `#[global_allocator]` counting wrapper ([`CountingAllocator`]) and runs
//! deterministic sequential phases inside a single test entry point so parallel `libtest`
//! harness threads never pollute global allocation counters.

#![allow(unsafe_code, clippy::too_many_lines, clippy::unwrap_used)]

use hallow::cardinality::{
    CardinalityFirewall, SyntheticDataPoint, encode_synthetic_metrics_batch,
};
use hallow::config::{CardinalityConfig, HumanDuration, LogsConfig};
use hallow::expr::CompiledExpr;
use hallow::k8s_enrich::{CloudMetaConfig, CloudMetadata, K8sPodIndex};
use hallow::logs::{DrainLogFolder, encode_synthetic_logs_batch, tokenize_log_body};
use hallow::lookup::{CsvLookupTable, IocTable, LookupRegistry};
use hallow::pii::{PiiAction, PiiConfig, PiiFirewall, RedactOutcome};
use hallow::pipeline::{PipelineEngine, PipelineVmState, PipelinesConfig};
use hallow::tape::{
    EventKind, EventTape, parse_cef_into, parse_json_into, parse_kv_into, parse_syslog_into,
};
use hallow::wire::scan_export_logs_request;
use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

struct CountingAllocator;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

/// Measure exact heap `(alloc_calls, alloc_bytes)` incurred synchronously by `f`.
fn measure_allocs<T, F: FnOnce() -> T>(f: F) -> (T, usize, usize) {
    let calls_before = ALLOC_COUNT.load(Ordering::SeqCst);
    let bytes_before = ALLOC_BYTES.load(Ordering::SeqCst);
    let result = f();
    let calls_after = ALLOC_COUNT.load(Ordering::SeqCst);
    let bytes_after = ALLOC_BYTES.load(Ordering::SeqCst);
    (
        result,
        calls_after.saturating_sub(calls_before),
        bytes_after.saturating_sub(bytes_before),
    )
}

#[test]
fn zero_alloc_hot_path_suite() {
    phase_1_event_tape_parsers_and_json_serializer();
    phase_2_pii_firewall_clean_mask_and_ff1();
    phase_3_drain_log_folder_steady_state();
    phase_4_cardinality_firewall_clean_passthrough();
    phase_5_k8s_pod_index_lookups();
    phase_6_compiled_pipeline_vm_and_hallow_ql();
}

/// Phase 1: `EventTape` steady-state reuse across JSON, KV/logfmt, Syslog, CEF, and JSON serialization.
fn phase_1_event_tape_parsers_and_json_serializer() {
    let mut tape = EventTape::with_capacity(64 * 1024, 512, 32);
    let mut out_buf = Vec::with_capacity(4_096);

    let json_sample =
        br#"{"service":"checkout","http":{"method":"POST","status":200},"latency_ms":14,"ok":true}"#;
    let kv_sample =
        br#"level=info service=payments status=201 latency_ms=8 msg="charge ok" ok=true"#;
    let syslog_sample =
        br#"<165>1 2026-12-24T19:14:53.123Z web-01 nginx 4211 ID47 [meta env="prod"] request ok"#;
    let cef_sample = b"CEF:0|Hallow|Firewall|1.0|100|Allow|5|src=10.0.0.1 dst=10.0.0.2 msg=ok";

    let (parsed_total, allocs, bytes) = measure_allocs(|| {
        let mut total_fields = 0usize;
        for _ in 0..16 {
            tape.clear();
            out_buf.clear();

            let e0 = tape.push_event(EventKind::Log, 1_700_000_000, 9, b"checkout", b"");
            total_fields += parse_json_into(&mut tape, e0, json_sample).unwrap();
            tape.serialize_json_into(e0, &mut out_buf);

            let e1 = tape.push_event(EventKind::Log, 1_700_000_001, 9, b"payments", b"");
            total_fields += parse_kv_into(&mut tape, e1, kv_sample);

            let e2 = tape.push_event(EventKind::Log, 1_700_000_002, 9, b"", b"");
            total_fields += parse_syslog_into(&mut tape, e2, syslog_sample, 2026).unwrap();

            let e3 = tape.push_event(EventKind::Log, 1_700_000_003, 9, b"", b"");
            total_fields += parse_cef_into(&mut tape, e3, cef_sample).unwrap();
        }
        total_fields
    });

    assert!(parsed_total > 0);
    assert!(!out_buf.is_empty());
    assert_eq!(
        allocs, 0,
        "Phase 1 (EventTape JSON/KV/Syslog/CEF + serialize_json_into) allocated {allocs}x ({bytes}B)!"
    );
    eprintln!(
        "[zero_alloc_hot_path] Phase 1 EventTape parsers+serializer: {allocs} allocs ({bytes}B)"
    );
}

/// Phase 2: `PiiFirewall::redact_slice_cached` on clean fast-path, Mask, and NIST SP 800-38G FF1 encrypt.
fn phase_2_pii_firewall_clean_mask_and_ff1() {
    let mask_fw = PiiFirewall::compile(&PiiConfig {
        enabled: true,
        default_action: PiiAction::Mask,
        mask_keep_last: 4,
        ..Default::default()
    })
    .unwrap();
    let ff1_fw = PiiFirewall::compile(&PiiConfig {
        enabled: true,
        default_action: PiiAction::Ff1Encrypt,
        ff1_key_hex: "2B7E151628AED2A6ABF7158809CF4F3C".to_owned(),
        ..Default::default()
    })
    .unwrap();

    let mut mask_cache = mask_fw.new_cache();
    let mut ff1_cache = ff1_fw.new_cache();

    let clean_msg = b"POST /v1/checkout status=200 duration_ms=14 region=us-east-1";
    let ssn_msg = b"customer ssn=123-45-6789 status=verified";
    let pan_msg = b"card=4111-1111-1111-1111 status=authorized";

    // One warmup pass populates the lazy DFA cache (steady-state worker behavior).
    let _ = mask_fw.redact_slice_cached(clean_msg, &mut mask_cache);
    let _ = mask_fw.redact_slice_cached(ssn_msg, &mut mask_cache);
    let _ = ff1_fw.redact_slice_cached(clean_msg, &mut ff1_cache);
    let _ = ff1_fw.redact_slice_cached(pan_msg, &mut ff1_cache);

    let ((), allocs, bytes) = measure_allocs(|| {
        for _ in 0..16 {
            assert!(matches!(
                mask_fw.redact_slice_cached(clean_msg, &mut mask_cache),
                RedactOutcome::Clean(Cow::Borrowed(_))
            ));
            assert!(matches!(
                mask_fw.redact_slice_cached(ssn_msg, &mut mask_cache),
                RedactOutcome::Redacted { matches: 1 }
            ));
            assert!(matches!(
                ff1_fw.redact_slice_cached(clean_msg, &mut ff1_cache),
                RedactOutcome::Clean(Cow::Borrowed(_))
            ));
            assert!(matches!(
                ff1_fw.redact_slice_cached(pan_msg, &mut ff1_cache),
                RedactOutcome::Redacted { matches: 1 }
            ));
        }
    });

    assert_eq!(
        allocs, 0,
        "Phase 2 (PiiFirewall clean + Mask + FF1 encrypt) allocated {allocs}x ({bytes}B)!"
    );
    eprintln!(
        "[zero_alloc_hot_path] Phase 2 PiiFirewall clean+Mask+FF1: {allocs} allocs ({bytes}B)"
    );
}

/// Phase 3: `DrainLogFolder` steady-state template folding (`tokenize_log_body` + `ingest_log` + `tick`).
fn phase_3_drain_log_folder_steady_state() {
    let cfg = LogsConfig {
        enabled: true,
        max_templates: 128,
        fold_window: HumanDuration::from_duration(Duration::from_secs(5)),
        similarity_threshold: 0.5,
        max_children_per_node: 16,
        passthrough_severity_min: 0,
        batch_max_records: 128,
        ..Default::default()
    };
    let mut folder = DrainLogFolder::new(&cfg);

    let warmup_wire = encode_synthetic_logs_batch(
        b"payments-api",
        17,
        b"ERROR",
        &[b"2026-12-24T05:14:53Z ERROR db_timeout pool=primary conn_id=10001 latency=150ms req=550e8400-e29b-41d4-a716-446655440000"],
    );
    // Warm up template #1 into the Drain tree (first-seen template populates the bucket + sample slot).
    let mut warmup_emitted = 0u64;
    scan_export_logs_request(&warmup_wire, |view| {
        folder.ingest_log(&view, 1_000_000_000, &mut |_| warmup_emitted += 1);
    })
    .unwrap();
    assert_eq!(warmup_emitted, 1);
    assert_eq!(folder.stats().templates_active, 1);

    // Prepare 32 steady-state duplicate storm logs matching the registered template with varying dynamic values.
    let storm_lines: Vec<String> = (0..32)
        .map(|i| {
            format!(
                "2026-12-24T05:14:54Z ERROR db_timeout pool=primary conn_id={} latency={}ms req=550e8400-e29b-41d4-a716-{i:012x}",
                20_000 + i,
                100 + i
            )
        })
        .collect();
    let storm_refs: Vec<&[u8]> = storm_lines.iter().map(String::as_bytes).collect();
    let storm_wire = encode_synthetic_logs_batch(b"payments-api", 17, b"ERROR", &storm_refs);

    let ((tok_count, summaries), allocs, bytes) = measure_allocs(|| {
        let mut tokens_seen = 0usize;
        let mut emitted_summaries = 0u64;
        scan_export_logs_request(&storm_wire, |view| {
            tokens_seen += tokenize_log_body(view.body).len();
            folder.ingest_log(&view, 2_000_000_000, &mut |ev| {
                if ev.folded_summary.is_some() {
                    emitted_summaries += 1;
                }
            });
        })
        .unwrap();
        // Window rollover flush via tick() also emits borrowed summary slices with 0 heap allocs.
        folder.tick(8_000_000_000, &mut |ev| {
            if ev.folded_summary.is_some() {
                emitted_summaries += 1;
            }
        });
        (tokens_seen, emitted_summaries)
    });

    assert!(tok_count >= 32 * 5);
    assert_eq!(summaries, 1);
    assert_eq!(folder.stats().logs_folded_suppressed, 32);
    assert_eq!(
        allocs, 0,
        "Phase 3 (DrainLogFolder steady-state ingest_log + tokenize_log_body + tick) allocated {allocs}x ({bytes}B)!"
    );
    eprintln!(
        "[zero_alloc_hot_path] Phase 3 DrainLogFolder steady-state: {allocs} allocs ({bytes}B)"
    );
}

/// Phase 4: `CardinalityFirewall::process_otlp_metrics` clean pass-through (`Cow::Borrowed`, 0 allocs).
fn phase_4_cardinality_firewall_clean_passthrough() {
    let clean_attrs: [(&[u8], &[u8]); 3] = [
        (b"env", b"prod"),
        (b"route", b"/v1/pay"),
        (b"status", b"200"),
    ];
    let dps: Vec<SyntheticDataPoint<'_>> = (0..64).map(|i| (clean_attrs.as_slice(), i)).collect();
    let metrics_wire = encode_synthetic_metrics_batch(b"checkout", b"http.server.requests", &dps);
    let firewall = CardinalityFirewall::new(&CardinalityConfig::default());

    let (borrowed_ok, allocs, bytes) = measure_allocs(|| {
        let mut all_borrowed = true;
        for _ in 0..16 {
            let out = firewall
                .process_otlp_metrics(&metrics_wire, 1_700_000_000)
                .unwrap();
            if !matches!(out, Cow::Borrowed(_)) {
                all_borrowed = false;
            }
        }
        all_borrowed
    });

    assert!(borrowed_ok);
    assert_eq!(
        allocs, 0,
        "Phase 4 (CardinalityFirewall clean pass-through) allocated {allocs}x ({bytes}B)!"
    );
    eprintln!(
        "[zero_alloc_hot_path] Phase 4 CardinalityFirewall pass-through: {allocs} allocs ({bytes}B)"
    );
}

/// Phase 5: `K8sPodIndex` lock-free lookups by `pod_ip`, `pod_name`, and `(namespace, pod)`.
fn phase_5_k8s_pod_index_lookups() {
    let pod_list = br#"{
        "items": [
            {
                "metadata": {
                    "name": "checkout-7b9",
                    "namespace": "prod",
                    "uid": "uid-checkout-1",
                    "labels": {"app": "checkout", "tier": "critical"},
                    "ownerReferences": [{"kind": "ReplicaSet", "name": "checkout-rs"}]
                },
                "spec": {"nodeName": "ip-10-0-1-9"},
                "status": {"podIP": "10.244.1.12"}
            },
            {
                "metadata": {
                    "name": "payments-4a1",
                    "namespace": "prod",
                    "uid": "uid-payments-2",
                    "labels": {"app": "payments"}
                },
                "spec": {"nodeName": "ip-10-0-1-10"},
                "status": {"podIP": "10.244.1.13"}
            }
        ]
    }"#;
    let index = K8sPodIndex::parse_pod_list_json(pod_list).unwrap();
    assert_eq!(index.len(), 2);

    // Zero-allocation lock-free lookups by `pod_ip` and `pod_name` (hits + misses).
    let (hits, ip_pod_allocs, ip_pod_bytes) = measure_allocs(|| {
        let mut found = 0usize;
        for _ in 0..16 {
            if let Some(rec) = index.lookup_by_ip("10.244.1.12") {
                assert_eq!(rec.name, "checkout-7b9");
                assert_eq!(rec.namespace, "prod");
                found += 1;
            }
            if let Some(rec) = index.lookup_by_pod_name("payments-4a1") {
                assert_eq!(rec.pod_ip, "10.244.1.13");
                found += 1;
            }
            assert!(index.lookup_by_ip("10.244.9.99").is_none());
            assert!(index.lookup_by_pod_name("missing-pod").is_none());
        }
        found
    });
    assert_eq!(hits, 32);
    assert_eq!(
        ip_pod_allocs, 0,
        "Phase 5 (K8sPodIndex lookup_by_ip + lookup_by_pod_name) allocated {ip_pod_allocs}x ({ip_pod_bytes}B)!"
    );

    // Zero-allocation lock-free lookup by exact `(namespace, pod)` pair (hits + misses).
    let (ns_pod_hits, ns_pod_allocs, ns_pod_bytes) = measure_allocs(|| {
        let mut found = 0usize;
        for _ in 0..16 {
            if index
                .lookup_by_ns_pod("prod", "checkout-7b9")
                .is_some_and(|rec| rec.node_name == "ip-10-0-1-9")
            {
                found += 1;
            }
            assert!(index.lookup_by_ns_pod("prod", "missing-pod").is_none());
        }
        found
    });
    assert_eq!(ns_pod_hits, 16);
    assert_eq!(
        ns_pod_allocs, 0,
        "K8sPodIndex::lookup_by_ns_pod unexpectedly allocated {ns_pod_allocs}x ({ns_pod_bytes}B)"
    );
    eprintln!(
        "[zero_alloc_hot_path] Phase 5 K8sPodIndex: ip+pod={ip_pod_allocs} allocs ({ip_pod_bytes}B), ns_pod={ns_pod_allocs} allocs ({ns_pod_bytes}B)"
    );
}

/// Phase 6: Full compiled `PipelineEngine::execute_event` with pre-warmed `PipelineVmState`
/// (JSON parse + PII FF1 + CSV + IOC + `CloudMeta` + OCSF + Hallow-QL predicate + JSON serialize)
/// alongside lock-free `K8sPodIndex::lookup_by_ip`.
fn phase_6_compiled_pipeline_vm_and_hallow_ql() {
    let pii_fw = PiiFirewall::compile(&PiiConfig {
        enabled: true,
        default_action: PiiAction::Ff1Encrypt,
        ff1_key_hex: "2B7E151628AED2A6ABF7158809CF4F3C".to_owned(),
        ..Default::default()
    })
    .unwrap();

    let csv_tbl = CsvLookupTable::from_csv_bytes(
        "hosts",
        b"host,env,tier\nweb-01,prod,1\nweb-02,staging,2\n",
        "host",
        b',',
    )
    .unwrap();
    let ioc_tbl =
        IocTable::from_feed_bytes(b"198.51.100.0/24,high,c2\nevil.example.com,critical,phishing\n");
    let k8s_index = Arc::new(
        K8sPodIndex::parse_pod_list_json(
            br#"{"items":[{"metadata":{"name":"edge-pod-1","namespace":"prod","uid":"u-9"},"spec":{"nodeName":"node-a"},"status":{"podIP":"10.244.2.5"}}]}"#,
        )
        .unwrap(),
    );
    let cloud_meta = CloudMetadata::from_config_static(&CloudMetaConfig {
        enabled: true,
        provider: "aws".to_owned(),
        static_region: "us-east-1".to_owned(),
        static_zone: "us-east-1a".to_owned(),
        static_instance_id: "i-0123456789abcdef".to_owned(),
        ..Default::default()
    });

    let mut lookups_reg = LookupRegistry::default();
    lookups_reg.csv_tables.insert("hosts".to_owned(), csv_tbl);
    lookups_reg.ioc_tables.insert("threat".to_owned(), ioc_tbl);
    lookups_reg.k8s_pods = Some(Arc::clone(&k8s_index));
    lookups_reg.cloud_meta = Some(cloud_meta);

    let pipe_cfg: PipelinesConfig = toml::from_str(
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
          { type = "enrich_k8s", ip_field = "pod_ip", prefix = "k8s." },
          { type = "enrich_cloud_meta", prefix = "cloud." },
          { type = "normalize_schema", schema = "ocsf" },
          { type = "eval", field = "fast_ok", expr = "http_response.code >= 200 && http_response.code < 300 && latency_ms < 50 && ok == true" },
          { type = "serialize_json" }
        ]
        "#,
    )
    .unwrap();
    let pipe_engine = PipelineEngine::compile(&pipe_cfg).unwrap();
    let hql_pred = CompiledExpr::compile(
        "http_response.code >= 200 && http_response.code < 300 && latency_ms <= 25 && ok == true && fast_ok == true",
    )
    .unwrap();
    let mut vm_state = PipelineVmState::new(&pipe_engine, Some(&pii_fw));
    let mut tape = EventTape::with_capacity(64 * 1024, 512, 32);

    let pipe_body = br#"{"host":"web-01","pod_ip":"10.244.2.5","src_ip":"198.51.100.7","card":"4111-1111-1111-1111","status":200,"latency_ms":14,"ok":true}"#;

    // 1-event warmup populates lazy regex DFA caches and scratch capacities.
    tape.clear();
    let warm_ev = tape.push_event(EventKind::Log, 1_700_000_000, 9, b"edge", pipe_body);
    let warm_out = pipe_engine.execute_event(
        &mut tape,
        warm_ev,
        &mut vm_state,
        Some(&pii_fw),
        Some(&lookups_reg),
        1_000,
    );
    assert!(!warm_out.dropped && warm_out.matched_any_route);
    assert!(hql_pred.eval_bool(&tape, warm_ev));

    let ((), allocs, bytes) = measure_allocs(|| {
        for _ in 0..16 {
            tape.clear();
            let ev = tape.push_event(EventKind::Log, 1_700_000_000, 9, b"edge", pipe_body);
            let outcome = pipe_engine.execute_event(
                &mut tape,
                ev,
                &mut vm_state,
                Some(&pii_fw),
                Some(&lookups_reg),
                1_000,
            );
            assert!(!outcome.dropped && outcome.matched_any_route);
            assert!(hql_pred.eval_bool(&tape, ev));
            assert_eq!(tape.get_str(ev, b"asset.env"), Some(b"prod".as_slice()));
            assert_eq!(tape.get_str(ev, b"threat.category"), Some(b"c2".as_slice()));
            assert_eq!(
                tape.get_str(ev, b"k8s.pod.name"),
                Some(b"edge-pod-1".as_slice())
            );
            assert_eq!(
                tape.get_str(ev, b"cloud.region"),
                Some(b"us-east-1".as_slice())
            );
            let pod_ip = std::str::from_utf8(tape.get_str(ev, b"pod_ip").unwrap()).unwrap();
            let pod = k8s_index.lookup_by_ip(pod_ip).unwrap();
            assert_eq!(pod.name, "edge-pod-1");
        }
    });

    assert_eq!(
        allocs, 0,
        "Phase 6 (Full PipelineEngine VM + Hallow-QL + lock-free K8s IP lookup) allocated {allocs}x ({bytes}B)!"
    );
    eprintln!(
        "[zero_alloc_hot_path] Phase 6 Full PipelineEngine VM + Hallow-QL + K8s IP lookup: {allocs} allocs ({bytes}B)"
    );
}
