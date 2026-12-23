//! Stress, ring-wrap, priority-isolation, and 5x outage-burst tests for `hallow::arena`.

use hallow::arena::{KeptSpan, TraceArena};
use hallow::config::{ArenaConfig, ByteSize, HumanDuration, SamplingConfig};
use hallow::wire::{STATUS_ERROR, STATUS_OK, SpanView};
use proptest::prelude::*;
use std::collections::HashSet;
use std::time::Duration;

fn tid(n: u64) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&n.to_le_bytes());
    b[8..].copy_from_slice(&(n.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
    b
}

#[test]
fn five_x_outage_storm_preserves_100_percent_of_error_and_slow_traces_with_bounded_memory() {
    // 16MiB fixed arena (~10.5MiB healthy slab, ~3.1MiB priority slab).
    // Blast ~55MiB of healthy traffic (~5x healthy slab capacity!) interleaved with 500 error
    // traces and 500 slow-tail traces. Every single error & slow trace MUST survive!
    let a_cfg = ArenaConfig {
        max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
        decision_wait: HumanDuration::from_duration(Duration::from_secs(10)),
        evict_watermark: 0.85,
        target_watermark: 0.75,
        ..Default::default()
    };
    let s_cfg = SamplingConfig {
        latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
        probabilistic_rate: 0.0,
        ..Default::default()
    };

    let mut arena = TraceArena::new(&a_cfg, &s_cfg);

    let payload = vec![0x42u8; 1024]; // 1KiB per span
    let mut expected_priority: HashSet<[u8; 16]> = HashSet::new();
    let mut emitted_traces: HashSet<[u8; 16]> = HashSet::new();

    let mut collect = |k: KeptSpan<'_>| {
        assert_eq!(k.raw_span.len(), 1024);
        assert_eq!(k.raw_span[0], 0x42);
        emitted_traces.insert(k.trace_id);
    };

    // 55,000 traces * ~1KiB = ~55MiB (> 5x healthy slab wrap-arounds!)
    for i in 1u64..=55_000 {
        let trace_id = tid(i);
        let is_err = i % 110 == 0; // 500 error traces
        let is_slow = !is_err && i % 111 == 0; // ~495 slow traces
        if is_err || is_slow {
            expected_priority.insert(trace_id);
        }
        let span = SpanView {
            trace_id,
            span_id: i.to_le_bytes(),
            parent_span_id: &[],
            service_name: b"api-gateway",
            span_name: b"GET /orders",
            start_time_unix_nano: 1_000_000_000,
            end_time_unix_nano: if is_slow {
                4_000_000_000
            } else {
                1_010_000_000
            },
            status_code: if is_err { STATUS_ERROR } else { STATUS_OK },
            kind: 2,
            http_status_code: if is_err { Some(500) } else { Some(200) },
            raw_resource: b"resource-gateway",
            raw_scope: b"scope-v1",
            raw_span: &payload,
        };
        arena.ingest_span(&span, i * 1_000, &mut collect);

        // Invariant: slabs NEVER exceed 100% capacity.
        assert!(arena.healthy_occupancy() <= 1.0);
        assert!(arena.priority_occupancy() <= 1.0);
    }

    arena.drain_all(100_000_000_000, &mut collect);

    let st = arena.stats();
    assert!(
        st.traces_early_evicted_healthy > 30_000,
        "expected heavy healthy shedding under 5x storm, got {}",
        st.traces_early_evicted_healthy
    );

    // 100.0% of error and slow-tail traces MUST have been emitted!
    let missing: Vec<_> = expected_priority
        .iter()
        .filter(|id| !emitted_traces.contains(*id))
        .collect();
    assert!(
        missing.is_empty(),
        "dropped {} priority traces during 5x outage storm!",
        missing.len()
    );
}

#[test]
fn priority_slab_saturation_flushes_early_without_dropping_any_error_trace() {
    let a_cfg = ArenaConfig {
        max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
        decision_wait: HumanDuration::from_duration(Duration::from_secs(30)),
        ..Default::default()
    };
    let s_cfg = SamplingConfig::default();
    let mut arena = TraceArena::new(&a_cfg, &s_cfg);

    let payload = vec![0xEEu8; 4096]; // 4KiB error spans -> fills ~3.1MiB PrioritySlab ~3x over!
    let mut expected: HashSet<[u8; 16]> = HashSet::new();
    let mut emitted: HashSet<[u8; 16]> = HashSet::new();
    let mut collect = |k: KeptSpan<'_>| {
        assert!(k.is_error);
        assert_eq!(k.raw_span.len(), 4096);
        emitted.insert(k.trace_id);
    };

    for i in 1u64..=2_500 {
        let trace_id = tid(i);
        expected.insert(trace_id);
        let span = SpanView {
            trace_id,
            span_id: i.to_le_bytes(),
            parent_span_id: &[],
            service_name: b"billing",
            span_name: b"POST /charge",
            start_time_unix_nano: 100,
            end_time_unix_nano: 200,
            status_code: STATUS_ERROR,
            kind: 2,
            http_status_code: Some(500),
            raw_resource: b"res-billing",
            raw_scope: b"scope",
            raw_span: &payload,
        };
        arena.ingest_span(&span, i * 1_000, &mut collect);
    }

    arena.drain_all(100_000_000_000, &mut collect);

    assert!(arena.stats().traces_early_flushed_priority > 0);
    assert_eq!(
        emitted.len(),
        expected.len(),
        "every single error trace must be preserved via early flush"
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn arbitrary_interleaved_streams_preserve_all_error_traces(
        ops in prop::collection::vec((1u64..=400, any::<bool>(), 16usize..=512), 50..=400),
    ) {
        let a_cfg = ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(200)),
            ..Default::default()
        };
        let s_cfg = SamplingConfig {
            probabilistic_rate: 0.0,
            ..Default::default()
        };

        let mut arena = TraceArena::new(&a_cfg, &s_cfg);
        let mut expected_err_traces = HashSet::new();
        let mut emitted_traces = HashSet::new();
        let mut collect = |k: KeptSpan<'_>| {
            emitted_traces.insert(k.trace_id);
        };

        for (step, (trace_num, is_err, len)) in ops.into_iter().enumerate() {
            let trace_id = tid(trace_num);
            if is_err {
                expected_err_traces.insert(trace_id);
            }
            let payload = vec![0x77u8; len];
            let span = SpanView {
                trace_id,
                span_id: (step as u64).to_le_bytes(),
                parent_span_id: &[],
                service_name: b"svc",
                span_name: b"op",
                start_time_unix_nano: 100,
                end_time_unix_nano: 200,
                status_code: if is_err { STATUS_ERROR } else { STATUS_OK },
                kind: 1,
                http_status_code: None,
                raw_resource: b"res",
                raw_scope: b"scope",
                raw_span: &payload,
            };
            let now = (step as u64) * 2_000_000;
            arena.ingest_span(&span, now, &mut collect);
            if step % 25 == 0 {
                arena.tick(now, &mut collect);
            }
        }
        arena.drain_all(u64::MAX / 2, &mut collect);

        for err_id in expected_err_traces {
            prop_assert!(emitted_traces.contains(&err_id));
        }
    }
}
