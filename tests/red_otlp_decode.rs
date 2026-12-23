//! Verifies that `hallow::red::RedAggregator::flush_otlp` produces 100% spec-compliant
//! OTLP `ExportMetricsServiceRequest` protobuf wire frames decoded by official
//! `opentelemetry-proto` + `prost`, and preserves 100% exact counts even while
//! `TraceArena` drops 95% of healthy traces.

use hallow::arena::{KeptSpan, TraceArena};
use hallow::config::{ArenaConfig, ByteSize, HumanDuration, RedMetricsConfig, SamplingConfig};
use hallow::red::{DURATION_BOUNDS_MS, RedAggregator};
use hallow::wire::{STATUS_ERROR, STATUS_OK, SpanView};
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::metrics::v1::{metric::Data, number_data_point::Value};
use prost::Message;
use std::time::Duration;

fn sum_int_datapoints(
    metrics: &[opentelemetry_proto::tonic::metrics::v1::Metric],
    name: &str,
) -> Option<i64> {
    let metric = metrics.iter().find(|m| m.name == name)?;
    let Data::Sum(sum) = metric.data.as_ref()? else {
        return None;
    };
    if !sum.is_monotonic {
        return None;
    }
    let mut total = 0i64;
    for dp in &sum.data_points {
        match dp.value {
            Some(Value::AsInt(v)) => total += v,
            _ => return None,
        }
    }
    Some(total)
}

#[test]
fn red_metrics_decode_with_official_otlp_proto_and_match_100_percent_despite_95_percent_trace_drop()
{
    let a_cfg = ArenaConfig {
        max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
        decision_wait: HumanDuration::from_duration(Duration::from_millis(100)),
        ..Default::default()
    };
    let s_cfg = SamplingConfig {
        probabilistic_rate: 0.05,
        latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
        ..Default::default()
    };
    let r_cfg = RedMetricsConfig::default();

    let mut arena = TraceArena::new(&a_cfg, &s_cfg);
    let mut red = RedAggregator::new(&r_cfg, true, true, 1_000_000_000);

    let total_spans: u64 = 1_000;
    let mut expected_errors: u64 = 0;
    let mut kept_spans: u64 = 0;
    let mut on_emit = |_: KeptSpan<'_>| kept_spans += 1;

    for i in 1..=total_spans {
        let mut trace_id = [0u8; 16];
        trace_id[..8].copy_from_slice(&i.to_le_bytes());
        let is_err = i % 50 == 0; // 20 errors
        if is_err {
            expected_errors += 1;
        }
        let dur_ms = if is_err { 350 } else { 12 };
        let span = SpanView {
            trace_id,
            span_id: i.to_le_bytes(),
            parent_span_id: &[],
            service_name: b"orders",
            span_name: b"POST /orders",
            start_time_unix_nano: 1_000_000_000,
            end_time_unix_nano: 1_000_000_000 + dur_ms * 1_000_000,
            status_code: if is_err { STATUS_ERROR } else { STATUS_OK },
            kind: 2,
            http_status_code: if is_err { Some(500) } else { Some(200) },
            raw_resource: b"res",
            raw_scope: b"scope",
            raw_span: b"span-body",
        };
        red.record_span(&span);
        arena.ingest_span(&span, i * 1_000, &mut on_emit);
    }
    arena.drain_all(5_000_000_000, &mut on_emit);
    assert!(
        kept_spans < 150,
        "expected heavy trace reduction, got {kept_spans}"
    );

    let wire_metrics = red.flush_otlp(6_000_000_000).unwrap();
    let decoded = ExportMetricsServiceRequest::decode(wire_metrics.as_slice()).unwrap();
    assert_eq!(decoded.resource_metrics.len(), 1);
    let sm = &decoded.resource_metrics[0].scope_metrics[0];
    assert_eq!(sm.scope.as_ref().unwrap().name, "hallow.red");
    assert_eq!(sm.metrics.len(), 3);

    assert_eq!(
        sum_int_datapoints(&sm.metrics, "hallow_span_calls_total"),
        Some(i64::try_from(total_spans).unwrap())
    );
    assert_eq!(
        sum_int_datapoints(&sm.metrics, "hallow_span_errors_total"),
        Some(i64::try_from(expected_errors).unwrap())
    );

    let dur_metric = sm
        .metrics
        .iter()
        .find(|m| m.name == "hallow_span_duration_ms")
        .unwrap();
    let Some(Data::Histogram(hist)) = &dur_metric.data else {
        panic!("expected Histogram for hallow_span_duration_ms");
    };
    assert_eq!(
        hist.data_points.iter().map(|dp| dp.count).sum::<u64>(),
        total_spans
    );
    for dp in &hist.data_points {
        assert_eq!(dp.explicit_bounds, DURATION_BOUNDS_MS);
        assert_eq!(dp.bucket_counts.len(), DURATION_BOUNDS_MS.len() + 1);
        assert_eq!(dp.bucket_counts.iter().sum::<u64>(), dp.count);
        assert!(dp.min.is_some() && dp.max.is_some());
    }
}
