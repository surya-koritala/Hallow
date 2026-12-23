//! Official OpenTelemetry Rust SDK (`opentelemetry-otlp 0.33.1`) end-to-end demo client.
//!
//! Emits real multi-span traces (errors, slow tails, and healthy requests), a metric
//! cardinality bomb, and a repetitive outage log storm directly into Hallow's OTLP
//! HTTP/protobuf listener (`:4318`) to verify live interop with real Jaeger + DuckDB Parquet.

use opentelemetry::logs::{AnyValue, LogRecord as _, Logger as _, LoggerProvider as _, Severity};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry::trace::{
    Span as _, Status, TraceContextExt as _, Tracer as _, TracerProvider as _,
};
use opentelemetry::{Context, KeyValue};
use opentelemetry_otlp::{
    LogExporter, MetricExporter, Protocol, SpanExporter, WithExportConfig as _,
};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use opentelemetry_sdk::trace::SdkTracerProvider;
use std::time::{Duration, SystemTime};

fn main() {
    let base = std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT")
        .unwrap_or_else(|_| "http://127.0.0.1:4318".to_owned());
    let base = base.trim_end_matches('/');

    let resource = Resource::builder()
        .with_service_name("checkout-demo")
        .with_attribute(KeyValue::new("deployment.environment", "prod-demo"))
        .build();

    // 1. Official OpenTelemetry Rust SDK TracerProvider -> Hallow :4318/v1/traces
    let span_exporter = SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{base}/v1/traces"))
        .build()
        .expect("build OTLP span exporter");
    let tracer_provider = SdkTracerProvider::builder()
        .with_batch_exporter(span_exporter)
        .with_resource(resource.clone())
        .build();
    let tracer = tracer_provider.tracer("checkout-demo-tracer");

    let error_traces = 20u32;
    let slow_traces = 10u32;
    let healthy_traces = 170u32;
    let spans_per_trace = 3u32;

    let now = SystemTime::now();

    // Emit 20 real ERROR traces (3 spans each = 60 spans; root + 2 children with ERROR status)
    for _ in 0..error_traces {
        emit_three_span_trace(
            &tracer,
            "POST /checkout",
            now,
            Duration::from_millis(45),
            true,
            false,
        );
    }

    // Emit 10 real SLOW traces (3 spans each = 30 spans; root duration = 3.5s > 2s threshold)
    for _ in 0..slow_traces {
        emit_three_span_trace(
            &tracer,
            "GET /reports/quarterly",
            now,
            Duration::from_millis(3_500),
            false,
            true,
        );
    }

    // Emit 170 real HEALTHY fast traces (3 spans each = 510 spans)
    for _ in 0..healthy_traces {
        emit_three_span_trace(
            &tracer,
            "GET /catalog",
            now,
            Duration::from_millis(12),
            false,
            false,
        );
    }

    tracer_provider.force_flush().expect("flush traces");
    tracer_provider.shutdown().expect("shutdown tracer");

    // 2. Official OpenTelemetry Rust SDK MeterProvider -> Hallow :4318/v1/metrics
    let metric_exporter = MetricExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{base}/v1/metrics"))
        .build()
        .expect("build OTLP metric exporter");
    let meter_provider = SdkMeterProvider::builder()
        .with_periodic_exporter(metric_exporter)
        .with_resource(resource.clone())
        .build();
    let meter = meter_provider.meter("checkout-demo-meter");
    let counter = meter.u64_counter("checkout.requests").build();
    for i in 0..250u64 {
        counter.add(
            1,
            &[
                KeyValue::new("route", "/checkout"),
                KeyValue::new("user_id", format!("user-bomb-{i}")),
            ],
        );
    }
    meter_provider.force_flush().expect("flush metrics");
    meter_provider.shutdown().expect("shutdown meter");

    // 3. Official OpenTelemetry Rust SDK LoggerProvider -> Hallow :4318/v1/logs
    let log_exporter = LogExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .with_endpoint(format!("{base}/v1/logs"))
        .build()
        .expect("build OTLP log exporter");
    let logger_provider = SdkLoggerProvider::builder()
        .with_batch_exporter(log_exporter)
        .with_resource(resource)
        .build();
    let logger = logger_provider.logger("checkout-demo-logger");

    let storm_logs = 500u32;
    for i in 0..storm_logs {
        let mut rec = logger.create_log_record();
        rec.set_severity_number(Severity::Warn);
        rec.set_severity_text("WARN");
        rec.set_body(AnyValue::from(format!(
            "connection refused to replica 10.0.4.{} after {}ms",
            (i % 200) + 1,
            100 + (i % 50)
        )));
        logger.emit(rec);
    }
    let mut alert = logger.create_log_record();
    alert.set_severity_number(Severity::Error);
    alert.set_severity_text("ERROR");
    alert.set_body(AnyValue::from(
        "stripe webhook signature verification failed for merchant acct_991",
    ));
    logger.emit(alert);

    logger_provider.force_flush().expect("flush logs");
    logger_provider.shutdown().expect("shutdown logger");

    let total_traces = error_traces + slow_traces + healthy_traces;
    let total_spans = total_traces * spans_per_trace;
    println!(
        "{{\"traces_sent\":{total_traces},\"spans_sent\":{total_spans},\"error_traces\":{error_traces},\"slow_traces\":{slow_traces},\"healthy_traces\":{healthy_traces},\"metric_unique_users\":250,\"logs_sent\":{}}}",
        storm_logs + 1
    );
}

fn emit_three_span_trace(
    tracer: &opentelemetry_sdk::trace::SdkTracer,
    root_name: &'static str,
    now: SystemTime,
    root_dur: Duration,
    is_error: bool,
    is_slow: bool,
) {
    let start = now - root_dur;
    let mut root = tracer
        .span_builder(root_name)
        .with_start_time(start)
        .with_attributes(vec![
            KeyValue::new("http.request.method", if is_error { "POST" } else { "GET" }),
            KeyValue::new(
                "http.response.status_code",
                if is_error { 502i64 } else { 200i64 },
            ),
            KeyValue::new(
                "demo.category",
                if is_error {
                    "error"
                } else if is_slow {
                    "slow"
                } else {
                    "healthy"
                },
            ),
        ])
        .start(tracer);

    let parent_ctx = Context::new().with_remote_span_context(root.span_context().clone());

    let mut c1 = tracer
        .span_builder("db.query")
        .with_start_time(start + Duration::from_millis(2))
        .start_with_context(tracer, &parent_ctx);
    c1.end_with_timestamp(start + Duration::from_millis(8));

    let mut c2 = tracer
        .span_builder(if is_error {
            "stripe.charge"
        } else {
            "cache.lookup"
        })
        .with_start_time(start + Duration::from_millis(9))
        .start_with_context(tracer, &parent_ctx);
    if is_error {
        c2.set_status(Status::error("payment_gateway_timeout"));
        root.set_status(Status::error("checkout_failed"));
    }
    c2.end_with_timestamp(start + Duration::from_millis(14));
    root.end_with_timestamp(now);
}
