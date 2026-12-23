//! End-to-end, concurrency, and wire-correctness tests for the
//! Lock-Free OTLP Metrics Cardinality Firewall.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use hallow::cardinality::{CardinalityFirewall, LabelDecision, encode_synthetic_metrics_batch};
use hallow::config::{
    ByteSize, CardinalityAction, CardinalityConfig, ExportProtocol, HallowConfig, HotExportConfig,
    HumanDuration, IngressConfig, RedMetricsConfig,
};
use hallow::framer::encode_grpc_frame;
use hallow::server;
use hallow::wire::{hash_label_value, hash_metric_label_key};
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, InstrumentationScope, KeyValue, any_value::Value,
};
use opentelemetry_proto::tonic::metrics::v1::{
    ExponentialHistogram, ExponentialHistogramDataPoint, Gauge, Histogram, HistogramDataPoint,
    Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, Summary, SummaryDataPoint,
    metric::Data, number_data_point::Value as NumVal,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use prost::Message;
use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

const OTLP_GRPC_METRICS_PATH: &str =
    "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export";

#[derive(Default)]
struct MetricsSinkState {
    batches: Mutex<Vec<ExportMetricsServiceRequest>>,
}

impl MetricsSinkState {
    fn distinct_label_values(&self, metric_name: &str, label_key: &str) -> HashSet<String> {
        let mut out = HashSet::new();
        let guard = self.batches.lock().unwrap();
        for batch in guard.iter() {
            for rm in &batch.resource_metrics {
                for sm in &rm.scope_metrics {
                    for m in &sm.metrics {
                        if m.name != metric_name {
                            continue;
                        }
                        collect_metric_label_values(m, label_key, &mut out);
                    }
                }
            }
        }
        out
    }

    fn total_datapoints(&self, metric_name: &str) -> usize {
        let mut count = 0;
        let guard = self.batches.lock().unwrap();
        for batch in guard.iter() {
            for rm in &batch.resource_metrics {
                for sm in &rm.scope_metrics {
                    for m in &sm.metrics {
                        if m.name != metric_name {
                            continue;
                        }
                        count += count_metric_datapoints(m);
                    }
                }
            }
        }
        count
    }

    fn batch_count(&self) -> usize {
        self.batches.lock().unwrap().len()
    }
}

fn collect_attrs(attrs: &[KeyValue], key: &str, out: &mut HashSet<String>) {
    for kv in attrs {
        if kv.key == key
            && let Some(AnyValue {
                value: Some(Value::StringValue(ref s)),
            }) = kv.value
        {
            out.insert(s.clone());
        }
    }
}

fn collect_metric_label_values(m: &Metric, key: &str, out: &mut HashSet<String>) {
    match &m.data {
        Some(Data::Gauge(g)) => {
            for dp in &g.data_points {
                collect_attrs(&dp.attributes, key, out);
            }
        }
        Some(Data::Sum(s)) => {
            for dp in &s.data_points {
                collect_attrs(&dp.attributes, key, out);
            }
        }
        Some(Data::Histogram(h)) => {
            for dp in &h.data_points {
                collect_attrs(&dp.attributes, key, out);
            }
        }
        Some(Data::ExponentialHistogram(eh)) => {
            for dp in &eh.data_points {
                collect_attrs(&dp.attributes, key, out);
            }
        }
        Some(Data::Summary(s)) => {
            for dp in &s.data_points {
                collect_attrs(&dp.attributes, key, out);
            }
        }
        None => {}
    }
}

fn count_metric_datapoints(m: &Metric) -> usize {
    match &m.data {
        Some(Data::Gauge(g)) => g.data_points.len(),
        Some(Data::Sum(s)) => s.data_points.len(),
        Some(Data::Histogram(h)) => h.data_points.len(),
        Some(Data::ExponentialHistogram(eh)) => eh.data_points.len(),
        Some(Data::Summary(s)) => s.data_points.len(),
        None => 0,
    }
}

async fn start_metrics_http_sink(state: Arc<MetricsSinkState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if path == "/v1/metrics" {
                            let decoded =
                                ExportMetricsServiceRequest::decode(body.as_ref()).unwrap();
                            st.batches.lock().unwrap().push(decoded);
                        }
                        let mut resp = Response::new(Full::new(Bytes::new()));
                        *resp.status_mut() = StatusCode::OK;
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

fn kv_str(k: &str, v: &str) -> KeyValue {
    KeyValue {
        key: k.to_owned(),
        value: Some(AnyValue {
            value: Some(Value::StringValue(v.to_owned())),
        }),
        ..Default::default()
    }
}

fn build_all_five_metric_types_batch(service: &str, start_id: usize, count: usize) -> Vec<u8> {
    let mut gauge_dps = Vec::with_capacity(count);
    let mut sum_dps = Vec::with_capacity(count);
    let mut hist_dps = Vec::with_capacity(count);
    let mut exp_dps = Vec::with_capacity(count);
    let mut summary_dps = Vec::with_capacity(count);

    for i in start_id..(start_id + count) {
        let uid = format!("user-{i}");
        let attrs = vec![kv_str("env", "prod"), kv_str("user_id", &uid)];
        gauge_dps.push(NumberDataPoint {
            attributes: attrs.clone(),
            time_unix_nano: 1_700_000_000_000_000_000,
            value: Some(NumVal::AsDouble(1.5)),
            ..Default::default()
        });
        sum_dps.push(NumberDataPoint {
            attributes: attrs.clone(),
            time_unix_nano: 1_700_000_000_000_000_000,
            value: Some(NumVal::AsInt(1)),
            ..Default::default()
        });
        hist_dps.push(HistogramDataPoint {
            attributes: attrs.clone(),
            count: 1,
            sum: Some(12.0),
            bucket_counts: vec![1],
            explicit_bounds: vec![50.0],
            ..Default::default()
        });
        exp_dps.push(ExponentialHistogramDataPoint {
            attributes: attrs.clone(),
            count: 1,
            scale: 1,
            ..Default::default()
        });
        summary_dps.push(SummaryDataPoint {
            attributes: attrs,
            count: 1,
            sum: 4.0,
            ..Default::default()
        });
    }

    let req = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![kv_str("service.name", service)],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                scope: Some(InstrumentationScope {
                    name: "hallow-e2e".to_owned(),
                    ..Default::default()
                }),
                metrics: vec![
                    Metric {
                        name: "m.gauge".to_owned(),
                        data: Some(Data::Gauge(Gauge {
                            data_points: gauge_dps,
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m.sum".to_owned(),
                        data: Some(Data::Sum(Sum {
                            data_points: sum_dps,
                            aggregation_temporality: 2,
                            is_monotonic: true,
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m.hist".to_owned(),
                        data: Some(Data::Histogram(Histogram {
                            data_points: hist_dps,
                            aggregation_temporality: 2,
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m.exp_hist".to_owned(),
                        data: Some(Data::ExponentialHistogram(ExponentialHistogram {
                            data_points: exp_dps,
                            aggregation_temporality: 2,
                        })),
                        ..Default::default()
                    },
                    Metric {
                        name: "m.summary".to_owned(),
                        data: Some(Data::Summary(Summary {
                            data_points: summary_dps,
                        })),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    req.encode_to_vec()
}

fn test_config(sink_addr: SocketAddr, cardinality: CardinalityConfig) -> HallowConfig {
    HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        },
        red_metrics: RedMetricsConfig {
            enabled: false,
            ..Default::default()
        },
        hot_export: HotExportConfig {
            endpoint: format!("http://{sink_addr}"),
            protocol: ExportProtocol::Http,
            queue_capacity: 512,
            ..Default::default()
        },
        cardinality,
        ..Default::default()
    }
}

async fn post_http_metrics(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    payload: Vec<u8>,
    encoding: Option<&str>,
) -> StatusCode {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}/v1/metrics"))
        .header(CONTENT_TYPE, "application/x-protobuf");
    if let Some(enc) = encoding {
        b = b.header(CONTENT_ENCODING, enc);
    }
    let req = b.body(Full::new(Bytes::from(payload))).unwrap();
    let resp = client.request(req).await.unwrap();
    resp.status()
}

async fn post_grpc_metrics(addr: SocketAddr, payload: &[u8]) -> String {
    let client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(HttpConnector::new());
    let framed = encode_grpc_frame(payload);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}{OTLP_GRPC_METRICS_PATH}"))
        .header(CONTENT_TYPE, "application/grpc")
        .body(Full::new(framed))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp.into_body().collect().await.unwrap();
    collected
        .trailers()
        .and_then(|t| t.get("grpc-status"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned()
}

async fn fetch_admin_metrics(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
) -> String {
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{addr}/metrics"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn multithreaded_lock_free_cardinality_contention_8_threads() {
    let cfg = CardinalityConfig {
        enabled: true,
        max_cardinality_mem: ByteSize::bytes(4 * 1024 * 1024),
        default_max_label_cardinality: 100,
        window_interval: HumanDuration::from_duration(Duration::from_mins(10)),
        action: CardinalityAction::RewriteOverflow,
        allowlist_keys: vec!["env".to_owned()],
        metric_overrides: BTreeMap::new(),
    };
    let fw = Arc::new(CardinalityFirewall::new(&cfg));

    let mut handles = Vec::new();
    for tid in 0..8usize {
        let fw_ref = Arc::clone(&fw);
        handles.push(std::thread::spawn(move || {
            let mut quarantined = 0u64;
            let mut allowed_env = 0u64;
            let kh_uid = hash_metric_label_key(b"http.requests", b"user_id");
            let kh_env = hash_metric_label_key(b"http.requests", b"env");
            for i in 0..10_000usize {
                let val = format!("t{tid}-u{i}");
                let dec = fw_ref.observe_label(
                    b"http.requests",
                    b"user_id",
                    kh_uid,
                    hash_label_value(val.as_bytes()),
                    1_700_000_100,
                );
                if dec == LabelDecision::Quarantine {
                    quarantined += 1;
                }
                let env_dec = fw_ref.observe_label(
                    b"http.requests",
                    b"env",
                    kh_env,
                    hash_label_value(b"prod"),
                    1_700_000_100,
                );
                if env_dec == LabelDecision::Allow {
                    allowed_env += 1;
                }
            }
            (quarantined, allowed_env)
        }));
    }

    let mut total_quarantined = 0u64;
    let mut total_env_allowed = 0u64;
    for h in handles {
        let (q, e) = h.join().unwrap();
        total_quarantined += q;
        total_env_allowed += e;
    }

    assert_eq!(
        total_env_allowed, 80_000,
        "allowlist key must never be quarantined"
    );
    assert!(
        total_quarantined > 75_000,
        "expected >75k of 80k unique tags quarantined across 8 threads, got {total_quarantined}"
    );
}

#[tokio::test]
async fn live_http_and_grpc_rewrite_overflow_all_five_metric_types_and_alerts() {
    let sink_state = Arc::new(MetricsSinkState::default());
    let sink_addr = start_metrics_http_sink(Arc::clone(&sink_state)).await;

    let mut overrides = BTreeMap::new();
    overrides.insert("m.hist".to_owned(), 40);

    let cfg = test_config(
        sink_addr,
        CardinalityConfig {
            enabled: true,
            max_cardinality_mem: ByteSize::bytes(4 * 1024 * 1024),
            default_max_label_cardinality: 64,
            window_interval: HumanDuration::from_duration(Duration::from_hours(1)),
            action: CardinalityAction::RewriteOverflow,
            allowlist_keys: vec!["env".to_owned()],
            metric_overrides: overrides,
        },
    );
    let running = server::start(cfg).await.unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1) Send 10 batches x 50 datapoints = 500 unique user_ids over HTTP (including gzip!)
    for b in 0..10usize {
        let wire = build_all_five_metric_types_batch("checkout", b * 50, 50);
        if b == 0 {
            let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
            gz.write_all(&wire).unwrap();
            let status = post_http_metrics(
                &client,
                running.http_addr,
                gz.finish().unwrap(),
                Some("gzip"),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        } else {
            let status = post_http_metrics(&client, running.http_addr, wire, None).await;
            assert_eq!(status, StatusCode::OK);
        }
    }

    // 2) Send another 500 unique user_ids over HTTP/2 gRPC!
    for b in 10..20usize {
        let wire = build_all_five_metric_types_batch("checkout", b * 50, 50);
        let grpc_status = post_grpc_metrics(running.grpc_addr, &wire).await;
        assert_eq!(grpc_status, "0");
    }

    // 3) Verify malformed protobuf metrics are rejected with 400 (HTTP) and gRPC status 3.
    let bad_http =
        post_http_metrics(&client, running.http_addr, vec![0x0A, 0xFF, 0xFF], None).await;
    assert_eq!(bad_http, StatusCode::BAD_REQUEST);
    let bad_grpc = post_grpc_metrics(running.grpc_addr, &[0x0A, 0xFF, 0xFF]).await;
    assert_eq!(bad_grpc, "3");

    // 4) Check Prometheus /metrics alerts BEFORE shutdown!
    let prom = fetch_admin_metrics(&client, running.admin_addr).await;
    assert!(prom.contains("hallow_metrics_requests_accepted_total 20"));
    assert!(prom.contains("hallow_metrics_wire_scan_errors_total 2"));
    assert!(prom.contains("hallow_metrics_batches_rewritten_total "));
    assert!(
        prom.contains("hallow_cardinality_quarantined_total{service=\"checkout\",metric=\"m.gauge\",label_key=\"user_id\"}"),
        "missing breach alert for m.gauge in:\n{prom}"
    );
    assert!(
        prom.contains("hallow_cardinality_quarantined_total{service=\"checkout\",metric=\"m.hist\",label_key=\"user_id\"}"),
        "missing breach alert for m.hist in:\n{prom}"
    );

    running.shutdown().await;

    // 5) Verify all 20 batches arrived cleanly and EVERY ONE of the 5 OTLP metric types
    //    kept all 1,000 datapoints while capping unique `user_id` values and preserving `env=prod`!
    assert_eq!(sink_state.batch_count(), 20);
    for metric in ["m.gauge", "m.sum", "m.hist", "m.exp_hist", "m.summary"] {
        assert_eq!(
            sink_state.total_datapoints(metric),
            1_000,
            "{metric} lost datapoints"
        );
        let envs = sink_state.distinct_label_values(metric, "env");
        assert_eq!(envs.len(), 1);
        assert!(envs.contains("prod"));

        let uids = sink_state.distinct_label_values(metric, "user_id");
        assert!(
            uids.contains("__overflow__"),
            "{metric} did not rewrite overflow user_id values"
        );
        assert!(
            uids.len() <= 160,
            "{metric} exploded to {} unique user_id values (expected strict cap)",
            uids.len()
        );
    }
}

#[tokio::test]
async fn live_drop_tag_and_audit_only_modes() {
    // --- Mode A: drop_tag ---
    let sink_drop = Arc::new(MetricsSinkState::default());
    let sink_drop_addr = start_metrics_http_sink(Arc::clone(&sink_drop)).await;
    let running_drop = server::start(test_config(
        sink_drop_addr,
        CardinalityConfig {
            enabled: true,
            max_cardinality_mem: ByteSize::bytes(2 * 1024 * 1024),
            default_max_label_cardinality: 32,
            window_interval: HumanDuration::from_duration(Duration::from_hours(1)),
            action: CardinalityAction::DropTag,
            allowlist_keys: vec!["env".to_owned()],
            metric_overrides: BTreeMap::new(),
        },
    ))
    .await
    .unwrap();

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    for b in 0..8usize {
        let wire = build_all_five_metric_types_batch("billing", b * 50, 50);
        assert_eq!(
            post_http_metrics(&client, running_drop.http_addr, wire, None).await,
            StatusCode::OK
        );
    }
    running_drop.shutdown().await;

    let dropped_uids = sink_drop.distinct_label_values("m.sum", "user_id");
    assert!(
        !dropped_uids.contains("__overflow__"),
        "drop_tag must remove attribute rather than emitting __overflow__"
    );
    assert!(
        dropped_uids.len() <= 100,
        "drop_tag allowed {} unique user_id values",
        dropped_uids.len()
    );
    assert_eq!(sink_drop.distinct_label_values("m.sum", "env").len(), 1);

    // --- Mode B: audit_only ---
    let sink_audit = Arc::new(MetricsSinkState::default());
    let sink_audit_addr = start_metrics_http_sink(Arc::clone(&sink_audit)).await;
    let running_audit = server::start(test_config(
        sink_audit_addr,
        CardinalityConfig {
            enabled: true,
            max_cardinality_mem: ByteSize::bytes(2 * 1024 * 1024),
            default_max_label_cardinality: 32,
            window_interval: HumanDuration::from_duration(Duration::from_hours(1)),
            action: CardinalityAction::AuditOnly,
            allowlist_keys: vec!["env".to_owned()],
            metric_overrides: BTreeMap::new(),
        },
    ))
    .await
    .unwrap();

    for b in 0..4usize {
        let wire = build_all_five_metric_types_batch("audit-svc", b * 50, 50);
        assert_eq!(
            post_http_metrics(&client, running_audit.http_addr, wire, None).await,
            StatusCode::OK
        );
    }
    let prom_audit = fetch_admin_metrics(&client, running_audit.admin_addr).await;
    assert!(prom_audit.contains("hallow_metrics_batches_rewritten_total 0"));
    assert!(
        prom_audit.contains("hallow_cardinality_quarantined_total{service=\"audit-svc\",metric=\"m.sum\",label_key=\"user_id\"}")
    );
    running_audit.shutdown().await;

    // AuditOnly must forward all 200 unique user_id values unmodified!
    assert_eq!(
        sink_audit.distinct_label_values("m.sum", "user_id").len(),
        200
    );
}

#[tokio::test]
async fn disabled_cardinality_firewall_passes_metrics_unmodified() {
    let sink_state = Arc::new(MetricsSinkState::default());
    let sink_addr = start_metrics_http_sink(Arc::clone(&sink_state)).await;
    let running = server::start(test_config(
        sink_addr,
        CardinalityConfig {
            enabled: false,
            ..Default::default()
        },
    ))
    .await
    .unwrap();

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let attrs: [(&[u8], &[u8]); 1] = [(b"env", b"prod")];
    let dps: Vec<hallow::cardinality::SyntheticDataPoint<'_>> =
        (0..10).map(|i| (attrs.as_slice(), i)).collect();
    let wire = encode_synthetic_metrics_batch(b"payments", b"tx.total", &dps);
    assert_eq!(
        post_http_metrics(&client, running.http_addr, wire, None).await,
        StatusCode::OK
    );
    running.shutdown().await;

    assert_eq!(sink_state.batch_count(), 1);
    assert_eq!(sink_state.total_datapoints("tx.total"), 10);
}
