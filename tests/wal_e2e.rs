#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bytes::Bytes;
use hallow::config::HallowConfig;
use hallow::server;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use prost::Message;
use std::collections::HashSet;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;

fn error_trace_batch(ids: &[u64]) -> Bytes {
    let spans: Vec<Span> = ids
        .iter()
        .map(|&id| {
            let mut tid = [0u8; 16];
            tid[8..16].copy_from_slice(&id.to_be_bytes());
            Span {
                trace_id: tid.to_vec(),
                span_id: id.to_be_bytes().to_vec(),
                name: "POST /checkout".to_owned(),
                start_time_unix_nano: 1_000_000_000,
                end_time_unix_nano: 1_050_000_000,
                status: Some(Status {
                    code: 2,
                    ..Default::default()
                }),
                ..Default::default()
            }
        })
        .collect();
    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![KeyValue {
                    key: "service.name".to_owned(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::StringValue("payments".to_owned())),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                spans,
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    Bytes::from(req.encode_to_vec())
}

fn wal_config_toml(sink_addr: SocketAddr, wal_dir: &std::path::Path) -> String {
    format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[arena]
max_trace_mem = "16MiB"
decision_wait = "120ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
batch_max_spans = 4
flush_interval = "50ms"
timeout = "120ms"
max_retries = 1

[hot_export.wal]
enabled = true
dir = "{}"
max_disk_bytes = "2MiB"
segment_bytes = "64KiB"
replay_interval = "80ms"
"#,
        wal_dir.display()
    )
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn disk_wal_survives_downstream_outage_and_hallow_restart_with_100pct_error_replay() {
    let wal_dir = std::env::temp_dir().join(format!("hallow-wal-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&wal_dir);

    // Reserve an ephemeral port for the downstream vendor, then DROP it to simulate vendor outage!
    let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = reserved.local_addr().unwrap();
    drop(reserved);

    let cfg_toml = wal_config_toml(sink_addr, &wal_dir);

    // --- Phase 1: Vendor is DOWN -> send 12 error traces -> spilled safely to disk WAL! ---
    let srv1 = server::start(HallowConfig::from_toml_str(&cfg_toml).unwrap())
        .await
        .unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    let trace_ids: Vec<u64> = (101..=112).collect();
    for chunk in trace_ids.chunks(4) {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/traces", srv1.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(error_trace_batch(chunk)))
            .unwrap();
        assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if srv1
            .exporter_metrics
            .wal
            .spilled_batches
            .load(Ordering::Relaxed)
            >= 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        srv1.exporter_metrics
            .wal
            .spilled_batches
            .load(Ordering::Relaxed)
            >= 3,
        "failed error trace batches must spill to disk WAL"
    );
    assert!(
        srv1.exporter_metrics.wal.disk_bytes.load(Ordering::Relaxed) > 0,
        "WAL disk_bytes gauge must be non-zero during outage"
    );
    assert_eq!(
        srv1.exporter_metrics
            .trace_spans_sent
            .load(Ordering::Relaxed),
        0
    );

    // --- Phase 2: Full Hallow restart while vendor is still down! ---
    srv1.shutdown().await;

    // --- Phase 3: Downstream vendor recovers on sink_addr -> restart Hallow -> 100% replay! ---
    let received_ids = Arc::new(Mutex::new(HashSet::<[u8; 16]>::new()));
    let recv_ref = Arc::clone(&received_ids);
    let (sink_stop_tx, mut sink_stop_rx) = watch::channel(false);
    let listener = TcpListener::bind(sink_addr).await.unwrap();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = sink_stop_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let recv_ref = Arc::clone(&recv_ref);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let recv_ref = Arc::clone(&recv_ref);
                            async move {
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                if let Ok(d) = ExportTraceServiceRequest::decode(body.as_ref()) {
                                    let mut guard = recv_ref.lock().unwrap();
                                    for rs in &d.resource_spans {
                                        for ss in &rs.scope_spans {
                                            for sp in &ss.spans {
                                                if sp.trace_id.len() == 16 {
                                                    let mut tid = [0u8; 16];
                                                    tid.copy_from_slice(&sp.trace_id);
                                                    guard.insert(tid);
                                                }
                                            }
                                        }
                                    }
                                }
                                Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                            }
                        });
                        let _ = AutoServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let srv2 = server::start(HallowConfig::from_toml_str(&cfg_toml).unwrap())
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if received_ids.lock().unwrap().len() == trace_ids.len()
            && srv2.exporter_metrics.wal.disk_bytes.load(Ordering::Relaxed) == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    assert_eq!(
        received_ids.lock().unwrap().len(),
        trace_ids.len(),
        "recovered Hallow must replay 100% of spilled error traces across restart"
    );
    assert!(
        srv2.exporter_metrics
            .wal
            .replayed_batches
            .load(Ordering::Relaxed)
            >= 3
    );
    assert_eq!(
        srv2.exporter_metrics.wal.disk_bytes.load(Ordering::Relaxed),
        0,
        "WAL disk_bytes must drop back to 0 once all segments are replayed"
    );

    // Verify Prometheus /metrics publishes all WAL counters cleanly.
    let prom_resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/metrics", srv2.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let prom_text = String::from_utf8(
        prom_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(prom_text.contains("hallow_wal_replayed_batches_total "));
    assert!(prom_text.contains("hallow_wal_disk_bytes 0"));

    srv2.shutdown().await;
    let _ = sink_stop_tx.send(true);
    let _ = fs::remove_dir_all(&wal_dir);
}
