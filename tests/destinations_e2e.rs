//! Live end-to-end integration tests verifying `[destinations]` multi-destination fan-out,
//! outage isolation, DLQ spill & `POST /-/dlq/replay`, cold Parquet archival, and
//! `POST /-/replay` cold-to-hot replay through a real `RunningServer`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use hallow::config::HallowConfig;
use hallow::destinations::{
    DestinationConfig, DestinationKind, DestinationRouteConfig, DestinationsConfig,
};
use hallow::server;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

async fn spawn_live_sink() -> (
    SocketAddr,
    Arc<AtomicBool>,
    Arc<Mutex<Vec<String>>>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let down = Arc::new(AtomicBool::new(false));
    let payloads = Arc::new(Mutex::new(Vec::new()));
    let d_c = Arc::clone(&down);
    let p_c = Arc::clone(&payloads);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let d_i = Arc::clone(&d_c);
            let p_i = Arc::clone(&p_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let d_r = Arc::clone(&d_i);
                    let p_r = Arc::clone(&p_i);
                    async move {
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();
                        let mut resp = Response::new(Full::new(Bytes::new()));
                        if d_r.load(Ordering::Relaxed) {
                            *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                        } else {
                            p_r.lock()
                                .unwrap()
                                .push(String::from_utf8_lossy(&body).into_owned());
                            *resp.status_mut() = StatusCode::OK;
                        }
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, down, payloads, handle)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_server_fanout_pii_redaction_outage_dlq_and_cold_replay() {
    let (ch_addr, _ch_down, ch_bodies, ch_srv) = spawn_live_sink().await;
    let (splunk_addr, splunk_down, splunk_bodies, splunk_srv) = spawn_live_sink().await;
    let (loki_addr, _loki_down, loki_bodies, loki_srv) = spawn_live_sink().await;
    let (replay_addr, _rep_down, replay_bodies, replay_srv) = spawn_live_sink().await;

    // Simulate Splunk outage BEFORE traffic arrives
    splunk_down.store(true, Ordering::Relaxed);

    let root = std::env::temp_dir().join(format!("hallow-dest-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let lake_dir = root.join("lake");
    let dlq_dir = root.join("dlq");
    std::fs::create_dir_all(&lake_dir).unwrap();
    std::fs::create_dir_all(&dlq_dir).unwrap();

    let mut cfg = HallowConfig::default();
    cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.engine_shards = 1;
    cfg.ingress.admin_auth_token = "e2e-admin-secret".to_owned();
    cfg.hot_export.enabled = false;
    cfg.pii.enabled = true;
    cfg.cold_tap.enabled = true;
    cfg.cold_tap.destination = format!("file://{}", lake_dir.display());
    cfg.cold_tap.flush_interval = hallow::config::HumanDuration::parse("100ms").unwrap();
    cfg.cold_tap.max_rows = 100;
    cfg.sources.syslog.enabled = true;
    cfg.sources.syslog.tcp_addr = "127.0.0.1:0".to_owned();
    cfg.sources.syslog.udp_addr = String::new();
    cfg.sources.http.enabled = true;
    cfg.sources.http.addr = "127.0.0.1:0".to_owned();

    cfg.destinations = DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "clickhouse_live".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{ch_addr}"),
                max_retries: 0,
                batch_max_wait_ms: 50,
                ..Default::default()
            },
            DestinationConfig {
                name: "splunk_flaky".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{splunk_addr}"),
                max_retries: 0,
                batch_max_wait_ms: 50,
                dlq_uri: format!("file://{}", dlq_dir.display()),
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_live".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: format!("http://{loki_addr}"),
                max_retries: 0,
                batch_max_wait_ms: 50,
                ..Default::default()
            },
        ],
        routes: vec![DestinationRouteConfig {
            name: "fanout_all".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec![
                "clickhouse_live".to_owned(),
                "splunk_flaky".to_owned(),
                "loki_live".to_owned(),
            ],
            pool_mode: "fanout".to_owned(),
            final_route: true,
            ..Default::default()
        }],
    };
    cfg.validate().unwrap();

    let srv = server::start(cfg).await.unwrap();
    let http_client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    // 1. Send live Syslog RFC 5424 TCP log containing PII (email)
    let syslog_addr = srv.source_addrs.syslog_tcp.unwrap();
    let mut tcp = TcpStream::connect(syslog_addr).await.unwrap();
    tcp.write_all(
        b"<131>1 2025-05-01T12:00:00Z host1 payments 101 - - card declined for alice@example.com\n",
    )
    .await
    .unwrap();
    tcp.shutdown().await.unwrap();

    // 2. Send live Splunk HEC JSON log via HTTP intake
    let intake_addr = srv.source_addrs.http_intake.unwrap();
    let hec_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{intake_addr}/services/collector/event"))
        .body(Full::new(Bytes::from_static(
            br#"{"time":1746100800,"host":"web-1","sourcetype":"payments","event":"refund alert user=bob@example.com"}"#,
        )))
        .unwrap();
    let hec_resp = http_client.request(hec_req).await.unwrap();
    assert_eq!(hec_resp.status(), StatusCode::OK);

    // Wait for fan-out delivery, DLQ spill, and cold Parquet flush
    tokio::time::sleep(Duration::from_millis(450)).await;

    // Healthy ClickHouse & Loki received BOTH logs with PII redacted and 0 leaks!
    let ch_joined = ch_bodies.lock().unwrap().join("\n");
    let loki_joined = loki_bodies.lock().unwrap().join("\n");
    assert!(ch_joined.contains("card declined"), "ch={ch_joined}");
    assert!(ch_joined.contains("refund alert"), "ch={ch_joined}");
    assert!(!ch_joined.contains("alice@example.com"));
    assert!(!ch_joined.contains("bob@example.com"));
    assert!(loki_joined.contains("card declined"));
    assert!(!loki_joined.contains("alice@example.com"));
    // Downed Splunk received 0 live deliveries while spilling to DLQ
    assert!(splunk_bodies.lock().unwrap().is_empty());

    // 3. Verify /metrics exposes destination counters
    let metrics_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{}/metrics", srv.admin_addr))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let metrics_resp = http_client.request(metrics_req).await.unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_txt = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_txt.contains("hallow_dest_events_sent_total"));
    assert!(metrics_txt.contains("hallow_dest_dlq_written_total{dest=\"splunk_flaky\""));

    // 4. Verify admin auth & method validation on /-/dlq/replay and /-/replay
    let unauth = http_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/dlq/replay", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let wrong_method_dlq = http_client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/-/dlq/replay", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_method_dlq.status(), StatusCode::METHOD_NOT_ALLOWED);

    let wrong_method_rep = http_client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/-/replay", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_method_rep.status(), StatusCode::METHOD_NOT_ALLOWED);

    let unauth_rep = http_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/replay", srv.admin_addr))
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_rep.status(), StatusCode::UNAUTHORIZED);

    let bad_rep = http_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/replay", srv.admin_addr))
                .header("Authorization", "Bearer e2e-admin-secret")
                .body(Full::new(Bytes::from_static(b"not valid toml = =")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_rep.status(), StatusCode::BAD_REQUEST);

    // 5. Bring Splunk back online and trigger live POST /-/dlq/replay?dest=splunk_flaky
    splunk_down.store(false, Ordering::Relaxed);
    let dlq_resp = http_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{}/-/dlq/replay?dest=splunk_flaky",
                    srv.admin_addr
                ))
                .header("Authorization", "Bearer e2e-admin-secret")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dlq_resp.status(), StatusCode::OK);
    let dlq_json = String::from_utf8(
        dlq_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(dlq_json.contains("\"failed\":0"), "dlq_json={dlq_json}");
    let splunk_joined = splunk_bodies.lock().unwrap().join("\n");
    assert!(
        splunk_joined.contains("card declined"),
        "splunk={splunk_joined}"
    );
    assert!(!splunk_joined.contains("alice@example.com"));

    // 6. Trigger live Cold-to-Hot Parquet Replay via POST /-/replay into replay_sink!
    // (the archive writes its file in the background, and a slow disk can take a while)
    let has_file = |dir: &std::path::Path| {
        glob::glob(&format!("{}/**/*.parquet", dir.display()))
            .unwrap()
            .next()
            .is_some()
    };
    for _ in 0..100 {
        if has_file(&lake_dir) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let replay_body = format!(
        "{{\"source\":\"file://{}\",\"signal\":\"logs\",\"service\":\"payments\",\"body_regex\":\"card declined\",\"target\":{{\"kind\":\"clickhouse\",\"endpoint\":\"http://{replay_addr}\",\"max_retries\":0}}}}",
        lake_dir.display()
    );
    let rep_resp = http_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/replay", srv.admin_addr))
                .header("Authorization", "Bearer e2e-admin-secret")
                .body(Full::new(Bytes::from(replay_body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rep_resp.status(), StatusCode::OK);
    let rep_json = String::from_utf8(
        rep_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        rep_json.contains("\"rows_replayed\":1"),
        "rep_json={rep_json}"
    );
    let rep_joined = replay_bodies.lock().unwrap().join("\n");
    assert!(rep_joined.contains("card declined"), "rep={rep_joined}");

    // 7. Clean graceful shutdown
    srv.shutdown().await;
    ch_srv.abort();
    splunk_srv.abort();
    loki_srv.abort();
    replay_srv.abort();
    let _ = std::fs::remove_dir_all(&root);
}
