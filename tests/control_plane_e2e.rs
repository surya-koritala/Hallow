//! Live End-to-End Control Plane, Fleet Canary Rollout, Live Capture SSE,
//! Pipeline Preview, RBAC, Hash-Chained Audit Log, and Embedded UI verification.
//!
//! Spins up a real `hallow leader` + 2 real live `RunningServer` workers + a real
//! downstream OTLP receiver (zero mocks) and proves zero-downtime HMAC-verified
//! policy convergence, live 50% canary isolation, 1-click rollback, real SSE
//! capture streaming, RBAC enforcement, and cryptographic audit integrity.

#![cfg(feature = "enterprise")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::enterprise::auth::{AuthConfig, Principal, Role, TokenRule};
use hallow::enterprise::fleet::{LeaderConfig, start_leader};
use hallow::server;
use hallow::sources::OtlpLogBatchEncoder;
use hallow::tls::{HallowHttpClient, build_http_client};
use hallow::wire::scan_export_logs_request;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

async fn wait_until<F>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    cond()
}

async fn http_req(
    client: &HallowHttpClient,
    method: Method,
    url: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (StatusCode, String) {
    let mut b = Request::builder().method(method).uri(url);
    if let Some(tok) = token {
        b = b.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    if body.is_some() {
        b = b.header(CONTENT_TYPE, "application/json");
    }
    let req = b
        .body(Full::new(Bytes::from(body.unwrap_or("").to_owned())))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Read a live stream until `wanted` was in it.
async fn read_until(stream: &mut Response<hyper::body::Incoming>, wanted: &str) -> String {
    let mut seen = String::new();
    let read = async {
        while !seen.contains(wanted) {
            let frame = stream.body_mut().frame().await.unwrap().unwrap();
            seen.push_str(&String::from_utf8_lossy(frame.data_ref().unwrap()));
        }
    };
    let in_time = tokio::time::timeout(Duration::from_secs(10), read).await;
    assert!(in_time.is_ok(), "no {wanted:?} in {seen:?}");
    seen
}

async fn send_otlp_log(
    client: &HallowHttpClient,
    http_addr: SocketAddr,
    service: &str,
    body: &str,
) {
    let mut enc = OtlpLogBatchEncoder::new("e2e");
    enc.push_record(
        service.as_bytes(),
        1_700_000_000_000_000_000,
        17,
        b"ERROR",
        body.as_bytes(),
        &[],
    );
    let (wire, _) = enc.finish().unwrap();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{http_addr}/v1/logs"))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(wire))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn live_fleet_canary_rollout_sse_capture_preview_rbac_and_rollback() {
    let dir = std::env::temp_dir().join(format!("hallow-cp-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    // 1. Start a real downstream OTLP HTTP sink capturing delivered log bodies.
    let received_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let sink_store = Arc::clone(&received_bodies);
    let sink_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = sink_listener.accept().await else {
                break;
            };
            let st = Arc::clone(&sink_store);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        let raw = req.into_body().collect().await.unwrap().to_bytes();
                        let _ = scan_export_logs_request(&raw, |log| {
                            let body = String::from_utf8_lossy(log.body).into_owned();
                            if let Ok(mut g) = st.lock() {
                                g.push(body);
                            }
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 2. Start real Hallow Fleet Leader with RBAC, HMAC signing, & persistent audit chain.
    let signing_secret = "e2e-hmac-signing-key-256";
    let leader = start_leader(LeaderConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        data_dir: Some(dir.clone()),
        signing_secret: signing_secret.to_owned(),
        auth: AuthConfig {
            tokens: vec![
                TokenRule {
                    subject: "root-admin".to_owned(),
                    token: "tok-admin".to_owned(),
                    role: Role::Admin,
                    groups: vec!["*".to_owned()],
                    ..Default::default()
                },
                TokenRule {
                    subject: "fleet-editor".to_owned(),
                    token: "tok-editor".to_owned(),
                    role: Role::Editor,
                    groups: vec!["prod-fleet".to_owned()],
                    ..Default::default()
                },
                TokenRule {
                    subject: "ops-worker".to_owned(),
                    token: "tok-worker".to_owned(),
                    role: Role::Operator,
                    groups: vec!["*".to_owned()],
                    ..Default::default()
                },
                TokenRule {
                    subject: "machine".to_owned(),
                    token: "tok-machine".to_owned(),
                    role: Role::Machine,
                    groups: vec!["*".to_owned()],
                    ..Default::default()
                },
                TokenRule {
                    subject: "readonly-viewer".to_owned(),
                    token: "tok-viewer".to_owned(),
                    role: Role::Viewer,
                    groups: vec!["prod-fleet".to_owned()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();
    let leader_url = format!("http://{}", leader.addr);
    let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

    // 3. Verify RBAC 401/403/201 enforcement over live HTTP.
    let (st, _) = http_req(
        &client,
        Method::GET,
        &format!("{leader_url}/api/v1/groups"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups"),
        Some("tok-viewer"),
        Some(r#"{"name":"prod-fleet","description":"denied"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups"),
        Some("tok-admin"),
        Some(r#"{"name":"prod-fleet","description":"Live E2E group"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // Editor scoped to `prod-fleet` cannot touch `default` group -> 403
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/default/bundles"),
        Some("tok-editor"),
        Some(r#"{"config_toml":"[pii]\nenabled = true\n","description":"blocked"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Settings go to machines with the secrets in them, and to people without.
    let with_secret = r#"{"config_toml":"[destinations]\nenabled = true\n[[destinations.destinations]]\nname = \"s\"\nkind = \"splunk_hec\"\nendpoint = \"http://127.0.0.1:1\"\ntoken = \"s3cret\"\n","description":"x"}"#;
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/default/bundles"),
        Some("tok-admin"),
        Some(with_secret),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    for (token, sees_it) in [
        ("tok-machine", true),
        ("tok-admin", true),
        ("tok-worker", false),
    ] {
        let url = format!("{leader_url}/api/v1/bundles/default/1");
        let (st, settings) = http_req(&client, Method::GET, &url, Some(token), None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(settings.contains("s3cret"), sees_it, "{token}: {settings}");
        assert_eq!(
            settings.contains("(hidden)"),
            !sees_it,
            "{token}: {settings}"
        );
    }

    // 4. Start 2 real live Hallow data-plane workers attached to the Leader!
    let make_worker_cfg = |wid: &str| {
        let toml_cfg = format!(
            r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1

[logs]
enabled = false

[hot_export]
enabled = true
protocol = "http"
endpoint = "http://{sink_addr}"
flush_interval = "50ms"

[destinations]
enabled = true

[[destinations.destinations]]
name = "otlp_mirror"
kind = "otlp_http"
endpoint = "http://{sink_addr}"
signals = ["logs"]
compression = "none"

[control_plane]
enabled = true
leader_url = "{leader_url}"
worker_group = "prod-fleet"
worker_id = "{wid}"
auth_token = "tok-machine"
signing_secret = "{signing_secret}"
heartbeat_interval_ms = 120
"#
        );
        HallowConfig::from_toml_str(&toml_cfg).unwrap()
    };

    let worker_a = server::start(make_worker_cfg("worker-alpha"))
        .await
        .unwrap();
    let worker_b = server::start(make_worker_cfg("worker-beta")).await.unwrap();

    // Wait for both workers to register with the Leader.
    let registered = wait_until(Duration::from_secs(5), || {
        let j = leader.fleet.workers_json(&Principal::local_admin());
        j.contains("worker-alpha") && j.contains("worker-beta")
    })
    .await;
    assert!(registered, "both workers should register via heartbeats");

    // 5. Upload signed bundle v1 (PII off) -> deploy 100% -> verify BOTH workers converge to v1!
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/prod-fleet/bundles"),
        Some("tok-editor"),
        Some(r#"{"config_toml":"[pii]\nenabled = false\n\n[logs]\nenabled = false\n","description":"baseline v1"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/prod-fleet/deploy"),
        Some("tok-editor"),
        Some(r#"{"version":1,"canary_pct":100}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let ag_a = worker_a.worker_agent.as_ref().unwrap();
    let ag_b = worker_b.worker_agent.as_ref().unwrap();
    assert!(
        wait_until(Duration::from_secs(5), || {
            ag_a.applied_version.load(Ordering::Acquire) == 1
                && ag_b.applied_version.load(Ordering::Acquire) == 1
        })
        .await,
        "both workers must converge to v1"
    );

    // 6. Upload signed bundle v2 (PII email redaction ON) + check diff + deploy 50% CANARY!
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/prod-fleet/bundles"),
        Some("tok-editor"),
        Some(r#"{"config_toml":"[pii]\nenabled = true\ndefault_action = \"mask\"\ndetect_email = true\n\n[logs]\nenabled = false\n","description":"enable pii v2"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let (st, diff_body) = http_req(
        &client,
        Method::GET,
        &format!("{leader_url}/api/v1/groups/prod-fleet/diff?from=1&to=2"),
        Some("tok-viewer"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(diff_body.contains("+enabled = true"));

    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/prod-fleet/deploy"),
        Some("tok-editor"),
        Some(r#"{"version":2,"canary_pct":50}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Wait until EXACTLY ONE worker is on v2 (canary) and ONE stays on v1 (stable)!
    let canary_split = wait_until(Duration::from_secs(5), || {
        let va = ag_a.applied_version.load(Ordering::Acquire);
        let vb = ag_b.applied_version.load(Ordering::Acquire);
        (va == 2 && vb == 1) || (va == 1 && vb == 2)
    })
    .await;
    assert!(
        canary_split,
        "50% canary must split 2 workers into 1 on v2 and 1 on v1"
    );

    // 7. Prove live traffic isolation between canary worker (redacts PII) and stable worker (passthrough)!
    let (canary_addr, stable_addr) = if ag_a.applied_version.load(Ordering::Acquire) == 2 {
        (worker_a.http_addr, worker_b.http_addr)
    } else {
        (worker_b.http_addr, worker_a.http_addr)
    };
    send_otlp_log(
        &client,
        canary_addr,
        "checkout-api",
        "canary user=alice@example.com",
    )
    .await;
    send_otlp_log(
        &client,
        stable_addr,
        "checkout-api",
        "stable user=bob@example.com",
    )
    .await;

    let got_both = wait_until(Duration::from_secs(5), || {
        let bodies = received_bodies.lock().unwrap();
        bodies.iter().any(|b| b.contains("canary user="))
            && bodies.iter().any(|b| b.contains("stable user="))
    })
    .await;
    assert!(
        got_both,
        "downstream OTLP sink should receive both canary and stable logs"
    );
    {
        let bodies = received_bodies.lock().unwrap();
        assert!(
            bodies
                .iter()
                .any(|b| b.contains("canary user=") && !b.contains("alice@example.com")),
            "canary worker v2 MUST redact email live! got: {bodies:?}"
        );
        assert!(
            bodies
                .iter()
                .any(|b| b.contains("stable user=bob@example.com")),
            "stable worker v1 MUST leave email untouched until promoted! got: {bodies:?}"
        );
    }

    // 8. Promote v2 to 100%, verify convergence, then trigger 1-CLICK ROLLBACK -> both revert to v1!
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/prod-fleet/deploy"),
        Some("tok-editor"),
        Some(r#"{"version":2,"canary_pct":100}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        wait_until(Duration::from_secs(5), || {
            ag_a.applied_version.load(Ordering::Acquire) == 2
                && ag_b.applied_version.load(Ordering::Acquire) == 2
        })
        .await,
        "100% promote must converge both workers to v2"
    );

    let (st, rb_body) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/groups/prod-fleet/rollback"),
        Some("tok-editor"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rb_body.contains("\"active_version\":1"));
    assert!(
        wait_until(Duration::from_secs(5), || {
            ag_a.applied_version.load(Ordering::Acquire) == 1
                && ag_b.applied_version.load(Ordering::Acquire) == 1
        })
        .await,
        "1-click rollback must revert both workers live to v1"
    );

    // 9. Live Data Capture SSE stream (real TCP SSE frames while OTLP logs flow!)
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "http://{}/api/v1/capture/stream?service=checkout*",
            worker_a.admin_addr
        ))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut sse_resp = client.request(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert_eq!(
        sse_resp.headers().get(CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );
    read_until(&mut sse_resp, "connected").await;
    send_otlp_log(
        &client,
        worker_a.http_addr,
        "checkout-api",
        "live-sse-capture-payload for bob@example.com",
    )
    .await;
    let seen = read_until(&mut sse_resp, "live-sse-capture-payload").await;
    assert!(seen.contains("event: telemetry"), "{seen}");
    read_until(&mut sse_resp, "event: rate\ndata: {\"came_in\":").await;
    drop(sse_resp);

    // 10. Pipeline Preview API + Embedded SolidJS UI Assets + Audit Chain Verification!
    let preview_payload = r#"{
      "config_toml": "[pii]\nenabled = true\ndetect_email = true\n",
      "events": [{"service":"checkout-api","severity":17,"body":"failed for user@example.com"}],
      "use_captured": false,
      "cost_per_gb_usd": 2.5,
      "daily_gb": 1000,
      "iterations": 5
    }"#;
    let (st, prev_body) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/preview"),
        Some("tok-viewer"),
        Some(preview_payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(prev_body.contains("\"pii_redactions_total\":1"));
    assert!(!prev_body.contains("\"after_body\":\"failed for user@example.com\""));

    let (st, audit_verify) = http_req(
        &client,
        Method::GET,
        &format!("{leader_url}/api/v1/audit/verify"),
        Some("tok-viewer"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(audit_verify.contains("\"valid\":true"));

    // Verify standalone worker Control Plane APIs (overview, whoami, destinations, capture, preview)
    let worker_admin = format!("http://{}", worker_a.admin_addr);
    let (st, w_ov) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/overview"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(w_ov.contains("\"mode\":\"standalone\""));
    let (st, w_me) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/whoami"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(w_me.contains("\"mode\":\"standalone\""));
    let (st, w_dst) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/destinations"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(w_dst.contains("otlp_mirror"));
    // Check standalone preview error paths (405 + 400)
    assert_eq!(
        http_req(
            &client,
            Method::GET,
            &format!("{worker_admin}/api/v1/preview"),
            None,
            None,
        )
        .await
        .0,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            &format!("{worker_admin}/api/v1/preview"),
            None,
            Some("bad"),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            &format!("{worker_admin}/api/v1/preview"),
            None,
            Some(r#"{"config_toml":"[broken"}"#),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Tap an OTLP trace batch through worker ingress while capture is active!
    let trace_req = opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest {
        resource_spans: vec![opentelemetry_proto::tonic::trace::v1::ResourceSpans {
            scope_spans: vec![opentelemetry_proto::tonic::trace::v1::ScopeSpans {
                spans: vec![opentelemetry_proto::tonic::trace::v1::Span {
                    trace_id: vec![9; 16],
                    span_id: vec![8; 8],
                    name: "GET /health".to_owned(),
                    start_time_unix_nano: 1_000,
                    end_time_unix_nano: 2_000,
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let trace_wire = prost::Message::encode_to_vec(&trace_req);
    let tr = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", worker_a.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from(trace_wire)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tr.status(), StatusCode::OK);
    // Verify standalone reload_from_toml error branch & admin auth check on /api/v1/preview & /api/v1/capture
    assert!(worker_a.reload_from_toml("[broken").is_err());
    let auth_worker = server::start(
        HallowConfig::from_toml_str(
            r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
admin_auth_token = "adm-secret"
[hot_export]
enabled = false
"#,
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let aw = format!("http://{}", auth_worker.admin_addr);
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            &format!("{aw}/api/v1/preview"),
            None,
            Some("{}")
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    // Without the key nobody reads its settings or its logs, and probes still work.
    for (path, key, expected) in [
        ("/api/v1/capture", None, StatusCode::UNAUTHORIZED),
        ("/api/v1/capture/stream", None, StatusCode::UNAUTHORIZED),
        ("/api/v1/config", None, StatusCode::UNAUTHORIZED),
        ("/api/v1/overview", Some("wrong"), StatusCode::UNAUTHORIZED),
        ("/api/v1/config", Some("adm-secret"), StatusCode::OK),
        ("/healthz", None, StatusCode::OK),
        ("/metrics", None, StatusCode::OK),
        ("/", None, StatusCode::OK),
    ] {
        let (status, _) = http_req(&client, Method::GET, &format!("{aw}{path}"), key, None).await;
        assert_eq!(status, expected, "{path}");
    }
    auth_worker.shutdown().await;
    // The leader shows the live logs of all machines, and says which one each is from.
    let live = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "{leader_url}/api/v1/capture/stream?service=checkout*"
        ))
        .header(AUTHORIZATION, "Bearer tok-viewer")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let mut live = client.request(live).await.unwrap();
    assert_eq!(live.status(), StatusCode::OK);
    read_until(&mut live, "event: machines\ndata: {\"running\":2").await;
    for (worker, id, text) in [
        (&worker_a, "worker-alpha", "seen-on-a"),
        (&worker_b, "worker-beta", "seen-on-b"),
    ] {
        assert!(
            wait_until(Duration::from_secs(5), || worker.capture.watcher_count()
                > 0)
            .await
        );
        send_otlp_log(&client, worker.http_addr, "checkout-api", text).await;
        let seen = read_until(&mut live, &format!("{text}\"")).await;
        let event = seen.lines().find(|line| line.contains(text)).unwrap();
        let event: serde_json::Value = serde_json::from_str(&event["data: ".len()..]).unwrap();
        assert_eq!(event["worker"], id);
        assert_eq!(event["group"], "prod-fleet");
    }
    drop(live);
    for worker in [&worker_a, &worker_b] {
        assert!(
            wait_until(Duration::from_secs(5), || worker.capture.watcher_count()
                == 0)
            .await
        );
    }
    let (st, snapshot) = http_req(
        &client,
        Method::GET,
        &format!("{leader_url}/api/v1/capture?service=checkout*"),
        Some("tok-viewer"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        snapshot.contains("seen-on-a") && snapshot.contains("seen-on-b"),
        "{snapshot}"
    );
    let (st, w_snap) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/capture?service=checkout*"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(w_snap.contains("seen-on-a") && !w_snap.contains("seen-on-b"));
    let (st, w_prev) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/preview"),
        None,
        Some(preview_payload),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(w_prev.contains("\"pii_redactions_total\":1"));

    // Exercise live connection probe on both Standalone Worker and Leader!
    let (st, _) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/connections/test"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);
    let probe_body = format!(r#"{{"kind":"clickhouse","endpoint":"{leader_url}/healthz"}}"#);
    let (st, w_probe) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/connections/test"),
        None,
        Some(&probe_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(w_probe.contains("\"reachable\":true"));
    let (st, l_probe) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/connections/test"),
        Some("tok-worker"),
        Some(&probe_body),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(l_probe.contains("\"reachable\":true"));
    assert!(!l_probe.contains("tested_by"));
    // For a group one of its machines does the test.
    let for_group = probe_body.replacen('{', r#"{"group":"prod-fleet","#, 1);
    let url = format!("{leader_url}/api/v1/connections/test");
    let tested = http_req(
        &client,
        Method::POST,
        &url,
        Some("tok-worker"),
        Some(&for_group),
    );
    let (st, tested) = tested.await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        tested.contains("\"reachable\":true") && tested.contains("\"tested_by\":\"worker-"),
        "{tested}"
    );
    // It sends a log to a destination that it has, or to one that somebody wants to add.
    let settings = |port: &str| {
        let toml = format!(
            "[[destinations.destinations]]\nname = \"new\"\nkind = \"otlp_http\"\nendpoint = \"http://{port}\""
        );
        serde_json::json!({"group": "prod-fleet", "settings": toml}).to_string()
    };
    let known = r#"{"group":"prod-fleet","name":"otlp_mirror"}"#.to_owned();
    let nobody = r#"{"group":"","name":"otlp_mirror"}"#.to_owned();
    let new = settings(&sink_addr.to_string());
    for (key, body, status, expected) in [
        ("tok-worker", &known, 200, "\"delivered\":true"),
        ("tok-editor", &new, 200, "a test log arrived"),
        (
            "tok-editor",
            &settings("127.0.0.1:1"),
            200,
            "\"delivered\":false",
        ),
        // (the settings can name any variable, so this takes the right to change them)
        ("tok-worker", &new, 403, "cannot test"),
        ("tok-viewer", &known, 403, ""),
        ("tok-worker", &nobody, 400, "nothing was sent"),
    ] {
        let (st, tested) = http_req(&client, Method::POST, &url, Some(key), Some(body)).await;
        assert_eq!(st.as_u16(), status, "{body}: {tested}");
        assert!(tested.contains(expected), "{body}: {tested}");
    }
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/connections/test"),
        None,
        Some(r#"{"kind":"kafka","endpoint":""}"#),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Also exercise Leader -> Worker SSE proxy & DLQ replay proxy live!
    let (st, dlq_proxy) = http_req(
        &client,
        Method::POST,
        &format!("{leader_url}/api/v1/dlq/replay?dest=none"),
        Some("tok-worker"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(dlq_proxy.contains("\"scanned\":0"));
    assert!(dlq_proxy.contains("\"answered\":2"), "{dlq_proxy}");

    // Verify embedded SolidJS assets serve HTTP 200 on BOTH Leader and Standalone Worker (GET + HEAD)!
    for base in [&leader_url, &worker_admin] {
        for path in [
            "/",
            "/assets/hallow-ui.js",
            "/assets/hallow-ui.css",
            "/assets/logo.svg",
        ] {
            let (code, body) =
                http_req(&client, Method::GET, &format!("{base}{path}"), None, None).await;
            assert_eq!(code, StatusCode::OK, "asset {base}{path} failed");
            assert!(!body.is_empty());
        }
        let (head_code, _) = http_req(
            &client,
            Method::HEAD,
            &format!("{base}/assets/hallow-ui.js"),
            None,
            None,
        )
        .await;
        assert_eq!(head_code, StatusCode::OK);
    }

    // Exercise zero-downtime live destination hot-reload + upsert + Packs API on Standalone Worker!
    let ch_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let ch_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ch_addr = ch_listener.local_addr().unwrap();
    let ch_hits_clone = Arc::clone(&ch_hits);
    let ch_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ch_listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&ch_hits_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let _ = req.into_body().collect().await;
                        hits.fetch_add(1, Ordering::Relaxed);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let add_ch_toml = format!(
        r#"{{"config_toml":"[destinations]\nenabled = true\n\n[[destinations.destinations]]\nname = \"live-ch\"\nkind = \"clickhouse\"\nenabled = true\nendpoint = \"http://{ch_addr}\"\ndatabase = \"obs\"\ntable = \"events\"\n","merge_destinations":true}}"#
    );
    let (st, apply_resp) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/config/apply"),
        None,
        Some(&add_ch_toml),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "live destination hot-reload failed: {apply_resp}"
    );
    assert!(
        apply_resp.contains("\"destinations_count\":2"),
        "expected otlp_mirror + live-ch, got: {apply_resp}"
    );

    let (st, dst_json) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/destinations"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(dst_json.contains("\"otlp_mirror\""));
    assert!(dst_json.contains("\"live-ch\""));
    assert!(dst_json.contains("\"obs.events\""));

    // Send live log after hot-reload -> MUST deliver directly to the newly added ClickHouse sink!
    send_otlp_log(
        &client,
        worker_a.http_addr,
        "payments-api",
        "hot-reloaded clickhouse sink delivery proof",
    )
    .await;
    assert!(
        wait_until(Duration::from_secs(5), || {
            ch_hits.load(Ordering::Relaxed) >= 1
        })
        .await,
        "hot-reloaded ClickHouse destination must receive live traffic with zero restart"
    );

    // Upsert a second destination while preserving `live-ch` + exercise Packs catalog/preview/install!
    let add_second = format!(
        r#"{{"config_toml":"[destinations]\nenabled = true\n\n[[destinations.destinations]]\nname = \"live-webhook\"\nkind = \"webhook\"\nenabled = true\nendpoint = \"http://{ch_addr}\"\n","merge_destinations":true}}"#
    );
    let (st, apply_resp2) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/config/apply"),
        None,
        Some(&add_second),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        apply_resp2.contains("\"destinations_count\":3"),
        "expected 3 destinations after second upsert, got: {apply_resp2}"
    );

    let (st, packs_json) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/packs"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(packs_json.contains("aws-cloudtrail"));
    let (st, pack_prev) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/packs/preview"),
        None,
        Some(r#"{"id":"nginx-envoy-access","cost_per_gb_usd":2.5,"daily_gb":1000}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(pack_prev.contains("\"events_dropped\":3"));
    let (st, pack_inst) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/packs/install"),
        None,
        Some(r#"{"id":"otel-noise-cut"}"#),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(pack_inst.contains("\"installed\":true"));
    let (st, cfg_json) = http_req(
        &client,
        Method::GET,
        &format!("{worker_admin}/api/v1/config"),
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(cfg_json.contains("\"pii_enabled\":true"));
    assert!(cfg_json.contains("\"destinations_count\":3"));

    // Exercise remaining apply_live_snippet sections, replace mode, route upsert, HEAD probes, & 4xx guards
    let full_snippet = format!(
        r#"{{"config_toml":"[logging]\nlevel = \"info\"\n\n[sampling]\nlatency_threshold = \"250ms\"\n\n[red_metrics]\nenabled = true\n\n[cardinality]\nenabled = true\ndefault_max_label_cardinality = 500\n\n[logs]\nenabled = true\nfold_window = \"3s\"\n\n[lookups]\n\n[destinations]\nenabled = true\n\n[[destinations.destinations]]\nname = \"live-ch\"\nkind = \"clickhouse\"\nenabled = true\nendpoint = \"http://{ch_addr}\"\ndatabase = \"obs\"\ntable = \"events_v2\"\n\n[[destinations.routes]]\nname = \"route-logs\"\nmatch_signal = \"logs\"\ntargets = [\"live-ch\"]\n","merge_destinations":true}}"#
    );
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/config/apply"),
        None,
        Some(&full_snippet),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    // Upsert existing route name again + test merge_destinations=false replace mode + raw TOML body
    let (st, _) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/config/apply"),
        None,
        Some(&full_snippet),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let replace_snippet = format!(
        r#"{{"config_toml":"[destinations]\nenabled = true\n\n[[destinations.destinations]]\nname = \"live-ch\"\nkind = \"clickhouse\"\nenabled = true\nendpoint = \"http://{ch_addr}\"\n","merge_destinations":false}}"#
    );
    let (st, rep_resp) = http_req(
        &client,
        Method::POST,
        &format!("{worker_admin}/api/v1/config/apply"),
        None,
        Some(&replace_snippet),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(rep_resp.contains("\"destinations_count\":1"));
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            &format!("{worker_admin}/api/v1/config/apply"),
            None,
            Some("[pii]\nenabled = true\n"),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            &format!("{worker_admin}/api/v1/config/apply"),
            None,
            Some(r#"{"config_toml":"[broken"}"#),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            &format!("{worker_admin}/api/v1/config/apply"),
            None,
            Some(r#"{"config_toml":"[unknown_section]\nx = 1\n"}"#),
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    for (m, p, expected) in [
        (
            Method::GET,
            "/api/v1/config/apply",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            Method::GET,
            "/api/v1/packs/preview",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            Method::GET,
            "/api/v1/packs/install",
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (Method::HEAD, "/healthz", StatusCode::OK),
        (Method::HEAD, "/readyz", StatusCode::OK),
    ] {
        assert_eq!(
            http_req(&client, m, &format!("{worker_admin}{p}"), None, None)
                .await
                .0,
            expected
        );
    }
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            &format!("{worker_admin}/api/v1/packs/install"),
            None,
            Some(r#"{"id":"no-such-pack"}"#),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert!(!worker_a.current_destination_metrics().per_dest.is_empty());

    ch_srv.abort();
    worker_a.shutdown().await;
    worker_b.shutdown().await;
    leader.shutdown().await;
    sink_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn a_machine_starts_with_what_its_leader_said_while_that_is_away() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Child, Command, Stdio};

    fn texts(dir: &std::path::Path) -> String {
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        let text = |path: std::path::PathBuf| {
            if path.is_dir() {
                texts(&path)
            } else {
                std::fs::read_to_string(path).unwrap_or_default()
            }
        };
        entries.map(|entry| text(entry.path())).collect()
    }

    let root = std::env::temp_dir().join(format!("hallow-away-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (state, out) = (root.join("state"), root.join("out"));
    std::fs::create_dir_all(&state).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    let leader = start_leader(LeaderConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        auth: AuthConfig::no_sign_in(),
        ..Default::default()
    })
    .await
    .unwrap();
    let person = Principal {
        subject: "ana".to_owned(),
        role: Role::Admin,
        groups: vec!["*".to_owned()],
        auth_method: "test".to_owned(),
    };
    let settings = format!(
        r#"
[destinations]
enabled = true
destinations = [{{ name = "folder", kind = "object_storage", endpoint = "file://{}", format = "text", compression = "none", batch_max_wait_ms = 100 }}]
"#,
        out.display()
    );
    let fleet = &leader.fleet;
    let made = fleet
        .upload_bundle(&person, "default", &settings, "")
        .unwrap();
    fleet
        .deploy_bundle(&person, "default", made.version, 100)
        .unwrap();

    let config = root.join("hallow.toml");
    let own = format!(
        r#"
ingress = {{ grpc_addr = "127.0.0.1:0", http_addr = "127.0.0.1:0", admin_addr = "127.0.0.1:0" }}
hot_export.enabled = false
[control_plane]
enabled = true
leader_url = "http://{}"
worker_id = "web-1"
heartbeat_interval_ms = 100
"#,
        leader.addr
    );
    std::fs::write(&config, own).unwrap();
    let start = || -> (Child, SocketAddr) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hallow"))
            .args(["run", "-c", config.to_str().unwrap()])
            .env("STATE_DIRECTORY", &state)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut banner = String::new();
        let mut lines = BufReader::new(child.stdout.take().unwrap());
        lines.read_line(&mut banner).unwrap();
        let (_, http) = banner.split_once("http=").unwrap();
        let http = http.split_once(',').unwrap().0.parse().unwrap();
        (child, http)
    };

    let (mut child, _) = start();
    let kept = state.join("leader_settings.json");
    assert!(wait_until(Duration::from_secs(10), || kept.exists()).await);
    child.kill().unwrap();
    child.wait().unwrap();
    let address = leader.addr.to_string();
    leader.shutdown().await;
    let rights = kept.metadata().unwrap().permissions();
    let rights = std::os::unix::fs::PermissionsExt::mode(&rights);
    assert_eq!(rights & 0o777, 0o600);

    let (mut child, http) = start();
    let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    send_otlp_log(&client, http, "shop", "the leader is away").await;
    let arrives = || texts(&out).contains("the leader is away");
    assert!(wait_until(Duration::from_secs(10), arrives).await);
    child.kill().unwrap();
    child.wait().unwrap();

    // Those of another leader are not used.
    let text = std::fs::read_to_string(&kept).unwrap();
    std::fs::write(&kept, text.replace(&address, "192.0.2.1:1")).unwrap();
    let (mut child, http) = start();
    send_otlp_log(&client, http, "shop", "from another leader").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!texts(&out).contains("from another leader"));
    child.kill().unwrap();
    child.wait().unwrap();

    // Settings that somebody changed are not used.
    std::fs::write(&kept, text.replace("folder", "other1")).unwrap();
    let (mut child, http) = start();
    send_otlp_log(&client, http, "shop", "changed by hand").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!texts(&out).contains("changed by hand"));
    child.kill().unwrap();
    child.wait().unwrap();
    let _ = std::fs::remove_dir_all(&root);
}
