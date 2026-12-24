//! Full end-to-end integration test proving every M9 (`v0.8.0`) source feeds live
//! through `RunningServer`'s PII redaction firewall, Cardinality Firewall, hot OTLP exporter,
//! and `/metrics` Prometheus exposition!
#![allow(clippy::unwrap_used)]

use bytes::Bytes;
use hallow::config::HallowConfig;
use hallow::server;
use hallow::wire::{
    append_len_field, encode_varint, scan_export_logs_request, scan_export_metrics_request,
};
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[derive(Default)]
struct CapturedHotSink {
    log_bodies: Mutex<Vec<String>>,
    metric_datapoints: Mutex<u64>,
}

async fn spawn_hot_otlp_receiver() -> (std::net::SocketAddr, Arc<CapturedHotSink>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap = Arc::new(CapturedHotSink::default());
    let cap_c = Arc::clone(&cap);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cap_i = Arc::clone(&cap_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let cap_r = Arc::clone(&cap_i);
                    async move {
                        let path = req.uri().path().to_owned();
                        let raw = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();
                        if path == "/v1/logs" {
                            let mut bodies = cap_r.log_bodies.lock().unwrap();
                            let _ = scan_export_logs_request(&raw, |rec| {
                                bodies.push(String::from_utf8_lossy(rec.body).into_owned());
                            });
                        } else if path == "/v1/metrics"
                            && let Ok(st) = scan_export_metrics_request(&raw, |_| {})
                        {
                            *cap_r.metric_datapoints.lock().unwrap() += st.datapoints_scanned;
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

    (addr, cap)
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_server_routes_all_enterprise_sources_through_pii_and_cardinality_firewall() {
    let (hot_addr, cap) = spawn_hot_otlp_receiver().await;
    let dir = std::env::temp_dir().join(format!("hallow-src-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let tail_file = dir.join("audit.log");
    std::fs::write(
        &tail_file,
        "file-tail user=alice@example.com ssn=123-45-6789\n",
    )
    .unwrap();

    let toml_cfg = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
reuse_port = false

[hot_export]
endpoint = "http://{hot_addr}"
protocol = "http"
flush_interval = "50ms"

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"

[cardinality]
enabled = true
default_max_label_cardinality = 100

[sources.syslog]
enabled = true
udp_addr = "127.0.0.1:0"
tcp_addr = "127.0.0.1:0"
flush_interval_ms = 20

[sources.http]
enabled = true
addr = "127.0.0.1:0"
splunk_hec_token = "e2e-hec"

[sources.statsd]
enabled = true
udp_addr = "127.0.0.1:0"
flush_interval_ms = 20

[sources.fluent]
enabled = true
addr = "127.0.0.1:0"

[sources.beats]
enabled = true
addr = "127.0.0.1:0"

[sources.splunk_s2s]
enabled = true
addr = "127.0.0.1:0"

[sources.netflow]
enabled = true
udp_addr = "127.0.0.1:0"

[sources.files]
enabled = true
paths = ["{}"]
poll_interval_ms = 25
"#,
        tail_file.display()
    );

    let cfg = HallowConfig::from_toml_str(&toml_cfg).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http();

    // 1. Syslog UDP with embedded SSN (must be redacted by Hallow's live PII firewall!)
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    udp.send_to(
        b"<134>1 2026-05-01T12:00:00Z fw1 auth 1 - - syslog ssn=123-45-6789",
        srv.source_addrs.syslog_udp.unwrap(),
    )
    .await
    .unwrap();

    // 2. Splunk HEC HTTP with embedded email
    let http_addr = srv.source_addrs.http_intake.unwrap();
    let hec_resp = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/services/collector/event"))
                .header(AUTHORIZATION, "Splunk e2e-hec")
                .body(Full::new(Bytes::from_static(
                    br#"{"event":"hec email=bob@example.com"}"#,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hec_resp.status(), StatusCode::OK);

    // 3. Prometheus Remote Write (Snappy) -> flows through CardinalityFirewall -> /v1/metrics
    let mut prw_lbl = Vec::new();
    append_len_field(1, b"__name__", &mut prw_lbl);
    append_len_field(2, b"e2e_req_total", &mut prw_lbl);
    let mut prw_smp = Vec::new();
    encode_varint((1 << 3) | 1, &mut prw_smp);
    prw_smp.extend_from_slice(&7.0f64.to_le_bytes());
    encode_varint(2 << 3, &mut prw_smp);
    encode_varint(1_700_000_000_000, &mut prw_smp);
    let mut prw_ts = Vec::new();
    append_len_field(1, &prw_lbl, &mut prw_ts);
    append_len_field(2, &prw_smp, &mut prw_ts);
    let mut prw_wr = Vec::new();
    append_len_field(1, &prw_ts, &mut prw_wr);
    let mut prw_snappy = Vec::new();
    encode_varint(prw_wr.len() as u64, &mut prw_snappy);
    prw_snappy.push(u8::try_from((prw_wr.len() - 1) << 2).unwrap());
    prw_snappy.extend_from_slice(&prw_wr);

    let prw_resp = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/api/v1/write"))
                .header(CONTENT_ENCODING, "snappy")
                .body(Full::new(Bytes::from(prw_snappy)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prw_resp.status(), StatusCode::NO_CONTENT);

    // 4. StatsD UDP metric -> flows through CardinalityFirewall -> /v1/metrics
    udp.send_to(
        b"e2e.statsd.gauge:99|g|#env:prod\n",
        srv.source_addrs.statsd_udp.unwrap(),
    )
    .await
    .unwrap();

    // 5. Fluent Forward MessagePack -> /v1/logs
    let mut fluent_tcp = TcpStream::connect(srv.source_addrs.fluent_tcp.unwrap())
        .await
        .unwrap();
    let mut fmsg = vec![0x93, 0xA3, b'a', b'p', b'p', 0x01, 0x81, 0xA1, b'm', 0xA5];
    fmsg.extend_from_slice(b"hello");
    fluent_tcp.write_all(&fmsg).await.unwrap();
    fluent_tcp.shutdown().await.unwrap();

    // 5b. Elastic Beats Lumberjack v2 TCP -> /v1/logs + 2A ACK
    let mut beats_tcp = TcpStream::connect(srv.source_addrs.beats_tcp.unwrap())
        .await
        .unwrap();
    let beats_json =
        br#"{"service.name":"filebeat-e2e","message":"beats email=alice@example.com"}"#;
    let mut bwire = Vec::new();
    bwire.extend_from_slice(b"2W");
    bwire.extend_from_slice(&1u32.to_be_bytes());
    bwire.extend_from_slice(b"2J");
    bwire.extend_from_slice(&7u32.to_be_bytes());
    bwire.extend_from_slice(&u32::try_from(beats_json.len()).unwrap().to_be_bytes());
    bwire.extend_from_slice(beats_json);
    beats_tcp.write_all(&bwire).await.unwrap();
    let mut back = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(2), beats_tcp.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, [b'2', b'A', 0, 0, 0, 7]);
    beats_tcp.shutdown().await.unwrap();

    // 6. NetFlow v5 UDP -> /v1/logs
    let mut v5 = vec![0u8; 72];
    v5[0..2].copy_from_slice(&5u16.to_be_bytes());
    v5[2..4].copy_from_slice(&1u16.to_be_bytes());
    v5[24..28].copy_from_slice(&[10, 0, 0, 1]);
    v5[28..32].copy_from_slice(&[198, 51, 100, 9]);
    udp.send_to(&v5, srv.source_addrs.netflow_udp.unwrap())
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;

    // Verify /metrics exposes all source counters!
    let m_resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/metrics", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let prom_body = String::from_utf8(
        m_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(prom_body.contains("hallow_source_events_total{source=\"syslog\"} 1"));
    assert!(prom_body.contains("hallow_source_events_total{source=\"splunk_hec\"} 1"));
    assert!(prom_body.contains("hallow_source_events_total{source=\"prom_rw\"} 1"));
    assert!(prom_body.contains("hallow_source_events_total{source=\"statsd\"} 1"));
    assert!(prom_body.contains("hallow_source_events_total{source=\"fluent\"} 1"));
    assert!(prom_body.contains("hallow_source_events_total{source=\"beats\"} 1"));
    assert!(prom_body.contains("hallow_source_events_total{source=\"netflow\"} 1"));
    assert!(prom_body.contains("hallow_source_events_total{source=\"files\"} 1"));

    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);

    // Verify EVERY log reached hot OTLP sink AND zero PII leaked!
    let bodies = cap.log_bodies.lock().unwrap();
    assert!(
        bodies.len() >= 5,
        "expected >=5 log records from syslog/hec/fluent/netflow/files, got {}",
        bodies.len()
    );
    for b in bodies.iter() {
        assert!(!b.contains("123-45-6789"), "SSN leaked: {b}");
        assert!(!b.contains("alice@example.com"), "email leaked: {b}");
        assert!(!b.contains("bob@example.com"), "email leaked: {b}");
    }
    assert!(
        bodies.iter().any(|b| b.contains("[REDACTED:SSN]")),
        "expected redacted SSN in hot logs: {bodies:?}"
    );
    assert!(
        bodies.iter().any(|b| b.contains("[REDACTED:EMAIL]")),
        "expected redacted email in hot logs: {bodies:?}"
    );
    // Verify PromRW + StatsD metrics both arrived through CardinalityFirewall!
    assert_eq!(*cap.metric_datapoints.lock().unwrap(), 2);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_otlp_json_unwind_and_zero_downtime_source_hot_reload() {
    let (sink_addr, cap) = spawn_hot_otlp_receiver().await;

    let toml_cfg = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
reuse_port = false

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
flush_interval = "50ms"

[sampling]
probabilistic_rate = 1.0

[logs]
enabled = false
fold_window = "100ms"
"#
    );
    let cfg = HallowConfig::from_toml_str(&toml_cfg).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    // 1. Live OTLP/HTTP JSON (/v1/logs, /v1/traces, /v1/metrics + 400 invalid JSON + 415 bad media type)
    let json_logs = br#"{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"json-app"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","severityNumber":17,"severityText":"ERROR","body":{"stringValue":"{\"arr\":[\"u1\",\"u2\"]}"}}]}]}]}"#;
    let resp = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/logs", srv.http_addr))
                .header(CONTENT_TYPE, "application/json; charset=utf-8")
                .body(Full::new(Bytes::from_static(json_logs)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(resp_body.as_ref(), br#"{"partialSuccess":{}}"#);

    let json_traces = br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"json-trace"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"1112131415161718","name":"GET /health","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000050000000","status":{"code":2}}]}]}]}"#;
    let r_tr = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", srv.http_addr))
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(json_traces)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_tr.status(), StatusCode::OK);

    let json_metrics = br#"{"resourceMetrics":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"json-met"}}]},"scopeMetrics":[{"metrics":[{"name":"req_count","gauge":{"dataPoints":[{"timeUnixNano":"1700000000000000000","asDouble":9.5}]}}]}]}]}"#;
    let r_mt = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/metrics", srv.http_addr))
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(json_metrics)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_mt.status(), StatusCode::OK);

    let r_bad_json = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/logs", srv.http_addr))
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{not-valid-json")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_json.status(), StatusCode::BAD_REQUEST);

    let r_415 = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/logs", srv.http_addr))
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from_static(b"hi")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_415.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 2. Zero-downtime live Source Hot-Reload + Unwind pipeline via POST /api/v1/config/apply
    assert!(srv.current_source_addrs().gelf_udp.is_none());
    let apply_body = r#"
[sources.gelf]
enabled = true
udp_addr = "127.0.0.1:0"
default_service = "gelf-hot"

[pipelines]
enabled = true
[[pipelines.routes]]
name = "unwind-gelf"
filter = 'service == "gelf-hot"'
pipeline = "p-unwind"
[[pipelines.pipelines]]
name = "p-unwind"
steps = [
  { type = "parse_json" },
  { type = "unwind", field = "items", target = "body", max_items = 4 }
]
"#;
    let r_apply = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/api/v1/config/apply", srv.admin_addr))
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(apply_body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_apply.status(), StatusCode::OK);
    let gelf_udp = srv
        .current_source_addrs()
        .gelf_udp
        .expect("GELF UDP source should be live after zero-downtime hot-reload");

    // Partial apply of SNMP must preserve the already-running GELF listener!
    let snmp_apply = "[sources.snmp]\nenabled = true\nudp_addr = \"127.0.0.1:0\"\n";
    let r_snmp = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/api/v1/config/apply", srv.admin_addr))
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(snmp_apply)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_snmp.status(), StatusCode::OK);
    assert_eq!(srv.current_source_addrs().gelf_udp, Some(gelf_udp));
    assert!(srv.current_source_addrs().snmp_udp.is_some());

    // Send a GELF datagram with 2-item JSON array -> Unwind fans out into 2 live OTLP logs!
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let gelf_pkt = br#"{"version":"1.1","host":"edge-1","short_message":"{\"items\":[\"unwound-a\",\"unwound-b\"]}"}"#;
    udp.send_to(gelf_pkt, gelf_udp).await.unwrap();

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        srv.source_metrics
            .gelf_events
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );

    // Invalid source bind address is rejected with 400 while preserving running listeners!
    let bad_src_apply = "[sources.gelf]\nenabled = true\nudp_addr = \"not-a-socket-addr\"\n";
    let r_bad_src = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/api/v1/config/apply", srv.admin_addr))
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(bad_src_apply)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad_src.status(), StatusCode::BAD_REQUEST);
    assert_eq!(srv.current_source_addrs().gelf_udp, Some(gelf_udp));

    // Hot-disable GELF and confirm clean stop
    let disable_gelf = "[sources.gelf]\nenabled = false\n";
    let r_dis = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/api/v1/config/apply", srv.admin_addr))
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from(disable_gelf)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_dis.status(), StatusCode::OK);
    assert!(srv.current_source_addrs().gelf_udp.is_none());

    srv.shutdown().await;

    let bodies = cap.log_bodies.lock().unwrap();
    assert!(
        bodies.iter().any(|b| b == "unwound-a") && bodies.iter().any(|b| b == "unwound-b"),
        "expected unwound-a and unwound-b in downstream logs: {bodies:?}"
    );
    // 1 OTLP/HTTP JSON metric datapoint + 3 RED metrics generated from the OTLP/HTTP JSON trace!
    assert!(*cap.metric_datapoints.lock().unwrap() >= 1);
}
