#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::{ByteSize, HallowConfig};
use hallow::destinations::{
    DestinationConfig, DestinationKind, DestinationRouteConfig, DestinationsConfig,
};
use hallow::pii::PiiConfig;
use hallow::server;
use hallow::sources::{HttpIntakeConfig, OtlpLogBatchEncoder, SyslogSourceConfig};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

type CapturedBodies = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct MockHttpSink {
    addr: SocketAddr,
    bodies: CapturedBodies,
    status_code: Arc<AtomicU16>,
    fail_first_n: Arc<AtomicUsize>,
    disconnect_first_n: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl MockHttpSink {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bodies: CapturedBodies = Arc::new(Mutex::new(Vec::new()));
        let status_code = Arc::new(AtomicU16::new(200));
        let fail_first_n = Arc::new(AtomicUsize::new(0));
        let disconnect_first_n = Arc::new(AtomicUsize::new(0));

        let b_c = Arc::clone(&bodies);
        let s_c = Arc::clone(&status_code);
        let f_c = Arc::clone(&fail_first_n);
        let d_c = Arc::clone(&disconnect_first_n);

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                if d_c
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
                    .is_ok()
                {
                    drop(stream);
                    continue;
                }
                let b_i = Arc::clone(&b_c);
                let s_i = Arc::clone(&s_c);
                let f_i = Arc::clone(&f_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let b_r = Arc::clone(&b_i);
                        let s_r = Arc::clone(&s_i);
                        let f_r = Arc::clone(&f_i);
                        async move {
                            let uri = req.uri().to_string();
                            let bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();
                            let code = if f_r
                                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                                    v.checked_sub(1)
                                })
                                .is_ok()
                            {
                                s_r.load(Ordering::Relaxed)
                            } else {
                                let cur = s_r.load(Ordering::Relaxed);
                                if cur == 200 {
                                    b_r.lock().unwrap().push((uri, bytes));
                                }
                                cur
                            };
                            let mut resp = Response::new(Full::new(Bytes::from_static(
                                b"{\"text\":\"Success\",\"code\":0}",
                            )));
                            *resp.status_mut() =
                                StatusCode::from_u16(code).unwrap_or(StatusCode::OK);
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        Self {
            addr,
            bodies,
            status_code,
            fail_first_n,
            disconnect_first_n,
            task,
        }
    }

    fn take_bodies(&self) -> Vec<(String, Vec<u8>)> {
        self.bodies.lock().unwrap().clone()
    }

    fn abort(self) {
        self.task.abort();
    }
}

fn base_server_config(direct_path: bool, destinations: DestinationsConfig) -> HallowConfig {
    let mut cfg = HallowConfig::default();
    cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.engine_shards = 2;
    cfg.ingress.reuse_port = false;
    cfg.ingress.pin_shard_cores = false;
    cfg.arena.enabled = false;
    cfg.red_metrics.enabled = false;
    cfg.hot_export.enabled = false;
    cfg.cold_tap.enabled = false;
    cfg.cardinality.enabled = false;
    cfg.logs.enabled = false;
    cfg.logs.direct_path = direct_path;
    cfg.sources.syslog = SyslogSourceConfig {
        enabled: true,
        udp_addr: String::new(),
        tcp_addr: "127.0.0.1:0".to_owned(),
        batch_max_records: 64,
        flush_interval_ms: 25,
        reuse_port: false,
        ..Default::default()
    };
    cfg.pii = PiiConfig {
        enabled: true,
        detect_email: true,
        detect_ssn: true,
        detect_credit_card: true,
        detect_jwt: false,
        detect_aws_key: false,
        detect_gcp_key: false,
        detect_github_token: false,
        ..Default::default()
    };
    cfg.destinations = destinations;
    cfg
}

fn parse_webhook_records(batches: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (_, raw) in batches {
        let s = std::str::from_utf8(raw).unwrap();
        assert!(
            s.starts_with('[') && s.ends_with(']'),
            "bad webhook json: {s}"
        );
        let inner = &s[1..s.len() - 1];
        if inner.is_empty() {
            continue;
        }
        // Split top-level objects cleanly: every object starts with `{"timestamp_ns":`
        for (i, part) in inner.split(",{\"timestamp_ns\":").enumerate() {
            if i == 0 {
                out.push(part.to_owned());
            } else {
                out.push(format!("{{\"timestamp_ns\":{part}"));
            }
        }
    }
    out
}

fn parse_ndjson_lines(batches: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (_, raw) in batches {
        let s = std::str::from_utf8(raw).unwrap();
        for line in s.lines() {
            if !line.is_empty() {
                out.push(line.to_owned());
            }
        }
    }
    out
}

fn strip_splunk_event_id(line: &str) -> String {
    if let Some(idx) = line.find("\"fields\":{\"hallow_event_id\":\"") {
        let after = &line[idx + 29..];
        if let Some(end) = after.find('"') {
            return format!("{}{}", &line[..idx], &after[end + 1..]);
        }
    }
    line.to_owned()
}

async fn run_syslog_stream_scenario(
    direct_path: bool,
) -> (Vec<String>, Vec<String>, Vec<String>, u64) {
    let wh_sink = MockHttpSink::start().await;
    let ch_sink = MockHttpSink::start().await;
    let hec_sink = MockHttpSink::start().await;

    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{}/logs", wh_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{}", ch_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{}", hec_sink.addr),
                signals: vec!["logs".to_owned()],
                index: "idx-${severity}".to_owned(),
                batch_max_rows: 1,
                ..Default::default()
            },
        ],
        routes: vec![DestinationRouteConfig {
            name: "all_three".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["wh".to_owned(), "ch".to_owned(), "hec".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
        }],
    };

    let cfg = base_server_config(direct_path, dests);
    let running = server::start(cfg).await.unwrap();
    let active_metric = running.metrics.direct_path_active.load(Ordering::Relaxed);
    assert_eq!(active_metric, u64::from(direct_path));

    let tcp_addr = running.source_addrs.syslog_tcp.unwrap();
    let mut cli = TcpStream::connect(tcp_addr).await.unwrap();

    // 1. Split RFC 6587 octet-counted message across multiple TCP writes
    let m1 =
        b"<165>1 2026-04-12T10:00:00Z fw1 checkout 42 - - user=alice@example.com ssn=123-45-6789";
    let frame1 = format!("{} ", m1.len());
    cli.write_all(frame1.as_bytes()).await.unwrap();
    cli.write_all(&m1[..11]).await.unwrap();
    cli.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
    cli.write_all(&m1[11..]).await.unwrap();

    // 2. Joined newline + CRLF messages: RFC 3164, quotes, backslashes, control chars, invalid UTF-8, empty line
    let mut joined = Vec::new();
    joined.extend_from_slice(
        b"<131>May  1 12:00:01 host1 api[7]: \"quoted\" \\path\tctrl=\x00\x08\x0c card=4111-1111-1111-1111\r\n",
    );
    joined.extend_from_slice(b"\r\n");
    joined.extend_from_slice(b"<134>1 2026-04-12T10:00:02Z h2 svc 1 - - bad=\xff\xfe end\n");
    let huge = format!(
        "<134>1 2026-04-12T10:00:03Z h2 huge 1 - - {} bob@corp.io\n",
        "z".repeat(24_000)
    );
    joined.extend_from_slice(huge.as_bytes());
    // Trailing EOF fragment without trailing newline
    joined.extend_from_slice(b"<132>1 2026-04-12T10:00:04Z h2 tail 1 - - eof-line");
    cli.write_all(&joined).await.unwrap();
    cli.shutdown().await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let wh_n = parse_webhook_records(&wh_sink.take_bodies()).len();
        let ch_n = parse_ndjson_lines(&ch_sink.take_bodies()).len();
        let hec_n = parse_ndjson_lines(&hec_sink.take_bodies()).len();
        if wh_n >= 5 && ch_n >= 5 && hec_n >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let recv_count = running.source_metrics.syslog_events.load(Ordering::Relaxed);
    running.shutdown().await;

    let wh_recs = parse_webhook_records(&wh_sink.take_bodies());
    let ch_recs = parse_ndjson_lines(&ch_sink.take_bodies());
    let hec_recs: Vec<String> = parse_ndjson_lines(&hec_sink.take_bodies())
        .into_iter()
        .map(|l| strip_splunk_event_id(&l))
        .collect();
    wh_sink.abort();
    ch_sink.abort();
    hec_sink.abort();
    (wh_recs, ch_recs, hec_recs, recv_count)
}

#[tokio::test]
async fn live_direct_and_standard_paths_produce_identical_output_across_sinks() {
    let (mut dir_webhook, mut dir_clickhouse, mut dir_splunk, dir_recv) =
        run_syslog_stream_scenario(true).await;
    let (mut std_webhook, mut std_clickhouse, mut std_splunk, std_recv) =
        run_syslog_stream_scenario(false).await;

    assert_eq!(dir_recv, 5);
    assert_eq!(std_recv, 5);
    dir_webhook.sort();
    std_webhook.sort();
    dir_clickhouse.sort();
    std_clickhouse.sort();
    dir_splunk.sort();
    std_splunk.sort();

    assert_eq!(dir_webhook, std_webhook, "webhook JSON mismatch");
    assert_eq!(
        dir_clickhouse, std_clickhouse,
        "clickhouse JSONEachRow mismatch"
    );
    assert_eq!(dir_splunk, std_splunk, "splunk HEC mismatch");
}

#[tokio::test]
async fn direct_path_handles_429_500_disconnects_400_413_wal_and_exact_accounting() {
    // 1. Transient 429, 500, and disconnect all recover via existing retry logic with zero loss.
    for (label, status, disconnects) in [
        ("429", 429u16, 0usize),
        ("500", 500, 0),
        ("disconnect", 200, 1),
    ] {
        let sink = MockHttpSink::start().await;
        sink.status_code.store(status, Ordering::Relaxed);
        sink.fail_first_n
            .store(usize::from(status != 200), Ordering::Relaxed);
        sink.disconnect_first_n
            .store(disconnects, Ordering::Relaxed);
        if status != 200 {
            // Reset status to 200 after the first failure is consumed by setting fail_first_n=1
            // and returning 200 afterwards: use a dedicated toggle.
        }
        let dests = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "retry_out".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{}/logs", sink.addr),
                signals: vec!["logs".to_owned()],
                max_retries: 3,
                batch_max_rows: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let cfg = base_server_config(true, dests);
        let running = server::start(cfg).await.unwrap();
        let tcp_addr = running.source_addrs.syslog_tcp.unwrap();
        let mut cli = TcpStream::connect(tcp_addr).await.unwrap();
        if status != 200 {
            let status_c = Arc::clone(&sink.status_code);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(60)).await;
                status_c.store(200, Ordering::Relaxed);
            });
        }
        for i in 0..4 {
            let line = format!("<134>1 2026-04-12T10:00:0{i}Z h1 app 1 - - retry-{label}-{i}\n");
            cli.write_all(line.as_bytes()).await.unwrap();
        }
        cli.shutdown().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while parse_webhook_records(&sink.take_bodies()).len() < 4
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let dm = running.current_destination_metrics();
        let sent = dm.per_dest[0].2.events_sent.load(Ordering::Relaxed);
        let dropped = dm.per_dest[0].2.dropped_events.load(Ordering::Relaxed);
        let recv = running.source_metrics.syslog_events.load(Ordering::Relaxed);
        running.shutdown().await;
        assert_eq!(recv, 4, "recv mismatch on {label}");
        assert_eq!(sent, 4, "sent mismatch on {label}");
        assert_eq!(dropped, 0, "unexpected drop on {label}");
        sink.abort();
    }

    // 2. Permanent 400 and 413 route to quarantine without losing accounting.
    for perm_code in [400u16, 413u16] {
        let sink = MockHttpSink::start().await;
        sink.status_code.store(perm_code, Ordering::Relaxed);
        let q_dir = std::env::temp_dir().join(format!(
            "hallow-direct-q-{perm_code}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&q_dir);
        let dests = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "perm_out".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{}/logs", sink.addr),
                signals: vec!["logs".to_owned()],
                max_retries: 0,
                quarantine_dir: q_dir.to_string_lossy().into_owned(),
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let cfg = base_server_config(true, dests);
        let running = server::start(cfg).await.unwrap();
        let tcp_addr = running.source_addrs.syslog_tcp.unwrap();
        let mut cli = TcpStream::connect(tcp_addr).await.unwrap();
        for i in 0..3 {
            let line = format!("<134>1 2026-04-12T10:00:0{i}Z h1 app 1 - - perm-{perm_code}-{i}\n");
            cli.write_all(line.as_bytes()).await.unwrap();
        }
        cli.shutdown().await.unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while running.current_destination_metrics().per_dest[0]
            .2
            .quarantined_events
            .load(Ordering::Relaxed)
            < 3
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let dm = running.current_destination_metrics();
        let m = &dm.per_dest[0].2;
        let recv = running.source_metrics.syslog_events.load(Ordering::Relaxed);
        let sent = m.events_sent.load(Ordering::Relaxed);
        let quar = m.quarantined_events.load(Ordering::Relaxed);
        let perm = m.permanent_errors.load(Ordering::Relaxed);
        running.shutdown().await;
        let _ = std::fs::remove_dir_all(&q_dir);
        assert_eq!(recv, 3);
        assert_eq!(sent, 0);
        assert_eq!(quar, 3);
        assert!(perm >= 1);
        sink.abort();
    }

    // 3. Shutdown with queued data & WAL: upstream down during run 1 -> spilled to disk WAL ->
    //    replayed on run 2 when upstream recovers -> exact accounting: received == delivered!
    let sink = MockHttpSink::start().await;
    sink.status_code.store(503, Ordering::Relaxed);
    let wal_dir = std::env::temp_dir().join(format!("hallow-direct-wal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wal_dir);

    let make_wal_dests = || DestinationsConfig {
        enabled: true,
        destinations: vec![DestinationConfig {
            name: "wal_out".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: format!("http://{}", sink.addr),
            signals: vec!["logs".to_owned()],
            max_retries: 0,
            wal_mode: "on_backpressure".to_owned(),
            wal_dir: wal_dir.to_string_lossy().into_owned(),
            wal_max_bytes: ByteSize::bytes(4 * 1024 * 1024),
            ..Default::default()
        }],
        routes: Vec::new(),
    };

    let running1 = server::start(base_server_config(true, make_wal_dests()))
        .await
        .unwrap();
    let tcp1 = running1.source_addrs.syslog_tcp.unwrap();
    let mut cli1 = TcpStream::connect(tcp1).await.unwrap();
    for i in 0..10 {
        let line = format!("<134>1 2026-04-12T10:00:0{i}Z h1 app 1 - - wal-msg-{i}\n");
        cli1.write_all(line.as_bytes()).await.unwrap();
    }
    cli1.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let recv1 = running1
        .source_metrics
        .syslog_events
        .load(Ordering::Relaxed);
    running1.shutdown().await;
    assert_eq!(recv1, 10);
    assert_eq!(parse_ndjson_lines(&sink.take_bodies()).len(), 0);

    // Bring sink up and restart Hallow pointed at the same WAL dir: all 10 pre-encoded logs replay!
    sink.status_code.store(200, Ordering::Relaxed);
    let running2 = server::start(base_server_config(true, make_wal_dests()))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while parse_ndjson_lines(&sink.take_bodies()).len() < 10
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let dm2 = running2.current_destination_metrics();
    let replayed_sent = dm2.per_dest[0].2.events_sent.load(Ordering::Relaxed);
    let remaining_wal = dm2.per_dest[0].2.disk_buffer_bytes.load(Ordering::Relaxed);
    running2.shutdown().await;
    let _ = std::fs::remove_dir_all(&wal_dir);
    assert_eq!(replayed_sent, 10);
    assert_eq!(remaining_wal, 0);
    assert_eq!(parse_ndjson_lines(&sink.take_bodies()).len(), 10);
    sink.abort();
}

#[tokio::test]
async fn direct_path_live_reload_toggles_path_and_pii_without_dropping_logs() {
    let sink = MockHttpSink::start().await;
    let make_toml = |direct: bool, detect_ssn: bool| {
        format!(
            r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 2
reuse_port = false
pin_shard_cores = false

[arena]
enabled = false
[red_metrics]
enabled = false
[hot_export]
enabled = false
[cold_tap]
enabled = false
[cardinality]
enabled = false

[logs]
enabled = false
direct_path = {direct}

[pii]
enabled = true
detect_email = true
detect_ssn = {detect_ssn}
detect_credit_card = false
detect_jwt = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "127.0.0.1:0"
batch_max_records = 1
flush_interval_ms = 20
reuse_port = false

[destinations]
enabled = true

[[destinations.destinations]]
name = "wh"
kind = "webhook"
endpoint = "http://{addr}/logs"
signals = ["logs"]
batch_max_rows = 1
"#,
            addr = sink.addr
        )
    };

    let initial_cfg = HallowConfig::from_toml_str(&make_toml(true, false)).unwrap();
    let running = server::start(initial_cfg).await.unwrap();
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        1
    );

    let tcp_addr = running.source_addrs.syslog_tcp.unwrap();
    let mut cli = TcpStream::connect(tcp_addr).await.unwrap();

    // 1. Direct path active, email masked, SSN unmasked
    cli.write_all(b"<134>1 2026-04-12T10:00:00Z h1 app 1 - - p1 a@b.co 123-45-6789\n")
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while parse_webhook_records(&sink.take_bodies()).is_empty()
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // 2. Reload to force standard path (direct_path = false) while keeping TCP connection open!
    let mut next_cfg = running.reload_from_toml(&make_toml(false, true));
    // Note: ports in `make_toml` are 127.0.0.1:0, which match startup_cfg!
    assert!(next_cfg.is_ok(), "reload failed: {:?}", next_cfg.err());
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        0
    );

    cli.write_all(b"<134>1 2026-04-12T10:00:01Z h1 app 1 - - p2 a@b.co 123-45-6789\n")
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while parse_webhook_records(&sink.take_bodies()).len() < 2
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // 3. Reload back to direct path with SSN enabled!
    next_cfg = running.reload_from_toml(&make_toml(true, true));
    assert!(next_cfg.is_ok(), "reload back failed: {:?}", next_cfg.err());
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        1
    );

    cli.write_all(b"<134>1 2026-04-12T10:00:02Z h1 app 1 - - p3 a@b.co 123-45-6789\n")
        .await
        .unwrap();
    cli.shutdown().await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while parse_webhook_records(&sink.take_bodies()).len() < 3
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let recs = parse_webhook_records(&sink.take_bodies());
    running.shutdown().await;
    sink.abort();

    assert_eq!(recs.len(), 3);
    assert!(recs[0].contains("p1 [REDACTED:EMAIL] 123-45-6789"));
    assert!(recs[1].contains("p2 [REDACTED:EMAIL] [REDACTED:SSN]"));
    assert!(recs[2].contains("p3 [REDACTED:EMAIL] [REDACTED:SSN]"));
}

#[tokio::test]
async fn direct_path_eight_connections_3kb_logs_reuses_pools_under_60mb_budget() {
    let sink = MockHttpSink::start().await;
    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![DestinationConfig {
            name: "wh_pool".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: format!("http://{}/logs", sink.addr),
            signals: vec!["logs".to_owned()],
            compression: "none".to_owned(),
            concurrency: 8,
            queue_capacity: 256,
            max_queue_bytes: 32 * 1024 * 1024,
            on_backpressure: "block".to_owned(),
            max_retries: 2,
            ..Default::default()
        }],
        routes: vec![DestinationRouteConfig {
            name: "all".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["wh_pool".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
        }],
    };
    let mut cfg = base_server_config(true, dests);
    cfg.sources.syslog.batch_max_records = 128;
    cfg.pii = PiiConfig {
        enabled: true,
        detect_email: true,
        detect_ssn: false,
        detect_credit_card: false,
        detect_jwt: false,
        detect_aws_key: false,
        detect_gcp_key: false,
        detect_github_token: false,
        ..Default::default()
    };

    let running = server::start(cfg).await.unwrap();
    let tcp_addr = running.source_addrs.syslog_tcp.unwrap();
    let pools = Arc::clone(&running.direct_pools);

    // Build a 3 KB syslog line with an email to mask.
    let prefix = "<134>1 2026-04-12T10:00:00Z edge-01 checkout 42 - - user=alice@example.com ";
    let mut line = prefix.as_bytes().to_vec();
    while line.len() < 3071 {
        line.push(b'a' + u8::try_from(line.len() % 26).unwrap());
    }
    line.push(b'\n');
    let line = Arc::new(line);

    // 8 concurrent connections x 200 3-KB logs = 1,600 logs (~4.9 MB raw), plus 2nd wave to
    // verify read_pool recycling across connections.
    let logs_per_conn = 200usize;
    let mut clients = Vec::new();
    for _ in 0..8 {
        let l = Arc::clone(&line);
        clients.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(tcp_addr).await.unwrap();
            let mut chunk = Vec::with_capacity(l.len() * 16);
            for i in 0..logs_per_conn {
                chunk.extend_from_slice(&l);
                if (i + 1) % 16 == 0 || i + 1 == logs_per_conn {
                    s.write_all(&chunk).await.unwrap();
                    chunk.clear();
                }
            }
            s.shutdown().await.unwrap();
        }));
    }
    for c in clients {
        c.await.unwrap();
    }

    // Open a follow-up connection after the first wave finishes to exercise read_pool reuse.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut extra = TcpStream::connect(tcp_addr).await.unwrap();
    extra.write_all(&line).await.unwrap();
    extra.shutdown().await.unwrap();

    let expected_total = (8 * logs_per_conn + 1) as u64;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while running.current_destination_metrics().per_dest[0]
        .2
        .events_sent
        .load(Ordering::Relaxed)
        < expected_total
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let recv = running.source_metrics.syslog_events.load(Ordering::Relaxed);
    let sent = running.current_destination_metrics().per_dest[0]
        .2
        .events_sent
        .load(Ordering::Relaxed);
    let dropped = running.current_destination_metrics().per_dest[0]
        .2
        .dropped_events
        .load(Ordering::Relaxed);
    running.shutdown().await;

    let read_stats = pools.read_pool.stats();
    let out_stats = pools.output_pool.stats();
    let peak_pool_bytes = read_stats
        .peak_in_use_bytes
        .saturating_add(out_stats.peak_in_use_bytes);

    assert_eq!(recv, expected_total);
    assert_eq!(sent, expected_total);
    assert_eq!(dropped, 0);
    assert_eq!(
        read_stats.in_use, 0,
        "all read buffers must recycle on shutdown"
    );
    assert_eq!(
        out_stats.in_use, 0,
        "all output buffers must recycle on shutdown"
    );
    assert!(
        out_stats.reused > 0,
        "output_pool should reuse buffers across batches (stats={out_stats:?})"
    );
    assert!(
        read_stats.reused > 0,
        "read_pool should reuse buffers across connections (stats={read_stats:?})"
    );
    assert!(
        peak_pool_bytes < 60 * 1024 * 1024,
        "peak pooled buffer memory ({peak_pool_bytes} B) exceeded 60 MiB target"
    );

    // Spot-check that emails were masked in delivered JSON
    let delivered = parse_webhook_records(&sink.take_bodies());
    assert_eq!(delivered.len() as u64, expected_total);
    assert!(delivered[0].contains("[REDACTED:EMAIL]"));
    assert!(!delivered[0].contains("alice@example.com"));
    sink.abort();
}

async fn run_otlp_logs_scenario(direct_path: bool) -> (Vec<String>, Vec<String>, Vec<String>) {
    let wh_sink = MockHttpSink::start().await;
    let ch_sink = MockHttpSink::start().await;
    let hec_sink = MockHttpSink::start().await;

    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{}/logs", wh_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{}", ch_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{}", hec_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
        ],
        routes: vec![DestinationRouteConfig {
            name: "all".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["wh".to_owned(), "ch".to_owned(), "hec".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
        }],
    };
    let mut cfg = base_server_config(direct_path, dests);
    cfg.sources.syslog.enabled = false;

    let running = server::start(cfg).await.unwrap();
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        u64::from(direct_path)
    );

    let http_client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let grpc_client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(HttpConnector::new());

    // 1. OTLP HTTP protobuf
    let mut enc1 = OtlpLogBatchEncoder::new("otlp-http");
    enc1.push_record(
        b"checkout",
        1_776_000_010_000_000_000,
        17,
        b"ERROR",
        b"http-proto user=alice@example.com \"q\"\\\x08\xff",
        &[(b"hallow_event_id", b"otlp-http-eid-1")],
    );
    let (proto_payload, _) = enc1.finish().unwrap();
    let req1 = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/logs", running.http_addr))
        .header("content-type", "application/x-protobuf")
        .body(Full::new(proto_payload))
        .unwrap();
    let r1 = http_client.request(req1).await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // 2. OTLP HTTP JSON
    let json_body = r#"{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"billing"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1776000011000000000","severityNumber":13,"severityText":"WARN","body":{"stringValue":"http-json ssn=123-45-6789"}}]}]}]}"#;
    let req2 = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/logs", running.http_addr))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(json_body.as_bytes())))
        .unwrap();
    let r2 = http_client.request(req2).await.unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // 3. OTLP gRPC HTTP/2
    let mut enc3 = OtlpLogBatchEncoder::new("otlp-grpc");
    enc3.push_record(
        b"payments",
        1_776_000_012_000_000_000,
        9,
        b"INFO",
        b"grpc-proto card=4111-1111-1111-1111",
        &[],
    );
    let (grpc_proto, _) = enc3.finish().unwrap();
    let grpc_frame = hallow::framer::encode_grpc_frame(&grpc_proto);
    let req3 = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "http://{}/opentelemetry.proto.collector.logs.v1.LogsService/Export",
            running.grpc_addr
        ))
        .header("content-type", "application/grpc")
        .body(Full::new(grpc_frame))
        .unwrap();
    let r3 = grpc_client.request(req3).await.unwrap();
    assert_eq!(r3.status(), StatusCode::OK);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if parse_webhook_records(&wh_sink.take_bodies()).len() >= 3
            && parse_ndjson_lines(&ch_sink.take_bodies()).len() >= 3
            && parse_ndjson_lines(&hec_sink.take_bodies()).len() >= 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let metrics = Arc::clone(&running.metrics);
    running.shutdown().await;
    assert_eq!(metrics.logs_ingested.load(Ordering::Relaxed), 3);

    let mut wh = parse_webhook_records(&wh_sink.take_bodies());
    let mut ch = parse_ndjson_lines(&ch_sink.take_bodies());
    let mut hec: Vec<String> = parse_ndjson_lines(&hec_sink.take_bodies())
        .into_iter()
        .map(|l| strip_splunk_event_id(&l))
        .collect();
    wh.sort();
    ch.sort();
    hec.sort();
    wh_sink.abort();
    ch_sink.abort();
    hec_sink.abort();
    (wh, ch, hec)
}

#[tokio::test]
async fn live_otlp_logs_direct_and_standard_paths_produce_identical_output() {
    let (dir_webhook, dir_clickhouse, dir_splunk) = run_otlp_logs_scenario(true).await;
    let (std_webhook, std_clickhouse, std_splunk) = run_otlp_logs_scenario(false).await;
    assert_eq!(dir_webhook.len(), 3);
    assert_eq!(dir_webhook, std_webhook);
    assert_eq!(dir_clickhouse, std_clickhouse);
    assert_eq!(dir_splunk, std_splunk);
}

async fn run_splunk_hec_scenario(direct_path: bool) -> (Vec<String>, Vec<String>, Vec<String>) {
    let wh_sink = MockHttpSink::start().await;
    let ch_sink = MockHttpSink::start().await;
    let hec_sink = MockHttpSink::start().await;

    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{}/logs", wh_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{}", ch_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{}", hec_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
        ],
        routes: vec![DestinationRouteConfig {
            name: "all".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["wh".to_owned(), "ch".to_owned(), "hec".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
        }],
    };
    let mut cfg = base_server_config(direct_path, dests);
    cfg.sources.syslog.enabled = false;
    cfg.sources.http = HttpIntakeConfig {
        enabled: true,
        addr: "127.0.0.1:0".to_owned(),
        splunk_hec_token: "hec-secret-token".to_owned(),
        reuse_port: false,
        ..Default::default()
    };

    let running = server::start(cfg).await.unwrap();
    let hec_addr = running.source_addrs.http_intake.unwrap();
    let http_client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Auth rejection check
    let bad_auth = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{hec_addr}/services/collector/event"))
        .header("authorization", "Splunk wrong")
        .body(Full::new(Bytes::from_static(br#"{"event":"nope"}"#)))
        .unwrap();
    assert_eq!(
        http_client.request(bad_auth).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );

    // 2. Malformed JSON rejection check (atomic 400, zero partial logs)
    let bad_json = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{hec_addr}/services/collector/event"))
        .header("authorization", "Splunk hec-secret-token")
        .body(Full::new(Bytes::from_static(
            br#"{"time":1776000030,"event":"should-not-deliver"} corrupt"#,
        )))
        .unwrap();
    assert_eq!(
        http_client.request(bad_json).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    // 3. Valid /services/collector/event NDJSON (2 events)
    let valid_events = concat!(
        r#"{"time":1776000031.5,"sourcetype":"payments","event":"hec1 user=alice@example.com \"q\"\\"}"#,
        "\n",
        r#"{"time":1776000032,"source":"checkout","event":"hec2 ssn=123-45-6789 card=4111-1111-1111-1111"}"#,
    );
    let req_ev = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{hec_addr}/services/collector/event"))
        .header("authorization", "Splunk hec-secret-token")
        .body(Full::new(Bytes::from_static(valid_events.as_bytes())))
        .unwrap();
    assert_eq!(
        http_client.request(req_ev).await.unwrap().status(),
        StatusCode::OK
    );

    // 4. Valid /services/collector/raw (1 line with query sourcetype)
    let req_raw = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "http://{hec_addr}/services/collector/raw?sourcetype=raw-app"
        ))
        .header("authorization", "Splunk hec-secret-token")
        .body(Full::new(Bytes::from_static(b"raw line bob@test.org\r\n")))
        .unwrap();
    assert_eq!(
        http_client.request(req_raw).await.unwrap().status(),
        StatusCode::OK
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if parse_webhook_records(&wh_sink.take_bodies()).len() >= 3
            && parse_ndjson_lines(&ch_sink.take_bodies()).len() >= 3
            && parse_ndjson_lines(&hec_sink.take_bodies()).len() >= 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let hec_count = running
        .source_metrics
        .splunk_hec_events
        .load(Ordering::Relaxed);
    let metrics = Arc::clone(&running.metrics);
    running.shutdown().await;
    assert_eq!(hec_count, 3);
    assert_eq!(metrics.logs_ingested.load(Ordering::Relaxed), 3);

    // Normalize the single `/raw` timestamp (which uses unix_now_ns) when comparing both runs.
    let strip_raw_ts = |s: String| -> String {
        if s.contains("raw-app") {
            if let Some(rest) = s.find("\"service\":") {
                return s[rest..].to_owned();
            }
            if let Some(rest) = s.find("\"severity_num\":") {
                return s[rest..].to_owned();
            }
            if let Some(rest) = s.find("\"source\":") {
                return s[rest..].to_owned();
            }
        }
        s
    };

    let mut wh: Vec<String> = parse_webhook_records(&wh_sink.take_bodies())
        .into_iter()
        .map(strip_raw_ts)
        .collect();
    let mut ch: Vec<String> = parse_ndjson_lines(&ch_sink.take_bodies())
        .into_iter()
        .map(strip_raw_ts)
        .collect();
    let mut hec: Vec<String> = parse_ndjson_lines(&hec_sink.take_bodies())
        .into_iter()
        .map(|l| strip_raw_ts(strip_splunk_event_id(&l)))
        .collect();
    wh.sort();
    ch.sort();
    hec.sort();
    wh_sink.abort();
    ch_sink.abort();
    hec_sink.abort();
    (wh, ch, hec)
}

#[tokio::test]
async fn live_splunk_hec_direct_and_standard_paths_produce_identical_output() {
    let (dir_webhook, dir_clickhouse, dir_splunk) = Box::pin(run_splunk_hec_scenario(true)).await;
    let (std_webhook, std_clickhouse, std_splunk) = Box::pin(run_splunk_hec_scenario(false)).await;
    assert_eq!(dir_webhook.len(), 3);
    assert_eq!(dir_webhook, std_webhook);
    assert_eq!(dir_clickhouse, std_clickhouse);
    assert_eq!(dir_splunk, std_splunk);
}
