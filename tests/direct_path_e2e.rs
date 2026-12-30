#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use arrow_array::StringArray;
use arrow_array::cast::AsArray;
use arrow_array::types::Int32Type;
use bytes::Bytes;
use hallow::config::{ByteSize, ExportProtocol, HallowConfig, HumanDuration};
use hallow::destinations::{
    DestinationConfig, DestinationKind, DestinationRouteConfig, DestinationsConfig,
};
use hallow::pii::PiiConfig;
use hallow::server;
use hallow::sources::{HttpIntakeConfig, OtlpLogBatchEncoder, SyslogSourceConfig};
use hallow::stateful::decode_clickhouse_row_binary;
use hallow::wire::{
    append_len_field, read_len_delimited, read_tag, scan_export_logs_request, scan_kv_raw,
    skip_field,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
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
    /// Larger requests get HTTP 413.
    max_body: Arc<AtomicUsize>,
    /// Requests wait while this is on.
    stalled: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

/// Requests with this text get HTTP 400.
const POISON: &str = "poison";

impl MockHttpSink {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bodies: CapturedBodies = Arc::new(Mutex::new(Vec::new()));
        let status_code = Arc::new(AtomicU16::new(200));
        let fail_first_n = Arc::new(AtomicUsize::new(0));
        let disconnect_first_n = Arc::new(AtomicUsize::new(0));
        let max_body = Arc::new(AtomicUsize::new(usize::MAX));
        let stalled = Arc::new(AtomicBool::new(false));

        let b_c = Arc::clone(&bodies);
        let s_c = Arc::clone(&status_code);
        let f_c = Arc::clone(&fail_first_n);
        let d_c = Arc::clone(&disconnect_first_n);
        let m_c = Arc::clone(&max_body);
        let w_c = Arc::clone(&stalled);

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
                let m_i = Arc::clone(&m_c);
                let w_i = Arc::clone(&w_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let b_r = Arc::clone(&b_i);
                        let s_r = Arc::clone(&s_i);
                        let f_r = Arc::clone(&f_i);
                        let m_r = Arc::clone(&m_i);
                        let w_r = Arc::clone(&w_i);
                        async move {
                            let uri = req.uri().to_string();
                            let bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(|c| c.to_bytes().to_vec())
                                .unwrap_or_default();
                            while w_r.load(Ordering::Relaxed) {
                                tokio::time::sleep(Duration::from_millis(5)).await;
                            }
                            let has_poison = bytes
                                .windows(POISON.len())
                                .any(|part| part == POISON.as_bytes());
                            let code = if bytes.len() > m_r.load(Ordering::Relaxed) {
                                413
                            } else if has_poison {
                                400
                            } else if f_r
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
            max_body,
            stalled,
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

/// The rows that a `ClickHouse` destination sent, as text.
fn parse_clickhouse_rows(batches: &[(String, Vec<u8>)], format: &str) -> Vec<String> {
    if format != "row_binary" {
        return parse_ndjson_lines(batches);
    }
    let rows = |(uri, raw): &(String, Vec<u8>)| {
        assert!(uri.ends_with("FORMAT+RowBinary"), "{uri}");
        decode_clickhouse_row_binary(raw).unwrap()
    };
    let rows = batches.iter().flat_map(rows);
    rows.map(|row| format!("{row:?}")).collect()
}

/// Every log goes to all three.
fn to_three(
    webhook: &MockHttpSink,
    clickhouse: &MockHttpSink,
    splunk: &MockHttpSink,
    clickhouse_format: &str,
) -> DestinationsConfig {
    DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "wh".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{}/logs", webhook.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{}", clickhouse.addr),
                format: clickhouse_format.to_owned(),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "hec".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{}", splunk.addr),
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
            ..Default::default()
        }],
    }
}

async fn run_syslog_stream_scenario(
    direct_path: bool,
    clickhouse_format: &str,
) -> (Vec<String>, Vec<String>, Vec<String>, u64) {
    let wh_sink = MockHttpSink::start().await;
    let ch_sink = MockHttpSink::start().await;
    let hec_sink = MockHttpSink::start().await;

    let dests = to_three(&wh_sink, &ch_sink, &hec_sink, clickhouse_format);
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
        let ch_n = parse_clickhouse_rows(&ch_sink.take_bodies(), clickhouse_format).len();
        let hec_n = parse_ndjson_lines(&hec_sink.take_bodies()).len();
        if wh_n >= 5 && ch_n >= 5 && hec_n >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let recv_count = running.source_metrics.syslog_events.load(Ordering::Relaxed);
    running.shutdown().await;

    let wh_recs = parse_webhook_records(&wh_sink.take_bodies());
    let ch_recs = parse_clickhouse_rows(&ch_sink.take_bodies(), clickhouse_format);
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
    for format in ["json_each_row", "row_binary"] {
        let (mut dir_webhook, mut dir_clickhouse, mut dir_splunk, dir_recv) =
            run_syslog_stream_scenario(true, format).await;
        let (mut std_webhook, mut std_clickhouse, mut std_splunk, std_recv) =
            run_syslog_stream_scenario(false, format).await;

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
            "clickhouse {format} mismatch"
        );
        assert_eq!(dir_splunk, std_splunk, "splunk HEC mismatch");
    }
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
            ..Default::default()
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

    // 8 connections with 200 logs of 3 KB each (~4.9 MB), and again until a batch gets a buffer that
    // an earlier batch gave back. On a slow machine the whole first wave can be on its way at once.
    let logs_per_conn = 200usize;
    let mut expected_total = 0u64;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while pools.output_pool.stats().reused == 0 && tokio::time::Instant::now() < deadline {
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
        expected_total += (8 * logs_per_conn) as u64;
        while running.current_destination_metrics().per_dest[0]
            .2
            .events_sent
            .load(Ordering::Relaxed)
            < expected_total
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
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

    let out_stats = pools.output_pool.stats();
    let peak_pool_bytes = out_stats.peak_in_use_bytes;

    assert_eq!(recv, expected_total);
    assert_eq!(sent, expected_total);
    assert_eq!(dropped, 0);
    assert_eq!(
        out_stats.in_use, 0,
        "all output buffers must recycle on shutdown"
    );
    assert!(
        out_stats.reused > 0,
        "output_pool should reuse buffers across batches (stats={out_stats:?})"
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
            ..Default::default()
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
            ..Default::default()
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

async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn one_webhook(sink: &MockHttpSink) -> DestinationConfig {
    DestinationConfig {
        name: "out".to_owned(),
        kind: DestinationKind::Webhook,
        endpoint: format!("http://{}/logs", sink.addr),
        signals: vec!["logs".to_owned()],
        max_retries: 0,
        ..Default::default()
    }
}

fn to_one(destination: DestinationConfig) -> DestinationsConfig {
    DestinationsConfig {
        enabled: true,
        destinations: vec![destination],
        routes: Vec::new(),
    }
}

fn otlp_request(url: &str, texts: impl Iterator<Item = String>) -> Request<Full<Bytes>> {
    let mut enc = OtlpLogBatchEncoder::new("test");
    for text in texts {
        enc.push_record(
            b"app",
            1_776_000_000_000_000_000,
            9,
            b"INFO",
            text.as_bytes(),
            &[],
        );
    }
    Request::builder()
        .method(Method::POST)
        .uri(url)
        .header("content-type", "application/x-protobuf")
        .body(Full::new(enc.finish().unwrap().0))
        .unwrap()
}

#[tokio::test]
async fn a_refused_batch_is_split_so_the_other_logs_arrive() {
    const LOGS: usize = 2000;
    let root = std::env::temp_dir().join(format!("hallow-direct-split-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for (name, compression, wal_mode) in [
        ("live", "none", "on_backpressure"),
        ("live_gzip", "gzip", "on_backpressure"),
        ("wal", "zstd", "always"),
    ] {
        for too_large in [false, true] {
            let sink = MockHttpSink::start().await;
            if too_large {
                sink.max_body.store(100_000, Ordering::Relaxed);
            }
            let dir = root.join(format!("{name}-{too_large}"));
            let mut out = one_webhook(&sink);
            // (the sink reads plain text only, so the compressed cases look at the counters)
            out.compression = compression.to_owned();
            out.wal_mode = wal_mode.to_owned();
            if wal_mode == "always" {
                out.wal_dir = dir.join("wal").to_string_lossy().into_owned();
            }
            out.quarantine_dir = dir.join("quarantine").to_string_lossy().into_owned();
            let mut cfg = base_server_config(true, to_one(out));
            cfg.sources.syslog.enabled = false;
            let running = server::start(cfg).await.unwrap();
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build(HttpConnector::new());
            let url = format!("http://{}/v1/logs", running.http_addr);
            let texts = (0..LOGS).map(|i| {
                // Random-looking text, so that the compressed batches are too large as well.
                let noise: Vec<usize> = (1..12)
                    .map(|n| (i * 31 + n).wrapping_mul(0x9e37_79b9_7f4a_7c15))
                    .collect();
                let word = if i == 777 && !too_large {
                    POISON
                } else {
                    "fine"
                };
                format!("{word} {{\"n\":{i}}},{{\"timestamp_ns\\\":{noise:?}\n")
            });
            let reply = client.request(otlp_request(&url, texts)).await.unwrap();
            assert_eq!(reply.status(), StatusCode::OK);

            let metrics = running.current_destination_metrics();
            let out = &metrics.per_dest[0].2;
            let count = |n: &std::sync::atomic::AtomicU64| {
                usize::try_from(n.load(Ordering::Relaxed)).unwrap()
            };
            wait_until(name, || {
                count(&out.events_sent) + count(&out.quarantined_events) >= LOGS
            })
            .await;
            running.shutdown().await;
            let (sent, refused) = (count(&out.events_sent), count(&out.quarantined_events));
            assert_eq!(sent + refused, LOGS, "{name} {too_large}");
            assert_eq!(count(&out.dropped_events), 0, "{name} {too_large}");
            if too_large || compression != "none" {
                assert_eq!(refused, 0, "{name} {too_large}");
            } else {
                assert!((1..=256).contains(&refused), "{name} {refused}");
            }
            if compression == "none" {
                let arrived = sink.take_bodies();
                for i in (0..LOGS).filter(|i| too_large || i.abs_diff(777) > 256) {
                    let text = format!("fine {{\\\"n\\\":{i}}},");
                    let times: usize = arrived
                        .iter()
                        .map(|(_, body)| std::str::from_utf8(body).unwrap().matches(&text).count())
                        .sum();
                    assert_eq!(times, 1, "{name} {too_large} log {i}");
                }
            }
            sink.abort();
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn logs_that_no_route_takes_are_counted_without_more_input() {
    let sink = MockHttpSink::start().await;
    let mut dests = to_one(one_webhook(&sink));
    dests.routes = vec![DestinationRouteConfig {
        name: "others".to_owned(),
        match_signal: "logs".to_owned(),
        match_service: "other".to_owned(),
        targets: vec!["out".to_owned()],
        pool_mode: "fanout".to_owned(),
        final_route: true,
        ..Default::default()
    }];
    let running = server::start(base_server_config(true, dests))
        .await
        .unwrap();
    let mut client = TcpStream::connect(running.source_addrs.syslog_tcp.unwrap())
        .await
        .unwrap();
    client
        .write_all(b"<134>1 2026-04-12T10:00:00Z h1 app 1 - - nobody wants this\n")
        .await
        .unwrap();
    let metrics = Arc::clone(&running.metrics);
    wait_until("counted", || {
        metrics.logs_ingested.load(Ordering::Relaxed) == 1
    })
    .await;
    running.shutdown().await;
    sink.abort();
}

#[tokio::test]
async fn each_log_goes_where_its_service_and_its_rule_say() {
    for (direct_path, most) in [(true, "*"), (false, "*"), (true, "web"), (false, "web")] {
        let sinks = [
            MockHttpSink::start().await,
            MockHttpSink::start().await,
            MockHttpSink::start().await,
        ];
        let mut config = format!(
            r#"
ingress = {{ grpc_addr = "127.0.0.1:0", http_addr = "127.0.0.1:0", admin_addr = "127.0.0.1:0", engine_shards = 2, reuse_port = false, pin_shard_cores = false }}
arena.enabled = false
red_metrics.enabled = false
hot_export.enabled = false
cold_tap.enabled = false
cardinality.enabled = false
logs.direct_path = {direct_path}

[pipelines]
enabled = true
[[pipelines.routes]]
name = "bad news"
filter = "severity >= 17"
pipeline = "as it is"
output = "errors"
final_route = false
[[pipelines.routes]]
name = "the rest of web"
filter = 'service == "web"'
pipeline = "as it is"
[[pipelines.pipelines]]
name = "as it is"

[destinations]
enabled = true
[[destinations.routes]]
name = "to the people on call"
match_output = "err*"
targets = ["pager"]
[[destinations.routes]]
name = "all of payments"
match_service = "pay*"
targets = ["ledger", "lake"]
[[destinations.routes]]
name = "most"
match_service = "{most}"
targets = ["lake"]
"#
        );
        for (name, sink) in ["pager", "ledger", "lake"].iter().zip(&sinks) {
            let _ = write!(
                config,
                "[[destinations.destinations]]\nname = \"{name}\"\nkind = \"webhook\"\n\
                 endpoint = \"http://{}/logs\"\nsignals = [\"logs\"]\n",
                sink.addr
            );
        }
        let running = server::start(HallowConfig::from_toml_str(&config).unwrap())
            .await
            .unwrap();
        let active = running.metrics.direct_path_active.load(Ordering::Relaxed);
        assert_eq!(active, u64::from(direct_path));

        // One request with logs of many services.
        let mut all = Vec::new();
        for service in ["web", "payments", "", "web", "pay-2", "search"] {
            let mut enc = OtlpLogBatchEncoder::new(service);
            for (severity, name) in [(9, "INFO"), (17, "ERROR")] {
                let text = format!("{name} of [{service}] {}", all.len());
                enc.push_record(
                    service.as_bytes(),
                    1_776_000_000_000_000_000,
                    severity,
                    name.as_bytes(),
                    text.as_bytes(),
                    &[],
                );
            }
            all.extend_from_slice(&enc.finish().unwrap().0);
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/logs", running.http_addr))
            .header("content-type", "application/x-protobuf")
            .body(Full::new(Bytes::from(all)))
            .unwrap();
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        assert_eq!(client.request(request).await.unwrap().status(), 200);
        let (metrics, exporter) = (running.metrics.clone(), running.exporter_metrics.clone());
        running.shutdown().await;

        let arrived = sinks.each_ref().map(|sink| {
            let mut kinds: Vec<String> = parse_webhook_records(&sink.take_bodies())
                .iter()
                .map(|log| {
                    let text = &log[log.find("\"body\":\"").unwrap() + 8..];
                    text[..=text.find(']').unwrap()].to_owned()
                })
                .collect();
            kinds.sort_unstable();
            kinds
        });
        let of = |severity: &str, services: &[&str]| {
            let kinds = services.iter().map(|of| format!("{severity} of [{of}]"));
            kinds.collect::<Vec<_>>()
        };
        let every = ["", "pay-2", "payments", "search", "web", "web"];
        let paid = ["pay-2", "payments"];
        let (lake, nowhere) = match most {
            "web" => (&["pay-2", "payments", "web", "web"][..], 2),
            _ => (&every[..], 0),
        };
        let expected = [
            of("ERROR", &every),
            [of("ERROR", &paid), of("INFO", &paid)].concat(),
            [of("ERROR", lake), of("INFO", lake)].concat(),
        ];
        assert_eq!(arrived, expected, "direct_path = {direct_path}, {most}");
        let unrouted = metrics.logs_unrouted.load(Ordering::Relaxed)
            + exporter.unrouted.load(Ordering::Relaxed);
        assert_eq!(unrouted, nowhere, "direct_path = {direct_path}, {most}");
        for sink in sinks {
            sink.abort();
        }
    }
}

#[tokio::test]
async fn a_log_goes_where_its_source_says_and_copies_change_alone() {
    let root = new_test_dir("source-of-a-log");
    let file = root.join("app.log");
    std::fs::write(&file, "keep this file\nnot this file\n").unwrap();
    for direct_path in [true, false] {
        let sinks = [
            MockHttpSink::start().await,
            MockHttpSink::start().await,
            MockHttpSink::start().await,
        ];
        let names = ["pager", "ledger", "lake"];
        let to = |i: usize| DestinationRouteConfig {
            name: names[i].to_owned(),
            match_output: names[i].to_owned(),
            targets: vec![names[i].to_owned()],
            final_route: false,
            ..Default::default()
        };
        let destinations = DestinationsConfig {
            enabled: true,
            destinations: (0..3)
                .map(|i| DestinationConfig {
                    name: names[i].to_owned(),
                    ..one_webhook(&sinks[i])
                })
                .collect(),
            routes: (0..3).map(to).collect(),
        };
        let paths = [file.to_string_lossy().into_owned()];
        let mut cfg = files_config(direct_path, destinations, &paths);
        cfg.sources.http = HttpIntakeConfig {
            enabled: true,
            addr: "127.0.0.1:0".to_owned(),
            ..Default::default()
        };
        cfg.pipelines = toml::from_str(
            r#"
enabled = true
[[routes]]
name = "calls"
filter = 'hallow.source == "syslog"'
pipeline = "note where from"
output = "pager"
copy = true
[[routes]]
name = "some files"
filter = 'hallow.source == "files" && log.file.path ~= "/app[.]log$"'
pipeline = "only some"
output = "ledger"
copy = true
[[routes]]
name = "all but one source"
filter = 'hallow.source != "splunk_hec"'
pipeline = "as it is"
output = "lake"
[[pipelines]]
name = "note where from"
steps = [{ type = "copy_field", from = "hallow.source", to = "came_from" }, { type = "set", field = "body", value = "call" }]
[[pipelines]]
name = "only some"
steps = [{ type = "filter", expr = 'body contains "keep"', drop_on_false = true }]
[[pipelines]]
name = "as it is"
"#,
        )
        .unwrap();
        let running = server::start(cfg).await.unwrap();
        let active = running.metrics.direct_path_active.load(Ordering::Relaxed);
        assert_eq!(active, u64::from(direct_path));

        let mut syslog = TcpStream::connect(running.source_addrs.syslog_tcp.unwrap())
            .await
            .unwrap();
        syslog
            .write_all(b"<134>1 2026-04-12T10:00:00Z h1 app 1 - - from syslog\n")
            .await
            .unwrap();
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let url = format!("http://{}/v1/logs", running.http_addr);
        let request = otlp_request(&url, std::iter::once("from an app".to_owned()));
        assert_eq!(client.request(request).await.unwrap().status(), 200);
        let intake = running.source_addrs.http_intake.unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{intake}/services/collector/event"))
            .body(Full::new(Bytes::from(r#"{"event":"from splunk"}"#)))
            .unwrap();
        assert_eq!(client.request(request).await.unwrap().status(), 200);

        let texts = |sink: &MockHttpSink| {
            let mut texts: Vec<String> = parse_webhook_records(&sink.take_bodies())
                .iter()
                .map(|log| {
                    let text = &log[log.find("\"body\":\"").unwrap() + 8..];
                    let from = log.contains(r#""came_from":"syslog""#);
                    let from = if from { " (syslog)" } else { "" };
                    format!("{}{from}", &text[..text.find('"').unwrap()])
                })
                .collect();
            texts.sort_unstable();
            texts
        };
        wait_until("all logs", || {
            sinks.iter().map(|sink| texts(sink).len()).sum::<usize>() >= 6
        })
        .await;
        running.shutdown().await;
        assert_eq!(texts(&sinks[0]), ["call (syslog)"], "{direct_path}");
        assert_eq!(texts(&sinks[1]), ["keep this file"], "{direct_path}");
        let rest = [
            "from an app",
            "from syslog",
            "keep this file",
            "not this file",
        ];
        assert_eq!(texts(&sinks[2]), rest, "{direct_path}");
        for sink in sinks {
            sink.abort();
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_reload_to_other_destinations_loses_nothing() {
    const PER_STEP: usize = 3000;
    let sinks = [MockHttpSink::start().await, MockHttpSink::start().await];
    // Without new input nothing is sent before the reload, because the flush interval is long.
    for flush_interval_ms in [60_000, 5] {
        for sink in &sinks {
            sink.bodies.lock().unwrap().clear();
        }
        let config = |sink: &MockHttpSink| {
            format!(
                r#"
ingress = {{ grpc_addr = "127.0.0.1:0", http_addr = "127.0.0.1:0", admin_addr = "127.0.0.1:0", engine_shards = 2, reuse_port = false, pin_shard_cores = false }}
arena.enabled = false
red_metrics.enabled = false
hot_export.enabled = false
cold_tap.enabled = false
cardinality.enabled = false
sources.syslog = {{ enabled = true, udp_addr = "", tcp_addr = "127.0.0.1:0", batch_max_records = 64, flush_interval_ms = {flush_interval_ms}, reuse_port = false }}

[destinations]
enabled = true

[[destinations.destinations]]
name = "out"
kind = "webhook"
endpoint = "http://{}/logs"
signals = ["logs"]
"#,
                sink.addr
            )
        };
        let first = HallowConfig::from_toml_str(&config(&sinks[0])).unwrap();
        let running = server::start(first).await.unwrap();
        assert_eq!(
            running.metrics.direct_path_active.load(Ordering::Relaxed),
            1
        );
        let mut client = TcpStream::connect(running.source_addrs.syslog_tcp.unwrap())
            .await
            .unwrap();
        for step in 0..6 {
            for i in 0..PER_STEP {
                let line = format!("<134>1 2026-04-12T10:00:00Z h1 app 1 - - log-{step}-{i}-\n");
                client.write_all(line.as_bytes()).await.unwrap();
            }
            if step == 0 {
                // Let everything arrive, so that part of it is waiting in the connection.
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            running
                .reload_from_toml(&config(&sinks[(step + 1) % 2]))
                .unwrap();
        }
        client.shutdown().await.unwrap();
        let arrived = || -> Vec<String> {
            sinks
                .iter()
                .flat_map(|sink| parse_webhook_records(&sink.take_bodies()))
                .collect()
        };
        wait_until("all logs", || arrived().len() >= 6 * PER_STEP).await;
        let received = running.source_metrics.syslog_events.load(Ordering::Relaxed);
        running.shutdown().await;
        let mut texts: Vec<String> = arrived();
        texts.sort_unstable();
        texts.dedup();
        assert_eq!(texts.len(), 6 * PER_STEP);
        assert_eq!(received, 6 * PER_STEP as u64);
    }
    for sink in sinks {
        sink.abort();
    }
}

/// One webhook that gets only new logs if `only_new`, and one that gets all of them.
fn new_and_all(sinks: &[MockHttpSink; 2], only_new: bool) -> DestinationsConfig {
    let names = ["new", "all"];
    let destination = |(name, sink): (&str, _)| DestinationConfig {
        name: name.to_owned(),
        ..one_webhook(sink)
    };
    let route = |name: &str| DestinationRouteConfig {
        name: name.to_owned(),
        match_signal: "logs".to_owned(),
        targets: vec![name.to_owned()],
        only_new: only_new && name == "new",
        ..Default::default()
    };
    DestinationsConfig {
        enabled: true,
        destinations: names.into_iter().zip(sinks).map(destination).collect(),
        routes: names.into_iter().map(route).collect(),
    }
}

/// How often each step is in `records`, for logs like `step 1 number 17 is done`.
fn count_steps<const N: usize>(records: &[String]) -> [usize; N] {
    let mut counts = [0; N];
    for record in records {
        let (_, step) = record.split_once("step ").unwrap();
        counts[step.split_once(' ').unwrap().0.parse::<usize>().unwrap()] += 1;
    }
    counts
}

#[tokio::test]
async fn new_logs_are_sent_and_the_archive_has_all_of_them_also_after_an_outage() {
    const LOGS: usize = 500;
    for direct_path in [true, false] {
        let root = new_test_dir("only-new");
        let archive = root.join("archive");
        let sinks = [MockHttpSink::start().await, MockHttpSink::start().await];
        let mut cfg = base_server_config(direct_path, new_and_all(&sinks, true));
        cfg.cold_tap.enabled = true;
        cfg.cold_tap.destination = format!("file://{}", archive.display());
        cfg.cold_tap.spool_dir = root.join("spool").display().to_string();
        cfg.cold_tap.flush_interval = HumanDuration::from_duration(Duration::from_millis(100));
        cfg.cold_tap.max_retries = 0;
        assert_eq!(cfg.warnings(), Vec::<String>::new());
        let running = server::start(cfg).await.unwrap();
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build(HttpConnector::new());
        let url = format!("http://{}/v1/logs", running.http_addr);
        let post = async |step: usize| {
            for part in 0..5 {
                let numbers = (0..LOGS).skip(part).step_by(5);
                let texts = numbers.map(|i| format!("step {step} number {i} is done"));
                let response = client.request(otlp_request(&url, texts)).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK);
            }
        };
        let stored = Arc::clone(&running.cold_metrics);
        let has_stored = |steps: usize| {
            let count = stored.logs_written.load(Ordering::Relaxed);
            count == (steps * LOGS) as u64
        };

        // Nothing is held back before the archive has shown that it works.
        post(0).await;
        wait_until("the first files", || has_stored(1)).await;
        for step in 1..=3 {
            post(step).await;
        }
        wait_until("more files", || has_stored(4)).await;

        // When it breaks, what was held back is still on this machine, and all others are sent.
        std::fs::rename(&archive, root.join("away")).unwrap();
        std::fs::write(&archive, "no folder").unwrap();
        post(4).await;
        let failed = || stored.spooled_files.load(Ordering::Relaxed) > 0;
        wait_until("the outage", failed).await;
        post(5).await;
        std::fs::remove_file(&archive).unwrap();
        std::fs::rename(root.join("away"), &archive).unwrap();

        let metrics = Arc::clone(&running.metrics);
        let exporter = Arc::clone(&running.exporter_metrics);
        let outputs = running.current_destination_metrics();
        running.shutdown().await;
        let sent = parse_webhook_records(&sinks[0].take_bodies());
        let steps: [usize; 6] = count_steps(&sent);
        assert_eq!([steps[0], steps[5]], [LOGS; 2], "{steps:?}");
        // (the 1st, 10th, 100th and 1,000th)
        let news = steps[1] + steps[2] + steps[3];
        assert_eq!(news, 4, "{steps:?}");
        for count in [10, 100, 1000] {
            let count = format!(r#""hallow.count":"{count}""#);
            assert_eq!(sent.iter().filter(|log| log.contains(&count)).count(), 1);
        }
        let held_back = [0, 1].map(|i| {
            let (_, _, output) = &outputs.per_dest[i];
            output.held_back_events.load(Ordering::Relaxed)
        });
        assert_eq!(held_back, [6 * LOGS as u64 - sent.len() as u64, 0]);
        // (another destination got all of them)
        assert_eq!(metrics.held_back(&exporter), 0);
        let all = parse_webhook_records(&sinks[1].take_bodies());
        for logs in [all, parse_archive(&archive)] {
            assert_eq!(count_steps::<6>(&logs), [LOGS; 6]);
            assert_eq!(times_arrived(&logs, LOGS), [6; LOGS]);
        }
        for sink in sinks {
            sink.abort();
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[tokio::test]
async fn every_log_is_sent_or_held_back_around_reloads_and_at_shutdown() {
    const PER_STEP: usize = 3000;
    let root = new_test_dir("only-new-reload");
    let sink = MockHttpSink::start().await;
    let config = |only_new: bool| {
        format!(
            r#"
ingress = {{ grpc_addr = "127.0.0.1:0", http_addr = "127.0.0.1:0", admin_addr = "127.0.0.1:0", engine_shards = 2, reuse_port = false, pin_shard_cores = false }}
arena.enabled = false
red_metrics.enabled = false
hot_export.enabled = false
cold_tap = {{ enabled = true, destination = 'file://{0}/archive', spool_dir = '{0}/spool', flush_interval = "100ms" }}
cardinality.enabled = false
sources.syslog = {{ enabled = true, udp_addr = "", tcp_addr = "127.0.0.1:0", batch_max_records = 64, flush_interval_ms = 5, reuse_port = false }}

[destinations]
enabled = true
routes = [{{ name = "r", targets = ["out"], only_new = {only_new} }}]

[[destinations.destinations]]
name = "out"
kind = "webhook"
endpoint = "http://{1}/logs"
signals = ["logs"]
"#,
            root.display(),
            sink.addr
        )
    };
    let first = HallowConfig::from_toml_str(&config(true)).unwrap();
    let running = server::start(first).await.unwrap();
    let metrics = Arc::clone(&running.metrics);
    let is_direct = || metrics.direct_path_active.load(Ordering::Relaxed) == 1;
    let addr = running.source_addrs.syslog_tcp.unwrap();
    let mut clients = Vec::new();
    for _ in 0..2 {
        clients.push(TcpStream::connect(addr).await.unwrap());
    }
    let stored = Arc::clone(&running.cold_metrics);
    for step in 0..6 {
        assert!(is_direct());
        for i in 0..PER_STEP {
            let line =
                format!("<134>1 2026-04-12T10:00:00Z h1 app 1 - - step {step} number {i} ended\n");
            clients[i % 2].write_all(line.as_bytes()).await.unwrap();
        }
        if step == 0 {
            let has_file = || stored.logs_written.load(Ordering::Relaxed) > 0;
            wait_until("the first file", has_file).await;
        }
        running.reload_from_toml(&config(step % 2 == 1)).unwrap();
    }
    let source = Arc::clone(&running.source_metrics);
    let received = || source.syslog_events.load(Ordering::Relaxed);
    wait_until("all logs", || received() == 6 * PER_STEP as u64).await;
    running.shutdown().await;

    let sent = parse_webhook_records(&sink.take_bodies());
    let held_back = metrics.logs_held_back.load(Ordering::Relaxed);
    assert_eq!(sent.len() as u64 + held_back, received());
    assert!(held_back > PER_STEP as u64, "{held_back}");
    assert_eq!(metrics.logs_ingested.load(Ordering::Relaxed), received());
    let archived = parse_archive(&root.join("archive"));
    assert_eq!(times_arrived(&archived, PER_STEP), vec![6; PER_STEP]);
    sink.abort();
    let _ = std::fs::remove_dir_all(&root);
}

/// What `[hot_export]` sends of logs from two sources when the server stops right after the last
/// one, as text, and last what a webhook for one of the services gets.
async fn run_export_scenario(direct_path: bool, has_webhook: bool) -> Vec<String> {
    const LOGS: usize = 600;
    let collector = MockHttpSink::start().await;
    let webhook = MockHttpSink::start().await;
    let destinations = if has_webhook {
        DestinationsConfig {
            routes: vec![DestinationRouteConfig {
                name: "one".to_owned(),
                match_signal: "logs".to_owned(),
                match_service: "svc-1".to_owned(),
                targets: vec!["out".to_owned()],
                pool_mode: "fanout".to_owned(),
                final_route: true,
                ..Default::default()
            }],
            ..to_one(one_webhook(&webhook))
        }
    } else {
        DestinationsConfig::default()
    };
    let mut cfg = base_server_config(direct_path, destinations);
    cfg.hot_export.enabled = true;
    cfg.hot_export.endpoint = format!("http://{}", collector.addr);
    cfg.hot_export.protocol = ExportProtocol::Http;
    let running = server::start(cfg).await.unwrap();
    let metrics = Arc::clone(&running.metrics);
    let is_direct = metrics.direct_path_active.load(Ordering::Relaxed) == 1;
    assert_eq!(is_direct, direct_path);

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let url = format!("http://{}/v1/logs", running.http_addr);
    let texts = (0..LOGS).map(|i| format!("order {i} by a{i}@example.com"));
    let response = client.request(otlp_request(&url, texts)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let addr = running.source_addrs.syslog_tcp.unwrap();
    let mut syslog = TcpStream::connect(addr).await.unwrap();
    for i in 0..LOGS {
        let (service, id) = (i % 3, i % 7);
        let line = format!(
            "<134>1 2026-04-12T10:00:00Z h1 svc-{service} {id} - - job {i} of b{i}@example.com\n"
        );
        syslog.write_all(line.as_bytes()).await.unwrap();
    }
    let received = || running.source_metrics.syslog_events.load(Ordering::Relaxed);
    wait_until("all syslog messages", || received() == LOGS as u64).await;
    let stopped = tokio::time::timeout(Duration::from_secs(20), running.shutdown()).await;
    assert!(stopped.is_ok(), "the exporter still waits for logs");
    assert_eq!(
        metrics.logs_ingested.load(Ordering::Relaxed),
        2 * LOGS as u64
    );

    let mut exported = parse_otlp_records(&collector.take_bodies());
    exported.sort();
    let mut rows = parse_webhook_records(&webhook.take_bodies());
    rows.sort();
    collector.abort();
    webhook.abort();
    assert_eq!(exported.len(), 2 * LOGS);
    if direct_path {
        // (on the standard path the first log of a batch decides where all of them go)
        assert_eq!(rows.len(), if has_webhook { LOGS / 3 } else { 0 });
    }
    exported.push(rows.concat());
    exported
}

#[tokio::test]
async fn hot_export_gets_the_same_logs_on_both_paths() {
    for has_webhook in [false, true] {
        let mut direct = Box::pin(run_export_scenario(true, has_webhook)).await;
        assert!(!direct.concat().contains("@example.com"));
        let mut standard = Box::pin(run_export_scenario(false, has_webhook)).await;
        direct.pop();
        standard.pop();
        assert_eq!(direct, standard);
    }
}

fn parquet_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            parquet_files(&path, out);
        } else if path.extension().is_some_and(|end| end == "parquet") {
            out.push(path);
        }
    }
}

/// The text column and the whole log of every row in the archive, as text.
fn parse_archive(dir: &Path) -> Vec<String> {
    let mut files = Vec::new();
    parquet_files(dir, &mut files);
    let mut out = Vec::new();
    for file in files {
        let file = std::fs::File::open(file).unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
        for batch in reader.build().unwrap() {
            let batch = batch.unwrap();
            let texts = batch.column_by_name("body").unwrap().as_string::<i32>();
            let logs = batch.column_by_name("raw_otlp_log").unwrap();
            let services = batch.column_by_name("service_name").unwrap();
            let services = services.as_dictionary::<Int32Type>();
            let services = services.downcast_dict::<StringArray>().unwrap();
            let rows = texts.iter().zip(logs.as_binary::<i32>()).zip(services);
            for ((text, log), service) in rows {
                let mut request = log.unwrap().to_vec();
                for field in [2, 2, 1] {
                    let mut outer = Vec::new();
                    append_len_field(field, &request, &mut outer);
                    request = outer;
                }
                let log = parse_otlp_records(&[("/v1/logs".to_owned(), request)]);
                let (service, text) = (service.unwrap(), text.unwrap());
                // (the text is stored once, except when some of it is not UTF-8)
                let rest = log.concat().replace(text, "");
                out.push(format!("{service}: {text} in {rest}"));
            }
        }
    }
    sorted_without_read_time(&out)
}

/// What the archive has of logs from three sources when the server stops right after the last one.
/// With `drops`, a pipeline drops half of the others and only new ones of the rest are sent.
async fn run_archive_scenario(direct_path: bool, raw: bool, drops: bool) -> Vec<String> {
    const LOGS: usize = 600;
    let root = new_test_dir("direct-archive");
    let paths = write_log_files(&root.join("logs"));
    let sink = MockHttpSink::start().await;
    let destinations = if drops {
        DestinationsConfig {
            routes: vec![DestinationRouteConfig {
                targets: vec!["out".to_owned()],
                only_new: true,
                ..Default::default()
            }],
            ..to_one(one_webhook(&sink))
        }
    } else {
        DestinationsConfig::default()
    };
    let mut cfg = files_config(direct_path, destinations, &paths);
    cfg.cold_tap.enabled = true;
    cfg.cold_tap.destination = format!("file://{}", root.join("archive").display());
    cfg.cold_tap.archive_raw = raw;
    cfg.cold_tap.max_rows = 250;
    if drops {
        cfg.pipelines = toml::from_str(
            r#"enabled = true
            routes = [{ name = "r", filter = 'body contains "order"', pipeline = "p" }]
            pipelines = [{ name = "p", steps = [{ type = "drop_event" }] }]"#,
        )
        .unwrap();
    }
    let running = server::start(cfg).await.unwrap();
    let metrics = Arc::clone(&running.metrics);
    let is_direct = metrics.direct_path_active.load(Ordering::Relaxed) == 1;
    assert_eq!(is_direct, direct_path);

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let url = format!("http://{}/v1/logs", running.http_addr);
    let texts = (0..LOGS).map(|i| format!("order {i} by a{i}@example.com"));
    let response = client.request(otlp_request(&url, texts)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let addr = running.source_addrs.syslog_tcp.unwrap();
    let mut syslog = TcpStream::connect(addr).await.unwrap();
    for i in 0..LOGS {
        let app = ["app", "c@example.com"][i % 2];
        let line =
            format!("<134>1 2026-04-12T10:00:00Z h1 {app} {i} - - job of b{i}@example.com\n");
        syslog.write_all(line.as_bytes()).await.unwrap();
    }
    let received = || metrics.logs_ingested.load(Ordering::Relaxed);
    let sources = Arc::clone(&running.source_metrics);
    let events = || sources.syslog_events.load(Ordering::Relaxed);
    wait_until("all syslog messages", || events() == LOGS as u64).await;
    wait_until("the files", || {
        running.cold_metrics.logs_written.load(Ordering::Relaxed) > 0 && received() > 0
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let archive = Arc::clone(&running.cold_metrics);
    running.shutdown().await;
    let archived = parse_archive(&root.join("archive"));
    let written = archive.logs_written.load(Ordering::Relaxed);
    assert_eq!(written, archived.len() as u64);
    assert_eq!(archive.dropped_events.load(Ordering::Relaxed), 0);
    assert_eq!(archived.len(), 2 * LOGS + 20);
    assert!(archive.log_files_written.load(Ordering::Relaxed) >= 3);
    sink.abort();
    let _ = std::fs::remove_dir_all(&root);
    archived
}

#[tokio::test]
async fn the_archive_has_the_same_logs_on_both_paths() {
    for raw in [false, true] {
        let direct = Box::pin(run_archive_scenario(true, raw, false)).await;
        assert_eq!(direct.concat().contains("@example.com"), raw);
        let standard = Box::pin(run_archive_scenario(false, raw, false)).await;
        assert_eq!(direct, standard, "{raw}");
        // Neither pipelines nor routes change what is in the archive.
        let direct_too = Box::pin(run_archive_scenario(true, raw, true)).await;
        assert_eq!(direct, direct_too, "{raw}");
    }
}

#[tokio::test]
async fn at_shutdown_every_log_is_sent_or_counted_as_dropped() {
    let sink = MockHttpSink::start().await;
    sink.stalled.store(true, Ordering::Relaxed);
    let mut out = one_webhook(&sink);
    out.concurrency = 1;
    out.queue_capacity = 1;
    out.max_queue_bytes = 256 * 1024;
    let running = server::start(base_server_config(true, to_one(out)))
        .await
        .unwrap();
    let addr = running.source_addrs.syslog_tcp.unwrap();
    let clients: Vec<_> = (0..4)
        .map(|_| {
            tokio::spawn(async move {
                let mut client = TcpStream::connect(addr).await.unwrap();
                let line = format!(
                    "<134>1 2026-04-12T10:00:00Z h1 app 1 - - {}\n",
                    "x".repeat(1000)
                );
                while client.write_all(line.as_bytes()).await.is_ok() {}
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let metrics = running.current_destination_metrics();
    let source = Arc::clone(&running.source_metrics);
    let stalled = Arc::clone(&sink.stalled);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        stalled.store(false, Ordering::Relaxed);
    });
    running.shutdown().await;
    for client in clients {
        client.abort();
    }
    let out = &metrics.per_dest[0].2;
    let received = source.syslog_events.load(Ordering::Relaxed);
    let sent = out.events_sent.load(Ordering::Relaxed);
    let dropped = out.dropped_events.load(Ordering::Relaxed);
    assert!(dropped > 0, "nothing was waiting: {received} {sent}");
    assert_eq!(received, sent + dropped);
    assert_eq!(
        sent,
        parse_webhook_records(&sink.take_bodies()).len() as u64
    );
    sink.abort();
}

#[tokio::test]
async fn a_stalled_destination_makes_requests_fail_early_and_accepted_logs_still_arrive() {
    const LOGS: usize = 100;
    let sink = MockHttpSink::start().await;
    sink.stalled.store(true, Ordering::Relaxed);
    let mut out = one_webhook(&sink);
    out.concurrency = 1;
    out.queue_capacity = 1;
    out.max_queue_bytes = 64 * 1024;
    let mut cfg = base_server_config(true, to_one(out));
    cfg.sources.syslog.enabled = false;
    cfg.sources.http = HttpIntakeConfig {
        enabled: true,
        addr: "127.0.0.1:0".to_owned(),
        ..Default::default()
    };
    cfg.ingress.max_request_bytes = ByteSize::bytes(64 * 1024);
    cfg.ingress.max_decompressed_bytes = ByteSize::bytes(64 * 1024);
    cfg.ingress.max_ingest_queue_bytes = ByteSize::bytes(256 * 1024);
    let running = server::start(cfg).await.unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let otlp = format!("http://{}/v1/logs", running.http_addr);
    let hec = format!(
        "http://{}/services/collector/raw",
        running.source_addrs.http_intake.unwrap()
    );

    let text =
        |name: String| (0..LOGS).map(move |i| format!("log-{name}-{i}- {}", "y".repeat(200)));
    // Fill the queue of the destination, so that the next requests have to wait.
    let mut requests = Vec::new();
    for i in 0..4 {
        let client = client.clone();
        let request = otlp_request(&otlp, text(format!("first-{i}")));
        requests.push(tokio::spawn(async move {
            client.request(request).await.unwrap().status()
        }));
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A client that goes away while it waits for the answer.
    let gone = client.request(otlp_request(&otlp, text("gone-0".to_owned())));
    assert!(
        tokio::time::timeout(Duration::from_millis(300), gone)
            .await
            .is_err()
    );
    let (mut accepted, mut refused) = (1, 0);
    let started = tokio::time::Instant::now();
    for i in 0..40 {
        let client = client.clone();
        let request = if i % 2 == 0 {
            otlp_request(&otlp, text(format!("otlp-{i}")))
        } else {
            let lines: Vec<String> = text(format!("hec-{i}")).collect();
            Request::post(&hec)
                .body(Full::new(Bytes::from(lines.join("\n"))))
                .unwrap()
        };
        requests.push(tokio::spawn(async move {
            client.request(request).await.unwrap().status()
        }));
    }
    for request in requests {
        match request.await.unwrap() {
            StatusCode::OK => accepted += 1,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => refused += 1,
            other => panic!("{other}"),
        }
    }
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(accepted > 1 && refused > 1, "{accepted} {refused}");
    let count = |n: &std::sync::atomic::AtomicU64| n.load(Ordering::Relaxed);
    assert_eq!(count(&running.metrics.requests_accepted), accepted);
    assert_eq!(
        count(&running.metrics.requests_rejected_backpressure),
        refused
    );

    sink.stalled.store(false, Ordering::Relaxed);
    let all = usize::try_from(accepted).unwrap() * LOGS;
    wait_until("accepted logs", || {
        parse_webhook_records(&sink.take_bodies()).len() >= all
    })
    .await;
    running.shutdown().await;
    let mut arrived = parse_webhook_records(&sink.take_bodies());
    arrived.sort_unstable();
    arrived.dedup();
    assert_eq!(arrived.len(), all);
    assert_eq!(
        arrived
            .iter()
            .filter(|log| log.contains("log-gone-0-"))
            .count(),
        LOGS
    );
    sink.abort();
}

#[tokio::test]
async fn a_request_that_grows_a_lot_arrives_once_or_not_at_all() {
    const LOGS: usize = 30_000;
    let sink = MockHttpSink::start().await;
    let mut cfg = base_server_config(true, to_one(one_webhook(&sink)));
    cfg.sources.syslog.enabled = false;
    cfg.sources.http = HttpIntakeConfig {
        enabled: true,
        addr: "127.0.0.1:0".to_owned(),
        ..Default::default()
    };
    let running = server::start(cfg).await.unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let hec = format!(
        "http://{}/services/collector",
        running.source_addrs.http_intake.unwrap()
    );
    let otlp = format!("http://{}/v1/logs", running.http_addr);

    // Each log becomes a row several times its size.
    let events: Vec<String> = (0..LOGS)
        .map(|i| format!("{{\"event\":\"hec-{i}-\"}}"))
        .collect();
    let events = events.join("\n");
    let send = |url: &str, body: String| {
        let request = Request::post(url).body(Full::new(Bytes::from(body)));
        client.request(request.unwrap())
    };
    let answer = send(&hec, format!("{events} {{\"event\":")).await.unwrap();
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    let answer = send(&hec, events).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let raw: Vec<String> = (0..LOGS).map(|i| format!("raw-{i}-")).collect();
    let url = format!("{hec}/raw?sourcetype={}", "s".repeat(2000));
    let answer = send(&url, raw.join("\n")).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let request = otlp_request(&otlp, (0..LOGS).map(|i| format!("otlp-{i}-")));
    let answer = client.request(request).await.unwrap();
    assert_eq!(answer.status(), StatusCode::OK);

    // Only what is new is read: this runs on the thread of the server.
    let (mut requests, mut logs) = (0, 0);
    wait_until("all logs", || {
        let bodies = sink.bodies.lock().unwrap();
        logs += parse_webhook_records(&bodies[requests..]).len();
        requests = bodies.len();
        logs >= 3 * LOGS
    })
    .await;
    let ingested = running.metrics.logs_ingested.load(Ordering::Relaxed);
    assert_eq!(ingested, 3 * LOGS as u64);
    running.shutdown().await;
    let mut arrived = parse_webhook_records(&sink.take_bodies());
    assert_eq!(arrived.len(), 3 * LOGS);
    for log in &mut arrived {
        *log = log[log.find("\"body\"").unwrap()..].to_owned();
    }
    arrived.sort_unstable();
    arrived.dedup();
    assert_eq!(arrived.len(), 3 * LOGS);
    sink.abort();
}

/// Logs of a pod, of a Docker container and of a program without containers.
fn write_log_files(root: &Path) -> Vec<String> {
    let mut cri = Vec::new();
    for line in [
        "00.123456789Z stdout F started",
        "01Z stderr F user=alice@example.com ssn=123-45-6789",
        "02Z stdout P first half 4111-1111-",
        "02.5Z stderr F between the halves",
        "03Z stdout F 1111-1111 second half",
        "04Z stdout F ",
        "05Z stdout F",
        "06Z stdout F \"quoted\" \\path\tctrl=\0\u{8}\u{c} \u{e9}\u{1f600}",
        "07Z stdout F with a carriage return\r",
        r#"08Z stdout F {"level":"error","msg":"as JSON","to":"bob@corp.io"}"#,
        "09Z stdout F level=warn disk almost full",
        "10.25+02:00 stdout F other time zone",
        "11Z stdout F:tag tagged",
    ] {
        cri.extend_from_slice(b"2026-04-12T10:00:");
        cri.extend_from_slice(line.as_bytes());
        cri.push(b'\n');
    }
    cri.extend_from_slice(b"2026-04-12T10:00:12Z stdout F bad=\xff\xfe end\n");
    cri.extend_from_slice(b"no-time: not from the runtime\n");
    cri.extend_from_slice(b"2026-04-12T10:00:13Z stdout F ");
    cri.extend_from_slice("z".repeat(24_000).as_bytes());
    cri.extend_from_slice(b" bob@corp.io\n");

    let docker = [
        r#"{"log":"hello alice@example.com\n","stream":"stdout","time":"2026-04-12T10:01:00.5Z"}"#,
        r#"{"log":"one ","stream":"stderr","time":"2026-04-12T10:01:01Z"}"#,
        r#"{"log":"line\n","stream":"stderr","time":"2026-04-12T10:01:02Z"}"#,
        r#"{"log":"tab\t\"quoted\" \u00e9\u0001\n","stream":"stdout","time":"2026-04-12T10:01:03Z"}"#,
        "",
    ]
    .join("\n");
    let plain = "no-time: first\n\nno-time: ERROR card 4111-1111-1111-1111\r\nno-time: last\n";

    [
        (
            "var/log/pods/shop_checkout-7d9f_0f3a1c52-1111-2222-3333-444455556666/app/0.log",
            cri.as_slice(),
        ),
        ("docker/abc-json.log", docker.as_bytes()),
        // Personal data can be in the name of a file too.
        ("plain/carol@example.com.log", plain.as_bytes()),
    ]
    .map(|(path, content)| {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().into_owned()
    })
    .to_vec()
}

fn new_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hallow-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Sorted, and without the numbers of logs that have no time: these get the time when they were
/// read, which is not the same in two runs.
fn sorted_without_read_time(records: &[String]) -> Vec<String> {
    let mut records: Vec<String> = records
        .iter()
        .map(|record| {
            if !record.contains("no-time") {
                return record.clone();
            }
            let is_number = |c: char| c.is_ascii_digit() || c == '.';
            let words: Vec<&str> = record.split(is_number).filter(|w| !w.is_empty()).collect();
            words.join("#")
        })
        .collect();
    records.sort();
    records
}

/// The logs that an OTLP destination got, as text.
fn parse_otlp_records(batches: &[(String, Vec<u8>)]) -> Vec<String> {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    let mut out = Vec::new();
    for (uri, raw) in batches {
        assert_eq!(uri, "/v1/logs");
        scan_export_logs_request(raw, |log| {
            let mut record = format!(
                "{} {} {} {} {:?} {:?} {:?}",
                log.time_unix_nano,
                log.severity_number,
                text(log.severity_text),
                text(log.service_name),
                text(log.raw_resource),
                text(log.raw_scope),
                text(log.body),
            );
            let mut pos = 0;
            while pos < log.raw_log_record.len() {
                let (field, wire_type) = read_tag(log.raw_log_record, &mut pos).unwrap();
                if field == 6 {
                    let attribute = read_len_delimited(log.raw_log_record, &mut pos).unwrap();
                    let (key, value) = scan_kv_raw(attribute, 1).unwrap();
                    write!(record, " {}={:?}", text(key), text(value)).unwrap();
                } else {
                    skip_field(log.raw_log_record, &mut pos, wire_type).unwrap();
                }
            }
            out.push(record);
        })
        .unwrap();
    }
    out
}

fn files_config(
    direct_path: bool,
    destinations: DestinationsConfig,
    paths: &[String],
) -> HallowConfig {
    let mut cfg = base_server_config(direct_path, destinations);
    cfg.sources.files.enabled = true;
    cfg.sources.files.paths = paths.to_vec();
    cfg.sources.files.poll_interval_ms = 10;
    cfg.sources.files.batch_max_lines = 4;
    cfg
}

const PRIVATE: [&str; 5] = [
    "alice@",
    "bob@",
    "plain/carol@",
    "123-45-6789",
    "4111-1111-1111",
];

#[tokio::test]
async fn logs_from_files_are_the_same_on_both_paths() {
    let root = new_test_dir("direct-files");
    let paths = write_log_files(&root);
    for format in ["json_each_row", "row_binary"] {
        let mut runs = Vec::new();
        for direct_path in [true, false] {
            let sinks = [
                MockHttpSink::start().await,
                MockHttpSink::start().await,
                MockHttpSink::start().await,
            ];
            let destinations = to_three(&sinks[0], &sinks[1], &sinks[2], format);
            let running = server::start(files_config(direct_path, destinations, &paths))
                .await
                .unwrap();
            assert_eq!(
                running.metrics.direct_path_active.load(Ordering::Relaxed),
                u64::from(direct_path)
            );
            let arrived = || {
                [
                    parse_webhook_records(&sinks[0].take_bodies()),
                    parse_clickhouse_rows(&sinks[1].take_bodies(), format),
                    parse_ndjson_lines(&sinks[2].take_bodies())
                        .iter()
                        .map(|line| strip_splunk_event_id(line))
                        .collect(),
                ]
            };
            wait_until("all logs", || arrived().iter().all(|logs| logs.len() >= 20)).await;
            // Any log that is sent twice has arrived by then.
            tokio::time::sleep(Duration::from_millis(300)).await;
            running.shutdown().await;
            runs.push(arrived().map(|logs| sorted_without_read_time(&logs)));
            for sink in sinks {
                sink.abort();
            }
        }
        for (i, name) in ["webhook", "clickhouse", "splunk"].iter().enumerate() {
            assert_eq!(runs[0][i], runs[1][i], "{name} {format}");
            assert_eq!(runs[0][i].len(), 20, "{name} {format}");
            let all = runs[0][i].concat();
            for private in PRIVATE {
                assert!(!all.contains(private), "{name} {format} {private}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn otlp_logs_from_files_are_the_same_on_both_paths() {
    let root = new_test_dir("direct-files-otlp");
    let paths = write_log_files(&root);
    let mut runs = Vec::new();
    for direct_path in [true, false] {
        let sink = MockHttpSink::start().await;
        let out = DestinationConfig {
            kind: DestinationKind::OtlpHttp,
            endpoint: format!("http://{}", sink.addr),
            compression: "none".to_owned(),
            ..one_webhook(&sink)
        };
        let running = server::start(files_config(direct_path, to_one(out), &paths))
            .await
            .unwrap();
        assert_eq!(
            running.metrics.direct_path_active.load(Ordering::Relaxed),
            u64::from(direct_path)
        );
        // Other sources keep the standard path when the destination is OTLP.
        let mut client = TcpStream::connect(running.source_addrs.syslog_tcp.unwrap())
            .await
            .unwrap();
        client
            .write_all(b"<134>1 2026-04-12T10:00:00Z h1 app 1 - - from syslog\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let arrived = || parse_otlp_records(&sink.take_bodies());
        wait_until("all logs", || arrived().len() >= 21).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        running.shutdown().await;
        runs.push(sorted_without_read_time(&arrived()));
        sink.abort();
    }
    assert_eq!(runs[0], runs[1]);
    assert_eq!(runs[0].len(), 21);
    let all = runs[0].concat();
    assert!(all.contains("k8s.pod.name") && all.contains("checkout-7d9f"));
    for private in PRIVATE {
        assert!(!all.contains(private), "{private}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// How often each of the numbers up to `count` is in a log that ends with it.
fn times_arrived(records: &[String], count: usize) -> Vec<usize> {
    let mut times = vec![0; count];
    for record in records {
        let (_, number) = record.split_once("number ").unwrap();
        let end = number.find(|c: char| !c.is_ascii_digit()).unwrap();
        times[number[..end].parse::<usize>().unwrap()] += 1;
    }
    times
}

#[tokio::test]
async fn a_refused_otlp_batch_is_split_so_the_other_logs_arrive() {
    const LOGS: usize = 3000;
    let root = new_test_dir("direct-files-split");
    for too_large in [false, true] {
        let sink = MockHttpSink::start().await;
        if too_large {
            sink.max_body.store(100_000, Ordering::Relaxed);
        }
        // Two files, so that a batch has more than one group.
        let paths = ["a.log", "b.log"].map(|name| {
            let mut text = String::new();
            for i in (0..LOGS).filter(|i| (i % 2 == 0) == (name == "a.log")) {
                let word = if i == 777 && !too_large {
                    POISON
                } else {
                    "fine"
                };
                writeln!(text, "{word} number {i}, {}", "x".repeat(i % 300)).unwrap();
            }
            let path = root.join(format!("{too_large}-{name}"));
            std::fs::write(&path, text).unwrap();
            path.to_string_lossy().into_owned()
        });
        let out = DestinationConfig {
            kind: DestinationKind::OtlpHttp,
            endpoint: format!("http://{}", sink.addr),
            compression: "none".to_owned(),
            quarantine_dir: root.join("quarantine").to_string_lossy().into_owned(),
            ..one_webhook(&sink)
        };
        let running = server::start(files_config(true, to_one(out), &paths))
            .await
            .unwrap();
        let metrics = running.current_destination_metrics();
        let out = &metrics.per_dest[0].2;
        let counts = || {
            [
                &out.events_sent,
                &out.quarantined_events,
                &out.dropped_events,
            ]
            .map(|n| usize::try_from(n.load(Ordering::Relaxed)).unwrap())
        };
        wait_until("all logs", || counts().iter().sum::<usize>() >= LOGS).await;
        running.shutdown().await;
        let [sent, refused, dropped] = counts();
        assert_eq!((sent + refused, dropped), (LOGS, 0));
        let times = times_arrived(&parse_otlp_records(&sink.take_bodies()), LOGS);
        assert_eq!(times.iter().sum::<usize>(), sent);
        assert!(times.iter().all(|times| *times <= 1));
        if too_large {
            assert_eq!(refused, 0);
        } else {
            assert!((1..=256).contains(&refused), "{refused}");
            assert_eq!(times[777], 0);
        }
        sink.abort();
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_reload_while_files_are_written_loses_and_repeats_nothing() {
    for checkpoint in ["checkpoint.json", ""] {
        reload_while_files_are_written(checkpoint).await;
    }
}

async fn reload_while_files_are_written(checkpoint: &str) {
    const PER_STEP: usize = 2000;
    const STEPS: usize = 8;
    let sink = MockHttpSink::start().await;
    let root = new_test_dir("direct-files-reload");
    let path = root.join("app.log");
    std::fs::write(&path, "").unwrap();
    let checkpoint = match checkpoint {
        "" => String::new(),
        name => root.join(name).to_string_lossy().into_owned(),
    };
    let config = |step: usize| {
        let (direct_path, poll_interval_ms) = (step.is_multiple_of(2), 5 + step / 2);
        let toml = format!(
            r#"
ingress = {{ grpc_addr = "127.0.0.1:0", http_addr = "127.0.0.1:0", admin_addr = "127.0.0.1:0", engine_shards = 2, reuse_port = false, pin_shard_cores = false }}
arena.enabled = false
red_metrics.enabled = false
hot_export.enabled = false
cold_tap.enabled = false
cardinality.enabled = false
logs = {{ enabled = false, direct_path = {direct_path} }}

[sources.files]
enabled = true
paths = ["{0}/app.log"]
checkpoint_path = "{checkpoint}"
poll_interval_ms = {poll_interval_ms}

[destinations]
enabled = true

[[destinations.destinations]]
name = "out"
kind = "webhook"
endpoint = "http://{1}/logs"
signals = ["logs"]
"#,
            root.display(),
            sink.addr
        );
        toml
    };
    let first = HallowConfig::from_toml_str(&config(0)).unwrap();
    let running = server::start(first).await.unwrap();
    let mut log = std::fs::File::options().append(true).open(&path).unwrap();
    // Each reload changes the path, and every second one the settings of the source too.
    for step in 0..STEPS {
        for part in 0..10 {
            let first = step * PER_STEP + part * PER_STEP / 10;
            let mut text = String::new();
            for i in first..first + PER_STEP / 10 {
                writeln!(text, "number {i}, {}", "x".repeat(100)).unwrap();
            }
            std::io::Write::write_all(&mut log, text.as_bytes()).unwrap();
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        running.reload_from_toml(&config(step + 1)).unwrap();
    }
    let arrived = || parse_webhook_records(&sink.take_bodies());
    wait_until("all logs", || arrived().len() >= STEPS * PER_STEP).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    running.shutdown().await;
    let times = times_arrived(&arrived(), STEPS * PER_STEP);
    assert_eq!(times.iter().filter(|times| **times == 0).count(), 0, "lost");
    assert_eq!(
        times.iter().filter(|times| **times > 1).count(),
        0,
        "repeated"
    );
    sink.abort();
    let _ = std::fs::remove_dir_all(&root);
}

fn parse_datadog_records(batches: &[(String, Vec<u8>)]) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    for (uri, raw) in batches {
        assert_eq!(uri, "/api/v2/logs");
        let parsed: serde_json::Value = serde_json::from_slice(raw).unwrap();
        let arr = parsed.as_array().unwrap();
        // Also keep exact object bytes from the wire array for deterministic-order checks.
        let s = std::str::from_utf8(raw).unwrap();
        assert!(s.starts_with('[') && s.ends_with(']'));
        let raw_objs = split_json_array_objects(s);
        assert_eq!(raw_objs.len(), arr.len());
        for (raw_obj, val) in raw_objs.into_iter().zip(arr.iter().cloned()) {
            out.push((raw_obj, val));
        }
    }
    out
}

fn split_json_array_objects(s: &str) -> Vec<String> {
    let inner = &s[1..s.len() - 1];
    let mut out = Vec::new();
    let (mut depth, mut in_str, mut esc, mut start) = (0usize, false, false, 0usize);
    for (i, b) in inner.bytes().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    start = i;
                }
                depth += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    out.push(inner[start..=i].to_owned());
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_bulk_pairs(batches: &[(String, Vec<u8>)]) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    for (uri, raw) in batches {
        assert_eq!(uri, "/_bulk");
        let lines: Vec<&str> = std::str::from_utf8(raw).unwrap().lines().collect();
        assert!(lines.len().is_multiple_of(2), "odd bulk lines: {lines:?}");
        for pair in lines.chunks_exact(2) {
            let raw_pair = format!("{}\n{}", pair[0], pair[1]);
            let val = serde_json::json!([
                serde_json::from_str::<serde_json::Value>(pair[0]).unwrap(),
                serde_json::from_str::<serde_json::Value>(pair[1]).unwrap(),
            ]);
            out.push((raw_pair, val));
        }
    }
    out
}

fn parse_loki_entries(batches: &[(String, Vec<u8>)]) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    for (uri, raw) in batches {
        assert_eq!(uri, "/loki/api/v1/push");
        let v: serde_json::Value = serde_json::from_slice(raw).unwrap();
        for stream in v["streams"].as_array().unwrap() {
            let labels = stream["stream"].clone();
            for entry in stream["values"].as_array().unwrap() {
                let pair = serde_json::json!([labels, entry]);
                let key = serde_json::to_string(&pair).unwrap();
                out.push((key, pair));
            }
        }
    }
    out
}

struct NewSinksOutput {
    dd_raw: Vec<Vec<u8>>,
    es_raw: Vec<Vec<u8>>,
    os_raw: Vec<Vec<u8>>,
    loki_raw: Vec<Vec<u8>>,
    loki_lbl_raw: Vec<Vec<u8>>,
    dd: Vec<(String, serde_json::Value)>,
    es: Vec<(String, serde_json::Value)>,
    os: Vec<(String, serde_json::Value)>,
    loki: Vec<(String, serde_json::Value)>,
    loki_lbl: Vec<(String, serde_json::Value)>,
}

async fn run_new_sinks_otlp_scenario(direct_path: bool) -> NewSinksOutput {
    let dd_sink = MockHttpSink::start().await;
    let es_sink = MockHttpSink::start().await;
    let os_sink = MockHttpSink::start().await;
    let loki_sink = MockHttpSink::start().await;
    let loki_lbl_sink = MockHttpSink::start().await;

    let mut custom_labels = std::collections::BTreeMap::new();
    custom_labels.insert("app".to_owned(), "${service}".to_owned());
    custom_labels.insert("env".to_owned(), "${env}".to_owned());

    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "dd".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: format!("http://{}", dd_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 256,
                batch_max_bytes: 2 * 1024 * 1024,
                batch_max_wait_ms: 50,
                concurrency: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "es".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: format!("http://{}", es_sink.addr),
                signals: vec!["logs".to_owned()],
                index: "logs-${service}-${severity}".to_owned(),
                batch_max_rows: 256,
                batch_max_bytes: 2 * 1024 * 1024,
                batch_max_wait_ms: 50,
                concurrency: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "os".to_owned(),
                kind: DestinationKind::Opensearch,
                endpoint: format!("http://{}", os_sink.addr),
                signals: vec!["logs".to_owned()],
                index: "Os-Logs".to_owned(),
                batch_max_rows: 256,
                batch_max_bytes: 2 * 1024 * 1024,
                batch_max_wait_ms: 50,
                concurrency: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "loki".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: format!("http://{}", loki_sink.addr),
                signals: vec!["logs".to_owned()],
                attributes_field: Some("structured_metadata".to_owned()),
                batch_max_rows: 256,
                batch_max_bytes: 2 * 1024 * 1024,
                batch_max_wait_ms: 50,
                concurrency: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_lbl".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: format!("http://{}", loki_lbl_sink.addr),
                signals: vec!["logs".to_owned()],
                labels: custom_labels,
                batch_max_rows: 256,
                batch_max_bytes: 2 * 1024 * 1024,
                batch_max_wait_ms: 50,
                concurrency: 1,
                ..Default::default()
            },
        ],
        routes: vec![DestinationRouteConfig {
            name: "all_new".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec![
                "dd".to_owned(),
                "es".to_owned(),
                "os".to_owned(),
                "loki".to_owned(),
                "loki_lbl".to_owned(),
            ],
            pool_mode: "fanout".to_owned(),
            final_route: true,
            ..Default::default()
        }],
    };
    let mut cfg = base_server_config(direct_path, dests);
    cfg.sources.syslog.enabled = false;
    cfg.logs.batch_max_records = 256;

    let running = server::start(cfg).await.unwrap();
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        u64::from(direct_path)
    );

    // Build one OTLP batch containing JSON text, UTF-8, escapes, empty text, very long text,
    // 40 services (> Loki small stream map), attributes, tags, and PII values.
    let mut enc = OtlpLogBatchEncoder::new("e2e-new-sinks");
    enc.push_record(
        b"checkout",
        1_776_000_010_123_456_789,
        17,
        b"ERROR",
        br#"{"action":"pay","user":"alice@example.com","ssn":"123-45-6789"}"#,
        &[
            (b"dd.source", b"payments-edge"),
            (b"dd.tags", b"env:prod,tier:1"),
            (b"host.name", b"node-01"),
            (b"env", b"prod"),
            (b"tags.0", b"t0"),
            (b"tags.1", b"t1"),
        ],
    );
    enc.push_record(
        b"utf8-svc",
        1_776_000_011_000_000_000,
        13,
        b"WARN",
        "caf\u{e9} \u{1f680} \"quote\" \\slash\t\n\x08 card=4111-1111-1111-1111".as_bytes(),
        &[(b"env", b"staging")],
    );
    enc.push_record(
        b"empty-svc",
        1_776_000_012_000_000_000,
        9,
        b"INFO",
        b"",
        &[],
    );
    let long_body = format!("{} bob@example.com", "z".repeat(24_000));
    enc.push_record(
        b"long-svc",
        1_776_000_013_000_000_000,
        9,
        b"INFO",
        long_body.as_bytes(),
        &[(b"env", b"prod")],
    );
    for i in (0..40u64).rev() {
        let svc = format!("svc-{i:02}");
        let body = format!("item-{i} user=u{i}@example.com");
        let env_attr = [(b"env".as_slice(), b"prod".as_slice())];
        let attrs: &[(&[u8], &[u8])] = if i.is_multiple_of(2) { &env_attr } else { &[] };
        enc.push_record(
            svc.as_bytes(),
            1_776_000_020_000_000_000 + i * 1_000_000,
            if i.is_multiple_of(3) { 17 } else { 9 },
            if i.is_multiple_of(3) {
                b"ERROR"
            } else {
                b"INFO"
            },
            body.as_bytes(),
            attrs,
        );
    }
    let expected = 44usize;
    let (wire, _) = enc.finish().unwrap();

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/logs", running.http_addr))
        .header("content-type", "application/x-protobuf")
        .body(Full::new(wire))
        .unwrap();
    assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);

    wait_until("all 5 sinks received all logs", || {
        parse_datadog_records(&dd_sink.take_bodies()).len() >= expected
            && parse_bulk_pairs(&es_sink.take_bodies()).len() >= expected
            && parse_bulk_pairs(&os_sink.take_bodies()).len() >= expected
            && parse_loki_entries(&loki_sink.take_bodies()).len() >= expected
            && parse_loki_entries(&loki_lbl_sink.take_bodies()).len() >= expected
    })
    .await;
    running.shutdown().await;

    let dd_batches = dd_sink.take_bodies();
    let es_batches = es_sink.take_bodies();
    let os_batches = os_sink.take_bodies();
    let loki_batches = loki_sink.take_bodies();
    let loki_lbl_batches = loki_lbl_sink.take_bodies();

    let out = NewSinksOutput {
        dd_raw: dd_batches.iter().map(|(_, b)| b.clone()).collect(),
        es_raw: es_batches.iter().map(|(_, b)| b.clone()).collect(),
        os_raw: os_batches.iter().map(|(_, b)| b.clone()).collect(),
        loki_raw: loki_batches.iter().map(|(_, b)| b.clone()).collect(),
        loki_lbl_raw: loki_lbl_batches.iter().map(|(_, b)| b.clone()).collect(),
        dd: parse_datadog_records(&dd_batches),
        es: parse_bulk_pairs(&es_batches),
        os: parse_bulk_pairs(&os_batches),
        loki: parse_loki_entries(&loki_batches),
        loki_lbl: parse_loki_entries(&loki_lbl_batches),
    };
    dd_sink.abort();
    es_sink.abort();
    os_sink.abort();
    loki_sink.abort();
    loki_lbl_sink.abort();
    out
}

#[tokio::test]
async fn live_datadog_elastic_opensearch_loki_otlp_matches_standard_bytes_and_json() {
    let dir = run_new_sinks_otlp_scenario(true).await;
    let std = run_new_sinks_otlp_scenario(false).await;

    // Exact wire-byte equality on single-batch delivery across all 4 formats.
    assert_eq!(dir.dd_raw, std.dd_raw, "datadog wire bytes mismatch");
    assert_eq!(dir.es_raw, std.es_raw, "elastic wire bytes mismatch");
    assert_eq!(dir.os_raw, std.os_raw, "opensearch wire bytes mismatch");
    assert_eq!(dir.loki_raw, std.loki_raw, "loki wire bytes mismatch");
    assert_eq!(
        dir.loki_lbl_raw, std.loki_lbl_raw,
        "loki custom labels wire bytes mismatch"
    );

    // Parsed JSON equality & zero unmasked PII across every sink.
    for (name, d, s) in [
        ("dd", &dir.dd, &std.dd),
        ("es", &dir.es, &std.es),
        ("os", &dir.os, &std.os),
        ("loki", &dir.loki, &std.loki),
        ("loki_lbl", &dir.loki_lbl, &std.loki_lbl),
    ] {
        assert_eq!(d.len(), 44, "{name}");
        assert_eq!(d, s, "{name} parsed JSON mismatch");
        for (raw, _) in d {
            assert!(!raw.contains("@example.com"), "unmasked email in {name}");
            assert!(!raw.contains("123-45-6789"), "unmasked ssn in {name}");
            assert!(
                !raw.contains("4111-1111-1111-1111"),
                "unmasked card in {name}"
            );
        }
    }
}

async fn run_new_sinks_syslog_scenario(direct_path: bool) -> NewSinksOutput {
    let dd_sink = MockHttpSink::start().await;
    let es_sink = MockHttpSink::start().await;
    let os_sink = MockHttpSink::start().await;
    let loki_sink = MockHttpSink::start().await;
    let loki_lbl_sink = MockHttpSink::start().await;

    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "dd".to_owned(),
                kind: DestinationKind::DatadogLogs,
                endpoint: format!("http://{}", dd_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "es".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: format!("http://{}", es_sink.addr),
                signals: vec!["logs".to_owned()],
                index: "logs-${service}".to_owned(),
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "os".to_owned(),
                kind: DestinationKind::Opensearch,
                endpoint: format!("http://{}", os_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "loki".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: format!("http://{}", loki_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            DestinationConfig {
                name: "loki_json".to_owned(),
                kind: DestinationKind::Loki,
                endpoint: format!("http://{}", loki_lbl_sink.addr),
                signals: vec!["logs".to_owned()],
                format: "json".to_owned(),
                batch_max_rows: 1,
                ..Default::default()
            },
        ],
        routes: vec![DestinationRouteConfig {
            name: "all".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec![
                "dd".to_owned(),
                "es".to_owned(),
                "os".to_owned(),
                "loki".to_owned(),
                "loki_json".to_owned(),
            ],
            pool_mode: "fanout".to_owned(),
            final_route: true,
            ..Default::default()
        }],
    };
    let cfg = base_server_config(direct_path, dests);
    let running = server::start(cfg).await.unwrap();
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        u64::from(direct_path)
    );

    let mut cli = TcpStream::connect(running.source_addrs.syslog_tcp.unwrap())
        .await
        .unwrap();
    let mut payload = Vec::new();
    payload.extend_from_slice(
        b"<165>1 2026-04-12T10:00:00Z fw1 checkout 42 - [meta env=\"prod\"] user=alice@example.com ssn=123-45-6789\n",
    );
    payload.extend_from_slice(
        b"<131>May  1 12:00:01 host1 api[7]: \"quoted\" \\path\tctrl=\x00\x08\x0c card=4111-1111-1111-1111\r\n",
    );
    payload.extend_from_slice(
        b"<134>1 2026-04-12T10:00:02Z h2 utf8-svc 1 - - caf\xc3\xa9 bad=\xff\xfe\n",
    );
    payload.extend_from_slice(b"<134>1 2026-04-12T10:00:03Z h2 empty-svc 1 - - \n");
    payload.extend_from_slice(
        b"<134>1 2026-04-12T10:00:04Z h2 json-svc 1 - - {\"k\":\"v\",\"u\":\"bob@example.com\"}\n",
    );
    let long_line = format!(
        "<134>1 2026-04-12T10:00:05Z h2 long-svc 1 - - {} end\n",
        "q".repeat(20_000)
    );
    payload.extend_from_slice(long_line.as_bytes());
    cli.write_all(&payload).await.unwrap();
    cli.shutdown().await.unwrap();

    let expected = 6usize;
    wait_until("all 5 sinks received all syslog logs", || {
        parse_datadog_records(&dd_sink.take_bodies()).len() >= expected
            && parse_bulk_pairs(&es_sink.take_bodies()).len() >= expected
            && parse_bulk_pairs(&os_sink.take_bodies()).len() >= expected
            && parse_loki_entries(&loki_sink.take_bodies()).len() >= expected
            && parse_loki_entries(&loki_lbl_sink.take_bodies()).len() >= expected
    })
    .await;
    running.shutdown().await;

    let mut dd = parse_datadog_records(&dd_sink.take_bodies());
    let mut es = parse_bulk_pairs(&es_sink.take_bodies());
    let mut os = parse_bulk_pairs(&os_sink.take_bodies());
    let mut loki = parse_loki_entries(&loki_sink.take_bodies());
    let mut loki_lbl = parse_loki_entries(&loki_lbl_sink.take_bodies());
    dd.sort_by(|a, b| a.0.cmp(&b.0));
    es.sort_by(|a, b| a.0.cmp(&b.0));
    os.sort_by(|a, b| a.0.cmp(&b.0));
    loki.sort_by(|a, b| a.0.cmp(&b.0));
    loki_lbl.sort_by(|a, b| a.0.cmp(&b.0));

    dd_sink.abort();
    es_sink.abort();
    os_sink.abort();
    loki_sink.abort();
    loki_lbl_sink.abort();
    NewSinksOutput {
        dd_raw: Vec::new(),
        es_raw: Vec::new(),
        os_raw: Vec::new(),
        loki_raw: Vec::new(),
        loki_lbl_raw: Vec::new(),
        dd,
        es,
        os,
        loki,
        loki_lbl,
    }
}

#[tokio::test]
async fn live_datadog_elastic_opensearch_loki_syslog_matches_standard() {
    let dir = run_new_sinks_syslog_scenario(true).await;
    let std = run_new_sinks_syslog_scenario(false).await;
    assert_eq!(dir.dd, std.dd, "datadog syslog mismatch");
    assert_eq!(dir.es, std.es, "elastic syslog mismatch");
    assert_eq!(dir.os, std.os, "opensearch syslog mismatch");
    assert_eq!(dir.loki, std.loki, "loki syslog mismatch");
    assert_eq!(dir.loki_lbl, std.loki_lbl, "loki json syslog mismatch");
}

#[tokio::test]
async fn live_elastic_partial_bulk_errors_and_data_stream_switch_on_direct_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen_requests);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen_i = Arc::clone(&seen_c);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen_r = Arc::clone(&seen_i);
                    async move {
                        let bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes().to_vec())
                            .unwrap_or_default();
                        let text = String::from_utf8(bytes).unwrap();
                        let req_no = {
                            let mut guard = seen_r.lock().unwrap();
                            guard.push(text);
                            guard.len()
                        };
                        let body = if req_no == 1 {
                            // Row 0 succeeds, row 1 triggers data-stream create retry, row 2 is refused.
                            r#"{"errors":true,"items":[{"index":{"status":201}},{"index":{"status":400,"error":{"type":"illegal_argument_exception","reason":"only write ops with an op_type of create are allowed in data streams"}}},{"index":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"bad mapping"}}}]}"#
                        } else {
                            r#"{"errors":false,"items":[{"create":{"status":201}}]}"#
                        };
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            body.as_bytes(),
                        ))))
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let root = new_test_dir("es-partial-direct");
    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![DestinationConfig {
            name: "es".to_owned(),
            kind: DestinationKind::ElasticBulk,
            endpoint: format!("http://{addr}"),
            signals: vec!["logs".to_owned()],
            index: "logs-app-prod".to_owned(),
            batch_max_rows: 3,
            batch_max_wait_ms: 50,
            concurrency: 1,
            max_retries: 2,
            quarantine_dir: root.join("q").to_string_lossy().into_owned(),
            ..Default::default()
        }],
        routes: Vec::new(),
    };
    let mut cfg = base_server_config(true, dests);
    cfg.sources.syslog.enabled = false;
    let running = server::start(cfg).await.unwrap();
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        1
    );

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let mut enc1 = OtlpLogBatchEncoder::new("es-ds-1");
    for i in 0..3u64 {
        enc1.push_record(
            b"app",
            1_776_000_000_000_000_000 + i,
            9,
            b"INFO",
            format!("doc-{i}").as_bytes(),
            &[],
        );
    }
    let (wire1, _) = enc1.finish().unwrap();
    let req1 = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/logs", running.http_addr))
        .header("content-type", "application/x-protobuf")
        .body(Full::new(wire1))
        .unwrap();
    assert_eq!(client.request(req1).await.unwrap().status(), StatusCode::OK);

    wait_until("retry completed", || {
        seen_requests.lock().unwrap().len() >= 2
    })
    .await;

    // Now send a fresh log: direct path must immediately emit `create` from learned state.
    let mut enc2 = OtlpLogBatchEncoder::new("es-ds-2");
    enc2.push_record(
        b"app",
        1_776_000_001_000_000_000,
        9,
        b"INFO",
        b"doc-after-learn",
        &[],
    );
    let (wire2, _) = enc2.finish().unwrap();
    let req2 = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/logs", running.http_addr))
        .header("content-type", "application/x-protobuf")
        .body(Full::new(wire2))
        .unwrap();
    assert_eq!(client.request(req2).await.unwrap().status(), StatusCode::OK);

    wait_until("third request received", || {
        seen_requests.lock().unwrap().len() >= 3
    })
    .await;
    let dm = running.current_destination_metrics();
    let m = &dm.per_dest[0].2;
    let sent = m.events_sent.load(Ordering::Relaxed);
    let quarantined = m.quarantined_events.load(Ordering::Relaxed);
    let dropped = m.dropped_events.load(Ordering::Relaxed);
    running.shutdown().await;
    srv.abort();
    let _ = std::fs::remove_dir_all(&root);

    let seen = seen_requests.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].contains("{\"index\":{\"_index\":\"logs-app-prod\"}}"));
    assert!(seen[1].contains("{\"create\":{\"_index\":\"logs-app-prod\"}}"));
    assert!(seen[1].contains("doc-1"));
    assert!(!seen[1].contains("doc-0") && !seen[1].contains("doc-2"));
    assert!(seen[2].contains("{\"create\":{\"_index\":\"logs-app-prod\"}}"));
    assert!(seen[2].contains("doc-after-learn"));
    assert_eq!((sent, quarantined, dropped), (3, 1, 0));
}

#[tokio::test]
async fn live_loki_400_splits_batch_and_delivers_healthy_entries_on_direct_path() {
    let sink = MockHttpSink::start().await;
    let root = new_test_dir("loki-split-direct");
    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![DestinationConfig {
            name: "loki".to_owned(),
            kind: DestinationKind::Loki,
            endpoint: format!("http://{}", sink.addr),
            signals: vec!["logs".to_owned()],
            batch_max_rows: 16,
            batch_max_wait_ms: 50,
            concurrency: 1,
            max_retries: 0,
            quarantine_dir: root.join("q").to_string_lossy().into_owned(),
            ..Default::default()
        }],
        routes: Vec::new(),
    };
    let mut cfg = base_server_config(true, dests);
    cfg.sources.syslog.enabled = false;
    let running = server::start(cfg).await.unwrap();
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        1
    );

    let mut enc = OtlpLogBatchEncoder::new("loki-split");
    for i in 0..8u64 {
        let body = if i == 5 {
            format!("bad-{POISON}-entry")
        } else {
            format!("healthy-{i}")
        };
        enc.push_record(
            if i < 4 { b"svc-a" } else { b"svc-b" },
            1_776_000_000_000_000_000 + i,
            9,
            b"INFO",
            body.as_bytes(),
            &[],
        );
    }
    let (wire, _) = enc.finish().unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/logs", running.http_addr))
        .header("content-type", "application/x-protobuf")
        .body(Full::new(wire))
        .unwrap();
    assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);

    wait_until("loki healthy delivered and poison quarantined", || {
        let dm = running.current_destination_metrics();
        let m = &dm.per_dest[0].2;
        m.events_sent.load(Ordering::Relaxed) >= 7
            && m.quarantined_events.load(Ordering::Relaxed) >= 1
    })
    .await;
    let dm = running.current_destination_metrics();
    let m = &dm.per_dest[0].2;
    let sent = m.events_sent.load(Ordering::Relaxed);
    let quarantined = m.quarantined_events.load(Ordering::Relaxed);
    running.shutdown().await;
    let _ = std::fs::remove_dir_all(&root);

    let entries = parse_loki_entries(&sink.take_bodies());
    sink.abort();
    assert_eq!((sent, quarantined), (7, 1));
    assert_eq!(entries.len(), 7);
    for (raw, _) in &entries {
        assert!(!raw.contains(POISON));
    }
}

async fn run_mixed_scenario(
    direct_path: bool,
) -> (Vec<(String, serde_json::Value)>, Vec<serde_json::Value>) {
    let es_sink = MockHttpSink::start().await;
    let custom_sink = MockHttpSink::start().await;
    let mut custom_wh = DestinationConfig {
        name: "custom_wh".to_owned(),
        kind: DestinationKind::Webhook,
        endpoint: format!("http://{}/logs", custom_sink.addr),
        signals: vec!["logs".to_owned()],
        batch_max_rows: 1,
        ..Default::default()
    };
    custom_wh.names.insert("text".to_owned(), "msg".to_owned());
    let dests = DestinationsConfig {
        enabled: true,
        destinations: vec![
            DestinationConfig {
                name: "es".to_owned(),
                kind: DestinationKind::ElasticBulk,
                endpoint: format!("http://{}", es_sink.addr),
                signals: vec!["logs".to_owned()],
                batch_max_rows: 1,
                ..Default::default()
            },
            custom_wh,
        ],
        routes: vec![DestinationRouteConfig {
            name: "mixed".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["es".to_owned(), "custom_wh".to_owned()],
            pool_mode: "fanout".to_owned(),
            final_route: true,
            ..Default::default()
        }],
    };
    let cfg = base_server_config(direct_path, dests);
    let running = server::start(cfg).await.unwrap();
    assert_eq!(
        running.metrics.direct_path_active.load(Ordering::Relaxed),
        u64::from(direct_path)
    );
    let mut cli = TcpStream::connect(running.source_addrs.syslog_tcp.unwrap())
        .await
        .unwrap();
    for i in 0..5u64 {
        let line =
            format!("<134>1 2026-04-12T10:00:0{i}Z h1 app 1 - - mixed-{i} alice{i}@example.com\n");
        cli.write_all(line.as_bytes()).await.unwrap();
    }
    cli.shutdown().await.unwrap();

    wait_until("both mixed destinations received 5 logs", || {
        let custom_n: usize = custom_sink
            .take_bodies()
            .iter()
            .map(|(_, raw)| {
                serde_json::from_slice::<serde_json::Value>(raw)
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .len()
            })
            .sum();
        parse_bulk_pairs(&es_sink.take_bodies()).len() >= 5 && custom_n >= 5
    })
    .await;
    running.shutdown().await;

    let mut es = parse_bulk_pairs(&es_sink.take_bodies());
    es.sort_by(|a, b| a.0.cmp(&b.0));
    let mut custom: Vec<serde_json::Value> = custom_sink
        .take_bodies()
        .into_iter()
        .flat_map(|(_, raw)| serde_json::from_slice::<Vec<serde_json::Value>>(&raw).unwrap())
        .collect();
    custom.sort_by_key(|v| serde_json::to_string(v).unwrap());
    es_sink.abort();
    custom_sink.abort();
    (es, custom)
}

#[tokio::test]
async fn live_mixed_supported_and_unsupported_destinations_deliver_once_each() {
    let (dir_es, dir_custom) = run_mixed_scenario(true).await;
    let (std_es, std_custom) = run_mixed_scenario(false).await;
    assert_eq!(dir_es.len(), 5);
    assert_eq!(dir_custom.len(), 5);
    assert_eq!(dir_es, std_es);
    assert_eq!(dir_custom, std_custom);
    for row in &dir_custom {
        let msg = row["msg"].as_str().unwrap();
        assert!(msg.contains("[REDACTED:EMAIL]"));
        assert!(!msg.contains("@example.com"));
    }
}
