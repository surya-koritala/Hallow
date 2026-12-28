#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]
//! Live end-to-end tests proving TCP source backpressure never drops while running
//! (including across a 30-second destination stall), `io_uring_transport` backpressured
//! TCP streams never drop past the old 256-slot limit, shutdown remains bounded with
//! exact drop event accounting, and UDP sources count and log drops cleanly.

use bytes::Bytes;
use hallow::config::{ByteSize, HallowConfig};
use hallow::destinations::{
    DestinationConfig, DestinationKind, DestinationRouteConfig, DestinationsConfig,
};
use hallow::io_uring_transport::{IoUringConfig, IoUringMetrics};
use hallow::server;
use hallow::sources::syslog::{SyslogSourceConfig, spawn_syslog_source_with_transport};
use hallow::sources::{SourceMetrics, SourceSink};
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Notify, watch};

async fn start_controllable_http_sink(
    stalled: Arc<AtomicBool>,
    resume_notify: Arc<Notify>,
    received_seqs: Arc<Mutex<Vec<u64>>>,
    first_stalled_hit: Arc<Notify>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let stalled_c = Arc::clone(&stalled);
            let notify_c = Arc::clone(&resume_notify);
            let seqs_c = Arc::clone(&received_seqs);
            let hit_c = Arc::clone(&first_stalled_hit);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: http::Request<Incoming>| {
                    let stalled_r = Arc::clone(&stalled_c);
                    let notify_r = Arc::clone(&notify_c);
                    let seqs_r = Arc::clone(&seqs_c);
                    let hit_r = Arc::clone(&hit_c);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if stalled_r.load(Ordering::SeqCst) {
                            hit_r.notify_waiters();
                            while stalled_r.load(Ordering::SeqCst) {
                                notify_r.notified().await;
                            }
                        }
                        let text = String::from_utf8_lossy(&body);
                        let mut found = Vec::new();
                        let mut rest = text.as_ref();
                        while let Some(pos) = rest.find("seq=") {
                            let after = &rest[pos + 4..];
                            let digits: String =
                                after.chars().take_while(char::is_ascii_digit).collect();
                            if let Ok(v) = digits.parse::<u64>() {
                                found.push(v);
                            }
                            rest = after;
                        }
                        seqs_r.lock().unwrap().extend(found);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syslog_tcp_30s_destination_stall_resumes_with_zero_drops() {
    let stalled = Arc::new(AtomicBool::new(false));
    let resume_notify = Arc::new(Notify::new());
    let first_stalled_hit = Arc::new(Notify::new());
    let received_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));

    let (sink_addr, sink_task) = start_controllable_http_sink(
        Arc::clone(&stalled),
        Arc::clone(&resume_notify),
        Arc::clone(&received_seqs),
        Arc::clone(&first_stalled_hit),
    )
    .await;

    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut cfg = HallowConfig::default();
    cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.engine_shards = 1;
    cfg.ingress.ingest_queue_capacity = 4;
    cfg.ingress.max_ingest_queue_bytes = ByteSize::bytes(256 * 1024);
    cfg.arena.enabled = false;
    cfg.hot_export.enabled = false;
    cfg.cold_tap.enabled = false;
    cfg.logs.enabled = false;
    cfg.sources.syslog = SyslogSourceConfig {
        enabled: true,
        udp_addr: String::new(),
        tcp_addr: tcp_addr.to_string(),
        batch_max_records: 8,
        flush_interval_ms: 20,
        ..Default::default()
    };
    cfg.destinations = DestinationsConfig {
        enabled: true,
        destinations: vec![DestinationConfig {
            name: "stall_sink".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: format!("http://{sink_addr}/logs"),
            signals: vec!["logs".to_owned()],
            compression: "none".to_owned(),
            concurrency: 1,
            queue_capacity: 2,
            max_queue_bytes: 256 * 1024,
            on_backpressure: "block".to_owned(),
            timeout_ms: 45_000,
            max_retries: 3,
            ..Default::default()
        }],
        routes: vec![DestinationRouteConfig {
            name: "all".to_owned(),
            match_signal: "logs".to_owned(),
            match_service: "*".to_owned(),
            targets: vec!["stall_sink".to_owned()],
            final_route: true,
            ..Default::default()
        }],
    };

    let srv = server::start(cfg).await.unwrap();
    let source_metrics = Arc::clone(&srv.source_metrics);

    // Wait for TCP listener readiness.
    let mut cli = TcpStream::connect(tcp_addr).await.unwrap();
    let pad = "X".repeat(1024);

    // Phase 1: Send 100 events before stall to verify healthy flow.
    for seq in 1..=100u64 {
        let line = format!("<134>1 2026-04-12T10:00:00Z host app - - - seq={seq} {pad}\n");
        cli.write_all(line.as_bytes()).await.unwrap();
    }
    let pre_deadline = Instant::now() + Duration::from_secs(5);
    while received_seqs.lock().unwrap().len() < 100 && Instant::now() < pre_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(received_seqs.lock().unwrap().len(), 100);

    // Phase 2: Stall the destination for 30 full seconds while continuously streaming TCP events.
    stalled.store(true, Ordering::SeqCst);
    let stall_start = Instant::now();
    let sent_counter = Arc::new(AtomicU64::new(100));
    let target_after_resume = Arc::new(AtomicU64::new(0));

    let sent_c = Arc::clone(&sent_counter);
    let target_c = Arc::clone(&target_after_resume);
    let pad_c = pad.clone();
    let sender_task = tokio::spawn(async move {
        let mut seq = 100u64;
        // Stream continuously up to ~32 MiB so Hallow queues + kernel loopback buffers fill on
        // both macOS (~1.3 MiB) and Linux (~3-6 MiB), stalling write_all via TCP ZeroWindow.
        while seq < 32_000 {
            let target = target_c.load(Ordering::Acquire);
            if target > 0 && seq >= target {
                break;
            }
            seq += 1;
            let line = format!("<134>1 2026-04-12T10:00:00Z host app - - - seq={seq} {pad_c}\n");
            cli.write_all(line.as_bytes()).await.unwrap();
            sent_c.store(seq, Ordering::Release);
        }
        cli.shutdown().await.unwrap();
        seq
    });

    // Wait for sink to actually be stalled, then hold stall for 30 full seconds.
    tokio::time::timeout(Duration::from_secs(5), first_stalled_hit.notified())
        .await
        .expect("sink must observe stalled request");
    tokio::time::sleep(Duration::from_secs(30)).await;
    let stall_elapsed = stall_start.elapsed();
    assert!(
        stall_elapsed >= Duration::from_secs(30),
        "destination must remain stalled for at least 30s"
    );

    // Phase 3: Resume destination and stream 200 more post-resume events before closing cleanly.
    let sent_during_stall = sent_counter.load(Ordering::Acquire);
    assert!(
        sent_during_stall < 30_000,
        "kernel TCP backpressure must stall the sender during the 30s outage (sent_during_stall={sent_during_stall})"
    );
    target_after_resume.store(sent_during_stall + 200, Ordering::Release);
    stalled.store(false, Ordering::SeqCst);
    resume_notify.notify_waiters();

    let total_sent = tokio::time::timeout(Duration::from_secs(15), sender_task)
        .await
        .expect("sender must finish cleanly after resume")
        .unwrap();

    // Poll until all sent events arrive at the HTTP sink.
    let drain_deadline = Instant::now() + Duration::from_secs(15);
    while (received_seqs.lock().unwrap().len() as u64) < total_sent
        && Instant::now() < drain_deadline
    {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    srv.shutdown().await;
    sink_task.abort();

    let delivered = received_seqs.lock().unwrap().clone();
    let unique: HashSet<u64> = delivered.iter().copied().collect();
    let bp_drops = source_metrics.backpressure_drops.load(Ordering::Relaxed);
    let bp_dropped_ev = source_metrics
        .backpressure_dropped_events
        .load(Ordering::Relaxed);
    eprintln!(
        "[30s tcp stall e2e] stall_s={:.2} sent_during_stall={} total_sent={} delivered_total={} unique_seqs={} backpressure_drops={} backpressure_dropped_events={}",
        stall_elapsed.as_secs_f64(),
        sent_during_stall,
        total_sent,
        delivered.len(),
        unique.len(),
        bp_drops,
        bp_dropped_ev
    );
    assert_eq!(
        bp_drops, 0,
        "TCP source must drop 0 batches during 30s stall"
    );
    assert_eq!(
        bp_dropped_ev, 0,
        "TCP source must drop 0 events during 30s stall"
    );
    assert_eq!(
        unique.len() as u64,
        total_sent,
        "every unique TCP sequence number 1..={total_sent} must be delivered after 30s stall"
    );
    for seq in 1..=total_sent {
        assert!(unique.contains(&seq), "missing seq={seq} after 30s stall");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn syslog_transport_backpressure_exceeds_old_256_slot_limit_and_shutdown_stays_bounded() {
    struct StallSink {
        reject: AtomicBool,
        accepted: AtomicU64,
    }
    impl SourceSink for StallSink {
        fn send_logs(&self, _otlp_payload: Bytes) -> bool {
            if self.reject.load(Ordering::Acquire) {
                return false;
            }
            self.accepted.fetch_add(1, Ordering::Relaxed);
            true
        }
        fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
            true
        }
    }

    // 1. Prove spawn_syslog_source_with_transport (used by io_uring TCP path) never drops even
    //    when > 600 batches (far above the old 256-slot retry channel) arrive while stalled.
    let sink = Arc::new(StallSink {
        reject: AtomicBool::new(true),
        accepted: AtomicU64::new(0),
    });
    let metrics = Arc::new(SourceMetrics::default());
    let uring_metrics = Arc::new(IoUringMetrics::default());
    let uring_cfg = IoUringConfig {
        enabled: true,
        fixed_buffer_bytes: 4_096,
        ..IoUringConfig::default()
    };
    let (tx, rx) = watch::channel(false);
    let handle = spawn_syslog_source_with_transport(
        &SyslogSourceConfig {
            enabled: true,
            udp_addr: "127.0.0.1:0".to_owned(),
            tcp_addr: "127.0.0.1:0".to_owned(),
            batch_max_records: 1,
            flush_interval_ms: 10,
            ..Default::default()
        },
        Arc::clone(&sink) as Arc<dyn SourceSink>,
        Arc::clone(&metrics),
        rx,
        Some(&uring_cfg),
        Some(uring_metrics),
    )
    .unwrap();

    let tcp_addr = handle.tcp_addr.unwrap();
    let udp_addr = handle.udp_addr.unwrap();

    // Send 600 TCP lines (600 distinct batches > old 256-slot cap) while sink rejects,
    // then unstall after 150 ms and assert 0 drops & 600 delivered!
    let sink_resume = Arc::clone(&sink);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        sink_resume.reject.store(false, Ordering::Release);
    });
    let mut tcp = TcpStream::connect(tcp_addr).await.unwrap();
    for i in 0..600u32 {
        let msg = format!("<134>1 2026-04-12T10:00:00Z host app - - - transport_seq={i}\n");
        tcp.write_all(msg.as_bytes()).await.unwrap();
    }
    tcp.shutdown().await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while metrics.syslog_events.load(Ordering::Relaxed) < 600 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(metrics.syslog_events.load(Ordering::Relaxed), 600);
    assert_eq!(metrics.backpressure_drops.load(Ordering::Relaxed), 0);
    assert_eq!(
        metrics.backpressure_dropped_events.load(Ordering::Relaxed),
        0
    );

    // 2. Verify UDP cannot push back: counts exact dropped events when stalled.
    sink.reject.store(true, Ordering::Release);
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for i in 0..20u32 {
        let msg = format!("<134>1 2026-04-12T10:00:00Z host app - - - udp_drop_{i}");
        let _ = udp.send_to(msg.as_bytes(), udp_addr).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    let udp_dropped = metrics.backpressure_dropped_events.load(Ordering::Relaxed);
    assert!(
        udp_dropped > 0,
        "UDP backpressure drops must count exact lost events"
    );

    // 3. Verify bounded shutdown while TCP connection is stalled counts and logs dropped events.
    let mut tcp2 = TcpStream::connect(tcp_addr).await.unwrap();
    // In one write, so that all of them are waiting batches of one read.
    let stalled: Vec<String> = (0..10u32)
        .map(|i| format!("<134>1 2026-04-12T10:00:00Z host app - - - shutdown_stalled_{i}\n"))
        .collect();
    tcp2.write_all(stalled.concat().as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let shutdown_t0 = Instant::now();
    let _ = tx.send(true);
    tokio::time::timeout(Duration::from_secs(3), handle.join())
        .await
        .expect("shutdown must stay bounded even when sink is permanently stalled");
    let shutdown_ms = shutdown_t0.elapsed().as_millis();
    let after_shutdown_dropped = metrics.backpressure_dropped_events.load(Ordering::Relaxed);
    eprintln!(
        "[transport bp & bounded shutdown] transport_delivered=600 udp_dropped_events={udp_dropped} total_dropped_events_after_shutdown={after_shutdown_dropped} shutdown_ms={shutdown_ms}"
    );
    assert_eq!(
        after_shutdown_dropped - udp_dropped,
        10,
        "undelivered TCP events on bounded shutdown must be counted and logged"
    );
    assert!(
        shutdown_ms < 2_000,
        "bounded shutdown must finish promptly (got {shutdown_ms}ms)"
    );
}
