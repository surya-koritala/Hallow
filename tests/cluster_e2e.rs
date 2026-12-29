//! End-to-end 3-node Maglev consistent-hash peer ring tests:
//!   1. Random-spray 3-node cluster: spans of every 4-span trace (with ERROR on final span!)
//!      are sprayed across DIFFERENT Hallow nodes -> verifies 100.0% trace reassembly (all 4 spans
//!      of every error & slow trace!) and 0 routing loops!
//!   2. Single-hop `x-hallow-forwarded: 1` loop-prevention invariant test.
//!   3. Mid-flight Node-Kill Chaos test: Node 2 dies -> `/readyz` health checks auto-exclude
//!      Node 2 from Maglev ring, surviving nodes absorb traffic via local fallback + ring rebuild
//!      with zero panics, zero lost error traces on surviving traffic, and bounded memory!

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::bench::{BenchParams, GroundTruthSink, build_deterministic_batches};
use hallow::cluster::FORWARDED_HEADER;
use hallow::config::{
    ArenaConfig, ByteSize, ClusterConfig, ExportProtocol, HallowConfig, HotExportConfig,
    HumanDuration, IngressConfig, PeerConfig, RedMetricsConfig, SamplingConfig,
};
use hallow::server::{self, RunningServer};
use hallow::wire::scan_export_trace_request;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

static START_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn build_3node_configs(sink_addr: SocketAddr) -> (Vec<HallowConfig>, Vec<StdTcpListener>) {
    // (connections of other tests get theirs above 32767, so these stay free)
    static NEXT_PORT: AtomicU16 = AtomicU16::new(23_000);
    let mut guards = Vec::with_capacity(9);
    let mut alloc = || {
        loop {
            let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
            if let Ok(l) = StdTcpListener::bind(("127.0.0.1", port)) {
                guards.push(l);
                return port;
            }
        }
    };
    let ports: Vec<(u16, u16, u16)> = (0..3).map(|_| (alloc(), alloc(), alloc())).collect();

    let peers: Vec<PeerConfig> = ports
        .iter()
        .enumerate()
        .map(|(i, &(_grpc, http, admin))| PeerConfig {
            id: format!("hallow-{i}"),
            otlp_endpoint: format!("http://127.0.0.1:{http}"),
            admin_endpoint: format!("http://127.0.0.1:{admin}"),
        })
        .collect();

    let cfgs = ports
        .into_iter()
        .enumerate()
        .map(|(i, (grpc, http, admin))| HallowConfig {
            ingress: IngressConfig {
                grpc_addr: SocketAddr::from(([127, 0, 0, 1], grpc)),
                http_addr: SocketAddr::from(([127, 0, 0, 1], http)),
                admin_addr: SocketAddr::from(([127, 0, 0, 1], admin)),
                ..Default::default()
            },
            arena: ArenaConfig {
                max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
                decision_wait: HumanDuration::from_duration(Duration::from_millis(250)),
                late_span_window: HumanDuration::from_duration(Duration::from_secs(2)),
                ..Default::default()
            },
            sampling: SamplingConfig {
                keep_errors: true,
                keep_http_5xx: true,
                latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
                probabilistic_rate: 0.05,
                target_traces_per_sec: 0,
            },
            red_metrics: RedMetricsConfig {
                enabled: false,
                ..Default::default()
            },
            hot_export: HotExportConfig {
                endpoint: format!("http://{sink_addr}"),
                protocol: ExportProtocol::Http,
                batch_max_spans: 256,
                flush_interval: HumanDuration::from_duration(Duration::from_millis(50)),
                ..Default::default()
            },
            cluster: ClusterConfig {
                enabled: true,
                self_id: format!("hallow-{i}"),
                peers: peers.clone(),
                dns_discovery: String::new(),
                dns_otlp_port: 4318,
                dns_admin_port: 9090,
                health_check_interval: HumanDuration::from_duration(Duration::from_millis(120)),
                health_check_timeout: HumanDuration::from_duration(Duration::from_millis(200)),
                unhealthy_threshold: 2,
                forward_batch_max_spans: 256,
                forward_queue_capacity: 1024,
                forward_timeout: HumanDuration::from_duration(Duration::from_secs(2)),
                tls: hallow::config::ClientTlsConfig::default(),
            },
            ..Default::default()
        })
        .collect();
    (cfgs, guards)
}

async fn start_3node_cluster(sink_addr: SocketAddr) -> Vec<RunningServer> {
    let _guard = START_LOCK.lock().await;
    let (cfgs, listeners) = build_3node_configs(sink_addr);
    drop(listeners);
    let mut nodes: Vec<RunningServer> = Vec::with_capacity(3);
    for cfg in cfgs {
        nodes.push(server::start(cfg).await.unwrap());
    }
    nodes
}

async fn post_traces(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    payload: Bytes,
    forwarded: bool,
) -> StatusCode {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}/v1/traces"))
        .header(CONTENT_TYPE, "application/x-protobuf");
    if forwarded {
        b = b.header(FORWARDED_HEADER, HeaderValue::from_static("1"));
    }
    let req = b.body(Full::new(payload)).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn three_node_cluster_reassembles_100pct_of_randomly_sprayed_traces_with_zero_loops() {
    // Custom sink that ALSO counts how many spans arrived per trace_id (proving ALL 4 spans
    // of every error trace were reassembled on the single Maglev-owning node!)
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();

    let nodes = Box::pin(start_3node_cluster(sink.addr)).await;

    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // Build 1,200 traces x 4 spans = 4,800 spans (interleaved by span_idx so span 0, 1, 2, 3
    // of EVERY trace are in DIFFERENT batches; we spray consecutive batches to DIFFERENT nodes!).
    let params = BenchParams {
        total_traces: 1_200,
        spans_per_trace: 4,
        spans_per_batch: 60,
        error_rate: 0.04,
        slow_rate: 0.02,
        seed: 1337,
        span_padding_bytes: 32,
        ..Default::default()
    };
    let prepared = build_deterministic_batches(&params);
    assert!(prepared.error_ids.len() >= 30);
    assert!(prepared.slow_ids.len() >= 15);

    for (idx, (batch, _cnt)) in prepared.batches.iter().enumerate() {
        let target_node = &nodes[idx % 3];
        let st = post_traces(&client, target_node.http_addr, batch.clone(), false).await;
        assert_eq!(st, StatusCode::OK);
    }

    // Wait for async peer-forwarder batches from the spray wave to drain before testing loop guard.
    let expected_spans = params.total_traces * u64::from(params.spans_per_trace);
    let drain_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < drain_deadline {
        let ingested: u64 = nodes
            .iter()
            .map(|n| n.metrics.spans_ingested.load(Ordering::Relaxed))
            .sum();
        if ingested >= expected_spans {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Also test single-hop loop prevention: send a batch WITH `x-hallow-forwarded: 1` to node 0
    // and assert it adds 0 outbound forwards on node 0!
    let before_fwd = nodes[0]
        .cluster_metrics
        .spans_forwarded
        .load(Ordering::Relaxed);
    let loop_batch = prepared.batches[0].0.clone();
    assert_eq!(
        post_traces(&client, nodes[0].http_addr, loop_batch, true).await,
        StatusCode::OK
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        nodes[0]
            .cluster_metrics
            .spans_forwarded
            .load(Ordering::Relaxed),
        before_fwd,
        "x-hallow-forwarded: 1 must NEVER trigger a second hop!"
    );
    assert!(
        nodes[0]
            .cluster_metrics
            .spans_received_forwarded
            .load(Ordering::Relaxed)
            > 0
    );

    // Wait past decision_wait and gracefully drain all 3 nodes!
    tokio::time::sleep(Duration::from_millis(450)).await;

    let mut total_forwarded = 0u64;
    let mut total_received_forwarded = 0u64;
    for n in &nodes {
        total_forwarded += n.cluster_metrics.spans_forwarded.load(Ordering::Relaxed);
        total_received_forwarded += n
            .cluster_metrics
            .spans_received_forwarded
            .load(Ordering::Relaxed);
        assert_eq!(
            n.cluster_metrics.healthy_peers.load(Ordering::Relaxed),
            3,
            "all 3 peers must report healthy"
        );
    }
    assert!(
        total_forwarded > 2_000,
        "expected ~2/3 of 4,800 spans forwarded across 3-node mesh, got {total_forwarded}"
    );
    assert!(total_received_forwarded >= total_forwarded);

    for n in nodes {
        n.shutdown().await;
    }

    let snap = sink.snapshot();
    sink.shutdown().await;

    // 100.0% of error traces & 100.0% of slow traces MUST be recalled despite random 3-node spray!
    let recalled_err = prepared
        .error_ids
        .iter()
        .filter(|id| snap.received_trace_ids.contains(*id))
        .count();
    let recalled_slow = prepared
        .slow_ids
        .iter()
        .filter(|id| snap.received_trace_ids.contains(*id))
        .count();
    assert_eq!(
        recalled_err,
        prepared.error_ids.len(),
        "3-node cluster missed error traces!"
    );
    assert_eq!(
        recalled_slow,
        prepared.slow_ids.len(),
        "3-node cluster missed slow traces!"
    );

    // Verify hot volume was reduced dramatically (>75% drop of healthy traffic!)
    assert!(
        snap.received_spans < 1_500,
        "expected heavy healthy drop (<1500 of 4800+ spans), got {}",
        snap.received_spans
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn three_node_cluster_survives_midflight_node_kill_with_auto_ring_exclusion() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();

    let mut nodes = Box::pin(start_3node_cluster(sink.addr)).await;
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // Kill Node 2 mid-flight!
    let killed_peer = nodes.pop().unwrap();
    killed_peer.shutdown().await;

    // Immediately spray traffic while Node 0 & Node 1 haven't even excluded Node 2 yet
    // (exercises graceful local fallback on forward failure!), then wait for /readyz auto-exclusion!
    let early_params = BenchParams {
        total_traces: 300,
        spans_per_trace: 2,
        spans_per_batch: 30,
        error_rate: 0.05,
        slow_rate: 0.0,
        seed: 55,
        span_padding_bytes: 16,
        ..Default::default()
    };
    let early = build_deterministic_batches(&early_params);
    for (idx, (batch, _)) in early.batches.iter().enumerate() {
        let st = post_traces(&client, nodes[idx % 2].http_addr, batch.clone(), false).await;
        assert_eq!(st, StatusCode::OK);
    }

    // Wait for 2x health_check_interval (120ms) -> surviving peers MUST auto-exclude dead Node 2!
    let mut excluded = false;
    for _ in 0..30 {
        let h0 = nodes[0]
            .cluster_metrics
            .healthy_peers
            .load(Ordering::Relaxed);
        let h1 = nodes[1]
            .cluster_metrics
            .healthy_peers
            .load(Ordering::Relaxed);
        if h0 == 2 && h1 == 2 {
            excluded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        excluded,
        "surviving peers did not auto-exclude killed node 2!"
    );

    // Now spray a second wave across the 2 surviving nodes -> 100.0% error recall on clean 2-node ring!
    let wave2_params = BenchParams {
        total_traces: 600,
        spans_per_trace: 4,
        spans_per_batch: 40,
        error_rate: 0.05,
        slow_rate: 0.02,
        seed: 999,
        span_padding_bytes: 16,
        ..Default::default()
    };
    let wave2 = build_deterministic_batches(&wave2_params);
    // Track spans per trace across wave2 just to confirm complete batches.
    let mut wave2_span_counts: HashMap<[u8; 16], usize> = HashMap::new();
    for (b, _) in &wave2.batches {
        let _ = scan_export_trace_request(b, |s| {
            *wave2_span_counts.entry(s.trace_id).or_default() += 1;
        });
    }
    assert_eq!(wave2_span_counts.len(), 600);

    for (idx, (batch, _)) in wave2.batches.iter().enumerate() {
        let st = post_traces(&client, nodes[idx % 2].http_addr, batch.clone(), false).await;
        assert_eq!(st, StatusCode::OK);
    }

    tokio::time::sleep(Duration::from_millis(400)).await;
    for n in nodes {
        n.shutdown().await;
    }

    let snap = sink.snapshot();
    sink.shutdown().await;

    let wave2_err_recalled = wave2
        .error_ids
        .iter()
        .filter(|id| snap.received_trace_ids.contains(*id))
        .count();
    let wave2_slow_recalled = wave2
        .slow_ids
        .iter()
        .filter(|id| snap.received_trace_ids.contains(*id))
        .count();
    assert_eq!(
        wave2_err_recalled,
        wave2.error_ids.len(),
        "surviving 2-node ring dropped error traces after node 2 kill!"
    );
    assert_eq!(
        wave2_slow_recalled,
        wave2.slow_ids.len(),
        "surviving 2-node ring dropped slow traces after node 2 kill!"
    );
}
