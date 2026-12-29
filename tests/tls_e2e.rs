//! End-to-end TLS & strict mutual TLS (mTLS) verification:
//!   1. Ephemeral X.509 CA + server cert + client cert + rogue client cert via `rcgen`.
//!   2. HTTPS OTLP (`/v1/traces`, `/v1/metrics`, `/v1/logs`) + HTTP/2 gRPC-TLS (`ALPN h2`)
//!      + outbound `https://` hot export to a TLS downstream sink.
//!   3. Strict mTLS: rejects unauthenticated clients and rogue-CA clients at TLS handshake,
//!      accepts CA-signed client certs with 100.0% error recall.
//!   4. 2-Node mTLS Peer Mesh forwarding spans over `https://` with mutual TLS.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::bench::{BenchParams, build_deterministic_batches};
use hallow::cardinality::encode_synthetic_metrics_batch;
use hallow::config::{
    ArenaConfig, ByteSize, ClientTlsConfig, ClusterConfig, ExportProtocol, HallowConfig,
    HotExportConfig, HumanDuration, IngressConfig, PeerConfig, RedMetricsConfig, SamplingConfig,
    ServerTlsConfig,
};
use hallow::framer::encode_grpc_frame;
use hallow::logs::encode_synthetic_logs_batch;
use hallow::server;
use hallow::tls::{build_http_client, build_server_acceptor};
use hallow::wire::scan_export_trace_request;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType};
use std::collections::HashSet;
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

struct EphemeralPki {
    dir: PathBuf,
    ca_cert_path: String,
    server_cert_path: String,
    server_key_path: String,
    client_cert_path: String,
    client_key_path: String,
    rogue_cert_path: String,
    rogue_key_path: String,
}

static PKI_SEQ: AtomicU64 = AtomicU64::new(1);

impl EphemeralPki {
    fn generate() -> Self {
        let seq = PKI_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("hallow-tls-e2e-{}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        // 1) Root CA
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Hallow Test CA");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = Issuer::from_params(&ca_params, &ca_key);

        // 2) Server leaf cert (SAN: localhost + 127.0.0.1)
        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "hallow-server");
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        // 3) Valid client cert signed by our CA
        let cli_key = KeyPair::generate().unwrap();
        let mut cli_params = CertificateParams::new(vec!["hallow-client".to_owned()]).unwrap();
        cli_params
            .distinguished_name
            .push(DnType::CommonName, "hallow-client");
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        // 4) Rogue self-signed client cert (NOT signed by CA!)
        let rogue_key = KeyPair::generate().unwrap();
        let rogue_params = CertificateParams::new(vec!["rogue-client".to_owned()]).unwrap();
        let rogue_cert = rogue_params.self_signed(&rogue_key).unwrap();

        let write_pem = |name: &str, pem: String| -> String {
            let p = dir.join(name);
            fs::write(&p, pem).unwrap();
            p.display().to_string()
        };

        Self {
            ca_cert_path: write_pem("ca.pem", ca_cert.pem()),
            server_cert_path: write_pem("server.pem", srv_cert.pem()),
            server_key_path: write_pem("server.key", srv_key.serialize_pem()),
            client_cert_path: write_pem("client.pem", cli_cert.pem()),
            client_key_path: write_pem("client.key", cli_key.serialize_pem()),
            rogue_cert_path: write_pem("rogue.pem", rogue_cert.pem()),
            rogue_key_path: write_pem("rogue.key", rogue_key.serialize_pem()),
            dir,
        }
    }
}

impl Drop for EphemeralPki {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
struct TlsSinkState {
    trace_ids: Mutex<HashSet<[u8; 16]>>,
    metric_batches: AtomicU64,
    log_batches: AtomicU64,
}

async fn start_https_sink(pki: &EphemeralPki, state: Arc<TlsSinkState>) -> SocketAddr {
    let acceptor = build_server_acceptor(
        &ServerTlsConfig {
            enabled: true,
            cert_path: pki.server_cert_path.clone(),
            key_path: pki.server_key_path.clone(),
            client_ca_path: pki.ca_cert_path.clone(), // Even sink enforces mTLS!
        },
        &[b"h2", b"http/1.1"],
    )
    .unwrap()
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acc = acceptor.clone();
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Ok(tls_stream) = acc.accept(stream).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if path == "/v1/traces" {
                            let mut ids = Vec::new();
                            let _ = scan_export_trace_request(&body, |s| ids.push(s.trace_id));
                            st.trace_ids.lock().unwrap().extend(ids);
                        } else if path == "/v1/metrics" {
                            st.metric_batches.fetch_add(1, Ordering::Relaxed);
                        } else if path == "/v1/logs" {
                            st.log_batches.fetch_add(1, Ordering::Relaxed);
                        }
                        let mut resp = Response::new(Full::new(Bytes::new()));
                        *resp.status_mut() = StatusCode::OK;
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls_stream), svc)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strict_mtls_ingress_grpc_and_https_hot_export_end_to_end() {
    let pki = EphemeralPki::generate();
    let sink_state = Arc::new(TlsSinkState::default());
    let sink_addr = start_https_sink(&pki, Arc::clone(&sink_state)).await;

    let cfg = HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            tls: ServerTlsConfig {
                enabled: true,
                cert_path: pki.server_cert_path.clone(),
                key_path: pki.server_key_path.clone(),
                client_ca_path: pki.ca_cert_path.clone(),
            },
            ..Default::default()
        },
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(150)),
            ..Default::default()
        },
        red_metrics: RedMetricsConfig {
            enabled: false,
            ..Default::default()
        },
        hot_export: HotExportConfig {
            endpoint: format!("https://127.0.0.1:{}", sink_addr.port()),
            protocol: ExportProtocol::Http,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(50)),
            tls: ClientTlsConfig {
                ca_path: pki.ca_cert_path.clone(),
                cert_path: pki.client_cert_path.clone(),
                key_path: pki.client_key_path.clone(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };

    let running = server::start(cfg).await.unwrap();

    // 1) Client WITHOUT client cert MUST fail mTLS handshake!
    let no_cert_client = build_http_client(
        &ClientTlsConfig {
            ca_path: pki.ca_cert_path.clone(),
            cert_path: String::new(),
            key_path: String::new(),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let req_fail = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/traces",
            running.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(
        no_cert_client.request(req_fail).await.is_err(),
        "mTLS must reject client without certificate"
    );

    // 2) Client with ROGUE self-signed cert MUST fail mTLS handshake!
    let rogue_client = build_http_client(
        &ClientTlsConfig {
            ca_path: pki.ca_cert_path.clone(),
            cert_path: pki.rogue_cert_path.clone(),
            key_path: pki.rogue_key_path.clone(),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let req_rogue = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/traces",
            running.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(
        rogue_client.request(req_rogue).await.is_err(),
        "mTLS must reject client signed by untrusted CA"
    );

    // 3) Authorized mTLS clients (HTTPS + HTTP/2 gRPC-mTLS) SUCCEED across all 3 signals!
    let valid_tls = ClientTlsConfig {
        ca_path: pki.ca_cert_path.clone(),
        cert_path: pki.client_cert_path.clone(),
        key_path: pki.client_key_path.clone(),
        ..Default::default()
    };
    let https_client = build_http_client(&valid_tls, false).unwrap();
    let grpc_tls_client = build_http_client(&valid_tls, true).unwrap();

    let prepared = build_deterministic_batches(&BenchParams {
        total_traces: 100,
        spans_per_trace: 2,
        spans_per_batch: 50,
        error_rate: 0.10,
        slow_rate: 0.0,
        seed: 7,
        span_padding_bytes: 16,
        ..Default::default()
    });

    // Send first half over HTTPS, second half over HTTP/2 gRPC-mTLS!
    for (i, (wire, _)) in prepared.batches.iter().enumerate() {
        if i % 2 == 0 {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "https://127.0.0.1:{}/v1/traces",
                    running.http_addr.port()
                ))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(wire.clone()))
                .unwrap();
            let resp = https_client.request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        } else {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "https://127.0.0.1:{}/opentelemetry.proto.collector.trace.v1.TraceService/Export",
                    running.grpc_addr.port()
                ))
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(encode_grpc_frame(wire)))
                .unwrap();
            let resp = grpc_tls_client.request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
    }

    // Also send metrics + logs over HTTPS mTLS!
    let attrs: [(&[u8], &[u8]); 1] = [(b"env", b"prod")];
    let dps = vec![(attrs.as_slice(), 1i64)];
    let m_wire = encode_synthetic_metrics_batch(b"tls-svc", b"tls.metric", &dps);
    let m_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/metrics",
            running.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(m_wire)))
        .unwrap();
    assert_eq!(
        https_client.request(m_req).await.unwrap().status(),
        StatusCode::OK
    );

    let l_wire = encode_synthetic_logs_batch(b"tls-svc", 17, b"ERROR", &[b"tls test log"]);
    let l_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/logs",
            running.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(l_wire)))
        .unwrap();
    assert_eq!(
        https_client.request(l_req).await.unwrap().status(),
        StatusCode::OK
    );

    tokio::time::sleep(Duration::from_millis(250)).await;
    running.shutdown().await;

    let got_ids = sink_state.trace_ids.lock().unwrap();
    for err_id in &prepared.error_ids {
        assert!(
            got_ids.contains(err_id),
            "mTLS pipeline missed an error trace!"
        );
    }
    assert_eq!(sink_state.metric_batches.load(Ordering::Relaxed), 1);
    assert!(sink_state.log_batches.load(Ordering::Relaxed) >= 1);
}

/// Ports that are free and stay free: connections of other tests get theirs above 32767.
fn reserve_distinct_ports(count: usize) -> Vec<u16> {
    static NEXT_PORT: AtomicU16 = AtomicU16::new(22_000);
    std::iter::repeat_with(|| NEXT_PORT.fetch_add(1, Ordering::Relaxed))
        .filter(|&port| StdTcpListener::bind(("127.0.0.1", port)).is_ok())
        .take(count)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn two_node_mtls_peer_ring_forwards_spans_over_https_with_100pct_error_recall() {
    let pki = EphemeralPki::generate();
    let sink_state = Arc::new(TlsSinkState::default());
    let sink_addr = start_https_sink(&pki, Arc::clone(&sink_state)).await;

    let ports = reserve_distinct_ports(6);
    let p0 = (ports[0], ports[1], ports[2]);
    let p1 = (ports[3], ports[4], ports[5]);

    let peers = vec![
        PeerConfig {
            id: "tls-node-0".to_owned(),
            otlp_endpoint: format!("https://127.0.0.1:{}", p0.1),
            admin_endpoint: format!("http://127.0.0.1:{}", p0.2),
        },
        PeerConfig {
            id: "tls-node-1".to_owned(),
            otlp_endpoint: format!("https://127.0.0.1:{}", p1.1),
            admin_endpoint: format!("http://127.0.0.1:{}", p1.2),
        },
    ];

    let client_tls = ClientTlsConfig {
        ca_path: pki.ca_cert_path.clone(),
        cert_path: pki.client_cert_path.clone(),
        key_path: pki.client_key_path.clone(),
        ..Default::default()
    };
    let server_tls = ServerTlsConfig {
        enabled: true,
        cert_path: pki.server_cert_path.clone(),
        key_path: pki.server_key_path.clone(),
        client_ca_path: pki.ca_cert_path.clone(),
    };

    let mk_cfg = |idx: usize, (g, h, a): (u16, u16, u16)| HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], g)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], h)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], a)),
            tls: server_tls.clone(),
            ..Default::default()
        },
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(200)),
            ..Default::default()
        },
        sampling: SamplingConfig {
            probabilistic_rate: 0.05,
            ..Default::default()
        },
        red_metrics: RedMetricsConfig {
            enabled: false,
            ..Default::default()
        },
        hot_export: HotExportConfig {
            endpoint: format!("https://127.0.0.1:{}", sink_addr.port()),
            protocol: ExportProtocol::Http,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(50)),
            tls: client_tls.clone(),
            ..Default::default()
        },
        cluster: ClusterConfig {
            enabled: true,
            self_id: format!("tls-node-{idx}"),
            peers: peers.clone(),
            tls: client_tls.clone(),
            ..Default::default()
        },
        ..Default::default()
    };

    let n0 = server::start(mk_cfg(0, p0)).await.unwrap();
    let n1 = server::start(mk_cfg(1, p1)).await.unwrap();

    let client = build_http_client(&client_tls, false).unwrap();
    let prepared = build_deterministic_batches(&BenchParams {
        total_traces: 300,
        spans_per_trace: 4,
        spans_per_batch: 40,
        error_rate: 0.05,
        slow_rate: 0.0,
        seed: 99,
        span_padding_bytes: 16,
        ..Default::default()
    });
    for (idx, (wire, _)) in prepared.batches.iter().enumerate() {
        let port = if idx % 2 == 0 {
            n0.http_addr.port()
        } else {
            n1.http_addr.port()
        };
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://127.0.0.1:{port}/v1/traces"))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(wire.clone()))
            .unwrap();
        assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);
    }

    tokio::time::sleep(Duration::from_millis(350)).await;
    let fwd_total = n0.cluster_metrics.spans_forwarded.load(Ordering::Relaxed)
        + n1.cluster_metrics.spans_forwarded.load(Ordering::Relaxed);
    assert!(
        fwd_total > 400,
        "expected mTLS peer forwarding, got {fwd_total}"
    );
    assert_eq!(
        n0.cluster_metrics.forward_failures.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        n1.cluster_metrics.forward_failures.load(Ordering::Relaxed),
        0
    );

    n0.shutdown().await;
    n1.shutdown().await;

    let got_ids = sink_state.trace_ids.lock().unwrap();
    for err_id in &prepared.error_ids {
        assert!(
            got_ids.contains(err_id),
            "2-node mTLS ring missed error trace!"
        );
    }
}

#[tokio::test]
async fn live_mtls_cert_and_ca_rotation_on_reload_with_corrupt_pem_rollback() {
    let pki_v1 = EphemeralPki::generate();
    let pki_v2 = EphemeralPki::generate();

    // Dedicated active PEM paths that cert-manager overwrites in-place during rotation.
    let seq = PKI_SEQ.fetch_add(1, Ordering::Relaxed);
    let active_dir =
        std::env::temp_dir().join(format!("hallow-tls-rot-{}-{seq}", std::process::id()));
    fs::create_dir_all(&active_dir).unwrap();
    let active_ca = active_dir.join("ca.pem");
    let active_cert = active_dir.join("server.pem");
    let active_key = active_dir.join("server.key");
    let cfg_path = active_dir.join("hallow.toml");

    fs::copy(&pki_v1.ca_cert_path, &active_ca).unwrap();
    fs::copy(&pki_v1.server_cert_path, &active_cert).unwrap();
    fs::copy(&pki_v1.server_key_path, &active_key).unwrap();

    let toml_cfg = format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[ingress.tls]
enabled = true
cert_path = "{}"
key_path = "{}"
client_ca_path = "{}"

[arena]
max_trace_mem = "16MiB"
decision_wait = "150ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://127.0.0.1:1"
protocol = "http"
max_retries = 0
"#,
        active_cert.display(),
        active_key.display(),
        active_ca.display()
    );
    fs::write(&cfg_path, &toml_cfg).unwrap();

    let cfg = HallowConfig::from_file(&cfg_path).unwrap();
    let srv = server::start_with_config_path(cfg, Some(cfg_path.clone()))
        .await
        .unwrap();

    let cli_v1 = build_http_client(
        &ClientTlsConfig {
            ca_path: pki_v1.ca_cert_path.clone(),
            cert_path: pki_v1.client_cert_path.clone(),
            key_path: pki_v1.client_key_path.clone(),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let cli_v2 = build_http_client(
        &ClientTlsConfig {
            ca_path: pki_v2.ca_cert_path.clone(),
            cert_path: pki_v2.client_cert_path.clone(),
            key_path: pki_v2.client_key_path.clone(),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let admin_cli = hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .build_http::<Full<Bytes>>();

    // 1) Before rotation: PKI v1 succeeds, PKI v2 fails TLS handshake!
    let req_v1 = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/logs",
            srv.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(encode_synthetic_logs_batch(
            b"rot",
            9,
            b"INFO",
            &[b"v1 ok"],
        ))))
        .unwrap();
    assert_eq!(
        cli_v1.request(req_v1).await.unwrap().status(),
        StatusCode::OK
    );

    let req_v2_early = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/logs",
            srv.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(
        cli_v2.request(req_v2_early).await.is_err(),
        "PKI v2 must fail before rotation"
    );

    // 2) Corrupt PEM on disk + POST /-/reload -> 400 Bad Request, v1 MUST KEEP SERVING!
    fs::write(&active_cert, b"corrupt pem garbage").unwrap();
    let bad_reload = admin_cli
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/reload", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_reload.status(), StatusCode::BAD_REQUEST);

    // Fresh v1 client still connects cleanly because corrupt reload rolled back atomically!
    let cli_v1_fresh = build_http_client(
        &ClientTlsConfig {
            ca_path: pki_v1.ca_cert_path.clone(),
            cert_path: pki_v1.client_cert_path.clone(),
            key_path: pki_v1.client_key_path.clone(),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let req_v1_still_ok = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/logs",
            srv.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(encode_synthetic_logs_batch(
            b"rot",
            9,
            b"INFO",
            &[b"v1 still alive"],
        ))))
        .unwrap();
    assert_eq!(
        cli_v1_fresh
            .request(req_v1_still_ok)
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 3) Atomically overwrite PEM files with PKI v2 & trigger live POST /-/reload!
    fs::copy(&pki_v2.ca_cert_path, &active_ca).unwrap();
    fs::copy(&pki_v2.server_cert_path, &active_cert).unwrap();
    fs::copy(&pki_v2.server_key_path, &active_key).unwrap();

    let good_reload = admin_cli
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/reload", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(good_reload.status(), StatusCode::OK);

    // 4) After live rotation: PKI v2 succeeds immediately, fresh PKI v1 client is now rejected!
    let req_v2_ok = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/logs",
            srv.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(encode_synthetic_logs_batch(
            b"rot",
            9,
            b"INFO",
            &[b"v2 rotated live"],
        ))))
        .unwrap();
    assert_eq!(
        cli_v2.request(req_v2_ok).await.unwrap().status(),
        StatusCode::OK
    );

    let cli_v1_rejected = build_http_client(
        &ClientTlsConfig {
            ca_path: pki_v1.ca_cert_path.clone(),
            cert_path: pki_v1.client_cert_path.clone(),
            key_path: pki_v1.client_key_path.clone(),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let req_v1_now_rejected = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://127.0.0.1:{}/v1/logs",
            srv.http_addr.port()
        ))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(
        cli_v1_rejected.request(req_v1_now_rejected).await.is_err(),
        "old PKI v1 client must be rejected after live CA rotation"
    );

    srv.shutdown().await;
    let _ = fs::remove_dir_all(&active_dir);
}
