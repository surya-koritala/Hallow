//! Live end-to-end integration tests for M15 Enterprise Security, `SaaS` Collector Dry-Run,
//! and Async Redis/HTTP Enrichment (`#![forbid(unsafe_code)]`).

#![cfg(feature = "enterprise")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use hallow::async_enrich::{HttpEnrichConfig, RedisEnrichConfig};
use hallow::config::{ClientTlsConfig, HallowConfig, ServerTlsConfig};
use hallow::enterprise::auth::{AuthConfig, MtlsRoleRule, Role, TokenRule};
use hallow::enterprise::fleet::{LeaderConfig, start_leader};
use hallow::lookup::{LookupRegistry, LookupsConfig};
use hallow::pipeline::{
    PipelineDef, PipelineEngine, PipelineVmState, PipelinesConfig, RouteConfig, TransformStep,
};
use hallow::server;
use hallow::tape::{EventKind, EventTape};
use hallow::tls::build_http_client;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn http_call(
    client: &hallow::tls::HallowHttpClient,
    method: Method,
    url: &str,
    auth: Option<&str>,
    content_type: Option<&str>,
    body: &str,
) -> (StatusCode, http::HeaderMap, String) {
    let mut b = Request::builder().method(method).uri(url);
    if let Some(tok) = auth {
        b = b.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(ct) = content_type {
        b = b.header(CONTENT_TYPE, ct);
    }
    let req = b.body(Full::new(Bytes::from(body.to_owned()))).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_leader_mtls_x509_client_cert_rbac_enforces_roles_and_groups() {
    let dir = std::env::temp_dir().join(format!("hallow-m15-mtls-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Generate ephemeral CA, Server cert (127.0.0.1 / localhost), and 2 Client certs
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let srv_params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let mut ed_params = rcgen::CertificateParams::new(vec!["editor.internal".to_owned()]).unwrap();
    let mut ed_dn = rcgen::DistinguishedName::new();
    ed_dn.push(rcgen::DnType::CommonName, "alice-editor");
    ed_dn.push(rcgen::DnType::OrganizationalUnitName, "platform-sec");
    ed_params.distinguished_name = ed_dn;
    ed_params.subject_alt_names.push(rcgen::SanType::URI(
        "spiffe://cluster.local/ns/obs/sa/editor"
            .try_into()
            .unwrap(),
    ));
    let ed_key = rcgen::KeyPair::generate().unwrap();
    let ed_cert = ed_params.signed_by(&ed_key, &issuer).unwrap();

    let mut unauth_params = rcgen::CertificateParams::new(vec!["bob.internal".to_owned()]).unwrap();
    let mut unauth_dn = rcgen::DistinguishedName::new();
    unauth_dn.push(rcgen::DnType::CommonName, "bob-unmatched");
    unauth_params.distinguished_name = unauth_dn;
    let unauth_key = rcgen::KeyPair::generate().unwrap();
    let unauth_cert = unauth_params.signed_by(&unauth_key, &issuer).unwrap();

    let ca_p = dir.join("ca.pem");
    let srv_c = dir.join("srv.pem");
    let srv_k = dir.join("srv.key");
    let ed_c = dir.join("ed.pem");
    let ed_k = dir.join("ed.key");
    let bob_c = dir.join("bob.pem");
    let bob_k = dir.join("bob.key");
    fs::write(&ca_p, ca_cert.pem()).unwrap();
    fs::write(&srv_c, srv_cert.pem()).unwrap();
    fs::write(&srv_k, srv_key.serialize_pem()).unwrap();
    fs::write(&ed_c, ed_cert.pem()).unwrap();
    fs::write(&ed_k, ed_key.serialize_pem()).unwrap();
    fs::write(&bob_c, unauth_cert.pem()).unwrap();
    fs::write(&bob_k, unauth_key.serialize_pem()).unwrap();

    let leader = start_leader(LeaderConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        server_tls: ServerTlsConfig {
            enabled: true,
            cert_path: srv_c.display().to_string(),
            key_path: srv_k.display().to_string(),
            client_ca_path: ca_p.display().to_string(),
        },
        auth: AuthConfig {
            mtls_rules: vec![MtlsRoleRule {
                match_cn: "alice-*".to_owned(),
                match_ou: "platform-sec".to_owned(),
                match_san_uri: "spiffe://cluster.local/ns/obs/*".to_owned(),
                role: Role::Editor,
                groups: vec!["default".to_owned()],
            }],
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();

    let base = format!("https://127.0.0.1:{}", leader.addr.port());
    let editor_client = build_http_client(
        &ClientTlsConfig {
            ca_path: ca_p.display().to_string(),
            cert_path: ed_c.display().to_string(),
            key_path: ed_k.display().to_string(),
            ..Default::default()
        },
        false,
    )
    .unwrap();
    let bob_client = build_http_client(
        &ClientTlsConfig {
            ca_path: ca_p.display().to_string(),
            cert_path: bob_c.display().to_string(),
            key_path: bob_k.display().to_string(),
            ..Default::default()
        },
        false,
    )
    .unwrap();

    // 1. Alice authenticates with ZERO Bearer headers via verified mTLS SPIFFE cert!
    let (st, _, who) = http_call(
        &editor_client,
        Method::GET,
        &format!("{base}/api/v1/whoami"),
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mTLS whoami failed: {who}");
    assert!(who.contains("\"auth_method\":\"mtls\""));
    assert!(who.contains("\"role\":\"editor\""));
    assert!(who.contains("spiffe://cluster.local/ns/obs/sa/editor"));
    assert!(who.contains("\"mtls_enabled\":true"));

    // 2. Editor cannot call Admin route (/api/v1/groups POST -> 403 Forbidden)
    let (st, _, _) = http_call(
        &editor_client,
        Method::POST,
        &format!("{base}/api/v1/groups"),
        None,
        Some("application/json"),
        r#"{"name":"denied"}"#,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. Editor CAN upload a valid bundle to group "default" (201 Created)
    let (st, _, _) = http_call(
        &editor_client,
        Method::POST,
        &format!("{base}/api/v1/groups/default/bundles"),
        None,
        Some("application/json"),
        r#"{"config_toml":"[logs]\nenabled = true\n","description":"mTLS bundle"}"#,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // 4. Bob's valid CA-signed cert does NOT match mtls_rules -> 401 Unauthorized
    let (st, _, _) = http_call(
        &bob_client,
        Method::GET,
        &format!("{base}/api/v1/whoami"),
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    leader.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_collector_dry_run_and_async_redis_http_enrichment_pipeline_e2e() {
    // 1. Live mock SaaS API (Cloudflare + Wiz) & HTTP JSON enrichment API
    let mock_http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_http.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = mock_http.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_owned();
                    if path == "/cf/audit" {
                        return Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                            br#"{"result":[{"action":"waf.block","ip":"198.51.100.7"}],"result_info":{"cursor":"next-cf-9"}}"#,
                        ))));
                    }
                    if path == "/assets/host-42" {
                        return Ok(Response::new(Full::new(Bytes::from_static(
                            br#"{"owner":"payments-sre","tier":"tier0"}"#,
                        ))));
                    }
                    let mut r = Response::new(Full::new(Bytes::new()));
                    *r.status_mut() = StatusCode::NOT_FOUND;
                    Ok(r)
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // 2. Live mock TCP Redis server responding to HGETALL u-99
    let mock_redis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redis_addr = mock_redis.local_addr().unwrap();
    let redis_srv = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = mock_redis.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let reply = b"*4\r\n$4\r\nplan\r\n$10\r\nenterprise\r\n$6\r\nregion\r\n$9\r\nus-east-1\r\n";
                    let _ = stream.write_all(reply).await;
                }
            });
        }
    });

    // 3. Test POST /api/v1/collectors/test on BOTH Standalone Worker and Fleet Leader!
    let mut cfg = HallowConfig::default();
    cfg.ingress.grpc_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let running = server::start(cfg).await.unwrap();
    let leader = start_leader(LeaderConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        auth: AuthConfig {
            tokens: [Role::Operator, Role::Editor]
                .map(|role| TokenRule {
                    subject: role.as_str().to_owned(),
                    token: format!("{}-tok", role.as_str()),
                    role,
                    groups: vec!["*".to_owned()],
                    ..Default::default()
                })
                .into(),
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();

    let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let test_body = format!(
        r#"{{"preset":"cloudflare","url":"http://{mock_addr}/cf/audit","token":"demo-cf","max_records":5}}"#
    );

    let (st, _, body_standalone) = http_call(
        &client,
        Method::POST,
        &format!("http://{}/api/v1/collectors/test", running.admin_addr),
        None,
        Some("application/json"),
        &test_body,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "standalone collector test failed: {body_standalone}"
    );
    assert!(body_standalone.contains("\"ok\":true"));
    assert!(body_standalone.contains("\"records_found\":1"));
    assert!(body_standalone.contains("next-cf-9"));

    let (st, _, _) = http_call(
        &client,
        Method::POST,
        &format!("http://{}/api/v1/collectors/test", leader.addr),
        Some("operator-tok"),
        Some("application/json"),
        &test_body,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, body_leader) = http_call(
        &client,
        Method::POST,
        &format!("http://{}/api/v1/collectors/test", leader.addr),
        Some("editor-tok"),
        Some("application/json"),
        &test_body,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "leader collector test failed: {body_leader}"
    );
    assert!(body_leader.contains("\"ok\":true"));

    // Invalid collector test body -> 400, bad method -> 405, leader unauth -> 401
    let (st, _, _) = http_call(
        &client,
        Method::POST,
        &format!("http://{}/api/v1/collectors/test", running.admin_addr),
        None,
        Some("application/json"),
        r#"{"preset":"cloudflare","url":""}"#,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _, _) = http_call(
        &client,
        Method::GET,
        &format!("http://{}/api/v1/collectors/test", running.admin_addr),
        None,
        None,
        "",
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

    let (st, _, _) = http_call(
        &client,
        Method::POST,
        &format!("http://{}/api/v1/collectors/test", leader.addr),
        None,
        Some("application/json"),
        &test_body,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. Test EnrichRedis + EnrichHttp inside compiled PipelineEngine + LookupRegistry!
    let reg = LookupRegistry::load(&LookupsConfig {
        redis: vec![RedisEnrichConfig {
            name: "sessions".to_owned(),
            addr: redis_addr.to_string(),
            mode: "hgetall".to_owned(),
            ..Default::default()
        }],
        http: vec![HttpEnrichConfig {
            name: "assets".to_owned(),
            url_template: format!("http://{mock_addr}/assets/${{key}}"),
            ..Default::default()
        }],
        ..Default::default()
    })
    .unwrap();

    let engine = PipelineEngine::compile(&PipelinesConfig {
        enabled: true,
        routes: vec![RouteConfig {
            name: "enrich".to_owned(),
            filter: "true".to_owned(),
            pipeline: "p_async".to_owned(),
            output: "default".to_owned(),
            final_route: true,
            copy: false,
        }],
        pipelines: vec![PipelineDef {
            name: "p_async".to_owned(),
            steps: vec![
                TransformStep::EnrichRedis {
                    conn: "sessions".to_owned(),
                    key_field: "user_id".to_owned(),
                    prefix: "user.".to_owned(),
                },
                TransformStep::EnrichHttp {
                    conn: "assets".to_owned(),
                    key_field: "host".to_owned(),
                    prefix: "asset.".to_owned(),
                },
            ],
        }],
    })
    .unwrap();

    let mut vm = PipelineVmState::new(&engine, None);
    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap_or(0);

    // First pass triggers strictly non-blocking background prefetch for both Redis & HTTP!
    let mut tape = EventTape::with_capacity(4096, 64, 8);
    let ev0 = tape.push_event(EventKind::Log, 1, 9, b"api", b"hello");
    assert!(tape.set_str(ev0, b"user_id", b"u-99"));
    assert!(tape.set_str(ev0, b"host", b"host-42"));
    let _ = engine.execute_event(&mut tape, ev0, &mut vm, None, Some(&reg), now_ms);

    // Wait briefly for background async prefetch tasks to populate bounded caches
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Second pass hits both bounded TTL caches with 0 network I/O and stamps all fields!
    let mut tape2 = EventTape::with_capacity(4096, 64, 8);
    let ev1 = tape2.push_event(EventKind::Log, 2, 9, b"api", b"hello2");
    assert!(tape2.set_str(ev1, b"user_id", b"u-99"));
    assert!(tape2.set_str(ev1, b"host", b"host-42"));
    let _ = engine.execute_event(&mut tape2, ev1, &mut vm, None, Some(&reg), now_ms + 120);

    assert_eq!(tape2.get_str(ev1, b"user.plan"), Some(&b"enterprise"[..]));
    assert_eq!(tape2.get_str(ev1, b"user.region"), Some(&b"us-east-1"[..]));
    assert_eq!(
        tape2.get_str(ev1, b"asset.owner"),
        Some(&b"payments-sre"[..])
    );
    assert_eq!(tape2.get_str(ev1, b"asset.tier"), Some(&b"tier0"[..]));

    let mut prom = String::new();
    reg.render_prometheus(&mut prom);
    assert!(prom.contains("hallow_async_enrich_cache_hits_total 2"));

    running.shutdown().await;
    leader.shutdown().await;
    http_srv.abort();
    redis_srv.abort();
}
