//! What the console says about savings: on one machine, and on a leader for all of them.

#![cfg(feature = "enterprise")]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::enterprise::auth::{AuthConfig, Role, TokenRule};
use hallow::enterprise::fleet::{LeaderConfig, start_leader};
use hallow::server;
use hallow::tls::build_http_client;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

async fn call(
    method: Method,
    addr: SocketAddr,
    path: &str,
    key: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::from(body.to_string())));
    let resp = http.request(req.unwrap()).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// Takes every request and says that all is fine.
async fn receiver() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let fine = service_fn(|req: Request<Incoming>| async {
                req.into_body().collect().await.unwrap();
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
            });
            let serve = AutoServerBuilder::new(TokioExecutor::new());
            tokio::spawn(async move {
                let _ = serve.serve_connection(TokioIo::new(stream), fine).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_console_says_what_is_saved_and_what_else_could_go() {
    let rule = |name: &str, role| TokenRule {
        subject: name.to_owned(),
        token: format!("key-{name}"),
        role,
        groups: vec!["web".to_owned()],
        ..Default::default()
    };
    let leader = LeaderConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        auth: AuthConfig {
            tokens: vec![
                rule("editor", Role::Editor),
                rule("viewer", Role::Viewer),
                rule("machine", Role::Machine),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let leader = start_leader(leader).await.unwrap();
    let settings = format!(
        r#"
hot_export.enabled = false
sources.http = {{ enabled = true, addr = "127.0.0.1:0" }}

[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
admin_auth_token = "key"

[pipelines]
enabled = true
routes = [{{ name = "less", filter = 'service == "noisy"', pipeline = "drop" }}]
pipelines = [{{ name = "drop", steps = [{{ type = "drop_event" }}] }}]

[destinations]
enabled = true

[[destinations.destinations]]
name = "out"
kind = "webhook"
endpoint = "http://{}"
price_per_gb = 3

[control_plane]
enabled = true
leader_url = "http://{}"
worker_group = "web"
worker_id = "web-1"
auth_token = "key-machine"
heartbeat_interval_ms = 100
"#,
        receiver().await,
        leader.addr
    );
    let cfg = HallowConfig::from_toml_str(&settings).unwrap();
    let machine = server::start(cfg).await.unwrap();
    let intake = machine.source_addrs.http_intake.unwrap();

    // Before the first log there is nothing to say.
    let own = || {
        call(
            Method::GET,
            machine.admin_addr,
            "/api/v1/savings",
            "key",
            &Value::Null,
        )
    };
    let (status, first) = own().await;
    assert_eq!(
        (status, &first["groups"][0]["logs_a_day"]),
        (StatusCode::OK, &json!(0))
    );
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Half of the logs are dropped, a quarter is for debugging, and a quarter is an error.
    let text = "x".repeat(200);
    let mut debug = Value::Null;
    for _ in 0..150 {
        let log = |at: usize| {
            let (service, level) = match at % 4 {
                0 | 1 => ("noisy", "info"),
                2 => ("shop", "debug"),
                _ => ("shop", "error"),
            };
            json!({ "service": service, "status": level, "message": format!("{text} {at}") })
        };
        let logs: Vec<Value> = (0..40).map(log).collect();
        let sent = call(Method::POST, intake, "/api/v2/logs", "", &json!(logs)).await;
        assert!(sent.0.is_success());
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_, now) = own().await;
        debug = now["groups"][0]["kinds"][0].clone();
        if debug.is_object() {
            break;
        }
    }
    assert_eq!(
        (&debug["what"], &debug["service"]),
        (&json!("debug"), &json!("shop")),
        "{debug}"
    );
    assert_eq!(
        debug["filter"],
        r#"severity > 0 && severity < 9 && service == "shop""#
    );

    let (_, now) = own().await;
    let group = &now["groups"][0];
    let number = |value: &Value| value.as_f64().unwrap();
    let part = number(&group["destinations"][0]["bytes"]) / number(&group["bytes_a_day"]);
    assert!((0.4..0.6).contains(&part), "{now}");
    assert_eq!(group["archived"], false);
    assert_eq!(group["destinations"][0]["price"]["per_gb"], 3.0);

    // The leader has the same, and its own price counts more.
    let ask = |key| {
        call(
            Method::GET,
            leader.addr,
            "/api/v1/savings",
            key,
            &Value::Null,
        )
    };
    let mut seen = Value::Null;
    for _ in 0..200 {
        seen = ask("key-viewer").await.1["groups"][0].clone();
        if seen["kinds"][0].is_object() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        (&seen["group"], &seen["machines"]),
        (&json!("web"), &json!(1)),
        "{seen}"
    );
    assert_eq!(seen["destinations"][0]["price"]["per_gb"], 3.0);
    let price = |group| json!({ "group": group, "destination": "out", "per_million": 1.7 });
    for (key, group, expected) in [
        ("key-viewer", "web", StatusCode::FORBIDDEN),
        ("key-editor", "pay", StatusCode::FORBIDDEN),
        ("key-editor", "web", StatusCode::OK),
    ] {
        let path = "/api/v1/savings/prices";
        let (status, said) = call(Method::PUT, leader.addr, path, key, &price(group)).await;
        assert_eq!(status, expected, "{key} {group}: {said}");
    }
    let (_, now) = ask("key-viewer").await;
    assert_eq!(
        now["groups"][0]["destinations"][0]["price"],
        json!({ "per_gb": 0.0, "per_million": 1.7 })
    );
    machine.shutdown().await;
}
