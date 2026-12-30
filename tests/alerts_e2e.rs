//! A destination stops working, a machine disappears and the leader starts again: people hear of it
//! once, by name, and hear when it is over.

#![cfg(feature = "enterprise")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::enterprise::auth::{AuthConfig, Role, TokenRule};
use hallow::enterprise::fleet::{AlertingConfig, LeaderConfig, RunningLeader, start_leader};
use hallow::server;
use hallow::tls::build_http_client;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

/// A destination that can stop working, and the programs that get the messages.
#[derive(Default)]
struct Outside {
    is_down: AtomicBool,
    told: Mutex<Vec<(String, Value)>>,
}

impl Outside {
    async fn start(self: Arc<Self>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let outside = Arc::clone(&self);
                let answer = service_fn(move |req: Request<Incoming>| {
                    let outside = Arc::clone(&outside);
                    async move { Ok::<_, Infallible>(outside.answer(req).await) }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), answer),
                );
            }
        });
        addr
    }

    async fn answer(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let path = req.uri().path().to_owned();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        let mut resp = Response::new(Full::new(Bytes::from("the disk is full")));
        if path == "/logs" {
            if self.is_down.load(Ordering::Relaxed) {
                *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
            }
        } else {
            let body = serde_json::from_slice(&body).unwrap();
            self.told.lock().unwrap().push((path, body));
        }
        resp
    }

    /// The titles that Slack got.
    fn slack(&self) -> Vec<String> {
        let told = self.told.lock().unwrap();
        let slack = told.iter().filter(|(path, _)| path == "/slack");
        slack
            .map(|(_, body)| body["text"].as_str().unwrap().to_owned())
            .collect()
    }
}

async fn ask(addr: SocketAddr, how: &str, path: &str, key: &str, body: Value) -> (u16, Value) {
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let req = Request::builder()
        .method(how.parse::<Method>().unwrap())
        .uri(format!("http://{addr}/api/v1/{path}"))
        .header("authorization", format!("Bearer key-{key}"))
        .body(Full::new(Bytes::from(body.to_string())));
    let resp = http.request(req.unwrap()).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

async fn leader(dir: &Path) -> RunningLeader {
    let rule = |name: &str, role, groups: &[&str]| TokenRule {
        subject: name.to_owned(),
        token: format!("key-{name}"),
        role,
        groups: groups.iter().map(|&group| group.to_owned()).collect(),
        ..Default::default()
    };
    let cfg = LeaderConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        data_dir: Some(dir.to_path_buf()),
        auth: AuthConfig {
            tokens: vec![
                rule("boss", Role::Admin, &["*"]),
                rule("web-team", Role::Operator, &["web"]),
                rule("web-reader", Role::Viewer, &["web"]),
                rule("pay-team", Role::Operator, &["payments"]),
                rule("machines", Role::Machine, &["web"]),
            ],
            ..Default::default()
        },
        alerts: AlertingConfig {
            stale_worker_after_ms: 1_000,
            alert_after_ms: 200,
            ..Default::default()
        },
        ..Default::default()
    };
    start_leader(cfg).await.unwrap()
}

/// Ask until the open problems are these.
async fn until_open(leader: SocketAddr, wanted: &[&str]) -> Value {
    let mut answer = Value::Null;
    for _ in 0..300 {
        answer = ask(leader, "POST", "alerts/evaluate", "boss", Value::Null)
            .await
            .1;
        let open = answer["alerts"].as_array().unwrap();
        let titles: Vec<&str> = open.iter().map(|a| a["title"].as_str().unwrap()).collect();
        if titles == wanted {
            return answer;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("never {wanted:?}: {answer}");
}

async fn until_slack(outside: &Outside, wanted: &[&str]) {
    for _ in 0..100 {
        if outside.slack() == wanted {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(outside.slack(), wanted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_hear_what_is_wrong_and_when_it_is_over() {
    let dir = std::env::temp_dir().join(format!("hallow-alerts-{}", std::process::id()));
    let outside = Arc::new(Outside::default());
    let there = Arc::clone(&outside).start().await;
    let first = leader(&dir).await;
    let addr = first.addr;

    // Where the messages go. Only admins say so, and nobody sees the address again.
    let slack = json!({"name": "On call", "kind": "slack", "url": format!("http://{there}/slack")});
    let refused = ask(addr, "POST", "alerts/channels", "web-team", slack.clone()).await;
    assert_eq!(refused.0, 403);
    assert_eq!(
        ask(addr, "POST", "alerts/channels/test", "boss", slack.clone())
            .await
            .0,
        200
    );
    assert_eq!(
        ask(addr, "POST", "alerts/channels", "boss", slack).await.0,
        200
    );
    until_slack(
        &outside,
        &["Nothing gets through to an example destination"],
    )
    .await;
    outside.told.lock().unwrap().clear();
    let other = json!({"name": "Payments", "kind": "alertmanager", "groups": ["payments"],
        "url": format!("http://{there}")});
    assert_eq!(
        ask(addr, "POST", "alerts/channels", "boss", other).await.0,
        200
    );
    let nobody = json!({"name": "Nobody", "kind": "webhook", "url": "http://127.0.0.1:1/x"});
    let failed = ask(addr, "POST", "alerts/channels/test", "boss", nobody).await;
    assert_eq!(
        failed,
        (400, json!({"error": "http://127.0.0.1:1 does not answer"}))
    );

    // A machine whose destination is down.
    outside.is_down.store(true, Ordering::Relaxed);
    let settings = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1

[hot_export]
enabled = false

[sources.http]
enabled = true
addr = "127.0.0.1:0"

[destinations]
enabled = true

[[destinations.destinations]]
name = "splunk"
kind = "webhook"
endpoint = "http://{there}/logs"
circuit_breaker_cooldown_ms = 100

[control_plane]
enabled = true
leader_url = "http://{addr}"
worker_group = "web"
worker_id = "web-1"
auth_token = "key-machines"
heartbeat_interval_ms = 100
"#
    );
    let machine = server::start(HallowConfig::from_toml_str(&settings).unwrap());
    let machine = machine.await.unwrap();
    let logs = machine.source_addrs.http_intake.unwrap();
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let log = Request::post(format!("http://{logs}/api/v2/logs")).body(Full::new(Bytes::from(
        r#"[{"service":"shop","message":"hi"}]"#,
    )));
    assert!(
        http.request(log.unwrap())
            .await
            .unwrap()
            .status()
            .is_success()
    );

    let down = "Nothing gets through to splunk";
    let answer = until_open(addr, &[down]).await;
    let alert = &answer["alerts"][0];
    assert_eq!(alert["machines"], json!(["web-1"]));
    let detail = alert["detail"].as_str().unwrap();
    assert!(
        detail.contains("503") && detail.contains("the disk is full"),
        "{detail}"
    );
    until_slack(&outside, &[down]).await;

    // The other team does not see it, and a reader cannot silence it.
    let theirs = ask(addr, "GET", "alerts", "pay-team", Value::Null).await.1;
    assert_eq!(theirs["alerts"], json!([]));
    let mute = |minutes: u64| json!({"id": alert["id"], "minutes": minutes});
    assert_eq!(
        ask(addr, "POST", "alerts/mute", "web-reader", mute(60))
            .await
            .0,
        403
    );
    assert_eq!(
        ask(addr, "POST", "alerts/mute", "pay-team", mute(60))
            .await
            .0,
        403
    );
    assert_eq!(
        ask(addr, "POST", "alerts/mute", "web-team", mute(60))
            .await
            .0,
        200
    );
    let seen = ask(addr, "GET", "alerts", "web-reader", Value::Null)
        .await
        .1;
    assert_eq!(seen["alerts"][0]["muted_by"], "web-team");
    assert_eq!(
        ask(addr, "POST", "alerts/mute", "web-team", mute(0))
            .await
            .0,
        200
    );

    outside.is_down.store(false, Ordering::Relaxed);
    until_open(addr, &[]).await;
    let past = ask(addr, "GET", "alerts?past=1", "web-reader", Value::Null)
        .await
        .1;
    assert_eq!(past["past"][0]["title"], "splunk works again");
    until_slack(&outside, &[down, "splunk works again"]).await;

    // One machine is stopped on purpose, which is fine. Another one goes silent.
    machine.shutdown().await;
    let report = json!({"worker_id": "web-2", "group": "web", "stopping": false});
    assert_eq!(
        ask(addr, "POST", "workers/heartbeat", "machines", report)
            .await
            .0,
        200
    );
    let silent = "web-2 does not report";
    until_open(addr, &[silent]).await;
    until_slack(&outside, &[down, "splunk works again", silent]).await;
    let states = |workers: &Value| -> Vec<(String, String)> {
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        let list = workers["workers"].as_array().unwrap().iter();
        list.map(|w| (text(&w["worker_id"]), text(&w["status"])))
            .collect()
    };
    let wanted = [("web-1", "stopped"), ("web-2", "stale")].map(|(a, b)| (a.into(), b.into()));
    let workers = ask(addr, "GET", "workers", "boss", Value::Null).await.1;
    assert_eq!(states(&workers), wanted);

    // After a restart the leader knows all of this, and tells nobody a second time.
    tokio::time::sleep(Duration::from_millis(5_500)).await;
    first.shutdown().await;
    let second = leader(&dir).await;
    let addr = second.addr;
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    until_open(addr, &[silent]).await;
    let workers = ask(addr, "GET", "workers", "boss", Value::Null).await.1;
    assert_eq!(states(&workers), wanted);
    assert_eq!(outside.slack().len(), 3);

    // It is gone for good, so someone removes it.
    let gone = "workers?id=web-2";
    assert_eq!(
        ask(addr, "DELETE", gone, "web-team", Value::Null).await.0,
        403
    );
    assert_eq!(ask(addr, "DELETE", gone, "boss", Value::Null).await.0, 200);
    until_slack(
        &outside,
        &[
            down,
            "splunk works again",
            silent,
            "web-2 removed from the list",
        ],
    )
    .await;
    assert_eq!(ask(addr, "DELETE", gone, "boss", Value::Null).await.0, 400);

    // The charts of the last day, also after the restart.
    for (key, path, status) in [
        ("boss", "history", 200),
        (
            "web-team",
            "history?range=30d&group=web&destination=splunk",
            200,
        ),
        ("web-team", "history?range=1y", 400),
        ("machines", "history", 403),
    ] {
        let answer = ask(addr, "GET", path, key, Value::Null).await;
        assert_eq!(answer.0, status, "{path}");
    }
    let told = outside.told.lock().unwrap().clone();
    assert!(told.iter().all(|(path, _)| path == "/slack"), "{told:?}");
    second.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}
