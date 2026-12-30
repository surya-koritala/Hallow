//! People watch the logs of all their machines on the leader. The machines open the line for that, so
//! the leader needs no way in to them.

#![cfg(feature = "enterprise")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::enterprise::auth::{AuthConfig, Role, TokenRule};
use hallow::enterprise::fleet::{LeaderConfig, RunningLeader, start_leader};
use hallow::server::{self, RunningServer};
use hallow::tls::build_http_client;
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

async fn ask(
    addr: SocketAddr,
    method: Method,
    path: &str,
    key: &str,
    body: Value,
) -> Response<Incoming> {
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::from(body.to_string())));
    http.request(req.unwrap()).await.unwrap()
}

async fn get(addr: SocketAddr, path: &str, key: &str) -> (u16, Value) {
    let resp = ask(addr, Method::GET, path, key, Value::Null).await;
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

/// A live stream: the name and the data of each event.
struct Live {
    body: Incoming,
    rest: String,
}

impl Live {
    async fn open(leader: SocketAddr, query: &str, key: &str) -> Self {
        let path = format!("/api/v1/capture/stream?{query}");
        let resp = ask(leader, Method::GET, &path, key, Value::Null).await;
        assert_eq!(resp.status(), 200);
        Self {
            body: resp.into_body(),
            rest: String::new(),
        }
    }

    /// The next event with this name.
    async fn next(&mut self, wanted: &str) -> Value {
        let read = async {
            loop {
                while let Some((event, rest)) = self.rest.split_once("\n\n") {
                    let name = event.lines().find_map(|line| line.strip_prefix("event: "));
                    let data = event.lines().find_map(|line| line.strip_prefix("data: "));
                    let found = (name == Some(wanted)).then(|| data.unwrap().to_owned());
                    self.rest = rest.into();
                    if let Some(data) = found {
                        return serde_json::from_str(&data).unwrap();
                    }
                }
                let frame = self.body.frame().await.unwrap().unwrap();
                self.rest
                    .push_str(std::str::from_utf8(frame.data_ref().unwrap()).unwrap());
            }
        };
        let read = tokio::time::timeout(Duration::from_secs(10), read).await;
        read.expect(wanted)
    }
}

async fn until(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(check(), "never happened: {what}");
}

async fn leader(addr: SocketAddr) -> RunningLeader {
    let rule = |name: &str, role, groups: &[&str]| TokenRule {
        subject: name.to_owned(),
        token: format!("key-{name}"),
        role,
        groups: groups.iter().map(|&group| group.to_owned()).collect(),
        ..Default::default()
    };
    let tokens = vec![
        rule("boss", Role::Admin, &["*"]),
        rule("web-team", Role::Viewer, &["web"]),
        rule("web-machines", Role::Machine, &["web"]),
        rule("pay-machines", Role::Machine, &["payments"]),
    ];
    let cfg = LeaderConfig {
        bind_addr: addr,
        auth: AuthConfig {
            tokens,
            ..Default::default()
        },
        ..Default::default()
    };
    start_leader(cfg).await.unwrap()
}

async fn machine(leader: SocketAddr, name: &str, group: &str, key: &str) -> RunningServer {
    let settings = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
admin_auth_token = "only-on-this-machine"

[hot_export]
enabled = false

[pii]
enabled = true

[sources.http]
enabled = true
addr = "127.0.0.1:0"

[destinations]
enabled = true

[[destinations.destinations]]
name = "nowhere"
kind = "webhook"
endpoint = "http://127.0.0.1:1"

[control_plane]
enabled = true
leader_url = "http://{leader}"
worker_group = "{group}"
worker_id = "{name}"
auth_token = "{key}"
heartbeat_interval_ms = 100
"#
    );
    let cfg = HallowConfig::from_toml_str(&settings).unwrap();
    server::start(cfg).await.unwrap()
}

async fn send_log(machine: &RunningServer, text: &str) {
    let log = json!([{ "service": "shop", "message": text, "buyer": "amy@example.com" }]);
    let addr = machine.source_addrs.http_intake.unwrap();
    let resp = ask(addr, Method::POST, "/api/v2/logs", "", log).await;
    assert!(resp.status().is_success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn people_watch_the_machines_of_their_teams() {
    let running = leader("127.0.0.1:0".parse().unwrap()).await;
    let addr = running.addr;
    let web = machine(addr, "web-1", "web", "key-web-machines").await;
    let pay = machine(addr, "pay-1", "payments", "key-pay-machines").await;
    // (its key is for another group, so it does not get in)
    let lost = machine(addr, "lost-1", "web", "key-pay-machines").await;

    // Everything of all machines, with the machine and without personal data.
    let mut all = Live::open(addr, "service=shop", "key-boss").await;
    let mut machines = all.next("machines").await;
    while machines != json!({ "running": 2, "watched": 2 }) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        all = Live::open(addr, "service=shop", "key-boss").await;
        machines = all.next("machines").await;
    }
    let mut team = Live::open(addr, "", "key-web-team").await;
    let of_team = team.next("machines").await;
    assert_eq!(of_team, json!({ "running": 1, "watched": 1 }));
    let mut not_theirs = Live::open(addr, "group=payments", "key-web-team").await;
    assert_eq!(not_theirs.next("machines").await["running"], 0);
    until("both are watched", || {
        web.capture.watcher_count() == 2 && pay.capture.watcher_count() == 1
    })
    .await;

    for (machine, id, group) in [(&pay, "pay-1", "payments"), (&web, "web-1", "web")] {
        send_log(machine, "card 4111 1111 1111 1111 refused").await;
        let event = all.next("telemetry").await;
        assert_eq!(
            (&event["worker"], &event["group"]),
            (&json!(id), &json!(group))
        );
        let text = event.to_string();
        assert!(text.contains("refused") && text.contains("buyer"), "{text}");
        assert!(!text.contains("4111") && !text.contains("amy@"), "{text}");
    }
    let rate = all.next("rate").await;
    assert!(rate["came_in"].is_u64() && rate["more"].is_boolean() && rate["worker"].is_string());
    // The team saw only its own machine, and watching does not slow it down.
    assert_eq!(team.next("telemetry").await["worker"], "web-1");
    assert_eq!(web.metrics.direct_path_active.load(Ordering::Relaxed), 1);

    let of = |events: &Value| -> Vec<String> {
        let events = events["events"].as_array().unwrap().iter();
        events
            .map(|e| e["worker"].as_str().unwrap().to_owned())
            .collect()
    };
    let (_, recent) = get(addr, "/api/v1/capture", "key-boss").await;
    assert_eq!(of(&recent).len(), 2);
    let (_, recent) = get(addr, "/api/v1/capture?max_events=9", "key-web-team").await;
    assert_eq!(of(&recent), ["web-1"]);

    // The rules preview takes the live logs of the group that it is for.
    let preview = json!({ "config_toml": "", "use_captured": true, "group": "payments" });
    let answer = ask(addr, Method::POST, "/api/v1/preview", "key-boss", preview);
    let (answer, ()) = tokio::join!(answer, async {
        until("the preview listens", || pay.capture.watcher_count() == 2).await;
        send_log(&pay, "for the preview").await;
        send_log(&web, "for nobody").await;
    });
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8_lossy(&body).into_owned();
    assert!(
        body.contains("for the preview") && !body.contains("for nobody"),
        "{body}"
    );

    // Who watched is in the log of changes.
    let (_, audit) = get(addr, "/api/v1/audit", "key-boss").await;
    assert!(audit.to_string().contains("logs.watch"), "{audit}");

    // Nobody else gets a line.
    let connect = |query: &str| format!("/api/v1/workers/connect?{query}");
    for (query, key, expected) in [
        ("worker=web-1&group=web", "key-nobody", 401),
        ("worker=web-1&group=web", "key-web-team", 403),
        ("worker=pay-1&group=payments", "key-web-machines", 403),
        ("worker=pay-1&group=web", "key-web-machines", 403),
        ("worker=lost-1&group=web", "key-web-machines", 409),
        ("worker=web-1", "key-web-machines", 400),
        // (this one may, but it has to ask for a line)
        ("worker=web-1&group=web", "key-web-machines", 426),
    ] {
        assert_eq!(
            get(addr, &connect(query), key).await.0,
            expected,
            "{query} {key}"
        );
    }

    // When everybody left, the machines do no work for it.
    drop((all, team, not_theirs));
    until("nobody watches", || {
        web.capture.watcher_count() + pay.capture.watcher_count() == 0
    })
    .await;

    // A leader that comes back has its lines again.
    running.shutdown().await;
    let running = leader(addr).await;
    let mut seen = false;
    for _ in 0..100 {
        let mut live = Live::open(addr, "group=web", "key-boss").await;
        if live.next("machines").await["watched"] == 1 {
            until("it is watched again", || web.capture.watcher_count() > 0).await;
            send_log(&web, "after the restart").await;
            let event = live.next("telemetry").await;
            assert_eq!(event["body"], "after the restart");
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen);

    for machine in [web, pay, lost] {
        machine.shutdown().await;
    }
    running.shutdown().await;
}
