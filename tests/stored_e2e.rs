//! A destination that only gets new logs gets the others from the archive when somebody asks, for
//! example a tool with an alert.

#![cfg(feature = "enterprise")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::enterprise::auth::{AuthConfig, Role, TokenRule};
use hallow::enterprise::fleet::{LeaderConfig, start_leader};
use hallow::server::{self, RunningServer};
use hallow::tls::build_http_client;
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

async fn call(
    addr: SocketAddr,
    method: Method,
    path: &str,
    key: &str,
    body: Value,
) -> (u16, Value) {
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(match body {
            Value::String(text) => text,
            body => body.to_string(),
        })));
    let resp = http.request(req.unwrap()).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body).into_owned();
    let answer = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, answer)
}

/// The logs that a tool got.
#[derive(Clone, Default)]
struct Tool(Arc<Mutex<Vec<Value>>>);

impl Tool {
    async fn start() -> (Self, SocketAddr) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tool = Self::default();
        let got = tool.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let got = got.clone();
                let answer = service_fn(move |req: Request<Incoming>| {
                    let got = got.clone();
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let logs: Vec<Value> = serde_json::from_slice(&body).unwrap();
                        got.0.lock().unwrap().extend(logs);
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                    }
                });
                tokio::spawn(async move {
                    let http = hyper::server::conn::http1::Builder::new();
                    let _ = http.serve_connection(TokioIo::new(stream), answer).await;
                });
            }
        });
        (tool, addr)
    }

    /// Wait for `count` logs and take them.
    async fn take(&self, count: usize) -> Vec<Value> {
        for _ in 0..200 {
            if self.0.lock().unwrap().len() >= count {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // (and there are no more)
        tokio::time::sleep(Duration::from_millis(300)).await;
        let got = std::mem::take(&mut *self.0.lock().unwrap());
        assert_eq!(got.len(), count, "{got:?}");
        got
    }
}

fn settings(tool: SocketAddr, dir: &Path, more: &str) -> String {
    let dir = dir.display();
    format!(
        r#"
pii.enabled = true
hot_export.enabled = false
cold_tap = {{ enabled = true, destination = 'file://{dir}/archive', spool_dir = '{dir}/spool', flush_interval = "2s" }}
sources.http = {{ enabled = true, addr = "127.0.0.1:0" }}

[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
admin_auth_token = "key"

[destinations]
enabled = true
routes = [
    {{ name = "audit", match_service = "audit", targets = ["tool"], final_route = true }},
    {{ name = "rest", targets = ["tool"], only_new = true }},
]
destinations = [
    {{ name = "tool", kind = "webhook", endpoint = "http://{tool}" }},
    {{ name = "metrics", kind = "webhook", endpoint = "http://{tool}", signals = ["metrics"] }},
]

[pipelines]
enabled = true
routes = [
    {{ name = "health", filter = 'service == "health"', pipeline = "drop" }},
    {{ name = "all", filter = "true", pipeline = "mark" }},
]
pipelines = [
    {{ name = "drop", steps = [{{ type = "drop_event" }}] }},
    {{ name = "mark", steps = [{{ type = "set", field = "team", value = "shop" }}] }},
]
{more}
"#
    )
}

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hallow-stored-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

async fn send(machine: &RunningServer, service: &str, level: &str, texts: Vec<String>) {
    let log =
        |text| json!({ "service": service, "status": level, "message": text, "hostname": "h1" });
    let logs: Vec<Value> = texts.into_iter().map(log).collect();
    let intake = machine.source_addrs.http_intake.unwrap();
    let (status, _) = call(intake, Method::POST, "/api/v2/logs", "", json!(logs)).await;
    assert!(status < 300);
}

/// Wait until logs can be held back, which is after the first file is stored.
async fn until_safe(machine: &RunningServer) {
    for _ in 0..200 {
        let of = call(
            machine.admin_addr,
            Method::GET,
            "/api/v1/patterns",
            "key",
            Value::Null,
        );
        if of.await.1["machines_safe"] == 1 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the archive does not work");
}

fn orders(from: usize, to: usize) -> Vec<String> {
    let order = |number| format!("order {number} of amy@example.com is paid");
    (from..to).map(order).collect()
}

fn texts(logs: &[Value]) -> Vec<&str> {
    let mut texts: Vec<&str> = logs
        .iter()
        .map(|log| log["body"].as_str().or(log["message"].as_str()).unwrap())
        .collect();
    texts.sort_unstable();
    texts
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_logs_that_were_held_back_come_when_asked() {
    let dir = folder("one");
    let (tool, to) = Tool::start().await;
    let cfg = HallowConfig::from_toml_str(&settings(to, &dir, "")).unwrap();
    let machine = server::start(cfg).await.unwrap();
    send(&machine, "shop", "info", vec!["hello".to_owned()]).await;
    until_safe(&machine).await;

    send(&machine, "shop", "info", orders(0, 25)).await;
    send(
        &machine,
        "shop",
        "error",
        vec!["no connection".to_owned(); 3],
    )
    .await;
    send(
        &machine,
        "audit",
        "info",
        vec!["amy signed in".to_owned(); 4],
    )
    .await;
    send(&machine, "health", "info", vec!["ok".to_owned(); 5]).await;
    // hello, the first and the tenth order, all errors, and all of audit
    let at_first = tool.take(1 + 2 + 3 + 4).await;
    let ask = async |query: &str| {
        let path = format!("/api/v1/stored/send{query}");
        call(machine.admin_addr, Method::POST, &path, "key", Value::Null).await
    };

    // The newest are not in a file yet when it asks.
    let (status, done) = ask("?destination=tool&last=15m").await;
    assert_eq!(
        (status, done),
        (
            200,
            json!({ "sent": 25, "already_sent": 8, "failed": 0, "unreadable": 0, "limit_reached": false })
        )
    );
    let got = tool.take(25).await;
    let mut expected: Vec<String> = orders(0, 25)
        .iter()
        .map(|text| text.replace("amy@example.com", "[REDACTED:EMAIL]"))
        .collect();
    expected.sort_unstable();
    assert_eq!(texts(&got), expected);
    // They look like those that were sent at once.
    let first_order = |logs: &[Value]| {
        logs.iter()
            .find(|log| texts(std::slice::from_ref(log))[0].starts_with("order 0 "))
            .cloned()
    };
    assert_eq!(first_order(&got), first_order(&at_first));
    assert!(first_order(&got).unwrap().to_string().contains("\"shop\""));

    // An alert that fires again gets what is new since then.
    assert_eq!(ask("?destination=tool&last=15m").await.1["sent"], 0);
    send(&machine, "shop", "info", orders(100, 105)).await;
    assert_eq!(ask("?destination=tool&last=30m").await.1["sent"], 5);
    let got = tool.take(5).await;
    assert!(texts(&got).iter().all(|text| text.starts_with("order 10")));

    // Another question is not the same alert.
    let (_, done) = ask("?destination=tool&service=sh*&text=order+1%5B0-9%5D+").await;
    assert_eq!(
        (&done["sent"], &done["limit_reached"]),
        (&json!(10), &json!(false))
    );
    tool.take(10).await;
    let (_, done) = ask("?destination=tool&all=true&limit=3").await;
    assert_eq!(
        (&done["sent"], &done["limit_reached"]),
        (&json!(3), &json!(true))
    );
    tool.take(3).await;
    let (_, done) = ask("?destination=tool&all=true&min_severity=17").await;
    assert_eq!(
        (&done["sent"], &done["already_sent"]),
        (&json!(3), &json!(0))
    );
    tool.take(3).await;

    // One that wants only some of them gets the others when it asks again, and none twice.
    let mut got = Vec::new();
    for (sent, is_cut) in [(12, true), (12, true), (6, false), (0, false)] {
        let (_, done) = ask("?destination=tool&text=order&limit=12").await;
        assert_eq!(
            (&done["sent"], &done["limit_reached"]),
            (&json!(sent), &json!(is_cut))
        );
        got.extend(tool.take(sent).await);
    }
    expected.extend(
        orders(100, 105)
            .iter()
            .map(|text| text.replace("amy@example.com", "[REDACTED:EMAIL]")),
    );
    expected.sort_unstable();
    assert_eq!(texts(&got), expected);

    // What is left of a file comes the next time, also when its first logs are too old by then.
    // (an hour has files of its own, so they are only older when that is in the same hour)
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
    let age = if now.as_secs() % 3_600 > 100 { 90 } else { 0 };
    let record = |number: u64| {
        let age = if number < 3 { age * 1_000_000_000 } else { 0 };
        json!({
            "timeUnixNano": (now.as_nanos() - age).to_string(),
            "body": { "stringValue": format!("late order {number}") },
        })
    };
    let records: Vec<Value> = (0..6).map(record).collect();
    let logs = json!({ "resourceLogs": [{
        "resource": { "attributes": [
            { "key": "service.name", "value": { "stringValue": "shop" } },
        ] },
        "scopeLogs": [{ "logRecords": records }],
    }] });
    let sent = call(machine.http_addr, Method::POST, "/v1/logs", "", logs).await;
    assert!(sent.0 < 300, "{}", sent.1);
    tool.take(1).await;
    let mut got = Vec::new();
    for (query, count) in [("last=1h&limit=2", 2), ("last=45s", 4), ("last=45s", 0)] {
        let (_, done) = ask(&format!("?destination=tool&text=late&{query}")).await;
        assert_eq!(done["sent"], count, "{query}: {done}");
        got.extend(tool.take(count).await);
    }
    let expected: Vec<String> = (0..6).map(|n| format!("late order {n}")).collect();
    assert_eq!(texts(&got), expected);
    // A file that was sent is still known after somebody asked for a shorter time.
    for (query, count) in [("last=1h", 6), ("last=1ms", 0), ("last=1h", 0)] {
        let (_, done) = ask(&format!("?destination=tool&text=late+orde&{query}")).await;
        assert_eq!(done["sent"], count, "{query}: {done}");
        tool.take(count).await;
    }
    // Who asks for a longer time later gets the older ones too, and none twice.
    let mut got = Vec::new();
    for query in ["last=45s", "last=1h", "last=1h"] {
        let (_, done) = ask(&format!(
            "?destination=tool&text=late+order+%5B0-9%5D&{query}"
        ))
        .await;
        let count = done["sent"].as_u64().unwrap();
        got.extend(tool.take(usize::try_from(count).unwrap()).await);
    }
    assert_eq!(texts(&got), expected);

    for (query, what) in [
        ("", "destination"),
        ("?destination=other", "other"),
        ("?destination=metrics", "does not take logs"),
        ("?destination=tool&servce=shop", "servce"),
        ("?destination=tool&last=soon", "soon"),
        ("?destination=tool&text=%5B", "regex"),
    ] {
        let (status, answer) = ask(query).await;
        assert!(answer.to_string().contains(what), "{query}: {answer}");
        assert_eq!(status, 400, "{query}");
    }
    let path = "/api/v1/stored/send?destination=tool";
    for (method, key, status) in [(Method::GET, "key", 405), (Method::POST, "wrong", 401)] {
        let answer = call(machine.admin_addr, method, path, key, Value::Null).await;
        assert_eq!(answer.0, status);
    }
    machine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_what_a_destination_did_not_get_is_sent() {
    let dir = folder("change");
    let (tool, to) = Tool::start().await;
    let only_new = settings(to, &dir, "");
    let everything = only_new.replace(", only_new = true", "");
    assert_ne!(only_new, everything);
    let cfg = HallowConfig::from_toml_str(&everything).unwrap();
    let machine = server::start(cfg).await.unwrap();
    let reload = async |settings: &str| {
        let settings = Value::String(settings.to_owned());
        let done = call(
            machine.admin_addr,
            Method::POST,
            "/-/reload",
            "key",
            settings,
        );
        assert_eq!(done.await.0, 200);
    };
    let ask = async |query: &str| {
        let path = format!("/api/v1/stored/send?destination={query}");
        let (status, done) =
            call(machine.admin_addr, Method::POST, &path, "key", Value::Null).await;
        assert_eq!(status, 200, "{done}");
        (
            done["sent"].as_u64().unwrap(),
            done["already_sent"].as_u64().unwrap(),
        )
    };

    // It got all logs until the settings changed.
    send(&machine, "shop", "info", orders(0, 12)).await;
    tool.take(12).await;
    assert_eq!(ask("tool").await, (0, 12));
    reload(&only_new).await;
    until_safe(&machine).await;
    send(&machine, "shop", "info", orders(20, 45)).await;
    tool.take(2).await;
    assert_eq!(ask("tool").await, (25, 0));
    tool.take(25).await;
    assert_eq!(ask("tool&service=shop").await, (25, 12));
    tool.take(25).await;

    // The logs that were held back are still missing when nothing is held back any more.
    reload(&everything).await;
    assert_eq!(ask("tool&service=sho*").await, (25, 12));
    tool.take(25).await;

    // A new destination has nothing of what came before it.
    let other = format!(
        r#"destinations = [
    {{ name = "other", kind = "webhook", endpoint = "http://{to}" }},"#
    );
    let both = only_new
        .replace("destinations = [", &other)
        .replace(r#"targets = ["tool"]"#, r#"targets = ["tool", "other"]"#);
    reload(&both).await;
    assert_eq!(ask("other").await, (37, 0));
    tool.take(37).await;
    machine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_asks_all_machines_of_a_group() {
    let dir = folder("group");
    let (tool, to) = Tool::start().await;
    let rule = |name: &str, role, group: &str| TokenRule {
        subject: name.to_owned(),
        token: format!("key-{name}"),
        role,
        groups: vec![group.to_owned()],
        ..Default::default()
    };
    let leader = LeaderConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        auth: AuthConfig {
            tokens: vec![
                rule("alerts", Role::Operator, "web"),
                rule("other", Role::Operator, "pay"),
                rule("reader", Role::Viewer, "web"),
                rule("machines", Role::Machine, "*"),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let leader = start_leader(leader).await.unwrap();
    let mut machines = Vec::new();
    // (all of them store in one place, like in one bucket)
    for name in ["web-1", "web-2"] {
        let more = format!(
            r#"
[control_plane]
enabled = true
leader_url = "http://{}"
worker_group = "web"
worker_id = "{name}"
auth_token = "key-machines"
heartbeat_interval_ms = 100
"#,
            leader.addr
        );
        let mut cfg = HallowConfig::from_toml_str(&settings(to, &dir, &more)).unwrap();
        cfg.cold_tap.spool_dir = dir.join(name).display().to_string();
        let machine = server::start(cfg).await.unwrap();
        send(&machine, "shop", "info", vec!["hello".to_owned()]).await;
        until_safe(&machine).await;
        send(&machine, "shop", "info", orders(0, 20)).await;
        machines.push(machine);
    }
    tool.take(2 * 3).await;

    let ask = async |query: &str, key: &str| {
        let path = format!("/api/v1/stored/send?destination=tool{query}");
        call(leader.addr, Method::POST, &path, key, Value::Null).await
    };
    let mut done = ask("&group=web", "key-alerts").await;
    for _ in 0..200 {
        if done.1["machines"] == 2 {
            break;
        }
        assert_eq!(done.0, 400, "{done:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        done = ask("&group=web", "key-alerts").await;
    }
    let all = json!({
        "sent": 40, "already_sent": 2, "failed": 0, "unreadable": 0, "limit_reached": false,
        "machines": 2, "answered": 2, "running": 0,
    });
    assert_eq!(done, (200, all));
    tool.take(40).await;
    // Each machine sends its part of the limit.
    let (_, done) = ask("&worker=web-2&all=true&limit=8", "key-alerts").await;
    assert_eq!((&done["sent"], &done["machines"]), (&json!(8), &json!(1)));
    let (_, done) = ask("&all=true&limit=8", "key-alerts").await;
    assert_eq!(
        (&done["sent"], &done["limit_reached"]),
        (&json!(8), &json!(true))
    );
    tool.take(16).await;

    assert_eq!(ask("", "key-reader").await.0, 403);
    assert_eq!(ask("", "key-other").await.0, 400);
    assert_eq!(ask("&group=pay", "key-alerts").await.0, 400);
    for machine in machines {
        machine.shutdown().await;
    }
    leader.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
