//! The console shows which kinds of logs come most, once a destination gets only new ones.

#![cfg(feature = "enterprise")]
#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::enterprise::auth::{AuthConfig, Role, TokenRule};
use hallow::enterprise::fleet::{LeaderConfig, start_leader};
use hallow::server::{self, RunningServer};
use hallow::tls::build_http_client;
use http::Request;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

async fn call(addr: SocketAddr, path: &str, key: &str, body: Value) -> Value {
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let method = if body.is_null() { "GET" } else { "POST" };
    let req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("authorization", format!("Bearer {key}"))
        .body(Full::new(Bytes::from(body.to_string())));
    let resp = http.request(req.unwrap()).await.unwrap();
    assert!(resp.status().is_success(), "{path}: {}", resp.status());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap_or(Value::Null)
}

async fn machine(leader: SocketAddr, dir: &Path, name: &str, group: &str) -> RunningServer {
    let dir = dir.join(name);
    let dir = dir.display();
    let settings = format!(
        r#"
pii.enabled = true
log_types.enabled = true
hot_export.enabled = false
cold_tap = {{ enabled = true, destination = 'file://{dir}/archive', spool_dir = '{dir}/spool', flush_interval = "100ms" }}
sources.http = {{ enabled = true, addr = "127.0.0.1:0" }}

[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
admin_auth_token = "key"

[destinations]
enabled = true
routes = [{{ name = "r", targets = ["out"], only_new = true }}]
destinations = [{{ name = "out", kind = "webhook", endpoint = "http://127.0.0.1:1" }}]

[control_plane]
enabled = true
leader_url = "http://{leader}"
worker_group = "{group}"
worker_id = "{name}"
auth_token = "key-machines"
heartbeat_interval_ms = 100
"#
    );
    let cfg = HallowConfig::from_toml_str(&settings).unwrap();
    server::start(cfg).await.unwrap()
}

/// The rows of an answer: the text, how many logs came and were sent, and on how many machines.
fn rows(answer: &Value) -> Vec<(&str, u64, u64, u64)> {
    let number = |row: &Value, name: &str| row[name].as_u64().unwrap();
    let rows = answer["patterns"].as_array().unwrap().iter();
    rows.map(|row| {
        let text = row["text"].as_str().unwrap();
        let [logs, sent, machines] = ["logs", "sent", "machines"].map(|name| number(row, name));
        (text, logs, sent, machines)
    })
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_most_common_logs_of_all_machines() {
    let dir = std::env::temp_dir().join(format!("hallow-patterns-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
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
        rule("machines", Role::Machine, &["*"]),
    ];
    let leader = LeaderConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        auth: AuthConfig {
            tokens,
            ..Default::default()
        },
        ..Default::default()
    };
    let leader = start_leader(leader).await.unwrap();
    let at = leader.addr;

    for (name, group) in [("web-1", "web"), ("web-2", "web"), ("pay-1", "pay")] {
        let machine = machine(at, &dir, name, group).await;
        let send = async |texts: Vec<String>| {
            let log = |text| json!({ "service": "shop", "message": text });
            let logs: Vec<Value> = texts.into_iter().map(log).collect();
            let intake = machine.source_addrs.http_intake.unwrap();
            call(intake, "/api/v2/logs", "", json!(logs)).await;
        };
        let patterns = || call(machine.admin_addr, "/api/v1/patterns", "key", Value::Null);
        // Everything is sent until the first file is stored.
        let before = patterns().await;
        let state = |answer: &Value| {
            let names = ["machines", "machines_on", "machines_safe"];
            names.map(|name| answer[name].as_u64().unwrap())
        };
        assert_eq!((state(&before), rows(&before)), ([1, 1, 0], vec![]));
        send(vec!["hello".to_owned()]).await;
        for _ in 0..200 {
            if state(&patterns().await) == [1, 1, 1] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let order = |number| format!("order {number} of amy@example.com is paid");
        send((0..20).map(order).collect()).await;
        send(vec!["bye".to_owned()]).await;
        let mut now = patterns().await;
        for _ in 0..200 {
            // (logs of one batch may be counted by several threads)
            if rows(&now).iter().map(|row| row.1).sum::<u64>() == 21 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            now = patterns().await;
        }
        let [(text, 20, 2, 1), ("bye", 1, 1, 1)] = rows(&now)[..] else {
            panic!("{now}");
        };
        assert!(
            text.starts_with("order 0 of ") && !text.contains("amy@"),
            "{text}"
        );
        let own = call(
            machine.admin_addr,
            "/api/v1/destinations",
            "key",
            Value::Null,
        )
        .await;
        assert_eq!(own["destinations"][0]["held_back"], 18, "{own}");
        assert_eq!(
            own["groups"],
            json!([{ "name": "", "machines": 1, "keep_all": 1 }])
        );
        // (the last report says it all)
        machine.shutdown().await;
    }

    let ask = async |path: &str, key: &str| call(at, path, key, Value::Null).await;
    for (key, group, machines) in [
        ("key-boss", "", 3),
        ("key-boss", "pay", 1),
        ("key-web-team", "", 2),
        ("key-web-team", "pay", 0),
    ] {
        let of = ask(&format!("/api/v1/patterns?group={group}"), key).await;
        assert_eq!(of["machines_on"], machines, "{of}");
        let counts: Vec<_> = rows(&of)
            .into_iter()
            .map(|row| (row.1, row.2, row.3))
            .collect();
        let expected = [
            (20 * machines, 2 * machines, machines),
            (machines, machines, machines),
        ];
        assert_eq!(counts, expected[..if machines > 0 { 2 } else { 0 }], "{of}");
        let of = ask(&format!("/api/v1/log-types?group={group}"), key).await;
        let logs = (&of["machines_on"], &of["unknown"], &of["types"]);
        let expected = (&json!(machines), &json!(22 * machines), &json!([]));
        assert_eq!(logs, expected, "{of}");
    }
    let to = ask("/api/v1/destinations", "key-web-team").await;
    assert_eq!(
        to["groups"],
        json!([{ "name": "web", "machines": 2, "keep_all": 2 }])
    );
    let held_back: Vec<_> = to["destinations"].as_array().unwrap().iter().collect();
    assert!(held_back.iter().all(|to| to["held_back"] == 18), "{to}");
    let overview = ask("/api/v1/overview", "key-boss").await;
    assert_eq!(overview["logs_held_back"], 54, "{overview}");
    assert_eq!(overview["events_removed"], 54, "{overview}");
    leader.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
