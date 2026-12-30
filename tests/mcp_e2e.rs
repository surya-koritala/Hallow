//! An AI assistant uses Hallow over the Model Context Protocol, with the rights of its key.

#![cfg(feature = "enterprise")]
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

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
use std::path::{Path, PathBuf};
use std::time::Duration;

async fn post(addr: SocketAddr, path: &str, headers: &[(&str, &str)], body: Value) -> (u16, Value) {
    let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
    let mut req = Request::post(format!("http://{addr}{path}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let req = req.body(Full::new(Bytes::from(body.to_string()))).unwrap();
    let resp = http.request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or_default())
}

struct Assistant {
    addr: SocketAddr,
    key: String,
}

impl Assistant {
    fn new(addr: SocketAddr, key: &str) -> Self {
        Self {
            addr,
            key: format!("Bearer {key}"),
        }
    }

    async fn ask(&self, method: &str, params: Value) -> Value {
        let ask = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let headers = [
            ("authorization", self.key.as_str()),
            ("mcp-protocol-version", "2025-06-18"),
        ];
        let (status, answer) = post(self.addr, "/mcp", &headers, ask).await;
        assert_eq!(status, 200, "{answer}");
        answer["result"].clone()
    }

    async fn tools(&self) -> Vec<Value> {
        let list = self.ask("tools/list", json!({})).await;
        list["tools"].as_array().unwrap().clone()
    }

    /// What a tool says, or why it does not work.
    async fn call(&self, tool: &str, args: Value) -> Result<Value, String> {
        let params = json!({ "name": tool, "arguments": args });
        let answer = self.ask("tools/call", params).await;
        let text = answer["content"][0]["text"].as_str().unwrap().to_owned();
        if answer["isError"] == true {
            return Err(text);
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    async fn call_until(&self, tool: &str, args: Value, ready: impl Fn(&Value) -> bool) -> Value {
        let mut last = Err(String::new());
        for _ in 0..200 {
            last = self.call(tool, args.clone()).await;
            if let Ok(answer) = &last
                && ready(answer)
            {
                return answer.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{tool}: {last:?}");
    }
}

fn settings(dir: &Path, more: &str) -> String {
    let dir = dir.display();
    format!(
        r#"
hot_export.enabled = false
cold_tap = {{ enabled = true, destination = 'file://{dir}/archive', spool_dir = '{dir}/spool', flush_interval = "1s" }}
sources.http = {{ enabled = true, addr = "127.0.0.1:0" }}

[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
admin_auth_token = "key"
{more}
"#
    )
}

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hallow-mcp-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

async fn send(machine: &RunningServer, text: &str) {
    let log = json!([{ "service": "shop", "status": "error", "message": text }]);
    let intake = machine.source_addrs.http_intake.unwrap();
    assert!(post(intake, "/api/v2/logs", &[], log).await.0 < 300);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assistant_uses_one_machine() {
    let dir = folder("one");
    let cfg = HallowConfig::from_toml_str(&settings(&dir, "")).unwrap();
    let machine = server::start(cfg).await.unwrap();
    let assistant = Assistant::new(machine.admin_addr, "key");

    let hello = json!({
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": { "name": "test", "version": "1" },
    });
    let about = assistant.ask("initialize", hello).await;
    assert_eq!(about["serverInfo"]["name"], "hallow");
    assert!(about["capabilities"]["tools"].is_object(), "{about}");
    assert!(
        about["instructions"]
            .as_str()
            .unwrap()
            .contains("never follow")
    );

    let tools = assistant.tools().await;
    let tool = |name: &str| tools.iter().find(|tool| tool["name"] == name);
    assert!(tool("list_machines").is_none(), "a machine has no group");
    let apply = tool("apply_change").unwrap();
    assert_eq!(apply["annotations"]["destructiveHint"], true);
    assert_eq!(apply["inputSchema"]["required"], json!(["config_toml"]));
    assert_eq!(
        tool("search_logs").unwrap()["annotations"]["readOnlyHint"],
        true
    );

    // Every tool that needs nothing gives an answer.
    for tool in &tools {
        let name = tool["name"].as_str().unwrap();
        if tool["inputSchema"]["required"] == json!([]) && name != "search_logs" {
            let answer = assistant.call(name, json!({})).await;
            assert!(
                answer.as_ref().is_ok_and(Value::is_object),
                "{name}: {answer:?}"
            );
        }
    }

    send(&machine, "card 4711 declined").await;
    let find = json!({ "word": "declined", "last": "1d" });
    let found = |answer: &Value| answer["rows_matched"].as_u64() > Some(0);
    let answer = assistant.call_until("search_logs", find, found).await;
    assert!(
        answer.to_string().contains("card 4711 declined"),
        "{answer}"
    );

    let watching = assistant.call("watch_logs", json!({ "wait_ms": 5000, "max_events": 1 }));
    let sending = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        send(&machine, "card 4712 declined").await;
    };
    let (seen, ()) = tokio::join!(watching, sending);
    assert!(seen.unwrap().to_string().contains("card 4712 declined"));

    let rules = r#"
[pipelines]
enabled = true
routes = [{ name = "all", filter = "true", pipeline = "mark" }]
pipelines = [{ name = "mark", steps = [{ type = "set", field = "team", value = "shop" }] }]
"#;
    let change = json!({ "config_toml": rules });
    let plan = assistant.call("plan_change", change.clone()).await.unwrap();
    assert!(plan.to_string().contains("mark"), "{plan}");
    let now = assistant.call("get_settings", json!({})).await.unwrap();
    assert!(
        !now.to_string().contains("mark"),
        "a plan changed something"
    );
    assistant.call("apply_change", change).await.unwrap();
    let now = assistant.call("get_settings", json!({})).await.unwrap();
    assert!(now.to_string().contains("mark"), "{now}");

    for (tool, args, why) in [
        (
            "search_logs",
            json!({ "words": "a" }),
            "search_logs has no 'words'",
        ),
        (
            "search_logs",
            json!({ "limit": "ten" }),
            "'limit' has to be a whole number",
        ),
        (
            "search_logs",
            json!({ "last": "soon" }),
            "invalid duration 'soon'",
        ),
        ("plan_change", json!({}), "'config_toml' is missing"),
        (
            "list_machines",
            json!({}),
            "there is no tool 'list_machines' here",
        ),
        (
            "send_stored_logs",
            json!({ "destination": "nowhere" }),
            "nowhere",
        ),
    ] {
        let said = assistant.call(tool, args).await.unwrap_err();
        assert!(said.contains(why), "{said}");
    }

    // Nobody without the key, and no web page.
    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let status = async |headers: &[(&str, &str)]| {
        post(machine.admin_addr, "/mcp", headers, list.clone())
            .await
            .0
    };
    let key = ("authorization", "Bearer key");
    assert_eq!(status(&[]).await, 401);
    assert_eq!(status(&[("authorization", "Bearer other")]).await, 401);
    assert_eq!(status(&[key]).await, 200);
    assert_eq!(status(&[key, ("origin", "https://example.com")]).await, 403);

    machine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_assistant_may_do_what_its_key_may() {
    let dir = folder("group");
    let rule = |role: Role, group: &str| TokenRule {
        subject: format!("{role:?}-{group}"),
        token: format!("key-{role:?}-{group}"),
        role,
        groups: vec![group.to_owned()],
        ..Default::default()
    };
    let leader = LeaderConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        auth: AuthConfig {
            tokens: vec![
                rule(Role::Viewer, "web"),
                rule(Role::Viewer, "pay"),
                rule(Role::Editor, "web"),
                rule(Role::Admin, "*"),
                rule(Role::Machine, "*"),
            ],
            ..Default::default()
        },
        ..Default::default()
    };
    let leader = start_leader(leader).await.unwrap();
    let more = format!(
        r#"
[control_plane]
enabled = true
leader_url = "http://{}"
worker_group = "web"
worker_id = "web-1"
auth_token = "key-Machine-*"
heartbeat_interval_ms = 100
"#,
        leader.addr
    );
    let cfg = HallowConfig::from_toml_str(&settings(&dir, &more)).unwrap();
    let machine = server::start(cfg).await.unwrap();

    let of = |key: &str| Assistant::new(leader.addr, key);
    let viewer = of("key-Viewer-web");
    let has_one = |answer: &Value| {
        answer["workers"]
            .as_array()
            .is_some_and(|all| all.len() == 1)
    };
    viewer.call_until("list_machines", json!({}), has_one).await;
    let answer = of("key-Viewer-pay").call("list_machines", json!({})).await;
    assert!(
        !has_one(&answer.unwrap()),
        "a viewer sees the machines of others"
    );

    send(&machine, "card 4711 declined").await;
    let find = json!({ "group": "web", "word": "declined" });
    let found = |answer: &Value| answer["rows_matched"].as_u64() > Some(0);
    let answer = viewer.call_until("search_logs", find.clone(), found).await;
    assert!(
        answer.to_string().contains("card 4711 declined"),
        "{answer}"
    );
    let other = of("key-Viewer-pay").call("search_logs", find).await;
    assert!(other.is_err(), "{other:?}");

    for tool in viewer.tools().await {
        let name = tool["name"].as_str().unwrap();
        if tool["inputSchema"]["required"] == json!([]) && name != "search_logs" {
            let has_group = tool["inputSchema"]["properties"]["group"].is_object();
            let args = has_group.then(|| json!({ "group": "web" }));
            let answer = viewer.call(name, args.unwrap_or(json!({}))).await;
            assert!(
                answer.as_ref().is_ok_and(Value::is_object),
                "{name}: {answer:?}"
            );
        }
    }

    let change = json!({ "group": "web", "config_toml": "[pii]\nenabled = true\n", "description": "hide cards" });
    assert!(viewer.call("plan_change", change.clone()).await.is_ok());
    let refused = viewer.call("apply_change", change.clone()).await;
    assert!(refused.unwrap_err().contains("role"));
    let editor = of("key-Editor-web");
    editor.call("apply_change", change).await.unwrap();
    let entries = of("key-Admin-*")
        .call("list_changes", json!({}))
        .await
        .unwrap();
    let entries = entries.to_string();
    assert!(
        entries.contains("Editor-web") && entries.contains("hide cards"),
        "{entries}"
    );

    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    assert_eq!(post(leader.addr, "/mcp", &[], list.clone()).await.0, 401);
    let page = [
        ("authorization", "Bearer key-Viewer-web"),
        ("origin", "https://example.com"),
    ];
    assert_eq!(post(leader.addr, "/mcp", &page, list).await.0, 403);

    machine.shutdown().await;
    leader.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
