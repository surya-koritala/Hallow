//! Changing settings while Hallow runs: look first, then send. On one machine with its file, and
//! from a leader to a machine that has settings of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::{ClientTlsConfig, HallowConfig};
use hallow::server::{self, RunningServer};
use hallow::tls::{HallowHttpClient, build_http_client};
use http::{Method, Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde_json::{Value, json};
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

struct Api {
    http: HallowHttpClient,
    base: String,
    token: Option<&'static str>,
}

impl Api {
    fn new(addr: SocketAddr, token: Option<&'static str>) -> Self {
        Self {
            http: build_http_client(&ClientTlsConfig::default(), false).unwrap(),
            base: format!("http://{addr}"),
            token,
        }
    }

    async fn ask(&self, method: Method, path: &str, body: Value) -> (u16, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base));
        if let Some(token) = self.token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let body = Full::new(Bytes::from(body.to_string()));
        let resp = self.http.request(req.body(body).unwrap()).await.unwrap();
        let status = resp.status().as_u16();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    async fn settings(&self, query: &str) -> Value {
        let path = format!("/api/v1/config/settings{query}");
        let (status, body) = self.ask(Method::GET, &path, Value::Null).await;
        assert_eq!(status, 200, "{body}");
        body
    }

    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.ask(Method::POST, &format!("/api/v1/config/{path}"), body)
            .await
    }
}

type Got = Arc<Mutex<Vec<(String, String, String)>>>;

/// A destination that writes down path, authorization and body.
async fn sink() -> (SocketAddr, Got) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let got = Got::default();
    let all = Arc::clone(&got);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let got = Arc::clone(&all);
            let service = service_fn(move |req: Request<Incoming>| {
                let got = Arc::clone(&got);
                async move {
                    let path = req.uri().path().to_owned();
                    let auth = req.headers().get("authorization");
                    let auth = auth.map_or("", |v| v.to_str().unwrap()).to_owned();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let body = String::from_utf8_lossy(&body).into_owned();
                    got.lock().unwrap().push((path, auth, body));
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                }
            });
            tokio::spawn(async move {
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, got)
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

fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hallow-changes-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

const BASE: &str = r#"# Kept by hand
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1

[hot_export]
enabled = false

[pii]
enabled = true # the law says so

[sources.http]
enabled = true
addr = "127.0.0.1:0"
"#;

fn destination(name: &str, sink: SocketAddr) -> String {
    format!(
        "\n[destinations]\nenabled = true\n\n[[destinations.destinations]]\nname = \"{name}\"\n\
         kind = \"webhook\"\nendpoint = \"http://{sink}/{name}\"\nauth_mode = \"bearer\"\n\
         token = \"key-of-{name}\"\nbatch_max_wait_ms = 20\n"
    )
}

async fn start(file: &Path) -> RunningServer {
    let cfg = HallowConfig::from_file(file).unwrap();
    server::start_with_config_path(cfg, Some(file.to_owned()))
        .await
        .unwrap()
}

async fn send_log(server: &RunningServer, text: &str) {
    let api = Api::new(server.source_addrs.http_intake.unwrap(), None);
    let (status, _) = api
        .ask(
            Method::POST,
            "/api/v2/logs",
            json!([{ "service": "shop", "message": text }]),
        )
        .await;
    assert!(status < 300, "{status}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_settings_make_the_file() {
    let dir = folder("first");
    let file = dir.join("not/there/hallow.toml");
    let cfg = HallowConfig::from_toml_str(BASE).unwrap();
    let server = server::start_with_config_path(cfg, Some(file.clone()))
        .await
        .unwrap();
    let api = Api::new(server.admin_addr, None);
    let now = api.settings("").await;
    assert_eq!(
        (&now["config_toml"], &now["can_save"]),
        (&json!(""), &json!(true))
    );

    for (step, level) in ["debug", "warn"].into_iter().enumerate() {
        let settings = format!("[logging]\nlevel = \"{level}\"\n");
        let change = json!({
            "config_toml": settings, "mode": "replace", "based_on": step + 1, "save": true
        });
        let (status, done) = api.post("apply", change).await;
        assert_eq!((status, &done["saved"]), (200, &json!(true)), "{done}");
        assert_eq!(fs::read_to_string(&file).unwrap(), settings);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    server.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_machine_and_its_file() {
    let dir = folder("one");
    let file = dir.join("hallow.toml");
    let (sink, got) = sink().await;
    let first = format!("{BASE}{}", destination("one", sink));
    fs::write(&file, &first).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let server = start(&file).await;
    let api = Api::new(server.admin_addr, None);

    let now = api.settings("").await;
    assert_eq!(now["version"], 1);
    assert_eq!(now["can_save"], true);
    assert_eq!(now["path"], file.display().to_string());
    let shown = now["config_toml"].as_str().unwrap().to_owned();
    assert_eq!(shown, first.replace("key-of-one", "(hidden)"));

    // Looking changes nothing.
    let two = destination("two", sink);
    let add = json!({ "config_toml": two, "based_on": 1 });
    let (status, plan) = api.post("plan", add.clone()).await;
    assert_eq!(status, 200, "{plan}");
    assert_eq!(plan["changes"].as_array().unwrap().len(), 1);
    assert_eq!(plan["changes"][0]["what"], "Destination two");
    assert!(!plan.to_string().contains("key-of-"), "{plan}");
    assert_eq!(api.settings("").await, now);

    // Add to a text that someone is writing.
    let onto = format!("{shown}\n[sampling]\nkeep_errors = true\n");
    let draft = json!({ "pack": "pci-hipaa-pii", "onto": onto });
    let (status, plan) = api.post("plan", draft.clone()).await;
    let text = plan["config_toml"].as_str().unwrap();
    assert_eq!(status, 200, "{plan}");
    assert!(text.contains("keep_errors = true") && text.contains("[[pipelines.routes]]"));
    assert!(text.contains("token = \"(hidden)\""));
    assert_eq!(api.post("apply", draft).await.0, 400);

    // Send it, and save it.
    let mut add = add;
    add["save"] = json!(true);
    let (status, done) = api.post("apply", add.clone()).await;
    assert_eq!((status, &done["saved"]), (200, &json!(true)), "{done}");
    assert_eq!(done["config"]["destinations_count"], 2);
    let saved = fs::read_to_string(&file).unwrap();
    assert!(saved.starts_with(&first), "{saved}");
    assert!(saved.contains("key-of-two"));
    assert_eq!(
        fs::read_to_string(dir.join("hallow.toml.previous")).unwrap(),
        first
    );
    assert!(!dir.join("hallow.toml.new").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o640);
    }

    // Someone who looked before that has to look again.
    let (status, answer) = api.post("apply", add).await;
    assert_eq!(status, 409, "{answer}");

    // Send all settings back as they were shown: the hidden key is kept, and "two" goes away.
    let (status, done) = api
        .post(
            "apply",
            json!({ "config_toml": shown, "mode": "replace", "based_on": 2, "save": true }),
        )
        .await;
    assert_eq!(status, 200, "{done}");
    assert_eq!(done["config"]["destinations_count"], 1);
    assert_eq!(fs::read_to_string(&file).unwrap(), first);
    send_log(&server, "after two changes").await;
    until("the log arrives", || {
        let got = got.lock().unwrap();
        got.iter().any(|(path, auth, body)| {
            path == "/one" && auth == "Bearer key-of-one" && body.contains("after two changes")
        })
    })
    .await;

    // A part that was in the settings and is not any more goes back to its default.
    let without = shown.replace("[pii]\nenabled = true # the law says so\n", "");
    let sent = json!({ "config_toml": without, "mode": "replace" });
    let (_, done) = api.post("apply", sent).await;
    assert_eq!(done["config"]["pii_enabled"], false, "{done}");

    // What needs a restart is said.
    let ports = json!({ "config_toml": "[ingress]\nengine_shards = 2\n" });
    let (_, plan) = api.post("plan", ports).await;
    let warning = plan["warnings"][0].as_str().unwrap();
    assert!(warning.contains("restarting Hallow"), "{plan}");

    // Changes that someone made in the file are not lost.
    let by_hand = first.replace("# Kept by hand", "# Changed by hand");
    fs::write(&file, &by_hand).unwrap();
    let sent = json!({ "pack": "pci-hipaa-pii", "save": true });
    let (status, done) = api.post("apply", sent).await;
    assert_eq!((status, &done["saved"]), (200, &json!(false)), "{done}");
    assert!(done["save_error"].as_str().unwrap().contains("Reload it"));
    assert_eq!(fs::read_to_string(&file).unwrap(), by_hand);
    server.reload_from_file().unwrap();
    let now = api.settings("").await;
    assert!(
        now["config_toml"]
            .as_str()
            .unwrap()
            .starts_with("# Changed by hand")
    );

    for wrong in [
        json!({ "config_toml": "" }),
        json!({ "config_toml": "[pii" }),
        json!({ "config_toml": "[pii]\nenabled = 3" }),
        json!({ "config_toml": "[nope]\na = 1" }),
        json!({ "config": "[pii]" }),
    ] {
        let (status, answer) = api.post("apply", wrong.clone()).await;
        assert_eq!(status, 400, "{wrong}: {answer}");
    }
    assert_eq!(api.settings("").await, now);
    server.shutdown().await;
    fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "enterprise")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_and_a_machine_with_its_own_settings() {
    use hallow::enterprise::auth::{AuthConfig, Role, TokenRule};
    use hallow::enterprise::fleet::{LeaderConfig, start_leader};

    let person = |token: &str, role| TokenRule {
        subject: token.to_owned(),
        token: token.to_owned(),
        role,
        groups: vec!["*".to_owned()],
        ..Default::default()
    };
    let leader = start_leader(LeaderConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        auth: AuthConfig {
            tokens: vec![
                person("editor", Role::Editor),
                person("viewer", Role::Viewer),
                person("machine", Role::Machine),
            ],
            ..Default::default()
        },
        ..Default::default()
    })
    .await
    .unwrap();

    let dir = folder("leader");
    let file = dir.join("hallow.toml");
    let (sink, _) = sink().await;
    let own = format!(
        "{BASE}{}\n[control_plane]\nenabled = true\nleader_url = \"http://{}\"\n\
         auth_token = \"machine\"\nheartbeat_interval_ms = 100\n",
        destination("own", sink),
        leader.addr
    );
    fs::write(&file, own).unwrap();
    let server = start(&file).await;
    let machine = Api::new(server.admin_addr, None);
    let agent = Arc::clone(server.worker_agent.as_ref().unwrap());
    let has = |version: u64| {
        let agent = Arc::clone(&agent);
        move || {
            agent
                .applied_version
                .load(std::sync::atomic::Ordering::Acquire)
                == version
        }
    };
    let config = || async {
        machine
            .ask(Method::GET, "/api/v1/config", Value::Null)
            .await
            .1
    };

    let sends_to = || async {
        let (_, all) = machine
            .ask(Method::GET, "/api/v1/destinations", Value::Null)
            .await;
        let all = all["destinations"].as_array().unwrap().clone();
        let mut names: Vec<String> = all
            .iter()
            .map(|d| d["name"].as_str().unwrap().to_owned())
            .collect();
        names.sort();
        names
    };

    let editor = Api::new(leader.addr, Some("editor"));
    let viewer = Api::new(leader.addr, Some("viewer"));
    for _ in 0..100 {
        if editor.settings("").await["machines"] == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let now = editor.settings("").await;
    assert_eq!((&now["version"], &now["machines"]), (&json!(0), &json!(1)));

    // The first change from the leader leaves the other settings of the machine alone.
    let sampling = json!({ "config_toml": "[sampling]\nkeep_errors = true\n", "mode": "add" });
    let (status, plan) = viewer.post("plan", sampling.clone()).await;
    assert_eq!((status, &plan["machines"]), (200, &json!(1)), "{plan}");
    assert_eq!(plan["warnings"], json!([]));
    let (status, _) = viewer.post("apply", sampling.clone()).await;
    assert_eq!(status, 403, "a viewer can look, but not send");
    let (status, done) = editor.post("apply", sampling.clone()).await;
    assert_eq!((status, &done["version"]), (200, &json!(1)), "{done}");
    until("version 1", has(1)).await;
    let running = config().await;
    assert_eq!(running["pii_enabled"], true, "{running}");
    assert_eq!(running["destinations_count"], 1);
    assert!(server.source_addrs.http_intake.is_some());

    // Once more is not a new version.
    let (_, done) = editor.post("apply", sampling).await;
    assert_eq!(
        (&done["unchanged"], &done["version"]),
        (&json!(true), &json!(1))
    );

    let pii = json!({ "config_toml": "[pii]\nenabled = false\n", "mode": "add" });
    let (_, plan) = viewer.post("plan", pii).await;
    let warnings = plan["warnings"].to_string();
    assert!(
        warnings.contains("Machines have [pii] in their own files too."),
        "{plan}"
    );

    // A machine keeps its own destinations next to those of the leader.
    let central = json!({
        "config_toml": destination("central", sink), "mode": "add", "based_on": 1,
        "description": "One place for all",
    });
    let (_, plan) = editor.post("plan", central.clone()).await;
    let kept = plan["kept"][0].as_str().unwrap();
    assert!(kept.contains("keep sending to own too"), "{plan}");
    let (status, done) = editor.post("apply", central.clone()).await;
    assert_eq!((status, &done["version"]), (200, &json!(2)), "{done}");
    until("version 2", has(2)).await;
    assert_eq!(sends_to().await, ["central", "own"]);
    let (status, answer) = editor.post("apply", central).await;
    assert_eq!(status, 409, "{answer}");

    // A pack for some of the machines first. The rest of the settings stays.
    let pack = json!({ "pack": "nginx-envoy-access", "service": "web", "canary_pct": 1 });
    let mut pack_add = pack.clone();
    pack_add["mode"] = json!("add");
    let (_, done) = editor.post("apply", pack_add).await;
    let trial = (
        &done["active_version"],
        &done["canary_version"],
        &done["canary_pct"],
    );
    assert_eq!(trial, (&json!(2), &json!(3), &json!(1)), "{done}");
    let (_, plan) = editor.post("plan", pack).await;
    let warnings = plan["warnings"].to_string();
    assert!(
        warnings.contains("Version 3 is on 1% of the machines"),
        "{plan}"
    );
    let (_, versions) = viewer
        .ask(Method::GET, "/api/v1/groups/default/bundles", Value::Null)
        .await;
    let last = versions["bundles"][2]["config_toml"].as_str().unwrap();
    assert!(last.contains("name = \"central\"") && last.contains("http-access-trim"));
    assert!(last.contains("(hidden)") && !last.contains("key-of-central"));

    // Back to a version from before.
    let back = json!({ "version": 1, "based_on": 2 });
    let (_, plan) = viewer.post("plan", back.clone()).await;
    let changes = plan["changes"].as_array().unwrap();
    assert!(
        changes
            .iter()
            .any(|c| c["kind"] == "removed" && c["what"] == "Destination central"),
        "{plan}"
    );
    let (_, done) = editor.post("apply", back).await;
    assert_eq!(
        (&done["version"], &done["active_version"]),
        (&json!(1), &json!(1)),
        "{done}"
    );
    until("version 1 again", has(1)).await;
    assert_eq!(editor.post("plan", json!({ "version": 9 })).await.0, 404);
    let (_, done) = editor.post("apply", json!({ "version": 2 })).await;
    assert_eq!(done["active_version"], 2);
    until("version 2 again", has(2)).await;

    // The leader can stop a destination that is in the machine's own file.
    let stop = "[[destinations.destinations]]\nname = \"own\"\nenabled = false\n";
    let stop = json!({ "config_toml": stop, "mode": "add" });
    let (_, plan) = editor.post("plan", stop.clone()).await;
    let warning = plan["warnings"][0].as_str().unwrap();
    assert!(
        warning.contains("own in their own files. This stops it"),
        "{plan}"
    );
    let (_, done) = editor.post("apply", stop).await;
    let stopped = done["version"].as_u64().unwrap();
    until("own stopped", has(stopped)).await;
    assert_eq!(sends_to().await, ["central"]);
    for (api, group) in [(&machine, ""), (&viewer, "default")] {
        let (_, all) = api
            .ask(Method::GET, "/api/v1/destinations", Value::Null)
            .await;
        let stopped = &all["stopped"][0];
        assert_eq!(
            (&stopped["name"], &stopped["group"]),
            (&json!("own"), &json!(group)),
            "{all}"
        );
    }

    // Parts that only a machine's own file can change, groups that do not exist, and typos.
    let (_, plan) = editor
        .post(
            "plan",
            json!({ "mode": "add", "config_toml": "[ingress]\nengine_shards = 4\n" }),
        )
        .await;
    assert!(
        plan["warnings"]
            .to_string()
            .contains("[ingress] is only read from"),
        "{plan}"
    );
    let (status, _) = editor
        .ask(
            Method::GET,
            "/api/v1/config/settings?group=nope",
            Value::Null,
        )
        .await;
    assert_eq!(status, 404);
    for wrong in [
        json!({ "config_toml": "[pii]\nenabled = true", "canary": 10 }),
        json!({ "config_toml": "[pii]\nenabled = true", "canary_pct": 1000 }),
        json!({ "config_toml": "\n" }),
    ] {
        let (status, answer) = editor.post("apply", wrong.clone()).await;
        assert_eq!(status, 400, "{wrong}: {answer}");
    }
    let deploy = json!({ "version": 1, "canary": 5 });
    let (status, _) = editor
        .ask(Method::POST, "/api/v1/groups/default/deploy", deploy)
        .await;
    assert_eq!(status, 400);
    assert_eq!(editor.settings("").await["version"], stopped);

    server.shutdown().await;
    fs::remove_dir_all(&dir).unwrap();
}
