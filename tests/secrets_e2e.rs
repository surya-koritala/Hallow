//! Secrets that are kept in Vault: signing in with an app role, a password that changes while logs
//! are sent, and Vault being away.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use hallow::config::HallowConfig;
use hallow::control::secrets::SecretsConfig;
use hallow::server::{self, RunningServer};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

/// What a request asked for: path, one header, body.
type Asked = (String, String, String);

/// A web server that gives `answer` the wanted `header` of each request.
async fn serve(
    header: &'static str,
    answer: impl Fn(Asked) -> (u16, String) + Send + Sync + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let answer = Arc::clone(&answer);
            let service = service_fn(move |req: Request<Incoming>| {
                let answer = Arc::clone(&answer);
                async move {
                    let path = req.uri().path().to_owned();
                    let value = req.headers().get(header);
                    let value = value.map_or("", |v| v.to_str().unwrap()).to_owned();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let body = String::from_utf8_lossy(&body).into_owned();
                    let (status, text) = answer((path, value, body));
                    let mut resp = Response::new(Full::new(Bytes::from(text)));
                    *resp.status_mut() = StatusCode::from_u16(status).unwrap();
                    Ok::<_, Infallible>(resp)
                }
            });
            tokio::spawn(async move {
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[derive(Default)]
struct Vault {
    down: bool,
    logins: usize,
    /// The only token that works now.
    token: String,
    intake: &'static str,
    password: &'static str,
}

async fn vault() -> (SocketAddr, Arc<Mutex<Vault>>) {
    let state = Arc::new(Mutex::new(Vault {
        intake: "intake-one",
        password: "password-one",
        ..Default::default()
    }));
    let shared = Arc::clone(&state);
    let addr = serve("x-vault-token", move |(path, token, body)| {
        let mut vault = shared.lock().unwrap();
        if vault.down {
            return (503, String::new());
        }
        if path == "/v1/auth/hallow-roles/login" {
            if !body.contains(r#""role_id":"router""#) || !body.contains(r#""secret_id":"s\"1""#) {
                return (400, String::new());
            }
            vault.logins += 1;
            vault.token = format!("login-{}", vault.logins);
            let token = &vault.token;
            let auth = format!(r#"{{"client_token":"{token}","lease_duration":3600}}"#);
            return (200, format!(r#"{{"lease_duration":0,"auth":{auth}}}"#));
        }
        if path != "/v1/secret/data/hallow" || token.is_empty() || token != vault.token {
            return (403, String::new());
        }
        let (intake, password) = (vault.intake, vault.password);
        let data = format!(r#"{{"intake":"{intake}","password":"{password}"}}"#);
        (200, format!(r#"{{"data":{{"data":{data}}}}}"#))
    })
    .await;
    (addr, state)
}

fn settings(vault: SocketAddr, sink: SocketAddr) -> String {
    format!(
        r#"
[secrets]
vault_addr = "http://{vault}"
vault_auth_mount = "hallow-roles"
vault_role_id = "router"
vault_secret_id = 's"1'

[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1

[hot_export]
enabled = false

[logs]
enabled = false

[sources.http]
enabled = true
addr = "127.0.0.1:0"
bearer_token = "vault://secret/data/hallow#intake"

[destinations]
enabled = true

[[destinations.destinations]]
name = "sink"
kind = "webhook"
endpoint = "http://{sink}/"
signals = ["logs"]
auth_mode = "bearer"
token = "vault://secret/data/hallow#password"
batch_max_wait_ms = 20
max_retries = 0
circuit_breaker_cooldown_ms = 200
"#
    )
}

async fn send(server: &RunningServer, key: &str, text: &str) -> StatusCode {
    let addr = server.current_source_addrs().http_intake.unwrap();
    let client: Client<_, Full<Bytes>> = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::post(format!("http://{addr}/webhook"))
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(format!(r#"{{"message":"{text}"}}"#))))
        .unwrap();
    client.request(req).await.unwrap().status()
}

async fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..600 {
        if done() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(done(), "this did not happen in 30 seconds: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_password_and_an_outage_of_vault_lose_nothing() {
    let (vault_addr, vault) = vault().await;
    let accepted = Arc::new(Mutex::new("Bearer password-one"));
    let got = Arc::new(Mutex::new(String::new()));
    let (wanted, bodies) = (Arc::clone(&accepted), Arc::clone(&got));
    let sink = serve("authorization", move |(_, key, body)| {
        if key != *wanted.lock().unwrap() {
            return (401, String::new());
        }
        bodies.lock().unwrap().push_str(&body);
        (200, String::new())
    })
    .await;
    let arrived = |text: &str| got.lock().unwrap().matches(text).count();

    let raw = settings(vault_addr, sink);
    let cfg = HallowConfig::with_secrets(&raw, &SecretsConfig::default()).unwrap();
    assert_eq!(cfg.sources.http.bearer_token, "intake-one");
    assert_eq!(
        cfg.destinations.destinations[0].token, "vault://secret/data/hallow#password",
        "read when it is needed"
    );
    let server = server::start(cfg).await.unwrap();
    assert_eq!(send(&server, "wrong", "refused").await, 401);
    assert_eq!(send(&server, "intake-one", "log-before").await, 200);
    wait_for("the first log arrives", || arrived("log-before") == 1).await;
    // One for the settings, one for the destination, which then keeps its token.
    assert_eq!(vault.lock().unwrap().logins, 2);

    // The password changes everywhere, and Vault forgets who signed in.
    *accepted.lock().unwrap() = "Bearer password-two";
    {
        let mut vault = vault.lock().unwrap();
        vault.password = "password-two";
        vault.token = "none".to_owned();
    }
    for i in 0..20 {
        let text = format!("log-after-{i}.");
        assert_eq!(send(&server, "intake-one", &text).await, 200);
    }
    wait_for("the logs arrive with the new password", || {
        (0..20).all(|i| arrived(&format!("log-after-{i}.")) == 1)
    })
    .await;
    assert_eq!(vault.lock().unwrap().logins, 3);

    // Without Vault the settings cannot be read again, and nothing changes.
    vault.lock().unwrap().down = true;
    let error = server.reload_from_toml(&raw).unwrap_err();
    assert!(
        error.starts_with("cannot read vault://secret/data/hallow#intake: "),
        "{error}"
    );
    assert_eq!(send(&server, "intake-one", "log-without-vault").await, 200);
    wait_for("logs go on without Vault", || {
        arrived("log-without-vault") == 1
    })
    .await;

    // A new key for the senders counts from the next reload.
    {
        let mut vault = vault.lock().unwrap();
        vault.down = false;
        vault.intake = "intake-two";
    }
    server.reload_from_toml(&raw).unwrap();
    assert_eq!(send(&server, "intake-one", "refused").await, 401);
    assert_eq!(send(&server, "intake-two", "log-last").await, 200);
    wait_for("the last log arrives", || arrived("log-last") == 1).await;
    assert_eq!(arrived("refused"), 0);
    server.shutdown().await;
}

#[cfg(feature = "enterprise")]
#[tokio::test]
async fn the_leader_reads_its_secrets_from_vault() {
    let (addr, _vault) = vault().await;
    let dir = std::env::temp_dir().join(format!("hallow-leader-secrets-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("leader.toml");
    let text = |place: &str| {
        format!(
            r#"
signing_secret = "vault://secret/data/{place}#password"

[secrets]
vault_addr = "http://{addr}/"
vault_auth_mount = "/hallow-roles/"
vault_role_id = "router"
vault_secret_id = 's"1'
"#
        )
    };
    let load = async |text: String| {
        std::fs::write(&path, text).unwrap();
        let path = path.clone();
        // (the stand-in for Vault answers in this runtime)
        tokio::task::spawn_blocking(move || {
            hallow::enterprise::fleet::LeaderConfig::from_file(&path)
        })
        .await
        .unwrap()
    };
    let cfg = load(text("hallow")).await.unwrap();
    assert_eq!(cfg.signing_secret, "password-one");
    let error = load(text("other")).await.unwrap_err();
    assert_eq!(
        error,
        "cannot read vault://secret/data/other#password: Vault returned HTTP 403 Forbidden"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
