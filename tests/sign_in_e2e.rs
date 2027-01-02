//! Signing in, end to end over HTTP: the first start, people and teams, machine keys, a restart, an
//! upgrade, two leaders with one failing, and a company login server.

#![cfg(feature = "enterprise")]
#![allow(
    clippy::decimal_bitwise_operands,
    clippy::similar_names,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use bytes::Bytes;
use hallow::config::ClientTlsConfig;
use hallow::control::{base64url_decode, base64url_encode, percent_decode};
use hallow::enterprise::accounts::Accounts;
use hallow::enterprise::auth::{AuthConfig, Role, TokenRule};
use hallow::enterprise::fleet::{LeaderConfig, RunningLeader, start_leader};
use hallow::enterprise::ha::LeaderHaConfig;
use hallow::enterprise::oidc::{CompanyRole, OidcConfig};
use hallow::enterprise::saml::SamlConfig;
use hallow::sources::collectors::encode_base64;
use hallow::tls::{HallowHttpClient, build_http_client};
use http::header::{COOKIE, LOCATION, SET_COOKIE};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair,
};
use samael::prelude::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

const LOCAL: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0);

/// One browser or script: keeps its cookies like a browser does.
struct Caller {
    http: HallowHttpClient,
    base: String,
    cookies: HashMap<String, String>,
    token: Option<String>,
    /// Sends the header that only the console can send.
    console: bool,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Caller {
    fn new(addr: SocketAddr) -> Self {
        Self {
            http: build_http_client(&ClientTlsConfig::default(), false).unwrap(),
            base: format!("http://{addr}"),
            cookies: HashMap::new(),
            token: None,
            console: true,
        }
    }

    fn with_token(addr: SocketAddr, token: &str) -> Self {
        Self {
            token: Some(token.to_owned()),
            console: false,
            ..Self::new(addr)
        }
    }

    async fn ask(&mut self, method: Method, path: &str, body: Value) -> Answer {
        let url = if path.starts_with("http") {
            path.to_owned()
        } else {
            format!("{}{path}", self.base)
        };
        let mut req = Request::builder().method(method).uri(url);
        if self.console {
            req = req.header("x-hallow-console", "1");
        }
        if let Some(ref token) = self.token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        if !self.cookies.is_empty() {
            let all: Vec<String> = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            req = req.header(COOKIE, all.join("; "));
        }
        let body = match body {
            Value::Null => Bytes::new(),
            Value::String(form) => Bytes::from(form),
            json => Bytes::from(json.to_string()),
        };
        let resp = self
            .http
            .request(req.body(Full::new(body)).unwrap())
            .await
            .unwrap();
        let (head, body) = resp.into_parts();
        for set in head.headers.get_all(SET_COOKIE) {
            let text = set.to_str().unwrap();
            // The console reads the reason a company login failed.
            let readable = text.starts_with("hallow_sign_in_error=");
            assert_ne!(text.contains("HttpOnly"), readable);
            // A SAML login server sends people back from its own site, so that one is different.
            let from_saml = text.starts_with("hallow_saml=");
            assert_ne!(text.contains("SameSite=Lax"), from_saml);
            let (name, value) = text.split(';').next().unwrap().split_once('=').unwrap();
            if value.is_empty() {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let raw = body.collect().await.unwrap().to_bytes();
        Answer {
            status: head.status,
            headers: head.headers,
            body: serde_json::from_slice(&raw)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&raw).into_owned())),
        }
    }

    async fn get(&mut self, path: &str) -> Answer {
        self.ask(Method::GET, path, Value::Null).await
    }

    async fn post(&mut self, path: &str, body: Value) -> Answer {
        self.ask(Method::POST, path, body).await
    }

    async fn sign_in(&mut self, name: &str, password: &str) -> Answer {
        let body = json!({"name": name, "password": password});
        self.post("/api/v1/auth/login", body).await
    }
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hallow-sign-in-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path) -> LeaderConfig {
    LeaderConfig {
        bind_addr: LOCAL,
        data_dir: Some(dir.to_owned()),
        ..LeaderConfig::default()
    }
}

/// Every setting in the example file exists and is written correctly.
#[test]
fn the_example_settings_are_valid() {
    let text = include_str!("../deploy/leader.example.toml");
    let setting = |line: &str| {
        let name = line.split(" = ").next().unwrap();
        line.starts_with('[') || (line.contains(" = ") && !name.contains(' '))
    };
    let lines = text.lines().map(|l| l.strip_prefix("# ").unwrap_or(l));
    let all: Vec<&str> = lines.filter(|l| setting(l)).collect();
    let cfg: LeaderConfig = toml::from_str(&all.join("\n")).unwrap();
    assert_eq!(cfg.auth.oidc.roles.len(), 2);
    assert_eq!(cfg.auth.oidc.roles[1].role, Role::Editor);
    assert_eq!(cfg.auth.saml.roles.len(), 1);
    assert_eq!(cfg.secrets.vault_role, "hallow");
    assert!(cfg.ha.enabled && cfg.server_tls.enabled);
}

/// The password in the text the leader prints at its first start.
fn first_password(leader: &RunningLeader) -> String {
    let text = leader.first_admin.as_deref().unwrap();
    text.lines()
        .map(str::trim)
        .find(|l| l.len() == 23 && l.matches('-').count() == 3)
        .unwrap()
        .to_owned()
}

fn heartbeat(worker: &str, group: &str) -> Value {
    json!({"worker_id": worker, "group": group, "hallow_version": "0.29.0"})
}

const NEW_PASSWORD: &str = "a much better password";

/// Sign in for the first time and choose a password.
async fn admin_of(leader: &RunningLeader) -> Caller {
    let mut admin = Caller::new(leader.addr);
    let first = first_password(leader);
    let answer = admin.sign_in("admin", &first).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["must_change"], json!(true));
    // Nothing works until the printed password is replaced.
    let answer = admin.get("/api/v1/groups").await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    let options = admin.get("/api/v1/auth/options").await;
    assert_eq!(options.body["must_change"], json!(true));
    let answer = admin
        .post(
            "/api/v1/auth/password",
            json!({"current": first, "new": NEW_PASSWORD}),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(admin.get("/api/v1/groups").await.status, StatusCode::OK);
    admin
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn first_start_people_teams_and_keys() {
    let dir = temp_dir("first");
    let leader = start_leader(config(&dir)).await.unwrap();

    // Nobody gets in without signing in, not even to read.
    let mut stranger = Caller::new(leader.addr);
    for path in [
        "/api/v1/groups",
        "/api/v1/workers",
        "/api/v1/audit",
        "/api/v1/users",
    ] {
        assert_eq!(stranger.get(path).await.status, StatusCode::UNAUTHORIZED);
    }
    let beat = stranger
        .post("/api/v1/workers/heartbeat", heartbeat("w0", "default"))
        .await;
    assert_eq!(beat.status, StatusCode::UNAUTHORIZED);
    let options = stranger.get("/api/v1/auth/options").await;
    assert_eq!(options.body["password"], json!(true));
    assert_eq!(options.body["signed_in"], Value::Null);
    let wrong = stranger.sign_in("admin", "not the password").await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(stranger.cookies.is_empty());

    let mut admin = admin_of(&leader).await;
    let who = admin.get("/api/v1/whoami").await;
    assert_eq!(who.body["subject"], json!("admin"));

    // Another site can make the browser send the cookie, but not the console's header.
    admin.console = false;
    let forged = admin.post("/api/v1/groups", json!({"name": "evil"})).await;
    assert_eq!(forged.status, StatusCode::FORBIDDEN);
    admin.console = true;
    for group in ["web", "payments"] {
        let made = admin.post("/api/v1/groups", json!({"name": group})).await;
        assert_eq!(made.status, StatusCode::CREATED);
    }

    // A person who may only look at the team web.
    let new = json!({"name": "ana@example.com", "role": "viewer", "groups": ["web"]});
    let made = admin.post("/api/v1/users", new.clone()).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let first = made.body["password"].as_str().unwrap().to_owned();
    assert_eq!(
        admin.post("/api/v1/users", new).await.status,
        StatusCode::BAD_REQUEST
    );
    let typo = json!({"name": "bo", "rolle": "admin"});
    let answer = admin.post("/api/v1/users", typo).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer.body["error"].as_str().unwrap().contains("rolle"));

    // A key for the machines of the team web.
    let answer = admin
        .post(
            "/api/v1/keys",
            json!({"name": "web machines", "role": "machine", "groups": ["web"]}),
        )
        .await;
    assert_eq!(answer.status, StatusCode::CREATED);
    let key = answer.body["key"].as_str().unwrap().to_owned();
    let mut machine = Caller::with_token(leader.addr, &key);
    let beat = "/api/v1/workers/heartbeat";
    let ok = machine.post(beat, heartbeat("web-1", "web")).await;
    assert_eq!(ok.status, StatusCode::OK);
    let other_team = machine.post(beat, heartbeat("pay-1", "payments")).await;
    assert_eq!(other_team.status, StatusCode::FORBIDDEN);
    for path in ["/api/v1/workers", "/api/v1/groups", "/api/v1/users"] {
        assert_eq!(machine.get(path).await.status, StatusCode::FORBIDDEN);
    }
    // The key does not open the console.
    let mut thief = Caller::new(leader.addr);
    let answer = thief
        .post("/api/v1/auth/login", json!({"token": key}))
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);

    // Settings: the machine of the team gets them, others do not.
    let mut all = Caller::with_token(leader.addr, "");
    all.token = {
        let answer = admin
            .post("/api/v1/keys", json!({"name": "all", "role": "machine"}))
            .await;
        Some(answer.body["key"].as_str().unwrap().to_owned())
    };
    let ok = all.post(beat, heartbeat("pay-1", "payments")).await;
    assert_eq!(ok.status, StatusCode::OK);
    // A key of one team cannot take over a machine of another.
    let steal = machine.post(beat, heartbeat("pay-1", "web")).await;
    assert_eq!(steal.status, StatusCode::FORBIDDEN);
    for group in ["web", "payments"] {
        let sent = json!({"group": group, "config_toml": "[pii]\nenabled = true\n"});
        let answer = admin.post("/api/v1/config/apply", sent).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
    let get = |g: &str| format!("/api/v1/bundles/{g}/1");
    assert_eq!(machine.get(&get("web")).await.status, StatusCode::OK);
    assert_eq!(
        machine.get(&get("payments")).await.status,
        StatusCode::FORBIDDEN
    );

    // Ana sees her team only, and can change nothing.
    let mut ana = Caller::new(leader.addr);
    ana.sign_in("ana@example.com", &first).await;
    let answer = ana
        .post(
            "/api/v1/auth/password",
            json!({"current": first, "new": NEW_PASSWORD}),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    for path in ["/api/v1/groups", "/api/v1/workers"] {
        let seen = ana.get(path).await.body.to_string();
        assert!(seen.contains("web") && !seen.contains("pay"), "{seen}");
        let seen = admin.get(path).await.body.to_string();
        assert!(seen.contains("web") && seen.contains("pay"), "{seen}");
    }
    assert_eq!(
        ana.get("/api/v1/overview").await.body["workers_total"],
        json!(1)
    );
    let log = ana.get("/api/v1/audit").await.body.to_string();
    assert!(log.contains("web:v1") && !log.contains("payments"), "{log}");
    assert_eq!(
        ana.get("/api/v1/groups/payments/bundles").await.status,
        StatusCode::FORBIDDEN
    );
    let sent = json!({"group": "web", "config_toml": ""});
    let answer = ana.post("/api/v1/config/apply", sent).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(
        answer.body["error"]
            .as_str()
            .unwrap()
            .contains("this needs the role editor")
    );

    // A new role counts at once, without signing in again.
    let change = json!({"name": "ana@example.com", "role": "editor"});
    let answer = admin.ask(Method::PATCH, "/api/v1/users", change).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let sent = json!({"group": "web", "config_toml": "[pii]\nenabled = false\n"});
    let answer = ana.post("/api/v1/config/apply", sent).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // Everything survives a restart: sessions, people and keys.
    leader.shutdown().await;
    let mut cfg = config(&dir);
    cfg.signing_secret = "set later".to_owned();
    let leader = start_leader(cfg).await.unwrap();
    assert!(leader.first_admin.is_none());
    for caller in [&mut admin, &mut ana, &mut machine] {
        caller.base = format!("http://{}", leader.addr);
    }
    // Settings from before there was a signing secret are signed too.
    let headers = machine.get(&get("web")).await.headers;
    assert_eq!(headers["x-hallow-signature"].len(), 64);
    assert_eq!(admin.get("/api/v1/users").await.status, StatusCode::OK);
    let ok = machine.post(beat, heartbeat("web-1", "web")).await;
    assert_eq!(ok.status, StatusCode::OK);

    // Someone leaves, and a key is removed: both stop at once.
    assert_eq!(ana.get("/api/v1/workers").await.status, StatusCode::OK);
    let gone = "/api/v1/users?name=ana%40example.com";
    let answer = admin.ask(Method::DELETE, gone, Value::Null).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        ana.get("/api/v1/workers").await.status,
        StatusCode::UNAUTHORIZED
    );
    let keys = admin.get("/api/v1/keys").await.body;
    let web = keys["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == json!("web machines"))
        .unwrap();
    assert!(web["last_used_ns"].as_u64().unwrap() > 0);
    let gone = format!("/api/v1/keys?id={}", web["id"].as_str().unwrap());
    let answer = admin.ask(Method::DELETE, &gone, Value::Null).await;
    assert_eq!(answer.status, StatusCode::OK);
    let answer = machine.post(beat, heartbeat("web-1", "web")).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    // The change log has it all, also what was refused, and no password.
    let log = admin.get("/api/v1/audit?limit=1000").await.body;
    assert_eq!(log["valid"], json!(true));
    let log = log.to_string();
    for part in [
        "auth.sign_in",
        "wrong name or password",
        "user.add",
        "user.change",
        "user.remove",
        "key.add",
        "key.remove",
        "refused",
        "POST /api/v1/config/apply",
    ] {
        assert!(log.contains(part), "not in the change log: {part}");
    }
    assert!(!log.contains(NEW_PASSWORD) && !log.contains(&key));

    let old = admin.cookies.clone();
    let out = admin.post("/api/v1/auth/logout", Value::Null).await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(admin.cookies.is_empty());
    admin.cookies = old;
    assert_eq!(
        admin.get("/api/v1/users").await.status,
        StatusCode::UNAUTHORIZED
    );
    leader.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_keeps_machines_connected_until_an_admin_asks_for_keys() {
    let dir = temp_dir("upgrade");
    // What an older leader without sign-in left behind.
    let before = LeaderConfig {
        auth: AuthConfig::no_sign_in(),
        ..config(&dir)
    };
    let leader = start_leader(before).await.unwrap();
    let mut anyone = Caller::new(leader.addr);
    let sent = json!({"config_toml": "[pii]\nenabled = true\n"});
    let answer = anyone.post("/api/v1/config/apply", sent).await;
    assert_eq!(answer.status, StatusCode::OK);
    leader.shutdown().await;
    let _ = std::fs::remove_file(dir.join("accounts.json"));

    let leader = start_leader(config(&dir)).await.unwrap();
    let mut machine = Caller::with_token(leader.addr, "some old token that was never checked");
    let beat = "/api/v1/workers/heartbeat";
    let answer = machine.post(beat, heartbeat("old-1", "default")).await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["target_version"], json!(1));
    assert_eq!(
        machine.get("/api/v1/workers").await.status,
        StatusCode::UNAUTHORIZED
    );

    let mut admin = admin_of(&leader).await;
    let access = admin.get("/api/v1/keys").await.body;
    assert_eq!(access["machines_need_key"], json!(false));
    let answer = admin
        .post("/api/v1/machines/access", json!({"require_key": true}))
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    let answer = machine.post(beat, heartbeat("old-1", "default")).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    leader.shutdown().await;

    // A forgotten password: a new one is made at the next start.
    let again = LeaderConfig {
        reset_admin: true,
        ..config(&dir)
    };
    let leader = start_leader(again).await.unwrap();
    assert_eq!(
        admin_of(&leader).await.get("/api/v1/keys").await.body["machines_need_key"],
        json!(true)
    );
    leader.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn access_token_from_the_settings_signs_in_and_can_be_changed_without_a_restart() {
    let token = |token: &str, role| TokenRule {
        subject: "bootstrap".to_owned(),
        token: token.to_owned(),
        role,
        ..TokenRule::default()
    };
    let mut cfg = LeaderConfig {
        bind_addr: LOCAL,
        ..LeaderConfig::default()
    };
    cfg.auth.tokens = vec![token("first-token", Role::Admin)];
    let leader = start_leader(cfg.clone()).await.unwrap();
    assert!(leader.first_admin.is_none(), "the token lets people in");

    let mut browser = Caller::new(leader.addr);
    let wrong = browser
        .post("/api/v1/auth/login", json!({"token": "guess"}))
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let login = json!({"token": "first-token"});
    let answer = browser.post("/api/v1/auth/login", login).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let who = browser.get("/api/v1/whoami").await;
    assert_eq!(who.body["subject"], json!("bootstrap"));

    // The token is replaced: scripts and sessions with the old one stop.
    cfg.auth.tokens = vec![token("second-token", Role::Admin)];
    leader.fleet.auth.reload(&cfg.auth);
    assert_eq!(
        browser.get("/api/v1/whoami").await.status,
        StatusCode::UNAUTHORIZED
    );
    let mut script = Caller::with_token(leader.addr, "second-token");
    assert_eq!(script.get("/api/v1/whoami").await.status, StatusCode::OK);
    leader.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_leaders_share_people_and_sessions_through_a_failover() {
    let dir = temp_dir("two");
    let member = |name: &str| LeaderConfig {
        bind_addr: LOCAL,
        ha: LeaderHaConfig {
            enabled: true,
            store_uri: format!("file://{}", dir.join("shared").display()),
            node_id: name.to_owned(),
            lease_ttl_ms: 1_500,
            renew_interval_ms: 300,
            ..LeaderHaConfig::default()
        },
        ..LeaderConfig::default()
    };
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    let active = start_leader(member("a")).await.unwrap();
    let standby = start_leader(member("b")).await.unwrap();
    assert!(
        standby.first_admin.is_none(),
        "only the active leader makes the first admin"
    );

    // Only the active one can give the admin a new password.
    let asked = LeaderConfig {
        reset_admin: true,
        ..member("c")
    };
    let asked = start_leader(asked).await.unwrap();
    let text = asked.first_admin.as_deref().unwrap();
    assert!(text.contains("did not become the active"), "{text}");
    asked.shutdown().await;

    // Everything goes through the standby, as behind a load balancer.
    let mut admin = admin_of(&active).await;
    admin.base = format!("http://{}", standby.addr);
    let made = admin.post("/api/v1/groups", json!({"name": "web"})).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let seen = admin.get("/api/v1/groups").await.body.to_string();
    assert!(seen.contains("web"));
    let mut other = Caller::new(standby.addr);
    let answer = other.sign_in("admin", NEW_PASSWORD).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // The active leader knows the address in the browser, which passkeys are for.
    let cookies = other.cookies.iter().map(|(k, v)| format!("{k}={v}"));
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "http://{}/api/v1/auth/passkeys/register/start",
            standby.addr
        ))
        .header("x-hallow-console", "1")
        .header("host", "hallow.example.com")
        .header("x-forwarded-proto", "https")
        .header(COOKIE, cookies.collect::<Vec<_>>().join("; "))
        .body(Full::new(Bytes::new()));
    let answer = other.http.request(request.unwrap()).await.unwrap();
    let raw = answer.into_body().collect().await.unwrap().to_bytes();
    let options: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        options["rp"]["id"],
        json!("hallow.example.com"),
        "{options}"
    );

    // A link from the command line goes through the shared storage, and works once.
    let shared = dir.join("shared/state/accounts.json");
    let outside = dir.join("outside.json");
    std::fs::copy(&shared, &outside).unwrap();
    let accounts = Accounts::open(Some(outside.clone())).unwrap();
    let link = accounts.add_sign_in_link("admin", 24).unwrap();
    std::fs::copy(&outside, &shared).unwrap();
    for wanted in [StatusCode::OK, StatusCode::UNAUTHORIZED] {
        let login = json!({"link": link});
        let answer = Caller::new(standby.addr)
            .post("/api/v1/auth/login", login)
            .await;
        assert_eq!(answer.status, wanted, "{}", answer.body);
    }

    // The active leader stops. The standby takes over with the same people and sessions.
    active.shutdown().await;
    let mut status = StatusCode::OK;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let made = other.post("/api/v1/groups", json!({"name": "after"})).await;
        status = made.status;
        if status == StatusCode::CREATED {
            break;
        }
    }
    assert_eq!(status, StatusCode::CREATED);
    let seen = admin.get("/api/v1/groups").await.body.to_string();
    assert!(seen.contains("web") && seen.contains("after"), "{seen}");
    standby.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_people_of_a_leader_that_was_alone_are_there_for_the_second() {
    let dir = temp_dir("joined");
    std::fs::create_dir_all(dir.join("shared")).unwrap();
    let member = |name: &str| LeaderConfig {
        ha: LeaderHaConfig {
            enabled: true,
            store_uri: format!("file://{}", dir.join("shared").display()),
            node_id: name.to_owned(),
            lease_ttl_ms: 1_500,
            renew_interval_ms: 300,
            ..LeaderHaConfig::default()
        },
        ..config(&dir.join(name))
    };
    let alone = LeaderConfig {
        ha: LeaderHaConfig::default(),
        ..member("first")
    };
    let leader = start_leader(alone).await.unwrap();
    admin_of(&leader).await;
    leader.shutdown().await;

    let first = start_leader(member("first")).await.unwrap();
    let second = start_leader(member("second")).await.unwrap();
    let shared = dir.join("shared/state/accounts.json");
    for _ in 0..100 {
        if shared.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    first.shutdown().await;
    let mut admin = Caller::new(second.addr);
    let mut status = StatusCode::OK;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        status = admin.sign_in("admin", NEW_PASSWORD).await.status;
        if status == StatusCode::OK {
            break;
        }
    }
    assert_eq!(status, StatusCode::OK);
    second.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A small login server with real signatures.
struct LoginServer {
    issuer: String,
    /// Claims of the person who signs in next.
    person: Arc<Mutex<Value>>,
}

impl LoginServer {
    async fn start() -> Self {
        let random = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &random).unwrap();
        let key = Arc::new(EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &random).unwrap());
        let listener = TcpListener::bind(LOCAL).await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let person = Arc::new(Mutex::new(json!({})));
        // code -> (nonce, challenge)
        let codes: Arc<Mutex<HashMap<String, (String, String)>>> = Arc::default();
        let (iss, who) = (issuer.clone(), Arc::clone(&person));
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (iss, who, key, codes) = (
                    iss.clone(),
                    Arc::clone(&who),
                    Arc::clone(&key),
                    Arc::clone(&codes),
                );
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let (iss, who, key, codes) = (
                            iss.clone(),
                            Arc::clone(&who),
                            Arc::clone(&key),
                            Arc::clone(&codes),
                        );
                        async move {
                            Ok::<_, Infallible>(login_answer(req, &iss, &who, &key, &codes).await)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self { issuer, person }
    }

    fn next_person(&self, claims: Value) {
        *self.person.lock().unwrap() = claims;
    }
}

fn form(raw: &str) -> HashMap<String, String> {
    raw.split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_owned(), percent_decode(v)))
        .collect()
}

async fn login_answer(
    req: Request<hyper::body::Incoming>,
    iss: &str,
    who: &Mutex<Value>,
    key: &EcdsaKeyPair,
    codes: &Mutex<HashMap<String, (String, String)>>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let query = form(req.uri().query().unwrap_or_default());
    let auth = req.headers().get("authorization").cloned();
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let mut resp = Response::builder().header("content-type", "application/json");
    let json = match path.as_str() {
        "/.well-known/openid-configuration" => json!({
            "issuer": iss, "authorization_endpoint": format!("{iss}/authorize"),
            "token_endpoint": format!("{iss}/token"), "jwks_uri": format!("{iss}/keys"),
            "userinfo_endpoint": format!("{iss}/userinfo"),
            "response_types_supported": ["code"], "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
        }),
        "/keys" => {
            let point = key.public_key().as_ref();
            json!({"keys": [{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": "1",
                "x": base64url_encode(&point[1..33]), "y": base64url_encode(&point[33..])}]})
        }
        "/authorize" => {
            assert_eq!(query["client_id"], "hallow");
            assert_eq!(query["code_challenge_method"], "S256");
            assert!(query["scope"].contains("openid"));
            let code = format!("code-{}", codes.lock().unwrap().len());
            codes.lock().unwrap().insert(
                code.clone(),
                (query["nonce"].clone(), query["code_challenge"].clone()),
            );
            let back = format!(
                "{}?code={code}&state={}",
                query["redirect_uri"], query["state"]
            );
            resp = resp.status(StatusCode::FOUND).header(LOCATION, back);
            Value::Null
        }
        "/token" => {
            // "hallow" and "s3cret", as in the settings.
            assert_eq!(auth.unwrap(), "Basic aGFsbG93OnMzY3JldA==");
            let sent = form(std::str::from_utf8(&body).unwrap());
            let (nonce, challenge) = codes.lock().unwrap().remove(&sent["code"]).unwrap();
            let hash = digest::digest(&digest::SHA256, sent["code_verifier"].as_bytes());
            assert_eq!(base64url_encode(hash.as_ref()), challenge, "PKCE");
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut claims = who.lock().unwrap().clone();
            let all = claims.as_object_mut().unwrap();
            all.remove("only_userinfo");
            for (k, v) in [
                ("iss", json!(iss)),
                ("aud", json!("hallow")),
                ("iat", json!(now)),
                ("exp", json!(now + 300)),
                ("nonce", json!(nonce)),
            ] {
                all.entry(k).or_insert(v);
            }
            let head = base64url_encode(br#"{"alg":"ES256","kid":"1"}"#);
            let text = format!("{head}.{}", base64url_encode(claims.to_string().as_bytes()));
            let signature = key.sign(&SystemRandom::new(), text.as_bytes()).unwrap();
            json!({"access_token": "at", "token_type": "Bearer", "expires_in": 300,
                "id_token": format!("{text}.{}", base64url_encode(signature.as_ref()))})
        }
        "/userinfo" => {
            assert_eq!(auth.unwrap(), "Bearer at");
            let claims = who.lock().unwrap();
            if claims["only_userinfo"] == json!("down") {
                resp = resp.status(StatusCode::SERVICE_UNAVAILABLE);
            }
            json!({"sub": claims["sub"], "groups": claims["only_userinfo"]})
        }
        other => panic!("not expected: {other}"),
    };
    resp.body(Full::new(Bytes::from(json.to_string()))).unwrap()
}

/// Click through the company login like a browser. Returns the last redirect.
async fn company_sign_in(browser: &mut Caller) -> String {
    let start = browser.get("/api/v1/auth/oidc/login").await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    let to_login = start.headers[LOCATION].to_str().unwrap().to_owned();
    if to_login == "/" {
        return why_not(&start);
    }
    let mut at_login = Caller::new(LOCAL);
    let back = at_login.get(&to_login).await;
    let back = back.headers[LOCATION].to_str().unwrap().to_owned();
    let path = back.split_once("/api/").unwrap().1;
    let answer = browser.get(&format!("/api/{path}")).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(answer.headers[LOCATION], "/");
    why_not(&answer)
}

/// The reason a sign-in did not work, empty when it did.
fn why_not(answer: &Answer) -> String {
    answer
        .headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok()?.strip_prefix("hallow_sign_in_error="))
        .map(|c| percent_decode(c.split(';').next().unwrap()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn stored_logs_are_read_only_by_the_teams_that_own_them() {
    let dir = temp_dir("stored");
    let leader = start_leader(config(&dir)).await.unwrap();
    let mut admin = admin_of(&leader).await;
    let folder = |g: &str| {
        let at = dir.join("stored").join(g);
        std::fs::create_dir_all(&at).unwrap();
        format!("file://{}", at.display())
    };
    let folders = [folder("web"), folder("payments")];
    for (group, source) in ["web", "payments"].iter().zip(&folders) {
        let made = admin.post("/api/v1/groups", json!({"name": group})).await;
        assert_eq!(made.status, StatusCode::CREATED);
        let toml = format!("[cold_tap]\nenabled = true\ndestination = \"{source}\"\n");
        let sent = json!({"group": group, "config_toml": toml});
        let answer = admin.post("/api/v1/config/apply", sent).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
    let made = admin
        .post(
            "/api/v1/keys",
            json!({"name": "web team", "role": "editor", "groups": ["web"]}),
        )
        .await;
    let mut ana = Caller::with_token(leader.addr, made.body["key"].as_str().unwrap());

    let sources = |answer: &Answer| -> Vec<String> {
        let all = answer.body["archives"].as_array().unwrap();
        let of = |a: &Value| a["source"].as_str().unwrap().to_owned();
        all.iter().map(of).collect()
    };
    assert_eq!(sources(&ana.get("/api/v1/archives").await), folders[..1]);
    assert_eq!(sources(&admin.get("/api/v1/archives").await).len(), 2);

    // A machine that runs from its own file reports where it stores logs.
    let made = admin
        .post(
            "/api/v1/keys",
            json!({"name": "web machines", "role": "machine", "groups": ["web"]}),
        )
        .await;
    let mut machine = Caller::with_token(leader.addr, made.body["key"].as_str().unwrap());
    let mut beat = heartbeat("web-1", "web");
    beat["archive"] = json!({"source": folder("web-local"), "region": "ca-central-1"});
    let answer = machine.post("/api/v1/workers/heartbeat", beat).await;
    assert_eq!(answer.status, StatusCode::OK);
    let known = ana.get("/api/v1/archives").await;
    assert_eq!(sources(&known), [folders[0].clone(), folder("web-local")]);
    assert_eq!(known.body["archives"][1]["region"], json!("ca-central-1"));

    // Search, saved searches and alerts stay inside the team's own folder.
    let everything = format!("file://{}", dir.display());
    let alert = |source: &str| {
        json!({"name": "errors", "source": source, "query": "error", "notify_kind": "webhook",
               "notify_url": "http://127.0.0.1:9/hook", "notify_token": "t0ken"})
    };
    let calls = [
        ("/api/v1/search", json!({})),
        ("/api/v1/search/saved", json!({"name": "all", "query": "*"})),
        ("/api/v1/search/alerts", alert("")),
        (
            "/api/v1/replay",
            json!({"target": {"name": "x", "kind": "loki", "endpoint": "http://127.0.0.1:9"}}),
        ),
    ];
    for (path, body) in &calls {
        for source in [
            &folders[1],
            &everything,
            &format!("{}/../payments", folders[0]),
        ] {
            let mut body = body.clone();
            body["source"] = json!(source);
            let answer = ana.post(path, body).await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path} {source}");
        }
    }
    for source in &folders {
        let answer = admin
            .post("/api/v1/search", json!({"source": source}))
            .await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        let answer = admin.post("/api/v1/search/alerts", alert(source)).await;
        assert_eq!(answer.status, StatusCode::CREATED, "{}", answer.body);
    }
    let answer = ana
        .post("/api/v1/search", json!({"source": folders[0]}))
        .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);

    // The other team's alert is not in the list and cannot be run, changed or removed.
    let all = admin.get("/api/v1/search/alerts").await.body;
    let seen = ana.get("/api/v1/search/alerts").await.body;
    assert_eq!(all["alerts"].as_array().unwrap().len(), 2);
    assert_eq!(seen["alerts"].as_array().unwrap().len(), 1);
    let id_of = |source: &str| {
        let alerts = all["alerts"].as_array().unwrap();
        let found = alerts.iter().find(|a| a["source"] == json!(source));
        found.unwrap()["id"].as_str().unwrap().to_owned()
    };
    let (own, other) = (id_of(&folders[0]), id_of(&folders[1]));
    let run = format!("/api/v1/search/alerts/evaluate?id={other}");
    let answer = ana.post(&run, Value::Null).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    let remove = format!("/api/v1/search/alerts?id={other}");
    let answer = ana.ask(Method::DELETE, &remove, Value::Null).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    let mut change = alert(&folders[0]);
    change["id"] = json!(other);
    let answer = ana.post("/api/v1/search/alerts", change.clone()).await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);

    // A saved token does not follow an alert to another address.
    change["id"] = json!(own);
    change["notify_token"] = json!("");
    change["notify_url"] = json!("http://127.0.0.1:10/mine");
    let answer = ana.post("/api/v1/search/alerts", change).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert!(answer.body.to_string().contains("token again"));

    // Stored logs go only to tools the team already sends to.
    let own_logs = |endpoint: &str| {
        json!({"source": folders[0],
               "target": {"name": "x", "kind": "loki", "endpoint": endpoint}})
    };
    let answer = ana
        .post("/api/v1/replay", own_logs("http://127.0.0.1:9"))
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert!(answer.body.to_string().contains("new place"));

    // Testing rules does not read files of the leader or settings of another team.
    let lookups = "[[lookups.csv]]\nname = \"x\"\npath = \"/etc/passwd\"\nkey_column = \"a\"\n";
    let answer = ana
        .post("/api/v1/test", json!({"config_toml": lookups, "tests": []}))
        .await;
    assert_ne!(answer.status, StatusCode::OK, "{}", answer.body);
    let suite = "[[tests]]\nname = \"a\"\n";
    for body in [
        json!({"config_toml": lookups, "suite_toml": suite}),
        json!({"group": "payments", "suite_toml": suite}),
    ] {
        let answer = ana.post("/api/v1/test", body).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{}", answer.body);
    }

    // What was refused is in the change log.
    let log = admin.get("/api/v1/audit").await.body.to_string();
    assert!(log.contains("refused") && log.contains("web team"), "{log}");

    // Other sites cannot show the console inside theirs, and only its own scripts run.
    let page = admin.get("/").await.headers;
    let policy = page["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("frame-ancestors 'none'") && policy.contains("sha256-"));
    assert_eq!(page["x-frame-options"], "DENY");
    assert_eq!(page["x-content-type-options"], "nosniff");
    leader.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn company_login_gives_roles_and_refuses_everyone_else() {
    let server = LoginServer::start().await;
    let mut cfg = LeaderConfig {
        bind_addr: LOCAL,
        ..LeaderConfig::default()
    };
    cfg.auth.public_url = "http://hallow.test".to_owned();
    let rule = |value: &str, role| CompanyRole {
        value: value.to_owned(),
        role,
        ..CompanyRole::default()
    };
    cfg.auth.oidc = OidcConfig {
        issuer: server.issuer.clone(),
        client_id: "hallow".to_owned(),
        client_secret: "s3cret".to_owned(),
        name: "Sign in with Example".to_owned(),
        roles: vec![
            rule("platform", Role::Admin),
            rule("everyone", Role::Viewer),
            CompanyRole {
                claim: "hd".to_owned(),
                ..rule("example.com", Role::Operator)
            },
        ],
        allow_http: true,
        ..OidcConfig::default()
    };
    let leader = start_leader(cfg.clone()).await.unwrap();
    assert!(leader.first_admin.is_none());

    let mut boss = Caller::new(leader.addr);
    let options = boss.get("/api/v1/auth/options").await.body;
    let button = json!([{"name": "Sign in with Example", "path": "/api/v1/auth/oidc/login"}]);
    assert_eq!(options["company"], button);
    server.next_person(json!({"sub": "1", "email": "boss@example.com", "groups": ["platform"]}));
    assert_eq!(company_sign_in(&mut boss).await, "");
    assert_eq!(boss.cookies.len(), 1, "the sign-in cookie is gone");
    let who = boss.get("/api/v1/whoami").await.body;
    assert_eq!(who["subject"], json!("boss@example.com"));
    assert_eq!(who["role"], json!("admin"));

    // Groups that are only in the person's details are found too.
    let mut sam = Caller::new(leader.addr);
    server.next_person(
        json!({"sub": "2", "preferred_username": "sam", "only_userinfo": ["everyone"]}),
    );
    assert_eq!(company_sign_in(&mut sam).await, "");
    assert_eq!(
        sam.get("/api/v1/whoami").await.body["role"],
        json!("viewer")
    );

    // No role, someone else's name, a token that is too old, or for another program.
    for (claims, why) in [
        (
            json!({"sub": "3", "preferred_username": "eve", "only_userinfo": []}),
            "no role",
        ),
        (
            json!({"sub": "4", "preferred_username": "sam", "groups": ["platform"]}),
            "belongs to another account",
        ),
        // (the groups could give another role than the rule after them)
        (
            json!({"sub": "5", "preferred_username": "kim", "hd": "example.com", "only_userinfo": "down"}),
            "details",
        ),
        (
            json!({"sub": "1", "groups": ["platform"], "exp": 1000}),
            "not valid",
        ),
        (
            json!({"sub": "1", "groups": ["platform"], "aud": "other"}),
            "not valid",
        ),
        (
            json!({"sub": "1", "groups": ["platform"], "nonce": "x"}),
            "not valid",
        ),
    ] {
        let mut eve = Caller::new(leader.addr);
        server.next_person(claims);
        let end = company_sign_in(&mut eve).await;
        assert!(end.contains(why), "{end}");
        assert_eq!(
            eve.get("/api/v1/whoami").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    // An answer without the cookie from the start is refused.
    let mut forged = Caller::new(leader.addr);
    let answer = forged
        .get("/api/v1/auth/oidc/callback?code=x&state=y")
        .await;
    assert!(!why_not(&answer).is_empty());

    // An admin turns Sam off. Signing in again does not help.
    let off = json!({"name": "sam", "disabled": true});
    let answer = boss.ask(Method::PATCH, "/api/v1/users", off).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        sam.get("/api/v1/whoami").await.status,
        StatusCode::UNAUTHORIZED
    );
    server.next_person(json!({"sub": "2", "preferred_username": "sam", "groups": ["everyone"]}));
    let end = company_sign_in(&mut sam).await;
    assert!(end.contains("turned off"), "{end}");
    leader.shutdown().await;

    // The login server is down: a clear message, not a hang.
    cfg.auth.oidc.issuer = "http://127.0.0.1:1".to_owned();
    let leader = start_leader(cfg).await.unwrap();
    let end = company_sign_in(&mut Caller::new(leader.addr)).await;
    assert!(end.contains("cannot reach the company login"), "{end}");
    leader.shutdown().await;
}

const SAML_SERVER: &str = "https://login.example.com";

/// A login server that speaks SAML, without its web pages.
struct SamlServer {
    signer: IdentityProvider,
    metadata: PathBuf,
}

impl SamlServer {
    fn new(dir: &Path) -> Self {
        let params = CertificateParams::new("login", 1);
        let own = SigningCredentials::generate_self_signed(KeySpec::EcP256, &params).unwrap();
        let signer = IdentityProvider::new(own);
        let metadata = dir.join("login.xml");
        let cert = signer.certificate().to_base64();
        let xml = format!(
            r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{SAML_SERVER}">
            <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
            <KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
            <X509Data><X509Certificate>{cert}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>
            <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
            Location="{SAML_SERVER}/sso"/></IDPSSODescriptor></EntityDescriptor>"#
        );
        std::fs::write(&metadata, xml).unwrap();
        Self { signer, metadata }
    }

    /// Start a sign-in with this browser. Returns the form the login server sends back.
    async fn answer(
        &self,
        browser: &mut Caller,
        name: &str,
        change: impl Fn(&mut AuthnResponseParams<'_>),
    ) -> String {
        let about = browser.get("/api/v1/auth/saml/metadata").await.body;
        let hallow = SpMetadata::from_xml(about.as_str().unwrap()).unwrap();
        let start = browser.get("/api/v1/auth/saml/login").await;
        let url = start.headers[LOCATION].to_str().unwrap();
        let request = UnverifiedAuthnRequest::from_redirect_url(url)
            .unwrap()
            .validate_unsigned(&hallow, &format!("{SAML_SERVER}/sso"))
            .unwrap();
        let mut params = AuthnResponseParams::for_request(SAML_SERVER, &request, name);
        change(&mut params);
        let answer = self.signer.sign_authn_response(&params).unwrap();
        let answer = encode_base64(answer.as_bytes());
        let answer = answer.replace('+', "%2B").replace('/', "%2F");
        format!("RelayState=hallow&SAMLResponse={answer}")
    }
}

/// Send the login server's form. Returns why the person did not get in, empty when they did.
async fn saml_send(browser: &mut Caller, form: &str) -> String {
    let answer = browser.post("/api/v1/auth/saml/acs", json!(form)).await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER, "{}", answer.body);
    assert_eq!(answer.headers[LOCATION], "/");
    why_not(&answer)
}

type Change = fn(&mut AuthnResponseParams<'_>);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn company_login_with_saml() {
    const PLATFORM: &[ResponseAttribute<'_>] = &[ResponseAttribute::many(
        "http://schemas.example.com/claims/groups",
        &["other", "platform"],
    )];
    const NOBODY: &[ResponseAttribute<'_>] = &[ResponseAttribute::new("groups", "visitors")];
    const WITH_MAIL: &[ResponseAttribute<'_>] = &[
        ResponseAttribute::new("groups", "platform"),
        ResponseAttribute::new("urn:oid:0.9.2342.19200300.100.1.3", "kim@example.com")
            .with_friendly_name("mail"),
    ];

    let dir = temp_dir("saml");
    let server = SamlServer::new(&dir);
    let mut cfg = config(&dir);
    cfg.auth.public_url = "http://hallow.test".to_owned();
    cfg.auth.saml = SamlConfig {
        metadata: server.metadata.display().to_string(),
        roles: vec![CompanyRole {
            value: "platform".to_owned(),
            role: Role::Admin,
            ..CompanyRole::default()
        }],
        ..SamlConfig::default()
    };
    let leader = start_leader(cfg).await.unwrap();
    assert!(leader.first_admin.is_none());

    let mut boss = Caller::new(leader.addr);
    let options = boss.get("/api/v1/auth/options").await.body;
    let button = json!([{"name": "Company login", "path": "/api/v1/auth/saml/login"}]);
    assert_eq!(options["company"], button);
    let platform = |p: &mut AuthnResponseParams<'_>| p.attributes = PLATFORM;
    let form = server.answer(&mut boss, "boss@example.com", platform).await;
    let request = boss.cookies["hallow_saml"].clone();
    assert_eq!(saml_send(&mut boss, &form).await, "");
    assert_eq!(boss.cookies.len(), 1, "the cookie for the way back is gone");
    let who = boss.get("/api/v1/whoami").await.body;
    assert_eq!(who["subject"], json!("boss@example.com"));
    assert_eq!(who["role"], json!("admin"));

    // Someone who copied the answer, even together with the cookie, does not get in.
    let mut thief = Caller::new(leader.addr);
    assert!(saml_send(&mut thief, &form).await.contains("out of date"));
    thief.cookies.insert("hallow_saml".to_owned(), request);
    assert!(saml_send(&mut thief, &form).await.contains("used before"));

    // A random name from the login server: the mail address is shown instead.
    let mut kim = Caller::new(leader.addr);
    let form = server.answer(&mut kim, "x81-random", |p| {
        p.attributes = WITH_MAIL;
        p.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
    });
    let form = form.await;
    assert_eq!(saml_send(&mut kim, &form).await, "");
    let who = kim.get("/api/v1/whoami").await.body;
    assert_eq!(who["subject"], json!("kim@example.com"));

    // A click in the company's list of apps starts a normal sign-in.
    let mut tile = Caller::new(leader.addr);
    let answer = tile
        .post("/api/v1/auth/saml/acs", json!("SAMLResponse=eA%3D%3D"))
        .await;
    assert_eq!(answer.headers[LOCATION], "/api/v1/auth/saml/login");

    let other = SamlServer::new(&temp_dir("saml-other"));
    let mut eve = Caller::new(leader.addr);
    let form = other.answer(&mut eve, "boss@example.com", platform).await;
    let why = saml_send(&mut eve, &form).await;
    assert!(why.contains("not valid"), "wrong key: {why}");
    let changes: [(&str, Change); 4] = [
        ("no role", |p| p.attributes = NOBODY),
        ("not valid", |p| p.audience = "https://other.example.com"),
        ("not valid", |p| p.in_response_to = Some("_another")),
        ("no lasting name", |p| {
            p.attributes = PLATFORM;
            p.name_id_format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
        }),
    ];
    for (want, change) in changes {
        let form = server.answer(&mut eve, "eve@example.com", change).await;
        let why = saml_send(&mut eve, &form).await;
        assert!(why.contains(want), "{want}: {why}");
        let who = eve.get("/api/v1/whoami").await;
        assert_eq!(who.status, StatusCode::UNAUTHORIZED);
    }
    leader.shutdown().await;
}

fn cbor_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n <= 23 {
        out.push(m | u8::try_from(n).unwrap());
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(u8::try_from(n).unwrap());
    } else {
        out.push(m | 25);
        out.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
    }
}

fn cbor_int(out: &mut Vec<u8>, v: i64) {
    if v >= 0 {
        cbor_head(out, 0, u64::try_from(v).unwrap());
    } else {
        cbor_head(out, 1, u64::try_from(-1 - v).unwrap());
    }
}

fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    cbor_head(out, 2, u64::try_from(b.len()).unwrap());
    out.extend_from_slice(b);
}

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    cbor_head(out, 3, u64::try_from(s.len()).unwrap());
    out.extend_from_slice(s.as_bytes());
}

fn make_attestation(rp_id: &str, cred_id: &[u8], cose_key: &[u8], sign_count: u32) -> Vec<u8> {
    let mut auth = Vec::new();
    auth.extend_from_slice(digest::digest(&digest::SHA256, rp_id.as_bytes()).as_ref());
    auth.push(0x01 | 0x04 | 0x40); // UP | UV | AT
    auth.extend_from_slice(&sign_count.to_be_bytes());
    auth.extend_from_slice(&[0u8; 16]);
    auth.extend_from_slice(&u16::try_from(cred_id.len()).unwrap().to_be_bytes());
    auth.extend_from_slice(cred_id);
    auth.extend_from_slice(cose_key);
    let mut att = Vec::new();
    cbor_head(&mut att, 5, 3);
    cbor_text(&mut att, "fmt");
    cbor_text(&mut att, "none");
    cbor_text(&mut att, "attStmt");
    cbor_head(&mut att, 5, 0);
    cbor_text(&mut att, "authData");
    cbor_bytes(&mut att, &auth);
    att
}

fn cose_ec2_es256(point: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(&mut out, 5, 5);
    cbor_int(&mut out, 1);
    cbor_int(&mut out, 2);
    cbor_int(&mut out, 3);
    cbor_int(&mut out, -7);
    cbor_int(&mut out, -1);
    cbor_int(&mut out, 1);
    cbor_int(&mut out, -2);
    cbor_bytes(&mut out, &point[1..33]);
    cbor_int(&mut out, -3);
    cbor_bytes(&mut out, &point[33..65]);
    out
}

fn cose_okp_ed25519(pub_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cbor_head(&mut out, 5, 4);
    cbor_int(&mut out, 1);
    cbor_int(&mut out, 1);
    cbor_int(&mut out, 3);
    cbor_int(&mut out, -8);
    cbor_int(&mut out, -1);
    cbor_int(&mut out, 6);
    cbor_int(&mut out, -2);
    cbor_bytes(&mut out, pub_key);
    out
}

fn first_link_key(leader: &RunningLeader) -> String {
    let text = leader.first_admin.as_deref().unwrap();
    text.split("/#/start/")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_with_the_name_of_a_person_cannot_change_how_they_sign_in() {
    let dir = temp_dir("same-name");
    let mut cfg = config(&dir);
    cfg.auth.public_url = "https://hallow.example.com".to_owned();
    let leader = start_leader(cfg.clone()).await.unwrap();
    let password = first_password(&leader);
    cfg.auth.tokens = vec![TokenRule {
        subject: "admin".to_owned(),
        token: "only-to-look".to_owned(),
        role: Role::Viewer,
        ..TokenRule::default()
    }];
    leader.fleet.auth.reload(&cfg.auth);

    let mut browser = Caller::new(leader.addr);
    let login = json!({"token": "only-to-look"});
    let answer = browser.post("/api/v1/auth/login", login).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    let options = browser.get("/api/v1/auth/options").await.body;
    assert_eq!(
        (&options["signed_in"], &options["has_password"]),
        (&json!("admin"), &json!(false))
    );
    for path in ["passkeys/register/start", "passkeys/register/finish"] {
        let answer = browser
            .post(&format!("/api/v1/auth/{path}"), Value::Null)
            .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    for query in ["", "?name=admin"] {
        let path = format!("/api/v1/auth/passkeys{query}");
        let answer = browser.get(&path).await;
        assert!(answer.status.is_client_error(), "{}", answer.body);
        let answer = browser.ask(Method::DELETE, &path, Value::Null).await;
        assert!(answer.status.is_client_error(), "{}", answer.body);
    }
    let change = json!({"current": password, "new": NEW_PASSWORD});
    let answer = browser.post("/api/v1/auth/password", change.clone()).await;
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);

    // The person can.
    let mut admin = Caller::new(leader.addr);
    let signed_in = admin.sign_in("admin", &password).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
    let answer = admin.post("/api/v1/auth/password", change).await;
    assert!(answer.status.is_success(), "{}", answer.body);
    leader.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn one_time_links_invites_and_passkeys_end_to_end() {
    let dir = temp_dir("passkeys");
    let mut cfg = config(&dir);
    cfg.auth.public_url = "https://hallow.example.com".to_owned();
    let leader = start_leader(cfg).await.unwrap();

    // First start prints a one-time link alongside the password.
    let printed = leader.first_admin.as_deref().unwrap();
    assert!(
        printed.contains("Open https://hallow.example.com/#/start/")
            && printed.contains("It works once, for 24 hours."),
        "{printed}"
    );
    let link_key = first_link_key(&leader);
    let printed_pw = first_password(&leader);

    let mut admin = Caller::new(leader.addr);
    let opts = admin.get("/api/v1/auth/options").await.body;
    assert_eq!(opts["passkeys"], json!(false));

    // Redeem the one-time link once; second attempt fails.
    let used = admin
        .post("/api/v1/auth/login", json!({"link": link_key}))
        .await;
    assert_eq!(used.status, StatusCode::OK, "{}", used.body);
    assert_eq!(used.body["must_change"], json!(true));
    assert_eq!(used.body["via_link"], json!(true));
    let replay = Caller::new(leader.addr)
        .post("/api/v1/auth/login", json!({"link": link_key}))
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);

    // Register a real ES256 passkey while must_change is true -> completes setup and clears the
    // printed one-time password.
    let rng = SystemRandom::new();
    let ec_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let ec_pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ec_pkcs8.as_ref(), &rng).unwrap();
    let start_reg = admin
        .post("/api/v1/auth/passkeys/register/start", Value::Null)
        .await;
    assert_eq!(start_reg.status, StatusCode::OK, "{}", start_reg.body);
    let admin_handle = start_reg.body["user"]["id"].as_str().unwrap().to_owned();
    let reg_ch = start_reg.body["challenge"].as_str().unwrap();
    let admin_cred = b"admin-es256-cred";
    let reg_cd = json!({
        "type": "webauthn.create",
        "challenge": reg_ch,
        "origin": "https://hallow.example.com",
        "crossOrigin": false,
    })
    .to_string();
    let att = make_attestation(
        "hallow.example.com",
        admin_cred,
        &cose_ec2_es256(ec_pair.public_key().as_ref()),
        1,
    );
    let fin_reg = admin
        .post(
            "/api/v1/auth/passkeys/register/finish",
            json!({
                "name": "Admin Mac",
                "id": base64url_encode(admin_cred),
                "clientDataJSON": base64url_encode(reg_cd.as_bytes()),
                "attestationObject": base64url_encode(&att),
            }),
        )
        .await;
    assert_eq!(fin_reg.status, StatusCode::CREATED, "{}", fin_reg.body);
    let admin_pk_id = fin_reg.body["id"].as_str().unwrap().to_owned();
    assert_eq!(admin.get("/api/v1/groups").await.status, StatusCode::OK);
    // Printed one-time password no longer works after passkey setup.
    let stale_pw = Caller::new(leader.addr).sign_in("admin", &printed_pw).await;
    assert_eq!(stale_pw.status, StatusCode::UNAUTHORIZED);

    // Sign in from a fresh browser without typing a name (discoverable credential).
    let mut fresh = Caller::new(leader.addr);
    assert_eq!(
        fresh.get("/api/v1/auth/options").await.body["passkeys"],
        json!(true)
    );
    let login_start = fresh
        .post("/api/v1/auth/passkeys/login/start", Value::Null)
        .await;
    assert_eq!(login_start.status, StatusCode::OK, "{}", login_start.body);
    assert_eq!(login_start.body["allowCredentials"], json!([]));
    let login_ch = login_start.body["challenge"].as_str().unwrap();
    let login_cd = json!({
        "type": "webauthn.get",
        "challenge": login_ch,
        "origin": "https://hallow.example.com",
        "crossOrigin": false,
    })
    .to_string();
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(digest::digest(&digest::SHA256, b"hallow.example.com").as_ref());
    auth_data.push(0x01 | 0x04);
    auth_data.extend_from_slice(&2u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(digest::digest(&digest::SHA256, login_cd.as_bytes()).as_ref());
    let sig = ec_pair.sign(&rng, &signed).unwrap();
    let login_fin = fresh
        .post(
            "/api/v1/auth/passkeys/login/finish",
            json!({
                "id": base64url_encode(admin_cred),
                "clientDataJSON": base64url_encode(login_cd.as_bytes()),
                "authenticatorData": base64url_encode(&auth_data),
                "signature": base64url_encode(sig.as_ref()),
                "userHandle": admin_handle,
            }),
        )
        .await;
    assert_eq!(login_fin.status, StatusCode::OK, "{}", login_fin.body);
    let who = fresh.get("/api/v1/whoami").await.body;
    assert_eq!(who["subject"], json!("admin"));
    assert_eq!(who["auth_method"], json!("passkey"));

    // Invite a person: returns both a 7-day link and a password.
    let invited = admin
        .post(
            "/api/v1/users",
            json!({"name": "ana@example.com", "role": "viewer", "groups": ["*"]}),
        )
        .await;
    assert_eq!(invited.status, StatusCode::CREATED, "{}", invited.body);
    let invite_url = invited.body["link"].as_str().unwrap();
    assert!(invite_url.starts_with("https://hallow.example.com/#/start/"));
    let invite_key = invite_url.split("/#/start/").nth(1).unwrap();
    assert!(invited.body["password"].as_str().is_some());

    // Ana uses her invite link, sets a password without entering the old one, and adds an Ed25519
    // passkey.
    let mut ana = Caller::new(leader.addr);
    let ana_in = ana
        .post("/api/v1/auth/login", json!({"link": invite_key}))
        .await;
    assert_eq!(ana_in.status, StatusCode::OK);
    let set_pw = ana
        .post(
            "/api/v1/auth/password",
            json!({"new": "ana chosen strong password"}),
        )
        .await;
    assert_eq!(set_pw.status, StatusCode::OK, "{}", set_pw.body);

    let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ed_pair = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
    let ana_reg_start = ana
        .post("/api/v1/auth/passkeys/register/start", Value::Null)
        .await;
    assert_eq!(ana_reg_start.status, StatusCode::OK);
    let ana_handle = ana_reg_start.body["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(base64url_decode(&ana_handle).unwrap().len(), 32);
    let ana_cred = b"ana-ed25519-cred";
    let ana_cd = json!({
        "type": "webauthn.create",
        "challenge": ana_reg_start.body["challenge"],
        "origin": "https://hallow.example.com",
        "crossOrigin": false,
    })
    .to_string();
    let ana_att = make_attestation(
        "hallow.example.com",
        ana_cred,
        &cose_okp_ed25519(ed_pair.public_key().as_ref()),
        0,
    );
    let ana_reg_fin = ana
        .post(
            "/api/v1/auth/passkeys/register/finish",
            json!({
                "name": "Ana Phone",
                "id": base64url_encode(ana_cred),
                "clientDataJSON": base64url_encode(ana_cd.as_bytes()),
                "attestationObject": base64url_encode(&ana_att),
            }),
        )
        .await;
    assert_eq!(ana_reg_fin.status, StatusCode::CREATED);
    let ana_pk_id = ana_reg_fin.body["id"].as_str().unwrap().to_owned();

    // Non-admin cannot remove admin's passkey, but admin can remove Ana's, and Ana can remove hers.
    let forbid = ana
        .ask(
            Method::DELETE,
            &format!("/api/v1/auth/passkeys?id={admin_pk_id}&name=admin"),
            Value::Null,
        )
        .await;
    assert_eq!(forbid.status, StatusCode::FORBIDDEN);
    let ana_pks = ana.get("/api/v1/auth/passkeys").await.body;
    assert_eq!(ana_pks["passkeys"].as_array().unwrap().len(), 1);

    // Sign Ana in on a second browser, then "sign out everywhere" ends both sessions.
    let mut ana2 = Caller::new(leader.addr);
    let ana2_in = ana2
        .sign_in("ana@example.com", "ana chosen strong password")
        .await;
    assert_eq!(ana2_in.status, StatusCode::OK);
    let out_all = ana
        .post("/api/v1/auth/logout?everywhere=1", Value::Null)
        .await;
    assert_eq!(out_all.status, StatusCode::OK);
    assert_eq!(
        ana2.get("/api/v1/whoami").await.status,
        StatusCode::UNAUTHORIZED
    );

    // Admin makes a recovery link for Ana via POST /api/v1/users/link and removes Ana's passkey.
    let recovery = admin
        .post("/api/v1/users/link", json!({"name": "ana@example.com"}))
        .await;
    assert_eq!(recovery.status, StatusCode::CREATED, "{}", recovery.body);
    let rec_key = recovery.body["link"]
        .as_str()
        .unwrap()
        .split("/#/start/")
        .nth(1)
        .unwrap();
    let rec_in = ana2
        .post("/api/v1/auth/login", json!({"link": rec_key}))
        .await;
    assert_eq!(rec_in.status, StatusCode::OK);
    let del_by_admin = admin
        .ask(
            Method::DELETE,
            &format!("/api/v1/auth/passkeys?id={ana_pk_id}&name=ana%40example.com"),
            Value::Null,
        )
        .await;
    assert_eq!(del_by_admin.status, StatusCode::OK, "{}", del_by_admin.body);

    // Removing Ana ends her active session.
    let del_ana = admin
        .ask(
            Method::DELETE,
            "/api/v1/users?name=ana%40example.com",
            Value::Null,
        )
        .await;
    assert_eq!(del_ana.status, StatusCode::OK);
    assert_eq!(
        ana2.get("/api/v1/whoami").await.status,
        StatusCode::UNAUTHORIZED
    );

    // Setting a new password for admin ends the active passkey session (`fresh`).
    let new_pw = admin
        .post(
            "/api/v1/auth/password",
            json!({"new": "admin fresh long password"}),
        )
        .await;
    assert_eq!(new_pw.status, StatusCode::OK, "{}", new_pw.body);
    assert_eq!(
        fresh.get("/api/v1/whoami").await.status,
        StatusCode::UNAUTHORIZED
    );

    // Admin removes own passkey.
    let del_own = admin
        .ask(
            Method::DELETE,
            &format!("/api/v1/auth/passkeys?id={admin_pk_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(del_own.status, StatusCode::OK, "{}", del_own.body);
    assert_eq!(
        admin.get("/api/v1/auth/options").await.body["passkeys"],
        json!(false)
    );

    // Wrong keys hit the rate limit (429 Too Many Requests).
    let mut guesser = Caller::new(leader.addr);
    for _ in 0..5 {
        let wrong = guesser
            .post("/api/v1/auth/login", json!({"link": "wrong-key"}))
            .await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    }
    let throttled = guesser
        .post("/api/v1/auth/login", json!({"link": "wrong-key"}))
        .await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);

    leader.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn google_and_microsoft_issuers_show_standard_button_labels() {
    for (issuer, expected) in [
        ("https://accounts.google.com", "Continue with Google"),
        (
            "https://login.microsoftonline.com/common/v2.0",
            "Continue with Microsoft",
        ),
        (
            "https://sts.windows.net/00000000-0000-0000-0000-000000000000/",
            "Continue with Microsoft",
        ),
    ] {
        let mut cfg = LeaderConfig {
            bind_addr: LOCAL,
            ..LeaderConfig::default()
        };
        cfg.auth.public_url = "https://hallow.example.com".to_owned();
        cfg.auth.oidc = OidcConfig {
            issuer: issuer.to_owned(),
            client_id: "hallow".to_owned(),
            roles: vec![CompanyRole {
                value: "*".to_owned(),
                role: Role::Viewer,
                ..CompanyRole::default()
            }],
            ..OidcConfig::default()
        };
        let leader = start_leader(cfg).await.unwrap();
        let mut browser = Caller::new(leader.addr);
        let options = browser.get("/api/v1/auth/options").await.body;
        assert_eq!(
            options["company"],
            json!([{"name": expected, "path": "/api/v1/auth/oidc/login"}])
        );
        leader.shutdown().await;
    }
}
