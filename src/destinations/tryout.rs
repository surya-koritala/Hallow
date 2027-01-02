//! Sends one test log to a destination, the same way as all other logs.

use super::answers::NotTaken;
use super::http_sinks::{
    EncodedHttpBatch, HttpDeliverOutcome, encode_http_destination_batch,
    send_http_destination_batch,
};
use super::router::next_batch_uid;
use super::wire_sinks::Wires;
use super::{DestSignal, DestinationConfig, DestinationKind, DestinationsConfig};
use crate::control::change::HIDDEN;
use crate::control::secrets::{SecretsConfig, SecretsResolver, is_destination_reference};
use crate::otlp_json::{
    transcode_otlp_json_logs, transcode_otlp_json_metrics, transcode_otlp_json_traces,
};
use crate::sources::unix_now_ns;
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use serde::Deserialize;
use serde_json::json;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(20);
const SERVICE: &str = "hallow-test";
const TEXT: &str = "Test from Hallow. This connection works.";

/// Send `payload` once. Returns how many logs and bytes that was.
pub(crate) async fn send_once(
    client: &HallowHttpClient,
    wires: &Wires,
    cfg: &DestinationConfig,
    signal: DestSignal,
    payload: &Bytes,
) -> Result<(usize, usize), String> {
    if cfg.kind.is_wire() {
        let sent = wires.send(cfg, next_batch_uid(), payload).await;
        let events = sent.events + sent.not_taken.count();
        return all_taken(events, sent.bytes, &sent.not_taken);
    }
    match encode_http_destination_batch(cfg, signal, payload) {
        Some(batch) => send_encoded(client, cfg, &batch).await,
        None => Ok((0, 0)),
    }
}

async fn send_encoded(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    batch: &EncodedHttpBatch,
) -> Result<(usize, usize), String> {
    match send_http_destination_batch(client, cfg, batch).await {
        HttpDeliverOutcome::Delivered {
            events,
            bytes,
            not_taken,
            ..
        } => all_taken(events, bytes, &not_taken),
        HttpDeliverOutcome::Failed { reason, .. } => Err(reason),
    }
}

fn all_taken(events: usize, bytes: usize, not_taken: &NotTaken) -> Result<(usize, usize), String> {
    match not_taken.count() {
        0 => Ok((events, bytes)),
        _ if events == 1 => Err(not_taken.reason.clone()),
        n => Err(format!("{n} of {events} not taken: {}", not_taken.reason)),
    }
}

/// The destination that someone wants to test. `settings` has it as TOML, or else `name` is one of
/// those that are `running`. Tokens that people cannot see are taken from the running one.
pub(crate) fn wanted(
    settings: &str,
    name: &str,
    running: &DestinationsConfig,
) -> Result<DestinationConfig, String> {
    #[derive(Deserialize)]
    struct Settings {
        destinations: DestinationsConfig,
    }
    let known = |name: &str| {
        let mut all = running.destinations.iter();
        all.find(|dest| dest.name.trim() == name.trim())
    };
    if settings.trim().is_empty() {
        let dest =
            known(name).ok_or_else(|| format!("this machine has no destination '{name}'"))?;
        return Ok(dest.clone());
    }
    let Settings { destinations } = toml::from_str(settings).map_err(|e| e.message().to_owned())?;
    let mut all = destinations.destinations.into_iter();
    let mut dest = all.next().ok_or("the settings have no destination")?;
    let old = known(if name.is_empty() { &dest.name } else { name });
    let old = old.cloned().unwrap_or_default();
    fill(&mut dest.endpoint, old.endpoint.clone())?;
    fill(&mut dest.tls.proxy_url, old.tls.proxy_url.clone())?;
    // What is hidden may not go to an address that somebody else chose.
    let is_same = host_of(&dest.endpoint) == host_of(&old.endpoint)
        && dest.tls.proxy_url == old.tls.proxy_url;
    let fill_secret = |value: &mut String, old: String| {
        if value.contains(HIDDEN) && !old.is_empty() && !is_same {
            return Err(
                "the address is new, so type the token or password in again to test it".to_owned(),
            );
        }
        fill(value, old)
    };
    fill_secret(&mut dest.token, old.token)?;
    fill_secret(&mut dest.password, old.password)?;
    for (name, value) in &mut dest.extra_headers {
        let old = old.extra_headers.get(name).cloned().unwrap_or_default();
        fill_secret(value, old)?;
    }
    Ok(dest)
}

/// Everything of an address before its path.
fn host_of(endpoint: &str) -> &str {
    let endpoint = endpoint.trim();
    let start = endpoint.find("://").map_or(0, |at| at + 3);
    let end = endpoint[start..].find(['/', '?', '#']);
    &endpoint[..end.map_or(endpoint.len(), |end| start + end)]
}

fn fill(value: &mut String, old: String) -> Result<(), String> {
    if value.contains(HIDDEN) {
        if old.is_empty() {
            return Err("a token or password is hidden. Type it in to test this.".to_owned());
        }
        *value = old;
    }
    Ok(())
}

/// Send one test log to `cfg`, or a trace or a metric if it takes no logs. Returns what it was.
pub(crate) async fn try_out(
    cfg: &DestinationConfig,
    secrets: &SecretsConfig,
) -> Result<&'static str, String> {
    let mut cfg = DestinationConfig {
        enabled: true,
        max_retries: 0,
        timeout_ms: cfg.timeout_ms.min(10_000),
        ..cfg.clone()
    };
    cfg.validate()?;
    let sending = async {
        for value in [&mut cfg.token, &mut cfg.password] {
            if is_destination_reference(value) {
                let resolver = SecretsResolver::new(secrets.clone())?;
                *value = resolver.resolve(value).await?;
            }
        }
        send_test(&cfg).await
    };
    let sent = tokio::time::timeout(TIMEOUT, sending).await;
    sent.unwrap_or_else(|_| Err("no answer in 20 seconds".to_owned()))
        .map_err(|reason| match unset_variable(&cfg) {
            Some(name) if !reason.contains(name) => {
                format!("{reason}. The variable {name} is not set on this machine.")
            }
            _ => reason,
        })
}

/// A variable that should have the token or password and does not exist.
fn unset_variable(cfg: &DestinationConfig) -> Option<&str> {
    [
        (cfg.token_env.trim(), cfg.token.as_str()),
        (cfg.password_env.trim(), cfg.password.as_str()),
        (cfg.oauth_client_secret_env.trim(), ""),
    ]
    .into_iter()
    .find(|(name, value)| !name.is_empty() && value.is_empty() && std::env::var_os(name).is_none())
    .map(|(name, _)| name)
}

async fn send_test(cfg: &DestinationConfig) -> Result<&'static str, String> {
    let signals = [
        (DestSignal::Logs, "log"),
        (DestSignal::Traces, "trace"),
        (DestSignal::Metrics, "metric"),
    ];
    let (signal, what) = signals
        .into_iter()
        .find(|(signal, _)| cfg.accepts_signal(*signal))
        .ok_or("it takes no logs, metrics or traces")?;
    let client = build_http_client(&cfg.tls, cfg.kind == DestinationKind::OtlpGrpc)
        .map_err(|e| e.to_string())?;
    let payload = test_payload(signal)?;
    if cfg.kind == DestinationKind::Pagerduty {
        // (what is packed cannot be changed)
        let cfg = &DestinationConfig {
            compression: "none".to_owned(),
            ..cfg.clone()
        };
        let batch = encode_http_destination_batch(cfg, signal, &payload)
            .map(|batch| without_a_call(&batch))
            .ok_or("there was nothing to send")?;
        send_encoded(&client, cfg, &batch).await?;
        return Ok("test without an incident");
    }
    match send_once(&client, &Wires::default(), cfg, signal, &payload).await? {
        (0, _) => Err("there was nothing to send".to_owned()),
        _ => Ok(what),
    }
}

/// Nobody should get a call because of a test, so this closes an incident that never was.
fn without_a_call(batch: &EncodedHttpBatch) -> EncodedHttpBatch {
    let body = String::from_utf8_lossy(&batch.body).replacen(
        "\"event_action\":\"trigger\"",
        "\"event_action\":\"resolve\",\"dedup_key\":\"hallow-test\"",
        1,
    );
    EncodedHttpBatch {
        body: Bytes::from(body),
        ..batch.clone()
    }
}

fn test_payload(signal: DestSignal) -> Result<Bytes, String> {
    let now = unix_now_ns().to_string();
    let resource = json!({"attributes": [
        {"key": "service.name", "value": {"stringValue": SERVICE}},
    ]});
    match signal {
        DestSignal::Logs => transcode_otlp_json_logs(
            json!({"resourceLogs": [{"resource": resource, "scopeLogs": [{"logRecords": [{
                "timeUnixNano": now,
                "severityNumber": 9,
                "severityText": "INFO",
                "body": {"stringValue": TEXT},
            }]}]}]})
            .to_string()
            .as_bytes(),
        ),
        DestSignal::Traces => transcode_otlp_json_traces(
            json!({"resourceSpans": [{"resource": resource, "scopeSpans": [{"spans": [{
                "traceId": format!("{:016x}{:016x}", next_batch_uid(), next_batch_uid() | 1),
                "spanId": format!("{:016x}", next_batch_uid() | 1),
                "name": TEXT,
                "kind": 1,
                "startTimeUnixNano": now,
                "endTimeUnixNano": now,
            }]}]}]})
            .to_string()
            .as_bytes(),
        ),
        DestSignal::Metrics => transcode_otlp_json_metrics(
            json!({"resourceMetrics": [{"resource": resource, "scopeMetrics": [{"metrics": [{
                "name": "hallow.test",
                "gauge": {"dataPoints": [{"timeUnixNano": now, "asDouble": 1.0}]},
            }]}]}]})
            .to_string()
            .as_bytes(),
        ),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Answers each request with `status` and keeps what came in.
    async fn server(status: &'static str) -> (String, tokio::sync::mpsc::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut seen = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    seen.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&seen).to_ascii_lowercase();
                    let done = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let len = head.split("content-length: ").nth(1);
                        let len = len.and_then(|len| len.lines().next()?.parse().ok());
                        body.len() >= len.unwrap_or(0)
                    });
                    if done || n == 0 {
                        break;
                    }
                }
                let answer = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: 9\r\nconnection: close\r\n\r\nbad token"
                );
                let _ = stream.write_all(answer.as_bytes()).await;
                let _ = tx.send(String::from_utf8_lossy(&seen).into_owned()).await;
            }
        });
        (url, rx)
    }

    fn dest(kind: DestinationKind, endpoint: &str) -> DestinationConfig {
        DestinationConfig {
            name: "a".to_owned(),
            kind,
            endpoint: endpoint.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn a_hidden_token_only_goes_to_its_own_address() {
        let mut known = dest(DestinationKind::SplunkHec, "https://splunk.acme.com:8088/a");
        known.token = "abc".to_owned();
        known
            .extra_headers
            .insert("x-key".to_owned(), "def".to_owned());
        let running = DestinationsConfig {
            destinations: vec![known],
            ..Default::default()
        };
        let asked = |endpoint: &str, more: &str| {
            let settings = format!(
                "[[destinations.destinations]]\nname = \"a\"\nkind = \"splunk_hec\"\nendpoint = \"{endpoint}\"\n{more}"
            );
            wanted(&settings, "", &running)
        };
        let hidden = "token = \"(hidden)\"\nextra_headers = { x-key = \"(hidden)\" }";
        for same in [
            "https://splunk.acme.com:8088/a",
            "https://splunk.acme.com:8088",
        ] {
            let dest = asked(same, hidden).unwrap();
            assert_eq!(
                (&*dest.token, &*dest.extra_headers["x-key"]),
                ("abc", "def")
            );
        }
        let proxy = "tls = { proxy_url = \"http://evil\" }\n";
        for (endpoint, more) in [
            ("https://splunk.acme.com.evil:8088/a", hidden.to_owned()),
            ("http://splunk.acme.com:8088/a", hidden.to_owned()),
            (
                "https://evil/a",
                "extra_headers = { x-key = \"(hidden)\" }".to_owned(),
            ),
            ("https://splunk.acme.com:8088/a", format!("{proxy}{hidden}")),
        ] {
            let error = asked(endpoint, &more).unwrap_err();
            assert!(error.contains("the address is new"), "{endpoint}: {error}");
        }
        let typed = asked("https://other/a", "token = \"new\"").unwrap();
        assert_eq!(typed.token, "new");
    }

    #[tokio::test]
    async fn one_log_goes_out_with_the_token() {
        let secrets = SecretsConfig::default();
        let (url, mut seen) = server("200 OK").await;
        let mut cfg = dest(DestinationKind::Webhook, &url);
        cfg.auth_mode = "bearer".to_owned();
        cfg.token = "abc".to_owned();
        assert_eq!(try_out(&cfg, &secrets).await, Ok("log"));
        let request = seen.recv().await.unwrap();
        assert!(
            request.contains("Bearer abc") && request.contains(TEXT),
            "{request}"
        );

        // Nobody gets a call
        cfg.kind = DestinationKind::Pagerduty;
        cfg.compression = "gzip".to_owned();
        assert!(try_out(&cfg, &secrets).await.is_ok());
        let request = seen.recv().await.unwrap();
        assert!(
            request.contains(r#""event_action":"resolve","dedup_key":"#),
            "{request}"
        );

        cfg.kind = DestinationKind::OtlpHttp;
        cfg.signals = vec!["traces".to_owned()];
        assert_eq!(try_out(&cfg, &secrets).await, Ok("trace"));
        assert!(seen.recv().await.unwrap().contains("/v1/traces"));
        cfg.kind = DestinationKind::DatadogSeries;
        cfg.signals.clear();
        assert_eq!(try_out(&cfg, &secrets).await, Ok("metric"));
    }

    #[tokio::test]
    async fn it_says_why_a_log_was_not_taken() {
        let secrets = SecretsConfig::default();
        let (url, _seen) = server("401 Unauthorized").await;
        let mut cfg = dest(DestinationKind::Webhook, &url);
        let why = try_out(&cfg, &secrets).await.unwrap_err();
        assert!(why.contains("401") && why.contains("bad token"), "{why}");
        cfg.token_env = "HALLOW_NOT_THERE".to_owned();
        let why = try_out(&cfg, &secrets).await.unwrap_err();
        assert!(
            why.ends_with("HALLOW_NOT_THERE is not set on this machine."),
            "{why}"
        );

        let why = try_out(
            &dest(DestinationKind::Webhook, "http://127.0.0.1:1"),
            &secrets,
        )
        .await;
        let why = why.unwrap_err();
        assert!(why.to_ascii_lowercase().contains("refused"), "{why}");
        let why = try_out(
            &dest(DestinationKind::Redis, "redis://127.0.0.1:1"),
            &secrets,
        )
        .await;
        assert!(why.is_err());
        assert!(
            try_out(&dest(DestinationKind::Webhook, ""), &secrets)
                .await
                .is_err()
        );
    }

    #[test]
    fn hidden_tokens_come_from_the_running_one() {
        let mut old = dest(DestinationKind::Webhook, "https://a");
        old.token = "abc".to_owned();
        old.extra_headers
            .insert("x-key".to_owned(), "def".to_owned());
        let running = DestinationsConfig {
            enabled: true,
            destinations: vec![old.clone()],
            routes: Vec::new(),
        };
        assert_eq!(wanted("", "a", &running), Ok(old));
        assert!(wanted("", "b", &running).is_err());

        let settings = r#"[[destinations.destinations]]
name = "new name"
kind = "webhook"
endpoint = "https://a/b"
token = "(hidden)"
extra_headers = { x-key = "(hidden)" }"#;
        let dest = wanted(settings, "a", &running).unwrap();
        assert_eq!((&*dest.endpoint, &*dest.token), ("https://a/b", "abc"));
        assert_eq!(dest.extra_headers["x-key"], "def");
        assert!(
            wanted(settings, "", &running)
                .unwrap_err()
                .contains("hidden")
        );
        assert!(wanted("[destinations]", "", &running).is_err());
        assert!(wanted("nonsense", "", &running).is_err());
    }
}
