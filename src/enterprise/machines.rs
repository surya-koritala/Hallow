// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! What the leader asks its machines: live logs, searches, tests and sending saved logs again. It
//! asks over the line that each machine opens (see [`crate::control::channel`]), or at the address
//! that an older machine reports.

use crate::control::api::{LiveQuery, json_resp, sse_resp};
use crate::control::channel::{PING_EVERY, PING_TIMEOUT, PROTOCOL};
use crate::control::{ControlBody, json_error};
use crate::tls::HallowHttpClient;
use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, UPGRADE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http2::{self, SendRequest};
use hyper_util::rt::{TokioExecutor, TokioTimer};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// How long a machine may take until it starts to answer.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_ANSWER_BYTES: usize = 32 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 1024 * 1024;
/// The most machines whose live logs one person watches at once.
const MAX_WATCHED: usize = 50;
/// How long to wait before a machine that stopped answering is asked for its live logs again.
const WATCH_AGAIN: Duration = Duration::from_secs(2);

/// A machine that is running, as its last heartbeat said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Machine {
    pub id: String,
    pub group: String,
    /// Where it answers when it has no line.
    pub admin_url: String,
}

type Sender = SendRequest<Full<Bytes>>;

#[derive(Default)]
struct Open {
    /// The number of the line and the line, by machine.
    lines: HashMap<String, (u64, Sender)>,
    last: u64,
    /// The leader stops, so there are no new lines.
    closed: bool,
}

/// The lines that machines opened.
pub(crate) struct Machines {
    open: Mutex<Open>,
    http: HallowHttpClient,
}

impl std::fmt::Debug for Machines {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Machines")
            .field("lines", &self.open().lines.len())
            .finish_non_exhaustive()
    }
}

impl Machines {
    pub(crate) fn new(http: HallowHttpClient) -> Self {
        Self {
            open: Mutex::default(),
            http,
        }
    }

    fn open(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn has_line(&self, machine: &str) -> bool {
        self.open().lines.contains_key(machine)
    }

    /// Hang up on every machine.
    pub(crate) fn close(&self) {
        let mut open = self.open();
        open.closed = true;
        open.lines.clear();
    }

    /// Take the line that `machine` offers. A new one takes the place of the last one.
    pub(crate) fn accept(
        self: &Arc<Self>,
        mut req: Request<Incoming>,
        machine: String,
    ) -> Response<ControlBody> {
        let wanted = req.headers().get(UPGRADE);
        if wanted.is_none_or(|name| !name.as_bytes().eq_ignore_ascii_case(PROTOCOL.as_bytes())) {
            let msg = "machines of a fleet open a line here";
            return json_resp(StatusCode::UPGRADE_REQUIRED, json_error(msg));
        }
        let upgrade = hyper::upgrade::on(&mut req);
        let all = Arc::clone(self);
        tokio::spawn(async move {
            let Ok(io) = upgrade.await else {
                return;
            };
            let mut client = http2::Builder::new(TokioExecutor::new());
            client
                .timer(TokioTimer::new())
                .keep_alive_interval(PING_EVERY)
                .keep_alive_timeout(PING_TIMEOUT)
                .keep_alive_while_idle(true);
            let Ok((sender, line)) = client.handshake(io).await else {
                return;
            };
            let Some(number) = all.add(&machine, sender) else {
                return;
            };
            // (ends when the machine hangs up, or when nobody has the sender any more)
            let _ = line.await;
            let mut open = all.open();
            if open.lines.get(&machine).is_some_and(|(n, _)| *n == number) {
                open.lines.remove(&machine);
            }
        });
        let mut resp = json_resp(StatusCode::SWITCHING_PROTOCOLS, String::new());
        let headers = resp.headers_mut();
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(UPGRADE, HeaderValue::from_static(PROTOCOL));
        resp
    }

    fn add(&self, machine: &str, sender: Sender) -> Option<u64> {
        let mut open = self.open();
        if open.closed {
            return None;
        }
        open.last += 1;
        let number = open.last;
        open.lines.insert(machine.to_owned(), (number, sender));
        Some(number)
    }

    /// Ask a machine for `path`.
    ///
    /// # Errors
    /// When it cannot be reached.
    pub(crate) async fn ask(
        &self,
        machine: &Machine,
        method: Method,
        path: &str,
        body: Bytes,
        timeout: Duration,
    ) -> Result<Response<Incoming>, String> {
        let line = self.open().lines.get(&machine.id).map(|(_, s)| s.clone());
        let base = match &line {
            Some(_) => "http://machine",
            None if machine.admin_url.is_empty() => {
                return Err(format!("{} is not connected", machine.id));
            }
            None => machine.admin_url.trim_end_matches('/'),
        };
        let req = Request::builder()
            .method(method)
            .uri(format!("{base}{path}"))
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(body))
            .map_err(|e| e.to_string())?;
        let answer = async {
            match line {
                Some(mut line) => {
                    line.ready().await.map_err(|e| e.to_string())?;
                    line.send_request(req).await.map_err(|e| e.to_string())
                }
                None => self.http.request(req).await.map_err(|e| e.to_string()),
            }
        };
        tokio::time::timeout(timeout, answer)
            .await
            .unwrap_or_else(|_| Err(format!("{} does not answer", machine.id)))
    }

    /// Ask a machine and read its whole answer.
    ///
    /// # Errors
    /// When it cannot be reached or its answer is too long.
    pub(crate) async fn fetch(
        &self,
        machine: &Machine,
        method: Method,
        path: &str,
        body: Bytes,
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), String> {
        let resp = self.ask(machine, method, path, body, timeout).await?;
        let status = resp.status();
        let read = Limited::new(resp.into_body(), MAX_ANSWER_BYTES).collect();
        let body = tokio::time::timeout(timeout, read)
            .await
            .map_err(|_| format!("{} does not answer", machine.id))?
            .map_err(|e| e.to_string())?;
        Ok((status, body.to_bytes()))
    }

    /// Ask all of these machines the same at once. Those that do not answer with JSON are left out.
    pub(crate) async fn fetch_all(
        self: &Arc<Self>,
        machines: Vec<Machine>,
        method: &Method,
        path: &str,
        timeout: Duration,
    ) -> Vec<(Machine, Value)> {
        let mut asked = JoinSet::new();
        for machine in machines {
            let (all, method, path) = (Arc::clone(self), method.clone(), path.to_owned());
            asked.spawn(async move {
                let answer = all
                    .fetch(&machine, method, &path, Bytes::new(), timeout)
                    .await;
                let (status, body) = answer.ok()?;
                let body = serde_json::from_slice(&body).ok()?;
                status.is_success().then_some((machine, body))
            });
        }
        let mut answers: Vec<_> = asked.join_all().await.into_iter().flatten().collect();
        answers.sort_by(|a, b| a.0.id.cmp(&b.0.id));
        answers
    }

    /// The next live logs of these machines, or their recent ones, oldest first. Each says where it
    /// is from. `query` is as for one machine.
    pub(crate) async fn live_events(
        self: &Arc<Self>,
        mut machines: Vec<Machine>,
        query: &str,
        wanted: &LiveQuery,
    ) -> Vec<Value> {
        machines.truncate(MAX_WATCHED);
        let path = format!("/api/v1/capture?{query}");
        let timeout = ANSWER_TIMEOUT + wanted.wait.unwrap_or_default();
        let answers = self.fetch_all(machines, &Method::GET, &path, timeout).await;
        let mut events = Vec::new();
        for (machine, mut answer) in answers {
            if let Some(Value::Array(found)) = answer.get_mut("events").map(Value::take) {
                events.extend(found.into_iter().filter_map(|mut event| {
                    let fields = event.as_object_mut()?;
                    fields.insert("worker".to_owned(), json!(machine.id));
                    fields.insert("group".to_owned(), json!(machine.group));
                    Some(event)
                }));
            }
        }
        events.sort_by_key(|event| event["timestamp_ns"].as_u64());
        let too_many = events.len().saturating_sub(wanted.filter.max_events);
        events.drain(..too_many);
        events
    }

    /// The live logs of these machines as they come, in one stream.
    pub(crate) fn watch(
        self: &Arc<Self>,
        mut machines: Vec<Machine>,
        query: &str,
        wanted: &LiveQuery,
    ) -> Response<ControlBody> {
        let running = machines.len();
        machines.truncate(MAX_WATCHED);
        let count = machines.len();
        let share = wanted
            .per_second
            .unwrap_or(100)
            .div_ceil(u32::try_from(count).unwrap_or(1).max(1));
        let path = format!("/api/v1/capture/stream?{query}&per_second={share}");
        let (out, events) = mpsc::channel::<Bytes>(64);
        let first = json!({ "running": running, "watched": count });
        let _ = out.try_send(Bytes::from(format!("event: machines\ndata: {first}\n\n")));
        for machine in machines {
            let (all, path, out) = (Arc::clone(self), path.clone(), out.clone());
            tokio::spawn(async move {
                tokio::select! {
                    () = out.closed() => {}
                    () = all.pass_on(&machine, &path, &out) => {}
                }
            });
        }
        sse_resp(events)
    }

    /// Pass on the live logs of one machine until nobody listens.
    async fn pass_on(&self, machine: &Machine, path: &str, out: &mpsc::Sender<Bytes>) {
        let about = json!({ "worker": machine.id, "group": machine.group }).to_string();
        let about = about.trim_end_matches('}');
        let mut is_known_silent = false;
        loop {
            let asked = self.ask(machine, Method::GET, path, Bytes::new(), ANSWER_TIMEOUT);
            match asked.await {
                Ok(resp) if resp.status().is_success() => {
                    is_known_silent = false;
                    let mut body = resp.into_body();
                    let mut unread = Vec::new();
                    while let Some(Ok(frame)) = body.frame().await {
                        unread.extend_from_slice(frame.data_ref().map_or(&[][..], |data| data));
                        while let Some(end) = unread.windows(2).position(|two| two == b"\n\n") {
                            let event = tagged(&unread[..end], about);
                            unread.drain(..end + 2);
                            if out.send(Bytes::from(event)).await.is_err() {
                                return;
                            }
                        }
                        if unread.len() > MAX_EVENT_BYTES {
                            break;
                        }
                    }
                }
                _ if !is_known_silent => {
                    is_known_silent = true;
                    let event = format!("event: silent\ndata: {about}}}\n\n");
                    if out.send(Bytes::from(event)).await.is_err() {
                        return;
                    }
                }
                _ => {}
            }
            tokio::time::sleep(WATCH_AGAIN).await;
        }
    }
}

/// An event of one machine with `about` (the start of a JSON object) put into its data.
fn tagged(event: &[u8], about: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(event.len() + about.len() + 8);
    for line in event.split(|&b| b == b'\n') {
        if let Some(object) = line.strip_prefix(b"data: {") {
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(about.as_bytes());
            out.push(b',');
            out.extend_from_slice(object);
        } else {
            out.extend_from_slice(line);
        }
        out.push(b'\n');
    }
    out.push(b'\n');
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::ClientTlsConfig;
    use crate::tls::build_http_client;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;

    /// An older machine, which answers at its address.
    async fn older_machine(id: &str) -> Machine {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path_and_query().unwrap().as_str();
                    Ok::<_, Infallible>(match path {
                        "/api/v1/capture?x" => json_resp(
                            StatusCode::OK,
                            r#"{"events":[7,{"timestamp_ns":2},{"timestamp_ns":1}]}"#.to_owned(),
                        ),
                        "/api/v1/capture/stream?x&per_second=2" => {
                            let (out, events) = mpsc::channel(8);
                            // (what is sent together is not what belongs together)
                            for part in [": hello\n\nevent: tele", "metry\ndata: {\"a\":1}\n", "\n"]
                            {
                                out.send(Bytes::from(part)).await.unwrap();
                            }
                            sse_resp(events)
                        }
                        _ => json_resp(StatusCode::IM_A_TEAPOT, path.to_owned()),
                    })
                });
                let http = hyper::server::conn::http1::Builder::new();
                tokio::spawn(http.serve_connection(TokioIo::new(stream), service));
            }
        });
        machine(id, &admin_url)
    }

    fn machine(id: &str, admin_url: &str) -> Machine {
        Machine {
            id: id.to_owned(),
            group: "web".to_owned(),
            admin_url: admin_url.to_owned(),
        }
    }

    fn machines() -> Arc<Machines> {
        let http = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        Arc::new(Machines::new(http))
    }

    #[tokio::test]
    async fn older_and_silent_machines_are_asked_too() {
        let all = machines();
        let two = vec![
            older_machine("old").await,
            machine("gone", "http://127.0.0.1:1"),
        ];
        let wanted = LiveQuery::parse(Some("max_events=1")).unwrap();
        let events = all.live_events(two.clone(), "x", &wanted).await;
        let newest = json!({ "timestamp_ns": 2, "worker": "old", "group": "web" });
        assert_eq!(events, [newest]);

        let wanted = LiveQuery::parse(Some("per_second=3")).unwrap();
        let mut stream = all.watch(two, "x", &wanted).into_body();
        let mut seen = String::new();
        while !(seen.contains("telemetry") && seen.contains("silent")) {
            let frame = tokio::time::timeout(Duration::from_secs(5), stream.frame()).await;
            let frame = frame.unwrap().unwrap().unwrap();
            seen.push_str(&String::from_utf8_lossy(frame.data_ref().unwrap()));
        }
        let of = |worker: &str| format!(r#"{{"group":"web","worker":"{worker}""#);
        assert!(seen.starts_with("event: machines\ndata: {\"running\":2,\"watched\":2}\n\n"));
        let log = format!("event: telemetry\ndata: {},\"a\":1}}\n\n", of("old"));
        assert!(seen.contains(&log), "{seen}");
        let silent = format!("event: silent\ndata: {}}}\n\n", of("gone"));
        assert!(seen.contains(&silent), "{seen}");
    }

    #[tokio::test]
    async fn what_cannot_be_asked_says_why() {
        let all = machines();
        let ask = |machine: Machine| {
            let all = Arc::clone(&all);
            async move {
                let timeout = Duration::from_secs(5);
                all.fetch(&machine, Method::POST, "/x", Bytes::new(), timeout)
                    .await
            }
        };
        let teapot = (StatusCode::IM_A_TEAPOT, Bytes::from("/x"));
        assert_eq!(ask(older_machine("old").await).await, Ok(teapot));
        let no_line = ask(machine("new", "")).await;
        assert_eq!(no_line, Err("new is not connected".to_owned()));
        assert!(ask(machine("gone", "http://127.0.0.1:1")).await.is_err());
        assert!(!all.has_line("new"));
        all.close();
        assert!(format!("{all:?}").contains("lines: 0"));
    }
}
