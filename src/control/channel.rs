//! The line between a machine and its leader. The machine opens it, so no firewall has to let anyone
//! in, and the leader then asks over it what people want to see from this machine.
//!
//! It starts as one HTTP request to the leader. Once that is upgraded, the two change roles: the
//! leader sends HTTP/2 requests over the same connection, and the machine answers them.

use super::worker::WorkerAgentState;
use super::{ControlBody, ControlPlaneConfig};
use crate::config::LogLevel;
use crate::expr::percent_encode;
use crate::obslog::log_event;
use crate::tls::{HallowHttpClient, build_upgrade_client};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONNECTION, UPGRADE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const CONNECT_PATH: &str = "/api/v1/workers/connect";
/// What the connection is upgraded to.
pub const PROTOCOL: &str = "hallow-line";
/// How often each side checks that the other one is still there, and how long that may take.
pub const PING_EVERY: Duration = Duration::from_secs(20);
pub const PING_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long to wait after the line broke, and after the leader did not want one.
const RETRY: Duration = Duration::from_secs(1);
const RETRY_REFUSED: Duration = Duration::from_secs(30);
const MAX_REQUESTS: u32 = 100;

/// What a leader may ask a machine for.
fn is_allowed(method: &Method, path: &str) -> bool {
    match path {
        "/api/v1/capture" | "/api/v1/capture/stream" => method == Method::GET,
        "/api/v1/search"
        | "/api/v1/dlq/replay"
        | "/api/v1/stored/send"
        | "/api/v1/connections/test"
        | "/api/v1/collectors/test"
        | "/api/v1/found" => method == Method::POST,
        _ => false,
    }
}

/// Keep a line to the leader that `agent` talks to. `answer` answers what is allowed.
///
/// # Errors
/// When the TLS settings are not valid.
pub fn spawn_channel<A, F>(
    cfg: &ControlPlaneConfig,
    agent: Arc<WorkerAgentState>,
    answer: A,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<JoinHandle<()>, String>
where
    A: Fn(Request<Incoming>) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = Response<ControlBody>> + Send + 'static,
{
    let line = Line {
        client: build_upgrade_client(&cfg.tls).map_err(|e| e.to_string())?,
        token: cfg.resolve_auth_token(),
        query: format!(
            "worker={}&group={}",
            percent_encode(&cfg.worker_name()),
            percent_encode(&cfg.worker_group)
        ),
    };
    Ok(tokio::spawn(async move {
        let mut refused = false;
        loop {
            let pause = if refused { RETRY_REFUSED } else { RETRY };
            tokio::select! {
                _ = shutdown_rx.changed() => return,
                () = tokio::time::sleep(pause) => {}
            }
            let leader = agent.leader();
            if leader.is_empty() {
                continue;
            }
            let hold = async {
                match line.open(&leader).await {
                    Ok(io) => {
                        log_event(LogLevel::Info, "leader_line_open", &[("leader", &leader)]);
                        serve(io, answer.clone()).await;
                        false
                    }
                    Err(is_refused) => is_refused,
                }
            };
            refused = tokio::select! {
                _ = shutdown_rx.changed() => return,
                refused = hold => refused,
                () = agent.leaves(&leader) => false,
            };
        }
    }))
}

struct Line {
    client: HallowHttpClient,
    token: Option<String>,
    query: String,
}

impl Line {
    /// Ask `leader` for a line. An error says whether it answered that it does not want one.
    async fn open(&self, leader: &str) -> Result<Upgraded, bool> {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(format!("{leader}{CONNECT_PATH}?{}", self.query))
            .header(CONNECTION, "upgrade")
            .header(UPGRADE, PROTOCOL);
        if let Some(token) = &self.token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request.body(Full::new(Bytes::new())).map_err(|_| true)?;
        let asked = tokio::time::timeout(CONNECT_TIMEOUT, self.client.request(request));
        let resp = asked.await.map_err(|_| false)?.map_err(|_| false)?;
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            // (a leader that has just started does not know this machine before its next heartbeat)
            return Err(resp.status() != StatusCode::CONFLICT);
        }
        hyper::upgrade::on(resp).await.map_err(|_| false)
    }
}

/// Answer the leader until the line breaks.
async fn serve<A, F>(io: Upgraded, answer: A)
where
    A: Fn(Request<Incoming>) -> F + Clone + Send + Sync + 'static,
    F: Future<Output = Response<ControlBody>> + Send + 'static,
{
    let service = service_fn(move |req: Request<Incoming>| {
        let answer = answer.clone();
        async move {
            Ok::<_, Infallible>(if is_allowed(req.method(), req.uri().path()) {
                answer(req).await
            } else {
                super::api::json_resp(
                    StatusCode::FORBIDDEN,
                    super::json_error("a leader cannot ask this"),
                )
            })
        }
    });
    let mut server = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    server
        .timer(TokioTimer::new())
        .keep_alive_interval(PING_EVERY)
        .keep_alive_timeout(PING_TIMEOUT)
        .max_concurrent_streams(MAX_REQUESTS);
    let _ = server.serve_connection(io, service).await;
}
