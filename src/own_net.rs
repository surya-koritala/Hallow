//! Hallow on its own network layer (`crates/hnet`): TCP straight from the network card, without the
//! network code of Linux. `HALLOW_NET=enp39s0:0,1` names the interface and one core for each queue.

use crate::tls::{HttpClientError, RequestBody};
use bytes::Bytes;
use hnet::{Failed, Net, Post, Posts};
use http::{Request, Response, Uri};
use http_body_util::Full;
use hyper::body::Body;
use std::fmt::Write;
use std::net::SocketAddrV4;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, Waker};

static NET: OnceLock<(Net, Arc<Posts>)> = OnceLock::new();

/// The interface and the cores, if our own layer is on.
pub(crate) fn wanted() -> Option<(String, Vec<usize>)> {
    let setting = std::env::var("HALLOW_NET").ok()?;
    let (interface, cores) = setting.split_once(':')?;
    let cores = cores.split(',').map(|core| core.trim().parse().ok());
    Some((interface.to_owned(), cores.collect::<Option<_>>()?))
}

/// Keep it for as long as the program runs: destinations send over it until the end.
pub(crate) fn keep(net: Net) {
    let posts = Arc::clone(&net.posts);
    if std::env::var_os("HALLOW_NET_WATCH").is_some() {
        let watch = net.watch.clone();
        std::thread::spawn(move || {
            let mut before = vec![(0, 0, 0, 0); watch.len()];
            loop {
                std::thread::sleep(std::time::Duration::from_secs(2));
                for (n, seen) in watch.iter().enumerate() {
                    let Ok((c, dropped)) = seen.lock().map(|seen| *seen) else {
                        continue;
                    };
                    let now = (c.rounds, c.full, c.busy, c.packets_in);
                    let was = std::mem::replace(&mut before[n], now);
                    let (rounds, full, packets) = (now.0 - was.0, now.1 - was.1, now.3 - was.3);
                    println!(
                        "thread {n}: {rounds} rounds, {full} with packets, {} busy, {packets} packets, {} each, again {}, early {}, dropped {dropped:?}",
                        now.2 - was.2,
                        packets / full.max(1),
                        c.again,
                        c.early
                    );
                }
            }
        });
    }
    let _ = NET.set((net, posts));
}

/// Where a request goes, if our own layer can send it there.
pub(crate) fn takes(uri: &Uri) -> Option<SocketAddrV4> {
    NET.get()?;
    if uri.scheme_str() != Some("http") {
        return None;
    }
    Some(SocketAddrV4::new(
        uri.host()?.parse().ok()?,
        uri.port_u16().unwrap_or(80),
    ))
}

/// When the caller gives up, the request is not sent, or its connection is not used again.
struct GivesUp(Arc<AtomicBool>);

impl Drop for GivesUp {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(crate) async fn send(
    to: SocketAddrV4,
    request: Request<RequestBody>,
) -> Result<Response<Full<Bytes>>, HttpClientError> {
    let failed = |why: &str| HttpClientError::ProxyTunnelFailed(why.to_owned());
    let Some((_, posts)) = NET.get() else {
        return Err(failed("the network layer is off"));
    };
    let (head, body) = request.into_parts();
    let len = body.size_hint().exact().unwrap_or(0);
    let path = head.uri.path_and_query().map_or("/", |path| path.as_str());
    let mut text = String::with_capacity(512);
    let _ = write!(
        text,
        "{} {path} HTTP/1.1\r\nhost: {to}\r\ncontent-length: {len}\r\n",
        head.method
    );
    let mut text = text.into_bytes();
    for (name, value) in &head.headers {
        if name != http::header::HOST && name != http::header::CONTENT_LENGTH {
            for part in [name.as_str().as_bytes(), b": ", value.as_bytes(), b"\r\n"] {
                text.extend_from_slice(part);
            }
        }
    }
    text.extend_from_slice(b"\r\n");
    let mut parts = vec![Bytes::from(text)];
    let mut body = pin!(body);
    // (all of it is there already)
    while let Poll::Ready(Some(Ok(frame))) = body
        .as_mut()
        .poll_frame(&mut Context::from_waker(Waker::noop()))
    {
        parts.extend(frame.into_data());
    }
    let gives_up = GivesUp(Arc::default());
    let (tell, told) = tokio::sync::oneshot::channel();
    posts.add(Post {
        to,
        parts,
        cancelled: Arc::clone(&gives_up.0),
        done: Box::new(move |answer| {
            let _ = tell.send(answer);
        }),
    });
    let answer = match told.await {
        Ok(Ok(answer)) => answer,
        Ok(Err(Failed::NotSent)) => return Err(failed("no connection")),
        Ok(Err(Failed::Unknown)) | Err(_) => return Err(failed("the connection ended")),
    };
    let mut response = Response::builder().status(answer.status);
    for line in answer.head.split(|b| *b == b'\n').skip(1) {
        if let Some(colon) = line.iter().position(|b| *b == b':') {
            response = response.header(&line[..colon], line[colon + 1..].trim_ascii());
        }
    }
    response
        .body(Full::new(answer.body.into()))
        .map_err(|e| failed(&e.to_string()))
}
