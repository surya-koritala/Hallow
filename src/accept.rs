//! Takes the connections of all servers and sources.

use crate::config::LogLevel;
use crate::obslog::RateLimitedLog;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// How long a client may take to agree on the encryption.
const TLS_TIME: Duration = Duration::from_secs(5);
/// How long a client may take to send the headers of a request, also after its last one.
const HEADERS_TIME: Duration = Duration::from_mins(5);
const AFTER_AN_ERROR: Duration = Duration::from_millis(50);

/// Places for the connections of all clients. What is left of the files that the system lets a
/// program open is for disk queues, archives and destinations.
static PLACES: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    let files = usize::try_from(open_files()).unwrap_or(usize::MAX);
    Arc::new(Semaphore::new((files / 4 * 3).clamp(64, 1_000_000)))
});
static LOG: RateLimitedLog = RateLimitedLog::new();
static TLS_LOG: RateLimitedLog = RateLimitedLog::new();

/// How many files this program may have open.
fn open_files() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile);
        limit.current.unwrap_or(u64::MAX)
    }
    #[cfg(not(target_os = "linux"))]
    {
        10_000
    }
}

/// A connection has it until it ends.
#[derive(Debug)]
pub(crate) struct Place(#[allow(dead_code)] Option<OwnedSemaphorePermit>);

impl Place {
    /// Waits while too many connections are open.
    pub(crate) async fn free() -> Self {
        if let Ok(permit) = Arc::clone(&PLACES).try_acquire_owned() {
            return Self(Some(permit));
        }
        LOG.emit(
            LogLevel::Warn,
            "too_many_connections",
            &[(
                "message",
                "new ones wait until others end. Raise the number of files that this program may open (ulimit -n, LimitNOFILE)",
            )],
        );
        Self(Arc::clone(&PLACES).acquire_owned().await.ok())
    }
}

/// The next connection of a client.
pub(crate) async fn client(listener: &TcpListener) -> (TcpStream, SocketAddr, Place) {
    let place = Place::free().await;
    let (stream, peer) = any(listener).await;
    (stream, peer, place)
}

/// The next connection, however many there are. This is for the health checks.
pub(crate) async fn any(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                return (stream, peer);
            }
            Err(e) => after_error(&e).await,
        }
    }
}

/// The client can be gone already. Without files for a new connection it waits in the kernel, and
/// trying again at once would only keep a core busy.
pub(crate) async fn after_error(e: &std::io::Error) {
    if !matches!(
        e.kind(),
        ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted
    ) {
        LOG.emit(
            LogLevel::Warn,
            "connection_not_taken",
            &[("error", &e.to_string())],
        );
        tokio::time::sleep(AFTER_AN_ERROR).await;
    }
}

/// Agree with the client of `listener` on the encryption.
pub(crate) async fn tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
    listener: &str,
) -> Option<TlsStream<TcpStream>> {
    let error = match tokio::time::timeout(TLS_TIME, acceptor.accept(stream)).await {
        Ok(Ok(stream)) => return Some(stream),
        Ok(Err(e)) => e.to_string(),
        Err(_) => "timeout".to_owned(),
    };
    TLS_LOG.emit(
        LogLevel::Warn,
        "tls_handshake_failed",
        &[("listener", listener), ("error", &error)],
    );
    None
}

/// What reads the requests of a connection.
pub(crate) fn http_server() -> auto::Builder<TokioExecutor> {
    let mut server = auto::Builder::new(TokioExecutor::new());
    server
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADERS_TIME);
    server
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_connection_has_a_place_until_it_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let most = PLACES.available_permits();
        let (_stream, _, place) = client(&listener).await;
        assert!(PLACES.available_permits() < most);
        drop(place);
        // Files and destinations have some left.
        assert!(u64::try_from(most).unwrap() < open_files().max(65));
    }

    #[tokio::test]
    async fn errors_do_not_keep_a_core_busy() {
        let now = std::time::Instant::now();
        after_error(&std::io::Error::from_raw_os_error(24)).await;
        assert!(now.elapsed() >= AFTER_AN_ERROR);
    }
}
