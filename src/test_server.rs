//! A small HTTP server for tests. It gives the answers of a script, one after the other.

use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};

/// Starts it. When the script is over, the last answer is repeated. Returns its address, and a list
/// of the requests that come in, each with its head and its body.
pub(crate) async fn start(
    script: Vec<(u16, String)>,
) -> (String, Arc<Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let requests = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let (head, body) = read_request(&mut stream).await;
            let (status, answer) = {
                let mut requests = requests.lock().unwrap();
                requests.push((head, body));
                script[(requests.len() - 1).min(script.len() - 1)].clone()
            };
            let length = answer.len();
            let answer = format!(
                "HTTP/1.1 {status} X\r\ncontent-length: {length}\r\nconnection: close\r\n\r\n{answer}"
            );
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    (url, seen)
}

async fn read_request(stream: &mut TcpStream) -> (String, String) {
    let mut seen = Vec::new();
    let mut part = [0u8; 4096];
    loop {
        let n = stream.read(&mut part).await.unwrap_or(0);
        seen.extend_from_slice(&part[..n]);
        let text = String::from_utf8_lossy(&seen).into_owned();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let lower = head.to_ascii_lowercase();
            let length = lower.split("content-length: ").nth(1);
            let length = length.and_then(|length| length.lines().next()?.parse().ok());
            if seen.len() - head.len() - 4 >= length.unwrap_or(0) {
                return (head.to_owned(), body.to_owned());
            }
        }
        if n == 0 {
            return (text, String::new());
        }
    }
}
