//! hbench IFACE LISTEN TO SECS: lines in over our own TCP, JSON lists out as HTTP requests.
use bytes::Bytes;
use hnet::{Config, Handler, Net, Post, Posts};
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BODY: usize = 900 * 1024;

#[derive(Default)]
struct Totals {
    logs_in: AtomicU64,
    logs_out: AtomicU64,
    failed: AtomicU64,
    waiting: AtomicUsize,
}

type Pool = Arc<Mutex<Vec<Vec<u8>>>>;
struct Pooled(Vec<u8>, Pool);
impl AsRef<[u8]> for Pooled {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for Pooled {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.0);
        buf.clear();
        self.1.lock().unwrap().push(buf);
    }
}

struct Lines {
    to: SocketAddrV4,
    posts: Arc<Posts>,
    totals: Arc<Totals>,
    body: Vec<u8>,
    logs: u64,
    since: Instant,
    rounds: u32,
    pool: Pool,
}

impl Lines {
    fn line(&mut self, line: &[u8]) {
        self.body.extend_from_slice(if self.body.is_empty() {
            b"[{\"body\":\""
        } else {
            b",{\"body\":\""
        });
        self.body.extend_from_slice(line);
        self.body.extend_from_slice(b"\"}");
        self.logs += 1;
        if self.body.len() >= BODY {
            self.send();
        }
    }

    fn send(&mut self) {
        self.body.push(b']');
        let next = self
            .pool
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(BODY + 70_000));
        let body = std::mem::replace(&mut self.body, next);
        let (len, logs, totals) = (
            body.len(),
            std::mem::take(&mut self.logs),
            Arc::clone(&self.totals),
        );
        totals.logs_in.fetch_add(logs, Relaxed);
        totals.waiting.fetch_add(len, Relaxed);
        let body = Bytes::from_owner(Pooled(body, Arc::clone(&self.pool)));
        self.posts.add(Post {
            to: self.to,
            parts: vec![hnet::head(self.to, "/logs", len).into(), body],
            done: Box::new(move |answer| {
                totals.waiting.fetch_sub(len, Relaxed);
                match answer {
                    Ok(answer) if answer.status == 200 => totals.logs_out.fetch_add(logs, Relaxed),
                    _ => totals.failed.fetch_add(logs, Relaxed),
                };
            }),
            cancelled: Arc::new(AtomicBool::new(false)),
        });
        self.since = Instant::now();
    }
}

impl Handler for Lines {
    /// The start of a line whose end did not come yet.
    type Conn = Vec<u8>;
    fn open(&mut self, _: SocketAddrV4) -> Vec<u8> {
        Vec::new()
    }
    fn data(&mut self, rest: &mut Vec<u8>, mut data: &[u8]) {
        if !rest.is_empty() {
            let Some(end) = data.iter().position(|b| *b == b'\n') else {
                return rest.extend_from_slice(data);
            };
            rest.extend_from_slice(&data[..end]);
            let line = std::mem::take(rest);
            self.line(&line);
            *rest = line;
            rest.clear();
            data = &data[end + 1..];
        }
        while let Some(end) = find_end(data) {
            self.line(&data[..end]);
            data = &data[end + 1..];
        }
        rest.extend_from_slice(data);
    }
    fn round(&mut self, _: &mut Vec<u8>) {}
    fn close(&mut self, rest: Vec<u8>) {
        if !rest.is_empty() {
            self.line(&rest);
        }
    }
    fn takes_more(&mut self) -> bool {
        self.rounds = self.rounds.wrapping_add(1);
        if self.rounds.is_multiple_of(1024)
            && !self.body.is_empty()
            && self.since.elapsed() > Duration::from_millis(50)
        {
            self.send();
        }
        self.totals.waiting.load(Relaxed) < 64 << 20
    }
}

fn find_end(data: &[u8]) -> Option<usize> {
    let p = unsafe { libc::memchr(data.as_ptr().cast(), 10, data.len()) };
    (!p.is_null()).then(|| p as usize - data.as_ptr() as usize)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let to: SocketAddrV4 = args[3].parse().expect("IP:PORT");
    let secs: u64 = args.get(4).map_or(30, |s| s.parse().expect("seconds"));
    let totals = Arc::new(Totals::default());
    let config = Config {
        interface: args[1].clone(),
        bind: None,
        listen: args[2].parse().expect("port"),
        cores: vec![0, 1],
        ports: (61000, 65000),
        most_out: 16,
    };
    let net = Net::start(config, |_, posts| Lines {
        to,
        posts: Arc::clone(posts),
        totals: Arc::clone(&totals),
        body: Vec::with_capacity(BODY + 70_000),
        logs: 0,
        since: Instant::now(),
        rounds: 0,
        pool: Pool::default(),
    })
    .expect("start");
    println!("zero copy: {}", net.is_zero_copy);
    let (mut before, start) = (0, Instant::now());
    while start.elapsed().as_secs() < secs {
        std::thread::sleep(Duration::from_secs(1));
        let out = totals.logs_out.load(Relaxed);
        if out == before {
            continue;
        }
        let seen: Vec<_> = net.watch.iter().map(|w| *w.lock().unwrap()).collect();
        println!(
            "{:>9} logs/s | in {} out {} failed {} waiting {} MB | {}",
            out - before,
            totals.logs_in.load(Relaxed),
            out,
            totals.failed.load(Relaxed),
            totals.waiting.load(Relaxed) >> 20,
            seen.iter()
                .map(|(c, d)| format!(
                    "pk in {} out {} again {} early {} broken {} drop {:?}",
                    c.packets_in, c.packets_out, c.again, c.early, c.broken, d
                ))
                .collect::<Vec<_>>()
                .join(" | ")
        );
        before = out;
    }
}
