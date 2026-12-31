// Sender and receiver. Every log has its own number, and the receiver ticks each one off.
// Build: rustc --edition 2021 -O endure.rs
//   endure sink DATA_ADDR CTL_ADDR
//   endure load --to ADDR --ctl CTL_ADDR [--proto syslog|hec] --steps RATE:SECS,... (RATE 0 = as fast as it can)
//               [--size N | --mix SIZE:WEIGHT,...] [--conns N] [--threads N] [--reconnect BATCHES] [--batch-kb N]
//               [--drain SECS] [--pidfile F] [--du DIR] [--log FILE.ndjson] [--name NAME] [--stop-broken 1]
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn now_us() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as u64
}
fn put(dst: &mut [u8], mut n: u64) {
    for d in dst.iter_mut().rev() {
        *d = b'a' + (n % 10) as u8;
        n /= 10;
    }
}
fn get(src: &[u8]) -> Option<u64> {
    let mut n = 0u64;
    for &b in src {
        if !(b'a'..=b'j').contains(&b) {
            return None;
        }
        n = n * 10 + u64::from(b - b'a');
    }
    Some(n)
}
/// Position of the next '~' or '@'.
fn find(b: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    while i + 64 <= b.len() {
        let mut hit = 0u8;
        for &x in &b[i..i + 64] {
            hit |= u8::from(x == b'~') | u8::from(x == b'@');
        }
        if hit != 0 {
            break;
        }
        i += 64;
    }
    b[i..].iter().position(|&x| x == b'~' || x == b'@').map(|p| i + p)
}

// ---- latency histogram, 16 parts per power of two
const HB: usize = 40 * 16;
struct Hist(Vec<AtomicU64>);
impl Hist {
    fn new() -> Self {
        Self((0..HB).map(|_| AtomicU64::new(0)).collect())
    }
    fn idx(us: u64) -> usize {
        let v = us.max(16);
        let p = 63 - v.leading_zeros() as usize;
        (((p - 4) * 16) + ((v >> (p - 4)) & 15) as usize).min(HB - 1)
    }
    fn val(i: usize) -> u64 {
        ((16 + (i % 16)) as u64) << (i / 16)
    }
    fn take(&self) -> (f64, f64, f64, f64) {
        let c: Vec<u64> = self.0.iter().map(|a| a.swap(0, Relaxed)).collect();
        let n: u64 = c.iter().sum();
        let q = |f: f64| {
            let mut left = (n as f64 * f).ceil() as u64;
            for (i, &x) in c.iter().enumerate() {
                if x >= left && x > 0 {
                    return Self::val(i) as f64 / 1000.0;
                }
                left = left.saturating_sub(x);
            }
            0.0
        };
        if n == 0 { (0.0, 0.0, 0.0, 0.0) } else { (q(0.5), q(0.99), q(0.999), q(1.0)) }
    }
}

// ---- sink
const CHUNK: usize = 65536;
struct Chunk {
    bits: Vec<AtomicU64>,
    n: AtomicU32,
}
#[derive(Clone)]
enum Slot {
    Empty,
    Live(Arc<Chunk>),
    Done,
}
#[derive(Default)]
struct Conn(Mutex<Vec<Slot>>);
struct Sink {
    conns: RwLock<HashMap<u32, Arc<Conn>>>,
    uniq: AtomicU64,
    dup: AtomicU64,
    broken: AtomicU64,
    leaks: AtomicU64,
    bytes: AtomicU64,
    wire: AtomicU64,
    reqs: AtomicU64,
    refused: AtomicU64,
    open: AtomicUsize,
    sec: Hist,
    step: Hist,
    mode: AtomicUsize, // 0 ok, 1 answer 503, 2 never answer, 3 down, 4 count and cut, 5 answer 429
    delay_ms: AtomicU64,
    run: AtomicUsize,
}
impl Sink {
    fn new() -> Self {
        Self {
            conns: RwLock::default(),
            uniq: AtomicU64::new(0),
            dup: AtomicU64::new(0),
            broken: AtomicU64::new(0),
            leaks: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            wire: AtomicU64::new(0),
            reqs: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            open: AtomicUsize::new(0),
            sec: Hist::new(),
            step: Hist::new(),
            mode: AtomicUsize::new(0),
            delay_ms: AtomicU64::new(0),
            run: AtomicUsize::new(0),
        }
    }
    fn reset(&self) {
        self.run.fetch_add(1, Relaxed);
        self.conns.write().unwrap().clear();
        for a in [&self.uniq, &self.dup, &self.broken, &self.leaks, &self.bytes, &self.wire, &self.reqs, &self.refused] {
            a.store(0, Relaxed);
        }
        self.sec.take();
        self.step.take();
    }
    fn chunk(&self, c: u32, i: usize) -> Option<Arc<Chunk>> {
        let conn = self.conns.read().unwrap().get(&c).cloned();
        let conn = conn.unwrap_or_else(|| self.conns.write().unwrap().entry(c).or_default().clone());
        let mut v = conn.0.lock().unwrap();
        if v.len() <= i {
            v.resize(i + 1, Slot::Empty);
        }
        if matches!(v[i], Slot::Empty) {
            v[i] = Slot::Live(Arc::new(Chunk { bits: (0..CHUNK / 64).map(|_| AtomicU64::new(0)).collect(), n: AtomicU32::new(0) }));
        }
        if let Slot::Live(a) = &v[i] { Some(a.clone()) } else { None }
    }
    fn tick(&self, cache: &mut HashMap<u32, (usize, Option<Arc<Chunk>>)>, c: u32, s: u64) -> bool {
        let i = s as usize / CHUNK;
        let bit = s as usize % CHUNK;
        let e = cache.entry(c).or_insert((usize::MAX, None));
        if e.0 != i {
            *e = (i, self.chunk(c, i));
        }
        let Some(ch) = &e.1 else { return false };
        if ch.bits[bit / 64].fetch_or(1 << (bit % 64), Relaxed) & (1 << (bit % 64)) != 0 {
            return false;
        }
        if ch.n.fetch_add(1, Relaxed) as usize + 1 == CHUNK {
            if let Some(conn) = self.conns.read().unwrap().get(&c) {
                conn.0.lock().unwrap()[i] = Slot::Done;
            }
        }
        true
    }
    fn body(&self, b: &[u8], cache: &mut HashMap<u32, (usize, Option<Arc<Chunk>>)>) {
        let now = now_us();
        let (mut uniq, mut dup, mut broken, mut leaks) = (0u64, 0u64, 0u64, 0u64);
        let mut open: Option<u64> = None;
        let mut i = 0;
        while let Some(p) = find(b, i) {
            i = p + 1;
            if b[p] == b'@' {
                leaks += u64::from(b[i..].starts_with(b"example.com"));
            } else if b.get(i) == Some(&b'z') && b.len() >= i + 36 {
                let m = &b[i + 1..i + 36];
                let (Some(c), Some(s), Some(t)) = (get(&m[0..5]), get(&m[6..18]), get(&m[19..35])) else {
                    broken += 1;
                    continue;
                };
                broken += u64::from(open.is_some());
                open = Some(s % 10000);
                if self.tick(cache, c as u32, s) { uniq += 1 } else { dup += 1 }
                let h = Hist::idx(now.saturating_sub(t));
                self.sec.0[h].fetch_add(1, Relaxed);
                self.step.0[h].fetch_add(1, Relaxed);
                i += 36;
            } else if b.get(i) == Some(&b'e') && b.len() >= i + 5 {
                broken += u64::from(open.is_none() || get(&b[i + 1..i + 5]) != open);
                open = None;
                i += 5;
            } else {
                broken += 1;
            }
        }
        broken += u64::from(open.is_some());
        self.uniq.fetch_add(uniq, Relaxed);
        self.dup.fetch_add(dup, Relaxed);
        self.broken.fetch_add(broken, Relaxed);
        self.leaks.fetch_add(leaks, Relaxed);
        self.bytes.fetch_add(b.len() as u64, Relaxed);
        self.reqs.fetch_add(1, Relaxed);
    }
    fn json(&self) -> String {
        let (p50, p99, p999, max) = self.sec.take();
        format!(
            "{{\"uniq\":{},\"dup\":{},\"broken\":{},\"leaks\":{},\"bytes\":{},\"wire\":{},\"reqs\":{},\"refused\":{},\"open\":{},\"p50\":{p50:.1},\"p99\":{p99:.1},\"p999\":{p999:.1},\"max\":{max:.1}}}",
            self.uniq.load(Relaxed), self.dup.load(Relaxed), self.broken.load(Relaxed), self.leaks.load(Relaxed),
            self.bytes.load(Relaxed), self.wire.load(Relaxed), self.reqs.load(Relaxed), self.refused.load(Relaxed), self.open.load(Relaxed)
        )
    }
    /// Body: "conn sent\n" for each connection. Answers how many are missing and the first gaps.
    fn last(&self, b: &str) -> String {
        let (mut missing, mut gaps, mut n_gaps) = (0u64, Vec::new(), 0u64);
        for l in b.lines() {
            let Some((c, n)) = l.split_once(' ') else { continue };
            let (c, n): (u32, u64) = (c.parse().unwrap(), n.parse().unwrap());
            let conn = self.conns.read().unwrap().get(&c).cloned().unwrap_or_default();
            let v = conn.0.lock().unwrap();
            let mut from: Option<u64> = None;
            let mut s = 0u64;
            while s <= n {
                let i = s as usize / CHUNK;
                let slot = v.get(i).unwrap_or(&Slot::Empty);
                if s % CHUNK as u64 == 0 && matches!(slot, Slot::Done) && from.is_none() {
                    s += CHUNK as u64;
                    continue;
                }
                let have = s < n && match slot {
                    Slot::Done => true,
                    Slot::Empty => false,
                    Slot::Live(ch) => ch.bits[s as usize % CHUNK / 64].load(Relaxed) >> (s % 64) & 1 == 1,
                };
                if s < n && !have {
                    missing += 1;
                    from.get_or_insert(s);
                } else if let Some(f) = from.take() {
                    n_gaps += 1;
                    if gaps.len() < 12 {
                        gaps.push(format!("\"{c}:{f}-{}\"", s - 1));
                    }
                }
                s += 1;
            }
        }
        format!("{{\"missing\":{missing},\"n_gaps\":{n_gaps},\"gaps\":[{}]}}", gaps.join(","))
    }
}
struct Req {
    path: String,
    len: usize,
    chunked: bool,
    expect: bool,
    packed: String,
}
#[cfg(feature = "packed")]
fn unpack(kind: &str, b: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    match kind {
        "gzip" => flate2::read::MultiGzDecoder::new(b).read_to_end(out).is_ok(),
        "zstd" => zstd::stream::copy_decode(b, out).is_ok(),
        _ => false,
    }
}
#[cfg(not(feature = "packed"))]
fn unpack(_: &str, _: &[u8], _: &mut Vec<u8>) -> bool {
    false
}
fn head<R: BufRead>(r: &mut R, line: &mut String) -> Option<Req> {
    line.clear();
    if r.read_line(line).ok()? == 0 {
        return None;
    }
    let mut q = Req { path: line.split_whitespace().nth(1)?.to_owned(), len: 0, chunked: false, expect: false, packed: String::new() };
    loop {
        line.clear();
        if r.read_line(line).ok()? == 0 {
            return None;
        }
        let l = line.trim_end();
        if l.is_empty() {
            return Some(q);
        }
        if let Some((k, v)) = l.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                q.len = v.parse().ok()?;
            } else if k.eq_ignore_ascii_case("transfer-encoding") {
                q.chunked = v.eq_ignore_ascii_case("chunked");
            } else if k.eq_ignore_ascii_case("content-encoding") {
                q.packed = v.to_ascii_lowercase();
            } else if k.eq_ignore_ascii_case("expect") {
                q.expect = true;
            }
        }
    }
}
fn read_body<R: BufRead>(r: &mut R, q: &Req, body: &mut Vec<u8>, line: &mut String) -> Option<()> {
    body.clear();
    if !q.chunked {
        body.resize(q.len, 0);
        return r.read_exact(body).ok();
    }
    loop {
        line.clear();
        r.read_line(line).ok()?;
        let n = usize::from_str_radix(line.trim().split(';').next()?, 16).ok()?;
        let at = body.len();
        body.resize(at + n, 0);
        r.read_exact(&mut body[at..]).ok()?;
        line.clear();
        r.read_line(line).ok()?;
        if n == 0 {
            return Some(());
        }
    }
}
fn answer(w: &mut TcpStream, code: &str, body: &str) -> bool {
    w.write_all(format!("HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).is_ok()
}
fn serve(s: TcpStream, k: Arc<Sink>) {
    let _ = s.set_nodelay(true);
    let mut w = s.try_clone().unwrap();
    let mut r = BufReader::with_capacity(64 << 10, s);
    let (mut line, mut body, mut raw, mut cache) = (String::new(), Vec::new(), Vec::new(), HashMap::new());
    k.open.fetch_add(1, Relaxed);
    let mut run = k.run.load(Relaxed);
    while let Some(q) = head(&mut r, &mut line) {
        if q.expect {
            let _ = w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        if read_body(&mut r, &q, &mut body, &mut line).is_none() {
            break;
        }
        if body.is_empty() {
            answer(&mut w, "200 OK", "{}"); // health check
            continue;
        }
        if run != k.run.load(Relaxed) {
            run = k.run.load(Relaxed);
            cache.clear();
        }
        k.wire.fetch_add(body.len() as u64, Relaxed);
        if !q.packed.is_empty() && q.packed != "identity" {
            if !unpack(&q.packed, &body, &mut raw) {
                k.broken.fetch_add(1, Relaxed);
            }
            std::mem::swap(&mut body, &mut raw);
        }
        let d = k.delay_ms.load(Relaxed);
        if d > 0 {
            thread::sleep(Duration::from_millis(d));
        }
        let mode = k.mode.load(Relaxed);
        if mode != 0 {
            k.refused.fetch_add(1, Relaxed);
        }
        let ok = match mode {
            1 => answer(&mut w, "503 Service Unavailable", "{\"text\":\"Server is busy\",\"code\":9}"),
            5 => answer(&mut w, "429 Too Many Requests", "{}"),
            2 => {
                while k.mode.load(Relaxed) == 2 {
                    thread::sleep(Duration::from_millis(50));
                }
                false
            }
            3 => false,
            4 => {
                k.body(&body, &mut cache);
                false
            }
            _ => {
                k.body(&body, &mut cache);
                answer(&mut w, "200 OK", "{\"text\":\"Success\",\"code\":0}")
            }
        };
        if !ok {
            break;
        }
    }
    let _ = w.shutdown(std::net::Shutdown::Both);
    k.open.fetch_sub(1, Relaxed);
}
fn sink(data: &str, ctl: &str) {
    let k = Arc::new(Sink::new());
    let (k2, data) = (k.clone(), data.to_owned());
    thread::spawn(move || loop {
        while k2.mode.load(Relaxed) == 3 {
            thread::sleep(Duration::from_millis(20));
        }
        let Ok(l) = TcpListener::bind(&data) else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        l.set_nonblocking(true).unwrap();
        while k2.mode.load(Relaxed) != 3 {
            match l.accept() {
                Ok((s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    let k3 = k2.clone();
                    let _ = thread::Builder::new().stack_size(256 << 10).spawn(move || serve(s, k3));
                }
                Err(_) => thread::sleep(Duration::from_millis(2)),
            }
        }
    });
    for s in TcpListener::bind(ctl).expect("control address").incoming().flatten() {
        let k = k.clone();
        thread::spawn(move || {
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            let (mut line, mut body) = (String::new(), Vec::new());
            while let Some(q) = head(&mut r, &mut line) {
                if read_body(&mut r, &q, &mut body, &mut line).is_none() {
                    break;
                }
                let (path, arg) = q.path.split_once('?').unwrap_or((&q.path, ""));
                let out = match path {
                    "/reset" => {
                        k.reset();
                        "{}".to_owned()
                    }
                    "/step" => {
                        let (a, b, c, d) = k.step.take();
                        format!("{{\"p50\":{a:.1},\"p99\":{b:.1},\"p999\":{c:.1},\"max\":{d:.1}}}")
                    }
                    "/last" => k.last(std::str::from_utf8(&body).unwrap()),
                    "/delay" => {
                        k.delay_ms.store(arg.parse().unwrap_or(0), Relaxed);
                        "{}".to_owned()
                    }
                    "/mode" => {
                        let m = ["ok", "503", "hang", "down", "cut", "429"].iter().position(|x| *x == arg).unwrap_or(0);
                        k.mode.store(m, Relaxed);
                        "{}".to_owned()
                    }
                    _ => k.json(),
                };
                if !answer(&mut w, "200 OK", &out) {
                    break;
                }
            }
        });
    }
}

// ---- load
struct Ctl(TcpStream, BufReader<TcpStream>);
impl Ctl {
    fn new(a: &str) -> Self {
        let s = TcpStream::connect(a).expect("sink control");
        s.set_nodelay(true).unwrap();
        Self(s.try_clone().unwrap(), BufReader::new(s))
    }
    fn ask(&mut self, path: &str, body: &str) -> String {
        self.0.write_all(format!("POST {path} HTTP/1.1\r\nHost: s\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
        let mut line = String::new();
        let q = head(&mut self.1, &mut line).expect("sink answer");
        let mut b = Vec::new();
        read_body(&mut self.1, &q, &mut b, &mut line).unwrap();
        String::from_utf8(b).unwrap()
    }
}
fn num(j: &str, key: &str) -> f64 {
    let k = format!("\"{key}\":");
    j.find(&k).map_or(0.0, |p| {
        let r = &j[p + k.len()..];
        r[..r.find([',', '}']).unwrap_or(r.len())].parse().unwrap_or(0.0)
    })
}
const TEXT: &[u8] = b"GET /api/v2/orders took 183 ms for customer 48213 in region eu-west (cache miss, retry 1), next step billing queue; worker 7 took over from worker 3 after 2.5 s, 14 items left, shard=12 zone=us-east-2b build=4f9c1e; ";
/// Text like real logs: known sentences with other names, numbers and ids each time.
fn varied(out: &mut Vec<u8>, n: usize, r: &mut Rng) {
    const FORMS: &[&str] = &[
        "GET /api/v2/orders/# took # ms status=200 bytes=# trace=%; ",
        "level=info component=billing msg=invoice sent customer=# total=#.# currency=CAD; ",
        "connection from 10.#.#.# port # accepted by worker #; ",
        "WARN cache miss for key session:% after # ms, loading from store shard=#; ",
        "payment % captured in # ms, provider=adyen, retry #; ",
        "kubelet pod/checkout-%-# probe succeeded in # ms; ",
        "SELECT id, name FROM customers WHERE region = $# LIMIT # -- # rows in #.# ms; ",
        "ERROR upstream timed out (110: Connection timed out) while reading response header, request %, upstream http://10.#.#.#:8080/v1/cart; ",
        "user # added item sku-% to cart, quantity #, price #.#; ",
        "gc pause #.# ms, heap # MB of # MB, generation #; ",
        "job nightly-export-# finished: # files, # rows, checksum %; ",
        "auth: token for client % renewed, expires in # s; ",
    ];
    let end = out.len() + n;
    while out.len() < end {
        for b in FORMS[(r.next() >> 9) as usize % FORMS.len()].bytes() {
            match b {
                b'#' => out.extend((r.next() >> 7 & 1023).to_string().bytes()),
                b'%' => out.extend(format!("{:010x}", r.next() >> 24).bytes()),
                _ => out.push(b),
            }
        }
    }
    out.truncate(end);
}
struct Tpl {
    buf: Vec<u8>,
    at: Vec<(usize, usize)>, // marker, end marker
}
fn tpl(sizes: &[usize], hec: bool, text: Option<&mut Rng>) -> Tpl {
    let (mut buf, mut at, mut text) = (Vec::new(), Vec::new(), text);
    for &n in sizes {
        let start = buf.len();
        buf.extend_from_slice(if hec { b"{\"host\":\"edge-01\",\"sourcetype\":\"app\",\"event\":\"" as &[u8] } else { b"<134>1 2026-04-12T10:00:00Z edge-01 checkout 42 - - " });
        buf.extend_from_slice(b"user=alice@example.com ");
        let m = buf.len();
        buf.extend_from_slice(b"~zaaaaa-aaaaaaaaaaaa-aaaaaaaaaaaaaaaa ");
        let tail = if hec { 9 } else { 7 };
        let fill = (start + n).saturating_sub(buf.len() + tail + 1);
        match &mut text {
            Some(r) => varied(&mut buf, fill, r),
            None => buf.extend(TEXT.iter().copied().cycle().take(fill)),
        }
        buf.push(b' ');
        at.push((m, buf.len()));
        buf.extend_from_slice(b"~eaaaa");
        buf.extend_from_slice(if hec { b"\"}\n" } else { b"\n" });
    }
    Tpl { buf, at }
}
/// Templates of `k` real logs each, from every `threads`th record on.
fn real_tpls(data: &[u8], k: usize, t: usize, threads: usize) -> Vec<Tpl> {
    let word = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize;
    let (mut at, mut n, mut all) = (0, 0usize, Vec::new());
    let mut one = Tpl { buf: Vec::new(), at: Vec::new() };
    while at + 12 <= data.len() {
        let (a, b, c) = (word(at), word(at + 4), word(at + 8));
        let r = &data[at + 12..at + 12 + a + b + c];
        at += 12 + a + b + c;
        n += 1;
        if n % threads != t {
            continue;
        }
        one.buf.extend_from_slice(&r[..a]);
        let text = &r[a..a + b];
        // a log in JSON stays one
        let json = text.strip_prefix(b"{").and_then(|t| t.strip_suffix(b"}")).filter(|t| !t.is_empty());
        if let Some(members) = json {
            one.buf.extend_from_slice(b"{\"user\":\"alice@example.com\",");
            one.buf.extend_from_slice(members);
            one.buf.extend_from_slice(b",\"mark\":\"");
        } else {
            one.buf.extend_from_slice(b"user=alice@example.com ");
        }
        let m = one.buf.len();
        one.buf.extend_from_slice(b"~zaaaaa-aaaaaaaaaaaa-aaaaaaaaaaaaaaaa ");
        if json.is_none() {
            one.buf.extend_from_slice(text);
            one.buf.push(b' ');
        }
        one.at.push((m, one.buf.len()));
        one.buf.extend_from_slice(b"~eaaaa");
        if json.is_some() {
            one.buf.extend_from_slice(b"\"}");
        }
        one.buf.extend_from_slice(&r[a + b..]);
        if one.at.len() == k {
            all.push(std::mem::replace(&mut one, Tpl { buf: Vec::new(), at: Vec::new() }));
        }
    }
    all
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}
fn proc_stats(pidfile: &str) -> (f64, u64, usize, usize) {
    let pid = std::fs::read_to_string(pidfile).unwrap_or_default().trim().to_owned();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let f: Vec<&str> = stat.rsplit(')').next().unwrap_or("").split_whitespace().collect();
    if f.len() < 22 {
        return (0.0, 0, 0, 0);
    }
    let cpu = (f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap()) / 100.0;
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, |d| d.count());
    (cpu, f[21].parse::<u64>().unwrap() * 4096 >> 20, fds, f[17].parse().unwrap())
}
fn du(dir: &str) -> u64 {
    std::fs::read_dir(dir).map_or(0, |d| {
        d.flatten().map(|e| e.metadata().map_or(0, |m| if m.is_dir() { du(e.path().to_str().unwrap()) } else { m.len() })).sum()
    })
}
struct Wire {
    s: Option<TcpStream>,
    n: usize,
}
struct Shared {
    sent: Vec<AtomicU64>, // per connection
    bytes: AtomicU64,
    total: AtomicU64,
    lag_us: Vec<AtomicU64>,
    retries: AtomicU64,
    lost_conns: AtomicU64,
    rate: AtomicU64,
    step: AtomicUsize,
    parked: AtomicUsize,
    go: AtomicBool,
    stop: AtomicBool,
}
fn load(a: &HashMap<String, String>) {
    let g = |k: &str, d: &str| a.get(k).cloned().unwrap_or_else(|| d.to_owned());
    let n = |k: &str, d: usize| a.get(k).map_or(d, |v| v.parse().unwrap());
    let (to, ctl, hec) = (g("to", ""), g("ctl", ""), g("proto", "syslog") == "hec");
    let steps: Vec<(u64, u64)> = g("steps", "0:10").split(',').map(|s| s.split_once(':').unwrap()).map(|(r, t)| (r.parse().unwrap(), t.parse().unwrap())).collect();
    let mix: Vec<(usize, u64)> = match a.get("mix") {
        Some(m) => m.split(',').map(|s| s.split_once(':').unwrap()).map(|(s, w)| (s.parse().unwrap(), w.parse().unwrap())).collect(),
        None => vec![(n("size", 1024), 1)],
    };
    let real_text = a.contains_key("varied");
    let real_logs = Arc::new(a.get("real").map(|p| std::fs::read(p).unwrap()));
    let real_avg = real_logs.as_ref().as_ref().map(|d| {
        let (mut at, mut n) = (0usize, 0usize);
        while at + 12 <= d.len() {
            at += 12 + (0..3).map(|i| u32::from_le_bytes(d[at + 4 * i..at + 4 * i + 4].try_into().unwrap()) as usize).sum::<usize>();
            n += 1;
        }
        d.len() / n + 60
    });
    let (conns, reconnect, drain) = (n("conns", 8), n("reconnect", 0), n("drain", 60));
    let threads = n("threads", conns.min(8)).min(conns);
    let target = n("batch-kb", 128) << 10;
    let weight: u64 = mix.iter().map(|m| m.1).sum();
    let avg = mix.iter().map(|m| m.0 as u64 * m.1).sum::<u64>() / weight;
    let avg = real_avg.map_or(avg, |a| a as u64);
    let full = (target / avg as usize).clamp(1, 512);
    let sh = Arc::new(Shared {
        sent: (0..conns).map(|_| AtomicU64::new(0)).collect(),
        bytes: AtomicU64::new(0),
        total: AtomicU64::new(0),
        lag_us: (0..threads).map(|_| AtomicU64::new(0)).collect(),
        retries: AtomicU64::new(0),
        lost_conns: AtomicU64::new(0),
        rate: AtomicU64::new(0),
        step: AtomicUsize::new(0),
        parked: AtomicUsize::new(0),
        go: AtomicBool::new(false),
        stop: AtomicBool::new(false),
    });
    let mut c = Ctl::new(&ctl);
    c.ask("/reset", "");
    let mut hs = Vec::new();
    for t in 0..threads {
        let (sh, to, mix) = (sh.clone(), to.clone(), mix.clone());
        let real_logs = real_logs.clone();
        hs.push(thread::spawn(move || {
            let mine: Vec<usize> = (t..conns).step_by(threads).collect();
            let mut wires: Vec<Wire> = mine.iter().map(|_| Wire { s: None, n: 0 }).collect();
            let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ (t as u64 + 1));
            let mut pick = |k: usize| -> Vec<Tpl> {
                if let Some(data) = real_logs.as_ref() {
                    return real_tpls(data, k, t, threads);
                }
                (0..if mix.len() > 1 || real_text { 32 } else { 1 })
                    .map(|_| {
                        let sizes: Vec<usize> = (0..k)
                            .map(|_| {
                                let mut r = rng.next() % weight;
                                mix.iter().find(|m| if r < m.1 { true } else { r -= m.1; false }).unwrap().0
                            })
                            .collect();
                        tpl(&sizes, hec, real_text.then_some(&mut rng))
                    })
                    .collect()
            };
            let (mut ts, mut k, mut seen, mut turn) = (Vec::new(), 0usize, usize::MAX, 0usize);
            let mut next = Instant::now();
            let base = (Instant::now(), now_us());
            loop {
                if !sh.go.load(Relaxed) {
                    if sh.stop.load(Relaxed) {
                        break;
                    }
                    if seen != usize::MAX - 1 {
                        sh.parked.fetch_add(1, Relaxed);
                        sh.lag_us[t].store(0, Relaxed);
                        seen = usize::MAX - 1;
                    }
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                let step = sh.step.load(Relaxed);
                let rate = sh.rate.load(Relaxed) as f64 / threads as f64;
                if seen != step {
                    let want = if rate > 0.0 { ((rate * 0.005) as usize).clamp(1, full) } else { full };
                    if want != k {
                        k = want;
                        ts = pick(k);
                    }
                    seen = step;
                    next = Instant::now() + Duration::from_secs_f64(if rate > 0.0 { k as f64 / rate * (t as f64 / threads as f64) } else { 0.0 });
                }
                let stamp = if rate > 0.0 {
                    let now = Instant::now();
                    if now < next {
                        thread::sleep(next - now);
                    }
                    sh.lag_us[t].store(Instant::now().saturating_duration_since(next).as_micros() as u64, Relaxed);
                    let s = base.1 + next.saturating_duration_since(base.0).as_micros() as u64;
                    next += Duration::from_secs_f64(k as f64 / rate);
                    s
                } else {
                    now_us()
                };
                turn += 1;
                let (w, ci) = (turn % mine.len(), mine[turn % mine.len()]);
                let nt = ts.len();
                let tp = &mut ts[turn % nt];
                let first = sh.sent[ci].load(Relaxed);
                for (i, &(m, e)) in tp.at.iter().enumerate() {
                    let s = first + i as u64;
                    put(&mut tp.buf[m + 2..m + 7], ci as u64);
                    put(&mut tp.buf[m + 8..m + 20], s);
                    put(&mut tp.buf[m + 21..m + 37], stamp);
                    put(&mut tp.buf[e + 2..e + 6], s % 10000);
                }
                let wire = &mut wires[w];
                let mut wait = 20u64;
                loop {
                    if wire.s.is_none() {
                        match TcpStream::connect(&to) {
                            Ok(s) => {
                                let _ = s.set_nodelay(true);
                                let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
                                wire.s = Some(s);
                                wire.n = 0;
                            }
                            Err(_) => {
                                sh.retries.fetch_add(1, Relaxed);
                                thread::sleep(Duration::from_millis(wait));
                                wait = (wait * 2).min(500);
                                if sh.stop.load(Relaxed) {
                                    return;
                                }
                                continue;
                            }
                        }
                    }
                    let s = wire.s.as_mut().unwrap();
                    let ok = if hec {
                        let h = format!("POST /services/collector/event HTTP/1.1\r\nHost: h\r\nAuthorization: Splunk test-only\r\nContent-Length: {}\r\n\r\n", tp.buf.len());
                        s.write_all(h.as_bytes()).is_ok() && s.write_all(&tp.buf).is_ok() && {
                            let mut r = BufReader::with_capacity(512, &*s);
                            let (mut line, mut st, mut b) = (String::new(), String::new(), Vec::new());
                            r.read_line(&mut st).is_ok() && st.contains(" 200 ") && {
                                // the rest of the head as if it were a request
                                let mut len = 0usize;
                                loop {
                                    line.clear();
                                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                                        break;
                                    }
                                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                                        len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                                b.resize(len, 0);
                                r.read_exact(&mut b).is_ok()
                            }
                        }
                    } else {
                        s.write_all(&tp.buf).is_ok()
                    };
                    if ok {
                        wire.n += 1;
                        break;
                    }
                    wire.s = None;
                    if hec {
                        sh.retries.fetch_add(1, Relaxed);
                        thread::sleep(Duration::from_millis(wait));
                        wait = (wait * 2).min(500);
                        if sh.stop.load(Relaxed) {
                            return;
                        }
                    } else {
                        sh.lost_conns.fetch_add(1, Relaxed); // sent again on a new connection, so a cut shows as doubled, not missing
                    }
                }
                if reconnect > 0 && wire.n >= reconnect {
                    wire.s = None;
                }
                sh.sent[ci].fetch_add(k as u64, Relaxed);
                sh.total.fetch_add(k as u64, Relaxed);
                sh.bytes.fetch_add(tp.buf.len() as u64, Relaxed);
            }
        }));
    }
    let name = g("name", "run");
    let mut out = std::fs::File::create(g("log", "/dev/null")).unwrap();
    let (pidfile, dir) = (g("pidfile", "/nonexistent"), g("du", ""));
    let t0 = Instant::now();
    let (mut peak_rss, mut held, mut all_steps) = (0u64, 0u64, Vec::new());
    let mut disk_peak = 0u64;
    let mut second = |c: &mut Ctl, step: usize, rate: u64, sh: &Shared, last: &mut (Instant, u64, f64)| -> (u64, f64, f64, u64) {
        let j = c.ask("/stats", "");
        let (cpu, rss, fds, th) = proc_stats(&pidfile);
        peak_rss = peak_rss.max(rss);
        let lag = sh.lag_us.iter().map(|l| l.load(Relaxed)).max().unwrap_or(0) / 1000;
        let uniq = num(&j, "uniq") as u64;
        let dt = last.0.elapsed().as_secs_f64();
        let eps = (uniq - last.1.min(uniq)) as f64 / dt;
        let disk = if dir.is_empty() { 0 } else { du(&dir) >> 20 };
        disk_peak = disk_peak.max(disk);
        writeln!(out, "{{\"t\":{:.1},\"step\":{step},\"rate\":{rate},\"sent\":{},\"in_eps\":{eps:.0},\"lag_ms\":{lag},\"cpu\":{cpu:.2},\"rss_mb\":{rss},\"fds\":{fds},\"threads\":{th},\"disk_mb\":{disk},\"retries\":{},\"sink\":{j}}}",
            t0.elapsed().as_secs_f64(), sh.total.load(Relaxed), sh.retries.load(Relaxed)).unwrap();
        *last = (Instant::now(), uniq, cpu);
        (lag, cpu, eps, uniq)
    };
    for (i, &(rate, secs)) in steps.iter().enumerate() {
        c.ask("/step", "");
        let (sent0, uniq0) = (sh.total.load(Relaxed), num(&c.ask("/stats", ""), "uniq") as u64);
        let (cpu0, ..) = proc_stats(&g("pidfile", "/nonexistent"));
        sh.rate.store(rate, Relaxed);
        sh.step.store(i, Relaxed);
        sh.parked.store(0, Relaxed);
        sh.go.store(true, Relaxed);
        let s0 = Instant::now();
        let mut last = (s0, uniq0, 0.0);
        let (mut lag_max, mut cut, mut cpu1) = (0, false, cpu0);
        while s0.elapsed().as_secs() < secs {
            thread::sleep(Duration::from_millis(1000).saturating_sub(last.0.elapsed()));
            let (lag, cpu, ..) = second(&mut c, i, rate, &sh, &mut last);
            lag_max = lag_max.max(lag);
            cpu1 = cpu.max(cpu1);
            if a.contains_key("stop-broken") && lag > 5000 {
                cut = true;
                break;
            }
        }
        let took = s0.elapsed().as_secs_f64();
        let lag_end = sh.lag_us.iter().map(|l| l.load(Relaxed)).max().unwrap_or(0) / 1000;
        let got = last.1 - uniq0;
        sh.go.store(false, Relaxed);
        // let it catch up, so that the next step starts clean
        let d0 = Instant::now();
        let mut idle = (last.1, Instant::now());
        loop {
            thread::sleep(Duration::from_millis(100));
            let done = sh.parked.load(Relaxed) == threads;
            if last.0.elapsed().as_millis() >= 1000 || done {
                let (.., u) = second(&mut c, i, 0, &sh, &mut last);
                if u != idle.0 {
                    idle = (u, Instant::now());
                }
                if (done && u >= sh.total.load(Relaxed)) || idle.1.elapsed().as_secs() as usize > drain {
                    break;
                }
            }
        }
        let caught = d0.elapsed().as_secs_f64();
        let lat = c.ask("/step", "");
        let eps = got as f64 / took;
        let ok = rate > 0 && !cut && eps >= rate as f64 * 0.98 && lag_end < 200 && num(&lat, "p99") < 1000.0;
        if ok {
            held = held.max(rate);
        }
        let line = format!(
            "{{\"rate\":{rate},\"secs\":{took:.1},\"sent\":{},\"delivered_eps\":{eps:.0},\"held\":{ok},\"p50_ms\":{},\"p99_ms\":{},\"p999_ms\":{},\"max_ms\":{},\"lag_max_ms\":{lag_max},\"lag_end_ms\":{lag_end},\"cpu_cores\":{:.2},\"catch_up_s\":{caught:.1}}}",
            sh.total.load(Relaxed) - sent0, num(&lat, "p50"), num(&lat, "p99"), num(&lat, "p999"), num(&lat, "max"), (cpu1 - cpu0) / took
        );
        eprintln!("{name} step {i}: {line}");
        all_steps.push(line);
        if cut || (a.contains_key("stop-broken") && !ok) {
            break;
        }
    }
    sh.stop.store(true, Relaxed);
    let list: String = sh.sent.iter().enumerate().map(|(i, s)| format!("{i} {}\n", s.load(Relaxed))).collect();
    for h in hs {
        let _ = h.join();
    }
    let (j, m) = (c.ask("/stats", ""), c.ask("/last", &list));
    let sent = sh.total.load(Relaxed);
    let good = num(&m, "missing") == 0.0 && num(&j, "broken") == 0.0 && num(&j, "leaks") == 0.0 && num(&j, "dup") == 0.0;
    println!(
        "{{\"name\":\"{name}\",\"result\":\"{}\",\"sent\":{sent},\"arrived\":{},\"doubled\":{},\"broken\":{},\"leaks\":{},\"in_gb\":{:.2},\"out_gb\":{:.2},\"sent_on_gb\":{:.2},\"secs\":{:.0},\"held_rate\":{held},\"peak_rss_mb\":{peak_rss},\"disk_peak_mb\":{disk_peak},\"retries\":{},\"lost_conns\":{},\"check\":{m},\"steps\":[{}]}}",
        if good { "PASS" } else { "FAILED" }, num(&j, "uniq"), num(&j, "dup"), num(&j, "broken"), num(&j, "leaks"),
        sh.bytes.load(Relaxed) as f64 / 1e9, num(&j, "bytes") / 1e9, num(&j, "wire") / 1e9, t0.elapsed().as_secs_f64(), sh.retries.load(Relaxed), sh.lost_conns.load(Relaxed), all_steps.join(",")
    );
}
fn main() {
    let v: Vec<String> = std::env::args().collect();
    match v.get(1).map(String::as_str) {
        Some("sink") => sink(&v[2], &v[3]),
        Some("load") => load(&v[2..].chunks(2).map(|p| (p[0].trim_start_matches('-').to_owned(), p[1].clone())).collect()),
        _ => eprintln!("endure sink DATA CTL | endure load --to ADDR --ctl ADDR --steps RATE:SECS,..."),
    }
}
