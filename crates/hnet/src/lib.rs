//! TCP for Hallow straight from the network card, without the network code of Linux.
//!
//! A filter in the driver sends the packets of our ports to memory that we share with it (AF_XDP).
//! Everything else on the machine, such as SSH, goes to Linux as before.
#![cfg(target_os = "linux")]

mod sum;
pub mod tcp;
mod xsk;

pub use tcp::{Answer, Counts, Done, Failed, Handler, Post, Posts};

use std::io::{Error, Result};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub struct Config {
    pub interface: String,
    /// The IPv4 address on `interface` to bind. `None` uses the first one.
    pub bind: Option<Ipv4Addr>,
    /// The port that programs send to.
    pub listen: u16,
    /// The core of each thread. Thread N has queue N of the card.
    pub cores: Vec<usize>,
    /// Ports for our own connections. Linux must not use them.
    pub ports: (u16, u16),
    pub most_out: usize,
}

const RUN: u8 = 0;
const DRAIN: u8 = 1;
const EXIT: u8 = 2;

/// What each thread did so far, and how many packets the card had to drop.
pub type Watch = Arc<Mutex<(Counts, [u64; 6])>>;

pub struct Net {
    pub posts: Arc<Posts>,
    pub watch: Vec<Watch>,
    pub is_zero_copy: bool,
    stop_mode: Arc<AtomicU8>,
    ready: Vec<Arc<AtomicBool>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    _filter: xsk::Filter,
}

fn read(path: String) -> Result<String> {
    std::fs::read_to_string(&path).map_err(|e| Error::other(format!("{path}: {e}")))
}

fn mac_of(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0; 6];
    let mut parts = text.trim().split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    (mac != [0; 6]).then_some(mac)
}

/// The address of an interface, and where packets for `to` go next.
fn next_hop(interface: &str, to: Ipv4Addr) -> Option<Ipv4Addr> {
    let routes = std::fs::read_to_string("/proc/net/route").ok()?;
    let number = |text: &str| u32::from_str_radix(text, 16).ok().map(u32::from_be);
    let mut best = None;
    for line in routes.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (Some(net), Some(gateway), Some(mask)) =
            (number(f.get(1)?), number(f.get(2)?), number(f.get(7)?))
        else {
            continue;
        };
        if f[0] == interface
            && u32::from(to) & mask == net
            && best.is_none_or(|(old, _)| mask >= old)
        {
            best = Some((mask, gateway));
        }
    }
    best.map(|(_, gateway)| {
        if gateway == 0 {
            to
        } else {
            Ipv4Addr::from(gateway)
        }
    })
}

fn mac_for(interface: &str, to: Ipv4Addr) -> Option<[u8; 6]> {
    let hop = next_hop(interface, to)?;
    for _ in 0..50 {
        let known = std::fs::read_to_string("/proc/net/arp").ok()?;
        let found = known.lines().skip(1).find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.first()? == &hop.to_string().as_str() && f.get(5)? == &interface)
                .then(|| mac_of(f[3]))?
        });
        if found.is_some() {
            return found;
        }
        // (Linux asks for it when something is sent there)
        let _ = UdpSocket::bind("0.0.0.0:0").and_then(|socket| socket.send_to(b"", (hop, 9)));
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

fn interface_addresses(interface: &str) -> Result<Vec<Ipv4Addr>> {
    let mut head = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&raw mut head) } != 0 {
        return Err(Error::last_os_error());
    }
    let mut addrs = Vec::new();
    let mut cur = head;
    while !cur.is_null() {
        let entry = unsafe { &*cur };
        if !entry.ifa_name.is_null() && !entry.ifa_addr.is_null() {
            let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
            if name.to_bytes() == interface.as_bytes()
                && i32::from(unsafe { (*entry.ifa_addr).sa_family }) == libc::AF_INET
            {
                let mut sin = std::mem::MaybeUninit::<libc::sockaddr_in>::uninit();
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        entry.ifa_addr.cast::<u8>(),
                        sin.as_mut_ptr().cast::<u8>(),
                        size_of::<libc::sockaddr_in>(),
                    );
                }
                let sin = unsafe { sin.assume_init() };
                addrs.push(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
            }
        }
        cur = entry.ifa_next;
    }
    if !head.is_null() {
        unsafe { libc::freeifaddrs(head) };
    }
    Ok(addrs)
}

fn select_address(interface: &str, addrs: &[Ipv4Addr], bind: Option<Ipv4Addr>) -> Result<Ipv4Addr> {
    match bind {
        Some(ip) if addrs.contains(&ip) => Ok(ip),
        Some(ip) => Err(Error::other(format!(
            "{ip} is not an IPv4 address of {interface}"
        ))),
        None => addrs
            .first()
            .copied()
            .ok_or_else(|| Error::other(format!("{interface} has no IPv4 address"))),
    }
}

fn own_address(interface: &str, bind: Option<Ipv4Addr>) -> Result<Ipv4Addr> {
    let addrs = interface_addresses(interface)?;
    select_address(interface, &addrs, bind)
}

fn random_secret() -> Result<[u8; 16]> {
    let mut secret = [0u8; 16];
    let mut got = 0;
    while got < secret.len() {
        let n =
            unsafe { libc::getrandom(secret[got..].as_mut_ptr().cast(), secret.len() - got, 0) };
        if n < 0 {
            let err = Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(Error::other("getrandom returned no bytes"));
        }
        got += usize::try_from(n).map_err(Error::other)?;
    }
    Ok(secret)
}

fn run_queue<H: Handler>(
    core: usize,
    mut stack: tcp::Stack<H>,
    seen: Watch,
    ready: Arc<AtomicBool>,
    stop_mode: Arc<AtomicU8>,
) {
    xsk::pin(core);
    let mut packets = Vec::with_capacity(256);
    let (mut quiet, mut told) = (0u32, Instant::now());
    let mut draining = false;
    loop {
        let mode = stop_mode.load(Ordering::Acquire);
        if mode == EXIT {
            break;
        }
        if mode == DRAIN && !draining {
            draining = true;
            stack.begin_stop();
        }
        let busy = stack.counts.busy;
        quiet = if stack.round(&mut packets) {
            0
        } else {
            quiet.saturating_add(1)
        };
        if draining {
            ready.store(stack.handler().stopping(), Ordering::Release);
        }
        if quiet > 200 || stack.counts.busy != busy {
            // (little to do or handler is full: others may have the core)
            std::thread::yield_now();
        }
        if quiet > 20_000 {
            std::thread::sleep(Duration::from_micros(100));
        }
        if stack.counts.rounds & 4095 == 0 && told.elapsed() > Duration::from_millis(200) {
            told = Instant::now();
            *seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                (stack.counts, stack.dropped());
        }
    }
    stack.kick();
}

impl Net {
    /// Start one thread for each core. `handler` makes what each of them calls.
    pub fn start<H: Handler + 'static>(
        config: Config,
        mut handler: impl FnMut(usize, &Arc<Posts>) -> H,
    ) -> Result<Self> {
        let Config {
            interface,
            bind,
            listen,
            cores,
            ports,
            most_out,
        } = config;
        if ports.0 >= ports.1 {
            return Err(Error::other("ports range is empty"));
        }
        let index = xsk::index_of(&interface)?;
        let mtu: usize = read(format!("/sys/class/net/{interface}/mtu"))?
            .trim()
            .parse()
            .map_err(Error::other)?;
        if mtu < 576 {
            return Err(Error::other(format!(
                "the MTU of {interface} is {mtu}, it must be at least 576"
            )));
        }
        if mtu > 3498 {
            return Err(Error::other(format!(
                "the MTU of {interface} is {mtu}, it must be 3498 or less: ip link set dev {interface} mtu 3498"
            )));
        }
        let mac = mac_of(&read(format!("/sys/class/net/{interface}/address"))?)
            .ok_or_else(|| Error::other("no MAC address"))?;
        let ip = own_address(&interface, bind)?;
        let secret = random_secret()?;
        let posts = Arc::new(Posts::default());
        let known: Mutex<Vec<(Ipv4Addr, [u8; 6])>> = Mutex::default();
        let route = move |to: Ipv4Addr| {
            {
                let known = known
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some((_, mac)) = known.iter().find(|(ip, _)| *ip == to) {
                    return Some(*mac);
                }
            }
            let mac = mac_for(&interface, to)?;
            let mut known = known
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !known.iter().any(|(ip, _)| *ip == to) {
                known.push((to, mac));
            }
            Some(mac)
        };
        let port_start = std::time::UNIX_EPOCH
            .elapsed()
            .map_or(0, |t| u16::try_from(t.subsec_nanos() % 1000).unwrap_or(0));
        let shared = Arc::new(tcp::Shared {
            ip,
            mac,
            listen,
            mss: mtu - 40,
            ports,
            next_port: AtomicU16::new(port_start),
            most_out,
            secret,
            posts: Arc::clone(&posts),
            route: Box::new(route),
            active: Mutex::default(),
            next_id: AtomicUsize::new(0),
        });
        let filter = xsk::Filter::new(index, ip, listen, ports)?;
        let stop_mode = Arc::new(AtomicU8::new(RUN));
        // Build Net before spawning so any error stops and joins earlier threads via Drop.
        let mut net = Self {
            posts: Arc::clone(&posts),
            watch: Vec::new(),
            is_zero_copy: true,
            stop_mode: Arc::clone(&stop_mode),
            ready: Vec::new(),
            threads: Mutex::new(Vec::new()),
            _filter: filter,
        };
        for (queue, core) in cores.into_iter().enumerate() {
            let socket = xsk::Socket::new(index, queue as u32, 16384)?;
            net.is_zero_copy &= socket.is_zero_copy;
            net._filter.add(queue as u32, socket.fd())?;
            let stack = tcp::Stack::new(socket, Arc::clone(&shared), handler(queue, &posts));
            let seen = Watch::default();
            net.watch.push(Arc::clone(&seen));
            let ready = Arc::new(AtomicBool::new(false));
            net.ready.push(Arc::clone(&ready));
            let stop_mode = Arc::clone(&stop_mode);
            let thread = std::thread::Builder::new()
                .name(format!("hnet-{queue}"))
                .spawn(move || run_queue(core, stack, seen, ready, stop_mode))?;
            net.threads
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(thread);
        }
        Ok(net)
    }

    /// Ask handlers to flush, keep sending until all posts are answered or `wait` passes, then end the threads.
    pub fn stop(&self, wait: Duration) {
        let _ = self
            .stop_mode
            .compare_exchange(RUN, DRAIN, Ordering::AcqRel, Ordering::Acquire);
        let deadline = Instant::now().checked_add(wait);
        loop {
            self.posts.prune_cancelled();
            if self.ready.iter().all(|r| r.load(Ordering::Acquire)) && self.posts.pending() == 0 {
                break;
            }
            let sleep = if let Some(end) = deadline {
                let Some(left) = end.checked_duration_since(Instant::now()) else {
                    break;
                };
                if left.is_zero() {
                    break;
                }
                left.min(Duration::from_millis(1))
            } else {
                Duration::from_millis(1)
            };
            std::thread::sleep(sleep);
        }
        self.stop_mode.store(EXIT, Ordering::Release);
        let mut threads = self
            .threads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for thread in threads.drain(..) {
            let _ = thread.join();
        }
        drop(threads);
        self.posts.fail_all();
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.stop_mode.store(EXIT, Ordering::Release);
        let threads = self
            .threads
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for thread in threads.drain(..) {
            let _ = thread.join();
        }
        self.posts.fail_all();
    }
}

/// The head of a request, for tests and simple programs.
pub fn head(to: SocketAddrV4, path: &str, len: usize) -> Vec<u8> {
    format!("POST {path} HTTP/1.1\r\nhost: {to}\r\ncontent-type: application/json\r\ncontent-length: {len}\r\n\r\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_address_checks_bind_against_interface_addresses() {
        let a = Ipv4Addr::new(10, 0, 0, 1);
        let b = Ipv4Addr::new(10, 0, 0, 2);
        let c = Ipv4Addr::new(10, 0, 0, 3);
        assert_eq!(select_address("eth0", &[a, b], None).unwrap(), a);
        assert_eq!(select_address("eth0", &[a, b], Some(a)).unwrap(), a);
        assert_eq!(select_address("eth0", &[a, b], Some(b)).unwrap(), b);
        assert!(select_address("eth0", &[a, b], Some(c)).is_err());
        assert!(select_address("eth0", &[], None).is_err());
        assert!(select_address("eth0", &[], Some(a)).is_err());
        assert!(own_address("hnet_missing_if0", None).is_err());
    }

    #[test]
    fn random_secret_uses_os_entropy() {
        let a = random_secret().unwrap();
        let b = random_secret().unwrap();
        assert_ne!(a, b);
    }
}
