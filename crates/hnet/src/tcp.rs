//! TCP for few connections that carry very much: logs come in, requests go out. Each thread has one
//! queue of the card and all connections whose packets arrive there.

use crate::sum::{copy, fold, odd, soon, sum};
use crate::xsk::{Card, Desc, FRAME, Socket};
use bytes::Bytes;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const HEADERS: usize = 54;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;
/// Bytes that one connection may have on its way to us, and how far its window is scaled.
const WINDOW: usize = 768 * 1024;
const SCALE: u8 = 7;
const MOST_ON_THE_WAY: usize = 4 * 1024 * 1024;
const MSS_MIN: usize = 536;
const RTO_MIN: u64 = 30_000;
const RTO_MAX: u64 = 3_000_000;
const KEEPALIVE_IDLE: u64 = 60_000_000;
const KEEPALIVE_STEP: u64 = 5_000_000;
const KEEPALIVE_PROBES: u8 = 5;
/// Packets that one round takes in.
const ROUND: usize = 128;

/// What a program does with the bytes that come in. Each thread has its own.
pub trait Handler: Send {
    type Conn: Send;
    fn open(&mut self, from: SocketAddrV4) -> Self::Conn;
    /// The next bytes of a connection. They are gone when this returns.
    fn data(&mut self, conn: &mut Self::Conn, data: &[u8]);
    /// All that came for this connection in this round was given to [`Self::data`].
    fn round(&mut self, conn: &mut Self::Conn);
    fn close(&mut self, conn: Self::Conn);
    /// Called in each round. `false` while no more can be taken in.
    fn takes_more(&mut self) -> bool;
    /// Called in each round after stop was asked for. `true` when nothing is left.
    fn stopping(&mut self) -> bool {
        true
    }
}

#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    pub head: Vec<u8>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failed {
    /// Nothing of the request can have arrived.
    NotSent,
    /// It may have arrived.
    Unknown,
}

pub type Done = Box<dyn FnOnce(Result<Answer, Failed>) + Send>;

/// One request: all bytes of it in order, the head first.
pub struct Post {
    pub to: SocketAddrV4,
    pub parts: Vec<Bytes>,
    pub done: Done,
    pub cancelled: Arc<AtomicBool>,
}

/// The requests that wait for a connection, for all threads.
#[derive(Default)]
pub struct Posts {
    waiting: Mutex<VecDeque<Post>>,
    count: AtomicUsize,
    /// Requests added and not yet answered, failed, or discarded.
    pending: AtomicUsize,
}

impl Posts {
    pub fn add(&self, post: Post) {
        self.pending.fetch_add(1, Ordering::AcqRel);
        let mut waiting = self.lock();
        waiting.push_back(post);
        self.count.fetch_add(1, Ordering::Release);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Post>> {
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn len(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(crate) fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }

    pub(crate) fn finish_one(&self) {
        self.pending.fetch_sub(1, Ordering::AcqRel);
    }

    fn finish_dropped(&self, dropped: Vec<Done>) {
        for done in dropped {
            done(Err(Failed::NotSent));
            self.finish_one();
        }
    }

    fn take(&self, to: Option<SocketAddrV4>) -> Option<Post> {
        if self.is_empty() {
            return None;
        }
        let mut dropped = Vec::new();
        let taken = {
            let mut waiting = self.lock();
            let mut i = 0;
            let mut found = None;
            while i < waiting.len() {
                if waiting[i].cancelled.load(Ordering::Acquire)
                    && let Some(post) = waiting.remove(i)
                {
                    self.count.fetch_sub(1, Ordering::Release);
                    dropped.push(post.done);
                    continue;
                }
                if to.is_none_or(|addr| waiting[i].to == addr) {
                    found = waiting.remove(i);
                    if found.is_some() {
                        self.count.fetch_sub(1, Ordering::Release);
                    }
                    break;
                }
                i += 1;
            }
            found
        };
        self.finish_dropped(dropped);
        taken
    }

    fn next_address(&self) -> Option<SocketAddrV4> {
        if self.is_empty() {
            return None;
        }
        let mut dropped = Vec::new();
        let next = {
            let mut waiting = self.lock();
            loop {
                let Some(front) = waiting.front() else {
                    break None;
                };
                let cancelled = front.cancelled.load(Ordering::Acquire);
                let to = front.to;
                if !cancelled {
                    break Some(to);
                }
                if let Some(post) = waiting.pop_front() {
                    self.count.fetch_sub(1, Ordering::Release);
                    dropped.push(post.done);
                }
            }
        };
        self.finish_dropped(dropped);
        next
    }

    pub(crate) fn prune_cancelled(&self) {
        if self.is_empty() {
            return;
        }
        let mut dropped = Vec::new();
        {
            let mut waiting = self.lock();
            let mut i = 0;
            while i < waiting.len() {
                if waiting[i].cancelled.load(Ordering::Acquire)
                    && let Some(post) = waiting.remove(i)
                {
                    self.count.fetch_sub(1, Ordering::Release);
                    dropped.push(post.done);
                } else {
                    i += 1;
                }
            }
        }
        self.finish_dropped(dropped);
    }

    pub(crate) fn fail_all(&self) {
        let dropped: Vec<Done> = {
            let mut waiting = self.lock();
            let n = waiting.len();
            self.count.fetch_sub(n, Ordering::Release);
            waiting.drain(..).map(|post| post.done).collect()
        };
        self.finish_dropped(dropped);
    }
}

#[derive(Clone, Copy)]
pub(crate) enum OutSlot {
    Opening {
        iss: u32,
        owner: usize,
        mac: [u8; 6],
    },
    Live {
        owner: usize,
    },
}

/// The same for all threads of one card.
pub struct Shared {
    pub ip: Ipv4Addr,
    pub mac: [u8; 6],
    pub listen: u16,
    pub mss: usize,
    /// Ports for connections that we open.
    pub ports: (u16, u16),
    pub next_port: AtomicU16,
    /// Connections that a thread opens at most.
    pub most_out: usize,
    pub secret: [u8; 16],
    pub posts: Arc<Posts>,
    pub route: Box<dyn Fn(Ipv4Addr) -> Option<[u8; 6]> + Send + Sync>,
    pub(crate) active: Mutex<HashMap<u64, OutSlot, BuildHasherDefault<Mix>>>,
    pub(crate) next_id: AtomicUsize,
}

impl Shared {
    fn lock_active(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<u64, OutSlot, BuildHasherDefault<Mix>>> {
        self.active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Default)]
pub struct Mix(u64);
impl Hasher for Mix {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|b| self.write_u64(u64::from(*b)));
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(29);
    }
}

/// Address and port of the other side, and our port.
const fn key_of(ip: u32, port: u16, ours: u16) -> u64 {
    (ip as u64) << 32 | (port as u64) << 16 | ours as u64
}

const fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// We asked, or were asked, and wait for the answer.
    Opening,
    Open,
    /// Our FIN is on its way.
    Closing,
    Gone,
}

enum Kind<C> {
    In(Option<C>),
    Out {
        to: SocketAddrV4,
        done: Option<Done>,
        cancelled: Option<Arc<AtomicBool>>,
        answer: Vec<u8>,
        sent_any: bool,
        is_head: bool,
        idle_since: u64,
    },
}

struct Conn<C> {
    key: u64,
    mac: [u8; 6],
    state: State,
    kind: Kind<C>,
    next_in: u32,
    /// Packets that came before the ones ahead of them, and whether FIN was set.
    /// The first of them comes first.
    early: VecDeque<(u32, Desc, bool)>,
    /// The start of the last one that came.
    latest: u32,
    /// The other side understands which of them are here (RFC 2018).
    sacks: bool,
    /// Bytes that wait because the program is busy, copied out of UMEM so frames stay free.
    held: Vec<u8>,
    held_at: usize,
    is_touched: bool,
    acks: u32,
    has_fin: bool,
    // What goes out: the bytes from `una` on.
    parts: VecDeque<Bytes>,
    /// Bytes of the first part that arrived.
    gone: usize,
    left: usize,
    una: u32,
    next: u32,
    highest: u32,
    /// Where `next` is in `parts`.
    part: usize,
    at: usize,
    window: usize,
    scale: u8,
    mss: usize,
    cwnd: usize,
    ssthresh: usize,
    doubled: u32,
    recover: Option<u32>,
    timer: u64,
    rto: u64,
    srtt: u64,
    var: u64,
    retries: u8,
    last_in: u64,
    probes: u8,
    /// A byte whose arrival is timed.
    timed: Option<(u32, u64)>,
}

impl<C> Conn<C> {
    fn new(key: u64, mac: [u8; 6], kind: Kind<C>, iss: u32, mss: usize, now: u64) -> Self {
        let mss = mss.max(MSS_MIN);
        Self {
            key,
            mac,
            state: State::Opening,
            kind,
            next_in: 0,
            early: VecDeque::new(),
            latest: 0,
            sacks: false,
            held: Vec::new(),
            held_at: 0,
            is_touched: false,
            acks: 0,
            has_fin: false,
            parts: VecDeque::new(),
            gone: 0,
            left: 0,
            una: iss,
            next: iss.wrapping_add(1),
            highest: iss.wrapping_add(1),
            part: 0,
            at: 0,
            window: 0,
            scale: 0,
            mss,
            cwnd: 32 * mss,
            ssthresh: MOST_ON_THE_WAY,
            doubled: 0,
            recover: None,
            timer: 0,
            rto: 200_000,
            srtt: 0,
            var: 0,
            retries: 0,
            last_in: now,
            probes: 0,
            timed: None,
        }
    }

    /// Writes which packets came before the ones ahead of them, the last one first, and returns the
    /// length.
    fn what_is_here(&self, options: &mut [u8; 36]) -> usize {
        if !self.sacks || self.early.is_empty() {
            return 0;
        }
        let mut blocks = [(0u32, 0u32); 4];
        let (mut count, mut has_latest) = (1, false);
        let mut early = self
            .early
            .iter()
            .map(|(seq, packet, is_fin)| (*seq, seq.wrapping_add(packet.len + u32::from(*is_fin))));
        let Some(mut block) = early.next() else {
            return 0;
        };
        let mut add = |block: (u32, u32)| {
            if !has_latest && !before(self.latest, block.0) && before(self.latest, block.1) {
                (blocks[0], has_latest) = (block, true);
            } else if count < 4 {
                blocks[count] = block;
                count += 1;
            }
        };
        for (from, to) in early {
            if before(block.1, from) {
                add(std::mem::replace(&mut block, (from, to)));
            } else if before(block.1, to) {
                block.1 = to;
            }
        }
        add(block);
        // (the last one may have been used since)
        let blocks = &blocks[usize::from(!has_latest)..count];
        let used = 4 + 8 * blocks.len();
        options[2..4].copy_from_slice(&[5, 2 + 8 * blocks.len() as u8]);
        for (place, (from, to)) in options[4..used].chunks_exact_mut(8).zip(blocks) {
            place[..4].copy_from_slice(&from.to_be_bytes());
            place[4..].copy_from_slice(&to.to_be_bytes());
        }
        used
    }

    fn held_bytes(&self) -> usize {
        self.held.len() - self.held_at
    }

    fn has_held(&self) -> bool {
        self.held_at < self.held.len()
    }

    fn on_the_way(&self) -> usize {
        self.next.wrapping_sub(self.una) as usize
    }

    fn may_send(&self) -> usize {
        if self.state != State::Open {
            return 0;
        }
        let most = self.window.min(self.cwnd).saturating_sub(self.on_the_way());
        most.min(self.left.saturating_sub(self.on_the_way()))
    }

    fn send_now(&self) -> Option<usize> {
        let may = self.may_send();
        // (a full packet, the last one, or a small window when nothing is on the way)
        let ok = may >= self.mss
            || may > 0 && (self.on_the_way() == 0 || may == self.left - self.on_the_way());
        ok.then_some(may)
    }

    /// Start again with the first byte that is not known to have arrived.
    fn rewind(&mut self) {
        (self.next, self.part, self.at) = (self.una, 0, self.gone);
        self.timed = None;
    }

    fn room_in(&self, takes_more: bool) -> u16 {
        let most = if takes_more { WINDOW } else { 0 };
        ((most.saturating_sub(self.held_bytes())) >> SCALE).min(65535) as u16
    }
}

enum Clock {
    Real(Instant),
    Custom(Box<dyn Fn() -> u64 + Send>),
}

impl Clock {
    fn now(&self) -> u64 {
        match self {
            Self::Real(start) => u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
            Self::Custom(clock) => clock(),
        }
    }
}

#[derive(Clone, Copy)]
struct Seg {
    seq: u32,
    ack: u32,
    flags: u8,
    window: usize,
}

pub struct Stack<H: Handler, S: Card = Socket> {
    socket: S,
    shared: Arc<Shared>,
    handler: H,
    conns: Vec<Option<Conn<H::Conn>>>,
    free: Vec<usize>,
    by_key: HashMap<u64, usize, BuildHasherDefault<Mix>>,
    last: (u64, usize),
    idle: Vec<usize>,
    out: usize,
    clock: Clock,
    now: u64,
    checked: u64,
    opened: u64,
    touched: Vec<usize>,
    id: u16,
    owner: usize,
    was_busy: bool,
    stopping: bool,
    pub counts: Counts,
    #[cfg(test)]
    iss_override: Option<u32>,
    #[cfg(test)]
    raw_out: bool,
}

impl<H: Handler, S: Card> Drop for Stack<H, S> {
    fn drop(&mut self) {
        for at in 0..self.conns.len() {
            if self.conns[at].is_some() {
                self.remove(at);
            }
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Counts {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub again: u64,
    pub early: u64,
    pub broken: u64,
    pub rounds: u64,
    /// Rounds with packets, and rounds in which the program took no more.
    pub full: u64,
    pub busy: u64,
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([data[at], data[at + 1]])
}
fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

impl<H: Handler, S: Card> Stack<H, S> {
    pub fn new(socket: S, shared: Arc<Shared>, handler: H) -> Self {
        Self::build(socket, shared, handler, Clock::Real(Instant::now()))
    }

    #[must_use]
    pub fn with_clock(
        socket: S,
        shared: Arc<Shared>,
        handler: H,
        clock: impl Fn() -> u64 + Send + 'static,
    ) -> Self {
        Self::build(socket, shared, handler, Clock::Custom(Box::new(clock)))
    }

    fn build(socket: S, shared: Arc<Shared>, handler: H, clock: Clock) -> Self {
        let owner = shared.next_id.fetch_add(1, Ordering::Relaxed);
        Self {
            socket,
            shared,
            handler,
            conns: Vec::new(),
            free: Vec::new(),
            by_key: HashMap::default(),
            last: (0, 0),
            idle: Vec::new(),
            out: 0,
            clock,
            now: 1,
            checked: 0,
            opened: 0,
            touched: Vec::new(),
            id: 1,
            owner,
            was_busy: false,
            stopping: false,
            counts: Counts::default(),
            #[cfg(test)]
            iss_override: None,
            #[cfg(test)]
            raw_out: false,
        }
    }

    pub fn handler(&mut self) -> &mut H {
        &mut self.handler
    }

    pub fn dropped(&self) -> [u64; 6] {
        self.socket.dropped()
    }

    pub(crate) fn kick(&mut self) {
        self.socket.kick();
    }

    /// Stop taking new incoming connections and flush held bytes of existing ones to the handler.
    pub(crate) fn begin_stop(&mut self) {
        self.stopping = true;
        for at in 0..self.conns.len() {
            let Some(conn) = self.conns[at].as_ref() else {
                continue;
            };
            if !matches!(conn.kind, Kind::In(_)) {
                continue;
            }
            let state = conn.state;
            if state == State::Opening {
                self.control(at, RST | ACK);
                self.remove(at);
                continue;
            }
            if state != State::Open {
                continue;
            }
            let seq = {
                let Some(conn) = self.conns[at].as_mut() else {
                    continue;
                };
                let own = if let Kind::In(own) = &mut conn.kind {
                    own.take()
                } else {
                    None
                };
                if let Some(mut own) = own {
                    let had_held = conn.has_held();
                    if had_held {
                        self.handler.data(&mut own, &conn.held[conn.held_at..]);
                        conn.held.clear();
                        conn.held_at = 0;
                    }
                    if conn.is_touched || had_held {
                        conn.is_touched = false;
                        self.handler.round(&mut own);
                    }
                    self.handler.close(own);
                }
                conn.state = State::Closing;
                conn.retries = 0;
                conn.timer = self.now + conn.rto;
                let seq = conn.una;
                conn.next = conn.next.wrapping_add(1);
                conn.highest = conn.next;
                seq
            };
            self.send_control(at, FIN | ACK, seq);
        }
    }

    /// One round. Returns whether there was anything to do.
    pub fn round(&mut self, packets: &mut Vec<Desc>) -> bool {
        self.counts.rounds += 1;
        self.now = self.clock.now().saturating_add(1);
        self.socket.kick();
        self.socket.receive(ROUND, packets);
        let takes_more = self.handler.takes_more();
        self.counts.full += u64::from(!packets.is_empty());
        self.counts.busy += u64::from(!takes_more);
        let ahead = |socket: &S, n: usize| {
            if let Some(next) = packets.get(n)
                && socket.valid(next.addr, next.len as usize)
            {
                soon(socket.read(next.addr, next.len as usize));
            }
        };
        ahead(&self.socket, 0);
        ahead(&self.socket, 1);
        for (n, packet) in packets.iter().enumerate() {
            ahead(&self.socket, n + 2);
            self.packet(*packet, takes_more);
        }
        let mut any = !packets.is_empty();
        if takes_more {
            any |= self.take_held();
            if self.was_busy && !self.stopping && self.handler.takes_more() {
                self.was_busy = false;
                self.reopen_windows();
            }
        } else {
            self.was_busy = true;
        }
        for n in 0..self.touched.len() {
            let at = self.touched[n];
            let Some(conn) = self.conns[at].as_mut() else {
                continue;
            };
            if !conn.is_touched {
                continue;
            }
            conn.is_touched = false;
            if let Kind::In(Some(own)) = &mut conn.kind {
                self.handler.round(own);
            }
            // (a doubled ACK tells the other side that something is missing, and one with the
            // packets that are here says it better)
            let acks = if conn.sacks { 1 } else { conn.acks.max(1) };
            conn.acks = 0;
            for _ in 0..acks.min(8) {
                self.control(at, ACK);
            }
            self.end_if_over(at);
        }
        self.touched.clear();
        self.start_posts();
        for at in 0..self.conns.len() {
            any |= self.send_data(at);
        }
        self.socket.collect();
        self.socket.refill();
        if self.now.saturating_sub(self.checked) > 1000 {
            self.checked = self.now;
            self.timers();
        }
        any
    }

    fn reopen_windows(&mut self) {
        for at in 0..self.conns.len() {
            if self.conns[at].as_ref().is_some_and(|c| {
                c.state == State::Open && matches!(c.kind, Kind::In(Some(_))) && !c.is_touched
            }) {
                self.control(at, ACK);
            }
        }
    }

    fn touch(&mut self, at: usize) {
        if let Some(conn) = self.conns[at].as_mut()
            && !conn.is_touched
        {
            conn.is_touched = true;
            self.touched.push(at);
        }
    }

    fn add(&mut self, conn: Conn<H::Conn>) -> usize {
        let key = conn.key;
        let at = self.free.pop().unwrap_or_else(|| {
            self.conns.push(None);
            self.conns.len() - 1
        });
        self.conns[at] = Some(conn);
        self.by_key.insert(key, at);
        at
    }

    fn remove(&mut self, at: usize) {
        let Some(mut conn) = self.conns[at].take() else {
            return;
        };
        self.by_key.remove(&conn.key);
        self.last = (0, 0);
        self.idle.retain(|&idle| idle != at);
        self.free.push(at);
        for (_, desc, _) in conn.early.drain(..) {
            self.socket.give(desc.addr);
        }
        let had_held = conn.has_held();
        match conn.kind {
            Kind::In(Some(mut own)) => {
                if had_held {
                    self.handler.data(&mut own, &conn.held[conn.held_at..]);
                }
                if conn.is_touched || had_held {
                    self.handler.round(&mut own);
                }
                self.handler.close(own);
            }
            Kind::In(None) => {}
            Kind::Out { done, sent_any, .. } => {
                self.out -= 1;
                {
                    let mut active = self.shared.lock_active();
                    let mine = match active.get(&conn.key) {
                        Some(OutSlot::Opening { iss, owner, .. }) => {
                            conn.state == State::Opening && *iss == conn.una && *owner == self.owner
                        }
                        Some(OutSlot::Live { owner }) => {
                            conn.state != State::Opening && *owner == self.owner
                        }
                        None => false,
                    };
                    if mine {
                        active.remove(&conn.key);
                    }
                }
                if let Some(done) = done {
                    done(Err(if sent_any {
                        Failed::Unknown
                    } else {
                        Failed::NotSent
                    }));
                    self.shared.posts.finish_one();
                }
            }
        }
    }

    fn iss(&self, key: u64) -> u32 {
        #[cfg(test)]
        if let Some(iss) = self.iss_override {
            return iss;
        }
        // RFC 6528: keyed hash over both addresses and ports plus a 4-microsecond clock.
        let mut msg = [0u8; 12];
        msg[..4].copy_from_slice(&self.shared.ip.octets());
        msg[4..12].copy_from_slice(&key.to_be_bytes());
        (siphash24(self.shared.secret, &msg) as u32).wrapping_add((self.now >> 2) as u32)
    }

    fn packet(&mut self, desc: Desc, takes_more: bool) {
        self.counts.packets_in += 1;
        if !self.socket.valid(desc.addr, desc.len as usize) {
            self.counts.broken += 1;
            return self.socket.give(desc.addr);
        }
        let frame = self.socket.read(desc.addr, desc.len as usize);
        let total = if frame.len() >= HEADERS {
            u16_at(frame, 16) as usize
        } else {
            0
        };
        let end = 14 + total;
        if total < 40
            || end > frame.len()
            || frame[12..14] != [8, 0]
            || frame[14] != 0x45
            || frame[23] != 6
            || fold(sum(&frame[14..34])) != 0xffff
        {
            self.counts.broken += 1;
            return self.socket.give(desc.addr);
        }
        if frame[30..34] != self.shared.ip.octets() {
            return self.socket.give(desc.addr);
        }
        let tcp = &frame[34..end];
        let head = usize::from(tcp[12] >> 4) * 4;
        // (reading it all here also brings it into the cache for the program)
        let pseudo =
            sum(&frame[26..34]) + u64::from((total as u16 - 20).to_be()) + u64::from(6u16.to_be());
        if head < 20 || head > tcp.len() || fold(sum(tcp) + pseudo) != 0xffff {
            self.counts.broken += 1;
            return self.socket.give(desc.addr);
        }
        let (ip, port, ours) = (u32_at(frame, 26), u16_at(tcp, 0), u16_at(tcp, 2));
        let seg = Seg {
            seq: u32_at(tcp, 4),
            ack: u32_at(tcp, 8),
            flags: tcp[13],
            window: usize::from(u16_at(tcp, 14)),
        };
        let len = tcp.len() - head;
        let key = key_of(ip, port, ours);
        let at = if self.last.0 == key {
            Some(self.last.1)
        } else {
            self.by_key.get(&key).copied()
        };
        let Some(at) = at else {
            let mut mac = [0; 6];
            mac.copy_from_slice(&frame[6..12]);
            let (mut opts, n) = ([0; 40], head - 20);
            opts[..n].copy_from_slice(&tcp[20..head]);
            self.unknown(mac, key, seg, &opts[..n]);
            return self.socket.give(desc.addr);
        };
        self.last = (key, at);
        if seg.flags & (RST | SYN) != 0 {
            let (mut opts, n) = ([0; 40], head - 20);
            opts[..n].copy_from_slice(&tcp[20..head]);
            self.reset_or_syn(at, seg, &opts[..n]);
            return self.socket.give(desc.addr);
        }
        if seg.flags & ACK != 0 {
            self.acked(at, seg.ack, seg.window, len == 0 && seg.flags & FIN == 0);
        }
        let Some(conn) = self.conns[at].as_ref() else {
            return self.socket.give(desc.addr);
        };
        let (state, next_in, closed_in) = (
            conn.state,
            conn.next_in,
            matches!(conn.kind, Kind::In(None)),
        );
        if state == State::Opening {
            return self.socket.give(desc.addr);
        }
        if len == 0 && seg.flags & FIN == 0 {
            // Answer keepalive probes (seq == next_in - 1).
            if seg.seq == next_in.wrapping_sub(1) {
                if let Some(conn) = self.conns[at].as_mut() {
                    conn.last_in = self.now;
                    conn.probes = 0;
                }
                self.control(at, ACK);
            }
            return self.socket.give(desc.addr);
        }
        // Do not ACK bytes after an incoming handler has already closed.
        if closed_in && len > 0 {
            self.control(at, RST);
            self.remove(at);
            return self.socket.give(desc.addr);
        }
        self.counts.bytes_in += len as u64;
        // From here on the packet is what is after its headers; keep base addr when len == 0 so give() stays in-frame.
        let start = (34 + head) as u64;
        let packet = Desc {
            addr: if len > 0 {
                desc.addr + start
            } else {
                desc.addr
            },
            len: len as u32,
            ..desc
        };
        self.recv_data(at, packet, seg.seq, seg.flags & FIN != 0, takes_more);
    }

    fn recv_data(&mut self, at: usize, packet: Desc, seq: u32, is_fin: bool, takes_more: bool) {
        let len = packet.len as usize;
        self.touch(at);
        let Some(conn) = self.conns[at].as_mut() else {
            return self.socket.give(packet.addr);
        };
        if conn.has_fin {
            return self.socket.give(packet.addr);
        }
        if is_fin && len == 0 && seq == conn.next_in {
            conn.last_in = self.now;
            conn.probes = 0;
            conn.next_in = conn.next_in.wrapping_add(1);
            conn.has_fin = true;
            return self.socket.give(packet.addr);
        }
        if matches!(conn.kind, Kind::In(_)) && !takes_more && conn.held_bytes() >= WINDOW {
            conn.acks += 1;
            return self.socket.give(packet.addr);
        }
        if seq == conn.next_in {
            self.in_order(at, packet, takes_more);
        } else {
            let ahead = seq.wrapping_sub(conn.next_in) as usize;
            let reserve = (self.socket.frames() / 8).min(2048);
            if !before(seq, conn.next_in)
                && ahead < WINDOW
                && conn.early.len() < 1024
                && self.socket.free_len() > reserve
            {
                if let Some(existing) = conn.early.iter_mut().find(|(other, _, _)| *other == seq) {
                    if packet.len > existing.1.len {
                        let prev = std::mem::replace(&mut existing.1, packet);
                        existing.2 = is_fin;
                        self.socket.give(prev.addr);
                        conn.acks += 1;
                        return;
                    }
                    if is_fin && existing.1.len == packet.len {
                        existing.2 = true;
                    }
                    conn.acks += 1;
                    return self.socket.give(packet.addr);
                }
                conn.last_in = self.now;
                conn.probes = 0;
                let place = conn
                    .early
                    .partition_point(|(other, _, _)| before(*other, seq));
                conn.early.insert(place, (seq, packet, is_fin));
                conn.latest = seq;
                conn.acks += 1;
                self.counts.early += 1;
                return;
            }
            conn.acks += 1;
            // (it can overlap with what is there, if the other side cut its packets another way)
            let old = conn.next_in.wrapping_sub(seq) as usize;
            if !before(seq, conn.next_in) || old >= len {
                self.socket.give(packet.addr);
            } else {
                let rest = Desc {
                    addr: packet.addr + old as u64,
                    len: (len - old) as u32,
                    ..packet
                };
                self.in_order(at, rest, takes_more);
            }
        }
        self.early_ones(at, takes_more);
        if is_fin
            && let Some(conn) = self.conns[at].as_mut()
            && !conn.has_fin
            && seq.wrapping_add(packet.len) == conn.next_in
        {
            conn.last_in = self.now;
            conn.probes = 0;
            conn.next_in = conn.next_in.wrapping_add(1);
            conn.has_fin = true;
        }
    }

    fn early_ones(&mut self, at: usize, takes_more: bool) {
        loop {
            let Some(conn) = self.conns[at].as_mut() else {
                return;
            };
            if conn.early.is_empty()
                || (matches!(conn.kind, Kind::In(_)) && !takes_more && conn.held_bytes() >= WINDOW)
            {
                return;
            }
            let next = conn.next_in;
            if conn
                .early
                .front()
                .is_none_or(|(seq, _, _)| before(next, *seq))
            {
                return;
            }
            let Some((seq, packet, is_fin)) = conn.early.pop_front() else {
                return;
            };
            let old = next.wrapping_sub(seq);
            let fin_seq = seq.wrapping_add(packet.len);
            if old >= packet.len {
                self.socket.give(packet.addr);
            } else {
                self.in_order(
                    at,
                    Desc {
                        addr: packet.addr + u64::from(old),
                        len: packet.len - old,
                        ..packet
                    },
                    takes_more,
                );
            }
            if is_fin
                && let Some(conn) = self.conns[at].as_mut()
                && fin_seq == conn.next_in
            {
                conn.next_in = conn.next_in.wrapping_add(1);
                conn.has_fin = true;
            }
        }
    }

    fn in_order(&mut self, at: usize, packet: Desc, takes_more: bool) {
        let now = self.now;
        let Some(conn) = self.conns[at].as_mut() else {
            return self.socket.give(packet.addr);
        };
        conn.last_in = now;
        conn.probes = 0;
        conn.next_in = conn.next_in.wrapping_add(packet.len);
        let data = self.socket.read(packet.addr, packet.len as usize);
        match &mut conn.kind {
            Kind::In(Some(own)) => {
                if takes_more && conn.held_at == conn.held.len() {
                    self.handler.data(own, data);
                } else {
                    conn.held.extend_from_slice(data);
                }
            }
            Kind::In(None) => {}
            Kind::Out { answer, .. } => {
                answer.extend_from_slice(data);
                self.socket.give(packet.addr);
                self.answered(at, false);
                return;
            }
        }
        self.socket.give(packet.addr);
    }

    /// The program takes more again: give it what waited.
    fn take_held(&mut self) -> bool {
        let mut any = false;
        for at in 0..self.conns.len() {
            let Some(conn) = self.conns[at].as_mut() else {
                continue;
            };
            if conn.held_at >= conn.held.len() {
                continue;
            }
            if let Kind::In(Some(own)) = &mut conn.kind {
                while conn.held_at < conn.held.len() {
                    let end = (conn.held_at + 4096).min(conn.held.len());
                    self.handler.data(own, &conn.held[conn.held_at..end]);
                    conn.held_at = end;
                    any = true;
                    if !self.handler.takes_more() {
                        break;
                    }
                }
                if conn.held_at == conn.held.len() {
                    conn.held.clear();
                    conn.held_at = 0;
                    if conn.held.capacity() > 65_536 {
                        conn.held.shrink_to(0);
                    }
                } else if conn.held_at >= 65_536 {
                    conn.held.drain(..conn.held_at);
                    conn.held_at = 0;
                }
            }
            self.touch(at);
        }
        any
    }

    /// The first packets of a connection.
    fn unknown(&mut self, mac: [u8; 6], key: u64, seg: Seg, options: &[u8]) {
        let ours = key as u16;
        if seg.flags & (SYN | ACK | RST | FIN) == SYN
            && ours == self.shared.listen
            && !self.stopping
        {
            let iss = self.iss(key);
            let from = SocketAddrV4::new(Ipv4Addr::from((key >> 32) as u32), (key >> 16) as u16);
            let mut conn = Conn::new(key, mac, Kind::In(None), iss, self.shared.mss, self.now);
            conn.next_in = seg.seq.wrapping_add(1);
            conn.options(options);
            conn.timer = self.now + conn.rto;
            conn.kind = Kind::In(Some(self.handler.open(from)));
            let at = self.add(conn);
            self.control(at, SYN | ACK);
        } else if seg.flags & (SYN | ACK | RST | FIN) == SYN | ACK && ours != self.shared.listen {
            // An answer to what another thread asked: claim it so that thread drops its ghost.
            let claimed = {
                let mut active = self.shared.lock_active();
                if let Some(slot) = active.get_mut(&key)
                    && let OutSlot::Opening {
                        iss,
                        mac: routed_mac,
                        ..
                    } = *slot
                    && seg.ack == iss.wrapping_add(1)
                {
                    *slot = OutSlot::Live { owner: self.owner };
                    Some((iss, routed_mac))
                } else {
                    None
                }
            };
            if let Some((iss, routed_mac)) = claimed {
                let to = SocketAddrV4::new(Ipv4Addr::from((key >> 32) as u32), (key >> 16) as u16);
                let mut conn = Conn::new(
                    key,
                    routed_mac,
                    out_to(to, self.now),
                    iss,
                    self.shared.mss,
                    self.now,
                );
                conn.next_in = seg.seq.wrapping_add(1);
                conn.options(options);
                (conn.una, conn.window, conn.state) = (seg.ack, seg.window, State::Open);
                self.out += 1;
                let at = self.add(conn);
                self.idle.push(at);
                self.control(at, ACK);
            } else if seg.flags & RST == 0 {
                self.send_rst_raw(key, mac, seg);
            }
        } else if seg.flags & RST == 0 {
            // (nobody knows it any more)
            self.send_rst_raw(key, mac, seg);
        }
    }

    fn reset_or_syn(&mut self, at: usize, seg: Seg, options: &[u8]) {
        let now = self.now;
        let Some(conn) = self.conns[at].as_ref() else {
            return;
        };
        let (state, next_in, next, una, key, is_out) = (
            conn.state,
            conn.next_in,
            conn.next,
            conn.una,
            conn.key,
            matches!(conn.kind, Kind::Out { .. }),
        );
        if seg.flags & RST != 0 {
            if state == State::Opening && is_out {
                if seg.flags & ACK != 0 && seg.ack == next {
                    self.remove(at);
                }
            } else if seg.seq == next_in {
                self.remove(at);
            } else if !before(seg.seq, next_in) && (seg.seq.wrapping_sub(next_in) as usize) < WINDOW
            {
                // RFC 5961: in-window RST gets a challenge ACK.
                self.control(at, ACK);
            }
            return;
        }
        if seg.flags & ACK == 0 {
            if state == State::Opening && !is_out && seg.seq == next_in.wrapping_sub(1) {
                self.control(at, SYN | ACK);
            } else {
                // RFC 5961: unexpected SYN gets a challenge ACK.
                self.control(at, ACK);
            }
            return;
        }
        if state == State::Opening && is_out {
            if seg.ack != next {
                self.send_control(at, RST, seg.ack);
                return;
            }
            let claimed = {
                let mut active = self.shared.lock_active();
                if let Some(slot) = active.get_mut(&key)
                    && matches!(*slot, OutSlot::Opening { iss, owner, .. } if iss == una && owner == self.owner)
                {
                    *slot = OutSlot::Live { owner: self.owner };
                    true
                } else {
                    false
                }
            };
            if !claimed {
                self.remove(at);
                return;
            }
            if let Some(conn) = self.conns[at].as_mut() {
                conn.next_in = seg.seq.wrapping_add(1);
                conn.options(options);
                (conn.una, conn.window, conn.state) = (seg.ack, seg.window, State::Open);
                (conn.timer, conn.retries, conn.last_in, conn.probes) = (0, 0, now, 0);
                if let Kind::Out { idle_since, .. } = &mut conn.kind {
                    *idle_since = now;
                    self.idle.push(at);
                }
            }
        }
        self.control(at, ACK);
    }

    fn acked(&mut self, at: usize, ack: u32, window: usize, is_bare: bool) {
        let now = self.now;
        let Some(conn) = self.conns[at].as_mut() else {
            return;
        };
        let window = window << conn.scale;
        if conn.state == State::Opening {
            if matches!(conn.kind, Kind::In(_)) && ack == conn.next {
                (conn.state, conn.una, conn.window, conn.timer) = (State::Open, ack, window, 0);
                (conn.retries, conn.last_in, conn.probes) = (0, now, 0);
            }
            return;
        }
        if before(conn.highest, ack) || before(ack, conn.una) {
            return;
        }
        conn.last_in = now;
        conn.probes = 0;
        let new = ack.wrapping_sub(conn.una) as usize;
        if new == 0 {
            if is_bare && window > 0 && window == conn.window && conn.on_the_way() > 0 {
                conn.doubled += 1;
                if conn.doubled == 3 && conn.recover.is_none() {
                    conn.ssthresh = (conn.on_the_way() / 2).max(8 * conn.mss);
                    conn.cwnd = conn.ssthresh;
                    conn.recover = Some(conn.highest);
                    self.again(at);
                }
            } else {
                let was_zero = conn.window == 0;
                conn.window = window;
                if was_zero && window > 0 {
                    conn.doubled = 0;
                    conn.retries = 0;
                    if conn.on_the_way() > 0 {
                        conn.rewind();
                    }
                    conn.timer = 0;
                }
            }
            return;
        }
        conn.window = window;
        conn.doubled = 0;
        conn.retries = 0;
        if let Some((byte, since)) = conn.timed
            && !before(ack, byte)
        {
            let took = now.saturating_sub(since).max(1);
            if conn.srtt == 0 {
                (conn.srtt, conn.var) = (took, took / 2);
            } else {
                conn.var = (3 * conn.var + conn.srtt.abs_diff(took)) / 4;
                conn.srtt = (7 * conn.srtt + took) / 8;
            }
            conn.timed = None;
        }
        if conn.srtt > 0 {
            conn.rto = (conn.srtt + 4 * conn.var).clamp(RTO_MIN, RTO_MAX);
        }
        // Let go of what arrived.
        conn.una = ack;
        let mut arrived = new.min(conn.left);
        conn.left -= arrived;
        if before(conn.next, ack) {
            // (it was sent again from an earlier place, but the first try had arrived)
            conn.next = ack;
            conn.part = usize::MAX;
        }
        let mut parts_gone = 0;
        while arrived > 0 {
            let Some(first) = conn.parts.front() else {
                break;
            };
            let rest = first.len() - conn.gone;
            if arrived < rest {
                conn.gone += arrived;
                break;
            }
            arrived -= rest;
            conn.gone = 0;
            conn.parts.pop_front();
            parts_gone += 1;
        }
        if conn.part == usize::MAX {
            (conn.part, conn.at) = (0, conn.gone);
        } else if conn.part >= parts_gone {
            conn.part -= parts_gone;
        } else {
            (conn.part, conn.at) = (0, conn.gone);
        }
        match conn.recover {
            Some(until) if before(ack, until) => self.again(at),
            Some(_) => conn.recover = None,
            None if conn.cwnd < conn.ssthresh => conn.cwnd = (conn.cwnd + new).min(MOST_ON_THE_WAY),
            None => {
                conn.cwnd =
                    (conn.cwnd + (conn.mss * new / conn.cwnd.max(1)).max(1)).min(MOST_ON_THE_WAY)
            }
        }
        let Some(conn) = self.conns[at].as_mut() else {
            return;
        };
        conn.timer = if conn.on_the_way() > 0 {
            now + conn.rto
        } else {
            0
        };
        if conn.state == State::Closing
            && conn.on_the_way() == 0
            && conn.has_fin
            && !conn.has_held()
        {
            if conn.is_touched {
                conn.state = State::Gone;
            } else {
                self.remove(at);
            }
        } else if conn.state == State::Open
            && conn.has_fin
            && conn.left == 0
            && conn.on_the_way() == 0
        {
            self.touch(at);
        }
    }

    /// Send the first packet that is not known to have arrived again, and go on after the others.
    fn again(&mut self, at: usize) {
        let Some(conn) = self.conns[at].as_mut() else {
            return;
        };
        if conn.window == 0 {
            return;
        }
        let most = conn.window.min(conn.mss);
        let (next, part, place) = (conn.next, conn.part, conn.at);
        conn.rewind();
        self.counts.again += 1;
        self.segment(at, most);
        if let Some(conn) = self.conns[at].as_mut()
            && before(conn.next, next)
        {
            (conn.next, conn.part, conn.at) = (next, part, place);
        }
    }

    /// Give waiting requests to free connections, and open more if there are too few.
    fn start_posts(&mut self) {
        let mut i = self.idle.len();
        while i > 0 && !self.shared.posts.is_empty() {
            i -= 1;
            let at = self.idle[i];
            let Some(conn) = self.conns[at].as_mut() else {
                self.idle.swap_remove(i);
                continue;
            };
            let Kind::Out {
                to,
                done,
                cancelled,
                answer,
                sent_any,
                is_head,
                ..
            } = &mut conn.kind
            else {
                self.idle.swap_remove(i);
                continue;
            };
            let Some(post) = self.shared.posts.take(Some(*to)) else {
                continue;
            };
            self.idle.swap_remove(i);
            answer.clear();
            *is_head = is_head_request(&post.parts);
            *done = Some(post.done);
            *cancelled = Some(post.cancelled);
            *sent_any = false;
            conn.left = post.parts.iter().map(Bytes::len).sum();
            conn.parts
                .extend(post.parts.into_iter().filter(|part| !part.is_empty()));
            (conn.part, conn.at, conn.gone) = (0, 0, 0);
            (conn.last_in, conn.probes) = (self.now, 0);
        }
        if !self.shared.posts.is_empty()
            && self.now.saturating_sub(self.opened) > 200
            && let Some(to) = self.shared.posts.next_address()
        {
            let has_idle = self.idle.iter().any(|&at| {
                self.conns[at]
                    .as_ref()
                    .is_some_and(|c| matches!(c.kind, Kind::Out { to: dest, .. } if dest == to))
            });
            if !has_idle {
                if self.out >= self.shared.most_out
                    && let Some(old) = self.idle.pop()
                {
                    self.control(old, RST | ACK);
                    self.remove(old);
                }
                if self.out < self.shared.most_out {
                    self.opened = self.now;
                    let _ = self.connect(to);
                }
            }
        }
    }

    fn connect(&mut self, to: SocketAddrV4) -> Option<usize> {
        let mac = (self.shared.route)(*to.ip())?;
        let (low, high) = self.shared.ports;
        let span = high.saturating_sub(low);
        if span == 0 {
            return None;
        }
        let mut chosen = None;
        for _ in 0..8 {
            let port = low + self.shared.next_port.fetch_add(1, Ordering::Relaxed) % span;
            let key = key_of(u32::from(*to.ip()), to.port(), port);
            if self.by_key.contains_key(&key) {
                continue;
            }
            let iss = self.iss(key);
            let mut active = self.shared.lock_active();
            if let Entry::Vacant(place) = active.entry(key) {
                place.insert(OutSlot::Opening {
                    iss,
                    owner: self.owner,
                    mac,
                });
                chosen = Some((key, iss));
                break;
            }
        }
        let (key, iss) = chosen?;
        let mut conn = Conn::new(
            key,
            mac,
            out_to(to, self.now),
            iss,
            self.shared.mss,
            self.now,
        );
        conn.timer = self.now + conn.rto;
        self.out += 1;
        let at = self.add(conn);
        self.control(at, SYN);
        Some(at)
    }

    fn answered(&mut self, at: usize, eof: bool) {
        if self.conns[at].as_ref().is_some_and(|conn| {
            matches!(&conn.kind, Kind::Out { cancelled: Some(c), .. } if c.load(Ordering::Acquire))
        }) {
            self.control(at, RST | ACK);
            self.remove(at);
            return;
        }
        let now = self.now;
        let Some(conn) = self.conns[at].as_mut() else {
            return;
        };
        let Kind::Out {
            done,
            cancelled,
            answer,
            idle_since,
            is_head,
            ..
        } = &mut conn.kind
        else {
            return;
        };
        if done.is_none() {
            #[cfg(test)]
            if self.raw_out {
                return;
            }
            conn.has_fin = true;
            return;
        }
        let parsed = match parse_head(answer, *is_head, eof) {
            Parse::More => return,
            Parse::Bad => {
                conn.has_fin = true;
                return;
            }
            Parse::Done(parsed) => parsed,
        };
        let extra = answer.len() != parsed.consumed;
        let head = answer[parsed.head_start..parsed.head_end].to_vec();
        answer.clear();
        *idle_since = now;
        *cancelled = None;
        // (an answer before all was sent, extra trailing bytes, or EOF/close: do not reuse)
        let reuse = !parsed.closes && !eof && !conn.has_fin && conn.left == 0 && !extra;
        if let Some(done) = done.take() {
            done(Ok(Answer {
                status: parsed.status,
                head,
                body: parsed.body,
            }));
            self.shared.posts.finish_one();
        }
        if reuse {
            self.idle.push(at);
        } else {
            conn.has_fin = true;
        }
    }

    fn end_if_over(&mut self, at: usize) {
        let Some(conn) = self.conns[at].as_ref() else {
            return;
        };
        if conn.state == State::Gone
            || (conn.state == State::Closing
                && conn.has_fin
                && conn.on_the_way() == 0
                && !conn.has_held())
        {
            return self.remove(at);
        }
        if !conn.has_fin || conn.state != State::Open || conn.has_held() {
            return;
        }
        let kind_out = match &conn.kind {
            Kind::In(_) => None,
            Kind::Out { done, .. } => Some(done.is_some()),
        };
        if let Some(has_done) = kind_out {
            if has_done {
                self.answered(at, true);
            }
            self.control(at, RST | ACK);
            self.remove(at);
            return;
        }
        let seq = {
            let Some(conn) = self.conns[at].as_mut() else {
                return;
            };
            let own = if let Kind::In(own) = &mut conn.kind {
                own.take()
            } else {
                None
            };
            if let Some(own) = own {
                self.handler.close(own);
            }
            if conn.left > 0 || conn.on_the_way() > 0 {
                return;
            }
            conn.state = State::Closing;
            conn.retries = 0;
            conn.timer = self.now + conn.rto;
            let seq = conn.una;
            conn.next = conn.next.wrapping_add(1);
            conn.highest = conn.next;
            seq
        };
        self.send_control(at, FIN | ACK, seq);
    }

    fn timers(&mut self) {
        for at in 0..self.conns.len() {
            let Some(conn) = self.conns[at].as_mut() else {
                continue;
            };
            if conn.state == State::Opening && matches!(conn.kind, Kind::Out { .. }) {
                let still_mine = {
                    let active = self.shared.lock_active();
                    matches!(active.get(&conn.key), Some(OutSlot::Opening { iss, owner, .. }) if *iss == conn.una && *owner == self.owner)
                };
                if !still_mine {
                    self.remove(at);
                    continue;
                }
            }
            if matches!(&conn.kind, Kind::Out { cancelled: Some(c), .. } if c.load(Ordering::Acquire))
            {
                self.control(at, RST | ACK);
                self.remove(at);
                continue;
            }
            if let Kind::Out {
                done: None,
                idle_since,
                ..
            } = &conn.kind
                && conn.state == State::Open
                && self.now.saturating_sub(*idle_since) > 50_000_000
            {
                self.control(at, RST | ACK);
                self.remove(at);
                continue;
            }
            if conn.state == State::Open && conn.timer == 0 && conn.window == 0 && conn.left > 0 {
                conn.timer = self.now + conn.rto;
            }
            if conn.state == State::Open && conn.timer == 0 {
                let wait = KEEPALIVE_IDLE + u64::from(conn.probes) * KEEPALIVE_STEP;
                if self.now.saturating_sub(conn.last_in) >= wait {
                    if conn.probes >= KEEPALIVE_PROBES {
                        self.control(at, RST | ACK);
                        self.remove(at);
                        continue;
                    }
                    let seq = conn.una.wrapping_sub(1);
                    if self.send_control(at, ACK, seq)
                        && let Some(conn) = self.conns[at].as_mut()
                    {
                        conn.probes += 1;
                    }
                }
                continue;
            }
            if conn.state == State::Closing && conn.timer == 0 {
                if self.now.saturating_sub(conn.last_in) >= KEEPALIVE_IDLE {
                    self.remove(at);
                }
                continue;
            }
            if conn.timer == 0 || self.now < conn.timer {
                continue;
            }
            conn.retries = conn.retries.saturating_add(1);
            conn.rto = (conn.rto * 2).min(RTO_MAX);
            conn.timer = self.now + conn.rto;
            match conn.state {
                State::Opening => {
                    let is_out = matches!(conn.kind, Kind::Out { .. });
                    if conn.rto >= RTO_MAX / 2 {
                        self.remove(at);
                    } else {
                        self.control(at, if is_out { SYN } else { SYN | ACK });
                    }
                }
                State::Closing => {
                    let seq = conn.una;
                    if conn.retries >= 5 {
                        self.remove(at);
                    } else if conn.on_the_way() > 0 {
                        self.send_control(at, FIN | ACK, seq);
                    }
                }
                State::Gone => self.remove(at),
                State::Open => {
                    if conn.retries >= 20 {
                        self.control(at, RST | ACK);
                        self.remove(at);
                        continue;
                    }
                    if conn.window == 0 {
                        conn.rewind();
                        self.segment(at, 1);
                    } else {
                        self.counts.again += 1;
                        conn.ssthresh = (conn.on_the_way() / 2).max(8 * conn.mss);
                        conn.cwnd = 4 * conn.mss;
                        (conn.recover, conn.doubled) = (None, 0);
                        conn.rewind();
                    }
                }
            }
        }
    }

    /// Send as much as the other side and the network take. Returns whether anything went out.
    fn send_data(&mut self, at: usize) -> bool {
        if self.conns[at].as_ref().is_some_and(|conn| {
            matches!(&conn.kind, Kind::Out { cancelled: Some(c), .. } if c.load(Ordering::Acquire))
        }) {
            self.control(at, RST | ACK);
            self.remove(at);
            return false;
        }
        let mut any = false;
        while let Some(may) = self.conns[at].as_ref().and_then(Conn::send_now) {
            if !self.segment(at, may) {
                break;
            }
            any = true;
        }
        any
    }

    /// One packet with the bytes from `next` on.
    fn segment(&mut self, at: usize, most: usize) -> bool {
        if !self.socket.can_send() {
            return false;
        }
        let Some(frame) = self.socket.take() else {
            return false;
        };
        let now = self.now;
        let Some(conn) = self.conns[at].as_mut() else {
            self.socket.give(frame);
            return false;
        };
        let len = conn
            .mss
            .min(most)
            .min(conn.left.saturating_sub(conn.on_the_way()));
        let out = self.socket.bytes(frame, FRAME);
        let (mut done, mut total) = (0, 0u64);
        while done < len {
            let Some(part) = conn.parts.get(conn.part) else {
                break;
            };
            let piece = &part[conn.at..part.len().min(conn.at + len - done)];
            let to = &mut out[HEADERS + done..HEADERS + done + piece.len()];
            let more = copy(to, piece);
            total += if done % 2 == 1 { odd(more) } else { more };
            done += piece.len();
            conn.at += piece.len();
            // (the packet after the next one)
            let next = (conn.at + conn.mss).min(part.len());
            soon(&part[next..(next + conn.mss).min(part.len())]);
            if conn.at == part.len() {
                (conn.part, conn.at) = (conn.part + 1, 0);
            }
        }
        if done == 0 {
            self.socket.give(frame);
            return false;
        }
        let seq = conn.next;
        conn.next = conn.next.wrapping_add(done as u32);
        if before(conn.highest, conn.next) {
            conn.highest = conn.next;
            if conn.timed.is_none() {
                conn.timed = Some((conn.next, now));
            }
        }
        if conn.timer == 0 {
            conn.timer = now + conn.rto;
        }
        if let Kind::Out { sent_any, .. } = &mut conn.kind {
            *sent_any = true;
        }
        let open_win =
            matches!(conn.kind, Kind::Out { .. }) || (!self.stopping && self.handler.takes_more());
        let window = conn.room_in(open_win);
        let ack = conn.next_in;
        headers(
            out,
            &self.shared,
            conn.key,
            conn.mac,
            self.id,
            seq,
            ack,
            ACK | PSH,
            window,
            &[],
            done,
            total,
        );
        self.id = self.id.wrapping_add(1);
        self.counts.packets_out += 1;
        self.counts.bytes_out += done as u64;
        self.socket.send(frame, HEADERS + done);
        true
    }

    /// A packet without data.
    fn control(&mut self, at: usize, flags: u8) {
        let Some(conn) = self.conns[at].as_ref() else {
            return;
        };
        let seq = if flags & SYN != 0 {
            conn.una
        } else {
            conn.next
        };
        self.send_control(at, flags, seq);
    }

    fn send_control(&mut self, at: usize, flags: u8, seq: u32) -> bool {
        if !self.socket.can_send() {
            return false;
        }
        let Some(frame) = self.socket.take() else {
            return false;
        };
        let Some(conn) = self.conns[at].as_ref() else {
            self.socket.give(frame);
            return false;
        };
        let open_win =
            matches!(conn.kind, Kind::Out { .. }) || (!self.stopping && self.handler.takes_more());
        let out = self.socket.bytes(frame, FRAME);
        let mut options = [1; 36];
        let (used, window) = if flags & SYN != 0 {
            let mss = (self.shared.mss as u16).to_be_bytes();
            options[..8].copy_from_slice(&[2, 4, mss[0], mss[1], 1, 3, 3, SCALE]);
            // (an answer may only have it when the question did)
            let may = flags & ACK == 0 || conn.sacks;
            options[10..12].copy_from_slice(&[4, 2]);
            (if may { 12 } else { 8 }, 65535)
        } else {
            (conn.what_is_here(&mut options), conn.room_in(open_win))
        };
        let options = &options[..used];
        let ack = if flags & ACK != 0 { conn.next_in } else { 0 };
        headers(
            out,
            &self.shared,
            conn.key,
            conn.mac,
            self.id,
            seq,
            ack,
            flags,
            window,
            options,
            0,
            0,
        );
        self.id = self.id.wrapping_add(1);
        self.counts.packets_out += 1;
        self.socket.send(frame, HEADERS + options.len());
        true
    }

    fn send_rst_raw(&mut self, key: u64, mac: [u8; 6], seg: Seg) {
        if !self.socket.can_send() {
            return;
        }
        let Some(frame) = self.socket.take() else {
            return;
        };
        let out = self.socket.bytes(frame, FRAME);
        let (flags, seq, ack) = if seg.flags & ACK == 0 {
            let step = u32::from(seg.flags & SYN != 0) + u32::from(seg.flags & FIN != 0);
            (RST | ACK, 0, seg.seq.wrapping_add(step))
        } else {
            (RST, seg.ack, 0)
        };
        headers(
            out,
            &self.shared,
            key,
            mac,
            self.id,
            seq,
            ack,
            flags,
            0,
            &[],
            0,
            0,
        );
        self.id = self.id.wrapping_add(1);
        self.counts.packets_out += 1;
        self.socket.send(frame, HEADERS);
    }
}

fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

fn siphash24(key: [u8; 16], msg: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes([
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
    ]);
    let k1 = u64::from_le_bytes([
        key[8], key[9], key[10], key[11], key[12], key[13], key[14], key[15],
    ]);
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let (chunks, rest) = msg.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        v[3] ^= word;
        sip_round(&mut v);
        sip_round(&mut v);
        v[0] ^= word;
    }
    let mut tail = [0u8; 8];
    tail[..rest.len()].copy_from_slice(rest);
    tail[7] = (msg.len() & 0xff) as u8;
    let last = u64::from_le_bytes(tail);
    v[3] ^= last;
    sip_round(&mut v);
    sip_round(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        sip_round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

impl<C> Conn<C> {
    fn options(&mut self, mut options: &[u8]) {
        while let [kind, rest @ ..] = options {
            match (*kind, rest) {
                (0, _) => return,
                (1, _) => options = rest,
                (_, [len, ..]) if *len >= 2 && usize::from(*len) <= options.len() => {
                    match (*kind, &options[2..usize::from(*len)]) {
                        (2, [a, b]) => {
                            self.mss = self
                                .mss
                                .min(usize::from(u16::from_be_bytes([*a, *b])))
                                .max(MSS_MIN)
                        }
                        (3, [scale]) => self.scale = (*scale).min(14),
                        (4, []) => self.sacks = true,
                        _ => {}
                    }
                    options = &options[usize::from(*len)..];
                }
                _ => return,
            }
        }
    }
}

fn out_to<C>(to: SocketAddrV4, now: u64) -> Kind<C> {
    Kind::Out {
        to,
        done: None,
        cancelled: None,
        answer: Vec::new(),
        sent_any: false,
        is_head: false,
        idle_since: now,
    }
}

fn is_head_request(parts: &[Bytes]) -> bool {
    let mut buf = [0u8; 5];
    let mut n = 0;
    for part in parts {
        for &b in part {
            buf[n] = b;
            n += 1;
            if n == 5 {
                return &buf == b"HEAD ";
            }
        }
    }
    false
}

#[derive(Debug, PartialEq, Eq)]
struct Parsed {
    status: u16,
    head_start: usize,
    head_end: usize,
    body: Vec<u8>,
    consumed: usize,
    closes: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Parse {
    More,
    Bad,
    Done(Parsed),
}

enum Chunked {
    More,
    Bad,
    Done(Vec<u8>, usize),
}

fn trim_ows(mut b: &[u8]) -> &[u8] {
    while let Some(rest) = b.strip_prefix(b" ").or_else(|| b.strip_prefix(b"\t")) {
        b = rest;
    }
    while let Some(rest) = b.strip_suffix(b" ").or_else(|| b.strip_suffix(b"\t")) {
        b = rest;
    }
    b
}

fn decode_chunked(data: &[u8]) -> Chunked {
    let mut body = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Chunked::More;
        };
        let line = &data[pos..pos + line_end];
        let size_bytes = line
            .iter()
            .position(|&b| b == b';')
            .map_or(line, |semi| &line[..semi]);
        let size_bytes = trim_ows(size_bytes);
        if size_bytes.is_empty() || !size_bytes.iter().all(u8::is_ascii_hexdigit) {
            return Chunked::Bad;
        }
        let Ok(size_str) = std::str::from_utf8(size_bytes) else {
            return Chunked::Bad;
        };
        let Ok(size) = usize::from_str_radix(size_str, 16) else {
            return Chunked::Bad;
        };
        pos += line_end + 2;
        if size == 0 {
            // Skip optional trailers until the terminating empty line.
            loop {
                let Some(trailer_end) = data[pos..].windows(2).position(|w| w == b"\r\n") else {
                    return Chunked::More;
                };
                pos += trailer_end + 2;
                if trailer_end == 0 {
                    return Chunked::Done(body, pos);
                }
            }
        }
        let Some(chunk_end) = pos.checked_add(size) else {
            return Chunked::Bad;
        };
        let Some(next) = chunk_end.checked_add(2) else {
            return Chunked::Bad;
        };
        if next > data.len() {
            return Chunked::More;
        }
        if &data[chunk_end..next] != b"\r\n" {
            return Chunked::Bad;
        }
        body.extend_from_slice(&data[pos..chunk_end]);
        pos = next;
    }
}

struct HeadMeta {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    closes: bool,
}

fn parse_headers(header_block: &[u8]) -> Option<HeadMeta> {
    let first_end = header_block
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(header_block.len());
    let mut parts = header_block[..first_end].split(|&b| b == b' ');
    let version = parts.next()?;
    let code_bytes = parts.next()?;
    if version.len() < 5
        || !version[..5].eq_ignore_ascii_case(b"http/")
        || code_bytes.len() != 3
        || !code_bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let status = std::str::from_utf8(code_bytes).ok()?.parse::<u16>().ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }
    let http10 = version.eq_ignore_ascii_case(b"http/1.0");
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut has_close = false;
    let mut has_keep_alive = false;
    let mut cursor = (first_end + 2).min(header_block.len());
    while cursor < header_block.len() {
        let line_len = header_block[cursor..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(header_block.len() - cursor);
        let line = &header_block[cursor..cursor + line_len];
        cursor = (cursor + line_len + 2).min(header_block.len());
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        let name = &line[..colon];
        let val = trim_ows(&line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"content-length") {
            if val.is_empty() || !val.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let n = std::str::from_utf8(val).ok()?.parse::<usize>().ok()?;
            if content_length.is_some_and(|prev| prev != n) {
                return None;
            }
            content_length = Some(n);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            chunked |= val
                .split(|&b| b == b',')
                .any(|tok| trim_ows(tok).eq_ignore_ascii_case(b"chunked"));
        } else if name.eq_ignore_ascii_case(b"connection") {
            for tok in val.split(|&b| b == b',') {
                let tok = trim_ows(tok);
                has_close |= tok.eq_ignore_ascii_case(b"close");
                has_keep_alive |= tok.eq_ignore_ascii_case(b"keep-alive");
            }
        }
    }
    Some(HeadMeta {
        status,
        content_length,
        chunked,
        closes: has_close || (http10 && !has_keep_alive),
    })
}

/// Parse one HTTP response, skipping any leading 1xx interim responses.
fn parse_head(answer: &[u8], is_head: bool, eof: bool) -> Parse {
    let mut offset = 0;
    loop {
        let Some(rel_end) = answer[offset..].windows(4).position(|w| w == b"\r\n\r\n") else {
            return Parse::More;
        };
        let head_start = offset;
        let head_end = offset + rel_end + 4;
        let Some(mut meta) = parse_headers(&answer[head_start..head_start + rel_end]) else {
            return Parse::Bad;
        };
        if (100..=199).contains(&meta.status) {
            offset = head_end;
            continue;
        }
        if meta.status == 204 || meta.status == 304 || is_head {
            return Parse::Done(Parsed {
                status: meta.status,
                head_start,
                head_end,
                body: Vec::new(),
                consumed: head_end,
                closes: meta.closes,
            });
        }
        if meta.chunked {
            if meta.content_length.is_some() {
                meta.closes = true;
            }
            return match decode_chunked(&answer[head_end..]) {
                Chunked::More => Parse::More,
                Chunked::Bad => Parse::Bad,
                Chunked::Done(body, used) => Parse::Done(Parsed {
                    status: meta.status,
                    head_start,
                    head_end,
                    body,
                    consumed: head_end + used,
                    closes: meta.closes,
                }),
            };
        }
        if let Some(len) = meta.content_length {
            let Some(end) = head_end.checked_add(len) else {
                return Parse::Bad;
            };
            if answer.len() < end {
                return Parse::More;
            }
            return Parse::Done(Parsed {
                status: meta.status,
                head_start,
                head_end,
                body: answer[head_end..end].to_vec(),
                consumed: end,
                closes: meta.closes,
            });
        }
        if eof {
            return Parse::Done(Parsed {
                status: meta.status,
                head_start,
                head_end,
                body: answer[head_end..].to_vec(),
                consumed: answer.len(),
                closes: true,
            });
        }
        return Parse::More;
    }
}

#[allow(clippy::too_many_arguments)]
fn headers(
    out: &mut [u8],
    shared: &Shared,
    key: u64,
    mac: [u8; 6],
    id: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    len: usize,
    data: u64,
) {
    let tcp = 20 + options.len() + len;
    out[..6].copy_from_slice(&mac);
    out[6..12].copy_from_slice(&shared.mac);
    out[12..16].copy_from_slice(&[8, 0, 0x45, 0]);
    out[16..18].copy_from_slice(&((tcp + 20) as u16).to_be_bytes());
    out[18..20].copy_from_slice(&id.to_be_bytes());
    out[20..26].copy_from_slice(&[0x40, 0, 64, 6, 0, 0]);
    out[26..30].copy_from_slice(&shared.ip.octets());
    out[30..34].copy_from_slice(&((key >> 32) as u32).to_be_bytes());
    let check = !fold(sum(&out[14..34]));
    out[24..26].copy_from_slice(&check.to_le_bytes());
    let t = &mut out[34..];
    t[..2].copy_from_slice(&(key as u16).to_be_bytes());
    t[2..4].copy_from_slice(&((key >> 16) as u16).to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = (((20 + options.len()) / 4) << 4) as u8;
    t[13] = flags;
    t[14..16].copy_from_slice(&window.to_be_bytes());
    t[16..20].fill(0);
    t[20..20 + options.len()].copy_from_slice(options);
    let pseudo = sum(&out[26..34]) + u64::from((tcp as u16).to_be()) + u64::from(6u16.to_be());
    let check = !fold(sum(&out[34..54 + options.len()]) + pseudo + data);
    out[50..52].copy_from_slice(&check.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn(mss: usize) -> Conn<()> {
        let mut conn = Conn::new(1, [0; 6], Kind::In(None), 1000, mss, 1);
        conn.state = State::Open;
        conn.una = conn.next;
        conn
    }

    #[test]
    fn parse_head_skips_100_continue_and_handles_splits() {
        let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
        assert_eq!(parse_head(interim, false, false), Parse::More);
        assert_eq!(parse_head(interim, false, true), Parse::More);

        let full = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.js>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        for cut in 0..full.len() {
            assert_eq!(
                parse_head(&full[..cut], false, false),
                Parse::More,
                "cut {cut}"
            );
        }
        let Parse::Done(parsed) = parse_head(full, false, false) else {
            panic!("expected Done");
        };
        assert_eq!(parsed.status, 200);
        assert_eq!(
            &full[parsed.head_start..parsed.head_end],
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n"
        );
        assert_eq!(parsed.body, b"ok");
        assert_eq!(parsed.consumed, full.len());
        assert!(!parsed.closes);
    }

    #[test]
    fn parse_head_204_304_and_head_never_wait_for_body() {
        let cases: &[(&[u8], bool, u16)] = &[
            (b"HTTP/1.1 204 No Content\r\n\r\n", false, 204),
            (
                b"HTTP/1.1 204 No Content\r\nContent-Length: 500\r\n\r\n",
                false,
                204,
            ),
            (
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n",
                false,
                304,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n",
                true,
                200,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
                true,
                200,
            ),
        ];
        for &(wire, is_head, status) in cases {
            for cut in 0..wire.len() {
                assert_eq!(
                    parse_head(&wire[..cut], is_head, false),
                    Parse::More,
                    "cut {cut}"
                );
            }
            let Parse::Done(parsed) = parse_head(wire, is_head, false) else {
                panic!("expected Done");
            };
            assert_eq!(parsed.status, status);
            assert!(parsed.body.is_empty());
            assert_eq!(parsed.consumed, wire.len());
            assert!(!parsed.closes);
        }
    }

    #[test]
    fn parse_head_chunked_handles_embedded_end_trailers_extensions_and_splits() {
        let chunk1 = b"before 0\r\n\r\n after \xc3\xa9";
        let chunk2 = b"\r\n0123456789abcd";
        assert_eq!(chunk2.len(), 0x10);
        let mut wire = Vec::from(&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..]);
        wire.extend_from_slice(format!("{:x};ext=1\r\n", chunk1.len()).as_bytes());
        wire.extend_from_slice(chunk1);
        wire.extend_from_slice(b"\r\n10\r\n");
        wire.extend_from_slice(chunk2);
        wire.extend_from_slice(b"\r\n0;last=yes\r\nX-Trailer: val\r\nX-Second: 2\r\n\r\n");

        let mut expected = Vec::new();
        expected.extend_from_slice(chunk1);
        expected.extend_from_slice(chunk2);

        for cut in 0..wire.len() {
            assert_eq!(
                parse_head(&wire[..cut], false, false),
                Parse::More,
                "cut {cut}"
            );
        }
        let Parse::Done(parsed) = parse_head(&wire, false, false) else {
            panic!("expected Done");
        };
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, expected);
        assert_eq!(parsed.consumed, wire.len());
        assert!(!parsed.closes);

        // Extra trailing bytes are reported via consumed < len so the connection is not reused.
        let mut with_extra = wire.clone();
        with_extra.extend_from_slice(b"EXTRA");
        let Parse::Done(parsed_extra) = parse_head(&with_extra, false, false) else {
            panic!("expected Done");
        };
        assert_eq!(parsed_extra.body, expected);
        assert_eq!(parsed_extra.consumed, wire.len());
        assert!(parsed_extra.consumed < with_extra.len());

        // Empty chunked body and long multi-chunk body.
        let empty_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let Parse::Done(parsed_empty) = parse_head(empty_chunked, false, false) else {
            panic!("expected Done");
        };
        assert!(parsed_empty.body.is_empty());
        assert_eq!(parsed_empty.consumed, empty_chunked.len());

        let big: Vec<u8> = (0..5000u32).map(|n| (n % 251) as u8).collect();
        let mut big_wire = Vec::from(&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"[..]);
        for piece in big.chunks(777) {
            big_wire.extend_from_slice(format!("{:X}\r\n", piece.len()).as_bytes());
            big_wire.extend_from_slice(piece);
            big_wire.extend_from_slice(b"\r\n");
        }
        big_wire.extend_from_slice(b"0\r\n\r\n");
        let Parse::Done(parsed_big) = parse_head(&big_wire, false, false) else {
            panic!("expected Done");
        };
        assert_eq!(parsed_big.body, big);
        assert_eq!(parsed_big.consumed, big_wire.len());

        // Malformed chunked framing and overflow.
        assert_eq!(
            parse_head(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
                false,
                false
            ),
            Parse::Bad
        );
        assert_eq!(
            parse_head(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXX",
                false,
                false
            ),
            Parse::Bad
        );
        assert_eq!(
            parse_head(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
                false,
                false
            ),
            Parse::Bad,
        );
    }

    #[test]
    fn parse_head_http10_eof_and_overflow() {
        let eof_body = b"HTTP/1.0 200 OK\r\n\r\nhello world";
        assert_eq!(parse_head(eof_body, false, false), Parse::More);
        let Parse::Done(parsed) = parse_head(eof_body, false, true) else {
            panic!("expected Done on EOF");
        };
        assert_eq!(parsed.body, b"hello world");
        assert!(parsed.closes);

        let h10_cl = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let Parse::Done(parsed_h10) = parse_head(h10_cl, false, false) else {
            panic!("expected Done");
        };
        assert!(parsed_h10.closes);

        let h10_ka = b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok";
        let Parse::Done(parsed_ka) = parse_head(h10_ka, false, false) else {
            panic!("expected Done");
        };
        assert!(!parsed_ka.closes);

        let multi_conn =
            b"HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\nContent-Length: 2\r\n\r\nok";
        let Parse::Done(parsed_close) = parse_head(multi_conn, false, false) else {
            panic!("expected Done");
        };
        assert!(parsed_close.closes);

        // Truncated Content-Length must not succeed even on EOF.
        let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert_eq!(parse_head(truncated, false, true), Parse::More);

        // Content-Length overflow and conflicting Content-Length headers are rejected.
        let overflow = b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n";
        assert_eq!(parse_head(overflow, false, false), Parse::Bad);
        let conflict = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok";
        assert_eq!(parse_head(conflict, false, false), Parse::Bad);
    }

    #[test]
    fn options_clamps_mss_zero_and_scale() {
        let mut conn = test_conn(1460);
        conn.options(&[2, 4, 0, 0]);
        assert_eq!(conn.mss, MSS_MIN);

        let mut conn = test_conn(1460);
        conn.options(&[2, 4, 0, 100]);
        assert_eq!(conn.mss, MSS_MIN);

        let mut conn = test_conn(1460);
        conn.options(&[2, 4, 4, 176]); // 1200
        assert_eq!(conn.mss, 1200);

        let mut conn = test_conn(1460);
        conn.options(&[2, 4, 35, 40]); // 9000 > local 1460
        assert_eq!(conn.mss, 1460);

        // NOP, scale > 14 clamped to 14, EOL stops parsing before trailing MSS=0.
        let mut conn = test_conn(1460);
        conn.options(&[1, 3, 3, 20, 0, 2, 4, 0, 0]);
        assert_eq!(conn.scale, 14);
        assert_eq!(conn.mss, 1460);

        // Malformed option length 0 or 1 terminates cleanly.
        let mut conn = test_conn(1460);
        conn.options(&[2, 0, 2, 4, 0, 0]);
        assert_eq!(conn.mss, 1460);
    }

    #[test]
    fn window_rules_prevent_small_window_deadlock_and_zero_window_burst() {
        let mut conn = test_conn(1460);
        conn.left = 4000;
        conn.cwnd = 32 * 1460;

        // Zero window: send_now refuses; persist timer handles 1-byte probe.
        conn.window = 0;
        assert_eq!(conn.send_now(), None);

        // Small window (0 < window < mss) with nothing in flight: must send window bytes, not deadlock.
        conn.window = 500;
        assert_eq!(conn.send_now(), Some(500));

        // With bytes already in flight and remaining < mss (not last bytes): wait (SWS avoidance).
        conn.next = conn.una.wrapping_add(200);
        assert_eq!(conn.send_now(), None);

        // When remaining bytes equal what fits in the window: send the final piece.
        conn.left = 500;
        assert_eq!(conn.send_now(), Some(300));

        // Full window >= mss sends even with data in flight.
        conn.left = 4000;
        conn.window = 4000;
        assert_eq!(conn.send_now(), Some(3800));

        // Not Open: never send.
        conn.state = State::Opening;
        assert_eq!(conn.send_now(), None);

        // Receive window closes to 0 immediately when handler cannot take more.
        let mut incoming = test_conn(1460);
        assert_eq!(incoming.room_in(false), 0);
        assert_eq!(incoming.room_in(true), (WINDOW >> SCALE) as u16);
        incoming.held.resize(WINDOW / 2, 0);
        assert_eq!(incoming.room_in(true), ((WINDOW / 2) >> SCALE) as u16);
        assert_eq!(incoming.room_in(false), 0);
        incoming.held.resize(WINDOW + 100, 0);
        assert_eq!(incoming.room_in(true), 0);
    }

    #[test]
    fn posts_skips_cancelled_and_tracks_pending() {
        let posts = Posts::default();
        let addr_a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
        let addr_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8081);
        let failed_count = Arc::new(AtomicUsize::new(0));
        let make_post =
            |to: SocketAddrV4, cancelled: Arc<AtomicBool>, counter: Arc<AtomicUsize>| Post {
                to,
                parts: vec![Bytes::from_static(b"POST / HTTP/1.1\r\n\r\n")],
                done: Box::new(move |res| {
                    if res.is_err() {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                }),
                cancelled,
            };

        let c1 = Arc::new(AtomicBool::new(true));
        let c2 = Arc::new(AtomicBool::new(false));
        let c3 = Arc::new(AtomicBool::new(false));
        posts.add(make_post(
            addr_a,
            Arc::clone(&c1),
            Arc::clone(&failed_count),
        ));
        posts.add(make_post(
            addr_b,
            Arc::clone(&c2),
            Arc::clone(&failed_count),
        ));
        posts.add(make_post(
            addr_a,
            Arc::clone(&c3),
            Arc::clone(&failed_count),
        ));
        assert_eq!(posts.len(), 3);
        assert_eq!(posts.pending(), 3);

        // Taking for addr_a skips cancelled first post and returns third post.
        let taken = posts.take(Some(addr_a));
        assert!(taken.is_some());
        assert_eq!(failed_count.load(Ordering::Relaxed), 1);
        assert_eq!(posts.len(), 1);
        assert_eq!(posts.pending(), 2);

        // Cancelling remaining post for addr_b makes next_address skip it.
        c2.store(true, Ordering::Release);
        assert_eq!(posts.next_address(), None);
        assert_eq!(failed_count.load(Ordering::Relaxed), 2);
        assert_eq!(posts.len(), 0);
        assert_eq!(posts.pending(), 1);

        // Finishing the taken in-flight post brings pending to 0.
        posts.finish_one();
        assert_eq!(posts.pending(), 0);

        // HEAD detection across split parts.
        assert!(is_head_request(&[
            Bytes::from_static(b"HE"),
            Bytes::from_static(b"AD "),
            Bytes::from_static(b"/")
        ]));
        assert!(!is_head_request(&[Bytes::from_static(b"POST /")]));
        assert!(!is_head_request(&[]));
    }

    #[test]
    fn siphash24_matches_reference_vectors() {
        let key: [u8; 16] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(siphash24(key, &[]), 0x726f_db47_dd0e_0e31);
        let msg15: [u8; 15] = std::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(siphash24(key, &msg15), 0xa129_ca61_49be_45e5);
        // Changing any key or message byte changes the digest across block edges.
        let mut key2 = key;
        key2[15] ^= 1;
        assert_ne!(siphash24(key, &msg15), siphash24(key2, &msg15));
        assert_ne!(siphash24(key, &[0u8; 7]), siphash24(key, &[0u8; 8]));
        assert_ne!(siphash24(key, &[0u8; 8]), siphash24(key, &[0u8; 9]));
        assert_ne!(siphash24(key, &[0u8; 12]), siphash24(key2, &[0u8; 12]));
    }
}

#[cfg(test)]
#[path = "tcp_tests.rs"]
mod tcp_tests;
