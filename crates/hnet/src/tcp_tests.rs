use super::{
    ACK, Answer, Card, Desc, FIN, FRAME, Failed, HEADERS, Handler, KEEPALIVE_IDLE,
    KEEPALIVE_PROBES, KEEPALIVE_STEP, Kind, OutSlot, PSH, Post, Posts, RST, RTO_MAX, SYN, Shared,
    Stack, State, WINDOW, before, fold, headers, key_of, sum,
};
use crate::xsk::valid_desc;
use bytes::Bytes;
use std::cmp::Ordering as CmpOrdering;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const MAX_ROUNDS: usize = 5_000_000;
const CHUNK_LEN: usize = 1024 * 1024;
const STREAM_TOTAL: usize = 200 * CHUNK_LEN;
const POST_COUNT: usize = 2_000;
const TEST_SECRET: [u8; 16] = [
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 1, 2, 3, 4, 5, 6, 7, 8,
];

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut val = self.0;
        self.0 = val.wrapping_add(0x9E37_79B9_7F4A_7C15);
        val = (val ^ (val >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        val = (val ^ (val >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        val ^ (val >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    fn chance(&mut self, per_10k: u32) -> bool {
        per_10k > 0 && self.below(10_000) < u64::from(per_10k)
    }
}

#[derive(Clone, Copy, Default)]
struct Faults {
    /// Probabilities in parts per 10,000.
    loss: u32,
    reorder: u32,
    double: u32,
    corrupt: u32,
    delay_us: u64,
    jitter_us: u64,
}

const CLEAN: Faults = Faults {
    loss: 0,
    reorder: 0,
    double: 0,
    corrupt: 0,
    delay_us: 100,
    jitter_us: 50,
};
const LIGHT: Faults = Faults {
    loss: 10,
    reorder: 100,
    double: 20,
    corrupt: 5,
    delay_us: 100,
    jitter_us: 100,
};
const HEAVY: Faults = Faults {
    loss: 200,
    reorder: 300,
    double: 50,
    corrupt: 20,
    delay_us: 100,
    jitter_us: 200,
};

struct Endpoint {
    ip: Ipv4Addr,
    mac: [u8; 6],
}

struct InFlight {
    at: u64,
    order: u64,
    to: usize,
    data: Vec<u8>,
}

impl PartialEq for InFlight {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.order == other.order
    }
}
impl Eq for InFlight {}
impl PartialOrd for InFlight {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}
impl Ord for InFlight {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.order.cmp(&self.order))
    }
}

type SteerFn = Box<dyn Fn(&[u8]) -> Option<usize> + Send>;

struct WireInner {
    clock: Arc<AtomicU64>,
    rng: Rng,
    faults: Faults,
    endpoints: Vec<Endpoint>,
    flight: BinaryHeap<InFlight>,
    inbox: Vec<VecDeque<Vec<u8>>>,
    pool: Vec<Vec<u8>>,
    next_order: u64,
    drop_syn: u32,
    drop_syn_ack: u32,
    delay_next: u64,
    blackhole: bool,
    steer: Option<SteerFn>,
    record_tx: bool,
    sent: Vec<Vec<u8>>,
}

impl WireInner {
    fn transmit(&mut self, bytes: &[u8]) {
        if self.record_tx {
            self.sent.push(bytes.to_vec());
        }
        if self.blackhole || bytes.len() < 14 {
            return;
        }
        let mut dst = [0u8; 6];
        dst.copy_from_slice(&bytes[..6]);
        let to = if let Some(steer) = &self.steer
            && let Some(id) = steer(bytes)
        {
            id
        } else {
            let Some(to) = self.endpoints.iter().position(|ep| ep.mac == dst) else {
                return;
            };
            to
        };
        if bytes.len() >= HEADERS && bytes[14] == 0x45 && bytes[23] == 6 {
            let flags = bytes[47];
            if flags & (SYN | ACK) == SYN && self.drop_syn > 0 {
                self.drop_syn -= 1;
                return;
            }
            if flags & (SYN | ACK) == SYN | ACK && self.drop_syn_ack > 0 {
                self.drop_syn_ack -= 1;
                return;
            }
        }
        if self.rng.chance(self.faults.loss) {
            return;
        }
        let now = self.clock.load(Ordering::Relaxed);
        let mut at = now + self.faults.delay_us;
        if self.faults.jitter_us > 0 {
            at += self.rng.below(self.faults.jitter_us + 1);
        }
        if self.delay_next > 0 {
            at += self.delay_next;
            self.delay_next = 0;
        } else if self.rng.chance(self.faults.reorder) {
            at += 500 + self.rng.below(4_000);
        }
        if self.rng.chance(self.faults.double) {
            let dup_at = at + self.rng.below(3_000);
            self.push_packet(to, dup_at, bytes, false);
        }
        let corrupt = self.rng.chance(self.faults.corrupt);
        self.push_packet(to, at, bytes, corrupt);
    }

    fn push_packet(&mut self, to: usize, at: u64, bytes: &[u8], corrupt: bool) {
        let mut data = self.pool.pop().unwrap_or_else(|| Vec::with_capacity(FRAME));
        data.clear();
        data.extend_from_slice(bytes);
        if corrupt && data.len() > 14 {
            let span = u64::try_from(data.len() - 14).unwrap();
            let idx = 14 + usize::try_from(self.rng.below(span)).unwrap();
            let bit = 1u8 << (self.rng.next() & 7);
            data[idx] ^= bit;
        }
        let order = self.next_order;
        self.next_order += 1;
        self.flight.push(InFlight {
            at,
            order,
            to,
            data,
        });
    }

    fn deliver(&mut self) {
        let now = self.clock.load(Ordering::Relaxed);
        while let Some(pkt) = self.flight.peek() {
            if pkt.at > now {
                break;
            }
            let pkt = self.flight.pop().unwrap();
            self.inbox[pkt.to].push_back(pkt.data);
        }
    }
}

struct Wire {
    clock: Arc<AtomicU64>,
    inner: Arc<Mutex<WireInner>>,
}

impl Wire {
    fn new(seed: u64, faults: Faults) -> Self {
        let clock = Arc::new(AtomicU64::new(0));
        let inner = WireInner {
            clock: Arc::clone(&clock),
            rng: Rng::new(seed),
            faults,
            endpoints: Vec::new(),
            flight: BinaryHeap::new(),
            inbox: Vec::new(),
            pool: Vec::new(),
            next_order: 0,
            drop_syn: 0,
            drop_syn_ack: 0,
            delay_next: 0,
            blackhole: false,
            steer: None,
            record_tx: false,
            sent: Vec::new(),
        };
        Self {
            clock,
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    fn attach_id(&self, ip: Ipv4Addr, mac: [u8; 6], frames: usize) -> (usize, MemCard) {
        let id = {
            let mut inner = self.inner.lock().unwrap();
            let id = inner.endpoints.len();
            inner.endpoints.push(Endpoint { ip, mac });
            inner.inbox.push(VecDeque::new());
            id
        };
        (id, MemCard::new(id, Arc::clone(&self.inner), frames))
    }

    fn attach(&self, ip: Ipv4Addr, mac: [u8; 6], frames: usize) -> MemCard {
        self.attach_id(ip, mac, frames).1
    }

    fn route(&self) -> Box<dyn Fn(Ipv4Addr) -> Option<[u8; 6]> + Send + Sync> {
        let inner = Arc::clone(&self.inner);
        Box::new(move |ip| {
            inner
                .lock()
                .unwrap()
                .endpoints
                .iter()
                .find(|ep| ep.ip == ip)
                .map(|ep| ep.mac)
        })
    }

    fn clock(&self) -> impl Fn() -> u64 + Send + 'static {
        let clock = Arc::clone(&self.clock);
        move || clock.load(Ordering::Relaxed)
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::Relaxed)
    }

    fn advance_to(&self, target: u64) {
        let cur = self.clock.load(Ordering::Relaxed);
        if target > cur {
            self.clock.store(target, Ordering::Relaxed);
        }
    }

    fn has_ready(&self, now: u64) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.inbox.iter().any(|q| !q.is_empty())
            || inner.flight.peek().is_some_and(|pkt| pkt.at <= now)
    }

    fn next_delivery(&self) -> Option<u64> {
        let inner = self.inner.lock().unwrap();
        if inner.inbox.iter().any(|q| !q.is_empty()) {
            return Some(self.now());
        }
        inner.flight.peek().map(|pkt| pkt.at)
    }

    fn is_empty(&self) -> bool {
        let inner = self.inner.lock().unwrap();
        inner.flight.is_empty() && inner.inbox.iter().all(VecDeque::is_empty)
    }

    fn set_drop_handshake(&self, drop_syn: u32, drop_syn_ack: u32) {
        let mut inner = self.inner.lock().unwrap();
        inner.drop_syn = drop_syn;
        inner.drop_syn_ack = drop_syn_ack;
    }

    fn delay_next(&self, extra_us: u64) {
        self.inner.lock().unwrap().delay_next = extra_us;
    }

    fn set_blackhole(&self, blackhole: bool) {
        self.inner.lock().unwrap().blackhole = blackhole;
    }

    fn set_steer(&self, steer: impl Fn(&[u8]) -> Option<usize> + Send + 'static) {
        self.inner.lock().unwrap().steer = Some(Box::new(steer));
    }

    fn record_tx(&self, enable: bool) {
        let mut inner = self.inner.lock().unwrap();
        inner.record_tx = enable;
        if !enable {
            inner.sent.clear();
        }
    }

    fn take_sent(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.inner.lock().unwrap().sent)
    }

    fn inject(&self, to_mac: [u8; 6], raw: &[u8], at: u64) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(to) = inner.endpoints.iter().position(|ep| ep.mac == to_mac) {
            inner.push_packet(to, at, raw, false);
        }
    }

    fn inject_to(&self, id: usize, raw: &[u8], at: u64) {
        self.inner.lock().unwrap().push_packet(id, at, raw, false);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Slot {
    Free,
    Fill,
    Rx,
    Tx,
    Done,
    Stack,
}

struct MemCard {
    id: usize,
    wire: Arc<Mutex<WireInner>>,
    memory: Vec<u8>,
    frames: usize,
    fill_cap: usize,
    slots: Vec<Slot>,
    free: Vec<u64>,
    fill: VecDeque<u64>,
    rx: VecDeque<Desc>,
    tx: VecDeque<Desc>,
    done: VecDeque<u64>,
    dropped: [u64; 6],
}

impl MemCard {
    fn new(id: usize, wire: Arc<Mutex<WireInner>>, frames: usize) -> Self {
        let frame_u64 = u64::try_from(FRAME).unwrap();
        let free = (0..frames)
            .map(|n| u64::try_from(n).unwrap() * frame_u64)
            .collect();
        let fill_cap = (frames / 2).min(4096);
        let mut card = Self {
            id,
            wire,
            memory: vec![0u8; frames * FRAME],
            frames,
            fill_cap,
            slots: vec![Slot::Free; frames],
            free,
            fill: VecDeque::new(),
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            done: VecDeque::new(),
            dropped: [0; 6],
        };
        card.refill();
        card
    }

    fn index_of(addr: u64) -> usize {
        usize::try_from(addr).unwrap() / FRAME
    }

    fn has_pending(&self) -> bool {
        !self.tx.is_empty() || !self.rx.is_empty()
    }

    fn assert_no_leaks(&self) {
        assert!(self.rx.is_empty(), "rx not empty: {}", self.rx.len());
        assert!(self.tx.is_empty(), "tx not empty: {}", self.tx.len());
        assert!(self.done.is_empty(), "done not empty: {}", self.done.len());
        let leaked: Vec<(usize, Slot)> = self
            .slots
            .iter()
            .copied()
            .enumerate()
            .filter(|&(_, state)| !matches!(state, Slot::Free | Slot::Fill))
            .collect();
        assert!(leaked.is_empty(), "leaked frames: {leaked:?}");
        assert_eq!(self.free.len() + self.fill.len(), self.frames);
    }
}

impl Card for MemCard {
    fn valid(&self, addr: u64, len: usize) -> bool {
        valid_desc(self.memory.len(), addr, len)
    }

    fn free_len(&self) -> usize {
        self.free.len()
    }

    fn frames(&self) -> usize {
        self.frames
    }

    fn read(&self, addr: u64, len: usize) -> &[u8] {
        let idx = Self::index_of(addr);
        assert_eq!(
            self.slots[idx],
            Slot::Stack,
            "read on non-stack frame {idx}"
        );
        let start = usize::try_from(addr).unwrap();
        &self.memory[start..start + len]
    }

    fn bytes(&mut self, addr: u64, len: usize) -> &mut [u8] {
        let idx = Self::index_of(addr);
        assert_eq!(
            self.slots[idx],
            Slot::Stack,
            "bytes on non-stack frame {idx}"
        );
        let start = usize::try_from(addr).unwrap();
        &mut self.memory[start..start + len]
    }

    fn take(&mut self) -> Option<u64> {
        if self.free.len() < 64 {
            self.collect();
        }
        let addr = self.free.pop()?;
        let idx = Self::index_of(addr);
        assert_eq!(self.slots[idx], Slot::Free);
        self.slots[idx] = Slot::Stack;
        Some(addr)
    }

    fn give(&mut self, addr: u64) {
        let mask = !(u64::try_from(FRAME).unwrap() - 1);
        let base = addr & mask;
        let idx = Self::index_of(base);
        assert_eq!(
            self.slots[idx],
            Slot::Stack,
            "invalid give on frame {idx}: {:?}",
            self.slots[idx]
        );
        self.slots[idx] = Slot::Free;
        self.free.push(base);
    }

    fn receive(&mut self, most: usize, out: &mut Vec<Desc>) {
        out.clear();
        while out.len() < most {
            let Some(desc) = self.rx.pop_front() else {
                break;
            };
            let idx = Self::index_of(desc.addr);
            assert_eq!(self.slots[idx], Slot::Rx);
            self.slots[idx] = Slot::Stack;
            out.push(desc);
        }
    }

    fn can_send(&mut self) -> bool {
        self.tx.len() < 4096
    }

    fn send(&mut self, addr: u64, len: usize) {
        let idx = Self::index_of(addr);
        assert_eq!(self.slots[idx], Slot::Stack);
        self.slots[idx] = Slot::Tx;
        self.tx.push_back(Desc {
            addr,
            len: u32::try_from(len).unwrap(),
            options: 0,
        });
    }

    fn kick(&mut self) {
        let mask = !(u64::try_from(FRAME).unwrap() - 1);
        let mut wire = self.wire.lock().unwrap();
        while let Some(desc) = self.tx.pop_front() {
            let start = usize::try_from(desc.addr).unwrap();
            let len = usize::try_from(desc.len).unwrap();
            wire.transmit(&self.memory[start..start + len]);
            let base = desc.addr & mask;
            let idx = Self::index_of(base);
            assert_eq!(self.slots[idx], Slot::Tx);
            self.slots[idx] = Slot::Done;
            self.done.push_back(base);
        }
        wire.deliver();
        while let Some(pkt) = wire.inbox[self.id].pop_front() {
            if pkt.len() <= FRAME
                && let Some(addr) = self.fill.pop_front()
            {
                let idx = Self::index_of(addr);
                assert_eq!(self.slots[idx], Slot::Fill);
                self.slots[idx] = Slot::Rx;
                let start = usize::try_from(addr).unwrap();
                self.memory[start..start + pkt.len()].copy_from_slice(&pkt);
                self.rx.push_back(Desc {
                    addr,
                    len: u32::try_from(pkt.len()).unwrap(),
                    options: 0,
                });
            } else {
                self.dropped[0] += 1;
            }
            wire.pool.push(pkt);
        }
    }

    fn collect(&mut self) {
        while let Some(addr) = self.done.pop_front() {
            let idx = Self::index_of(addr);
            assert_eq!(self.slots[idx], Slot::Done);
            self.slots[idx] = Slot::Free;
            self.free.push(addr);
        }
    }

    fn refill(&mut self) {
        let reserve = (self.frames / 4).min(256);
        while self.fill.len() < self.fill_cap && self.free.len() > reserve {
            let Some(addr) = self.free.pop() else { break };
            let idx = Self::index_of(addr);
            assert_eq!(self.slots[idx], Slot::Free);
            self.slots[idx] = Slot::Fill;
            self.fill.push_back(addr);
        }
    }

    fn dropped(&self) -> [u64; 6] {
        self.dropped
    }
}

impl<H: Handler> Stack<H, MemCard> {
    fn set_iss(&mut self, iss: Option<u32>) {
        self.iss_override = iss;
    }

    fn set_raw_out(&mut self, raw: bool) {
        self.raw_out = raw;
    }

    fn open_client(&mut self, to: SocketAddrV4) -> usize {
        self.connect(to).unwrap()
    }

    fn conn_open(&self, at: usize) -> bool {
        self.conns
            .get(at)
            .and_then(Option::as_ref)
            .is_some_and(|c| c.state == State::Open)
    }

    fn conn_alive(&self, at: usize) -> bool {
        self.conns.get(at).and_then(Option::as_ref).is_some()
    }

    fn conn_left(&self, at: usize) -> usize {
        self.conns
            .get(at)
            .and_then(Option::as_ref)
            .map_or(0, |c| c.left)
    }

    fn conn_window(&self, at: usize) -> usize {
        self.conns
            .get(at)
            .and_then(Option::as_ref)
            .map_or(0, |c| c.window)
    }

    fn conn_next(&self, at: usize) -> Option<u32> {
        self.conns.get(at).and_then(Option::as_ref).map(|c| c.next)
    }

    fn conn_key(&self, at: usize) -> Option<u64> {
        self.conns.get(at).and_then(Option::as_ref).map(|c| c.key)
    }

    fn conn_by_peer(&self, from: SocketAddrV4) -> Option<usize> {
        let key = key_of(u32::from(*from.ip()), from.port(), self.shared.listen);
        self.by_key.get(&key).copied()
    }

    fn active_conns(&self) -> usize {
        self.conns.iter().filter(|c| c.is_some()).count()
    }

    fn open_slots(&self) -> Vec<usize> {
        self.conns
            .iter()
            .enumerate()
            .filter_map(|(at, c)| {
                c.as_ref()
                    .is_some_and(|c| c.state == State::Open)
                    .then_some(at)
            })
            .collect()
    }

    fn enqueue(&mut self, at: usize, data: Bytes) {
        let Some(conn) = self.conns.get_mut(at).and_then(Option::as_mut) else {
            return;
        };
        if conn.state == State::Open && !data.is_empty() {
            conn.left += data.len();
            conn.parts.push_back(data);
        }
    }

    fn drain_answer(&mut self, at: usize, out: &mut Vec<u8>) {
        if let Some(conn) = self.conns.get_mut(at).and_then(Option::as_mut)
            && let Kind::Out { answer, .. } = &mut conn.kind
            && !answer.is_empty()
        {
            out.extend_from_slice(answer);
            answer.clear();
        }
    }

    fn close_send(&mut self, at: usize) -> bool {
        let seq = {
            let Some(conn) = self.conns.get_mut(at).and_then(Option::as_mut) else {
                return false;
            };
            if conn.state != State::Open || conn.left > 0 || conn.on_the_way() > 0 {
                return false;
            }
            let seq = conn.una;
            conn.state = State::Closing;
            conn.retries = 0;
            conn.timer = self.now + conn.rto;
            conn.next = conn.next.wrapping_add(1);
            conn.highest = conn.next;
            seq
        };
        self.send_control(at, FIN | ACK, seq);
        true
    }

    fn send_fin_data(&mut self, at: usize, seq: Option<u32>, data: &[u8]) -> bool {
        if !self.socket.can_send() {
            return false;
        }
        let Some(frame) = self.socket.take() else {
            return false;
        };
        let Some(conn) = self.conns.get_mut(at).and_then(Option::as_mut) else {
            self.socket.give(frame);
            return false;
        };
        let start_seq = seq.unwrap_or(conn.next);
        let ack = conn.next_in;
        let window = conn.room_in(true);
        let end_seq = start_seq.wrapping_add(u32::try_from(data.len()).unwrap() + 1);
        conn.state = State::Closing;
        // Let the test drive retransmission of FIN+data so timers() does not emit a bare FIN.
        conn.timer = self.now + RTO_MAX * 4;
        if before(conn.next, end_seq) {
            conn.next = end_seq;
        }
        if before(conn.highest, conn.next) {
            conn.highest = conn.next;
        }
        let (key, mac) = (conn.key, conn.mac);
        let out = self.socket.bytes(frame, FRAME);
        out[HEADERS..HEADERS + data.len()].copy_from_slice(data);
        let total = sum(&out[HEADERS..HEADERS + data.len()]);
        headers(
            out,
            &self.shared,
            key,
            mac,
            self.id,
            start_seq,
            ack,
            ACK | PSH | FIN,
            window,
            &[],
            data.len(),
            total,
        );
        self.id = self.id.wrapping_add(1);
        self.counts.packets_out += 1;
        self.counts.bytes_out += u64::try_from(data.len()).unwrap();
        self.socket.send(frame, HEADERS + data.len());
        true
    }

    fn abort_conn(&mut self, at: usize) {
        if self.conns.get(at).and_then(Option::as_ref).is_some() {
            self.control(at, RST | ACK);
            self.remove(at);
        }
    }

    fn next_wake(&self) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        let mut push = |target: u64| {
            earliest = Some(earliest.map_or(target, |cur| cur.min(target)));
        };
        if !self.shared.posts.is_empty()
            && (self.out < self.shared.most_out || !self.idle.is_empty())
        {
            push(self.opened.saturating_add(201));
        }
        let check_at = self.checked.saturating_add(1001);
        for conn in self.conns.iter().flatten() {
            if conn.state == State::Opening && matches!(conn.kind, Kind::Out { .. }) {
                push(check_at);
            }
            if conn.timer > 0 {
                push(conn.timer.max(check_at));
            } else if conn.state == State::Open && conn.window == 0 && conn.left > 0 {
                push(check_at);
            } else if conn.state == State::Open {
                let wait = KEEPALIVE_IDLE + u64::from(conn.probes) * KEEPALIVE_STEP;
                push(conn.last_in.saturating_add(wait).max(check_at));
            } else if conn.state == State::Closing {
                push(conn.last_in.saturating_add(KEEPALIVE_IDLE).max(check_at));
            }
            if let Kind::Out {
                done: None,
                idle_since,
                ..
            } = &conn.kind
                && conn.state == State::Open
            {
                push(idle_since.saturating_add(50_000_001).max(check_at));
            }
        }
        earliest
    }
}

#[derive(Clone, Copy)]
struct Node {
    ip: Ipv4Addr,
    mac: [u8; 6],
    listen: u16,
    mss: usize,
    most_out: usize,
    frames: usize,
}

fn make_shared(wire: &Wire, cfg: Node, secret: [u8; 16]) -> (Arc<Shared>, Arc<Posts>) {
    let posts = Arc::new(Posts::default());
    let shared = Arc::new(Shared {
        ip: cfg.ip,
        mac: cfg.mac,
        listen: cfg.listen,
        mss: cfg.mss,
        ports: (61_000, 65_000),
        next_port: AtomicU16::new(0),
        most_out: cfg.most_out,
        secret,
        posts: Arc::clone(&posts),
        route: wire.route(),
        active: Mutex::default(),
        next_id: AtomicUsize::new(0),
    });
    (shared, posts)
}

fn make_stack<H: Handler>(wire: &Wire, cfg: Node, handler: H) -> (Stack<H, MemCard>, Arc<Posts>) {
    let (shared, posts) = make_shared(wire, cfg, TEST_SECRET);
    let card = wire.attach(cfg.ip, cfg.mac, cfg.frames);
    let stack = Stack::with_clock(card, shared, handler, wire.clock());
    (stack, posts)
}

fn step_two<H1: Handler, H2: Handler>(
    wire: &Wire,
    left: &mut Stack<H1, MemCard>,
    right: &mut Stack<H2, MemCard>,
    buf: &mut Vec<Desc>,
    extra_wake: Option<u64>,
) {
    let worked = left.round(buf) | right.round(buf);
    let now = wire.now();
    if worked || left.socket.has_pending() || right.socket.has_pending() || wire.has_ready(now) {
        wire.advance_to(now + 20);
        return;
    }
    let next = [
        wire.next_delivery(),
        left.next_wake(),
        right.next_wake(),
        extra_wake,
    ]
    .into_iter()
    .flatten()
    .min();
    wire.advance_to(next.map_or(now + 1_000, |target| target.max(now + 1)));
}

fn settle_two<H1: Handler, H2: Handler>(
    wire: &Wire,
    left: &mut Stack<H1, MemCard>,
    right: &mut Stack<H2, MemCard>,
    buf: &mut Vec<Desc>,
) {
    for _ in 0..200_000 {
        if left.active_conns() == 0
            && right.active_conns() == 0
            && wire.is_empty()
            && !left.socket.has_pending()
            && !right.socket.has_pending()
        {
            break;
        }
        step_two(wire, left, right, buf, None);
    }
    for _ in 0..2 {
        let now = wire.now();
        wire.advance_to(now + 20);
        left.round(buf);
        right.round(buf);
    }
    assert_eq!(left.active_conns(), 0, "left still has open conns");
    assert_eq!(right.active_conns(), 0, "right still has open conns");
    assert!(wire.is_empty(), "wire still has packets");
    left.socket.assert_no_leaks();
    right.socket.assert_no_leaks();
}

fn step_three<H1: Handler, H2: Handler, H3: Handler>(
    wire: &Wire,
    first: &mut Stack<H1, MemCard>,
    second: &mut Stack<H2, MemCard>,
    third: &mut Stack<H3, MemCard>,
    buf: &mut Vec<Desc>,
    extra_wake: Option<u64>,
) {
    let worked = first.round(buf) | second.round(buf) | third.round(buf);
    let now = wire.now();
    if worked
        || first.socket.has_pending()
        || second.socket.has_pending()
        || third.socket.has_pending()
        || wire.has_ready(now)
    {
        wire.advance_to(now + 20);
        return;
    }
    let next = [
        wire.next_delivery(),
        first.next_wake(),
        second.next_wake(),
        third.next_wake(),
        extra_wake,
    ]
    .into_iter()
    .flatten()
    .min();
    wire.advance_to(next.map_or(now + 1_000, |target| target.max(now + 1)));
}

fn settle_three<H1: Handler, H2: Handler, H3: Handler>(
    wire: &Wire,
    first: &mut Stack<H1, MemCard>,
    second: &mut Stack<H2, MemCard>,
    third: &mut Stack<H3, MemCard>,
    buf: &mut Vec<Desc>,
) {
    for _ in 0..200_000 {
        if first.active_conns() == 0
            && second.active_conns() == 0
            && third.active_conns() == 0
            && wire.is_empty()
            && !first.socket.has_pending()
            && !second.socket.has_pending()
            && !third.socket.has_pending()
        {
            break;
        }
        step_three(wire, first, second, third, buf, None);
    }
    for _ in 0..2 {
        let now = wire.now();
        wire.advance_to(now + 20);
        first.round(buf);
        second.round(buf);
        third.round(buf);
    }
    assert_eq!(first.active_conns(), 0, "first still has open conns");
    assert_eq!(second.active_conns(), 0, "second still has open conns");
    assert_eq!(third.active_conns(), 0, "third still has open conns");
    assert!(wire.is_empty(), "wire still has packets");
    first.socket.assert_no_leaks();
    second.socket.assert_no_leaks();
    third.socket.assert_no_leaks();
}

struct IdleHandler;
impl Handler for IdleHandler {
    type Conn = ();
    fn open(&mut self, _: SocketAddrV4) {}
    fn data(&mut self, (): &mut (), _: &[u8]) {}
    fn round(&mut self, (): &mut ()) {}
    fn close(&mut self, (): ()) {}
    fn takes_more(&mut self) -> bool {
        true
    }
}

fn fill_chunk(seed: u64, index: u64, buf: &mut [u8]) {
    let mut rng = Rng::new(seed ^ index.wrapping_mul(0x517C_C1B7_2722_0A95));
    let (chunks, tail) = buf.as_chunks_mut::<8>();
    for word in chunks {
        *word = rng.next().to_le_bytes();
    }
    if !tail.is_empty() {
        let bytes = rng.next().to_le_bytes();
        tail.copy_from_slice(&bytes[..tail.len()]);
    }
}

fn make_chunk(seed: u64, index: u64, len: usize) -> Bytes {
    let mut buf = vec![0u8; len];
    fill_chunk(seed, index, &mut buf);
    Bytes::from(buf)
}

#[derive(Default)]
struct StreamResult {
    total: usize,
    closed: bool,
    opened: usize,
}

struct VerifyConn {
    seed: u64,
    chunk_idx: u64,
    expected: Vec<u8>,
    pos: usize,
    total: usize,
}

struct VerifyHandler {
    seed: u64,
    takes: Arc<AtomicBool>,
    result: Arc<Mutex<StreamResult>>,
}

impl VerifyHandler {
    fn new(seed: u64, takes: Arc<AtomicBool>, result: Arc<Mutex<StreamResult>>) -> Self {
        Self {
            seed,
            takes,
            result,
        }
    }
}

impl Handler for VerifyHandler {
    type Conn = VerifyConn;

    fn open(&mut self, _: SocketAddrV4) -> VerifyConn {
        self.result.lock().unwrap().opened += 1;
        let mut expected = vec![0u8; CHUNK_LEN];
        fill_chunk(self.seed, 0, &mut expected);
        VerifyConn {
            seed: self.seed,
            chunk_idx: 0,
            expected,
            pos: 0,
            total: 0,
        }
    }

    fn data(&mut self, conn: &mut VerifyConn, mut data: &[u8]) {
        while !data.is_empty() {
            let take = data.len().min(conn.expected.len() - conn.pos);
            assert_eq!(
                &data[..take],
                &conn.expected[conn.pos..conn.pos + take],
                "byte mismatch at offset {}",
                conn.total
            );
            conn.pos += take;
            conn.total += take;
            data = &data[take..];
            if conn.pos == conn.expected.len() {
                conn.chunk_idx += 1;
                fill_chunk(conn.seed, conn.chunk_idx, &mut conn.expected);
                conn.pos = 0;
            }
        }
        self.result.lock().unwrap().total = conn.total;
    }

    fn round(&mut self, _: &mut VerifyConn) {}

    fn close(&mut self, conn: VerifyConn) {
        let mut res = self.result.lock().unwrap();
        res.total = conn.total;
        res.closed = true;
    }

    fn takes_more(&mut self) -> bool {
        self.takes.load(Ordering::Relaxed)
    }
}

fn run_stream(seed: u64, total: usize, mss: usize, faults: Faults) {
    let wire = Wire::new(seed, faults);
    let server_ip = Ipv4Addr::new(10, 0, 0, 1);
    let client_ip = Ipv4Addr::new(10, 0, 0, 2);
    let server_addr = SocketAddrV4::new(server_ip, 5514);
    let takes = Arc::new(AtomicBool::new(true));
    let result = Arc::new(Mutex::new(StreamResult::default()));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 0, 0, 0, 1],
            listen: 5514,
            mss,
            most_out: 0,
            frames: 4096,
        },
        VerifyHandler::new(seed, takes, Arc::clone(&result)),
    );
    let (mut client, _) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 0, 0, 0, 2],
            listen: 0,
            mss,
            most_out: 4,
            frames: 4096,
        },
        IdleHandler,
    );
    let mut buf = Vec::with_capacity(256);
    let mut slot = client.open_client(server_addr);
    let (mut queued, mut chunk_idx, mut closing) = (0usize, 0u64, false);

    for _ in 0..MAX_ROUNDS {
        if !closing {
            if !client.conn_alive(slot) && queued == 0 {
                slot = client.open_client(server_addr);
            } else if client.conn_open(slot) {
                while queued < total && client.conn_left(slot) < 2 * CHUNK_LEN {
                    let len = (total - queued).min(CHUNK_LEN);
                    client.enqueue(slot, make_chunk(seed, chunk_idx, len));
                    queued += len;
                    chunk_idx += 1;
                }
                if queued == total && client.conn_left(slot) == 0 {
                    closing = client.close_send(slot);
                }
            }
        }
        step_two(&wire, &mut client, &mut server, &mut buf, None);
        if closing && client.active_conns() == 0 && server.active_conns() == 0 && wire.is_empty() {
            break;
        }
    }
    settle_two(&wire, &mut client, &mut server, &mut buf);
    let final_res = result.lock().unwrap();
    assert!(final_res.opened >= 1, "seed {seed}: handler never opened");
    assert!(final_res.closed, "seed {seed}: handler never closed");
    assert_eq!(final_res.total, total, "seed {seed}: incomplete stream");
    if faults.corrupt > 0 {
        assert!(
            server.counts.broken > 0 || client.counts.broken > 0,
            "seed {seed}: expected corrupted packets to be rejected"
        );
    }
}

// (1) 200 MB from a simple client half through Handler::data, byte for byte.
#[test]
fn stream_200mb_clean() {
    run_stream(1, STREAM_TOTAL, 1460, CLEAN);
    for seed in [2, 3] {
        run_stream(seed, STREAM_TOTAL, 3458, CLEAN);
    }
}

#[test]
fn stream_200mb_light_faults() {
    for seed in [11, 12, 13] {
        run_stream(seed, STREAM_TOTAL, 3458, LIGHT);
    }
}

#[test]
fn stream_200mb_heavy_faults() {
    for seed in [21, 22, 23] {
        run_stream(seed, STREAM_TOTAL, 3458, HEAVY);
    }
}

// Deterministic streaming verifier for POST bodies of 1 to 1,000,000 bytes.
struct ByteStream {
    rng: Rng,
    buf: [u8; 8],
    pos: usize,
}

impl ByteStream {
    fn new(seed: u64, post_id: usize) -> Self {
        let mixed = seed
            ^ u64::try_from(post_id)
                .unwrap()
                .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        Self {
            rng: Rng::new(mixed),
            buf: [0; 8],
            pos: 0,
        }
    }

    fn make_body(seed: u64, post_id: usize, len: usize) -> Vec<u8> {
        let mut stream = Self::new(seed, post_id);
        let mut out = vec![0u8; len];
        let (chunks, tail) = out.as_chunks_mut::<8>();
        for word in chunks {
            *word = stream.rng.next().to_le_bytes();
        }
        if !tail.is_empty() {
            let bytes = stream.rng.next().to_le_bytes();
            tail.copy_from_slice(&bytes[..tail.len()]);
        }
        out
    }

    fn check(&mut self, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            if self.pos == 0 && data.len() >= 8 {
                if data[..8] != self.rng.next().to_le_bytes() {
                    return false;
                }
                data = &data[8..];
            } else {
                if self.pos == 0 {
                    self.buf = self.rng.next().to_le_bytes();
                }
                let take = data.len().min(8 - self.pos);
                if data[..take] != self.buf[self.pos..self.pos + take] {
                    return false;
                }
                self.pos = (self.pos + take) & 7;
                data = &data[take..];
            }
        }
        true
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum PostOutcome {
    #[default]
    Pending,
    Ok,
    Err(Failed),
}

#[derive(Default)]
struct PostRecord {
    got_any: bool,
    got_all: bool,
    done_count: usize,
    outcome: PostOutcome,
}

enum ServerActionKind {
    Send(Bytes),
    CloseWhenFlushed,
    Rst,
}

struct ServerAction {
    from: SocketAddrV4,
    gen_id: u64,
    at: u64,
    kind: ServerActionKind,
}

enum ParsePhase {
    Head(Vec<u8>),
    Body {
        id: usize,
        left: usize,
        total: usize,
        stream: ByteStream,
        valid: bool,
        rst_at: Option<usize>,
    },
    Done,
}

struct PostConn {
    from: SocketAddrV4,
    gen_id: u64,
    phase: ParsePhase,
}

struct PostServer {
    seed: u64,
    rng: Rng,
    clock: Arc<AtomicU64>,
    next_gen: u64,
    live: HashMap<SocketAddrV4, u64>,
    records: Arc<Mutex<Vec<PostRecord>>>,
    actions: Vec<ServerAction>,
}

impl PostServer {
    fn new(seed: u64, clock: Arc<AtomicU64>, records: Arc<Mutex<Vec<PostRecord>>>) -> Self {
        Self {
            seed,
            rng: Rng::new(seed ^ 0xA5A5_5A5A),
            clock,
            next_gen: 1,
            live: HashMap::new(),
            records,
            actions: Vec::new(),
        }
    }

    fn schedule_pieces(&mut self, from: SocketAddrV4, gen_id: u64, raw: &[u8], close_after: bool) {
        let mut at = self.clock.load(Ordering::Relaxed) + self.rng.below(4_000);
        let pieces = usize::try_from(1 + self.rng.below(4))
            .unwrap()
            .min(raw.len());
        let mut pos = 0;
        for piece_idx in 0..pieces {
            let end = if piece_idx + 1 == pieces {
                raw.len()
            } else {
                let rem = raw.len() - pos - (pieces - 1 - piece_idx);
                pos + 1
                    + usize::try_from(self.rng.below(u64::try_from(rem).unwrap().max(1))).unwrap()
            };
            self.actions.push(ServerAction {
                from,
                gen_id,
                at,
                kind: ServerActionKind::Send(Bytes::copy_from_slice(&raw[pos..end])),
            });
            pos = end;
            at += 100 + self.rng.below(1_500);
        }
        if close_after {
            self.actions.push(ServerAction {
                from,
                gen_id,
                at,
                kind: ServerActionKind::CloseWhenFlushed,
            });
        }
    }

    fn on_request_done(&mut self, conn: &mut PostConn, post_id: usize) {
        let tag = format!("ok:{post_id}");
        let roll = self.rng.below(100);
        let now = self.clock.load(Ordering::Relaxed);
        if roll < 5 {
            if roll < 2 {
                self.actions.push(ServerAction {
                    from: conn.from,
                    gen_id: conn.gen_id,
                    at: now + 200,
                    kind: ServerActionKind::Send(Bytes::from_static(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\npart",
                    )),
                });
            }
            self.actions.push(ServerAction {
                from: conn.from,
                gen_id: conn.gen_id,
                at: now + 500 + self.rng.below(2_000),
                kind: ServerActionKind::Rst,
            });
            conn.phase = ParsePhase::Done;
        } else if roll < 25 {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{tag}",
                tag.len()
            );
            self.schedule_pieces(conn.from, conn.gen_id, resp.as_bytes(), true);
            conn.phase = ParsePhase::Done;
        } else {
            let resp = if roll < 40 {
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{tag}\r\n0\r\n\r\n",
                    tag.len()
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{tag}",
                    tag.len()
                )
            };
            self.schedule_pieces(conn.from, conn.gen_id, resp.as_bytes(), false);
            conn.phase = ParsePhase::Head(Vec::new());
        }
    }
}

fn parse_request_head(head: &[u8]) -> (usize, usize) {
    let text = std::str::from_utf8(head).unwrap();
    let mut lines = text.lines();
    let first = lines.next().unwrap();
    let path = first.split(' ').nth(1).unwrap();
    let post_id: usize = path.strip_prefix("/p/").unwrap().parse().unwrap();
    let content_len: usize = lines
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap())
        })
        .unwrap();
    (post_id, content_len)
}

impl Handler for PostServer {
    type Conn = PostConn;

    fn open(&mut self, from: SocketAddrV4) -> PostConn {
        let gen_id = self.next_gen;
        self.next_gen += 1;
        self.live.insert(from, gen_id);
        PostConn {
            from,
            gen_id,
            phase: ParsePhase::Head(Vec::new()),
        }
    }

    fn data(&mut self, conn: &mut PostConn, mut data: &[u8]) {
        while !data.is_empty() {
            match &mut conn.phase {
                ParsePhase::Done => return,
                ParsePhase::Head(buf) => {
                    buf.extend_from_slice(data);
                    let Some(pos) = buf.windows(4).position(|win| win == b"\r\n\r\n") else {
                        return;
                    };
                    let head_end = pos + 4;
                    let (post_id, content_len) = parse_request_head(&buf[..head_end]);
                    self.records.lock().unwrap()[post_id].got_any = true;
                    let rest = buf[head_end..].to_vec();
                    let rst_at = if content_len >= 100 && self.rng.chance(200) {
                        let bound = u64::try_from(content_len - 1).unwrap().max(1);
                        Some(1 + usize::try_from(self.rng.below(bound)).unwrap())
                    } else {
                        None
                    };
                    conn.phase = ParsePhase::Body {
                        id: post_id,
                        left: content_len,
                        total: content_len,
                        stream: ByteStream::new(self.seed, post_id),
                        valid: true,
                        rst_at,
                    };
                    if rest.is_empty() {
                        return;
                    }
                    self.data(conn, &rest);
                    return;
                }
                ParsePhase::Body {
                    id,
                    left,
                    total,
                    stream,
                    valid,
                    rst_at,
                } => {
                    let take = data.len().min(*left);
                    *valid &= stream.check(&data[..take]);
                    *left -= take;
                    data = &data[take..];
                    let seen = *total - *left;
                    if let Some(target) = *rst_at
                        && seen >= target
                        && *left > 0
                    {
                        let now = self.clock.load(Ordering::Relaxed);
                        self.actions.push(ServerAction {
                            from: conn.from,
                            gen_id: conn.gen_id,
                            at: now + self.rng.below(500),
                            kind: ServerActionKind::Rst,
                        });
                        conn.phase = ParsePhase::Done;
                        return;
                    }
                    if *left == 0 {
                        let finished_id = *id;
                        assert!(*valid, "corrupted body on post {finished_id}");
                        self.records.lock().unwrap()[finished_id].got_all = true;
                        self.on_request_done(conn, finished_id);
                    }
                }
            }
        }
    }

    fn round(&mut self, _: &mut PostConn) {}

    fn close(&mut self, conn: PostConn) {
        if self.live.get(&conn.from) == Some(&conn.gen_id) {
            self.live.remove(&conn.from);
        }
    }

    fn takes_more(&mut self) -> bool {
        true
    }
}

fn run_server_actions(server: &mut Stack<PostServer, MemCard>, now: u64) -> Option<u64> {
    let mut actions = std::mem::take(&mut server.handler().actions);
    let mut keep = Vec::new();
    let mut next_at: Option<u64> = None;
    for action in actions.drain(..) {
        if server.handler().live.get(&action.from) != Some(&action.gen_id) {
            continue;
        }
        if action.at > now {
            next_at = Some(next_at.map_or(action.at, |cur| cur.min(action.at)));
            keep.push(action);
            continue;
        }
        let Some(slot) = server.conn_by_peer(action.from) else {
            continue;
        };
        match action.kind {
            ServerActionKind::Send(bytes) => {
                server.enqueue(slot, bytes);
            }
            ServerActionKind::CloseWhenFlushed => {
                if server.conn_left(slot) == 0 {
                    server.close_send(slot);
                } else {
                    let retry = now + 200;
                    next_at = Some(next_at.map_or(retry, |cur| cur.min(retry)));
                    keep.push(ServerAction {
                        at: retry,
                        ..action
                    });
                }
            }
            ServerActionKind::Rst => {
                server.abort_conn(slot);
            }
        }
    }
    server.handler().actions.extend(keep);
    next_at
}

fn post_len(rng: &mut Rng, post_id: usize) -> usize {
    const EDGES: [usize; 10] = [1, 2, 3, 63, 64, 1_459, 1_460, 1_461, 65_535, 1_000_000];
    if post_id < EDGES.len() {
        return EDGES[post_id];
    }
    let exp = u32::try_from(rng.below(6)).unwrap();
    let base = 10u64.pow(exp);
    let span = (base * 9).min(1_000_000 - base + 1);
    usize::try_from((base + rng.below(span)).clamp(1, 1_000_000)).unwrap()
}

fn build_post(
    seed: u64,
    rng: &mut Rng,
    to: SocketAddrV4,
    post_id: usize,
    records: &Arc<Mutex<Vec<PostRecord>>>,
    completed: &Arc<AtomicUsize>,
) -> Post {
    let len = post_len(rng, post_id);
    let head = format!(
        "POST /p/{post_id} HTTP/1.1\r\nhost: {to}\r\ncontent-type: application/json\r\ncontent-length: {len}\r\n\r\n"
    );
    let body = Bytes::from(ByteStream::make_body(seed, post_id, len));
    let mut parts = vec![Bytes::from(head.into_bytes())];
    if len >= 16 && rng.chance(3_000) {
        let cut = 1 + usize::try_from(rng.below(u64::try_from(len - 1).unwrap())).unwrap();
        parts.push(body.slice(..cut));
        parts.push(Bytes::new());
        parts.push(body.slice(cut..));
    } else {
        parts.push(body);
    }
    let expected_tag = format!("ok:{post_id}");
    let records = Arc::clone(records);
    let completed = Arc::clone(completed);
    Post {
        to,
        parts,
        done: Box::new(move |res: Result<Answer, Failed>| {
            let mut guard = records.lock().unwrap();
            let rec = &mut guard[post_id];
            rec.done_count += 1;
            match res {
                Ok(ans) => {
                    assert_eq!(ans.status, 200, "post {post_id} unexpected status");
                    assert_eq!(
                        ans.body,
                        expected_tag.as_bytes(),
                        "post {post_id} wrong response body"
                    );
                    rec.outcome = PostOutcome::Ok;
                }
                Err(err) => {
                    rec.outcome = PostOutcome::Err(err);
                }
            }
            completed.fetch_add(1, Ordering::Relaxed);
        }),
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

fn run_posts(seed: u64, faults: Faults) {
    let wire = Wire::new(seed, faults);
    let server_ip = Ipv4Addr::new(10, 0, 1, 1);
    let client_ip = Ipv4Addr::new(10, 0, 1, 2);
    let server_addr = SocketAddrV4::new(server_ip, 8080);
    let records = Arc::new(Mutex::new(
        (0..POST_COUNT)
            .map(|_| PostRecord::default())
            .collect::<Vec<_>>(),
    ));
    let completed = Arc::new(AtomicUsize::new(0));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 1, 0, 0, 1],
            listen: 8080,
            mss: 3458,
            most_out: 0,
            frames: 4096,
        },
        PostServer::new(seed, Arc::clone(&wire.clock), Arc::clone(&records)),
    );
    let (mut client, posts) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 1, 0, 0, 2],
            listen: 0,
            mss: 3458,
            most_out: 8,
            frames: 4096,
        },
        IdleHandler,
    );
    let mut rng = Rng::new(seed ^ 0xDEAD_BEEF);
    let mut buf = Vec::with_capacity(256);
    let mut next_id = 0usize;

    for _ in 0..MAX_ROUNDS {
        while next_id < POST_COUNT && posts.len() < 32 {
            posts.add(build_post(
                seed,
                &mut rng,
                server_addr,
                next_id,
                &records,
                &completed,
            ));
            next_id += 1;
        }
        let extra = run_server_actions(&mut server, wire.now());
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
        if completed.load(Ordering::Relaxed) == POST_COUNT && posts.is_empty() {
            break;
        }
    }
    assert_eq!(
        completed.load(Ordering::Relaxed),
        POST_COUNT,
        "seed {seed}: not all posts finished"
    );
    assert_eq!(posts.pending(), 0, "seed {seed}: pending count leaked");

    // Close idle keep-alive connections and any server conn whose client idle-RST was dropped.
    for _ in 0..200_000 {
        let extra = run_server_actions(&mut server, wire.now());
        if client.active_conns() == 0 && wire.is_empty() {
            for slot in server.open_slots() {
                server.close_send(slot);
            }
        }
        if client.active_conns() == 0 && server.active_conns() == 0 && wire.is_empty() {
            break;
        }
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
    }
    settle_two(&wire, &mut client, &mut server, &mut buf);

    let guard = records.lock().unwrap();
    let (mut ok_count, mut err_count) = (0usize, 0usize);
    for (post_id, rec) in guard.iter().enumerate() {
        assert_eq!(
            rec.done_count, 1,
            "seed {seed} post {post_id}: done count {}",
            rec.done_count
        );
        match rec.outcome {
            PostOutcome::Ok => {
                assert!(
                    rec.got_all,
                    "seed {seed} post {post_id}: Ok without full receipt"
                );
                ok_count += 1;
            }
            PostOutcome::Err(Failed::NotSent) => {
                assert!(
                    !rec.got_any,
                    "seed {seed} post {post_id}: NotSent after server got bytes"
                );
                err_count += 1;
            }
            PostOutcome::Err(Failed::Unknown) => {
                err_count += 1;
            }
            PostOutcome::Pending => panic!("seed {seed} post {post_id}: still pending"),
        }
    }
    assert!(
        ok_count > 1_500,
        "seed {seed}: too few Ok posts ({ok_count})"
    );
    assert!(err_count > 0, "seed {seed}: expected some RST failures");
}

// (2) 2,000 POSTs of 1 to 1,000,000 bytes over 8 connections with faults, delays, pieces, close, RST.
#[test]
fn posts_2000_clean() {
    for seed in [31, 32, 33] {
        run_posts(seed, CLEAN);
    }
}

#[test]
fn posts_2000_light_faults() {
    for seed in [41, 42, 43] {
        run_posts(seed, LIGHT);
    }
}

#[test]
fn posts_2000_heavy_faults() {
    for seed in [51, 52, 53] {
        run_posts(seed, HEAVY);
    }
}

// (3) A handler that takes no more for a while: nothing lost, window closes and opens.
#[test]
fn backpressure_window_closes_and_opens() {
    let cases = [
        (61u64, 3458usize, CLEAN),
        (62, 3458, LIGHT),
        (63, 3458, HEAVY),
        (64, 1460, HEAVY),
    ];
    for (seed, mss, faults) in cases {
        let wire = Wire::new(seed, faults);
        let server_ip = Ipv4Addr::new(10, 0, 2, 1);
        let client_ip = Ipv4Addr::new(10, 0, 2, 2);
        let server_addr = SocketAddrV4::new(server_ip, 5514);
        let takes = Arc::new(AtomicBool::new(true));
        let result = Arc::new(Mutex::new(StreamResult::default()));
        let (mut server, _) = make_stack(
            &wire,
            Node {
                ip: server_ip,
                mac: [2, 0, 2, 0, 0, 1],
                listen: 5514,
                mss,
                most_out: 0,
                frames: 4096,
            },
            VerifyHandler::new(seed, Arc::clone(&takes), Arc::clone(&result)),
        );
        let (mut client, _) = make_stack(
            &wire,
            Node {
                ip: client_ip,
                mac: [2, 0, 2, 0, 0, 2],
                listen: 0,
                mss,
                most_out: 4,
                frames: 4096,
            },
            IdleHandler,
        );
        let mut buf = Vec::with_capacity(256);
        let mut slot = client.open_client(server_addr);
        let total = 10 * CHUNK_LEN;
        let (mut queued, mut chunk_idx, mut closing) = (0usize, 0u64, false);
        let mut pause_until: Option<u64> = None;
        let mut next_pause_at = CHUNK_LEN;
        let (mut saw_zero_window, mut saw_reopen) = (false, false);

        for _ in 0..MAX_ROUNDS {
            let now = wire.now();
            if let Some(until) = pause_until {
                if client.conn_window(slot) == 0 {
                    saw_zero_window = true;
                }
                if now >= until {
                    takes.store(true, Ordering::Relaxed);
                    pause_until = None;
                }
            } else {
                if saw_zero_window && client.conn_window(slot) >= WINDOW / 2 {
                    saw_reopen = true;
                }
                let got = result.lock().unwrap().total;
                if got >= next_pause_at && next_pause_at <= total {
                    takes.store(false, Ordering::Relaxed);
                    pause_until = Some(now + 500_000);
                    next_pause_at += 2 * CHUNK_LEN;
                }
            }
            if !closing {
                if !client.conn_alive(slot) && queued == 0 {
                    slot = client.open_client(server_addr);
                } else if client.conn_open(slot) {
                    while queued < total && client.conn_left(slot) < 2 * CHUNK_LEN {
                        let len = (total - queued).min(CHUNK_LEN);
                        client.enqueue(slot, make_chunk(seed, chunk_idx, len));
                        queued += len;
                        chunk_idx += 1;
                    }
                    if queued == total && client.conn_left(slot) == 0 {
                        closing = client.close_send(slot);
                    }
                }
            }
            step_two(&wire, &mut client, &mut server, &mut buf, pause_until);
            if closing
                && client.active_conns() == 0
                && server.active_conns() == 0
                && wire.is_empty()
            {
                break;
            }
        }
        takes.store(true, Ordering::Relaxed);
        settle_two(&wire, &mut client, &mut server, &mut buf);
        let final_res = result.lock().unwrap();
        assert!(saw_zero_window, "seed {seed}: window never closed to 0");
        assert!(saw_reopen, "seed {seed}: window never reopened");
        assert!(final_res.closed, "seed {seed}: handler never closed");
        assert_eq!(
            final_res.total, total,
            "seed {seed}: lost bytes during backpressure"
        );
    }
}

// (4) Sequence numbers that start just before the wrap.
#[test]
fn sequence_wraparound() {
    let starts = [u32::MAX, u32::MAX - 1, u32::MAX - 5_000, u32::MAX - 200_000];
    let cases = [(71u64, CLEAN), (72, LIGHT), (73, HEAVY), (74, HEAVY)];
    for (idx, (seed, faults)) in cases.into_iter().enumerate() {
        let iss = starts[idx];
        let wire = Wire::new(seed, faults);
        let server_ip = Ipv4Addr::new(10, 0, 3, 1);
        let client_ip = Ipv4Addr::new(10, 0, 3, 2);
        let server_addr = SocketAddrV4::new(server_ip, 5514);
        let takes = Arc::new(AtomicBool::new(true));
        let result = Arc::new(Mutex::new(StreamResult::default()));
        let (mut server, _) = make_stack(
            &wire,
            Node {
                ip: server_ip,
                mac: [2, 0, 3, 0, 0, 1],
                listen: 5514,
                mss: 1460,
                most_out: 0,
                frames: 4096,
            },
            VerifyHandler::new(seed, takes, Arc::clone(&result)),
        );
        let (mut client, _) = make_stack(
            &wire,
            Node {
                ip: client_ip,
                mac: [2, 0, 3, 0, 0, 2],
                listen: 0,
                mss: 1460,
                most_out: 4,
                frames: 4096,
            },
            IdleHandler,
        );
        server.set_iss(Some(iss));
        client.set_iss(Some(iss));

        let mut buf = Vec::with_capacity(256);
        let mut slot = client.open_client(server_addr);
        let total = 2 * CHUNK_LEN;
        let (mut queued, mut chunk_idx, mut closing) = (0usize, 0u64, false);
        for _ in 0..MAX_ROUNDS {
            if !closing {
                if !client.conn_alive(slot) && queued == 0 {
                    slot = client.open_client(server_addr);
                } else if client.conn_open(slot) {
                    while queued < total && client.conn_left(slot) < CHUNK_LEN {
                        let len = (total - queued).min(CHUNK_LEN);
                        client.enqueue(slot, make_chunk(seed, chunk_idx, len));
                        queued += len;
                        chunk_idx += 1;
                    }
                    if queued == total && client.conn_left(slot) == 0 {
                        closing = client.close_send(slot);
                    }
                }
            }
            step_two(&wire, &mut client, &mut server, &mut buf, None);
            if closing
                && client.active_conns() == 0
                && server.active_conns() == 0
                && wire.is_empty()
            {
                break;
            }
        }
        settle_two(&wire, &mut client, &mut server, &mut buf);
        let final_res = result.lock().unwrap();
        assert!(final_res.closed, "seed {seed} iss {iss:#x}: did not close");
        assert_eq!(
            final_res.total, total,
            "seed {seed} iss {iss:#x}: bad length"
        );
    }
    run_post_wraparound(75, u32::MAX - 200, HEAVY);
}

fn run_post_wraparound(seed: u64, iss: u32, faults: Faults) {
    let wire = Wire::new(seed, faults);
    let server_ip = Ipv4Addr::new(10, 0, 3, 11);
    let client_ip = Ipv4Addr::new(10, 0, 3, 12);
    let server_addr = SocketAddrV4::new(server_ip, 8080);
    let records = Arc::new(Mutex::new(
        (0..8).map(|_| PostRecord::default()).collect::<Vec<_>>(),
    ));
    let completed = Arc::new(AtomicUsize::new(0));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 3, 0, 0, 11],
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 2048,
        },
        PostServer::new(seed, Arc::clone(&wire.clock), Arc::clone(&records)),
    );
    let (mut client, posts) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 3, 0, 0, 12],
            listen: 0,
            mss: 1460,
            most_out: 2,
            frames: 2048,
        },
        IdleHandler,
    );
    server.set_iss(Some(iss));
    client.set_iss(Some(iss));
    let mut rng = Rng::new(seed);
    for post_id in 0..8 {
        posts.add(build_post(
            seed,
            &mut rng,
            server_addr,
            post_id,
            &records,
            &completed,
        ));
    }
    let mut buf = Vec::with_capacity(256);
    for _ in 0..MAX_ROUNDS {
        let extra = run_server_actions(&mut server, wire.now());
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
        if completed.load(Ordering::Relaxed) == 8 && posts.is_empty() {
            break;
        }
    }
    for _ in 0..200_000 {
        let extra = run_server_actions(&mut server, wire.now());
        if client.active_conns() == 0 && wire.is_empty() {
            for slot in server.open_slots() {
                server.close_send(slot);
            }
        }
        if client.active_conns() == 0 && server.active_conns() == 0 && wire.is_empty() {
            break;
        }
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
    }
    settle_two(&wire, &mut client, &mut server, &mut buf);
    assert_eq!(posts.pending(), 0);
    for (post_id, rec) in records.lock().unwrap().iter().enumerate() {
        assert_eq!(rec.done_count, 1, "wrap post {post_id}");
        if rec.outcome == PostOutcome::Ok {
            assert!(rec.got_all, "wrap post {post_id}: Ok without full receipt");
        }
    }
}

fn inject_corrupt_frames(wire: &Wire, to_mac: [u8; 6], server_ip: Ipv4Addr) {
    wire.inject(to_mac, &[1, 2, 3, 4], 10);
    wire.inject(to_mac, &[0u8; 64], 20);
    let mut bad_ip = [0u8; 64];
    bad_ip[12..16].copy_from_slice(&[8, 0, 0x45, 0]);
    bad_ip[16..18].copy_from_slice(&50u16.to_be_bytes());
    bad_ip[23] = 6;
    wire.inject(to_mac, &bad_ip, 30);
    let mut bad_tcp = [0u8; HEADERS + 8];
    bad_tcp[..6].copy_from_slice(&to_mac);
    bad_tcp[12..16].copy_from_slice(&[8, 0, 0x45, 0]);
    bad_tcp[16..18].copy_from_slice(&48u16.to_be_bytes());
    bad_tcp[20..26].copy_from_slice(&[0x40, 0, 64, 6, 0, 0]);
    bad_tcp[26..30].copy_from_slice(&[10, 0, 4, 99]);
    bad_tcp[30..34].copy_from_slice(&server_ip.octets());
    let ip_check = !fold(sum(&bad_tcp[14..34]));
    bad_tcp[24..26].copy_from_slice(&ip_check.to_le_bytes());
    bad_tcp[46] = 0x50;
    bad_tcp[50..52].copy_from_slice(&[0x12, 0x34]);
    wire.inject(to_mac, &bad_tcp, 40);
}

// (5) No frame leaks across corruption, RST with held+early frames, tight pool, and 3 stacks.
#[test]
fn no_frame_leaks() {
    for seed in [81u64, 82, 83] {
        let wire = Wire::new(seed, HEAVY);
        let server_ip = Ipv4Addr::new(10, 0, 4, 1);
        let first_ip = Ipv4Addr::new(10, 0, 4, 2);
        let second_ip = Ipv4Addr::new(10, 0, 4, 3);
        let server_mac = [2, 0, 4, 0, 0, 1];
        let server_addr = SocketAddrV4::new(server_ip, 5514);
        let takes = Arc::new(AtomicBool::new(false));
        let result = Arc::new(Mutex::new(StreamResult::default()));
        let (mut server, _) = make_stack(
            &wire,
            Node {
                ip: server_ip,
                mac: server_mac,
                listen: 5514,
                mss: 1460,
                most_out: 0,
                frames: 512,
            },
            VerifyHandler::new(seed, Arc::clone(&takes), Arc::clone(&result)),
        );
        let (mut first, _) = make_stack(
            &wire,
            Node {
                ip: first_ip,
                mac: [2, 0, 4, 0, 0, 2],
                listen: 0,
                mss: 1460,
                most_out: 4,
                frames: 512,
            },
            IdleHandler,
        );
        let (mut second, _) = make_stack(
            &wire,
            Node {
                ip: second_ip,
                mac: [2, 0, 4, 0, 0, 3],
                listen: 0,
                mss: 1460,
                most_out: 4,
                frames: 512,
            },
            IdleHandler,
        );
        inject_corrupt_frames(&wire, server_mac, server_ip);

        let mut buf = Vec::with_capacity(256);
        let mut first_slot = first.open_client(server_addr);
        let mut second_slot = second.open_client(server_addr);
        let (mut first_sent, mut second_sent, mut first_aborted, mut second_closed) =
            (false, false, false, false);
        for _ in 0..500_000 {
            if !first_sent && !first.conn_alive(first_slot) {
                first_slot = first.open_client(server_addr);
            } else if !first_sent && first.conn_open(first_slot) {
                first.enqueue(first_slot, make_chunk(seed, 0, 512 * 1024));
                first_sent = true;
            }
            if !second_sent && !second.conn_alive(second_slot) {
                second_slot = second.open_client(server_addr);
            } else if !second_sent && second.conn_open(second_slot) {
                second.enqueue(second_slot, make_chunk(seed, 0, 256 * 1024));
                second_sent = true;
            }
            if first_sent
                && !first_aborted
                && (first.conn_left(first_slot) < 450 * 1024 || wire.now() > 300_000)
            {
                // Abort while server has both held and early frames queued.
                first.abort_conn(first_slot);
                first_aborted = true;
                takes.store(true, Ordering::Relaxed);
            }
            if second_sent
                && !second_closed
                && second.conn_left(second_slot) == 0
                && second.conn_open(second_slot)
            {
                second_closed = second.close_send(second_slot);
            }
            step_three(&wire, &mut first, &mut second, &mut server, &mut buf, None);
            if first_aborted
                && second_closed
                && first.active_conns() == 0
                && second.active_conns() == 0
                && wire.is_empty()
                && !first.socket.has_pending()
                && !second.socket.has_pending()
                && !server.socket.has_pending()
            {
                for slot in server.open_slots() {
                    server.close_send(slot);
                }
                if server.active_conns() == 0 {
                    break;
                }
            }
        }
        settle_three(&wire, &mut first, &mut second, &mut server, &mut buf);
        assert!(
            server.counts.broken >= 4,
            "seed {seed}: broken frames not counted"
        );
    }
}

struct CaptureHandler {
    takes: Arc<AtomicBool>,
    got: Arc<Mutex<(Vec<u8>, bool)>>,
}

impl Handler for CaptureHandler {
    type Conn = ();
    fn open(&mut self, _: SocketAddrV4) {}
    fn data(&mut self, (): &mut (), data: &[u8]) {
        self.got.lock().unwrap().0.extend_from_slice(data);
    }
    fn round(&mut self, (): &mut ()) {}
    fn close(&mut self, (): ()) {
        self.got.lock().unwrap().1 = true;
    }
    fn takes_more(&mut self) -> bool {
        self.takes.load(Ordering::Relaxed)
    }
}

fn open_and_settle<H1: Handler, H2: Handler>(
    wire: &Wire,
    client: &mut Stack<H1, MemCard>,
    server: &mut Stack<H2, MemCard>,
    server_addr: SocketAddrV4,
    buf: &mut Vec<Desc>,
) -> (usize, usize) {
    let mut slot = client.open_client(server_addr);
    for _ in 0..200_000 {
        if !client.conn_alive(slot) {
            slot = client.open_client(server_addr);
        }
        if client.conn_open(slot)
            && !server.open_slots().is_empty()
            && wire.is_empty()
            && !client.socket.has_pending()
            && !server.socket.has_pending()
        {
            return (slot, server.open_slots()[0]);
        }
        step_two(wire, client, server, buf, None);
    }
    panic!("handshake did not settle");
}

fn send_prefix(
    wire: &Wire,
    client: &mut Stack<IdleHandler, MemCard>,
    server: &mut Stack<CaptureHandler, MemCard>,
    slot: usize,
    data: &[u8],
    buf: &mut Vec<Desc>,
) {
    client.enqueue(slot, Bytes::copy_from_slice(data));
    while client.conn_left(slot) > 0 {
        step_two(wire, client, server, buf, None);
    }
}

fn run_fin_data_case(seed: u64, mode: u8, faults: Faults) {
    let wire = Wire::new(seed, faults);
    let server_ip = Ipv4Addr::new(10, 0, 5, 1);
    let client_ip = Ipv4Addr::new(10, 0, 5, 2);
    let server_addr = SocketAddrV4::new(server_ip, 5514);
    let takes = Arc::new(AtomicBool::new(mode != 4));
    let got = Arc::new(Mutex::new((Vec::new(), false)));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 5, 0, 0, 1],
            listen: 5514,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        CaptureHandler {
            takes: Arc::clone(&takes),
            got: Arc::clone(&got),
        },
    );
    let (mut client, _) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 5, 0, 0, 2],
            listen: 0,
            mss: 1460,
            most_out: 4,
            frames: 1024,
        },
        IdleHandler,
    );
    let mut buf = Vec::with_capacity(256);
    let (slot, _) = open_and_settle(&wire, &mut client, &mut server, server_addr, &mut buf);
    let payload = ByteStream::make_body(seed, usize::from(mode), 2_460);
    let expected_len = match mode {
        0 => {
            send_prefix(
                &wire,
                &mut client,
                &mut server,
                slot,
                &payload[..1_000],
                &mut buf,
            );
            assert!(client.send_fin_data(slot, None, &payload[1_000..1_137]));
            1_137
        }
        1 => {
            // Put the first segment on the wire with +5ms delay without jumping the clock past it.
            wire.delay_next(5_000);
            client.enqueue(slot, Bytes::copy_from_slice(&payload[..1_000]));
            client.round(&mut buf);
            client.socket.kick();
            assert!(client.send_fin_data(slot, None, &payload[1_000..1_500]));
            1_500
        }
        2 => {
            // Full data overlap (old == len), only FIN is new.
            send_prefix(
                &wire,
                &mut client,
                &mut server,
                slot,
                &payload[..1_000],
                &mut buf,
            );
            let seq = client.conn_next(slot).unwrap().wrapping_sub(500);
            assert!(client.send_fin_data(slot, Some(seq), &payload[500..1_000]));
            1_000
        }
        3 => {
            // Partial overlap with new tail bytes and FIN.
            send_prefix(
                &wire,
                &mut client,
                &mut server,
                slot,
                &payload[..1_000],
                &mut buf,
            );
            let seq = client.conn_next(slot).unwrap().wrapping_sub(500);
            assert!(client.send_fin_data(slot, Some(seq), &payload[500..1_200]));
            1_200
        }
        4 => {
            // FIN+data while handler is paused (takes_more == false).
            send_prefix(
                &wire,
                &mut client,
                &mut server,
                slot,
                &payload[..1_000],
                &mut buf,
            );
            assert!(client.send_fin_data(slot, None, &payload[1_000..1_500]));
            let until = wire.now() + 50_000;
            while wire.now() < until {
                step_two(&wire, &mut client, &mut server, &mut buf, Some(until));
            }
            assert!(
                !got.lock().unwrap().1,
                "closed while held packets still undelivered"
            );
            takes.store(true, Ordering::Relaxed);
            1_500
        }
        _ => {
            // Full-MSS FIN+data under 2% faults (retransmitted until server closes).
            send_prefix(
                &wire,
                &mut client,
                &mut server,
                slot,
                &payload[..1_000],
                &mut buf,
            );
            let fin_seq = client.conn_next(slot).unwrap();
            let mut next_retry = wire.now();
            for _ in 0..200_000 {
                if client.conn_alive(slot) && wire.now() >= next_retry && !got.lock().unwrap().1 {
                    let _ = client.send_fin_data(slot, Some(fin_seq), &payload[1_000..2_460]);
                    next_retry = wire.now() + 80_000;
                }
                step_two(&wire, &mut client, &mut server, &mut buf, Some(next_retry));
                if client.active_conns() == 0 && server.active_conns() == 0 && wire.is_empty() {
                    break;
                }
            }
            2_460
        }
    };
    settle_two(&wire, &mut client, &mut server, &mut buf);
    if mode == 1 {
        assert!(
            server.counts.early >= 1,
            "seed {seed}: FIN+data did not arrive early"
        );
    }
    let final_got = got.lock().unwrap();
    assert!(final_got.1, "seed {seed} mode {mode}: close not called");
    assert_eq!(
        final_got.0,
        &payload[..expected_len],
        "seed {seed} mode {mode}: data mismatch"
    );
}

// (6a) FIN with data: in-order, out-of-order, overlapping, held, and lossy.
#[test]
fn fin_with_data() {
    for seed in [91u64, 92, 93] {
        for mode in 0..=4 {
            run_fin_data_case(seed, mode, CLEAN);
        }
        run_fin_data_case(seed, 5, HEAVY);
    }
}

fn run_half_close(seed: u64, faults: Faults, simultaneous: bool) {
    let wire = Wire::new(seed, faults);
    let server_ip = Ipv4Addr::new(10, 0, 6, 1);
    let client_ip = Ipv4Addr::new(10, 0, 6, 2);
    let server_addr = SocketAddrV4::new(server_ip, 5514);
    let got_server = Arc::new(Mutex::new((Vec::new(), false)));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 6, 0, 0, 1],
            listen: 5514,
            mss: 1460,
            most_out: 0,
            frames: 2048,
        },
        CaptureHandler {
            takes: Arc::new(AtomicBool::new(true)),
            got: Arc::clone(&got_server),
        },
    );
    let (mut client, _) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 6, 0, 0, 2],
            listen: 0,
            mss: 1460,
            most_out: 4,
            frames: 2048,
        },
        IdleHandler,
    );
    client.set_raw_out(true);
    let mut buf = Vec::with_capacity(256);
    let (client_slot, server_slot) =
        open_and_settle(&wire, &mut client, &mut server, server_addr, &mut buf);
    let client_bytes = ByteStream::make_body(seed, 1, 64 * 1024);
    let server_bytes = ByteStream::make_body(seed, 2, 256 * 1024);
    client.enqueue(client_slot, Bytes::copy_from_slice(&client_bytes));
    server.enqueue(server_slot, Bytes::copy_from_slice(&server_bytes));
    let (mut client_closed, mut server_closed) = (false, false);
    let mut got_client = Vec::new();
    for _ in 0..MAX_ROUNDS {
        if simultaneous {
            if !client_closed
                && !server_closed
                && client.conn_left(client_slot) == 0
                && server.conn_left(server_slot) == 0
            {
                client_closed = client.close_send(client_slot);
                server_closed = server.close_send(server_slot);
            }
        } else if !client_closed && client.conn_left(client_slot) == 0 {
            // Client half-closes its write side while server still sends the rest of 256 KB.
            client_closed = client.close_send(client_slot);
        }
        client.drain_answer(client_slot, &mut got_client);
        step_two(&wire, &mut client, &mut server, &mut buf, None);
        client.drain_answer(client_slot, &mut got_client);
        if client_closed
            && client.active_conns() == 0
            && server.active_conns() == 0
            && wire.is_empty()
        {
            break;
        }
    }
    settle_two(&wire, &mut client, &mut server, &mut buf);
    let srv = got_server.lock().unwrap();
    assert!(srv.1, "seed {seed}: server did not see client EOF");
    assert_eq!(srv.0, client_bytes, "seed {seed}: server data mismatch");
    assert_eq!(
        got_client, server_bytes,
        "seed {seed}: half-closed client lost server bytes"
    );
}

// (6b) Half-closed senders and simultaneous close.
#[test]
fn half_closed_senders() {
    for (seed, faults) in [(101u64, CLEAN), (102, LIGHT), (103, HEAVY)] {
        run_half_close(seed, faults, false);
        run_half_close(seed + 10, faults, true);
    }
}

fn run_handshake_drop(seed: u64, drop_syn: u32, drop_syn_ack: u32, faults: Faults) {
    let wire = Wire::new(seed, faults);
    wire.set_drop_handshake(drop_syn, drop_syn_ack);
    let server_ip = Ipv4Addr::new(10, 0, 7, 1);
    let client_ip = Ipv4Addr::new(10, 0, 7, 2);
    let server_addr = SocketAddrV4::new(server_ip, 5514);
    let got = Arc::new(Mutex::new((Vec::new(), false)));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 7, 0, 0, 1],
            listen: 5514,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        CaptureHandler {
            takes: Arc::new(AtomicBool::new(true)),
            got: Arc::clone(&got),
        },
    );
    let (mut client, _) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 7, 0, 0, 2],
            listen: 0,
            mss: 1460,
            most_out: 4,
            frames: 1024,
        },
        IdleHandler,
    );
    let mut buf = Vec::with_capacity(256);
    let mut slot = client.open_client(server_addr);
    let data = ByteStream::make_body(
        seed,
        usize::try_from(drop_syn * 10 + drop_syn_ack).unwrap(),
        16 * 1024,
    );
    let (mut sent, mut closing) = (false, false);
    for _ in 0..200_000 {
        if !sent && !client.conn_alive(slot) {
            assert!(
                faults.loss > 0,
                "seed {seed} drops ({drop_syn},{drop_syn_ack}): handshake timed out"
            );
            slot = client.open_client(server_addr);
        } else if !sent && client.conn_open(slot) {
            client.enqueue(slot, Bytes::copy_from_slice(&data));
            sent = true;
        }
        if sent && !closing && client.conn_left(slot) == 0 {
            closing = client.close_send(slot);
        }
        step_two(&wire, &mut client, &mut server, &mut buf, None);
        if closing && client.active_conns() == 0 && server.active_conns() == 0 && wire.is_empty() {
            break;
        }
    }
    settle_two(&wire, &mut client, &mut server, &mut buf);
    let final_got = got.lock().unwrap();
    assert!(
        final_got.1,
        "seed {seed} drops ({drop_syn},{drop_syn_ack}): never closed"
    );
    assert_eq!(
        final_got.0, data,
        "seed {seed} drops ({drop_syn},{drop_syn_ack}): mismatch"
    );
}

// (6c) SYN and SYN-ACK lost (recoverable retries and total blackout timeout).
#[test]
fn syn_and_syn_ack_lost() {
    let recoverable = [
        (1u32, 0u32, CLEAN),
        (2, 0, CLEAN),
        (0, 1, CLEAN),
        (1, 1, HEAVY),
    ];
    for seed in [111u64, 112, 113] {
        for (drop_syn, drop_syn_ack, faults) in recoverable {
            run_handshake_drop(seed, drop_syn, drop_syn_ack, faults);
        }
        // Total SYN or SYN-ACK blackout: timers clean up both ends with zero frame leaks.
        for (drop_syn, drop_syn_ack) in [(10u32, 0u32), (0, 10)] {
            let wire = Wire::new(seed, CLEAN);
            wire.set_drop_handshake(drop_syn, drop_syn_ack);
            let server_ip = Ipv4Addr::new(10, 0, 8, 1);
            let client_ip = Ipv4Addr::new(10, 0, 8, 2);
            let server_addr = SocketAddrV4::new(server_ip, 5514);
            let (mut server, _) = make_stack(
                &wire,
                Node {
                    ip: server_ip,
                    mac: [2, 0, 8, 0, 0, 1],
                    listen: 5514,
                    mss: 1460,
                    most_out: 0,
                    frames: 1024,
                },
                IdleHandler,
            );
            let (mut client, _) = make_stack(
                &wire,
                Node {
                    ip: client_ip,
                    mac: [2, 0, 8, 0, 0, 2],
                    listen: 0,
                    mss: 1460,
                    most_out: 4,
                    frames: 1024,
                },
                IdleHandler,
            );
            let mut buf = Vec::with_capacity(256);
            let _ = client.open_client(server_addr);
            settle_two(&wire, &mut client, &mut server, &mut buf);
        }
    }
}

// Deterministic HTTP/1.1 keep-alive server for targeted scenario tests.
#[derive(Default)]
struct OkStats {
    opened: usize,
    closed: usize,
    bytes_in: usize,
    received: Vec<(String, Vec<u8>)>,
}

enum OkPhase {
    Head(Vec<u8>),
    Body {
        path: String,
        left: usize,
        body: Vec<u8>,
    },
}

struct OkConn {
    from: SocketAddrV4,
    phase: OkPhase,
}

struct OkReply {
    from: SocketAddrV4,
    at: u64,
    bytes: Bytes,
}

struct OkServer {
    clock: Arc<AtomicU64>,
    delay_us: u64,
    stats: Arc<Mutex<OkStats>>,
    replies: Vec<OkReply>,
}

impl OkServer {
    fn new(clock: Arc<AtomicU64>, delay_us: u64, stats: Arc<Mutex<OkStats>>) -> Self {
        Self {
            clock,
            delay_us,
            stats,
            replies: Vec::new(),
        }
    }
}

fn parse_ok_head(head: &[u8]) -> (String, usize) {
    let text = std::str::from_utf8(head).unwrap();
    let mut lines = text.lines();
    let first = lines.next().unwrap();
    let path = first.split(' ').nth(1).unwrap().to_owned();
    let len: usize = lines
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse().unwrap())
        })
        .unwrap_or(0);
    (path, len)
}

impl Handler for OkServer {
    type Conn = OkConn;

    fn open(&mut self, from: SocketAddrV4) -> OkConn {
        self.stats.lock().unwrap().opened += 1;
        OkConn {
            from,
            phase: OkPhase::Head(Vec::new()),
        }
    }

    fn data(&mut self, conn: &mut OkConn, mut data: &[u8]) {
        self.stats.lock().unwrap().bytes_in += data.len();
        while !data.is_empty() {
            match &mut conn.phase {
                OkPhase::Head(buf) => {
                    buf.extend_from_slice(data);
                    let Some(pos) = buf.windows(4).position(|win| win == b"\r\n\r\n") else {
                        return;
                    };
                    let head_end = pos + 4;
                    let (path, len) = parse_ok_head(&buf[..head_end]);
                    let rest = buf[head_end..].to_vec();
                    conn.phase = OkPhase::Body {
                        path,
                        left: len,
                        body: Vec::with_capacity(len),
                    };
                    if len == 0 {
                        self.finish_ok(conn);
                    }
                    if rest.is_empty() {
                        return;
                    }
                    self.data(conn, &rest);
                    return;
                }
                OkPhase::Body { left, body, .. } => {
                    let take = data.len().min(*left);
                    body.extend_from_slice(&data[..take]);
                    *left -= take;
                    data = &data[take..];
                    if *left == 0 {
                        self.finish_ok(conn);
                    }
                }
            }
        }
    }

    fn round(&mut self, _: &mut OkConn) {}

    fn close(&mut self, _: OkConn) {
        self.stats.lock().unwrap().closed += 1;
    }

    fn takes_more(&mut self) -> bool {
        true
    }
}

impl OkServer {
    fn finish_ok(&mut self, conn: &mut OkConn) {
        let OkPhase::Body { path, body, .. } =
            std::mem::replace(&mut conn.phase, OkPhase::Head(Vec::new()))
        else {
            return;
        };
        let tag = format!("ok:{path}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{tag}",
            tag.len()
        );
        self.stats.lock().unwrap().received.push((path, body));
        self.replies.push(OkReply {
            from: conn.from,
            at: self.clock.load(Ordering::Relaxed) + self.delay_us,
            bytes: Bytes::from(resp.into_bytes()),
        });
    }
}

fn pump_ok(server: &mut Stack<OkServer, MemCard>, now: u64) -> Option<u64> {
    let mut replies = std::mem::take(&mut server.handler().replies);
    let mut keep = Vec::new();
    let mut next_at: Option<u64> = None;
    for reply in replies.drain(..) {
        if reply.at > now {
            next_at = Some(next_at.map_or(reply.at, |cur| cur.min(reply.at)));
            keep.push(reply);
            continue;
        }
        if let Some(slot) = server.conn_by_peer(reply.from) {
            server.enqueue(slot, reply.bytes);
        }
    }
    server.handler().replies.extend(keep);
    next_at
}

fn simple_post(
    to: SocketAddrV4,
    path: &str,
    body: Vec<u8>,
    cancelled: Arc<AtomicBool>,
    out: Arc<Mutex<Vec<Result<Answer, Failed>>>>,
) -> Post {
    let head = format!(
        "POST {path} HTTP/1.1\r\nhost: {to}\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    Post {
        to,
        parts: vec![Bytes::from(head.into_bytes()), Bytes::from(body)],
        done: Box::new(move |res| out.lock().unwrap().push(res)),
        cancelled,
    }
}

fn close_open_clients<H1: Handler, H2: Handler>(
    wire: &Wire,
    client: &mut Stack<H1, MemCard>,
    server: &mut Stack<H2, MemCard>,
    buf: &mut Vec<Desc>,
) {
    for slot in client.open_slots() {
        client.abort_conn(slot);
    }
    for _ in 0..50_000 {
        if client.active_conns() == 0 && wire.is_empty() {
            for slot in server.open_slots() {
                server.close_send(slot);
            }
        }
        if client.active_conns() == 0 && server.active_conns() == 0 && wire.is_empty() {
            break;
        }
        step_two(wire, client, server, buf, None);
    }
    settle_two(wire, client, server, buf);
}

fn close_three<H1: Handler, H2: Handler, H3: Handler>(
    wire: &Wire,
    first: &mut Stack<H1, MemCard>,
    second: &mut Stack<H2, MemCard>,
    third: &mut Stack<H3, MemCard>,
    buf: &mut Vec<Desc>,
) {
    for slot in first.open_slots() {
        first.abort_conn(slot);
    }
    for slot in second.open_slots() {
        second.abort_conn(slot);
    }
    for _ in 0..50_000 {
        if first.active_conns() == 0 && second.active_conns() == 0 && wire.is_empty() {
            for slot in third.open_slots() {
                third.close_send(slot);
            }
        }
        if first.active_conns() == 0
            && second.active_conns() == 0
            && third.active_conns() == 0
            && wire.is_empty()
        {
            break;
        }
        step_three(wire, first, second, third, buf, None);
    }
    settle_three(wire, first, second, third, buf);
}

// (7) Stop: held incoming data reaches the handler, new incoming SYNs are refused,
// and queued/in-flight posts are answered before stopping ends.
#[test]
fn stop_flushes_held_data_and_finishes_posts() {
    let wire = Wire::new(201, CLEAN);
    let node_ip = Ipv4Addr::new(10, 0, 10, 1);
    let sender_ip = Ipv4Addr::new(10, 0, 10, 2);
    let dest_ip = Ipv4Addr::new(10, 0, 10, 3);
    let node_addr = SocketAddrV4::new(node_ip, 5514);
    let dest_addr = SocketAddrV4::new(dest_ip, 8080);

    let takes = Arc::new(AtomicBool::new(false));
    let got_in = Arc::new(Mutex::new((Vec::new(), false)));
    let dest_stats = Arc::new(Mutex::new(OkStats::default()));
    let (mut node, posts) = make_stack(
        &wire,
        Node {
            ip: node_ip,
            mac: [2, 0, 10, 0, 0, 1],
            listen: 5514,
            mss: 1460,
            most_out: 4,
            frames: 1024,
        },
        CaptureHandler {
            takes: Arc::clone(&takes),
            got: Arc::clone(&got_in),
        },
    );
    let (mut sender, _) = make_stack(
        &wire,
        Node {
            ip: sender_ip,
            mac: [2, 0, 10, 0, 0, 2],
            listen: 0,
            mss: 1460,
            most_out: 4,
            frames: 1024,
        },
        IdleHandler,
    );
    let (mut dest, _) = make_stack(
        &wire,
        Node {
            ip: dest_ip,
            mac: [2, 0, 10, 0, 0, 3],
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        OkServer::new(Arc::clone(&wire.clock), 2_000, Arc::clone(&dest_stats)),
    );

    let mut buf = Vec::with_capacity(256);
    let slot = sender.open_client(node_addr);
    let payload = ByteStream::make_body(201, 1, 32 * 1024);
    let mut queued = false;
    for _ in 0..50_000 {
        if !queued && sender.conn_open(slot) {
            sender.enqueue(slot, Bytes::copy_from_slice(&payload));
            queued = true;
        }
        let extra = pump_ok(&mut dest, wire.now());
        step_three(&wire, &mut sender, &mut node, &mut dest, &mut buf, extra);
        if queued && sender.conn_left(slot) == 0 && wire.is_empty() && !sender.socket.has_pending()
        {
            break;
        }
    }
    // Handler is paused, so incoming bytes are held and not yet delivered.
    assert!(got_in.lock().unwrap().0.is_empty());
    assert!(!got_in.lock().unwrap().1);

    let results = Arc::new(Mutex::new(Vec::new()));
    for idx in 0..6usize {
        let body = ByteStream::make_body(201, 100 + idx, 4_096);
        posts.add(simple_post(
            dest_addr,
            &format!("/s/{idx}"),
            body,
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&results),
        ));
    }
    node.round(&mut buf);
    node.begin_stop();

    // Held data must reach the handler and close immediately on begin_stop.
    {
        let g = got_in.lock().unwrap();
        assert_eq!(g.0, payload);
        assert!(g.1);
    }

    // A new incoming connection attempted after begin_stop is refused.
    let refused = sender.open_client(node_addr);
    for _ in 0..200_000 {
        let extra = pump_ok(&mut dest, wire.now());
        step_three(&wire, &mut sender, &mut node, &mut dest, &mut buf, extra);
        if posts.pending() == 0 && !sender.conn_alive(refused) {
            break;
        }
    }
    assert_eq!(posts.pending(), 0);
    assert!(!sender.conn_alive(refused));
    assert_eq!(results.lock().unwrap().len(), 6);
    assert!(
        results
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.as_ref().unwrap().status == 200)
    );
    assert_eq!(dest_stats.lock().unwrap().received.len(), 6);
    close_three(&wire, &mut sender, &mut node, &mut dest, &mut buf);
}

// (8a) Cancelled post still in queue is never sent.
#[test]
fn cancelled_queued_post_is_never_sent() {
    let wire = Wire::new(202, CLEAN);
    let server_ip = Ipv4Addr::new(10, 0, 11, 1);
    let client_ip = Ipv4Addr::new(10, 0, 11, 2);
    let server_addr = SocketAddrV4::new(server_ip, 8080);
    let stats = Arc::new(Mutex::new(OkStats::default()));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 11, 0, 0, 1],
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        OkServer::new(Arc::clone(&wire.clock), 50_000, Arc::clone(&stats)),
    );
    let (mut client, posts) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 11, 0, 0, 2],
            listen: 0,
            mss: 1460,
            most_out: 1,
            frames: 1024,
        },
        IdleHandler,
    );
    let mut buf = Vec::with_capacity(256);
    let out_pre = Arc::new(Mutex::new(Vec::new()));
    posts.add(simple_post(
        server_addr,
        "/never",
        vec![b'x'; 2048],
        Arc::new(AtomicBool::new(true)),
        Arc::clone(&out_pre),
    ));
    for _ in 0..100 {
        let extra = pump_ok(&mut server, wire.now());
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
    }
    assert_eq!(posts.pending(), 0);
    assert_eq!(out_pre.lock().unwrap().len(), 1);
    assert_eq!(
        out_pre.lock().unwrap()[0].as_ref().unwrap_err(),
        &Failed::NotSent
    );
    assert_eq!(stats.lock().unwrap().opened, 0);
    assert_eq!(stats.lock().unwrap().bytes_in, 0);

    // Queue two posts on most_out=1 and cancel the second while the first is in flight.
    let out_first = Arc::new(Mutex::new(Vec::new()));
    let out_second = Arc::new(Mutex::new(Vec::new()));
    let cancel_second = Arc::new(AtomicBool::new(false));
    posts.add(simple_post(
        server_addr,
        "/first",
        vec![b'a'; 1024],
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&out_first),
    ));
    posts.add(simple_post(
        server_addr,
        "/second",
        vec![b'b'; 1024],
        Arc::clone(&cancel_second),
        Arc::clone(&out_second),
    ));
    for _ in 0..50_000 {
        if stats.lock().unwrap().bytes_in > 0 {
            cancel_second.store(true, Ordering::Release);
        }
        let extra = pump_ok(&mut server, wire.now());
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
        if posts.pending() == 0 {
            break;
        }
    }
    assert_eq!(posts.pending(), 0);
    assert_eq!(out_first.lock().unwrap()[0].as_ref().unwrap().status, 200);
    assert_eq!(
        out_second.lock().unwrap()[0].as_ref().unwrap_err(),
        &Failed::NotSent
    );
    assert_eq!(stats.lock().unwrap().received.len(), 1);
    assert_eq!(stats.lock().unwrap().received[0].0, "/first");
    close_open_clients(&wire, &mut client, &mut server, &mut buf);
}

// (8b) Cancelled post already in flight resets its connection immediately.
#[test]
fn cancelled_inflight_post_resets_connection() {
    let wire = Wire::new(212, CLEAN);
    let server_ip = Ipv4Addr::new(10, 0, 11, 11);
    let client_ip = Ipv4Addr::new(10, 0, 11, 12);
    let server_addr = SocketAddrV4::new(server_ip, 8080);
    let stats = Arc::new(Mutex::new(OkStats::default()));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 11, 0, 0, 11],
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        OkServer::new(Arc::clone(&wire.clock), 500_000, Arc::clone(&stats)),
    );
    let (mut client, posts) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 11, 0, 0, 12],
            listen: 0,
            mss: 1460,
            most_out: 1,
            frames: 1024,
        },
        IdleHandler,
    );
    let mut buf = Vec::with_capacity(256);
    let out_flight = Arc::new(Mutex::new(Vec::new()));
    let cancel_flight = Arc::new(AtomicBool::new(false));
    posts.add(simple_post(
        server_addr,
        "/inflight",
        vec![b'c'; 8192],
        Arc::clone(&cancel_flight),
        Arc::clone(&out_flight),
    ));
    let mut cancelled_at = None;
    for _ in 0..50_000 {
        if cancelled_at.is_none() && stats.lock().unwrap().bytes_in > 0 {
            cancel_flight.store(true, Ordering::Release);
            cancelled_at = Some(wire.now());
        }
        let extra = pump_ok(&mut server, wire.now());
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
        if cancelled_at.is_some()
            && client.active_conns() == 0
            && server.active_conns() == 0
            && wire.is_empty()
        {
            break;
        }
    }
    let cancelled_at = cancelled_at.expect("in-flight post never sent bytes");
    assert!(wire.now() - cancelled_at < 20_000, "reset took too long");
    assert_eq!(posts.pending(), 0);
    assert_eq!(
        out_flight.lock().unwrap()[0].as_ref().unwrap_err(),
        &Failed::Unknown
    );
    assert!(stats.lock().unwrap().closed >= 1);
    settle_two(&wire, &mut client, &mut server, &mut buf);
}

// (9) Two destinations at once, including concurrent delivery and idle connection eviction.
#[test]
fn two_destinations_at_once() {
    for (seed, most_out, count, faults) in [(203u64, 4usize, 30usize, LIGHT), (204, 1, 4, CLEAN)] {
        let wire = Wire::new(seed, faults);
        let client_ip = Ipv4Addr::new(10, 0, 12, 1);
        let ip_a = Ipv4Addr::new(10, 0, 12, 2);
        let ip_b = Ipv4Addr::new(10, 0, 12, 3);
        let addr_a = SocketAddrV4::new(ip_a, 8080);
        let addr_b = SocketAddrV4::new(ip_b, 8081);
        let stats_a = Arc::new(Mutex::new(OkStats::default()));
        let stats_b = Arc::new(Mutex::new(OkStats::default()));

        let (mut client, posts) = make_stack(
            &wire,
            Node {
                ip: client_ip,
                mac: [2, 0, 12, 0, 0, 1],
                listen: 0,
                mss: 1460,
                most_out,
                frames: 2048,
            },
            IdleHandler,
        );
        let (mut dest_a, _) = make_stack(
            &wire,
            Node {
                ip: ip_a,
                mac: [2, 0, 12, 0, 0, 2],
                listen: 8080,
                mss: 1460,
                most_out: 0,
                frames: 2048,
            },
            OkServer::new(Arc::clone(&wire.clock), 1_000, Arc::clone(&stats_a)),
        );
        let (mut dest_b, _) = make_stack(
            &wire,
            Node {
                ip: ip_b,
                mac: [2, 0, 12, 0, 0, 3],
                listen: 8081,
                mss: 1460,
                most_out: 0,
                frames: 2048,
            },
            OkServer::new(Arc::clone(&wire.clock), 1_000, Arc::clone(&stats_b)),
        );

        let out_a = Arc::new(Mutex::new(Vec::new()));
        let out_b = Arc::new(Mutex::new(Vec::new()));
        for idx in 0..count {
            let len = 512 + idx * 512;
            posts.add(simple_post(
                addr_a,
                &format!("/a/{idx}"),
                ByteStream::make_body(seed, idx * 2, len),
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&out_a),
            ));
            posts.add(simple_post(
                addr_b,
                &format!("/b/{idx}"),
                ByteStream::make_body(seed, idx * 2 + 1, len),
                Arc::new(AtomicBool::new(false)),
                Arc::clone(&out_b),
            ));
        }

        let mut buf = Vec::with_capacity(256);
        for _ in 0..MAX_ROUNDS {
            let wake_a = pump_ok(&mut dest_a, wire.now());
            let wake_b = pump_ok(&mut dest_b, wire.now());
            let extra = [wake_a, wake_b].into_iter().flatten().min();
            step_three(
                &wire,
                &mut client,
                &mut dest_a,
                &mut dest_b,
                &mut buf,
                extra,
            );
            if posts.pending() == 0 {
                break;
            }
        }
        assert_eq!(posts.pending(), 0, "seed {seed}: posts did not finish");
        for (label, out, stats, prefix) in [
            ("a", &out_a, &stats_a, "/a/"),
            ("b", &out_b, &stats_b, "/b/"),
        ] {
            let guard = out.lock().unwrap();
            assert_eq!(guard.len(), count, "seed {seed} dest {label}");
            for res in guard.iter() {
                let ans = res.as_ref().unwrap();
                assert_eq!(ans.status, 200);
                assert!(ans.body.starts_with(format!("ok:{prefix}").as_bytes()));
            }
            let rec = &stats.lock().unwrap().received;
            assert_eq!(rec.len(), count);
            assert!(rec.iter().all(|(p, _)| p.starts_with(prefix)));
        }

        for slot in client.open_slots() {
            client.abort_conn(slot);
        }
        for _ in 0..50_000 {
            if client.active_conns() == 0 && wire.is_empty() {
                for slot in dest_a.open_slots() {
                    dest_a.close_send(slot);
                }
                for slot in dest_b.open_slots() {
                    dest_b.close_send(slot);
                }
            }
            if client.active_conns() == 0
                && dest_a.active_conns() == 0
                && dest_b.active_conns() == 0
                && wire.is_empty()
            {
                break;
            }
            let extra = [
                pump_ok(&mut dest_a, wire.now()),
                pump_ok(&mut dest_b, wire.now()),
            ]
            .into_iter()
            .flatten()
            .min();
            step_three(
                &wire,
                &mut client,
                &mut dest_a,
                &mut dest_b,
                &mut buf,
                extra,
            );
        }
        settle_three(&wire, &mut client, &mut dest_a, &mut dest_b, &mut buf);
    }
}

// (10a) Keepalive keeps an idle active connection alive when peer answers probes.
#[test]
fn keepalive_keeps_healthy_connection_alive() {
    let wire = Wire::new(205, CLEAN);
    let server_ip = Ipv4Addr::new(10, 0, 13, 1);
    let client_ip = Ipv4Addr::new(10, 0, 13, 2);
    let server_addr = SocketAddrV4::new(server_ip, 8080);
    let stats = Arc::new(Mutex::new(OkStats::default()));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 13, 0, 0, 1],
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        OkServer::new(Arc::clone(&wire.clock), 150_000_000, Arc::clone(&stats)),
    );
    let (mut client, posts) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 13, 0, 0, 2],
            listen: 0,
            mss: 1460,
            most_out: 2,
            frames: 1024,
        },
        IdleHandler,
    );
    let out = Arc::new(Mutex::new(Vec::new()));
    posts.add(simple_post(
        server_addr,
        "/slow",
        vec![b'z'; 1024],
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&out),
    ));
    let mut buf = Vec::with_capacity(256);
    let mut pkts_after_req = None;
    for _ in 0..200_000 {
        let extra = pump_ok(&mut server, wire.now());
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
        if pkts_after_req.is_none() && stats.lock().unwrap().received.len() == 1 && wire.is_empty()
        {
            pkts_after_req = Some(client.counts.packets_out + server.counts.packets_out);
        }
        if posts.pending() == 0 {
            break;
        }
    }
    assert_eq!(posts.pending(), 0);
    assert_eq!(out.lock().unwrap()[0].as_ref().unwrap().status, 200);
    assert!(wire.now() >= 150_000_000);
    assert!(
        client.counts.packets_out + server.counts.packets_out >= pkts_after_req.unwrap() + 4,
        "expected keepalive probes and replies"
    );
    close_open_clients(&wire, &mut client, &mut server, &mut buf);
}

// (10b) Keepalive drops both sides after KEEPALIVE_PROBES unanswered probes.
#[test]
fn keepalive_drops_dead_peer() {
    let wire = Wire::new(206, CLEAN);
    let server_ip = Ipv4Addr::new(10, 0, 13, 11);
    let client_ip = Ipv4Addr::new(10, 0, 13, 12);
    let server_addr = SocketAddrV4::new(server_ip, 8080);
    let stats_dead = Arc::new(Mutex::new(OkStats::default()));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: [2, 0, 13, 0, 0, 11],
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        OkServer::new(
            Arc::clone(&wire.clock),
            200_000_000,
            Arc::clone(&stats_dead),
        ),
    );
    let (mut client, posts) = make_stack(
        &wire,
        Node {
            ip: client_ip,
            mac: [2, 0, 13, 0, 0, 12],
            listen: 0,
            mss: 1460,
            most_out: 1,
            frames: 1024,
        },
        IdleHandler,
    );
    let out_dead = Arc::new(Mutex::new(Vec::new()));
    posts.add(simple_post(
        server_addr,
        "/dead",
        vec![b'd'; 1024],
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&out_dead),
    ));
    let mut buf = Vec::with_capacity(256);
    for _ in 0..50_000 {
        let extra = pump_ok(&mut server, wire.now());
        step_two(&wire, &mut client, &mut server, &mut buf, extra);
        if stats_dead.lock().unwrap().received.len() == 1
            && wire.is_empty()
            && !client.socket.has_pending()
            && !server.socket.has_pending()
        {
            break;
        }
    }
    let start_t = wire.now();
    let client_before = client.counts.packets_out;
    let server_before = server.counts.packets_out;
    wire.set_blackhole(true);
    let min_drop = KEEPALIVE_IDLE + u64::from(KEEPALIVE_PROBES - 1) * KEEPALIVE_STEP;
    let max_drop = KEEPALIVE_IDLE + u64::from(KEEPALIVE_PROBES) * KEEPALIVE_STEP + 5_000_000;
    for _ in 0..200_000 {
        step_two(&wire, &mut client, &mut server, &mut buf, None);
        if wire.now() < start_t + min_drop {
            assert_eq!(client.active_conns(), 1, "client dropped too early");
            assert_eq!(server.active_conns(), 1, "server dropped too early");
        }
        if client.active_conns() == 0 && server.active_conns() == 0 {
            break;
        }
    }
    assert_eq!(client.active_conns(), 0);
    assert_eq!(server.active_conns(), 0);
    assert!(
        wire.now() <= start_t + max_drop,
        "keepalive drop took too long"
    );
    assert!(client.counts.packets_out > client_before + u64::from(KEEPALIVE_PROBES));
    assert!(server.counts.packets_out > server_before + u64::from(KEEPALIVE_PROBES));
    assert_eq!(posts.pending(), 0);
    assert_eq!(
        out_dead.lock().unwrap()[0].as_ref().unwrap_err(),
        &Failed::Unknown
    );
    assert_eq!(stats_dead.lock().unwrap().closed, 1);
    wire.set_blackhole(false);
    settle_two(&wire, &mut client, &mut server, &mut buf);
}

// (11a) SYN-ACK arriving at the other of two stacks that share Shared.
#[test]
fn cross_stack_syn_ack_claims_other_stacks_syn() {
    let wire = Wire::new(207, CLEAN);
    let client_ip = Ipv4Addr::new(10, 0, 14, 2);
    let client_mac = [2, 0, 14, 0, 0, 2];
    let server_ip = Ipv4Addr::new(10, 0, 14, 1);
    let server_mac = [2, 0, 14, 0, 0, 1];
    let server_addr = SocketAddrV4::new(server_ip, 8080);

    let (_, card_a) = wire.attach_id(client_ip, client_mac, 1024);
    let (id_b, card_b) = wire.attach_id(client_ip, client_mac, 1024);
    let (shared, posts) = make_shared(
        &wire,
        Node {
            ip: client_ip,
            mac: client_mac,
            listen: 0,
            mss: 1460,
            most_out: 1,
            frames: 1024,
        },
        TEST_SECRET,
    );
    let mut stack_a = Stack::with_clock(card_a, Arc::clone(&shared), IdleHandler, wire.clock());
    let mut stack_b = Stack::with_clock(card_b, Arc::clone(&shared), IdleHandler, wire.clock());
    let stats = Arc::new(Mutex::new(OkStats::default()));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: server_mac,
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 1024,
        },
        OkServer::new(Arc::clone(&wire.clock), 1_000, Arc::clone(&stats)),
    );
    wire.set_steer(move |frame| (frame[..6] == client_mac).then_some(id_b));

    let ghost = stack_a.open_client(server_addr);
    let port_a = u16::try_from(stack_a.conn_key(ghost).unwrap() & 0xffff).unwrap();
    let mut buf = Vec::with_capacity(256);
    for _ in 0..50_000 {
        step_three(
            &wire,
            &mut stack_a,
            &mut stack_b,
            &mut server,
            &mut buf,
            None,
        );
        if stack_a.active_conns() == 0 && stack_b.open_slots().len() == 1 {
            break;
        }
    }
    assert_eq!(stack_a.active_conns(), 0, "stack_a ghost was not removed");
    assert_eq!(
        stack_b.open_slots().len(),
        1,
        "stack_b did not claim SYN-ACK"
    );
    let claimed_port =
        u16::try_from(stack_b.conn_key(stack_b.open_slots()[0]).unwrap() & 0xffff).unwrap();
    assert_eq!(claimed_port, port_a);

    let out = Arc::new(Mutex::new(Vec::new()));
    for idx in 0..3usize {
        posts.add(simple_post(
            server_addr,
            &format!("/one/{idx}"),
            vec![b'p'; 2048],
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&out),
        ));
    }
    for _ in 0..100_000 {
        let extra = pump_ok(&mut server, wire.now());
        step_three(
            &wire,
            &mut stack_a,
            &mut stack_b,
            &mut server,
            &mut buf,
            extra,
        );
        if posts.pending() == 0 {
            break;
        }
    }
    assert_eq!(posts.pending(), 0);
    assert_eq!(out.lock().unwrap().len(), 3);
    assert!(
        out.lock()
            .unwrap()
            .iter()
            .all(|r| r.as_ref().unwrap().status == 200)
    );
    assert_eq!(stats.lock().unwrap().received.len(), 3);
    close_three(&wire, &mut stack_a, &mut stack_b, &mut server, &mut buf);
    assert!(shared.lock_active().is_empty());
}

// (11b) Both stacks send SYNs and each SYN-ACK arrives at the other stack.
#[test]
fn cross_stack_syn_ack_when_both_stacks_send_syns() {
    let wire = Wire::new(208, CLEAN);
    let client_ip = Ipv4Addr::new(10, 0, 14, 12);
    let client_mac = [2, 0, 14, 0, 0, 12];
    let server_ip = Ipv4Addr::new(10, 0, 14, 11);
    let server_mac = [2, 0, 14, 0, 0, 11];
    let server_addr = SocketAddrV4::new(server_ip, 8080);

    let (id_a, card_a) = wire.attach_id(client_ip, client_mac, 2048);
    let (id_b, card_b) = wire.attach_id(client_ip, client_mac, 2048);
    let (shared, posts) = make_shared(
        &wire,
        Node {
            ip: client_ip,
            mac: client_mac,
            listen: 0,
            mss: 1460,
            most_out: 1,
            frames: 2048,
        },
        TEST_SECRET,
    );
    let mut stack_a = Stack::with_clock(card_a, Arc::clone(&shared), IdleHandler, wire.clock());
    let mut stack_b = Stack::with_clock(card_b, Arc::clone(&shared), IdleHandler, wire.clock());
    let stats = Arc::new(Mutex::new(OkStats::default()));
    let (mut server, _) = make_stack(
        &wire,
        Node {
            ip: server_ip,
            mac: server_mac,
            listen: 8080,
            mss: 1460,
            most_out: 0,
            frames: 2048,
        },
        OkServer::new(Arc::clone(&wire.clock), 2_000, Arc::clone(&stats)),
    );

    let slot_a = stack_a.open_client(server_addr);
    let slot_b = stack_b.open_client(server_addr);
    let port_a = u16::try_from(stack_a.conn_key(slot_a).unwrap() & 0xffff).unwrap();
    let port_b = u16::try_from(stack_b.conn_key(slot_b).unwrap() & 0xffff).unwrap();
    assert_ne!(port_a, port_b);
    wire.set_steer(move |frame| {
        if frame[..6] != client_mac || frame.len() < 38 {
            return None;
        }
        let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
        if dst_port == port_a {
            Some(id_b)
        } else if dst_port == port_b {
            Some(id_a)
        } else {
            None
        }
    });

    let mut buf = Vec::with_capacity(256);
    for _ in 0..50_000 {
        step_three(
            &wire,
            &mut stack_a,
            &mut stack_b,
            &mut server,
            &mut buf,
            None,
        );
        if stack_a.active_conns() == 1
            && stack_b.active_conns() == 1
            && stack_a.open_slots().len() == 1
            && stack_b.open_slots().len() == 1
        {
            break;
        }
    }
    let a_port =
        u16::try_from(stack_a.conn_key(stack_a.open_slots()[0]).unwrap() & 0xffff).unwrap();
    let b_port =
        u16::try_from(stack_b.conn_key(stack_b.open_slots()[0]).unwrap() & 0xffff).unwrap();
    assert_eq!(a_port, port_b, "stack_a should own stack_b's SYN");
    assert_eq!(b_port, port_a, "stack_b should own stack_a's SYN");

    let out_both = Arc::new(Mutex::new(Vec::new()));
    for idx in 0..10usize {
        posts.add(simple_post(
            server_addr,
            &format!("/both/{idx}"),
            ByteStream::make_body(208, idx, 4_096),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&out_both),
        ));
    }
    for _ in 0..200_000 {
        let extra = pump_ok(&mut server, wire.now());
        step_three(
            &wire,
            &mut stack_a,
            &mut stack_b,
            &mut server,
            &mut buf,
            extra,
        );
        if posts.pending() == 0 {
            break;
        }
    }
    assert_eq!(posts.pending(), 0);
    assert_eq!(out_both.lock().unwrap().len(), 10);
    assert!(
        out_both
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.as_ref().unwrap().status == 200)
    );
    assert!(
        stack_a.counts.bytes_out > 0,
        "stack_a never used its claimed conn"
    );
    assert!(
        stack_b.counts.bytes_out > 0,
        "stack_b never used its claimed conn"
    );
    assert_eq!(stats.lock().unwrap().received.len(), 10);
    close_three(&wire, &mut stack_a, &mut stack_b, &mut server, &mut buf);
    assert!(shared.lock_active().is_empty());
}

fn craft_tcp(
    src: ([u8; 6], SocketAddrV4),
    dst: ([u8; 6], SocketAddrV4),
    seq: u32,
    ack: u32,
    flags: u8,
) -> Vec<u8> {
    let mut out = vec![0u8; HEADERS];
    out[..6].copy_from_slice(&dst.0);
    out[6..12].copy_from_slice(&src.0);
    out[12..16].copy_from_slice(&[8, 0, 0x45, 0]);
    out[16..18].copy_from_slice(&40u16.to_be_bytes());
    out[18..20].copy_from_slice(&1u16.to_be_bytes());
    out[20..26].copy_from_slice(&[0x40, 0, 64, 6, 0, 0]);
    out[26..30].copy_from_slice(&src.1.ip().octets());
    out[30..34].copy_from_slice(&dst.1.ip().octets());
    let ip_check = !fold(sum(&out[14..34]));
    out[24..26].copy_from_slice(&ip_check.to_le_bytes());
    let t = &mut out[34..];
    t[..2].copy_from_slice(&src.1.port().to_be_bytes());
    t[2..4].copy_from_slice(&dst.1.port().to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = 0x50;
    t[13] = flags;
    t[14..16].copy_from_slice(&65535u16.to_be_bytes());
    let pseudo = sum(&out[26..34]) + u64::from(20u16.to_be()) + u64::from(6u16.to_be());
    let tcp_check = !fold(sum(&out[34..54]) + pseudo);
    out[50..52].copy_from_slice(&tcp_check.to_le_bytes());
    out
}

// (12) Security: RFC 6528 ISS, active-table SYN-ACK validation, routed MAC, and own-IP filtering.
#[test]
fn security_iss_active_routed_mac_and_own_ip() {
    let wire = Wire::new(209, CLEAN);
    let client_ip = Ipv4Addr::new(10, 0, 15, 2);
    let client_mac = [2, 0, 15, 0, 0, 2];
    let server_ip = Ipv4Addr::new(10, 0, 15, 1);
    let server_mac = [2, 0, 15, 0, 0, 1];
    let spoof_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x99];
    let server_addr = SocketAddrV4::new(server_ip, 8080);

    let (_, card_a) = wire.attach_id(client_ip, client_mac, 512);
    let (id_b, card_b) = wire.attach_id(client_ip, client_mac, 512);
    let (shared, _) = make_shared(
        &wire,
        Node {
            ip: client_ip,
            mac: client_mac,
            listen: 5514,
            mss: 1460,
            most_out: 4,
            frames: 512,
        },
        TEST_SECRET,
    );
    let mut stack_a = Stack::with_clock(card_a, Arc::clone(&shared), IdleHandler, wire.clock());
    let mut stack_b = Stack::with_clock(card_b, Arc::clone(&shared), IdleHandler, wire.clock());
    let (shared_alt, _) = make_shared(
        &wire,
        Node {
            ip: client_ip,
            mac: client_mac,
            listen: 5514,
            mss: 1460,
            most_out: 4,
            frames: 512,
        },
        [0xaa; 16],
    );
    let mut stack_alt = Stack::with_clock(
        wire.attach(server_ip, server_mac, 512),
        shared_alt,
        IdleHandler,
        wire.clock(),
    );

    // RFC 6528 ISS varies by secret, 4-tuple, and 4-microsecond clock.
    let k1 = key_of(u32::from(server_ip), 8080, 61_000);
    let k2 = key_of(u32::from(server_ip), 8080, 61_001);
    let iss1 = stack_a.iss(k1);
    assert_ne!(iss1, stack_a.iss(k2));
    assert_ne!(iss1, stack_alt.iss(k1));
    let mut buf = Vec::with_capacity(256);
    wire.advance_to(400);
    stack_a.round(&mut buf);
    assert_eq!(stack_a.iss(k1), iss1.wrapping_add(100));

    // Unsolicited SYN-ACK (not in active) is rejected and answered with RST.
    wire.record_tx(true);
    let bogus = craft_tcp(
        (server_mac, server_addr),
        (client_mac, SocketAddrV4::new(client_ip, 61_234)),
        77,
        1234,
        SYN | ACK,
    );
    wire.inject_to(id_b, &bogus, wire.now());
    stack_b.round(&mut buf);
    stack_b.round(&mut buf);
    assert_eq!(stack_b.active_conns(), 0);
    let sent = wire.take_sent();
    assert!(sent.iter().any(|p| p.len() >= HEADERS && p[47] & RST != 0));

    // Open a real SYN on stack_a; test wrong ack, wrong port, RST+SYN+ACK, and spoofed MAC on stack_b.
    let slot_a = stack_a.open_client(server_addr);
    let key = stack_a.conn_key(slot_a).unwrap();
    let local_port = u16::try_from(key & 0xffff).unwrap();
    let OutSlot::Opening { iss: real_iss, .. } = shared.lock_active().get(&key).copied().unwrap()
    else {
        panic!("expected Opening");
    };
    let dst_client = (client_mac, SocketAddrV4::new(client_ip, local_port));
    let wrong_ack = craft_tcp(
        (server_mac, server_addr),
        dst_client,
        500,
        real_iss.wrapping_add(2),
        SYN | ACK,
    );
    let wrong_port = craft_tcp(
        (server_mac, SocketAddrV4::new(server_ip, 8081)),
        dst_client,
        500,
        real_iss.wrapping_add(1),
        SYN | ACK,
    );
    let with_rst = craft_tcp(
        (server_mac, server_addr),
        dst_client,
        500,
        real_iss.wrapping_add(1),
        SYN | ACK | RST,
    );
    for pkt in [&wrong_ack, &wrong_port, &with_rst] {
        wire.inject_to(id_b, pkt, wire.now());
        stack_b.round(&mut buf);
        assert_eq!(stack_b.active_conns(), 0);
    }
    stack_b.round(&mut buf);
    let _ = wire.take_sent();

    // Valid cross-thread SYN-ACK with spoofed source MAC must still send packets to route's MAC.
    let spoofed_sa = craft_tcp(
        (spoof_mac, server_addr),
        dst_client,
        500,
        real_iss.wrapping_add(1),
        SYN | ACK,
    );
    wire.inject_to(id_b, &spoofed_sa, wire.now());
    stack_b.round(&mut buf);
    stack_b.round(&mut buf);
    assert_eq!(stack_b.active_conns(), 1);
    let sent = wire.take_sent();
    let ack_pkt = sent
        .iter()
        .find(|p| p.len() >= HEADERS && p[47] == ACK)
        .expect("expected ACK");
    assert_eq!(
        &ack_pkt[..6],
        &server_mac,
        "ACK used frame MAC instead of route MAC"
    );
    assert_ne!(&ack_pkt[..6], &spoof_mac);

    // Packet addressed to another IP is ignored by Stack (no connection, no RST, not broken).
    let wrong_dst = (
        client_mac,
        SocketAddrV4::new(Ipv4Addr::new(10, 0, 15, 99), 5514),
    );
    let wrong_ip_syn = craft_tcp(
        (server_mac, SocketAddrV4::new(server_ip, 40_000)),
        wrong_dst,
        999,
        0,
        SYN,
    );
    let out_before = stack_b.counts.packets_out;
    let broken_before = stack_b.counts.broken;
    let conns_before = stack_b.active_conns();
    wire.inject_to(id_b, &wrong_ip_syn, wire.now());
    stack_b.round(&mut buf);
    stack_b.round(&mut buf);
    assert_eq!(stack_b.active_conns(), conns_before);
    assert_eq!(stack_b.counts.packets_out, out_before);
    assert_eq!(stack_b.counts.broken, broken_before);

    stack_a.abort_conn(slot_a);
    for slot in stack_b.open_slots() {
        stack_b.abort_conn(slot);
    }
    wire.record_tx(false);
    settle_three(&wire, &mut stack_a, &mut stack_b, &mut stack_alt, &mut buf);
    assert!(shared.lock_active().is_empty());
}
