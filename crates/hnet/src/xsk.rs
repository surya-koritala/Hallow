//! One queue of a network card, shared with the kernel's driver (AF_XDP), and the filter that sends
//! our packets there.

use std::ffi::CString;
use std::io::{Error, Result};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, Ordering, fence};

pub const FRAME: usize = 4096;
const SOL_XDP: i32 = 283;
const RING: u32 = 4096;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RingOffsets {
    producer: u64,
    consumer: u64,
    desc: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Desc {
    pub addr: u64,
    pub len: u32,
    pub options: u32,
}

/// A ring of `T` that this process and the kernel share. One side writes, the other reads.
struct Ring<T> {
    base: *mut libc::c_void,
    len: usize,
    producer: *const AtomicU32,
    consumer: *const AtomicU32,
    flags: *const AtomicU32,
    desc: *mut T,
    /// Our own end of it, and what is known of the other end.
    ours: u32,
    theirs: u32,
}

// (each ring belongs to one thread, the kernel is on the other side)
unsafe impl<T> Send for Ring<T> {}

impl<T> Drop for Ring<T> {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.base, self.len) };
    }
}

impl<T: Copy> Ring<T> {
    fn map(fd: i32, page: i64, at: RingOffsets) -> Result<Self> {
        let len = at.desc as usize + RING as usize * size_of::<T>();
        let base = unsafe {
            libc::mmap(
                null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                page,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(Error::last_os_error());
        }
        let place = |offset: u64| unsafe { base.cast::<u8>().add(offset as usize) };
        Ok(Self {
            base,
            len,
            producer: place(at.producer).cast(),
            consumer: place(at.consumer).cast(),
            flags: place(at.flags).cast(),
            desc: place(at.desc).cast(),
            ours: 0,
            theirs: 0,
        })
    }

    fn needs_wakeup(&self) -> bool {
        fence(Ordering::SeqCst);
        unsafe { (*self.flags).load(Ordering::Acquire) & 1 == 1 }
    }

    /// Room for more, on a ring that we write.
    fn room(&mut self) -> u32 {
        if self.ours.wrapping_sub(self.theirs) >= RING / 2 {
            self.theirs = unsafe { (*self.consumer).load(Ordering::Acquire) };
        }
        RING - self.ours.wrapping_sub(self.theirs)
    }

    /// Only after [`Self::room`]. The kernel sees it after [`Self::publish`].
    fn push(&mut self, item: T) {
        unsafe { self.desc.add((self.ours & (RING - 1)) as usize).write(item) };
        self.ours = self.ours.wrapping_add(1);
    }

    fn publish(&self) {
        unsafe { (*self.producer).store(self.ours, Ordering::Release) };
    }

    fn pop(&mut self) -> Option<T> {
        if self.ours == self.theirs {
            self.theirs = unsafe { (*self.producer).load(Ordering::Acquire) };
            if self.ours == self.theirs {
                return None;
            }
        }
        let item = unsafe { self.desc.add((self.ours & (RING - 1)) as usize).read() };
        self.ours = self.ours.wrapping_add(1);
        Some(item)
    }

    /// How many there are to read.
    fn waiting(&mut self) -> u32 {
        self.theirs = unsafe { (*self.producer).load(Ordering::Acquire) };
        self.theirs.wrapping_sub(self.ours)
    }

    fn release(&self) {
        unsafe { (*self.consumer).store(self.ours, Ordering::Release) };
    }
}

struct UmemMap {
    ptr: *mut u8,
    size: usize,
}

impl Drop for UmemMap {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.ptr.cast(), self.size) };
    }
}

pub struct Socket {
    fd: Option<OwnedFd>,
    fill: Ring<u64>,
    done: Ring<u64>,
    rx: Ring<Desc>,
    tx: Ring<Desc>,
    memory: UmemMap,
    free: Vec<u64>,
    /// Frames that the card may write to.
    given: u32,
    pub is_zero_copy: bool,
    sent: bool,
}

unsafe impl Send for Socket {}

impl Drop for Socket {
    fn drop(&mut self) {
        // Close the socket before unmapping the rings and UMEM.
        drop(self.fd.take());
    }
}

pub(crate) fn valid_desc(size: usize, addr: u64, len: usize) -> bool {
    let Ok(addr) = usize::try_from(addr) else {
        return false;
    };
    let off = addr & (FRAME - 1);
    addr < size && len <= FRAME - off
}

fn set<T>(fd: i32, level: i32, name: i32, value: &T) -> Result<()> {
    let size = size_of::<T>() as u32;
    let r = unsafe { libc::setsockopt(fd, level, name, std::ptr::from_ref(value).cast(), size) };
    if r == 0 {
        Ok(())
    } else {
        Err(Error::last_os_error())
    }
}

impl Socket {
    pub fn new(ifindex: u32, queue: u32, frames: usize) -> Result<Self> {
        let size = frames * FRAME;
        let map = |flags| unsafe {
            libc::mmap(
                null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE | flags,
                -1,
                0,
            )
        };
        let mut raw_mem = map(libc::MAP_HUGETLB);
        if raw_mem == libc::MAP_FAILED {
            raw_mem = map(0);
        }
        if raw_mem == libc::MAP_FAILED {
            return Err(Error::last_os_error());
        }
        let memory = UmemMap {
            ptr: raw_mem.cast(),
            size,
        };
        let raw = unsafe { libc::socket(libc::AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        #[repr(C)]
        struct Umem {
            addr: u64,
            len: u64,
            chunk: u32,
            headroom: u32,
            flags: u32,
            metadata: u32,
        }
        let umem = Umem {
            addr: memory.ptr as u64,
            len: size as u64,
            chunk: FRAME as u32,
            headroom: 0,
            flags: 0,
            metadata: 0,
        };
        set(raw, SOL_XDP, 4, &umem)?;
        for ring in [5, 6, 2, 3] {
            set(raw, SOL_XDP, ring, &RING)?;
        }
        let mut at = [RingOffsets::default(); 4];
        let mut len = size_of_val(&at) as u32;
        if unsafe { libc::getsockopt(raw, SOL_XDP, 1, at.as_mut_ptr().cast(), &raw mut len) } != 0 {
            return Err(Error::last_os_error());
        }
        let rx = Ring::map(raw, 0, at[0])?;
        let tx = Ring::map(raw, 0x8000_0000, at[1])?;
        let fill = Ring::map(raw, 0x1_0000_0000, at[2])?;
        let done = Ring::map(raw, 0x1_8000_0000, at[3])?;
        // The thread itself drives the card, instead of interrupts.
        let _ = set(raw, libc::SOL_SOCKET, 69, &1i32);
        let _ = set(raw, libc::SOL_SOCKET, 46, &20i32);
        let _ = set(raw, libc::SOL_SOCKET, 70, &256i32);
        #[repr(C)]
        struct Address {
            family: u16,
            flags: u16,
            ifindex: u32,
            queue: u32,
            shared: u32,
        }
        let mut is_zero_copy = true;
        // (zero copy 4 or copy 2, with need_wakeup 8)
        let mut address = Address {
            family: libc::AF_XDP as u16,
            flags: 4 | 8,
            ifindex,
            queue,
            shared: 0,
        };
        let bind = |address: &Address| unsafe {
            libc::bind(
                raw,
                std::ptr::from_ref(address).cast(),
                size_of::<Address>() as u32,
            )
        };
        if bind(&address) != 0 {
            let why = Error::last_os_error();
            is_zero_copy = false;
            address.flags = 2 | 8;
            eprintln!(
                "queue {queue}: the card does not share its memory ({why}), so packets are copied once"
            );
            if bind(&address) != 0 {
                return Err(Error::last_os_error());
            }
        }
        let free = (0..frames as u64).map(|n| n * FRAME as u64).collect();
        let mut socket = Self {
            fd: Some(fd),
            fill,
            done,
            rx,
            tx,
            memory,
            free,
            given: 0,
            is_zero_copy,
            sent: false,
        };
        socket.refill();
        Ok(socket)
    }

    pub fn fd(&self) -> i32 {
        self.fd.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
}

/// What TCP uses of one queue of a network card.
pub trait Card: Send {
    fn valid(&self, addr: u64, len: usize) -> bool;
    fn free_len(&self) -> usize;
    fn frames(&self) -> usize;
    /// Read-only view of a frame owned by the caller.
    fn read(&self, addr: u64, len: usize) -> &[u8];
    /// The bytes of a frame. The caller owns the frame, so nobody else writes to it.
    fn bytes(&mut self, addr: u64, len: usize) -> &mut [u8];
    fn take(&mut self) -> Option<u64>;
    fn give(&mut self, addr: u64);
    fn receive(&mut self, most: usize, out: &mut Vec<Desc>);
    fn can_send(&mut self) -> bool;
    /// Only after [`Self::can_send`]. It goes out with the next [`Self::kick`].
    fn send(&mut self, addr: u64, len: usize);
    /// Let the driver work: take in what the card has, send what we have.
    fn kick(&mut self);
    fn collect(&mut self);
    fn refill(&mut self);
    fn dropped(&self) -> [u64; 6];
}

impl Card for Socket {
    #[inline]
    fn valid(&self, addr: u64, len: usize) -> bool {
        valid_desc(self.memory.size, addr, len)
    }

    #[inline]
    fn free_len(&self) -> usize {
        self.free.len()
    }

    #[inline]
    fn frames(&self) -> usize {
        self.memory.size / FRAME
    }

    #[inline]
    fn read(&self, addr: u64, len: usize) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.memory.ptr.add(addr as usize), len) }
    }

    #[inline]
    fn bytes(&mut self, addr: u64, len: usize) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.memory.ptr.add(addr as usize), len) }
    }

    #[inline]
    fn take(&mut self) -> Option<u64> {
        // (some are kept for the packets that come in)
        if self.free.len() < 64 {
            self.collect();
        }
        self.free.pop()
    }

    #[inline]
    fn give(&mut self, addr: u64) {
        let base = addr & !(FRAME as u64 - 1);
        if usize::try_from(base).is_ok_and(|b| b < self.memory.size) {
            self.free.push(base);
        }
    }

    fn collect(&mut self) {
        let mut any = false;
        while let Some(addr) = self.done.pop() {
            self.give(addr);
            any = true;
        }
        if any {
            self.done.release();
        }
    }

    fn refill(&mut self) {
        let mut room = self.fill.room();
        let mut any = false;
        while room > 0 && self.given < RING && self.free.len() > 256 {
            let Some(addr) = self.free.pop() else { break };
            self.fill.push(addr);
            self.given += 1;
            room -= 1;
            any = true;
        }
        if any {
            self.fill.publish();
        }
    }

    fn receive(&mut self, most: usize, out: &mut Vec<Desc>) {
        out.clear();
        while out.len() < most {
            let Some(desc) = self.rx.pop() else { break };
            out.push(desc);
        }
        if !out.is_empty() {
            self.rx.release();
            self.given = self.given.saturating_sub(out.len() as u32);
        }
    }

    #[inline]
    fn can_send(&mut self) -> bool {
        self.tx.room() > 0
    }

    /// Only after [`Self::can_send`]. It goes out with the next [`Self::kick`].
    #[inline]
    fn send(&mut self, addr: u64, len: usize) {
        self.tx.push(Desc {
            addr,
            len: len as u32,
            options: 0,
        });
        self.sent = true;
    }

    /// Let the driver work: take in what the card has, send what we have.
    fn kick(&mut self) {
        if self.sent {
            self.tx.publish();
            self.sent = false;
            if self.tx.needs_wakeup() {
                unsafe {
                    libc::sendto(
                        self.fd(),
                        std::ptr::null(),
                        0,
                        libc::MSG_DONTWAIT,
                        std::ptr::null(),
                        0,
                    )
                };
            }
        }
        // (while many packets wait here, the driver may collect more)
        if self.rx.waiting() < 32 {
            unsafe {
                libc::recvfrom(
                    self.fd(),
                    null_mut(),
                    0,
                    libc::MSG_DONTWAIT,
                    null_mut(),
                    null_mut(),
                )
            };
        }
    }

    fn dropped(&self) -> [u64; 6] {
        let mut stats = [0u64; 6];
        let mut len = 48u32;
        unsafe {
            libc::getsockopt(
                self.fd(),
                SOL_XDP,
                7,
                stats.as_mut_ptr().cast(),
                &raw mut len,
            )
        };
        stats
    }
}

fn bpf<T>(command: i32, attr: &T) -> Result<i32> {
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            command,
            std::ptr::from_ref(attr),
            size_of::<T>(),
        )
    };
    if r < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(r as i32)
    }
}

/// The filter in the driver. It is gone when this is dropped.
pub struct Filter {
    map: OwnedFd,
    _link: OwnedFd,
}

/// The program: IPv4 and TCP to `ip` on `listen` or `ports` goes to us, all else to Linux.
fn program(map: i32, ip: Ipv4Addr, listen: u16, ports: (u16, u16)) -> Vec<u64> {
    let op = |code: u8, dst: u8, src: u8, off: i16, imm: i32| {
        u64::from(code)
            | u64::from(dst | src << 4) << 8
            | u64::from(off as u16) << 16
            | u64::from(imm as u32) << 32
    };
    let load = |size: u8, dst, src, off| op(0x61 | size, dst, src, off, 0);
    let (word, half, byte) = (0x00, 0x08, 0x10);
    // (jumps count from the next instruction; the last two are "pass")
    let mut p = vec![
        op(0xbf, 6, 1, 0, 0),
        load(word, 2, 1, 0),
        load(word, 3, 1, 4),
        op(0xbf, 4, 2, 0, 0),
        op(0x07, 4, 0, 0, 38),
        op(0x2d, 4, 3, i16::MAX, 0),
        load(half, 5, 2, 12),
        op(0x55, 5, 0, i16::MAX, 0x0008),
        load(byte, 5, 2, 14),
        op(0x55, 5, 0, i16::MAX, 0x45),
        load(byte, 5, 2, 23),
        op(0x55, 5, 0, i16::MAX, 6),
        load(word, 5, 2, 30),
        // JMP32 avoids 64-bit sign extension when the top bit of the IP word is set.
        op(0x56, 5, 0, i16::MAX, i32::from_ne_bytes(ip.octets())),
        load(half, 5, 2, 36),
        op(0xdc, 5, 0, 0, 16),
        op(0x15, 5, 0, 2, i32::from(listen)),
        op(0xa5, 5, 0, i16::MAX, i32::from(ports.0)),
        op(0x35, 5, 0, i16::MAX, i32::from(ports.1)),
        load(word, 2, 6, 16),
        op(0x18, 1, 1, 0, map),
        0,
        op(0xb7, 3, 0, 0, 2),
        op(0x85, 0, 0, 0, 51),
        op(0x95, 0, 0, 0, 0),
        op(0xb7, 0, 0, 0, 2),
        op(0x95, 0, 0, 0, 0),
    ];
    let pass = p.len() - 2;
    for (at, one) in p.iter_mut().enumerate() {
        if *one >> 16 & 0xffff == i16::MAX as u64 {
            *one = *one & !(0xffff << 16) | ((pass - at - 1) as u64) << 16;
        }
    }
    p
}

impl Filter {
    pub fn new(ifindex: u32, ip: Ipv4Addr, listen: u16, ports: (u16, u16)) -> Result<Self> {
        let map = bpf(0, &[17u32, 4, 4, 64, 0, 0, 0, 0])?;
        let map = unsafe { OwnedFd::from_raw_fd(map) };
        let code = program(map.as_raw_fd(), ip, listen, ports);
        #[repr(C)]
        #[derive(Default)]
        struct Load {
            kind: u32,
            count: u32,
            code: u64,
            license: u64,
            log_level: u32,
            log_size: u32,
            log: u64,
            version: u32,
            flags: u32,
            name: [u8; 16],
            ifindex: u32,
            attach: u32,
        }
        let license = c"Apache-2.0";
        let mut log = vec![0u8; 65536];
        let mut load = Load {
            kind: 6,
            count: code.len() as u32,
            code: code.as_ptr() as u64,
            license: license.as_ptr() as u64,
            attach: 37,
            ..Load::default()
        };
        let program = bpf(5, &load).or_else(|_| {
            (load.log_level, load.log_size, load.log) =
                (1, log.len() as u32, log.as_mut_ptr() as u64);
            bpf(5, &load).map_err(|e| {
                Error::other(format!(
                    "{e}: {}",
                    String::from_utf8_lossy(&log).trim_end_matches('\0')
                ))
            })
        })?;
        let program = unsafe { OwnedFd::from_raw_fd(program) };
        // (4: in the driver)
        let link = bpf(
            28,
            &[program.as_raw_fd() as u32, ifindex, 37, 4, 0, 0, 0, 0],
        )?;
        Ok(Self {
            map,
            _link: unsafe { OwnedFd::from_raw_fd(link) },
        })
    }

    pub fn add(&self, queue: u32, socket: i32) -> Result<()> {
        let value = socket as u32;
        let attr = [
            self.map.as_raw_fd() as u64,
            std::ptr::from_ref(&queue) as u64,
            std::ptr::from_ref(&value) as u64,
            0,
        ];
        bpf(2, &attr).map(|_| ())
    }
}

pub fn index_of(interface: &str) -> Result<u32> {
    let name = CString::new(interface).map_err(Error::other)?;
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(Error::last_os_error()),
        index => Ok(index),
    }
}

pub fn pin(core: usize) {
    unsafe {
        let mut cores: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(core, &mut cores);
        libc::sched_setaffinity(0, size_of::<libc::cpu_set_t>(), &raw const cores);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jumps_of_the_filter_end_inside_it() {
        let p = program(3, Ipv4Addr::new(192, 168, 1, 200), 5514, (61000, 65000));
        let mut at = 0;
        let mut saw_jmp32 = false;
        while at < p.len() {
            let code = p[at] as u8;
            if (code & 7 == 5 || code & 7 == 6) && code != 0x85 && code != 0x95 {
                let to = at as i64 + 1 + i64::from((p[at] >> 16) as u16 as i16);
                assert!((0..p.len() as i64).contains(&to), "{at} -> {to}");
                saw_jmp32 |= code == 0x56;
            }
            at += if code == 0x18 { 2 } else { 1 };
        }
        assert!(saw_jmp32);
    }

    fn run_filter(prog: &[u64], pkt: &[u8], queue: u32) -> (u64, Option<(u64, u64, u64)>) {
        const CTX: u64 = 0x1000;
        const PKT: u64 = 0x2000;
        let mut r = [0u64; 11];
        r[1] = CTX;
        let mut pc = 0usize;
        let mut redirect = None;
        loop {
            let insn = prog[pc];
            let code = insn as u8;
            let dst = ((insn >> 8) & 0xf) as usize;
            let src = ((insn >> 12) & 0xf) as usize;
            let off = (insn >> 16) as u16 as i16;
            let imm = (insn >> 32) as u32 as i32;
            pc += 1;
            match code {
                0xbf => r[dst] = r[src],
                0x07 => r[dst] = r[dst].wrapping_add(i64::from(imm) as u64),
                0xb7 => r[dst] = i64::from(imm) as u64,
                0x18 => {
                    let hi = (prog[pc] >> 32) as u32;
                    pc += 1;
                    r[dst] = u64::from(imm as u32) | (u64::from(hi) << 32);
                }
                0x61 | 0x69 | 0x71 => {
                    let base = r[src];
                    let at = usize::try_from(off).unwrap();
                    if base == CTX {
                        assert_eq!(code, 0x61);
                        r[dst] = match at {
                            0 => PKT,
                            4 => PKT + pkt.len() as u64,
                            16 => u64::from(queue),
                            _ => panic!("unexpected ctx load at {at}"),
                        };
                    } else {
                        let idx = usize::try_from(base - PKT).unwrap() + at;
                        r[dst] = match code {
                            0x61 => {
                                u64::from(u32::from_ne_bytes(pkt[idx..idx + 4].try_into().unwrap()))
                            }
                            0x69 => {
                                u64::from(u16::from_ne_bytes(pkt[idx..idx + 2].try_into().unwrap()))
                            }
                            0x71 => u64::from(pkt[idx]),
                            _ => unreachable!(),
                        };
                    }
                }
                0xdc => {
                    assert_eq!(imm, 16);
                    r[dst] = u64::from((r[dst] as u16).to_be());
                }
                0x2d => {
                    if r[dst] > r[src] {
                        pc = usize::try_from(pc as i64 + i64::from(off)).unwrap();
                    }
                }
                0x15 => {
                    if r[dst] == i64::from(imm) as u64 {
                        pc = usize::try_from(pc as i64 + i64::from(off)).unwrap();
                    }
                }
                0x55 => {
                    if r[dst] != i64::from(imm) as u64 {
                        pc = usize::try_from(pc as i64 + i64::from(off)).unwrap();
                    }
                }
                0x56 => {
                    if (r[dst] as u32) != (imm as u32) {
                        pc = usize::try_from(pc as i64 + i64::from(off)).unwrap();
                    }
                }
                0xa5 => {
                    if r[dst] < i64::from(imm) as u64 {
                        pc = usize::try_from(pc as i64 + i64::from(off)).unwrap();
                    }
                }
                0x35 => {
                    if r[dst] >= i64::from(imm) as u64 {
                        pc = usize::try_from(pc as i64 + i64::from(off)).unwrap();
                    }
                }
                0x85 => {
                    assert_eq!(imm, 51);
                    redirect = Some((r[1], r[2], r[3]));
                    r[0] = 4;
                }
                0x95 => return (r[0], redirect),
                _ => panic!("unsupported bpf opcode {code:#x}"),
            }
        }
    }

    fn tcp_frame(dst_ip: Ipv4Addr, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 54];
        pkt[12..14].copy_from_slice(&[0x08, 0x00]);
        pkt[14] = 0x45;
        pkt[23] = 6;
        pkt[30..34].copy_from_slice(&dst_ip.octets());
        pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    #[test]
    fn filter_accepts_only_own_ip_and_ports() {
        let own = Ipv4Addr::new(192, 168, 1, 200);
        let other = Ipv4Addr::new(192, 168, 1, 201);
        let prog = program(7, own, 5514, (61000, 65000));

        for port in [5514u16, 61000, 64999] {
            let (ret, redir) = run_filter(&prog, &tcp_frame(own, port), 3);
            assert_eq!(ret, 4, "port {port}");
            assert_eq!(redir, Some((7, 3, 2)));
        }
        // Minimum length (38 bytes) still passes bounds check and redirects.
        let min_pkt = tcp_frame(own, 5514)[..38].to_vec();
        assert_eq!(run_filter(&prog, &min_pkt, 1).0, 4);

        // Wrong ports on own IP pass to Linux.
        for port in [22u16, 5513, 60999, 65000, 65535] {
            assert_eq!(
                run_filter(&prog, &tcp_frame(own, port), 0),
                (2, None),
                "port {port}"
            );
        }
        // Wrong destination IP always passes to Linux, even on matching ports.
        for port in [5514u16, 61000, 62000] {
            assert_eq!(run_filter(&prog, &tcp_frame(other, port), 0), (2, None));
            assert_eq!(
                run_filter(&prog, &tcp_frame(Ipv4Addr::new(10, 0, 0, 1), port), 0),
                (2, None)
            );
        }
        // Short frame, non-IPv4, IP options, and non-TCP pass to Linux.
        assert_eq!(run_filter(&prog, &tcp_frame(own, 5514)[..37], 0), (2, None));
        let mut arp = tcp_frame(own, 5514);
        arp[12..14].copy_from_slice(&[0x08, 0x06]);
        assert_eq!(run_filter(&prog, &arp, 0), (2, None));
        let mut ip_opts = tcp_frame(own, 5514);
        ip_opts[14] = 0x46;
        assert_eq!(run_filter(&prog, &ip_opts, 0), (2, None));
        let mut udp = tcp_frame(own, 5514);
        udp[23] = 17;
        assert_eq!(run_filter(&prog, &udp, 0), (2, None));
    }

    #[test]
    fn umem_bounds_check_rejects_frame_crossing_and_oob() {
        let size = 16 * FRAME;
        assert!(valid_desc(size, 0, FRAME));
        assert!(valid_desc(size, 256, FRAME - 256));
        assert!(!valid_desc(size, 256, FRAME - 255));
        assert!(valid_desc(size, (size - FRAME) as u64, FRAME));
        assert!(!valid_desc(size, size as u64, 0));
        assert!(!valid_desc(size, size as u64 + 64, 64));
        assert!(!valid_desc(size, 4095, 2));
        assert!(valid_desc(size, 4095, 1));
        assert!(!valid_desc(size, u64::MAX, 1));
    }
}
