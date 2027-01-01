//! The next version takes over the open ports of this one, so nobody finds them closed and what
//! arrives in between waits in the kernel.

use socket2::{Socket, Type};
use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};

/// Ports of the version before, until a source asks for them.
static TAKEN_OVER: Mutex<Vec<Socket>> = Mutex::new(Vec::new());

fn taken_over() -> std::sync::MutexGuard<'static, Vec<Socket>> {
    TAKEN_OVER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Take the ports of the version before. This has to happen before there are other threads.
pub fn receive() {
    #[cfg(unix)]
    {
        let mut sent = listenfd::ListenFd::from_env();
        let mut ports = taken_over();
        for i in 0..sent.len() {
            if let Ok(Some(tcp)) = sent.take_tcp_listener(i) {
                ports.push(tcp.into());
            } else if let Ok(Some(udp)) = sent.take_udp_socket(i) {
                ports.push(udp.into());
            }
        }
    }
}

thread_local! {
    /// The ports of this program while [`reusing_ports`] runs.
    static OPEN_ALREADY: RefCell<Vec<Socket>> = const { RefCell::new(Vec::new()) };
}

/// Let `act` open ports again that this program has open. It gets the same sockets, so a source with
/// new settings goes on with what waits for the old one, and nobody finds the port closed.
pub(crate) fn reusing_ports<T>(act: impl FnOnce() -> T) -> T {
    OPEN_ALREADY.set(Ports::hold().into_sockets());
    let done = act();
    OPEN_ALREADY.take();
    done
}

/// The open port `addr` of this program or the version before, once for each time that it is open.
pub(crate) fn port(addr: SocketAddr, kind: Type) -> Option<Socket> {
    OPEN_ALREADY
        .with_borrow_mut(|ports| take(ports, addr, kind))
        .or_else(|| take(&mut taken_over(), addr, kind))
}

fn take(ports: &mut Vec<Socket>, addr: SocketAddr, kind: Type) -> Option<Socket> {
    let at = ports.iter().position(|port| {
        port.r#type().is_ok_and(|of| of == kind)
            && port
                .local_addr()
                .is_ok_and(|at| at.as_socket() == Some(addr))
    })?;
    Some(ports.swap_remove(at))
}

/// Close the ports that nobody asked for. The kernel would go on giving them connections.
pub(crate) fn close_the_rest() {
    taken_over().clear();
}

#[cfg(target_os = "linux")]
pub use linux::Ports;

/// Elsewhere the next version opens the ports again.
#[cfg(not(target_os = "linux"))]
#[derive(Debug, Default)]
pub struct Ports;

#[cfg(not(target_os = "linux"))]
impl Ports {
    pub const fn hold() -> Self {
        Self
    }

    const fn into_sockets(self) -> Vec<Socket> {
        Vec::new()
    }

    pub(super) const fn give(&self, _next: &mut std::process::Command) {}
}

#[cfg(target_os = "linux")]
mod linux {
    use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_setfd};
    use rustix::process::{PidfdFlags, PidfdGetfdFlags, getpid, pidfd_getfd, pidfd_open};
    use socket2::{SockRef, Socket, Type};
    use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
    use std::process::Command;

    fn all_open() -> Vec<RawFd> {
        let Ok(list) = std::fs::read_dir("/proc/self/fd") else {
            return Vec::new();
        };
        let number = |name: std::ffi::OsString| name.to_str()?.parse().ok();
        list.flatten()
            .filter_map(|fd| number(fd.file_name()))
            .collect()
    }

    fn is_port(fd: &OwnedFd) -> bool {
        let socket = SockRef::from(fd);
        let has_port = || {
            let addr = socket.local_addr().ok().and_then(|addr| addr.as_socket());
            addr.is_some_and(|addr| addr.port() != 0)
        };
        match socket.r#type() {
            Ok(Type::STREAM) => socket.is_listener().unwrap_or(false) && has_port(),
            Ok(Type::DGRAM) => socket.peer_addr().is_err() && has_port(),
            _ => false,
        }
    }

    /// Open ports for the next version. While this exists they stay open.
    #[derive(Debug, Default)]
    pub struct Ports(pub(super) Vec<OwnedFd>);

    impl Ports {
        /// All ports that this program has open. There are none on Linux before 5.6, where the
        /// next version has to open them again.
        pub fn hold() -> Self {
            let Ok(me) = pidfd_open(getpid(), PidfdFlags::empty()) else {
                return Self::default();
            };
            let open = all_open().into_iter();
            let ports = open
                .filter_map(|fd| pidfd_getfd(&me, fd, PidfdGetfdFlags::empty()).ok())
                .filter(is_port);
            Self(ports.collect())
        }

        pub(super) fn into_sockets(self) -> Vec<Socket> {
            self.0.into_iter().map(Socket::from).collect()
        }

        /// Let `next` have them. Keep the result until it runs.
        pub(in crate::control) fn give(&self, next: &mut Command) -> Vec<OwnedFd> {
            // The protocol of systemd wants them one after the other.
            let first = all_open().into_iter().max().unwrap_or(2) + 1;
            let mut placed = Vec::new();
            for (port, at) in self.0.iter().zip(first..) {
                match fcntl_dupfd_cloexec(port, at) {
                    Ok(fd)
                        if fd.as_raw_fd() == at && fcntl_setfd(&fd, FdFlags::empty()).is_ok() =>
                    {
                        placed.push(fd);
                    }
                    _ => break,
                }
            }
            next.env("LISTEN_PID", std::process::id().to_string())
                .env("LISTEN_FDS_FIRST_FD", first.to_string())
                .env("LISTEN_FDS", placed.len().to_string());
            placed
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn finds_the_ports_and_nothing_else() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let out = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.connect(udp.local_addr().unwrap()).unwrap();
        let found: Vec<SocketAddr> = Ports::hold()
            .0
            .iter()
            .filter_map(|fd| socket2::SockRef::from(fd).local_addr().ok()?.as_socket())
            .collect();
        assert!(found.contains(&tcp.local_addr().unwrap()));
        assert!(found.contains(&udp.local_addr().unwrap()));
        assert!(!found.contains(&out.local_addr().unwrap()));
        assert!(!found.contains(&sender.local_addr().unwrap()));
    }

    #[test]
    fn a_port_is_given_once() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        taken_over().push(tcp.into());
        assert!(port(addr, Type::DGRAM).is_none());
        let taken = port(addr, Type::STREAM).unwrap();
        assert!(port(addr, Type::STREAM).is_none());
        std::net::TcpStream::connect(addr).unwrap();
        assert!(taken.accept().is_ok());
    }
}
