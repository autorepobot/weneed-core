// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only ownership of loopback workers and controlled IO failures.

mod write_fault;
pub use write_fault::WriteFault;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Own a polling socket worker even when the test exits by unwinding.
/// Workers must check the supplied stop flag and bound any blocking I/O.
pub struct SocketWorker<T = ()> {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<T>>,
}

impl<T: Send + 'static> SocketWorker<T> {
    /// Start a worker with an explicit shutdown signal.
    ///
    /// # Panics
    /// Panics if the test thread cannot be created.
    pub fn spawn(name: &str, run: impl FnOnce(&AtomicBool) -> T + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || run(&signal))
            .expect("spawn socket fixture");
        Self {
            stop,
            worker: Some(worker),
        }
    }
}

impl<T> SocketWorker<T> {
    /// Detect a failed worker while the client is still waiting for a reply.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(JoinHandle::is_finished)
    }

    fn stop(&mut self) -> Option<thread::Result<T>> {
        let worker = self.worker.take()?;
        self.stop.store(true, Ordering::Release);
        worker.thread().unpark();
        Some(worker.join())
    }

    /// Stop the worker and return its terminal evidence.
    ///
    /// # Errors
    /// Returns the worker's panic payload if it did not finish normally.
    ///
    /// # Panics
    /// Panics if the worker handle is missing before the owner is consumed.
    pub fn finish(mut self) -> thread::Result<T> {
        self.stop().expect("socket worker already joined")
    }
}

impl<T> Drop for SocketWorker<T> {
    fn drop(&mut self) {
        if let Some(Err(error)) = self.stop()
            && !thread::panicking()
        {
            std::panic::resume_unwind(error);
        }
    }
}

// Windows can lose a datagram at the end of a timed receive. Keep the
// application deadline separate from the helper's wakeup interval.
const UDP_POLL: Duration = Duration::from_millis(1);

/// Poll a nonblocking socket once. Check the stop flag before polling again.
///
/// # Errors
/// Propagates unexpected receive errors, including connected-port resets.
pub fn poll_datagram(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr)>> {
    match socket.recv_from(buffer) {
        Ok(packet) => Ok(Some(packet)),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            thread::park_timeout(UDP_POLL);
            Ok(None)
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
        Err(error) => Err(error),
    }
}

/// Send exactly one datagram on a nonblocking fixture socket.
///
/// # Errors
/// Rejects short sends and bounds retries of transient errors to one second.
pub fn send_datagram(socket: &UdpSocket, data: &[u8], peer: SocketAddr) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match socket.send_to(data, peer) {
            Ok(written) if written == data.len() => return Ok(()),
            Ok(written) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    format!("UDP short send to {peer}: {written}/{} bytes", data.len()),
                ));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) && Instant::now() < deadline =>
            {
                thread::park_timeout(UDP_POLL);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Serve datagrams on an already bound socket, without synthetic wakeup packets.
///
/// # Panics
/// Panics if setup fails or a worker reports an unexpected socket or handler error.
pub fn serve_datagrams(
    name: &str,
    socket: UdpSocket,
    mut handle: impl FnMut(&UdpSocket, &[u8], SocketAddr) -> io::Result<()> + Send + 'static,
) -> SocketWorker {
    socket
        .set_nonblocking(true)
        .expect("nonblocking UDP fixture");
    let local = socket.local_addr().expect("UDP fixture address");
    let (ready, started) = std::sync::mpsc::sync_channel(1);
    let worker = SocketWorker::spawn(name, move |stop| {
        let mut buffer = vec![0; 65_535];
        let mut handled = 0usize;
        ready.send(()).unwrap();
        while !stop.load(Ordering::Acquire) {
            let Some((len, peer)) = poll_datagram(&socket, &mut buffer).unwrap_or_else(|error| {
                panic!("UDP {local} recv_from after {handled} datagrams: {error:?}")
            }) else {
                continue;
            };
            handle(&socket, &buffer[..len], peer).unwrap_or_else(|error| {
                panic!("UDP {local} handling {len} bytes from {peer} after {handled} datagrams: {error:?}")
            });
            handled += 1;
        }
    });
    started
        .recv_timeout(Duration::from_secs(5))
        .expect("UDP fixture did not start");
    worker
}

/// IPv4 loopback echo shared by protocol and runtime tests.
pub struct UdpEchoServer {
    pub port: u16,
    pub hits: Arc<AtomicUsize>,
    _worker: SocketWorker,
}

impl UdpEchoServer {
    /// Start a byte-for-byte echo server.
    ///
    /// # Panics
    /// Panics if the loopback fixture cannot start.
    #[must_use]
    pub fn start() -> Self {
        Self::with_prefix(b"")
    }

    /// Prepend the target identifier to each reply.
    ///
    /// # Panics
    /// Panics if the loopback fixture cannot start.
    #[must_use]
    pub fn with_prefix(prefix: &'static [u8]) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let worker = serve_datagrams("udp-echo", socket, move |socket, data, peer| {
            counter.fetch_add(1, Ordering::AcqRel);
            if prefix.is_empty() {
                send_datagram(socket, data, peer)
            } else {
                let mut reply = Vec::with_capacity(prefix.len() + data.len());
                reply.extend_from_slice(prefix);
                reply.extend_from_slice(data);
                send_datagram(socket, &reply, peer)
            }
        });
        Self {
            port,
            hits,
            _worker: worker,
        }
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.port))
    }
}

/// Loopback TCP endpoint guaranteed not to be listening while this guard stays alive.
///
/// On Windows, keeps an unbound-to-listen `SO_EXCLUSIVEADDRUSE` TCP socket alive so parallel
/// tests cannot steal the port. On Linux and other non-BSD Unix systems, keeps a bound-only
/// `socket2::Socket` alive. On macOS and FreeBSD, connecting to a bound non-listening TCP socket
/// silently drops SYNs instead of returning immediate `ECONNREFUSED`, so this falls back to
/// binding and immediately releasing an ephemeral `TcpListener`.
pub struct ReservedClosedTcpEndpoint {
    addr: SocketAddr,
    #[cfg(windows)]
    _guard: std::net::TcpStream,
    #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
    _guard: socket2::Socket,
}

impl ReservedClosedTcpEndpoint {
    /// Reserves an IPv4 loopback TCP port that refuses connection attempts until dropped.
    ///
    /// # Panics
    /// Panics if the OS refuses to allocate a loopback ephemeral TCP port.
    #[must_use]
    pub fn reserve_loopback_ipv4() -> Self {
        #[cfg(windows)]
        {
            let guard = weneed_network_source::bind_windows_test_tcp_stream(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                true,
            )
            .expect("reserve exclusive Windows closed loopback TCP endpoint");
            let addr = guard.local_addr().expect("reserved closed TCP address");
            Self {
                addr,
                _guard: guard,
            }
        }
        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        {
            let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .expect("bind ephemeral BSD/Darwin loopback TCP listener");
            let addr = listener.local_addr().expect("ephemeral loopback TCP address");
            drop(listener);
            Self { addr }
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "freebsd")))]
        {
            let socket = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )
            .expect("create non-listening loopback TCP reservation socket");
            socket
                .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
                .expect("bind non-listening loopback TCP reservation socket");
            let addr = socket
                .local_addr()
                .expect("reserved closed TCP local_addr")
                .as_socket()
                .expect("IPv4 loopback socket address");
            Self {
                addr,
                _guard: socket,
            }
        }
    }

    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagram_worker_preserves_empty_packets_and_releases_its_port() {
        let server = UdpEchoServer::with_prefix(b"tag:");
        let local = server.addr();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        client.send_to(b"", local).unwrap();
        let mut reply = [0; 16];
        let (len, source) = client.recv_from(&mut reply).unwrap();
        assert_eq!(source, local);
        assert_eq!(&reply[..len], b"tag:");
        assert_eq!(server.hits.load(Ordering::Acquire), 1);
        drop(server);
        drop(UdpSocket::bind(local).expect("fixture still owns its port after shutdown"));
    }

    #[test]
    fn worker_panic_reaches_its_owner_on_drop() {
        let result = std::panic::catch_unwind(|| {
            let worker = SocketWorker::spawn("fixture-failure", |_| panic!("worker error"));
            drop(worker);
        });
        assert_eq!(
            result.unwrap_err().downcast_ref::<&str>(),
            Some(&"worker error")
        );
    }

    #[test]
    fn reserved_closed_tcp_endpoint_refuses_connect_and_blocks_port_theft() {
        let reserved = ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
        let addr = reserved.addr();
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        {
            assert!(
                std::net::TcpListener::bind(addr).is_err(),
                "reserved closed TCP endpoint {addr} must block concurrent rebind while held"
            );
        }
        let err = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .expect_err("connecting to reserved closed TCP endpoint must fail");
        assert_eq!(
            err.kind(),
            io::ErrorKind::ConnectionRefused,
            "expected ConnectionRefused for {addr}, got {err:?}"
        );
        #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
        drop(reserved);
    }
}
