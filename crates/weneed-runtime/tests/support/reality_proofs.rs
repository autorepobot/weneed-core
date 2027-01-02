// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded loopback peers for proof verification, independent of deadline tests.

use super::{large_observation_server_config, server_config};
use rustls::{ServerConfig, ServerConnection};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};
use weneed_platform_net::test_support::SocketWorker;
use weneed_reality_server_flight::CancellationToken;

pub(super) const BOUND: Duration = Duration::from_secs(15);

pub(super) fn bound_io(socket: &TcpStream) {
    socket
        .set_read_timeout(Some(BOUND))
        .expect("set fixture read limit");
    socket
        .set_write_timeout(Some(BOUND))
        .expect("set fixture write limit");
}

pub(super) struct Observations {
    worker: SocketWorker<usize>,
    expected: usize,
}

impl Observations {
    pub(super) fn large(listener: TcpListener, count: usize) -> Self {
        Self::start(listener, count, large_observation_server_config(), true)
    }

    pub(super) fn ordinary(listener: TcpListener) -> Self {
        Self::start(
            listener,
            1,
            server_config(&[&rustls::version::TLS13]),
            false,
        )
    }

    fn start(
        listener: TcpListener,
        expected: usize,
        config: Arc<ServerConfig>,
        allow_reset: bool,
    ) -> Self {
        // Prepare the target before any client deadline starts. Awaiting the close
        // of one socket must not prevent another connection from being observed.
        listener
            .set_nonblocking(true)
            .expect("set observation accept mode");
        let worker = SocketWorker::spawn("proof-observer", move |stop| {
            thread::scope(|scope| {
                let mut accepted = 0;
                let mut deadline = Instant::now() + BOUND;
                while accepted < expected && !stop.load(Ordering::Acquire) {
                    assert!(
                        Instant::now() < deadline,
                        "accepted {accepted} of {expected} observations"
                    );
                    match listener.accept() {
                        Ok((socket, _)) => {
                            socket
                                .set_nonblocking(false)
                                .expect("set observation stream mode");
                            let cfg = Arc::clone(&config);
                            scope.spawn(move || observe(socket, cfg, allow_reset));
                            accepted += 1;
                            deadline = Instant::now() + BOUND;
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::park_timeout(Duration::from_millis(1));
                        }
                        Err(error) => panic!("observation accept failed: {error}"),
                    }
                }
                accepted
            })
        });
        Self { worker, expected }
    }

    pub(super) fn finish(self) {
        let count = self.worker.finish().expect("join observation workers");
        assert_eq!(count, self.expected, "missing observation connection");
    }
}

fn observe(mut socket: TcpStream, config: Arc<ServerConfig>, allow_reset: bool) {
    bound_io(&socket);
    let mut server = ServerConnection::new(config).expect("observation TLS server");
    while !server.wants_write() {
        assert_ne!(server.read_tls(&mut socket).expect("read ClientHello"), 0);
        server.process_new_packets().expect("process ClientHello");
    }
    while server.wants_write() {
        assert_ne!(
            server.write_tls(&mut socket).expect("send server flight"),
            0
        );
    }
    socket.flush().expect("flush server flight");
    let mut end = [0u8; 1];
    match socket.read(&mut end) {
        Ok(0) => {}
        Err(error) if allow_reset && error.kind() == io::ErrorKind::ConnectionReset => {}
        other => panic!("unexpected observation target close: {other:?}"),
    }
}

struct StopOnDrop(CancellationToken);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Keep the listener owned on assertion failures. The guard cancels a pending
/// accept before the scope joins its worker if the client unwinds.
pub(super) fn with_server<R: Send>(
    serve: impl FnOnce(CancellationToken) -> R + Send,
    exercise: impl FnOnce(&CancellationToken),
) -> R {
    thread::scope(|scope| {
        let stop = StopOnDrop(CancellationToken::new());
        let token = stop.0.clone();
        let server = scope.spawn(move || serve(token));
        exercise(&stop.0);
        server.join().expect("join proof server")
    })
}
