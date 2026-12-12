// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observe genuine socket `WouldBlock` through the product Windows adapter.

use super::*;
use crate::socks_frontend_io::FrontendSocket;
use std::net::{Shutdown, TcpListener};
use std::sync::mpsc;
use std::thread;

const FIXTURE: Duration = Duration::from_secs(4);

struct CountedSocket {
    socket: TcpStream,
    first_would_block: Option<mpsc::SyncSender<()>>,
    read_would_blocks: usize,
    waits: usize,
    max_requested_wait: Duration,
    zero_wait_seen: bool,
    modes: [bool; 2],
    mode_calls: usize,
}

impl HandshakeIo for CountedSocket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let result = Read::read(&mut self.socket, buffer);
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
        {
            self.read_would_blocks += 1;
            if let Some(sender) = self.first_would_block.take() {
                // Capacity one, one producer event; this never waits for the peer.
                let _ = sender.try_send(());
            }
        }
        result
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        Write::write(&mut self.socket, bytes)
    }

    fn set_read_timeout(&mut self, duration: Option<Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(duration)
    }

    fn set_write_timeout(&mut self, duration: Option<Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(duration)
    }

    fn wait_slice(&mut self, duration: Duration) {
        self.waits += 1;
        self.max_requested_wait = self.max_requested_wait.max(duration);
        self.zero_wait_seen |= duration.is_zero();
        thread::sleep(duration);
    }
}

impl FrontendSocket for CountedSocket {
    fn set_nonblocking(&mut self, enabled: bool) -> io::Result<()> {
        self.socket.set_nonblocking(enabled)?;
        if let Some(slot) = self.modes.get_mut(self.mode_calls) {
            *slot = enabled;
        }
        self.mode_calls += 1;
        Ok(())
    }

    fn shutdown_both(&mut self) -> io::Result<()> {
        self.socket.shutdown(Shutdown::Both)
    }
}

struct Peer {
    socket: TcpStream,
    cancellation: CancellationToken,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.cancellation.cancel();
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}

#[derive(Debug)]
struct Returned {
    handshake: Result<u16, SocksHandshakeIoError>,
    actual_read_would_blocks: usize,
    waits: usize,
    max_requested_wait: Duration,
    zero_wait_seen: bool,
    modes: [bool; 2],
    mode_calls: usize,
    timeouts_cleared: bool,
}

#[test]
#[ignore = "Real Windows nonblocking read WouldBlock, peer progress and original caller cancellation"]
fn windows_real_wouldblock_waits_then_parses_or_cancels() -> io::Result<()> {
    for cancel in [false, true] {
        run_case(cancel)?;
    }
    Ok(())
}

fn run_case(cancel: bool) -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let client = TcpStream::connect_timeout(&listener.local_addr()?, FIXTURE)?;
    listener.set_nonblocking(true)?;
    let accept_deadline = Instant::now() + FIXTURE;
    let (server, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= accept_deadline {
                    return Err(io::Error::other("fixture accept expired"));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(error) => return Err(error),
        }
    };
    drop(listener);
    let admitted = Instant::now();
    server.set_nonblocking(false)?;
    let cancellation = CancellationToken::new();
    let mut peer = Peer {
        socket: client,
        cancellation: cancellation.clone(),
    };
    peer.socket.set_read_timeout(Some(FIXTURE))?;
    peer.socket.set_write_timeout(Some(FIXTURE))?;
    let (first, observed_first) = mpsc::sync_channel(1);
    let (finished, observed_finished) = mpsc::sync_channel(1);
    let worker = thread::Builder::new()
        .name("windows-real-wouldblock".to_owned())
        .spawn(move || {
            let result = run_server(server, admitted, &cancellation, first);
            let _ = finished.try_send(());
            result
        })?;
    let peer_result = (|| -> io::Result<()> {
        observed_first
            .recv_timeout(FIXTURE)
            .map_err(io::Error::other)?;
        if cancel {
            peer.cancellation.cancel();
        } else {
            peer.socket
                .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80])?;
            let mut method = [0_u8; 2];
            peer.socket.read_exact(&mut method)?;
            if method != [5, 0] {
                return Err(io::Error::other("method reply differs"));
            }
        }
        observed_finished
            .recv_timeout(FIXTURE)
            .map_err(io::Error::other)
    })();
    // Every recoverable fixture error retires the same peer/token before join.
    drop(peer);
    let returned = worker
        .join()
        .map_err(|_| io::Error::other("probe worker panicked"))?;
    eprintln!(
        "WINDOWS_REAL_WOULDBLOCK cancel={cancel} peer={peer_result:?} worker={returned:?} total_ms=30000 poll_ms=1 fixture_ms=4000"
    );
    peer_result?;
    let returned = returned?;
    if returned.actual_read_would_blocks == 0
        || !returned.timeouts_cleared
        || returned.modes != [true, false]
        || returned.mode_calls != 2
    {
        return Err(io::Error::other(
            "missing actual WouldBlock or mode-control witness",
        ));
    }
    if returned.zero_wait_seen || returned.max_requested_wait > Duration::from_millis(1) {
        return Err(io::Error::other(
            "software wait exceeded original poll slice",
        ));
    }
    if cancel {
        if returned.handshake != Err(SocksHandshakeIoError::Cancelled) {
            return Err(io::Error::other(
                "original caller cancellation was not preserved",
            ));
        }
        // The peer may publish cancellation before the driver starts its wait.
    } else if returned.handshake != Ok(80) || returned.waits == 0 {
        return Err(io::Error::other(
            "real WouldBlock did not wait and complete parsing",
        ));
    }
    Ok(())
}

fn run_server(
    server: TcpStream,
    admitted: Instant,
    cancellation: &CancellationToken,
    first: mpsc::SyncSender<()>,
) -> io::Result<Returned> {
    let config = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{
                "tag":"socks-in",
                "protocol":"socks",
                "listen":{"address":"127.0.0.1","port":1080},
                "settings":{"versions":["5"],"udpRelay":false}
            }],
            "outbound":[{"tag":"direct","protocol":"direct"}],
            "route":{"final":"direct"}
        }"#,
    )
    .map_err(io::Error::other)?;
    let inbound = &config.inbounds()[0];
    let mut socket = CountedSocket {
        socket: server,
        first_would_block: Some(first),
        read_would_blocks: 0,
        waits: 0,
        max_requested_wait: Duration::ZERO,
        zero_wait_seen: false,
        modes: [false; 2],
        mode_calls: 0,
    };
    let deadline = admitted + Duration::from_secs(30);
    let handshake = drive_windows_frontend_handshake(
        &mut socket,
        inbound.socks().expect("fixed SOCKS fixture"),
        deadline,
        Duration::from_millis(1),
        cancellation,
        &mut SystemHandshakeClock,
        None,
    )
    .map(|pending| pending.port());
    let timeouts_cleared =
        socket.socket.read_timeout()?.is_none() && socket.socket.write_timeout()?.is_none();
    Ok(Returned {
        handshake,
        actual_read_would_blocks: socket.read_would_blocks,
        waits: socket.waits,
        max_requested_wait: socket.max_requested_wait,
        zero_wait_seen: socket.zero_wait_seen,
        modes: socket.modes,
        mode_calls: socket.mode_calls,
        timeouts_cleared,
    })
}
