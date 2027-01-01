// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause
#![cfg(windows)]
#![forbid(unsafe_code)]

//! Windows AFD must keep the opposite interest if it is still pending,
//! without restoring one that was already delivered to the application.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use mio::net::{TcpStream as MioTcp, UdpSocket as MioUdp};
use mio::{Events, Interest, Poll, Token};

#[path = "windows_socket_readiness/callbacks.rs"]
mod callbacks;

const BOUND: Duration = Duration::from_secs(30);
const BOTH: Interest = Interest::READABLE.add(Interest::WRITABLE);
const LOCAL: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const REGISTERED: Token = Token(41);
const UPDATED: Token = Token(77);

fn would_block<T>(outcome: io::Result<T>) -> io::Result<()> {
    match outcome {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(io::Error::other("expected an actual nonblocking I/O miss")),
    }
}

// Wait for a *positive* event caused by the peer, not for a short timer
// proving the absence of an event. Neither peer shuts down during this check.
fn require_direction(poll: &mut Poll, token: Token, expected: Interest) -> io::Result<()> {
    let mut events = Events::with_capacity(8);
    let deadline = Instant::now() + BOUND;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no {expected:?} for {token:?}"),
            ));
        }
        match poll.poll(&mut events, Some(remaining)) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        }
        for event in &events {
            assert_eq!(event.token(), token);
            assert!(!event.is_error(), "unexpected socket error: {event:?}");
            assert_eq!(event.is_readable(), expected.is_readable(), "{event:?}");
            assert_eq!(event.is_writable(), expected.is_writable(), "{event:?}");
        }
        if !events.is_empty() {
            return Ok(());
        }
    }
}

fn datagram_pair() -> io::Result<(UdpSocket, UdpSocket)> {
    let app = UdpSocket::bind(LOCAL)?;
    let peer = UdpSocket::bind(LOCAL)?;
    app.connect(peer.local_addr()?)?;
    peer.connect(app.local_addr()?)?;
    app.set_nonblocking(true)?;
    peer.set_read_timeout(Some(BOUND))?;
    peer.set_write_timeout(Some(BOUND))?;
    Ok((app, peer))
}

fn stream_pair() -> io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind(LOCAL)?;
    let app = TcpStream::connect_timeout(&listener.local_addr()?, BOUND)?;
    let (peer, _) = listener.accept()?;
    app.set_nonblocking(true)?;
    peer.set_read_timeout(Some(BOUND))?;
    peer.set_write_timeout(Some(BOUND))?;
    Ok((app, peer))
}

#[test]
fn blocked_udp_receives_preserve_only_undelivered_write_interest() -> io::Result<()> {
    let (raw, peer) = datagram_pair()?;
    let mut app = MioUdp::from_std(raw.try_clone()?);
    let mut poll = Poll::new()?;
    let mut buf = [0; 8];
    poll.registry().register(&mut app, REGISTERED, BOTH)?;
    would_block(app.recv(&mut buf))?;
    require_direction(&mut poll, REGISTERED, Interest::WRITABLE)?;

    for tag in 0_u8..5 {
        let miss = match tag {
            0 => app.recv(&mut buf),
            1 => app.recv_from(&mut buf).map(|packet| packet.0),
            2 => app.peek(&mut buf),
            3 => app.peek_from(&mut buf).map(|packet| packet.0),
            _ => app.try_io_with_interest(Interest::READABLE, || raw.recv(&mut buf)),
        };
        would_block(miss)?;
        assert_eq!(peer.send(&[tag])?, 1);
        require_direction(&mut poll, REGISTERED, Interest::READABLE)?;
        assert_eq!(app.peek_from(&mut buf)?, (1, peer.local_addr()?));
        assert_eq!(app.recv(&mut buf)?, 1);
        assert_eq!(buf[0], tag);
    }

    // An unlabelled callback retains Mio's full re-registration behavior.
    would_block(app.try_io(|| raw.recv(&mut buf)))?;
    require_direction(&mut poll, REGISTERED, Interest::WRITABLE)?;
    poll.registry()
        .reregister(&mut app, UPDATED, Interest::READABLE)?;
    would_block(app.recv(&mut buf))?;
    assert_eq!(peer.send(&[])?, 0);
    require_direction(&mut poll, UPDATED, Interest::READABLE)?;
    assert_eq!(app.recv(&mut buf)?, 0);
    poll.registry().deregister(&mut app)
}

#[test]
fn blocked_tcp_write_keeps_unread_bytes_without_a_duplicate_read_edge() -> io::Result<()> {
    let (mut raw, mut peer) = stream_pair()?;
    socket2::SockRef::from(&raw).set_send_buffer_size(16 * 1024)?;
    let mut app = MioTcp::from_std(raw.try_clone()?);
    let mut poll = Poll::new()?;
    poll.registry().register(&mut app, REGISTERED, BOTH)?;
    require_direction(&mut poll, REGISTERED, Interest::WRITABLE)?;
    peer.write_all(b"r")?;
    require_direction(&mut poll, REGISTERED, Interest::READABLE)?;

    let block = [0x45; 4096];
    let mut sent = 0;
    let deadline = Instant::now() + BOUND;
    loop {
        if sent >= 64 * 1024 * 1024 || Instant::now() >= deadline {
            return Err(io::Error::other(
                "TCP send buffer never reached backpressure",
            ));
        }
        match app.try_io_with_interest(Interest::WRITABLE, || raw.write(&block)) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => sent += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    assert!(sent > 0);
    let mut received = [0; 4096];
    while sent > 0 {
        let len = received.len().min(sent);
        peer.read_exact(&mut received[..len])?;
        assert_eq!(received[..len], block[..len]);
        sent -= len;
    }
    require_direction(&mut poll, REGISTERED, Interest::WRITABLE)?;
    app.read_exact(&mut received[..1])?;
    assert_eq!(received[0], b'r');
    poll.registry().deregister(&mut app)
}
