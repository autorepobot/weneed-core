// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Dial, DriverRegistry, ParentPool, Reservation, ResponseReader, Security, SlotKind, plan,
};
use crate::vless_raw_io::RawIo;
use crate::vless_raw_native::{RawTransportDialContext, connect_reality_client_io};
use crate::vless_raw_state::{RawCounters, RawSessionFacts, VlessRawFailure};
use crate::{CancellationToken, PlatformNetwork, RealityServer};
use rustls::ServerConnection;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use weneed_reality_server_runtime::{AcceptedConnection, RealityServerAlpnProfile};
use weneed_stream_transport::reality_client::native_tests::{
    ORDINARY_ROOT, Peer, connector, deadlines, listener, observation_peer, reality_plan,
};

const OBSERVATION_BOUND: Duration = Duration::from_secs(8);
fn frame<W: Write>(stream: &mut W, kind: u8, flags: u8, id: u32, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len()).unwrap();
    let mut header = [0; 9];
    header[..3].copy_from_slice(&length.to_be_bytes()[1..]);
    header[3] = kind;
    header[4] = flags;
    header[5..].copy_from_slice(&id.to_be_bytes());
    stream.write_all(&header)?;
    stream.write_all(payload)
}
fn read_frame<R: Read>(stream: &mut R) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    let mut header = [0; 9];
    stream.read_exact(&mut header)?;
    let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
    if length > 65536 {
        return Err(io::Error::other("finite frame bound exceeded"));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload)?;
    Ok((
        header[3],
        header[4],
        u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff,
        payload,
    ))
}
fn ensure(value: bool, detail: &'static str) -> io::Result<()> {
    if value {
        Ok(())
    } else {
        Err(io::Error::other(detail))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PeerClose {
    NotifyBeforeClientEof,
    NotifyAfterClientEof,
    MissingNotify,
}
#[derive(Debug, Default)]
struct RetirementFacts {
    stage: &'static str,
    socket_local: Option<SocketAddr>,
    socket_peer: Option<SocketAddr>,
    streams: Vec<u32>,
    events: Vec<&'static str>,
    goaway_last: Option<u32>,
    plaintext: usize,
    frames: usize,
}

// Sole owner of the authenticated handoff. No socket clone or additional reader.
struct Wire {
    tls: ServerConnection,
    socket: TcpStream,
    cancellation: CancellationToken,
    deadline: Instant,
}
impl Wire {
    fn check(&self) -> io::Result<()> {
        ensure(!self.cancellation.is_cancelled(), "peer owner cancelled")?;
        ensure(Instant::now() < self.deadline, "peer observation deadline")
    }
    fn receive(&mut self) -> io::Result<Option<bool>> {
        loop {
            self.check()?;
            match self.tls.read_tls(&mut self.socket) {
                Ok(0) => return Ok(None),
                Ok(_) => {
                    let state = self.tls.process_new_packets().map_err(io::Error::other)?;
                    return Ok(Some(state.peer_has_closed()));
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
    }
}
impl Read for Wire {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        loop {
            self.check()?;
            match self.tls.reader().read(output) {
                Ok(n) => return Ok(n),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(error) => return Err(error),
            }
            match self.receive()? {
                Some(false) => (),
                Some(true) => {
                    return Err(io::Error::other(
                        "premature TLS close_notify with sibling open",
                    ));
                }
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
    }
}
impl Write for Wire {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.tls.writer().write(input)
    }
    fn flush(&mut self) -> io::Result<()> {
        while self.tls.wants_write() {
            self.check()?;
            match self.tls.write_tls(&mut self.socket) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => (),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        self.socket.flush()
    }
}
fn next(wire: &mut Wire, facts: &mut RetirementFacts) -> io::Result<(u8, u8, u32, Vec<u8>)> {
    ensure(facts.frames < 32, "finite peer frame bound")?;
    let value = read_frame(wire)?;
    facts.frames += 1;
    facts.plaintext += 9 + value.3.len();
    ensure(facts.plaintext <= 65_536, "finite peer plaintext bound")?;
    Ok(value)
}
fn control(wire: &mut Wire, kind: u8, flags: u8, id: u32, payload: &[u8]) -> io::Result<()> {
    match kind {
        4 if id == 0 && flags == 0 => {
            frame(wire, 4, 1, 0, &[])?;
            wire.flush()
        }
        _ if (kind == 4 && id == 0 && flags == 1 && payload.is_empty())
            || (kind == 8 && payload.len() == 4) =>
        {
            Ok(())
        }
        _ => Err(io::Error::other("unexpected frame while sibling is open")),
    }
}

fn peer_siblings(
    wire: &mut Wire,
    facts: &mut RetirementFacts,
    retired: &mpsc::Receiver<()>,
) -> io::Result<()> {
    let mut preface = [0; 24];
    wire.read_exact(&mut preface)?;
    ensure(
        &preface == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "missing actual H2 preface",
    )?;
    facts.plaintext = preface.len();
    frame(wire, 4, 0, 0, &[])?;
    wire.flush()?;
    while facts.streams.len() < 2 {
        let (kind, flags, id, payload) = next(wire, facts)?;
        if kind == 1 && id > 0 && id % 2 == 1 && flags & 5 == 5 {
            ensure(!facts.streams.contains(&id), "duplicate sibling stream")?;
            facts.streams.push(id);
            frame(wire, 1, 4, id, &[0x88])?;
            let first = facts.streams.len() == 1;
            frame(
                wire,
                0,
                u8::from(first),
                id,
                if first { b"A-complete" } else { b"B-prefix" },
            )?;
            wire.flush()?;
        } else {
            control(wire, kind, flags, id, &payload)?;
        }
    }
    retired
        .recv_timeout(wire.deadline.saturating_duration_since(Instant::now()))
        .map_err(io::Error::other)?;
    facts.events.push("pool_command_owner_dropped");
    // Actual peer PING/ACK gives the original connection driver work while
    // B is still open. This is not a synthetic GOAWAY or a payload release
    // contingent on local request completion: B is deliberately unfinished.
    frame(wire, 6, 0, 0, b"retire01")?;
    wire.flush()?;
    loop {
        let (kind, flags, id, payload) = next(wire, facts)?;
        if kind == 6 && flags == 1 && id == 0 && payload == b"retire01" {
            break;
        }
        control(wire, kind, flags, id, &payload)?;
    }
    facts.events.push("sibling_open_ping_ack_without_goaway");
    frame(wire, 0, 1, facts.streams[1], b"B-tail")?;
    wire.flush()?;
    facts.events.push("sibling_tail_flushed");

    Ok(())
}

fn parse_available(
    wire: &mut Wire,
    facts: &mut RetirementFacts,
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    while buffer.len() >= 9 {
        let length = u32::from_be_bytes([0, buffer[0], buffer[1], buffer[2]]) as usize;
        ensure(length <= 65_536, "finite peer frame bound")?;
        if buffer.len() < 9 + length {
            break;
        }
        ensure(facts.frames < 32, "frame overflow")?;
        facts.frames += 1;
        let kind = buffer[3];
        let flags = buffer[4];
        let id = u32::from_be_bytes(buffer[5..9].try_into().unwrap()) & 0x7fff_ffff;
        let payload = &buffer[9..9 + length];
        if kind == 7 {
            ensure(
                id == 0 && flags == 0 && payload.len() >= 8 && facts.goaway_last.is_none(),
                "invalid or repeated GOAWAY",
            )?;
            let last = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
            let error = u32::from_be_bytes(payload[4..8].try_into().unwrap());
            // No server-initiated streams exist. Client request IDs are
            // not the meaning of a client GOAWAY last-stream-id.
            ensure(last == 0 && error == 0, "GOAWAY last-stream/error differs")?;
            facts.goaway_last = Some(last);
            facts.events.push("client_goaway_decrypted");
        } else {
            control(wire, kind, flags, id, payload)?;
        }
        drop(buffer.drain(..9 + length));
    }

    Ok(())
}

fn tcp_eof(wire: &mut Wire, facts: &mut RetirementFacts) -> io::Result<()> {
    // Rustls read_tls itself returns 0 after close_notify without
    // consulting the socket. Only this same owner's raw TCP read
    // can establish FIN; reset/aborted errors remain failures.
    loop {
        wire.check()?;
        match wire.socket.read(&mut [0; 1]) {
            Ok(0) => {
                facts.events.push("client_tcp_eof");
                return Ok(());
            }
            Ok(_) => {
                return Err(io::Error::other("transport bytes after TLS close_notify"));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
}

fn peer_closing(wire: &mut Wire, facts: &mut RetirementFacts, close: PeerClose) -> io::Result<()> {
    // Parse all plaintext from each original TLS processing step before
    // evaluating its IoState close flag. Application records preceding an
    // alert may be returned together in one transport read.
    let mut buffer = Vec::new();
    loop {
        let state = wire.receive()?;
        let mut bytes = [0; 4096];
        loop {
            match wire.tls.reader().read(&mut bytes) {
                Ok(0) => break,
                Ok(n) => {
                    facts.plaintext += n;
                    ensure(facts.plaintext <= 65_536, "finite peer plaintext bound")?;
                    buffer.extend_from_slice(&bytes[..n]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error),
            }
        }
        parse_available(wire, facts, &mut buffer)?;
        if state == Some(true) {
            ensure(
                facts.goaway_last.is_some() && buffer.is_empty(),
                "notify before complete GOAWAY",
            )?;
            facts.events.push("client_tls_close_notify");
            if close == PeerClose::NotifyBeforeClientEof {
                peer_notify_and_shutdown(wire, facts)?;
            }
            facts.stage = "client_tcp_eof_read";
            tcp_eof(wire, facts)?;
            if close == PeerClose::NotifyAfterClientEof {
                // Same authenticated owner; the client's actual TCP EOF is
                // the trigger. No controller release, sleep or new deadline.
                peer_notify_and_shutdown(wire, facts)?;
            }
            // MissingNotify deliberately retains the old passive-drop peer.
            return Ok(());
        }
        ensure(
            state.is_some(),
            "transport EOF without authenticated close_notify",
        )?;
    }
}

fn peer_notify_and_shutdown(wire: &mut Wire, facts: &mut RetirementFacts) -> io::Result<()> {
    facts.stage = "peer_reply_notify_flush";
    wire.tls.send_close_notify();
    wire.flush()?;
    facts.events.push("peer_tls_close_notify_flushed");
    facts.stage = "peer_shutdown_write";
    wire.socket.shutdown(Shutdown::Write)?;
    facts.events.push("peer_tcp_write_shutdown");
    Ok(())
}
fn retirement_peer(
    mut server: RealityServer,
    retired: mpsc::Receiver<()>,
    close: PeerClose,
) -> Peer<(RetirementFacts, io::Result<()>)> {
    Peer::spawn(move |cancel| {
        let mut facts = RetirementFacts::default();
        let result = (|| -> io::Result<()> {
            let deadline = Instant::now() + OBSERVATION_BOUND;
            let pending = server.accept(cancel.clone()).map_err(io::Error::other)?;
            let AcceptedConnection::Authenticated(session) =
                pending.handshake().map_err(io::Error::other)?
            else {
                return Err(io::Error::other("expected authenticated Reality handoff"));
            };
            let handoff = (*session)
                .with_cancellation_poll(cancel, Duration::from_millis(20))?
                .into_relay_handoff()
                .map_err(io::Error::other)?;
            let (tls, socket, cancellation, poll) = handoff.into_parts();
            socket.set_read_timeout(Some(poll))?;
            socket.set_write_timeout(Some(poll))?;
            facts.socket_local = Some(socket.local_addr()?);
            facts.socket_peer = Some(socket.peer_addr()?);
            let mut wire = Wire {
                tls,
                socket,
                cancellation,
                deadline,
            };

            peer_siblings(&mut wire, &mut facts, &retired)?;
            peer_closing(&mut wire, &mut facts, close)
        })();
        (facts, result)
    })
}
async fn open_get(
    pool: &ParentPool,
    tasks: &DriverRegistry,
    dial: &Dial<'_>,
    label: &str,
    connect: impl std::future::Future<Output = Result<RawIo, VlessRawFailure>>,
) -> io::Result<(Reservation, ResponseReader)> {
    let mut slot = pool
        .reserve(tasks, dial, SlotKind::Fixed, connect)
        .await
        .map_err(io::Error::other)?;
    let req = http::Request::get(format!("https://www.microsoft.com/native-retire/{label}"))
        .version(http::Version::HTTP_2)
        .body(())
        .unwrap();
    let (future, _) = slot
        .submit(req, true, dial.deadline, dial.cancel)
        .await
        .map_err(io::Error::other)?;
    Ok((slot, ResponseReader::new(future)))
}

#[allow(
    clippy::too_many_lines,
    reason = "retirement fixture verifies sibling reuse, budget release, peer close, and driver accounting in causal order"
)]
async fn run_retirement(close: PeerClose) -> io::Result<()> {
    let (target_listener, target_address) = listener();
    let target = observation_peer(target_listener, false);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_plan(target_address, false),
        target_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::H2,
    )
    .map_err(io::Error::other)?;
    let address = server.local_addr().map_err(io::Error::other)?;
    let key = server.public_key();
    let (retired, wait) = mpsc::sync_channel(1);
    let peer = retirement_peer(server, wait, close);
    let platform = PlatformNetwork::default();
    let connector = connector(key, None, deadlines(), platform.clone(), ORDINARY_ROOT);
    let counters = Arc::new(RawCounters::default());
    let session = Arc::new(RawSessionFacts::new());
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + OBSERVATION_BOUND;
    let physical = connect_reality_client_io(
        &connector,
        address,
        None,
        RawTransportDialContext {
            platform: &platform,
            scope: None,
            deadline,
            cancel: &cancel,
            facts: &session,
            counters: &counters,
        },
    )
    .await
    .map_err(io::Error::other)?;
    assert_eq!(physical.negotiated_alpn(), Some(b"h2".as_slice()));
    let local = physical.tcp_stream_ref().unwrap().local_addr()?;
    let mut pool = plan(1, 4).pool;
    pool.security = Security::Reality;
    let budget = Arc::clone(pool.budget.as_ref().unwrap());
    let tasks = DriverRegistry::new();
    let dial = Dial {
        server: address,
        scope: None,
        deadline,
        cancel: &cancel,
    };
    let (slot_a, mut a) = open_get(&pool, &tasks, &dial, "a", async { Ok(physical) }).await?;
    let (slot_b, mut b) = open_get(&pool, &tasks, &dial, "b", async {
        panic!("sibling redialed")
    })
    .await?;
    let mut bytes = Vec::new();
    a.read_to_end(&mut bytes).await?;
    assert_eq!(&bytes, b"A-complete");
    drop((a, slot_a));
    let mut prefix = [0; 8];
    b.read_exact(&mut prefix).await?;
    assert_eq!(&prefix, b"B-prefix");
    drop(pool);
    assert_eq!(budget.occupied(), 1);
    retired.send(()).map_err(io::Error::other)?;
    bytes.clear();
    b.read_to_end(&mut bytes).await?;
    assert_eq!(&bytes, b"B-tail");
    drop((b, slot_b));
    let (observed, outcome) = tokio::task::spawn_blocking(move || peer.join())
        .await
        .unwrap();
    outcome?;
    tokio::time::timeout_at(deadline.into(), async {
        while budget.occupied() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(tasks.shutdown(OBSERVATION_BOUND).await);
    let report = tasks.snapshot();
    assert_eq!(
        (report.started, report.joined, report.failed),
        (1, 1, false)
    );
    assert_eq!(
        report.h2_driver_failures,
        usize::from(close == PeerClose::MissingNotify)
    );
    assert_eq!(observed.socket_local, Some(address));
    assert_eq!(observed.socket_peer, Some(local));
    assert_eq!(observed.streams, [1, 3]);
    assert_eq!(observed.goaway_last, Some(0));
    let mut expected = vec![
        "pool_command_owner_dropped",
        "sibling_open_ping_ack_without_goaway",
        "sibling_tail_flushed",
        "client_goaway_decrypted",
        "client_tls_close_notify",
    ];
    if close == PeerClose::NotifyBeforeClientEof {
        expected.extend(["peer_tls_close_notify_flushed", "peer_tcp_write_shutdown"]);
    }
    expected.push("client_tcp_eof");
    if close == PeerClose::NotifyAfterClientEof {
        expected.extend(["peer_tls_close_notify_flushed", "peer_tcp_write_shutdown"]);
    }
    assert_eq!(observed.events, expected);
    assert_eq!(platform.report().sockets_created(), 1);
    assert_eq!(platform.report().connects_completed(), 1);
    assert!(!cancel.is_cancelled());
    tokio::task::spawn_blocking(move || target.join())
        .await
        .unwrap()?;
    drop(TcpListener::bind(address)?);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn natural_h2_retirement_drains_the_sibling_then_waits_for_the_original_reality_peer() {
    for close in [
        PeerClose::NotifyAfterClientEof,
        PeerClose::NotifyBeforeClientEof,
        PeerClose::MissingNotify,
    ] {
        tokio::time::timeout(Duration::from_secs(12), run_retirement(close))
            .await
            .unwrap_or_else(|_| panic!("H2 retirement stalled for {close:?}"))
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reality_stream_reports_the_actual_tcp_winner_after_refusal() -> io::Result<()> {
    use crate::vless_raw_native::StreamSecurity;
    use weneed_platform_net::test_support::ReservedClosedTcpEndpoint;

    let (listener, destination) = listener();
    let target = observation_peer(listener, false);
    let mut server = RealityServer::bind_with_alpn_profile(
        &reality_plan(destination, false),
        destination,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::H2,
    )
    .map_err(io::Error::other)?;
    let address = server.local_addr().map_err(io::Error::other)?;
    let key = server.public_key();
    let (release, finish) = mpsc::sync_channel(1);
    let peer = Peer::spawn(move |cancel| -> io::Result<SocketAddr> {
        let pending = server.accept(cancel.clone()).map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(session) =
            pending.handshake().map_err(io::Error::other)?
        else {
            return Err(io::Error::other("expected authenticated secondary peer"));
        };
        let handoff = (*session)
            .with_cancellation_poll(cancel, Duration::from_millis(20))?
            .into_relay_handoff()
            .map_err(io::Error::other)?;
        let (_, socket, _, _) = handoff.into_parts();
        finish
            .recv_timeout(Duration::from_secs(30))
            .map_err(io::Error::other)?;
        socket.local_addr()
    });
    let platform = PlatformNetwork::default();
    let security = StreamSecurity::Reality(Arc::new(connector(
        key,
        None,
        deadlines(),
        platform.clone(),
        ORDINARY_ROOT,
    )));
    let refused = ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
    let (stream, winner) = security
        .connect_candidates(
            crate::PlatformNetworkPurpose::VlessRawTcp,
            &[(refused.addr(), None), (address, None)],
            RawTransportDialContext {
                platform: &platform,
                scope: None,
                deadline: Instant::now() + Duration::from_secs(30),
                cancel: &CancellationToken::new(),
                facts: &Arc::new(RawSessionFacts::new()),
                counters: &Arc::new(RawCounters::default()),
            },
        )
        .await
        .map_err(io::Error::other)?;
    assert_eq!(stream.negotiated_alpn(), Some(b"h2".as_slice()));
    assert_eq!(winner, address);
    assert_ne!(winner, refused.addr());
    release.send(()).map_err(io::Error::other)?;
    drop(stream);
    let (remote, observed) =
        tokio::task::spawn_blocking(move || (peer.join(), target.join())).await?;
    assert_eq!(remote?, winner);
    observed?;
    Ok(())
}
