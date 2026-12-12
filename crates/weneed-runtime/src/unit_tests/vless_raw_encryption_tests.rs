// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core/SOCKS with the VLESS Encryption body through the raw client:
//! resumable async handshake driver + `EncryptedVlessStream` over the in-memory
//! facade (A01 freeze). Peer fixtures use the production VLESS inbound codec
//! with real decryption (plaintext, split record-state relay) and the
//! production `relay_encrypted_tcp` over Reality.
use crate::*;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AcceptedConnection, RealityServerAlpnProfile};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::client::WebPkiServerVerifier;
use rustls::RootCertStore;
use weneed_config_adapter::{RealityPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const BOUND: Duration = Duration::from_secs(15);
/// Apparatus-registered fixture keypair (local controlled peer only).
const ENC_SECRET: [u8; 32] = [0x42; 32];

fn base64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from((first & 3) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from((second & 15) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}
fn enc_public() -> String {
    base64url(&weneed_vless_encryption::x25519_public_key(&ENC_SECRET).unwrap())
}
fn enc_secret() -> String {
    base64url(&ENC_SECRET)
}
fn client_encryption_value() -> serde_json::Value {
    serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "random",
        "rtt": "0rtt",
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
        "publicKeys": [enc_public()]
    })
}
fn server_decryption_value() -> serde_json::Value {
    serde_json::json!({
        "scheme": "mlkem768x25519plus",
        "mode": "random",
        "ticketSecs": {"min": 60, "max": 60},
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
        "privateKeys": [enc_secret()]
    })
}

struct NoLocalDns;
impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("raw domain forwarding must not call local resolver");
    }
}
fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15)).unwrap()
}
fn config_value(socks: SocketAddr, server: SocketAddr) -> serde_json::Value {
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {"address": socks.ip().to_string(), "port": socks.port()},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "raw",
            "protocol": "vless",
            "server": {"address": server.ip().to_string(), "port": server.port()},
            "settings": {"uuid": UUID, "encryption": client_encryption_value()},
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "route": {"rules": [], "final": "raw"}
    })
}
fn start(server: SocketAddr) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let addr = reservation.local_addr().unwrap();
    let plan = parse_native_config_json(&config_value(addr, server).to_string()).unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    assert_eq!(prepared.control().native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}
fn bounded(socket: &TcpStream) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}
fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + BOUND;
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                bounded(&s);
                return s;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "fixture accept deadline");
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("fixture accept: {e}"),
        }
    }
}

/// Production VLESS inbound with real decryption (server handshake inside).
fn encryption_inbound() -> VlessInboundRuntime {
    let value = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "peer",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 1},
            "settings": {"users": [{"uuid": UUID}], "decryption": server_decryption_value()},
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"rules": [], "final": "direct"}
    });
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap()
}

/// Plaintext encryption peer: production inbound codec, then a two-thread
/// relay over the direction-split encrypted record state (C1/C2 preserved).
fn encryption_peer(
    listener: TcpListener,
    target: SocketAddr,
) -> thread::JoinHandle<(u64, u64)> {
    thread::spawn(move || {
        let accepted = encryption_inbound().accept(accept(&listener)).unwrap();
        assert_eq!(
            accepted.request().destination().unwrap().port,
            target.port()
        );
        assert_eq!(accepted.body_mode(), VlessBodyMode::Plain);
        let VlessTransport::Encrypted(stream) = accepted.send_response().unwrap().into_inner()
        else {
            panic!("expected encrypted transport");
        };
        let mut target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        // Split the record state per direction over cloned socket handles.
        let (mut enc_read, mut enc_write, ()) = stream
            .try_split_with(|s| {
                let cloned = s.try_clone()?;
                Ok::<_, std::io::Error>((cloned, s, ()))
            })
            .unwrap();
        let mut target_read = target_stream.try_clone().unwrap();
        thread::scope(|scope| {
            let down = scope.spawn(move || {
                let n = std::io::copy(&mut target_read, &mut enc_write).unwrap();
                enc_write.flush().unwrap();
                enc_write.get_mut().shutdown(Shutdown::Write).unwrap();
                n
            });
            let up = std::io::copy(&mut enc_read, &mut target_stream).unwrap();
            target_stream.shutdown(Shutdown::Write).unwrap();
            (up, down.join().unwrap())
        })
    })
}

fn socks(core: &CoreInstance, target: SocketAddr, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}
fn close(core: CoreInstance, expected: usize) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    let deadline = Instant::now() + BOUND;
    loop {
        let s = control.native_raw_socks_snapshot().unwrap();
        if s.tasks_joined == expected {
            break;
        }
        assert!(Instant::now() < deadline, "frontend did not join: {s:?}");
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert!(!raw.shutdown_bound_exceeded);
    assert_eq!(raw.snapshot.reports_completed, expected);
    assert_eq!(raw.snapshot.worker_threads, 0);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    assert_eq!(
        control
            .native_raw_socks_memory_snapshot()
            .unwrap()
            .queue_capacity,
        0
    );
    records
}

#[test]
fn raw_core_encryption_echo_exact_and_ordered_eof() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut up = vec![0u8; 15];
        s.read_exact(&mut up).unwrap();
        assert_eq!(up, b"encrypt-up-15by");
        s.write_all(b"encrypt-down-exact-19b").unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        s.shutdown(Shutdown::Write).unwrap();
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = encryption_peer(listener, address);
    let mut socket = socks(&core, address, b"encrypt-up-15by");
    let mut down = vec![0u8; 22];
    socket.read_exact(&mut down).unwrap();
    assert_eq!(down, b"encrypt-down-exact-19b");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    socket.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (15, 22));
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Encrypted));
    assert_eq!(
        report.io.encryption_handshake_mode,
        Some(VlessRawEncryptionHandshake::OneRtt)
    );
    assert!(report.io.encryption_handshake_completed_at.is_some());
    assert!(report.io.response_validated_at.is_some());
    assert_eq!(report.io.payload_write_accepted_bytes, 15);
    assert_eq!(report.io.payload_read_bytes, 22);
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
    ));
}

#[test]
fn raw_core_encryption_ticket_reuse_second_session_zero_rtt() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        for _ in 0..2 {
            let mut s = accept(&target);
            let mut up = vec![0u8; 3];
            s.read_exact(&mut up).unwrap();
            assert_eq!(up, b"tic");
            s.write_all(b"toc").unwrap();
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, [] as [u8; 0]);
            s.shutdown(Shutdown::Write).unwrap();
        }
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let inbound = encryption_inbound();
    let peer = thread::spawn(move || {
        let mut totals = (0u64, 0u64);
        for _ in 0..2 {
            let accepted = inbound.accept(accept(&listener)).unwrap();
            let VlessTransport::Encrypted(stream) = accepted.send_response().unwrap().into_inner()
            else {
                panic!("expected encrypted transport");
            };
            let (mut enc_read, mut enc_write, ()) = stream
                .try_split_with(|s| Ok::<_, std::io::Error>((s.try_clone()?, s, ())))
                .unwrap();
            let mut target_stream = TcpStream::connect_timeout(&address, BOUND).unwrap();
            bounded(&target_stream);
            let mut target_read = target_stream.try_clone().unwrap();
            let (up, down) = thread::scope(|scope| {
                let down = scope.spawn(move || {
                    let n = std::io::copy(&mut target_read, &mut enc_write).unwrap();
                    enc_write.flush().unwrap();
                    enc_write.get_mut().shutdown(Shutdown::Write).unwrap();
                    n
                });
                let up = std::io::copy(&mut enc_read, &mut target_stream).unwrap();
                target_stream.shutdown(Shutdown::Write).unwrap();
                (up, down.join().unwrap())
            });
            totals.0 += up;
            totals.1 += down;
        }
        totals
    });
    for _ in 0..2 {
        let mut socket = socks(&core, address, b"tic");
        let mut down = vec![0u8; 3];
        socket.read_exact(&mut down).unwrap();
        assert_eq!(down, b"toc");
        socket.shutdown(Shutdown::Write).unwrap();
        let mut eof = Vec::new();
        socket.read_to_end(&mut eof).unwrap();
        assert_eq!(eof, [] as [u8; 0]);
        drop(socket);
    }
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (6, 6));
    let records = close(core, 2);
    assert_eq!(
        records[0].report.io.encryption_handshake_mode,
        Some(VlessRawEncryptionHandshake::OneRtt)
    );
    assert_eq!(
        records[1].report.io.encryption_handshake_mode,
        Some(VlessRawEncryptionHandshake::ZeroRtt)
    );
    assert_eq!(
        records[1].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}

#[test]
fn raw_core_encryption_upload_eof_delayed_reply_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut bytes = Vec::new();
        s.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes, b"tail");
        thread::sleep(Duration::from_millis(1200));
        s.write_all(b"delayed-reply").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = encryption_peer(listener, address);
    let mut socket = socks(&core, address, b"tail");
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, b"delayed-reply");
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (4, 13));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(
        records[0].report.io.body_mode,
        Some(VlessRawBodyMode::Encrypted)
    );
}

#[test]
fn raw_core_encryption_download_eof_delayed_upload_survives_beyond_one_second() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        s.write_all(b"down").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        s.read_to_end(&mut up).unwrap();
        assert_eq!(up, b"late-upload");
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = encryption_peer(listener, address);
    let mut socket = socks(&core, address, &[]);
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"down");
    thread::sleep(Duration::from_millis(1200));
    socket.write_all(b"late-upload").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(peer.join().unwrap(), (11, 4));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
}

#[test]
fn raw_core_encryption_cancel_after_upload_eof_is_whole_session_not_half_close() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (proceed_tx, proceed) = std::sync::mpsc::sync_channel(1);
    let peer = thread::spawn(move || {
        let accepted = encryption_inbound().accept(accept(&listener)).unwrap();
        let VlessTransport::Encrypted(mut stream) =
            accepted.send_response().unwrap().into_inner()
        else {
            panic!("expected encrypted transport");
        };
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        assert_eq!(data, b"tail");
        entered.send(()).unwrap();
        proceed.recv_timeout(BOUND).unwrap();
        let mut end = [0];
        // Whole-session cancel tears the connection down; a clean record-level
        // EOF is also acceptable (FIN already sent before the cancel landed).
        match stream.read(&mut end) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                eprintln!(
                    "RAW_ENC_CANCEL_AFTER_EOF_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("cancel-after-eof encrypted peer unexpected terminal: {other:?}"),
        }
    });
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    let mut first = socks(&core, target, b"tail");
    first.shutdown(Shutdown::Write).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    proceed_tx.send(()).unwrap();
    drop(first);
    peer.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(
        records[0].report.io.body_mode,
        Some(VlessRawBodyMode::Encrypted)
    );
}

#[test]
fn raw_core_encryption_backpressure_slow_target_exact() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 8192];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }
        s.write_all(b"done").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        (total, sum)
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = encryption_peer(listener, address);
    let mut socket = socks(&core, address, &[]);
    let mut payload = Vec::with_capacity(2 * 1024 * 1024);
    let mut x: u32 = 0x1234_5678;
    while payload.len() < 2 * 1024 * 1024 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = payload.iter().map(|b| u64::from(*b)).sum();
    for chunk in payload.chunks(32 * 1024) {
        socket.write_all(chunk).unwrap();
    }
    socket.shutdown(Shutdown::Write).unwrap();
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, b"done");
    drop(socket);
    let (total, sum) = target_owner.join().unwrap();
    assert_eq!(total, 2 * 1024 * 1024);
    assert_eq!(sum, expected_sum);
    assert_eq!(peer.join().unwrap(), (2 * 1024 * 1024, 4));
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(
        records[0].report.io.payload_write_accepted_bytes,
        2 * 1024 * 1024
    );
}

/// Full-duplex 1 MiB both directions through the plaintext encryption peer
/// (split record-state relay), covering the body codec at scale end-to-end.
#[test]
fn raw_core_encryption_plaintext_large_full_duplex_exact() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let s = accept(&target);
        let mut write_s = s.try_clone().unwrap();
        let writer = thread::spawn(move || {
            let mut x: u32 = 0x1357_9bdf;
            let mut sent = 0usize;
            while sent < 1024 * 1024 {
                let mut buf = Vec::with_capacity(16384);
                while buf.len() < 16384 {
                    x = x.wrapping_mul(48271).wrapping_add(1);
                    buf.extend_from_slice(&x.to_le_bytes());
                }
                write_s.write_all(&buf).unwrap();
                sent += buf.len();
            }
            sent
        });
        let mut s = s;
        let mut total = 0u64;
        let mut sum = 0u64;
        let mut buf = [0u8; 16384];
        loop {
            match s.read(&mut buf).unwrap() {
                0 => break,
                n => {
                    total += n as u64;
                    sum = buf[..n].iter().fold(sum, |a, b| a + u64::from(*b));
                }
            }
        }
        let sent = writer.join().unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        (total, sum, sent)
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start(listener.local_addr().unwrap());
    let peer = encryption_peer(listener, address);
    let mut socket = socks(&core, address, &[]);
    let mut x: u32 = 0x1357_9bdf;
    let mut up = Vec::with_capacity(1024 * 1024);
    while up.len() < 1024 * 1024 {
        x = x.wrapping_mul(48271).wrapping_add(1);
        up.extend_from_slice(&x.to_le_bytes());
    }
    let expected_sum: u64 = up.iter().map(|b| u64::from(*b)).sum();
    let mut up_socket = socket.try_clone().unwrap();
    let writer = thread::spawn(move || {
        up_socket.write_all(&up).unwrap();
        up_socket.shutdown(Shutdown::Write).unwrap();
    });
    let mut down_total = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let n = socket.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        down_total += n as u64;
    }
    assert_eq!(down_total, 1024 * 1024);
    writer.join().unwrap();
    drop(socket);
    let (total, sum, sent) = target_owner.join().unwrap();
    assert_eq!(total, 1024 * 1024);
    assert_eq!(sum, expected_sum);
    assert_eq!(sent, 1024 * 1024);
    assert_eq!(peer.join().unwrap(), (1024 * 1024, 1024 * 1024));
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Encrypted));
    assert_eq!(report.io.payload_read_bytes, 1024 * 1024);
    assert_eq!(report.io.payload_write_accepted_bytes, 1024 * 1024);
}

// --- Reality + Encryption through the production relay_encrypted_tcp ---

const REALITY_SERVER_PRIVATE_KEY: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
fn reality_observation_config() -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}
fn reality_observation_peer(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut server = rustls::ServerConnection::new(reality_observation_config()).unwrap();
        while !server.wants_write() {
            assert!(server.read_tls(&mut socket).unwrap() != 0, "observation target saw EOF before server flight");
            server.process_new_packets().unwrap();
        }
        while server.wants_write() {
            assert!(server.write_tls(&mut socket).unwrap() != 0, "observation target write zero");
        }
        socket.flush().unwrap();
        let mut sink = Vec::new();
        let _ignored = std::io::copy(&mut socket, &mut sink);
    })
}
struct OwnedRealityServer(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedRealityServer {
    type Target = weneed_config_adapter::RealityServerPlan;
    fn deref(&self) -> &Self::Target {
        match self.0.inbounds()[0].stream().map(|s| s.security()) {
            Some(weneed_config_adapter::StreamSecurityPlan::Reality(RealityPlan::Server(plan))) => plan,
            _ => panic!("expected server plan"),
        }
    }
}

fn reality_server_plan(target: SocketAddr) -> OwnedRealityServer {
    let value = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "reality-peer",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 1},
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": target.to_string(),
                    "serverNames": ["www.microsoft.com"],
                    "privateKey": REALITY_SERVER_PRIVATE_KEY,
                    "minClientVer": "26.6.27",
                    "maxTimeDiffSecs": 5,
                    "shortIds": ["1020304050607080"]
                }
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"rules": [], "final": "direct"}
    });
    OwnedRealityServer(parse_native_config_json(&value.to_string()).unwrap())
}
fn reality_enc_config_value(
    socks: SocketAddr,
    server: SocketAddr,
    public_key: &str,
) -> serde_json::Value {
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "local",
            "protocol": "socks",
            "listen": {"address": socks.ip().to_string(), "port": socks.port()},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "raw",
            "protocol": "vless",
            "server": {"address": server.ip().to_string(), "port": server.port()},
            "settings": {"uuid": UUID, "encryption": client_encryption_value()},
            "transport": {"type": "tcp"},
            "security": {
                "type": "reality",
                "settings": {
                    "fingerprint": "chrome",
                    "serverName": "www.microsoft.com",
                    "publicKey": public_key,
                    "shortId": "1020304050607080",
                    "clientVer": "26.6.27"
                }
            }
        }],
        "route": {"rules": [], "final": "raw"}
    })
}
fn raw_reality_client_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
        .build()
        .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}
fn start_reality(server: SocketAddr, public_key: &str) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let addr = reservation.local_addr().unwrap();
    let plan =
        parse_native_config_json(&reality_enc_config_value(addr, server, public_key).to_string())
            .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_vless_client(raw_reality_client_config())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    assert_eq!(prepared.control().native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}

/// Reality encryption peer: production Reality authenticate, production VLESS
/// inbound with decryption, then the production encrypted relay.
fn encryption_reality_peer(mut server: RealityServer, target: SocketAddr) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let accepted = server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(session) = accepted.handshake().unwrap() else {
            panic!("raw Reality client fell back");
        };
        let session = session
            .with_cancellation_poll(CancellationToken::new(), Duration::from_millis(10))
            .unwrap();
        let accepted = encryption_inbound().accept(session).unwrap();
        let established = accepted.send_response().unwrap();
        assert_eq!(established.body_mode(), VlessBodyMode::Plain);
        let VlessTransport::Encrypted(mut stream) = established.into_inner() else {
            panic!("expected encrypted transport over Reality");
        };
        stream.get_mut().surface_retryable_reads();
        let target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        crate::plain_vless_tcp::relay_encrypted_tcp(*stream, target_stream).unwrap();
    })
}

fn reality_encryption_core(delayed_upload: bool) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        if delayed_upload {
            s.write_all(b"down").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut up = Vec::new();
            s.read_to_end(&mut up).unwrap();
            assert_eq!(up, b"late-upload");
        } else {
            let mut bytes = Vec::new();
            s.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes, b"tail");
            thread::sleep(Duration::from_millis(1200));
            s.write_all(b"delayed-reply").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
        }
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = encryption_reality_peer(server, address);
    let core = start_reality(server_address, &public_key);
    let mut socket = socks(
        &core,
        address,
        if delayed_upload { &[] } else { b"tail" },
    );
    let started = Instant::now();
    if delayed_upload {
        let mut down = Vec::new();
        socket.read_to_end(&mut down).unwrap();
        assert_eq!(down, b"down");
        thread::sleep(Duration::from_millis(1200));
        socket.write_all(b"late-upload").unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    } else {
        socket.shutdown(Shutdown::Write).unwrap();
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply).unwrap();
        assert_eq!(reply, b"delayed-reply");
    }
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::Encrypted));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

#[test]
fn raw_core_encryption_reality_upload_eof_delayed_reply_survives_beyond_one_second() {
    reality_encryption_core(false);
}
#[test]
fn raw_core_encryption_reality_download_eof_delayed_upload_survives_beyond_one_second() {
    reality_encryption_core(true);
}

/// Combo client Core: flow=vision + encryption + reality over raw.
fn start_combo_reality(server_address: SocketAddr, public_key: &str) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let socks_addr = reservation.local_addr().unwrap();
    let plan = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": socks_addr.ip().to_string(), "port": socks_addr.port()},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "raw",
                "protocol": "vless",
                "server": {"address": server_address.ip().to_string(), "port": server_address.port()},
                "settings": {"uuid": UUID, "encryption": client_encryption_value(), "flow": "vision"},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "reality",
                    "settings": {
                        "fingerprint": "chrome",
                        "serverName": "www.microsoft.com",
                        "publicKey": public_key,
                        "shortId": "1020304050607080",
                        "clientVer": "26.6.27"
                    }
                }
            }],
            "route": {"rules": [], "final": "raw"}
        })
        .to_string(),
    )
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_vless_client(raw_reality_client_config())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

/// Vision+Encryption combination over Reality: encrypted records carry the
/// VLESS header, Vision frames wrap only the body inside them. Peer uses the
/// production inbound codec + production `relay_encrypted_tcp` Vision relay.
#[test]
fn raw_core_vision_encryption_reality_exact_and_ordered_eof() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut up = vec![0u8; 11];
        s.read_exact(&mut up).unwrap();
        assert_eq!(up, b"combo-up-11");
        s.write_all(b"combo-down-exact").unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        s.shutdown(Shutdown::Write).unwrap();
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    // Peer: vision flow account + decryption.
    let inbound = combo_inbound();
    let peer = thread::spawn(move || {
        let mut server = server;
        let accepted = server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(session) = accepted.handshake().unwrap() else {
            panic!("raw Reality client fell back");
        };
        let session = session
            .with_cancellation_poll(CancellationToken::new(), Duration::from_millis(10))
            .unwrap();
        let accepted = inbound.accept(session).unwrap();
        let established = accepted.send_response().unwrap();
        let VlessBodyMode::Vision { user_id } = established.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Encrypted(mut stream) = established.into_inner() else {
            panic!("expected encrypted transport over Reality");
        };
        stream.get_mut().surface_retryable_reads();
        let target_stream = TcpStream::connect_timeout(&address, BOUND).unwrap();
        bounded(&target_stream);
        crate::plain_vless_tcp::relay_encrypted_tcp(
            VisionStream::server(*stream, user_id),
            target_stream,
        )
        .unwrap();
    });
    // Client: flow=vision + encryption + reality.
    let core = start_combo_reality(server_address, &public_key);
    let mut socket = socks(&core, address, b"combo-up-11");
    let mut down = vec![0u8; 16];
    socket.read_exact(&mut down).unwrap();
    assert_eq!(down, b"combo-down-exact");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    socket.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(
        report.io.body_mode,
        Some(VlessRawBodyMode::VisionEncrypted)
    );
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
    assert_eq!(report.io.payload_write_accepted_bytes, 11);
    assert_eq!(report.io.payload_read_bytes, 16);
}

// Direct transition and close behavior with both Vision and Encryption.
// Vision wraps Encryption in VisionClientWriteHalf<EncryptedVlessStream<..>>.
// The classifier sees decrypted payloads. The tls13_* fixtures trigger Direct
// after both directions finish classification at a complete record boundary.
// The writer emits command 2 and passes through. The reader switches after delivery.
use crate::vless_raw_vision_tests::{
    assert_close_notify_tail, tee_listener, tls13_app_record, tls13_client_hello_record,
    tls13_server_hello_record,
};

/// Inbound with a Vision account and decryption, matching the combined interop case.
fn combo_inbound() -> VlessInboundRuntime {
    let value = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "peer",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 1},
            "settings": {"users": [{"uuid": UUID, "flow": "vision"}], "decryption": server_decryption_value()},
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"rules": [], "final": "direct"}
    });
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    VlessInboundRuntime::from_plan(plan.inbounds()[0].vless().unwrap()).unwrap()
}

/// The peer uses real Reality authentication, inbound codec decryption and
/// encrypted relay. After relay, inspect the adapter's shared atomic digest
/// to confirm both directions finished classification and transitioned to Direct.
fn combo_direct_reality_peer(mut server: RealityServer, target: SocketAddr) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let accepted = server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(session) = accepted.handshake().unwrap() else {
            panic!("raw Reality client fell back");
        };
        let session = session
            .with_cancellation_poll(CancellationToken::new(), Duration::from_millis(10))
            .unwrap();
        let accepted = combo_inbound().accept(session).unwrap();
        let established = accepted.send_response().unwrap();
        let VlessBodyMode::Vision { user_id } = established.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Encrypted(mut stream) = established.into_inner() else {
            panic!("expected encrypted transport over Reality");
        };
        stream.get_mut().surface_retryable_reads();
        let target_stream = TcpStream::connect_timeout(&target, BOUND).unwrap();
        bounded(&target_stream);
        let vision = VisionStream::server(*stream, user_id);
        let classification = vision.classification().clone();
        crate::plain_vless_tcp::relay_encrypted_tcp(vision, target_stream).unwrap();
        assert!(
            classification.direct_copy_eligible(),
            "combo server classification never became Direct-eligible"
        );
    })
}

/// Client Core with Vision and Encryption but no outer security. The raw session
/// controls cancellation independently of the outer security layer.
fn start_combo_plain(server_address: SocketAddr) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let socks_addr = reservation.local_addr().unwrap();
    let plan = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": socks_addr.ip().to_string(), "port": socks_addr.port()},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "raw",
                "protocol": "vless",
                "server": {"address": server_address.ip().to_string(), "port": server_address.port()},
                "settings": {"uuid": UUID, "encryption": client_encryption_value(), "flow": "vision"},
                "transport": {"type": "tcp"},
                "security": {"type": "none"}
            }],
            "route": {"rules": [], "final": "raw"}
        })
        .to_string(),
    )
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

#[test]
fn raw_core_vision_encryption_direct_close_semantics_reality() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"combo-direct-down-1");
    let down_2 = tls13_app_record(b"combo-direct-down-2");
    let down_3 = tls13_app_record(b"combo-direct-down-3-after-upload-eof");
    let up_1 = tls13_app_record(b"combo-direct-up-1");
    let up_2 = tls13_app_record(b"combo-direct-up-2");
    let upload_rest = [up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_d1, t_d2, t_d3, t_rest) = (
        client_hello.clone(),
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        down_3.clone(),
        upload_rest.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; t_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello, "target saw corrupted ClientHello-shaped upload through the combo stack");
        s.write_all(&t_sh).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d1).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d2).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(
            rest, t_rest,
            "combo Direct upload must be byte-exact with zero trailing bytes after EOF"
        );
        s.write_all(&t_d3).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let (tee_address, capture, tee) = tee_listener(server_address);
    let peer = combo_direct_reality_peer(server, address);
    let core = start_combo_reality(tee_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    let mut buf = vec![0u8; down_1.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_1);
    let mut buf = vec![0u8; down_2.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_2);
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, down_3, "download after upload EOF must arrive intact (C1/C2)");
    let mut eof = [0u8; 1];
    assert_eq!(socket.read(&mut eof).unwrap(), 0, "zero bytes after download EOF");
    drop(socket);

    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    tee.join().unwrap();
    let c2s = capture.c2s.lock().unwrap().clone();
    assert_close_notify_tail(&c2s);
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::VisionEncrypted));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

#[test]
fn raw_core_vision_encryption_direct_cancel_after_upload_eof_is_whole_session_not_half_close() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"combo-cancel-up-1");
    let up_2 = tls13_app_record(b"combo-cancel-up-2");
    let upload = [up_1.clone(), up_2.clone()].concat();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let core = start_combo_plain(listener.local_addr().unwrap());
    let (entered, ready) = std::sync::mpsc::sync_channel(1);
    let (proceed_tx, proceed) = std::sync::mpsc::sync_channel(1);
    let (p_hello, p_sh, p_up) = (client_hello.clone(), server_hello.clone(), upload.clone());
    let peer = thread::spawn(move || {
        let accepted = combo_inbound().accept(accept(&listener)).unwrap();
        let established = accepted.send_response().unwrap();
        let VlessBodyMode::Vision { user_id } = established.body_mode() else {
            panic!("expected Vision body mode");
        };
        let VlessTransport::Encrypted(stream) = established.into_inner() else {
            panic!("expected encrypted transport");
        };
        let mut vision = VisionStream::server(*stream, user_id);
        let mut hello = vec![0u8; p_hello.len()];
        vision.read_exact(&mut hello).unwrap();
        assert_eq!(hello, p_hello);
        vision.write_all(&p_sh).unwrap();
        vision.flush().unwrap();
        let mut rest = Vec::new();
        vision.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, p_up, "combo Direct upload must be byte-exact before cancel");
        assert!(
            vision.classification().direct_copy_eligible(),
            "combo server classification never became Direct-eligible before cancel"
        );
        entered.send(()).unwrap();
        proceed.recv_timeout(BOUND).unwrap();
        let mut end = [0];
        // Whole-session cancellation can give RST or clean EOF on a finished Vision read.
        match vision.read(&mut end) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                eprintln!(
                    "COMBO_DIRECT_CANCEL_PEER|kind={:?}|os={:?}",
                    error.kind(),
                    error.raw_os_error()
                );
            }
            other => panic!("combo direct cancel-after-eof peer unexpected terminal: {other:?}"),
        }
    });
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    let mut first = socks(&core, target, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    first.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    first.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    first.write_all(&up_2).unwrap();
    first.shutdown(Shutdown::Write).unwrap();
    ready.recv_timeout(BOUND).unwrap();
    assert!(core.control().cancel_native_raw_session(1));
    let mut eof = [0];
    assert_eq!(first.read(&mut eof).unwrap(), 0);
    proceed_tx.send(()).unwrap();
    drop(first);
    peer.join().unwrap();
    let records = close(core, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    );
    assert_eq!(
        records[0].report.io.body_mode,
        Some(VlessRawBodyMode::VisionEncrypted)
    );
}

/// C3 with Reality and stacked Direct. After upload EOF and `close_notify`,
/// the target waits 1200 ms before replying. Verify exact reply bytes.
#[test]
fn raw_core_vision_encryption_direct_reality_upload_eof_delayed_reply_survives_beyond_one_second() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"combo-delayed-up-1");
    let up_2 = tls13_app_record(b"combo-delayed-up-2");
    let reply = tls13_app_record(b"combo-delayed-reply-beyond-one-second");
    let upload = [up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_rest, t_reply) = (
        client_hello.clone(),
        server_hello.clone(),
        upload.clone(),
        reply.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        let mut hello = vec![0u8; t_hello.len()];
        s.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello);
        s.write_all(&t_sh).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, t_rest);
        thread::sleep(Duration::from_millis(1200));
        s.write_all(&t_reply).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = combo_direct_reality_peer(server, address);
    let core = start_combo_reality(server_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let mut buf = vec![0u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut got = Vec::new();
    socket.read_to_end(&mut got).unwrap();
    assert_eq!(got, reply);
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::VisionEncrypted));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}

/// C3 in the reverse direction. After clean download EOF the client waits
/// 1200 ms before uploading. Verify exact upload bytes.
#[test]
fn raw_core_vision_encryption_direct_reality_download_eof_delayed_upload_survives_beyond_one_second() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"combo-delayed-down-1");
    let down_2 = tls13_app_record(b"combo-delayed-down-2");
    let up_1 = tls13_app_record(b"combo-late-up-1");
    let up_2 = tls13_app_record(b"combo-late-up-2");
    let download = [server_hello.clone(), down_1.clone(), down_2.clone()].concat();
    let upload = [client_hello.clone(), up_1.clone(), up_2.clone()].concat();

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = target.local_addr().unwrap();
    let (t_sh, t_d1, t_d2, t_up) = (
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        upload.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut s = accept(&target);
        s.write_all(&t_sh).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d1).unwrap();
        thread::sleep(Duration::from_millis(200));
        s.write_all(&t_d2).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        s.read_to_end(&mut up).unwrap();
        assert_eq!(up, t_up, "late upload after download EOF must be byte-exact (C2)");
        assert_eq!(up, t_up, "late upload after download EOF must be byte-exact (C2)");
    });
    let observation_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = reality_observation_peer(observation_listener);
    let server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let server_address = server.local_addr().unwrap();
    let public_key = base64url(&server.public_key());
    let peer = combo_direct_reality_peer(server, address);
    let core = start_combo_reality(server_address, &public_key);

    let mut socket = socks(&core, address, &client_hello);
    let started = Instant::now();
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, download);
    // C2 detects RUST-ENCRYPTED-VISION-RELAY-STARVATION-20260926. The tee measured
    // download EOF after about 12.5 s with the defect and 2 to 3 s on the healthy
    // path. The 10 s cap separates the regression from handshake and batching costs.
    assert!(
        started.elapsed() <= Duration::from_secs(10),
        "download EOF delivered in {:?}, past the starvation regression line (10s)",
        started.elapsed()
    );
    thread::sleep(Duration::from_millis(1200));
    socket.write_all(&up_1).unwrap();
    thread::sleep(Duration::from_millis(200));
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    assert!(started.elapsed() >= Duration::from_millis(1200));
    drop(socket);
    target_owner.join().unwrap();
    peer.join().unwrap();
    observation.join().unwrap();
    let records = close(core, 1);
    let report = &records[0].report;
    assert_eq!(
        report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(report.io.body_mode, Some(VlessRawBodyMode::VisionEncrypted));
    assert!(matches!(
        report.upload_end,
        Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
    ));
}
