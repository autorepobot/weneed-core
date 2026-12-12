// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Local transport controls; complete Core and independent target evidence is
//! registered separately in the `raw_tls_native` integration qualification.
use std::sync::mpsc;
use std::thread;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use super::*;
use crate::plain_vless_tcp::retryable_relay_io;

const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(10);

type Peer = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

fn policy(close: Duration) -> TlsVlessServerPolicy {
    TlsVlessServerPolicy::new(
        4,
        4,
        Duration::from_millis(5),
        LOOPBACK_TIMEOUT,
        close,
    )
    .unwrap()
}

fn configs() -> (Arc<rustls::ClientConfig>, Arc<ServerConfig>) {
    let certificate = rcgen::generate_simple_self_signed(vec!["raw-tls.test".to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                certificate.signing_key.serialize_der(),
            )),
        )
        .unwrap();
    server.send_tls13_tickets = 0;
    server.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    (Arc::new(client), Arc::new(server))
}

fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (local, _) = listener.accept().unwrap();
    for socket in [&local, &peer] {
        socket
            .set_read_timeout(Some(LOOPBACK_TIMEOUT))
            .unwrap();
        socket
            .set_write_timeout(Some(LOOPBACK_TIMEOUT))
            .unwrap();
    }
    (local, peer)
}

fn tcp_pair_with_small_buffers() -> (TcpStream, TcpStream) {
    let listener = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    listener.set_recv_buffer_size(16 * 1024).unwrap();
    listener
        .bind(&std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .unwrap();
    listener.listen(1).unwrap();
    let peer = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    peer.set_recv_buffer_size(16 * 1024).unwrap();
    peer.set_send_buffer_size(16 * 1024).unwrap();
    peer.set_tcp_nodelay(true).unwrap();
    peer.connect(&listener.local_addr().unwrap()).unwrap();
    let (local, _) = listener.accept().unwrap();
    local.set_send_buffer_size(1024).unwrap();
    local.set_tcp_nodelay(true).unwrap();
    let local: TcpStream = local.into();
    let peer: TcpStream = peer.into();
    for socket in [&local, &peer] {
        socket
            .set_read_timeout(Some(LOOPBACK_TIMEOUT))
            .unwrap();
        socket
            .set_write_timeout(Some(LOOPBACK_TIMEOUT))
            .unwrap();
    }
    (local, peer)
}

fn tls_pair_from_sockets(
    policy: TlsVlessServerPolicy,
    server: TcpStream,
    peer: TcpStream,
) -> (TlsServerSession, Peer, Arc<TlsRunCounters>) {
    let (client_config, server_config) = configs();
    let stats = Arc::new(TlsRunCounters::default());
    let mut session = TlsServerSession::new(
        server,
        server_config,
        CancellationToken::new(),
        Instant::now() + policy.establishment_timeout(),
        policy,
        Arc::clone(&stats),
    )
    .unwrap();
    let peer = thread::scope(|scope| {
        let peer = scope.spawn(move || {
            let mut peer = Peer::new(
                rustls::ClientConnection::new(
                    client_config,
                    ServerName::try_from("raw-tls.test").unwrap().to_owned(),
                )
                .unwrap(),
                peer,
            );
            while peer.conn.is_handshaking() {
                peer.conn.complete_io(&mut peer.sock).unwrap();
            }
            peer
        });
        session.complete_handshake().unwrap();
        peer.join().unwrap()
    });
    session.begin_relay().unwrap();
    (session, peer, stats)
}

fn tls_pair(policy: TlsVlessServerPolicy) -> (TlsServerSession, Peer, Arc<TlsRunCounters>) {
    let (server, peer) = tcp_pair();
    tls_pair_from_sockets(policy, server, peer)
}

fn tls_pair_with_small_buffers(
    policy: TlsVlessServerPolicy,
) -> (TlsServerSession, Peer, Arc<TlsRunCounters>) {
    let (server, peer) = tcp_pair_with_small_buffers();
    tls_pair_from_sockets(policy, server, peer)
}

struct CancelOnDrop(CancellationToken);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn peer_close_write(peer: &mut Peer) {
    peer.flush().unwrap();
    peer.conn.send_close_notify();
    peer.flush().unwrap();
    peer.sock.shutdown(Shutdown::Write).unwrap();
}

fn wait_for_write_wait(stats: &TlsRunCounters) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while stats.write_poll_waits.load(Ordering::Acquire) == 0 {
        assert!(
            Instant::now() < deadline,
            "the socket never entered the required write wait"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn tls_server_pending_write_yields_to_upload_and_delivers_exact_bytes() {
    let (session, mut peer, stats) = tls_pair_with_small_buffers(policy(Duration::from_secs(5)));
    let cancellation = session.cancellation.clone();
    let (relay_target, mut application) = tcp_pair();
    let mut application_writer = application.try_clone().unwrap();
    let upload = vec![0x63; 16 * 1024];
    // 4 MiB reliably saturates loopback TCP send+recv buffers even on Windows Server.
    let download = vec![0x8f; 4 * 1024 * 1024];
    let (uploaded, upload_done) = mpsc::sync_channel(1);
    thread::scope(|scope| {
        let _cancel_on_failure = CancelOnDrop(cancellation);
        let relay = scope.spawn(move || relay_encrypted_tcp(session, relay_target));
        let target_write = scope.spawn(|| {
            application_writer.write_all(&download).unwrap();
            application_writer.shutdown(Shutdown::Write).unwrap();
        });
        let target_read = scope.spawn(|| {
            let mut actual = Vec::new();
            application.read_to_end(&mut actual).unwrap();
            assert_eq!(actual, upload);
            uploaded.send(()).unwrap();
        });
        // Withhold download consumption. The upload and its EOF must still
        // reach the independent target while a real TLS write is waiting.
        wait_for_write_wait(&stats);
        peer.write_all(&upload).unwrap();
        peer_close_write(&mut peer);
        upload_done.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, download);
        target_read.join().unwrap();
        target_write.join().unwrap();
        assert_eq!(
            relay.join().unwrap().unwrap(),
            AuthenticatedRelayTermination::EndOfStream
        );
    });
    assert_eq!(
        stats.application_bytes_read.load(Ordering::Acquire),
        upload.len() as u64
    );
    assert_eq!(
        stats.application_bytes_accepted.load(Ordering::Acquire),
        download.len() as u64
    );
    assert_eq!(stats.close_notify_received.load(Ordering::Acquire), 1);
    assert_eq!(stats.close_notify_sent.load(Ordering::Acquire), 1);
    assert_eq!(stats.tcp_write_shutdowns.load(Ordering::Acquire), 1);
}

#[test]
#[ignore = "bounded diagnosis for b11: expose record error before peer close_notify"]
fn tls_server_diagnostic_backpressure_before_peer_notify() {
    let (session, mut peer, stats) = tls_pair(policy(Duration::from_secs(2)));
    socket2::SockRef::from(&session.socket)
        .set_send_buffer_size(1024)
        .unwrap();
    socket2::SockRef::from(&peer.sock)
        .set_recv_buffer_size(1024)
        .unwrap();
    let cancellation = session.cancellation.clone();
    let (relay_target, mut application) = tcp_pair();
    let mut application_writer = application.try_clone().unwrap();
    let upload = vec![0x63; 16 * 1024];
    let download = vec![0x8f; 512 * 1024];
    let (uploaded, upload_done) = mpsc::sync_channel(1);
    thread::scope(|scope| {
        let _cancel_on_failure = CancelOnDrop(cancellation);
        let relay = scope.spawn(move || relay_encrypted_tcp(session, relay_target));
        let target_write = scope.spawn(|| {
            application_writer.write_all(&download).unwrap();
            application_writer.shutdown(Shutdown::Write).unwrap();
        });
        let target_read = scope.spawn(|| {
            let mut actual = vec![0; upload.len()];
            application.read_exact(&mut actual).unwrap();
            assert_eq!(actual, upload);
            uploaded.send(()).unwrap();
            let mut trailing = Vec::new();
            application.read_to_end(&mut trailing).unwrap();
            assert_eq!(trailing, [] as [u8; 0]);
        });
        wait_for_write_wait(&stats);
        peer.write_all(&upload).unwrap();
        peer.flush().unwrap();
        upload_done.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut actual = Vec::new();
        let result = peer.read_to_end(&mut actual);
        assert!(
            result.is_ok(),
            "backpressure record error before peer close_notify: {result:?}"
        );
        assert_eq!(actual, download);
        peer_close_write(&mut peer);
        target_read.join().unwrap();
        target_write.join().unwrap();
        assert_eq!(
            relay.join().unwrap().unwrap(),
            AuthenticatedRelayTermination::EndOfStream
        );
    });
}

#[test]
fn tls_server_pending_write_cancel_joins_existing_workers() {
    let (session, peer, stats) = tls_pair_with_small_buffers(policy(Duration::from_secs(5)));
    let cancellation = session.cancellation.clone();
    let (relay_target, mut application) = tcp_pair();
    thread::scope(|scope| {
        let _cancel_on_failure = CancelOnDrop(cancellation.clone());
        let relay = scope.spawn(move || relay_encrypted_tcp(session, relay_target));
        let target_write = scope.spawn(move || -> io::Result<()> {
            let chunk = vec![0x95; 512 * 1024];
            for _ in 0..64 {
                application.write_all(&chunk)?;
            }
            Ok(())
        });
        wait_for_write_wait(&stats);
        let cancelled_at = Instant::now();
        cancellation.cancel();
        assert_eq!(
            relay.join().unwrap().unwrap(),
            AuthenticatedRelayTermination::Cancelled
        );
        assert!(cancelled_at.elapsed() < Duration::from_secs(2));
        let _expected_shutdown_write_result = target_write.join().unwrap();
    });
    drop(peer);
}

#[test]
fn tls_server_directional_close_does_not_limit_reverse_lifetime() {
    // The explicitly short directional budget makes the later 1200ms reverse
    // traffic prove that this clock stops applying after notify+FIN completes.
    let (mut session, mut peer, stats) = tls_pair(policy(Duration::from_millis(100)));
    session.write_all(b"early response").unwrap();
    session.close_write().unwrap();
    thread::scope(|scope| {
        let sender = scope.spawn(move || {
            let mut response = Vec::new();
            peer.read_to_end(&mut response).unwrap();
            assert_eq!(response, b"early response");
            thread::sleep(Duration::from_millis(1200));
            peer.write_all(b"late upload").unwrap();
            peer_close_write(&mut peer);
        });
        let deadline = Instant::now() + LOOPBACK_TIMEOUT;
        let mut actual = Vec::new();
        loop {
            assert!(Instant::now() < deadline);
            let mut bytes = [0; 64];
            match session.read(&mut bytes) {
                Ok(0) => break,
                Ok(count) => actual.extend_from_slice(&bytes[..count]),
                Err(error) if retryable_relay_io(&error) => {}
                Err(error) => {
                    panic!("reverse TLS read failed after a completed half-close: {error}")
                }
            }
        }
        assert_eq!(actual, b"late upload");
        session.close_write().unwrap();
        sender.join().unwrap();
    });
    assert_eq!(stats.close_notify_sent.load(Ordering::Acquire), 1);
    assert_eq!(stats.close_notify_received.load(Ordering::Acquire), 1);
}

#[test]
fn tls_server_silent_handshake_preserves_absolute_deadline_and_cancellation() {
    let (_, config) = configs();
    for cancel in [false, true] {
        let (socket, _silent_peer) = tcp_pair();
        let cancellation = CancellationToken::new();
        if cancel {
            cancellation.cancel();
        }
        let started = Instant::now();
        let mut session = TlsServerSession::new(
            socket,
            Arc::clone(&config),
            cancellation,
            started + Duration::from_millis(100),
            policy(Duration::from_secs(2)),
            Arc::new(TlsRunCounters::default()),
        )
        .unwrap();
        let error = session.complete_handshake().unwrap_err();
        assert_eq!(is_tls_cancellation(&error), cancel);
        if cancel {
            assert_ne!(error.kind(), io::ErrorKind::Interrupted);
        } else {
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

#[test]
fn tls_server_idle_read_waits_without_writable_event_spin() {
    let (mut session, _silent_peer, stats) = tls_pair(policy(Duration::from_secs(2)));
    let before = stats.read_poll_waits.load(Ordering::Acquire);
    let poll = session.policy.limits().cancellation_poll();
    let started = Instant::now();
    while started.elapsed() < Duration::from_millis(300) {
        match session.read(&mut [0; 8]) {
            Err(error) if nonblocking_wait(&error) => {}
            other => panic!("silent established TLS read unexpectedly finished: {other:?}"),
        }
    }
    let elapsed = started.elapsed();
    let waits = stats.read_poll_waits.load(Ordering::Acquire) - before;
    assert!(
        waits > 0,
        "the control must observe real socket WouldBlock waits"
    );
    // Four times the configured polling cadence plus eight initial/spurious
    // events allows scheduling variation, while detecting repeated immediate
    // WRITABLE wakes on a silent READABLE wait.
    let upper = 4 * (elapsed.as_nanos() / poll.as_nanos()) + 8;
    assert!(
        (waits as u128) <= upper,
        "idle TLS read spun: {waits} waits in {elapsed:?}, upper {upper}"
    );
}

#[test]
fn tls_server_tcp_eof_without_notify_stays_unclean() {
    let (mut session, peer, stats) = tls_pair(policy(Duration::from_secs(2)));
    drop(peer);
    let error = loop {
        match session.read(&mut [0; 8]) {
            Err(error) if retryable_relay_io(&error) => {}
            Err(error) => break error,
            Ok(count) => panic!("unclean TCP EOF was converted to {count} plaintext bytes"),
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(matches!(
        error.get_ref().unwrap().downcast_ref::<TlsServerEof>(),
        Some(TlsServerEof::MissingCloseNotify)
    ));
    assert_eq!(stats.close_notify_received.load(Ordering::Acquire), 0);
}

#[test]
fn tls_server_truncated_genuine_record_is_distinct_from_missing_notify() {
    let (mut session, mut peer, stats) = tls_pair(policy(Duration::from_secs(2)));
    peer.conn
        .writer()
        .write_all(b"record that will be truncated")
        .unwrap();
    let mut wire = Vec::new();
    while peer.conn.wants_write() {
        peer.conn.write_tls(&mut wire).unwrap();
    }
    assert!(wire.len() > 5);
    peer.sock.write_all(&wire[..wire.len() - 1]).unwrap();
    peer.sock.shutdown(Shutdown::Write).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let error = loop {
        assert!(Instant::now() < deadline);
        match session.read(&mut [0; 64]) {
            Err(error) if retryable_relay_io(&error) => {}
            Err(error) => break error,
            Ok(count) => panic!("truncated record became {count} plaintext bytes"),
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(matches!(
        error.get_ref().unwrap().downcast_ref::<TlsServerEof>(),
        Some(TlsServerEof::TruncatedRecord)
    ));
    assert_eq!(stats.close_notify_received.load(Ordering::Acquire), 0);
}
