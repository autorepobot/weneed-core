// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Phase-0 TLS controls for the raw async server engine (design §9, unique
//! test names 15-21). Real rustls peers on IPv4 loopback; bounded fixture
//! I/O. Controls pin: absolute handshake deadline, typed cancellation
//! (non-Interrupted kind), TLS1.3-only negotiation with ALPN observation,
//! missing-`close_notify` vs truncated record classification, ciphertext
//! partial-write progression under real backpressure, single close deadline
//! with exactly-once `close_notify`, and silent-connection read behaviour.
//! Every scenario drives handshake and relay on ONE runtime: tokio sockets
//! are bound to the runtime that registered them.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use crate::reality_async::RustlsAsyncStream;
use crate::raw_server_async_observe::{
    ObservedAsyncIo, RawServerAsyncObserver, TlsBoundaryObserver,
};
use crate::raw_server_async_relay::{relay_tls_async, relay_uplink};
use crate::raw_server_async_session::{
    RawAsyncServerDeadline, RawAsyncServerEof, is_raw_async_cancellation, select_establishment,
};

const BOUND: Duration = Duration::from_secs(5);
const TLS_SEND_BUFFER_BYTES: usize = 64 * 1024;

type Peer = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;
type ServerStream = RustlsAsyncStream<rustls::ServerConnection, ObservedAsyncIo>;

fn configs() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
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
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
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
        socket.set_read_timeout(Some(BOUND)).unwrap();
        socket.set_write_timeout(Some(BOUND)).unwrap();
    }
    (local, peer)
}

fn tcp_pressure_pair(
    server_send: Option<usize>,
    peer_recv: Option<usize>,
) -> (TcpStream, TcpStream) {
    let listener = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    if let Some(size) = server_send {
        listener.set_send_buffer_size(size).unwrap();
    }
    // The accepted server socket inherits these settings from the listener.
    listener.set_tcp_nodelay(true).unwrap();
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
    if let Some(size) = peer_recv {
        peer.set_recv_buffer_size(size).unwrap();
    }
    peer.connect(&listener.local_addr().unwrap()).unwrap();
    let (local, _) = listener.accept().unwrap();
    let local: TcpStream = local.into();
    let peer: TcpStream = peer.into();
    for socket in [&local, &peer] {
        socket.set_read_timeout(Some(BOUND)).unwrap();
        socket.set_write_timeout(Some(BOUND)).unwrap();
    }
    eprintln!(
        "TLS ciphertext pressure sockets: server_send={} peer_recv={} server_nodelay={}",
        socket2::SockRef::from(&local).send_buffer_size().unwrap(),
        socket2::SockRef::from(&peer).recv_buffer_size().unwrap(),
        local.nodelay().unwrap()
    );
    (local, peer)
}

fn server_stream(
    socket: TcpStream,
    config: Arc<rustls::ServerConfig>,
    observer: &RawServerAsyncObserver,
) -> (ServerStream, TlsBoundaryObserver) {
    socket.set_nonblocking(true).unwrap();
    let (io, boundary) = ObservedAsyncIo::client_tls(
        tokio::net::TcpStream::from_std(socket).unwrap(),
        observer,
    );
    let mut connection = rustls::ServerConnection::new(config).unwrap();
    connection.set_buffer_limit(Some(TLS_SEND_BUFFER_BYTES));
    (RustlsAsyncStream::new(io, connection), boundary)
}

fn client_peer(socket: TcpStream, config: Arc<rustls::ClientConfig>) -> Peer {
    Peer::new(
        rustls::ClientConnection::new(
            config,
            ServerName::try_from("raw-tls.test").unwrap().to_owned(),
        )
        .unwrap(),
        socket,
    )
}

fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Walks the error chain with the same convention as the production
/// cancellation classifiers (`is::<T>` at every level, `get_ref()` for
/// `io::Error` payloads) instead of relying on `source()` alone.
fn error_chain_has<T: std::error::Error + 'static>(
    mut error: &(dyn std::error::Error + 'static),
) -> bool {
    loop {
        if error.is::<T>() {
            return true;
        }
        if let Some(io) = error.downcast_ref::<io::Error>()
            && io
                .get_ref()
                .is_some_and(<dyn std::error::Error + Send + Sync>::is::<T>)
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

/// Drives a full handshake on both ends on one runtime and returns it with
/// the established server stream, its boundary observer and the peer.
fn established_pair(
    observer: &RawServerAsyncObserver,
) -> (
    tokio::runtime::Runtime,
    ServerStream,
    TlsBoundaryObserver,
    Peer,
) {
    established_pair_bufs(observer, None, None)
}

fn established_pair_bufs(
    observer: &RawServerAsyncObserver,
    server_send: Option<usize>,
    peer_recv: Option<usize>,
) -> (
    tokio::runtime::Runtime,
    ServerStream,
    TlsBoundaryObserver,
    Peer,
) {
    let (client_config, server_config) = configs();
    let (server_socket, peer_socket) = if server_send.is_some() || peer_recv.is_some() {
        tcp_pressure_pair(server_send, peer_recv)
    } else {
        tcp_pair()
    };
    let peer = thread::spawn(move || {
        let mut peer = client_peer(peer_socket, client_config);
        while peer.conn.is_handshaking() {
            peer.conn.complete_io(&mut peer.sock).unwrap();
        }
        peer
    });
    let runtime = test_runtime();
    let (mut stream, boundary) = {
        // `from_std` socket registration requires the runtime context; the
        // guard scopes that requirement and the socket stays bound to this
        // one runtime for the whole scenario.
        let _guard = runtime.enter();
        server_stream(server_socket, server_config, observer)
    };
    runtime.block_on(async {
        stream.complete_server_handshake().await.unwrap();
    });
    let peer = peer.join().unwrap();
    (runtime, stream, boundary, peer)
}

fn peer_close_write(peer: &mut Peer) {
    peer.flush().unwrap();
    peer.conn.send_close_notify();
    peer.flush().unwrap();
    peer.sock.shutdown(Shutdown::Write).unwrap();
}
#[test]
fn tls_async_handshake_deadline_absolute_silent_peer() {
    let (_, server_config) = configs();
    let (server_socket, peer_socket) = tcp_pair();
    let observer = RawServerAsyncObserver::new(4, 4);
    let peer = thread::spawn(move || {
        // The peer connects and stays silent through the whole budget.
        thread::sleep(Duration::from_secs(2));
        drop(peer_socket);
    });
    let runtime = test_runtime();
    let (mut stream, _boundary) = {
        let _guard = runtime.enter();
        server_stream(server_socket, server_config, &observer)
    };
    let cancellation = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_millis(100);
    let began = Instant::now();
    let error = runtime
        .block_on(select_establishment(
            stream.complete_server_handshake(),
            Some(deadline),
            &cancellation,
        ))
        .unwrap_err();
    assert!(began.elapsed() <= Duration::from_secs(1), "deadline observation bound");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        error_chain_has::<RawAsyncServerDeadline>(&error),
        "chain must contain the typed deadline: {error:?}"
    );
    peer.join().unwrap();
}

#[test]
fn tls_async_establishment_cancel_during_handshake_typed() {
    let (_, server_config) = configs();
    let (server_socket, peer_socket) = tcp_pair();
    let observer = RawServerAsyncObserver::new(4, 4);
    let peer = thread::spawn(move || {
        thread::sleep(Duration::from_secs(2));
        drop(peer_socket);
    });
    let runtime = test_runtime();
    let (mut stream, _boundary) = {
        let _guard = runtime.enter();
        server_stream(server_socket, server_config, &observer)
    };
    let cancellation = CancellationToken::new();
    let canceller = cancellation.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        canceller.cancel();
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let error = runtime
        .block_on(select_establishment(
            stream.complete_server_handshake(),
            Some(deadline),
            &cancellation,
        ))
        .unwrap_err();
    // The establishment-phase cancellation keeps a non-Interrupted kind so no
    // I/O retry helper anywhere can swallow it (design §5.2).
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(is_raw_async_cancellation(&error));
    peer.join().unwrap();
}

#[test]
fn tls_async_negotiates_tls13_only() {
    let observer = RawServerAsyncObserver::new(4, 4);
    let (runtime, stream, _boundary, _peer) = established_pair(&observer);
    assert_eq!(
        stream.negotiated_protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    observer.record_alpn(stream.negotiated_server_alpn());
    // A second connection selecting a different ALPN is counted as different.
    let (client_config, server_config) = configs();
    let (server_socket, peer_socket) = tcp_pair();
    let mut client_with_alpn = (*client_config).clone();
    client_with_alpn.alpn_protocols = vec![b"h2".to_vec()];
    let mut server_with_alpn = (*server_config).clone();
    server_with_alpn.alpn_protocols = vec![b"h2".to_vec()];
    let peer = thread::spawn(move || {
        let mut peer = client_peer(peer_socket, Arc::new(client_with_alpn));
        while peer.conn.is_handshaking() {
            peer.conn.complete_io(&mut peer.sock).unwrap();
        }
        peer
    });
    let (mut second, _second_boundary) = {
        let _guard = runtime.enter();
        server_stream(server_socket, Arc::new(server_with_alpn), &observer)
    };
    runtime.block_on(async {
        second.complete_server_handshake().await.unwrap();
    });
    peer.join().unwrap();
    observer.record_alpn(second.negotiated_server_alpn());
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.first_negotiated_alpn, None);
    assert_eq!(snapshot.different_alpn_selections, 1);
    // A TLS1.2-only peer never reaches the VLESS layer (when the vendored
    // provider still builds a 1.2 client).
    let certificate = rcgen::generate_simple_self_signed(vec!["raw-tls.test".to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    if let Ok(client12) = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .map(|builder| {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(certificate.cert.der().clone()).unwrap();
            builder.with_root_certificates(roots).with_no_client_auth()
        })
    {
        let (_, server_config) = configs();
        let (server_socket, peer_socket) = tcp_pair();
        let peer = thread::spawn(move || {
            let mut peer = client_peer(peer_socket, Arc::new(client12));
            let _ = peer.conn.complete_io(&mut peer.sock);
        });
        let (mut stream, _boundary) = {
            let _guard = runtime.enter();
            server_stream(server_socket, server_config, &observer)
        };
        let result = runtime.block_on(stream.complete_server_handshake());
        assert!(result.is_err(), "a TLS1.2-only peer must not establish");
        peer.join().unwrap();
    }
}

#[test]
fn tls_async_missing_close_notify_vs_truncated_record() {
    // Case A: bare TCP EOF without close_notify stays unclean.
    let observer = RawServerAsyncObserver::new(4, 4);
    let (runtime, stream, boundary, peer) = established_pair(&observer);
    peer.sock.shutdown(Shutdown::Both).unwrap();
    let (mut client_reader, client_writer) = tokio::io::split(stream);
    let mut sink = tokio::io::sink();
    let error = runtime
        .block_on(relay_uplink(&mut client_reader, &mut sink, &[], Some(&boundary), &observer))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(
        error_chain_has::<RawAsyncServerEof>(&error),
        "chain must contain the typed EOF classification: {error:?}"
    );
    assert!(boundary.is_at_record_boundary());
    drop(client_writer);

    // Case B: a genuine application record with its last byte removed is the
    // distinct truncated-record failure.
    let observer = RawServerAsyncObserver::new(4, 4);
    let (runtime, stream, boundary, mut peer) = established_pair(&observer);
    peer.conn.writer().write_all(b"genuine-record").unwrap();
    let mut ciphertext = Vec::new();
    peer.conn.write_tls(&mut ciphertext).unwrap();
    let truncated = ciphertext.len() - 1;
    peer.sock.write_all(&ciphertext[..truncated]).unwrap();
    peer.sock.shutdown(Shutdown::Both).unwrap();
    let (mut client_reader, _client_writer) = tokio::io::split(stream);
    let mut sink = tokio::io::sink();
    let error = runtime
        .block_on(relay_uplink(&mut client_reader, &mut sink, &[], Some(&boundary), &observer))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(
        error_chain_has::<RawAsyncServerEof>(&error),
        "chain must contain the typed EOF classification: {error:?}"
    );
    assert!(!boundary.is_at_record_boundary());
}

#[test]
fn tls_async_ciphertext_partial_write_progresses_without_plaintext_replay() {
    // Request server SEND1KiB/TCP_NODELAY before connecting. Windows starts
    // peer RECV1KiB to force Pending; other platforms keep RECV256KiB.
    // Keep 512KiB download, 16KiB upload and the real write wait barrier.
    let observer = RawServerAsyncObserver::new(4, 4);
    let initial_peer_recv = if cfg!(windows) { 1024 } else { 256 * 1024 };
    let (runtime, stream, boundary, mut peer) =
        established_pair_bufs(&observer, Some(1024), Some(initial_peer_recv));
    let handshake_write_waits = observer.snapshot().write_poll_waits;
    let download = (0..512 * 1024)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect::<Vec<u8>>();
    let upload = (0..16 * 1024)
        .map(|index| u8::try_from(255 - index % 241).unwrap())
        .collect::<Vec<u8>>();
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_download = download.clone();
    let target_upload = upload.clone();
    let target_thread = thread::spawn(move || {
        let mut socket = target_listener.accept().unwrap().0;
        socket.set_read_timeout(Some(BOUND)).unwrap();
        socket.set_write_timeout(Some(BOUND)).unwrap();
        socket.write_all(&target_download).unwrap();
        let mut received = vec![0_u8; 16 * 1024];
        socket.read_exact(&mut received).unwrap();
        assert_eq!(received, target_upload);
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let cancellation = CancellationToken::new();
    let relay_observer = observer.clone();
    let relay_cancellation = cancellation.clone();
    let relay = thread::spawn(move || {
        runtime.block_on(async move {
            let target = TcpStream::connect(target_addr).unwrap();
            target.set_nonblocking(true).unwrap();
            let target = tokio::net::TcpStream::from_std(target).unwrap();
            Box::pin(tokio::time::timeout(
                Duration::from_secs(10),
                relay_tls_async(
                    stream,
                    boundary,
                    target,
                    Vec::new(),
                    Duration::from_secs(5),
                    &relay_cancellation,
                    &relay_observer,
                ),
            ))
            .await
            .expect("TLS backpressure budget")
            .unwrap()
        })
    });
    // Hold all peer reads until the real ciphertext writer has hit Pending.
    // Small socket buffers alone do not guarantee backpressure if the peer is
    // already draining; StreamOwned::flush can also read while writing upload.
    let pressure_deadline = Instant::now() + BOUND;
    while observer.snapshot().write_poll_waits <= handshake_write_waits {
        if relay.is_finished() || Instant::now() >= pressure_deadline {
            cancellation.cancel();
            peer.sock.shutdown(Shutdown::Both).unwrap();
            let relay_result = relay.join();
            let target_result = target_thread.join();
            panic!(
                "ciphertext backpressure not reached: {:?}; relay={relay_result:?}; target={target_result:?}",
                observer.snapshot()
            );
        }
        thread::sleep(Duration::from_millis(1));
    }
    socket2::SockRef::from(&peer.sock)
        .set_recv_buffer_size(256 * 1024)
        .unwrap();
    peer.conn.writer().write_all(&upload).unwrap();
    peer_close_write(&mut peer);
    let mut received = Vec::new();
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received, download, "exact 512KiB download, no replayed prefix");
    let termination = relay.join().unwrap();
    target_thread.join().unwrap();
    assert!(matches!(
        termination,
        weneed_reality_server_runtime::AuthenticatedRelayTermination::EndOfStream
    ));
    let snapshot = observer.snapshot();
    assert!(
        snapshot.write_poll_waits > handshake_write_waits,
        "a real relay ciphertext write wait must appear after the handshake"
    );
    assert_eq!(snapshot.application_bytes_accepted, 512 * 1024);
    assert_eq!(snapshot.application_bytes_read, 16 * 1024);
    assert_eq!(snapshot.close_notify_sent, 1);
    assert_eq!(snapshot.close_notify_received, 1);
}

struct PendingShutdownWriter;

impl tokio::io::AsyncWrite for PendingShutdownWriter {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

#[test]
fn tls_async_close_deadline_single_and_close_notify_exactly_once() {
    // Scenario A: orderly directional close within the 2s close budget.
    let observer = RawServerAsyncObserver::new(4, 4);
    let (runtime, stream, boundary, mut peer) = established_pair(&observer);
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_thread = thread::spawn(move || {
        let mut socket = target_listener.accept().unwrap().0;
        socket.set_read_timeout(Some(BOUND)).unwrap();
        socket.set_write_timeout(Some(BOUND)).unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"up-4kib");
        thread::sleep(Duration::from_millis(100));
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let cancellation = CancellationToken::new();
    let relay_observer = observer.clone();
    let relay_cancellation = cancellation.clone();
    let relay = thread::spawn(move || {
        runtime.block_on(async move {
            let target = TcpStream::connect(target_addr).unwrap();
            target.set_nonblocking(true).unwrap();
            let target = tokio::net::TcpStream::from_std(target).unwrap();
            Box::pin(tokio::time::timeout(
                BOUND * 2,
                relay_tls_async(
                    stream,
                    boundary,
                    target,
                    Vec::new(),
                    BOUND,
                    &relay_cancellation,
                    &relay_observer,
                ),
            ))
            .await
            .expect("orderly close observation budget")
            .unwrap()
        })
    });
    peer.conn.writer().write_all(b"up-4kib").unwrap();
    peer_close_write(&mut peer);
    let mut received = Vec::new();
    peer.read_to_end(&mut received).unwrap();
    assert_eq!(received, [] as [u8; 0]);
    let termination = relay.join().unwrap();
    target_thread.join().unwrap();
    assert!(matches!(
        termination,
        weneed_reality_server_runtime::AuthenticatedRelayTermination::EndOfStream
    ));
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.close_notify_sent, 1, "close_notify exactly once");
    assert_eq!(snapshot.tcp_write_shutdowns, 1);
    assert_eq!(snapshot.close_notify_received, 1);

    // Scenario B (deterministic, c19 lesson): the socket-level close-block
    // geometry proved unreliable — loopback kernel buffers absorbed the whole
    // 16KiB ciphertext despite 1024B buffer requests, the close completed and
    // the relay then pended on the silent uplink past the observation bound.
    // The close deadline mechanism is now driven directly against a writer
    // whose shutdown never completes: single deadline, typed identity,
    // bounded observation, no kernel-buffer dependence.
    let observer = RawServerAsyncObserver::new(4, 4);
    let runtime = test_runtime();
    let began = Instant::now();
    let error = runtime
        .block_on(async {
            let mut writer = PendingShutdownWriter;
            crate::raw_server_async_relay::close_client_write(
                &mut writer,
                Some(Duration::from_millis(100)),
                &observer,
            )
            .await
        })
        .unwrap_err();
    assert!(
        began.elapsed() <= Duration::from_secs(2),
        "close deadline observation bound"
    );
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        error_chain_has::<RawAsyncServerDeadline>(&error),
        "chain must contain the typed deadline: {error:?}"
    );
    let snapshot = observer.snapshot();
    assert_eq!(snapshot.close_notify_sent, 0, "the blocked close never completed");
}

#[test]
fn tls_async_silent_connection_read_waits_bounded() {
    let observer = RawServerAsyncObserver::new(4, 4);
    let (runtime, stream, boundary, peer) = established_pair(&observer);
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    // Both directions stay silent: no target data, no peer data, no EOF.
    let target_thread = thread::spawn(move || {
        let socket = target_listener.accept().unwrap().0;
        thread::sleep(Duration::from_secs(5));
        drop(socket);
    });
    let peer_holder = thread::spawn(move || {
        thread::sleep(Duration::from_secs(5));
        drop(peer);
    });
    let cancellation = CancellationToken::new();
    let relay_observer = observer.clone();
    let relay_cancellation = cancellation.clone();
    let relay = thread::spawn(move || {
        runtime.block_on(async move {
            let target = TcpStream::connect(target_addr).unwrap();
            target.set_nonblocking(true).unwrap();
            let target = tokio::net::TcpStream::from_std(target).unwrap();
            Box::pin(relay_tls_async(
                stream,
                boundary,
                target,
                Vec::new(),
                Duration::from_secs(2),
                &relay_cancellation,
                &relay_observer,
            ))
            .await
        })
    });
    thread::sleep(Duration::from_millis(150));
    let first = observer.snapshot().read_poll_waits;
    thread::sleep(Duration::from_millis(150));
    let second = observer.snapshot().read_poll_waits;
    assert!(second <= 4, "event-driven waits stay bounded, saw {second}");
    assert_eq!(
        first, second,
        "a silent connection parks without a wake spin (300ms)"
    );
    let began = Instant::now();
    cancellation.cancel();
    let termination = relay.join().unwrap().unwrap();
    assert!(began.elapsed() <= Duration::from_secs(1));
    assert!(matches!(
        termination,
        weneed_reality_server_runtime::AuthenticatedRelayTermination::Cancelled
    ));
    target_thread.join().unwrap();
    peer_holder.join().unwrap();
}

#[path = "raw_server_async_relay_repair_tests.rs"]
mod repair_tests;
