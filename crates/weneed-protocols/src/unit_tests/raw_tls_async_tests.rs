// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Genuine rustls records over deterministic bounded nonblocking IO. These
//! controls exercise the product adapter, without claiming to be TCP/Core tests.
use super::*;
use std::collections::VecDeque;
use std::future::Future;
use std::io::{Cursor, Read as _, Write as _};

use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ServerConfig, ServerConnection};
use tokio::io::AsyncWriteExt;

use crate::vless_raw_state::{VlessRawFailureKind, VlessRawPhase};

#[path = "tls_post_close_memory_tests.rs"]
mod tls_post_close_memory;

#[cfg(feature = "transport-legacy-http")]
#[path = "legacy_h2_tls_retirement.rs"]
mod legacy_h2_tls_retirement;

#[cfg(feature = "transport-xhttp")]
#[path = "tls_reader_eof.rs"]
mod tls_reader_eof;

#[cfg(feature = "transport-xhttp")]
#[path = "tls_response_submission.rs"]
mod tls_response_submission;

#[cfg(feature = "transport-ws")]
#[path = "wss_tls_closure_tests.rs"]
mod wss_closure;

#[derive(Default)]
struct CountWake(AtomicUsize);
impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct IoState {
    incoming: VecDeque<u8>,
    outgoing: Vec<u8>,
    read_limit: usize,
    write_limit: usize,
    write_allowance: usize,
    read_error: Option<io::Error>,
    write_error: Option<io::Error>,
    flush_blocked: bool,
    flush_error: Option<io::Error>,
    eof: bool,
    shutdown_open: bool,
    shutdown_error: Option<io::Error>,
    read_waiter: Option<Waker>,
    write_waiter: Option<Waker>,
    shutdown_waiter: Option<Waker>,
    reads: usize,
    writes: usize,
    read_pending: usize,
    read_after_shutdown_pending: usize,
    write_pending: usize,
    shutdown_pending: usize,
    shutdowns: usize,
    drops: usize,
}
impl Default for IoState {
    fn default() -> Self {
        Self {
            incoming: VecDeque::new(),
            outgoing: Vec::new(),
            read_limit: 3,
            write_limit: 3,
            write_allowance: usize::MAX,
            read_error: None,
            write_error: None,
            flush_blocked: false,
            flush_error: None,
            eof: false,
            shutdown_open: true,
            shutdown_error: None,
            read_waiter: None,
            write_waiter: None,
            shutdown_waiter: None,
            reads: 0,
            writes: 0,
            read_pending: 0,
            read_after_shutdown_pending: 0,
            write_pending: 0,
            shutdown_pending: 0,
            shutdowns: 0,
            drops: 0,
        }
    }
}

struct ProbeIo(Arc<Mutex<IoState>>);
impl Drop for ProbeIo {
    fn drop(&mut self) {
        self.0.lock().unwrap().drops += 1;
    }
}
impl AsyncRead for ProbeIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        state.reads += 1;
        if state.incoming.is_empty() {
            if let Some(error) = state.read_error.take() {
                return Poll::Ready(Err(error));
            }
            if state.eof {
                return Poll::Ready(Ok(()));
            }
            state.read_pending += 1;
            if state.shutdowns > 0 {
                state.read_after_shutdown_pending += 1;
            }
            state.read_waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let read = state
            .read_limit
            .min(output.remaining())
            .min(state.incoming.len());
        for _ in 0..read {
            output.put_slice(&[state.incoming.pop_front().unwrap()]);
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ProbeIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut state = self.0.lock().unwrap();
        state.writes += 1;
        if let Some(error) = state.write_error.take() {
            return Poll::Ready(Err(error));
        }
        if state.write_allowance == 0 {
            state.write_pending += 1;
            state.write_waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let written = state
            .write_limit
            .min(state.write_allowance)
            .min(input.len());
        state.outgoing.extend_from_slice(&input[..written]);
        state.write_allowance -= written;
        Poll::Ready(Ok(written))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if let Some(error) = state.flush_error.take() {
            return Poll::Ready(Err(error));
        }
        if state.flush_blocked {
            state.write_waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.lock().unwrap();
        if !state.shutdown_open {
            state.shutdown_pending += 1;
            state.shutdown_waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        state.shutdowns += 1;
        if let Some(error) = state.shutdown_error.take() {
            return Poll::Ready(Err(error));
        }
        Poll::Ready(Ok(()))
    }
}

fn configs(server_tls12: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let certificate = rcgen::generate_simple_self_signed(vec!["raw.test".to_owned()]).unwrap();
    let der = certificate.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut client = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    let version = if server_tls12 {
        &rustls::version::TLS12
    } else {
        &rustls::version::TLS13
    };
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server.send_tls13_tickets = 0;
    (Arc::new(client), Arc::new(server))
}

fn client(config: Arc<ClientConfig>) -> ClientConnection {
    ClientConnection::new(config, ServerName::try_from("raw.test").unwrap()).unwrap()
}

fn drain_server(server: &mut ServerConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    while server.wants_write() {
        assert!(server.write_tls(&mut wire).unwrap() > 0);
    }
    wire
}

fn feed_server(server: &mut ServerConnection, wire: Vec<u8>) -> Result<bool, rustls::Error> {
    let mut input = Cursor::new(wire);
    let mut closed = false;
    while input.position() < input.get_ref().len() as u64 {
        assert!(server.read_tls(&mut input).unwrap() > 0);
        closed |= server.process_new_packets()?.peer_has_closed();
    }
    Ok(closed)
}

fn server_plaintext(server: &mut ServerConnection) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let mut bytes = [0; 1024];
        match server.reader().read(&mut bytes) {
            Ok(0) => return output,
            Ok(count) => output.extend_from_slice(&bytes[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return output,
            Err(error) => panic!("server plaintext failed: {error}"),
        }
    }
}

fn established() -> (ClientConnection, ServerConnection) {
    let (client_config, server_config) = configs(false);
    let mut client = client(client_config);
    let mut server = ServerConnection::new(server_config).unwrap();
    for _ in 0..32 {
        let mut outgoing = Vec::new();
        while client.wants_write() {
            assert!(client.write_tls(&mut outgoing).unwrap() > 0);
        }
        assert!(!feed_server(&mut server, outgoing).unwrap());
        let mut incoming = Cursor::new(drain_server(&mut server));
        while incoming.position() < incoming.get_ref().len() as u64 {
            assert!(client.read_tls(&mut incoming).unwrap() > 0);
            client.process_new_packets().unwrap();
        }
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
            return (client, server);
        }
    }
    panic!("bounded in-memory genuine TLS handshake did not complete");
}

fn adapter(
    client: ClientConnection,
) -> (
    RawTlsAsyncStream<ProbeIo>,
    Arc<Mutex<IoState>>,
    Arc<RawSessionFacts>,
) {
    let state = Arc::new(Mutex::new(IoState::default()));
    let facts = Arc::new(RawSessionFacts::new());
    let stream = RawTlsAsyncStream::new(ProbeIo(Arc::clone(&state)), client, Arc::clone(&facts));
    (stream, state, facts)
}

fn take_wire(state: &Mutex<IoState>) -> Vec<u8> {
    std::mem::take(&mut state.lock().unwrap().outgoing)
}

fn add_wire(state: &Mutex<IoState>, wire: Vec<u8>, eof: bool) {
    let waiter = {
        let mut state = state.lock().unwrap();
        state.incoming.extend(wire);
        state.eof = eof;
        state.read_waiter.take()
    };
    if let Some(waiter) = waiter {
        waiter.wake();
    }
}

fn finish_flush(stream: &mut RawTlsAsyncStream<ProbeIo>, cx: &mut Context<'_>) {
    for _ in 0..4096 {
        if let Poll::Ready(result) = Pin::new(&mut *stream).poll_flush(cx) {
            result.unwrap();
            return;
        }
    }
    panic!("bounded flush did not complete");
}

fn read_once(stream: &mut RawTlsAsyncStream<ProbeIo>, cx: &mut Context<'_>) -> io::Result<Vec<u8>> {
    for _ in 0..4096 {
        let mut output = [0; 1024];
        let mut buffer = ReadBuf::new(&mut output);
        if let Poll::Ready(result) = Pin::new(&mut *stream).poll_read(cx, &mut buffer) {
            result?;
            return Ok(buffer.filled().to_vec());
        }
    }
    panic!("bounded read did not complete");
}

#[test]
fn an_incomplete_handshake_cannot_supply_tls_channel_material() {
    let (client_config, _) = configs(false);
    let (stream, _, _) = adapter(client(client_config));
    let mut bytes = [7; 32];
    let error = stream
        .inner_ref()
        .export_keying_material(&mut bytes, b"EXPORTER-Weneed-test", b"")
        .expect_err("handshake has not started");
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert!(bytes.iter().all(|byte| *byte == 0));
}

#[test]
fn raw_tls_partial_write_and_real_pending_preserve_exact_plaintext() {
    let (client, mut server) = established();
    let (mut stream, state, facts) = adapter(client);
    state.lock().unwrap().write_allowance = 11;
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let payload = vec![0x6d; 8192];
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, &payload),
        Poll::Ready(Ok(8192))
    ));
    assert!(Pin::new(&mut stream).poll_flush(&mut cx).is_pending());
    assert_eq!(state.lock().unwrap().outgoing.len(), 11);
    assert!(state.lock().unwrap().write_pending > 0);
    let ready = {
        let mut state = state.lock().unwrap();
        state.write_allowance = usize::MAX;
        state.write_waiter.take().unwrap()
    };
    ready.wake();
    finish_flush(&mut stream, &mut cx);
    assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
    assert_eq!(server_plaintext(&mut server), payload);
    assert!(wake.0.load(Ordering::Relaxed) > 0);
    assert!(state.lock().unwrap().writes > 8192 / 3);
    drop(stream);
    assert_eq!(state.lock().unwrap().drops, 1);
    assert!(facts.snapshot().transport_dropped_at.is_some());
}

#[test]
fn raw_tls_reader_control_flush_wakes_both_pending_directions() {
    let (client, mut server) = established();
    let (mut stream, state, _) = adapter(client);
    state.lock().unwrap().write_allowance = 0;
    let read_notifications = Arc::new(CountWake::default());
    let write_notifications = Arc::new(CountWake::default());
    let read_waker = Waker::from(Arc::clone(&read_notifications));
    let write_waker = Waker::from(Arc::clone(&write_notifications));
    let mut read_cx = Context::from_waker(&read_waker);
    let mut write_cx = Context::from_waker(&write_waker);
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut write_cx, b"pending-writer"),
        Poll::Ready(Ok(14))
    ));
    assert!(Pin::new(&mut stream).poll_flush(&mut write_cx).is_pending());
    let mut bytes = [0; 32];
    assert!(
        Pin::new(&mut stream)
            .poll_read(&mut read_cx, &mut ReadBuf::new(&mut bytes))
            .is_pending()
    );
    let ready = {
        let mut state = state.lock().unwrap();
        assert!(state.read_pending > 0 && state.write_pending > 0);
        state.write_allowance = usize::MAX;
        state.write_waiter.take().unwrap()
    };
    ready.wake();
    assert!(read_notifications.0.load(Ordering::Relaxed) > 0);
    assert!(write_notifications.0.load(Ordering::Relaxed) > 0);
    finish_flush(&mut stream, &mut write_cx);
    assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
    assert_eq!(server_plaintext(&mut server), b"pending-writer");
    server.writer().write_all(b"response").unwrap();
    add_wire(&state, drain_server(&mut server), false);
    assert_eq!(read_once(&mut stream, &mut read_cx).unwrap(), b"response");
}

#[test]
fn raw_tls_dropped_pending_shutdown_sends_one_notify_and_keeps_reverse_read() {
    let (client, mut server) = established();
    let (mut stream, state, _) = adapter(client);
    state.lock().unwrap().shutdown_open = false;
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let mut shutdown = Box::pin(stream.shutdown());
    assert!(shutdown.as_mut().poll(&mut cx).is_pending());
    assert_eq!(state.lock().unwrap().shutdown_pending, 1);
    let wire = take_wire(&state);
    assert!(wire.len() > 5);
    assert_eq!(
        wire.len(),
        5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]))
    );
    assert!(feed_server(&mut server, wire).unwrap());
    drop(shutdown);
    let ready = {
        let mut state = state.lock().unwrap();
        state.shutdown_open = true;
        state.shutdown_waiter.take().unwrap()
    };
    ready.wake();
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(state.lock().unwrap().shutdowns, 1);
    assert_eq!(take_wire(&state), [] as [u8; 0]);
    server.writer().write_all(b"reverse-after-notify").unwrap();
    server.send_close_notify();
    add_wire(&state, drain_server(&mut server), true);
    assert_eq!(
        read_once(&mut stream, &mut cx).unwrap(),
        b"reverse-after-notify"
    );
    assert_eq!(read_once(&mut stream, &mut cx).unwrap(), [] as [u8; 0]);
    assert_eq!(take_wire(&state), [] as [u8; 0]);
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"late-write"),
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::BrokenPipe
    ));
}

#[test]
fn raw_tls_dropped_partial_notify_resumes_original_ciphertext_without_replay() {
    let (client, mut server) = established();
    let (mut stream, state, _) = adapter(client);
    state.lock().unwrap().write_allowance = 7;
    let mut cx = Context::from_waker(Waker::noop());
    let mut shutdown = Box::pin(stream.shutdown());
    assert!(shutdown.as_mut().poll(&mut cx).is_pending());
    assert_eq!(state.lock().unwrap().outgoing.len(), 7);
    assert!(state.lock().unwrap().write_pending > 0);
    drop(shutdown);
    let partial = stream.closure_snapshot();
    assert!(partial.local_close_notify_queued_at.is_some());
    assert!(partial.local_close_notify_written_at.is_none());
    assert!(partial.local_close_notify_flushed_at.is_none());
    assert!(partial.local_shutdown_at.is_none());
    state.lock().unwrap().write_allowance = usize::MAX;
    let mut completed = false;
    for _ in 0..128 {
        if let Poll::Ready(result) = Pin::new(&mut stream).poll_shutdown(&mut cx) {
            result.unwrap();
            completed = true;
            break;
        }
    }
    assert!(completed);
    let completed = stream.closure_snapshot();
    assert!(completed.local_close_notify_written_at.is_some());
    assert!(completed.local_close_notify_flushed_at.is_some());
    assert!(completed.local_shutdown_at.is_some());
    assert!(completed.first_failure.is_none());
    let wire = take_wire(&state);
    assert_eq!(
        wire.len(),
        5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]))
    );
    assert!(feed_server(&mut server, wire).unwrap());
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(take_wire(&state), [] as [u8; 0]);
    assert_eq!(state.lock().unwrap().shutdowns, 1);
}

#[test]
fn raw_tls_notify_eof_keeps_upload_but_transport_eof_and_truncation_fail() {
    for mode in 0..3 {
        let (client, mut server) = established();
        let (mut stream, state, _) = adapter(client);
        let mut cx = Context::from_waker(Waker::noop());
        let wire = match mode {
            0 => {
                server.send_close_notify();
                drain_server(&mut server)
            }
            1 => Vec::new(),
            _ => {
                server.writer().write_all(b"partial-record").unwrap();
                let mut wire = drain_server(&mut server);
                wire.pop();
                wire
            }
        };
        add_wire(&state, wire, true);
        let result = read_once(&mut stream, &mut cx);
        if mode == 0 {
            assert_eq!(result.unwrap(), [] as [u8; 0]);
            assert!(stream.closure_snapshot().peer_close_notify_at.is_some());
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, b"late-upload"),
                Poll::Ready(Ok(11))
            ));
            finish_flush(&mut stream, &mut cx);
            assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
            assert_eq!(server_plaintext(&mut server), b"late-upload");
        } else {
            let error = result.unwrap_err();
            let snapshot = stream.closure_snapshot();
            assert!(snapshot.peer_close_notify_at.is_none());
            assert_eq!(
                snapshot.first_failure.unwrap().source,
                if mode == 1 {
                    weneed_stream_transport::reality_async::TlsFailureSource::MissingCloseNotify
                } else {
                    weneed_stream_transport::reality_async::TlsFailureSource::TruncatedRecord
                }
            );
            let failure = VlessRawFailure::tls(VlessRawPhase::Read, &error);
            assert_eq!(
                failure.kind,
                if mode == 1 {
                    VlessRawFailureKind::TlsMissingCloseNotify
                } else {
                    VlessRawFailureKind::TlsTruncatedRecord
                }
            );
        }
    }
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(start_paused = true)]
async fn eof_before_local_shutdown_remains_a_tls_read_error() {
    use tokio::io::AsyncReadExt;
    use weneed_stream_transport::reality_async::MissingPeerCloseNotify;

    let (_client, server) = established();
    let state = Arc::new(Mutex::new(IoState::default()));
    let mut stream = RustlsAsyncStream::new(ProbeIo(Arc::clone(&state)), server);
    add_wire(&state, Vec::new(), true);
    let error = stream.read(&mut [0]).await.expect_err("peer EOF before shutdown");
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(error.get_ref().is_none_or(|e| !e.is::<MissingPeerCloseNotify>()));
    assert!(stream.closure_snapshot().local_shutdown_at.is_none());
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(start_paused = true)]
async fn h1_post_shutdown_eof_distinguishes_missing_notification_from_partial_record() {
    use crate::xhttp_h1_close::{PeerEnd, Shutdown};
    use std::future::poll_fn;
    use std::time::Duration;
    use weneed_stream_transport::reality_async::TlsFailureSource;

    for bytes in [1, 4, 5, 6, 0] {
        let (mut client, server) = established();
        client.send_close_notify();
        let mut wire = Vec::new();
        while client.wants_write() {
            assert!(client.write_tls(&mut wire).expect("client closure") > 0);
        }
        assert!(wire.len() > bytes);
        wire.truncate(bytes);
        let state = Arc::new(Mutex::new(IoState::default()));
        let mut transport = RustlsAsyncStream::new(ProbeIo(Arc::clone(&state)), server);
        add_wire(&state, wire, true);
        let mut close = Shutdown::new(Duration::from_secs(3), true);
        let outcome = poll_fn(|cx| close.poll(cx, &mut transport)).await;
        let facts = transport.closure_snapshot();
        assert!(facts.local_close_notify_flushed_at.is_some());
        assert!(facts.local_shutdown_at.is_some());
        assert!(facts.peer_close_notify_at.is_none());
        let source = facts.first_failure.expect("record the TLS EOF").source;
        if bytes == 0 {
            assert_eq!(source, TlsFailureSource::MissingCloseNotify);
            assert_eq!(
                outcome.expect("complete record boundary"),
                PeerEnd::Disconnect(io::ErrorKind::UnexpectedEof)
            );
        } else {
            assert_eq!(source, TlsFailureSource::TruncatedRecord);
            assert_eq!(outcome.expect_err("partial TLS record").kind(), io::ErrorKind::UnexpectedEof);
        }
    }
}

#[test]
fn raw_tls_control_key_update_preserves_bidirectional_record_keys() {
    let (client, mut server) = established();
    let (mut stream, state, _) = adapter(client);
    let mut cx = Context::from_waker(Waker::noop());
    server.refresh_traffic_keys().unwrap();
    server.writer().write_all(b"after-key-update").unwrap();
    add_wire(&state, drain_server(&mut server), false);
    assert_eq!(
        read_once(&mut stream, &mut cx).unwrap(),
        b"after-key-update"
    );
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"updated-reply"),
        Poll::Ready(Ok(13))
    ));
    finish_flush(&mut stream, &mut cx);
    assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
    assert_eq!(server_plaintext(&mut server), b"updated-reply");
    server.writer().write_all(b"still-valid").unwrap();
    add_wire(&state, drain_server(&mut server), false);
    assert_eq!(read_once(&mut stream, &mut cx).unwrap(), b"still-valid");
}

#[test]
fn raw_tls_bad_record_and_fatal_alert_remain_distinct_failures() {
    for peer_alert in [false, true] {
        let (client, mut server) = established();
        let (mut stream, state, _) = adapter(client);
        let mut cx = Context::from_waker(Waker::noop());
        let wire = if peer_alert {
            assert!(matches!(
                Pin::new(&mut stream).poll_write(&mut cx, b"client-record"),
                Poll::Ready(Ok(13))
            ));
            finish_flush(&mut stream, &mut cx);
            let mut bad = take_wire(&state);
            *bad.last_mut().unwrap() ^= 1;
            assert!(matches!(
                feed_server(&mut server, bad),
                Err(rustls::Error::DecryptError)
            ));
            drain_server(&mut server)
        } else {
            server.writer().write_all(b"server-record").unwrap();
            let mut wire = drain_server(&mut server);
            *wire.last_mut().unwrap() ^= 1;
            wire
        };
        add_wire(&state, wire, false);
        let error = read_once(&mut stream, &mut cx).unwrap_err();
        let failure = VlessRawFailure::tls(VlessRawPhase::Read, &error);
        if peer_alert {
            assert!(matches!(failure.kind, VlessRawFailureKind::TlsAlert(_)));
        } else {
            assert_eq!(failure.kind, VlessRawFailureKind::TlsDecryption);
        }
    }
}

#[test]
fn raw_tls_handshake_poll_budget_and_dropped_pending_owner_are_bounded() {
    let (config, _) = configs(false);
    let (mut stream, state, facts) = adapter(client(config));
    state.lock().unwrap().write_limit = 1;
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let mut handshake = Box::pin(stream.complete_handshake());
    assert!(handshake.as_mut().poll(&mut cx).is_pending());
    assert_eq!(state.lock().unwrap().writes, POLL_DIRECTION_OPERATIONS);
    assert!(wake.0.load(Ordering::Relaxed) > 0);
    drop(handshake);
    let original_wire = state.lock().unwrap().outgoing.clone();
    drop(stream);
    assert_eq!(state.lock().unwrap().drops, 1);
    assert_eq!(state.lock().unwrap().outgoing, original_wire);
    assert!(facts.snapshot().transport_dropped_at.is_some());
}

#[test]
fn raw_tls_cancelled_partial_record_flush_drops_the_only_owner_without_replay() {
    let (client, _) = established();
    let (mut stream, state, facts) = adapter(client);
    state.lock().unwrap().write_allowance = 9;
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"accepted-once"),
        Poll::Ready(Ok(13))
    ));
    let mut flush = Box::pin(stream.flush());
    assert!(flush.as_mut().poll(&mut cx).is_pending());
    assert!(state.lock().unwrap().write_pending > 0);
    drop(flush);
    let original = state.lock().unwrap().outgoing.clone();
    assert_eq!(original.len(), 9);
    drop(stream);
    assert_eq!(state.lock().unwrap().drops, 1);
    assert_eq!(state.lock().unwrap().outgoing, original);
    assert!(facts.snapshot().transport_dropped_at.is_some());
}

#[test]
fn raw_tls_product_handshake_rejects_tls12_only_peer_without_application_bytes() {
    let (config, server_config) = configs(true);
    let (mut stream, state, facts) = adapter(client(config));
    {
        let mut io = state.lock().unwrap();
        io.read_limit = 2048;
        io.write_limit = 2048;
    }
    let mut server = ServerConnection::new(server_config).unwrap();
    let mut handshake = Box::pin(stream.complete_handshake());
    let mut cx = Context::from_waker(Waker::noop());
    let mut rejected = false;
    let mut server_rejected = false;
    for _ in 0..128 {
        if let Poll::Ready(result) = handshake.as_mut().poll(&mut cx) {
            assert!(result.is_err());
            rejected = true;
            break;
        }
        let outgoing = take_wire(&state);
        if !outgoing.is_empty() {
            server_rejected |= feed_server(&mut server, outgoing).is_err();
        }
        add_wire(&state, drain_server(&mut server), false);
    }
    assert!(rejected && server_rejected);
    assert_eq!(server_plaintext(&mut server), [] as [u8; 0]);
    assert_eq!(facts.snapshot().request_header_accepted_bytes, 0);
    drop(handshake);
    drop(stream);
    assert_eq!(state.lock().unwrap().drops, 1);
}

#[test]
fn raw_tls_product_handshake_authenticates_tls13_before_application_submission() {
    let (config, server_config) = configs(false);
    let (mut stream, state, _) = adapter(client(config));
    let mut server = ServerConnection::new(server_config).unwrap();
    let mut handshake = Box::pin(stream.complete_handshake());
    let mut cx = Context::from_waker(Waker::noop());
    let mut completed = false;
    for _ in 0..1024 {
        let result = handshake.as_mut().poll(&mut cx);
        assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
        assert_eq!(server_plaintext(&mut server), [] as [u8; 0]);
        add_wire(&state, drain_server(&mut server), false);
        if let Poll::Ready(result) = result {
            result.unwrap();
            completed = true;
            break;
        }
    }
    assert!(completed);
    drop(handshake);
    assert_eq!(
        stream.negotiated_protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    assert!(stream.negotiated_alpn().is_none());
    assert!(!server.is_handshaking());
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"authenticated-body"),
        Poll::Ready(Ok(18))
    ));
    finish_flush(&mut stream, &mut cx);
    assert!(!feed_server(&mut server, take_wire(&state)).unwrap());
    assert_eq!(server_plaintext(&mut server), b"authenticated-body");
}

#[test]
fn native_shutdown_override_is_thread_scoped() {
    let _guard = override_native_shutdown_for_test(TestNativeShutdownOverride::Error(10054));
    std::thread::spawn(|| {
        assert!(test_native_shutdown_override().is_none());
        let _pending = override_native_shutdown_for_test(TestNativeShutdownOverride::Pending);
        assert!(matches!(
            test_native_shutdown_override(),
            Some(TestNativeShutdownOverride::Pending)
        ));
    })
    .join()
    .unwrap();
    assert!(matches!(
        test_native_shutdown_override(),
        Some(TestNativeShutdownOverride::Error(10054))
    ));
}
