// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Byte ownership and transition barriers, independent of socket scheduling.

use std::collections::VecDeque;
use std::io::Cursor;
use std::sync::Arc;
#[cfg(test)]
use std::task::Waker;

use super::*;

fn record(content: &[u8]) -> Vec<u8> {
    let mut wire = vec![23, 3, 3];
    wire.extend_from_slice(&u16::try_from(content.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(content);
    wire
}

#[derive(Default)]
struct TlsFixture {
    incoming: Vec<u8>,
    plaintext: VecDeque<u8>,
    outgoing: VecDeque<u8>,
    closes: usize,
    generate_control: bool,
    fail_input: bool,
}

impl RustlsTlsConnection for TlsFixture {
    fn read_plaintext(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.plaintext.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let count = output.len().min(self.plaintext.len());
        for byte in &mut output[..count] {
            *byte = self.plaintext.pop_front().unwrap();
        }
        Ok(count)
    }

    fn write_plaintext(&mut self, input: &[u8]) -> io::Result<usize> {
        self.outgoing.extend(record(input));
        Ok(input.len())
    }

    fn write_plaintext_vectored(&mut self, inputs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let mut combined = Vec::new();
        for slice in inputs {
            combined.extend_from_slice(slice);
        }
        self.write_plaintext(&combined)
    }

    fn effective_max_plaintext(&self) -> usize {
        16 * 1024
    }

    fn flush_plaintext(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn read_tls(&mut self, reader: &mut dyn io::Read) -> io::Result<usize> {
        let mut bytes = [0; 4096];
        let read = reader.read(&mut bytes)?;
        self.incoming.extend_from_slice(&bytes[..read]);
        Ok(read)
    }

    fn write_tls(&mut self, writer: &mut dyn io::Write) -> io::Result<usize> {
        let written = writer.write(self.outgoing.as_slices().0)?;
        self.outgoing.drain(..written);
        Ok(written)
    }

    fn process_new_packets(&mut self) -> Result<bool, rustls::Error> {
        if self.incoming.len() < 5 {
            return Ok(false);
        }
        assert_eq!(&self.incoming[..3], &[23, 3, 3]);
        let length = usize::from(u16::from_be_bytes([self.incoming[3], self.incoming[4]]));
        if self.incoming.len() < 5 + length {
            return Ok(false);
        }
        assert_eq!(
            self.incoming.len(),
            5 + length,
            "one complete record per delivery"
        );
        self.plaintext.extend(&self.incoming[5..]);
        self.incoming.clear();
        if self.generate_control {
            self.outgoing.extend(record(b"automatic-control"));
        }
        if self.fail_input {
            return Err(rustls::Error::General("fixture rejects input".to_owned()));
        }
        Ok(false)
    }

    fn wants_write(&self) -> bool {
        !self.outgoing.is_empty()
    }

    fn send_close_notify(&mut self) {
        self.closes += 1;
        self.outgoing.extend(record(b"close-notify"));
    }
}

struct IoFixture {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    allow_write: bool,
    allow_flush: bool,
    shutdowns: usize,
}

impl IoFixture {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
            allow_write: true,
            allow_flush: true,
            shutdowns: 0,
        }
    }
}

impl AsyncRead for IoFixture {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let read = self.input.read(output.initialize_unfilled())?;
        output.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for IoFixture {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.allow_write {
            return Poll::Pending;
        }
        self.output.extend_from_slice(input);
        Poll::Ready(Ok(input.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.allow_flush {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdowns += 1;
        Poll::Ready(Ok(()))
    }
}

fn fixture(
    input: Vec<u8>,
) -> (
    RustlsAsyncStream<TlsFixture, IoFixture>,
    RealityDirectControl,
) {
    let control = RealityDirectControl::default();
    let mut stream = RustlsAsyncStream::new(IoFixture::new(input), TlsFixture::default());
    // These tests exercise the owner after authentication. The only production
    // method returning this handle validates Reality identity first.
    stream.state.direct_control = Some(control.clone());
    (stream, control)
}

#[cfg(test)]
#[test]
fn direct_read_drains_plaintext_tail_then_preserves_coalesced_raw_suffix() {
    let mut wire = record(b"frame-tail");
    let record_length = wire.len();
    wire.extend_from_slice(b"raw-suffix");
    let (mut stream, control) = fixture(wire);
    let mut cx = Context::from_waker(Waker::noop());
    let mut first = [0; 5];
    let mut output = ReadBuf::new(&mut first);
    assert!(
        Pin::new(&mut stream)
            .poll_read(&mut cx, &mut output)
            .is_ready()
    );
    assert_eq!(output.filled(), b"frame");
    assert_eq!(stream.io.input.position(), record_length as u64);
    control.request_read();

    let mut tail = [0; 32];
    let mut output = ReadBuf::new(&mut tail);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"-tail");
    let mut output = ReadBuf::new(&mut tail);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"raw-suffix");
    assert_eq!(stream.state.write_framing, WriteFraming::Tls);

    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"still-tls"),
        Poll::Ready(Ok(9))
    ));
    assert_eq!(stream.io.output, record(b"still-tls"));
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(
        stream.state.connection.as_rustls().unwrap().closes, 1,
        "read bypass must not suppress TLS write close"
    );
}

#[cfg(test)]
#[test]
fn direct_write_waits_for_ciphertext_and_flush_before_raw_or_fin() {
    let (mut stream, control) = fixture(Vec::new());
    let mut cx = Context::from_waker(Waker::noop());
    stream.io.allow_write = false;
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"direct-frame"),
        Poll::Ready(Ok(12))
    ));
    control.request_write();
    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut cx, b"raw")
            .is_pending()
    );
    assert_eq!(stream.state.write_framing, WriteFraming::TerminalTlsDrain);
    assert_eq!(stream.io.output, [] as [u8; 0]);

    stream.io.allow_write = true;
    stream.io.allow_flush = false;
    assert!(
        Pin::new(&mut stream)
            .poll_write(&mut cx, b"raw")
            .is_pending()
    );
    assert_eq!(stream.io.output, record(b"direct-frame"));
    assert_eq!(stream.state.write_framing, WriteFraming::TerminalTlsDrain);
    assert!(Pin::new(&mut stream).poll_shutdown(&mut cx).is_pending());
    assert_eq!(stream.io.shutdowns, 0);

    stream.io.allow_flush = true;
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"raw"),
        Poll::Ready(Ok(3))
    ));
    assert_eq!(stream.state.write_framing, WriteFraming::Direct);
    assert!(!control.read_requested());
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let mut expected = record(b"direct-frame");
    expected.extend_from_slice(b"raw");
    assert_eq!(stream.io.output, expected);
    assert_eq!(stream.state.connection.as_rustls().unwrap().closes, 0);
    assert_eq!(stream.io.shutdowns, 1);
}

#[cfg(test)]
#[test]
fn tls_read_error_cannot_inject_an_alert_after_write_bypass() {
    let (mut stream, control) = fixture(record(b"remaining-tls-input"));
    let mut cx = Context::from_waker(Waker::noop());
    control.request_write();
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    stream.state.connection.as_rustls_mut().unwrap().generate_control = true;
    stream.state.connection.as_rustls_mut().unwrap().fail_input = true;
    let mut bytes = [0; 64];
    let mut output = ReadBuf::new(&mut bytes);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut output),
        Poll::Ready(Err(_))
    ));
    assert!(stream.state.connection.as_rustls().unwrap().wants_write());
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.io.output, [] as [u8; 0]);
    assert_eq!(stream.state.connection.as_rustls().unwrap().closes, 0);
}

#[must_use]
/// # Panics
///
/// Panics if the test fixture setup, synchronization primitive, or checked unwrap fails.
pub fn established_tls_pair() -> (ClientConnection, ServerConnection) {
    let certificate = rcgen::generate_simple_self_signed(vec!["direct.test".to_owned()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(certificate.cert);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_config.send_tls13_tickets = 0;
    let mut client = ClientConnection::new(
        Arc::new(client_config),
        rustls::pki_types::ServerName::try_from("direct.test").unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    for _ in 0..32 {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        if !wire.is_empty() {
            let mut input = Cursor::new(wire);
            while input.position() < input.get_ref().len() as u64 {
                server.read_tls(&mut input).unwrap();
                server.process_new_packets().unwrap();
            }
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        if !wire.is_empty() {
            let mut input = Cursor::new(wire);
            while input.position() < input.get_ref().len() as u64 {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
            return (client, server);
        }
    }
    panic!("in-memory TLS handshake did not finish");
}

#[cfg(test)]
#[test]
fn tls_exporter_binds_both_peers_to_the_same_handshake_and_context() {
    use zeroize::Zeroizing;
    let (client, server) = established_tls_pair();
    let client = RustlsAsyncStream::new(IoFixture::new(Vec::new()), client);
    let mut server = RustlsAsyncStream::new(IoFixture::new(Vec::new()), server);
    let mut local = Zeroizing::new([0_u8; 32]);
    let mut remote = Zeroizing::new([0_u8; 32]);
    let label = b"EXPORTER-Weneed-test";
    client.export_keying_material(&mut local[..], label, b"").expect("client exporter");
    server.export_keying_material(&mut remote[..], label, b"").expect("server exporter");
    assert!(local[..] == remote[..], "peers must agree");
    server.export_keying_material(&mut remote[..], label, b"new").expect("context");
    assert!(local[..] != remote[..], "the context must participate");
    server.export_keying_material(&mut remote[..], b"EXPORTER-Weneed-other", b"").expect("label");
    assert!(local[..] != remote[..], "the label must participate");
    let (other, _) = established_tls_pair();
    let other = RustlsAsyncStream::new(IoFixture::new(Vec::new()), other);
    other.export_keying_material(&mut remote[..], label, b"").expect("other connection");
    assert!(local[..] != remote[..], "a second handshake must not reuse the binding");
    server.state.connection = ConnectionBackend::Transitioning;
    let error = server.export_keying_material(&mut remote[..], label, b"")
        .expect_err("export is unavailable during transport handoff");
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(remote.iter().all(|byte| *byte == 0));
}

#[cfg(test)]
#[test]
fn actual_tls_record_and_raw_bytes_coalesced_keep_independent_directions() {
    let (client, mut server) = established_tls_pair();
    server.writer().write_all(b"direct-frame-tail").unwrap();
    let mut incoming = Vec::new();
    while server.wants_write() {
        server.write_tls(&mut incoming).unwrap();
    }
    incoming.extend_from_slice(b"raw-after-record");
    let control = RealityDirectControl::default();
    let mut stream = RustlsAsyncStream::new(IoFixture::new(incoming), client);
    stream.state.direct_control = Some(control.clone());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"last-tls-frame"),
        Poll::Ready(Ok(14))
    ));
    control.request_write();
    assert!(matches!(
        Pin::new(&mut stream).poll_write(&mut cx, b"raw-write"),
        Poll::Ready(Ok(9))
    ));
    assert!(matches!(
        Pin::new(&mut stream).poll_shutdown(&mut cx),
        Poll::Ready(Ok(()))
    ));

    // A completed raw upload and TCP write shutdown leave the reverse TLS
    // direction readable until that direction independently receives Direct.
    let mut frame = [0; 12];
    let mut output = ReadBuf::new(&mut frame);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"direct-frame");
    control.request_read();
    let mut rest = [0; 64];
    let mut output = ReadBuf::new(&mut rest);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"-tail");
    let mut output = ReadBuf::new(&mut rest);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut output),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(output.filled(), b"raw-after-record");

    let mut source = Cursor::new(&stream.io.output);
    let mut boundary = TlsRecordBoundary::default();
    let mut decoded = [0; 32];
    loop {
        server.read_tls(&mut boundary.reader(&mut source)).unwrap();
        server.process_new_packets().unwrap();
        match server.reader().read(&mut decoded) {
            Ok(read) => {
                assert_eq!(&decoded[..read], b"last-tls-frame");
                break;
            }
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::WouldBlock),
        }
    }
    assert!(boundary.is_at_record_boundary());
    let mut raw = Vec::new();
    source.read_to_end(&mut raw).unwrap();
    assert_eq!(raw, b"raw-write", "no trailing outer close_notify record");
}

#[cfg(test)]
#[test]
fn raw_write_keeps_repeated_peer_key_updates_bounded_and_off_the_socket() {
    let (client, mut server) = established_tls_pair();
    let mut incoming = Vec::new();
    // Application data between requests permits more than Rustls' consecutive
    // KeyUpdate limit, so this proves coalescing rather than a rate-limit exit.
    for _ in 0..128 {
        server.refresh_traffic_keys().unwrap();
        server.writer().write_all(b"x").unwrap();
        while server.wants_write() {
            server.write_tls(&mut incoming).unwrap();
        }
    }
    server.writer().write_all(b"corrupt").unwrap();
    while server.wants_write() {
        server.write_tls(&mut incoming).unwrap();
    }
    *incoming.last_mut().unwrap() ^= 1;

    let control = RealityDirectControl::default();
    let mut stream = RustlsAsyncStream::new(IoFixture::new(incoming), client);
    stream.state.direct_control = Some(control.clone());
    let mut cx = Context::from_waker(Waker::noop());
    control.request_write();
    assert!(matches!(
        Pin::new(&mut stream).poll_flush(&mut cx),
        Poll::Ready(Ok(()))
    ));
    for _ in 0..128 {
        let mut content = [0; 1];
        let mut output = ReadBuf::new(&mut content);
        assert!(matches!(
            Pin::new(&mut stream).poll_read(&mut cx, &mut output),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(output.filled(), b"x");
        assert_eq!(stream.io.output, [] as [u8; 0]);
        // A deferred KeyUpdate reply alone is deliberately absent from
        // wants_write; it is coalesced until a TLS message is actually queued.
        assert!(!stream.state.connection.as_rustls().unwrap().wants_write());
    }
    let mut content = [0; 1];
    let mut output = ReadBuf::new(&mut content);
    assert!(matches!(
        Pin::new(&mut stream).poll_read(&mut cx, &mut output),
        Poll::Ready(Err(_))
    ));
    assert_eq!(stream.io.output, [] as [u8; 0]);
    assert!(stream.state.connection.as_rustls().unwrap().wants_write());

    // Inspect retained bytes with public APIs into test memory, never the
    // transport: one KeyUpdate reply plus one terminal alert stay below 64B.
    let mut retained = Vec::new();
    while stream.state.connection.as_rustls().unwrap().wants_write() {
        assert!(stream.state.connection.as_rustls_mut().unwrap().write_tls(&mut retained).unwrap() > 0);
    }
    assert_ne!(retained, [] as [u8; 0]);
    assert!(
        retained.len() <= 64,
        "retained control bytes: {}",
        retained.len()
    );
    assert_eq!(stream.io.output, [] as [u8; 0]);
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn tls13_server_handshake_succeeds_when_peer_closes_before_post_handshake_tickets() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let certificate = rcgen::generate_simple_self_signed(vec!["direct.test".to_owned()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(certificate.cert);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut client_config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    assert!(server_config.send_tls13_tickets > 0);

    let mut client = ClientConnection::new(
        Arc::new(client_config),
        rustls::pki_types::ServerName::try_from("direct.test").unwrap(),
    )
    .unwrap();
    let server = ServerConnection::new(Arc::new(server_config)).unwrap();
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
    let mut server_stream = RustlsAsyncStream::new(server_io, server);

    let server_task = tokio::spawn(async move {
        server_stream.complete_server_handshake().await?;
        Ok::<_, io::Error>(server_stream.negotiated_server_alpn().map(<[u8]>::to_vec))
    });

    // Complete client handshake (sending Client Finished), then immediately drop
    // the transport before reading the server's post-handshake NewSessionTickets.
    let mut buf = [0_u8; 4096];
    loop {
        while client.wants_write() {
            let mut out = Vec::new();
            client.write_tls(&mut out).unwrap();
            client_io.write_all(&out).await.unwrap();
        }
        if !client.is_handshaking() {
            break;
        }
        let n = client_io.read(&mut buf).await.unwrap();
        assert!(n > 0);
        let mut cur = Cursor::new(&buf[..n]);
        while usize::try_from(cur.position()).unwrap_or(usize::MAX) < n {
            client.read_tls(&mut cur).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    assert_eq!(client.alpn_protocol(), Some(b"h2".as_slice()));
    drop(client_io);

    let negotiated = server_task
        .await
        .unwrap()
        .expect("TLS 1.3 handshake must succeed even when peer closes before NewSessionTicket");
    assert_eq!(negotiated.as_deref(), Some(b"h2".as_slice()));
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn tls12_server_handshake_fails_when_peer_closes_before_server_finished() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let certificate = rcgen::generate_simple_self_signed(vec!["direct.test".to_owned()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(certificate.cert);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let client_config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();

    let mut client = ClientConnection::new(
        Arc::new(client_config),
        rustls::pki_types::ServerName::try_from("direct.test").unwrap(),
    )
    .unwrap();
    let server = ServerConnection::new(Arc::new(server_config)).unwrap();
    let (mut client_io, server_io) = tokio::io::duplex(64 * 1024);
    let mut server_stream = RustlsAsyncStream::new(server_io, server);

    let server_task = tokio::spawn(async move { server_stream.complete_server_handshake().await });

    // Send ClientHello, read ServerHelloDone, send ClientKeyExchange+CCS+ClientFinished,
    // then drop before receiving Server Finished: TLS 1.2 server must still report error.
    let mut buf = [0_u8; 4096];
    let mut sent_client_finished = false;
    while !sent_client_finished {
        while client.wants_write() {
            let mut out = Vec::new();
            client.write_tls(&mut out).unwrap();
            client_io.write_all(&out).await.unwrap();
        }
        let n = client_io.read(&mut buf).await.unwrap();
        assert!(n > 0);
        let mut cur = Cursor::new(&buf[..n]);
        while usize::try_from(cur.position()).unwrap_or(usize::MAX) < n {
            client.read_tls(&mut cur).unwrap();
            client.process_new_packets().unwrap();
        }
        if client.wants_write() {
            while client.wants_write() {
                let mut out = Vec::new();
                client.write_tls(&mut out).unwrap();
                client_io.write_all(&out).await.unwrap();
            }
            sent_client_finished = true;
        }
    }
    drop(client_io);

    let err = server_task
        .await
        .unwrap()
        .expect_err("TLS 1.2 handshake must fail when peer closes before Server Finished");
    assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
}

#[cfg(test)]
#[test]
fn peer_closed_write_error_recognizes_not_connected_and_apple_eprototype() {
    for kind in [
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::NotConnected,
    ] {
        assert!(is_peer_closed_write_error(&io::Error::from(kind)));
    }
    #[cfg(target_vendor = "apple")]
    assert!(is_peer_closed_write_error(&io::Error::from_raw_os_error(
        libc::EPROTOTYPE
    )));
    for kind in [
        io::ErrorKind::InvalidInput,
        io::ErrorKind::TimedOut,
        io::ErrorKind::UnexpectedEof,
    ] {
        assert!(!is_peer_closed_write_error(&io::Error::from(kind)));
    }
}

/// Builds a userspace-backed `ActiveKtlsState` from a real in-memory TLS 1.3 handshake for
/// cross-platform unit tests exercising `ConnectionBackend::Ktls` state machines.
///
/// # Panics
///
/// Panics if the local test certificate generation or in-memory TLS 1.3 handshake fails.
#[cfg(all(
    any(test, feature = "test-support"),
    feature = "experimental-vless-raw-async"
))]
#[must_use]
pub fn make_test_reality_ktls_state(
    verification: Option<weneed_reality_wire::RealityCertificateVerification>,
) -> weneed_tls_certs::ktls_stream::ActiveKtlsState {
    use weneed_tls_certs::ktls_stream::{ActiveKtlsState, KtlsSessionMetadata, TlsProtoVersion};

    let cert = rcgen::generate_simple_self_signed(vec!["ktls.test".to_owned()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.enable_secret_extraction = true;
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    server_cfg.send_tls13_tickets = 0;

    let mut client = ClientConnection::new(
        Arc::new(client_cfg),
        rustls::pki_types::ServerName::try_from("ktls.test").unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(Arc::new(server_cfg)).unwrap();
    for _ in 0..32 {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        if !wire.is_empty() {
            let mut input = Cursor::new(wire);
            while input.position() < input.get_ref().len() as u64 {
                server.read_tls(&mut input).unwrap();
                server.process_new_packets().unwrap();
            }
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        if !wire.is_empty() {
            let mut input = Cursor::new(wire);
            while input.position() < input.get_ref().len() as u64 {
                client.read_tls(&mut input).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        if !client.is_handshaking() && !server.is_handshaking() && !client.wants_write() {
            break;
        }
    }
    let secrets = client.dangerous_extract_secrets().unwrap();
    let meta = KtlsSessionMetadata {
        alpn_protocol: None,
        protocol_version: Some(ProtocolVersion::TLSv1_3),
        peer_certificates: None,
        server_name: None,
        reality_verification: verification,
        effective_max_plaintext: 16_384,
    };
    ActiveKtlsState::from_extracted_userspace(
        TlsProtoVersion::Tls13,
        secrets,
        meta,
        Vec::new(),
        None,
    )
    .unwrap()
}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[test]
fn direct_control_if_available_enforces_backend_and_authentication_matrix() {
    use weneed_reality_wire::RealityCertificateVerification;

    // 1. Authenticated non-Vision kTLS: optional API yields Ok(None), strict API still rejects.
    let mut auth_ktls = RustlsAsyncStream::<PhysicalRealityClientConnection, IoFixture>::from_test_ktls_state(
        IoFixture::new(Vec::new()),
        make_test_reality_ktls_state(Some(RealityCertificateVerification::RealityAuthenticated)),
        false,
    );
    assert!(
        auth_ktls.direct_control_if_available().unwrap().is_none(),
        "authenticated non-Vision kTLS must return Ok(None)"
    );
    assert_eq!(
        auth_ktls.direct_control().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied,
        "strict direct_control() must continue rejecting active kTLS"
    );

    // 2. Vision on kTLS must be rejected.
    let mut vision_ktls =
        RustlsAsyncStream::<PhysicalRealityClientConnection, IoFixture>::from_test_ktls_state(
            IoFixture::new(Vec::new()),
            make_test_reality_ktls_state(Some(
                RealityCertificateVerification::RealityAuthenticated,
            )),
            true,
        );
    assert_eq!(
        vision_ktls.direct_control_if_available().unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );

    // 3. Non-authenticated / missing verification metadata on kTLS must be rejected.
    for invalid_verification in [
        Some(RealityCertificateVerification::Pending),
        Some(RealityCertificateVerification::WebPkiFallback),
        None,
    ] {
        let mut unauth_ktls =
            RustlsAsyncStream::<PhysicalRealityClientConnection, IoFixture>::from_test_ktls_state(
                IoFixture::new(Vec::new()),
                make_test_reality_ktls_state(invalid_verification),
                false,
            );
        assert_eq!(
            unauth_ktls.direct_control_if_available().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "kTLS with verification {invalid_verification:?} must be rejected"
        );
    }

    // 4. Transitioning backend must be rejected.
    let mut transitioning =
        RustlsAsyncStream::<PhysicalRealityClientConnection, IoFixture>::from_test_ktls_state(
            IoFixture::new(Vec::new()),
            make_test_reality_ktls_state(Some(
                RealityCertificateVerification::RealityAuthenticated,
            )),
            false,
        );
    transitioning.state.connection = ConnectionBackend::Transitioning;
    assert_eq!(
        transitioning
            .direct_control_if_available()
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    // 5. Rustls handshaking / unauthenticated stream must be rejected.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .cloned()
        .collect::<rustls::RootCertStore>();
    let fallback = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let factory = weneed_transport_core::RealityClientConnectionFactory::new(
        [26, 6, 27],
        [0x55; 32],
        &[0x01, 0x02, 0x03, 0x04],
        provider,
        fallback,
        None,
    )
    .unwrap();
    let pending_conn = factory
        .lease()
        .unwrap()
        .into_connection(rustls::pki_types::ServerName::try_from("ktls.test").unwrap())
        .unwrap();
    let mut pending_rustls = RustlsAsyncStream::new(IoFixture::new(Vec::new()), pending_conn);
    assert_eq!(
        pending_rustls
            .direct_control_if_available()
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn rustls_async_stream_write_vectored_coalesces_header_and_payload() {
    let mut stream = RustlsAsyncStream::new(IoFixture::new(Vec::new()), TlsFixture::default());
    assert!(stream.is_write_vectored());
    let header = [0x11_u8; 9];
    let payload = vec![0x22_u8; 16_375];
    let empty: [u8; 0] = [];
    let slices = [
        io::IoSlice::new(&empty),
        io::IoSlice::new(&header),
        io::IoSlice::new(&empty),
        io::IoSlice::new(&payload),
    ];
    let written = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_write_vectored(cx, &slices))
        .await
        .expect("vectored write");
    assert_eq!(written, 16_384);
    tokio::io::AsyncWriteExt::flush(&mut stream)
        .await
        .expect("flush coalesced record");
    // TlsFixture::write_plaintext wraps each call into one fake record: 5-byte header + payload.
    assert_eq!(stream.io.output.len(), 5 + 16_384);
    assert_eq!(&stream.io.output[..3], &[23, 3, 3]);
    let rec_len = usize::from(u16::from_be_bytes([
        stream.io.output[3],
        stream.io.output[4],
    ]));
    assert_eq!(rec_len, 16_384);
}
