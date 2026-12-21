// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adversarial unit and wire-level tests for `VisionMuxCarrierIo` covering:
//! 1. `poll_flush` and `poll_shutdown` driving buffered writes to completion.
//! 2. Post-`CMD=0x02` peer TLS 1.3 `KeyUpdate` and alert races emitting zero outer TLS bytes.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use weneed_vision_core::{FrameEncoder, PaddingParameters, VisionCommand};

use super::VisionMuxCarrierIo;
use weneed_stream_transport::reality_async::RustlsAsyncStream;
use weneed_stream_transport::reality_direct::RealityDirectControl;

const TEST_USER_ID: [u8; 16] = *b"0123456789abcdef";

struct ReadFault {
    polls: Arc<AtomicUsize>,
    kind: io::ErrorKind,
}

impl AsyncRead for ReadFault {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        Poll::Ready(Err(io::Error::new(self.kind, "injected carrier read failure")))
    }
}

#[tokio::test]
async fn vision_mux_failed_reads_never_turn_into_eof_or_break_the_writer() {
    for (kind, expected) in [
        (io::ErrorKind::ConnectionReset, io::ErrorKind::ConnectionReset),
        (io::ErrorKind::Interrupted, io::ErrorKind::ConnectionAborted),
    ] {
        let polls = Arc::new(AtomicUsize::new(0));
        let mut carrier = VisionMuxCarrierIo::new(
            ReadFault { polls: Arc::clone(&polls), kind },
            tokio::io::sink(),
            Vec::new(),
            TEST_USER_ID,
        );
        for _ in 0..2 {
            let error = carrier.read(&mut [0]).await.expect_err("terminal read");
            assert_eq!(error.kind(), expected);
        }
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        carrier.write_all(b"other half").await.expect("independent upload");
        carrier.shutdown().await.expect("close upload");
    }
}

#[tokio::test]
async fn vision_mux_empty_read_has_no_carrier_side_effects() {
    let polls = Arc::new(AtomicUsize::new(0));
    let mut carrier = VisionMuxCarrierIo::new(
        ReadFault { polls: Arc::clone(&polls), kind: io::ErrorKind::ConnectionReset },
        tokio::io::sink(),
        Vec::new(),
        TEST_USER_ID,
    );
    assert_eq!(carrier.read(&mut []).await.expect("no capacity"), 0);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
}

struct ShutdownFault {
    wait: tokio::sync::oneshot::Receiver<()>,
    error: io::ErrorKind,
}

impl AsyncWrite for ShutdownFault {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.wait).poll(cx)).expect("release shutdown");
        Poll::Ready(Err(self.error.into()))
    }
}

#[tokio::test]
async fn vision_mux_shutdown_fences_flush_and_latches_the_first_error() {
    for (error, expected) in [
        (io::ErrorKind::Interrupted, io::ErrorKind::ConnectionAborted),
        (io::ErrorKind::BrokenPipe, io::ErrorKind::BrokenPipe),
    ] {
        for parked in [false, true] {
            let (release, wait) = tokio::sync::oneshot::channel();
            let mut carrier = VisionMuxCarrierIo::new(
                tokio::io::empty(), ShutdownFault { wait, error }, Vec::new(), TEST_USER_ID,
            );
            if parked {
                std::future::poll_fn(|cx| {
                    assert!(Pin::new(&mut carrier).poll_shutdown(cx).is_pending());
                    assert!(Pin::new(&mut carrier).poll_flush(cx).is_pending());
                    Poll::Ready(())
                }).await;
            }
            release.send(()).expect("signal shutdown");
            let failure = std::future::poll_fn(|cx| {
                if parked { Pin::new(&mut carrier).poll_flush(cx) } else { Pin::new(&mut carrier).poll_shutdown(cx) }
            }).await.expect_err("failed close");
            assert_eq!(failure.kind(), expected);
            if error == io::ErrorKind::Interrupted {
                assert_eq!(failure.get_ref().and_then(|e| e.downcast_ref::<io::Error>()).map(io::Error::kind), Some(error));
            }
            assert_eq!(carrier.shutdown().await.expect_err("repeated close").kind(), expected);
            assert_eq!(carrier.flush().await.expect_err("repeated flush").kind(), expected);
            assert_eq!(carrier.write(b"after close").await.expect_err("later write").kind(), expected);
        }
    }
}

fn build_tls13_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(content_type);
    out.extend_from_slice(&[0x03, 0x03]);
    let len = u16::try_from(payload.len()).expect("TLS record payload fits u16");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn synthetic_inner_tls13_client_hello() -> Vec<u8> {
    // Minimal TLS 1.3 ClientHello with supported_versions extension (0x002b -> 0x0304)
    // recognized by `weneed-vision-core` classifier.
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites: TLS_AES_128_GCM_SHA256
    body.extend_from_slice(&[0x01, 0x00]); // compression_methods: null
    let exts = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]; // supported_versions: TLS 1.3
    let ext_len = u16::try_from(exts.len()).expect("exts fit u16");
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // HandshakeType::ClientHello
    let len_bytes = u32::try_from(body.len()).expect("ClientHello fits u32").to_be_bytes();
    hs.extend_from_slice(&len_bytes[1..4]);
    hs.extend_from_slice(&body);
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    let rec_len = u16::try_from(hs.len()).expect("ClientHello record fits u16");
    rec.extend_from_slice(&rec_len.to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn synthetic_inner_tls13_server_hello() -> Vec<u8> {
    // Minimal TLS 1.3 ServerHello with supported_versions extension (0x002b -> 0x0304).
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(&[0x22; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
    body.push(0); // compression_method
    let exts = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]; // supported_versions: TLS 1.3
    let ext_len = u16::try_from(exts.len()).expect("exts fit u16");
    body.extend_from_slice(&ext_len.to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x02); // HandshakeType::ServerHello
    let len_bytes = u32::try_from(body.len()).expect("ServerHello fits u32").to_be_bytes();
    hs.extend_from_slice(&len_bytes[1..4]);
    hs.extend_from_slice(&body);
    build_tls13_record(0x16, &hs)
}

struct GatedWriterState {
    release: AtomicBool,
    written: Mutex<Vec<u8>>,
    flush_calls: AtomicUsize,
    shutdown_calls: AtomicUsize,
    waker: Mutex<Option<Waker>>,
}

struct GatedWriter {
    state: Arc<GatedWriterState>,
}

impl GatedWriter {
    fn new() -> (Self, Arc<GatedWriterState>) {
        let state = Arc::new(GatedWriterState {
            release: AtomicBool::new(false),
            written: Mutex::new(Vec::new()),
            flush_calls: AtomicUsize::new(0),
            shutdown_calls: AtomicUsize::new(0),
            waker: Mutex::new(None),
        });
        (
            Self {
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl AsyncWrite for GatedWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.state.release.load(Ordering::Acquire) {
            *self.state.waker.lock().expect("lock gated waker") = Some(cx.waker().clone());
            return Poll::Pending;
        }
        self.state
            .written
            .lock()
            .expect("lock gated buffer")
            .extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.flush_calls.fetch_add(1, Ordering::AcqRel);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.shutdown_calls.fetch_add(1, Ordering::AcqRel);
        Poll::Ready(Ok(()))
    }
}

fn encode_vision_continue_frame(payload: &[u8]) -> Vec<u8> {
    let mut encoder = FrameEncoder::new(TEST_USER_ID);
    let prep = encoder
        .prepare(payload, 0, VisionCommand::Continue)
        .expect("encode Vision Continue frame");
    let op = prep.operation();
    let wire = prep.into_bytes();
    encoder
        .complete_write(op)
        .expect("complete Vision Continue frame");
    wire
}

async fn assert_poll_flush_drives_pending_write_fut() {
    let (writer, state) = GatedWriter::new();
    let (_client_rd, server_rd) = tokio::io::duplex(4096);
    let direct = RealityDirectControl::default();
    let mut carrier = VisionMuxCarrierIo::new_vless_tcp(
        server_rd,
        writer,
        Vec::new(),
        TEST_USER_ID,
        PaddingParameters::default(),
        Some(direct),
        None,
    );
    let payload = b"backpressured-flush-payload";
    std::future::poll_fn(|cx| {
        let poll = Pin::new(&mut carrier).poll_write(cx, payload);
        assert!(matches!(poll, Poll::Ready(Ok(n)) if n == payload.len()));
        assert!(Pin::new(&mut carrier).poll_write(cx, b"cancelled").is_pending());
        assert!(Pin::new(&mut carrier).poll_flush(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    state.release.store(true, Ordering::Release);
    if let Some(waker) = state.waker.lock().expect("lock waker").take() {
        waker.wake();
    }
    carrier
        .flush()
        .await
        .expect("poll_flush must drive pending write_fut and flush inner writer");
    assert!(
        !state.written.lock().expect("lock written").is_empty(),
        "pending write_fut bytes must have been committed during poll_flush"
    );
    assert!(
        state.flush_calls.load(Ordering::Acquire) >= 1,
        "inner writer poll_flush must be invoked"
    );
}

async fn assert_poll_shutdown_drives_pending_write_fut() {
    let (writer, state) = GatedWriter::new();
    let (mut peer_wr, server_rd) = tokio::io::duplex(4096);
    let direct = RealityDirectControl::default();
    let mut carrier = VisionMuxCarrierIo::new_vless_tcp(
        server_rd,
        writer,
        Vec::new(),
        TEST_USER_ID,
        PaddingParameters::default(),
        Some(direct.clone()),
        None,
    );

    // Feed an inner TLS 1.3 ClientHello on uplink so Vision classifies TLS 1.3.
    let client_hello = synthetic_inner_tls13_client_hello();
    let wire_ch = encode_vision_continue_frame(&client_hello);
    peer_wr
        .write_all(&wire_ch)
        .await
        .expect("write uplink ClientHello");
    let mut decoded_ch = vec![0u8; client_hello.len()];
    carrier
        .read_exact(&mut decoded_ch)
        .await
        .expect("read classified uplink ClientHello");
    assert_eq!(decoded_ch, client_hello);

    // Downlink first writes ServerHello (classified as TLS 1.3), then writes
    // The transition remains buffered until the underlying writer is released.
    state.release.store(true, Ordering::Release);
    carrier
        .write_all(&synthetic_inner_tls13_server_hello())
        .await
        .expect("write inner ServerHello to classify TLS 1.3");
    state.release.store(false, Ordering::Release);
    let downlink_app = build_tls13_record(0x17, &[0xAB; 48]);
    std::future::poll_fn(|cx| {
        let poll = Pin::new(&mut carrier).poll_write(cx, &downlink_app);
        assert!(matches!(poll, Poll::Ready(Ok(n)) if n == downlink_app.len()));
        assert!(Pin::new(&mut carrier).poll_write(cx, b"cancelled").is_pending());
        assert!(Pin::new(&mut carrier).poll_shutdown(cx).is_pending());
        Poll::Ready(())
    })
    .await;

    state.release.store(true, Ordering::Release);
    if let Some(waker) = state.waker.lock().expect("lock waker").take() {
        waker.wake();
    }
    carrier
        .shutdown()
        .await
        .expect("poll_shutdown must drive pending write_fut then invoke inner shutdown");
    assert!(
        direct.write_requested(),
        "pending direct-transition write_fut must request direct write before shutdown"
    );
    assert_eq!(
        state.shutdown_calls.load(Ordering::Acquire),
        1,
        "inner writer shutdown must be called exactly once after pending write_fut finishes"
    );
    assert!(
        !state.written.lock().expect("lock written").is_empty(),
        "pending direct-transition write_fut must emit its bytes before shutdown"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn vision_mux_carrier_poll_flush_and_poll_shutdown_drive_pending_write_fut() {
    assert_poll_flush_drives_pending_write_fut().await;
    assert_poll_shutdown_drives_pending_write_fut().await;
}

struct TapDuplex {
    inner: tokio::io::DuplexStream,
    s2c_capture: Arc<Mutex<Vec<u8>>>,
    injected_c2s: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for TapDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        {
            let mut injected = self.injected_c2s.lock().expect("lock injected c2s");
            if !injected.is_empty() {
                let take = injected.len().min(buf.remaining());
                buf.put_slice(&injected[..take]);
                injected.drain(..take);
                return Poll::Ready(Ok(()));
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TapDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            self.s2c_capture
                .lock()
                .expect("lock s2c capture")
                .extend_from_slice(&buf[..*n]);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn build_test_tls_configs(
    version: &'static rustls::SupportedProtocolVersion,
) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("self-sign CA");
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("generate leaf key");
    let mut leaf_params =
        CertificateParams::new(vec!["vision-race.test".to_owned()]).expect("leaf params");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).expect("sign leaf");

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(issuer.der().to_vec()))
        .expect("add CA root");
    let client_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[version])
        .expect("client TLS version")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .expect("server TLS version")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("server cert");
    server_cfg.send_tls13_tickets = 0;
    (Arc::new(client_cfg), Arc::new(server_cfg))
}

fn build_test_tls13_configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    build_test_tls_configs(&rustls::version::TLS13)
}

#[tokio::test(flavor = "current_thread")]
async fn vision_mux_carrier_post_direct_peer_alert_race_emits_zero_outer_tls_bytes() {
    let (client_cfg, server_cfg) = build_test_tls13_configs();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let s2c_capture = Arc::new(Mutex::new(Vec::<u8>::new()));
    let injected_c2s = Arc::new(Mutex::new(Vec::<u8>::new()));
    let tapped_server_io = TapDuplex {
        inner: server_io,
        s2c_capture: Arc::clone(&s2c_capture),
        injected_c2s: Arc::clone(&injected_c2s),
    };

    let client_conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from("vision-race.test").expect("server name"),
    )
    .expect("create client conn");
    let server_conn = ServerConnection::new(server_cfg).expect("create server conn");

    let mut client_tls = RustlsAsyncStream::new(client_io, client_conn);
    let mut server_tls = RustlsAsyncStream::new(tapped_server_io, server_conn);

    tokio::try_join!(
        client_tls.complete_client_handshake(),
        server_tls.complete_server_handshake(),
    )
    .expect("complete outer TLS 1.3 handshake");

    let direct = server_tls
        .server_direct_control(
            crate::reality_server_async_handshake::AuthenticatedRealityServerProof::new_authenticated(),
        )
        .expect("acquire server direct control");
    let (srv_rd, srv_wr) = tokio::io::split(server_tls);
    let mut carrier = VisionMuxCarrierIo::new_vless_tcp(
        srv_rd,
        srv_wr,
        Vec::new(),
        TEST_USER_ID,
        PaddingParameters::default(),
        Some(direct.clone()),
        None,
    );

    // Send inner TLS 1.3 ClientHello inside a Vision Continue frame from the outer client.
    let inner_client_hello = synthetic_inner_tls13_client_hello();
    let wire_ch = encode_vision_continue_frame(&inner_client_hello);
    client_tls
        .write_all(&wire_ch)
        .await
        .expect("send framed ClientHello over outer TLS");
    client_tls.flush().await.expect("flush framed ClientHello");

    let mut decoded_ch = vec![0u8; inner_client_hello.len()];
    carrier
        .read_exact(&mut decoded_ch)
        .await
        .expect("server carrier reads inner ClientHello");
    assert_eq!(decoded_ch, inner_client_hello);

    // Server carrier writes inner ServerHello (classifies TLS 1.3) then inner ApplicationData,
    // emitting CMD=0x02 inside outer TLS, requesting direct write before flushing, and retiring outer TLS.
    let inner_server_hello = synthetic_inner_tls13_server_hello();
    let inner_app = build_tls13_record(0x17, &[0xCD; 64]);
    carrier
        .write_all(&inner_server_hello)
        .await
        .expect("server carrier writes inner ServerHello");
    carrier
        .write_all(&inner_app)
        .await
        .expect("server carrier writes downlink direct-transition ApplicationData");
    assert!(
        direct.write_requested() && direct.snapshot().write_committed,
        "VisionMuxCarrierIo must request and commit direct write during CMD=0x02 transition"
    );

    // Record exact byte length on outer wire immediately after CMD=0x02 commit.
    let raw_marker = build_tls13_record(0x17, &[0xEF; 80]);
    carrier
        .write_all(&raw_marker)
        .await
        .expect("server writes raw post-direct inner TLS record");
    let s2c_before_race = s2c_capture.lock().expect("lock s2c").len();
    assert!(
        s2c_capture.lock().expect("lock s2c").ends_with(&raw_marker),
        "raw post-direct record must appear verbatim at the end of s2c wire"
    );

    // Inject a malformed outer TLS record on the client->server read path (triggering rustls
    // `process_new_packets() -> Err`, which would otherwise write a fatal TLS Alert). Because the
    // server write side is in Direct mode, zero outer TLS Alert bytes may appear on s2c.
    let corrupt_outer_tls = build_tls13_record(0x17, &[0xFF; 32]);
    injected_c2s
        .lock()
        .expect("lock injected c2s")
        .extend_from_slice(&corrupt_outer_tls);

    let mut read_buf = [0u8; 64];
    let read_err = carrier
        .read(&mut read_buf)
        .await
        .expect_err("server must reject malformed outer TLS ciphertext");
    assert_eq!(read_err.kind(), io::ErrorKind::InvalidData);

    let s2c_after_race = s2c_capture.lock().expect("lock s2c").clone();
    assert_eq!(
        s2c_after_race.len(),
        s2c_before_race,
        "server must emit zero outer TLS alert/control bytes after CMD=0x02 direct transition"
    );

    carrier.shutdown().await.expect("direct write shutdown");
    assert_eq!(
        s2c_capture.lock().expect("lock s2c").len(),
        s2c_before_race,
        "direct shutdown must emit zero outer TLS close_notify bytes"
    );
}

async fn assert_plain_tls13_direct_control_and_bypass() {
    let (client_cfg, server_cfg) = build_test_tls_configs(&rustls::version::TLS13);
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let client_conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from("vision-race.test").expect("server name"),
    )
    .expect("create TLS 1.3 client conn");
    let server_conn = ServerConnection::new(server_cfg).expect("create TLS 1.3 server conn");
    let mut client_tls = RustlsAsyncStream::new(client_io, client_conn);
    let mut server_tls = RustlsAsyncStream::new(server_io, server_conn);

    // Incomplete handshakes must fail closed on both sides.
    assert_eq!(
        client_tls
            .client_tls_direct_control_if_available()
            .expect_err("handshaking client must refuse direct control")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        server_tls
            .tls_server_direct_control()
            .expect_err("handshaking server must refuse direct control")
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    tokio::try_join!(
        client_tls.complete_client_handshake(),
        server_tls.complete_server_handshake(),
    )
    .expect("complete plain TLS 1.3 handshake");

    let cli_ctrl = client_tls
        .client_tls_direct_control_if_available()
        .expect("completed TLS 1.3 client direct control result")
        .expect("completed TLS 1.3 client must grant direct control");
    let srv_ctrl = server_tls
        .tls_server_direct_control()
        .expect("completed TLS 1.3 server must grant direct control");

    cli_ctrl.request_write();
    srv_ctrl.request_read();
    client_tls.flush().await.expect("commit client direct write");
    let raw_payload = b"plain-tls13-direct-bypass-raw-bytes";
    client_tls
        .write_all(raw_payload)
        .await
        .expect("write raw payload in direct mode");
    client_tls.shutdown().await.expect("direct TCP shutdown");

    let mut received = Vec::new();
    server_tls
        .read_to_end(&mut received)
        .await
        .expect("server reads raw direct bytes to EOF");
    assert_eq!(received, raw_payload);

    let cli_closure = client_tls.closure_snapshot();
    assert!(
        cli_closure.local_close_notify_flushed_at.is_none(),
        "direct TLS 1.3 shutdown must NOT send outer close_notify"
    );
    assert!(
        cli_closure.local_shutdown_at.is_some(),
        "direct TLS 1.3 shutdown must still record local transport shutdown"
    );
    assert!(
        server_tls.closure_snapshot().peer_close_notify_at.is_none(),
        "direct TLS 1.3 EOF must NOT record outer peer close_notify"
    );
}

async fn assert_plain_tls12_refuses_direct_and_keeps_close_notify() {
    let (client_cfg, server_cfg) = build_test_tls_configs(&rustls::version::TLS12);
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let client_conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from("vision-race.test").expect("server name"),
    )
    .expect("create TLS 1.2 client conn");
    let server_conn = ServerConnection::new(server_cfg).expect("create TLS 1.2 server conn");
    let mut client_tls = RustlsAsyncStream::new(client_io, client_conn);
    let mut server_tls = RustlsAsyncStream::new(server_io, server_conn);

    tokio::try_join!(
        client_tls.complete_client_handshake(),
        server_tls.complete_server_handshake(),
    )
    .expect("complete plain TLS 1.2 handshake");

    assert!(
        client_tls
            .client_tls_direct_control_if_available()
            .expect("TLS 1.2 client must downgrade cleanly to None")
            .is_none(),
        "outer TLS 1.2 client must NEVER grant direct control"
    );
    assert_eq!(
        server_tls
            .tls_server_direct_control()
            .expect_err("outer TLS 1.2 server must refuse direct control")
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    // Normal outer TLS 1.2 payload and close_notify remain intact.
    client_tls
        .write_all(b"tls12-normal-body")
        .await
        .expect("write TLS 1.2 payload");
    client_tls.shutdown().await.expect("TLS 1.2 client shutdown");

    let mut received = Vec::new();
    server_tls
        .read_to_end(&mut received)
        .await
        .expect("server reads TLS 1.2 payload to close_notify");
    assert_eq!(received, b"tls12-normal-body");
    server_tls.shutdown().await.expect("TLS 1.2 server shutdown");

    assert!(
        client_tls
            .closure_snapshot()
            .local_close_notify_flushed_at
            .is_some(),
        "outer TLS 1.2 client must flush clean close_notify"
    );
    assert!(
        server_tls.closure_snapshot().peer_close_notify_at.is_some(),
        "outer TLS 1.2 server must observe peer close_notify"
    );
}

async fn assert_post_close_notify_tls13_refuses_direct_control() {
    let (client_cfg, server_cfg) = build_test_tls_configs(&rustls::version::TLS13);
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let client_conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from("vision-race.test").expect("server name"),
    )
    .expect("create post-close TLS 1.3 client conn");
    let server_conn =
        ServerConnection::new(server_cfg).expect("create post-close TLS 1.3 server conn");
    let mut client_tls = RustlsAsyncStream::new(client_io, client_conn);
    let mut server_tls = RustlsAsyncStream::new(server_io, server_conn);

    tokio::try_join!(
        client_tls.complete_client_handshake(),
        server_tls.complete_server_handshake(),
    )
    .expect("complete post-close TLS 1.3 handshake");

    client_tls.shutdown().await.expect("send client close_notify");
    server_tls.shutdown().await.expect("send server close_notify");

    assert_eq!(
        client_tls
            .client_tls_direct_control_if_available()
            .expect_err("post-close_notify client must refuse direct control")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        server_tls
            .tls_server_direct_control()
            .expect_err("post-close_notify server must refuse direct control")
            .kind(),
        io::ErrorKind::PermissionDenied
    );
}

#[tokio::test(flavor = "current_thread")]
async fn plain_tls_direct_control_grants_tls13_and_refuses_tls12_handshaking_and_post_close_notify()
{
    assert_plain_tls13_direct_control_and_bypass().await;
    assert_plain_tls12_refuses_direct_and_keeps_close_notify().await;
    assert_post_close_notify_tls13_refuses_direct_control().await;
}

fn encode_vision_direct_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0x02);
    let len = u16::try_from(payload.len()).expect("payload length fits u16");
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

async fn assert_carrier_without_direct_control_stays_unavailable(is_trojan: bool) {
    let (mut client_side, server_side) = tokio::io::duplex(64 * 1024);
    let (srv_rd, srv_wr) = tokio::io::split(server_side);
    let mut carrier = if is_trojan {
        VisionMuxCarrierIo::new_trojan_tcp(
            srv_rd,
            srv_wr,
            Vec::new(),
            TEST_USER_ID,
            PaddingParameters::default(),
            None,
        )
    } else {
        VisionMuxCarrierIo::new_vless_tcp(
            srv_rd,
            srv_wr,
            Vec::new(),
            TEST_USER_ID,
            PaddingParameters::default(),
            None,
            None,
        )
    };

    let inner_client_hello = synthetic_inner_tls13_client_hello();
    let framed_ch = encode_vision_continue_frame(&inner_client_hello);
    client_side
        .write_all(&framed_ch)
        .await
        .expect("write framed inner ClientHello");
    let mut decoded_ch = vec![0u8; inner_client_hello.len()];
    carrier
        .read_exact(&mut decoded_ch)
        .await
        .expect("carrier reads inner ClientHello");
    assert_eq!(decoded_ch, inner_client_hello);

    // Server writes inner TLS 1.3 ServerHello + ApplicationData. Without a direct control
    // handle, capability MUST downgrade to Unavailable and NEVER emit CMD=0x02 on wire.
    let inner_server_hello = synthetic_inner_tls13_server_hello();
    let inner_app = build_tls13_record(0x17, &[0xAB; 64]);
    carrier
        .write_all(&inner_server_hello)
        .await
        .expect("carrier writes inner ServerHello");
    carrier
        .write_all(&inner_app)
        .await
        .expect("carrier writes inner ApplicationData");
    carrier.flush().await.expect("carrier flushes downlink");

    let mut downlink_wire = vec![0u8; 4096];
    let n = client_side
        .read(&mut downlink_wire)
        .await
        .expect("read downlink Vision frames");
    downlink_wire.truncate(n);
    assert!(
        downlink_wire.len() > 16 && downlink_wire[..16] == TEST_USER_ID,
        "downlink must start with Vision UUID/sync marker"
    );
    let mut pos = 16usize;
    while pos + 5 <= downlink_wire.len() {
        let cmd = downlink_wire[pos];
        assert_ne!(
            cmd, 0x02,
            "carrier without direct control must NEVER emit CMD=0x02 Direct (trojan={is_trojan})"
        );
        let content_len =
            usize::from(u16::from_be_bytes([downlink_wire[pos + 1], downlink_wire[pos + 2]]));
        let pad_len =
            usize::from(u16::from_be_bytes([downlink_wire[pos + 3], downlink_wire[pos + 4]]));
        pos = pos + 5 + content_len + pad_len;
        if cmd == 0x01 {
            break;
        }
    }

    // Injecting an uplink CMD=0x02 Direct frame must fail closed with InvalidData.
    let injected_direct = encode_vision_direct_frame(&build_tls13_record(0x17, &[0x99; 32]));
    client_side
        .write_all(&injected_direct)
        .await
        .expect("inject uplink CMD=0x02 frame");
    let mut probe = [0u8; 64];
    let err = carrier
        .read(&mut probe)
        .await
        .expect_err("carrier without direct control must reject injected CMD=0x02");
    let vision_err = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<weneed_vision_core::VisionReaderError>());
    assert!(
        matches!(
            vision_err,
            Some(weneed_vision_core::VisionReaderError::UnsupportedDirect)
        ),
        "injected CMD=0x02 without direct control must fail closed with UnsupportedDirect, got {err:?}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn anti_split_vision_mux_carrier_downgrades_to_unavailable_when_direct_absent() {
    assert_carrier_without_direct_control_stays_unavailable(false).await;
    assert_carrier_without_direct_control_stays_unavailable(true).await;
}

async fn establish_loopback_raw_tls(
    version: &'static rustls::SupportedProtocolVersion,
) -> (
    crate::raw_tls_async::RawTlsAsyncStream,
    tokio::task::JoinHandle<()>,
) {
    let (client_cfg, server_cfg) = build_test_tls_configs(version);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback TLS listener");
    let addr = listener.local_addr().expect("listener local_addr");
    let srv_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept loopback client");
        let conn = ServerConnection::new(server_cfg).expect("server conn");
        let mut srv = RustlsAsyncStream::new(tcp, conn);
        let _ = srv.complete_server_handshake().await;
        let mut drain = [0u8; 32];
        let _ = srv.read(&mut drain).await;
    });
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect loopback TLS");
    let cli_conn = ClientConnection::new(
        client_cfg,
        ServerName::try_from("vision-race.test").expect("server name"),
    )
    .expect("client conn");
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let mut raw_tls = crate::raw_tls_async::RawTlsAsyncStream::new(tcp, cli_conn, facts);
    raw_tls
        .complete_handshake()
        .await
        .expect("complete RawTlsAsyncStream handshake");
    (raw_tls, srv_task)
}

#[tokio::test(flavor = "current_thread")]
async fn owned_raw_io_gates_plain_tls_direct_by_version_prefixed_and_shadowsocks() {
    let counters = crate::vless_raw_state::RawCounters::default();

    // Plain TLS 1.3 pure TCP grants direct control; wrapping in Shadowsocks revokes it.
    let (tls13, srv1) = establish_loopback_raw_tls(&rustls::version::TLS13).await;
    let facts1 = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let mut owned1 = crate::vless_raw_io::OwnedRawIo::new(
        crate::vless_raw_io::RawIo::Tls(Box::new(tls13)),
        facts1,
        &counters,
    )
    .expect("wrap plain TLS 1.3 in OwnedRawIo");
    assert!(
        owned1.has_direct_control(),
        "pure-TCP plain TLS 1.3 OwnedRawIo must acquire direct control"
    );

    let ss_cfg = weneed_config_adapter::parse_native_config_json(
        r#"{
            "inbound": [{"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [{
                "tag": "trj-ss",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"serverName": "vision-race.test"}},
                "settings": {
                    "password": "pw",
                    "shadowsocks": {"method": "aes-128-gcm", "password": "ss-pw"}
                }
            }],
            "route": {"final": "trj-ss"}
        }"#,
    )
    .expect("parse Trojan Shadowsocks test config");
    let ss_plan = match ss_cfg.outbounds()[0].protocol() {
        weneed_config_adapter::OutboundProtocolPlan::Trojan(trj) => trj
            .shadowsocks()
            .expect("Trojan Shadowsocks plan"),
        _ => panic!("expected Trojan outbound"),
    };
    owned1
        .wrap_shadowsocks(ss_plan)
        .expect("wrap OwnedRawIo in Shadowsocks AEAD");
    assert!(
        !owned1.has_direct_control(),
        "wrap_shadowsocks must revoke any previously extracted direct control"
    );
    drop(owned1);
    let _ = srv1.await;

    // Plain TLS 1.2 pure TCP must never acquire direct control.
    let (tls12, srv2) = establish_loopback_raw_tls(&rustls::version::TLS12).await;
    let facts2 = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let owned2 = crate::vless_raw_io::OwnedRawIo::new(
        crate::vless_raw_io::RawIo::Tls(Box::new(tls12)),
        facts2,
        &counters,
    )
    .expect("wrap plain TLS 1.2 in OwnedRawIo");
    assert!(
        !owned2.has_direct_control(),
        "pure-TCP plain TLS 1.2 OwnedRawIo must NOT acquire direct control"
    );
    drop(owned2);
    let _ = srv2.await;

    // Prefixed (TCP HTTP header obfuscation) wrapping plain TLS 1.3 must NOT acquire direct control.
    let (tls13_prefixed, srv3) = establish_loopback_raw_tls(&rustls::version::TLS13).await;
    let facts3 = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let prefixed = crate::vless_raw_io::RawIo::Prefixed(Box::new(weneed_platform_net::prefixed_io::PrefixedIo {
        io: crate::vless_raw_io::RawIo::Tls(Box::new(tls13_prefixed)),
        prefix: bytes::Bytes::new(),
    }));
    let owned3 = crate::vless_raw_io::OwnedRawIo::new(prefixed, facts3, &counters)
        .expect("wrap Prefixed TLS 1.3 in OwnedRawIo");
    assert!(
        !owned3.has_direct_control(),
        "Prefixed (TCP HTTP header) RawIo must NOT acquire outer TLS direct control"
    );
    drop(owned3);
    let _ = srv3.await;
}
