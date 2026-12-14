// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adversarial unit and wire-level tests for `VisionMuxCarrierIo` covering:
//! 1. `poll_flush` and `poll_shutdown` driving pending `write_fut` to completion.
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
use crate::reality_async::RustlsAsyncStream;
use crate::reality_direct::RealityDirectControl;

const TEST_USER_ID: [u8; 16] = *b"0123456789abcdef";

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
        assert!(poll.is_pending(), "gated writer must make poll_write Pending");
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
    // ApplicationData while the writer is gated Pending so CMD=0x02 sits inside write_fut.
    state.release.store(true, Ordering::Release);
    carrier
        .write_all(&synthetic_inner_tls13_server_hello())
        .await
        .expect("write inner ServerHello to classify TLS 1.3");
    state.release.store(false, Ordering::Release);
    let downlink_app = build_tls13_record(0x17, &[0xAB; 48]);
    std::future::poll_fn(|cx| {
        let poll = Pin::new(&mut carrier).poll_write(cx, &downlink_app);
        assert!(
            poll.is_pending(),
            "gated writer must leave direct-transition write_fut pending"
        );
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

fn build_test_tls13_configs() -> (Arc<ClientConfig>, Arc<ServerConfig>) {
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
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("client TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("server TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .expect("server cert");
    server_cfg.send_tls13_tickets = 0;
    (Arc::new(client_cfg), Arc::new(server_cfg))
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
