// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Inner-Encryption Direct commit controls of the
//! async server halves. Deterministic scripted IO proves: prefetched
//! ciphertext across the Direct boundary stays ordered and complete, the
//! write transition commits only after the old stack fully drained and
//! flushed, Pending/flush failure/cancel never switch early, the two
//! directions switch independently, and the XOR mask state survives in
//! every mode.

use super::*;
use std::collections::VecDeque;
use std::io::{Cursor, Write};
use std::sync::Arc;
use weneed_vless_encryption::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeConfig, ClientHandshakeStart,
    CryptoRandom, PaddingPolicy, PaddingRange, PublicRelayKey, RandomError, RecordCipher,
    ReuseMode, SecretRelayKey, ServerHandshakeConfig, ServerHandshakePrelude,
    ServerTicketStore, X25519_KEY_LEN, XorMode, finish_client_one_rtt, finish_server_one_rtt,
    open_server_prelude, start_client_handshake, x25519_public_key,
};

const TEST_ENCRYPTED_LENGTH_LEN: usize = 18;

struct TestRandom(u64);

impl CryptoRandom for TestRandom {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), RandomError> {
        for byte in output {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *byte = self.0.to_le_bytes()[0];
        }
        Ok(())
    }
}

/// One deterministic 1-RTT client/server crypto pair plus the server
/// flight remainder the client must read first (same construction as
/// the sync codec tests).
pub(crate) fn one_rtt_pair(xor_mode: XorMode) -> (EstablishedCrypto, EstablishedCrypto, Vec<u8>) {
    one_rtt_pair_with_cipher(xor_mode, RecordCipher::ChaCha20Poly1305)
}

fn one_rtt_pair_with_cipher(
    xor_mode: XorMode,
    cipher: RecordCipher,
) -> (EstablishedCrypto, EstablishedCrypto, Vec<u8>) {
    let secret = Zeroizing::new([0x41; X25519_KEY_LEN]);
    let public = x25519_public_key(&secret).unwrap();
    let padding =
        PaddingPolicy::new(vec![PaddingRange::new(100, 35, 35).unwrap()], Vec::new()).unwrap();
    let client_config = ClientHandshakeConfig::new(
        vec![PublicRelayKey::X25519(public)],
        xor_mode,
        ReuseMode::ZeroRtt,
        Some(padding.clone()),
        cipher,
    )
    .unwrap();
    let server_config = ServerHandshakeConfig::new(
        vec![SecretRelayKey::X25519(secret)],
        xor_mode,
        60,
        Some(61),
        Some(padding),
    )
    .unwrap();
    let start = start_client_handshake(
        &client_config,
        None,
        10,
        &mut TestRandom(0x1234_5678_9abc_def0),
    )
    .unwrap();
    let ClientHandshakeStart::OneRtt { flight, pending } = start else {
        panic!("missing ticket must use one-RTT");
    };
    let hello = flight.bytes().to_vec();
    let relay_end = server_config.iv_and_relays_len().unwrap();
    let length_end = relay_end + TEST_ENCRYPTED_LENGTH_LEN;
    let prelude = open_server_prelude(
        &server_config,
        &hello[..relay_end],
        &hello[relay_end..length_end],
    )
    .unwrap();
    let encrypted_pfs_end = length_end + prelude.next_ciphertext_len();
    let ServerHandshakePrelude::OneRtt(server_pending) = prelude else {
        panic!("initial handshake must use one-RTT");
    };
    let mut tickets = ServerTicketStore::new();
    let server_result = finish_server_one_rtt(
        &server_config,
        server_pending,
        &hello[length_end..encrypted_pfs_end],
        &mut tickets,
        10,
        &mut TestRandom(0xfedc_ba98_7654_3210),
    )
    .unwrap();
    let client_padding = server_result.client_padding();
    let padding_body_len = client_padding
        .open_length(&hello[encrypted_pfs_end..encrypted_pfs_end + TEST_ENCRYPTED_LENGTH_LEN])
        .unwrap();
    client_padding
        .authenticate_body(
            padding_body_len,
            &hello[encrypted_pfs_end + TEST_ENCRYPTED_LENGTH_LEN..],
        )
        .unwrap();
    let response = server_result.flight().bytes().to_vec();
    let client_result =
        finish_client_one_rtt(pending, &response[..CLIENT_ONE_RTT_SERVER_PREFIX_LEN], 10)
            .unwrap();
    let (client, _) = client_result.into_parts();
    let (_, server, _) = server_result.into_parts();
    (
        client,
        server,
        response[CLIENT_ONE_RTT_SERVER_PREFIX_LEN..].to_vec(),
    )
}

fn poll_once<T>(operation: impl FnOnce(&mut Context<'_>) -> Poll<T>) -> Poll<T> {
    let waker = std::task::Waker::noop();
    let mut context = Context::from_waker(waker);
    operation(&mut context)
}

/// Read-side scripted transport: one queued chunk per poll, Pending when
/// empty unless `eof` is set.
#[derive(Default)]
struct ScriptedRead {
    chunks: VecDeque<Vec<u8>>,
    eof: bool,
}

impl AsyncRead for ScriptedRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.chunks.pop_front() {
            Some(chunk) => {
                buffer.put_slice(&chunk);
                Poll::Ready(Ok(()))
            }
            None if self.eof => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    }
}

/// Write-side scripted transport: bounded acceptance budget, a
/// scriptable flush failure and full wire capture.
struct Sink {
    written: Vec<u8>,
    budget: usize,
    flushes: usize,
    flush_error: Option<io::ErrorKind>,
}

impl Default for Sink {
    fn default() -> Self {
        Self {
            written: Vec::new(),
            budget: usize::MAX,
            flushes: 0,
            flush_error: None,
        }
    }
}

impl AsyncWrite for Sink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.budget == 0 {
            return Poll::Pending;
        }
        let accepted = input.len().min(self.budget);
        self.budget -= accepted;
        self.written.extend_from_slice(&input[..accepted]);
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(kind) = self.flush_error {
            return Poll::Ready(Err(io::Error::new(kind, "scripted flush failure")));
        }
        self.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn test_reader<R: AsyncRead + Unpin>(
    io: R,
    crypto: EstablishedCrypto,
    buffers: &Arc<EncryptionServerBufferState>,
) -> (EncryptedServerReader<R>, EncryptedVlessStream<BodyFacadeWrite>) {
    let duplex = EncryptedVlessStream::new(BodyFacadeDuplex::new(), crypto).unwrap();
    let (enc_read, enc_write, ()) = duplex
        .try_split_with(|duplex| Ok::<_, std::convert::Infallible>((duplex.read, duplex.write, ())))
        .map_err(|never| match never {})
        .unwrap();
    let fill = vec![0_u8; ENCRYPTED_READ_FILL_BYTES];
    let registration =
        ReaderRegistration::new(buffers, fill.capacity(), enc_read.registered_buffer_capacity());
    (
        EncryptedServerReader {
            io,
            codec: enc_read,
            fill,
            registration,
            direct: None,
            direct_read_committed: false,
        },
        enc_write,
    )
}

fn test_writer<W: AsyncWrite + Unpin>(
    io: W,
    codec: EncryptedVlessStream<BodyFacadeWrite>,
    buffers: &Arc<EncryptionServerBufferState>,
) -> EncryptedServerWriter<W> {
    let registration = WriterRegistration::new(buffers, codec.registered_buffer_capacity());
    EncryptedServerWriter {
        io,
        codec,
        carrier_chunk: None,
        drain: weneed_platform_net::buffered_write::DrainState::default(),
        registration,
        direct: None,
    }
}

fn read_once<R: AsyncRead + Unpin>(
    reader: &mut EncryptedServerReader<R>,
    output: &mut [u8],
) -> Poll<io::Result<usize>> {
    poll_once(|cx| {
        let mut buffer = ReadBuf::new(output);
        match Pin::new(&mut *reader).poll_read(cx, &mut buffer) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buffer.filled().len())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    })
}

fn read_exact_async<R: AsyncRead + Unpin>(
    reader: &mut EncryptedServerReader<R>,
    expected: usize,
) -> Vec<u8> {
    let mut output = Vec::new();
    while output.len() < expected {
        let mut chunk = [0_u8; 4096];
        match read_once(reader, &mut chunk) {
            Poll::Ready(Ok(0)) => panic!("unexpected EOF at {} bytes", output.len()),
            Poll::Ready(Ok(read)) => output.extend_from_slice(&chunk[..read]),
            Poll::Ready(Err(error)) => panic!("read failed: {error}"),
            Poll::Pending => panic!("read unexpectedly pending at {} bytes", output.len()),
        }
    }
    output
}

const FRAMED: &[u8] = b"frame-one";
const DIRECT: &[u8] = b"direct-tail-0123456789";

fn client_wire_after_direct(
    crypto: EstablishedCrypto,
    framed: &[u8],
    direct: &[u8],
) -> (Vec<u8>, EncryptedVlessStream<Vec<u8>>) {
    let mut client = EncryptedVlessStream::new(Vec::<u8>::new(), crypto).unwrap();
    client.write_all(framed).unwrap();
    client.flush().unwrap();
    client.enter_direct_write().unwrap();
    client.write_all(direct).unwrap();
    client.flush().unwrap();
    let wire = client.get_ref().clone();
    (wire, client)
}

#[test]
fn read_direct_prefetch_order_and_mask_each_xor_mode() {
    for xor in [XorMode::Native, XorMode::XorPublic, XorMode::Random] {
        let (client_crypto, server_crypto, _) = one_rtt_pair(xor);
        let (wire, _client) = client_wire_after_direct(client_crypto, FRAMED, DIRECT);
        if xor == XorMode::Random {
            assert!(
                !wire.ends_with(DIRECT),
                "full-random Direct must keep header masking: {xor:?}"
            );
        } else {
            assert!(wire.ends_with(DIRECT), "native/xorpub Direct is unmasked: {xor:?}");
        }
        let buffers = EncryptionServerBufferState::new();
        let transport = ScriptedRead {
            chunks: VecDeque::from(vec![wire]),
            eof: false,
        };
        let (mut reader, _write_codec) = test_reader(transport, server_crypto, &buffers);
        let control = EncryptionDirectControl::default();
        reader.install_direct_control(control.clone());
        // The whole framed + direct batch was pumped during the first
        // read; delivery stays framed-first, then raw after the barrier.
        assert_eq!(read_exact_async(&mut reader, FRAMED.len()), FRAMED);
        control.request_read();
        assert_eq!(read_exact_async(&mut reader, DIRECT.len()), DIRECT);
        let snapshot = control.snapshot();
        assert!(snapshot.read_committed, "{xor:?}");
        assert!(!snapshot.write_committed, "{xor:?}");
        assert_eq!(snapshot.raw_read_bytes, DIRECT.len() as u64, "{xor:?}");
    }
}

#[test]
fn read_direct_request_inside_a_record_fails_without_switching() {
    let (client_crypto, server_crypto, _) = one_rtt_pair(XorMode::Random);
    let (wire, _client) = client_wire_after_direct(client_crypto, FRAMED, DIRECT);
    let buffers = EncryptionServerBufferState::new();
    let transport = ScriptedRead {
        chunks: VecDeque::from(vec![wire[..4].to_vec()]),
        eof: false,
    };
    let (mut reader, _write_codec) = test_reader(transport, server_crypto, &buffers);
    let control = EncryptionDirectControl::default();
    reader.install_direct_control(control.clone());
    // The first poll consumes the partial record header and then pends.
    let mut scratch = [0_u8; 64];
    assert!(matches!(read_once(&mut reader, &mut scratch), Poll::Pending));
    control.request_read();
    let error = match read_once(&mut reader, &mut scratch) {
        Poll::Ready(Err(error)) => error,
        other => panic!("mid-record Direct request must fail, got {other:?}"),
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(!control.snapshot().read_committed);
}

#[test]
fn read_direct_eof_after_commit_is_clean_zero() {
    let (client_crypto, server_crypto, _) = one_rtt_pair(XorMode::Native);
    let (wire, _client) = client_wire_after_direct(client_crypto, FRAMED, DIRECT);
    let buffers = EncryptionServerBufferState::new();
    let transport = ScriptedRead {
        chunks: VecDeque::from(vec![wire]),
        eof: true,
    };
    let (mut reader, _write_codec) = test_reader(transport, server_crypto, &buffers);
    let control = EncryptionDirectControl::default();
    reader.install_direct_control(control.clone());
    assert_eq!(read_exact_async(&mut reader, FRAMED.len()), FRAMED);
    control.request_read();
    assert_eq!(read_exact_async(&mut reader, DIRECT.len()), DIRECT);
    let mut scratch = [0_u8; 8];
    match read_once(&mut reader, &mut scratch) {
        Poll::Ready(Ok(0)) => {}
        other => panic!("direct EOF must be a clean zero read, got {other:?}"),
    }
}

fn write_through_server(
    writer: &mut EncryptedServerWriter<Sink>,
    input: &[u8],
) -> io::Result<()> {
    match poll_once(|cx| Pin::new(&mut *writer).poll_write(cx, input)) {
        Poll::Ready(Ok(accepted)) => assert_eq!(accepted, input.len()),
        Poll::Ready(Err(error)) => return Err(error),
        Poll::Pending => panic!("scripted sink must accept immediately"),
    }
    match poll_once(|cx| Pin::new(&mut *writer).poll_flush(cx)) {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("scripted sink flush must complete"),
    }
}

#[tokio::test]
async fn ownership_regression_encrypted_prefix_is_never_reencoded() {
    use tokio::io::AsyncWriteExt as _;
    use weneed_platform_net::test_support::WriteFault;
    let (client_crypto, server_crypto, mut wire) = one_rtt_pair(XorMode::Native);
    let buffers = EncryptionServerBufferState::new();
    let (_reader, codec) = test_reader(ScriptedRead::default(), server_crypto, &buffers);
    let sink = WriteFault::after(3, io::ErrorKind::Interrupted);
    let mut writer = test_writer(sink, codec, &buffers);
    writer.write_all(b"first").await.expect("first write");
    writer.write_all(b"!").await.expect("new write");
    writer.flush().await.expect("drain");
    wire.extend_from_slice(&writer.io.bytes);
    let mut client = EncryptedVlessStream::new(Cursor::new(wire), client_crypto).expect("client");
    let mut decoded = [0; 6];
    client.read_exact(&mut decoded).expect("two writes");
    assert_eq!(&decoded, b"first!");
    assert_eq!(client.read(&mut [0; 1]).expect("EOF"), 0);
}

#[tokio::test]
async fn ownership_regression_direct_write_counts_even_when_drain_fails() {
    use tokio::io::AsyncWriteExt as _;
    use weneed_platform_net::test_support::WriteFault;
    let (_, server_crypto, _) = one_rtt_pair(XorMode::Native);
    let buffers = EncryptionServerBufferState::new();
    let (_reader, codec) = test_reader(ScriptedRead::default(), server_crypto, &buffers);
    let sink = WriteFault::after(2, io::ErrorKind::BrokenPipe);
    let mut writer = test_writer(sink, codec, &buffers);
    let control = EncryptionDirectControl::default();
    writer.install_direct_control(control.clone());
    control.request_write();
    assert_eq!(writer.write(b"first").await.expect("admission"), 5);
    assert_eq!(control.snapshot().raw_write_accepted_bytes, 5);
    assert_eq!(writer.flush().await.expect_err("failed drain").kind(), io::ErrorKind::BrokenPipe);
    assert!(writer.shutdown().await.is_err());
    assert_eq!(writer.io.bytes.len(), 2);
}

#[path = "vless_encrypted_downlink_budget_tests.rs"]
mod downlink_budget;

#[test]
fn write_direct_commits_only_after_drain_and_flush_each_xor_mode() {
    for xor in [XorMode::Native, XorMode::XorPublic, XorMode::Random] {
        let (client_crypto, server_crypto, server_padding) = one_rtt_pair(xor);
        let buffers = EncryptionServerBufferState::new();
        let (reader_stub, write_codec) = test_reader(
            ScriptedRead::default(),
            server_crypto,
            &buffers,
        );
        drop(reader_stub);
        let mut writer = test_writer(Sink::default(), write_codec, &buffers);
        let control = EncryptionDirectControl::default();
        writer.install_direct_control(control.clone());
        write_through_server(&mut writer, b"framed-part").unwrap();
        assert!(!control.snapshot().write_committed, "{xor:?}");
        control.request_write();
        write_through_server(&mut writer, b"direct-part").unwrap();
        let snapshot = control.snapshot();
        assert!(snapshot.write_committed, "{xor:?}");
        assert_eq!(snapshot.raw_write_accepted_bytes, b"direct-part".len() as u64, "{xor:?}");
        // The client verifies the exact layer boundary: framed plaintext
        // through AEAD, then raw bytes with the mask state continued.
        let mut wire = server_padding;
        wire.extend_from_slice(&writer.io.written);
        let mut client = EncryptedVlessStream::new(Cursor::new(wire), client_crypto).unwrap();
        let mut framed = [0_u8; 11];
        client.read_exact(&mut framed).unwrap();
        assert_eq!(&framed, b"framed-part", "{xor:?}");
        client.enter_direct_read().unwrap();
        let mut direct = [0_u8; 11];
        client.read_exact(&mut direct).unwrap();
        assert_eq!(&direct, b"direct-part", "{xor:?}");
        assert_eq!(client.read(&mut [0_u8; 1]).unwrap(), 0, "{xor:?}");
    }
}

#[test]
fn write_direct_flush_failure_never_switches_and_recovers() {
    let (client_crypto, server_crypto, server_padding) = one_rtt_pair(XorMode::Random);
    let buffers = EncryptionServerBufferState::new();
    let (_reader, write_codec) =
        test_reader(ScriptedRead::default(), server_crypto, &buffers);
    let sink = Sink {
        flush_error: Some(io::ErrorKind::ConnectionReset),
        ..Sink::default()
    };
    let mut writer = test_writer(sink, write_codec, &buffers);
    let control = EncryptionDirectControl::default();
    writer.install_direct_control(control.clone());
    // The framed write commits through the old stack first.
    match poll_once(|cx| Pin::new(&mut writer).poll_write(cx, b"framed-part")) {
        Poll::Ready(Ok(accepted)) => assert_eq!(accepted, 11),
        other => panic!("framed write failed: {other:?}"),
    }
    control.request_write();
    let error = match poll_once(|cx| Pin::new(&mut writer).poll_flush(cx)) {
        Poll::Ready(Err(error)) => error,
        other => panic!("flush failure must surface, got {other:?}"),
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert!(!control.snapshot().write_committed);
    assert!(!writer.codec.is_direct_write());
    // After the transient failure clears, the same commit point
    // completes without re-sealing or dropping the suffix.
    writer.io.flush_error = None;
    write_through_server(&mut writer, b"direct-part").unwrap();
    assert!(control.snapshot().write_committed);
    let mut wire = server_padding;
    wire.extend_from_slice(&writer.io.written);
    let mut client = EncryptedVlessStream::new(Cursor::new(wire), client_crypto).unwrap();
    let mut framed = [0_u8; 11];
    client.read_exact(&mut framed).unwrap();
    assert_eq!(&framed, b"framed-part");
    client.enter_direct_read().unwrap();
    let mut direct = [0_u8; 11];
    client.read_exact(&mut direct).unwrap();
    assert_eq!(&direct, b"direct-part");
}

#[test]
fn write_direct_backpressure_defers_commit_until_drained() {
    let (client_crypto, server_crypto, mut padding) = one_rtt_pair(XorMode::Native);
    let buffers = EncryptionServerBufferState::new();
    let (_reader, write_codec) =
        test_reader(ScriptedRead::default(), server_crypto, &buffers);
    let sink = Sink {
        budget: 3,
        ..Sink::default()
    };
    let mut writer = test_writer(sink, write_codec, &buffers);
    let control = EncryptionDirectControl::default();
    writer.install_direct_control(control.clone());
    // The facade owns the record while only three wire bytes have drained.
    match poll_once(|cx| Pin::new(&mut writer).poll_write(cx, b"framed-part")) {
        Poll::Ready(Ok(11)) => {}
        other => panic!("facade must acknowledge its own record, got {other:?}"),
    }
    assert_eq!(writer.io.written.len(), 3);
    assert!(poll_once(|cx| Pin::new(&mut writer).poll_write(cx, b"discarded")).is_pending());
    control.request_write();
    // The commit point cannot complete while the old ciphertext is stuck.
    assert!(matches!(
        poll_once(|cx| Pin::new(&mut writer).poll_flush(cx)),
        Poll::Pending
    ));
    assert!(!control.snapshot().write_committed);
    assert!(!writer.codec.is_direct_write());
    writer.io.budget = usize::MAX;
    match poll_once(|cx| Pin::new(&mut writer).poll_flush(cx)) {
        Poll::Ready(Ok(())) => {}
        other => panic!("restored flush must complete, got {other:?}"),
    }
    assert!(control.snapshot().write_committed);
    assert!(writer.codec.is_direct_write());
    // Change the input after a cancelled write. Only the new bytes count.
    write_through_server(&mut writer, b"d").expect("first direct byte");
    write_through_server(&mut writer, b"irect-part").expect("remaining direct bytes");
    let snapshot = control.snapshot();
    // Only the eleven direct bytes count, regardless of the two slice sizes.
    assert_eq!(snapshot.raw_write_accepted_bytes, 11);
    padding.extend_from_slice(&writer.io.written);
    let mut peer = EncryptedVlessStream::new(Cursor::new(padding), client_crypto).expect("peer");
    let mut bytes = [0; 11];
    peer.read_exact(&mut bytes).expect("framed payload");
    assert_eq!(&bytes, b"framed-part");
    peer.enter_direct_read().expect("transition");
    peer.read_exact(&mut bytes).expect("direct payload");
    assert_eq!(&bytes, b"direct-part");
}

#[test]
fn drop_or_cancel_before_commit_never_switches() {
    let (_client_crypto, server_crypto, _padding) = one_rtt_pair(XorMode::Native);
    let buffers = EncryptionServerBufferState::new();
    let (_reader, write_codec) =
        test_reader(ScriptedRead::default(), server_crypto, &buffers);
    let mut writer = test_writer(Sink::default(), write_codec, &buffers);
    let control = EncryptionDirectControl::default();
    writer.install_direct_control(control.clone());
    control.request_write();
    drop(writer);
    let snapshot = control.snapshot();
    assert!(!snapshot.write_committed);
    assert_eq!(snapshot.raw_write_accepted_bytes, 0);
}

#[test]
fn directions_commit_independently() {
    let (client_crypto, server_crypto, server_padding) = one_rtt_pair(XorMode::Random);
    let (wire, _client) = client_wire_after_direct(client_crypto, FRAMED, DIRECT);
    let buffers = EncryptionServerBufferState::new();
    let transport = ScriptedRead {
        chunks: VecDeque::from(vec![wire]),
        eof: false,
    };
    let (mut reader, write_codec) = test_reader(transport, server_crypto, &buffers);
    let control = EncryptionDirectControl::default();
    reader.install_direct_control(control.clone());
    assert_eq!(read_exact_async(&mut reader, FRAMED.len()), FRAMED);
    control.request_read();
    assert_eq!(read_exact_async(&mut reader, DIRECT.len()), DIRECT);
    assert!(control.snapshot().read_committed);
    assert!(!control.snapshot().write_committed);
    // The write direction still frames through AEAD after the read side
    // committed; a peer still in framed mode decrypts it normally. The
    // deterministic pair rebuilds the identical client crypto.
    let mut writer = test_writer(Sink::default(), write_codec, &buffers);
    writer.install_direct_control(control.clone());
    write_through_server(&mut writer, b"still-framed").unwrap();
    assert!(!control.snapshot().write_committed);
    let (peer_crypto, _, _) = one_rtt_pair(XorMode::Random);
    let mut wire = server_padding;
    wire.extend_from_slice(&writer.io.written);
    let mut peer = EncryptedVlessStream::new(Cursor::new(wire), peer_crypto).unwrap();
    let mut framed = [0_u8; 12];
    peer.read_exact(&mut framed).unwrap();
    assert_eq!(&framed, b"still-framed");
}

use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

#[derive(Default)]
struct ReviewWakeCount(AtomicUsize);

impl Wake for ReviewWakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct ReviewFlushGate {
    sink: Sink,
    hold_flush: bool,
    waiter: Option<Waker>,
    write_error: Option<io::ErrorKind>,
}

impl AsyncWrite for ReviewFlushGate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(kind) = self.write_error {
            return Poll::Ready(Err(io::Error::from(kind)));
        }
        Pin::new(&mut self.sink).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.hold_flush {
            self.waiter = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Pin::new(&mut self.sink).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.sink).poll_shutdown(cx)
    }
}

#[test]
fn review_direct_flush_pending_propagates_wake_and_preserves_wire() {
    for cipher in [RecordCipher::Aes256Gcm, RecordCipher::ChaCha20Poly1305] {
        for xor in [XorMode::Native, XorMode::XorPublic, XorMode::Random] {
            let (client_crypto, server_crypto, server_padding) =
                one_rtt_pair_with_cipher(xor, cipher);
            let buffers = EncryptionServerBufferState::new();
            let (reader_stub, codec) =
                test_reader(ScriptedRead::default(), server_crypto, &buffers);
            drop(reader_stub);
            let mut writer = test_writer(ReviewFlushGate::default(), codec, &buffers);
            let control = EncryptionDirectControl::default();
            writer.install_direct_control(control.clone());
            assert!(matches!(
                poll_once(|cx| Pin::new(&mut writer).poll_write(cx, FRAMED)),
                Poll::Ready(Ok(9))
            ));
            let old_wire = writer.io.sink.written.clone();
            control.request_write();
            writer.io.hold_flush = true;
            let notifications = Arc::new(ReviewWakeCount::default());
            let waker = Waker::from(notifications.clone());
            let mut cx = Context::from_waker(&waker);
            for _ in 0..3 {
                assert!(
                    Pin::new(&mut writer)
                        .poll_write(&mut cx, DIRECT)
                        .is_pending()
                );
                assert_eq!(writer.io.sink.written, old_wire);
                assert!(!control.snapshot().write_committed);
                assert_eq!(control.snapshot().raw_write_accepted_bytes, 0);
                assert_eq!(writer.codec.get_mut().queued_len(), 0);
            }
            assert_eq!(notifications.0.load(Ordering::SeqCst), 0);
            writer.io.hold_flush = false;
            writer
                .io
                .waiter
                .take()
                .expect("flush must retain the caller waker")
                .wake();
            assert_eq!(notifications.0.load(Ordering::SeqCst), 1);
            match Pin::new(&mut writer).poll_write(&mut cx, DIRECT) {
                Poll::Ready(Ok(count)) => assert_eq!(count, DIRECT.len()),
                other => panic!("released flush did not resume Direct: {other:?}"),
            }
            assert!(control.snapshot().write_committed);
            assert_eq!(
                control.snapshot().raw_write_accepted_bytes,
                DIRECT.len() as u64
            );
            let mut wire = server_padding;
            wire.extend_from_slice(&writer.io.sink.written);
            let mut client =
                EncryptedVlessStream::new(Cursor::new(wire), client_crypto).unwrap();
            let mut framed = [0_u8; FRAMED.len()];
            client.read_exact(&mut framed).unwrap();
            assert_eq!(framed, FRAMED);
            client.enter_direct_read().unwrap();
            let mut direct = Vec::new();
            client.read_to_end(&mut direct).unwrap();
            assert_eq!(direct, DIRECT, "{cipher:?}/{xor:?}");
        }
    }
}

#[test]
fn review_direct_read_keeps_prefetched_plaintext_and_fragmented_mask_state() {
    // Two valid inner TLS records exercise partial five-byte headers and
    // body boundaries in the full-random masker after the AEAD boundary.
    let direct = [
        23, 3, 3, 0, 3, b'o', b'n', b'e', 23, 3, 3, 0, 5, b't', b'h', b'r', b'e', b'e',
    ];
    for cipher in [RecordCipher::Aes256Gcm, RecordCipher::ChaCha20Poly1305] {
        for xor in [XorMode::Native, XorMode::XorPublic, XorMode::Random] {
            let (client_crypto, server_crypto, _) = one_rtt_pair_with_cipher(xor, cipher);
            let (wire, _) = client_wire_after_direct(client_crypto, FRAMED, &direct);
            let buffers = EncryptionServerBufferState::new();
            let transport = ScriptedRead {
                chunks: wire.chunks(3).map(<[u8]>::to_vec).collect(),
                eof: true,
            };
            let (mut reader, write_codec) = test_reader(transport, server_crypto, &buffers);
            drop(write_codec);
            let control = EncryptionDirectControl::default();
            reader.install_direct_control(control.clone());
            let mut prefix = [0_u8; 3];
            assert!(matches!(
                read_once(&mut reader, &mut prefix),
                Poll::Ready(Ok(3))
            ));
            assert_eq!(prefix, FRAMED[..3]);
            control.request_read();
            assert_eq!(
                read_exact_async(&mut reader, FRAMED.len() - 3),
                &FRAMED[3..]
            );
            assert!(control.snapshot().read_committed);
            assert_eq!(
                control.snapshot().raw_read_bytes,
                0,
                "old plaintext is not raw Direct"
            );
            assert_eq!(read_exact_async(&mut reader, direct.len()), direct);
            assert_eq!(control.snapshot().raw_read_bytes, direct.len() as u64);
            assert!(matches!(
                read_once(&mut reader, &mut [0_u8; 1]),
                Poll::Ready(Ok(0))
            ));
            drop(reader);
            let after = buffers.snapshot();
            assert_eq!(
                after.fill_capacity + after.facade_capacity + after.codec_capacity,
                0
            );
        }
    }
}

#[test]
fn review_direct_pending_old_write_error_drops_live_capacity_without_commit() {
    let (_, server_crypto, _) = one_rtt_pair(XorMode::Random);
    let buffers = EncryptionServerBufferState::new();
    let (reader_stub, codec) = test_reader(ScriptedRead::default(), server_crypto, &buffers);
    drop(reader_stub);
    let transport = ReviewFlushGate {
        sink: Sink {
            budget: 3,
            ..Sink::default()
        },
        ..ReviewFlushGate::default()
    };
    let mut writer = test_writer(transport, codec, &buffers);
    let control = EncryptionDirectControl::default();
    writer.install_direct_control(control.clone());
    assert!(matches!(poll_once(|cx| Pin::new(&mut writer).poll_write(cx, FRAMED)),
        Poll::Ready(Ok(n)) if n == FRAMED.len()));
    assert!(poll_once(|cx| Pin::new(&mut writer).poll_flush(cx)).is_pending());
    let held = buffers.snapshot();
    assert!(held.facade_capacity > 0 && held.facade_bytes > 0);
    // Inject a request while the old stack is still held, then fail the
    // carrier. A failed owner is dropped, never retried as a new frame.
    control.request_write();
    writer.io.write_error = Some(io::ErrorKind::BrokenPipe);
    let error = match poll_once(|cx| Pin::new(&mut writer).poll_flush(cx)) {
        Poll::Ready(Err(error)) => error,
        other => panic!("expected pending old-write failure: {other:?}"),
    };
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(!control.snapshot().write_committed);
    assert_eq!(control.snapshot().raw_write_accepted_bytes, 0);
    assert!(
        buffers.snapshot().facade_capacity > 0,
        "failed owner is still alive"
    );
    drop(writer);
    let after = buffers.snapshot();
    assert_eq!(
        after.fill_capacity + after.facade_capacity + after.codec_capacity,
        0
    );
}
