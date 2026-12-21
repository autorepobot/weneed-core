// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_vless_encryption::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeConfig, ClientHandshakeStart,
    CryptoRandom, PaddingPolicy, PaddingRange, PublicRelayKey, RandomError, RecordCipher,
    ReuseMode, SecretRelayKey, ServerHandshakeConfig, ServerHandshakePrelude,
    ServerTicketStore, X25519_KEY_LEN, XorMode, finish_client_one_rtt, finish_server_one_rtt,
    open_server_prelude, start_client_handshake, x25519_public_key,
};

const ENCRYPTED_LENGTH_LEN: usize = 18;

#[path = "vless_direct_write_budget_tests.rs"]
mod direct_budget;

struct TestRandom(u64);

impl TestRandom {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }
}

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

fn one_rtt_pair(xor_mode: XorMode) -> (EstablishedCrypto, EstablishedCrypto, Vec<u8>) {
    let secret = Zeroizing::new([0x41; X25519_KEY_LEN]);
    let public = x25519_public_key(&secret).unwrap();
    let padding =
        PaddingPolicy::new(vec![PaddingRange::new(100, 35, 35).unwrap()], Vec::new()).unwrap();
    let client_config = ClientHandshakeConfig::new(
        vec![PublicRelayKey::X25519(public)],
        xor_mode,
        ReuseMode::ZeroRtt,
        Some(padding.clone()),
        RecordCipher::ChaCha20Poly1305,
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
        &mut TestRandom::new(0x1234_5678_9abc_def0),
    )
    .unwrap();
    let ClientHandshakeStart::OneRtt { flight, pending } = start else {
        panic!("missing ticket must use one-RTT");
    };
    let hello = flight.bytes().to_vec();
    let relay_end = server_config.iv_and_relays_len().unwrap();
    let length_end = relay_end + ENCRYPTED_LENGTH_LEN;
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
        &mut TestRandom::new(0xfedc_ba98_7654_3210),
    )
    .unwrap();
    let client_padding = server_result.client_padding();
    let padding_body_len = client_padding
        .open_length(&hello[encrypted_pfs_end..encrypted_pfs_end + ENCRYPTED_LENGTH_LEN])
        .unwrap();
    client_padding
        .authenticate_body(
            padding_body_len,
            &hello[encrypted_pfs_end + ENCRYPTED_LENGTH_LEN..],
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

#[derive(Default)]
struct ScriptedWriter {
    bytes: Vec<u8>,
    max_chunk: usize,
    block_on_call: Option<usize>,
    calls: usize,
}

impl ScriptedWriter {
    fn partial(max_chunk: usize, block_on_call: Option<usize>) -> Self {
        Self {
            max_chunk,
            block_on_call,
            ..Self::default()
        }
    }
}

impl Write for ScriptedWriter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.block_on_call == Some(self.calls) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let written = input.len().min(self.max_chunk.max(1));
        self.bytes.extend_from_slice(&input[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ScriptedReader {
    bytes: Vec<u8>,
    offset: usize,
    max_chunk: usize,
    block_on_call: Option<usize>,
    calls: usize,
}

impl ScriptedReader {
    fn new(bytes: Vec<u8>, max_chunk: usize, block_on_call: Option<usize>) -> Self {
        Self {
            bytes,
            offset: 0,
            max_chunk,
            block_on_call,
            calls: 0,
        }
    }
}

impl Read for ScriptedReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        if self.block_on_call == Some(self.calls) {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        if self.offset == self.bytes.len() {
            return Ok(0);
        }
        let read = output
            .len()
            .min(self.max_chunk.max(1))
            .min(self.bytes.len() - self.offset);
        output[..read].copy_from_slice(&self.bytes[self.offset..self.offset + read]);
        self.offset += read;
        Ok(read)
    }
}

struct HalfClosedIo {
    written: Vec<u8>,
}

impl Read for HalfClosedIo {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl Write for HalfClosedIo {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn direct_tls_records() -> Vec<u8> {
    let mut records = Vec::new();
    for (length, value) in [(19_u16, 0x31), (1_024, 0x42), (16_384, 0x53)] {
        records.extend_from_slice(&[23, 3, 3]);
        records.extend_from_slice(&length.to_be_bytes());
        records.extend(std::iter::repeat_n(value, usize::from(length)));
    }
    records
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered Direct transition and partial-write observation"
)]
fn direct_bypasses_aead_preserves_prefetched_plaintext_and_retries_xor_once() {
    for mode in [XorMode::Native, XorMode::XorPublic, XorMode::Random] {
        let (client, server, _) = one_rtt_pair(mode);
        let masking = client
            .outbound_mask_iv()
            .map(|iv| (client.united_key().to_vec(), *iv));
        let mut sender =
            EncryptedVlessStream::new(ScriptedWriter::partial(3, Some(2)), client).unwrap();
        #[cfg(feature = "experimental-vless-raw-async")]
        let send_observation = {
            let observation = EncryptionDirectControl::default();
            sender.install_direct_observation(observation.clone());
            // Requests are metadata in this sink, never transition authority.
            observation.request_read();
            observation.request_write();
            observation
        };
        let framed = b"last framed bytes and authenticated tail";
        assert_eq!(
            sender.write(framed).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            sender.enter_direct_write().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(sender.write(framed).unwrap(), framed.len());
        #[cfg(feature = "experimental-vless-raw-async")]
        assert_eq!(
            send_observation.snapshot(),
            crate::encryption_direct::EncryptionDirectSnapshot::default()
        );
        let boundary = sender.get_ref().bytes.len();
        assert_eq!(boundary, RECORD_HEADER_LEN + framed.len() + 16);
        sender.flush().unwrap();
        sender.enter_direct_write().unwrap();
        sender.enter_direct_write().unwrap();
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let snapshot = send_observation.snapshot();
            assert!(snapshot.write_committed);
            assert!(!snapshot.read_committed);
            assert_eq!(snapshot.raw_write_accepted_bytes, 0);
        }

        let direct = direct_tls_records();
        let block_on_call = sender.get_ref().calls + 2;
        sender.get_mut().max_chunk = 1;
        sender.get_mut().block_on_call = Some(block_on_call);
        assert_eq!(
            sender.write(&direct[..2]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            sender.flush().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        #[cfg(feature = "experimental-vless-raw-async")]
        assert_eq!(send_observation.snapshot().raw_write_accepted_bytes, 0);
        assert_eq!(sender.write(&direct[..2]).unwrap(), 2);
        #[cfg(feature = "experimental-vless-raw-async")]
        assert_eq!(send_observation.snapshot().raw_write_accepted_bytes, 2);
        sender.get_mut().max_chunk = 257;
        sender.write_all(&direct[2..7]).unwrap();
        sender.write_all(&direct[7..]).unwrap();
        #[cfg(feature = "experimental-vless-raw-async")]
        assert_eq!(
            send_observation.snapshot().raw_write_accepted_bytes,
            direct.len() as u64
        );

        let mut expected_wire = direct.clone();
        if let Some((key, iv)) = masking {
            let mut position = 0;
            let mut mask_offset = RECORD_HEADER_LEN as u64;
            while position < direct.len() {
                let header = &direct[position..position + RECORD_HEADER_LEN];
                expected_wire[position..position + RECORD_HEADER_LEN].copy_from_slice(
                    &weneed_vless_encryption::mask_bytes_at_offset(
                        &key,
                        &iv,
                        mask_offset,
                        header,
                    )
                    .unwrap(),
                );
                position +=
                    RECORD_HEADER_LEN + usize::from(u16::from_be_bytes([header[3], header[4]]));
                mask_offset += RECORD_HEADER_LEN as u64;
            }
        }
        assert_eq!(&sender.get_ref().bytes[boundary..], expected_wire);

        let wire = sender.get_ref().bytes.clone();
        let mut receiver =
            EncryptedVlessStream::new(ScriptedReader::new(wire, 1, Some(4)), server).unwrap();
        #[cfg(feature = "experimental-vless-raw-async")]
        let read_observation = {
            let observation = EncryptionDirectControl::default();
            receiver.install_direct_observation(observation.clone());
            observation.request_read();
            observation
        };
        let mut first = [0; 3];
        assert_eq!(
            receiver.read(&mut first).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            receiver.enter_direct_read().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        receiver.read_exact(&mut first).unwrap();
        assert_eq!(first, framed[..3]);
        assert_eq!(receiver.get_ref().offset, boundary);
        #[cfg(feature = "experimental-vless-raw-async")]
        assert_eq!(
            read_observation.snapshot(),
            crate::encryption_direct::EncryptionDirectSnapshot::default()
        );
        receiver.enter_direct_read().unwrap();
        receiver.enter_direct_read().unwrap();
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let snapshot = read_observation.snapshot();
            assert!(snapshot.read_committed);
            assert!(!snapshot.write_committed);
            assert_eq!(snapshot.raw_read_bytes, 0);
        }
        receiver.get_mut().max_chunk = 31;
        let mut result = Vec::new();
        receiver.read_to_end(&mut result).unwrap();
        let mut expected = framed[3..].to_vec();
        expected.extend_from_slice(&direct);
        assert_eq!(result, expected);
        #[cfg(feature = "experimental-vless-raw-async")]
        assert_eq!(
            read_observation.snapshot().raw_read_bytes,
            direct.len() as u64
        );
    }
}

struct RetainedCarrier {
    input: io::Cursor<Vec<u8>>,
    output: Vec<u8>,
    flushes: usize,
}

impl RetainedCarrier {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: io::Cursor::new(input),
            output: Vec::new(),
            flushes: 0,
        }
    }
}

impl Read for RetainedCarrier {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.input.read(output)
    }
}

impl Write for RetainedCarrier {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.output.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

impl crate::vision_direct::VisionDirectIo for RetainedCarrier {
    fn direct_capability(&self) -> weneed_vision_core::RawBypassCapability {
        weneed_vision_core::RawBypassCapability::Unavailable
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        panic!("VLESS encryption must retain its outer read layer");
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        panic!("VLESS encryption must retain its outer write layer");
    }
}

#[test]
fn direct_is_directional_retains_outer_layer_and_survives_split() {
    let (client, server, padding) = one_rtt_pair(XorMode::Random);
    let mut client = EncryptedVlessStream::new(RetainedCarrier::new(padding), client).unwrap();
    let mut server =
        EncryptedVlessStream::new(RetainedCarrier::new(Vec::new()), server).unwrap();
    #[cfg(feature = "experimental-vless-raw-async")]
    let server_observation = {
        let observation = EncryptionDirectControl::default();
        server.install_direct_observation(observation.clone());
        observation
    };
    client.write_all(b"framed-uplink").unwrap();
    server
        .get_mut()
        .input
        .get_mut()
        .extend_from_slice(&client.get_ref().output);
    let mut framed = [0; 13];
    server.read_exact(&mut framed).unwrap();
    assert_eq!(&framed, b"framed-uplink");
    crate::vision_direct::VisionDirectIo::enter_direct_read(&mut server).unwrap();
    assert!(!server.write_direct);

    server.write_all(b"still-encrypted").unwrap();
    server.flush().unwrap();
    assert_eq!(server.get_ref().flushes, 1);
    client
        .get_mut()
        .input
        .get_mut()
        .extend_from_slice(&server.get_ref().output);
    let mut reply = [0; 15];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"still-encrypted");
    assert!(matches!(
        client.read_state,
        ReadState::Header { filled: 0, .. }
    ));

    let (mut server_read, mut server_write, ()) = server
        .try_split_with(|inner| {
            Ok::<_, std::convert::Infallible>((inner.input, inner.output, ()))
        })
        .unwrap();
    assert!(matches!(server_read.read_state, ReadState::Direct { .. }));
    assert!(!server_write.write_direct);
    let client_boundary = client.get_ref().output.len();
    client.flush().unwrap();
    crate::vision_direct::VisionDirectIo::enter_direct_write(&mut client).unwrap();
    let direct = direct_tls_records();
    client.write_all(&direct).unwrap();
    assert_eq!(client.get_ref().flushes, 1);
    server_read
        .get_mut()
        .get_mut()
        .extend_from_slice(&client.get_ref().output[client_boundary..]);
    let mut received = vec![0; direct.len()];
    server_read.read_exact(&mut received).unwrap();
    assert_eq!(received, direct);
    #[cfg(feature = "experimental-vless-raw-async")]
    {
        let snapshot = server_observation.snapshot();
        assert!(snapshot.read_committed);
        assert!(!snapshot.write_committed);
        assert_eq!(snapshot.raw_read_bytes, direct.len() as u64);
    }

    let server_boundary = server_write.get_ref().len();
    server_write.flush().unwrap();
    server_write.enter_direct_write().unwrap();
    client.enter_direct_read().unwrap();
    server_write.write_all(&direct).unwrap();
    #[cfg(feature = "experimental-vless-raw-async")]
    {
        let snapshot = server_observation.snapshot();
        assert!(snapshot.read_committed && snapshot.write_committed);
        assert_eq!(snapshot.raw_read_bytes, direct.len() as u64);
        assert_eq!(snapshot.raw_write_accepted_bytes, direct.len() as u64);
    }
    client
        .get_mut()
        .input
        .get_mut()
        .extend_from_slice(&server_write.get_ref()[server_boundary..]);
    client.read_exact(&mut received).unwrap();
    assert_eq!(received, direct);
    assert_eq!(
        server_read.write(b"wrong half").unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        server_write.enter_direct_read().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}

#[test]
fn bare_bulk_write_accepts_a_complete_relay_buffer() {
    let (client, server, _) = one_rtt_pair(XorMode::Native);
    let mut sender = EncryptedVlessStream::new(Vec::new(), client).expect("client codec");
    let message = vec![0x73; 16 * 1024];
    assert_eq!(sender.write(&message).expect("write full payload"), message.len());
    let wire = sender.get_ref();
    assert_eq!(wire.len(), message.len() + RECORD_HEADER_LEN + weneed_vless_encryption::AEAD_TAG_LEN);
    let mut receiver = EncryptedVlessStream::new(wire.as_slice(), server).expect("server codec");
    let mut output = Vec::new();
    receiver.read_to_end(&mut output).expect("read complete record");
    assert_eq!(output, message);
}

#[test]
fn encrypted_carrier_reserves_header_and_tag_and_keeps_an_inflight_prefix() {
    let (client, server, _) = one_rtt_pair(XorMode::Native);
    let mut sender = EncryptedVlessStream::new(ScriptedWriter::partial(113, Some(2)), client)
        .expect("client codec");
    let input = vec![0x32; 16 * 1024];
    let carrier = Some(16_375);
    assert_eq!(sender.write_limit(carrier), 16_354);
    assert_eq!(sender.write_limit(Some(4096)), 4075);
    assert_eq!(sender.write_limit(Some(21)), MAX_RECORD_PLAINTEXT_LEN);
    assert_eq!(
        sender.write_for_carrier(&input, carrier).expect_err("short write").kind(),
        io::ErrorKind::WouldBlock
    );
    // Retrying with a smaller preferred size must complete the original frame.
    assert_eq!(sender.write_limit(Some(8192)), 16_354);
    let n = sender.write_for_carrier(&input, Some(8192)).expect("resume frame");
    assert_eq!(n, 16_354);
    assert_eq!(sender.get_ref().bytes.len(), 16_375);
    assert_eq!(sender.write_limit(Some(8192)), 8171);
    sender.write_all(&input[n..]).expect("remaining payload");
    let mut receiver = EncryptedVlessStream::new(sender.get_ref().bytes.as_slice(), server)
        .expect("server codec");
    let mut output = Vec::new();
    receiver.read_to_end(&mut output).expect("read records");
    assert_eq!(output, input);
}

#[test]
fn partial_io_and_would_block_preserve_one_record_and_nonce_state() {
    let (client, server, _) = one_rtt_pair(XorMode::Native);
    let mut sender =
        EncryptedVlessStream::new(ScriptedWriter::partial(2, Some(2)), client).unwrap();
    let payload = b"partial-write-record";
    assert_eq!(
        sender.write(payload).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        sender.flush().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(sender.write(payload).unwrap(), payload.len());
    assert_eq!(sender.write(b"-second").unwrap(), 7);

    let wire = sender.get_ref().bytes.clone();
    let mut receiver =
        EncryptedVlessStream::new(ScriptedReader::new(wire, 1, Some(4)), server).unwrap();
    let mut plaintext = Vec::new();
    let mut first = [0_u8; 3];
    assert_eq!(
        receiver.read(&mut first).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    receiver.read_to_end(&mut plaintext).unwrap();
    assert_eq!(plaintext, b"partial-write-record-second");
}

#[test]
fn random_mode_authenticates_pending_padding_and_allows_write_after_clean_eof() {
    let (client, server, pending_padding) = one_rtt_pair(XorMode::Random);
    let mut server_stream = EncryptedVlessStream::new(
        HalfClosedIo {
            written: Vec::new(),
        },
        server,
    )
    .unwrap();
    let mut scratch = [0_u8; 1];
    assert_eq!(server_stream.read(&mut scratch).unwrap(), 0);
    assert_eq!(server_stream.write(b"half-close-response").unwrap(), 19);

    let mut wire = pending_padding;
    wire.extend_from_slice(&server_stream.get_ref().written);
    let mut client_stream =
        EncryptedVlessStream::new(ScriptedReader::new(wire, 1, None), client).unwrap();
    let mut plaintext = Vec::new();
    client_stream.read_to_end(&mut plaintext).unwrap();
    assert_eq!(plaintext, b"half-close-response");
}

#[test]
fn truncation_authentication_and_changed_retry_fail_closed() {
    let (client, server, _) = one_rtt_pair(XorMode::Native);
    let mut sender = EncryptedVlessStream::new(Vec::<u8>::new(), client).unwrap();
    sender.write_all(b"authenticated").unwrap();
    let mut truncated = sender.get_ref().clone();
    truncated.pop();
    let mut receiver =
        EncryptedVlessStream::new(ScriptedReader::new(truncated, 3, None), server).unwrap();
    let mut output = Vec::new();
    assert_eq!(
        receiver.read_to_end(&mut output).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        receiver.read(&mut [0_u8; 1]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );

    let (client, _, _) = one_rtt_pair(XorMode::XorPublic);
    let mut changed =
        EncryptedVlessStream::new(ScriptedWriter::partial(2, Some(2)), client).unwrap();
    assert_eq!(
        changed.write(b"original").unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        changed.write(b"modified").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        changed.write(b"original").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    let debug = format!("{changed:?}");
    assert!(debug.contains("[redacted]"));
    assert!(!debug.contains("original"));
}

#[test]
fn malformed_ciphertext_is_invalid_data() {
    let (client, server, _) = one_rtt_pair(XorMode::Native);
    let mut sender = EncryptedVlessStream::new(Vec::<u8>::new(), client).unwrap();
    sender.write_all(b"authenticated").unwrap();
    let mut wire = sender.get_ref().clone();
    *wire.last_mut().unwrap() ^= 1;
    let mut receiver =
        EncryptedVlessStream::new(ScriptedReader::new(wire, usize::MAX, None), server).unwrap();
    assert_eq!(
        receiver.read(&mut [0_u8; 32]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn encrypted_vless_stream_no_direct_reports_unavailable_and_rejects_direct_transitions() {
    use crate::vision_direct::VisionDirectIo as _;
    use crate::vision_stream::vision_client_halves_with_options;
    use weneed_vision_core::{FrameEncoder, PaddingParameters, RawBypassCapability, VisionCommand};

    let (client_crypto, server_crypto, _) = one_rtt_pair(XorMode::Native);
    let duplex = EncryptedVlessStream::new_no_direct((Vec::<u8>::new(), Vec::<u8>::new()), client_crypto)
        .expect("construct no-direct encrypted VLESS stream");
    assert_eq!(
        duplex.direct_capability(),
        RawBypassCapability::Unavailable,
        "no-direct encrypted stream must report Unavailable before split"
    );

    let (mut read_half, mut write_half, ()) = duplex
        .try_split_with(|(r, w)| Ok::<_, std::convert::Infallible>((io::Cursor::new(r), w, ())))
        .expect("split no-direct encrypted VLESS stream");
    assert_eq!(
        read_half.direct_capability(),
        RawBypassCapability::Unavailable,
        "read half must preserve Unavailable capability across split"
    );
    assert_eq!(
        write_half.direct_capability(),
        RawBypassCapability::Unavailable,
        "write half must preserve Unavailable capability across split"
    );
    assert_eq!(
        read_half
            .enter_direct_read()
            .expect_err("no-direct read half must fail closed on enter_direct_read")
            .kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(
        write_half
            .enter_direct_write()
            .expect_err("no-direct write half must fail closed on enter_direct_write")
            .kind(),
        io::ErrorKind::Unsupported
    );

    // Peer injects Vision CMD=0x02 Direct inside an authenticated VLESS-encrypted record:
    // client VisionClientReadHalf over EncryptedVlessStream::new_no_direct must fail closed.
    let user_id = *b"0123456789abcdef";
    let mut encoder = FrameEncoder::new(user_id);
    let prepared = encoder
        .prepare(b"injected-direct-payload", 0, VisionCommand::Direct)
        .expect("prepare Vision Direct frame");
    let op = prepared.operation();
    let framed = prepared.into_bytes();
    encoder.complete_write(op).expect("complete Vision frame");

    let (client_crypto2, server_crypto2, server_pad) = one_rtt_pair(XorMode::Native);
    let mut server_sender = EncryptedVlessStream::new(Vec::<u8>::new(), server_crypto2)
        .expect("construct server encrypted sender");
    server_sender
        .write_all(&framed)
        .expect("encrypt injected Vision Direct frame");
    server_sender.flush().expect("flush server encrypted sender");
    let mut wire = server_pad;
    wire.extend_from_slice(server_sender.get_ref());

    // Prime client read half with server-encrypted ciphertext and assert fail-closed rejection.
    let client_stream =
        EncryptedVlessStream::new_no_direct((io::Cursor::new(wire), Vec::<u8>::new()), client_crypto2)
            .expect("construct client no-direct encrypted stream");
    let (enc_r, enc_w, ()) = client_stream
        .try_split_with(|(r, w)| Ok::<_, std::convert::Infallible>((r, w, ())))
        .expect("split client encrypted stream");
    let (mut vision_r, _vision_w, _cls) =
        vision_client_halves_with_options(enc_r, enc_w, user_id, PaddingParameters::default(), false);
    let mut out = [0_u8; 64];
    let err = vision_r
        .read(&mut out)
        .expect_err("VisionClientReadHalf over no-direct EncryptedVlessStream must reject CMD=0x02");
    assert!(
        err.to_string().contains("Direct") || err.kind() == io::ErrorKind::InvalidData || err.kind() == io::ErrorKind::Unsupported || err.kind() == io::ErrorKind::Other,
        "unexpected error kind/message for rejected CMD=0x02: {err:?}"
    );
    drop(server_crypto);
}
