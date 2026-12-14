// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::Cursor;

use weneed_vision_core::{EncoderEffect, FrameEncoder, VisionCommand, VisionFrameDecoder};

use super::*;

const USER_ID: [u8; 16] = *b"0123456789abcdef";

#[derive(Default)]
struct ZeroEntropy;

impl PaddingEntropy for ZeroEntropy {
    type Error = io::Error;

    fn below(&mut self, upper_exclusive: u32) -> Result<u32, Self::Error> {
        assert_ne!(upper_exclusive, 0);
        Ok(0)
    }
}

struct MemoryStream {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl MemoryStream {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
        }
    }
}

impl Read for MemoryStream {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.input.read(output)
    }
}

impl Write for MemoryStream {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.output.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl VisionDirectIo for MemoryStream {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn client_directional_halves_roundtrip_without_shared_io_state() {
    let mut server_downlink =
        VisionStream::server_with_entropy(MemoryStream::new(Vec::new()), USER_ID, ZeroEntropy);
    server_downlink.write_all(b"independent-downlink").unwrap();
    let encoded_downlink = server_downlink.inner.output.clone();

    let (mut client_reader, mut client_writer, classification) = vision_client_halves(
        MemoryStream::new(encoded_downlink),
        MemoryStream::new(Vec::new()),
        USER_ID,
    );
    let mut decoded_downlink = Vec::new();
    client_reader.read_to_end(&mut decoded_downlink).unwrap();
    assert_eq!(decoded_downlink, b"independent-downlink");

    client_writer.write_all(b"independent-uplink").unwrap();
    let Ok(inner) = client_writer.into_inner() else {
        panic!("ordinary uplink must not retain a Direct handoff");
    };
    let encoded_uplink = inner.output;
    let mut server_uplink = VisionStream::server_with_entropy(
        MemoryStream::new(encoded_uplink),
        USER_ID,
        ZeroEntropy,
    );
    let mut decoded_uplink = Vec::new();
    server_uplink.read_to_end(&mut decoded_uplink).unwrap();
    assert_eq!(decoded_uplink, b"independent-uplink");
    assert!(!classification.direct_copy_eligible());
}

struct ReadHandoffCarrier {
    framed: io::Cursor<Vec<u8>>,
    raw: io::Cursor<Vec<u8>>,
    block_hooks: usize,
    attempts: usize,
    old_reads: usize,
    direct: bool,
}

impl ReadHandoffCarrier {
    fn new(content: &[u8], preread: &[u8], block_hooks: usize) -> Self {
        let mut framed = committed_frame(VisionCommand::Direct, content);
        framed.extend_from_slice(preread);
        Self {
            framed: io::Cursor::new(framed),
            raw: io::Cursor::new(b"later-raw".to_vec()),
            block_hooks,
            attempts: 0,
            old_reads: 0,
            direct: false,
        }
    }
}

impl Read for ReadHandoffCarrier {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.direct {
            let limit = output.len().min(1);
            self.raw.read(&mut output[..limit])
        } else {
            self.old_reads += 1;
            let read = self.framed.read(output)?;
            assert_ne!(read, 0, "old-layer read crossed an uncommitted Direct barrier");
            Ok(read)
        }
    }
}

impl Write for ReadHandoffCarrier {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl VisionDirectIo for ReadHandoffCarrier {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        self.attempts += 1;
        if self.block_hooks != 0 {
            self.block_hooks -= 1;
            return Err(io::ErrorKind::WouldBlock.into());
        }
        assert!(!self.direct, "successful handoff must occur only once");
        self.direct = true;
        Ok(())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[test]
fn direct_read_half_extraction_preserves_partial_delivery_and_returns_raw_owner() {
    let (mut reader, _, _) = vision_client_halves(
        ReadHandoffCarrier::new(b"framed", b"-preread", 0),
        MemoryStream::new(Vec::new()),
        USER_ID,
    );
    let mut first = [0; 2];
    reader.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"fr");
    let Err(mut reader) = reader.into_inner() else {
        panic!("partial Direct delivery was discarded");
    };
    assert_eq!(reader.inner.attempts, 0);
    let mut remainder = [0; 12];
    reader.read_exact(&mut remainder).unwrap();
    assert_eq!(&remainder, b"amed-preread");
    let Ok(mut carrier) = (*reader).into_inner() else {
        panic!("completed delivery must allow extraction");
    };
    assert_eq!(carrier.attempts, 1);
    assert!(carrier.direct);
    let mut raw = Vec::new();
    carrier.read_to_end(&mut raw).unwrap();
    assert_eq!(raw, b"later-raw");
}

#[test]
fn direct_read_half_keeps_token_after_deferred_hook_error_and_recovers() {
    let (mut reader, _, _) = vision_client_halves(
        ReadHandoffCarrier::new(b"framed", b"", 1),
        MemoryStream::new(Vec::new()),
        USER_ID,
    );
    let mut content = [0; 6];
    reader.read_exact(&mut content).unwrap();
    assert_eq!(&content, b"framed");
    let Err(mut reader) = reader.into_inner() else {
        panic!("deferred handoff error was discarded");
    };
    assert_eq!(reader.read(&mut [0; 1]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    let Err(mut reader) = (*reader).into_inner() else {
        panic!("reporting the error must not discard the pending token");
    };
    assert_eq!(reader.inner.old_reads, 1);
    let mut first_raw = [0; 1];
    reader.read_exact(&mut first_raw).unwrap();
    assert_eq!(&first_raw, b"l");
    let Ok(mut carrier) = (*reader).into_inner() else {
        panic!("successful retry must complete the token");
    };
    assert_eq!(carrier.attempts, 2);
    assert_eq!(carrier.old_reads, 1);
    let mut rest = Vec::new();
    carrier.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"ater-raw");
}

#[test]
fn combined_direct_read_retries_empty_and_nonempty_handoffs_without_old_io() {
    for content in [b"framed".as_slice(), b"".as_slice()] {
        let mut stream = VisionStream::client_with_entropy(
            ReadHandoffCarrier::new(content, b"", 1),
            USER_ID,
            ZeroEntropy,
        );
        if !content.is_empty() {
            let mut framed = [0; 6];
            stream.read_exact(&mut framed).unwrap();
            assert_eq!(framed, content);
        }
        assert_eq!(stream.read(&mut [0; 1]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert!(stream.pending_direct.is_some());
        assert_eq!(stream.inner.old_reads, 1);
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        assert_eq!(raw, b"later-raw");
        assert_eq!(stream.inner.attempts, 2);
        assert_eq!(stream.inner.old_reads, 1);
        assert!(stream.pending_direct.is_none());
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn direct_write_half_extraction_preserves_pending_handoff_and_flush_retry() {
    use crate::vless_raw_vision_tests::{
        tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
    };

    struct Carrier {
        wire: Vec<u8>,
        can_flush: bool,
        transitions: usize,
    }
    impl Write for Carrier {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            self.wire.extend_from_slice(input);
            Ok(input.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.can_flush {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }
    impl VisionDirectIo for Carrier {
        fn direct_capability(&self) -> RawBypassCapability {
            RawBypassCapability::BufferedCopy
        }
        fn enter_direct_read(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::Unsupported.into())
        }
        fn enter_direct_write(&mut self) -> io::Result<()> {
            assert!(self.can_flush);
            self.transitions += 1;
            Ok(())
        }
    }

    let (_, mut client, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&tls13_client_hello_record());
    server.observe(&tls13_server_hello_record());
    let carrier = Carrier {
        wire: Vec::new(),
        can_flush: false,
        transitions: 0,
    };
    let mut writer = VisionClientWriteHalf::with_entropy(carrier, USER_ID, client, ZeroEntropy);
    let payload = tls13_app_record(b"final framed application");
    assert_eq!(writer.write(&payload).unwrap(), payload.len());
    let Err(mut writer) = writer.into_inner() else {
        panic!("extraction discarded the accepted Direct transition");
    };
    let committed_wire = writer.inner.wire.clone();
    assert_eq!(writer.inner.transitions, 0);
    assert_eq!(
        writer.flush().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let Err(mut writer) = (*writer).into_inner() else {
        panic!("failed flush discarded the pending transition");
    };
    writer.inner.can_flush = true;
    writer.flush().unwrap();
    let Ok(carrier) = (*writer).into_inner() else {
        panic!("completed Direct handoff must allow extraction");
    };
    assert_eq!(carrier.transitions, 1);
    assert_eq!(carrier.wire, committed_wire);
    let decoded = VisionFrameDecoder::new(USER_ID)
        .push(&carrier.wire)
        .unwrap();
    assert_eq!(decoded.content, payload);
    assert_eq!(
        decoded.effect,
        Some(weneed_vision_core::DecoderEffect::SwitchToRawAfterDelivery)
    );
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn combined_direct_read_finishes_pending_write_before_touching_reverse_io() {
    use crate::vless_raw_vision_tests::{
        tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
    };

    struct Carrier {
        memory: MemoryStream,
        can_flush: bool,
        require_transition: bool,
        transitions: usize,
        reads: usize,
    }
    impl Read for Carrier {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            assert!(!self.require_transition || self.transitions == 1);
            self.reads += 1;
            self.memory.read(output)
        }
    }
    impl Write for Carrier {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            self.memory.write(input)
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.can_flush {
                Ok(())
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }
    impl VisionDirectIo for Carrier {
        fn direct_capability(&self) -> RawBypassCapability {
            RawBypassCapability::BufferedCopy
        }
        fn enter_direct_read(&mut self) -> io::Result<()> {
            Ok(())
        }
        fn enter_direct_write(&mut self) -> io::Result<()> {
            assert!(self.can_flush);
            self.transitions += 1;
            Ok(())
        }
    }

    let server_hello = tls13_server_hello_record();
    let carrier = Carrier {
        memory: MemoryStream::new(committed_frame(VisionCommand::Continue, &server_hello)),
        can_flush: true,
        require_transition: false,
        transitions: 0,
        reads: 0,
    };
    let mut stream = VisionStream::client_with_entropy(carrier, USER_ID, ZeroEntropy);
    stream.write_all(&tls13_client_hello_record()).unwrap();
    let mut hello = vec![0; server_hello.len()];
    stream.read_exact(&mut hello).unwrap();
    assert_eq!(hello, server_hello);
    stream.inner.can_flush = false;
    let payload = tls13_app_record(b"accepted Direct application");
    stream.write_all(&payload).unwrap();
    assert!(stream.pending_direct_write);
    stream.inner.require_transition = true;
    let reads_before = stream.inner.reads;
    let wire_before = stream.inner.memory.output.clone();
    assert_eq!(
        stream.read(&mut [0; 1]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(stream.inner.reads, reads_before);
    assert_eq!(stream.inner.transitions, 0);
    stream.inner.can_flush = true;
    assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
    assert_eq!(stream.inner.transitions, 1);
    assert_eq!(stream.inner.reads, reads_before + 1);
    assert_eq!(stream.inner.memory.output, wire_before);
}

struct FragmentedInput {
    chunks: VecDeque<Vec<u8>>,
}

impl VisionDirectIo for FragmentedInput {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

impl FragmentedInput {
    fn new(chunks: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            chunks: chunks.into_iter().collect(),
        }
    }
}

impl Read for FragmentedInput {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let Some(mut chunk) = self.chunks.pop_front() else {
            return Ok(0);
        };
        let copied = output.len().min(chunk.len());
        output[..copied].copy_from_slice(&chunk[..copied]);
        if copied < chunk.len() {
            chunk.drain(..copied);
            self.chunks.push_front(chunk);
        }
        Ok(copied)
    }
}

impl Write for FragmentedInput {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct FailAfter {
    remaining: usize,
    output: Vec<u8>,
}

impl VisionDirectIo for FailAfter {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }
    fn enter_direct_read(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn enter_direct_write(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Write for FailAfter {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected partial frame failure",
            ));
        }
        let written = self.remaining.min(input.len());
        self.output.extend_from_slice(&input[..written]);
        self.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn committed_frame(command: VisionCommand, content: &[u8]) -> Vec<u8> {
    let mut encoder = FrameEncoder::new(USER_ID);
    let frame = encoder.prepare(content, 0, command).unwrap();
    let operation = frame.operation();
    let wire = frame.into_bytes();
    let expected = match command {
        VisionCommand::Continue => EncoderEffect::ContinueFraming,
        VisionCommand::End => EncoderEffect::FramingEnded,
        VisionCommand::Direct => EncoderEffect::SwitchToRawAfterWrite,
    };
    assert_eq!(encoder.complete_write(operation).unwrap(), expected);
    wire
}

#[test]
fn production_entropy_stays_inside_requested_ranges() {
    let mut entropy = SystemPaddingEntropy::new();
    assert_eq!(entropy.below(1).unwrap(), 0);
    for upper in [2, 3, 7, 256, 1_000, u32::MAX] {
        for _ in 0..64 {
            assert!(entropy.below(upper).unwrap() < upper);
        }
    }
    assert_eq!(entropy.below(0), Err(SystemPaddingEntropyError::EmptyRange));
}

#[test]
fn client_writer_emits_decodable_uplink_and_reports_plaintext_bytes() {
    let mut stream =
        VisionStream::client_with_entropy(MemoryStream::new(Vec::new()), USER_ID, ZeroEntropy);
    assert_eq!(stream.write(b"hello vision").unwrap(), 12);
    stream.flush().unwrap();
    let wire = stream.inner.output;

    let mut decoder = VisionFrameDecoder::new(USER_ID);
    let output = decoder.push(&wire).unwrap();
    assert_eq!(output.content, b"hello vision");
}

#[test]
fn empty_write_does_not_emit_a_vision_frame() {
    let mut stream =
        VisionStream::client_with_entropy(MemoryStream::new(Vec::new()), USER_ID, ZeroEntropy);
    assert_eq!(stream.write(&[]).unwrap(), 0);
    assert_eq!(stream.inner.output, [] as [u8; 0]);
}

#[test]
fn client_and_server_roles_decode_each_others_framed_bytes() {
    let mut client =
        VisionStream::client_with_entropy(MemoryStream::new(Vec::new()), USER_ID, ZeroEntropy);
    client.write_all(b"uplink").unwrap();
    let mut server = VisionStream::server_with_entropy(
        MemoryStream::new(client.inner.output),
        USER_ID,
        ZeroEntropy,
    );
    let mut uplink = [0_u8; 6];
    server.read_exact(&mut uplink).unwrap();
    assert_eq!(&uplink, b"uplink");

    let mut server =
        VisionStream::server_with_entropy(MemoryStream::new(Vec::new()), USER_ID, ZeroEntropy);
    server.write_all(b"downlink").unwrap();
    let mut client = VisionStream::client_with_entropy(
        MemoryStream::new(server.inner.output),
        USER_ID,
        ZeroEntropy,
    );
    let mut downlink = [0_u8; 8];
    client.read_exact(&mut downlink).unwrap();
    assert_eq!(&downlink, b"downlink");
}

#[test]
fn writes_larger_than_one_batch_report_bounded_progress_without_loss() {
    let batch_bytes = VisionWriterLimits::default().batch_bytes();
    let payload = vec![0x5a; batch_bytes + 17];
    let mut client =
        VisionStream::client_with_entropy(MemoryStream::new(Vec::new()), USER_ID, ZeroEntropy);

    assert_eq!(client.write(&payload).unwrap(), batch_bytes);
    assert_eq!(client.write(&payload[batch_bytes..]).unwrap(), 17);

    let mut server = VisionStream::server_with_entropy(
        MemoryStream::new(client.inner.output),
        USER_ID,
        ZeroEntropy,
    );
    let mut actual = vec![0_u8; payload.len()];
    server.read_exact(&mut actual).unwrap();
    assert_eq!(actual, payload);
}

#[test]
fn direct_content_and_preread_bytes_cross_the_delivery_barrier_in_order() {
    let mut first = committed_frame(VisionCommand::Direct, b"framed");
    first.extend_from_slice(b"-preread");
    let input = FragmentedInput::new([first, b"-later".to_vec()]);
    let mut stream = VisionStream::server_with_entropy(input, USER_ID, ZeroEntropy);
    let mut actual = Vec::new();
    let mut byte = [0_u8; 1];
    loop {
        let read = stream.read(&mut byte).unwrap();
        if read == 0 {
            break;
        }
        actual.extend_from_slice(&byte[..read]);
    }
    assert_eq!(actual, b"framed-preread-later");
}

#[test]
fn partial_initial_probe_is_released_as_legacy_payload_at_eof() {
    let mut stream = VisionStream::server_with_entropy(
        MemoryStream::new(b"legacy".to_vec()),
        USER_ID,
        ZeroEntropy,
    );
    let mut actual = Vec::new();
    stream.read_to_end(&mut actual).unwrap();
    assert_eq!(actual, b"legacy");
}

#[test]
fn partial_frame_write_poisoning_prevents_ambiguous_retry() {
    let inner = FailAfter {
        remaining: 3,
        output: Vec::new(),
    };
    let mut stream = VisionStream::client_with_entropy(inner, USER_ID, ZeroEntropy);
    let first = stream.write(b"payload").unwrap_err();
    assert_eq!(first.kind(), io::ErrorKind::BrokenPipe);
    let retry = stream.write(b"payload").unwrap_err();
    assert_eq!(retry.kind(), io::ErrorKind::InvalidData);
    assert!(retry.to_string().contains("poisoned"));
}

#[test]
fn truncated_framed_input_is_terminal_after_delivered_prefix() {
    let mut wire = committed_frame(VisionCommand::Continue, b"payload");
    wire.pop();
    let mut stream =
        VisionStream::server_with_entropy(MemoryStream::new(wire), USER_ID, ZeroEntropy);
    let mut actual = Vec::new();
    let error = stream.read_to_end(&mut actual).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(actual, b"payloa");
    let repeated = stream.read(&mut [0_u8; 1]).unwrap_err();
    assert_eq!(repeated.kind(), io::ErrorKind::InvalidData);
    assert!(repeated.to_string().contains("poisoned"));
}

#[cfg(feature = "experimental-vless-raw-async")]
struct OuterCloseTracker {
    memory: MemoryStream,
    direct_write: bool,
    transitions: usize,
    close_notify_injected: usize,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl OuterCloseTracker {
    fn new(input: Vec<u8>) -> Self {
        Self {
            memory: MemoryStream::new(input),
            direct_write: false,
            transitions: 0,
            close_notify_injected: 0,
        }
    }

    fn close_write(&mut self) {
        if !self.direct_write {
            self.close_notify_injected += 1;
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl Read for OuterCloseTracker {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.memory.read(output)
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl Write for OuterCloseTracker {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.memory.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl VisionDirectIo for OuterCloseTracker {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        self.direct_write = true;
        self.transitions += 1;
        Ok(())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn last_write_direct_commits_immediately_without_second_write_or_flush() {
    use crate::vless_raw_vision_tests::{
        tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
    };

    // VisionStream: single write carrying VisionCommand::Direct (zero subsequent writes or flushes)
    // must commit enter_direct_write() immediately so closing inner never injects outer close_notify.
    let server_hello = tls13_server_hello_record();
    let mut stream = VisionStream::client_with_entropy(
        OuterCloseTracker::new(committed_frame(VisionCommand::Continue, &server_hello)),
        USER_ID,
        ZeroEntropy,
    );
    stream
        .write_all(&tls13_client_hello_record())
        .expect("write ClientHello");
    let mut hello = vec![0_u8; server_hello.len()];
    stream.read_exact(&mut hello).expect("read ServerHello");
    let last_payload = tls13_app_record(b"final-long-poll-direct-record");
    assert_eq!(
        stream
            .write(&last_payload)
            .expect("write final Direct record"),
        last_payload.len()
    );
    assert!(
        !stream.has_pending_direct_write(),
        "flushable inner must commit Direct before VisionStream::write returns"
    );
    assert_eq!(stream.inner_ref().transitions, 1);
    assert!(stream.inner_ref().direct_write);
    stream
        .try_inner_mut()
        .expect("committed VisionStream allows try_inner_mut")
        .close_write();
    assert_eq!(
        stream.inner_ref().close_notify_injected,
        0,
        "closing inner after last-write Direct must never inject outer close_notify"
    );

    // VisionClientWriteHalf: same eager commit invariant with zero subsequent writes or flushes.
    let (_, mut client, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&tls13_client_hello_record());
    server.observe(&tls13_server_hello_record());
    let mut writer = VisionClientWriteHalf::with_entropy(
        OuterCloseTracker::new(Vec::new()),
        USER_ID,
        client,
        ZeroEntropy,
    );
    assert_eq!(
        writer
            .write(&last_payload)
            .expect("write final Direct record on write half"),
        last_payload.len()
    );
    assert!(!writer.has_pending_direct_write());
    assert_eq!(writer.inner().transitions, 1);
    assert!(writer.inner().direct_write);
    let mut inner = writer
        .into_inner()
        .unwrap_or_else(|_| panic!("committed write half must extract immediately"));
    inner.close_write();
    assert_eq!(inner.close_notify_injected, 0);
}

#[cfg(feature = "experimental-vless-raw-async")]
struct BackpressuredDirectCarrier {
    memory: MemoryStream,
    can_flush: bool,
    direct_write: bool,
    transitions: usize,
}

#[cfg(feature = "experimental-vless-raw-async")]
impl Read for BackpressuredDirectCarrier {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.memory.read(output)
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl Write for BackpressuredDirectCarrier {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.memory.write(input)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.can_flush {
            Ok(())
        } else {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
impl VisionDirectIo for BackpressuredDirectCarrier {
    fn direct_capability(&self) -> RawBypassCapability {
        RawBypassCapability::BufferedCopy
    }

    fn enter_direct_read(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn enter_direct_write(&mut self) -> io::Result<()> {
        assert!(self.can_flush);
        self.direct_write = true;
        self.transitions += 1;
        Ok(())
    }
}

#[cfg(feature = "experimental-vless-raw-async")]
#[test]
fn try_inner_mut_blocks_uncommitted_direct_write_and_commits_once_flushable() {
    use crate::vless_raw_vision_tests::{
        tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
    };

    // VisionStream: try_inner_mut rejects access while flush returns WouldBlock, then commits once flushable.
    let server_hello = tls13_server_hello_record();
    let mut stream = VisionStream::client_with_entropy(
        BackpressuredDirectCarrier {
            memory: MemoryStream::new(committed_frame(VisionCommand::Continue, &server_hello)),
            can_flush: true,
            direct_write: false,
            transitions: 0,
        },
        USER_ID,
        ZeroEntropy,
    );
    stream
        .write_all(&tls13_client_hello_record())
        .expect("write ClientHello");
    let mut hello = vec![0_u8; server_hello.len()];
    stream.read_exact(&mut hello).expect("read ServerHello");
    stream.inner.can_flush = false;
    let payload = tls13_app_record(b"backpressured-last-write-direct");
    stream.write_all(&payload).expect("write Direct batch");
    assert!(stream.has_pending_direct_write());
    assert_eq!(
        stream
            .try_inner_mut()
            .err()
            .expect("try_inner_mut must refuse stale TLS inner while pending_direct_write")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(!stream.inner_ref().direct_write);
    stream.inner.can_flush = true;
    let inner = stream
        .try_inner_mut()
        .expect("try_inner_mut commits pending_direct_write once flushable");
    assert!(inner.direct_write);
    assert_eq!(inner.transitions, 1);
    assert!(!stream.has_pending_direct_write());

    // VisionClientWriteHalf: same try_inner_mut barrier.
    let (_, mut client, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&tls13_client_hello_record());
    server.observe(&tls13_server_hello_record());
    let mut writer = VisionClientWriteHalf::with_entropy(
        BackpressuredDirectCarrier {
            memory: MemoryStream::new(Vec::new()),
            can_flush: false,
            direct_write: false,
            transitions: 0,
        },
        USER_ID,
        client,
        ZeroEntropy,
    );
    assert_eq!(
        writer.write(&payload).expect("write Direct batch"),
        payload.len()
    );
    assert!(writer.has_pending_direct_write());
    assert_eq!(
        writer
            .try_inner_mut()
            .err()
            .expect("write half try_inner_mut must block uncommitted Direct")
            .kind(),
        io::ErrorKind::WouldBlock
    );
    writer.inner.can_flush = true;
    let inner = writer
        .try_inner_mut()
        .expect("write half try_inner_mut commits once flushable");
    assert!(inner.direct_write);
    assert_eq!(inner.transitions, 1);
    assert!(!writer.has_pending_direct_write());
}
