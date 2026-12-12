// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{collections::VecDeque, io, task::Poll};

use super::{
    RawBypassCapability, VisionWriteProgress, VisionWriteStart, VisionWriter, VisionWriterError,
    VisionWriterLimits,
};
use crate::{
    ClientHelloState, EncoderEffect, FRAME_HEADER_LEN, MAX_FRAME_BODY_LEN, PaddingEntropy,
    PaddingError, PaddingParameters, PreparedFrame, ServerHelloState, TlsClassification,
    TlsClassifierLimits, USER_ID_LEN, VisionCommand, vision_tls_classifiers,
};

const USER: [u8; USER_ID_LEN] = *b"0123456789abcdef";

#[derive(Default)]
struct ZeroEntropy {
    calls: usize,
}

impl PaddingEntropy for ZeroEntropy {
    type Error = &'static str;

    fn below(&mut self, _upper_exclusive: u32) -> Result<u32, Self::Error> {
        self.calls += 1;
        Ok(0)
    }
}

fn record(kind: u8, minor: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, 3, minor];
    bytes.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let length = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut bytes = vec![kind, length[1], length[2], length[3]];
    bytes.extend_from_slice(body);
    bytes
}

fn client_hello() -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x11; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 1, 1, 0]);
    let extensions = [0, 43, 0, 5, 4, 3, 4, 3, 3];
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&extensions);
    record(22, 1, &handshake(1, &body))
}

fn server_hello(tls13: bool, cipher: u16, extra_extension: usize) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&[0x22; 32]);
    body.push(0);
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0);
    let mut extensions = if tls13 {
        vec![0, 43, 0, 2, 3, 4]
    } else {
        Vec::new()
    };
    if extra_extension != 0 {
        extensions.extend_from_slice(&0xfade_u16.to_be_bytes());
        extensions.extend_from_slice(&u16::try_from(extra_extension).unwrap().to_be_bytes());
        extensions.resize(extensions.len() + extra_extension, 0x6a);
    }
    body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&extensions);
    record(22, 3, &handshake(2, &body))
}

fn application(length: usize) -> Vec<u8> {
    record(23, 3, &vec![0x5a; length])
}

fn server_flight(extra_extension: usize, application_length: usize) -> Vec<u8> {
    [
        server_hello(true, 0x1301, extra_extension),
        record(20, 3, &[1]),
        application(application_length),
    ]
    .concat()
}

fn downlink(limits: VisionWriterLimits) -> (TlsClassification, VisionWriter) {
    let (summary, mut client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    assert_eq!(client.observe(&client_hello()), ClientHelloState::Observed);
    let writer = VisionWriter::downlink(
        USER,
        server,
        PaddingParameters::default(),
        limits,
        RawBypassCapability::BufferedCopy,
    );
    (summary, writer)
}

fn frame(start: VisionWriteStart) -> PreparedFrame {
    let VisionWriteStart::Frame(frame) = start else {
        panic!("expected a framed batch before Direct");
    };
    frame
}

fn content(frame: &PreparedFrame) -> (&[u8], usize) {
    let bytes = frame.bytes();
    let prefix = if bytes.starts_with(&USER) {
        USER_ID_LEN
    } else {
        0
    };
    let header = &bytes[prefix..prefix + FRAME_HEADER_LEN];
    assert_eq!(header[0], frame.command() as u8);
    let length = usize::from(u16::from_be_bytes([header[1], header[2]]));
    let padding = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let start = prefix + FRAME_HEADER_LEN;
    assert_eq!(bytes.len(), start + length + padding);
    assert!(length + padding <= MAX_FRAME_BODY_LEN);
    assert!(bytes[start + length..].iter().all(|byte| *byte == 0));
    (&bytes[start..start + length], padding)
}

struct BatchProof {
    commands: Vec<VisionCommand>,
    plaintext: Vec<u8>,
    padding: Vec<usize>,
    effect: EncoderEffect,
}

fn commit(writer: &mut VisionWriter, start: VisionWriteStart) -> BatchProof {
    let mut current = frame(start);
    let mut commands = Vec::new();
    let mut plaintext = Vec::new();
    let mut padding = Vec::new();
    loop {
        let (bytes, padding_length) = content(&current);
        plaintext.extend_from_slice(bytes);
        padding.push(padding_length);
        commands.push(current.command());
        match writer
            .complete_frame::<&'static str>(current.operation())
            .unwrap()
        {
            VisionWriteProgress::NextFrame(next) => current = next,
            VisionWriteProgress::BatchComplete(effect) => {
                return BatchProof {
                    commands,
                    plaintext,
                    padding,
                    effect,
                };
            }
        }
    }
}

fn next_direct(writer: &mut VisionWriter) {
    let bytes = application(71);
    let start = writer
        .start_batch(&[&bytes], &mut ZeroEntropy::default())
        .unwrap();
    let proof = commit(writer, start);
    assert_eq!(proof.commands, [VisionCommand::Direct]);
    assert_eq!(proof.plaintext, bytes);
    assert_eq!(proof.effect, EncoderEffect::SwitchToRawAfterWrite);
    assert_eq!(
        writer
            .start_batch(&[b"unchanged raw input"], &mut ZeroEntropy::default())
            .unwrap(),
        VisionWriteStart::Transparent
    );
}

#[test]
fn coalesced_server_flight_waits_for_committed_classification() {
    let bytes = server_flight(0, 93);
    let (summary, mut writer) = downlink(VisionWriterLimits::default());
    let mut entropy = ZeroEntropy::default();
    let prepared = frame(writer.start_batch(&[&bytes], &mut entropy).unwrap());
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    assert!(!summary.direct_copy_eligible());
    assert_eq!(prepared.command(), VisionCommand::Continue);
    assert_eq!(writer.padded_bytes, 0);
    assert_eq!(writer.padded_batches, 0);

    let proof = commit(&mut writer, VisionWriteStart::Frame(prepared));
    assert_eq!(proof.effect, EncoderEffect::ContinueFraming);
    assert_eq!(proof.plaintext, bytes);
    assert_eq!(proof.padding, [900 - bytes.len()]);
    assert_eq!(entropy.calls, 1);
    assert!(summary.direct_copy_eligible());
    assert_eq!(writer.padded_bytes, bytes.len());
    assert_eq!(writer.padded_batches, 1);
    next_direct(&mut writer);
}

#[test]
fn coalesced_input_chunking_does_not_add_frames_or_budget() {
    let bytes = server_flight(0, 37);
    for chunk_size in 1..=bytes.len() {
        let (_, mut writer) = downlink(VisionWriterLimits::default());
        let chunks: Vec<_> = bytes.chunks(chunk_size).collect();
        let mut entropy = ZeroEntropy::default();
        let start = writer.start_batch(&chunks, &mut entropy).unwrap();
        let proof = commit(&mut writer, start);
        assert_eq!(proof.commands, [VisionCommand::Continue], "{chunk_size}");
        assert_eq!(proof.plaintext, bytes);
        assert_eq!(proof.padding, [900 - bytes.len()]);
        assert_eq!(entropy.calls, 1);
        assert_eq!(writer.padded_bytes, bytes.len());
        assert_eq!(writer.padded_batches, 1);
        next_direct(&mut writer);
    }
}

#[test]
fn every_server_flight_batch_split_can_reach_direct_without_end() {
    let bytes = server_flight(0, 37);
    for split in 0..=bytes.len() {
        let (summary, mut writer) = downlink(VisionWriterLimits::default());
        let mut actual = Vec::new();
        let mut direct = false;
        for part in [&bytes[..split], &bytes[split..]] {
            if part.is_empty() {
                continue;
            }
            assert!(!direct, "Direct before the final application-record byte");
            let start = writer
                .start_batch(&[part], &mut ZeroEntropy::default())
                .unwrap();
            let proof = commit(&mut writer, start);
            assert_ne!(proof.effect, EncoderEffect::FramingEnded, "split {split}");
            direct = proof.effect == EncoderEffect::SwitchToRawAfterWrite;
            actual.extend_from_slice(&proof.plaintext);
        }
        assert_eq!(actual, bytes);
        assert!(summary.direct_copy_eligible());
        if !direct {
            next_direct(&mut writer);
        }
    }
}

#[test]
fn server_hello_spanning_frames_commits_only_after_its_full_frame() {
    let bytes = server_flight(MAX_FRAME_BODY_LEN + 64, 37);
    let (summary, mut writer) = downlink(VisionWriterLimits::default());
    let first = frame(
        writer
            .start_batch(&[&bytes], &mut ZeroEntropy::default())
            .unwrap(),
    );
    assert_eq!(first.command(), VisionCommand::Continue);
    assert_eq!(content(&first).0, &bytes[..MAX_FRAME_BODY_LEN]);
    let VisionWriteProgress::NextFrame(last) = writer
        .complete_frame::<&'static str>(first.operation())
        .unwrap()
    else {
        panic!("expected a second frame");
    };
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    assert_eq!(last.command(), VisionCommand::Continue);
    assert_eq!(content(&last).0, &bytes[MAX_FRAME_BODY_LEN..]);
    assert_eq!(writer.padded_bytes, 0);
    assert_eq!(writer.padded_batches, 0);
    assert_eq!(
        writer
            .complete_frame::<&'static str>(last.operation())
            .unwrap(),
        VisionWriteProgress::BatchComplete(EncoderEffect::ContinueFraming)
    );
    assert!(summary.direct_copy_eligible());
    assert_eq!(writer.padded_bytes, bytes.len());
    assert_eq!(writer.padded_batches, 1);
    next_direct(&mut writer);
}

enum WriteStep {
    Accept(usize),
    Pending,
    Fail,
}

struct ScriptedSink {
    steps: VecDeque<WriteStep>,
    bytes: Vec<u8>,
    pending: usize,
}

impl ScriptedSink {
    fn new(steps: impl IntoIterator<Item = WriteStep>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            bytes: Vec::new(),
            pending: 0,
        }
    }

    fn poll_write(&mut self, input: &[u8]) -> Poll<io::Result<usize>> {
        match self
            .steps
            .pop_front()
            .expect("bounded write script exhausted")
        {
            WriteStep::Accept(limit) => {
                let count = limit.min(input.len());
                assert_ne!(count, 0);
                self.bytes.extend_from_slice(&input[..count]);
                Poll::Ready(Ok(count))
            }
            WriteStep::Pending => {
                self.pending += 1;
                Poll::Pending
            }
            WriteStep::Fail => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "scripted frame write reset",
            ))),
        }
    }
}

// This is a deterministic caller for the synchronous core API. It records
// actual partial sink acceptance and Poll::Pending; it does not claim to test
// runtime wake registration, which belongs to the runtime adapter tests.
struct FramePump {
    frame: PreparedFrame,
    offset: usize,
}

impl FramePump {
    fn poll(
        &mut self,
        writer: &mut VisionWriter,
        sink: &mut ScriptedSink,
    ) -> Poll<io::Result<VisionWriteProgress>> {
        while self.offset < self.frame.bytes().len() {
            match sink.poll_write(&self.frame.bytes()[self.offset..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(count)) => self.offset += count,
                Poll::Ready(Err(error)) => {
                    writer
                        .fail_frame::<&'static str>(self.frame.operation())
                        .unwrap();
                    return Poll::Ready(Err(error));
                }
            }
        }
        Poll::Ready(Ok(writer
            .complete_frame::<&'static str>(self.frame.operation())
            .unwrap()))
    }
}

fn pending_server_frame() -> (TlsClassification, VisionWriter, FramePump) {
    let bytes = server_flight(0, 37);
    let (summary, mut writer) = downlink(VisionWriterLimits::default());
    let prepared = frame(
        writer
            .start_batch(&[&bytes], &mut ZeroEntropy::default())
            .unwrap(),
    );
    assert!(content(&prepared).1 > 0);
    (
        summary,
        writer,
        FramePump {
            frame: prepared,
            offset: 0,
        },
    )
}

#[test]
fn partial_write_and_pending_do_not_publish_before_padding_commits() {
    let (summary, mut writer, mut pump) = pending_server_frame();
    let content_end = USER_ID_LEN + FRAME_HEADER_LEN + content(&pump.frame).0.len();
    let total = pump.frame.bytes().len();
    let expected = pump.frame.bytes().to_vec();
    let mut sink = ScriptedSink::new([
        WriteStep::Accept(7),
        WriteStep::Pending,
        WriteStep::Accept(content_end - 7),
        WriteStep::Pending,
        WriteStep::Accept(total - content_end - 1),
        WriteStep::Pending,
        WriteStep::Accept(1),
    ]);
    for expected_offset in [7, content_end, total - 1] {
        assert!(pump.poll(&mut writer, &mut sink).is_pending());
        assert_eq!(pump.offset, expected_offset);
        assert_eq!(summary.server_hello(), ServerHelloState::Searching);
        assert!(!summary.direct_copy_eligible());
        assert!(matches!(
            writer.start_batch(&[b"reentry"], &mut ZeroEntropy::default()),
            Err(VisionWriterError::BatchPending(_))
        ));
    }
    assert!(matches!(
        pump.poll(&mut writer, &mut sink),
        Poll::Ready(Ok(VisionWriteProgress::BatchComplete(
            EncoderEffect::ContinueFraming
        )))
    ));
    assert_eq!(sink.pending, 3);
    assert_eq!(sink.bytes, expected);
    assert!(summary.direct_copy_eligible());
    next_direct(&mut writer);
}

#[test]
fn failed_partial_frame_never_publishes_or_replays() {
    let (summary, mut writer, mut pump) = pending_server_frame();
    let content_end = USER_ID_LEN + FRAME_HEADER_LEN + content(&pump.frame).0.len();
    let mut sink = ScriptedSink::new([
        WriteStep::Accept(content_end),
        WriteStep::Pending,
        WriteStep::Fail,
    ]);
    assert!(pump.poll(&mut writer, &mut sink).is_pending());
    let Poll::Ready(Err(error)) = pump.poll(&mut writer, &mut sink) else {
        panic!("expected the original reset");
    };
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    assert!(!summary.direct_copy_eligible());
    assert_eq!(writer.padded_bytes, 0);
    assert_eq!(writer.padded_batches, 0);
    assert_eq!(sink.bytes, pump.frame.bytes()[..content_end]);
    assert_eq!(
        writer.start_batch(&[&server_flight(0, 37)], &mut ZeroEntropy::default()),
        Err(VisionWriterError::Poisoned)
    );
    assert_eq!(
        writer.complete_frame::<&'static str>(pump.frame.operation()),
        Err(VisionWriterError::Poisoned)
    );
}

#[test]
fn both_directions_wait_for_the_other_committed_hello() {
    let (summary, client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    let mut upload = VisionWriter::uplink(
        USER,
        client,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::BufferedCopy,
    );
    let mut download = VisionWriter::downlink(
        USER,
        server,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::BufferedCopy,
    );
    let down = download
        .start_batch(&[&server_flight(0, 37)], &mut ZeroEntropy::default())
        .unwrap();
    let up_bytes = [client_hello(), application(37)].concat();
    let up = upload
        .start_batch(&[&up_bytes], &mut ZeroEntropy::default())
        .unwrap();
    assert_eq!(summary.client_hello(), ClientHelloState::Searching);
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    assert_eq!(
        commit(&mut download, down).effect,
        EncoderEffect::ContinueFraming
    );
    assert!(!summary.direct_copy_eligible());
    let waiting = download
        .start_batch(&[&application(37)], &mut ZeroEntropy::default())
        .unwrap();
    assert_eq!(
        commit(&mut download, waiting).effect,
        EncoderEffect::ContinueFraming
    );
    assert_eq!(
        commit(&mut upload, up).effect,
        EncoderEffect::ContinueFraming
    );
    assert!(summary.direct_copy_eligible());
    next_direct(&mut upload);
    next_direct(&mut download);
}

#[test]
fn opposite_commit_does_not_replan_a_pending_batch() {
    let (summary, mut client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&client_hello());
    let mut upload = VisionWriter::uplink(
        USER,
        client,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::BufferedCopy,
    );
    let mut download = VisionWriter::downlink(
        USER,
        server,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::BufferedCopy,
    );
    let down = download
        .start_batch(
            &[&server_hello(true, 0x1301, 0)],
            &mut ZeroEntropy::default(),
        )
        .unwrap();
    let up = frame(
        upload
            .start_batch(&[&application(37)], &mut ZeroEntropy::default())
            .unwrap(),
    );
    assert_eq!(up.command(), VisionCommand::Continue);
    let encoded = up.bytes().to_vec();
    assert!(!summary.direct_copy_eligible());
    commit(&mut download, down);
    assert!(summary.direct_copy_eligible());
    assert_eq!(up.bytes(), encoded);
    assert_eq!(up.command(), VisionCommand::Continue);
    assert_eq!(
        commit(&mut upload, VisionWriteStart::Frame(up)).effect,
        EncoderEffect::ContinueFraming
    );
    next_direct(&mut upload);
    next_direct(&mut download);
}

#[test]
fn terminal_server_classifications_do_not_wait_for_searching_client() {
    for terminal in 0..5 {
        let (summary, client, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
        match terminal {
            0 => server.observe(&server_hello(false, 0xc02f, 0)),
            1 => server.observe(&server_hello(true, 0x1305, 0)),
            2 => server.observe(&server_hello(true, 0x13ff, 0)),
            3 => server.observe(&application(1)),
            _ => server.finish_stream(),
        };
        let mut writer = VisionWriter::uplink(
            USER,
            client,
            PaddingParameters::default(),
            VisionWriterLimits::default(),
            RawBypassCapability::BufferedCopy,
        );
        assert_eq!(summary.client_hello(), ClientHelloState::Searching);
        assert!(!summary.direct_copy_eligible());
        let start = writer
            .start_batch(&[&application(37)], &mut ZeroEntropy::default())
            .unwrap();
        let proof = commit(&mut writer, start);
        assert_eq!(proof.commands, [VisionCommand::End], "terminal {terminal}");
        assert_eq!(proof.effect, EncoderEffect::FramingEnded);
    }
}

#[test]
fn newly_committed_ineligible_server_hello_ends_at_the_next_boundary() {
    for (tls13, cipher) in [(false, 0xc02f), (true, 0x1305), (true, 0x13ff)] {
        let (summary, mut writer) = downlink(VisionWriterLimits::default());
        let bytes = [server_hello(tls13, cipher, 0), application(37)].concat();
        let start = writer
            .start_batch(&[&bytes], &mut ZeroEntropy::default())
            .unwrap();
        assert_eq!(summary.server_hello(), ServerHelloState::Searching);
        let proof = commit(&mut writer, start);
        assert_eq!(proof.commands, [VisionCommand::Continue]);
        assert_eq!(proof.plaintext, bytes);
        assert!(!summary.direct_copy_eligible());

        let start = writer
            .start_batch(&[&application(37)], &mut ZeroEntropy::default())
            .unwrap();
        let proof = commit(&mut writer, start);
        assert_eq!(proof.commands, [VisionCommand::End]);
        assert_eq!(proof.effect, EncoderEffect::FramingEnded);
    }
}

#[test]
fn hello_retry_request_does_not_publish_final_eligibility() {
    let mut retry = server_hello(true, 0x1301, 0);
    retry[11..43].copy_from_slice(&[
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ]);
    let (summary, mut writer) = downlink(VisionWriterLimits::default());
    let first = [retry, record(20, 3, &[1])].concat();
    let start = writer
        .start_batch(&[&first], &mut ZeroEntropy::default())
        .unwrap();
    assert_eq!(
        commit(&mut writer, start).effect,
        EncoderEffect::ContinueFraming
    );
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    assert!(!summary.direct_copy_eligible());

    let start = writer
        .start_batch(&[&server_flight(0, 37)], &mut ZeroEntropy::default())
        .unwrap();
    assert_eq!(
        commit(&mut writer, start).effect,
        EncoderEffect::ContinueFraming
    );
    assert!(summary.direct_copy_eligible());
    next_direct(&mut writer);
}

#[test]
fn unavailable_bypass_keeps_the_original_early_end() {
    let (summary, mut client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&client_hello());
    let mut writer = VisionWriter::downlink(
        USER,
        server,
        PaddingParameters::default(),
        VisionWriterLimits::default(),
        RawBypassCapability::Unavailable,
    );
    let start = writer
        .start_batch(&[&server_flight(0, 37)], &mut ZeroEntropy::default())
        .unwrap();
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    let proof = commit(&mut writer, start);
    assert_eq!(proof.commands, [VisionCommand::End]);
    assert_eq!(proof.effect, EncoderEffect::FramingEnded);
    assert!(summary.direct_copy_eligible());
}

#[test]
fn pending_classification_honors_exact_byte_and_batch_budgets() {
    let bytes = application(37);
    for limits in [
        VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, bytes.len() * 2, 32).unwrap(),
        VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, 65_536, 2).unwrap(),
    ] {
        let (_, mut client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        client.observe(&client_hello());
        let mut writer = VisionWriter::uplink(
            USER,
            client,
            PaddingParameters::default(),
            limits,
            RawBypassCapability::BufferedCopy,
        );
        for expected in [VisionCommand::Continue, VisionCommand::End] {
            let start = writer
                .start_batch(&[&bytes], &mut ZeroEntropy::default())
                .unwrap();
            let proof = commit(&mut writer, start);
            assert_eq!(proof.commands, [expected]);
            assert_eq!(proof.padding, [900 - bytes.len()]);
        }
        assert_eq!(writer.padded_bytes, bytes.len() * 2);
        assert_eq!(writer.padded_batches, 2);
        assert_eq!(
            writer
                .start_batch(&[&bytes], &mut ZeroEntropy::default())
                .unwrap(),
            VisionWriteStart::Transparent
        );
    }
}

#[test]
fn first_batch_at_either_budget_cannot_defer_end() {
    let bytes = server_flight(0, 37);
    for limits in [
        VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, bytes.len(), 32).unwrap(),
        VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, 65_536, 1).unwrap(),
    ] {
        let (summary, mut writer) = downlink(limits);
        let start = writer
            .start_batch(&[&bytes], &mut ZeroEntropy::default())
            .unwrap();
        assert!(!summary.direct_copy_eligible());
        let proof = commit(&mut writer, start);
        assert_eq!(proof.commands, [VisionCommand::End]);
        assert_eq!(proof.effect, EncoderEffect::FramingEnded);
        assert!(summary.direct_copy_eligible());
        assert_eq!(writer.padded_batches, 1);
    }
}

#[test]
fn already_eligible_direct_still_wins_at_budget_boundary() {
    let (_, mut client, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&client_hello());
    server.observe(&server_hello(true, 0x1301, 0));
    let mut writer = VisionWriter::uplink(
        USER,
        client,
        PaddingParameters::default(),
        VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, 1, 1).unwrap(),
        RawBypassCapability::BufferedCopy,
    );
    next_direct(&mut writer);
}

#[test]
fn later_frame_failure_keeps_only_the_already_committed_hello() {
    let bytes = server_flight(0, 9_000);
    let (summary, mut writer) = downlink(VisionWriterLimits::default());
    let first = frame(
        writer
            .start_batch(&[&bytes], &mut ZeroEntropy::default())
            .unwrap(),
    );
    assert_eq!(first.command(), VisionCommand::Continue);
    assert!(!summary.direct_copy_eligible());
    let VisionWriteProgress::NextFrame(last) = writer
        .complete_frame::<&'static str>(first.operation())
        .unwrap()
    else {
        panic!("expected a second frame");
    };
    assert!(summary.direct_copy_eligible());
    assert_eq!(last.command(), VisionCommand::Continue);
    writer.fail_frame::<&'static str>(last.operation()).unwrap();
    assert!(summary.direct_copy_eligible());
    assert!(!writer.transparent);
    assert_eq!(writer.padded_batches, 0);
    assert_eq!(
        writer.start_batch(&[&application(37)], &mut ZeroEntropy::default()),
        Err(VisionWriterError::Poisoned)
    );
}

struct FailingEntropy;

impl PaddingEntropy for FailingEntropy {
    type Error = &'static str;

    fn below(&mut self, _upper_exclusive: u32) -> Result<u32, Self::Error> {
        Err("bounded injected entropy failure")
    }
}

#[test]
fn entropy_failure_cannot_publish_or_consume_a_deferred_batch() {
    let bytes = server_flight(0, 37);
    let (summary, mut writer) = downlink(VisionWriterLimits::default());
    assert_eq!(
        writer.start_batch(&[&bytes], &mut FailingEntropy),
        Err(VisionWriterError::Entropy(PaddingError::Entropy(
            "bounded injected entropy failure"
        )))
    );
    assert_eq!(summary.server_hello(), ServerHelloState::Searching);
    assert_eq!(writer.padded_bytes, 0);
    assert_eq!(writer.padded_batches, 0);
    let start = writer
        .start_batch(&[&bytes], &mut ZeroEntropy::default())
        .unwrap();
    let proof = commit(&mut writer, start);
    assert_eq!(proof.commands, [VisionCommand::Continue]);
    assert_eq!(proof.plaintext, bytes);
    assert_eq!(writer.padded_batches, 1);
    next_direct(&mut writer);
}

#[test]
fn terminal_client_state_ends_while_server_is_searching() {
    for exhausted in [false, true] {
        let (summary, mut client, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let expected = if exhausted {
            ClientHelloState::Exhausted
        } else {
            ClientHelloState::NotTls
        };
        let actual = if exhausted {
            client.finish_stream()
        } else {
            client.observe(&application(1))
        };
        assert_eq!(actual, expected);
        assert_eq!(summary.server_hello(), ServerHelloState::Searching);
        let mut writer = VisionWriter::downlink(
            USER,
            server,
            PaddingParameters::default(),
            VisionWriterLimits::default(),
            RawBypassCapability::BufferedCopy,
        );
        let start = writer
            .start_batch(&[&server_flight(0, 37)], &mut ZeroEntropy::default())
            .unwrap();
        let proof = commit(&mut writer, start);
        assert_eq!(proof.commands, [VisionCommand::End]);
        assert_eq!(proof.effect, EncoderEffect::FramingEnded);
        assert!(!summary.direct_copy_eligible());
    }
}

#[test]
fn pending_classification_crossing_byte_budget_by_one_ends() {
    let bytes = application(37);
    let limit = bytes.len() * 2 - 1;
    let (_, mut client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
    client.observe(&client_hello());
    let mut writer = VisionWriter::uplink(
        USER,
        client,
        PaddingParameters::default(),
        VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, limit, 32).unwrap(),
        RawBypassCapability::BufferedCopy,
    );
    let first = writer
        .start_batch(&[&bytes], &mut ZeroEntropy::default())
        .unwrap();
    assert_eq!(
        commit(&mut writer, first).effect,
        EncoderEffect::ContinueFraming
    );
    let second = writer
        .start_batch(&[&bytes], &mut ZeroEntropy::default())
        .unwrap();
    let proof = commit(&mut writer, second);
    assert_eq!(proof.commands, [VisionCommand::End]);
    assert_eq!(proof.effect, EncoderEffect::FramingEnded);
    assert_eq!(writer.padded_bytes, limit + 1);
    assert_eq!(writer.padded_batches, 2);
}
