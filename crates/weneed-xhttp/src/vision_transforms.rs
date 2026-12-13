// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Paired Vision transforms share TLS classification and commit frames on delivery.

use std::error::Error;
use std::fmt;

use weneed_vision_core::{
    ClientHelloClassifier, EncoderEffect, PaddingParameters, PreparedFrame, RawBypassCapability,
    ServerHelloClassifier, TlsClassifierLimits, VisionDeliveryId, VisionReadEffect, VisionReader,
    VisionReaderError, VisionWriteProgress, VisionWriteStart, VisionWriter, VisionWriterError,
    VisionWriterLimits, vision_tls_classifiers,
};

use crate::{SystemPaddingEntropy, SystemPaddingEntropyError};

/// A Vision transform failed before it could commit its delivery.
#[derive(Debug)]
pub enum VisionRelayError {
    /// The peer's Vision uplink was malformed or violated a delivery barrier.
    Reader(VisionReaderError),
    /// The local Vision downlink could not prepare or commit a frame.
    Writer(VisionWriterError<SystemPaddingEntropyError>),
}

impl fmt::Display for VisionRelayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reader(error) => write!(formatter, "Vision uplink decode failed: {error}"),
            Self::Writer(error) => write!(formatter, "Vision downlink encode failed: {error}"),
        }
    }
}

impl Error for VisionRelayError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Reader(error) => Some(error),
            Self::Writer(error) => Some(error),
        }
    }
}

impl From<VisionReaderError> for VisionRelayError {
    fn from(error: VisionReaderError) -> Self {
        Self::Reader(error)
    }
}

impl From<VisionWriterError<SystemPaddingEntropyError>> for VisionRelayError {
    fn from(error: VisionWriterError<SystemPaddingEntropyError>) -> Self {
        Self::Writer(error)
    }
}

pub struct VisionUplink {
    reader: VisionReader,
    output: PendingBytes,
    pending_direct: Option<VisionDeliveryId>,
    direct: bool,
    direct_transition: bool,
    finished: bool,
}

impl VisionUplink {
    #[cfg(test)]
    fn new(
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        capability: RawBypassCapability,
    ) -> Self {
        Self::new_with_options(user_id, classifier, capability, false)
    }

    fn new_with_options(
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        capability: RawBypassCapability,
        strict_marker_check: bool,
    ) -> Self {
        Self {
            reader: VisionReader::uplink(user_id, classifier, capability)
                .with_strict_marker_check(strict_marker_check),
            output: PendingBytes::default(),
            pending_direct: None,
            direct: false,
            direct_transition: false,
            finished: false,
        }
    }

    #[must_use]
    pub const fn is_direct(&self) -> bool {
        self.direct
    }

    /// Returns the one-shot effect only after every decoded prefix byte was delivered.
    pub fn take_direct_transition(&mut self) -> bool {
        std::mem::take(&mut self.direct_transition)
    }

    #[must_use]
    pub fn can_accept_input(&self) -> bool {
        !self.finished && self.output.is_empty() && self.pending_direct.is_none()
    }

    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.output.is_empty() && self.pending_direct.is_none()
    }

    #[must_use]
    pub fn output(&self) -> &[u8] {
        self.output.filled()
    }

    /// # Errors
    ///
    /// Returns `VisionReaderError` if validation, state transition, or transport execution fails.
    pub fn push(&mut self, input: &[u8]) -> Result<(), VisionReaderError> {
        debug_assert!(self.can_accept_input());
        let decoded = self.reader.push(input)?;
        self.install(decoded.content, decoded.effect)
    }

    /// # Errors
    ///
    /// Returns `VisionReaderError` if validation, state transition, or transport execution fails.
    pub fn finish(&mut self) -> Result<(), VisionReaderError> {
        debug_assert!(self.can_accept_input());
        let decoded = self.reader.finish()?;
        self.finished = true;
        self.install(decoded.content, decoded.effect)
    }

    fn install(
        &mut self,
        content: Vec<u8>,
        effect: Option<VisionReadEffect>,
    ) -> Result<(), VisionReaderError> {
        debug_assert!(self.output.is_empty());
        self.output.replace(content);
        if let Some(VisionReadEffect::SwitchToRawAfterDelivery { delivery, .. }) = effect {
            self.pending_direct = Some(delivery);
            self.confirm_direct_if_drained()?;
        }
        Ok(())
    }

    /// # Errors
    ///
    /// Returns `VisionReaderError` if validation, state transition, or transport execution fails.
    pub fn consume(&mut self, count: usize) -> Result<(), VisionReaderError> {
        self.output.consume(count);
        self.confirm_direct_if_drained()
    }

    fn confirm_direct_if_drained(&mut self) -> Result<(), VisionReaderError> {
        if self.output.is_empty()
            && let Some(delivery) = self.pending_direct.take()
        {
            self.reader.confirm_direct_delivery(delivery)?;
            self.direct = true;
            self.direct_transition = true;
        }
        Ok(())
    }
}

pub struct VisionDownlink {
    writer: VisionWriter,
    entropy: SystemPaddingEntropy,
    pending: DownlinkPending,
    direct: bool,
    direct_transition: bool,
}

impl VisionDownlink {
    #[cfg(test)]
    fn new(
        user_id: [u8; 16],
        classifier: ServerHelloClassifier,
        capability: RawBypassCapability,
    ) -> Self {
        Self::new_with_options(
            user_id,
            classifier,
            PaddingParameters::default(),
            capability,
        )
    }

    fn new_with_options(
        user_id: [u8; 16],
        classifier: ServerHelloClassifier,
        padding: PaddingParameters,
        capability: RawBypassCapability,
    ) -> Self {
        Self {
            writer: VisionWriter::downlink(
                user_id,
                classifier,
                padding,
                VisionWriterLimits::default(),
                capability,
            ),
            entropy: SystemPaddingEntropy::new(),
            pending: DownlinkPending::Empty,
            direct: false,
            direct_transition: false,
        }
    }

    #[must_use]
    pub const fn is_direct(&self) -> bool {
        self.direct
    }

    /// The owner must still flush the old carrier before writing raw bytes.
    pub fn take_direct_transition(&mut self) -> bool {
        std::mem::take(&mut self.direct_transition)
    }

    #[must_use]
    pub fn is_idle(&self) -> bool {
        matches!(self.pending, DownlinkPending::Empty)
    }

    /// # Errors
    ///
    /// Returns `VisionWriterError<SystemPaddingEntropyError>` if validation, state transition, or transport execution fails.
    pub fn start(
        &mut self,
        input: &[u8],
    ) -> Result<(), VisionWriterError<SystemPaddingEntropyError>> {
        debug_assert!(self.is_idle());
        self.pending = match self.writer.start_batch(&[input], &mut self.entropy)? {
            VisionWriteStart::Transparent => {
                DownlinkPending::Transparent(PendingBytes::from(input.to_vec()))
            }
            VisionWriteStart::Frame(frame) => DownlinkPending::Frame { frame, offset: 0 },
        };
        Ok(())
    }

    #[must_use]
    pub fn output(&self) -> &[u8] {
        match &self.pending {
            DownlinkPending::Empty => &[],
            DownlinkPending::Transparent(bytes) => bytes.filled(),
            DownlinkPending::Frame { frame, offset } => frame.bytes().get(*offset..).unwrap_or(&[]),
        }
    }

    /// Query before consume(count): only the successful wire range
    /// intersecting application content contributes to accepted counters.
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn accepted_content_len(&self, count: usize) -> usize {
        match &self.pending {
            DownlinkPending::Empty => 0,
            DownlinkPending::Transparent(bytes) => {
                debug_assert!(count <= bytes.filled().len());
                count
            }
            DownlinkPending::Frame { frame, offset } => {
                debug_assert!(count <= frame.bytes().len() - *offset);
                let content = frame.content_range();
                content
                    .end
                    .min(*offset + count)
                    .saturating_sub(content.start.max(*offset))
            }
        }
    }

    /// # Errors
    ///
    /// Returns `VisionWriterError<SystemPaddingEntropyError>` if validation, state transition, or transport execution fails.
    pub fn consume(
        &mut self,
        count: usize,
    ) -> Result<(), VisionWriterError<SystemPaddingEntropyError>> {
        let completed = match &mut self.pending {
            DownlinkPending::Empty => {
                debug_assert_eq!(count, 0);
                return Ok(());
            }
            DownlinkPending::Transparent(bytes) => {
                bytes.consume(count);
                if bytes.is_empty() {
                    self.pending = DownlinkPending::Empty;
                }
                return Ok(());
            }
            DownlinkPending::Frame { frame, offset } => {
                debug_assert!(*offset + count <= frame.bytes().len());
                *offset += count;
                (*offset == frame.bytes().len()).then(|| frame.operation())
            }
        };

        let Some(operation) = completed else {
            return Ok(());
        };
        self.pending = match self.writer.complete_frame(operation)? {
            VisionWriteProgress::NextFrame(frame) => DownlinkPending::Frame { frame, offset: 0 },
            VisionWriteProgress::BatchComplete(effect) => {
                if effect == EncoderEffect::SwitchToRawAfterWrite {
                    self.direct = true;
                    self.direct_transition = true;
                }
                DownlinkPending::Empty
            }
        };
        Ok(())
    }

    pub fn fail_pending_frame(&mut self) {
        let operation = match &self.pending {
            DownlinkPending::Frame { frame, .. } => Some(frame.operation()),
            DownlinkPending::Empty | DownlinkPending::Transparent(_) => None,
        };
        if let Some(operation) = operation {
            let _ignored = self
                .writer
                .fail_frame::<SystemPaddingEntropyError>(operation);
        }
    }
}

#[must_use]
pub fn vision_direction_transforms(user_id: [u8; 16]) -> (VisionUplink, VisionDownlink) {
    vision_direction_transforms_with_capability(user_id, RawBypassCapability::BufferedCopy)
}

#[must_use]
pub fn vision_direction_transforms_with_capability(
    user_id: [u8; 16],
    capability: RawBypassCapability,
) -> (VisionUplink, VisionDownlink) {
    vision_direction_transforms_with_options(
        user_id,
        capability,
        PaddingParameters::default(),
        false,
    )
}

#[must_use]
pub fn vision_direction_transforms_with_options(
    user_id: [u8; 16],
    capability: RawBypassCapability,
    padding: PaddingParameters,
    strict_marker_check: bool,
) -> (VisionUplink, VisionDownlink) {
    let (_, client_classifier, server_classifier) =
        vision_tls_classifiers(TlsClassifierLimits::default());
    (
        VisionUplink::new_with_options(user_id, client_classifier, capability, strict_marker_check),
        VisionDownlink::new_with_options(user_id, server_classifier, padding, capability),
    )
}

enum DownlinkPending {
    Empty,
    Transparent(PendingBytes),
    Frame { frame: PreparedFrame, offset: usize },
}

#[derive(Default)]
struct PendingBytes {
    bytes: Vec<u8>,
    offset: usize,
}

impl From<Vec<u8>> for PendingBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self { bytes, offset: 0 }
    }
}

impl PendingBytes {
    fn replace(&mut self, bytes: Vec<u8>) {
        debug_assert!(self.is_empty());
        self.bytes = bytes;
        self.offset = 0;
    }

    fn is_empty(&self) -> bool {
        self.offset == self.bytes.len()
    }

    fn filled(&self) -> &[u8] {
        self.bytes.get(self.offset..).unwrap_or(&[])
    }

    fn consume(&mut self, count: usize) {
        debug_assert!(self.offset + count <= self.bytes.len());
        self.offset += count;
        if self.is_empty() {
            self.bytes.clear();
            self.offset = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use weneed_vision_core::{DecoderEffect, FrameEncoder, VisionCommand, VisionFrameDecoder};

    use super::*;

    const USER_ID: [u8; 16] = *b"0123456789abcdef";

    fn committed_frame(command: VisionCommand, content: &[u8]) -> Vec<u8> {
        let mut encoder = FrameEncoder::new(USER_ID);
        let frame = encoder.prepare(content, 0, command).unwrap();
        let operation = frame.operation();
        let bytes = frame.into_bytes();
        encoder.complete_write(operation).unwrap();
        bytes
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[test]
    fn downlink_counts_only_successful_content_ranges_across_partial_frame() {
        let (_, mut downlink) = vision_direction_transforms(USER_ID);
        let mut encoder = FrameEncoder::new(USER_ID);
        let frame = encoder
            .prepare(b"content", 9, VisionCommand::Continue)
            .unwrap();
        let content = frame.content_range();
        downlink.pending = DownlinkPending::Frame { frame, offset: 0 };
        assert_eq!(downlink.accepted_content_len(content.start - 1), 0);
        if let DownlinkPending::Frame { offset, .. } = &mut downlink.pending {
            *offset = content.start - 1;
        }
        assert_eq!(downlink.accepted_content_len(4), 3);
        if let DownlinkPending::Frame { offset, .. } = &mut downlink.pending {
            *offset = content.start + 3;
        }
        assert_eq!(downlink.accepted_content_len(4 + 9), 4);
        if let DownlinkPending::Frame { offset, .. } = &mut downlink.pending {
            *offset = content.end;
        }
        assert_eq!(downlink.accepted_content_len(9), 0);
        downlink.pending = DownlinkPending::Transparent(PendingBytes::from(b"raw".to_vec()));
        assert_eq!(downlink.accepted_content_len(2), 2);
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[tokio::test]
    async fn transferred_tls_header_is_completed_before_the_direct_tail() {
        use crate::hooks::AuthenticatedRealityServerProof;
        use crate::reality_async::RustlsAsyncStream;
        use std::io::{self, Write};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use weneed_reality_server_runtime::TlsRecordBoundary;

        let (mut tls_client, mut tls_server) =
            crate::reality_async::direct_tests::established_tls_pair();
        tls_client
            .writer()
            .write_all(&committed_frame(VisionCommand::Direct, b"framed"))
            .unwrap();
        let mut wire = Vec::new();
        while tls_client.wants_write() {
            tls_client.write_tls(&mut wire).unwrap();
        }
        let mut boundary = TlsRecordBoundary::default();
        let mut prefix = io::Cursor::new(&wire[..3]);
        assert_eq!(
            tls_server
                .read_tls(&mut boundary.reader(&mut prefix))
                .unwrap(),
            3
        );
        tls_server.process_new_packets().unwrap();
        assert!(!boundary.is_at_record_boundary());

        let (mut peer, socket) = tokio::io::duplex(wire.len() + 32);

        peer.write_all(&wire[3..]).await.unwrap();
        peer.write_all(b"-raw-tail").await.unwrap();
        peer.shutdown().await.unwrap();

        let mut stream =
            RustlsAsyncStream::from_server_record_boundary(socket, tls_server, boundary);
        let control = stream
            .server_direct_control(AuthenticatedRealityServerProof::new_authenticated())
            .unwrap();
        let (mut uplink, _) = vision_direction_transforms(USER_ID);
        let mut frame = vec![0; committed_frame(VisionCommand::Direct, b"framed").len()];
        stream.read_exact(&mut frame).await.unwrap();
        uplink.push(&frame).unwrap();
        assert_eq!(uplink.output(), b"framed");
        assert!(!uplink.take_direct_transition());
        uplink.consume(uplink.output().len()).unwrap();
        assert!(uplink.take_direct_transition());
        control.request_read();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"-raw-tail");
    }

    #[test]
    fn uplink_direct_waits_until_every_decoded_byte_is_delivered() {
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut uplink = VisionUplink::new(USER_ID, client, RawBypassCapability::BufferedCopy);
        let mut input = committed_frame(VisionCommand::Direct, b"framed");
        input.extend_from_slice(b"-preread");
        uplink.push(&input).unwrap();

        assert_eq!(uplink.output(), b"framed-preread");
        assert!(!uplink.is_direct());
        assert!(!uplink.take_direct_transition());
        assert!(!uplink.can_accept_input());
        uplink.consume(uplink.output().len() - 1).unwrap();
        assert!(!uplink.can_accept_input());
        assert!(!uplink.is_direct());
        assert!(!uplink.take_direct_transition());
        uplink.consume(1).unwrap();
        assert!(uplink.can_accept_input());
        assert!(uplink.is_direct());
        assert!(uplink.take_direct_transition());
        assert!(!uplink.take_direct_transition());
        assert!(uplink.is_direct());

        uplink.push(b"-later").unwrap();
        assert_eq!(uplink.output(), b"-later");
    }

    #[test]
    fn unavailable_carrier_rejects_peer_direct_before_exposing_a_handoff() {
        let (mut uplink, mut downlink) =
            vision_direction_transforms_with_capability(USER_ID, RawBypassCapability::Unavailable);
        let input = committed_frame(VisionCommand::Direct, b"payload");
        assert!(matches!(
            uplink.push(&input),
            Err(VisionReaderError::UnsupportedDirect)
        ));
        assert!(!uplink.is_direct());
        assert!(!uplink.take_direct_transition());
        assert!(!downlink.is_direct());
        assert!(!downlink.take_direct_transition());
    }

    #[test]
    #[cfg(feature = "experimental-vless-raw-async")]
    fn downlink_direct_effect_waits_for_final_frame_byte_and_is_one_shot() {
        use crate::vless_raw_vision_tests::{
            tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
        };
        let (mut uplink, mut downlink) = vision_direction_transforms(USER_ID);
        let hello = committed_frame(VisionCommand::Continue, &tls13_client_hello_record());
        uplink.push(&hello).unwrap();
        uplink.consume(uplink.output().len()).unwrap();
        downlink.start(&tls13_server_hello_record()).unwrap();
        while !downlink.is_idle() {
            downlink.consume(downlink.output().len()).unwrap();
        }
        assert!(!downlink.is_direct());
        assert!(!downlink.take_direct_transition());
        downlink
            .start(&tls13_app_record(b"inner application"))
            .unwrap();
        let final_byte = downlink.output().len() - 1;
        downlink.consume(final_byte).unwrap();
        assert!(!downlink.is_direct());
        assert!(!downlink.take_direct_transition());
        downlink.consume(1).unwrap();
        assert!(downlink.is_direct());
        assert!(downlink.take_direct_transition());
        assert!(!downlink.take_direct_transition());
        downlink.start(b"later raw bytes").unwrap();
        assert_eq!(downlink.output(), b"later raw bytes");
        downlink.consume(downlink.output().len()).unwrap();
        assert!(downlink.is_direct());
        assert!(!downlink.take_direct_transition());
    }

    #[test]
    fn uplink_finish_rejects_truncated_framing() {
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut uplink = VisionUplink::new(USER_ID, client, RawBypassCapability::BufferedCopy);
        let mut input = committed_frame(VisionCommand::Continue, b"truncated");
        input.truncate(input.len() - 1);
        uplink.push(&input).unwrap();
        let delivered = uplink.output().len();
        uplink.consume(delivered).unwrap();
        assert!(matches!(
            uplink.finish(),
            Err(VisionReaderError::Decoder(_))
        ));
    }

    #[test]
    fn downlink_commits_only_after_the_complete_frame_is_accepted() {
        let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut downlink = VisionDownlink::new(USER_ID, server, RawBypassCapability::BufferedCopy);
        downlink.start(b"downlink payload").unwrap();
        let wire = downlink.output().to_vec();
        let last = wire.len() - 1;

        downlink.consume(last).unwrap();
        assert!(!downlink.is_idle());
        downlink.consume(1).unwrap();
        assert!(downlink.is_idle());

        let mut decoder = VisionFrameDecoder::new(USER_ID);
        let output = decoder.push(&wire).unwrap();
        assert_eq!(output.content, b"downlink payload");
    }

    #[test]
    fn downlink_drains_every_frame_of_one_bounded_batch() {
        let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut downlink = VisionDownlink::new(USER_ID, server, RawBypassCapability::BufferedCopy);
        let input = vec![0x5a; 16 * 1024];
        downlink.start(&input).unwrap();

        let mut wire = Vec::new();
        while !downlink.is_idle() {
            let output = downlink.output().to_vec();
            wire.extend_from_slice(&output);
            downlink.consume(output.len()).unwrap();
        }

        let mut decoder = VisionFrameDecoder::new(USER_ID);
        let output = decoder.push(&wire).unwrap();
        assert_eq!(output.content, input);
        assert!(matches!(
            output.effect,
            None | Some(DecoderEffect::FramingEnded)
        ));
    }

    #[test]
    fn downlink_hard_failure_poisoning_prevents_frame_retry() {
        let (_, _, server) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut downlink = VisionDownlink::new(USER_ID, server, RawBypassCapability::BufferedCopy);
        downlink.start(b"ambiguous frame").unwrap();
        downlink.consume(1).unwrap();
        downlink.fail_pending_frame();

        assert!(matches!(
            downlink
                .writer
                .start_batch(&[b"retry"], &mut downlink.entropy),
            Err(VisionWriterError::Poisoned)
        ));
    }
}

#[cfg(test)]
#[path = "unit_tests/vision_activation_tls_tests.rs"]
mod vision_activation_tls_tests;
