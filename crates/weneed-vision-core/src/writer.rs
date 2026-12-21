// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::{collections::VecDeque, fmt};

use crate::{
    ClientHelloClassifier, ClientHelloState, EncoderEffect, EncoderError, FrameEncoder,
    MAX_FRAME_BODY_LEN, PaddingEntropy, PaddingError, PaddingKind, PaddingParameters,
    PreparedFrame, ServerHelloClassifier, ServerHelloState, TlsClassification, VisionCommand,
    VisionOperationId,
};

const TLS_APPLICATION_DATA: u8 = 23;
const TLS_LEGACY_RECORD_MAJOR: u8 = 3;
const TLS_LEGACY_RECORD_MINOR: u8 = 3;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_MAX_RECORD_PAYLOAD: usize = 18_432;

/// Maximum wire length of a single TLS record recognized by the Vision writer.
/// A bounded transparent adapter can retain this much for partial writes.
pub const MAX_TLS_RECORD_WIRE_BYTES: usize = TLS_RECORD_HEADER_LEN + TLS_MAX_RECORD_PAYLOAD;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawBypassCapability {
    Unavailable,
    BufferedCopy,
    ZeroCopy,
}

impl RawBypassCapability {
    #[must_use]
    pub const fn permits_raw_bypass(self) -> bool {
        !matches!(self, Self::Unavailable)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VisionWriterLimits {
    batch_bytes: usize,
    batch_blocks: usize,
    padded_bytes: usize,
    padded_batches: usize,
}

impl Default for VisionWriterLimits {
    fn default() -> Self {
        Self {
            batch_bytes: 65_536,
            batch_blocks: 64,
            padded_bytes: 65_536,
            padded_batches: 32,
        }
    }
}

impl VisionWriterLimits {
    /// Creates bounds for one writer batch and its initial padded phase.
    ///
    /// # Errors
    ///
    /// Rejects any zero bound and a batch byte bound smaller than one Vision
    /// frame body.
    pub fn new(
        batch_bytes: usize,
        batch_blocks: usize,
        padded_bytes: usize,
        padded_batches: usize,
    ) -> Result<Self, VisionWriterLimitsError> {
        if batch_bytes < MAX_FRAME_BODY_LEN {
            return Err(VisionWriterLimitsError::BatchTooSmall(batch_bytes));
        }
        if batch_blocks == 0 {
            return Err(VisionWriterLimitsError::ZeroBatchBlocks);
        }
        if padded_bytes == 0 {
            return Err(VisionWriterLimitsError::ZeroPaddedBytes);
        }
        if padded_batches == 0 {
            return Err(VisionWriterLimitsError::ZeroPaddedBatches);
        }
        Ok(Self {
            batch_bytes,
            batch_blocks,
            padded_bytes,
            padded_batches,
        })
    }

    #[must_use]
    pub const fn batch_bytes(self) -> usize {
        self.batch_bytes
    }

    #[must_use]
    pub const fn batch_blocks(self) -> usize {
        self.batch_blocks
    }

    #[must_use]
    pub const fn padded_bytes(self) -> usize {
        self.padded_bytes
    }

    #[must_use]
    pub const fn padded_batches(self) -> usize {
        self.padded_batches
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisionWriterLimitsError {
    BatchTooSmall(usize),
    ZeroBatchBlocks,
    ZeroPaddedBytes,
    ZeroPaddedBatches,
}

impl fmt::Display for VisionWriterLimitsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BatchTooSmall(length) => write!(
                formatter,
                "Vision batch byte bound {length} is smaller than one frame body"
            ),
            Self::ZeroBatchBlocks => formatter.write_str("Vision batch block bound is zero"),
            Self::ZeroPaddedBytes => formatter.write_str("Vision padded byte bound is zero"),
            Self::ZeroPaddedBatches => formatter.write_str("Vision padded batch bound is zero"),
        }
    }
}

impl std::error::Error for VisionWriterLimitsError {}

struct PlannedBlock {
    content: Vec<u8>,
    padding: usize,
    command: VisionCommand,
}

struct PendingBatch {
    blocks: VecDeque<PlannedBlock>,
    current_content: Vec<u8>,
    operation: VisionOperationId,
    next_padded_bytes: usize,
    next_padded_batches: usize,
    next_tls_boundary: TlsApplicationBoundary,
}

enum OutgoingTlsClassifier {
    Uplink(ClientHelloClassifier),
    Downlink(ServerHelloClassifier),
}

impl OutgoingTlsClassifier {
    fn classification(&self) -> TlsClassification {
        match self {
            Self::Uplink(classifier) => classifier.classification(),
            Self::Downlink(classifier) => classifier.classification(),
        }
    }

    fn observe(&mut self, content: &[u8]) {
        match self {
            Self::Uplink(classifier) => {
                classifier.observe(content);
            }
            Self::Downlink(classifier) => {
                classifier.observe(content);
            }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DirectEligibility {
    Pending,
    Eligible,
    Ineligible,
}

struct CommittedTlsState {
    nested_tls_observed: bool,
    classification_abandoned: bool,
    direct_eligibility: DirectEligibility,
}

impl CommittedTlsState {
    fn capture(classification: &TlsClassification) -> Self {
        // Read each monotonic direction once. Re-reading between eligibility
        // and pending checks could turn an opposite-direction commit into End.
        let client = classification.client_hello();
        let server = classification.server_hello();
        let direct_eligibility = if client == ClientHelloState::Observed
            && matches!(server, ServerHelloState::Tls13 { direct: true, .. })
        {
            DirectEligibility::Eligible
        } else if matches!(
            client,
            ClientHelloState::Searching | ClientHelloState::Observed
        ) && matches!(
            server,
            ServerHelloState::Searching | ServerHelloState::Tls13 { direct: true, .. }
        ) {
            DirectEligibility::Pending
        } else {
            DirectEligibility::Ineligible
        };
        Self {
            nested_tls_observed: client == ClientHelloState::Observed
                || matches!(
                    server,
                    ServerHelloState::Tls13 { .. } | ServerHelloState::NotTls13 { .. }
                ),
            classification_abandoned: matches!(
                client,
                ClientHelloState::NotTls | ClientHelloState::Exhausted
            ) || matches!(
                server,
                ServerHelloState::NotTls | ServerHelloState::Exhausted
            ),
            direct_eligibility,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum TlsBoundaryMode {
    #[default]
    Header,
    Payload {
        remaining: usize,
        application_data: bool,
    },
    Invalid,
}

#[derive(Clone, Debug, Default)]
struct TlsApplicationBoundary {
    header: [u8; TLS_RECORD_HEADER_LEN],
    header_length: usize,
    mode: TlsBoundaryMode,
    last_complete_application_data: bool,
}

impl TlsApplicationBoundary {
    fn observe(&mut self, chunks: &[&[u8]]) -> bool {
        if self.mode == TlsBoundaryMode::Invalid {
            return false;
        }
        let mut observed = false;
        for chunk in chunks {
            if !chunk.is_empty() {
                observed = true;
            }
            let mut cursor = 0;
            while cursor < chunk.len() {
                if let TlsBoundaryMode::Payload {
                    remaining,
                    application_data,
                } = self.mode
                {
                    let take = remaining.min(chunk.len() - cursor);
                    let remaining = remaining - take;
                    cursor += take;
                    if remaining == 0 {
                        self.mode = TlsBoundaryMode::Header;
                        self.last_complete_application_data = application_data;
                    } else {
                        self.mode = TlsBoundaryMode::Payload {
                            remaining,
                            application_data,
                        };
                    }
                    continue;
                }

                let needed = TLS_RECORD_HEADER_LEN - self.header_length;
                let take = needed.min(chunk.len() - cursor);
                if let (Some(dst), Some(src)) = (
                    self.header.get_mut(self.header_length..self.header_length + take),
                    chunk.get(cursor..cursor + take),
                ) {
                    dst.copy_from_slice(src);
                }
                self.header_length += take;
                cursor += take;
                if self.header_length < TLS_RECORD_HEADER_LEN {
                    continue;
                }

                let payload_length =
                    usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                let content_type = self.header[0];
                let valid_content_type = matches!(content_type, 20..=24);
                let valid_version = self.header[1] == TLS_LEGACY_RECORD_MAJOR
                    && if content_type == TLS_APPLICATION_DATA {
                        self.header[2] == TLS_LEGACY_RECORD_MINOR
                    } else {
                        self.header[2] <= TLS_LEGACY_RECORD_MINOR
                    };
                if !valid_content_type || !valid_version || payload_length > TLS_MAX_RECORD_PAYLOAD
                {
                    self.mode = TlsBoundaryMode::Invalid;
                    return false;
                }
                self.header_length = 0;
                if payload_length == 0 {
                    self.last_complete_application_data = false;
                } else {
                    self.mode = TlsBoundaryMode::Payload {
                        remaining: payload_length,
                        application_data: content_type == TLS_APPLICATION_DATA,
                    };
                }
            }
        }
        observed
            && self.header_length == 0
            && self.mode == TlsBoundaryMode::Header
            && self.last_complete_application_data
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum VisionWriteStart {
    Frame(PreparedFrame),
    Transparent,
}

#[derive(Debug, Eq, PartialEq)]
pub enum VisionWriteProgress {
    NextFrame(PreparedFrame),
    BatchComplete(EncoderEffect),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VisionWriterError<E> {
    BatchPending(VisionOperationId),
    BatchTooLarge { bytes: usize, limit: usize },
    TooManyBlocks { blocks: usize, limit: usize },
    Entropy(PaddingError<E>),
    Encoder(EncoderError),
    InvalidPendingState,
    Poisoned,
}

impl<E: fmt::Display> fmt::Display for VisionWriterError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BatchPending(operation) => write!(
                formatter,
                "Vision batch operation {} is still pending",
                operation.get()
            ),
            Self::BatchTooLarge { bytes, limit } => {
                write!(
                    formatter,
                    "Vision batch has {bytes} bytes, limit is {limit}"
                )
            }
            Self::TooManyBlocks { blocks, limit } => {
                write!(
                    formatter,
                    "Vision batch has {blocks} blocks, limit is {limit}"
                )
            }
            Self::Entropy(error) => write!(formatter, "{error}"),
            Self::Encoder(error) => write!(formatter, "{error}"),
            Self::InvalidPendingState => formatter.write_str("invalid pending Vision writer state"),
            Self::Poisoned => formatter.write_str("Vision writer is poisoned"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for VisionWriterError<E> {}

pub struct VisionWriter {
    encoder: FrameEncoder,
    classifier: OutgoingTlsClassifier,
    classification: TlsClassification,
    padding: PaddingParameters,
    limits: VisionWriterLimits,
    raw_capability: RawBypassCapability,
    pending: Option<PendingBatch>,
    tls_boundary: TlsApplicationBoundary,
    padded_bytes: usize,
    padded_batches: usize,
    transparent: bool,
    poisoned: bool,
}

impl fmt::Debug for VisionWriter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VisionWriter")
            .field("encoder", &self.encoder)
            .field("classifier", &self.classifier.classification())
            .field("classification", &self.classification)
            .field("padding", &self.padding)
            .field("limits", &self.limits)
            .field("raw_capability", &self.raw_capability)
            .field(
                "pending",
                &self.pending.as_ref().map(|pending| {
                    (
                        pending.operation,
                        pending.blocks.len(),
                        pending.current_content.len(),
                    )
                }),
            )
            .field(
                "tls_boundary",
                &(
                    self.tls_boundary.header_length,
                    self.tls_boundary.mode,
                    self.tls_boundary.last_complete_application_data,
                ),
            )
            .field("padded_bytes", &self.padded_bytes)
            .field("padded_batches", &self.padded_batches)
            .field("transparent", &self.transparent)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl VisionWriter {
    /// Creates an uplink writer that classifies committed outgoing
    /// `ClientHello` plaintext.
    #[must_use]
    pub fn uplink(
        user_id: [u8; 16],
        classifier: ClientHelloClassifier,
        padding: PaddingParameters,
        limits: VisionWriterLimits,
        raw_capability: RawBypassCapability,
    ) -> Self {
        Self::new(
            user_id,
            OutgoingTlsClassifier::Uplink(classifier),
            padding,
            limits,
            raw_capability,
        )
    }

    /// Creates a downlink writer that classifies committed outgoing
    /// `ServerHello` plaintext.
    #[must_use]
    pub fn downlink(
        user_id: [u8; 16],
        classifier: ServerHelloClassifier,
        padding: PaddingParameters,
        limits: VisionWriterLimits,
        raw_capability: RawBypassCapability,
    ) -> Self {
        Self::new(
            user_id,
            OutgoingTlsClassifier::Downlink(classifier),
            padding,
            limits,
            raw_capability,
        )
    }

    fn new(
        user_id: [u8; 16],
        classifier: OutgoingTlsClassifier,
        padding: PaddingParameters,
        limits: VisionWriterLimits,
        raw_capability: RawBypassCapability,
    ) -> Self {
        let classification = classifier.classification();
        Self {
            encoder: FrameEncoder::new(user_id),
            classifier,
            classification,
            padding,
            limits,
            raw_capability,
            pending: None,
            tls_boundary: TlsApplicationBoundary {
                header: [0; TLS_RECORD_HEADER_LEN],
                header_length: 0,
                mode: TlsBoundaryMode::Header,
                last_complete_application_data: false,
            },
            padded_bytes: 0,
            padded_batches: 0,
            transparent: false,
            poisoned: false,
        }
    }

    /// Plans one bounded plaintext batch and prepares its first frame.
    ///
    /// Once framing has ended, `Transparent` leaves the caller's input
    /// untouched for direct handoff to the current transport writer.
    ///
    /// # Errors
    ///
    /// Returns an error for concurrent batches, exceeded bounds, entropy
    /// failure, a poisoned writer, or an encoder state failure.
    pub fn start_batch<E: PaddingEntropy>(
        &mut self,
        chunks: &[&[u8]],
        entropy: &mut E,
    ) -> Result<VisionWriteStart, VisionWriterError<E::Error>> {
        if self.poisoned {
            return Err(VisionWriterError::Poisoned);
        }
        if let Some(pending) = &self.pending {
            return Err(VisionWriterError::BatchPending(pending.operation));
        }
        if self.transparent {
            return Ok(VisionWriteStart::Transparent);
        }

        let (mut blocks, batch_bytes) = self.split_blocks(chunks)?;
        let next_padded_bytes = self.padded_bytes.saturating_add(batch_bytes);
        let next_padded_batches = self.padded_batches.saturating_add(1);
        let mut next_tls_boundary = self.tls_boundary.clone();
        let application_boundary = next_tls_boundary.observe(chunks);
        let classification = CommittedTlsState::capture(&self.classification);
        let tls_end = application_boundary && classification.nested_tls_observed;
        let budget_end = next_padded_bytes >= self.limits.padded_bytes
            || next_padded_batches >= self.limits.padded_batches;
        // A coalesced Hello and ApplicationData batch can still be awaiting
        // its full-frame commit. Keep framing within the existing budget;
        // only a later batch may use the eligibility published by that commit.
        let wait_for_classification = classification.direct_eligibility
            == DirectEligibility::Pending
            && self.raw_capability.permits_raw_bypass();
        let should_end = (tls_end && !wait_for_classification)
            || classification.classification_abandoned
            || budget_end;
        let command = if tls_end
            && classification.direct_eligibility == DirectEligibility::Eligible
            && self.raw_capability.permits_raw_bypass()
        {
            VisionCommand::Direct
        } else if should_end {
            VisionCommand::End
        } else {
            VisionCommand::Continue
        };
        let padding_kind = if batch_bytes == 0 || classification.nested_tls_observed {
            PaddingKind::Long
        } else {
            PaddingKind::Short
        };

        let last = blocks.len() - 1;
        for (index, block) in blocks.iter_mut().enumerate() {
            block.padding = self
                .padding
                .padding_length(block.content.len(), padding_kind, entropy)
                .map_err(VisionWriterError::Entropy)?;
            block.command = if index == last {
                command
            } else {
                VisionCommand::Continue
            };
        }

        let first = blocks
            .pop_front()
            .ok_or(VisionWriterError::InvalidPendingState)?;
        let prepared = self
            .encoder
            .prepare(&first.content, first.padding, first.command)
            .map_err(VisionWriterError::Encoder)?;
        self.pending = Some(PendingBatch {
            blocks,
            current_content: first.content,
            operation: prepared.operation(),
            next_padded_bytes,
            next_padded_batches,
            next_tls_boundary,
        });
        Ok(VisionWriteStart::Frame(prepared))
    }

    /// Commits a fully written frame and prepares the next block when needed.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale operation, missing pending batch, poisoned
    /// state, or an internal encoder failure.
    pub fn complete_frame<E>(
        &mut self,
        operation: VisionOperationId,
    ) -> Result<VisionWriteProgress, VisionWriterError<E>> {
        if self.poisoned {
            return Err(VisionWriterError::Poisoned);
        }
        let Some(pending) = self.pending.as_ref() else {
            return Err(VisionWriterError::InvalidPendingState);
        };
        if pending.operation != operation {
            let expected = pending.operation;
            return Err(VisionWriterError::Encoder(EncoderError::StaleOperation {
                expected,
                actual: operation,
            }));
        }
        let effect = match self.encoder.complete_write(operation) {
            Ok(effect) => effect,
            Err(error) => {
                self.pending = None;
                self.poisoned = true;
                return Err(VisionWriterError::Encoder(error));
            }
        };
        let Some(mut pending) = self.pending.take() else {
            self.poisoned = true;
            return Err(VisionWriterError::InvalidPendingState);
        };
        self.classifier.observe(&pending.current_content);
        if let Some(block) = pending.blocks.pop_front() {
            if effect != EncoderEffect::ContinueFraming {
                self.poisoned = true;
                return Err(VisionWriterError::InvalidPendingState);
            }
            let prepared = match self
                .encoder
                .prepare(&block.content, block.padding, block.command)
            {
                Ok(prepared) => prepared,
                Err(error) => {
                    self.poisoned = true;
                    return Err(VisionWriterError::Encoder(error));
                }
            };
            pending.current_content = block.content;
            pending.operation = prepared.operation();
            self.pending = Some(pending);
            return Ok(VisionWriteProgress::NextFrame(prepared));
        }

        self.padded_bytes = pending.next_padded_bytes;
        self.padded_batches = pending.next_padded_batches;
        self.tls_boundary = pending.next_tls_boundary;
        if effect != EncoderEffect::ContinueFraming {
            self.transparent = true;
        }
        Ok(VisionWriteProgress::BatchComplete(effect))
    }

    /// Poisons this writer after a partial or ambiguous frame write.
    ///
    /// # Errors
    ///
    /// Returns an error when no matching frame is pending or the writer was
    /// already poisoned.
    pub fn fail_frame<E>(
        &mut self,
        operation: VisionOperationId,
    ) -> Result<(), VisionWriterError<E>> {
        if self.poisoned {
            return Err(VisionWriterError::Poisoned);
        }
        let Some(pending) = &self.pending else {
            return Err(VisionWriterError::InvalidPendingState);
        };
        if pending.operation != operation {
            return Err(VisionWriterError::Encoder(EncoderError::StaleOperation {
                expected: pending.operation,
                actual: operation,
            }));
        }
        if let Err(error) = self.encoder.fail_write(operation) {
            self.pending = None;
            self.poisoned = true;
            return Err(VisionWriterError::Encoder(error));
        }
        self.pending = None;
        self.poisoned = true;
        Ok(())
    }

    fn split_blocks<E>(
        &self,
        chunks: &[&[u8]],
    ) -> Result<(VecDeque<PlannedBlock>, usize), VisionWriterError<E>> {
        let batch_bytes = chunks.iter().try_fold(0_usize, |total, chunk| {
            total
                .checked_add(chunk.len())
                .filter(|bytes| *bytes <= self.limits.batch_bytes)
                .ok_or(VisionWriterError::BatchTooLarge {
                    bytes: total.saturating_add(chunk.len()),
                    limit: self.limits.batch_bytes,
                })
        })?;
        let block_count = batch_bytes.div_ceil(MAX_FRAME_BODY_LEN).max(1);
        if block_count > self.limits.batch_blocks {
            return Err(VisionWriterError::TooManyBlocks {
                blocks: block_count,
                limit: self.limits.batch_blocks,
            });
        }

        let mut blocks = VecDeque::with_capacity(block_count);
        let mut content = Vec::with_capacity(batch_bytes.min(MAX_FRAME_BODY_LEN));
        for chunk in chunks {
            let mut remaining = *chunk;
            while !remaining.is_empty() {
                let available = MAX_FRAME_BODY_LEN - content.len();
                let take = available.min(remaining.len());
                let Some((head, tail)) = remaining.split_at_checked(take) else {
                    break;
                };
                content.extend_from_slice(head);
                remaining = tail;
                if content.len() == MAX_FRAME_BODY_LEN {
                    blocks.push_back(PlannedBlock {
                        content: std::mem::take(&mut content),
                        padding: 0,
                        command: VisionCommand::Continue,
                    });
                }
            }
        }
        if !content.is_empty() || blocks.is_empty() {
            blocks.push_back(PlannedBlock {
                content,
                padding: 0,
                command: VisionCommand::Continue,
            });
        }
        Ok((blocks, batch_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ClientHelloState, TlsClassifierLimits, vision_tls_classifiers};

    #[derive(Debug)]
    struct ZeroEntropy;

    impl PaddingEntropy for ZeroEntropy {
        type Error = &'static str;

        fn below(&mut self, _upper_exclusive: u32) -> Result<u32, Self::Error> {
            Ok(0)
        }
    }

    #[derive(Debug)]
    struct FailOnceEntropy {
        failed: bool,
    }

    impl PaddingEntropy for FailOnceEntropy {
        type Error = &'static str;

        fn below(&mut self, _upper_exclusive: u32) -> Result<u32, Self::Error> {
            if self.failed {
                Ok(0)
            } else {
                self.failed = true;
                Err("injected entropy failure")
            }
        }
    }

    fn writer(capability: RawBypassCapability) -> VisionWriter {
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        VisionWriter::uplink(
            *b"0123456789abcdef",
            client,
            PaddingParameters::default(),
            VisionWriterLimits::default(),
            capability,
        )
    }

    fn classified_writer(capability: RawBypassCapability) -> VisionWriter {
        let (_, mut client, mut server) = vision_tls_classifiers(TlsClassifierLimits::default());
        client.observe(&tls13_client_hello());
        server.observe(&tls13_server_hello(0x1301));
        VisionWriter::uplink(
            *b"0123456789abcdef",
            client,
            PaddingParameters::default(),
            VisionWriterLimits::default(),
            capability,
        )
    }

    fn complete_batch(
        writer: &mut VisionWriter,
        start: VisionWriteStart,
    ) -> (Vec<Vec<u8>>, EncoderEffect) {
        let VisionWriteStart::Frame(mut frame) = start else {
            panic!("expected framed batch");
        };
        let mut wire = Vec::new();
        loop {
            let operation = frame.operation();
            wire.push(frame.into_bytes());
            match writer.complete_frame::<&'static str>(operation).unwrap() {
                VisionWriteProgress::NextFrame(next) => frame = next,
                VisionWriteProgress::BatchComplete(effect) => return (wire, effect),
            }
        }
    }

    fn tls_record_with_version(payload_length: usize, version_minor: u8) -> Vec<u8> {
        let length = u16::try_from(payload_length).unwrap();
        let mut wire = vec![23, 3, version_minor];
        wire.extend_from_slice(&length.to_be_bytes());
        wire.resize(TLS_RECORD_HEADER_LEN + payload_length, 0x5a);
        wire
    }

    fn tls_record(payload_length: usize) -> Vec<u8> {
        tls_record_with_version(payload_length, 3)
    }

    fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut message = vec![kind, length[1], length[2], length[3]];
        message.extend_from_slice(body);
        message
    }

    fn handshake_record(version: [u8; 2], payload: &[u8]) -> Vec<u8> {
        let length = u16::try_from(payload.len()).unwrap();
        let mut wire = vec![22, version[0], version[1]];
        wire.extend_from_slice(&length.to_be_bytes());
        wire.extend_from_slice(payload);
        wire
    }

    fn tls13_client_hello() -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2_u16.to_be_bytes());
        body.extend_from_slice(&0x1301_u16.to_be_bytes());
        body.extend_from_slice(&[1, 0]);
        let extensions = [0, 43, 0, 5, 4, 3, 4, 3, 3];
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
        handshake_record([3, 1], &handshake(1, &body))
    }

    fn tls13_server_hello(cipher: u16) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x22; 32]);
        body.push(0);
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0);
        let extensions = [0, 43, 0, 2, 3, 4];
        body.extend_from_slice(&u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&extensions);
        handshake_record([3, 3], &handshake(2, &body))
    }

    #[test]
    fn application_record_boundary_crosses_chunks_and_rejects_invalid_records() {
        let first = tls_record(16);
        let second = tls_record(3);
        let wire = [first, second].concat();
        for split in 0..=wire.len() {
            let mut boundary = TlsApplicationBoundary::default();
            let first_complete = boundary.observe(&[&wire[..split]]);
            let complete = if split == wire.len() {
                first_complete
            } else {
                boundary.observe(&[&wire[split..]])
            };
            assert!(complete, "split at {split}");
        }
        assert!(!TlsApplicationBoundary::default().observe(&[]));
        assert!(!TlsApplicationBoundary::default().observe(&[&wire[..wire.len() - 1]]));
        assert!(!TlsApplicationBoundary::default().observe(&[&[23, 3, 3, 0, 0]]));
        assert!(!TlsApplicationBoundary::default().observe(&[&[22, 3, 3, 0, 1, 0]]));

        let oversized = (TLS_MAX_RECORD_PAYLOAD + 1).to_be_bytes();
        assert!(!TlsApplicationBoundary::default().observe(&[&[
            23,
            3,
            3,
            oversized[oversized.len() - 2],
            oversized[oversized.len() - 1],
        ]]));
    }

    #[test]
    fn empty_camouflage_uses_long_padding_and_keeps_framing() {
        let mut writer = writer(RawBypassCapability::Unavailable);
        let start = writer.start_batch(&[], &mut ZeroEntropy).unwrap();
        let (frames, effect) = complete_batch(&mut writer, start);
        assert_eq!(effect, EncoderEffect::ContinueFraming);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].len(), 16 + 5 + 900);
        assert_eq!(frames[0][16], VisionCommand::Continue as u8);
    }

    #[test]
    fn direct_is_last_block_only_and_requires_raw_capability() {
        let record = tls_record(16_000);
        let chunks = [&record[..9_000], &record[9_000..]];

        let mut direct_writer = classified_writer(RawBypassCapability::BufferedCopy);
        let start = direct_writer
            .start_batch(&chunks, &mut ZeroEntropy)
            .unwrap();
        let (frames, effect) = complete_batch(&mut direct_writer, start);
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0][16], VisionCommand::Continue as u8);
        assert_eq!(frames[1][0], VisionCommand::Direct as u8);
        assert_eq!(effect, EncoderEffect::SwitchToRawAfterWrite);
        assert_eq!(
            direct_writer
                .start_batch(&[b"raw"], &mut ZeroEntropy)
                .unwrap(),
            VisionWriteStart::Transparent
        );

        let mut framed_writer = classified_writer(RawBypassCapability::Unavailable);
        let start = framed_writer
            .start_batch(&chunks, &mut ZeroEntropy)
            .unwrap();
        let (frames, effect) = complete_batch(&mut framed_writer, start);
        assert_eq!(frames.last().unwrap()[0], VisionCommand::End as u8);
        assert_eq!(effect, EncoderEffect::FramingEnded);
    }

    #[test]
    fn direct_boundary_survives_a_record_split_across_batches() {
        let record = tls_record(128);
        let split = 37;
        let mut writer = classified_writer(RawBypassCapability::BufferedCopy);

        let first = writer
            .start_batch(&[&record[..split]], &mut ZeroEntropy)
            .unwrap();
        let (_, first_effect) = complete_batch(&mut writer, first);
        assert_eq!(first_effect, EncoderEffect::ContinueFraming);

        let second = writer
            .start_batch(&[&record[split..]], &mut ZeroEntropy)
            .unwrap();
        let (frames, second_effect) = complete_batch(&mut writer, second);
        assert_eq!(frames.last().unwrap()[0], VisionCommand::Direct as u8);
        assert_eq!(second_effect, EncoderEffect::SwitchToRawAfterWrite);
    }

    #[test]
    fn chunk_boundaries_do_not_change_blocks_or_consume_the_block_budget() {
        let limits = VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, 65_536, 32).unwrap();
        let payload = vec![0x5a; 257];
        let fragmented: Vec<&[u8]> = payload.chunks(1).collect();

        let (_, fragmented_client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut fragmented_writer = VisionWriter::uplink(
            *b"0123456789abcdef",
            fragmented_client,
            PaddingParameters::default(),
            limits,
            RawBypassCapability::Unavailable,
        );
        let fragmented_start = fragmented_writer
            .start_batch(&fragmented, &mut ZeroEntropy)
            .unwrap();
        let (fragmented_frames, fragmented_effect) =
            complete_batch(&mut fragmented_writer, fragmented_start);

        let (_, contiguous_client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut contiguous_writer = VisionWriter::uplink(
            *b"0123456789abcdef",
            contiguous_client,
            PaddingParameters::default(),
            limits,
            RawBypassCapability::Unavailable,
        );
        let contiguous_start = contiguous_writer
            .start_batch(&[&payload], &mut ZeroEntropy)
            .unwrap();
        let (contiguous_frames, contiguous_effect) =
            complete_batch(&mut contiguous_writer, contiguous_start);

        assert_eq!(fragmented_frames, contiguous_frames);
        assert_eq!(fragmented_effect, contiguous_effect);
    }

    #[test]
    fn legacy_client_record_version_does_not_poison_tls13_direct_boundary() {
        let mut writer = classified_writer(RawBypassCapability::BufferedCopy);
        let client_hello = tls13_client_hello();
        let hello_start = writer
            .start_batch(&[&client_hello], &mut ZeroEntropy)
            .unwrap();
        let (_, hello_effect) = complete_batch(&mut writer, hello_start);
        assert_eq!(hello_effect, EncoderEffect::ContinueFraming);

        let application = tls_record(128);
        let application_start = writer
            .start_batch(&[&application], &mut ZeroEntropy)
            .unwrap();
        let (_, application_effect) = complete_batch(&mut writer, application_start);
        assert_eq!(application_effect, EncoderEffect::SwitchToRawAfterWrite);
    }

    #[test]
    fn non_tls13_application_record_version_cannot_trigger_direct() {
        let mut writer = classified_writer(RawBypassCapability::BufferedCopy);
        let application = tls_record_with_version(128, 2);
        let start = writer
            .start_batch(&[&application], &mut ZeroEntropy)
            .unwrap();
        let (frames, effect) = complete_batch(&mut writer, start);

        assert_eq!(frames.last().unwrap()[16], VisionCommand::Continue as u8);
        assert_eq!(effect, EncoderEffect::ContinueFraming);
    }

    #[test]
    fn failed_entropy_does_not_commit_record_boundary_state() {
        let record = tls_record(128);
        let mut writer = classified_writer(RawBypassCapability::BufferedCopy);
        let mut entropy = FailOnceEntropy { failed: false };

        assert_eq!(
            writer.start_batch(&[&record[..37]], &mut entropy),
            Err(VisionWriterError::Entropy(PaddingError::Entropy(
                "injected entropy failure"
            )))
        );
        let retry = writer.start_batch(&[&record], &mut entropy).unwrap();
        let (_, effect) = complete_batch(&mut writer, retry);
        assert_eq!(effect, EncoderEffect::SwitchToRawAfterWrite);
    }

    #[test]
    fn logical_budget_ends_padding_without_chunk_count_semantics() {
        let limits = VisionWriterLimits::new(MAX_FRAME_BODY_LEN, 1, 10, 2).unwrap();
        let (_, client, _) = vision_tls_classifiers(TlsClassifierLimits::default());
        let mut writer = VisionWriter::uplink(
            *b"0123456789abcdef",
            client,
            PaddingParameters::default(),
            limits,
            RawBypassCapability::Unavailable,
        );
        let start = writer.start_batch(&[b"12345"], &mut ZeroEntropy).unwrap();
        let (_, effect) = complete_batch(&mut writer, start);
        assert_eq!(effect, EncoderEffect::ContinueFraming);
        let start = writer.start_batch(&[b"67890"], &mut ZeroEntropy).unwrap();
        let (_, effect) = complete_batch(&mut writer, start);
        assert_eq!(effect, EncoderEffect::FramingEnded);
    }

    #[test]
    fn pending_and_failed_operations_are_not_reusable() {
        let mut writer = writer(RawBypassCapability::Unavailable);
        let start = writer.start_batch(&[b"payload"], &mut ZeroEntropy).unwrap();
        let VisionWriteStart::Frame(frame) = start else {
            panic!("expected frame");
        };
        assert!(matches!(
            writer.start_batch(&[b"second"], &mut ZeroEntropy),
            Err(VisionWriterError::BatchPending(_))
        ));
        writer
            .fail_frame::<&'static str>(frame.operation())
            .unwrap();
        assert_eq!(
            writer.start_batch(&[b"second"], &mut ZeroEntropy),
            Err(VisionWriterError::Poisoned)
        );
    }

    #[test]
    fn outgoing_tls_classification_commits_only_after_a_full_frame_write() {
        let hello = tls13_client_hello();

        let (failed_summary, failed_classifier, _) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        let mut failed_writer = VisionWriter::uplink(
            *b"0123456789abcdef",
            failed_classifier,
            PaddingParameters::default(),
            VisionWriterLimits::default(),
            RawBypassCapability::Unavailable,
        );
        let start = failed_writer
            .start_batch(&[&hello], &mut ZeroEntropy)
            .unwrap();
        let VisionWriteStart::Frame(frame) = start else {
            panic!("expected frame");
        };
        assert_eq!(failed_summary.client_hello(), ClientHelloState::Searching);
        failed_writer
            .fail_frame::<&'static str>(frame.operation())
            .unwrap();
        assert_eq!(failed_summary.client_hello(), ClientHelloState::Searching);

        let (committed_summary, committed_classifier, _) =
            vision_tls_classifiers(TlsClassifierLimits::default());
        let mut committed_writer = VisionWriter::uplink(
            *b"0123456789abcdef",
            committed_classifier,
            PaddingParameters::default(),
            VisionWriterLimits::default(),
            RawBypassCapability::Unavailable,
        );
        let start = committed_writer
            .start_batch(&[&hello], &mut ZeroEntropy)
            .unwrap();
        assert_eq!(
            committed_summary.client_hello(),
            ClientHelloState::Searching
        );
        complete_batch(&mut committed_writer, start);
        assert_eq!(committed_summary.client_hello(), ClientHelloState::Observed);
    }

    #[test]
    fn writer_debug_redacts_pending_plaintext_and_encoded_frame() {
        let payload = b"writer-private-payload";
        let payload_debug = format!("{payload:?}");
        let mut writer = writer(RawBypassCapability::Unavailable);
        let start = writer.start_batch(&[payload], &mut ZeroEntropy).unwrap();

        assert!(!format!("{writer:?}").contains(&payload_debug));
        assert!(!format!("{start:?}").contains(&payload_debug));
    }
}

#[cfg(test)]
mod activation_tests;
