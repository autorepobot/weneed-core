// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;

pub const USER_ID_LEN: usize = 16;
pub const FRAME_HEADER_LEN: usize = 5;
pub const MAX_FRAME_BODY_LEN: usize = 8_171;
const INITIAL_PROBE_LEN: usize = USER_ID_LEN + FRAME_HEADER_LEN;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum VisionCommand {
    Continue = 0,
    End = 1,
    Direct = 2,
}

impl TryFrom<u8> for VisionCommand {
    type Error = DecoderError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Continue),
            1 => Ok(Self::End),
            2 => Ok(Self::Direct),
            other => Err(DecoderError::UnknownCommand(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct VisionOperationId(u64);

impl VisionOperationId {
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Eq, PartialEq)]
pub struct PreparedFrame {
    operation: VisionOperationId,
    command: VisionCommand,
    content_range: std::ops::Range<usize>,
    bytes: Vec<u8>,
}

impl fmt::Debug for PreparedFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedFrame")
            .field("operation", &self.operation)
            .field("command", &self.command)
            .field("content_range", &self.content_range)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

impl PreparedFrame {
    #[must_use]
    pub const fn operation(&self) -> VisionOperationId {
        self.operation
    }

    #[must_use]
    pub const fn command(&self) -> VisionCommand {
        self.command
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The application bytes inside this prepared frame, excluding the user
    /// ID, command/length header and padding. Partial successful IO can map
    /// its accepted range without parsing the wire or publishing a frame.
    #[must_use]
    pub fn content_range(&self) -> std::ops::Range<usize> {
        self.content_range.clone()
    }

    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncoderEffect {
    ContinueFraming,
    FramingEnded,
    SwitchToRawAfterWrite,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EncoderMode {
    Framed,
    Pending {
        operation: VisionOperationId,
        command: VisionCommand,
    },
    Transparent,
    Poisoned,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EncoderError {
    BodyTooLarge {
        content: usize,
        padding: usize,
    },
    WritePending(VisionOperationId),
    StaleOperation {
        expected: VisionOperationId,
        actual: VisionOperationId,
    },
    NoWritePending(VisionOperationId),
    FramingFinished,
    Poisoned,
    OperationIdExhausted,
}

impl fmt::Display for EncoderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BodyTooLarge { content, padding } => write!(
                formatter,
                "Vision frame body is too large: content={content}, padding={padding}"
            ),
            Self::WritePending(operation) => {
                write!(
                    formatter,
                    "Vision operation {} is still pending",
                    operation.get()
                )
            }
            Self::StaleOperation { expected, actual } => write!(
                formatter,
                "stale Vision operation {}, expected {}",
                actual.get(),
                expected.get()
            ),
            Self::NoWritePending(operation) => write!(
                formatter,
                "Vision operation {} completed without a pending write",
                operation.get()
            ),
            Self::FramingFinished => formatter.write_str("Vision framing has already finished"),
            Self::Poisoned => formatter.write_str("Vision encoder is poisoned"),
            Self::OperationIdExhausted => formatter.write_str("Vision operation ID exhausted"),
        }
    }
}

impl std::error::Error for EncoderError {}

pub struct FrameEncoder {
    user_id: [u8; USER_ID_LEN],
    first_frame: bool,
    mode: EncoderMode,
    next_operation: u64,
}

impl fmt::Debug for FrameEncoder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FrameEncoder")
            .field("user_id", &"[redacted]")
            .field("first_frame", &self.first_frame)
            .field("mode", &self.mode)
            .field("next_operation", &self.next_operation)
            .finish()
    }
}

impl FrameEncoder {
    #[must_use]
    pub const fn new(user_id: [u8; USER_ID_LEN]) -> Self {
        Self {
            user_id,
            first_frame: true,
            mode: EncoderMode::Framed,
            next_operation: 1,
        }
    }

    /// Prepares one complete Vision block without advancing the wire state.
    ///
    /// # Errors
    ///
    /// Returns an error when a block exceeds the compatible bound, another
    /// write is pending, framing has ended, or this encoder is poisoned.
    pub fn prepare(
        &mut self,
        content: &[u8],
        padding_length: usize,
        command: VisionCommand,
    ) -> Result<PreparedFrame, EncoderError> {
        match self.mode {
            EncoderMode::Framed => {}
            EncoderMode::Pending { operation, .. } => {
                return Err(EncoderError::WritePending(operation));
            }
            EncoderMode::Transparent => return Err(EncoderError::FramingFinished),
            EncoderMode::Poisoned => return Err(EncoderError::Poisoned),
        }

        let body_length = content
            .len()
            .checked_add(padding_length)
            .filter(|length| *length <= MAX_FRAME_BODY_LEN)
            .ok_or(EncoderError::BodyTooLarge {
                content: content.len(),
                padding: padding_length,
            })?;
        let content_length =
            u16::try_from(content.len()).map_err(|_| EncoderError::BodyTooLarge {
                content: content.len(),
                padding: padding_length,
            })?;
        let padding_length_u16 =
            u16::try_from(padding_length).map_err(|_| EncoderError::BodyTooLarge {
                content: content.len(),
                padding: padding_length,
            })?;
        let operation = VisionOperationId(self.next_operation);
        let next_operation = self
            .next_operation
            .checked_add(1)
            .ok_or(EncoderError::OperationIdExhausted)?;

        let prefix_length = usize::from(self.first_frame) * USER_ID_LEN;
        let mut bytes = Vec::with_capacity(prefix_length + FRAME_HEADER_LEN + body_length);
        if self.first_frame {
            bytes.extend_from_slice(&self.user_id);
        }
        bytes.push(command as u8);
        bytes.extend_from_slice(&content_length.to_be_bytes());
        bytes.extend_from_slice(&padding_length_u16.to_be_bytes());
        bytes.extend_from_slice(content);
        bytes.resize(bytes.len() + padding_length, 0);

        self.next_operation = next_operation;
        self.mode = EncoderMode::Pending { operation, command };
        Ok(PreparedFrame {
            operation,
            command,
            content_range: prefix_length + FRAME_HEADER_LEN..prefix_length + FRAME_HEADER_LEN + content.len(),
            bytes,
        })
    }

    /// Commits a prepared block after the adapter has written every byte.
    ///
    /// # Errors
    ///
    /// Returns an error for a stale operation, when no write is pending, or
    /// when this encoder has already been poisoned.
    pub fn complete_write(
        &mut self,
        operation: VisionOperationId,
    ) -> Result<EncoderEffect, EncoderError> {
        let EncoderMode::Pending {
            operation: expected,
            command,
        } = self.mode
        else {
            return match self.mode {
                EncoderMode::Framed | EncoderMode::Transparent => {
                    Err(EncoderError::NoWritePending(operation))
                }
                EncoderMode::Poisoned => Err(EncoderError::Poisoned),
                EncoderMode::Pending { .. } => unreachable!(),
            };
        };
        if operation != expected {
            return Err(EncoderError::StaleOperation {
                expected,
                actual: operation,
            });
        }

        self.first_frame = false;
        let effect = match command {
            VisionCommand::Continue => {
                self.mode = EncoderMode::Framed;
                EncoderEffect::ContinueFraming
            }
            VisionCommand::End => {
                self.mode = EncoderMode::Transparent;
                EncoderEffect::FramingEnded
            }
            VisionCommand::Direct => {
                self.mode = EncoderMode::Transparent;
                EncoderEffect::SwitchToRawAfterWrite
            }
        };
        Ok(effect)
    }

    /// Marks a prepared write as ambiguous or failed and poisons the encoder.
    ///
    /// # Errors
    ///
    /// Returns an error when the operation is stale, no write is pending, or
    /// the encoder was already poisoned.
    pub fn fail_write(&mut self, operation: VisionOperationId) -> Result<(), EncoderError> {
        let EncoderMode::Pending {
            operation: expected,
            ..
        } = self.mode
        else {
            return match self.mode {
                EncoderMode::Poisoned => Err(EncoderError::Poisoned),
                _ => Err(EncoderError::NoWritePending(operation)),
            };
        };
        if operation != expected {
            return Err(EncoderError::StaleOperation {
                expected,
                actual: operation,
            });
        }
        self.mode = EncoderMode::Poisoned;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecoderEffect {
    LegacyPassThrough,
    FramingEnded,
    SwitchToRawAfterDelivery,
}

#[derive(Default, Eq, PartialEq)]
pub struct DecoderOutput {
    pub content: Vec<u8>,
    pub effect: Option<DecoderEffect>,
}

impl fmt::Debug for DecoderOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DecoderOutput")
            .field("content_len", &self.content.len())
            .field("effect", &self.effect)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecoderError {
    UnknownCommand(u8),
    MarkerMismatch,
    BodyTooLarge { content: usize, padding: usize },
    TruncatedHeader,
    TruncatedBody { content: usize, padding: usize },
    DirectBarrierPending,
    DirectBarrierNotPending,
    Finished,
    InvalidState,
    Poisoned,
}

impl fmt::Display for DecoderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCommand(command) => {
                write!(formatter, "unknown Vision command {command}")
            }
            Self::MarkerMismatch => formatter.write_str("Vision sync marker mismatch"),
            Self::BodyTooLarge { content, padding } => write!(
                formatter,
                "Vision frame body is too large: content={content}, padding={padding}"
            ),
            Self::TruncatedHeader => formatter.write_str("truncated Vision frame header"),
            Self::TruncatedBody { content, padding } => write!(
                formatter,
                "truncated Vision frame body: content={content}, padding={padding}"
            ),
            Self::DirectBarrierPending => {
                formatter.write_str("Vision Direct delivery barrier is pending")
            }
            Self::DirectBarrierNotPending => {
                formatter.write_str("Vision Direct delivery barrier is not pending")
            }
            Self::Finished => formatter.write_str("Vision decoder is finished"),
            Self::InvalidState => formatter.write_str("invalid internal Vision decoder state"),
            Self::Poisoned => formatter.write_str("Vision decoder is poisoned"),
        }
    }
}

impl std::error::Error for DecoderError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DecoderMode {
    Probe,
    Header,
    Body,
    Transparent,
    DirectPending,
    Finished,
    Poisoned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DecodeProgress {
    Continue,
    NeedInput,
    Return,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CurrentFrame {
    command: VisionCommand,
    content_remaining: usize,
    padding_remaining: usize,
}

pub struct VisionFrameDecoder {
    user_id: [u8; USER_ID_LEN],
    strict_marker_check: bool,
    mode: DecoderMode,
    probe: Vec<u8>,
    header: [u8; FRAME_HEADER_LEN],
    header_length: usize,
    current: Option<CurrentFrame>,
    completed_frame: bool,
    #[cfg(feature = "experimental-observation")]
    observation: Option<crate::observation::DecoderObservation>,
}

impl fmt::Debug for VisionFrameDecoder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = formatter.debug_struct("VisionFrameDecoder");
        debug
            .field("user_id", &"[redacted]")
            .field("strict_marker_check", &self.strict_marker_check)
            .field("mode", &self.mode)
            .field("probe_len", &self.probe.len())
            .field(
                "header",
                &format_args!("[redacted; {} bytes]", self.header.len()),
            )
            .field("header_length", &self.header_length)
            .field("current", &self.current)
            .field("completed_frame", &self.completed_frame);
        #[cfg(feature = "experimental-observation")]
        debug.field("observation", &self.observation.is_some());
        debug.finish()
    }
}

impl VisionFrameDecoder {
    #[must_use]
    pub fn new(user_id: [u8; USER_ID_LEN]) -> Self {
        Self {
            user_id,
            strict_marker_check: false,
            mode: DecoderMode::Probe,
            probe: Vec::with_capacity(INITIAL_PROBE_LEN),
            header: [0; FRAME_HEADER_LEN],
            header_length: 0,
            current: None,
            completed_frame: false,
            #[cfg(feature = "experimental-observation")]
            observation: None,
        }
    }

    #[must_use]
    pub const fn with_strict_marker_check(mut self, strict: bool) -> Self {
        self.strict_marker_check = strict;
        self
    }

    /// Attach metadata collection before any bytes are supplied. No collector
    /// exists unless the experiment owner explicitly supplies this session.
    #[cfg(feature = "experimental-observation")]
    #[must_use]
    pub fn enable_observation(&mut self, session: crate::VisionObservationSession) -> bool {
        if self.mode != DecoderMode::Probe || !self.probe.is_empty() || self.observation.is_some() {
            return false;
        }
        self.observation = Some(crate::observation::DecoderObservation::new(session));
        true
    }

    /// Observe a real adapter delivery after it copies decoded bytes. This
    /// never confirms Direct, drains data, or changes a decoding decision.
    #[cfg(feature = "experimental-observation")]
    pub fn observe_read_delivery(&mut self, content: &[u8]) {
        if let Some(observation) = &mut self.observation {
            observation.delivery(content);
        }
    }

    /// Consumes a transport fragment and returns decoded content plus any
    /// transition barrier reached by that fragment.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or over-sized framing, input supplied
    /// before a Direct barrier is confirmed, or a previously poisoned state.
    pub fn push(&mut self, input: &[u8]) -> Result<DecoderOutput, DecoderError> {
        let result = self.push_input(input);
        #[cfg(feature = "experimental-observation")]
        if let Some(observation) = &mut self.observation {
            observation.returned(result.as_ref().ok().map(|output| output.content.len()));
        }
        result
    }

    fn push_input(&mut self, input: &[u8]) -> Result<DecoderOutput, DecoderError> {
        match self.mode {
            DecoderMode::DirectPending => return Err(DecoderError::DirectBarrierPending),
            DecoderMode::Finished => return Err(DecoderError::Finished),
            DecoderMode::Poisoned => return Err(DecoderError::Poisoned),
            DecoderMode::Transparent => {
                return Ok(DecoderOutput {
                    content: input.to_vec(),
                    effect: None,
                });
            }
            DecoderMode::Probe | DecoderMode::Header | DecoderMode::Body => {}
        }

        #[cfg(feature = "experimental-observation")]
        if let Some(observation) = &mut self.observation {
            observation.input(input.len());
        }

        let mut output = DecoderOutput::default();
        let mut cursor = 0;
        while cursor < input.len() || self.block_is_empty() {
            let progress = match self.mode {
                DecoderMode::Probe => self.consume_probe(input, &mut cursor, &mut output)?,
                DecoderMode::Header => self.consume_header(input, &mut cursor)?,
                DecoderMode::Body => self.consume_body(input, &mut cursor, &mut output)?,
                DecoderMode::Transparent => {
                    if let Some(tail) = input.get(cursor..) {
                        output.content.extend_from_slice(tail);
                    }
                    DecodeProgress::Return
                }
                DecoderMode::DirectPending => return Err(DecoderError::DirectBarrierPending),
                DecoderMode::Finished => return Err(DecoderError::Finished),
                DecoderMode::Poisoned => return Err(DecoderError::Poisoned),
            };
            match progress {
                DecodeProgress::Continue => {}
                DecodeProgress::NeedInput => break,
                DecodeProgress::Return => return Ok(output),
            }

            if cursor == input.len() && !self.block_is_empty() {
                break;
            }
        }
        Ok(output)
    }

    /// Finishes the current input stream.
    ///
    /// A partially matching initial UUID is emitted as legacy payload. Once a
    /// complete UUID has established framed mode, an incomplete header or body
    /// is terminal.
    ///
    /// # Errors
    ///
    /// Returns an error for truncated framing, an unconfirmed Direct barrier,
    /// or a previously poisoned decoder.
    pub fn finish(&mut self) -> Result<DecoderOutput, DecoderError> {
        match self.mode {
            DecoderMode::Probe => {
                if self.strict_marker_check {
                    return self.poison(DecoderError::MarkerMismatch);
                }
                let content = std::mem::take(&mut self.probe);
                self.mode = DecoderMode::Finished;
                Ok(DecoderOutput {
                    content,
                    effect: Some(DecoderEffect::LegacyPassThrough),
                })
            }
            DecoderMode::Header if self.header_length == 0 && self.completed_frame => {
                self.mode = DecoderMode::Finished;
                Ok(DecoderOutput::default())
            }
            DecoderMode::Header => self.poison(DecoderError::TruncatedHeader),
            DecoderMode::Body => {
                let Some(current) = self.current else {
                    return self.poison(DecoderError::InvalidState);
                };
                self.poison(DecoderError::TruncatedBody {
                    content: current.content_remaining,
                    padding: current.padding_remaining,
                })
            }
            DecoderMode::Transparent => {
                self.mode = DecoderMode::Finished;
                Ok(DecoderOutput::default())
            }
            DecoderMode::DirectPending => Err(DecoderError::DirectBarrierPending),
            DecoderMode::Finished => Err(DecoderError::Finished),
            DecoderMode::Poisoned => Err(DecoderError::Poisoned),
        }
    }

    /// Confirms that all Direct-frame output and transport pre-read bytes have
    /// crossed the adapter's delivery barrier.
    ///
    /// # Errors
    ///
    /// Returns an error unless a Direct transition is currently pending.
    pub fn confirm_direct_barrier(&mut self) -> Result<(), DecoderError> {
        if self.mode != DecoderMode::DirectPending {
            return match self.mode {
                DecoderMode::Poisoned => Err(DecoderError::Poisoned),
                DecoderMode::Finished => Err(DecoderError::Finished),
                _ => Err(DecoderError::DirectBarrierNotPending),
            };
        }
        self.mode = DecoderMode::Transparent;
        Ok(())
    }

    fn consume_probe(
        &mut self,
        input: &[u8],
        cursor: &mut usize,
        output: &mut DecoderOutput,
    ) -> Result<DecodeProgress, DecoderError> {
        while let Some(&byte) = (self.probe.len() < INITIAL_PROBE_LEN)
            .then(|| input.get(*cursor))
            .flatten()
        {
            *cursor += 1;
            self.probe.push(byte);
            let position = self.probe.len() - 1;
            if self.user_id.get(position).is_some_and(|&expected| byte != expected) {
                if self.strict_marker_check {
                    return self.poison(DecoderError::MarkerMismatch);
                }
                #[cfg(feature = "experimental-observation")]
                if let Some(observation) = &mut self.observation {
                    observation.legacy();
                }
                output.content.extend_from_slice(&self.probe);
                if let Some(tail) = input.get(*cursor..) {
                    output.content.extend_from_slice(tail);
                }
                output.effect = Some(DecoderEffect::LegacyPassThrough);
                self.probe.clear();
                self.mode = DecoderMode::Transparent;
                return Ok(DecodeProgress::Return);
            }
        }
        if self.probe.len() < INITIAL_PROBE_LEN {
            Ok(DecodeProgress::NeedInput)
        } else {
            let Some(header_bytes) = self.probe.get(USER_ID_LEN..INITIAL_PROBE_LEN) else {
                return self.poison(DecoderError::InvalidState);
            };
            self.header.copy_from_slice(header_bytes);
            self.probe.clear();
            self.header_length = FRAME_HEADER_LEN;
            if let Err(error) = self.begin_frame() {
                self.mode = DecoderMode::Poisoned;
                return Err(error);
            }
            Ok(DecodeProgress::Continue)
        }
    }

    fn consume_header(
        &mut self,
        input: &[u8],
        cursor: &mut usize,
    ) -> Result<DecodeProgress, DecoderError> {
        let needed = FRAME_HEADER_LEN - self.header_length;
        let available = input.len() - *cursor;
        let take = needed.min(available);
        let (Some(dst), Some(src)) = (
            self.header.get_mut(self.header_length..self.header_length + take),
            input.get(*cursor..*cursor + take),
        ) else {
            return self.poison(DecoderError::InvalidState);
        };
        dst.copy_from_slice(src);
        self.header_length += take;
        *cursor += take;
        if self.header_length < FRAME_HEADER_LEN {
            return Ok(DecodeProgress::NeedInput);
        }
        if let Err(error) = self.begin_frame() {
            self.mode = DecoderMode::Poisoned;
            return Err(error);
        }
        Ok(DecodeProgress::Continue)
    }

    fn consume_body(
        &mut self,
        input: &[u8],
        cursor: &mut usize,
        output: &mut DecoderOutput,
    ) -> Result<DecodeProgress, DecoderError> {
        let Some(current) = self.current.as_mut() else {
            return self.poison(DecoderError::InvalidState);
        };
        let content_take = current.content_remaining.min(input.len() - *cursor);
        let Some(chunk) = input.get(*cursor..*cursor + content_take) else {
            return self.poison(DecoderError::InvalidState);
        };
        output.content.extend_from_slice(chunk);
        #[cfg(feature = "experimental-observation")]
        if let Some(observation) = &mut self.observation {
            observation.content(chunk);
        }
        current.content_remaining -= content_take;
        *cursor += content_take;

        if current.content_remaining == 0 {
            let padding_take = current.padding_remaining.min(input.len() - *cursor);
            current.padding_remaining -= padding_take;
            *cursor += padding_take;
        }
        if current.content_remaining != 0 || current.padding_remaining != 0 {
            return Ok(DecodeProgress::NeedInput);
        }

        let command = current.command;
        self.current = None;
        self.completed_frame = true;
        #[cfg(feature = "experimental-observation")]
        if let Some(observation) = &mut self.observation {
            observation.complete_frame();
        }
        match command {
            VisionCommand::Continue => {
                self.header_length = 0;
                self.mode = DecoderMode::Header;
                Ok(DecodeProgress::Continue)
            }
            VisionCommand::End => {
                if let Some(tail) = input.get(*cursor..) {
                    output.content.extend_from_slice(tail);
                }
                output.effect = Some(DecoderEffect::FramingEnded);
                self.mode = DecoderMode::Transparent;
                Ok(DecodeProgress::Return)
            }
            VisionCommand::Direct => {
                if let Some(tail) = input.get(*cursor..) {
                    output.content.extend_from_slice(tail);
                }
                output.effect = Some(DecoderEffect::SwitchToRawAfterDelivery);
                self.mode = DecoderMode::DirectPending;
                Ok(DecodeProgress::Return)
            }
        }
    }

    fn begin_frame(&mut self) -> Result<(), DecoderError> {
        let command = VisionCommand::try_from(self.header[0])?;
        let content = usize::from(u16::from_be_bytes([self.header[1], self.header[2]]));
        let padding = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
        let Some(body_length) = content.checked_add(padding) else {
            return Err(DecoderError::BodyTooLarge { content, padding });
        };
        if body_length > MAX_FRAME_BODY_LEN {
            return Err(DecoderError::BodyTooLarge { content, padding });
        }
        self.current = Some(CurrentFrame {
            command,
            content_remaining: content,
            padding_remaining: padding,
        });
        #[cfg(feature = "experimental-observation")]
        if let Some(observation) = &mut self.observation {
            observation.begin_frame(command, content);
        }
        self.header_length = 0;
        self.mode = DecoderMode::Body;
        Ok(())
    }

    fn block_is_empty(&self) -> bool {
        self.mode == DecoderMode::Body
            && self
                .current
                .is_some_and(|frame| frame.content_remaining == 0 && frame.padding_remaining == 0)
    }

    fn poison<T>(&mut self, error: DecoderError) -> Result<T, DecoderError> {
        self.mode = DecoderMode::Poisoned;
        Err(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: [u8; USER_ID_LEN] = *b"0123456789abcdef";

    fn committed_frame(
        encoder: &mut FrameEncoder,
        content: &[u8],
        padding: usize,
        command: VisionCommand,
    ) -> (Vec<u8>, EncoderEffect) {
        let prepared = encoder.prepare(content, padding, command).unwrap();
        let operation = prepared.operation();
        let bytes = prepared.into_bytes();
        let effect = encoder.complete_write(operation).unwrap();
        (bytes, effect)
    }

    #[test]
    fn first_frame_has_uuid_and_later_frame_does_not() {
        let mut encoder = FrameEncoder::new(USER);
        let (first, effect) = committed_frame(&mut encoder, b"abc", 2, VisionCommand::Continue);
        assert_eq!(effect, EncoderEffect::ContinueFraming);
        assert_eq!(&first[..USER_ID_LEN], &USER);
        assert_eq!(&first[USER_ID_LEN..USER_ID_LEN + 5], &[0, 0, 3, 0, 2]);
        assert_eq!(&first[USER_ID_LEN + 5..], b"abc\0\0");

        let (second, effect) = committed_frame(&mut encoder, b"z", 0, VisionCommand::End);
        assert_eq!(effect, EncoderEffect::FramingEnded);
        assert_eq!(second, b"\x01\0\x01\0\0z");
        assert_eq!(
            encoder.prepare(b"later", 0, VisionCommand::Continue),
            Err(EncoderError::FramingFinished)
        );
    }

    #[test]
    fn direct_effect_is_exposed_only_after_write_completion() {
        let mut encoder = FrameEncoder::new(USER);
        let prepared = encoder.prepare(b"tls", 0, VisionCommand::Direct).unwrap();
        assert_eq!(
            encoder.prepare(b"later", 0, VisionCommand::Continue),
            Err(EncoderError::WritePending(prepared.operation()))
        );
        assert_eq!(
            encoder.complete_write(prepared.operation()).unwrap(),
            EncoderEffect::SwitchToRawAfterWrite
        );
    }

    #[test]
    fn failed_or_stale_writes_cannot_advance_state() {
        let mut encoder = FrameEncoder::new(USER);
        let prepared = encoder.prepare(b"one", 0, VisionCommand::Continue).unwrap();
        let stale = VisionOperationId(prepared.operation().get() + 1);
        assert!(matches!(
            encoder.complete_write(stale),
            Err(EncoderError::StaleOperation { .. })
        ));
        encoder.fail_write(prepared.operation()).unwrap();
        assert_eq!(
            encoder.prepare(b"two", 0, VisionCommand::Continue),
            Err(EncoderError::Poisoned)
        );
    }

    #[test]
    fn frame_body_bound_is_exact() {
        let mut encoder = FrameEncoder::new(USER);
        let maximum = vec![0x5a; MAX_FRAME_BODY_LEN];
        let prepared = encoder
            .prepare(&maximum, 0, VisionCommand::Continue)
            .unwrap();
        assert_eq!(
            prepared.bytes().len(),
            USER_ID_LEN + FRAME_HEADER_LEN + maximum.len()
        );

        let mut encoder = FrameEncoder::new(USER);
        assert_eq!(
            encoder.prepare(&maximum, 1, VisionCommand::Continue),
            Err(EncoderError::BodyTooLarge {
                content: MAX_FRAME_BODY_LEN,
                padding: 1,
            })
        );
    }

    #[test]
    fn decoder_handles_every_byte_boundary() {
        let mut encoder = FrameEncoder::new(USER);
        let (first, _) = committed_frame(&mut encoder, b"first", 3, VisionCommand::Continue);
        let (second, _) = committed_frame(&mut encoder, b"second", 2, VisionCommand::End);
        let wire = [first, second, b"raw".to_vec()].concat();

        for chunk_size in 1..=wire.len() {
            let mut decoder = VisionFrameDecoder::new(USER);
            let mut content = Vec::new();
            let mut effects = Vec::new();
            for chunk in wire.chunks(chunk_size) {
                let output = decoder.push(chunk).unwrap();
                content.extend_from_slice(&output.content);
                effects.extend(output.effect);
            }
            assert_eq!(content, b"firstsecondraw");
            assert_eq!(effects, [DecoderEffect::FramingEnded]);
        }
    }

    #[test]
    fn prefix_mismatch_is_lossless_at_every_position() {
        for mismatch in 0..USER_ID_LEN {
            let mut wire = USER.to_vec();
            wire[mismatch] ^= 0xff;
            wire.extend_from_slice(b"legacy");
            let mut decoder = VisionFrameDecoder::new(USER);
            let mut payload = Vec::new();
            let mut effects = Vec::new();
            for byte in &wire {
                let output = decoder.push(std::slice::from_ref(byte)).unwrap();
                payload.extend_from_slice(&output.content);
                effects.extend(output.effect);
            }
            assert_eq!(payload, wire);
            assert_eq!(effects, [DecoderEffect::LegacyPassThrough]);
        }
    }

    #[test]
    fn incomplete_matching_probe_becomes_legacy_at_eof() {
        for suffix in [b"".as_slice(), &[VisionCommand::Continue as u8, 0, 3]] {
            let wire = [USER.as_slice(), suffix].concat();
            let mut decoder = VisionFrameDecoder::new(USER);
            assert_eq!(decoder.push(&wire).unwrap(), DecoderOutput::default());
            assert_eq!(
                decoder.finish().unwrap(),
                DecoderOutput {
                    content: wire,
                    effect: Some(DecoderEffect::LegacyPassThrough),
                }
            );
        }
    }

    #[test]
    fn eof_between_complete_continue_frames_is_clean() {
        let mut encoder = FrameEncoder::new(USER);
        let (wire, _) = committed_frame(&mut encoder, b"payload", 2, VisionCommand::Continue);
        let mut decoder = VisionFrameDecoder::new(USER);

        assert_eq!(decoder.push(&wire).unwrap().content, b"payload");
        assert_eq!(decoder.finish().unwrap(), DecoderOutput::default());
        assert_eq!(decoder.push(b"late"), Err(DecoderError::Finished));
        assert_eq!(decoder.finish(), Err(DecoderError::Finished));
        assert_eq!(
            decoder.confirm_direct_barrier(),
            Err(DecoderError::Finished)
        );
    }

    #[test]
    fn legacy_and_ended_streams_are_terminal_after_finish() {
        let mut legacy = VisionFrameDecoder::new(USER);
        assert_eq!(
            legacy.push(b"legacy").unwrap(),
            DecoderOutput {
                content: b"legacy".to_vec(),
                effect: Some(DecoderEffect::LegacyPassThrough),
            }
        );
        assert_eq!(legacy.finish().unwrap(), DecoderOutput::default());
        assert_eq!(legacy.push(b"late"), Err(DecoderError::Finished));

        let mut encoder = FrameEncoder::new(USER);
        let (wire, _) = committed_frame(&mut encoder, b"payload", 0, VisionCommand::End);
        let mut ended = VisionFrameDecoder::new(USER);
        assert_eq!(ended.push(&wire).unwrap().content, b"payload");
        assert_eq!(ended.finish().unwrap(), DecoderOutput::default());
        assert_eq!(ended.push(b"late"), Err(DecoderError::Finished));
    }

    #[test]
    fn eof_after_a_partial_following_header_remains_truncated() {
        let mut encoder = FrameEncoder::new(USER);
        let (mut wire, _) = committed_frame(&mut encoder, b"payload", 0, VisionCommand::Continue);
        wire.extend_from_slice(&[VisionCommand::End as u8, 0]);
        let mut decoder = VisionFrameDecoder::new(USER);

        assert_eq!(decoder.push(&wire).unwrap().content, b"payload");
        assert_eq!(decoder.finish(), Err(DecoderError::TruncatedHeader));
        assert_eq!(decoder.finish(), Err(DecoderError::Poisoned));
    }

    #[test]
    fn direct_requires_explicit_delivery_barrier() {
        let mut encoder = FrameEncoder::new(USER);
        let (mut wire, _) = committed_frame(&mut encoder, b"payload", 0, VisionCommand::Direct);
        wire.extend_from_slice(b"tail");
        let mut decoder = VisionFrameDecoder::new(USER);
        let output = decoder.push(&wire).unwrap();
        assert_eq!(output.content, b"payloadtail");
        assert_eq!(output.effect, Some(DecoderEffect::SwitchToRawAfterDelivery));
        assert_eq!(
            decoder.push(b"early"),
            Err(DecoderError::DirectBarrierPending)
        );
        decoder.confirm_direct_barrier().unwrap();
        assert_eq!(decoder.push(b"raw").unwrap().content, b"raw");
    }

    #[test]
    fn malformed_header_poisoning_is_sticky() {
        let mut unknown = [0_u8; USER_ID_LEN + FRAME_HEADER_LEN];
        unknown[..USER_ID_LEN].copy_from_slice(&USER);
        unknown[USER_ID_LEN] = 9;
        let mut decoder = VisionFrameDecoder::new(USER);
        assert_eq!(decoder.push(&unknown), Err(DecoderError::UnknownCommand(9)));
        assert_eq!(decoder.push(b"later"), Err(DecoderError::Poisoned));

        let mut oversized = [0_u8; USER_ID_LEN + FRAME_HEADER_LEN];
        oversized[..USER_ID_LEN].copy_from_slice(&USER);
        oversized[USER_ID_LEN + 1..USER_ID_LEN + 3].copy_from_slice(&8171_u16.to_be_bytes());
        oversized[USER_ID_LEN + 3..].copy_from_slice(&1_u16.to_be_bytes());
        let mut decoder = VisionFrameDecoder::new(USER);
        assert_eq!(
            decoder.push(&oversized),
            Err(DecoderError::BodyTooLarge {
                content: 8171,
                padding: 1,
            })
        );
        assert_eq!(decoder.finish(), Err(DecoderError::Poisoned));
    }

    #[test]
    fn truncated_header_and_body_are_terminal() {
        let mut encoder = FrameEncoder::new(USER);
        let (mut wire, _) = committed_frame(&mut encoder, b"payload", 0, VisionCommand::Continue);
        wire.extend_from_slice(&[VisionCommand::Continue as u8, 0]);
        let mut decoder = VisionFrameDecoder::new(USER);
        assert_eq!(decoder.push(&wire).unwrap().content, b"payload");
        assert_eq!(decoder.finish(), Err(DecoderError::TruncatedHeader));

        let mut encoder = FrameEncoder::new(USER);
        let prepared = encoder
            .prepare(b"payload", 4, VisionCommand::Continue)
            .unwrap();
        let truncated = &prepared.bytes()[..prepared.bytes().len() - 2];
        let mut decoder = VisionFrameDecoder::new(USER);
        decoder.push(truncated).unwrap();
        assert_eq!(
            decoder.finish(),
            Err(DecoderError::TruncatedBody {
                content: 0,
                padding: 2,
            })
        );
    }

    #[test]
    fn debug_output_redacts_credentials_and_payload_bytes() {
        let payload = b"vision-private-payload";
        let mut encoder = FrameEncoder::new(USER);
        let prepared = encoder
            .prepare(payload, 0, VisionCommand::Continue)
            .unwrap();
        let credential_debug = format!("{USER:?}");
        let payload_debug = format!("{payload:?}");

        let encoder_debug = format!("{encoder:?}");
        let prepared_debug = format!("{prepared:?}");
        assert!(encoder_debug.contains("[redacted]"));
        assert!(!encoder_debug.contains(&credential_debug));
        assert!(!prepared_debug.contains(&credential_debug));
        assert!(!prepared_debug.contains(&payload_debug));

        let mut decoder = VisionFrameDecoder::new(USER);
        assert_eq!(decoder.push(&USER[..8]).unwrap(), DecoderOutput::default());
        let decoder_debug = format!("{decoder:?}");
        assert!(decoder_debug.contains("[redacted]"));
        assert!(!decoder_debug.contains(&credential_debug));

        let output = DecoderOutput {
            content: payload.to_vec(),
            effect: None,
        };
        assert!(!format!("{output:?}").contains(&payload_debug));
    }

    #[test]
    fn prepared_content_range_excludes_first_prefix_headers_and_padding() {
        let mut encoder = FrameEncoder::new(USER);
        let first = encoder.prepare(b"first-content", 7, VisionCommand::Continue).unwrap();
        assert_eq!(first.content_range(), USER_ID_LEN + FRAME_HEADER_LEN..USER_ID_LEN + FRAME_HEADER_LEN + 13);
        assert_eq!(&first.bytes()[first.content_range()], b"first-content");
        encoder.complete_write(first.operation()).unwrap();
        let second = encoder.prepare(b"next", 4, VisionCommand::Continue).unwrap();
        assert_eq!(second.content_range(), FRAME_HEADER_LEN..FRAME_HEADER_LEN + 4);
        assert_eq!(&second.bytes()[second.content_range()], b"next");
        encoder.complete_write(second.operation()).unwrap();
        let padding_only = encoder.prepare(b"", 9, VisionCommand::End).unwrap();
        assert_eq!(padding_only.content_range(), FRAME_HEADER_LEN..FRAME_HEADER_LEN);
        assert_eq!(padding_only.bytes().len(), FRAME_HEADER_LEN + 9);
    }

    #[test]
    fn strict_marker_check_rejects_mismatch_and_short_eof() {
        for mismatch in [0, 7, USER_ID_LEN - 1] {
            let mut wire = USER.to_vec();
            wire[mismatch] ^= 0xff;
            wire.extend_from_slice(b"trailing");
            let mut decoder = VisionFrameDecoder::new(USER).with_strict_marker_check(true);
            let err = decoder.push(&wire).unwrap_err();
            assert_eq!(err, DecoderError::MarkerMismatch);
            let err_msg = err.to_string();
            assert!(!err_msg.contains("0123456789abcdef"));
            assert_eq!(decoder.push(b"more"), Err(DecoderError::Poisoned));
        }

        for partial in [&USER[..0], &USER[..8], &USER[..USER_ID_LEN]] {
            let mut decoder = VisionFrameDecoder::new(USER).with_strict_marker_check(true);
            assert_eq!(decoder.push(partial).unwrap(), DecoderOutput::default());
            assert_eq!(decoder.finish(), Err(DecoderError::MarkerMismatch));
        }

        let mut encoder = FrameEncoder::new(USER);
        let (valid, _) = committed_frame(&mut encoder, b"ok", 1, VisionCommand::End);
        let mut decoder = VisionFrameDecoder::new(USER).with_strict_marker_check(true);
        let output = decoder.push(&valid).unwrap();
        assert_eq!(output.content, b"ok");
        assert_eq!(output.effect, Some(DecoderEffect::FramingEnded));
    }
}
