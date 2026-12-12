// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::{Buf, Bytes, BytesMut};

use super::{GrpcMode, WireError, WireLimits};

#[derive(Debug, Eq, PartialEq)]
pub struct DecodedMessage {
    /// `Tun` has one value (including an absent/empty value); `TunMulti` has zero or
    /// more values in wire order, retaining explicitly encoded empty values.
    pub data: Vec<Bytes>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum DecodeStep {
    Message(DecodedMessage),
    NeedInput,
    /// The owner must yield, then call `decode` again with the same remainder.
    Yield,
}

pub struct MessageDecoder {
    mode: GrpcMode,
    limits: WireLimits,
    envelope: [u8; 5],
    envelope_read: usize,
    body: Option<Body>,
    work_bytes: usize,
    work_items: usize,
    failure: Option<WireError>,
    finished: bool,
}

impl MessageDecoder {
    /// # Errors
    ///
    /// Returns `WireError` if validation, state transition, or transport execution fails.
    pub fn new(mode: GrpcMode, limits: WireLimits) -> Result<Self, WireError> {
        limits.validate()?;
        Ok(Self {
            mode,
            limits,
            envelope: [0; 5],
            envelope_read: 0,
            body: None,
            work_bytes: 0,
            work_items: 0,
            failure: None,
            finished: false,
        })
    }

    /// Consumes only bytes that have been committed to this persistent state.
    /// At most one complete message is returned; the caller retains `input`.
    ///
    /// # Errors
    ///
    /// Returns `WireError` if validation, state transition, or transport execution fails.
    pub fn decode(&mut self, input: &mut Bytes) -> Result<DecodeStep, WireError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        if self.finished {
            return if input.is_empty() {
                Ok(DecodeStep::NeedInput)
            } else {
                self.fail(WireError::DataAfterEndStream)
            };
        }
        let result = self.decode_inner(input);
        if let Err(error) = &result {
            self.failure = Some(error.clone());
            self.body = None;
        }
        result
    }

    fn fail<T>(&mut self, error: WireError) -> Result<T, WireError> {
        self.failure = Some(error.clone());
        self.body = None;
        Err(error)
    }

    fn decode_inner(&mut self, input: &mut Bytes) -> Result<DecodeStep, WireError> {
        loop {
            // Complete or reject an exhausted body before yielding. Thus EOF
            // after decode never hides an unreported, fully consumed message.
            if self.body.as_ref().is_some_and(|body| body.remaining == 0) {
                let body = self.body.take().ok_or(WireError::ProtobufLengthMismatch)?;
                let message = body.complete(self.mode)?;
                self.work_items = self.work_items.saturating_add(1);
                return Ok(DecodeStep::Message(message));
            }
            if self.work_bytes >= self.limits.decode_quantum_bytes
                || self.work_items >= self.limits.decode_quantum_items
            {
                self.work_bytes = 0;
                self.work_items = 0;
                return Ok(DecodeStep::Yield);
            }
            if input.is_empty() {
                return Ok(DecodeStep::NeedInput);
            }
            if let Some(body) = &mut self.body {
                body.advance(
                    input,
                    self.mode,
                    self.limits,
                    &mut self.work_bytes,
                    &mut self.work_items,
                )?;
                continue;
            }
            let amount = (5 - self.envelope_read)
                .min(input.len())
                .min(self.limits.decode_quantum_bytes - self.work_bytes);
            let end = self.envelope_read + amount;
            if let (Some(dst), Some(src)) = (
                self.envelope.get_mut(self.envelope_read..end),
                input.get(..amount),
            ) {
                dst.copy_from_slice(src);
            }
            input.advance(amount);
            self.envelope_read = end;
            self.work_bytes += amount;
            if self.envelope_read != 5 {
                continue;
            }
            match self.envelope[0] {
                0 => {}
                1 => return Err(WireError::CompressionUnsupported),
                other => return Err(WireError::InvalidCompressionFlag(other)),
            }
            let length = u32::from_be_bytes([
                self.envelope[1],
                self.envelope[2],
                self.envelope[3],
                self.envelope[4],
            ]);
            if length > self.limits.max_message_bytes {
                return Err(WireError::MessageTooLarge {
                    length: u64::from(length),
                    limit: self.limits.max_message_bytes,
                });
            }
            self.envelope_read = 0;
            self.body = Some(Body::new(
                usize::try_from(length).map_err(|_| WireError::InvalidLimits)?,
            ));
        }
    }

    /// Call only after normal H2 `END_STREAM`, after draining `decode` output.
    /// Truncation is sticky; clearing an I/O deadline cannot revive this parser.
    ///
    /// # Errors
    ///
    /// Returns `WireError` if validation, state transition, or transport execution fails.
    pub fn finish(&mut self) -> Result<(), WireError> {
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        self.finished = true;
        if let Some(body) = &self.body {
            return self.fail(WireError::TruncatedMessage {
                remaining: body.remaining,
            });
        }
        if self.envelope_read != 0 {
            return self.fail(WireError::TruncatedEnvelope {
                received: self.envelope_read,
            });
        }
        Ok(())
    }

    #[must_use]
    pub fn at_message_boundary(&self) -> bool {
        self.failure.is_none() && self.envelope_read == 0 && self.body.is_none()
    }

    /// Payload storage only; the H2 input remainder stays with the RPC owner.
    #[must_use]
    pub fn buffered_data_bytes(&self) -> usize {
        self.body.as_ref().map_or(0, |body| {
            body.field.len() + body.data.iter().map(Bytes::len).sum::<usize>()
        })
    }
}

#[derive(Default)]
struct Varint {
    value: u64,
    bytes: u8,
}

impl Varint {
    fn push(&mut self, byte: u8, max_bytes: u8) -> Result<Option<u64>, WireError> {
        if self.bytes >= max_bytes || (self.bytes == 9 && byte > 1) {
            return Err(WireError::VarintOverflow);
        }
        self.value |= u64::from(byte & 0x7f) << (u32::from(self.bytes) * 7);
        self.bytes += 1;
        if byte & 0x80 == 0 {
            Ok(Some(self.value))
        } else if self.bytes == max_bytes {
            Err(WireError::VarintOverflow)
        } else {
            Ok(None)
        }
    }
}

enum Phase {
    Tag(Varint),
    UnknownVarint(Varint),
    Length { known: bool, value: Varint },
    Payload { known: bool, remaining: usize },
    Fixed { remaining: usize },
}

struct Body {
    remaining: usize,
    phase: Phase,
    groups: Vec<u32>,
    fields: usize,
    field: BytesMut,
    data: Vec<Bytes>,
}

impl Body {
    fn new(remaining: usize) -> Self {
        Self {
            remaining,
            phase: Phase::Tag(Varint::default()),
            groups: Vec::new(),
            fields: 0,
            field: BytesMut::new(),
            data: Vec::new(),
        }
    }

    fn complete(self, mode: GrpcMode) -> Result<DecodedMessage, WireError> {
        if !matches!(&self.phase, Phase::Tag(value) if value.bytes == 0) || !self.groups.is_empty()
        {
            return Err(WireError::ProtobufLengthMismatch);
        }
        let mut data = self.data;
        if mode == GrpcMode::Tun && data.is_empty() {
            data.push(Bytes::new());
        }
        Ok(DecodedMessage { data })
    }

    fn store_field(&mut self, mode: GrpcMode) {
        let field = std::mem::take(&mut self.field).freeze();
        if mode == GrpcMode::Tun {
            self.data.clear();
        }
        self.data.push(field);
    }

    fn advance(
        &mut self,
        input: &mut Bytes,
        mode: GrpcMode,
        limits: WireLimits,
        work_bytes: &mut usize,
        work_items: &mut usize,
    ) -> Result<(), WireError> {
        match &mut self.phase {
            Phase::Payload { known, remaining } => {
                let amount = (*remaining)
                    .min(input.len())
                    .min(limits.decode_quantum_bytes - *work_bytes);
                if *known
                    && let Some(chunk) = input.get(..amount)
                {
                    self.field.extend_from_slice(chunk);
                }
                input.advance(amount);
                *remaining -= amount;
                self.remaining -= amount;
                *work_bytes += amount;
                if *remaining == 0 {
                    let was_known = *known;
                    self.phase = Phase::Tag(Varint::default());
                    if was_known {
                        self.store_field(mode);
                    }
                }
            }
            Phase::Fixed { remaining } => {
                let amount = (*remaining)
                    .min(input.len())
                    .min(limits.decode_quantum_bytes - *work_bytes);
                input.advance(amount);
                *remaining -= amount;
                self.remaining -= amount;
                *work_bytes += amount;
                if *remaining == 0 {
                    self.phase = Phase::Tag(Varint::default());
                }
            }
            _ => {
                let byte = input.get_u8();
                self.remaining -= 1;
                *work_bytes += 1;
                match &mut self.phase {
                    Phase::Tag(value) => {
                        if let Some(tag) = value.push(byte, 5)? {
                            self.fields += 1;
                            *work_items = work_items.saturating_add(1);
                            if self.fields > limits.max_fields {
                                return Err(WireError::TooManyFields);
                            }
                            self.start_field(tag, limits)?;
                        }
                    }
                    Phase::UnknownVarint(value) => {
                        if value.push(byte, 10)?.is_some() {
                            self.phase = Phase::Tag(Varint::default());
                        }
                    }
                    Phase::Length { known, value } => {
                        if let Some(length) = value.push(byte, 5)? {
                            if length > u64::from(limits.max_field_bytes) {
                                return Err(WireError::FieldTooLarge {
                                    length,
                                    limit: limits.max_field_bytes,
                                });
                            }
                            let length = usize::try_from(length)
                                .map_err(|_| WireError::ProtobufLengthMismatch)?;
                            if length > self.remaining {
                                return Err(WireError::ProtobufLengthMismatch);
                            }
                            let was_known = *known;
                            if length == 0 {
                                self.phase = Phase::Tag(Varint::default());
                                if was_known {
                                    self.store_field(mode);
                                }
                            } else {
                                if was_known {
                                    // Reserve only this bounded field, avoiding
                                    // geometrically retained capacity across
                                    // many small repeated fields.
                                    self.field = BytesMut::with_capacity(length);
                                }
                                self.phase = Phase::Payload {
                                    known: was_known,
                                    remaining: length,
                                };
                            }
                        }
                    }
                    Phase::Payload { .. } | Phase::Fixed { .. } => unreachable!(),
                }
            }
        }
        Ok(())
    }

    fn start_field(&mut self, tag: u64, limits: WireLimits) -> Result<(), WireError> {
        let tag = u32::try_from(tag).map_err(|_| WireError::InvalidTag)?;
        let number = tag >> 3;
        let wire_type = u8::try_from(tag & 7).map_err(|_| WireError::InvalidTag)?;
        if number == 0 {
            return Err(WireError::InvalidTag);
        }
        let known = number == 1 && self.groups.is_empty();
        if known && wire_type != 2 {
            return Err(WireError::WrongDataWireType(wire_type));
        }
        self.phase = match wire_type {
            0 => Phase::UnknownVarint(Varint::default()),
            1 | 5 => {
                let remaining = if wire_type == 1 { 8 } else { 4 };
                if remaining > self.remaining {
                    return Err(WireError::ProtobufLengthMismatch);
                }
                Phase::Fixed { remaining }
            }
            2 => Phase::Length {
                known,
                value: Varint::default(),
            },
            3 => {
                if self.groups.len() == limits.max_group_depth {
                    return Err(WireError::TooManyGroups);
                }
                self.groups.push(number);
                Phase::Tag(Varint::default())
            }
            4 => {
                if self.groups.pop() != Some(number) {
                    return Err(WireError::MismatchedGroup);
                }
                Phase::Tag(Varint::default())
            }
            other => return Err(WireError::InvalidWireType(other)),
        };
        Ok(())
    }
}
