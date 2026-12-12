// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::{BufMut, Bytes, BytesMut};

use super::{GrpcMode, WireError, WireLimits};

fn field_size(length: usize, limits: WireLimits) -> Result<usize, WireError> {
    let length64 = u64::try_from(length).map_err(|_| WireError::InvalidLimits)?;
    if length64 > u64::from(limits.max_field_bytes) {
        return Err(WireError::FieldTooLarge {
            length: length64,
            limit: limits.max_field_bytes,
        });
    }
    Ok(1 + varint_size(length64) + length)
}

fn varint_size(mut value: u64) -> usize {
    let mut bytes = 1;
    while value >= 0x80 {
        value >>= 7;
        bytes += 1;
    }
    bytes
}

fn put_field(output: &mut BytesMut, data: &[u8]) {
    output.put_u8(0x0a);
    let mut length = data.len();
    while length >= 0x80 {
        // Only the seven low bits are emitted before advancing the varint.
        output.put_u8(u8::try_from(length & 0x7f).unwrap_or_default() | 0x80);
        length >>= 7;
    }
    output.put_u8(u8::try_from(length).unwrap_or_default());
    output.extend_from_slice(data);
}

fn envelope(length: usize, limits: WireLimits) -> Result<BytesMut, WireError> {
    let length64 = u64::try_from(length).map_err(|_| WireError::InvalidLimits)?;
    if length64 > u64::from(limits.max_message_bytes) {
        return Err(WireError::MessageTooLarge {
            length: length64,
            limit: limits.max_message_bytes,
        });
    }
    let mut output = BytesMut::with_capacity(length + 5);
    output.put_u8(0);
    output.put_u32(u32::try_from(length).map_err(|_| WireError::InvalidLimits)?);
    Ok(output)
}

/// Encodes one accepted application chunk; valid for either Tun wire mode.
/// The async writer retains the returned Bytes and its H2 send cursor.
///
/// # Errors
///
/// Returns `WireError` if validation, state transition, or transport execution fails.
pub fn encode_chunk(data: &[u8], limits: WireLimits) -> Result<Bytes, WireError> {
    limits.validate()?;
    let mut output = envelope(field_size(data.len(), limits)?, limits)?;
    put_field(&mut output, data);
    Ok(output.freeze())
}

/// Empty input produces an empty Protobuf message. Explicit empty entries are
/// encoded as zero length fields, preserving `TunMulti`'s repeated semantics.
///
/// # Errors
///
/// Returns `WireError` if validation, state transition, or transport execution fails.
pub fn encode_message(
    mode: GrpcMode,
    data: &[Bytes],
    limits: WireLimits,
) -> Result<Bytes, WireError> {
    limits.validate()?;
    if mode == GrpcMode::Tun && data.len() > 1 {
        return Err(WireError::MultipleHunkFields);
    }
    if data.len() > limits.max_fields {
        return Err(WireError::TooManyFields);
    }
    let length = data.iter().try_fold(0usize, |total, field| {
        total
            .checked_add(field_size(field.len(), limits)?)
            .ok_or(WireError::MessageTooLarge {
                length: u64::MAX,
                limit: limits.max_message_bytes,
            })
    })?;
    let mut output = envelope(length, limits)?;
    for field in data {
        put_field(&mut output, field);
    }
    Ok(output.freeze())
}
