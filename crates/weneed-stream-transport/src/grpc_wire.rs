// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded gRPC/Protobuf adaptation for the `Tun` and `TunMulti` byte streams.
//!
//! The RPC owns this decoder and any unconsumed H2 `Bytes`. No parsing state is
//! held in a read future. A complete message is validated before its data is
//! handed to the RPC. `Yield` must cause the async owner to yield to its runtime.

mod decode;
mod encode;
mod status;
mod timeout;

#[cfg(any(test, feature = "test-support"))]
pub use decode::DecodedMessage;
pub use decode::{DecodeStep, MessageDecoder};
pub use encode::{encode_chunk, encode_message};
pub use status::{
    ResponseCompletion, ResponseError, ResponseState, StatusPolicy, validate_grpc_headers,
};
#[cfg(any(test, feature = "test-support"))]
pub use timeout::TimeoutError;
pub use timeout::{decode_timeout, encode_timeout};

use std::fmt;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GrpcMode {
    #[default]
    Tun,
    TunMulti,
}

/// Resource limits belong to an RPC and apply to known and unknown fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireLimits {
    pub max_message_bytes: u32,
    pub max_field_bytes: u32,
    pub max_fields: usize,
    pub max_group_depth: usize,
    pub decode_quantum_bytes: usize,
    pub decode_quantum_items: usize,
}

impl Default for WireLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 4 * 1024 * 1024,
            max_field_bytes: 4 * 1024 * 1024,
            max_fields: 65_536,
            max_group_depth: 16,
            decode_quantum_bytes: 64 * 1024,
            decode_quantum_items: 256,
        }
    }
}

impl WireLimits {
    /// # Errors
    ///
    /// Returns `WireError` if validation, state transition, or transport execution fails.
    pub fn validate(self) -> Result<(), WireError> {
        if self.max_message_bytes == 0
            || self.max_message_bytes > 0x7fff_ffff
            || self.max_field_bytes > self.max_message_bytes
            || self.max_fields == 0
            || self.max_group_depth == 0
            || self.max_group_depth > 64
            || self.decode_quantum_bytes == 0
            || self.decode_quantum_items == 0
        {
            return Err(WireError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WireError {
    InvalidLimits,
    InvalidCompressionFlag(u8),
    CompressionUnsupported,
    MessageTooLarge { length: u64, limit: u32 },
    FieldTooLarge { length: u64, limit: u32 },
    TooManyFields,
    TooManyGroups,
    InvalidTag,
    InvalidWireType(u8),
    WrongDataWireType(u8),
    VarintOverflow,
    MismatchedGroup,
    ProtobufLengthMismatch,
    TruncatedEnvelope { received: usize },
    TruncatedMessage { remaining: usize },
    DataAfterEndStream,
    MultipleHunkFields,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "gRPC message error: {self:?}")
    }
}

impl std::error::Error for WireError {}

#[cfg(test)]
mod tests;
