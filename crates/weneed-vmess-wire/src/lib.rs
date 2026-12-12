#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::allow_attributes_without_reason,
    )
)]

//! Runtime-independent `VMess` AEAD (`alterId = 0`) wire primitives for both
//! outbound clients and inbound servers.
//!
//! The crate owns no sockets, clocks beyond request creation, transport, or
//! network lifecycle. A caller writes the authenticated header and body frames
//! to any ordered byte transport and preserves UDP packet boundaries with the
//! packet encoder/decoder.

mod address;
mod body;
mod crypto;
mod error;
mod session;

pub use address::{
    Address, Destination, PACKET_ADDR_MAGIC_DOMAIN, decode_packet_addr, encode_packet_addr,
    is_packet_addr_destination,
};
pub use body::{
    BodyDecoder, BodyEncoder, BodyOptions, MAX_PACKET_PLAINTEXT, MAX_STREAM_PLAINTEXT,
};
pub use crypto::{
    AuthIdDecipher, AuthIdDecodeOutcome, OPTION_AUTHENTICATED_LENGTH_LEGACY,
    OPTION_AUTHENTICATED_LENGTH_STRICT, OPTION_CHUNK_MASKING, OPTION_CHUNK_STREAM,
    OPTION_CONNECTION_REUSE, OPTION_GLOBAL_PADDING, Security, VmessAuthLengthMode, cmd_key,
    compute_behavior_seed, create_auth_id, kdf,
};
pub use error::VmessError;
pub use session::{
    ClientResponse, ClientSession, ClientSessionConfig, Command, ParsedServerRequest,
    ResponseHeader, ServerHeaderLength, ServerSession, SessionMaterial, open_header_length,
    open_request_header,
};
