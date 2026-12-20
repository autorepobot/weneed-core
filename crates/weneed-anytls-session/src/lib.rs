// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `AnyTLS` version 2 wire-protocol primitives.
//!
//! This crate deliberately contains no socket, TLS, session, or stream state.
//! The caller owns TLS writes and the per-connection packet counter. Packet zero
//! is the authentication write; session padding starts at packet one.

#![forbid(unsafe_code)]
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

mod address;
mod authentication;
mod error;
mod frame;
mod md5;
mod padding;
mod settings;

pub use address::{TargetAddress, UOT_V1_MAGIC_DOMAIN, UOT_V2_MAGIC_DOMAIN};
pub use authentication::{DEFAULT_PADDING0_LEN, authentication, default_authentication};
pub use error::{Error, RandomError, Result};
pub use frame::{
    Command, FRAME_HEADER_LEN, FrameHeader, MAX_DATA_LEN, encode_frame, encode_frames,
    encode_frames_with_max_payload, encode_initial_packet,
};
pub use padding::{
    DEFAULT_PADDING_SCHEME, MAX_PACKET_SIZE_RANGE, MAX_PADDING_LEN, MAX_RAW_SCHEME_LEN, MAX_STOP,
    PaddingScheme, RandomSource, SystemRandom,
};
pub use settings::{ClientHelloSettings, DEFAULT_CLIENT_VERSION, ServerSettings, Settings};

/// The protocol version implemented by this crate.
pub const PROTOCOL_VERSION: u8 = 2;
