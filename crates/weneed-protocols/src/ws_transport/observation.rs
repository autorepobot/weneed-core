// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Instant;

use super::WsRetirementError;

const MAX_ERROR_MESSAGE_BYTES: usize = 4096;

/// Bound formatting as well as retained capacity; a large error Display does
/// not require creating its complete text before truncation.
pub(super) fn bounded_message(error: &std::io::Error) -> String {
    struct Message(String);
    impl std::fmt::Write for Message {
        fn write_str(&mut self, input: &str) -> std::fmt::Result {
            let mut end = input
                .len()
                .min(MAX_ERROR_MESSAGE_BYTES.saturating_sub(self.0.len()));
            while !input.is_char_boundary(end) {
                end -= 1;
            }
            if let Some(prefix) = input.get(..end) {
                self.0.push_str(prefix);
            }
            if end == input.len() {
                Ok(())
            } else {
                Err(std::fmt::Error)
            }
        }
    }
    let mut message = Message(String::with_capacity(MAX_ERROR_MESSAGE_BYTES));
    let _ = std::fmt::write(&mut message, format_args!("{error}"));
    message.0.into_boxed_str().into_string()
}

/// A complete local Close frame admitted to the connection control queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WsLocalCloseObservation {
    pub code: Option<u16>,
    pub queued_at: Instant,
    /// The complete frame was accepted by the carrier writer.
    pub written_at: Option<Instant>,
    /// The carrier flush covering that complete frame succeeded.
    pub flushed_at: Option<Instant>,
}

/// A validated peer Close frame, observed once by the connection parser.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WsPeerCloseObservation {
    pub code: Option<u16>,
    pub received_at: Instant,
}

/// The WS-owner operation that exposed the first failure. The TLS snapshot
/// separately preserves the earliest operation performed by the TLS owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WsFailureOperation {
    /// An Upgrade failure whose transport sub-operation was not observed.
    Upgrade,
    Read,
    FrameWrite,
    FrameFlush,
    CarrierShutdown,
    Protocol,
    Deadline,
    Cancelled,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WsClosureFailure {
    pub at: Instant,
    pub operation: WsFailureOperation,
    pub error: WsRetirementError,
}

pub(super) fn close_code(payload: &[u8]) -> Option<u16> {
    payload.first_chunk::<2>().copied().map(u16::from_be_bytes)
}
