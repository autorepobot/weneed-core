// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Socket normalization and deadline checks shared by outbound dispatch and resolution.

use std::net::SocketAddr;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;

use crate::TcpDispatchError;

#[must_use]
pub fn canonical_socket(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

#[must_use]
pub fn address_attempt_deadline(deadline: Instant, remaining: usize) -> Instant {
    if remaining <= 1 {
        return deadline;
    }
    let now = Instant::now();
    let slots = u32::try_from(remaining).unwrap_or(u32::MAX);
    now + deadline.saturating_duration_since(now) / slots
}

/// Checks whether a dispatch operation has been cancelled or reached its deadline.
///
/// # Errors
///
/// Returns [`TcpDispatchError::Cancelled`] or [`TcpDispatchError::DeadlineExceeded`].
pub fn check_dispatch_lifetime(
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<(), TcpDispatchError> {
    if cancellation.is_cancelled() {
        Err(TcpDispatchError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(TcpDispatchError::DeadlineExceeded)
    } else {
        Ok(())
    }
}
