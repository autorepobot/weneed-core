// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::TcpStream;
use weneed_routing_core::{Destination, DialError, Dialer};

/// A Core server must use its actual session-scoped platform dialer. This
/// sentinel prevents an omitted context from falling back to bare OS sockets.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct UnscopedServerDialer;

impl Dialer for UnscopedServerDialer {
    type Connection = TcpStream;

    fn dial(&self, _target: &Destination) -> Result<Self::Connection, DialError> {
        Err(DialError::new(
            "Core server dial requires an active session network context",
        ))
    }
}
