// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Time budgets for end-to-end tests that operate multiple core instances.

use std::time::Duration;

use crate::{CoreHostPolicy, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy};

pub(super) const BOUND: Duration = Duration::from_secs(30);

pub(super) fn core_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(BOUND / 2, poll).expect("loopback handshake");
    let session = SocksSessionPolicy::new(handshake, BOUND, poll).expect("loopback session");
    let listener = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(20), session)
        .expect("loopback listener");
    CoreHostPolicy::new(2, listener, poll, poll, BOUND).expect("loopback core")
}
