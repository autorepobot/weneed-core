// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! `rustls::time_provider::TimeProvider` adapter backed by [`weneed_platform_net::NtpClock`].

use std::sync::Arc;
use std::time::Duration;

use weneed_platform_net::NtpClock;

/// `rustls::time_provider::TimeProvider` backed by [`NtpClock`].
#[derive(Clone)]
pub struct NtpTimeProvider(pub Arc<NtpClock>);

impl std::fmt::Debug for NtpTimeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtpTimeProvider")
            .field("snapshot", &self.0.snapshot())
            .finish()
    }
}

impl rustls::time_provider::TimeProvider for NtpTimeProvider {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        Some(rustls::pki_types::UnixTime::since_unix_epoch(
            Duration::from_secs(self.0.now_unix_secs()),
        ))
    }
}
