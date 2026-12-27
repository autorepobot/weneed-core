// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Distinguish admission of the next request from an accepted tunnel.
//! A finite HTTP exchange keeps its own request timeout. A tunnel remains
//! subject to handshake, pairing, relay idle and shutdown policies.

use super::{Duration, H1ServerConnectionEnd as End, H1ServerPolicy, Instant};

#[derive(Clone, Copy)]
pub(super) enum BodyLifetime {
    Connection(Instant),
    Session { write_limit: Duration },
}

impl From<Instant> for BodyLifetime {
    fn from(deadline: Instant) -> Self {
        Self::Connection(deadline)
    }
}

impl BodyLifetime {
    pub(super) async fn expired(self) {
        match self {
            Self::Connection(at) => tokio::time::sleep_until(at.into()).await,
            Self::Session { .. } => std::future::pending().await,
        }
    }

    // Once dequeued, a bounded chunk must make it to the peer. Waiting
    // for the application to produce the next chunk is not a stalled write.
    pub(super) fn write_deadline(self) -> Result<(Instant, End), End> {
        match self {
            Self::Connection(at) => Ok((at, End::MaxLifetime)),
            Self::Session { write_limit } => Instant::now()
                .checked_add(write_limit)
                .map(|at| (at, End::StreamingAborted))
                .ok_or(End::StreamingAborted),
        }
    }
}

impl H1ServerPolicy {
    pub(super) fn body_lifetime(self, rotation: Instant) -> BodyLifetime {
        if self.application_lifetime {
            BodyLifetime::Session { write_limit: self.timeouts.max_lifetime }
        } else {
            BodyLifetime::Connection(rotation)
        }
    }

    /// Called only after the first byte of a request was received.
    pub(super) fn request_deadline(self, now: Instant, rotation: Instant) -> Result<(Instant, End), End> {
        let request = now.checked_add(self.timeouts.request).ok_or(End::RequestTimeout)?;
        if self.application_lifetime || request < rotation {
            Ok((request, End::RequestTimeout))
        } else {
            Ok((rotation, End::MaxLifetime))
        }
    }

    /// Do not advertise another complete keep-alive interval near rotation.
    pub(super) fn retire_after_response(self, now: Instant, rotation: Instant) -> bool {
        now >= rotation
            || (self.application_lifetime
                && rotation.saturating_duration_since(now) <= self.timeouts.idle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_finite_request_keeps_its_budget_across_rotation_only_under_the_tunnel_policy() {
        let fixed = H1ServerPolicy::default();
        let mut tunnel = fixed;
        tunnel.application_lifetime = true;
        let now = Instant::now();
        let rotation = now + Duration::from_secs(1);
        assert_eq!(fixed.request_deadline(now, rotation), Ok((rotation, End::MaxLifetime)));
        assert_eq!(tunnel.request_deadline(now, rotation), Ok((now + tunnel.timeouts.request, End::RequestTimeout)));
        assert!(!fixed.retire_after_response(now, rotation));
        assert!(tunnel.retire_after_response(now, rotation));
        assert!(!tunnel.retire_after_response(now, rotation + tunnel.timeouts.idle));
    }
}
