// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Transport-only ownership after a request has already published its result.
//! One connection can have independent pending responses. Traffic on a sibling
//! must never extend this stream's deadline.
use std::time::Duration;

use weneed_config_adapter::{DEFAULT_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS, NativeLogLevel};
use weneed_reality_server_flight::CancellationToken;

use crate::LogRuntime;
use crate::vless_raw_state::IngressDrainLease;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Delivery {
    Acknowledged,
    PeerStopped,
    ConnectionLost,
    Interrupted,
    Expired,
}

impl Delivery {
    pub(super) fn diagnose(self, log: &LogRuntime) {
        let reason = match self {
            Self::Acknowledged | Self::Interrupted => return,
            Self::PeerStopped => "peer stopped a submitted response",
            Self::ConnectionLost => "connection lost before response acknowledgement",
            Self::Expired => "response acknowledgement exceeded the idle window",
        };
        log.emit_runtime(NativeLogLevel::Debug, "inbound.nowhere", reason);
    }
}

pub(super) fn window(connection: &quinn::Connection) -> Duration {
    connection.idle_timeout().unwrap_or_else(|| {
        Duration::from_secs(u64::from(DEFAULT_NOWHERE_QUIC_MAX_IDLE_TIMEOUT_SECS))
    })
}

type Confirmation = Result<Option<quinn::VarInt>, quinn::StoppedError>;

pub(super) async fn protect(
    request: IngressDrainLease,
    confirmation: impl Future<Output = Confirmation>,
    stop: &CancellationToken,
    connection: &quinn::Connection,
) -> Delivery {
    settle(request, confirmation, stop, window(connection)).await
}

async fn settle(
    request: IngressDrainLease,
    confirmation: impl Future<Output = Confirmation>,
    stop: &CancellationToken,
    limit: Duration,
) -> Delivery {
    let result = tokio::select! {
        biased;
        () = stop.cancelled() => Delivery::Interrupted,
        result = tokio::time::timeout(limit, confirmation) => match result {
            Ok(Ok(None)) => Delivery::Acknowledged,
            Ok(Ok(Some(_))) => Delivery::PeerStopped,
            Ok(Err(_)) => Delivery::ConnectionLost,
            Err(_) => Delivery::Expired,
        }
    };
    drop(request);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vless_raw_state::RawRegistry;
    use std::future::{pending, ready};
    use std::sync::Arc;

    const LIMIT: Duration = Duration::from_secs(20);

    fn lease(registry: &Arc<RawRegistry>) -> IngressDrainLease {
        registry
            .admit_ingress(&CancellationToken::new())
            .expect("open listener")
    }

    #[tokio::test(start_paused = true)]
    async fn transport_ownership_ends_on_confirmation_reset_or_loss() {
        let registry = Arc::new(RawRegistry::default());
        let stop = CancellationToken::new();
        for (confirmation, cause) in [
            (Ok(None), Delivery::Acknowledged),
            (Ok(Some(0u32.into())), Delivery::PeerStopped),
            (
                Err(quinn::StoppedError::ZeroRttRejected),
                Delivery::ConnectionLost,
            ),
        ] {
            let task = settle(lease(&registry), ready(confirmation), &stop, LIMIT);
            assert_eq!(registry.draining_ingress(), 1);
            assert!(registry.is_empty());
            assert_eq!(task.await, cause);
            assert_eq!(registry.draining_ingress(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn interruption_expiry_and_drop_release_only_their_own_response() {
        let registry = Arc::new(RawRegistry::default());
        let stop = CancellationToken::new();
        let other = CancellationToken::new();
        let interrupted = settle(lease(&registry), pending(), &stop, LIMIT);
        let expiring = settle(lease(&registry), pending(), &other, LIMIT);
        let abandoned = settle(lease(&registry), pending(), &other, LIMIT);
        assert_eq!(registry.draining_ingress(), 3);
        drop(abandoned);
        tokio::pin!(interrupted, expiring);
        tokio::select! {
            biased;
            _ = &mut interrupted => panic!("interruption not requested"),
            _ = &mut expiring => panic!("deadline not reached"),
            () = tokio::time::advance(LIMIT / 2) => {}
        }
        assert_eq!(registry.draining_ingress(), 2);
        stop.cancel();
        assert_eq!(interrupted.await, Delivery::Interrupted);
        assert_eq!(registry.draining_ingress(), 1);
        assert_eq!(expiring.await, Delivery::Expired);
        assert_eq!(registry.draining_ingress(), 0);
        assert!(registry.is_empty());
    }
}
