// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Preparation and connection ownership shared by the QUIC-native proxy endpoints.

use std::sync::Arc;

use weneed_config_adapter::{GeneralQuicLimits, NativeQuicGeneralPlan, OutboundDialOptions};
use weneed_routing_core::AddressSelector;

use crate::PlatformNetwork;
use crate::server_resolution::ServerResolutionBackend;
use crate::vless_raw_state::RawCounters;

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(crate) mod opening;

#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
mod upload;
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub use upload::QuicStreamWriter;

/// A remote close must retire the whole session, including workers without any
/// outstanding transport I/O. Keep polling their cleanup before releasing admission.
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
pub(crate) async fn supervise_server_session(
    connection: &quinn::Connection,
    cancellation: &weneed_reality_server_flight::CancellationToken,
    revoked: impl Future<Output = ()>,
    workers: impl Future<Output = ()>,
) {
    tokio::pin!(workers);
    let finished = tokio::select! {
        biased;
        () = revoked => false,
        _ = connection.closed() => false,
        () = cancellation.cancelled() => false,
        () = &mut workers => true,
    };
    cancellation.cancel();
    if !finished {
        workers.await;
    }
}

/// The endpoint owns the dial network, resolver and budgets for this configuration
/// generation. A missing dial plan selects the same defaults as a direct dial.
pub struct QuicEndpointPrepareContext<'a> {
    pub dial_options: Option<&'a OutboundDialOptions>,
    pub platform: PlatformNetwork,
    pub counters: Arc<RawCounters>,
    pub resolution_backend: Option<ServerResolutionBackend>,
    pub selector: Arc<dyn AddressSelector>,
    pub general_quic: NativeQuicGeneralPlan,
    pub quic_limits: GeneralQuicLimits,
}

impl From<weneed_quic_transport::runtime::SessionError> for crate::vless_raw_state::VlessRawFailure {
    fn from(error: weneed_quic_transport::runtime::SessionError) -> Self {
        use crate::vless_raw_state::{VlessRawFailureKind as Kind, VlessRawPhase};
        use weneed_quic_transport::runtime::SessionError;

        let kind = match error {
            SessionError::Cancelled => Kind::Cancelled,
            SessionError::Deadline => Kind::Deadline,
            SessionError::MemoryLimit => Kind::Platform(crate::PlatformNetworkError::QuicMemoryLimit),
            SessionError::InvalidState => Kind::Internal,
        };
        Self::new(VlessRawPhase::Connect, kind)
    }
}
