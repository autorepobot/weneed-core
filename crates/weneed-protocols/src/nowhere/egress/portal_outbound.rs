// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Generation-scoped `outbound[].protocol = "nowhereEgress"` handle (`PortalEgressOutbound`).
//!
//! Each configuration generation constructs its own `PortalEgressOutbound` owning its immutable
//! `(tag, outbound_index, tcp_relay, udp_relay, io_counters)` snapshot and binds to the shared
//! [`PortalEgressPool`], preventing candidate reload preparation from mutating live generation
//! relay flags or counters before commit.

#[cfg(feature = "udp-relay")]
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use weneed_config_adapter::NativeNowhereEgressOutboundPlan;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::Destination;

use super::portal_pool::PortalEgressPool;
use crate::ResolverScope;
use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{MultiTargetUdpPair, UdpConnection, UdpDispatchError};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure as Failure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase, record_protocol_failure,
};

/// Prepared `outbound[].protocol = "nowhereEgress"` client handle.
#[derive(Clone)]
pub struct PortalEgressOutbound {
    outbound_tag: Box<str>,
    inbound_tag: Box<str>,
    outbound_index: usize,
    tcp_relay: bool,
    #[cfg(feature = "udp-relay")]
    udp_relay: bool,
    io_counters: Arc<RawCounters>,
    pool: Arc<OnceLock<PortalEgressPool>>,
}

impl PortalEgressOutbound {
    /// Creates an unbound generation-scoped `PortalEgressOutbound` to be linked via
    /// [`super::PortalEgressRegistry::bind_endpoints`] or [`Self::bind_pool`].
    #[must_use]
    pub fn new(
        outbound_tag: &str,
        outbound_index: usize,
        plan: &NativeNowhereEgressOutboundPlan,
        io_counters: Arc<RawCounters>,
    ) -> Self {
        Self {
            outbound_tag: outbound_tag.into(),
            inbound_tag: plan.inbound_tag().into(),
            outbound_index,
            tcp_relay: plan.tcp_relay(),
            #[cfg(feature = "udp-relay")]
            udp_relay: plan.udp_relay(),
            io_counters,
            pool: Arc::new(OnceLock::new()),
        }
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.outbound_tag
    }

    #[must_use]
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    #[must_use]
    pub const fn outbound_index(&self) -> usize {
        self.outbound_index
    }

    #[must_use]
    pub const fn tcp_relay(&self) -> bool {
        self.tcp_relay
    }

    #[cfg(feature = "udp-relay")]
    #[must_use]
    pub const fn udp_relay(&self) -> bool {
        self.udp_relay
    }

    pub fn bind_pool(&self, pool: PortalEgressPool) {
        if self.pool.set(pool).is_err() {
            // Pool handle already bound on this endpoint instance.
        }
    }

    /// Claims a registered Egress carrier from the bound Portal pool and opens a TCP Flow.
    ///
    /// # Errors
    /// Returns [`Failure`] on relay-disabled, deadline, cancellation, transport, or
    /// Egress `SetupResult` rejection.
    pub async fn connect(
        &self,
        target: &Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        facts: Arc<RawSessionFacts>,
        _scope: Option<ResolverScope>,
    ) -> Result<RawUploadReady, Failure> {
        if !self.tcp_relay {
            let err = Failure::new(Phase::Connect, Kind::RelayDisabled);
            return Err(record_protocol_failure(&facts, err, "nowhereEgress"));
        }
        let Some(pool) = self.pool.get() else {
            let err = Failure::new(Phase::Connect, Kind::Internal);
            return Err(record_protocol_failure(&facts, err, "nowhereEgress"));
        };
        pool.open_tcp_flow(target, deadline, cancel, &facts, &self.io_counters)
            .await
            .map_err(|err| record_protocol_failure(&facts, err, "nowhereEgress"))
    }

    /// Claims a registered Egress carrier and opens a raw multi-target UDP reader/writer pair.
    ///
    /// # Errors
    /// Returns [`UdpDispatchError`] on relay-disabled, deadline, cancellation, transport, or
    /// Egress `SetupResult` rejection.
    #[cfg(feature = "udp-relay")]
    pub async fn open_multi_target_pair(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<MultiTargetUdpPair, UdpDispatchError> {
        if !self.udp_relay {
            return Err(UdpDispatchError::Unsupported);
        }
        let pool = self
            .pool
            .get()
            .ok_or(UdpDispatchError::Io(io::ErrorKind::NotConnected))?;
        pool.open_udp_pair(deadline, cancel, &self.io_counters)
            .await
            .map_err(UdpDispatchError::from_carrier_failure)
    }

    /// Claims a registered Egress carrier from the bound Portal pool and opens a UDP association.
    ///
    /// # Errors
    /// Returns [`UdpDispatchError`] on relay-disabled, deadline, cancellation, transport, or
    /// Egress `SetupResult` rejection.
    #[cfg(feature = "udp-relay")]
    pub async fn associate(
        &self,
        target: &Destination,
        multi: bool,
        deadline: Instant,
        cancel: &CancellationToken,
        _scope: Option<ResolverScope>,
    ) -> Result<UdpConnection, UdpDispatchError> {
        let pair = self.open_multi_target_pair(deadline, cancel).await?;
        Ok(super::super::datagrams::association(
            pair, target, None, multi,
        ))
    }
}
