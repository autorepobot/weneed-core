// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Both the full-cone preflight and a destination worker use the same
//! authenticated peer and the same original datagram for route selection.

use super::WireguardEndpointRuntime;
use crate::TcpDispatchError;
use crate::connection_policy::PolicyRateLimiter;
use crate::udp_hooks::destinations::{Admission, Destinations};
use crate::udp_hooks::{
    ServerUdpOutboundKind, ServerUdpRouteRequest, UdpDestinationOpenRequest, UdpDestinationOrigin,
    UdpDispatchError, UdpDispatcher, UdpOpen, UdpOutboundOpenRequest,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
use weneed_platform_net::connection_budget::UdpDestKey;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AccountProtocol, Destination, InboundPrincipal, OwnedInboundUser};

pub(super) fn principal(account_id: &str, peer_name: &str) -> InboundPrincipal {
    InboundPrincipal::authenticated(OwnedInboundUser::Account {
        protocol: AccountProtocol::Wireguard,
        account_id: Box::from(account_id),
        name: Box::from(peer_name),
    })
}

impl WireguardEndpointRuntime {
    pub(super) fn udp_route_request(
        &self,
        logical: Destination,
        source: SocketAddr,
        account_id: &str,
        peer_name: &str,
        payload: Vec<u8>,
        deadline: Instant,
    ) -> ServerUdpRouteRequest {
        let nat = self.plan.settings.udp_nat.unwrap_or_default();
        ServerUdpRouteRequest {
            logical,
            base_mapping: nat.mapping,
            base_filtering: nat.filtering,
            deadline,
            scope: None,
            source: Some(source),
            local_addr: None,
            source_rewritten: false,
            inbound: Some(Arc::clone(&self.identity)),
            principal: principal(account_id, peer_name),
            initial_payload: Some(payload),
            capture_domain: None,
        }
    }
}

/// Only a worker that actually reached the full-cone writer has already
/// consumed the shared peer rate allowance. Route fallback during setup
/// and subsequent packets still need their own checks.
pub(super) enum DedicatedPacket {
    Incoming(Vec<u8>),
    FromWriter(Vec<u8>),
}

impl DedicatedPacket {
    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Incoming(data) | Self::FromWriter(data) => data,
        }
    }
}

/// Keep an opened dedicated channel across a rate drop without retaining
/// an unsubmitted destination. A retry must acquire the same effective key
/// before charging the upload limiter, even if another target took its slot.
#[derive(Default)]
pub(super) struct Dedicated {
    first: Option<Admission>,
    retry: Option<(Destinations, UdpDestKey)>,
}

impl Dedicated {
    pub(super) fn reserve(targets: &Destinations, key: UdpDestKey) -> Option<Self> {
        let first = targets.begin(key.clone())?;
        Some(Self {
            first: Some(first),
            retry: Some((targets.clone(), key)),
        })
    }

    pub(super) fn packet(
        &mut self,
        packet: &DedicatedPacket,
        limiter: Option<&PolicyRateLimiter>,
        exhausted: impl FnOnce(),
    ) -> Option<Admission> {
        let grant = match &self.retry {
            Some((targets, key)) => {
                let Some(next) = self.first.take().or_else(|| targets.begin(key.clone())) else {
                    exhausted();
                    return None;
                };
                next
            }
            None => Admission::default(),
        };
        if let DedicatedPacket::Incoming(bytes) = packet
            && limiter.is_some_and(|limit| limit.try_consume_udp_upload(bytes.len()).is_err())
        {
            return None;
        }
        // The dedicated relay either commits or terminates on a write error.
        self.retry = None;
        Some(grant)
    }
}

pub(super) async fn open(
    dispatcher: &dyn UdpDispatcher,
    request: ServerUdpRouteRequest,
    destinations: &Destinations,
    cancel: &CancellationToken,
) -> Result<(UdpOpen, Dedicated), UdpDispatchError> {
    let deadline = request.deadline;
    let source = request.source;
    let fallback = UdpDestinationOpenRequest {
        logical: request.logical.clone(),
        deadline,
        scope: None,
        source,
        inbound: request.inbound.clone(),
        origin: UdpDestinationOrigin::Inbound {
            unassigned_host: false,
        },
        principal: request.principal.clone(),
        initial_payload: None,
        dscp: None,
    };
    let plan = dispatcher.plan_server_udp_route(request, cancel).await?;
    if cancel.is_cancelled() {
        return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
    }
    let Some(plan) = plan else {
        let admission = Dedicated::reserve(
            destinations,
            UdpDestKey::from_destination(&fallback.logical),
        )
        .ok_or(UdpDispatchError::MappingCapacity)?;
        let open = dispatcher.open_destination(fallback, cancel).await?;
        return Ok((open, admission));
    };
    let outbound_index = plan.bucket.outbound_index;
    if matches!(plan.outbound_kind, ServerUdpOutboundKind::Blackhole) {
        return Ok((
            UdpOpen {
                outbound_index,
                connection: None,
                stream: None,
                udp_timeout_secs_override: plan.udp_timeout_secs_override,
            },
            Dedicated::default(),
        ));
    }
    let admission = Dedicated::reserve(destinations, plan.wire_target().destination_charge())
        .ok_or(UdpDispatchError::MappingCapacity)?;
    // Use the existing route, including sniffed names, target rewrites and
    // resolver scope. An explicit zero is also a route-level override.
    let mut opened = dispatcher
        .open_outbound_index(
            UdpOutboundOpenRequest {
                outbound_index,
                selection: Some(plan.outbound_kind),
                logical: plan.effective_target,
                allow_multi_target: false,
                deadline,
                scope: plan.resolver_scope,
                source,
            },
            cancel,
        )
        .await?;
    opened.udp_timeout_secs_override = plan
        .udp_timeout_secs_override
        .or(opened.udp_timeout_secs_override);
    Ok((opened, admission))
}

// The first write may be interrupted after kernel acceptance. Once started,
// retain the charge unless the writer guarantees the datagram was not sent.
struct InFlight(Option<Admission>);

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(admission) = self.0.take() {
            admission.commit();
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum UploadPath {
    FullCone,
    Dedicated,
}

impl UploadPath {
    pub(super) fn not_sent(self, error: &UdpDispatchError) -> bool {
        error.is_packet_rejection()
            || matches!(
                (self, error),
                (Self::FullCone, UdpDispatchError::Unsupported)
            )
    }

    pub(super) async fn submit(
        self,
        admission: Admission,
        write: impl Future<Output = Result<(), UdpDispatchError>>,
    ) -> Result<(), UdpDispatchError> {
        if !admission.pending() {
            return write.await;
        }
        let mut active = InFlight(Some(admission));
        let result = write.await;
        if result.as_ref().is_err_and(|error| self.not_sent(error)) {
            drop(active.0.take());
        }
        result
    }
}

#[cfg(test)]
mod tests;
