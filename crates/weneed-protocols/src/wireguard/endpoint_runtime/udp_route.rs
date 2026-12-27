// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Both the full-cone preflight and a destination worker use the same
//! authenticated peer and the same original datagram for route selection.

use super::WireguardEndpointRuntime;
use crate::TcpDispatchError;
use crate::udp_hooks::{
    ServerUdpOutboundKind, ServerUdpRouteRequest, UdpDestinationOpenRequest, UdpDestinationOrigin,
    UdpDispatchError, UdpDispatcher, UdpOpen, UdpOutboundOpenRequest,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;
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

pub(super) async fn open(
    dispatcher: &dyn UdpDispatcher,
    request: ServerUdpRouteRequest,
    cancel: &CancellationToken,
) -> Result<UdpOpen, UdpDispatchError> {
    let deadline = request.deadline;
    let source = request.source;
    let fallback = UdpDestinationOpenRequest {
        logical: request.logical.clone(),
        deadline,
        scope: None,
        source,
        inbound: request.inbound.clone(),
        origin: UdpDestinationOrigin::Inbound { unassigned_host: false },
        principal: request.principal.clone(),
        initial_payload: None,
        dscp: None,
    };
    let plan = dispatcher.plan_server_udp_route(request, cancel).await?;
    if cancel.is_cancelled() {
        return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
    }
    let Some(plan) = plan else {
        return dispatcher.open_destination(fallback, cancel).await;
    };
    let outbound_index = plan.bucket.outbound_index;
    if matches!(plan.outbound_kind, ServerUdpOutboundKind::Blackhole) {
        return Ok(UdpOpen {
            outbound_index,
            connection: None,
            stream: None,
            udp_timeout_secs_override: plan.udp_timeout_secs_override,
        });
    }
    // Use the existing route, including sniffed names, target rewrites and
    // resolver scope. An explicit zero is also a route-level override.
    let mut opened = dispatcher.open_outbound_index(
        UdpOutboundOpenRequest {
            outbound_index,
            logical: plan.effective_target,
            allow_multi_target: false,
            deadline,
            scope: plan.resolver_scope,
            source,
        },
        cancel,
    ).await?;
    opened.udp_timeout_secs_override = plan.udp_timeout_secs_override.or(opened.udp_timeout_secs_override);
    Ok(opened)
}
