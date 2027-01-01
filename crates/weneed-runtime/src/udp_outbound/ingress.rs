// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Preserve the selected route from classification through opening. Looking
//! it up again could pick a different member of a rotating outbound group.

use super::{Dispatcher, Endpoint};
use crate::TcpDispatchError;
use crate::tcp_dispatcher::{DirectSocketTarget, check_dispatch_lifetime};
use std::net::SocketAddr;
use weneed_protocols::udp_hooks::{
    UdpDispatchError, UdpDispatcher, UdpFullConeOpenRequest, UdpIngressPath, UdpIngressRoute,
    UdpRouteBucket,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Destination, Host, InboundIdentity, Network, Resolver};

impl<R, S> Dispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    /// Packet-address carriers have always required a literal endpoint.
    /// Resolve once before choosing the association and use that result on
    /// the wire. Name-preserving carriers must not perform this lookup.
    pub(super) async fn project_packet_address(
        &self,
        plan: &mut crate::routing_resolution::NativeRoutePlan,
        deadline: std::time::Instant,
        cancel: &CancellationToken,
    ) -> Result<(), UdpDispatchError> {
        if matches!(plan.target.host(), Host::Domain(_))
            && matches!(
                self.udp_endpoint(plan.outbound_index)?,
                Endpoint::Vless {
                    packet_addr: true,
                    ..
                } | Endpoint::Vmess {
                    packet_addr: true,
                    ..
                }
            )
        {
            let remote = self
                .resolve_packet_addr_target(&plan.target, deadline, cancel)
                .await?;
            plan.target = Destination::new(Network::Udp, Host::Ip(remote.ip()), remote.port());
        }
        Ok(())
    }

    pub(super) async fn select_ingress_route(
        &self,
        req: &UdpFullConeOpenRequest<'_>,
        cancel: &CancellationToken,
        record_selection: bool,
    ) -> Result<UdpIngressRoute, UdpDispatchError> {
        check_dispatch_lifetime(req.deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
        let tag = req.inbound.as_deref().map_or("", InboundIdentity::tag);
        let alias = match req.raw_target {
            Some(raw) => self.udp_target_lease(raw.ip().to_canonical())?,
            None => None,
        };
        if let Some(lease) = alias.as_ref()
            && let Host::Domain(name) = req.logical.host()
            && !lease.matches(name)
        {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
        }
        let mut plan = match self.plan_full_cone_route(req, cancel).await {
            Ok(plan) => plan,
            Err(error) => {
                if record_selection && let UdpDispatchError::Dispatch(reason) = &error {
                    self.emit_udp_route_error_log(tag, req.source, &req.logical, *reason);
                }
                return Err(error);
            }
        };
        let index = plan.outbound_index;
        let (mapping, filtering) = plan
            .options
            .udp_nat
            .unwrap_or_default()
            .resolve(req.mapping, req.filtering);
        if plan.options.udp_disable_domain_unmapping == Some(true)
            && plan.options.address.is_none()
            && matches!(req.logical.host(), Host::Domain(_))
            && let Some(raw) = req.raw_target
            && !self.is_fake_ip_for_dns(req.dns.as_ref(), raw.ip())
        {
            // The caller asked to retain a real packet address, not to undo
            // a route's explicit port override or to expose a synthetic IP.
            let address = SocketAddr::new(
                raw.ip().to_canonical(),
                plan.options.port.unwrap_or(raw.port()),
            );
            plan.target = Destination::new(Network::Udp, Host::Ip(address.ip()), address.port());
            plan.direct_targets = Some(vec![DirectSocketTarget {
                address,
                source: self
                    .dial_sources
                    .get(index)
                    .copied()
                    .unwrap_or_default()
                    .for_address(address.ip()),
                verify_connected_peer: self.egress_filters.get(index).is_some_and(Option::is_some),
            }]);
        }
        if plan.target.port() == 0 {
            return Err(UdpDispatchError::Dispatch(
                TcpDispatchError::InvalidDestination,
            ));
        }
        self.project_packet_address(&mut plan, req.deadline, cancel)
            .await?;
        let path = match self.udp_endpoint(index)? {
            Endpoint::Blackhole => UdpIngressPath::Blackhole,
            Endpoint::Direct => {
                let targets = plan
                    .direct_targets
                    .take()
                    .ok_or(UdpDispatchError::Unsupported)?;
                let (remote, binding) = self
                    .select_direct_udp_target(
                        index,
                        targets,
                        req.dns.as_ref(),
                        &plan.options,
                        req.deadline,
                        cancel,
                    )
                    .await?;
                UdpIngressPath::Direct { remote, binding }
            }
            _ => UdpIngressPath::Proxy {
                mode: self
                    .outbound_udp_association_modes
                    .get(index)
                    .copied()
                    .unwrap_or_default(),
                multiple: plan.options.udp_connect != Some(true)
                    && self
                        .outbound_supports_multi_target_udp
                        .get(index)
                        .copied()
                        .unwrap_or(false),
            },
        };
        if alias.as_ref().is_some_and(|lease| !lease.is_current())
            || matches!(plan.target.host(), Host::Ip(ip) if self.is_fake_ip_for_dns(req.dns.as_ref(), *ip))
        {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::RouteRejected));
        }
        if record_selection {
            self.emit_udp_route_accepted_log(
                tag,
                index,
                req.source,
                &plan.target,
                &plan.audit_tags,
                plan.matched_asn.as_deref(),
            );
        }
        Ok(UdpIngressRoute {
            bucket: UdpRouteBucket {
                outbound_index: index,
                mapping,
                filtering,
            },
            path,
            target: plan.target,
            options: plan.options,
            scope: plan.resolver_scope.or(req.scope),
            group: plan.group_cancel,
            alias,
        })
    }
}
