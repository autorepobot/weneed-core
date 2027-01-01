// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Zero-side-effect unaddressed multi-target UDP pre-open through the 3-valued
//! ordered router, committing outbound group selection at most once and handing
//! the pre-opened association and [`PreopenedUdpRoutePlanner`] seed to
//! [`weneed_protocols::adaptive_udp_nat_pool::AdaptiveUdpNatPool`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use weneed_config_adapter::{NativeTunUdpNatPolicy, UdpAssociationMode};
use weneed_protocols::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session;
use weneed_protocols::udp_hooks::{
    PreopenedMultiTargetUdp, PreopenedRouteCancel, PreopenedUdpRoutePlanner,
    ServerUdpOutboundKind, ServerUdpRoutePlan,
    UdpDispatchError, UdpRouteBucket, UnaddressedMultiTargetUdpRequest,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, InboundIdentity, Network, Resolver, RouteOptions,
};

use super::{Dispatcher, Endpoint, udp_node_fault};
use crate::native_socks_transport::NativeFuture;
use crate::outbound_group::GroupCancellation;
use crate::tcp_dispatcher::check_dispatch_lifetime;
use crate::{TcpDispatchError, TcpDispatcher};

struct CommittedUnaddressedUdpRoute<R, S> {
    dispatcher: Arc<TcpDispatcher<R, S>>,
    log_runtime: Arc<crate::LogRuntime>,
    inbound: Arc<InboundIdentity>,
    source: Option<SocketAddr>,
    outbound_index: usize,
    assoc_mode: UdpAssociationMode,
    options: RouteOptions,
    group_cancel: Option<GroupCancellation>,
    audit_tags: Box<[Box<str>]>,
    matched_asn: Option<Box<str>>,
    telemetry_emitted: AtomicBool,
}

impl<R, S> PreopenedUdpRoutePlanner for CommittedUnaddressedUdpRoute<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn plan_preopened_packet(
        &self,
        logical: &Destination,
        base_mapping: NativeTunUdpNatPolicy,
        base_filtering: NativeTunUdpNatPolicy,
    ) -> Result<ServerUdpRoutePlan, UdpDispatchError> {
        if self
            .group_cancel
            .as_ref()
            .is_some_and(GroupCancellation::is_cancelled)
        {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
        }
        let logical_dest = self
            .dispatcher
            .resolve_fake_ip_udp_dest(logical)
            .map_err(UdpDispatchError::Dispatch)?;
        let effective_target = self
            .options
            .destination(&logical_dest)
            .unwrap_or(logical_dest);
        if effective_target.port() == 0 {
            return Err(UdpDispatchError::Dispatch(
                TcpDispatchError::InvalidDestination,
            ));
        }
        if !self.telemetry_emitted.swap(true, Ordering::AcqRel) {
            self.dispatcher.emit_unaddressed_udp_route_telemetry(
                &self.inbound,
                self.source,
                self.outbound_index,
                &effective_target,
                &self.audit_tags,
                self.matched_asn.as_deref(),
            );
            if !self.dispatcher.has_log_runtime() && self.log_runtime.access_enabled() {
                self.log_runtime.emit_access(&crate::AccessLogRecord {
                    inbound_tag: self.inbound.tag(),
                    outbound_tag: self.dispatcher.outbound_tag_at(self.outbound_index),
                    network: Network::Udp,
                    source: self.source,
                    target: &effective_target,
                    action: "route",
                    audit_tags: &self.audit_tags,
                    matched_asn: self.matched_asn.as_deref(),
                    result: "accepted",
                });
            }
        }
        let (mapping, filtering) = self
            .options
            .udp_nat
            .unwrap_or_default()
            .resolve(base_mapping, base_filtering);
        Ok(ServerUdpRoutePlan {
            bucket: UdpRouteBucket {
                outbound_index: self.outbound_index,
                mapping,
                filtering,
            },
            effective_target,
            outbound_kind: ServerUdpOutboundKind::Proxy {
                group_cancel: self.group_cancel.clone().map(Arc::new),
                supports_multi_target: true,
                assoc_mode: self.assoc_mode,
            },
            resolver_scope: None,
            udp_timeout_secs_override: self.options.udp_timeout_secs,
            udp_disable_domain_unmapping: self.options.udp_disable_domain_unmapping == Some(true),
        })
    }
}

impl<R, S> Dispatcher<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    pub(super) fn try_open_unaddressed_inner<'a>(
        &'a self,
        req: UnaddressedMultiTargetUdpRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<PreopenedMultiTargetUdp>, UdpDispatchError>> {
        let inbound_tag_owned: Box<str> = req.inbound_tag.into();
        let inbound = Arc::clone(&req.inbound);
        let udp_nat = req.udp_nat;
        let source = req.source;
        let local_addr = req.local_addr;
        let deadline = req.deadline;
        Box::pin(async move {
            check_dispatch_lifetime(deadline, cancel).map_err(UdpDispatchError::Dispatch)?;
            let Some(plan) = self
                .routes
                .try_plan_unaddressed_udp(&req, cancel, |leaf_idx| {
                    matches!(
                        self.udp_endpoint(leaf_idx),
                        Ok(Endpoint::Relay(adapter))
                            if adapter.supports_multiple_targets()
                                && adapter.supports_unaddressed_preopen()
                    )
                })
                .await
                .map_err(UdpDispatchError::Dispatch)?
            else {
                return Ok(None);
            };
            if plan
                .group_cancel
                .as_ref()
                .is_some_and(GroupCancellation::is_cancelled)
            {
                return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
            }
            let leaf_index = plan.outbound_index;
            let Ok(Endpoint::Relay(adapter)) = self.udp_endpoint(leaf_index) else {
                return Ok(None);
            };
            let adapter = Arc::clone(adapter);
            let Some(open_fut) = adapter.open_unaddressed_multi_target(deadline, cancel) else {
                return Ok(None);
            };
            let session_permit = reserve_inbound_udp_nat_session(
                Some(&self.resource_budgets),
                &inbound_tag_owned,
                udp_nat,
            )?;
            let inbound_local_ip = local_addr
                .or_else(weneed_protocols::udp_hooks::current_udp_inbound_local_addr)
                .map(|addr| addr.ip().to_canonical());
            let inbound_ctx = crate::platform_network::InboundSourceContext {
                client_peer_ip: source.map(|s| s.ip().to_canonical()),
                inbound_local_ip,
            };
            let open_res =
                crate::platform_network::with_inbound_source_context(inbound_ctx, open_fut).await;
            if let Some(groups) = self.routes.outbound_groups() {
                match &open_res {
                    Ok(_) => groups.record_udp_result(leaf_index, true),
                    Err(err) if udp_node_fault(err) => groups.record_udp_result(leaf_index, false),
                    Err(_) => {}
                }
            }
            let (raw_reader, raw_writer) =
                open_res.map_err(|error| UdpDispatchError::Selected {
                    index: leaf_index,
                    error: Box::new(error),
                })?;
            let assoc_mode = self
                .outbound_udp_association_modes
                .get(leaf_index)
                .copied()
                .unwrap_or_default();
            let route_cancel = plan.group_cancel.as_ref().map(|gc| {
                PreopenedRouteCancel::new(super::connections::link_group_cancellation_only(
                    gc.clone(),
                ))
            });
            let route_planner: Arc<dyn PreopenedUdpRoutePlanner> =
                Arc::new(CommittedUnaddressedUdpRoute {
                    dispatcher: self.routes.dispatcher_arc(),
                    log_runtime: Arc::clone(&self.log_runtime),
                    inbound,
                    source,
                    outbound_index: leaf_index,
                    assoc_mode,
                    options: plan.options,
                    group_cancel: plan.group_cancel,
                    audit_tags: plan.audit_tags,
                    matched_asn: plan.matched_asn,
                    telemetry_emitted: AtomicBool::new(false),
                });
            Ok(Some(PreopenedMultiTargetUdp {
                outbound_index: leaf_index,
                reader: raw_reader,
                writer: raw_writer,
                // The caller's flow entry already holds the global StreamPermit for this session.
                stream: None,
                session_permit,
                route_cancel,
                route_planner,
            }))
        })
    }
}
