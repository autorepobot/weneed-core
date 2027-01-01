// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "udp-relay")]
mod associations;
#[cfg(feature = "udp-relay")]
mod claims;
#[cfg(feature = "udp-relay")]
mod dns;
#[cfg(feature = "udp-relay")]
mod full_cone;

#[cfg(feature = "udp-relay")]
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "udp-relay")]
use weneed_config_adapter::NativeTunUdpNatPolicy;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{Destination, Host, Network};

use super::super::stack::{
    AcceptedWgIcmpEcho, AcceptedWgTcpFlow, AcceptedWgUdpFlow, WgStackAcceptedReceivers,
};
use super::admission::{AdmittedPeer, FlowKind};
#[cfg(feature = "udp-relay")]
use super::udp_route::{Dedicated, DedicatedPacket, UploadPath};
use super::types::{
    DEFAULT_ICMP_TIMEOUT, WgIcmpRouteRequest, WgIcmpRouteTarget,
    WireguardEndpointRuntime, WireguardStartServices,
};
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, NativeUploadReady};
use crate::hooks::NullMuxObserver;
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost, SocksReplyVersion};
use crate::socks_raw_async_session::AsyncRawSocksSessionReport;
#[cfg(feature = "udp-relay")]
use crate::stats_hooks::{NewConnectionMetadata, StatsUserRef, format_destination};
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{
    IcmpEchoRequest, UdpDispatcher, UdpDispatchError, UdpFullConeOpen,
};
#[cfg(feature = "udp-relay")]
use crate::AdmittedPolicySession;
use crate::TcpDispatchError;

impl WireguardEndpointRuntime {
    /// Derives virtual-stack `(handshake_timeout, idle_timeout)` from `endpoints[].policy` /
    /// `general.connectionPolicy`, preserving `Duration::ZERO` as unlimited.
    pub(crate) fn effective_stack_timeouts(&self) -> (Duration, Duration) {
        let vals = self
            .policy_enforcer
            .inbound_values(self.plan.policy.as_deref(), None);
        (
            Duration::from_secs(vals.handshake_timeout_secs),
            Duration::from_secs(vals.conn_idle_timeout_secs),
        )
    }

    /// Derives per-flow inbound dispatch handshake deadline duration from
    /// `peers[].policy` > `endpoints[].policy` > `general.connectionPolicy`.
    pub(crate) fn effective_inbound_handshake_timeout(
        &self,
        user_policy: Option<&str>,
    ) -> Duration {
        let vals = self
            .policy_enforcer
            .inbound_values(self.plan.policy.as_deref(), user_policy);
        if vals.handshake_timeout_secs == 0 {
            Duration::from_hours(24)
        } else {
            Duration::from_secs(vals.handshake_timeout_secs)
        }
    }

    pub(super) fn effective_udp_idle_timeout(&self, user_policy: Option<&str>) -> Option<Duration> {
        match self.plan.settings.udp_timeout_secs {
            Some(0) => None,
            Some(secs) => Some(Duration::from_secs(secs)),
            None => {
                let merged = self.policy_enforcer.merge_session_policy(
                    self.plan.policy.as_deref(),
                    user_policy,
                    None,
                );
                (merged.udp_idle_timeout_secs > 0)
                    .then(|| Duration::from_secs(merged.udp_idle_timeout_secs))
            }
        }
    }

    /// Evaluates the full 5-level UDP idle timeout chain for inbound WireGuard UDP relays:
    /// route `udpTimeoutSecs` > explicit `endpoints[].settings.udpTimeoutSecs` >
    /// `minNonZero(peer/endpoint/global policy, outbound policy)`.
    #[cfg(feature = "udp-relay")]
    pub(crate) fn resolve_udp_idle_timeout(
        &self,
        user_policy: Option<&str>,
        route_override: Option<u64>,
        selected_outbound: Option<usize>,
        udp_dispatcher: Option<&Arc<dyn UdpDispatcher>>,
    ) -> Option<Duration> {
        if let Some(secs) = route_override {
            return (secs > 0).then(|| Duration::from_secs(secs));
        }
        if let Some(secs) = self.plan.settings.udp_timeout_secs {
            return (secs > 0).then(|| Duration::from_secs(secs));
        }
        let base = self.effective_udp_idle_timeout(user_policy);
        if let (Some(out_idx), Some(dispatcher)) = (selected_outbound, udp_dispatcher) {
            return dispatcher.tighten_udp_idle_with_outbound(base, out_idx);
        }
        base
    }

    /// Returns whether `ip` matches any configured local tunnel IP in `settings.address`.
    pub(super) fn owns_local_tunnel_ip(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        self.plan
            .settings
            .address
            .iter()
            .any(|(addr, _)| addr.to_canonical() == canonical)
    }

    pub(super) fn spawn_inbound_acceptors(
        self: &Arc<Self>,
        accepted: WgStackAcceptedReceivers,
        svc: WireguardStartServices,
        tasks: &mut tokio::task::JoinSet<bool>,
        stop: &CancellationToken,
        parent_cancel: &CancellationToken,
    ) {
        let svc = Arc::new(svc);
        let tcp = Arc::clone(self);
        let tcp_services = Arc::clone(&svc);
        tasks.spawn(super::flow_tasks::serve(
            accepted.tcp,
            stop.clone(),
            parent_cancel.clone(),
            move |flow, cancel| {
                let ep = Arc::clone(&tcp);
                let services = Arc::clone(&tcp_services);
                async move { Box::pin(ep.handle_inbound_tcp(flow, services, cancel)).await }
            },
        ));
        let udp = Arc::clone(self);
        let udp_services = Arc::clone(&svc);
        tasks.spawn(super::flow_tasks::serve(
            accepted.udp,
            stop.clone(),
            parent_cancel.clone(),
            move |flow, cancel| {
                let ep = Arc::clone(&udp);
                let services = Arc::clone(&udp_services);
                async move { ep.handle_inbound_udp(flow, services, cancel).await }
            },
        ));
        let icmp = Arc::clone(self);
        tasks.spawn(super::flow_tasks::serve_echoes(
            accepted.icmp,
            stop.clone(),
            parent_cancel.clone(),
            #[cfg(feature = "udp-relay")]
            Arc::clone(icmp.echo_budget()),
            move |flow, cancel| {
                if !icmp.plan.settings.icmp_relay {
                    return None;
                }
                let AdmittedPeer {
                    account_id, name, policy, capacity, ..
                } = icmp.admit_inbound_peer(
                    flow.peer_id, flow.src_ip, cancel, FlowKind::Icmp,
                ).ok()?;
                let ep = Arc::clone(&icmp);
                let services = Arc::clone(&svc);
                let principal = weneed_routing_core::InboundPrincipal::authenticated(
                    weneed_routing_core::OwnedInboundUser::Account {
                        protocol: weneed_routing_core::AccountProtocol::Wireguard,
                        account_id,
                        name,
                    },
                );
                Some(((policy, capacity), move |cancel| async move {
                    ep.handle_inbound_icmp(flow, services, cancel, principal).await;
                }))
            },
        ));
    }

    pub(super) async fn handle_inbound_tcp(
        &self,
        flow: AcceptedWgTcpFlow,
        svc: Arc<WireguardStartServices>,
        flow_cancel: CancellationToken,
    ) {
        let Ok(AdmittedPeer {
            account_id, name: peer_name, control, policy: admitted, capacity: _capacity,
        }) = self.admit_inbound_peer(flow.peer_id, flow.source.ip(), flow_cancel.clone(), FlowKind::Tcp)
        else {
            return;
        };

        // Preserve flow.destination verbatim (never rewrite settings.address IPs to 127.0.0.1 / ::1).
        let pending = PendingSocksConnect::for_inbound(
            SocksConnectHost::Ip(flow.destination.ip()),
            flow.destination.port(),
            Vec::new(),
            Some(Arc::clone(&self.identity)),
            weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Wireguard,
                    account_id: account_id.clone(),
                    name: peer_name.clone(),
                },
            ),
        );
        if !svc.tcp_dispatcher.accepts_target(pending.host()) {
            return;
        }
        let dns_hijack = svc
            .dns_hijack
            .clone()
            .or_else(|| svc.tcp_dispatcher.dns_hijack());
        let admitted_at = Instant::now();
        let deadline =
            admitted_at + self.effective_inbound_handshake_timeout(control.policy.as_deref());
        let (mut rd, mut wr) = tokio::io::split(flow.stream);
        match svc
            .tcp_dispatcher
            .precheck_static_route(&pending, Some(flow.source), deadline, &flow_cancel)
            .await
        {
            Ok(()) => {}
            Err(TcpDispatchError::DnsIntercept) => {
                let _admitted = admitted;
                let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    dns_hijack,
                    Arc::clone(&self.identity),
                    &pending,
                    Some(flow.source),
                    None,
                    &mut rd,
                    &mut wr,
                    Vec::new(),
                    &flow_cancel,
                )
                .await;
                return;
            }
            Err(_) => return,
        }

        let reg_guard = svc
            .tcp_dispatcher
            .raw_registry()
            .map(|reg| reg.register());
        let sess_id = reg_guard.as_ref().map(crate::vless_raw_state::SessionRegistration::id);

        let mut sniff_source =
            crate::native_socks_transport::BufferedStreamSniffSource::new(&mut rd, Vec::new());
        let outcome = svc
            .tcp_dispatcher
            .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
                pending: &pending,
                session_id: sess_id,
                deadline,
                cancel: &flow_cancel,
                scope: None,
                source: Some(flow.source),
                sniff_source: Some(&mut sniff_source),
                report_route_drop: true,
            })
            .await;
        let (sniff_prefix, sniff_protocol) = sniff_source.into_parts();
        let ready = match outcome {
            Ok(NativeDispatch::UploadReady(ready)) => ready,
            Err(TcpDispatchError::DnsIntercept) => {
                let _admitted = admitted;
                let _ = crate::native_socks_transport::serve_tcp_dns_hijack_split(
                    dns_hijack,
                    Arc::clone(&self.identity),
                    &pending,
                    Some(flow.source),
                    sniff_protocol,
                    &mut rd,
                    &mut wr,
                    sniff_prefix,
                    &flow_cancel,
                )
                .await;
                return;
            }
            _ => return,
        };

        let selected_outbound = ready.selected_outbound_index();
        let stream_timeouts = svc.tcp_dispatcher.effective_stream_timeouts(
            Some(&self.plan.tag),
            control.policy.as_deref(),
            selected_outbound,
        );
        let guarded = ready.with_policy_guard(Some(admitted), stream_timeouts);
        let mut report = AsyncRawSocksSessionReport::new_report();
        let observer = NullMuxObserver;
        let _ = Box::pin(guarded.serve_ready_split_io(
            &mut rd,
            &mut wr,
            flow.destination,
            sniff_prefix,
            SocksReplyVersion::V5,
            true,
            deadline,
            admitted_at,
            &flow_cancel,
            &observer,
            &mut report,
        ))
        .await;
        if self.stats.is_enabled() {
            let outbound_tag = selected_outbound
                .and_then(|idx| svc.outbound_tags.get(idx))
                .map(Box::as_ref);
            let counters = report.counters_mut();
            self.stats.record_bytes(
                Some(&self.plan.tag),
                outbound_tag,
                Some(account_id.as_ref()),
                counters.uplink.committed_bytes,
                counters.downlink.committed_bytes,
            );
        }
    }

    #[cfg(feature = "udp-relay")]
    fn count_udp_rejection(&self) {
        self.capacity_rejections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(feature = "udp-relay")]
    pub(super) async fn handle_inbound_udp(
        self: &Arc<Self>,
        flow: AcceptedWgUdpFlow,
        svc: Arc<WireguardStartServices>,
        flow_cancel: CancellationToken,
    ) {
        type Target = (SocketAddr, u64);
        type Destinations = crate::udp_hooks::RelaySet<Target, DedicatedPacket, (Target, bool)>;
        type Leases = HashMap<Target, Arc<crate::udp_hooks::UdpTargetLease>>;
        let Some(udp_dispatcher) = svc.udp_dispatcher.clone() else {
            return;
        };
        let peer_id = flow.peer_id;
        let flow_source = flow.source;
        let Ok(AdmittedPeer {
            account_id, name: peer_name, control, policy: admitted, capacity: _capacity,
        }) = self.admit_inbound_peer(peer_id, flow_source.ip(), flow_cancel.clone(), FlowKind::Udp)
        else {
            return;
        };
        let admitted = Arc::new(admitted);
        let user_policy: Option<Box<str>> = control.policy.clone();
        let handshake_timeout = self.effective_inbound_handshake_timeout(user_policy.as_deref());
        let idle_timeout = self.effective_udp_idle_timeout(user_policy.as_deref());
        let (mut inbound_rx, reply_sink) = flow.into_split();

        let udp_nat = self.plan.settings.udp_nat.unwrap_or_default();
        let use_full_cone = matches!(
            udp_nat.mapping,
            NativeTunUdpNatPolicy::EndpointIndependent | NativeTunUdpNatPolicy::AddressDependent
        );

        let mut destinations = Destinations::new();
        let mut leases = Leases::new();
        let targets = crate::udp_hooks::destinations::Destinations::new(self.resource_budgets.clone());
        let slots = crate::udp_hooks::slots::AssociationSlots::new();
        let reserve = || slots.acquire(|_| self.reserve_flow(FlowKind::Udp)).ok();
        let start_destination = |relays: &mut Destinations, aliases: &mut Leases, key: Target, packet| {
            let Some(slot) = reserve() else {
                self.count_udp_rejection();
                return;
            };
            let (dst_addr, _) = key;
            let Ok(alias) = udp_dispatcher.udp_target_lease(dst_addr.ip()) else { return };
            let (tx, mut rx) = tokio::sync::mpsc::channel(64);
            if tx.try_send(packet).is_err() {
                return;
            }
            let targets = targets.clone();
            let dispatcher = Arc::clone(&udp_dispatcher);
            let service = Arc::clone(&svc);
            let endpoint = Arc::clone(self);
            let account = account_id.clone();
            let name = peer_name.clone();
            let policy = user_policy.clone();
            let admission = Arc::clone(&admitted);
            let replies = reply_sink.clone();
            let cancel = flow_cancel.clone();
            if let Some(lease) = &alias {
                aliases.insert(key, Arc::clone(lease));
            }
            relays.spawn(key, tx, async move {
                let _slot = slot;
                let expired = endpoint.run_udp_dest_relay(
                    dst_addr,
                    alias.as_deref(),
                    &targets,
                    flow_source,
                    &mut rx,
                    &dispatcher,
                    &service,
                    &account,
                    &name,
                    policy.as_deref(),
                    &admission,
                    &replies,
                    handshake_timeout,
                    idle_timeout,
                    &cancel,
                ).await;
                (key, expired)
            });
        };
        let mut fc_fallback_dests: HashSet<SocketAddr> = HashSet::new();
        let mut fallback_epoch = udp_dispatcher.udp_route_epoch();
        let mut full_cone = associations::Associations::new(targets.clone());
        let (fc_fallback_tx, mut fc_fallback_rx) =
            tokio::sync::mpsc::channel::<full_cone::Fallback>(32);
        let mut last_active = tokio::time::Instant::now();

        loop {
            let outer_idle_active =
                idle_timeout.is_some() && full_cone.is_empty() && destinations.is_empty();
            let sleep_deadline = idle_timeout
                .and_then(|d| last_active.checked_add(d))
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_hours(24));
            tokio::select! {
                biased;
                () = flow_cancel.cancelled() => break,
                ended = destinations.completed() => {
                    if let Some((key, expired)) = ended {
                        if leases.remove(&key).is_some() && key.1 == fallback_epoch {
                            fc_fallback_dests.remove(&key.0);
                        }
                        if expired && full_cone.is_empty() && destinations.is_empty() {
                            break;
                        }
                    }
                }
                ended = full_cone.completed() => {
                    if ended == Some(true) && full_cone.is_empty() && destinations.is_empty() {
                        break;
                    }
                }
                Some((dst, payload, epoch, alias)) = fc_fallback_rx.recv() => {
                    if epoch != udp_dispatcher.udp_route_epoch() || alias.is_some_and(|lease| !lease.is_current()) {
                        continue;
                    }
                    fc_fallback_dests.insert(dst);
                    if let Some(packet) = destinations.offer((dst, epoch), DedicatedPacket::FromWriter(payload)) {
                        start_destination(&mut destinations, &mut leases, (dst, epoch), packet);
                    }
                }
                () = tokio::time::sleep_until(sleep_deadline), if outer_idle_active => break,
                pkt = inbound_rx.recv() => {
                    let Some(dgram) = pkt else { break };
                    last_active = tokio::time::Instant::now();
                    let dst_addr = dgram.dst;
                    let epoch = udp_dispatcher.udp_route_epoch();
                    if epoch != fallback_epoch {
                        fc_fallback_dests.clear();
                        fallback_epoch = epoch;
                    }
                    let key = (dst_addr, epoch);
                    if leases.get(&key).is_some_and(|lease| !lease.is_current()) {
                        leases.remove(&key);
                        destinations.retire_input(key);
                        fc_fallback_dests.remove(&dst_addr);
                    }
                    if !use_full_cone || fc_fallback_dests.contains(&dst_addr) || destinations.contains(key) {
                        if let Some(payload) = destinations.offer(key, DedicatedPacket::Incoming(dgram.payload)) {
                            start_destination(&mut destinations, &mut leases, key, payload);
                        }
                        continue;
                    }
                    let dest = Destination::new(Network::Udp, Host::Ip(dst_addr.ip()), dst_addr.port());
                    let Some(deadline) = Instant::now().checked_add(handshake_timeout) else {
                        continue;
                    };
                    let request = crate::udp_hooks::UdpFullConeOpenRequest {
                        logical: dest.clone(),
                        raw_target: Some(dst_addr),
                        mapping: udp_nat.mapping,
                        filtering: udp_nat.filtering,
                        deadline,
                        scope: None,
                        source: Some(flow_source),
                        inbound: Some(Arc::clone(&self.identity)),
                        principal: super::udp_route::principal(&account_id, &peer_name),
                        dns: None,
                        initial_payload: None,
                        dscp: None,
                    };
                    let run = |open, incoming| {
                        let dispatcher = Arc::clone(&udp_dispatcher);
                        let endpoint = Arc::clone(self);
                        let services = Arc::clone(&svc);
                        let account = account_id.clone();
                        let name = peer_name.clone();
                        let policy = user_policy.clone();
                        let admission = Arc::clone(&admitted);
                        let replies = reply_sink.clone();
                        let fallback = fc_fallback_tx.clone();
                        let stop = flow_cancel.clone();
                        async move {
                            endpoint.run_full_cone_relay(
                                open, dest, flow_source, incoming, &dispatcher, &services,
                                &account, &name, policy.as_deref(), &admission, &replies,
                                &fallback, &stop,
                            ).await
                        }
                    };
                    let dispatched = tokio::select! {
                        biased;
                        () = flow_cancel.cancelled() => break,
                        result = full_cone.offer(
                            &udp_dispatcher, request, dgram.payload, &flow_cancel, reserve, run,
                        ) => result,
                    };
                    // Refusal and setup errors do not authorize fallback.
                    match dispatched {
                        Ok(Some(payload)) => {
                            fc_fallback_dests.insert(dst_addr);
                            start_destination(&mut destinations, &mut leases, key, DedicatedPacket::Incoming(payload));
                        }
                        Err(UdpDispatchError::MappingCapacity) => self.count_udp_rejection(),
                        Ok(None) | Err(_) => {}
                    }
                }
            }
        }
        flow_cancel.cancel();
        destinations.stop().await;
        full_cone.stop().await;
    }

    #[cfg(feature = "udp-relay")]
    #[allow(
        clippy::too_many_arguments,
        reason = "the association borrows its peer policy, counters and response channels"
    )]
    async fn run_full_cone_relay(
        &self,
        mut open: UdpFullConeOpen,
        first_dest: Destination,
        flow_source: SocketAddr,
        mut rx: tokio::sync::mpsc::Receiver<full_cone::Upload>,
        udp_dispatcher: &Arc<dyn UdpDispatcher>,
        svc: &WireguardStartServices,
        account_id: &str,
        peer_name: &str,
        user_policy: Option<&str>,
        admitted: &AdmittedPolicySession,
        reply_sink: &crate::wireguard::stack::WgInboundUdpReply,
        fallback_tx: &tokio::sync::mpsc::Sender<full_cone::Fallback>,
        flow_cancel: &CancellationToken,
    ) -> bool {
        let idle_timeout = self.resolve_udp_idle_timeout(
            user_policy,
            open.udp_timeout_secs_override,
            Some(open.outbound_index),
            Some(udp_dispatcher),
        );
        let outbound_tag = svc
            .outbound_tags
            .get(open.outbound_index)
            .map(Box::as_ref);
        let user_ref = StatsUserRef::Account {
            protocol: weneed_routing_core::AccountProtocol::Wireguard,
            account_id,
            name: (!peer_name.is_empty()).then_some(peer_name),
        };
        if self.stats.is_enabled() {
            let dispatch_ip = (!self.stats.needs_session_guard()).then_some(flow_source.ip());
            self.stats.record_dispatch(
                Some(&self.plan.tag),
                outbound_tag,
                Some(user_ref),
                dispatch_ip,
            );
        }
        let _conn_guard = if self.stats.needs_session_guard() {
            let meta = NewConnectionMetadata {
                inbound_tag: Some(self.plan.tag.clone()),
                outbound_tag: outbound_tag.map(Into::into),
                network: "udp",
                source: Some(flow_source),
                target: format_destination(&first_dest).into_boxed_str(),
                account_id: None,
                account_name: None,
                matched_asn: None,
            }
            .with_user(user_ref);
            self.stats
                .open_connection_with_cancel(meta, Some(flow_cancel.clone()))
        } else {
            None
        };
        let (up_bytes, down_bytes, idle_expired) = full_cone::transfer(
            &mut open,
            &mut rx,
            fallback_tx,
            flow_cancel,
            idle_timeout,
            admitted.rate_limiter().map(Arc::as_ref),
            |reply| reply_sink.send_reply(reply.source, flow_source, reply.payload),
        )
        .await;
        self.stats.record_bytes(
            Some(&self.plan.tag),
            outbound_tag,
            Some(account_id),
            up_bytes,
            down_bytes,
        );
        idle_expired
    }

    #[cfg(not(feature = "udp-relay"))]
    #[allow(
        clippy::unused_self,
        reason = "matches method signature of udp-relay handle_inbound_udp"
    )]
    pub(super) fn handle_inbound_udp(
        self: &Arc<Self>,
        _flow: AcceptedWgUdpFlow,
        _svc: Arc<WireguardStartServices>,
        _stop: CancellationToken,
    ) -> impl std::future::Future<Output = ()> {
        std::future::ready(())
    }

    #[cfg(feature = "udp-relay")]
    #[allow(
        clippy::too_many_arguments,
        reason = "The association borrows live routing, peer policy and response handles"
    )]
    pub(super) async fn run_udp_dest_relay(
        &self,
        dst_addr: SocketAddr,
        alias: Option<&crate::udp_hooks::UdpTargetLease>,
        targets: &crate::udp_hooks::destinations::Destinations,
        flow_source: SocketAddr,
        rx: &mut tokio::sync::mpsc::Receiver<DedicatedPacket>,
        udp_dispatcher: &Arc<dyn UdpDispatcher>,
        svc: &WireguardStartServices,
        account_id: &str,
        peer_name: &str,
        user_policy: Option<&str>,
        admitted: &AdmittedPolicySession,
        reply_sink: &crate::wireguard::stack::WgInboundUdpReply,
        handshake_timeout: Duration,
        idle_timeout: Option<Duration>,
        flow_cancel: &CancellationToken,
    ) -> bool {
        let current = || alias.is_none_or(crate::udp_hooks::UdpTargetLease::is_current);
        let dest = Destination::new(Network::Udp, Host::Ip(dst_addr.ip()), dst_addr.port());
        let first_pkt = tokio::select! {
            biased;
            () = flow_cancel.cancelled() => return false,
            pkt = rx.recv() => match pkt {
                Some(p) => p,
                None => return false,
            },
        };
        if !current() {
            return false;
        }
        let request = self.udp_route_request(
            dest.clone(), flow_source, account_id, peer_name, first_pkt.bytes().to_vec(),
            Instant::now() + handshake_timeout,
        );
        let open_res = tokio::select! {
            biased;
            () = flow_cancel.cancelled() => return false,
            opened = super::udp_route::open(udp_dispatcher.as_ref(), request, targets, flow_cancel) => opened,
        };
        let mut idle_expired = false;
        match open_res {
            Err(UdpDispatchError::MappingCapacity) => self.count_udp_rejection(),
            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => {
                let hijack = svc
                    .dns_hijack
                    .clone()
                    .or_else(|| udp_dispatcher.dns_hijack());
                if let Some(hijack) = hijack
                    && let Ok(dns) = hijack.for_inbound(Arc::clone(&self.identity))
                {
                    let key = weneed_platform_net::connection_budget::UdpDestKey::from_destination(&dest);
                    let Some(admission) = Dedicated::reserve(targets, key) else {
                        self.count_udp_rejection();
                        return false;
                    };
                    let user_ref = StatsUserRef::Account {
                        protocol: weneed_routing_core::AccountProtocol::Wireguard,
                        account_id,
                        name: (!peer_name.is_empty()).then_some(peer_name),
                    };
                    if self.stats.is_enabled() {
                        self.stats.record_dispatch(
                            Some(&self.plan.tag), None, Some(user_ref), Some(flow_source.ip()),
                        );
                    }
                    let exchange = dns::Exchange {
                        source: flow_source,
                        target: dst_addr,
                        user: weneed_routing_core::OwnedInboundUser::Account {
                            protocol: weneed_routing_core::AccountProtocol::Wireguard,
                            account_id: Box::from(account_id),
                            name: Box::from(peer_name),
                        },
                        alias,
                        replies: reply_sink,
                        limiter: admitted.rate_limiter().map(Arc::as_ref),
                        stop: flow_cancel,
                        idle: idle_timeout,
                    };
                    let (up_bytes, down_bytes, expired) =
                        exchange.transfer(&dns, admission, first_pkt, rx, || self.count_udp_rejection()).await;
                    idle_expired = expired;
                    self.stats.record_bytes(
                        Some(&self.plan.tag),
                        None,
                        Some(account_id),
                        up_bytes,
                        down_bytes,
                    );
                }
            }
            Ok((open, mut destination)) => {
                let Some(conn) = open.connection else {
                    return false;
                };
                let effective_idle = self.resolve_udp_idle_timeout(
                    user_policy,
                    open.udp_timeout_secs_override,
                    Some(open.outbound_index),
                    Some(udp_dispatcher),
                );
                let _permit = open.stream;
                let outbound_tag = svc
                    .outbound_tags
                    .get(open.outbound_index)
                    .map(Box::as_ref);
                let user_ref = StatsUserRef::Account {
                    protocol: weneed_routing_core::AccountProtocol::Wireguard,
                    account_id,
                    name: (!peer_name.is_empty()).then_some(peer_name),
                };
                if self.stats.is_enabled() {
                    self.stats.record_dispatch(
                        Some(&self.plan.tag),
                        outbound_tag,
                        Some(user_ref),
                        Some(flow_source.ip()),
                    );
                }
                let _conn_guard = if self.stats.connections_tracking_enabled() {
                    let meta = NewConnectionMetadata {
                        inbound_tag: Some(self.plan.tag.clone()),
                        outbound_tag: outbound_tag.map(Into::into),
                        network: "udp",
                        source: Some(flow_source),
                        target: format_destination(&dest).into_boxed_str(),
                        account_id: None,
                        account_name: None,
                        matched_asn: None,
                    }
                    .with_user(user_ref);
                    self.stats
                        .open_connection_with_cancel(meta, Some(flow_cancel.clone()))
                } else {
                    None
                };

                let (mut reader, mut writer) = conn.split();
                let mut up_bytes = 0u64;
                let mut down_bytes = 0u64;
                if !current() {
                    rx.close();
                    drop(reader);
                    writer.retire(flow_cancel).await;
                    return false;
                }
                let limiter = admitted.rate_limiter().map(Arc::as_ref);
                if let Some(grant) = destination.packet(&first_pkt, limiter, || self.count_udp_rejection()) {
                    let upload = UploadPath::Dedicated.submit(grant, writer.send(first_pkt.bytes()));
                    if upload.await.is_err() {
                        return false;
                    }
                    up_bytes = up_bytes.saturating_add(first_pkt.bytes().len() as u64);
                }
                let mut last_active = tokio::time::Instant::now();
                loop {
                    let sleep_deadline = effective_idle
                        .and_then(|d| last_active.checked_add(d))
                        .unwrap_or_else(|| {
                            tokio::time::Instant::now() + Duration::from_hours(24)
                        });
                    tokio::select! {
                        biased;
                        () = flow_cancel.cancelled() => break,
                        () = tokio::time::sleep_until(sleep_deadline), if effective_idle.is_some() => {
                            idle_expired = true;
                            break;
                        }
                        nxt = rx.recv() => {
                            let Some(pkt) = nxt else { break };
                            if !current() {
                                break;
                            }
                            let Some(grant) = destination.packet(&pkt, limiter, || self.count_udp_rejection()) else {
                                continue;
                            };
                            let upload = UploadPath::Dedicated.submit(grant, writer.send(pkt.bytes()));
                            if upload.await.is_err() {
                                break;
                            }
                            up_bytes = up_bytes.saturating_add(pkt.bytes().len() as u64);
                            last_active = tokio::time::Instant::now();
                        }
                        res = reader.recv() => {
                            match res {
                                Ok(pkt) => {
                                    if !current() {
                                        break;
                                    }
                                    if let Some(limiter) = admitted.rate_limiter()
                                        && limiter.try_consume_udp_download(pkt.len()).is_err()
                                    {
                                        continue;
                                    }
                                    if reply_sink.send_reply(dst_addr, flow_source, pkt.clone()).await.is_err() {
                                        break;
                                    }
                                    down_bytes = down_bytes.saturating_add(pkt.len() as u64);
                                    last_active = tokio::time::Instant::now();
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                rx.close();
                drop(reader);
                writer.retire(flow_cancel).await;
                self.stats.record_bytes(
                    Some(&self.plan.tag),
                    outbound_tag,
                    Some(account_id),
                    up_bytes,
                    down_bytes,
                );
            }
            Err(_) => {}
        }
        idle_expired
    }

    pub(super) async fn handle_inbound_icmp(
        &self,
        echo: AcceptedWgIcmpEcho,
        svc: Arc<WireguardStartServices>,
        flow_cancel: CancellationToken,
        principal: weneed_routing_core::InboundPrincipal,
    ) {
        if flow_cancel.is_cancelled() {
            return;
        }
        let deadline = Instant::now() + DEFAULT_ICMP_TIMEOUT;
        let target = svc
            .icmp_router
            .route_icmp(WgIcmpRouteRequest {
                inbound: &self.identity,
                source: Some(SocketAddr::new(echo.src_ip, 0)),
                principal: principal.clone(),
                dst_ip: echo.dst_ip,
                dscp: echo.dscp,
                deadline,
                cancel: &flow_cancel,
            })
            .await;
        if flow_cancel.is_cancelled() || Instant::now() >= deadline {
            return;
        }
        let Some(local_stack) = self
            .stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        match target {
            WgIcmpRouteTarget::Reply => {
                let _ = local_stack
                    .send_icmp_echo_reply(
                        echo.dst_ip,
                        echo.src_ip,
                        echo.id,
                        echo.seq,
                        &echo.payload,
                    )
                    .await;
            }
            WgIcmpRouteTarget::Blocked => {
                // Explicit reject/blackhole/blocked ICMP route: drop immediately.
                // Never forward through `udp_dispatcher.forward_icmp_echo(...)`.
            }
            WgIcmpRouteTarget::Direct {
                target_ip,
                network_selection: _,
            } => {
                // Only reply locally if destination IP was not rewritten to an external target
                // and explicitly belongs to this endpoint's configured settings.address;
                // external or overrideAddress destinations are forwarded via `direct` OS ICMP Echo
                // (applying `overrideAddress`, `networkSelection`, `dscp`, and `egressFilter`).
                if target_ip == echo.dst_ip && self.owns_local_tunnel_ip(echo.dst_ip) {
                    let _ = local_stack
                        .send_icmp_echo_reply(
                            echo.dst_ip,
                            echo.src_ip,
                            echo.id,
                            echo.seq,
                            &echo.payload,
                        )
                        .await;
                } else {
                    #[cfg(feature = "udp-relay")]
                    if let Some(udp_dispatcher) = svc.udp_dispatcher.as_ref()
                        && let Ok(Some(reply_payload)) = udp_dispatcher
                            .forward_icmp_echo(
                                IcmpEchoRequest {
                                    source: Some(SocketAddr::new(echo.src_ip, 0)),
                                    inbound: Some(Arc::clone(&self.identity)),
                                    principal,
                                    dst_ip: echo.dst_ip,
                                    identifier: echo.id,
                                    sequence: echo.seq,
                                    payload: echo.payload,
                                    timeout: deadline.saturating_duration_since(Instant::now()),
                                    explicit_outbound: None,
                                    dscp: echo.dscp,
                                },
                                &flow_cancel,
                            )
                            .await
                        && !flow_cancel.is_cancelled()
                        && Instant::now() < deadline
                    {
                        let _ = local_stack
                            .send_icmp_echo_reply(
                                echo.dst_ip,
                                echo.src_ip,
                                echo.id,
                                echo.seq,
                                &reply_payload,
                            )
                            .await;
                    }
                }
            }
            WgIcmpRouteTarget::Wireguard {
                endpoint: target_ep,
                target_ip,
            } => {
                if std::ptr::eq(Arc::as_ptr(&target_ep), self) {
                    if self.owns_local_tunnel_ip(target_ip) {
                        let _ = local_stack
                            .send_icmp_echo_reply(
                                echo.dst_ip,
                                echo.src_ip,
                                echo.id,
                                echo.seq,
                                &echo.payload,
                            )
                            .await;
                    }
                    return;
                }
                if target_ep
                    .ping(
                        target_ip,
                        echo.id,
                        echo.seq,
                        echo.payload.clone(),
                        DEFAULT_ICMP_TIMEOUT,
                    )
                    .await
                    .is_ok()
                {
                    let _ = local_stack
                        .send_icmp_echo_reply(
                            echo.dst_ip,
                            echo.src_ip,
                            echo.id,
                            echo.seq,
                            &echo.payload,
                        )
                        .await;
                }
            }
        }
    }

    // ─── Live Peer CRUD & API Synchronization ──────────────────────────────────

}
