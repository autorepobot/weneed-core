// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "udp-relay")]
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::NativeAccountControl;
#[cfg(feature = "udp-relay")]
use weneed_config_adapter::NativeTunUdpNatPolicy;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::{Destination, Host, Network};

use super::super::stack::{
    AcceptedWgIcmpEcho, AcceptedWgTcpFlow, AcceptedWgUdpFlow, WgStackAcceptedReceivers,
};
use super::types::{
    DEFAULT_ICMP_TIMEOUT, MAX_ACTIVE_CANCELS_PER_PEER, WgIcmpRouteRequest, WgIcmpRouteTarget, WireguardEndpointRuntime,
    WireguardStartServices, spawn_linked_flow_cancel,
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
use crate::{AdmittedPolicySession, TcpDispatchError};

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
        mut accepted: WgStackAcceptedReceivers,
        svc: WireguardStartServices,
        tasks: &mut tokio::task::JoinSet<()>,
        stop: &CancellationToken,
        parent_cancel: &CancellationToken,
    ) {
        let svc = Arc::new(svc);
        // TCP acceptor
        {
            let ep = Arc::clone(self);
            let svc = Arc::clone(&svc);
            let s = stop.clone();
            let p = parent_cancel.clone();
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = p.cancelled() => break,
                        () = s.cancelled() => break,
                        maybe = accepted.tcp.recv() => {
                            let Some(flow) = maybe else { break };
                            let ep_c = Arc::clone(&ep);
                            let svc_c = Arc::clone(&svc);
                            let stop_c = s.clone();
                            tokio::spawn(async move {
                                Box::pin(ep_c.handle_inbound_tcp(flow, svc_c, stop_c)).await;
                            });
                        }
                    }
                }
            });
        }
        // UDP acceptor
        {
            let ep = Arc::clone(self);
            let svc = Arc::clone(&svc);
            let s = stop.clone();
            let p = parent_cancel.clone();
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = p.cancelled() => break,
                        () = s.cancelled() => break,
                        maybe = accepted.udp.recv() => {
                            let Some(flow) = maybe else { break };
                            let ep_c = Arc::clone(&ep);
                            let svc_c = Arc::clone(&svc);
                            let stop_c = s.clone();
                            tokio::spawn(async move {
                                ep_c.handle_inbound_udp(flow, svc_c, stop_c).await;
                            });
                        }
                    }
                }
            });
        }
        // ICMP Echo acceptor
        {
            let ep = Arc::clone(self);
            let svc = Arc::clone(&svc);
            let s = stop.clone();
            let p = parent_cancel.clone();
            tasks.spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = p.cancelled() => break,
                        () = s.cancelled() => break,
                        maybe = accepted.icmp.recv() => {
                            let Some(echo) = maybe else { break };
                            let ep_c = Arc::clone(&ep);
                            let svc_c = Arc::clone(&svc);
                            let stop_c = s.clone();
                            tokio::spawn(async move {
                                ep_c.handle_inbound_icmp(echo, svc_c, stop_c).await;
                            });
                        }
                    }
                }
            });
        }
    }

    pub(super) async fn admit_inbound_peer(
        &self,
        peer_id: u32,
        src_ip: IpAddr,
        flow_cancel: CancellationToken,
    ) -> Option<(Box<str>, Box<str>, NativeAccountControl, AdmittedPolicySession)> {
        let now_ms = self.ntp_clock.now_unix_ms();
        let mut resolved_account_id = {
            let guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.by_peer_id.get(&peer_id).cloned()
        };
        if resolved_account_id.is_none() {
            let handle = self
                .device_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            if let Some(handle) = handle
                && let Some(snap) = handle.get_peer_snapshot(peer_id).await
            {
                let mut guard = self
                    .peers
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(entry) = guard.by_account.get_mut(&snap.account_id) {
                    entry.peer_id = Some(peer_id);
                    guard.by_peer_id.insert(peer_id, snap.account_id.clone());
                    resolved_account_id = Some(snap.account_id);
                }
            }
        }
        let account_id = resolved_account_id?;
        let (name, control) = {
            let mut guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard.by_account.get_mut(&account_id)?;
            if !entry.plan.control.is_active_at(now_ms) {
                return None;
            }
            entry.cancels.retain(|c| !c.is_cancelled());
            if entry.cancels.len() < MAX_ACTIVE_CANCELS_PER_PEER {
                entry.cancels.push(flow_cancel);
            }
            (entry.plan.name.clone(), entry.plan.control.clone())
        };
        let Ok(admitted) = self.policy_enforcer.admit_session(
            &self.plan.tag,
            self.plan.policy.as_deref(),
            Some((account_id.as_ref(), &control)),
            Some(src_ip),
        ) else {
            return None;
        };
        Some((account_id, name, control, admitted))
    }

    pub(super) async fn handle_inbound_tcp(
        &self,
        flow: AcceptedWgTcpFlow,
        svc: Arc<WireguardStartServices>,
        stop: CancellationToken,
    ) {
        let flow_cancel = spawn_linked_flow_cancel(&stop);
        let Some((account_id, peer_name, control, admitted)) = self
            .admit_inbound_peer(flow.peer_id, flow.source.ip(), flow_cancel.clone())
            .await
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
        let (mut rd, mut wr) = tokio::io::split(flow.stream);
        match svc
            .tcp_dispatcher
            .precheck_static_route(&pending, Some(flow.source), &flow_cancel)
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

        let Ok(_stream_permit) = self.streams.reserve() else {
            return;
        };
        let admitted_at = Instant::now();
        let deadline =
            admitted_at + self.effective_inbound_handshake_timeout(control.policy.as_deref());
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
    #[allow(clippy::too_many_lines, reason = "dispatches Full-Cone NAT, DNS hijack, and per-dest UDP associations")]
    pub(super) async fn handle_inbound_udp(
        self: &Arc<Self>,
        flow: AcceptedWgUdpFlow,
        svc: Arc<WireguardStartServices>,
        stop: CancellationToken,
    ) {
        let Some(udp_dispatcher) = svc.udp_dispatcher.clone() else {
            return;
        };
        let _core_udp_permit = match &self.resource_budgets {
            Some(budgets) => match budgets.reserve_udp_session() {
                Some(p) => Some(p),
                None => return,
            },
            None => None,
        };
        let _session_permit = match &self.udp_sessions {
            Some(budget) => match budget.reserve() {
                Some(p) => Some(p),
                None => return,
            },
            None => None,
        };
        let flow_cancel = spawn_linked_flow_cancel(&stop);
        let peer_id = flow.peer_id;
        let flow_source = flow.source;
        let Some((account_id, peer_name, control, admitted)) = self
            .admit_inbound_peer(peer_id, flow_source.ip(), flow_cancel.clone())
            .await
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

        let mut dest_txs: HashMap<SocketAddr, tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
        let mut fc_fallback_dests: HashSet<SocketAddr> = HashSet::new();
        let mut fc_checked_dests: HashSet<SocketAddr> = HashSet::new();
        let mut dest_tracker =
            weneed_platform_net::connection_budget::UdpDestinationTracker::new(self.resource_budgets.clone());
        let mut full_cone_tx: Option<tokio::sync::mpsc::Sender<(SocketAddr, Vec<u8>)>> = None;
        let (dead_tx, mut dead_rx) = tokio::sync::mpsc::channel::<(SocketAddr, bool)>(32);
        let (fc_fallback_tx, mut fc_fallback_rx) =
            tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(32);
        let (fc_closed_tx, mut fc_closed_rx) = tokio::sync::mpsc::channel::<bool>(2);
        let mut sub_tasks = tokio::task::JoinSet::new();
        let mut last_active = tokio::time::Instant::now();

        loop {
            let outer_idle_active =
                idle_timeout.is_some() && full_cone_tx.is_none() && dest_txs.is_empty();
            let sleep_deadline = idle_timeout
                .and_then(|d| last_active.checked_add(d))
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_hours(24));
            tokio::select! {
                biased;
                () = flow_cancel.cancelled() => break,
                Some((gone, idle_expired)) = dead_rx.recv() => {
                    dest_txs.remove(&gone);
                    if idle_expired && full_cone_tx.is_none() && dest_txs.is_empty() {
                        break;
                    }
                }
                Some(idle_expired) = fc_closed_rx.recv() => {
                    full_cone_tx = None;
                    if idle_expired && dest_txs.is_empty() {
                        break;
                    }
                }
                Some((fb_dst, fb_payload)) = fc_fallback_rx.recv() => {
                    fc_fallback_dests.insert(fb_dst);
                    if let Some(tx) = dest_txs.get(&fb_dst) {
                        let _ = tx.try_send(fb_payload);
                        continue;
                    }
                    let (ptx, mut prx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                    let _ = ptx.try_send(fb_payload);
                    dest_txs.insert(fb_dst, ptx);
                    let udp_d = Arc::clone(&udp_dispatcher);
                    let svc_c = Arc::clone(&svc);
                    let ep_c = Arc::clone(self);
                    let acct = account_id.clone();
                    let pname = peer_name.clone();
                    let upol = user_policy.clone();
                    let adm = Arc::clone(&admitted);
                    let reply_c = reply_sink.clone();
                    let dead_c = dead_tx.clone();
                    let fc = flow_cancel.clone();
                    sub_tasks.spawn(async move {
                        let idle_expired = ep_c.run_udp_dest_relay(
                            fb_dst,
                            flow_source,
                            &mut prx,
                            &udp_d,
                            &svc_c,
                            &acct,
                            &pname,
                            upol.as_deref(),
                            &adm,
                            &reply_c,
                            handshake_timeout,
                            idle_timeout,
                            &fc,
                        )
                        .await;
                        let _ = dead_c.try_send((fb_dst, idle_expired));
                    });
                }
                () = tokio::time::sleep_until(sleep_deadline), if outer_idle_active => break,
                pkt = inbound_rx.recv() => {
                    let Some(dgram) = pkt else { break };
                    last_active = tokio::time::Instant::now();
                    let dst_addr = dgram.dst;
                    if !dest_tracker.allow_or_insert(
                        weneed_platform_net::connection_budget::UdpDestKey::from_ip(
                            dst_addr.ip(),
                            dst_addr.port(),
                        ),
                    ) {
                        continue;
                    }
                    if let Some(tx) = dest_txs.get(&dst_addr) {
                        match tx.try_send(dgram.payload) {
                            Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                continue;
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(payload)) => {
                                dest_txs.remove(&dst_addr);
                                if let Some(fc_tx) = full_cone_tx.as_ref()
                                    && !fc_fallback_dests.contains(&dst_addr)
                                {
                                    let _ = fc_tx.try_send((dst_addr, payload));
                                    continue;
                                }
                                // Fall through to re-open per-dest relay.
                                let (ptx, mut prx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                                let _ = ptx.try_send(payload);
                                dest_txs.insert(dst_addr, ptx);
                                let udp_d = Arc::clone(&udp_dispatcher);
                                let svc_c = Arc::clone(&svc);
                                let ep_c = Arc::clone(self);
                                let acct = account_id.clone();
                                let pname = peer_name.clone();
                                let upol = user_policy.clone();
                                let adm = Arc::clone(&admitted);
                                let reply_c = reply_sink.clone();
                                let dead_c = dead_tx.clone();
                                let fc = flow_cancel.clone();
                                sub_tasks.spawn(async move {
                                    let idle_expired = ep_c.run_udp_dest_relay(
                                        dst_addr,
                                        flow_source,
                                        &mut prx,
                                        &udp_d,
                                        &svc_c,
                                        &acct,
                                        &pname,
                                        upol.as_deref(),
                                        &adm,
                                        &reply_c,
                                        handshake_timeout,
                                        idle_timeout,
                                        &fc,
                                    )
                                    .await;
                                    let _ = dead_c.try_send((dst_addr, idle_expired));
                                });
                                continue;
                            }
                        }
                    }

                    if use_full_cone
                        && !fc_fallback_dests.contains(&dst_addr)
                        && !fc_checked_dests.contains(&dst_addr)
                    {
                        let dest = Destination::new(
                            Network::Udp,
                            Host::Ip(dst_addr.ip()),
                            dst_addr.port(),
                        );
                        let deadline = Instant::now() + handshake_timeout;
                        let plan_req = crate::udp_hooks::ServerUdpRouteRequest {
                            logical: dest,
                            base_mapping: udp_nat.mapping,
                            base_filtering: udp_nat.filtering,
                            deadline,
                            scope: None,
                            source: Some(flow_source),
                            local_addr: None,
                            source_rewritten: false,
                            inbound: Some(Arc::clone(&self.identity)),
                            principal: weneed_routing_core::InboundPrincipal::authenticated(
                                weneed_routing_core::OwnedInboundUser::Account {
                                    protocol: weneed_routing_core::AccountProtocol::Wireguard,
                                    account_id: account_id.clone(),
                                    name: peer_name.clone(),
                                },
                            ),
                            initial_payload: Some(dgram.payload.clone()),
                            capture_domain: None,
                        };
                        let pre = tokio::select! {
                            biased;
                            () = flow_cancel.cancelled() => break,
                            res = udp_dispatcher.plan_server_udp_route(plan_req, &flow_cancel) => res,
                        };
                        match pre {
                            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => {
                                fc_fallback_dests.insert(dst_addr);
                            }
                            Err(UdpDispatchError::Dispatch(
                                TcpDispatchError::RouteRejected
                                | TcpDispatchError::RouteDropped,
                            )) => {
                                continue;
                            }
                            _ => {
                                fc_checked_dests.insert(dst_addr);
                            }
                        }
                    }

                    if use_full_cone && !fc_fallback_dests.contains(&dst_addr) {
                        if let Some(fc_tx) = full_cone_tx.as_ref() {
                            match fc_tx.try_send((dst_addr, dgram.payload)) {
                                Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                                    continue;
                                }
                                Err(tokio::sync::mpsc::error::TrySendError::Closed(retry)) => {
                                    full_cone_tx = None;
                                    let _ = fc_fallback_tx.try_send(retry);
                                    continue;
                                }
                            }
                        }
                        let dest = Destination::new(Network::Udp, Host::Ip(dst_addr.ip()), dst_addr.port());
                        let deadline = Instant::now() + handshake_timeout;
                        let fc_open_res = tokio::select! {
                            biased;
                            () = flow_cancel.cancelled() => break,
                            res = udp_dispatcher.open_full_cone_udp(
                                Arc::clone(&udp_dispatcher),
                                crate::udp_hooks::UdpFullConeOpenRequest {
                                    logical: dest.clone(),
                                    raw_target: Some(dst_addr),
                                    mapping: udp_nat.mapping,
                                    filtering: udp_nat.filtering,
                                    deadline,
                                    scope: None,
                                    source: Some(flow_source),
                                    inbound: Some(Arc::clone(&self.identity)),
                                    principal: weneed_routing_core::InboundPrincipal::authenticated(
                                        weneed_routing_core::OwnedInboundUser::Account {
                                            protocol: weneed_routing_core::AccountProtocol::Wireguard,
                                            account_id: account_id.clone(),
                                            name: peer_name.clone(),
                                        },
                                    ),
                                    dns: None,
                                    initial_payload: Some(dgram.payload.as_slice()),
                                    dscp: None,
                                },
                                &flow_cancel,
                            ) => res,
                        };
                        match fc_open_res {
                            Ok(open) => {
                                let (fc_in_tx, fc_in_rx) =
                                    tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(256);
                                let _ = fc_in_tx.try_send((dst_addr, dgram.payload));
                                full_cone_tx = Some(fc_in_tx);
                                let udp_d = Arc::clone(&udp_dispatcher);
                                let ep_c = Arc::clone(self);
                                let svc_c = Arc::clone(&svc);
                                let acct = account_id.clone();
                                let pname = peer_name.clone();
                                let upol = user_policy.clone();
                                let adm = Arc::clone(&admitted);
                                let reply_c = reply_sink.clone();
                                let fb_c = fc_fallback_tx.clone();
                                let closed_c = fc_closed_tx.clone();
                                let fc = flow_cancel.clone();
                                sub_tasks.spawn(async move {
                                    let idle_expired = ep_c.run_full_cone_relay(
                                        open,
                                        dest,
                                        flow_source,
                                        fc_in_rx,
                                        &udp_d,
                                        &svc_c,
                                        &acct,
                                        &pname,
                                        upol.as_deref(),
                                        &adm,
                                        &reply_c,
                                        &fb_c,
                                        &fc,
                                    )
                                    .await;
                                    let _ = closed_c.try_send(idle_expired);
                                });
                                continue;
                            }
                            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => {
                                // Fall through to per-dest relay so this dst_addr goes to DnsIntercept
                                // without preventing later non-DNS destinations from using Full-Cone.
                            }
                            Err(_) => {
                                continue;
                            }
                        }
                    }

                    let (ptx, mut prx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                    let _ = ptx.try_send(dgram.payload);
                    dest_txs.insert(dst_addr, ptx);

                    let udp_d = Arc::clone(&udp_dispatcher);
                    let svc_c = Arc::clone(&svc);
                    let ep_c = Arc::clone(self);
                    let acct = account_id.clone();
                    let pname = peer_name.clone();
                    let upol = user_policy.clone();
                    let adm = Arc::clone(&admitted);
                    let reply_c = reply_sink.clone();
                    let dead_c = dead_tx.clone();
                    let fc = flow_cancel.clone();
                    sub_tasks.spawn(async move {
                        let idle_expired = ep_c.run_udp_dest_relay(
                            dst_addr,
                            flow_source,
                            &mut prx,
                            &udp_d,
                            &svc_c,
                            &acct,
                            &pname,
                            upol.as_deref(),
                            &adm,
                            &reply_c,
                            handshake_timeout,
                            idle_timeout,
                            &fc,
                        )
                        .await;
                        let _ = dead_c.try_send((dst_addr, idle_expired));
                    });
                }
            }
        }
        dest_txs.clear();
        full_cone_tx.take();
        flow_cancel.cancel();
        sub_tasks.abort_all();
        while sub_tasks.join_next().await.is_some() {}
    }

    #[cfg(feature = "udp-relay")]
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "full-cone UDP relay coordinates flow, policy, stats, and fallback channels in one loop"
    )]
    pub(super) async fn run_full_cone_relay(
        &self,
        mut open: UdpFullConeOpen,
        first_dest: Destination,
        flow_source: SocketAddr,
        mut rx: tokio::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>,
        udp_dispatcher: &Arc<dyn UdpDispatcher>,
        svc: &WireguardStartServices,
        account_id: &str,
        peer_name: &str,
        user_policy: Option<&str>,
        admitted: &AdmittedPolicySession,
        reply_sink: &crate::wireguard::stack::WgInboundUdpReply,
        fallback_tx: &tokio::sync::mpsc::Sender<(SocketAddr, Vec<u8>)>,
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
        let mut up_bytes = 0u64;
        let mut down_bytes = 0u64;
        let mut last_active = tokio::time::Instant::now();
        let mut idle_expired = false;
        loop {
            let sleep_deadline = idle_timeout
                .and_then(|d| last_active.checked_add(d))
                .unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_hours(24));
            tokio::select! {
                biased;
                () = flow_cancel.cancelled() => break,
                () = tokio::time::sleep_until(sleep_deadline), if idle_timeout.is_some() => {
                    idle_expired = true;
                    break;
                }
                nxt = rx.recv() => {
                    let Some((dst_addr, pkt)) = nxt else { break };
                    if let Some(limiter) = admitted.rate_limiter()
                        && limiter.try_consume_udp_upload(pkt.len()).is_err()
                    {
                        continue;
                    }
                    let pkt_len = pkt.len() as u64;
                    match open.writer.send_to(&pkt, dst_addr).await {
                        Ok(()) => {
                            up_bytes = up_bytes.saturating_add(pkt_len);
                            last_active = tokio::time::Instant::now();
                        }
                        Err(UdpDispatchError::Unsupported) => {
                            // Single-target stream proxy cannot multiplex secondary destinations;
                            // hand off cleanly to dedicated per-destination relay.
                            let _ = fallback_tx.try_send((dst_addr, pkt));
                        }
                        Err(_) => break,
                    }
                }
                res = open.reader.recv_from() => {
                    match res {
                        Ok(resp) => {
                            if let Some(limiter) = admitted.rate_limiter()
                                && limiter.try_consume_udp_download(resp.payload.len()).is_err()
                            {
                                continue;
                            }
                            let len = resp.payload.len() as u64;
                            if reply_sink
                                .send_reply(resp.source, flow_source, resp.payload)
                                .await
                                .is_err()
                            {
                                break;
                            }
                            down_bytes = down_bytes.saturating_add(len);
                            last_active = tokio::time::Instant::now();
                        }
                        Err(_) => break,
                    }
                }
            }
        }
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
        clippy::too_many_lines,
        reason = "per-destination UDP relay handles DNS hijack, routing, rate limits, and stats in one loop"
    )]
    pub(super) async fn run_udp_dest_relay(
        &self,
        dst_addr: SocketAddr,
        flow_source: SocketAddr,
        rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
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
        let dest = Destination::new(Network::Udp, Host::Ip(dst_addr.ip()), dst_addr.port());
        let first_pkt = tokio::select! {
            biased;
            () = flow_cancel.cancelled() => return false,
            pkt = rx.recv() => match pkt {
                Some(p) => p,
                None => return false,
            },
        };
        let deadline = Instant::now() + handshake_timeout;
        let plan_req = crate::udp_hooks::ServerUdpRouteRequest {
            logical: dest.clone(),
            base_mapping: self.plan.settings.udp_nat.unwrap_or_default().mapping,
            base_filtering: self.plan.settings.udp_nat.unwrap_or_default().filtering,
            deadline,
            scope: None,
            source: Some(flow_source),
            local_addr: None,
            source_rewritten: false,
            inbound: Some(Arc::clone(&self.identity)),
            principal: weneed_routing_core::InboundPrincipal::authenticated(
                weneed_routing_core::OwnedInboundUser::Account {
                    protocol: weneed_routing_core::AccountProtocol::Wireguard,
                    account_id: Box::from(account_id),
                    name: Box::from(peer_name),
                },
            ),
            initial_payload: Some(first_pkt.clone()),
            capture_domain: None,
        };
        let plan_res = tokio::select! {
            biased;
            () = flow_cancel.cancelled() => return false,
            res = udp_dispatcher.plan_server_udp_route(plan_req, flow_cancel) => res,
        };
        let (route_udp_timeout_override, open_res) = match plan_res {
            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => (
                None,
                Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)),
            ),
            Err(err) => (None, Err(err)),
            Ok(Some(plan)) => {
                // Reuse the already-planned sniff-aware route (preserving UDP/QUIC SNI routing,
                // overrideAddress/overridePort, resolver_scope, and udpTimeoutSecs override).
                let timeout_override = plan.udp_timeout_secs_override;
                let res = if matches!(
                    plan.outbound_kind,
                    crate::udp_hooks::ServerUdpOutboundKind::Blackhole
                ) {
                    Ok(crate::udp_hooks::UdpOpen {
                        outbound_index: plan.bucket.outbound_index,
                        connection: None,
                        stream: None,
                        udp_timeout_secs_override: timeout_override,
                    })
                } else {
                    tokio::select! {
                        biased;
                        () = flow_cancel.cancelled() => return false,
                        res = udp_dispatcher.open_outbound_index(
                            crate::udp_hooks::UdpOutboundOpenRequest {
                                outbound_index: plan.bucket.outbound_index,
                                logical: plan.effective_target,
                                allow_multi_target: false,
                                deadline,
                                scope: plan.resolver_scope,
                                source: Some(flow_source),
                            },
                            flow_cancel,
                        ) => res,
                    }
                };
                (timeout_override, res)
            }
            Ok(None) => {
                let res = tokio::select! {
                    biased;
                    () = flow_cancel.cancelled() => return false,
                    res = udp_dispatcher.open_destination(
                        crate::udp_hooks::UdpDestinationOpenRequest {
                            logical: dest.clone(),
                            deadline,
                            scope: None,
                            source: Some(flow_source),
                            inbound: Some(Arc::clone(&self.identity)),
                            origin: crate::udp_hooks::UdpDestinationOrigin::Inbound { unassigned_host: false },
                            principal: weneed_routing_core::InboundPrincipal::authenticated(
                                weneed_routing_core::OwnedInboundUser::Account {
                                    protocol: weneed_routing_core::AccountProtocol::Wireguard,
                                    account_id: Box::from(account_id),
                                    name: Box::from(peer_name),
                                },
                            ),
                            initial_payload: None,
                            dscp: None,
                        },
                        flow_cancel,
                    ) => res,
                };
                (None, res)
            }
        };
        let mut idle_expired = false;
        match open_res {
            Err(UdpDispatchError::Dispatch(TcpDispatchError::DnsIntercept)) => {
                let hijack = svc
                    .dns_hijack
                    .clone()
                    .or_else(|| udp_dispatcher.dns_hijack());
                if let Some(hijack) = hijack
                    && let Ok(dns) = hijack.for_inbound(Arc::clone(&self.identity))
                {
                    let mut up_bytes = 0u64;
                    let mut down_bytes = 0u64;
                    let user_ref = StatsUserRef::Account {
                        protocol: weneed_routing_core::AccountProtocol::Wireguard,
                        account_id,
                        name: (!peer_name.is_empty()).then_some(peer_name),
                    };
                    if self.stats.is_enabled() {
                        self.stats.record_dispatch(
                            Some(&self.plan.tag),
                            None,
                            Some(user_ref),
                            Some(flow_source.ip()),
                        );
                    }
                    let mut cur = Some(first_pkt);
                    let mut last_active = tokio::time::Instant::now();
                    loop {
                        let pkt = if let Some(p) = cur.take() {
                            p
                        } else {
                            let sleep_deadline = idle_timeout
                                .and_then(|d| last_active.checked_add(d))
                                .unwrap_or_else(|| {
                                    tokio::time::Instant::now() + Duration::from_hours(24)
                                });
                            tokio::select! {
                                biased;
                                () = flow_cancel.cancelled() => break,
                                () = tokio::time::sleep_until(sleep_deadline), if idle_timeout.is_some() => {
                                    idle_expired = true;
                                    break;
                                }
                                nxt = rx.recv() => match nxt {
                                    Some(p) => p,
                                    None => break,
                                }
                            }
                        };
                        if let Some(limiter) = admitted.rate_limiter()
                            && limiter.try_consume_udp_upload(pkt.len()).is_err()
                        {
                            continue;
                        }
                        up_bytes = up_bytes.saturating_add(pkt.len() as u64);
                        last_active = tokio::time::Instant::now();
                        let sniff_protocol = weneed_routing_core::sniff_udp_datagram(
                            &pkt,
                            weneed_routing_core::SniffProtocolMask::ALL,
                        )
                        .filter(|m| m.protocol == weneed_routing_core::SniffProtocol::Dns)
                        .map(|m| m.protocol);
                        let ctx = weneed_dns::tun_dns::DnsHijackContext {
                            source: Some(flow_source),
                            target_port: Some(dst_addr.port()),
                            source_rewritten: false,
                            inbound_user: Some(weneed_routing_core::OwnedInboundUser::Account {
                                protocol: weneed_routing_core::AccountProtocol::Wireguard,
                                account_id: Box::from(account_id),
                                name: Box::from(peer_name),
                            }),
                            inbound_route_id: None,
                            sniff_protocol,
                            capture_domain: None,
                        };
                        if let Some(reply) = dns
                            .query_datagram_with_context(ctx, &pkt, flow_cancel)
                            .await
                        {
                            if let Some(limiter) = admitted.rate_limiter()
                                && limiter.try_consume_udp_download(reply.len()).is_err()
                            {
                                continue;
                            }
                            if reply_sink
                                .send_reply(dst_addr, flow_source, reply.clone())
                                .await
                                .is_err()
                            {
                                break;
                            }
                            down_bytes = down_bytes.saturating_add(reply.len() as u64);
                            last_active = tokio::time::Instant::now();
                        }
                    }
                    self.stats.record_bytes(
                        Some(&self.plan.tag),
                        None,
                        Some(account_id),
                        up_bytes,
                        down_bytes,
                    );
                }
            }
            Ok(open) => {
                let Some(conn) = open.connection else {
                    return false;
                };
                let effective_idle = self.resolve_udp_idle_timeout(
                    user_policy,
                    route_udp_timeout_override.or(open.udp_timeout_secs_override),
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
                    let mut meta = NewConnectionMetadata {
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
                    let _ = &mut meta;
                    self.stats
                        .open_connection_with_cancel(meta, Some(flow_cancel.clone()))
                } else {
                    None
                };

                let (mut reader, mut writer) = conn.split();
                let mut up_bytes = 0u64;
                let mut down_bytes = 0u64;
                if admitted
                    .rate_limiter()
                    .is_none_or(|l| l.try_consume_udp_upload(first_pkt.len()).is_ok())
                {
                    if writer.send(&first_pkt).await.is_err() {
                        return false;
                    }
                    up_bytes = up_bytes.saturating_add(first_pkt.len() as u64);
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
                            if let Some(limiter) = admitted.rate_limiter()
                                && limiter.try_consume_udp_upload(pkt.len()).is_err()
                            {
                                continue;
                            }
                            if writer.send(&pkt).await.is_err() {
                                break;
                            }
                            up_bytes = up_bytes.saturating_add(pkt.len() as u64);
                            last_active = tokio::time::Instant::now();
                        }
                        res = reader.recv() => {
                            match res {
                                Ok(pkt) => {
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
                let _ = writer.finish().await;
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
        stop: CancellationToken,
    ) {
        if !self.plan.settings.icmp_relay {
            return;
        }
        let flow_cancel = spawn_linked_flow_cancel(&stop);
        let Some((account_id, peer_name, _control, _admitted)) = self
            .admit_inbound_peer(echo.peer_id, echo.src_ip, flow_cancel.clone())
            .await
        else {
            return;
        };
        let principal = weneed_routing_core::InboundPrincipal::authenticated(
            weneed_routing_core::OwnedInboundUser::Account {
                protocol: weneed_routing_core::AccountProtocol::Wireguard,
                account_id,
                name: peer_name,
            },
        );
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
                                    timeout: DEFAULT_ICMP_TIMEOUT,
                                    explicit_outbound: None,
                                    dscp: echo.dscp,
                                },
                                &flow_cancel,
                            )
                            .await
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
