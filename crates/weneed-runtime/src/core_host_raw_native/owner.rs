// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, atomic::Ordering};
use std::time::Duration;

use weneed_config_adapter::{InboundAccessControl, ProxyProtocolKind, SocksAuthPlan};
use weneed_reality_server_flight::CancellationToken;

use crate::native_frontend_owner::NativeFrontendTaskOwner;
use crate::native_socks_frontend::{
    BoundRawInbound, PreparedRawInbound, accept_native_inbound_listeners,
    accept_native_sessions_with_netns, drain_native_frontend,
};
use crate::socks_async_auth::SocksAsyncAuthOwner;
#[cfg(target_os = "linux")]
use crate::tcp_outbound::raw as raw_outbound;

use super::{CoreNativeRawSocksObserver, CoreNativeRawSocksReport};
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
use super::listeners::bind_quic_udp_listener;
#[cfg(feature = "tun-tcp")]
use super::listeners::bind_raw_udp_listener;
use super::listeners::{
    ReadyPayload, ReadySender, bind_raw_tcp_listener, bind_trojan_udp_listener, empty_report, listeners_collide,
};
#[cfg(test)]
use super::prepared::{RawCoreTestFault, startup_fault};
#[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
use super::prepared::RawQuicUdpSocketSpec;
#[cfg(feature = "tun-tcp")]
use super::prepared::RawUdpTarget;
use super::prepared::{
    HostSelectionTargetKind, PreparedNativeRawCore, RawInboundTarget, TrojanUdpTarget,
};
#[cfg(unix)]
use super::unix_and_udp::{BoundUnixSlotListener, UnixInboundWatch, run_unified_unix_listener};
use super::unix_and_udp::{UdpCollisionBuckets, udp_listener_collides_any_bucket};

#[cfg(target_os = "linux")]
struct NetnsCleanupGuard<'a>(&'a raw_outbound::LinuxNetnsMap);

#[cfg(target_os = "linux")]
impl Drop for NetnsCleanupGuard<'_> {
    fn drop(&mut self) {
        self.0.cleanup_all();
    }
}

#[cfg(feature = "transport-xhttp-h3")]
type H3UdpSocketList = Vec<(std::net::UdpSocket, Option<Arc<InboundAccessControl>>)>;

#[cfg(feature = "transport-xhttp-h3")]
type TaggedH3GroupMap = std::collections::BTreeMap<usize, H3UdpSocketList>;

#[cfg(all(feature = "tun-tcp", feature = "transport-xhttp-h3"))]
type VmessH3GroupMap =
    std::collections::HashMap<usize, (Arc<crate::vmess_inbound::PreparedVmessInbound>, H3UdpSocketList)>;

#[cfg(all(feature = "tun-tcp", feature = "transport-xhttp-h3"))]
type VlessH3GroupMap = std::collections::HashMap<
    usize,
    (
        Arc<crate::vless_inbound_transports::PreparedVlessInbound>,
        H3UdpSocketList,
    ),
>;

pub(super) struct RunOwnerArgs<'a> {
    pub(super) prepared: PreparedNativeRawCore,
    pub(super) live_reload: Option<&'a Arc<crate::live_reload::LiveReloadRegistry>>,
    pub(super) caller_reverse_handoff: Option<&'a crate::vless_reverse::ActiveReversePools>,
    pub(super) parent: &'a CancellationToken,
    pub(super) stop: &'a CancellationToken,
    pub(super) session_stop: &'a CancellationToken,
    pub(super) accept_stop: &'a crate::core_host::AcceptStopSignal,
    pub(super) observer: &'a Arc<CoreNativeRawSocksObserver>,
    pub(super) ready: &'a ReadySender,
}

#[allow(
    clippy::too_many_lines,
    reason = "One owner retains resources across startup unwind and ordered joins"
)]
pub(super) fn run_owner(args: RunOwnerArgs<'_>) -> CoreNativeRawSocksReport {
    let RunOwnerArgs {
        mut prepared,
        live_reload,
        caller_reverse_handoff,
        parent,
        stop,
        session_stop,
        accept_stop,
        observer,
        ready,
    } = args;
    observer.update(|s| s.owner_alive = true);
    let mut runtime = None;
    let mut auth = None;
    let mut frontend = None;
    let mut bridge_manager = None;
    let xudp_global = Arc::new(crate::outbound_mux_pool::XudpMigrationTable::default());
    let policy = prepared.policy;
    let inbound_slots = Arc::clone(&prepared.slots);
    let cancel_vless = || {
        for slot in inbound_slots.iter() {
            if let crate::sni_router::PreparedInboundSlot::Vless(inbound) = slot {
                inbound.state.stop.cancel();
            }
        }
    };
    let result = catch_unwind(AssertUnwindSafe(|| -> io::Result<()> {
        if parent.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let _live_scope = live_reload.map(crate::live_reload::enter_prepare_scope);
        let started = Arc::clone(&observer.workers);
        let stopped = Arc::clone(&observer.workers);
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        #[cfg(feature = "transport-xhttp")]
        if prepared.mixed_xhttp_tcp {
            // Keep native blocking-pool headroom bounded independently of large
            // active-session caps so thread stacks cannot grow unboundedly.
            builder.max_blocking_threads(
                512 + policy.listener().max_active_sessions().min(512),
            );
        }
        let runtime = &*runtime.insert(
            builder
                .worker_threads(2)
                .thread_name("weneed-raw-io")
                .thread_stack_size(8 * 1024 * 1024)
                .enable_all()
                .on_thread_start(move || {
                    started.fetch_add(1, Ordering::AcqRel);
                })
                .on_thread_stop(move || {
                    stopped.fetch_sub(1, Ordering::AcqRel);
                })
                .build()?,
        );
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if !prepared.cohosted_bundle {
            prepared.bundle.quic_owner.send_replace(Some(runtime.handle().clone()));
        }
        #[cfg(test)]
        startup_fault(&prepared, RawCoreTestFault::AfterRuntime);
        let frontend_owner = frontend.insert(NativeFrontendTaskOwner::new(
            runtime.handle().clone(),
            policy.listener().max_active_sessions(),
        ));
        if let [single_inbound] = prepared.config.inbounds()
            && single_inbound
                .socks()
                .is_some_and(|socks| socks.auth() == SocksAuthPlan::Password)
        {
            let auth_owner = auth.insert(SocksAsyncAuthOwner::start(
                Arc::clone(&prepared.config),
                0,
                policy.listener().max_pending_handshakes().min(4096),
            )?);
            let _first = observer.auth.set(auth_owner.handle().observer());
        }
        #[cfg(test)]
        startup_fault(&prepared, RawCoreTestFault::AfterAuth);
        // Only the owning lease runs the unshare/pidFile lifecycle; co-hosted inbounds
        // borrow the Linux TUN runtime's already-materialized map, which that owner
        // cleans after this service has stopped.
        #[cfg(target_os = "linux")]
        prepared
            .netns_map
            .if_owner(raw_outbound::LinuxNetnsMap::materialize_all)
            .transpose()?;
        #[cfg(target_os = "linux")]
        let _netns_cleanup_guard = prepared.netns_map.owned().map(NetnsCleanupGuard);
        let mut inbounds = std::mem::take(&mut prepared.inbounds);
        #[cfg(feature = "tun-tcp")]
        let mut udp_inbounds = std::mem::take(&mut prepared.udp_inbounds);
        #[cfg(not(feature = "tun-tcp"))]
        let udp_inbounds: Vec<()> = Vec::new();
        #[cfg(feature = "transport-hysteria2")]
        let mut hy2_inbounds = std::mem::take(&mut prepared.hy2_inbounds);
        #[cfg(not(feature = "transport-hysteria2"))]
        let hy2_inbounds: Vec<()> = Vec::new();
        #[cfg(feature = "transport-tuic")]
        let mut tuic_inbounds = std::mem::take(&mut prepared.tuic_inbounds);
        #[cfg(not(feature = "transport-tuic"))]
        let _tuic_inbounds: Vec<()> = Vec::new();
        let mut trojan_udp_inbounds = std::mem::take(&mut prepared.trojan_udp_inbounds);
        let mut shadowsocks_udp_inbounds = std::mem::take(&mut prepared.shadowsocks_udp_inbounds);
        for hs_group in std::mem::take(&mut prepared.host_selection_groups) {
            let expanded = {
                #[cfg(target_os = "linux")]
                {
                    match hs_group.netns.as_ref() {
                        Some(ns) => ns.run(|| {
                            crate::listener_socket::expand_host_selection_addrs(&hs_group.plan)
                        })?,
                        None => crate::listener_socket::expand_host_selection_addrs(&hs_group.plan)?,
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    crate::listener_socket::expand_host_selection_addrs(&hs_group.plan)?
                }
            };
            for (network, addr, acl, opts) in expanded {
                let dual = opts.dual_stack.unwrap_or(false);
                let netns_name = opts.netns.as_deref();
                match (hs_group.kind, network) {
                    (
                        HostSelectionTargetKind::Standard { .. }
                        | HostSelectionTargetKind::Trojan
                        | HostSelectionTargetKind::Shadowsocks,
                        weneed_routing_core::Network::Tcp,
                    ) => {
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        let is_transparent = matches!(
                            hs_group.kind,
                            HostSelectionTargetKind::Standard {
                                is_transparent: true,
                                ..
                            }
                        );
                        if inbounds.iter().any(|prev| {
                            listeners_collide(
                                prev.options.netns.as_deref(),
                                prev.bind_addr,
                                prev.options.dual_stack.unwrap_or(false),
                                netns_name,
                                addr,
                                dual,
                            )
                        }) {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!("duplicate TCP listener address from hostSelection: {addr}"),
                            ));
                        }
                        inbounds.push(RawInboundTarget {
                            spec: PreparedRawInbound {
                                index: hs_group.slot_index,
                                access_control: acl,
                                socket_options: opts.clone(),
                            },
                            bind_addr: addr,
                            options: opts,
                            #[cfg(target_os = "linux")]
                            netns: hs_group.netns.clone(),
                            #[cfg(any(target_os = "linux", target_os = "android"))]
                            is_transparent,
                        });
                    }
                    (kind, weneed_routing_core::Network::Udp) => {
                        let udp_collides = udp_listener_collides_any_bucket(
                            netns_name,
                            addr,
                            dual,
                            &UdpCollisionBuckets {
                                trojan: &trojan_udp_inbounds,
                                shadowsocks: &shadowsocks_udp_inbounds,
                                #[cfg(feature = "tun-tcp")]
                                standard: &udp_inbounds,
                                #[cfg(feature = "transport-hysteria2")]
                                hy2: &hy2_inbounds,
                                #[cfg(feature = "transport-tuic")]
                                tuic: &tuic_inbounds,
                            },
                        );
                        if udp_collides {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!("duplicate UDP listener address from hostSelection: {addr}"),
                            ));
                        }
                        match kind {
                            #[cfg(feature = "tun-tcp")]
                            HostSelectionTargetKind::Standard {
                                #[cfg(any(target_os = "linux", target_os = "android"))]
                                is_tproxy,
                                ..
                            } => {
                                udp_inbounds.push(RawUdpTarget {
                                    index: hs_group.slot_index,
                                    bind_addr: addr,
                                    access_control: acl,
                                    options: opts,
                                    #[cfg(target_os = "linux")]
                                    netns: hs_group.netns.clone(),
                                    #[cfg(any(target_os = "linux", target_os = "android"))]
                                    is_tproxy,
                                });
                            }
                            #[cfg(feature = "transport-hysteria2")]
                            HostSelectionTargetKind::Hy2 => {
                                if let Some(target) = hy2_inbounds
                                    .iter_mut()
                                    .find(|t| t.slot_index == hs_group.slot_index)
                                {
                                    target.sockets.push(RawQuicUdpSocketSpec {
                                        bind_addr: addr,
                                        access_control: acl,
                                        options: opts,
                                        #[cfg(target_os = "linux")]
                                        netns: hs_group.netns.clone(),
                                    });
                                }
                            }
                            #[cfg(feature = "transport-tuic")]
                            HostSelectionTargetKind::Tuic => {
                                if let Some(target) = tuic_inbounds
                                    .iter_mut()
                                    .find(|t| t.slot_index == hs_group.slot_index)
                                {
                                    target.sockets.push(RawQuicUdpSocketSpec {
                                        bind_addr: addr,
                                        access_control: acl,
                                        options: opts,
                                        #[cfg(target_os = "linux")]
                                        netns: hs_group.netns.clone(),
                                    });
                                }
                            }
                            HostSelectionTargetKind::Trojan => {
                                trojan_udp_inbounds.push(TrojanUdpTarget {
                                    index: hs_group.slot_index,
                                    bind_addr: addr,
                                    access_control: acl,
                                    options: opts,
                                    #[cfg(target_os = "linux")]
                                    netns: hs_group.netns.clone(),
                                });
                            }
                            HostSelectionTargetKind::Shadowsocks => {
                                shadowsocks_udp_inbounds.push(TrojanUdpTarget {
                                    index: hs_group.slot_index,
                                    bind_addr: addr,
                                    access_control: acl,
                                    options: opts,
                                    #[cfg(target_os = "linux")]
                                    netns: hs_group.netns.clone(),
                                });
                            }
                            #[allow(unreachable_patterns, reason = "feature-gated UDP target kinds")]
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
        let server_escape_platform = crate::outbound_group::build_internal_escape_platform(
            &prepared.config,
            &prepared.bundle.platform,
        );
        let reality_start_params = crate::inbound_reality::InboundRealityStartParams {
            max_active_connections: policy.listener().max_active_sessions(),
            max_pending_handshakes: policy.listener().max_pending_handshakes(),
            resolution_backend: &prepared.bundle.resolution_backend,
            platform: &server_escape_platform,
            operation_timeout: policy.listener().session().establishment_timeout(),
            poll: policy.connect_poll_interval(),
            parent,
            stop,
        };
        let mut inbound_reality_cpus = Vec::new();
        for slot in prepared.slots.iter() {
            let cpu = match slot {
                #[cfg(feature = "transport-anytls")]
                crate::sni_router::PreparedInboundSlot::AnyTls(anytls) => {
                    anytls.start_reality_if_needed(&reality_start_params)?
                }
                crate::sni_router::PreparedInboundSlot::Proxy {
                    security: crate::sni_router::RawInboundSecurity::Reality(slot),
                    ..
                } => slot.start(&reality_start_params)?,
                crate::sni_router::PreparedInboundSlot::Vless(vless) => {
                    vless.start_reality_if_needed(&crate::inbound_reality::InboundRealityStartParams {
                        stop: &vless.state.stop,
                        ..reality_start_params
                    })?
                }
                crate::sni_router::PreparedInboundSlot::Vmess(vmess) => {
                    vmess.start_reality_if_needed(&reality_start_params)?
                }
                _ => None,
            };
            if let Some(cpu_owner) = cpu {
                inbound_reality_cpus.push(cpu_owner);
            }
        }
        if parent.is_cancelled() || stop.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let log_runtime_ref = &prepared.bundle.log_runtime;
        let mut std_listeners = Vec::with_capacity(inbounds.len());
        let mut local_addrs_vec = Vec::with_capacity(
            inbounds.len()
                + udp_inbounds.len()
                + trojan_udp_inbounds.len()
                + shadowsocks_udp_inbounds.len(),
        );
        let mut tcp_addrs_vec = Vec::with_capacity(inbounds.len());
        let mut udp_addrs_vec = Vec::with_capacity(
            udp_inbounds.len() + trojan_udp_inbounds.len() + shadowsocks_udp_inbounds.len(),
        );
        for entry in &inbounds {
            let listener = bind_raw_tcp_listener(entry, Some(log_runtime_ref))?;
            listener.set_nonblocking(true)?;
            let bound = listener.local_addr()?;
            local_addrs_vec.push(bound);
            tcp_addrs_vec.push(bound);
            std_listeners.push(listener);
        }
        #[cfg(feature = "tun-tcp")]
        let mut std_udp_sockets = Vec::with_capacity(udp_inbounds.len());
        #[cfg(feature = "tun-tcp")]
        for entry in &udp_inbounds {
            let udp = bind_raw_udp_listener(entry, Some(log_runtime_ref))?;
            udp.set_nonblocking(true)?;
            let bound = udp.local_addr()?;
            local_addrs_vec.push(bound);
            udp_addrs_vec.push(bound);
            std_udp_sockets.push(udp);
        }
        #[cfg(feature = "transport-hysteria2")]
        let mut hy2_bound = Vec::with_capacity(hy2_inbounds.len());
        #[cfg(feature = "transport-hysteria2")]
        for target in &hy2_inbounds {
            let mut bound_sockets = Vec::with_capacity(target.sockets.len());
            for spec in &target.sockets {
                let udp = bind_quic_udp_listener(spec, Some(log_runtime_ref))?;
                udp.set_nonblocking(true)?;
                let actual_addr = udp.local_addr()?;
                local_addrs_vec.push(actual_addr);
                udp_addrs_vec.push(actual_addr);
                bound_sockets.push(crate::hysteria2::BoundHy2Socket {
                    socket: udp,
                    local_addr: actual_addr,
                    access_control: spec.access_control.clone(),
                });
            }
            hy2_bound.push((target.slot_index, bound_sockets));
        }
        #[cfg(feature = "transport-tuic")]
        let mut tuic_bound = Vec::with_capacity(tuic_inbounds.len());
        #[cfg(feature = "transport-tuic")]
        for target in &tuic_inbounds {
            let mut bound_sockets = Vec::with_capacity(target.sockets.len());
            for spec in &target.sockets {
                let udp = bind_quic_udp_listener(spec, Some(log_runtime_ref))?;
                udp.set_nonblocking(true)?;
                let actual_addr = udp.local_addr()?;
                local_addrs_vec.push(actual_addr);
                udp_addrs_vec.push(actual_addr);
                bound_sockets.push(crate::tuic::BoundTuicSocket {
                    socket: udp,
                    local_addr: actual_addr,
                    access_control: spec.access_control.clone(),
                });
            }
            tuic_bound.push((target.slot_index, bound_sockets));
        }
        let mut std_trojan_udp_sockets = Vec::with_capacity(trojan_udp_inbounds.len());
        for entry in &trojan_udp_inbounds {
            let udp = bind_trojan_udp_listener(entry, Some(log_runtime_ref))?;
            udp.set_nonblocking(true)?;
            let bound = udp.local_addr()?;
            local_addrs_vec.push(bound);
            udp_addrs_vec.push(bound);
            std_trojan_udp_sockets.push(udp);
        }
        let mut std_shadowsocks_udp_sockets =
            Vec::with_capacity(shadowsocks_udp_inbounds.len());
        for entry in &shadowsocks_udp_inbounds {
            let udp = bind_trojan_udp_listener(entry, Some(log_runtime_ref))?;
            udp.set_nonblocking(true)?;
            let bound = udp.local_addr()?;
            local_addrs_vec.push(bound);
            udp_addrs_vec.push(bound);
            std_shadowsocks_udp_sockets.push(udp);
        }
        let mut wg_bound = Vec::with_capacity(prepared.bundle.wireguard_start_order.len());
        for wg_ep in &*prepared.bundle.wireguard_start_order {
            let bound_addrs = wg_ep.bind_listeners()?;
            local_addrs_vec.extend(bound_addrs.iter().copied());
            udp_addrs_vec.extend(bound_addrs);
            wg_bound.push(Arc::clone(wg_ep));
        }
        #[cfg(test)]
        startup_fault(&prepared, RawCoreTestFault::AfterBind);
        let local_addrs: Box<[SocketAddr]> = local_addrs_vec.into_boxed_slice();
        let tcp_addrs: Box<[SocketAddr]> = tcp_addrs_vec.into_boxed_slice();
        let udp_addrs: Box<[SocketAddr]> = udp_addrs_vec.into_boxed_slice();
        let config = Arc::clone(&prepared.config);
        let counters = Arc::clone(&prepared.bundle.counters);
        let dispatcher = Arc::clone(&prepared.bundle.dispatcher);
        let inbound_budgets: Arc<[Arc<crate::connection_budget::ConnectionBudget>]> =
            config.inbounds().iter()
                .map(|inbound| prepared.bundle.resource_budgets.new_inbound_listener_budget_for(Some(inbound.tag())))
                .collect::<Vec<_>>()
                .into();
        let services = Arc::new(crate::sni_router::SniRouterServices {
            config: Arc::clone(&config),
            platform: server_escape_platform.clone(),
            resolution_backend: prepared.bundle.resolution_backend.clone(),
            selector: Arc::clone(&prepared.bundle.selector),
            log_runtime: Arc::clone(&prepared.bundle.log_runtime),
            slots: Arc::clone(&prepared.slots),
            dns_slots: Arc::clone(&prepared.dns_slots),
            portal_registry: Arc::clone(&prepared.bundle.portal_registry),
            #[cfg(feature = "tun-tcp")]
            udp_dispatcher: prepared.bundle.udp.clone(),
            tcp_dispatcher: Arc::clone(&dispatcher),
            registry: Arc::clone(&prepared.bundle.registry),
            stats: Arc::clone(&prepared.bundle.stats) as crate::stats_runtime::DynStatsCollector,
            outbound_tags: Arc::clone(&prepared.bundle.outbound_tags),
            establishment_timeout: policy.listener().session().establishment_timeout(),
            max_streams_per_connection: config.max_streams_per_connection(),
            xudp_global: Arc::clone(&xudp_global) as Arc<dyn crate::outbound_mux_pool::XudpMigrationTableHandle>,
            resource_budgets: Arc::clone(&prepared.bundle.resource_budgets),
            inbound_budgets,
        });
        let mut trojan_reality_cpus = Vec::new();
        for slot in services.slots.iter() {
            if let crate::sni_router::PreparedInboundSlot::Trojan(trojan) = slot
                && let Some(cpu_owner) = trojan.start_reality_if_needed(&reality_start_params)?
            {
                trojan_reality_cpus.push(cpu_owner);
            }
        }
        let mut ss_reality_cpus = Vec::new();
        for slot in services.slots.iter() {
            if let crate::sni_router::PreparedInboundSlot::Shadowsocks(ss) = slot
                && let Some(cpu_owner) = ss.start_reality_if_needed(
                    prepared.bundle.resolution_backend.clone(),
                    server_escape_platform.clone(),
                    parent,
                    stop,
                )?
            {
                ss_reality_cpus.push(cpu_owner);
            }
        }
        #[cfg(unix)]
        let mut bound_unix_listeners: Vec<BoundUnixSlotListener> = Vec::new();
        #[cfg(unix)]
        let mut unix_cleanup_paths: Vec<(
            std::path::PathBuf,
            Arc<crate::listener_socket::UnixAclAnchor>,
        )> = Vec::new();
        #[cfg(unix)]
        let mut unix_acl_watches: Vec<UnixInboundWatch> = Vec::new();
        #[cfg(unix)]
        for (slot_idx, handler) in config.inbounds().iter().enumerate() {
            if handler.unix_listeners().is_empty() {
                continue;
            }
            let Some(slot) = services.slots.get(slot_idx) else {
                return Err(io::Error::other("unixPath inbound slot index out of bounds"));
            };
            let is_streamable = matches!(
                slot,
                crate::sni_router::PreparedInboundSlot::Proxy { .. }
                    | crate::sni_router::PreparedInboundSlot::Direct(_)
                    | crate::sni_router::PreparedInboundSlot::SniRouter
                    | crate::sni_router::PreparedInboundSlot::Trojan(_)
                    | crate::sni_router::PreparedInboundSlot::Vmess(_)
                    | crate::sni_router::PreparedInboundSlot::Shadowsocks(_)
            ) || matches!(
                slot,
                crate::sni_router::PreparedInboundSlot::Vless(vless)
                    if vless.transport.is_tcp_transport()
            );
            #[cfg(feature = "transport-anytls")]
            let is_streamable = is_streamable
                || matches!(slot, crate::sni_router::PreparedInboundSlot::AnyTls(_));
            #[cfg(feature = "transport-hysteria2")]
            let is_streamable = is_streamable
                || matches!(
                    slot,
                    crate::sni_router::PreparedInboundSlot::HysteriaRealm(_)
                );
            if !is_streamable {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unixPath requires a stream inbound protocol",
                ));
            }
            for unix_sock in handler.unix_listeners() {
                let (unix_listener, anchor) = crate::listener_socket::bind_unix_listener_with_acl(
                    unix_sock.path(),
                    unix_sock.mode(),
                    unix_sock.is_abstract(),
                    unix_sock.strict_owner_only(),
                    unix_sock.options().rx_buffer_bytes(),
                    unix_sock.options().tx_buffer_bytes(),
                )?;
                if let Err(err) = unix_listener.set_nonblocking(true) {
                    if let Some(ref a) = anchor {
                        a.cleanup_owned(std::path::Path::new(unix_sock.path()));
                    }
                    return Err(err);
                }
                let anchor = anchor.map(Arc::new);
                #[cfg(feature = "transport-hysteria2")]
                if !unix_sock.is_abstract()
                    && let crate::sni_router::PreparedInboundSlot::HysteriaRealm(realm_in) = slot
                    && !realm_in.coordinator.arm_unix_socket_acl(
                        std::path::Path::new(unix_sock.path()),
                        unix_sock.mode(),
                        realm_in.plan.trusts_unix_proxy(),
                        Some(&services.log_runtime),
                    )
                {
                    if let Some(ref a) = anchor {
                        a.cleanup_owned(std::path::Path::new(unix_sock.path()));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "hysteriaRealm unixPath ACL verification failed",
                    ));
                }
                let slot_stop = CancellationToken::new();
                if let Some(ref anchor_ref) = anchor {
                    let pb = std::path::PathBuf::from(unix_sock.path());
                    unix_cleanup_paths.push((pb.clone(), Arc::clone(anchor_ref)));
                    unix_acl_watches.push(UnixInboundWatch {
                        path: pb,
                        anchor: Arc::clone(anchor_ref),
                        slot_stop: slot_stop.clone(),
                    });
                }
                bound_unix_listeners.push(BoundUnixSlotListener {
                    slot_idx,
                    listener: unix_listener,
                    raw_path: Box::from(unix_sock.path()),
                    anchor,
                    options: unix_sock.options().clone(),
                    slot_stop,
                });
            }
        }
        #[cfg(unix)]
        let has_unix_listeners = !bound_unix_listeners.is_empty();
        #[cfg(not(unix))]
        let has_unix_listeners = false;
        let (started_bridge, _) = crate::vless_reverse::BridgeManager::start_from_config(
            &config,
            &prepared.bundle.platform,
            prepared.client_config.as_ref(),
            Some(&prepared.bundle.resolution_backend),
            &prepared.bundle.selector,
            &dispatcher,
            &prepared.bundle.registry,
            #[cfg(feature = "tun-tcp")]
            prepared.bundle.udp.as_ref(),
            &(Arc::clone(&prepared.bundle.stats) as crate::stats_runtime::DynStatsCollector),
            &prepared.bundle.policy_enforcer,
            &prepared.bundle.outbound_tags,
            policy.listener().session().establishment_timeout(),
            caller_reverse_handoff,
            Some((&services, policy.listener().session())),
        )?;
        prepared
            .reverse_handoff
            .pools
            .insert_bridges(started_bridge.all_pools());
        bridge_manager = Some(started_bridge);
        #[cfg(feature = "tun-tcp")]
        let udp_policy_enforcer = Arc::clone(&prepared.bundle.policy_enforcer);
        #[cfg(feature = "tun-tcp")]
        let udp_stats = Arc::clone(&prepared.bundle.stats);
        #[cfg(feature = "tun-tcp")]
        let udp_outbound_tags = Arc::clone(&prepared.bundle.outbound_tags);
        let has_udp_listeners = !udp_inbounds.is_empty()
            || !trojan_udp_inbounds.is_empty()
            || !shadowsocks_udp_inbounds.is_empty();
        #[cfg(feature = "transport-hysteria2")]
        let has_hy2_listeners = !hy2_bound.is_empty();
        #[cfg(not(feature = "transport-hysteria2"))]
        let has_hy2_listeners = false;
        #[cfg(feature = "transport-tuic")]
        let has_tuic_listeners = !tuic_bound.is_empty();
        #[cfg(not(feature = "transport-tuic"))]
        let has_tuic_listeners = false;
        runtime.block_on(async {
            #[cfg(feature = "transport-xhttp")]
            let vmess_xhttp_slots: Vec<Arc<crate::vmess_inbound::PreparedVmessInbound>> = services
                .slots
                .iter()
                .filter_map(|slot| match slot {
                    crate::sni_router::PreparedInboundSlot::Vmess(vmess)
                        if vmess.transport.is_xhttp() =>
                    {
                        Some(Arc::clone(vmess))
                    }
                    _ => None,
                })
                .collect();
            #[cfg(feature = "transport-xhttp")]
            let vless_xhttp_entries: Vec<Arc<crate::vless_inbound_transports::PreparedVlessInbound>> =
                services
                    .slots
                    .iter()
                    .filter_map(|slot| match slot {
                        crate::sni_router::PreparedInboundSlot::Vless(vless)
                            if vless.transport.is_xhttp() =>
                        {
                            Some(Arc::clone(vless))
                        }
                        _ => None,
                    })
                    .collect();
            #[cfg(feature = "transport-xhttp")]
            let mut xhttp_app_tasks = tokio::task::JoinSet::new();
            #[cfg(feature = "transport-xhttp")]
            for (slot_idx, slot) in services.slots.iter().enumerate() {
                let slot_local = inbounds
                    .iter()
                    .position(|e| e.spec.index == slot_idx)
                    .or_else(|| {
                        #[cfg(feature = "tun-tcp")]
                        {
                            udp_inbounds
                                .iter()
                                .position(|e| e.index == slot_idx)
                                .map(|pos| inbounds.len() + pos)
                        }
                        #[cfg(not(feature = "tun-tcp"))]
                        {
                            None
                        }
                    })
                    .and_then(|pos| local_addrs.get(pos).copied())
                    .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
                let slot_services = crate::inbound_detour::services_for_inbound_slot(
                    &services,
                    slot_idx,
                    policy.listener().session(),
                );
                match slot {
                    crate::sni_router::PreparedInboundSlot::Vmess(vmess) => {
                        vmess.start_xhttp_if_needed(
                            &slot_services,
                            slot_local,
                            stop,
                            &mut xhttp_app_tasks,
                        )?;
                    }
                    crate::sni_router::PreparedInboundSlot::Vless(vless) => {
                        vless.start_xhttp_if_needed(
                            &slot_services,
                            slot_local,
                            &vless.state.stop,
                            &mut xhttp_app_tasks,
                        )?;
                    }
                    _ => {}
                }
            }
            let mut tokio_listeners = Vec::with_capacity(std_listeners.len());
            for (std_l, entry) in std_listeners.into_iter().zip(inbounds) {
                tokio_listeners.push(BoundRawInbound {
                    listener: tokio::net::TcpListener::from_std(std_l)?,
                    spec: entry.spec,
                    #[cfg(target_os = "linux")]
                    netns: entry.netns,
                });
            }
            #[cfg(feature = "tun-tcp")]
            let mut udp_tasks = tokio::task::JoinSet::new();
            #[cfg(feature = "tun-tcp")]
            if !std_udp_sockets.is_empty() {
                #[cfg(feature = "transport-xhttp-h3")]
                let mut vmess_h3_buckets: VmessH3GroupMap = std::collections::HashMap::new();
                #[cfg(feature = "transport-xhttp-h3")]
                let mut vless_h3_groups: VlessH3GroupMap = std::collections::HashMap::new();
                for (std_u, entry) in std_udp_sockets.into_iter().zip(udp_inbounds) {
                    let slot_svcs = crate::inbound_detour::services_for_inbound_slot(
                        &services,
                        entry.index,
                        policy.listener().session(),
                    );
                    let Some(slot) = services.slots.get(entry.index) else {
                        return Err(io::Error::other("UDP listener slot index out of bounds"));
                    };
                    match slot {
                        crate::sni_router::PreparedInboundSlot::Direct(direct) => {
                            let udp_dispatcher = slot_svcs.udp_dispatcher.clone().ok_or_else(|| {
                                io::Error::other("direct UDP listener requires UDP dispatcher")
                            })?;
                            let sock = Arc::new(tokio::net::UdpSocket::from_std(std_u)?);
                            udp_tasks.spawn(crate::direct_inbound::run_direct_udp_listener(
                                sock,
                                entry.access_control,
                                Arc::clone(direct),
                                udp_dispatcher,
                                Arc::clone(&udp_policy_enforcer),
                                Arc::clone(&udp_stats) as crate::stats_runtime::DynStatsCollector,
                                Arc::clone(&udp_outbound_tags),
                                policy.listener().session().establishment_timeout(),
                                policy.listener().shutdown_timeout(),
                                Arc::clone(&services.resource_budgets),
                                parent.clone(),
                                stop.clone(),
                            ));
                        }
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        crate::sni_router::PreparedInboundSlot::Tproxy(tproxy) => {
                            let udp_dispatcher = slot_svcs.udp_dispatcher.clone().ok_or_else(|| {
                                io::Error::other("tproxy UDP listener requires UDP dispatcher")
                            })?;
                            udp_tasks.spawn(Arc::clone(tproxy).run_tproxy_udp(
                                std_u,
                                entry.access_control,
                                udp_dispatcher,
                                Arc::clone(&udp_policy_enforcer),
                                Arc::clone(&udp_stats) as crate::stats_runtime::DynStatsCollector,
                                Arc::clone(&udp_outbound_tags),
                                policy.listener().session().establishment_timeout(),
                                policy.listener().shutdown_timeout(),
                                Arc::clone(&services.resource_budgets),
                                parent.clone(),
                                stop.clone(),
                            ));
                        }
                        crate::sni_router::PreparedInboundSlot::Vmess(vmess) => {
                            let sock_local = std_u
                                .local_addr()
                                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                            match &vmess.transport {
                                #[cfg(feature = "transport-mkcp")]
                                crate::vmess_inbound_transports::VmessInboundTransport::Mkcp {
                                    options,
                                    max_active_sessions,
                                    drain_budget,
                                } => {
                                    let listener_budget = services
                                        .inbound_budgets
                                        .get(entry.index)
                                        .map(Arc::clone)
                                        .ok_or_else(|| {
                                            io::Error::other(
                                                "VMess mKCP listener budget index out of bounds",
                                            )
                                        })?;
                                    udp_tasks.spawn(
                                        crate::vmess_inbound_transports::serve_vmess_mkcp_listener(
                                            std_u,
                                            options.clone(),
                                            *max_active_sessions,
                                            *drain_budget,
                                            Arc::clone(vmess),
                                            crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                                establishment_timeout: policy
                                                    .listener()
                                                    .session()
                                                    .establishment_timeout(),
                                                local_addr: sock_local,
                                                services: Arc::clone(&slot_svcs),
                                                listener_budget,
                                                access_control: entry.access_control,
                                                stop: stop.clone(),
                                            },
                                        ),
                                    );
                                }
                                #[cfg(feature = "transport-quic")]
                                crate::vmess_inbound_transports::VmessInboundTransport::Quic(
                                    quic,
                                ) => {
                                    let listener_budget = services
                                        .inbound_budgets
                                        .get(entry.index)
                                        .map(Arc::clone)
                                        .ok_or_else(|| {
                                            io::Error::other(
                                                "VMess QUIC listener budget index out of bounds",
                                            )
                                        })?;
                                    udp_tasks.spawn(
                                        crate::vmess_inbound_transports::serve_vmess_quic_listener(
                                            std_u,
                                            Arc::clone(quic),
                                            Arc::clone(vmess),
                                            crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                                establishment_timeout: policy
                                                    .listener()
                                                    .session()
                                                    .establishment_timeout(),
                                                local_addr: sock_local,
                                                services: Arc::clone(&slot_svcs),
                                                listener_budget,
                                                access_control: entry.access_control,
                                                stop: stop.clone(),
                                            },
                                        ),
                                    );
                                }
                                #[cfg(feature = "transport-xhttp-h3")]
                                crate::vmess_inbound_transports::VmessInboundTransport::Xhttp(
                                    _,
                                ) => {
                                    let entry_group = vmess_h3_buckets
                                        .entry(entry.index)
                                        .or_insert_with(|| (Arc::clone(vmess), Vec::new()));
                                    entry_group.1.push((std_u, entry.access_control));
                                }
                                _ => {
                                    let _ = sock_local;
                                    return Err(io::Error::other(
                                        "UDP listener slot VMess transport must be mKCP, QUIC, or XHTTP H3",
                                    ));
                                }
                            }
                        }
                        crate::sni_router::PreparedInboundSlot::Vless(vless) => {
                            let sock_local = std_u
                                .local_addr()
                                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                            match &vless.transport {
                                #[cfg(feature = "transport-mkcp")]
                                crate::vmess_inbound_transports::VmessInboundTransport::Mkcp {
                                    options,
                                    max_active_sessions,
                                    drain_budget,
                                } => {
                                    let listener_budget = services
                                        .inbound_budgets
                                        .get(entry.index)
                                        .map(Arc::clone)
                                        .ok_or_else(|| {
                                            io::Error::other(
                                                "VLESS mKCP listener budget index out of bounds",
                                            )
                                        })?;
                                    udp_tasks.spawn(
                                        crate::vless_inbound_transports::serve_vless_mkcp_listener(
                                            std_u,
                                            options.clone(),
                                            *max_active_sessions,
                                            *drain_budget,
                                            Arc::clone(vless),
                                            crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                                establishment_timeout: policy
                                                    .listener()
                                                    .session()
                                                    .establishment_timeout(),
                                                local_addr: sock_local,
                                                services: Arc::clone(&slot_svcs),
                                                listener_budget,
                                                access_control: entry.access_control,
                                                stop: vless.state.stop.clone(),
                                            },
                                        ),
                                    );
                                }
                                #[cfg(feature = "transport-quic")]
                                crate::vmess_inbound_transports::VmessInboundTransport::Quic(
                                    quic,
                                ) => {
                                    let listener_budget = services
                                        .inbound_budgets
                                        .get(entry.index)
                                        .map(Arc::clone)
                                        .ok_or_else(|| {
                                            io::Error::other(
                                                "VLESS QUIC listener budget index out of bounds",
                                            )
                                        })?;
                                    udp_tasks.spawn(
                                        crate::vless_inbound_transports::serve_vless_quic_listener(
                                            std_u,
                                            Arc::clone(quic),
                                            Arc::clone(vless),
                                            crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                                establishment_timeout: policy
                                                    .listener()
                                                    .session()
                                                    .establishment_timeout(),
                                                local_addr: sock_local,
                                                services: Arc::clone(&slot_svcs),
                                                listener_budget,
                                                access_control: entry.access_control,
                                                stop: vless.state.stop.clone(),
                                            },
                                        ),
                                    );
                                }
                                #[cfg(feature = "transport-xhttp-h3")]
                                crate::vmess_inbound_transports::VmessInboundTransport::Xhttp(
                                    _,
                                ) => {
                                    let entry_group = vless_h3_groups
                                        .entry(entry.index)
                                        .or_insert_with(|| (Arc::clone(vless), Vec::new()));
                                    entry_group.1.push((std_u, entry.access_control));
                                }
                                _ => {
                                    let _ = sock_local;
                                    return Err(io::Error::other(
                                        "UDP listener slot VLESS transport must be mKCP, QUIC, or XHTTP H3",
                                    ));
                                }
                            }
                        }
                        _ => {
                            return Err(io::Error::other(
                                "UDP listener slot must be direct, tproxy, VMess, or VLESS UDP inbound",
                            ));
                        }
                    }
                }
                #[cfg(feature = "transport-xhttp-h3")]
                for (slot_idx, (vmess, group)) in vmess_h3_buckets {
                    if let crate::vmess_inbound_transports::VmessInboundTransport::Xhttp(xhttp) =
                        &vmess.transport
                    {
                        let listener_budget = services
                            .inbound_budgets
                            .get(slot_idx)
                            .map(Arc::clone)
                            .ok_or_else(|| {
                                io::Error::other(
                                    "VMess XHTTP H3 listener budget index out of bounds",
                                )
                            })?;
                        let h3_fut = xhttp.start_and_serve_h3(
                            group,
                            vmess.access_control.as_ref(),
                            Some((&services.resource_budgets, &listener_budget)),
                            stop.clone(),
                        )?;
                        udp_tasks.spawn(h3_fut);
                    }
                }
                #[cfg(feature = "transport-xhttp-h3")]
                for (slot_idx, (vless, group)) in vless_h3_groups {
                    if let crate::vmess_inbound_transports::VmessInboundTransport::Xhttp(xhttp) =
                        &vless.transport
                    {
                        let listener_budget = services
                            .inbound_budgets
                            .get(slot_idx)
                            .map(Arc::clone)
                            .ok_or_else(|| {
                                io::Error::other(
                                    "VLESS XHTTP H3 listener budget index out of bounds",
                                )
                            })?;
                        let h3_fut = xhttp.start_and_serve_h3_observed(
                            group,
                            vless.access_control.as_ref(),
                            Some((&services.resource_budgets, &listener_budget)),
                            vless.state.stop.clone(),
                            Some(Arc::clone(&vless.state)),
                        )?;
                        udp_tasks.spawn(h3_fut);
                    }
                }
            }
            let trojan_streams = services.resource_budgets.streams.clone();
            #[cfg_attr(
                not(any(feature = "transport-xhttp", feature = "transport-xhttp-h3")),
                allow(
                    unused_mut,
                    reason = "XHTTP task handles are only pushed when XHTTP or XHTTP/H3 transport is enabled"
                )
            )]
            let mut trojan_xhttp_handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
            #[cfg(feature = "transport-xhttp")]
            for (slot_idx, slot) in services.slots.iter().enumerate() {
                if let crate::sni_router::PreparedInboundSlot::Trojan(trojan) = slot
                    && let Some(handle) = trojan.start_xhttp_if_needed(
                        &crate::inbound_detour::services_for_inbound_slot(
                            &services,
                            slot_idx,
                            policy.listener().session(),
                        ),
                        &trojan_streams,
                        parent,
                        stop,
                    )?
                {
                    trojan_xhttp_handles.push(handle);
                } else if let crate::sni_router::PreparedInboundSlot::Shadowsocks(ss) = slot
                    && let Some(handle) = ss.start_xhttp_if_needed(
                        &crate::inbound_detour::services_for_inbound_slot(
                            &services,
                            slot_idx,
                            policy.listener().session(),
                        ),
                        &trojan_streams,
                        parent,
                        stop,
                    )?
                {
                    trojan_xhttp_handles.push(handle);
                }
            }
            let mut trojan_udp_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
            #[cfg(feature = "transport-xhttp-h3")]
            let mut trojan_h3_groups: TaggedH3GroupMap = std::collections::BTreeMap::new();
            for (std_u, entry) in std_trojan_udp_sockets.into_iter().zip(trojan_udp_inbounds) {
                let Some(crate::sni_router::PreparedInboundSlot::Trojan(trojan)) =
                    services.slots.get(entry.index)
                else {
                    return Err(io::Error::other("Trojan UDP listener slot mismatch"));
                };
                let slot_svcs = crate::inbound_detour::services_for_inbound_slot(
                    &services,
                    entry.index,
                    policy.listener().session(),
                );
                match &trojan.carrier {
                    #[cfg(feature = "transport-quic")]
                    crate::trojan_inbound::TrojanInboundCarrier::Quic(_) => {
                        let prep = Arc::clone(trojan);
                        let svcs = Arc::clone(&slot_svcs);
                        let lb = services
                            .inbound_budgets
                            .get(entry.index)
                            .map(Arc::clone)
                            .ok_or_else(|| {
                                io::Error::other("Trojan QUIC listener budget index out of bounds")
                            })?;
                        let st = trojan_streams.clone();
                        let acl = entry.access_control;
                        let is_native = config.is_native();
                        let p_tok = parent.clone();
                        let s_tok = stop.clone();
                        trojan_udp_tasks.spawn(async move {
                            let _ = crate::trojan_inbound::run_trojan_quic_listener(
                                std_u, acl, prep, svcs, lb, st, is_native, p_tok, s_tok,
                            )
                            .await;
                        });
                    }
                    #[cfg(feature = "transport-mkcp")]
                    crate::trojan_inbound::TrojanInboundCarrier::Mkcp(_) => {
                        let prep = Arc::clone(trojan);
                        let svcs = Arc::clone(&slot_svcs);
                        let lb = services
                            .inbound_budgets
                            .get(entry.index)
                            .map(Arc::clone)
                            .ok_or_else(|| {
                                io::Error::other("Trojan mKCP listener budget index out of bounds")
                            })?;
                        let st = trojan_streams.clone();
                        let acl = entry.access_control;
                        let p_tok = parent.clone();
                        let s_tok = stop.clone();
                        trojan_udp_tasks.spawn(async move {
                            let _ = crate::trojan_inbound::run_trojan_mkcp_listener(
                                std_u, acl, prep, svcs, lb, st, p_tok, s_tok,
                            )
                            .await;
                        });
                    }
                    #[cfg(feature = "transport-xhttp-h3")]
                    crate::trojan_inbound::TrojanInboundCarrier::Xhttp(_) => {
                        trojan_h3_groups
                            .entry(entry.index)
                            .or_default()
                            .push((std_u, entry.access_control));
                    }
                    _ => {
                        let _ = std_u;
                        let _ = &trojan_streams;
                        return Err(io::Error::other(
                            "unsupported Trojan UDP carrier in this build",
                        ));
                    }
                }
            }
            #[cfg(feature = "transport-xhttp-h3")]
            for (slot_idx, socks) in trojan_h3_groups {
                if let Some(crate::sni_router::PreparedInboundSlot::Trojan(trojan)) =
                    services.slots.get(slot_idx)
                {
                    let listener_budget = services
                        .inbound_budgets
                        .get(slot_idx)
                        .map(Arc::clone)
                        .ok_or_else(|| {
                            io::Error::other("Trojan XHTTP H3 listener budget index out of bounds")
                        })?;
                    if let Some(handle) = trojan.start_xhttp_h3_if_needed(
                        socks,
                        &services.resource_budgets,
                        &listener_budget,
                        stop,
                    )? {
                        trojan_xhttp_handles.push(handle);
                    }
                }
            }
            #[cfg(feature = "transport-xhttp-h3")]
            let mut ss_h3_groups: TaggedH3GroupMap = std::collections::BTreeMap::new();
            for (std_u, entry) in std_shadowsocks_udp_sockets
                .into_iter()
                .zip(shadowsocks_udp_inbounds)
            {
                let Some(crate::sni_router::PreparedInboundSlot::Shadowsocks(ss)) =
                    services.slots.get(entry.index)
                else {
                    return Err(io::Error::other("Shadowsocks UDP listener slot mismatch"));
                };
                let slot_svcs = crate::inbound_detour::services_for_inbound_slot(
                    &services,
                    entry.index,
                    policy.listener().session(),
                );
                if ss.is_bare_network_carrier() {
                    let prep = Arc::clone(ss);
                    let svcs = Arc::clone(&slot_svcs);
                    let acl = entry.access_control;
                    let p_tok = parent.clone();
                    let s_tok = stop.clone();
                    trojan_udp_tasks.spawn(async move {
                        let _ = crate::shadowsocks_inbound::run_shadowsocks_bare_udp_listener(
                            std_u, acl, prep, svcs, p_tok, s_tok,
                        )
                        .await;
                    });
                    continue;
                }
                match &ss.carrier {
                    #[cfg(feature = "transport-quic")]
                    crate::shadowsocks_inbound::ShadowsocksInboundCarrier::Quic(_) => {
                        let prep = Arc::clone(ss);
                        let svcs = Arc::clone(&slot_svcs);
                        let lb = services
                            .inbound_budgets
                            .get(entry.index)
                            .map(Arc::clone)
                            .ok_or_else(|| {
                                io::Error::other(
                                    "Shadowsocks QUIC listener budget index out of bounds",
                                )
                            })?;
                        let st = trojan_streams.clone();
                        let acl = entry.access_control;
                        let is_native = config.is_native();
                        let p_tok = parent.clone();
                        let s_tok = stop.clone();
                        trojan_udp_tasks.spawn(async move {
                            let _ = crate::shadowsocks_inbound::run_shadowsocks_quic_listener(
                                std_u, acl, prep, svcs, lb, st, is_native, p_tok, s_tok,
                            )
                            .await;
                        });
                    }
                    #[cfg(feature = "transport-mkcp")]
                    crate::shadowsocks_inbound::ShadowsocksInboundCarrier::Mkcp(_) => {
                        let prep = Arc::clone(ss);
                        let svcs = Arc::clone(&slot_svcs);
                        let lb = services
                            .inbound_budgets
                            .get(entry.index)
                            .map(Arc::clone)
                            .ok_or_else(|| {
                                io::Error::other(
                                    "Shadowsocks mKCP listener budget index out of bounds",
                                )
                            })?;
                        let st = trojan_streams.clone();
                        let acl = entry.access_control;
                        let p_tok = parent.clone();
                        let s_tok = stop.clone();
                        trojan_udp_tasks.spawn(async move {
                            let _ = crate::shadowsocks_inbound::run_shadowsocks_mkcp_listener(
                                std_u, acl, prep, svcs, lb, st, p_tok, s_tok,
                            )
                            .await;
                        });
                    }
                    #[cfg(feature = "transport-xhttp-h3")]
                    crate::shadowsocks_inbound::ShadowsocksInboundCarrier::Xhttp(_) => {
                        ss_h3_groups
                            .entry(entry.index)
                            .or_default()
                            .push((std_u, entry.access_control));
                    }
                    _ => {
                        let _ = std_u;
                        return Err(io::Error::other(
                            "unsupported Shadowsocks UDP carrier in this build",
                        ));
                    }
                }
            }
            #[cfg(feature = "transport-xhttp-h3")]
            for (slot_idx, socks) in ss_h3_groups {
                if let Some(crate::sni_router::PreparedInboundSlot::Shadowsocks(ss)) =
                    services.slots.get(slot_idx)
                {
                    let listener_budget = services
                        .inbound_budgets
                        .get(slot_idx)
                        .map(Arc::clone)
                        .ok_or_else(|| {
                            io::Error::other(
                                "Shadowsocks XHTTP H3 listener budget index out of bounds",
                            )
                        })?;
                    if let Some(handle) = ss.start_xhttp_h3_if_needed(
                        socks,
                        &services.resource_budgets,
                        &listener_budget,
                        stop,
                    )? {
                        trojan_xhttp_handles.push(handle);
                    }
                }
            }
            #[cfg(unix)]
            let unix_cleanup_paths = Arc::new(std::sync::Mutex::new(unix_cleanup_paths));
            let aux_stop = CancellationToken::new();
            #[cfg(unix)]
            let mut unix_tasks = tokio::task::JoinSet::new();
            #[cfg(unix)]
            for bound in bound_unix_listeners {
                let link_stop = aux_stop.clone();
                let combined_stop = CancellationToken::new();
                let s_comb1 = combined_stop.clone();
                let s_slot = bound.slot_stop.clone();
                let s_link = link_stop.clone();
                let inbound_stop = match services.slots.get(bound.slot_idx) {
                    Some(crate::sni_router::PreparedInboundSlot::Vless(inbound)) => Some(inbound.state.stop.clone()),
                    _ => None,
                };
                tokio::spawn(async move {
                    tokio::select! {
                        () = s_slot.cancelled() => {}
                        () = async {
                            if let Some(token) = inbound_stop {
                                token.cancelled().await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => {}
                        () = s_link.cancelled() => {}
                    }
                    s_comb1.cancel();
                });
                let unix_auth = if bound.slot_idx == 0 {
                    auth.as_ref().map(SocksAsyncAuthOwner::handle)
                } else {
                    None
                };
                unix_tasks.spawn(run_unified_unix_listener(
                    bound,
                    Arc::clone(&config),
                    Arc::clone(&services),
                    unix_auth,
                    policy.listener(),
                    parent.clone(),
                    combined_stop,
                ));
            }
            #[cfg(unix)]
            if !unix_acl_watches.is_empty() {
                let watch_stop = aux_stop.clone();
                let watch_log = Arc::clone(&prepared.bundle.log_runtime);
                unix_tasks.spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_millis(250));
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        tokio::select! {
                            biased;
                            () = watch_stop.cancelled() => break,
                            _ = interval.tick() => {}
                        }
                        for w in &unix_acl_watches {
                            if w.slot_stop.is_cancelled() {
                                continue;
                            }
                            if !w.anchor.verify_runtime(&w.path) {
                                watch_log.emit_runtime(
                                    weneed_config_adapter::NativeLogLevel::Error,
                                    "inbound",
                                    &format!(
                                        "inbound unixPath '{}' ACL/inode verification failed; stopping listener",
                                        w.path.display()
                                    ),
                                );
                                w.slot_stop.cancel();
                            }
                        }
                    }
                });
            }
            #[cfg(feature = "transport-hysteria2")]
            let mut hy2_tasks = tokio::task::JoinSet::new();
            #[cfg(feature = "transport-hysteria2")]
            if !hy2_bound.is_empty() {
                let hy2_budget = Arc::clone(&services.resource_budgets.quic_memory);
                for (slot_index, bound_sockets) in hy2_bound {
                    let Some(crate::sni_router::PreparedInboundSlot::Hysteria2(hy2)) =
                        services.slots.get(slot_index)
                    else {
                        return Err(io::Error::other("Hysteria 2 listener slot mismatch"));
                    };
                    let primary_local_addr = bound_sockets
                        .first()
                        .map(|socket| socket.local_addr)
                        .ok_or_else(|| io::Error::other("Hysteria 2 listener missing socket"))?;
                    let hy2_svcs = crate::inbound_detour::services_for_inbound_slot(
                        &services,
                        slot_index,
                        policy.listener().session(),
                    );
                    let (endpoint, primary_acl, per_conn_cost, realm_demux) =
                        crate::hysteria2::prepare_hysteria2_endpoint(
                            hy2,
                            bound_sockets,
                            &hy2_svcs,
                            policy.listener().max_active_sessions(),
                            policy.listener().max_pending_handshakes(),
                        )?;
                    let listener_budget = services
                        .inbound_budgets
                        .get(slot_index)
                        .map(Arc::clone)
                        .ok_or_else(|| {
                            io::Error::other("Hysteria 2 listener budget index out of bounds")
                        })?;
                    hy2_tasks.spawn(crate::hysteria2::run_hysteria2_endpoint(
                        Arc::clone(hy2),
                        endpoint,
                        primary_acl,
                        per_conn_cost,
                        primary_local_addr,
                        hy2_svcs,
                        listener_budget,
                        policy.listener().max_active_sessions(),
                        policy.listener().max_pending_handshakes(),
                        Arc::clone(&hy2_budget),
                        realm_demux,
                        parent.clone(),
                        stop.clone(),
                    ));
                }
            }
            #[cfg(feature = "transport-tuic")]
            let mut tuic_tasks = tokio::task::JoinSet::new();
            #[cfg(feature = "transport-tuic")]
            if !tuic_bound.is_empty() {
                let tuic_budget = Arc::clone(&services.resource_budgets.quic_memory);
                for (slot_index, bound_sockets) in tuic_bound {
                    let Some(crate::sni_router::PreparedInboundSlot::Tuic(tuic)) =
                        services.slots.get(slot_index)
                    else {
                        return Err(io::Error::other("TUIC listener slot mismatch"));
                    };
                    let primary_local_addr = bound_sockets
                        .first()
                        .map(|socket| socket.local_addr)
                        .ok_or_else(|| io::Error::other("TUIC listener missing socket"))?;
                    let tuic_svcs = crate::inbound_detour::services_for_inbound_slot(
                        &services,
                        slot_index,
                        policy.listener().session(),
                    );
                    let (endpoint, primary_acl, per_conn_cost) =
                        crate::tuic::prepare_tuic_endpoint(
                            tuic,
                            bound_sockets,
                            &tuic_svcs,
                            policy.listener().max_pending_handshakes(),
                        )?;
                    let listener_budget = services
                        .inbound_budgets
                        .get(slot_index)
                        .map(Arc::clone)
                        .ok_or_else(|| {
                            io::Error::other("TUIC listener budget index out of bounds")
                        })?;
                    tuic_tasks.spawn(crate::tuic::run_tuic_endpoint(
                        Arc::clone(tuic),
                        endpoint,
                        primary_acl,
                        per_conn_cost,
                        primary_local_addr,
                        tuic_svcs,
                        listener_budget,
                        policy.listener().max_active_sessions(),
                        Arc::clone(&tuic_budget),
                        parent.clone(),
                        stop.clone(),
                    ));
                }
            }
            let mut started_wg = Vec::with_capacity(wg_bound.len());
            let mut wg_start_err = None;
            if !wg_bound.is_empty() {
                let wg_services = crate::wireguard::WireguardStartServices {
                    tcp_dispatcher: Arc::clone(&services.tcp_dispatcher),
                    #[cfg(feature = "tun-tcp")]
                    udp_dispatcher: services.udp_dispatcher.clone(),
                    dns_hijack: prepared.dns_hijack.clone(),
                    icmp_router: Arc::clone(&prepared.bundle.icmp_router),
                    outbound_tags: Arc::clone(&prepared.bundle.outbound_tags),
                };
                for wg_ep in &wg_bound {
                    match wg_ep.start(Some(wg_services.clone()), parent.clone()).await {
                        Ok(()) => started_wg.push(Arc::clone(wg_ep)),
                        Err(err) => {
                            wg_start_err = Some(err);
                            break;
                        }
                    }
                }
            }
            if wg_start_err.is_some() || parent.is_cancelled() {
                stop.cancel();
                cancel_vless();
                if !prepared.cohosted_bundle {
                    prepared.bundle.detour.cancel();
                }
                for started in started_wg.iter().rev() {
                    started
                        .stop_and_drain(policy.listener().shutdown_timeout())
                        .await;
                }
                #[cfg(feature = "transport-xhttp")]
                {
                    for vmess in &vmess_xhttp_slots {
                        vmess.close_xhttp_legacy();
                    }
                    for vless in &vless_xhttp_entries {
                        vless.close_xhttp_legacy();
                    }
                    while xhttp_app_tasks.join_next().await.is_some() {}
                }
                #[cfg(feature = "tun-tcp")]
                while udp_tasks.join_next().await.is_some() {}
                while trojan_udp_tasks.join_next().await.is_some() {}
                for handle in trojan_xhttp_handles {
                    let _ = handle.await;
                }
                #[cfg(unix)]
                while unix_tasks.join_next().await.is_some() {}
                #[cfg(feature = "transport-hysteria2")]
                while hy2_tasks.join_next().await.is_some() {}
                #[cfg(feature = "transport-tuic")]
                while tuic_tasks.join_next().await.is_some() {}
                return Err(wg_start_err.unwrap_or_else(|| io::ErrorKind::Interrupted.into()));
            }
            observer.update(|s| s.listener_alive = true);
            ready
                .send(Ok(ReadyPayload {
                    counters,
                    local_addrs,
                    tcp_addrs,
                    udp_addrs,
                }))
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            let make_accept_stop_hook = || -> Box<dyn FnOnce() + Send> {
                let aux_stop = aux_stop.clone();
                let obs = Arc::clone(observer);
                #[cfg(unix)]
                let paths = Arc::clone(&unix_cleanup_paths);
                Box::new(move || {
                    aux_stop.cancel();
                    #[cfg(unix)]
                    for (path, anchor) in paths
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .drain(..)
                    {
                        anchor.cleanup_owned(&path);
                    }
                    obs.update(|s| s.listener_alive = false);
                })
            };
            let single_socks_bypass_allowed = !config.is_native()
                || config.inbounds().first().is_some_and(|ib| {
                    !ib.socket_options().accept_proxy_protocol
                        && ib.additional_tcp_listeners().is_empty()
                        && ib.host_selections().is_empty()
                        && ib.detour().is_none()
                });
            let drain_bridge = {
                let drain_parent = parent.clone();
                let drain_stop = stop.clone();
                let drain_accept = accept_stop.clone();
                let drain_session = session_stop.clone();
                let drain_observer = Arc::clone(observer);
                let drain_grace = policy.shutdown_drain();
                tokio::spawn(async move {
                    tokio::select! {
                        biased;
                        () = drain_parent.cancelled() => {}
                        () = drain_stop.cancelled() => {}
                    }
                    let already_accept_stopped = drain_accept.cancel.is_cancelled();
                    if !already_accept_stopped {
                        drain_accept.cancel.cancel();
                        if let Some(grace) = drain_grace.filter(|d| !d.is_zero()) {
                            let deadline = tokio::time::Instant::now() + grace;
                            while tokio::time::Instant::now() < deadline {
                                let snap = drain_observer.snapshot();
                                if snap.active == 0 && snap.registry_entries == 0 && snap.raw_io == 0 {
                                    break;
                                }
                                let next = tokio::time::Instant::now() + Duration::from_millis(10);
                                tokio::time::sleep_until(next.min(deadline)).await;
                            }
                        }
                    }
                    drain_session.cancel();
                })
            };
            let accept_res = if tokio_listeners.is_empty() {
                let mut aux_stopped = false;
                let mut hook = Some(make_accept_stop_hook());
                loop {
                    tokio::select! {
                        biased;
                        () = session_stop.cancelled() => break Ok(()),
                        () = accept_stop.cancel.cancelled(), if !aux_stopped => {
                            aux_stopped = true;
                            if let Some(cb) = hook.take() {
                                cb();
                            }
                            accept_stop.mark_stopped();
                        }
                    }
                }
            } else if tokio_listeners.len() == 1
                && services.slots.len() == 1
                && single_socks_bypass_allowed
                && !has_udp_listeners
                && !has_unix_listeners
                && !has_hy2_listeners
                && !has_tuic_listeners
                && matches!(
                    services.slots.first(),
                    Some(crate::sni_router::PreparedInboundSlot::Proxy {
                        protocol: ProxyProtocolKind::Socks,
                        security: crate::sni_router::RawInboundSecurity::None,
                    })
                )
            {
                let Some(bound) = tokio_listeners.into_iter().next() else {
                    return Err(io::Error::other("single TCP listener missing"));
                };
                accept_native_sessions_with_netns(
                    bound.listener,
                    #[cfg(target_os = "linux")]
                    bound.netns,
                    config,
                    policy,
                    dispatcher,
                    auth.as_ref().map(SocksAsyncAuthOwner::handle),
                    Arc::clone(&services.resource_budgets),
                    services.inbound_budgets.first().map(Arc::clone),
                    session_stop,
                    session_stop,
                    accept_stop,
                    Some(make_accept_stop_hook()),
                    observer,
                    frontend_owner,
                )
                .await
            } else {
                accept_native_inbound_listeners(
                    tokio_listeners,
                    config,
                    policy,
                    dispatcher,
                    services,
                    auth.as_ref().map(SocksAsyncAuthOwner::handle),
                    session_stop,
                    session_stop,
                    accept_stop,
                    Some(make_accept_stop_hook()),
                    observer,
                    frontend_owner,
                )
                .await
            };
            drain_bridge.abort();
            session_stop.cancel();
            stop.cancel();
            cancel_vless();
            aux_stop.cancel();
            if !prepared.cohosted_bundle {
                prepared.bundle.detour.cancel();
            }
            for started in started_wg.iter().rev() {
                started
                    .stop_and_drain(policy.listener().shutdown_timeout())
                    .await;
            }
            #[cfg(feature = "transport-xhttp")]
            {
                for vmess in &vmess_xhttp_slots {
                    vmess.close_xhttp_legacy();
                }
                for vless in &vless_xhttp_entries {
                    vless.close_xhttp_legacy();
                }
                if !xhttp_app_tasks.is_empty()
                    && tokio::time::timeout(policy.listener().shutdown_timeout(), async {
                        while xhttp_app_tasks.join_next().await.is_some() {}
                    })
                    .await
                    .is_err()
                {
                    xhttp_app_tasks.abort_all();
                    while xhttp_app_tasks.join_next().await.is_some() {}
                }
            }
            #[cfg(feature = "tun-tcp")]
            if !udp_tasks.is_empty()
                && tokio::time::timeout(policy.listener().shutdown_timeout(), async {
                    while udp_tasks.join_next().await.is_some() {}
                })
                .await
                .is_err()
            {
                udp_tasks.abort_all();
                while udp_tasks.join_next().await.is_some() {}
            }
            if !trojan_udp_tasks.is_empty()
                && tokio::time::timeout(policy.listener().shutdown_timeout(), async {
                    while trojan_udp_tasks.join_next().await.is_some() {}
                })
                .await
                .is_err()
            {
                trojan_udp_tasks.abort_all();
                while trojan_udp_tasks.join_next().await.is_some() {}
            }
            if !trojan_xhttp_handles.is_empty() {
                let aborts: Vec<_> = trojan_xhttp_handles
                    .iter()
                    .map(tokio::task::JoinHandle::abort_handle)
                    .collect();
                if tokio::time::timeout(policy.listener().shutdown_timeout(), async {
                    for handle in &mut trojan_xhttp_handles {
                        let _ = handle.await;
                    }
                })
                .await
                .is_err()
                {
                    for abort in aborts {
                        abort.abort();
                    }
                    for handle in trojan_xhttp_handles {
                        let _ = handle.await;
                    }
                }
            }
            #[cfg(unix)]
            if !unix_tasks.is_empty()
                && tokio::time::timeout(policy.listener().shutdown_timeout(), async {
                    while unix_tasks.join_next().await.is_some() {}
                })
                .await
                .is_err()
            {
                unix_tasks.abort_all();
                while unix_tasks.join_next().await.is_some() {}
            }
            #[cfg(feature = "transport-hysteria2")]
            if !hy2_tasks.is_empty()
                && tokio::time::timeout(policy.listener().shutdown_timeout(), async {
                    while hy2_tasks.join_next().await.is_some() {}
                })
                .await
                .is_err()
            {
                hy2_tasks.abort_all();
                while hy2_tasks.join_next().await.is_some() {}
            }
            #[cfg(feature = "transport-tuic")]
            if !tuic_tasks.is_empty()
                && tokio::time::timeout(policy.listener().shutdown_timeout(), async {
                    while tuic_tasks.join_next().await.is_some() {}
                })
                .await
                .is_err()
            {
                tuic_tasks.abort_all();
                while tuic_tasks.join_next().await.is_some() {}
            }
            #[cfg(unix)]
            for (path, anchor) in unix_cleanup_paths
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .drain(..)
            {
                anchor.cleanup_owned(&path);
            }
            accept_res
        })
    }));
    let shutdown_started = observer.stopping();
    stop.cancel();
    cancel_vless();
    observer.update(|s| s.listener_alive = false);
    let mut report = empty_report(observer);
    report.exit_error = match result {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.kind()),
        Err(_) => {
            observer.update(|s| s.owner_panics += 1);
            Some(io::ErrorKind::Other)
        }
    };
    if let (Some(runtime), Some(frontend)) = (runtime.as_ref(), frontend.as_mut()) {
        report.frontend_drain = crate::DrainOutcome::from_timed_out(runtime.block_on(async {
            if tokio::time::timeout(
                policy.listener().shutdown_timeout(),
                drain_native_frontend(frontend, observer.as_ref()),
            )
            .await
            .is_ok()
            {
                return false;
            }
            frontend.abort_all();
            drain_native_frontend(frontend, observer.as_ref()).await;
            true
        }));
    }
    drop(frontend);
    #[cfg(feature = "transport-grpc")]
    if let Some(runtime) = runtime.as_ref() {
        runtime.block_on(async {
            for slot in prepared.slots.iter() {
                if let crate::sni_router::PreparedInboundSlot::Vless(inbound) = slot {
                    inbound.state.drain_aborted_rpcs().await;
                }
            }
        });
    }
    if let Some(auth) = auth.as_mut() {
        let result = auth.shutdown();
        observer.update(|s| s.auth = result.snapshot);
        report.auth = Some(result);
    }
    drop(auth);
    #[cfg(feature = "transport-xhttp")]
    let mut xhttp_tcp_tasks = None;
    if !prepared.cohosted_bundle {
        #[cfg(feature = "transport-grpc")]
        if let (Some(runtime), Some(pool)) = (runtime.as_ref(), prepared.bundle.grpc.as_ref()) {
            runtime.block_on(pool.shutdown());
        }
        #[cfg(feature = "transport-anytls")]
        if let Some(runtime) = runtime.as_ref() {
            runtime.block_on(prepared.bundle.anytls.shutdown());
        }
        #[cfg(feature = "transport-hysteria2")]
        if let Some(runtime) = runtime.as_ref() {
            let budget = policy
                .shutdown_timeout()
                .saturating_sub(shutdown_started.elapsed());
            runtime.block_on(prepared.bundle.hysteria2.shutdown_with_budget(budget));
        }
        #[cfg(feature = "transport-tuic")]
        if let Some(runtime) = runtime.as_ref() {
            let budget = policy
                .shutdown_timeout()
                .saturating_sub(shutdown_started.elapsed());
            runtime.block_on(prepared.bundle.tuic.shutdown_with_budget(budget));
        }
        if let Some(runtime) = runtime.as_ref() {
            runtime.block_on(prepared.bundle.shutdown_http_h2_pools());
        }
        #[cfg(feature = "transport-mkcp")]
        if let (Some(runtime), Some(drivers)) = (runtime.as_ref(), prepared.bundle.mkcp.as_ref()) {
            let budget = policy.shutdown_timeout().saturating_sub(shutdown_started.elapsed());
            runtime.block_on(drivers.shutdown(budget));
        }
        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
        if let (Some(runtime), Some(registry)) = (runtime.as_ref(), prepared.bundle.quic.as_ref()) {
            let budget = policy.shutdown_timeout().saturating_sub(shutdown_started.elapsed());
            runtime.block_on(registry.shutdown(budget));
        }
        #[cfg(feature = "transport-xhttp")]
        {
            if let (Some(runtime), Some(registry)) =
                (runtime.as_ref(), prepared.bundle.xhttp_tasks.as_ref())
            {
                let budget = policy.shutdown_timeout().saturating_sub(shutdown_started.elapsed());
                runtime.block_on(registry.shutdown(budget));
                xhttp_tcp_tasks = Some(registry.snapshot());
            }
        }
    }
    if let Some(runtime) = runtime.as_ref() {
        runtime.block_on(xudp_global.shutdown());
    }
    let bridge_pools = match bridge_manager.as_ref() {
        Some(manager) => manager.all_pools(),
        None => &[],
    };
    let reverse_drain_secs = policy
        .shutdown_drain()
        .unwrap_or_else(|| policy.listener().shutdown_timeout())
        .as_secs();
    prepared.reverse_handoff.pools.drain_unclaimed(
        prepared.bundle.portal_registry.all_pools(),
        bridge_pools,
        reverse_drain_secs,
    );
    drop(bridge_manager);
    drop(runtime);
    report.dispatcher = prepared.bundle.counters.snapshot();
    #[cfg(target_os = "linux")]
    prepared
        .netns_map
        .if_owner(raw_outbound::LinuxNetnsMap::cleanup_all);
    #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
    let mut pooled = None;
    #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
    if !prepared.cohosted_bundle {
        #[cfg(feature = "transport-hysteria2")]
        prepared.bundle.hysteria2.include_shutdown_stats(&mut pooled);
        #[cfg(feature = "transport-tuic")]
        prepared.bundle.tuic.include_shutdown_stats(&mut pooled);
    }
    drop(prepared);
    observer.update(|s| s.owner_alive = false);
    report.snapshot = observer.snapshot();
    #[cfg(any(feature = "transport-hysteria2", feature = "transport-tuic"))]
    if let Some(pooled) = pooled {
        report
            .snapshot
            .quic
            .get_or_insert_default()
            .include_pool(pooled);
    }
    report.shutdown_duration = shutdown_started.elapsed();
    report.shutdown_bound_exceeded = report.shutdown_duration > policy.shutdown_timeout();
    let s = report.snapshot;
    report.resource_cleanup_clean = !s.listener_alive
        && !s.owner_alive
        && s.worker_threads == 0
        && s.active == 0
        && s.handshakes == 0
        && s.sockets == 0
        && s.reserved_active == 0
        && s.reserved_handshakes == 0
        && s.tasks_started == s.tasks_finished
        && s.tasks_started == s.tasks_joined
        && s.frontend_tasks == 0
        && s.session_future_bytes == 0
        && s.relay_socket_reads_pending == 0
        && s.relay_socket_writes_pending == 0
        && s.registry_entries == 0
        && s.establishment_attempts == 0
        && s.raw_io == 0
        && s.raw_reads_pending == 0
        && s.raw_writes_pending == 0
        && s.raw_shutdowns_pending == 0
        && s.reality_handshakes == 0
        && s.tls_handshakes == 0
        && s.request_buffer_bytes == 0
        && s.response_buffer_bytes == 0;
    #[cfg(feature = "transport-grpc")]
    {
        report.resource_cleanup_clean &= s.grpc.is_none_or(|grpc| {
            grpc.physical_connections == 0
                && grpc.active_streams == 0
                && grpc.pending_admission == 0
                && grpc.pending_stream_reservations == 0
                && grpc.buffered_wire_and_data_bytes == 0
                && grpc.parent_task_panics == 0
                && grpc.parent_tasks_started == grpc.parent_tasks_finished
                && grpc.parent_tasks_started == grpc.parent_tasks_joined
        });
    }
    report.resource_cleanup_clean &= s.auth.worker_alive == 0
        && s.auth.queued == 0
        && s.auth.active == 0
        && s.auth.submitted == s.auth.finished;
    #[cfg(feature = "transport-mkcp")]
    {
        report.resource_cleanup_clean &= s.mkcp.is_none_or(crate::MkcpClientSnapshot::clean);
    }
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    {
        report.resource_cleanup_clean &= s.quic.is_none_or(crate::QuicTransportSnapshot::clean);
    }
    #[cfg(feature = "transport-xhttp")]
    {
        report.xhttp_tcp_tasks = xhttp_tcp_tasks;
        report.resource_cleanup_clean &= xhttp_tcp_tasks.is_none_or(|tasks| {
            tasks.started == tasks.joined && !tasks.failed
        });
    }
    report.clean = !report.cleanup_failed()
        && report.exit_error.is_none()
        && s.session_errors == 0
        && s.close_errors == 0;
    #[cfg(feature = "transport-mkcp")]
    {
        report.clean &= s.mkcp.is_none_or(|mkcp| mkcp.failed == 0);
    }
    let _sent = ready.try_send(Err(report.exit_error.unwrap_or(io::ErrorKind::Other)));
    report
}
