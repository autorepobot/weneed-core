// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! In-memory `inbound[].detour` stream and packet chaining (`Spec L366`, `L1075`, `L1084`, `L1087`).

#[cfg(feature = "tun-tcp")]
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(feature = "tun-tcp")]
use tokio::sync::mpsc;
#[cfg(feature = "tun-tcp")]
use weneed_config_adapter::{AddressPlan, NativeLogLevel, ShadowsocksMethod};
use weneed_config_adapter::NativeAccountControl;
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "tun-tcp")]
use weneed_routing_core::Host;
use weneed_routing_core::{Destination, DomainName, Network};

use crate::connection_budget::StreamBudget;
use crate::connection_policy::EffectiveStreamTimeouts;
use crate::listener_socket::InboundStreamIo;
use crate::native_socks_transport::{NativeDispatch, NativeFuture, NativeSocksDispatcher};
use crate::ntp_sync::NtpClock;
use crate::proxy_protocol::InboundEndpointContext;
#[cfg(feature = "tun-tcp")]
use crate::shadowsocks_inbound::PreparedShadowsocksInbound;
#[cfg(feature = "tun-tcp")]
use crate::shadowsocks_udp::{
    ServerUdpDecodeOutcome, decode_server_udp_packet, encode_server_udp_reply,
};
#[cfg(feature = "tun-tcp")]
use crate::sni_router::PreparedInboundSlot;
use crate::sni_router::SniRouterServices;
use crate::socks_handshake::{PendingSocksConnect, SocksConnectHost};
use crate::socks_raw_async_session::{DetourStreamReady, RawUploadReady};
use crate::socks_session::SocksSessionPolicy;
#[cfg(feature = "tun-tcp")]
use crate::stats_runtime::NewConnectionMetadata;
use crate::stats_runtime::{ActiveConnectionCounters, StatsCollector};
#[cfg(feature = "tun-tcp")]
use crate::tun_udp_outbound::{TunUdpConnection, TunUdpDispatcher, TunUdpError, TunUdpOpen};
use crate::vless_raw_state::RawRegistry;
use crate::{AdmittedPolicySession, PolicyRejectReason, ResolverScope, TcpDispatchError};

const DETOUR_DUPLEX_BUF_BYTES: usize = 65_536;
#[cfg(feature = "tun-tcp")]
const DETOUR_UDP_CHANNEL_CAP: usize = 128;
#[cfg(feature = "tun-tcp")]
const DETOUR_SS_NAT_CAP: usize = 4096;

/// Returns `root_services` wrapped with `detour` dispatchers if `config.inbounds()[source_inbound_index]`
/// configures `detour`, or `Arc::clone(root_services)` unchanged otherwise.
#[must_use]
pub fn services_for_inbound_slot(
    root_services: &Arc<SniRouterServices>,
    source_inbound_index: usize,
    policy: SocksSessionPolicy,
) -> Arc<SniRouterServices> {
    let Some(detour) = root_services
        .config
        .inbounds()
        .get(source_inbound_index)
        .and_then(|handler| handler.detour())
    else {
        return Arc::clone(root_services);
    };
    services_for_detour_target(root_services, detour.inbound_index, policy)
}

/// Returns a cloned `SniRouterServices` whose `tcp_dispatcher` and `udp_dispatcher` inject
/// unwrapped sessions directly into `config.inbounds()[target_inbound_index]`.
#[must_use]
pub fn services_for_detour_target(
    root_services: &Arc<SniRouterServices>,
    target_inbound_index: usize,
    policy: SocksSessionPolicy,
) -> Arc<SniRouterServices> {
    let tcp_dispatcher: Arc<dyn NativeSocksDispatcher<Session = RawUploadReady>> =
        Arc::new(DetouringTcpDispatcher {
            root_services: Arc::clone(root_services),
            target_inbound_index,
            policy,
        });
    #[cfg(feature = "tun-tcp")]
    let udp_dispatcher: Option<Arc<dyn TunUdpDispatcher>> =
        Some(Arc::new(DetouringUdpDispatcher {
            root_services: Arc::clone(root_services),
            target_inbound_index,
            policy,
        }));
    Arc::new(SniRouterServices {
        config: Arc::clone(&root_services.config),
        platform: root_services.platform.clone(),
        resolution_backend: root_services.resolution_backend.clone(),
        selector: Arc::clone(&root_services.selector),
        log_runtime: Arc::clone(&root_services.log_runtime),
        slots: Arc::clone(&root_services.slots),
        dns_slots: Arc::clone(&root_services.dns_slots),
        portal_registry: Arc::clone(&root_services.portal_registry),
        #[cfg(feature = "tun-tcp")]
        udp_dispatcher,
        tcp_dispatcher,
        registry: Arc::clone(&root_services.registry),
        stats: Arc::clone(&root_services.stats),
        outbound_tags: Arc::clone(&root_services.outbound_tags),
        establishment_timeout: root_services.establishment_timeout,
        max_streams_per_connection: root_services.max_streams_per_connection,
        xudp_global: Arc::clone(&root_services.xudp_global),
        resource_budgets: Arc::clone(&root_services.resource_budgets),
        inbound_budgets: Arc::clone(&root_services.inbound_budgets),
    })
}

struct RegisteredDetourObserver(crate::outbound_mux_pool::MuxRegistryGuard);

impl crate::socks_async_session::AsyncSocksSessionObserver for RegisteredDetourObserver {
    fn core_session_id(&self) -> Option<usize> {
        Some(self.0.id)
    }

    fn observe(&self, _event: crate::socks_async_session::AsyncSocksSessionEvent, _at: Instant) {}
}

struct DetouringTcpDispatcher {
    root_services: Arc<SniRouterServices>,
    target_inbound_index: usize,
    policy: SocksSessionPolicy,
}

fn build_detour_target_endpoint(
    pending: &PendingSocksConnect,
    source: Option<SocketAddr>,
) -> InboundEndpointContext {
    let mut endpoint = if let Some(ctx) = pending.endpoint_context() {
        ctx.clone()
    } else {
        let loopback_local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        match source {
            Some(src) => InboundEndpointContext::direct_tcp(loopback_local, src)
                .without_physical_socket_options(),
            None => InboundEndpointContext::unix_local(loopback_local, false),
        }
    };
    if !pending.has_unassigned_host() {
        endpoint =
            endpoint.with_outer_target(pending.host().clone(), pending.port(), Network::Tcp);
    }
    endpoint
}

impl DetouringTcpDispatcher {
    fn dispatch_detour_stream(
        &self,
        pending: &PendingSocksConnect,
        cancellation: &CancellationToken,
        source: Option<SocketAddr>,
    ) -> Result<NativeDispatch<RawUploadReady>, TcpDispatchError> {
        if cancellation.is_cancelled() {
            return Err(TcpDispatchError::Cancelled);
        }
        if !pending.has_unassigned_host() && pending.port() == 0 {
            return Err(TcpDispatchError::InvalidDestination);
        }
        let endpoint = build_detour_target_endpoint(pending, source);
        let (client_half, server_half) = tokio::io::duplex(DETOUR_DUPLEX_BUF_BYTES);
        let inner_cancel = CancellationToken::new();
        let cancel_for_task = inner_cancel.clone();
        let outer_cancel = cancellation.clone();
        let root_services = Arc::clone(&self.root_services);
        let target_idx = self.target_inbound_index;
        let policy = self.policy;
        let streams = StreamBudget::default();
        tokio::spawn(async move {
            let observer = RegisteredDetourObserver(
                crate::outbound_mux_pool::MuxRegistryGuard::register(&root_services.registry),
            );
            let fut = crate::sni_router::dispatch_stream_to_slot(
                InboundStreamIo::Duplex(server_half),
                Vec::new(),
                endpoint,
                target_idx,
                false,
                None,
                &root_services.config,
                &root_services,
                root_services.tcp_dispatcher.as_ref(),
                Instant::now(),
                policy,
                &cancel_for_task,
                &observer,
                &streams,
            );
            tokio::pin!(fut);
            tokio::select! {
                _ = &mut fut => {}
                () = outer_cancel.cancelled() => {
                    cancel_for_task.cancel();
                    let _ = fut.await;
                }
            }
        });
        Ok(NativeDispatch::UploadReady(RawUploadReady::DetourStream(
            DetourStreamReady::new(client_half, inner_cancel),
        )))
    }
}

impl NativeSocksDispatcher for DetouringTcpDispatcher {
    type Session = RawUploadReady;

    fn accepts_target(&self, host: &SocksConnectHost) -> bool {
        self.root_services.tcp_dispatcher.accepts_target(host)
    }

    fn dispatch_socks<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        _core_session: Option<usize>,
        _deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        let res = self.dispatch_detour_stream(pending, cancellation, None);
        Box::pin(async move { res })
    }

    fn dispatch_socks_with_peer<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        _core_session: Option<usize>,
        _deadline: Instant,
        cancellation: &'a CancellationToken,
        socks_peer: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        let res = self.dispatch_detour_stream(pending, cancellation, socks_peer);
        Box::pin(async move { res })
    }

    fn dispatch_socks_scoped<'a>(
        &'a self,
        pending: &'a PendingSocksConnect,
        _core_session: Option<usize>,
        _deadline: Instant,
        cancellation: &'a CancellationToken,
        _scope: Option<ResolverScope>,
        source: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        let res = self.dispatch_detour_stream(pending, cancellation, source);
        Box::pin(async move { res })
    }

    fn ntp_clock(&self) -> Option<Arc<NtpClock>> {
        self.root_services.tcp_dispatcher.ntp_clock()
    }

    fn capture_http_attrs(&self) -> bool {
        self.root_services.tcp_dispatcher.capture_http_attrs()
    }

    fn inbound_handshake_timeout(&self, inbound_tag: Option<&str>) -> Option<Duration> {
        self.root_services
            .tcp_dispatcher
            .inbound_handshake_timeout(inbound_tag)
    }

    fn admit_socks_policy(
        &self,
        inbound_tag: Option<&str>,
        account: Option<(&str, &NativeAccountControl)>,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<AdmittedPolicySession>, PolicyRejectReason> {
        self.root_services
            .tcp_dispatcher
            .admit_socks_policy(inbound_tag, account, client_ip)
    }

    fn admit_mux_carrier_policy(
        &self,
        inbound_tag: Option<&str>,
        account: Option<(&str, &NativeAccountControl)>,
        client_ip: Option<IpAddr>,
    ) -> Result<Option<AdmittedPolicySession>, PolicyRejectReason> {
        self.root_services
            .tcp_dispatcher
            .admit_mux_carrier_policy(inbound_tag, account, client_ip)
    }

    fn effective_stream_timeouts(
        &self,
        inbound_tag: Option<&str>,
        user_policy: Option<&str>,
        selected_outbound: Option<usize>,
    ) -> Option<EffectiveStreamTimeouts> {
        self.root_services
            .tcp_dispatcher
            .effective_stream_timeouts(inbound_tag, user_policy, selected_outbound)
    }

    fn stats_collector(&self) -> Option<Arc<StatsCollector>> {
        self.root_services.tcp_dispatcher.stats_collector()
    }

    fn live_conn_counters(&self, session_id: Option<usize>) -> Option<ActiveConnectionCounters> {
        self.root_services
            .tcp_dispatcher
            .live_conn_counters(session_id)
    }

    fn outbound_tag(&self, outbound_index: usize) -> Option<&str> {
        self.root_services
            .tcp_dispatcher
            .outbound_tag(outbound_index)
    }

    /// Only the terminal inbound enters `route.rules` (`Spec L366`).
    fn precheck_static_route(
        &self,
        _pending: &PendingSocksConnect,
        _source: Option<SocketAddr>,
        _cancellation: &CancellationToken,
    ) -> Result<(), TcpDispatchError> {
        Ok(())
    }

    fn bind_wait_timeout(&self, inbound_tag: Option<&str>, user_policy: Option<&str>) -> Duration {
        self.root_services
            .tcp_dispatcher
            .bind_wait_timeout(inbound_tag, user_policy)
    }

    fn resolve_bind_domain<'a>(
        &'a self,
        domain: &'a DomainName,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Vec<IpAddr>, TcpDispatchError>> {
        self.root_services
            .tcp_dispatcher
            .resolve_bind_domain(domain, deadline, cancel)
    }

    fn raw_registry(&self) -> Option<Arc<RawRegistry>> {
        self.root_services.tcp_dispatcher.raw_registry()
    }

    #[cfg(any(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]
    fn udp_dispatcher(&self) -> Option<Arc<dyn crate::udp_hooks::TunUdpDispatcher>> {
        #[cfg(feature = "tun-tcp")]
        {
            Some(Arc::new(DetouringUdpDispatcher {
                root_services: Arc::clone(&self.root_services),
                target_inbound_index: self.target_inbound_index,
                policy: self.policy,
            }))
        }
        #[cfg(not(feature = "tun-tcp"))]
        {
            self.root_services.tcp_dispatcher.udp_dispatcher()
        }
    }

    fn resource_budgets(
        &self,
    ) -> Option<Arc<crate::connection_budget::CoreResourceBudgets>> {
        Some(Arc::clone(&self.root_services.resource_budgets))
    }

    fn dispatch_outbound_index<'a>(
        &'a self,
        outbound_index: usize,
        target: &'a Destination,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        self.root_services.tcp_dispatcher.dispatch_outbound_index(
            outbound_index,
            target,
            core_session,
            deadline,
            cancellation,
        )
    }

    fn dispatch_outbound_index_with_member<'a>(
        &'a self,
        outbound_index: usize,
        target: &'a Destination,
        core_session: Option<usize>,
        deadline: Instant,
        cancellation: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<(NativeDispatch<Self::Session>, usize), TcpDispatchError>> {
        self.root_services
            .tcp_dispatcher
            .dispatch_outbound_index_with_member(
                outbound_index,
                target,
                core_session,
                deadline,
                cancellation,
            )
    }
}

#[cfg(feature = "tun-tcp")]
struct DetouringUdpDispatcher {
    root_services: Arc<SniRouterServices>,
    target_inbound_index: usize,
    policy: SocksSessionPolicy,
}

#[cfg(feature = "tun-tcp")]
fn destination_host_to_socks_host(host: &Host) -> SocksConnectHost {
    match host {
        Host::Ip(ip) => SocksConnectHost::Ip(ip.to_canonical()),
        Host::Domain(domain) => {
            SocksConnectHost::Domain(domain.as_str().as_bytes().to_vec().into_boxed_slice())
        }
    }
}

#[cfg(feature = "tun-tcp")]
fn socks_host_to_routing_host(host: SocksConnectHost) -> Result<Host, TunUdpError> {
    match host {
        SocksConnectHost::Ip(ip) => Ok(Host::Ip(ip.to_canonical())),
        SocksConnectHost::Domain(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| TunUdpError::Dispatch(TcpDispatchError::InvalidDestination))?;
            let domain = DomainName::new(text.to_owned())
                .map_err(|_| TunUdpError::Dispatch(TcpDispatchError::InvalidDestination))?;
            Ok(Host::Domain(domain))
        }
    }
}

#[cfg(feature = "tun-tcp")]
fn address_plan_to_host(plan: &AddressPlan) -> Result<Host, TunUdpError> {
    match plan {
        AddressPlan::Ip(ip) => Ok(Host::Ip(ip.to_canonical())),
        AddressPlan::Domain(domain) => DomainName::new(domain.clone())
            .map(Host::Domain)
            .map_err(|_| TunUdpError::Dispatch(TcpDispatchError::InvalidDestination)),
    }
}

#[cfg(feature = "tun-tcp")]
async fn spawn_loopback_udp_carrier_bridge<F>(
    source: Option<SocketAddr>,
    route_local: Option<SocketAddr>,
    cancel: &CancellationToken,
    launch: F,
) -> Result<TunUdpOpen, TunUdpError>
where
    F: FnOnce(
        std::net::UdpSocket,
        SocketAddr,
        CancellationToken,
    ) -> Result<tokio::task::JoinHandle<()>, TunUdpError>,
{
    let server_udp = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .map_err(|_| TunUdpError::Unsupported)?;
    server_udp
        .set_nonblocking(true)
        .map_err(|_| TunUdpError::Unsupported)?;
    let server_addr = server_udp
        .local_addr()
        .map_err(|_| TunUdpError::Unsupported)?;
    let bridge_udp = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .map_err(|_| TunUdpError::Unsupported)?;
    let bridge_addr = bridge_udp
        .local_addr()
        .map_err(|_| TunUdpError::Unsupported)?;
    bridge_udp
        .connect(server_addr)
        .await
        .map_err(|_| TunUdpError::Unsupported)?;

    let peer_guard = crate::proxy_protocol::register_detour_udp_peer(
        server_addr,
        bridge_addr,
        crate::proxy_protocol::DetourUdpPeerMeta {
            source,
            route_local,
        },
    );
    let sess_cancel = CancellationToken::new();
    let carrier_task = launch(server_udp, server_addr, sess_cancel.clone())?;
    let (uplink_tx, mut uplink_rx) = mpsc::channel::<Vec<u8>>(DETOUR_UDP_CHANNEL_CAP);
    let (downlink_tx, downlink_rx) = mpsc::channel::<Vec<u8>>(DETOUR_UDP_CHANNEL_CAP);
    let outer_cancel = cancel.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            tokio::select! {
                biased;
                () = outer_cancel.cancelled() => break,
                () = sess_cancel.cancelled() => break,
                up = uplink_rx.recv() => {
                    let Some(pkt) = up else { break; };
                    if bridge_udp.send(&pkt).await.is_err() {
                        break;
                    }
                }
                down = bridge_udp.recv(&mut buf) => {
                    match down {
                        Ok(n) if n > 0 => {
                            if let Some(slice) = buf.get(..n)
                                && downlink_tx.send(slice.to_vec()).await.is_err()
                            {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }
        sess_cancel.cancel();
        let mut carrier_task = carrier_task;
        if tokio::time::timeout(Duration::from_secs(2), &mut carrier_task)
            .await
            .is_err()
        {
            carrier_task.abort();
            let _ = carrier_task.await;
        }
        drop(peer_guard);
    });
    Ok(TunUdpOpen {
        outbound_index: 0,
        connection: Some(TunUdpConnection::from_channel(downlink_rx, uplink_tx)),
        stream: None,
        udp_timeout_secs_override: None,
    })
}

#[cfg(feature = "tun-tcp")]
impl DetouringUdpDispatcher {
    #[allow(
        clippy::too_many_lines,
        reason = "Dispatches UDP detour injection uniformly across every supported target inbound slot variant"
    )]
    async fn open_detour_udp(
        &self,
        logical: Destination,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<ResolverScope>,
        source: Option<SocketAddr>,
        unassigned_host: bool,
    ) -> Result<TunUdpOpen, TunUdpError> {
        let route_local = crate::udp_hooks::current_udp_inbound_local_addr();
        let Some(slot) = self.root_services.slots.get(self.target_inbound_index) else {
            return Err(TunUdpError::Unsupported);
        };
        match slot {
            PreparedInboundSlot::Direct(direct) => {
                let outer_host =
                    (!unassigned_host).then(|| destination_host_to_socks_host(logical.host()));
                let (host, port, unassigned) = direct.select_injected_target(
                    outer_host.as_ref().map(|h| (h, logical.port())),
                );
                let next_dest =
                    Destination::new(Network::Udp, socks_host_to_routing_host(host)?, port);
                let next_services = services_for_inbound_slot(
                    &self.root_services,
                    self.target_inbound_index,
                    self.policy,
                );
                let Some(next_udp) = next_services.udp_dispatcher.as_ref() else {
                    return Err(TunUdpError::Unsupported);
                };
                let mut open = next_udp
                    .open_inbound_udp(
                        crate::udp_hooks::InboundUdpOpenRequest {
                            logical: next_dest,
                            deadline,
                            scope,
                            source,
                            inbound: Some(Arc::clone(direct.identity())),
                            unassigned_host: unassigned,
                            user: crate::udp_hooks::InboundUdpUser::None,
                            initial_payload: None,
                            dscp: None,
                        },
                        cancel,
                    )
                    .await?;
                if open.udp_timeout_secs_override.is_none() {
                    open.udp_timeout_secs_override = direct.udp_timeout_secs();
                }
                Ok(open)
            }
            PreparedInboundSlot::Shadowsocks(ss) if ss.is_bare_network_carrier() => {
                let next_services = services_for_inbound_slot(
                    &self.root_services,
                    self.target_inbound_index,
                    self.policy,
                );
                let Some(next_udp) = next_services.udp_dispatcher.clone() else {
                    return Err(TunUdpError::Unsupported);
                };
                let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(DETOUR_UDP_CHANNEL_CAP);
                let (downlink_tx, downlink_rx) = mpsc::channel::<Vec<u8>>(DETOUR_UDP_CHANNEL_CAP);
                let ss_c = Arc::clone(ss);
                let root_c = Arc::clone(&self.root_services);
                let task_cancel = cancel.clone();
                tokio::spawn(async move {
                    run_detour_shadowsocks_udp_session(
                        ss_c,
                        root_c,
                        next_udp,
                        source,
                        scope,
                        uplink_rx,
                        downlink_tx,
                        task_cancel,
                    )
                    .await;
                });
                Ok(TunUdpOpen {
                    outbound_index: 0,
                    connection: Some(TunUdpConnection::from_channel(downlink_rx, uplink_tx)),
                    stream: None,
                    udp_timeout_secs_override: None,
                })
            }
            PreparedInboundSlot::Vless(vless) => {
                let slot_svcs = services_for_inbound_slot(
                    &self.root_services,
                    self.target_inbound_index,
                    self.policy,
                );
                let Some(listener_budget) = self
                    .root_services
                    .inbound_budgets
                    .get(self.target_inbound_index)
                    .map(Arc::clone)
                else {
                    return Err(TunUdpError::Unsupported);
                };
                let resource_budgets = Arc::clone(&self.root_services.resource_budgets);
                let est_timeout = self.policy.establishment_timeout();
                let vless_c = Arc::clone(vless);
                spawn_loopback_udp_carrier_bridge(
                    source,
                    route_local,
                    cancel,
                    move |std_u, sock_local, stop| {
                    match &vless_c.transport {
                        #[cfg(feature = "transport-mkcp")]
                        crate::vmess_inbound_transports::VmessInboundTransport::Mkcp {
                            options,
                            max_active_sessions,
                            drain_budget,
                        } => {
                            let options = options.clone();
                            let max_active = *max_active_sessions;
                            let drain = *drain_budget;
                            let prep = Arc::clone(&vless_c);
                            Ok(tokio::spawn(async move {
                                crate::vless_inbound_transports::serve_vless_mkcp_listener(
                                    std_u,
                                    options,
                                    max_active,
                                    drain,
                                    prep,
                                    crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                        establishment_timeout: est_timeout,
                                        local_addr: sock_local,
                                        services: slot_svcs,
                                        listener_budget,
                                        access_control: None,
                                        stop,
                                    },
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-quic")]
                        crate::vmess_inbound_transports::VmessInboundTransport::Quic(quic) => {
                            let quic = Arc::clone(quic);
                            let prep = Arc::clone(&vless_c);
                            Ok(tokio::spawn(async move {
                                crate::vless_inbound_transports::serve_vless_quic_listener(
                                    std_u,
                                    quic,
                                    prep,
                                    crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                        establishment_timeout: est_timeout,
                                        local_addr: sock_local,
                                        services: slot_svcs,
                                        listener_budget,
                                        access_control: None,
                                        stop,
                                    },
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-xhttp-h3")]
                        crate::vmess_inbound_transports::VmessInboundTransport::Xhttp(xhttp) => {
                            let _ = (resource_budgets, listener_budget);
                            let fut = xhttp
                                .start_and_serve_h3(vec![(std_u, None)], None, None, stop)
                                .map_err(|_| TunUdpError::Unsupported)?;
                            Ok(tokio::spawn(fut))
                        }
                        _ => {
                            let _ = (std_u, sock_local, stop, slot_svcs, listener_budget, resource_budgets, est_timeout);
                            Err(TunUdpError::Unsupported)
                        }
                    }
                })
                .await
            }
            PreparedInboundSlot::Vmess(vmess) => {
                let slot_svcs = services_for_inbound_slot(
                    &self.root_services,
                    self.target_inbound_index,
                    self.policy,
                );
                let Some(listener_budget) = self
                    .root_services
                    .inbound_budgets
                    .get(self.target_inbound_index)
                    .map(Arc::clone)
                else {
                    return Err(TunUdpError::Unsupported);
                };
                let resource_budgets = Arc::clone(&self.root_services.resource_budgets);
                let est_timeout = self.policy.establishment_timeout();
                let vmess_c = Arc::clone(vmess);
                spawn_loopback_udp_carrier_bridge(
                    source,
                    route_local,
                    cancel,
                    move |std_u, sock_local, stop| {
                    match &vmess_c.transport {
                        #[cfg(feature = "transport-mkcp")]
                        crate::vmess_inbound_transports::VmessInboundTransport::Mkcp {
                            options,
                            max_active_sessions,
                            drain_budget,
                        } => {
                            let options = options.clone();
                            let max_active = *max_active_sessions;
                            let drain = *drain_budget;
                            let prep = Arc::clone(&vmess_c);
                            Ok(tokio::spawn(async move {
                                crate::vmess_inbound_transports::serve_vmess_mkcp_listener(
                                    std_u,
                                    options,
                                    max_active,
                                    drain,
                                    prep,
                                    crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                        establishment_timeout: est_timeout,
                                        local_addr: sock_local,
                                        services: slot_svcs,
                                        listener_budget,
                                        access_control: None,
                                        stop,
                                    },
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-quic")]
                        crate::vmess_inbound_transports::VmessInboundTransport::Quic(quic) => {
                            let quic = Arc::clone(quic);
                            let prep = Arc::clone(&vmess_c);
                            Ok(tokio::spawn(async move {
                                crate::vmess_inbound_transports::serve_vmess_quic_listener(
                                    std_u,
                                    quic,
                                    prep,
                                    crate::vmess_inbound_transports::UdpCarrierListenerContext {
                                        establishment_timeout: est_timeout,
                                        local_addr: sock_local,
                                        services: slot_svcs,
                                        listener_budget,
                                        access_control: None,
                                        stop,
                                    },
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-xhttp-h3")]
                        crate::vmess_inbound_transports::VmessInboundTransport::Xhttp(xhttp) => {
                            let _ = (resource_budgets, listener_budget);
                            let fut = xhttp
                                .start_and_serve_h3(vec![(std_u, None)], None, None, stop)
                                .map_err(|_| TunUdpError::Unsupported)?;
                            Ok(tokio::spawn(fut))
                        }
                        _ => {
                            let _ = (std_u, sock_local, stop, slot_svcs, listener_budget, resource_budgets, est_timeout);
                            Err(TunUdpError::Unsupported)
                        }
                    }
                })
                .await
            }
            PreparedInboundSlot::Trojan(trojan) => {
                let slot_svcs = services_for_inbound_slot(
                    &self.root_services,
                    self.target_inbound_index,
                    self.policy,
                );
                let Some(listener_budget) = self
                    .root_services
                    .inbound_budgets
                    .get(self.target_inbound_index)
                    .map(Arc::clone)
                else {
                    return Err(TunUdpError::Unsupported);
                };
                let resource_budgets = Arc::clone(&self.root_services.resource_budgets);
                let streams = resource_budgets.streams.clone();
                let is_native = self.root_services.config.is_native();
                let trojan_c = Arc::clone(trojan);
                spawn_loopback_udp_carrier_bridge(
                    source,
                    route_local,
                    cancel,
                    move |std_u, _sock_local, stop| {
                    match &trojan_c.carrier {
                        #[cfg(feature = "transport-mkcp")]
                        crate::trojan_inbound::TrojanInboundCarrier::Mkcp(_) => {
                            let prep = Arc::clone(&trojan_c);
                            let p_tok = stop.clone();
                            Ok(tokio::spawn(async move {
                                let _ = crate::trojan_inbound::run_trojan_mkcp_listener(
                                    std_u,
                                    None,
                                    prep,
                                    slot_svcs,
                                    listener_budget,
                                    streams,
                                    p_tok,
                                    stop,
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-quic")]
                        crate::trojan_inbound::TrojanInboundCarrier::Quic(_) => {
                            let prep = Arc::clone(&trojan_c);
                            let p_tok = stop.clone();
                            Ok(tokio::spawn(async move {
                                let _ = crate::trojan_inbound::run_trojan_quic_listener(
                                    std_u,
                                    None,
                                    prep,
                                    slot_svcs,
                                    listener_budget,
                                    streams,
                                    is_native,
                                    p_tok,
                                    stop,
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-xhttp-h3")]
                        crate::trojan_inbound::TrojanInboundCarrier::Xhttp(_) => {
                            let _ = (resource_budgets, listener_budget);
                            trojan_c
                                .start_detour_xhttp_h3(std_u, &stop)
                                .map_err(|_| TunUdpError::Unsupported)?
                                .ok_or(TunUdpError::Unsupported)
                        }
                        _ => {
                            let _ = (std_u, stop, slot_svcs, listener_budget, resource_budgets, streams, is_native);
                            Err(TunUdpError::Unsupported)
                        }
                    }
                })
                .await
            }
            PreparedInboundSlot::Shadowsocks(ss) => {
                let slot_svcs = services_for_inbound_slot(
                    &self.root_services,
                    self.target_inbound_index,
                    self.policy,
                );
                let Some(listener_budget) = self
                    .root_services
                    .inbound_budgets
                    .get(self.target_inbound_index)
                    .map(Arc::clone)
                else {
                    return Err(TunUdpError::Unsupported);
                };
                let resource_budgets = Arc::clone(&self.root_services.resource_budgets);
                let streams = resource_budgets.streams.clone();
                let is_native = self.root_services.config.is_native();
                let ss_c = Arc::clone(ss);
                spawn_loopback_udp_carrier_bridge(
                    source,
                    route_local,
                    cancel,
                    move |std_u, _sock_local, stop| {
                    match &ss_c.carrier {
                        #[cfg(feature = "transport-mkcp")]
                        crate::shadowsocks_inbound::ShadowsocksInboundCarrier::Mkcp(_) => {
                            let prep = Arc::clone(&ss_c);
                            let p_tok = stop.clone();
                            Ok(tokio::spawn(async move {
                                let _ = crate::shadowsocks_inbound::run_shadowsocks_mkcp_listener(
                                    std_u,
                                    None,
                                    prep,
                                    slot_svcs,
                                    listener_budget,
                                    streams,
                                    p_tok,
                                    stop,
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-quic")]
                        crate::shadowsocks_inbound::ShadowsocksInboundCarrier::Quic(_) => {
                            let prep = Arc::clone(&ss_c);
                            let p_tok = stop.clone();
                            Ok(tokio::spawn(async move {
                                let _ = crate::shadowsocks_inbound::run_shadowsocks_quic_listener(
                                    std_u,
                                    None,
                                    prep,
                                    slot_svcs,
                                    listener_budget,
                                    streams,
                                    is_native,
                                    p_tok,
                                    stop,
                                )
                                .await;
                            }))
                        }
                        #[cfg(feature = "transport-xhttp-h3")]
                        crate::shadowsocks_inbound::ShadowsocksInboundCarrier::Xhttp(_) => {
                            let _ = (resource_budgets, listener_budget);
                            ss_c.start_detour_xhttp_h3(std_u, &stop)
                                .map_err(|_| TunUdpError::Unsupported)?
                                .ok_or(TunUdpError::Unsupported)
                        }
                        _ => {
                            let _ = (std_u, stop, slot_svcs, listener_budget, resource_budgets, streams, is_native);
                            Err(TunUdpError::Unsupported)
                        }
                    }
                })
                .await
            }
            _ => {
                self.root_services.log_runtime.emit_runtime(
                    NativeLogLevel::Warn,
                    "inbound",
                    "inbound UDP detour target does not support injected UDP sessions",
                );
                Err(TunUdpError::Unsupported)
            }
        }
    }
}

#[cfg(feature = "tun-tcp")]
#[derive(Clone, Eq, Hash, PartialEq)]
struct DetourSsAdaptiveKey {
    account_id: Box<str>,
    client_session_id: [u8; 8],
}

#[cfg(feature = "tun-tcp")]
struct DetourSsAdaptiveEntry {
    account_id: Box<str>,
    tx: mpsc::Sender<(Destination, Vec<u8>)>,
    cancel: CancellationToken,
}

#[cfg(feature = "tun-tcp")]
#[derive(Clone, Eq, Hash, PartialEq)]
struct DetourSsRelayKey {
    destination_account_id: Box<str>,
}

#[cfg(feature = "tun-tcp")]
struct DetourSsRelayEntry {
    account_id: Box<str>,
    tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
}

#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "Shadowsocks UDP detour relay owns adaptive NAT and legacy per-target session maps in one select loop"
)]
async fn run_detour_shadowsocks_udp_session(
    prepared: Arc<PreparedShadowsocksInbound>,
    services: Arc<SniRouterServices>,
    udp_dispatcher: Arc<dyn TunUdpDispatcher>,
    source: Option<SocketAddr>,
    scope: Option<ResolverScope>,
    mut uplink_rx: mpsc::Receiver<Vec<u8>>,
    downlink_tx: mpsc::Sender<Vec<u8>>,
    stop: CancellationToken,
) {
    let nat_peer = source.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let method = prepared.runtime.method();
    let nat_plan = prepared.plan.udp_nat();
    let mut adaptive_sessions: HashMap<DetourSsAdaptiveKey, DetourSsAdaptiveEntry> = HashMap::new();
    let mut adaptive_order: std::collections::VecDeque<DetourSsAdaptiveKey> =
        std::collections::VecDeque::new();
    let mut relay_sessions: HashMap<DetourSsRelayKey, DetourSsRelayEntry> = HashMap::new();
    let mut relay_order: std::collections::VecDeque<DetourSsRelayKey> =
        std::collections::VecDeque::new();
    let mut nat_tasks = tokio::task::JoinSet::new();

    loop {
        while nat_tasks.try_join_next().is_some() {}
        let next_pkt = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = downlink_tx.closed() => break,
            pkt = uplink_rx.recv() => pkt,
        };
        let Some(wire) = next_pkt else {
            break;
        };
        let legacy_candidates =
            if method.is_legacy_aead() || method == ShadowsocksMethod::None || !prepared.runtime.is_eih_multi_user() {
                prepared.runtime.active_candidates()
            } else {
                Vec::new()
            };
        let server_psk = prepared.runtime.server_psk();
        let eih_lookup = prepared
            .runtime
            .is_eih_multi_user()
            .then_some(&prepared.runtime as &dyn crate::shadowsocks_stream::ServerEihLookup);
        let relay_lookup = prepared
            .runtime
            .is_relay()
            .then_some(&prepared.runtime as &dyn crate::shadowsocks_stream::ServerRelayLookup);

        let Ok(outcome) = decode_server_udp_packet(
            nat_peer,
            &wire,
            method,
            &legacy_candidates,
            server_psk.as_ref().map(|z| z.as_slice()),
            eih_lookup,
            relay_lookup,
            prepared.runtime.udp_windows(),
            prepared.runtime.legacy_bloom(),
            prepared.runtime.legacy_udp_guard(),
            prepared.runtime.clock(),
        ) else {
            continue;
        };

        match outcome {
            ServerUdpDecodeOutcome::SessionPacket {
                account_id,
                user_key,
                client_session_id,
                target,
                payload,
            } => {
                if target.destination.port() == 0 {
                    continue;
                }
                let Some(auth_user) = prepared.runtime.authenticate_by_account_id(&account_id) else {
                    continue;
                };
                let sess_key = DetourSsAdaptiveKey {
                    account_id: account_id.clone(),
                    client_session_id,
                };
                if let Some(entry) = adaptive_sessions.get_mut(&sess_key) {
                    if !prepared.runtime.is_user_still_active(&entry.account_id)
                        || entry.cancel.is_cancelled()
                        || entry.tx.is_closed()
                    {
                        entry.cancel.cancel();
                        adaptive_sessions.remove(&sess_key);
                    } else {
                        let _ = entry.tx.try_send((target.destination, payload));
                        continue;
                    }
                }
                let Ok(session_permit) =
                    crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
                        Some(&services.resource_budgets),
                        &prepared.tag,
                        nat_plan,
                    )
                else {
                    continue;
                };
                let Ok(admitted_policy) = services.tcp_dispatcher.admit_socks_policy(
                    Some(&prepared.tag),
                    Some((&auth_user.account_id, &auth_user.control)),
                    source.map(|p| p.ip()),
                ) else {
                    continue;
                };
                let policy_watch = admitted_policy
                    .as_ref()
                    .map(crate::connection_policy::AdmittedPolicySession::watch);
                let rate_limiter = admitted_policy
                    .as_ref()
                    .and_then(|p| p.rate_limiter().cloned());
                let udp_idle_base = services
                    .tcp_dispatcher
                    .effective_stream_timeouts(
                        Some(&prepared.tag),
                        auth_user.control.policy.as_deref(),
                        None,
                    )
                    .map_or(
                        Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
                        |t| t.udp_idle,
                    );
                let sess_cancel = CancellationToken::new();
                let (pool, mut reply_rx) =
                    crate::adaptive_udp_nat_pool::AdaptiveUdpNatPool::new(
                        crate::adaptive_udp_nat_pool::AdaptiveUdpNatConfig::new(
                            Arc::clone(&udp_dispatcher),
                            Some(Arc::clone(&services.resource_budgets)),
                            Some(Arc::clone(&prepared.identity)),
                            source,
                            scope,
                            crate::udp_hooks::InboundUdpUser::Shadowsocks {
                                account_id: auth_user.account_id.clone(),
                                name: auth_user.name.clone(),
                            },
                            nat_plan,
                            sess_cancel.clone(),
                        )
                        .with_dns_hijack(udp_dispatcher.dns_hijack())
                        .with_local_addr(None)
                        .with_source_rewritten(false)
                        .with_establishment_timeout(prepared.establishment_timeout)
                        .with_session_permit(session_permit)
                        .with_rate_limiter(rate_limiter)
                        .with_udp_idle_policy(udp_idle_base, None),
                    );
                let stats_kick = CancellationToken::new();
                let active_conn = services.stats.open_connection_with_cancel(
                    NewConnectionMetadata {
                        inbound_tag: Some(prepared.tag.clone()),
                        outbound_tag: None,
                        network: "shadowsocks-udp",
                        source,
                        target: crate::stats_runtime::format_destination(&target.destination)
                            .into_boxed_str(),
                        account_id: Some(account_id.clone()),
                        account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
                        matched_asn: None,
                    },
                    Some(stats_kick.clone()),
                );
                let expires_dur = auth_user.control.expires_at_unix_ms.map(|exp_ms| {
                    let now_ms = prepared.runtime.now_unix_ms();
                    Duration::from_millis(
                        u64::try_from(exp_ms.saturating_sub(now_ms).max(0)).unwrap_or(0),
                    )
                });
                let (tx, mut rx) = mpsc::channel::<(Destination, Vec<u8>)>(64);
                if nat_plan.max_sessions.is_none()
                    && adaptive_sessions.len() >= DETOUR_SS_NAT_CAP
                    && let Some(old_k) = adaptive_order.pop_front()
                    && let Some(old_e) = adaptive_sessions.remove(&old_k)
                {
                    old_e.cancel.cancel();
                }
                adaptive_order.push_back(sess_key.clone());
                adaptive_sessions.insert(
                    sess_key,
                    DetourSsAdaptiveEntry {
                        account_id: account_id.clone(),
                        tx: tx.clone(),
                        cancel: sess_cancel.clone(),
                    },
                );
                let _ = tx.try_send((target.destination, payload));
                let prep_c = Arc::clone(&prepared);
                let svcs_c = Arc::clone(&services);
                let dn_c = downlink_tx.clone();
                let aid_c = account_id;
                nat_tasks.spawn(async move {
                    let _active = active_conn;
                    let _pol = admitted_policy;
                    let exp_fut = async move {
                        if let Some(d) = expires_dur {
                            tokio::time::sleep(d).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    };
                    tokio::pin!(exp_fut);
                    loop {
                        let idle_deadline = pool.next_policy_idle_deadline();
                        tokio::select! {
                            biased;
                            () = sess_cancel.cancelled() => break,
                            () = auth_user.cancel.cancelled() => break,
                            () = stats_kick.cancelled() => break,
                            () = async {
                                match &policy_watch {
                                    Some(w) => w.wait_cancelled_or_expired().await,
                                    None => std::future::pending().await,
                                }
                            } => break,
                            () = &mut exp_fut => break,
                            () = crate::connection_policy::sleep_until_optional(idle_deadline) => {
                                pool.evict_idle_by_policy().await;
                                if pool.is_session_idle_expired() {
                                    break;
                                }
                            }
                            up = rx.recv() => {
                                let Some((dst, p)) = up else { break };
                                let plen = p.len() as u64;
                                if let Ok(outcome) = pool.send_to(dst, p).await
                                    && !outcome.blocked
                                {
                                    svcs_c.stats.record_bytes(
                                        Some(&prep_c.tag),
                                        svcs_c.outbound_tags.get(outcome.outbound_index).map(Box::as_ref),
                                        Some(&aid_c),
                                        plen,
                                        0,
                                    );
                                }
                            }
                            dn = reply_rx.recv() => {
                                let Some(reply) = dn else { break };
                                let Ok(encoded) = encode_server_udp_reply(
                                    prep_c.runtime.method(),
                                    &user_key,
                                    client_session_id,
                                    prep_c.runtime.udp_windows(),
                                    &reply.source,
                                    &reply.payload,
                                    prep_c.runtime.clock(),
                                ) else {
                                    continue;
                                };
                                if dn_c.send(encoded).await.is_err() {
                                    break;
                                }
                                svcs_c.stats.record_bytes(
                                    Some(&prep_c.tag),
                                    svcs_c.outbound_tags.get(reply.outbound_index).map(Box::as_ref),
                                    Some(&aid_c),
                                    0,
                                    reply.payload.len() as u64,
                                );
                            }
                        }
                    }
                    sess_cancel.cancel();
                    pool.close().await;
                });
            }
            ServerUdpDecodeOutcome::RelayForward {
                destination_account_id,
                destination_name,
                forward_address,
                forward_port,
                forwarded_wire_packet,
            } => {
                let Some(auth_user) = prepared
                    .runtime
                    .authenticate_by_account_id(&destination_account_id)
                else {
                    continue;
                };
                let Ok(forward_host) = address_plan_to_host(&forward_address) else {
                    continue;
                };
                let relay_key = DetourSsRelayKey {
                    destination_account_id: destination_account_id.clone(),
                };
                if let Some(entry) = relay_sessions.get_mut(&relay_key) {
                    if !prepared.runtime.is_user_still_active(&entry.account_id)
                        || entry.cancel.is_cancelled()
                        || entry.tx.is_closed()
                    {
                        entry.cancel.cancel();
                        relay_sessions.remove(&relay_key);
                    } else {
                        let _ = entry.tx.try_send(forwarded_wire_packet);
                        continue;
                    }
                }
                let Ok(admitted_policy) = services.tcp_dispatcher.admit_socks_policy(
                    Some(&prepared.tag),
                    Some((&auth_user.account_id, &auth_user.control)),
                    source.map(|p| p.ip()),
                ) else {
                    continue;
                };
                let sess_cancel = CancellationToken::new();
                let next_dest = Destination::new(Network::Udp, forward_host, forward_port);
                let open_dl = Instant::now() + prepared.establishment_timeout;
                let Ok(open) = udp_dispatcher
                    .open_inbound_udp(
                        crate::udp_hooks::InboundUdpOpenRequest {
                            logical: next_dest.clone(),
                            deadline: open_dl,
                            scope,
                            source,
                            inbound: Some(Arc::clone(&prepared.identity)),
                            unassigned_host: false,
                            user: crate::udp_hooks::InboundUdpUser::Shadowsocks {
                                account_id: destination_account_id.clone(),
                                name: destination_name,
                            },
                            initial_payload: None,
                            dscp: None,
                        },
                        &sess_cancel,
                    )
                    .await
                else {
                    continue;
                };
                let outbound_idx = open.outbound_index;
                let Some(conn) = open.connection else {
                    continue;
                };
                let policy_watch = admitted_policy
                    .as_ref()
                    .map(crate::connection_policy::AdmittedPolicySession::watch);
                let relay_rate_limiter = admitted_policy
                    .as_ref()
                    .and_then(|p| p.rate_limiter().cloned());
                let relay_udp_idle = match open.udp_timeout_secs_override {
                    Some(0) => None,
                    Some(secs) => Some(Duration::from_secs(secs)),
                    None => services
                        .tcp_dispatcher
                        .effective_stream_timeouts(
                            Some(&prepared.tag),
                            auth_user.control.policy.as_deref(),
                            Some(outbound_idx),
                        )
                        .map_or(
                            Some(crate::connection_policy::DEFAULT_UDP_IDLE_TIMEOUT),
                            |t| t.udp_idle,
                        ),
                };
                let stats_kick = CancellationToken::new();
                let active_conn = services.stats.open_connection_with_cancel(
                    NewConnectionMetadata {
                        inbound_tag: Some(prepared.tag.clone()),
                        outbound_tag: services.outbound_tags.get(outbound_idx).cloned(),
                        network: "shadowsocks-relay-udp",
                        source,
                        target: crate::stats_runtime::format_destination(&next_dest)
                            .into_boxed_str(),
                        account_id: Some(destination_account_id.clone()),
                        account_name: (!auth_user.name.is_empty()).then(|| auth_user.name.clone()),
                        matched_asn: None,
                    },
                    Some(stats_kick.clone()),
                );
                let expires_dur = auth_user.control.expires_at_unix_ms.map(|exp_ms| {
                    let now_ms = prepared.runtime.now_unix_ms();
                    Duration::from_millis(
                        u64::try_from(exp_ms.saturating_sub(now_ms).max(0)).unwrap_or(0),
                    )
                });
                let (mut r, mut w) = conn.split();
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                if relay_sessions.len() >= DETOUR_SS_NAT_CAP
                    && let Some(old_k) = relay_order.pop_front()
                    && let Some(old_e) = relay_sessions.remove(&old_k)
                {
                    old_e.cancel.cancel();
                }
                relay_order.push_back(relay_key.clone());
                relay_sessions.insert(
                    relay_key,
                    DetourSsRelayEntry {
                        account_id: destination_account_id.clone(),
                        tx: tx.clone(),
                        cancel: sess_cancel.clone(),
                    },
                );
                let _ = tx.try_send(forwarded_wire_packet);
                let prep_c = Arc::clone(&prepared);
                let svcs_c = Arc::clone(&services);
                let aid_c = destination_account_id;
                let dn_c = downlink_tx.clone();
                let perm = open.stream;
                nat_tasks.spawn(async move {
                    let _active = active_conn;
                    let _perm = perm;
                    let _pol = admitted_policy;
                    let exp_fut = async move {
                        if let Some(d) = expires_dur {
                            tokio::time::sleep(d).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    };
                    tokio::pin!(exp_fut);
                    let mut last_active = tokio::time::Instant::now();
                    loop {
                        let idle_deadline = relay_udp_idle.map(|d| last_active + d);
                        tokio::select! {
                            biased;
                            () = sess_cancel.cancelled() => break,
                            () = auth_user.cancel.cancelled() => break,
                            () = stats_kick.cancelled() => break,
                            () = async {
                                match &policy_watch {
                                    Some(w) => w.wait_cancelled_or_expired().await,
                                    None => std::future::pending().await,
                                }
                            } => break,
                            () = &mut exp_fut => break,
                            () = crate::connection_policy::sleep_until_optional(idle_deadline) => break,
                            up = rx.recv() => {
                                let Some(p) = up else { break };
                                if let Some(limiter) = &relay_rate_limiter
                                    && limiter.try_consume_udp_upload(p.len()).is_err()
                                {
                                    continue;
                                }
                                let plen = p.len() as u64;
                                if w.send(&p).await.is_err() {
                                    break;
                                }
                                last_active = tokio::time::Instant::now();
                                svcs_c.stats.record_bytes(
                                    Some(&prep_c.tag),
                                    svcs_c.outbound_tags.get(outbound_idx).map(Box::as_ref),
                                    Some(&aid_c),
                                    plen,
                                    0,
                                );
                            }
                            dn = r.recv() => {
                                let Ok(reply_wire) = dn else { break };
                                if reply_wire.len() < 32 {
                                    continue;
                                }
                                if let Some(limiter) = &relay_rate_limiter
                                    && limiter.try_consume_udp_download(reply_wire.len()).is_err()
                                {
                                    continue;
                                }
                                let rlen = reply_wire.len() as u64;
                                if dn_c.send(reply_wire).await.is_err() {
                                    break;
                                }
                                last_active = tokio::time::Instant::now();
                                svcs_c.stats.record_bytes(
                                    Some(&prep_c.tag),
                                    svcs_c.outbound_tags.get(outbound_idx).map(Box::as_ref),
                                    Some(&aid_c),
                                    0,
                                    rlen,
                                );
                            }
                        }
                    }
                    sess_cancel.cancel();
                });
            }
        }
    }

    stop.cancel();
    for (_, e) in adaptive_sessions {
        e.cancel.cancel();
    }
    for (_, e) in relay_sessions {
        e.cancel.cancel();
    }
    if tokio::time::timeout(Duration::from_secs(2), async {
        while nat_tasks.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        nat_tasks.abort_all();
        while nat_tasks.join_next().await.is_some() {}
    }
}

#[cfg(feature = "tun-tcp")]
impl TunUdpDispatcher for DetouringUdpDispatcher {
    fn open<'a>(
        &'a self,
        target: SocketAddr,
        deadline: Instant,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        Box::pin(async move {
            let logical = Destination::new(
                Network::Udp,
                Host::Ip(target.ip().to_canonical()),
                target.port(),
            );
            self.open_detour_udp(logical, deadline, cancel, None, None, false)
                .await
        })
    }

    fn open_destination<'a>(
        &'a self,
        original: SocketAddr,
        logical: Destination,
        deadline: Instant,
        cancel: &'a CancellationToken,
        scope: Option<ResolverScope>,
        source: Option<SocketAddr>,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        let _ = original;
        Box::pin(async move {
            self.open_detour_udp(logical, deadline, cancel, scope, source, false)
                .await
        })
    }

    fn open_inbound_udp<'a>(
        &'a self,
        req: crate::udp_hooks::InboundUdpOpenRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
        Box::pin(async move {
            self.open_detour_udp(
                req.logical,
                req.deadline,
                cancel,
                req.scope,
                req.source,
                req.unassigned_host,
            )
            .await
        })
    }
}

#[cfg(all(test, feature = "tun-tcp"))]
mod udp_detour_source_tests {
    use super::*;

    #[tokio::test]
    async fn g17_detour_udp_carrier_bridge_preserves_real_client_source_and_cleans_up() {
        let real_client: SocketAddr = "203.0.113.77:55555".parse().unwrap();
        let outer_local: SocketAddr = "198.51.100.5:8443".parse().unwrap();
        let cancel = CancellationToken::new();
        let (observed_tx, observed_rx) =
            tokio::sync::oneshot::channel::<(SocketAddr, SocketAddr, Option<SocketAddr>, SocketAddr, Option<IpAddr>)>();

        let open = spawn_loopback_udp_carrier_bridge(
            Some(real_client),
            Some(outer_local),
            &cancel,
            move |std_u, srv_addr, stop| {
                let sock = tokio::net::UdpSocket::from_std(std_u)
                    .map_err(|_| TunUdpError::Unsupported)?;
                Ok(tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    tokio::select! {
                        () = stop.cancelled() => {}
                        Ok((n, peer)) = sock.recv_from(&mut buf) => {
                            let ep = crate::proxy_protocol::InboundEndpointContext::direct_udp_or_detour(srv_addr, peer);
                            let eff_ip = crate::proxy_protocol::effective_udp_peer_ip(srv_addr, peer);
                            let _ = observed_tx.send((srv_addr, peer, ep.verified_client(), ep.route_local(), eff_ip));
                            let _ = sock.send_to(&buf[..n], peer).await;
                        }
                    }
                }))
            },
        )
        .await
        .unwrap();

        let (mut reader, mut writer) = open.connection.expect("udp conn").split();
        writer.send(b"hello-detour").await.unwrap();
        let (srv_addr, bridge_peer, verified_client, route_local, eff_ip) =
            tokio::time::timeout(Duration::from_secs(2), observed_rx)
                .await
                .unwrap()
                .unwrap();
        assert_eq!(verified_client, Some(real_client));
        assert_eq!(route_local, outer_local);
        assert_eq!(eff_ip, Some(real_client.ip()));
        assert_eq!(bridge_peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

        let echoed = tokio::time::timeout(Duration::from_secs(2), reader.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, b"hello-detour");

        // Cancelling tears down bridge & carrier task and unregisters the peer mapping cleanly.
        cancel.cancel();
        for _ in 0..50 {
            if crate::proxy_protocol::lookup_detour_udp_peer(srv_addr, bridge_peer).is_none() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            crate::proxy_protocol::lookup_detour_udp_peer(srv_addr, bridge_peer),
            None
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[allow(
        clippy::too_many_lines,
        reason = "Combined B-18 direct detour timeout propagation and A-21 Shadowsocks detour UDP policy test"
    )]
    async fn detour_ss_udp_policy_and_direct_udp_timeout_propagation() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct NoopResolver;
        impl weneed_routing_core::Resolver for NoopResolver {
            fn lookup(
                &self,
                _domain: &weneed_routing_core::DomainName,
                _query: weneed_routing_core::ResolveQuery,
            ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            }
        }

        struct MockTcpDispatcher {
            enforcer: Arc<crate::PolicyEnforcer>,
            udp_idle: Option<Duration>,
        }
        impl crate::native_socks_transport::NativeSocksDispatcher for MockTcpDispatcher {
            type Session = crate::socks_raw_async_session::RawUploadReady;
            fn accepts_target(&self, _host: &crate::SocksConnectHost) -> bool {
                true
            }
            fn dispatch_socks<'a>(
                &'a self,
                _pending: &'a crate::PendingSocksConnect,
                _session_id: Option<usize>,
                _deadline: Instant,
                _cancellation: &'a CancellationToken,
            ) -> NativeFuture<'a, Result<crate::native_socks_transport::NativeDispatch<Self::Session>, crate::TcpDispatchError>> {
                Box::pin(async { Err(crate::TcpDispatchError::RouteRejected) })
            }
            fn admit_socks_policy(
                &self,
                inbound_tag: Option<&str>,
                account: Option<(&str, &weneed_config_adapter::NativeAccountControl)>,
                client_ip: Option<IpAddr>,
            ) -> Result<Option<crate::AdmittedPolicySession>, crate::connection_policy::PolicyRejectReason> {
                let tag = inbound_tag.unwrap_or("ss-detour-target");
                let admitted = self.enforcer.admit_session(tag, Some("ss-pol"), account, client_ip)?;
                if !crate::connection_policy::check_ip_limit_client_ip(client_ip, Some(&admitted)) {
                    return Err(crate::connection_policy::PolicyRejectReason::IpLimitExceeded);
                }
                Ok(Some(admitted))
            }
            fn effective_stream_timeouts(
                &self,
                _inbound_tag: Option<&str>,
                _user_policy: Option<&str>,
                _selected_outbound: Option<usize>,
            ) -> Option<crate::connection_policy::EffectiveStreamTimeouts> {
                Some(crate::connection_policy::EffectiveStreamTimeouts {
                    conn_idle: Some(Duration::from_secs(30)),
                    uplink_only: Some(Duration::from_secs(30)),
                    downlink_only: Some(Duration::from_secs(30)),
                    udp_idle: self.udp_idle,
                    buffer_bytes: 16 * 1024,
                    live_counters: None,
                })
            }
        }

        struct MockUdpDispatcher {
            route_override: Option<u64>,
            sent_count: Arc<AtomicUsize>,
        }
        impl TunUdpDispatcher for MockUdpDispatcher {
            fn open<'a>(
                &'a self,
                _target: SocketAddr,
                _deadline: Instant,
                _cancel: &'a CancellationToken,
            ) -> NativeFuture<'a, Result<TunUdpOpen, TunUdpError>> {
                let route_override = self.route_override;
                let sent_count = Arc::clone(&self.sent_count);
                Box::pin(async move {
                    let (dn_tx, dn_rx) = mpsc::channel::<Vec<u8>>(8);
                    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(8);
                    tokio::spawn(async move {
                        while let Some(pkt) = up_rx.recv().await {
                            sent_count.fetch_add(1, Ordering::SeqCst);
                            let _ = dn_tx.send(pkt).await;
                        }
                    });
                    Ok(TunUdpOpen {
                        outbound_index: 0,
                        connection: Some(crate::udp_hooks::TunUdpConnection::from_channel(
                            dn_rx, up_tx,
                        )),
                        stream: None,
                        udp_timeout_secs_override: route_override,
                    })
                })
            }
        }

        // --- Part 1 (B-18): DetouringUdpDispatcher -> Direct propagates direct.udp_timeout_secs() ---
        let json = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "profiles": {
                        "ss-pol": {
                            "ipLimit": { "maxIps": 1, "action": "evictOldest", "graceSecs": 0 },
                            "udpIdleTimeoutSecs": 1
                        }
                    }
                }
            },
            "inbound": [
                {
                    "tag": "direct-target",
                    "protocol": "direct",
                    "listen": {"address": "127.0.0.1", "port": 15354, "networks": ["udp"]},
                    "settings": {"overrideAddress": "1.1.1.1", "overridePort": 53, "udpTimeoutSecs": 42}
                },
                {
                    "tag": "ss-detour-target",
                    "protocol": "shadowsocks",
                    "listen": {"address": "127.0.0.1", "port": 18389, "networks": ["udp"]},
                    "settings": {"method": "none", "udpRelay": true}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = Arc::new(weneed_config_adapter::parse_native_config_json(json).unwrap());
        let clock = Arc::new(weneed_platform_net::NtpClock::new(false));
        let enforcer = Arc::new(crate::PolicyEnforcer::new(
            parsed.connection_policy().clone(),
            Arc::clone(&clock),
        ));

        let make_session_policy = || {
            let poll = Duration::from_millis(20);
            let hs = crate::SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
            crate::SocksSessionPolicy::new(hs, Duration::from_secs(2), poll).unwrap()
        };
        let make_root_services = |route_override: Option<u64>,
                                  udp_idle: Option<Duration>,
                                  sent_count: Arc<AtomicUsize>| {
            let direct_handler = &parsed.inbounds()[0];
            let direct = Arc::new(crate::direct_inbound::PreparedDirectInbound::new(
                direct_handler.tag(),
                direct_handler.direct().unwrap().clone(),
                None,
            ));
            let ss_handler = &parsed.inbounds()[1];
            let poll = Duration::from_millis(20);
            let lp = crate::SocksListenerPolicy::new(
                8,
                16,
                poll,
                Duration::from_secs(2),
                make_session_policy(),
            )
            .unwrap();
            let host_policy =
                crate::CoreHostPolicy::new(4, lp, poll, poll, Duration::from_secs(2)).unwrap();
            let ss = Arc::new(
                crate::shadowsocks_inbound::PreparedShadowsocksInbound::prepare(
                    ss_handler,
                    host_policy,
                    weneed_config_adapter::NativeQuicGeneralPlan::default(),
                    weneed_config_adapter::GeneralQuicLimits::default(),
                    &clock,
                )
                .unwrap(),
            );
            let platform = crate::PlatformNetwork::new(
                Arc::new(crate::AllowAllSocketPolicy),
                crate::PlatformNetworkCoverage::all(),
            );
            let budgets = crate::connection_budget::CoreResourceBudgets::from_limits(
                parsed.limits(),
            );
            let b0 = budgets.new_inbound_listener_budget();
            let b1 = budgets.new_inbound_listener_budget();
            let udp_disp: Arc<dyn TunUdpDispatcher> = Arc::new(MockUdpDispatcher {
                route_override,
                sent_count,
            });
            let (portal_registry, _) =
                crate::vless_reverse::PortalRegistry::from_config(&parsed, None).unwrap();
            let services = Arc::new(crate::sni_router::SniRouterServices {
                config: Arc::clone(&parsed),
                platform,
                resolution_backend: crate::server_resolution::ServerResolutionBackend::legacy(
                    Arc::new(NoopResolver),
                ),
                selector: Arc::new(weneed_routing_core::FirstAddress),
                log_runtime: crate::LogRuntime::new_prepared(parsed.log()),
                slots: Arc::from(vec![
                    PreparedInboundSlot::Direct(direct),
                    PreparedInboundSlot::Shadowsocks(Arc::clone(&ss)),
                ]),
                dns_slots: Arc::from(Vec::new()),
                portal_registry: Arc::new(portal_registry),
                udp_dispatcher: Some(Arc::clone(&udp_disp)),
                tcp_dispatcher: Arc::new(MockTcpDispatcher {
                    enforcer: Arc::clone(&enforcer),
                    udp_idle,
                }),
                registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
                stats: Arc::new(crate::stats_hooks::NoopStatsSink),
                outbound_tags: Arc::from(vec![Box::from("direct")]),
                establishment_timeout: Duration::from_secs(2),
                max_streams_per_connection: 64,
                xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
                resource_budgets: budgets,
                inbound_budgets: Arc::from(vec![b0, b1]),
            });
            (services, ss, udp_disp)
        };

        // B-18 Positive: route returned None -> DetouringUdpDispatcher propagates direct's udpTimeoutSecs (42).
        {
            let sent = Arc::new(AtomicUsize::new(0));
            let (root, _, _) = make_root_services(None, Some(Duration::from_secs(30)), sent);
            let detour = DetouringUdpDispatcher {
                root_services: root,
                target_inbound_index: 0,
                policy: make_session_policy(),
            };
            let dest = Destination::new(Network::Udp, Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53);
            let open = detour
                .open_detour_udp(dest, Instant::now() + Duration::from_secs(2), &CancellationToken::new(), None, None, false)
                .await
                .unwrap();
            assert_eq!(open.udp_timeout_secs_override, Some(42));
        }

        // B-18 Negative/Precedence: route returned Some(7) -> DetouringUdpDispatcher preserves Some(7).
        {
            let sent = Arc::new(AtomicUsize::new(0));
            let (root, _, _) = make_root_services(Some(7), Some(Duration::from_secs(30)), sent);
            let detour = DetouringUdpDispatcher {
                root_services: root,
                target_inbound_index: 0,
                policy: make_session_policy(),
            };
            let dest = Destination::new(Network::Udp, Host::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))), 53);
            let open = detour
                .open_detour_udp(dest, Instant::now() + Duration::from_secs(2), &CancellationToken::new(), None, None, false)
                .await
                .unwrap();
            assert_eq!(open.udp_timeout_secs_override, Some(7));
        }

        // --- Part 2 (A-21): detour UDP -> bare shadowsocks honors policy_watch, udp_idle_policy ---
        {
            let sent = Arc::new(AtomicUsize::new(0));
            let (root, ss, udp_disp) =
                make_root_services(None, Some(Duration::from_millis(120)), Arc::clone(&sent));
            let (up_tx, up_rx) = mpsc::channel::<Vec<u8>>(8);
            let (dn_tx, mut dn_rx) = mpsc::channel::<Vec<u8>>(8);
            let stop = CancellationToken::new();
            let stop_c = stop.clone();
            let client_src: SocketAddr = "198.51.100.20:40000".parse().unwrap();
            let task = tokio::spawn(run_detour_shadowsocks_udp_session(
                ss,
                root,
                udp_disp,
                Some(client_src),
                None,
                up_rx,
                dn_tx,
                stop_c,
            ));

            // Plaintext SS `method: "none"` UDP datagram: ATYP=0x01, 1.1.1.1:53, payload "ping".
            let pkt = vec![0x01, 1, 1, 1, 1, 0, 53, b'p', b'i', b'n', b'g'];
            up_tx.send(pkt.clone()).await.unwrap();

            // Positive: packet is forwarded and reply arrives.
            let reply = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv())
                .await
                .expect("detour SS UDP reply must arrive")
                .expect("downlink open");
            assert_eq!(reply, pkt);
            assert_eq!(sent.load(Ordering::SeqCst), 1);

            // Wait > udp_idle (120ms) so the idle policy expires the NAT session cleanly.
            tokio::time::sleep(Duration::from_millis(240)).await;
            // Sending a fresh packet after idle expiry opens a fresh session (re-forwarding works).
            up_tx.send(pkt.clone()).await.unwrap();
            let reply2 = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv())
                .await
                .expect("post-idle detour SS UDP packet must re-establish cleanly")
                .expect("downlink open");
            assert_eq!(reply2, pkt);
            assert_eq!(sent.load(Ordering::SeqCst), 2);

            stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }
}
