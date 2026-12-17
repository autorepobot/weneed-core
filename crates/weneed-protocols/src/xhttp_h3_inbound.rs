// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The Core-owned XHTTP HTTP/3 listener and its request envelope.

use std::io;
use std::net::{TcpStream, UdpSocket};
use std::num::NonZeroUsize;
use std::time::Duration;

use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use super::{
    H3EndpointOwner, LiveCounts, MAX_PENDING_H3_ADMISSIONS, SERVER_THREAD_STACK_BYTES,
    ServerShared, TrackedRuntime, XhttpH3PacketApplicationRouter, XhttpH3PacketEndpointObserver,
    XhttpH3PacketEndpointReport, serve_endpoint, tune_server_udp_socket,
};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::{RawAsyncServeFatal, serve_owned_with_worker_stack};
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::vless_stream_server::StreamOwner;
use weneed_xhttp::xhttp_h2_legacy::XhttpH2LegacyExecutor;
use weneed_xhttp::xhttp_h2_request_envelope::XhttpH2RequestEnvelope;
use crate::xhttp_server::{application_queue, run_applications};
use crate::CancellationToken;
use std::sync::Arc;
use weneed_config_adapter::XhttpPlan;

pub use weneed_xhttp::xhttp_h3_server::inbound::{
    CoreRequests, ListenerGroup, XhttpH3RequestCounts,
};

#[derive(Clone)]
pub struct Options {
    plan: XhttpPlan,
    limits: PlainVlessServerPolicy,
    establishment_timeout: Duration,
    drain: Duration,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
    memory_budget: Option<Arc<weneed_quic_transport::QuicMemoryBudget>>,
    resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
    trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
}

impl Options {
    #[must_use]
    pub fn new(
        plan: &XhttpPlan,
        limits: PlainVlessServerPolicy,
        listener: crate::SocksListenerPolicy,
    ) -> Self {
        let resource_budgets = weneed_platform_net::connection_budget::current_resource_budgets();
        Self {
            plan: plan.clone(),
            limits,
            establishment_timeout: listener.session().establishment_timeout(),
            drain: listener.shutdown_timeout(),
            quic: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            memory_budget: resource_budgets
                .as_ref()
                .map(|budgets| Arc::clone(&budgets.quic_memory)),
            resource_budgets,
            listener_budget: None,
            trusted_proxies: None,
        }
    }

    #[must_use]
    pub fn with_trusted_proxies(
        mut self,
        trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
    ) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    #[must_use]
    pub fn with_resource_budgets(
        mut self,
        budgets: Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>,
        listener_budget: Arc<weneed_platform_net::connection_budget::ConnectionBudget>,
    ) -> Self {
        self.memory_budget = Some(Arc::clone(&budgets.quic_memory));
        self.resource_budgets = Some(budgets);
        self.listener_budget = Some(listener_budget);
        self
    }

    /// Disables outer connection and per-IP budget admission (used for internal `inbound.detour`
    /// loopback UDP injection where the outer inbound has already accounted for the session).
    #[must_use]
    pub fn without_outer_budgets(mut self) -> Self {
        self.resource_budgets = None;
        self.listener_budget = None;
        self
    }

    #[must_use]
    pub fn per_ip_budget(&self) -> Option<Arc<weneed_platform_net::connection_budget::PerIpConnectionBudget>> {
        self.resource_budgets
            .as_ref()
            .map(|budgets| Arc::clone(&budgets.per_ip))
    }

    #[must_use]
    pub const fn with_quic(
        mut self,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Self {
        self.quic = quic;
        self
    }

    #[must_use]
    pub const fn with_quic_limits(
        mut self,
        quic_limits: weneed_config_adapter::GeneralQuicLimits,
    ) -> Self {
        self.quic_limits = quic_limits;
        self
    }

    #[must_use]
    pub fn with_memory_budget(
        mut self,
        budget: Arc<weneed_quic_transport::QuicMemoryBudget>,
    ) -> Self {
        self.memory_budget = Some(budget);
        self
    }

    fn disable_stateless_reset(&self) -> bool {
        self.plan
            .native_quic()
            .is_some_and(|nq| nq.disable_stateless_reset)
    }

    fn connection_memory_cost(&self) -> u64 {
        let windows = self.plan.native_quic().map_or_else(
            weneed_config_adapter::NativeQuicWindowPlan::default,
            |nq| nq.windows,
        );
        windows.proxy_windows(true, self.quic_limits)
            .reservation(false, weneed_config_adapter::QuicDatagrams::Disabled)
    }

    /// Builds the Quinn QUIC server configuration from `tls` and these listener options.
    ///
    /// # Errors
    /// Returns an `H3Error` if converting the `rustls::ServerConfig` into a Quinn TLS config fails.
    pub fn quinn_config(
        &self,
        tls: rustls::ServerConfig,
    ) -> Result<weneed_h3_transport::quinn::ServerConfig, weneed_h3_transport::error::H3Error> {
        let mut quinn = weneed_h3_transport::tls::server_config_from_tls(tls)?;
        if let Some(nq) = self.plan.native_quic() {
            let (transport, _) = weneed_quic_transport::build_transport_config(
                &weneed_quic_transport::QuicTransportSpec {
                    congestion: &nq.congestion,
                    windows: nq.windows,
                    max_idle_timeout: Duration::from_secs(u64::from(nq.max_idle_timeout_secs.get())),
                    keep_alive_interval: None,
                    initial_packet_size_bytes: nq.initial_packet_size_bytes,
                    disable_path_mtu_discovery: nq.disable_path_mtu_discovery,
                    node_gso: nq.gso,
                    general_quic: self.quic,
                    limits: self.quic_limits,
                    window_defaults: weneed_quic_transport::QuicWindowDefaults::server(),
                    default_send_window: weneed_config_adapter::DEFAULT_QUIC_PROXY_SEND_WINDOW,
                    max_concurrent_bidi_streams: Some(self.max_requests_per_connection()),
                    max_concurrent_uni_streams: None,
                    congestion_override: None,
                },
            );
            quinn.transport_config(Arc::new(transport));
        } else {
            let resolved = weneed_config_adapter::NativeQuicWindowPlan::default()
                .proxy_windows(true, self.quic_limits);
            let clamp_vi = |v: u64| {
                weneed_h3_transport::quinn::VarInt::try_from(
                    v.min(weneed_h3_transport::quinn::VarInt::MAX.into_inner()),
                )
                .unwrap_or(weneed_h3_transport::quinn::VarInt::MAX)
            };
            let mut transport = weneed_h3_transport::quinn::TransportConfig::default();
            transport.datagram_receive_buffer_size(None).datagram_send_buffer_size(0);
            if self.plan.native().is_some() {
                transport.max_concurrent_bidi_streams(weneed_h3_transport::quinn::VarInt::from_u32(
                    self.max_requests_per_connection(),
                ));
            }
            transport.stream_receive_window(clamp_vi(resolved.init_stream));
            transport.max_stream_receive_window(clamp_vi(resolved.max_stream));
            transport.receive_window(clamp_vi(resolved.init_conn));
            transport.max_receive_window(clamp_vi(resolved.max_conn));
            transport.send_window(resolved.send);
            transport.enable_segmentation_offload(self.quic.gso);
            quinn.transport_config(Arc::new(transport));
        }
        quinn.max_incoming(self.limits.max_pending_handshakes());
        Ok(quinn)
    }

    fn max_requests_per_connection(&self) -> u32 {
        match self.plan.native() {
            Some(weneed_config_adapter::NativeXhttpPlan::Inbound {
                max_requests_per_connection,
                ..
            }) => max_requests_per_connection.get(),
            _ => 100,
        }
    }

    fn max_pending_admissions(&self) -> usize {
        self.limits
            .max_pending_handshakes()
            .min(MAX_PENDING_H3_ADMISSIONS)
    }
}

#[derive(Clone)]
pub enum H3TlsSource {
    Prepared(weneed_tls_certs::raw_tls_config::PreparedServerTls),
    Raw(Arc<rustls::ServerConfig>),
}

impl H3TlsSource {
    fn current_config(&self) -> Arc<rustls::ServerConfig> {
        match self {
            Self::Prepared(prepared) => prepared.current_config(),
            Self::Raw(raw) => weneed_tls_certs::raw_tls_config::refresh_server_config_ech(raw),
        }
    }

    fn client_admission(
        &self,
        conn: &weneed_h3_transport::quinn::Connection,
    ) -> Result<
        weneed_tls_certs::tls_client_auth::ClientCertificateAdmission,
        weneed_tls_certs::tls_client_auth::ClientCertRejected,
    > {
        let peer = conn
            .peer_identity()
            .map(|peer| {
                peer.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                    .map_err(|_| weneed_tls_certs::tls_client_auth::ClientCertRejected)
            })
            .transpose()?;
        let certs = peer.as_deref().map(Vec::as_slice);
        match self {
            Self::Prepared(prepared) => prepared.client_admission(certs),
            Self::Raw(raw) => weneed_tls_certs::raw_tls_config::client_admission_for_server_config(raw, certs),
        }
    }
}

fn build_h3_client_admission(
    dynamic: Option<&DynamicH3Tls>,
) -> Option<weneed_xhttp::xhttp_h3_server::H3ClientAdmissionFn> {
    let source = dynamic?.source.clone();
    Some(Arc::new(move |conn| source.client_admission(conn)))
}

#[derive(Clone)]
struct DynamicH3Tls {
    source: H3TlsSource,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    per_ip: Option<Arc<weneed_platform_net::connection_budget::PerIpConnectionBudget>>,
}

fn build_per_connection_h3_server_config(
    options: Options,
    dynamic: Option<DynamicH3Tls>,
    server_local: std::net::SocketAddr,
    ech_cache: Option<Arc<crate::quic_dns_inbound::QuicEchHelloCache>>,
) -> Option<weneed_xhttp::xhttp_h3_server::AsyncPerConnectionQuicServerConfig> {
    let dynamic = dynamic?;
    Some(Arc::new(move |peer_addr, local_ip, orig_dst_cid| {
        let options = options.clone();
        let dynamic = dynamic.clone();
        let ech_cache = ech_cache.clone();
        Box::pin(async move {
            let detour_meta = weneed_stream_transport::proxy_protocol::lookup_detour_udp_peer(server_local, peer_addr);
            let eff_peer_ip = detour_meta.map_or_else(
                || Some(peer_addr.ip().to_canonical()),
                |meta| meta.source.map(|addr| addr.ip().to_canonical()),
            );
            let eff_local_ip = detour_meta
                .and_then(|meta| meta.route_local.map(|addr| addr.ip().to_canonical()))
                .or(local_ip);
            let raw_hello = match &ech_cache {
                Some(cache) => cache.take_or_wait(&orig_dst_cid).await,
                None => None,
            };
            let base_tls = dynamic.source.current_config();
            let active_tls = weneed_tls_certs::raw_tls_config::refresh_server_config_ech_for_hello(
                &base_tls,
                raw_hello.as_deref(),
            );
            let mut per_conn_tls = (*active_tls).clone();
            per_conn_tls.cert_resolver = Arc::new(weneed_tls_certs::raw_tls_config::ScopedAddrCertResolver {
                inner: Arc::clone(&active_tls.cert_resolver),
                peer_ip: eff_peer_ip,
                local_ip: eff_local_ip,
            });
            let mut cfg = options.quinn_config(per_conn_tls).ok()?;
            cfg.validate_migrated_peer_address(true);
            if dynamic.access_control.is_some() || dynamic.per_ip.is_some() {
                let acl = dynamic.access_control.clone();
                let per_ip = dynamic.per_ip.clone();
                cfg.peer_address_policy(move |peer| {
                    let eff_ip = weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(server_local, peer);
                    acl.as_ref()
                        .is_none_or(|control| eff_ip.is_some_and(|ip| control.allows(ip)))
                        && per_ip
                            .as_ref()
                            .is_none_or(|budget| eff_ip.is_none_or(|ip| budget.has_room(ip)))
                });
            }
            Some(Arc::new(cfg))
        })
    }))
}

struct AclFilteredUdpSocket {
    inner: Arc<dyn weneed_h3_transport::quinn::AsyncUdpSocket>,
    acl: Arc<weneed_config_adapter::InboundAccessControl>,
}

impl std::fmt::Debug for AclFilteredUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AclFilteredUdpSocket")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl weneed_h3_transport::quinn::AsyncUdpSocket for AclFilteredUdpSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn weneed_h3_transport::quinn::UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(
        &self,
        transmit: &weneed_h3_transport::quinn::udp::Transmit<'_>,
    ) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        buffers: &mut [io::IoSliceMut<'_>],
        meta: &mut [weneed_h3_transport::quinn::udp::RecvMeta],
    ) -> std::task::Poll<io::Result<usize>> {
        loop {
            match self.inner.poll_recv(cx, buffers, meta) {
                std::task::Poll::Pending => return std::task::Poll::Pending,
                std::task::Poll::Ready(Err(err)) => return std::task::Poll::Ready(Err(err)),
                std::task::Poll::Ready(Ok(0)) => return std::task::Poll::Ready(Ok(0)),
                std::task::Poll::Ready(Ok(count)) => {
                    let max_items = count.min(buffers.len()).min(meta.len());
                    let mut kept = 0usize;
                    for i in 0..max_items {
                        let Some(&item) = meta.get(i) else {
                            break;
                        };
                        let eff_ip = self.inner.local_addr().ok().map_or_else(
                            || Some(item.addr.ip().to_canonical()),
                            |local| weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(local, item.addr),
                        );
                        if !eff_ip.is_some_and(|ip| self.acl.allows(ip)) {
                            continue;
                        }
                        if kept != i {
                            let Some((left, right)) = buffers.split_at_mut_checked(i) else {
                                break;
                            };
                            let (Some(dst), Some(src)) = (left.get_mut(kept), right.first()) else {
                                break;
                            };
                            let copy_len = item.len.min(src.len()).min(dst.len());
                            if let (Some(dst_slice), Some(src_slice)) =
                                (dst.get_mut(..copy_len), src.get(..copy_len))
                            {
                                dst_slice.copy_from_slice(src_slice);
                            }
                            let mut moved = item;
                            moved.len = copy_len;
                            moved.stride = item.stride.min(copy_len);
                            if let Some(meta_slot) = meta.get_mut(kept) {
                                *meta_slot = moved;
                            }
                        }
                        kept += 1;
                    }
                    if kept > 0 {
                        return std::task::Poll::Ready(Ok(kept));
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub struct Listener {
    socket: UdpSocket,
    tls: weneed_h3_transport::quinn::ServerConfig,
    options: Options,
    dynamic_tls: Option<DynamicH3Tls>,
}

/// Starts one or more HTTP/3 listeners, unifying sockets when multi-socket dynamic TLS is enabled.
///
/// # Errors
/// Returns an I/O error if binding, socket wrapping, QUIC config setup, or endpoint creation fails.
pub fn start_listeners(
    listeners: Vec<Listener>,
    envelope: XhttpH2RequestEnvelope,
    legacy: XhttpH2LegacyExecutor,
    transport_stop: CancellationToken,
    raw: &RawServerAsyncObserver,
) -> io::Result<Vec<ActiveListener>> {
    let Some(first) = listeners.first() else {
        return Ok(Vec::new());
    };
    if (listeners.len() == 1 || listeners.iter().any(|listener| listener.dynamic_tls.is_none()))
        && !first.options.disable_stateless_reset()
    {
        return listeners
            .into_iter()
            .map(|listener| {
                listener.start(
                    envelope.clone(),
                    legacy.clone(),
                    transport_stop.clone(),
                    raw,
                    None,
                )
            })
            .collect();
    }
    Ok(vec![start_unified_listeners(
        listeners,
        envelope,
        legacy,
        transport_stop,
        raw,
    )?])
}

fn build_core_requests(
    options: &Options,
    address: std::net::SocketAddr,
    envelope: XhttpH2RequestEnvelope,
    legacy: XhttpH2LegacyExecutor,
    raw: &RawServerAsyncObserver,
    group: Option<Arc<ListenerGroup>>,
) -> CoreRequests {
    let memory_cost = options.connection_memory_cost();
    let budget = options.memory_budget.clone().unwrap_or_else(|| {
        weneed_platform_net::connection_budget::current_resource_budgets().map_or_else(
            || weneed_quic_transport::QuicMemoryBudget::new(options.quic_limits.max_memory_bytes),
            |budgets| Arc::clone(&budgets.quic_memory),
        )
    });
    let listener_budget = options.listener_budget.clone().or_else(|| {
        options
            .resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget())
    });
    CoreRequests {
        envelope,
        legacy,
        raw: Arc::new(raw.clone()),
        modes: Arc::default(),
        native: options.plan.native().is_some(),
        local_addr: address,
        max_connections: options.limits.max_active_connections().saturating_mul(2),
        max_pending_admissions: options.max_pending_admissions(),
        max_requests_per_connection: options.max_requests_per_connection() as usize,
        header_limit: u64::from(weneed_xhttp::xhttp_h2_connection::protocol_header_limit(
            &options.plan,
        )),
        establishment_timeout: options.establishment_timeout,
        group,
        memory_budget: Some((budget, memory_cost)),
        resource_budgets: options.resource_budgets.clone(),
        listener_budget,
    }
}

fn wrap_unified_udp_sockets(
    tracked: &Arc<TrackedRuntime>,
    std_sockets: Vec<(UdpSocket, Option<Arc<weneed_config_adapter::InboundAccessControl>>)>,
) -> io::Result<Vec<Arc<dyn weneed_h3_transport::quinn::AsyncUdpSocket>>> {
    let mut wrapped_sockets: Vec<Arc<dyn weneed_h3_transport::quinn::AsyncUdpSocket>> =
        Vec::with_capacity(std_sockets.len());
    for (sock, sock_acl) in std_sockets {
        let wrapped = weneed_h3_transport::quinn::Runtime::wrap_udp_socket(&**tracked, sock)?;
        let filtered: Arc<dyn weneed_h3_transport::quinn::AsyncUdpSocket> = match sock_acl {
            Some(acl) => Arc::new(AclFilteredUdpSocket {
                inner: wrapped,
                acl,
            }),
            None => wrapped,
        };
        wrapped_sockets.push(filtered);
    }
    Ok(wrapped_sockets)
}

fn prepare_unified_tls(
    options: &Options,
    tls: weneed_h3_transport::quinn::ServerConfig,
    dynamic_tls: Option<DynamicH3Tls>,
    server_local: std::net::SocketAddr,
) -> io::Result<(weneed_h3_transport::quinn::ServerConfig, Option<DynamicH3Tls>)> {
    let Some(dyn_tls) = dynamic_tls else {
        return Ok((tls, None));
    };
    let base_rustls = dyn_tls.source.current_config();
    let mut base_quinn = options
        .quinn_config((*base_rustls).clone())
        .map_err(io::Error::other)?;
    base_quinn.validate_migrated_peer_address(true);
    if let Some(per_ip) = dyn_tls.per_ip.clone() {
        base_quinn.peer_address_policy(move |peer| {
            let eff_ip = weneed_stream_transport::proxy_protocol::effective_udp_peer_ip(server_local, peer);
            eff_ip.is_none_or(|ip| per_ip.has_room(ip))
        });
    }
    Ok((
        base_quinn,
        Some(DynamicH3Tls {
            source: dyn_tls.source,
            access_control: None,
            per_ip: dyn_tls.per_ip,
        }),
    ))
}

fn start_unified_listeners(
    listeners: Vec<Listener>,
    envelope: XhttpH2RequestEnvelope,
    legacy: XhttpH2LegacyExecutor,
    transport_stop: CancellationToken,
    raw: &RawServerAsyncObserver,
) -> io::Result<ActiveListener> {
    let mut iter = listeners.into_iter();
    let Some(first) = iter.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty HTTP/3 listener set",
        ));
    };
    let Listener {
        socket: first_socket,
        tls,
        options,
        dynamic_tls,
    } = first;
    let address = first_socket.local_addr()?;
    let observer =
        XhttpH3PacketEndpointObserver::new(Arc::new(LiveCounts::default()), Arc::default());
    tune_server_udp_socket(&first_socket, &observer);
    let first_acl = dynamic_tls
        .as_ref()
        .and_then(|dyn_tls| dyn_tls.access_control.clone());
    let mut std_sockets = vec![(first_socket, first_acl)];
    for extra in iter {
        tune_server_udp_socket(&extra.socket, &observer);
        let extra_acl = extra
            .dynamic_tls
            .as_ref()
            .and_then(|dyn_tls| dyn_tls.access_control.clone());
        std_sockets.push((extra.socket, extra_acl));
    }

    let counts = observer.counts();
    let driver_drain = options.drain / 4;
    let protocol_drain = options.drain.saturating_sub(driver_drain.saturating_mul(2));
    let tracked = Arc::new(
        TrackedRuntime::with_drain_timeout(Arc::clone(&counts.tasks), driver_drain)
            .with_quic_udp_flags(options.quic.gso, options.quic.ecn),
    );
    let wrapped_sockets = wrap_unified_udp_sockets(&tracked, std_sockets)?;
    let (endpoint_tls, endpoint_dynamic_tls) =
        prepare_unified_tls(&options, tls, dynamic_tls, address)?;
    let has_ech = endpoint_dynamic_tls.as_ref().is_some_and(|dyn_tls| {
        crate::quic_dns_inbound::server_config_has_ech(&dyn_tls.source.current_config())
    });
    let ech_cache = has_ech.then(|| Arc::new(crate::quic_dns_inbound::QuicEchHelloCache::new()));
    let (endpoint_config, reset_key) =
        weneed_quic_transport::prepare_endpoint_config(options.disable_stateless_reset())?;
    let abstract_socket: Arc<dyn weneed_h3_transport::quinn::AsyncUdpSocket> =
        weneed_quic_transport::MultiSocketUdpAdapter::wrap(wrapped_sockets, reset_key);
    let abstract_socket = match &ech_cache {
        Some(cache) => crate::quic_dns_inbound::QuicEchPeekUdpSocket::wrap(
            abstract_socket,
            Arc::clone(cache),
        ),
        None => abstract_socket,
    };
    let endpoint = H3EndpointOwner::server_with_abstract_socket(
        endpoint_config,
        abstract_socket,
        endpoint_tls,
        &counts,
        &tracked,
    )
    .map_err(io::Error::other)?;
    let router = XhttpH3PacketApplicationRouter {
        application: envelope.packet_application(),
    };
    let core = build_core_requests(&options, address, envelope, legacy, raw, None);
    let client_admission = build_h3_client_admission(endpoint_dynamic_tls.as_ref());
    let shared_acl = endpoint_dynamic_tls
        .as_ref()
        .and_then(|dyn_tls| dyn_tls.access_control.clone());
    let per_conn_cfg = build_per_connection_h3_server_config(
        options.clone(),
        endpoint_dynamic_tls,
        address,
        ech_cache,
    );
    let shared = Arc::new(
        ServerShared::new(
            router,
            transport_stop,
            observer,
            Arc::default(),
            Some(core),
        )
        .with_per_connection_server_config_async(per_conn_cfg)
        .with_client_admission(client_admission)
        .with_access_control(shared_acl),
    );
    Ok(ActiveListener {
        endpoint,
        shared,
        tracked,
        address,
        protocol_drain,
    })
}

impl Listener {
    #[must_use]
    pub fn new(
        socket: UdpSocket,
        tls: weneed_h3_transport::quinn::ServerConfig,
        options: Options,
    ) -> Self {
        Self {
            socket,
            tls,
            options,
            dynamic_tls: None,
        }
    }

    #[must_use]
    pub fn with_dynamic_tls(
        mut self,
        source: H3TlsSource,
        access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
        per_ip: Option<Arc<weneed_platform_net::connection_budget::PerIpConnectionBudget>>,
    ) -> Self {
        self.dynamic_tls = Some(DynamicH3Tls {
            source,
            access_control,
            per_ip,
        });
        self
    }

    fn start(
        self,
        envelope: XhttpH2RequestEnvelope,
        legacy: XhttpH2LegacyExecutor,
        transport_stop: CancellationToken,
        raw: &RawServerAsyncObserver,
        group: Option<Arc<ListenerGroup>>,
    ) -> io::Result<ActiveListener> {
        let Self {
            socket,
            tls,
            options,
            dynamic_tls,
        } = self;
        let address = socket.local_addr()?;
        let observer =
            XhttpH3PacketEndpointObserver::new(Arc::new(LiveCounts::default()), Arc::default());
        tune_server_udp_socket(&socket, &observer);
        let counts = observer.counts();
        // Leave room for the QUIC driver join and its forced fallback.
        let driver_drain = options.drain / 4;
        let protocol_drain = options.drain.saturating_sub(driver_drain.saturating_mul(2));
        let tracked = Arc::new(
            TrackedRuntime::with_drain_timeout(Arc::clone(&counts.tasks), driver_drain)
                .with_quic_udp_flags(options.quic.gso, options.quic.ecn),
        );
        let has_ech = dynamic_tls.as_ref().is_some_and(|dyn_tls| {
            crate::quic_dns_inbound::server_config_has_ech(&dyn_tls.source.current_config())
        });
        let ech_cache =
            has_ech.then(|| Arc::new(crate::quic_dns_inbound::QuicEchHelloCache::new()));
        let endpoint = if let Some(cache) = &ech_cache {
            let base_sock =
                weneed_h3_transport::quinn::Runtime::wrap_udp_socket(&*tracked, socket)?;
            let peek_sock = crate::quic_dns_inbound::QuicEchPeekUdpSocket::wrap(
                base_sock,
                Arc::clone(cache),
            );
            H3EndpointOwner::server_with_abstract_socket(
                weneed_h3_transport::quinn::EndpointConfig::default(),
                peek_sock,
                tls,
                &counts,
                &tracked,
            )
            .map_err(io::Error::other)?
        } else {
            H3EndpointOwner::server_with_socket(socket, tls, &counts, &tracked)
                .map_err(io::Error::other)?
        };
        let router = XhttpH3PacketApplicationRouter {
            application: envelope.packet_application(),
        };
        let core = build_core_requests(&options, address, envelope, legacy, raw, group);
        let client_admission = build_h3_client_admission(dynamic_tls.as_ref());
        let shared_acl = dynamic_tls
            .as_ref()
            .and_then(|dyn_tls| dyn_tls.access_control.clone());
        let per_conn_cfg = build_per_connection_h3_server_config(
            options.clone(),
            dynamic_tls,
            address,
            ech_cache,
        );
        let shared = Arc::new(
            ServerShared::new(
                router,
                transport_stop,
                observer,
                Arc::default(),
                Some(core),
            )
            .with_per_connection_server_config_async(per_conn_cfg)
            .with_client_admission(client_admission)
            .with_access_control(shared_acl),
        );
        Ok(ActiveListener {
            endpoint,
            shared,
            tracked,
            address,
            protocol_drain,
        })
    }
}

pub struct ActiveListener {
    endpoint: H3EndpointOwner,
    shared: Arc<ServerShared>,
    tracked: Arc<TrackedRuntime>,
    address: std::net::SocketAddr,
    protocol_drain: Duration,
}

impl ActiveListener {
    #[cfg(test)]
    pub(crate) fn close_endpoint_for_test(&self) {
        self.endpoint
            .endpoint()
            .close(0u32.into(), b"simulated fault");
    }

    async fn serve(
        self,
        stop: &CancellationToken,
        admission_stop: Option<&CancellationToken>,
    ) -> (XhttpH3PacketEndpointReport, Result<(), String>) {
        serve_endpoint(
            self.endpoint,
            self.shared,
            &self.tracked,
            self.address,
            stop,
            Some(self.protocol_drain),
            admission_stop,
        )
        .await
    }
}

pub async fn serve_listeners(
    listeners: Vec<ActiveListener>,
    stop: &CancellationToken,
) -> (Option<XhttpH3PacketEndpointReport>, Result<(), String>) {
    serve_listeners_with_admission(listeners, stop, None).await
}

pub(crate) async fn serve_listeners_with_admission(
    mut listeners: Vec<ActiveListener>,
    stop: &CancellationToken,
    admission_stop: Option<CancellationToken>,
) -> (Option<XhttpH3PacketEndpointReport>, Result<(), String>) {
    if listeners.len() == 1
        && let Some(listener) = listeners.pop()
    {
        let (report, outcome) = listener.serve(stop, admission_stop.as_ref()).await;
        return (Some(report), outcome);
    }
    let local_stop = CancellationToken::new();
    let mut tasks = tokio::task::JoinSet::new();
    for listener in listeners {
        let stop = local_stop.clone();
        let admission_stop = admission_stop.clone();
        tasks.spawn(async move { listener.serve(&stop, admission_stop.as_ref()).await });
    }
    let mut report: Option<XhttpH3PacketEndpointReport> = None;
    let mut error = None;
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled(), if !local_stop.is_cancelled() => {
                local_stop.cancel();
            }
            joined = tasks.join_next() => {
                let Some(joined) = joined else {
                    break;
                };
                local_stop.cancel();
                match joined {
                    Ok((next, result)) => {
                        report = Some(report.map_or(next, |previous| previous.merge(next)));
                        if let Err(failure) = result {
                            error.get_or_insert(failure);
                        }
                    }
                    Err(failure) => {
                        error.get_or_insert_with(|| format!("HTTP/3 listener task failed: {failure}"));
                    }
                }
            }
        }
    }
    (report, error.map_or(Ok(()), Err))
}

pub fn serve<R, D, S>(
    listeners: Vec<Listener>,
    service: Arc<VlessTcpService<R, D, S>>,
    stop: &CancellationToken,
    raw: &RawServerAsyncObserver,
) -> (
    Result<(), RawAsyncServeFatal>,
    Option<XhttpH3PacketEndpointReport>,
)
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let Some(first_options) = listeners.first().map(|listener| listener.options.clone()) else {
        return (
            Err(RawAsyncServeFatal::Listener(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one HTTP/3 listener is required",
            ))),
            None,
        );
    };
    let mut report = None;
    let report_slot = &mut report;
    let result = serve_owned_with_worker_stack(
        first_options.limits,
        true,
        stop,
        raw,
        Some(SERVER_THREAD_STACK_BYTES),
        |bridge| async move {
            let run = async {
                let options = &first_options;
                let transport_stop = CancellationToken::new();
                let capacity = options.limits.max_active_connections();
                let (registry_policy, _) =
                    weneed_xhttp::xhttp_session_registry::xhttp_registry_and_transition_policy(
                        &options.plan,
                        NonZeroUsize::new(capacity.saturating_mul(2))
                            .unwrap_or(NonZeroUsize::MIN),
                    );
                let unix_error_log = service
                    .log_runtime()
                    .cloned()
                    .map(|log| (log, Box::<str>::from(service.inbound_tag())));
                let envelope = XhttpH2RequestEnvelope::spawn_listener(
                    &options.plan,
                    CancellationToken::new(),
                    registry_policy,
                )
                .map_err(io::Error::other)?
                .with_trusted_proxies(options.trusted_proxies.clone(), unix_error_log);
                let local_stop = CancellationToken::new();
                let (dispatch, queue) = application_queue(options.limits, local_stop.clone());
                let legacy = XhttpH2LegacyExecutor::spawn(
                    &options.plan,
                    envelope.application_registry(),
                    dispatch.legacy,
                    transport_stop.clone(),
                    options.limits.cancellation_poll(),
                );
                let establishment_timeout = options.establishment_timeout;
                let drain = options.drain;
                let listeners = start_listeners(listeners, envelope, legacy, transport_stop, raw)?;
                let owner = StreamOwner {
                    cancel: local_stop.clone(),
                    observer: raw.clone(),
                    bridge,
                    peer: None.into(),
                };
                let transport = async {
                    let result = serve_listeners(listeners, &local_stop).await;
                    local_stop.cancel();
                    result
                };
                let forward_stop = async {
                    tokio::select! {
                        biased;
                        () = stop.cancelled() => local_stop.cancel(),
                        () = local_stop.cancelled() => {}
                    }
                };
                let (transport, applications, ()) = tokio::join!(
                    transport,
                    run_applications(queue, service, owner, establishment_timeout, drain,),
                    forward_stop,
                );
                let (snapshot, result) = transport;
                *report_slot = snapshot;
                match (result, applications) {
                    (Ok(()), applications) => applications,
                    (Err(transport), Ok(())) => Err(io::Error::other(transport)),
                    (Err(transport), Err(application)) => {
                        Err(io::Error::other(format!("{transport}. {application}")))
                    }
                }
            };
            run.await.err()
        },
    );
    (result, report)
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use serde_json::json;
    use weneed_h3_transport::endpoint::STEP_TIMEOUT;

    use super::*;
    use crate::{SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy};

    #[test]
    fn h3_listener_applies_host_admission_policy_and_keeps_parallel_cap() {
        let core = weneed_config_adapter::parse_native_config_json(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "h3-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 20443},
                    "settings": {
                        "users": [{"uuid": "00000000-0000-0000-0000-000000000001"}]
                    },
                    "transport": {"type": "xhttp", "settings": {"mode": "stream-one"}}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .unwrap();
        let plan = core.inbounds()[0].stream().unwrap().xhttp().unwrap();
        let poll = Duration::from_millis(10);
        let establishment = Duration::from_millis(500);
        let handshake = SocksHandshakePolicy::new(Duration::from_millis(100), poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, establishment, poll).unwrap();
        let certificate = rcgen::generate_simple_self_signed(vec!["h3.test".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key.into())
        .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        for (pending, parallel) in [(2, 2), (48, 32)] {
            let listener =
                SocksListenerPolicy::new(pending, 64, poll, Duration::from_secs(2), session)
                    .unwrap();
            let limits = PlainVlessServerPolicy::new(
                listener.max_active_sessions(),
                listener.max_pending_handshakes(),
                poll,
            )
            .unwrap();
            let options = Options::new(plan, limits, listener);
            let quinn = options.quinn_config(tls.clone()).unwrap();
            // The pinned Quinn version exposes this setting via Debug, with no getter.
            assert!(format!("{quinn:?}").contains(&format!("max_incoming: {pending},")));
            assert_eq!(options.max_pending_admissions(), parallel);
            assert_eq!(options.establishment_timeout, establishment);
        }
    }

    fn build_h3_test_tls() -> (
        Arc<rustls::ServerConfig>,
        weneed_h3_transport::quinn::ClientConfig,
    ) {
        let certificate = rcgen::generate_simple_self_signed(vec!["h3.test".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key.into())
        .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.cert.der().clone()).unwrap();
        let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_tls.alpn_protocols = vec![b"h3".to_vec()];
        let client_quic = weneed_h3_transport::quinn::ClientConfig::new(Arc::new(
            weneed_h3_transport::quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
                .unwrap(),
        ));
        (Arc::new(server_tls), client_quic)
    }

    fn load_h3_test_acls() -> (
        Arc<weneed_config_adapter::InboundAccessControl>,
        Arc<weneed_config_adapter::InboundAccessControl>,
    ) {
        let acl_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "allow-in",
                    "protocol": "socks",
                    "settings": {},
                    "listen": {
                        "address": "127.0.0.1",
                        "port": 19301,
                        "accessControl": {"allowIps": ["127.0.0.1/32"]}
                    }
                },
                {
                    "tag": "deny-in",
                    "protocol": "socks",
                    "settings": {},
                    "listen": {
                        "address": "127.0.0.1",
                        "port": 19302,
                        "accessControl": {"denyIps": ["127.0.0.1/32"]}
                    }
                }
            ],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        });
        let acl_plan =
            weneed_config_adapter::parse_native_config_json(&acl_cfg.to_string()).unwrap();
        let allow_acl = acl_plan.inbounds()[0].access_control().cloned().unwrap();
        let deny_acl = acl_plan.inbounds()[1].access_control().cloned().unwrap();
        (allow_acl, deny_acl)
    }

    fn build_h3_test_plan_and_policies() -> (
        weneed_config_adapter::XhttpPlan,
        PlainVlessServerPolicy,
        SocksListenerPolicy,
        Duration,
    ) {
        let core = weneed_config_adapter::parse_native_config_json(
            &json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "h3-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 20444},
                    "settings": {
                        "users": [{"uuid": "00000000-0000-0000-0000-000000000001"}]
                    },
                    "transport": {"type": "xhttp", "settings": {"mode": "stream-one"}}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .unwrap();
        let plan = core.inbounds()[0].stream().unwrap().xhttp().unwrap().clone();
        let poll = Duration::from_millis(10);
        let handshake = SocksHandshakePolicy::new(STEP_TIMEOUT, poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, STEP_TIMEOUT, poll).unwrap();
        let listener_policy =
            SocksListenerPolicy::new(8, 32, poll, STEP_TIMEOUT, session).unwrap();
        let limits = PlainVlessServerPolicy::new(
            listener_policy.max_active_sessions(),
            listener_policy.max_pending_handshakes(),
            poll,
        )
        .unwrap();
        (plan, limits, listener_policy, poll)
    }

    #[test]
    fn multi_port_h3_listeners_preserve_independent_per_socket_access_control() {
        let (allow_acl, deny_acl) = load_h3_test_acls();
        let (plan, limits, listener_policy, poll) = build_h3_test_plan_and_policies();
        let (server_tls, client_quic) = build_h3_test_tls();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            for (first_allows, second_allows) in [(false, true), (true, false)] {
                let s0 = UdpSocket::bind("127.0.0.1:0").unwrap();
                let s1 = UdpSocket::bind("127.0.0.1:0").unwrap();
                let a0 = s0.local_addr().unwrap();
                let a1 = s1.local_addr().unwrap();
                let acl0 = Arc::clone(if first_allows { &allow_acl } else { &deny_acl });
                let acl1 = Arc::clone(if second_allows { &allow_acl } else { &deny_acl });
                let make_listener =
                    |sock: UdpSocket, acl: Arc<weneed_config_adapter::InboundAccessControl>| {
                        let options = Options::new(&plan, limits, listener_policy);
                        let mut quinn_cfg = options.quinn_config((*server_tls).clone()).unwrap();
                        let acl_for_policy = Arc::clone(&acl);
                        quinn_cfg.peer_address_policy(move |peer| acl_for_policy.allows(peer.ip()));
                        Listener::new(sock, quinn_cfg, options).with_dynamic_tls(
                            H3TlsSource::Raw(Arc::clone(&server_tls)),
                            Some(acl),
                            None,
                        )
                    };
                let stop = CancellationToken::new();
                let raw = RawServerAsyncObserver::new(32, 8);
                let (registry_policy, _) =
                    weneed_xhttp::xhttp_session_registry::xhttp_registry_and_transition_policy(
                        &plan,
                        NonZeroUsize::new(16).unwrap(),
                    );
                let envelope = XhttpH2RequestEnvelope::spawn_listener(
                    &plan,
                    CancellationToken::new(),
                    registry_policy,
                )
                .unwrap();
                let (dispatch, _queue) = application_queue(limits, stop.clone());
                let legacy = XhttpH2LegacyExecutor::spawn(
                    &plan,
                    envelope.application_registry(),
                    dispatch.legacy,
                    stop.clone(),
                    poll,
                );
                let active = start_listeners(
                    vec![make_listener(s0, acl0), make_listener(s1, acl1)],
                    envelope,
                    legacy,
                    stop.clone(),
                    &raw,
                )
                .unwrap();
                let server_stop = stop.clone();
                let server_task = tokio::spawn(async move {
                    serve_listeners(active, &server_stop).await
                });
                let mut client =
                    weneed_h3_transport::quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())
                        .unwrap();
                client.set_default_client_config(client_quic.clone());
                let (allowed_addr, denied_addr) = if first_allows { (a0, a1) } else { (a1, a0) };
                // Allowed socket must complete a real QUIC handshake even when socket 0 denies.
                let allowed_conn = tokio::time::timeout(
                    STEP_TIMEOUT,
                    client.connect(allowed_addr, "h3.test").unwrap(),
                )
                .await
                .expect("allowed socket handshake timed out")
                .expect("allowed socket handshake failed");
                allowed_conn.close(0u32.into(), b"done");
                // Denied socket must reject/drop packets independently of the other socket.
                let denied_res = tokio::time::timeout(
                    Duration::from_millis(350),
                    client.connect(denied_addr, "h3.test").unwrap(),
                )
                .await;
                assert!(
                    denied_res.is_err(),
                    "denied socket {denied_addr} unexpectedly completed handshake (first_allows={first_allows})"
                );
                client.close(0u32.into(), b"test-done");
                stop.cancel();
                tokio::time::timeout(STEP_TIMEOUT + Duration::from_secs(2), server_task)
                    .await
                    .expect("H3 server shutdown timed out")
                    .expect("H3 server task panicked")
                    .1
                    .expect("H3 server shutdown failed");
            }
        });
    }

    #[test]
    fn without_outer_budgets_clears_inherited_global_budgets_for_detour_h3() {
        let json = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "limits": { "maxConnections": 64, "maxConnectionsPerIp": 2 }
            },
            "inbound": [{
                "tag": "xhttp-h3-a18",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18443},
                "transport": {"type": "xhttp", "settings": {"path": "/x"}},
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let xhttp_plan = parsed.inbounds()[0].stream().unwrap().xhttp().unwrap().clone();
        let limits = PlainVlessServerPolicy::new(16, 8, Duration::from_millis(20)).unwrap();
        let poll = Duration::from_millis(20);
        let handshake = crate::SocksHandshakePolicy::new(Duration::from_secs(2), poll).unwrap();
        let session = crate::SocksSessionPolicy::new(handshake, Duration::from_secs(2), poll).unwrap();
        let listener_policy =
            SocksListenerPolicy::new(8, 32, poll, Duration::from_secs(1), session).unwrap();
        let budgets = weneed_platform_net::connection_budget::CoreResourceBudgets::from_limits(
            parsed.limits(),
        );
        let listener_budget = budgets.new_inbound_listener_budget();

        // Direct listener with explicit budgets keeps per-IP budget and resource budgets.
        let direct_opts = Options::new(&xhttp_plan, limits, listener_policy)
            .with_resource_budgets(Arc::clone(&budgets), Arc::clone(&listener_budget));
        assert!(
            direct_opts.per_ip_budget().is_some(),
            "direct listener must retain outer per-IP budget"
        );
        assert!(direct_opts.resource_budgets.is_some());
        assert!(direct_opts.listener_budget.is_some());

        // Detour H3 listener clears outer budgets via `without_outer_budgets()` so detour UDP
        // never double-charges outer connection or per-IP limits.
        let detour_opts = direct_opts.without_outer_budgets();
        assert!(
            detour_opts.per_ip_budget().is_none(),
            "detour H3 listener must not enforce outer per-IP budget against 127.0.0.1"
        );
        assert!(detour_opts.resource_budgets.is_none());
        assert!(detour_opts.listener_budget.is_none());
    }
}
