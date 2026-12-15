// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DNS socket ingress backed by the same configured DNS owner as embedded ingress.

use std::io;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rustls::ServerConnection;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinSet;
use weneed_config_adapter::{
    InboundAccessControl, InboundHostSelectionPlan, InboundSocketOptions, InboundSocketPlan,
    InboundUnixSocketPlan, NativeDnsInboundPlan, NativeDnsInboundTransport, NativeDohInboundPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{InboundIdentity, InboundProtocol, Network};

use crate::config_driven_dns::ConfiguredDnsResolver;
use crate::config_driven_dns::loop_guard::{
    LocalDnsIngressRegistry, build_dns_servfail_reply, extract_dns_wire_qname,
};
use crate::doh_inbound::{DohConnection, detect_h2};
#[cfg(unix)]
use crate::listener_socket::UnixAclAnchor;
use crate::listener_socket::InboundStreamIo;
use crate::prefixed_io::PrefixedIo;
use crate::proxy_protocol::{InboundEndpointContext, read_proxy_protocol_header};
#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
use crate::quic_dns_inbound::{QuicDnsApplication, QuicDnsConfig, QuicDnsListener};
use crate::raw_tls_config::PreparedServerTls;
use crate::reality_async::RustlsAsyncStream;
use crate::tun_dns::{MAX_MESSAGE, TunDns, TunDnsConfig};
use crate::{NetworkAuthority, SocksListenerPolicy};

/// Preparation error returned when configuring a DNS inbound listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsInboundPrepareError {
    DnsInboundTls {
        index: usize,
        error: crate::RawTlsConfigError,
    },
    DnsHttp3FeatureUnavailable,
    DnsQuicFeatureUnavailable,
}

type CorePrepareError = DnsInboundPrepareError;

/// Planned socket endpoints compiled for a [`PreparedDnsIngress`] before binding.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DnsPlannedBindEndpoints {
    pub tcp_addrs: Vec<SocketAddr>,
    pub udp_addrs: Vec<SocketAddr>,
    pub tcp_host_selection_ports: Vec<(u16, u16)>,
    pub udp_host_selection_ports: Vec<(u16, u16)>,
    pub unix_endpoints: Vec<(Box<str>, bool)>,
}

pub struct PreparedDnsIngress {
    inbounds: Vec<PreparedInbound>,
    config: TunDnsConfig,
    query_timeout: Duration,
    shutdown_timeout: Duration,
    #[cfg(target_os = "linux")]
    netns_map: Option<crate::netns_runtime::LinuxNetnsMap>,
    #[cfg(target_os = "linux")]
    owns_netns_map: bool,
}

pub struct PreparedDnsSlotCarrier {
    identity: Arc<InboundIdentity>,
    transport: Arc<TcpCarrier>,
    query_timeout: Duration,
    config: TunDnsConfig,
}

impl PreparedDnsSlotCarrier {
    /// Prepares a DNS inbound slot carrier from its native plan.
    ///
    /// # Errors
    ///
    /// Returns [`DnsInboundPrepareError`] if TLS preparation for `DoT` or `DoH` fails.
    pub fn from_plan(
        index: usize,
        plan: &NativeDnsInboundPlan,
        policy: SocksListenerPolicy,
        query_timeout: Duration,
        connection_policy: Option<&weneed_config_adapter::NativeConnectionPolicyPlan>,
    ) -> Result<Self, CorePrepareError> {
        let default_hs_secs =
            weneed_config_adapter::NativePolicyValues::default().handshake_timeout_secs;
        let hs_override = connection_policy
            .filter(|cp| {
                plan.handshake_timeout_secs().is_some()
                    || plan.policy().is_some()
                    || cp.global.handshake_timeout_secs != default_hs_secs
            })
            .map(|cp| cp.inbound_handshake_timeout(plan.policy(), plan.handshake_timeout_secs()));
        let tls = |tls_plan| {
            crate::raw_tls_config::prepared_server_with_admission(tls_plan)
                .map_err(|error| CorePrepareError::DnsInboundTls { index, error })
        };
        let tcp = match plan.transport() {
            NativeDnsInboundTransport::Plain => TcpCarrier::Plain {
                handshake_timeout: hs_override
                    .unwrap_or_else(|| policy.session().establishment_timeout()),
            },
            NativeDnsInboundTransport::Dot(dot_plan) => TcpCarrier::Dot {
                tls: tls(dot_plan)?,
                establishment: TcpEstablishment::new(policy, hs_override),
            },
            NativeDnsInboundTransport::Doh(doh_plan) => TcpCarrier::Doh {
                tls: doh_plan.tls().map(tls).transpose()?,
                plan: Arc::new(doh_plan.clone()),
                establishment: TcpEstablishment::new(policy, hs_override),
                active: Semaphore::new(policy.max_active_sessions().min(128)),
            },
            NativeDnsInboundTransport::Doq(_) | NativeDnsInboundTransport::Doh3(_) => {
                TcpCarrier::Plain {
                    handshake_timeout: hs_override
                        .unwrap_or_else(|| policy.session().establishment_timeout()),
                }
            }
        };
        Ok(Self {
            identity: Arc::new(InboundIdentity::new(plan.tag(), InboundProtocol::Dns)),
            transport: Arc::new(tcp),
            query_timeout,
            config: TunDnsConfig {
                max_requests: policy.max_active_sessions().min(256),
                max_tcp_connections: policy.max_active_sessions().min(128),
                ..TunDnsConfig::default()
            },
        })
    }
}

pub struct PreparedDnsSniTarget {
    carrier: Arc<PreparedDnsSlotCarrier>,
    resolver_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
    authority: NetworkAuthority,
    service_cache: OnceLock<TunDns>,
}

impl PreparedDnsSniTarget {
    #[must_use]
    pub fn new(
        carrier: Arc<PreparedDnsSlotCarrier>,
        resolver_slot: Option<Arc<OnceLock<ConfiguredDnsResolver>>>,
        authority: NetworkAuthority,
    ) -> Self {
        Self {
            carrier,
            resolver_slot,
            authority,
            service_cache: OnceLock::new(),
        }
    }
}

pub async fn serve_embedded_dns_stream(
    target: &PreparedDnsSniTarget,
    socket: InboundStreamIo,
    wire_buf: Vec<u8>,
    endpoint: InboundEndpointContext,
    stop: &CancellationToken,
) {
    let Some(resolver) = target
        .resolver_slot
        .as_ref()
        .and_then(|slot| slot.get())
    else {
        return;
    };
    let service = if let Some(cached) = target.service_cache.get() {
        cached.clone()
    } else {
        let Ok(built) = TunDns::for_socket_ingress(
            resolver.clone(),
            target.authority.clone(),
            target.carrier.config.clone(),
            Arc::clone(&target.carrier.identity),
            target.carrier.query_timeout,
        ) else {
            return;
        };
        let _ = target.service_cache.set(built.clone());
        built
    };
    let local_ingress = Some(Arc::clone(resolver.local_ingress_registry()));
    let prefixed = PrefixedIo {
        io: socket,
        prefix: Bytes::from(wire_buf),
    };
    Box::pin(serve_stream_with_carrier(
        prefixed,
        endpoint,
        service,
        &target.carrier.transport,
        local_ingress,
        stop,
    ))
    .await;
}

struct PreparedInbound {
    identity: Arc<InboundIdentity>,
    sockets: Vec<PreparedSocket>,
    host_selections: Box<[InboundHostSelectionPlan]>,
    unix_sockets: Box<[InboundUnixSocketPlan]>,
    tcp_carrier: Arc<TcpCarrier>,
    has_udp_plain: bool,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    quic: Option<Arc<QuicDnsConfig>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
}

struct PreparedSocket {
    address: SocketAddr,
    carrier: ListenerPlan,
    access_control: Option<Arc<InboundAccessControl>>,
    options: InboundSocketOptions,
}

impl PreparedSocket {
    fn new(socket: &InboundSocketPlan, carrier: ListenerPlan) -> Self {
        Self {
            address: socket.address,
            carrier,
            access_control: socket.access_control.clone(),
            options: socket.options.clone(),
        }
    }
}

enum ListenerPlan {
    Tcp(Arc<TcpCarrier>),
    Udp,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Quic(Arc<QuicDnsConfig>),
}

enum TcpCarrier {
    Plain {
        handshake_timeout: Duration,
    },
    Dot {
        tls: PreparedServerTls,
        establishment: TcpEstablishment,
    },
    Doh {
        tls: Option<PreparedServerTls>,
        plan: Arc<NativeDohInboundPlan>,
        establishment: TcpEstablishment,
        active: Semaphore,
    },
}

impl TcpCarrier {
    fn handshake_timeout(&self) -> Duration {
        match self {
            Self::Plain { handshake_timeout } => *handshake_timeout,
            Self::Dot { establishment, .. } | Self::Doh { establishment, .. } => {
                establishment.timeout
            }
        }
    }
}

struct TcpEstablishment {
    pending: Semaphore,
    timeout: Duration,
}

impl TcpEstablishment {
    fn new(policy: SocksListenerPolicy, handshake_timeout_override: Option<Duration>) -> Self {
        Self {
            pending: Semaphore::new(policy.max_pending_handshakes()),
            timeout: handshake_timeout_override
                .unwrap_or_else(|| policy.session().establishment_timeout()),
        }
    }
}

impl PreparedDnsIngress {
    /// Prepares DNS socket ingress listeners with default QUIC and connection policy settings.
    ///
    /// # Errors
    ///
    /// Returns [`DnsInboundPrepareError`] if TLS or QUIC preparation fails or required features are disabled.
    pub fn new(
        plans: &[NativeDnsInboundPlan],
        policy: SocksListenerPolicy,
        query_timeout: Duration,
    ) -> Result<Self, CorePrepareError> {
        Self::new_with_quic(
            plans,
            policy,
            query_timeout,
            weneed_config_adapter::NativeQuicGeneralPlan::default(),
        )
    }

    /// Prepares DNS socket ingress listeners with explicit QUIC general settings.
    ///
    /// # Errors
    ///
    /// Returns [`DnsInboundPrepareError`] if TLS or QUIC preparation fails or required features are disabled.
    pub fn new_with_quic(
        plans: &[NativeDnsInboundPlan],
        policy: SocksListenerPolicy,
        query_timeout: Duration,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
    ) -> Result<Self, CorePrepareError> {
        Self::new_with_policy_and_quic(plans, policy, query_timeout, quic, None)
    }

    /// Prepares DNS socket ingress listeners with explicit QUIC and connection policy settings.
    ///
    /// # Errors
    ///
    /// Returns [`DnsInboundPrepareError`] if TLS or QUIC preparation fails or required features are disabled.
    pub fn new_with_policy_and_quic(
        plans: &[NativeDnsInboundPlan],
        policy: SocksListenerPolicy,
        query_timeout: Duration,
        quic: weneed_config_adapter::NativeQuicGeneralPlan,
        connection_policy: Option<&weneed_config_adapter::NativeConnectionPolicyPlan>,
    ) -> Result<Self, CorePrepareError> {
        let default_hs_secs =
            weneed_config_adapter::NativePolicyValues::default().handshake_timeout_secs;
        let inbounds = plans
            .iter()
            .enumerate()
            .map(|(index, plan)| {
                let resource_budgets = crate::connection_budget::current_resource_budgets();
                let listener_budget = resource_budgets
                    .as_ref()
                    .map(|budgets| budgets.new_inbound_listener_budget_for(Some(plan.tag())));
                let hs_override = connection_policy
                    .filter(|cp| {
                        plan.handshake_timeout_secs().is_some()
                            || plan.policy().is_some()
                            || cp.global.handshake_timeout_secs != default_hs_secs
                    })
                    .map(|cp| {
                        cp.inbound_handshake_timeout(plan.policy(), plan.handshake_timeout_secs())
                    });
                let carrier = PreparedDnsSlotCarrier::from_plan(
                    index,
                    plan,
                    policy,
                    query_timeout,
                    connection_policy,
                )?;
                if matches!(
                    plan.transport(),
                    NativeDnsInboundTransport::Doq(_) | NativeDnsInboundTransport::Doh3(_)
                ) {
                    let quic_prepared = prepare_quic_sockets(
                        plan,
                        policy,
                        query_timeout,
                        index,
                        quic,
                        hs_override,
                        resource_budgets.clone(),
                        listener_budget.clone(),
                    )?;
                    return Ok(PreparedInbound {
                        identity: carrier.identity,
                        sockets: quic_prepared.1,
                        host_selections: plan.host_selections().to_vec().into_boxed_slice(),
                        unix_sockets: Box::new([]),
                        tcp_carrier: carrier.transport,
                        has_udp_plain: false,
                        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                        quic: Some(quic_prepared.0),
                        resource_budgets,
                        listener_budget,
                    });
                }
                let has_udp_plain = matches!(plan.transport(), NativeDnsInboundTransport::Plain);
                let tcp = carrier.transport;
                let sockets = plan
                    .tcp()
                    .iter()
                    .map(|socket| PreparedSocket::new(socket, ListenerPlan::Tcp(Arc::clone(&tcp))))
                    .chain(
                        plan.udp()
                            .iter()
                            .map(|socket| PreparedSocket::new(socket, ListenerPlan::Udp)),
                    )
                    .collect();
                Ok(PreparedInbound {
                    identity: carrier.identity,
                    sockets,
                    host_selections: plan.host_selections().to_vec().into_boxed_slice(),
                    unix_sockets: plan.unix_listeners().to_vec().into_boxed_slice(),
                    tcp_carrier: tcp,
                    has_udp_plain,
                    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    quic: None,
                    resource_budgets,
                    listener_budget,
                })
            })
            .collect::<Result<_, CorePrepareError>>()?;
        Ok(Self {
            inbounds,
            config: TunDnsConfig {
                max_requests: policy.max_active_sessions().min(256),
                max_tcp_connections: policy.max_active_sessions().min(128),
                ..TunDnsConfig::default()
            },
            query_timeout,
            shutdown_timeout: policy.shutdown_timeout(),
            #[cfg(target_os = "linux")]
            netns_map: crate::netns_runtime::current_linux_netns_map(),
            #[cfg(target_os = "linux")]
            owns_netns_map: false,
        })
    }

    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_linux_netns_map(
        mut self,
        netns_map: Option<crate::netns_runtime::LinuxNetnsMap>,
        owns: bool,
    ) -> Self {
        self.netns_map = netns_map;
        self.owns_netns_map = owns && self.netns_map.is_some();
        self
    }

    #[cfg(target_os = "linux")]
    pub fn set_linux_netns_map(
        &mut self,
        netns_map: crate::netns_runtime::LinuxNetnsMap,
        owns: bool,
    ) {
        self.netns_map = Some(netns_map);
        self.owns_netns_map = owns;
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inbounds.is_empty()
    }

    /// Returns all planned TCP, UDP/QUIC, dynamic host-selection, and Unix endpoints
    /// compiled for this DNS ingress before binding any OS socket.
    #[must_use]
    pub fn planned_bind_endpoints(&self) -> DnsPlannedBindEndpoints {
        let mut out = DnsPlannedBindEndpoints::default();
        for inbound in &self.inbounds {
            for socket in &inbound.sockets {
                match socket.carrier {
                    ListenerPlan::Tcp(_) => out.tcp_addrs.push(socket.address),
                    ListenerPlan::Udp => out.udp_addrs.push(socket.address),
                    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    ListenerPlan::Quic(_) => out.udp_addrs.push(socket.address),
                }
            }
            for hs in &*inbound.host_selections {
                let wants_tcp = hs.networks.contains(&Network::Tcp);
                let wants_udp = hs.networks.contains(&Network::Udp);
                for range in &*hs.ports {
                    let bounds = (range.from(), range.to());
                    if wants_tcp {
                        out.tcp_host_selection_ports.push(bounds);
                    }
                    if wants_udp {
                        out.udp_host_selection_ports.push(bounds);
                    }
                }
            }
            for unix_sock in &*inbound.unix_sockets {
                out.unix_endpoints
                    .push((Box::from(unix_sock.path()), unix_sock.is_abstract()));
            }
        }
        out
    }

    /// Binds all configured DNS ingress listeners and spawns the dedicated DNS runtime thread.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if runtime construction, socket binding, or thread spawning fails.
    #[allow(
        clippy::too_many_lines,
        reason = "Public startup binds TCP, UDP, QUIC, and Unix DNS listeners atomically"
    )]
    pub fn start(
        self,
        resolver: &ConfiguredDnsResolver,
        authority: &NetworkAuthority,
        stop: CancellationToken,
    ) -> io::Result<DnsIngressOwner> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        #[cfg(target_os = "linux")]
        let mut owned_netns_guard = self
            .owns_netns_map
            .then(|| self.netns_map.clone())
            .flatten()
            .map(|map| DnsNetnsCleanupGuard(Some(map)));
        let io_guard = runtime.enter();
        let mut listeners = Vec::new();
        let mut local_addrs = Vec::new();
        let mut tcp_addrs = Vec::new();
        let mut udp_addrs = Vec::new();
        #[cfg(unix)]
        let mut unix_endpoints = Vec::new();
        #[cfg(not(unix))]
        let unix_endpoints = Vec::new();
        for inbound in self.inbounds {
            let service = TunDns::for_socket_ingress(
                resolver.clone(),
                authority.clone(),
                self.config.clone(),
                inbound.identity,
                self.query_timeout,
            )?;
            for socket in inbound.sockets {
                let netns_spec = socket.options.netns.as_deref();
                let listener = match socket.carrier {
                    ListenerPlan::Tcp(carrier) => {
                        let listener = run_in_listener_netns(
                            netns_spec,
                            #[cfg(target_os = "linux")]
                            self.netns_map.as_ref(),
                            || {
                                crate::listener_socket::bind_configured_tcp_listener(
                                    socket.address,
                                    &socket.options,
                                    false,
                                    128,
                                    None,
                                )
                            },
                        )?;
                        listener.set_nonblocking(true)?;
                        Listener::Tcp(
                            TcpListener::from_std(listener)?,
                            carrier,
                            Box::new(socket.options.clone()),
                        )
                    }
                    ListenerPlan::Udp => {
                        let listener = run_in_listener_netns(
                            netns_spec,
                            #[cfg(target_os = "linux")]
                            self.netns_map.as_ref(),
                            || {
                                crate::listener_socket::bind_configured_udp_listener(
                                    socket.address,
                                    &socket.options,
                                    false,
                                    None,
                                )
                            },
                        )?;
                        listener.set_nonblocking(true)?;
                        Listener::Udp(Arc::new(UdpSocket::from_std(listener)?))
                    }
                    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    ListenerPlan::Quic(config) => {
                        let udp = run_in_listener_netns(
                            netns_spec,
                            #[cfg(target_os = "linux")]
                            self.netns_map.as_ref(),
                            || {
                                crate::listener_socket::bind_configured_udp_listener(
                                    socket.address,
                                    &socket.options,
                                    false,
                                    None,
                                )
                            },
                        )?;
                        Listener::Quic(Box::new(
                            config.bind_socket(udp, socket.access_control.clone())?,
                        ))
                    }
                };
                match &listener {
                    Listener::Tcp(listener, _, _) => {
                        let bound = listener.local_addr()?;
                        local_addrs.push(bound);
                        tcp_addrs.push(bound);
                    }
                    Listener::Udp(socket) => {
                        let bound = socket.local_addr()?;
                        local_addrs.push(bound);
                        udp_addrs.push(bound);
                    }
                    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                    Listener::Quic(listener) => {
                        let bound = listener.local_addr()?;
                        local_addrs.push(bound);
                        udp_addrs.push(bound);
                    }
                    #[cfg(unix)]
                    Listener::Unix(_) => unreachable!("TCP/UDP socket loop never builds Unix listener"),
                }
                listeners.push(BoundListener {
                    listener,
                    service: service.clone(),
                    access_control: socket.access_control,
                    local_ingress: None,
                    resource_budgets: inbound.resource_budgets.clone(),
                    listener_budget: inbound.listener_budget.clone(),
                });
            }
            for hs in &*inbound.host_selections {
                let expanded = run_in_listener_netns(
                    hs.options.netns.as_deref(),
                    #[cfg(target_os = "linux")]
                    self.netns_map.as_ref(),
                    || crate::listener_socket::expand_host_selection_addrs(hs),
                )?;
                for (network, addr, acl, opts) in expanded {
                    let netns_spec = opts.netns.as_deref();
                    let listener = match network {
                        Network::Tcp => {
                            let std_l = run_in_listener_netns(
                                netns_spec,
                                #[cfg(target_os = "linux")]
                                self.netns_map.as_ref(),
                                || {
                                    crate::listener_socket::bind_configured_tcp_listener(
                                        addr, &opts, false, 128, None,
                                    )
                                },
                            )?;
                            std_l.set_nonblocking(true)?;
                            Listener::Tcp(
                                TcpListener::from_std(std_l)?,
                                Arc::clone(&inbound.tcp_carrier),
                                Box::new(opts),
                            )
                        }
                        Network::Udp => {
                            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                            if let Some(quic_cfg) = inbound.quic.as_ref() {
                                let udp = run_in_listener_netns(
                                    netns_spec,
                                    #[cfg(target_os = "linux")]
                                    self.netns_map.as_ref(),
                                    || {
                                        crate::listener_socket::bind_configured_udp_listener(
                                            addr, &opts, false, None,
                                        )
                                    },
                                )?;
                                Listener::Quic(Box::new(quic_cfg.bind_socket(udp, acl.clone())?))
                            } else if inbound.has_udp_plain {
                                let udp = run_in_listener_netns(
                                    netns_spec,
                                    #[cfg(target_os = "linux")]
                                    self.netns_map.as_ref(),
                                    || {
                                        crate::listener_socket::bind_configured_udp_listener(
                                            addr, &opts, false, None,
                                        )
                                    },
                                )?;
                                udp.set_nonblocking(true)?;
                                Listener::Udp(Arc::new(UdpSocket::from_std(udp)?))
                            } else {
                                continue;
                            }
                            #[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
                            {
                                let _ = &inbound.has_udp_plain;
                                let udp = run_in_listener_netns(
                                    netns_spec,
                                    #[cfg(target_os = "linux")]
                                    self.netns_map.as_ref(),
                                    || {
                                        crate::listener_socket::bind_configured_udp_listener(
                                            addr, &opts, false, None,
                                        )
                                    },
                                )?;
                                udp.set_nonblocking(true)?;
                                Listener::Udp(Arc::new(UdpSocket::from_std(udp)?))
                            }
                        }
                    };
                    match &listener {
                        Listener::Tcp(l, _, _) => {
                            let bound = l.local_addr()?;
                            local_addrs.push(bound);
                            tcp_addrs.push(bound);
                        }
                        Listener::Udp(u) => {
                            let bound = u.local_addr()?;
                            local_addrs.push(bound);
                            udp_addrs.push(bound);
                        }
                        #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
                        Listener::Quic(q) => {
                            let bound = q.local_addr()?;
                            local_addrs.push(bound);
                            udp_addrs.push(bound);
                        }
                        #[cfg(unix)]
                        Listener::Unix(_) => unreachable!("host selection never builds Unix listener"),
                    }
                    listeners.push(BoundListener {
                        listener,
                        service: service.clone(),
                        access_control: acl,
                        local_ingress: None,
                        resource_budgets: inbound.resource_budgets.clone(),
                        listener_budget: inbound.listener_budget.clone(),
                    });
                }
            }
            #[cfg(unix)]
            for unix_sock in &*inbound.unix_sockets {
                let (std_unix, anchor) = run_in_listener_netns(
                    unix_sock.options().netns.as_deref(),
                    #[cfg(target_os = "linux")]
                    self.netns_map.as_ref(),
                    || {
                        crate::listener_socket::bind_unix_listener_with_acl(
                            unix_sock.path(),
                            unix_sock.mode(),
                            unix_sock.is_abstract(),
                            unix_sock.strict_owner_only(),
                            unix_sock.options().rx_buffer_bytes(),
                            unix_sock.options().tx_buffer_bytes(),
                        )
                    },
                )?;
                std_unix.set_nonblocking(true)?;
                let unix_listener = tokio::net::UnixListener::from_std(std_unix)?;
                unix_endpoints.push((Box::from(unix_sock.path()), unix_sock.is_abstract()));
                listeners.push(BoundListener {
                    listener: Listener::Unix(Box::new(UnixDnsListener {
                        listener: unix_listener,
                        path: Box::from(unix_sock.path()),
                        anchor: anchor.map(Arc::new),
                        carrier: Arc::clone(&inbound.tcp_carrier),
                        options: unix_sock.options().clone(),
                    })),
                    service: service.clone(),
                    access_control: None,
                    local_ingress: None,
                    resource_budgets: inbound.resource_budgets.clone(),
                    listener_budget: inbound.listener_budget.clone(),
                });
            }
            #[cfg(not(unix))]
            let _ = &inbound.unix_sockets;
        }
        drop(io_guard);
        resolver.register_dynamic_local_ingress(&local_addrs);
        let local_ingress = Arc::clone(resolver.local_ingress_registry());
        let listeners: Vec<BoundListener> = listeners
            .into_iter()
            .map(|mut b| {
                b.local_ingress = Some(Arc::clone(&local_ingress));
                b
            })
            .collect();
        let (activate, ready) = oneshot::channel();
        #[cfg(feature = "tun-tcp")]
        let (finished_tx, completion) = oneshot::channel::<()>();
        let accept_stop = crate::policy_types::AcceptStopSignal::new();
        let worker_accept_stop = accept_stop.clone();
        let finished = Arc::new(AtomicBool::new(false));
        let worker_finished = Arc::clone(&finished);
        let worker_stop = stop.clone();
        let worker = thread::Builder::new()
            .name("weneed-dns-ingress".into())
            .spawn(move || {
                struct ExitGuard(Arc<AtomicBool>, crate::policy_types::AcceptStopSignal);
                impl Drop for ExitGuard {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::Release);
                        self.1.mark_stopped();
                    }
                }
                let _exit_guard = ExitGuard(worker_finished, worker_accept_stop.clone());
                #[cfg(feature = "tun-tcp")]
                let _finished = finished_tx;
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        () = worker_stop.cancelled() => return Ok(()),
                        released = ready => if released.is_err() { return Ok(()); },
                    }
                    run_listeners(
                        listeners,
                        &worker_stop,
                        &worker_accept_stop,
                        self.shutdown_timeout,
                    )
                    .await
                })
            })?;
        Ok(DnsIngressOwner {
            stop,
            accept_stop,
            finished,
            worker: Some(worker),
            activate: Some(activate),
            local_addrs,
            tcp_addrs,
            udp_addrs,
            unix_endpoints,
            #[cfg(feature = "tun-tcp")]
            completion,
            #[cfg(target_os = "linux")]
            owned_netns_map: owned_netns_guard
                .as_mut()
                .and_then(DnsNetnsCleanupGuard::take),
        })
    }
}

#[cfg(target_os = "linux")]
struct DnsNetnsCleanupGuard(Option<crate::netns_runtime::LinuxNetnsMap>);

#[cfg(target_os = "linux")]
impl DnsNetnsCleanupGuard {
    fn take(&mut self) -> Option<crate::netns_runtime::LinuxNetnsMap> {
        self.0.take()
    }
}

#[cfg(target_os = "linux")]
impl Drop for DnsNetnsCleanupGuard {
    fn drop(&mut self) {
        if let Some(map) = self.0.take() {
            map.cleanup_all();
        }
    }
}

#[cfg(target_os = "linux")]
fn resolve_listener_netns(
    spec: Option<&str>,
    netns_map: Option<&crate::netns_runtime::LinuxNetnsMap>,
) -> io::Result<Option<Arc<crate::netns_runtime::LinuxNetnsHandle>>> {
    let Some(spec) = spec else {
        return Ok(None);
    };
    if let Some(map) = netns_map {
        let handle = map.resolve(spec).map_err(|err| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS inbound netns '{spec}': {err}"),
            )
        })?;
        return Ok(Some(handle));
    }
    if let Some(scoped) = crate::netns_runtime::current_linux_netns_map() {
        let handle = scoped.resolve(spec).map_err(|err| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS inbound netns '{spec}': {err}"),
            )
        })?;
        return Ok(Some(handle));
    }
    let path = weneed_config_adapter::resolve_linux_netns_path(spec);
    let handle = crate::netns_runtime::LinuxNetnsHandle::existing(&path)?;
    Ok(Some(Arc::new(handle)))
}

fn run_in_listener_netns<T, F>(
    netns_spec: Option<&str>,
    #[cfg(target_os = "linux")] netns_map: Option<&crate::netns_runtime::LinuxNetnsMap>,
    bind: F,
) -> io::Result<T>
where
    T: Send,
    F: FnOnce() -> io::Result<T> + Send,
{
    #[cfg(target_os = "linux")]
    {
        if let Some(handle) = resolve_listener_netns(netns_spec, netns_map)? {
            return handle.run(bind);
        }
        bind()
    }
    #[cfg(not(target_os = "linux"))]
    {
        if netns_spec.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "DNS inbound listen.netns is only supported on Linux",
            ));
        }
        bind()
    }
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[allow(
    clippy::too_many_arguments,
    reason = "QUIC DNS listener preparation forwards policy, timeout, QUIC options, and resource budget handles"
)]
fn prepare_quic_sockets(
    plan: &NativeDnsInboundPlan,
    policy: SocksListenerPolicy,
    query_timeout: Duration,
    index: usize,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    handshake_timeout_override: Option<Duration>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
) -> Result<(Arc<QuicDnsConfig>, Vec<PreparedSocket>), CorePrepareError> {
    let (tls, application) = match plan.transport() {
        NativeDnsInboundTransport::Doq(tls) => (tls, QuicDnsApplication::Doq),
        #[cfg(feature = "transport-xhttp-h3")]
        NativeDnsInboundTransport::Doh3(http) => {
            let Some(tls) = http.tls() else {
                return Err(CorePrepareError::DnsInboundTls {
                    index,
                    error: crate::RawTlsConfigError::TlsConfiguration,
                });
            };
            (tls, QuicDnsApplication::Doh3(Arc::new(http.clone())))
        }
        #[cfg(not(feature = "transport-xhttp-h3"))]
        NativeDnsInboundTransport::Doh3(_) => {
            return Err(CorePrepareError::DnsHttp3FeatureUnavailable);
        }
        _ => {
            return Err(CorePrepareError::DnsInboundTls {
                index,
                error: crate::RawTlsConfigError::TlsConfiguration,
            });
        }
    };
    let config = QuicDnsConfig::prepare_with_quic_and_budgets(
        tls,
        policy,
        query_timeout,
        application,
        quic,
        handshake_timeout_override,
        resource_budgets,
        listener_budget,
    )
    .map_err(|error| CorePrepareError::DnsInboundTls { index, error })?;
    let config = Arc::new(config);
    let sockets = plan
        .udp()
        .iter()
        .map(|socket| PreparedSocket::new(socket, ListenerPlan::Quic(Arc::clone(&config))))
        .collect();
    Ok((config, sockets))
}

#[cfg(not(any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
#[allow(
    clippy::too_many_arguments,
    reason = "Feature-disabled stub mirrors the enabled prepare_quic_sockets signature"
)]
fn prepare_quic_sockets(
    plan: &NativeDnsInboundPlan,
    _policy: SocksListenerPolicy,
    _query_timeout: Duration,
    _index: usize,
    _quic: weneed_config_adapter::NativeQuicGeneralPlan,
    _handshake_timeout_override: Option<Duration>,
    _resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    _listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
) -> Result<((), Vec<PreparedSocket>), CorePrepareError> {
    match plan.transport() {
        NativeDnsInboundTransport::Doh3(_) => Err(CorePrepareError::DnsHttp3FeatureUnavailable),
        _ => Err(CorePrepareError::DnsQuicFeatureUnavailable),
    }
}

pub struct DnsIngressOwner {
    stop: CancellationToken,
    accept_stop: crate::policy_types::AcceptStopSignal,
    finished: Arc<AtomicBool>,
    worker: Option<JoinHandle<io::Result<()>>>,
    activate: Option<oneshot::Sender<()>>,
    local_addrs: Vec<SocketAddr>,
    tcp_addrs: Vec<SocketAddr>,
    udp_addrs: Vec<SocketAddr>,
    unix_endpoints: Vec<(Box<str>, bool)>,
    #[cfg(feature = "tun-tcp")]
    completion: oneshot::Receiver<()>,
    #[cfg(target_os = "linux")]
    owned_netns_map: Option<crate::netns_runtime::LinuxNetnsMap>,
}

impl DnsIngressOwner {
    #[must_use]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    #[must_use]
    pub fn tcp_addrs(&self) -> &[SocketAddr] {
        &self.tcp_addrs
    }

    #[must_use]
    pub fn udp_addrs(&self) -> &[SocketAddr] {
        &self.udp_addrs
    }

    #[must_use]
    pub fn unix_endpoints(&self) -> &[(Box<str>, bool)] {
        &self.unix_endpoints
    }

    /// Returns a handle that closes all TCP and Unix DNS listening sockets while
    /// allowing already-accepted stream DNS sessions to finish draining.
    pub fn stop_accepting_handle(&self) -> impl Fn() + Send + Sync + 'static {
        let signal = self.accept_stop.clone();
        let finished = Arc::clone(&self.finished);
        move || {
            signal.trigger_and_wait(|| finished.load(Ordering::Acquire));
        }
    }

    pub fn activate(&mut self) {
        if let Some(ready) = self.activate.take() {
            let _ = ready.send(());
        }
    }

    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_some_and(JoinHandle::is_finished)
    }

    #[cfg(feature = "tun-tcp")]
    pub async fn wait_finished(&mut self) {
        let _ = (&mut self.completion).await;
    }

    fn join(&mut self) -> io::Result<()> {
        self.stop.cancel();
        let result = match self.worker.take() {
            Some(worker) => worker
                .join()
                .map_err(|_| io::Error::other("DNS listener thread panicked"))?,
            None => Ok(()),
        };
        #[cfg(target_os = "linux")]
        if let Some(map) = self.owned_netns_map.take() {
            map.cleanup_all();
        }
        result
    }

    /// Stops all DNS ingress listeners and waits for the worker thread to exit.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if the listener worker thread panicked or reported an I/O error.
    pub fn shutdown(mut self) -> io::Result<()> {
        self.join()
    }
}

impl Drop for DnsIngressOwner {
    fn drop(&mut self) {
        let _ = self.join();
    }
}

#[cfg(unix)]
struct UnixDnsListener {
    listener: tokio::net::UnixListener,
    path: Box<str>,
    anchor: Option<Arc<UnixAclAnchor>>,
    carrier: Arc<TcpCarrier>,
    options: InboundSocketOptions,
}

enum Listener {
    Tcp(TcpListener, Arc<TcpCarrier>, Box<InboundSocketOptions>),
    #[cfg(unix)]
    Unix(Box<UnixDnsListener>),
    Udp(Arc<UdpSocket>),
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Quic(Box<QuicDnsListener>),
}

struct BoundListener {
    listener: Listener,
    service: TunDns,
    access_control: Option<Arc<InboundAccessControl>>,
    local_ingress: Option<Arc<LocalDnsIngressRegistry>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
}

struct StoppableReleaseGuard {
    remaining: Arc<AtomicUsize>,
    accept_stop: crate::policy_types::AcceptStopSignal,
    released: bool,
}

impl StoppableReleaseGuard {
    fn release(&mut self) {
        if !self.released {
            self.released = true;
            if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.accept_stop.mark_stopped();
            }
        }
    }
}

impl Drop for StoppableReleaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn is_stoppable_listener(listener: &Listener) -> bool {
    matches!(listener, Listener::Tcp(_, _, _)) || {
        #[cfg(unix)]
        {
            matches!(listener, Listener::Unix(_))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

fn spawn_bound_listener(
    tasks: &mut JoinSet<io::Result<()>>,
    bound: BoundListener,
    stop: CancellationToken,
    accept_stop: &crate::policy_types::AcceptStopSignal,
    remaining_stoppable: &Arc<AtomicUsize>,
) {
    let BoundListener {
        listener,
        service,
        access_control,
        local_ingress,
        resource_budgets,
        listener_budget,
    } = bound;
    let accept_cancel = accept_stop.cancel.clone();
    let remaining_stoppable = Arc::clone(remaining_stoppable);
    let accept_signal = accept_stop.clone();
    tasks.spawn(async move {
        match listener {
            Listener::Tcp(socket, carrier, tcp_opts) => {
                let release_guard = StoppableReleaseGuard {
                    remaining: remaining_stoppable,
                    accept_stop: accept_signal,
                    released: false,
                };
                serve_tcp(
                    socket,
                    service,
                    access_control,
                    *tcp_opts,
                    carrier,
                    local_ingress,
                    resource_budgets,
                    listener_budget,
                    &stop,
                    &accept_cancel,
                    release_guard,
                )
                .await
            }
            #[cfg(unix)]
            Listener::Unix(unix_listener) => {
                let release_guard = StoppableReleaseGuard {
                    remaining: remaining_stoppable,
                    accept_stop: accept_signal,
                    released: false,
                };
                let UnixDnsListener {
                    listener,
                    path,
                    anchor,
                    carrier,
                    options,
                } = *unix_listener;
                serve_unix(
                    listener,
                    path,
                    anchor,
                    options,
                    service,
                    carrier,
                    local_ingress,
                    resource_budgets,
                    listener_budget,
                    &stop,
                    &accept_cancel,
                    release_guard,
                )
                .await
            }
            Listener::Udp(socket) => {
                serve_udp(socket, service, access_control, local_ingress, &stop).await
            }
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Listener::Quic(listener) => listener.run(service, &stop).await,
        }
    });
}

async fn run_listeners(
    listeners: Vec<BoundListener>,
    stop: &CancellationToken,
    accept_stop: &crate::policy_types::AcceptStopSignal,
    drain_timeout: Duration,
) -> io::Result<()> {
    let stoppable_count = listeners
        .iter()
        .filter(|entry| is_stoppable_listener(&entry.listener))
        .count();
    if stoppable_count == 0 {
        accept_stop.mark_stopped();
    }
    let remaining_stoppable = Arc::new(AtomicUsize::new(stoppable_count));
    let mut tasks = JoinSet::new();
    let closing = CancellationToken::new();
    for bound in listeners {
        spawn_bound_listener(
            &mut tasks,
            bound,
            closing.clone(),
            accept_stop,
            &remaining_stoppable,
        );
    }
    let result = tokio::select! {
        biased;
        () = stop.cancelled() => Ok(()),
        completed = tasks.join_next() => match completed {
            Some(Ok(Err(error))) => Err(error),
            _ => Err(io::Error::other("DNS listener stopped unexpectedly")),
        },
    };
    closing.cancel();
    let drain = async {
        let mut result = Ok(());
        while let Some(joined) = tasks.join_next().await {
            let joined = joined
                .map_err(|_| io::Error::other("DNS listener task panicked"))
                .and_then(|result| result);
            result = result.and(joined);
        }
        result
    };
    if let Ok(cleanup) = tokio::time::timeout(drain_timeout, drain).await {
        result.and(cleanup)
    } else {
        tasks.shutdown().await;
        result.and(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS listeners did not drain",
        )))
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "TCP DNS accept loop requires listener, ACL, socket options, carrier, loop registry, and budget handles"
)]
async fn serve_tcp(
    listener: TcpListener,
    service: TunDns,
    acl: Option<Arc<InboundAccessControl>>,
    tcp_opts: InboundSocketOptions,
    carrier: Arc<TcpCarrier>,
    local_ingress: Option<Arc<LocalDnsIngressRegistry>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    stop: &CancellationToken,
    accept_stop: &CancellationToken,
    mut release_guard: StoppableReleaseGuard,
) -> io::Result<()> {
    let listener_local = listener.local_addr()?;
    let mut listener = Some(listener);
    let limit = service.max_tcp_connections();
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = accept_stop.cancelled(), if listener.is_some() => {
                drop(listener.take());
                release_guard.release();
            }
            result = sessions.join_next(), if !sessions.is_empty() => {
                if result.is_some_and(|result| result.is_err()) {
                    return Err(io::Error::other("DNS TCP session panicked"));
                }
            }
            accepted = async {
                match listener.as_ref() {
                    Some(l) => l.accept().await,
                    None => std::future::pending().await,
                }
            }, if listener.is_some() && sessions.len() < limit => {
                let (mut stream, source) = match accepted {
                    Ok(connection) => connection,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => continue,
                    Err(error) => return Err(error),
                };
                if acl.as_ref().is_some_and(|acl| !acl.allows(source.ip())) { continue; }
                crate::listener_socket::apply_accepted_tcp_options(&stream, &tcp_opts);
                let outer_permit = match (&resource_budgets, &listener_budget) {
                    (Some(budgets), Some(lb)) => {
                        let Some(permit) = budgets.admit_outer_inbound(lb, Some(source.ip())) else {
                            continue;
                        };
                        Some(permit)
                    }
                    _ => None,
                };
                let target_dst = stream.local_addr().unwrap_or(listener_local);
                let accept_proxy = tcp_opts.accept_proxy_protocol;
                let service = service.clone();
                let stop = stop.clone();
                let carrier = Arc::clone(&carrier);
                let local_ingress = local_ingress.clone();
                sessions.spawn(async move {
                    let _outer_permit = outer_permit;
                    let mut endpoint = InboundEndpointContext::direct_tcp(target_dst, source);
                    if accept_proxy {
                        let deadline = Instant::now() + carrier.handshake_timeout();
                        let Ok(hdr) = read_proxy_protocol_header(&mut stream, deadline, &stop).await else {
                            return;
                        };
                        endpoint = endpoint.with_proxy_header(hdr);
                    }
                    Box::pin(serve_stream_with_carrier(
                        stream,
                        endpoint,
                        service,
                        &carrier,
                        local_ingress,
                        &stop,
                    ))
                    .await;
                });
            }
        }
    }
    sessions.shutdown().await;
    Ok(())
}

#[cfg(unix)]
struct UnixDnsSessionSpawn {
    stream: tokio::net::UnixStream,
    socket_local: SocketAddr,
    verified_fs: bool,
    unix_acl: Option<Arc<UnixAclAnchor>>,
    unix_acl_path: Option<std::path::PathBuf>,
    accept_proxy: bool,
    outer_permit: Option<crate::connection_budget::InboundSessionPermit>,
    service: TunDns,
    carrier: Arc<TcpCarrier>,
    local_ingress: Option<Arc<LocalDnsIngressRegistry>>,
    stop: CancellationToken,
}

#[cfg(unix)]
fn spawn_unix_dns_session(sessions: &mut JoinSet<()>, args: UnixDnsSessionSpawn) {
    let UnixDnsSessionSpawn {
        mut stream,
        socket_local,
        verified_fs,
        unix_acl,
        unix_acl_path,
        accept_proxy,
        outer_permit,
        service,
        carrier,
        local_ingress,
        stop,
    } = args;
    sessions.spawn(async move {
        let _outer_permit = outer_permit;
        let mut endpoint = InboundEndpointContext::unix_local(socket_local, verified_fs);
        if let (Some(acl), Some(acl_path)) = (unix_acl, unix_acl_path) {
            endpoint = endpoint.with_unix_live_acl(acl, acl_path);
        }
        if accept_proxy {
            let deadline = Instant::now() + carrier.handshake_timeout();
            let Ok(hdr) = read_proxy_protocol_header(&mut stream, deadline, &stop).await else {
                return;
            };
            endpoint = endpoint.with_proxy_header(hdr);
        }
        Box::pin(serve_stream_with_carrier(
            stream,
            endpoint,
            service,
            &carrier,
            local_ingress,
            &stop,
        ))
        .await;
    });
}

#[cfg(unix)]
#[allow(
    clippy::too_many_arguments,
    reason = "Unix DNS accept loop requires listener, ACL anchor, socket options, carrier, loop registry, and budget handles"
)]
async fn serve_unix(
    listener: tokio::net::UnixListener,
    path: Box<str>,
    mut anchor: Option<Arc<UnixAclAnchor>>,
    unix_opts: InboundSocketOptions,
    service: TunDns,
    carrier: Arc<TcpCarrier>,
    local_ingress: Option<Arc<LocalDnsIngressRegistry>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    stop: &CancellationToken,
    accept_stop: &CancellationToken,
    mut release_guard: StoppableReleaseGuard,
) -> io::Result<()> {
    let mut listener = Some(listener);
    let limit = service.max_tcp_connections();
    let mut sessions = JoinSet::new();
    let socket_local = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut result = Ok(());
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            () = accept_stop.cancelled(), if listener.is_some() => {
                drop(listener.take());
                if let Some(a) = anchor.take() {
                    a.cleanup_owned(Path::new(&*path));
                }
                release_guard.release();
            }
            joined = sessions.join_next(), if !sessions.is_empty() => {
                if joined.is_some_and(|res| res.is_err()) {
                    result = Err(io::Error::other("DNS Unix session panicked"));
                    break;
                }
            }
            accepted = async {
                match listener.as_ref() {
                    Some(l) => l.accept().await,
                    None => std::future::pending().await,
                }
            }, if listener.is_some() && sessions.len() < limit => {
                let (stream, _) = match accepted {
                    Ok(conn) => conn,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => continue,
                    Err(error) => {
                        result = Err(error);
                        break;
                    }
                };
                let verified_fs = anchor
                    .as_ref()
                    .is_some_and(|a| a.verify_runtime(Path::new(&*path)));
                if anchor.is_some() && !verified_fs {
                    result = Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "DNS Unix socket ACL runtime verification failed",
                    ));
                    break;
                }
                if unix_opts.accept_proxy_protocol
                    && !unix_opts.allow_untrusted_proxy_protocol
                    && !verified_fs
                {
                    continue;
                }
                let outer_permit = match (&resource_budgets, &listener_budget) {
                    (Some(budgets), Some(lb)) => {
                        let Some(permit) = budgets.admit_outer_inbound(lb, None) else {
                            continue;
                        };
                        Some(permit)
                    }
                    _ => None,
                };
                let unix_acl = verified_fs
                    .then(|| anchor.as_ref().map(Arc::clone))
                    .flatten();
                let unix_acl_path =
                    unix_acl.is_some().then(|| std::path::PathBuf::from(&*path));
                spawn_unix_dns_session(
                    &mut sessions,
                    UnixDnsSessionSpawn {
                        stream,
                        socket_local,
                        verified_fs,
                        unix_acl,
                        unix_acl_path,
                        accept_proxy: unix_opts.accept_proxy_protocol,
                        outer_permit,
                        service: service.clone(),
                        carrier: Arc::clone(&carrier),
                        local_ingress: local_ingress.clone(),
                        stop: stop.clone(),
                    },
                );
            }
        }
    }
    sessions.shutdown().await;
    if let Some(a) = anchor.as_ref() {
        a.cleanup_owned(Path::new(&*path));
    }
    result
}

async fn serve_stream_with_carrier<IO>(
    stream: IO,
    endpoint: InboundEndpointContext,
    service: TunDns,
    carrier: &TcpCarrier,
    local_ingress: Option<Arc<LocalDnsIngressRegistry>>,
    stop: &CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let port = endpoint.socket_local().port();
    let source = endpoint.verified_client();
    let target_dst = endpoint.route_local();
    match carrier {
        TcpCarrier::Plain { .. } => {
            if let Ok(Some(mut prefixed)) = check_stream_inbound_loop(
                stream,
                source,
                target_dst,
                local_ingress.as_deref(),
                stop,
            )
            .await
            {
                let _ = service
                    .serve_tcp_with_source_and_rewrite(
                        source,
                        Some(port),
                        &mut prefixed,
                        stop,
                        None,
                        endpoint.is_source_rewritten(),
                    )
                    .await;
            }
        }
        TcpCarrier::Dot { tls, establishment } => {
            serve_dot(
                tls,
                establishment,
                stream,
                endpoint,
                service,
                local_ingress,
                stop,
            )
            .await;
        }
        TcpCarrier::Doh {
            tls,
            plan,
            establishment,
            active,
        } => {
            let Ok(_connection) = active.try_acquire() else {
                return;
            };
            let doh = DohConnection {
                service,
                plan: Arc::clone(plan),
                peer: source.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0))),
                provenance: endpoint.provenance,
                port,
                network: Network::Tcp,
                request_timeout: establishment.timeout,
                stop: stop.clone(),
                certificate: crate::tls_client_auth::ClientCertificateAdmission::default(),
                #[cfg(unix)]
                unix_live_acl: endpoint.unix_live_acl.clone(),
            };
            serve_doh(doh, stream, tls.as_ref(), &endpoint, establishment).await;
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "DoT handler coordinates server TLS config, admission semaphore, stream, endpoint context, and loop registry"
)]
async fn serve_dot<IO>(
    config: &PreparedServerTls,
    establishment: &TcpEstablishment,
    stream: IO,
    endpoint: InboundEndpointContext,
    service: TunDns,
    local_ingress: Option<Arc<LocalDnsIngressRegistry>>,
    stop: &CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let Ok(permit) = establishment.pending.try_acquire() else {
        return;
    };
    let Some(tls) = accept_tls(config, establishment.timeout, stream, &endpoint, stop).await
    else {
        return;
    };
    if !matches!(tls.negotiated_server_alpn(), None | Some(b"dot")) {
        return;
    }
    let Ok(admission) = config.client_admission(tls.peer_certificates()) else {
        return;
    };
    drop(permit);
    let source = endpoint.verified_client();
    let target_dst = endpoint.route_local();
    let port = endpoint.socket_local().port();
    let Ok(Some(mut prefixed)) = check_stream_inbound_loop(
        tls,
        source,
        target_dst,
        local_ingress.as_deref(),
        stop,
    )
    .await
    else {
        return;
    };
    if service
        .serve_tcp_with_source_and_rewrite(
            source,
            Some(port),
            &mut prefixed,
            stop,
            Some(&admission),
            endpoint.is_source_rewritten(),
        )
        .await
        .is_ok()
    {
        tokio::select! {
            biased;
            () = stop.cancelled() => {},
            _ = tokio::time::timeout(establishment.timeout, prefixed.io.shutdown()) => {},
        }
    }
}

async fn check_stream_inbound_loop<IO>(
    mut stream: IO,
    source: Option<SocketAddr>,
    target_dst: SocketAddr,
    local_ingress: Option<&LocalDnsIngressRegistry>,
    stop: &CancellationToken,
) -> io::Result<Option<PrefixedIo<IO>>>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let (Some(reg), Some(src)) = (local_ingress, source) else {
        return Ok(Some(PrefixedIo {
            io: stream,
            prefix: Bytes::new(),
        }));
    };
    let mut len_buf = [0_u8; 2];
    let read_len = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(None),
        res = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf)) => res,
    };
    let Ok(Ok(_)) = read_len else {
        return Ok(None);
    };
    let msg_len = usize::from(u16::from_be_bytes(len_buf));
    if msg_len > MAX_MESSAGE {
        let mut prefix = Vec::with_capacity(2);
        prefix.extend_from_slice(&len_buf);
        return Ok(Some(PrefixedIo {
            io: stream,
            prefix: Bytes::from(prefix),
        }));
    }
    let mut msg = vec![0_u8; msg_len];
    let read_body = tokio::select! {
        biased;
        () = stop.cancelled() => return Ok(None),
        res = tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut msg)) => res,
    };
    let Ok(Ok(_)) = read_body else {
        return Ok(None);
    };
    if let Some(qname) = extract_dns_wire_qname(&msg)
        && reg.detect_inbound_loop(&qname, false, src, target_dst)
        && let Some(servfail) = build_dns_servfail_reply(&msg)
        && let Ok(len16) = u16::try_from(servfail.len())
    {
        let _ = stream.write_all(&len16.to_be_bytes()).await;
        let _ = stream.write_all(&servfail).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
        return Ok(None);
    }
    let mut prefix = Vec::with_capacity(2 + msg.len());
    prefix.extend_from_slice(&len_buf);
    prefix.extend_from_slice(&msg);
    Ok(Some(PrefixedIo {
        io: stream,
        prefix: Bytes::from(prefix),
    }))
}

async fn accept_tls<IO>(
    config: &PreparedServerTls,
    timeout: Duration,
    stream: IO,
    endpoint_ctx: &InboundEndpointContext,
    stop: &CancellationToken,
) -> Option<RustlsAsyncStream<ServerConnection, IO>>
where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let local_addr = Some(endpoint_ctx.socket_local());
    let local_ip = Some(endpoint_ctx.socket_local().ip().to_canonical());
    let peer_ip = endpoint_ctx.verified_client_ip();
    let endpoint = config.endpoint();
    tokio::select! {
        biased;
        () = stop.cancelled() => None,
        result = tokio::time::timeout(
            timeout,
            crate::raw_tls_config::accept_server_tls_async(
                stream,
                &endpoint,
                peer_ip,
                local_ip,
                local_addr,
            ),
        ) => {
            match result {
                Ok(Ok(crate::raw_tls_config::AcceptServerTlsOutcome::Established(tls))) => Some(tls),
                _ => None,
            }
        }
    }
}

async fn serve_doh<IO>(
    mut doh: DohConnection,
    stream: IO,
    tls: Option<&PreparedServerTls>,
    endpoint: &InboundEndpointContext,
    establishment: &TcpEstablishment,
) where
    IO: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let Ok(permit) = establishment.pending.try_acquire() else {
        return;
    };
    if let Some(config) = tls {
        let Some(stream) =
            accept_tls(config, establishment.timeout, stream, endpoint, &doh.stop).await
        else {
            return;
        };
        let Ok(admission) = config.client_admission(stream.peer_certificates()) else {
            return;
        };
        doh.certificate = admission;
        drop(permit);
        match stream.negotiated_server_alpn() {
            Some(b"h2") => doh.h2(stream).await,
            Some(b"http/1.1") => doh.h1(stream).await,
            _ => {}
        }
    } else {
        let detected = tokio::select! {
            biased;
            () = doh.stop.cancelled() => return,
            result = tokio::time::timeout(establishment.timeout, detect_h2(stream)) => result,
        };
        drop(permit);
        match detected {
            Ok(Ok((true, io))) => doh.h2(io).await,
            Ok(Ok((false, io))) => doh.h1(io).await,
            _ => {}
        }
    }
}

async fn serve_udp(
    socket: Arc<UdpSocket>,
    service: TunDns,
    acl: Option<Arc<InboundAccessControl>>,
    local_ingress: Option<Arc<LocalDnsIngressRegistry>>,
    stop: &CancellationToken,
) -> io::Result<()> {
    let local_addr = socket.local_addr()?;
    let port = local_addr.port();
    let target_dst = SocketAddr::new(local_addr.ip(), port);
    let limit = service.max_requests();
    let mut requests = JoinSet::new();
    let mut buffer = [0; MAX_MESSAGE + 1];
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            result = requests.join_next(), if !requests.is_empty() => {
                if result.is_some_and(|result| result.is_err()) {
                    return Err(io::Error::other("DNS UDP request panicked"));
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let (length, source) = match received {
                    Ok(datagram) => datagram,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionRefused)
                        || cfg!(windows) && error.raw_os_error() == Some(10040) => continue,
                    Err(error) => return Err(error),
                };
                if requests.len() >= limit || acl.as_ref().is_some_and(|acl| !acl.allows(source.ip())) {
                    continue;
                }
                let Some(slice) = buffer.get(..length) else {
                    continue;
                };
                let bytes = slice.to_vec();
                let service = service.clone();
                let socket = Arc::clone(&socket);
                let stop = stop.clone();
                let local_ingress = local_ingress.clone();
                requests.spawn(async move {
                    if let Some(ref reg) = local_ingress
                        && let Some(qname) = extract_dns_wire_qname(&bytes)
                        && reg.detect_inbound_loop(&qname, true, source, target_dst)
                    {
                        if let Some(servfail) = build_dns_servfail_reply(&bytes) {
                            let _ = socket.send_to(&servfail, source).await;
                        }
                        return;
                    }
                    service.answer_socket(source, port, &bytes, &socket, &stop).await;
                });
            }
        }
    }
    requests.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod dns_inbound_policy_tests {
    use super::*;
    use crate::config_driven_dns::{
        prepare_dns_plan_with_remote_and_quic_limits, spawn_configured_network_with_platform,
    };
    use crate::proxy_protocol::ParsedProxyHeader;
    use crate::{SocksHandshakePolicy, SocksSessionPolicy};
    use base64ct::{Base64, Encoding as _};
    use rustls::pki_types::{IpAddr as RustlsIpAddr, ServerName};
    use std::net::{IpAddr, Ipv4Addr};
    use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};

    fn test_listener_policy() -> SocksListenerPolicy {
        let handshake =
            SocksHandshakePolicy::new(Duration::from_secs(5), Duration::from_millis(25))
                .expect("valid handshake policy");
        let session =
            SocksSessionPolicy::new(handshake, Duration::from_secs(5), Duration::from_millis(25))
                .expect("valid session policy");
        SocksListenerPolicy::new(16, 32, Duration::from_millis(25), Duration::from_secs(2), session)
            .expect("valid listener policy")
    }

    fn der_to_pem(label: &str, der: &[u8]) -> String {
        use std::fmt::Write as _;

        let b64 = Base64::encode_string(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
            out.push('\n');
        }
        let _ = writeln!(out, "-----END {label}-----");
        out
    }

    fn make_ip_san_cert(ip: IpAddr, cn: &str) -> (String, String, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.subject_alt_names = vec![rcgen::SanType::IpAddress(ip)];
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let der = cert.der().to_vec();
        let cert_pem = der_to_pem("CERTIFICATE", &der);
        let key_pem = der_to_pem("PRIVATE KEY", &key_pair.serialize_der());
        (cert_pem, key_pem, der)
    }

    fn build_two_ip_san_server_tls(
        first_cert_pem: &str,
        first_key_pem: &str,
        second_cert_pem: &str,
        second_key_pem: &str,
    ) -> PreparedServerTls {
        let cfg_json = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "dns": {
                "resolvers": [{ "tag": "local", "type": "hosts", "settings": { "entries": { "g04.test": "192.0.2.4" } } }],
                "final": "local"
            },
            "inbound": [{
                "tag": "dot-g04",
                "protocol": "dns",
                "listen": { "address": "127.0.0.1", "port": 18853 },
                "settings": { "mode": "dot" },
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [
                            { "cert": first_cert_pem, "key": first_key_pem },
                            { "cert": second_cert_pem, "key": second_key_pem }
                        ]
                    }
                }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
        .to_string();
        let cfg =
            parse_native_config_json_for_platform(&cfg_json, None, TunHostPlatform::Linux).unwrap();
        let NativeDnsInboundTransport::Dot(dot_plan) = cfg.dns_inbounds()[0].transport() else {
            panic!("expected DoT inbound transport");
        };
        crate::raw_tls_config::prepared_server_with_admission(dot_plan).unwrap()
    }

    async fn handshake_no_sni_for_ip(
        server_tls: &PreparedServerTls,
        endpoint: InboundEndpointContext,
        verify_ip: IpAddr,
        trusted_root_der: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let stop = CancellationToken::new();
        let server_cfg = server_tls.clone();
        let server_stop = stop.clone();
        let server_task = tokio::spawn(async move {
            Box::pin(accept_tls(
                &server_cfg,
                Duration::from_secs(5),
                server_io,
                &endpoint,
                &server_stop,
            ))
            .await
        });

        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(trusted_root_der))
            .unwrap();
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"dot".to_vec()];
        let server_name = ServerName::IpAddress(RustlsIpAddr::from(verify_ip));
        let client_conn = rustls::ClientConnection::new(Arc::new(client_cfg), server_name).unwrap();
        let mut client_stream = RustlsAsyncStream::new(client_io, client_conn);
        let client_res = client_stream.complete_client_handshake().await;
        let _ = client_stream.shutdown().await;
        stop.cancel();
        let _ = server_task.await;
        match client_res {
            Ok(()) => {
                let leaf = client_stream
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|c| c.as_ref().to_vec())
                    .ok_or_else(|| "missing peer leaf cert".to_owned())?;
                Ok(leaf)
            }
            Err(err) => Err(err.to_string()),
        }
    }

    #[tokio::test]
    async fn dot_ip_san_uses_socket_local_not_proxy_route_local() {
        let real_socket_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let spoofed_proxy_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let (cert_spoof_pem, key_spoof_pem, der_spoof) =
            make_ip_san_cert(spoofed_proxy_ip, "spoofed-proxy-dst");
        let (cert_real_pem, key_real_pem, der_real) =
            make_ip_san_cert(real_socket_ip, "real-socket-local");

        // Put the spoofed cert FIRST as default fallback, so selecting the real socket_local
        // cert proves `accept_tls` actively matched `endpoint_ctx.socket_local().ip()` rather
        // than `route_local().ip()` or falling back to certificate[0].
        let server_tls = build_two_ip_san_server_tls(
            &cert_spoof_pem,
            &key_spoof_pem,
            &cert_real_pem,
            &key_real_pem,
        );

        let endpoint = InboundEndpointContext::direct_tcp(
            SocketAddr::new(real_socket_ip, 853),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001),
        )
        .with_proxy_header(ParsedProxyHeader::Address {
            src: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 51234),
            dst: SocketAddr::new(spoofed_proxy_ip, 853),
        });
        assert_eq!(endpoint.socket_local().ip(), real_socket_ip);
        assert_eq!(endpoint.route_local().ip(), spoofed_proxy_ip);

        // Positive: client connecting without SNI for real socket_local IP (127.0.0.1) receives
        // the real socket_local IP-SAN cert despite PROXY header rewriting route_local.
        let presented = handshake_no_sni_for_ip(
            &server_tls,
            endpoint.clone(),
            real_socket_ip,
            der_real.clone(),
        )
        .await
        .expect("handshake for immutable socket_local IP-SAN must succeed");
        assert_eq!(presented, der_real);

        // Negative: client attempting to authenticate against the PROXY-spoofed route_local IP
        // (198.51.100.77) MUST fail because server refuses to select the spoofed IP-SAN cert.
        let spoof_res =
            handshake_no_sni_for_ip(&server_tls, endpoint, spoofed_proxy_ip, der_spoof).await;
        assert!(
            spoof_res.is_err(),
            "PROXY header route_local must not spoof DoT/DoH TLS IP-SAN selection"
        );
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "end-to-end G-04 test verifies listen.netns fail-closed on regular and hostSelection listeners plus loopback start"
    )]
    fn dns_inbound_listen_netns_fail_closed_and_loopback_ok() {
        let make_resolver = |cfg: &weneed_config_adapter::CoreConfigPlan| {
            let plan = prepare_dns_plan_with_remote_and_quic_limits(
                cfg.dns(),
                cfg.quic(),
                cfg.quic_limits(),
            )
            .unwrap();
            let parts = spawn_configured_network_with_platform(
                &plan,
                crate::PlatformNetwork::default(),
            )
            .unwrap();
            (plan.query_timeout(), parts)
        };

        // Negative 1: explicit listen.netns must fail closed (Unsupported on non-Linux,
        // open failure on Linux) rather than silently binding the default host namespace.
        let netns_cfg_json = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "dns": {
                "resolvers": [{ "tag": "local", "type": "hosts", "settings": { "entries": { "g04.test": "192.0.2.4" } } }],
                "final": "local"
            },
            "inbound": [{
                "tag": "dns-ns",
                "protocol": "dns",
                "listen": { "address": "127.0.0.1", "port": 18053, "netns": "nonexistent-g04-netns" }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
        .to_string();
        let netns_cfg =
            parse_native_config_json_for_platform(&netns_cfg_json, None, TunHostPlatform::Linux)
                .expect("Linux platform config with dns inbound listen.netns should parse");
        assert_eq!(
            netns_cfg.dns_inbounds()[0].tcp()[0].options.netns.as_deref(),
            Some("nonexistent-g04-netns")
        );
        let (timeout, parts) = make_resolver(&netns_cfg);
        let prepared = PreparedDnsIngress::new(
            netns_cfg.dns_inbounds(),
            test_listener_policy(),
            timeout,
        )
        .unwrap();
        let Err(err) = prepared.start(
            &parts.resolver,
            &NetworkAuthority::default(),
            CancellationToken::new(),
        ) else {
            panic!("dns inbound with nonexistent/unsupported listen.netns must fail closed");
        };
        #[cfg(not(target_os = "linux"))]
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        #[cfg(target_os = "linux")]
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::Other
            ),
            "expected Linux netns open failure, got {err:?}"
        );
        drop(parts.owner);

        // Negative 2: hostSelection (CIDR address) with listen.netns must also fail closed before binding.
        let hs_netns_json = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "dns": {
                "resolvers": [{ "tag": "local", "type": "hosts", "settings": { "entries": { "g04.test": "192.0.2.4" } } }],
                "final": "local"
            },
            "inbound": [{
                "tag": "dns-hs-ns",
                "protocol": "dns",
                "listen": {
                    "address": "127.0.0.0/8",
                    "port": 18054,
                    "netns": "nonexistent-g04-hs-netns"
                }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
        .to_string();
        let hs_netns_cfg =
            parse_native_config_json_for_platform(&hs_netns_json, None, TunHostPlatform::Linux)
                .expect("Linux platform config with dns inbound hostSelection netns should parse");
        let (timeout_hs, parts_hs) = make_resolver(&hs_netns_cfg);
        let prepared_hs = PreparedDnsIngress::new(
            hs_netns_cfg.dns_inbounds(),
            test_listener_policy(),
            timeout_hs,
        )
        .unwrap();
        let Err(err_hs) = prepared_hs.start(
            &parts_hs.resolver,
            &NetworkAuthority::default(),
            CancellationToken::new(),
        ) else {
            panic!("dns inbound hostSelection with listen.netns must fail closed");
        };
        #[cfg(not(target_os = "linux"))]
        assert_eq!(err_hs.kind(), io::ErrorKind::Unsupported);
        #[cfg(target_os = "linux")]
        assert!(
            matches!(
                err_hs.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::Other
            ),
            "expected Linux hostSelection netns open failure, got {err_hs:?}"
        );
        drop(parts_hs.owner);

        // Positive: plain loopback DNS inbound without netns starts and binds cleanly.
        let free_port = (22000..=28000)
            .find(|&port| {
                let Ok(tcp) = std::net::TcpListener::bind(("127.0.0.1", port)) else {
                    return false;
                };
                let Ok(udp) = std::net::UdpSocket::bind(("127.0.0.1", port)) else {
                    return false;
                };
                drop((udp, tcp));
                true
            })
            .expect("find free loopback TCP+UDP port");
        let ok_json = serde_json::json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "dns": {
                "resolvers": [{ "tag": "local", "type": "hosts", "settings": { "entries": { "g04.test": "192.0.2.4" } } }],
                "final": "local"
            },
            "inbound": [{
                "tag": "dns-ok",
                "protocol": "dns",
                "listen": { "address": "127.0.0.1", "port": free_port }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": { "final": "direct" }
        })
        .to_string();
        let ok_cfg =
            parse_native_config_json_for_platform(&ok_json, None, TunHostPlatform::Linux).unwrap();
        let (timeout_ok, parts_ok) = make_resolver(&ok_cfg);
        let prepared_ok = PreparedDnsIngress::new(
            ok_cfg.dns_inbounds(),
            test_listener_policy(),
            timeout_ok,
        )
        .unwrap();
        let mut owner = prepared_ok
            .start(
                &parts_ok.resolver,
                &NetworkAuthority::default(),
                CancellationToken::new(),
            )
            .expect("loopback dns inbound without netns should start");
        assert_ne!(owner.local_addrs(), []);
        owner.activate();
        owner.shutdown().expect("dns inbound should shut down cleanly");
        drop(parts_ok.owner);
    }
}
