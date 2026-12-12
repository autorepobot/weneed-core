// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Configuration and start transaction for a Core XHTTP inbound.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::Arc;

use weneed_config_adapter::{
    CoreConfigPlan, InboundHandlerPlan, InboundListenPlan, NativeXhttpPlan, RealityPlan,
    StreamSecurityPlan, XhttpHttpVersion, XhttpMode, XhttpVersions,
};
use weneed_routing_core::{AddressSelector, Resolver};

use super::http_reality::PreparedHttpReality;
use super::{
    CoreVlessServerPrepareError, CoreVlessServerStartError, PreparedVlessServerCore,
    UnscopedServerDialer, VlessServerCoreReport, VlessServerCoreServeFailure,
    VlessServerCoreService, VlessServerEngineKind,
};
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::plain_vless_tcp::VlessTcpService;
use crate::raw_server_async::RawAsyncServeFatal;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::server_network::ServerNetwork;
#[cfg(feature = "transport-xhttp-h3")]
use crate::xhttp_h3_server::inbound;
use crate::xhttp_server::{self, Options, Security};
use crate::{CoreHostPolicy, PlainVlessServerBuildError, PlainVlessServerRunReport};

enum PendingSecurity {
    Plain,
    PlainH2,
    PlainBoth,
    Tls(Arc<rustls::ServerConfig>),
    Reality(Box<PreparedHttpReality>),
}

#[cfg(feature = "transport-xhttp-h3")]
enum H3Preparation {
    OnlyH3(Vec<PreparedH3>),
    Mixed {
        tcp_tls: Arc<rustls::ServerConfig>,
        h3: Vec<PreparedH3>,
    },
    None,
}

#[cfg(feature = "transport-xhttp-h3")]
struct H3ListenersContext<'a> {
    config: &'a CoreConfigPlan,
    inbound: &'a InboundHandlerPlan,
    stream: &'a weneed_config_adapter::StreamPlan,
    plan: &'a weneed_config_adapter::XhttpPlan,
    native_versions: Option<XhttpVersions>,
    local_addr: SocketAddr,
    limits: PlainVlessServerPolicy,
    policy: CoreHostPolicy,
    resource_budgets: Option<&'a Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<&'a Arc<crate::connection_budget::ConnectionBudget>>,
}

#[cfg(feature = "transport-xhttp-h3")]
fn prepare_h3_listeners(
    quic_tls: Option<&weneed_config_adapter::TlsPlan>,
    ctx: &H3ListenersContext<'_>,
) -> Result<H3Preparation, CoreVlessServerPrepareError> {
    let Some(tls) = quic_tls else {
        return Ok(H3Preparation::None);
    };
    let shared = prepare_tls(tls)?;
    let mixed = ctx
        .native_versions
        .and_then(XhttpVersions::tcp_versions)
        .is_some();
    let mut h3 = Vec::new();
    if !mixed {
        h3.push(PreparedH3::new_with_limits(PreparedH3Inputs {
            address: ctx.local_addr,
            tls: &shared,
            plan: ctx.plan,
            limits: ctx.limits,
            policy: ctx.policy,
            access_control: ctx.inbound.access_control(),
            mixed: false,
            quic: ctx.config.quic(),
            quic_limits: ctx.config.quic_limits(),
            resource_budgets: ctx.resource_budgets,
            listener_budget: ctx.listener_budget.cloned(),
            trusted_proxies: ctx.stream.trusted_proxies().cloned(),
        })?);
    }
    for listener in ctx.inbound.additional_udp_listeners() {
        h3.push(PreparedH3::new_with_limits(PreparedH3Inputs {
            address: listener.address,
            tls: &shared,
            plan: ctx.plan,
            limits: ctx.limits,
            policy: ctx.policy,
            access_control: listener.access_control.as_ref(),
            mixed,
            quic: ctx.config.quic(),
            quic_limits: ctx.config.quic_limits(),
            resource_budgets: ctx.resource_budgets,
            listener_budget: ctx.listener_budget.cloned(),
            trusted_proxies: ctx.stream.trusted_proxies().cloned(),
        })?);
    }
    if !mixed {
        return Ok(H3Preparation::OnlyH3(h3));
    }
    let mut tcp = Arc::unwrap_or_clone(shared);
    tcp.alpn_protocols.retain(|alpn| alpn != b"h3");
    Ok(H3Preparation::Mixed {
        tcp_tls: Arc::new(tcp),
        h3,
    })
}

struct XhttpStartPlan<R, S> {
    local_addr: SocketAddr,
    extra_tcp: Vec<(SocketAddr, Option<Arc<weneed_config_adapter::InboundAccessControl>>)>,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    security: PendingSecurity,
    network: Arc<ServerNetwork>,
    options: Options,
    service: Arc<VlessTcpService<R, UnscopedServerDialer, S>>,
    engine: VlessServerEngineKind,
    #[cfg(feature = "transport-xhttp-h3")]
    h3: Vec<PreparedH3>,
}

impl<R, S> XhttpStartPlan<R, S>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    fn start(
        self,
        parent: &weneed_reality_server_flight::CancellationToken,
    ) -> Result<VlessServerCoreService, CoreVlessServerStartError> {
        let mut listeners = Vec::with_capacity(1 + self.extra_tcp.len());
        for (address, access_control) in self.extra_tcp {
            let socket = TcpListener::bind(address).map_err(CoreVlessServerStartError::XhttpBind)?;
            listeners.push(
                crate::tcp_inbound::TcpInboundListener::new(socket, access_control)
                    .with_budgets(self.resource_budgets.clone(), self.listener_budget.clone()),
            );
        }
        let bind =
            || TcpListener::bind(self.local_addr).map_err(CoreVlessServerStartError::XhttpBind);
        let (listener, security) = match self.security {
            PendingSecurity::Plain => (bind()?, Security::Plain),
            PendingSecurity::PlainH2 => (bind()?, Security::PlainH2),
            PendingSecurity::PlainBoth => (bind()?, Security::PlainBoth),
            PendingSecurity::Tls(tls) => (bind()?, Security::Tls(tls)),
            PendingSecurity::Reality(reality) => {
                let (listener, runtime, target_endpoint) =
                    reality.bind(self.local_addr, &self.network, parent)?;
                (
                    listener,
                    Security::Reality {
                        runtime,
                        network: self.network,
                        target_endpoint,
                    },
                )
            }
        };
        #[cfg(feature = "transport-xhttp-h3")]
        let options = self
            .options
            .with_h3(self.h3.into_iter().map(PreparedH3::bind).collect::<Result<Vec<_>, _>>()?);
        #[cfg(not(feature = "transport-xhttp-h3"))]
        let options = self.options;
        if parent.is_cancelled() {
            return Err(CoreVlessServerStartError::Cancelled);
        }
        let address = listener
            .local_addr()
            .map_err(CoreVlessServerStartError::LocalAddress)?;
        listeners.insert(
            0,
            crate::tcp_inbound::TcpInboundListener::new(listener, self.access_control)
                .with_budgets(self.resource_budgets, self.listener_budget),
        );
        let parents = options.parent_limits();
        let observer = RawServerAsyncObserver::new(
            parents.max_active_connections(),
            parents.max_pending_handshakes(),
        );
        let serving = observer.clone();
        let engine = self.engine;
        let service = self.service;
        VlessServerCoreService::spawn_async(engine, address, parent, observer, move |stop| {
            #[cfg(feature = "transport-xhttp-h3")]
            let mut transport = None;
            let result = xhttp_server::serve(
                listeners,
                service,
                security,
                options,
                stop,
                &serving,
                #[cfg(feature = "transport-xhttp-h3")]
                &mut transport,
            );
            let sessions = PlainVlessServerRunReport::from_async_observer(&serving);
            let report = match engine {
                #[cfg(feature = "transport-xhttp-h3")]
                VlessServerEngineKind::XhttpH3 => VlessServerCoreReport::XhttpH3 {
                    sessions,
                    transport,
                    terminal_error: transport_error(&result),
                },
                _ => VlessServerCoreReport::Xhttp(sessions),
            };
            let (kind, error) = match result {
                Ok(()) => return Ok(report),
                Err(RawAsyncServeFatal::Listener(error)) => ("xhttp-listener", error),
                Err(RawAsyncServeFatal::WorkerSpawn(error)) => ("xhttp-worker", error),
            };
            Err(VlessServerCoreServeFailure {
                report: Box::new(report),
                kind,
                source: Box::new(error),
            })
        })
    }
}

struct XhttpTcpBuildInputs<'a, R, S> {
    inbound: &'a InboundHandlerPlan,
    stream: &'a weneed_config_adapter::StreamPlan,
    plan: &'a weneed_config_adapter::XhttpPlan,
    native_versions: Option<XhttpVersions>,
    local_addr: SocketAddr,
    limits: PlainVlessServerPolicy,
    policy: CoreHostPolicy,
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    network: Arc<ServerNetwork>,
    service: Arc<VlessTcpService<R, UnscopedServerDialer, S>>,
    tcp_tls: Option<Arc<rustls::ServerConfig>>,
    #[cfg(feature = "transport-xhttp-h3")]
    h3: Vec<PreparedH3>,
}

fn build_xhttp_tcp_core<R, S>(
    inputs: XhttpTcpBuildInputs<'_, R, S>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let XhttpTcpBuildInputs {
        inbound,
        stream,
        plan,
        native_versions,
        local_addr,
        limits,
        policy,
        resource_budgets,
        listener_budget,
        network,
        service,
        tcp_tls,
        #[cfg(feature = "transport-xhttp-h3")]
        h3,
    } = inputs;
    let allows_h1 = matches!(plan.mode(), XhttpMode::Auto | XhttpMode::PacketUp)
        || native_versions.is_some_and(|versions| versions.includes(XhttpHttpVersion::H1));
    let tcp_versions = native_versions.and_then(XhttpVersions::tcp_versions);
    let security = if let Some(tls) = tcp_tls {
        PendingSecurity::Tls(tls)
    } else {
        prepare_security(stream.security(), allows_h1, tcp_versions, &network)?
    };
    let options = Options::new(
        plan,
        limits,
        security.default_has_h1(),
        policy.listener().session().establishment_timeout(),
        policy.listener().shutdown_timeout(),
    )
    .map_err(CoreVlessServerPrepareError::Plain)?
    .with_trusted_proxies(stream.trusted_proxies().cloned());
    let access_control = inbound.access_control().cloned();
    let extra_tcp = inbound
        .additional_tcp_listeners()
        .iter()
        .map(|listener| (listener.address, listener.access_control.clone()))
        .collect::<Vec<_>>();
    let engine = VlessServerEngineKind::Xhttp;
    let other_addrs = extra_tcp
        .iter()
        .map(|(address, _)| *address)
        .collect::<Vec<_>>();
    #[cfg(feature = "transport-xhttp-h3")]
    let (engine, other_addrs) = if h3.is_empty() {
        (engine, other_addrs)
    } else {
        let mut addresses = other_addrs;
        addresses.extend(h3.iter().map(|listener| listener.address));
        (VlessServerEngineKind::XhttpH3, addresses)
    };
    let start_plan = XhttpStartPlan {
        local_addr,
        extra_tcp,
        access_control,
        resource_budgets,
        listener_budget,
        security,
        network,
        options,
        service,
        engine,
        #[cfg(feature = "transport-xhttp-h3")]
        h3,
    };
    Ok(PreparedVlessServerCore {
        listener: super::VlessListenerAddr::Tcp(local_addr),
        other_addrs,
        starter: Box::new(move |parent| start_plan.start(&parent)),
    })
}

pub(super) fn prepare<R, S>(
    config: &CoreConfigPlan,
    inbound: &InboundHandlerPlan,
    resolver: R,
    selector: S,
    policy: CoreHostPolicy,
    network: Arc<ServerNetwork>,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let stream = inbound.stream().ok_or(CoreVlessServerPrepareError::Plain(
        "XHTTP stream plan required",
    ))?;
    if stream.address().is_some() || stream.port().is_some() {
        return Err(CoreVlessServerPrepareError::Plain(
            "XHTTP inbound does not accept a stream address/port override",
        ));
    }
    let plan = stream
        .xhttp()
        .ok_or(CoreVlessServerPrepareError::Plain("XHTTP settings required"))?;
    let native_versions = match plan.native() {
        Some(NativeXhttpPlan::Inbound { versions, .. }) => Some(versions),
        _ => None,
    };
    let local_addr = listener_address(inbound)?;
    let (resource_budgets, listener_budget) = network.inbound_listener_budgets();
    let service = Arc::new(
        VlessTcpService::from_plans_with_network(
            inbound,
            config.outbounds(),
            config.routing(),
            resolver,
            UnscopedServerDialer,
            selector,
            Some(Arc::clone(&network)),
        )
        .map_err(|error| {
            CoreVlessServerPrepareError::Plain(
                PlainVlessServerBuildError::Service(error).describe(),
            )
        })?,
    );
    let limits = PlainVlessServerPolicy::new(
        policy.listener().max_active_sessions(),
        policy.listener().max_pending_handshakes(),
        policy.connect_poll_interval(),
    )
    .map_err(CoreVlessServerPrepareError::PlainPolicy)?;
    let quic_tls = match stream.security() {
        StreamSecurityPlan::Tls(tls)
            if native_versions.map_or_else(
                || tls.alpn().iter().any(|alpn| alpn.as_ref() == "h3"),
                |versions| versions.includes(XhttpHttpVersion::H3),
            ) =>
        {
            Some(tls)
        }
        _ => None,
    };
    #[cfg(not(feature = "transport-xhttp-h3"))]
    if quic_tls.is_some() {
        return Err(CoreVlessServerPrepareError::Plain(
            "XHTTP HTTP/3 inbound requires transport-xhttp-h3",
        ));
    }
    #[cfg(not(feature = "transport-xhttp-h3"))]
    let tcp_tls = None;
    #[cfg(feature = "transport-xhttp-h3")]
    let (tcp_tls, h3) = match prepare_h3_listeners(
        quic_tls,
        &H3ListenersContext {
            config,
            inbound,
            stream,
            plan,
            native_versions,
            local_addr,
            limits,
            policy,
            resource_budgets: resource_budgets.as_ref(),
            listener_budget: listener_budget.as_ref(),
        },
    )? {
        H3Preparation::OnlyH3(h3) => return prepare_h3(h3, service, limits),
        H3Preparation::Mixed { tcp_tls, h3 } => (Some(tcp_tls), h3),
        H3Preparation::None => (None, Vec::new()),
    };
    build_xhttp_tcp_core(XhttpTcpBuildInputs {
        inbound,
        stream,
        plan,
        native_versions,
        local_addr,
        limits,
        policy,
        resource_budgets,
        listener_budget,
        network,
        service,
        tcp_tls,
        #[cfg(feature = "transport-xhttp-h3")]
        h3,
    })
}

#[cfg(feature = "transport-xhttp-h3")]
struct PreparedH3Inputs<'a> {
    address: SocketAddr,
    tls: &'a Arc<rustls::ServerConfig>,
    plan: &'a weneed_config_adapter::XhttpPlan,
    limits: PlainVlessServerPolicy,
    policy: CoreHostPolicy,
    access_control: Option<&'a Arc<weneed_config_adapter::InboundAccessControl>>,
    mixed: bool,
    quic: weneed_config_adapter::NativeQuicGeneralPlan,
    quic_limits: weneed_config_adapter::GeneralQuicLimits,
    resource_budgets: Option<&'a Arc<crate::connection_budget::CoreResourceBudgets>>,
    listener_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
    trusted_proxies: Option<Arc<weneed_config_adapter::SourceList>>,
}

#[cfg(feature = "transport-xhttp-h3")]
struct PreparedH3 {
    address: SocketAddr,
    tls: weneed_h3_transport::quinn::ServerConfig,
    raw_rustls: Arc<rustls::ServerConfig>,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    per_ip: Option<Arc<crate::connection_budget::PerIpConnectionBudget>>,
    options: inbound::Options,
}

#[cfg(feature = "transport-xhttp-h3")]
impl PreparedH3 {
    fn new_with_limits(
        inputs: PreparedH3Inputs<'_>,
    ) -> Result<Self, CoreVlessServerPrepareError> {
        let PreparedH3Inputs {
            address,
            tls,
            plan,
            limits,
            policy,
            access_control,
            mixed,
            quic,
            quic_limits,
            resource_budgets,
            listener_budget,
            trusted_proxies,
        } = inputs;
        if !address.is_ipv4() {
            return Err(CoreVlessServerPrepareError::Plain(
                "XHTTP HTTP/3 requires an IPv4 listener",
            ));
        }
        crate::XhttpH2ConnectionService::validate_config(plan)
            .map_err(|_| CoreVlessServerPrepareError::Plain("invalid XHTTP listener settings"))?;
        let mut options = inbound::Options::new(plan, limits, policy.listener())
            .with_quic(quic)
            .with_quic_limits(quic_limits)
            .with_trusted_proxies(trusted_proxies);
        if let (Some(budgets), Some(lb)) = (resource_budgets, listener_budget) {
            options = options.with_resource_budgets(Arc::clone(budgets), lb);
        }
        let h3_rustls = crate::raw_tls_config::clone_server_config_for_h3(tls, mixed, None)
            .map_err(CoreVlessServerPrepareError::TlsConfig)?;
        let mut tls = options.quinn_config((*h3_rustls).clone()).map_err(|_| {
            CoreVlessServerPrepareError::TlsConfig(crate::RawTlsConfigError::TlsConfiguration)
        })?;
        tls.validate_migrated_peer_address(true);
        let control = access_control.cloned();
        let per_ip = resource_budgets.map(|budgets| Arc::clone(&budgets.per_ip));
        let control_for_dyn = control.clone();
        let per_ip_for_dyn = per_ip.clone();
        if control.is_some() || per_ip.is_some() {
            tls.peer_address_policy(move |peer| {
                control.as_ref().is_none_or(|c| c.allows(peer.ip()))
                    && per_ip.as_ref().is_none_or(|b| b.has_room(peer.ip()))
            });
        }
        Ok(Self {
            address,
            tls,
            raw_rustls: h3_rustls,
            access_control: control_for_dyn,
            per_ip: per_ip_for_dyn,
            options,
        })
    }

    fn bind(self) -> Result<inbound::Listener, CoreVlessServerStartError> {
        let socket = std::net::UdpSocket::bind(self.address)
            .map_err(CoreVlessServerStartError::XhttpBind)?;
        Ok(inbound::Listener::new(socket, self.tls, self.options).with_dynamic_tls(
            inbound::H3TlsSource::Raw(self.raw_rustls),
            self.access_control,
            self.per_ip,
        ))
    }
}

#[cfg(feature = "transport-xhttp-h3")]
fn transport_error(result: &Result<(), RawAsyncServeFatal>) -> Option<Box<str>> {
    match result {
        Err(RawAsyncServeFatal::Listener(error) | RawAsyncServeFatal::WorkerSpawn(error)) => {
            Some(error.to_string().into_boxed_str())
        }
        Ok(()) => None,
    }
}

#[cfg(feature = "transport-xhttp-h3")]
fn prepare_h3<R, S>(
    h3: Vec<PreparedH3>,
    service: Arc<VlessTcpService<R, UnscopedServerDialer, S>>,
    limits: PlainVlessServerPolicy,
) -> Result<PreparedVlessServerCore, CoreVlessServerPrepareError>
where
    R: Resolver + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    let Some(first) = h3.first() else {
        return Err(CoreVlessServerPrepareError::Plain(
            "XHTTP HTTP/3 requires at least one listener",
        ));
    };
    let address = first.address;
    let other_addrs = h3.iter().skip(1).map(|listener| listener.address).collect();
    Ok(PreparedVlessServerCore {
        listener: super::VlessListenerAddr::Udp(address),
        other_addrs,
        starter: Box::new(move |parent| {
            if parent.is_cancelled() {
                return Err(CoreVlessServerStartError::Cancelled);
            }
            let listeners = h3.into_iter().map(PreparedH3::bind).collect::<Result<Vec<_>, _>>()?;
            let observer = RawServerAsyncObserver::new(
                limits.max_active_connections(),
                limits.max_pending_handshakes(),
            );
            let serving = observer.clone();
            VlessServerCoreService::spawn_async(
                VlessServerEngineKind::XhttpH3,
                address,
                &parent,
                observer,
                move |stop| {
                    let (result, transport) = inbound::serve(listeners, service, stop, &serving);
                    let report = VlessServerCoreReport::XhttpH3 {
                        sessions: PlainVlessServerRunReport::from_async_observer(&serving),
                        transport,
                        terminal_error: transport_error(&result),
                    };
                    let (kind, error) = match result {
                        Ok(()) => return Ok(report),
                        Err(RawAsyncServeFatal::Listener(error)) => ("xhttp-h3-listener", error),
                        Err(RawAsyncServeFatal::WorkerSpawn(error)) => ("xhttp-h3-worker", error),
                    };
                    Err(VlessServerCoreServeFailure {
                        report: Box::new(report),
                        kind,
                        source: Box::new(error),
                    })
                },
            )
        }),
    })
}

impl PendingSecurity {
    fn default_has_h1(&self) -> bool {
        match self {
            Self::Plain | Self::PlainBoth => true,
            Self::Tls(config) => config.alpn_protocols.iter().any(|alpn| alpn == b"http/1.1"),
            Self::PlainH2 | Self::Reality(_) => false,
        }
    }
}

fn listener_address(
    inbound: &InboundHandlerPlan,
) -> Result<SocketAddr, CoreVlessServerPrepareError> {
    let ip = match inbound.listen() {
        InboundListenPlan::Ip(ip) => *ip,
        InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
        InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    };
    let [port] = inbound.ports() else {
        return Err(CoreVlessServerPrepareError::Plain(
            "XHTTP requires one listener port",
        ));
    };
    if port.from() == 0 || port.from() != port.to() {
        return Err(CoreVlessServerPrepareError::Plain(
            "XHTTP requires one nonzero listener port",
        ));
    }
    Ok(SocketAddr::new(ip, port.from()))
}

fn prepare_security(
    security: &StreamSecurityPlan,
    allows_h1: bool,
    native_versions: Option<XhttpVersions>,
    network: &Arc<ServerNetwork>,
) -> Result<PendingSecurity, CoreVlessServerPrepareError> {
    match security {
        StreamSecurityPlan::None if native_versions == Some(XhttpVersions::H1AndH2) => {
            Ok(PendingSecurity::PlainBoth)
        }
        StreamSecurityPlan::None
            if native_versions == Some(XhttpVersions::Single(XhttpHttpVersion::H2)) =>
        {
            Ok(PendingSecurity::PlainH2)
        }
        StreamSecurityPlan::None if allows_h1 => Ok(PendingSecurity::Plain),
        StreamSecurityPlan::None => Err(CoreVlessServerPrepareError::Plain(
            "XHTTP stream-up and stream-one require HTTP/2",
        )),
        StreamSecurityPlan::Tls(plan) => {
            let tls = prepare_tls(plan)?;
            if native_versions.is_some() {
                return Ok(PendingSecurity::Tls(tls));
            }
            let old_tls = Arc::clone(&tls);
            let mut tls = Arc::unwrap_or_clone(tls);
            if tls.alpn_protocols.is_empty() {
                tls.alpn_protocols.push(b"h2".to_vec());
                if allows_h1 {
                    tls.alpn_protocols.push(b"http/1.1".to_vec());
                }
            } else if !allows_h1 {
                tls.alpn_protocols.retain(|alpn| alpn == b"h2");
                if tls.alpn_protocols.is_empty() {
                    return Err(CoreVlessServerPrepareError::Plain(
                        "XHTTP stream-up and stream-one require h2 ALPN",
                    ));
                }
            }
            let rebound = Arc::new(tls);
            crate::raw_tls_config::rebind_acme_server_config(&old_tls, &rebound);
            Ok(PendingSecurity::Tls(rebound))
        }
        StreamSecurityPlan::Reality(RealityPlan::Server(plan)) => {
            PreparedHttpReality::new(plan, network)
                .map(Box::new)
                .map(PendingSecurity::Reality)
        }
        StreamSecurityPlan::Reality(RealityPlan::Client(_)) => Err(
            CoreVlessServerPrepareError::Reality("XHTTP inbound requires server REALITY settings"),
        ),
    }
}

fn prepare_tls(
    plan: &weneed_config_adapter::TlsPlan,
) -> Result<Arc<rustls::ServerConfig>, CoreVlessServerPrepareError> {
    let server = plan.raw_server().ok_or(CoreVlessServerPrepareError::Plain(
        "XHTTP TLS requires a static server certificate",
    ))?;
    crate::raw_tls_config::prepared_server(server).map_err(CoreVlessServerPrepareError::TlsConfig)
}
