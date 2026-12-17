// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Prepare the shared REALITY listener without binding or resolving until startup.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;

use weneed_config_adapter::{
    InboundHandlerPlan, InboundListenPlan, OutboundHandlerPlan, RealityPlan, RoutingPlan,
    StreamNetwork, StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, DialError, Dialer, DomainName, ResolveError, ResolveQuery, Resolver,
};

use crate::plain_vless_tcp::VlessTcpService;
use crate::server_network::{ServerNetwork, ServerOperationContext};
use crate::inbound_listener::TcpInboundListener;
use crate::{
    RealityServer, RealityServerBuildError, RealityServerExecutionLimits, RealityServerRunReport,
    RealityServerServeError,
};

/// Failure while composing the config-driven Reality VLESS server inbound.
#[derive(Debug)]
pub enum RealityVlessServerBuildError {
    /// Startup was cancelled before target resolution or listener binding.
    StartupCancelled,
    /// The selected inbound is not a VLESS inbound.
    UnsupportedInboundProtocol,
    /// The inbound listener address or port shape is unsupported.
    UnsupportedListenShape,
    /// The inbound stream transport is not raw TCP.
    UnsupportedStreamNetwork,
    /// The inbound has no Reality server security; that shape belongs to the
    /// plaintext server form.
    PlaintextSecurityUsesPlainServerForm,
    /// The inbound stream security is not implemented by this server form.
    UnsupportedStreamSecurity(&'static str),
    /// The inbound stream carries a field this server form cannot honor.
    UnsupportedStreamField(&'static str),
    /// The Reality fallback target could not be resolved with the supplied
    /// resolver.
    TargetResolution(Box<str>),
    /// The application service rejected the validated plans.
    Service(crate::PlainVlessTcpServiceBuildError),
    /// The Reality listener rejected the configuration or the bind failed.
    Server(RealityServerBuildError),
}

impl fmt::Display for RealityVlessServerBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartupCancelled => formatter.write_str("Reality VLESS server startup was cancelled"),
            Self::UnsupportedInboundProtocol => {
                formatter.write_str("Reality VLESS server requires a VLESS inbound")
            }
            Self::UnsupportedListenShape => formatter.write_str(
                "Reality VLESS server requires exactly one explicit non-zero port",
            ),
            Self::UnsupportedStreamNetwork => {
                formatter.write_str("Reality VLESS server requires the raw TCP transport")
            }
            Self::PlaintextSecurityUsesPlainServerForm => formatter.write_str(
                "no Reality security configured; plaintext VLESS belongs to the plaintext server form",
            ),
            Self::UnsupportedStreamSecurity(security) => write!(
                formatter,
                "Reality VLESS server does not implement stream security {security}"
            ),
            Self::UnsupportedStreamField(field) => write!(
                formatter,
                "Reality VLESS server cannot honor streamSettings field {field}"
            ),
            Self::TargetResolution(error) => {
                write!(formatter, "resolving Reality fallback target: {error}")
            }
            Self::Service(error) => error.fmt(formatter),
            Self::Server(error) => error.fmt(formatter),
        }
    }
}

impl RealityVlessServerBuildError {
    /// Static description of this failure for `Copy` error surfaces.
    #[must_use]
    pub fn describe(&self) -> &'static str {
        match self {
            Self::StartupCancelled => "Reality VLESS server startup was cancelled",
            Self::UnsupportedInboundProtocol => "Reality VLESS server requires a VLESS inbound",
            Self::UnsupportedListenShape => {
                "Reality VLESS server requires exactly one explicit non-zero port"
            }
            Self::UnsupportedStreamNetwork => "Reality VLESS server requires the raw TCP transport",
            Self::PlaintextSecurityUsesPlainServerForm => {
                "no Reality security configured; plaintext VLESS belongs to the plaintext server form"
            }
            Self::UnsupportedStreamSecurity(_) => {
                "Reality VLESS server does not implement this stream security"
            }
            Self::UnsupportedStreamField(_) => {
                "Reality VLESS server cannot honor this streamSettings field"
            }
            Self::TargetResolution(_) => "resolving Reality fallback target failed",
            Self::Service(_) => "the application service rejected the validated plans",
            Self::Server(_) => "the Reality listener rejected the configuration or the bind failed",
        }
    }
}

impl Error for RealityVlessServerBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Service(error) => Some(error),
            Self::Server(error) => Some(error),
            _ => None,
        }
    }
}

impl From<crate::PlainVlessTcpServiceBuildError> for RealityVlessServerBuildError {
    fn from(error: crate::PlainVlessTcpServiceBuildError) -> Self {
        Self::Service(error)
    }
}

impl From<RealityServerBuildError> for RealityVlessServerBuildError {
    fn from(error: RealityServerBuildError) -> Self {
        Self::Server(error)
    }
}

/// One bound config-driven Reality VLESS raw TCP server.
pub struct RealityVlessServer<R, D, S> {
    listener: TcpInboundListener,
    runtime: Arc<weneed_reality_server_runtime::RealityServerRuntime>,
    network: Arc<ServerNetwork>,
    public_key: [u8; 32],
    mldsa65_verify_key: Option<Box<[u8]>>,
    service: Arc<VlessTcpService<SharedServerResolver<R>, D, S>>,
    limits: RealityServerExecutionLimits,
}

impl<R, D, S> RealityVlessServer<R, D, S>
where
    R: Resolver + 'static,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Builds and binds the Reality VLESS server from validated plans.
    ///
    /// The inbound must be a VLESS inbound with one explicit non-zero port
    /// and `streamSettings` selecting raw TCP with `security: "reality"`. A
    /// plaintext (or missing) security is rejected with a typed pointer to
    /// the plaintext server form. The Reality fallback target is resolved
    /// once with the supplied resolver before any listener is bound.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, resolution, service,
    /// or Reality listener failure.
    pub fn from_plan(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        limits: RealityServerExecutionLimits,
    ) -> Result<Self, RealityVlessServerBuildError> {
        Self::prepare_plan(
            inbound, outbounds, routing, resolver, dialer, selector, limits,
        )?
        .bind()
    }

    /// Validates the same plans without creating any socket. The returned
    /// value binds the listener exactly once when the owning lifecycle starts.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, target-syntax, or
    /// static service/Reality failure. Resolution and bind wait until start.
    pub fn prepare_plan(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        limits: RealityServerExecutionLimits,
    ) -> Result<PreparedRealityVlessServer<R, D, S>, RealityVlessServerBuildError> {
        Self::prepare_plan_network(
            inbound,
            outbounds,
            routing,
            resolver,
            dialer,
            selector,
            (limits, None),
        )
    }

    /// Validates Reality server plans with a shared [`ServerNetwork`] without binding.
    ///
    /// # Errors
    /// Returns [`RealityVlessServerBuildError`] on invalid listener/stream/Reality config or service build failure.
    pub fn prepare_plan_with_network(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        execution: (RealityServerExecutionLimits, Arc<ServerNetwork>),
    ) -> Result<PreparedRealityVlessServer<R, D, S>, RealityVlessServerBuildError> {
        Self::prepare_plan_network(
            inbound,
            outbounds,
            routing,
            resolver,
            dialer,
            selector,
            (execution.0, Some(execution.1)),
        )
    }

    fn prepare_plan_network(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        execution: (RealityServerExecutionLimits, Option<Arc<ServerNetwork>>),
    ) -> Result<PreparedRealityVlessServer<R, D, S>, RealityVlessServerBuildError> {
        let (limits, network) = execution;
        let Some(vless) = inbound.vless() else {
            return Err(RealityVlessServerBuildError::UnsupportedInboundProtocol);
        };
        let has_vision = vless.default_flow() == Some(weneed_config_adapter::VlessFlow::Vision)
            || vless
                .users()
                .iter()
                .any(|u| u.flow() == weneed_config_adapter::VlessFlow::Vision);
        let ip = match inbound.listen() {
            InboundListenPlan::Ip(ip) => *ip,
            InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
            InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let [port] = inbound.ports() else {
            return Err(RealityVlessServerBuildError::UnsupportedListenShape);
        };
        if port.from() == 0 || port.from() != port.to() {
            return Err(RealityVlessServerBuildError::UnsupportedListenShape);
        }
        let Some(stream) = inbound.stream() else {
            return Err(RealityVlessServerBuildError::PlaintextSecurityUsesPlainServerForm);
        };
        if stream.address().is_some() {
            return Err(RealityVlessServerBuildError::UnsupportedStreamField(
                "address",
            ));
        }
        if stream.port().is_some() {
            return Err(RealityVlessServerBuildError::UnsupportedStreamField("port"));
        }
        if stream.network() != StreamNetwork::Tcp {
            return Err(RealityVlessServerBuildError::UnsupportedStreamNetwork);
        }
        let reality = match stream.security() {
            StreamSecurityPlan::Reality(RealityPlan::Server(plan)) => plan,
            StreamSecurityPlan::None | StreamSecurityPlan::Reality(RealityPlan::Client(_)) => {
                return Err(RealityVlessServerBuildError::PlaintextSecurityUsesPlainServerForm);
            }
            StreamSecurityPlan::Tls(_) => {
                return Err(RealityVlessServerBuildError::UnsupportedStreamSecurity(
                    "tls",
                ));
            }
        };
        let target = PendingRealityTarget::from_plan(reality.target())?;
        let resolver = Arc::new(resolver);
        let service = Arc::new(VlessTcpService::from_plans_with_network(
            inbound,
            outbounds,
            routing,
            SharedServerResolver(Arc::clone(&resolver)),
            dialer,
            selector,
            network.clone(),
        )?);
        let mut server = RealityServer::prepare_inputs(
            reality,
            weneed_reality_server_runtime::RealityServerAlpnProfile::None,
        )?
        .with_vision_flow(has_vision);
        if let Some(network) = network.as_ref() {
            server = server.with_target_connector(network.reality_connector());
        }
        Ok(PreparedRealityVlessServer {
            server,
            target,
            resolver,
            listen_address: SocketAddr::new(ip, port.from()),
            access_control: inbound.access_control().cloned(),
            service,
            limits,
            network,
        })
    }

    /// Returns the local address of the bound listener.
    ///
    /// # Errors
    /// Returns the platform address query error.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.socket.local_addr()
    }

    /// Creates an observer with this listener's active and pending budgets.
    #[must_use]
    pub fn observer(&self) -> crate::raw_server_async_observe::RawServerAsyncObserver {
        crate::raw_server_async_observe::RawServerAsyncObserver::new(
            self.limits.max_active_connections(),
            self.limits.max_concurrent_handshakes(),
        )
    }

    #[must_use]
    pub const fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    #[must_use]
    pub fn mldsa65_verify_key(&self) -> Option<&[u8]> {
        self.mldsa65_verify_key.as_deref()
    }
}

/// Fully validated Reality VLESS server awaiting its single bind.
pub struct PreparedRealityVlessServer<R, D, S> {
    server: weneed_stream_transport::reality_server::PreparedRealityServerInputs,
    target: PendingRealityTarget,
    resolver: Arc<R>,
    listen_address: SocketAddr,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    service: Arc<VlessTcpService<SharedServerResolver<R>, D, S>>,
    limits: RealityServerExecutionLimits,
    network: Option<Arc<ServerNetwork>>,
}

impl<R, D, S> PreparedRealityVlessServer<R, D, S>
where
    R: Resolver + 'static,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Returns the configured listener address validated without binding.
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.listen_address
    }

    /// Binds the validated listener exactly once.
    ///
    /// # Errors
    /// Returns the target resolution or Reality listener bind failure.
    pub fn bind(self) -> Result<RealityVlessServer<R, D, S>, RealityVlessServerBuildError> {
        self.bind_with_cancellation(&CancellationToken::new())
    }

    /// Resolves before binding. The explicitly network-enabled Core form uses
    /// its shared absolute resolution budget and actual startup cancellation;
    /// the standalone compatibility constructor keeps its supplied resolver.
    ///
    /// # Errors
    /// Returns [`RealityVlessServerBuildError`] on startup cancellation, target DNS failure, or listener bind error.
    pub fn bind_with_cancellation(
        self,
        cancellation: &CancellationToken,
    ) -> Result<RealityVlessServer<R, D, S>, RealityVlessServerBuildError> {
        let (resolved_target, startup_context) = self.resolve_before_bind(cancellation)?;
        let mut prepared = self.server.with_resolved_target(resolved_target)?;
        if cancellation.is_cancelled() {
            return Err(RealityVlessServerBuildError::StartupCancelled);
        }
        if let Some(context) = startup_context.as_ref() {
            context
                .check()
                .map_err(|error| map_startup_context_error(&error))?;
        }
        let (public_key, mldsa65_verify_key) = prepared.take_verification_keys();
        let (listener, runtime) = prepared.bind_async(self.listen_address)?;
        if let Some(context) = startup_context.as_ref() {
            context
                .check()
                .map_err(|error| map_startup_context_error(&error))?;
        }
        // Standalone plans have no Core owner. Keep the caller's resolver and
        // the same operation budget as the REALITY flight.
        let network = self.network.unwrap_or_else(|| {
            Arc::new(ServerNetwork::new(
                crate::server_resolution::ServerResolutionBackend::legacy(self.resolver),
                crate::PlatformNetwork::default(),
                weneed_stream_transport::reality_server::REALITY_FLIGHT_DEADLINE,
                self.limits.cancellation_poll(),
            ))
        });
        let (resource_budgets, inbound_budget) = network.inbound_listener_budgets();
        Ok(RealityVlessServer {
            public_key,
            mldsa65_verify_key,
            listener: TcpInboundListener::new(listener, self.access_control)
                .with_budgets(resource_budgets, inbound_budget),
            runtime,
            service: self.service,
            limits: self.limits,
            network,
        })
    }

    fn resolve_before_bind(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<(SocketAddr, Option<ServerOperationContext>), RealityVlessServerBuildError> {
        if cancellation.is_cancelled() {
            return Err(RealityVlessServerBuildError::StartupCancelled);
        }
        let (resolved_target, startup_context) = if let Some(network) = self.network.as_ref() {
            let context = network
                .begin(cancellation)
                .map_err(|error| map_startup_context_error(&error))?;
            let resolved = self
                .target
                .resolve_scoped(&network.scoped_resolver(&context), &context)?;
            (resolved, Some(context))
        } else {
            (self.target.resolve(self.resolver.as_ref())?, None)
        };
        if cancellation.is_cancelled() {
            return Err(RealityVlessServerBuildError::StartupCancelled);
        }
        Ok((resolved_target, startup_context))
    }
}

impl<R, D, S> RealityVlessServer<R, D, S>
where
    R: Resolver + Send + Sync + 'static,
    D: Dialer<Connection = TcpStream> + Send + Sync + 'static,
    S: AddressSelector + Send + Sync + 'static,
{
    /// Runs the bound async Reality VLESS server until `cancellation` triggers.
    ///
    /// # Errors
    /// Returns fatal listener or worker-spawn failures alongside the accumulated report.
    pub fn serve(
        self,
        cancellation: &CancellationToken,
        drain_budget: std::time::Duration,
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
    ) -> Result<RealityServerRunReport, RealityServerServeError> {
        let result = crate::raw_server_async::serve_reality_async(
            self.listener,
            self.service,
            self.runtime,
            self.network,
            self.limits,
            drain_budget,
            cancellation,
            observer,
        );
        let report =
            crate::tls_bridge::reality_server_run_report_from_async_observer(observer);
        match result {
            Ok(()) => Ok(report),
            Err(crate::raw_server_async::RawAsyncServeFatal::Listener(source)) => {
                Err(RealityServerServeError::Listener {
                    source: weneed_reality_server_runtime::RealityListenerError::Io {
                        operation: "serving async Reality listener",
                        source,
                    },
                    report: Box::new(report),
                })
            }
            Err(crate::raw_server_async::RawAsyncServeFatal::WorkerSpawn(source)) => {
                Err(RealityServerServeError::WorkerSpawn {
                    source,
                    report: Box::new(report),
                })
            }
        }
    }
}

fn map_startup_context_error(error: &DialError) -> RealityVlessServerBuildError {
    if error.is_cancelled() {
        RealityVlessServerBuildError::StartupCancelled
    } else {
        RealityVlessServerBuildError::TargetResolution(error.to_string().into_boxed_str())
    }
}

fn map_startup_resolution_error(error: ResolveError) -> RealityVlessServerBuildError {
    match error {
        ResolveError::Cancelled => RealityVlessServerBuildError::StartupCancelled,
        error => RealityVlessServerBuildError::TargetResolution(error.to_string().into_boxed_str()),
    }
}

/// One injected resolver shared by startup target resolution and routing.
struct SharedServerResolver<R>(Arc<R>);

impl<R: Resolver> Resolver for SharedServerResolver<R> {
    fn lookup(
        &self,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup(domain, query)
    }

    fn lookup_named(
        &self,
        resolver: weneed_routing_core::DnsResolverId,
        domain: &DomainName,
        query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_named(resolver, domain, query)
    }

    fn lookup_with_options(
        &self,
        resolver: Option<weneed_routing_core::DnsResolverId>,
        domain: &DomainName,
        query: ResolveQuery,
        options: weneed_routing_core::DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.0.lookup_with_options(resolver, domain, query, options)
    }
}

enum PendingRealityTarget {
    Literal(SocketAddr),
    Domain { name: DomainName, port: u16 },
}

impl PendingRealityTarget {
    fn from_plan(
        target: &weneed_config_adapter::RealityTargetPlan,
    ) -> Result<Self, RealityVlessServerBuildError> {
        let weneed_config_adapter::RealityTargetPlan::Tcp { host, port } = target else {
            return Err(RealityVlessServerBuildError::TargetResolution(
                "Unix REALITY target requires async native runtime".into(),
            ));
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Literal(SocketAddr::new(ip, *port)));
        }
        let name = DomainName::new(host).map_err(|error| {
            RealityVlessServerBuildError::TargetResolution(error.to_string().into())
        })?;
        Ok(Self::Domain { name, port: *port })
    }

    fn resolve<R: Resolver>(
        &self,
        resolver: &R,
    ) -> Result<SocketAddr, RealityVlessServerBuildError> {
        match self {
            Self::Literal(address) => Ok(*address),
            Self::Domain { name, port } => {
                let answers = resolver.lookup(name, ResolveQuery::BOTH).map_err(|error| {
                    RealityVlessServerBuildError::TargetResolution(error.to_string().into())
                })?;
                let ip = answers.first().ok_or_else(|| {
                    RealityVlessServerBuildError::TargetResolution("empty DNS answer".into())
                })?;
                Ok(SocketAddr::new(*ip, *port))
            }
        }
    }

    fn resolve_scoped<R: Resolver>(
        &self,
        resolver: &R,
        context: &ServerOperationContext,
    ) -> Result<SocketAddr, RealityVlessServerBuildError> {
        context
            .check()
            .map_err(|error| map_startup_context_error(&error))?;
        let address = match self {
            Self::Literal(address) => *address,
            Self::Domain { name, port } => {
                // Only the resolver's explicit marker means cancellation;
                // a later token cannot replace its original hard failure.
                let answers = resolver
                    .lookup(name, ResolveQuery::BOTH)
                    .map_err(map_startup_resolution_error)?;
                let ip = answers.first().ok_or_else(|| {
                    RealityVlessServerBuildError::TargetResolution("empty DNS answer".into())
                })?;
                SocketAddr::new(*ip, *port)
            }
        };
        context
            .check()
            .map_err(|error| map_startup_context_error(&error))?;
        Ok(address)
    }
}

#[cfg(test)]
mod startup_resolution_tests {
    use super::*;
    use std::time::{Duration, Instant};

    struct ResolverOutcome {
        cancellation: CancellationToken,
        cancel_on_lookup: bool,
        outcome: Result<Vec<IpAddr>, ResolveError>,
    }
    impl Resolver for ResolverOutcome {
        fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
            if self.cancel_on_lookup {
                self.cancellation.cancel();
            }
            self.outcome.clone()
        }
    }

    fn scoped_resolution(
        outcome: Result<Vec<IpAddr>, ResolveError>,
        cancel_on_lookup: bool,
    ) -> Result<SocketAddr, RealityVlessServerBuildError> {
        let cancellation = CancellationToken::new();
        let context = ServerOperationContext {
            deadline: Instant::now() + Duration::from_secs(1),
            cancellation: cancellation.clone(),
        };
        let resolver = ResolverOutcome {
            cancellation,
            cancel_on_lookup,
            outcome,
        };
        PendingRealityTarget::Domain {
            name: DomainName::new("startup.test").unwrap(),
            port: 443,
        }
        .resolve_scoped(&resolver, &context)
    }

    #[test]
    fn startup_hard_dns_failure_is_not_masked_by_later_cancel() {
        let error =
            scoped_resolution(Err(ResolveError::failed("hard DNS failure")), true).unwrap_err();
        assert!(
            matches!(error, RealityVlessServerBuildError::TargetResolution(message) if message.contains("hard DNS failure"))
        );
        assert!(matches!(
            scoped_resolution(Ok(Vec::new()), true),
            Err(RealityVlessServerBuildError::TargetResolution(_))
        ));
    }

    #[test]
    fn startup_typed_dns_cancel_is_preserved_without_relabeling_error_text() {
        assert!(matches!(
            scoped_resolution(Err(ResolveError::Cancelled), false),
            Err(RealityVlessServerBuildError::StartupCancelled)
        ));
        assert!(matches!(
            scoped_resolution(Err(ResolveError::failed("cancelled by upstream")), false),
            Err(RealityVlessServerBuildError::TargetResolution(_))
        ));
    }

    #[test]
    fn startup_success_after_cancel_cannot_publish_a_listener_target() {
        assert!(matches!(
            scoped_resolution(Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]), true),
            Err(RealityVlessServerBuildError::StartupCancelled)
        ));
    }
}
