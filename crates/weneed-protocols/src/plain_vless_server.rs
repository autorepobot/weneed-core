// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Preparation, binding and reporting for the shared plaintext VLESS listener.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{
    InboundHandlerPlan, InboundListenPlan, OutboundHandlerPlan, RoutingPlan, StreamNetwork,
    StreamSecurityPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::plain_vless_tcp::VlessTcpService;
use crate::inbound_listener::TcpInboundListener;
pub use crate::vless_server_policy::{PlainVlessServerPolicy, PlainVlessServerPolicyError};

/// Execution engine that produced a server run report.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RawServerExecution {
    /// A shared runtime with one task per connection.
    #[default]
    AsyncShared,
}

/// Failure while composing the config-driven plaintext VLESS server listener.
#[derive(Debug)]
pub enum PlainVlessServerBuildError {
    /// The selected inbound is not a VLESS inbound.
    UnsupportedInboundProtocol,
    /// The inbound listener address or port shape is unsupported.
    UnsupportedListenShape,
    /// The inbound stream transport is not raw TCP.
    UnsupportedStreamNetwork,
    /// The inbound stream security is Reality; that form uses the
    /// config-driven Reality server path instead of the plaintext listener.
    RealitySecurityUsesRealityServerForm,
    /// The inbound stream security is not implemented by this server form.
    UnsupportedStreamSecurity(&'static str),
    /// The inbound stream carries a field this server form cannot honor.
    UnsupportedStreamField(&'static str),
    /// The application service rejected the validated plans.
    Service(crate::PlainVlessTcpServiceBuildError),
    /// Binding the configured listener address failed.
    Bind(io::Error),
}

impl fmt::Display for PlainVlessServerBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedInboundProtocol => {
                formatter.write_str("plaintext VLESS server requires a VLESS inbound")
            }
            Self::UnsupportedListenShape => formatter.write_str(
                "plaintext VLESS server requires exactly one explicit non-zero port",
            ),
            Self::UnsupportedStreamNetwork => {
                formatter.write_str("plaintext VLESS server requires the raw TCP transport")
            }
            Self::RealitySecurityUsesRealityServerForm => formatter.write_str(
                "Reality security uses the config-driven Reality server form, not the plaintext listener",
            ),
            Self::UnsupportedStreamSecurity(security) => write!(
                formatter,
                "plaintext VLESS server does not implement stream security {security}"
            ),
            Self::UnsupportedStreamField(field) => write!(
                formatter,
                "plaintext VLESS server cannot honor streamSettings field {field}"
            ),
            Self::Service(error) => error.fmt(formatter),
            Self::Bind(error) => write!(formatter, "binding plaintext VLESS listener: {error}"),
        }
    }
}

impl PlainVlessServerBuildError {
    /// Static description of this failure for `Copy` error surfaces.
    #[must_use]
    pub fn describe(&self) -> &'static str {
        match self {
            Self::UnsupportedInboundProtocol => "plaintext VLESS server requires a VLESS inbound",
            Self::UnsupportedListenShape => {
                "plaintext VLESS server requires exactly one explicit non-zero port"
            }
            Self::UnsupportedStreamNetwork => {
                "plaintext VLESS server requires the raw TCP transport"
            }
            Self::RealitySecurityUsesRealityServerForm => {
                "Reality security uses the config-driven Reality server form, not the plaintext listener"
            }
            Self::UnsupportedStreamSecurity(_) => {
                "plaintext VLESS server does not implement this stream security"
            }
            Self::UnsupportedStreamField(_) => {
                "plaintext VLESS server cannot honor this streamSettings field"
            }
            Self::Service(_) => "the application service rejected the validated plans",
            Self::Bind(_) => "binding plaintext VLESS listener failed",
        }
    }
}

impl Error for PlainVlessServerBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Service(error) => Some(error),
            Self::Bind(error) => Some(error),
            _ => None,
        }
    }
}

impl From<crate::PlainVlessTcpServiceBuildError> for PlainVlessServerBuildError {
    fn from(error: crate::PlainVlessTcpServiceBuildError) -> Self {
        Self::Service(error)
    }
}

/// Bounded summary produced after the server has stopped and joined workers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PlainVlessServerRunReport {
    accepted_connections: usize,
    handshake_failures: usize,
    handshakes_cancelled: usize,
    dispatch_failures: usize,
    sessions_started: usize,
    sessions_completed: usize,
    sessions_blocked: usize,
    sessions_cancelled: usize,
    relay_failures: usize,
    worker_panics: usize,
    peak_active_connections: usize,
    peak_pending_handshakes: usize,
    first_handshake_failure: Option<Box<str>>,
    first_dispatch_failure: Option<Box<str>>,
    first_relay_failure: Option<Box<str>>,
    execution: RawServerExecution,
}

macro_rules! plain_report_getter {
    ($name:ident, $field:ident) => {
        #[must_use]
        pub const fn $name(&self) -> usize {
            self.$field
        }
    };
}

impl PlainVlessServerRunReport {
    plain_report_getter!(accepted_connections, accepted_connections);
    plain_report_getter!(handshake_failures, handshake_failures);
    plain_report_getter!(handshakes_cancelled, handshakes_cancelled);
    plain_report_getter!(dispatch_failures, dispatch_failures);
    plain_report_getter!(sessions_started, sessions_started);
    plain_report_getter!(sessions_completed, sessions_completed);
    plain_report_getter!(sessions_blocked, sessions_blocked);
    plain_report_getter!(sessions_cancelled, sessions_cancelled);
    plain_report_getter!(relay_failures, relay_failures);
    plain_report_getter!(worker_panics, worker_panics);
    plain_report_getter!(peak_active_connections, peak_active_connections);
    plain_report_getter!(peak_pending_handshakes, peak_pending_handshakes);

    #[must_use]
    pub fn first_handshake_failure(&self) -> Option<&str> {
        self.first_handshake_failure.as_deref()
    }

    #[must_use]
    pub fn first_dispatch_failure(&self) -> Option<&str> {
        self.first_dispatch_failure.as_deref()
    }

    #[must_use]
    pub fn first_relay_failure(&self) -> Option<&str> {
        self.first_relay_failure.as_deref()
    }

    /// The execution engine that produced this report.
    #[must_use]
    pub const fn execution(&self) -> RawServerExecution {
        self.execution
    }

    /// Assembles the terminal report from the async engine's bounded observer.
    #[must_use]
    pub fn from_async_observer(
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
    ) -> Self {
        let snapshot = observer.snapshot();
        Self {
            accepted_connections: snapshot.accepted,
            handshake_failures: snapshot.handshake_failures,
            handshakes_cancelled: snapshot.handshakes_cancelled,
            dispatch_failures: snapshot.dispatch_failures,
            sessions_started: snapshot.sessions_started,
            sessions_completed: snapshot.sessions_completed,
            sessions_blocked: snapshot.sessions_blocked,
            sessions_cancelled: snapshot.sessions_cancelled,
            relay_failures: snapshot.relay_failures,
            worker_panics: snapshot.worker_panics,
            peak_active_connections: snapshot.active_peak,
            peak_pending_handshakes: snapshot.handshake_peak,
            first_handshake_failure: snapshot.first_handshake_failure,
            first_dispatch_failure: snapshot.first_dispatch_failure,
            first_relay_failure: snapshot.first_relay_failure,
            execution: RawServerExecution::AsyncShared,
        }
    }
}

/// Fatal listener or worker-creation failure after all existing workers joined.
#[derive(Debug)]
pub enum PlainVlessServerServeError {
    Listener {
        source: io::Error,
        report: Box<PlainVlessServerRunReport>,
    },
    WorkerSpawn {
        source: io::Error,
        report: Box<PlainVlessServerRunReport>,
    },
}

impl PlainVlessServerServeError {
    #[must_use]
    pub fn report(&self) -> &PlainVlessServerRunReport {
        match self {
            Self::Listener { report, .. } | Self::WorkerSpawn { report, .. } => report.as_ref(),
        }
    }
}

impl fmt::Display for PlainVlessServerServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listener { source, .. } => {
                write!(formatter, "plaintext VLESS listener failed: {source}")
            }
            Self::WorkerSpawn { source, .. } => {
                write!(
                    formatter,
                    "spawning plaintext VLESS connection worker: {source}"
                )
            }
        }
    }
}

impl Error for PlainVlessServerServeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Listener { source, .. } | Self::WorkerSpawn { source, .. } => Some(source),
        }
    }
}

/// One bound config-driven plaintext VLESS raw TCP server.
pub struct PlainVlessServer<R, D, S> {
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    policy: PlainVlessServerPolicy,
}

impl<R, D, S> PlainVlessServer<R, D, S>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Builds and binds the plaintext VLESS server from validated plans.
    ///
    /// The inbound must be a VLESS inbound with one explicit non-zero port and
    /// either no `streamSettings` or a raw-TCP one with `security: "none"`.
    /// Reality security is rejected with a typed pointer to the Reality server
    /// form; every other non-plaintext transport shape is rejected as well.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, service-composition, or
    /// bind failure.
    pub fn from_plan(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        policy: PlainVlessServerPolicy,
    ) -> Result<Self, PlainVlessServerBuildError> {
        Self::prepare_plan(
            inbound, outbounds, routing, resolver, dialer, selector, policy,
        )?
        .bind()
    }

    /// Validates the same plans without creating any socket. The returned
    /// value binds the listener exactly once when the owning lifecycle starts.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, or service-composition
    /// failure; no bind is attempted here.
    pub fn prepare_plan(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        policy: PlainVlessServerPolicy,
    ) -> Result<PreparedPlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        Self::prepare_plan_options(
            inbound,
            outbounds,
            routing,
            resolver,
            dialer,
            selector,
            (policy, None),
        )
    }

    /// Validates plans using a shared [`crate::server_network::ServerNetwork`] without binding.
    ///
    /// # Errors
    /// Returns the typed listener-shape, stream-shape, or service-composition failure.
    pub fn prepare_plan_with_network(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        setup: (
            PlainVlessServerPolicy,
            Arc<crate::server_network::ServerNetwork>,
        ),
    ) -> Result<PreparedPlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        Self::prepare_plan_options(
            inbound,
            outbounds,
            routing,
            resolver,
            dialer,
            selector,
            (setup.0, Some(setup.1)),
        )
    }

    fn prepare_plan_options(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        setup: (
            PlainVlessServerPolicy,
            Option<Arc<crate::server_network::ServerNetwork>>,
        ),
    ) -> Result<PreparedPlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        let (policy, network) = setup;
        if inbound.vless().is_none() {
            return Err(PlainVlessServerBuildError::UnsupportedInboundProtocol);
        }
        let ip = match inbound.listen() {
            InboundListenPlan::Ip(ip) => *ip,
            InboundListenPlan::Localhost => IpAddr::V4(Ipv4Addr::LOCALHOST),
            InboundListenPlan::Any => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        };
        let [port] = inbound.ports() else {
            return Err(PlainVlessServerBuildError::UnsupportedListenShape);
        };
        if port.from() == 0 || port.from() != port.to() {
            return Err(PlainVlessServerBuildError::UnsupportedListenShape);
        }
        if let Some(stream) = inbound.stream() {
            if stream.address().is_some() {
                return Err(PlainVlessServerBuildError::UnsupportedStreamField(
                    "address",
                ));
            }
            if stream.port().is_some() {
                return Err(PlainVlessServerBuildError::UnsupportedStreamField("port"));
            }
            if stream.network() != StreamNetwork::Tcp {
                return Err(PlainVlessServerBuildError::UnsupportedStreamNetwork);
            }
            match stream.security() {
                StreamSecurityPlan::None => {}
                StreamSecurityPlan::Reality(_) => {
                    return Err(PlainVlessServerBuildError::RealitySecurityUsesRealityServerForm);
                }
                StreamSecurityPlan::Tls(_) => {
                    return Err(PlainVlessServerBuildError::UnsupportedStreamSecurity("tls"));
                }
            }
        }
        let resource_budgets = network
            .as_ref()
            .and_then(|net| net.resource_budgets().cloned())
            .or_else(weneed_platform_net::connection_budget::current_resource_budgets);
        let inbound_budget = resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget());
        let service = Arc::new(VlessTcpService::from_plans_with_network(
            inbound, outbounds, routing, resolver, dialer, selector, network,
        )?);
        Ok(PreparedPlainVlessServer {
            bind_addr: SocketAddr::new(ip, port.from()),
            access_control: inbound.access_control().cloned(),
            resource_budgets,
            inbound_budget,
            service,
            policy,
        })
    }

    /// Returns the actual local listener address.
    ///
    /// # Errors
    /// Returns the platform socket error when the address cannot be queried.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.socket.local_addr()
    }

    /// Creates an observer with the listener's exact admission limits.
    #[must_use]
    pub fn observer(&self) -> crate::raw_server_async_observe::RawServerAsyncObserver {
        crate::raw_server_async_observe::RawServerAsyncObserver::new(
            self.policy.max_active_connections(),
            self.policy.max_pending_handshakes(),
        )
    }

    /// Runs this listener on the shared async executor.
    ///
    /// `drain_budget` bounds the task drain on shutdown (the Core passes its
    /// listener shutdown timeout); after it expires, remaining tasks are
    /// aborted and joined before the runtime shuts down.
    ///
    /// # Errors
    /// Only listener or executor/bridge creation failures are fatal; every
    /// completed count is retained in the assembled report.
    pub fn serve_async(
        self,
        cancellation: &CancellationToken,
        drain_budget: Duration,
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
    ) -> Result<PlainVlessServerRunReport, PlainVlessServerServeError>
    where
        R: Send + Sync + 'static,
        D: Send + Sync + 'static,
        S: Send + Sync + 'static,
    {
        match crate::raw_server_async::serve_plain_async(
            self.listener,
            self.service,
            self.policy,
            drain_budget,
            cancellation,
            observer,
        ) {
            Ok(()) => Ok(PlainVlessServerRunReport::from_async_observer(observer)),
            Err(crate::raw_server_async::RawAsyncServeFatal::Listener(source)) => {
                Err(PlainVlessServerServeError::Listener {
                    source,
                    report: Box::new(PlainVlessServerRunReport::from_async_observer(observer)),
                })
            }
            Err(crate::raw_server_async::RawAsyncServeFatal::WorkerSpawn(source)) => {
                Err(PlainVlessServerServeError::WorkerSpawn {
                    source,
                    report: Box::new(PlainVlessServerRunReport::from_async_observer(observer)),
                })
            }
        }
    }

    /// Test-only variant with a session-panic injection point.
    ///
    /// # Errors
    /// Returns listener or async executor/bridge startup failures.
    #[cfg(test)]
    pub fn serve_async_for_test(
        self,
        cancellation: &CancellationToken,
        drain_budget: Duration,
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
        panic_on_session: Option<usize>,
    ) -> Result<(), crate::raw_server_async::RawAsyncServeFatal>
    where
        R: Send + Sync + 'static,
        D: Send + Sync + 'static,
        S: Send + Sync + 'static,
    {
        crate::raw_server_async::serve_plain_async_for_test(
            self.listener,
            self.service,
            self.policy,
            drain_budget,
            cancellation,
            observer,
            panic_on_session,
        )
    }
}

/// Fully validated plaintext VLESS server awaiting its single bind.
pub struct PreparedPlainVlessServer<R, D, S> {
    bind_addr: SocketAddr,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    inbound_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
    service: Arc<VlessTcpService<R, D, S>>,
    policy: PlainVlessServerPolicy,
}

impl<R, D, S> PreparedPlainVlessServer<R, D, S>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Returns the configured listener address validated without binding.
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    // A JSON listen port must be nonzero. Tests that discover the actual
    // address from the server can let the single real bind allocate it.
    #[cfg(test)]
    pub(crate) fn bind_ephemeral_for_test(mut self) -> Result<PlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        self.bind_addr.set_port(0);
        self.bind()
    }

    /// Binds the validated listener exactly once.
    ///
    /// # Errors
    /// Returns the platform bind failure.
    pub fn bind(self) -> Result<PlainVlessServer<R, D, S>, PlainVlessServerBuildError> {
        let listener =
            TcpListener::bind(self.bind_addr).map_err(PlainVlessServerBuildError::Bind)?;
        Ok(PlainVlessServer {
            listener: TcpInboundListener::new(listener, self.access_control)
                .with_budgets(self.resource_budgets, self.inbound_budget),
            service: self.service,
            policy: self.policy,
        })
    }
}
