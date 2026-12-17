// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Preparation, binding and reporting for the shared TLS VLESS listener.

use std::error::Error;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::ServerConfig;
use weneed_config_adapter::{
    InboundHandlerPlan, InboundListenPlan, OutboundHandlerPlan, RoutingPlan, StreamNetwork,
    StreamSecurityPlan, VlessFlow, VlessInboundDecryptionPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::PlainVlessTcpServiceBuildError;
use crate::plain_vless_server::PlainVlessServerRunReport;
use crate::plain_vless_tcp::VlessTcpService;
use weneed_tls_certs::raw_tls_config::{RawTlsConfigError, prepared_server};
use crate::server_network::ServerNetwork;
use crate::inbound_listener::TcpInboundListener;
pub use crate::vless_server_policy::{TlsVlessServerPolicy, TlsVlessServerPolicyError};

/// Prepare/bind failure, with static material errors kept separate from I/O.
#[derive(Debug)]
pub enum TlsVlessServerBuildError {
    UnsupportedInboundProtocol,
    UnsupportedListenShape,
    UnsupportedStreamNetwork,
    UnsupportedStreamSecurity,
    UnsupportedStreamField(&'static str),
    UnsupportedBody,
    Tls(RawTlsConfigError),
    Service(PlainVlessTcpServiceBuildError),
    Bind(io::Error),
}

impl TlsVlessServerBuildError {
    #[must_use]
    pub const fn describe(&self) -> &'static str {
        match self {
            Self::UnsupportedInboundProtocol => "ordinary TLS server requires a VLESS inbound",
            Self::UnsupportedListenShape => {
                "ordinary TLS server requires one explicit nonzero IPv4 port"
            }
            Self::UnsupportedStreamNetwork => "ordinary TLS server requires raw TCP",
            Self::UnsupportedStreamSecurity => {
                "ordinary TLS server requires role-specific raw TLS settings"
            }
            Self::UnsupportedStreamField(_) => "ordinary TLS server cannot honor this stream field",
            Self::UnsupportedBody => {
                "ordinary TLS raw requires empty VLESS flow and decryption=none"
            }
            Self::Tls(_) => "ordinary TLS static credential preparation failed",
            Self::Service(_) => "ordinary TLS application service preparation failed",
            Self::Bind(_) => "binding ordinary TLS raw listener failed",
        }
    }
}

impl fmt::Display for TlsVlessServerBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(error) => error.fmt(formatter),
            Self::Service(error) => error.fmt(formatter),
            Self::Bind(error) => write!(formatter, "{}: {error}", self.describe()),
            Self::UnsupportedStreamField(field) => {
                write!(formatter, "{}: {field}", self.describe())
            }
            _ => formatter.write_str(self.describe()),
        }
    }
}

impl Error for TlsVlessServerBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::Service(error) => Some(error),
            Self::Bind(error) => Some(error),
            _ => None,
        }
    }
}

/// Bounded terminal observations. TLS completion authenticates the server to
/// its peer; VLESS authentication remains a separate application operation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TlsVlessServerRunReport {
    service: PlainVlessServerRunReport,
    tls_handshakes_completed: usize,
    tls13_handshakes: usize,
    tls_handshake_failures: usize,
    tls_handshakes_cancelled: usize,
    first_negotiated_alpn: Option<Box<[u8]>>,
    different_alpn_selections: usize,
    vless_responses_flushed: usize,
    close_notify_received: usize,
    close_notify_sent: usize,
    tcp_write_shutdowns: usize,
    read_poll_waits: usize,
    write_poll_waits: usize,
    application_bytes_read: u64,
    application_bytes_accepted: u64,
}

macro_rules! tls_report_count {
    ($($name:ident),+ $(,)?) => {$(
        #[must_use]
        pub const fn $name(&self) -> usize { self.$name }
    )+};
}

impl TlsVlessServerRunReport {
    /// Shared raw lifecycle counts; no per-connection history is retained.
    #[must_use]
    pub const fn service(&self) -> &PlainVlessServerRunReport {
        &self.service
    }

    tls_report_count!(
        tls_handshakes_completed,
        tls13_handshakes,
        tls_handshake_failures,
        tls_handshakes_cancelled,
        different_alpn_selections,
        vless_responses_flushed,
        close_notify_received,
        close_notify_sent,
        tcp_write_shutdowns,
        read_poll_waits,
        write_poll_waits,
    );

    /// The first completed handshake's actual selection; `None` means no
    /// ALPN when at least one handshake completed. Later differences are counted.
    #[must_use]
    pub fn first_negotiated_alpn(&self) -> Option<&[u8]> {
        self.first_negotiated_alpn.as_deref()
    }

    /// Bytes read from authenticated application records by the relay.
    /// This does not assert that the independent target consumed them.
    #[must_use]
    pub const fn application_bytes_read(&self) -> u64 {
        self.application_bytes_read
    }

    /// Plaintext accepted from target I/O into TLS, counted exactly once.
    /// A later flush failure is still a relay failure, not target delivery.
    #[must_use]
    pub const fn application_bytes_accepted(&self) -> u64 {
        self.application_bytes_accepted
    }

    /// Assembles the terminal report from the async engine's bounded observer.
    #[must_use]
    pub fn from_async_observer(
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
    ) -> Self {
        let snapshot = observer.snapshot();
        Self {
            service: PlainVlessServerRunReport::from_async_observer(observer),
            tls_handshakes_completed: snapshot.tls_handshakes_completed,
            tls13_handshakes: snapshot.tls13_handshakes,
            tls_handshake_failures: snapshot.tls_handshake_failures,
            tls_handshakes_cancelled: snapshot.tls_handshakes_cancelled,
            first_negotiated_alpn: snapshot.first_negotiated_alpn,
            different_alpn_selections: snapshot.different_alpn_selections,
            vless_responses_flushed: snapshot.vless_responses_flushed,
            close_notify_received: snapshot.close_notify_received,
            close_notify_sent: snapshot.close_notify_sent,
            tcp_write_shutdowns: snapshot.tcp_write_shutdowns,
            read_poll_waits: snapshot.read_poll_waits,
            write_poll_waits: snapshot.write_poll_waits,
            application_bytes_read: snapshot.application_bytes_read,
            application_bytes_accepted: snapshot.application_bytes_accepted,
        }
    }
}

/// Fatal listener or worker creation failure retaining all completed counts.
#[derive(Debug)]
pub enum TlsVlessServerServeError {
    Listener {
        source: io::Error,
        report: Box<TlsVlessServerRunReport>,
    },
    WorkerSpawn {
        source: io::Error,
        report: Box<TlsVlessServerRunReport>,
    },
}

impl fmt::Display for TlsVlessServerServeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Listener { source, .. } => write!(formatter, "TLS raw listener failed: {source}"),
            Self::WorkerSpawn { source, .. } => {
                write!(formatter, "TLS raw worker spawn failed: {source}")
            }
        }
    }
}

impl Error for TlsVlessServerServeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Listener { source, .. } | Self::WorkerSpawn { source, .. } => Some(source),
        }
    }
}

/// One static TLS configuration shared by this bounded raw listener.
pub struct TlsVlessServer<R, D, S> {
    listener: TcpInboundListener,
    service: Arc<VlessTcpService<R, D, S>>,
    tls: Arc<ServerConfig>,
    policy: TlsVlessServerPolicy,
}

impl<R, D, S> TlsVlessServer<R, D, S>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Validates plans and static certificate/key files, then binds once.
    /// Relative material paths are rejected. Rebuild the instance to reload.
    /// The standalone caller owns the cancellation/deadline behavior of its
    /// injected resolver/dialer; Core uses the scoped network boundary.
    ///
    /// # Errors
    /// Returns a typed shape, credential, application-service or bind failure.
    pub fn from_plan(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        policy: TlsVlessServerPolicy,
    ) -> Result<Self, TlsVlessServerBuildError> {
        Self::prepare_plan_options(
            inbound,
            outbounds,
            routing,
            resolver,
            dialer,
            selector,
            (policy, None),
        )?
        .bind()
    }

    /// Validates plans and static TLS credentials with a shared [`ServerNetwork`] without binding.
    ///
    /// # Errors
    /// Returns a typed shape, credential, or application-service preparation failure.
    pub fn prepare_plan_with_network(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        setup: (TlsVlessServerPolicy, Arc<ServerNetwork>),
    ) -> Result<PreparedTlsVlessServer<R, D, S>, TlsVlessServerBuildError> {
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
        setup: (TlsVlessServerPolicy, Option<Arc<ServerNetwork>>),
    ) -> Result<PreparedTlsVlessServer<R, D, S>, TlsVlessServerBuildError> {
        let vless = inbound
            .vless()
            .ok_or(TlsVlessServerBuildError::UnsupportedInboundProtocol)?;
        if !matches!(vless.decryption(), VlessInboundDecryptionPlan::None)
            || vless
                .users()
                .iter()
                .any(|user| user.flow() != VlessFlow::None)
        {
            return Err(TlsVlessServerBuildError::UnsupportedBody);
        }
        let ip = match inbound.listen() {
            InboundListenPlan::Ip(IpAddr::V4(ip)) => *ip,
            InboundListenPlan::Localhost => Ipv4Addr::LOCALHOST,
            InboundListenPlan::Any => Ipv4Addr::UNSPECIFIED,
            InboundListenPlan::Ip(IpAddr::V6(_)) => {
                return Err(TlsVlessServerBuildError::UnsupportedListenShape);
            }
        };
        let [port] = inbound.ports() else {
            return Err(TlsVlessServerBuildError::UnsupportedListenShape);
        };
        if port.from() == 0 || port.from() != port.to() {
            return Err(TlsVlessServerBuildError::UnsupportedListenShape);
        }
        let stream = inbound
            .stream()
            .ok_or(TlsVlessServerBuildError::UnsupportedStreamSecurity)?;
        if stream.network() != StreamNetwork::Tcp {
            return Err(TlsVlessServerBuildError::UnsupportedStreamNetwork);
        }
        if stream.address().is_some() {
            return Err(TlsVlessServerBuildError::UnsupportedStreamField("address"));
        }
        if stream.port().is_some() {
            return Err(TlsVlessServerBuildError::UnsupportedStreamField("port"));
        }
        let StreamSecurityPlan::Tls(tls) = stream.security() else {
            return Err(TlsVlessServerBuildError::UnsupportedStreamSecurity);
        };
        let tls = tls
            .raw_server()
            .ok_or(TlsVlessServerBuildError::UnsupportedStreamSecurity)?;
        let resource_budgets = setup
            .1
            .as_ref()
            .and_then(|net| net.resource_budgets().cloned())
            .or_else(weneed_platform_net::connection_budget::current_resource_budgets);
        let inbound_budget = resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget());
        let service = Arc::new(
            VlessTcpService::from_plans_with_network(
                inbound, outbounds, routing, resolver, dialer, selector, setup.1,
            )
            .map_err(TlsVlessServerBuildError::Service)?,
        );
        // All configuration is validated and loaded before any listener or DNS
        // owner is published. This snapshot is never rebuilt per connection.
        let policy = setup.0.with_versions(tls.options().versions);
        let tls = prepared_server(tls).map_err(TlsVlessServerBuildError::Tls)?;
        Ok(PreparedTlsVlessServer {
            bind_addr: SocketAddr::from((ip, port.from())),
            access_control: inbound.access_control().cloned(),
            resource_budgets,
            inbound_budget,
            service,
            tls,
            policy,
        })
    }

    /// # Errors
    /// Returns the listener's platform address-query error.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.socket.local_addr()
    }

    /// Runs the shared async listener and drains sessions within the owner budget.
    ///
    /// # Errors
    /// Only listener or executor/bridge creation failures are fatal; every
    /// completed count is retained in the assembled report.
    pub fn serve_async(
        self,
        cancellation: &CancellationToken,
        drain_budget: Duration,
        observer: &crate::raw_server_async_observe::RawServerAsyncObserver,
    ) -> Result<TlsVlessServerRunReport, TlsVlessServerServeError>
    where
        R: Send + Sync + 'static,
        D: Send + Sync + 'static,
        S: Send + Sync + 'static,
    {
        match crate::raw_server_async::serve_tls_async(
            self.listener,
            self.service,
            self.tls,
            self.policy,
            drain_budget,
            cancellation,
            observer,
        ) {
            Ok(()) => Ok(TlsVlessServerRunReport::from_async_observer(observer)),
            Err(crate::raw_server_async::RawAsyncServeFatal::Listener(source)) => {
                Err(TlsVlessServerServeError::Listener {
                    source,
                    report: Box::new(TlsVlessServerRunReport::from_async_observer(observer)),
                })
            }
            Err(crate::raw_server_async::RawAsyncServeFatal::WorkerSpawn(source)) => {
                Err(TlsVlessServerServeError::WorkerSpawn {
                    source,
                    report: Box::new(TlsVlessServerRunReport::from_async_observer(observer)),
                })
            }
        }
    }
}

pub struct PreparedTlsVlessServer<R, D, S> {
    bind_addr: SocketAddr,
    access_control: Option<Arc<weneed_config_adapter::InboundAccessControl>>,
    resource_budgets: Option<Arc<weneed_platform_net::connection_budget::CoreResourceBudgets>>,
    inbound_budget: Option<Arc<weneed_platform_net::connection_budget::ConnectionBudget>>,
    service: Arc<VlessTcpService<R, D, S>>,
    tls: Arc<ServerConfig>,
    policy: TlsVlessServerPolicy,
}

impl<R, D, S> PreparedTlsVlessServer<R, D, S> {
    #[must_use]
    pub const fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    /// Binds the validated TLS listener socket once.
    ///
    /// # Errors
    /// Returns [`TlsVlessServerBuildError::Bind`] when binding the TCP listener fails.
    pub fn bind(self) -> Result<TlsVlessServer<R, D, S>, TlsVlessServerBuildError> {
        let listener = TcpListener::bind(self.bind_addr).map_err(TlsVlessServerBuildError::Bind)?;
        Ok(TlsVlessServer {
            listener: TcpInboundListener::new(listener, self.access_control)
                .with_budgets(self.resource_budgets, self.inbound_budget),
            service: self.service,
            tls: self.tls,
            policy: self.policy,
        })
    }
}
