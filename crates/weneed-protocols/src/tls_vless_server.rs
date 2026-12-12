// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Ordinary TLS, basic VLESS raw server using the existing bounded server
//! workers, application dispatch, A9 network context and duplex relay.

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Token};
use rustls::{ProtocolVersion, ServerConfig, ServerConnection};
use weneed_config_adapter::{
    InboundHandlerPlan, InboundListenPlan, OutboundHandlerPlan, RoutingPlan, StreamNetwork,
    StreamSecurityPlan, TlsVersions, VlessFlow, VlessInboundDecryptionPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{AuthenticatedRelayTermination, TlsRecordBoundary};
use weneed_routing_core::{AddressSelector, Dialer, Resolver};

use crate::plain_vless_server::{
    PlainConnectionReservation, PlainRunCounters, PlainVlessServerPolicy,
    PlainVlessServerPolicyError, PlainVlessServerRunReport, PlainVlessServerServeError,
    serve_raw_connections,
};
use crate::plain_vless_tcp::{
    RelayDuplexClient, VlessTcpDispatch, VlessTcpService, is_network_cancellation,
    relay_encrypted_tcp,
};
use crate::raw_tls_config::{RawTlsConfigError, prepared_server};
use crate::server_network::ServerNetwork;
use crate::tcp_inbound::TcpInboundListener;
use crate::{PlainVlessTcpServiceBuildError, PlainVlessTcpServiceError, VlessTransport};

const TLS_SEND_BUFFER_BYTES: usize = 64 * 1024;
const TLS_SOCKET_TOKEN: Token = Token(0);

/// Explicit bounded worker, establishment and directional-close policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsVlessServerPolicy {
    limits: PlainVlessServerPolicy,
    establishment_timeout: Duration,
    close_timeout: Duration,
    versions: TlsVersions,
}

impl TlsVlessServerPolicy {
    /// Creates the policy. Establishment runs from accept through response
    /// flush; close starts only when ending this connection's send direction.
    ///
    /// # Errors
    /// Rejects zero budgets and invalid existing raw worker capacities.
    pub fn new(
        max_active_connections: usize,
        max_pending_handshakes: usize,
        cancellation_poll: Duration,
        establishment_timeout: Duration,
        close_timeout: Duration,
    ) -> Result<Self, TlsVlessServerPolicyError> {
        if establishment_timeout.is_zero() {
            return Err(TlsVlessServerPolicyError::ZeroEstablishmentTimeout);
        }
        if close_timeout.is_zero() {
            return Err(TlsVlessServerPolicyError::ZeroCloseTimeout);
        }
        Ok(Self {
            limits: PlainVlessServerPolicy::new(
                max_active_connections,
                max_pending_handshakes,
                cancellation_poll,
            )
            .map_err(TlsVlessServerPolicyError::Limits)?,
            establishment_timeout,
            close_timeout,
            versions: TlsVersions::Tls13,
        })
    }

    #[must_use]
    pub const fn limits(self) -> PlainVlessServerPolicy {
        self.limits
    }

    #[must_use]
    pub const fn establishment_timeout(self) -> Duration {
        self.establishment_timeout
    }

    #[must_use]
    pub const fn close_timeout(self) -> Duration {
        self.close_timeout
    }

    #[must_use]
    pub fn accepts_tls_version(self, version: Option<ProtocolVersion>) -> bool {
        matches!(
            (self.versions, version),
            (
                TlsVersions::Tls12 | TlsVersions::Tls12And13,
                Some(ProtocolVersion::TLSv1_2)
            ) | (
                TlsVersions::Tls13 | TlsVersions::Tls12And13,
                Some(ProtocolVersion::TLSv1_3)
            )
        )
    }
}

/// Invalid explicit TLS server owner policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsVlessServerPolicyError {
    Limits(PlainVlessServerPolicyError),
    ZeroEstablishmentTimeout,
    ZeroCloseTimeout,
}

impl fmt::Display for TlsVlessServerPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limits(error) => error.fmt(formatter),
            Self::ZeroEstablishmentTimeout => {
                formatter.write_str("TLS server establishment timeout must be nonzero")
            }
            Self::ZeroCloseTimeout => {
                formatter.write_str("TLS server directional close timeout must be nonzero")
            }
        }
    }
}

impl Error for TlsVlessServerPolicyError {}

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

    /// Assembles the terminal report from the async engine's bounded
    /// observer; every field keeps the sync report's name and semantics.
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
    /// injected resolver/dialer; Core uses the A9 scoped network boundary.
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
            .or_else(crate::connection_budget::current_resource_budgets);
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
        let policy = TlsVlessServerPolicy {
            versions: tls.options().versions,
            ..setup.0
        };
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

    /// Runs under the same bounded connection and handshake admission as the
    /// existing raw service and joins its workers before returning.
    ///
    /// # Errors
    /// Only listener or worker-spawn failures are fatal to the whole service.
    pub fn serve(
        self,
        cancellation: &CancellationToken,
    ) -> Result<TlsVlessServerRunReport, TlsVlessServerServeError>
    where
        R: Send + Sync + 'static,
        D: Send + Sync + 'static,
        S: Send + Sync + 'static,
    {
        let stats = Arc::new(TlsRunCounters::default());
        let worker_stats = Arc::clone(&stats);
        let policy = self.policy;
        let service = self.service;
        let tls = self.tls;
        let result = serve_raw_connections(
            self.listener,
            policy.limits(),
            cancellation,
            "tls-vless-connection",
            move |socket, reservation, cancellation, accepted_at, counters| {
                let connection = TlsConnectionWork {
                    reservation,
                    cancellation,
                    accepted_at,
                    counters,
                    stats: Arc::clone(&worker_stats),
                };
                run_tls_connection(socket, &service, &tls, policy, connection);
            },
        );
        match result {
            Ok(report) => Ok(stats.snapshot(report)),
            Err(PlainVlessServerServeError::Listener { source, report }) => {
                Err(TlsVlessServerServeError::Listener {
                    source,
                    report: Box::new(stats.snapshot(*report)),
                })
            }
            Err(PlainVlessServerServeError::WorkerSpawn { source, report }) => {
                Err(TlsVlessServerServeError::WorkerSpawn {
                    source,
                    report: Box::new(stats.snapshot(*report)),
                })
            }
        }
    }
    /// Runs this listener on the shared async executor (design §3). The sync
    /// `serve` executor remains compiled and qualified as the rollback
    /// boundary. `drain_budget` mirrors the Core listener shutdown timeout.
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
    resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    inbound_budget: Option<Arc<crate::connection_budget::ConnectionBudget>>,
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

struct TlsConnectionWork {
    reservation: PlainConnectionReservation,
    cancellation: CancellationToken,
    accepted_at: Instant,
    counters: Arc<PlainRunCounters>,
    stats: Arc<TlsRunCounters>,
}

#[allow(
    clippy::too_many_lines,
    reason = "Keep the single reservation's ordered TLS, VLESS, response and relay outcomes together"
)]
fn run_tls_connection<R, D, S>(
    socket: TcpStream,
    service: &VlessTcpService<R, D, S>,
    tls: &Arc<ServerConfig>,
    policy: TlsVlessServerPolicy,
    mut work: TlsConnectionWork,
) where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    let Some(deadline) = work.accepted_at.checked_add(policy.establishment_timeout()) else {
        work.counters
            .handshake_failures
            .fetch_add(1, Ordering::AcqRel);
        work.counters
            .record_handshake_failure("TLS establishment deadline overflow".to_owned());
        return;
    };
    let peer = socket.peer_addr().ok();
    let local = socket.local_addr().ok();
    let mut socket = socket;
    let outcome = crate::raw_tls_config::accept_server_tls_for_config_sync(
        &mut socket,
        tls,
        peer.map(|a| a.ip()),
        local.map(|a| a.ip()),
        local,
        deadline,
        &|| work.cancellation.is_cancelled(),
    );
    let session = match outcome {
        Ok(crate::raw_tls_config::AcceptSyncServerTlsOutcome::AcmeChallengeServed) => return,
        Ok(crate::raw_tls_config::AcceptSyncServerTlsOutcome::Established(conn)) => {
            TlsServerSession::from_connection(
                socket,
                *conn,
                work.cancellation.clone(),
                deadline,
                policy,
                Arc::clone(&work.stats),
                (peer.map(|a| a.ip()), local.map(|a| a.ip())),
            )
            .and_then(|mut session| {
                session.complete_handshake()?;
                Ok(session)
            })
        }
        Err(error) => Err(error),
    };
    let session = match session {
        Ok(session) => session,
        Err(error) => {
            if is_tls_cancellation(&error) {
                work.counters
                    .handshakes_cancelled
                    .fetch_add(1, Ordering::AcqRel);
                work.stats
                    .tls_handshakes_cancelled
                    .fetch_add(1, Ordering::AcqRel);
            } else {
                work.counters
                    .handshake_failures
                    .fetch_add(1, Ordering::AcqRel);
                work.stats
                    .tls_handshake_failures
                    .fetch_add(1, Ordering::AcqRel);
                work.counters.record_handshake_failure(error.to_string());
            }
            return;
        }
    };
    let dispatch =
        match service.dispatch_stream_with_deadline(session, &work.cancellation, deadline, peer) {
            Ok(dispatch) => dispatch,
            Err(error) => {
                if is_tls_cancellation(&error) || is_network_cancellation(&error) {
                    work.counters
                        .handshakes_cancelled
                        .fetch_add(1, Ordering::AcqRel);
                } else if matches!(error, PlainVlessTcpServiceError::Vless(_)) {
                    work.counters
                        .handshake_failures
                        .fetch_add(1, Ordering::AcqRel);
                    work.counters.record_handshake_failure(error.to_string());
                } else {
                    work.counters
                        .dispatch_failures
                        .fetch_add(1, Ordering::AcqRel);
                    work.counters.record_dispatch_failure(error.to_string());
                }
                return;
            }
        };
    let VlessTcpDispatch::Connected { accepted, target } = dispatch else {
        work.counters
            .sessions_blocked
            .fetch_add(1, Ordering::AcqRel);
        work.reservation.handshake_complete();
        return;
    };
    let (accepted, target) = (*accepted, *target);
    let session = accepted
        .send_response()
        .map_err(io::Error::other)
        .and_then(|established| {
            let VlessTransport::Plain(mut session) = established.into_inner() else {
                return Err(io::Error::other("ordinary TLS raw body was not plain"));
            };
            session.begin_relay()?;
            Ok(session)
        });
    let session = match session {
        Ok(session) => session,
        Err(error) => {
            if is_tls_cancellation(&error) {
                work.counters
                    .handshakes_cancelled
                    .fetch_add(1, Ordering::AcqRel);
            } else {
                work.counters
                    .handshake_failures
                    .fetch_add(1, Ordering::AcqRel);
                work.counters.record_handshake_failure(error.to_string());
            }
            return;
        }
    };
    work.reservation.handshake_complete();
    work.counters
        .sessions_started
        .fetch_add(1, Ordering::AcqRel);
    let (_permit, target) = target.into_parts();
    match relay_encrypted_tcp(session, target) {
        Ok(AuthenticatedRelayTermination::EndOfStream) => {
            work.counters
                .sessions_completed
                .fetch_add(1, Ordering::AcqRel);
        }
        Ok(AuthenticatedRelayTermination::Cancelled) => {
            work.counters
                .sessions_cancelled
                .fetch_add(1, Ordering::AcqRel);
        }
        Err(error) => {
            work.counters.relay_failures.fetch_add(1, Ordering::AcqRel);
            work.counters.record_relay_failure(error.to_string());
        }
    }
}

#[derive(Debug)]
struct TlsServerCancelled;
impl fmt::Display for TlsServerCancelled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ordinary TLS server operation cancelled")
    }
}
impl Error for TlsServerCancelled {}

#[derive(Debug)]
struct TlsServerDeadline(&'static str);
impl fmt::Display for TlsServerDeadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ordinary TLS server {} deadline expired", self.0)
    }
}
impl Error for TlsServerDeadline {}

#[derive(Debug)]
enum TlsServerEof {
    MissingCloseNotify,
    TruncatedRecord,
}
impl fmt::Display for TlsServerEof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::MissingCloseNotify => "TLS transport EOF without close_notify",
            Self::TruncatedRecord => "TLS transport EOF inside a record",
        })
    }
}
impl Error for TlsServerEof {}

fn is_tls_cancellation(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if error.is::<TlsServerCancelled>() {
            return true;
        }
        if let Some(io) = error.downcast_ref::<io::Error>()
            && io
                .get_ref()
                .is_some_and(<dyn Error + Send + Sync>::is::<TlsServerCancelled>)
        {
            return true;
        }
        let Some(source) = error.source() else {
            return false;
        };
        error = source;
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum TlsSessionPhase {
    Handshake,
    Relay,
}

#[derive(Default)]
struct TlsCloseState {
    peer_notified: bool,
    close_queued: bool,
    write_closed: bool,
}

/// Exactly one rustls state machine and one physical socket. All accesses
/// after establishment are serialized by the existing fair duplex owner.
struct TlsServerSession {
    socket: MioTcpStream,
    readiness: Poll,
    ready_events: Events,
    tls: ServerConnection,
    record_boundary: TlsRecordBoundary,
    cancellation: CancellationToken,
    establishment_deadline: Option<Instant>,
    close_deadline: Option<Instant>,
    policy: TlsVlessServerPolicy,
    phase: TlsSessionPhase,
    cancelled_observed: bool,
    close: TlsCloseState,
    stats: Arc<TlsRunCounters>,
    peer_ip: Option<std::net::IpAddr>,
    local_ip: Option<std::net::IpAddr>,
}

impl TlsServerSession {
    #[cfg(test)]
    fn new(
        socket: TcpStream,
        config: Arc<ServerConfig>,
        cancellation: CancellationToken,
        deadline: Instant,
        policy: TlsVlessServerPolicy,
        stats: Arc<TlsRunCounters>,
    ) -> io::Result<Self> {
        let peer_ip = socket.peer_addr().ok().map(|a| a.ip());
        let local_ip = socket.local_addr().ok().map(|a| a.ip());
        let tls = ServerConnection::new(config).map_err(io::Error::other)?;
        Self::from_connection(
            socket,
            tls,
            cancellation,
            deadline,
            policy,
            stats,
            (peer_ip, local_ip),
        )
    }

    fn from_connection(
        socket: TcpStream,
        mut tls: ServerConnection,
        cancellation: CancellationToken,
        deadline: Instant,
        policy: TlsVlessServerPolicy,
        stats: Arc<TlsRunCounters>,
        (peer_ip, local_ip): (Option<std::net::IpAddr>, Option<std::net::IpAddr>),
    ) -> io::Result<Self> {
        // Windows blocking SO_SNDTIMEO can fail without a reliable count for
        // an already transmitted prefix. Such ciphertext must never be
        // replayed. Keep this socket nonblocking for its entire registered
        // lifetime, with readiness waits on the existing connection worker.
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        socket.set_nonblocking(true)?;
        let mut socket = MioTcpStream::from_std(socket);
        let readiness = Poll::new()?;
        readiness.registry().register(
            &mut socket,
            TLS_SOCKET_TOKEN,
            Interest::READABLE | Interest::WRITABLE,
        )?;
        tls.set_buffer_limit(Some(TLS_SEND_BUFFER_BYTES));
        Ok(Self {
            socket,
            readiness,
            ready_events: Events::with_capacity(4),
            tls,
            record_boundary: TlsRecordBoundary::default(),
            cancellation,
            establishment_deadline: Some(deadline),
            close_deadline: None,
            policy,
            phase: TlsSessionPhase::Handshake,
            cancelled_observed: false,
            close: TlsCloseState::default(),
            stats,
            peer_ip,
            local_ip,
        })
    }

    fn check(&mut self, writing: bool) -> io::Result<Duration> {
        if self.cancellation.is_cancelled() {
            self.cancelled_observed = true;
            // read_exact/write_all retry Interrupted indefinitely. During
            // protocol establishment cancellation must leave those loops.
            let kind = if self.phase == TlsSessionPhase::Relay {
                io::ErrorKind::Interrupted
            } else {
                io::ErrorKind::Other
            };
            return Err(io::Error::new(kind, TlsServerCancelled));
        }
        let mut wait = self.policy.limits().cancellation_poll();
        for (deadline, phase) in [
            (self.establishment_deadline, "establishment"),
            (
                self.close_deadline
                    .filter(|_| writing && !self.close.write_closed),
                "directional close",
            ),
        ] {
            if let Some(deadline) = deadline {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        TlsServerDeadline(phase),
                    ));
                }
                wait = wait.min(remaining);
            }
        }
        Ok(wait)
    }

    fn complete_handshake(&mut self) -> io::Result<()> {
        while self.tls.is_handshaking() {
            self.flush_tls(true)?;
            if self.tls.is_handshaking() && self.read_record(true)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "TCP EOF during TLS handshake",
                ));
            }
        }
        let tls13_post_handshake = self.tls.protocol_version() == Some(ProtocolVersion::TLSv1_3);
        if let Err(err) = self.flush_tls(true)
            && !(tls13_post_handshake
                && matches!(
                    err.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ))
        {
            return Err(err);
        }
        let version = self.tls.protocol_version();
        if !self.policy.accepts_tls_version(version) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ordinary raw TLS negotiated a version outside the configured range",
            ));
        }
        self.stats
            .tls_handshakes_completed
            .fetch_add(1, Ordering::AcqRel);
        if version == Some(ProtocolVersion::TLSv1_3) {
            self.stats.tls13_handshakes.fetch_add(1, Ordering::AcqRel);
        }
        self.stats.record_alpn(self.tls.alpn_protocol());
        Ok(())
    }

    fn begin_relay(&mut self) -> io::Result<()> {
        self.flush_tls(true)?;
        self.check(false)?;
        self.establishment_deadline = None;
        self.phase = TlsSessionPhase::Relay;
        self.stats
            .vless_responses_flushed
            .fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn flush_tls(&mut self, retry: bool) -> io::Result<()> {
        while self.tls.wants_write() {
            self.check(true)?;
            match self.tls.write_tls(&mut self.socket) {
                Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
                Ok(_) => {}
                Err(error) => {
                    if nonblocking_wait(&error) {
                        self.stats.write_poll_waits.fetch_add(1, Ordering::AcqRel);
                        self.wait_ready(true)?;
                        if retry {
                            continue;
                        }
                    }
                    return Err(nonblocking_error(error));
                }
            }
        }
        self.check(true)?;
        Ok(())
    }

    fn read_record(&mut self, retry: bool) -> io::Result<usize> {
        loop {
            self.check(false)?;
            let count = match self
                .tls
                .read_tls(&mut self.record_boundary.reader(&mut self.socket))
            {
                Ok(count) => count,
                Err(error) => {
                    if nonblocking_wait(&error) {
                        self.stats.read_poll_waits.fetch_add(1, Ordering::AcqRel);
                        self.wait_ready(false)?;
                        if retry {
                            continue;
                        }
                    }
                    return Err(nonblocking_error(error));
                }
            };
            let processed = {
                let _addr_guard =
                    crate::raw_tls_config::enter_tls_handshake_addrs(self.peer_ip, self.local_ip);
                self.tls.process_new_packets()
            };
            match processed {
                Ok(state) => {
                    if state.peer_has_closed() && !self.close.peer_notified {
                        self.close.peer_notified = true;
                        self.stats
                            .close_notify_received
                            .fetch_add(1, Ordering::AcqRel);
                    }
                }
                Err(error) => {
                    // Best-effort fatal alert; preserve the actual first TLS
                    // failure even if the alert's bounded write also fails.
                    let _alert = self.flush_tls(false);
                    return Err(io::Error::new(io::ErrorKind::InvalidData, error));
                }
            }
            return Ok(count);
        }
    }

    fn close_write(&mut self) -> io::Result<()> {
        if self.close.write_closed {
            return Ok(());
        }
        if self.close_deadline.is_none() {
            self.close_deadline = Some(
                Instant::now()
                    .checked_add(self.policy.close_timeout())
                    .ok_or_else(|| io::Error::other("TLS close deadline overflow"))?,
            );
        }
        self.flush_tls(false)?;
        if !self.close.close_queued {
            self.tls.send_close_notify();
            self.close.close_queued = true;
        }
        self.flush_tls(false)?;
        self.socket.shutdown(Shutdown::Write)?;
        self.close.write_closed = true;
        self.stats.close_notify_sent.fetch_add(1, Ordering::AcqRel);
        self.stats
            .tcp_write_shutdowns
            .fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn wait_ready(&mut self, writing: bool) -> io::Result<()> {
        let wait = self.check(writing)?;
        // Mio's Windows WouldBlock path rearms the registered interests. A
        // silent read must not keep rearming an always-writable socket: wait
        // only for the operation that actually blocked. This owner always
        // tries nonblocking I/O before waiting, so switching interests cannot
        // lose a ready operation in the opposite direction.
        let interest = if writing {
            Interest::WRITABLE
        } else {
            Interest::READABLE
        };
        self.readiness
            .registry()
            .reregister(&mut self.socket, TLS_SOCKET_TOKEN, interest)
            .map_err(nonblocking_error)?;
        self.ready_events.clear();
        match self.readiness.poll(&mut self.ready_events, Some(wait)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(nonblocking_error(error)),
        }
        // An event may belong to the other direction. The next nonblocking
        // attempt decides actual readiness; the relay still releases its FIFO
        // turn after one bounded wait, so neither direction owns a wait loop.
        self.check(writing)?;
        Ok(())
    }
}

impl Drop for TlsServerSession {
    fn drop(&mut self) {
        // Do not convert a registered Windows socket back to blocking std I/O.
        // Deregistration and both owned handles die with the same session.
        let _deregister = self.readiness.registry().deregister(&mut self.socket);
    }
}

fn nonblocking_wait(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn nonblocking_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::TimedOut {
        // The shared blocking relay treats TimedOut as its normal polling
        // signal. A nonblocking socket timeout is instead a terminal transport
        // failure. Preserve the original OS error as source and never retry it.
        io::Error::other(error)
    } else {
        error
    }
}

impl Read for TlsServerSession {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let mut processed_record = false;
        loop {
            self.check(false)?;
            match self.tls.reader().read(output) {
                Ok(count) => {
                    if self.phase == TlsSessionPhase::Relay {
                        self.stats
                            .application_bytes_read
                            .fetch_add(count as u64, Ordering::AcqRel);
                    }
                    return Ok(count);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        if self.record_boundary.is_at_record_boundary() {
                            TlsServerEof::MissingCloseNotify
                        } else {
                            TlsServerEof::TruncatedRecord
                        },
                    ));
                }
                Err(error) => return Err(error),
            }
            if self.phase == TlsSessionPhase::Relay && processed_record {
                // A control-only or partial record cannot monopolize the
                // shared owner while the opposite direction is ready.
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let in_handshake = self.phase == TlsSessionPhase::Handshake;
            match self.flush_tls(in_handshake) {
                // Ciphertext awaiting the peer's receive capacity must not
                // prevent this same owner from consuming readable uplink.
                // Only established transient I/O waits are skipped; typed
                // cancellation/deadlines and hard write failures stay fatal.
                Err(error) if !in_handshake && self.relay_retryable_flush(&error) => {}
                Err(error) => return Err(error),
                Ok(()) => {}
            }
            self.read_record(in_handshake)?;
            processed_record = true;
        }
    }
}

impl Write for TlsServerSession {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        self.check(true)?;
        if self.close.close_queued {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS send direction is closed",
            ));
        }
        // Only pre-existing ciphertext is flushed here. Once plaintext has
        // been accepted we return exactly that count, never an error that
        // could cause a caller to replay it. The relay's flush hook then
        // progresses partial writes while yielding the FIFO gate.
        let in_handshake = self.phase == TlsSessionPhase::Handshake;
        self.flush_tls(in_handshake)?;
        let count = self.tls.writer().write(input)?;
        if !in_handshake {
            self.stats
                .application_bytes_accepted
                .fetch_add(count as u64, Ordering::AcqRel);
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_tls(self.phase == TlsSessionPhase::Handshake)
    }
}

impl RelayDuplexClient for TlsServerSession {
    fn relay_cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }
    fn relay_cancelled(&mut self) -> bool {
        self.cancelled_observed
    }
    fn relay_close_write(&mut self) -> io::Result<()> {
        self.close_write()
    }
    fn relay_flush_after_write(&mut self) -> io::Result<()> {
        self.flush_tls(false)
    }
    fn relay_finish_write(&mut self) -> io::Result<()> {
        self.close_write()
    }
    fn relay_retryable_flush(&self, error: &io::Error) -> bool {
        nonblocking_wait(error)
            && !error.get_ref().is_some_and(|inner| {
                inner.is::<TlsServerDeadline>() || inner.is::<TlsServerCancelled>()
            })
    }
    fn relay_poll(&self) -> Duration {
        self.policy.limits().cancellation_poll()
    }
}

#[derive(Default)]
struct AlpnObservation {
    observed: bool,
    first: Option<Box<[u8]>>,
    different: usize,
}

#[derive(Default)]
struct TlsRunCounters {
    tls_handshakes_completed: AtomicUsize,
    tls13_handshakes: AtomicUsize,
    tls_handshake_failures: AtomicUsize,
    tls_handshakes_cancelled: AtomicUsize,
    alpn: Mutex<AlpnObservation>,
    vless_responses_flushed: AtomicUsize,
    close_notify_received: AtomicUsize,
    close_notify_sent: AtomicUsize,
    tcp_write_shutdowns: AtomicUsize,
    read_poll_waits: AtomicUsize,
    write_poll_waits: AtomicUsize,
    application_bytes_read: AtomicU64,
    application_bytes_accepted: AtomicU64,
}

impl TlsRunCounters {
    fn record_alpn(&self, alpn: Option<&[u8]>) {
        let mut observation = self
            .alpn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !observation.observed {
            observation.observed = true;
            observation.first = alpn.map(Into::into);
        } else if observation.first.as_deref() != alpn {
            observation.different += 1;
        }
    }

    fn snapshot(&self, service: PlainVlessServerRunReport) -> TlsVlessServerRunReport {
        let alpn = self
            .alpn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        TlsVlessServerRunReport {
            service,
            tls_handshakes_completed: self.tls_handshakes_completed.load(Ordering::Acquire),
            tls13_handshakes: self.tls13_handshakes.load(Ordering::Acquire),
            tls_handshake_failures: self.tls_handshake_failures.load(Ordering::Acquire),
            tls_handshakes_cancelled: self.tls_handshakes_cancelled.load(Ordering::Acquire),
            first_negotiated_alpn: alpn.first.clone(),
            different_alpn_selections: alpn.different,
            vless_responses_flushed: self.vless_responses_flushed.load(Ordering::Acquire),
            close_notify_received: self.close_notify_received.load(Ordering::Acquire),
            close_notify_sent: self.close_notify_sent.load(Ordering::Acquire),
            tcp_write_shutdowns: self.tcp_write_shutdowns.load(Ordering::Acquire),
            read_poll_waits: self.read_poll_waits.load(Ordering::Acquire),
            write_poll_waits: self.write_poll_waits.load(Ordering::Acquire),
            application_bytes_read: self.application_bytes_read.load(Ordering::Acquire),
            application_bytes_accepted: self.application_bytes_accepted.load(Ordering::Acquire),
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/tls_vless_server_tests.rs"]
mod tests;
