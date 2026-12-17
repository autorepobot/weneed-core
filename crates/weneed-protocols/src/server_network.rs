// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Request-scoped routing, resolution and protected TCP ownership for Core servers.
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use std::io;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::DirectDialSources;
use weneed_reality_server_flight::CancellationToken;
#[cfg(any(test, feature = "experimental-vless-raw-async"))]
use weneed_reality_server_runtime::RealityTargetConnector;
#[cfg(any(
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
use weneed_routing_core::Resolver;
use weneed_routing_core::{
    Destination, DialError, Dialer, DnsResolverId, DomainName, EgressDecision, Host, Network,
    ResolveError, ResolveQuery,
};

use weneed_platform_net::connection_budget::{
    ConnectionBudget, ConnectionPermit, CoreResourceBudgets, StreamBudget, StreamPermit,
};
use weneed_platform_net::platform_network::OutboundSocket;
use crate::server_resolution::{ScopedServerResolver, ServerResolutionBackend};
use crate::{PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, ResolverScope};
#[cfg(any(
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
use weneed_platform_net::platform_network::PreparedUdpSocket;
#[cfg(any(
    feature = "transport-httpupgrade",
    feature = "transport-legacy-http",
    feature = "transport-mkcp",
    feature = "transport-quic",
    feature = "transport-xhttp"
))]
use crate::{plain_vless_tcp::PlainVlessTcpServiceError, server_resolution::RequestResolver};

/// One immutable absolute budget and the actual owning session's stop signal.
#[derive(Clone)]
pub struct ServerOperationContext {
    pub deadline: Instant,
    pub cancellation: CancellationToken,
}

impl ServerOperationContext {
    /// Checks whether this operation has been cancelled or reached its deadline.
    ///
    /// # Errors
    ///
    /// Returns [`DialError`] if cancellation is active or the deadline has passed.
    pub fn check(&self) -> Result<(), DialError> {
        if self.cancellation.is_cancelled() {
            return Err(DialError::cancelled());
        }
        if Instant::now() >= self.deadline {
            return Err(DialError::new("server network operation deadline exceeded"));
        }
        Ok(())
    }
}

/// The same platform instance and DNS backend used throughout one Core generation.
pub struct ServerNetwork {
    resolver: ServerResolutionBackend,
    platform: PlatformNetwork,
    operation_timeout: Duration,
    poll: Duration,
    streams: StreamBudget,
    resource_budgets: Option<Arc<CoreResourceBudgets>>,
    policy_enforcer: Option<Arc<crate::PolicyEnforcer>>,
    stats: Option<crate::stats_hooks::DynStatsCollector>,
    log_runtime: Option<Arc<crate::LogRuntime>>,
    event_bus: Option<Arc<crate::EventBus>>,
    vless_inbounds: Mutex<BTreeMap<Box<str>, crate::VlessInboundRuntime>>,
}

pub struct ServerTargetLease {
    #[allow(
        clippy::pub_underscore_fields,
        reason = "Public RAII drop guard retains existing ServerTargetLease field layout"
    )]
    pub _connection_permit: Option<ConnectionPermit>,
    #[allow(
        clippy::pub_underscore_fields,
        reason = "Public RAII drop guard retains existing ServerTargetLease field layout"
    )]
    pub _stream_permit: Option<StreamPermit>,
    pub policy_session: Option<crate::AdmittedPolicySession>,
    #[allow(
        clippy::pub_underscore_fields,
        reason = "Public RAII drop guard retains existing ServerTargetLease field layout"
    )]
    pub _active_conn: Option<crate::stats_hooks::ActiveConnectionGuard>,
    pub stats_kick: Option<CancellationToken>,
}

impl std::fmt::Debug for ServerTargetLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerTargetLease")
            .field("has_policy", &self.policy_session.is_some())
            .field("has_stats_kick", &self.stats_kick.is_some())
            .finish_non_exhaustive()
    }
}

impl ServerTargetLease {
    #[must_use]
    pub const fn new(
        connection_permit: Option<ConnectionPermit>,
        stream_permit: Option<StreamPermit>,
        policy_session: Option<crate::AdmittedPolicySession>,
        active_conn: Option<crate::stats_hooks::ActiveConnectionGuard>,
        stats_kick: Option<CancellationToken>,
    ) -> Self {
        Self {
            _connection_permit: connection_permit,
            _stream_permit: stream_permit,
            policy_session,
            _active_conn: active_conn,
            stats_kick,
        }
    }

    pub fn revocation_watch(&self) -> ServerTargetRevocationWatch {
        ServerTargetRevocationWatch {
            policy_watch: self
                .policy_session
                .as_ref()
                .map(crate::AdmittedPolicySession::watch),
            stats_kick: self.stats_kick.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServerTargetRevocationWatch {
    policy_watch: Option<crate::connection_policy::AdmittedPolicyWatch>,
    stats_kick: Option<CancellationToken>,
}

impl ServerTargetRevocationWatch {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.policy_watch.is_some() || self.stats_kick.is_some()
    }

    pub async fn wait_revoked(&self) {
        match (&self.policy_watch, &self.stats_kick) {
            (Some(pw), Some(sk)) => {
                tokio::select! {
                    biased;
                    () = sk.cancelled() => {},
                    () = pw.wait_cancelled_or_expired() => {},
                }
            }
            (Some(pw), None) => pw.wait_cancelled_or_expired().await,
            (None, Some(sk)) => sk.cancelled().await,
            (None, None) => std::future::pending().await,
        }
    }
}

/// A server target retains the physical reservation, its application's
/// distinct stream reservation, and any admitted policy slot until the relay closes.
pub type ServerTcpTarget<S> = OutboundSocket<S, ServerTargetLease>;

impl ServerNetwork {
    #[cfg(any(test, feature = "experimental-vless-raw-async"))]
    #[must_use]
    pub fn new(
        resolver: ServerResolutionBackend,
        platform: PlatformNetwork,
        operation_timeout: Duration,
        poll: Duration,
    ) -> Self {
        Self {
            resolver,
            platform,
            operation_timeout,
            poll,
            streams: StreamBudget::default(),
            resource_budgets: weneed_platform_net::connection_budget::current_resource_budgets(),
            policy_enforcer: None,
            stats: None,
            log_runtime: None,
            event_bus: None,
            vless_inbounds: Mutex::new(BTreeMap::new()),
        }
    }

    #[must_use]
    pub fn with_resource_budgets(mut self, budgets: Arc<CoreResourceBudgets>) -> Self {
        self.resource_budgets = Some(budgets);
        self
    }

    pub fn resource_budgets(&self) -> Option<&Arc<CoreResourceBudgets>> {
        self.resource_budgets.as_ref()
    }

    pub const fn resolution_backend(&self) -> &ServerResolutionBackend {
        &self.resolver
    }

    pub const fn platform(&self) -> &PlatformNetwork {
        &self.platform
    }

    pub fn inbound_listener_budgets(
        &self,
    ) -> (Option<Arc<CoreResourceBudgets>>, Option<Arc<ConnectionBudget>>) {
        let resource_budgets = self
            .resource_budgets
            .clone()
            .or_else(weneed_platform_net::connection_budget::current_resource_budgets);
        let inbound_budget = resource_budgets
            .as_ref()
            .map(|budgets| budgets.new_inbound_listener_budget());
        (resource_budgets, inbound_budget)
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn with_stream_limit(mut self, limit: u32) -> Self {
        self.streams = StreamBudget::bounded(limit);
        self
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn with_stream_budget(mut self, streams: StreamBudget) -> Self {
        self.streams = streams;
        self
    }

    #[must_use]
    pub fn with_policy_enforcer(mut self, enforcer: Arc<crate::PolicyEnforcer>) -> Self {
        self.policy_enforcer = Some(enforcer);
        self
    }

    pub fn policy_enforcer(&self) -> Option<&Arc<crate::PolicyEnforcer>> {
        self.policy_enforcer.as_ref()
    }

    #[must_use]
    pub fn with_stats(
        mut self,
        stats: crate::stats_hooks::DynStatsCollector,
    ) -> Self {
        self.stats = Some(stats);
        self
    }

    pub fn stats(&self) -> Option<&crate::stats_hooks::DynStatsCollector> {
        self.stats.as_ref()
    }

    pub fn register_vless_inbound(&self, tag: &str, runtime: crate::VlessInboundRuntime) {
        if tag.is_empty() {
            return;
        }
        self.vless_inbounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(tag.into(), runtime);
    }

    pub fn vless_inbounds_snapshot(
        &self,
    ) -> BTreeMap<Box<str>, crate::VlessInboundRuntime> {
        self.vless_inbounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn with_log_runtime(mut self, log_runtime: Arc<crate::LogRuntime>) -> Self {
        self.log_runtime = Some(log_runtime);
        self
    }

    pub fn log_runtime(&self) -> Option<&Arc<crate::LogRuntime>> {
        self.log_runtime.as_ref()
    }

    #[must_use]
    pub fn with_event_bus(mut self, bus: Arc<crate::EventBus>) -> Self {
        self.event_bus = Some(bus);
        self
    }

    pub fn event_bus(&self) -> Option<&Arc<crate::EventBus>> {
        self.event_bus.as_ref()
    }

    /// Reserves an application stream permit from the server stream budget.
    ///
    /// # Errors
    ///
    /// Returns [`DialError`] if the instance stream limit is exhausted.
    pub fn reserve_stream(&self) -> Result<Option<StreamPermit>, DialError> {
        self.streams.reserve().map_err(|_| DialError::new("the instance application stream limit is exhausted"))
    }

    /// Starts a new server operation context using the configured timeout budget.
    ///
    /// # Errors
    ///
    /// Returns [`DialError`] if budgets are zero, the deadline overflows, or `cancellation` is set.
    pub fn begin(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<ServerOperationContext, DialError> {
        if self.operation_timeout.is_zero() || self.poll.is_zero() {
            return Err(DialError::new(
                "server network operation requires nonzero budgets",
            ));
        }
        let deadline = Instant::now()
            .checked_add(self.operation_timeout)
            .ok_or_else(|| DialError::new("server network operation deadline overflow"))?;
        Self::begin_with_deadline(cancellation, deadline)
    }

    /// Uses a transport's already running establishment budget without
    /// granting a fresh interval after authentication finishes.
    ///
    /// # Errors
    ///
    /// Returns [`DialError`] if `cancellation` is active or `deadline` has already elapsed.
    pub fn begin_with_deadline(
        cancellation: &CancellationToken,
        deadline: Instant,
    ) -> Result<ServerOperationContext, DialError> {
        let context = ServerOperationContext {
            deadline,
            cancellation: cancellation.clone(),
        };
        context.check()?;
        Ok(context)
    }

    pub fn scoped_resolver(&self, context: &ServerOperationContext) -> ScopedServerResolver {
        self.resolver
            .scoped(context.deadline, &context.cancellation)
    }

    pub fn resolver_scope(&self) -> ResolverScope {
        self.platform.network_authority().resolver_scope()
    }

    pub fn dialer<'a>(
        &'a self,
        context: &'a ServerOperationContext,
        source: Option<IpAddr>,
    ) -> ServerScopedDialer<'a> {
        ServerScopedDialer {
            network: self,
            context,
            source,
            domain_resolver: None,
            dial_sources: DirectDialSources::default(),
            egress: None,
            resolved_addresses: &[],
            resolver_scope: None,
        }
    }

    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub fn udp_resolver(&self, context: &ServerOperationContext) -> RequestResolver {
        RequestResolver::new(
            self.resolver.clone(),
            self.platform.network_authority().clone(),
            context.deadline,
            &context.cancellation,
            None,
        )
    }

    fn target_address_no_delay(
        &self,
        target: &Destination,
        context: &ServerOperationContext,
        egress: Option<&Arc<weneed_routing_core::EgressFilter>>,
        resolve: impl FnOnce(&DomainName) -> Result<Vec<IpAddr>, ResolveError>,
    ) -> Result<SocketAddr, (DialError, Duration)> {
        context.check().map_err(|err| (err, Duration::ZERO))?;
        let mut invalid_nat64 = false;
        let mut max_reject_delay = Duration::ZERO;
        let mut allows = |ip: IpAddr| {
            let (decision, delay) =
                egress.map_or((EgressDecision::Allow, Duration::ZERO), |filter| {
                    match target.network() {
                        Network::Tcp => {
                            weneed_config_adapter::InboundAccessControl::evaluate_egress_tcp(
                                filter,
                                ip,
                                target.port(),
                            )
                        }
                        Network::Udp => {
                            weneed_config_adapter::InboundAccessControl::evaluate_egress_udp(
                                filter,
                                ip,
                                target.port(),
                            )
                        }
                    }
                });
            match decision {
                EgressDecision::Allow => true,
                EgressDecision::InvalidNat64Format => {
                    invalid_nat64 = true;
                    false
                }
                EgressDecision::Denied => {
                    max_reject_delay = max_reject_delay.max(delay);
                    false
                }
            }
        };
        let ip = match target.host() {
            Host::Ip(ip) => allows(*ip).then_some(*ip),
            Host::Domain(domain) => {
                // System DNS is limited to explicit AllowAll. Protected
                // sockets use the configured DNS backend.
                if !self.resolver.is_configured() && !self.platform.is_explicit_allow_all() {
                    return Err((
                        DialError::new(
                            "server domain dial with custom platform protection requires configured DNS",
                        ),
                        Duration::ZERO,
                    ));
                }
                resolve(domain)
                    .map_err(|err| (map_server_resolution_error(err), Duration::ZERO))?
                    .into_iter()
                    .find(|ip| allows(*ip))
            }
        };
        let ip = ip.ok_or_else(|| {
            let err = DialError::new(if invalid_nat64 {
                "direct egress rejected noncanonical NAT64 address format"
            } else if matches!(target.host(), Host::Ip(_)) {
                "direct egress denied the target"
            } else {
                "server target resolution has no permitted address"
            });
            let delay = if invalid_nat64 {
                Duration::ZERO
            } else {
                max_reject_delay
            };
            (err, delay)
        })?;
        context.check().map_err(|err| (err, Duration::ZERO))?;
        Ok(SocketAddr::new(ip, target.port()))
    }

    fn sleep_egress_reject_delay(
        &self,
        delay: Duration,
        context: &ServerOperationContext,
    ) -> Result<(), DialError> {
        if delay.is_zero() {
            return Ok(());
        }
        let until = Instant::now()
            .checked_add(delay)
            .map_or(context.deadline, |target| target.min(context.deadline));
        let step = self
            .poll
            .clamp(Duration::from_millis(1), Duration::from_millis(25));
        loop {
            context.check()?;
            let now = Instant::now();
            if now >= until {
                return Ok(());
            }
            std::thread::sleep(until.saturating_duration_since(now).min(step));
        }
    }

    fn target_addresses(
        &self,
        target: &Destination,
        context: &ServerOperationContext,
        egress: Option<&Arc<weneed_routing_core::EgressFilter>>,
        resolved: &[IpAddr],
        lookup: impl FnOnce(&DomainName) -> Result<Vec<IpAddr>, ResolveError>,
    ) -> Result<Vec<SocketAddr>, DialError> {
        if resolved.is_empty() {
            return match self.target_address_no_delay(target, context, egress, lookup) {
                Ok(address) => Ok(vec![address]),
                Err((err, delay)) => {
                    self.sleep_egress_reject_delay(delay, context)?;
                    Err(err)
                }
            };
        }
        let mut addresses = Vec::with_capacity(resolved.len());
        let mut error = DialError::new("server target resolution has no permitted address");
        let mut max_delay = Duration::ZERO;
        for ip in resolved {
            context.check()?;
            let candidate = Destination::new(target.network(), Host::Ip(*ip), target.port());
            match self.target_address_no_delay(&candidate, context, egress, |_| {
                Err(ResolveError::EmptyResponse)
            }) {
                Ok(address) => addresses.push(address),
                Err((rejected, delay)) => {
                    error = rejected;
                    max_delay = max_delay.max(delay);
                }
            }
        }
        if addresses.is_empty() {
            self.sleep_egress_reject_delay(max_delay, context)?;
            Err(error)
        } else {
            Ok(addresses)
        }
    }

    /// Validates platform network coverage for Freedom UDP sockets.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformNetworkError`] if Freedom UDP protection coverage is incomplete.
    #[cfg(any(feature = "transport-mkcp", feature = "transport-quic"))]
    pub fn validate_application_udp(&self) -> Result<(), PlatformNetworkError> {
        self.platform
            .validate_coverage(&[PlatformNetworkPurpose::FreedomUdp])
    }

    /// Resolves and binds a protected UDP socket for an application target.
    ///
    /// # Errors
    ///
    /// Returns [`PlainVlessTcpServiceError`] if resolution, egress filtering, resolver-scope
    /// validation, or UDP socket preparation fails.
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    #[allow(
        clippy::too_many_arguments,
        reason = "The UDP owner applies one resolved dial policy"
    )]
    pub fn prepare_application_udp(
        &self,
        target: &Destination,
        context: &ServerOperationContext,
        source: Option<IpAddr>,
        domain_resolver: Option<DnsResolverId>,
        dial_sources: DirectDialSources,
        egress: Option<&Arc<weneed_routing_core::EgressFilter>>,
        resolver: &RequestResolver,
        resolved_ips: &[IpAddr],
    ) -> Result<PreparedUdpSocket, PlainVlessTcpServiceError> {
        let addresses =
            self.target_addresses(target, context, egress, resolved_ips, |domain| match domain_resolver {
                Some(selected) => resolver.lookup_named(selected, domain, ResolveQuery::BOTH),
                None => resolver.lookup_dial_target(domain, ResolveQuery::BOTH),
            });
        context
            .check()
            .map_err(PlainVlessTcpServiceError::Network)?;
        self.check_udp_scope(resolver)?;
        let addresses = addresses.map_err(PlainVlessTcpServiceError::Network)?;
        let count = addresses.len();
        for (index, address) in addresses.into_iter().enumerate() {
            let source = dial_sources.for_address(address.ip()).or(source);
            let socket = self.platform.prepare_udp_connect(
                address,
                source,
                crate::tcp_session::address_attempt_deadline(context.deadline, count - index),
                &context.cancellation,
                resolver.used_scope(),
            );
            match socket {
                Err(PlatformNetworkError::Connect { .. } | PlatformNetworkError::DeadlineExceeded)
                    if index + 1 < count => {}
                result => return result.map_err(PlainVlessTcpServiceError::UdpPlatform),
            }
        }
        Err(PlainVlessTcpServiceError::Network(DialError::new("server target resolution has no permitted address")))
    }

    /// Validates that any DNS scope used by `resolver` is still admitted by the platform authority.
    ///
    /// # Errors
    ///
    /// Returns [`PlainVlessTcpServiceError`] if resolver-scope admission fails.
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub fn check_udp_scope(
        &self,
        resolver: &RequestResolver,
    ) -> Result<(), PlainVlessTcpServiceError> {
        resolver
            .validate_used_scope()
            .map_err(PlatformNetworkError::NetworkAdmission)
            .map_err(PlainVlessTcpServiceError::UdpPlatform)
    }

    /// Observation belongs to the Reality handshake, before any VLESS route.
    /// It has its own existing phase deadline and no Freedom source binding.
    #[cfg(any(test, feature = "experimental-vless-raw-async"))]
    pub fn reality_connector(&self) -> Arc<dyn RealityTargetConnector> {
        Arc::new(PlatformRealityTargetConnector {
            platform: self.platform.clone(),
        })
    }

    /// Same protect/bind/connect transaction as the synchronous observation
    /// connector, with readiness and cancellation driven by the session task.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if socket reservation, platform connect, timeout, or cancellation occurs.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub async fn connect_reality_tokio(
        &self,
        target: SocketAddr,
        deadline: Instant,
        cancellation: &CancellationToken,
    ) -> io::Result<OutboundSocket<tokio::net::TcpStream>> {
        let permit = self.platform.reserve_outbound_socket().map_err(io::Error::other)?;
        self.platform
            .connect_tcp_tokio_event(
                PlatformNetworkPurpose::RealityTcp,
                target,
                None,
                deadline,
                || {
                    if cancellation.is_cancelled() {
                        Err(PlatformNetworkError::Cancelled)
                    } else if Instant::now() >= deadline {
                        Err(PlatformNetworkError::DeadlineExceeded)
                    } else {
                        Ok(())
                    }
                },
                cancellation.cancelled(),
            )
            .await
            .map(|stream| OutboundSocket::new(stream, permit))
            .map_err(|error| {
                if error == PlatformNetworkError::Cancelled {
                    return io::Error::new(
                        io::ErrorKind::Interrupted,
                        weneed_reality_server_runtime::DeadlineError::Cancelled {
                            phase: weneed_reality_server_runtime::FlightPhase::TargetDial,
                        },
                    );
                }
                let kind = match error {
                    PlatformNetworkError::DeadlineExceeded => io::ErrorKind::TimedOut,
                    PlatformNetworkError::PolicyDenied { .. } => io::ErrorKind::PermissionDenied,
                    _ => io::ErrorKind::Other,
                };
                io::Error::new(kind, error)
            })
    }
}

pub struct ServerScopedDialer<'a> {
    network: &'a ServerNetwork,
    context: &'a ServerOperationContext,
    source: Option<IpAddr>,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
    egress: Option<&'a Arc<weneed_routing_core::EgressFilter>>,
    resolved_addresses: &'a [IpAddr],
    resolver_scope: Option<ResolverScope>,
}

impl<'a> ServerScopedDialer<'a> {
    #[must_use]
    pub fn with_resolved_addresses(mut self, addresses: &'a [IpAddr], scope: ResolverScope) -> Self {
        self.resolved_addresses = addresses;
        self.resolver_scope = (!addresses.is_empty()).then_some(scope);
        self
    }

    #[must_use]
    pub fn with_direct_policy(
        mut self,
        domain_resolver: Option<DnsResolverId>,
        dial_sources: DirectDialSources,
        egress: Option<&'a Arc<weneed_routing_core::EgressFilter>>,
    ) -> Self {
        self.domain_resolver = domain_resolver;
        self.dial_sources = dial_sources;
        self.egress = egress;
        self
    }
}

impl Dialer for ServerScopedDialer<'_> {
    type Connection = OutboundSocket<TcpStream>;

    fn dial(&self, target: &Destination) -> Result<Self::Connection, DialError> {
        self.context.check()?;
        if target.network() != Network::Tcp {
            return Err(DialError::new("server platform dial only supports TCP"));
        }
        let addresses = self
            .network
            .target_addresses(target, self.context, self.egress, self.resolved_addresses, |domain| {
                match self.domain_resolver {
                    Some(selected) => self.network.resolver.lookup_with_context_selected(
                        domain,
                        ResolveQuery::BOTH,
                        Some(selected),
                        self.context.deadline,
                        &self.context.cancellation,
                        None,
                    ),
                    None => self.network.resolver.lookup_dial_target_with_context(
                        domain,
                        ResolveQuery::BOTH,
                        self.context.deadline,
                        &self.context.cancellation,
                    ),
                }
            })?;
        let count = addresses.len();
        for (index, address) in addresses.into_iter().enumerate() {
            self.context.check()?;
            let source = self.dial_sources.for_address(address.ip()).or(self.source);
            let platform = &self.network.platform;
            let permit = platform.reserve_outbound_socket().map_err(map_server_platform_error)?;
            let deadline = crate::tcp_session::address_attempt_deadline(self.context.deadline, count - index);
            let connected = if let Some(scope) = self.resolver_scope {
                platform.connect_tcp_with_lease_scoped(
                    PlatformNetworkPurpose::FreedomTcp, address, source, deadline, self.network.poll,
                    &self.context.cancellation, Some(scope),
                ).map(|(stream, _)| stream)
            } else {
                platform.connect_tcp(
                    PlatformNetworkPurpose::FreedomTcp, address, source, deadline, self.network.poll,
                    &self.context.cancellation,
                )
            };
            let stream = match connected {
                Ok(stream) => stream,
                Err(PlatformNetworkError::Connect { .. } | PlatformNetworkError::DeadlineExceeded)
                    if index + 1 < count => continue,
                Err(error) => return Err(map_server_platform_error(error)),
            };
            if self.egress.is_some()
                && stream.peer_addr().ok().map(crate::tcp_session::canonical_socket)
                    != Some(crate::tcp_session::canonical_socket(address))
            {
                return Err(DialError::new("direct egress peer differs from the permitted address"));
            }
            if let Some(scope) = self.resolver_scope {
                platform.network_authority().publish_resolution(scope, ())
                    .map_err(PlatformNetworkError::NetworkAdmission)
                    .map_err(map_server_platform_error)?;
            }
            return Ok(OutboundSocket::new(stream, permit));
        }
        Err(DialError::new("server target resolution has no permitted address"))
    }
}

fn map_server_resolution_error(error: ResolveError) -> DialError {
    match error {
        ResolveError::Cancelled => DialError::cancelled(),
        error => DialError::new(format!("server target resolution failed: {error}")),
    }
}

fn map_server_platform_error(error: PlatformNetworkError) -> DialError {
    match error {
        PlatformNetworkError::Cancelled => DialError::cancelled(),
        error => DialError::new(error.to_string()),
    }
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
struct PlatformRealityTargetConnector {
    platform: PlatformNetwork,
}

#[cfg(any(test, feature = "experimental-vless-raw-async"))]
impl RealityTargetConnector for PlatformRealityTargetConnector {
    fn reserve_target_socket(&self) -> io::Result<Option<Box<dyn Send + Sync>>> {
        self.platform
            .reserve_outbound_socket()
            .map(|permit| permit.map(|permit| Box::new(permit) as Box<dyn Send + Sync>))
            .map_err(io::Error::other)
    }

    fn connect(
        &self,
        address: SocketAddr,
        deadline: Instant,
        poll: Duration,
        cancellation: &CancellationToken,
    ) -> io::Result<TcpStream> {
        self.platform
            .connect_tcp(
                PlatformNetworkPurpose::RealityTcp,
                address,
                None,
                deadline,
                poll,
                cancellation,
            )
            .map_err(|error| {
                if error == PlatformNetworkError::Cancelled {
                    return io::Error::new(
                        io::ErrorKind::Interrupted,
                        weneed_reality_server_runtime::DeadlineError::Cancelled {
                            phase: weneed_reality_server_runtime::FlightPhase::TargetDial,
                        },
                    );
                }
                let kind = match error {
                    PlatformNetworkError::DeadlineExceeded => io::ErrorKind::TimedOut,
                    PlatformNetworkError::PolicyDenied { .. } => io::ErrorKind::PermissionDenied,
                    _ => io::ErrorKind::Other,
                };
                io::Error::new(kind, error)
            })
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/server_network_tests.rs"]
mod tests;
