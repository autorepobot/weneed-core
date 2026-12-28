// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
#[cfg(test)]
use std::io;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use weneed_reality_server_flight::CancellationToken;
use weneed_config_adapter::{
    DirectDialSources, DomainStrategyPlan, InboundHandlerPlan, OutboundHandlerPlan, OutboundProtocolPlan, RoutingPlan,
    SendThroughAddressPlan,
};
use weneed_routing_core::{
    AddressSelector, Destination, DestinationError, DialError, Dialer, DnsResolverId, DomainName,
    FreedomStrategy, Host, InboundIdentity, InboundProtocol, InboundUser, IngressContext,
    Network, OutboundError, OutboundHandler, OutboundOutcome, ResolveError,
    ResolveQuery, Resolver, RouteError, Router, dispatch,
};
use weneed_vless_wire::Address;
use weneed_vless_session::AuthenticatedAccount;

#[cfg(feature = "experimental-vless-raw-async")]
use weneed_stream_transport::vless_encryption_handshake::ServerEncryptionRuntime;
use weneed_platform_net::platform_network::OutboundSocket;
use crate::server_network::{ServerTargetLease, ServerTcpTarget};
use crate::{
    AcceptedVlessInbound, VlessInboundRuntime, VlessRuntimeBuildError, VlessRuntimeError,
};

#[cfg(any(test, feature = "test-support"))]
#[path = "vless_codec_peer.rs"]
mod codec_peer;
#[cfg(any(test, feature = "test-support"))]
pub use codec_peer::{PlainVlessTcpServiceTermination, relay_encrypted_tcp};

/// Failure while composing the first executable plain-VLESS TCP service.
#[derive(Debug)]
pub enum PlainVlessTcpServiceBuildError {
    /// The selected inbound cannot run with the plain VLESS body semantics.
    Vless(VlessRuntimeBuildError),
    /// There is no official first outbound to use as the default.
    NoOutboundHandlers,
    /// An enabled sniffer would change routing or destination semantics.
    UnsupportedInboundSniffing,
    /// This service can consume only a VLESS inbound plan.
    UnsupportedInboundProtocol,
    /// A non-empty outbound tag is ambiguous, matching official manager rejection.
    DuplicateOutboundTag(Box<str>),
    /// The validated plan contains behavior this executable slice cannot honor.
    UnsupportedOutboundFeature {
        outbound_index: usize,
        feature: &'static str,
    },
}

impl fmt::Display for PlainVlessTcpServiceBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vless(error) => error.fmt(formatter),
            Self::NoOutboundHandlers => {
                formatter.write_str("plain VLESS TCP service requires at least one outbound")
            }
            Self::UnsupportedInboundSniffing => formatter
                .write_str("enabled inbound sniffing is not implemented by the plain TCP service"),
            Self::UnsupportedInboundProtocol => {
                formatter.write_str("plain VLESS TCP service requires a VLESS inbound")
            }
            Self::DuplicateOutboundTag(tag) => {
                write!(formatter, "duplicate outbound tag: {tag}")
            }
            Self::UnsupportedOutboundFeature {
                outbound_index,
                feature,
            } => write!(
                formatter,
                "outbound {outbound_index} requires unsupported feature {feature}"
            ),
        }
    }
}

impl Error for PlainVlessTcpServiceBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Vless(error) => Some(error),
            Self::NoOutboundHandlers
            | Self::UnsupportedInboundSniffing
            | Self::UnsupportedInboundProtocol
            | Self::DuplicateOutboundTag(_)
            | Self::UnsupportedOutboundFeature { .. } => None,
        }
    }
}

impl From<VlessRuntimeBuildError> for PlainVlessTcpServiceBuildError {
    fn from(error: VlessRuntimeBuildError) -> Self {
        Self::Vless(error)
    }
}

/// Per-connection failure before or during plain-VLESS TCP execution.
#[derive(Debug)]
pub enum PlainVlessTcpServiceError {
    /// VLESS authentication or a consuming header transition failed.
    Vless(VlessRuntimeError),
    /// The VLESS wire destination was not a valid routable target.
    Destination(DestinationError),
    /// Routing failed, including required DNS failure.
    Route(RouteError),
    /// A matching rule named an outbound that was not configured.
    UnknownOutboundTag(Box<str>),
    /// Freedom preparation or its single dial attempt failed.
    Outbound(OutboundError),
    /// The explicit server network lifetime could not begin or was lost.
    Network(DialError),
    /// A platform admission or physical UDP establishment step failed.
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    UdpPlatform(crate::PlatformNetworkError),
}

impl fmt::Display for PlainVlessTcpServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vless(error) => error.fmt(formatter),
            Self::Destination(error) => write!(formatter, "invalid VLESS destination: {error}"),
            Self::Route(error) => error.fmt(formatter),
            Self::UnknownOutboundTag(tag) => write!(formatter, "unknown outbound tag: {tag}"),
            Self::Outbound(error) => error.fmt(formatter),
            Self::Network(error) => write!(formatter, "server network operation failed: {error}"),
            #[cfg(any(
                feature = "transport-httpupgrade",
                feature = "transport-legacy-http",
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp"
            ))]
            Self::UdpPlatform(error) => write!(formatter, "VLESS UDP target: {error}"),
        }
    }
}

impl Error for PlainVlessTcpServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Vless(error) => Some(error),
            Self::Destination(error) => Some(error),
            Self::Route(error) => Some(error),
            Self::UnknownOutboundTag(_) => None,
            Self::Outbound(error) => Some(error),
            Self::Network(error) => Some(error),
            #[cfg(any(
                feature = "transport-httpupgrade",
                feature = "transport-legacy-http",
                feature = "transport-mkcp",
                feature = "transport-quic",
                feature = "transport-xhttp"
            ))]
            Self::UdpPlatform(error) => Some(error),
        }
    }
}

impl From<VlessRuntimeError> for PlainVlessTcpServiceError {
    fn from(error: VlessRuntimeError) -> Self {
        Self::Vless(error)
    }
}

impl From<DestinationError> for PlainVlessTcpServiceError {
    fn from(error: DestinationError) -> Self {
        Self::Destination(error)
    }
}

impl From<RouteError> for PlainVlessTcpServiceError {
    fn from(error: RouteError) -> Self {
        Self::Route(error)
    }
}

impl From<OutboundError> for PlainVlessTcpServiceError {
    fn from(error: OutboundError) -> Self {
        Self::Outbound(error)
    }
}

/// Immutable application handler for Reality-authenticated VLESS TCP.
///
/// The service preserves official first-outbound default selection only when
/// routing returns `Ok(None)`. Routing errors, unknown tags, unsupported
/// features, and failed dials are terminal and never become an implicit direct
/// connection.
pub struct VlessTcpService<R, D, S> {
    inbound: VlessInboundRuntime,
    identity: InboundIdentity,
    #[cfg(feature = "experimental-vless-raw-async")]
    listener_tcp_no_delay: bool,
    route_id_from_uuid: bool,
    router: Option<Router<SharedResolver<R>>>,
    resolver: SharedResolver<R>,
    dialer: D,
    selector: S,
    outbounds: Vec<ServiceOutbound>,
    network: Option<Arc<crate::server_network::ServerNetwork>>,
    policy_enforcer: Option<Arc<crate::PolicyEnforcer>>,
    log_runtime: Option<Arc<crate::LogRuntime>>,
    event_bus: Option<Arc<crate::EventBus>>,
    inbound_policy: Option<Box<str>>,
    process_lookup: weneed_platform_net::process_info::ProcessLookupGate,
}

impl<R, D, S> VlessTcpService<R, D, S>
where
    R: Resolver,
{
    #[must_use]
    pub fn log_runtime(&self) -> Option<&Arc<crate::LogRuntime>> {
        self.log_runtime.as_ref()
    }

    #[must_use]
    pub fn inbound_tag(&self) -> &str {
        self.identity.tag()
    }

    // Standalone TCP listeners use the service's inbound plan. The Core
    // frontend instead owns the physical socket, including SNI handoffs.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(crate) const fn listener_tcp_no_delay(&self) -> bool {
        self.listener_tcp_no_delay
    }

    /// Builds one application handler from validated official plans.
    ///
    /// Disabled outer Mux settings remain a no-op for this TCP-only slice.
    /// Every effective field without runtime ownership fails at construction.
    ///
    /// # Errors
    ///
    /// Rejects unsupported VLESS body semantics, enabled sniffing, absent or
    /// ambiguous outbounds, and effective outbound behavior not implemented by
    /// this first Freedom/Blackhole service.
    pub fn from_plans(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
    ) -> Result<Self, PlainVlessTcpServiceBuildError> {
        Self::from_plans_with_network(
            inbound, outbounds, routing, resolver, dialer, selector, None,
        )
    }

    /// Builds a VLESS TCP service from validated plans with an optional shared [`crate::server_network::ServerNetwork`].
    ///
    /// # Errors
    /// Returns [`PlainVlessTcpServiceBuildError`] if sniffing is unsupported, no outbounds are configured,
    /// outbound tags duplicate, or an inbound/outbound feature is unsupported.
    pub fn from_plans_with_network(
        inbound: &InboundHandlerPlan,
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        dialer: D,
        selector: S,
        network: Option<Arc<crate::server_network::ServerNetwork>>,
    ) -> Result<Self, PlainVlessTcpServiceBuildError> {
        if inbound
            .sniffing()
            .is_some_and(weneed_config_adapter::SniffingPlan::enabled)
        {
            return Err(PlainVlessTcpServiceBuildError::UnsupportedInboundSniffing);
        }
        if outbounds.is_empty() {
            return Err(PlainVlessTcpServiceBuildError::NoOutboundHandlers);
        }

        let vless = inbound
            .vless()
            .ok_or(PlainVlessTcpServiceBuildError::UnsupportedInboundProtocol)?;
        let identity = InboundIdentity::new(inbound.tag(), InboundProtocol::Vless);
        #[cfg(feature = "experimental-vless-raw-async")]
        let listener_tcp_no_delay = inbound.socket_options().tcp_no_delay.unwrap_or(true);
        let inbound_policy = inbound.policy().map(Into::into);
        let route_id_from_uuid = vless.route_id_from_uuid();
        let policy_enforcer = network
            .as_ref()
            .and_then(|net| net.policy_enforcer().cloned());
        let inbound = match &policy_enforcer {
            Some(enforcer) => VlessInboundRuntime::from_plan(vless)?.with_clock(Arc::clone(enforcer.clock())),
            None => VlessInboundRuntime::from_plan(vless)?,
        };
        if let Some(net) = &network {
            net.register_vless_inbound(identity.tag(), inbound.clone());
        }
        let mut runtime_outbounds = Vec::with_capacity(outbounds.len());
        for (outbound_index, outbound) in outbounds.iter().enumerate() {
            if !outbound.tag().is_empty()
                && runtime_outbounds
                    .iter()
                    .any(|candidate: &ServiceOutbound| candidate.tag.as_ref() == outbound.tag())
            {
                return Err(PlainVlessTcpServiceBuildError::DuplicateOutboundTag(
                    outbound.tag().to_owned().into_boxed_str(),
                ));
            }
            runtime_outbounds.push(build_service_outbound(
                outbound,
                outbound_index,
                network.is_some(),
            )?);
        }

        let resolver = SharedResolver::new(resolver);
        let router = routing.map(|plan| plan.build_router(resolver.clone()));
        let process_lookup = weneed_platform_net::process_info::ProcessLookupGate::from_routing(routing);
        let log_runtime = network
            .as_ref()
            .and_then(|net| net.log_runtime().cloned());
        let event_bus = network
            .as_ref()
            .and_then(|net| net.event_bus().cloned());
        Ok(Self {
            inbound,
            identity,
            #[cfg(feature = "experimental-vless-raw-async")]
            listener_tcp_no_delay,
            route_id_from_uuid,
            router,
            resolver,
            dialer,
            selector,
            outbounds: runtime_outbounds,
            network,
            policy_enforcer,
            log_runtime,
            event_bus,
            inbound_policy,
            process_lookup,
        })
    }

    #[must_use]
    pub fn with_policy_enforcer(mut self, enforcer: Arc<crate::PolicyEnforcer>) -> Self {
        self.inbound = self.inbound.with_clock(Arc::clone(enforcer.clock()));
        self.policy_enforcer = Some(enforcer);
        self
    }

    #[cfg(test)]
    fn selected_outbound(
        &self,
        target: &Destination,
    ) -> Result<&ServiceOutbound, PlainVlessTcpServiceError> {
        self.selected_route(target, &self.resolver, None, None)
            .map(|route| route.outbound)
    }

    fn emit_route_observations(
        &self,
        outbound: &ServiceOutbound,
        decision: &weneed_routing_core::RouteDecision,
        peer: Option<SocketAddr>,
        authenticated: Option<&AuthenticatedAccount>,
    ) {
        if authenticated.is_some()
            && let Some(asn) = decision.matched_asn()
        {
            let target_label = crate::stats_hooks::format_destination(decision.dial_target());
            eprintln!(
                "route: outbound={} target={target_label} matched_asn={asn}",
                outbound.tag
            );
        }
        if let Some(log) = &self.log_runtime
            && log.access_enabled()
        {
            log.emit_access(&crate::AccessLogRecord {
                inbound_tag: self.identity.tag(),
                outbound_tag: outbound.tag.as_ref(),
                network: decision.dial_target().network(),
                source: peer,
                target: decision.dial_target(),
                action: "route",
                audit_tags: decision.audit_tags(),
                matched_asn: decision.matched_asn(),
                result: "accepted",
            });
        }
        if !decision.audit_tags().is_empty()
            && let Some(bus) = &self.event_bus
        {
            let ip_mask = self
                .log_runtime
                .as_ref()
                .map_or(weneed_config_adapter::NativeIpMask::Partial, |l| l.access_ip_mask());
            let masked_source = peer.map_or_else(
                || "-".to_owned(),
                |addr| weneed_platform_net::log_runtime::mask_socket_addr(addr, ip_mask),
            );
            let masked_target =
                weneed_platform_net::log_runtime::mask_destination(decision.dial_target(), ip_mask);
            let network = match decision.dial_target().network() {
                weneed_routing_core::Network::Tcp => "tcp",
                weneed_routing_core::Network::Udp => "udp",
            };
            bus.publish_audit(
                self.identity.tag(),
                outbound.tag.as_ref(),
                network,
                &masked_source,
                &masked_target,
                decision.audit_tags(),
            );
        }
    }

    fn default_outbound(&self) -> Result<&ServiceOutbound, PlainVlessTcpServiceError> {
        self.outbounds
            .first()
            .ok_or_else(|| PlainVlessTcpServiceError::UnknownOutboundTag(Box::from("")))
    }

    fn emit_default_access(&self, outbound: &ServiceOutbound, target: &Destination, peer: Option<SocketAddr>) {
        if let Some(log) = &self.log_runtime
            && log.access_enabled()
        {
            log.emit_access(&crate::AccessLogRecord {
                inbound_tag: self.identity.tag(),
                outbound_tag: outbound.tag.as_ref(),
                network: target.network(),
                source: peer,
                target,
                action: "route",
                audit_tags: &[],
                matched_asn: None,
                result: "accepted",
            });
        }
    }

    fn selected_route<Q: Resolver>(
        &self,
        target: &Destination,
        resolver: &Q,
        peer: Option<SocketAddr>,
        authenticated: Option<&AuthenticatedAccount>,
    ) -> Result<ServiceRoute<'_>, PlainVlessTcpServiceError> {
        let Some(router) = &self.router else {
            let outbound = self.default_outbound()?;
            self.emit_default_access(outbound, target, peer);
            return Ok(ServiceRoute::direct(outbound, target));
        };
        let user = authenticated.map(|authenticated| {
            let account = authenticated.account();
            InboundUser::Vless {
                uuid: account.user_id(),
                name: account.name().unwrap_or_else(|| account.email()),
            }
        });
        let route_id = authenticated.filter(|_| self.route_id_from_uuid)
            .map(|authenticated| authenticated.route_token().as_u16());
        let mut ingress = IngressContext {
            source: peer,
            inbound: Some(&self.identity),
            user,
            route_id,
            ..IngressContext::default()
        };
        let resolved_owner = self.process_lookup.lookup(
            target.network(),
            ingress.source,
            ingress.source_rewritten,
        );
        weneed_platform_net::process_info::enrich_ingress(&mut ingress, resolved_owner.as_ref());
        let decision = match router.pick_route_with_ingress(target, resolver, ingress) {
            Ok(Some(decision)) => decision,
            Ok(None) => {
                let outbound = self.default_outbound()?;
                self.emit_default_access(outbound, target, peer);
                return Ok(ServiceRoute::direct(outbound, target));
            }
            Err(error) => {
                if matches!(error, weneed_routing_core::RouteError::Rejected)
                    && let Some(log) = &self.log_runtime
                    && log.access_enabled()
                {
                    log.emit_access(&crate::AccessLogRecord {
                        inbound_tag: self.identity.tag(),
                        outbound_tag: "",
                        network: target.network(),
                        source: peer,
                        target,
                        action: "reject",
                        audit_tags: &[],
                        matched_asn: None,
                        result: "rejected",
                    });
                }
                return Err(error.into());
            }
        };
        self.outbounds
            .iter()
            .find(|outbound| outbound.tag.as_ref() == decision.outbound_tag())
            .map(|outbound| {
                self.emit_route_observations(outbound, &decision, peer, authenticated);
                ServiceRoute {
                    outbound,
                    target: decision.dial_target().clone(),
                    addresses: decision.dial_addresses().to_vec(),
                    #[cfg(feature = "transport-xhttp")]
                    udp_idle_override: decision.options().udp_timeout_secs,
                }
            })
            .ok_or_else(|| {
                PlainVlessTcpServiceError::UnknownOutboundTag(
                    decision.outbound_tag().to_owned().into_boxed_str(),
                )
            })
    }

    #[cfg(feature = "experimental-h1-async")]
    pub const fn inbound_for_async_h1(&self) -> &VlessInboundRuntime {
        &self.inbound
    }

    /// Reuse the existing route and outbound policy before an owned async dial.
    ///
    /// # Errors
    /// Returns destination, routing, DNS resolution, or outbound preparation failures.
    #[cfg(feature = "experimental-h1-async")]
    pub fn prepare_async_h1_target(
        &self,
        destination: Option<&weneed_vless_wire::Destination>,
        account: &AuthenticatedAccount,
    ) -> Result<weneed_routing_core::OutboundPreparation, PlainVlessTcpServiceError>
    where
        S: AddressSelector,
    {
        let target = routing_destination(destination)?;
        let ServiceRoute { outbound, target, .. } =
            match self.selected_route(&target, &self.resolver, None, Some(account)) {
                Err(PlainVlessTcpServiceError::Route(RouteError::Rejected)) => {
                    return Ok(weneed_routing_core::OutboundPreparation::Blocked { target });
                }
                result => result?,
            };
        weneed_routing_core::prepare_outbound(
            outbound.handler,
            &target,
            &self.resolver,
            &self.selector,
        )
        .map_err(PlainVlessTcpServiceError::from)
    }
}

impl<R, D, S> VlessTcpService<R, D, S>
where
    R: Resolver,
    D: Dialer<Connection = TcpStream>,
    S: AddressSelector,
{
    /// Authenticates, routes, and dials once over an arbitrary blocking duplex
    /// stream without sending the VLESS response.
    ///
    /// This is the shared application boundary for raw Reality and XHTTP. It
    /// deliberately leaves response commitment and body relay to each
    /// transport because they have different resource-preparation,
    /// cancellation, and physical-stream ownership requirements.
    ///
    /// # Errors
    /// Returns VLESS authentication, policy, routing, DNS, or dial failures.
    pub fn dispatch_stream<T>(
        &self,
        stream: T,
    ) -> Result<VlessTcpDispatch<T>, PlainVlessTcpServiceError>
    where
        T: Read + Write,
    {
        self.dispatch_stream_with_cancellation(stream, None, None)
    }

    /// Authenticates, routes, and dials once with optional cancellation and peer address.
    ///
    /// # Errors
    /// Returns VLESS authentication, policy, routing, DNS, or dial failures.
    pub fn dispatch_stream_with_cancellation<T: Read + Write>(
        &self,
        stream: T,
        cancellation: Option<&CancellationToken>,
        peer: Option<SocketAddr>,
    ) -> Result<VlessTcpDispatch<T>, PlainVlessTcpServiceError> {
        self.dispatch_stream_options(stream, cancellation, None, peer)
    }

    /// Ordinary TLS inherits its accept-to-established deadline through the
    /// same scoped route, resolver and platform dialer used by the other servers.
    ///
    /// # Errors
    /// Returns VLESS authentication, policy, routing, DNS, deadline, or dial failures.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn dispatch_stream_with_deadline<T: Read + Write>(
        &self,
        stream: T,
        cancellation: &CancellationToken,
        deadline: Instant,
        peer: Option<SocketAddr>,
    ) -> Result<VlessTcpDispatch<T>, PlainVlessTcpServiceError> {
        self.dispatch_stream_options(stream, Some(cancellation), Some(deadline), peer)
    }

    fn dispatch_stream_options<T: Read + Write>(
        &self,
        stream: T,
        cancellation: Option<&CancellationToken>,
        deadline: Option<Instant>,
        peer: Option<SocketAddr>,
    ) -> Result<VlessTcpDispatch<T>, PlainVlessTcpServiceError> {
        let accepted = self.inbound.accept(stream)?;
        Ok(
            match self.route_and_dial(
                accepted.request().destination(), cancellation, deadline, peer,
                Some(accepted.authenticated()),
            )? {
                EstablishTarget::Connected(target) => VlessTcpDispatch::Connected {
                    accepted: Box::new(accepted),
                    target,
                },
                EstablishTarget::Blocked => VlessTcpDispatch::Blocked,
                #[cfg(any(
                    feature = "transport-httpupgrade",
                    feature = "transport-legacy-http",
                    feature = "transport-mkcp",
                    feature = "transport-quic",
                    feature = "transport-xhttp"
                ))]
                EstablishTarget::Datagrams { .. } => unreachable!("TCP dispatch selected datagrams"),
            },
        )
    }

    fn admit_vless_policy(
        &self,
        peer: Option<SocketAddr>,
        account: Option<&AuthenticatedAccount>,
    ) -> Result<Option<crate::AdmittedPolicySession>, PlainVlessTcpServiceError> {
        let (Some(enforcer), Some(authenticated)) = (&self.policy_enforcer, account) else {
            return Ok(None);
        };
        let user_id = authenticated.account().user_id();
        let account_control = self.inbound.account_control_for(&user_id);
        let client_ip = peer.map(|addr| addr.ip());
        let admitted = enforcer
            .admit_session(
                self.identity.tag(),
                self.inbound_policy.as_deref(),
                account_control
                    .as_ref()
                    .map(|(account_id, control)| (account_id.as_ref(), control)),
                client_ip,
            )
            .map_err(|_| {
                PlainVlessTcpServiceError::Vless(VlessRuntimeError::Session(
                    weneed_vless_session::SessionError::UnknownAccount,
                ))
            })?;
        if !crate::connection_policy::check_ip_limit_client_ip(client_ip, Some(&admitted)) {
            return Err(PlainVlessTcpServiceError::Vless(VlessRuntimeError::Session(
                weneed_vless_session::SessionError::UnknownAccount,
            )));
        }
        Ok(Some(admitted))
    }

    fn record_connected_stats(
        &self,
        network: &crate::server_network::ServerNetwork,
        outbound_tag: &str,
        target: &Destination,
        peer: Option<SocketAddr>,
        account: Option<&AuthenticatedAccount>,
    ) -> (
        Option<crate::stats_hooks::ActiveConnectionGuard>,
        Option<CancellationToken>,
    ) {
        let Some(stats) = network.stats() else {
            return (None, None);
        };
        let user_ref = account.map(|a| crate::stats_hooks::StatsUserRef::Vless {
            uuid: a.account().user_id(),
            name: a
                .account()
                .name()
                .filter(|s| !s.is_empty())
                .or_else(|| Some(a.account().email()).filter(|s| !s.is_empty())),
        });
        let dispatch_ip = (!stats.needs_session_guard())
            .then(|| peer.map(|addr| addr.ip()))
            .flatten();
        stats.record_dispatch(
            Some(self.identity.tag()),
            Some(outbound_tag),
            user_ref,
            dispatch_ip,
        );
        let kick_token = CancellationToken::new();
        let mut meta = crate::stats_hooks::NewConnectionMetadata {
            inbound_tag: Some(self.identity.tag().into()),
            outbound_tag: Some(outbound_tag.into()),
            network: "tcp",
            source: peer,
            target: crate::stats_hooks::format_destination(target).into(),
            account_id: None,
            account_name: None,
            matched_asn: None,
        };
        if let Some(u) = user_ref {
            meta = meta.with_user(u);
        }
        let active = stats.open_connection_with_cancel(meta, Some(kick_token.clone()));
        let kick = active.is_some().then_some(kick_token);
        (active, kick)
    }

    /// Shared routing and dial preparation for blocking dispatch and the async bridge.
    fn route_and_dial(
        &self,
        destination: Option<&weneed_vless_wire::Destination>,
        cancellation: Option<&CancellationToken>,
        deadline: Option<Instant>,
        peer: Option<SocketAddr>,
        account: Option<&AuthenticatedAccount>,
    ) -> Result<EstablishTarget, PlainVlessTcpServiceError> {
        let policy_session = self.admit_vless_policy(peer, account)?;
        let target = routing_destination(destination)?;
        if let Some(network) = &self.network {
            let cancellation = cancellation.ok_or_else(|| {
                PlainVlessTcpServiceError::Network(DialError::new(
                    "server dispatch requires its session cancellation",
                ))
            })?;
            let context = match deadline {
                Some(deadline) => crate::server_network::ServerNetwork::begin_with_deadline(
                    cancellation,
                    deadline,
                ),
                None => network.begin(cancellation),
            }
            .map_err(PlainVlessTcpServiceError::Network)?;
            let stream_permit = network.reserve_stream().map_err(PlainVlessTcpServiceError::Network)?;
            let route_scope = network.resolver_scope();
            let resolver = network.scoped_resolver(&context);
            let ServiceRoute { outbound, target, addresses, .. } = match self.selected_route(&target, &resolver, peer, account) {
                Err(PlainVlessTcpServiceError::Route(RouteError::Rejected)) => {
                    return Ok(EstablishTarget::Blocked);
                }
                result => result?,
            };
            context
                .check()
                .map_err(PlainVlessTcpServiceError::Network)?;
            let dialer = network
                .dialer(&context, outbound.source)
                .with_direct_policy(outbound.domain_resolver, outbound.dial_sources, outbound.egress.as_ref())
                .with_resolved_addresses(&addresses, route_scope);
            let outcome = dispatch(
                outbound.handler,
                &target,
                &resolver,
                &dialer,
                &self.selector,
            )?;
            return Ok(match outcome {
                OutboundOutcome::Connected(connection) => {
                    let (socket_permit, socket) = connection.connection.into_parts();
                    let (active_conn, stats_kick) =
                        self.record_connected_stats(network, &outbound.tag, &target, peer, account);
                    EstablishTarget::Connected(Box::new(OutboundSocket::new(
                        socket,
                        ServerTargetLease::new(
                            socket_permit,
                            stream_permit,
                            policy_session,
                            active_conn,
                            stats_kick,
                        ),
                    )))
                }
                OutboundOutcome::Blocked { .. } => EstablishTarget::Blocked,
            });
        }
        let ServiceRoute { outbound, target, .. } = match self.selected_route(&target, &self.resolver, peer, account) {
            Err(PlainVlessTcpServiceError::Route(RouteError::Rejected)) => {
                return Ok(EstablishTarget::Blocked);
            }
            result => result?,
        };
        let outcome = dispatch(
            outbound.handler,
            &target,
            &self.resolver,
            &self.dialer,
            &self.selector,
        )?;
        let OutboundOutcome::Connected(connection) = outcome else {
            return Ok(EstablishTarget::Blocked);
        };
        Ok(EstablishTarget::Connected(Box::new(OutboundSocket::new(
            connection.connection,
            ServerTargetLease::new(None, None, policy_session, None, None),
        ))))
    }

    /// The async establish bridge's entry into the identical routing,
    /// scoped-DNS and single-dial stage.
    ///
    /// # Errors
    /// Returns a network error if the server network context cannot be started.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn begin_reality_establishment_scope(
        &self,
        cancellation: &CancellationToken,
    ) -> Result<Option<crate::server_network::ServerOperationContext>, PlainVlessTcpServiceError>
    {
        // Reality releases its outer handshake permit before application
        // dispatch. Start the original route/DNS/dial budget at the complete
        // header boundary, so waiting for the shared bridge cannot renew it.
        self.network
            .as_ref()
            .map(|network| network.begin(cancellation))
            .transpose()
            .map_err(PlainVlessTcpServiceError::Network)
    }

    /// Routes and dials one TCP target for the async establish bridge.
    ///
    /// # Errors
    /// Returns policy, destination, routing, DNS, or dial failures.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn establish_target(
        &self,
        destination: &weneed_vless_wire::Destination,
        cancellation: &CancellationToken,
        deadline: Option<Instant>,
        peer: Option<SocketAddr>,
        account: &AuthenticatedAccount,
    ) -> Result<EstablishTarget, PlainVlessTcpServiceError> {
        self.route_and_dial(Some(destination), Some(cancellation), deadline, peer, Some(account))
    }

    /// Routes and prepares one UDP datagram target for supported transports.
    ///
    /// # Errors
    /// Returns policy, destination, routing, DNS, or UDP socket preparation failures.
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    pub fn establish_udp_target(
        &self,
        destination: &weneed_vless_wire::Destination,
        cancellation: &CancellationToken,
        deadline: Instant,
        peer: Option<SocketAddr>,
        account: Option<&AuthenticatedAccount>,
    ) -> Result<EstablishTarget, PlainVlessTcpServiceError> {
        use weneed_routing_core::{OutboundPreparation, prepare_outbound};

        let policy_session = self.admit_vless_policy(peer, account)?;
        let target = routing_destination_with_network(Some(destination), Network::Udp)?;
        let network = self.network.as_ref().ok_or_else(|| {
            PlainVlessTcpServiceError::Network(DialError::new("VLESS UDP requires a server network"))
        })?;
        let context = crate::server_network::ServerNetwork::begin_with_deadline(cancellation, deadline)
            .map_err(PlainVlessTcpServiceError::Network)?;
        let stream = network.reserve_stream().map_err(PlainVlessTcpServiceError::Network)?;
        let resolver = network.udp_resolver(&context);
        let routed = (|| {
            let route = self.selected_route(&target, &resolver, peer, account)?;
            let prepared = prepare_outbound(route.outbound.handler, &route.target, &resolver, &self.selector)?;
            Ok::<_, PlainVlessTcpServiceError>((route, prepared))
        })();
        // A stale DNS result cannot become a missed rule or an AsIs fallback.
        context.check().map_err(PlainVlessTcpServiceError::Network)?;
        network.check_udp_scope(&resolver)?;
        if matches!(
            routed,
            Err(PlainVlessTcpServiceError::Route(RouteError::Rejected))
        ) {
            return Ok(EstablishTarget::Blocked);
        }
        let (route, OutboundPreparation::Dial { dialed, .. }) = routed?
        else {
            return Ok(EstablishTarget::Blocked);
        };
        let outbound = route.outbound;
        #[cfg(feature = "transport-xhttp")]
        let limits = self.datagram_limits(&route, policy_session.as_ref());
        network
            .prepare_application_udp(
                &dialed, &context, outbound.source, outbound.domain_resolver, outbound.dial_sources,
                outbound.egress.as_ref(), &resolver, &route.addresses,
            )
            .map(|socket| EstablishTarget::Datagrams {
                socket,
                stream,
                policy: policy_session.map(Box::new),
                #[cfg(feature = "transport-xhttp")]
                limits,
            })
    }

    #[cfg(feature = "transport-xhttp")]
    fn datagram_limits(
        &self,
        route: &ServiceRoute<'_>,
        session: Option<&crate::AdmittedPolicySession>,
    ) -> weneed_config_adapter::MergedSessionPolicy {
        let mut merged = if let Some(enforcer) = &self.policy_enforcer {
            let plan = enforcer.plan();
            let values = session.map_or_else(
                || plan.inbound_values(self.inbound_policy.as_deref(), None),
                crate::AdmittedPolicySession::values,
            );
            plan.tighten_admitted_policy(values, route.outbound.policy.as_deref())
        } else {
            weneed_config_adapter::NativeConnectionPolicyPlan::default()
                .merge_session_policy(None, None, None)
        };
        if let Some(seconds) = route.udp_idle_override {
            merged.udp_idle_timeout_secs = seconds;
        }
        merged
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    pub const fn server_encryption(&self) -> Option<&ServerEncryptionRuntime> {
        self.inbound.server_encryption()
    }

    /// Shared inbound runtime for the async encrypted accept driver.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub const fn inbound_runtime(&self) -> &VlessInboundRuntime {
        &self.inbound
    }

    pub fn network(&self) -> Option<&Arc<crate::server_network::ServerNetwork>> {
        self.network.as_ref()
    }

    /// Authenticates one already-buffered VLESS header without stream I/O
    /// (the shared async engine fills the buffer through its runtime).
    ///
    /// # Errors
    /// Returns the service error and the stream so the caller can keep
    /// filling the buffer after a truncated header.
    #[cfg(feature = "experimental-vless-raw-async")]
    pub fn accept_buffered<T>(
        &self,
        stream: T,
        buffered: &mut &[u8],
        allow_udp: bool,
    ) -> Result<AcceptedVlessInbound<T>, (PlainVlessTcpServiceError, T)> {
        self.inbound
            .accept_buffered(stream, buffered, allow_udp)
            .map_err(|(error, stream)| (error.into(), stream))
    }
}

/// Recognizes cancellation from the operation that actually produced the error.
/// A later cancellation flag must not relabel an earlier hard failure.
pub fn is_network_cancellation(error: &(dyn Error + 'static)) -> bool {
    let mut current = Some(error);
    while let Some(error) = current {
        if error
            .downcast_ref::<ResolveError>()
            .is_some_and(|error| matches!(error, ResolveError::Cancelled))
            || error
                .downcast_ref::<DialError>()
                .is_some_and(DialError::is_cancelled)
            || error.downcast_ref::<crate::PlatformNetworkError>()
                == Some(&crate::PlatformNetworkError::Cancelled)
        {
            return true;
        }
        current = error.source();
    }
    false
}

pub enum VlessTcpDispatch<T> {
    Blocked,
    Connected {
        accepted: Box<AcceptedVlessInbound<T>>,
        target: Box<ServerTcpTarget<TcpStream>>,
    },
}

/// Routing, scoped-DNS and single-dial outcome shared by the sync dispatch
/// and the async establish bridge.
#[derive(Debug)]
pub enum EstablishTarget {
    Connected(Box<ServerTcpTarget<TcpStream>>),
    Blocked,
    #[cfg(any(
        feature = "transport-httpupgrade",
        feature = "transport-legacy-http",
        feature = "transport-mkcp",
        feature = "transport-quic",
        feature = "transport-xhttp"
    ))]
    Datagrams {
        socket: weneed_platform_net::platform_network::PreparedUdpSocket,
        stream: Option<weneed_platform_net::connection_budget::StreamPermit>,
        policy: Option<Box<crate::AdmittedPolicySession>>,
        #[cfg(feature = "transport-xhttp")]
        limits: weneed_config_adapter::MergedSessionPolicy,
    },
}

/// Backward-compatible service name retained for the earlier plain-only slice.
pub type PlainVlessTcpService<R, D, S> = VlessTcpService<R, D, S>;

struct ServiceRoute<'a> {
    outbound: &'a ServiceOutbound,
    target: Destination,
    addresses: Vec<IpAddr>,
    #[cfg(feature = "transport-xhttp")]
    udp_idle_override: Option<u64>,
}

impl<'a> ServiceRoute<'a> {
    fn direct(outbound: &'a ServiceOutbound, target: &Destination) -> Self {
        Self {
            outbound,
            target: target.clone(),
            addresses: Vec::new(),
            #[cfg(feature = "transport-xhttp")]
            udp_idle_override: None,
        }
    }
}

struct ServiceOutbound {
    tag: Box<str>,
    #[cfg(feature = "transport-xhttp")]
    policy: Option<Box<str>>,
    handler: OutboundHandler,
    domain_resolver: Option<DnsResolverId>,
    dial_sources: DirectDialSources,
    egress: Option<Arc<weneed_routing_core::EgressFilter>>,
    source: Option<IpAddr>,
}

struct SharedResolver<R>(Arc<R>);

impl<R> SharedResolver<R> {
    fn new(resolver: R) -> Self {
        Self(Arc::new(resolver))
    }
}

impl<R> Clone for SharedResolver<R> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<R: Resolver> Resolver for SharedResolver<R> {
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

fn validate_outbound_wrapper(
    outbound: &OutboundHandlerPlan,
    outbound_index: usize,
    platform_owned: bool,
) -> Result<(), PlainVlessTcpServiceBuildError> {
    if let Some(source) = outbound.send_through()
        && (!platform_owned
            || !matches!(outbound.protocol(), OutboundProtocolPlan::Freedom(_))
            || source.prefix().is_some()
            || !matches!(source.address(), SendThroughAddressPlan::Ip(_)))
    {
        return Err(unsupported_outbound(outbound_index, "sendThrough"));
    }
    if outbound.target_strategy() != DomainStrategyPlan::AsIs {
        return Err(unsupported_outbound(outbound_index, "targetStrategy"));
    }
    if outbound.stream().is_some() {
        return Err(unsupported_outbound(outbound_index, "streamSettings"));
    }
    if outbound
        .mux()
        .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
    {
        return Err(unsupported_outbound(outbound_index, "mux"));
    }
    Ok(())
}

fn build_service_outbound(
    outbound: &OutboundHandlerPlan,
    outbound_index: usize,
    platform_owned: bool,
) -> Result<ServiceOutbound, PlainVlessTcpServiceBuildError> {
    validate_outbound_wrapper(outbound, outbound_index, platform_owned)?;
    let handler = match outbound.protocol() {
        OutboundProtocolPlan::Freedom(plan) => {
            if plan.user_level() != 0 {
                return Err(unsupported_outbound(outbound_index, "freedom.userLevel"));
            }
            OutboundHandler::Freedom(map_freedom_strategy(plan.domain_strategy()))
        }
        OutboundProtocolPlan::Blackhole => OutboundHandler::Blackhole,
        other => return Err(unsupported_outbound(outbound_index, other.descriptor().name)),
    };
    if outbound.egress_filter().is_some() && !platform_owned {
        return Err(unsupported_outbound(
            outbound_index,
            "direct egress requires the owned server network",
        ));
    }
    let (domain_resolver, dial_sources) = match outbound.protocol() {
        OutboundProtocolPlan::Freedom(plan) => (plan.domain_resolver(), plan.dial_sources()),
        _ => (None, DirectDialSources::default()),
    };
    if !platform_owned
        && (domain_resolver.is_some() || dial_sources != DirectDialSources::default())
    {
        return Err(unsupported_outbound(
            outbound_index,
            "direct DNS or source binding requires the owned server network",
        ));
    }
    Ok(ServiceOutbound {
        tag: outbound.tag().to_owned().into_boxed_str(),
        #[cfg(feature = "transport-xhttp")]
        policy: outbound.policy().map(Into::into),
        handler,
        domain_resolver,
        dial_sources,
        egress: outbound.egress_filter().cloned(),
        source: outbound
            .send_through()
            .and_then(|source| match source.address() {
                SendThroughAddressPlan::Ip(ip) => Some(*ip),
                SendThroughAddressPlan::Origin | SendThroughAddressPlan::SourceIp => None,
            }),
    })
}

#[must_use]
pub const fn map_freedom_strategy(strategy: DomainStrategyPlan) -> FreedomStrategy {
    match strategy {
        DomainStrategyPlan::AsIs => FreedomStrategy::AsIs,
        DomainStrategyPlan::UseIp => FreedomStrategy::UseIp,
        DomainStrategyPlan::UseIpv4 => FreedomStrategy::UseIpv4,
        DomainStrategyPlan::UseIpv6 => FreedomStrategy::UseIpv6,
        DomainStrategyPlan::UseIpv4ThenIpv6 => FreedomStrategy::UseIpv4ThenIpv6,
        DomainStrategyPlan::UseIpv6ThenIpv4 => FreedomStrategy::UseIpv6ThenIpv4,
        DomainStrategyPlan::ForceIp => FreedomStrategy::ForceIp,
        DomainStrategyPlan::ForceIpv4 => FreedomStrategy::ForceIpv4,
        DomainStrategyPlan::ForceIpv6 => FreedomStrategy::ForceIpv6,
        DomainStrategyPlan::ForceIpv4ThenIpv6 => FreedomStrategy::ForceIpv4ThenIpv6,
        DomainStrategyPlan::ForceIpv6ThenIpv4 => FreedomStrategy::ForceIpv6ThenIpv4,
    }
}

fn routing_destination(
    destination: Option<&weneed_vless_wire::Destination>,
) -> Result<Destination, DestinationError> {
    routing_destination_with_network(destination, Network::Tcp)
}

fn routing_destination_with_network(
    destination: Option<&weneed_vless_wire::Destination>,
    network: Network,
) -> Result<Destination, DestinationError> {
    let destination = destination.ok_or(DestinationError::MissingWireDestination)?;
    let host = match &destination.address {
        Address::Ipv4(address) => Host::Ip(IpAddr::V4(*address)),
        Address::Ipv6(address) => Host::Ip(IpAddr::V6(*address)),
        Address::Domain(domain) => Host::Domain(DomainName::new(domain.clone())?),
    };
    Ok(Destination::new(network, host, destination.port))
}

const fn unsupported_outbound(
    outbound_index: usize,
    feature: &'static str,
) -> PlainVlessTcpServiceBuildError {
    PlainVlessTcpServiceBuildError::UnsupportedOutboundFeature {
        outbound_index,
        feature,
    }
}

#[cfg(test)]
mod plain_vless_edge_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    struct NoopResolver;
    impl Resolver for NoopResolver {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: weneed_routing_core::ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }
    }

    struct NoopDialer;
    impl Dialer for NoopDialer {
        type Connection = TcpStream;
        fn dial(&self, _target: &Destination) -> Result<Self::Connection, weneed_routing_core::DialError> {
            Err(weneed_routing_core::DialError::new("noop"))
        }
    }

    struct NoopSelector;
    impl AddressSelector for NoopSelector {
        fn select(&self, _addresses: &[IpAddr]) -> usize {
            0
        }
    }

    #[test]
    #[cfg(feature = "transport-xhttp")]
    fn datagram_limits_follow_the_selected_route_and_its_outbound_profile() {
        let spec = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "downlinkOnlySecs": 30,
                    "udpIdleTimeoutSecs": 120,
                    "profiles": {"brief": {"downlinkOnlySecs": 1, "udpIdleTimeoutSecs": 10}}
                }
            },
            "inbound": [{
                "tag": "vless-local", "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1443},
                "settings": {"users": [{"uuid": "11111111-1111-1111-1111-111111111111"}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct", "policy": "brief"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(spec).expect("valid profiles");
        let service = VlessTcpService::from_plans(
            &parsed.inbounds()[0], parsed.outbounds(), None, NoopResolver, NoopDialer, NoopSelector,
        ).expect("local service").with_policy_enforcer(Arc::new(crate::PolicyEnforcer::new(
            parsed.connection_policy().clone(), Arc::new(weneed_platform_net::NtpClock::new(false)),
        )));
        let target = Destination::new(Network::Udp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 53);
        let mut route = service.selected_route(&target, &NoopResolver, None, None).expect("selected outbound");
        let limits = service.datagram_limits(&route, None);
        assert_eq!(limits.downlink_only_secs, 1);
        assert_eq!(limits.udp_idle_timeout_secs, 10);
        for seconds in [0, 3, 50] {
            route.udp_idle_override = Some(seconds);
            assert_eq!(service.datagram_limits(&route, None).udp_idle_timeout_secs, seconds);
        }
    }

    #[test]
    fn admit_vless_policy_fails_closed_when_client_ip_absent_and_ip_limit_set() {
        let json = r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "profiles": {
                        "limited": { "ipLimit": { "maxIps": 1 } },
                        "unlimited": { "ipLimit": { "maxIps": 0 } }
                    }
                }
            },
            "inbound": [{
                "tag": "vless-a19",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1443},
                "settings": {
                    "users": [
                        {"uuid": "11111111-1111-1111-1111-111111111111", "name": "lim", "policy": "limited"},
                        {"uuid": "22222222-2222-2222-2222-222222222222", "name": "unlim", "policy": "unlimited"}
                    ]
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#;
        let parsed = weneed_config_adapter::parse_native_config_json(json).unwrap();
        let enforcer = Arc::new(crate::PolicyEnforcer::new(
            parsed.connection_policy().clone(),
            Arc::new(weneed_platform_net::NtpClock::new(false)),
        ));
        let log_rt = crate::LogRuntime::new_prepared(parsed.log());
        let mut service = VlessTcpService::from_plans(
            &parsed.inbounds()[0],
            parsed.outbounds(),
            None,
            NoopResolver,
            NoopDialer,
            NoopSelector,
        )
        .unwrap()
        .with_policy_enforcer(enforcer);
        service.log_runtime = Some(Arc::clone(&log_rt));

        // Verify the service exposes its configured inbound settings.
        assert_eq!(service.inbound_tag(), "vless-a19");
        assert!(service.log_runtime().is_some());

        let make_auth = |uuid: [u8; 16]| {
            let mut hdr = Vec::with_capacity(26);
            hdr.push(0x00); // VLESS v0
            hdr.extend_from_slice(&uuid);
            hdr.push(0x00); // addons len
            hdr.push(0x01); // TCP
            hdr.extend_from_slice(&80_u16.to_be_bytes());
            hdr.push(0x01); // IPv4
            hdr.extend_from_slice(&[127, 0, 0, 1]);
            service
                .inbound
                .accept(io::Cursor::new(hdr))
                .expect("VLESS header accept")
                .authenticated()
                .clone()
        };
        let lim_auth = make_auth([0x11_u8; 16]);
        let unlim_auth = make_auth([0x22_u8; 16]);

        // Without a client IP, a positive ipLimit must fail closed.
        assert!(
            service.admit_vless_policy(None, Some(&lim_auth)).is_err(),
            "ipLimit > 0 must fail closed when client_ip is None"
        );

        // Positive 1: valid client_ip with ipLimit > 0 succeeds.
        let ok_lim = service.admit_vless_policy(
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 40000)),
            Some(&lim_auth),
        );
        assert!(ok_lim.is_ok(), "ipLimit > 0 with valid client_ip must succeed");

        // Positive 2: client_ip == None with ipLimit == 0 succeeds.
        let ok_unlim = service.admit_vless_policy(None, Some(&unlim_auth));
        assert!(ok_unlim.is_ok(), "ipLimit == 0 with client_ip == None must succeed");
    }
}
