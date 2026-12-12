// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mio::net::TcpStream as MioTcpStream;
use mio::{Events, Interest, Poll, Token};
use weneed_reality_server_flight::CancellationToken;
use weneed_reality_server_runtime::{
    AuthenticatedRelayTermination, CancellationAwareAuthenticatedSession, RuntimeError,
};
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
use weneed_vision_core::PaddingEntropy;
use weneed_vless_wire::Address;
use weneed_vless_session::AuthenticatedAccount;

#[cfg(feature = "experimental-vless-raw-async")]
use crate::vless_encryption_handshake::ServerEncryptionRuntime;
use crate::platform_network::OutboundSocket;
use crate::server_network::{ServerTargetLease, ServerTcpTarget};
use crate::{
    AcceptedVlessInbound, EncryptedVlessStream, VisionRelayError, VisionStream, VlessBodyMode,
    VlessInboundRuntime, VlessRuntimeBuildError, VlessRuntimeError, VlessTransport,
    relay_vision_tcp_with_padding,
};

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

/// Terminal outcome of one accepted plain-VLESS TCP request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlainVlessTcpServiceTermination {
    /// Both proxied byte-stream directions reached their independent EOF.
    EndOfStream,
    /// The owning Reality server cancelled the connection.
    Cancelled,
    /// A selected Blackhole outbound rejected the request without responding.
    Blocked,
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
    /// The established plain authenticated relay failed.
    Relay(RuntimeError),
    /// The established Vision relay failed.
    VisionRelay(VisionRelayError),
    /// A record-preserving encrypted relay failed.
    EncryptedRelay(io::Error),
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
            Self::Relay(error) => write!(formatter, "authenticated TCP relay failed: {error}"),
            Self::VisionRelay(error) => write!(formatter, "Vision TCP relay failed: {error}"),
            Self::EncryptedRelay(error) => {
                write!(formatter, "encrypted VLESS relay failed: {error}")
            }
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
            Self::Relay(error) => Some(error),
            Self::VisionRelay(error) => Some(error),
            Self::EncryptedRelay(error) => Some(error),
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

impl From<RuntimeError> for PlainVlessTcpServiceError {
    fn from(error: RuntimeError) -> Self {
        Self::Relay(error)
    }
}

impl From<VisionRelayError> for PlainVlessTcpServiceError {
    fn from(error: VisionRelayError) -> Self {
        Self::VisionRelay(error)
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
    process_lookup: crate::process_info::ProcessLookupGate,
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
        let process_lookup = crate::process_info::ProcessLookupGate::from_routing(routing);
        let log_runtime = network
            .as_ref()
            .and_then(|net| net.log_runtime().cloned());
        let event_bus = network
            .as_ref()
            .and_then(|net| net.event_bus().cloned());
        Ok(Self {
            inbound,
            identity,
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
            .map(|(outbound, _, _)| outbound)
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
            let target_label = crate::stats_runtime::format_destination(decision.dial_target());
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
                |addr| crate::log_runtime::mask_socket_addr(addr, ip_mask),
            );
            let masked_target =
                crate::log_runtime::mask_destination(decision.dial_target(), ip_mask);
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
    ) -> Result<(&ServiceOutbound, Destination, Vec<IpAddr>), PlainVlessTcpServiceError> {
        let Some(router) = &self.router else {
            let outbound = self.default_outbound()?;
            self.emit_default_access(outbound, target, peer);
            return Ok((outbound, target.clone(), Vec::new()));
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
        crate::process_info::enrich_ingress(&mut ingress, resolved_owner.as_ref());
        let decision = match router.pick_route_with_ingress(target, resolver, ingress) {
            Ok(Some(decision)) => decision,
            Ok(None) => {
                let outbound = self.default_outbound()?;
                self.emit_default_access(outbound, target, peer);
                return Ok((outbound, target.clone(), Vec::new()));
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
                (
                    outbound,
                    decision.dial_target().clone(),
                    decision.dial_addresses().to_vec(),
                )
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
        let (outbound, target, _) =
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
    /// same A9 route, resolver and platform dialer used by the other servers.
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
        Option<crate::stats_runtime::ActiveConnectionGuard>,
        Option<CancellationToken>,
    ) {
        let Some(stats) = network.stats() else {
            return (None, None);
        };
        let user_ref = account.map(|a| crate::stats_runtime::StatsUserRef::Vless {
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
        let mut meta = crate::stats_runtime::NewConnectionMetadata {
            inbound_tag: Some(self.identity.tag().into()),
            outbound_tag: Some(outbound_tag.into()),
            network: "tcp",
            source: peer,
            target: crate::stats_runtime::format_destination(target).into(),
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
            let (outbound, target, addresses) = match self.selected_route(&target, &resolver, peer, account) {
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
        let (outbound, target, _) = match self.selected_route(&target, &self.resolver, peer, account) {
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
    /// scoped-DNS and single-dial stage (design §4.2).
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
            let (outbound, target, addresses) = self.selected_route(&target, &resolver, peer, account)?;
            let prepared = prepare_outbound(outbound.handler, &target, &resolver, &self.selector)?;
            Ok::<_, PlainVlessTcpServiceError>((
                outbound.source,
                outbound.domain_resolver,
                outbound.dial_sources,
                outbound.egress.as_ref(),
                prepared,
                addresses,
            ))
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
        let (source, domain_resolver, dial_sources, egress, OutboundPreparation::Dial { dialed, .. }, addresses) = routed?
        else {
            return Ok(EstablishTarget::Blocked);
        };
        network
            .prepare_application_udp(
                &dialed, &context, source, domain_resolver, dial_sources, egress, &resolver, &addresses,
            )
            .map(|socket| EstablishTarget::Datagrams {
                socket,
                stream,
                policy: policy_session.map(Box::new),
            })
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

    /// Authenticates, routes, dials once, responds, and relays one request.
    ///
    /// # Errors
    ///
    /// Returns the first typed VLESS, destination, routing, outbound, or relay
    /// failure. No pre-response failure is retried or acknowledged.
    pub fn handle(
        &self,
        session: CancellationAwareAuthenticatedSession,
    ) -> Result<PlainVlessTcpServiceTermination, PlainVlessTcpServiceError> {
        self.handle_from(session, None)
    }

    /// Handles one authenticated Reality session with optional peer address attribution.
    ///
    /// # Errors
    /// Returns authentication, routing, dial, response, or relay failures.
    pub fn handle_from(
        &self,
        mut session: CancellationAwareAuthenticatedSession,
        peer: Option<SocketAddr>,
    ) -> Result<PlainVlessTcpServiceTermination, PlainVlessTcpServiceError> {
        let cancellation = session.cancellation().clone();
        session.set_handshake_cancellation(true);
        let dispatch = match self.dispatch_stream_with_cancellation(session, Some(&cancellation), peer) {
            Ok(dispatch) => dispatch,
            Err(error)
                if is_network_cancellation(&error)
                    || (cancellation.is_cancelled()
                        && CancellationAwareAuthenticatedSession::is_handshake_cancellation(
                            &error,
                        )) =>
            {
                return Ok(PlainVlessTcpServiceTermination::Cancelled);
            }
            Err(error) => return Err(error),
        };
        let VlessTcpDispatch::Connected { accepted, target } = dispatch else {
            return Ok(PlainVlessTcpServiceTermination::Blocked);
        };
        let (accepted, target) = (*accepted, *target);

        let established = match accepted.send_response() {
            Ok(established) => established,
            Err(error)
                if cancellation.is_cancelled()
                    && CancellationAwareAuthenticatedSession::is_handshake_cancellation(&error) =>
            {
                return Ok(PlainVlessTcpServiceTermination::Cancelled);
            }
            Err(error) => return Err(error.into()),
        };
        let body_mode = established.body_mode();
        let vision_padding = crate::vless::vision_padding_params(established.vision_padding());
        let mut session = established.into_inner();
        session.get_mut().set_handshake_cancellation(false);
        let (_permit, target) = target.into_parts();
        let termination = match (session, body_mode) {
            (VlessTransport::Plain(session), VlessBodyMode::Plain) => session.relay_tcp(target)?,
            (VlessTransport::Plain(session), VlessBodyMode::Vision { user_id }) => {
                relay_vision_tcp_with_padding(
                    session.into_relay_handoff()?,
                    target,
                    user_id,
                    vision_padding,
                )?
            }
            (VlessTransport::Encrypted(mut session), body_mode) => {
                session.get_mut().surface_retryable_reads();
                let termination = match body_mode {
                    VlessBodyMode::Plain => relay_encrypted_tcp(*session, target),
                    VlessBodyMode::Vision { user_id } => relay_encrypted_tcp(
                        VisionStream::server_with_options(*session, user_id, vision_padding, false),
                        target,
                    ),
                };
                termination.map_err(PlainVlessTcpServiceError::EncryptedRelay)?
            }
        };
        match termination {
            AuthenticatedRelayTermination::EndOfStream => {
                Ok(PlainVlessTcpServiceTermination::EndOfStream)
            }
            AuthenticatedRelayTermination::Cancelled => {
                Ok(PlainVlessTcpServiceTermination::Cancelled)
            }
        }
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

/// Cancellation and half-close surface shared by every mutex-held duplex
/// relay client. The two scoped relay directions hold one client under a
/// FIFO-gated mutex; this trait is the only session surface the relay needs.
/// Plaintext and Reality transports each implement it for their
/// cancellation-aware session, and the Vision/Encryption wrappers delegate
/// through their inner stream.
pub trait RelayDuplexClient: Read + Write {
    /// Shared lifetime signal, accessible without holding the duplex I/O
    /// mutex after a relay has cloned it for its two directions.
    fn relay_cancellation(&self) -> &CancellationToken;
    /// Returns whether the owning server requested cancellation.
    fn relay_cancelled(&mut self) -> bool;
    /// Half-closes the client write side with the transport's own EOF
    /// semantics (plaintext TCP FIN, Reality TLS `close_notify`). Callers flush
    /// the outermost wrapper first; this method never flushes skipped layers.
    ///
    /// # Errors
    /// Returns any transport I/O error while half-closing the write direction.
    fn relay_close_write(&mut self) -> io::Result<()>;
    /// Existing adapters commit within `write`. A buffered TLS adapter can
    /// finish its accepted ciphertext here, releasing the FIFO gate between
    /// transient socket waits rather than blocking the reverse direction.
    ///
    /// # Errors
    /// Returns any transport I/O error while flushing accepted output.
    fn relay_flush_after_write(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// Starts/continues transport write termination. The default preserves
    /// the existing wrappers' flush-then-close order.
    ///
    /// # Errors
    /// Returns any transport I/O error while flushing or closing writes.
    fn relay_finish_write(&mut self) -> io::Result<()> {
        self.flush()?;
        self.relay_close_write()
    }
    /// Only adapters with resumable flush/close state opt into retrying after
    /// releasing the client gate. Existing transport behavior is unchanged.
    fn relay_retryable_flush(&self, _error: &io::Error) -> bool {
        false
    }
    /// Returns the cancellation polling interval installed on the session.
    fn relay_poll(&self) -> Duration;
}

impl RelayDuplexClient for CancellationAwareAuthenticatedSession {
    fn relay_cancellation(&self) -> &CancellationToken {
        self.cancellation()
    }

    fn relay_cancelled(&mut self) -> bool {
        self.is_cancelled()
    }

    fn relay_close_write(&mut self) -> io::Result<()> {
        self.close_write()
    }

    fn relay_poll(&self) -> Duration {
        self.cancellation_poll()
    }
}

impl<S> RelayDuplexClient for EncryptedVlessStream<S>
where
    S: RelayDuplexClient,
{
    fn relay_cancellation(&self) -> &CancellationToken {
        self.get_ref().relay_cancellation()
    }

    fn relay_cancelled(&mut self) -> bool {
        self.get_mut().relay_cancelled()
    }

    fn relay_close_write(&mut self) -> io::Result<()> {
        self.get_mut().relay_close_write()
    }

    fn relay_poll(&self) -> Duration {
        self.get_ref().relay_poll()
    }
}

impl<S, E> RelayDuplexClient for VisionStream<S, E>
where
    S: RelayDuplexClient + crate::vision_direct::VisionDirectIo,
    E: PaddingEntropy,
    E::Error: Error + Send + Sync + 'static,
{
    fn relay_cancellation(&self) -> &CancellationToken {
        self.inner_ref().relay_cancellation()
    }

    fn relay_cancelled(&mut self) -> bool {
        self.inner_mut().relay_cancelled()
    }

    fn relay_close_write(&mut self) -> io::Result<()> {
        self.inner_mut().relay_close_write()
    }

    fn relay_poll(&self) -> Duration {
        self.inner_ref().relay_poll()
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum EncryptedDirectionEnd {
    EndOfStream,
    Cancelled,
}

#[derive(Debug)]
enum RelayInterruption {
    SiblingStopped,
    Cancelled,
}

impl fmt::Display for RelayInterruption {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SiblingStopped => "encrypted VLESS relay sibling stopped",
            Self::Cancelled => "encrypted VLESS relay was cancelled",
        })
    }
}

impl Error for RelayInterruption {}

fn relay_interruption(reason: RelayInterruption) -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, reason)
}

fn record_direction_result(
    result: io::Result<EncryptedDirectionEnd>,
    first_failure: &Mutex<Option<io::Error>>,
) -> EncryptedDirectionEnd {
    match result {
        Ok(end) => end,
        Err(error) => {
            // Only our explicit stop/cancel markers are synthetic. A real
            // provider Interrupted error retains its identity even if an
            // unrelated external cancellation arrives later.
            if !error
                .get_ref()
                .is_some_and(<dyn Error + Send + Sync>::is::<RelayInterruption>)
            {
                let mut first = first_failure
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if first.is_none() {
                    *first = Some(error);
                }
            }
            EncryptedDirectionEnd::Cancelled
        }
    }
}

/// Relays one established duplex VLESS body client to its target with two
/// scoped directions sharing the client under a FIFO-gated mutex. Despite the
/// historical name, the client may be any [`RelayDuplexClient`]: Reality TLS
/// sessions (with or without VLESS encryption), plaintext sessions wrapped in
/// Vision, or plaintext sessions under VLESS encryption.
///
/// # Errors
/// Returns any socket configuration, relay I/O, or worker panic error.
pub fn relay_encrypted_tcp<C>(
    client: C,
    target: TcpStream,
) -> io::Result<AuthenticatedRelayTermination>
where
    C: RelayDuplexClient + Send,
{
    let poll = client.relay_poll();
    let cancellation = client.relay_cancellation().clone();
    // Target writes must return an exact accepted count. A Windows blocking
    // send timeout can otherwise replay an unknown transmitted prefix.
    target.set_read_timeout(None)?;
    target.set_write_timeout(None)?;
    target.set_nonblocking(true)?;
    let target_reader = target.try_clone()?;
    let target_writer = target;
    let uplink_shutdown = target_writer.try_clone()?;
    let downlink_shutdown = target_reader.try_clone()?;
    let target_reader = RelayTargetIo::new(target_reader, poll, Interest::READABLE)?;
    let target_writer = RelayTargetIo::new(target_writer, poll, Interest::WRITABLE)?;
    let client = Arc::new(Mutex::new(client));
    // RUST-ENCRYPTED-VISION-RELAY-STARVATION-20260926. Windows SRWLOCK allows the
    // polling reader to reacquire a std mutex ahead of a waiting writer. A ticket
    // gate gives both directions access to the client in order of arrival.
    let turn = FairTurn::new();
    let stop = Arc::new(AtomicBool::new(false));
    let first_failure = Mutex::new(None);

    let (uplink, downlink) = thread::scope(|scope| {
        let uplink_client = Arc::clone(&client);
        let uplink_stop = Arc::clone(&stop);
        let uplink_turn = &turn;
        let uplink_cancellation = &cancellation;
        let uplink_failure = &first_failure;
        let uplink = scope.spawn(move || {
            let result = relay_encrypted_uplink(
                &uplink_client,
                target_writer,
                &uplink_stop,
                uplink_turn,
                uplink_cancellation,
            );
            let result = record_direction_result(result, uplink_failure);
            if result != EncryptedDirectionEnd::EndOfStream {
                uplink_stop.store(true, Ordering::SeqCst);
                let _ignored = uplink_shutdown.shutdown(Shutdown::Both);
            }
            result
        });

        let downlink_client = Arc::clone(&client);
        let downlink_stop = Arc::clone(&stop);
        let downlink_turn = &turn;
        let downlink_cancellation = &cancellation;
        let downlink_failure = &first_failure;
        let downlink = scope.spawn(move || {
            let result = relay_encrypted_downlink(
                &downlink_client,
                target_reader,
                &downlink_stop,
                downlink_turn,
                downlink_cancellation,
            );
            let result = record_direction_result(result, downlink_failure);
            if result != EncryptedDirectionEnd::EndOfStream {
                downlink_stop.store(true, Ordering::SeqCst);
                let _ignored = downlink_shutdown.shutdown(Shutdown::Both);
            }
            result
        });

        (uplink.join(), downlink.join())
    });

    if let Some(error) = first_failure
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(error);
    }
    let uplink = uplink.map_err(|_| io::Error::other("encrypted VLESS relay worker panicked"))?;
    let downlink =
        downlink.map_err(|_| io::Error::other("encrypted VLESS relay worker panicked"))?;
    match (uplink, downlink) {
        (EncryptedDirectionEnd::Cancelled, _) | (_, EncryptedDirectionEnd::Cancelled) => {
            Ok(AuthenticatedRelayTermination::Cancelled)
        }
        (EncryptedDirectionEnd::EndOfStream, EncryptedDirectionEnd::EndOfStream) => {
            Ok(AuthenticatedRelayTermination::EndOfStream)
        }
    }
}

fn relay_encrypted_uplink<C>(
    client: &Arc<Mutex<C>>,
    mut target: RelayTargetIo,
    stop: &AtomicBool,
    turn: &FairTurn,
    cancellation: &CancellationToken,
) -> io::Result<EncryptedDirectionEnd>
where
    C: RelayDuplexClient,
{
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        if stop.load(Ordering::SeqCst) || cancellation.is_cancelled() {
            return Ok(EncryptedDirectionEnd::Cancelled);
        }
        let (result, cancelled) = {
            let mut client = lock_encrypted_client(client, turn)?;
            let result = client.read(&mut buffer);
            let cancelled = client.relay_cancelled();
            (result, cancelled)
        };
        match result {
            Ok(0) => {
                target.shutdown(Shutdown::Write)?;
                return Ok(EncryptedDirectionEnd::EndOfStream);
            }
            Ok(read) => {
                let chunk = buffer.get(..read).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
                })?;
                write_target_retry(&mut target, chunk, stop, cancellation)?;
            }
            Err(_) if cancelled => return Ok(EncryptedDirectionEnd::Cancelled),
            Err(error) if retryable_relay_io(&error) => {}
            Err(_) if stop.load(Ordering::SeqCst) => {
                return Ok(EncryptedDirectionEnd::Cancelled);
            }
            Err(error) => return Err(error),
        }
    }
}

fn relay_encrypted_downlink<C>(
    client: &Arc<Mutex<C>>,
    mut target: RelayTargetIo,
    stop: &AtomicBool,
    turn: &FairTurn,
    cancellation: &CancellationToken,
) -> io::Result<EncryptedDirectionEnd>
where
    C: RelayDuplexClient,
{
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        if stop.load(Ordering::SeqCst) || cancellation.is_cancelled() {
            return Ok(EncryptedDirectionEnd::Cancelled);
        }
        match target.read(&mut buffer) {
            Ok(0) => {
                close_encrypted_client_write(client, turn)?;
                return Ok(EncryptedDirectionEnd::EndOfStream);
            }
            Ok(read) => {
                let chunk = buffer.get(..read).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "read count exceeded relay buffer")
                })?;
                write_encrypted_client_retry(client, chunk, stop, turn)?;
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(_) if stop.load(Ordering::SeqCst) => {
                return Ok(EncryptedDirectionEnd::Cancelled);
            }
            Err(error) => return Err(error),
        }
    }
}

fn write_target_retry<W: Write>(
    target: &mut W,
    bytes: &[u8],
    stop: &AtomicBool,
    cancellation: &CancellationToken,
) -> io::Result<()> {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        if stop.load(Ordering::SeqCst) {
            return Err(relay_interruption(RelayInterruption::SiblingStopped));
        }
        if cancellation.is_cancelled() {
            return Err(relay_interruption(RelayInterruption::Cancelled));
        }
        match target.write(remaining) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                remaining = remaining.get(written..).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "write count exceeded buffer")
                })?;
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// One direction's original target socket. Its readiness owner is
/// confined to its existing worker; no helper or TLS state is duplicated.
struct RelayTargetIo {
    socket: MioTcpStream,
    readiness: Poll,
    events: Events,
    interval: Duration,
    interest: Interest,
}

impl Read for RelayTargetIo {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let result = self.socket.read(bytes);
        self.after_io(result)
    }
}

impl Write for RelayTargetIo {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let result = self.socket.write(bytes);
        self.after_io(result)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush().map_err(counted_target_error)
    }
}

impl RelayTargetIo {
    fn new(socket: TcpStream, interval: Duration, interest: Interest) -> io::Result<Self> {
        let mut socket = MioTcpStream::from_std(socket);
        let readiness = Poll::new()?;
        readiness
            .registry()
            .register(&mut socket, Token(0), interest)?;
        Ok(Self {
            socket,
            readiness,
            events: Events::with_capacity(4),
            interval,
            interest,
        })
    }

    fn shutdown(&self, direction: Shutdown) -> io::Result<()> {
        self.socket.shutdown(direction)
    }

    fn after_io(&mut self, result: io::Result<usize>) -> io::Result<usize> {
        match result {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                // Only a zero-count nonblocking wait is retryable. Wait for
                // this direction alone so a silent reader cannot spin on the
                // other direction's writability on Windows.
                self.readiness
                    .registry()
                    .reregister(&mut self.socket, Token(0), self.interest)
                    .map_err(counted_target_error)?;
                self.events.clear();
                match self.readiness.poll(&mut self.events, Some(self.interval)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(counted_target_error(error)),
                }
                Err(error)
            }
            Err(error) => Err(counted_target_error(error)),
            result => result,
        }
    }
}

impl Drop for RelayTargetIo {
    fn drop(&mut self) {
        let _deregister = self.readiness.registry().deregister(&mut self.socket);
    }
}

fn counted_target_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::TimedOut {
        // A nonblocking timeout is terminal, not the legacy blocking relay's
        // SO_SNDTIMEO polling signal. Keep the actual OS error as the source.
        io::Error::other(error)
    } else {
        error
    }
}

fn write_encrypted_client_retry<C>(
    client: &Arc<Mutex<C>>,
    bytes: &[u8],
    stop: &AtomicBool,
    turn: &FairTurn,
) -> io::Result<()>
where
    C: RelayDuplexClient,
{
    let mut remaining = bytes;
    while !remaining.is_empty() {
        if stop.load(Ordering::SeqCst) {
            return Err(relay_interruption(RelayInterruption::SiblingStopped));
        }
        let (result, cancelled) = {
            let mut client = lock_encrypted_client(client, turn)?;
            let result = client.write(remaining);
            let cancelled = client.relay_cancelled();
            (result, cancelled)
        };
        match result {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(written) => {
                remaining = remaining.get(written..).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "write count exceeded buffer")
                })?;
            }
            Err(_) if cancelled => {
                return Err(relay_interruption(RelayInterruption::Cancelled));
            }
            Err(error) if retryable_relay_io(&error) => {}
            Err(error) => return Err(error),
        }
    }
    loop {
        if stop.load(Ordering::SeqCst) {
            return Err(relay_interruption(RelayInterruption::SiblingStopped));
        }
        let mut client = lock_encrypted_client(client, turn)?;
        match client.relay_flush_after_write() {
            Ok(()) => return Ok(()),
            Err(_) if client.relay_cancelled() => {
                return Err(relay_interruption(RelayInterruption::Cancelled));
            }
            Err(error) if client.relay_retryable_flush(&error) => {}
            Err(error) => return Err(error),
        }
    }
}

fn close_encrypted_client_write<C>(client: &Arc<Mutex<C>>, turn: &FairTurn) -> io::Result<()>
where
    C: RelayDuplexClient,
{
    loop {
        let mut client = lock_encrypted_client(client, turn)?;
        match client.relay_finish_write() {
            Ok(()) => return Ok(()),
            Err(_) if client.relay_cancelled() => {
                return Err(relay_interruption(RelayInterruption::Cancelled));
            }
            Err(error) if client.relay_retryable_flush(&error) => {}
            Err(error) => return Err(error),
        }
    }
}

/// FIFO ticket gate ordering the two relay directions' client acquisitions.
/// std `Mutex` on Windows (SRWLOCK) permits barging: a hot polling loop that
/// re-locks immediately after releasing can starve a queued waiter for seconds
/// (RUST-ENCRYPTED-VISION-RELAY-STARVATION-20260926). The gate grants turns in arrival order, so a waiter
/// queued while the other direction polls is served within one poll cycle.
/// With no waiter, behavior matches a plain mutex; the gate's own inner mutex
/// is held only for counter updates, never across I/O.
struct FairTurn {
    state: Mutex<FairTurnState>,
    released: Condvar,
}

struct FairTurnState {
    next_ticket: u64,
    serving: u64,
}

struct FairTurnGuard<'a> {
    turn: &'a FairTurn,
}

impl FairTurn {
    fn new() -> Self {
        Self {
            state: Mutex::new(FairTurnState {
                next_ticket: 0,
                serving: 0,
            }),
            released: Condvar::new(),
        }
    }

    fn wait_turn(&self) -> FairTurnGuard<'_> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ticket = state.next_ticket;
        state.next_ticket = state.next_ticket.wrapping_add(1);
        while state.serving != ticket {
            state = self
                .released
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        FairTurnGuard { turn: self }
    }
}

impl Drop for FairTurnGuard<'_> {
    fn drop(&mut self) {
        let mut state = self
            .turn
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.serving = state.serving.wrapping_add(1);
        drop(state);
        self.turn.released.notify_all();
    }
}

/// One FIFO-ordered hold of the shared duplex relay client.
struct RelayClientPermit<'a, C> {
    // Held for the whole critical section; advancing the turn before the inner
    // mutex release only lets the next ticket block on that mutex briefly.
    _turn: FairTurnGuard<'a>,
    client: std::sync::MutexGuard<'a, C>,
}

impl<C> std::ops::Deref for RelayClientPermit<'_, C> {
    type Target = C;
    fn deref(&self) -> &C {
        &self.client
    }
}

impl<C> std::ops::DerefMut for RelayClientPermit<'_, C> {
    fn deref_mut(&mut self) -> &mut C {
        &mut self.client
    }
}

fn lock_encrypted_client<'a, C>(
    client: &'a Arc<Mutex<C>>,
    turn: &'a FairTurn,
) -> io::Result<RelayClientPermit<'a, C>> {
    let turn_guard = turn.wait_turn();
    let client = client
        .lock()
        .map_err(|_| io::Error::other("encrypted VLESS relay state is poisoned"))?;
    Ok(RelayClientPermit {
        _turn: turn_guard,
        client,
    })
}

#[must_use]
pub fn retryable_relay_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

pub enum VlessTcpDispatch<T> {
    Blocked,
    Connected {
        accepted: Box<AcceptedVlessInbound<T>>,
        target: Box<ServerTcpTarget<TcpStream>>,
    },
}

/// Routing, scoped-DNS and single-dial outcome shared by the sync dispatch
/// and the async establish bridge (design §4.2: pure extraction).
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
        socket: crate::platform_network::PreparedUdpSocket,
        stream: Option<crate::connection_budget::StreamPermit>,
        policy: Option<Box<crate::AdmittedPolicySession>>,
    },
}

/// Backward-compatible service name retained for the earlier plain-only slice.
pub type PlainVlessTcpService<R, D, S> = VlessTcpService<R, D, S>;

struct ServiceOutbound {
    tag: Box<str>,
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
        OutboundProtocolPlan::Vless(_) => {
            return Err(unsupported_outbound(outbound_index, "vless"));
        }
        OutboundProtocolPlan::AnyTls(_) => {
            return Err(unsupported_outbound(outbound_index, "anytls"));
        }
        OutboundProtocolPlan::Hysteria2(_) => {
            return Err(unsupported_outbound(outbound_index, "hysteria2"));
        }
        OutboundProtocolPlan::Tuic(_) => {
            return Err(unsupported_outbound(outbound_index, "tuic"));
        }
        OutboundProtocolPlan::Trojan(_) => {
            return Err(unsupported_outbound(outbound_index, "trojan"));
        }
        OutboundProtocolPlan::Shadowsocks(_) => {
            return Err(unsupported_outbound(outbound_index, "shadowsocks"));
        }
        OutboundProtocolPlan::Vmess(_) => {
            return Err(unsupported_outbound(outbound_index, "vmess"));
        }
        OutboundProtocolPlan::Http(_) => {
            return Err(unsupported_outbound(outbound_index, "http"));
        }
        OutboundProtocolPlan::Socks(_) => {
            return Err(unsupported_outbound(outbound_index, "socks"));
        }
        OutboundProtocolPlan::Group(_) => {
            return Err(unsupported_outbound(outbound_index, "group"));
        }
        OutboundProtocolPlan::VlessReverse(_) => {
            return Err(unsupported_outbound(outbound_index, "vlessReverse"));
        }
        OutboundProtocolPlan::Wireguard(_) => {
            return Err(unsupported_outbound(outbound_index, "wireguard"));
        }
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
#[path = "unit_tests/inline/plain_vless_tcp_tests.rs"]
mod tests;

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
    fn a19_admit_vless_policy_fails_closed_when_client_ip_absent_and_ip_limit_set() {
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

        // B-12 accessors check:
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

        // Negative (A-19): client_ip == None with ipLimit > 0 MUST fail closed!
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
