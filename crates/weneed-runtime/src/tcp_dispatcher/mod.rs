// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::net::IpAddr;
#[cfg(feature = "udp-relay")]
use std::net::SocketAddr;
use std::str;
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::{
    DirectDialSources, DomainStrategyPlan, FreedomOutboundPlan, OutboundHandlerPlan,
    OutboundProtocolPlan, RoutingPlan, SendThroughAddressPlan,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    AddressSelector, Destination, DnsResolverId, DomainName, Host, InboundIdentity, Network,
    OutboundError, OutboundHandler, ResolveError, Resolver, RouteError, Router,
};

use crate::plain_vless_tcp::map_freedom_strategy;
use crate::{
    PlatformNetwork, PlatformNetworkError, PlatformNetworkPurpose, SocksConnectHost,
};

mod routing;
#[cfg(feature = "udp-relay")]
pub(crate) use routing::UnaddressedUdpRoutePlan;

/// Pure-preparation failure while building the immutable TCP dispatcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpDispatcherBuildError {
    /// There is no deterministic first/default outbound.
    NoOutbounds,
    /// Every outbound must have a non-empty identity.
    EmptyOutboundTag { outbound_index: usize },
    /// Two outbound plans share one identity.
    DuplicateOutboundTag {
        first_index: usize,
        duplicate_index: usize,
    },
    /// A route references no configured outbound.
    UnknownRouteOutbound { rule_index: usize },
    /// The prepared outbound cannot execute this field.
    UnsupportedOutboundFeature {
        outbound_index: usize,
        feature: &'static str,
    },
    /// The injected platform boundary cannot cover Freedom TCP.
    PlatformCoverage(PlatformNetworkError),
}

impl fmt::Display for TcpDispatcherBuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoOutbounds => formatter.write_str("TCP dispatcher requires an outbound"),
            Self::EmptyOutboundTag { outbound_index } => {
                write!(formatter, "outbound {outbound_index} has an empty tag")
            }
            Self::DuplicateOutboundTag {
                first_index,
                duplicate_index,
            } => write!(
                formatter,
                "outbounds {first_index} and {duplicate_index} have duplicate tags"
            ),
            Self::UnknownRouteOutbound { rule_index } => {
                write!(
                    formatter,
                    "routing rule {rule_index} names an unknown outbound"
                )
            }
            Self::UnsupportedOutboundFeature {
                outbound_index,
                feature,
            } => write!(
                formatter,
                "outbound {outbound_index} requires unsupported feature {feature}"
            ),
            Self::PlatformCoverage(error) => error.fmt(formatter),
        }
    }
}

impl Error for TcpDispatcherBuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::PlatformCoverage(error) => Some(error),
            Self::NoOutbounds
            | Self::EmptyOutboundTag { .. }
            | Self::DuplicateOutboundTag { .. }
            | Self::UnknownRouteOutbound { .. }
            | Self::UnsupportedOutboundFeature { .. } => None,
        }
    }
}

pub use weneed_protocols::policy_types::DirectSocketTarget;
pub(crate) use weneed_protocols::tcp_session::{
    address_attempt_deadline, canonical_socket, check_dispatch_lifetime,
};
pub use weneed_stream_transport::socks_types::TcpDispatchError;

/// Atomic per-instance dispatcher snapshot.
pub use weneed_stream_transport::socks_types::TcpDispatcherReport;
pub(crate) use weneed_stream_transport::socks_types::DispatcherCounters;

struct PreparedTcpOutbound {
    tag: Box<str>,
    kind: PreparedTcpOutboundKind,
}

pub(crate) struct NativeStepRouteOutcome<'a> {
    pub(crate) outbound_tag: Option<&'a str>,
    pub(crate) dial_target: Destination,
    pub(crate) dial_addresses: Vec<IpAddr>,
    pub(crate) matched_asn: Option<Box<str>>,
    pub(crate) audit_tags: &'a [Box<str>],
    pub(crate) options: weneed_routing_core::RouteOptions,
}

pub(crate) struct RoutedTcpTarget {
    pub(crate) outbound_index: usize,
    pub(crate) target: Destination,
    pub(crate) dial_addresses: Vec<IpAddr>,
    pub(crate) matched_asn: Option<Box<str>>,
    pub(crate) group_cancel: Option<crate::GroupCancellation>,
    pub(crate) options: weneed_routing_core::RouteOptions,
}

enum PreparedTcpOutboundKind {
    Freedom {
        handler: OutboundHandler,
        source: Option<IpAddr>,
        dial_sources: DirectDialSources,
        domain_resolver: Option<DnsResolverId>,
        egress: Option<Arc<weneed_routing_core::EgressFilter>>,
        ip_strategy: Option<weneed_routing_core::DnsIpStrategy>,
        interleave: usize,
    },
    Blackhole,
    /// Stream establishment is owned by the prepared protocol endpoint.
    Proxy,
    /// Outbound policy group resolved dynamically at dispatch time via `OutboundGroupRegistry`.
    Group,
}

#[derive(Clone, Default)]
enum FakeIpHandle {
    #[default]
    None,
    #[cfg(test)]
    Registry(Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>),
    Backend(crate::server_resolution::ServerResolutionBackend),
}

impl FakeIpHandle {
    fn lookup(&self, ip: IpAddr, now: Instant) -> crate::config_driven_dns::fake_ip::FakeIpReverseLookup {
        match self {
            Self::None => crate::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp,
            #[cfg(test)]
            Self::Registry(reg) => reg.lookup_ip(ip, now),
            Self::Backend(backend) => backend.fake_ip_registry().map_or(
                crate::config_driven_dns::fake_ip::FakeIpReverseLookup::NotFakeIp,
                |reg| reg.lookup_ip(ip, now),
            ),
        }
    }
}

#[cfg(feature = "udp-relay")]
#[derive(Clone)]
pub(crate) struct UdpAccessMeta {
    pub(crate) outbound_index: Option<usize>,
    pub(crate) source: Option<SocketAddr>,
    pub(crate) inbound_tag: Box<str>,
    pub(crate) target: Destination,
    pub(crate) matched_asn: Option<Box<str>>,
    pub(crate) audit_tags: Box<[Box<str>]>,
}

/// Immutable routing table and direct-target policy for the asynchronous planners.
pub(crate) struct TcpDispatcher<R, S> {
    router: Option<Router<R>>,
    inbound: Option<Arc<InboundIdentity>>,
    selector: S,
    outbounds: Vec<PreparedTcpOutbound>,
    groups: Option<Arc<crate::OutboundGroupRegistry>>,
    log_runtime: Option<Arc<crate::LogRuntime>>,
    event_bus: Option<Arc<crate::EventBus>>,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    fake_ip: FakeIpHandle,
    process_lookup: crate::process_info::ProcessLookupGate,
    egress_reject_delays: std::sync::Mutex<Vec<(CancellationToken, Instant, Duration)>>,
    #[cfg(feature = "udp-relay")]
    udp_access_meta: std::sync::Mutex<std::collections::VecDeque<(Instant, UdpAccessMeta)>>,
}

#[cfg(feature = "udp-relay")]
impl<R, S> TcpDispatcher<R, S> {
    pub(crate) fn outbound_groups(&self) -> Option<&crate::OutboundGroupRegistry> {
        self.groups.as_deref()
    }
}

impl<R, S> TcpDispatcher<R, S>
where
    R: Resolver,
    S: AddressSelector,
{
    /// Prepare all tags, route references, capabilities, and platform coverage
    /// without performing DNS, creating sockets, or invoking policy callbacks.
    ///
    /// # Errors
    ///
    /// Returns a stable index/feature/coverage category before side effects.
    pub(crate) fn from_native_plans(
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        resolver: R,
        selector: S,
        platform: &PlatformNetwork,
    ) -> Result<(Self, Vec<usize>), TcpDispatcherBuildError> {
        if outbounds.is_empty() {
            return Err(TcpDispatcherBuildError::NoOutbounds);
        }
        let mut prepared = Vec::with_capacity(outbounds.len());
        let mut native_indices = Vec::new();
        let mut needs_freedom = false;
        for (outbound_index, outbound) in outbounds.iter().enumerate() {
            if outbound.tag().is_empty() {
                return Err(TcpDispatcherBuildError::EmptyOutboundTag { outbound_index });
            }
            if let Some(first_index) =
                prepared.iter().position(|candidate: &PreparedTcpOutbound| {
                    candidate.tag.as_ref() == outbound.tag()
                })
            {
                return Err(TcpDispatcherBuildError::DuplicateOutboundTag {
                    first_index,
                    duplicate_index: outbound_index,
                });
            }
            let (kind, native_index) = prepare_handler(outbound, outbound_index)?;
            needs_freedom |= matches!(&kind, PreparedTcpOutboundKind::Freedom { .. });
            if let Some(slot) = native_index {
                native_indices.push(slot);
            }
            prepared.push(PreparedTcpOutbound {
                tag: outbound.tag().to_owned().into_boxed_str(),
                kind,
            });
        }

        if let Some(routing) = routing {
            for (rule_index, rule) in routing.rules().iter().enumerate() {
                if !prepared
                    .iter()
                    .any(|outbound| outbound.tag.as_ref() == rule.outbound_tag())
                {
                    return Err(TcpDispatcherBuildError::UnknownRouteOutbound { rule_index });
                }
            }
        }
        if needs_freedom {
            platform
                .validate_coverage(&[PlatformNetworkPurpose::FreedomTcp])
                .map_err(TcpDispatcherBuildError::PlatformCoverage)?;
        }

        let router = routing.map(|routing| routing.build_router(resolver));
        let process_lookup = crate::process_info::ProcessLookupGate::from_routing(routing);
        Ok((
            Self {
                router,
                inbound: None,
                selector,
                outbounds: prepared,
                groups: None,
                log_runtime: None,
                event_bus: None,
                ntp_clock: crate::live_reload::current_registry().map(|reg| reg.ntp_clock()),
                fake_ip: FakeIpHandle::None,
                process_lookup,
                egress_reject_delays: std::sync::Mutex::new(Vec::new()),
                #[cfg(feature = "udp-relay")]
                udp_access_meta: std::sync::Mutex::new(std::collections::VecDeque::new()),
            },
            native_indices,
        ))
    }

    #[cfg(test)]
    pub(crate) fn with_fake_ip_registry(
        mut self,
        registry: Option<Arc<crate::config_driven_dns::fake_ip::FakeIpRegistry>>,
    ) -> Self {
        self.fake_ip = registry.map_or(FakeIpHandle::None, FakeIpHandle::Registry);
        self
    }

    pub(crate) fn with_fake_ip_backend(
        mut self,
        backend: Option<crate::server_resolution::ServerResolutionBackend>,
    ) -> Self {
        self.fake_ip = backend.map_or(FakeIpHandle::None, FakeIpHandle::Backend);
        self
    }

    pub(crate) fn with_log_runtime(
        mut self,
        log_runtime: Option<Arc<crate::LogRuntime>>,
    ) -> Self {
        self.log_runtime = log_runtime;
        self
    }

    pub(crate) fn with_event_bus(
        mut self,
        event_bus: Option<Arc<crate::EventBus>>,
    ) -> Self {
        self.event_bus = event_bus;
        self
    }

    pub(crate) fn with_ntp_clock(
        mut self,
        ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    ) -> Self {
        self.ntp_clock = ntp_clock;
        self
    }

    pub(crate) fn ntp_clock(&self) -> Option<&Arc<crate::ntp_sync::NtpClock>> {
        self.ntp_clock.as_ref()
    }

    pub(crate) fn with_groups(
        mut self,
        groups: Option<Arc<crate::OutboundGroupRegistry>>,
    ) -> Self {
        self.groups = groups;
        self
    }

    pub(crate) fn with_inbound(mut self, inbound: Option<Arc<InboundIdentity>>) -> Self {
        self.inbound = inbound;
        self
    }
}

impl<R, S> fmt::Debug for TcpDispatcher<R, S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpDispatcher")
            .field("outbound_count", &self.outbounds.len())
            .field("has_router", &self.router.is_some())
            .finish_non_exhaustive()
    }
}

fn prepare_freedom_handler(
    outbound: &OutboundHandlerPlan,
    outbound_index: usize,
    plan: &FreedomOutboundPlan,
) -> Result<(PreparedTcpOutboundKind, Option<usize>), TcpDispatcherBuildError> {
    if outbound.stream().is_some() {
        return Err(unsupported(outbound_index, "streamSettings"));
    }
    if plan.user_level() != 0 {
        return Err(unsupported(outbound_index, "freedom.userLevel"));
    }
    let source = match outbound.send_through() {
        None => None,
        Some(send_through) => {
            if send_through.prefix().is_some() {
                return Err(unsupported(outbound_index, "sendThrough.prefix"));
            }
            match send_through.address() {
                SendThroughAddressPlan::Ip(address) => Some(*address),
                SendThroughAddressPlan::Origin | SendThroughAddressPlan::SourceIp => {
                    return Err(unsupported(outbound_index, "sendThrough"));
                }
            }
        }
    };
    let dial = outbound.dial_options();
    Ok((
        PreparedTcpOutboundKind::Freedom {
            handler: OutboundHandler::Freedom(map_freedom_strategy(plan.domain_strategy())),
            domain_resolver: plan.domain_resolver(),
            dial_sources: plan.dial_sources(),
            source,
            egress: outbound.egress_filter().cloned(),
            ip_strategy: dial.ip_strategy,
            interleave: dial.happy_eyeballs.map_or(1, |(_, _, il, _)| il.max(1)),
        },
        None,
    ))
}

fn prepare_handler(
    outbound: &OutboundHandlerPlan,
    outbound_index: usize,
) -> Result<(PreparedTcpOutboundKind, Option<usize>), TcpDispatcherBuildError> {
    if outbound.target_strategy() != DomainStrategyPlan::AsIs {
        return Err(unsupported(outbound_index, "targetStrategy"));
    }
    if outbound
        .mux()
        .is_some_and(weneed_config_adapter::SessionMuxPlan::enabled)
    {
        return Err(unsupported(outbound_index, "mux"));
    }
    match outbound.protocol() {
        OutboundProtocolPlan::Freedom(plan) => {
            prepare_freedom_handler(outbound, outbound_index, plan)
        }
        OutboundProtocolPlan::Blackhole => {
            if outbound.send_through().is_some() {
                return Err(unsupported(outbound_index, "sendThrough"));
            }
            if outbound.stream().is_some() {
                return Err(unsupported(outbound_index, "streamSettings"));
            }
            Ok((PreparedTcpOutboundKind::Blackhole, None))
        }
        OutboundProtocolPlan::Group(_) => Ok((PreparedTcpOutboundKind::Group, None)),
        OutboundProtocolPlan::Wireguard(_) => Ok((PreparedTcpOutboundKind::Proxy, None)),
        _ => Ok((PreparedTcpOutboundKind::Proxy, Some(outbound_index))),
    }
}

const fn unsupported(outbound_index: usize, feature: &'static str) -> TcpDispatcherBuildError {
    TcpDispatcherBuildError::UnsupportedOutboundFeature {
        outbound_index,
        feature,
    }
}

pub(crate) fn destination(
    host: SocksConnectHost,
    port: u16,
) -> Result<Destination, TcpDispatchError> {
    let host = match host {
        SocksConnectHost::Ip(address) => Host::Ip(address),
        SocksConnectHost::Domain(domain) => {
            let text = str::from_utf8(&domain).map_err(|_| TcpDispatchError::InvalidDestination)?;
            Host::Domain(
                DomainName::new(text.to_owned())
                    .map_err(|_| TcpDispatchError::InvalidDestination)?,
            )
        }
    };
    Ok(Destination::new(Network::Tcp, host, port))
}

fn classify_route_error(error: &RouteError) -> TcpDispatchError {
    match error {
        RouteError::Rejected => TcpDispatchError::RouteRejected,
        RouteError::DnsIntercept => TcpDispatchError::DnsIntercept,
        RouteError::InvalidDestination(_) => TcpDispatchError::InvalidDestination,
        RouteError::ResolutionFailed(ResolveError::Cancelled) => TcpDispatchError::Cancelled,
        RouteError::ResolutionFailed(_) => TcpDispatchError::RouteDns,
        RouteError::InvalidPortRange { .. }
        | RouteError::InvalidIpPrefix { .. }
        | RouteError::InvalidDomainPattern(_)
        | RouteError::EmptyOutboundTag
        | RouteError::EmptyRuleTag
        | RouteError::EmptyConditions => TcpDispatchError::Internal,
    }
}

fn classify_outbound_error(error: OutboundError) -> TcpDispatchError {
    match error {
        OutboundError::ResolutionExhausted(errors) => {
            if errors
                .iter()
                .any(|error| matches!(error, ResolveError::Cancelled))
            {
                TcpDispatchError::Cancelled
            } else if errors
                .iter()
                .all(|error| matches!(error, ResolveError::EmptyResponse))
            {
                TcpDispatchError::DnsNoAddress
            } else {
                TcpDispatchError::DnsFailure
            }
        }
        OutboundError::InvalidSelection { .. } => TcpDispatchError::DnsContract,
        OutboundError::Dial(error) if error.is_cancelled() => TcpDispatchError::Cancelled,
        OutboundError::Dial(_) => TcpDispatchError::Internal,
    }
}

const fn classify_resolve_error(error: &ResolveError) -> TcpDispatchError {
    match error {
        ResolveError::EmptyResponse => TcpDispatchError::DnsNoAddress,
        ResolveError::UnexpectedFamily { .. } => TcpDispatchError::DnsContract,
        ResolveError::Cancelled => TcpDispatchError::Cancelled,
        ResolveError::Failed(_) => TcpDispatchError::DnsFailure,
    }
}

#[cfg(test)]
#[path = "../unit_tests/inline/tcp_dispatcher_tests.rs"]
mod tests;

#[cfg(all(test, feature = "transport-xhttp"))]
#[path = "../unit_tests/inline/xhttp_dispatch_tests.rs"]
mod xhttp_dispatch_tests;
