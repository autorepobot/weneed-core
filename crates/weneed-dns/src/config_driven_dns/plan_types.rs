// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, Destination, DnsDomainKind, DnsIpRulePlan, DnsQueryStrategy, DomainName, Duration, Error,
    FirstAddress, FreedomStrategy, HashMap, Host, IpAddr, LookupFailure, Network, OutboundHandler,
    OutboundHandlerPlan, OutboundPreparation, OutboundProtocolPlan, PreparedDnsFlags,
    PreparedDohEndpoint, ResolveError, ResolveQuery, Resolver, RootCertStore, Router, RoutingPlan,
    SocketAddr, fmt, map_freedom_strategy, native, prepare_outbound,
};

/// A stable pre-side-effect reason why a DNS plan is outside the bounded profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigDrivenDnsCapabilityError {
    GlobalClientIp,
    GlobalTag,
    GlobalUseSystem,
    GlobalServeStale,
    GlobalServeExpired,
    DisableFallback,
    DisableFallbackIfMatch,
    ParallelQuery,
    MissingResolutionSource,
    MultipleServers { actual: usize },
    NameserverDomain,
    NameserverScheme,
    NameserverRemoteTcp,
    NameserverRemoteTcpDomain,
    NameserverRemoteTcpUri,
    NameserverRemoteTcpPortField,
    NameserverRemoteTcpDispatcher,
    NameserverRemoteDoh,
    NameserverDohDomain,
    NameserverDohDomainParallel,
    NameserverDohUri,
    NameserverDohPortField,
    NameserverDohRootsTransport,
    NameserverDohRootsMaterial,
    NameserverDohRootsConflict,
    NativeTls { resolver_index: usize, cause: crate::RawTlsConfigError },
    NativeHttps { resolver_index: usize, field: &'static str },
    NativeTransportUnavailable { resolver_index: usize, transport: &'static str },
    NameserverTcpLocalDomain,
    NameserverTcpLocalUri,
    NameserverTcpLocalPortField,
    NameserverSpecialTarget,
    NameserverInvalidDomain,
    NameserverBootstrapHosts,
    NameserverBootstrapSource,
    NameserverBootstrapDependency,
    NameserverBootstrapParallelDependency,
    TooManyBootstrapAddresses,
    TooManyBootstrapEdges,
    NameserverClientIp,
    NameserverDomains,
    NameserverExpectedIps,
    NameserverUnexpectedIps,
    NameserverSkipFallback,
    NameserverActPrior,
    NameserverActUnprior,
    NameserverFinalQuery,
    NameserverTag,
    NameserverUseSystem,
    EmptyFamilyIntersection,
    TimeoutOutOfRange,
    NameserverServeStale,
    NameserverServeExpired,
    TooManyHostMappings,
    TooManyHostAddresses,
    HostRuleTooLong,
    InvalidHostAlias,
    TooManyServers { actual: usize },
    TooManyNameserverDomainRules,
    TooManyNameserverIpRules,
    TooManyPolicyRules,
    NameserverDomainRuleTooLong,
}

impl fmt::Display for ConfigDrivenDnsCapabilityError {
    #[allow(
        clippy::too_many_lines,
        reason = "keeps the stable capability-error Display mapping exhaustive and linear"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::NativeTls { resolver_index, cause } => {
                return write!(
                    formatter,
                    "$.dns.resolvers[{resolver_index}].tls could not be prepared ({cause})"
                );
            }
            Self::NativeHttps { resolver_index, field } => {
                return write!(
                    formatter,
                    "$.dns.resolvers[{resolver_index}].settings.{field} could not be prepared for DoH"
                );
            }
            Self::NativeTransportUnavailable { resolver_index, transport } => {
                return write!(
                    formatter,
                    "$.dns.resolvers[{resolver_index}].type requires a build with {transport} support"
                );
            }
            Self::GlobalClientIp => "global DNS clientIp requires unsupported ECS semantics",
            Self::GlobalTag => "global DNS tag dispatch is unsupported",
            Self::GlobalUseSystem => "global DNS UseSystem is unsupported",
            Self::GlobalServeStale => "global DNS stale serving is unsupported",
            Self::GlobalServeExpired => "global DNS expired-TTL serving is unsupported",
            Self::DisableFallback => "DNS disableFallback is unsupported",
            Self::DisableFallbackIfMatch => "DNS disableFallbackIfMatch is unsupported",
            Self::ParallelQuery => "DNS multi-server parallel query is unsupported",
            Self::MissingResolutionSource => {
                "effective DNS configuration has no hosts or classic server"
            }
            Self::MultipleServers { .. } => "R7M accepts at most one classic DNS server",
            Self::NameserverDomain => "DNS server must be one literal IP",
            Self::NameserverScheme => "DNS URL/scheme nameserver transport is unsupported",
            Self::NameserverRemoteTcp => "remote DNS-over-TCP dispatcher transport is unsupported",
            Self::NameserverRemoteTcpDomain => "remote DNS-over-TCP nameserver domain is invalid",
            Self::NameserverRemoteTcpUri => {
                "remote DNS-over-TCP nameserver URI is outside the bounded profile"
            }
            Self::NameserverRemoteTcpPortField => {
                "remote DNS-over-TCP URI cannot also use the nameserver port field"
            }
            Self::NameserverRemoteTcpDispatcher => {
                "remote configured DNS requires one supported routing/outbound dispatcher"
            }
            Self::NameserverRemoteDoh => {
                "remote DNS-over-HTTPS dispatcher transport is unsupported"
            }
            Self::NameserverDohDomain => "remote DNS-over-HTTPS authority domain is invalid",
            Self::NameserverDohDomainParallel => {
                "remote Domain DNS-over-HTTPS is unsupported with multi-server parallel query"
            }
            Self::NameserverDohUri => "remote DNS-over-HTTPS URI is outside the bounded profile",
            Self::NameserverDohPortField => {
                "remote DNS-over-HTTPS URI cannot also use the nameserver port field"
            }
            Self::NameserverDohRootsTransport => {
                "rootCertificates is only valid on a remote DNS-over-HTTPS nameserver"
            }
            Self::NameserverDohRootsMaterial => {
                "remote DNS-over-HTTPS rootCertificates must contain readable bounded PEM roots"
            }
            Self::NameserverDohRootsConflict => {
                "all remote DNS-over-HTTPS nameservers must use the same explicit root set"
            }
            Self::NameserverTcpLocalDomain => {
                "local DNS-over-TCP nameserver must use one literal IP"
            }
            Self::NameserverTcpLocalUri => {
                "local DNS-over-TCP nameserver URI is outside the bounded profile"
            }
            Self::NameserverTcpLocalPortField => {
                "local DNS-over-TCP URI cannot also use the nameserver port field"
            }
            Self::NameserverSpecialTarget => {
                "DNS localhost/fakedns nameserver target is unsupported"
            }
            Self::NameserverInvalidDomain => "DNS nameserver domain is invalid",
            Self::NameserverBootstrapHosts => {
                "DNS nameserver bootstrap hosts mapping is ambiguous or unsupported"
            }
            Self::NameserverBootstrapSource => {
                "DNS nameserver domain has no explicit literal bootstrap source"
            }
            Self::NameserverBootstrapDependency => {
                "DNS nameserver bootstrap requires a domain dependency"
            }
            Self::NameserverBootstrapParallelDependency => {
                "parallel DNS bootstrap cannot include a domain dependency"
            }
            Self::TooManyBootstrapAddresses => {
                "DNS nameserver bootstrap address set exceeds the bounded profile"
            }
            Self::TooManyBootstrapEdges => {
                "DNS nameserver bootstrap dependency set exceeds the bounded profile"
            }
            Self::NameserverClientIp => "DNS server clientIp requires unsupported ECS semantics",
            Self::NameserverDomains => "DNS server selection rules are unsupported",
            Self::NameserverExpectedIps => "DNS expected-IP policy is unsupported",
            Self::NameserverUnexpectedIps => "DNS unexpected-IP policy is unsupported",
            Self::NameserverSkipFallback => "DNS server skipFallback is unsupported",
            Self::NameserverActPrior => "DNS server prior matching is unsupported",
            Self::NameserverActUnprior => "DNS server unprior matching is unsupported",
            Self::NameserverFinalQuery => "DNS server finalQuery is unsupported",
            Self::NameserverTag => "DNS server tag dispatch is unsupported",
            Self::NameserverUseSystem => "DNS server UseSystem is unsupported",
            Self::EmptyFamilyIntersection => "global and server DNS families do not intersect",
            Self::TimeoutOutOfRange => "DNS timeout exceeds the bounded configured profile",
            Self::NameserverServeStale => "DNS server stale serving is unsupported",
            Self::NameserverServeExpired => "DNS server expired-TTL serving is unsupported",
            Self::TooManyHostMappings => "DNS hosts table exceeds the bounded configured profile",
            Self::TooManyHostAddresses => {
                "one DNS hosts result exceeds the bounded configured profile"
            }
            Self::HostRuleTooLong => "one DNS hosts rule exceeds the bounded configured profile",
            Self::InvalidHostAlias => "one DNS hosts alias is not a bounded domain",
            Self::TooManyServers { .. } => "DNS server count exceeds the bounded R7N profile",
            Self::TooManyNameserverDomainRules => {
                "one DNS server has too many domain selection rules"
            }
            Self::TooManyNameserverIpRules => {
                "one DNS server has too many expected or unexpected IP rules"
            }
            Self::TooManyPolicyRules => "DNS policy rules exceed the bounded R7N profile",
            Self::NameserverDomainRuleTooLong => {
                "one DNS server domain selection rule exceeds the bounded R7N profile"
            }
        };
        formatter.write_str(message)
    }
}

impl Error for ConfigDrivenDnsCapabilityError {}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum QueryFamily {
    Ipv4,
    Ipv6,
}

impl QueryFamily {
    pub(super) const fn qtype(self) -> u16 {
        match self {
            Self::Ipv4 => 1,
            Self::Ipv6 => 28,
        }
    }

    pub(super) const fn accepts(self, address: IpAddr) -> bool {
        matches!(
            (self, address),
            (Self::Ipv4, IpAddr::V4(_)) | (Self::Ipv6, IpAddr::V6(_))
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct FamilyMask(pub(super) u8);

impl FamilyMask {
    pub(super) const IPV4: u8 = 1;
    pub(super) const IPV6: u8 = 2;
    pub(super) const BOTH: Self = Self(Self::IPV4 | Self::IPV6);

    pub(super) const fn from_strategy(strategy: DnsQueryStrategy) -> Option<Self> {
        match strategy {
            DnsQueryStrategy::UseIp => Some(Self::BOTH),
            DnsQueryStrategy::UseIpv4 => Some(Self(Self::IPV4)),
            DnsQueryStrategy::UseIpv6 => Some(Self(Self::IPV6)),
            DnsQueryStrategy::UseSystem => None,
        }
    }

    pub(super) const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub(super) const fn wants(self, family: QueryFamily) -> bool {
        match family {
            QueryFamily::Ipv4 => self.0 & Self::IPV4 != 0,
            QueryFamily::Ipv6 => self.0 & Self::IPV6 != 0,
        }
    }

    pub(super) const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(super) const fn constrain_call(self, query: ResolveQuery) -> Self {
        let mut call = 0;
        if query.wants_ipv4() {
            call |= Self::IPV4;
        }
        if query.wants_ipv6() {
            call |= Self::IPV6;
        }
        self.intersect(Self(call))
    }
}

#[derive(Clone)]
pub(super) struct PreparedDomainRule {
    pub(super) kind: DnsDomainKind,
    pub(super) value: Box<str>,
}

#[derive(Clone, Copy)]
pub(super) struct PreparedIpRule {
    pub(super) address: IpAddr,
    pub(super) prefix: u8,
}

impl From<DnsIpRulePlan> for PreparedIpRule {
    fn from(rule: DnsIpRulePlan) -> Self {
        Self {
            address: rule.address(),
            prefix: rule.prefix(),
        }
    }
}

#[derive(Clone)]
pub(super) struct PreparedServer {
    pub(super) address: PreparedServerAddress,
    pub(super) transport: PreparedDnsTransport,
    pub(super) family_mask: FamilyMask,
    pub(super) timeout: Duration,
    pub(super) retries: u16,
    pub(super) policy_id: u32,
    pub(super) routing_table: Option<i32>,
    pub(super) detour_index: Option<usize>,
    pub(super) unix_path: Option<Box<str>>,
    pub(super) detour_domain: Option<(Box<str>, u16)>,
    pub(super) identity_digest: [u8; 32],
    pub(super) trusted_peer: Option<(Option<u32>, Option<u32>, [u8; 32])>,
    pub(super) native_server: Option<weneed_config_adapter::NativeDnsServer>,
    pub(super) domains: Arc<[PreparedDomainRule]>,
    pub(super) expected_ips: Arc<[PreparedIpRule]>,
    pub(super) unexpected_ips: Arc<[PreparedIpRule]>,
    pub(super) flags: PreparedServerFlags,
}

#[derive(Clone)]
pub(super) enum PreparedServerAddress {
    Literal(SocketAddr),
    DohLiteral(PreparedDohEndpoint),
    DohDomain(PreparedDohEndpoint),
    Domain { host: Box<str>, port: u16 },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum PreparedDnsTransport {
    Classic,
    TcpLocal,
    TcpRemote,
    DohLocal,
    DohRemote,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    Doq,
    #[cfg(feature = "transport-xhttp-h3")]
    Doh3,
}

impl PreparedDnsTransport {
    pub(super) const fn fixed_dns_id(self) -> bool {
        match self {
            Self::DohLocal | Self::DohRemote => true,
            #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
            Self::Doq => true,
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Doh3 => true,
            _ => false,
        }
    }

    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) const fn over_quic(self) -> bool {
        match self {
            Self::Doq => true,
            #[cfg(feature = "transport-xhttp-h3")]
            Self::Doh3 => true,
            _ => false,
        }
    }
}

#[derive(Clone)]
pub(super) struct PreparedRemoteOutbound {
    pub(super) tag: Box<str>,
    pub(super) handler: OutboundHandler,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum RemoteDnsProtocol {
    Dns,
    Https,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum RemoteFreedomStrategy {
    AsIs,
    UseIp,
    UseIpv4,
    UseIpv6,
    UseIpv4ThenIpv6,
    UseIpv6ThenIpv4,
    ForceIp,
    ForceIpv4,
    ForceIpv6,
    ForceIpv4ThenIpv6,
    ForceIpv6ThenIpv4,
}

impl From<FreedomStrategy> for RemoteFreedomStrategy {
    fn from(strategy: FreedomStrategy) -> Self {
        match strategy {
            FreedomStrategy::AsIs => Self::AsIs,
            FreedomStrategy::UseIp => Self::UseIp,
            FreedomStrategy::UseIpv4 => Self::UseIpv4,
            FreedomStrategy::UseIpv6 => Self::UseIpv6,
            FreedomStrategy::UseIpv4ThenIpv6 => Self::UseIpv4ThenIpv6,
            FreedomStrategy::UseIpv6ThenIpv4 => Self::UseIpv6ThenIpv4,
            FreedomStrategy::ForceIp => Self::ForceIp,
            FreedomStrategy::ForceIpv4 => Self::ForceIpv4,
            FreedomStrategy::ForceIpv6 => Self::ForceIpv6,
            FreedomStrategy::ForceIpv4ThenIpv6 => Self::ForceIpv4ThenIpv6,
            FreedomStrategy::ForceIpv6ThenIpv4 => Self::ForceIpv6ThenIpv4,
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) struct RemoteRouteBinding {
    pub(super) authority: Box<str>,
    pub(super) port: u16,
    pub(super) protocol: RemoteDnsProtocol,
    pub(super) literal_endpoint: Option<SocketAddr>,
    pub(super) routed_endpoint: Option<SocketAddr>,
    pub(super) matched_rule: bool,
    pub(super) rule_tag: Option<Box<str>>,
    pub(super) outbound_index: usize,
    pub(super) outbound_tag: Box<str>,
    pub(super) strategy: RemoteFreedomStrategy,
}

impl RemoteRouteBinding {
    pub(super) fn order_endpoints(
        &self,
        endpoints: &[SocketAddr],
    ) -> Result<Arc<[SocketAddr]>, LookupFailure> {
        if self.protocol == RemoteDnsProtocol::Https && self.literal_endpoint.is_some() {
            let literal = self
                .literal_endpoint
                .ok_or(LookupFailure::RemoteDispatchInvariant)?;
            if self.routed_endpoint.is_none()
                || self.authority.as_ref() != literal.ip().to_string()
                || self.port != literal.port()
                || endpoints != [literal]
            {
                return Err(LookupFailure::RemoteDispatchInvariant);
            }
            // Freedom family strategies resolve and order Domain authorities.
            // A DoH URI has already frozen one literal authority and one routed
            // endpoint; filtering it again would silently change that URI.
            return Ok(Arc::from([literal]));
        }
        if self.literal_endpoint.is_some() || self.routed_endpoint.is_some() {
            return Err(LookupFailure::RemoteDispatchInvariant);
        }
        let mut ordered = Vec::with_capacity(endpoints.len());
        let mut append_family = |ipv4: bool| {
            ordered.extend(
                endpoints
                    .iter()
                    .copied()
                    .filter(|endpoint| endpoint.is_ipv4() == ipv4),
            );
        };
        match self.strategy {
            RemoteFreedomStrategy::AsIs
            | RemoteFreedomStrategy::UseIp
            | RemoteFreedomStrategy::ForceIp => ordered.extend_from_slice(endpoints),
            RemoteFreedomStrategy::UseIpv4 | RemoteFreedomStrategy::ForceIpv4 => {
                append_family(true);
            }
            RemoteFreedomStrategy::UseIpv6 | RemoteFreedomStrategy::ForceIpv6 => {
                append_family(false);
            }
            RemoteFreedomStrategy::UseIpv4ThenIpv6 | RemoteFreedomStrategy::ForceIpv4ThenIpv6 => {
                append_family(true);
                append_family(false);
            }
            RemoteFreedomStrategy::UseIpv6ThenIpv4 | RemoteFreedomStrategy::ForceIpv6ThenIpv4 => {
                append_family(false);
                append_family(true);
            }
        }
        if ordered.is_empty() || ordered.iter().any(|endpoint| endpoint.port() != self.port) {
            return Err(LookupFailure::RemoteAuthorityNoAddress);
        }
        Ok(ordered.into())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RemoteDnsDispatchContext {
    pub(super) target: Destination,
    pub(super) protocol: RemoteDnsProtocol,
    pub(super) skip_dns_resolve: bool,
}

impl RemoteDnsDispatchContext {
    pub(super) fn for_endpoint(endpoint: SocketAddr) -> Self {
        Self {
            target: Destination::new(Network::Tcp, Host::Ip(endpoint.ip()), endpoint.port()),
            protocol: RemoteDnsProtocol::Dns,
            skip_dns_resolve: true,
        }
    }

    pub(super) fn for_domain(host: &str, port: u16) -> Result<Self, LookupFailure> {
        Self::for_domain_protocol(host, port, RemoteDnsProtocol::Dns)
    }

    pub(super) fn for_doh_domain(host: &str, port: u16) -> Result<Self, LookupFailure> {
        Self::for_domain_protocol(host, port, RemoteDnsProtocol::Https)
    }

    pub(super) fn for_domain_protocol(
        host: &str,
        port: u16,
        protocol: RemoteDnsProtocol,
    ) -> Result<Self, LookupFailure> {
        let domain = DomainName::new(host.to_owned()).map_err(|_| LookupFailure::InvalidDomain)?;
        Ok(Self {
            target: Destination::new(Network::Tcp, Host::Domain(domain), port),
            protocol,
            skip_dns_resolve: true,
        })
    }

    pub(super) fn for_doh_endpoint(endpoint: SocketAddr) -> Self {
        Self {
            target: Destination::new(Network::Tcp, Host::Ip(endpoint.ip()), endpoint.port()),
            protocol: RemoteDnsProtocol::Https,
            skip_dns_resolve: true,
        }
    }
}

pub(super) fn remote_dns_group_freedom_strategy(
    start_index: usize,
    outbounds: &[OutboundHandlerPlan],
) -> Option<weneed_config_adapter::DomainStrategyPlan> {
    let mut visited = vec![false; outbounds.len()];
    let mut stack = vec![start_index];
    let mut strategy: Option<weneed_config_adapter::DomainStrategyPlan> = None;
    while let Some(idx) = stack.pop() {
        let (Some(outbound), Some(was_visited)) = (outbounds.get(idx), visited.get_mut(idx)) else {
            continue;
        };
        if *was_visited {
            continue;
        }
        *was_visited = true;
        match outbound.protocol() {
            OutboundProtocolPlan::Freedom(plan) => {
                if strategy.is_none() {
                    strategy = Some(plan.domain_strategy());
                }
            }
            OutboundProtocolPlan::Group(group) => {
                for &m in group.member_indices() {
                    stack.push(m);
                }
                if let Some(fb) = group.fallback_outbound_index() {
                    stack.push(fb);
                }
            }
            _ => return None,
        }
    }
    strategy
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RemoteRouteResolver;

impl Resolver for RemoteRouteResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::Failed(
            "remote DNS route attempted recursive resolution".into(),
        ))
    }
}

pub(super) struct PreparedRemoteDispatcher {
    pub(super) router: Option<Router<RemoteRouteResolver>>,
    pub(super) outbounds: Arc<[PreparedRemoteOutbound]>,
}

pub(super) struct RemoteRouteSelection {
    pub(super) outbound_index: usize,
    pub(super) matched_rule: bool,
    pub(super) rule_tag: Option<Box<str>>,
}

impl PreparedRemoteDispatcher {
    pub(super) fn from_plans(
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        Self::from_plans_bounded(outbounds, routing, false)
    }

    pub(super) fn from_tun_plans(
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        Self::from_plans_bounded(outbounds, routing, true)
    }

    pub(super) fn from_plans_bounded(
        outbounds: &[OutboundHandlerPlan],
        routing: Option<&RoutingPlan>,
        block_vless_for_tun_dns: bool,
    ) -> Result<Self, ConfigDrivenDnsCapabilityError> {
        if outbounds.is_empty() {
            return Err(ConfigDrivenDnsCapabilityError::NameserverRemoteTcpDispatcher);
        }
        let outbounds = outbounds
            .iter()
            .enumerate()
            .map(|(index, outbound)| {
                let handler = match outbound.protocol() {
                    OutboundProtocolPlan::Freedom(plan) => {
                        OutboundHandler::Freedom(map_freedom_strategy(plan.domain_strategy()))
                    }
                    OutboundProtocolPlan::Blackhole => OutboundHandler::Blackhole,
                    OutboundProtocolPlan::Group(_) => {
                        if let Some(strategy) = remote_dns_group_freedom_strategy(index, outbounds)
                        {
                            OutboundHandler::Freedom(map_freedom_strategy(strategy))
                        } else {
                            OutboundHandler::Blackhole
                        }
                    }
                    OutboundProtocolPlan::Vless(_)
                    | OutboundProtocolPlan::VlessReverse(_)
                    | OutboundProtocolPlan::Vmess(_)
                    | OutboundProtocolPlan::AnyTls(_)
                    | OutboundProtocolPlan::Hysteria2(_)
                    | OutboundProtocolPlan::Tuic(_)
                    | OutboundProtocolPlan::Trojan(_)
                    | OutboundProtocolPlan::Shadowsocks(_)
                    | OutboundProtocolPlan::Http(_)
                    | OutboundProtocolPlan::Socks(_)
                    | OutboundProtocolPlan::Wireguard(_)
                        if block_vless_for_tun_dns =>
                    {
                        OutboundHandler::Blackhole
                    }
                    OutboundProtocolPlan::Vless(_)
                    | OutboundProtocolPlan::VlessReverse(_)
                    | OutboundProtocolPlan::Vmess(_)
                    | OutboundProtocolPlan::AnyTls(_)
                    | OutboundProtocolPlan::Hysteria2(_)
                    | OutboundProtocolPlan::Tuic(_)
                    | OutboundProtocolPlan::Trojan(_)
                    | OutboundProtocolPlan::Shadowsocks(_)
                    | OutboundProtocolPlan::Http(_)
                    | OutboundProtocolPlan::Socks(_)
                    | OutboundProtocolPlan::Wireguard(_) => {
                        return Err(ConfigDrivenDnsCapabilityError::NameserverRemoteTcpDispatcher);
                    }
                };
                Ok(PreparedRemoteOutbound {
                    tag: outbound.tag().to_owned().into_boxed_str(),
                    handler,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            router: routing.map(|plan| plan.build_router(RemoteRouteResolver)),
            outbounds: outbounds.into(),
        })
    }

    pub(super) fn select(
        &self,
        context: &RemoteDnsDispatchContext,
    ) -> Result<RemoteRouteSelection, LookupFailure> {
        if !matches!(
            context.protocol,
            RemoteDnsProtocol::Dns | RemoteDnsProtocol::Https
        ) || !context.skip_dns_resolve
            || context.target.network() != Network::Tcp
            || context.target.port() == 0
        {
            return Err(LookupFailure::RemoteDispatchInvariant);
        }
        let decision = self
            .router
            .as_ref()
            .and_then(|router| router.pick_route_without_resolution(&context.target));
        let (outbound_index, matched_rule, rule_tag) = match decision {
            Some(decision) => (
                self.outbounds
                    .iter()
                    .position(|outbound| outbound.tag.as_ref() == decision.outbound_tag())
                    .ok_or(LookupFailure::RemoteOutbound)?,
                true,
                decision
                    .rule_tag()
                    .map(|tag| tag.to_owned().into_boxed_str()),
            ),
            None => (0, false, None),
        };
        self.outbounds
            .get(outbound_index)
            .ok_or(LookupFailure::RemoteOutbound)?;
        Ok(RemoteRouteSelection {
            outbound_index,
            matched_rule,
            rule_tag,
        })
    }

    pub(super) fn bind_domain(
        &self,
        context: &RemoteDnsDispatchContext,
    ) -> Result<RemoteRouteBinding, LookupFailure> {
        if !matches!(
            context.protocol,
            RemoteDnsProtocol::Dns | RemoteDnsProtocol::Https
        ) {
            return Err(LookupFailure::RemoteDispatchInvariant);
        }
        let Host::Domain(authority) = context.target.host() else {
            return Err(LookupFailure::RemoteDispatchInvariant);
        };
        let selection = self.select(context)?;
        let outbound = self
            .outbounds
            .get(selection.outbound_index)
            .ok_or(LookupFailure::RemoteOutbound)?;
        let OutboundHandler::Freedom(strategy) = outbound.handler else {
            return Err(LookupFailure::RemoteBlocked);
        };
        Ok(RemoteRouteBinding {
            authority: authority.as_str().into(),
            port: context.target.port(),
            protocol: context.protocol,
            literal_endpoint: None,
            routed_endpoint: None,
            matched_rule: selection.matched_rule,
            rule_tag: selection.rule_tag,
            outbound_index: selection.outbound_index,
            outbound_tag: outbound.tag.clone(),
            strategy: strategy.into(),
        })
    }

    pub(super) fn bind_doh_endpoint(
        &self,
        context: &RemoteDnsDispatchContext,
    ) -> Result<RemoteRouteBinding, LookupFailure> {
        if context.protocol != RemoteDnsProtocol::Https {
            return Err(LookupFailure::RemoteDispatchInvariant);
        }
        let Host::Ip(address) = context.target.host() else {
            return Err(LookupFailure::RemoteDispatchInvariant);
        };
        let source = SocketAddr::new(*address, context.target.port());
        let selection = self.select(context)?;
        let outbound = self
            .outbounds
            .get(selection.outbound_index)
            .ok_or(LookupFailure::RemoteOutbound)?;
        let OutboundHandler::Freedom(strategy) = outbound.handler else {
            return Err(LookupFailure::RemoteBlocked);
        };
        let routed = self.prepare_exact(selection.outbound_index, source)?;
        Ok(RemoteRouteBinding {
            authority: address.to_string().into_boxed_str(),
            port: context.target.port(),
            protocol: RemoteDnsProtocol::Https,
            literal_endpoint: Some(source),
            routed_endpoint: Some(routed),
            matched_rule: selection.matched_rule,
            rule_tag: selection.rule_tag,
            outbound_index: selection.outbound_index,
            outbound_tag: outbound.tag.clone(),
            strategy: strategy.into(),
        })
    }

    pub(super) fn prepare_exact(
        &self,
        outbound_index: usize,
        endpoint: SocketAddr,
    ) -> Result<SocketAddr, LookupFailure> {
        let selected = self
            .outbounds
            .get(outbound_index)
            .ok_or(LookupFailure::RemoteOutbound)?;
        let target = Destination::new(Network::Tcp, Host::Ip(endpoint.ip()), endpoint.port());
        match prepare_outbound(
            selected.handler,
            &target,
            &RemoteRouteResolver,
            &FirstAddress,
        )
        .map_err(|_| LookupFailure::RemoteOutbound)?
        {
            OutboundPreparation::Blocked { .. } => Err(LookupFailure::RemoteBlocked),
            OutboundPreparation::Dial { dialed, .. } => {
                let Host::Ip(address) = dialed.host() else {
                    return Err(LookupFailure::RemoteDispatchInvariant);
                };
                if dialed.network() != Network::Tcp || dialed.port() == 0 {
                    return Err(LookupFailure::RemoteDispatchInvariant);
                }
                Ok(SocketAddr::new(*address, dialed.port()))
            }
        }
    }

    pub(super) fn dispatch(&self, context: &RemoteDnsDispatchContext) -> Result<SocketAddr, LookupFailure> {
        let Host::Ip(address) = context.target.host() else {
            return Err(LookupFailure::RemoteDispatchInvariant);
        };
        let selection = self.select(context)?;
        self.prepare_exact(
            selection.outbound_index,
            SocketAddr::new(*address, context.target.port()),
        )
    }

    pub(super) fn dispatch_bound(
        &self,
        binding: &RemoteRouteBinding,
        endpoint: SocketAddr,
    ) -> Result<SocketAddr, LookupFailure> {
        let outbound = self
            .outbounds
            .get(binding.outbound_index)
            .ok_or(LookupFailure::RemoteOutbound)?;
        let OutboundHandler::Freedom(strategy) = outbound.handler else {
            return Err(LookupFailure::RemoteDispatchInvariant);
        };
        if binding.protocol != RemoteDnsProtocol::Dns
            || binding.literal_endpoint.is_some()
            || binding.routed_endpoint.is_some()
            || endpoint.port() != binding.port
            || outbound.tag.as_ref() != binding.outbound_tag.as_ref()
            || RemoteFreedomStrategy::from(strategy) != binding.strategy
        {
            return Err(LookupFailure::RemoteDispatchInvariant);
        }
        self.prepare_exact(binding.outbound_index, endpoint)
    }

    pub(super) fn doh_routed_endpoint(
        &self,
        binding: &RemoteRouteBinding,
        endpoint: SocketAddr,
    ) -> Result<SocketAddr, LookupFailure> {
        let outbound = self
            .outbounds
            .get(binding.outbound_index)
            .ok_or(LookupFailure::RemoteOutbound)?;
        let OutboundHandler::Freedom(strategy) = outbound.handler else {
            return Err(LookupFailure::RemoteDispatchInvariant);
        };
        if binding.protocol != RemoteDnsProtocol::Https
            || endpoint.port() != binding.port
            || outbound.tag.as_ref() != binding.outbound_tag.as_ref()
            || RemoteFreedomStrategy::from(strategy) != binding.strategy
        {
            return Err(LookupFailure::RemoteDispatchInvariant);
        }
        match (binding.literal_endpoint, binding.routed_endpoint) {
            (Some(literal), Some(routed))
                if literal == endpoint
                    && binding.authority.as_ref() == endpoint.ip().to_string() =>
            {
                Ok(routed)
            }
            (None, None) => self.prepare_exact(binding.outbound_index, endpoint),
            _ => Err(LookupFailure::RemoteDispatchInvariant),
        }
    }
}

impl PreparedServerAddress {
    pub(super) const fn literal(&self) -> Option<SocketAddr> {
        match self {
            Self::Literal(address) => Some(*address),
            Self::DohLiteral(endpoint) => endpoint.literal_socket(),
            Self::DohDomain(_) | Self::Domain { .. } => None,
        }
    }
}

#[derive(Clone)]
pub(super) enum PreparedBootstrapPlan {
    Static { endpoints: Arc<[SocketAddr]> },
    LiteralRoots { roots: Arc<[usize]> },
}

#[derive(Clone, Copy, Default)]
pub(super) struct PreparedServerFlags(pub(super) u8);

impl PreparedServerFlags {
    pub(super) const DISABLE_CACHE: u8 = 1 << 0;
    pub(super) const SKIP_FALLBACK: u8 = 1 << 1;
    pub(super) const ACT_PRIOR: u8 = 1 << 2;
    pub(super) const ACT_UNPRIOR: u8 = 1 << 3;
    pub(super) const FINAL_QUERY: u8 = 1 << 4;
    pub(super) const CACHE_NEGATIVE: u8 = 1 << 5;

    pub(super) const fn with(mut self, flag: u8, enabled: bool) -> Self {
        if enabled {
            self.0 |= flag;
        }
        self
    }

    pub(super) const fn contains(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl PreparedServer {
    pub(super) const fn disable_cache(&self) -> bool {
        self.flags.contains(PreparedServerFlags::DISABLE_CACHE)
    }

    pub(super) const fn skip_fallback(&self) -> bool {
        self.flags.contains(PreparedServerFlags::SKIP_FALLBACK)
    }

    pub(super) const fn act_prior(&self) -> bool {
        self.flags.contains(PreparedServerFlags::ACT_PRIOR)
    }

    pub(super) const fn act_unprior(&self) -> bool {
        self.flags.contains(PreparedServerFlags::ACT_UNPRIOR)
    }

    pub(super) const fn final_query(&self) -> bool {
        self.flags.contains(PreparedServerFlags::FINAL_QUERY)
    }
}

#[derive(Clone)]
pub(super) struct PreparedHost {
    pub(super) kind: DnsDomainKind,
    pub(super) rule: Box<str>,
    pub(super) ips: Box<[IpAddr]>,
    pub(super) alias: Option<Box<str>>,
}

/// Owned, side-effect-free capability result passed unchanged to the owner.
#[derive(Clone)]
pub struct PreparedDnsPlan {
    pub(super) effective: bool,
    pub(super) global_family_mask: FamilyMask,
    pub(super) servers: Arc<[PreparedServer]>,
    pub(super) hosts: Arc<[PreparedHost]>,
    pub(super) bootstraps: Arc<[Option<PreparedBootstrapPlan>]>,
    pub(super) remote_dispatcher: Option<Arc<PreparedRemoteDispatcher>>,
    pub(super) detour_clients: Arc<HashMap<usize, Arc<dyn crate::hooks::DnsDetourClient>>>,
    pub(super) doh_roots: Option<Arc<RootCertStore>>,
    pub(super) flags: PreparedDnsFlags,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub(super) quic_limits: weneed_config_adapter::GeneralQuicLimits,
    pub(super) resource_budgets: Option<Arc<crate::connection_budget::CoreResourceBudgets>>,
    pub(super) live_reload: Option<Arc<crate::live_reload::LiveReloadRegistry>>,
    pub(super) native: Option<Arc<native::PreparedNativeDns>>,
}
