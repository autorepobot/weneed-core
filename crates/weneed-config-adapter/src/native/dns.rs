// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[cfg(test)]
use serde_json::Value;
use weneed_routing_core::{
    Condition, DnsResolverId, DomainName, IpPrefix, MatchTarget, NetworkSelectionPlan,
    SharedRouteEnv, TcpFragmentPlan, TlsSpoofPlan, Truth, UdpNoisePlan,
};
pub use weneed_routing_core::{
    DnsClientSubnet, DnsIpStrategy as NativeDnsIpStrategy, DnsQueryOptions as QueryOptions,
};

use super::rules::string;
use super::tun::TunHostPlatform;
use super::{integer, invalid, optional_string};
use crate::{ConfigError, ConfigWarning};

mod group;
mod hosts;
mod https;
mod parse;
pub(in crate::native) mod peer;
mod resolvers;

pub use group::{NativeDnsGroupPlan, NativeDnsGroupStrategy};
pub use hosts::{LiveHostsTable, NativeHostEntry};
pub use https::{NativeDnsHttpMethod, NativeDnsHttpPlan, NativeDnsHttpsPlan};
pub(super) use parse::{DnsParseCtx, DnsParseEnv, parse, parse_ip_strategy, parse_options, subnet};
use parse::{explicit_ddr_domain, find_resolver, qname};
pub use peer::{
    NativeBindSourceMode, NativeRemoteDnsDialPlan, NativeSystemDnsPlan, NativeTrustedPeerPlan,
    NativeTunDnsOverlayEntry,
};
use peer::{LocalDnsIngressEntry, LocalDnsIngressSnapshot, static_self_loop_error_with_ingress};
use resolvers::prefix_overlaps;

const DDR_NAME: &str = "_dns.resolver.arpa";

/// Identifies an SVCB query for Discovery of Designated Resolvers.
#[must_use]
pub fn is_ddr_query(name: &str, kind: u16) -> bool {
    kind == 64 && name.trim_end_matches('.').eq_ignore_ascii_case(DDR_NAME)
}

const DEFAULT_CACHE_CAPACITY: NonZeroUsize =
    NonZeroUsize::new(4096).expect("positive cache capacity");

/// Retention policy for entries that have reached their original TTL.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum NativeDnsCacheExpiry {
    #[default]
    Ttl,
    CapacityOnly,
    Optimistic { stale_window: Option<Duration> },
}

/// Virtual IP address pool configuration for a `fakeIp` resolver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeFakeIpPlan {
    pub tag: Box<str>,
    pub ipv4_range: Option<IpPrefix>,
    pub ipv6_range: Option<IpPrefix>,
    pub max_entries: NonZeroUsize,
    pub ttl_secs: u32,
}

impl NativeFakeIpPlan {
    /// Returns whether an IP address falls within this resolver's configured CIDR range(s),
    /// including reserved addresses such as network, virtual gateway (`+1`), and broadcast.
    #[must_use]
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.ipv4_range.is_some_and(|prefix| prefix.contains(ip))
            || self.ipv6_range.is_some_and(|prefix| prefix.contains(ip))
    }
}

/// Physical-only socket dial options allowed on `dhcp` and `mdns` local DNS resolvers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeLocalDnsDialPlan {
    pub bind_interface: Option<Box<str>>,
    pub routing_mark: u32,
    pub explicit_routing_mark: bool,
    pub routing_table: Option<i32>,
    pub explicit_routing_table: bool,
    pub protect_path: Option<Box<str>>,
    pub auto_detect_interface: Option<bool>,
    pub override_android_vpn: Option<bool>,
    pub bind_sources: crate::DirectDialSources,
    pub connect_timeout_secs: Option<u64>,
}

/// DHCP-discovered adapter DNS resolver configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeDhcpDnsPlan {
    pub interface: Option<Box<str>>,
    pub dial: NativeLocalDnsDialPlan,
}

/// Multicast DNS (`.local`) LAN resolver configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NativeMdnsPlan {
    pub interfaces: Box<[Box<str>]>,
    pub dial: NativeLocalDnsDialPlan,
}

/// Linux `systemd-resolved` D-Bus resolver takeover configuration (`P:L1503-1506`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeResolvedDnsPlan {
    pub tag: Box<str>,
    pub accept_default_resolvers: bool,
    pub dial: NativeLocalDnsDialPlan,
}

/// The operation performed by a native DNS resolver.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeDnsResolverKind {
    System(NativeSystemDnsPlan),
    Hosts(Arc<LiveHostsTable>),
    FakeIp(NativeFakeIpPlan),
    Dhcp(NativeDhcpDnsPlan),
    Mdns(NativeMdnsPlan),
    Resolved(NativeResolvedDnsPlan),
    Udp {
        server: NativeDnsServer,
        retries: u16,
    },
    Tcp {
        server: NativeDnsServer,
        retries: u16,
        idle_timeout: Option<Duration>,
        trusted_peer: Option<NativeTrustedPeerPlan>,
    },
    Tls {
        server: NativeDnsServer,
        retries: u16,
        idle_timeout: Option<Duration>,
        tls: Box<crate::RawTlsClientPlan>,
        padding: bool,
    },
    Http(Box<NativeDnsHttpPlan>),
    Http2c(Box<NativeDnsHttpPlan>),
    Https(Box<NativeDnsHttpsPlan>),
    Http3(Box<NativeDnsHttpsPlan>),
    Quic {
        server: NativeDnsServer,
        retries: u16,
        tls: Box<crate::RawTlsClientPlan>,
        padding: bool,
    },
    Group(NativeDnsGroupPlan),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeDnsServer {
    pub address: crate::AddressPlan,
    pub port: u16,
    pub bootstrap: Option<DnsResolverId>,
    pub routing_table: Option<i32>,
    pub detour: Option<Box<str>>,
    pub detour_index: Option<usize>,
    pub detour_path: Option<String>,
    unix_path: Option<Box<str>>,
    dial: NativeRemoteDnsDialPlan,
}

impl NativeDnsServer {
    #[must_use]
    pub fn unix_path(&self) -> Option<&str> {
        self.unix_path.as_deref()
    }

    #[must_use]
    pub fn netns(&self) -> Option<&str> {
        self.dial.outbound.netns.as_deref()
    }

    #[must_use]
    pub fn outbound_dial_options(&self) -> crate::OutboundDialOptions {
        self.dial.outbound.clone()
    }

    #[must_use]
    pub const fn domain_resolver(&self) -> Option<DnsResolverId> {
        self.dial.domain_resolver
    }

    #[must_use]
    pub const fn dial_ip_strategy(&self) -> Option<NativeDnsIpStrategy> {
        self.dial.ip_strategy
    }

    #[must_use]
    pub const fn bind_v4(&self) -> Option<IpPrefix> {
        self.dial.bind_v4
    }

    #[must_use]
    pub const fn bind_v6(&self) -> Option<IpPrefix> {
        self.dial.bind_v6
    }

    #[must_use]
    pub fn fixed_dial_sources(&self) -> crate::DirectDialSources {
        self.dial.fixed_dial_sources()
    }

    #[must_use]
    pub fn bind_source_mode(&self) -> Option<&'static str> {
        self.dial.bind_source_mode.as_opt_str()
    }

    #[must_use]
    pub const fn bind_address_no_port(&self) -> bool {
        self.dial.socket.bind_address_no_port
    }

    #[must_use]
    pub const fn reuse_addr(&self) -> bool {
        self.dial.socket.reuse_addr
    }

    #[must_use]
    pub const fn udp_fragment(&self) -> bool {
        self.dial.socket.udp_fragment
    }

    #[must_use]
    pub const fn connect_timeout_secs(&self) -> Option<u64> {
        self.dial.connect_timeout_secs
    }

    #[must_use]
    pub const fn tcp_no_delay(&self) -> bool {
        self.dial.tcp.no_delay
    }

    #[must_use]
    pub const fn tcp_keep_alive(&self) -> Option<(bool, u64, u64)> {
        self.dial.tcp_keep_alive
    }

    #[must_use]
    pub const fn tcp_fast_open(&self) -> bool {
        self.dial.tcp.fast_open
    }

    #[must_use]
    pub const fn tcp_multi_path(&self) -> bool {
        self.dial.tcp.multi_path
    }

    #[must_use]
    pub fn tcp_congestion(&self) -> Option<&str> {
        self.dial.tcp_congestion.as_deref()
    }

    #[must_use]
    pub const fn tcp_user_timeout_ms(&self) -> u64 {
        self.dial.tcp_user_timeout_ms
    }

    #[must_use]
    pub const fn tcp_window_clamp(&self) -> u64 {
        self.dial.tcp_window_clamp
    }

    #[must_use]
    pub const fn tcp_max_seg(&self) -> u64 {
        self.dial.tcp_max_seg
    }

    #[must_use]
    pub const fn rx_buffer_bytes(&self) -> u64 {
        self.dial.rx_buffer_bytes
    }

    #[must_use]
    pub const fn tx_buffer_bytes(&self) -> u64 {
        self.dial.tx_buffer_bytes
    }

    #[must_use]
    pub const fn happy_eyeballs(&self) -> Option<(bool, u64, usize, usize)> {
        self.dial.happy_eyeballs
    }

    #[must_use]
    pub const fn network_selection(&self) -> Option<&NetworkSelectionPlan> {
        self.dial.network_selection.as_ref()
    }

    #[must_use]
    pub const fn tcp_fragment(&self) -> Option<&TcpFragmentPlan> {
        self.dial.tcp_fragment.as_ref()
    }

    #[must_use]
    pub const fn udp_noise(&self) -> Option<&UdpNoisePlan> {
        self.dial.udp_noise.as_ref()
    }

    #[must_use]
    pub const fn tls_spoof(&self) -> Option<&TlsSpoofPlan> {
        self.dial.tls_spoof.as_ref()
    }
}

impl NativeDnsResolverKind {
    #[must_use]
    pub fn trusted_peer(&self) -> Option<(Option<u32>, Option<u32>, [u8; 32])> {
        match self {
            Self::Tcp { trusted_peer, .. } => trusted_peer
                .as_ref()
                .map(NativeTrustedPeerPlan::as_tuple),
            Self::Http(plan) | Self::Http2c(plan) => plan.trusted_peer(),
            _ => None,
        }
    }

    #[must_use]
    pub fn system_settings(&self) -> Option<(u64, Option<&str>, &NativeLocalDnsDialPlan)> {
        match self {
            Self::System(plan) => Some((
                plan.native_cache_secs,
                plan.neighbor_domain.as_deref(),
                &plan.dial,
            )),
            _ => None,
        }
    }

    #[must_use]
    pub fn server(&self) -> Option<&NativeDnsServer> {
        match self {
            Self::Udp { server, .. }
            | Self::Tcp { server, .. }
            | Self::Tls { server, .. }
            | Self::Quic { server, .. } => Some(server),
            Self::Http(plan) | Self::Http2c(plan) => Some(&plan.server),
            Self::Https(plan) | Self::Http3(plan) => Some(&plan.http.server),
            Self::System(_)
            | Self::Hosts(_)
            | Self::FakeIp(_)
            | Self::Dhcp(_)
            | Self::Mdns(_)
            | Self::Resolved(_)
            | Self::Group(_) => None,
        }
    }

    pub(super) fn server_mut(&mut self) -> Option<&mut NativeDnsServer> {
        match self {
            Self::Udp { server, .. }
            | Self::Tcp { server, .. }
            | Self::Tls { server, .. }
            | Self::Quic { server, .. } => Some(server),
            Self::Http(plan) | Self::Http2c(plan) => Some(&mut plan.server),
            Self::Https(plan) | Self::Http3(plan) => Some(&mut plan.http.server),
            Self::System(_)
            | Self::Hosts(_)
            | Self::FakeIp(_)
            | Self::Dhcp(_)
            | Self::Mdns(_)
            | Self::Resolved(_)
            | Self::Group(_) => None,
        }
    }

    pub(super) fn client_tls(&self) -> Option<&crate::RawTlsClientPlan> {
        match self {
            Self::Tls { tls, .. } | Self::Quic { tls, .. } => Some(tls),
            Self::Https(plan) | Self::Http3(plan) => Some(&plan.tls),
            _ => None,
        }
    }

    pub(super) fn client_tls_mut(&mut self) -> Option<&mut crate::RawTlsClientPlan> {
        match self {
            Self::Tls { tls, .. } | Self::Quic { tls, .. } => Some(tls),
            Self::Https(plan) | Self::Http3(plan) => Some(&mut plan.tls),
            _ => None,
        }
    }

    pub(super) fn ech_domain_resolver(&self) -> Option<DnsResolverId> {
        let ech = self.client_tls()?.ech()?;
        match &ech.source {
            crate::ClientEchSource::DynamicDns {
                domain_resolver, ..
            } => *domain_resolver,
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ResolverPlan {
    pub(super) tag: Box<str>,
    pub(super) kind: NativeDnsResolverKind,
    pub(super) options: QueryOptions,
    pub(super) identity_digest: [u8; 32],
}

/// One compiled DNS rule, including a linked response reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsRule {
    pub when: Option<Condition>,
    pub response: Option<usize>,
    pub action: DnsRuleAction,
    pub race: bool,
    pub speculative: bool,
}

/// DNS rule actions with resolver and evaluation references already linked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DnsRuleAction {
    SetOptions(QueryOptions),
    Route(usize, QueryOptions),
    Evaluate {
        resolver: usize,
        options: QueryOptions,
        result: usize,
    },
    Respond(usize),
    Reject(u8),
    Drop,
    Predefined(usize),
}

/// Effective options after DNS rules and resolver defaults have been combined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeDnsQueryPolicy {
    pub ip_strategy: NativeDnsIpStrategy,
    pub timeout: Duration,
    pub disable_cache: bool,
    pub disable_optimistic: bool,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<DnsClientSubnet>,
}

/// The result of the ordered native DNS policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeDnsSelection {
    /// The index of a named resolver, or the implicit system resolver.
    Resolver(NativeDnsResolverPath),
    /// A local response code. Zero denotes an empty successful answer.
    Reject(u8),
    /// Suppresses the query and its response.
    Drop,
    /// A configuration-owned local response and its address lookup strategy.
    Predefined(usize, NativeDnsQueryPolicy),
}

/// The effective resolver and the options carried to nested group members.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeDnsResolverPath {
    index: Option<usize>,
    policy: NativeDnsQueryPolicy,
    inherited: QueryOptions,
    overrides: QueryOptions,
    explicit_timeout: bool,
}

impl NativeDnsResolverPath {
    #[must_use]
    pub const fn index(self) -> Option<usize> {
        self.index
    }

    #[must_use]
    pub const fn policy(self) -> NativeDnsQueryPolicy {
        self.policy
    }

    #[must_use]
    pub const fn has_own_timeout(self) -> bool {
        self.explicit_timeout
    }
}

#[derive(Clone, Debug)]
pub(super) struct StaticLoopCandidate {
    pub(super) index: usize,
    pub(super) server: NativeDnsServer,
    pub(super) kind_name: &'static str,
    pub(super) doh_path: Option<Box<str>>,
    pub(super) tls_sni: Option<Box<str>>,
}

/// Tuple export shape for an active TUN overlay entry across crate boundaries.
pub type TunOverlayTuple = (
    Box<str>,
    Option<Box<str>>,
    Option<Box<str>>,
    bool,
    u8,
    u32,
    Box<[(Ipv4Addr, u8)]>,
    Box<[(Ipv6Addr, u8)]>,
    Box<[IpAddr]>,
    Box<[IpAddr]>,
    Box<[IpAddr]>,
);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct DnsPlanFlags(u8);

impl DnsPlanFlags {
    pub(super) const EVALUATES_RESPONSES: u8 = 1 << 0;
    pub(super) const CACHE_ENABLED: u8 = 1 << 1;
    pub(super) const REVERSE_MAPPING: u8 = 1 << 2;
    pub(super) const PROCESS_STATIC: u8 = 1 << 3;
    pub(super) const EXPLICIT_CONFIG: u8 = 1 << 4;

    pub(super) const fn has(self, bit: u8) -> bool {
        (self.0 & bit) != 0
    }

    pub(super) const fn set(&mut self, bit: u8, enabled: bool) {
        if enabled {
            self.0 |= bit;
        } else {
            self.0 &= !bit;
        }
    }
}

/// Linked native DNS dispatch for internal address queries.
#[derive(Clone, Debug)]
pub struct NativeDnsPlan {
    pub(super) resolvers: Box<[ResolverPlan]>,
    pub(super) rules: Box<[DnsRule]>,
    pub(super) predefined: Box<[super::NativeDnsPredefined]>,
    pub(super) final_index: Option<usize>,
    pub(super) timeout: Duration,
    pub(super) timeout_limit: Duration,
    pub(super) ip_strategy: NativeDnsIpStrategy,
    pub(super) client_subnet: Option<DnsClientSubnet>,
    pub(super) cache_capacity: NonZeroUsize,
    pub(super) cache_expiry: NativeDnsCacheExpiry,
    pub(super) flags: DnsPlanFlags,
    pub(super) state: Option<super::NativeStatePlan>,
    pub(super) local_dns_ingress_endpoints: Box<[SocketAddr]>,
    pub(super) shared_local_endpoints: Arc<RwLock<Box<[SocketAddr]>>>,
    pub(super) shared_structured_endpoints: Arc<RwLock<Box<[LocalDnsIngressEntry]>>>,
    pub(super) tun_overlays: Arc<RwLock<Box<[NativeTunDnsOverlayEntry]>>>,
    pub(super) shared_route_env: Arc<SharedRouteEnv>,
    pub(super) find_process: crate::FindProcessMode,
    pub(super) process_live_sets: Vec<Arc<weneed_routing_core::LiveRuleSet>>,
    pub(super) user_agent: Box<str>,
}

impl PartialEq for NativeDnsPlan {
    fn eq(&self, other: &Self) -> bool {
        self.resolvers == other.resolvers
            && self.rules == other.rules
            && self.predefined == other.predefined
            && self.final_index == other.final_index
            && self.timeout == other.timeout
            && self.timeout_limit == other.timeout_limit
            && self.ip_strategy == other.ip_strategy
            && self.client_subnet == other.client_subnet
            && self.cache_capacity == other.cache_capacity
            && self.cache_expiry == other.cache_expiry
            && (self.flags.0 & !DnsPlanFlags::EXPLICIT_CONFIG)
                == (other.flags.0 & !DnsPlanFlags::EXPLICIT_CONFIG)
            && self.state == other.state
            && self.local_dns_ingress_endpoints == other.local_dns_ingress_endpoints
            && self.find_process == other.find_process
            && self.process_live_sets == other.process_live_sets
            && self.user_agent == other.user_agent
    }
}

impl Eq for NativeDnsPlan {}

pub(super) struct DnsReferences {
    pub(super) indices: HashMap<String, usize>,
    pub(super) fake_ip: HashSet<usize>,
    pub(super) hosts: HashSet<usize>,
    pub(super) used: HashSet<usize>,
    pub(super) caller_timeout: Duration,
    pub(super) group_members: Box<[Box<[usize]>]>,
    pub(super) static_candidates: Box<[StaticLoopCandidate]>,
    pub(super) shared_local_endpoints: Arc<RwLock<Box<[SocketAddr]>>>,
    pub(super) shared_structured_endpoints: Arc<RwLock<Box<[LocalDnsIngressEntry]>>>,
    pub(super) shared_tun_overlays: Arc<RwLock<Box<[NativeTunDnsOverlayEntry]>>>,
    pub(super) tun_platform: TunHostPlatform,
}

impl DnsReferences {
    pub(super) fn note_query_options(&mut self, options: QueryOptions) {
        if let Some(timeout) = options.timeout {
            self.caller_timeout = self.caller_timeout.max(timeout);
        }
    }

    pub(super) fn link(&mut self, tag: &str, path: &str) -> Result<DnsResolverId, ConfigError> {
        let index = find_resolver(tag, path, &self.indices)?;
        if self.fake_ip.contains(&index) {
            return Err(invalid(
                path,
                "fakeIp resolver cannot be referenced outside dns.rules",
            ));
        }
        self.used.insert(index);
        Ok(DnsResolverId::from_index(index))
    }

    pub(super) fn link_ech_resolver(
        &mut self,
        tag: &str,
        path: &str,
    ) -> Result<DnsResolverId, ConfigError> {
        let index = find_resolver(tag, path, &self.indices)?;
        if self.fake_ip.contains(&index) {
            return Err(invalid(
                path,
                "ECH domainResolver cannot reference a fakeIp resolver",
            ));
        }
        if self.hosts.contains(&index) {
            return Err(invalid(
                path,
                "ECH domainResolver cannot reference a hosts resolver",
            ));
        }
        self.used.insert(index);
        Ok(DnsResolverId::from_index(index))
    }

    /// Replaces the structured local DNS ingress table from compiled
    /// inbound/TUN/DNS plans and immediately re-runs [`Self::validate_final_self_loops`].
    pub(super) fn refresh_and_validate_local_dns_ingress(
        &self,
        dns_inbounds: &[super::NativeDnsInboundPlan],
        inbounds: &[crate::InboundHandlerPlan],
        tuns: &[super::NativeTunPlan],
        routing_hijacks_dns: bool,
    ) -> Result<(), ConfigError> {
        let collected = peer::collect_structured_local_dns_ingress(
            dns_inbounds,
            inbounds,
            tuns,
            routing_hijacks_dns,
        );
        *self
            .shared_structured_endpoints
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = collected;
        self.validate_final_self_loops()
    }

    pub(super) fn validate_final_self_loops(&self) -> Result<(), ConfigError> {
        let mut reachable = self.used.clone();
        let mut stack: Vec<usize> = self.used.iter().copied().collect();
        while let Some(idx) = stack.pop() {
            if let Some(members) = self.group_members.get(idx) {
                for &member in members {
                    if reachable.insert(member) {
                        stack.push(member);
                    }
                }
            }
        }
        let local_endpoints = self
            .shared_local_endpoints
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let structured_endpoints = self
            .shared_structured_endpoints
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tun_overlays = self
            .shared_tun_overlays
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ingress = LocalDnsIngressSnapshot {
            local_endpoints: &local_endpoints,
            tun_overlays: &tun_overlays,
            structured_entries: &structured_endpoints,
        };
        for candidate in &self.static_candidates {
            if !reachable.contains(&candidate.index) {
                continue;
            }
            if let Some(err) = static_self_loop_error_with_ingress(
                candidate.index,
                &candidate.server,
                candidate.kind_name,
                candidate.doh_path.as_deref(),
                candidate.tls_sni.as_deref(),
                &ingress,
            ) {
                return Err(err);
            }
        }
        Ok(())
    }

    pub(super) fn warn_unused(&self, warnings: &mut Vec<ConfigWarning>) {
        for index in 0..self.indices.len() {
            if !self.used.contains(&index) {
                warnings.push(ConfigWarning {
                    path: format!("$.dns.resolvers[{index}]"),
                    message: "resolver is declared but never referenced".into(),
                });
            }
        }
    }
}

impl NativeDnsPlan {
    pub(super) fn include_caller_timeouts(&mut self, references: &DnsReferences) {
        self.timeout_limit = self.timeout_limit.max(references.caller_timeout);
    }

    pub(super) fn set_user_agent(&mut self, user_agent: &str) {
        self.user_agent = user_agent.into();
    }

    /// Configured global HTTP `User-Agent` inherited from `general.userAgent`
    /// (default `"curl/8.12.1"`).
    #[must_use]
    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    /// Whether the source native JSON document included an explicit top-level `"dns"` object.
    #[must_use]
    pub const fn is_explicit(&self) -> bool {
        self.flags.has(DnsPlanFlags::EXPLICIT_CONFIG)
    }

    #[must_use]
    pub fn get_predefined(&self, index: usize) -> Option<&super::NativeDnsPredefined> {
        self.predefined.get(index)
    }

    #[must_use]
    pub fn predefined(&self, index: usize) -> &super::NativeDnsPredefined {
        static FALLBACK_PREDEFINED: std::sync::LazyLock<super::NativeDnsPredefined> =
            std::sync::LazyLock::new(|| super::NativeDnsPredefined {
                rcode: 2,
                answer: Box::new([]),
                authority: Box::new([]),
                additional: Box::new([]),
            });
        self.predefined.get(index).unwrap_or(&FALLBACK_PREDEFINED)
    }

    pub fn resolvers(&self) -> impl ExactSizeIterator<Item = &NativeDnsResolverKind> {
        self.resolvers.iter().map(|resolver| &resolver.kind)
    }

    pub(super) const fn final_index(&self) -> Option<usize> {
        self.final_index
    }

    pub(super) fn resolver_servers_mut(&mut self) -> impl Iterator<Item = &mut NativeDnsServer> {
        self.resolvers
            .iter_mut()
            .filter_map(|resolver| resolver.kind.server_mut())
    }

    /// Auto-reloading hosts tables configured on `hosts` resolvers.
    #[must_use]
    pub fn live_hosts_tables(&self) -> Vec<Arc<LiveHostsTable>> {
        self.resolvers
            .iter()
            .filter_map(|resolver| match &resolver.kind {
                NativeDnsResolverKind::Hosts(table) if table.auto_reload() => {
                    Some(Arc::clone(table))
                }
                _ => None,
            })
            .collect()
    }

    #[must_use]
    pub fn get_resolver(&self, index: usize) -> Option<&NativeDnsResolverKind> {
        self.resolvers.get(index).map(|resolver| &resolver.kind)
    }

    #[must_use]
    pub fn resolver(&self, index: usize) -> &NativeDnsResolverKind {
        static FALLBACK_RESOLVER: std::sync::LazyLock<NativeDnsResolverKind> =
            std::sync::LazyLock::new(|| {
                NativeDnsResolverKind::Group(NativeDnsGroupPlan::empty_fallback())
            });
        self.resolvers
            .get(index)
            .map_or(&FALLBACK_RESOLVER, |resolver| &resolver.kind)
    }

    /// Upper bound for owner admission before a query's rule is selected.
    #[must_use]
    pub const fn timeout_limit(&self) -> Duration {
        self.timeout_limit
    }

    /// Maximum number of native in-memory DNS cache entries.
    #[must_use]
    pub const fn cache_capacity(&self) -> usize {
        self.cache_capacity.get()
    }

    /// Returns the configured policy for entries that have reached their TTL.
    #[must_use]
    pub const fn cache_expiry(&self) -> NativeDnsCacheExpiry {
        self.cache_expiry
    }

    /// Retained as `false` for raw TUN-fast-path identity compatibility; runtime
    /// `reverseMapping` restoration is handled inside `routing_resolution.rs`.
    #[must_use]
    pub const fn reverse_mapping(&self) -> bool {
        false
    }

    /// Configured `dns.reverseMapping` boolean switch.
    #[must_use]
    pub const fn reverse_mapping_enabled(&self) -> bool {
        self.flags.has(DnsPlanFlags::REVERSE_MAPPING)
    }

    /// Shared routing/neighbor/network environment coordinator across `ruleSets`, `dns`, and `route`.
    #[must_use]
    pub fn shared_route_env(&self) -> &Arc<SharedRouteEnv> {
        &self.shared_route_env
    }

    /// Immutable 32-byte identity digest for leaf resolver `index`.
    #[must_use]
    pub fn resolver_identity_digest(&self, index: usize) -> Option<[u8; 32]> {
        self.resolvers.get(index).map(|r| r.identity_digest)
    }

    /// Active TUN overlays recorded during `validate_tun_overlap`.
    #[must_use]
    pub fn tun_overlays(&self) -> Box<[NativeTunDnsOverlayEntry]> {
        self.tun_overlays
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Exported-type snapshot of active TUN overlays for cross-crate callers
    /// (`dns_mode`: `0 = Disabled`, `1 = Native`, `2 = SystemAndHijack`, `3 = HijackOnly`).
    #[must_use]
    pub fn tun_overlay_tuples(&self) -> Vec<TunOverlayTuple> {
        self.tun_overlays()
            .into_vec()
            .into_iter()
            .map(|entry| {
                let dns_mode = match entry.dns_mode {
                    crate::native::tun::NativeTunDnsMode::Disabled => 0,
                    crate::native::tun::NativeTunDnsMode::Native => 1,
                    crate::native::tun::NativeTunDnsMode::SystemAndHijack => 2,
                    crate::native::tun::NativeTunDnsMode::HijackOnly => 3,
                };
                (
                    entry.tag,
                    entry.netns,
                    entry.interface_name,
                    entry.is_darwin_utun,
                    dns_mode,
                    entry.output_mark,
                    entry.ipv4_addresses,
                    entry.ipv6_addresses,
                    entry.published_dns_ips,
                    entry.virtual_dns_ips,
                    entry.external_dns_ips,
                )
            })
            .collect()
    }

    #[must_use]
    pub const fn state(&self) -> Option<&super::NativeStatePlan> {
        self.state.as_ref()
    }

    /// Declared local DNS ingress socket endpoints (`dns` inbounds and TUN DNS),
    /// used by `dhcp` to avoid forwarding queries back into Weneed Core itself.
    #[must_use]
    pub fn local_dns_ingress_endpoints(&self) -> &[SocketAddr] {
        &self.local_dns_ingress_endpoints
    }

    pub(super) fn set_local_dns_ingress_endpoints(&mut self, endpoints: Box<[SocketAddr]>) {
        self.shared_local_endpoints
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone_from(&endpoints);
        self.local_dns_ingress_endpoints = endpoints;
    }

    pub(super) fn extend_local_dns_ingress_endpoints(&mut self, extra: &[SocketAddr]) {
        if extra.is_empty() {
            return;
        }
        let mut combined = self.local_dns_ingress_endpoints.to_vec();
        for &ep in extra {
            if !combined.contains(&ep) {
                combined.push(ep);
            }
        }
        let boxed = combined.into_boxed_slice();
        self.shared_local_endpoints
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone_from(&boxed);
        self.local_dns_ingress_endpoints = boxed;
    }

    pub(super) fn set_structured_local_dns_ingress_entries(
        &mut self,
        entries: Box<[LocalDnsIngressEntry]>,
    ) {
        *self
            .shared_structured_endpoints
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = entries;
    }

    /// Reports whether any configured DNS rule uses `when.preferredBy`.
    #[must_use]
    pub fn uses_dns_preferred_by(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.when.as_ref().is_some_and(Condition::uses_dns_preferred_by))
    }

    /// Reports whether any configured DNS rule (or referenced live rule set) currently evaluates
    /// a local process, Android package, or OS user/UID predicate.
    #[must_use]
    pub fn uses_process_predicate(&self) -> bool {
        self.rules
            .iter()
            .any(|rule| rule.when.as_ref().is_some_and(Condition::uses_process_predicate))
    }

    pub(super) fn uses_static_process_predicate(&self) -> bool {
        self.rules.iter().any(|rule| {
            rule.when
                .as_ref()
                .is_some_and(crate::routing::condition_uses_static_process_predicate)
        })
    }

    pub(super) fn set_process_gate(
        &mut self,
        find_process: crate::FindProcessMode,
        static_uses: bool,
        live_sets: Vec<Arc<weneed_routing_core::LiveRuleSet>>,
    ) {
        self.find_process = find_process;
        self.flags.set(DnsPlanFlags::PROCESS_STATIC, static_uses);
        self.process_live_sets = live_sets;
    }

    /// Configured `route.findProcess` policy (`auto` when `route` is omitted).
    #[must_use]
    pub const fn find_process(&self) -> crate::FindProcessMode {
        self.find_process
    }

    /// Reports whether DNS runtime lookup should inspect local socket ownership under
    /// `route.findProcess` (`auto`/`always`/`off`) across static and live rules.
    #[must_use]
    pub fn should_collect_process(&self) -> bool {
        match self.find_process {
            crate::FindProcessMode::Off => false,
            crate::FindProcessMode::Always => true,
            crate::FindProcessMode::Auto => {
                self.flags.has(DnsPlanFlags::PROCESS_STATIC)
                    || self
                        .process_live_sets
                        .iter()
                        .any(|live| live.uses_process_predicate())
            }
        }
    }

    /// Returns all live rule sets referenced by configured DNS rules.
    #[must_use]
    pub fn live_rule_sets(&self) -> Vec<Arc<weneed_routing_core::LiveRuleSet>> {
        let mut out = Vec::new();
        for rule in &self.rules {
            if let Some(when) = &rule.when {
                crate::routing::collect_condition_live_rule_sets(when, &mut out);
            }
        }
        out
    }

    /// Iterates `(resolver_index, fake_ip_plan)` across all configured `fakeIp` resolvers.
    pub fn fake_ip_resolvers(&self) -> impl Iterator<Item = (usize, &NativeFakeIpPlan)> {
        self.resolvers.iter().enumerate().filter_map(|(index, resolver)| {
            match &resolver.kind {
                NativeDnsResolverKind::FakeIp(plan) => Some((index, plan)),
                _ => None,
            }
        })
    }

    /// Validates that no `fakeIp` pool overlaps any TUN virtual interface subnet, checks
    /// Linux `autoRedirect.outputMark` collisions, and records TUN overlay snapshots.
    pub(super) fn validate_tun_overlap(
        &self,
        tuns: &[super::NativeTunPlan],
    ) -> Result<(), ConfigError> {
        if tuns.is_empty() {
            return Ok(());
        }
        let mut tun_prefixes = Vec::new();
        let mut overlays = Vec::with_capacity(tuns.len());
        let current_platform = TunHostPlatform::current();
        for tun in tuns {
            for &(addr, prefix_len) in tun.ipv4_addresses() {
                if let Ok(pref) = IpPrefix::new(IpAddr::V4(addr), prefix_len) {
                    tun_prefixes.push(pref);
                }
            }
            for &(addr, prefix_len) in tun.ipv6_addresses() {
                if let Ok(pref) = IpPrefix::new(IpAddr::V6(addr), prefix_len) {
                    tun_prefixes.push(pref);
                }
            }
            let auto_redir = tun.auto_redirect();
            if auto_redir.enabled && auto_redir.output_mark > 0 {
                for (index, resolver) in self.resolvers.iter().enumerate() {
                    let conflict = match &resolver.kind {
                        NativeDnsResolverKind::System(sys) => {
                            tun.netns().is_none()
                                && sys.dial.routing_mark != 0
                                && sys.dial.routing_mark != auto_redir.output_mark
                        }
                        NativeDnsResolverKind::Dhcp(dhcp) => {
                            tun.netns().is_none()
                                && dhcp.dial.routing_mark != 0
                                && dhcp.dial.routing_mark != auto_redir.output_mark
                        }
                        NativeDnsResolverKind::Mdns(mdns) => {
                            tun.netns().is_none()
                                && mdns.dial.routing_mark != 0
                                && mdns.dial.routing_mark != auto_redir.output_mark
                        }
                        NativeDnsResolverKind::Resolved(resolved) => {
                            tun.netns().is_none()
                                && resolved.dial.routing_mark != 0
                                && resolved.dial.routing_mark != auto_redir.output_mark
                        }
                        kind => kind.server().is_some_and(|s| {
                            let dial = s.outbound_dial_options();
                            s.detour.is_none()
                                && s.unix_path().is_none()
                                && dial.netns.as_deref() == tun.netns()
                                && dial.routing_mark != 0
                                && dial.routing_mark != auto_redir.output_mark
                        }),
                    };
                    if conflict {
                        return Err(invalid(
                            format!("$.dns.resolvers[{index}].dial.routingMark"),
                            "DNS resolver dial.routingMark conflicts with active TUN autoRedirect.outputMark",
                        ));
                    }
                }
            }
            overlays.push(NativeTunDnsOverlayEntry {
                tag: tun.tag().to_owned().into_boxed_str(),
                netns: tun.netns().map(|s| s.to_owned().into_boxed_str()),
                interface_name: tun.interface_name().map(|s| s.to_owned().into_boxed_str()),
                is_darwin_utun: matches!(current_platform, TunHostPlatform::MacOs | TunHostPlatform::Ios),
                dns_mode: tun.dns_mode(),
                output_mark: if auto_redir.enabled { auto_redir.output_mark } else { 0 },
                ipv4_addresses: tun.ipv4_addresses().to_vec().into_boxed_slice(),
                ipv6_addresses: tun.ipv6_addresses().to_vec().into_boxed_slice(),
                published_dns_ips: tun.published_dns_ips().to_vec().into_boxed_slice(),
                virtual_dns_ips: tun.virtual_dns_ips().to_vec().into_boxed_slice(),
                external_dns_ips: tun.external_dns_ips().to_vec().into_boxed_slice(),
            });
        }
        *self
            .tun_overlays
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = overlays.into_boxed_slice();
        for (index, fake) in self.fake_ip_resolvers() {
            if let Some(range) = fake.ipv4_range
                && tun_prefixes
                    .iter()
                    .any(|pref| pref.network().is_ipv4() && prefix_overlaps(range, *pref))
            {
                return Err(invalid(
                    format!("$.dns.resolvers[{index}].settings.ipv4Range"),
                    "fakeIp ipv4Range must not overlap tun.settings.address",
                ));
            }
            if let Some(range) = fake.ipv6_range
                && tun_prefixes
                    .iter()
                    .any(|pref| pref.network().is_ipv6() && prefix_overlaps(range, *pref))
            {
                return Err(invalid(
                    format!("$.dns.resolvers[{index}].settings.ipv6Range"),
                    "fakeIp ipv6Range must not overlap tun.settings.address",
                ));
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn get_resolver_tag(&self, index: usize) -> Option<&str> {
        self.resolvers
            .get(index)
            .map(|resolver| resolver.tag.as_ref())
    }

    #[must_use]
    pub fn resolver_tag(&self, index: usize) -> &str {
        self.resolvers
            .get(index)
            .map_or("", |resolver| resolver.tag.as_ref())
    }

    /// Selects a linked resolver with its defaults, independently of DNS rules.
    #[must_use]
    pub fn select_named(&self, resolver: DnsResolverId) -> Option<NativeDnsSelection> {
        self.select_named_with_options(resolver, QueryOptions::default())
    }

    #[must_use]
    pub fn select_named_with_options(
        &self, resolver: DnsResolverId, options: QueryOptions,
    ) -> Option<NativeDnsSelection> {
        let index = resolver.index();
        (index < self.resolvers.len())
            .then(|| self.select_resolver(Some(index), options))
    }

    /// Projects the group's inherited options down to a linked member.
    #[must_use]
    pub fn select_group_member(
        &self,
        parent: NativeDnsResolverPath,
        member: DnsResolverId,
    ) -> Option<NativeDnsSelection> {
        let index = member.index();
        (index < self.resolvers.len()).then(|| {
            NativeDnsSelection::Resolver(self.resolver_path(
                Some(index),
                parent.inherited,
                parent.overrides,
            ))
        })
    }

    /// Returns the first terminal rule or the configured fallback.
    #[must_use]
    pub fn select(&self, domain: &DomainName) -> NativeDnsSelection {
        self.select_matching(&MatchTarget::query(domain))
    }

    /// Selects using the available metadata for this DNS question.
    #[must_use]
    pub fn select_matching(&self, target: &MatchTarget<'_>) -> NativeDnsSelection {
        self.select_with_options(target, QueryOptions::default())
    }

    #[must_use]
    pub fn select_with_options(&self, target: &MatchTarget<'_>, options: QueryOptions) -> NativeDnsSelection {
        self.select_rules(target, false, options, false, 1, None)
    }

    /// Selects a resolver or policy action using external-query provenance and DNS wire class/type.
    #[must_use]
    pub fn select_query(
        &self,
        target: &MatchTarget<'_>,
        options: QueryOptions,
        external_client_query: bool,
        qclass: u16,
        query_type: Option<u16>,
    ) -> NativeDnsSelection {
        self.select_rules(target, false, options, external_client_query, qclass, query_type)
    }

    /// Selects a designated-resolver discovery response from explicitly authorized rules.
    #[must_use]
    pub fn select_ddr(&self, target: &MatchTarget<'_>) -> NativeDnsSelection {
        self.select_rules(target, true, QueryOptions::default(), false, 1, None)
    }

    /// Whether a resolver or one of its group members can exchange a resource-record query.
    #[must_use]
    pub fn supports_record_queries(&self, index: usize) -> bool {
        let mut pending = vec![index];
        let mut seen = HashSet::new();
        while let Some(index) = pending.pop() {
            if !seen.insert(index) {
                continue;
            }
            match self.resolver(index) {
                NativeDnsResolverKind::System(_)
                | NativeDnsResolverKind::Hosts(_)
                | NativeDnsResolverKind::FakeIp(_) => {}
                NativeDnsResolverKind::Group(group) => pending.extend(group.members().iter().map(|id| id.index())),
                _ => return true,
            }
        }
        false
    }

    #[must_use]
    pub const fn evaluates_responses(&self) -> bool {
        self.flags.has(DnsPlanFlags::EVALUATES_RESPONSES)
    }

    #[must_use]
    pub fn rules(&self) -> &[DnsRule] {
        &self.rules
    }

    #[must_use]
    pub fn select_final(&self, options: QueryOptions) -> NativeDnsSelection {
        self.select_resolver(self.final_index, options)
    }

    #[must_use]
    pub fn select_predefined(&self, index: usize, options: QueryOptions) -> NativeDnsSelection {
        let policy = self.resolver_path(None, QueryOptions::default(), options).policy();
        NativeDnsSelection::Predefined(index, policy)
    }

    fn select_rules(
        &self,
        target: &MatchTarget<'_>,
        discovery: bool,
        mut options: QueryOptions,
        external_client_query: bool,
        qclass: u16,
        query_type: Option<u16>,
    ) -> NativeDnsSelection {
        for rule in &self.rules {
            if discovery && rule.response.is_some() {
                continue;
            }
            if rule
                .when
                .as_ref()
                .is_some_and(|when| when.evaluate(target) != Truth::True)
            {
                continue;
            }
            if discovery && !matches!(rule.action, DnsRuleAction::SetOptions(_)) {
                let exact = rule.when.as_ref().is_some_and(explicit_ddr_domain);
                let applicable = match rule.action {
                    DnsRuleAction::Route(index, _) => self.supports_record_queries(index),
                    DnsRuleAction::Reject(_) | DnsRuleAction::Drop | DnsRuleAction::Predefined(_) => true,
                    _ => false,
                };
                if !(exact && applicable) {
                    continue;
                }
            }
            match rule.action {
                DnsRuleAction::SetOptions(next) => options = options.apply(next),
                DnsRuleAction::Route(index, next) => {
                    if matches!(self.resolver(index), NativeDnsResolverKind::FakeIp(_))
                        && (discovery
                            || !external_client_query
                            || qclass != 1
                            || !matches!(query_type, None | Some(1 | 28)))
                    {
                        continue;
                    }
                    return self.select_resolver(Some(index), options.apply(next));
                }
                DnsRuleAction::Reject(code) => return NativeDnsSelection::Reject(code),
                DnsRuleAction::Drop => return NativeDnsSelection::Drop,
                DnsRuleAction::Predefined(index) => {
                    return self.select_predefined(index, options);
                }
                DnsRuleAction::Evaluate { .. } | DnsRuleAction::Respond(_) => {}
            }
        }
        if discovery {
            NativeDnsSelection::Reject(0)
        } else {
            self.select_final(options)
        }
    }

    #[must_use]
    pub fn select_resolver(&self, index: Option<usize>, overrides: QueryOptions) -> NativeDnsSelection {
        NativeDnsSelection::Resolver(self.resolver_path(index, QueryOptions::default(), overrides))
    }

    fn resolver_path(
        &self,
        index: Option<usize>,
        inherited: QueryOptions,
        overrides: QueryOptions,
    ) -> NativeDnsResolverPath {
        let resolved = index.and_then(|idx| self.resolvers.get(idx));
        let declared = resolved.map_or_else(QueryOptions::default, |r| r.options);
        let inherited = declared.apply(inherited);
        let options = inherited.apply(overrides);
        let strip_client_subnet = matches!(
            resolved.map(|r| &r.kind),
            None | Some(
                NativeDnsResolverKind::System(_)
                    | NativeDnsResolverKind::Hosts(_)
                    | NativeDnsResolverKind::FakeIp(_)
                    | NativeDnsResolverKind::Mdns(_)
                    | NativeDnsResolverKind::Resolved(_)
            )
        );
        NativeDnsResolverPath {
            index,
            inherited,
            overrides,
            explicit_timeout: declared.timeout.is_some(),
            policy: NativeDnsQueryPolicy {
                ip_strategy: options.ip_strategy.unwrap_or(self.ip_strategy),
                timeout: options.timeout.unwrap_or(self.timeout),
                disable_cache: !self.flags.has(DnsPlanFlags::CACHE_ENABLED) || options.disable_cache,
                disable_optimistic: options.disable_optimistic,
                rewrite_ttl: options.rewrite_ttl,
                client_subnet: if strip_client_subnet {
                    None
                } else {
                    options.client_subnet.or(self.client_subnet)
                },
            },
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/native_dns_extended_config_tests.rs"]
mod dns_extended_config_tests;

#[cfg(test)]
#[path = "../unit_tests/native_dns_audit_tests.rs"]
mod w1_dns_audit_tests;
