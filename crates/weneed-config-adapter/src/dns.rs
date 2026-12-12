// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use crate::vless::AddressPlan;
use crate::NativeDnsPlan;

/// Address-family policy selected for one DNS query.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DnsQueryStrategy {
    /// Query both IPv4 and IPv6, matching Xray's `USE_IP` value.
    #[default]
    UseIp,
    /// Query IPv4 only.
    UseIpv4,
    /// Query IPv6 only.
    UseIpv6,
    /// Delegate address-family selection to the system resolver.
    UseSystem,
}

/// Implemented official DNS domain-rule kind.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DnsDomainKind {
    Full,
    Suffix,
    Substring,
}

/// One validated DNS domain rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsDomainRulePlan {
    kind: DnsDomainKind,
    value: String,
}

impl DnsDomainRulePlan {
    #[must_use]
    pub const fn kind(&self) -> DnsDomainKind {
        self.kind
    }

    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// One validated literal IP or CIDR rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DnsIpRulePlan {
    address: IpAddr,
    prefix: u8,
}

impl DnsIpRulePlan {
    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn prefix(self) -> u8 {
        self.prefix
    }
}

/// One validated upstream DNS server policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsNameServerPlan {
    address: AddressPlan,
    port: u16,
    root_certificates: Box<[Box<str>]>,
    client_ip: Option<IpAddr>,
    domains: Vec<DnsDomainRulePlan>,
    expected_ips: Vec<DnsIpRulePlan>,
    query_strategy: DnsQueryStrategy,
    tag: String,
    timeout_ms: u64,
    disable_cache: Option<bool>,
    serve_stale: Option<bool>,
    serve_expired_ttl: Option<u32>,
    unexpected_ips: Vec<DnsIpRulePlan>,
    flags: DnsNameServerFlags,
    policy_id: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DnsNameServerFlags(u8);

impl DnsNameServerFlags {
    const SKIP_FALLBACK: u8 = 1 << 0;
    const ACT_PRIOR: u8 = 1 << 1;
    const FINAL_QUERY: u8 = 1 << 2;
    const ACT_UNPRIOR: u8 = 1 << 3;

    const fn contains(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl DnsNameServerPlan {
    #[must_use]
    pub const fn address(&self) -> &AddressPlan {
        &self.address
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn root_certificates(&self) -> &[Box<str>] {
        &self.root_certificates
    }

    #[must_use]
    pub const fn client_ip(&self) -> Option<IpAddr> {
        self.client_ip
    }

    #[must_use]
    pub const fn skip_fallback(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::SKIP_FALLBACK)
    }

    #[must_use]
    pub fn domains(&self) -> &[DnsDomainRulePlan] {
        &self.domains
    }

    #[must_use]
    pub fn expected_ips(&self) -> &[DnsIpRulePlan] {
        &self.expected_ips
    }

    #[must_use]
    pub const fn query_strategy(&self) -> DnsQueryStrategy {
        self.query_strategy
    }

    #[must_use]
    pub const fn act_prior(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::ACT_PRIOR)
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    #[must_use]
    pub const fn disable_cache(&self) -> Option<bool> {
        self.disable_cache
    }

    #[must_use]
    pub const fn serve_stale(&self) -> Option<bool> {
        self.serve_stale
    }

    #[must_use]
    pub const fn serve_expired_ttl(&self) -> Option<u32> {
        self.serve_expired_ttl
    }

    #[must_use]
    pub const fn final_query(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::FINAL_QUERY)
    }

    #[must_use]
    pub fn unexpected_ips(&self) -> &[DnsIpRulePlan] {
        &self.unexpected_ips
    }

    #[must_use]
    pub const fn act_unprior(&self) -> bool {
        self.flags.contains(DnsNameServerFlags::ACT_UNPRIOR)
    }

    #[must_use]
    pub const fn policy_id(&self) -> u32 {
        self.policy_id
    }
}

/// One deterministic static-host mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsHostMappingPlan {
    domain: DnsDomainRulePlan,
    ips: Vec<IpAddr>,
    proxied_domain: Option<String>,
}

impl DnsHostMappingPlan {
    #[must_use]
    pub const fn domain(&self) -> &DnsDomainRulePlan {
        &self.domain
    }

    #[must_use]
    pub fn ips(&self) -> &[IpAddr] {
        &self.ips
    }

    #[must_use]
    pub fn proxied_domain(&self) -> Option<&str> {
        self.proxied_domain.as_deref()
    }
}

/// Validated official DNS configuration, without resolver or filesystem side effects.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DnsPlan {
    servers: Vec<DnsNameServerPlan>,
    hosts: Vec<DnsHostMappingPlan>,
    client_ip: Option<IpAddr>,
    tag: String,
    query_strategy: DnsQueryStrategy,
    serve_expired_ttl: u32,
    flags: DnsGlobalFlags,
    native: Option<NativeDnsPlan>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct DnsGlobalFlags(u8);

impl DnsGlobalFlags {
    const DISABLE_CACHE: u8 = 1 << 0;
    const SERVE_STALE: u8 = 1 << 1;
    const DISABLE_FALLBACK: u8 = 1 << 2;
    const DISABLE_FALLBACK_IF_MATCH: u8 = 1 << 3;
    const ENABLE_PARALLEL_QUERY: u8 = 1 << 4;

    const fn contains(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

impl DnsPlan {
    pub(crate) fn from_native(native: NativeDnsPlan) -> Self {
        Self {
            native: Some(native),
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn native(&self) -> Option<&NativeDnsPlan> {
        self.native.as_ref()
    }

    /// Whether the source configuration explicitly provided a top-level `"dns"` section.
    #[must_use]
    pub const fn is_explicit_config(&self) -> bool {
        match &self.native {
            Some(native) => native.is_explicit(),
            None => true,
        }
    }

    #[must_use]
    pub fn servers(&self) -> &[DnsNameServerPlan] {
        &self.servers
    }

    #[must_use]
    pub fn hosts(&self) -> &[DnsHostMappingPlan] {
        &self.hosts
    }

    #[must_use]
    pub const fn client_ip(&self) -> Option<IpAddr> {
        self.client_ip
    }

    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub const fn query_strategy(&self) -> DnsQueryStrategy {
        self.query_strategy
    }

    #[must_use]
    pub const fn disable_cache(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::DISABLE_CACHE)
    }

    #[must_use]
    pub const fn serve_stale(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::SERVE_STALE)
    }

    #[must_use]
    pub const fn serve_expired_ttl(&self) -> u32 {
        self.serve_expired_ttl
    }

    #[must_use]
    pub const fn disable_fallback(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::DISABLE_FALLBACK)
    }

    #[must_use]
    pub const fn disable_fallback_if_match(&self) -> bool {
        self.flags
            .contains(DnsGlobalFlags::DISABLE_FALLBACK_IF_MATCH)
    }

    #[must_use]
    pub const fn enable_parallel_query(&self) -> bool {
        self.flags.contains(DnsGlobalFlags::ENABLE_PARALLEL_QUERY)
    }
}
