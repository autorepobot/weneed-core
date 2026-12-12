// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use crate::{DomainName, IpPrefix};

/// Address-family preference or restriction for a DNS lookup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DnsIpStrategy {
    #[default]
    Dual,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

/// An explicit EDNS Client Subnet location or suppression of the option.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DnsClientSubnet {
    Hint(IpPrefix),
    Strip,
}

/// Overrides supplied by one DNS caller, rule, or resolver.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DnsQueryOptions {
    pub ip_strategy: Option<DnsIpStrategy>,
    pub timeout: Option<Duration>,
    pub rewrite_ttl: Option<u32>,
    pub client_subnet: Option<DnsClientSubnet>,
    pub disable_cache: bool,
    pub disable_optimistic: bool,
}

impl DnsQueryOptions {
    /// Applies higher-priority values while retaining both layers' restrictions.
    #[must_use]
    pub fn apply(self, next: Self) -> Self {
        Self {
            ip_strategy: next.ip_strategy.or(self.ip_strategy),
            timeout: next.timeout.or(self.timeout),
            rewrite_ttl: next.rewrite_ttl.or(self.rewrite_ttl),
            client_subnet: next.client_subnet.or(self.client_subnet),
            disable_cache: self.disable_cache || next.disable_cache,
            disable_optimistic: self.disable_optimistic || next.disable_optimistic,
        }
    }

    /// Supplies a hard family boundary only when the caller explicitly requests one.
    #[must_use]
    pub const fn address_families(self) -> ResolveQuery {
        match self.ip_strategy {
            Some(DnsIpStrategy::Ipv4Only) => ResolveQuery::IPV4,
            Some(DnsIpStrategy::Ipv6Only) => ResolveQuery::IPV6,
            _ => ResolveQuery::BOTH,
        }
    }
}

/// A named DNS resolver linked within the current configuration instance.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct DnsResolverId(usize);

impl DnsResolverId {
    #[must_use]
    pub const fn from_index(index: usize) -> Self {
        Self(index)
    }

    #[must_use]
    pub const fn index(self) -> usize {
        self.0
    }
}

/// Requested IP families for one DNS lookup.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ResolveQuery {
    ipv4: bool,
    ipv6: bool,
}

impl ResolveQuery {
    /// IPv4 and IPv6 answers.
    pub const BOTH: Self = Self {
        ipv4: true,
        ipv6: true,
    };
    /// IPv4 answers only.
    pub const IPV4: Self = Self {
        ipv4: true,
        ipv6: false,
    };
    /// IPv6 answers only.
    pub const IPV6: Self = Self {
        ipv4: false,
        ipv6: true,
    };

    /// Whether IPv4 answers were requested.
    #[must_use]
    pub const fn wants_ipv4(self) -> bool {
        self.ipv4
    }

    /// Whether IPv6 answers were requested.
    #[must_use]
    pub const fn wants_ipv6(self) -> bool {
        self.ipv6
    }

    pub(crate) const fn accepts(self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(_) => self.ipv4,
            IpAddr::V6(_) => self.ipv6,
        }
    }
}

/// Synchronous, injected name resolver used by the runtime-independent core.
pub trait Resolver: Send + Sync {
    /// Resolves one domain for the requested families.
    ///
    /// # Errors
    ///
    /// Returns a typed failure instead of an empty success.
    fn lookup(&self, domain: &DomainName, query: ResolveQuery)
    -> Result<Vec<IpAddr>, ResolveError>;

    /// Resolves through an explicitly linked resolver, bypassing default DNS rules.
    ///
    /// # Errors
    /// Returns a failure when the implementation cannot use this resolver.
    fn lookup_named(
        &self,
        _resolver: DnsResolverId,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("named DNS resolution is unavailable"))
    }

    /// Resolves a route's question with the caller's linked resolver and query options.
    ///
    /// # Errors
    /// Returns the selected DNS lookup's failure.
    fn lookup_with_options(
        &self,
        resolver: Option<DnsResolverId>,
        domain: &DomainName,
        query: ResolveQuery,
        _options: DnsQueryOptions,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        match resolver {
            Some(resolver) => self.lookup_named(resolver, domain, query),
            None => self.lookup(domain, query),
        }
    }
}

/// DNS failure visible to routing or an outbound policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResolveError {
    /// This request's owner explicitly cancelled the scoped lookup.
    Cancelled,
    /// Resolver completed successfully but returned no usable answer.
    EmptyResponse,
    /// Resolver returned an address family that was not requested.
    UnexpectedFamily {
        /// Invalid answer.
        address: IpAddr,
        /// Query whose contract was violated.
        query: ResolveQuery,
    },
    /// Adapter-specific failure, retained as a non-secret diagnostic.
    Failed(Box<str>),
}

impl ResolveError {
    /// Creates an adapter failure.
    #[must_use]
    pub fn failed(message: impl Into<Box<str>>) -> Self {
        Self::Failed(message.into())
    }
}

impl fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("DNS lookup was cancelled"),
            Self::EmptyResponse => formatter.write_str("DNS returned no usable addresses"),
            Self::UnexpectedFamily { address, query } => {
                write!(formatter, "DNS returned {address} outside {query:?}")
            }
            Self::Failed(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for ResolveError {}

pub(crate) fn normalize_answers(
    answers: Vec<IpAddr>,
    query: ResolveQuery,
) -> Result<Vec<IpAddr>, ResolveError> {
    let mut normalized = Vec::with_capacity(answers.len());
    for address in answers {
        if !query.accepts(address) {
            return Err(ResolveError::UnexpectedFamily { address, query });
        }
        if !normalized.contains(&address) {
            normalized.push(address);
        }
    }
    if normalized.is_empty() {
        return Err(ResolveError::EmptyResponse);
    }
    Ok(normalized)
}
