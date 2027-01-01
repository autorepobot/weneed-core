// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared client and server reply ownership. Names remain names until the
//! carrier requires a literal. A legacy IP-only response has no ordinal.

#[cfg(feature = "udp-relay")]
use super::SocketAddr;
use super::{Destination, Host, IpAddr, NativeTunUdpNatPolicy};
use std::collections::{HashMap, HashSet};
use weneed_routing_core::Network;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum LogicalHostKey {
    Ip(IpAddr),
    Domain(Box<str>),
}

impl LogicalHostKey {
    #[must_use]
    pub fn from_host(host: &Host) -> Self {
        match host {
            Host::Ip(ip) => Self::Ip(ip.to_canonical()),
            Host::Domain(name) => Self::Domain(
                name.as_str()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
                    .into_boxed_str(),
            ),
        }
    }
}

/// Canonical origin or wire identity. Do not collapse distinct names that
/// happen to resolve to the same address at a different endpoint.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct LogicalDestKey {
    pub host: LogicalHostKey,
    pub port: u16,
}

impl LogicalDestKey {
    #[must_use]
    pub fn from_destination(dest: &Destination) -> Self {
        Self {
            host: LogicalHostKey::from_host(dest.host()),
            port: dest.port(),
        }
    }
}

struct Original {
    destination: Destination,
    retain_ip: bool,
}

impl Original {
    fn restore(&self, reply: &Destination) -> (Destination, bool) {
        if self.retain_ip && matches!(reply.host(), Host::Ip(_)) {
            (reply.clone(), false)
        } else {
            (self.destination.clone(), true)
        }
    }
}

enum Names {
    Unique(LogicalDestKey),
    Ambiguous { retain_all: bool },
}

/// Published only by successful writes. A duplicate wire identity must
/// never replace the owner of a still outstanding reply.
#[derive(Default)]
pub struct ProxyReplyReverseTable {
    exact: HashMap<LogicalDestKey, Original>,
    named: HashMap<u16, Names>,
    hosts: HashSet<LogicalHostKey>,
}

impl ProxyReplyReverseTable {
    #[cfg(feature = "udp-relay")]
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }

    #[must_use]
    pub(crate) fn permits(&self, original: &Destination, wire: &Destination) -> bool {
        self.exact
            .get(&LogicalDestKey::from_destination(wire))
            .is_none_or(|owner| {
                LogicalDestKey::from_destination(&owner.destination)
                    == LogicalDestKey::from_destination(original)
            })
    }

    pub fn record_outbound(
        &mut self,
        original: &Destination,
        wire: &Destination,
        disable_unmapping: bool,
    ) {
        let key = LogicalDestKey::from_destination(wire);
        if self.exact.contains_key(&key) {
            return;
        }
        let retain_ip = disable_unmapping && matches!(original.host(), Host::Domain(_));
        if matches!(key.host, LogicalHostKey::Domain(_)) {
            self.named
                .entry(key.port)
                .and_modify(|names| {
                    let retain_all = match names {
                        Names::Unique(first) => {
                            self.exact.get(first).is_some_and(|entry| entry.retain_ip)
                        }
                        Names::Ambiguous { retain_all } => *retain_all,
                    };
                    *names = Names::Ambiguous {
                        retain_all: retain_all && retain_ip,
                    };
                })
                .or_insert_with(|| Names::Unique(key.clone()));
        }
        self.hosts.insert(key.host.clone());
        self.exact.insert(
            key,
            Original {
                destination: original.clone(),
                retain_ip,
            },
        );
    }

    /// Return the original logical source when uniquely identified. If filtering
    /// allows a foreign sender, deliver its own address without inventing a name.
    #[must_use]
    pub fn resolve_reply(
        &self,
        reply: &Destination,
        filtering: NativeTunUdpNatPolicy,
        domain_only: bool,
    ) -> Option<(Destination, bool)> {
        let key = LogicalDestKey::from_destination(reply);
        if let Some(entry) = self.exact.get(&key) {
            return Some(entry.restore(reply));
        }
        if let LogicalHostKey::Ip(ip) = key.host {
            let literal = || {
                (
                    Destination::new(Network::Udp, Host::Ip(ip), key.port),
                    false,
                )
            };
            if let Some(names) = self.named.get(&key.port) {
                return match names {
                    Names::Unique(domain) => {
                        self.exact.get(domain).map(|entry| entry.restore(reply))
                    }
                    Names::Ambiguous { retain_all: true } => Some(literal()),
                    Names::Ambiguous { retain_all: false } => None,
                };
            }
            if domain_only {
                return None;
            }
            if self.allows(&key.host, filtering) {
                return Some(literal());
            }
        } else if self.allows(&key.host, filtering) {
            // An unmatched name has no trustworthy packet IP. Only a consumer
            // able to represent a domain may deliver it unchanged.
            return Some((reply.clone(), false));
        }
        None
    }

    fn allows(&self, host: &LogicalHostKey, filtering: NativeTunUdpNatPolicy) -> bool {
        match filtering {
            NativeTunUdpNatPolicy::EndpointIndependent => !self.exact.is_empty(),
            NativeTunUdpNatPolicy::AddressDependent => self.hosts.contains(host),
            NativeTunUdpNatPolicy::AddressAndPortDependent => false,
        }
    }

    #[cfg(feature = "udp-relay")]
    #[must_use]
    pub(crate) fn resolve_packet(
        &self,
        reply: &Destination,
        filtering: NativeTunUdpNatPolicy,
        domain_only: bool,
    ) -> Option<SocketAddr> {
        let (target, _) = self.resolve_reply(reply, filtering, domain_only)?;
        match target.host() {
            Host::Ip(ip) => Some(SocketAddr::new(ip.to_canonical(), target.port())),
            Host::Domain(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(host: u8, port: u16) -> Destination {
        Destination::new(
            Network::Udp,
            Host::Ip(IpAddr::from([192, 0, 2, host])),
            port,
        )
    }

    fn name(value: &str, port: u16) -> Destination {
        Destination::new(
            Network::Udp,
            Host::Domain(weneed_routing_core::DomainName::new(value).expect("test name")),
            port,
        )
    }

    #[test]
    fn a_legacy_ip_matches_only_a_unique_name_or_an_exact_literal() {
        let a = name("alpha.test", 443);
        let b = name("beta.test", 443);
        let literal = ip(77, 443);
        let first = ip(1, 1443);
        let second = ip(2, 2443);
        let third = ip(3, 3443);
        for (left, right, source, other) in [(&a, &b, &first, &second), (&b, &a, &second, &first)] {
            let mut table = ProxyReplyReverseTable::default();
            let resolve = |map: &ProxyReplyReverseTable, key: &Destination| {
                map.resolve_reply(key, NativeTunUdpNatPolicy::EndpointIndependent, false)
            };
            table.record_outbound(source, left, false);
            assert_eq!(resolve(&table, &literal), Some((source.clone(), true)));
            table.record_outbound(other, right, false);
            assert_eq!(resolve(&table, &literal), None);
            assert_eq!(
                resolve(&table, &name("ALPHA.TEST.", 443)),
                Some((first.clone(), true))
            );
            assert_eq!(resolve(&table, &b), Some((second.clone(), true)));
            assert!(!table.permits(&third, left));
            table.record_outbound(&third, left, false);
            assert_eq!(resolve(&table, left), Some((source.clone(), true)));
            table.record_outbound(&third, &literal, false);
            assert_eq!(resolve(&table, &literal), Some((third.clone(), true)));
            assert_eq!(resolve(&table, &ip(78, 443)), None);
        }
    }

    #[test]
    fn an_unmapped_source_keeps_its_address_and_port_when_filtering_allows_it() {
        let mut table = ProxyReplyReverseTable::default();
        let endpoint = ip(2, 5001);
        let new_port = ip(2, 5002);
        let third = ip(3, 5003);
        table.record_outbound(&ip(1, 6001), &endpoint, false);
        for (filter, allow_port, allow_other) in [
            (NativeTunUdpNatPolicy::EndpointIndependent, true, true),
            (NativeTunUdpNatPolicy::AddressDependent, true, false),
            (NativeTunUdpNatPolicy::AddressAndPortDependent, false, false),
        ] {
            assert_eq!(
                table.resolve_reply(&new_port, filter, false),
                allow_port.then(|| (new_port.clone(), false))
            );
            assert_eq!(
                table.resolve_reply(&third, filter, false),
                allow_other.then(|| (third.clone(), false))
            );
        }
    }

    #[test]
    fn disabled_unmapping_does_not_guess_a_domain() {
        let mut table = ProxyReplyReverseTable::default();
        let old = ip(23, 443);
        for host in ["one.test", "two.test"] {
            let target = name(host, 443);
            table.record_outbound(&target, &target, true);
            assert_eq!(
                table.resolve_reply(&old, NativeTunUdpNatPolicy::EndpointIndependent, false),
                Some((old.clone(), false))
            );
        }
        let alias = name("third.test", 443);
        table.record_outbound(&alias, &alias, false);
        assert!(
            table
                .resolve_reply(&old, NativeTunUdpNatPolicy::EndpointIndependent, false)
                .is_none()
        );
    }
}
