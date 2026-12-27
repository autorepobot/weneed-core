// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fmt;
use std::net::IpAddr;

use weneed_vless_wire::{Address as WireAddress, Command, RequestHeader};

const MAX_DOMAIN_LEN: usize = u8::MAX as usize;

/// Network carried by a routable VLESS destination.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Network {
    /// Connection-oriented byte stream.
    Tcp,
    /// Packet-oriented datagrams.
    Udp,
}

/// A validated domain that preserves its original spelling for dialing.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct DomainName {
    original: Box<str>,
    canonical: Box<str>,
}

impl DomainName {
    /// Normalizes a network hostname using the native configuration contract.
    ///
    /// # Errors
    /// Rejects invalid UTS #46, STD3, hyphen, and DNS length cases.
    pub fn from_hostname(value: &str) -> Result<Self, DestinationError> {
        use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
        let normalized = Uts46::new()
            .to_ascii(
                value.as_bytes(),
                AsciiDenyList::STD3,
                Hyphens::Check,
                DnsLength::VerifyAllowRootDot,
            )
            .map_err(|_| DestinationError::InvalidHostname)?;
        let normalized = normalized.strip_suffix('.').unwrap_or(&normalized);
        if normalized.parse::<IpAddr>().is_ok() {
            return Err(DestinationError::InvalidHostname);
        }
        Self::new(normalized)
    }

    /// Validates a service name, allowing underscores in DNS labels.
    /// Ordinary hostnames retain the stricter hostname validation rules.
    ///
    /// # Errors
    /// Rejects empty labels, invalid characters and oversized wire names.
    pub fn from_service_name(value: &str) -> Result<Self, DestinationError> {
        if !value.contains('_') {
            return Self::from_hostname(value);
        }
        let name = Self::new(value)?;
        let bare = name.as_str().strip_suffix('.').unwrap_or(name.as_str());
        if bare.len() > 253 || !bare.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return Err(DestinationError::InvalidHostname);
        }
        Self::new(bare.to_ascii_lowercase())
    }

    /// Validates a domain-shaped destination without resolving it.
    ///
    /// Non-ASCII UTF-8 internationalized domain names are normalized to
    /// canonical lowercase ASCII Punycode via UTS #46 (`AsciiDenyList::EMPTY`,
    /// `Hyphens::Allow`, `DnsLength::Ignore`) so DNS QNAMEs containing
    /// underscores (e.g. `_acme-challenge.*`, `_dns.resolver.arpa`, SRV) remain
    /// valid while all downstream routing/DNS/SNI consumers see
    /// canonical ASCII.
    ///
    /// # Errors
    ///
    /// Rejects empty, oversized, whitespace-containing, control-containing, or
    /// UTS #46-invalid non-ASCII values. The public configuration adapter may
    /// enforce stricter DNS label rules later.
    pub fn new(value: impl Into<String>) -> Result<Self, DestinationError> {
        let value = value.into();
        if value.is_empty() {
            return Err(DestinationError::EmptyDomain);
        }
        if value.chars().any(char::is_whitespace) {
            return Err(DestinationError::DomainContainsWhitespace);
        }
        if value.chars().any(char::is_control) {
            return Err(DestinationError::DomainContainsControl);
        }
        let value = if value.is_ascii() {
            value
        } else {
            use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
            let normalized = Uts46::new()
                .to_ascii(
                    value.as_bytes(),
                    AsciiDenyList::EMPTY,
                    Hyphens::Allow,
                    DnsLength::Ignore,
                )
                .map_err(|_| DestinationError::InvalidHostname)?
                .into_owned();
            if normalized.is_empty() {
                return Err(DestinationError::EmptyDomain);
            }
            if normalized.chars().any(char::is_whitespace) {
                return Err(DestinationError::DomainContainsWhitespace);
            }
            if normalized.chars().any(char::is_control) {
                return Err(DestinationError::DomainContainsControl);
            }
            normalized
        };
        if value.len() > MAX_DOMAIN_LEN {
            return Err(DestinationError::DomainTooLong(value.len()));
        }
        let canonical = value.to_ascii_lowercase().into_boxed_str();
        Ok(Self {
            original: value.into_boxed_str(),
            canonical,
        })
    }

    /// Returns the original spelling used by the caller.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.original
    }

    pub(crate) fn canonical(&self) -> &str {
        &self.canonical
    }
}

impl fmt::Debug for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("DomainName")
            .field(&self.original)
            .finish()
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.original)
    }
}

/// Unresolved domain or concrete IP destination.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Host {
    /// Concrete IPv4 or IPv6 address.
    Ip(IpAddr),
    /// Domain retained until a policy explicitly resolves it.
    Domain(DomainName),
}

/// Typed TCP or UDP target.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Destination {
    network: Network,
    host: Host,
    port: u16,
}

impl Destination {
    /// Canonicalizes IP addresses and normalizes domain names for native routing.
    ///
    /// # Errors
    /// Returns [`DestinationError`] for a malformed data-plane service name.
    pub fn normalize_native(&self) -> Result<Self, DestinationError> {
        let host = match &self.host {
            Host::Ip(ip) => Host::Ip(ip.to_canonical()),
            Host::Domain(domain) => Host::Domain(DomainName::from_service_name(domain.as_str())?),
        };
        Ok(Self::new(self.network, host, self.port))
    }

    /// Creates a typed destination. Port zero remains representable for exact
    /// Legacy wire compatibility; a public adapter may reject it as configuration.
    #[must_use]
    pub const fn new(network: Network, host: Host, port: u16) -> Self {
        Self {
            network,
            host,
            port,
        }
    }

    /// Returns the destination network.
    #[must_use]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// Returns the destination host without resolving it.
    #[must_use]
    pub const fn host(&self) -> &Host {
        &self.host
    }

    /// Returns the destination port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn with_ip(&self, address: IpAddr) -> Self {
        Self::new(self.network, Host::Ip(address), self.port)
    }
}

impl TryFrom<&RequestHeader> for Destination {
    type Error = DestinationError;

    fn try_from(request: &RequestHeader) -> Result<Self, Self::Error> {
        let network = match request.command {
            Command::Tcp => Network::Tcp,
            Command::Udp => Network::Udp,
            Command::Mux | Command::Reverse => {
                return Err(DestinationError::CommandHasNoDestination(request.command));
            }
        };
        let destination = request
            .destination
            .as_ref()
            .ok_or(DestinationError::MissingWireDestination)?;
        let host = match &destination.address {
            WireAddress::Ipv4(address) => Host::Ip(IpAddr::V4(*address)),
            WireAddress::Ipv6(address) => Host::Ip(IpAddr::V6(*address)),
            WireAddress::Domain(domain) => Host::Domain(DomainName::new(domain.clone())?),
        };
        Ok(Self::new(network, host, destination.port))
    }
}

/// Invalid destination at the routing boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DestinationError {
    /// Domain is empty.
    EmptyDomain,
    /// Domain exceeds the VLESS one-byte wire bound.
    DomainTooLong(usize),
    /// Domain contains whitespace.
    DomainContainsWhitespace,
    /// Domain contains a control character.
    DomainContainsControl,
    /// The name fails the native hostname normalization contract.
    InvalidHostname,
    /// Mux and reverse requests do not carry an ordinary destination.
    CommandHasNoDestination(Command),
    /// A TCP or UDP request was internally inconsistent.
    MissingWireDestination,
}

impl fmt::Display for DestinationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDomain => formatter.write_str("domain is empty"),
            Self::DomainTooLong(length) => write!(formatter, "domain length {length} exceeds 255"),
            Self::DomainContainsWhitespace => formatter.write_str("domain contains whitespace"),
            Self::DomainContainsControl => {
                formatter.write_str("domain contains a control character")
            }
            Self::InvalidHostname => formatter.write_str("invalid DNS hostname"),
            Self::CommandHasNoDestination(command) => {
                write!(
                    formatter,
                    "{command:?} does not carry a routable destination"
                )
            }
            Self::MissingWireDestination => {
                formatter.write_str("wire request is missing its destination")
            }
        }
    }
}

impl std::error::Error for DestinationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DomainPattern;

    #[test]
    fn domain_name_new_normalizes_non_ascii_idn_to_lowercase_punycode() {
        let jp = DomainName::new("例え.jp").expect("CJK IDN");
        assert_eq!(jp.as_str(), "xn--r8jz45g.jp");
        assert_eq!(jp.canonical(), "xn--r8jz45g.jp");

        let de = DomainName::new("MÜLLER.DE").expect("uppercase German IDN");
        assert_eq!(de.as_str(), "xn--mller-kva.de");
        assert_eq!(de.canonical(), "xn--mller-kva.de");
        assert_eq!(
            de,
            DomainName::from_hostname("müller.de").expect("from_hostname matches")
        );

        let fullwidth_dot = DomainName::new("例え。jp").expect("ideographic dot IDN");
        assert_eq!(fullwidth_dot.as_str(), "xn--r8jz45g.jp");

        let trailing_dot = DomainName::new("sub.例え.jp.").expect("IDN with trailing dot");
        assert_eq!(trailing_dot.as_str(), "sub.xn--r8jz45g.jp.");
    }

    #[test]
    fn domain_name_preserves_underscores_in_ascii_and_internationalized_dns_names() {
        for qname in [
            "_acme-challenge.example.com",
            "_dns.resolver.arpa",
            "_443._https.example.com",
            "_http._tcp.local",
        ] {
            let parsed = DomainName::new(qname).expect("ASCII underscore QNAME must remain valid");
            assert_eq!(parsed.as_str(), qname);
            assert_eq!(parsed.canonical(), qname);
        }

        let idn_acme =
            DomainName::new("_acme-challenge.例え.jp").expect("IDN underscore QNAME must be valid");
        assert_eq!(idn_acme.as_str(), "_acme-challenge.xn--r8jz45g.jp");
        assert_eq!(idn_acme.canonical(), "_acme-challenge.xn--r8jz45g.jp");

        let upper_idn_srv =
            DomainName::new("_HTTPS._TCP.MÜLLER.DE").expect("uppercase IDN SRV QNAME");
        assert_eq!(upper_idn_srv.as_str(), "_https._tcp.xn--mller-kva.de");

        let ascii_mixed = DomainName::new("Example.COM").expect("ASCII preserves original case");
        assert_eq!(ascii_mixed.as_str(), "Example.COM");
        assert_eq!(ascii_mixed.canonical(), "example.com");
    }

    #[test]
    fn domain_name_new_idn_matches_domain_patterns_and_rejects_invalid_inputs() {
        let target = DomainName::new("api.例え.jp").expect("target IDN");
        let pat_full = DomainPattern::full("API.例え.JP").expect("full IDN pattern");
        let pat_suffix = DomainPattern::suffix("例え.jp").expect("suffix IDN pattern");
        let pat_sub = DomainPattern::substring("例え").expect("substring IDN pattern");
        assert!(pat_full.matches(&target));
        assert!(pat_suffix.matches(&target));
        assert!(pat_sub.matches(&target));

        assert_eq!(DomainName::new(""), Err(DestinationError::EmptyDomain));
        assert_eq!(
            DomainName::new("\u{00AD}"),
            Err(DestinationError::EmptyDomain)
        );
        assert_eq!(
            DomainName::new("foo\u{3000}例え.jp"),
            Err(DestinationError::DomainContainsWhitespace)
        );
        assert_eq!(
            DomainName::new("foo\u{0000}例え.jp"),
            Err(DestinationError::DomainContainsControl)
        );
        assert_eq!(
            DomainName::new("\u{FFFD}.example"),
            Err(DestinationError::InvalidHostname)
        );
        let overlong = format!("{}.jp", vec!["例え"; 30].join("."));
        assert!(matches!(
            DomainName::new(overlong),
            Err(DestinationError::DomainTooLong(_))
        ));
    }
}
