// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native configuration choices. These are schema capabilities, not a list of
//! running nodes. Feature availability is supplied by the hosting runtime.

use crate::{NativeOutboundGroupKind, NowhereCarrier, StreamNetwork, TunHostPlatform};

pub mod conditions;
pub use conditions::{Condition, Constraint};

/// Intrinsic requirement of a type or one of its possible carriers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Requirement {
    Base,
    Tun,
    Redirect,
    Tproxy,
    AnyTls,
    Hysteria2,
    Tuic,
    Nowhere,
    NowhereQuic,
    DnsQuic,
    DnsHttp3,
    XhttpH3,
    Stream(StreamNetwork),
}

impl Requirement {
    #[must_use]
    pub fn allowed_on(self, platform: TunHostPlatform) -> bool {
        let allowed = self.platforms();
        allowed.is_empty() || allowed.contains(&platform)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Carrier {
    pub name: &'static str,
    pub security: &'static [&'static str],
    pub requirement: Requirement,
}

const PLAIN: &[&str] = &["none"];
const TLS: &[&str] = &["tls"];
const OPTIONAL_TLS: &[&str] = &["none", "tls"];
const TCP_SECURITY: &[&str] = &["none", "tls", "reality"];

/// Version-specific restrictions, e.g. XHTTP over HTTP/3, remain with the
/// version parser. This is the union of choices for the carrier.
pub(crate) const fn stream_security(network: StreamNetwork) -> &'static [&'static str] {
    match network {
        StreamNetwork::Mkcp => OPTIONAL_TLS,
        StreamNetwork::Quic => TLS,
        StreamNetwork::Tcp
        | StreamNetwork::Ws
        | StreamNetwork::HttpUpgrade
        | StreamNetwork::Grpc
        | StreamNetwork::Http1
        | StreamNetwork::H2
        | StreamNetwork::Xhttp => TCP_SECURITY,
    }
}

const fn stream(name: &'static str, network: StreamNetwork) -> Carrier {
    Carrier {
        name,
        security: stream_security(network),
        requirement: Requirement::Stream(network),
    }
}

const STREAMS: &[Carrier] = &[
    stream("tcp", StreamNetwork::Tcp),
    stream("ws", StreamNetwork::Ws),
    stream("httpupgrade", StreamNetwork::HttpUpgrade),
    stream("grpc", StreamNetwork::Grpc),
    // The legacy HTTP parser resolves the HTTP version after the type is known.
    stream("http", StreamNetwork::Http1),
    stream("mkcp", StreamNetwork::Mkcp),
    stream("quic", StreamNetwork::Quic),
    stream("xhttp", StreamNetwork::Xhttp),
];

pub(crate) fn stream_network(name: &str) -> Option<StreamNetwork> {
    STREAMS
        .iter()
        .find_map(|carrier| match carrier.requirement {
            Requirement::Stream(network) if carrier.name == name => Some(network),
            _ => None,
        })
}

const fn builtin(
    name: &'static str,
    security: &'static [&'static str],
    requirement: Requirement,
) -> Carrier {
    Carrier {
        name,
        security,
        requirement,
    }
}

const RAW: &[Carrier] = &[builtin("tcp", TCP_SECURITY, Requirement::Base)];
const REALM: &[Carrier] = &[builtin("tcp", OPTIONAL_TLS, Requirement::Base)];
const QUIC: &[Carrier] = &[builtin("quic", TLS, Requirement::Base)];
pub(crate) const DEFAULT_NOWHERE_CARRIERS: [NowhereCarrier; 2] =
    [NowhereCarrier::Tls, NowhereCarrier::Quic];
const NOWHERE: &[Carrier] = &[
    builtin(NowhereCarrier::Tls.as_str(), TLS, Requirement::Nowhere),
    builtin(NowhereCarrier::Quic.as_str(), TLS, Requirement::NowhereQuic),
];
const DNS: &[Carrier] = &[
    builtin("plain", PLAIN, Requirement::Base),
    builtin("dot", TLS, Requirement::Base),
    builtin("doh", OPTIONAL_TLS, Requirement::Base),
    builtin("doq", TLS, Requirement::DnsQuic),
    builtin("doh3", TLS, Requirement::DnsHttp3),
];

/// An empty carrier list means the object has no configurable carrier here.
/// In particular a reverse endpoint references another object.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CreationType {
    pub name: &'static str,
    pub requirement: Requirement,
    pub built_in: bool,
    pub carriers: &'static [Carrier],
}

const fn fixed(
    name: &'static str,
    requirement: Requirement,
    carriers: &'static [Carrier],
) -> CreationType {
    CreationType {
        name,
        requirement,
        built_in: true,
        carriers,
    }
}

const fn configurable(name: &'static str) -> CreationType {
    CreationType {
        name,
        requirement: Requirement::Base,
        built_in: false,
        carriers: STREAMS,
    }
}

const VLESS: CreationType = configurable("vless");
const VMESS: CreationType = configurable("vmess");
const TROJAN: CreationType = configurable("trojan");
const SHADOWSOCKS: CreationType = configurable("shadowsocks");
const HTTP: CreationType = fixed("http", Requirement::Base, RAW);
const SOCKS: CreationType = fixed("socks", Requirement::Base, RAW);
const DIRECT: CreationType = fixed("direct", Requirement::Base, &[]);
const ANYTLS: CreationType = fixed("anytls", Requirement::AnyTls, RAW);
const TUIC: CreationType = fixed("tuic", Requirement::Tuic, QUIC);
const HYSTERIA: CreationType = fixed("hysteria2", Requirement::Hysteria2, QUIC);
const PORTAL: CreationType = fixed("nowhere", Requirement::Nowhere, NOWHERE);
const EGRESS: CreationType = fixed("nowhereEgress", Requirement::Nowhere, &[]);
const REVERSE: CreationType = fixed("vlessReverse", Requirement::Base, &[]);

pub const INBOUNDS: &[CreationType] = &[
    VLESS,
    VMESS,
    TROJAN,
    SHADOWSOCKS,
    HTTP,
    SOCKS,
    fixed("mixed", Requirement::Base, RAW),
    ANYTLS,
    TUIC,
    HYSTERIA,
    PORTAL,
    EGRESS,
    REVERSE,
    fixed("hysteriaRealm", Requirement::Hysteria2, REALM),
    fixed("dns", Requirement::Base, DNS),
    fixed("sniRouter", Requirement::Base, &[]),
    fixed("tun", Requirement::Tun, &[]),
    fixed("redirect", Requirement::Redirect, &[]),
    fixed("tproxy", Requirement::Tproxy, &[]),
    DIRECT,
];

pub const OUTBOUNDS: &[CreationType] = &[
    VLESS,
    VMESS,
    TROJAN,
    SHADOWSOCKS,
    HTTP,
    SOCKS,
    ANYTLS,
    TUIC,
    HYSTERIA,
    PORTAL,
    EGRESS,
    REVERSE,
    DIRECT,
];

const fn group(kind: NativeOutboundGroupKind) -> CreationType {
    fixed(kind.as_str(), Requirement::Base, &[])
}

pub const GROUPS: &[CreationType] = &[
    group(NativeOutboundGroupKind::Selector),
    group(NativeOutboundGroupKind::UrlTest),
    group(NativeOutboundGroupKind::Fallback),
    group(NativeOutboundGroupKind::LoadBalance),
];

pub const WIREGUARD: &str = "wireguard";
pub const WIREGUARD_TYPE: CreationType = fixed(WIREGUARD, Requirement::Base, &[]);
pub const ENDPOINTS: &[CreationType] = &[WIREGUARD_TYPE];

#[cfg(test)]
mod tests;
