// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Small, direction-aware option constraints. The parser uses the same
//! declarations for its effective values, including inherited download TLS.
//! These are not complete validation schemas and contain no configured data.
use super::{Carrier, CreationType, PLAIN, Requirement, TCP_SECURITY, TLS};
use crate::{
    NativeTunStack, StreamNetwork, StreamSecurityPlan, TunHostPlatform, XhttpHttpVersion,
    XhttpMode, XhttpVersions,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Constraint {
    OneOf(&'static [&'static str]),
    Required,
    Forbidden,
}

impl Constraint {
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::OneOf(_) => "oneOf",
            Self::Required => "required",
            Self::Forbidden => "forbidden",
        }
    }

    #[must_use]
    pub const fn values(self) -> &'static [&'static str] {
        if let Self::OneOf(items) = self {
            items
        } else {
            &[]
        }
    }
}

/// Paths are relative to one native object. A missing selector means always.
/// An empty selector value tests presence, otherwise match a scalar or list member.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Condition {
    pub field: &'static str,
    pub constraint: Constraint,
    pub when_field: &'static str,
    pub when_value: &'static str,
    pub requirement: Requirement,
}

const fn rule(
    field: &'static str,
    constraint: Constraint,
    when_field: &'static str,
    when_value: &'static str,
) -> Condition {
    Condition {
        field,
        constraint,
        when_field,
        when_value,
        requirement: Requirement::Base,
    }
}

const fn values(
    field: &'static str,
    options: &'static [&'static str],
    when_field: &'static str,
    when_value: &'static str,
) -> Condition {
    rule(field, Constraint::OneOf(options), when_field, when_value)
}

pub(crate) const H1: &str = "h1";
pub(crate) const H2: &str = "h2";
pub(crate) const AUTO: &str = "auto";
pub(crate) const HTTP_PROXY_VERSIONS: &[&str] = &[H1, H2];
pub(crate) const LEGACY_CLIENT_VERSIONS: &[&str] = &[AUTO, H1, H2];
pub(crate) const HTTP_HEADER_SECURITY: &[&str] = PLAIN;
pub(crate) const QUIC_TLS_MAX: &str = "1.3";
pub(crate) const H3: &str = "h3";
pub(crate) const STREAM_MODE: &str = "stream-up";
pub(crate) const ONE_MODE: &str = "stream-one";
pub(crate) const DOWNLOAD_MODES: &[&str] = &[PACKET_MODE, STREAM_MODE];
pub(crate) const PACKET_MODE: &str = "packet-up";
pub(crate) const NO_ENCRYPTION: &str = "none";
pub(crate) const AES_GCM: &str = "aes-128-gcm";
pub(crate) const CHACHA20: &str = "chacha20-poly1305";
pub(crate) const QUIC_CIPHERS: &[&str] = &[NO_ENCRYPTION, AES_GCM, CHACHA20];
pub(crate) const LEGACY_XOR: &str = "legacyXor";
const MKCP_CIPHERS: &[&str] = &[NO_ENCRYPTION, LEGACY_XOR, AES_GCM];
const MAIN_VERSION: &str = "transport.settings.httpVersion";
const LISTENER_VERSIONS: &str = "transport.settings.httpVersions";
const DOWNLOAD: &str = "transport.settings.download";
const DOWNLOAD_VERSION: &str = "transport.settings.download.httpVersion";
const MODE: &str = "transport.settings.mode";
const SECURITY: &str = "security.type";
const MAX_TLS: &str = "security.settings.maxVersion";

pub(crate) const fn xhttp_security(includes_h3: bool) -> &'static [&'static str] {
    if includes_h3 { TLS } else { TCP_SECURITY }
}

pub(crate) const fn security_name(plan: &StreamSecurityPlan) -> &'static str {
    match plan {
        StreamSecurityPlan::None => "none",
        StreamSecurityPlan::Tls(_) => "tls",
        StreamSecurityPlan::Reality(_) => "reality",
    }
}

pub(crate) const fn http_leg_security(
    network: StreamNetwork,
    includes_h3: bool,
) -> &'static [&'static str] {
    if matches!(network, StreamNetwork::Xhttp) {
        xhttp_security(includes_h3)
    } else {
        super::stream_security(network)
    }
}

pub(crate) fn permits_reality(versions: XhttpVersions, auto: bool) -> bool {
    xhttp_security(versions.includes(XhttpHttpVersion::H3)).contains(&"reality")
        && !(auto && versions == XhttpVersions::Single(XhttpHttpVersion::H1))
}

pub(crate) fn allows_download(mode: XhttpMode) -> bool {
    let selected = match mode {
        XhttpMode::PacketUp => PACKET_MODE,
        XhttpMode::StreamUp => STREAM_MODE,
        XhttpMode::Auto | XhttpMode::StreamOne => return false,
    };
    DOWNLOAD_MODES.contains(&selected)
}

pub(crate) fn uses_datagrams(network: StreamNetwork, includes_h3: bool) -> bool {
    matches!(network, StreamNetwork::Mkcp | StreamNetwork::Quic) || includes_h3
}

pub(crate) fn allows_xhttp_quic(versions: XhttpVersions, inbound: bool) -> bool {
    if inbound {
        versions.includes(XhttpHttpVersion::H3)
    } else {
        versions == XhttpVersions::Single(XhttpHttpVersion::H3)
    }
}

pub(crate) fn explicit_version(name: &str) -> Option<XhttpHttpVersion> {
    match name {
        H1 => Some(XhttpHttpVersion::H1),
        H2 => Some(XhttpHttpVersion::H2),
        H3 if cfg!(feature = "experimental-h3") => Some(XhttpHttpVersion::H3),
        _ => None,
    }
}

pub(crate) fn packet_key_required(encryption: &str) -> bool {
    encryption != NO_ENCRYPTION
}

impl Requirement {
    /// Empty means that this type has no additional OS allow-list.
    #[must_use]
    pub const fn platforms(self) -> &'static [TunHostPlatform] {
        use TunHostPlatform as Host;
        match self {
            Self::Redirect => &[Host::Linux, Host::Android, Host::MacOs, Host::FreeBsd],
            Self::Tproxy => &[Host::Linux, Host::Android],
            _ => &[],
        }
    }
}

impl CreationType {
    #[must_use]
    pub fn conditions(
        self,
        inbound: bool,
        support: Option<fn(Requirement) -> bool>,
    ) -> &'static [Condition] {
        match (self.name, inbound) {
            ("nowhere", true)
                if support.is_some_and(|has| {
                    has(Requirement::Nowhere)
                        && !has(Requirement::NowhereQuic)
                        && super::DEFAULT_NOWHERE_CARRIERS.contains(&crate::NowhereCarrier::Quic)
                }) =>
            {
                &TLS_ONLY_PORTAL
            }
            ("trojan", false) => &TROJAN_OUT,
            ("trojan", true) => &TROJAN_IN,
            ("http", false) => &HTTP_PROXY,
            ("tun" | super::WIREGUARD, _) => &PACKET_STACK,
            _ => &[],
        }
    }
}

const TLS_ONLY_PORTAL: [Condition; 2] = [
    rule("settings.carriers", Constraint::Required, "", ""),
    values(
        "settings.carriers",
        &[crate::NowhereCarrier::Tls.as_str()],
        "",
        "",
    ),
];

const TROJAN_IN: [Condition; 4] = [
    values("transport.type", &["tcp"], "settings.flow", "vision"),
    values(SECURITY, &["tls", "reality"], "settings.flow", "vision"),
    rule(
        "settings.shadowsocks",
        Constraint::Forbidden,
        "settings.flow",
        "vision",
    ),
    values(
        "transport.settings.header.type",
        PLAIN,
        "settings.flow",
        "vision",
    ),
];
const TROJAN_OUT: [Condition; 5] = [
    rule(SECURITY, Constraint::Required, "", ""),
    TROJAN_IN[0],
    TROJAN_IN[1],
    TROJAN_IN[2],
    TROJAN_IN[3],
];

pub(crate) fn trojan_vision_transport(network: StreamNetwork, has_header: bool) -> bool {
    matches!(network, StreamNetwork::Tcp) && !has_header
}
const HTTP_PROXY: [Condition; 1] = [values("settings.httpVersion", HTTP_PROXY_VERSIONS, "", "")];
const PACKET_STACK: [Condition; 1] = [values(
    "settings.stack",
    &[
        NativeTunStack::Weneed.as_str(),
        NativeTunStack::Smoltcp.as_str(),
    ],
    "",
    "",
)];

impl Carrier {
    #[must_use]
    pub fn conditions(self, inbound: bool) -> Vec<Condition> {
        let Requirement::Stream(network) = self.requirement else {
            return Vec::new();
        };
        let mut items = match network {
            StreamNetwork::Http1 | StreamNetwork::H2 => vec![if inbound {
                values(LISTENER_VERSIONS, HTTP_PROXY_VERSIONS, "", "")
            } else {
                values(MAIN_VERSION, LEGACY_CLIENT_VERSIONS, "", "")
            }],
            StreamNetwork::Xhttp => xhttp_conditions(inbound),
            StreamNetwork::Mkcp => vec![
                values("transport.settings.packetEncryption", MKCP_CIPHERS, "", ""),
                rule(
                    "transport.settings.seed",
                    Constraint::Required,
                    "transport.settings.packetEncryption",
                    AES_GCM,
                ),
            ],
            StreamNetwork::Tcp => vec![values(
                SECURITY,
                HTTP_HEADER_SECURITY,
                "transport.settings.header.type",
                "http",
            )],
            StreamNetwork::Quic => {
                let field = "transport.settings.packetEncryption";
                let mut entries = vec![
                    values(MAX_TLS, &[QUIC_TLS_MAX], "", ""),
                    values(field, QUIC_CIPHERS, "", ""),
                ];
                for cipher in QUIC_CIPHERS {
                    let kind = if packet_key_required(cipher) {
                        Constraint::Required
                    } else {
                        Constraint::Forbidden
                    };
                    entries.push(rule("transport.settings.key", kind, field, cipher));
                }
                entries
            }
            _ => Vec::new(),
        };
        if !inbound && uses_datagrams(network, false) {
            items.push(rule("server.unixPath", Constraint::Forbidden, "", ""));
        }
        items
    }
}

fn xhttp_conditions(inbound: bool) -> Vec<Condition> {
    let mut rows = Vec::new();
    let main = if inbound {
        LISTENER_VERSIONS
    } else {
        MAIN_VERSION
    };
    let mut versions = |parent, security, max, path| {
        for name in [AUTO, H1, H2, H3] {
            if inbound && name == AUTO {
                continue;
            }
            let h3 = name == H3;
            let requirement = if h3 {
                Requirement::XhttpH3
            } else {
                Requirement::Base
            };
            rows.push(Condition {
                requirement,
                ..values(security, xhttp_security(h3), parent, name)
            });
            if h3 {
                rows.push(Condition {
                    requirement,
                    ..values(max, &[QUIC_TLS_MAX], parent, name)
                });
                if !inbound {
                    rows.push(Condition {
                        requirement,
                        ..rule(path, Constraint::Forbidden, parent, name)
                    });
                }
            }
        }
    };
    versions(main, SECURITY, MAX_TLS, "server.unixPath");
    if inbound {
        rows.push(rule(DOWNLOAD, Constraint::Forbidden, "", ""));
        rows.push(rule(
            "transport.settings.noGrpcHeader",
            Constraint::Forbidden,
            "",
            "",
        ));
    } else {
        versions(
            DOWNLOAD_VERSION,
            "transport.settings.download.security.type",
            "transport.settings.download.security.settings.maxVersion",
            "transport.settings.download.server.unixPath",
        );
        rows.push(values(MODE, DOWNLOAD_MODES, DOWNLOAD, ""));
        rows.push(values(
            MODE,
            &[PACKET_MODE],
            "transport.settings.packetUp",
            "",
        ));
        for (selector, field) in [
            ("transport.settings.quic", MAIN_VERSION),
            ("transport.settings.download.quic", DOWNLOAD_VERSION),
        ] {
            rows.push(Condition {
                requirement: Requirement::XhttpH3,
                ..values(field, &[H3], selector, "")
            });
        }
        rows.push(rule(
            "transport.settings.noSseHeader",
            Constraint::Forbidden,
            "",
            "",
        ));
    }
    rows
}
