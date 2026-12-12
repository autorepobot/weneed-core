// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;
use std::sync::Arc;

use weneed_routing_core::Network;

use crate::json::JsonObject;
use crate::{
    ConfigError, ConfigWarning, InboundHostSelectionPlan, InboundSocketPlan, InboundUnixSocketPlan,
    RawTlsServerPlan,
};

use super::access_control::{self, SourceList};
use super::certificates::Certificates;
use super::rules::RuleSets;
use super::{empty_object, invalid, optional_string, parse_no_security, security, take_object};

/// Native DNS server sockets sharing one logical inbound identity.
#[derive(Debug)]
pub struct NativeDnsInboundPlan {
    tag: String,
    name: Option<Box<str>>,
    policy: Option<Box<str>>,
    handshake_timeout_secs: Option<u64>,
    transport: NativeDnsInboundTransport,
    tcp: Box<[InboundSocketPlan]>,
    udp: Box<[InboundSocketPlan]>,
    host_selections: Box<[InboundHostSelectionPlan]>,
    unix_listeners: Box<[InboundUnixSocketPlan]>,
}

/// Wire transport for the DNS service.
#[derive(Debug)]
pub enum NativeDnsInboundTransport {
    Plain,
    Dot(RawTlsServerPlan),
    Doh(NativeDohInboundPlan),
    Doq(RawTlsServerPlan),
    Doh3(NativeDohInboundPlan),
}

impl NativeDnsInboundTransport {
    pub(super) const fn networks(&self) -> &'static [Network] {
        match self {
            Self::Plain => &[Network::Tcp, Network::Udp],
            Self::Dot(_) | Self::Doh(_) => &[Network::Tcp],
            Self::Doq(_) | Self::Doh3(_) => &[Network::Udp],
        }
    }

    pub(super) fn clear_server_ktls(&mut self) -> bool {
        match self {
            Self::Plain => false,
            Self::Dot(tls) | Self::Doq(tls) => tls.clear_ktls(),
            Self::Doh(doh) | Self::Doh3(doh) => doh.tls.as_mut().is_some_and(RawTlsServerPlan::clear_ktls),
        }
    }
}

/// HTTP request policy and optional TLS identity for a native `DoH` listener.
#[derive(Clone, Debug)]
pub struct NativeDohInboundPlan {
    path: Box<str>,
    tls: Option<RawTlsServerPlan>,
    trusted_proxies: Option<Arc<SourceList>>,
    explicit_trusted_xff_unix_path: Option<Box<str>>,
}

impl NativeDohInboundPlan {
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    #[must_use]
    pub fn tls(&self) -> Option<&RawTlsServerPlan> {
        self.tls.as_ref()
    }

    #[must_use]
    pub fn trusted_proxies(&self) -> Option<&Arc<SourceList>> {
        self.trusted_proxies.as_ref()
    }

    #[must_use]
    pub fn is_trusted_proxy(&self, address: IpAddr) -> bool {
        self.trusted_proxies
            .as_ref()
            .is_some_and(|proxies| proxies.contains(address.to_canonical()))
    }

    #[must_use]
    pub fn trusts_unix(&self) -> bool {
        self.trusted_proxies
            .as_ref()
            .is_some_and(|proxies| proxies.trusts_unix())
    }

    pub(super) fn explicit_trusted_xff_unix_path(&self) -> Option<&str> {
        self.explicit_trusted_xff_unix_path.as_deref()
    }

    pub(super) fn strip_unix_trust(&mut self) {
        if let Some(ref proxies) = self.trusted_proxies
            && proxies.trusts_unix()
        {
            self.trusted_proxies = proxies.strip_unix().map(Arc::new);
        }
    }
}

impl NativeDnsInboundPlan {
    pub(super) fn new(
        tag: String,
        name: Option<Box<str>>,
        policy: Option<Box<str>>,
        handshake_timeout_secs: Option<u64>,
        transport: NativeDnsInboundTransport,
        tcp: Vec<InboundSocketPlan>,
        udp: Vec<InboundSocketPlan>,
    ) -> Self {
        Self {
            tag,
            name,
            policy,
            handshake_timeout_secs,
            transport,
            tcp: tcp.into_boxed_slice(),
            udp: udp.into_boxed_slice(),
            host_selections: Box::default(),
            unix_listeners: Box::default(),
        }
    }

    pub(super) fn with_host_selections(
        mut self,
        selections: Vec<InboundHostSelectionPlan>,
    ) -> Self {
        self.host_selections = selections.into_boxed_slice();
        self
    }

    pub(super) fn with_unix_listeners(mut self, unix: Vec<InboundUnixSocketPlan>) -> Self {
        self.unix_listeners = unix.into_boxed_slice();
        self
    }

    /// Tag supplied to DNS rule evaluation for queries accepted on these sockets.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    #[must_use]
    pub fn policy(&self) -> Option<&str> {
        self.policy.as_deref()
    }

    #[must_use]
    pub const fn handshake_timeout_secs(&self) -> Option<u64> {
        self.handshake_timeout_secs
    }

    #[must_use]
    pub fn transport(&self) -> &NativeDnsInboundTransport {
        &self.transport
    }

    pub(super) fn transport_mut(&mut self) -> &mut NativeDnsInboundTransport {
        &mut self.transport
    }

    /// TCP listeners for the selected DNS transport.
    #[must_use]
    pub fn tcp(&self) -> &[InboundSocketPlan] {
        &self.tcp
    }

    /// UDP listeners for the selected DNS transport.
    #[must_use]
    pub fn udp(&self) -> &[InboundSocketPlan] {
        &self.udp
    }

    /// Dynamic NIC host-selection listeners attached to this DNS inbound.
    #[must_use]
    pub fn host_selections(&self) -> &[InboundHostSelectionPlan] {
        &self.host_selections
    }

    /// Stream-oriented Unix domain socket listeners attached to this DNS inbound.
    #[must_use]
    pub fn unix_listeners(&self) -> &[InboundUnixSocketPlan] {
        &self.unix_listeners
    }

    /// Returns `true` when this DNS inbound owns at least one physical listener socket.
    #[must_use]
    pub fn has_any_listener(&self) -> bool {
        !self.tcp.is_empty()
            || !self.udp.is_empty()
            || !self.host_selections.is_empty()
            || !self.unix_listeners.is_empty()
    }

    /// Returns `true` when this DNS inbound owns at least one external IP TCP listener.
    #[must_use]
    pub fn has_ip_tcp_listener(&self) -> bool {
        !self.tcp.is_empty()
            || self
                .host_selections
                .iter()
                .any(|hs| hs.networks.contains(&Network::Tcp))
    }
}

pub(super) fn parse(
    inbound: &mut JsonObject,
    certificates: &mut Certificates<'_>,
    rule_sets: &mut RuleSets,
    default_proxies: Option<&Arc<SourceList>>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(NativeDnsInboundTransport, Option<u64>), ConfigError> {
    let mut settings = take_object(inbound, "settings")?
        .unwrap_or_else(|| empty_object(inbound.field_path("settings")));
    let mode_path = settings.field_path("mode");
    let mode = optional_string(&mut settings, "mode")?;
    if settings.get_exact("tls").is_some() {
        return Err(invalid(
            settings.field_path("tls"),
            "use inbound security instead",
        ));
    }
    match mode.as_deref().unwrap_or("plain") {
        "plain" => {
            settings.finish()?;
            let hs = parse_no_security(inbound)?;
            Ok((NativeDnsInboundTransport::Plain, hs))
        }
        "dot" => {
            settings.finish()?;
            let (tls, hs) = security::dns_server_tls(
                inbound,
                certificates,
                security::DnsServerTlsProtocol::Dot,
                warnings,
            )?;
            let tls = tls.ok_or_else(|| {
                invalid(inbound.field_path("security"), "DoT requires a TLS plan")
            })?;
            Ok((NativeDnsInboundTransport::Dot(tls), hs))
        }
        "doq" => {
            settings.finish()?;
            let (tls, hs) = security::dns_server_tls(
                inbound,
                certificates,
                security::DnsServerTlsProtocol::Doq,
                warnings,
            )?;
            let tls = tls.ok_or_else(|| {
                invalid(inbound.field_path("security"), "DoQ requires a TLS plan")
            })?;
            Ok((NativeDnsInboundTransport::Doq(tls), hs))
        }
        "doh" | "doh3" => {
            let h3 = mode.as_deref() == Some("doh3");
            let path =
                optional_string(&mut settings, "path")?.unwrap_or_else(|| "/dns-query".into());
            if !path.starts_with('/')
                || path.contains(['?', '#'])
                || path.parse::<http::uri::PathAndQuery>().is_err()
            {
                return Err(invalid(
                    settings.field_path("path"),
                    "expected an absolute HTTP path",
                ));
            }
            let (trusted_proxies, explicit_trusted_xff_unix_path) =
                match settings.take_exact("trustedXForwardedFor") {
                    Some(value) => {
                        let txf_path = settings.field_path("trustedXForwardedFor");
                        let parsed = access_control::trusted_proxies(
                            value, &txf_path, rule_sets, warnings,
                        )?;
                        let exp = parsed
                            .as_ref()
                            .is_some_and(|list| list.trusts_unix())
                            .then(|| txf_path.into_boxed_str());
                        (parsed, exp)
                    }
                    None => (default_proxies.cloned(), None),
                };
            settings.finish()?;
            let protocol = if h3 {
                security::DnsServerTlsProtocol::Doh3
            } else {
                security::DnsServerTlsProtocol::Doh
            };
            let (tls, hs) = security::dns_server_tls(inbound, certificates, protocol, warnings)?;
            let plan = NativeDohInboundPlan {
                path: path.into_boxed_str(),
                tls,
                trusted_proxies,
                explicit_trusted_xff_unix_path,
            };
            Ok((
                if h3 {
                    NativeDnsInboundTransport::Doh3(plan)
                } else {
                    NativeDnsInboundTransport::Doh(plan)
                },
                hs,
            ))
        }
        _ => Err(invalid(
            mode_path,
            "supported DNS inbound modes are plain, dot, doh, doq and doh3",
        )),
    }
}
