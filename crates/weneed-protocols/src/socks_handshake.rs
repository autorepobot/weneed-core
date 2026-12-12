// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use weneed_config_adapter::{SocksAuthPlan, SocksInboundPlan};
use weneed_routing_core::InboundIdentity;
use weneed_reality_server_flight::CancellationToken;
use weneed_socks_wire::{
    AuthMethod, ConnectReply, ConnectRequest, DecodeStatus, MAX_HANDSHAKE_BUFFER_BYTES,
    PasswordRequest, Socks4Command, SocksCommand, SocksHost, SocksReplyCode, SocksWireError,
    decode_connect_request, decode_method_request, decode_password_request,
    decode_socks4_connect, decode_socks4_request, decode_socks5_request_with_options,
    encode_connect_reply,
    encode_method_selection, encode_password_response, encode_socks4_connect_reply,
};
use zeroize::{Zeroize, Zeroizing};

pub use weneed_xhttp::hooks::SocksConnectHost;

#[derive(Clone, Eq, PartialEq)]
enum PendingProtocolUser {
    #[cfg(any(feature = "transport-anytls", feature = "transport-hysteria2"))]
    AnyTls(Box<str>, Box<str>),
    #[cfg(feature = "experimental-vless-raw-async")]
    Trojan(Box<str>, Box<str>),
    Vless([u8; 16], Box<str>),
    #[cfg(feature = "experimental-vless-raw-async")]
    Vmess([u8; 16], Box<str>),
    #[cfg(feature = "experimental-vless-raw-async")]
    Shadowsocks(Box<str>, Box<str>),
    #[cfg(feature = "transport-tuic")]
    Tuic([u8; 16], Box<str>),
    Wireguard(Box<str>, Box<str>),
}

#[derive(Clone, Default, Eq, PartialEq)]
struct PendingConnectMeta {
    protocol_user: Option<PendingProtocolUser>,
    endpoint_context: Option<crate::proxy_protocol::InboundEndpointContext>,
    http_attrs: Option<weneed_routing_core::HttpRequestAttrs>,
}

/// A parsed CONNECT request awaiting outbound establishment.
#[derive(Clone, Eq, PartialEq)]
pub struct PendingSocksConnect {
    host: SocksConnectHost,
    port: u16,
    initial_payload: Vec<u8>,
    reply_version: SocksReplyVersion,
    inbound: Option<Arc<InboundIdentity>>,
    authenticated_username: Option<Box<str>>,
    route_id: Option<u16>,
    meta: Option<Box<PendingConnectMeta>>,
    unassigned_host: bool,
    inbound_domain: Option<bool>,
    high_trust_domain: Option<bool>,
    is_bind: bool,
    is_udp_associate: bool,
    dscp: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksReplyVersion {
    V4,
    V5,
}

pub enum SocksWireReply {
    V4([u8; 8]),
    V5(ConnectReply),
}

impl SocksReplyVersion {
    #[must_use]
    pub fn encode(self, code: SocksReplyCode, bound: SocketAddr) -> SocksWireReply {
        match self {
            Self::V4 => SocksWireReply::V4(encode_socks4_connect_reply(
                code == SocksReplyCode::Succeeded,
            )),
            Self::V5 => SocksWireReply::V5(encode_connect_reply(code, bound)),
        }
    }
}

impl SocksWireReply {
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::V4(bytes) => bytes,
            Self::V5(reply) => reply.as_slice(),
        }
    }
}

impl PendingSocksConnect {
    fn base(host: SocksConnectHost, port: u16, initial_payload: Vec<u8>) -> Self {
        Self {
            host,
            port,
            initial_payload,
            reply_version: SocksReplyVersion::V5,
            inbound: None,
            authenticated_username: None,
            route_id: None,
            meta: None,
            unassigned_host: false,
            inbound_domain: None,
            high_trust_domain: None,
            is_bind: false,
            is_udp_associate: false,
            dscp: None,
        }
    }

    fn meta_mut(&mut self) -> &mut PendingConnectMeta {
        self.meta
            .get_or_insert_with(|| Box::new(PendingConnectMeta::default()))
    }

    fn with_protocol_user(mut self, user: Option<PendingProtocolUser>) -> Self {
        if let Some(user) = user {
            self.meta_mut().protocol_user = Some(user);
        }
        self
    }

    #[must_use]
    pub fn new(host: SocksConnectHost, port: u16, initial_payload: Vec<u8>) -> Self {
        debug_assert_ne!(port, 0);
        Self::base(host, port, initial_payload)
    }

    #[must_use]
    pub fn new_bind(host: SocksConnectHost, port: u16, initial_payload: Vec<u8>) -> Self {
        let mut pending = Self::base(host, port, initial_payload);
        pending.is_bind = true;
        pending
    }

    #[must_use]
    pub fn new_udp_associate(host: SocksConnectHost, port: u16, initial_payload: Vec<u8>) -> Self {
        let mut pending = Self::base(host, port, initial_payload);
        pending.is_udp_associate = true;
        pending
    }

    #[must_use]
    pub fn new_sing_uot(host: SocksConnectHost, port: u16, initial_payload: Vec<u8>) -> Self {
        Self::base(host, port, initial_payload)
    }

    #[must_use]
    pub fn for_http_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        authenticated_username: Option<Box<str>>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.authenticated_username = authenticated_username;
        pending
    }

    #[must_use]
    pub fn for_vless_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        vless_user: Option<([u8; 16], Box<str>)>,
        route_id: Option<u16>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.route_id = route_id;
        pending.with_protocol_user(vless_user.map(|(u, n)| PendingProtocolUser::Vless(u, n)))
    }

    #[cfg(feature = "transport-anytls")]
    #[must_use]
    pub fn for_anytls_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        anytls_user: Option<(Box<str>, Box<str>)>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.with_protocol_user(anytls_user.map(|(a, n)| PendingProtocolUser::AnyTls(a, n)))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn for_trojan_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        trojan_user: Option<(Box<str>, Box<str>)>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.with_protocol_user(trojan_user.map(|(a, n)| PendingProtocolUser::Trojan(a, n)))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn for_shadowsocks_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        shadowsocks_user: Option<(Box<str>, Box<str>)>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.with_protocol_user(
            shadowsocks_user.map(|(a, n)| PendingProtocolUser::Shadowsocks(a, n)),
        )
    }

    #[cfg(feature = "transport-hysteria2")]
    #[must_use]
    pub fn for_hysteria2_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        hy2_user: Option<(Box<str>, Box<str>)>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.with_protocol_user(hy2_user.map(|(a, n)| PendingProtocolUser::AnyTls(a, n)))
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn for_vmess_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        vmess_user: Option<([u8; 16], Box<str>)>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.with_protocol_user(vmess_user.map(|(u, n)| PendingProtocolUser::Vmess(u, n)))
    }

    #[cfg(feature = "transport-tuic")]
    #[must_use]
    pub fn for_tuic_proxy(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        tuic_user: Option<([u8; 16], Box<str>)>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.with_protocol_user(tuic_user.map(|(u, n)| PendingProtocolUser::Tuic(u, n)))
    }

    #[must_use]
    pub fn for_wireguard_endpoint(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        wireguard_user: Option<(Box<str>, Box<str>)>,
    ) -> Self {
        debug_assert_ne!(port, 0);
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.with_protocol_user(
            wireguard_user.map(|(a, n)| PendingProtocolUser::Wireguard(a, n)),
        )
    }

    #[must_use]
    pub fn for_direct_inbound(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        unassigned_host: bool,
    ) -> Self {
        let mut pending = Self::base(host, port, initial_payload);
        pending.inbound = inbound;
        pending.unassigned_host = unassigned_host;
        pending
    }

    #[must_use]
    pub fn with_endpoint_context(
        mut self,
        endpoint_context: crate::proxy_protocol::InboundEndpointContext,
    ) -> Self {
        self.meta_mut().endpoint_context = Some(endpoint_context);
        self
    }

    #[must_use]
    pub fn endpoint_context(&self) -> Option<&crate::proxy_protocol::InboundEndpointContext> {
        self.meta.as_deref()?.endpoint_context.as_ref()
    }

    #[must_use]
    pub fn has_unassigned_host(&self) -> bool {
        self.unassigned_host
    }

    #[must_use]
    pub const fn with_inbound_domain(mut self, inbound_domain: bool) -> Self {
        self.inbound_domain = Some(inbound_domain);
        self
    }

    #[must_use]
    pub const fn inbound_domain(&self) -> Option<bool> {
        self.inbound_domain
    }

    #[must_use]
    pub const fn with_high_trust_domain(mut self, high_trust: bool) -> Self {
        self.high_trust_domain = Some(high_trust);
        self
    }

    #[must_use]
    pub const fn high_trust_domain(&self) -> Option<bool> {
        self.high_trust_domain
    }

    #[must_use]
    pub fn with_http_attrs(mut self, http_attrs: weneed_routing_core::HttpRequestAttrs) -> Self {
        self.meta_mut().http_attrs = Some(http_attrs);
        self
    }

    #[must_use]
    pub fn http_attrs(&self) -> Option<&weneed_routing_core::HttpRequestAttrs> {
        self.meta.as_deref()?.http_attrs.as_ref()
    }

    #[must_use]
    pub const fn with_dscp(mut self, dscp: Option<u8>) -> Self {
        self.dscp = match dscp {
            Some(v) if v <= 63 => Some(v),
            _ => None,
        };
        self
    }

    #[must_use]
    pub const fn dscp(&self) -> Option<u8> {
        self.dscp
    }

    pub fn take_initial_payload(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.initial_payload)
    }

    #[must_use]
    pub fn with_inbound(mut self, inbound: Option<Arc<InboundIdentity>>) -> Self {
        self.inbound = inbound;
        self
    }

    #[must_use]
    pub const fn is_bind(&self) -> bool {
        self.is_bind
    }

    #[must_use]
    pub const fn is_udp_associate(&self) -> bool {
        self.is_udp_associate
    }

    /// Return the redacted-by-`Debug` destination host.
    #[must_use]
    pub const fn host(&self) -> &SocksConnectHost {
        &self.host
    }

    /// Return the nonzero destination port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub const fn reply_version(&self) -> SocksReplyVersion {
        self.reply_version
    }

    #[must_use]
    pub const fn inbound(&self) -> Option<&Arc<InboundIdentity>> {
        self.inbound.as_ref()
    }

    #[must_use]
    pub fn authenticated_username(&self) -> Option<&str> {
        self.authenticated_username.as_deref()
    }

    #[must_use]
    pub fn anytls_user(&self) -> Option<(&str, &str)> {
        match self.meta.as_deref()?.protocol_user.as_ref()? {
            #[cfg(any(feature = "transport-anytls", feature = "transport-hysteria2"))]
            PendingProtocolUser::AnyTls(account_id, name) => Some((account_id.as_ref(), name.as_ref())),
            _ => None,
        }
    }

    #[must_use]
    pub fn trojan_user(&self) -> Option<(&str, &str)> {
        match self.meta.as_deref()?.protocol_user.as_ref()? {
            #[cfg(feature = "experimental-vless-raw-async")]
            PendingProtocolUser::Trojan(account_id, name) => Some((account_id.as_ref(), name.as_ref())),
            _ => None,
        }
    }

    #[must_use]
    pub fn vless_user(&self) -> Option<([u8; 16], &str)> {
        if let PendingProtocolUser::Vless(uuid, name) = self.meta.as_deref()?.protocol_user.as_ref()? {
            Some((*uuid, name.as_ref()))
        } else {
            None
        }
    }

    #[must_use]
    pub fn vmess_user(&self) -> Option<([u8; 16], &str)> {
        match self.meta.as_deref()?.protocol_user.as_ref()? {
            #[cfg(feature = "experimental-vless-raw-async")]
            PendingProtocolUser::Vmess(uuid, name) => Some((*uuid, name.as_ref())),
            _ => None,
        }
    }

    #[must_use]
    pub fn shadowsocks_user(&self) -> Option<(&str, &str)> {
        match self.meta.as_deref()?.protocol_user.as_ref()? {
            #[cfg(feature = "experimental-vless-raw-async")]
            PendingProtocolUser::Shadowsocks(account_id, name) => {
                Some((account_id.as_ref(), name.as_ref()))
            }
            _ => None,
        }
    }

    #[must_use]
    pub fn tuic_user(&self) -> Option<([u8; 16], &str)> {
        match self.meta.as_deref()?.protocol_user.as_ref()? {
            #[cfg(feature = "transport-tuic")]
            PendingProtocolUser::Tuic(uuid, name) => Some((*uuid, name.as_ref())),
            _ => None,
        }
    }

    #[must_use]
    pub fn wireguard_user(&self) -> Option<(&str, &str)> {
        if let PendingProtocolUser::Wireguard(account_id, name) =
            self.meta.as_deref()?.protocol_user.as_ref()?
        {
            Some((account_id.as_ref(), name.as_ref()))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn route_id(&self) -> Option<u16> {
        self.route_id
    }

    pub fn routing_user(&self) -> Option<weneed_routing_core::InboundUser<'_>> {
        if let Some((account_id, name)) = self.anytls_user() {
            if self
                .inbound()
                .is_some_and(|id| id.protocol() == weneed_routing_core::InboundProtocol::Hysteria2)
            {
                Some(weneed_routing_core::InboundUser::Hysteria2 { account_id, name })
            } else {
                Some(weneed_routing_core::InboundUser::AnyTls { account_id, name })
            }
        } else if let Some((account_id, name)) = self.trojan_user() {
            Some(weneed_routing_core::InboundUser::Trojan { account_id, name })
        } else if let Some((uuid, name)) = self.vless_user() {
            Some(weneed_routing_core::InboundUser::Vless { uuid, name })
        } else if let Some((uuid, name)) = self.vmess_user() {
            Some(weneed_routing_core::InboundUser::Vmess { uuid, name })
        } else if let Some((account_id, name)) = self.shadowsocks_user() {
            Some(weneed_routing_core::InboundUser::Shadowsocks { account_id, name })
        } else if let Some((uuid, name)) = self.tuic_user() {
            Some(weneed_routing_core::InboundUser::Tuic { uuid, name })
        } else if let Some((account_id, name)) = self.wireguard_user() {
            Some(weneed_routing_core::InboundUser::Wireguard { account_id, name })
        } else {
            self.authenticated_username()
                .map(weneed_routing_core::InboundUser::Username)
        }
    }

    #[must_use]
    pub fn stats_user(&self) -> Option<crate::stats_runtime::StatsUserRef<'_>> {
        if let Some((account_id, name)) = self.anytls_user() {
            let name_opt = (!name.is_empty()).then_some(name);
            if self
                .inbound()
                .is_some_and(|id| id.protocol() == weneed_routing_core::InboundProtocol::Hysteria2)
            {
                Some(crate::stats_runtime::StatsUserRef::Hysteria2 {
                    account_id,
                    name: name_opt,
                })
            } else {
                Some(crate::stats_runtime::StatsUserRef::AnyTls {
                    account_id,
                    name: name_opt,
                })
            }
        } else if let Some((account_id, name)) = self.trojan_user() {
            Some(crate::stats_runtime::StatsUserRef::Trojan {
                account_id,
                name: (!name.is_empty()).then_some(name),
            })
        } else if let Some((uuid, name)) = self.vless_user() {
            Some(crate::stats_runtime::StatsUserRef::Vless {
                uuid,
                name: (!name.is_empty()).then_some(name),
            })
        } else if let Some((uuid, name)) = self.vmess_user() {
            Some(crate::stats_runtime::StatsUserRef::Vmess {
                uuid,
                name: (!name.is_empty()).then_some(name),
            })
        } else if let Some((account_id, name)) = self.shadowsocks_user() {
            Some(crate::stats_runtime::StatsUserRef::Shadowsocks {
                account_id,
                name: (!name.is_empty()).then_some(name),
            })
        } else if let Some((uuid, name)) = self.tuic_user() {
            Some(crate::stats_runtime::StatsUserRef::Tuic {
                uuid,
                name: (!name.is_empty()).then_some(name),
            })
        } else if let Some((account_id, name)) = self.wireguard_user() {
            Some(crate::stats_runtime::StatsUserRef::Wireguard {
                account_id,
                name: (!name.is_empty()).then_some(name),
            })
        } else {
            let inbound_protocol = self.inbound().map(|id| id.protocol());
            self.authenticated_username()
                .map(|username| crate::stats_runtime::stats_user_for_inbound(inbound_protocol, username))
        }
    }

    /// Return bytes read after the CONNECT frame.
    #[must_use]
    pub fn initial_payload(&self) -> &[u8] {
        &self.initial_payload
    }

    /// Transfer the destination and exactly-once application prefix.
    #[must_use]
    pub fn into_parts(self) -> (SocksConnectHost, u16, Vec<u8>) {
        (self.host, self.port, self.initial_payload)
    }
}

impl fmt::Debug for PendingSocksConnect {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PendingSocksConnect")
            .field("host", &self.host)
            .field("port", &"<redacted>")
            .field("initial_payload_bytes", &self.initial_payload.len())
            .field("reply_version", &self.reply_version)
            .finish_non_exhaustive()
    }
}

pub use weneed_xhttp::socks_types::{
    SocksHandshakeError, SocksHandshakeIoError, SocksHandshakePrimaryFailure,
    SocksHandshakeRejection, SocksHandshakeResponse, SocksHandshakeResponsePhase,
    SocksHandshakeTimeoutOperation,
};

/// The next externally owned operation in a SOCKS handshake.
#[derive(Debug, Eq, PartialEq)]
pub enum SocksHandshakeStep {
    /// Read more bytes. `minimum` is the total buffered length needed for the
    /// next parsing decision.
    NeedInput { minimum: usize },
    /// Fully write this response, then call [`SocksHandshake::response_written`].
    Send(SocksHandshakeResponse),
    /// Authentication and CONNECT parsing completed without losing a suffix.
    Ready(PendingSocksConnect),
    /// A negotiation response was committed and the connection must close.
    Rejected(SocksHandshakeRejection),
}

/// Validated absolute SOCKS-handshake and cancellation-poll policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SocksHandshakePolicy {
    timeout: Duration,
    poll_interval: Duration,
}

impl SocksHandshakePolicy {
    /// Validate a fixed total timeout and a non-refreshing I/O poll interval.
    ///
    /// # Errors
    ///
    /// Rejects zero durations and a poll interval larger than the total
    /// handshake budget.
    pub fn new(
        timeout: Duration,
        poll_interval: Duration,
    ) -> Result<Self, SocksHandshakePolicyError> {
        if timeout.is_zero() {
            return Err(SocksHandshakePolicyError::ZeroTimeout);
        }
        if poll_interval.is_zero() {
            return Err(SocksHandshakePolicyError::ZeroPollInterval);
        }
        if poll_interval > timeout {
            return Err(SocksHandshakePolicyError::PollIntervalExceedsTimeout);
        }
        Ok(Self {
            timeout,
            poll_interval,
        })
    }

    /// Return the fixed total handshake budget.
    #[must_use]
    pub const fn timeout(self) -> Duration {
        self.timeout
    }

    /// Return the maximum blocking I/O slice used to observe cancellation.
    #[must_use]
    pub const fn poll_interval(self) -> Duration {
        self.poll_interval
    }
}

/// Invalid SOCKS handshake policy categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksHandshakePolicyError {
    /// The absolute handshake budget was zero.
    ZeroTimeout,
    /// The cancellation poll interval was zero.
    ZeroPollInterval,
    /// The poll interval would extend beyond the total budget.
    PollIntervalExceedsTimeout,
}

impl fmt::Display for SocksHandshakePolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroTimeout => formatter.write_str("SOCKS handshake timeout must be nonzero"),
            Self::ZeroPollInterval => {
                formatter.write_str("SOCKS handshake poll interval must be nonzero")
            }
            Self::PollIntervalExceedsTimeout => {
                formatter.write_str("SOCKS handshake poll interval exceeds the absolute timeout")
            }
        }
    }
}

impl Error for SocksHandshakePolicyError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadPhase {
    Methods,
    Password,
    Connect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AfterResponse {
    ReadPassword,
    ReadConnect,
    Reject(SocksHandshakeRejection),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MachineState {
    Reading(ReadPhase),
    ResponsePending(AfterResponse),
    RejectionPending(SocksHandshakeRejection),
    Complete,
}

/// Bounded action state machine for one SOCKS CONNECT handshake.
///
/// The machine contains no socket, router, clock, or outbound. It forces each
/// method/authentication response to be acknowledged before parsing the next
/// pipelined stage. Its backing storage is zeroized when prefixes are removed
/// and again when the machine is dropped.
pub struct SocksHandshake {
    state: MachineState,
    buffer: Zeroizing<Vec<u8>>,
    auth_exempt: bool,
    authenticated_username: Option<Box<str>>,
    clock: Option<Arc<crate::ntp_sync::NtpClock>>,
}

impl SocksHandshake {
    /// Create an empty method-negotiation machine.
    #[must_use]
    pub fn new() -> Self {
        Self::with_auth_exemption(false)
    }

    #[must_use]
    pub fn with_auth_exemption(auth_exempt: bool) -> Self {
        Self::with_auth_exemption_and_clock(auth_exempt, None)
    }

    #[must_use]
    pub fn with_auth_exemption_and_clock(
        auth_exempt: bool,
        clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    ) -> Self {
        Self {
            state: MachineState::Reading(ReadPhase::Methods),
            buffer: Zeroizing::new(Vec::with_capacity(MAX_HANDSHAKE_BUFFER_BYTES)),
            auth_exempt,
            authenticated_username: None,
            clock,
        }
    }

    fn auth_now_unix_ms(&self) -> i64 {
        self.clock
            .as_ref()
            .map_or_else(crate::ntp_sync::system_now_unix_ms, |clock| clock.now_unix_ms())
    }

    /// Return the number of currently retained handshake and suffix bytes.
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.buffer.len()
    }

    /// Append bytes obtained by the owning bounded socket reader.
    ///
    /// # Errors
    ///
    /// Rejects input while a response is pending, after terminal completion,
    /// or when the append would exceed [`MAX_HANDSHAKE_BUFFER_BYTES`].
    pub fn feed(&mut self, input: &[u8]) -> Result<(), SocksHandshakeError> {
        match self.state {
            MachineState::Reading(_) => {}
            MachineState::ResponsePending(_) => {
                return Err(SocksHandshakeError::InputWhileResponsePending);
            }
            MachineState::RejectionPending(_) | MachineState::Complete => {
                return Err(SocksHandshakeError::AlreadyComplete);
            }
        }

        let attempted = self.buffer.len().saturating_add(input.len());
        if attempted > MAX_HANDSHAKE_BUFFER_BYTES {
            return Err(SocksHandshakeError::BufferLimitExceeded {
                attempted,
                limit: MAX_HANDSHAKE_BUFFER_BYTES,
            });
        }
        self.buffer.extend_from_slice(input);
        Ok(())
    }

    /// Parse until external input, a complete response write, or outbound
    /// establishment is required.
    ///
    /// # Errors
    ///
    /// Returns stable wire and transition errors. A wire error clears the
    /// bounded buffer and makes the machine terminal.
    pub fn advance(
        &mut self,
        plan: &SocksInboundPlan,
    ) -> Result<SocksHandshakeStep, SocksHandshakeError> {
        match self.state {
            MachineState::Reading(ReadPhase::Methods) => self.advance_methods(plan),
            MachineState::Reading(ReadPhase::Password) => self.advance_password(plan),
            MachineState::Reading(ReadPhase::Connect) => self.advance_connect(plan),
            MachineState::ResponsePending(_) => Err(SocksHandshakeError::ResponsePending),
            MachineState::RejectionPending(rejection) => {
                self.state = MachineState::Complete;
                Ok(SocksHandshakeStep::Rejected(rejection))
            }
            MachineState::Complete => Err(SocksHandshakeError::AlreadyComplete),
        }
    }

    /// Confirm that the most recently returned response was fully written.
    ///
    /// # Errors
    ///
    /// Returns an ordering error unless a response is currently pending.
    pub fn response_written(&mut self) -> Result<(), SocksHandshakeError> {
        let MachineState::ResponsePending(after) = self.state else {
            return Err(SocksHandshakeError::ResponseAcknowledgementOutOfOrder);
        };
        self.state = match after {
            AfterResponse::ReadPassword => MachineState::Reading(ReadPhase::Password),
            AfterResponse::ReadConnect => MachineState::Reading(ReadPhase::Connect),
            AfterResponse::Reject(rejection) => {
                self.clear_buffer();
                MachineState::RejectionPending(rejection)
            }
        };
        Ok(())
    }

    fn advance_methods(
        &mut self,
        plan: &SocksInboundPlan,
    ) -> Result<SocksHandshakeStep, SocksHandshakeError> {
        if self.buffer.first() == Some(&4) && plan.versions().accepts_v4(false) {
            return Ok(self.advance_v4(plan));
        }
        let decoded = match decode_method_request(&self.buffer) {
            Ok(decoded) => decoded,
            Err(error) => return self.fail_wire(error),
        };
        let DecodeStatus::Complete { value, consumed } = decoded else {
            let DecodeStatus::NeedMore { minimum } = decoded else {
                unreachable!();
            };
            return Ok(SocksHandshakeStep::NeedInput { minimum });
        };

        let no_auth = self.auth_exempt || plan.auth() == SocksAuthPlan::NoAuth;
        let password = self.auth_exempt || plan.auth() == SocksAuthPlan::Password;
        let (selected, after) =
            if plan.versions().v5 && no_auth && value.supports(AuthMethod::NoAuth) {
                (AuthMethod::NoAuth, AfterResponse::ReadConnect)
            } else if plan.versions().v5 && password && value.supports(AuthMethod::Password) {
                (AuthMethod::Password, AfterResponse::ReadPassword)
            } else {
                (
                    AuthMethod::NoAcceptable,
                    AfterResponse::Reject(SocksHandshakeRejection::NoAcceptableMethod),
                )
            };
        self.discard_prefix(consumed);
        self.state = MachineState::ResponsePending(after);
        Ok(SocksHandshakeStep::Send(SocksHandshakeResponse::Method(
            encode_method_selection(selected),
        )))
    }

    fn advance_v4(&mut self, plan: &SocksInboundPlan) -> SocksHandshakeStep {
        let (cmd, req_inner, user_id, consumed) = if plan.bind().enabled {
            match decode_socks4_request(&self.buffer) {
                Ok(DecodeStatus::NeedMore { minimum }) => {
                    return SocksHandshakeStep::NeedInput { minimum };
                }
                Ok(DecodeStatus::Complete { value, consumed }) => (
                    value.command(),
                    value.request(),
                    value.user_id().to_vec(),
                    consumed,
                ),
                Err(_) => return self.reject_v4(SocksHandshakeRejection::ConnectV4Rejected),
            }
        } else {
            match decode_socks4_connect(&self.buffer) {
                Ok(DecodeStatus::NeedMore { minimum }) => {
                    return SocksHandshakeStep::NeedInput { minimum };
                }
                Ok(DecodeStatus::Complete { value, consumed }) => (
                    Socks4Command::Connect,
                    value.request(),
                    value.user_id().to_vec(),
                    consumed,
                ),
                Err(_) => return self.reject_v4(SocksHandshakeRejection::ConnectV4Rejected),
            }
        };
        let extension = matches!(req_inner.host(), SocksHost::Domain(_));
        if !plan.versions().accepts_v4(extension) {
            return self.reject_v4(SocksHandshakeRejection::ConnectV4Rejected);
        }
        let now_ms = self.auth_now_unix_ms();
        if !self.auth_exempt
            && plan.auth() == SocksAuthPlan::Password
            && plan.authenticate_at(&user_id, b"", now_ms).is_none()
        {
            return self.reject_v4(SocksHandshakeRejection::InvalidCredentials);
        }
        let tail = self.buffer.get(consumed..).unwrap_or_default();
        let mut pending = if cmd == Socks4Command::Bind {
            own_bind_parts(req_inner.host(), req_inner.port(), tail, plan)
        } else {
            own_connect(req_inner, tail, plan)
        };
        pending.reply_version = SocksReplyVersion::V4;
        if !self.auth_exempt && plan.auth() == SocksAuthPlan::Password && plan.inbound().is_some() {
            pending.authenticated_username = std::str::from_utf8(&user_id).ok().map(Into::into);
        }
        self.clear_buffer();
        self.state = MachineState::Complete;
        SocksHandshakeStep::Ready(pending)
    }

    fn reject_v4(&mut self, rejection: SocksHandshakeRejection) -> SocksHandshakeStep {
        self.clear_buffer();
        self.state = MachineState::ResponsePending(AfterResponse::Reject(rejection));
        SocksHandshakeStep::Send(SocksHandshakeResponse::ConnectV4(
            encode_socks4_connect_reply(false),
        ))
    }

    fn advance_password(
        &mut self,
        plan: &SocksInboundPlan,
    ) -> Result<SocksHandshakeStep, SocksHandshakeError> {
        let decoded = match decode_password_request(&self.buffer) {
            Ok(decoded) => decoded,
            Err(error) => return self.fail_wire(error),
        };
        let DecodeStatus::Complete { value, consumed } = decoded else {
            let DecodeStatus::NeedMore { minimum } = decoded else {
                unreachable!();
            };
            return Ok(SocksHandshakeStep::NeedInput { minimum });
        };
        let accepted = self.auth_exempt || verify_password(plan, value, self.auth_now_unix_ms());
        if accepted && !self.auth_exempt && plan.inbound().is_some() {
            self.authenticated_username = std::str::from_utf8(value.username()).ok().map(Into::into);
        }
        self.discard_prefix(consumed);
        let after = if accepted {
            AfterResponse::ReadConnect
        } else {
            AfterResponse::Reject(SocksHandshakeRejection::InvalidCredentials)
        };
        self.state = MachineState::ResponsePending(after);
        Ok(SocksHandshakeStep::Send(SocksHandshakeResponse::Password(
            encode_password_response(accepted),
        )))
    }

    fn advance_connect(&mut self, plan: &SocksInboundPlan) -> Result<SocksHandshakeStep, SocksHandshakeError> {
        let allow_bind = plan.bind().enabled;
        let allow_udp = plan.udp_relay() && plan.versions().v5;
        let mut pending = if allow_bind || allow_udp {
            let decoded = match decode_socks5_request_with_options(&self.buffer, allow_bind, allow_udp) {
                Ok(decoded) => decoded,
                Err(error) => {
                    if error == SocksWireError::ZeroPort
                        && let Some((dom_bytes, trailing_bytes)) =
                            parse_sing_uot_zero_port_connect(&self.buffer)
                    {
                        if allow_udp {
                            let dom = dom_bytes.to_vec().into_boxed_slice();
                            let trailing = trailing_bytes.to_vec();
                            let mut pending = PendingSocksConnect::new_sing_uot(
                                SocksConnectHost::Domain(dom),
                                0,
                                trailing,
                            );
                            pending.inbound = plan.inbound().cloned();
                            pending.authenticated_username = self.authenticated_username.take();
                            self.clear_buffer();
                            self.state = MachineState::Complete;
                            return Ok(SocksHandshakeStep::Ready(pending));
                        }
                        self.clear_buffer();
                        self.state = MachineState::Complete;
                        return Err(SocksHandshakeError::ConnectRejected {
                            wire: error,
                            reply: SocksReplyCode::ConnectionNotAllowed,
                        });
                    }
                    return self.fail_connect(error);
                }
            };
            let DecodeStatus::Complete { value, consumed } = decoded else {
                let DecodeStatus::NeedMore { minimum } = decoded else {
                    unreachable!();
                };
                return Ok(SocksHandshakeStep::NeedInput { minimum });
            };
            let tail = self.buffer.get(consumed..).unwrap_or_default();
            match value.command() {
                SocksCommand::Bind => {
                    own_bind_parts(value.host(), value.port(), tail, plan)
                }
                SocksCommand::UdpAssociate => {
                    own_udp_associate_parts(value.host(), value.port(), tail, plan)
                }
                SocksCommand::Connect => {
                    own_connect_parts(value.host(), value.port(), tail, plan)
                }
            }
        } else {
            let decoded = match decode_connect_request(&self.buffer) {
                Ok(decoded) => decoded,
                Err(error) => {
                    if error == SocksWireError::ZeroPort
                        && parse_sing_uot_zero_port_connect(&self.buffer).is_some()
                    {
                        self.clear_buffer();
                        self.state = MachineState::Complete;
                        return Err(SocksHandshakeError::ConnectRejected {
                            wire: error,
                            reply: SocksReplyCode::ConnectionNotAllowed,
                        });
                    }
                    return self.fail_connect(error);
                }
            };
            let DecodeStatus::Complete { value, consumed } = decoded else {
                let DecodeStatus::NeedMore { minimum } = decoded else {
                    unreachable!();
                };
                return Ok(SocksHandshakeStep::NeedInput { minimum });
            };
            let tail = self.buffer.get(consumed..).unwrap_or_default();
            own_connect(value, tail, plan)
        };
        pending.authenticated_username = self.authenticated_username.take();
        self.clear_buffer();
        self.state = MachineState::Complete;
        Ok(SocksHandshakeStep::Ready(pending))
    }

    fn fail_wire<T>(&mut self, error: SocksWireError) -> Result<T, SocksHandshakeError> {
        self.clear_buffer();
        self.state = MachineState::Complete;
        Err(error.into())
    }

    fn fail_connect<T>(&mut self, wire: SocksWireError) -> Result<T, SocksHandshakeError> {
        self.clear_buffer();
        self.state = MachineState::Complete;
        Err(SocksHandshakeError::ConnectRejected {
            reply: connect_rejection_reply(wire),
            wire,
        })
    }

    fn discard_prefix(&mut self, consumed: usize) {
        let length = self.buffer.len();
        debug_assert!(consumed <= length);
        let consumed = consumed.min(length);
        let remaining = length - consumed;
        self.buffer.copy_within(consumed..length, 0);
        if let Some(tail) = self.buffer.get_mut(remaining..) {
            tail.zeroize();
        }
        self.buffer.truncate(remaining);
    }

    fn clear_buffer(&mut self) {
        self.buffer.as_mut_slice().zeroize();
        self.buffer.clear();
    }
}

#[must_use]
pub fn sing_uot_version_for_host_bytes(host: &[u8]) -> Option<u8> {
    let trimmed = host.strip_suffix(b".").unwrap_or(host);
    if trimmed.eq_ignore_ascii_case(b"sp.v2.udp-over-tcp.arpa") {
        Some(2)
    } else if trimmed.eq_ignore_ascii_case(b"sp.udp-over-tcp.arpa") {
        Some(1)
    } else {
        None
    }
}

#[must_use]
pub fn is_sing_uot_magic_host_bytes(host: &[u8]) -> bool {
    sing_uot_version_for_host_bytes(host).is_some()
}

fn parse_sing_uot_zero_port_connect(buffer: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[5, 1, _, 3, len_byte], rest) = buffer.split_first_chunk::<5>()? else {
        return None;
    };
    let len = usize::from(len_byte);
    if len == 0 {
        return None;
    }
    let (dom, after_dom) = rest.split_at_checked(len)?;
    let (_, trailing) = after_dom.split_first_chunk::<2>()?;
    is_sing_uot_magic_host_bytes(dom).then_some((dom, trailing))
}

const fn connect_rejection_reply(error: SocksWireError) -> SocksReplyCode {
    match error {
        SocksWireError::UnsupportedCommand { .. } => SocksReplyCode::CommandNotSupported,
        SocksWireError::UnsupportedAddressType { .. } => SocksReplyCode::AddressTypeNotSupported,
        SocksWireError::UnsupportedVersion { .. }
        | SocksWireError::ZeroMethods
        | SocksWireError::UnsupportedAuthVersion { .. }
        | SocksWireError::EmptyUsername
        | SocksWireError::EmptyPassword
        | SocksWireError::InvalidReserved { .. }
        | SocksWireError::EmptyDomain
        | SocksWireError::ZeroPort => SocksReplyCode::GeneralFailure,
    }
}

impl Default for SocksHandshake {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SocksHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocksHandshake")
            .field("state", &self.state)
            .field("buffered_bytes", &self.buffer.len())
            .finish_non_exhaustive()
    }
}

fn verify_password(plan: &SocksInboundPlan, request: PasswordRequest<'_>, now_unix_ms: i64) -> bool {
    plan.authenticate_at(request.username(), request.password(), now_unix_ms)
        .is_some()
}

fn own_connect(request: ConnectRequest<'_>, initial_payload: &[u8], plan: &SocksInboundPlan) -> PendingSocksConnect {
    own_connect_parts(request.host(), request.port(), initial_payload, plan)
}

fn own_connect_parts(
    host: SocksHost<'_>,
    port: u16,
    initial_payload: &[u8],
    plan: &SocksInboundPlan,
) -> PendingSocksConnect {
    let host = match host {
        SocksHost::Ip(address) => SocksConnectHost::Ip(address),
        SocksHost::Domain(domain) => SocksConnectHost::Domain(domain.to_vec().into_boxed_slice()),
    };
    let mut pending = PendingSocksConnect::new(host, port, initial_payload.to_vec());
    pending.inbound = plan.inbound().cloned();
    pending
}

fn own_bind_parts(
    host: SocksHost<'_>,
    port: u16,
    initial_payload: &[u8],
    plan: &SocksInboundPlan,
) -> PendingSocksConnect {
    let host = match host {
        SocksHost::Ip(address) => SocksConnectHost::Ip(address),
        SocksHost::Domain(domain) => SocksConnectHost::Domain(domain.to_vec().into_boxed_slice()),
    };
    let mut pending = PendingSocksConnect::new_bind(host, port, initial_payload.to_vec());
    pending.inbound = plan.inbound().cloned();
    pending
}

fn own_udp_associate_parts(
    host: SocksHost<'_>,
    port: u16,
    initial_payload: &[u8],
    plan: &SocksInboundPlan,
) -> PendingSocksConnect {
    let host = match host {
        SocksHost::Ip(address) => SocksConnectHost::Ip(address),
        SocksHost::Domain(domain) => SocksConnectHost::Domain(domain.to_vec().into_boxed_slice()),
    };
    let mut pending = PendingSocksConnect::new_udp_associate(host, port, initial_payload.to_vec());
    pending.inbound = plan.inbound().cloned();
    pending
}

/// Execute one bounded SOCKS5 handshake on an accepted TCP socket.
///
/// `admitted_at` is supplied by the listener at admission. Progress never
/// refreshes the resulting absolute deadline. Temporary read/write timeouts
/// are cleared before a successful pending CONNECT is returned. This function
/// does not route, establish an outbound, or write a CONNECT success reply.
///
/// # Errors
///
/// Returns typed policy-overflow, cancellation, deadline, EOF, socket,
/// response-write, rejection, or wire-machine failures. Lower free-form socket
/// messages are not retained.
pub fn perform_socks_handshake(
    socket: &mut TcpStream,
    plan: &SocksInboundPlan,
    admitted_at: Instant,
    policy: SocksHandshakePolicy,
    cancellation: &CancellationToken,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    perform_socks_handshake_with_clock(socket, plan, admitted_at, policy, cancellation, None)
}

/// Execute one bounded SOCKS handshake using an optional NTP clock for account expiry checks.
///
/// # Errors
///
/// Returns [`SocksHandshakeIoError`] on deadline overflow, cancellation, timeout, I/O error,
/// handshake rejection, or wire protocol failure.
pub fn perform_socks_handshake_with_clock(
    socket: &mut TcpStream,
    plan: &SocksInboundPlan,
    admitted_at: Instant,
    policy: SocksHandshakePolicy,
    cancellation: &CancellationToken,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    let deadline = admitted_at
        .checked_add(policy.timeout())
        .ok_or(SocksHandshakeIoError::DeadlineOverflow)?;
    #[cfg(windows)]
    return drive_windows_frontend_handshake_with_clock(
        socket,
        plan,
        deadline,
        policy.poll_interval(),
        cancellation,
        &mut SystemHandshakeClock,
        ntp_clock,
    );
    #[cfg(not(windows))]
    drive_socks_handshake_with_clock(
        socket,
        plan,
        deadline,
        policy.poll_interval(),
        cancellation,
        &mut SystemHandshakeClock,
        ntp_clock,
    )
}

pub trait HandshakeIo {
    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        None
    }

    /// Only an adapter that cleared kernel timeouts and entered nonblocking
    /// mode may retry `WouldBlock` response writes. Legacy/scripted I/O is fatal.
    fn safe_nonblocking(&self) -> bool {
        false
    }
    fn wait_slice(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }
    /// Reads handshake bytes into `buffer`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying socket read fails.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize>;
    /// Writes handshake response bytes from `buffer`.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying socket write fails.
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize>;
    /// Configures the read timeout on the handshake socket.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if applying the socket timeout fails.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
    /// Configures the write timeout on the handshake socket.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if applying the socket timeout fails.
    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
}

impl HandshakeIo for TcpStream {
    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.peer_addr().ok().map(|peer| peer.ip())
    }

    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        Read::read(self, buffer)
    }

    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        Write::write(self, buffer)
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
}

pub trait HandshakeClock {
    fn now(&mut self) -> Instant;
}

pub struct SystemHandshakeClock;

impl HandshakeClock for SystemHandshakeClock {
    fn now(&mut self) -> Instant {
        Instant::now()
    }
}

// Keep the old private driver seam for existing unit tests.
#[cfg(test)]
fn drive_socks_handshake<I: HandshakeIo, C: HandshakeClock>(
    io: &mut I,
    plan: &SocksInboundPlan,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    drive_socks_handshake_with_clock(io, plan, deadline, poll_interval, cancellation, clock, None)
}

#[cfg(any(not(windows), test))]
fn drive_socks_handshake_with_clock<I: HandshakeIo, C: HandshakeClock>(
    io: &mut I,
    plan: &SocksInboundPlan,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    drive_socks_handshake_inner_with_clock(
        io,
        plan,
        deadline,
        poll_interval,
        cancellation,
        clock,
        ntp_clock,
    )
    .map_err(SocksHandshakeIoError::from)
}

#[cfg(all(windows, test))]
fn drive_windows_frontend_handshake<I: crate::socks_frontend_io::FrontendSocket, C: HandshakeClock>(
    socket: &mut I,
    plan: &SocksInboundPlan,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    drive_windows_frontend_handshake_with_clock(
        socket,
        plan,
        deadline,
        poll_interval,
        cancellation,
        clock,
        None,
    )
}

#[cfg(windows)]
#[allow(
    clippy::too_many_arguments,
    reason = "Windows non-blocking handshake driver takes explicit socket, plan, deadline, poll interval, cancellation, clock, NTP clock, and optional observer"
)]
fn drive_windows_frontend_handshake_with_clock<
    I: crate::socks_frontend_io::FrontendSocket,
    C: HandshakeClock,
>(
    socket: &mut I,
    plan: &SocksInboundPlan,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
) -> Result<PendingSocksConnect, SocksHandshakeIoError> {
    use crate::socks_frontend_io::{FrontendError, FrontendPrimary, with_windows_frontend_io};
    let primary = |cause| match cause {
        FrontendPrimary::Operation(error) => error,
        FrontendPrimary::Control(error) => SocksHandshakePrimaryFailure::SocketControl(error),
    };
    with_windows_frontend_io(
        socket,
        clock,
        cancellation,
        |clock| check_lifetime(deadline, cancellation, clock),
        |io, clock| {
            drive_socks_handshake_inner_with_clock(
                io,
                plan,
                deadline,
                poll_interval,
                cancellation,
                clock,
                ntp_clock,
            )
        },
    )
    .map_err(|error| match error {
        FrontendError::Primary(error) => primary(error).into(),
        FrontendError::Restore {
            primary: cause,
            failure,
        } => SocksHandshakeIoError::SocketRestoreFailed {
            primary: cause.map(primary),
            failure,
        },
    })
}

fn wait_handshake_slice<I: HandshakeIo, C: HandshakeClock>(
    io: &mut I,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<(), SocksHandshakePrimaryFailure> {
    let slice = io_slice(deadline, poll_interval, cancellation, clock)?;
    io.wait_slice(slice);
    check_lifetime(deadline, cancellation, clock)
}
fn drive_socks_handshake_inner_with_clock<I, C>(
    io: &mut I,
    plan: &SocksInboundPlan,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
    ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
) -> Result<PendingSocksConnect, SocksHandshakePrimaryFailure>
where
    I: HandshakeIo,
    C: HandshakeClock,
{
    let mut machine =
        SocksHandshake::with_auth_exemption_and_clock(plan.skips_auth(io.peer_ip()), ntp_clock);
    let mut scratch = Zeroizing::new([0_u8; MAX_HANDSHAKE_BUFFER_BYTES]);

    loop {
        check_lifetime(deadline, cancellation, clock)?;
        match machine.advance(plan)? {
            SocksHandshakeStep::NeedInput { .. } => read_handshake_input(
                io,
                &mut machine,
                &mut scratch,
                deadline,
                poll_interval,
                cancellation,
                clock,
            )?,
            SocksHandshakeStep::Send(response) => {
                write_handshake_response(
                    io,
                    response,
                    deadline,
                    poll_interval,
                    cancellation,
                    clock,
                )?;
                machine.response_written()?;
            }
            SocksHandshakeStep::Ready(pending) => {
                check_lifetime(deadline, cancellation, clock)?;
                clear_timeouts(io, cancellation)?;
                return Ok(pending);
            }
            SocksHandshakeStep::Rejected(rejection) => {
                return Err(SocksHandshakePrimaryFailure::Rejected(rejection));
            }
        }
    }
}

fn read_handshake_input<I, C>(
    io: &mut I,
    machine: &mut SocksHandshake,
    scratch: &mut Zeroizing<[u8; MAX_HANDSHAKE_BUFFER_BYTES]>,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<(), SocksHandshakePrimaryFailure>
where
    I: HandshakeIo,
    C: HandshakeClock,
{
    let capacity = MAX_HANDSHAKE_BUFFER_BYTES - machine.buffered_bytes();
    if capacity == 0 {
        return Err(SocksHandshakeError::BufferLimitExceeded {
            attempted: MAX_HANDSHAKE_BUFFER_BYTES + 1,
            limit: MAX_HANDSHAKE_BUFFER_BYTES,
        }
        .into());
    }

    loop {
        let timeout = io_slice(deadline, poll_interval, cancellation, clock)?;
        io.set_read_timeout(Some(timeout)).map_err(|error| {
            SocksHandshakePrimaryFailure::TimeoutControl {
                operation: SocksHandshakeTimeoutOperation::SetRead,
                kind: error.kind(),
            }
        })?;
        if io.safe_nonblocking() {
            check_lifetime(deadline, cancellation, clock)?;
        }
        let Some(read_buf) = scratch.get_mut(..capacity) else {
            return Err(SocksHandshakeError::BufferLimitExceeded {
                attempted: MAX_HANDSHAKE_BUFFER_BYTES + 1,
                limit: MAX_HANDSHAKE_BUFFER_BYTES,
            }
            .into());
        };
        match io.read(read_buf) {
            Ok(0) => {
                return Err(SocksHandshakePrimaryFailure::UnexpectedEof);
            }
            Ok(read) => {
                let Some(filled) = scratch.get_mut(..read) else {
                    return Err(SocksHandshakePrimaryFailure::Read {
                        kind: io::ErrorKind::InvalidData,
                    });
                };
                let result: Result<(), SocksHandshakePrimaryFailure> = machine
                    .feed(filled)
                    .map_err(SocksHandshakePrimaryFailure::from);
                filled.zeroize();
                result?;
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                check_lifetime(deadline, cancellation, clock)?;
            }
            Err(error) if io.safe_nonblocking() && error.kind() == io::ErrorKind::WouldBlock => {
                wait_handshake_slice(io, deadline, poll_interval, cancellation, clock)?;
            }
            Err(error)
                if !io.safe_nonblocking()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
            {
                check_lifetime(deadline, cancellation, clock)?;
            }
            Err(error) => {
                return Err(SocksHandshakePrimaryFailure::Read { kind: error.kind() });
            }
        }
    }
}

fn write_handshake_response<I, C>(
    io: &mut I,
    response: SocksHandshakeResponse,
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<(), SocksHandshakePrimaryFailure>
where
    I: HandshakeIo,
    C: HandshakeClock,
{
    let bytes = response.as_bytes();
    let phase = response.into();
    let mut committed = 0;
    while committed < bytes.len() {
        let timeout = io_slice(deadline, poll_interval, cancellation, clock)?;
        io.set_write_timeout(Some(timeout)).map_err(|error| {
            SocksHandshakePrimaryFailure::TimeoutControl {
                operation: SocksHandshakeTimeoutOperation::SetWrite,
                kind: error.kind(),
            }
        })?;
        if io.safe_nonblocking() {
            check_lifetime(deadline, cancellation, clock)?;
        }
        let Some(remaining) = bytes.get(committed..) else {
            break;
        };
        match io.write(remaining) {
            Ok(0) => {
                return Err(SocksHandshakePrimaryFailure::WriteZero { phase, committed });
            }
            Ok(written) => {
                committed += written;
                check_lifetime(deadline, cancellation, clock)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                check_lifetime(deadline, cancellation, clock)?;
            }
            Err(error) if io.safe_nonblocking() && error.kind() == io::ErrorKind::WouldBlock => {
                wait_handshake_slice(io, deadline, poll_interval, cancellation, clock)?;
            }
            Err(error) => {
                let lifetime = if !io.safe_nonblocking()
                    && matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) {
                    check_lifetime(deadline, cancellation, clock)
                } else {
                    Ok(())
                };
                // Preserve the original lifetime precedence and fatal write semantics.
                lifetime?;
                return Err(SocksHandshakePrimaryFailure::Write {
                    phase,
                    committed,
                    kind: error.kind(),
                });
            }
        }
    }
    Ok(())
}

fn clear_timeouts<I: HandshakeIo>(
    io: &mut I,
    cancellation: &CancellationToken,
) -> Result<(), SocksHandshakePrimaryFailure> {
    let _ = cancellation;
    let read = io.set_read_timeout(None).map_err(|error| {
        SocksHandshakePrimaryFailure::TimeoutControl {
            operation: SocksHandshakeTimeoutOperation::ClearRead,
            kind: error.kind(),
        }
    });
    let write = io.set_write_timeout(None).map_err(|error| {
        SocksHandshakePrimaryFailure::TimeoutControl {
            operation: SocksHandshakeTimeoutOperation::ClearWrite,
            kind: error.kind(),
        }
    });
    read?;
    write
}

fn io_slice<C: HandshakeClock>(
    deadline: Instant,
    poll_interval: Duration,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<Duration, SocksHandshakePrimaryFailure> {
    Ok(remaining(deadline, cancellation, clock)?.min(poll_interval))
}

fn check_lifetime<C: HandshakeClock>(
    deadline: Instant,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<(), SocksHandshakePrimaryFailure> {
    remaining(deadline, cancellation, clock).map(|_| ())
}

fn remaining<C: HandshakeClock>(
    deadline: Instant,
    cancellation: &CancellationToken,
    clock: &mut C,
) -> Result<Duration, SocksHandshakePrimaryFailure> {
    if cancellation.is_cancelled() {
        return Err(SocksHandshakePrimaryFailure::Cancelled);
    }
    let now = clock.now();
    if now >= deadline {
        return Err(SocksHandshakePrimaryFailure::DeadlineExceeded);
    }
    Ok(deadline.duration_since(now))
}

#[cfg(test)]
#[path = "unit_tests/inline/socks_handshake_tests.rs"]
mod tests;

// Append in socks_handshake.rs; the test file must be beside it in src/.

#[cfg(all(test, windows))]
#[path = "unit_tests/socks_windows_frontend_handshake_controls.rs"]
mod windows_frontend_handshake_controls;
