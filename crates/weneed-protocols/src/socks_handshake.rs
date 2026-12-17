// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use weneed_config_adapter::{SocksAuthPlan, SocksInboundPlan};
use weneed_routing_core::{InboundIdentity, InboundPrincipal, InboundUser, OwnedInboundUser};
use weneed_socks_wire::{
    AuthMethod, ConnectReply, ConnectRequest, DecodeStatus, MAX_HANDSHAKE_BUFFER_BYTES,
    PasswordRequest, Socks4Command, SocksCommand, SocksHost, SocksReplyCode, SocksWireError,
    decode_connect_request, decode_method_request, decode_password_request,
    decode_socks4_connect, decode_socks4_request, decode_socks5_request_with_options,
    encode_connect_reply,
    encode_method_selection, encode_password_response, encode_socks4_connect_reply,
};
use zeroize::{Zeroize, Zeroizing};

pub use weneed_stream_transport::hooks::SocksConnectHost;

#[derive(Clone, Default, Eq, PartialEq)]
struct PendingConnectMeta {
    principal: InboundPrincipal,
    endpoint_context: Option<weneed_stream_transport::proxy_protocol::InboundEndpointContext>,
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

    fn set_principal(&mut self, principal: InboundPrincipal) {
        if self.meta.is_some() || principal.user.is_some() || principal.route_id.is_some() {
            self.meta_mut().principal = principal;
        }
    }

    /// Build a verified inbound request without teaching the dispatcher about its protocol.
    #[must_use]
    pub fn for_inbound(
        host: SocksConnectHost,
        port: u16,
        initial_payload: Vec<u8>,
        inbound: Option<Arc<InboundIdentity>>,
        principal: InboundPrincipal,
    ) -> Self {
        let mut pending = Self::new(host, port, initial_payload);
        pending.inbound = inbound;
        pending.set_principal(principal);
        pending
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
        endpoint_context: weneed_stream_transport::proxy_protocol::InboundEndpointContext,
    ) -> Self {
        self.meta_mut().endpoint_context = Some(endpoint_context);
        self
    }

    #[must_use]
    pub fn endpoint_context(&self) -> Option<&weneed_stream_transport::proxy_protocol::InboundEndpointContext> {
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
        match self.inbound_user()? {
            OwnedInboundUser::Username(name) => Some(name),
            _ => None,
        }
    }

    #[must_use]
    pub fn inbound_user(&self) -> Option<&OwnedInboundUser> {
        self.meta.as_deref()?.principal.user.as_ref()
    }

    #[must_use]
    pub fn route_id(&self) -> Option<u16> {
        self.meta.as_deref()?.principal.route_id
    }

    #[must_use]
    pub fn routing_user(&self) -> Option<InboundUser<'_>> {
        self.inbound_user().map(OwnedInboundUser::as_borrowed)
    }

    #[must_use]
    pub fn stats_user(&self) -> Option<crate::stats_hooks::StatsUserRef<'_>> {
        let user = self.routing_user()?;
        Some(crate::stats_hooks::StatsUserRef::from_inbound(
            user,
            self.inbound().map(|id| id.protocol()),
        ))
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

pub use weneed_stream_transport::socks_types::{
    SocksHandshakeError, SocksHandshakeIoError,
    SocksHandshakeRejection, SocksHandshakeResponse, SocksHandshakeResponsePhase,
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
    clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>,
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
        clock: Option<Arc<weneed_platform_net::ntp_clock::NtpClock>>,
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
            .map_or_else(weneed_platform_net::ntp_clock::system_now_unix_ms, |clock| clock.now_unix_ms())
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
            pending.set_principal(InboundPrincipal::username(
                std::str::from_utf8(&user_id).ok().map(Box::from),
            ));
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
                            pending.set_principal(InboundPrincipal::username(self.authenticated_username.take()));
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
        pending.set_principal(InboundPrincipal::username(
            self.authenticated_username.take(),
        ));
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

#[cfg(test)]
#[path = "unit_tests/inline/socks_handshake_tests.rs"]
mod tests;
