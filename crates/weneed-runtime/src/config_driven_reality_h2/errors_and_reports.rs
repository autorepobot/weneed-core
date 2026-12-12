// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use crate::config_driven_dns::{ConfigDrivenDnsCapabilityError, ConfiguredNetworkReport};
use crate::{
    PlainVlessTcpServiceBuildError, RealityServerBuildError, RealityServerRunReport,
    RealityXhttpH2ConnectionError, RealityXhttpH2EndpointReport, VlessRuntimeBuildError,
    XhttpH2ConnectionError, XhttpH2ConnectionReport, XhttpH2ConnectionServiceBuildError,
};

use super::{ConfigDrivenNetworkBuildFailure, MAX_INBOUND_TAG_BYTES};

/// Pre-bind reason that a typed plan cannot execute in the REALITY H2 owner.
pub enum ConfigDrivenRealityH2CapabilityError {
    InboundCount {
        actual: usize,
    },
    InboundTagTooLong {
        bytes: usize,
    },
    UnsupportedListen,
    PortRangeCount {
        actual: usize,
    },
    PortRange,
    ZeroPort,
    MissingStream,
    StreamAddress,
    StreamPort,
    StreamNetwork,
    StreamSecurity,
    RealityClientRole,
    MissingXhttp,
    Xhttp(XhttpH2ConnectionServiceBuildError),
    UnsupportedSniffing,
    UnsupportedInboundProtocol,
    Dns(ConfigDrivenDnsCapabilityError),
    UnsupportedRoutingDomainStrategy,
    UnsupportedUserLevel {
        user_index: usize,
    },
    Vless(VlessRuntimeBuildError),
    NoOutbounds,
    DuplicateOutboundTag {
        outbound_index: usize,
    },
    UnsupportedOutbound {
        outbound_index: usize,
        feature: &'static str,
    },
    UdpRoutingRule {
        rule_index: usize,
    },
    UnknownRoutingOutbound {
        rule_index: usize,
    },
}

impl fmt::Debug for ConfigDrivenRealityH2CapabilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let category = match self {
            Self::InboundCount { .. } => "inbound_count",
            Self::InboundTagTooLong { .. } => "inbound_tag_too_long",
            Self::UnsupportedListen => "unsupported_listen",
            Self::PortRangeCount { .. } => "port_range_count",
            Self::PortRange => "port_range",
            Self::ZeroPort => "zero_port",
            Self::MissingStream => "missing_stream",
            Self::StreamAddress => "stream_address",
            Self::StreamPort => "stream_port",
            Self::StreamNetwork => "stream_network",
            Self::StreamSecurity => "stream_security",
            Self::RealityClientRole => "reality_client_role",
            Self::MissingXhttp => "missing_xhttp",
            Self::Xhttp(_) => "xhttp",
            Self::UnsupportedSniffing => "unsupported_sniffing",
            Self::UnsupportedInboundProtocol => "unsupported_inbound_protocol",
            Self::Dns(_) => "dns",
            Self::UnsupportedRoutingDomainStrategy => "routing_domain_strategy",
            Self::UnsupportedUserLevel { .. } => "unsupported_user_level",
            Self::Vless(_) => "vless",
            Self::NoOutbounds => "no_outbounds",
            Self::DuplicateOutboundTag { .. } => "duplicate_outbound_tag",
            Self::UnsupportedOutbound { .. } => "unsupported_outbound",
            Self::UdpRoutingRule { .. } => "udp_routing_rule",
            Self::UnknownRoutingOutbound { .. } => "unknown_routing_outbound",
        };
        formatter
            .debug_struct("ConfigDrivenRealityH2CapabilityError")
            .field("category", &category)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ConfigDrivenRealityH2CapabilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InboundCount { actual } => {
                write!(formatter, "REALITY H2 requires exactly one inbound, got {actual}")
            }
            Self::InboundTagTooLong { bytes } => write!(
                formatter,
                "REALITY H2 inbound tag is {bytes} bytes; the maximum is {MAX_INBOUND_TAG_BYTES}"
            ),
            Self::UnsupportedListen => {
                formatter.write_str("REALITY H2 requires one literal-IP inbound listener")
            }
            Self::PortRangeCount { actual } => write!(
                formatter,
                "REALITY H2 requires exactly one inbound port range, got {actual}"
            ),
            Self::PortRange => formatter.write_str("REALITY H2 does not execute inbound port ranges"),
            Self::ZeroPort => formatter.write_str("REALITY H2 requires a non-zero inbound port"),
            Self::MissingStream => formatter.write_str("REALITY H2 requires inbound stream settings"),
            Self::StreamAddress => {
                formatter.write_str("REALITY H2 does not execute inbound stream address overrides")
            }
            Self::StreamPort => {
                formatter.write_str("REALITY H2 does not execute inbound stream port overrides")
            }
            Self::StreamNetwork => formatter.write_str("REALITY H2 requires XHTTP transport"),
            Self::StreamSecurity => formatter.write_str("REALITY H2 requires Reality security"),
            Self::RealityClientRole => {
                formatter.write_str("REALITY H2 public inbound requires Reality server settings")
            }
            Self::MissingXhttp => formatter.write_str("REALITY H2 requires XHTTP settings"),
            Self::Xhttp(error) => write!(formatter, "REALITY H2 XHTTP preflight failed: {error}"),
            Self::UnsupportedSniffing => formatter
                .write_str("REALITY H2 only accepts absent or fully default disabled inbound sniffing"),
            Self::UnsupportedInboundProtocol => {
                formatter.write_str("REALITY H2 requires a VLESS inbound protocol")
            }
            Self::Dns(error) => write!(formatter, "configured DNS preflight failed: {error}"),
            Self::UnsupportedRoutingDomainStrategy => {
                formatter.write_str("REALITY H2 initially requires routing.domainStrategy=AsIs")
            }
            Self::UnsupportedUserLevel { user_index } => write!(
                formatter,
                "VLESS user {user_index} requires unsupported policy level handling"
            ),
            Self::Vless(error) => error.fmt(formatter),
            Self::NoOutbounds => formatter.write_str("REALITY H2 requires at least one outbound handler"),
            Self::DuplicateOutboundTag { outbound_index } => write!(
                formatter,
                "outbound {outbound_index} duplicates an earlier non-empty tag"
            ),
            Self::UnsupportedOutbound {
                outbound_index,
                feature,
            } => write!(
                formatter,
                "outbound {outbound_index} requires unsupported feature {feature}"
            ),
            Self::UdpRoutingRule { rule_index } => write!(
                formatter,
                "routing rule {rule_index} contains UDP in the TCP-only REALITY H2 topology"
            ),
            Self::UnknownRoutingOutbound { rule_index } => write!(
                formatter,
                "routing rule {rule_index} names an unconfigured outbound"
            ),
        }
    }
}

impl Error for ConfigDrivenRealityH2CapabilityError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Vless(error) => Some(error),
            Self::Xhttp(error) => Some(error),
            Self::Dns(error) => Some(error),
            _ => None,
        }
    }
}

/// Invalid cancellation contract returned by an injected network dependency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigDrivenNetworkContractError {
    ZeroResolverCancellationBound,
    ResolverCancellationBoundExceedsShutdown {
        reported: Duration,
        maximum: Duration,
    },
    ZeroDialerCancellationBound,
    DialerCancellationBoundExceedsShutdown {
        reported: Duration,
        maximum: Duration,
    },
}

impl fmt::Display for ConfigDrivenNetworkContractError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroResolverCancellationBound => {
                formatter.write_str("resolver cancellation bound must be non-zero")
            }
            Self::ResolverCancellationBoundExceedsShutdown { reported, maximum } => write!(
                formatter,
                "resolver cancellation bound {reported:?} exceeds endpoint shutdown budget {maximum:?}"
            ),
            Self::ZeroDialerCancellationBound => {
                formatter.write_str("TCP dialer cancellation bound must be non-zero")
            }
            Self::DialerCancellationBoundExceedsShutdown { reported, maximum } => write!(
                formatter,
                "TCP dialer cancellation bound {reported:?} exceeds endpoint shutdown budget {maximum:?}"
            ),
        }
    }
}

impl Error for ConfigDrivenNetworkContractError {}

/// Non-sensitive category for endpoint startup failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigDrivenEndpointBuildFailure {
    OwnerThread,
    Runtime,
    ConnectionService,
    StartupChannelClosed,
    OwnerPanicked,
}

impl fmt::Display for ConfigDrivenEndpointBuildFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OwnerThread => "the endpoint owner thread could not be started",
            Self::Runtime => "the endpoint runtime could not be constructed",
            Self::ConnectionService => "the endpoint connection service could not be constructed",
            Self::StartupChannelClosed => "the endpoint owner exited before publishing startup",
            Self::OwnerPanicked => "the endpoint owner panicked during startup",
        })
    }
}

impl Error for ConfigDrivenEndpointBuildFailure {}

/// Transactional startup failure. Listener-bearing variants include endpoint
/// rollback failure without replacing the primary cause.
pub enum ConfigDrivenRealityH2BuildError {
    Capability(ConfigDrivenRealityH2CapabilityError),
    NetworkDependencies(ConfigDrivenNetworkBuildFailure),
    NetworkContract {
        source: ConfigDrivenNetworkContractError,
        network_owner_rollback_failed: bool,
    },
    Service {
        source: PlainVlessTcpServiceBuildError,
        network_owner_rollback_failed: bool,
    },
    Endpoint {
        source: ConfigDrivenEndpointBuildFailure,
        network_owner_rollback_failed: bool,
    },
    Server {
        source: RealityServerBuildError,
        endpoint_rollback_failed: bool,
        network_owner_rollback_failed: bool,
    },
    LocalAddress {
        source: io::Error,
        endpoint_rollback_failed: bool,
        network_owner_rollback_failed: bool,
    },
    SupervisorThread {
        source: io::Error,
        endpoint_rollback_failed: bool,
        network_owner_rollback_failed: bool,
    },
}

impl ConfigDrivenRealityH2BuildError {
    /// Whether a configured-network owner failed while a startup error was
    /// being rolled back. This never replaces the primary startup category.
    #[must_use]
    pub const fn network_owner_rollback_failed(&self) -> bool {
        match self {
            Self::NetworkContract {
                network_owner_rollback_failed,
                ..
            }
            | Self::Service {
                network_owner_rollback_failed,
                ..
            }
            | Self::Endpoint {
                network_owner_rollback_failed,
                ..
            }
            | Self::Server {
                network_owner_rollback_failed,
                ..
            }
            | Self::LocalAddress {
                network_owner_rollback_failed,
                ..
            }
            | Self::SupervisorThread {
                network_owner_rollback_failed,
                ..
            } => *network_owner_rollback_failed,
            Self::NetworkDependencies(error) => error.network_owner_rollback_failed(),
            Self::Capability(_) => false,
        }
    }

    #[must_use]
    pub const fn endpoint_rollback_failed(&self) -> bool {
        match self {
            Self::Server {
                endpoint_rollback_failed,
                ..
            }
            | Self::LocalAddress {
                endpoint_rollback_failed,
                ..
            }
            | Self::SupervisorThread {
                endpoint_rollback_failed,
                ..
            } => *endpoint_rollback_failed,
            _ => false,
        }
    }
}

impl fmt::Debug for ConfigDrivenRealityH2BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let category = match self {
            Self::Capability(_) => "capability",
            Self::NetworkDependencies(_) => "network_dependencies",
            Self::NetworkContract { .. } => "network_contract",
            Self::Service { .. } => "service",
            Self::Endpoint { .. } => "endpoint",
            Self::Server { .. } => "server",
            Self::LocalAddress { .. } => "local_address",
            Self::SupervisorThread { .. } => "supervisor_thread",
        };
        formatter
            .debug_struct("ConfigDrivenRealityH2BuildError")
            .field("category", &category)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ConfigDrivenRealityH2BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capability(error) => write!(formatter, "REALITY H2 capability preflight: {error}"),
            Self::NetworkDependencies(error) => {
                write!(formatter, "constructing REALITY H2 network dependencies: {error}")
            }
            Self::NetworkContract { source, .. } => {
                write!(
                    formatter,
                    "validating REALITY H2 network cancellation contract: {source}"
                )
            }
            Self::Service { source, .. } => {
                write!(formatter, "building REALITY H2 VLESS service: {source}")
            }
            Self::Endpoint { source, .. } => write!(formatter, "starting REALITY H2 endpoint: {source}"),
            Self::Server { source, .. } => {
                write!(formatter, "binding REALITY H2 Reality server: {source}")
            }
            Self::LocalAddress { source, .. } => {
                write!(formatter, "reading bound REALITY H2 listener address: {source}")
            }
            Self::SupervisorThread { source, .. } => {
                write!(formatter, "starting REALITY H2 server supervisor: {source}")
            }
        }
    }
}

impl Error for ConfigDrivenRealityH2BuildError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Capability(error) => Some(error),
            Self::NetworkDependencies(error) => Some(error),
            Self::NetworkContract { source, .. } => Some(source),
            Self::Service { source, .. } => Some(source),
            Self::Endpoint { source, .. } => Some(source),
            Self::Server { source, .. } => Some(source),
            Self::LocalAddress { source, .. } | Self::SupervisorThread { source, .. } => {
                Some(source)
            }
        }
    }
}

impl From<ConfigDrivenRealityH2CapabilityError> for ConfigDrivenRealityH2BuildError {
    fn from(error: ConfigDrivenRealityH2CapabilityError) -> Self {
        Self::Capability(error)
    }
}

/// Non-sensitive category for the first failed physical Reality/H2 parent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigDrivenH2ParentFailure {
    NestedRuntime,
    Handoff,
    Runtime,
    AsyncIo,
    HandshakeCancelled,
    HandshakeTimeout,
    FirstSettingsTimeout,
    NormalCloseTimeout,
    Handshake,
    Connection,
}

impl ConfigDrivenH2ParentFailure {
    const fn from_error(error: &RealityXhttpH2ConnectionError) -> Self {
        match error {
            RealityXhttpH2ConnectionError::NestedTokioRuntime => Self::NestedRuntime,
            RealityXhttpH2ConnectionError::Handoff(_) => Self::Handoff,
            RealityXhttpH2ConnectionError::Runtime(_) => Self::Runtime,
            RealityXhttpH2ConnectionError::AsyncIo(_) => Self::AsyncIo,
            RealityXhttpH2ConnectionError::H2(error) => match error {
                XhttpH2ConnectionError::CancelledDuringHandshake => Self::HandshakeCancelled,
                XhttpH2ConnectionError::HandshakeTimedOut => Self::HandshakeTimeout,
                XhttpH2ConnectionError::FirstSettingsTimedOut => Self::FirstSettingsTimeout,
                XhttpH2ConnectionError::NormalCloseTimedOut { .. } => Self::NormalCloseTimeout,
                XhttpH2ConnectionError::Handshake(_) => Self::Handshake,
                XhttpH2ConnectionError::Connection { .. } => Self::Connection,
            },
        }
    }
}

/// Saturating, non-sensitive aggregate over all physical Reality/H2 parents.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ConfigDrivenH2RunReport {
    pub(super) packet_admission_rejections: usize,
    pub(super) packet_budget_rejections: usize,
    pub(super) byte_budget_rejections: usize,
    pub(super) first_packet_admission_rejection: Option<crate::PacketAdmissionRejection>,
    pub(super) last_packet_admission_rejection: Option<crate::PacketAdmissionRejection>,
    #[cfg(test)]
    pub(super) test_reset_traces: Vec<crate::h2_legacy_reset_test_proof::ConnectionTrace>,
    pub(super) parents_completed: usize,
    pub(super) parents_failed: usize,
    pub(super) parents_cancelled: usize,
    pub(super) reports_merged: usize,
    pub(super) accepted_requests: usize,
    pub(super) completed_requests: usize,
    pub(super) legacy_requests: usize,
    pub(super) handled_requests: usize,
    pub(super) route_failures: usize,
    pub(super) legacy_failures: usize,
    pub(super) request_panics: usize,
    pub(super) requests_aborted: usize,
    pub(super) graceful_shutdowns: usize,
    pub(super) drain_timeouts: usize,
    pub(super) first_parent_failure: Option<ConfigDrivenH2ParentFailure>,
    pub(super) last_request_failure: Option<Box<str>>,
}

macro_rules! h2_report_getter {
    ($name:ident) => {
        #[must_use]
        pub const fn $name(&self) -> usize {
            self.$name
        }
    };
}

impl ConfigDrivenH2RunReport {
    #[must_use]
    pub fn packet_admission_rejections(&self) -> usize {
        self.packet_admission_rejections
    }
    #[must_use]
    pub fn packet_budget_rejections(&self) -> usize {
        self.packet_budget_rejections
    }
    #[must_use]
    pub fn byte_budget_rejections(&self) -> usize {
        self.byte_budget_rejections
    }
    #[must_use]
    pub fn first_packet_admission_rejection(&self) -> Option<&crate::PacketAdmissionRejection> {
        self.first_packet_admission_rejection.as_ref()
    }
    #[must_use]
    pub fn last_packet_admission_rejection(&self) -> Option<&crate::PacketAdmissionRejection> {
        self.last_packet_admission_rejection.as_ref()
    }

    h2_report_getter!(parents_completed);
    h2_report_getter!(parents_failed);
    h2_report_getter!(parents_cancelled);
    h2_report_getter!(reports_merged);
    h2_report_getter!(accepted_requests);
    h2_report_getter!(completed_requests);
    h2_report_getter!(legacy_requests);
    h2_report_getter!(handled_requests);
    h2_report_getter!(route_failures);
    h2_report_getter!(legacy_failures);
    h2_report_getter!(request_panics);
    h2_report_getter!(requests_aborted);
    h2_report_getter!(graceful_shutdowns);
    h2_report_getter!(drain_timeouts);

    #[must_use]
    pub const fn first_parent_failure(&self) -> Option<ConfigDrivenH2ParentFailure> {
        self.first_parent_failure
    }

    /// The bounded request error from the most recently merged failing parent.
    /// This is an observation; it does not change the request failure count.
    #[must_use]
    pub fn last_request_failure(&self) -> Option<&str> {
        self.last_request_failure.as_deref()
    }

    fn merge(&mut self, report: &XhttpH2ConnectionReport) {
        #[cfg(test)]
        if let Some(trace) = report.test_reset_trace()
            && (trace.overflow() || !trace.snapshots().is_empty())
        {
            self.test_reset_traces.push(trace.clone());
        }
        self.reports_merged = self.reports_merged.saturating_add(1);
        macro_rules! add {
            ($field:ident) => {
                self.$field = self.$field.saturating_add(report.$field());
            };
        }
        add!(packet_admission_rejections);
        add!(packet_budget_rejections);
        add!(byte_budget_rejections);
        if let Some(fact) = report.first_packet_admission_rejection()
            && self
                .first_packet_admission_rejection
                .as_ref()
                .is_none_or(|old| fact.observed_at < old.observed_at)
        {
            self.first_packet_admission_rejection = Some(fact.clone());
        }
        if let Some(fact) = report.last_packet_admission_rejection()
            && self
                .last_packet_admission_rejection
                .as_ref()
                .is_none_or(|old| fact.observed_at > old.observed_at)
        {
            self.last_packet_admission_rejection = Some(fact.clone());
        }
        add!(accepted_requests);
        add!(completed_requests);
        add!(legacy_requests);
        add!(handled_requests);
        add!(route_failures);
        add!(legacy_failures);
        add!(request_panics);
        add!(requests_aborted);
        add!(graceful_shutdowns);
        add!(drain_timeouts);
        if let Some(failure) = report.last_request_failure() {
            self.last_request_failure = Some(failure.into());
        }
    }

    pub(super) fn complete(&mut self, report: &XhttpH2ConnectionReport) {
        self.parents_completed = self.parents_completed.saturating_add(1);
        self.merge(report);
    }

    pub(super) fn fail(&mut self, error: &RealityXhttpH2ConnectionError, cancelled: bool) {
        if cancelled {
            self.parents_cancelled = self.parents_cancelled.saturating_add(1);
        } else {
            self.parents_failed = self.parents_failed.saturating_add(1);
            if self.first_parent_failure.is_none() {
                self.first_parent_failure = Some(ConfigDrivenH2ParentFailure::from_error(error));
            }
        }
        if let Some(report) = error.report() {
            self.merge(report);
        }
    }
}

/// Complete bounded shutdown accounting for the public endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigDrivenRealityH2RunReport {
    pub(super) inbound_tag: Box<str>,
    pub(super) local_addr: SocketAddr,
    pub(super) server: Option<RealityServerRunReport>,
    pub(super) h2: ConfigDrivenH2RunReport,
    pub(super) endpoint: Option<RealityXhttpH2EndpointReport>,
    pub(super) configured_network: Option<ConfiguredNetworkReport>,
}

impl ConfigDrivenRealityH2RunReport {
    #[must_use]
    pub fn inbound_tag(&self) -> &str {
        &self.inbound_tag
    }

    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[must_use]
    pub const fn server(&self) -> Option<&RealityServerRunReport> {
        self.server.as_ref()
    }

    #[must_use]
    pub const fn h2(&self) -> &ConfigDrivenH2RunReport {
        &self.h2
    }

    #[must_use]
    pub const fn endpoint(&self) -> Option<&RealityXhttpH2EndpointReport> {
        self.endpoint.as_ref()
    }

    #[must_use]
    pub const fn configured_network(&self) -> Option<&ConfiguredNetworkReport> {
        self.configured_network.as_ref()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ShutdownFailure {
    Absent,
    Present,
}

impl ShutdownFailure {
    const fn occurred(self) -> bool {
        matches!(self, Self::Present)
    }
}

impl From<bool> for ShutdownFailure {
    fn from(value: bool) -> Self {
        if value { Self::Present } else { Self::Absent }
    }
}

/// Shutdown failed after every recoverable owner was still cancelled/joined.
pub struct ConfigDrivenRealityH2ShutdownError {
    pub(super) report: Box<ConfigDrivenRealityH2RunReport>,
    pub(super) server_failed: ShutdownFailure,
    pub(super) endpoint_owner_panicked: ShutdownFailure,
    pub(super) supervisor_panicked: ShutdownFailure,
    pub(super) network_owner_failed: ShutdownFailure,
}

impl ConfigDrivenRealityH2ShutdownError {
    #[must_use]
    pub const fn report(&self) -> &ConfigDrivenRealityH2RunReport {
        &self.report
    }

    #[must_use]
    pub const fn server_failed(&self) -> bool {
        self.server_failed.occurred()
    }

    #[must_use]
    pub const fn endpoint_owner_panicked(&self) -> bool {
        self.endpoint_owner_panicked.occurred()
    }

    #[must_use]
    pub const fn supervisor_panicked(&self) -> bool {
        self.supervisor_panicked.occurred()
    }

    #[must_use]
    pub const fn network_owner_failed(&self) -> bool {
        self.network_owner_failed.occurred()
    }
}

impl fmt::Debug for ConfigDrivenRealityH2ShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConfigDrivenRealityH2ShutdownError")
            .field("server_failed", &self.server_failed())
            .field("endpoint_owner_panicked", &self.endpoint_owner_panicked())
            .field("supervisor_panicked", &self.supervisor_panicked())
            .field("network_owner_failed", &self.network_owner_failed())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for ConfigDrivenRealityH2ShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut failures = 0;
        failures += usize::from(self.server_failed());
        failures += usize::from(self.endpoint_owner_panicked());
        failures += usize::from(self.supervisor_panicked());
        failures += usize::from(self.network_owner_failed());
        write!(
            formatter,
            "REALITY H2 shutdown completed with {failures} owner failure(s)"
        )
    }
}

impl Error for ConfigDrivenRealityH2ShutdownError {}
