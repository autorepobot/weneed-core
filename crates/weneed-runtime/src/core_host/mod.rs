// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use crate::dial_detour::PlatformNetworkDetourExt as _;
#[cfg(test)]
#[path = "../unit_tests/inline/core_host_tests.rs"]
mod tests;
use std::error::Error;
#[cfg(test)]
#[path = "../unit_tests/core_host_network_notification_tests.rs"]
mod network_notification_tests;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use weneed_config_adapter::{CoreConfigPlan, OutboundProtocolPlan};
use weneed_reality_server_flight::CancellationToken;
#[cfg(all(feature = "tun-tcp", any(windows, target_os = "linux", target_os = "android", target_os = "macos", target_os = "freebsd")))]
use weneed_routing_core::{AddressSelector, Resolver};

use crate::config_driven_dns::{ConfiguredNetworkCancellation, ConfiguredNetworkOwner};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::tcp_outbound::raw::CoreNativeRawSocksPrepareError;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::core_host_raw_native::{
    CoreNativeRawSocksObserver, CoreNativeRawSocksReport, CoreNativeRawSocksSnapshot,
    NativeRawCoreService,
};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::core_host_raw_server::{CoreVlessServerPrepareError, VlessServerCoreService};
#[cfg(feature = "experimental-vless-raw-async")]
use crate::raw_server_async_observe::RawServerAsyncSnapshot;
use crate::{
    BoundSocksListener, ConfigDrivenDnsCapabilityError, ConfiguredNetworkOwnerFailure,
    ConfiguredNetworkReport, ConfiguredNetworkSpawnError, PlatformNetwork, PlatformNetworkError,
    PlatformNetworkReport, SocksListenerBindError, SocksListenerBuildError, SocksListenerPolicy,
    SocksListenerRunReport, SocksListenerService, SocksListenerStartError,
    SocksListenerTermination, SocksSessionDispatcher, TcpDispatchError, TcpDispatcherBuildError,
    TcpDispatcherReport,
};

pub use weneed_protocols::policy_types::{
    CoreHostPolicy, CoreHostPolicyError, CoreVlessClientConfig, MAX_CORE_INBOUNDS,
};
const MAX_CORE_CLEANUP_FAILURES: usize = MAX_CORE_INBOUNDS * 3 + 1;

/// Explicit SOCKS client execution policy for one Core generation.
/// Enabling a Cargo feature does not change the default policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CoreSocksExecutionMode {
    /// Use the established synchronous `CoreHost` listener and relay owners.
    #[default]
    Sync,
    /// Explicit raw/TCP byte streams on a fixed shared runtime; no Sync fallback.
    NativeVlessRawExperimental,
    /// Explicit config-driven VLESS raw/TCP server inbound; no Sync fallback.
    NativeVlessRawServerExperimental,
}

/// Public lifecycle phase for one Core Host generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreLifecycleState {
    /// Parsed configuration is still owned by a builder.
    Parsed,
    /// All capability/reference/resource validation completed without effects.
    Prepared,
    /// The one-shot bind/start transaction is in progress.
    Starting,
    /// Every listener supervisor has started and the instance is published.
    Running,
    /// New admission is closed and owners are being joined.
    Stopping,
    /// Normal startup completed and the owner tree reached a terminal state.
    Stopped,
    /// Startup failed and every acquired owner was synchronously rolled back.
    StartFailedRolledBack,
}

/// Side-effect-free Core preparation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CorePrepareError {
    OutboundSocketBudget { path: &'static str, reason: &'static str },
    NativeRawSocksFeatureUnavailable,
    /// Trojan only executes on the shared native raw client owner.
    TrojanExecutionModeConflict,
    /// Shadowsocks only executes on the shared native raw client owner.
    ShadowsocksExecutionModeConflict,
    /// `VMess` only executes on the native raw TCP owner.
    VmessExecutionModeConflict,
    /// Explicit WS configuration requires its production transport module.
    WebSocketFeatureUnavailable,
    WebSocketExecutionModeConflict,
    HttpUpgradeFeatureUnavailable,
    HttpUpgradeExecutionModeConflict,
    MkcpFeatureUnavailable,
    MkcpExecutionModeConflict,
    QuicFeatureUnavailable,
    QuicExecutionModeConflict,
    AnyTlsFeatureUnavailable,
    AnyTlsExecutionModeConflict,
    Hysteria2FeatureUnavailable,
    Hysteria2ExecutionModeConflict,
    TuicFeatureUnavailable,
    TuicExecutionModeConflict,
    GrpcFeatureUnavailable,
    GrpcExecutionModeConflict,
    LegacyHttpFeatureUnavailable,
    LegacyHttpExecutionModeConflict,
    XhttpInboundFeatureUnavailable,
    XhttpInboundExecutionModeConflict,
    XhttpH3OutboundExecutionModeConflict,
    NativeVlessExecutionModeConflict,
    ExternalTunPacketChannelRequired,
    #[cfg(all(windows, feature = "tun-tcp"))]
    WindowsTun(&'static str),
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    LinuxTun(&'static str),
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    AndroidTun(&'static str),
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    DarwinTun(&'static str),
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    FreeBsdTun(&'static str),
    #[cfg(target_os = "linux")]
    NetworkNamespace(&'static str),
    DnsQuicFeatureUnavailable,
    DnsHttp3FeatureUnavailable,
    DnsInboundTls { index: usize, error: crate::RawTlsConfigError },
    TlsTrust(crate::RawTlsConfigError),
    ApiTls(crate::RawTlsConfigError),
    ApiPipeDaclUnavailable,
    CertificateProvider { reason: &'static str },
    GrpcConfiguration(&'static str),
    /// The VLESS raw server engine requires experimental-vless-raw-async.
    NativeVlessServerFeatureUnavailable,
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeRawSocks(CoreNativeRawSocksPrepareError),
    /// The VLESS raw server inbound failed validation at prepare.
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVlessServer(CoreVlessServerPrepareError),
    /// A runnable Core requires at least one inbound.
    NoInbounds,
    /// The configured inbound count exceeds local policy.
    TooManyInbounds {
        count: usize,
        limit: usize,
    },
    /// Every inbound identity must be explicit and nonempty.
    EmptyInboundTag {
        inbound_index: usize,
    },
    /// Two inbound handlers share one identity.
    DuplicateInboundTag {
        first_index: usize,
        duplicate_index: usize,
    },
    /// Configured DNS contains an unsupported or inconsistent effective field.
    ConfiguredDns(ConfigDrivenDnsCapabilityError),
    /// An effective configured DNS plan requires the explicit owning builder.
    ConfiguredDnsOwnerRequired,
    /// The configured-network builder requires an effective DNS/hosts plan.
    ConfiguredDnsNotEffective,
    /// Configured-owner cancellation could outlive one listener owner.
    ConfiguredDnsCancellationExceedsListener,
    /// One required configured-DNS socket purpose is not covered.
    ConfiguredDnsPlatformCoverage(PlatformNetworkError),
    /// One inbound cannot become a strict SOCKS listener.
    Listener(SocksListenerBuildError),
    /// Two listeners would bind the same exact socket address.
    DuplicateListenerAddress {
        first_index: usize,
        duplicate_index: usize,
    },
    /// Outbound tags, route references, features, or coverage are invalid.
    Dispatcher(TcpDispatcherBuildError),
    /// Remote or local auto-reload rule-set preparation failed.
    RuleSets(crate::RuleSetStartupError),
}

impl From<weneed_protocols::dns_inbound::DnsInboundPrepareError> for CorePrepareError {
    fn from(error: weneed_protocols::dns_inbound::DnsInboundPrepareError) -> Self {
        match error {
            weneed_protocols::dns_inbound::DnsInboundPrepareError::DnsInboundTls {
                index,
                error,
            } => Self::DnsInboundTls { index, error },
            weneed_protocols::dns_inbound::DnsInboundPrepareError::DnsHttp3FeatureUnavailable => {
                Self::DnsHttp3FeatureUnavailable
            }
            weneed_protocols::dns_inbound::DnsInboundPrepareError::DnsQuicFeatureUnavailable => {
                Self::DnsQuicFeatureUnavailable
            }
        }
    }
}

impl fmt::Display for CorePrepareError {
    #[allow(
        clippy::too_many_lines,
        reason = "exhaustive public preparation diagnostics stay in one match"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutboundSocketBudget { path, reason } => write!(formatter, "{path} {reason}"),
            Self::NativeRawSocksFeatureUnavailable => {
                formatter.write_str("native raw SOCKS requires experimental-vless-raw-async")
            }
            Self::TrojanExecutionModeConflict => {
                formatter.write_str("Trojan requires the native raw client execution mode")
            }
            Self::ShadowsocksExecutionModeConflict => {
                formatter.write_str("Shadowsocks requires the native raw client execution mode")
            }
            Self::VmessExecutionModeConflict => {
                formatter.write_str("VMess requires the native raw TCP execution mode")
            }
            Self::WebSocketFeatureUnavailable => {
                formatter.write_str("WebSocket requires transport-ws")
            }
            Self::HttpUpgradeFeatureUnavailable => {
                formatter.write_str("HTTPUpgrade requires transport-httpupgrade")
            }
            Self::MkcpFeatureUnavailable => formatter.write_str("mKCP requires transport-mkcp"),
            Self::QuicFeatureUnavailable => formatter.write_str("QUIC transport requires transport-quic"),
            Self::QuicExecutionModeConflict => formatter.write_str("QUIC transport requires the native VLESS execution mode"),
            Self::MkcpExecutionModeConflict => {
                formatter.write_str("mKCP requires native VLESS execution")
            }
            Self::AnyTlsFeatureUnavailable => {
                formatter.write_str("AnyTLS requires transport-anytls")
            }
            Self::AnyTlsExecutionModeConflict => formatter.write_str(
                "AnyTLS outbound conflicts with the selected Core execution mode or inbound role",
            ),
            Self::Hysteria2FeatureUnavailable => {
                formatter.write_str("Hysteria 2 requires transport-hysteria2")
            }
            Self::Hysteria2ExecutionModeConflict => formatter.write_str(
                "Hysteria 2 conflicts with the selected Core execution mode or inbound role",
            ),
            Self::TuicFeatureUnavailable => {
                formatter.write_str("TUIC requires transport-tuic")
            }
            Self::TuicExecutionModeConflict => formatter.write_str(
                "TUIC conflicts with the selected Core execution mode or inbound role",
            ),
            Self::GrpcFeatureUnavailable => {
                formatter.write_str("streamSettings.grpcSettings requires transport-grpc")
            }
            Self::LegacyHttpFeatureUnavailable => {
                formatter.write_str("legacy HTTP requires transport-legacy-http")
            }
            Self::LegacyHttpExecutionModeConflict => formatter
                .write_str("legacy HTTP requires the native VLESS client or server execution mode"),
            Self::XhttpInboundFeatureUnavailable => {
                formatter.write_str("XHTTP inbound requires transport-xhttp")
            }
            Self::XhttpInboundExecutionModeConflict => {
                formatter.write_str("XHTTP inbound requires the native VLESS server execution mode")
            }
            Self::XhttpH3OutboundExecutionModeConflict => {
                formatter.write_str("XHTTP/H3 outbound requires the native VLESS execution mode")
            }
            Self::NativeVlessExecutionModeConflict => formatter.write_str(
                "native VLESS requires the matching raw client or server execution mode",
            ),
            Self::ExternalTunPacketChannelRequired => formatter
                .write_str("native TUN requires a host-supplied packet channel in this build"),
            #[cfg(all(windows, feature = "tun-tcp"))]
            Self::WindowsTun(reason) => {
                write!(formatter, "Windows TUN preparation failed: {reason}")
            }
            #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
            Self::LinuxTun(reason) => {
                write!(formatter, "Linux TUN preparation failed: {reason}")
            }
            #[cfg(all(target_os = "android", feature = "tun-tcp"))]
            Self::AndroidTun(reason) => {
                write!(formatter, "Android TUN preparation failed: {reason}")
            }
            #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
            Self::DarwinTun(reason) => {
                write!(formatter, "Darwin TUN preparation failed: {reason}")
            }
            #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
            Self::FreeBsdTun(reason) => {
                write!(formatter, "FreeBSD TUN preparation failed: {reason}")
            }
            #[cfg(target_os = "linux")]
            Self::NetworkNamespace(reason) => {
                write!(formatter, "Linux network namespace check failed: {reason}")
            }
            Self::GrpcExecutionModeConflict => formatter.write_str(
                "streamSettings.grpcSettings conflicts with the selected Core execution mode",
            ),
            Self::GrpcConfiguration(reason) => write!(formatter, "CoreHostPolicy.grpc: {reason}"),
            Self::WebSocketExecutionModeConflict => {
                formatter.write_str("explicit execution mode conflicts with configured WS role")
            }
            Self::HttpUpgradeExecutionModeConflict => formatter
                .write_str("explicit execution mode conflicts with configured HTTPUpgrade role"),
            Self::NativeVlessServerFeatureUnavailable => formatter
                .write_str("native VLESS server inbound requires experimental-vless-raw-async"),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVlessServer(error) => error.fmt(formatter),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeRawSocks(error) => error.fmt(formatter),
            Self::NoInbounds => formatter.write_str("Core requires at least one inbound"),
            Self::TooManyInbounds { count, limit } => {
                write!(
                    formatter,
                    "Core inbound count {count} exceeds limit {limit}"
                )
            }
            Self::EmptyInboundTag { inbound_index } => {
                write!(formatter, "inbound {inbound_index} has an empty tag")
            }
            Self::DuplicateInboundTag {
                first_index,
                duplicate_index,
            } => write!(
                formatter,
                "inbounds {first_index} and {duplicate_index} have duplicate tags"
            ),
            Self::ConfiguredDns(error) => error.fmt(formatter),
            Self::DnsInboundTls { index, error } => write!(formatter, "DNS inbound {index}: {error}"),
            Self::TlsTrust(error) => write!(formatter, "TLS trust initialization failed: {error}"),
            Self::ApiTls(error) => write!(formatter, "API TLS preparation failed: {error}"),
            Self::ApiPipeDaclUnavailable => formatter.write_str(
                "writable passwordless Windows named pipe management listener requires strict owner ACL",
            ),
            Self::CertificateProvider { reason } => {
                write!(formatter, "certificate provider preparation failed: {reason}")
            }
            Self::DnsQuicFeatureUnavailable => formatter.write_str("DNS over QUIC requires QUIC transport support"),
            Self::DnsHttp3FeatureUnavailable => formatter.write_str("DNS over HTTP/3 requires HTTP/3 transport support"),
            Self::ConfiguredDnsOwnerRequired => {
                formatter.write_str("effective configured DNS requires its owning Core builder")
            }
            Self::ConfiguredDnsNotEffective => {
                formatter.write_str("configured Core DNS has no effective owner plan")
            }
            Self::ConfiguredDnsCancellationExceedsListener => {
                formatter.write_str("configured DNS cancellation exceeds listener shutdown")
            }
            Self::ConfiguredDnsPlatformCoverage(error) => error.fmt(formatter),
            Self::Listener(error) => error.fmt(formatter),
            Self::DuplicateListenerAddress {
                first_index,
                duplicate_index,
            } => write!(
                formatter,
                "inbounds {first_index} and {duplicate_index} have duplicate listener addresses"
            ),
            Self::Dispatcher(error) => error.fmt(formatter),
            Self::RuleSets(error) => write!(formatter, "Core rule-set preparation failed: {error}"),
        }
    }
}

impl Error for CorePrepareError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::OutboundSocketBudget { .. } => None,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeRawSocks(error) => Some(error),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVlessServer(error) => Some(error),
            Self::ConfiguredDns(error) => Some(error),
            Self::DnsInboundTls { error, .. } => Some(error),
            Self::TlsTrust(error) => Some(error),
            Self::ApiTls(error) => Some(error),
            Self::ConfiguredDnsPlatformCoverage(error) => Some(error),
            Self::Listener(error) => Some(error),
            Self::Dispatcher(error) => Some(error),
            Self::RuleSets(error) => Some(error),
            #[cfg(all(windows, feature = "tun-tcp"))]
            Self::WindowsTun(_) => None,
            #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
            Self::LinuxTun(_) => None,
            #[cfg(all(target_os = "android", feature = "tun-tcp"))]
            Self::AndroidTun(_) => None,
            #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
            Self::DarwinTun(_) => None,
            #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
            Self::FreeBsdTun(_) => None,
            #[cfg(target_os = "linux")]
            Self::NetworkNamespace(_) => None,
            Self::CertificateProvider { .. }
            | Self::ApiPipeDaclUnavailable
            | Self::NativeRawSocksFeatureUnavailable
            | Self::TrojanExecutionModeConflict
            | Self::ShadowsocksExecutionModeConflict
            | Self::VmessExecutionModeConflict
            | Self::WebSocketFeatureUnavailable
            | Self::WebSocketExecutionModeConflict
            | Self::HttpUpgradeFeatureUnavailable
            | Self::HttpUpgradeExecutionModeConflict
            | Self::MkcpFeatureUnavailable
            | Self::MkcpExecutionModeConflict
            | Self::QuicFeatureUnavailable
            | Self::QuicExecutionModeConflict
            | Self::AnyTlsFeatureUnavailable
            | Self::AnyTlsExecutionModeConflict
            | Self::Hysteria2FeatureUnavailable
            | Self::Hysteria2ExecutionModeConflict
            | Self::TuicFeatureUnavailable
            | Self::TuicExecutionModeConflict
            | Self::GrpcFeatureUnavailable
            | Self::GrpcExecutionModeConflict
            | Self::LegacyHttpFeatureUnavailable
            | Self::LegacyHttpExecutionModeConflict
            | Self::XhttpInboundFeatureUnavailable
            | Self::XhttpInboundExecutionModeConflict
            | Self::XhttpH3OutboundExecutionModeConflict
            | Self::NativeVlessExecutionModeConflict
            | Self::ExternalTunPacketChannelRequired
            | Self::DnsQuicFeatureUnavailable
            | Self::DnsHttp3FeatureUnavailable
            | Self::GrpcConfiguration(_)
            | Self::NativeVlessServerFeatureUnavailable
            | Self::NoInbounds
            | Self::TooManyInbounds { .. }
            | Self::EmptyInboundTag { .. }
            | Self::DuplicateInboundTag { .. }
            | Self::ConfiguredDnsOwnerRequired
            | Self::ConfiguredDnsNotEffective
            | Self::ConfiguredDnsCancellationExceedsListener
            | Self::DuplicateListenerAddress { .. } => None,
        }
    }
}

pub(crate) fn prepare_outbound_socket_budget(
    config: &CoreConfigPlan,
    platform: PlatformNetwork,
) -> PlatformNetwork {
    let platform = if platform.detour_hub().is_none() {
        platform.with_detour_hub(Some(crate::dial_detour::DetourHub::new()))
    } else {
        platform
    };
    if config.max_outbound_connections() == 0 && platform.has_outbound_socket_budget() {
        return platform;
    }
    let budgets = crate::connection_budget::current_or_new_resource_budgets(config);
    platform.with_outbound_socket_budget(Arc::clone(&budgets.outbound_sockets))
}

fn outbound_socket_budget_error(reason: &'static str) -> CorePrepareError {
    CorePrepareError::OutboundSocketBudget { path: "$.general.limits.maxOutboundConnections", reason }
}

fn prepare_socks_socket_budget(
    config: &CoreConfigPlan, platform: PlatformNetwork, execution: CoreSocksExecutionMode,
) -> Result<PlatformNetwork, CorePrepareError> {
    if config.max_outbound_connections() != 0
        && !matches!(
            execution,
            CoreSocksExecutionMode::NativeVlessRawExperimental
                | CoreSocksExecutionMode::NativeVlessRawServerExperimental
        )
        && !(execution == CoreSocksExecutionMode::Sync && config.outbounds().iter().all(|outbound| {
            matches!(
                outbound.protocol(),
                OutboundProtocolPlan::Freedom(_)
                    | OutboundProtocolPlan::Blackhole
                    | OutboundProtocolPlan::Group(_)
                    | OutboundProtocolPlan::VlessReverse(_)
            )
        }))
    {
        return Err(outbound_socket_budget_error("requires a frontend that tracks physical sockets"));
    }
    Ok(prepare_outbound_socket_budget(config, platform))
}

fn pending_network_authority() -> crate::NetworkAuthority {
    crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 0,
        accepted_sequence: 0,
        default_ipv4: None,
        paths: Vec::new(),
        resolver_view: 0,
    })
    .unwrap_or_else(|_| {
        let authority = crate::NetworkAuthority::default();
        authority.stop();
        authority
    })
}

mod builders;
mod tun_plans;
mod plan_prepare;
mod plan_raw_and_dispatch;
mod reports;
mod shared;
mod control;
mod prepared_plan;
mod instance_and_owned;
mod supervisor;

#[cfg(feature = "experimental-vless-raw-async")]
pub(crate) use weneed_tls_certs::accept_stop::AcceptStopSignal;
pub use builders::{ConfiguredCoreInstanceBuilder, CoreInstanceBuilder};
pub use control::CoreControl;
pub use instance_and_owned::CoreInstance;
pub(crate) use instance_and_owned::CoreOwned;
pub use prepared_plan::PreparedCorePlan;
pub use reports::{
    CoreCleanupFailure, CoreListenerRunReport, CoreRunReport, CoreRuntimeFailure, CoreStartError,
    CoreStartFailure, CoreStatus, CoreVlessEndpointStartFailure, CoreWaitError, DrainOutcome,
};
#[cfg(test)]
use plan_prepare::select_ws_execution;
#[cfg(all(test, feature = "experimental-vless-raw-async"))]
use plan_raw_and_dispatch::EmptyCoreDispatcherReportSource;
use plan_raw_and_dispatch::{DispatcherReportSource, PreparedCoreListener};
use shared::{CoreShared, lock_recover, wait_recover};
#[cfg(test)]
use supervisor::fail_start;
use supervisor::{
    CoreStartGate, CoreSupervisorSpawner, CoreSupervisorTask, classify_listener_cleanup,
    push_cleanup_failure,
    run_supervisor_contained,
};


#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[path = "../unit_tests/core_server_cancellation_tests.rs"]
mod server_cancellation_tests;

#[cfg(test)]
#[path = "../unit_tests/inline/core_host_lifecycle_tests.rs"]
mod lifecycle_tests;

#[cfg(test)]
#[path = "../unit_tests/inline/core_host_maintainer_trojan_default_selection.rs"]
mod maintainer_trojan_default_selection;
