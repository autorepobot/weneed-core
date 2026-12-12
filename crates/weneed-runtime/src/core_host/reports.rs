// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "experimental-vless-raw-async")]
use super::CoreNativeRawSocksReport;
use super::{
    Arc, ConfiguredNetworkOwnerFailure, ConfiguredNetworkReport, ConfiguredNetworkSpawnError,
    CoreLifecycleState, CoreSocksExecutionMode, Duration, Error, PlatformNetworkReport,
    SocksListenerBindError, SocksListenerRunReport, SocksListenerStartError,
    SocksListenerTermination, TcpDispatchError, TcpDispatcherReport,
    fmt, io,
};

/// Terminal outcome of a bounded shutdown drain phase.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DrainOutcome {
    #[default]
    Completed,
    TimedOut,
}

impl DrainOutcome {
    #[must_use]
    pub const fn timed_out(self) -> bool {
        matches!(self, Self::TimedOut)
    }

    #[must_use]
    pub const fn from_timed_out(timed_out: bool) -> Self {
        if timed_out {
            Self::TimedOut
        } else {
            Self::Completed
        }
    }
}

/// Stable startup phase for one prepared VLESS outbound endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreVlessEndpointStartFailure {
    /// Physical endpoint resolution failed through the injected resolver.
    Resolution(TcpDispatchError),
}

/// Immutable primary category for a failed startup transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreStartFailure {
    /// Registering or initially collecting the notification source failed.
    NetworkNotifications {
        source: crate::NetworkAdmissionError,
    },
    NativeRawSocks {
        kind: io::ErrorKind,
    },
    /// The VLESS raw server inbound failed to bind or start.
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVlessServer {
        kind: io::ErrorKind,
    },
    /// Starting Windows self-built Wintun driver/network lifecycle failed.
    #[cfg(all(windows, feature = "tun-tcp"))]
    WindowsTun {
        kind: io::ErrorKind,
    },
    /// Starting Linux TUN interface/routing lifecycle failed.
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    LinuxTun {
        kind: io::ErrorKind,
    },
    /// Starting Android TUN lifecycle failed.
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    AndroidTun {
        kind: io::ErrorKind,
    },
    /// Starting Darwin utun lifecycle failed.
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    DarwinTun {
        kind: io::ErrorKind,
    },
    /// Starting FreeBSD TUN lifecycle failed.
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    FreeBsdTun {
        kind: io::ErrorKind,
    },
    /// A sticky shutdown request stopped startup before publication.
    Cancelled,
    /// Starting the configured-network owner failed before listener bind.
    ConfiguredNetwork {
        source: ConfiguredNetworkSpawnError,
    },
    /// Binding or starting one of the DNS listeners failed.
    DnsListener { kind: io::ErrorKind },
    /// The one-shot configured resolver slot was already populated.
    ConfiguredResolverInstall,
    /// Binding one exact prepared listener failed.
    ListenerBind {
        inbound_index: usize,
        source: SocksListenerBindError,
    },
    /// Starting one already-bound listener supervisor failed.
    ListenerStart {
        inbound_index: usize,
        source: SocksListenerStartError,
    },
    /// Constructing one outbound endpoint owner failed before listener bind.
    VlessEndpoint {
        outbound_index: usize,
        failure: CoreVlessEndpointStartFailure,
    },
    /// The single Core supervisor thread could not be created.
    SupervisorThread {
        kind: io::ErrorKind,
    },
    /// Remote or local auto-reload rule-set cold start failed.
    RuleSets {
        source: crate::RuleSetStartupError,
    },
    /// Starting certificate providers or binding standalone ACME challenge listeners failed.
    CertificateProvider,
    /// Live resource auto-reload worker failed to start.
    ResourceReload {
        source: crate::RawTlsConfigError,
    },
    /// Opening `general.state` persistence directory/lock failed during startup.
    StateStore {
        source: crate::ConfiguredNetworkSpawnError,
    },
    /// Background outbound group health-check thread failed to start.
    HealthCheck {
        kind: io::ErrorKind,
    },
    /// Background SNTP time-sync thread failed to start.
    NtpSync {
        kind: io::ErrorKind,
    },
    /// Opening or activating `general.log` file sinks failed during startup.
    Log {
        kind: io::ErrorKind,
    },
    /// Binding or starting a `general.api` management listener failed during startup.
    Api {
        source: crate::api_runtime::ApiStartError,
    },
    /// Applying `general.systemProxy` settings via the OS backend failed during startup.
    SystemProxy {
        kind: io::ErrorKind,
    },
    /// Core startup exceeded the configured `general.lifecycle.startupTimeoutSecs` budget.
    StartupTimeout {
        timeout: Duration,
    },
}

impl fmt::Display for CoreStartFailure {
    #[allow(
        clippy::too_many_lines,
        reason = "exhaustive public startup failure diagnostics stay in one match"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetworkNotifications { source } => {
                write!(
                    formatter,
                    "Core network notification startup failed: {source}"
                )
            }
            Self::NativeRawSocks { kind } => {
                write!(formatter, "Core native raw SOCKS startup failed: {kind:?}")
            }
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVlessServer { kind } => write!(
                formatter,
                "Core native VLESS server startup failed: {kind:?}"
            ),
            #[cfg(all(windows, feature = "tun-tcp"))]
            Self::WindowsTun { kind } => {
                write!(formatter, "Core Windows TUN startup failed: {kind:?}")
            }
            #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
            Self::LinuxTun { kind } => {
                write!(formatter, "Core Linux TUN startup failed: {kind:?}")
            }
            #[cfg(all(target_os = "android", feature = "tun-tcp"))]
            Self::AndroidTun { kind } => {
                write!(formatter, "Core Android TUN startup failed: {kind:?}")
            }
            #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
            Self::DarwinTun { kind } => {
                write!(formatter, "Core Darwin TUN startup failed: {kind:?}")
            }
            #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
            Self::FreeBsdTun { kind } => {
                write!(formatter, "Core FreeBSD TUN startup failed: {kind:?}")
            }
            Self::Cancelled => formatter.write_str("Core startup was cancelled"),
            Self::ConfiguredNetwork { source } => {
                write!(formatter, "Core configured-network startup failed ({source})")
            }
            Self::DnsListener { kind } => write!(formatter, "Core DNS listener startup failed: {kind:?}"),
            Self::ConfiguredResolverInstall => {
                formatter.write_str("Core configured resolver installation failed")
            }
            Self::ListenerBind { inbound_index, .. } => {
                write!(formatter, "Core listener {inbound_index} bind failed")
            }
            Self::ListenerStart { inbound_index, .. } => {
                write!(formatter, "Core listener {inbound_index} start failed")
            }
            Self::VlessEndpoint {
                outbound_index,
                failure,
            } => write!(
                formatter,
                "Core VLESS endpoint {outbound_index} startup failed: {failure:?}"
            ),
            Self::SupervisorThread { kind } => {
                write!(
                    formatter,
                    "Core supervisor thread creation failed: {kind:?}"
                )
            }
            Self::RuleSets { source } => {
                write!(formatter, "Core rule-set startup failed ({source})")
            }
            Self::CertificateProvider => {
                formatter.write_str("Core certificate provider startup failed")
            }
            Self::ResourceReload { source } => {
                write!(formatter, "Core live resource reload startup failed: {source}")
            }
            Self::StateStore { source } => {
                write!(formatter, "Core state store startup failed ({source})")
            }
            Self::HealthCheck { kind } => {
                write!(
                    formatter,
                    "Core outbound health check worker failed: {kind:?}"
                )
            }
            Self::NtpSync { kind } => {
                write!(formatter, "Core NTP sync worker failed: {kind:?}")
            }
            Self::Log { kind } => {
                write!(formatter, "Core log activation failed: {kind:?}")
            }
            Self::Api { source } => {
                write!(formatter, "Core management API startup failed: {source}")
            }
            Self::SystemProxy { kind } => {
                write!(formatter, "Core systemProxy startup failed: {kind:?}")
            }
            Self::StartupTimeout { timeout } => {
                write!(formatter, "Core startup timed out after {timeout:?}")
            }
        }
    }
}

impl Error for CoreStartFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::NetworkNotifications { source } => Some(source),
            Self::ConfiguredNetwork { source } => Some(source),
            Self::RuleSets { source } => Some(source),
            Self::ResourceReload { source } => Some(source),
            Self::StateStore { source } => Some(source),
            Self::Api { source } => Some(source),
            Self::ListenerBind { source, .. } => Some(source),
            Self::ListenerStart { source, .. } => Some(source),
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::NativeVlessServer { .. } => None,
            #[cfg(all(windows, feature = "tun-tcp"))]
            Self::WindowsTun { .. } => None,
            #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
            Self::LinuxTun { .. } => None,
            #[cfg(all(target_os = "android", feature = "tun-tcp"))]
            Self::AndroidTun { .. } => None,
            #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
            Self::DarwinTun { .. } => None,
            #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
            Self::FreeBsdTun { .. } => None,
            Self::HealthCheck { .. }
            | Self::NtpSync { .. }
            | Self::Log { .. }
            | Self::SystemProxy { .. }
            | Self::StartupTimeout { .. } => None,
            Self::NativeRawSocks { .. }
            | Self::DnsListener { .. }
            | Self::Cancelled
            | Self::ConfiguredResolverInstall
            | Self::VlessEndpoint { .. }
            | Self::CertificateProvider
            | Self::SupervisorThread { .. } => None,
        }
    }
}

/// First post-publication terminal owner failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreRuntimeFailure {
    NativeRawSocksExited,
    /// The VLESS raw server inbound exited before authoritative Core shutdown.
    #[cfg(feature = "experimental-vless-raw-async")]
    NativeVlessServerExited,
    /// The Windows self-built Wintun owner exited before authoritative Core shutdown.
    #[cfg(all(windows, feature = "tun-tcp"))]
    WindowsTunExited,
    /// The Linux TUN owner exited before authoritative Core shutdown.
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    LinuxTunExited,
    /// The Android TUN owner exited before authoritative Core shutdown.
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    AndroidTunExited,
    /// The Darwin utun owner exited before authoritative Core shutdown.
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    DarwinTunExited,
    /// The FreeBSD TUN owner exited before authoritative Core shutdown.
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    FreeBsdTunExited,
    /// One listener accept owner exited before Core shutdown was requested.
    ListenerExited {
        inbound_index: usize,
    },
    /// The DNS socket owner exited before Core shutdown was requested.
    DnsListenerExited,
    /// The Core supervisor itself panicked; its ownership guard still cleaned.
    SupervisorPanicked,
}

/// Stable cleanup failure retained without lower free-form diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreCleanupFailure {
    /// The DNS listener owner returned a fatal I/O or task error.
    DnsListener { kind: io::ErrorKind },
    /// The notification worker panicked or an OS registration remains active.
    NetworkNotifications {
        worker_panicked: bool,
        pending_registrations: usize,
    },
    NativeRawSocksCleanup,
    NativeRawSocksShutdownPanicked,
    /// VLESS raw server serve failed fatally or its cleanup invariant failed.
    NativeVlessServerCleanup,
    /// VLESS raw server shutdown panicked under its retained cleanup authority.
    NativeVlessServerShutdownPanicked,
    /// Windows Wintun teardown or OS network recovery left residual state.
    #[cfg(all(windows, feature = "tun-tcp"))]
    WindowsTunCleanup,
    /// Windows Wintun shutdown panicked while unwinding network recovery.
    #[cfg(all(windows, feature = "tun-tcp"))]
    WindowsTunShutdownPanicked,
    /// Linux TUN teardown or OS network recovery left residual state.
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    LinuxTunCleanup,
    /// Linux TUN shutdown panicked while unwinding network recovery.
    #[cfg(all(target_os = "linux", feature = "tun-tcp"))]
    LinuxTunShutdownPanicked,
    /// Android TUN teardown left residual state.
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    AndroidTunCleanup,
    /// Android TUN shutdown panicked while unwinding.
    #[cfg(all(target_os = "android", feature = "tun-tcp"))]
    AndroidTunShutdownPanicked,
    /// Darwin TUN teardown or OS network recovery left residual state.
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    DarwinTunCleanup,
    /// Darwin TUN shutdown panicked while unwinding network recovery.
    #[cfg(all(target_os = "macos", feature = "tun-tcp"))]
    DarwinTunShutdownPanicked,
    /// FreeBSD TUN teardown or OS network recovery left residual state.
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    FreeBsdTunCleanup,
    /// FreeBSD TUN shutdown panicked while unwinding network recovery.
    #[cfg(all(target_os = "freebsd", feature = "tun-tcp"))]
    FreeBsdTunShutdownPanicked,
    /// A listener terminated for a reason other than Core cancellation.
    ListenerTermination {
        inbound_index: usize,
        termination: SocksListenerTermination,
    },
    /// A listener reported that its local shutdown bound was exceeded.
    ListenerShutdownBoundExceeded {
        inbound_index: usize,
    },
    /// One or more connection workers panicked but were still joined.
    ListenerWorkerPanics {
        inbound_index: usize,
        count: usize,
    },
    /// Consuming one listener owner panicked; Drop still cancelled and joined it.
    ListenerShutdownPanicked {
        inbound_index: usize,
    },
    /// The configured-network owner did not join normally.
    DnsQuicDrain,
    ConfiguredNetworkOwner {
        failure: ConfiguredNetworkOwnerFailure,
    },
    /// An unexpected Core-supervisor panic crossed its cleanup guard.
    SupervisorPanicked,
}

/// One indexed listener's joined terminal accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreListenerRunReport {
    pub(super) inbound_index: usize,
    pub(super) report: SocksListenerRunReport,
}

impl CoreListenerRunReport {
    /// Return the original configuration index.
    #[must_use]
    pub const fn inbound_index(self) -> usize {
        self.inbound_index
    }

    /// Return the complete redacted listener report.
    #[must_use]
    pub const fn report(self) -> SocksListenerRunReport {
        self.report
    }
}

/// Immutable cached terminal report returned to every Core waiter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoreRunReport {
    pub(super) socks_execution_mode: CoreSocksExecutionMode,
    pub(super) terminal_state: CoreLifecycleState,
    pub(super) start_failure: Option<CoreStartFailure>,
    pub(super) runtime_failure: Option<CoreRuntimeFailure>,
    pub(super) cleanup_failures: Box<[CoreCleanupFailure]>,
    pub(super) cleanup_failures_truncated: bool,
    pub(super) listeners: Box<[CoreListenerRunReport]>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_raw_socks: Option<CoreNativeRawSocksReport>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) native_vless_server: Option<crate::VlessServerCoreReport>,
    pub(super) configured_network: Option<ConfiguredNetworkReport>,
    pub(super) dispatcher: TcpDispatcherReport,
    pub(super) platform: PlatformNetworkReport,
    pub(super) shutdown_duration: Duration,
    pub(super) shutdown_bound_exceeded: bool,
}

impl CoreRunReport {

    /// Return the explicit mode used by this Core generation.
    #[must_use]
    pub const fn socks_execution_mode(&self) -> CoreSocksExecutionMode {
        self.socks_execution_mode
    }
    /// Return the immutable terminal lifecycle phase.
    #[must_use]
    pub const fn terminal_state(&self) -> CoreLifecycleState {
        self.terminal_state
    }

    /// Return the startup primary failure, when startup rolled back.
    #[must_use]
    pub const fn start_failure(&self) -> Option<CoreStartFailure> {
        self.start_failure
    }

    /// Return the first post-publication owner failure, if any.
    #[must_use]
    pub const fn runtime_failure(&self) -> Option<CoreRuntimeFailure> {
        self.runtime_failure
    }

    /// Return bounded cleanup failures in observation order.
    #[must_use]
    pub fn cleanup_failures(&self) -> &[CoreCleanupFailure] {
        &self.cleanup_failures
    }

    /// Return whether additional cleanup failures exceeded the fixed report cap.
    #[must_use]
    pub const fn cleanup_failures_truncated(&self) -> bool {
        self.cleanup_failures_truncated
    }

    /// Return joined listener reports in configuration order.
    #[must_use]
    pub fn listeners(&self) -> &[CoreListenerRunReport] {
        &self.listeners
    }

    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub const fn native_raw_socks(&self) -> Option<&CoreNativeRawSocksReport> {
        self.native_raw_socks.as_ref()
    }
    /// Return the terminal VLESS raw server inbound report, when the Core ran
    /// the explicit server engine.
    #[must_use]
    #[cfg(feature = "experimental-vless-raw-async")]
    pub const fn native_vless_server(&self) -> Option<&crate::VlessServerCoreReport> {
        self.native_vless_server.as_ref()
    }

    /// Return the joined configured-network report when this Core owned one.
    #[must_use]
    pub const fn configured_network(&self) -> Option<&ConfiguredNetworkReport> {
        self.configured_network.as_ref()
    }

    /// Return the final immutable dispatcher counter snapshot.
    #[must_use]
    pub const fn dispatcher(&self) -> TcpDispatcherReport {
        self.dispatcher
    }

    /// Return the final instance-local platform counter snapshot.
    #[must_use]
    pub const fn platform(&self) -> PlatformNetworkReport {
        self.platform
    }

    /// Return elapsed time from the first authoritative stop/rollback instant.
    #[must_use]
    pub const fn shutdown_duration(&self) -> Duration {
        self.shutdown_duration
    }

    /// Return whether the Core-wide shutdown observation exceeded its bound.
    #[must_use]
    pub const fn shutdown_bound_exceeded(&self) -> bool {
        self.shutdown_bound_exceeded
    }

    /// Return whether no primary/runtime/cleanup failure was observed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.start_failure.is_none()
            && self.runtime_failure.is_none()
            && self.cleanup_failures.is_empty()
            && !self.cleanup_failures_truncated
            && !self.shutdown_bound_exceeded
    }
}

/// Lock-bounded public status snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreStatus {
    pub(super) socks_execution_mode: CoreSocksExecutionMode,
    pub(super) state: CoreLifecycleState,
    pub(super) shutdown_requested: bool,
    pub(super) terminal_report_available: bool,
}

impl CoreStatus {
    /// Return the selected execution mode; runtime failures never change it.
    #[must_use]
    pub const fn socks_execution_mode(self) -> CoreSocksExecutionMode {
        self.socks_execution_mode
    }
    /// Return the current lifecycle phase.
    #[must_use]
    pub const fn state(self) -> CoreLifecycleState {
        self.state
    }

    /// Return whether the sticky shutdown bit has been set.
    #[must_use]
    pub const fn shutdown_requested(self) -> bool {
        self.shutdown_requested
    }

    /// Return whether the immutable terminal report has been published.
    #[must_use]
    pub const fn terminal_report_available(self) -> bool {
        self.terminal_report_available
    }
}

/// Waiting failed before a complete joined terminal result was available.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreWaitError {
    /// A prepared plan was dropped without using its one start attempt.
    OwnerDroppedBeforeStart,
    /// The Core supervisor thread panicked outside its containment boundary.
    SupervisorJoinPanicked,
}

impl fmt::Display for CoreWaitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::OwnerDroppedBeforeStart => "prepared Core was dropped before startup",
            Self::SupervisorJoinPanicked => "Core supervisor join observed a panic",
        })
    }
}

impl Error for CoreWaitError {}

/// Failed one-shot startup with the same cached report visible to controls.
#[derive(Clone)]
pub struct CoreStartError {
    pub(super) failure: CoreStartFailure,
    pub(super) report: Arc<CoreRunReport>,
}

impl CoreStartError {
    /// Return the immutable startup primary category.
    #[must_use]
    pub const fn failure(&self) -> CoreStartFailure {
        self.failure
    }

    /// Borrow the cached rollback report.
    #[must_use]
    pub fn report(&self) -> &Arc<CoreRunReport> {
        &self.report
    }
}

impl fmt::Debug for CoreStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoreStartError")
            .field("failure", &self.failure())
            .field("cleanup_failures", &self.report.cleanup_failures.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for CoreStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.failure().fmt(formatter)
    }
}

impl Error for CoreStartError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.failure)
    }
}
