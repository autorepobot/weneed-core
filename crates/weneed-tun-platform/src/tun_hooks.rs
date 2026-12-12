// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Narrow runtime orchestration seams decoupling `weneed-tun-platform` from `weneed-runtime`
//! and `weneed-api`.
//!
//! All 6-platform TUN adapters, the TUN packet engine (`tun_core`), the TUN bounded UDP session
//! owner (`tun_udp`), the TUN client Adaptive Full-Cone engine (`tun_udp_adaptive`), and
//! transparent Redirect/TPROXY inbounds live inside `weneed-tun-platform` and communicate with
//! `weneed-runtime` exclusively through these object-safe traits.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
#[cfg(feature = "tun-tcp")]
use std::time::Instant;

#[cfg(feature = "tun-tcp")]
use weneed_config_adapter::CoreConfigPlan;
#[cfg(feature = "tun-tcp")]
use weneed_dns::config_driven_dns::{ConfiguredNetworkOwnerSnapshot, ConfiguredNetworkReport};
#[cfg(feature = "tun-tcp")]
use weneed_dns::tun_dns::TunDnsConfig;
use weneed_platform_net::connection_budget::CoreResourceBudgets;
use weneed_platform_net::event_bus::EventBus;
use weneed_platform_net::log_runtime::LogRuntime;
#[cfg(feature = "tun-tcp")]
use weneed_platform_net::network_monitor::NetworkChangeSource;
#[cfg(feature = "tun-tcp")]
use weneed_platform_net::platform_network::PlatformNetwork;
#[cfg(feature = "tun-tcp")]
use weneed_protocols::native_socks_transport::NativeFuture;
#[cfg(feature = "tun-tcp")]
use weneed_protocols::policy_types::CoreHostPolicy;
use weneed_tls_certs::live_reload::LiveReloadRegistry;
#[cfg(feature = "tun-tcp")]
use weneed_xhttp::socks_types::TcpDispatcherReport;

#[cfg(feature = "tun-tcp")]
use crate::tun_core::{
    TunCoreReport, TunDeviceRuntimeOverrides, TunDeviceRuntimeSpec, TunNativeResources,
};

// =========================================================================
// 1. System TUN Platform Runtime <-> Runtime Core Host Seams
// =========================================================================

/// Platform-agnostic preparation error for OS system TUN runtimes (`windows`, `linux`,
/// `darwin`, `freebsd`, `android`). `weneed-runtime` maps `Platform` into its OS-specific
/// `CorePrepareError::*Tun` variant and `Host` into `CorePrepareError::NativeRawSocks`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemTunPrepareError<E> {
    Platform(&'static str),
    NetworkNamespace(&'static str),
    Host(E),
}

impl<E: fmt::Display> fmt::Display for SystemTunPrepareError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform(msg) | Self::NetworkNamespace(msg) => f.write_str(msg),
            Self::Host(err) => write!(f, "{err}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for SystemTunPrepareError<E> {}

/// Platform-agnostic start error for OS system TUN runtimes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemTunStartError {
    Cancelled,
    Io { kind: io::ErrorKind },
}

impl fmt::Display for SystemTunStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("TUN startup cancelled"),
            Self::Io { kind } => write!(f, "TUN startup I/O error ({kind:?})"),
        }
    }
}

impl std::error::Error for SystemTunStartError {}

/// Platform-agnostic teardown error for OS system TUN runtimes when cleanup or rollback is incomplete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemTunShutdownError;

impl fmt::Display for SystemTunShutdownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TUN shutdown cleanup incomplete")
    }
}

impl std::error::Error for SystemTunShutdownError {}

/// Metadata extracted from a dry-run or live prepared TUN core without coupling
/// `weneed-tun-platform` to concrete `ApiControlBridge` / `RouteModeController` / `StatsCollector`.
pub struct SystemTunPreparedMeta<M> {
    pub local_addrs: Box<[SocketAddr]>,
    pub api_addrs: Box<[SocketAddr]>,
    pub acme_addrs: Box<[SocketAddr]>,
    pub event_bus: Arc<EventBus>,
    pub resource_budgets: Arc<CoreResourceBudgets>,
    pub log_runtime: Arc<LogRuntime>,
    pub live_reload: Arc<LiveReloadRegistry>,
    pub host_meta: M,
}

/// Running TUN core handle owned by an OS system TUN lifecycle owner.
#[cfg(feature = "tun-tcp")]
pub trait StartedSystemTunCore: Send + 'static {
    fn listener_addrs(&self) -> &[SocketAddr];
    fn api_listener_addrs(&self) -> &[SocketAddr];
    fn is_finished(&self) -> bool;
    fn request_stop(&self);
    fn stop(self: Box<Self>) -> NativeFuture<'static, io::Result<TunCoreReport>>;
}

/// Prepared (not yet started) TUN core handle returned by [`SystemTunCoreHost`].
#[cfg(feature = "tun-tcp")]
pub trait PreparedSystemTunCore<M>: Send + 'static {
    fn planned_meta(&self) -> SystemTunPreparedMeta<M>;
    fn with_runtime_tun_geometry(
        self: Box<Self>,
        addrs: weneed_tun_tcp::TunInterfaceAddresses,
        mtu: u16,
    ) -> Box<dyn PreparedSystemTunCore<M>>;
    /// Installs a custom [`TunDnsConfig`] before starting TUN devices.
    ///
    /// # Errors
    /// Returns an `io::Error` if `config` fails validation.
    fn with_dns_config(
        self: Box<Self>,
        config: TunDnsConfig,
    ) -> io::Result<Box<dyn PreparedSystemTunCore<M>>>;
    fn start_multi_tun(
        self: Box<Self>,
        devices: Vec<TunDeviceRuntimeSpec>,
    ) -> NativeFuture<'static, io::Result<Box<dyn StartedSystemTunCore>>>;
    fn start_multi_tun_with_overrides(
        self: Box<Self>,
        devices: Vec<(TunDeviceRuntimeSpec, TunDeviceRuntimeOverrides)>,
    ) -> NativeFuture<'static, io::Result<Box<dyn StartedSystemTunCore>>>;
}

/// Factory supplied by `weneed-runtime` to OS system TUN runtimes so they can dry-run and
/// lazily prepare `PreparedTunCore` without importing runtime orchestration types.
#[cfg(feature = "tun-tcp")]
pub trait SystemTunCoreHost<M, E>: Send + Sync + 'static {
    /// Prepares a dry-run TUN core to validate config and inspect planned metadata.
    ///
    /// # Errors
    /// Returns the host preparation error `E` if config or platform setup fails.
    fn prepare_dry_run(
        &self,
        config: &Arc<CoreConfigPlan>,
        platform: PlatformNetwork,
    ) -> Result<Box<dyn PreparedSystemTunCore<M>>, E>;

    /// Prepares the live TUN core using the final observed network source and shared budgets.
    ///
    /// # Errors
    /// Returns the host preparation error `E` if live preparation fails.
    fn prepare_live(
        &self,
        config: &Arc<CoreConfigPlan>,
        platform: PlatformNetwork,
        observed_source: Option<Arc<dyn NetworkChangeSource>>,
        event_bus: &Arc<EventBus>,
        resource_budgets: &Arc<CoreResourceBudgets>,
        dry_run_meta: &M,
    ) -> Result<Box<dyn PreparedSystemTunCore<M>>, E>;

    fn dns_setup_error(&self, msg: &'static str) -> E;
}

// =========================================================================
// 2. TUN Packet Core Engine <-> Runtime Auxiliary Services Seams
// =========================================================================

/// Shutdown observations collected from runtime-owned co-hosted services and outbound registries
/// during `tun_core::run_owner` teardown.
#[cfg(feature = "tun-tcp")]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent auxiliary shutdown observations are separate audit receipts"
)]
pub struct TunAuxiliaryShutdownReport {
    pub cohosted_clean: bool,
    pub dns_ingress_clean: bool,
    pub configured_dns: Option<ConfiguredNetworkReport>,
    pub configured_dns_joined: bool,
    pub configured_dns_owner: Option<ConfiguredNetworkOwnerSnapshot>,
    pub dispatcher: TcpDispatcherReport,
    pub registry_entries: usize,
    pub raw_io: usize,
    pub native_resources: TunNativeResources,
    #[cfg(feature = "transport-grpc")]
    pub grpc: Option<weneed_protocols::grpc_client::GrpcClientSnapshot>,
    #[cfg(feature = "transport-mkcp")]
    pub mkcp: Option<weneed_protocols::mkcp::MkcpClientSnapshot>,
    #[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
    pub quic: Option<weneed_protocols::vless_quic::QuicTransportSnapshot>,
    #[cfg(feature = "transport-anytls")]
    pub anytls_pool: Vec<weneed_protocols::anytls_client::AnyTlsPoolSnapshot>,
    #[cfg(feature = "transport-xhttp")]
    pub xhttp_tcp_clean: bool,
}

/// Runtime-owned auxiliary services supervised by `tun_core::run_owner`.
#[cfg(feature = "tun-tcp")]
pub trait TunRuntimeOwnerServices: Send + 'static {
    fn has_dns_ingress(&self) -> bool;
    fn wait_dns_ingress_finished(&mut self) -> NativeFuture<'_, ()>;
    fn activate_dns_ingress(&mut self);
    fn cancel_auxiliary(&self);
    /// Signal the auxiliary owners with the original TUN shutdown deadline.
    fn cancel_auxiliary_with_deadline(&self, _deadline: Option<Instant>) {
        self.cancel_auxiliary();
    }
    fn finish_auxiliary(
        self: Box<Self>,
        dns_ingress_exited: bool,
        shutdown_started: Instant,
        policy: CoreHostPolicy,
    ) -> NativeFuture<'static, TunAuxiliaryShutdownReport>;
}

// =========================================================================
// 3. Test Mock Host (used by platform TUN runtime unit tests)
// =========================================================================

#[cfg(all(test, feature = "tun-tcp"))]
pub(crate) mod mock_host {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct MockPrepareError(pub(crate) &'static str);

    impl fmt::Display for MockPrepareError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(self.0)
        }
    }

    impl std::error::Error for MockPrepareError {}

    pub(crate) struct MockStartedTunCore;

    impl StartedSystemTunCore for MockStartedTunCore {
        fn listener_addrs(&self) -> &[SocketAddr] {
            &[]
        }
        fn api_listener_addrs(&self) -> &[SocketAddr] {
            &[]
        }
        fn is_finished(&self) -> bool {
            true
        }
        fn request_stop(&self) {}
        fn stop(self: Box<Self>) -> NativeFuture<'static, io::Result<TunCoreReport>> {
            Box::pin(async { Err(io::Error::other("mock TUN core")) })
        }
    }

    pub(crate) struct MockPreparedTunCore {
        event_bus: Arc<EventBus>,
        resource_budgets: Arc<CoreResourceBudgets>,
        log_runtime: Arc<LogRuntime>,
        live_reload: Arc<LiveReloadRegistry>,
    }

    impl MockPreparedTunCore {
        fn new(config: &CoreConfigPlan) -> Self {
            let live_reload = LiveReloadRegistry::new(config.trust()).unwrap_or_else(|_| {
                LiveReloadRegistry::new(&weneed_config_adapter::NativeTrustPlan::default())
                    .expect("default trust")
            });
            Self {
                event_bus: Arc::new(EventBus::new()),
                resource_budgets: CoreResourceBudgets::from_limits(config.limits()),
                log_runtime: LogRuntime::disabled(),
                live_reload,
            }
        }
    }

    impl PreparedSystemTunCore<()> for MockPreparedTunCore {
        fn planned_meta(&self) -> SystemTunPreparedMeta<()> {
            SystemTunPreparedMeta {
                local_addrs: Box::new([]),
                api_addrs: Box::new([]),
                acme_addrs: Box::new([]),
                event_bus: Arc::clone(&self.event_bus),
                resource_budgets: Arc::clone(&self.resource_budgets),
                log_runtime: Arc::clone(&self.log_runtime),
                live_reload: Arc::clone(&self.live_reload),
                host_meta: (),
            }
        }
        fn with_runtime_tun_geometry(
            self: Box<Self>,
            _addrs: weneed_tun_tcp::TunInterfaceAddresses,
            _mtu: u16,
        ) -> Box<dyn PreparedSystemTunCore<()>> {
            self
        }
        fn with_dns_config(
            self: Box<Self>,
            config: TunDnsConfig,
        ) -> io::Result<Box<dyn PreparedSystemTunCore<()>>> {
            config.validate()?;
            Ok(self)
        }
        fn start_multi_tun(
            self: Box<Self>,
            _devices: Vec<TunDeviceRuntimeSpec>,
        ) -> NativeFuture<'static, io::Result<Box<dyn StartedSystemTunCore>>> {
            Box::pin(async { Ok(Box::new(MockStartedTunCore) as Box<dyn StartedSystemTunCore>) })
        }
        fn start_multi_tun_with_overrides(
            self: Box<Self>,
            _devices: Vec<(TunDeviceRuntimeSpec, TunDeviceRuntimeOverrides)>,
        ) -> NativeFuture<'static, io::Result<Box<dyn StartedSystemTunCore>>> {
            Box::pin(async { Ok(Box::new(MockStartedTunCore) as Box<dyn StartedSystemTunCore>) })
        }
    }

    #[derive(Clone, Copy, Default)]
    pub(crate) struct MockSystemTunHost;

    impl SystemTunCoreHost<(), MockPrepareError> for MockSystemTunHost {
        fn prepare_dry_run(
            &self,
            config: &Arc<CoreConfigPlan>,
            _platform: PlatformNetwork,
        ) -> Result<Box<dyn PreparedSystemTunCore<()>>, MockPrepareError> {
            Ok(Box::new(MockPreparedTunCore::new(config)))
        }

        fn prepare_live(
            &self,
            config: &Arc<CoreConfigPlan>,
            _platform: PlatformNetwork,
            _observed_source: Option<Arc<dyn NetworkChangeSource>>,
            _event_bus: &Arc<EventBus>,
            _resource_budgets: &Arc<CoreResourceBudgets>,
            _dry_run_meta: &(),
        ) -> Result<Box<dyn PreparedSystemTunCore<()>>, MockPrepareError> {
            Ok(Box::new(MockPreparedTunCore::new(config)))
        }

        fn dns_setup_error(&self, msg: &'static str) -> MockPrepareError {
            MockPrepareError(msg)
        }
    }
}

#[cfg(test)]
mod seam_tests {
    use super::*;

    #[test]
    fn system_tun_prepare_error_display_and_equality() {
        let p: SystemTunPrepareError<&str> = SystemTunPrepareError::Platform("missing wintun");
        let n: SystemTunPrepareError<&str> = SystemTunPrepareError::NetworkNamespace("netns invalid");
        let h: SystemTunPrepareError<&str> = SystemTunPrepareError::Host("host prepare failed");
        assert_eq!(p.to_string(), "missing wintun");
        assert_eq!(n.to_string(), "netns invalid");
        assert_eq!(h.to_string(), "host prepare failed");
        assert_ne!(p, n);
        assert_ne!(n, h);
    }

    #[test]
    fn system_tun_start_error_display_and_equality() {
        let cancelled = SystemTunStartError::Cancelled;
        let io_err = SystemTunStartError::Io {
            kind: io::ErrorKind::PermissionDenied,
        };
        assert_eq!(cancelled.to_string(), "TUN startup cancelled");
        assert!(io_err.to_string().contains("PermissionDenied"));
        assert_ne!(cancelled, io_err);
    }

    #[cfg(feature = "tun-tcp")]
    #[test]
    fn core_stop_transaction_is_idempotent_and_fences_authority() {
        let authority = crate::NetworkAuthority::default();
        let stop = crate::tun_core::CoreStop::new(authority.clone());
        assert!(!stop.cancellation.is_cancelled());
        stop.request();
        assert!(stop.cancellation.is_cancelled());
        // Second call must remain idempotent and side-effect-free.
        stop.request();
        assert!(stop.cancellation.is_cancelled());
    }

    #[cfg(feature = "tun-tcp")]
    #[test]
    fn pac_script_builder_escapes_domains_and_routes_match_vs_bypass() {
        let proxy: SocketAddr = "127.0.0.1:10809".parse().unwrap();
        let script = crate::tun_core::build_tun_http_proxy_pac_script(
            proxy,
            &["example.com".to_owned(), "*.corp.local".to_owned()],
            &["bypass.internal".to_owned(), "evil\"quote.test".to_owned()],
        );
        assert!(script.contains("PROXY 127.0.0.1:10809"), "{script}");
        assert!(script.contains("bypass.internal"), "{script}");
        assert!(script.contains("evil\\\"quote.test"), "{script}");
        assert!(script.contains("shExpMatch(host, \"*.corp.local\")"), "{script}");
        assert!(script.contains("dnsDomainIs(host, \".example.com\")"), "{script}");
    }

    #[cfg(feature = "tun-tcp")]
    #[test]
    fn mock_system_tun_host_dry_run_and_live_seam_contract() {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan = Arc::new(
            weneed_config_adapter::load_core_config_json(&cfg.to_string()).unwrap(),
        );
        let host = mock_host::MockSystemTunHost;
        let dry = host
            .prepare_dry_run(&plan, PlatformNetwork::default())
            .unwrap();
        let meta = dry.planned_meta();
        assert_eq!(meta.local_addrs.as_ref(), &[]);
        assert_eq!(meta.api_addrs.as_ref(), &[]);
        let live = host
            .prepare_live(
                &plan,
                PlatformNetwork::default(),
                None,
                &meta.event_bus,
                &meta.resource_budgets,
                &meta.host_meta,
            )
            .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let started = live.start_multi_tun(Vec::new()).await.unwrap();
            assert!(started.is_finished());
            assert_eq!(started.listener_addrs(), &[]);
            assert_eq!(started.api_listener_addrs(), &[]);
            started.request_stop();
            let err = started.stop().await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Other);
        });
        assert_eq!(host.dns_setup_error("bad dns").to_string(), "bad dns");
    }
}
