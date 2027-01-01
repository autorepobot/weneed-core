// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! OS system proxy ownership (`general.systemProxy`), partial rollback, and
//! external-change preservation.

mod commands;
mod desktop;
mod handoff;
mod identity;
mod linux;
mod macos;
mod recovery;
mod registry;
mod wininet;

use crate::LogRuntime;
use std::io;
use std::sync::Arc;
use weneed_config_adapter::{NativeLogLevel, NativeSystemProxyPlan};

#[cfg(any(target_os = "linux", target_os = "freebsd"))]
use commands::SystemCommandRunner;
pub use commands::{CmdOutput, CommandRunner};
pub use desktop::DesktopKvBackend;
pub use handoff::{
    HandoffSlotKind, HandoffSlotState, SystemProxyGuard, SystemProxyHandoffGuard,
    SystemProxyHandoffHandle, enter_system_proxy_handoff,
};
#[doc(hidden)]
pub use identity::ProxyStore;
pub use linux::LinuxDesktopProxyBackend;
pub use macos::MacOsNetworkSetupBackend;
#[cfg(all(any(test, feature = "test-support"), windows))]
pub use registry::active_windows_reg_key_for_test;
pub use registry::{
    DEFAULT_WINDOWS_INTERNET_SETTINGS_KEY, WindowsRegistryProxyBackend,
    set_process_default_registry_key,
};
#[cfg(any(test, feature = "test-support"))]
pub use registry::{TestRegKeyScope, enter_test_registry_key};
#[doc(hidden)]
pub use wininet::RegistryTextKinds;
pub use wininet::{
    DEFAULT_WINDOWS_SYSTEM_PROXY_BYPASS, ManagedValues, ProxyAttr, ProxyValue, SystemProxyBackend,
    WinInetProxyState,
};

impl SystemProxyGuard {
    /// Applies OS system proxy settings using the active platform's native backend.
    ///
    /// # Errors
    /// Returns an `io::Error` if writing to the active OS proxy backend fails.
    pub fn apply_default(
        plan: &NativeSystemProxyPlan,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        #[cfg(windows)]
        {
            let backend: Arc<dyn SystemProxyBackend> =
                Arc::new(WindowsRegistryProxyBackend::for_process_default());
            Self::apply_with_backend(plan, backend, log)
        }
        #[cfg(target_os = "macos")]
        {
            Self::apply_macos(plan, log)
        }
        #[cfg(any(target_os = "linux", target_os = "freebsd"))]
        {
            Self::apply_gnome_kde_with_runner(plan, Arc::new(SystemCommandRunner), log)
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux", target_os = "freebsd")))]
        {
            let _ = plan;
            if let Some(log) = log {
                log.emit_runtime(
                    NativeLogLevel::Warn,
                    "core.systemProxy",
                    "general.systemProxy is not supported on this host OS; skipping without modifying system proxy",
                );
            }
            Ok(Self::inactive())
        }
    }

    #[cfg(any(test, target_os = "linux", target_os = "freebsd"))]
    fn apply_gnome_kde_with_runner(
        plan: &NativeSystemProxyPlan,
        runner: Arc<dyn CommandRunner>,
        log: Option<Arc<LogRuntime>>,
    ) -> io::Result<Self> {
        if let Some(backend) = LinuxDesktopProxyBackend::discover(runner) {
            return Self::apply_with_kv_backend(plan, Arc::new(backend), log);
        }
        emit_system_proxy_warning(
            log.as_deref(),
            "no active GNOME/KDE desktop session detected, skipping general.systemProxy",
        );
        Ok(Self::inactive())
    }
}

fn emit_system_proxy_warning(log: Option<&LogRuntime>, message: &str) {
    if let Some(log) = log {
        log.emit_runtime(NativeLogLevel::Warn, "core.systemProxy", message);
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/system_proxy_desktop_tests.rs"]
mod desktop_tests;

#[cfg(test)]
#[path = "unit_tests/inline/system_proxy_wininet_tests.rs"]
mod wininet_refresh_tests;
