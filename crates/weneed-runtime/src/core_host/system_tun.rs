// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The selected platform owns network mutations until startup returns.
//! From there the host owns either the running adapter or its rollback
//! receipt, never both. Only the host classifies the final run report.

use super::{CoreCleanupFailure, CoreRuntimeFailure, CoreStartFailure};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;
use weneed_tun_platform::tun_hooks::{
    SystemTunRollback, SystemTunRollbackOutcome, SystemTunStartError, SystemTunStartFailure,
};

#[cfg(target_os = "android")]
use crate::{
    android_tun_runtime::{AndroidSystemTunOwner as Owner, PreparedAndroidSystemTun as Plan},
    core_host::{
        CoreCleanupFailure::{
            AndroidTunCleanup as Incomplete, AndroidTunShutdownPanicked as Panicked,
        },
        CoreRuntimeFailure::AndroidTunExited as Exited,
        CoreStartFailure::AndroidTun as StartError,
    },
};
#[cfg(target_os = "macos")]
use crate::{
    core_host::{
        CoreCleanupFailure::{
            DarwinTunCleanup as Incomplete, DarwinTunShutdownPanicked as Panicked,
        },
        CoreRuntimeFailure::DarwinTunExited as Exited,
        CoreStartFailure::DarwinTun as StartError,
    },
    darwin_tun_runtime::{DarwinSystemTunOwner as Owner, PreparedDarwinSystemTun as Plan},
};
#[cfg(target_os = "freebsd")]
use crate::{
    core_host::{
        CoreCleanupFailure::{
            FreeBsdTunCleanup as Incomplete, FreeBsdTunShutdownPanicked as Panicked,
        },
        CoreRuntimeFailure::FreeBsdTunExited as Exited,
        CoreStartFailure::FreeBsdTun as StartError,
    },
    freebsd_tun_runtime::{FreeBsdSystemTunOwner as Owner, PreparedFreeBsdSystemTun as Plan},
};
#[cfg(target_os = "linux")]
use crate::{
    core_host::{
        CoreCleanupFailure::{LinuxTunCleanup as Incomplete, LinuxTunShutdownPanicked as Panicked},
        CoreRuntimeFailure::LinuxTunExited as Exited,
        CoreStartFailure::LinuxTun as StartError,
    },
    linux_tun_runtime::{LinuxSystemTunOwner as Owner, PreparedLinuxSystemTun as Plan},
};
#[cfg(windows)]
use crate::{
    core_host::{
        CoreCleanupFailure::{
            WindowsTunCleanup as Incomplete, WindowsTunShutdownPanicked as Panicked,
        },
        CoreRuntimeFailure::WindowsTunExited as Exited,
        CoreStartFailure::WindowsTun as StartError,
    },
    windows_wintun_runtime::{PreparedWindowsSystemTun as Plan, WindowsSystemTunOwner as Owner},
};

pub(super) type Prepared = Plan<crate::tun_runtime_bridge::RuntimeTunHostMeta>;

#[derive(Default)]
pub(super) enum Service {
    #[default]
    Vacant,
    Running(Box<Owner>),
    RolledBack(SystemTunRollback),
}

impl Service {
    pub(super) fn record_start_failure(
        &mut self,
        error: SystemTunStartFailure,
    ) -> CoreStartFailure {
        if let Some(receipt) = error.rollback {
            *self = Self::RolledBack(receipt);
        }
        match error.cause {
            SystemTunStartError::Cancelled => CoreStartFailure::Cancelled,
            SystemTunStartError::Io { kind } => StartError { kind },
        }
    }

    pub(super) fn shutdown_start(&self, host: Instant) -> Instant {
        match self {
            Self::RolledBack(receipt) => host.min(receipt.started_at),
            Self::Vacant | Self::Running(_) => host,
        }
    }

    pub(super) fn poll_failure(&self) -> Option<CoreRuntimeFailure> {
        match self {
            Self::Running(owner) if owner.is_finished() => Some(Exited),
            _ => None,
        }
    }

    pub(super) fn request_stop(&self) {
        if let Self::Running(owner) = self {
            owner.request_stop();
        }
    }

    pub(super) fn finish(&mut self) -> Option<CoreCleanupFailure> {
        match std::mem::take(self) {
            Self::Vacant => None,
            Self::Running(owner) => match catch_unwind(AssertUnwindSafe(|| owner.shutdown())) {
                Ok(Ok(())) => None,
                Ok(Err(_)) => Some(Incomplete),
                Err(_) => Some(Panicked),
            },
            Self::RolledBack(receipt) => match receipt.outcome {
                SystemTunRollbackOutcome::Complete => None,
                SystemTunRollbackOutcome::Incomplete => Some(Incomplete),
                SystemTunRollbackOutcome::Panicked => Some(Panicked),
            },
        }
    }
}

#[cfg(test)]
#[path = "../unit_tests/inline/tun_host_startup.rs"]
mod startup_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_host::CoreOwned;
    use crate::core_host::plan_raw_and_dispatch::EmptyCoreDispatcherReportSource;
    use crate::core_host::shared::CoreShared;
    use crate::core_host::supervisor::fail_start;
    use crate::{AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage};
    use std::io::ErrorKind;
    use std::sync::Arc;
    use std::time::Duration;
    use weneed_tun_platform::tun_hooks::SystemTunShutdownError;

    #[test]
    fn rollback_cannot_renew_the_host_shutdown_window() {
        let first = Instant::now();
        let later = first + Duration::from_secs(7);
        let mut service = Service::RolledBack(SystemTunRollback {
            started_at: first,
            outcome: SystemTunRollbackOutcome::Complete,
        });
        assert_eq!(service.shutdown_start(later), first);
        assert!(service.finish().is_none());
        assert_eq!(service.shutdown_start(later), later);
    }

    #[test]
    fn failed_start_publishes_rollback_once_and_fences_unconfirmed_recovery() {
        for (cancelled, kind) in [
            (false, ErrorKind::PermissionDenied),
            (true, ErrorKind::Interrupted),
        ] {
            for (fault, expected) in [
                (SystemTunRollbackOutcome::Complete, None),
                (SystemTunRollbackOutcome::Incomplete, Some(Incomplete)),
                (SystemTunRollbackOutcome::Panicked, Some(Panicked)),
            ] {
                let shared = Arc::new(CoreShared::new());
                let mut owned = CoreOwned::new(
                    Arc::new(EmptyCoreDispatcherReportSource),
                    PlatformNetwork::new(
                        Arc::new(AllowAllSocketPolicy),
                        PlatformNetworkCoverage::all(),
                    ),
                    Duration::from_secs(60),
                    Duration::from_millis(10),
                );
                let error = SystemTunStartFailure::roll_back(kind, cancelled, || match fault {
                    SystemTunRollbackOutcome::Complete => Ok(()),
                    SystemTunRollbackOutcome::Incomplete => Err(SystemTunShutdownError),
                    SystemTunRollbackOutcome::Panicked => panic!("simulated adapter panic"),
                });
                let cause = owned.system_tun.record_start_failure(error);
                let failure = fail_start(&shared, &mut owned, cause);
                let report = failure.report();
                let original = if cancelled {
                    CoreStartFailure::Cancelled
                } else {
                    StartError { kind }
                };
                assert_eq!(failure.failure(), original);
                assert_eq!(report.start_failure(), Some(original));
                assert_eq!(report.cleanup_failures(), expected.as_slice());
                assert_eq!(report.cleanup_confirmed(), expected.is_none());
                assert!(!report.is_clean());
                assert!(owned.system_tun.finish().is_none());
                assert!(Arc::ptr_eq(
                    report,
                    &shared.wait_report().expect("published report")
                ));
            }
        }
    }
}
