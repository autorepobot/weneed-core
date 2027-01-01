// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A started candidate can still lose state promotion. Only the owner that
//! commits the generation may publish its logging policy and diagnostics.

use super::CoreInstance;
use weneed_config_adapter::NativeLogLevel;

pub(crate) struct StagedCore {
    pub(crate) instance: CoreInstance,
    pub(super) echo_limits: Option<Box<crate::connection_budget::icmp::IcmpLimits>>,
    pub(super) quic_diagnostics: Vec<(NativeLogLevel, String)>,
    pub(super) nowhere_diagnostics: Vec<(NativeLogLevel, String)>,
}

impl StagedCore {
    pub(crate) fn commit_generation(self) -> CoreInstance {
        let shared = &self.instance.shared;
        // Failed preparation, startup and state promotion must not change the
        // live instance. Publish all scopes together while retaining old owners.
        if let Some(limits) = self.echo_limits {
            shared.resource_budgets.icmp_budget().replace_limits(*limits);
        }
        if let Some(log) = shared.log_runtime() {
            log.commit_activated();
            crate::log_runtime::set_active_log_runtime(&log);
            #[cfg(feature = "quic")]
            shared.resource_budgets.quic_memory.set_logger(&log);
            for (level, message) in self.quic_diagnostics {
                log.emit_runtime(level, "quic.memory", &message);
            }
            for (level, message) in self.nowhere_diagnostics {
                log.emit_runtime(level, "nowhere", &message);
            }
        }
        if let Some(registry) = shared.live_reload() {
            registry.activate_certificate_publication();
        }
        self.instance
    }
}
