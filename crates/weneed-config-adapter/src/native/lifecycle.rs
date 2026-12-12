// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{integer, invalid, take_object};
use crate::ConfigError;
use crate::json::JsonObject;

pub const DEFAULT_STARTUP_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_SHUTDOWN_DRAIN_SECS: u64 = 10;
pub const DEFAULT_RELOAD_DRAIN_SECS: u64 = 30;

/// Validated `general.lifecycle` startup and graceful drain timeouts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeLifecyclePlan {
    pub startup_timeout_secs: u64,
    pub shutdown_drain_secs: u64,
    pub reload_drain_secs: u64,
}

impl Default for NativeLifecyclePlan {
    fn default() -> Self {
        Self {
            startup_timeout_secs: DEFAULT_STARTUP_TIMEOUT_SECS,
            shutdown_drain_secs: DEFAULT_SHUTDOWN_DRAIN_SECS,
            reload_drain_secs: DEFAULT_RELOAD_DRAIN_SECS,
        }
    }
}

pub(crate) fn default_user_agent() -> String {
    "curl/8.12.1".to_owned()
}

pub(super) fn parse_lifecycle(mut obj: JsonObject) -> Result<NativeLifecyclePlan, ConfigError> {
    let mut plan = NativeLifecyclePlan::default();
    if let Some(value) = obj.take_exact("startupTimeoutSecs") {
        let path = obj.field_path("startupTimeoutSecs");
        let secs = integer(&path, &value)?;
        if secs == 0 {
            return Err(invalid(&path, "startupTimeoutSecs must be positive"));
        }
        plan.startup_timeout_secs = secs;
    }
    if let Some(value) = obj.take_exact("shutdownDrainSecs") {
        let path = obj.field_path("shutdownDrainSecs");
        plan.shutdown_drain_secs = integer(&path, &value)?;
    }
    if let Some(value) = obj.take_exact("reloadDrainSecs") {
        let path = obj.field_path("reloadDrainSecs");
        plan.reload_drain_secs = integer(&path, &value)?;
    }
    let _ = take_object;
    obj.finish()?;
    Ok(plan)
}

pub(super) fn parse_user_agent(value: String, path: &str) -> Result<String, ConfigError> {
    if value.is_empty()
        || value.starts_with([' ', '\t'])
        || value.ends_with([' ', '\t'])
        || value.bytes().any(|b| b <= 0x1F || b == 0x7F)
    {
        return Err(invalid(
            path,
            "userAgent must be a non-empty HTTP header value without control characters or leading/trailing whitespace",
        ));
    }
    Ok(value)
}
