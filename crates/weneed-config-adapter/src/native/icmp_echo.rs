// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Checked concurrency limits for routed ICMP echoes, independent of receive queues.
use super::{ConfigError, JsonObject, integer, invalid};

const FIELD: &str = "maxIcmpEchoTasks";

/// A positive, bounded number of in-flight echo tasks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IcmpEchoLimit(u32);

impl IcmpEchoLimit {
    /// Default shared Core capacity.
    pub const INSTANCE: Self = Self(256);
    /// Default capacity for one `WireGuard` endpoint.
    pub const ENDPOINT: Self = Self(128);
    /// Upper bound for each configured scope. No storage is reserved up front.
    pub const MAX: u32 = 1024;

    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        if value > 0 && value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    pub(super) fn required(object: &mut JsonObject, default: Self) -> Result<Self, ConfigError> {
        Ok(Self::policy(object, None)?.unwrap_or(default))
    }

    /// Omission inherits the policy value. Explicit zero clears just this peer cap.
    pub(super) fn policy(
        object: &mut JsonObject,
        inherited: Option<Self>,
    ) -> Result<Option<Self>, ConfigError> {
        let Some(value) = object.take_exact(FIELD) else {
            return Ok(inherited);
        };
        let path = object.field_path(FIELD);
        let raw = integer(&path, &value)?;
        if raw == 0 {
            return Ok(None);
        }
        u32::try_from(raw)
            .ok()
            .and_then(Self::new)
            .map(Some)
            .ok_or_else(|| invalid(path, "maxIcmpEchoTasks must be between 0 and 1024"))
    }
}

impl Default for IcmpEchoLimit {
    fn default() -> Self {
        Self::INSTANCE
    }
}

#[cfg(test)]
mod tests;
