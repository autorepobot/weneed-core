// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Snapshot and refresh boundary shared by management protocols.
//! No file path, source URL, headers, payload digest or raw I/O error crosses it.

use std::{future::Future, pin::Pin, sync::Arc};

use super::ApiEndpointState;

#[derive(Clone)]
pub struct ApiRuleSetEntry {
    pub tag: Box<str>,
    pub source: &'static str,
    pub auto_reload: bool,
    pub control: Option<Arc<dyn ApiRuleSetControl>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleSetCheck {
    Pending,
    Unchanged,
    Updated,
    Partial,
    Failed,
}

impl RuleSetCheck {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Unchanged => "unchanged",
            Self::Updated => "updated",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetConsumerStatus {
    pub scope: &'static str,
    /// Version of the declaration most recently accepted by this consumer.
    pub version: u64,
    pub rejection: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSetStatus {
    pub mode: &'static str,
    pub degradation: Option<&'static str>,
    pub version: u64,
    pub observed_revision: u64,
    pub last_checked: Option<u64>,
    pub last_updated: Option<u64>,
    pub check: RuleSetCheck,
    pub last_failure: Option<&'static str>,
    pub last_failed: Option<u64>,
    pub retained_previous: bool,
    /// In declaration order. Consumer configuration and credentials stay private.
    pub safety_consumers: Box<[RuleSetConsumerStatus]>,
}

impl RuleSetStatus {
    #[must_use]
    pub fn initial(version: u64) -> Self {
        Self {
            mode: "static",
            degradation: None,
            version,
            observed_revision: version,
            last_checked: None,
            last_updated: None,
            check: if version == 0 {
                RuleSetCheck::Pending
            } else {
                RuleSetCheck::Unchanged
            },
            last_failure: None,
            last_failed: None,
            retained_previous: false,
            safety_consumers: Box::new([]),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleSetRefreshError {
    Forbidden,
    UnknownTag,
    Immutable,
    Busy,
    Unavailable,
}

impl RuleSetRefreshError {
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::Forbidden => "rule set refresh is not permitted",
            Self::UnknownTag => "rule set not found",
            Self::Immutable => "rule set must be updated through configuration",
            Self::Busy => "rule set refresh queue is full",
            Self::Unavailable => "rule set worker is unavailable",
        }
    }
}

pub type RuleSetRefreshFuture =
    Pin<Box<dyn Future<Output = Result<RuleSetStatus, RuleSetRefreshError>> + Send>>;

pub trait ApiRuleSetControl: Send + Sync {
    fn snapshot(&self) -> RuleSetStatus;
    fn refresh(&self) -> RuleSetRefreshFuture;
}

impl ApiRuleSetEntry {
    #[must_use]
    pub fn snapshot(&self) -> RuleSetStatus {
        self.control
            .as_ref()
            .map_or_else(|| RuleSetStatus::initial(1), |c| c.snapshot())
    }
}

pub(super) async fn refresh(
    state: &ApiEndpointState,
    tag: &str,
) -> Result<(ApiRuleSetEntry, RuleSetStatus), RuleSetRefreshError> {
    if state.read_only || state.auth_revoke.is_cancelled() {
        return Err(RuleSetRefreshError::Forbidden);
    }
    let entry = state
        .bridge
        .handles()
        .rule_sets
        .into_vec()
        .into_iter()
        .find(|entry| entry.tag.as_ref() == tag)
        .ok_or(RuleSetRefreshError::UnknownTag)?;
    let control = entry
        .control
        .as_ref()
        .ok_or(RuleSetRefreshError::Immutable)?;
    let result = tokio::select! {
        biased;
        () = state.auth_revoke.cancelled() => return Err(RuleSetRefreshError::Forbidden),
        status = control.refresh() => status?,
    };
    Ok((entry, result))
}
