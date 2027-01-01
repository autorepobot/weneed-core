// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Host-scoped operation receipts. Execution stays with the owning device.
//! An identifier only locates an entry after the transport authenticates the caller.
mod identity;
mod listing;
mod retention;
mod state;
mod success;

#[cfg(test)]
mod tests;

pub(super) use identity::{Identity, MatchTag, RequestDigest};
pub(super) use listing::{Filter, ListError, Page, Scope};
pub(super) use retention::{Registry, Reservation};
pub(super) use success::{PeerDetails, PeerResult};

use super::{ApiEndpointState, NativeApiProtocol};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

#[cfg(feature = "test-support")]
impl super::ApiControlBridge {
    #[must_use]
    pub const fn operation_limits_for_test() -> (usize, usize) {
        (RETENTION.details, RETENTION.identities)
    }
}

impl ApiEndpointState {
    /// Current native management permissions cover every peer object.
    /// A read-only listener may read receipts, but cannot replay a write.
    pub(super) fn operation_scope(&self) -> Option<Scope> {
        if self.acl_revoked
            || self.auth_revoke.is_cancelled()
            || !self.protocols.iter().any(|protocol| {
                matches!(
                    protocol,
                    NativeApiProtocol::WeneedHttp | NativeApiProtocol::Grpc
                )
            })
        {
            return None;
        }
        Some(Scope {
            read_only: self.read_only,
            auth_epoch: self.auth_gen,
            certificate_epoch: self
                .server_client_auth_gen_handle
                .as_ref()
                .map_or(0, |epoch| epoch.load(std::sync::atomic::Ordering::Acquire)),
        })
    }
}

#[derive(Clone, Copy)]
struct Limits {
    details: usize,
    identities: usize,
    in_flight: usize,
    replay_bytes: usize,
    detail_age: Duration,
    identity_age: Duration,
}

// Admission is separate from history. Count preparations as well as accepted
// work; increasing a retention limit never permits extra queued device work.
impl Limits {
    const fn from_config(value: weneed_config_adapter::ManagementOperationLimits) -> Self {
        let configured = value.effective();
        // The adapter caps every value at 64 MiB or less on all targets.
        Self {
            details: configured.details as usize,
            identities: configured.registrations as usize,
            in_flight: 1024,
            replay_bytes: configured.replay_bytes as usize,
            detail_age: Duration::from_mins(5),
            identity_age: Duration::from_mins(30),
        }
    }
}

const RETENTION: Limits =
    Limits::from_config(weneed_config_adapter::ManagementOperationLimits::DEFAULTS);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Action {
    Create,
    Patch,
    Delete,
    Kick,
}

impl Action {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Create => "createPeer",
            Self::Patch => "patchPeer",
            Self::Delete => "deletePeer",
            Self::Kick => "kickPeer",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        [Self::Create, Self::Patch, Self::Delete, Self::Kick]
            .into_iter()
            .find(|item| item.name() == value)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum Status {
    Pending,
    Succeeded,
    Failed,
    Unknown,
}

impl Status {
    pub(super) const fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }

    pub(super) fn parse(value: &str) -> Option<Self> {
        [Self::Pending, Self::Succeeded, Self::Failed, Self::Unknown]
            .into_iter()
            .find(|item| item.name() == value)
    }
}

/// Only the validated target is retained. A creation may learn its ID on success.
#[derive(Clone, Hash)]
pub(super) struct Subject {
    pub action: Action,
    pub endpoint: Arc<str>,
    pub account: Option<Arc<str>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Failure {
    Busy,
    Unavailable,
    Superseded,
    Rejected(&'static str),
}

/// Stable reason to preserve after the response and its diagnostics are gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FailureKind {
    Busy,
    Unavailable,
    Superseded,
    Rejected,
}

impl FailureKind {
    pub(super) const fn code(self) -> &'static str {
        match self {
            Self::Busy => "peerDeviceBusy",
            Self::Unavailable => "peerDeviceUnavailable",
            Self::Superseded => "peerOwnerChanged",
            Self::Rejected => "peerDeviceRejected",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Terminal {
    Succeeded,
    Failed(FailureKind),
    Unknown,
}

impl Terminal {
    pub(super) const fn status(self) -> Status {
        match self {
            Self::Succeeded => Status::Succeeded,
            Self::Failed(_) => Status::Failed,
            Self::Unknown => Status::Unknown,
        }
    }
}

impl Failure {
    pub(super) const fn kind(self) -> FailureKind {
        match self {
            Self::Busy => FailureKind::Busy,
            Self::Unavailable => FailureKind::Unavailable,
            Self::Superseded => FailureKind::Superseded,
            Self::Rejected(_) => FailureKind::Rejected,
        }
    }

    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::Busy => "WireGuard device busy. No change was made",
            Self::Unavailable => "WireGuard device unavailable. No change was made",
            Self::Superseded => "WireGuard management owner or generation changed",
            Self::Rejected(reason) => reason,
        }
    }
}

/// One typed redacted result is shared by native HTTP and gRPC.
/// Neither a request body nor a credential is retained for equality checks.
pub(super) enum Answer {
    Success {
        result: PeerResult,
        account: Arc<str>,
        version: u64,
        dirty: bool,
        kicked: usize,
    },
    Refused(Failure),
    Lost,
}

impl Answer {
    pub(super) const fn terminal(&self) -> Terminal {
        match self {
            Self::Success { .. } => Terminal::Succeeded,
            Self::Refused(failure) => Terminal::Failed(failure.kind()),
            Self::Lost => Terminal::Unknown,
        }
    }

    pub(super) const fn status(&self) -> Status {
        self.terminal().status()
    }

    fn replay_bytes(&self) -> usize {
        match self {
            Self::Success {
                result, account, ..
            } => result.replay_bytes().saturating_add(account.len()),
            Self::Refused(_) | Self::Lost => 0,
        }
    }
}

#[derive(Clone)]
pub(super) struct Summary {
    pub id: Identity,
    pub subject: Subject,
    pub accepted: SystemTime,
    pub completed: Option<SystemTime>,
    pub status: Status,
}

#[derive(Clone)]
pub(super) enum Snapshot {
    Full(Summary, Option<Arc<Answer>>),
    Compact(Terminal),
}

impl Snapshot {
    pub(super) const fn status(&self) -> Status {
        match self {
            Self::Full(info, _) => info.status,
            Self::Compact(terminal) => terminal.status(),
        }
    }
}

pub(super) enum Admission {
    Fresh(Reservation),
    Replay(Snapshot),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum AdmissionError {
    Conflict,
    Full,
    Unavailable,
}
