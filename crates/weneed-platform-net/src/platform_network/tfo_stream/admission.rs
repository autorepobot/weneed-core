// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A deferred open can outlive the route selection that produced its socket.
//! Only a completed direct handoff is entitled to keep a surviving binding.
use super::{
    DeferredTfoCancellation, DeferredTfoState, PlatformNetworkError, PlatformTcpStream,
    platform_error_to_io_error,
};
use crate::{NetworkAdmissionError, NetworkAuthority, PathLease};
use std::io;
use std::time::Instant;

#[derive(Clone)]
pub(in crate::platform_network) enum DeferredPath {
    Unbound,
    Candidate {
        authority: NetworkAuthority,
        lease: PathLease,
    },
    Published(PathLease),
}

impl DeferredPath {
    pub(in crate::platform_network) fn new(
        authority: &NetworkAuthority,
        lease: Option<PathLease>,
    ) -> Self {
        match lease {
            None => Self::Unbound,
            Some(lease) => Self::Candidate {
                authority: authority.clone(),
                lease,
            },
        }
    }

    pub(super) fn lease(&self) -> Option<&PathLease> {
        match self {
            Self::Unbound => None,
            Self::Candidate { lease, .. } | Self::Published(lease) => Some(lease),
        }
    }

    pub(super) fn check(&self) -> Result<(), PlatformNetworkError> {
        // These checks can run inside an admitted IO poll. Do not acquire
        // the authority's registry lock or hold any guard across the syscall.
        match self {
            Self::Candidate { authority, lease } => authority
                .publish_candidate(lease)
                .map_err(PlatformNetworkError::NetworkAdmission),
            Self::Published(lease) if lease.is_revoked() => Err(
                PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleCandidate),
            ),
            Self::Published(_) | Self::Unbound => Ok(()),
        }
    }

    pub(super) fn check_lifetime(
        &self,
        cancellation: &DeferredTfoCancellation,
        deadline: Instant,
    ) -> Result<(), PlatformNetworkError> {
        if cancellation.is_cancelled() {
            return Err(PlatformNetworkError::Cancelled);
        }
        self.check()?;
        if Instant::now() >= deadline {
            return Err(PlatformNetworkError::DeadlineExceeded);
        }
        Ok(())
    }

    pub(super) fn before_connect(
        &self,
        cancellation: &DeferredTfoCancellation,
        deadline: Instant,
    ) -> Result<(), (PlatformNetworkError, io::Error)> {
        self.check_lifetime(cancellation, deadline)
            .map_err(|error| (error, platform_error_to_io_error(error)))
    }
}

impl PlatformTcpStream {
    /// Publish a direct relay with no remaining protocol handshake. A deferred
    /// first write follows the exact binding committed here, even after a
    /// default-route change. Revocation still invalidates that binding.
    ///
    /// # Errors
    /// Rejects a stale candidate, an unrelated lease or an open already in flight.
    pub fn publish_direct_relay(
        &mut self,
        authority: &NetworkAuthority,
        lease: &PathLease,
    ) -> Result<(), NetworkAdmissionError> {
        let Self::DeferredTfo(stream) = self else {
            return authority.publish_candidate(lease);
        };
        let DeferredTfoState::Pending(pending) = &mut stream.state else {
            return Err(NetworkAdmissionError::StaleCandidate);
        };
        let DeferredPath::Candidate { lease: bound, .. } = &pending.path else {
            return Err(NetworkAdmissionError::StaleCandidate);
        };
        if bound.scope().authority_id() != lease.scope().authority_id() || bound.id() != lease.id()
        {
            return Err(NetworkAdmissionError::StaleCandidate);
        }
        authority.publish_candidate(bound)?;
        pending.path = DeferredPath::Published(bound.clone());
        Ok(())
    }
}
