// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Family screening is a read-only hint. Socket creation still acquires
//! and verifies its own path lease and its actual source addresses.

use super::{NetworkAdmissionError, NetworkAuthority, NetworkCandidate, NetworkPath, PathLease};
use std::net::IpAddr;
use std::sync::{Arc, Weak};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SourceFamilies {
    Unrestricted,
    Ipv4,
    Ipv6,
}

impl SourceFamilies {
    pub(crate) const fn supports(self, ipv4: bool) -> bool {
        match self {
            Self::Unrestricted => true,
            Self::Ipv4 => ipv4,
            Self::Ipv6 => !ipv4,
        }
    }
}

impl NetworkPath {
    pub(crate) fn first_source(&self, ipv4: bool) -> Option<IpAddr> {
        std::iter::once(self.local_address?)
            .chain(self.additional_local_addresses().iter().copied())
            .find(|ip| ip.is_ipv4() == ipv4)
    }

    fn selects_binding(&self, lease: &PathLease) -> bool {
        let bound = lease.path();
        self.id == bound.id
            && self.retains_binding(bound)
            && match bound.local_address {
                Some(ip) => {
                    lease.inner.udp_source_pinned || self.first_source(ip.is_ipv4()) == Some(ip)
                }
                None => self.local_address.is_none(),
            }
    }
}

impl NetworkAuthority {
    // The lease must describe the address going into bind(), not whichever
    // address happened to be primary. This also gives policy callbacks and
    // subsequent address withdrawals the exact physical source.
    pub(crate) fn commit_udp_binding(
        &self,
        mut candidate: NetworkCandidate,
        source: Option<IpAddr>,
        pinned: bool,
    ) -> Result<PathLease, NetworkAdmissionError> {
        let path = &mut candidate.path;
        if let (Some(primary), Some(chosen)) = (path.local_address, source)
            && primary != chosen
        {
            let mut others = path.additional_local_addresses().to_vec();
            let index = others
                .binary_search(&chosen)
                .map_err(|_| NetworkAdmissionError::InvalidSource)?;
            others[index] = primary;
            others.sort_unstable();
            path.local_address = Some(chosen);
            path.additional_local_addresses = Some(others.into());
        }
        self.commit_binding(candidate, pinned)
    }

    /// Admit the first datagram of a new mapping on a shared socket.
    /// A surviving lease suffices for established traffic. New destinations
    /// also need the binding selected now, even if the old path still exists.
    /// Only the nonblocking operation runs under the authority lock.
    ///
    /// # Errors
    /// Rejects missing or uncertain selection, revocation and binding changes.
    pub fn with_udp_mapping_admission<T>(
        &self,
        lease: &PathLease,
        operation: impl FnOnce() -> T,
    ) -> Result<T, NetworkAdmissionError> {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::check_new_admission_locked(&state)?;
        let selected = state
            .default_ipv4
            .and_then(|id| state.paths.get(&id))
            .filter(|path| path.available)
            .ok_or(NetworkAdmissionError::NoDefaultPath)?;
        // DNS-only updates and a switch away and back do not invalidate
        // a still-live socket with the same selected source and interface.
        if !Weak::ptr_eq(&lease.inner.authority, &Arc::downgrade(&self.inner))
            || lease.is_revoked()
            || !selected.selects_binding(lease)
        {
            return Err(NetworkAdmissionError::StaleCandidate);
        }
        Ok(operation())
    }

    pub(crate) fn default_source_families(&self) -> SourceFamilies {
        let state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(path) = state
            .default_ipv4
            .and_then(|id| state.paths.get(&id))
            .filter(|path| path.available)
        else {
            return SourceFamilies::Unrestricted;
        };
        let Some(primary) = path.local_address else {
            return SourceFamilies::Unrestricted;
        };
        if path
            .additional_local_addresses()
            .iter()
            .any(|ip| ip.is_ipv4() != primary.is_ipv4())
        {
            SourceFamilies::Unrestricted
        } else if primary.is_ipv4() {
            SourceFamilies::Ipv4
        } else {
            SourceFamilies::Ipv6
        }
    }
}
