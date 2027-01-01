// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A direct UDP reply can race a send on another runtime thread. Linearize
//! one nonblocking send and publication under the same lookup lock. No
//! permission is visible to a reader on a failed or abandoned attempt.

use super::{CancellationToken, NetworkAuthority, PathLease, PlatformNetworkError, UdpDispatchError};
use crate::NetworkAdmissionError;
use crate::policy_types::GroupCancellation;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use tokio::net::UdpSocket;

pub(crate) struct DirectWrite<'a> {
    pub socket: &'a UdpSocket,
    pub remote: SocketAddr,
    pub authority: Option<&'a NetworkAuthority>,
    pub lease: Option<&'a PathLease>,
    pub group: Option<&'a GroupCancellation>,
    pub stop: &'a CancellationToken,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Submission {
    Written,
    Reselect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mapping {
    Existing,
    New,
    Conflict,
}

pub(crate) fn can_share_path(
    authority: Option<&NetworkAuthority>,
    lease: Option<&PathLease>,
) -> bool {
    match (authority, lease) {
        (_, None) => true,
        (Some(authority), Some(lease)) => authority
            .with_udp_mapping_admission(lease, || ())
            .is_ok(),
        (None, Some(_)) => false,
    }
}

impl DirectWrite<'_> {
    fn stopped(&self) -> bool {
        self.stop.is_cancelled() || self.group.is_some_and(GroupCancellation::is_cancelled)
    }

    fn submit(
        &self,
        mapping: Mapping,
        data: &[u8],
    ) -> Result<io::Result<usize>, NetworkAdmissionError> {
        // The authority lock may have contended since readiness. Do not
        // advance a stopped writer while waiting to enter that last gate.
        let send = || (!self.stopped()).then(|| self.socket.try_send_to(data, self.remote));
        match (self.authority, self.lease, mapping) {
            (Some(owner), Some(lease), Mapping::New) => owner.with_udp_mapping_admission(lease, send),
            (Some(owner), Some(lease), Mapping::Existing) => owner.with_path_lease_admission(lease, send),
            (Some(owner), None, Mapping::New) => owner.with_establishment_admission(None, None, send),
            (_, None, Mapping::New | Mapping::Existing) => Ok(send()),
            _ => Err(NetworkAdmissionError::InvalidSource),
        }?.ok_or(NetworkAdmissionError::Stopped)
    }

    pub(crate) async fn send_prefix(
        &self,
        packet: &[u8],
        established: bool,
    ) -> io::Result<()> {
        let mapping = if established { Mapping::Existing } else { Mapping::New };
        loop {
            self.writable().await.map_err(|error| match error {
                UdpDispatchError::Io(kind) => kind,
                _ => io::ErrorKind::Interrupted,
            })?;
            if self.stopped() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match self.submit(mapping, packet).map_err(|_| io::ErrorKind::Interrupted)? {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
                Ok(n) if n != packet.len() => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => return Ok(()),
            }
        }
    }

    pub(crate) async fn wait<T>(&self, operation: impl Future<Output = T>) -> Result<T, UdpDispatchError> {
        if self.group.is_some_and(GroupCancellation::is_cancelled)
            || self.lease.is_some_and(PathLease::is_revoked)
        {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
        }
        let revoked = async {
            if let Some(lease) = self.lease {
                lease.cancelled().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            () = self.stop.cancelled() => Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
            () = revoked => Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
            ready = operation => Ok(ready),
        }
    }

    async fn writable(&self) -> Result<(), UdpDispatchError> {
        self.wait(self.socket.writable()).await?.map_err(Into::into)
    }

    /// Reselect only when a concurrent first send took this binding before
    /// the syscall. No failure after kernel acceptance is ever replayed.
    pub(crate) async fn commit<T>(
        self,
        payload: &[u8],
        table: &Mutex<T>,
        eligibility: impl Fn(&T) -> Mapping,
        publish: impl FnOnce(&mut T),
    ) -> Result<Submission, UdpDispatchError> {
        loop {
            self.writable().await?;
            let mut mappings = table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.stopped() || self.lease.is_some_and(PathLease::is_revoked) {
                return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
            }
            let mapping = eligibility(&mappings);
            if mapping == Mapping::Conflict {
                return Ok(Submission::Reselect);
            }
            let sent = match self.submit(mapping, payload) {
                Ok(result) => result,
                Err(_) if self.stopped() || self.lease.is_some_and(PathLease::is_revoked) => {
                    return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
                }
                Err(NetworkAdmissionError::StaleCandidate) if mapping == Mapping::New => {
                    // No syscall ran. A fresh selection may already be usable.
                    return Ok(Submission::Reselect);
                }
                Err(error) if mapping == Mapping::New => {
                    return Err(UdpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(error)));
                }
                Err(_) => return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
            };
            match sent {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error.into()),
                Ok(n) if n != payload.len() => return Err(UdpDispatchError::Io(io::ErrorKind::WriteZero)),
                Ok(_) => {
                    publish(&mut mappings);
                    return Ok(Submission::Written);
                }
            }
        }
    }
}
