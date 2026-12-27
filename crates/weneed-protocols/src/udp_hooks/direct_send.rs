// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A direct UDP reply can race a send on another runtime thread. Linearize
//! one nonblocking send and publication under the same lookup lock. No
//! permission is visible to a reader on a failed or abandoned attempt.

use super::{CancellationToken, NetworkAuthority, PathLease, PlatformNetworkError, UdpDispatchError};
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use tokio::net::UdpSocket;

pub(crate) struct DirectWrite<'a> {
    pub socket: &'a UdpSocket,
    pub remote: SocketAddr,
    pub lease: Option<(&'a NetworkAuthority, &'a PathLease)>,
    pub stop: &'a CancellationToken,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Submission {
    Written,
    Reselect,
}

impl DirectWrite<'_> {
    pub(crate) fn check_path(&self) -> Result<(), UdpDispatchError> {
        if self.stop.is_cancelled() {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
        }
        if let Some((authority, lease)) = self.lease {
            authority.with_path_lease_admission(lease, || ())
                .map_err(|_| UdpDispatchError::Platform(PlatformNetworkError::Cancelled))?;
        }
        Ok(())
    }

    async fn writable(&self) -> Result<(), UdpDispatchError> {
        let revoked = async {
            if let Some((_, lease)) = self.lease {
                lease.cancelled().await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            biased;
            () = self.stop.cancelled() => Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
            () = revoked => Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
            ready = self.socket.writable() => ready.map_err(Into::into),
        }
    }

    /// Reselect only when a concurrent first send took this binding before
    /// the syscall. No failure after kernel acceptance is ever replayed.
    pub(crate) async fn commit<T>(
        self,
        payload: &[u8],
        table: &Mutex<T>,
        eligible: impl Fn(&T) -> bool,
        publish: impl FnOnce(&mut T),
    ) -> Result<Submission, UdpDispatchError> {
        loop {
            self.writable().await?;
            let mut mappings = table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.stop.is_cancelled() {
                return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
            }
            if !eligible(&mappings) {
                return Ok(Submission::Reselect);
            }
            let submit = || self.socket.try_send_to(payload, self.remote);
            let sent = match self.lease {
                Some((authority, lease)) => authority.with_path_lease_admission(lease, submit)
                    .map_err(|_| UdpDispatchError::Platform(PlatformNetworkError::Cancelled))?,
                None => submit(),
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
