// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Management preflights command capacity before changing the local peer table.
use super::{Arc, Notify, StackCmd, WgVirtualStackHandle, mpsc};
use std::io::ErrorKind;

pub(in crate::wireguard) struct PeerRevocation {
    permit: mpsc::OwnedPermit<StackCmd>,
    notify: Arc<Notify>,
}

impl PeerRevocation {
    pub(in crate::wireguard) fn submit(self, peer_id: u32) {
        drop(self.permit.send(StackCmd::RevokePeer { peer_id }));
        self.notify.notify_one();
    }
}

impl WgVirtualStackHandle {
    pub(in crate::wireguard) fn reserve_peer_revocation(
        &self,
    ) -> Result<PeerRevocation, ErrorKind> {
        if *self.stop_rx.borrow() {
            return Err(ErrorKind::NotConnected);
        }
        let permit = self
            .cmd_tx
            .clone()
            .try_reserve_owned()
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ErrorKind::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => ErrorKind::NotConnected,
            })?;
        Ok(PeerRevocation {
            permit,
            notify: Arc::clone(&self.cmd_notify),
        })
    }
}
