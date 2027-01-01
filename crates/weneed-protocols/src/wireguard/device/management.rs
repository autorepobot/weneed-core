// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Device-thread execution of a single bounded peer edit.
use super::engine::DeviceEngine;
use super::handle::{DeviceCmd, WgDeviceHandle, WgPeerSpec};
use crate::wireguard::stack::PeerRevocation;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum PeerCommandError {
    Busy,
    Unavailable,
    Rejected(String),
    TimedOut,
    ReceiptLost,
    Superseded,
    Validation(String),
    NotFound,
}

pub(in crate::wireguard) enum Edit {
    Add(WgPeerSpec),
    Patch { spec: WgPeerSpec, revoke: bool },
    Remove(Box<str>),
    Kick(Box<str>),
}

/// A reserved stack slot cannot be consumed by unrelated flow admission.
/// The caller first marks the selected logical flows, then delivers the
/// transport revocation before publishing success to the management plane.
pub(in crate::wireguard) struct Applied {
    pub peer_id: u32,
    stack: Option<PeerRevocation>,
}

impl Applied {
    pub fn finish(self) {
        if let Some(ticket) = self.stack {
            ticket.submit(self.peer_id);
        }
    }
}

pub(in crate::wireguard) trait PeerEditor {
    fn apply(&mut self, edit: Edit) -> Result<Applied, PeerCommandError>;
}

pub(in crate::wireguard) type PeerWork = Box<dyn FnOnce(&mut dyn PeerEditor) + Send>;

impl WgDeviceHandle {
    /// Return a one-command mailbox solely for testing loss of an accepted reply.
    #[cfg(feature = "test-support")]
    pub(in crate::wireguard) fn detached_command_for_test(
        &self,
    ) -> (Self, impl Future<Output = bool> + Send + use<>) {
        let mut handle = self.clone();
        let (tx, mut rx) = super::command_queue::CommandQueue::channel(1);
        handle.cmd_tx = tx;
        handle.peer_sender = rx.peer_sender();
        (handle, async move {
            let Some(DeviceCmd::ManagePeer(envelope)) = rx.recv().await else {
                return false;
            };
            drop(envelope);
            true
        })
    }

    pub(in crate::wireguard) fn same_device(&self, other: &Self) -> bool {
        self.cmd_tx.same_channel(&other.cmd_tx)
    }

    pub(in crate::wireguard) fn try_manage(
        &self,
        accepted: impl FnOnce() -> PeerWork,
    ) -> Result<(), PeerCommandError> {
        let slot = self.cmd_tx.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => PeerCommandError::Busy,
            mpsc::error::TrySendError::Closed(()) => PeerCommandError::Unavailable,
        })?;
        // Acceptance publishes the pending receipt and may race actor exit.
        // Tokio permits can still send to a dropped receiver. Only enqueue a
        // weak ticket so the command cannot retain its own mailbox. If the
        // receiver has already left, dropping the accepted work settles loss.
        if let Some(ticket) = self.peer_sender.register(accepted()) {
            slot.send(DeviceCmd::ManagePeer(ticket));
        }
        Ok(())
    }
}

impl PeerEditor for DeviceEngine {
    fn apply(&mut self, edit: Edit) -> Result<Applied, PeerCommandError> {
        let retire = match &edit {
            Edit::Add(_) => false,
            Edit::Patch { spec, revoke } => *revoke || !spec.enabled,
            Edit::Remove(_) | Edit::Kick(_) => true,
        };
        let stack = retire
            .then(|| self.stack.reserve_peer_revocation())
            .transpose()
            .map_err(|kind| match kind {
                std::io::ErrorKind::WouldBlock => PeerCommandError::Busy,
                _ => PeerCommandError::Unavailable,
            })?;
        let missing = || PeerCommandError::Rejected("WireGuard peer is not installed".into());
        let peer_id = match edit {
            Edit::Add(spec) => self
                .add_peer_inner(spec)
                .map_err(PeerCommandError::Rejected)?,
            Edit::Patch { spec, revoke } => self
                .apply_peer_spec(spec, revoke)
                .map_err(PeerCommandError::Rejected)?,
            Edit::Remove(id) => self.remove_account(&id).ok_or_else(missing)?,
            Edit::Kick(id) => self.kick_account(&id).ok_or_else(missing)?,
        };
        Ok(Applied { peer_id, stack })
    }
}
