// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Remove device state synchronously. Stack notification follows this commit.
use super::DeviceEngine;

impl DeviceEngine {
    fn account_slot(&self, account_id: &str) -> Option<usize> {
        self.peers.iter().position(|entry| {
            entry
                .as_ref()
                .is_some_and(|e| e.spec.account_id.as_ref() == account_id)
        })
    }

    pub(in crate::wireguard::device) fn remove_account(&mut self, account_id: &str) -> Option<u32> {
        let slot = self.account_slot(account_id)?;
        let mut entry = self.peers.get_mut(slot)?.take()?;
        for index in entry.proto.revoke_sessions() {
            self.local_index_to_slot.remove(&index);
        }
        self.pubkey_to_slot.remove(&entry.spec.remote_public);
        self.id_to_slot.remove(&entry.peer_id);
        self.allowed_ips.remove_peer(entry.peer_id);
        Some(entry.peer_id)
    }

    pub(in crate::wireguard::device) fn kick_account(&mut self, account_id: &str) -> Option<u32> {
        let slot = self.account_slot(account_id)?;
        let entry = self.peers.get_mut(slot)?.as_mut()?;
        for index in entry.proto.revoke_sessions() {
            self.local_index_to_slot.remove(&index);
        }
        entry.staged_packets.clear();
        entry.next_handshake_deadline = None;
        entry.handshake_attempts = 0;
        entry.last_recv_auth_pkt = None;
        entry.endpoint_failover.reset_failure_streak();
        Some(entry.peer_id)
    }
}
