// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Stage all fallible routing changes before publishing the peer and its routes.

use super::{DeviceEngine, Duration, Instant, WgPeerSpec, canonicalize_socket_addr};

impl DeviceEngine {
    pub(super) async fn update_peer_inner(
        &mut self,
        spec: WgPeerSpec,
        revoke: bool,
    ) -> Result<(), String> {
        let retire = revoke || !spec.enabled;
        let peer_id = self.apply_peer_spec(spec, revoke)?;
        if retire {
            self.stack.revoke_peer(peer_id).await;
        }
        Ok(())
    }

    pub(in crate::wireguard::device) fn apply_peer_spec(
        &mut self,
        mut spec: WgPeerSpec,
        revoke: bool,
    ) -> Result<u32, String> {
        let slot = self
            .pubkey_to_slot
            .get(&spec.remote_public)
            .copied()
            .ok_or_else(|| "WireGuard peer is not installed".to_owned())?;
        let entry = self
            .peers
            .get_mut(slot)
            .and_then(Option::as_mut)
            .filter(|peer| peer.spec.account_id == spec.account_id)
            .ok_or_else(|| "WireGuard peer identity changed".to_owned())?;
        if spec.allowed_ips.is_empty() {
            return Err("WireGuard peer allowedIps cannot be empty".to_owned());
        }
        let peer_id = entry.peer_id;
        let staged = if entry.spec.allowed_ips == spec.allowed_ips {
            None
        } else {
            Some(
                self.allowed_ips
                    .prepare_replacement(peer_id, &spec.allowed_ips)?,
            )
        };
        let interval = if spec.enabled {
            spec.persistent_keepalive.sample()
        } else {
            0
        };
        let keepalive = Duration::from_secs(interval);
        let deadline = if keepalive.is_zero() {
            None
        } else {
            Some(
                Instant::now()
                    .checked_add(keepalive)
                    .ok_or_else(|| "WireGuard keepalive deadline is out of range".to_owned())?,
            )
        };
        entry
            .proto
            .update_static_keys(&self.local_static, spec.preshared_key, spec.reserved)
            .map_err(|_| "WireGuard peer key update failed".to_owned())?;

        // This actor owns both tables. No await separates the two commits.
        if let Some(replacement) = staged {
            replacement.commit();
        }
        spec.endpoint = spec.endpoint.map(canonicalize_socket_addr);
        let retire = revoke || !spec.enabled;
        if entry.spec.endpoint != spec.endpoint {
            entry.sticky_socket_idx = None;
        }
        entry.endpoint_failover.reset_static(spec.endpoint);
        entry.spec = spec;
        entry.keepalive_interval = keepalive;
        entry.next_keepalive_deadline = deadline;
        if retire {
            for index in entry.proto.revoke_sessions() {
                self.local_index_to_slot.remove(&index);
            }
            entry.staged_packets.clear();
            entry.next_handshake_deadline = None;
            entry.handshake_attempts = 0;
            entry.last_recv_auth_pkt = None;
        }
        Ok(peer_id)
    }
}
