// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Encode only the redacted, confirmed device outcome. Never read current
//! peer state while replaying a write from an earlier generation.
use super::{Message, output::present, push_proto_bool, push_proto_bytes, push_proto_str};
use crate::api_runtime::operations::{PeerDetails, PeerResult};
use crate::inbound_accounts::WireguardPeerView;

pub(super) fn encode(
    version: u64,
    dirty: bool,
    account: &str,
    count: usize,
    result: &PeerResult,
) -> Message {
    let mut out = Vec::new();
    present(&mut out, 1, version);
    present(&mut out, 2, u64::from(dirty));
    push_proto_str(&mut out, 3, result.endpoint());
    push_proto_str(&mut out, 4, result.endpoint_type());
    push_proto_str(&mut out, 5, account);
    let count = u64::try_from(count).map_err(|_| ("13", "invalid cancellation count"))?;
    present(&mut out, 6, count);
    match result.details() {
        PeerDetails::Changed { peer, warnings } => {
            push_proto_bytes(&mut out, 7, &view(&peer.view()));
            for warning in warnings {
                push_proto_str(&mut out, 9, warning);
            }
        }
        PeerDetails::Deleted { remaining } => {
            let remaining =
                u64::try_from(*remaining).map_err(|_| ("13", "invalid remaining peer count"))?;
            present(&mut out, 8, remaining);
        }
        PeerDetails::Kicked => {}
    }
    Ok(out)
}

fn view(peer: &WireguardPeerView) -> Vec<u8> {
    let mut out = Vec::new();
    push_proto_str(&mut out, 1, &peer.account_id);
    push_proto_str(&mut out, 2, &peer.name);
    push_proto_str(&mut out, 3, &peer.public_key_b64);
    push_proto_bool(&mut out, 4, peer.has_preshared_key);
    if let (Some(host), Some(port)) = (&peer.endpoint_address, peer.endpoint_port) {
        let mut endpoint = Vec::new();
        push_proto_str(&mut endpoint, 1, host);
        present(&mut endpoint, 2, u64::from(port));
        push_proto_bytes(&mut out, 5, &endpoint);
    }
    for prefix in &peer.allowed_ips {
        push_proto_str(&mut out, 6, prefix);
    }
    if peer.persistent_keepalive_min == peer.persistent_keepalive_max {
        present(&mut out, 7, peer.persistent_keepalive_min);
    } else {
        let mut range = Vec::new();
        present(&mut range, 1, peer.persistent_keepalive_min);
        present(&mut range, 2, peer.persistent_keepalive_max);
        push_proto_bytes(&mut out, 8, &range);
    }
    push_proto_bytes(&mut out, 9, &peer.reserved);
    present(&mut out, 10, u64::from(peer.control.enabled));
    if let Some(value) = peer.control.not_before_unix_ms {
        present(&mut out, 11, value.cast_unsigned());
    }
    if let Some(value) = peer.control.expires_at_unix_ms {
        present(&mut out, 12, value.cast_unsigned());
    }
    if let Some(policy) = &peer.control.policy {
        push_proto_str(&mut out, 13, policy);
    }
    out
}
