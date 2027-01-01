// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Produce a transport-neutral, immutable completion value. Never retain the
//! full text of device errors: some diagnostics carry addresses or input data.
use crate::api_runtime::operations::{Answer, Failure, PeerDetails, PeerResult};
use crate::inbound_accounts::{
    EndpointPeerDeleteResult, EndpointPeerMutationResult, InboundAccountError,
};

pub(super) fn mutation(version: u64, dirty: bool, value: EndpointPeerMutationResult) -> Answer {
    Answer::Success {
        account: value.peer.account_id.as_ref().into(),
        result: PeerResult::new(
            value.tag,
            value.endpoint_type,
            PeerDetails::changed(value.peer, value.warnings),
        ),
        version,
        dirty,
        kicked: value.kicked_sessions,
    }
}

pub(super) fn deletion(version: u64, dirty: bool, value: EndpointPeerDeleteResult) -> Answer {
    Answer::Success {
        result: PeerResult::new(
            value.tag,
            value.endpoint_type,
            PeerDetails::Deleted {
                remaining: value.remaining_peers,
            },
        ),
        account: value.account_id.into(),
        version,
        dirty,
        kicked: value.kicked_sessions,
    }
}

pub(super) fn kick(
    version: u64,
    dirty: bool,
    tag: &str,
    (kind, account, count): (&'static str, Box<str>, usize),
) -> Answer {
    Answer::Success {
        result: PeerResult::new(tag.into(), kind, PeerDetails::Kicked),
        account: account.into(),
        version,
        dirty,
        kicked: count,
    }
}

fn rejection(reason: &str) -> &'static str {
    const SAFE: [&str; 7] = [
        "WireGuard peer is not installed",
        "WireGuard peer identity changed",
        "WireGuard peer allowedIps cannot be empty",
        "WireGuard keepalive deadline is out of range",
        "WireGuard peer key update failed",
        "duplicate WireGuard peer publicKey on endpoint",
        "WireGuard peer publicKey matches local publicKey (self-peer)",
    ];
    if reason.starts_with("duplicate allowedIps CIDR ") {
        return "WireGuard peer allowedIps conflicts with another peer";
    }
    if reason.starts_with("invalid WireGuard peer publicKey:") {
        return "invalid WireGuard peer publicKey";
    }
    SAFE.into_iter()
        .find(|plain| *plain == reason)
        .unwrap_or("WireGuard device rejected the command")
}

pub(super) fn failure(error: &InboundAccountError) -> Answer {
    use InboundAccountError as Error;
    Answer::Refused(match error {
        Error::DeviceBusy => Failure::Busy,
        Error::DeviceUnavailable => Failure::Unavailable,
        Error::PeerOwnerChanged => Failure::Superseded,
        Error::DeviceRejected(text) => Failure::Rejected(rejection(text)),
        Error::UserNotFound => Failure::Rejected("WireGuard peer is not installed"),
        _ => Failure::Rejected("WireGuard command could not be applied"),
    })
}
