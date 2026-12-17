// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Native JSON Hysteria Realm coordinator (`protocol: "hysteriaRealm"`) and
//! NAT hole-punching (`hysteria2.settings.realm`) runtime modules.
//!
//! `accounts` stays unconditional across all feature builds so `InboundAccountManager`
//! and `general.api` manage `hysteriaRealm` users consistently; STUN, NAT-PMP/PCP/UPnP
//! port mapping, `HYRLMv1` hole-punching, HTTP/SSE client, and coordinator server compile
//! under `#[cfg(feature = "transport-hysteria2")]`.

pub mod accounts;

#[cfg(feature = "transport-hysteria2")]
pub mod coordinator;
#[cfg(feature = "transport-hysteria2")]
pub mod http_client;
#[cfg(feature = "transport-hysteria2")]
pub mod portmap;
#[cfg(feature = "transport-hysteria2")]
pub mod punch;
#[cfg(feature = "transport-hysteria2")]
pub mod stun;

pub use accounts::{
    HysteriaRealmAuthOutcome, HysteriaRealmAuthenticatedUser, HysteriaRealmInboundRuntime,
    HysteriaRealmPatchError, HysteriaRealmUserView, account_id_for_token,
};

#[cfg(feature = "transport-hysteria2")]
pub use coordinator::PreparedHysteriaRealmInbound;
#[cfg(feature = "transport-hysteria2")]
pub(crate) use coordinator::serve_hysteria_realm_tcp;
#[cfg(feature = "transport-hysteria2")]
pub use http_client::{
    RealmHttpClient, RealmPunchPayload, RealmSseEvent,
};
#[cfg(feature = "transport-hysteria2")]
pub use portmap::PortMappingGuard;
#[cfg(feature = "transport-hysteria2")]
pub use punch::{
    RealmDemuxUdpSocket, candidate_punch_addrs, decode_hex_exact, encode_hex_lower,
    fill_random_bytes, run_punch_exchange, run_punch_exchange_pre_quic,
};
#[cfg(feature = "transport-hysteria2")]
pub use stun::{discover_stun_addresses, resolve_stun_targets};
