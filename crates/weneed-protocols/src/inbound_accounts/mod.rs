// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Dynamic runtime account management across native HTTP, SOCKS, Mixed, and VLESS inbounds (`L14-01`, `L14-02`, `L04-03`).

mod endpoints_diff;
mod manager_read;
mod manager_write;
mod types;

pub use types::{
    AnyTlsCredentialView, AuthModeResult, EndpointPeerDeleteResult, EndpointPeerMutationResult,
    EndpointSummaryView, Hysteria2CredentialView, HysteriaRealmCredentialView, InboundAccountError,
    InboundAccountManager, InboundAccountRuntimes, InboundAccountServices, InboundSummaryView,
    ManagedCredentialView, ManagedUserView, ShadowsocksCredentialView, TrojanCredentialView,
    TuicCredentialView, UserDeleteResult, UserMutationResult, VlessCredentialView,
    VmessCredentialView, WireguardPeerView,
};
