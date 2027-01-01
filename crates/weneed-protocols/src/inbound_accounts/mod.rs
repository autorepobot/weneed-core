// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Dynamic runtime account management across native HTTP, SOCKS, Mixed, and VLESS inbounds.

mod endpoints_diff;
mod manager_read;
mod manager_write;
mod peer_commands;
mod types;

pub use peer_commands::EndpointPeerCommand;

pub use types::{
    AnyTlsCredentialView, AuthModeResult, EndpointPeerDeleteResult, EndpointPeerMutationResult,
    EndpointSummaryView, Hysteria2CredentialView, HysteriaRealmCredentialView, InboundAccountError,
    InboundAccountManager, InboundAccountRuntimes, InboundAccountServices, InboundSummaryView,
    ManagedCredentialView, ManagedUserView, ShadowsocksCredentialView, TrojanCredentialView,
    TuicCredentialView, UserDeleteResult, UserMutationResult, VlessCredentialView,
    VmessCredentialView, WireguardPeerView,
};

#[cfg(feature = "experimental-vless-raw-async")]
impl InboundAccountRuntimes {
    /// Connect the account manager to the same authenticated state as the
    /// listener. Protocol availability is resolved by the crate owning the slot.
    pub fn attach(&mut self, tag: &str, slot: &crate::inbound::PreparedInboundSlot) {
        use crate::inbound::PreparedInboundSlot as Slot;
        match slot {
            Slot::Vless(entry) => {
                self.vless.insert(tag.into(), (*entry.runtime).clone());
            }
            #[cfg(feature = "transport-anytls")]
            Slot::AnyTls(entry) => {
                self.anytls.insert(tag.into(), entry.runtime.clone());
            }
            #[cfg(feature = "transport-hysteria2")]
            Slot::Hysteria2(entry) => {
                self.hysteria2.insert(tag.into(), entry.runtime.clone());
            }
            #[cfg(feature = "transport-hysteria2")]
            Slot::HysteriaRealm(entry) => {
                self.hysteria_realm
                    .insert(tag.into(), entry.runtime.clone());
            }
            #[cfg(feature = "transport-tuic")]
            Slot::Tuic(entry) => {
                self.tuic.insert(tag.into(), entry.runtime.clone());
            }
            #[cfg(feature = "transport-nowhere")]
            Slot::Nowhere(_) | Slot::NowhereEgress(_) => {}
            Slot::Trojan(entry) => {
                self.trojan.insert(tag.into(), entry.runtime.clone());
            }
            Slot::Vmess(entry) => {
                self.vmess.insert(tag.into(), entry.runtime.clone());
            }
            Slot::Shadowsocks(entry) => {
                self.shadowsocks.insert(tag.into(), entry.runtime.clone());
            }
            Slot::Proxy { .. } | Slot::Direct(_) | Slot::VlessReverse | Slot::SniRouter => {}
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "freebsd",
                target_os = "macos"
            ))]
            Slot::Redirect(_) => {}
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Slot::Tproxy(_) => {}
        }
    }
}
