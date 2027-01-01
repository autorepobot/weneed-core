// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;

#[cfg(feature = "experimental-vless-raw-async")]
use base64ct::{Base64, Encoding as _};
use weneed_config_adapter::{
    NativeAccountControl, NativeConnectionPolicyPlan, ProxyProtocolKind, ProxyUserStore,
    ProxyUserView, VlessFlow,
};
#[cfg(feature = "experimental-vless-raw-async")]
use weneed_config_adapter::WireguardPeerPlan;
use zeroize::Zeroizing;

use weneed_platform_net::event_bus::EventBus;
use weneed_platform_net::log_runtime::{LogRuntime, push_json_str};
use weneed_platform_net::ntp_clock::NtpClock;
use crate::stats_hooks::DynStatsCollector;
#[cfg(feature = "experimental-vless-raw-async")]
use crate::wireguard::WireguardEndpointRuntime;
use crate::{
    AnyTlsInboundRuntime, AnyTlsUserView, Hysteria2InboundRuntime, Hysteria2UserView,
    HysteriaRealmInboundRuntime, HysteriaRealmUserView, PolicyEnforcer, ShadowsocksInboundRuntime,
    ShadowsocksUserView, TrojanInboundRuntime, TrojanUserView, TuicInboundRuntime, TuicUserView,
    VlessInboundRuntime, VlessUserView, VmessInboundRuntime, VmessUserView,
};

use super::endpoints_diff::{push_control_tail_json, vless_flow_str};

pub(super) enum ManagedInbound {
    Proxy {
        tag: Box<str>,
        protocol: ProxyProtocolKind,
        store: Arc<ProxyUserStore>,
        externally_reachable: bool,
    },
    Vless {
        tag: Box<str>,
        runtime: VlessInboundRuntime,
    },
    AnyTls {
        tag: Box<str>,
        runtime: AnyTlsInboundRuntime,
    },
    Hysteria2 {
        tag: Box<str>,
        runtime: Hysteria2InboundRuntime,
    },
    HysteriaRealm {
        tag: Box<str>,
        runtime: HysteriaRealmInboundRuntime,
    },
    Trojan {
        tag: Box<str>,
        runtime: TrojanInboundRuntime,
    },
    Vmess {
        tag: Box<str>,
        runtime: VmessInboundRuntime,
    },
    Shadowsocks {
        tag: Box<str>,
        runtime: ShadowsocksInboundRuntime,
    },
    Tuic {
        tag: Box<str>,
        runtime: TuicInboundRuntime,
    },
}

/// Summary of one configured inbound returned by `GET /api/v1/inbounds`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboundSummaryView {
    pub tag: Box<str>,
    pub protocol: &'static str,
    pub auth_required: bool,
    pub user_count: usize,
    pub enabled_user_count: usize,
    pub externally_reachable: bool,
}

/// Redacted view of one live user across proxy, VLESS, `AnyTLS`, Hysteria, or Trojan inbounds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagedUserView {
    Proxy {
        protocol: &'static str,
        user: ProxyUserView,
    },
    Vless {
        user: VlessUserView,
    },
    AnyTls {
        user: AnyTlsUserView,
    },
    Hysteria2 {
        user: Hysteria2UserView,
    },
    HysteriaRealm {
        user: HysteriaRealmUserView,
    },
    Trojan {
        user: TrojanUserView,
    },
    Vmess {
        user: VmessUserView,
    },
    Shadowsocks {
        user: ShadowsocksUserView,
    },
    Tuic {
        user: TuicUserView,
    },
}

impl ManagedUserView {
    #[must_use]
    pub fn account_id(&self) -> &str {
        match self {
            Self::Proxy { user, .. } => &user.account_id,
            Self::Vless { user } => &user.account_id,
            Self::AnyTls { user } => &user.account_id,
            Self::Hysteria2 { user } => &user.account_id,
            Self::HysteriaRealm { user } => &user.account_id,
            Self::Trojan { user } => &user.account_id,
            Self::Vmess { user } => &user.account_id,
            Self::Shadowsocks { user } => &user.account_id,
            Self::Tuic { user } => &user.account_id,
        }
    }

    pub fn push_json(&self, out: &mut String) {
        out.push('{');
        match self {
            Self::Proxy { protocol, user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":");
                push_json_str(out, protocol);
                out.push_str(",\"name\":");
                push_json_str(out, &user.username);
                out.push_str(",\"username\":");
                push_json_str(out, &user.username);
                let _ = write!(
                    out,
                    ",\"hasPassword\":{},\"enabled\":{}",
                    user.has_password, user.control.enabled
                );
                push_control_tail_json(out, &user.control);
            }
            Self::Vless { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"vless\",\"name\":");
                push_json_str(out, &user.name);
                out.push_str(",\"flow\":");
                push_json_str(out, vless_flow_str(user.flow));
                let _ = write!(out, ",\"enabled\":{}", user.control.enabled);
                push_control_tail_json(out, &user.control);
            }
            Self::AnyTls { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"anytls\",\"name\":");
                push_json_str(out, &user.name);
                let _ = write!(out, ",\"enabled\":{}", user.control.enabled);
                push_control_tail_json(out, &user.control);
            }
            Self::Hysteria2 { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"hysteria2\",\"name\":");
                push_json_str(out, &user.name);
                let _ = write!(out, ",\"enabled\":{}", user.control.enabled);
                push_control_tail_json(out, &user.control);
            }
            Self::Trojan { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"trojan\",\"name\":");
                push_json_str(out, &user.name);
                let _ = write!(out, ",\"enabled\":{}", user.control.enabled);
                push_control_tail_json(out, &user.control);
            }
            Self::Shadowsocks { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"shadowsocks\",\"name\":");
                push_json_str(out, &user.name);
                let _ = write!(out, ",\"enabled\":{}", user.control.enabled);
                push_control_tail_json(out, &user.control);
            }
            Self::HysteriaRealm { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"hysteriaRealm\",\"name\":");
                push_json_str(out, &user.name);
                let _ = write!(
                    out,
                    ",\"maxRealms\":{},\"enabled\":{}",
                    user.max_realms, user.control.enabled
                );
                push_control_tail_json(out, &user.control);
            }
            Self::Vmess { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"vmess\",\"name\":");
                push_json_str(out, &user.name);
                let _ = write!(out, ",\"enabled\":{}", user.control.enabled);
                push_control_tail_json(out, &user.control);
            }
            Self::Tuic { user } => {
                out.push_str("\"accountId\":");
                push_json_str(out, &user.account_id);
                out.push_str(",\"protocol\":\"tuic\",\"name\":");
                push_json_str(out, &user.name);
                let _ = write!(out, ",\"enabled\":{}", user.control.enabled);
                push_control_tail_json(out, &user.control);
            }
        }
        out.push('}');
    }
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for VLESS.
pub struct VlessCredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub uuid: Zeroizing<Box<str>>,
    pub flow: VlessFlow,
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for `AnyTLS`.
pub struct AnyTlsCredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub password: Zeroizing<Box<str>>,
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for Hysteria 2.
pub struct Hysteria2CredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub password: Zeroizing<Box<str>>,
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for Trojan (never exposes 56B SHA-224 wire hash).
pub struct TrojanCredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub password: Zeroizing<Box<str>>,
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for Hysteria Realm.
pub struct HysteriaRealmCredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub token: Zeroizing<Box<str>>,
    pub max_realms: u32,
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for `VMess`.
pub struct VmessCredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub uuid: Zeroizing<Box<str>>,
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for Shadowsocks.
pub struct ShadowsocksCredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub password: Zeroizing<String>,
}

/// High-privilege response from `GET /api/v1/inbounds/{tag}/users/{id}/credential` for TUIC v5.
pub struct TuicCredentialView {
    pub tag: Box<str>,
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub uuid: Zeroizing<Box<str>>,
    pub password: Zeroizing<Box<str>>,
}

/// Unified admin credential payload returned by [`InboundAccountManager::get_credential`].
pub enum ManagedCredentialView {
    Vless(VlessCredentialView),
    AnyTls(AnyTlsCredentialView),
    Hysteria2(Hysteria2CredentialView),
    HysteriaRealm(HysteriaRealmCredentialView),
    Trojan(TrojanCredentialView),
    Vmess(VmessCredentialView),
    Shadowsocks(ShadowsocksCredentialView),
    Tuic(TuicCredentialView),
}

/// Outcome returned when adding or updating a live user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserMutationResult {
    pub tag: Box<str>,
    pub protocol: &'static str,
    pub user: ManagedUserView,
    pub kicked_sessions: usize,
    pub warnings: Vec<String>,
}

/// Outcome returned when deleting a live user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserDeleteResult {
    pub tag: Box<str>,
    pub protocol: &'static str,
    pub account_id: Box<str>,
    pub auth_required: bool,
    pub became_anonymous: bool,
    pub remaining_users: usize,
    pub kicked_sessions: usize,
    pub warnings: Vec<String>,
}

/// Outcome returned by `PUT /api/v1/inbounds/{tag}/auth-mode`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthModeResult {
    pub tag: Box<str>,
    pub protocol: &'static str,
    pub auth_required: bool,
    pub warnings: Vec<String>,
}

/// Summary of one configured `WireGuard` endpoint returned by `GET /api/v1/endpoints`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointSummaryView {
    pub tag: Box<str>,
    pub endpoint_type: &'static str,
    pub accept_inbound: bool,
    pub peer_count: usize,
    pub enabled_peer_count: usize,
}

/// Redacted view of one live `WireGuard` peer. Omits `privateKey`, `preSharedKey`, and `headerProtectionKey`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireguardPeerView {
    pub account_id: Box<str>,
    pub name: Box<str>,
    pub public_key_b64: Box<str>,
    pub has_preshared_key: bool,
    pub endpoint_address: Option<Box<str>>,
    pub endpoint_port: Option<u16>,
    pub allowed_ips: Vec<Box<str>>,
    pub persistent_keepalive_min: u64,
    pub persistent_keepalive_max: u64,
    pub reserved: [u8; 3],
    pub control: NativeAccountControl,
}

impl WireguardPeerView {
    #[cfg(feature = "experimental-vless-raw-async")]
    #[must_use]
    pub fn from_plan(plan: &WireguardPeerPlan) -> Self {
        let public_key_b64 = Base64::encode_string(&plan.public_key).into_boxed_str();
        let (endpoint_address, endpoint_port) = match plan.endpoint.as_ref() {
            Some(ep) => {
                let addr_str = match &ep.address {
                    weneed_routing_core::Host::Ip(ip) => ip.to_string(),
                    weneed_routing_core::Host::Domain(dom) => dom.as_str().to_owned(),
                };
                (Some(addr_str.into_boxed_str()), Some(ep.port))
            }
            None => (None, None),
        };
        let allowed_ips = plan
            .allowed_ips
            .iter()
            .map(|p| format!("{}/{}", p.network(), p.prefix_len()).into_boxed_str())
            .collect();
        Self {
            account_id: plan.account_id.clone(),
            name: plan.name.clone(),
            public_key_b64,
            has_preshared_key: plan.has_preshared_key,
            endpoint_address,
            endpoint_port,
            allowed_ips,
            persistent_keepalive_min: plan.persistent_keepalive_secs.min,
            persistent_keepalive_max: plan.persistent_keepalive_secs.max,
            reserved: plan.reserved,
            control: plan.control.clone(),
        }
    }

    pub fn push_json(&self, out: &mut String) {
        out.push('{');
        out.push_str("\"accountId\":");
        push_json_str(out, &self.account_id);
        out.push_str(",\"type\":\"wireguard\",\"name\":");
        push_json_str(out, &self.name);
        out.push_str(",\"publicKey\":");
        push_json_str(out, &self.public_key_b64);
        let _ = write!(out, ",\"hasPreSharedKey\":{}", self.has_preshared_key);
        out.push_str(",\"endpoint\":");
        match (self.endpoint_address.as_deref(), self.endpoint_port) {
            (Some(addr), Some(port)) => {
                out.push_str("{\"address\":");
                push_json_str(out, addr);
                let _ = write!(out, ",\"port\":{port}}}");
            }
            _ => out.push_str("null"),
        }
        out.push_str(",\"allowedIps\":[");
        for (idx, cidr) in self.allowed_ips.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(out, cidr);
        }
        out.push(']');
        if self.persistent_keepalive_min == self.persistent_keepalive_max {
            let _ = write!(out, ",\"persistentKeepaliveSecs\":{}", self.persistent_keepalive_min);
        } else {
            let _ = write!(
                out,
                ",\"persistentKeepaliveSecs\":{{\"min\":{},\"max\":{}}}",
                self.persistent_keepalive_min, self.persistent_keepalive_max
            );
        }
        let _ = write!(
            out,
            ",\"reserved\":[{},{},{}],\"enabled\":{}",
            self.reserved[0], self.reserved[1], self.reserved[2], self.control.enabled
        );
        push_control_tail_json(out, &self.control);
        out.push('}');
    }
}

/// Outcome returned when adding or updating a live `WireGuard` endpoint peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointPeerMutationResult {
    pub tag: Box<str>,
    pub endpoint_type: &'static str,
    pub peer: WireguardPeerView,
    pub kicked_sessions: usize,
    pub warnings: Vec<String>,
}

/// Outcome returned when deleting a live `WireGuard` endpoint peer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EndpointPeerDeleteResult {
    pub tag: Box<str>,
    pub endpoint_type: &'static str,
    pub account_id: Box<str>,
    pub remaining_peers: usize,
    pub kicked_sessions: usize,
}

/// Failure when operating on `/api/v1/inbounds*` or `/api/v1/endpoints*`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum InboundAccountError {
    InboundNotFound(Box<str>),
    EndpointNotFound(Box<str>),
    UserNotFound,
    DeviceBusy,
    DeviceUnavailable,
    DeviceRejected(String),
    DeviceTimedOut,
    DeviceReceiptLost,
    PeerOwnerChanged,
    Validation(String),
    Conflict(String),
    Unsupported(&'static str),
}

#[derive(Clone, Eq, PartialEq)]
pub(super) enum RedactedDigest {
    Proxy {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
    Vless {
        name: Box<str>,
        secret_sha256: [u8; 32],
        flow: VlessFlow,
        control: NativeAccountControl,
    },
    AnyTls {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
    Hysteria2 {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
    Trojan {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
    Shadowsocks {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
    HysteriaRealm {
        name: Box<str>,
        secret_sha256: [u8; 32],
        max_realms: u32,
        control: NativeAccountControl,
    },
    Vmess {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
    Tuic {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
    #[cfg(feature = "experimental-vless-raw-async")]
    Wireguard {
        name: Box<str>,
        secret_sha256: [u8; 32],
        control: NativeAccountControl,
    },
}

#[derive(Eq, PartialEq)]
pub(super) struct InboundSnapshot {
    pub(super) auth_required: Option<bool>,
    pub(super) accounts: BTreeMap<Box<str>, RedactedDigest>,
}

/// Runtime service handles passed when constructing an [`InboundAccountManager`].
pub struct InboundAccountServices {
    pub policy_enforcer: Option<Arc<PolicyEnforcer>>,
    pub stats: DynStatsCollector,
    pub event_bus: Arc<EventBus>,
    pub ntp_clock: Option<Arc<NtpClock>>,
    pub log_runtime: Option<Arc<LogRuntime>>,
}

/// Per-protocol live inbound runtimes and `WireGuard` endpoints wired into [`InboundAccountManager`].
#[derive(Default)]
pub struct InboundAccountRuntimes {
    pub vless: BTreeMap<Box<str>, VlessInboundRuntime>,
    pub anytls: BTreeMap<Box<str>, AnyTlsInboundRuntime>,
    pub hysteria2: BTreeMap<Box<str>, Hysteria2InboundRuntime>,
    pub hysteria_realm: BTreeMap<Box<str>, HysteriaRealmInboundRuntime>,
    pub trojan: BTreeMap<Box<str>, TrojanInboundRuntime>,
    pub vmess: BTreeMap<Box<str>, VmessInboundRuntime>,
    pub shadowsocks: BTreeMap<Box<str>, ShadowsocksInboundRuntime>,
    pub tuic: BTreeMap<Box<str>, TuicInboundRuntime>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub wireguard_endpoints: BTreeMap<Box<str>, Arc<WireguardEndpointRuntime>>,
}

/// Runtime owner coordinating dynamic user CRUD, session kicking, auth-mode safety,
/// and redacted signal-reload diffs across all supported inbounds and `WireGuard` endpoints.
pub struct InboundAccountManager {
    pub(super) order: Vec<Box<str>>,
    pub(super) inbounds: BTreeMap<Box<str>, ManagedInbound>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) endpoints_order: Vec<Box<str>>,
    #[cfg(feature = "experimental-vless-raw-async")]
    pub(super) endpoints: BTreeMap<Box<str>, Arc<WireguardEndpointRuntime>>,
    pub(super) connection_policy: NativeConnectionPolicyPlan,
    pub(super) policy_enforcer: Option<Arc<PolicyEnforcer>>,
    pub(super) stats: DynStatsCollector,
    pub(super) event_bus: Arc<EventBus>,
    pub(super) ntp_clock: Option<Arc<NtpClock>>,
    pub(super) log_runtime: Option<Arc<LogRuntime>>,
}

