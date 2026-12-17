// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

#[cfg(feature = "experimental-vless-raw-async")]
use weneed_config_adapter::{
    ApiNullableUpdate, validate_wireguard_live_peer_create, validate_wireguard_live_peer_patch,
};
use weneed_config_adapter::{
    ApiUserCreateRequest, ApiUserPatchRequest, InboundAccessControl, InboundHandlerPlan,
    InboundListenPlan, NativeAccountControl, ProxyAccountError, VlessFlow,
};

use weneed_platform_net::log_runtime::{format_rfc3339_utc, push_json_str};

use super::types::{
    EndpointPeerDeleteResult, EndpointPeerMutationResult, EndpointSummaryView, InboundAccountError,
    InboundAccountManager, InboundSnapshot, ManagedInbound, RedactedDigest, WireguardPeerView,
};

impl InboundAccountManager {
    #[must_use]
    pub fn list_endpoints(&self) -> Vec<EndpointSummaryView> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let mut out = Vec::with_capacity(self.endpoints_order.len());
            for tag in &self.endpoints_order {
                let Some(rt) = self.endpoints.get(tag) else {
                    continue;
                };
                out.push(EndpointSummaryView {
                    tag: tag.clone(),
                    endpoint_type: "wireguard",
                    accept_inbound: rt.plan().settings.accept_inbound,
                    peer_count: rt.total_peer_count(),
                    enabled_peer_count: rt.enabled_peer_count(),
                });
            }
            out
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        Vec::new()
    }

    /// Lists all live peers of a `WireGuard` endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`InboundAccountError::EndpointNotFound`] if the endpoint tag does not exist.
    pub fn list_endpoint_peers(
        &self,
        tag: &str,
    ) -> Result<(&'static str, Vec<WireguardPeerView>), InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let peers = rt
                .list_live_peers()
                .iter()
                .map(WireguardPeerView::from_plan)
                .collect();
            Ok(("wireguard", peers))
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        {
            Err(InboundAccountError::EndpointNotFound(tag.into()))
        }
    }

    /// Looks up one live `WireGuard` peer by account ID or name.
    ///
    /// # Errors
    ///
    /// Returns [`InboundAccountError::EndpointNotFound`] or [`InboundAccountError::UserNotFound`].
    pub fn get_endpoint_peer(
        &self,
        tag: &str,
        id: &str,
    ) -> Result<WireguardPeerView, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            rt.find_peer_by_id_or_name(id)
                .map(|p| WireguardPeerView::from_plan(&p))
                .ok_or(InboundAccountError::UserNotFound)
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        {
            let _ = id;
            Err(InboundAccountError::EndpointNotFound(tag.into()))
        }
    }

    /// Adds a live peer to a `WireGuard` endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`InboundAccountError`] if the endpoint is missing or peer validation fails.
    pub fn add_endpoint_peer(
        &self,
        tag: &str,
        req: &ApiUserCreateRequest,
    ) -> Result<EndpointPeerMutationResult, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let existing = rt.list_live_peers();
            let (peer, warnings) = validate_wireguard_live_peer_create(
                req,
                rt.plan(),
                &existing,
                &self.connection_policy,
            )
            .map_err(InboundAccountError::Validation)?;
            rt.add_live_peer(peer.clone())
                .map_err(InboundAccountError::Validation)?;
            let view = WireguardPeerView::from_plan(&peer);
            self.publish_endpoint_mutation("create", tag, "wireguard", Some(&view.account_id));
            Ok(EndpointPeerMutationResult {
                tag: tag.into(),
                endpoint_type: "wireguard",
                peer: view,
                kicked_sessions: 0,
                warnings,
            })
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        {
            let _ = req;
            Err(InboundAccountError::EndpointNotFound(tag.into()))
        }
    }

    /// Patches an existing live `WireGuard` peer and revokes sessions when security-sensitive fields change.
    ///
    /// # Errors
    ///
    /// Returns [`InboundAccountError`] if the endpoint/peer is missing or validation fails.
    pub fn patch_endpoint_peer(
        &self,
        tag: &str,
        id: &str,
        req: &ApiUserPatchRequest,
    ) -> Result<EndpointPeerMutationResult, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let now_ms = self.now_ms();
            let existing = rt.list_live_peers();
            let idx = existing
                .iter()
                .position(|p| {
                    p.account_id.as_ref() == id || (!p.name.is_empty() && p.name.as_ref() == id)
                })
                .ok_or(InboundAccountError::UserNotFound)?;
            let (updated, warnings) = validate_wireguard_live_peer_patch(
                req,
                rt.plan(),
                idx,
                &existing,
                &self.connection_policy,
            )
            .map_err(InboundAccountError::Validation)?;
            let revoke_sessions = !matches!(req.pre_shared_key, ApiNullableUpdate::Omitted)
                || !updated.control.is_active_at(now_ms)
                || req.allowed_ips.is_some();
            let Some(kicked_in_rt) = rt
                .patch_live_peer(&updated.account_id, updated.clone(), revoke_sessions)
                .map_err(InboundAccountError::Validation)?
            else {
                return Err(InboundAccountError::UserNotFound);
            };
            let kicked_sessions = if revoke_sessions {
                kicked_in_rt.max(self.kick_account_sessions(tag, &updated.account_id))
            } else {
                0
            };
            let view = WireguardPeerView::from_plan(&updated);
            self.publish_endpoint_mutation("update", tag, "wireguard", Some(&view.account_id));
            Ok(EndpointPeerMutationResult {
                tag: tag.into(),
                endpoint_type: "wireguard",
                peer: view,
                kicked_sessions,
                warnings,
            })
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        {
            let _ = (id, req);
            Err(InboundAccountError::EndpointNotFound(tag.into()))
        }
    }

    /// Deletes a live `WireGuard` peer and kicks its active sessions.
    ///
    /// # Errors
    ///
    /// Returns [`InboundAccountError`] if the endpoint or peer does not exist.
    pub fn delete_endpoint_peer(
        &self,
        tag: &str,
        id: &str,
    ) -> Result<EndpointPeerDeleteResult, InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let target = rt
                .find_peer_by_id_or_name(id)
                .ok_or(InboundAccountError::UserNotFound)?;
            let Some(kicked_in_rt) = rt.remove_live_peer(&target.account_id) else {
                return Err(InboundAccountError::UserNotFound);
            };
            let kicked_sessions =
                kicked_in_rt.max(self.kick_account_sessions(tag, &target.account_id));
            self.publish_endpoint_mutation(
                "delete",
                tag,
                "wireguard",
                Some(&target.account_id),
            );
            Ok(EndpointPeerDeleteResult {
                tag: tag.into(),
                endpoint_type: "wireguard",
                account_id: target.account_id,
                remaining_peers: rt.total_peer_count(),
                kicked_sessions,
            })
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        {
            let _ = id;
            Err(InboundAccountError::EndpointNotFound(tag.into()))
        }
    }

    /// Kicks all active sessions for a live `WireGuard` peer.
    ///
    /// # Errors
    ///
    /// Returns [`InboundAccountError`] if the endpoint or peer does not exist.
    pub fn kick_endpoint_peer(
        &self,
        tag: &str,
        id: &str,
    ) -> Result<(&'static str, Box<str>, usize), InboundAccountError> {
        #[cfg(feature = "experimental-vless-raw-async")]
        {
            let rt = self.get_endpoint(tag)?;
            let peer = rt
                .find_peer_by_id_or_name(id)
                .ok_or(InboundAccountError::UserNotFound)?;
            let kicked = self.kick_account_sessions(tag, &peer.account_id);
            self.publish_endpoint_mutation("kick", tag, "wireguard", Some(&peer.account_id));
            Ok(("wireguard", peer.account_id, kicked))
        }
        #[cfg(not(feature = "experimental-vless-raw-async"))]
        {
            let _ = id;
            Err(InboundAccountError::EndpointNotFound(tag.into()))
        }
    }

    /// A changed account table may be replaced without discarding live changes
    /// only when the candidate contains the complete effective account state.
    #[must_use]
    pub fn same_effective_accounts(&self, candidate: &Self) -> bool {
        if self.inbounds.len() != candidate.inbounds.len() {
            return false;
        }
        for (tag, current) in &self.inbounds {
            let Some(next) = candidate.inbounds.get(tag) else { return false };
            if std::mem::discriminant(current) != std::mem::discriminant(next) {
                return false;
            }
            if let (ManagedInbound::Proxy { protocol: left, .. }, ManagedInbound::Proxy { protocol: right, .. }) = (current, next)
                && left != right
            {
                return false;
            }
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        if self.endpoints.len() != candidate.endpoints.len() || self.endpoints.keys().any(|tag| {
            self.inbounds.contains_key(format!("endpoint:{tag}").as_str()) ||
                !candidate.endpoints.contains_key(tag)
        }) {
            return false;
        }
        self.snapshot_all_redacted() == candidate.snapshot_all_redacted()
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Collects uniform redacted digest snapshots across all 10 supported inbound and endpoint protocols"
    )]
    pub(super) fn snapshot_all_redacted(&self) -> BTreeMap<Box<str>, InboundSnapshot> {
        let mut out = BTreeMap::new();
        for (tag, inbound) in &self.inbounds {
            let snap = match inbound {
                ManagedInbound::Proxy { store, .. } => {
                    let (auth_req, raw_map) = store.redacted_digests();
                    let accounts = raw_map
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, control))| {
                            (
                                account_id,
                                RedactedDigest::Proxy {
                                    name,
                                    secret_sha256,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: Some(auth_req),
                        accounts,
                    }
                }
                ManagedInbound::Vless { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, flow, control))| {
                            (
                                account_id,
                                RedactedDigest::Vless {
                                    name,
                                    secret_sha256,
                                    flow,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
                ManagedInbound::AnyTls { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, control))| {
                            (
                                account_id,
                                RedactedDigest::AnyTls {
                                    name,
                                    secret_sha256,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
                ManagedInbound::Hysteria2 { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, control))| {
                            (
                                account_id,
                                RedactedDigest::Hysteria2 {
                                    name,
                                    secret_sha256,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
                ManagedInbound::Trojan { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, control))| {
                            (
                                account_id,
                                RedactedDigest::Trojan {
                                    name,
                                    secret_sha256,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
                ManagedInbound::Shadowsocks { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, control))| {
                            (
                                account_id,
                                RedactedDigest::Shadowsocks {
                                    name,
                                    secret_sha256,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
                ManagedInbound::HysteriaRealm { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, max_realms, control))| {
                            (
                                account_id,
                                RedactedDigest::HysteriaRealm {
                                    name,
                                    secret_sha256,
                                    max_realms,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
                ManagedInbound::Vmess { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, control))| {
                            (
                                account_id,
                                RedactedDigest::Vmess {
                                    name,
                                    secret_sha256,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
                ManagedInbound::Tuic { runtime, .. } => {
                    let accounts = runtime
                        .snapshot_digest_map()
                        .into_iter()
                        .map(|(account_id, (name, secret_sha256, control))| {
                            (
                                account_id,
                                RedactedDigest::Tuic {
                                    name,
                                    secret_sha256,
                                    control,
                                },
                            )
                        })
                        .collect();
                    InboundSnapshot {
                        auth_required: None,
                        accounts,
                    }
                }
            };
            out.insert(tag.clone(), snap);
        }
        #[cfg(feature = "experimental-vless-raw-async")]
        for (tag, runtime) in &self.endpoints {
            let accounts = runtime
                .snapshot_digest_map()
                .into_iter()
                .map(|(account_id, (name, secret_sha256, control))| {
                    (
                        account_id,
                        RedactedDigest::Wireguard {
                            name,
                            secret_sha256,
                            control,
                        },
                    )
                })
                .collect();
            out.insert(
                format!("endpoint:{tag}").into_boxed_str(),
                InboundSnapshot {
                    auth_required: None,
                    accounts,
                },
            );
        }
        out
    }

    /// Formats a redacted high-visibility signal reload diff warning.
    /// Lists only `(inboundTag, accountId, name)` without raw passwords or 36-char UUIDs.
    #[must_use]
    pub fn format_signal_reload_diff_warning(prev: Option<&Self>, next: Option<&Self>) -> String {
        let (Some(prev), Some(next)) = (prev, next) else {
            return "signal reload overwrote unsynchronized runtime mutations".to_owned();
        };
        let prev_map = prev.snapshot_all_redacted();
        let next_map = next.snapshot_all_redacted();
        let mut all_tags = BTreeSet::new();
        all_tags.extend(prev_map.keys().cloned());
        all_tags.extend(next_map.keys().cloned());

        let mut restored = Vec::new();
        let mut removed = Vec::new();
        let mut modified = Vec::new();

        for tag in all_tags {
            let prev_in = prev_map.get(&tag);
            let next_in = next_map.get(&tag);
            if let (Some(p), Some(n)) = (prev_in, next_in)
                && let (Some(pa), Some(na)) = (p.auth_required, n.auth_required)
                && pa != na
            {
                modified.push(format!("{tag}/authRequired({pa}->{na})"));
            }
            let empty_map = BTreeMap::new();
            let p_accounts = prev_in.map_or(&empty_map, |i| &i.accounts);
            let n_accounts = next_in.map_or(&empty_map, |i| &i.accounts);
            let mut all_ids = BTreeSet::new();
            all_ids.extend(p_accounts.keys().cloned());
            all_ids.extend(n_accounts.keys().cloned());
            for id in all_ids {
                match (p_accounts.get(&id), n_accounts.get(&id)) {
                    (None, Some(n_acc)) => {
                        restored.push(format_redacted_account_label(&tag, &id, n_acc.display_name()));
                    }
                    (Some(p_acc), None) => {
                        removed.push(format_redacted_account_label(&tag, &id, p_acc.display_name()));
                    }
                    (Some(p_acc), Some(n_acc)) if p_acc != n_acc => {
                        modified.push(format_redacted_account_label(&tag, &id, n_acc.display_name()));
                    }
                    _ => {}
                }
            }
        }

        if restored.is_empty() && removed.is_empty() && modified.is_empty() {
            return "signal reload overwrote unsynchronized runtime mutations".to_owned();
        }
        let mut parts = Vec::new();
        if !restored.is_empty() {
            parts.push(format!("restored=[{}]", restored.join(", ")));
        }
        if !removed.is_empty() {
            parts.push(format!("removed=[{}]", removed.join(", ")));
        }
        if !modified.is_empty() {
            parts.push(format!("modified=[{}]", modified.join(", ")));
        }
        format!(
            "signal reload overwrote unsynchronized runtime mutations: {}",
            parts.join("; ")
        )
    }
}

impl RedactedDigest {
    pub(super) fn display_name(&self) -> &str {
        match self {
            Self::Proxy { name, .. }
            | Self::Vless { name, .. }
            | Self::AnyTls { name, .. }
            | Self::Hysteria2 { name, .. }
            | Self::HysteriaRealm { name, .. }
            | Self::Trojan { name, .. }
            | Self::Vmess { name, .. }
            | Self::Shadowsocks { name, .. }
            | Self::Tuic { name, .. } => name,
            #[cfg(feature = "experimental-vless-raw-async")]
            Self::Wireguard { name, .. } => name,
        }
    }
}

pub(super) fn format_redacted_account_label(tag: &str, account_id: &str, name: &str) -> String {
    if name.is_empty() {
        format!("{tag}/{account_id}")
    } else {
        format!("{tag}/{account_id}({name})")
    }
}

pub(super) fn map_proxy_err(err: ProxyAccountError) -> InboundAccountError {
    match err {
        ProxyAccountError::NotFound => InboundAccountError::UserNotFound,
        ProxyAccountError::Validation(msg) => InboundAccountError::Validation(msg),
    }
}

pub(super) const fn vless_flow_str(flow: VlessFlow) -> &'static str {
    match flow {
        VlessFlow::None => "",
        VlessFlow::Vision => "vision",
        VlessFlow::VisionUdp443 => "vision-udp443",
    }
}

pub(super) fn push_control_tail_json(out: &mut String, control: &NativeAccountControl) {
    push_opt_timestamp_fields(out, "notBefore", control.not_before_unix_ms);
    push_opt_timestamp_fields(out, "expiresAt", control.expires_at_unix_ms);
    out.push_str(",\"policy\":");
    match control.policy.as_deref() {
        Some(p) => push_json_str(out, p),
        None => out.push_str("null"),
    }
}

pub(super) fn push_opt_timestamp_fields(out: &mut String, field: &str, ts_ms: Option<i64>) {
    let _ = write!(out, ",\"{field}\":");
    match ts_ms {
        None => {
            let _ = write!(out, "null,\"{field}Ms\":null");
        }
        Some(ms) => {
            if let Ok(ms_u64) = u64::try_from(ms)
                && let Some(st) = UNIX_EPOCH.checked_add(Duration::from_millis(ms_u64))
            {
                let formatted = format_rfc3339_utc(st);
                push_json_str(out, &formatted);
            } else {
                out.push_str("null");
            }
            let _ = write!(out, ",\"{field}Ms\":{ms}");
        }
    }
}

pub(super) fn ip_ac_externally_reachable(ip: IpAddr, ac: Option<&Arc<InboundAccessControl>>) -> bool {
    if ip.is_loopback() {
        return false;
    }
    let sample_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let sample_v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
    match ac {
        None => true,
        Some(control) => match ip {
            IpAddr::V4(v4) if !v4.is_unspecified() => control.allows(sample_v4),
            IpAddr::V6(v6) if !v6.is_unspecified() => control.allows(sample_v6),
            _ => control.allows(sample_v4) || control.allows(sample_v6),
        },
    }
}

pub(super) fn is_inbound_externally_reachable(inbound: &InboundHandlerPlan) -> bool {
    let primary_external = match inbound.listen() {
        InboundListenPlan::Localhost => false,
        InboundListenPlan::Ip(ip) => ip_ac_externally_reachable(*ip, inbound.access_control()),
        InboundListenPlan::Any => {
            ip_ac_externally_reachable(IpAddr::V4(Ipv4Addr::UNSPECIFIED), inbound.access_control())
                || ip_ac_externally_reachable(
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    inbound.access_control(),
                )
        }
    };
    primary_external
        || inbound
            .additional_tcp_listeners()
            .iter()
            .any(|l| ip_ac_externally_reachable(l.address.ip(), l.access_control.as_ref()))
}
