// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(feature = "udp-relay")]
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::Ordering as AtomicOrdering;
use std::time::Duration;
#[cfg(feature = "udp-relay")]
use std::time::Instant;

use weneed_config_adapter::{
    InboundAccessControl, NativeAccountControl, WireguardAmneziaPlan, WireguardCpsToken,
    WireguardInclusiveRange, WireguardListenPlan, WireguardPeerPlan, WireguardSignaturePacketPlan,
};
#[cfg(feature = "udp-relay")]
use weneed_reality_server_flight::CancellationToken;
#[cfg(feature = "udp-relay")]
use weneed_routing_core::Destination;
use weneed_routing_core::{Host, IpPrefix};

use super::super::allowed_ips::WgCidr;
use super::super::device::{PreHandshakeIpFilter, WgPeerSpec};
#[cfg(feature = "udp-relay")]
use super::super::device::WgDeviceHandle;
use super::super::protocol::{AmneziaWireConfig, CpsToken, InclusiveRange, SignaturePacketSpec};
use super::types::{LivePeerEntry, WireguardEndpointRuntime, format_host, format_ip_prefix};
#[cfg(feature = "udp-relay")]
use crate::dial_detour_hooks::DetourDialer;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::UdpDispatchError;

impl WireguardEndpointRuntime {
    #[must_use]
    pub fn total_peer_count(&self) -> usize {
        self.peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_account
            .len()
    }

    #[must_use]
    pub fn enabled_peer_count(&self) -> usize {
        let now_ms = self.ntp_clock.now_unix_ms();
        self.peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_account
            .values()
            .filter(|e| e.plan.control.is_active_at(now_ms))
            .count()
    }

    #[must_use]
    pub fn snapshot_digest_map(
        &self,
    ) -> std::collections::BTreeMap<Box<str>, (Box<str>, [u8; 32], NativeAccountControl)> {
        let guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .by_account
            .iter()
            .map(|(account_id, entry)| {
                let p = &entry.plan;
                let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
                ctx.update(b"weneed-wireguard-peer-digest-v1:");
                ctx.update(&p.public_key);
                ctx.update(&[u8::from(p.has_preshared_key)]);
                ctx.update(p.preshared_key.as_bytes());
                match &p.endpoint {
                    Some(ep) => {
                        ctx.update(&[1]);
                        ctx.update(format_host(&ep.address).as_bytes());
                        ctx.update(&ep.port.to_le_bytes());
                    }
                    None => ctx.update(&[0]),
                }
                for cidr in &p.allowed_ips {
                    ctx.update(format_ip_prefix(cidr).as_bytes());
                    ctx.update(&[0]);
                }
                ctx.update(&p.persistent_keepalive_secs.min.to_le_bytes());
                ctx.update(&p.persistent_keepalive_secs.max.to_le_bytes());
                ctx.update(&p.reserved);
                let d = ctx.finish();
                let mut sha = [0u8; 32];
                sha.copy_from_slice(d.as_ref());
                (
                    account_id.clone(),
                    (p.name.clone(), sha, p.control.clone()),
                )
            })
            .collect()
    }

    #[must_use]
    pub fn list_live_peers(&self) -> Vec<WireguardPeerPlan> {
        let guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<WireguardPeerPlan> = guard
            .by_account
            .values()
            .map(|e| e.plan.clone())
            .collect();
        out.sort_by(|a, b| a.account_id.cmp(&b.account_id));
        out
    }

    #[must_use]
    pub fn find_peer_by_id_or_name(&self, id: &str) -> Option<WireguardPeerPlan> {
        let guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.by_account.get(id) {
            return Some(entry.plan.clone());
        }
        guard
            .by_account
            .values()
            .find(|e| !e.plan.name.is_empty() && e.plan.name.as_ref() == id)
            .map(|e| e.plan.clone())
    }

    pub fn validate_add_peer(&self, new_peer: &WireguardPeerPlan) -> Result<(), String> {
        let guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.by_account.contains_key(&new_peer.account_id) {
            return Err("duplicate WireGuard peer publicKey on endpoint".to_owned());
        }
        if new_peer.public_key == self.plan.settings.local_public_key {
            return Err("WireGuard peer publicKey matches local privateKey".to_owned());
        }
        if self.plan.settings.amnezia.mutates_wire_headers() && new_peer.reserved != [0, 0, 0] {
            return Err("WARP reserved cannot coexist with AmneziaWG wire header mutations".to_owned());
        }
        let existing_cidrs: std::collections::HashSet<IpPrefix> = guard
            .by_account
            .values()
            .flat_map(|e| e.plan.allowed_ips.iter().copied())
            .collect();
        for cidr in &new_peer.allowed_ips {
            if existing_cidrs.contains(cidr) {
                return Err(format!(
                    "WireGuard peer allowedIps collides with another peer on {}",
                    format_ip_prefix(cidr)
                ));
            }
        }
        Ok(())
    }

    pub fn add_live_peer(&self, peer: WireguardPeerPlan) -> Result<(), String> {
        self.validate_add_peer(&peer)?;
        let has_domain_endpoint = peer
            .endpoint
            .as_ref()
            .is_some_and(|e| matches!(e.address, Host::Domain(_)));
        let mut spec = peer_plan_to_spec(&peer)?;
        if self.plan.dial.options.detour_index.is_none()
            && let Some(ep) = spec.endpoint
        {
            spec.endpoint = Some(
                self.resolve_peer_endpoint_addr(ep)
                    .map_err(|err| err.to_string())?,
            );
        }
        {
            let mut guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.by_account.insert(
                peer.account_id.clone(),
                LivePeerEntry {
                    peer_id: None,
                    plan: peer,
                    cancels: Vec::new(),
                },
            );
        }
        if let Some(handle) = self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            handle.try_add_peer(spec);
            if has_domain_endpoint {
                self.endpoint_refresh_notify.notify_one();
            }
        }
        Ok(())
    }

    pub fn patch_live_peer(
        &self,
        account_id: &str,
        updated: WireguardPeerPlan,
        revoke_sessions: bool,
    ) -> Result<Option<usize>, String> {
        if self.plan.settings.amnezia.mutates_wire_headers() && updated.reserved != [0, 0, 0] {
            return Err("WARP reserved cannot coexist with AmneziaWG wire header mutations".to_owned());
        }
        let mut spec = peer_plan_to_spec(&updated)?;
        if self.plan.dial.options.detour_index.is_none()
            && let Some(ep) = spec.endpoint
        {
            spec.endpoint = Some(
                self.resolve_peer_endpoint_addr(ep)
                    .map_err(|err| err.to_string())?,
            );
        }
        let has_domain_endpoint = updated
            .endpoint
            .as_ref()
            .is_some_and(|e| matches!(e.address, Host::Domain(_)));
        let resolved_ep = spec.endpoint;
        let pk = updated.public_key;
        let kicked = {
            let mut guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (other_id, other_entry) in &guard.by_account {
                if other_id.as_ref() == account_id {
                    continue;
                }
                for cidr in &updated.allowed_ips {
                    if other_entry.plan.allowed_ips.contains(cidr) {
                        return Err(format!(
                            "WireGuard peer allowedIps collides with another peer on {}",
                            format_ip_prefix(cidr)
                        ));
                    }
                }
            }
            let Some(entry) = guard.by_account.get_mut(account_id) else {
                return Ok(None);
            };
            entry.plan = updated;
            if revoke_sessions || !entry.plan.control.is_active_at(self.ntp_clock.now_unix_ms()) {
                let count = entry.cancels.len();
                for tok in entry.cancels.drain(..) {
                    tok.cancel();
                }
                count
            } else {
                0
            }
        };
        if let Some(handle) = self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            handle.try_update_peer(spec, revoke_sessions);
            if let Some(addr) = resolved_ep {
                let h = handle.clone();
                let rt = tokio::runtime::Handle::try_current().ok().or_else(|| {
                    self.runtime_handle
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .clone()
                });
                if let Some(rt) = rt {
                    rt.spawn(async move {
                        h.update_peer_endpoint(pk, addr).await;
                    });
                }
            } else if has_domain_endpoint {
                self.endpoint_refresh_notify.notify_one();
            }
        }
        Ok(Some(kicked))
    }

    pub fn remove_live_peer(&self, account_id: &str) -> Option<usize> {
        let removed_kicked = {
            let mut guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut entry = guard.by_account.remove(account_id)?;
            let count = entry.cancels.len();
            for tok in entry.cancels.drain(..) {
                tok.cancel();
            }
            if let Some(pid) = entry.peer_id {
                guard.by_peer_id.remove(&pid);
            }
            count
        };
        if let Some(handle) = self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            handle.try_remove_peer(account_id);
        }
        Some(removed_kicked)
    }

    pub fn kick_live_peer(&self, account_id: &str) -> usize {
        let kicked = {
            let mut guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.by_account.get_mut(account_id) else {
                return 0;
            };
            let count = entry.cancels.len();
            for tok in entry.cancels.drain(..) {
                tok.cancel();
            }
            count
        };
        if let Some(handle) = self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            handle.try_kick_account(account_id);
        }
        kicked
    }

    /// Retire all endpoint resources. A dropped drain can be resumed by the owner.
    pub async fn stop_and_drain(&self, shutdown_timeout: Duration) -> bool {
        // Serialize start, shutdown and the final removal of the active state.
        let mut running = self.running.lock().await;
        drop(self.prepared_sockets.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner).take());
        *self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .stack_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .runtime_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        self.bound_outer_addrs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        let Some(state) = running.as_mut() else {
            return true;
        };
        state.stop.cancel();
        let shutdown = state.shutdown.get_or_insert_with(|| {
            super::super::shutdown::Shutdown::new(shutdown_timeout)
        });
        shutdown.drain(&mut state.tasks).await;
        state.device.drain(shutdown).await;
        let clean = shutdown.clean();
        *running = None;
        clean
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn has_v6_outer_socket(&self) -> bool {
        self.has_v6_outer.load(AtomicOrdering::Acquire)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn bound_outer_addrs_for_test(&self) -> Vec<SocketAddr> {
        self.bound_outer_addrs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn list_live_peers_for_test(&self) -> Vec<super::super::device::WgPeerSnapshot> {
        let handle = self
            .device_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match handle {
            Some(h) => h.list_peers().await,
            None => Vec::new(),
        }
    }
}

#[cfg(feature = "udp-relay")]
fn is_local_unreachable_tun_udp_error(err: &UdpDispatchError) -> bool {
    match err {
        UdpDispatchError::Io(kind) => crate::dial_failover::is_local_unreachable_io_error_kind(*kind),
        UdpDispatchError::Platform(p) => crate::dial_failover::is_local_unreachable_platform_error(p),
        UdpDispatchError::Dispatch(crate::TcpDispatchError::Platform(p)) => {
            crate::dial_failover::is_local_unreachable_platform_error(p)
        }
        UdpDispatchError::Selected { error, .. } => is_local_unreachable_tun_udp_error(error),
        _ => false,
    }
}

#[cfg(feature = "udp-relay")]
pub(super) async fn run_detour_outer_pump(
    detour: DetourDialer,
    mut outbound_rx: tokio::sync::mpsc::Receiver<(usize, SocketAddr, Vec<u8>)>,
    inbound_tx: tokio::sync::mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
    device_handle: WgDeviceHandle,
    stop: CancellationToken,
    parent_cancel: CancellationToken,
) {
    let mut active: HashMap<SocketAddr, (u64, tokio::sync::mpsc::Sender<Vec<u8>>)> = HashMap::new();
    let mut next_gen: u64 = 1;
    let mut pumps: tokio::task::JoinSet<(SocketAddr, u64)> = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = parent_cancel.cancelled() => break,
            () = stop.cancelled() => break,
            Some(joined) = pumps.join_next(), if !pumps.is_empty() => {
                if let Ok((gone, gone_gen)) = joined
                    && active
                        .get(&gone)
                        .is_some_and(|(cur_gen, _)| *cur_gen == gone_gen)
                {
                    active.remove(&gone);
                }
            }
            item = outbound_rx.recv() => {
                let Some((sock_idx, dst_addr, payload)) = item else { break };
                let payload = if let Some((_, tx)) = active.get(&dst_addr) {
                    match tx.try_send(payload) {
                        Ok(()) | Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => continue,
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(returned)) => {
                            active.remove(&dst_addr);
                            returned
                        }
                    }
                } else {
                    payload
                };
                let deadline = Instant::now() + Duration::from_secs(10);
                let target = Destination::new(
                    weneed_routing_core::Network::Udp,
                    Host::Ip(dst_addr.ip()),
                    dst_addr.port(),
                );
                let open = match detour.open_udp(target, deadline, stop.clone()).await {
                    Ok(open) => open,
                    Err(err) => {
                        if crate::dial_failover::is_local_unreachable_platform_error(&err) {
                            device_handle.try_report_outer_send_unreachable(dst_addr);
                        }
                        continue;
                    }
                };
                let Some(conn) = open.connection else {
                    continue;
                };
                let permit = open.stream;
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
                if tx.try_send(payload).is_err() {
                    continue;
                }
                let pump_gen = next_gen;
                next_gen = next_gen.wrapping_add(1).max(1);
                active.insert(dst_addr, (pump_gen, tx));
                let in_tx = inbound_tx.clone();
                let handle_c = device_handle.clone();
                let stop_c = stop.clone();
                pumps.spawn(async move {
                    let _permit = permit;
                    let (mut reader, mut writer) = conn.split();
                    loop {
                        tokio::select! {
                            biased;
                            () = stop_c.cancelled() => break,
                            pkt = rx.recv() => {
                                let Some(pkt) = pkt else { break };
                                if let Err(err) = writer.send(&pkt).await {
                                    if is_local_unreachable_tun_udp_error(&err) {
                                        handle_c.try_report_outer_send_unreachable(dst_addr);
                                    }
                                    break;
                                }
                            }
                            res = reader.recv() => {
                                match res {
                                    Ok(pkt) => {
                                        if in_tx.send((sock_idx, dst_addr, pkt)).await.is_err() {
                                            break;
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    if writer.finish().await.is_err() {
                        // Detour UDP writer already closed.
                    }
                    (dst_addr, pump_gen)
                });
            }
        }
    }
    active.clear();
    pumps.abort_all();
    while pumps.join_next().await.is_some() {}
}

pub(super) fn build_pre_handshake_filter(listen: &[WireguardListenPlan]) -> Option<PreHandshakeIpFilter> {
    if listen.iter().all(|l| l.access_control.is_none()) {
        return None;
    }
    let acls: Vec<Option<Arc<InboundAccessControl>>> =
        listen.iter().map(|l| l.access_control.clone()).collect();
    Some(Arc::new(move |sock_idx: usize, src_ip: IpAddr| {
        let Some(Some(acl)) = acls.get(sock_idx) else {
            return true;
        };
        acl.allows(src_ip.to_canonical())
    }))
}

pub(super) fn convert_range(r: WireguardInclusiveRange) -> InclusiveRange {
    InclusiveRange::range(r.min, r.max)
}

pub(super) fn convert_sig_packet(spec: &WireguardSignaturePacketPlan) -> SignaturePacketSpec {
    let tokens = spec
        .tokens
        .iter()
        .map(|tok| match tok {
            WireguardCpsToken::StaticBytes(b) => CpsToken::StaticBytes(b.to_vec()),
            WireguardCpsToken::RandomBytes(n) => CpsToken::RandomBytes(*n),
            WireguardCpsToken::RandomDigits(n) => CpsToken::RandomDigits(*n),
            WireguardCpsToken::RandomChars(n) => CpsToken::RandomChars(*n),
            WireguardCpsToken::UnixTimestampBE => CpsToken::UnixTimestampBE,
        })
        .collect();
    SignaturePacketSpec { tokens }
}

pub(super) fn amnezia_plan_to_config(plan: &WireguardAmneziaPlan) -> AmneziaWireConfig {
    let (junk_count, junk_min_bytes, junk_max_bytes) = plan
        .junk
        .map_or((0, 0, 0), |j| (j.count, j.min_bytes, j.max_bytes));
    AmneziaWireConfig {
        junk_count,
        junk_min_bytes,
        junk_max_bytes,
        s1_init_padding: plan.paddings.init_bytes,
        s2_response_padding: plan.paddings.response_bytes,
        s3_cookie_padding: plan.paddings.cookie_bytes,
        s4_transport_padding: plan.paddings.transport_bytes,
        h1_init: convert_range(plan.headers.init),
        h2_response: convert_range(plan.headers.response),
        h3_cookie: convert_range(plan.headers.cookie),
        h4_transport: convert_range(plan.headers.transport),
        signature_packets: plan
            .signature_packets
            .iter()
            .map(convert_sig_packet)
            .collect(),
        header_protection_key: plan.header_protection_key.as_ref().map(|k| *k.as_bytes()),
        content_padding_bytes: plan.content_padding_bytes.map(convert_range),
        random_trailers: plan.random_trailers,
        disable_cookies: plan.disable_cookies,
        rekey_after_secs: convert_range(plan.timings.rekey_after_secs),
        rekey_timeout_secs: convert_range(plan.timings.rekey_timeout_secs),
        reject_after_secs: convert_range(plan.timings.reject_after_secs),
        keepalive_timeout_secs: convert_range(plan.timings.keepalive_timeout_secs),
        max_handshake_attempts: convert_range(plan.timings.max_handshake_attempts),
    }
}

pub(super) fn peer_plan_to_spec(plan: &WireguardPeerPlan) -> Result<WgPeerSpec, String> {
    let endpoint = plan.endpoint.as_ref().and_then(|ep| match ep.address {
        Host::Ip(ip) => Some(SocketAddr::new(ip, ep.port)),
        Host::Domain(_) => None,
    });
    let allowed_ips = plan
        .allowed_ips
        .iter()
        .map(|prefix| WgCidr::from_ip_prefix(prefix.network(), prefix.prefix_len()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(WgPeerSpec {
        remote_public: plan.public_key,
        preshared_key: *plan.preshared_key.as_bytes(),
        endpoint,
        allowed_ips,
        persistent_keepalive: convert_range(plan.persistent_keepalive_secs),
        reserved: plan.reserved,
        name: plan.name.clone(),
        account_id: plan.account_id.clone(),
        enabled: plan.control.enabled,
        not_before_unix_ms: plan.control.not_before_unix_ms,
        expires_at_unix_ms: plan.control.expires_at_unix_ms,
    })
}

