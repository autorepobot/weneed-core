// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::super::allowed_ips::AllowedIpsTable;
use super::super::crypto::{
    Tai64nClock, WgCryptoError, WgSecretKey, fill_random, sample_u64_inclusive,
};
use super::super::protocol::{
    AmneziaWireConfig, CookieChecker, DecodedPacket, MSG_TYPE_COOKIE_REPLY, REJECT_AFTER_MESSAGES,
    WgPeerProtocol, build_initiation_datagrams, build_response_datagram,
    consume_initiation_message, consume_response_message, decode_outer_packet, extract_ip_packet,
    ip_cookie_bytes, seal_transport_packet, wrap_control_message,
};
use super::super::stack::WgVirtualStackHandle;
use super::crypto_actor::{
    WgSocketMeta, extract_dst_ip, extract_src_ip, peer_spec_active, select_outbound_socket,
    try_open_with_keypairs,
};
use super::endpoint_failover::{
    LocalUnreachableDecision, PeerEndpointFailover, canonicalize_socket_addr,
};
use super::handle::{
    DeviceCmd, MAX_STAGED_PACKETS_PER_PEER, PreHandshakeIpFilter, SharedCounters, WgPeerSnapshot,
    WgPeerSpec, WgUdpNoiseConfig,
};

pub(super) struct PeerRuntimeEntry {
    pub(super) peer_id: u32,
    pub(super) proto: WgPeerProtocol,
    pub(super) spec: WgPeerSpec,
    pub(super) endpoint_failover: PeerEndpointFailover,
    pub(super) sticky_socket_idx: Option<usize>,
    pub(super) staged_packets: VecDeque<Vec<u8>>,
    pub(super) last_sent_pkt: Option<Instant>,
    pub(super) last_sent_auth_pkt: Option<Instant>,
    pub(super) last_recv_auth_pkt: Option<Instant>,
    pub(super) need_keepalive_reply: bool,
    pub(super) keepalive_reply_timeout: Duration,
    pub(super) handshake_attempts: u32,
    pub(super) next_handshake_deadline: Option<Instant>,
    pub(super) keepalive_interval: Duration,
    pub(super) next_keepalive_deadline: Option<Instant>,
    pub(super) last_noise_burst_at: Option<Instant>,
    pub(super) next_noise_reset: Option<Duration>,
}

pub(super) struct DeviceEngine {
    pub(super) local_static: WgSecretKey,
    pub(super) local_public: [u8; 32],
    pub(super) amnezia: AmneziaWireConfig,
    pub(super) accept_inbound: bool,
    pub(super) stack: WgVirtualStackHandle,
    pub(super) pre_handshake_filter: Option<PreHandshakeIpFilter>,
    pub(super) ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
    pub(super) counters: Arc<SharedCounters>,
    pub(super) udp_noise: Option<WgUdpNoiseConfig>,
    pub(super) cookie_checker: CookieChecker,
    pub(super) tai64n: Tai64nClock,
    pub(super) allowed_ips: AllowedIpsTable,
    pub(super) peers: Vec<Option<PeerRuntimeEntry>>,
    pub(super) id_to_slot: HashMap<u32, usize>,
    pub(super) pubkey_to_slot: HashMap<[u8; 32], usize>,
    pub(super) local_index_to_slot: HashMap<u32, usize>,
    pub(super) next_peer_id: u32,
    pub(super) socket_local_addrs: Vec<WgSocketMeta>,
    pub(super) last_handshake_burst_at: Option<Instant>,
    pub(super) endpoint_refresh_notify: Option<Arc<tokio::sync::Notify>>,
}

impl DeviceEngine {
    #[allow(
        clippy::too_many_arguments,
        reason = "constructs internal DeviceEngine from validated device configuration parts"
    )]
    pub(super) fn new(
        local_static: WgSecretKey,
        local_public: [u8; 32],
        amnezia: AmneziaWireConfig,
        accept_inbound: bool,
        stack: WgVirtualStackHandle,
        pre_handshake_filter: Option<PreHandshakeIpFilter>,
        ntp_clock: Option<Arc<crate::ntp_sync::NtpClock>>,
        counters: Arc<SharedCounters>,
        udp_noise: Option<WgUdpNoiseConfig>,
        endpoint_refresh_notify: Option<Arc<tokio::sync::Notify>>,
    ) -> Self {
        let cookie_checker = CookieChecker::new(&local_public);
        Self {
            local_static,
            local_public,
            amnezia,
            accept_inbound,
            stack,
            pre_handshake_filter,
            ntp_clock,
            counters,
            udp_noise,
            cookie_checker,
            tai64n: Tai64nClock::new(),
            allowed_ips: AllowedIpsTable::new(),
            peers: Vec::new(),
            id_to_slot: HashMap::new(),
            pubkey_to_slot: HashMap::new(),
            local_index_to_slot: HashMap::new(),
            next_peer_id: 1,
            socket_local_addrs: Vec::new(),
            last_handshake_burst_at: None,
            endpoint_refresh_notify,
        }
    }

    pub(super) fn effective_now_unix_ms(&self) -> i64 {
        if let Some(clock) = &self.ntp_clock {
            clock.now_unix_ms()
        } else {
            crate::ntp_sync::system_now_unix_ms()
        }
    }

    pub(super) fn is_peer_active(&self, entry: &PeerRuntimeEntry) -> bool {
        peer_spec_active(&entry.spec, self.accept_inbound, self.effective_now_unix_ms())
    }

    pub(super) fn add_peer_inner(&mut self, spec: WgPeerSpec) -> Result<u32, String> {
        if spec.remote_public == self.local_public {
            return Err("WireGuard peer publicKey matches local publicKey (self-peer)".to_owned());
        }
        if self.pubkey_to_slot.contains_key(&spec.remote_public) {
            return Err("duplicate WireGuard peer publicKey on endpoint".to_owned());
        }
        if spec.allowed_ips.is_empty() {
            return Err("WireGuard peer allowedIps cannot be empty".to_owned());
        }
        let peer_id = self.next_peer_id;
        self.next_peer_id = self.next_peer_id.wrapping_add(1).max(1);

        self.allowed_ips
            .insert_peer_cidrs(peer_id, &spec.allowed_ips)?;

        let proto = match WgPeerProtocol::new(
            peer_id,
            &self.local_static,
            spec.remote_public,
            spec.preshared_key,
            spec.reserved,
        ) {
            Ok(p) => p,
            Err(e) => {
                self.allowed_ips.remove_peer(peer_id);
                return Err(format!("invalid WireGuard peer publicKey: {e}"));
            }
        };

        let mut spec = spec;
        spec.endpoint = spec.endpoint.map(canonicalize_socket_addr);
        let endpoint_failover = PeerEndpointFailover::from_static_endpoint(spec.endpoint);
        let ka_secs = spec.persistent_keepalive.sample();
        let entry = PeerRuntimeEntry {
            peer_id,
            proto,
            spec,
            endpoint_failover,
            sticky_socket_idx: None,
            staged_packets: VecDeque::new(),
            last_sent_pkt: None,
            last_sent_auth_pkt: None,
            last_recv_auth_pkt: None,
            need_keepalive_reply: false,
            keepalive_reply_timeout: Duration::from_secs(self.amnezia.keepalive_timeout_secs.sample().max(1)),
            handshake_attempts: 0,
            next_handshake_deadline: None,
            keepalive_interval: Duration::from_secs(ka_secs),
            next_keepalive_deadline: (ka_secs > 0).then(|| Instant::now() + Duration::from_secs(ka_secs)),
            last_noise_burst_at: None,
            next_noise_reset: None,
        };

        let slot = self.peers.len();
        self.pubkey_to_slot.insert(entry.spec.remote_public, slot);
        self.id_to_slot.insert(peer_id, slot);
        self.peers.push(Some(entry));
        Ok(peer_id)
    }

    pub(super) fn alloc_local_index(&self) -> Result<u32, WgCryptoError> {
        for _ in 0..64 {
            let mut b = [0u8; 4];
            fill_random(&mut b)?;
            let idx = u32::from_le_bytes(b);
            if idx != 0 && !self.local_index_to_slot.contains_key(&idx) {
                return Ok(idx);
            }
        }
        Err(WgCryptoError::RandomFailure)
    }

    pub(super) fn pick_outbound_socket(&self, entry: &PeerRuntimeEntry, dst: SocketAddr) -> usize {
        select_outbound_socket(&self.socket_local_addrs, entry.sticky_socket_idx, dst)
    }

    pub(super) async fn send_handshake_initiation(
        &mut self,
        slot: usize,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
    ) {
        let Ok(new_idx) = self.alloc_local_index() else {
            return;
        };
        let Some(Some(entry)) = self.peers.get_mut(slot) else {
            return;
        };
        if !entry.spec.enabled {
            return;
        }
        let Some(endpoint) = entry.spec.endpoint else {
            return;
        };
        let old_idx = entry.proto.handshake.local_index;
        let sock_idx = select_outbound_socket(&self.socket_local_addrs, entry.sticky_socket_idx, endpoint);
        let Ok(packets) = build_initiation_datagrams(
            &self.local_static,
            &self.local_public,
            &mut entry.proto,
            new_idx,
            &self.tai64n,
            &self.amnezia,
        ) else {
            return;
        };
        let jitter_ms = sample_u64_inclusive(0, 334).unwrap_or(0);
        let base_secs = self.amnezia.rekey_timeout_secs.sample();
        entry.next_handshake_deadline =
            Some(Instant::now() + Duration::from_secs(base_secs) + Duration::from_millis(jitter_ms));
        entry.handshake_attempts = entry.handshake_attempts.saturating_add(1);
        if old_idx != 0 {
            self.local_index_to_slot.remove(&old_idx);
        }
        self.local_index_to_slot.insert(new_idx, slot);

        // Emit configured dial.udpNoise packets right before the initiation datagrams.
        self.maybe_send_udp_noise(slot, sock_idx, endpoint, outer_tx, false)
            .await;

        for pkt in packets {
            self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
            let _ = outer_tx.send((sock_idx, endpoint, pkt)).await;
        }
    }

    pub(super) async fn maybe_send_udp_noise(
        &mut self,
        slot: usize,
        sock_idx: usize,
        endpoint: SocketAddr,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
        force_initial: bool,
    ) {
        let Some(noise) = &self.udp_noise else {
            return;
        };
        let Some(Some(entry)) = self.peers.get_mut(slot) else {
            return;
        };
        let should_send = if entry.last_noise_burst_at.is_none() || force_initial {
            true
        } else if let Some(reset) = entry.next_noise_reset
            && !reset.is_zero()
            && let Some(last_sent) = entry.last_sent_pkt
        {
            last_sent.elapsed() >= reset
        } else {
            false
        };
        if !should_send {
            return;
        }
        let burst = noise.sample_burst(endpoint.is_ipv6());
        let reset_secs = noise.reset_secs.sample();
        entry.last_noise_burst_at = Some(Instant::now());
        entry.next_noise_reset = Some(Duration::from_secs(reset_secs));
        for (payload, delay_ms) in burst {
            self.counters.noise_packets_sent.fetch_add(1, Ordering::Relaxed);
            let _ = outer_tx.send((sock_idx, endpoint, payload)).await;
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
    }

    pub(super) async fn handle_outbound_l3(
        &mut self,
        ip_packet: Vec<u8>,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
    ) {
        let Some(dst_ip) = extract_dst_ip(&ip_packet) else {
            return;
        };
        let Some(peer_id) = self.allowed_ips.lookup(dst_ip) else {
            return;
        };
        let Some(&slot) = self.id_to_slot.get(&peer_id) else {
            return;
        };
        let Some(entry) = self.peers.get(slot).and_then(Option::as_ref) else {
            return;
        };
        let Some(endpoint) = entry.spec.endpoint else {
            return;
        };
        if !self.is_peer_active(entry) {
            return;
        }
        let sock_idx = self.pick_outbound_socket(entry, endpoint);

        let need_rekey_now;
        let sealed_opt;
        {
            let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
                return;
            };
            let amnezia = &self.amnezia;
            let kp_valid = entry
                .proto
                .current
                .as_mut()
                .filter(|kp| kp.created_at.elapsed() < kp.reject_after && kp.send_nonce < REJECT_AFTER_MESSAGES);
            if let Some(kp) = kp_valid {
                need_rekey_now = kp.is_initiator
                    && (kp.created_at.elapsed() >= kp.rekey_after
                        || kp.send_nonce >= crate::wireguard::protocol::REKEY_AFTER_MESSAGES);
                sealed_opt = seal_transport_packet(
                    kp,
                    entry.proto.reserved,
                    entry.proto.udp_window,
                    amnezia,
                    &ip_packet,
                )
                .ok();
            } else {
                need_rekey_now = false;
                sealed_opt = None;
            }
        }

        if let Some(pkt) = sealed_opt {
            self.maybe_send_udp_noise(slot, sock_idx, endpoint, outer_tx, false)
                .await;
            if let Some(entry_mut) = self.peers.get_mut(slot).and_then(Option::as_mut) {
                let now = Instant::now();
                entry_mut.last_sent_pkt = Some(now);
                entry_mut.last_sent_auth_pkt = Some(now);
                entry_mut.need_keepalive_reply = false;
                if !entry_mut.spec.persistent_keepalive.is_fixed(0) {
                    let next_ka = entry_mut.spec.persistent_keepalive.sample();
                    entry_mut.keepalive_interval = Duration::from_secs(next_ka);
                    entry_mut.next_keepalive_deadline = Some(now + entry_mut.keepalive_interval);
                }
            }
            self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
            let _ = outer_tx.send((sock_idx, endpoint, pkt)).await;
            if need_rekey_now
                && self
                    .peers
                    .get(slot)
                    .and_then(Option::as_ref)
                    .and_then(|e| e.proto.handshake.last_initiation_sent)
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
            {
                self.send_handshake_initiation(slot, outer_tx).await;
            }
        } else {
            let should_initiate;
            {
                let Some(entry_mut) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
                    return;
                };
                if entry_mut.staged_packets.len() >= MAX_STAGED_PACKETS_PER_PEER {
                    entry_mut.staged_packets.pop_front();
                }
                entry_mut.staged_packets.push_back(ip_packet);
                should_initiate = entry_mut
                    .next_handshake_deadline
                    .is_none_or(|d| Instant::now() >= d);
            }
            if should_initiate {
                self.send_handshake_initiation(slot, outer_tx).await;
            }
        }
    }

    pub(super) async fn flush_staged_and_keepalive(
        &mut self,
        slot: usize,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
        send_keepalive_if_empty: bool,
    ) {
        let mut to_send = Vec::new();
        let endpoint;
        let sock_idx;
        {
            let Some(entry) = self.peers.get(slot).and_then(|o| o.as_ref()) else {
                return;
            };
            let Some(ep) = entry.spec.endpoint else {
                return;
            };
            endpoint = ep;
            sock_idx = self.pick_outbound_socket(entry, ep);
        }
        {
            let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
                return;
            };
            let Some(kp) = entry.proto.current.as_mut() else {
                return;
            };
            if entry.staged_packets.is_empty() && send_keepalive_if_empty {
                if let Ok(ka) = seal_transport_packet(
                    kp,
                    entry.proto.reserved,
                    entry.proto.udp_window,
                    &self.amnezia,
                    &[],
                ) {
                    to_send.push(ka);
                }
            } else {
                while let Some(ip_pkt) = entry.staged_packets.pop_front() {
                    if let Ok(wire) = seal_transport_packet(
                        kp,
                        entry.proto.reserved,
                        entry.proto.udp_window,
                        &self.amnezia,
                        &ip_pkt,
                    ) {
                        to_send.push(wire);
                    }
                }
            }
            if !to_send.is_empty() {
                let now = Instant::now();
                entry.last_sent_pkt = Some(now);
                entry.last_sent_auth_pkt = Some(now);
                entry.need_keepalive_reply = false;
            }
        }
        for pkt in to_send {
            self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
            let _ = outer_tx.send((sock_idx, endpoint, pkt)).await;
        }
    }

    pub(super) async fn handle_inbound_outer(
        &mut self,
        sock_idx: usize,
        src: SocketAddr,
        raw: Vec<u8>,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
    ) {
        self.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
        if let Some(filter) = &self.pre_handshake_filter
            && !filter(sock_idx, src.ip())
        {
            self.counters
                .access_control_drops
                .fetch_add(1, Ordering::Relaxed);
            return;
        }

        match decode_outer_packet(&raw, &self.amnezia) {
            DecodedPacket::Initiation {
                wire_without_pad_and_trailer: wire,
            } => {
                if !self.cookie_checker.check_mac1(&wire) {
                    return;
                }
                let src_bytes = ip_cookie_bytes(src.ip());
                let under_load = self.counters.force_under_load.load(Ordering::Acquire)
                    || self
                        .last_handshake_burst_at
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(1));
                if !self.amnezia.disable_cookies
                    && under_load
                    && !self.cookie_checker.check_mac2(&wire, &src_bytes)
                {
                    let recv_idx = u32::from_le_bytes(wire[4..8].try_into().unwrap_or([0; 4]));
                    let h3 = u32::try_from(self.amnezia.h3_cookie.sample())
                        .unwrap_or(MSG_TYPE_COOKIE_REPLY);
                    if let Ok(reply) = self
                        .cookie_checker
                        .create_reply(&wire, recv_idx, &src_bytes, h3)
                        && let Ok(pkt) = wrap_control_message(
                            &reply,
                            MSG_TYPE_COOKIE_REPLY,
                            [0, 0, 0],
                            crate::wireguard::protocol::INITIAL_AWG_UDP_WINDOW,
                            &self.amnezia,
                        )
                    {
                        self.counters
                            .cookie_challenges_sent
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                        let _ = outer_tx.send((sock_idx, src, pkt)).await;
                    }
                    return;
                }

                // Temporary flat view of active proto entries matching peer slots.
                let mut active_indices = Vec::new();
                let mut temp_protos = Vec::new();
                for (slot, entry_opt) in self.peers.iter_mut().enumerate() {
                    if let Some(entry) = entry_opt.take() {
                        active_indices.push(slot);
                        temp_protos.push(entry);
                    }
                }
                let mut protos_only: Vec<WgPeerProtocol> = Vec::with_capacity(temp_protos.len());
                let mut specs_hold = Vec::with_capacity(temp_protos.len());
                for entry in temp_protos {
                    protos_only.push(entry.proto);
                    specs_hold.push((
                        entry.peer_id,
                        entry.spec,
                        entry.endpoint_failover,
                        entry.sticky_socket_idx,
                        entry.staged_packets,
                        entry.last_sent_pkt,
                        entry.last_sent_auth_pkt,
                        entry.last_recv_auth_pkt,
                        entry.need_keepalive_reply,
                        entry.keepalive_reply_timeout,
                        entry.handshake_attempts,
                        entry.next_handshake_deadline,
                        entry.keepalive_interval,
                        entry.next_keepalive_deadline,
                        entry.last_noise_burst_at,
                        entry.next_noise_reset,
                    ));
                }

                let consumed = consume_initiation_message(
                    &self.local_static,
                    &self.local_public,
                    &wire,
                    &mut protos_only,
                    self.amnezia.disable_cookies,
                );

                // Restore peers back to slots cleanly.
                for ((slot, proto), (
                    peer_id,
                    spec,
                    endpoint_failover,
                    sticky_socket_idx,
                    staged_packets,
                    last_sent_pkt,
                    last_sent_auth_pkt,
                    last_recv_auth_pkt,
                    need_keepalive_reply,
                    keepalive_reply_timeout,
                    handshake_attempts,
                    next_handshake_deadline,
                    keepalive_interval,
                    next_keepalive_deadline,
                    last_noise_burst_at,
                    next_noise_reset,
                )) in active_indices
                    .into_iter()
                    .zip(protos_only)
                    .zip(specs_hold)
                {
                    if let Some(peer_slot) = self.peers.get_mut(slot) {
                        *peer_slot = Some(PeerRuntimeEntry {
                            peer_id,
                            proto,
                            spec,
                            endpoint_failover,
                            sticky_socket_idx,
                            staged_packets,
                            last_sent_pkt,
                            last_sent_auth_pkt,
                            last_recv_auth_pkt,
                            need_keepalive_reply,
                            keepalive_reply_timeout,
                            handshake_attempts,
                            next_handshake_deadline,
                            keepalive_interval,
                            next_keepalive_deadline,
                            last_noise_burst_at,
                            next_noise_reset,
                        });
                    }
                }

                let Some(consumed_init) = consumed else {
                    return;
                };
                // `peer_idx` corresponds to active entry order; find the slot with that index.
                let slot = self
                    .peers
                    .iter()
                    .enumerate()
                    .filter(|(_, o)| o.is_some())
                    .nth(consumed_init.peer_idx)
                    .map(|(s, _)| s);
                let Some(slot) = slot else {
                    return;
                };

                let Some(entry_ref) = self.peers.get(slot).and_then(Option::as_ref) else {
                    return;
                };
                if !self.is_peer_active(entry_ref) {
                    self.counters
                        .inactive_peer_drops
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(entry_mut) = self.peers.get_mut(slot).and_then(Option::as_mut) {
                        let old_indices = entry_mut.proto.revoke_sessions();
                        for idx in old_indices {
                            self.local_index_to_slot.remove(&idx);
                        }
                    }
                    return;
                }

                let Ok(new_idx) = self.alloc_local_index() else {
                    return;
                };
                let Some(entry_mut) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
                    return;
                };
                let Ok((resp_pkt, keypair)) = build_response_datagram(
                    &mut entry_mut.proto,
                    consumed_init,
                    new_idx,
                    &self.amnezia,
                ) else {
                    return;
                };
                if let Some(old_next) = entry_mut.proto.next.replace(keypair) {
                    self.local_index_to_slot.remove(&old_next.local_index);
                }
                self.local_index_to_slot.insert(new_idx, slot);
                let canon_src = canonicalize_socket_addr(src);
                entry_mut.spec.endpoint = Some(canon_src);
                entry_mut.sticky_socket_idx = Some(sock_idx);
                let clear_streak = entry_mut.handshake_attempts == 0;
                entry_mut
                    .endpoint_failover
                    .sync_observed_endpoint(canon_src, clear_streak);
                let now = Instant::now();
                entry_mut.last_recv_auth_pkt = Some(now);
                entry_mut.last_sent_pkt = Some(now);
                entry_mut.last_sent_auth_pkt = Some(now);
                self.counters
                    .handshakes_completed
                    .fetch_add(1, Ordering::Relaxed);
                self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                if outer_tx.send((sock_idx, canon_src, resp_pkt)).await.is_err() {
                    // Outer transport stopped.
                }
            }
            DecodedPacket::Response {
                wire_without_pad_and_trailer: wire,
            } => {
                if !self.cookie_checker.check_mac1(&wire) {
                    return;
                }
                let src_bytes = ip_cookie_bytes(src.ip());
                let under_load = self.counters.force_under_load.load(Ordering::Acquire);
                if !self.amnezia.disable_cookies
                    && under_load
                    && !self.cookie_checker.check_mac2(&wire, &src_bytes)
                {
                    let recv_idx = u32::from_le_bytes(wire[4..8].try_into().unwrap_or([0; 4]));
                    let h3 = u32::try_from(self.amnezia.h3_cookie.sample())
                        .unwrap_or(MSG_TYPE_COOKIE_REPLY);
                    if let Ok(reply) = self
                        .cookie_checker
                        .create_reply(&wire, recv_idx, &src_bytes, h3)
                        && let Ok(pkt) = wrap_control_message(
                            &reply,
                            MSG_TYPE_COOKIE_REPLY,
                            [0, 0, 0],
                            crate::wireguard::protocol::INITIAL_AWG_UDP_WINDOW,
                            &self.amnezia,
                        )
                    {
                        self.counters
                            .cookie_challenges_sent
                            .fetch_add(1, Ordering::Relaxed);
                        self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                        let _ = outer_tx.send((sock_idx, src, pkt)).await;
                    }
                    return;
                }

                let receiver_idx = u32::from_le_bytes(wire[8..12].try_into().unwrap_or([0; 4]));
                let Some(&slot) = self.local_index_to_slot.get(&receiver_idx) else {
                    return;
                };
                let Some(entry_ref) = self.peers.get(slot).and_then(|o| o.as_ref()) else {
                    return;
                };
                if !self.is_peer_active(entry_ref) {
                    return;
                }
                let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
                    return;
                };
                let Ok(keypair) =
                    consume_response_message(&self.local_static, &wire, &mut entry.proto, &self.amnezia)
                else {
                    return;
                };
                if let Some(old_prev) = entry.proto.previous.take() {
                    self.local_index_to_slot.remove(&old_prev.local_index);
                }
                if let Some(old_next) = entry.proto.next.take() {
                    // Match WireGuard's `add_new_keypair` / `BeginSymmetricSession`: when a
                    // responder `next` keypair is already staged (e.g. simultaneous handshake
                    // initiations), shift `next` into `previous` and retire `current` so
                    // inbound packets encrypted for the crossing responder session remain
                    // decryptable instead of deadlocking both peers.
                    if let Some(old_cur) = entry.proto.current.take() {
                        self.local_index_to_slot.remove(&old_cur.local_index);
                    }
                    entry.proto.previous = Some(old_next);
                } else {
                    entry.proto.previous = entry.proto.current.take();
                }
                let canon_src = canonicalize_socket_addr(src);
                entry.proto.current = Some(keypair);
                entry.spec.endpoint = Some(canon_src);
                entry.sticky_socket_idx = Some(sock_idx);
                entry.handshake_attempts = 0;
                entry.next_handshake_deadline = None;
                entry.last_recv_auth_pkt = Some(Instant::now());
                entry.endpoint_failover.on_authenticated_reply(canon_src);
                self.counters
                    .handshakes_completed
                    .fetch_add(1, Ordering::Relaxed);
                self.flush_staged_and_keepalive(slot, outer_tx, true).await;
            }
            DecodedPacket::CookieReply {
                wire_without_pad_and_trailer: wire,
            } => {
                if self.amnezia.disable_cookies {
                    return;
                }
                let receiver_idx = u32::from_le_bytes(wire[4..8].try_into().unwrap_or([0; 4]));
                let Some(&slot) = self.local_index_to_slot.get(&receiver_idx) else {
                    return;
                };
                if let Some(Some(entry)) = self.peers.get_mut(slot)
                    && entry.proto.cookies.consume_reply(&wire)
                {
                    self.counters
                        .cookie_replies_consumed
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            DecodedPacket::Transport {
                receiver_index,
                counter,
                mut ciphertext,
                total_padded_or_decrypted_len,
            } => {
                let Some(&slot) = self.local_index_to_slot.get(&receiver_index) else {
                    return;
                };
                let Some(entry_ref) = self.peers.get(slot).and_then(|o| o.as_ref()) else {
                    return;
                };
                if !self.is_peer_active(entry_ref) {
                    self.counters
                        .inactive_peer_drops
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut) {
                        let old_indices = entry.proto.revoke_sessions();
                        for idx in old_indices {
                            self.local_index_to_slot.remove(&idx);
                        }
                        let peer_id = entry.peer_id;
                        self.stack.revoke_peer(peer_id).await;
                    }
                    return;
                }

                let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
                    return;
                };
                let decrypt_res = try_open_with_keypairs(&mut entry.proto, receiver_index, counter, &mut ciphertext);
                let Some((promoted_idx, plaintext_slice)) = decrypt_res else {
                    return;
                };

                let canon_src = canonicalize_socket_addr(src);
                if promoted_idx == entry.proto.next.as_ref().map_or(0, |k| k.local_index)
                    && promoted_idx != 0
                {
                    let prev_old = entry.proto.previous.take();
                    entry.proto.received_with_keypair(promoted_idx);
                    if let Some(p) = prev_old {
                        self.local_index_to_slot.remove(&p.local_index);
                    }
                    entry.spec.endpoint = Some(canon_src);
                    entry.sticky_socket_idx = Some(sock_idx);
                    entry.handshake_attempts = 0;
                    entry.next_handshake_deadline = None;
                    entry.endpoint_failover.on_authenticated_reply(canon_src);
                    self.flush_staged_and_keepalive(slot, outer_tx, false).await;
                }

                let Some(entry) = self.peers.get_mut(slot).and_then(|o| o.as_mut()) else {
                    return;
                };
                entry.proto.udp_window = entry.proto.udp_window.max(total_padded_or_decrypted_len);
                entry.spec.endpoint = Some(canon_src);
                entry.sticky_socket_idx = Some(sock_idx);
                let clear_streak = entry.handshake_attempts == 0;
                entry
                    .endpoint_failover
                    .sync_observed_endpoint(canon_src, clear_streak);
                let now = Instant::now();
                entry.last_recv_auth_pkt = Some(now);

                let Some(ip_packet) = extract_ip_packet(plaintext_slice) else {
                    return;
                };
                if ip_packet.is_empty() {
                    // Valid authenticated keepalive; no passive reply loop needed.
                    entry.need_keepalive_reply = false;
                    return;
                }
                let Some(src_ip) = extract_src_ip(ip_packet) else {
                    return;
                };
                let peer_id = entry.peer_id;
                if !self.allowed_ips.allows_source(peer_id, src_ip) {
                    self.counters.spoof_drops.fetch_add(1, Ordering::Relaxed);
                    return;
                }

                if !entry.need_keepalive_reply {
                    entry.keepalive_reply_timeout = Duration::from_secs(
                        self.amnezia.keepalive_timeout_secs.sample().max(1),
                    );
                }
                entry.need_keepalive_reply = true;
                let _ = self
                    .stack
                    .try_push_inbound_packet(peer_id, ip_packet.to_vec());
            }
            DecodedPacket::JunkOrUnknown => {}
        }
    }

    pub(super) async fn tick_timers(&mut self, outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>) {
        let now = Instant::now();
        let now_unix_ms = self.effective_now_unix_ms();
        let accept_inbound = self.accept_inbound;
        let mut to_initiate = Vec::new();
        let mut to_keepalive = Vec::new();
        let mut to_revoke = Vec::new();

        for (slot, entry_opt) in self.peers.iter_mut().enumerate() {
            let Some(entry) = entry_opt.as_mut() else {
                continue;
            };
            if !entry.spec.enabled
                || (accept_inbound && entry.spec.expires_at_unix_ms.is_some_and(|exp| now_unix_ms >= exp))
            {
                if entry.proto.current.is_some()
                    || entry.proto.previous.is_some()
                    || entry.proto.next.is_some()
                {
                    to_revoke.push(slot);
                }
                continue;
            }
            if !peer_spec_active(&entry.spec, accept_inbound, now_unix_ms) {
                continue;
            }

            if let Some(deadline) = entry.next_handshake_deadline
                && now >= deadline
            {
                if let Some(notify) = self.endpoint_refresh_notify.as_ref() {
                    notify.notify_one();
                }
                let max_attempts = u32::try_from(self.amnezia.max_handshake_attempts.sample())
                    .unwrap_or(18);
                if entry.handshake_attempts < max_attempts {
                    if let Some(next_ep) = entry
                        .endpoint_failover
                        .on_handshake_timeout(entry.spec.endpoint)
                        && entry.spec.endpoint != Some(next_ep)
                    {
                        entry.spec.endpoint = Some(next_ep);
                        entry.sticky_socket_idx = None;
                    }
                    to_initiate.push(slot);
                } else {
                    entry.next_handshake_deadline = None;
                    entry.staged_packets.clear();
                    entry.handshake_attempts = 0;
                    entry.endpoint_failover.reset_failure_streak();
                }
            }

            if let Some(ka_deadline) = entry.next_keepalive_deadline
                && now >= ka_deadline
                && entry.proto.current.is_some()
            {
                to_keepalive.push(slot);
            } else if entry.need_keepalive_reply
                && entry.proto.current.is_some()
                && let Some(last_recv) = entry.last_recv_auth_pkt
                && now.duration_since(last_recv) >= entry.keepalive_reply_timeout
                && entry.last_sent_pkt.is_none_or(|s| s < last_recv)
            {
                to_keepalive.push(slot);
            }
        }

        for slot in to_revoke {
            if let Some(entry) = self.peers.get_mut(slot).and_then(|o| o.as_mut()) {
                let idxs = entry.proto.revoke_sessions();
                for i in idxs {
                    self.local_index_to_slot.remove(&i);
                }
                let peer_id = entry.peer_id;
                entry.staged_packets.clear();
                self.stack.revoke_peer(peer_id).await;
            }
        }
        for slot in to_initiate {
            self.send_handshake_initiation(slot, outer_tx).await;
        }
        for slot in to_keepalive {
            if let Some(entry) = self.peers.get_mut(slot).and_then(|o| o.as_mut()) {
                if !entry.spec.persistent_keepalive.is_fixed(0) {
                    let secs = entry.spec.persistent_keepalive.sample();
                    entry.keepalive_interval = Duration::from_secs(secs);
                    entry.next_keepalive_deadline = Some(Instant::now() + entry.keepalive_interval);
                }
                entry.need_keepalive_reply = false;
                if let (Some(ep), Some(kp)) = (entry.spec.endpoint, entry.proto.current.as_mut())
                    && let Ok(wire) = seal_transport_packet(
                        kp,
                        entry.proto.reserved,
                        entry.proto.udp_window,
                        &self.amnezia,
                        &[],
                    )
                {
                    let sock_idx = select_outbound_socket(&self.socket_local_addrs, entry.sticky_socket_idx, ep);
                    entry.last_sent_pkt = Some(Instant::now());
                    self.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                    let _ = outer_tx.send((sock_idx, ep, wire)).await;
                }
            }
        }
    }

    pub(super) async fn handle_cmd(
        &mut self,
        cmd: DeviceCmd,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
    ) {
        match cmd {
            DeviceCmd::InitiateAllHandshakes {
                only_keepalive,
                reply,
            } => {
                let slots: Vec<usize> = self
                    .peers
                    .iter()
                    .enumerate()
                    .filter_map(|(s, o)| {
                        o.as_ref().and_then(|e| {
                            let has_ep = e.spec.endpoint.is_some();
                            let wants = !only_keepalive || !e.spec.persistent_keepalive.is_fixed(0);
                            (e.spec.enabled && has_ep && wants).then_some(s)
                        })
                    })
                    .collect();
                for slot in slots {
                    self.send_handshake_initiation(slot, outer_tx).await;
                }
                let _ = reply.send(());
            }
            DeviceCmd::SetForceUnderLoad(flag) => {
                self.counters
                    .force_under_load
                    .store(flag, Ordering::Release);
            }
            DeviceCmd::AddPeer { spec, reply } => {
                let _ = reply.send(self.add_peer_inner(spec));
            }
            DeviceCmd::UpdatePeerEndpoint {
                public_key,
                endpoint,
            } => {
                if let Some(&slot) = self.pubkey_to_slot.get(&public_key)
                    && let Some(Some(entry)) = self.peers.get_mut(slot)
                {
                    let canon = canonicalize_socket_addr(endpoint);
                    let changed = entry.spec.endpoint != Some(canon);
                    entry.endpoint_failover.reset_static(Some(canon));
                    entry.spec.endpoint = Some(canon);
                    if changed {
                        entry.sticky_socket_idx = None;
                        if entry.proto.current.is_none() {
                            entry.handshake_attempts = 0;
                        }
                    }
                }
            }
            DeviceCmd::UpdatePeerEndpointCandidates {
                public_key,
                candidates,
            } => {
                if let Some(&slot) = self.pubkey_to_slot.get(&public_key)
                    && let Some(Some(entry)) = self.peers.get_mut(slot)
                {
                    let has_valid_reply =
                        entry.proto.current.is_some() || entry.last_recv_auth_pkt.is_some();
                    let next_ep = entry.endpoint_failover.update_candidates(
                        entry.spec.endpoint,
                        entry.handshake_attempts,
                        has_valid_reply,
                        &candidates,
                    );
                    let changed = entry.spec.endpoint != next_ep;
                    entry.spec.endpoint = next_ep;
                    if changed {
                        entry.sticky_socket_idx = None;
                        if entry.proto.current.is_none() {
                            entry.handshake_attempts = 0;
                        }
                    }
                }
            }
            DeviceCmd::OuterSendUnreachable { endpoint } => {
                let mut to_initiate = Vec::new();
                let mut should_refresh = false;
                let now_unix_ms = self.effective_now_unix_ms();
                let accept_inbound = self.accept_inbound;
                for (slot, entry_opt) in self.peers.iter_mut().enumerate() {
                    let Some(entry) = entry_opt.as_mut() else {
                        continue;
                    };
                    if !peer_spec_active(&entry.spec, accept_inbound, now_unix_ms) {
                        continue;
                    }
                    match entry
                        .endpoint_failover
                        .on_local_unreachable(entry.spec.endpoint, endpoint)
                    {
                        LocalUnreachableDecision::StaleEndpoint => {}
                        LocalUnreachableDecision::Rotated(next_ep) => {
                            entry.spec.endpoint = Some(next_ep);
                            entry.sticky_socket_idx = None;
                            entry.handshake_attempts = entry.handshake_attempts.saturating_sub(1);
                            to_initiate.push(slot);
                        }
                        LocalUnreachableDecision::ExhaustedSweep => {
                            should_refresh = true;
                        }
                    }
                }
                if should_refresh
                    && let Some(notify) = self.endpoint_refresh_notify.as_ref()
                {
                    notify.notify_one();
                }
                for slot in to_initiate {
                    self.send_handshake_initiation(slot, outer_tx).await;
                }
            }
            DeviceCmd::SetPeerEnabled {
                account_id,
                enabled,
                reply,
            } => {
                let slot_opt = self.peers.iter().position(|o| {
                    o.as_ref()
                        .is_some_and(|e| e.spec.account_id.as_ref() == account_id.as_ref())
                });
                let Some(slot) = slot_opt else {
                    let _ = reply.send(Ok(false));
                    return;
                };
                if let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut) {
                    entry.spec.enabled = enabled;
                    if !enabled {
                        let idxs = entry.proto.revoke_sessions();
                        for idx in idxs {
                            self.local_index_to_slot.remove(&idx);
                        }
                        entry.staged_packets.clear();
                        let peer_id = entry.peer_id;
                        self.stack.revoke_peer(peer_id).await;
                    }
                }
                let _ = reply.send(Ok(true));
            }
            DeviceCmd::RemovePeer { account_id, reply } => {
                let slot_opt = self.peers.iter().position(|o| {
                    o.as_ref()
                        .is_some_and(|e| e.spec.account_id.as_ref() == account_id.as_ref())
                });
                let Some(slot) = slot_opt else {
                    let _ = reply.send(Ok(false));
                    return;
                };
                if let Some(mut entry) = self.peers.get_mut(slot).and_then(Option::take) {
                    let idxs = entry.proto.revoke_sessions();
                    for idx in idxs {
                        self.local_index_to_slot.remove(&idx);
                    }
                    self.pubkey_to_slot.remove(&entry.spec.remote_public);
                    self.id_to_slot.remove(&entry.peer_id);
                    self.allowed_ips.remove_peer(entry.peer_id);
                    self.stack.revoke_peer(entry.peer_id).await;
                }
                let _ = reply.send(Ok(true));
            }
            DeviceCmd::KickAccount { account_id, reply } => {
                let slot_opt = self.peers.iter().position(|o| {
                    o.as_ref()
                        .is_some_and(|e| e.spec.account_id.as_ref() == account_id.as_ref())
                });
                if let Some(slot) = slot_opt
                    && let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut)
                {
                    let idxs = entry.proto.revoke_sessions();
                    for idx in idxs {
                        self.local_index_to_slot.remove(&idx);
                    }
                    entry.staged_packets.clear();
                    entry.next_handshake_deadline = None;
                    entry.handshake_attempts = 0;
                    entry.last_recv_auth_pkt = None;
                    entry.endpoint_failover.reset_failure_streak();
                    let peer_id = entry.peer_id;
                    self.stack.revoke_peer(peer_id).await;
                    let _ = reply.send(true);
                } else {
                    let _ = reply.send(false);
                }
            }
            DeviceCmd::ListPeers { reply } => {
                let snaps = self
                    .peers
                    .iter()
                    .filter_map(|o| {
                        o.as_ref().map(|e| WgPeerSnapshot {
                            peer_id: e.peer_id,
                            account_id: e.spec.account_id.clone(),
                            name: e.spec.name.clone(),
                            enabled: e.spec.enabled,
                            endpoint: e.spec.endpoint,
                            endpoint_candidates: e.endpoint_failover.candidates().to_vec(),
                            allowed_ips: e.spec.allowed_ips.clone(),
                            has_active_session: e.proto.current.is_some(),
                        })
                    })
                    .collect();
                let _ = reply.send(snaps);
            }
            DeviceCmd::PeerById { peer_id, reply } => {
                let snap = self.id_to_slot.get(&peer_id).and_then(|&slot| {
                    self.peers.get(slot).and_then(|o| o.as_ref()).map(|e| {
                        WgPeerSnapshot {
                            peer_id: e.peer_id,
                            account_id: e.spec.account_id.clone(),
                            name: e.spec.name.clone(),
                            enabled: e.spec.enabled,
                            endpoint: e.spec.endpoint,
                            endpoint_candidates: e.endpoint_failover.candidates().to_vec(),
                            allowed_ips: e.spec.allowed_ips.clone(),
                            has_active_session: e.proto.current.is_some(),
                        }
                    })
                });
                let _ = reply.send(snap);
            }
            DeviceCmd::UpdatePeerSpec { spec, revoke } => {
                let slot_opt = self.peers.iter().position(|o| {
                    o.as_ref()
                        .is_some_and(|e| e.spec.account_id.as_ref() == spec.account_id.as_ref())
                });
                let Some(slot) = slot_opt else {
                    return;
                };
                if let Some(entry) = self.peers.get_mut(slot).and_then(Option::as_mut) {
                    let peer_id = entry.peer_id;
                    self.allowed_ips.remove_peer(peer_id);
                    let _ = self.allowed_ips.insert_peer_cidrs(peer_id, &spec.allowed_ips);
                    let _ = entry.proto.update_static_keys(
                        &self.local_static,
                        spec.preshared_key,
                        spec.reserved,
                    );
                    let mut spec = spec;
                    spec.endpoint = spec.endpoint.map(canonicalize_socket_addr);
                    if revoke || !spec.enabled {
                        let idxs = entry.proto.revoke_sessions();
                        for idx in idxs {
                            self.local_index_to_slot.remove(&idx);
                        }
                        entry.staged_packets.clear();
                        entry.next_handshake_deadline = None;
                        entry.handshake_attempts = 0;
                        entry.last_recv_auth_pkt = None;
                        self.stack.revoke_peer(peer_id).await;
                    }
                    let endpoint_changed = entry.spec.endpoint != spec.endpoint;
                    entry.endpoint_failover.reset_static(spec.endpoint);
                    entry.spec = spec;
                    if endpoint_changed {
                        entry.sticky_socket_idx = None;
                    }
                    let ka_secs = if entry.spec.enabled {
                        entry.spec.persistent_keepalive.sample()
                    } else {
                        0
                    };
                    entry.keepalive_interval = Duration::from_secs(ka_secs);
                    entry.next_keepalive_deadline =
                        (ka_secs > 0).then(|| Instant::now() + entry.keepalive_interval);
                }
            }
        }
    }
}

