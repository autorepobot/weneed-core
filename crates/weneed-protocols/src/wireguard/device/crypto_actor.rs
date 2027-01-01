// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use zeroize::Zeroize;

use super::super::crypto::{blake2s_mac_128, chacha20_poly1305_open_in_place};
use super::super::protocol::{
    AmneziaWireConfig, CookieChecker, DecodedPacket, NoiseKeypair, REJECT_AFTER_MESSAGES,
    WgPeerProtocol, decode_outer_packet, extract_ip_packet, seal_transport_packet,
};
use super::endpoint_failover::canonicalize_socket_addr;
use super::engine::DeviceEngine;
use super::command_queue::CommandQueue;
use super::handle::{SharedCounters, WgPeerSpec};

/// Local address and dual-stack capability metadata for one outer UDP socket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct WgSocketMeta {
    pub(crate) local_addr: Option<SocketAddr>,
    pub(crate) dual_stack: bool,
}

impl WgSocketMeta {
    #[must_use]
    pub(crate) fn can_send_to(&self, dst_is_v6: bool) -> bool {
        let Some(local) = self.local_addr else {
            return false;
        };
        if local.is_ipv6() == dst_is_v6 {
            return true;
        }
        // Only a dual-stack AF_INET6 unspecified (`[::]`) socket can send to IPv4 peers.
        !dst_is_v6 && local.is_ipv6() && local.ip().is_unspecified() && self.dual_stack
    }
}

pub(crate) fn select_outbound_socket(
    sockets: &[WgSocketMeta],
    sticky_socket_idx: Option<usize>,
    dst: SocketAddr,
) -> usize {
    let dst_is_v6 = dst.ip().to_canonical().is_ipv6();
    if let Some(sticky) = sticky_socket_idx
        && let Some(meta) = sockets.get(sticky)
        && meta.can_send_to(dst_is_v6)
    {
        return sticky;
    }
    for (i, meta) in sockets.iter().enumerate() {
        if let Some(local) = meta.local_addr
            && local.is_ipv6() == dst_is_v6
        {
            return i;
        }
    }
    if !dst_is_v6 {
        for (i, meta) in sockets.iter().enumerate() {
            if meta.can_send_to(false) {
                return i;
            }
        }
    }
    0
}

pub(super) fn peer_spec_active(spec: &WgPeerSpec, accept_inbound: bool, now_ms: i64) -> bool {
    if !spec.enabled {
        return false;
    }
    if !accept_inbound {
        return true;
    }
    if let Some(nb) = spec.not_before_unix_ms
        && now_ms < nb
    {
        return false;
    }
    if let Some(exp) = spec.expires_at_unix_ms
        && now_ms >= exp
    {
        return false;
    }
    true
}

pub(super) fn try_open_with_keypairs<'a>(
    proto: &mut WgPeerProtocol,
    receiver_index: u32,
    counter: u64,
    ciphertext: &'a mut [u8],
) -> Option<(u32, &'a mut [u8])> {
    let target_idx;
    let recv_key = if let Some(kp) = proto.current.as_ref()
        && kp.local_index == receiver_index
        && kp.created_at.elapsed() < kp.reject_after
        && kp.replay.accepts_before_auth(counter)
    {
        target_idx = 1;
        kp.recv_key
    } else if let Some(kp) = proto.previous.as_ref()
        && kp.local_index == receiver_index
        && kp.created_at.elapsed() < kp.reject_after
        && kp.replay.accepts_before_auth(counter)
    {
        target_idx = 2;
        kp.recv_key
    } else if let Some(kp) = proto.next.as_ref()
        && kp.local_index == receiver_index
        && kp.created_at.elapsed() < kp.reject_after
        && kp.replay.accepts_before_auth(counter)
    {
        target_idx = 3;
        kp.recv_key
    } else {
        return None;
    };

    let pt = chacha20_poly1305_open_in_place(&recv_key, counter, &[], ciphertext).ok()?;
    let promoted = match target_idx {
        1 => {
            if let Some(kp) = proto.current.as_mut() {
                kp.replay.commit_after_auth(counter);
                kp.first_packet_received = true;
            }
            0
        }
        2 => {
            if let Some(kp) = proto.previous.as_mut() {
                kp.replay.commit_after_auth(counter);
                kp.first_packet_received = true;
            }
            0
        }
        3 => {
            let mut local_idx = 0;
            if let Some(kp) = proto.next.as_mut() {
                kp.replay.commit_after_auth(counter);
                kp.first_packet_received = true;
                local_idx = kp.local_index;
            }
            local_idx
        }
        _ => 0,
    };
    Some((promoted, pt))
}

pub(super) fn extract_src_ip(ip_packet: &[u8]) -> Option<IpAddr> {
    match ip_packet.first()? >> 4 {
        4 if ip_packet.len() >= 20 => {
            let b = ip_packet.get(12..16)?.first_chunk::<4>()?;
            Some(IpAddr::V4((*b).into()))
        }
        6 if ip_packet.len() >= 40 => {
            let b = ip_packet.get(8..24)?.first_chunk::<16>()?;
            Some(IpAddr::V6((*b).into()))
        }
        _ => None,
    }
}

pub(super) fn extract_dst_ip(ip_packet: &[u8]) -> Option<IpAddr> {
    match ip_packet.first()? >> 4 {
        4 if ip_packet.len() >= 20 => {
            let b = ip_packet.get(16..20)?.first_chunk::<4>()?;
            Some(IpAddr::V4((*b).into()))
        }
        6 if ip_packet.len() >= 40 => {
            let b = ip_packet.get(24..40)?.first_chunk::<16>()?;
            Some(IpAddr::V6((*b).into()))
        }
        _ => None,
    }
}

/// Verifies `mac1` over a WireGuard initiation or response wire slice (exposed for cookie tests).
#[must_use]
pub fn verify_wire_mac1(local_public: &[u8; 32], wire: &[u8]) -> bool {
    let checker = CookieChecker::new(local_public);
    checker.check_mac1(wire)
}

/// Computes `mac1` bytes for diagnostic/test inspection.
#[must_use]
pub fn compute_wire_mac1(remote_public: &[u8; 32], msg_prefix: &[u8]) -> [u8; 16] {
    let key = crate::wireguard::crypto::blake2s_256_two(crate::wireguard::protocol::WG_LABEL_MAC1, remote_public);
    blake2s_mac_128(&key, msg_prefix)
}

#[derive(Clone)]
pub(super) struct CryptoWorkerPool {
    pub(super) workers: Vec<mpsc::Sender<CryptoJob>>,
    pub(super) amnezia: Arc<AmneziaWireConfig>,
    pub(super) next_worker: usize,
}

pub(super) enum CryptoJob {
    Seal {
        index: usize,
        keypair: Box<NoiseKeypair>,
        reserved: [u8; 3],
        udp_window: usize,
        amnezia: Arc<AmneziaWireConfig>,
        ip_packet: Vec<u8>,
        reply: mpsc::Sender<(usize, Option<Vec<u8>>)>,
    },
    Open {
        index: usize,
        key: [u8; 32],
        counter: u64,
        ciphertext: Vec<u8>,
        reply: mpsc::Sender<(usize, Option<Vec<u8>>)>,
    },
}

impl CryptoWorkerPool {
    pub(super) fn round_robin_tx(&mut self) -> Option<&mpsc::Sender<CryptoJob>> {
        if self.workers.is_empty() {
            return None;
        }
        let idx = self.next_worker % self.workers.len();
        self.next_worker = self.next_worker.wrapping_add(1);
        self.workers.get(idx)
    }
}

pub(super) fn spawn_crypto_worker_pool(
    workers: usize,
    stop_rx: &watch::Receiver<bool>,
    handles: &mut Vec<JoinHandle<()>>,
    counters: &Arc<SharedCounters>,
) -> CryptoWorkerPool {
    let mut senders = Vec::with_capacity(workers);
    for _ in 0..workers {
        let (tx, mut rx) = mpsc::channel::<CryptoJob>(256);
        let mut w_stop = stop_rx.clone();
        let w_counters = Arc::clone(counters);
        handles.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = w_stop.changed() => {
                        if *w_stop.borrow() {
                            break;
                        }
                    }
                    job = rx.recv() => {
                        let Some(job) = job else { break };
                        w_counters.crypto_worker_jobs.fetch_add(1, Ordering::Relaxed);
                        match job {
                            CryptoJob::Seal {
                                index,
                                mut keypair,
                                reserved,
                                udp_window,
                                amnezia,
                                ip_packet,
                                reply,
                            } => {
                                let res = seal_transport_packet(
                                    &mut keypair,
                                    reserved,
                                    udp_window,
                                    &amnezia,
                                    &ip_packet,
                                )
                                .ok();
                                let _ = reply.send((index, res)).await;
                            }
                            CryptoJob::Open {
                                index,
                                key,
                                counter,
                                mut ciphertext,
                                reply,
                            } => {
                                let res = chacha20_poly1305_open_in_place(
                                    &key,
                                    counter,
                                    &[],
                                    &mut ciphertext,
                                )
                                .ok()
                                .map(|slice| slice.to_vec());
                                let _ = reply.send((index, res)).await;
                            }
                        }
                    }
                }
            }
        }));
        senders.push(tx);
    }
    CryptoWorkerPool {
        workers: senders,
        amnezia: Arc::new(AmneziaWireConfig::default()),
        next_worker: 0,
    }
}

pub(super) struct PendingSealMeta {
    pub(super) slot: usize,
    pub(super) endpoint: SocketAddr,
    pub(super) sock_idx: usize,
    pub(super) need_rekey_now: bool,
}

#[derive(Clone)]
pub(super) struct PendingOpenMeta {
    pub(super) sock_idx: usize,
    pub(super) src: SocketAddr,
    pub(super) slot: usize,
    pub(super) target_idx: u8,
    pub(super) counter: u64,
    pub(super) promoted_idx: u32,
    pub(super) total_padded_or_decrypted_len: usize,
}

pub(super) fn select_open_keypair(
    proto: &crate::wireguard::protocol::WgPeerProtocol,
    receiver_index: u32,
    counter: u64,
) -> Option<(u8, [u8; 32], u32)> {
    if let Some(kp) = proto.current.as_ref()
        && kp.local_index == receiver_index
        && kp.created_at.elapsed() < kp.reject_after
        && kp.replay.accepts_before_auth(counter)
    {
        Some((1, kp.recv_key, 0))
    } else if let Some(kp) = proto.previous.as_ref()
        && kp.local_index == receiver_index
        && kp.created_at.elapsed() < kp.reject_after
        && kp.replay.accepts_before_auth(counter)
    {
        Some((2, kp.recv_key, 0))
    } else if let Some(kp) = proto.next.as_ref()
        && kp.local_index == receiver_index
        && kp.created_at.elapsed() < kp.reject_after
        && kp.replay.accepts_before_auth(counter)
    {
        Some((3, kp.recv_key, kp.local_index))
    } else {
        None
    }
}

impl DeviceEngine {
    pub(super) async fn handle_outbound_l3_batch(
        &mut self,
        batch: Vec<Vec<u8>>,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
        pool: &mut CryptoWorkerPool,
    ) {
        if pool.amnezia.h4_transport != self.amnezia.h4_transport
            || Arc::strong_count(&pool.amnezia) == 1
        {
            pool.amnezia = Arc::new(self.amnezia.clone());
        }
        let (done_tx, mut done_rx) = mpsc::channel::<(usize, Option<Vec<u8>>)>(batch.len().max(1));
        let mut metas: Vec<Option<PendingSealMeta>> = Vec::with_capacity(batch.len());
        let mut fallback_packets: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut job_count = 0usize;

        for (index, ip_packet) in batch.into_iter().enumerate() {
            let Some(dst_ip) = extract_dst_ip(&ip_packet) else {
                metas.push(None);
                continue;
            };
            let Some(peer_id) = self.allowed_ips.lookup(dst_ip) else {
                metas.push(None);
                continue;
            };
            let Some(&slot) = self.id_to_slot.get(&peer_id) else {
                metas.push(None);
                continue;
            };
            let Some(entry) = self.peers.get(slot).and_then(|o| o.as_ref()) else {
                metas.push(None);
                continue;
            };
            let Some(endpoint) = entry.spec.endpoint else {
                metas.push(None);
                continue;
            };
            if !self.is_peer_active(entry) {
                metas.push(None);
                continue;
            }
            let sock_idx = self.pick_outbound_socket(entry, endpoint);
            let Some(entry_mut) = self.peers.get_mut(slot).and_then(Option::as_mut) else {
                metas.push(None);
                continue;
            };
            let kp_valid = entry_mut
                .proto
                .current
                .as_mut()
                .filter(|kp| {
                    kp.created_at.elapsed() < kp.reject_after
                        && kp.send_nonce < REJECT_AFTER_MESSAGES
                });
            if let Some(kp) = kp_valid {
                let need_rekey_now = kp.is_initiator
                    && (kp.created_at.elapsed() >= kp.rekey_after
                        || kp.send_nonce >= crate::wireguard::protocol::REKEY_AFTER_MESSAGES);
                let mut snap = kp.clone();
                kp.send_nonce = kp.send_nonce.saturating_add(1);
                snap.recv_key.zeroize();
                let reserved = entry_mut.proto.reserved;
                let udp_window = entry_mut.proto.udp_window;
                let job = CryptoJob::Seal {
                    index,
                    keypair: Box::new(snap),
                    reserved,
                    udp_window,
                    amnezia: Arc::new(self.amnezia.clone()),
                    ip_packet,
                    reply: done_tx.clone(),
                };
                if let Some(tx) = pool.round_robin_tx()
                    && tx.send(job).await.is_ok()
                {
                    job_count += 1;
                    metas.push(Some(PendingSealMeta {
                        slot,
                        endpoint,
                        sock_idx,
                        need_rekey_now,
                    }));
                } else {
                    metas.push(None);
                }
            } else {
                metas.push(None);
                fallback_packets.push((index, ip_packet));
            }
        }
        drop(done_tx);

        let mut sealed: Vec<Option<Vec<u8>>> = vec![None; metas.len()];
        for _ in 0..job_count {
            if let Some((index, res)) = done_rx.recv().await
                && let Some(slot) = sealed.get_mut(index)
            {
                *slot = res;
            }
        }

        let mut fallback_iter = fallback_packets.into_iter().peekable();
        for (idx, meta_opt) in metas.into_iter().enumerate() {
            while let Some((_, pkt)) = fallback_iter.next_if(|(fb_idx, _)| *fb_idx == idx) {
                self.handle_outbound_l3(pkt, outer_tx).await;
            }
            let Some(meta) = meta_opt else { continue };
            let Some(wire_pkt) = sealed.get_mut(idx).and_then(Option::take) else {
                continue;
            };
            self.maybe_send_udp_noise(meta.slot, meta.sock_idx, meta.endpoint, outer_tx, false)
                .await;
            if let Some(Some(entry_mut)) = self.peers.get_mut(meta.slot) {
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
            let _ = outer_tx.send((meta.sock_idx, meta.endpoint, wire_pkt)).await;
            if meta.need_rekey_now
                && self
                    .peers
                    .get(meta.slot)
                    .and_then(|o| o.as_ref())
                    .and_then(|e| e.proto.handshake.last_initiation_sent)
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
            {
                self.send_handshake_initiation(meta.slot, outer_tx).await;
            }
        }
    }

    pub(super) async fn handle_inbound_outer_batch(
        &mut self,
        batch: Vec<(usize, SocketAddr, Vec<u8>)>,
        outer_tx: &mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
        pool: &mut CryptoWorkerPool,
    ) {
        let mut pending_control: Vec<(usize, usize, SocketAddr, Vec<u8>)> = Vec::new();
        let mut open_metas: Vec<Option<PendingOpenMeta>> = vec![None; batch.len()];
        let (done_tx, mut done_rx) = mpsc::channel::<(usize, Option<Vec<u8>>)>(batch.len().max(1));
        let mut job_count = 0usize;

        for (index, (sock_idx, src, raw)) in batch.into_iter().enumerate() {
            if let Some(filter) = &self.pre_handshake_filter
                && !filter(sock_idx, src.ip())
            {
                self.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .access_control_drops
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match decode_outer_packet(&raw, &self.amnezia) {
                DecodedPacket::Transport {
                    receiver_index,
                    counter,
                    ciphertext,
                    total_padded_or_decrypted_len,
                } => {
                    self.counters.rx_packets.fetch_add(1, Ordering::Relaxed);
                    let Some(&slot) = self.local_index_to_slot.get(&receiver_index) else {
                        continue;
                    };
                    let Some(entry_ref) = self.peers.get(slot).and_then(|o| o.as_ref()) else {
                        continue;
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
                        continue;
                    }
                    let Some((target_idx, recv_key, promoted_idx)) =
                        select_open_keypair(&entry_ref.proto, receiver_index, counter)
                    else {
                        continue;
                    };
                    let job = CryptoJob::Open {
                        index,
                        key: recv_key,
                        counter,
                        ciphertext,
                        reply: done_tx.clone(),
                    };
                    if let Some(tx) = pool.round_robin_tx()
                        && tx.send(job).await.is_ok()
                    {
                        job_count += 1;
                        if let Some(slot_meta) = open_metas.get_mut(index) {
                            *slot_meta = Some(PendingOpenMeta {
                                sock_idx,
                                src,
                                slot,
                                target_idx,
                                counter,
                                promoted_idx,
                                total_padded_or_decrypted_len,
                            });
                        }
                    }
                }
                _ => {
                    pending_control.push((index, sock_idx, src, raw));
                }
            }
        }
        drop(done_tx);

        let mut opened: Vec<Option<Vec<u8>>> = vec![None; open_metas.len()];
        for _ in 0..job_count {
            if let Some((index, res)) = done_rx.recv().await
                && let Some(slot) = opened.get_mut(index)
            {
                *slot = res;
            }
        }

        let mut ctrl_iter = pending_control.into_iter().peekable();
        for (index, meta_opt) in open_metas.into_iter().enumerate() {
            while let Some((_, s_idx, src, raw)) =
                ctrl_iter.next_if(|(ctrl_idx, _, _, _)| *ctrl_idx == index)
            {
                self.handle_inbound_outer(s_idx, src, raw, outer_tx).await;
            }
            let Some(meta) = meta_opt else { continue };
            let Some(plaintext_vec) = opened.get_mut(index).and_then(Option::take) else {
                continue;
            };
            let Some(entry) = self.peers.get_mut(meta.slot).and_then(|o| o.as_mut()) else {
                continue;
            };
            // Re-verify anti-replay atomically at commit time to reject duplicate counters within same batch.
            let accepted_commit = match meta.target_idx {
                1 => entry
                    .proto
                    .current
                    .as_mut()
                    .filter(|kp| kp.replay.accepts_before_auth(meta.counter))
                    .map(|kp| {
                        kp.replay.commit_after_auth(meta.counter);
                        kp.first_packet_received = true;
                    })
                    .is_some(),
                2 => entry
                    .proto
                    .previous
                    .as_mut()
                    .filter(|kp| kp.replay.accepts_before_auth(meta.counter))
                    .map(|kp| {
                        kp.replay.commit_after_auth(meta.counter);
                        kp.first_packet_received = true;
                    })
                    .is_some(),
                3 => entry
                    .proto
                    .next
                    .as_mut()
                    .filter(|kp| kp.replay.accepts_before_auth(meta.counter))
                    .map(|kp| {
                        kp.replay.commit_after_auth(meta.counter);
                        kp.first_packet_received = true;
                    })
                    .is_some(),
                _ => false,
            };
            if !accepted_commit {
                continue;
            }
            let canon_src = canonicalize_socket_addr(meta.src);
            if meta.target_idx == 3
                && meta.promoted_idx != 0
                && entry
                    .proto
                    .next
                    .as_ref()
                    .is_some_and(|k| k.local_index == meta.promoted_idx)
            {
                let prev_old = entry.proto.previous.take();
                entry.proto.received_with_keypair(meta.promoted_idx);
                if let Some(p) = prev_old {
                    self.local_index_to_slot.remove(&p.local_index);
                }
                entry.spec.endpoint = Some(canon_src);
                entry.sticky_socket_idx = Some(meta.sock_idx);
                entry.handshake_attempts = 0;
                entry.next_handshake_deadline = None;
                entry.endpoint_failover.on_authenticated_reply(canon_src);
                self.flush_staged_and_keepalive(meta.slot, outer_tx, false)
                    .await;
            }
            let Some(entry) = self.peers.get_mut(meta.slot).and_then(|o| o.as_mut()) else {
                continue;
            };
            entry.proto.udp_window = entry
                .proto
                .udp_window
                .max(meta.total_padded_or_decrypted_len);
            entry.spec.endpoint = Some(canon_src);
            entry.sticky_socket_idx = Some(meta.sock_idx);
            let clear_streak = entry.handshake_attempts == 0;
            entry
                .endpoint_failover
                .sync_observed_endpoint(canon_src, clear_streak);
            entry.last_recv_auth_pkt = Some(Instant::now());

            let Some(ip_packet) = extract_ip_packet(&plaintext_vec) else {
                continue;
            };
            if ip_packet.is_empty() {
                entry.need_keepalive_reply = false;
                continue;
            }
            let Some(src_ip) = extract_src_ip(ip_packet) else {
                continue;
            };
            let peer_id = entry.peer_id;
            if !self.allowed_ips.allows_source(peer_id, src_ip) {
                self.counters.spoof_drops.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if !entry.need_keepalive_reply {
                entry.keepalive_reply_timeout =
                    Duration::from_secs(self.amnezia.keepalive_timeout_secs.sample().max(1));
            }
            entry.need_keepalive_reply = true;
            let _ = self
                .stack
                .try_push_inbound_packet(peer_id, ip_packet.to_vec());
        }
    }
}

pub(super) async fn run_device_actor(
    mut engine: DeviceEngine,
    mut cmd_rx: CommandQueue,
    mut tunnel_egress_rx: mpsc::Receiver<Vec<u8>>,
    outer_tx: mpsc::Sender<(usize, SocketAddr, Vec<u8>)>,
    mut outer_in_rx: mpsc::Receiver<(usize, SocketAddr, Vec<u8>)>,
    mut stop_rx: watch::Receiver<bool>,
    mut crypto_pool: Option<CryptoWorkerPool>,
) {
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if *stop_rx.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            Some(cmd) = cmd_rx.recv() => {
                engine.handle_cmd(cmd, &outer_tx).await;
            }
            Some(first) = outer_in_rx.recv() => {
                if let Some(pool) = crypto_pool.as_mut() {
                    let mut batch = Vec::with_capacity(16);
                    batch.push(first);
                    while batch.len() < 64 {
                        match outer_in_rx.try_recv() {
                            Ok(nxt) => batch.push(nxt),
                            Err(_) => break,
                        }
                    }
                    engine.handle_inbound_outer_batch(batch, &outer_tx, pool).await;
                } else {
                    engine.handle_inbound_outer(first.0, first.1, first.2, &outer_tx).await;
                }
            }
            Some(first_ip) = tunnel_egress_rx.recv() => {
                if let Some(pool) = crypto_pool.as_mut() {
                    let mut batch = Vec::with_capacity(16);
                    batch.push(first_ip);
                    while batch.len() < 64 {
                        match tunnel_egress_rx.try_recv() {
                            Ok(nxt) => batch.push(nxt),
                            Err(_) => break,
                        }
                    }
                    engine.handle_outbound_l3_batch(batch, &outer_tx, pool).await;
                } else {
                    engine.handle_outbound_l3(first_ip, &outer_tx).await;
                }
            }
            _ = timer.tick() => {
                engine.tick_timers(&outer_tx).await;
            }
        }
    }
}
