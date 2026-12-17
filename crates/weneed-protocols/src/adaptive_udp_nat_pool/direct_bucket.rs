// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct outbound Adaptive Full-Cone / EIM / ADM / APDM UDP NAT bucket.
//!
//! - Under `EndpointIndependent` (default), all non-conflicting destinations in the same
//!   route bucket and IP family share a single primary egress UDP socket (true RFC 4787 EIM).
//! - Only when two distinct logical destinations resolve to the exact same `(real_ip, real_port)`
//!   does the bucket atomically assign an on-demand isolation socket (capped per family).
//! - Reverse restoration is atomically reserved before emission and obeys `DATA_UNMAPPED` for
//!   unmapped peer packets allowed under `EIF` / `ADF`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use weneed_config_adapter::{InboundAccessControl, NativeTunUdpNatPolicy};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, EgressDecision, EgressFilter, Host, Network};

use super::{
    AdaptiveUdpReply, LogicalDestKey, MAX_ISOLATION_SOCKETS_PER_FAMILY, MAX_UDP_PAYLOAD_LEN,
    PoolCounters, SlotGroupKey,
};
use weneed_platform_net::anti_dpi::UdpNoiseSender;
use weneed_platform_net::connection_budget::ConnectionPermit;
use crate::udp_hooks::{
    BoundServerDirectUdpSocket, ServerDirectUdpBindRequest, UdpDispatcher, UdpDispatchError,
    UdpRouteBucket,
};
use crate::{NetworkAuthority, PathLease, PlatformNetworkError};

const DEFAULT_MAX_SLOT_GROUPS_PER_BUCKET: usize = 4096;

#[derive(Default)]
struct DirectFlowTable {
    /// Active flow lock: `logical_dest_key -> (socket_id, locked_real_remote)`.
    flows: HashMap<LogicalDestKey, (u64, SocketAddr)>,
    /// Atomic reverse map: `(socket_id, real_remote) -> (logical_dest_key, original_client_dest, disable_domain_unmapping)`.
    reverse: HashMap<(u64, SocketAddr), (LogicalDestKey, Destination, bool)>,
    /// Contacted exact `(socket_id, real_remote)` endpoints (`APDF`).
    allowed_endpoints: HashSet<(u64, SocketAddr)>,
    /// Contacted canonical `(socket_id, real_ip)` addresses (`ADF`).
    allowed_ips: HashSet<(u64, IpAddr)>,
    /// Sockets that have emitted at least one datagram (`EIF`).
    active_sockets: HashSet<u64>,
}

impl DirectFlowTable {
    fn allows_incoming(
        &self,
        filtering: NativeTunUdpNatPolicy,
        socket_id: u64,
        peer: SocketAddr,
    ) -> bool {
        match filtering {
            NativeTunUdpNatPolicy::EndpointIndependent => self.active_sockets.contains(&socket_id),
            NativeTunUdpNatPolicy::AddressDependent => {
                self.allowed_ips.contains(&(socket_id, peer.ip()))
            }
            NativeTunUdpNatPolicy::AddressAndPortDependent => {
                self.allowed_endpoints.contains(&(socket_id, peer))
            }
        }
    }

    fn purge_socket(&mut self, socket_id: u64) {
        self.flows.retain(|_, (sid, _)| *sid != socket_id);
        self.reverse.retain(|(sid, _), _| *sid != socket_id);
        self.allowed_endpoints.retain(|(sid, _)| *sid != socket_id);
        self.allowed_ips.retain(|(sid, _)| *sid != socket_id);
        self.active_sockets.remove(&socket_id);
    }
}

#[derive(Clone)]
struct DirectSendHandle {
    socket: Arc<tokio::net::UdpSocket>,
    lease: Option<PathLease>,
    authority: Option<NetworkAuthority>,
    udp_noise: Option<Arc<tokio::sync::Mutex<UdpNoiseSender>>>,
}

struct SocketCountGuard {
    counters: Arc<PoolCounters>,
}

impl SocketCountGuard {
    fn new(counters: Arc<PoolCounters>) -> Self {
        counters.active_direct_sockets.fetch_add(1, Ordering::AcqRel);
        Self { counters }
    }
}

impl Drop for SocketCountGuard {
    fn drop(&mut self) {
        self.counters
            .active_direct_sockets
            .fetch_sub(1, Ordering::AcqRel);
    }
}

struct ReaderTaskGuard {
    counters: Arc<PoolCounters>,
}

impl ReaderTaskGuard {
    fn new(counters: Arc<PoolCounters>) -> Self {
        counters.active_reader_tasks.fetch_add(1, Ordering::AcqRel);
        Self { counters }
    }
}

impl Drop for ReaderTaskGuard {
    fn drop(&mut self) {
        self.counters
            .active_reader_tasks
            .fetch_sub(1, Ordering::AcqRel);
    }
}

struct BoundPoolSocket {
    id: u64,
    group_key: SlotGroupKey,
    handle: DirectSendHandle,
    _permit: Option<ConnectionPermit>,
    _count_guard: SocketCountGuard,
    cancel: CancellationToken,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for BoundPoolSocket {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.reader_task.abort();
    }
}

#[derive(Default)]
struct DirectSocketPool {
    next_id: u64,
    primaries: HashMap<(SlotGroupKey, bool), BoundPoolSocket>,
    primary_order: VecDeque<(SlotGroupKey, bool)>,
    isolated_v4: Vec<BoundPoolSocket>,
    isolated_v6: Vec<BoundPoolSocket>,
}

pub(super) struct DirectBucket {
    bucket: UdpRouteBucket,
    dispatcher: Arc<dyn UdpDispatcher>,
    source: Option<SocketAddr>,
    reply_tx: mpsc::Sender<AdaptiveUdpReply>,
    max_payload_bytes: usize,
    counters: Arc<PoolCounters>,
    last_active_ns: Arc<AtomicU64>,
    bucket_last_active_ns: Arc<AtomicU64>,
    effective_idle_ns: AtomicU64,
    rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    created_at: Instant,
    table: Arc<Mutex<DirectFlowTable>>,
    sockets_by_id: Mutex<HashMap<u64, DirectSendHandle>>,
    pool: tokio::sync::Mutex<DirectSocketPool>,
    cancel: CancellationToken,
}

impl Drop for DirectBucket {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl DirectBucket {
    #[allow(
        clippy::too_many_arguments,
        reason = "Internal direct bucket constructor wires orthogonal pool state, cancellation, and telemetry handles"
    )]
    pub(super) fn new(
        bucket: UdpRouteBucket,
        dispatcher: Arc<dyn UdpDispatcher>,
        source: Option<SocketAddr>,
        reply_tx: mpsc::Sender<AdaptiveUdpReply>,
        max_payload_bytes: usize,
        counters: Arc<PoolCounters>,
        last_active_ns: Arc<AtomicU64>,
        effective_idle: Option<Duration>,
        rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
        created_at: Instant,
        parent_cancel: &CancellationToken,
    ) -> Self {
        let cancel = super::link_child_cancellation(parent_cancel);
        let now_ns = super::duration_ns(created_at.elapsed());
        let idle_ns = super::bucket_idle_ns(effective_idle);
        Self {
            bucket,
            dispatcher,
            source,
            reply_tx,
            max_payload_bytes,
            counters,
            last_active_ns,
            bucket_last_active_ns: Arc::new(AtomicU64::new(now_ns)),
            effective_idle_ns: AtomicU64::new(idle_ns),
            rate_limiter,
            created_at,
            table: Arc::new(Mutex::new(DirectFlowTable::default())),
            sockets_by_id: Mutex::new(HashMap::new()),
            pool: tokio::sync::Mutex::new(DirectSocketPool::default()),
            cancel,
        }
    }

    pub(super) fn touch_activity(&self) {
        let ns = super::duration_ns(self.created_at.elapsed());
        self.bucket_last_active_ns.store(ns, Ordering::Release);
        self.last_active_ns.store(ns, Ordering::Release);
    }

    pub(super) fn last_active_elapsed_ns(&self) -> u64 {
        self.bucket_last_active_ns.load(Ordering::Acquire)
    }

    pub(super) fn bucket_last_active_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bucket_last_active_ns)
    }

    pub(super) fn set_effective_idle(&self, idle: Option<Duration>) {
        let idle_ns = super::bucket_idle_ns(idle);
        self.effective_idle_ns.store(idle_ns, Ordering::Release);
    }

    pub(super) fn effective_idle_ns(&self) -> Option<u64> {
        let ns = self.effective_idle_ns.load(Ordering::Acquire);
        (ns > 0).then_some(ns)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Single recv loop keeps lease checks, egress filtering, reverse-table lookup, and reply forwarding together"
    )]
    fn spawn_socket_reader(
        &self,
        socket_id: u64,
        socket: Arc<tokio::net::UdpSocket>,
        lease: Option<PathLease>,
        authority: Option<NetworkAuthority>,
        egress_filter: Option<Arc<EgressFilter>>,
        socket_cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let dispatcher = Arc::clone(&self.dispatcher);
        let outbound_index = self.bucket.outbound_index;
        let filtering = self.bucket.filtering;
        let table = Arc::clone(&self.table);
        let reply_tx = self.reply_tx.clone();
        let max_payload = self.max_payload_bytes;
        let counters = Arc::clone(&self.counters);
        let last_active_ns = Arc::clone(&self.last_active_ns);
        let bucket_last_active_ns = Arc::clone(&self.bucket_last_active_ns);
        let rate_limiter = self.rate_limiter.clone();
        let created_at = self.created_at;
        let bucket_cancel = self.cancel.clone();
        let guard = ReaderTaskGuard::new(Arc::clone(&counters));

        tokio::spawn(async move {
            let _task_guard = guard;
            let mut buf = vec![0u8; MAX_UDP_PAYLOAD_LEN + 1];
            loop {
                let recv_res = tokio::select! {
                    biased;
                    () = bucket_cancel.cancelled() => break,
                    () = socket_cancel.cancelled() => break,
                    res = socket.recv_from(&mut buf) => res,
                };
                match recv_res {
                    Ok((n, raw_src)) => {
                        if let (Some(lease), Some(authority)) = (lease.as_ref(), authority.as_ref())
                            && authority.with_path_lease_admission(lease, || ()).is_err()
                        {
                            break;
                        }
                        if n > max_payload {
                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let src = SocketAddr::new(raw_src.ip().to_canonical(), raw_src.port());
                        if dispatcher.is_self_loop_for_outbound(outbound_index, src.ip()) {
                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if let Some(filter) = egress_filter.as_ref()
                            && InboundAccessControl::evaluate_egress_udp(filter, src.ip(), src.port())
                                .0
                                != EgressDecision::Allow
                        {
                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let reply_source = {
                            let guard = table
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if !guard.allows_incoming(filtering, socket_id, src) {
                                counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            if let Some((_, orig_dest, disable_domain_unmapping)) =
                                guard.reverse.get(&(socket_id, src))
                            {
                                if *disable_domain_unmapping
                                    && matches!(orig_dest.host(), Host::Domain(_))
                                {
                                    counters.unmapped_replies.fetch_add(1, Ordering::Relaxed);
                                    Destination::new(Network::Udp, Host::Ip(src.ip()), src.port())
                                } else {
                                    counters.mapped_replies.fetch_add(1, Ordering::Relaxed);
                                    orig_dest.clone()
                                }
                            } else {
                                // `DATA_UNMAPPED` principle: preserve exact peer IP:Port, never guess a domain.
                                counters.unmapped_replies.fetch_add(1, Ordering::Relaxed);
                                Destination::new(Network::Udp, Host::Ip(src.ip()), src.port())
                            }
                        };

                        if let Some(limiter) = rate_limiter.as_ref()
                            && limiter.try_consume_udp_download(n).is_err()
                        {
                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let elapsed = super::duration_ns(created_at.elapsed());
                        bucket_last_active_ns.store(elapsed, Ordering::Release);
                        last_active_ns.store(elapsed, Ordering::Release);

                        let Some(payload) = buf.get(..n) else {
                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        let reply = AdaptiveUdpReply {
                            source: reply_source,
                            payload: payload.to_vec(),
                            outbound_index,
                        };
                        tokio::select! {
                            biased;
                            () = bucket_cancel.cancelled() => break,
                            () = socket_cancel.cancelled() => break,
                            send_res = reply_tx.send(reply) => {
                                if send_res.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionReset
                        ) => {}
                    Err(_) => break,
                }
            }
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Internal socket bind helper passes route, network selection, UDP noise, and deadline context"
    )]
    async fn bind_pool_socket(
        &self,
        socket_id: u64,
        group_key: SlotGroupKey,
        real_remote: SocketAddr,
        resolved_bind_opt: Option<IpAddr>,
        route_network_selection: Option<Arc<weneed_routing_core::NetworkSelectionPlan>>,
        route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
        deadline: Instant,
    ) -> Result<BoundPoolSocket, UdpDispatchError> {
        let BoundServerDirectUdpSocket {
            socket,
            lease,
            permit,
            authority,
            egress_filter,
            udp_noise,
        } = self
            .dispatcher
            .bind_server_direct_udp_socket(
                ServerDirectUdpBindRequest {
                    outbound_index: self.bucket.outbound_index,
                    real_remote,
                    resolved_bind_opt,
                    source: self.source,
                    route_network_selection,
                    route_udp_noise,
                    deadline,
                },
                &self.cancel,
            )
            .await?;
        let socket_cancel = CancellationToken::new();
        let reader_task = self.spawn_socket_reader(
            socket_id,
            Arc::clone(&socket),
            lease.clone(),
            authority.clone(),
            egress_filter,
            socket_cancel.clone(),
        );
        let handle = DirectSendHandle {
            socket,
            lease,
            authority,
            udp_noise: udp_noise.map(|n| Arc::new(tokio::sync::Mutex::new(n))),
        };
        let count_guard = SocketCountGuard::new(Arc::clone(&self.counters));
        Ok(BoundPoolSocket {
            id: socket_id,
            group_key,
            handle,
            _permit: permit,
            _count_guard: count_guard,
            cancel: socket_cancel,
            reader_task,
        })
    }

    /// Sends one datagram through this Direct Adaptive bucket, atomically reserving
    /// `(slot_id, real_remote) -> original_dest` before emitting any bytes.
    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "Atomic fast-path lookup, slot-group eviction, and reverse-table reservation remain cohesive for lock-order auditing"
    )]
    pub(super) async fn send_to(
        &self,
        logical_key: LogicalDestKey,
        original_dest: Destination,
        real_remote: SocketAddr,
        resolved_bind_opt: Option<IpAddr>,
        route_network_selection: Option<Arc<weneed_routing_core::NetworkSelectionPlan>>,
        route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
        disable_domain_unmapping: bool,
        deadline: Instant,
        payload: &[u8],
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > self.max_payload_bytes {
            return Err(UdpDispatchError::Wire);
        }
        let real_remote = SocketAddr::new(real_remote.ip().to_canonical(), real_remote.port());

        // Fast path: already locked flow keeps its `(socket_id, locked_real_remote)`.
        let cached = self
            .table
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .flows
            .get(&logical_key)
            .copied()
            .and_then(|(sock_id, locked_remote)| {
                self.sockets_by_id
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&sock_id)
                    .cloned()
                    .map(|handle| (handle, locked_remote))
            });

        let (handle, send_remote) = if let Some(hit) = cached {
            hit
        } else {
            // Slow path: serialize allocation + atomic reverse reservation under pool mutex.
            let mut pool = self.pool.lock().await;

            // Double-check in case a concurrent task bound the exact same `logical_key`.
            let raced = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .flows
                .get(&logical_key)
                .copied()
                .and_then(|(sock_id, locked_remote)| {
                    self.sockets_by_id
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&sock_id)
                        .cloned()
                        .map(|handle| (handle, locked_remote))
                });
            if let Some(hit) = raced {
                drop(pool);
                hit
            } else {
                let is_v6 = real_remote.is_ipv6();
                let group_key = SlotGroupKey::from_mapping(self.bucket.mapping, &logical_key);
                let primary_key = (group_key.clone(), is_v6);

                if !pool.primaries.contains_key(&primary_key) {
                    // Enforce bounded slot-group cap under ADM/APDM to avoid unbounded FD growth.
                    if pool.primaries.len() >= DEFAULT_MAX_SLOT_GROUPS_PER_BUCKET
                        && let Some(evict_key) = pool.primary_order.pop_front()
                        && let Some(evicted) = pool.primaries.remove(&evict_key)
                    {
                        self.sockets_by_id
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .remove(&evicted.id);
                        self.table
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .purge_socket(evicted.id);
                        evicted.cancel.cancel();
                        evicted.reader_task.abort();
                    }
                    let primary_id = pool.next_id;
                    pool.next_id = pool.next_id.saturating_add(1);
                    let bound = self
                        .bind_pool_socket(
                            primary_id,
                            group_key.clone(),
                            real_remote,
                            resolved_bind_opt,
                            route_network_selection.clone(),
                            route_udp_noise.clone(),
                            deadline,
                        )
                        .await?;
                    self.sockets_by_id
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(bound.id, bound.handle.clone());
                    pool.primary_order.push_back(primary_key.clone());
                    pool.primaries.insert(primary_key.clone(), bound);
                }

                // Atomically try primary socket first, then existing isolation sockets for the same family & group.
                let selected_existing = {
                    let Some(primary) = pool.primaries.get(&primary_key) else {
                        return Err(UdpDispatchError::Platform(
                            PlatformNetworkError::OutboundSocketLimit,
                        ));
                    };
                    let iso_list = if is_v6 {
                        &pool.isolated_v6
                    } else {
                        &pool.isolated_v4
                    };
                    let mut table = self
                        .table
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let primary_free = table
                        .reverse
                        .get(&(primary.id, real_remote))
                        .is_none_or(|(existing_key, _, _)| *existing_key == logical_key);
                    if primary_free {
                        table.reverse.insert(
                            (primary.id, real_remote),
                            (
                                logical_key.clone(),
                                original_dest.clone(),
                                disable_domain_unmapping,
                            ),
                        );
                        table.flows.insert(logical_key.clone(), (primary.id, real_remote));
                        table.allowed_endpoints.insert((primary.id, real_remote));
                        table.allowed_ips.insert((primary.id, real_remote.ip()));
                        table.active_sockets.insert(primary.id);
                        Some(primary.handle.clone())
                    } else if let Some(iso) = iso_list.iter().find(|iso| {
                        iso.group_key == group_key
                            && table
                                .reverse
                                .get(&(iso.id, real_remote))
                                .is_none_or(|(existing_key, _, _)| *existing_key == logical_key)
                    }) {
                        table.reverse.insert(
                            (iso.id, real_remote),
                            (
                                logical_key.clone(),
                                original_dest.clone(),
                                disable_domain_unmapping,
                            ),
                        );
                        table.flows.insert(logical_key.clone(), (iso.id, real_remote));
                        table.allowed_endpoints.insert((iso.id, real_remote));
                        table.allowed_ips.insert((iso.id, real_remote.ip()));
                        table.active_sockets.insert(iso.id);
                        Some(iso.handle.clone())
                    } else {
                        None
                    }
                };

                let chosen_handle = if let Some(found) = selected_existing {
                    found
                } else {
                    let iso_len = if is_v6 {
                        pool.isolated_v6.len()
                    } else {
                        pool.isolated_v4.len()
                    };
                    if iso_len >= MAX_ISOLATION_SOCKETS_PER_FAMILY {
                        return Err(UdpDispatchError::Platform(
                            PlatformNetworkError::OutboundSocketLimit,
                        ));
                    }
                    let iso_id = pool.next_id;
                    pool.next_id = pool.next_id.saturating_add(1);
                    let bound = self
                        .bind_pool_socket(
                            iso_id,
                            group_key,
                            real_remote,
                            resolved_bind_opt,
                            route_network_selection,
                            route_udp_noise,
                            deadline,
                        )
                        .await?;
                    self.counters
                        .total_isolated_sockets_created
                        .fetch_add(1, Ordering::Relaxed);
                    let chosen = bound.handle.clone();
                    self.sockets_by_id
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(bound.id, chosen.clone());
                    {
                        let mut table = self
                            .table
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        table.reverse.insert(
                            (bound.id, real_remote),
                            (logical_key.clone(), original_dest, disable_domain_unmapping),
                        );
                        table.flows.insert(logical_key, (bound.id, real_remote));
                        table.allowed_endpoints.insert((bound.id, real_remote));
                        table.allowed_ips.insert((bound.id, real_remote.ip()));
                        table.active_sockets.insert(bound.id);
                    }
                    if is_v6 {
                        pool.isolated_v6.push(bound);
                    } else {
                        pool.isolated_v4.push(bound);
                    }
                    chosen
                };
                drop(pool);
                (chosen_handle, real_remote)
            }
        };

        if let (Some(lease), Some(authority)) = (handle.lease.as_ref(), handle.authority.as_ref()) {
            authority
                .with_path_lease_admission(lease, || ())
                .map_err(|_| UdpDispatchError::Platform(PlatformNetworkError::Cancelled))?;
        }
        if let Some(ref noise_mtx) = handle.udp_noise {
            let mut sender = noise_mtx.lock().await;
            sender
                .send_noise_if_needed(send_remote.ip(), |pkt| {
                    let sock = Arc::clone(&handle.socket);
                    async move { sock.send_to(&pkt, send_remote).await.map(|_| ()) }
                })
                .await?;
        }
        let n = handle.socket.send_to(payload, send_remote).await?;
        if n != payload.len() {
            return Err(io::Error::from(io::ErrorKind::WriteZero).into());
        }
        if let Some(ref noise_mtx) = handle.udp_noise {
            noise_mtx.lock().await.record_app_activity();
        }
        self.touch_activity();
        Ok(())
    }

    pub(super) async fn close(&self) {
        self.cancel.cancel();
        let drained: Vec<BoundPoolSocket> = {
            let mut pool = self.pool.lock().await;
            let mut all = Vec::with_capacity(
                pool.primaries.len() + pool.isolated_v4.len() + pool.isolated_v6.len(),
            );
            for (_, sock) in pool.primaries.drain() {
                all.push(sock);
            }
            pool.primary_order.clear();
            all.append(&mut pool.isolated_v4);
            all.append(&mut pool.isolated_v6);
            all
        };
        self.sockets_by_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            table.flows.clear();
            table.reverse.clear();
            table.allowed_endpoints.clear();
            table.allowed_ips.clear();
            table.active_sockets.clear();
        }
        for mut bound in drained {
            bound.cancel.cancel();
            bound.reader_task.abort();
            let _ = (&mut bound.reader_task).await;
        }
    }
}
