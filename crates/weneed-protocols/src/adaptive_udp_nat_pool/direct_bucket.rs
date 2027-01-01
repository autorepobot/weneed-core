// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct outbound Adaptive Full-Cone / EIM / ADM / APDM UDP NAT bucket.
//!
//! - Under `EndpointIndependent` (default), all non-conflicting destinations in the same
//!   route bucket, IP family and physical binding share a primary egress UDP socket.
//! - Only when two distinct logical destinations resolve to the exact same `(real_ip, real_port)`
//!   does the bucket atomically assign an on-demand isolation socket (capped per family).
//! - A successful send publishes reverse restoration atomically and obeys `DATA_UNMAPPED` for
//!   unmapped peer packets allowed under `EIF` / `ADF`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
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
use weneed_platform_net::platform_network::UdpEgressBinding;
use crate::policy_types::GroupCancellation;
use crate::udp_hooks::{
    BoundServerDirectUdpSocket, ServerDirectUdpBinding, ServerDirectUdpBindRequest, UdpDispatcher, UdpDispatchError,
    UdpRouteBucket,
};
use crate::{NetworkAuthority, PathLease, PlatformNetworkError};
use crate::udp_hooks::direct_send::{DirectWrite, Mapping, Submission, can_share_path};

mod mappings;
#[cfg(test)]
mod pending_tests;

const DEFAULT_MAX_SLOT_GROUPS_PER_BUCKET: usize = 4096;

struct Flow {
    binding: (u64, SocketAddr),
    claim: Arc<mappings::Claim>,
}

pub(super) struct Admission {
    logical: LogicalDestKey,
    claim: Arc<mappings::Claim>,
    cached: Option<SelectedSocket>,
}

struct SelectedSocket {
    handle: Arc<DirectSendHandle>,
    peer: SocketAddr,
}

#[derive(Default)]
struct DirectFlowTable {
    // The first successful send publishes the handle and reverse route
    // together. Until then, only in-flight writers own the physical socket.
    sockets_by_id: HashMap<u64, Arc<DirectSendHandle>>,
    /// Each active flow pins a socket, a real remote and its logical owner.
    flows: HashMap<LogicalDestKey, Flow>,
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

    fn detach_socket(&mut self, socket_id: u64) -> DetachedSocket {
        // Detach by socket id in one critical section. Removing a claim can
        // take a second lock and wake budget waiters, so defer its destructor.
        let mut detached = DetachedSocket {
            _handle: self.sockets_by_id.remove(&socket_id),
            claims: Vec::new(),
        };
        if self.active_sockets.remove(&socket_id) {
            detached.claims.extend(
                self.flows
                    .extract_if(|_, flow| flow.binding.0 == socket_id)
                    .map(|(_, flow)| flow.claim),
            );
            self.reverse.retain(|(sid, _), _| *sid != socket_id);
            self.allowed_endpoints.retain(|(sid, _)| *sid != socket_id);
            self.allowed_ips.retain(|(sid, _)| *sid != socket_id);
        }
        detached
    }
}

#[must_use = "release the detached socket and its permit outside the flow table lock"]
struct DetachedSocket {
    _handle: Option<Arc<DirectSendHandle>>,
    claims: Vec<Arc<mappings::Claim>>,
}

struct SocketOwner {
    mapping: Weak<super::capacity::MappingPermit>,
    group_cancel: Option<Arc<GroupCancellation>>,
}

struct DirectSendHandle {
    id: u64,
    owner: SocketOwner,
    published: AtomicBool,
    ready: Arc<tokio::sync::Notify>,
    lifetime: SocketLifetime,
    socket: Arc<tokio::net::UdpSocket>,
    lease: Option<PathLease>,
    authority: Option<NetworkAuthority>,
    udp_noise: Option<tokio::sync::Mutex<UdpNoiseSender>>,
    _permit: Option<ConnectionPermit>,
    _count_guard: SocketCountGuard,
}

impl DirectSendHandle {
    fn shares_owner(&self, owner: &SocketOwner) -> bool {
        if !self.owner.mapping.ptr_eq(&owner.mapping) {
            return false;
        }
        match (self.owner.group_cancel.as_deref(), owner.group_cancel.as_deref()) {
            (None, None) => true,
            (Some(current), Some(other)) => current.same_generation(other),
            _ => false,
        }
    }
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

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct BindingGroup {
    mapping: SlotGroupKey,
    binding: UdpEgressBinding,
}

// A group observer belongs to the physical socket. Eviction and an
// abandoned bind must release it even when the bucket stays open.
struct SocketLifetime(CancellationToken);

impl Drop for SocketLifetime {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct BoundPoolSocket {
    id: u64,
    group_key: BindingGroup,
    writers: Weak<DirectSendHandle>,
    lifetime: SocketLifetime,
    reader_task: tokio::task::JoinHandle<()>,
}

impl Drop for BoundPoolSocket {
    fn drop(&mut self) {
        self.reader_task.abort();
    }
}

#[derive(Default)]
struct DirectSocketPool {
    next_id: u64,
    primaries: HashMap<(BindingGroup, bool), BoundPoolSocket>,
    primary_order: VecDeque<(BindingGroup, bool)>,
    isolated_v4: Vec<BoundPoolSocket>,
    isolated_v6: Vec<BoundPoolSocket>,
}

pub(super) struct DirectBucket {
    bucket: UdpRouteBucket,
    capacity: super::capacity::BucketCapacity,
    mappings: Arc<mappings::Mappings>,
    aliases: super::aliases::ReplyScope,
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
        capacity: super::capacity::BucketCapacity,
        aliases: super::aliases::ReplyScope,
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
            capacity,
            mappings: Arc::default(),
            aliases,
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
            pool: tokio::sync::Mutex::new(DirectSocketPool::default()),
            cancel,
        }
    }

    pub(super) fn touch_activity(&self) {
        let ns = super::duration_ns(self.created_at.elapsed());
        self.bucket_last_active_ns.fetch_max(ns, Ordering::Release);
        self.last_active_ns.fetch_max(ns, Ordering::Release);
    }

    #[cfg(test)]
    pub(super) fn has_bindings(&self) -> bool {
        let table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        !table.flows.is_empty() || !table.reverse.is_empty() || !table.allowed_endpoints.is_empty()
            || !table.allowed_ips.is_empty() || !table.active_sockets.is_empty()
    }

    pub(super) fn last_active_elapsed_ns(&self) -> u64 {
        self.bucket_last_active_ns.load(Ordering::Acquire)
    }

    pub(super) fn bucket_last_active_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.bucket_last_active_ns)
    }

    pub(super) fn active_write(&self) -> super::active_write::ActiveWrite<'_> {
        super::active_write::ActiveWrite::new(
            self.created_at,
            &self.effective_idle_ns,
            &self.bucket_last_active_ns,
            &self.cancel,
        )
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
        handle: &Arc<DirectSendHandle>,
        egress_filter: Option<Arc<EgressFilter>>,
    ) -> tokio::task::JoinHandle<()> {
        let socket_id = handle.id;
        let writers = Arc::downgrade(handle);
        let ready = Arc::clone(&handle.ready);
        let socket_cancel = handle.lifetime.0.clone();
        let dispatcher = Arc::clone(&self.dispatcher);
        let aliases = self.aliases.clone();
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

        tokio::spawn(async move {
            // notify_one retains the first publication even before this task
            // is polled. No pending reader prolongs an abandoned bind.
            tokio::select! {
                biased;
                () = bucket_cancel.cancelled() => return,
                () = socket_cancel.cancelled() => return,
                () = ready.notified() => {}
            }
            let Some(handle) = writers.upgrade() else { return };
            let socket = Arc::clone(&handle.socket);
            let lease = handle.lease.clone();
            let authority = handle.authority.clone();
            drop(handle);
            let _task_guard = ReaderTaskGuard::new(Arc::clone(&counters));
            let mut buf = vec![0u8; MAX_UDP_PAYLOAD_LEN + 1];
            let revoked = async {
                if let Some(lease) = &lease {
                    lease.cancelled().await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::pin!(revoked);
            loop {
                let recv_res = tokio::select! {
                    biased;
                    () = bucket_cancel.cancelled() => break,
                    () = socket_cancel.cancelled() => break,
                    () = &mut revoked => break,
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

                        if !aliases.permits(&reply_source) {
                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if let Some(limiter) = rate_limiter.as_ref()
                            && limiter.try_consume_udp_download(n).is_err()
                        {
                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let elapsed = super::duration_ns(created_at.elapsed());
                        bucket_last_active_ns.fetch_max(elapsed, Ordering::Release);
                        last_active_ns.fetch_max(elapsed, Ordering::Release);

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
                            () = &mut revoked => break,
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
            if lease.as_ref().is_some_and(PathLease::is_revoked) {
                // A retired group member may never receive another packet.
                // Detach its physical resources even when the pool stays idle.
                let retired = table.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                    .detach_socket(socket_id);
                drop(retired);
            }
        })
    }

    async fn bind_pool_socket(
        &self,
        pool: &mut DirectSocketPool,
        group_key: BindingGroup,
        owner: SocketOwner,
        real_remote: SocketAddr,
        route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
        deadline: Instant,
    ) -> Result<(BoundPoolSocket, Arc<DirectSendHandle>), UdpDispatchError> {
        let socket_id = pool.next_id;
        let next = socket_id.checked_add(1)
            .ok_or(UdpDispatchError::Platform(PlatformNetworkError::OutboundSocketLimit))?;
        pool.next_id = next;
        let lifetime = SocketLifetime(CancellationToken::new());
        let request = ServerDirectUdpBindRequest {
            outbound_index: self.bucket.outbound_index,
            real_remote,
            binding: ServerDirectUdpBinding {
                egress: group_key.binding.clone(),
                group_cancel: owner.group_cancel.clone(),
            },
            source: self.source,
            route_udp_noise,
            deadline,
        };
        let BoundServerDirectUdpSocket {
            socket,
            lease,
            permit,
            authority,
            egress_filter,
            udp_noise,
        } = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled)),
            result = self.dispatcher.bind_server_direct_udp_socket(request, &lifetime.0) => result?,
        };
        if self.cancel.is_cancelled() || lease.as_ref().is_some_and(PathLease::is_revoked) {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
        }
        let handle = Arc::new(DirectSendHandle {
            id: socket_id,
            owner,
            published: AtomicBool::new(false),
            ready: Arc::default(),
            lifetime: SocketLifetime(lifetime.0.clone()),
            socket,
            lease,
            authority,
            udp_noise: udp_noise.map(tokio::sync::Mutex::new),
            _permit: permit,
            _count_guard: SocketCountGuard::new(Arc::clone(&self.counters)),
        });
        let reader_task = self.spawn_socket_reader(&handle, egress_filter);
        let bound = BoundPoolSocket {
            id: socket_id,
            group_key,
            writers: Arc::downgrade(&handle),
            lifetime,
            reader_task,
        };
        Ok((bound, handle))
    }

    pub(super) fn admit(
        &self,
        logical: LogicalDestKey,
        effective: &Destination,
    ) -> Result<Admission, UdpDispatchError> {
        if let Some((socket, claim)) = self.cached(&logical) {
            return Ok(Admission { logical, claim, cached: Some(socket) });
        }
        let effective = LogicalDestKey::from_destination(effective);
        let group = SlotGroupKey::from_mapping(self.bucket.mapping, &logical, &effective);
        let claim = self.mappings.claim(&self.capacity, group, &logical, effective)?;
        Ok(Admission { logical, claim, cached: None })
    }

    fn cached(&self, key: &LogicalDestKey) -> Option<(SelectedSocket, Arc<mappings::Claim>)> {
        let mut table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let flow = table.flows.get(key)?;
        let (id, peer) = flow.binding;
        let handle = table.sockets_by_id.get(&id)?;
        if handle.owner.group_cancel.as_deref().is_some_and(GroupCancellation::is_cancelled) {
            // A switch back to the same member can beat the reader's wake.
            // The new generation must not inherit the cancelled mapping.
            let retired = table.detach_socket(id);
            drop(table);
            drop(retired);
            return None;
        }
        Some((SelectedSocket { handle: Arc::clone(handle), peer }, Arc::clone(&flow.claim)))
    }

    fn share_socket(
        &self,
        pool: &DirectSocketPool,
        key: &(BindingGroup, bool),
        logical: &LogicalDestKey,
        remote: SocketAddr,
        owner: &SocketOwner,
    ) -> Option<Arc<DirectSendHandle>> {
        let isolated = if key.1 { &pool.isolated_v6 } else { &pool.isolated_v4 };
        pool.primaries.get(key).into_iter().chain(isolated).find_map(|slot| {
            if slot.group_key != key.0 {
                return None;
            }
            let handle = slot.writers.upgrade()?;
            if !handle.shares_owner(owner) || !can_share_path(handle.authority.as_ref(), handle.lease.as_ref()) {
                return None;
            }
            let allowed = {
                let table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                (!handle.published.load(Ordering::Acquire) || table.sockets_by_id.contains_key(&slot.id))
                    && table.reverse.get(&(slot.id, remote)).is_none_or(|(bound, _, _)| bound == logical)
            };
            allowed.then_some(handle)
        })
    }

    // The caller holds the async pool lock. Only withdraw slots that no
    // sender holds. Drop pooled resources outside the synchronous table lock.
    fn withdraw(&self, slot: &BoundPoolSocket) -> bool {
        let mut table = self.table.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(handle) = table.sockets_by_id.get(&slot.id) else {
            return slot.writers.strong_count() == 0;
        };
        if Arc::strong_count(handle) != 1 {
            return false;
        }
        if table.active_sockets.contains(&slot.id)
            && !handle.lease.as_ref().is_some_and(PathLease::is_revoked)
        {
            return false;
        }
        let retired = table.detach_socket(slot.id);
        drop(table);
        drop(retired);
        true
    }

    fn reserve_slot(
        &self,
        pool: &mut DirectSocketPool,
        key: &(BindingGroup, bool),
    ) -> Result<bool, UdpDispatchError> {
        let full = UdpDispatchError::Platform(PlatformNetworkError::OutboundSocketLimit);
        let isolated = if key.1 { &mut pool.isolated_v6 } else { &mut pool.isolated_v4 };
        isolated.retain(|slot| !self.withdraw(slot));
        if let Some(primary) = pool.primaries.get(key) {
            if !self.withdraw(primary) {
                return if isolated.len() < MAX_ISOLATION_SOCKETS_PER_FAMILY { Ok(false) } else { Err(full) };
            }
            pool.primaries.remove(key);
            pool.primary_order.retain(|k| k != key);
        }
        if pool.primaries.len() >= DEFAULT_MAX_SLOT_GROUPS_PER_BUCKET {
            // Only retired or never-published mappings may be reclaimed.
            let empty = pool.primary_order.iter().position(|k| {
                pool.primaries.get(k).is_some_and(|slot| self.withdraw(slot))
            });
            let Some(index) = empty else {
                return Err(full);
            };
            if let Some(old) = pool.primary_order.remove(index) {
                pool.primaries.remove(&old);
            }
        }
        Ok(true)
    }

    async fn select_socket(
        &self,
        admission: &mut Admission,
        real_remote: SocketAddr,
        binding: ServerDirectUdpBinding,
        route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
        deadline: Instant,
    ) -> Result<SelectedSocket, UdpDispatchError> {
        if let Some(hit) = admission.cached.take() {
            return Ok(hit);
        }
        let mut pool = self.pool.lock().await;
        if let Some((hit, claim)) = self.cached(&admission.logical) {
            admission.claim = claim;
            return Ok(hit);
        }
        if self.cancel.is_cancelled()
            || binding.group_cancel.as_deref().is_some_and(GroupCancellation::is_cancelled)
        {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
        }
        let group = BindingGroup {
            mapping: admission.claim.group().clone(),
            binding: binding.egress,
        };
        let owner = SocketOwner {
            mapping: admission.claim.owner(),
            group_cancel: binding.group_cancel,
        };
        let key = (group.clone(), real_remote.is_ipv6());
        if let Some(handle) = self.share_socket(&pool, &key, &admission.logical, real_remote, &owner) {
            return Ok(SelectedSocket { handle, peer: real_remote });
        }
        let primary = self.reserve_slot(&mut pool, &key)?;
        let (bound, handle) = self.bind_pool_socket(
            &mut pool, group, owner, real_remote, route_udp_noise, deadline,
        ).await?;
        if primary {
            pool.primary_order.push_back(key.clone());
            pool.primaries.insert(key, bound);
        } else {
            self.counters.total_isolated_sockets_created.fetch_add(1, Ordering::Relaxed);
            if key.1 {
                pool.isolated_v6.push(bound);
            } else {
                pool.isolated_v4.push(bound);
            }
        }
        Ok(SelectedSocket { handle, peer: real_remote })
    }

    #[allow(clippy::too_many_arguments, reason = "One routing decision carries independent physical and logical identities")]
    pub(super) async fn send_to(
        &self,
        mut route: Admission,
        original_dest: Destination,
        real_remote: SocketAddr,
        egress: ServerDirectUdpBinding,
        route_udp_noise: Option<Arc<weneed_routing_core::UdpNoisePlan>>,
        disable_domain_unmapping: bool,
        deadline: Instant,
        payload: &[u8],
        admission: &super::Routed<'_>,
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > self.max_payload_bytes {
            return Err(UdpDispatchError::Wire);
        }
        let real_remote = SocketAddr::new(real_remote.ip().to_canonical(), real_remote.port());
        // Only a race before the first successful syscall can require
        // another selection. Already submitted application data is final.
        for _ in 0..=MAX_ISOLATION_SOCKETS_PER_FAMILY + 1 {
            admission.check()?;
            if egress.group_cancel.as_deref().is_some_and(GroupCancellation::is_cancelled) {
                return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
            }
            let SelectedSocket { handle, peer: send_remote } = self.select_socket(
                &mut route, real_remote, egress.clone(), route_udp_noise.clone(), deadline,
            ).await?;
            let logical_key = &route.logical;
            admission.check()?;
            if !self.aliases.permits(&original_dest) {
                return Err(UdpDispatchError::MappingWithdrawn);
            }
            let binding = (handle.id, send_remote);
            let write = DirectWrite {
                socket: &handle.socket,
                remote: send_remote,
                authority: handle.authority.as_ref(),
                lease: handle.lease.as_ref(),
                group: handle.owner.group_cancel.as_deref(),
                stop: &self.cancel,
            };
            let mut noise = match &handle.udp_noise {
                Some(lock) => Some(write.wait(lock.lock()).await?),
                None => None,
            };
            if let Some(sender) = noise.as_mut() {
                admission.check()?;
                let established = self.cached(logical_key).is_some_and(|(active, _)| (active.handle.id, active.peer) == binding);
                let prefix = &write;
                let emitted = write.wait(sender.send_noise_if_needed(send_remote.ip(), |packet| {
                    async move {
                        if admission.check().is_err() {
                            return Err(io::ErrorKind::Interrupted.into());
                        }
                        prefix.send_prefix(&packet, established).await
                    }
                })).await?;
                if emitted.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::Interrupted) {
                    admission.check()?;
                }
                emitted?;
            }
            let mut start_reader = false;
            let sent = write.commit(payload, &self.table, |table| {
                if admission.check().is_err() {
                    return Mapping::Conflict;
                }
                if let Some(current) = table.flows.get(logical_key) {
                    return if current.binding == binding { Mapping::Existing } else { Mapping::Conflict };
                }
                if !table.reverse.contains_key(&binding)
                    && (!handle.published.load(Ordering::Acquire) || table.sockets_by_id.contains_key(&handle.id))
                {
                    Mapping::New
                } else {
                    Mapping::Conflict
                }
            }, |table| {
                if !table.flows.contains_key(logical_key) {
                    table.reverse.insert(binding, (logical_key.clone(), original_dest.clone(), disable_domain_unmapping));
                    table.flows.insert(logical_key.clone(), Flow {
                        binding,
                        claim: Arc::clone(&route.claim),
                    });
                    table.allowed_endpoints.insert(binding);
                    table.allowed_ips.insert((handle.id, send_remote.ip()));
                    if table.active_sockets.insert(handle.id) {
                        handle.published.store(true, Ordering::Release);
                        table.sockets_by_id.insert(handle.id, Arc::clone(&handle));
                        start_reader = true;
                    }
                }
            }).await?;
            if sent == Submission::Written {
                if start_reader {
                    handle.ready.notify_one();
                }
                if let Some(sender) = noise.as_mut() {
                    sender.record_app_activity();
                }
                self.touch_activity();
                return Ok(());
            }
            admission.check()?;
        }
        Err(UdpDispatchError::Io(io::ErrorKind::WouldBlock))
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
        let _registered = {
            let mut table = self
                .table
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *table)
        };
        for mut bound in drained {
            bound.lifetime.0.cancel();
            bound.reader_task.abort();
            let _ = (&mut bound.reader_task).await;
        }
    }
}

#[cfg(all(test, feature = "transport-xhttp"))]
#[path = "retire_wake.rs"]
mod retire_wake;
