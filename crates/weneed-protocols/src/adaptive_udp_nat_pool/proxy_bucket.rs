// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Chained upstream proxy and mock-dispatcher fallback buckets for [`super::AdaptiveUdpNatPool`].

mod association;
mod ownership;
mod upload;

use association::{AddressedInput, FixedInput, ReplyPath};
use upload::{Upload, Waiting};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_config_adapter::{NativeTunUdpNatPolicy, UdpAssociationMode};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, InboundIdentity, InboundPrincipal};

use super::{
    AdaptiveUdpReply, LogicalDestKey, LogicalHostKey, PoolCounters, PreopenedProxySeed, ProxyReplyReverseTable,
};
use crate::ResolverScope;
use crate::udp_hooks::{destinations, submission::credit::Routed};
use crate::udp_hooks::{
    ServerProxyUdpAssociation, UdpDispatchError, UdpDispatcher, UdpRouteBucket,
};

const PROXY_ASSOC_CHANNEL_CAP: usize = 64;
const MAX_PROXY_ASSOCS_PER_BUCKET: usize = 512;

struct ProxyAssocDatagram {
    original_dest: Destination,
    effective_dest: Destination,
    disable_domain_unmapping: bool,
    payload: Upload,
}

struct ProxyTaskGuard {
    counters: Arc<PoolCounters>,
}

impl ProxyTaskGuard {
    fn new(counters: Arc<PoolCounters>) -> Self {
        counters.active_proxy_tasks.fetch_add(1, Ordering::AcqRel);
        Self { counters }
    }
}

impl Drop for ProxyTaskGuard {
    fn drop(&mut self) {
        self.counters
            .active_proxy_tasks
            .fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct ProxyBucketInner {
    next_gen: u64,
    owners: ownership::Ownership,
    tasks: JoinSet<u64>,
}

impl ProxyBucketInner {
    fn reap(&mut self, counters: &PoolCounters) {
        while let Some(result) = self.tasks.try_join_next() {
            match result {
                Ok(id) => self.owners.remove(id),
                Err(_) => {
                    counters.proxy_task_failures.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
}

pub(super) struct ProxyBucket {
    bucket: UdpRouteBucket,
    capacity: super::capacity::BucketCapacity,
    aliases: super::aliases::ReplyScope,
    supports_multi_target: bool,
    force_per_target: Arc<AtomicBool>,
    assoc_mode: UdpAssociationMode,
    dispatcher: Arc<dyn UdpDispatcher>,
    source: Option<SocketAddr>,
    establishment_timeout: Duration,
    max_payload_bytes: usize,
    reply_tx: mpsc::Sender<AdaptiveUdpReply>,
    counters: Arc<PoolCounters>,
    last_active_ns: Arc<AtomicU64>,
    bucket_last_active_ns: Arc<AtomicU64>,
    effective_idle_ns: AtomicU64,
    rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    preopened_seed: Option<Arc<Mutex<Option<PreopenedProxySeed>>>>,
    created_at: Instant,
    cancel: CancellationToken,
    inner: tokio::sync::Mutex<ProxyBucketInner>,
}

impl Drop for ProxyBucket {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl ProxyBucket {
    #[allow(
        clippy::too_many_arguments,
        reason = "Internal proxy bucket constructor wires orthogonal pool policy, dispatcher, and telemetry handles"
    )]
    pub(super) fn new(
        bucket: UdpRouteBucket,
        capacity: super::capacity::BucketCapacity,
        aliases: super::aliases::ReplyScope,
        supports_multi_target: bool,
        assoc_mode: UdpAssociationMode,
        dispatcher: Arc<dyn UdpDispatcher>,
        source: Option<SocketAddr>,
        establishment_timeout: Duration,
        max_payload_bytes: usize,
        reply_tx: mpsc::Sender<AdaptiveUdpReply>,
        counters: Arc<PoolCounters>,
        last_active_ns: Arc<AtomicU64>,
        effective_idle: Option<Duration>,
        rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
        preopened_seed: Option<Arc<Mutex<Option<PreopenedProxySeed>>>>,
        created_at: Instant,
        parent_cancel: &CancellationToken,
    ) -> Self {
        let cancel = super::link_child_cancellation(parent_cancel);
        let now_ns = super::duration_ns(created_at.elapsed());
        let idle_ns = super::bucket_idle_ns(effective_idle);
        Self {
            bucket,
            capacity,
            aliases,
            supports_multi_target,
            force_per_target: Arc::new(AtomicBool::new(false)),
            assoc_mode,
            dispatcher,
            source,
            establishment_timeout,
            max_payload_bytes,
            reply_tx,
            counters,
            last_active_ns,
            bucket_last_active_ns: Arc::new(AtomicU64::new(now_ns)),
            effective_idle_ns: AtomicU64::new(idle_ns),
            rate_limiter,
            preopened_seed,
            created_at,
            cancel,
            inner: tokio::sync::Mutex::new(ProxyBucketInner::default()),
        }
    }

    pub(super) fn touch_activity(&self) {
        let ns = super::duration_ns(self.created_at.elapsed());
        self.bucket_last_active_ns.fetch_max(ns, Ordering::Release);
        self.last_active_ns.fetch_max(ns, Ordering::Release);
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

    pub(super) async fn send_to(
        &self,
        original_dest: Destination,
        effective_dest: Destination,
        plan: &crate::udp_hooks::ServerUdpRoutePlan,
        payload: Vec<u8>,
        completion: Routed<'_>,
        destination: super::publication::Admission,
    ) -> Result<(), UdpDispatchError> {
        if payload.len() > self.max_payload_bytes {
            return Err(UdpDispatchError::Wire);
        }
        let (payload, receipt) = completion.prepare(payload);
        let mut packet = ProxyAssocDatagram {
            original_dest,
            effective_dest,
            disable_domain_unmapping: plan.udp_disable_domain_unmapping,
            payload: payload.into(),
        };
        let claim = ownership::Claim::new(
            &packet,
            self.supports_multi_target && !self.force_per_target.load(Ordering::Acquire),
            self.bucket.mapping,
            self.assoc_mode,
            &plan.outbound_kind,
        );

        // Reserve the channel without holding the owner lock across an await.
        // Revalidate the association before publishing a provisional claim.
        let mut pending = None;
        let mut closed = false;
        let mut attempts = 0;
        let waiting = loop {
            attempts += 1;
            if attempts > 4 {
                return Err(UdpDispatchError::Io(std::io::ErrorKind::WouldBlock));
            }
            let sender = {
                let mut inner = self.inner.lock().await;
                if self.cancel.is_cancelled() || claim.cancelled() || packet.payload.data.abandoned() {
                    return Err(cancelled());
                }
                inner.reap(&self.counters);
                let Some((id, sender)) = inner.owners.candidate(&claim) else {
                    break self.spawn_assoc(&mut inner, &claim, packet, plan, destination)?;
                };
                let permit = match pending.take() {
                    Some((held, permit)) if held == id => Some(permit),
                    _ => match sender.clone().try_reserve_owned() {
                        Ok(permit) => Some(permit),
                        Err(mpsc::error::TrySendError::Full(_)) => None,
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            inner.owners.remove(id);
                            continue;
                        }
                    },
                };
                if let Some(permit) = permit {
                    let mapping = match inner.owners.claim(id, &claim) {
                        Err(UdpDispatchError::MappingWithdrawn) => continue,
                        result => result?,
                    };
                    let waiting = packet.payload.track(destination, mapping);
                    permit.send(packet);
                    break waiting;
                }
                (id, sender)
            };
            let (id, tx) = sender;
            let result = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(cancelled()),
                result = tx.reserve_owned() => result,
            };
            match result {
                Ok(permit) => pending = Some((id, permit)),
                Err(_) if !closed => closed = true,
                Err(_) => return Err(UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe)),
            }
        };
        receipt.wait(&self.cancel, self.bucket.outbound_index).await?;
        waiting.transferred();
        self.touch_activity();
        Ok(())
    }

    fn spawn_assoc(
        &self,
        inner: &mut ProxyBucketInner,
        claim: &ownership::Claim,
        mut first: ProxyAssocDatagram,
        plan: &crate::udp_hooks::ServerUdpRoutePlan,
        destination: super::publication::Admission,
    ) -> Result<Waiting, UdpDispatchError> {
        if inner.owners.live() >= MAX_PROXY_ASSOCS_PER_BUCKET {
            return Err(UdpDispatchError::MappingCapacity);
        }
        let slot = self.capacity.reserve()?;
        let task_gen = inner.next_gen.checked_add(1).ok_or(UdpDispatchError::MappingCapacity)?;
        inner.next_gen = task_gen;
        let (ptx, packets) = mpsc::channel(PROXY_ASSOC_CHANNEL_CAP);
        let allow_multi = claim.multiple();
        let domain_only = claim.domain_only();
        let scope = plan.resolver_scope;
        let selection = plan.outbound_kind.clone();
        let mapping = inner.owners.reserve(task_gen, ptx, claim);
        let dispatcher = Arc::clone(&self.dispatcher);
        let mut path = ReplyPath {
            lifetime: None,
            outbound_index: self.bucket.outbound_index,
            aliases: self.aliases.clone(),
            max_payload: self.max_payload_bytes,
            replies: self.reply_tx.clone(),
            counters: Arc::clone(&self.counters),
            last_active: Arc::clone(&self.last_active_ns),
            bucket_active: Some(Arc::clone(&self.bucket_last_active_ns)),
            rate_limiter: self.rate_limiter.clone(),
            created_at: self.created_at,
        };
        let filtering = self.bucket.filtering;
        let source = self.source;
        let est_timeout = self.establishment_timeout;
        let cancel = self.cancel.clone();
        let force_per_target = Arc::clone(&self.force_per_target);
        let claimed_seed = self.preopened_seed.as_ref().and_then(|seed_slot| {
            let mut guard = seed_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard
                .as_ref()
                .is_some_and(|(seed_idx, ..)| *seed_idx == path.outbound_index)
            {
                guard.take()
            } else {
                None
            }
        });
        path.lifetime = Some(mapping.activate(slot, claimed_seed.is_some()));
        let waiting = first.payload.track(destination, Some(mapping));
        let guard = ProxyTaskGuard::new(Arc::clone(&self.counters));

        inner.tasks.spawn(async move {
            let _task_guard = guard;
            if let Some((_, reader, writer, stream)) = claimed_seed {
                let _stream = stream;
                let input = AddressedInput {
                    first,
                    packets,
                    filtering,
                    domain_only,
                };
                path.addressed(&cancel, input, reader, writer).await;
                return task_gen;
            }
            first.payload.withdraw_if_abandoned();
            let Some(deadline) = Instant::now().checked_add(est_timeout) else {
                return task_gen;
            };
            let request = crate::udp_hooks::UdpOutboundOpenRequest {
                outbound_index: path.outbound_index,
                selection: Some(selection),
                logical: first.effective_dest.clone(),
                allow_multi_target: allow_multi,
                deadline,
                scope,
                source,
            };
            let association = tokio::select! {
                biased;
                () = cancel.cancelled() => return task_gen,
                () = path.unused() => return task_gen,
                result = async {
                    dispatcher.open_server_proxy_udp_association(request, &cancel).await
                } => result,
            };
            match association {
                Ok(ServerProxyUdpAssociation::MultiTarget {
                    reader,
                    writer,
                    stream,
                }) => {
                    let _stream = stream;
                    let input = AddressedInput {
                        first,
                        packets,
                        filtering,
                        domain_only,
                    };
                    path.addressed(&cancel, input, reader, writer).await;
                }
                Ok(ServerProxyUdpAssociation::SingleTarget {
                    reader,
                    writer,
                    stream,
                }) => {
                    let _stream = stream;
                    if allow_multi {
                        force_per_target.store(true, Ordering::Release);
                    }
                    let source = association::fixed_source(&first);
                    let input = FixedInput::Routed {
                        target: LogicalDestKey::from_destination(&first.effective_dest),
                        original: LogicalDestKey::from_destination(&first.original_dest),
                        packets,
                    };
                    path.fixed(&cancel, input, first.payload, source, reader, writer)
                        .await;
                }
                Ok(ServerProxyUdpAssociation::Blackhole) => {
                    first.payload.complete(&Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::RouteRejected)));
                }
                Err(error) => first.payload.complete(&Err(error)),
            }
            task_gen
        });
        Ok(waiting)
    }
}

/// Fallback per-destination relay used only when a custom/mock [`UdpDispatcher`]
/// does not implement [`UdpDispatcher::plan_server_udp_route`].
pub(super) struct FallbackRelay {
    dispatcher: Arc<dyn UdpDispatcher>,
    inbound: Option<Arc<InboundIdentity>>,
    source: Option<SocketAddr>,
    scope: Option<ResolverScope>,
    principal: InboundPrincipal,
    establishment_timeout: Duration,
    max_payload_bytes: usize,
    reply_tx: mpsc::Sender<AdaptiveUdpReply>,
    counters: Arc<PoolCounters>,
    last_active_ns: Arc<AtomicU64>,
    rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    created_at: Instant,
    cancel: CancellationToken,
    inner: tokio::sync::Mutex<FallbackInner>,
}

struct FallbackInner {
    entries: HashMap<LogicalDestKey, (usize, mpsc::Sender<Upload>)>,
    order: VecDeque<LogicalDestKey>,
    tasks: JoinSet<()>,
}

impl FallbackInner {
    fn purge_closed(&mut self) {
        self.entries.retain(|_, (_, tx)| !tx.is_closed());
        self.order.retain(|key| self.entries.contains_key(key));
    }

    fn insert_entry(
        &mut self,
        key: LogicalDestKey,
        outbound_index: usize,
        tx: mpsc::Sender<Upload>,
    ) {
        self.order.retain(|candidate| candidate != &key);
        self.entries.insert(key.clone(), (outbound_index, tx));
        self.order.push_back(key);
    }
}

impl Drop for FallbackRelay {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl FallbackRelay {
    #[allow(
        clippy::too_many_arguments,
        reason = "Internal fallback relay constructor wires orthogonal dispatcher, user, and telemetry handles"
    )]
    pub(super) fn new(
        dispatcher: Arc<dyn UdpDispatcher>,
        inbound: Option<Arc<InboundIdentity>>,
        source: Option<SocketAddr>,
        scope: Option<ResolverScope>,
        principal: InboundPrincipal,
        establishment_timeout: Duration,
        max_payload_bytes: usize,
        reply_tx: mpsc::Sender<AdaptiveUdpReply>,
        counters: Arc<PoolCounters>,
        last_active_ns: Arc<AtomicU64>,
        rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
        created_at: Instant,
        parent_cancel: &CancellationToken,
    ) -> Self {
        Self {
            dispatcher,
            inbound,
            source,
            scope,
            principal,
            establishment_timeout,
            max_payload_bytes,
            reply_tx,
            counters,
            last_active_ns,
            rate_limiter,
            created_at,
            cancel: super::link_child_cancellation(parent_cancel),
            inner: tokio::sync::Mutex::new(FallbackInner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                tasks: JoinSet::new(),
            }),
        }
    }

    pub(super) async fn send_to(
        &self,
        key: LogicalDestKey,
        dest: Destination,
        payload: Vec<u8>,
        completion: Routed<'_>,
        destination: destinations::Admission,
    ) -> Result<(usize, bool), UdpDispatchError> {
        if payload.len() > self.max_payload_bytes {
            return Err(UdpDispatchError::Wire);
        }
        let (data, receipt) = completion.prepare(payload);
        let mut payload = Upload::from(data);
        let waiting = payload.track(destination.into(), None);
        let existing = {
            let mut inner = self.inner.lock().await;
            if self.cancel.is_cancelled() || payload.data.abandoned() {
                return Err(cancelled());
            }
            while let Some(result) = inner.tasks.try_join_next() {
                if result.is_err() {
                    self.counters
                        .proxy_task_failures
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            inner
                .entries
                .get(&key)
                .filter(|(_, tx)| !tx.is_closed())
                .map(|(idx, tx)| (*idx, tx.clone()))
        };
        if let Some((idx, tx)) = existing {
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(cancelled()),
                result = tx.send(payload) => result
                    .map_err(|_| UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe))?,
            }
            receipt.wait(&self.cancel, idx).await?;
            waiting.transferred();
            return Ok((idx, false));
        }

        let deadline = Instant::now()
            .checked_add(self.establishment_timeout)
            .ok_or(UdpDispatchError::Io(std::io::ErrorKind::InvalidInput))?;
        let opening = self.dispatcher.open_destination(
            crate::udp_hooks::UdpDestinationOpenRequest {
                logical: dest.clone(),
                deadline,
                scope: self.scope,
                source: self.source,
                inbound: self.inbound.clone(),
                origin: crate::udp_hooks::UdpDestinationOrigin::Inbound {
                    unassigned_host: false,
                },
                principal: self.principal.clone(),
                initial_payload: None,
                dscp: None,
            },
            &self.cancel,
        );
        let open = tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(cancelled()),
            result = opening => result?,
        };
        let outbound_index = open.outbound_index;
        let Some(conn) = open.connection else {
            return Ok((outbound_index, true));
        };
        let (reader, mut writer) = conn.split();
        let (tx, packets) = mpsc::channel::<Upload>(32);
        let cancel = self.cancel.clone();
        let path = ReplyPath {
            lifetime: None,
            outbound_index,
            aliases: super::aliases::ReplyScope::default(),
            max_payload: self.max_payload_bytes,
            replies: self.reply_tx.clone(),
            counters: Arc::clone(&self.counters),
            last_active: Arc::clone(&self.last_active_ns),
            bucket_active: None,
            rate_limiter: self.rate_limiter.clone(),
            created_at: self.created_at,
        };
        let mut inner = self.inner.lock().await;
        if cancel.is_cancelled() || payload.data.abandoned() {
            drop(inner);
            path.finish(writer.close()).await;
            return Err(cancelled());
        }
        let guard = ProxyTaskGuard::new(Arc::clone(&self.counters));
        inner.purge_closed();
        if inner.entries.len() >= MAX_PROXY_ASSOCS_PER_BUCKET
            && let Some(evict) = inner.order.pop_front()
        {
            inner.entries.remove(&evict);
        }
        inner.insert_entry(key, outbound_index, tx);
        inner.tasks.spawn(async move {
            let _task_guard = guard;
            let _stream = open.stream;
            path.fixed(
                &cancel,
                FixedInput::Fallback(packets),
                payload,
                dest,
                reader,
                writer,
            )
            .await;
        });
        drop(inner);
        receipt.wait(&self.cancel, outbound_index).await?;
        waiting.transferred();
        Ok((outbound_index, false))
    }
}

/// Stop every route first. A stalled writer must not multiply the grace
/// interval by the number of routes in this pool.
pub(super) async fn close_associations(
    buckets: Vec<Arc<ProxyBucket>>,
    fallback: Option<&FallbackRelay>,
) {
    for bucket in &buckets {
        bucket.cancel.cancel();
    }
    if let Some(fallback) = fallback {
        fallback.cancel.cancel();
    }
    let deadline = tokio::time::Instant::now() + association::CLOSE_LIMIT;
    for bucket in buckets {
        let tasks = {
            let mut inner = bucket.inner.lock().await;
            inner.owners = ownership::Ownership::default();
            std::mem::take(&mut inner.tasks)
        };
        drain(tasks, &bucket.counters, deadline).await;
    }
    if let Some(fallback) = fallback {
        let tasks = {
            let mut inner = fallback.inner.lock().await;
            inner.entries.clear();
            inner.order.clear();
            std::mem::take(&mut inner.tasks)
        };
        drain(tasks, &fallback.counters, deadline).await;
    }
}

async fn drain<T: 'static>(
    mut tasks: JoinSet<T>,
    counters: &PoolCounters,
    deadline: tokio::time::Instant,
) {
    while !tasks.is_empty() {
        match tokio::time::timeout_at(deadline, tasks.join_next()).await {
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) => {
                counters.proxy_task_failures.fetch_add(1, Ordering::Relaxed);
            }
            Ok(None) => break,
            Err(_) => {
                tasks.abort_all();
                while let Some(result) = tasks.join_next().await {
                    if let Err(error) = result {
                        let counter = if error.is_cancelled() {
                            &counters.proxy_close_timeouts
                        } else {
                            &counters.proxy_task_failures
                        };
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                }
                break;
            }
        }
    }
}

fn cancelled() -> UdpDispatchError {
    UdpDispatchError::Platform(crate::PlatformNetworkError::Cancelled)
}

#[cfg(test)]
mod proxy_bucket_tests {
    use super::*;
    use std::net::IpAddr;
    use weneed_routing_core::{Host, Network};

    fn claim(host: u8, actual: u8) -> ownership::Claim {
        claim_with_capability(host, actual, true)
    }

    fn claim_with_capability(host: u8, actual: u8, multiple: bool) -> ownership::Claim {
        let destination = |ip| Destination::new(Network::Udp, Host::Ip(IpAddr::from([192, 0, 2, ip])), 53);
        let (payload, _completion) = crate::udp_hooks::submission::Completion::Queued.prepare(vec![host]);
        let packet = ProxyAssocDatagram {
            original_dest: destination(host),
            effective_dest: destination(actual),
            disable_domain_unmapping: false,
            payload: payload.into(),
        };
        ownership::Claim::new(
            &packet, multiple, NativeTunUdpNatPolicy::EndpointIndependent, UdpAssociationMode::Auto,
            &crate::udp_hooks::ServerUdpOutboundKind::Proxy {
                supports_multi_target: true, assoc_mode: UdpAssociationMode::Auto, group_cancel: None,
            },
        )
    }

    #[test]
    fn a_fixed_carrier_keeps_the_original_owner_after_capability_discovery() {
        let mut owners = ownership::Ownership::default();
        let (sender, _requests) = mpsc::channel(1);
        owners.reserve(1, sender, &claim(1, 3)).commit();
        let same = claim_with_capability(1, 3, false);
        let alias = claim_with_capability(2, 3, false);
        let other = claim_with_capability(2, 4, false);
        assert_eq!(owners.candidate(&same).expect("fixed owner").0, 1);
        assert!(owners.candidate(&alias).is_none());
        assert!(owners.candidate(&other).is_none());
    }

    #[test]
    fn a_retiring_sender_cannot_remove_a_replacement_or_its_reverse_claim() {
        let mut owners = ownership::Ownership::default();
        let (first, old) = mpsc::channel(1);
        owners.reserve(1, first, &claim(1, 3)).commit();
        drop(old);
        assert!(owners.candidate(&claim(1, 3)).is_none());
        let (next, current) = mpsc::channel(1);
        owners.reserve(2, next, &claim(1, 3)).commit();
        owners.remove(1);
        assert_eq!(owners.live(), 1);
        assert_eq!(owners.candidate(&claim(1, 3)).expect("replacement").0, 2);
        assert!(owners.candidate(&claim(2, 3)).is_none());
        owners.claim(2, &claim(2, 4)).expect("compatible").expect("additional claim").commit();
        assert!(owners.claim(2, &claim(1, 4)).is_err());
        drop(current);
        assert_eq!(owners.live(), 0);
        assert!(owners.candidate(&claim(1, 3)).is_none());
    }

    #[test]
    fn only_a_definite_rejection_withdraws_an_attempted_target() {
        use crate::udp_hooks::submission::Completion;
        use weneed_platform_net::connection_budget::{CoreResourceBudgets, UdpDestKey};
        let rejected = UdpDispatchError::Selected {
            index: 1,
            error: Box::new(UdpDispatchError::EmptyDatagramUnsupported),
        };
        let unknown = UdpDispatchError::Io(std::io::ErrorKind::BrokenPipe);
        for (outcome, reusable) in [
            (Some(Err(rejected)), true),
            (Some(Err(unknown)), false),
            (None, false),
            (Some(Ok(())), false),
        ] {
            let mut owners = ownership::Ownership::default();
            let (tx, _rx) = mpsc::channel(2);
            let assignment = owners.reserve(1, tx, &claim(1, 3));
            let targets = destinations::Destinations::new(Some(CoreResourceBudgets::from_limits(
                weneed_config_adapter::GeneralLimits {
                    max_udp_destinations_per_session: 1,
                    ..Default::default()
                },
            )));
            let key = |id| UdpDestKey::from_ip([192, 0, 2, id].into(), 53);
            let mut upload = Upload::from(Completion::Queued.prepare(vec![1]).0);
            upload.track(targets.begin(key(3)).expect("reserved").into(), Some(assignment)).transferred();
            let writing = upload.start().expect("writer acquired the packet");
            match outcome {
                Some(ref result) => writing.finish(result),
                None => drop(writing),
            }
            assert_eq!(targets.begin(key(4)).is_some(), reusable);
            assert_eq!(owners.candidate(&claim(2, 3)).is_some(), reusable);
        }
    }

    #[test]
    fn cancelling_an_old_claim_preserves_a_replacement_with_the_same_tuple() {
        let mut owners = ownership::Ownership::default();
        let (first, old) = mpsc::channel(1);
        let stale = owners.reserve(1, first, &claim(1, 3));
        drop(old);
        let (next, _current) = mpsc::channel(1);
        owners.reserve(2, next, &claim(1, 3)).commit();
        assert!(owners.claim(2, &claim(1, 3)).expect("live").is_none());
        drop(stale);
        owners.remove(1);
        assert_eq!(owners.candidate(&claim(1, 3)).expect("unchanged").0, 2);
        assert!(owners.candidate(&claim(2, 3)).is_none());
    }

    #[test]
    fn replacement_fallback_does_not_leave_old_fifo_entries() {
        let key = LogicalDestKey {
            host: LogicalHostKey::Domain("example.com".into()),
            port: 443,
        };
        let mut inner = FallbackInner {
            entries: HashMap::new(),
            order: VecDeque::new(),
            tasks: JoinSet::new(),
        };
        let (first_tx, _first_rx) = mpsc::channel(1);
        inner.insert_entry(key.clone(), 0, first_tx);
        let (second_tx, _second_rx) = mpsc::channel(1);
        inner.insert_entry(key.clone(), 1, second_tx);
        assert_eq!(
            inner.order.len(),
            1,
            "replacement left stale fallback FIFO entries"
        );
        let (closed_tx, closed_rx) = mpsc::channel(1);
        inner.insert_entry(key, 2, closed_tx);
        drop(closed_rx);
        inner.purge_closed();
        assert!(inner.entries.is_empty());
        assert!(inner.order.is_empty());
    }
}
