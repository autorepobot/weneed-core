// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Chained upstream proxy and mock-dispatcher fallback buckets for [`super::AdaptiveUdpNatPool`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::task::JoinSet;
use weneed_config_adapter::{NativeTunUdpNatPolicy, UdpAssociationMode};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, Host, InboundIdentity, InboundPrincipal, Network};

use super::{AdaptiveUdpReply, LogicalDestKey, LogicalHostKey, PoolCounters};
use crate::ResolverScope;
use crate::udp_hooks::{
    ServerProxyUdpAssociation, TunUdpDispatcher, TunUdpError, UdpRouteBucket,
};

const PROXY_ASSOC_CHANNEL_CAP: usize = 64;
const MAX_PROXY_ASSOCS_PER_BUCKET: usize = 512;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum ProxyAssocKey {
    Shared,
    PerHost(LogicalHostKey),
    PerDomainPort { domain: Box<str>, port: u16 },
    PerTarget(LogicalDestKey),
}

fn select_proxy_assoc_key(
    supports_multi_target: bool,
    mapping: NativeTunUdpNatPolicy,
    assoc_mode: UdpAssociationMode,
    effective_key: &LogicalDestKey,
) -> ProxyAssocKey {
    if !supports_multi_target
        || mapping == NativeTunUdpNatPolicy::AddressAndPortDependent
        || assoc_mode == UdpAssociationMode::PerTarget
    {
        return ProxyAssocKey::PerTarget(effective_key.clone());
    }
    match (assoc_mode, mapping, &effective_key.host) {
        (UdpAssociationMode::PerDomain, _, LogicalHostKey::Domain(dom)) => {
            ProxyAssocKey::PerDomainPort {
                domain: dom.clone(),
                port: effective_key.port,
            }
        }
        (_, NativeTunUdpNatPolicy::EndpointIndependent, _) => ProxyAssocKey::Shared,
        (_, NativeTunUdpNatPolicy::AddressDependent, host) => ProxyAssocKey::PerHost(host.clone()),
        (_, NativeTunUdpNatPolicy::AddressAndPortDependent, _) => {
            ProxyAssocKey::PerTarget(effective_key.clone())
        }
    }
}

struct ProxyAssocDatagram {
    original_dest: Destination,
    effective_dest: Destination,
    disable_domain_unmapping: bool,
    payload: Vec<u8>,
}

#[derive(Default)]
struct ProxyReplyReverseTable {
    domain_reverse: HashMap<(Box<str>, u16), (Destination, bool)>,
    domain_orig_host: HashMap<Box<str>, Host>,
    port_domains: HashMap<u16, HashMap<Box<str>, (Destination, bool)>>,
    ip_reverse: HashMap<SocketAddr, (Destination, bool)>,
    sent_ips: HashSet<IpAddr>,
    sent_any: bool,
}

impl ProxyReplyReverseTable {
    fn record_outbound(
        &mut self,
        original_dest: &Destination,
        effective_dest: &Destination,
        disable_domain_unmapping: bool,
    ) {
        self.sent_any = true;
        match effective_dest.host() {
            Host::Domain(domain) => {
                let lower: Box<str> = domain
                    .as_str()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
                    .into_boxed_str();
                self.domain_reverse.insert(
                    (lower.clone(), effective_dest.port()),
                    (original_dest.clone(), disable_domain_unmapping),
                );
                self.domain_orig_host
                    .insert(lower.clone(), original_dest.host().clone());
                self.port_domains
                    .entry(effective_dest.port())
                    .or_default()
                    .insert(lower, (original_dest.clone(), disable_domain_unmapping));
            }
            Host::Ip(ip) => {
                let ep = SocketAddr::new(ip.to_canonical(), effective_dest.port());
                self.ip_reverse
                    .insert(ep, (original_dest.clone(), disable_domain_unmapping));
                self.sent_ips.insert(ep.ip());
            }
        }
    }

    fn resolve_reply(
        &self,
        reply_dest: &Destination,
        filtering: NativeTunUdpNatPolicy,
        domain_only_assoc: bool,
    ) -> Option<(Destination, bool)> {
        match reply_dest.host() {
            Host::Domain(domain) => {
                let lower: Box<str> = domain
                    .as_str()
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
                    .into_boxed_str();
                if let Some((orig, _)) = self
                    .domain_reverse
                    .get(&(lower.clone(), reply_dest.port()))
                {
                    return Some((orig.clone(), true));
                }
                if filtering != NativeTunUdpNatPolicy::AddressAndPortDependent
                    && let Some(orig_host) = self.domain_orig_host.get(&lower)
                {
                    return Some((
                        Destination::new(Network::Udp, orig_host.clone(), reply_dest.port()),
                        false,
                    ));
                }
                None
            }
            Host::Ip(ip) => {
                let ep = SocketAddr::new(ip.to_canonical(), reply_dest.port());
                if let Some((orig, disable_unmap)) = self.ip_reverse.get(&ep) {
                    if *disable_unmap && matches!(orig.host(), Host::Domain(_)) {
                        return Some((
                            Destination::new(Network::Udp, Host::Ip(ep.ip()), ep.port()),
                            false,
                        ));
                    }
                    return Some((orig.clone(), true));
                }
                if let Some(domains) = self.port_domains.get(&ep.port()) {
                    if domains.len() == 1 {
                        return domains.values().next().map(|(orig, disable_unmap)| {
                            if *disable_unmap && matches!(orig.host(), Host::Domain(_)) {
                                (
                                    Destination::new(Network::Udp, Host::Ip(ep.ip()), ep.port()),
                                    false,
                                )
                            } else {
                                (orig.clone(), true)
                            }
                        });
                    }
                    if !domains.is_empty()
                        && domains.values().all(|(orig, disable_unmap)| {
                            *disable_unmap && matches!(orig.host(), Host::Domain(_))
                        })
                    {
                        return Some((
                            Destination::new(Network::Udp, Host::Ip(ep.ip()), ep.port()),
                            false,
                        ));
                    }
                    return None;
                }
                if domain_only_assoc {
                    return None;
                }
                match filtering {
                    NativeTunUdpNatPolicy::EndpointIndependent if self.sent_any => Some((
                        Destination::new(Network::Udp, Host::Ip(ep.ip()), ep.port()),
                        false,
                    )),
                    NativeTunUdpNatPolicy::AddressDependent
                        if self.sent_ips.contains(&ep.ip()) =>
                    {
                        Some((
                            Destination::new(Network::Udp, Host::Ip(ep.ip()), ep.port()),
                            false,
                        ))
                    }
                    _ => None,
                }
            }
        }
    }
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

struct ProxyBucketInner {
    next_gen: u64,
    assocs: HashMap<ProxyAssocKey, (u64, mpsc::Sender<ProxyAssocDatagram>)>,
    order: VecDeque<ProxyAssocKey>,
    tasks: JoinSet<(ProxyAssocKey, u64)>,
}

impl ProxyBucketInner {
    fn purge_closed(&mut self) {
        self.assocs.retain(|_, (_, tx)| !tx.is_closed());
        self.order.retain(|key| self.assocs.contains_key(key));
    }

    fn remove_assoc(&mut self, key: &ProxyAssocKey) {
        self.assocs.remove(key);
        self.order.retain(|candidate| candidate != key);
    }

    fn insert_assoc(&mut self, key: ProxyAssocKey, generation: u64, tx: mpsc::Sender<ProxyAssocDatagram>) {
        self.order.retain(|candidate| candidate != &key);
        self.assocs.insert(key.clone(), (generation, tx));
        self.order.push_back(key);
    }
}

pub(super) struct ProxyBucket {
    bucket: UdpRouteBucket,
    supports_multi_target: bool,
    force_per_target: Arc<AtomicBool>,
    assoc_mode: UdpAssociationMode,
    dispatcher: Arc<dyn TunUdpDispatcher>,
    source: Option<SocketAddr>,
    establishment_timeout: Duration,
    max_payload_bytes: usize,
    reply_tx: mpsc::Sender<AdaptiveUdpReply>,
    counters: Arc<PoolCounters>,
    last_active_ns: Arc<AtomicU64>,
    bucket_last_active_ns: Arc<AtomicU64>,
    effective_idle_ns: AtomicU64,
    rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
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
        supports_multi_target: bool,
        assoc_mode: UdpAssociationMode,
        dispatcher: Arc<dyn TunUdpDispatcher>,
        source: Option<SocketAddr>,
        establishment_timeout: Duration,
        max_payload_bytes: usize,
        reply_tx: mpsc::Sender<AdaptiveUdpReply>,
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
            created_at,
            cancel,
            inner: tokio::sync::Mutex::new(ProxyBucketInner {
                next_gen: 0,
                assocs: HashMap::new(),
                order: VecDeque::new(),
                tasks: JoinSet::new(),
            }),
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

    pub(super) async fn send_to(
        &self,
        original_dest: Destination,
        effective_dest: Destination,
        disable_domain_unmapping: bool,
        scope: Option<ResolverScope>,
        payload: Vec<u8>,
    ) -> Result<(), TunUdpError> {
        if payload.len() > self.max_payload_bytes {
            return Err(TunUdpError::Wire);
        }
        let eff_key = LogicalDestKey::from_destination(&effective_dest);
        let effective_multi =
            self.supports_multi_target && !self.force_per_target.load(Ordering::Acquire);
        let assoc_key = select_proxy_assoc_key(
            effective_multi,
            self.bucket.mapping,
            self.assoc_mode,
            &eff_key,
        );
        let dgram = ProxyAssocDatagram {
            original_dest,
            effective_dest,
            disable_domain_unmapping,
            payload,
        };
        self.touch_activity();

        let existing_tx = {
            let mut inner = self.inner.lock().await;
            while let Some(res) = inner.tasks.try_join_next() {
                if let Ok((done_key, done_gen)) = res
                    && inner
                        .assocs
                        .get(&done_key)
                        .is_some_and(|(generation, _)| *generation == done_gen)
                {
                    inner.remove_assoc(&done_key);
                }
            }
            inner.assocs.get(&assoc_key).map(|(_, tx)| tx.clone())
        };

        if let Some(tx) = existing_tx {
            match tx.send(dgram).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    return self.spawn_assoc(assoc_key, err.0, scope).await;
                }
            }
        }
        self.spawn_assoc(assoc_key, dgram, scope).await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Spawns and drives multi-target and single-target proxy UDP association loops with shared eviction and telemetry state"
    )]
    async fn spawn_assoc(
        &self,
        assoc_key: ProxyAssocKey,
        first: ProxyAssocDatagram,
        scope: Option<ResolverScope>,
    ) -> Result<(), TunUdpError> {
        let mut inner = self.inner.lock().await;
        inner.purge_closed();
        if inner.assocs.len() >= MAX_PROXY_ASSOCS_PER_BUCKET
            && let Some(evict) = inner.order.pop_front()
        {
            inner.assocs.remove(&evict);
        }
        let task_gen = inner.next_gen.wrapping_add(1);
        inner.next_gen = task_gen;
        let (ptx, mut prx) = mpsc::channel::<ProxyAssocDatagram>(PROXY_ASSOC_CHANNEL_CAP);
        let _ = ptx.try_send(first);
        inner.insert_assoc(assoc_key.clone(), task_gen, ptx);

        let dispatcher = Arc::clone(&self.dispatcher);
        let outbound_index = self.bucket.outbound_index;
        let filtering = self.bucket.filtering;
        let source = self.source;
        let est_timeout = self.establishment_timeout;
        let max_payload = self.max_payload_bytes;
        let reply_tx = self.reply_tx.clone();
        let counters = Arc::clone(&self.counters);
        let last_active_ns = Arc::clone(&self.last_active_ns);
        let bucket_last_active_ns = Arc::clone(&self.bucket_last_active_ns);
        let rate_limiter = self.rate_limiter.clone();
        let created_at = self.created_at;
        let cancel = self.cancel.clone();
        let allow_multi = !matches!(assoc_key, ProxyAssocKey::PerTarget(_));
        let domain_only_assoc = matches!(assoc_key, ProxyAssocKey::PerDomainPort { .. });
        let force_per_target = Arc::clone(&self.force_per_target);
        let guard = ProxyTaskGuard::new(Arc::clone(&counters));

        inner.tasks.spawn(async move {
            let _task_guard = guard;
            let Some(first) = prx.recv().await else {
                return (assoc_key, task_gen);
            };
            let deadline = Instant::now() + est_timeout;
            let Ok(assoc) = dispatcher
                .open_server_proxy_udp_association(
                    crate::udp_hooks::UdpOutboundOpenRequest {
                        outbound_index,
                        logical: first.effective_dest.clone(),
                        allow_multi_target: allow_multi,
                        deadline,
                        scope,
                        source,
                    },
                    &cancel,
                )
                .await
            else {
                return (assoc_key, task_gen);
            };
            match assoc {
                ServerProxyUdpAssociation::Blackhole => (assoc_key, task_gen),
                ServerProxyUdpAssociation::MultiTarget {
                    mut reader,
                    mut writer,
                    stream,
                } => {
                    let _stream = stream;
                    let mut table = ProxyReplyReverseTable::default();
                    table.record_outbound(
                        &first.original_dest,
                        &first.effective_dest,
                        first.disable_domain_unmapping,
                    );
                    if writer
                        .send_to(&first.effective_dest, &first.payload)
                        .await
                        .is_err()
                    {
                        let _ = writer.close().await;
                        return (assoc_key, task_gen);
                    }
                    loop {
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break,
                            nxt = prx.recv() => match nxt {
                                Some(dgram) => {
                                    table.record_outbound(
                                        &dgram.original_dest,
                                        &dgram.effective_dest,
                                        dgram.disable_domain_unmapping,
                                    );
                                    if writer.send_to(&dgram.effective_dest, &dgram.payload).await.is_err() {
                                        break;
                                    }
                                }
                                None => break,
                            },
                            res = reader.recv_with_addr() => match res {
                                Ok((reply_dest, pkt)) => {
                                    if pkt.len() > max_payload {
                                        counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    if let Some((restored, mapped)) = table.resolve_reply(
                                        &reply_dest,
                                        filtering,
                                        domain_only_assoc,
                                    ) {
                                        if let Some(limiter) = rate_limiter.as_ref()
                                            && limiter.try_consume_udp_download(pkt.len()).is_err()
                                        {
                                            counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                        if mapped {
                                            counters.mapped_replies.fetch_add(1, Ordering::Relaxed);
                                        } else {
                                            counters.unmapped_replies.fetch_add(1, Ordering::Relaxed);
                                        }
                                        let ns = super::duration_ns(created_at.elapsed());
                                        bucket_last_active_ns.store(ns, Ordering::Release);
                                        last_active_ns.store(ns, Ordering::Release);
                                        if reply_tx
                                            .send(AdaptiveUdpReply {
                                                source: restored,
                                                payload: pkt,
                                                outbound_index,
                                            })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    } else {
                                        counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    let _ = writer.close().await;
                    (assoc_key, task_gen)
                }
                ServerProxyUdpAssociation::SingleTarget {
                    mut reader,
                    mut writer,
                    stream,
                } => {
                    let _stream = stream;
                    if allow_multi {
                        force_per_target.store(true, Ordering::Release);
                    }
                    let first_eff_key = LogicalDestKey::from_destination(&first.effective_dest);
                    let fixed_reply = if first.disable_domain_unmapping
                        && matches!(first.original_dest.host(), Host::Domain(_))
                        && matches!(first.effective_dest.host(), Host::Ip(_))
                    {
                        first.effective_dest.clone()
                    } else {
                        first.original_dest
                    };
                    if writer.send(&first.payload).await.is_err() {
                        let _ = writer.close().await;
                        return (assoc_key, task_gen);
                    }
                    loop {
                        tokio::select! {
                            biased;
                            () = cancel.cancelled() => break,
                            nxt = prx.recv() => match nxt {
                                Some(dgram) => {
                                    if LogicalDestKey::from_destination(&dgram.effective_dest)
                                        != first_eff_key
                                    {
                                        // Never misroute a different destination into a fixed single-target writer.
                                        counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    if writer.send(&dgram.payload).await.is_err() {
                                        break;
                                    }
                                }
                                None => break,
                            },
                            res = reader.recv() => match res {
                                Ok(pkt) => {
                                    if pkt.len() > max_payload {
                                        counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    if let Some(limiter) = rate_limiter.as_ref()
                                        && limiter.try_consume_udp_download(pkt.len()).is_err()
                                    {
                                        counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                        continue;
                                    }
                                    counters.mapped_replies.fetch_add(1, Ordering::Relaxed);
                                    let ns = super::duration_ns(created_at.elapsed());
                                    bucket_last_active_ns.store(ns, Ordering::Release);
                                    last_active_ns.store(ns, Ordering::Release);
                                    if reply_tx
                                        .send(AdaptiveUdpReply {
                                            source: fixed_reply.clone(),
                                            payload: pkt,
                                            outbound_index,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    let _ = writer.close().await;
                    (assoc_key, task_gen)
                }
            }
        });
        Ok(())
    }

    pub(super) async fn close(&self) {
        self.cancel.cancel();
        let mut inner = self.inner.lock().await;
        inner.assocs.clear();
        inner.order.clear();
        inner.tasks.abort_all();
        while inner.tasks.join_next().await.is_some() {}
    }
}

/// Fallback per-destination relay used only when a custom/mock [`TunUdpDispatcher`]
/// does not implement [`TunUdpDispatcher::plan_server_udp_route`].
pub(super) struct FallbackRelay {
    dispatcher: Arc<dyn TunUdpDispatcher>,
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
    entries: HashMap<LogicalDestKey, (usize, mpsc::Sender<Vec<u8>>)>,
    order: VecDeque<LogicalDestKey>,
    tasks: JoinSet<()>,
}

impl FallbackInner {
    fn purge_closed(&mut self) {
        self.entries.retain(|_, (_, tx)| !tx.is_closed());
        self.order.retain(|key| self.entries.contains_key(key));
    }

    fn insert_entry(&mut self, key: LogicalDestKey, outbound_index: usize, tx: mpsc::Sender<Vec<u8>>) {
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
        dispatcher: Arc<dyn TunUdpDispatcher>,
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

    #[allow(
        clippy::too_many_lines,
        reason = "fallback relay handles lookup, open, reply pump with rateLimit, and bounded eviction in one transaction"
    )]
    pub(super) async fn send_to(
        &self,
        key: LogicalDestKey,
        dest: Destination,
        payload: Vec<u8>,
    ) -> Result<(usize, bool), TunUdpError> {
        if payload.len() > self.max_payload_bytes {
            return Err(TunUdpError::Wire);
        }
        let existing = {
            let mut inner = self.inner.lock().await;
            while inner.tasks.try_join_next().is_some() {}
            inner
                .entries
                .get(&key)
                .filter(|(_, tx)| !tx.is_closed())
                .map(|(idx, tx)| (*idx, tx.clone()))
        };
        if let Some((idx, tx)) = existing {
            let _ = tx.send(payload).await;
            return Ok((idx, false));
        }

        let deadline = Instant::now() + self.establishment_timeout;
        let open = self
            .dispatcher
            .open_destination(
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
            )
            .await?;
        let outbound_index = open.outbound_index;
        let Some(conn) = open.connection else {
            return Ok((outbound_index, true));
        };
        let (mut r, mut w) = conn.split();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
        let _ = tx.try_send(payload);
        let reply_tx = self.reply_tx.clone();
        let cancel = self.cancel.clone();
        let counters = Arc::clone(&self.counters);
        let last_active_ns = Arc::clone(&self.last_active_ns);
        let rate_limiter = self.rate_limiter.clone();
        let created_at = self.created_at;
        let max_payload = self.max_payload_bytes;
        let stream_permit = open.stream;
        let guard = ProxyTaskGuard::new(Arc::clone(&counters));

        let mut inner = self.inner.lock().await;
        inner.purge_closed();
        if inner.entries.len() >= MAX_PROXY_ASSOCS_PER_BUCKET
            && let Some(evict) = inner.order.pop_front()
        {
            inner.entries.remove(&evict);
        }
        inner.insert_entry(key, outbound_index, tx);
        inner.tasks.spawn(async move {
            let _task_guard = guard;
            let _stream = stream_permit;
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    up = rx.recv() => {
                        let Some(p) = up else { break };
                        if w.send(&p).await.is_err() {
                            break;
                        }
                    }
                    dn = r.recv() => match dn {
                        Ok(p) => {
                            if p.len() > max_payload {
                                counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            if let Some(limiter) = rate_limiter.as_ref()
                                && limiter.try_consume_udp_download(p.len()).is_err()
                            {
                                counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            counters.mapped_replies.fetch_add(1, Ordering::Relaxed);
                            let ns = super::duration_ns(created_at.elapsed());
                            last_active_ns.store(ns, Ordering::Release);
                            if reply_tx
                                .send(AdaptiveUdpReply {
                                    source: dest.clone(),
                                    payload: p,
                                    outbound_index,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            let _ = w.close().await;
        });
        Ok((outbound_index, false))
    }

    pub(super) async fn close(&self) {
        self.cancel.cancel();
        let mut inner = self.inner.lock().await;
        inner.entries.clear();
        inner.order.clear();
        inner.tasks.abort_all();
        while inner.tasks.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod proxy_bucket_tests {
    use super::*;

    #[test]
    fn replacement_assoc_does_not_leave_old_fifo_entries() {
        let mut inner = ProxyBucketInner {
            next_gen: 0,
            assocs: HashMap::new(),
            order: VecDeque::new(),
            tasks: JoinSet::new(),
        };
        let (first_tx, _first_rx) = mpsc::channel(1);
        inner.insert_assoc(ProxyAssocKey::Shared, 1, first_tx);
        inner.remove_assoc(&ProxyAssocKey::Shared);
        let (second_tx, _second_rx) = mpsc::channel(1);
        inner.insert_assoc(ProxyAssocKey::Shared, 2, second_tx);
        assert_eq!(inner.assocs.get(&ProxyAssocKey::Shared).map(|(generation, _)| *generation), Some(2));
        assert_eq!(inner.order.len(), 1, "replacement left stale association FIFO entries");
        let (closed_tx, closed_rx) = mpsc::channel(1);
        inner.insert_assoc(ProxyAssocKey::Shared, 3, closed_tx);
        drop(closed_rx);
        inner.purge_closed();
        assert!(inner.assocs.is_empty());
        assert!(inner.order.is_empty());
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
        assert_eq!(inner.order.len(), 1, "replacement left stale fallback FIFO entries");
        let (closed_tx, closed_rx) = mpsc::channel(1);
        inner.insert_entry(key, 2, closed_tx);
        drop(closed_rx);
        inner.purge_closed();
        assert!(inner.entries.is_empty());
        assert!(inner.order.is_empty());
    }
}
