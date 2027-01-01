// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unified server-side Adaptive Full-Cone / EIM / ADM / APDM UDP NAT pool.
//!
//! Shared across all 9 proxy server UDP inbounds (Trojan, Shadowsocks, `AnyTLS`, Hysteria 2,
//! TUIC v5, VLESS, `VMess`, SOCKS5, Mixed) and inbound Mux/XUDP relays so every protocol gets:
//! - True RFC 4787 Endpoint-Independent Mapping (EIM) by default;
//! - Atomic on-demand conflict isolation when distinct logical destinations collide on the same
//!   `(real_ip, real_port)` (dual-domain same-CDN IP, domain vs literal IP);
//! - Full 3×3 `mapping` × `filtering` (`EIM`/`ADM`/`APDM` × `EIF`/`ADF`/`APDF`) + `DATA_UNMAPPED`;
//! - Route-bucketed `udpNat` overrides without cross-bucket swallowing & `group_selection_epoch()`
//!   invalidation;
//! - Deterministic zero-leak teardown on close, idle eviction, or `maxSessions` cap enforcement.

mod active_write;
mod aliases;
mod capacity;
mod direct_bucket;
mod forwarding;
mod publication;
mod proxy_bucket;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use weneed_config_adapter::{NativeTunUdpNatPlan, NativeTunUdpNatPolicy, UdpAssociationMode};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, InboundIdentity, InboundPrincipal};

use crate::ResolverScope;
use crate::udp_hooks::destinations;
use crate::udp_hooks::submission::{Completion, credit::Routed};
use weneed_platform_net::connection_budget::{
    CoreResourceBudgets, InboundUdpSessionPermit, StreamPermit, UdpDestKey,
};
use crate::udp_hooks::{
    PreopenedMultiTargetUdp, PreopenedRouteCancel, PreopenedUdpRoutePlanner,
    ProtocolMultiTargetUdpReader,
    ProtocolMultiTargetUdpWriter, ServerUdpOutboundKind, ServerUdpRoutePlan, ServerUdpRouteRequest,
    UdpDispatcher, UdpDispatchError, UdpRouteBucket,
};
use crate::PlatformNetworkError;

use self::direct_bucket::DirectBucket;
use self::forwarding::BucketKey;
use self::proxy_bucket::{FallbackRelay, ProxyBucket};
pub use crate::udp_hooks::{LogicalDestKey, LogicalHostKey, ProxyReplyReverseTable};

pub(super) type PreopenedProxySeed = (
    usize,
    Box<dyn ProtocolMultiTargetUdpReader>,
    Box<dyn ProtocolMultiTargetUdpWriter>,
    Option<StreamPermit>,
);

/// Bounded per-IP-family on-demand conflict isolation socket cap per direct route bucket.
pub const MAX_ISOLATION_SOCKETS_PER_FAMILY: usize = 32;
/// Maximum UDP payload length supported by standard IPv4/IPv6 UDP datagrams.
pub const MAX_UDP_PAYLOAD_LEN: usize = 65_535;
/// Default bounded downstream reply channel capacity per server UDP NAT association.
pub const DEFAULT_REPLY_CHANNEL_CAPACITY: usize = 256;
/// Default establishment timeout for upstream route resolution and socket/proxy association open.
pub const DEFAULT_ESTABLISHMENT_TIMEOUT: Duration = Duration::from_secs(15);

const ROUTE_CACHE_CAP: usize = 4096;

// Keep activity stamps and eviction thresholds in the same units. Rounding
// either down to milliseconds can evict a bucket before its idle deadline.
fn duration_ns(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn bucket_idle_ns(idle: Option<Duration>) -> u64 {
    match idle {
        None => 0, // unlimited
        Some(Duration::ZERO) => 1_000_000, // preserve the existing explicit-zero minimum
        Some(d) => duration_ns(d),
    }
}

/// Mapping-mode primary socket group key inside one [`DirectBucket`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(super) enum SlotGroupKey {
    Eim,
    Adm(LogicalHostKey, LogicalHostKey),
    Apdm(LogicalDestKey),
}

impl SlotGroupKey {
    pub(super) fn from_mapping(
        mapping: NativeTunUdpNatPolicy,
        key: &LogicalDestKey,
        effective: &LogicalDestKey,
    ) -> Self {
        match mapping {
            NativeTunUdpNatPolicy::EndpointIndependent => Self::Eim,
            NativeTunUdpNatPolicy::AddressDependent => {
                Self::Adm(key.host.clone(), effective.host.clone())
            }
            NativeTunUdpNatPolicy::AddressAndPortDependent => Self::Apdm(key.clone()),
        }
    }
}

/// Downstream UDP reply emitted by [`AdaptiveUdpNatPool`] with restored logical source address
/// (or literal `Host::Ip(peer):port` under `DATA_UNMAPPED`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdaptiveUdpReply {
    pub source: Destination,
    pub payload: Vec<u8>,
    pub outbound_index: usize,
}

/// Result metadata for one [`AdaptiveUdpNatPool::send_to`] datagram.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdaptiveUdpSendOutcome {
    pub outbound_index: usize,
    pub blocked: bool,
    /// True when blocked specifically by `reject(method: "drop")` (silent drop) rather than
    /// active `reject(default)` or blackhole.
    pub dropped: bool,
    pub udp_timeout_secs_override: Option<u64>,
}

/// Point-in-time operational and leak-verification telemetry for one [`AdaptiveUdpNatPool`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AdaptiveUdpNatStatsSnapshot {
    pub active_direct_sockets: usize,
    pub active_reader_tasks: usize,
    pub active_proxy_tasks: usize,
    pub total_isolated_sockets_created: u64,
    pub mapped_replies: u64,
    pub unmapped_replies: u64,
    pub filtered_drops: u64,
    pub proxy_close_errors: u64,
    pub proxy_close_timeouts: u64,
    pub proxy_task_failures: u64,
}

#[derive(Default)]
pub(super) struct PoolCounters {
    pub(super) active_direct_sockets: AtomicUsize,
    pub(super) active_reader_tasks: AtomicUsize,
    pub(super) active_proxy_tasks: AtomicUsize,
    pub(super) total_isolated_sockets_created: AtomicU64,
    pub(super) mapped_replies: AtomicU64,
    pub(super) unmapped_replies: AtomicU64,
    pub(super) filtered_drops: AtomicU64,
    proxy_close_errors: AtomicU64,
    proxy_close_timeouts: AtomicU64,
    proxy_task_failures: AtomicU64,
}

/// Configuration for creating one per-session [`AdaptiveUdpNatPool`].
pub struct AdaptiveUdpNatConfig {
    pub dispatcher: Arc<dyn UdpDispatcher>,
    pub resource_budgets: Option<Arc<CoreResourceBudgets>>,
    pub inbound: Option<Arc<InboundIdentity>>,
    pub source: Option<SocketAddr>,
    pub local_addr: Option<SocketAddr>,
    pub source_rewritten: bool,
    pub scope: Option<ResolverScope>,
    pub principal: InboundPrincipal,
    pub nat_plan: NativeTunUdpNatPlan,
    pub cancel: CancellationToken,
    pub establishment_timeout: Duration,
    pub max_payload_bytes: usize,
    pub reply_channel_capacity: usize,
    pub session_permit: Option<InboundUdpSessionPermit>,
    pub dns_hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
    pub capture_domain: Option<Box<str>>,
    pub rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    pub udp_idle_base: Option<Duration>,
    pub explicit_inbound_udp_idle: Option<Option<Duration>>,
    pub preopened: Option<PreopenedMultiTargetUdp>,
}

impl AdaptiveUdpNatConfig {
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "Public config constructor preserves stable positional signature for session and NAT policy inputs"
    )]
    pub fn new(
        dispatcher: Arc<dyn UdpDispatcher>,
        resource_budgets: Option<Arc<CoreResourceBudgets>>,
        inbound: Option<Arc<InboundIdentity>>,
        source: Option<SocketAddr>,
        scope: Option<ResolverScope>,
        principal: InboundPrincipal,
        nat_plan: NativeTunUdpNatPlan,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            dispatcher,
            resource_budgets,
            inbound,
            source,
            local_addr: None,
            source_rewritten: false,
            scope,
            principal,
            nat_plan,
            cancel,
            establishment_timeout: DEFAULT_ESTABLISHMENT_TIMEOUT,
            max_payload_bytes: MAX_UDP_PAYLOAD_LEN,
            reply_channel_capacity: DEFAULT_REPLY_CHANNEL_CAPACITY,
            session_permit: None,
            dns_hijack: None,
            capture_domain: None,
            rate_limiter: None,
            udp_idle_base: None,
            explicit_inbound_udp_idle: None,
            preopened: None,
        }
    }

    #[must_use]
    pub fn with_rate_limiter(
        mut self,
        rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    ) -> Self {
        self.rate_limiter = rate_limiter;
        self
    }

    /// Configures Level 3 explicit inbound UDP idle override and Level 4 inbound/user/global
    /// UDP idle baseline (`None` represents unlimited / `0`).
    #[must_use]
    pub const fn with_udp_idle_policy(
        mut self,
        base: Option<Duration>,
        explicit_inbound: Option<Option<Duration>>,
    ) -> Self {
        self.udp_idle_base = base;
        self.explicit_inbound_udp_idle = explicit_inbound;
        self
    }

    #[must_use]
    pub fn with_dns_hijack(mut self, dns_hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>) -> Self {
        self.dns_hijack = dns_hijack;
        self
    }

    #[must_use]
    pub fn with_capture_domain(mut self, capture_domain: Option<Box<str>>) -> Self {
        self.capture_domain = capture_domain;
        self
    }

    #[must_use]
    pub fn with_source_rewritten(mut self, source_rewritten: bool) -> Self {
        self.source_rewritten = source_rewritten;
        self
    }

    #[must_use]
    pub const fn with_local_addr(mut self, local_addr: Option<SocketAddr>) -> Self {
        self.local_addr = local_addr;
        self
    }

    #[must_use]
    pub fn with_session_permit(mut self, permit: Option<InboundUdpSessionPermit>) -> Self {
        self.session_permit = permit;
        self
    }

    #[must_use]
    pub fn with_max_payload_bytes(mut self, max_payload_bytes: usize) -> Self {
        self.max_payload_bytes = max_payload_bytes.clamp(1, MAX_UDP_PAYLOAD_LEN);
        self
    }

    #[must_use]
    pub fn with_establishment_timeout(mut self, timeout: Duration) -> Self {
        self.establishment_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_reply_channel_capacity(mut self, capacity: usize) -> Self {
        self.reply_channel_capacity = capacity.max(1);
        self
    }

    #[must_use]
    pub fn with_preopened(mut self, preopened: Option<PreopenedMultiTargetUdp>) -> Self {
        self.preopened = preopened;
        self
    }
}

/// Reserves both the global `general.limits.maxUdpSessions` permit and any per-inbound
/// `settings.udpNat.maxSessions` permit.
///
/// Returns `Ok(None)` when no [`CoreResourceBudgets`] is configured (e.g. isolated unit tests).
///
/// # Errors
///
/// Returns [`UdpDispatchError::Platform`] with [`PlatformNetworkError::OutboundSocketLimit`] if global
/// or per-inbound UDP session capacity is exhausted.
pub fn reserve_inbound_udp_nat_session(
    budgets: Option<&Arc<CoreResourceBudgets>>,
    inbound_tag: &str,
    nat_plan: NativeTunUdpNatPlan,
) -> Result<Option<InboundUdpSessionPermit>, UdpDispatchError> {
    let Some(budgets) = budgets else {
        return Ok(None);
    };
    budgets
        .reserve_inbound_udp_session(inbound_tag, nat_plan.max_sessions)
        .map(Some)
        .ok_or(UdpDispatchError::Platform(
            PlatformNetworkError::OutboundSocketLimit,
        ))
}

/// Forwards cancellation from `parent` to `child` without propagating `child` back to `parent`.
fn link_cancellation_into(parent: &CancellationToken, child: &CancellationToken) {
    if parent.is_cancelled() {
        child.cancel();
        return;
    }
    let parent_clone = parent.clone();
    let child_clone = child.clone();
    tokio::spawn(async move {
        tokio::select! {
            biased;
            () = child_clone.cancelled() => {}
            () = parent_clone.cancelled() => {
                child_clone.cancel();
            }
        }
    });
}

/// Creates a child [`CancellationToken`] that cancels automatically when `parent` cancels
/// without propagating child cancellation back to `parent`.
pub(super) fn link_child_cancellation(parent: &CancellationToken) -> CancellationToken {
    let child = CancellationToken::new();
    link_cancellation_into(parent, &child);
    child
}

struct RouteCacheState {
    epoch: u64,
    entries: HashMap<(LogicalDestKey, u64), Option<ServerUdpRoutePlan>>,
}

impl RouteCacheState {
    fn remember(&mut self, key: (LogicalDestKey, u64), plan: Option<ServerUdpRoutePlan>) {
        if self.entries.len() >= ROUTE_CACHE_CAP {
            self.entries.clear();
        }
        self.entries.insert(key, plan);
    }
}

struct SessionIdleState {
    default_idle: Option<Duration>,
    #[allow(
        clippy::option_option,
        reason = "None=no route resolved yet, Some(None)=unlimited (0s), Some(Some(d))=finite idle"
    )]
    last_effective_idle: Option<Option<Duration>>,
    bucket_idles: HashMap<BucketKey, publication::Timer>,
}

/// Server-side per-session Adaptive Full-Cone / EIM / ADM / APDM UDP NAT engine.
pub struct AdaptiveUdpNatPool {
    dispatcher: Arc<dyn UdpDispatcher>,
    inbound: Option<Arc<InboundIdentity>>,
    source: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    source_rewritten: bool,
    scope: Option<ResolverScope>,
    principal: InboundPrincipal,
    nat_plan: NativeTunUdpNatPlan,
    establishment_timeout: Duration,
    max_payload_bytes: usize,
    reply_tx: mpsc::Sender<AdaptiveUdpReply>,
    counters: Arc<PoolCounters>,
    created_at: Instant,
    last_active_ns: Arc<AtomicU64>,
    cancel: CancellationToken,
    upload_drain: Option<CancellationToken>,
    retiring: active_write::Retiring,
    dest_tracker: destinations::Destinations,
    route_cache: Arc<Mutex<RouteCacheState>>,
    direct_buckets: tokio::sync::Mutex<HashMap<BucketKey, Arc<DirectBucket>>>,
    proxy_buckets: tokio::sync::Mutex<HashMap<BucketKey, Arc<ProxyBucket>>>,
    mapping_capacity: capacity::MappingCapacity,
    aliases: Arc<aliases::Aliases>,
    fallback: FallbackRelay,
    // Concurrent callers share the retirement barrier through the session permit.
    session_permit: tokio::sync::Mutex<Option<Arc<InboundUdpSessionPermit>>>,
    dns_hijack: Option<weneed_dns::tun_dns::SocketDnsHijack>,
    capture_domain: Option<Box<str>>,
    cached_dns: Mutex<Option<weneed_dns::tun_dns::TunDns>>,
    dns_tasks: tokio::sync::Mutex<tokio::task::JoinSet<()>>,
    rate_limiter: Option<Arc<crate::connection_policy::PolicyRateLimiter>>,
    udp_idle_base: Option<Duration>,
    #[allow(
        clippy::option_option,
        reason = "None=inherit policy, Some(None)=explicit unlimited (0s), Some(Some(d))=explicit timeout"
    )]
    explicit_inbound_udp_idle: Option<Option<Duration>>,
    session_idle: Arc<Mutex<SessionIdleState>>,
    preopened_planner: Option<Arc<dyn PreopenedUdpRoutePlanner>>,
    preopened_seed: Arc<Mutex<Option<PreopenedProxySeed>>>,
    preopened_route_cancel: Option<PreopenedRouteCancel>,
}

impl Drop for AdaptiveUdpNatPool {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(rc) = &self.preopened_route_cancel {
            rc.cancel();
        }
        if let Ok(mut guard) = self.preopened_seed.lock() {
            drop(guard.take());
        }
    }
}

impl AdaptiveUdpNatPool {
    /// Creates one [`AdaptiveUdpNatPool`] and its bounded reply receiver.
    #[must_use]
    pub fn new(config: AdaptiveUdpNatConfig) -> (Arc<Self>, mpsc::Receiver<AdaptiveUdpReply>) {
        Self::build(config, None)
    }

    /// Track the selected route's idle clock through each framed write.
    /// An explicit end hands the same send to the owner's bounded drain.
    #[must_use]
    pub fn new_with_write_idle(
        config: AdaptiveUdpNatConfig,
        upload_drain: CancellationToken,
    ) -> (Arc<Self>, mpsc::Receiver<AdaptiveUdpReply>) {
        Self::build(config, Some(upload_drain))
    }

    fn build(
        config: AdaptiveUdpNatConfig,
        upload_drain: Option<CancellationToken>,
    ) -> (Arc<Self>, mpsc::Receiver<AdaptiveUdpReply>) {
        let cap = config.reply_channel_capacity.max(1);
        let (reply_tx, reply_rx) = mpsc::channel(cap);
        let counters = Arc::new(PoolCounters::default());
        let created_at = Instant::now();
        let last_active_ns = Arc::new(AtomicU64::new(0));
        let cancel = link_child_cancellation(&config.cancel);
        let max_payload_bytes = config.max_payload_bytes.clamp(1, MAX_UDP_PAYLOAD_LEN);
        let initial_epoch = config.dispatcher.udp_route_epoch();
        let client = config.session_permit.map(Arc::new);
        let mapping_capacity = capacity::MappingCapacity::new(client.as_ref(), config.nat_plan.max_sessions);
        let rate_limiter = config.rate_limiter;
        let udp_idle_base = config.udp_idle_base;
        let explicit_inbound_udp_idle = config.explicit_inbound_udp_idle;
        let (preopened_planner, preopened_seed, preopened_outbound, preopened_route_cancel) =
            match config.preopened {
                Some(pre) => {
                    if let Some(rc) = pre.route_cancel.as_ref() {
                        link_cancellation_into(rc.token(), &cancel);
                    }
                    let out_idx = pre.outbound_index;
                    (
                        Some(pre.route_planner),
                        Arc::new(Mutex::new(Some((
                            out_idx,
                            pre.reader,
                            pre.writer,
                            pre.stream,
                        )))),
                        Some(out_idx),
                        pre.route_cancel,
                    )
                }
                None => (None, Arc::new(Mutex::new(None)), None, None),
            };
        let default_idle = match (explicit_inbound_udp_idle, preopened_outbound) {
            (Some(explicit), _) => explicit,
            (None, Some(out_idx)) => config
                .dispatcher
                .tighten_udp_idle_with_outbound(udp_idle_base, out_idx),
            (None, None) => udp_idle_base,
        };
        let fallback = FallbackRelay::new(
            Arc::clone(&config.dispatcher),
            config.inbound.clone(),
            config.source,
            config.scope,
            config.principal.clone(),
            config.establishment_timeout,
            max_payload_bytes,
            reply_tx.clone(),
            Arc::clone(&counters),
            Arc::clone(&last_active_ns),
            rate_limiter.clone(),
            created_at,
            &cancel,
        );
        let dns_hijack = config.dns_hijack.or_else(|| config.dispatcher.dns_hijack());
        let pool = Arc::new(Self {
            dispatcher: config.dispatcher,
            inbound: config.inbound,
            source: config.source,
            local_addr: config.local_addr,
            source_rewritten: config.source_rewritten,
            scope: config.scope,
            principal: config.principal,
            nat_plan: config.nat_plan,
            establishment_timeout: config.establishment_timeout,
            max_payload_bytes,
            reply_tx,
            counters,
            created_at,
            last_active_ns,
            cancel,
            upload_drain,
            retiring: active_write::Retiring::default(),
            dest_tracker: destinations::Destinations::new(config.resource_budgets),
            route_cache: Arc::new(Mutex::new(RouteCacheState {
                epoch: initial_epoch,
                entries: HashMap::new(),
            })),
            direct_buckets: tokio::sync::Mutex::new(HashMap::new()),
            proxy_buckets: tokio::sync::Mutex::new(HashMap::new()),
            fallback,
            session_permit: tokio::sync::Mutex::new(client),
            mapping_capacity,
            aliases: Arc::default(),
            dns_hijack,
            capture_domain: config.capture_domain,
            cached_dns: Mutex::new(None),
            dns_tasks: tokio::sync::Mutex::new(tokio::task::JoinSet::new()),
            rate_limiter,
            udp_idle_base,
            explicit_inbound_udp_idle,
            session_idle: Arc::new(Mutex::new(SessionIdleState {
                default_idle,
                last_effective_idle: None,
                bucket_idles: HashMap::new(),
            })),
            preopened_planner,
            preopened_seed,
            preopened_route_cancel,
        });
        (pool, reply_rx)
    }

    #[must_use]
    pub fn nat_plan(&self) -> NativeTunUdpNatPlan {
        self.nat_plan
    }

    /// Waits until this session pool is cancelled (either via parent session teardown
    /// or via `route_cancel` on a pre-opened outbound group route).
    pub async fn cancelled(&self) {
        self.cancel.cancelled().await;
    }

    /// Returns `true` when this session pool has been cancelled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Touches session activity timestamp (monotonically relative to pool creation).
    pub fn touch_activity(&self) {
        let ns = duration_ns(self.created_at.elapsed());
        self.last_active_ns.fetch_max(ns, Ordering::Release);
    }

    /// Returns the elapsed idle duration since the last sent or received datagram.
    #[must_use]
    pub fn idle_elapsed(&self) -> Duration {
        let now_ns = duration_ns(self.created_at.elapsed());
        let last_ns = self.last_active_ns.load(Ordering::Acquire);
        Duration::from_nanos(now_ns.saturating_sub(last_ns))
    }

    fn compute_effective_idle(
        &self,
        route_override: Option<u64>,
        outbound_index: usize,
    ) -> Option<Duration> {
        if let Some(secs) = route_override {
            return (secs > 0).then(|| Duration::from_secs(secs));
        }
        if let Some(explicit) = self.explicit_inbound_udp_idle {
            return explicit;
        }
        self.dispatcher
            .tighten_udp_idle_with_outbound(self.udp_idle_base, outbound_index)
    }

    /// Returns the effective session-level UDP idle timeout (`None` = unlimited) taking into
    /// account 5-level precedence (`route.udpTimeoutSecs` > inbound explicit > `minNonZero` outbound).
    #[must_use]
    pub fn effective_session_idle(&self) -> Option<Duration> {
        let state = self
            .session_idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.effective()
    }

    /// Returns `true` when the session's effective UDP idle timeout has elapsed.
    #[must_use]
    pub fn is_session_idle_expired(&self) -> bool {
        let Some(idle) = self.effective_session_idle() else {
            return false;
        };
        self.idle_elapsed() >= idle
    }

    /// Returns the next `tokio::time::Instant` when any active bucket or the session itself
    /// reaches its effective policy idle timeout (`None` when unlimited).
    #[must_use]
    pub fn next_policy_idle_deadline(&self) -> Option<tokio::time::Instant> {
        let now_ns = duration_ns(self.created_at.elapsed());
        let state = self.session_idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = state.remaining(now_ns);
        let session = state.effective().map(|idle| {
            let last = self.last_active_ns.load(Ordering::Acquire);
            idle.saturating_sub(Duration::from_nanos(now_ns.saturating_sub(last)))
        });
        bucket.into_iter().chain(session).min().map(|remaining| tokio::time::Instant::now() + remaining)
    }

    /// Returns the next `tokio::time::Instant` when any active outbound bucket reaches its
    /// effective policy idle timeout (`None` when no finite active buckets exist).
    ///
    /// Suitable for long-lived control associations (e.g. SOCKS5 `UDP ASSOCIATE`) that evict
    /// idle UDP mappings without closing the parent control connection.
    #[must_use]
    pub fn next_bucket_idle_deadline(&self) -> Option<tokio::time::Instant> {
        let now_ns = duration_ns(self.created_at.elapsed());
        self.session_idle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remaining(now_ns)
            .map(|remaining| tokio::time::Instant::now() + remaining)
    }

    /// Evicts any outbound bucket whose per-bucket effective policy idle timeout has elapsed
    /// while leaving unlimited (`0`) and still-active buckets intact.
    pub async fn evict_idle_by_policy(&self) {
        let now_ns = duration_ns(self.created_at.elapsed());

        let mut evicted_keys = Vec::new();
        let mut evicted_direct = Vec::new();
        {
            let mut map = self.direct_buckets.lock().await;
            let keys: Vec<BucketKey> = map
                .iter()
                .filter(|(_, b)| {
                    b.effective_idle_ns().is_some_and(|timeout_ns| {
                        now_ns.saturating_sub(b.last_active_elapsed_ns()) >= timeout_ns
                    })
                })
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                if let Some(b) = map.remove(&k) {
                    evicted_keys.push((k, b.bucket_last_active_handle()));
                    evicted_direct.push(b);
                }
            }
        }

        let mut evicted_proxy = Vec::new();
        {
            let mut map = self.proxy_buckets.lock().await;
            let keys: Vec<BucketKey> = map
                .iter()
                .filter(|(_, b)| {
                    b.effective_idle_ns().is_some_and(|timeout_ns| {
                        now_ns.saturating_sub(b.last_active_elapsed_ns()) >= timeout_ns
                    })
                })
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                if let Some(b) = map.remove(&k) {
                    evicted_keys.push((k, b.bucket_last_active_handle()));
                    evicted_proxy.push(b);
                }
            }
        }

        if !evicted_keys.is_empty() {
            {
                let mut state = self
                    .session_idle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (key, clock) in evicted_keys {
                    state.retire(key, &clock);
                }
            }
            self.route_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entries
                .clear();
        }
        for b in evicted_direct {
            b.close().await;
        }
        proxy_bucket::close_associations(evicted_proxy, None).await;
    }

    /// Sends one client UDP datagram to `dest` via the routed Adaptive NAT bucket.
    ///
    /// # Errors
    ///
    /// Returns [`UdpDispatchError`] if the pool is cancelled, the payload exceeds `max_payload_bytes`,
    /// route planning fails, or upstream socket/association dispatch fails.
    pub async fn send_to(
        &self,
        dest: Destination,
        payload: Vec<u8>,
    ) -> Result<AdaptiveUdpSendOutcome, UdpDispatchError> {
        self.submit(dest, payload, Completion::Queued.into()).await
    }

    /// Wait for the selected writer to finish the datagram before a terminal
    /// frame can close the association. This does not acknowledge remote delivery.
    ///
    /// # Errors
    /// Propagates planning, cancellation and local writer failures.
    pub async fn send_confirmed(
        &self,
        dest: Destination,
        payload: Vec<u8>,
    ) -> Result<AdaptiveUdpSendOutcome, UdpDispatchError> {
        self.submit(dest, payload, Completion::Written.into()).await
    }

    #[cfg(feature = "udp-relay")]
    pub(crate) async fn send_metered(
        &self,
        dest: Destination,
        payload: Vec<u8>,
        unclaimed: &mut crate::udp_hooks::submission::credit::Unclaimed,
        admission: &Arc<crate::udp_hooks::submission::admission::WriteAdmission>,
    ) -> Result<AdaptiveUdpSendOutcome, UdpDispatchError> {
        self.submit(dest, payload, Routed::metered(unclaimed).with_admission(admission)).await
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Coordinates budget tracking, epoch-invalidated route caching, DNS hijack, and direct/proxy/fallback dispatch in one flow"
    )]
    async fn submit(
        &self,
        dest: Destination,
        payload: Vec<u8>,
        completion: Routed<'_>,
    ) -> Result<AdaptiveUdpSendOutcome, UdpDispatchError> {
        completion.check()?;
        if self.cancel.is_cancelled() {
            return Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled));
        }
        if payload.len() > self.max_payload_bytes {
            return Err(UdpDispatchError::Wire);
        }

        // UDP rate limiting drops packets immediately without refreshing the NAT idle timeout.
        if let Some(limiter) = self.rate_limiter.as_ref()
            && limiter.try_consume_udp_upload(payload.len()).is_err()
        {
            self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
            return Ok(AdaptiveUdpSendOutcome {
                outbound_index: 0,
                blocked: true,
                dropped: true,
                udp_timeout_secs_override: None,
            });
        }

        let alias = match self.aliases.generation(self.dispatcher.as_ref(), &dest) {
            Ok(generation) => generation,
            Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::RouteRejected)
                | UdpDispatchError::MappingWithdrawn) => return Ok(self.refused(None)),
            Err(error) => return Err(error),
        };
        let cache_key = (LogicalDestKey::from_destination(&dest), alias);
        let deadline = Instant::now()
            .checked_add(self.establishment_timeout)
            .ok_or(UdpDispatchError::Io(std::io::ErrorKind::InvalidInput))?;
        let revision = self.dispatcher.udp_policy_revision();
        let selection = self.dispatcher.group_selection_epoch();
        let (maybe_plan, uncached_route_epoch) = if let Some(planner) =
            self.preopened_planner.as_ref()
        {
            match planner.plan_preopened_packet(
                &dest,
                self.nat_plan.mapping,
                self.nat_plan.filtering,
            ) {
                Ok(plan) => (Some(plan), None),
                Err(
                    err @ (UdpDispatchError::Platform(PlatformNetworkError::Cancelled)
                    | UdpDispatchError::Dispatch(crate::TcpDispatchError::Cancelled)),
                ) => {
                    self.cancel.cancel();
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
        } else {
            let epoch = selection.wrapping_add(revision);
            let cached_plan = {
                let mut cache = self
                    .route_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if cache.epoch == epoch {
                    cache.entries.get(&cache_key).cloned()
                } else {
                    cache.epoch = epoch;
                    cache.entries.clear();
                    None
                }
            };
            if let Some(entry) = cached_plan {
                (entry, None)
            } else {
                let req = ServerUdpRouteRequest {
                    logical: dest.clone(),
                    base_mapping: self.nat_plan.mapping,
                    base_filtering: self.nat_plan.filtering,
                    deadline,
                    scope: self.scope,
                    source: self.source,
                    local_addr: self.local_addr,
                    source_rewritten: self.source_rewritten,
                    inbound: self.inbound.clone(),
                    principal: self.principal.clone(),
                    initial_payload: Some(payload.clone()),
                    capture_domain: self.capture_domain.clone(),
                };
                match self
                    .dispatcher
                    .plan_server_udp_route(req, &self.cancel)
                    .await
                {
                    Ok(resolved) => {
                        self.ensure_open()?;
                        (resolved, Some(epoch))
                    }
                    Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::DnsIntercept))
                        if self.dns_hijack.is_some() =>
                    {
                        completion.check()?;
                        let Some(hijack) = self.dns_hijack.as_ref() else {
                            return Err(UdpDispatchError::Dispatch(
                                crate::TcpDispatchError::DnsIntercept,
                            ));
                        };
                        let dns = {
                            let mut guard = self
                                .cached_dns
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if let Some(existing) = guard.as_ref() {
                                existing.clone()
                            } else {
                                let identity = self.inbound.clone().unwrap_or_else(|| {
                                    Arc::new(InboundIdentity::new(
                                        "socks",
                                        weneed_routing_core::InboundProtocol::Socks,
                                    ))
                                });
                                let created = hijack.for_inbound(identity).map_err(|_| {
                                    UdpDispatchError::Dispatch(crate::TcpDispatchError::DnsIntercept)
                                })?;
                                *guard = Some(created.clone());
                                created
                            }
                        };
                        let reply_tx = self.reply_tx.clone();
                        let cancel = self.cancel.clone();
                        let source = self.source;
                        let source_rewritten = self.source_rewritten;
                        let InboundPrincipal { user: inbound_user, route_id: inbound_route_id } = self.principal.clone();
                        let capture_domain = self.capture_domain.clone();
                        let last_active_ns = Arc::clone(&self.last_active_ns);
                        let rate_limiter = self.rate_limiter.clone();
                        let created_at = self.created_at;
                        let mut tasks = self.dns_tasks.lock().await;
                        self.ensure_open()?;
                        if !crate::udp_hooks::dns::has_room(&mut tasks, dns.max_requests())? {
                            dns.capacity_drop();
                            self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
                            return Ok(AdaptiveUdpSendOutcome {
                                outbound_index: usize::MAX,
                                blocked: true,
                                dropped: true,
                                udp_timeout_secs_override: None,
                            });
                        }
                        self.touch_activity();
                        tasks.spawn(async move {
                            let sniff_protocol = weneed_routing_core::sniff_udp_datagram(
                                &payload,
                                weneed_routing_core::SniffProtocolMask::ALL,
                            )
                            .filter(|m| m.protocol == weneed_routing_core::SniffProtocol::Dns)
                            .map(|m| m.protocol);
                            let ctx = weneed_dns::tun_dns::DnsHijackContext {
                                source,
                                target_port: Some(dest.port()),
                                source_rewritten,
                                inbound_user,
                                inbound_route_id,
                                sniff_protocol,
                                capture_domain,
                            };
                            if let Some(reply_bytes) = dns
                                .query_datagram_with_context(ctx, &payload, &cancel)
                                .await
                            {
                                if let Some(limiter) = rate_limiter.as_ref()
                                    && limiter.try_consume_udp_download(reply_bytes.len()).is_err()
                                {
                                    return;
                                }
                                if reply_tx
                                    .send(AdaptiveUdpReply {
                                        source: dest,
                                        payload: reply_bytes,
                                        outbound_index: usize::MAX,
                                    })
                                    .await.is_ok()
                                {
                                    last_active_ns.fetch_max(duration_ns(created_at.elapsed()), Ordering::Release);
                                }
                            }
                        });
                        return Ok(AdaptiveUdpSendOutcome {
                            outbound_index: usize::MAX,
                            blocked: false,
                            dropped: false,
                            udp_timeout_secs_override: None,
                        });
                    }
                    Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::RouteDropped)) => {
                        return Ok(AdaptiveUdpSendOutcome {
                            outbound_index: usize::MAX,
                            blocked: true,
                            dropped: true,
                            udp_timeout_secs_override: None,
                        });
                    }
                    Err(UdpDispatchError::Dispatch(crate::TcpDispatchError::RouteRejected)) => {
                        return Ok(AdaptiveUdpSendOutcome {
                            outbound_index: usize::MAX,
                            blocked: true,
                            dropped: false,
                            udp_timeout_secs_override: None,
                        });
                    }
                    Err(err) => return Err(err),
                }
            }
        };

        // A planner can return a usable route in the poll that revoked it.
        completion.check()?;
        if !self.aliases.scope(alias).permits(&dest) {
            return Ok(self.refused(maybe_plan.as_ref()));
        }
        if self.preopened_planner.is_none()
            && (revision != self.dispatcher.udp_policy_revision()
                || selection != self.dispatcher.group_selection_epoch())
        {
            return Ok(self.refused(maybe_plan.as_ref()));
        }
        if let Some(plan) = maybe_plan.as_ref()
            && matches!(plan.outbound_kind, ServerUdpOutboundKind::Blackhole)
        {
            self.remember_route(uncached_route_epoch, &cache_key.0, alias, Some(plan));
            return Ok(AdaptiveUdpSendOutcome {
                outbound_index: plan.bucket.outbound_index,
                blocked: true,
                dropped: false,
                udp_timeout_secs_override: plan.udp_timeout_secs_override,
            });
        }

        let effective_dest_key = match maybe_plan.as_ref() {
            Some(plan) => match &plan.outbound_kind {
                ServerUdpOutboundKind::Direct { real_remote, .. } => {
                    UdpDestKey::from_ip(real_remote.ip(), real_remote.port())
                }
                ServerUdpOutboundKind::Proxy { .. } => {
                    UdpDestKey::from_destination(&plan.effective_target)
                }
                ServerUdpOutboundKind::Blackhole => UdpDestKey::from_destination(&dest),
            },
            None => UdpDestKey::from_destination(&dest),
        };
        let Some(admission) = self.dest_tracker.begin(effective_dest_key) else {
            self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
            return Ok(AdaptiveUdpSendOutcome {
                outbound_index: maybe_plan.as_ref().map_or(0, |p| p.bucket.outbound_index),
                blocked: true,
                dropped: false,
                udp_timeout_secs_override: maybe_plan.as_ref().and_then(|p| p.udp_timeout_secs_override),
            });
        };
        let Some(plan) = maybe_plan else {
            self.remember_route(uncached_route_epoch, &cache_key.0, alias, None);
            let (outbound_index, blocked) = self
                .fallback
                .send_to(cache_key.0, dest, payload, completion, admission)
                .await?;
            if !blocked {
                self.touch_activity();
            }
            return Ok(AdaptiveUdpSendOutcome {
                outbound_index,
                blocked,
                dropped: false,
                udp_timeout_secs_override: None,
            });
        };

        let generation = forwarding::Generation { revision, alias };
        let selection = forwarding::Selection {
            plan: &plan,
            logical: cache_key.0,
            uncached_epoch: uncached_route_epoch,
        };
        let upload = forwarding::Upload { payload, completion, admission };
        let outcome = self.forward(selection, generation, dest, deadline, upload).await;
        match outcome {
            Err(UdpDispatchError::MappingCapacity) => Ok(self.refused(Some(&plan))),
            Err(error) => Err(error),
            Ok(()) => Ok(AdaptiveUdpSendOutcome {
                outbound_index: plan.bucket.outbound_index,
                blocked: false,
                dropped: false,
                udp_timeout_secs_override: plan.udp_timeout_secs_override,
            }),
        }
    }

    fn remember_route(
        &self,
        epoch: Option<u64>,
        logical: &LogicalDestKey,
        alias: u64,
        plan: Option<&ServerUdpRoutePlan>,
    ) {
        let Some(epoch) = epoch else {
            return;
        };
        let mut cache = self.route_cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.epoch == epoch {
            cache.remember((logical.clone(), alias), plan.cloned());
        }
    }

    fn refused(&self, plan: Option<&ServerUdpRoutePlan>) -> AdaptiveUdpSendOutcome {
        self.counters.filtered_drops.fetch_add(1, Ordering::Relaxed);
        AdaptiveUdpSendOutcome {
            outbound_index: plan.map_or(usize::MAX, |plan| plan.bucket.outbound_index),
            blocked: true,
            dropped: true,
            udp_timeout_secs_override: plan.and_then(|plan| plan.udp_timeout_secs_override),
        }
    }

    /// Evicts idle outbound buckets whose last activity exceeds `idle_timeout` while keeping
    /// the session pool alive so future packets transparently rebuild mappings (e.g. SOCKS5
    /// `UDP ASSOCIATE` with long-lived TCP control connection).
    pub async fn evict_idle(&self, idle_timeout: Duration) {
        let now_ns = duration_ns(self.created_at.elapsed());
        let timeout_ns = duration_ns(idle_timeout);

        let mut evicted_keys = Vec::new();
        let mut evicted_direct = Vec::new();
        {
            let mut map = self.direct_buckets.lock().await;
            let keys: Vec<BucketKey> = map
                .iter()
                .filter(|(_, b)| now_ns.saturating_sub(b.last_active_elapsed_ns()) >= timeout_ns)
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                if let Some(b) = map.remove(&k) {
                    evicted_keys.push((k, b.bucket_last_active_handle()));
                    evicted_direct.push(b);
                }
            }
        }

        let mut evicted_proxy = Vec::new();
        {
            let mut map = self.proxy_buckets.lock().await;
            let keys: Vec<BucketKey> = map
                .iter()
                .filter(|(_, b)| now_ns.saturating_sub(b.last_active_elapsed_ns()) >= timeout_ns)
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                if let Some(b) = map.remove(&k) {
                    evicted_keys.push((k, b.bucket_last_active_handle()));
                    evicted_proxy.push(b);
                }
            }
        }

        if !evicted_direct.is_empty() || !evicted_proxy.is_empty() {
            {
                let mut state = self
                    .session_idle
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for (key, clock) in evicted_keys {
                    state.retire(key, &clock);
                }
            }
            self.route_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entries
                .clear();
        }
        for b in evicted_direct {
            b.close().await;
        }
        proxy_bucket::close_associations(evicted_proxy, None).await;
    }

    /// Deterministically cancels and joins all sockets, reader tasks, proxy associations, and
    /// releases the session permit immediately.
    pub async fn close(&self) {
        self.cancel.cancel();
        if let Some(rc) = &self.preopened_route_cancel {
            rc.cancel();
        }
        let mut permit = self.session_permit.lock().await;

        let direct: Vec<Arc<DirectBucket>> = {
            let mut map = self.direct_buckets.lock().await;
            map.drain().map(|(_, b)| b).collect()
        };
        let proxy: Vec<Arc<ProxyBucket>> = {
            let mut map = self.proxy_buckets.lock().await;
            map.drain().map(|(_, b)| b).collect()
        };

        self.route_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .clear();

        for b in direct {
            b.close().await;
        }
        proxy_bucket::close_associations(proxy, Some(&self.fallback)).await;
        self.retiring.drain(self).await;
        let unclaimed_seed = self
            .preopened_seed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some((_, reader, mut writer, stream)) = unclaimed_seed {
            drop(reader);
            match tokio::time::timeout(Duration::from_secs(5), writer.close()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    self.counters
                        .proxy_close_errors
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    self.counters
                        .proxy_close_timeouts
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            drop(stream);
        }
        {
            let mut tasks = self.dns_tasks.lock().await;
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }

        drop(permit.take());
    }

    fn ensure_open(&self) -> Result<(), UdpDispatchError> {
        if self.cancel.is_cancelled() {
            Err(UdpDispatchError::Platform(PlatformNetworkError::Cancelled))
        } else {
            Ok(())
        }
    }

    #[must_use]
    pub fn active_direct_sockets(&self) -> usize {
        self.counters.active_direct_sockets.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn active_reader_tasks(&self) -> usize {
        self.counters.active_reader_tasks.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn active_proxy_tasks(&self) -> usize {
        self.counters.active_proxy_tasks.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn stats_snapshot(&self) -> AdaptiveUdpNatStatsSnapshot {
        AdaptiveUdpNatStatsSnapshot {
            active_direct_sockets: self.active_direct_sockets(),
            active_reader_tasks: self.active_reader_tasks(),
            active_proxy_tasks: self.active_proxy_tasks(),
            total_isolated_sockets_created: self
                .counters
                .total_isolated_sockets_created
                .load(Ordering::Relaxed),
            mapped_replies: self.counters.mapped_replies.load(Ordering::Relaxed),
            unmapped_replies: self.counters.unmapped_replies.load(Ordering::Relaxed),
            filtered_drops: self.counters.filtered_drops.load(Ordering::Relaxed),
            proxy_close_errors: self.counters.proxy_close_errors.load(Ordering::Relaxed),
            proxy_close_timeouts: self.counters.proxy_close_timeouts.load(Ordering::Relaxed),
            proxy_task_failures: self.counters.proxy_task_failures.load(Ordering::Relaxed),
        }
    }
}
