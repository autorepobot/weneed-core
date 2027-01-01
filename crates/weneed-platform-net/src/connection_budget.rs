// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use weneed_config_adapter::{CoreConfigPlan, GeneralLimits, GeneralQuicLimits};

pub mod icmp;

fn lock_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A resizable capacity shared by the owners of live connections or streams.
/// `limit == 0` disables admission capping while still accurately tracking `occupied`
/// so live-reload limit shrinking can enter read-only over-budget transient.
#[derive(Debug)]
pub struct ConnectionBudget {
    limit: AtomicU32,
    occupied: AtomicU32,
    listener_tag: Option<Box<str>>,
    #[cfg(feature = "transport-xhttp")]
    released: tokio::sync::Notify,
}

impl ConnectionBudget {
    #[must_use]
    pub fn new(limit: u32) -> Arc<Self> {
        Self::for_listener(limit, None)
    }

    #[must_use]
    pub fn listener_tag(&self) -> &str {
        self.listener_tag.as_deref().unwrap_or("<unnamed>")
    }

    fn for_listener(limit: u32, listener_tag: Option<Box<str>>) -> Arc<Self> {
        Arc::new(Self {
            limit: AtomicU32::new(limit),
            occupied: AtomicU32::new(0),
            listener_tag,
            #[cfg(feature = "transport-xhttp")]
            released: tokio::sync::Notify::new(),
        })
    }

    #[must_use]
    pub fn bounded(limit: u32) -> Option<Arc<Self>> {
        (limit != 0).then(|| Self::new(limit))
    }

    pub fn set_limit(&self, limit: u32) {
        self.limit.store(limit, Ordering::Release);
        #[cfg(feature = "transport-xhttp")]
        self.released.notify_waiters();
    }

    #[must_use]
    pub fn limit(&self) -> u32 {
        self.limit.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn occupied(&self) -> u32 {
        self.occupied.load(Ordering::Acquire)
    }

    #[cfg(feature = "transport-xhttp-h3")]
    pub fn has_room(&self) -> bool {
        let limit = self.limit.load(Ordering::Acquire);
        limit == 0 || self.occupied.load(Ordering::Acquire) < limit
    }

    pub fn reserve(self: &Arc<Self>) -> Option<ConnectionPermit> {
        self.occupied
            .try_update(Ordering::AcqRel, Ordering::Acquire, |occupied| {
                let limit = self.limit.load(Ordering::Acquire);
                (limit == 0 || occupied < limit).then(|| occupied.saturating_add(1))
            })
            .ok()?;
        Some(ConnectionPermit(Arc::clone(self)))
    }

    #[cfg(feature = "transport-xhttp")]
    pub async fn wait_reserve(self: &Arc<Self>) -> ConnectionPermit {
        loop {
            let released = self.released.notified();
            tokio::pin!(released);
            released.as_mut().enable();
            if let Some(permit) = self.reserve() {
                return permit;
            }
            released.await;
        }
    }
}

#[derive(Debug)]
pub struct ConnectionPermit(Arc<ConnectionBudget>);

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.0.occupied.fetch_sub(1, Ordering::AcqRel);
        #[cfg(feature = "transport-xhttp")]
        self.0.released.notify_waiters();
    }
}

/// Application admission is independent of the physical and transport pools.
#[derive(Clone, Debug, Default)]
pub struct StreamBudget(Option<Arc<ConnectionBudget>>);

#[derive(Debug)]
pub struct StreamPermit {
    _permit: ConnectionPermit,
}

#[derive(Debug)]
pub struct StreamBudgetExhausted;

impl StreamBudget {
    #[must_use]
    pub fn bounded(limit: u32) -> Self {
        Self(ConnectionBudget::bounded(limit))
    }

    #[must_use]
    pub fn shared(budget: Arc<ConnectionBudget>) -> Self {
        Self(Some(budget))
    }

    #[must_use]
    pub fn occupied(&self) -> u32 {
        self.0.as_ref().map_or(0, |budget| budget.occupied())
    }

    /// Reserves a single stream permit if the stream budget is enabled.
    ///
    /// # Errors
    /// Returns [`StreamBudgetExhausted`] when the configured stream limit is reached.
    pub fn reserve(&self) -> Result<Option<StreamPermit>, StreamBudgetExhausted> {
        self.0
            .as_ref()
            .map(|budget| {
                budget
                    .reserve()
                    .map(|permit| StreamPermit { _permit: permit })
                    .ok_or(StreamBudgetExhausted)
            })
            .transpose()
    }
}

/// Pre-auth per-canonical-IP outer inbound transport session limiter (`general.limits.maxConnectionsPerIp`).
#[derive(Debug)]
pub struct PerIpConnectionBudget {
    limit: AtomicU32,
    counts: Mutex<HashMap<IpAddr, u32>>,
}

impl PerIpConnectionBudget {
    #[must_use]
    pub fn new(limit: u32) -> Arc<Self> {
        Arc::new(Self {
            limit: AtomicU32::new(limit),
            counts: Mutex::new(HashMap::new()),
        })
    }

    pub fn set_limit(&self, limit: u32) {
        self.limit.store(limit, Ordering::Release);
    }

    #[must_use]
    pub fn limit(&self) -> u32 {
        self.limit.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn occupied_for(&self, ip: IpAddr) -> u32 {
        let canonical = ip.to_canonical();
        lock_recover(&self.counts)
            .get(&canonical)
            .copied()
            .unwrap_or(0)
    }

    #[must_use]
    pub fn has_room(&self, peer_ip: IpAddr) -> bool {
        let limit = self.limit.load(Ordering::Acquire);
        if limit == 0 {
            return true;
        }
        let canonical = peer_ip.to_canonical();
        lock_recover(&self.counts)
            .get(&canonical)
            .copied()
            .unwrap_or(0)
            < limit
    }

    /// Reserves a slot for `peer_ip` (`None` for exempt Unix domain sockets).
    /// Always tracks canonical IP occupancy even when `limit == 0` so reload shrinking works without race.
    pub fn reserve(self: &Arc<Self>, peer_ip: Option<IpAddr>) -> Option<PerIpPermit> {
        let Some(ip) = peer_ip else {
            return Some(PerIpPermit {
                budget: Arc::clone(self),
                ip: None,
            });
        };
        let canonical = ip.to_canonical();
        let mut counts = lock_recover(&self.counts);
        let limit = self.limit.load(Ordering::Acquire);
        let current = counts.get(&canonical).copied().unwrap_or(0);
        if limit > 0 && current >= limit {
            return None;
        }
        counts.insert(canonical, current.saturating_add(1));
        Some(PerIpPermit {
            budget: Arc::clone(self),
            ip: Some(canonical),
        })
    }
}

#[derive(Debug)]
pub struct PerIpPermit {
    budget: Arc<PerIpConnectionBudget>,
    ip: Option<IpAddr>,
}

impl PerIpPermit {
    /// Atomically migrates a QUIC connection's `maxConnectionsPerIp` slot on validated cross-IP migration.
    pub fn try_migrate_ip(&mut self, new_ip: IpAddr) -> bool {
        let Some(old_ip) = self.ip else {
            return true;
        };
        let canonical_new = new_ip.to_canonical();
        if canonical_new == old_ip {
            return true;
        }
        let mut counts = lock_recover(&self.budget.counts);
        let limit = self.budget.limit.load(Ordering::Acquire);
        let new_count = counts.get(&canonical_new).copied().unwrap_or(0);
        if limit > 0 && new_count >= limit {
            return false;
        }
        counts.insert(canonical_new, new_count.saturating_add(1));
        match counts.get_mut(&old_ip) {
            Some(old_count) if *old_count > 1 => *old_count -= 1,
            _ => {
                counts.remove(&old_ip);
            }
        }
        self.ip = Some(canonical_new);
        true
    }
}

impl Drop for PerIpPermit {
    fn drop(&mut self) {
        let Some(ip) = self.ip else {
            return;
        };
        let mut counts = lock_recover(&self.budget.counts);
        match counts.get_mut(&ip) {
            Some(count) if *count > 1 => *count -= 1,
            _ => {
                counts.remove(&ip);
            }
        }
    }
}

/// Composite outer physical inbound admission permit (`maxConnections` + `maxInboundConnections` + `maxConnectionsPerIp`).
/// Held once per accepted physical transport session and NEVER duplicated across `sniRouter` or `inbound.detour`.
#[derive(Debug)]
pub struct InboundSessionPermit {
    _inbound_total: ConnectionPermit,
    _per_inbound: ConnectionPermit,
    per_ip: PerIpPermit,
}

impl InboundSessionPermit {
    pub fn try_migrate_ip(&mut self, new_ip: IpAddr) -> bool {
        self.per_ip.try_migrate_ip(new_ip)
    }

    #[must_use]
    pub const fn tracked_ip(&self) -> Option<IpAddr> {
        self.per_ip.ip
    }
}

/// Canonical per-session UDP destination key.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum UdpDestKey {
    Ip(IpAddr, u16),
    Domain(Box<str>, u16),
}

impl UdpDestKey {
    #[must_use]
    pub fn from_ip(ip: IpAddr, port: u16) -> Self {
        Self::Ip(ip.to_canonical(), port)
    }

    #[must_use]
    pub fn from_domain(host: &str, port: u16) -> Self {
        if let Ok(ip) = host.parse::<IpAddr>() {
            Self::Ip(ip.to_canonical(), port)
        } else {
            Self::Domain(
                host.trim_end_matches('.')
                    .to_ascii_lowercase()
                    .into_boxed_str(),
                port,
            )
        }
    }

    #[must_use]
    pub fn from_destination(dst: &weneed_routing_core::Destination) -> Self {
        match dst.host() {
            weneed_routing_core::Host::Ip(ip) => Self::from_ip(*ip, dst.port()),
            weneed_routing_core::Host::Domain(d) => Self::from_domain(d.as_str(), dst.port()),
        }
    }
}

const UNLIMITED_TRACKED_UDP_DEST_CAP: usize = 8192;

/// Per-UDP-session distinct destination table enforcing `general.limits.maxUdpDestinationsPerSession`.
#[derive(Debug)]
pub struct UdpDestinationTracker {
    budgets: Option<Arc<CoreResourceBudgets>>,
    seen: HashSet<UdpDestKey>,
}

impl UdpDestinationTracker {
    #[must_use]
    pub fn new(budgets: Option<Arc<CoreResourceBudgets>>) -> Self {
        Self {
            budgets,
            seen: HashSet::new(),
        }
    }

    #[must_use]
    pub fn contains(&self, key: &UdpDestKey) -> bool {
        self.seen.contains(key)
    }

    /// Returns `true` if `key` is already active or within the live destination cap.
    /// Existing mappings remain usable even if live reload shrinks the limit.
    pub fn allow_or_insert(&mut self, key: UdpDestKey) -> bool {
        if self.seen.contains(&key) {
            return true;
        }
        let limit = self
            .budgets
            .as_ref()
            .map_or(0, |b| b.max_udp_destinations_per_session());
        if limit > 0 {
            if self.seen.len() >= limit as usize {
                return false;
            }
            self.seen.insert(key);
            return true;
        }
        if self.seen.len() < UNLIMITED_TRACKED_UDP_DEST_CAP {
            self.seen.insert(key);
        }
        true
    }

    pub fn remove(&mut self, key: &UdpDestKey) {
        self.seen.remove(key);
    }

    pub fn retain(&mut self, keep: impl FnMut(&UdpDestKey) -> bool) {
        self.seen.retain(keep);
    }
}

/// Composite UDP NAT session permit holding both the global `general.limits.maxUdpSessions`
/// permit and an optional per-inbound `settings.udpNat.maxSessions` permit.
#[derive(Debug)]
pub struct InboundUdpSessionPermit {
    global: ConnectionPermit,
    per_inbound: Option<ConnectionPermit>,
}

impl InboundUdpSessionPermit {
    /// Charge a sibling mapping to the same live budgets without reinstalling
    /// an older limit from the session's original configuration.
    #[must_use]
    pub fn reserve_sibling(&self) -> Option<Self> {
        let global = self.global.0.reserve()?;
        let per_inbound = match self.per_inbound.as_ref() {
            Some(permit) => Some(permit.0.reserve()?),
            None => None,
        };
        Some(Self { global, per_inbound })
    }
}

/// Core-wide shared resource budgets shared across all engines and preserved across live reload generations.
#[derive(Debug)]
pub struct CoreResourceBudgets {
    pub inbound_total: Arc<ConnectionBudget>,
    pub per_ip: Arc<PerIpConnectionBudget>,
    max_inbound_per_listener: AtomicU32,
    per_inbound_listeners: Mutex<Vec<Weak<ConnectionBudget>>>,
    pub outbound_sockets: Arc<ConnectionBudget>,
    pub streams: StreamBudget,
    pub udp_sessions: Arc<ConnectionBudget>,
    icmp: Arc<icmp::IcmpBudget>,
    inbound_udp_nat_sessions: Mutex<HashMap<Box<str>, Arc<ConnectionBudget>>>,
    max_udp_destinations_per_session: AtomicU32,
    #[cfg(feature = "quic")]
    pub quic_memory: Arc<crate::quic_memory_budget::QuicMemoryBudget>,
    quic_limits: Mutex<GeneralQuicLimits>,
    max_memory_bytes: AtomicU64,
}

impl CoreResourceBudgets {
    #[must_use]
    pub fn from_limits(limits: GeneralLimits) -> Arc<Self> {
        let streams = ConnectionBudget::new(limits.max_streams);
        Arc::new(Self {
            inbound_total: ConnectionBudget::new(limits.max_connections),
            per_ip: PerIpConnectionBudget::new(limits.max_connections_per_ip),
            max_inbound_per_listener: AtomicU32::new(limits.max_inbound_connections),
            per_inbound_listeners: Mutex::new(Vec::new()),
            outbound_sockets: ConnectionBudget::new(limits.max_outbound_connections),
            streams: StreamBudget::shared(streams),
            udp_sessions: ConnectionBudget::new(limits.max_udp_sessions),
            icmp: Arc::new(icmp::IcmpBudget::new(limits.max_icmp_echo_tasks)),
            inbound_udp_nat_sessions: Mutex::new(HashMap::new()),
            max_udp_destinations_per_session: AtomicU32::new(
                limits.max_udp_destinations_per_session,
            ),
            #[cfg(feature = "quic")]
            quic_memory: crate::quic_memory_budget::QuicMemoryBudget::new(limits.quic.max_memory_bytes),
            quic_limits: Mutex::new(limits.quic),
            max_memory_bytes: AtomicU64::new(limits.max_memory_bytes),
        })
    }

    /// Commits new `general.limits` in place after reload validation and startup succeed.
    pub fn apply_limits(&self, limits: &GeneralLimits) {
        self.inbound_total.set_limit(limits.max_connections);
        self.per_ip.set_limit(limits.max_connections_per_ip);
        self.max_inbound_per_listener
            .store(limits.max_inbound_connections, Ordering::Release);
        {
            let mut list = lock_recover(&self.per_inbound_listeners);
            list.retain(|weak| {
                if let Some(budget) = weak.upgrade() {
                    budget.set_limit(limits.max_inbound_connections);
                    true
                } else {
                    false
                }
            });
        }
        self.outbound_sockets
            .set_limit(limits.max_outbound_connections);
        if let Some(streams) = &self.streams.0 {
            streams.set_limit(limits.max_streams);
        }
        self.udp_sessions.set_limit(limits.max_udp_sessions);
        self.icmp.set_instance_limit(limits.max_icmp_echo_tasks);
        self.max_udp_destinations_per_session
            .store(limits.max_udp_destinations_per_session, Ordering::Release);
        #[cfg(feature = "quic")]
        self.quic_memory
            .set_limit_bytes(limits.quic.max_memory_bytes);
        *lock_recover(&self.quic_limits) = limits.quic;
        self.max_memory_bytes
            .store(limits.max_memory_bytes, Ordering::Release);
    }

    /// Creates a per-outer-physical-inbound session budget initialized from `maxInboundConnections`.
    #[must_use]
    pub fn new_inbound_listener_budget(&self) -> Arc<ConnectionBudget> {
        self.new_inbound_listener_budget_for(None)
    }

    #[must_use]
    pub fn new_inbound_listener_budget_for(&self, tag: Option<&str>) -> Arc<ConnectionBudget> {
        let budget = ConnectionBudget::for_listener(
            self.max_inbound_per_listener.load(Ordering::Acquire),
            tag.map(Into::into),
        );
        let mut list = lock_recover(&self.per_inbound_listeners);
        list.retain(|weak| weak.strong_count() > 0);
        list.push(Arc::downgrade(&budget));
        budget
    }

    /// Admits one physical outer inbound transport session (`maxConnections` + `maxInboundConnections` + `maxConnectionsPerIp`).
    /// Pass `peer_ip = None` for Unix domain sockets (exempt from `maxConnectionsPerIp`).
    pub fn admit_outer_inbound(
        &self,
        per_inbound: &Arc<ConnectionBudget>,
        peer_ip: Option<IpAddr>,
    ) -> Option<InboundSessionPermit> {
        let total = self.inbound_total.reserve()?;
        let listener = per_inbound.reserve()?;
        let ip_permit = self.per_ip.reserve(peer_ip)?;
        Some(InboundSessionPermit {
            _inbound_total: total,
            _per_inbound: listener,
            per_ip: ip_permit,
        })
    }

    pub fn reserve_udp_session(&self) -> Option<ConnectionPermit> {
        self.udp_sessions.reserve()
    }

    /// The instance owns this ledger across reloads, including retiring workers.
    #[doc(hidden)]
    #[must_use]
    pub fn icmp_budget(&self) -> &Arc<icmp::IcmpBudget> {
        &self.icmp
    }

    /// Reserves one logical UDP NAT session against both global `general.limits.maxUdpSessions`
    /// and the inbound's optional `settings.udpNat.maxSessions`.
    ///
    /// When `inbound_max_sessions` is `Some(n)` with `n > 0`, enforces an exact hard cap of `n`
    /// concurrent UDP sessions on `inbound_tag`. When `None` or `Some(0)`, only the global
    /// `general.limits.maxUdpSessions` cap applies.
    pub fn reserve_inbound_udp_session(
        &self,
        inbound_tag: &str,
        inbound_max_sessions: Option<usize>,
    ) -> Option<InboundUdpSessionPermit> {
        let global = self.udp_sessions.reserve()?;
        let per_inbound = if let Some(cap) = inbound_max_sessions.filter(|&cap| cap > 0) {
            let limit = u32::try_from(cap).unwrap_or(u32::MAX);
            let budget = {
                let mut map = lock_recover(&self.inbound_udp_nat_sessions);
                let entry = map
                    .entry(Box::from(inbound_tag))
                    .or_insert_with(|| ConnectionBudget::new(limit));
                entry.set_limit(limit);
                Arc::clone(entry)
            };
            Some(budget.reserve()?)
        } else {
            if let Some(budget) = lock_recover(&self.inbound_udp_nat_sessions)
                .get(inbound_tag)
                .cloned()
            {
                budget.set_limit(0);
            }
            None
        };
        Some(InboundUdpSessionPermit {
            global,
            per_inbound,
        })
    }

    /// Returns the number of currently active per-inbound UDP NAT sessions tracked for `inbound_tag`.
    #[must_use]
    pub fn inbound_udp_session_occupied(&self, inbound_tag: &str) -> u32 {
        lock_recover(&self.inbound_udp_nat_sessions)
            .get(inbound_tag)
            .map_or(0, |budget| budget.occupied())
    }

    #[must_use]
    pub fn max_udp_destinations_per_session(&self) -> u32 {
        self.max_udp_destinations_per_session
            .load(Ordering::Acquire)
    }

    #[must_use]
    pub fn max_memory_bytes(&self) -> u64 {
        self.max_memory_bytes.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn quic_limits(&self) -> GeneralQuicLimits {
        *lock_recover(&self.quic_limits)
    }
}

thread_local! {
    static RESOURCE_BUDGET_STACK: RefCell<Vec<Arc<CoreResourceBudgets>>> = const { RefCell::new(Vec::new()) };
}

pub struct ResourceBudgetScopeGuard {
    pushed: bool,
}

impl Drop for ResourceBudgetScopeGuard {
    fn drop(&mut self) {
        if self.pushed {
            let _ = RESOURCE_BUDGET_STACK.try_with(|stack| {
                let _ = stack.borrow_mut().pop();
            });
        }
    }
}

pub fn enter_resource_budget_scope(
    budgets: Arc<CoreResourceBudgets>,
) -> ResourceBudgetScopeGuard {
    RESOURCE_BUDGET_STACK.with(|stack| stack.borrow_mut().push(budgets));
    ResourceBudgetScopeGuard { pushed: true }
}

#[must_use]
pub fn current_resource_budgets() -> Option<Arc<CoreResourceBudgets>> {
    RESOURCE_BUDGET_STACK.with(|stack| stack.borrow().last().cloned())
}

#[must_use]
pub fn current_or_new_resource_budgets(config: &CoreConfigPlan) -> Arc<CoreResourceBudgets> {
    current_resource_budgets()
        .unwrap_or_else(|| CoreResourceBudgets::from_limits(config.limits()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use weneed_config_adapter::GeneralLimits;
    use weneed_routing_core::{Destination, DomainName, Host, Network};

    #[test]
    fn core_resource_budgets_enforces_ip_canonicalization_unix_exemption_and_live_shrink() {
        let mut limits = GeneralLimits {
            max_connections: 10,
            max_inbound_connections: 3,
            max_connections_per_ip: 2,
            max_outbound_connections: 2,
            max_streams: 2,
            max_udp_sessions: 2,
            max_udp_destinations_per_session: 2,
            ..GeneralLimits::default()
        };
        let budgets = CoreResourceBudgets::from_limits(limits);
        let listener = budgets.new_inbound_listener_budget();

        // IPv4 and IPv4-mapped IPv6 share the same canonical per-IP quota.
        let v4 = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let v4_mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        let p1 = budgets
            .admit_outer_inbound(&listener, Some(v4))
            .expect("slot 1 fits");
        let p2 = budgets
            .admit_outer_inbound(&listener, Some(v4_mapped))
            .expect("slot 2 fits");
        assert!(
            budgets.admit_outer_inbound(&listener, Some(v4)).is_none(),
            "3rd connection from canonical 127.0.0.1 must be rejected"
        );
        // Unix socket (`peer_ip = None`) is exempt from maxConnectionsPerIp while sharing listener budget.
        let p_unix = budgets
            .admit_outer_inbound(&listener, None)
            .expect("unix bypasses per-IP limit");
        assert!(
            budgets.admit_outer_inbound(&listener, None).is_none(),
            "maxInboundConnections = 3 rejects 4th listener connection"
        );

        // Moving outer permit into internal sniRouter/detour consumer never double-charges.
        assert_eq!(budgets.inbound_total.occupied(), 3);
        let handoff = p1;
        assert_eq!(budgets.inbound_total.occupied(), 3);
        drop(handoff);
        assert_eq!(budgets.inbound_total.occupied(), 2);
        drop((p2, p_unix));
        assert_eq!(budgets.inbound_total.occupied(), 0);

        // Live-reload shrinking preserves existing permits while rejecting new ones until occupancy drops.
        limits.max_connections = 0;
        budgets.apply_limits(&limits);
        let u1 = budgets.inbound_total.reserve().unwrap();
        let u2 = budgets.inbound_total.reserve().unwrap();
        let u3 = budgets.inbound_total.reserve().unwrap();
        assert_eq!(budgets.inbound_total.occupied(), 3);
        limits.max_connections = 2;
        budgets.apply_limits(&limits);
        assert!(budgets.inbound_total.reserve().is_none());
        drop(u1);
        assert_eq!(budgets.inbound_total.occupied(), 2);
        assert!(budgets.inbound_total.reserve().is_none());
        drop(u2);
        assert_eq!(budgets.inbound_total.occupied(), 1);
        let u4 = budgets.inbound_total.reserve().expect("below shrunk limit");
        drop((u3, u4));

        // Outbound sockets & Streams & UDP sessions
        let ob1 = budgets.outbound_sockets.reserve().unwrap();
        let ob2 = budgets.outbound_sockets.reserve().unwrap();
        assert!(budgets.outbound_sockets.reserve().is_none());
        drop((ob1, ob2));

        let s1 = budgets.streams.reserve().unwrap().unwrap();
        let s2 = budgets.streams.reserve().unwrap().unwrap();
        assert!(budgets.streams.reserve().is_err());
        drop((s1, s2));

        let udp1 = budgets.udp_sessions.reserve().unwrap();
        let udp2 = budgets.udp_sessions.reserve().unwrap();
        assert!(budgets.udp_sessions.reserve().is_none());
        drop((udp1, udp2));

        // UdpDestinationTracker non-eviction: full tracker rejects new destination while keeping old ones.
        let mut tracker = UdpDestinationTracker::new(Some(Arc::clone(&budgets)));
        let k1 = UdpDestKey::from_destination(&Destination::new(
            Network::Udp,
            Host::Ip(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0101, 0x0101))),
            53,
        ));
        let k2 = UdpDestKey::from_destination(&Destination::new(
            Network::Udp,
            Host::Domain(DomainName::from_hostname("A.Example").unwrap()),
            443,
        ));
        let k3 = UdpDestKey::from_destination(&Destination::new(
            Network::Udp,
            Host::Ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            53,
        ));
        assert!(tracker.allow_or_insert(k1.clone()));
        assert!(tracker.allow_or_insert(k2.clone()));
        assert!(!tracker.allow_or_insert(k3));
        assert!(tracker.allow_or_insert(k1), "existing mapping must NOT be evicted");
        assert!(tracker.allow_or_insert(k2), "existing mapping must NOT be evicted");
    }
}
