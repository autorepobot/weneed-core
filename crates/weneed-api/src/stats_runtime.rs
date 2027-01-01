// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runtime traffic counters, hashed user tracking, and bounded active-connection metadata.
//!
//! Shared data types, [`ActiveConnectionGuard`], and the [`ProtocolStatsSink`] trait live in
//! `weneed_protocols::stats_hooks`; this module owns the concrete [`StatsCollector`] state and
//! gRPC/HTTP query APIs.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use weneed_config_adapter::NativeStatsPlan;
use weneed_protocols::stats_hooks::{ActiveConnectionBackend, ProtocolStatsSink};
use weneed_reality_server_flight::CancellationToken;

pub use weneed_protocols::stats_hooks::{
    ActiveConnectionCounters, ActiveConnectionGuard, ActiveConnectionSnapshot,
    MAX_CONNECTION_NOTES_BYTES, NewConnectionMetadata, ScopeCounterSnapshot,
    StatsConnectionsDisabledError, StatsRuntimeSnapshot, StatsUserKey, StatsUserRef,
    UserCounterSnapshot, format_vless_account_id,
};
pub use weneed_protocols::stats_hooks::{
    DynStatsCollector, format_destination, stats_user_for_inbound,
};

const MAX_ONLINE_IPS_PER_USER: usize = 256;

fn lock_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Default)]
struct UserStatsEntry {
    account_name: Option<Box<str>>,
    connections: u64,
    uplink_bytes: u64,
    downlink_bytes: u64,
    online_ip_refs: BTreeMap<IpAddr, usize>,
    static_online_ips: BTreeSet<IpAddr>,
}

impl UserStatsEntry {
    fn read_traffic(&mut self, uplink: bool, reset: bool) -> u64 {
        let counter = if uplink { &mut self.uplink_bytes } else { &mut self.downlink_bytes };
        if reset { std::mem::take(counter) } else { *counter }
    }

    fn online_ip_count_distinct(&self) -> usize {
        if self.static_online_ips.is_empty() {
            self.online_ip_refs.len()
        } else {
            let mut merged: BTreeSet<IpAddr> = self.online_ip_refs.keys().copied().collect();
            merged.extend(self.static_online_ips.iter().copied());
            merged.len()
        }
    }

    fn online_ips_sorted(&self) -> Vec<IpAddr> {
        if self.static_online_ips.is_empty() {
            self.online_ip_refs.keys().copied().collect()
        } else {
            let mut merged: BTreeSet<IpAddr> = self.online_ip_refs.keys().copied().collect();
            merged.extend(self.static_online_ips.iter().copied());
            merged.into_iter().collect()
        }
    }
}

// Both components can contain colons. Only compare the full rendered
// name. An account alias is a fallback, never a second reset target.
enum UserSelector<'a> {
    Exact(StatsUserKey),
    Account(&'a str),
}

impl<'a> UserSelector<'a> {
    fn resolve(
        users: &BTreeMap<StatsUserKey, UserStatsEntry>,
        name: &'a str,
        allow_legacy_online: bool,
    ) -> Option<Self> {
        let mut exact = users.keys().filter(|key| key.snapshot_map_key().as_ref() == name);
        if let Some(key) = exact.next() {
            return exact.next().is_none().then(|| Self::Exact(key.clone()));
        }
        if users.keys().any(|key| key.account_id.as_ref() == name) {
            return Some(Self::Account(name));
        }
        if allow_legacy_online && let Some((tag, account)) = name.split_once(':') {
            let key = StatsUserKey::new(Some(tag), account);
            return users.contains_key(&key).then_some(Self::Exact(key));
        }
        None
    }

    fn matches(&self, key: &StatsUserKey) -> bool {
        match self {
            Self::Exact(target) => key == target,
            Self::Account(id) => key.account_id.as_ref() == *id,
        }
    }
}

// QueryStats has no per-counter error channel. A duplicate rendered name
// cannot be reset safely, so exclude both entries from the reset result.
fn duplicate_user_metrics(users: &BTreeMap<StatsUserKey, UserStatsEntry>) -> BTreeSet<Box<str>> {
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for key in users.keys() {
        if let Some(repeated) = seen.replace(key.snapshot_map_key()) {
            duplicates.insert(repeated);
        }
    }
    duplicates
}

struct ActiveConnectionMetadata {
    id: u64,
    inbound_tag: Option<Box<str>>,
    outbound_tag: Option<Box<str>>,
    network: &'static str,
    source: Option<SocketAddr>,
    target: Box<str>,
    account_id: Option<Box<str>>,
    account_name: Option<Box<str>>,
    matched_asn: Option<Box<str>>,
    uplink_bytes: Arc<AtomicU64>,
    downlink_bytes: Arc<AtomicU64>,
    notes: Vec<Box<str>>,
    notes_bytes: usize,
    cancel: Option<CancellationToken>,
    request_scoped_drain: bool,
}

#[derive(Default)]
struct StatsState {
    inbound: BTreeMap<Box<str>, ScopeCounterSnapshot>,
    outbound: BTreeMap<Box<str>, ScopeCounterSnapshot>,
    users: BTreeMap<StatsUserKey, UserStatsEntry>,
    active_connections: BTreeMap<u64, ActiveConnectionMetadata>,
    // A subset of active_connections. Update both under the same state lock.
    request_parents: usize,
}

#[derive(Clone, Copy, Default)]
struct StatsFeatureFlags(u8);

impl StatsFeatureFlags {
    const ENABLED: u8 = 1 << 0;
    const INBOUND: u8 = 1 << 1;
    const OUTBOUND: u8 = 1 << 2;
    const USERS: u8 = 1 << 3;
    const TRACK_ONLINE_IPS: u8 = 1 << 4;
    const CONNECTIONS: u8 = 1 << 5;
    const CONNECTION_NOTES: u8 = 1 << 6;

    const fn with(self, mask: u8, active: bool) -> Self {
        if active {
            Self(self.0 | mask)
        } else {
            Self(self.0 & !mask)
        }
    }

    const fn has(self, mask: u8) -> bool {
        (self.0 & mask) != 0
    }
}

struct StatsCollectorInner {
    flags: StatsFeatureFlags,
    inbound_include_tags: Option<Box<[Box<str>]>>,
    outbound_include_tags: Option<Box<[Box<str>]>>,
    next_conn_id: AtomicU64,
    notes_bytes_used: AtomicUsize,
    notes_dropped: AtomicU64,
    state: Mutex<StatsState>,
}

impl StatsCollectorInner {
    const fn enabled(&self) -> bool {
        self.flags.has(StatsFeatureFlags::ENABLED)
    }
    const fn inbound_enabled(&self) -> bool {
        self.flags.has(StatsFeatureFlags::INBOUND)
    }
    const fn outbound_enabled(&self) -> bool {
        self.flags.has(StatsFeatureFlags::OUTBOUND)
    }
    const fn users_enabled(&self) -> bool {
        self.flags.has(StatsFeatureFlags::USERS)
    }
    const fn track_online_ips(&self) -> bool {
        self.flags.has(StatsFeatureFlags::TRACK_ONLINE_IPS)
    }
    const fn connections_enabled(&self) -> bool {
        self.flags.has(StatsFeatureFlags::CONNECTIONS)
    }
    const fn connection_notes_enabled(&self) -> bool {
        self.flags.has(StatsFeatureFlags::CONNECTION_NOTES)
    }
}

impl ActiveConnectionBackend for StatsCollectorInner {
    fn connection_notes_enabled(&self) -> bool {
        StatsCollectorInner::connection_notes_enabled(self)
    }

    fn push_note(&self, id: u64, note: &str) -> bool {
        if !StatsCollectorInner::connection_notes_enabled(self) || note.is_empty() {
            return false;
        }
        let cost = note.len();
        let mut current = self.notes_bytes_used.load(Ordering::Acquire);
        loop {
            let Some(next) = current.checked_add(cost) else {
                self.notes_dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            };
            if next > MAX_CONNECTION_NOTES_BYTES {
                self.notes_dropped.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            match self.notes_bytes_used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let mut state = lock_recover(&self.state);
        if let Some(entry) = state.active_connections.get_mut(&id) {
            entry.notes.push(note.into());
            entry.notes_bytes += cost;
            true
        } else {
            drop(state);
            self.notes_bytes_used.fetch_sub(cost, Ordering::AcqRel);
            false
        }
    }

    fn delegate_drain_to_requests(&self, id: u64) {
        let mut state = lock_recover(&self.state);
        if let Some(entry) = state.active_connections.get_mut(&id)
            && !entry.request_scoped_drain
        {
            entry.request_scoped_drain = true;
            state.request_parents += 1;
        }
    }

    fn unregister_connection(
        &self,
        id: u64,
        tracked_in_active_table: bool,
        online_ip_lease: Option<(StatsUserKey, IpAddr)>,
    ) {
        let mut state = lock_recover(&self.state);
        let removed_bytes =
            if tracked_in_active_table && let Some(entry) = state.active_connections.remove(&id) {
                if entry.request_scoped_drain {
                    state.request_parents -= 1;
                }
                entry.notes_bytes
            } else {
                0
            };
        if let Some((user_key, ip)) = online_ip_lease
            && let Some(user_entry) = state.users.get_mut(&user_key)
            && let Some(refs) = user_entry.online_ip_refs.get_mut(&ip)
        {
            if *refs <= 1 {
                user_entry.online_ip_refs.remove(&ip);
            } else {
                *refs -= 1;
            }
        }
        drop(state);
        if removed_bytes != 0 {
            self.notes_bytes_used
                .fetch_sub(removed_bytes, Ordering::AcqRel);
        }
    }
}

/// Core-scoped runtime stats and active connection collector.
pub struct StatsCollector {
    inner: Arc<StatsCollectorInner>,
}

impl std::fmt::Debug for StatsCollector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatsCollector")
            .field("enabled", &self.inner.enabled())
            .field("inbound_enabled", &self.inner.inbound_enabled())
            .field("outbound_enabled", &self.inner.outbound_enabled())
            .field("users_enabled", &self.inner.users_enabled())
            .field("connections_enabled", &self.inner.connections_enabled())
            .field(
                "connection_notes_enabled",
                &self.inner.connection_notes_enabled(),
            )
            .finish_non_exhaustive()
    }
}

impl StatsCollector {
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            inner: Arc::new(StatsCollectorInner {
                flags: StatsFeatureFlags::default(),
                inbound_include_tags: None,
                outbound_include_tags: None,
                next_conn_id: AtomicU64::new(0),
                notes_bytes_used: AtomicUsize::new(0),
                notes_dropped: AtomicU64::new(0),
                state: Mutex::new(StatsState::default()),
            }),
        }
    }

    #[must_use]
    pub fn from_plan(plan: &NativeStatsPlan) -> Self {
        let inbound_enabled = plan.effective_inbound_enabled();
        let outbound_enabled = plan.effective_outbound_enabled();
        let users_enabled = plan.effective_users_enabled();
        let connections_enabled = plan.effective_connections_enabled();
        let connection_notes_enabled = plan.effective_connection_notes_enabled();
        Self {
            inner: Arc::new(StatsCollectorInner {
                flags: StatsFeatureFlags::default()
                    .with(StatsFeatureFlags::ENABLED, plan.enabled)
                    .with(StatsFeatureFlags::INBOUND, inbound_enabled)
                    .with(StatsFeatureFlags::OUTBOUND, outbound_enabled)
                    .with(StatsFeatureFlags::USERS, users_enabled)
                    .with(
                        StatsFeatureFlags::TRACK_ONLINE_IPS,
                        users_enabled && plan.users.track_online_ips,
                    )
                    .with(StatsFeatureFlags::CONNECTIONS, connections_enabled)
                    .with(StatsFeatureFlags::CONNECTION_NOTES, connection_notes_enabled),
                inbound_include_tags: inbound_enabled
                    .then(|| plan.inbound.include_tags.clone())
                    .flatten(),
                outbound_include_tags: outbound_enabled
                    .then(|| plan.outbound.include_tags.clone())
                    .flatten(),
                next_conn_id: AtomicU64::new(0),
                notes_bytes_used: AtomicUsize::new(0),
                notes_dropped: AtomicU64::new(0),
                state: Mutex::new(StatsState::default()),
            }),
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.inner.enabled()
    }

    #[must_use]
    pub fn inbound_enabled(&self) -> bool {
        self.inner.inbound_enabled()
    }

    #[must_use]
    pub fn outbound_enabled(&self) -> bool {
        self.inner.outbound_enabled()
    }

    #[must_use]
    pub fn users_enabled(&self) -> bool {
        self.inner.users_enabled()
    }

    #[must_use]
    pub fn track_online_ips(&self) -> bool {
        self.inner.track_online_ips()
    }

    #[must_use]
    pub fn connections_tracking_enabled(&self) -> bool {
        self.inner.connections_enabled()
    }

    #[must_use]
    pub fn connection_notes_enabled(&self) -> bool {
        self.inner.connection_notes_enabled()
    }

    /// True when inbound session open needs an RAII [`ActiveConnectionGuard`] (either
    /// active connection table tracking or disconnect-aware `trackOnlineIps`).
    #[must_use]
    pub fn needs_session_guard(&self) -> bool {
        self.inner.connections_enabled() || self.inner.track_online_ips()
    }

    fn tag_matches(filter: Option<&[Box<str>]>, tag: &str) -> bool {
        filter.is_none_or(|tags| tags.iter().any(|candidate| candidate.as_ref() == tag))
    }

    pub fn record_dispatch(
        &self,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
        user: Option<StatsUserRef<'_>>,
        source_ip: Option<IpAddr>,
    ) {
        if !self.inner.enabled() {
            return;
        }
        let record_in = self.inner.inbound_enabled()
            && inbound_tag.is_some_and(|tag| {
                Self::tag_matches(self.inner.inbound_include_tags.as_deref(), tag)
            });
        let record_out = self.inner.outbound_enabled()
            && outbound_tag.is_some_and(|tag| {
                Self::tag_matches(self.inner.outbound_include_tags.as_deref(), tag)
            });
        let record_user = self.inner.users_enabled() && user.is_some();
        if !record_in && !record_out && !record_user {
            return;
        }
        let mut state = lock_recover(&self.inner.state);
        if record_in && let Some(tag) = inbound_tag {
            if let Some(entry) = state.inbound.get_mut(tag) {
                entry.connections += 1;
            } else {
                state.inbound.insert(
                    tag.into(),
                    ScopeCounterSnapshot {
                        connections: 1,
                        uplink_bytes: 0,
                        downlink_bytes: 0,
                    },
                );
            }
        }
        if record_out && let Some(tag) = outbound_tag {
            if let Some(entry) = state.outbound.get_mut(tag) {
                entry.connections += 1;
            } else {
                state.outbound.insert(
                    tag.into(),
                    ScopeCounterSnapshot {
                        connections: 1,
                        uplink_bytes: 0,
                        downlink_bytes: 0,
                    },
                );
            }
        }
        if record_user && let Some(user) = user {
            let user_key = StatsUserKey::new(inbound_tag, &user.account_id());
            let account_name = user.account_name();
            let entry = state.users.entry(user_key).or_default();
            if entry.account_name.is_none() {
                entry.account_name = account_name;
            }
            entry.connections += 1;
            if self.inner.track_online_ips()
                && let Some(ip) = source_ip
            {
                let canon = ip.to_canonical();
                if entry.online_ip_count_distinct() < MAX_ONLINE_IPS_PER_USER {
                    entry.static_online_ips.insert(canon);
                }
            }
        }
    }

    pub fn record_bytes(
        &self,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
        account_id: Option<&str>,
        uplink_bytes: u64,
        downlink_bytes: u64,
    ) {
        if !self.inner.enabled() || (uplink_bytes == 0 && downlink_bytes == 0) {
            return;
        }
        let record_in = self.inner.inbound_enabled()
            && inbound_tag.is_some_and(|tag| {
                Self::tag_matches(self.inner.inbound_include_tags.as_deref(), tag)
            });
        let record_out = self.inner.outbound_enabled()
            && outbound_tag.is_some_and(|tag| {
                Self::tag_matches(self.inner.outbound_include_tags.as_deref(), tag)
            });
        let record_user = self.inner.users_enabled() && account_id.is_some();
        if !record_in && !record_out && !record_user {
            return;
        }
        let mut state = lock_recover(&self.inner.state);
        if record_in && let Some(tag) = inbound_tag {
            if let Some(entry) = state.inbound.get_mut(tag) {
                entry.uplink_bytes += uplink_bytes;
                entry.downlink_bytes += downlink_bytes;
            } else {
                state.inbound.insert(
                    tag.into(),
                    ScopeCounterSnapshot {
                        connections: 0,
                        uplink_bytes,
                        downlink_bytes,
                    },
                );
            }
        }
        if record_out && let Some(tag) = outbound_tag {
            if let Some(entry) = state.outbound.get_mut(tag) {
                entry.uplink_bytes += uplink_bytes;
                entry.downlink_bytes += downlink_bytes;
            } else {
                state.outbound.insert(
                    tag.into(),
                    ScopeCounterSnapshot {
                        connections: 0,
                        uplink_bytes,
                        downlink_bytes,
                    },
                );
            }
        }
        if record_user && let Some(id) = account_id {
            let user_key = StatsUserKey::new(inbound_tag, id);
            let entry = state.users.entry(user_key).or_default();
            entry.uplink_bytes += uplink_bytes;
            entry.downlink_bytes += downlink_bytes;
        }
    }

    /// Registers a live connection when `general.stats.connections` or `trackOnlineIps` is enabled.
    #[must_use]
    pub fn open_connection(&self, meta: NewConnectionMetadata) -> Option<ActiveConnectionGuard> {
        self.open_connection_with_cancel(meta, None)
    }

    /// Registers a live connection with an optional cancellation handle for forcible close (`DELETE /connections`)
    /// and/or refcounted `trackOnlineIps` lease removed automatically on disconnect.
    #[must_use]
    pub fn open_connection_with_cancel(
        &self,
        meta: NewConnectionMetadata,
        cancel: Option<CancellationToken>,
    ) -> Option<ActiveConnectionGuard> {
        let track_ip = self.inner.track_online_ips()
            && meta.account_id.is_some()
            && meta.source.is_some();
        if !self.inner.connections_enabled() && !track_ip {
            return None;
        }
        let opened_at = Instant::now();
        let uplink_bytes = Arc::new(AtomicU64::new(0));
        let downlink_bytes = Arc::new(AtomicU64::new(0));
        let mut online_ip_lease = None;
        let mut state = lock_recover(&self.inner.state);
        if track_ip
            && let (Some(acct_id), Some(src)) = (meta.account_id.as_deref(), meta.source)
        {
            let user_key = StatsUserKey::new(meta.inbound_tag.as_deref(), acct_id);
            let canon_ip = src.ip().to_canonical();
            let entry = state.users.entry(user_key.clone()).or_default();
            if entry.account_name.is_none() && meta.account_name.is_some() {
                entry.account_name.clone_from(&meta.account_name);
            }
            if entry.online_ip_refs.contains_key(&canon_ip)
                || entry.online_ip_count_distinct() < MAX_ONLINE_IPS_PER_USER
            {
                *entry.online_ip_refs.entry(canon_ip).or_insert(0) += 1;
                online_ip_lease = Some((user_key, canon_ip));
            }
        }
        let id = if self.inner.connections_enabled() {
            let id = self.inner.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
            let entry = ActiveConnectionMetadata {
                id,
                inbound_tag: meta.inbound_tag,
                outbound_tag: meta.outbound_tag,
                network: meta.network,
                source: meta
                    .source
                    .map(|addr| SocketAddr::new(addr.ip().to_canonical(), addr.port())),
                target: meta.target,
                account_id: meta.account_id,
                account_name: meta.account_name,
                matched_asn: meta.matched_asn,
                uplink_bytes: Arc::clone(&uplink_bytes),
                downlink_bytes: Arc::clone(&downlink_bytes),
                notes: Vec::new(),
                notes_bytes: 0,
                cancel,
                request_scoped_drain: false,
            };
            state.active_connections.insert(id, entry);
            id
        } else {
            let _ = online_ip_lease.as_ref()?;
            0
        };
        drop(state);
        Some(ActiveConnectionGuard::from_backend(
            Arc::clone(&self.inner) as Arc<dyn ActiveConnectionBackend>,
            id,
            self.inner.connections_enabled(),
            opened_at,
            ActiveConnectionCounters {
                uplink_bytes,
                downlink_bytes,
            },
            online_ip_lease,
        ))
    }

    /// Requests forcible closure of one tracked active connection by numeric ID.
    ///
    /// # Errors
    /// Returns [`StatsConnectionsDisabledError`] when `general.stats.connections` is disabled.
    pub fn close_connection(&self, id: u64) -> Result<bool, StatsConnectionsDisabledError> {
        if !self.inner.connections_enabled() {
            return Err(StatsConnectionsDisabledError);
        }
        let cancel = {
            let state = lock_recover(&self.inner.state);
            let Some(entry) = state.active_connections.get(&id) else {
                return Ok(false);
            };
            entry.cancel.clone()
        };
        if let Some(tok) = cancel {
            tok.cancel();
        }
        Ok(true)
    }

    /// Requests forcible closure of all tracked active connections.
    ///
    /// # Errors
    /// Returns [`StatsConnectionsDisabledError`] when `general.stats.connections` is disabled.
    pub fn close_all_connections(&self) -> Result<usize, StatsConnectionsDisabledError> {
        if !self.inner.connections_enabled() {
            return Err(StatsConnectionsDisabledError);
        }
        let tokens: Vec<CancellationToken> = {
            let state = lock_recover(&self.inner.state);
            state
                .active_connections
                .values()
                .filter_map(|entry| entry.cancel.clone())
                .collect()
        };
        let total = {
            let state = lock_recover(&self.inner.state);
            state.active_connections.len()
        };
        for tok in tokens {
            tok.cancel();
        }
        Ok(total)
    }

    #[must_use]
    pub fn active_connection_count(&self) -> usize {
        lock_recover(&self.inner.state).active_connections.len()
    }

    /// Request-managed parents keep their physical entry and kick token.
    /// Only their separately admitted work can delay graceful retirement.
    #[must_use]
    pub fn has_connection_drain_work(&self) -> bool {
        let state = lock_recover(&self.inner.state);
        state.active_connections.len() > state.request_parents
    }

    /// Cancels all tracked active connections belonging to `(inbound_tag, account_id)`.
    #[must_use]
    pub fn close_account_connections(&self, inbound_tag: &str, account_id: &str) -> usize {
        let tokens: Vec<CancellationToken> = {
            let state = lock_recover(&self.inner.state);
            state
                .active_connections
                .values()
                .filter(|entry| {
                    entry.inbound_tag.as_deref() == Some(inbound_tag)
                        && entry.account_id.as_deref() == Some(account_id)
                })
                .filter_map(|entry| entry.cancel.clone())
                .collect()
        };
        let count = tokens.len();
        for tok in tokens {
            tok.cancel();
        }
        count
    }

    #[must_use]
    pub fn snapshot(&self) -> StatsRuntimeSnapshot {
        let state = lock_recover(&self.inner.state);
        let users = state
            .users
            .iter()
            .map(|(user_key, entry)| {
                (
                    user_key.snapshot_map_key(),
                    UserCounterSnapshot {
                        inbound_tag: user_key.inbound_tag.clone(),
                        account_id: user_key.account_id.clone(),
                        account_name: entry.account_name.clone(),
                        connections: entry.connections,
                        uplink_bytes: entry.uplink_bytes,
                        downlink_bytes: entry.downlink_bytes,
                        online_ips: entry.online_ips_sorted(),
                    },
                )
            })
            .collect();
        let active_connections = state
            .active_connections
            .values()
            .map(|conn| ActiveConnectionSnapshot {
                id: conn.id,
                inbound_tag: conn.inbound_tag.clone(),
                outbound_tag: conn.outbound_tag.clone(),
                network: conn.network,
                source: conn.source,
                target: conn.target.clone(),
                account_id: conn.account_id.clone(),
                account_name: conn.account_name.clone(),
                matched_asn: conn.matched_asn.clone(),
                uplink_bytes: conn.uplink_bytes.load(Ordering::Relaxed),
                downlink_bytes: conn.downlink_bytes.load(Ordering::Relaxed),
                notes: conn.notes.clone(),
            })
            .collect();
        StatsRuntimeSnapshot {
            enabled: self.inner.enabled(),
            inbound: state.inbound.clone(),
            outbound: state.outbound.clone(),
            users,
            active_connections,
            connection_notes_bytes: self.inner.notes_bytes_used.load(Ordering::Acquire),
            connection_notes_dropped: self.inner.notes_dropped.load(Ordering::Acquire),
        }
    }

    /// Reads an Xray/V2Ray-compatible traffic stat counter and optionally resets it atomically.
    /// Callers enforcing `readOnly` MUST reject `reset == true` BEFORE invoking this method.
    #[must_use]
    pub fn grpc_get_stat(&self, name: &str, reset: bool) -> Option<i64> {
        if !self.inner.enabled() {
            return None;
        }
        let mut state = lock_recover(&self.inner.state);
        if let Some(rest) = name.strip_prefix("inbound>>>")
            && self.inner.inbound_enabled()
        {
            if let Some((tag, dir)) = split_traffic_metric_suffix(rest)
                && let Some(entry) = state.inbound.get_mut(tag)
            {
                return Some(read_and_opt_reset_scope(entry, dir, reset));
            }
            return None;
        }
        if let Some(rest) = name.strip_prefix("outbound>>>")
            && self.inner.outbound_enabled()
        {
            if let Some((tag, dir)) = split_traffic_metric_suffix(rest)
                && let Some(entry) = state.outbound.get_mut(tag)
            {
                return Some(read_and_opt_reset_scope(entry, dir, reset));
            }
            return None;
        }
        if let Some(rest) = name.strip_prefix("user>>>")
            && self.inner.users_enabled()
            && let Some((user_sel, dir)) = split_traffic_metric_suffix(rest)
        {
            // Resolve ambiguity under the same lock as the reset.
            let selector = UserSelector::resolve(&state.users, user_sel, false)?;
            let sum = state.users.iter_mut()
                .filter(|(key, _)| selector.matches(key))
                .fold(0u64, |sum, (_, entry)| {
                    sum.saturating_add(entry.read_traffic(dir, reset))
                });
            return Some(i64::try_from(sum).unwrap_or(i64::MAX));
        }
        None
    }

    /// Queries all Xray/V2Ray-compatible traffic stat counters matching `pattern` (substring;
    /// empty matches all) and optionally resets each matched counter atomically.
    #[must_use]
    pub fn grpc_query_stats(&self, pattern: &str, reset: bool) -> Vec<(String, i64)> {
        if !self.inner.enabled() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut state = lock_recover(&self.inner.state);
        if self.inner.inbound_enabled() {
            for (tag, entry) in &mut state.inbound {
                for (suffix, is_up) in [("uplink", true), ("downlink", false)] {
                    let metric = format!("inbound>>>{tag}>>>traffic>>>{suffix}");
                    if pattern.is_empty() || metric.contains(pattern) {
                        out.push((metric, read_and_opt_reset_scope(entry, is_up, reset)));
                    }
                }
            }
        }
        if self.inner.outbound_enabled() {
            for (tag, entry) in &mut state.outbound {
                for (suffix, is_up) in [("uplink", true), ("downlink", false)] {
                    let metric = format!("outbound>>>{tag}>>>traffic>>>{suffix}");
                    if pattern.is_empty() || metric.contains(pattern) {
                        out.push((metric, read_and_opt_reset_scope(entry, is_up, reset)));
                    }
                }
            }
        }
        if self.inner.users_enabled() {
            let duplicates = if reset {
                duplicate_user_metrics(&state.users)
            } else {
                BTreeSet::new()
            };
            for (key, entry) in &mut state.users {
                let user_key = key.snapshot_map_key();
                if duplicates.contains(&user_key) {
                    continue;
                }
                for (suffix, is_up) in [("uplink", true), ("downlink", false)] {
                    let metric = format!("user>>>{user_key}>>>traffic>>>{suffix}");
                    if pattern.is_empty() || metric.contains(pattern) {
                        let value = entry.read_traffic(is_up, reset);
                        out.push((metric, i64::try_from(value).unwrap_or(i64::MAX)));
                    }
                }
            }
        }
        out
    }

    #[must_use]
    pub fn grpc_get_stat_online(&self, name: &str) -> Option<i64> {
        if !self.inner.enabled() || !self.inner.users_enabled() {
            return None;
        }
        let sel = name
            .strip_prefix("user>>>")
            .and_then(|s| s.strip_suffix(">>>online"))
            .unwrap_or(name);
        let state = lock_recover(&self.inner.state);
        let mut total = 0usize;
        let mut matched = false;
        let selector = UserSelector::resolve(&state.users, sel, true)?;
        for (k, entry) in &state.users {
            if selector.matches(k) {
                matched = true;
                total = total.saturating_add(if self.inner.track_online_ips() {
                    entry.online_ip_count_distinct()
                } else {
                    usize::try_from(entry.connections).unwrap_or(usize::MAX)
                });
            }
        }
        matched.then(|| i64::try_from(total).unwrap_or(i64::MAX))
    }

    #[must_use]
    pub fn grpc_get_online_ip_list(&self, name: &str) -> Option<BTreeMap<String, i64>> {
        if !self.inner.enabled() || !self.inner.users_enabled() || !self.inner.track_online_ips() {
            return None;
        }
        let sel = name
            .strip_prefix("user>>>")
            .and_then(|s| s.strip_suffix(">>>online"))
            .unwrap_or(name);
        let state = lock_recover(&self.inner.state);
        let mut ips = BTreeMap::new();
        let mut matched = false;
        let selector = UserSelector::resolve(&state.users, sel, true)?;
        for (k, entry) in &state.users {
            if selector.matches(k) {
                matched = true;
                for ip in entry.online_ips_sorted() {
                    ips.insert(ip.to_string(), 1);
                }
            }
        }
        matched.then_some(ips)
    }

    #[must_use]
    pub fn grpc_get_all_online_users(&self) -> Vec<String> {
        if !self.inner.enabled() || !self.inner.users_enabled() {
            return Vec::new();
        }
        let state = lock_recover(&self.inner.state);
        state
            .users
            .iter()
            .filter(|(_, e)| {
                if self.inner.track_online_ips() {
                    e.online_ip_count_distinct() > 0
                } else {
                    e.connections > 0
                }
            })
            .map(|(k, _)| format!("user>>>{}>>>online", k.snapshot_map_key()))
            .collect()
    }

    #[must_use]
    pub fn grpc_get_users_stats(
        &self,
        include_traffic: bool,
        reset: bool,
    ) -> Vec<UserCounterSnapshot> {
        if !self.inner.enabled() || !self.inner.users_enabled() {
            return Vec::new();
        }
        let mut state = lock_recover(&self.inner.state);
        state
            .users
            .iter_mut()
            .map(|(user_key, entry)| {
                let (up, down) = if include_traffic {
                    let u = entry.uplink_bytes;
                    let d = entry.downlink_bytes;
                    if reset {
                        entry.uplink_bytes = 0;
                        entry.downlink_bytes = 0;
                    }
                    (u, d)
                } else {
                    (0, 0)
                };
                UserCounterSnapshot {
                    inbound_tag: user_key.inbound_tag.clone(),
                    account_id: user_key.account_id.clone(),
                    account_name: entry.account_name.clone(),
                    connections: entry.connections,
                    uplink_bytes: up,
                    downlink_bytes: down,
                    online_ips: if self.inner.track_online_ips() {
                        entry.online_ips_sorted()
                    } else {
                        Vec::new()
                    },
                }
            })
            .collect()
    }
}

impl ProtocolStatsSink for StatsCollector {
    fn is_enabled(&self) -> bool {
        Self::is_enabled(self)
    }

    fn inbound_enabled(&self) -> bool {
        Self::inbound_enabled(self)
    }

    fn outbound_enabled(&self) -> bool {
        Self::outbound_enabled(self)
    }

    fn users_enabled(&self) -> bool {
        Self::users_enabled(self)
    }

    fn track_online_ips(&self) -> bool {
        Self::track_online_ips(self)
    }

    fn connections_tracking_enabled(&self) -> bool {
        Self::connections_tracking_enabled(self)
    }

    fn connection_notes_enabled(&self) -> bool {
        Self::connection_notes_enabled(self)
    }

    fn record_dispatch(
        &self,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
        user: Option<StatsUserRef<'_>>,
        source_ip: Option<IpAddr>,
    ) {
        Self::record_dispatch(self, inbound_tag, outbound_tag, user, source_ip);
    }

    fn record_bytes(
        &self,
        inbound_tag: Option<&str>,
        outbound_tag: Option<&str>,
        account_id: Option<&str>,
        uplink_bytes: u64,
        downlink_bytes: u64,
    ) {
        Self::record_bytes(
            self,
            inbound_tag,
            outbound_tag,
            account_id,
            uplink_bytes,
            downlink_bytes,
        );
    }

    fn open_connection_with_cancel(
        &self,
        meta: NewConnectionMetadata,
        cancel: Option<CancellationToken>,
    ) -> Option<ActiveConnectionGuard> {
        if !self.connection_notes_enabled() {
            return Self::open_connection_with_cancel(self, meta, cancel);
        }
        let inbound_tag = meta.inbound_tag.clone();
        let outbound_tag = meta.outbound_tag.clone();
        let network = meta.network;
        let guard = Self::open_connection_with_cancel(self, meta, cancel);
        if let Some(ref g) = guard {
            if let Some(tag) = inbound_tag.as_deref() {
                g.note_stage("prepare", &format!("inbound={tag} network={network}"));
            } else {
                g.note_stage("prepare", &format!("network={network}"));
            }
            if let Some(out) = outbound_tag.as_deref() {
                g.note_stage("handshake", &format!("admitted outbound={out}"));
            } else {
                g.note_stage("handshake", "admitted");
            }
        }
        guard
    }

    fn close_account_connections(&self, inbound_tag: &str, account_id: &str) -> usize {
        Self::close_account_connections(self, inbound_tag, account_id)
    }
}

fn split_traffic_metric_suffix(rest: &str) -> Option<(&str, bool)> {
    if let Some(tag) = rest.strip_suffix(">>>traffic>>>uplink") {
        Some((tag, true))
    } else if let Some(tag) = rest.strip_suffix(">>>traffic>>>downlink") {
        Some((tag, false))
    } else {
        None
    }
}

fn read_and_opt_reset_scope(
    entry: &mut ScopeCounterSnapshot,
    is_uplink: bool,
    reset: bool,
) -> i64 {
    let val = if is_uplink {
        let v = entry.uplink_bytes;
        if reset {
            entry.uplink_bytes = 0;
        }
        v
    } else {
        let v = entry.downlink_bytes;
        if reset {
            entry.downlink_bytes = 0;
        }
        v
    };
    i64::try_from(val).unwrap_or(i64::MAX)
}

#[cfg(test)]
#[path = "unit_tests/inline/stats_runtime_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "unit_tests/user_traffic_counter_lookup_tests.rs"]
mod user_traffic_counter_lookup_tests;
