// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::marker::PhantomData;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use weneed_config_adapter::{NativeDnsPlan, NativeFakeIpPlan};
use weneed_routing_core::{DomainName, IpPrefix, ResolveQuery};

use super::LookupFailure;

const MAGIC: &[u8; 8] = b"WNFIP\x01\x00\x00";
const MAX_DRAINING: usize = 4096;
const DRAINING_CAP: Duration = Duration::from_secs(30);
const MAX_DISK_BYTES: u64 = 16 * 1024 * 1024;
// At most one address per mapping can block a probe. One additional
// distinct address must be free unless the entire range was visited.
fn probe_limit(active: usize, draining: usize) -> u64 {
    u64::try_from(active.saturating_add(draining).saturating_add(1)).unwrap_or(u64::MAX)
}

fn read_bounded<R: std::io::Read>(reader: &mut R, maximum: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "input exceeds the configured byte limit",
        ));
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FakeIpReverseLookup {
    Mapped(DomainName),
    UnmappedInFakeRange,
    NotFakeIp,
}

#[derive(Clone)]
struct FakeIpEntry {
    domain: DomainName,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    lease_until: Instant,
    lease_unix_ms: u64,
    lru_tick: u64,
}

struct LeaseParams {
    wants_v4: bool,
    wants_v6: bool,
    lease_until: Instant,
    lease_unix_ms: u64,
    tick: u64,
    now: Instant,
}

struct FakeIpPoolState {
    plan: NativeFakeIpPlan,
    v4_bounds: Option<(u32, u32)>,
    v6_bounds: Option<(u128, u128)>,
    cursor_v4: u32,
    cursor_v6: u128,
    tick: u64,
    entries: HashMap<String, FakeIpEntry>,
    v4_to_domain: HashMap<u32, String>,
    v6_to_domain: HashMap<u128, String>,
    draining: HashMap<IpAddr, (DomainName, Instant)>,
    disk_path: Option<PathBuf>,
    inherited: bool,
    dirty: bool,
}

impl FakeIpPoolState {
    fn new(plan: NativeFakeIpPlan) -> Self {
        let v4_bounds = plan.ipv4_range.and_then(v4_usable_bounds);
        let v6_bounds = plan.ipv6_range.and_then(v6_usable_bounds);
        Self {
            cursor_v4: v4_bounds.map_or(0, |(start, _)| start),
            cursor_v6: v6_bounds.map_or(0, |(start, _)| start),
            plan,
            v4_bounds,
            v6_bounds,
            tick: 1,
            entries: HashMap::new(),
            v4_to_domain: HashMap::new(),
            v6_to_domain: HashMap::new(),
            draining: HashMap::new(),
            disk_path: None,
            inherited: false,
            dirty: false,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.saturating_add(1);
        self.tick
    }

    fn prune_draining(&mut self, now: Instant) {
        self.draining.retain(|_, (_, expiry)| *expiry > now);
    }

    fn v4_in_active_or_draining(&self, ip_u32: u32, now: Instant) -> bool {
        self.v4_to_domain.contains_key(&ip_u32)
            || self
                .draining
                .get(&IpAddr::V4(Ipv4Addr::from(ip_u32)))
                .is_some_and(|(_, exp)| *exp > now)
    }

    fn v6_in_active_or_draining(&self, ip_u128: u128, now: Instant) -> bool {
        self.v6_to_domain.contains_key(&ip_u128)
            || self
                .draining
                .get(&IpAddr::V6(Ipv6Addr::from(ip_u128)))
                .is_some_and(|(_, exp)| *exp > now)
    }

    fn evict_one_expired(&mut self, now: Instant, require_v4: bool, require_v6: bool) -> Option<(Option<u32>, Option<u128>)> {
        let candidate = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.lease_until <= now
                    && (!require_v4 || entry.v4.is_some())
                    && (!require_v6 || entry.v6.is_some())
            })
            .min_by_key(|(_, entry)| entry.lru_tick)
            .map(|(k, _)| k.clone())?;
        let removed = self.entries.remove(&candidate)?;
        let v4 = removed.v4.map(|ip| {
            let raw = u32::from(ip);
            self.v4_to_domain.remove(&raw);
            raw
        });
        let v6 = removed.v6.map(|ip| {
            let raw = u128::from(ip);
            self.v6_to_domain.remove(&raw);
            raw
        });
        self.dirty = true;
        Some((v4, v6))
    }

    fn alloc_v4(&mut self, now: Instant) -> Option<Ipv4Addr> {
        let (start, end) = self.v4_bounds?;
        let span = u64::from(end.saturating_sub(start)).saturating_add(1);
        let probes = span.min(probe_limit(self.v4_to_domain.len(), self.draining.len()));
        let mut cursor = if self.cursor_v4 < start || self.cursor_v4 > end {
            start
        } else {
            self.cursor_v4
        };
        for _ in 0..probes {
            if !self.v4_in_active_or_draining(cursor, now) {
                self.cursor_v4 = if cursor == end { start } else { cursor + 1 };
                return Some(Ipv4Addr::from(cursor));
            }
            cursor = if cursor == end { start } else { cursor + 1 };
        }
        self.cursor_v4 = cursor;
        if let Some((Some(recycled), _)) = self.evict_one_expired(now, true, false) {
            return Some(Ipv4Addr::from(recycled));
        }
        None
    }

    fn alloc_v6(&mut self, now: Instant) -> Option<Ipv6Addr> {
        let (start, end) = self.v6_bounds?;
        let span = end.saturating_sub(start).saturating_add(1);
        let probes = span.min(u128::from(probe_limit(self.v6_to_domain.len(), self.draining.len())));
        let mut cursor = if self.cursor_v6 < start || self.cursor_v6 > end {
            start
        } else {
            self.cursor_v6
        };
        for _ in 0..probes {
            if !self.v6_in_active_or_draining(cursor, now) {
                self.cursor_v6 = if cursor == end { start } else { cursor + 1 };
                return Some(Ipv6Addr::from(cursor));
            }
            cursor = if cursor == end { start } else { cursor + 1 };
        }
        self.cursor_v6 = cursor;
        if let Some((_, Some(recycled))) = self.evict_one_expired(now, false, true) {
            return Some(Ipv6Addr::from(recycled));
        }
        None
    }

    fn allocate_existing(
        &mut self,
        key: String,
        existing: FakeIpEntry,
        effective_ttl_secs: u32,
        params: &LeaseParams,
    ) -> Result<(Vec<IpAddr>, u32), LookupFailure> {
        let mut v4 = existing.v4;
        let mut v6 = existing.v6;
        if params.wants_v4 && v4.is_none() {
            let Some(ip) = self.alloc_v4(params.now) else {
                self.warn_exhausted();
                return Err(LookupFailure::ResponseCode(2));
            };
            v4 = Some(ip);
        }
        if params.wants_v6 && v6.is_none() {
            let Some(ip) = self.alloc_v6(params.now) else {
                self.warn_exhausted();
                return Err(LookupFailure::ResponseCode(2));
            };
            v6 = Some(ip);
        }
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.v4 = v4;
            entry.v6 = v6;
            entry.lease_until = entry.lease_until.max(params.lease_until);
            entry.lease_unix_ms = entry.lease_unix_ms.max(params.lease_unix_ms);
            entry.lru_tick = params.tick;
        } else {
            self.entries.insert(
                key.clone(),
                FakeIpEntry {
                    domain: existing.domain,
                    v4,
                    v6,
                    lease_until: existing.lease_until.max(params.lease_until),
                    lease_unix_ms: existing.lease_unix_ms.max(params.lease_unix_ms),
                    lru_tick: params.tick,
                },
            );
        }
        if let Some(ip) = v4 {
            self.v4_to_domain.insert(u32::from(ip), key.clone());
        }
        if let Some(ip) = v6 {
            self.v6_to_domain.insert(u128::from(ip), key);
        }
        self.dirty = true;
        let mut out = Vec::new();
        if params.wants_v4 && let Some(ip) = v4 {
            out.push(IpAddr::V4(ip));
        }
        if params.wants_v6 && let Some(ip) = v6 {
            out.push(IpAddr::V6(ip));
        }
        Ok((out, effective_ttl_secs))
    }

    fn allocate(
        &mut self,
        domain: &DomainName,
        query: ResolveQuery,
        effective_ttl_secs: u32,
        now: Instant,
    ) -> Result<(Vec<IpAddr>, u32), LookupFailure> {
        self.prune_draining(now);
        let wants_v4 = query.wants_ipv4() && self.v4_bounds.is_some();
        let wants_v6 = query.wants_ipv6() && self.v6_bounds.is_some();
        if !wants_v4 && !wants_v6 {
            return Err(LookupFailure::EmptyResponse);
        }

        let key = domain.as_str().to_ascii_lowercase();
        let ttl_dur = Duration::from_secs(u64::from(effective_ttl_secs));
        let new_lease = now.checked_add(ttl_dur).unwrap_or(now);
        let new_unix_ms =
            now_unix_ms().saturating_add(u64::from(effective_ttl_secs).saturating_mul(1000));
        let tick = self.next_tick();

        if let Some(existing) = self.entries.get(&key).cloned() {
            let params = LeaseParams {
                wants_v4,
                wants_v6,
                lease_until: new_lease,
                lease_unix_ms: new_unix_ms,
                tick,
                now,
            };
            return self.allocate_existing(key, existing, effective_ttl_secs, &params);
        }

        while self.entries.len() >= self.plan.max_entries.get() {
            if self.evict_one_expired(now, false, false).is_none() {
                self.warn_exhausted();
                return Err(LookupFailure::ResponseCode(2));
            }
        }

        let v4 = if wants_v4 {
            let Some(ip) = self.alloc_v4(now) else {
                self.warn_exhausted();
                return Err(LookupFailure::ResponseCode(2));
            };
            Some(ip)
        } else {
            None
        };
        let v6 = if wants_v6 {
            let Some(ip) = self.alloc_v6(now) else {
                self.warn_exhausted();
                return Err(LookupFailure::ResponseCode(2));
            };
            Some(ip)
        } else {
            None
        };

        if let Some(ip) = v4 {
            self.v4_to_domain.insert(u32::from(ip), key.clone());
        }
        if let Some(ip) = v6 {
            self.v6_to_domain.insert(u128::from(ip), key.clone());
        }
        self.entries.insert(
            key,
            FakeIpEntry {
                domain: domain.clone(),
                v4,
                v6,
                lease_until: new_lease,
                lease_unix_ms: new_unix_ms,
                lru_tick: tick,
            },
        );
        self.dirty = true;

        let mut out = Vec::new();
        if let Some(ip) = v4 {
            out.push(IpAddr::V4(ip));
        }
        if let Some(ip) = v6 {
            out.push(IpAddr::V6(ip));
        }
        Ok((out, effective_ttl_secs))
    }

    fn warn_exhausted(&self) {
        eprintln!(
            "warning: fakeIp pool \"{}\" exhausted ({} active leased entries, maxEntries={}); returning SERVFAIL",
            self.plan.tag,
            self.entries.len(),
            self.plan.max_entries.get()
        );
    }

    fn lookup_ip(&mut self, ip: IpAddr, now: Instant) -> FakeIpReverseLookup {
        self.prune_draining(now);
        let ip = ip.to_canonical();
        let key = match ip {
            IpAddr::V4(v4) => self.v4_to_domain.get(&u32::from(v4)).cloned(),
            IpAddr::V6(v6) => self.v6_to_domain.get(&u128::from(v6)).cloned(),
        };
        if let Some(key) = key {
            let tick = self.next_tick();
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.lru_tick = tick;
                return FakeIpReverseLookup::Mapped(entry.domain.clone());
            }
        }
        if let Some((domain, expiry)) = self.draining.get(&ip)
            && *expiry > now
        {
            return FakeIpReverseLookup::Mapped(domain.clone());
        }
        if self.plan.contains_ip(ip) {
            FakeIpReverseLookup::UnmappedInFakeRange
        } else {
            FakeIpReverseLookup::NotFakeIp
        }
    }

    fn inherit_from(&mut self, prev: &FakeIpPoolState, now: Instant) {
        self.inherited = true;
        // The allocators validate inherited cursors against the new bounds.
        self.cursor_v4 = prev.cursor_v4;
        self.cursor_v6 = prev.cursor_v6;
        let max_entries = self.plan.max_entries.get();
        let mut active: Vec<&FakeIpEntry> = prev.entries.values().collect();
        active.sort_by_key(|entry| std::cmp::Reverse(entry.lru_tick));
        for entry in active {
            if entry.lease_until <= now {
                continue;
            }
            let fits_v4 = entry
                .v4
                .filter(|v4| self.v4_bounds.is_some_and(|(s, e)| (s..=e).contains(&u32::from(*v4))));
            let fits_v6 = entry
                .v6
                .filter(|v6| self.v6_bounds.is_some_and(|(s, e)| (s..=e).contains(&u128::from(*v6))));
            let key = entry.domain.as_str().to_ascii_lowercase();
            if self.entries.len() < max_entries && (fits_v4.is_some() || fits_v6.is_some()) {
                let tick = self.next_tick();
                if let Some(v4) = fits_v4 {
                    self.v4_to_domain.insert(u32::from(v4), key.clone());
                }
                if let Some(v6) = fits_v6 {
                    self.v6_to_domain.insert(u128::from(v6), key.clone());
                }
                self.entries.insert(
                    key,
                    FakeIpEntry {
                        domain: entry.domain.clone(),
                        v4: fits_v4,
                        v6: fits_v6,
                        lease_until: entry.lease_until,
                        lease_unix_ms: entry.lease_unix_ms,
                        lru_tick: tick,
                    },
                );
                let drain_exp = entry.lease_until.min(now + DRAINING_CAP);
                if let Some(v4) = entry.v4 && fits_v4.is_none() && self.draining.len() < MAX_DRAINING {
                    self.draining.insert(IpAddr::V4(v4), (entry.domain.clone(), drain_exp));
                }
                if let Some(v6) = entry.v6 && fits_v6.is_none() && self.draining.len() < MAX_DRAINING {
                    self.draining.insert(IpAddr::V6(v6), (entry.domain.clone(), drain_exp));
                }
            } else {
                let drain_exp = entry.lease_until.min(now + DRAINING_CAP);
                if let Some(v4) = entry.v4 && self.draining.len() < MAX_DRAINING {
                    self.draining.insert(IpAddr::V4(v4), (entry.domain.clone(), drain_exp));
                }
                if let Some(v6) = entry.v6 && self.draining.len() < MAX_DRAINING {
                    self.draining.insert(IpAddr::V6(v6), (entry.domain.clone(), drain_exp));
                }
            }
        }
        for (ip, (domain, exp)) in &prev.draining {
            if *exp > now && self.draining.len() < MAX_DRAINING {
                self.draining.entry(*ip).or_insert_with(|| (domain.clone(), (*exp).min(now + DRAINING_CAP)));
            }
        }
        self.dirty = true;
    }

    fn load_disk(&mut self, path: &Path, now: Instant) {
        self.disk_path = Some(path.to_path_buf());
        if self.inherited {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_DISK_BYTES {
            return;
        }
        let Ok(mut file) = File::open(path) else {
            return;
        };
        let Ok(bytes) = read_bounded(&mut file, MAX_DISK_BYTES) else {
            return;
        };
        let Some(loaded) = decode_disk_pool(&bytes, &self.plan, now) else {
            let _ = fs::remove_file(path);
            return;
        };
        let max_entries = self.plan.max_entries.get();
        if let Some((s, e)) = self.v4_bounds && (s..=e).contains(&loaded.cursor_v4) {
            self.cursor_v4 = loaded.cursor_v4;
        }
        if let Some((s, e)) = self.v6_bounds && (s..=e).contains(&loaded.cursor_v6) {
            self.cursor_v6 = loaded.cursor_v6;
        }
        for mut entry in loaded.entries {
            if self.entries.len() >= max_entries {
                break;
            }
            let fits_v4 = entry
                .v4
                .filter(|v4| self.v4_bounds.is_some_and(|(s, e)| (s..=e).contains(&u32::from(*v4))));
            let fits_v6 = entry
                .v6
                .filter(|v6| self.v6_bounds.is_some_and(|(s, e)| (s..=e).contains(&u128::from(*v6))));
            if fits_v4.is_none() && fits_v6.is_none() {
                continue;
            }
            entry.v4 = fits_v4;
            entry.v6 = fits_v6;
            entry.lru_tick = self.next_tick();
            let key = entry.domain.as_str().to_ascii_lowercase();
            if let Some(v4) = fits_v4 {
                self.v4_to_domain.insert(u32::from(v4), key.clone());
            }
            if let Some(v6) = fits_v6 {
                self.v6_to_domain.insert(u128::from(v6), key.clone());
            }
            self.entries.insert(key, entry);
        }
    }

    fn flush_disk(&mut self) {
        if !self.dirty {
            return;
        }
        let Some(path) = self.disk_path.clone() else {
            return;
        };
        let encoded = encode_disk_pool(self);
        if write_atomic(&path, &encoded).is_ok() {
            self.dirty = false;
        }
    }
}

struct FakeIpPool {
    plan: NativeFakeIpPlan,
    state: Mutex<FakeIpPoolState>,
}

impl FakeIpPool {
    fn new(plan: NativeFakeIpPlan) -> Self {
        Self {
            state: Mutex::new(FakeIpPoolState::new(plan.clone())),
            plan,
        }
    }
}

pub struct FakeIpRegistry {
    pools: Box<[(usize, FakeIpPool)]>,
    reverse_mapping: Mutex<Option<Arc<super::reverse_mapping::ReverseMappingRegistry>>>,
}

impl FakeIpRegistry {
    #[must_use]
    pub fn from_plan(plan: &NativeDnsPlan) -> Option<Arc<Self>> {
        let pools: Vec<_> = plan
            .fake_ip_resolvers()
            .map(|(index, fake)| (index, FakeIpPool::new(fake.clone())))
            .collect();
        let reverse_enabled = plan.reverse_mapping_enabled();
        if pools.is_empty() && !reverse_enabled {
            return None;
        }
        let reverse_mapping = reverse_enabled
            .then(|| Arc::new(super::reverse_mapping::ReverseMappingRegistry::new()));
        Some(Arc::new(Self {
            pools: pools.into_boxed_slice(),
            reverse_mapping: Mutex::new(reverse_mapping),
        }))
    }

    #[must_use]
    pub fn reverse_mapping(
        &self,
    ) -> Option<Arc<super::reverse_mapping::ReverseMappingRegistry>> {
        self.reverse_mapping
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn contains_fake_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.pools.iter().any(|(_, pool)| pool.plan.contains_ip(ip))
    }

    /// Allocates or refreshes `FakeIP` addresses for `domain` in the pool
    /// identified by `resolver_index`.
    ///
    /// # Errors
    /// Returns [`LookupFailure::UnknownResolver`] if `resolver_index` has no
    /// `FakeIP` pool, [`LookupFailure::EmptyResponse`] if no requested address
    /// family is configured, or [`LookupFailure::ResponseCode`] (`SERVFAIL`)
    /// when the pool is exhausted.
    pub fn allocate(
        &self,
        resolver_index: usize,
        domain: &DomainName,
        query: ResolveQuery,
        effective_ttl_secs: u32,
        now: Instant,
    ) -> Result<(Vec<IpAddr>, u32), LookupFailure> {
        let Some((_, pool)) = self.pools.iter().find(|(idx, _)| *idx == resolver_index) else {
            return Err(LookupFailure::UnknownResolver);
        };
        let mut guard = pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let res = guard.allocate(domain, query, effective_ttl_secs, now);
        if res.is_ok() {
            guard.flush_disk();
        }
        res
    }

    pub fn lookup_ip(&self, ip: IpAddr, now: Instant) -> FakeIpReverseLookup {
        let ip = ip.to_canonical();
        let mut in_range = false;
        for (_, pool) in &self.pools {
            let mut guard = pool
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.lookup_ip(ip, now) {
                FakeIpReverseLookup::Mapped(domain) => return FakeIpReverseLookup::Mapped(domain),
                FakeIpReverseLookup::UnmappedInFakeRange => in_range = true,
                FakeIpReverseLookup::NotFakeIp => {}
            }
        }
        if in_range {
            FakeIpReverseLookup::UnmappedInFakeRange
        } else {
            FakeIpReverseLookup::NotFakeIp
        }
    }

    /// Inherits leases from the registry handed over by the reload transaction that is
    /// in progress on the *current thread* (see [`enter_handoff`]), if any.
    pub fn inherit_from_handoff(&self) {
        if let Some(prev) = current_handoff() {
            self.inherit_from_registry(&prev);
        }
    }

    /// Inherits the live leases (and reverse-mapping registry) of `prev`, the
    /// registry of the generation being replaced, matching pools by resolver tag.
    pub fn inherit_from_registry(&self, prev: &Self) {
        if std::ptr::eq(self, prev) {
            // Locking the same pool state twice below would self-deadlock.
            return;
        }
        if let Some(prev_rm) = prev.reverse_mapping() {
            let mut my_rm = self
                .reverse_mapping
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if my_rm.is_some() {
                *my_rm = Some(prev_rm);
            }
        }
        let now = Instant::now();
        for (_, pool) in &self.pools {
            if let Some((_, old_pool)) = prev
                .pools
                .iter()
                .find(|(_, candidate)| candidate.plan.tag == pool.plan.tag)
            {
                let old_guard = old_pool
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut new_guard = pool
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                new_guard.inherit_from(&old_guard, now);
            }
        }
    }

    pub fn attach_disk_store(&self, state_dir: &Path) {
        let dir = state_dir.join("fakeip");
        let _ = fs::create_dir_all(&dir);
        let now = Instant::now();
        for (_, pool) in &self.pools {
            let path = dir.join(pool_file_name(&pool.plan.tag));
            let mut guard = pool
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.load_disk(&path, now);
            guard.flush_disk();
        }
    }

    pub fn flush_to_disk(&self) {
        for (_, pool) in &self.pools {
            let mut guard = pool
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.flush_disk();
        }
    }
}

thread_local! {
    /// `FakeIP` registries handed over by the `CoreReloadHost::reload_with` frames that
    /// are in progress on this thread (innermost last). Like the `StateStore`, API,
    /// system-proxy, reverse-pool and Linux netns handoffs, this is strictly scoped to
    /// one reload transaction on one thread: concurrent reloads of independent
    /// `CoreReloadHost`/FFI instances can never observe or overwrite each other's
    /// registry. `None` frames deliberately mask an outer frame so that a nested
    /// reload of a host without `FakeIP` never inherits a foreign lease table.
    static HANDOFF_STACK: RefCell<Vec<Option<Arc<FakeIpRegistry>>>> =
        const { RefCell::new(Vec::new()) };
}

fn current_handoff() -> Option<Arc<FakeIpRegistry>> {
    HANDOFF_STACK
        .try_with(|stack| stack.borrow().last().cloned().flatten())
        .ok()
        .flatten()
}

/// RAII frame of [`enter_handoff`]. Dropping it restores the stack to the depth it
/// had before the frame was pushed (also discarding any leaked inner frame). It is
/// `!Send` because it manipulates the current thread's stack.
#[must_use = "the FakeIP handoff is only visible while the guard is alive"]
pub struct FakeIpHandoffGuard {
    depth_before: usize,
    _thread_bound: PhantomData<*const ()>,
}

impl Drop for FakeIpHandoffGuard {
    fn drop(&mut self) {
        let _ = HANDOFF_STACK.try_with(|stack| stack.borrow_mut().truncate(self.depth_before));
    }
}

/// Publishes `registry` (the active generation's `FakeIP` registry, if any) to `FakeIP`
/// registries constructed on this thread while the returned guard is alive.
pub fn enter_handoff(registry: Option<Arc<FakeIpRegistry>>) -> FakeIpHandoffGuard {
    let depth_before = HANDOFF_STACK.with(|stack| {
        let mut stack = stack.borrow_mut();
        let depth = stack.len();
        stack.push(registry);
        depth
    });
    FakeIpHandoffGuard {
        depth_before,
        _thread_bound: PhantomData,
    }
}

fn v4_usable_bounds(prefix: IpPrefix) -> Option<(u32, u32)> {
    let IpAddr::V4(net) = prefix.network() else {
        return None;
    };
    let net_u32 = u32::from(net);
    let host_mask = u32::MAX
        .checked_shr(u32::from(prefix.prefix_len()))
        .unwrap_or(0);
    let end_u32 = net_u32 | host_mask;
    Some((net_u32.saturating_add(2), end_u32.saturating_sub(1)))
}

fn v6_usable_bounds(prefix: IpPrefix) -> Option<(u128, u128)> {
    let IpAddr::V6(net) = prefix.network() else {
        return None;
    };
    let net_u128 = u128::from(net);
    let host_mask = u128::MAX
        .checked_shr(u32::from(prefix.prefix_len()))
        .unwrap_or(0);
    let end_u128 = net_u128 | host_mask;
    Some((net_u128.saturating_add(2), end_u128))
}

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

fn pool_file_name(tag: &str) -> String {
    let sum = digest(&SHA256, tag.as_bytes());
    let mut name = String::from("pool-");
    for byte in sum.as_ref().iter().take(16) {
        let _ = write!(&mut name, "{byte:02x}");
    }
    name.push_str(".bin");
    name
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(std::io::Error::other("missing parent dir"));
    };
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        "{}.tmp.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("fakeip"),
        std::process::id()
    ));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

fn encode_disk_pool(state: &FakeIpPoolState) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + state.entries.len() * 64);
    out.extend_from_slice(MAGIC);
    if let Some(p) = state.plan.ipv4_range
        && let IpAddr::V4(v4) = p.network()
    {
        out.push(1);
        out.extend_from_slice(&v4.octets());
        out.push(p.prefix_len());
    } else {
        out.push(0);
        out.extend_from_slice(&[0; 5]);
    }
    if let Some(p) = state.plan.ipv6_range
        && let IpAddr::V6(v6) = p.network()
    {
        out.push(1);
        out.extend_from_slice(&v6.octets());
        out.push(p.prefix_len());
    } else {
        out.push(0);
        out.extend_from_slice(&[0; 17]);
    }
    out.extend_from_slice(&state.cursor_v4.to_be_bytes());
    out.extend_from_slice(&state.cursor_v6.to_be_bytes());
    let now = Instant::now();
    let active: Vec<&FakeIpEntry> = state
        .entries
        .values()
        .filter(|e| e.lease_until > now)
        .collect();
    out.extend_from_slice(&(u32::try_from(active.len()).unwrap_or(u32::MAX)).to_be_bytes());
    for entry in active {
        let name = entry.domain.as_str().as_bytes();
        let Ok(name_len) = u16::try_from(name.len()) else {
            continue;
        };
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name);
        match entry.v4 {
            Some(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            None => out.push(0),
        }
        match entry.v6 {
            Some(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            None => out.push(0),
        }
        out.extend_from_slice(&entry.lease_unix_ms.to_be_bytes());
    }
    out
}

struct DecodedDiskPool {
    cursor_v4: u32,
    cursor_v6: u128,
    entries: Vec<FakeIpEntry>,
}

fn take_bytes<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = data.split_at_checked(n)?;
    *data = rest;
    Some(head)
}

fn take_array<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = data.split_first_chunk::<N>()?;
    *data = rest;
    Some(*head)
}

fn decode_disk_pool(
    mut data: &[u8],
    plan: &NativeFakeIpPlan,
    now: Instant,
) -> Option<DecodedDiskPool> {
    if take_array::<8>(&mut data)? != *MAGIC {
        return None;
    }
    let [v4_present, b0, b1, b2, b3, v4_prefix] = take_array::<6>(&mut data)?;
    let persisted_v4 = match v4_present {
        1 => Some(IpPrefix::new(IpAddr::V4(Ipv4Addr::new(b0, b1, b2, b3)), v4_prefix).ok()?),
        0 => None,
        _ => return None,
    };
    let [v6_present] = take_array::<1>(&mut data)?;
    let v6_octets = take_array::<16>(&mut data)?;
    let [v6_prefix] = take_array::<1>(&mut data)?;
    let persisted_v6 = match v6_present {
        1 => Some(IpPrefix::new(IpAddr::V6(Ipv6Addr::from(v6_octets)), v6_prefix).ok()?),
        0 => None,
        _ => return None,
    };
    if persisted_v4 != plan.ipv4_range || persisted_v6 != plan.ipv6_range {
        return None;
    }
    let cursor_v4 = u32::from_be_bytes(take_array::<4>(&mut data)?);
    let cursor_v6 = u128::from_be_bytes(take_array::<16>(&mut data)?);
    let count = usize::try_from(u32::from_be_bytes(take_array::<4>(&mut data)?)).ok()?;
    if count > plan.max_entries.get().saturating_mul(2).max(4096) {
        return None;
    }
    let cur_unix_ms = now_unix_ms();
    let mut entries = Vec::with_capacity(count.min(plan.max_entries.get()));
    for _ in 0..count {
        let name_len = usize::from(u16::from_be_bytes(take_array::<2>(&mut data)?));
        let name_bytes = take_bytes(&mut data, name_len)?;
        let name_str = std::str::from_utf8(name_bytes).ok()?;
        let domain = DomainName::new(name_str.to_owned()).ok()?;
        let [has_v4] = take_array::<1>(&mut data)?;
        let v4 = match has_v4 {
            0 => None,
            1 => Some(Ipv4Addr::from(take_array::<4>(&mut data)?)),
            _ => return None,
        };
        let [has_v6] = take_array::<1>(&mut data)?;
        let v6 = match has_v6 {
            0 => None,
            1 => Some(Ipv6Addr::from(take_array::<16>(&mut data)?)),
            _ => return None,
        };
        let lease_unix_ms = u64::from_be_bytes(take_array::<8>(&mut data)?);
        if lease_unix_ms <= cur_unix_ms {
            continue;
        }
        let remaining_ms = (lease_unix_ms - cur_unix_ms).min(7 * 86_400 * 1000);
        let lease_until = now + Duration::from_millis(remaining_ms);
        entries.push(FakeIpEntry {
            domain,
            v4,
            v6,
            lease_until,
            lease_unix_ms,
            lru_tick: 0,
        });
    }
    Some(DecodedDiskPool {
        cursor_v4,
        cursor_v6,
        entries,
    })
}

#[cfg(test)]
mod bounded_read_tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn bounded_reader_accepts_the_exact_limit() {
        let mut input = Cursor::new(vec![7_u8; 32]);
        let bytes = read_bounded(&mut input, 32).expect("exact-limit input must be accepted");
        assert_eq!(bytes, vec![7_u8; 32]);
    }

    #[test]
    fn bounded_reader_rejects_content_past_the_limit() {
        let mut input = Cursor::new(vec![7_u8; 33]);
        let error = read_bounded(&mut input, 32).expect_err("oversized input must be rejected");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}

#[cfg(test)]
#[path = "../unit_tests/allocation_ring_tests.rs"]
mod allocation_ring_tests;
