// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use rustls::sign::CertifiedKey;
use weneed_config_adapter::{CertKeyType, NativeLocalCaPlan};

use crate::cert_crypto::{
    SanEntry, ValidatedLocalCa, sign_local_ca_leaf_at, validate_and_load_local_ca_at,
};
use crate::live_reload::{LiveReloadRegistry, WatchedResource};
use crate::raw_tls_config::{CERTIFICATE_FILE_LIMIT, PRIVATE_KEY_FILE_LIMIT};

use super::store::{hash_tls_material_pair, read_tls_material_text};

const LOCAL_CA_MAX_CONCURRENT_SIGNINGS: usize = 4;
const LOCAL_CA_GLOBAL_MAX_CONCURRENT_SIGNINGS: usize = 16;
const LOCAL_CA_MAX_WAITERS_PER_PROVIDER: usize = 32;
const LOCAL_CA_GLOBAL_MAX_WAITERS: usize = 128;
const LOCAL_CA_WAITER_TIMEOUT: Duration = Duration::from_millis(500);
const LOCAL_CA_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub(super) const LOCAL_CA_RATE_LIMIT_MAX_PER_IP: u32 = 60;
const LOCAL_CA_MAX_RATE_IPS: usize = 4096;

static GLOBAL_LOCAL_CA_ACTIVE_SIGNINGS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_LOCAL_CA_WAITERS: AtomicUsize = AtomicUsize::new(0);

// ---------- localCa State & 4 DoS Guards ----------

struct LocalCaLruCache {
    capacity: usize,
    entries: HashMap<String, (Arc<CertifiedKey>, u64)>,
    order: VecDeque<String>,
}

impl LocalCaLruCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get_valid(&mut self, key: &str, now: u64) -> Option<Arc<CertifiedKey>> {
        let (ck, expires) = self.entries.get(key)?;
        if now + 30 >= *expires {
            self.entries.remove(key);
            self.order.retain(|k| k != key);
            return None;
        }
        let cloned = Arc::clone(ck);
        self.order.retain(|k| k != key);
        self.order.push_back(key.to_owned());
        Some(cloned)
    }

    fn insert(&mut self, key: String, ck: Arc<CertifiedKey>, expires: u64) {
        if self.entries.contains_key(&key) {
            self.order.retain(|k| k != &key);
        } else if self.entries.len() >= self.capacity
            && let Some(evicted) = self.order.pop_front()
        {
            self.entries.remove(&evicted);
        }
        self.order.push_back(key.clone());
        self.entries.insert(key, (ck, expires));
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
    }
}

struct LocalCaRateLimiter {
    window_start: u64,
    counts: HashMap<IpAddr, u32>,
}

impl LocalCaRateLimiter {
    fn new(now: u64) -> Self {
        Self {
            window_start: now,
            counts: HashMap::new(),
        }
    }

    fn allow_and_record(&mut self, peer_ip: IpAddr, now: u64) -> bool {
        if now.saturating_sub(self.window_start) >= LOCAL_CA_RATE_LIMIT_WINDOW_SECS {
            self.window_start = now;
            self.counts.clear();
        }
        let ip = peer_ip.to_canonical();
        let entry = if let Some(existing) = self.counts.get_mut(&ip) {
            existing
        } else {
            if self.counts.len() >= LOCAL_CA_MAX_RATE_IPS {
                return false;
            }
            self.counts.entry(ip).or_insert(0)
        };
        if *entry >= LOCAL_CA_RATE_LIMIT_MAX_PER_IP {
            return false;
        }
        *entry += 1;
        true
    }
}

struct CounterPermitPair<'a> {
    global: &'static AtomicUsize,
    local: &'a AtomicUsize,
}

impl<'a> CounterPermitPair<'a> {
    fn try_acquire_one(counter: &AtomicUsize, cap: usize) -> bool {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return false;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(next) => cur = next,
            }
        }
    }

    fn try_acquire(
        global: &'static AtomicUsize,
        global_cap: usize,
        local: &'a AtomicUsize,
        local_cap: usize,
    ) -> Option<Self> {
        if !Self::try_acquire_one(global, global_cap) {
            return None;
        }
        if !Self::try_acquire_one(local, local_cap) {
            global.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self { global, local })
    }
}

impl Drop for CounterPermitPair<'_> {
    fn drop(&mut self) {
        self.local.fetch_sub(1, Ordering::AcqRel);
        self.global.fetch_sub(1, Ordering::AcqRel);
    }
}

enum InflightOutcome {
    Pending,
    Completed(Option<Arc<CertifiedKey>>),
}

struct LocalCaInflight {
    ready: Mutex<InflightOutcome>,
    cv: Condvar,
}

impl LocalCaInflight {
    fn new() -> Self {
        Self {
            ready: Mutex::new(InflightOutcome::Pending),
            cv: Condvar::new(),
        }
    }

    fn publish(&self, outcome: Option<Arc<CertifiedKey>>) {
        let mut guard = self
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = InflightOutcome::Completed(outcome);
        self.cv.notify_all();
    }
}

struct InflightLeaderGuard<'a> {
    map: &'a Mutex<HashMap<String, Arc<LocalCaInflight>>>,
    cache_key: String,
    entry: Arc<LocalCaInflight>,
    outcome: Option<Arc<CertifiedKey>>,
}

impl Drop for InflightLeaderGuard<'_> {
    fn drop(&mut self) {
        self.map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.cache_key);
        self.entry.publish(self.outcome.take());
    }
}

fn is_valid_local_ca_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.contains("..") {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    !last_label.is_empty() && !last_label.bytes().all(|b| b.is_ascii_digit())
}

pub struct LocalCaProviderState {
    plan: NativeLocalCaPlan,
    ca: RwLock<Arc<ValidatedLocalCa>>,
    cache: Mutex<LocalCaLruCache>,
    rate_limiter: Mutex<LocalCaRateLimiter>,
    inflight: Mutex<HashMap<String, Arc<LocalCaInflight>>>,
    signing_slot_mu: Mutex<()>,
    signing_slot_cv: Condvar,
    active_signings: AtomicUsize,
    waiting_signers: AtomicUsize,
    sign_invocations: AtomicU64,
    ntp_clock: Arc<weneed_platform_net::NtpClock>,
}

impl LocalCaProviderState {
    pub(super) fn new(
        plan: NativeLocalCaPlan,
        ntp_clock: Arc<weneed_platform_net::NtpClock>,
    ) -> Result<Self, String> {
        let cert_pem = read_tls_material_text(&plan.ca_cert, CERTIFICATE_FILE_LIMIT)?;
        let key_pem = read_tls_material_text(&plan.ca_key, PRIVATE_KEY_FILE_LIMIT)?;
        let now = ntp_clock.now_unix_secs();
        let ca = Arc::new(validate_and_load_local_ca_at(&cert_pem, &key_pem, now)?);
        let cap = plan.max_cached_certs.max(1);
        Ok(Self {
            plan,
            ca: RwLock::new(ca),
            cache: Mutex::new(LocalCaLruCache::new(cap)),
            rate_limiter: Mutex::new(LocalCaRateLimiter::new(now)),
            inflight: Mutex::new(HashMap::new()),
            signing_slot_mu: Mutex::new(()),
            signing_slot_cv: Condvar::new(),
            active_signings: AtomicUsize::new(0),
            waiting_signers: AtomicUsize::new(0),
            sign_invocations: AtomicU64::new(0),
            ntp_clock,
        })
    }

    #[cfg(test)]
    pub(super) fn sign_invocations(&self) -> u64 {
        self.sign_invocations.load(Ordering::Relaxed)
    }

    fn acquire_signing_permit(&self) -> Option<CounterPermitPair<'_>> {
        if let Some(permit) = CounterPermitPair::try_acquire(
            &GLOBAL_LOCAL_CA_ACTIVE_SIGNINGS,
            LOCAL_CA_GLOBAL_MAX_CONCURRENT_SIGNINGS,
            &self.active_signings,
            LOCAL_CA_MAX_CONCURRENT_SIGNINGS,
        ) {
            return Some(permit);
        }
        let _waiter = CounterPermitPair::try_acquire(
            &GLOBAL_LOCAL_CA_WAITERS,
            LOCAL_CA_GLOBAL_MAX_WAITERS,
            &self.waiting_signers,
            LOCAL_CA_MAX_WAITERS_PER_PROVIDER,
        )?;
        let deadline = Instant::now() + LOCAL_CA_WAITER_TIMEOUT;
        let mut slot_guard = self
            .signing_slot_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(permit) = CounterPermitPair::try_acquire(
                &GLOBAL_LOCAL_CA_ACTIVE_SIGNINGS,
                LOCAL_CA_GLOBAL_MAX_CONCURRENT_SIGNINGS,
                &self.active_signings,
                LOCAL_CA_MAX_CONCURRENT_SIGNINGS,
            ) {
                return Some(permit);
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return None;
            }
            let (next_guard, _) = self
                .signing_slot_cv
                .wait_timeout(slot_guard, rem.min(Duration::from_millis(25)))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slot_guard = next_guard;
        }
    }

    pub(super) fn resolve_target(&self, sni: Option<&str>) -> Option<(String, String, SanEntry)> {
        let raw_sni = sni?;
        if raw_sni.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
            return None;
        }
        let host = raw_sni.strip_suffix('.').unwrap_or(raw_sni);
        if host.is_empty()
            || host.contains('[')
            || host.contains(']')
            || host.contains(':')
            || host.contains('*')
            || host.parse::<IpAddr>().is_ok()
            || !is_valid_local_ca_dns_hostname(host)
        {
            return None;
        }
        let lower = host.to_ascii_lowercase();
        if let Some(allowed) = &self.plan.allowed_domains
            && !allowed.iter().any(|pat| pat.matches(&lower))
        {
            return None;
        }
        Some((format!("dns:{lower}"), lower.clone(), SanEntry::Dns(lower)))
    }

    fn wait_for_inflight(&self, existing: &LocalCaInflight) -> Option<Arc<CertifiedKey>> {
        let _waiter = CounterPermitPair::try_acquire(
            &GLOBAL_LOCAL_CA_WAITERS,
            LOCAL_CA_GLOBAL_MAX_WAITERS,
            &self.waiting_signers,
            LOCAL_CA_MAX_WAITERS_PER_PROVIDER,
        )?;
        let deadline = Instant::now() + LOCAL_CA_WAITER_TIMEOUT;
        let mut guard = existing
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while matches!(&*guard, InflightOutcome::Pending) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return None;
            }
            let (next_guard, wait_res) = existing
                .cv
                .wait_timeout(guard, rem)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard = next_guard;
            if wait_res.timed_out() && matches!(&*guard, InflightOutcome::Pending) {
                return None;
            }
        }
        match &*guard {
            InflightOutcome::Completed(res) => res.clone(),
            InflightOutcome::Pending => None,
        }
    }

    pub(super) fn resolve(
        &self,
        sni: Option<&str>,
        peer_ip: Option<IpAddr>,
        _local_ip: Option<IpAddr>,
    ) -> Option<Arc<CertifiedKey>> {
        let (cache_key, cn, san) = self.resolve_target(sni)?;
        let now = self.ntp_clock.now_unix_secs();
        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get_valid(&cache_key, now) {
                return Some(hit);
            }
        }
        if let Some(pip) = peer_ip {
            let mut rl = self
                .rate_limiter
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !rl.allow_and_record(pip, now) {
                return None;
            }
        }

        let inflight_leader = {
            let mut map = self
                .inflight
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = map.get(&cache_key).cloned() {
                drop(map);
                return self.wait_for_inflight(&existing);
            }
            let entry = Arc::new(LocalCaInflight::new());
            map.insert(cache_key.clone(), Arc::clone(&entry));
            InflightLeaderGuard {
                map: &self.inflight,
                cache_key: cache_key.clone(),
                entry,
                outcome: None,
            }
        };

        let mut leader_guard = inflight_leader;
        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(hit) = cache.get_valid(&cache_key, now) {
                leader_guard.outcome = Some(Arc::clone(&hit));
                return Some(hit);
            }
        }

        let permit = self.acquire_signing_permit()?;
        self.sign_invocations.fetch_add(1, Ordering::Relaxed);
        let ca = self
            .ca
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let signed = sign_local_ca_leaf_at(
            &ca,
            &cn,
            self.plan.validity_secs,
            CertKeyType::P256,
            &[san],
            now,
        );
        drop(permit);
        self.signing_slot_cv.notify_one();

        let (leaf_der, leaf_key) = signed.ok()?;
        let signing_key = leaf_key.to_rustls_signing_key().ok()?;
        let mut chain = Vec::with_capacity(1 + ca.ca_certs_der.len());
        chain.push(leaf_der);
        if self.plan.include_ca_in_chain {
            chain.extend(ca.ca_certs_der.iter().cloned());
        }
        let ck = Arc::new(CertifiedKey::new(chain, signing_key));
        let expires = now.saturating_add(self.plan.validity_secs);
        {
            let mut cache = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cache.insert(cache_key, Arc::clone(&ck), expires);
        }
        leader_guard.outcome = Some(Arc::clone(&ck));
        Some(ck)
    }
}

pub(super) struct WatchedLocalCa {
    pub(super) state: Arc<LocalCaProviderState>,
    pub(super) last_hash: Mutex<[u8; 32]>,
}

impl WatchedResource for WatchedLocalCa {
    fn poll_reload(&self, registry: &LiveReloadRegistry) -> Option<bool> {
        let next_hash = hash_tls_material_pair(&self.state.plan.ca_cert, &self.state.plan.ca_key);
        let mut guard = self
            .last_hash
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == next_hash {
            return None;
        }
        *guard = next_hash;
        drop(guard);

        let Ok(cert_pem) = read_tls_material_text(&self.state.plan.ca_cert, CERTIFICATE_FILE_LIMIT)
        else {
            return Some(false);
        };
        let Ok(key_pem) = read_tls_material_text(&self.state.plan.ca_key, PRIVATE_KEY_FILE_LIMIT)
        else {
            return Some(false);
        };
        let now = self.state.ntp_clock.now_unix_secs();
        let Ok(new_ca) = validate_and_load_local_ca_at(&cert_pem, &key_pem, now) else {
            return Some(false);
        };
        *self
            .state
            .ca
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(new_ca);
        self.state
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        registry.notify_server_cert_rotated("localCa");
        Some(true)
    }
}
