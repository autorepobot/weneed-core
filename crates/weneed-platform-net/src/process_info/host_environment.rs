// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Each configured route environment owns its native samples. Host attributes
//! keep their process-level override semantics across reloads.
#[cfg(test)]
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, Instant};
use weneed_routing_core::{
    HostNetworkEnvProvider, HostNetworkRead, HostNetworkSnapshot, HostNetworkType, SharedRouteEnv,
};

mod platform;
mod refresh;
#[cfg(test)]
mod tests;

use platform::{Observation, Quality};

const HOST_ENV_CACHE_TTL: Duration = Duration::from_secs(1);

/// Host-pushed network attributes overlay for platforms where host shells
/// (Android `ConnectivityManager`/`WifiManager`, iOS/macOS `NEPathMonitor`, Windows/Linux
/// host applications) push authoritative Wi-Fi SSID/BSSID and metered/constrained
/// status into Core.
///
/// Any `Some(...)` field overlays the native OS probe result immediately (bypassing
/// `HOST_ENV_CACHE_TTL`); `None` falls back to native OS probing (or `UNKNOWN`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HostNetworkAttributesOverride {
    pub network_type: Option<HostNetworkType>,
    pub wifi_ssid: Option<Box<str>>,
    pub wifi_bssid: Option<Box<str>>,
    pub network_is_expensive: Option<bool>,
    pub network_is_constrained: Option<bool>,
}

static HOST_ATTRS_OVERRIDE: RwLock<(u64, Option<Arc<HostNetworkAttributesOverride>>)> =
    RwLock::new((0, None));
static HOST_ATTRS_GENERATION: AtomicU64 = AtomicU64::new(0);

fn normalize_non_empty_box_str(value: Option<Box<str>>) -> Option<Box<str>> {
    value.filter(|s| !s.is_empty())
}

/// Installs or replaces the process-wide host network attributes override.
///
/// Takes effect on the very next `HostNetworkEnvProvider::snapshot()` call without
/// waiting for `HOST_ENV_CACHE_TTL`.
pub fn set_host_network_attributes_override(mut attrs: HostNetworkAttributesOverride) {
    attrs.wifi_ssid = normalize_non_empty_box_str(attrs.wifi_ssid);
    attrs.wifi_bssid = normalize_non_empty_box_str(attrs.wifi_bssid);
    let mut guard = HOST_ATTRS_OVERRIDE
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let next_gen = guard.0.wrapping_add(1);
    *guard = (next_gen, Some(Arc::new(attrs)));
    HOST_ATTRS_GENERATION.store(next_gen, Ordering::Release);
}

/// Clears the process-wide host network attributes override so Core falls back
/// immediately to native OS probing (or `UNKNOWN` where unsupported).
pub fn clear_host_network_attributes_override() {
    let mut guard = HOST_ATTRS_OVERRIDE
        .write()
        .unwrap_or_else(PoisonError::into_inner);
    let next_gen = guard.0.wrapping_add(1);
    *guard = (next_gen, None);
    HOST_ATTRS_GENERATION.store(next_gen, Ordering::Release);
}

fn read_host_network_attributes_override_with_gen()
-> (u64, Option<Arc<HostNetworkAttributesOverride>>) {
    let guard = HOST_ATTRS_OVERRIDE
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    (guard.0, guard.1.clone())
}

/// Returns the currently installed host network attributes override, if any.
#[must_use]
pub fn current_host_network_attributes_override() -> Option<Arc<HostNetworkAttributesOverride>> {
    read_host_network_attributes_override_with_gen().1
}

fn apply_host_attributes_override(
    mut snap: HostNetworkSnapshot,
    override_attrs: Option<&HostNetworkAttributesOverride>,
) -> HostNetworkSnapshot {
    let Some(ov) = override_attrs else {
        return snap;
    };
    if let Some(network_type) = ov.network_type {
        snap.network_type = Some(network_type);
    }
    if let Some(ref ssid) = ov.wifi_ssid {
        snap.wifi_ssid = Some(ssid.clone());
    }
    if let Some(ref bssid) = ov.wifi_bssid {
        snap.wifi_bssid = Some(bssid.clone());
    }
    if let Some(expensive) = ov.network_is_expensive {
        snap.network_is_expensive = Some(expensive);
    }
    if let Some(constrained) = ov.network_is_constrained {
        snap.network_is_constrained = Some(constrained);
    }
    snap
}

#[cfg(test)]
static TEST_HOST_ENV_OVERRIDE: Mutex<Option<HostNetworkSnapshot>> = Mutex::new(None);

#[derive(Debug, Default)]
struct CachedHostEnv {
    native: Option<(Instant, HostNetworkSnapshot)>,
    merged: Option<(u64, Arc<HostNetworkSnapshot>)>,
    refresh: Option<Arc<refresh::Flight>>,
    quality: Option<Quality>,
}

impl CachedHostEnv {
    fn valid(&self, now: Instant) -> bool {
        self.native
            .as_ref()
            .is_some_and(|(time, _)| now.saturating_duration_since(*time) < HOST_ENV_CACHE_TTL)
    }

    fn current(&self) -> Option<Arc<HostNetworkSnapshot>> {
        self.merged.as_ref().and_then(|(version, view)| {
            (*version == HOST_ATTRS_GENERATION.load(Ordering::Acquire)).then(|| Arc::clone(view))
        })
    }

    // Called under the cache write lock. Host setters never take this lock.
    fn merge(&mut self) -> Option<Arc<HostNetworkSnapshot>> {
        if let Some(view) = self.current() {
            return Some(view);
        }
        let (_, native) = self.native.as_ref()?;
        let (version, attrs) = read_host_network_attributes_override_with_gen();
        let view = Arc::new(apply_host_attributes_override(
            native.clone(),
            attrs.as_deref(),
        ));
        self.merged = Some((version, Arc::clone(&view)));
        Some(view)
    }

    fn publish(
        &mut self,
        flight: &refresh::Flight,
        observation: Observation,
    ) -> (Arc<HostNetworkSnapshot>, bool) {
        let current = self
            .refresh
            .as_deref()
            .is_some_and(|active| std::ptr::eq(active, flight));
        if current {
            self.refresh = None;
        }
        if self
            .native
            .as_ref()
            .is_some_and(|(time, _)| *time >= flight.start)
            && let Some(snapshot) = self.merge()
        {
            // A late sample must not move the cache timestamp backwards.
            return (snapshot, false);
        }
        // The process-wide override can change independently during collection.
        let (version, attrs) = read_host_network_attributes_override_with_gen();
        let view = Arc::new(apply_host_attributes_override(
            observation.snapshot.clone(),
            attrs.as_deref(),
        ));
        if !current {
            return (view, false);
        }
        self.native = Some((flight.start, observation.snapshot));
        self.merged = Some((version, Arc::clone(&view)));
        let changed = self.quality.replace(observation.quality) != Some(observation.quality);
        (view, changed)
    }
}

#[derive(Debug, Default)]
pub struct RuntimeHostNetworkEnvProvider {
    cache: Arc<RwLock<CachedHostEnv>>,
}

enum Access {
    Hit(Arc<HostNetworkSnapshot>),
    Refresh {
        flight: Arc<refresh::Flight>,
        initiate: bool,
    },
}

impl RuntimeHostNetworkEnvProvider {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    fn access(&self, clock: impl Fn() -> Instant) -> Access {
        if let Some(view) = CacheHint::get(&self.cache, &clock) {
            return Access::Hit(view);
        }
        {
            let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
            if let Some((sampled, _)) = &cache.native
                && clock().saturating_duration_since(*sampled) < HOST_ENV_CACHE_TTL
                && let Some((generation, snapshot)) = &cache.merged
                && *generation == HOST_ATTRS_GENERATION.load(Ordering::Acquire)
            {
                CacheHint::save(&self.cache, *sampled, *generation, snapshot);
                return Access::Hit(Arc::clone(snapshot));
            }
        }
        self.refresh_or_join(clock)
    }

    #[cold]
    fn refresh_or_join(&self, clock: impl Fn() -> Instant) -> Access {
        let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        let now = clock();
        if cache.valid(now)
            && let Some(view) = cache.merge()
        {
            return Access::Hit(view);
        }
        if let Some(active) = &cache.refresh {
            return Access::Refresh {
                flight: Arc::clone(active),
                initiate: false,
            };
        }
        let flight = Arc::new(refresh::Flight::new(now));
        cache.refresh = Some(Arc::clone(&flight));
        Access::Refresh {
            flight,
            initiate: true,
        }
    }

    fn read_sync(
        &self,
        clock: impl Fn() -> Instant,
        collect: impl FnOnce() -> Observation,
    ) -> Arc<HostNetworkSnapshot> {
        match self.access(clock) {
            Access::Hit(view) => view,
            Access::Refresh { flight, .. } => {
                // A synchronous reader can claim a queued job, including when
                // the runtime's blocking pool is itself waiting on this input.
                refresh::Job::new(self, &flight).run(collect);
                flight.wait()
            }
        }
    }

    fn read_async(
        &self,
        clock: impl Fn() -> Instant,
        collect: impl FnOnce() -> Observation + Send + 'static,
    ) -> HostNetworkRead {
        match self.access(clock) {
            Access::Hit(view) => HostNetworkRead::Ready(view),
            Access::Refresh { flight, initiate } => {
                if initiate {
                    let job = refresh::Job::new(self, &flight);
                    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                        // The job owns only this observation, never an instance,
                        // request, deadline or cancellation token. Its drop
                        // guard completes even jobs discarded at runtime exit.
                        drop(runtime.spawn_blocking(move || job.run(collect)));
                    } else {
                        job.run(collect);
                        return HostNetworkRead::Ready(flight.wait());
                    }
                }
                HostNetworkRead::Pending(Box::pin(flight.receive()))
            }
        }
    }

    #[cfg(test)]
    fn shared_with(
        &self,
        clock: impl Fn() -> Instant,
        collect: impl FnOnce() -> HostNetworkSnapshot,
    ) -> Arc<HostNetworkSnapshot> {
        self.read_sync(clock, || Observation::complete(collect()))
    }

    #[cfg(test)]
    fn snapshot_with(
        &self,
        clock: impl Fn() -> Instant,
        collect: impl FnOnce() -> HostNetworkSnapshot,
    ) -> HostNetworkSnapshot {
        self.shared_with(clock, collect).as_ref().clone()
    }
}

impl HostNetworkEnvProvider for RuntimeHostNetworkEnvProvider {
    fn snapshot(&self) -> HostNetworkSnapshot {
        self.shared_snapshot().as_ref().clone()
    }

    fn shared_snapshot(&self) -> Arc<HostNetworkSnapshot> {
        #[cfg(test)]
        if let Some(fake) = test_snapshot() {
            return fake;
        }
        self.read_sync(Instant::now, platform::collect)
    }

    fn begin_read(&self) -> HostNetworkRead {
        #[cfg(test)]
        if let Some(fake) = test_snapshot() {
            return HostNetworkRead::Ready(fake);
        }
        self.read_async(Instant::now, platform::collect)
    }
}

#[cfg(test)]
fn test_snapshot() -> Option<Arc<HostNetworkSnapshot>> {
    TEST_HOST_ENV_OVERRIDE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|view| Arc::new(view.clone()))
}

pub fn ensure_shared_route_env_wired(
    env: &Arc<SharedRouteEnv>,
    ntp_clock: Option<&Arc<crate::ntp_clock::NtpClock>>,
) {
    env.ensure_host_env_provider(|| Arc::new(RuntimeHostNetworkEnvProvider::new()));
    if let Some(clock) = ntp_clock {
        let clock = Arc::clone(clock);
        env.install_unix_ms_clock(move || clock.now_unix_ms());
    }
}

// Each thread can remember one published sample without retaining the
// owner, its native data or the sample's strings. The weak owner keeps its
// allocation identity unique even if the instance has already retired.
struct CacheHint {
    owner: std::sync::Weak<RwLock<CachedHostEnv>>,
    snapshot: std::sync::Weak<HostNetworkSnapshot>,
    sampled: Instant,
    generation: u64,
}

std::thread_local! {
    static LAST_VIEW: std::cell::RefCell<Option<CacheHint>> = const { std::cell::RefCell::new(None) };
}

impl CacheHint {
    fn get(
        owner: &Arc<RwLock<CachedHostEnv>>,
        clock: &impl Fn() -> Instant,
    ) -> Option<Arc<HostNetworkSnapshot>> {
        // During thread teardown or a recursive observation the shared
        // cache is still authoritative. The local slot is optional.
        LAST_VIEW
            .try_with(|cell| {
                let entry = cell.try_borrow().ok()?;
                let hint = entry.as_ref()?;
                if std::ptr::eq(hint.owner.as_ptr(), Arc::as_ptr(owner))
                    && clock().saturating_duration_since(hint.sampled) < HOST_ENV_CACHE_TTL
                    && hint.generation == HOST_ATTRS_GENERATION.load(Ordering::Acquire)
                {
                    hint.snapshot.upgrade()
                } else {
                    None
                }
            })
            .ok()
            .flatten()
    }

    fn save(
        owner: &Arc<RwLock<CachedHostEnv>>,
        sampled: Instant,
        generation: u64,
        snapshot: &Arc<HostNetworkSnapshot>,
    ) {
        if let Ok(previous) = LAST_VIEW.try_with(|cell| {
            cell.try_borrow_mut().ok().and_then(|mut slot| {
                slot.replace(Self {
                    owner: Arc::downgrade(owner),
                    snapshot: Arc::downgrade(snapshot),
                    sampled,
                    generation,
                })
            })
        }) {
            drop(previous);
        }
    }
}
