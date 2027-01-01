// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::platform::is_tun_like_name;
use super::*;
use weneed_routing_core::{FindNeighborMode, HostInterfaceSnapshot};

mod hint;
mod refresh;

#[test]
fn shared_route_env_wires_host_env_override_and_ntp_clock() {
    let guard = HostEnvTestGuard::new();
    let env = Arc::new(SharedRouteEnv::new(FindNeighborMode::Auto, Vec::new()));
    let clock = Arc::new(crate::ntp_clock::NtpClock::new(true));
    clock.apply_sample(60_000, crate::ntp_clock::system_now_unix_ms(), 5);
    ensure_shared_route_env_wired(&env, Some(&clock));

    let fake_snap = HostNetworkSnapshot {
        network_type: Some(HostNetworkType::Wifi),
        wifi_ssid: Some(Box::from("LabNet")),
        wifi_bssid: Some(Box::from("02:11:22:33:44:55")),
        network_is_expensive: Some(false),
        network_is_constrained: Some(false),
        default_interface_addresses: Box::new(["192.0.2.10".parse().expect("IPv4 documentation address")]),
        interfaces: Box::new([HostInterfaceSnapshot {
            name: Box::from("wlan0"),
            network_type: HostNetworkType::Wifi,
            addresses: Box::new(["192.0.2.10".parse().expect("IPv4 documentation address")]),
            is_default: true,
            is_expensive: false,
            is_constrained: false,
            wifi_ssid: Some(Box::from("LabNet")),
            wifi_bssid: Some(Box::from("02:11:22:33:44:55")),
        }]),
    };
    guard.set_fake_snapshot(Some(fake_snap.clone()));
    assert_eq!(env.host_network_snapshot(), Some(fake_snap));

    let sys_ms = crate::ntp_clock::system_now_unix_ms();
    let env_ms = env.current_unix_ms();
    assert!(
        env_ms >= sys_ms + 50_000,
        "NTP offset not reflected: sys={sys_ms} env={env_ms}"
    );
}

#[test]
fn collect_host_snapshot_never_panics_and_filters_loopback_and_tun() {
    let snap = platform::collect().snapshot;
    for iface in &snap.interfaces {
        assert!(!is_tun_like_name(&iface.name));
    }
    assert!(is_tun_like_name("lo"));
    assert!(is_tun_like_name("lo0"));
    assert!(is_tun_like_name("utun3"));
    assert!(!is_tun_like_name("Local Area Connection"));
}

static HOST_ATTRS_TEST_LOCK: Mutex<()> = Mutex::new(());

struct HostEnvTestGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[allow(
    clippy::unused_self,
    reason = "guard-scoped methods preserve exclusive ownership of process-global test overrides"
)]
impl HostEnvTestGuard {
    fn new() -> Self {
        let fixture = Self {
            _lock: HOST_ATTRS_TEST_LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        };
        fixture.reset();
        fixture
    }

    fn set_fake_snapshot(&self, snapshot: Option<HostNetworkSnapshot>) {
        *TEST_HOST_ENV_OVERRIDE
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = snapshot;
    }

    fn set_override(&self, attrs: HostNetworkAttributesOverride) {
        set_host_network_attributes_override(attrs);
    }

    fn clear_override(&self) {
        clear_host_network_attributes_override();
    }

    fn reset(&self) {
        self.set_fake_snapshot(None);
        self.clear_override();
    }
}

impl Drop for HostEnvTestGuard {
    fn drop(&mut self) {
        self.reset();
    }
}

#[test]
fn host_network_readers_share_only_the_published_generation() {
    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    guard.set_override(HostNetworkAttributesOverride {
        wifi_ssid: Some("Previous".into()),
        network_is_expensive: Some(false),
        ..Default::default()
    });
    let previous = provider.shared_snapshot();
    let old = Arc::downgrade(&previous);
    let published = || {
        let cache = provider.cache.read().expect("published snapshot");
        Arc::clone(&cache.merged.as_ref().expect("cached value").1)
    };
    assert!(Arc::ptr_eq(&previous, &published()));
    guard.set_override(HostNetworkAttributesOverride {
        wifi_ssid: Some("Current".into()),
        network_is_expensive: Some(true),
        ..Default::default()
    });
    let current = provider.shared_snapshot();
    assert!(Arc::ptr_eq(&current, &published()));
    assert!(!Arc::ptr_eq(&previous, &current));
    assert_eq!(previous.wifi_ssid.as_deref(), Some("Previous"));
    assert_eq!(previous.network_is_expensive, Some(false));
    assert_eq!(current.wifi_ssid.as_deref(), Some("Current"));
    assert_eq!(current.network_is_expensive, Some(true));
    drop(previous);
    assert!(
        old.upgrade().is_none(),
        "unreferenced previous view retained"
    );
    let mut owned = provider.snapshot();
    owned.wifi_ssid = None;
    assert!(owned.wifi_ssid.is_none());
    assert_eq!(current.wifi_ssid.as_deref(), Some("Current"));
}

#[test]
fn a_fresh_host_view_does_not_serialize_independent_readers() {
    let _guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let value = provider.shared_with(|| now, || wifi_snapshot("observed"));
    let pin = provider.cache.read().expect("concurrent reader");
    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        let shared = &provider;
        scope.spawn(move || {
            let snap = shared.shared_with(|| now, || panic!("unexpected refresh"));
            tx.send(snap).expect("send shared view");
        });
        let observed = rx.recv_timeout(Duration::from_secs(30));
        // Release the lock even on failure so the reader can be joined.
        drop(pin);
        assert!(Arc::ptr_eq(
            &value,
            &observed.expect("concurrent cache hit")
        ));
    });
}

#[test]
fn host_network_attributes_override_applies_immediately_and_clears_cleanly() {
    let guard = HostEnvTestGuard::new();

    let provider = RuntimeHostNetworkEnvProvider::new();
    let start = Instant::now();
    let clock = || start;
    let baseline = provider.snapshot_with(clock, || wifi_snapshot("Native"));
    let snapshot = || provider.snapshot_with(clock, || panic!("unexpected native probe"));

    // Push host attributes override; MUST take effect immediately without waiting for TTL.
    guard.set_override(HostNetworkAttributesOverride {
        network_type: Some(HostNetworkType::Wifi),
        wifi_ssid: Some(Box::from("CorpWiFi-5G")),
        wifi_bssid: Some(Box::from("aa:bb:cc:dd:ee:ff")),
        network_is_expensive: Some(true),
        network_is_constrained: Some(true),
    });
    assert_eq!(
        current_host_network_attributes_override()
            .as_deref()
            .and_then(|o| o.wifi_ssid.as_deref()),
        Some("CorpWiFi-5G")
    );
    let overridden = snapshot();
    assert_eq!(overridden.network_type, Some(HostNetworkType::Wifi));
    assert_eq!(overridden.wifi_ssid.as_deref(), Some("CorpWiFi-5G"));
    assert_eq!(overridden.wifi_bssid.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
    assert_eq!(overridden.network_is_expensive, Some(true));
    assert_eq!(overridden.network_is_constrained, Some(true));

    // Partial override overlays only non-None fields; empty strings normalize to None.
    guard.set_override(HostNetworkAttributesOverride {
        network_type: None,
        wifi_ssid: Some(Box::from("")),
        wifi_bssid: None,
        network_is_expensive: Some(false),
        network_is_constrained: None,
    });
    let partial = snapshot();
    assert_eq!(partial.network_type, baseline.network_type);
    assert_eq!(partial.wifi_ssid, baseline.wifi_ssid);
    assert_eq!(partial.wifi_bssid, baseline.wifi_bssid);
    assert_eq!(partial.network_is_expensive, Some(false));
    assert_eq!(
        partial.network_is_constrained,
        baseline.network_is_constrained
    );

    // Clearing override immediately restores baseline native snapshot.
    guard.clear_override();
    assert!(current_host_network_attributes_override().is_none());
    let restored = snapshot();
    assert_eq!(restored.network_type, baseline.network_type);
    assert_eq!(restored.wifi_ssid, baseline.wifi_ssid);
    assert_eq!(restored.wifi_bssid, baseline.wifi_bssid);
    assert_eq!(restored.network_is_expensive, baseline.network_is_expensive);
    assert_eq!(
        restored.network_is_constrained,
        baseline.network_is_constrained
    );
}

fn wifi_snapshot(ssid: &str) -> HostNetworkSnapshot {
    HostNetworkSnapshot {
        network_type: Some(HostNetworkType::Wifi),
        wifi_ssid: Some(ssid.into()),
        network_is_expensive: Some(false),
        ..HostNetworkSnapshot::default()
    }
}

#[test]
fn late_probe_cannot_replace_a_newer_native_sample_or_its_timestamp() {
    use std::sync::mpsc;
    use std::thread;

    let _guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let start = Instant::now();
    let millis = AtomicU64::new(0);
    let clock = || start + Duration::from_millis(millis.load(Ordering::Relaxed));
    let wait = Duration::from_secs(30);
    let (captured, started) = mpsc::channel();
    let (release, resume) = mpsc::channel();

    thread::scope(|scope| {
        let provider_ref = &provider;
        let old_reader = scope.spawn(move || {
            provider_ref.snapshot_with(clock, || {
                let old = wifi_snapshot("Old");
                captured.send(()).expect("report old sample");
                resume.recv_timeout(wait).expect("release old probe");
                old
            })
        });
        started.recv_timeout(wait).expect("old probe started");
        // Model a deliberately superseded collection. Normal concurrent
        // readers now join this flight and cannot start competing probes.
        provider
            .cache
            .write()
            .expect("supersede native sample")
            .refresh = None;
        millis.store(10, Ordering::Relaxed);
        let new = wifi_snapshot("New");
        let winner = provider.snapshot_with(clock, || new.clone());
        // Advance again to catch a regression that stamps probes on completion.
        millis.store(20, Ordering::Relaxed);
        release.send(()).expect("resume old probe");
        let late = old_reader.join().expect("old probe completed");

        assert_eq!(winner, new);
        assert_eq!(late, new);
        let cache = provider
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            cache.native,
            Some((start + Duration::from_millis(10), new.clone()))
        );
        assert_eq!(
            cache.merged.as_ref().map(|(_, snap)| snap.as_ref()),
            Some(&new)
        );
    });
    assert_eq!(
        provider.snapshot_with(clock, || panic!("warm cache unexpectedly probed")),
        wifi_snapshot("New"),
    );
}

#[test]
fn delayed_refresh_applies_current_override_before_publishing() {
    use std::sync::mpsc;
    use std::thread;

    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_millis(1);
    let wait = Duration::from_secs(30);
    let (started, pending) = mpsc::channel();
    let (release_first, resume_first) = mpsc::channel();
    let (release_second, resume_second) = mpsc::channel();

    guard.set_override(HostNetworkAttributesOverride {
        wifi_ssid: Some("Old override".into()),
        network_is_expensive: Some(false),
        ..HostNetworkAttributesOverride::default()
    });

    thread::scope(|scope| {
        let provider = &provider;
        let first_started = started.clone();
        let first = scope.spawn(move || {
            provider.snapshot_with(
                || t0,
                || {
                    first_started.send(()).expect("first probe started");
                    resume_first
                        .recv_timeout(wait)
                        .expect("release first probe");
                    wifi_snapshot("First native")
                },
            )
        });
        pending.recv_timeout(wait).expect("first probe is blocked");
        // Model a deliberately superseded collection. Normal concurrent
        // readers now join this flight and cannot start competing probes.
        provider
            .cache
            .write()
            .expect("supersede native sample")
            .refresh = None;
        let second = scope.spawn(move || {
            provider.snapshot_with(
                || t1,
                || {
                    started.send(()).expect("second probe started");
                    resume_second
                        .recv_timeout(wait)
                        .expect("release second probe");
                    let mut sample = wifi_snapshot("Second native");
                    sample.wifi_bssid = Some("01:02:03:04:05:06".into());
                    sample
                },
            )
        });
        pending.recv_timeout(wait).expect("second probe is blocked");

        guard.set_override(HostNetworkAttributesOverride {
            wifi_ssid: Some("New override".into()),
            network_is_expensive: Some(true),
            ..HostNetworkAttributesOverride::default()
        });
        let expected_gen = read_host_network_attributes_override_with_gen().0;
        release_first.send(()).expect("resume first probe");
        let first_read = first.join().expect("first reader");
        release_second.send(()).expect("resume second probe");
        let final_read = second.join().expect("second reader");

        // Inspect the cache directly; another snapshot() could repair stale state.
        let cache = provider
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            cache
                .native
                .as_ref()
                .map(|(ts, snap)| (*ts, snap.wifi_ssid.as_deref())),
            Some((t1, Some("Second native")))
        );
        assert_eq!(
            cache
                .merged
                .as_ref()
                .map(|(generation, snap)| (*generation, snap.as_ref())),
            Some((expected_gen, &final_read))
        );
        assert_eq!(final_read.wifi_ssid.as_deref(), Some("New override"));
        assert_eq!(final_read.network_is_expensive, Some(true));
        assert_eq!(final_read.wifi_bssid.as_deref(), Some("01:02:03:04:05:06"));
        assert_eq!(first_read.wifi_ssid.as_deref(), Some("New override"));
    });
}

#[test]
fn override_reuses_fresh_native_cache_and_expiry_replaces_merged_snapshot() {
    use std::cell::Cell;

    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let start = Instant::now();
    let elapsed = Cell::new(Duration::ZERO);
    let clock = || start + elapsed.get();
    let probes = Cell::new(0);
    let probe = |ssid| {
        probes.set(probes.get() + 1);
        wifi_snapshot(ssid)
    };
    let assert_cache = |ts| {
        let cache = provider
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        assert_eq!(cache.native.as_ref().map(|(instant, _)| *instant), Some(ts));
    };

    let baseline = provider.snapshot_with(clock, || probe("Base"));
    elapsed.set(
        HOST_ENV_CACHE_TTL
            .checked_sub(Duration::from_millis(1))
            .expect("host environment cache TTL must exceed one millisecond"),
    );
    guard.set_override(HostNetworkAttributesOverride {
        network_type: Some(HostNetworkType::Cellular),
        wifi_ssid: Some("Override".into()),
        network_is_expensive: Some(true),
        ..HostNetworkAttributesOverride::default()
    });
    let overridden = provider.snapshot_with(clock, || probe("Unexpected"));
    assert_eq!(overridden.network_type, Some(HostNetworkType::Cellular));
    assert_eq!(overridden.wifi_ssid.as_deref(), Some("Override"));
    assert_eq!(overridden.network_is_expensive, Some(true));

    guard.set_override(HostNetworkAttributesOverride {
        wifi_ssid: Some("".into()),
        network_is_expensive: Some(false),
        ..HostNetworkAttributesOverride::default()
    });
    assert_eq!(
        provider.snapshot_with(clock, || probe("Unexpected")),
        baseline
    );
    guard.clear_override();
    assert_eq!(
        provider.snapshot_with(clock, || probe("Unexpected")),
        baseline
    );
    assert_eq!(probes.get(), 1);
    assert_cache(start);

    elapsed.set(HOST_ENV_CACHE_TTL);
    let refreshed = wifi_snapshot("Fresh");
    assert_eq!(provider.snapshot_with(clock, || probe("Fresh")), refreshed);
    // Same override generation: the previous merged result must not survive refresh.
    assert_eq!(
        provider.snapshot_with(clock, || probe("Unexpected")),
        refreshed
    );
    assert_eq!(probes.get(), 2);
    assert_cache(start + HOST_ENV_CACHE_TTL);
}

#[test]
fn host_network_attributes_concurrent_updates_never_poison_cache_generation() {
    const READERS: usize = 4;
    struct StopReaders<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for StopReaders<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    drop(provider.snapshot());
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        // Signal readers before the scope joins them even if the writer unwinds.
        let _stop = StopReaders(&stop);
        let (started, ready) = std::sync::mpsc::channel();
        for _ in 0..READERS {
            let started = started.clone();
            let (provider, stop) = (&provider, &stop);
            scope.spawn(move || {
                drop(provider.snapshot());
                started.send(()).expect("report initial host sample");
                drop(started);
                while !stop.load(Ordering::Acquire) {
                    drop(provider.snapshot());
                }
            });
        }
        drop(started);
        for _ in 0..READERS {
            ready
                .recv_timeout(Duration::from_secs(30))
                .expect("reader exited before taking a snapshot");
        }
        for idx in 0..200_u32 {
            guard.set_override(HostNetworkAttributesOverride {
                network_type: Some(HostNetworkType::Wifi),
                wifi_ssid: Some(format!("RaceNet-{idx}").into_boxed_str()),
                wifi_bssid: None,
                network_is_expensive: Some(idx % 2 == 0),
                network_is_constrained: Some(false),
            });
        }
        guard.set_override(HostNetworkAttributesOverride {
            network_type: Some(HostNetworkType::Cellular),
            wifi_ssid: Some(Box::from("FinalNet")),
            wifi_bssid: Some(Box::from("11:22:33:44:55:66")),
            network_is_expensive: Some(true),
            network_is_constrained: Some(true),
        });
    });

    // After writers settle, the cache must serve the final generation immediately, never stale data.
    let final_snap = provider.snapshot();
    assert_eq!(final_snap.network_type, Some(HostNetworkType::Cellular));
    assert_eq!(final_snap.wifi_ssid.as_deref(), Some("FinalNet"));
    assert_eq!(final_snap.wifi_bssid.as_deref(), Some("11:22:33:44:55:66"));
    assert_eq!(final_snap.network_is_expensive, Some(true));
    assert_eq!(final_snap.network_is_constrained, Some(true));
}
