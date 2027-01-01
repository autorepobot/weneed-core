// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn prime(
    provider: &RuntimeHostNetworkEnvProvider,
    now: Instant,
    value: &str,
) -> Arc<HostNetworkSnapshot> {
    let first = provider.shared_with(|| now, || wifi_snapshot(value));
    let warmed = provider.shared_with(|| now, || panic!("unexpected second observation"));
    assert!(Arc::ptr_eq(&first, &warmed));
    assert!(Arc::ptr_eq(
        &CacheHint::get(&provider.cache, &|| now).expect("warm hint"),
        &first,
    ));
    first
}

#[test]
fn thread_reuse_cannot_resurrect_a_retired_environment_or_its_wifi_values() {
    let _guard = HostEnvTestGuard::new();
    let now = Instant::now();
    let (retired_owner, retired_value) = {
        let provider = RuntimeHostNetworkEnvProvider::new();
        let first = prime(&provider, now, "retired");
        (Arc::downgrade(&provider.cache), Arc::downgrade(&first))
    };
    assert!(retired_owner.upgrade().is_none());
    assert!(retired_value.upgrade().is_none());
    let next = RuntimeHostNetworkEnvProvider::new();
    assert!(CacheHint::get(&next.cache, &|| now).is_none());
    let current = prime(&next, now, "replacement");
    assert_eq!(current.wifi_ssid.as_deref(), Some("replacement"));
    // Only this thread's last view is remembered, even after many handoffs.
    for _ in 0..128 {
        let other = RuntimeHostNetworkEnvProvider::new();
        let value = prime(&other, now, "transient");
        assert!(!Arc::ptr_eq(&value, &current));
        assert!(CacheHint::get(&next.cache, &|| now).is_none());
    }
}

#[test]
fn pinned_old_views_cannot_extend_a_hint_past_its_original_sample() {
    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let old = prime(&provider, now, "first");
    let edge = now + HOST_ENV_CACHE_TTL;
    let before = edge
        .checked_sub(Duration::from_millis(1))
        .expect("the one-second TTL includes a millisecond");
    assert!(CacheHint::get(&provider.cache, &|| before).is_some());
    guard.set_override(HostNetworkAttributesOverride {
        wifi_ssid: Some("override".into()),
        ..Default::default()
    });
    assert!(CacheHint::get(&provider.cache, &|| before).is_none());
    let updated =
        provider.shared_with(|| before, || panic!("a new override does not need a probe"));
    let HostNetworkRead::Ready(warm) = provider.read_async(
        || before,
        || panic!("the async path already has the override"),
    ) else {
        panic!("an override hit must be ready")
    };
    assert!(Arc::ptr_eq(&updated, &warm));
    assert_eq!(warm.wifi_ssid.as_deref(), Some("override"));
    assert!(CacheHint::get(&provider.cache, &|| edge).is_none());
    guard.clear_override();
    let observed = prime(&provider, edge, "second");
    assert_eq!(observed.wifi_ssid.as_deref(), Some("second"));
    assert_eq!(old.wifi_ssid.as_deref(), Some("first"));
    assert_eq!(updated.wifi_ssid.as_deref(), Some("override"));
}

#[test]
fn a_worker_migrating_between_instances_checks_the_owner_even_at_the_same_generation() {
    let _guard = HostEnvTestGuard::new();
    let left = RuntimeHostNetworkEnvProvider::new();
    let right = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let a = prime(&left, now, "first");
    let b = prime(&right, now, "second");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for (provider, visible) in [(&left, &a), (&right, &b), (&left, &a)] {
                    let sync = provider.shared_with(|| now, || panic!("synced source"));
                    let HostNetworkRead::Ready(view) =
                        provider.read_async(|| now, || panic!("unexpected async refresh"))
                    else {
                        panic!("instance view should be cached")
                    };
                    assert!(Arc::ptr_eq(visible, &sync));
                    assert!(Arc::ptr_eq(&view, &sync));
                }
            });
        }
    });
    assert_eq!(Arc::strong_count(&a), 2);
    assert_eq!(Arc::strong_count(&b), 2);
}

#[test]
fn all_workers_observe_the_published_override_and_then_its_removal() {
    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let native = prime(&provider, now, "local");
    std::thread::scope(|scope| {
        let (observed, events) = std::sync::mpsc::channel();
        let limit = Duration::from_secs(30);
        let mut advance = Vec::new();
        for _ in 0..8 {
            let (send, releases) = std::sync::mpsc::channel();
            advance.push(send);
            let observed = observed.clone();
            let host = &provider;
            scope.spawn(move || {
                let read = || host.shared_with(|| now, || panic!("unexpired native data"));
                let first = read();
                for index in 0..3 {
                    if index > 0 {
                        releases.recv_timeout(limit).expect("next publication");
                    }
                    let next = read();
                    let repeated = read();
                    assert!(Arc::ptr_eq(&next, &repeated));
                    assert_eq!(first.wifi_ssid.as_deref(), Some("local"));
                    observed.send((index, next)).expect("worker sample");
                }
            });
        }
        drop(observed);
        let receive = |index, ssid: &str| {
            for _ in 0..8 {
                let (turn, snapshot) = events.recv_timeout(limit).expect("published sample");
                assert_eq!(turn, index);
                assert_eq!(snapshot.wifi_ssid.as_deref(), Some(ssid));
            }
        };
        receive(0, "local");
        guard.set_override(HostNetworkAttributesOverride {
            wifi_ssid: Some("before-refresh".into()),
            ..Default::default()
        });
        for sender in &advance {
            sender.send(()).expect("override ready");
        }
        receive(1, "before-refresh");
        guard.clear_override();
        for sender in &advance {
            sender.send(()).expect("clear ready");
        }
        receive(2, "local");
    });
    assert_eq!(native.wifi_ssid.as_deref(), Some("local"));
}

#[test]
fn nested_reads_can_use_the_shared_cache_while_the_hint_is_borrowed() {
    let _guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let expected = prime(&provider, now, "shared");
    LAST_VIEW.with(|slot| {
        let _taken = slot.borrow_mut();
        let found = provider.shared_with(|| now, || panic!("nested read must not run a collector"));
        assert!(Arc::ptr_eq(&found, &expected));
    });
}
