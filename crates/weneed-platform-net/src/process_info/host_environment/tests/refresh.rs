// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::refresh::Job;
use super::*;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;
use std::thread;

const WAIT: Duration = Duration::from_secs(30);

#[test]
fn expired_route_and_dns_readers_collect_once_and_never_take_the_old_view() {
    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let start = Instant::now();
    let old = provider.shared_with(|| start, || wifi_snapshot("old"));
    let current = start + HOST_ENV_CACHE_TTL;
    guard.set_override(HostNetworkAttributesOverride {
        network_is_constrained: Some(true),
        ..Default::default()
    });
    let calls = AtomicUsize::new(0);
    let (arrived, ready) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let gate = Mutex::new(gate);
    thread::scope(|scope| {
        let readers = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let first = std::cell::Cell::new(true);
                    provider.shared_with(
                        || {
                            if first.replace(false) {
                                arrived.send(()).expect("report lookup");
                            }
                            current
                        },
                        || {
                            calls.fetch_add(1, Ordering::Relaxed);
                            gate.lock()
                                .expect("release gate")
                                .recv_timeout(WAIT)
                                .expect("release sample");
                            wifi_snapshot("new")
                        },
                    )
                })
            })
            .collect::<Vec<_>>();
        for _ in 0..readers.len() {
            ready
                .recv_timeout(WAIT)
                .expect("all readers reached lookup");
        }
        for _ in 0..readers.len() {
            release.send(()).expect("allow collection");
        }
        let values = readers
            .into_iter()
            .map(|r| r.join().expect("reader"))
            .collect::<Vec<_>>();
        for value in &values {
            assert_eq!(value.wifi_ssid.as_deref(), Some("new"));
            assert_eq!(value.network_is_constrained, Some(true));
            assert!(Arc::ptr_eq(value, &values[0]));
        }
    });
    assert_eq!(old.wifi_ssid.as_deref(), Some("old"));
    assert_eq!(calls.load(Ordering::Relaxed), 1, "duplicate native probes");
}

#[test]
fn independently_installed_route_environments_do_not_share_their_native_cache() {
    let _guard = HostEnvTestGuard::new();
    let make_env = || {
        let env = Arc::new(SharedRouteEnv::new(FindNeighborMode::Auto, Vec::new()));
        ensure_shared_route_env_wired(&env, None);
        env
    };
    let first = make_env();
    let second = make_env();
    let a = first.route_host_snapshot().expect("first route sample");
    let b = second.dns_host_snapshot().expect("second DNS sample");
    assert!(
        !Arc::ptr_eq(&a, &b),
        "a different route environment reused the old sample"
    );
}

fn deferred(
    read: HostNetworkRead,
) -> std::pin::Pin<Box<dyn Future<Output = Arc<HostNetworkSnapshot>> + Send>> {
    match read {
        HostNetworkRead::Ready(_) => panic!("expected collection in progress"),
        HostNetworkRead::Pending(wait) => wait,
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .max_blocking_threads(1)
        .build()
        .expect("single worker runtime")
}

#[test]
fn cancelled_initiator_and_sync_reader_share_one_immutable_result() {
    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let live = Arc::new(AtomicUsize::new(0));
    let observer = Arc::clone(&live);
    let (signal, started) = tokio::sync::oneshot::channel();
    let (finish, release) = mpsc::channel();
    runtime().block_on(async {
        let first = deferred(provider.read_async(
            || now,
            move || {
                observer.fetch_add(1, Ordering::Relaxed);
                signal.send(()).expect("signal collection");
                release.recv_timeout(WAIT).expect("allow completion");
                Observation::complete(wifi_snapshot("new"))
            },
        ));
        tokio::time::timeout(WAIT, started)
            .await
            .expect("probe deadline")
            .expect("probe started");
        let mut first = first;
        std::future::poll_fn(|cx| {
            assert!(first.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(first);
        let second = deferred(provider.read_async(|| now, || panic!("second probe")));
        guard.set_override(HostNetworkAttributesOverride {
            network_is_constrained: Some(true),
            ..Default::default()
        });
        finish.send(()).expect("allow startup");
        let value = tokio::time::timeout(WAIT, second)
            .await
            .expect("orphaned wait");
        assert_eq!(value.wifi_ssid.as_deref(), Some("new"));
        assert_eq!(value.network_is_constrained, Some(true));
        let sync = provider.shared_with(|| now, || panic!("cold sync path"));
        assert!(Arc::ptr_eq(&value, &sync));
    });
    assert_eq!(live.load(Ordering::Acquire), 1);
}

#[test]
fn expired_failure_publishes_unknown_and_preserves_current_host_attributes() {
    let guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let first = Instant::now();
    let before = provider.shared_with(|| first, || wifi_snapshot("stale"));
    guard.set_override(HostNetworkAttributesOverride {
        network_is_constrained: Some(false),
        ..Default::default()
    });
    let current = first + HOST_ENV_CACHE_TTL;
    let failed = provider.read_sync(|| current, Observation::failed);
    assert_eq!(failed.wifi_ssid, None);
    assert_eq!(failed.network_type, None);
    assert_eq!(failed.network_is_expensive, None);
    assert_eq!(failed.network_is_constrained, Some(false));
    assert_eq!(
        provider.cache.read().expect("failed sample").quality,
        Some(Quality::Failed)
    );
    assert_eq!(before.wifi_ssid.as_deref(), Some("stale"));
    let repeated = provider.shared_with(|| current, || panic!("failed query retried early"));
    assert!(Arc::ptr_eq(&failed, &repeated));
    let recovered = provider.read_sync(
        || current + HOST_ENV_CACHE_TTL,
        || Observation {
            snapshot: wifi_snapshot("visible"),
            quality: Quality::Partial,
        },
    );
    assert_eq!(recovered.wifi_ssid.as_deref(), Some("visible"));
    assert_eq!(recovered.network_is_constrained, Some(false));
    assert_eq!(
        provider.cache.read().expect("partial sample").quality,
        Some(Quality::Partial)
    );
}

#[test]
fn dropping_a_queued_job_completes_all_waiters_including_late_subscribers() {
    let _guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let Access::Refresh {
        flight,
        initiate: true,
    } = provider.access(|| now)
    else {
        panic!("initial slot");
    };
    let job = Job::new(&provider, &flight);
    let delayed = Arc::clone(&flight).receive();
    drop(job);
    let observed = runtime()
        .block_on(async { tokio::time::timeout(WAIT, delayed).await })
        .expect("dropped job left a waiter behind");
    assert_eq!(*observed, HostNetworkSnapshot::default());
    assert!(Arc::ptr_eq(&observed, &flight.wait()));
    let cache = provider.cache.read().expect("read cache");
    assert!(cache.refresh.is_none());
    assert_eq!(cache.quality, Some(Quality::Failed));
}

#[test]
fn a_sync_reader_can_claim_a_queued_probe_before_its_blocking_job_starts() {
    let _guard = HostEnvTestGuard::new();
    let provider = RuntimeHostNetworkEnvProvider::new();
    let now = Instant::now();
    let Access::Refresh {
        flight,
        initiate: true,
    } = provider.access(|| now)
    else {
        panic!("initial slot");
    };
    let job = Job::new(&provider, &flight);
    let shared = provider.shared_with(|| now, || wifi_snapshot("from-sync"));
    job.run(|| panic!("the queued worker must not repeat a synchronous result"));
    assert!(Arc::ptr_eq(&shared, &flight.wait()));
    assert_eq!(shared.wifi_ssid.as_deref(), Some("from-sync"));
}
