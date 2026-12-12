// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

const WAIT: Duration = Duration::from_secs(2);

struct BlockedResolver {
    entered: mpsc::SyncSender<()>,
    release: Mutex<mpsc::Receiver<()>>,
}

impl Resolver for BlockedResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        self.entered.send(()).unwrap();
        let _ = self.release.lock().unwrap().recv();
        Ok(vec!["127.0.0.2".parse().unwrap()])
    }
}

struct ReadyResolver;

impl Resolver for ReadyResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(vec!["127.0.0.3".parse().unwrap()])
    }
}

fn blocked() -> (Arc<dyn Resolver>, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
    let (entered, received) = mpsc::sync_channel(1);
    let (release, released) = mpsc::sync_channel(1);
    (
        Arc::new(BlockedResolver {
            entered,
            release: Mutex::new(released),
        }),
        received,
        release,
    )
}

fn wait_snapshot(
    pool: &LegacyResolutionPool,
    ready: impl Fn(LegacyResolutionSnapshot) -> bool,
) -> LegacyResolutionSnapshot {
    let deadline = Instant::now() + WAIT;
    loop {
        let snapshot = pool.snapshot();
        if ready(snapshot) {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "legacy worker state did not settle: {snapshot:?}"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn a9_legacy_cancel_returns_but_original_worker_remains_tracked_until_release() {
    let pool = Arc::new(LegacyResolutionPool::new(LEGACY_WORKER_LIMIT));
    let (resolver, entered, release) = blocked();
    let cancellation = CancellationToken::new();
    let caller_cancel = cancellation.clone();
    let caller_pool = Arc::clone(&pool);
    let caller = thread::spawn(move || {
        caller_pool.lookup(
            resolver,
            DomainName::new("blocked.invalid").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + WAIT,
            &caller_cancel,
        )
    });
    entered.recv_timeout(WAIT).unwrap();
    let started = Instant::now();
    cancellation.cancel();
    assert!(
        caller
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    let retained = pool.snapshot();
    assert_eq!(retained.active, 1);
    assert_eq!(retained.retained_after_return, 1);
    assert_eq!(retained.workers_completed, 0);
    release.send(()).unwrap();
    let complete = wait_snapshot(&pool, |snapshot| snapshot.active == 0);
    assert_eq!(complete.workers_started, 1);
    assert_eq!(complete.workers_joined, 1);
    assert_eq!(complete.late_results_discarded, 1);
}

#[test]
fn a9_legacy_deadline_does_not_relabel_running_os_work_as_finished() {
    let pool = Arc::new(LegacyResolutionPool::new(LEGACY_WORKER_LIMIT));
    let (resolver, entered, release) = blocked();
    let caller_pool = Arc::clone(&pool);
    let caller = thread::spawn(move || {
        caller_pool.lookup(
            resolver,
            DomainName::new("deadline.invalid").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_millis(250),
            &CancellationToken::new(),
        )
    });
    entered.recv_timeout(WAIT).unwrap();
    assert!(
        caller
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("deadline")
    );
    assert_eq!(pool.snapshot().retained_after_return, 1);
    release.send(()).unwrap();
    let complete = wait_snapshot(&pool, |snapshot| snapshot.active == 0);
    assert_eq!(complete.workers_joined, 1);
    assert_eq!(complete.timed_out_callers, 1);
}

#[test]
fn a9_legacy_admission_waits_without_extra_workers_and_recovers_capacity() {
    let pool = Arc::new(LegacyResolutionPool::new(LEGACY_WORKER_LIMIT));
    let mut releases = Vec::new();
    for _ in 0..LEGACY_WORKER_LIMIT {
        let (resolver, entered, release) = blocked();
        let cancellation = CancellationToken::new();
        let caller_cancel = cancellation.clone();
        let caller_pool = Arc::clone(&pool);
        let caller = thread::spawn(move || {
            caller_pool.lookup(
                resolver,
                DomainName::new("retained.invalid").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + WAIT,
                &caller_cancel,
            )
        });
        entered.recv_timeout(WAIT).unwrap();
        cancellation.cancel();
        assert!(caller.join().unwrap().is_err());
        releases.push(release);
    }
    let error = pool
        .lookup(
            Arc::new(ReadyResolver),
            DomainName::new("waiting.invalid").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_millis(250),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(error.to_string().contains("deadline"));
    assert_eq!(pool.snapshot().workers_started, LEGACY_WORKER_LIMIT);
    assert_eq!(pool.snapshot().retained_after_return, LEGACY_WORKER_LIMIT);
    assert_eq!(pool.snapshot().peak_waiting_callers, 1);

    releases.pop().unwrap().send(()).unwrap();
    wait_snapshot(&pool, |snapshot| snapshot.active == LEGACY_WORKER_LIMIT - 1);
    assert_eq!(
        pool.lookup(
            Arc::new(ReadyResolver),
            DomainName::new("recovered.invalid").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + WAIT,
            &CancellationToken::new(),
        )
        .unwrap(),
        vec!["127.0.0.3".parse::<IpAddr>().unwrap()]
    );
    for release in releases {
        release.send(()).unwrap();
    }
    let complete = wait_snapshot(&pool, |snapshot| snapshot.active == 0);
    assert_eq!(complete.peak_active, LEGACY_WORKER_LIMIT);
    assert_eq!(complete.workers_started, LEGACY_WORKER_LIMIT + 1);
    assert_eq!(complete.workers_joined, complete.workers_started);
    assert_eq!(complete.late_results_discarded, LEGACY_WORKER_LIMIT);
    assert_eq!(complete.requests_rejected, 1);
}

#[test]
fn a9_backend_reconstruction_reuses_one_process_admission_registry() {
    let original = Arc::clone(legacy_pool());
    for _ in 0..32 {
        let backend = ServerResolutionBackend::legacy(Arc::new(ReadyResolver));
        assert!(!backend.is_configured());
        assert!(Arc::ptr_eq(&original, legacy_pool()));
    }
    assert_eq!(original.limit, LEGACY_WORKER_LIMIT);
}

#[test]
fn a9_legacy_full_admission_can_be_cancelled_without_starting_a_job() {
    let pool = Arc::new(LegacyResolutionPool::new(1));
    let (resolver, entered, release) = blocked();
    let first_pool = Arc::clone(&pool);
    let first_cancel = CancellationToken::new();
    let initial_cancel = first_cancel.clone();
    let first = thread::spawn(move || {
        first_pool.lookup(
            resolver,
            DomainName::new("first.invalid").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + WAIT,
            &initial_cancel,
        )
    });
    entered.recv_timeout(WAIT).unwrap();
    first_cancel.cancel();
    assert!(first.join().unwrap().is_err());
    let waiting_pool = Arc::clone(&pool);
    let cancellation = CancellationToken::new();
    let waiting_cancel = cancellation.clone();
    let waiting = thread::spawn(move || {
        waiting_pool.lookup(
            Arc::new(ReadyResolver),
            DomainName::new("waiting.invalid").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + WAIT,
            &waiting_cancel,
        )
    });
    wait_snapshot(&pool, |snapshot| snapshot.waiting_callers == 1);
    cancellation.cancel();
    assert!(
        waiting
            .join()
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("cancelled")
    );
    let snapshot = pool.snapshot();
    assert_eq!(snapshot.active, 1);
    assert_eq!(snapshot.workers_started, 1);
    assert_eq!(snapshot.requests_rejected, 1);
    release.send(()).unwrap();
    assert_eq!(
        wait_snapshot(&pool, |state| state.active == 0).workers_joined,
        1
    );
}

#[test]
fn a9_legacy_scoped_route_lookup_preserves_injected_resolver() {
    let backend = ServerResolutionBackend::legacy(Arc::new(ReadyResolver));
    let resolver = backend.scoped(Instant::now() + WAIT, &CancellationToken::new());
    assert_eq!(
        resolver
            .lookup(
                &DomainName::new("injected-only.invalid").unwrap(),
                ResolveQuery::IPV4,
            )
            .unwrap(),
        vec!["127.0.0.3".parse::<IpAddr>().unwrap()]
    );
    let pool = Arc::clone(legacy_pool());
    wait_snapshot(&pool, |snapshot| snapshot.active == 0);
}

#[test]
fn a9_configured_unstarted_slot_is_not_silently_replaced_by_legacy_dns() {
    let backend = ServerResolutionBackend::configured(Arc::new(OnceLock::new()));
    let scoped = backend.scoped(Instant::now() + WAIT, &CancellationToken::new());
    assert!(backend.is_configured());
    let error = scoped
        .lookup(
            &DomainName::new("unstarted.invalid").unwrap(),
            ResolveQuery::IPV4,
        )
        .unwrap_err();
    assert!(error.to_string().contains("not started"));
}

#[test]
fn a9_legacy_abandon_counts_completed_unreceived_result_exactly_once() {
    let pool = LegacyResolutionPool::new(1);
    let completed = AtomicU8::new(COMPLETED);
    pool.abandon(&completed);
    pool.abandon(&completed);
    assert_eq!(pool.snapshot().late_results_discarded, 1);
    let pending = AtomicU8::new(PENDING);
    pool.abandon(&pending);
    assert_eq!(
        pool.snapshot().late_results_discarded,
        1,
        "pending work is counted only when its original result actually returns"
    );
}

#[test]
fn a9_legacy_published_hard_error_is_not_relabelled_by_later_cancellation() {
    let pool = LegacyResolutionPool::new(1);
    let state = AtomicU8::new(COMPLETED);
    let cancellation = CancellationToken::new();
    cancellation.cancel();
    let failure = ResolveError::failed("original injected resolver failure");
    assert_eq!(
        pool.deliver_response(
            &state,
            Err(failure.clone()),
            Instant::now() + WAIT,
            &cancellation
        ),
        Err(failure)
    );
    assert_eq!(pool.snapshot().cancelled_callers, 0);
    assert_eq!(
        pool.deliver_response(
            &state,
            Ok(vec!["127.0.0.1".parse().unwrap()]),
            Instant::now() + WAIT,
            &cancellation
        ),
        Err(ResolveError::Cancelled)
    );
    assert_eq!(pool.snapshot().cancelled_callers, 1);
}

#[tokio::test]
async fn d2b_detour_domain_preserves_raw_domain_without_touching_local_dns() {
    let authority = crate::NetworkAuthority::default();
    let backend = ServerResolutionBackend::configured(Arc::new(OnceLock::new()));
    let resolver = ServerEndpointResolver::new(
        AddressPlan::Domain("detour-only.invalid".to_owned()),
        8443,
        None,
        None,
        true,
        true,
        None,
        Some(backend),
        Arc::new(weneed_routing_core::FirstAddress),
        authority.clone(),
    );
    let cancel = CancellationToken::new();
    let target = resolver
        .resolve_target(Instant::now() + WAIT, &cancel, None)
        .await
        .unwrap();
    let ResolvedServerTarget::DetourDomain { domain, port, .. } = target else {
        panic!("expected DetourDomain without local DNS lookup, got {target:?}");
    };
    assert_eq!(domain.as_str(), "detour-only.invalid");
    assert_eq!(port, 8443);
    assert_eq!(authority.snapshot().active_leases, 0);
}

struct MultiIpResolver(Vec<IpAddr>);

impl Resolver for MultiIpResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(self.0.clone())
    }
}

#[tokio::test]
async fn server_endpoint_resolver_preserves_multi_ip_candidates_and_filters_by_strategy() {
    let authority = crate::NetworkAuthority::default();
    let v4_a: IpAddr = "127.0.0.1".parse().unwrap();
    let v4_b: IpAddr = "127.0.0.2".parse().unwrap();
    let v6_a: IpAddr = "::1".parse().unwrap();
    let backend = ServerResolutionBackend::legacy(Arc::new(MultiIpResolver(vec![
        v4_a, v6_a, v4_b, v4_a,
    ])));

    // Positive: Dual strategy preserves all 3 unique IPs instead of collapsing to 1.
    let resolver = ServerEndpointResolver::new(
        AddressPlan::Domain("multi.example.invalid".to_owned()),
        443,
        None,
        None,
        false,
        true,
        Some(weneed_config_adapter::NativeDnsIpStrategy::PreferIpv6),
        Some(backend.clone()),
        Arc::new(weneed_routing_core::FirstAddress),
        authority.clone(),
    );
    let cancel = CancellationToken::new();
    let target = resolver
        .resolve_target(Instant::now() + WAIT, &cancel, None)
        .await
        .unwrap();
    let ResolvedServerTarget::Socket {
        addr, candidates, ..
    } = target
    else {
        panic!("expected Socket target");
    };
    assert_eq!(addr, SocketAddr::new(v6_a, 443));
    assert_eq!(
        candidates.as_ref(),
        &[
            SocketAddr::new(v6_a, 443),
            SocketAddr::new(v4_a, 443),
            SocketAddr::new(v4_b, 443),
        ]
    );

    // Negative / filtering: Ipv4Only drops IPv6; Ipv6Only on v4-only answers returns DnsNoAddress.
    let v4_only = ServerEndpointResolver::new(
        AddressPlan::Domain("multi.example.invalid".to_owned()),
        443,
        None,
        None,
        false,
        true,
        Some(weneed_config_adapter::NativeDnsIpStrategy::Ipv4Only),
        Some(backend),
        Arc::new(weneed_routing_core::FirstAddress),
        authority.clone(),
    );
    let target_v4 = v4_only
        .resolve_target(Instant::now() + WAIT, &cancel, None)
        .await
        .unwrap();
    assert_eq!(
        target_v4.candidate_addrs(),
        &[SocketAddr::new(v4_a, 443), SocketAddr::new(v4_b, 443)]
    );

    let v4_only_backend =
        ServerResolutionBackend::legacy(Arc::new(MultiIpResolver(vec![v4_a])));
    let v6_only = ServerEndpointResolver::new(
        AddressPlan::Domain("v4only.example.invalid".to_owned()),
        443,
        None,
        None,
        false,
        true,
        Some(weneed_config_adapter::NativeDnsIpStrategy::Ipv6Only),
        Some(v4_only_backend),
        Arc::new(weneed_routing_core::FirstAddress),
        authority,
    );
    assert!(matches!(
        v6_only
            .resolve_target(Instant::now() + WAIT, &cancel, None)
            .await,
        Err(crate::TcpDispatchError::DnsNoAddress)
    ));
}
