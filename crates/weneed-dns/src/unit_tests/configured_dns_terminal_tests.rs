// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use super::super::types_and_handles::receive_until;

fn fixture() -> (Arc<SharedOwner>, mpsc::Receiver<OwnerCommand>) {
    let (commands, receiver) = mpsc::channel(1);
    let shared = Arc::new(SharedOwner {
        commands,
        cancelled: AtomicBool::new(false),
        cancellation: watch::Sender::new(false),
        network_cancellation: CancellationToken::new(),
        publication: Mutex::new(()),
        doh_reconcile_dirty: AtomicBool::new(false),
        doh_reconcile_notify: tokio::sync::Notify::new(),
        publication_test_hook: Mutex::new(None),
        timeout: Duration::from_secs(30),
        counters: Arc::new(SharedCounters::default()),
        log_runtime: std::sync::OnceLock::new(),
        local_ingress: Arc::new(loop_guard::LocalDnsIngressRegistry::empty()),
        active_reverse_leaves: Mutex::new(HashMap::new()),
    });
    (shared, receiver)
}

// Freeze the exact state after the sticky wake and before the fast-path store.
fn wake_without_store(shared: &SharedOwner) {
    shared.network_cancellation.cancel();
    shared.cancellation.send_replace(true);
    assert!(!shared.is_cancelled());
}

fn disconnected(shared: &SharedOwner, state: &RequestState) -> LookupFailure {
    let (sender, receiver) = std_mpsc::sync_channel::<Result<(), LookupFailure>>(1);
    drop(sender);
    receive_until(&receiver, state, Instant::now() + Duration::from_secs(30), shared)
        .expect_err("a disconnected response must fail")
}

#[test]
fn synchronous_disconnect_distinguishes_owner_loss_from_shutdown() {
    let (shared, _commands) = fixture();
    assert_eq!(disconnected(&shared, &RequestState::new(None)), LookupFailure::OwnerClosed);
    assert_eq!(shared.counters.snapshot().cancelled(), 0);
    wake_without_store(&shared);
    assert_eq!(disconnected(&shared, &RequestState::new(None)), LookupFailure::Cancelled);
    assert_eq!(shared.counters.snapshot().cancelled(), 1);
}

#[test]
fn aborted_native_task_and_disconnected_waiter_charge_one_cancellation() {
    for abort_first in [true, false] {
        let (shared, _commands) = fixture();
        let state = Arc::new(RequestState::new(None));
        let guard = AbortedNativeLookupGuard {
            shared: Arc::clone(&shared),
            state: Arc::clone(&state),
        };
        wake_without_store(&shared);
        let failure = if abort_first {
            drop(guard);
            assert_eq!(shared.counters.snapshot().cancelled(), 1);
            disconnected(&shared, &state)
        } else {
            let failure = disconnected(&shared, &state);
            drop(guard);
            failure
        };
        assert_eq!(failure, LookupFailure::Cancelled);
        assert_eq!(shared.counters.snapshot().cancelled(), 1);
    }
}

#[test]
fn sticky_owner_cancellation_precedes_an_expired_request() {
    let (shared, _commands) = fixture();
    let state = RequestState::new(Some(LookupContext {
        deadline: Instant::now(),
        cancellation: CancellationToken::new(),
        resolver_scope: None,
    }));
    wake_without_store(&shared);
    assert_eq!(disconnected(&shared, &state), LookupFailure::Cancelled);
    let report = shared.counters.snapshot();
    assert_eq!((report.cancelled(), report.timeouts()), (1, 0));
}

#[tokio::test]
async fn frontend_disconnect_checks_both_cancellation_sources() {
    for (stop_owner, stop_request, expected) in [
        (false, false, LookupFailure::OwnerClosed),
        (false, true, LookupFailure::Cancelled),
        (true, false, LookupFailure::Cancelled),
    ] {
        let (shared, mut commands) = fixture();
        let resolver = ConfiguredDnsResolver { shared: Arc::clone(&shared), native: None };
        let request = CancellationToken::new();
        let domain = DomainName::new("frontend.test").expect("valid domain");
        let scope = PlatformNetwork::default().network_authority().resolver_scope();
        let query = resolver.lookup_frontend_with_context(
            &domain, ResolveQuery::IPV4, Instant::now() + Duration::from_secs(30),
            &request, scope, None, None,
        );
        let disconnect = async {
            let command = commands.recv().await.expect("admitted frontend command");
            if stop_owner {
                wake_without_store(&shared);
            }
            if stop_request {
                request.cancel();
            }
            drop(command);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(biased; query, disconnect)
        }).await.expect("frontend disconnect must wake the waiter");
        assert_eq!(result.err(), Some(expected));
        assert_eq!(shared.counters.snapshot().cancelled(), usize::from(stop_owner || stop_request));
    }
}

#[tokio::test]
async fn terminal_accounting_survives_undelivered_lookup_and_dial() {
    let (shared, _commands) = fixture();
    let mut owner = OwnerState::new(PreparedDnsPlan::inactive(), Arc::clone(&shared.counters));
    let lookup = RequestState::new(None);
    let dial = RequestState::new(None);
    let (tx, rx) = std_mpsc::sync_channel(1);
    let response = LookupResponse::Legacy(tx);
    drop(rx);
    let (dial_tx, dial_rx) = std_mpsc::sync_channel(1);
    drop(dial_rx);
    // Duplicate publication attempts must lose the terminal CAS.
    for _ in 0..2 {
        owner.publish_lookup(
            &shared, &lookup, &response, LookupOutcome::failure(LookupFailure::Cancelled),
        ).await;
        owner.publish_dial(&shared, &dial, &dial_tx, DialOutcome {
            result: Err(LookupFailure::DeadlineExceeded),
            cache_actions: Vec::new(),
            bootstrap_actions: Vec::new(),
            doh_publication: None,
            evaluations: Vec::new(),
        }).await;
    }
    let report = shared.counters.snapshot();
    assert_eq!((report.cancelled(), report.timeouts()), (1, 1));
    assert_eq!((report.lookups_failed(), report.dials_failed()), (0, 0));
    assert_eq!((report.lookups_succeeded(), report.cache_inserts()), (0, 0));
}

#[test]
fn stopped_authority_is_not_a_stale_resolver_scope() {
    let platform = PlatformNetwork::default();
    let authority = platform.network_authority();
    let state = RequestState::new(Some(LookupContext {
        deadline: Instant::now() + Duration::from_secs(30),
        cancellation: CancellationToken::new(),
        resolver_scope: Some(authority.resolver_scope()),
    }));
    assert_eq!(request_network_failure(&platform, &state), None);
    authority.stop();
    assert_eq!(request_network_failure(&platform, &state), Some(LookupFailure::Cancelled));
}

#[tokio::test]
async fn late_publication_cannot_charge_a_second_failure_after_abandonment() {
    let (shared, _commands) = fixture();
    let mut owner = OwnerState::new(PreparedDnsPlan::inactive(), Arc::clone(&shared.counters));
    let state = RequestState::new(None);
    let (sender, receiver) = std_mpsc::sync_channel(1);
    assert!(state.abandon(LookupFailure::Cancelled, &shared.counters));
    let response = LookupResponse::Legacy(sender);
    owner.publish_lookup(
        &shared, &state, &response, LookupOutcome::failure(LookupFailure::DeadlineExceeded),
    ).await;
    assert_eq!(receiver.try_recv(), Err(std_mpsc::TryRecvError::Empty));
    let report = shared.counters.snapshot();
    assert_eq!((report.cancelled(), report.timeouts()), (1, 0));
    assert_eq!((report.lookups_failed(), report.cache_inserts()), (0, 0));
}

#[test]
fn closed_command_queue_counts_shutdown_but_not_unexpected_loss() {
    for shutdown in [false, true] {
        let (shared, commands) = fixture();
        drop(commands);
        if shutdown {
            wake_without_store(&shared);
        }
        let failure = shared.submit_lookup("closed.test".into(), ResolveQuery::IPV4)
            .expect_err("closed command queue");
        let expected = if shutdown { LookupFailure::Cancelled } else { LookupFailure::OwnerClosed };
        assert_eq!(failure, expected);
        let report = shared.counters.snapshot();
        assert_eq!(report.commands_rejected(), 1);
        assert_eq!(report.cancelled(), usize::from(shutdown));
    }
}

#[test]
fn request_cancellation_without_owner_stop_is_counted_on_abort() {
    let (shared, _commands) = fixture();
    let cancellation = CancellationToken::new();
    let state = Arc::new(RequestState::new(Some(LookupContext {
        deadline: Instant::now(),
        cancellation: cancellation.clone(),
        resolver_scope: None,
    })));
    let guard = AbortedNativeLookupGuard {
        state: Arc::clone(&state),
        shared: Arc::clone(&shared),
    };
    cancellation.cancel();
    drop(guard);
    assert_eq!(shared.counters.snapshot().cancelled(), 1);
    assert_eq!(disconnected(&shared, &state), LookupFailure::Cancelled);
    let report = shared.counters.snapshot();
    assert_eq!((report.cancelled(), report.timeouts()), (1, 0));
}
