// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::{NetworkAuthority, NetworkInterfaceIdentity, NetworkPath, NetworkSourceSnapshot, PathId};
use crate::network_causal::{NetworkCancellationCause, NetworkCausalEventKind, NetworkOwnerKind};

fn path(incarnation: u64) -> NetworkPath {
    NetworkPath::new(PathId(1), None).with_interface_identity(NetworkInterfaceIdentity {
        interface_index: 1,
        luid: 1,
        guid: "00000000-0000-0000-0000-000000000001".into(),
        incarnation,
        source_epoch: 1,
    })
}

fn replace_path_incarnation(authority: &NetworkAuthority, sequence: u64) {
    authority
        .apply_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: sequence,
            default_ipv4: Some(PathId(1)),
            paths: vec![path(2)],
            resolver_view: 1,
        })
        .unwrap();
}

fn authority() -> NetworkAuthority {
    NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(1)),
        paths: vec![path(1)],
        resolver_view: 1,
    })
    .unwrap()
}

fn advance(authority: &NetworkAuthority, sequence: u64, view: u64) {
    authority
        .apply_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: sequence,
            default_ipv4: Some(PathId(1)),
            paths: vec![path(1)],
            resolver_view: view,
        })
        .unwrap();
}

fn scoped_lookup(
    parts: &ConfiguredNetworkParts,
    scope: crate::ResolverScope,
    domain: &str,
    cancellation: &CancellationToken,
) -> Result<Vec<IpAddr>, ResolveError> {
    scoped_resolver_lookup(&parts.resolver, scope, domain, cancellation)
}

fn scoped_resolver_lookup(
    resolver: &ConfiguredDnsResolver,
    scope: crate::ResolverScope,
    domain: &str,
    cancellation: &CancellationToken,
) -> Result<Vec<IpAddr>, ResolveError> {
    scoped_resolver_lookup_with_deadline(
        resolver,
        scope,
        domain,
        Instant::now() + Duration::from_secs(3),
        cancellation,
    )
}

fn scoped_resolver_lookup_with_deadline(
    resolver: &ConfiguredDnsResolver,
    scope: crate::ResolverScope,
    domain: &str,
    deadline: Instant,
    cancellation: &CancellationToken,
) -> Result<Vec<IpAddr>, ResolveError> {
    resolver.lookup_with_context_scoped(
        &DomainName::new(domain).unwrap(),
        ResolveQuery::IPV4,
        deadline,
        cancellation,
        Some(scope),
    )
}

struct PausedFullQueue {
    blocker: thread::JoinHandle<Result<Vec<IpAddr>, ResolveError>>,
    fillers: Vec<thread::JoinHandle<Result<Vec<IpAddr>, ResolveError>>>,
    release: std_mpsc::SyncSender<()>,
    admitted: usize,
}

fn pause_and_fill_owner(
    parts: &ConfiguredNetworkParts,
    scope: crate::ResolverScope,
) -> PausedFullQueue {
    // The owner can reach the publication hook before the sender increments
    // commands_admitted. Count the blocker from a stable pre-submit baseline.
    let admitted_before_blocker = parts
        .resolver
        .shared
        .counters
        .commands_admitted
        .load(Ordering::Acquire);
    let (reached, release) = pause_next_publication(parts);
    let blocker = thread::spawn({
        let resolver = parts.resolver.clone();
        move || {
            scoped_resolver_lookup_with_deadline(
                &resolver,
                scope,
                "queue-blocker.literal.test",
                Instant::now() + Duration::from_secs(30),
                &CancellationToken::new(),
            )
        }
    });
    reached.recv_timeout(Duration::from_secs(5)).unwrap();

    let mut fillers = Vec::with_capacity(COMMAND_QUEUE_CAPACITY);
    for index in 0..COMMAND_QUEUE_CAPACITY {
        fillers.push(thread::spawn({
            let resolver = parts.resolver.clone();
            move || {
                scoped_resolver_lookup_with_deadline(
                    &resolver,
                    scope,
                    &format!("queued-old-{index}.literal.test"),
                    Instant::now() + Duration::from_secs(30),
                    &CancellationToken::new(),
                )
            }
        }));
    }
    let admitted = admitted_before_blocker + 1 + COMMAND_QUEUE_CAPACITY;
    let fill_deadline = Instant::now() + Duration::from_secs(5);
    while parts
        .resolver
        .shared
        .counters
        .commands_admitted
        .load(Ordering::Acquire)
        < admitted
        && Instant::now() < fill_deadline
    {
        thread::sleep(Duration::from_millis(2));
    }
    let actual = parts
        .resolver
        .shared
        .counters
        .commands_admitted
        .load(Ordering::Acquire);
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    let available = parts.resolver.shared.commands.capacity();
    if actual != admitted || available != 0 {
        release.send(()).unwrap();
        let _ = blocker.join();
        for filler in fillers {
            let _ = filler.join();
        }
        let _ = parts.owner.finish();
        panic!(
            "owner queue did not reach capacity: expected {admitted}, got {actual}, free slots {available}"
        );
    }
    PausedFullQueue {
        blocker,
        fillers,
        release,
        admitted,
    }
}

fn drain_owner_after_release(parts: &ConfiguredNetworkParts, release: &std_mpsc::SyncSender<()>) {
    release.send(()).unwrap();
    let (drained, drained_receiver) = std_mpsc::sync_channel(1);
    let mut command = OwnerCommand::Drain { drained };
    let send_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match parts.resolver.shared.commands.try_send(command) {
            Ok(()) => break,
            Err(mpsc::error::TrySendError::Full(returned)) => {
                command = returned;
                assert!(
                    Instant::now() < send_deadline,
                    "drain command remained blocked"
                );
                thread::sleep(Duration::from_millis(2));
            }
            Err(mpsc::error::TrySendError::Closed(_)) => panic!("owner closed before drain"),
        }
    }
    drained_receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
}

fn observe_doh_retirement(fixture: &DohFixture) -> (usize, usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let peer_closes = fixture.peer_closes.load(Ordering::Acquire);
        let active = fixture.active_connections.load(Ordering::Acquire);
        if (peer_closes, active) == (1, 0) || Instant::now() >= deadline {
            return (peer_closes, active);
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn native_literal_doh_plan(fixture: &DohFixture) -> PreparedDnsPlan {
    prepare_native_dns(
        &serde_json::json!({
            "resolvers": [{
                "tag": "doh",
                "type": "https",
                "server": {"address": fixture.address.ip().to_string(), "port": fixture.address.port()},
                "settings": {"path": "/dns-query"},
                "padding": false,
                "tls": {"trust": {"caCerts": [fixture.ca_pem]}},
                "ipStrategy": "ipv4Only",
                "timeoutSecs": 2
            }],
            "final": "doh"
        })
        .to_string(),
    )
    .unwrap()
}

fn queue_full_doh_fixture() -> (PreparedDnsPlan, DohFixture, IpAddr) {
    let answer = "192.0.2.65".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = native_literal_doh_plan(&fixture);
    (plan, fixture, answer)
}

#[test]
fn normal_current_lookup_queue_full_still_retires_previous_doh_scope() {
    let (plan, fixture, answer) = queue_full_doh_fixture();
    let authority = authority();
    let parts = scoped_parts(&plan, &authority);
    let scope_a = authority.resolver_scope();
    let cancel = CancellationToken::new();
    assert_eq!(
        scoped_lookup(&parts, scope_a, "ready-a.literal.test", &cancel).unwrap(),
        vec![answer]
    );
    let queue = pause_and_fill_owner(&parts, scope_a);
    advance(&authority, 2, 3);
    let scope_c = authority.resolver_scope();
    let queue_full = scoped_lookup(
        &parts,
        scope_c,
        "current-c-queue-full.literal.test",
        &cancel,
    );
    let admitted_after_trigger = parts
        .resolver
        .shared
        .counters
        .commands_admitted
        .load(Ordering::Acquire);

    let PausedFullQueue {
        blocker,
        fillers,
        release,
        admitted,
    } = queue;
    drain_owner_after_release(&parts, &release);
    let blocker_result = blocker.join().unwrap();
    let filler_results = fillers
        .into_iter()
        .map(|filler| filler.join().unwrap())
        .collect::<Vec<_>>();
    let (peer_closes_before_finish, active_before_finish) = observe_doh_retirement(&fixture);
    let report = parts.owner.finish().unwrap();
    fixture.assert_healthy();

    assert_eq!(
        queue_full.unwrap_err(),
        ResolveError::failed(LookupFailure::QueueFull.message())
    );
    assert!(blocker_result.is_err());
    assert!(filler_results.iter().all(Result::is_err));
    assert_eq!(admitted_after_trigger, admitted);
    assert!(report.queue_saturation() > 0);
    assert_eq!(peer_closes_before_finish, 1);
    assert_eq!(active_before_finish, 0);
}

#[test]
fn late_old_scope_cannot_overwrite_merged_doh_reconcile_demand() {
    let (plan, fixture, answer) = queue_full_doh_fixture();
    let authority = authority();
    let parts = scoped_parts(&plan, &authority);
    let scope_a = authority.resolver_scope();
    let cancel = CancellationToken::new();
    assert_eq!(
        scoped_lookup(&parts, scope_a, "ready-a-merge.literal.test", &cancel).unwrap(),
        vec![answer]
    );
    let queue = pause_and_fill_owner(&parts, scope_a);
    advance(&authority, 2, 2);
    let scope_b = authority.resolver_scope();
    advance(&authority, 3, 3);
    let scope_c = authority.resolver_scope();

    let current_cancel = CancellationToken::new();
    current_cancel.cancel();
    let current_result = scoped_lookup(
        &parts,
        scope_c,
        "current-c-cancelled.literal.test",
        &current_cancel,
    );
    let late_cancel = CancellationToken::new();
    late_cancel.cancel();
    let late_old_result = scoped_lookup(
        &parts,
        scope_b,
        "late-b-cancelled.literal.test",
        &late_cancel,
    );
    let admitted_after_triggers = parts
        .resolver
        .shared
        .counters
        .commands_admitted
        .load(Ordering::Acquire);

    let PausedFullQueue {
        blocker,
        fillers,
        release,
        admitted,
    } = queue;
    drain_owner_after_release(&parts, &release);
    let blocker_result = blocker.join().unwrap();
    let filler_results = fillers
        .into_iter()
        .map(|filler| filler.join().unwrap())
        .collect::<Vec<_>>();
    let (peer_closes_before_finish, active_before_finish) = observe_doh_retirement(&fixture);
    parts.owner.finish().unwrap();
    fixture.assert_healthy();

    assert_eq!(current_result.unwrap_err(), ResolveError::Cancelled);
    assert_eq!(late_old_result.unwrap_err(), ResolveError::Cancelled);
    assert!(blocker_result.is_err());
    assert!(filler_results.iter().all(Result::is_err));
    assert_eq!(admitted_after_triggers, admitted);
    assert_eq!(peer_closes_before_finish, 1);
    assert_eq!(active_before_finish, 0);
}

struct RequireNetworkPath;
impl crate::PlatformSocketPolicy for RequireNetworkPath {
    fn requires_network_path(&self) -> bool {
        true
    }

    fn protect(
        &self,
        descriptor: crate::PlatformSocketDescriptor,
        socket: crate::PlatformSocketRef<'_>,
    ) -> Result<(), crate::PlatformPolicyError> {
        crate::PlatformSocketPolicy::protect(&crate::AllowAllSocketPolicy, descriptor, socket)
    }
}

fn scoped_parts(
    plan: &PreparedDnsPlan,
    authority: &NetworkAuthority,
) -> ConfiguredNetworkParts {
    let platform = PlatformNetwork::new(
        Arc::new(RequireNetworkPath),
        crate::PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority.clone());
    spawn_configured_network_with_platform(plan, platform).unwrap()
}

fn assert_transition_boundaries(
    fixture: &DohFixture,
    accepts: usize,
    peer_closes: usize,
) {
    wait_for_atomic(
        &fixture.peer_closes,
        peer_closes,
        "old scoped DoH peer did not close",
    );
    wait_for_atomic_value(
        &fixture.active_connections,
        1,
        "old scoped DoH connection did not finish retiring",
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), accepts);
    assert_eq!(fixture.peer_closes.load(Ordering::Acquire), peer_closes);
}

#[test]
fn literal_doh_a_b_c_retire_old_slots_drivers_and_sockets_before_owner_finish() {
    let answer = "192.0.2.61".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = native_literal_doh_plan(&fixture);
    let authority = authority();
    let parts = scoped_parts(&plan, &authority);
    let cancel = CancellationToken::new();
    for (sequence, view, label) in [
        (1_u64, 1_u64, "a"),
        (2_u64, 2_u64, "b"),
        (3_u64, 3_u64, "c"),
    ] {
        let scope = authority.resolver_scope();
        assert_eq!(
            scoped_lookup(
                &parts,
                scope,
                &format!("first-{label}.literal.test"),
                &cancel
            )
            .unwrap(),
            vec![answer]
        );
        assert_eq!(
            scoped_lookup(
                &parts,
                scope,
                &format!("second-{label}.literal.test"),
                &cancel
            )
            .unwrap(),
            vec![answer]
        );
        assert_transition_boundaries(
            &fixture,
            usize::try_from(view).unwrap(),
            usize::try_from(view - 1).unwrap(),
        );
        if view < 3 {
            advance(&authority, sequence + 1, view + 1);
        }
    }
    let old_scope = authority.resolver_scope();
    advance(&authority, 4, 4);
    assert!(scoped_lookup(&parts, old_scope, "old-admission.literal.test", &cancel).is_err());
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 3);
    assert_eq!(parts.owner.finish().unwrap().configured_tcp_connects(), 3);
    fixture.assert_healthy();
}

#[test]
fn static_hosts_doh_a_b_c_preserve_static_address_but_retire_physical_history() {
    let answer = "192.0.2.62".parse().unwrap();
    let fixture = DohFixture::spawn_domain(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = prepare_native_dns(
        &serde_json::json!({
            "resolvers": [
                {
                    "tag": "static-hosts",
                    "type": "hosts",
                    "settings": {"entries": {"resolver.test": ["127.0.0.1"]}}
                },
                {
                    "tag": "doh",
                    "type": "https",
                    "server": {"address": "resolver.test", "port": fixture.address.port()},
                    "settings": {"path": "/dns-query"},
                    "padding": false,
                    "tls": {"serverName": "resolver.test", "trust": {"caCerts": [fixture.ca_pem]}},
                    "dial": {"domainResolver": "static-hosts"},
                    "ipStrategy": "ipv4Only",
                    "timeoutSecs": 2
                }
            ],
            "final": "doh"
        })
        .to_string(),
    )
    .unwrap();
    let static_identity = plan.hosts.clone();
    let authority = authority();
    let parts = scoped_parts(&plan, &authority);
    let cancel = CancellationToken::new();
    for (sequence, view, label) in [
        (1_u64, 1_u64, "a"),
        (2_u64, 2_u64, "b"),
        (3_u64, 3_u64, "c"),
    ] {
        let scope = authority.resolver_scope();
        for prefix in ["first", "second"] {
            assert_eq!(
                scoped_lookup(
                    &parts,
                    scope,
                    &format!("{prefix}-{label}.static-doh.test"),
                    &cancel
                )
                .unwrap(),
                vec![answer]
            );
        }
        assert_transition_boundaries(
            &fixture,
            usize::try_from(view).unwrap(),
            usize::try_from(view - 1).unwrap(),
        );
        assert!(Arc::ptr_eq(&plan.hosts, &static_identity));
        if view < 3 {
            advance(&authority, sequence + 1, view + 1);
        }
    }
    assert_eq!(parts.owner.finish().unwrap().configured_tcp_connects(), 3);
    wait_for_atomic_value(&fixture.active_connections, 0, "DoH connection did not close");
    fixture.assert_healthy();
}

#[test]
fn cancelled_current_and_late_old_reconcile_do_not_leave_or_injure_scoped_connections() {
    let answer = "192.0.2.63".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = native_literal_doh_plan(&fixture);
    let authority = authority();
    let parts = scoped_parts(&plan, &authority);
    let scope_a = authority.resolver_scope();
    let cancel = CancellationToken::new();
    assert_eq!(
        scoped_lookup(&parts, scope_a, "before-cancel.literal.test", &cancel).unwrap(),
        vec![answer]
    );
    advance(&authority, 2, 2);
    let scope_b = authority.resolver_scope();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert_eq!(
        scoped_lookup(
            &parts,
            scope_b,
            "cancelled-current.literal.test",
            &cancelled
        )
        .unwrap_err(),
        ResolveError::Cancelled
    );
    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "cancelled current scope did not retire A",
    );
    wait_for_atomic_value(&fixture.active_connections, 0, "DoH connection did not retire");
    assert_eq!(
        scoped_lookup(&parts, scope_b, "valid-b.literal.test", &cancel).unwrap(),
        vec![answer]
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    let late_old = scoped_lookup(&parts, scope_a, "late-old.literal.test", &cancelled);
    assert!(late_old.is_err());
    assert_eq!(fixture.peer_closes.load(Ordering::Acquire), 1);
    assert_eq!(
        scoped_lookup(&parts, scope_b, "still-valid-b.literal.test", &cancel).unwrap(),
        vec![answer]
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    assert_eq!(fixture.active_connections.load(Ordering::Acquire), 1);
    parts.owner.finish().unwrap();
    wait_for_atomic_value(&fixture.active_connections, 0, "DoH connection did not close");
    fixture.assert_healthy();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "one ordered real-owner admission and cancellation scenario"
)]
fn admitted_then_cancelled_current_lookup_still_retires_previous_scope() {
    let answer = "192.0.2.64".parse().unwrap();
    let fixture = DohFixture::spawn(DohBehavior::Answer {
        address: answer,
        ttl: 60,
    });
    let plan = native_literal_doh_plan(&fixture);
    let authority = authority();
    let parts = scoped_parts(&plan, &authority);
    let scope_a = authority.resolver_scope();
    let cancel = CancellationToken::new();
    assert_eq!(
        scoped_lookup(
            &parts,
            scope_a,
            "before-admitted-cancel.literal.test",
            &cancel
        )
        .unwrap(),
        vec![answer]
    );

    let (reached, release) = pause_next_publication(&parts);
    let blocker = thread::spawn({
        let resolver = parts.resolver.clone();
        let cancellation = cancel.clone();
        move || {
            scoped_resolver_lookup(
                &resolver,
                scope_a,
                "publication-blocker.literal.test",
                &cancellation,
            )
        }
    });
    reached.recv_timeout(Duration::from_secs(3)).unwrap();
    replace_path_incarnation(&authority, 2);
    let scope_b = authority.resolver_scope();
    let abandoned_cancel = CancellationToken::new();
    let abandoned = thread::spawn({
        let resolver = parts.resolver.clone();
        let cancellation = abandoned_cancel.clone();
        move || {
            scoped_resolver_lookup(
                &resolver,
                scope_b,
                "admitted-then-cancelled.literal.test",
                &cancellation,
            )
        }
    });
    let admission_deadline = Instant::now() + Duration::from_secs(3);
    while parts
        .resolver
        .shared
        .counters
        .commands_admitted
        .load(Ordering::Acquire)
        < 3
        && Instant::now() < admission_deadline
    {
        thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        parts
            .resolver
            .shared
            .counters
            .commands_admitted
            .load(Ordering::Acquire),
        3
    );
    abandoned_cancel.cancel();
    assert_eq!(
        abandoned.join().unwrap().unwrap_err(),
        ResolveError::Cancelled
    );
    *lock_recover(&parts.resolver.shared.publication_test_hook) = None;
    release.send(()).unwrap();
    assert!(
        blocker.join().unwrap().is_err(),
        "stale blocker must not publish after A to B"
    );

    wait_for_atomic(
        &fixture.peer_closes,
        1,
        "admitted then cancelled current scope did not retire A",
    );
    wait_for_atomic_value(&fixture.active_connections, 0, "DoH connection did not retire");
    let drop_deadline = Instant::now() + Duration::from_secs(1);
    let causal = loop {
        let causal = authority.network_causal_events(0, 512);
        let has_drop = causal.events.iter().any(|event| {
            event.kind == NetworkCausalEventKind::LeaseDropped
                && causal.events.iter().any(|sel| {
                    sel.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
                        && sel.source_sequence == Some(2)
                        && sel.lease_id == event.lease_id
                })
        });
        if has_drop || Instant::now() >= drop_deadline {
            break causal;
        }
        thread::sleep(Duration::from_millis(5));
    };
    assert!(causal.complete && !causal.gap);
    let selected: Vec<_> = causal.events.iter().filter(|event| {
        event.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
            && event.source_sequence == Some(2)
    }).collect();
    assert_eq!(selected.len(), 1, "{causal:#?}");
    let old_lease = selected[0].lease_id.unwrap();
    let signal = causal.events.iter().find(|event| {
        event.kind == NetworkCausalEventKind::CancellationSignalled
            && event.lease_id == Some(old_lease)
    }).unwrap();
    assert_eq!(signal.cause, Some(NetworkCancellationCause::SourceSnapshot));
    assert_eq!(signal.first_effective, Some(true));
    assert!(causal.events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::OwnerCancellationObserved
            && event.lease_id == Some(old_lease)
            && event.owner == Some(NetworkOwnerKind::ConfiguredDoh)
            && event.related_event == Some(signal.event_sequence)
    }));
    assert!(causal.events.iter().any(|event| event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == Some(old_lease)));
    assert_eq!(
        scoped_lookup(
            &parts,
            scope_b,
            "valid-after-admitted-cancel.literal.test",
            &cancel
        )
        .unwrap(),
        vec![answer]
    );
    assert_eq!(fixture.accepts.load(Ordering::Acquire), 2);
    parts.owner.finish().unwrap();
    wait_for_atomic_value(&fixture.active_connections, 0, "DoH connection did not close");
    fixture.assert_healthy();
}

