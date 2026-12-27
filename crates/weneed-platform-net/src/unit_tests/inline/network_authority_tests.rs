// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;

use super::*;
use crate::{
    NETWORK_CAUSAL_EVENT_CAPACITY, NETWORK_CAUSAL_EXPORT_LIMIT, NetworkCausalEvent,
    PlatformNetwork, PlatformNetworkPurpose,
};

fn path(id: u64, octet: u8) -> NetworkPath {
    NetworkPath::new(
        PathId(id),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, octet))),
    )
}

fn snapshot(
    epoch: u64,
    sequence: u64,
    default: u64,
    paths: Vec<NetworkPath>,
    resolver_view: u64,
) -> NetworkSourceSnapshot {
    NetworkSourceSnapshot {
        source_epoch: epoch,
        accepted_sequence: sequence,
        default_ipv4: Some(PathId(default)),
        paths,
        resolver_view,
    }
}

fn authority() -> NetworkAuthority {
    NetworkAuthority::from_snapshot(snapshot(1, 1, 1, vec![path(1, 1), path(2, 2)], 1)).unwrap()
}

#[test]
fn deferred_connect_can_publish_inside_an_admitted_poll() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().expect("initial selection"))
        .expect("register candidate");
    let (tx, rx) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        let result = authority.with_establishment_admission(Some(&lease), Some(lease.scope()), || {
            authority.publish_candidate(&lease)
        });
        tx.send(result).expect("publication observer");
    });
    let outcome = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("deferred publication must not reacquire the outer poll's registry lock");
    worker.join().expect("admission worker");
    assert_eq!(outcome, Ok(Ok(())));
}

#[test]
fn publication_distinguishes_current_establishment_from_a_retained_binding() {
    let network = authority();
    let lease = network
        .commit_candidate(network.begin_candidate().expect("initial selection"))
        .expect("register candidate");
    let other = authority();
    assert_eq!(
        other.publish_candidate(&lease),
        Err(NetworkAdmissionError::StaleCandidate)
    );
    network
        .apply_snapshot(snapshot(1, 2, 2, vec![path(1, 1), path(2, 2)], 1))
        .expect("select another usable path");
    assert_eq!(network.with_path_lease_admission(&lease, || ()), Ok(()));
    assert_eq!(
        network.publish_candidate(&lease),
        Err(NetworkAdmissionError::StaleCandidate)
    );
    network.stop();
    assert_eq!(network.publish_candidate(&lease), Err(NetworkAdmissionError::Stopped));
}

#[test]
fn reappearing_binding_cannot_readmit_a_selected_lease_before_signal() {
    let network = authority();
    let lease = network
        .commit_candidate(network.begin_candidate().expect("selected path"))
        .expect("register old binding");
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let retiring = network.clone();
    let worker = thread::spawn(move || {
        retiring.apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1))
    });
    assert_eq!(
        entered.recv_timeout(Duration::from_secs(15)).expect("begin path revocation"),
        NetworkCancellationCause::SourceSnapshot
    );
    network
        .apply_snapshot(snapshot(1, 3, 1, vec![path(1, 1), path(2, 2)], 1))
        .expect("restore the physical binding");
    let replacement = network
        .commit_candidate(network.begin_candidate().expect("replacement path"))
        .expect("register replacement binding");
    assert!(!lease.is_cancelled());
    assert!(lease.is_revoked());
    assert!(!replacement.is_revoked());
    lease.observe_cancellation(NetworkOwnerKind::RawIo);
    assert!(!all_causal_events(&network).iter().any(|event| {
        event.kind == NetworkCausalEventKind::OwnerCancellationObserved
            && event.lease_id == Some(lease.id())
    }));
    let stale = network.with_path_lease_admission(&lease, || ());
    let current = network.with_path_lease_admission(&replacement, || ());
    release.send(()).expect("allow cancellation");
    worker.join().expect("update thread").expect("remove old path");
    assert_eq!(stale, Err(NetworkAdmissionError::StaleCandidate));
    assert_eq!(current, Ok(()));
    assert!(lease.is_cancelled());
    assert!(!replacement.is_cancelled());
}

#[test]
fn update_before_commit_rejects_the_old_candidate() {
    let authority = authority();
    let candidate = authority.begin_candidate().unwrap();
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(1, 1), path(2, 2)], 1))
        .unwrap();
    assert_eq!(
        authority.commit_candidate(candidate).unwrap_err(),
        NetworkAdmissionError::StaleCandidate
    );
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[test]
fn commit_before_update_is_managed_and_default_change_retains_the_lease() {
    let authority = authority();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.publish_candidate(&old).unwrap();
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(1, 1), path(2, 2)], 1))
        .unwrap();
    assert!(!old.is_cancelled());
    assert_eq!(
        authority.admit_follow_default(&old).unwrap_err(),
        NetworkAdmissionError::StaleCandidate
    );
    let new = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    assert_eq!(new.path().id, PathId(2));
    assert_eq!(authority.snapshot().active_leases, 2);
    drop((old, new));
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[test]
fn invalidating_one_path_resets_only_its_leases() {
    let authority = authority();
    let first = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.publish_candidate(&first).unwrap();
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(1, 1), path(2, 2)], 1))
        .unwrap();
    let second = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.publish_candidate(&second).unwrap();
    let outcome = authority
        .apply_snapshot(snapshot(1, 3, 2, vec![path(2, 2)], 1))
        .unwrap();
    assert_eq!(outcome.invalidated_paths, vec![PathId(1)]);
    assert!(first.is_cancelled());
    assert!(!second.is_cancelled());
}

#[test]
fn address_removal_invalidates_only_the_lost_binding_on_a_live_path() {
    let authority =
        NetworkAuthority::from_snapshot(snapshot(1, 1, 1, vec![path(1, 2), path(2, 3)], 1))
            .unwrap();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let aborts = Arc::new(AtomicU64::new(0));
    let observed = Arc::clone(&aborts);
    old.register_abort(move || {
        observed.fetch_add(1, Ordering::Relaxed);
    });
    let old_address = old.path().local_address.unwrap();
    authority
        .apply_snapshot(snapshot(
            1,
            2,
            1,
            vec![
                path(1, 1).with_additional_local_addresses(vec![old_address]),
                path(2, 3),
            ],
            1,
        ))
        .unwrap();
    assert!(
        !old.is_cancelled(),
        "a usable unselected binding must survive"
    );
    let new = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let outcome = authority
        .apply_snapshot(snapshot(1, 3, 1, vec![path(1, 1), path(2, 3)], 1))
        .unwrap();
    assert_eq!(outcome.invalidated_paths, vec![PathId(1)]);
    assert!(old.is_cancelled());
    assert!(!new.is_cancelled());
    assert_eq!(aborts.load(Ordering::Relaxed), 1);
    authority
        .apply_snapshot(snapshot(
            1,
            4,
            1,
            vec![
                path(1, 1).with_additional_local_addresses(vec![old_address]),
                path(2, 3),
            ],
            1,
        ))
        .unwrap();
    assert!(
        old.is_cancelled(),
        "a returning address cannot revive a retired lease"
    );
    assert!(!new.is_cancelled());
    assert_eq!(aborts.load(Ordering::Relaxed), 1);
}

#[test]
fn publication_and_stop_reject_late_candidates() {
    let authority = authority();
    let old = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(1, 1), path(2, 2)], 1))
        .unwrap();
    assert_eq!(
        authority.publish_candidate(&old).unwrap_err(),
        NetworkAdmissionError::StaleCandidate
    );
    let current = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.stop();
    assert!(current.is_cancelled());
    assert_eq!(
        authority.publish_candidate(&current).unwrap_err(),
        NetworkAdmissionError::Stopped
    );
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::Stopped
    );
}

#[test]
fn stale_epochs_sequences_and_resolver_answers_cannot_publish() {
    let authority = authority();
    let scope = authority.resolver_scope();
    let stale = authority
        .apply_snapshot(snapshot(1, 1, 2, vec![path(1, 1), path(2, 2)], 9))
        .unwrap();
    assert!(!stale.accepted);
    authority
        .apply_snapshot(snapshot(1, 2, 1, vec![path(1, 1), path(2, 2)], 2))
        .unwrap();
    assert_eq!(
        authority
            .publish_resolution(scope, vec![path(1, 1)])
            .unwrap_err(),
        NetworkAdmissionError::StaleResolverScope
    );
    let current = authority.resolver_scope();
    assert_eq!(authority.publish_resolution(current, 42).unwrap(), 42);
    authority.stop();
    assert_eq!(
        authority.publish_resolution(current, 43).unwrap_err(),
        NetworkAdmissionError::Stopped
    );
}

struct TestSource {
    snapshot: Mutex<NetworkSourceSnapshot>,
    stopped: AtomicBool,
}
impl NetworkSource for TestSource {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        Ok(self.snapshot.lock().unwrap().clone())
    }
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
    }
}

#[test]
fn network_source_drives_instance_authority_updates_and_shutdown() {
    let source = Arc::new(TestSource {
        snapshot: Mutex::new(snapshot(7, 1, 1, vec![path(1, 1)], 1)),
        stopped: AtomicBool::new(false),
    });
    let authority = NetworkAuthority::from_source(source.clone()).unwrap();
    *source.snapshot.lock().unwrap() = snapshot(7, 2, 1, vec![path(1, 3)], 2);
    authority.refresh_from_source().unwrap();
    assert_eq!(
        authority.begin_candidate().unwrap().path().local_address,
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3)))
    );
    authority.stop();
    assert!(source.stopped.load(Ordering::Acquire));
}

#[test]
fn physical_direct_binds_new_selection_and_only_invalidates_its_own_tcp() {
    let authority = authority();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut peers = Vec::new();
        let mut streams = Vec::new();
        for _ in 0..2 {
            let (stream, peer) = listener.accept().unwrap();
            peers.push(peer.ip());
            streams.push(stream);
        }
        for stream in &mut streams {
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
        }
        for _ in 0..2 {
            let mut first = [0; 4];
            streams[0].read_exact(&mut first).unwrap();
            streams[0].write_all(&first).unwrap();
        }
        let mut second = [0; 4];
        let second_result = streams[1].read_exact(&mut second);
        (peers, streams, second_result)
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let cancellation = CancellationToken::new();
    let (mut old_stream, old_lease) = platform
        .connect_tcp_with_lease(
            PlatformNetworkPurpose::FreedomTcp,
            address,
            None,
            deadline,
            Duration::from_millis(10),
            &cancellation,
        )
        .unwrap();
    let abort = old_stream.try_clone().unwrap();
    old_lease.register_abort(move || {
        let _ = abort.shutdown(Shutdown::Both);
    });
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(1, 1), path(2, 2)], 1))
        .unwrap();
    let (new_stream, new_lease) = platform
        .connect_tcp_with_lease(
            PlatformNetworkPurpose::FreedomTcp,
            address,
            None,
            deadline,
            Duration::from_millis(10),
            &cancellation,
        )
        .unwrap();
    let abort = new_stream.try_clone().unwrap();
    new_lease.register_abort(move || {
        let _ = abort.shutdown(Shutdown::Both);
    });
    old_stream.write_all(b"old!").unwrap();
    let mut echo = [0; 4];
    old_stream.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"old!");
    authority
        .apply_snapshot(snapshot(1, 3, 1, vec![path(1, 1)], 1))
        .unwrap();
    assert!(new_lease.is_cancelled());
    assert!(!old_lease.is_cancelled());
    old_stream.write_all(b"live").unwrap();
    old_stream.read_exact(&mut echo).unwrap();
    assert_eq!(&echo, b"live");
    let (peers, _streams, second_result) = server.join().unwrap();
    assert_eq!(peers[0], IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(peers[1], IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    assert!(second_result.is_err());
    drop((old_stream, new_stream, old_lease, new_lease));
    assert_eq!(authority.snapshot().active_leases, 0);
}
#[test]
fn sequence_only_refresh_preserves_resource_scope_and_parent_admission() {
    let authority = authority();
    let scope = authority.resolver_scope();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let before = authority.snapshot();
    let outcome = authority
        .apply_snapshot(snapshot(1, 2, 1, vec![path(1, 1), path(2, 2)], 1))
        .unwrap();
    assert!(outcome.accepted);
    assert!(!outcome.selection_changed);
    assert_eq!(authority.resolver_scope(), scope);
    authority.publish_candidate(&lease).unwrap();
    authority.admit_follow_default(&lease).unwrap();
    assert_eq!(authority.publish_resolution(scope, 42).unwrap(), 42);
    let after = authority.snapshot();
    assert_eq!(after.accepted_sequence, 2);
    assert_eq!(after.selection_version, before.selection_version);
    assert_eq!(after.path_version, before.path_version);
    assert_eq!(after.resolver_version, before.resolver_version);
}

#[test]
fn equal_numeric_versions_do_not_allow_cross_authority_tokens() {
    let first = authority();
    let second =
        NetworkAuthority::from_snapshot(snapshot(1, 1, 2, vec![path(1, 1), path(2, 2)], 1))
            .unwrap();
    assert!(
        second
            .commit_candidate(first.begin_candidate().unwrap())
            .is_err()
    );
    assert!(
        second
            .publish_resolution(first.resolver_scope(), 1)
            .is_err()
    );
    let foreign_lease = first
        .commit_candidate(first.begin_candidate().unwrap())
        .unwrap();
    assert!(second.publish_candidate(&foreign_lease).is_err());
    assert!(second.admit_follow_default(&foreign_lease).is_err());
    let local = second
        .commit_candidate(second.begin_candidate().unwrap())
        .unwrap();
    second.publish_candidate(&local).unwrap();
    second.admit_follow_default(&local).unwrap();
    let clone = second.clone();
    clone.publish_candidate(&local).unwrap();
    clone
        .publish_resolution(second.resolver_scope(), 2)
        .unwrap();
}

#[test]
fn weak_upgrade_holds_every_temporary_arc_until_after_the_state_lock() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let (upgraded, release) = authority.arm_weak_upgrade_probe_for_test();
    let updating = authority.clone();
    let update = thread::spawn(move || {
        updating.apply_snapshot(snapshot(1, 2, 1, vec![path(1, 1), path(2, 2)], 1))
    });
    upgraded.recv_timeout(Duration::from_secs(3)).unwrap();
    drop(lease);
    release.send(()).unwrap();
    update.join().unwrap().unwrap();
    let checking = authority.clone();
    let (done_tx, done) = mpsc::sync_channel(1);
    let checker = thread::spawn(move || {
        assert_eq!(checking.snapshot().active_leases, 0);
        checking.stop();
        done_tx.send(()).unwrap();
    });
    done.recv_timeout(Duration::from_secs(3)).unwrap();
    checker.join().unwrap();
}
#[test]
fn conflicting_send_through_is_rejected_before_socket_creation() {
    let authority =
        NetworkAuthority::from_snapshot(snapshot(1, 1, 1, vec![path(1, 1)], 1)).unwrap();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let result = platform.connect_tcp_with_lease(
        PlatformNetworkPurpose::FreedomTcp,
        listener.local_addr().unwrap(),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
        std::time::Instant::now() + Duration::from_secs(3),
        Duration::from_millis(10),
        &CancellationToken::new(),
    );
    assert!(matches!(
        result,
        Err(crate::PlatformNetworkError::SourceSelectionConflict)
    ));
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(authority.snapshot().active_leases, 0);
}
fn test_identity(id: u64, incarnation: u64, source_epoch: u64) -> NetworkInterfaceIdentity {
    NetworkInterfaceIdentity {
        interface_index: u32::try_from(id).unwrap().checked_add(10).unwrap(),
        luid: id,
        guid: format!("{id:08x}-0000-4000-8000-000000000000"),
        incarnation,
        source_epoch,
    }
}

fn identified_path(id: u64, octet: u8) -> NetworkPath {
    path(id, octet).with_interface_identity(test_identity(id, 1, 1))
}

#[test]
fn unrelated_path_change_preserves_stable_selection_and_parent_scope() {
    let authority = NetworkAuthority::from_snapshot(snapshot(
        1,
        1,
        2,
        vec![
            identified_path(1, 1),
            identified_path(2, 2),
            identified_path(3, 3),
        ],
        7,
    ))
    .unwrap();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let scope = authority.resolver_scope();
    let outcome = authority
        .apply_snapshot(snapshot(
            1,
            2,
            2,
            vec![identified_path(1, 9), identified_path(2, 2)],
            7,
        ))
        .unwrap();
    assert!(outcome.accepted);
    assert_eq!(authority.resolver_scope(), scope);
    authority.publish_candidate(&lease).unwrap();
    authority.admit_follow_default(&lease).unwrap();
    assert!(!lease.is_cancelled());
}

#[test]
fn one_observation_atomically_revokes_multiple_old_bindings_only() {
    let authority = NetworkAuthority::from_snapshot(snapshot(
        1,
        1,
        1,
        vec![
            identified_path(1, 1),
            identified_path(2, 2),
            identified_path(3, 3),
        ],
        7,
    ))
    .unwrap();
    let first = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority
        .apply_snapshot(snapshot(
            1,
            2,
            3,
            vec![
                identified_path(1, 1),
                identified_path(2, 2),
                identified_path(3, 3),
            ],
            7,
        ))
        .unwrap();
    let third = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority
        .apply_snapshot(snapshot(
            1,
            3,
            2,
            vec![
                identified_path(1, 1),
                identified_path(2, 2),
                identified_path(3, 3),
            ],
            7,
        ))
        .unwrap();
    let stable = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let stable_scope = authority.resolver_scope();
    let outcome = authority
        .revoke_confirmed_bindings(vec![
            ConfirmedBindingLoss {
                interface_identity: test_identity(1, 1, 1),
                local_address: Ipv4Addr::LOCALHOST,
                source_epoch: 1,
                observed_sequence: 4,
            },
            ConfirmedBindingLoss {
                interface_identity: test_identity(3, 1, 1),
                local_address: Ipv4Addr::new(127, 0, 0, 3),
                source_epoch: 1,
                observed_sequence: 4,
            },
        ])
        .unwrap();
    assert!(outcome.accepted);
    assert_eq!(outcome.confirmed_binding_losses, 2);
    assert_eq!(outcome.invalidated_paths, vec![PathId(1), PathId(3)]);
    assert!(first.is_cancelled() && third.is_cancelled());
    assert!(!stable.is_cancelled());
    assert_eq!(authority.resolver_scope(), stable_scope);
    authority.publish_candidate(&stable).unwrap();
    authority.admit_follow_default(&stable).unwrap();
    assert_eq!(authority.snapshot().last_confirmed_binding_losses.len(), 2);
}

fn all_causal_events(authority: &NetworkAuthority) -> Vec<NetworkCausalEvent> {
    let mut cursor = 0;
    let mut events = Vec::new();
    loop {
        let batch = authority.network_causal_events(cursor, NETWORK_CAUSAL_EXPORT_LIMIT);
        assert!(!batch.gap, "test event ring must not lose evidence");
        if batch.events.is_empty() {
            break;
        }
        cursor = batch.events.last().unwrap().event_sequence;
        events.extend(batch.events);
        if !batch.truncated {
            break;
        }
    }
    events
}

fn event(
    events: &[NetworkCausalEvent],
    kind: NetworkCausalEventKind,
    lease_id: u64,
) -> &NetworkCausalEvent {
    events
        .iter()
        .find(|event| event.kind == kind && event.lease_id == Some(lease_id))
        .unwrap_or_else(|| panic!("missing {kind:?} for lease {lease_id}"))
}

#[tokio::test]
async fn source_cancellation_chain_links_fact_signal_abort_owner_and_drop() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let lease_id = lease.id();
    let aborts = Arc::new(AtomicU64::new(0));
    let observed = Arc::clone(&aborts);
    lease.register_abort(move || {
        observed.fetch_add(1, Ordering::AcqRel);
    });
    let waiting = lease.clone();
    let owner = tokio::spawn(async move {
        waiting.cancelled_by(NetworkOwnerKind::RawIo).await;
    });
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1))
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), owner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(aborts.load(Ordering::Acquire), 1);
    drop(lease);
    let events = all_causal_events(&authority);
    let accepted = events
        .iter()
        .find(|event| {
            event.kind == NetworkCausalEventKind::SourceAccepted
                && event.source_sequence == Some(2)
        })
        .unwrap();
    let selected = event(
        &events,
        NetworkCausalEventKind::LeaseSelectedForCancellation,
        lease_id,
    );
    let signal = event(
        &events,
        NetworkCausalEventKind::CancellationSignalled,
        lease_id,
    );
    let taken = event(&events, NetworkCausalEventKind::AbortTaken, lease_id);
    let invoked = event(&events, NetworkCausalEventKind::AbortInvoked, lease_id);
    let returned = event(&events, NetworkCausalEventKind::AbortReturned, lease_id);
    let owner = event(
        &events,
        NetworkCausalEventKind::OwnerCancellationObserved,
        lease_id,
    );
    let dropped = event(&events, NetworkCausalEventKind::LeaseDropped, lease_id);
    assert_eq!(selected.related_event, Some(accepted.event_sequence));
    assert_eq!(
        selected.cause,
        Some(NetworkCancellationCause::SourceSnapshot)
    );
    assert_eq!(signal.related_event, Some(selected.event_sequence));
    assert_eq!(signal.first_effective, Some(true));
    assert!(signal.event_sequence > accepted.event_sequence);
    assert!(taken.event_sequence > signal.event_sequence);
    assert_eq!(invoked.related_event, Some(signal.event_sequence));
    assert!(returned.event_sequence > invoked.event_sequence);
    assert_eq!(owner.related_event, Some(signal.event_sequence));
    assert!(owner.event_sequence > signal.event_sequence);
    assert!(dropped.event_sequence > signal.event_sequence);
    assert!(events.windows(2).all(|pair| {
        pair[0].event_sequence < pair[1].event_sequence
            && pair[0].recorded_monotonic_nanos <= pair[1].recorded_monotonic_nanos
    }));
    assert!(
        events
            .iter()
            .all(|event| event.monotonic_nanos <= event.recorded_monotonic_nanos)
    );
}

#[test]
fn external_token_cancel_without_owner_observation_is_not_source_first() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    lease.cancellation_token().cancel();
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1))
        .unwrap();
    lease.observe_cancellation(NetworkOwnerKind::RawIo);
    let events = all_causal_events(&authority);
    let signal = event(
        &events,
        NetworkCausalEventKind::CancellationSignalled,
        lease.id(),
    );
    let owner = event(
        &events,
        NetworkCausalEventKind::OwnerCancellationObserved,
        lease.id(),
    );
    assert_eq!(signal.first_effective, Some(false));
    assert_eq!(owner.cause, Some(NetworkCancellationCause::Unknown));
    assert_eq!(owner.related_event, None);
}

#[test]
fn cancellation_waker_can_synchronously_register_a_late_abort() {
    use std::future::Future;
    use std::task::{Context, Wake, Waker};
    struct ReentrantWake {
        lease: PathLease,
        aborts: Arc<AtomicU64>,
    }
    impl Wake for ReentrantWake {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            let aborts = Arc::clone(&self.aborts);
            self.lease.register_abort(move || {
                aborts.fetch_add(1, Ordering::AcqRel);
            });
        }
    }
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let aborts = Arc::new(AtomicU64::new(0));
    let token = lease.cancellation_token();
    let waker = Waker::from(Arc::new(ReentrantWake {
        lease: lease.clone(),
        aborts: Arc::clone(&aborts),
    }));
    let mut future = std::pin::pin!(token.cancelled());
    assert!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1))
        .unwrap();
    assert_eq!(aborts.load(Ordering::Acquire), 1);
    assert!(
        future
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_ready()
    );
    let events = all_causal_events(&authority);
    let signal = event(
        &events,
        NetworkCausalEventKind::CancellationSignalled,
        lease.id(),
    );
    let abort = event(&events, NetworkCausalEventKind::AbortInvoked, lease.id());
    assert_eq!(signal.first_effective, Some(true));
    assert_eq!(abort.related_event, Some(signal.event_sequence));
    assert_eq!(abort.late_abort, Some(true));
}

#[test]
fn source_cancel_loses_atomic_transition_to_external_clone_during_probe() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let updating = authority.clone();
    let worker =
        thread::spawn(move || updating.apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1)));
    assert_eq!(
        entered.recv_timeout(Duration::from_secs(3)).unwrap(),
        NetworkCancellationCause::SourceSnapshot
    );
    lease.cancellation_token().cancel();
    release.send(()).unwrap();
    worker.join().unwrap().unwrap();
    let events = all_causal_events(&authority);
    assert_eq!(
        event(
            &events,
            NetworkCausalEventKind::CancellationSignalled,
            lease.id()
        )
        .first_effective,
        Some(false)
    );
}

#[test]
fn cancellation_logging_does_not_retain_the_last_lease_during_abort() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let weak = Arc::downgrade(&lease.inner);
    let (observed, observed_rx) = mpsc::sync_channel(1);
    lease.register_abort(move || {
        observed.send(weak.upgrade().is_none()).unwrap();
    });
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let stopping = authority.clone();
    let worker = thread::spawn(move || stopping.stop());
    assert_eq!(
        entered.recv_timeout(Duration::from_secs(3)).unwrap(),
        NetworkCancellationCause::ScopeStop
    );
    drop(lease);
    release.send(()).unwrap();
    assert!(observed_rx.recv_timeout(Duration::from_secs(3)).unwrap());
    worker.join().unwrap();
}

#[test]
fn transport_failure_and_natural_drop_remain_distinct_from_source_cause() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    lease.note_transport_error(
        NetworkOwnerKind::RawIo,
        NetworkTransportOperation::Read,
        std::io::ErrorKind::ConnectionReset,
    );
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1))
        .unwrap();
    let events = all_causal_events(&authority);
    let transport = event(&events, NetworkCausalEventKind::TransportError, lease.id());
    let signal = event(
        &events,
        NetworkCausalEventKind::CancellationSignalled,
        lease.id(),
    );
    assert!(transport.event_sequence < signal.event_sequence);
    assert_eq!(signal.first_effective, Some(true));
    drop(lease);

    let natural = self::authority();
    let lease = natural
        .commit_candidate(natural.begin_candidate().unwrap())
        .unwrap();
    let lease_id = lease.id();
    drop(lease);
    natural
        .apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1))
        .unwrap();
    let events = all_causal_events(&natural);
    assert!(events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == Some(lease_id)
    }));
    assert!(!events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::CancellationSignalled
            && event.lease_id == Some(lease_id)
    }));
}

#[test]
fn external_token_cancellation_and_late_abort_cannot_be_relabelled_source() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let aborts = Arc::new(AtomicU64::new(0));
    let observed = Arc::clone(&aborts);
    lease.cancellation_token().cancel();
    assert!(lease.is_revoked());
    lease.observe_cancellation(NetworkOwnerKind::RawIo);
    lease.register_abort(move || {
        observed.fetch_add(1, Ordering::AcqRel);
    });
    authority
        .apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1))
        .unwrap();
    assert_eq!(aborts.load(Ordering::Acquire), 1);
    let events = all_causal_events(&authority);
    let owner = event(
        &events,
        NetworkCausalEventKind::OwnerCancellationObserved,
        lease.id(),
    );
    let signal = event(
        &events,
        NetworkCausalEventKind::CancellationSignalled,
        lease.id(),
    );
    let abort = event(&events, NetworkCausalEventKind::AbortInvoked, lease.id());
    assert_eq!(owner.cause, Some(NetworkCancellationCause::Unknown));
    assert_eq!(signal.first_effective, Some(false));
    assert_eq!(abort.late_abort, Some(true));
    assert!(owner.event_sequence < signal.event_sequence);
    assert!(abort.event_sequence < signal.event_sequence);
}

#[test]
fn cancellation_probe_orders_source_before_stop_without_overwriting_first_cause() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let source = authority.clone();
    let source_thread =
        thread::spawn(move || source.apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1)));
    assert_eq!(
        entered.recv_timeout(Duration::from_secs(3)).unwrap(),
        NetworkCancellationCause::SourceSnapshot
    );
    let stopping = authority.clone();
    let (stop_started_tx, stop_started) = mpsc::sync_channel(0);
    let stop_thread = thread::spawn(move || {
        stop_started_tx.send(()).unwrap();
        stopping.stop();
    });
    stop_started.recv().unwrap();
    release.send(()).unwrap();
    source_thread.join().unwrap().unwrap();
    stop_thread.join().unwrap();
    let events = all_causal_events(&authority);
    let signals = events
        .iter()
        .filter(|event| {
            event.kind == NetworkCausalEventKind::CancellationSignalled
                && event.lease_id == Some(lease.id())
        })
        .collect::<Vec<_>>();
    assert_eq!(signals.len(), 2);
    assert_eq!(
        signals[0].cause,
        Some(NetworkCancellationCause::SourceSnapshot)
    );
    assert_eq!(signals[0].first_effective, Some(true));
    assert_eq!(signals[1].cause, Some(NetworkCancellationCause::ScopeStop));
    assert_eq!(signals[1].first_effective, Some(false));
}

#[test]
fn cancellation_probe_orders_scope_stop_before_late_source() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let (entered, release) = lease.arm_cancellation_probe_for_test();
    let stopping = authority.clone();
    let stop_thread = thread::spawn(move || stopping.stop());
    assert_eq!(
        entered.recv_timeout(Duration::from_secs(3)).unwrap(),
        NetworkCancellationCause::ScopeStop
    );
    let source = authority.clone();
    let source_thread =
        thread::spawn(move || source.apply_snapshot(snapshot(1, 2, 2, vec![path(2, 2)], 1)));
    release.send(()).unwrap();
    stop_thread.join().unwrap();
    assert_eq!(
        source_thread.join().unwrap().unwrap_err(),
        NetworkAdmissionError::Stopped
    );
    let events = all_causal_events(&authority);
    let signals = events
        .iter()
        .filter(|event| event.kind == NetworkCausalEventKind::CancellationSignalled)
        .collect::<Vec<_>>();
    assert_eq!(signals.len(), 1);
    assert_eq!(signals[0].cause, Some(NetworkCancellationCause::ScopeStop));
    assert_eq!(signals[0].first_effective, Some(true));
    assert!(!events.iter().any(|event| {
        event.kind == NetworkCausalEventKind::SourceAccepted && event.source_sequence == Some(2)
    }));
}

#[test]
fn observation_saturation_gap_truncation_and_sequence_exhaustion_are_explicit() {
    let authority = authority();
    for sequence in 2..=(NETWORK_CAUSAL_EVENT_CAPACITY as u64 + 11) {
        authority
            .apply_snapshot(snapshot(1, sequence, 1, vec![path(1, 1), path(2, 2)], 1))
            .unwrap();
    }
    let summary = authority.network_causal_summary();
    assert_eq!(summary.dropped_events, 11);
    let gap = authority.network_causal_events(0, 7);
    assert!(gap.gap && gap.events.is_empty() && !gap.complete);
    let retained = summary.retained_first_sequence.unwrap();
    let partial = authority.network_causal_events(retained - 1, 7);
    assert!(!partial.gap && partial.truncated && !partial.complete);
    assert_eq!(partial.events.len(), 7);
    authority.inner.observation.exhaust_sequence_for_test();
    authority
        .apply_snapshot(snapshot(
            1,
            NETWORK_CAUSAL_EVENT_CAPACITY as u64 + 12,
            1,
            vec![path(1, 1), path(2, 2)],
            1,
        ))
        .unwrap();
    let exhausted = authority.network_causal_summary();
    assert!(exhausted.sequence_exhausted);
    assert_eq!(exhausted.latest_sequence, summary.latest_sequence);
}

#[test]
fn observation_handle_does_not_keep_the_lease_alive() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let weak = Arc::downgrade(&lease.inner);
    let observer = lease.observer(NetworkOwnerKind::RawIo);
    let lease_id = lease.id();
    drop(lease);
    assert!(weak.upgrade().is_none());
    observer.transport_error(
        NetworkTransportOperation::Read,
        std::io::ErrorKind::ConnectionAborted,
    );
    assert_eq!(authority.snapshot().active_leases, 0);
    assert!(all_causal_events(&authority).iter().any(|event| {
        event.kind == NetworkCausalEventKind::TransportError && event.lease_id == Some(lease_id)
    }));
}

struct FollowFallibleSource {
    snapshot: NetworkSourceSnapshot,
    fail: AtomicBool,
}

impl NetworkSource for FollowFallibleSource {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        if self.fail.load(Ordering::Acquire) {
            Err(NetworkSourceError::Unknown)
        } else {
            Ok(self.snapshot.clone())
        }
    }

    fn selection_knowledge_required(&self) -> bool {
        true
    }
}

#[test]
fn follow_unknown_blocks_new_admission_but_not_valid_old_io_until_recovery() {
    let source = Arc::new(FollowFallibleSource {
        snapshot: snapshot(1, 1, 1, vec![path(1, 1)], 1),
        fail: AtomicBool::new(false),
    });
    let authority = NetworkAuthority::from_source(source.clone()).unwrap();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    let scope = authority.resolver_scope();
    source.fail.store(true, Ordering::Release);
    assert_eq!(
        authority.refresh_from_source().unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    assert_eq!(
        authority.publish_candidate(&lease).unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    assert_eq!(
        authority.admit_follow_default(&lease).unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    assert_eq!(
        authority.publish_resolution(scope, 1).unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    assert!(!lease.is_cancelled());
    assert_eq!(
        authority.with_path_lease_admission(&lease, || 42).unwrap(),
        42
    );
    authority
        .note_source_error(NetworkSourceError::Invalid)
        .unwrap();
    assert_eq!(
        authority.snapshot().selection_error,
        Some(NetworkSourceError::Unknown)
    );
    authority
        .apply_snapshot(snapshot(1, 2, 1, vec![path(1, 1)], 1))
        .unwrap();
    assert_eq!(authority.snapshot().selection_error, None);
    authority.begin_candidate().unwrap();
    authority
        .note_source_error(NetworkSourceError::Discontinuous)
        .unwrap();
    assert_eq!(
        authority.begin_candidate().unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Discontinuous)
    );
    assert!(!lease.is_cancelled());
    authority.with_path_lease_admission(&lease, || ()).unwrap();
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn follow_unknown_wakes_the_actual_admission_watch() {
    let source = Arc::new(FollowFallibleSource {
        snapshot: snapshot(1, 1, 1, vec![path(1, 1)], 1),
        fail: AtomicBool::new(false),
    });
    let authority = NetworkAuthority::from_source(source.clone()).unwrap();
    let scope = authority.resolver_scope();
    let waiting = authority.clone();
    let task = tokio::spawn(async move { waiting.wait_for_scope_invalidation(scope).await });
    source.fail.store(true, Ordering::Release);
    authority.refresh_from_source().unwrap_err();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("source knowledge error must wake stream admission")
        .unwrap();
}

struct FallibleSource {
    snapshot: NetworkSourceSnapshot,
    fail: AtomicBool,
}

impl NetworkSource for FallibleSource {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        if self.fail.load(Ordering::Acquire) {
            Err(NetworkSourceError::Unknown)
        } else {
            Ok(self.snapshot.clone())
        }
    }
}

#[test]
fn source_unknown_preserves_the_last_authoritative_view_and_initial_error_is_visible() {
    let unavailable = Arc::new(FallibleSource {
        snapshot: snapshot(1, 1, 1, vec![path(1, 1)], 1),
        fail: AtomicBool::new(true),
    });
    assert!(matches!(
        NetworkAuthority::from_source(unavailable),
        Err(NetworkAdmissionError::Source(NetworkSourceError::Unknown))
    ));

    let source = Arc::new(FallibleSource {
        snapshot: snapshot(1, 1, 1, vec![path(1, 1)], 1),
        fail: AtomicBool::new(false),
    });
    let authority = NetworkAuthority::from_source(source.clone()).unwrap();
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    source.fail.store(true, Ordering::Release);
    assert_eq!(
        authority.refresh_from_source().unwrap_err(),
        NetworkAdmissionError::Source(NetworkSourceError::Unknown)
    );
    assert_eq!(authority.snapshot().accepted_sequence, 1);
    assert!(!lease.is_cancelled());
    authority.admit_follow_default(&lease).unwrap();
}
#[test]
fn normal_commit_drop_reaps_dead_registry_entries_without_snapshot_or_network_events() {
    let authority = authority();
    for _ in 0..64 {
        let lease = authority
            .commit_candidate(authority.begin_candidate().unwrap())
            .unwrap();
        drop(lease);
        assert!(authority.registry_entries_without_reaping_for_test() <= 1);
    }
    assert!(authority.registry_entries_without_reaping_for_test() <= 1);
}

#[test]
fn real_short_connections_reap_dead_registry_entries_during_stable_network() {
    let authority = authority();
    let platform = PlatformNetwork::default().with_network_authority(authority.clone());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        for _ in 0..32 {
            drop(listener.accept().unwrap());
        }
    });
    for _ in 0..32 {
        let (stream, lease) = platform
            .connect_tcp_with_lease(
                PlatformNetworkPurpose::FreedomTcp,
                target,
                None,
                std::time::Instant::now() + Duration::from_secs(3),
                Duration::from_millis(10),
                &CancellationToken::new(),
            )
            .unwrap();
        drop((stream, lease));
        assert!(authority.registry_entries_without_reaping_for_test() <= 1);
    }
    server.join().unwrap();
    assert!(authority.registry_entries_without_reaping_for_test() <= 1);
}

#[test]
fn snapshot_stopped_is_observable_only_after_lease_cancellation_signals() {
    let authority = authority();
    let first = authority
        .commit_candidate(authority.begin_candidate().expect("initial selection"))
        .expect("register first lease");
    let second = authority
        .commit_candidate(authority.begin_candidate().expect("initial selection"))
        .expect("register second lease");
    let (entered, release) = first.arm_cancellation_probe_for_test();
    let stopping = authority.clone();
    let worker = thread::spawn(move || stopping.stop());
    let entered_cause = entered
        .recv_timeout(Duration::from_secs(5))
        .expect("stop reaches lease cancellation probe");

    let new_admission = authority.begin_candidate();
    let first_cancelled_during_probe = first.is_cancelled();
    let second_cancelled_during_probe = second.is_cancelled();
    let snapshot_stopped_during_probe = authority.snapshot().stopped;

    release.send(()).expect("release cancellation probe");
    worker.join().expect("join stop worker");

    assert_eq!(entered_cause, NetworkCancellationCause::ScopeStop);
    assert!(matches!(
        new_admission,
        Err(NetworkAdmissionError::Stopped)
    ));
    assert!(!first_cancelled_during_probe && !second_cancelled_during_probe);
    assert!(
        !snapshot_stopped_during_probe,
        "snapshot().stopped was observable while lease cancellation signals were still pending"
    );
    assert!(authority.snapshot().stopped);
    assert!(first.is_cancelled() && second.is_cancelled());
}

#[test]
fn stop_abort_callback_observes_settled_snapshot_without_reentrant_deadlock() {
    let authority = authority();
    let lease = authority
        .commit_candidate(authority.begin_candidate().expect("initial selection"))
        .expect("register lease");
    let token = lease.cancellation_token();
    let callback_authority = authority.clone();
    let (observed_tx, observed_rx) = mpsc::sync_channel(1);
    lease.register_abort(move || {
        let stopped_visible = callback_authority.snapshot().stopped;
        let admission_fenced = matches!(
            callback_authority.begin_candidate(),
            Err(NetworkAdmissionError::Stopped)
        );
        let token_cancelled = token.is_cancelled();
        observed_tx
            .send((stopped_visible, admission_fenced, token_cancelled))
            .expect("snapshot observer remains connected");
    });

    authority.stop();
    let outcome = observed_rx.recv_timeout(Duration::from_secs(5));
    assert_eq!(outcome, Ok((true, true, true)));
    assert!(lease.is_cancelled());
}
