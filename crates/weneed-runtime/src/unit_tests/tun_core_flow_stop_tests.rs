// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real pending TCP plus metadata controls for the actual TUN stop handler.
//! Memory packet links and loopback sockets do not create platform interfaces.
use super::*;
use crate::network_causal::{NetworkCancellationCause, NetworkCausalEventKind, NetworkOwnerKind};
use crate::vless_raw_state::RawSessionFacts;
use crate::{NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId, PathLease};
use std::future::Future;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

fn authority() -> NetworkAuthority {
    NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(1)),
        paths: vec![NetworkPath::new(
            PathId(1),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )],
        resolver_view: 1,
    })
    .unwrap()
}

fn lease(authority: &NetworkAuthority) -> PathLease {
    let lease = authority
        .commit_candidate(authority.begin_candidate().unwrap())
        .unwrap();
    authority.publish_candidate(&lease).unwrap();
    lease
}

fn flow_stop_events(authority: &NetworkAuthority) -> Vec<crate::NetworkCausalEvent> {
    let export = authority.network_causal_events(0, 512);
    assert!(export.complete && !export.gap && !export.truncated);
    export
        .events
        .into_iter()
        .filter(|event| {
            event.kind == NetworkCausalEventKind::OwnerCancellationObserved
                && event.owner == Some(NetworkOwnerKind::TunFlowStop)
        })
        .collect()
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "One real pending TCP flow retains its full cancellation and cleanup chain"
)]
async fn pending_physical_tcp_core_stop_records_actual_generic_handler_before_drop() {
    tokio::time::timeout(BOUND, async {
        let authority = authority();
        let network = platform().with_network_authority(authority.clone());
        let (server, link) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = prepare(&direct_config(), network)
            .start(server, TunTcpConfig::default())
            .await
            .unwrap();
        let (target, target_owner) = echo_target().await;
        let (client_owner, mut stream, _) = client(
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 7, 6), 24706),
            link,
            target,
        );
        echo(
            &mut stream,
            b"real-physical-tcp-is-pending-before-core-stop",
        )
        .await;
        assert_eq!(authority.snapshot().active_leases, 1);
        assert_eq!(core.snapshot().active, 1);
        // On this current-thread executor no relay task runs between the
        // synchronous scope signal and generic stop. The biased outer branch
        // therefore consumes cancellation before either physical IO is polled.
        let report = core.stop().await.unwrap();
        assert!(
            report.cleanup_clean && !report.drain_timed_out,
            "{report:?}"
        );
        assert_eq!(report.snapshot.tasks_joined, 1);
        let record = report
            .records
            .iter()
            .find(|record| record.destination == std::net::SocketAddr::V4(target))
            .unwrap();
        let id = record
            .network_lease_id
            .expect("actual established physical lease");
        let TunFlowOutcome::Relayed(relay) = &record.outcome else {
            panic!("expected established relay: {record:?}")
        };
        assert_eq!(relay.result, Ok(AsyncRawSocksSessionTermination::Cancelled));
        let export = authority.network_causal_events(0, 512);
        assert!(export.complete && !export.gap && !export.truncated);
        let stopped = export
            .events
            .iter()
            .find(|event| event.kind == NetworkCausalEventKind::AuthorityStopped)
            .unwrap();
        let selected = export
            .events
            .iter()
            .find(|event| {
                event.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
                    && event.lease_id == Some(id)
            })
            .unwrap();
        let signal = export
            .events
            .iter()
            .find(|event| {
                event.kind == NetworkCausalEventKind::CancellationSignalled
                    && event.lease_id == Some(id)
                    && event.first_effective == Some(true)
            })
            .unwrap();
        let observed = export
            .events
            .iter()
            .find(|event| {
                event.kind == NetworkCausalEventKind::OwnerCancellationObserved
                    && event.owner == Some(NetworkOwnerKind::TunFlowStop)
                    && event.lease_id == Some(id)
            })
            .expect("actual generic stop handler must consume the scope signal");
        let dropped = export
            .events
            .iter()
            .find(|event| {
                event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == Some(id)
            })
            .unwrap();
        assert_eq!(selected.related_event, Some(stopped.event_sequence));
        assert_eq!(signal.related_event, Some(selected.event_sequence));
        assert_eq!(observed.related_event, Some(signal.event_sequence));
        assert_eq!(signal.cause, Some(NetworkCancellationCause::ScopeStop));
        assert_eq!(observed.cause, signal.cause);
        assert!(
            stopped.event_sequence < selected.event_sequence
                && selected.event_sequence < signal.event_sequence
                && signal.event_sequence < observed.event_sequence
                && observed.event_sequence < dropped.event_sequence
        );
        assert_eq!(NetworkOwnerKind::TunFlowStop.as_str(), "tun_flow_stop");
        target_owner.await.unwrap();
        client_owner.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn natural_tcp_eof_then_core_stop_never_upgrades_to_tun_flow_stop() {
    tokio::time::timeout(BOUND, async {
        let authority = authority();
        let network = platform().with_network_authority(authority.clone());
        let (server, link) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = prepare(&direct_config(), network)
            .start(server, TunTcpConfig::default())
            .await
            .unwrap();
        let (target, target_owner) = echo_target().await;
        let (client_owner, mut stream, _) = client(
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 7, 7), 24707),
            link,
            target,
        );
        echo(&mut stream, b"ordinary-fin-before-core-stop").await;
        stream.shutdown().await.unwrap();
        let mut tail = Vec::new();
        stream.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, [] as [u8; 0]);
        target_owner.await.unwrap();
        wait_finished(&core, 1).await;
        assert_eq!(authority.snapshot().active_leases, 0);
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        let record = report
            .records
            .iter()
            .find(|record| record.destination == std::net::SocketAddr::V4(target))
            .unwrap();
        let TunFlowOutcome::Relayed(relay) = &record.outcome else {
            panic!("expected ordinary relay")
        };
        assert_eq!(
            relay.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        assert!(flow_stop_events(&authority).is_empty());
        client_owner.stop().await.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn generic_stop_without_registered_probe_records_no_network_owner() {
    let authority = authority();
    let active = lease(&authority);
    authority.stop();
    let facts = RawSessionFacts::new();
    facts.cancel_from_tun_stop();
    assert!(facts.cancellation.is_cancelled() && active.is_cancelled());
    assert!(flow_stop_events(&authority).is_empty());
}

#[test]
fn generic_stop_without_physical_signal_does_not_invent_an_origin() {
    let authority = authority();
    let active = lease(&authority);
    let facts = RawSessionFacts::new();
    facts.install_network_cancellation_probe(active.cancellation_probe());
    facts.cancel_from_tun_stop();
    assert!(facts.cancellation.is_cancelled() && !active.is_cancelled());
    assert!(flow_stop_events(&authority).is_empty());
}

#[test]
fn externally_cancelled_physical_token_cannot_be_upgraded_by_late_scope_stop() {
    let authority = authority();
    let active = lease(&authority);
    let facts = RawSessionFacts::new();
    facts.install_network_cancellation_probe(active.cancellation_probe());
    active.cancellation_token().cancel();
    authority.stop();
    facts.cancel_from_tun_stop();
    let export = authority.network_causal_events(0, 512);
    assert!(export.events.iter().any(|event| event.kind
        == NetworkCausalEventKind::CancellationSignalled
        && event.first_effective == Some(false)));
    assert!(flow_stop_events(&authority).is_empty());
}

#[test]
fn nonretaining_probe_cannot_observe_after_the_business_lease_was_dropped() {
    let authority = authority();
    let active = lease(&authority);
    let id = active.id();
    let facts = RawSessionFacts::new();
    facts.install_network_cancellation_probe(active.cancellation_probe());
    authority.stop();
    drop(active);
    assert_eq!(
        authority.snapshot().active_leases,
        0,
        "metadata must not keep a lease alive"
    );
    facts.cancel_from_tun_stop();
    assert!(facts.cancellation.is_cancelled());
    assert!(flow_stop_events(&authority).is_empty());
    assert!(
        authority
            .network_causal_events(0, 512)
            .events
            .iter()
            .any(|event| event.kind == NetworkCausalEventKind::LeaseDropped
                && event.lease_id == Some(id))
    );
}

struct ReentrantWake {
    facts: Arc<RawSessionFacts>,
    calls: AtomicUsize,
}
impl Wake for ReentrantWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.facts.cancel_from_tun_stop();
    }
}

#[test]
fn generic_waker_can_reenter_without_locking_or_repeating_owner_observation() {
    let authority = authority();
    let active = lease(&authority);
    let facts = Arc::new(RawSessionFacts::new());
    facts.install_network_cancellation_probe(active.cancellation_probe());
    authority.stop();
    let wake = Arc::new(ReentrantWake {
        facts: facts.clone(),
        calls: AtomicUsize::new(0),
    });
    let mut pending = std::pin::pin!(facts.cancellation.cancelled());
    let waker = Waker::from(wake.clone());
    assert!(matches!(
        pending.as_mut().poll(&mut Context::from_waker(&waker)),
        Poll::Pending
    ));
    facts.cancel_from_tun_stop();
    assert_eq!(wake.calls.load(Ordering::Acquire), 1);
    let events = flow_stop_events(&authority);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].cause, Some(NetworkCancellationCause::ScopeStop));
}

#[test]
fn same_token_probe_is_rejected_inside_a_token_bookkeeping_callback() {
    let authority = authority();
    let active = lease(&authority);
    let probe = active.cancellation_probe();
    authority.stop();
    let token = active.cancellation_token();
    let observed = token.cancel_with_before_notify(|_| {
        probe.observe_if_signalled(NetworkOwnerKind::TunFlowStop, &token)
    });
    assert!(!observed);
    assert!(flow_stop_events(&authority).is_empty());
}

#[test]
fn already_cancelled_generic_token_cannot_be_upgraded_by_a_later_scope_signal() {
    let authority = authority();
    let active = lease(&authority);
    let facts = RawSessionFacts::new();
    facts.install_network_cancellation_probe(active.cancellation_probe());
    facts.cancellation.cancel();
    authority.stop();
    facts.cancel_from_tun_stop();
    assert!(flow_stop_events(&authority).is_empty());
}

#[test]
fn source_first_origin_is_preserved_when_the_generic_stop_handler_consumes_it() {
    let authority = authority();
    let active = lease(&authority);
    let facts = RawSessionFacts::new();
    facts.install_network_cancellation_probe(active.cancellation_probe());
    authority
        .apply_snapshot(NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(PathId(1)),
            paths: vec![NetworkPath::new(
                PathId(1),
                Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
            )],
            resolver_view: 1,
        })
        .unwrap();
    authority.stop();
    facts.cancel_from_tun_stop();
    let events = flow_stop_events(&authority);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].cause,
        Some(NetworkCancellationCause::SourceSnapshot)
    );
    let export = authority.network_causal_events(0, 512);
    let first = export
        .events
        .iter()
        .find(|event| {
            event.kind == NetworkCausalEventKind::CancellationSignalled
                && event.lease_id == Some(active.id())
                && event.first_effective == Some(true)
        })
        .unwrap();
    assert_eq!(events[0].related_event, Some(first.event_sequence));
    assert_eq!(first.cause, events[0].cause);
}
