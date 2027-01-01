// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise admission, retention and publication independently of any transport.
use super::retention::Completion;
use super::*;
use crate::event_bus::{EventBus, EventDelivery};
use std::time::Instant;

mod budgets;
mod pagination;
mod replay_size;

#[tokio::test]
async fn the_last_listener_returns_expiry_to_the_host_without_retiring_pending_operations() {
    let host = host(3, 3);
    let budget = Duration::from_secs(3600);
    let mut listener = Box::pin(host.serve(std::future::pending()));
    let late = pending(&host, "in-flight").await;
    {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(listener.as_mut().poll(&mut cx).is_pending());
    }
    let response = pending(&host, "accepted").await.finish(complete(9));
    let held = Arc::downgrade(&response);
    drop(response);
    let now = Instant::now();
    let elapsed = now + RETENTION.identity_age;
    // A listener owns its own timer until its future is dropped.
    assert_eq!(host.dormant_wait(budget, || elapsed), budget);
    assert!(held.upgrade().is_some());
    drop(listener);
    {
        let guard = host.current();
        assert_eq!(host.dormant_wait(budget, || elapsed), budget);
        assert!(held.upgrade().is_some());
        drop(guard);
    }
    assert!(host.dormant_wait(budget, || now) <= RETENTION.detail_age);
    host.dormant_wait(budget, || now + RETENTION.detail_age);
    assert!(held.upgrade().is_none());
    assert!(matches!(
        host.lookup(&id("accepted")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
    assert_eq!(host.dormant_wait(budget, || elapsed), budget);
    assert!(host.lookup(&id("accepted")).is_none());
    let reply = late.finish(complete(1));
    let witness = Arc::downgrade(&reply);
    drop(reply);
    assert!(
        witness.upgrade().is_some(),
        "still pending at the earlier sweep"
    );
    host.dormant_wait(budget, || Instant::now() + RETENTION.identity_age);
    assert!(
        witness.upgrade().is_none(),
        "late completion must re-arm expiry"
    );
    assert!(host.lookup(&id("in-flight")).is_none());
}

fn host(details: usize, identities: usize) -> Arc<Registry> {
    observed_host(details, identities).0
}

fn observed_host(details: usize, identities: usize) -> (Arc<Registry>, Arc<EventBus>) {
    let events = Arc::new(EventBus::new());
    let registry = Registry::with_limits(
        &events,
        Limits {
            details,
            identities,
            ..RETENTION
        },
    );
    (registry, events)
}

fn id(text: &str) -> Identity {
    Identity::parse(text).expect("valid fixture identifier")
}

fn subject() -> Subject {
    Subject {
        action: Action::Kick,
        endpoint: "local".into(),
        account: Some("peer".into()),
    }
}

fn tag(host: &Registry, body: &str) -> MatchTag {
    let mut digest = host.request_digest().expect("local signing key");
    digest.field(&subject());
    digest.field(body);
    digest.finish_tag()
}

async fn claim(host: &Arc<Registry>, text: &str) -> Reservation {
    let result = host.begin(id(text), subject(), tag(host, "same")).await;
    let Ok(Admission::Fresh(reservation)) = result else {
        panic!("expected a fresh reservation for {text}");
    };
    reservation
}

async fn pending(host: &Arc<Registry>, text: &str) -> Completion {
    claim(host, text).await.accept()
}

fn complete(kicked: usize) -> Answer {
    Answer::Success {
        result: PeerResult::new("test-endpoint".into(), "wireguard", PeerDetails::Kicked),
        account: "peer".into(),
        version: 7,
        dirty: false,
        kicked,
    }
}

async fn read_event(
    events: &mut crate::event_bus::EventSubscription,
    text: &str,
    expected: Status,
) {
    let frame = tokio::time::timeout(Duration::from_secs(30), events.next())
        .await
        .expect("operation event");
    let EventDelivery::Event(event) = frame else {
        panic!("unexpected gap")
    };
    assert_eq!(event.kind, "operationChanged");
    let data: serde_json::Value = serde_json::from_str(&event.data_json).expect("event data");
    assert_eq!(
        data,
        serde_json::json!({"operationId":text, "status":expected.name()})
    );
}

#[test]
fn identifiers_are_bounded_ascii_and_generated_as_uuid_v4() {
    for value in [".", "..", "-", "_", "A.b-C_4", &"a".repeat(64)] {
        assert_eq!(id(value).text(), value);
    }
    assert_ne!(id("ABC"), id("abc"));
    for value in [
        "",
        "a/b",
        "!",
        "bad value",
        "\t",
        "\u{00e9}",
        &"b".repeat(65),
    ] {
        assert!(Identity::parse(value).is_err());
    }
    let mut all = std::collections::HashSet::new();
    for _ in 0..256 {
        let generated = Identity::generate().expect("entropy");
        let raw = generated.text().as_bytes();
        assert_eq!(raw.len(), 36);
        assert_eq!(raw[14], b'4');
        assert!(matches!(raw[19], b'8' | b'9' | b'a' | b'b'));
        assert_eq!([raw[8], raw[13], raw[18], raw[23]], [b'-'; 4]);
        assert_eq!(id(generated.text()), generated);
        assert!(all.insert(generated));
    }
}

#[tokio::test]
async fn terminal_state_is_published_once_after_becoming_readable() {
    let (host, bus) = observed_host(4, 8);
    let mut events = bus.subscribe(None);
    for (text, terminal) in [
        ("ok", Status::Succeeded),
        ("no", Status::Failed),
        ("lost", Status::Unknown),
    ] {
        let owner = pending(&host, text).await;
        read_event(&mut events, text, Status::Pending).await;
        assert_eq!(
            host.lookup(&id(text)).expect("pending").status(),
            Status::Pending
        );
        match terminal {
            Status::Succeeded => {
                owner.finish(complete(80));
            }
            Status::Failed => {
                owner.finish(Answer::Refused(Failure::Busy));
            }
            Status::Unknown => drop(owner),
            Status::Pending => panic!("expected a terminal state"),
        }
        read_event(&mut events, text, terminal).await;
        assert_eq!(host.lookup(&id(text)).expect("terminal").status(), terminal);
        assert!(matches!(
            host.begin(id(text), subject(), tag(&host, "same")).await,
            Ok(Admission::Replay(ref prior)) if prior.status() == terminal
        ));
    }
    assert_eq!(bus.current_seq(), 6);
    assert!(host.lookup(&id("never")).is_none());
}

#[tokio::test]
async fn compact_records_block_duplicates_without_inventing_counts_or_consuming_pending_slots() {
    let (host, bus) = observed_host(1, 3);
    let active = pending(&host, "held").await;
    pending(&host, "old").await.finish(complete(80));
    pending(&host, "new")
        .await
        .finish(Answer::Refused(Failure::Unavailable));
    assert!(matches!(
        host.lookup(&id("old")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
    assert!(matches!(
        host.lookup(&id("held")),
        Some(Snapshot::Full(_, None))
    ));
    assert!(matches!(
        host.begin(id("fourth"), subject(), tag(&host, "same"))
            .await,
        Err(AdmissionError::Full)
    ));
    assert!(matches!(
        host.begin(id("held"), subject(), tag(&host, "same")).await,
        Ok(Admission::Replay(Snapshot::Full(_, None)))
    ));
    assert!(matches!(
        host.begin(id("old"), subject(), tag(&host, "same")).await,
        Ok(Admission::Replay(Snapshot::Compact(Terminal::Succeeded)))
    ));
    assert!(matches!(
        host.begin(id("old"), subject(), tag(&host, "other")).await,
        Err(AdmissionError::Conflict)
    ));
    active.finish(complete(1));
    assert_eq!(bus.current_seq(), 6);
}

#[tokio::test]
async fn expiry_is_measured_from_completion_and_reads_cannot_renew_it() {
    let (host, bus) = observed_host(2, 4);
    let held = pending(&host, "in-flight").await;
    pending(&host, "finished").await.finish(complete(5));
    let now = Instant::now();
    host.current().expire(now + RETENTION.detail_age);
    assert!(matches!(
        host.lookup(&id("finished")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
    assert!(matches!(
        host.begin(id("finished"), subject(), tag(&host, "same"))
            .await,
        Ok(Admission::Replay(_))
    ));
    host.current().expire(now + RETENTION.identity_age);
    assert!(host.lookup(&id("finished")).is_none());
    assert_eq!(
        host.lookup(&id("in-flight")).expect("still held").status(),
        Status::Pending
    );
    held.finish(Answer::Refused(Failure::Superseded));
    pending(&host, "finished").await.finish(complete(7));
    assert_eq!(bus.current_seq(), 6);
}

#[tokio::test]
async fn byte_pressure_releases_payloads_but_not_execution_identity() {
    let host = Registry::with_limits(
        &Arc::new(EventBus::new()),
        Limits {
            replay_bytes: 1,
            ..RETENTION
        },
    );
    let reply = pending(&host, "large").await.finish(complete(12));
    let weak = Arc::downgrade(&reply);
    drop(reply);
    assert!(weak.upgrade().is_none());
    assert!(matches!(
        host.lookup(&id("large")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
    assert!(host.current().listed.is_empty());
}

#[tokio::test]
async fn concurrent_preparation_is_not_a_second_command_or_a_visible_receipt() {
    let bus = Arc::new(EventBus::new());
    let host = Registry::with_limits(
        &bus,
        Limits {
            in_flight: 1,
            identities: 2,
            ..RETENTION
        },
    );
    for accept in [false, true] {
        let permit = claim(&host, "first").await;
        assert!(host.lookup(&id("first")).is_none());
        assert_eq!(bus.current_seq(), 0);
        assert!(matches!(
            host.begin(id("other"), subject(), tag(&host, "same")).await,
            Err(AdmissionError::Full)
        ));
        let mut follower = Box::pin(host.begin(id("first"), subject(), tag(&host, "same")));
        assert!(
            follower
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        if accept {
            let owner = permit.accept();
            assert!(matches!(
                follower.await,
                Ok(Admission::Replay(Snapshot::Full(_, None)))
            ));
            drop(owner);
            assert_eq!(bus.current_seq(), 2);
        } else {
            drop(permit);
            assert!(matches!(follower.await, Err(AdmissionError::Unavailable)));
            assert!(host.lookup(&id("first")).is_none());
        }
    }
}

#[tokio::test]
async fn idle_listener_releases_expired_answers_without_a_followup_read() {
    let registry = Registry::with_limits(
        &Arc::new(EventBus::new()),
        Limits {
            detail_age: Duration::from_millis(25),
            ..RETENTION
        },
    );
    let listener = async {
        let reply = pending(&registry, "idle").await.finish(complete(2));
        let witness = Arc::downgrade(&reply);
        drop(reply);
        assert!(witness.upgrade().is_some(), "answer initially retained");
        while witness.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), registry.serve(listener))
        .await
        .expect("listener-driven expiration");
    assert!(matches!(
        registry.lookup(&id("idle")),
        Some(Snapshot::Compact(Terminal::Succeeded))
    ));
}

#[tokio::test]
async fn first_and_final_notifications_wake_an_unlocked_reader() {
    use std::sync::mpsc;
    use std::task::{Context, Wake, Waker};
    struct Observer {
        host: Arc<Registry>,
        status: mpsc::Sender<Status>,
    }
    impl Wake for Observer {
        fn wake(self: Arc<Self>) {
            let view = self
                .host
                .lookup(&id("immediate"))
                .expect("readable before notification");
            self.status.send(view.status()).expect("record callback");
        }
    }
    let (registry, bus) = observed_host(4, 8);
    let (tx, rx) = mpsc::channel();
    let observer = Waker::from(Arc::new(Observer {
        host: Arc::clone(&registry),
        status: tx,
    }));
    let mut events = bus.subscribe(None);
    let mut first = Box::pin(events.next());
    assert!(
        first
            .as_mut()
            .poll(&mut Context::from_waker(&observer))
            .is_pending()
    );
    let owner = pending(&registry, "immediate").await;
    assert_eq!(rx.try_recv().expect("pending transition"), Status::Pending);
    assert!(matches!(first.await, EventDelivery::Event(event) if event.kind == "operationChanged"));
    let mut last = Box::pin(events.next());
    assert!(
        last.as_mut()
            .poll(&mut Context::from_waker(&observer))
            .is_pending()
    );
    owner.finish(complete(1));
    assert_eq!(rx.try_recv().expect("final transition"), Status::Succeeded);
    assert!(matches!(last.await, EventDelivery::Event(event) if event.kind == "operationChanged"));
    assert_eq!(bus.current_seq(), 2);
}

#[tokio::test]
async fn generated_ids_never_alias_preparations_pending_or_retained_commands() {
    let (host, bus) = observed_host(4, 8);
    let claimed = claim(&host, "preparing").await;
    let active = pending(&host, "pending").await;
    let done = pending(&host, "retained").await;
    let first_key = done.key();
    done.finish(complete(3));
    let mut names = ["preparing", "pending", "retained", "unused"].into_iter();
    let (minted, result) = host
        .allocate(subject(), tag(&host, "same"), || {
            Ok(id(names.next().expect("bounded generation")))
        })
        .expect("available ID");
    assert_eq!(minted.text(), "unused");
    assert!(matches!(result, Admission::Fresh(_)));
    assert_eq!(bus.current_seq(), 3);
    drop((result, claimed, active));
    assert!(matches!(
        host.completed(&first_key),
        Some(Snapshot::Full(_, Some(_)))
    ));
    host.current()
        .expire(Instant::now() + RETENTION.identity_age);
    pending(&host, "retained").await.finish(complete(4));
    assert!(
        host.completed(&first_key).is_none(),
        "no stale waiter can acquire the newer result"
    );
}

#[tokio::test]
async fn pruning_details_does_not_change_an_error_into_a_lost_receipt() {
    let host = host(1, 4);
    pending(&host, "refused")
        .await
        .finish(Answer::Refused(Failure::Superseded));
    drop(pending(&host, "lost").await);
    pending(&host, "last").await.finish(complete(0));
    for (key, state) in [("refused", Status::Failed), ("lost", Status::Unknown)] {
        assert!(
            matches!(host.lookup(&id(key)), Some(Snapshot::Compact(actual)) if actual.status() == state)
        );
        assert!(matches!(
            host.begin(id(key), subject(), tag(&host, "same")).await,
            Ok(Admission::Replay(Snapshot::Compact(actual))) if actual.status() == state
        ));
        assert!(matches!(
            host.begin(id(key), subject(), tag(&host, "other")).await,
            Err(AdmissionError::Conflict)
        ));
    }
    assert!(matches!(
        host.lookup(&id("last")),
        Some(Snapshot::Full(_, Some(_)))
    ));
}
