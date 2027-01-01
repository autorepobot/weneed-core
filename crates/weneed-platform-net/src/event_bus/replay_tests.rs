// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use super::history::{HISTORY_BYTES, History, RECORD_BYTES};
use super::{EVENT_RING_CAPACITY, EventBus, EventDelivery, EventRecord, EventSubscription};

fn event(sub: &mut EventSubscription, expected: u64) {
    let delivery = sub.try_next().expect("retained event");
    assert!(matches!(delivery, EventDelivery::Event(ref rec) if rec.seq == expected));
}

fn gap(sub: &mut EventSubscription, reason: &'static str, from: u64, next: u64) {
    let actual = sub.try_next().expect("missing interval");
    assert_eq!(
        actual,
        EventDelivery::Gap {
            reason,
            dropped_count: if reason == "bootChanged" {
                0
            } else {
                next - from
            },
            from_seq: from,
            next_seq: next,
        }
    );
}

fn sized(seq: u64, charge: usize) -> EventRecord {
    let timestamp = "2026-01-01T00:00:00.000Z";
    let kind = "audit";
    let space = charge - RECORD_BYTES - super::history::SHARED_BYTES - kind.len() - timestamp.len();
    EventRecord {
        seq,
        timestamp: timestamp.into(),
        kind,
        data_json: format!("\"{}\"", "x".repeat(space - 2)).into_boxed_str(),
    }
}

#[test]
fn no_eager_slots_or_growth_on_raising_the_limit() {
    let bus = EventBus::new();
    assert_eq!(
        bus.locked().history.accounting(),
        (0, 0, 0, EVENT_RING_CAPACITY)
    );
    bus.set_history_capacity(usize::MAX);
    assert_eq!(bus.locked().history.accounting(), (0, 0, 0, 32_768));
    for n in 1..=600 {
        assert_eq!(bus.publish("hint", "{}".into()), n);
    }
    let (len, slots, charged, capacity) = bus.locked().history.accounting();
    assert_eq!((len, capacity), (600, 32_768));
    assert!((len..=len * 2).contains(&slots));
    assert_eq!(charged, 600 * (RECORD_BYTES + 24 + 4 + 2));
    bus.set_history_capacity(1);
    assert_eq!(bus.replay_position(), (600, 600));
    assert_eq!(bus.locked().history.accounting(), (1, 1, charged / 600, 1));
    bus.set_history_capacity(0);
    assert_eq!(
        bus.locked().history.accounting(),
        (1, 1, charged / 600, 512)
    );
    bus.advance_auth_boundary();
    assert_eq!(bus.locked().history.accounting(), (0, 0, 0, 512));
}

#[test]
fn non_power_of_two_limits_grow_geometrically_and_reuse_the_full_ring() {
    for capacity in [3, 513, 6_000, 24_576] {
        let mut ring = History::new(capacity);
        let mut changes = 0_usize;
        let mut previous = 0;
        for n in 1..=capacity + 100 {
            ring.retain(EventRecord {
                seq: u64::try_from(n).expect("sequence"),
                timestamp: "1970-01-01T00:00:00.000Z".into(),
                kind: "test",
                data_json: "{}".into(),
            });
            let (len, slots, _, _) = ring.accounting();
            assert_eq!(len, capacity.min(n));
            assert!((len..=capacity.min(len * 2)).contains(&slots));
            if slots != previous {
                changes += 1;
                previous = slots;
            }
        }
        assert!(changes <= 17, "{capacity} slots required {changes} growths");
        assert_eq!(ring.oldest(0), 101);
    }
}

#[test]
fn exact_byte_limit_is_inclusive_and_releases_multiple_records() {
    let mut history = History::new(512);
    for seq in 1..=4 {
        history.retain(sized(seq, HISTORY_BYTES / 4));
    }
    assert_eq!(history.accounting(), (4, 4, HISTORY_BYTES, 512));
    history.retain(sized(5, HISTORY_BYTES / 2 + 1));
    assert_eq!(history.oldest(6), 4);
    assert_eq!(history.accounting(), (2, 4, 3 * HISTORY_BYTES / 4 + 1, 512));
    history.retain(sized(6, HISTORY_BYTES));
    assert_eq!(history.oldest(7), 6);
    assert_eq!(history.accounting().2, HISTORY_BYTES);
    history.retain(sized(7, HISTORY_BYTES + 1));
    assert_eq!(history.oldest(8), 6);
    assert_eq!(history.accounting().0, 1);
    assert!(history.at_or_after(7).is_none());
}

#[test]
fn one_hole_does_not_discard_neighbors_or_fabricate_delivery() {
    let bus = Arc::new(EventBus::with_capacity(3));
    let mut live = bus.subscribe(None);
    bus.publish("sample", "{}".into());
    for seq in 2..=3 {
        assert_eq!(bus.publish("large", "x".repeat(HISTORY_BYTES)), seq);
    }
    assert_eq!(bus.publish("sample", "{}".into()), 4);
    let mut resumed = bus.subscribe(Some((Some(bus.boot_id()), 0)));
    for reader in [&mut live, &mut resumed] {
        event(reader, 1);
        gap(reader, "evicted", 2, 4);
        event(reader, 4);
        assert!(reader.try_next().is_none());
    }
    let mut middle = bus.subscribe(Some((None, 2)));
    gap(&mut middle, "evicted", 3, 4);
    event(&mut middle, 4);
    assert_eq!(bus.replay_position(), (4, 1));
    bus.publish("sample", "{}".into());
    bus.publish("sample", "{}".into());
    assert_eq!(bus.replay_position(), (6, 4));
    let mut first = bus.subscribe(Some((None, 0)));
    gap(&mut first, "evicted", 1, 4);
    for index in 4..=6 {
        event(&mut first, index);
    }
    assert!(first.try_next().is_none());
}

#[test]
fn a_gap_without_records_still_advances_the_cursor() {
    let bus = Arc::new(EventBus::new());
    let mut active = bus.subscribe(None);
    bus.publish("oversized", "x".repeat(HISTORY_BYTES));
    assert_eq!(bus.replay_position(), (1, 2));
    let mut fresh = bus.subscribe(Some((None, 0)));
    for reader in [&mut active, &mut fresh] {
        gap(reader, "evicted", 1, 2);
        assert!(reader.try_next().is_none());
    }
    assert_eq!(bus.publish("ok", "{}".to_owned()), 2);
    event(&mut active, 2);
    event(&mut fresh, 2);
}

#[test]
fn slow_and_reconnecting_readers_observe_the_same_bytes_with_distinct_reasons() {
    let bus = Arc::new(EventBus::new());
    let mut waiting = bus.subscribe(None);
    let mut current = bus.subscribe(None);
    for seq in 1..=5 {
        bus.publish("audit", format!("\"{}\"", "a".repeat(HISTORY_BYTES / 4)));
        event(&mut current, seq);
    }
    assert_eq!(bus.replay_position(), (5, 3));
    let mut reconnect = bus.subscribe(Some((None, 0)));
    gap(&mut reconnect, "evicted", 1, 3);
    gap(&mut waiting, "slowConsumer", 1, 3);
    for seq in 3..=5 {
        event(&mut reconnect, seq);
        event(&mut waiting, seq);
    }
    assert!(current.try_next().is_none());
}

#[test]
fn a_new_authority_supersedes_pending_eviction_and_parked_cursors() {
    let bus = Arc::new(EventBus::with_capacity(2));
    let mut active = bus.subscribe(None);
    for i in 0..4 {
        bus.publish("old", format!(r#"{{"n":{i}}}"#));
    }
    let mut pending = bus.subscribe(Some((None, 0)));
    let mut inside = bus.subscribe(Some((Some(bus.boot_id()), 2)));
    assert_eq!(bus.advance_auth_boundary(), 5);
    bus.set_history_capacity(1);
    bus.publish("new", "{}".into());
    let mut stale = bus.subscribe(Some((None, 0)));
    for sub in [&mut pending, &mut active, &mut stale] {
        gap(sub, "authChanged", 1, 6);
        assert!(sub.try_next().is_none());
    }
    gap(&mut inside, "authChanged", 3, 6);
    let mut authorized = bus.subscribe(Some((None, 4)));
    event(&mut authorized, 5);
    let mut rebooted = bus.subscribe(Some((Some("other"), 0)));
    gap(&mut rebooted, "bootChanged", 1, 6);
    bus.publish("new", "{}".into());
    event(&mut rebooted, 6);
    event(&mut active, 6);
}

#[test]
fn two_authority_changes_before_the_first_read_keep_the_original_gap_start() {
    let bus = Arc::new(EventBus::with_capacity(2));
    bus.publish("old", "{}".into());
    bus.publish("old", "{}".into());
    bus.advance_auth_boundary();
    bus.publish("middle", "{}".into());
    let mut delayed = bus.subscribe(Some((Some(bus.boot_id()), 0)));
    let mut immediate = bus.subscribe(Some((None, 0)));
    bus.publish("middle", "{}".into());
    gap(&mut immediate, "authChanged", 1, 4);
    event(&mut immediate, 4);
    bus.advance_auth_boundary();
    bus.publish("new", "{}".into());
    gap(&mut delayed, "authChanged", 1, 6);
    assert_eq!(delayed.try_next(), None);
    event(&mut immediate, 5);
    bus.publish("new", "{}".into());
    event(&mut delayed, 6);
}

#[test]
fn async_reader_rechecks_after_eviction_and_oversized_notification() {
    let bus = Arc::new(EventBus::new());
    let mut sub = bus.subscribe(None);
    let mut context = Context::from_waker(Waker::noop());
    {
        let mut future = std::pin::pin!(sub.next());
        assert_eq!(future.as_mut().poll(&mut context), Poll::Pending);
        bus.publish("too-large", "x".repeat(HISTORY_BYTES));
        assert!(matches!(
            future.as_mut().poll(&mut context),
            Poll::Ready(EventDelivery::Gap {
                reason: "evicted",
                from_seq: 1,
                next_seq: 2,
                ..
            })
        ));
    }
    for _ in 0..4 {
        bus.publish("ok", "{}".into());
    }
    bus.set_history_capacity(1);
    let mut future = std::pin::pin!(sub.next());
    assert_eq!(
        future.as_mut().poll(&mut context),
        Poll::Ready(EventDelivery::Gap {
            reason: "slowConsumer",
            from_seq: 2,
            next_seq: 5,
            dropped_count: 3,
        })
    );
}

#[test]
fn concurrent_publishers_account_for_every_cursor_without_private_reader_queues() {
    const WRITERS: u64 = 4;
    const PER_WRITER: u64 = 1024;
    let bus = Arc::new(EventBus::with_capacity(513));
    let mut fast = bus.subscribe(None);
    let mut stalled = bus.subscribe(None);
    let sequences = std::thread::scope(|scope| {
        let mut senders = Vec::new();
        let (published, updates) = std::sync::mpsc::sync_channel(1);
        for worker in 0..WRITERS {
            let stream = &bus;
            let notice = published.clone();
            senders.push(scope.spawn(move || {
                (0..PER_WRITER)
                    .map(|n| {
                        let body = format!(r#"{{"sender":{worker},"index":{n}}}"#);
                        let seq = stream.publish("status", body.clone());
                        if n % 64 == 63 {
                            notice.send(()).expect("reader active");
                        }
                        (seq, body)
                    })
                    .collect::<Vec<_>>()
            }));
        }
        drop(published);
        let mut next = 1;
        for () in updates {
            while let Some(delivery) = fast.try_next() {
                match delivery {
                    EventDelivery::Event(record) => {
                        assert_eq!(record.seq, next);
                        next += 1;
                    }
                    EventDelivery::Gap {
                        from_seq,
                        next_seq,
                        dropped_count,
                        reason,
                    } => {
                        assert_eq!(reason, "slowConsumer");
                        assert_eq!(from_seq, next);
                        assert_eq!(next_seq - from_seq, dropped_count);
                        assert!(next_seq > from_seq);
                        next = next_seq;
                    }
                }
            }
        }
        assert_eq!(next, WRITERS * PER_WRITER + 1);
        senders
            .into_iter()
            .flat_map(|sender| sender.join().expect("publication worker"))
            .collect::<std::collections::BTreeMap<_, _>>()
    });
    let count = WRITERS * PER_WRITER;
    assert_eq!(
        u64::try_from(sequences.len()).expect("small fixture"),
        count
    );
    assert_eq!(
        sequences.keys().copied().collect::<Vec<_>>(),
        (1..=count).collect::<Vec<_>>()
    );
    let oldest = count - 512;
    assert_eq!(bus.replay_position(), (count, oldest));
    let mut resumed = bus.subscribe(Some((None, 0)));
    gap(&mut stalled, "slowConsumer", 1, oldest);
    gap(&mut resumed, "evicted", 1, oldest);
    for seq in oldest..=count {
        let node = stalled.try_next().expect("live item");
        assert_eq!(resumed.try_next(), Some(node.clone()));
        assert!(matches!(node, EventDelivery::Event(rec)
            if rec.seq == seq && rec.data_json.as_ref() == sequences[&seq]));
    }
    assert_eq!(stalled.try_next(), None);
    assert_eq!(resumed.try_next(), None);
}

#[test]
fn exhaustion_cannot_replay_the_last_record_forever() {
    let bus = Arc::new(EventBus::new());
    bus.locked().next_seq = u64::MAX - 1;
    let mut tail = bus.subscribe(None);
    assert_eq!(bus.publish("last", "{}".into()), u64::MAX - 1);
    assert_eq!(bus.publish("overflow", "{}".into()), 0);
    event(&mut tail, u64::MAX - 1);
    assert!(tail.try_next().is_none());
}

#[test]
fn a_certificate_grant_ends_after_the_append_and_before_the_wake() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Wake;

    #[derive(Default)]
    struct Order {
        released_at: AtomicU64,
        observed_at: AtomicU64,
    }

    struct Grant<'a>(&'a EventBus, &'a Order);

    impl Drop for Grant<'_> {
        fn drop(&mut self) {
            // A zero witness also catches releasing the grant under the bus lock.
            let next = self.0.state.try_lock().map_or(0, |state| state.next_seq);
            self.1.released_at.store(next, Ordering::Release);
        }
    }

    impl Wake for Order {
        fn wake(self: Arc<Self>) {
            let at = self.released_at.load(Ordering::Acquire);
            self.observed_at.store(at, Ordering::Release);
        }
    }

    let bus = Arc::new(EventBus::new());
    let mut subscriber = bus.subscribe(None);
    let observation = Arc::new(Order::default());
    let waker = Waker::from(Arc::clone(&observation));
    let mut context = Context::from_waker(&waker);
    let mut pending = std::pin::pin!(subscriber.next());
    assert!(pending.as_mut().poll(&mut context).is_pending());
    let grant = Grant(&bus, &observation);
    assert_eq!(
        bus.publish_certificate_reload_with_grant("local", 3, grant),
        1
    );
    assert_eq!(observation.released_at.load(Ordering::Acquire), 2);
    assert_eq!(observation.observed_at.load(Ordering::Acquire), 2);
    assert!(matches!(pending.as_mut().poll(&mut context),
        Poll::Ready(EventDelivery::Event(record)) if record.seq == 1 && record.kind == "certificateReload"));
}

fn assert_authorization_gap(delivery: &EventDelivery, start: u64, end: u64) {
    assert_eq!(
        *delivery,
        EventDelivery::Gap {
            reason: "authChanged",
            from_seq: start,
            next_seq: end,
            dropped_count: end - start,
        }
    );
}

#[test]
fn terminal_progress_excludes_speculation_and_is_bounded_by_the_first_cut() {
    let bus = Arc::new(EventBus::with_capacity(1));
    let mut sub = bus.subscribe(None);
    let mut progress = sub.checkpoint();
    bus.publish("first", "{}".into());
    event(&mut sub, 1);
    progress.written(&sub);
    bus.publish("prepared", "{}".into());
    event(&mut sub, 2);
    bus.publish("queued", "{}".into());
    // Without a known end, do not infer a loss interval from the tail.
    assert_authorization_gap(&progress.revoked_gap(None), 2, 2);
    assert_eq!(bus.advance_auth_boundary(), 4);
    bus.publish("later", "{}".into());
    assert_eq!(bus.advance_auth_boundary(), 5);
    bus.publish("private", "{}".into());
    gap(&mut sub, "authChanged", 3, 6);
    assert_authorization_gap(&progress.revoked_gap(None), 2, 4);
    assert_authorization_gap(&progress.revoked_gap(Some(3)), 2, 3);
    assert_authorization_gap(&progress.revoked_gap(Some(6)), 2, 4);
    // A still-authorized subscriber can fully write that gap and continue.
    progress.written(&sub);
    bus.publish("another", "{}".into());
    assert_eq!(bus.advance_auth_boundary(), 7);
    assert_authorization_gap(&progress.revoked_gap(None), 6, 7);
}

#[test]
fn terminal_checkpoint_distinguishes_eviction_from_an_unrelated_boot() {
    let bus = Arc::new(EventBus::with_capacity(1));
    bus.publish("earlier", "{}".into());
    bus.publish("current", "{}".into());
    let mut same = bus.subscribe(Some((Some(bus.boot_id()), 0)));
    let mut progress = same.checkpoint();
    let foreign = bus.subscribe(Some((Some("unrelated"), 0))).checkpoint();
    assert_authorization_gap(&progress.revoked_gap(Some(3)), 1, 3);
    gap(&mut same, "evicted", 1, 2);
    progress.written(&same);
    assert_eq!(bus.advance_auth_boundary(), 3);
    assert_authorization_gap(&progress.revoked_gap(None), 2, 3);
    assert_authorization_gap(&foreign.revoked_gap(None), 3, 3);
    drop(same);
    assert_eq!(Arc::strong_count(&bus), 1);
}

#[test]
fn cancellation_wakes_after_recording_the_cut_and_releasing_history() {
    use super::EventRevocation;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Wake;

    struct Publish {
        bus: Arc<EventBus>,
        authority: Arc<EventRevocation>,
        published: AtomicU64,
    }

    impl Wake for Publish {
        fn wake(self: Arc<Self>) {
            let Ok(state) = self.bus.state.try_lock() else {
                return;
            };
            let end = state.next_seq;
            drop(state);
            if self.authority.end_for(&self.bus) == Some(end) {
                let seq = self.bus.publish("after", "{}".into());
                self.published.store(seq, Ordering::Release);
            }
        }
    }

    let bus = Arc::new(EventBus::new());
    let authority = EventRevocation::for_bus(&bus);
    let view = Arc::clone(&authority);
    assert!(view.same_authority(&authority));
    let observer = Arc::new(Publish {
        bus: Arc::clone(&bus),
        authority: view,
        published: AtomicU64::new(0),
    });
    let waker = Waker::from(Arc::clone(&observer));
    let mut context = Context::from_waker(&waker);
    let mut revoke = std::pin::pin!(authority.cancelled());
    assert!(revoke.as_mut().poll(&mut context).is_pending());
    let cursor = bus.subscribe(None).checkpoint();
    assert_eq!(bus.publish("before", "{}".into()), 1);
    authority.cancel();
    assert!(revoke.as_mut().poll(&mut context).is_ready());
    assert_eq!(observer.published.load(Ordering::Acquire), 2);
    authority.cancel();
    assert_eq!(authority.end_for(&bus), Some(2));
    assert_eq!(authority.end_for(&Arc::new(EventBus::new())), None);
    assert_authorization_gap(&cursor.revoked_gap(authority.end_for(&bus)), 1, 2);
    assert_eq!(bus.replay_position(), (2, 1));
}
