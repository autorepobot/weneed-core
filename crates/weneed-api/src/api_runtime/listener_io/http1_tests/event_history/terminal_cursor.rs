// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reconcile one complete frame with a terminal gap, without releasing
//! the single-thread executor between the old publications and the cut.

use super::super::event_lifetime::Cut;
use super::{Arc, BOUND, EventDelivery, Wire, encoded, listener, open, timeout};

async fn terminal_range(wire: Wire, unread: u64, cut: Cut) {
    let (owner, _, bus) = listener();
    cut.prepare(&owner);
    let mut session = open(wire, owner, 2048, None).await;
    let mut origin = bus.subscribe(None);
    assert_eq!(bus.publish("delivered", "{}".to_owned()), 1);
    let first = origin.try_next().expect("first payload");
    session.read(&encoded(wire, &bus, &first)).await;
    for n in 0..unread {
        assert_eq!(bus.publish("unread", format!("{n}")), n + 2);
    }
    let end = cut.revoke(&session.endpoint, &bus);
    let mut received = Vec::new();
    while let Some(frame) = session.body.data().await {
        let part = frame.expect("terminal event");
        session
            .body
            .flow_control()
            .release_capacity(part.len())
            .expect("return response credit");
        received.extend_from_slice(&part);
        assert!(received.len() <= 1024);
    }
    if wire == Wire::Grpc {
        let headers = session
            .body
            .trailers()
            .await
            .expect("reply")
            .expect("grpc status");
        assert_eq!(headers["grpc-status"], "16");
    }
    session.close(false).await;
    let target = EventDelivery::Gap {
        reason: "authChanged",
        dropped_count: unread,
        from_seq: 2,
        next_seq: end,
    };
    let zero = EventDelivery::Gap {
        reason: "authChanged",
        dropped_count: 0,
        from_seq: end,
        next_seq: end,
    };
    let matches_known = received == encoded(wire, &bus, &target);
    let matches_zero = received == encoded(wire, &bus, &zero);
    println!(
        "END grpc={} unread={unread} next={end} correct={matches_known} empty={matches_zero} cut={cut:?}",
        wire == Wire::Grpc
    );
    assert!(
        matches_known,
        "unread range must match the last completely written frame"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn an_idle_h2_subscription_has_a_consistent_next_sequence() {
    timeout(BOUND, async {
        terminal_range(Wire::Events, 0, Cut::Immediate).await;
        terminal_range(Wire::Grpc, 0, Cut::Immediate).await;
    })
    .await
    .expect("bounded empty range");
}

#[tokio::test(flavor = "current_thread")]
async fn h2_events_preserve_known_unread_counts() {
    timeout(BOUND, terminal_range(Wire::Events, 2, Cut::Immediate))
        .await
        .expect("H2 end");
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_events_preserve_known_unread_counts() {
    timeout(BOUND, terminal_range(Wire::Grpc, 2, Cut::Immediate))
        .await
        .expect("gRPC end");
}

#[tokio::test(flavor = "current_thread")]
async fn reset_returns_the_cursor_even_when_a_frame_is_waiting_on_credit() {
    timeout(BOUND,async{
        for wire in [Wire::Events,Wire::Grpc] {
            for partial in [false,true] {
                let (owner,_,bus)=listener();
                let initial=Arc::strong_count(&bus);
                let mut session=open(wire,owner,1,None).await;
                let admitted=Arc::strong_count(&bus);
                assert_eq!(admitted,initial+1);
                if partial {
                    bus.publish("pending","{}".into());
                    let first=session.body.data().await.expect("data").expect("first octet");
                    assert_eq!(first.len(),1);
                }
                session.request.send_reset(::h2::Reason::CANCEL);
                // Neither a later publication nor host stop is needed for cleanup.
                while Arc::strong_count(&bus)!=initial {
                    tokio::task::yield_now().await;
                }
                println!("RESET grpc={} partial={partial} initial={initial} admitted={admitted} returned={}",wire==Wire::Grpc,Arc::strong_count(&bus));
                session.close(false).await;
            }
        }
    }).await.expect("reset releases the pending reader");
}

#[tokio::test(flavor = "current_thread")]
async fn later_activity_cannot_extend_a_closed_h2_or_grpc_range() {
    timeout(BOUND, async {
        for cut in [Cut::ListenerOnly, Cut::DelayedFence, Cut::MultipleRotations] {
            for wire in [Wire::Events, Wire::Grpc] {
                terminal_range(wire, 2, cut).await;
            }
        }
    })
    .await
    .expect("bounded late H2 activity");
}
