// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Wake, Waker};

#[derive(Default)]
struct WakeCounter(AtomicUsize);

impl Wake for WakeCounter {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

fn poll_without_self_wake(pending: &mut PendingCommands) {
    let counter = Arc::new(WakeCounter::default());
    let waker = Waker::from(Arc::clone(&counter));
    let mut cx = Context::from_waker(&waker);
    assert!(pending.poll_auth_index(&mut cx).is_pending());
    assert_eq!(
        counter.0.load(Ordering::Relaxed),
        0,
        "must not schedule a spin"
    );
}

async fn admit_next(pair: &LoopbackPair, pending: &mut PendingCommands) {
    let recv = pair
        .server_conn
        .accept_uni()
        .await
        .expect("incoming command");
    pending.streams.push(IncomingUni::new(recv));
    pending.accepted += 1;
}

fn retained(pending: &PendingCommands) -> usize {
    pending
        .streams
        .iter()
        .map(IncomingUni::retained_capacity)
        .sum()
}

async fn resume_session(pair: &LoopbackPair, mut pending: PendingCommands) -> Session {
    let client = async {
        let mut auth = open(pair, &valid_auth_frame(&pair.client_conn)).await;
        auth.finish().expect("finish authentication");
    };
    let (credential, ()) = tokio::join!(pending.receive_auth(&pair.server_conn), client);
    let mut body = credential
        .expect("released authentication credit")
        .into_body();
    let mut uuid = [0; 16];
    let mut token = [0; 32];
    body.read_exact(&mut uuid).await.expect("UUID");
    body.read_exact(&mut token).await.expect("token");
    let TuicAuthOutcome::Authenticated(user) =
        pair.runtime
            .verify_connection_auth(&pair.server_conn, &uuid, &token)
    else {
        panic!("credential rejected after stream handoff");
    };
    assert_eq!(user.uuid, test_uuid_bytes());
    Session::run(
        pair,
        AuthenticatedPreAuth {
            user,
            staged: pending.streams,
        },
        pair.uni_limit,
    )
}

#[tokio::test]
async fn mixed_staging_reuses_reservations_already_held_by_live_packets() {
    mixed_window(8000).await;
}

#[tokio::test]
async fn reclaim_allocation_padding_when_wire_bytes_exactly_fit() {
    mixed_window(BODY_BUDGET - 7 * 7000).await;
}

async fn mixed_window(last_len: usize) {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(8).await;
        let addr = TuicAddress::Socket("192.0.2.1:53".parse().expect("target"));
        let mut pending = PendingCommands::new(pair.uni_limit);
        let mut slow = Vec::new();
        let first = vec![0x5a; 7001 - 15];
        for id in 1..=7 {
            let wire = encode_packet_uni(4, id, &addr, &first).expect("partial packet");
            assert_eq!(wire.len(), 7003);
            slow.push(open(&pair, &wire[..7002]).await);
            admit_next(&pair, &mut pending).await;
        }
        poll_fn(|cx| {
            assert!(pending.poll_auth_index(cx).is_pending());
            if pending
                .streams
                .iter()
                .all(|stream| stream.buffered_len() == 7000)
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let held = retained(&pending);
        assert!(held >= 7 * 7000);
        assert!(7 * 7000 + last_len <= BODY_BUDGET);
        let last = vec![0x3d; last_len - 15];
        let wire = encode_packet_uni(4, 8, &addr, &last).expect("complete packet");
        assert_eq!(wire.len(), last_len + 2);
        finish_acked(open(&pair, &wire).await).await;
        check_credit_exhausted(&pair).await;
        admit_next(&pair, &mut pending).await;

        // The entire last stream is acknowledged. One pass must consume
        // all readable bytes and FIN without an unrelated network wake.
        poll_without_self_wake(&mut pending);
        let final_stream = &pending.streams[7];
        let total = retained(&pending);
        assert!(total <= BODY_BUDGET);
        assert_eq!(
            final_stream.buffered_len(),
            last_len,
            "held={held}, retained={total}, free={}, finished={}",
            BODY_BUDGET - total,
            final_stream.is_finished()
        );
        assert!(
            final_stream.is_finished(),
            "the eighth FIN must return credit"
        );
        let mut session = resume_session(&pair, pending).await;
        let UdpCommand::Packet {
            header, payload, ..
        } = session.next().await
        else {
            panic!("expected the complete eighth packet");
        };
        assert_eq!((header.assoc_id, header.pkt_id), (4, 8));
        assert_eq!(payload.as_ref(), last);
        for mut send in slow {
            send.write_all(&[0x5a]).await.expect("last payload byte");
            send.finish().expect("finish partial packet");
        }
        let mut ids = BTreeSet::new();
        for _ in 0..7 {
            let UdpCommand::Packet {
                header, payload, ..
            } = session.next().await
            else {
                panic!("expected a delayed packet");
            };
            assert_eq!(header.assoc_id, 4);
            assert!(ids.insert(header.pkt_id), "duplicate resumed packet");
            assert_eq!(payload.as_ref(), first);
        }
        assert_eq!(ids, (1..=7).collect());
        session.finish().await;
    })
    .await
    .expect("mixed window handoff guard");
}

#[tokio::test]
async fn later_reset_refunds_credit_to_an_earlier_ready_stream_without_a_wake() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(8).await;
        let addr = TuicAddress::Socket("192.0.2.2:53".parse().expect("target"));
        let mut pending = PendingCommands::new(pair.uni_limit);
        let last_len = BODY_BUDGET - 7 * 7000 + 1;
        let data = vec![0x2a; last_len - 15];
        let wire = encode_packet_uni(1, 1, &addr, &data).expect("packet");
        let mut first = open(&pair, &wire[..2]).await;
        admit_next(&pair, &mut pending).await;
        let mut slow = Vec::new();
        for id in 2..=8 {
            let wire = encode_packet_uni(1, id, &addr, &vec![0x33; 7001 - 15]).expect("packet");
            slow.push(open(&pair, &wire[..7002]).await);
            admit_next(&pair, &mut pending).await;
        }
        poll_fn(|cx| {
            assert!(pending.poll_auth_index(cx).is_pending());
            if pending
                .streams
                .iter()
                .skip(1)
                .all(|s| s.buffered_len() == 7000)
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        first
            .write_all(&wire[2..])
            .await
            .expect("finish packet bytes");
        finish_acked(first).await;
        poll_without_self_wake(&mut pending);
        assert_eq!(retained(&pending), BODY_BUDGET);
        assert_eq!(pending.streams[0].buffered_len(), last_len - 1);
        assert!(!pending.streams[0].is_finished());
        check_credit_exhausted(&pair).await;
        poll_without_self_wake(&mut pending);
        assert_eq!(retained(&pending), BODY_BUDGET);

        // This reset is the only new inbound event. The first stream's
        // final byte is already present and cannot wake a blocked read.
        slow.pop()
            .expect("last live stream")
            .reset(0u32.into())
            .expect("reset last stream");
        poll_fn(|cx| {
            assert!(pending.poll_auth_index(cx).is_pending());
            if pending.streams.len() == 8 {
                return Poll::Pending;
            }
            assert_eq!(pending.streams.len(), 7);
            assert!(
                pending.streams[0].is_finished(),
                "revisit the earlier stream before parking"
            );
            assert_eq!(pending.streams[0].buffered_len(), last_len);
            assert!(retained(&pending) <= BODY_BUDGET);
            Poll::Ready(())
        })
        .await;
        let mut session = resume_session(&pair, pending).await;
        let UdpCommand::Packet {
            header, payload, ..
        } = session.next().await
        else {
            panic!("expected the previously blocked packet");
        };
        assert_eq!(header.pkt_id, 1);
        assert_eq!(payload.as_ref(), data);
        session.finish().await;
        drop(slow);
    })
    .await
    .expect("bounded retry after a later reset");
}

#[tokio::test]
async fn only_live_shortfalls_and_available_vacancies_are_reserved() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(4).await;
        let mut pending = PendingCommands::new(pair.uni_limit);
        let addr = TuicAddress::Socket("192.0.2.3:53".parse().expect("target"));
        let mut slow = Vec::new();
        for (id, bytes) in [(1, 1024usize), (2, 4096)] {
            let wire = encode_packet_uni(1, id, &addr, &vec![1; bytes + 1 - 15]).expect("packet");
            slow.push(open(&pair, &wire[..bytes + 2]).await);
            admit_next(&pair, &mut pending).await;
        }
        finish_acked(open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, 3]).await).await;
        admit_next(&pair, &mut pending).await;
        poll_fn(|cx| {
            assert!(pending.poll_auth_index(cx).is_pending());
            if pending.streams[0].buffered_len() == 1024
                && pending.streams[1].buffered_len() == 4096
                && pending.streams[2].is_finished()
            {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        let mut budget = BodyBudget::new();
        for stream in &pending.streams {
            budget
                .charge(stream)
                .expect("charge each allocation exactly once");
        }
        let remaining = BODY_BUDGET - 1024 - 4096 - 2;
        assert_eq!(budget.free, remaining);
        assert_eq!(budget.live, 2);
        assert_eq!(budget.shortfall, 512);
        assert_eq!(
            budget.limit(0, 4, 3),
            remaining - 512 - SMALL_COMMAND_RESERVE
        );
        assert_eq!(budget.limit(0, 4, 0), remaining - 512);
        drop(slow);
    })
    .await
    .expect("bounded live and retired slot check");
}
