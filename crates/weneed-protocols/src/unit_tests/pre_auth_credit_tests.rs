// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::collections::BTreeSet;
use std::future::Future;

async fn finish_acked(mut send: quinn::SendStream) {
    send.finish().expect("send FIN");
    assert_eq!(send.stopped().await.expect("FIN acknowledgement"), None);
}

async fn check_credit_exhausted(pair: &LoopbackPair) {
    let opening = pair.client_conn.open_uni();
    tokio::pin!(opening);
    poll_fn(|cx| {
        assert!(
            opening.as_mut().poll(cx).is_pending(),
            "client still had stream credit"
        );
        Poll::Ready(())
    })
    .await;
}

async fn authenticate_after_credit(pair: &LoopbackPair) -> AuthenticatedPreAuth {
    exchange_after_credit(pair, false).await
}

async fn exchange_after_credit(pair: &LoopbackPair, only_one_credit: bool) -> AuthenticatedPreAuth {
    let stop = CancellationToken::new();
    let server = wait_for_authentication(
        &pair.server_conn,
        None,
        &pair.runtime,
        Duration::from_secs(15),
        pair.uni_limit,
        &stop,
    );
    let client = async {
        let mut auth = pair
            .client_conn
            .open_uni()
            .await
            .expect("open Authenticate after credit");
        if only_one_credit {
            // The Authenticate stream has no bytes yet. It cannot have
            // been observed or released by the server.
            check_credit_exhausted(pair).await;
        }
        auth.write_all(&valid_auth_frame(&pair.client_conn))
            .await
            .expect("write auth");
        auth.finish().expect("finish auth");
    };
    let (user, ()) = tokio::join!(
        async {
            server
                .await
                .expect("server must release enough uni credit for Authenticate")
        },
        client
    );
    assert_eq!(user.user.uuid, test_uuid_bytes());
    user
}

async fn round_trip_controls(limit: u16) {
    let pair = setup_loopback_with_limit(u32::from(limit)).await;
    for id in 1..=limit {
        let [hi, lo] = id.to_be_bytes();
        let send = open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, hi, lo]).await;
        finish_acked(send).await;
    }
    check_credit_exhausted(&pair).await;
    let auth = authenticate_after_credit(&pair).await;
    assert_eq!(auth.staged.len(), usize::from(limit));
    let mut session = Session::run(&pair, auth, usize::from(limit));
    let mut seen = BTreeSet::new();
    for _ in 0..limit {
        let UdpCommand::Dissociate(id) = session.next().await else {
            panic!("expected a resumed control command");
        };
        assert!(seen.insert(id), "duplicate control {id}");
    }
    assert_eq!(seen, (1..=limit).collect());
    session.finish().await;
}

#[tokio::test]
async fn one_acknowledged_control_releases_the_only_uni_credit() {
    tokio::time::timeout(GUARD, round_trip_controls(1))
        .await
        .expect("one-stream guard");
}

#[tokio::test]
async fn eight_acknowledged_controls_release_a_full_uni_window() {
    tokio::time::timeout(GUARD, round_trip_controls(8))
        .await
        .expect("eight-stream guard");
}

async fn round_trip_packets(limit: u16) {
    let pair = setup_loopback_with_limit(u32::from(limit)).await;
    let addr = TuicAddress::Socket("192.0.2.21:53".parse().expect("packet target"));
    let mut expected = std::collections::BTreeMap::new();
    for id in 1..=limit {
        // The body after the command prefix is a multiple of the read
        // quantum. The final read must still observe EOF and free credit.
        let data = vec![u8::try_from(id).expect("small id"); 4096 - 15];
        let wire = encode_packet_uni(33, id, &addr, &data).expect("packet");
        assert_eq!(wire.len(), 4098);
        finish_acked(open(&pair, &wire).await).await;
        expected.insert(id, data);
    }
    check_credit_exhausted(&pair).await;
    let auth = authenticate_after_credit(&pair).await;
    assert_eq!(auth.staged.len(), usize::from(limit));
    let mut session = Session::run(&pair, auth, 2);
    for _ in 0..limit {
        let UdpCommand::Packet {
            header,
            payload,
            reply_mode,
        } = session.next().await
        else {
            panic!("expected a packet");
        };
        assert_eq!(header.assoc_id, 33);
        assert_eq!(header.addr, addr);
        assert_eq!(reply_mode, UdpReplyMode::QuicUniStream);
        assert_eq!(
            payload,
            expected.remove(&header.pkt_id).expect("unique packet id")
        );
    }
    assert_eq!(expected.len(), 0);
    session.finish().await;
}

#[tokio::test]
async fn one_full_packet_releases_the_only_uni_credit() {
    tokio::time::timeout(GUARD, round_trip_packets(1))
        .await
        .expect("single packet guard");
}

#[tokio::test]
async fn eight_full_packets_release_credit_before_the_auth_stream() {
    tokio::time::timeout(GUARD, round_trip_packets(8))
        .await
        .expect("packet window guard");
}

#[tokio::test]
async fn final_auth_header_can_arrive_late_after_repeated_credit_reuse() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(1).await;
        let stop = CancellationToken::new();
        let server = wait_for_authentication(
            &pair.server_conn,
            None,
            &pair.runtime,
            Duration::from_secs(15),
            pair.uni_limit,
            &stop,
        );
        let client = async {
            for n in 1..MAX_PRE_AUTH_UNI_STREAMS {
                let id = u8::try_from(n).expect("bounded id");
                finish_acked(open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, id]).await).await;
            }
            let bytes = valid_auth_frame(&pair.client_conn);
            let mut last = open(&pair, &bytes[..1]).await;
            check_credit_exhausted(&pair).await;
            last.write_all(&bytes[1..])
                .await
                .expect("late authentication suffix");
            last.finish().expect("finish last auth");
        };
        let (user, ()) = tokio::join!(server, client);
        let auth = user.expect("authentication in slot 32");
        assert_eq!(auth.staged.len(), MAX_PRE_AUTH_UNI_STREAMS - 1);
        let mut session = Session::run(&pair, auth, 1);
        for n in 1..MAX_PRE_AUTH_UNI_STREAMS {
            let UdpCommand::Dissociate(id) = session.next().await else {
                panic!("expected control after credit reuse");
            };
            assert_eq!(usize::from(id), n);
        }
        session.finish().await;
    })
    .await
    .expect("last-slot guard");
}

#[tokio::test]
async fn delayed_control_tail_and_fin_wake_the_waiting_auth_reader() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(1).await;
        let mut send = open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0xab]).await;
        let recv = pair
            .server_conn
            .accept_uni()
            .await
            .expect("partial control");
        let mut pending = PendingCommands::new(pair.uni_limit);
        pending.streams.push(IncomingUni::new(recv));
        pending.accepted = 1;
        poll_fn(|cx| {
            assert!(pending.poll_auth_index(cx).is_pending());
            if pending.streams[0].retained_capacity() > 0 {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        check_credit_exhausted(&pair).await;
        let client = async {
            send.write_all(&[0xcd]).await.expect("delayed tail");
            finish_acked(send).await;
            finish_acked(open(&pair, &valid_auth_frame(&pair.client_conn)).await).await;
        };
        let (auth, ()) = tokio::join!(pending.receive_auth(&pair.server_conn), client);
        let mut credentials = [0; 48];
        auth.expect("auth after delayed control")
            .into_body()
            .read_exact(&mut credentials)
            .await
            .expect("credentials");
        assert_eq!(credentials, valid_auth_frame(&pair.client_conn)[2..]);
        let mut body = Vec::new();
        pending
            .streams
            .pop()
            .expect("saved control")
            .into_body()
            .read_to_end(&mut body)
            .await
            .expect("replay control");
        assert_eq!(body, [0xab, 0xcd]);
    })
    .await
    .expect("must re-poll an unfinished body");
}

#[tokio::test]
async fn large_incomplete_packets_leave_room_for_small_commands_and_replay_exactly() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(8).await;
        let addr = TuicAddress::Socket("192.0.2.11:53".parse().expect("packet target"));
        let data: Vec<_> = (0..=u8::MAX).cycle().take(32_768).collect();
        let mut tails = Vec::new();
        for id in 1..=6 {
            let wire = encode_packet_uni(11, id, &addr, &data).expect("large packet");
            let (prefix, tail) = wire.split_at(wire.len() - 7);
            tails.push((open(&pair, prefix).await, tail.to_vec()));
        }
        // Quinn coalesces MAX_STREAMS at this window size. Completing two
        // controls must suffice even if six packet streams are still open.
        for id in [7, 8] {
            finish_acked(open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, id]).await).await;
        }
        check_credit_exhausted(&pair).await;
        let auth = authenticate_after_credit(&pair).await;
        let retained: usize = auth.staged.iter().map(IncomingUni::retained_capacity).sum();
        assert!(retained <= BODY_BUDGET, "retained {retained} bytes");
        assert_eq!(auth.staged.len(), 8);
        let mut session = Session::run(&pair, auth, 8);
        let mut controls = BTreeSet::new();
        for _ in 0..2 {
            let UdpCommand::Dissociate(id) = session.next().await else {
                panic!("incomplete packet was delivered");
            };
            assert!(controls.insert(id));
        }
        assert_eq!(controls, BTreeSet::from([7, 8]));
        for (mut stream, tail) in tails {
            stream.write_all(&tail).await.expect("resume packet");
            stream.finish().expect("finish packet");
        }
        let mut packets = BTreeSet::new();
        for _ in 0..6 {
            let UdpCommand::Packet {
                header, payload, ..
            } = session.next().await
            else {
                panic!("expected packet after sending tail");
            };
            assert_eq!(header.assoc_id, 11);
            assert_eq!(payload.as_ref(), data.as_slice());
            assert!(packets.insert(header.pkt_id));
        }
        assert_eq!(packets, (1..=6).collect());
        session.finish().await;
    })
    .await
    .expect("bounded staging and resumption guard");
}

#[tokio::test]
async fn exact_staging_boundary_observes_fin_and_returns_credit() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(1).await;
        let addr = TuicAddress::Socket("192.0.2.12:53".parse().expect("packet target"));
        let allowance = BODY_BUDGET;
        let data = vec![0xaa; allowance - 8 - addr.encoded_len()];
        let frame = encode_packet_uni(1, 2, &addr, &data).expect("packet");
        assert_eq!(frame.len(), allowance + IncomingUni::PREFIX_LEN);
        finish_acked(open(&pair, &frame).await).await;
        check_credit_exhausted(&pair).await;
        let auth = authenticate_after_credit(&pair).await;
        assert_eq!(auth.staged[0].retained_capacity(), allowance);
        let mut session = Session::run(&pair, auth, 1);
        let UdpCommand::Packet { payload, .. } = session.next().await else {
            panic!("expected fully staged packet");
        };
        assert_eq!(payload.as_ref(), data);
        session.finish().await;
    })
    .await
    .expect("full staging buffer must not hide FIN");
}

#[tokio::test]
async fn one_returned_credit_is_enough_when_seven_commands_are_incomplete() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(8).await;
        let mut incomplete = Vec::new();
        for id in 1u8..=7 {
            incomplete.push((id, open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0]).await));
        }
        finish_acked(open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, 8]).await).await;
        check_credit_exhausted(&pair).await;
        let auth = exchange_after_credit(&pair, true).await;
        assert_eq!(auth.staged.len(), 8);
        let mut session = Session::run(&pair, auth, 8);
        assert!(matches!(session.next().await, UdpCommand::Dissociate(8)));
        for (id, mut send) in incomplete {
            send.write_all(&[id]).await.expect("resume partial control");
            send.finish().expect("send delayed FIN");
        }
        let mut ids = BTreeSet::new();
        for _ in 1..=7 {
            let UdpCommand::Dissociate(id) = session.next().await else {
                panic!("expected a control");
            };
            assert!(ids.insert(id));
        }
        assert_eq!(ids, (1..=7).collect());
        session.finish().await;
    })
    .await
    .expect("credit must not wait for a second completed stream");
}

#[tokio::test]
async fn completed_streams_return_unused_allocation_to_the_shared_budget() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_with_limit(1).await;
        let stop = CancellationToken::new();
        let server = wait_for_authentication(
            &pair.server_conn,
            None,
            &pair.runtime,
            Duration::from_secs(15),
            pair.uni_limit,
            &stop,
        );
        let addr = TuicAddress::Socket("192.0.2.22:53".parse().expect("packet target"));
        let data = vec![0x7e; BODY_BUDGET / 2 - 8 - addr.encoded_len()];
        let client = async {
            for id in [1, 2] {
                let wire = encode_packet_uni(55, id, &addr, &data).expect("half-budget packet");
                finish_acked(open(&pair, &wire).await).await;
            }
            finish_acked(open(&pair, &valid_auth_frame(&pair.client_conn)).await).await;
        };
        let (user, ()) = tokio::join!(server, client);
        let auth = user.expect("two exact half-budget packets");
        assert_eq!(auth.staged.len(), 2);
        let retained_bytes: usize = auth.staged.iter().map(IncomingUni::retained_capacity).sum();
        assert_eq!(retained_bytes, BODY_BUDGET);
        let mut session = Session::run(&pair, auth, 1);
        for id in [1, 2] {
            let UdpCommand::Packet {
                header, payload, ..
            } = session.next().await
            else {
                panic!("expected resumed half-budget packet");
            };
            assert_eq!(header.pkt_id, id);
            assert_eq!(payload.as_ref(), data);
        }
        session.finish().await;
    })
    .await
    .expect("shared byte budget boundary");
}

#[tokio::test]
async fn incomplete_last_command_is_polled_again_instead_of_rejected_at_the_cap() {
    tokio::time::timeout(GUARD, async {
        let pair = setup_loopback_pair().await;
        let mut pending = PendingCommands::new(pair.uni_limit);
        for _ in 1..MAX_PRE_AUTH_UNI_STREAMS {
            let mut send = open(&pair, &[TUIC_VERSION, CMD_DISSOCIATE, 0, 5]).await;
            send.finish().expect("control FIN");
            let recv = pair.server_conn.accept_uni().await.expect("control");
            pending.streams.push(IncomingUni::new(recv));
            pending.accepted += 1;
        }
        let frame = valid_auth_frame(&pair.client_conn);
        let mut final_stream = open(&pair, &frame[..1]).await;
        let last = pair.server_conn.accept_uni().await.expect("last slot");
        pending.streams.push(IncomingUni::new(last));
        pending.accepted += 1;
        assert_eq!(pending.accepted, MAX_PRE_AUTH_UNI_STREAMS);
        poll_fn(|cx| {
            assert!(pending.poll_auth_index(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        final_stream
            .write_all(&frame[1..])
            .await
            .expect("supply last command byte and credentials");
        final_stream.finish().expect("authentication FIN");
        let auth = pending
            .receive_auth(&pair.server_conn)
            .await
            .expect("resume last command");
        let mut credentials = [0; 48];
        auth.into_body()
            .read_exact(&mut credentials)
            .await
            .expect("complete credentials");
        assert_eq!(credentials, frame[2..]);
        assert_eq!(pending.streams.len(), MAX_PRE_AUTH_UNI_STREAMS - 1);
    })
    .await
    .expect("pending command at admission cap");
}

#[path = "pre_auth_budget_tests.rs"]
mod budget;
