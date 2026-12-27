// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::sing_mux::SingMuxProtocol;
use weneed_routing_core::{Host, Network};

mod abandonment;
mod transport;
use transport::{DATA, Mode, Wire};

struct Fixture {
    pool: OutboundMuxPool,
    wire: Wire,
    _reader: MuxUdpReader,
    writer: MuxUdpWriter,
}

fn target(port: u16) -> RouteDest {
    RouteDest::new(
        Network::Udp,
        Host::Ip(std::net::Ipv4Addr::LOCALHOST.into()),
        port,
    )
}

async fn fixture(cool: bool, multi: bool) -> Fixture {
    let (_listener, mut pool) = silent_carrier().await;
    let wire = Wire::default();
    let dest = target(53);
    let (reader, writer) = if cool {
        pool.plan.protocol = NativeMultiplexProtocol::MuxCool;
        let session = Arc::new(MuxCoolClientSession::start(
            wire.clone(),
            None,
            CancellationToken::new(),
        ));
        pool.state
            .lock()
            .await
            .carriers
            .push(cool_entry(&session, 1));
        session
            .open_udp_with_mode(&dest, multi)
            .await
            .expect("Mux.Cool datagrams")
    } else {
        let cancel = CancellationToken::new();
        let session = SingMuxClientSession::connect(
            wire.clone(),
            SingMuxProtocol::Smux,
            false,
            cancel.clone(),
        )
        .await
        .expect("Smux carrier");
        let address = route_dest_to_vless(&dest);
        let stream = session
            .open_stream(&StreamRequest {
                flags: STREAM_FLAG_UDP | if multi { STREAM_FLAG_ADDR } else { 0 },
                destination: address.clone(),
            })
            .await
            .expect("Smux packets");
        let mut state = pool.state.lock().await;
        state.carriers.push(Arc::new(CarrierEntry::new_sing_mux(
            session,
            cancel.clone(),
            None,
            crate::vless_raw_state::CarrierReuse::default(),
        )));
        state.start_udp(
            SingMuxUdpStream::new(stream, multi, address.clone()),
            address,
            multi,
            pool.pool_cancel.clone(),
            cancel,
        )
    };
    Fixture {
        pool,
        wire,
        _reader: reader,
        writer,
    }
}

async fn send(writer: &mut MuxUdpWriter, multi: bool) -> Result<(), UdpDispatchError> {
    if multi {
        writer.send_to(&target(5353), DATA).await
    } else {
        writer.send(DATA).await
    }
}

async fn confirm_errors(cool: bool) {
    for multi in [false, true] {
        for mode in [Mode::Reject, Mode::Timeout] {
            let mut test = fixture(cool, multi).await;
            test.wire.set(mode);
            let result = send(&mut test.writer, multi).await;
            assert!(
                result.is_err(),
                "queued datagram reported as committed: cool={cool} multi={multi} mode={mode:?}"
            );
            if cool {
                let expected = if matches!(mode, Mode::Timeout) {
                    std::io::ErrorKind::TimedOut
                } else {
                    std::io::ErrorKind::BrokenPipe
                };
                assert!(
                    matches!(result,Err(UdpDispatchError::Io(kind)) if kind==expected),
                    "local transport cause lost: {result:?}"
                );
            }
            test.wire.set(Mode::Pass);
            assert!(
                send(&mut test.writer, multi).await.is_err(),
                "failed writer was reused"
            );
            assert!(test.pool.shutdown_bounded(Instant::now() + BOUND).await);
            assert!(test.wire.copies() <= 1);
        }
    }
}

#[tokio::test]
async fn sing_mux_udp_reports_local_write_and_flush_errors() {
    tokio::time::timeout(BOUND, confirm_errors(false))
        .await
        .expect("bounded sing-mux errors");
}

#[tokio::test]
async fn mux_cool_udp_reports_local_write_and_flush_errors() {
    tokio::time::timeout(BOUND, confirm_errors(true))
        .await
        .expect("bounded Mux.Cool errors");
}

async fn delivery(cool: bool, multi: bool, abandon: bool) {
    let mut test = fixture(cool, multi).await;
    test.wire.set(Mode::BlockFlush);
    let mut pending = Box::pin(send(&mut test.writer, multi));
    tokio::select! {
        biased;
        result = &mut pending => panic!("send completed before flush: {result:?} cool={cool} multi={multi}"),
        () = test.wire.blocked() => {}
    }
    assert_eq!(test.wire.copies(), 1);
    if abandon {
        let deadline = tokio::time::Instant::now();
        assert!(
            tokio::time::timeout_at(deadline, pending.as_mut())
                .await
                .is_err()
        );
        drop(pending);
        test.wire.set(Mode::Pass);
        assert!(
            send(&mut test.writer, multi).await.is_err(),
            "ambiguous packet replayed"
        );
    } else {
        test.wire.set(Mode::Pass);
        pending.await.expect("successful flush");
        send(&mut test.writer, multi)
            .await
            .expect("next packet uses a new receipt");
    }
    assert!(test.pool.shutdown_bounded(Instant::now() + BOUND).await);
    assert_eq!(test.wire.copies(), if abandon { 1 } else { 2 });
}

#[tokio::test]
async fn pending_flush_cannot_acknowledge_a_datagram_or_replay_it_after_timeout() {
    tokio::time::timeout(BOUND, async {
        for cool in [false, true] {
            for multi in [false, true] {
                for abandon in [false, true] {
                    delivery(cool, multi, abandon).await;
                }
            }
        }
    })
    .await
    .expect("packet flush and cancellation");
}

#[tokio::test]
async fn withdrawal_before_the_worker_starts_suppresses_the_queued_packet() {
    tokio::time::timeout(BOUND, async {
        for cool in [false, true] {
            for multi in [false, true] {
                let mut test = fixture(cool, multi).await;
                // A current-thread worker cannot start until this poll yields.
                assert_pending(send(&mut test.writer, multi)).await;
                assert!(send(&mut test.writer, multi).await.is_err());
                let entry = Arc::clone(&test.pool.state.lock().await.carriers[0]);
                if let CarrierBackend::MuxCool(session) = &entry.backend {
                    session.drain_writer().await;
                }
                assert!(test.pool.shutdown_bounded(Instant::now() + BOUND).await);
                assert_eq!(test.wire.copies(), 0);
            }
        }
    })
    .await
    .expect("abandoned datagram teardown");
}

#[tokio::test]
async fn cancellation_before_queue_admission_does_not_poison_a_fresh_udp_flow() {
    tokio::time::timeout(BOUND, async {
        let mut test = fixture(true, true).await;
        let entry = Arc::clone(&test.pool.state.lock().await.carriers[0]);
        let CarrierBackend::MuxCool(session) = &entry.backend else {
            panic!("expected Mux.Cool")
        };
        let ready = session
            .writer_tx
            .reserve_many(session.writer_tx.max_capacity())
            .await
            .expect("hold all wire capacity");
        assert_pending(send(&mut test.writer, true)).await;
        assert_eq!(test.wire.copies(), 0);
        drop(ready);
        send(&mut test.writer, true)
            .await
            .expect("unused reservation is safe to replace");
        assert_eq!(test.wire.copies(), 1);
        assert!(test.pool.shutdown_bounded(Instant::now() + BOUND).await);
    })
    .await
    .expect("queue cancellation and later submission");
}

#[tokio::test]
async fn a_full_mux_cool_reply_inbox_cannot_hold_up_send_or_change_its_route() {
    use crate::outbound_mux_pool::{encode_forward_mux_frame, read_forward_mux_frame};
    use crate::vless_reverse::{MUX_OPT_DATA, MuxFrame, MuxStatus};
    use tokio::io::AsyncWriteExt;

    tokio::time::timeout(BOUND, async {
        let (wire, mut peer) = tokio::io::duplex(64 * 1024);
        let session = MuxCoolClientSession::start(wire, None, CancellationToken::new());
        let (reader, mut writer) = session
            .open_udp_with_mode(&target(53), true)
            .await
            .expect("UDP association");
        let (open, gid) = read_forward_mux_frame(&mut peer).await.expect("NEW");
        let response = encode_forward_mux_frame(
            &MuxFrame {
                session_id: open.session_id,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: open.target.clone(),
                endpoints: None,
                payload: Some(b"incoming".to_vec()),
            },
            gid,
        )
        .expect("wire reply");
        for _ in 0..=MUX_CHANNEL_CAP {
            peer.write_all(&response).await.expect("fill inbound queue");
        }
        let MuxUdpReader::MuxCool { rx, .. } = &reader else {
            panic!("Mux.Cool reader")
        };
        while rx.len() < MUX_CHANNEL_CAP {
            tokio::task::yield_now().await;
        }
        for (explicit, port) in [(true, 5353), (false, 53)] {
            send(&mut writer, explicit)
                .await
                .expect("send while replies are full");
            let (frame, id) = read_forward_mux_frame(&mut peer)
                .await
                .expect("committed packet");
            assert_eq!(id, gid);
            assert_eq!(frame.session_id, open.session_id);
            assert_eq!(frame.target.expect("route address").port, port);
            assert_eq!(frame.payload.as_deref(), Some(DATA));
        }
        assert!(session.shutdown_bounded(Instant::now() + BOUND).await);
    })
    .await
    .expect("full downstream inbox must not block local commits");
}

#[tokio::test]
async fn abandoned_shared_wire_packet_keeps_healthy_siblings_writable() {
    use crate::native_socks_transport::NativeSocksWrite;
    tokio::time::timeout(BOUND, async {
        let mut test = fixture(true, true).await;
        let entry = Arc::clone(&test.pool.state.lock().await.carriers[0]);
        let CarrierBackend::MuxCool(session) = &entry.backend else {
            panic!("Mux.Cool carrier")
        };
        let (_reader, mut sibling) = session
            .open_tcp(&destination())
            .await
            .expect("existing TCP sibling");
        test.wire.set(Mode::BlockFlush);
        let mut pending = Box::pin(send(&mut test.writer, true));
        tokio::select! {
            result = &mut pending => panic!("missing pending receipt {result:?}"),
            () = test.wire.blocked()=>{}
        }
        drop(pending);
        assert!(test.writer.close().await.is_err());
        // The wire is still blocked. TCP keeps its ordinary bounded queue,
        // independent of the extra per-packet completion for UDP.
        tokio::select! {
            biased;
            written = sibling.write(b"tcp") => assert_eq!(written.expect("queue sibling frame"),3),
            () = std::future::ready(()) => panic!("TCP incorrectly waited for a UDP receipt"),
        }
        test.wire.set(Mode::Pass);
        let (_other, mut healthy) = session
            .open_udp_with_mode(&target(1234), false)
            .await
            .expect("second stream");
        healthy
            .send(b"another")
            .await
            .expect("unrelated UDP receipt");
        assert!(!session.is_closed());
        assert_eq!(test.wire.copies(), 1);
        assert!(test.pool.shutdown_bounded(Instant::now() + BOUND).await);
    })
    .await
    .expect("sibling stream progress");
}

#[tokio::test]
async fn a_stuck_abandoned_frame_terminates_the_wire_without_restarting_the_write() {
    tokio::time::timeout(BOUND + BOUND, async {
        let mut test = fixture(true, false).await;
        let entry = Arc::clone(&test.pool.state.lock().await.carriers[0]);
        test.wire.set(Mode::BlockFlush);
        let mut pending = Box::pin(send(&mut test.writer, false));
        tokio::select! {
            result = &mut pending => panic!("flush unexpectedly finished: {result:?}"),
            () = test.wire.blocked() => {}
        }
        drop(pending);
        entry.cancel.cancelled().await;
        assert!(send(&mut test.writer, false).await.is_err());
        assert_eq!(test.wire.copies(), 1);
        assert!(test.pool.shutdown_bounded(Instant::now() + BOUND).await);
    })
    .await
    .expect("stalled frame must release the shared writer");
}

#[tokio::test]
async fn blocked_udp_close_reports_timeout_and_queues_one_end() {
    use crate::outbound_mux_pool::read_forward_mux_frame;
    use crate::vless_reverse::MuxStatus;
    tokio::time::timeout(BOUND + BOUND, async {
        let (session, _token, mut peer) = connected_mux_cool();
        let (_reader, mut writer) = session
            .open_udp_with_mode(&target(53), false)
            .await
            .expect("UDP association");
        let first = read_forward_mux_frame(&mut peer).await.expect("NEW").0;
        let permits = session
            .writer_tx
            .try_reserve_many(session.writer_tx.max_capacity())
            .expect("hold END slot");
        assert!(matches!(
            writer.close().await,
            Err(UdpDispatchError::Io(std::io::ErrorKind::TimedOut))
        ));
        assert!(writer.send(DATA).await.is_err());
        drop(writer);
        drop(permits);
        session.drain_writer().await;
        let end = read_forward_mux_frame(&mut peer)
            .await
            .expect("deferred END")
            .0;
        assert_eq!(
            (end.session_id, end.status),
            (first.session_id, MuxStatus::End)
        );
        assert_eq!(peer.read(&mut [0]).await.expect("one END only"), 0);
        assert!(session.shutdown_bounded(Instant::now() + BOUND).await);
    })
    .await
    .expect("writer queue cannot make closing unbounded");
}
