// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::empty_flow_vision_xudp_tests::{mux_context, tcp_target};
use super::*;
use crate::outbound_mux_pool::{encode_forward_mux_frame, read_forward_mux_frame};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LIMIT: Duration = Duration::from_secs(15);

#[tokio::test]
async fn only_an_eof_before_the_next_frame_is_clean() {
    let admission = CarrierAdmission::new(None, LIMIT);
    let caller = CancellationToken::new();
    let (writer, _rx) = mpsc::channel(2);
    let mut tasks = JoinSet::new();
    let mut packet = new_stream(3);
    let options = packet.get_mut(5).expect("options");
    *options |= MUX_OPT_DATA;
    packet.extend_from_slice(&[0, 3, 1, 2, 3]);
    for end in 0..=packet.len() {
        let mut bytes = packet.get(..end).expect("valid prefix");
        let result = receive_frame(&mut bytes, &mut tasks, &writer, &caller, &admission).await;
        if end == 0 {
            assert!(matches!(result, Ok(None)));
        } else if end == packet.len() {
            let (frame, _) = result.expect("valid").expect("frame");
            assert_eq!(frame.payload.as_deref(), Some([1, 2, 3].as_slice()));
        } else {
            assert!(matches!(result, Err(AsyncSocksSessionError::Session(
                crate::SocksSessionError::RelayIo {
                    kind: io::ErrorKind::UnexpectedEof, ..
                }
            ))), "cut at {end}");
        }
    }
    let mut invalid = [0u8, 1].as_slice();
    let result = receive_frame(&mut invalid, &mut tasks, &writer, &caller, &admission).await;
    assert!(matches!(result, Err(AsyncSocksSessionError::Session(
        crate::SocksSessionError::RelayIo {
            kind: io::ErrorKind::InvalidData, ..
        }
    ))));
}

#[tokio::test(start_paused = true)]
async fn keepalives_do_not_renew_the_empty_interval_and_a_pending_open_is_bounded() {
    use tokio::time::advance;
    let empty = Duration::from_secs(4);
    let admission = CarrierAdmission::new(Some(empty), LIMIT);
    let beat = encode_forward_mux_frame(&MuxFrame {
        session_id: 0,
        status: MuxStatus::KeepAlive,
        opt: 0,
        target: None,
        endpoints: None,
        payload: None,
    }, None).expect("control frame");
    for _ in 0..3 {
        advance(Duration::from_secs(1)).await;
        assert!(admission.read(&mut beat.as_slice()).await.expect("heartbeat").is_some());
    }
    advance(Duration::from_secs(2)).await;
    assert!(admission.read(&mut beat.as_slice()).await.expect("idle").is_none());
    assert!(admission.activity.acquire().is_none());

    let admission = CarrierAdmission::new(Some(empty), LIMIT);
    let (mut reader, mut writer) = tokio::io::duplex(128);
    writer.write_all(&[0]).await.expect("partial length");
    let mut read = Box::pin(admission.read(&mut reader));
    tokio::select! {
        biased;
        _ = &mut read => panic!("partial prefix must wait"),
        () = std::future::ready(()) => {}
    }
    advance(empty + empty).await;
    tokio::select! {
        biased;
        _ = &mut read => panic!("incomplete opening lost its setup allowance"),
        () = std::future::ready(()) => {}
    }
    let result = tokio::time::timeout(LIMIT + LIMIT, read).await.expect("bounded frame");
    assert!(matches!(result, Err(ReverseWireError::Io(io::ErrorKind::TimedOut))));
}

#[tokio::test]
async fn a_failed_handler_cannot_be_reaped_as_a_clean_carrier_exit() {
    for draining in [false, true] {
        let mut tasks = JoinSet::new();
        let task = tasks.spawn(std::future::pending());
        task.abort();
        let (sender, _receiver) = mpsc::channel(1);
        let (mut input, _peer) = tokio::io::duplex(8);
        let cancel = CancellationToken::new();
        let status = tokio::time::timeout(LIMIT, async {
            if draining {
                drain_handlers(&mut tasks, &sender, &cancel).await
            } else {
                let admission = CarrierAdmission::new(None, LIMIT);
                receive_frame(&mut input, &mut tasks, &sender, &cancel, &admission)
                    .await
                    .map(|_| ())
            }
        })
        .await
        .expect("handler termination must wake the owner");
        assert!(matches!(
            status,
            Err(AsyncSocksSessionError::Session(
                crate::SocksSessionError::RelayAborted
            ))
        ));
        assert!(tasks.is_empty());
    }
}

fn new_stream(sid: u16) -> Vec<u8> {
    encode_forward_mux_frame(
        &MuxFrame {
            session_id: sid,
            status: MuxStatus::New,
            opt: 0,
            target: Some(tcp_target()),
            endpoints: None,
            payload: None,
        },
        None,
    )
    .expect("valid TCP request")
}

async fn collect_ends(split: usize) -> Vec<u16> {
    let mut ctx = mux_context(false, false);
    ctx.tcp_relay = true;
    let cancel = CancellationToken::new();
    let (io, mut peer) = tokio::io::duplex(4096);
    let session = serve_inbound_forward_mux_cool_io(io, ctx, &cancel);
    tokio::pin!(session);
    let second = new_stream(2);
    peer.write_all(&new_stream(1)).await.expect("first request");
    peer.write_all(&second[..split])
        .await
        .expect("prefix of second request");
    // The current-thread executor cannot finish the rejecting child until
    // the owner has consumed the entire available prefix and yielded.
    tokio::select! {
        biased;
        result = &mut session => panic!("premature carrier exit: {result:?}"),
        () = std::future::ready(()) => {}
    }
    let first = read_forward_mux_frame(&mut peer)
        .await
        .expect("first rejection")
        .0;
    assert_eq!((first.session_id, first.status), (1, MuxStatus::End));
    peer.write_all(&second[split..])
        .await
        .expect("second request tail");
    peer.shutdown().await.expect("finish requests");
    session.await.expect("drain handlers");
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest)
        .await
        .expect("read all responses");
    let mut input = rest.as_slice();
    let mut ends = vec![1];
    while !input.is_empty() {
        let frame = read_forward_mux_frame(&mut input)
            .await
            .expect("complete wire reply")
            .0;
        assert_eq!(frame.status, MuxStatus::End);
        ends.push(frame.session_id);
    }
    ends
}

#[tokio::test]
async fn rejected_tcp_stream_sends_one_end_per_request() {
    let ids = tokio::time::timeout(LIMIT, collect_ends(0))
        .await
        .expect("bounded rejections");
    assert_eq!(ids, [1, 2]);
}

#[tokio::test]
async fn joining_a_completed_handler_preserves_partial_sibling_headers() {
    tokio::time::timeout(LIMIT, async {
        for split in [1, 2, 4, new_stream(2).len() - 1] {
            let ids = collect_ends(split).await;
            assert!(ids.contains(&2), "prefix={split}, replies={ids:?}");
            assert_eq!(ids, [1, 2]);
        }
    })
    .await
    .expect("bounded split-frame delivery");
}

#[tokio::test]
async fn shutdown_reserves_one_end_even_when_the_data_queue_is_full() {
    let (tx, mut rx) = mpsc::channel(1);
    let cancel = CancellationToken::new();
    let ends = EndQueue::default();
    let mut writer = MuxNatWriteAdapter::new(7, tx.clone(), cancel.clone(), ends.clone());
    writer.write_all(b"last").await.expect("fill wire queue");
    tokio::select! {
        biased;
        result = writer.write_all(b"pending") => panic!("DATA cannot be committed yet: {result:?}"),
        () = std::future::ready(()) => {}
    }
    tokio::time::timeout(LIMIT, writer.shutdown())
        .await
        .expect("END is independent of DATA capacity")
        .expect("END");
    writer.shutdown().await.expect("idempotent finish");
    writer.finish();
    assert!(ends.contains(7));
    assert_eq!(rx.recv().await.expect("DATA").frame.status, MuxStatus::Keep);
    ends.flushed(7).expect("only one END");
    assert!(!ends.contains(7));
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let mut blocked = MuxNatWriteAdapter::new(8, tx, cancel.clone(), ends.clone());
    blocked.write_all(b"held").await.expect("saturate writer");
    cancel.cancel();
    let failure = tokio::time::timeout(LIMIT, blocked.shutdown())
        .await
        .expect("cancelled shutdown")
        .expect_err("channel still full");
    assert_eq!(failure.kind(), std::io::ErrorKind::Interrupted);
    assert!(!ends.contains(8));
}

#[tokio::test]
async fn writer_finishes_after_eof_even_if_a_migration_route_still_has_a_sender() {
    let (io, mut peer) = tokio::io::duplex(256);
    let (route, wire) = mpsc::channel(2);
    route.try_send(mux_end_msg(9)).expect("queue final frame");
    let done = CancellationToken::new();
    done.cancel();
    tokio::time::timeout(
        LIMIT,
        writer::run(
            io,
            wire,
            CancellationToken::new(),
            done,
            EndQueue::default(),
        ),
    )
    .await
    .expect("route must not pin the detached writer")
    .expect("clean drain");
    assert!(route.is_closed());
    let last = read_forward_mux_frame(&mut peer)
        .await
        .expect("trailing frame")
        .0;
    assert_eq!((last.status, last.session_id), (MuxStatus::End, 9));
    assert_eq!(peer.read(&mut [0]).await.expect("closed wire"), 0);
}

#[tokio::test(start_paused = true)]
async fn server_carrier_cancellation_and_idle_deadline_interrupt_the_transport_fin() {
    struct Stall;
    impl AsyncWrite for Stall {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(input.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    let (sender, wire) = mpsc::channel(1);
    drop(sender);
    let cancel = CancellationToken::new();
    let run = writer::run(
        Stall,
        wire,
        cancel.clone(),
        CancellationToken::new(),
        EndQueue::default(),
    );
    tokio::pin!(run);
    tokio::select! {
        biased;
        result = &mut run => panic!("transport FIN should stall: {result:?}"),
        () = std::future::ready(()) => {}
    }
    cancel.cancel();
    tokio::time::timeout(LIMIT, run)
        .await
        .expect("interrupt transport shutdown")
        .expect("cooperative stop");

    let (sender, wire) = mpsc::channel(1);
    drop(sender);
    let mut tasks = JoinSet::new();
    let ends = EndQueue::default();
    let shutdown = ends.shutdown_started().clone();
    let cancel = CancellationToken::new();
    tasks.spawn(writer::run(Stall, wire, cancel.clone(), CancellationToken::new(), ends));
    tokio::time::timeout(LIMIT, shutdown.cancelled()).await.expect("entered FIN");
    let result = tokio::time::timeout(LIMIT, finish_carrier(
        &mut tokio::io::empty(), &mut tasks, &shutdown, &cancel, true,
    )).await.expect("idle deadline");
    assert!(matches!(result, Err(AsyncSocksSessionError::Session(
        crate::SocksSessionError::RelayIo {
            direction: crate::SocksRelayDirection::Downlink,
            operation: crate::SocksRelayOperation::HalfClose,
            kind: io::ErrorKind::TimedOut,
        }
    ))));
    assert!(tasks.is_empty());
}

#[tokio::test]
async fn crossed_keepalive_is_harmless_but_partial_or_new_frames_fail_the_close() {
    let heartbeat = encode_forward_mux_frame(&MuxFrame {
        session_id: 0, status: MuxStatus::KeepAlive, opt: 0,
        target: None, endpoints: None, payload: None,
    }, None).expect("control");
    for (tail, kind) in [
        (Vec::new(), None),
        (vec![0], Some(io::ErrorKind::UnexpectedEof)),
        (new_stream(3), Some(io::ErrorKind::InvalidData)),
    ] {
        let mut incoming = heartbeat.clone();
        incoming.extend(tail);
        let mut tasks = JoinSet::new();
        tasks.spawn(async { Ok(()) });
        let result = finish_carrier(
            &mut incoming.as_slice(), &mut tasks,
            &CancellationToken::new(), &CancellationToken::new(), true,
        ).await;
        if let Some(expected) = kind {
            assert!(matches!(result, Err(AsyncSocksSessionError::Session(
                crate::SocksSessionError::RelayIo {
                    direction: crate::SocksRelayDirection::Uplink,
                    operation: crate::SocksRelayOperation::Read, kind: reported,
                }
            )) if reported == expected));
        } else {
            result.expect("only a heartbeat and EOF");
        }
        assert!(tasks.is_empty());
    }
}
