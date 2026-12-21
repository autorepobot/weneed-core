// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::termination_tests::RetirementRecorder;
use super::*;
use weneed_anytls_session::encode_frame;

#[tokio::test(start_paused = true)]
async fn terminal_cancel_preserves_the_confirmed_cause_after_a_partial_write() {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(ServerWireMsg::Data {
        sid: 1,
        data: vec![3; 32],
    })
    .expect("admitted data");
    let (writer, mut peer) = tokio::io::duplex(1);
    let stop = CancellationToken::new();
    let input = async {
        assert_eq!(
            peer.read_u8().await.expect("partial output"),
            Command::Psh.as_u8()
        );
        Ok(AsyncRawSocksSessionTermination::Cancelled)
    };
    let observation = RetirementRecorder::default();
    let outcome = tokio::time::timeout(
        Duration::from_secs(20),
        termination::supervise(&stop, input, writer, rx, Some(16_377), &observation),
    )
    .await
    .expect("writer must retire");
    assert!(tx.is_closed());
    assert_eq!(
        observation.events(),
        [WireRetirement::CancelledDrainExpired]
    );
    assert!(
        matches!(outcome, Ok(Ok(AsyncRawSocksSessionTermination::Cancelled))),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn retiring_a_different_stream_keeps_the_partial_header_and_payload() {
    let payload = b"uninterrupted";
    let wire = encode_frame(Command::Psh, 17, payload).expect("test frame");
    for split in 1..wire.len() {
        let (mut peer, mut reader) = tokio::io::duplex(1024);
        let (tx, mut done) = mpsc::unbounded_channel();
        peer.write_all(&wire[..split]).await.expect("prefix");
        let mut retired = Vec::new();
        let (header, content) = {
            let next = wire_reader::receive(&mut reader, &mut done, |id| retired.push(id));
            tokio::pin!(next);
            std::future::poll_fn(|cx| {
                assert!(next.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            tx.send(8).expect("unrelated completion");
            std::future::poll_fn(|cx| {
                assert!(next.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            peer.write_all(&wire[split..]).await.expect("suffix");
            peer.shutdown().await.expect("send EOF");
            tokio::time::timeout(Duration::from_secs(20), next)
                .await
                .expect("read makes progress")
                .expect("whole frame")
                .expect("no false EOF")
        };
        assert_eq!(retired, [8]);
        assert_eq!(header.stream_id, 17, "split {split}");
        assert_eq!(header.command, Command::Psh);
        assert_eq!(content, payload, "split {split}");
    }
}

#[tokio::test]
async fn incomplete_frame_header_is_not_a_clean_peer_close() {
    let wire = encode_frame(Command::Psh, 71, b"data").expect("frame");
    for end in 0..wire.len() {
        let mut reader = &wire[..end];
        let (_tx, mut done) = mpsc::unbounded_channel();
        let next = wire_reader::receive(&mut reader, &mut done, |_| {}).await;
        if end == 0 {
            assert!(next.expect("clean peer close").is_none());
        } else {
            assert_eq!(
                next.expect_err("truncated frame").kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_wire_writer_releases_a_stalled_partial_frame() {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(ServerWireMsg::Data {
        sid: 1,
        data: vec![7; 64],
    })
    .expect("pending data");
    let (writer, mut reader) = tokio::io::duplex(1);
    let cancel = CancellationToken::new();
    let mut task = tokio::spawn(run_anytls_writer(writer, rx, cancel.clone(), Some(16_377)));
    let first = reader
        .read_u8()
        .await
        .expect("writer has made a short write");
    assert_eq!(first, Command::Psh.as_u8());
    cancel.cancel();
    let failure = tokio::time::timeout(Duration::from_secs(20), &mut task)
        .await
        .expect("cancel must not detach a blocked writer")
        .expect("join writer")
        .expect_err("a partial frame cannot complete without a reader");
    assert!(matches!(failure, wire_writer::WriteFailure::DrainExpired));
    assert_eq!(failure.into_io().kind(), io::ErrorKind::TimedOut);
    assert!(tx.is_closed());
}

#[tokio::test(start_paused = true)]
async fn cancellation_drains_only_the_admitted_batch_without_replay() {
    let (tx, rx) = mpsc::channel(2);
    let payload = b"owned";
    tx.try_send(ServerWireMsg::Data {
        sid: 7,
        data: payload.to_vec(),
    })
    .expect("first frame");
    let (writer, mut reader) = tokio::io::duplex(1);
    let stop = CancellationToken::new();
    let task = tokio::spawn(run_anytls_writer(writer, rx, stop.clone(), Some(16_377)));
    let mut wire = vec![reader.read_u8().await.expect("first byte")];
    tx.try_send(ServerWireMsg::Data {
        sid: 7,
        data: b"not admitted".to_vec(),
    })
    .expect("second batch");
    stop.cancel();
    reader
        .read_to_end(&mut wire)
        .await
        .expect("drain owned bytes");
    task.await.expect("join writer").expect("successful drain");
    assert_eq!(
        wire,
        encode_frame(Command::Psh, 7, payload).expect("expected wire")
    );
}

#[tokio::test(start_paused = true)]
async fn writer_failure_interrupts_a_pending_input_wait() {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(ServerWireMsg::Data {
        sid: 9,
        data: vec![1],
    })
    .expect("queue data");
    let (writer, reader) = tokio::io::duplex(1);
    drop(reader);
    let stop = CancellationToken::new();
    let error = tokio::time::timeout(
        Duration::from_secs(20),
        termination::supervise(&stop, std::future::pending(), writer, rx, Some(16_377), &()),
    )
    .await
    .expect("writer exit releases input")
    .expect_err("broken wire");
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert!(stop.is_cancelled());
    assert!(tx.is_closed());
}

#[tokio::test(start_paused = true)]
async fn dropping_a_supervisor_retires_its_blocked_writer() {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(ServerWireMsg::Data {
        sid: 10,
        data: vec![2; 64],
    })
    .expect("queue data");
    let (writer, mut peer) = tokio::io::duplex(1);
    let stop = CancellationToken::new();
    {
        let supervisor =
            termination::supervise(&stop, std::future::pending(), writer, rx, Some(16_377), &());
        tokio::pin!(supervisor);
        tokio::select! {
            result = &mut supervisor => panic!("supervisor exited early: {result:?}"),
            byte = peer.read_u8() => assert_eq!(byte.expect("short write"), Command::Psh.as_u8()),
        }
    }
    tokio::time::timeout(Duration::from_secs(20), tx.closed())
        .await
        .expect("dropping the session must release the physical writer");
}
