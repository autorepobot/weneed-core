// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn queued_close_observes_the_peer_winner_without_claiming_a_local_flush() {
    for reject in [false, true] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (
                Fixture {
                    client, mut peers, ..
                },
                _,
            ) = test_client();
            let mut stream = open(&client).await;
            stream.writer.enable_half_close();
            let mut peer = peers.recv().await.expect("physical peer");
            drain_authentication_and_first_open(&mut peer).await;
            let session = any_session(&client);
            let control = session.stream_control(1).expect("first stream");
            let result = {
                // One poll on the current-thread runtime enqueues Close without
                // yielding to the writer. Deliver the peer terminal first.
                let finish = stream.writer.finish_upload();
                tokio::pin!(finish);
                std::future::poll_fn(|cx| {
                    assert!(finish.as_mut().poll(cx).is_pending());
                    Poll::Ready(())
                })
                .await;
                assert_eq!(session.controls.capacity(), CONTROL_CAPACITY - 1);
                let (command, payload) = if reject {
                    (Command::SynAck, vec![1])
                } else {
                    (Command::Fin, Vec::new())
                };
                dispatch_frame(
                    &session,
                    FrameHeader {
                        command,
                        stream_id: 1,
                        data_len: u16::from(reject),
                    },
                    payload,
                )
                .await
                .expect("peer terminal");
                dispatch_frame(
                    &session,
                    FrameHeader {
                        command: Command::HeartRequest,
                        stream_id: 73,
                        data_len: 0,
                    },
                    Vec::new(),
                )
                .await
                .expect("barrier");
                finish.await
            };
            let mut fins = 0;
            loop {
                let (header, _) = read_frame(&mut peer).await;
                if header.command == Command::Fin && header.stream_id == 1 {
                    fins += 1;
                }
                if header.command == Command::HeartResponse && header.stream_id == 73 {
                    break;
                }
            }
            let facts = control.facts.snapshot();
            assert_eq!(
                fins,
                usize::from(reject),
                "only rejection owns a cleanup FIN"
            );
            assert_eq!(facts.write_shutdown_at, None, "no local upload FIN flushed");
            if reject {
                let error = result.expect_err("rejection must remain visible");
                assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
                let first = facts.first_failure.expect("first failure");
                assert_eq!(
                    (first.phase, first.kind),
                    (
                        Phase::ResponseHeader,
                        Kind::Io(io::ErrorKind::ConnectionRefused)
                    )
                );
            } else {
                assert!(matches!(
                    result,
                    Ok(crate::vless_raw_io::VlessRawUploadEnd::AnyTlsStreamClosed { .. })
                ));
                assert_eq!(facts.first_failure, None);
            }
            stream.writer.close_session().await.expect("release owner");
            assert_eq!(control.facts.snapshot().first_failure, facts.first_failure);
            assert!(session.admits_new(None));
            client.shutdown().await;
        })
        .await
        .expect("peer close barrier must converge");
    }
}

#[tokio::test]
async fn transport_failure_precedes_close_even_before_slot_teardown() {
    let (
        Fixture {
            client, mut peers, ..
        },
        _,
    ) = test_client();
    let mut stream = open(&client).await;
    stream.writer.enable_half_close();
    let _peer = peers.recv().await.expect("keep the peer alive");
    let session = any_session(&client);
    let control = session.stream_control(1).expect("first stream");
    let failure = VlessRawFailure::new(Phase::Read, Kind::Io(io::ErrorKind::ConnectionReset));
    session.fail(failure);
    let err = stream
        .writer
        .finish_upload()
        .await
        .expect_err("transport failure");
    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    stream
        .writer
        .close_session()
        .await
        .expect("release closed stream");
    assert_eq!(control.facts.snapshot().write_shutdown_at, None);
    assert_eq!(control.facts.snapshot().first_failure, Some(failure));
    client.shutdown().await;
}

#[tokio::test]
async fn directional_fin_preserves_banner_and_releases_only_after_close() {
    for payload in [b"".as_slice(), b"x"] {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (
                Fixture {
                    client, mut peers, ..
                },
                _,
            ) = test_client();
            let mut first = open(&client).await;
            first.writer.enable_half_close();
            let mut peer = peers.recv().await.expect("physical peer");
            drain_authentication_and_first_open(&mut peer).await;
            let session = any_session(&client);
            if !payload.is_empty() {
                assert_eq!(first.writer.write(payload).await.expect("upload"), 1);
                assert_eq!(read_until(&mut peer, Command::Psh, 1).await.1, payload);
            }
            let end = first.writer.finish_upload().await.expect("directional FIN");
            let crate::vless_raw_io::VlessRawUploadEnd::RequestTerminalFlushed { at } = end else {
                panic!("missing local terminal: {end:?}");
            };
            let facts = session
                .stream_control(1)
                .expect("retained slot")
                .facts
                .snapshot();
            assert_eq!(facts.write_shutdown_at, Some(at));
            assert_eq!(facts.first_failure, None);
            assert_eq!(
                first.writer.finish_upload().await.expect("idempotent FIN"),
                end
            );
            read_until(&mut peer, Command::Fin, 1).await;
            assert_eq!(session.active_count(), 1);
            assert!(!session.admits_new(None));
            let error = first
                .writer
                .write(b"late")
                .await
                .expect_err("no post-FIN data");
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            let banner = vec![0x57; 4096];
            let mut reply = encode_frame(Command::Psh, 1, &banner).expect("banner");
            reply.extend_from_slice(&encode_frame(Command::Fin, 1, &[]).expect("peer FIN"));
            peer.write_all(&reply).await.expect("send after FIN");
            let mut data = Vec::new();
            let mut buf = [0; 509];
            loop {
                let count = first.reader.read(&mut buf).await.expect("banner read");
                if count == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..count]);
            }
            assert_eq!(data, banner);
            assert!(!session.admits_new(None));
            first.writer.close_session().await.expect("retire caller");
            assert!(session.admits_new(None));
            client.shutdown().await;
        })
        .await
        .expect("directional FIN exchange");
    }
}

#[tokio::test]
async fn full_close_after_directional_fin_retires_slot_without_another_fin() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let (
            Fixture {
                client, mut peers, ..
            },
            _,
        ) = test_client();
        let mut first = open(&client).await;
        first.writer.enable_half_close();
        let mut peer = peers.recv().await.expect("physical peer");
        drain_authentication_and_first_open(&mut peer).await;
        first.writer.finish_upload().await.expect("local FIN");
        read_until(&mut peer, Command::Fin, 1).await;
        first.writer.close_session().await.expect("full close");
        let session = any_session(&client);
        assert!(session.admits_new(None));
        assert_eq!(session.active_count(), 0);
        peer.write_all(&encode_frame(Command::HeartRequest, 99, &[]).expect("heartbeat"))
            .await
            .expect("queue barrier");
        loop {
            let (header, _) = read_frame(&mut peer).await;
            if header.command != Command::Waste {
                assert_eq!(
                    (header.command, header.stream_id),
                    (Command::HeartResponse, 99)
                );
                break;
            }
        }
        client.shutdown().await;
    })
    .await
    .expect("FIN and heartbeat barrier");
}

#[tokio::test]
async fn heartbeat_pressure_preserves_wire_fin_and_stream_error() {
    for reject in [false, true] {
        tokio::time::timeout(Duration::from_secs(30), async {
            let BackpressureFixture {
                client,
                mut first,
                second,
                mut peer,
                other_peer,
                session,
                entered,
                release,
            } = backpressure_fixture().await;
            let (response, receipt) = oneshot::channel();
            session
                .commands
                .send(SessionCommand::Write {
                    sid: 1,
                    data: b"blocked".to_vec(),
                    response,
                })
                .await
                .expect("submit gated write");
            entered.notified().await;
            for _ in 0..CONTROL_CAPACITY * 2 {
                let header = FrameHeader {
                    command: Command::HeartRequest,
                    stream_id: 73,
                    data_len: 0,
                };
                dispatch_frame(&session, header, Vec::new())
                    .await
                    .expect("heartbeat pressure is not a transport failure");
            }
            if reject {
                let (waiter, rejected) = oneshot::channel();
                session
                    .streams
                    .lock()
                    .expect("stream table")
                    .get_mut(&1)
                    .expect("first slot")
                    .synack = Some(waiter);
                let header = FrameHeader {
                    command: Command::SynAck,
                    stream_id: 1,
                    data_len: 1,
                };
                dispatch_frame(&session, header, vec![1])
                    .await
                    .expect("reject only this stream");
                let failure = rejected
                    .await
                    .expect("open waiter notified")
                    .expect_err("rejected open");
                assert_eq!(failure.kind, Kind::Io(io::ErrorKind::ConnectionRefused));
                let error = first
                    .reader
                    .read(&mut [0])
                    .await
                    .expect_err("rejected stream");
                assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
            }
            drop(first.writer);
            assert!(!session.admits_new(None), "FIN still pending");
            release.notify_one();
            assert!(receipt.await.expect("gated write completion").is_err());
            read_until(&mut peer, Command::Fin, 1).await;
            while !session.admits_new(None) {
                assert!(!session.is_closed(), "physical session must survive");
                tokio::task::yield_now().await;
            }
            drop((first.reader, second, other_peer));
            client.shutdown().await;
        })
        .await
        .expect("heartbeat pressure must converge");
    }
}
