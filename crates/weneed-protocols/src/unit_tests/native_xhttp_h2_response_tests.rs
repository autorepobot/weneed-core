// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[derive(Clone, Copy, Debug)]
enum Reply {
    Status503,
    DuplicateStatus,
    ShortBody,
    Trailers,
    InvalidTrailers,
    PseudoAfterField,
    FinishedReset,
}

async fn frame(wire: &mut TcpStream, kind: u8, flags: u8, id: u32, data: &[u8]) {
    let size = u32::try_from(data.len()).unwrap();
    wire.write_all(&size.to_be_bytes()[1..]).await.unwrap();
    wire.write_all(&[kind, flags]).await.unwrap();
    wire.write_all(&id.to_be_bytes()).await.unwrap();
    wire.write_all(data).await.unwrap();
}

async fn response_peer(
    listener: TcpListener,
    reply: Reply,
    done: tokio::sync::oneshot::Receiver<()>,
) {
    let (mut wire, _) = listener.accept().await.unwrap();
    wire.set_nodelay(true).unwrap();
    let mut preface = [0; 24];
    wire.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    frame(&mut wire, 4, 0, 0, &[]).await;
    let mut ids = Vec::new();
    while ids.len() < 2 {
        let mut head = [0; 9];
        wire.read_exact(&mut head).await.unwrap();
        let size = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        assert!(size <= 16_384);
        let mut data = vec![0; size];
        wire.read_exact(&mut data).await.unwrap();
        if head[3] == 1 {
            ids.push(u32::from_be_bytes(head[5..9].try_into().unwrap()));
        }
        if head[3] == 4 && head[4] & 1 == 0 {
            frame(&mut wire, 4, 1, 0, &[]).await;
        }
    }
    assert_eq!(ids, [1, 3]);
    match reply {
        Reply::FinishedReset => {
            frame(&mut wire, 1, 4, 1, &[0x88]).await;
            frame(&mut wire, 0, 1, 1, b"done").await;
            frame(&mut wire, 3, 0, 1, &0_u32.to_be_bytes()).await;
        }
        Reply::Status503 => frame(&mut wire, 1, 5, 1, b"\x08\x03503").await,
        Reply::DuplicateStatus => frame(&mut wire, 1, 5, 1, &[0x88, 0x88]).await,
        Reply::ShortBody => {
            // HPACK literal with indexed name 28 is Content-Length.
            frame(&mut wire, 1, 4, 1, &[0x88, 0x0f, 0x0d, 1, b'4']).await;
            frame(&mut wire, 0, 1, 1, b"x").await;
        }
        Reply::Trailers | Reply::InvalidTrailers | Reply::PseudoAfterField => {
            frame(&mut wire, 1, 4, 1, &[0x88]).await;
            frame(&mut wire, 0, 0, 1, b"tail").await;
            let fields: &[u8] = if matches!(reply, Reply::Trailers) {
                b"\x00\x05x-end\x03yes".as_slice()
            } else if matches!(reply, Reply::PseudoAfterField) {
                &[0x4f, 0x00, 0x88] // The original fixture placed :status after accept-charset.
            } else {
                &[0x88]
            };
            frame(&mut wire, 1, 5, 1, fields).await;
        }
    }
    frame(&mut wire, 1, 4, 3, &[0x88]).await;
    frame(&mut wire, 0, 1, 3, b"sibling").await;
    let _ = done.await;
}

async fn reader(
    plan: &UploadPlan,
    tasks: &DriverRegistry,
    dial: &Dial<'_>,
) -> (Reservation, ResponseReader) {
    let mut slot = plan
        .pool
        .reserve(tasks, dial, SlotKind::Fixed, async {
            Ok(RawIo::Plain(TcpStream::connect(dial.server).await.unwrap()))
        })
        .await
        .unwrap();
    let req = Request::get(format!("http://{}/x", dial.server))
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    let (future, _) = slot
        .submit(req, true, dial.deadline, dial.cancel)
        .await
        .unwrap();
    (slot, ResponseReader::new(future))
}

#[tokio::test]
async fn h2_status_framing_and_trailers_keep_the_original_source_and_a_healthy_sibling() {
    for reply in [
        Reply::Status503,
        Reply::DuplicateStatus,
        Reply::ShortBody,
        Reply::Trailers,
        Reply::InvalidTrailers,
        Reply::PseudoAfterField,
    ] {
        tokio::time::timeout(WAIT, async {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (done, stop) = tokio::sync::oneshot::channel();
            let peer = tokio::spawn(response_peer(listener, reply, stop));
            let cancel = CancellationToken::new();
            let dial = Dial {
                server: address,
                scope: None,
                deadline: Instant::now() + WAIT,
                cancel: &cancel,
            };
            let tasks = DriverRegistry::new();
            let plan = plan(1, 4);
            let (slot, mut subject) = reader(&plan, &tasks, &dial).await;
            let (sibling_slot, mut sibling) = reader(&plan, &tasks, &dial).await;
            assert!(Arc::ptr_eq(&slot.flow.parent, &sibling_slot.flow.parent));
            let mut data = Vec::new();
            let result = subject.read_to_end(&mut data).await;
            let first_error = result.as_ref().err().map(io::Error::kind);
            match reply {
                Reply::Status503 => {
                    let error = result.unwrap_err();
                    assert_eq!(
                        error.get_ref().and_then(|source| source.downcast_ref()),
                        Some(&weneed_transport_core::PacketSendError::BadStatus(503))
                    );
                }
                Reply::Trailers => {
                    assert_eq!(result.unwrap(), 4);
                    assert_eq!(&data, b"tail");
                    let trailers = subject.trailers.as_ref().unwrap();
                    assert_eq!(trailers.len(), 1);
                    assert_eq!(trailers["x-end"], "yes");
                }
                _ => {
                    let error = result.unwrap_err();
                    let codec = error
                        .get_ref()
                        .and_then(|source| source.downcast_ref::<h2::Error>())
                        .unwrap();
                    assert!(
                        codec.is_reset()
                            && codec.is_library()
                            && !codec.is_remote()
                            && !codec.is_io()
                            && !codec.is_go_away(),
                        "{codec:?}"
                    );
                    assert_eq!(codec.reason(), Some(h2::Reason::PROTOCOL_ERROR));
                    assert!(subject.trailers.is_none());
                }
            }
            let mut next = [0; 1];
            match first_error {
                Some(kind) => assert_eq!(
                    subject.read(&mut next).await.expect_err("failed response became EOF").kind(),
                    kind,
                    "{reply:?}"
                ),
                None => assert_eq!(subject.read(&mut next).await.expect("stable EOF"), 0),
            }
            data.clear();
            sibling.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"sibling");
            assert_eq!(tasks.snapshot().started, 1);
            drop((subject, sibling, slot, sibling_slot));
            done.send(()).unwrap();
            peer.await.unwrap();
            assert!(tasks.shutdown(WAIT).await);
            assert_eq!(tasks.snapshot().started, tasks.snapshot().joined);
        })
        .await
        .unwrap_or_else(|_| panic!("H2 response stalled for {reply:?}"));
    }
}

#[tokio::test]
async fn completed_duplex_download_retains_eof_after_a_no_error_reset() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("listener");
        let address = listener.local_addr().expect("address");
        let (done, stop) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(response_peer(listener, Reply::FinishedReset, stop));
        let cancel = CancellationToken::new();
        let dial = Dial {
            server: address,
            scope: None,
            deadline: Instant::now() + Duration::from_secs(25),
            cancel: &cancel,
        };
        let tasks = DriverRegistry::new();
        let plan = plan(1, 4);
        let slot = plan.pool.reserve(&tasks, &dial, SlotKind::Fixed, async {
            Ok(RawIo::Plain(TcpStream::connect(address).await.expect("connect")))
        }).await.expect("duplex slot");
        let mut subject = open(&plan, slot, &cancel).await;
        let (sibling_slot, mut sibling) = reader(&plan, &tasks, &dial).await;
        // The sibling's response is ordered after both END_STREAM and RST.
        let mut bytes = Vec::new();
        sibling.read_to_end(&mut bytes).await.expect("sibling");
        assert_eq!(bytes, b"sibling");
        bytes.clear();
        subject.read_to_end(&mut bytes).await.expect("complete response");
        assert_eq!(bytes, b"done");
        assert_eq!(subject.read(&mut [0; 1]).await.expect("sticky EOF"), 0);
        drop((subject, sibling, sibling_slot));
        done.send(()).expect("release");
        peer.await.expect("peer");
        assert!(tasks.shutdown(WAIT).await);
    }).await.expect("ordered duplex response deadline");
}
