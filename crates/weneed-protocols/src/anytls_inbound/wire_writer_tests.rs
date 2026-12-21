// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use tokio::io::DuplexStream;
use weneed_anytls_session::FrameHeader;

fn data(sid: u32, bytes: &[u8]) -> ServerWireMsg {
    ServerWireMsg::Data {
        sid,
        data: bytes.to_vec(),
    }
}

fn control(cmd: Command, sid: u32, bytes: &[u8]) -> ServerWireMsg {
    ServerWireMsg::Control {
        cmd,
        sid,
        data: bytes.to_vec(),
    }
}

async fn frame(reader: &mut DuplexStream) -> (Command, u32, Vec<u8>) {
    let mut header = [0; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await.expect("wire header");
    let decoded = FrameHeader::decode(&header).expect("parse header");
    let mut body = vec![0; usize::from(decoded.data_len)];
    reader.read_exact(&mut body).await.expect("wire payload");
    (decoded.command, decoded.stream_id, body)
}

#[tokio::test]
async fn queued_fragments_share_frames_only_across_consecutive_data_for_one_stream() {
    let messages = [
        data(7, b"abc"),
        data(7, b"defghijkl"),
        data(7, b"mn"),
        control(Command::HeartResponse, 9, &[]),
        data(7, b"o"),
        data(8, b"p"),
        data(8, b"q"),
        data(8, b""),
        data(8, b"r"),
        control(Command::Fin, 8, &[]),
        data(7, b"st"),
        control(Command::Fin, 7, &[]),
    ];
    let (tx, rx) = mpsc::channel(messages.len());
    for message in messages {
        tx.try_send(message).expect("preload complete batch");
    }
    drop(tx);
    let (writer, mut reader) = tokio::io::duplex(3);
    let cancel = CancellationToken::new();
    let write = run_anytls_writer(writer, rx, cancel.clone(), Some(5));
    let consume = async {
        let expected: [(Command, u32, &[u8]); 11] = [
            (Command::Psh, 7, b"abcde"),
            (Command::Psh, 7, b"fghij"),
            (Command::Psh, 7, b"klmn"),
            (Command::HeartResponse, 9, b""),
            (Command::Psh, 7, b"o"),
            (Command::Psh, 8, b"pq"),
            (Command::Psh, 8, b""),
            (Command::Psh, 8, b"r"),
            (Command::Fin, 8, b""),
            (Command::Psh, 7, b"st"),
            (Command::Fin, 7, b""),
        ];
        for (command, sid, payload) in expected {
            let (observed, id, body) = frame(&mut reader).await;
            assert_eq!((observed, id, body.as_slice()), (command, sid, payload));
        }
        let mut tail = [0; 1];
        assert_eq!(reader.read(&mut tail).await.expect("exact EOF"), 0);
    };
    let (written, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(write, consume)
    })
    .await
    .expect("bounded writer must make progress under short writes");
    written.expect("write ordered batch");
    assert!(!cancel.is_cancelled());
}

#[tokio::test]
async fn queued_single_fragment_flushes_before_waiting_for_more_input() {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(data(41, b"ping")).expect("one payload");
    let (writer, mut reader) = tokio::io::duplex(64);
    let cancel = CancellationToken::new();
    let run = run_anytls_writer(writer, rx, cancel.clone(), Some(16_377));
    tokio::pin!(run);
    std::future::poll_fn(|cx| {
        assert!(run.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let mut reply = [0; FRAME_HEADER_LEN + 4];
    std::future::poll_fn(|cx| {
        let mut buf = ReadBuf::new(&mut reply);
        assert!(matches!(
            Pin::new(&mut reader).poll_read(cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(buf.filled().len(), FRAME_HEADER_LEN + 4);
        Poll::Ready(())
    })
    .await;
    assert_eq!(
        reply.as_slice(),
        weneed_anytls_session::encode_frame(Command::Psh, 41, b"ping").expect("reference frame")
    );
    drop(tx);
    run.await.expect("writer exit");
    assert!(!cancel.is_cancelled());
}

#[tokio::test]
async fn queued_data_without_carrier_hint_preserves_the_write_boundaries() {
    let (tx, rx) = mpsc::channel(2);
    tx.try_send(data(1, b"one")).expect("first payload");
    tx.try_send(data(1, b"two")).expect("second payload");
    drop(tx);
    let (writer, mut reader) = tokio::io::duplex(64);
    let cancel = CancellationToken::new();
    run_anytls_writer(writer, rx, cancel.clone(), None)
        .await
        .expect("unframed writer");
    assert_eq!(frame(&mut reader).await, (Command::Psh, 1, b"one".to_vec()));
    assert_eq!(frame(&mut reader).await, (Command::Psh, 1, b"two".to_vec()));
    assert!(!cancel.is_cancelled());
}
