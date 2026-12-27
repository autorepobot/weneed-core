// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

async fn round_trip(reply: &[u8], split: bool) -> Result<(), io::ErrorKind> {
    // Capacity one forces the decoder to own the first byte before the
    // second can be written, even when both writes are immediately ready.
    let (session, mut peer) = start(1);
    let stream = session.open_tcp(&target(Network::Tcp)).await.expect("open");
    let opening = next_frame(&mut peer).await;
    assert_eq!((opening.session_id, opening.status), (1, MuxStatus::New));
    let (prefix, suffix) = reply.split_at(if split { 2 } else { 0 });
    peer.write_all(prefix).await.expect("start reply");
    drop(stream);
    session.wait_until_idle().await;
    session.seal_replies();
    let local = session.drain_writer();
    let remote = async {
        let end = next_frame(&mut peer).await;
        assert_eq!((end.session_id, end.status), (1, MuxStatus::End));
        assert_eq!(peer.read(&mut [0]).await.expect("local end"), 0);
        peer.write_all(suffix).await.expect("finish reply");
        peer.shutdown().await.expect("reply FIN");
    };
    tokio::join!(local, remote);
    let result = session.finish_replies().await;
    assert_eq!(session.finish_replies().await, result);
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
    result
}

#[tokio::test]
async fn a_crossing_end_uses_the_same_decoder_including_a_partial_header() {
    tokio::time::timeout(LIMIT, async {
        for fragmented in [false, true] {
            // A carrier keepalive followed by the last issued stream's END.
            let controls = [0, 4, 0, 0, 4, 0, 0, 4, 0, 1, 3, 0];
            assert_eq!(round_trip(&controls, fragmented).await, Ok(()));
            assert_eq!(round_trip(&controls[6..], fragmented).await, Ok(()));
        }
        assert_eq!(round_trip(&[], false).await, Ok(()));
    })
    .await
    .expect("bound the control exchange");
}

#[tokio::test]
async fn a_retiring_decoder_rejects_unowned_data_and_incomplete_controls() {
    let invalid = io::ErrorKind::InvalidData;
    let short = io::ErrorKind::UnexpectedEof;
    tokio::time::timeout(LIMIT, async {
        for (frame, expected) in [
            (&[0, 4, 0, 1, 3, 1, 0, 0][..], invalid),
            (&[0, 4, 0, 1, 2, 1, 0, 1, 7][..], invalid),
            (&[0, 4, 0, 1, 3, 2][..], invalid),
            (&[0, 4, 0, 2, 3, 0][..], invalid),
            (&[0, 4, 0, 1, 3][..], short),
            (&[0, 4, 0, 1, 3, 1, 0, 2, 9][..], short),
        ] {
            for fragmented in [false, true] {
                assert_eq!(
                    round_trip(frame, fragmented).await,
                    Err(expected),
                    "{frame:?}"
                );
            }
        }
    })
    .await
    .expect("fail before the outer shutdown bound");
}

#[tokio::test]
async fn an_unresponsive_reply_wait_remains_cancellable() {
    let (session, _peer) = start(32);
    session.seal_replies();
    session.drain_writer().await;
    abandon(session.finish_replies()).await;
    session.cancel.cancel();
    let result = tokio::time::timeout(LIMIT, session.finish_replies())
        .await
        .expect("reader cancellation");
    assert_eq!(result, Err(io::ErrorKind::Interrupted));
    assert!(session.shutdown_bounded(Instant::now() + LIMIT).await);
}
