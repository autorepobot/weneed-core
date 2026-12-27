// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::frame_end::InputEnd;
use super::super::frames::{Incoming, read_smux, read_yamux};
use super::*;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

const BOUND: Duration = Duration::from_secs(30);

#[tokio::test]
async fn only_a_complete_end_hands_the_idle_writer_back_to_its_owner() {
    for (protocol, framing) in [
        (SingMuxProtocol::Smux, Framing::SmuxV1),
        (SingMuxProtocol::Yamux, Framing::Yamux),
    ] {
        for cut in [0, 1, 7, framing.data(5, b"tail").len() - 1] {
            let (io, mut peer) = tokio::io::duplex(128);
            let mut session = SingMuxServerSession::start_with_stream_and_record_budget(
                Box::new(io),
                protocol,
                None,
                BOUND,
                4,
                CancellationToken::new(),
                InputEnd::tracked(),
            )
            .await
            .expect("open server");
            let frame = framing.data(5, b"tail");
            peer.write_all(&frame[..cut]).await.expect("partial write");
            peer.shutdown().await.expect("end carrier input");
            let end = timeout(BOUND, session.accept_stream_until_idle(None))
                .await
                .expect("wake without an idle timer");
            if cut == 0 {
                assert!(matches!(end, Ok(None)));
                assert!(session.framing_failure().is_none());
            } else {
                assert!(matches!(end, Err(error) if error.kind() == io::ErrorKind::UnexpectedEof));
                assert_eq!(
                    session.framing_failure(),
                    Some(io::ErrorKind::UnexpectedEof)
                );
            }
            assert_eq!(
                session.idle_retired(),
                cut == 0,
                "framing={framing:?}, cut={cut}"
            );
            if cut == 0 {
                timeout(BOUND, session.finish_idle())
                    .await
                    .expect("join after peer end")
                    .expect("idle writer remains available");
            }
        }
    }
}

#[tokio::test]
async fn buffered_remote_fins_preserve_the_reply_writer_until_the_last_lease_exits() {
    for (protocol, frame) in [
        (SingMuxProtocol::Smux, Framing::SmuxV1),
        (SingMuxProtocol::Smux, Framing::SmuxV2),
        (SingMuxProtocol::Yamux, Framing::Yamux),
    ] {
        timeout(BOUND, async {
            let (io, mut peer) = tokio::io::duplex(4096);
            let mut owner = SingMuxServerSession::start_with_stream_and_record_budget(
                Box::new(io),
                protocol,
                None,
                BOUND,
                8,
                CancellationToken::new(),
                InputEnd::tracked(),
            )
            .await
            .expect("ready session");
            let request = StreamRequest {
                flags: 0,
                destination: Destination {
                    address: Address::Domain("loopback.test".into()),
                    port: 443,
                },
            };
            let mut body = request.encode().expect("request");
            body.extend_from_slice(b"last");
            peer.write_all(&frame.open(3)).await.expect("open");
            peer.write_all(&frame.data(3, &body))
                .await
                .expect("request tail");
            peer.write_all(&frame.finish(3)).await.expect("request EOF");
            peer.shutdown().await.expect("carrier half close");
            owner.activity.wait_input_sealed().await;
            assert!(!owner.idle_retired());
            let mut accepted = owner
                .accept_stream()
                .await
                .expect("read opening")
                .expect("pending child");
            let mut payload = Vec::new();
            accepted
                .stream
                .read_to_end(&mut payload)
                .await
                .expect("read body");
            assert_eq!(payload, b"last");
            accepted
                .stream
                .write_all(b"response")
                .await
                .expect("response after EOF");
            accepted.stream.shutdown().await.expect("response end");
            drop(accepted);
            assert!(
                owner
                    .accept_stream()
                    .await
                    .expect("end of admission")
                    .is_none()
            );
            owner.finish_idle().await.expect("flush queued response");
            let mut received = Vec::new();
            loop {
                let decoded = if frame == Framing::Yamux {
                    read_yamux(&mut peer).await
                } else {
                    read_smux(&mut peer, false).await
                };
                let Incoming::Stream(_, packet) = decoded.expect("decode response") else {
                    panic!("missing response FIN")
                };
                assert_eq!(packet.sid, 3);
                received.extend_from_slice(&packet.data);
                if packet.fin {
                    break;
                }
            }
            assert_eq!(received, b"\x00response");
            assert!(owner.framing_failure().is_none());
        })
        .await
        .expect("bounded half-close");
    }
}

#[tokio::test]
async fn cancellation_of_an_idle_decoder_cannot_erase_a_partial_envelope() {
    for cut in [&[0][..], &[0, 0, 0, 2, 0][..], &[0, 1, 0, 1, b'x'][..]] {
        let (io, mut peer) = tokio::io::duplex(64);
        let end = InputEnd::tracked();
        let mut padded = SingMuxPaddingStream::new(io);
        padded.input = end.clone();
        peer.write_all(cut).await.expect("partial padding");
        let mut buf = [0; 2];
        tokio::select! {
            biased;
            result=padded.read(&mut buf)=>assert_eq!(result.expect("available body"),1),
            ()=std::future::ready(())=>{}
        }
        drop(padded);
        assert_eq!(end.failure(), Some(io::ErrorKind::UnexpectedEof));
    }
}

#[tokio::test]
async fn peer_end_cannot_seal_an_active_admission_as_idle() {
    let gate = crate::mux_activity::MuxActivity::default();
    let pending = gate.acquire().expect("pending admission");
    gate.finish_after_replies();
    assert!(!gate.retired());
    assert!(gate.acquire().is_none());
    drop(pending);
    assert!(gate.retired());
    assert!(gate.acquire().is_none());
    timeout(BOUND, gate.retire_when_idle(Some(Duration::ZERO)))
        .await
        .expect("peer retirement already visible");
}
