// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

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
            )
            .await
            .expect("open server");
            let frame = framing.data(5, b"tail");
            peer.write_all(&frame[..cut]).await.expect("partial write");
            peer.shutdown().await.expect("end carrier input");
            let end = timeout(BOUND, session.accept_stream_until_idle(None))
                .await
                .expect("wake without an idle timer");
            assert!(matches!(end, Ok(None)));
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
async fn peer_end_cannot_seal_an_active_admission_as_idle() {
    let gate = crate::mux_activity::MuxActivity::default();
    let pending = gate.acquire().expect("pending admission");
    assert!(!gate.retire_if_empty());
    assert!(!gate.retired());
    drop(pending);
    assert!(gate.retire_if_empty());
    assert!(gate.acquire().is_none());
    timeout(BOUND, gate.retire_when_idle(Some(Duration::ZERO)))
        .await
        .expect("peer retirement already visible");
}
