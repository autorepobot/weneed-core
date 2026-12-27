// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::writer;
use super::test_support::{Carrier, Fixture, LIMIT};
use crate::outbound_mux_pool::{MUX_CHANNEL_CAP, mux_end_msg, read_forward_mux_frame};
use tokio::io::AsyncReadExt;
use weneed_reality_server_flight::CancellationToken;

async fn stalled(global: bool, tail: bool) {
    let mut fixture = Fixture::new().await;
    let mut carrier = Carrier::new(3);
    carrier.open(&fixture, global, b"pending").await;
    fixture.request_started().await;
    // Fill every slot, plus one further datagram. Even the final upload
    // must leave the reader able to submit the independent terminal.
    for _ in 0..=MUX_CHANNEL_CAP {
        carrier.keep(&fixture, b"held").await;
    }
    carrier.finish(&fixture, tail.then_some(b"last".as_slice()));
    carrier.complete(&mut fixture, true).await;
}

#[tokio::test]
async fn end_deadline_covers_in_flight_work_saturated_uploads_and_permit_release() {
    tokio::time::timeout(LIMIT, async {
        tokio::join!(
            stalled(true, true),
            stalled(true, false),
            stalled(false, true),
            stalled(false, false)
        );
    })
    .await
    .expect("terminal could not interrupt a blocked destination");
}

#[tokio::test]
async fn cancelling_an_in_flight_local_submission_releases_both_budgets() {
    tokio::time::timeout(LIMIT, async {
        let mut fixture = Fixture::new().await;
        let mut carrier = Carrier::new(3);
        carrier.open(&fixture, false, b"pending").await;
        fixture.request_started().await;
        carrier.stop.cancel();
        carrier.complete(&mut fixture, true).await;
    })
    .await
    .expect("local session did not stop");
}

#[tokio::test]
async fn carrier_eof_waits_for_an_explicit_global_end_and_preserves_prior_data() {
    tokio::time::timeout(LIMIT, async {
        let mut fixture = Fixture::new().await;
        let mut carrier = Carrier::new(3);
        carrier.open(&fixture, true, b"prior").await;
        fixture.request_started().await;
        carrier
            .writer
            .try_send(mux_end_msg(1))
            .expect("earlier sibling");
        carrier.finish(&fixture, Some(b"last"));
        let drain = CancellationToken::new();
        drain.cancel();
        let (wire, mut peer) = tokio::io::duplex(128);
        let write = writer::run(
            wire,
            carrier.data,
            CancellationToken::new(),
            drain,
            carrier.ends.clone(),
        );
        tokio::pin!(write);
        tokio::select! {
            biased;
            result=&mut write=>panic!("lost the pending END at carrier EOF: {result:?}"),
            ()=std::future::ready(())=>{}
        }
        assert!(carrier.ends.contains(3));
        fixture.release();
        write.await.expect("writer drained");
        assert_eq!(fixture.permits(), (0, 0));
        for expected in [1, 3] {
            let frame = read_forward_mux_frame(&mut peer)
                .await
                .expect("wire terminal")
                .0;
            assert_eq!(
                (frame.session_id, frame.status, frame.opt),
                (expected, crate::vless_reverse::MuxStatus::End, 0)
            );
        }
        assert_eq!(peer.read(&mut [0]).await.expect("EOF"), 0);
        assert!(fixture.owner.shutdown(LIMIT).await);
        let source = fixture.receive(b"prior").await;
        assert_eq!(fixture.receive(b"last").await, source);
    })
    .await
    .expect("carrier did not drain a global terminal");
}
