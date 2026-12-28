// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A reciprocal GOAWAY can already be in flight when the server has
//! flushed its last control frames and half-closed the write side.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::DuplexStream;
use weneed_tls_certs::tls_client_auth::ClientCertificateAdmission;

async fn retire(
    peer: &mut DuplexStream,
    generation: &AtomicU64,
    updates: &tokio::sync::watch::Sender<u64>,
) {
    peer.write_all(CLIENT_CONNECTION_PREFACE)
        .await
        .expect("preface");
    peer.write_all(EMPTY_SETTINGS_FRAME)
        .await
        .expect("initial settings");
    loop {
        let (kind, flags, id, _) = read_raw_frame(peer).await;
        if (kind, flags, id) == (4, 1, 0) {
            break;
        }
        if (kind, flags, id) == (4, 0, 0) {
            peer.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                .await
                .expect("SETTINGS ACK");
        } else {
            assert_eq!((kind, id), (8, 0), "initial window credit");
        }
    }
    generation.store(2, Ordering::Release);
    updates.send_replace(2);
    let mut goaway = false;
    loop {
        let (kind, flags, id, body) = read_raw_frame(peer).await;
        assert_eq!(id, 0);
        match kind {
            7 => {
                assert_eq!(&body[4..8], &0u32.to_be_bytes());
                goaway = true;
            }
            6 => {
                assert!(goaway);
                assert_eq!(flags, 0);
                assert_eq!(body.len(), 8);
                peer.write_all(&[0, 0, 8, 6, 1, 0, 0, 0, 0])
                    .await
                    .expect("PING ACK");
                peer.write_all(&body).await.expect("PING payload");
                break;
            }
            8 => {}
            _ => panic!("unexpected frame {kind}"),
        }
    }
    let mut tail = Vec::new();
    peer.read_to_end(&mut tail)
        .await
        .expect("local write shutdown");
    assert_eq!(
        tail,
        [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        "final GOAWAY"
    );
}

async fn after_local_close() -> (
    DuplexStream,
    CancellationToken,
    JoinHandle<Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>>,
) {
    let service = XhttpH2ConnectionService::spawn(&plan(), CancellationToken::new())
        .expect("service")
        .with_normal_peer_close();
    let (mut peer, server) = duplex(16_384);
    let generation = Arc::new(AtomicU64::new(1));
    let updates = tokio::sync::watch::Sender::new(1);
    let admission = ClientCertificateAdmission::from_watch_for_test(
        1,
        Arc::clone(&generation),
        updates.clone(),
        true,
        None,
        None,
        None,
    );
    let host = CancellationToken::new();
    let stop = host.clone();
    let owner = tokio::spawn(async move {
        service
            .serve_with_connection_cancellation_endpoint_and_mtls(
                server,
                |_| async { Ok::<(), String>(()) },
                (stop, Duration::from_millis(1)),
                None,
                Some(admission),
            )
            .await
    });
    timeout(TEST_TIMEOUT, retire(&mut peer, &generation, &updates))
        .await
        .expect("local close");
    (peer, host, owner)
}

#[tokio::test(start_paused = true)]
async fn policy_close_preserves_the_original_reader_for_reciprocal_goaway() {
    for reason in [Reason::NO_ERROR, Reason::INTERNAL_ERROR] {
        let (mut peer, _host, owner) = after_local_close().await;
        let mut reply = vec![0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        reply.extend_from_slice(&u32::from(reason).to_be_bytes());
        peer.write_all(&reply)
            .await
            .expect("server dropped the reciprocal GOAWAY");
        peer.shutdown().await.expect("peer EOF");
        let result = timeout(TEST_TIMEOUT, owner)
            .await
            .expect("peer close")
            .expect("owner joined");
        if reason == Reason::NO_ERROR {
            assert_eq!(result.expect("clean close").graceful_shutdowns(), 1);
        } else {
            assert!(
                matches!(result, Err(XhttpH2ConnectionError::Connection { ref source, .. })
                if source.is_go_away() && source.is_remote() && source.reason() == Some(reason)),
                "{result:?}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_peer_keeps_only_the_existing_policy_close_opportunity() {
    for force in [false, true] {
        let (_peer, host, owner) = after_local_close().await;
        let start = tokio::time::Instant::now();
        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
        assert!(
            !owner.is_finished(),
            "reader gone before the peer could reply"
        );
        if force {
            host.cancel();
        }
        let report = timeout(Duration::from_secs(1), owner)
            .await
            .expect("bounded policy finish")
            .expect("driver joined")
            .expect("policy retired");
        assert_eq!(report.graceful_shutdowns(), 1);
        let elapsed = tokio::time::Instant::now() - start;
        assert_eq!(
            elapsed,
            Duration::from_millis(if force { 100 } else { 200 })
        );
    }
}
