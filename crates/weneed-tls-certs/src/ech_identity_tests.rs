// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::time::Duration;

fn client() -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth(),
    )
}

#[tokio::test]
async fn ech_cancelled_owner_cannot_fail_another_authenticating_attempt() {
    let identity = SharedMainEchIdentity::new();
    let main = PreparedClientEch::gate_only(EchPairRole::Main(identity.clone()));
    let deadline = Instant::now() + Duration::from_secs(10);
    let cancelled = main.resolve_async(&client(), deadline).await.unwrap();
    let valid = main.resolve_async(&client(), deadline).await.unwrap();
    let mut down = Box::pin(identity.wait_check_download_async(None, deadline));
    std::future::poll_fn(|cx| {
        assert!(down.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(cancelled);
    std::future::poll_fn(|cx| {
        assert!(down.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    valid.mark_authenticated();
    drop(valid);
    assert!(down.await);
    assert!(identity.matches_authenticated(None));
}

#[tokio::test]
async fn ech_final_owner_wakes_waiters_and_the_next_attempt_can_recover() {
    let identity = SharedMainEchIdentity::new();
    let main = PreparedClientEch::gate_only(EchPairRole::Main(identity.clone()));
    let deadline = Instant::now() + Duration::from_secs(30);
    let first = main.resolve_sync(&client(), deadline).unwrap();
    let retry = main.resolve_async(&client(), deadline).await.unwrap();
    drop(first);
    assert!(matches!(
        *identity.0.state.lock().unwrap(),
        MainEchState::Pending(1)
    ));
    let mut waiting = Box::pin(identity.wait_check_download_async(None, deadline));
    std::future::poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(retry);
    assert!(
        !tokio::time::timeout(Duration::from_secs(3), waiting)
            .await
            .unwrap()
    );
    let next = main.resolve_sync(&client(), deadline).unwrap();
    next.mark_authenticated();
    next.mark_failed();
    assert!(identity.matches_authenticated(None));
    assert!(!identity.matches_authenticated(Some("different.example")));
}
