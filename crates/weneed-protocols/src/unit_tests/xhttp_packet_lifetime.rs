// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Duration;
use tokio::time::{advance, timeout};
use weneed_reality_server_flight::CancellationToken;
use weneed_xhttp::xhttp_session_registry::{
    XhttpH2ApplicationPolicy, XhttpH2LegacyApplicationBinding, XhttpSessionRegistry,
    XhttpSessionRegistryError, XhttpSessionRegistryPolicy,
};

const ID: &str = "one";
fn registry(seconds: u64) -> XhttpSessionRegistry {
    XhttpSessionRegistry::spawn_with_application_policy(
        CancellationToken::new(),
        XhttpSessionRegistryPolicy::default()
            .with_packet_upload_idle(Some(Duration::from_secs(seconds))),
        XhttpH2ApplicationPolicy::default(),
    )
    .expect("local registry")
}

async fn packet(
    registry: &XhttpSessionRegistry,
    binding: &mut XhttpH2LegacyApplicationBinding,
    sequence: u64,
) {
    registry
        .admit_packet_up(ID, sequence, vec![7])
        .await
        .expect("new POST");
    let mut byte = [0];
    let count = binding
        .upload
        .read_async(&mut byte, true)
        .await
        .expect("upload");
    assert_eq!(count, 1);
    assert_eq!(byte, [7]);
}

async fn released(registry: &XhttpSessionRegistry, binding: &XhttpH2LegacyApplicationBinding) {
    timeout(Duration::from_secs(15), binding.control.cancelled())
        .await
        .expect("idle request never closed");
    tokio::task::yield_now().await;
    assert_eq!(registry.session_count(), 0);
    assert!(matches!(
        registry.claim_legacy_application(ID),
        Err(XhttpSessionRegistryError::ApplicationClosed)
    ));
}

#[tokio::test(start_paused = true)]
async fn in_order_activity_keeps_the_remaining_direction_open_but_repeated_get_end_does_not() {
    let registry = registry(3);
    let mut binding = registry.claim_legacy_application(ID).expect("GET");
    packet(&registry, &mut binding, 0).await;
    binding.lease.finish_download();
    for n in 1..=7 {
        advance(Duration::from_secs(2)).await;
        packet(&registry, &mut binding, n).await;
    }
    advance(Duration::from_secs(2)).await;
    binding.lease.finish_download();
    advance(Duration::from_secs(2)).await;
    assert!(registry.admit_packet_up(ID, 8, vec![8]).await.is_err());
    assert_eq!(
        binding
            .upload
            .read_async(&mut [0], true)
            .await
            .expect("clean idle"),
        0
    );
    released(&registry, &binding).await;
    // A stale owner may outlive the history window, never the replacement.
    advance(Duration::from_secs(31)).await;
    let next = registry
        .claim_legacy_application(ID)
        .expect("post-expiry GET");
    binding.lease.cancel();
    assert_eq!(registry.session_count(), 1);
    assert!(!next.control.is_cancelled());
    next.lease.cancel();
}

#[tokio::test(start_paused = true)]
async fn duplicates_empty_packets_and_gaps_do_not_renew_the_upload() {
    let registry = registry(4);
    let mut binding = registry.claim_legacy_application(ID).expect("GET");
    packet(&registry, &mut binding, 0).await;
    binding.lease.finish_download();
    advance(Duration::from_secs(3)).await;
    registry
        .admit_packet_up(ID, 1, Vec::new())
        .await
        .expect("empty POST");
    registry
        .admit_packet_up(ID, 4, vec![5])
        .await
        .expect("queued POST");
    registry
        .admit_packet_up(ID, 4, vec![5])
        .await
        .expect("duplicate POST");
    advance(Duration::from_secs(2)).await;
    assert!(registry.admit_packet_up(ID, 2, vec![4]).await.is_err());
    let err = binding
        .upload
        .read_async(&mut [0], true)
        .await
        .expect_err("unresolved sequence hole");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    released(&registry, &binding).await;
}

#[tokio::test(start_paused = true)]
async fn an_idle_upload_is_released_without_another_read_or_post() {
    let registry = registry(2);
    let mut binding = registry.claim_legacy_application(ID).expect("GET");
    // Finish before the first POST so the missed-notification case is covered.
    binding.lease.finish_download();
    packet(&registry, &mut binding, 0).await;
    advance(Duration::from_secs(3)).await;
    released(&registry, &binding).await;
}

#[tokio::test(start_paused = true)]
async fn listener_stop_reclaims_a_half_open_session_without_waiting_for_idle() {
    let registry = registry(25);
    let mut binding = registry.claim_legacy_application(ID).expect("GET");
    packet(&registry, &mut binding, 0).await;
    binding.lease.finish_download();
    registry.close_all();
    assert!(binding.control.is_cancelled());
    assert_eq!(registry.session_count(), 0);
}
