// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reply identity is resolved before a successful queue handoff.
use super::*;
use weneed_protocols::udp_association::UdpFullConeWriterRuntimeExt;

async fn queued_reply() {
    let authority = NetworkAuthority::from_snapshot(snapshot(Some(1), 1)).expect("first path");
    let translated = receiver().await;
    let original = receiver().await;
    let replacement = receiver().await;
    let dispatcher = direct(&authority, address(&translated).port());
    let shared: Arc<dyn UdpDispatcher> = dispatcher.clone();
    let stop = CancellationToken::new();
    let mut open = dispatcher
        .open_full_cone_udp(
            shared,
            UdpFullConeOpenRequest {
                logical: destination(address(&translated)),
                raw_target: Some(address(&original)),
                mapping: NativeTunUdpNatPolicy::EndpointIndependent,
                filtering: NativeTunUdpNatPolicy::EndpointIndependent,
                deadline: Instant::now() + Duration::from_secs(30),
                scope: None,
                source: None,
                inbound: None,
                principal: weneed_routing_core::InboundPrincipal::default(),
                dns: None,
                initial_payload: None,
                dscp: None,
            },
            &stop,
        )
        .await
        .expect("translated direct path");
    let owner = open.writer.direct_writer_handle().expect("direct handle");
    let free = owner.recv_tx.capacity();
    open.writer
        .send_to(b"initial", address(&original))
        .await
        .expect("send with translation");
    let mut buffer = [0; 24];
    let (n, source) = translated
        .recv_from(&mut buffer)
        .await
        .expect("translated path receipt");
    assert_eq!(&buffer[..n], b"initial");
    translated
        .send_to(b"queued", source)
        .await
        .expect("queue a reply");
    // Wait for an actual handoff, without consuming or modifying the queued item.
    while owner.recv_tx.capacity() == free {
        tokio::task::yield_now().await;
    }
    let mut update = snapshot(Some(2), 2);
    update.paths.remove(0);
    authority
        .apply_snapshot(update)
        .expect("retire the original binding");
    open.writer
        .send_to(b"new", address(&replacement))
        .await
        .expect("new path");
    let (n, active) = replacement
        .recv_from(&mut buffer)
        .await
        .expect("new receipt");
    assert_eq!(&buffer[..n], b"new");
    assert_ne!(active, source);
    replacement
        .send_to(b"later", active)
        .await
        .expect("new reply");
    let first = open.reader.recv_from().await.expect("queued reply");
    assert_eq!(first.payload, b"queued");
    assert_eq!(
        first.source,
        address(&original),
        "a queued reply still belongs to its original virtual destination"
    );
    let later = open
        .reader
        .recv_from()
        .await
        .expect("reply after retirement");
    assert_eq!(later.payload, b"later");
    assert_eq!(later.source, address(&replacement));
    open.writer.close().await.expect("release both paths");
    drop(owner);
    drop(open);
    assert_eq!(authority.snapshot().active_leases, 0);
}

#[tokio::test]
async fn a_queued_full_cone_reply_keeps_its_original_destination_across_retirement() {
    tokio::time::timeout(Duration::from_secs(60), queued_reply())
        .await
        .expect("bounded reply retirement");
}
