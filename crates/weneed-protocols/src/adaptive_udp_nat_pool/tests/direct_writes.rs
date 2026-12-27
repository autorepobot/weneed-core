// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn a_failed_direct_send_cannot_reserve_the_return_address() {
    let dispatcher = LocalAdaptiveTestDispatcher::new();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("local receiver");
    let address = peer.local_addr().expect("receiver");
    for name in ["first.test", "next.test"] {
        dispatcher.set_host(name, address.ip());
    }
    let (pool, mut replies) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
        dispatcher, None, None, None, None, InboundPrincipal::default(),
        NativeTunUdpNatPlan { mapping: NativeTunUdpNatPolicy::EndpointIndependent, ..Default::default() },
        CancellationToken::new(),
    ));
    let first = domain_dest("first.test", address.port());
    let result = pool.send_confirmed(first, vec![1; 65_535]).await;
    assert!(result.is_err(), "datagram exceeds the IPv4 length");
    assert!(pool.direct_buckets.lock().await.values().all(|bucket| !bucket.has_bindings()));
    let target = domain_dest("next.test", address.port());
    pool.send_confirmed(target.clone(), b"next".to_vec()).await.expect("write valid packet");
    let mut data = [0; 32];
    let (n, source) = tokio::time::timeout(Duration::from_secs(20), peer.recv_from(&mut data))
        .await.expect("receive deadline").expect("valid datagram");
    assert_eq!(&data[..n], b"next");
    peer.send_to(b"reply", source).await.expect("send back");
    let received = recv_reply_timeout(&mut replies, Duration::from_secs(20)).await.expect("return mapping");
    assert_eq!(received.source, target);
    assert_eq!(pool.active_direct_sockets(), 1);
    pool.close().await;
}
