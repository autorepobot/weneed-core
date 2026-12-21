// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn cleartext_h2_admission_refused_grpc_transport_never_publishes_a_parent() {
    let reserved =
        weneed_platform_net::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
    let target = reserved.addr();
    let connector: GrpcConnector = Arc::new(move |deadline, cancel| {
        Box::pin(async move {
            let platform = weneed_platform_net::PlatformNetwork::default().with_outbound_dial(
                weneed_platform_net::platform_network::OutboundDialConfig {
                    tcp_fast_open: Some(true),
                    ..weneed_platform_net::platform_network::OutboundDialConfig::default()
                },
            );
            let stream = platform
                .connect_tcp_platform_event(
                    weneed_platform_net::PlatformNetworkPurpose::VlessRawTcp,
                    target,
                    None,
                    deadline,
                    &cancel,
                    false,
                )
                .await
                .map_err(io::Error::other)?;
            assert!(matches!(
                stream,
                weneed_platform_net::PlatformTcpStream::DeferredTfo(_)
            ));
            Ok((RawIo::from_platform_tcp(stream, None), facts()))
        })
    });
    let pool = make_pool(connector, GrpcCorePolicy::strict());
    let cancel = CancellationToken::new();
    let result = pool
        .parent(Instant::now() + Duration::from_secs(25), &cancel)
        .await;
    let admitted = result.is_ok();
    drop(result);
    let snapshot = pool.shutdown().await;
    assert!(!admitted, "published a pending connection");
    assert_eq!(snapshot.h2_connections_created, 0);
    assert_joined(snapshot);
}
