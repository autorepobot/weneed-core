// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_routing_core::FirstAddress;

#[tokio::test]
async fn cleartext_h2_admission_refused_proxy_transport_never_enters_the_cache() {
    let reserved =
        weneed_platform_net::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
    let cfg = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},
                    "settings":{"udpRelay":false}}],
        "outbound":[{"tag":"out","protocol":"http",
                "server":{"address":"127.0.0.1","port":reserved.addr().port()},
                "dial":{"tcpFastOpen":true},"settings":{"httpVersion":"h2"}}],
        "route":{"final":"out"}
    });
    let plan = weneed_config_adapter::parse_native_config_json(&cfg.to_string())
        .expect("parse cleartext H2");
    let platform = PlatformNetwork::default().with_outbound_dial(
        weneed_platform_net::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..weneed_platform_net::platform_network::OutboundDialConfig::default()
        },
    );
    let ep = HttpOutboundEndpoint::prepare(
        &plan.outbounds()[0],
        platform,
        None,
        Arc::new(RawCounters::default()),
        None,
        Arc::new(FirstAddress),
    )
    .expect("prepare h2c proxy");
    let deadline = Instant::now() + std::time::Duration::from_secs(25);
    let result = ep
        .dial_fresh_h2_connection(
            None,
            deadline,
            &CancellationToken::new(),
            &Arc::new(RawSessionFacts::new()),
        )
        .await;
    assert!(
        result.is_err(),
        "returned an unconnected proxy transport as ready"
    );
    assert!(ep.h2_cached.lock().expect("pool").is_none());
}
