// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[tokio::test]
async fn cleartext_h2_admission_refused_dns_transport_never_returns_a_pool_slot() {
    let reserved =
        weneed_platform_net::test_support::ReservedClosedTcpEndpoint::reserve_loopback_ipv4();
    let addr = reserved.addr();
    let cfg = serde_json::json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "dns":{"resolvers":[{"tag":"test","type":"http",
            "server":{"address":"127.0.0.1","port":addr.port()},
            "settings":{"httpVersion":"h2c"}}],"final":"test"},
        "route":{"final":"direct"}
    });
    let plan =
        weneed_config_adapter::parse_native_config_json(&cfg.to_string()).expect("dns config");
    let dns = plan.dns().expect("dns").native().expect("native");
    let weneed_config_adapter::NativeDnsResolverKind::Http2c(http) = dns.resolver(0) else {
        panic!("h2c required")
    };
    let prepared = Prepared::new_cleartext(http, 0, dns.user_agent()).expect("resolver");
    let platform = PlatformNetwork::default().with_outbound_dial(
        weneed_platform_net::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..weneed_platform_net::platform_network::OutboundDialConfig::default()
        },
    );
    let scope = platform.network_authority().resolver_scope();
    let cancel = CancellationToken::new();
    let client = prepared.client(platform.clone(), cancel.clone());
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let io = EndpointQueryIo {
        deadline: Instant::now() + Duration::from_secs(25),
        cancellation: rx,
        counters: Arc::new(SharedCounters::default()),
        platform: &platform,
        network_cancellation: &cancel,
        resolver_scope: Some(scope),
        extra: None,
    };
    let opened = client.open_direct_h2(addr, scope, &io).await;
    assert!(opened.is_err(), "published a dead h2c DNS slot");
    assert!(client.direct_h2.lock().await.is_empty());
}
