// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
struct NoDns;
impl weneed_routing_core::Resolver for NoDns {
    fn lookup(
        &self,
        _: &weneed_routing_core::DomainName,
        _: weneed_routing_core::ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, weneed_routing_core::ResolveError> {
        Ok(Vec::new())
    }
}
#[test]
fn trojan_preparation_validates_the_listener_without_opening_sockets() {
    let json = r#"{
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080},"settings":{"versions":["5"],"udpRelay":false}}],
        "outbound":[{"tag":"proxy","protocol":"trojan","server":{"address":"127.0.0.1","port":443},"settings":{"password":"review-test-only"},
          "security":{"type":"tls","settings":{"serverName":"example.test"}}}],
        "route":{"final":"proxy"}
    }"#;
    let config = weneed_config_adapter::parse_native_config_json(json).unwrap();
    let poll = std::time::Duration::from_millis(10);
    let handshake =
        crate::SocksHandshakePolicy::new(std::time::Duration::from_secs(10), poll).unwrap();
    let session =
        crate::SocksSessionPolicy::new(handshake, std::time::Duration::from_secs(30), poll)
            .unwrap();
    let listener =
        crate::SocksListenerPolicy::new(64, 64, poll, std::time::Duration::from_secs(8), session)
            .unwrap();
    let policy =
        CoreHostPolicy::new(1, listener, poll, poll, std::time::Duration::from_secs(15)).unwrap();
    let platform = crate::PlatformNetwork::default();
    let prepared = CoreInstanceBuilder::new(
        config,
        NoDns,
        weneed_routing_core::FirstAddress,
        platform.clone(),
        policy,
    )
    .prepare()
    .unwrap();
    assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
    assert_eq!(
        prepared.listener_addrs(),
        &["127.0.0.1:1080".parse::<std::net::SocketAddr>().unwrap()]
    );
    assert_eq!(platform.report(), crate::PlatformNetworkReport::default());
}
