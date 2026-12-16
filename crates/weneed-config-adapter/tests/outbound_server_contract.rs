// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The validated model must never turn a Unix socket into a routable network address.

use serde_json::{Value, json};
use weneed_config_adapter::{
    AddressPlan, CoreConfigPlan, OutboundProtocolPlan, OutboundServerEndpointPlan,
    ServerDiscoveryType, TunHostPlatform, VmessOutboundCipher,
    parse_native_config_json_for_platform,
};

const UUID: &str = "35673471-0c90-4886-8193-818824e83db7";
const SECRET: &str = "private-test-account";
const STREAM_PROTOCOLS: [&str; 7] = [
    "anytls",
    "trojan",
    "vmess",
    "vless",
    "shadowsocks",
    "http",
    "socks",
];

fn outbound(protocol: &str, server: Value) -> Value {
    let settings = match protocol {
        "vless" | "vmess" => json!({"uuid":UUID, "udpRelay":false}),
        "anytls" | "trojan" => json!({"password":SECRET, "udpRelay":false}),
        "shadowsocks" => json!({"method":"aes-128-gcm","password":SECRET,"udpRelay":false}),
        "socks" => json!({"version":"5","udpRelay":false}),
        "http" => json!({}),
        _ => panic!("unhandled test protocol"),
    };
    let mut node = json!({
        "tag":"client", "protocol":protocol, "settings":settings,
        "security":{"type":"tls","settings":{"serverName":"relay.example"}}
    });
    node["server"] = server;
    node
}

fn compile(
    node: &Value,
    platform: TunHostPlatform,
) -> Result<CoreConfigPlan, weneed_config_adapter::ConfigError> {
    let doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"local","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":[node],
        "route":{"final":"client"}
    });
    parse_native_config_json_for_platform(&doc.to_string(), None, platform)
}

fn linux(node: &Value) -> CoreConfigPlan {
    compile(node, TunHostPlatform::Linux)
        .unwrap_or_else(|error| panic!("expected valid {} outbound: {error}", node["protocol"]))
}

#[test]
fn unix_servers_have_no_network_peer_or_implicit_tls_name() {
    for protocol in STREAM_PROTOCOLS {
        for (path, abstract_path) in [("/tmp/stream.sock", false), ("@stream", true)] {
            let mut node = outbound(protocol, json!({"unixPath":path}));
            let plan = linux(&node);
            let protocol_plan = plan.outbounds()[0].protocol();
            let server = protocol_plan.stream_server().expect("stream server");
            assert!(
                matches!(server.endpoint, OutboundServerEndpointPlan::Unix { path: found, is_abstract }
                if found.as_ref() == path && *is_abstract == abstract_path)
            );
            assert!(server.endpoint.network().is_none());
            assert!(server.endpoint.discovery().is_none());
            let rendered = format!("{protocol_plan:?}");
            assert!(!rendered.contains(SECRET) && !rendered.contains(UUID));
            assert!(!rendered.contains("127.0.0.1"));
            assert!(
                compile(&node, TunHostPlatform::Windows).is_err(),
                "{protocol}"
            );
            node["security"]["settings"] = json!({});
            let err = compile(&node, TunHostPlatform::Linux)
                .expect_err("implicit TLS name on Unix");
            assert!(err.to_string().contains("serverName"), "{protocol}: {err}");
        }
    }
}

#[test]
fn discovery_stays_on_the_network_endpoint() {
    for protocol in STREAM_PROTOCOLS {
        let node = outbound(
            protocol,
            json!({
                "address":"origin.example", "port":1443,
                "discovery":{"type":"srv","recordName":"service.example","override":"address"}
            }),
        );
        let plan = linux(&node);
        let server = plan.outbounds()[0]
            .protocol()
            .stream_server()
            .expect("network server");
        assert!(
            matches!(server.endpoint.network(), Some((AddressPlan::Domain(name), 1443))
            if name == "origin.example")
        );
        assert!(server.endpoint.unix_path().is_none());
        let discovery = server.endpoint.discovery().expect("server discovery");
        assert_eq!(discovery.kind, ServerDiscoveryType::Srv);
        assert_eq!(discovery.record_name.as_ref(), "service.example");
        assert!(discovery.override_mode.overrides_address());
        assert!(!discovery.override_mode.overrides_port());
    }
}

#[test]
fn vmess_cipher_is_not_collapsed_into_auto() {
    for (name, expected) in [
        ("auto", VmessOutboundCipher::Auto),
        ("none", VmessOutboundCipher::None),
        ("zero", VmessOutboundCipher::Zero),
        ("aes-128-gcm", VmessOutboundCipher::Aes128Gcm),
        ("chacha20-poly1305", VmessOutboundCipher::ChaCha20Poly1305),
    ] {
        let mut node = outbound("vmess", json!({"address":"192.0.2.80","port":443}));
        node["settings"]["cipher"] = json!(name);
        let plan = linux(&node);
        let OutboundProtocolPlan::Vmess(account) = plan.outbounds()[0].protocol() else {
            panic!("VMess plan expected")
        };
        assert_eq!(account.cipher(), expected);
        assert_eq!(account.global_padding(), expected.is_aead());
        assert!(!account.udp_relay());
    }
}

#[test]
fn split_download_inherits_or_replaces_the_complete_server() {
    let mut node = outbound("vmess", json!({"unixPath":"/tmp/upload.sock"}));
    node["security"] = json!({"type":"none"});
    node["transport"] = json!({"type":"xhttp","settings":{
        "path":"/split","mode":"packet-up","httpVersion":"h1",
        "download":{"httpVersion":"h1"}
    }});
    let download = |plan: &CoreConfigPlan| {
        let leg = plan.outbounds()[0]
            .stream()
            .and_then(weneed_config_adapter::StreamPlan::xhttp_download)
            .expect("independent XHTTP download");
        (leg.endpoint.clone(), leg.shares_main_target)
    };
    let (inherited, shared) = download(&linux(&node));
    assert!(shared);
    assert_eq!(inherited.unix_path(), Some("/tmp/upload.sock"));
    node["transport"]["settings"]["download"]["server"] = json!({"address":"127.0.0.1"});
    assert!(compile(&node, TunHostPlatform::Linux).is_err());
    node["transport"]["settings"]["download"]["server"]["port"] = json!(1443);
    let (network, shared) = download(&linux(&node));
    assert!(!shared);
    assert!(matches!(network.network(), Some((AddressPlan::Ip(ip), 1443)) if ip.is_loopback()));
    node["server"] = json!({"address":"127.0.0.1","port":1443});
    node["transport"]["settings"]["download"]["server"] = json!({"unixPath":"@downloads"});
    let (other, shared) = download(&linux(&node));
    assert!(!shared);
    assert_eq!(other.unix_path(), Some("@downloads"));
    assert!(other.network().is_none());
}
