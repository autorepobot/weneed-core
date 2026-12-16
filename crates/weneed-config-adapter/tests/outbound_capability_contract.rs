// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use base64ct::{Base64, Encoding};
use serde_json::{Value, json};
use weneed_config_adapter::{
    OutboundHandlerPlan, outbound_supports_icmp, outbound_supports_tcp, outbound_supports_udp,
    parse_native_config_json,
};

const UUID: &str = "d320ff77-7c86-4423-a98f-e815ce090f49";
const TCP_ONLY: [bool; 3] = [true, false, false];
const UDP_ONLY: [bool; 3] = [false, true, false];
const BOTH: [bool; 3] = [true, true, false];
const ALL: [bool; 3] = [true, true, true];

fn capabilities(index: usize, nodes: &[OutboundHandlerPlan]) -> [bool; 3] {
    [
        outbound_supports_tcp(index, nodes),
        outbound_supports_udp(index, nodes),
        outbound_supports_icmp(index, nodes),
    ]
}

fn leaf(tag: &str, protocol: &str, settings: Value) -> Value {
    let mut node = json!({
        "tag":tag, "protocol":protocol,
        "server":{"address":"192.0.2.1","port":443}
    });
    node["settings"] = settings;
    if matches!(protocol, "hysteria2" | "tuic" | "anytls" | "trojan") {
        node["security"] = json!({"type":"tls","settings":{"serverName":"relay.example"}});
    }
    node
}

fn config(nodes: &[Value]) -> Value {
    json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"socks","listen":{"address":"127.0.0.1","port":1080}}],
        "outbound":nodes,"route":{"final":nodes[0]["tag"]}
    })
}

#[test]
fn effective_relay_switches_match_single_member_groups() {
    let cases = [
        (leaf("at", "anytls", json!({"password":"test"})), BOTH),
        (
            leaf(
                "at-tcp",
                "anytls",
                json!({"password":"test","udpRelay":false}),
            ),
            TCP_ONLY,
        ),
        (
            leaf(
                "at-udp",
                "anytls",
                json!({"password":"test","tcpRelay":false}),
            ),
            UDP_ONLY,
        ),
        (
            leaf(
                "hy",
                "hysteria2",
                json!({"password":"test","tcpRelay":false}),
            ),
            UDP_ONLY,
        ),
        (
            leaf("tu", "tuic", json!({"uuid":UUID,"udpRelay":false})),
            TCP_ONLY,
        ),
        (
            leaf("vl", "vless", json!({"uuid":UUID,"tcpRelay":false})),
            UDP_ONLY,
        ),
        (
            leaf("vm", "vmess", json!({"uuid":UUID,"udpRelay":false})),
            TCP_ONLY,
        ),
        (
            leaf("tr", "trojan", json!({"password":"test","udpRelay":false})),
            TCP_ONLY,
        ),
        (
            leaf(
                "ss",
                "shadowsocks",
                json!({"method":"aes-128-gcm","password":"test","tcpRelay":false}),
            ),
            UDP_ONLY,
        ),
        (leaf("http-out", "http", json!({})), TCP_ONLY),
        (leaf("s4", "socks", json!({"version":"4"})), TCP_ONLY),
        (leaf("s4a", "socks", json!({"version":"4a"})), TCP_ONLY),
        (leaf("s5", "socks", json!({"version":"5"})), BOTH),
        (
            leaf("s5-tcp", "socks", json!({"version":"5","udpRelay":false})),
            TCP_ONLY,
        ),
        (json!({"tag":"bypass","protocol":"direct"}), ALL),
    ];
    for (node, expected) in cases {
        let tag = &node["tag"];
        let group = json!({"tag":"g","group":"selector","settings":{"members":[tag]}});
        let doc = config(&[node.clone(), group]);
        let plan = parse_native_config_json(&doc.to_string())
            .unwrap_or_else(|err| panic!("failed to parse {tag}: {err}"));
        for (i, entity) in plan.outbounds().iter().enumerate() {
            assert_eq!(
                capabilities(i, plan.outbounds()),
                expected,
                "{tag} / {}",
                entity.tag()
            );
        }
        assert_eq!(plan.outbounds().len(), 2);
    }
}

#[test]
fn fallback_tcp_is_available_but_does_not_turn_a_udp_member_into_a_probe_target() {
    let plan = parse_native_config_json(&config(&[
        json!({"tag":"outer","group":"selector","settings":{"members":["nested"],"udpRelay":false}}),
        json!({"tag":"nested","group":"urlTest","settings":{"members":["only-udp"],"fallbackOutbound":"backup"}}),
        leaf("only-udp", "anytls", json!({"password":"test","tcpRelay":false})),
        leaf("backup", "http", json!({})),
    ]).to_string()).expect("valid nested groups with a fallback");
    let nodes = plan.outbounds();
    assert_eq!(capabilities(0, nodes), TCP_ONLY);
    assert_eq!(capabilities(1, nodes), BOTH);
    assert_eq!(capabilities(2, nodes), UDP_ONLY);
    assert_eq!(capabilities(3, nodes), TCP_ONLY);
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.to_string().contains("no TCP-capable member"))
    );
}

#[test]
fn endpoint_icmp_and_reverse_stream_are_independent_of_business_udp() {
    let mut doc = config(&[
        json!({"tag":"reverse","protocol":"vlessReverse","settings":{"inbound":"portal","users":[UUID],"udpRelay":false}}),
        json!({"tag":"to-net","group":"selector","settings":{"members":["net"]}}),
    ]);
    doc["inbound"] = json!([{
        "tag":"portal","protocol":"vless","listen":{"address":"127.0.0.1","port":10443},
        "settings":{"users":[{"uuid":UUID,"name":"bridge"}]}
    }]);
    doc["endpoints"] = json!([{"tag":"net","type":"wireguard","settings":{
        "privateKey":Base64::encode_string(&[0x11;32]),"address":["10.77.0.2/32"],
        "tcpRelay":true,"udpRelay":false,"icmpRelay":true,
        "peers":[{"publicKey":Base64::encode_string(&[0x22;32]),
            "endpoint":{"address":"192.0.2.2","port":51820},"allowedIps":["0.0.0.0/0"]}]
    }}]);
    let plan = parse_native_config_json(&doc.to_string()).expect("valid portal and endpoint");
    let nodes = plan.outbounds();
    assert_eq!(nodes.len(), 3);
    for (i, node) in nodes.iter().enumerate() {
        let expected = if node.tag() == "reverse" {
            TCP_ONLY
        } else {
            [true, false, true]
        };
        assert_eq!(capabilities(i, nodes), expected, "{}", node.tag());
    }
}

#[test]
fn rejection_and_absent_indices_never_claim_network_support() {
    let nodes = [OutboundHandlerPlan::blackhole("reject")];
    assert_eq!(capabilities(0, &nodes), [false; 3]);
    assert_eq!(capabilities(usize::MAX, &nodes), [false; 3]);
}
