#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::net::{IpAddr, Ipv4Addr};

use serde_json::{Value, json};
use weneed_config_adapter::{
    NativeDnsInboundTransport, TunHostPlatform, parse_native_config_json_for_platform,
};

const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
const UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

fn parse_linux(doc: &Value) -> Result<weneed_config_adapter::CoreConfigPlan, weneed_config_adapter::ConfigError> {
    parse_native_config_json_for_platform(&doc.to_string(), None, TunHostPlatform::Linux)
}

fn tls_server() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
        }
    })
}

fn wrap_inbounds(general: Value, inbounds: Value) -> Value {
    let mut root = serde_json::Map::new();
    root.insert("general".to_owned(), general);
    root.insert("inbound".to_owned(), inbounds);
    root.insert("outbound".to_owned(), json!([{"tag": "direct", "protocol": "direct"}]));
    root.insert("route".to_owned(), json!({"final": "direct"}));
    Value::Object(root)
}

fn base_general() -> Value {
    json!({"schema": {"major": 1, "minor": 0}})
}

#[test]
fn trusted_xff_accepted_across_http_transports_dns_doh_and_hysteria_realm() {
    for (idx, net) in ["ws", "httpupgrade", "http", "grpc", "xhttp"].iter().enumerate() {
        let doc = wrap_inbounds(
            base_general(),
            json!([{
                "tag": format!("in-{net}"),
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24100 + idx},
                "settings": {"users": [{"uuid": UUID}]},
                "transport": {
                    "type": net,
                    "settings": {
                        "trustedXForwardedFor": ["10.0.0.0/8", "192.168.1.1"]
                    }
                }
            }]),
        );
        let plan = parse_linux(&doc).unwrap_or_else(|err| panic!("{net} failed: {err}"));
        let proxies = plan.inbounds()[0]
            .stream()
            .and_then(|s| s.trusted_proxies())
            .expect("HTTP-family transport must retain trustedXForwardedFor");
        assert!(proxies.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(proxies.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!proxies.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
    }

    // dns doh & doh3
    for (mode, needs_tls, port) in [("doh", false, 24110), ("doh3", true, 24111)] {
        let mut inb = json!({
            "tag": format!("dns-{mode}"),
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": {
                "mode": mode,
                "path": "/dns-query",
                "trustedXForwardedFor": ["10.0.0.0/8", "198.51.100.2"]
            }
        });
        if needs_tls {
            inb["security"] = tls_server();
        }
        let doc = wrap_inbounds(base_general(), json!([inb]));
        let plan = parse_linux(&doc).unwrap_or_else(|err| panic!("dns {mode} failed: {err}"));
        let dns = &plan.dns_inbounds()[0];
        match dns.transport() {
            NativeDnsInboundTransport::Doh(d) | NativeDnsInboundTransport::Doh3(d) => {
                assert!(d.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))));
                assert!(d.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
                assert!(!d.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
            }
            other => panic!("unexpected dns transport for {mode}: {other:?}"),
        }
    }

    // hysteriaRealm
    let hr_doc = wrap_inbounds(
        base_general(),
        json!([{
            "tag": "realm-in",
            "protocol": "hysteriaRealm",
            "listen": {"address": "127.0.0.1", "port": 24112},
            "security": tls_server(),
            "settings": {
                "users": [{"name": "r1", "token": "tok1"}],
                "trustedXForwardedFor": ["10.0.0.0/8", "172.16.0.5"]
            }
        }]),
    );
    let hr_plan = parse_linux(&hr_doc).unwrap();
    let realm = hr_plan.inbounds()[0]
        .hysteria_realm()
        .expect("hysteriaRealm plan");
    assert!(realm.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(10, 2, 3, 4))));
    assert!(realm.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5))));
    assert!(!realm.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
}

#[test]
fn trusted_xff_rejected_on_non_http_transports_and_non_doh_dns() {
    for (idx, net) in ["tcp", "quic", "mkcp"].iter().enumerate() {
        let mut inb = json!({
            "tag": format!("bad-{net}"),
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 24200 + idx},
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {
                "type": net,
                "settings": {
                    "trustedXForwardedFor": ["127.0.0.1/32"]
                }
            }
        });
        if *net == "quic" {
            inb["security"] = tls_server();
        }
        assert!(
            parse_linux(&wrap_inbounds(base_general(), json!([inb]))).is_err(),
            "{net} must reject trustedXForwardedFor"
        );
    }

    for (idx, (mode, needs_tls)) in [("plain", false), ("dot", true), ("doq", true)]
        .into_iter()
        .enumerate()
    {
        let mut inb = json!({
            "tag": format!("bad-dns-{mode}"),
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": 24210 + idx},
            "settings": {
                "mode": mode,
                "trustedXForwardedFor": ["127.0.0.1/32"]
            }
        });
        if needs_tls {
            inb["security"] = tls_server();
        }
        assert!(
            parse_linux(&wrap_inbounds(base_general(), json!([inb]))).is_err(),
            "dns mode={mode} must reject trustedXForwardedFor"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "trustedXForwardedFor unix token retention and stripping matrix")]
fn trusted_xff_unix_token_retention_across_fs_uds_sni_router_detour_and_stripping_rules() {
    // 1. Direct filesystem UDS retains "unix" on ws, dns doh, and hysteriaRealm
    let direct_uds = wrap_inbounds(
        base_general(),
        json!([
            {
                "tag": "ws-uds",
                "protocol": "vless",
                "listen": {"unixPath": "/run/weneed/ws.sock"},
                "settings": {"users": [{"uuid": UUID}]},
                "transport": {
                    "type": "ws",
                    "settings": {"trustedXForwardedFor": ["unix", "10.0.0.0/8"]}
                }
            },
            {
                "tag": "doh-uds",
                "protocol": "dns",
                "listen": {"unixPath": "/run/weneed/doh.sock"},
                "settings": {
                    "mode": "doh",
                    "trustedXForwardedFor": ["unix"]
                }
            },
            {
                "tag": "hr-uds",
                "protocol": "hysteriaRealm",
                "listen": {"unixPath": "/run/weneed/hr.sock"},
                "security": tls_server(),
                "settings": {
                    "users": [{"name": "r1", "token": "tok1"}],
                    "trustedXForwardedFor": ["unix"]
                }
            }
        ]),
    );
    let plan = parse_linux(&direct_uds).unwrap();
    let ws_proxies = plan.inbounds()[0].stream().unwrap().trusted_proxies().unwrap();
    assert!(ws_proxies.trusts_unix());
    assert!(ws_proxies.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    match plan.dns_inbounds()[0].transport() {
        NativeDnsInboundTransport::Doh(doh) => assert!(doh.trusts_unix()),
        other => panic!("expected DoH: {other:?}"),
    }
    assert!(plan.inbounds()[1].hysteria_realm().unwrap().trusts_unix_proxy());

    // 2. Multi-hop fs-UDS sniRouter -> direct/vless detour -> inner ws inherits fs UDS provenance so "unix" stays retained!
    let chain_doc = wrap_inbounds(
        base_general(),
        json!([
            {
                "tag": "front-sni",
                "protocol": "sniRouter",
                "listen": {"unixPath": "/run/weneed/sni.sock"},
                "settings": {
                    "rules": [{"sni": ["edge.example"], "inbound": "mid-direct"}]
                }
            },
            {
                "tag": "mid-direct",
                "protocol": "direct",
                "detour": "inner-ws"
            },
            {
                "tag": "inner-ws",
                "protocol": "vless",
                "settings": {"users": [{"uuid": UUID}]},
                "transport": {
                    "type": "ws",
                    "settings": {"trustedXForwardedFor": ["unix", "10.0.0.0/8"]}
                }
            }
        ]),
    );
    let chain_plan = parse_linux(&chain_doc).unwrap();
    let inner_proxies = chain_plan.inbounds()[2]
        .stream()
        .unwrap()
        .trusted_proxies()
        .unwrap();
    assert!(inner_proxies.trusts_unix());
    assert!(inner_proxies.contains(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));

    // 3. IP TCP listener ignores "unix" for IP matching (DirectTcp never trusts unix); hysteriaRealm exposes trusts_unix_proxy() == false
    let ip_mix_doc = wrap_inbounds(
        base_general(),
        json!([
            {
                "tag": "ws-ip-mix",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24301},
                "settings": {"users": [{"uuid": UUID}]},
                "transport": {
                    "type": "ws",
                    "settings": {"trustedXForwardedFor": ["unix", "10.0.0.0/8"]}
                }
            },
            {
                "tag": "ws-ip-only-unix",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 24302},
                "settings": {"users": [{"uuid": UUID}]},
                "transport": {
                    "type": "ws",
                    "settings": {"trustedXForwardedFor": ["unix"]}
                }
            },
            {
                "tag": "hr-ip",
                "protocol": "hysteriaRealm",
                "listen": {"address": "127.0.0.1", "port": 24303},
                "security": tls_server(),
                "settings": {
                    "users": [{"name": "r1", "token": "tok1"}],
                    "trustedXForwardedFor": ["unix", "10.0.0.0/8"]
                }
            }
        ]),
    );
    let ip_plan = parse_linux(&ip_mix_doc).unwrap();
    let mix = ip_plan.inbounds()[0].stream().unwrap().trusted_proxies().unwrap();
    assert!(mix.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
    assert!(!mix.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let only_unix = ip_plan.inbounds()[1].stream().unwrap().trusted_proxies().unwrap();
    assert!(!only_unix.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    let hr_ip = ip_plan.inbounds()[2].hysteria_realm().unwrap();
    assert!(!hr_ip.trusts_unix_proxy());
    assert!(hr_ip.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));

    // 4. Abstract UDS (@name): inherited default strips "unix" while retaining IP CIDR across direct & sniRouter/detour
    let abs_default_doc = wrap_inbounds(
        json!({
            "schema": {"major": 1, "minor": 0},
            "defaults": {"inbound": {"trustedXForwardedFor": ["unix", "10.0.0.0/8"]}}
        }),
        json!([
            {
                "tag": "ws-abs",
                "protocol": "vless",
                "listen": {"unixPath": "@weneed-abs-ws"},
                "settings": {"users": [{"uuid": UUID}]},
                "transport": {"type": "ws"}
            },
            {
                "tag": "doh-abs",
                "protocol": "dns",
                "listen": {"unixPath": "@weneed-abs-doh"},
                "settings": {"mode": "doh"}
            },
            {
                "tag": "abs-sni",
                "protocol": "sniRouter",
                "listen": {"unixPath": "@weneed-abs-sni"},
                "settings": {"rules": [{"sni": ["abs.example"], "inbound": "abs-inner"}]}
            },
            {
                "tag": "abs-inner",
                "protocol": "vless",
                "settings": {"users": [{"uuid": UUID}]},
                "security": tls_server(),
                "transport": {"type": "ws"}
            }
        ]),
    );
    let abs_plan = parse_linux(&abs_default_doc).unwrap();
    let abs_ws = abs_plan.inbounds()[0].stream().unwrap().trusted_proxies().unwrap();
    assert!(!abs_ws.trusts_unix());
    assert!(abs_ws.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    match abs_plan.dns_inbounds()[0].transport() {
        NativeDnsInboundTransport::Doh(d) => {
            assert!(!d.trusts_unix());
            assert!(d.is_trusted_proxy(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        }
        other => panic!("expected DoH: {other:?}"),
    }
    let abs_inner = abs_plan.inbounds()[2].stream().unwrap().trusted_proxies().unwrap();
    assert!(!abs_inner.trusts_unix());
    assert!(abs_inner.contains(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));

    // Direct abstract UDS hysteriaRealm with explicit "unix" rejects
    let abs_hr_err = wrap_inbounds(
        base_general(),
        json!([{
            "tag": "hr-abs",
            "protocol": "hysteriaRealm",
            "listen": {"unixPath": "@weneed-abs-hr"},
            "security": tls_server(),
            "settings": {
                "users": [{"name": "r1", "token": "tok1"}],
                "trustedXForwardedFor": ["unix"]
            }
        }]),
    );
    assert!(parse_linux(&abs_hr_err).is_err());

    // Explicit "unix" reachable from abstract sniRouter also rejects
    let abs_explicit_chain_err = wrap_inbounds(
        base_general(),
        json!([
            {
                "tag": "abs-sni",
                "protocol": "sniRouter",
                "listen": {"unixPath": "@weneed-abs-sni-err"},
                "settings": {"rules": [{"sni": ["abs.example"], "inbound": "abs-ws-explicit"}]}
            },
            {
                "tag": "abs-ws-explicit",
                "protocol": "vless",
                "settings": {"users": [{"uuid": UUID}]},
                "security": tls_server(),
                "transport": {
                    "type": "ws",
                    "settings": {"trustedXForwardedFor": ["unix", "10.0.0.0/8"]}
                }
            }
        ]),
    );
    assert!(parse_linux(&abs_explicit_chain_err).is_err());
}
