// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;

use crate::{
    BrowserFingerprint, LegacyHttpVersions, NativeApiListenEndpoint, NativeDnsResolverKind,
    StreamNetwork, StreamSecurityPlan, TlsVersions, parse_native_config_json,
};

const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
const UUID: &str = "11111111-2222-3333-4444-555555555555";
const PRIV_KEY: &str = "oN2g2u4V6B8d0F2h4J6l8N0p2R4t6V8x0Z2b4D6f8H0";
const PUB_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn min_inbound() -> serde_json::Value {
    json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 10808},
        "settings": {"versions": ["5"], "udpRelay": false}
    }])
}

fn min_direct() -> serde_json::Value {
    json!([{"tag": "d", "protocol": "direct"}])
}

#[test]
#[allow(clippy::too_many_lines, reason = "D31 security none default and strict outbound test matrix")]
fn security_empty_defaults_to_none_and_forbids_settings_while_preserving_strict_outbounds() {
    let ok_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-empty-sec",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10808},
                "security": {},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "vless-empty-sec",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 10810},
                "security": {},
                "settings": {"users": [{"uuid": UUID}]}
            }
        ],
        "outbound": [
            {
                "tag": "vless-out-empty-sec",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "socks-out-empty-sec",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 1080},
                "security": {}
            }
        ],
        "route": {"final": "vless-out-empty-sec"}
    });
    let plan = parse_native_config_json(&ok_doc.to_string()).expect("security: {} must default none");
    assert!(plan.inbounds()[0].stream().is_none());
    assert!(matches!(
        plan.inbounds()[1].stream().unwrap().security(),
        StreamSecurityPlan::None
    ));
    assert!(matches!(
        plan.outbounds()[0].stream().unwrap().security(),
        StreamSecurityPlan::None
    ));
    assert!(plan.outbounds()[1].stream().is_none());

    // Any settings object (including {}) is forbidden when security defaults to or is "none".
    for bad in [
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": min_inbound(),
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"settings": {}},
                "settings": {"uuid": UUID}
            }],
            "route": {"final": "p"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": min_inbound(),
            "outbound": [{
                "tag": "p",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {},
                "settings": {"password": "pw"}
            }],
            "route": {"final": "p"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": min_inbound(),
            "outbound": [{
                "tag": "p",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "none", "handshakeTimeoutSecs": 5},
                "settings": {"password": "pw"}
            }],
            "route": {"final": "p"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-none-hs",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10809},
                "security": {"handshakeTimeoutSecs": 6},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "d", "protocol": "direct"}],
            "route": {"final": "d"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": min_inbound(),
            "outbound": [{
                "tag": "p",
                "protocol": "trojan",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "none", "handshakeTimeoutSecs": 5},
                "settings": {"password": "pw"}
            }],
            "route": {"final": "p"}
        }),
    ] {
        assert!(parse_native_config_json(&bad.to_string()).is_err());
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "D31 IPv6 verifyServerNames and browser fingerprint DoH/TLS matrix")]
fn ipv6_verify_server_names_and_browser_fingerprints_allow_tls12_13_tickets_and_doh() {
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "doh-chrome",
                "type": "https",
                "server": {"address": "1.1.1.1", "port": 443},
                "tls": {
                    "serverName": "cloudflare-dns.com",
                    "fingerprint": "chrome",
                    "verifyServerNames": ["[2001:db8::1]", "One.One.One.One."],
                    "alpn": ["h2"],
                    "trust": {"systemRoots": true}
                }
            }],
            "final": "doh-chrome"
        },
        "inbound": min_inbound(),
        "outbound": [
            {
                "tag": "vless-chrome",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "edge.test",
                        "fingerprint": "chrome",
                        "verifyServerNames": ["[2001:db8::2]"],
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": UUID}
            },
            {
                "tag": "vless-randomized-12",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "rand12.test",
                        "fingerprint": "randomized",
                        "minVersion": "1.2",
                        "maxVersion": "1.2",
                        "sessionTickets": true,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": UUID}
            },
            {
                "tag": "vless-safari-no-alpn",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "sf.test",
                        "fingerprint": "safari",
                        "alpn": [],
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": UUID}
            },
            {
                "tag": "vless-golang-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "go.test",
                        "fingerprint": "golang",
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": UUID}
            }
        ],
        "route": {"final": "vless-chrome"}
    });
    let plan = parse_native_config_json(&doc.to_string()).expect("browser fp + DoH + TLS1.2 must pass");
    let doh_tls = match plan.dns().unwrap().native().unwrap().resolver(0) {
        NativeDnsResolverKind::Https(doh) => &doh.tls,
        _ => panic!("expected DoH resolver"),
    };
    assert_eq!(doh_tls.fingerprint(), Some(BrowserFingerprint::Chrome133));
    assert_eq!(doh_tls.options().versions, TlsVersions::Tls12And13);
    assert!(doh_tls.options().session_tickets);
    assert_eq!(
        doh_tls.verify_server_names(),
        Some(&[Box::from("2001:db8::1"), Box::from("one.one.one.one")][..])
    );

    let StreamSecurityPlan::Tls(chrome_tls) = plan.outbounds()[0].stream().unwrap().security() else {
        panic!();
    };
    let chrome_raw = chrome_tls.raw_client().unwrap();
    assert_eq!(chrome_raw.fingerprint(), Some(BrowserFingerprint::Chrome133));
    assert_eq!(chrome_raw.options().versions, TlsVersions::Tls12And13);
    assert!(chrome_raw.options().session_tickets);
    assert_eq!(
        chrome_raw.verify_server_names(),
        Some(&[Box::from("2001:db8::2")][..])
    );

    let StreamSecurityPlan::Tls(rand12_tls) = plan.outbounds()[1].stream().unwrap().security() else {
        panic!();
    };
    assert_eq!(
        rand12_tls.raw_client().unwrap().fingerprint(),
        Some(BrowserFingerprint::Randomized)
    );
    assert_eq!(rand12_tls.raw_client().unwrap().options().versions, TlsVersions::Tls12);
    assert!(rand12_tls.raw_client().unwrap().options().session_tickets);

    // Explicit ["h2"] on DoH chrome and explicit [] on safari must emit browser ALPN deviation warnings.
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.path.contains("resolvers[0].tls.alpn") && w.message.contains("ALPN"))
    );
    assert!(
        plan.warnings()
            .iter()
            .any(|w| w.path.contains("outbound[2].security.settings.alpn") && w.message.contains("ALPN"))
    );
}

#[test]
#[allow(clippy::too_many_lines, reason = "D31 unified ALPN defaults across QUIC, mKCP, HTTP, WS, and REALITY")]
fn unified_alpn_defaults_http_and_mkcp_tls_and_reality() {
    let ok_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-quic-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14401},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}},
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "vless-mkcp-tls-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14402},
                "transport": {"type": "mkcp"},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}},
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "vless-http-auto-none-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14403},
                "transport": {"type": "http", "settings": {"path": "/h", "method": "PUT", "host": "a.test", "idleTimeoutSecs": 15}},
                "security": {"type": "none"},
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "vless-http-tls-auto-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14404},
                "transport": {"type": "http", "settings": {"httpVersions": ["h1", "h2"], "path": "/h"}},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}},
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "vless-http-reality-h1-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14405},
                "transport": {"type": "http", "settings": {"httpVersions": ["h1"], "path": "/h1"}},
                "security": {"type": "reality", "settings": {"dest": "example.com:443", "serverNames": ["example.com"], "privateKey": PRIV_KEY, "shortIds": ["01020304"]}},
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "ws-noalpn-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 14406},
                "transport": {"type": "ws", "settings": {"path": "/w"}},
                "security": {"type": "tls", "settings": {"alpn": [], "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}},
                "settings": {"users": [{"uuid": UUID}]}
            }
        ],
        "outbound": [
            {
                "tag": "quic-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14401},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "q.test", "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "mkcp-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14402},
                "transport": {"type": "mkcp"},
                "security": {"type": "tls", "settings": {"serverName": "k.test", "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "grpc-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14407},
                "transport": {"type": "grpc", "settings": {"serviceName": "Tun"}},
                "security": {"type": "tls", "settings": {"serverName": "g.test", "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "xhttp-h2-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14408},
                "transport": {"type": "xhttp", "settings": {"httpVersion": "h2", "path": "/x"}},
                "security": {"type": "tls", "settings": {"serverName": "x.test", "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "socks-out",
                "protocol": "socks",
                "server": {"address": "127.0.0.1", "port": 1080},
                "security": {"type": "tls", "settings": {"serverName": "s.test", "trust": {"systemRoots": true}}},
                "settings": {"udpRelay": false}
            },
            {
                "tag": "ws-dual-alpn-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14406},
                "transport": {"type": "ws", "settings": {"path": "/w"}},
                "security": {"type": "tls", "settings": {"serverName": "w.test", "alpn": ["h2", "http/1.1"], "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "http-reality-h1-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 14405},
                "transport": {"type": "http", "settings": {"httpVersion": "h1", "host": "a.test", "path": "/h1"}},
                "security": {"type": "reality", "settings": {"serverName": "example.com", "publicKey": PUB_KEY, "shortId": "01020304"}},
                "settings": {"uuid": UUID}
            }
        ],
        "route": {"final": "quic-out"}
    });
    let plan = parse_native_config_json(&ok_doc.to_string()).expect("unified ALPN, http, and mkcp+tls must parse");

    let StreamSecurityPlan::Tls(quic_in_tls) = plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!();
    };
    let quic_in_alpn: Vec<&str> = quic_in_tls.raw_server().unwrap().alpn().iter().map(AsRef::as_ref).collect();
    assert_eq!(quic_in_alpn, vec!["h3", "h2", "http/1.1"]);

    assert_eq!(plan.inbounds()[1].stream().unwrap().network(), StreamNetwork::Mkcp);
    assert!(matches!(plan.inbounds()[1].stream().unwrap().security(), StreamSecurityPlan::Tls(_)));

    assert_eq!(
        plan.inbounds()[2].stream().unwrap().legacy_http().unwrap().versions(),
        LegacyHttpVersions::H1AndH2
    );
    let StreamSecurityPlan::Tls(http_in_tls) = plan.inbounds()[3].stream().unwrap().security() else {
        panic!();
    };
    assert_eq!(
        http_in_tls.raw_server().unwrap().alpn().iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        vec!["h2", "http/1.1"]
    );
    assert!(matches!(plan.inbounds()[4].stream().unwrap().security(), StreamSecurityPlan::Reality(_)));
    let StreamSecurityPlan::Tls(ws_in_tls) = plan.inbounds()[5].stream().unwrap().security() else {
        panic!();
    };
    assert!(matches!(ws_in_tls.raw_server().unwrap().alpn(), []));

    for (idx, expected) in [
        (0usize, vec!["h3"]),
        (1, vec!["h2", "http/1.1"]),
        (2, vec!["h2", "http/1.1"]),
        (3, vec!["h2", "http/1.1"]),
        (4, vec!["h2", "http/1.1"]),
        (5, vec!["h2", "http/1.1"]),
    ] {
        let StreamSecurityPlan::Tls(tls) = plan.outbounds()[idx].stream().unwrap().security() else {
            panic!();
        };
        let actual: Vec<&str> = tls.raw_client().unwrap().alpn().iter().map(AsRef::as_ref).collect();
        assert_eq!(actual, expected, "outbound[{idx}] ALPN mismatch");
    }

    // Invalid ALPN combinations & forbidden mkcp+reality must be rejected.
    for bad in [
        // ws outbound client explicit ["h2"] without "http/1.1"
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_inbound(),"outbound":[{"tag":"p","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"ws"},"security":{"type":"tls","settings":{"serverName":"w.test","alpn":["h2"],"trust":{"systemRoots":true}}},"settings":{"uuid":UUID}}],"route":{"final":"p"}}),
        // ws inbound server explicit ["h2"]
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":[{"tag":"w","protocol":"vless","listen":{"address":"127.0.0.1","port":14410},"transport":{"type":"ws"},"security":{"type":"tls","settings":{"alpn":["h2"],"certificates":[{"cert":CERT_PEM,"key":KEY_PEM}]}},"settings":{"users":[{"uuid":UUID}]}}],"outbound":min_direct(),"route":{"final":"d"}}),
        // mkcp + reality forbidden
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_inbound(),"outbound":[{"tag":"p","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"mkcp"},"security":{"type":"reality","settings":{"serverName":"example.com","publicKey":PUB_KEY}},"settings":{"uuid":UUID}}],"route":{"final":"p"}}),
        // transport.http h2 with alpn [] forbidden
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":min_inbound(),"outbound":[{"tag":"p","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"http","settings":{"httpVersion":"h2","host":"a.test"}},"security":{"type":"tls","settings":{"serverName":"h.test","alpn":[],"trust":{"systemRoots":true}}},"settings":{"uuid":UUID}}],"route":{"final":"p"}}),
    ] {
        assert!(parse_native_config_json(&bad.to_string()).is_err());
    }
}

#[test]
fn dns_ech_self_reference_and_two_hop_explicit_cycle_rejected() {
    let self_ref = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [{
                "tag": "r1",
                "type": "https",
                "server": {"address": "1.1.1.1", "port": 443},
                "tls": {
                    "serverName": "dns.example",
                    "ech": {"enabled": true, "domainResolver": "r1"},
                    "trust": {"systemRoots": true}
                }
            }],
            "final": "r1"
        },
        "inbound": min_inbound(),
        "outbound": min_direct(),
        "route": {"final": "d"}
    });
    let err = parse_native_config_json(&self_ref.to_string()).unwrap_err();
    assert!(err.path().contains("domainResolver"), "{err}");

    let two_hop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {
                    "tag": "r1",
                    "type": "https",
                    "server": {"address": "1.1.1.1", "port": 443},
                    "tls": {
                        "serverName": "dns1.example",
                        "ech": {"enabled": true, "domainResolver": "r2"},
                        "trust": {"systemRoots": true}
                    }
                },
                {
                    "tag": "r2",
                    "type": "https",
                    "server": {"address": "8.8.8.8", "port": 443},
                    "tls": {
                        "serverName": "dns2.example",
                        "ech": {"enabled": true, "domainResolver": "r1"},
                        "trust": {"systemRoots": true}
                    }
                }
            ],
            "final": "r1"
        },
        "inbound": min_inbound(),
        "outbound": min_direct(),
        "route": {"final": "d"}
    });
    let cycle_err = parse_native_config_json(&two_hop.to_string()).unwrap_err();
    assert!(cycle_err.to_string().contains("cycle"), "{cycle_err}");
}

#[test]
fn api_tls_alpn_and_reject_unknown_sni() {
    let ok = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": "test-secret-0123456789abcdef",
                "protocols": ["weneedHttp", "grpc"],
                "listen": [
                    {
                        "address": "127.0.0.1",
                        "port": 19091,
                        "tls": {
                            "alpn": ["h2", "http/1.1"],
                            "rejectUnknownSni": true,
                            "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
                        }
                    },
                    {
                        "address": "127.0.0.1",
                        "port": 19092,
                        "protocols": ["weneedHttp"],
                        "tls": {
                            "alpn": [],
                            "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
                        }
                    },
                    {
                        "address": "127.0.0.1",
                        "port": 19093,
                        "protocols": ["grpc"],
                        "tls": {
                            "alpn": ["h2"],
                            "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
                        }
                    }
                ]
            }
        },
        "inbound": min_inbound(),
        "outbound": min_direct(),
        "route": {"final": "d"}
    });
    let plan = parse_native_config_json(&ok.to_string()).expect("valid API TLS listeners");
    let api = plan.api();
    match &api.listeners[0].endpoint {
        NativeApiListenEndpoint::Tcp {
            tls,
            reject_unknown_sni: true,
            ..
        } => {
            let alpn: Vec<&str> = tls.as_ref().unwrap().alpn().iter().map(AsRef::as_ref).collect();
            assert_eq!(alpn, vec!["h2", "http/1.1"]);
        }
        _ => panic!("expected TCP API listener with reject_unknown_sni=true"),
    }
    match &api.listeners[1].endpoint {
        NativeApiListenEndpoint::Tcp {
            tls,
            reject_unknown_sni: false,
            ..
        } => {
            assert!(matches!(tls.as_ref().unwrap().alpn(), []));
        }
        _ => panic!("expected TCP API listener with reject_unknown_sni=false"),
    }

    for bad_listen in [
        // wrong order ["http/1.1", "h2"]
        json!({"address": "127.0.0.1", "port": 19094, "protocols": ["weneedHttp", "grpc"], "tls": {"alpn": ["http/1.1", "h2"], "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}}),
        // unsupported token "h3"
        json!({"address": "127.0.0.1", "port": 19094, "protocols": ["weneedHttp"], "tls": {"alpn": ["h3"], "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}}),
        // grpc enabled without h2 in alpn
        json!({"address": "127.0.0.1", "port": 19094, "protocols": ["weneedHttp", "grpc"], "tls": {"alpn": ["http/1.1"], "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}}),
        // no grpc enabled but alpn restricted to ["h2"] only
        json!({"address": "127.0.0.1", "port": 19094, "protocols": ["weneedHttp"], "tls": {"alpn": ["h2"], "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}}),
    ] {
        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": true,
                    "secret": "test-secret-0123456789abcdef",
                    "listen": [bad_listen]
                }
            },
            "inbound": min_inbound(),
            "outbound": min_direct(),
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&cfg.to_string()).is_err());
    }
}

#[test]
#[allow(clippy::too_many_lines, reason = "TLS 1.2 fingerprint rejection and rustls/randomized acceptance matrix")]
fn tls12_only_rejects_frozen_fingerprints_and_accepts_rustls_or_randomized() {
    for frozen in ["chrome", "firefox", "safari", "golang"] {
        // 1. Stream outbound TLS
        let outbound_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": min_inbound(),
            "outbound": [{
                "tag": "vless-12",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "tls12.test",
                        "fingerprint": frozen,
                        "minVersion": "1.2",
                        "maxVersion": "1.2",
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": UUID}
            }],
            "route": {"final": "vless-12"}
        });
        let err = parse_native_config_json(&outbound_doc.to_string())
            .expect_err("frozen fingerprint + TLS 1.2-only outbound must fail closed");
        assert!(
            err.to_string().contains("maxVersion \"1.2\""),
            "unexpected error for outbound {frozen}: {err}"
        );

        // 2. DNS resolver TLS
        let dns_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{
                    "tag": "dot-12",
                    "type": "dot",
                    "server": {"address": "1.1.1.1", "port": 853},
                    "tls": {
                        "serverName": "one.one.one.one",
                        "fingerprint": frozen,
                        "minVersion": "1.2",
                        "maxVersion": "1.2",
                        "trust": {"systemRoots": true}
                    }
                }],
                "final": "dot-12"
            },
            "inbound": min_inbound(),
            "outbound": min_direct(),
            "route": {"final": "d"}
        });
        assert!(
            parse_native_config_json(&dns_doc.to_string()).is_err(),
            "frozen fingerprint + TLS 1.2-only DNS TLS must fail closed for {frozen}"
        );

        // 3. Inherited general.defaults.outbound.fingerprint on a TLS 1.2-only outbound
        let inherited_doc = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "defaults": {"outbound": {"fingerprint": frozen}}
            },
            "inbound": min_inbound(),
            "outbound": [{
                "tag": "vless-inherited-12",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "tls12.test",
                        "minVersion": "1.2",
                        "maxVersion": "1.2",
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": UUID}
            }],
            "route": {"final": "vless-inherited-12"}
        });
        assert!(
            parse_native_config_json(&inherited_doc.to_string()).is_err(),
            "inherited frozen fingerprint + TLS 1.2-only must fail closed for {frozen}"
        );
    }

    // Positive: rustls and randomized both work with TLS 1.2-only.
    for ok_fp in ["rustls", "randomized"] {
        let ok_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": min_inbound(),
            "outbound": [{
                "tag": "vless-ok-12",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "tls12.test",
                        "fingerprint": ok_fp,
                        "minVersion": "1.2",
                        "maxVersion": "1.2",
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": UUID}
            }],
            "route": {"final": "vless-ok-12"}
        });
        assert!(
            parse_native_config_json(&ok_doc.to_string()).is_ok(),
            "{ok_fp} + TLS 1.2-only must succeed"
        );
    }
}

#[test]
fn reality_xhttp_outbound_version_is_selected_independently_for_each_leg() {
    use crate::XhttpHttpVersion::{H1, H2};
    let reality = json!({"type":"reality","settings":{"serverName":"example.com","publicKey":PUB_KEY,"shortId":"0102030405060708"}});
    let base = json!({
        "general":{"schema":{"major":1,"minor":0}}, "inbound":min_inbound(),
        "outbound":[{"tag":"xhttp","protocol":"vless","server":{"address":"127.0.0.1","port":443},
            "settings":{"uuid":UUID},"security":reality,
            "transport":{"type":"xhttp","settings":{"path":"/","mode":"packet-up"}}}],
        "route":{"final":"xhttp"}
    });
    for (choice, expected) in [(None, H2), (Some("auto"), H2), (Some("h2"), H2), (Some("h1"), H1)] {
        let mut config = base.clone();
        let settings = &mut config["outbound"][0]["transport"]["settings"];
        if let Some(choice) = choice { settings["httpVersion"] = json!(choice); }
        let other = if expected == H1 { H2 } else { H1 };
        settings["download"] = json!({"server":{"address":"127.0.0.1","port":8443},
            "httpVersion":if other == H1 { "h1" } else { "auto" }, "security":reality});
        let config = parse_native_config_json(&config.to_string()).unwrap();
        let stream = config.outbounds()[0].stream().unwrap();
        let upload = stream.xhttp().unwrap().native().unwrap();
        let download = stream.xhttp_download().unwrap().transport.native().unwrap();
        assert!(upload.xmux_for(expected).is_some() && upload.xmux_for(other).is_none());
        assert!(download.xmux_for(other).is_some() && download.xmux_for(expected).is_none());
    }
    for split in [false, true] {
        let mut config = base.clone();
        let settings = &mut config["outbound"][0]["transport"]["settings"];
        if split {
            settings["download"] = json!({"httpVersion":"h3","security":reality});
        } else {
            settings["httpVersion"] = json!("h3");
        }
        assert!(parse_native_config_json(&config.to_string()).is_err());
    }
}

#[test]
fn reality_xhttp_auto_mode_is_independent_of_h1_and_http_defaults() {
    use crate::XhttpMode;
    let reality = json!({"type":"reality","settings":{
        "serverName":"example.com","publicKey":PUB_KEY,"shortId":"0102030405060708"
    }});
    let mut doc = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"in","protocol":"vless","listen":{"address":"127.0.0.1","port":443},
            "settings":{"users":[{"uuid":UUID}]},"transport":{"type":"http","settings":{"path":"/"}},
            "security":{"type":"reality","settings":{"dest":"127.0.0.1:8443","serverNames":["example.com"],
                "privateKey":PRIV_KEY,"shortIds":["0102030405060708"]}}}],
        "outbound":[{"tag":"out","protocol":"vless","server":{"address":"127.0.0.1","port":444},
            "settings":{"uuid":UUID},"security":reality,
            "transport":{"type":"http","settings":{"path":"/","httpVersion":"auto"}}}],
        "route":{"final":"out"}
    });
    let parsed = parse_native_config_json(&doc.to_string()).unwrap();
    let inbound = parsed.inbounds()[0].stream().unwrap();
    assert_eq!(inbound.legacy_http().unwrap().versions(), LegacyHttpVersions::H2Only);
    assert_eq!(parsed.outbounds()[0].stream().unwrap().network(), StreamNetwork::H2);

    for (security, split, expected) in [
        (reality.clone(), false, XhttpMode::StreamOne),
        (reality.clone(), true, XhttpMode::StreamUp),
        (json!({"type":"none"}), false, XhttpMode::PacketUp),
    ] {
        let mut settings = json!({"path":"/","mode":"auto","httpVersion":"h1"});
        if split {
            settings["download"] = json!({"server":{"address":"127.0.0.1","port":445},
                "httpVersion":"h1","security":reality});
        }
        doc["outbound"][0]["security"] = security;
        doc["outbound"][0]["transport"] = json!({"type":"xhttp","settings":settings});
        let parsed = parse_native_config_json(&doc.to_string()).unwrap();
        let stream = parsed.outbounds()[0].stream().unwrap();
        assert_eq!(stream.xhttp().unwrap().mode(), expected);
    }
}

#[test]
fn reality_xhttp_listener_accepts_tcp_versions_and_rejects_any_h3() {
    for (versions, accepted) in [
        (json!(["h1"]), true),
        (json!(["h2"]), true),
        (json!(["h1", "h2"]), true),
        (json!(["h3"]), false),
        (json!(["h1", "h3"]), false),
        (json!(["h2", "h3"]), false),
        (json!(["h1", "h2", "h3"]), false),
    ] {
        let config = json!({
            "general":{"schema":{"major":1,"minor":0}},
            "inbound":[{"tag":"xhttp","protocol":"vless","listen":{"address":"127.0.0.1","port":443},
                "settings":{"users":[{"uuid":UUID}]},
                "transport":{"type":"xhttp","settings":{"path":"/","httpVersions":versions}},
                "security":{"type":"reality","settings":{"dest":"127.0.0.1:8443","serverNames":["example.com"],
                    "privateKey":PRIV_KEY,"shortIds":["0102030405060708"]}}}],
            "outbound":min_direct(),"route":{"final":"d"}
        });
        let parsed = parse_native_config_json(&config.to_string());
        assert_eq!(parsed.is_ok(), accepted, "{versions}: {:?}", parsed.as_ref().err());
    }
}

#[cfg(not(feature = "experimental-h3"))]
#[test]
fn off_state_rejects_h3_alpn_at_config_ingest() {
    // With H3 disabled, the adapter's ALPN matrix rejects the plan before
    // composition, matching the runtime entry point's expected behavior.
    let result = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10801},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "h3-proxy",
                "protocol": "vless",
                "server": {"address": "edge.example", "port": 8443},
                "settings": {"uuid": UUID},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "tls.example", "alpn": ["h3"]}
                },
                "transport": {
                    "type": "xhttp",
                    "settings": {"httpVersion": "h3", "mode": "packet-up", "path": "/api"}
                }
            }],
            "route": {"final": "h3-proxy"}
        })
        .to_string(),
    );
    assert!(result.is_err());
}

#[test]
fn hysteria2_masquerade_proxy_tls_alpn_defaults_and_enforces_http1() {
    use crate::{Hysteria2Masquerade, InboundProtocolPlan};

    let build = |tls_obj: serde_json::Value| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy-masq",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 14480},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}},
                "settings": {
                    "users": [{"name": "u1", "password": "pw"}],
                    "masquerade": {
                        "type": "proxy",
                        "settings": {
                            "url": "https://origin.example",
                            "tls": tls_obj
                        }
                    }
                }
            }],
            "outbound": min_direct(),
            "route": {"final": "d"}
        })
    };

    let extract_alpn = |doc: serde_json::Value| -> Vec<String> {
        let parsed = parse_native_config_json(&doc.to_string()).expect("valid masquerade proxy");
        let InboundProtocolPlan::Hysteria2(hy2) = parsed.inbounds()[0].protocol() else {
            panic!("expected hysteria2 inbound");
        };
        let Hysteria2Masquerade::Proxy(proxy) = hy2.masquerade() else {
            panic!("expected proxy masquerade");
        };
        proxy
            .tls
            .as_ref()
            .expect("tls plan")
            .alpn
            .as_deref()
            .expect("alpn slice")
            .iter()
            .map(ToString::to_string)
            .collect()
    };

    assert_eq!(extract_alpn(build(json!({}))), vec!["http/1.1"]);
    assert_eq!(
        extract_alpn(build(json!({"alpn": []}))),
        Vec::<String>::new()
    );
    assert_eq!(
        extract_alpn(build(json!({"alpn": ["http/1.1", "h2"]}))),
        vec!["http/1.1", "h2"]
    );

    for bad_alpn in [json!(["h2"]), json!(["h3"]), json!(["h2", "h3"])] {
        let err = parse_native_config_json(&build(json!({"alpn": bad_alpn})).to_string())
            .expect_err("non-http/1.1 masquerade proxy alpn must fail");
        assert!(
            err.to_string().contains("http/1.1"),
            "unexpected error for {bad_alpn}: {err}"
        );
    }
}

#[test]
fn bare_tcp_tls_inbound_warns_when_fallback_alpn_is_missing_from_server_alpn() {
    let build = |protocol: &str, tls_alpn: Option<serde_json::Value>, fb_alpn: Option<&str>| {
        let mut tls_settings = json!({"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]});
        if let Some(alpn) = tls_alpn {
            tls_settings["alpn"] = alpn;
        }
        let mut fb = json!({"dest": "127.0.0.1:8080"});
        if let Some(alpn) = fb_alpn {
            fb["alpn"] = json!(alpn);
        }
        let settings = match protocol {
            "vless" => json!({"users": [{"uuid": UUID}], "fallbacks": [fb]}),
            _ => json!({"users": [{"password": "secret"}], "fallbacks": [fb]}),
        };
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": format!("{protocol}-in"),
                "protocol": protocol,
                "listen": {"address": "127.0.0.1", "port": 14481},
                "security": {"type": "tls", "settings": tls_settings},
                "settings": settings
            }],
            "outbound": min_direct(),
            "route": {"final": "d"}
        })
    };

    for protocol in ["vless", "trojan", "anytls"] {
        let omitted_server_alpn =
            parse_native_config_json(&build(protocol, None, Some("h2")).to_string())
                .expect("omitted server alpn with fallback alpn parses with warning");
        assert!(
            omitted_server_alpn.warnings().iter().any(|w| {
                w.path == "$.inbound[0].settings.fallbacks[0].alpn"
                    && w.message.contains("security.settings.alpn")
            }),
            "{protocol}: expected fallback alpn warning, got {:?}",
            omitted_server_alpn.warnings()
        );

        let mismatched_server_alpn = parse_native_config_json(
            &build(protocol, Some(json!(["http/1.1"])), Some("h2")).to_string(),
        )
        .expect("mismatched server alpn parses with warning");
        assert!(
            mismatched_server_alpn.warnings().iter().any(|w| {
                w.path == "$.inbound[0].settings.fallbacks[0].alpn"
                    && w.message.contains("security.settings.alpn")
            }),
            "{protocol}: expected mismatch warning, got {:?}",
            mismatched_server_alpn.warnings()
        );

        let matched = parse_native_config_json(
            &build(protocol, Some(json!(["h2", "http/1.1"])), Some("H2")).to_string(),
        )
        .expect("matched server alpn parses");
        assert!(
            !matched
                .warnings()
                .iter()
                .any(|w| w.path.contains(".fallbacks[")),
            "{protocol}: matched alpn must not warn, got {:?}",
            matched.warnings()
        );

        let wildcard_fb = parse_native_config_json(&build(protocol, None, None).to_string())
            .expect("wildcard fallback parses");
        assert!(
            !wildcard_fb
                .warnings()
                .iter()
                .any(|w| w.path.contains(".fallbacks[")),
            "{protocol}: wildcard fallback without alpn must not warn, got {:?}",
            wildcard_fb.warnings()
        );
    }
}
