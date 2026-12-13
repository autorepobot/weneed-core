// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use serde_json::json;
use weneed_config_adapter::{
    BrowserFingerprint, NativeDnsResolverKind, OutboundProtocolPlan, RealityPlan,
    StreamSecurityPlan, Tls12CipherSuite, TlsKeyExchangeGroup, TlsKeyExchangePreference,
    TlsVersions, parse_native_config_json,
};

#[test]
#[allow(clippy::too_many_lines, reason = "randomized TLS fingerprint carrier/defaults/overrides matrix")]
fn native_json_supports_randomized_across_carriers_defaults_and_overrides() {
    let uuid = "11111111-2222-3333-4444-555555555555";
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {
                "outbound": {
                    "fingerprint": "randomized"
                }
            }
        },
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10808},
            "settings": {"udpRelay": false}
        }],
        "dns": {
            "resolvers": [
                {"tag": "udp", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}},
                {
                    "tag": "dot-explicit",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {
                        "serverName": "dns.example",
                        "fingerprint": "randomized",
                        "alpn": ["dot"],
                        "trust": {"systemRoots": true}
                    }
                },
                {
                    "tag": "doh-explicit",
                    "type": "https",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "tls": {
                        "serverName": "doh.example",
                        "fingerprint": "randomized",
                        "trust": {"systemRoots": true}
                    }
                },
                {
                    "tag": "dot-no-inherit",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": 853},
                    "tls": {
                        "serverName": "plain-dns.example",
                        "trust": {"systemRoots": true}
                    }
                }
            ],
            "final": "udp"
        },
        "ruleSets": [
            {
                "tag": "remote-explicit",
                "type": "remote",
                "settings": {
                    "url": "https://127.0.0.1:8443/rules.json",
                    "format": "weneedJson",
                    "tls": {
                        "fingerprint": "randomized",
                        "disablePqKeyExchange": true,
                        "keyExchangeGroups": ["X25519", "P256"],
                        "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
                        "trust": {"systemRoots": true}
                    }
                }
            },
            {
                "tag": "remote-no-inherit",
                "type": "remote",
                "settings": {
                    "url": "https://127.0.0.1:8443/other.json",
                    "format": "weneedJson",
                    "tls": {"trust": {"systemRoots": true}}
                }
            }
        ],
        "outbound": [
            {
                "tag": "vless-raw-tls-inherited",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "raw.example",
                        "minVersion": "1.2",
                        "sessionTickets": true,
                        "keyExchangeGroups": ["P256", "X25519"],
                        "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-ws-tls-explicit",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "ws", "settings": {"path": "/ws"}},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "ws.example",
                        "fingerprint": "randomized",
                        "minVersion": "1.3",
                        "sessionTickets": false,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-httpupgrade-tls",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "httpupgrade", "settings": {"path": "/up"}},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "up.example",
                        "fingerprint": "randomized",
                        "minVersion": "1.3",
                        "sessionTickets": false,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-grpc-tls",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "grpc", "settings": {"serviceName": "Tun"}},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "grpc.example",
                        "fingerprint": "randomized",
                        "minVersion": "1.3",
                        "sessionTickets": false,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-xhttp-h2-dl",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": "h2",
                        "path": "/x",
                        "download": {
                            "security": {
                                "type": "tls",
                                "settings": {
                                    "serverName": "dl.example",
                                    "trust": {"systemRoots": true}
                                }
                            }
                        }
                    }
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "xhttp.example",
                        "fingerprint": "randomized",
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "vless-reality-inherited",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "www.microsoft.com",
                        "publicKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "disablePqKeyExchange": true
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "anytls-inherited",
                "protocol": "anytls",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "anytls.example",
                        "ech": {"enabled": false},
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"password": "pw"}
            },
            {
                "tag": "ech-skips-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "ech.example",
                        "ech": {"enabled": true},
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "tuic-skips-default",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "tuic.example", "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid, "password": "pw"}
            },
            {
                "tag": "hy2-skips-default",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "hy2.example", "trust": {"systemRoots": true}}
                },
                "settings": {"password": "pw"}
            },
            {
                "tag": "vless-quic-skips-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "quic"},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "quic.example", "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid}
            }
        ],
        "route": {"final": "vless-raw-tls-inherited"}
    });

    let plan = parse_native_config_json(&cfg.to_string()).expect("valid native config");

    // 1) DNS resolvers keep explicit randomized and ignore general.defaults.outbound.fingerprint
    let dns = plan.dns().unwrap().native().unwrap();
    let NativeDnsResolverKind::Tls { tls: dot, .. } = dns.resolver(1) else {
        panic!("expected DoT")
    };
    assert_eq!(dot.fingerprint(), Some(BrowserFingerprint::Randomized));
    let NativeDnsResolverKind::Https(doh) = dns.resolver(2) else {
        panic!("expected DoH")
    };
    assert_eq!(doh.tls.fingerprint(), Some(BrowserFingerprint::Randomized));
    let NativeDnsResolverKind::Tls {
        tls: dot_plain, ..
    } = dns.resolver(3)
    else {
        panic!("expected DoT")
    };
    assert_eq!(dot_plain.fingerprint(), None);

    // 2) Remote ruleSets keep explicit randomized + overrides and ignore defaults.outbound
    let groups = &plan.rule_sets().unwrap().remote_groups;
    let rs0 = groups[0].tls.as_ref().unwrap();
    assert_eq!(rs0.fingerprint, Some(BrowserFingerprint::Randomized));
    assert!(rs0.disable_pq_key_exchange);
    assert_eq!(
        rs0.key_exchange_groups.as_deref(),
        Some(&[TlsKeyExchangeGroup::X25519, TlsKeyExchangeGroup::P256][..])
    );
    assert_eq!(
        rs0.tls12_cipher_suites.as_deref(),
        Some(&[Tls12CipherSuite::TlsEcdheEcdsaWithAes128GcmSha256][..])
    );
    assert_eq!(groups[1].tls.as_ref().unwrap().fingerprint, None);

    // 3) Outbounds inherit randomized and preserve carrier ALPN / versions / tickets / overrides
    let StreamSecurityPlan::Tls(raw_tls) = plan.outbounds()[0].stream().unwrap().security() else {
        panic!()
    };
    let raw_client = raw_tls.raw_client().unwrap();
    assert_eq!(raw_client.fingerprint(), Some(BrowserFingerprint::Randomized));
    assert_eq!(raw_client.options().versions, TlsVersions::Tls12And13);
    assert!(raw_client.options().session_tickets);
    assert_eq!(
        raw_client.key_exchange_groups(),
        Some(&[TlsKeyExchangeGroup::P256, TlsKeyExchangeGroup::X25519][..])
    );
    assert_eq!(
        raw_client.tls12_cipher_suites(),
        Some(&[Tls12CipherSuite::TlsEcdheRsaWithAes128GcmSha256][..])
    );

    for (idx, expected_alpn) in [
        (1, vec!["http/1.1"]),
        (2, vec!["http/1.1"]),
        (3, vec!["h2", "http/1.1"]),
    ] {
        let StreamSecurityPlan::Tls(tls) = plan.outbounds()[idx].stream().unwrap().security() else {
            panic!()
        };
        assert_eq!(tls.fingerprint(), Some(BrowserFingerprint::Randomized));
        let alpn: Vec<&str> = tls
            .raw_client()
            .unwrap()
            .alpn()
            .iter()
            .map(AsRef::as_ref)
            .collect();
        assert_eq!(alpn, expected_alpn);
    }

    let xhttp_stream = plan.outbounds()[4].stream().unwrap();
    let StreamSecurityPlan::Tls(dl_tls) = &xhttp_stream.xhttp_download().unwrap().security else {
        panic!()
    };
    assert_eq!(dl_tls.fingerprint(), Some(BrowserFingerprint::Randomized));

    let StreamSecurityPlan::Reality(RealityPlan::Client(reality)) =
        plan.outbounds()[5].stream().unwrap().security()
    else {
        panic!()
    };
    assert_eq!(reality.fingerprint(), Some(BrowserFingerprint::Randomized));
    assert!(reality.disable_pq_key_exchange());

    let StreamSecurityPlan::Tls(anytls_tls) = plan.outbounds()[6].stream().unwrap().security()
    else {
        panic!()
    };
    assert_eq!(
        anytls_tls.fingerprint(),
        Some(BrowserFingerprint::Randomized)
    );

    // 4) Stream TLS + ECH inherits randomized default; QUIC/TUIC/Hy2 still auto-skip defaults.outbound.fingerprint
    let StreamSecurityPlan::Tls(ech_tls) = plan.outbounds()[7].stream().unwrap().security() else {
        panic!()
    };
    assert_eq!(
        ech_tls.fingerprint(),
        Some(BrowserFingerprint::Randomized),
        "outbound[7] (TCP TLS + ECH) must inherit randomized default"
    );
    let StreamSecurityPlan::Tls(quic_tls) = plan.outbounds()[10].stream().unwrap().security() else {
        panic!()
    };
    assert_eq!(quic_tls.fingerprint(), None, "outbound[10] (QUIC) must skip default");
    let OutboundProtocolPlan::Tuic(tuic) = plan.outbounds()[8].protocol() else {
        panic!("expected tuic")
    };
    assert_eq!(tuic.tls().fingerprint, None, "tuic must skip default");
    let OutboundProtocolPlan::Hysteria2(hy2) = plan.outbounds()[9].protocol() else {
        panic!("expected hysteria2")
    };
    assert_eq!(hy2.tls().fingerprint, None, "hy2 must skip default");
}

#[test]
#[allow(clippy::too_many_lines, reason = "randomized TLS fingerprint rejection and warning matrix")]
fn native_json_rejects_randomized_compat_aliases_and_quic_ech_conflicts_and_warns() {
    let uuid = "11111111-2222-3333-4444-555555555555";
    let inbound = json!([{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 10808}, "settings": {"udpRelay": false}}]);
    for alias in ["hellorandomized", "hellorandomized_auto", "random"] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "a.test", "fingerprint": alias, "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&bad.to_string()).unwrap_err();
        assert!(err.path().contains("fingerprint"), "{alias}: {err}");
    }

    // QUIC / TUIC / Hy2 / DoQ explicit randomized must fail-closed
    for bad in [
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"outbound":[{"tag":"p","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"quic"},"security":{"type":"tls","settings":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}},"settings":{"uuid":uuid}}],"route":{"final":"p"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"outbound":[{"tag":"p","protocol":"tuic","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}},"settings":{"uuid":uuid,"password":"pw"}}],"route":{"final":"p"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"outbound":[{"tag":"p","protocol":"hysteria2","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}},"settings":{"password":"pw"}}],"route":{"final":"p"}}),
        json!({"general":{"schema":{"major":1,"minor":0}},"inbound":inbound,"dns":{"resolvers":[{"tag":"q","type":"quic","server":{"address":"127.0.0.1","port":853},"tls":{"serverName":"a.test","fingerprint":"randomized","trust":{"systemRoots":true}}}],"final":"q"},"outbound":[{"tag":"d","protocol":"direct"}],"route":{"final":"d"}}),
    ] {
        let err = parse_native_config_json(&bad.to_string()).unwrap_err();
        assert!(err.path().contains("fingerprint"), "{err}");
    }

    #[cfg(feature = "transport-xhttp-h3")]
    {
        let bad_h3 = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "xhttp", "settings": {"httpVersion": "h3", "path": "/x"}},
                "security": {"type": "tls", "settings": {"serverName": "a.test", "fingerprint": "randomized", "trust": {"systemRoots": true}}},
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&bad_h3.to_string()).unwrap_err();
        assert!(err.path().contains("fingerprint"), "{err}");
    }

    // Explicit randomized + ECH is accepted, whereas explicit safari + ECH stays fail-closed
    let ok_ech = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inbound,
        "dns": {"resolvers": [{"tag": "u", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}}], "final": "u"},
        "outbound": [{
            "tag": "p",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"serverName": "a.test", "fingerprint": "randomized", "ech": {"enabled": true}, "trust": {"systemRoots": true}}},
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "p"}
    });
    let ok_ech_plan = parse_native_config_json(&ok_ech.to_string()).expect("randomized + ECH allowed");
    let StreamSecurityPlan::Tls(ok_ech_tls) = ok_ech_plan.outbounds()[0].stream().unwrap().security() else {
        panic!()
    };
    assert_eq!(ok_ech_tls.fingerprint(), Some(BrowserFingerprint::Randomized));
    assert!(ok_ech_tls.raw_client().unwrap().ech().is_some());

    let bad_safari_ech = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inbound,
        "dns": {"resolvers": [{"tag": "u", "type": "udp", "server": {"address": "127.0.0.1", "port": 53}}], "final": "u"},
        "outbound": [{
            "tag": "p",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"serverName": "a.test", "fingerprint": "safari", "ech": {"enabled": true}, "trust": {"systemRoots": true}}},
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "p"}
    });
    assert!(parse_native_config_json(&bad_safari_ech.to_string()).is_err());

    // Invalid randomized fingerprint override combinations and non-modern suites/groups rejected
    for (field_hint, bad_override) in [
        ("disablePqKeyExchange", json!({"serverName":"a.test","fingerprint":"randomized","disablePqKeyExchange":true,"keyExchangeGroups":["X25519MLKEM768"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","fingerprint":"randomized","maxVersion":"1.2","keyExchangeGroups":["X25519MLKEM768"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","fingerprint":"randomized","minVersion":"1.2","keyExchangeGroups":["X25519MLKEM768"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","fingerprint":"randomized","keyExchangeGroups":[],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_RSA_WITH_RC4_128_SHA"],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_RSA_WITH_AES_128_GCM_SHA256"],"trust":{"systemRoots":true}})),
        ("cipherSuites", json!({"serverName":"a.test","fingerprint":"randomized","cipherSuites":["TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"],"trust":{"systemRoots":true}})),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": bad_override},
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&doc.to_string()).unwrap_err();
        assert!(err.path().contains(field_hint), "{field_hint}: {err}");
    }

    // Inherited general.defaults.outbound.fingerprint="randomized" must still reject legacy/CBC cipherSuites and unsupported groups
    for (field_hint, bad_inherited) in [
        ("cipherSuites", json!({"serverName":"a.test","cipherSuites":["TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"],"trust":{"systemRoots":true}})),
        ("keyExchangeGroups", json!({"serverName":"a.test","keyExchangeGroups":["FFDHE2048"],"trust":{"systemRoots":true}})),
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}, "defaults": {"outbound": {"fingerprint": "randomized"}}},
            "inbound": inbound,
            "outbound": [{
                "tag": "p",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": bad_inherited},
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "p"}
        });
        let err = parse_native_config_json(&doc.to_string()).unwrap_err();
        assert!(err.path().contains(field_hint), "{field_hint}: {err}");
    }

    // Frozen chrome + keyExchangeGroups emits warning; minVersion="1.3" + cipherSuites emits warning
    let warned = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inbound,
        "outbound": [{
            "tag": "p",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "a.test",
                    "fingerprint": "randomized",
                    "minVersion": "1.3",
                    "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
                    "trust": {"systemRoots": true}
                }
            },
            "settings": {"uuid": uuid}
        }, {
            "tag": "frozen",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "b.test",
                    "fingerprint": "chrome",
                    "minVersion": "1.3",
                    "sessionTickets": false,
                    "keyExchangeGroups": ["X25519"],
                    "trust": {"systemRoots": true}
                }
            },
            "settings": {"uuid": uuid}
        }],
        "route": {"final": "p"}
    });
    let warned_plan = parse_native_config_json(&warned.to_string()).unwrap();
    assert!(
        warned_plan
            .warnings()
            .iter()
            .any(|w| w.to_string().contains(".cipherSuites:"))
    );
    assert!(
        warned_plan
            .warnings()
            .iter()
            .any(|w| w.to_string().contains(".fingerprint:"))
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies exact 13 native fingerprint values, 9 keyExchangeGroups, server keyExchangePreference, and REALITY requirePqKeyExchange"
)]
fn native_json_exact_thirteen_fingerprints_nine_groups_preference_and_reality_pq() {
    let uuid = "11111111-2222-3333-4444-555555555555";
    let priv_key = "oN2g2u4V6B8d0F2h4J6l8N0p2R4t6V8x0Z2b4D6f8H0";
    let pub_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let cert_pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let key_pem = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let socks_in = json!([{
        "tag": "socks-in",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": 10808},
        "settings": {"udpRelay": false}
    }]);

    // 1. All 13 exact native JSON fingerprint values parse cleanly on both TLS and REALITY.
    let exact_13 = [
        ("rustls", None),
        ("helloRustls_0_23_46", None),
        ("chrome", Some(BrowserFingerprint::Chrome133)),
        ("helloChrome_133", Some(BrowserFingerprint::Chrome133)),
        ("firefox", Some(BrowserFingerprint::Firefox148)),
        ("helloFirefox_148", Some(BrowserFingerprint::Firefox148)),
        ("safari", Some(BrowserFingerprint::Safari26_3)),
        ("helloSafari_26_3", Some(BrowserFingerprint::Safari26_3)),
        ("golang", Some(BrowserFingerprint::Golang1_26_8)),
        ("helloGolang_1_26_8", Some(BrowserFingerprint::Golang1_26_8)),
        ("randomized", Some(BrowserFingerprint::Randomized)),
        ("randomizedHardened", Some(BrowserFingerprint::Randomized)),
        (
            "randomizedStrongShare",
            Some(BrowserFingerprint::RandomizedStrongShare),
        ),
    ];
    for (token, expected) in exact_13 {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [
                {
                    "tag": "tls-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "security": {
                        "type": "tls",
                        "settings": {"serverName": "fp.example", "fingerprint": token, "trust": {"systemRoots": true}}
                    },
                    "settings": {"uuid": uuid}
                },
                {
                    "tag": "reality-out",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 443},
                    "security": {
                        "type": "reality",
                        "settings": {"serverName": "www.microsoft.com", "publicKey": pub_key, "fingerprint": token}
                    },
                    "settings": {"uuid": uuid}
                }
            ],
            "route": {"final": "tls-out"}
        });
        let plan = parse_native_config_json(&doc.to_string())
            .unwrap_or_else(|e| panic!("expected fingerprint {token:?} to succeed: {e}"));
        let StreamSecurityPlan::Tls(tls) = plan.outbounds()[0].stream().unwrap().security() else {
            panic!("expected TLS");
        };
        assert_eq!(tls.fingerprint(), expected, "TLS token {token}");
        let StreamSecurityPlan::Reality(RealityPlan::Client(cli)) =
            plan.outbounds()[1].stream().unwrap().security()
        else {
            panic!("expected REALITY client");
        };
        assert_eq!(cli.fingerprint(), expected, "REALITY token {token}");
    }

    // Reject empty strings, mixed case, and legacy aliases.
    for rejected in [
        "",
        "Chrome",
        "HelloChrome_133",
        "HelloGolang_1_26_8",
        "helloChrome_auto",
        "hellochrome",
        "hellorandomized",
        "hellorandomized_auto",
        "edge",
        "ios",
        "360",
        "qq",
    ] {
        let doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [{
                "tag": "bad-fp",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "fp.example", "fingerprint": rejected, "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "bad-fp"}
        });
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "fingerprint {rejected:?} must be rejected"
        );
    }

    // 2. All 9 keyExchangeGroups accepted on both client and server (including MLKEM1024/MLKEM768),
    //    and randomizedStrongShare permits all 9 groups + ECH + disablePqKeyExchange on ordinary TLS.
    let all_9_tokens = [
        "SecP384r1MLKEM1024",
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "MLKEM1024",
        "MLKEM768",
        "P521",
        "P384",
        "X25519",
        "P256",
    ];
    let nine_group_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-srv",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 1443},
            "security": {
                "type": "tls",
                "settings": {
                    "keyExchangeGroups": all_9_tokens,
                    "keyExchangePreference": "preferStrongerTier",
                    "certificates": [{"cert": cert_pem, "key": key_pem}]
                }
            },
            "settings": {"users": [{"uuid": uuid}]}
        }],
        "outbound": [
            {
                "tag": "tls-9",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "nine.example",
                        "fingerprint": "randomizedStrongShare",
                        "keyExchangeGroups": all_9_tokens,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            },
            {
                "tag": "tls-strong-nopq",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "nopq.example",
                        "fingerprint": "randomizedStrongShare",
                        "disablePqKeyExchange": true,
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            }
        ],
        "route": {"final": "tls-9"}
    });
    let nine_plan = parse_native_config_json(&nine_group_doc.to_string()).expect("9-group config");
    let StreamSecurityPlan::Tls(srv_tls) = nine_plan.inbounds()[0].stream().unwrap().security() else {
        panic!("expected server TLS");
    };
    let srv_raw = srv_tls.raw_server().unwrap();
    assert_eq!(srv_raw.key_exchange_groups().unwrap().len(), 9);
    assert_eq!(
        srv_raw.key_exchange_groups().unwrap()[3],
        TlsKeyExchangeGroup::Mlkem1024
    );
    assert_eq!(
        srv_raw.key_exchange_groups().unwrap()[4],
        TlsKeyExchangeGroup::Mlkem768
    );
    assert!(TlsKeyExchangeGroup::Mlkem1024.is_pq());
    assert!(TlsKeyExchangeGroup::Mlkem768.is_pq());
    assert_eq!(
        srv_raw.key_exchange_preference(),
        TlsKeyExchangePreference::PreferStrongerTier
    );

    // 3. Server keyExchangePreference warnings (maxVersion 1.2 + single-tier preferStrongerTier).
    let warning_doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tls12-warn",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1444},
                "security": {
                    "type": "tls",
                    "settings": {
                        "minVersion": "1.2",
                        "maxVersion": "1.2",
                        "keyExchangePreference": "serverOrder",
                        "certificates": [{"cert": cert_pem, "key": key_pem}]
                    }
                },
                "settings": {"users": [{"uuid": uuid}]}
            },
            {
                "tag": "single-tier-warn",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1445},
                "security": {
                    "type": "tls",
                    "settings": {
                        "keyExchangeGroups": ["P521", "P384"],
                        "keyExchangePreference": "preferStrongerTier",
                        "certificates": [{"cert": cert_pem, "key": key_pem}]
                    }
                },
                "settings": {"users": [{"uuid": uuid}]}
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let warned = parse_native_config_json(&warning_doc.to_string()).expect("warning config");
    assert!(
        warned.warnings().iter().any(|w| {
            let text = w.to_string();
            text.contains("inbound[0]") && text.contains("keyExchangePreference")
        }),
        "expected maxVersion 1.2 keyExchangePreference warning, got {:?}",
        warned.warnings()
    );
    assert!(
        warned.warnings().iter().any(|w| {
            let text = w.to_string();
            text.contains("inbound[1]") && text.contains("keyExchangePreference")
        }),
        "expected single-tier preferStrongerTier warning, got {:?}",
        warned.warnings()
    );

    // 4. REALITY inbound requirePqKeyExchange + Vision high-severity warning, and fail-closed rejections.
    let reality_pq_vision = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "reality-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 1446},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": "www.microsoft.com:443",
                    "serverNames": ["www.microsoft.com"],
                    "privateKey": priv_key,
                    "shortIds": [""],
                    "requirePqKeyExchange": true
                }
            },
            "settings": {"users": [{"uuid": uuid, "flow": "vision"}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let reality_plan =
        parse_native_config_json(&reality_pq_vision.to_string()).expect("REALITY PQ inbound");
    let StreamSecurityPlan::Reality(RealityPlan::Server(srv_reality)) =
        reality_plan.inbounds()[0].stream().unwrap().security()
    else {
        panic!("expected REALITY server");
    };
    assert!(srv_reality.require_pq_key_exchange());
    assert!(
        reality_plan.warnings().iter().any(|w| {
            let text = w.to_string();
            text.contains("requirePqKeyExchange") && text.contains("high severity")
        }),
        "expected high-severity Vision bypass warning for REALITY requirePqKeyExchange, got {:?}",
        reality_plan.warnings()
    );

    // Fail-closed rejections:
    // (a) outbound REALITY requirePqKeyExchange
    // (b) inbound REALITY keyExchangePreference
    // (c) outbound REALITY randomizedStrongShare + disablePqKeyExchange: true
    // (d) outbound TLS randomizedStrongShare + weak-only keyExchangeGroups ["X25519", "P256"]
    // (e) outbound QUIC (TUIC) randomizedStrongShare
    // (f) pure ML-KEM + disablePqKeyExchange: true
    let fail_cases = [
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [{
                "tag": "bad",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "reality",
                    "settings": {"serverName": "www.microsoft.com", "publicKey": pub_key, "requirePqKeyExchange": true}
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "bad"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "bad-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 1447},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": "www.microsoft.com:443",
                        "serverNames": ["www.microsoft.com"],
                        "privateKey": priv_key,
                        "shortIds": [""],
                        "keyExchangePreference": "serverOrder"
                    }
                },
                "settings": {"users": [{"uuid": uuid}]}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [{
                "tag": "bad",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "www.microsoft.com",
                        "publicKey": pub_key,
                        "fingerprint": "randomizedStrongShare",
                        "disablePqKeyExchange": true
                    }
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "bad"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [{
                "tag": "bad",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "weak.example",
                        "fingerprint": "randomizedStrongShare",
                        "keyExchangeGroups": ["X25519", "P256"],
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "bad"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [{
                "tag": "bad",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "tuic.example", "fingerprint": "randomizedStrongShare", "trust": {"systemRoots": true}}
                },
                "settings": {"uuid": uuid, "password": "pw"}
            }],
            "route": {"final": "bad"}
        }),
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": socks_in,
            "outbound": [{
                "tag": "bad",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "mlkem.example",
                        "disablePqKeyExchange": true,
                        "keyExchangeGroups": ["MLKEM768"],
                        "trust": {"systemRoots": true}
                    }
                },
                "settings": {"uuid": uuid}
            }],
            "route": {"final": "bad"}
        }),
    ];
    for (idx, doc) in fail_cases.iter().enumerate() {
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "fail_cases[{idx}] must fail closed"
        );
    }
}
