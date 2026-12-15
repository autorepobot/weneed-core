// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use serde_json::json;

use crate::{
    BrowserFingerprint, InboundProtocolPlan, NativeDnsInboundTransport, NativeDnsResolverKind,
    RawTlsServerPlan, ServerEchSource, StreamSecurityPlan, Tls12CipherSuite, TlsKeyExchangeGroup,
    TlsVersions, decode_server_ech_keys_text, parse_native_config_json,
};

const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
const UUID: &str = "11111111-2222-3333-4444-555555555555";
const REALITY_PRIV: &str = "oN2g2u4V6B8d0F2h4J6l8N0p2R4t6V8x0Z2b4D6f8H0";
const REALITY_PUB: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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

fn temp_test_dir(prefix: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "weneed-d32a-{prefix}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn der_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(tag);
    if payload.len() < 0x80 {
        out.push(u8::try_from(payload.len()).unwrap());
    } else if payload.len() <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(payload.len()).unwrap());
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

fn build_single_ech_config(kem_id: u16, public_key: &[u8], public_name: &str) -> Vec<u8> {
    let mut contents = Vec::new();
    contents.push(7u8); // config_id
    contents.extend_from_slice(&kem_id.to_be_bytes());
    contents.extend_from_slice(&u16::try_from(public_key.len()).unwrap().to_be_bytes());
    contents.extend_from_slice(public_key);
    contents.extend_from_slice(&4u16.to_be_bytes()); // 1 cipher suite
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    contents.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    contents.push(64); // maximum_name_length
    contents.push(u8::try_from(public_name.len()).unwrap());
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions len

    let mut cfg = Vec::with_capacity(4 + contents.len());
    cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
    cfg.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_be_bytes());
    cfg.extend_from_slice(&contents);
    cfg
}

fn wrap_ech_config_list(single: &[u8]) -> Vec<u8> {
    let mut list = Vec::with_capacity(2 + single.len());
    list.extend_from_slice(&u16::try_from(single.len()).unwrap().to_be_bytes());
    list.extend_from_slice(single);
    list
}

fn build_ech_key_pairs_blob(pairs: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut raw = Vec::new();
    for (sk, cfg) in pairs {
        raw.extend_from_slice(&u16::try_from(sk.len()).unwrap().to_be_bytes());
        raw.extend_from_slice(sk);
        raw.extend_from_slice(&u16::try_from(cfg.len()).unwrap().to_be_bytes());
        raw.extend_from_slice(cfg);
    }
    raw
}

fn pem_block(label: &str, bytes: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        Base64::encode_string(bytes)
    )
}

fn build_pkcs8_x25519(scalar: &[u8; 32]) -> Vec<u8> {
    let version = der_tlv(0x02, &[0x00]);
    let alg_oid = der_tlv(0x06, &[0x2b, 0x65, 0x6e]); // 1.3.101.110
    let alg = der_tlv(0x30, &alg_oid);
    let inner_sk = der_tlv(0x04, scalar);
    let outer_sk = der_tlv(0x04, &inner_sk);
    let mut seq = Vec::new();
    seq.extend_from_slice(&version);
    seq.extend_from_slice(&alg);
    seq.extend_from_slice(&outer_sk);
    der_tlv(0x30, &seq)
}

fn build_pkcs8_p256(scalar: &[u8; 32]) -> Vec<u8> {
    let ec_ver = der_tlv(0x02, &[0x01]);
    let ec_sk = der_tlv(0x04, scalar);
    let mut ec_seq = Vec::new();
    ec_seq.extend_from_slice(&ec_ver);
    ec_seq.extend_from_slice(&ec_sk);
    let ec_priv = der_tlv(0x30, &ec_seq);

    let pkcs8_ver = der_tlv(0x02, &[0x00]);
    let ec_pub_oid = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    let p256_oid = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
    let mut alg_body = Vec::new();
    alg_body.extend_from_slice(&ec_pub_oid);
    alg_body.extend_from_slice(&p256_oid);
    let alg = der_tlv(0x30, &alg_body);
    let pk_oct = der_tlv(0x04, &ec_priv);

    let mut top = Vec::new();
    top.extend_from_slice(&pkcs8_ver);
    top.extend_from_slice(&alg);
    top.extend_from_slice(&pk_oct);
    der_tlv(0x30, &top)
}

#[test]
fn decodes_all_three_server_ech_formats_and_redacts_secrets() {
    let sk_x25519 = [0x42u8; 32];
    let pk_x25519 = [0x99u8; 32];
    let cfg_x = build_single_ech_config(0x0020, &pk_x25519, "outer-x.example");
    let raw_pairs = build_ech_key_pairs_blob(&[(&sk_x25519, &cfg_x)]);

    // Format 1: ECH KEYS PEM (+ companion ECH CONFIGS block ignored properly).
    let f1 = format!(
        "{}{}",
        pem_block("ECH CONFIGS", &wrap_ech_config_list(&cfg_x)),
        pem_block("ECH KEYS", &raw_pairs)
    );
    let (e1, r1) = decode_server_ech_keys_text(&f1).unwrap();
    assert_eq!(e1.len(), 1);
    assert_eq!(e1[0].kem_id(), 0x0020);
    assert_eq!(e1[0].public_name(), "outer-x.example");
    assert_eq!(e1[0].private_key(), &sk_x25519);
    assert_eq!(r1, wrap_ech_config_list(&cfg_x));
    let dbg = format!("{:?}", e1[0]);
    assert!(dbg.contains("[redacted]"), "{dbg}");
    assert!(!dbg.contains("66, 66"), "{dbg}");

    // Format 2: RFC 9934 PRIVATE KEY + ECHCONFIG PEM for both X25519 and P-256.
    let sk_p256 = [0x55u8; 32];
    let mut pk_p256 = vec![0x04u8];
    pk_p256.extend_from_slice(&[0x77u8; 64]);
    let cfg_p = build_single_ech_config(0x0010, &pk_p256, "outer-p256.example");
    let f2 = format!(
        "{}{}{}{}",
        pem_block("PRIVATE KEY", &build_pkcs8_x25519(&sk_x25519)),
        pem_block("ECHCONFIG", &cfg_x),
        pem_block("PRIVATE KEY", &build_pkcs8_p256(&sk_p256)),
        pem_block("ECHCONFIG", &wrap_ech_config_list(&cfg_p)),
    );
    let (e2, _) = decode_server_ech_keys_text(&f2).unwrap();
    assert_eq!(e2.len(), 2);
    assert_eq!(e2[0].private_key(), &sk_x25519);
    assert_eq!(e2[1].kem_id(), 0x0010);
    assert_eq!(e2[1].private_key(), &sk_p256);

    // Format 3: Xray Base64 & Base64URL binary.
    let (e3, _) = decode_server_ech_keys_text(&Base64::encode_string(&raw_pairs)).unwrap();
    assert_eq!(e3[0].private_key(), &sk_x25519);
    let (e3u, _) = decode_server_ech_keys_text(&Base64UrlUnpadded::encode_string(&raw_pairs)).unwrap();
    assert_eq!(e3u[0].private_key(), &sk_x25519);
}

#[test]
#[allow(clippy::too_many_lines, reason = "D32a server ECH config validation and file-reload test matrix")]
fn server_ech_config_validation_and_file_reload_modes() {
    let dir = temp_test_dir("srv-ech");
    let sk = [0x31u8; 32];
    let cfg = build_single_ech_config(0x0020, &[0x88u8; 32], "pub.example");
    let ech_pem = pem_block("ECH KEYS", &build_ech_key_pairs_blob(&[(&sk, &cfg)]));
    let ech_file = dir.join("server.ech.pem");
    std::fs::write(&ech_file, &ech_pem).unwrap();

    let lines: Vec<String> = ech_pem.lines().map(ToOwned::to_owned).collect();
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-file-ech",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15001},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}],
                        "ech": {"enabled": true, "keyFile": ech_file.to_string_lossy()}
                    }
                },
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "vless-inline-array-ech",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15002},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}],
                        "ech": {"enabled": true, "key": lines}
                    }
                },
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "vless-disabled-ech-warn",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15003},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}],
                        "ech": {"enabled": false, "key": Base64::encode_string(&build_ech_key_pairs_blob(&[(&sk, &cfg)]))}
                    }
                },
                "settings": {"users": [{"uuid": UUID}]}
            }
        ],
        "outbound": min_direct(),
        "route": {"final": "d"}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();
    let StreamSecurityPlan::Tls(t0) = plan.inbounds()[0].stream().unwrap().security() else {
        panic!();
    };
    assert!(matches!(
        t0.raw_server().unwrap().ech().unwrap().source,
        ServerEchSource::File { auto_reload: true, .. }
    ));
    let StreamSecurityPlan::Tls(t1) = plan.inbounds()[1].stream().unwrap().security() else {
        panic!();
    };
    assert!(matches!(
        t1.raw_server().unwrap().ech().unwrap().source,
        ServerEchSource::Inline { .. }
    ));
    let StreamSecurityPlan::Tls(t2) = plan.inbounds()[2].stream().unwrap().security() else {
        panic!();
    };
    assert!(t2.raw_server().unwrap().ech().is_none());
    assert!(plan.warnings().iter().any(|w| w.message.contains("ech.enabled is false")));

    // Rejections: mutual exclusion, missing key/keyFile, maxVersion 1.2, inline autoReload: true.
    let key_b64 = Base64::encode_string(&build_ech_key_pairs_blob(&[(&sk, &cfg)]));
    for bad_ech in [
        json!({"enabled": true}),
        json!({"enabled": true, "key": key_b64, "keyFile": ech_file.to_string_lossy()}),
        json!({"enabled": true, "key": key_b64, "autoReload": true}),
    ] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "v",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15004},
                "security": {"type": "tls", "settings": {"certificates": [{"cert": CERT_PEM, "key": KEY_PEM}], "ech": bad_ech}},
                "settings": {"users": [{"uuid": UUID}]}
            }],
            "outbound": min_direct(),
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&bad.to_string()).is_err(), "{bad_ech}");
    }

    let max_12 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "v",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 15004},
            "security": {"type": "tls", "settings": {"maxVersion": "1.2", "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}], "ech": {"enabled": true, "key": key_b64}}},
            "settings": {"users": [{"uuid": UUID}]}
        }],
        "outbound": min_direct(),
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&max_12.to_string()).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines, reason = "D32a server TLS rejectUnknownSni, crypto overrides, and PQ Vision matrix")]
fn server_tls_reject_sni_crypto_overrides_and_pq_vision_warning() {
    let tls_settings = || {
        json!({
            "rejectUnknownSni": true,
            "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
            "keyExchangeGroups": ["X25519", "P256"],
            "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
        })
    };
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15101},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "vmess-in",
                "protocol": "vmess",
                "listen": {"address": "127.0.0.1", "port": 15102},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "trojan-in",
                "protocol": "trojan",
                "listen": {"address": "127.0.0.1", "port": 15103},
                "security": {"type": "tls", "settings": {
                    "keyExchangeGroups": ["X25519MLKEM768"],
                    "cipherSuites": ["TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
                    "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
                }},
                "settings": {"flow": "vision", "users": [{"password": "pw1"}]}
            },
            {
                "tag": "dot-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": 15104},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"mode": "dot"}
            },
            {
                "tag": "doq-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": 15105},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"mode": "doq"}
            },
            {
                "tag": "hy2-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 15106},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"users": [{"name": "u1", "password": "pw2"}]}
            },
            {
                "tag": "tuic-in",
                "protocol": "tuic",
                "listen": {"address": "127.0.0.1", "port": 15107},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"users": [{"uuid": UUID, "password": "pw3"}]}
            },
            {
                "tag": "realm-in",
                "protocol": "hysteriaRealm",
                "listen": {"address": "127.0.0.1", "port": 15108},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"users": [{"name": "r1", "token": "tok1"}]}
            },
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 15109},
                "security": {"type": "tls", "settings": tls_settings()},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "vless-pq-vision",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15110},
                "security": {"type": "tls", "settings": {
                    "keyExchangeGroups": ["X25519MLKEM768"],
                    "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
                }},
                "settings": {"users": [{"uuid": UUID, "flow": "vision"}]}
            }
        ],
        "outbound": min_direct(),
        "route": {"final": "d"}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();

    let assert_srv = |srv: &RawTlsServerPlan| {
        assert!(srv.reject_unknown_sni());
        assert_eq!(
            srv.key_exchange_groups(),
            Some(&[TlsKeyExchangeGroup::X25519, TlsKeyExchangeGroup::P256][..])
        );
        assert_eq!(
            srv.tls12_cipher_suites(),
            Some(&[Tls12CipherSuite::TlsEcdheRsaWithAes128GcmSha256][..])
        );
    };

    let StreamSecurityPlan::Tls(vless_t) = plan.inbounds()[0].stream().unwrap().security() else { panic!(); };
    assert_srv(vless_t.raw_server().unwrap());
    let StreamSecurityPlan::Tls(vmess_tls) = plan.inbounds()[1].stream().unwrap().security() else { panic!(); };
    assert_srv(vmess_tls.raw_server().unwrap());
    let StreamSecurityPlan::Tls(trojan_t) = plan.inbounds()[2].stream().unwrap().security() else { panic!(); };
    // Pure PQ auto-promoted omitted minVersion to TLS 1.3 and emitted cipherSuites TLS1.2-only warning.
    assert_eq!(trojan_t.raw_server().unwrap().options().versions, TlsVersions::Tls13);
    let InboundProtocolPlan::Hysteria2(hy2) = plan.inbounds()[3].protocol() else { panic!(); };
    assert_srv(hy2.tls());
    let InboundProtocolPlan::Tuic(tuic) = plan.inbounds()[4].protocol() else { panic!(); };
    assert_srv(tuic.tls());
    let InboundProtocolPlan::HysteriaRealm(realm) = plan.inbounds()[5].protocol() else { panic!(); };
    assert_srv(realm.tls().unwrap());
    let StreamSecurityPlan::Tls(socks_t) = plan.inbounds()[6].stream().unwrap().security() else { panic!(); };
    assert_srv(socks_t.raw_server().unwrap());

    match plan.dns_inbounds()[0].transport() {
        NativeDnsInboundTransport::Dot(dot_t) => assert_srv(dot_t),
        _ => panic!(),
    }
    match plan.dns_inbounds()[1].transport() {
        NativeDnsInboundTransport::Doq(doq_t) => assert_srv(doq_t),
        _ => panic!(),
    }

    // Both trojan-in and vless-pq-vision emit the high-severity PQ Vision warning.
    let pq_warnings = plan
        .warnings()
        .iter()
        .filter(|w| w.message.contains("bypass outer PQ encryption"))
        .count();
    assert_eq!(pq_warnings, 2, "warnings: {:?}", plan.warnings());

    // Server must reject disablePqKeyExchange and minVersion "1.2" + pure-PQ.
    for bad_settings in [
        json!({"disablePqKeyExchange": true, "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}),
        json!({"minVersion": "1.2", "keyExchangeGroups": ["X25519MLKEM768"], "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]}),
    ] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "v",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15199},
                "security": {"type": "tls", "settings": bad_settings},
                "settings": {"users": [{"uuid": UUID}]}
            }],
            "outbound": min_direct(),
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&bad.to_string()).is_err());
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies outbound default fingerprint inheritance across QUIC, ECH, and DNS resolvers in one config matrix"
)]
fn fingerprint_rustls_and_defaults_skip_quic_and_ech() {
    let dir = temp_test_dir("fp");
    let ech_list = wrap_ech_config_list(&build_single_ech_config(0x0020, &[0x11u8; 32], "ech.example"));
    let doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"fingerprint": "chrome"}}
        },
        "dns": {
            "resolvers": [
                {
                    "tag": "doq-rustls",
                    "type": "quic",
                    "server": {"address": "9.9.9.9", "port": 853},
                    "tls": {"serverName": "dns.quad9.net", "fingerprint": "rustls", "trust": {"systemRoots": true}}
                },
                {
                    "tag": "doh3-rustls",
                    "type": "h3",
                    "server": {"address": "1.1.1.1", "port": 443},
                    "tls": {"serverName": "cloudflare-dns.com", "fingerprint": "rustls", "trust": {"systemRoots": true}}
                }
            ],
            "final": "doq-rustls"
        },
        "inbound": min_inbound(),
        "outbound": [
            {
                "tag": "tcp-inherit",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"serverName": "a.test", "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "quic-skip-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "q.test", "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "ech-skip-default",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {
                    "serverName": "e.test",
                    "ech": {"enabled": true, "config": Base64::encode_string(&ech_list)},
                    "trust": {"systemRoots": true}
                }},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "reality-inherit",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "reality", "settings": {"serverName": "example.com", "publicKey": REALITY_PUB}},
                "settings": {"uuid": UUID}
            }
        ],
        "route": {"final": "tcp-inherit"}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();

    for idx in [0usize, 1] {
        match plan.dns().unwrap().native().unwrap().resolver(idx) {
            NativeDnsResolverKind::Quic { tls, .. } => {
                assert_eq!(tls.fingerprint(), None);
            }
            NativeDnsResolverKind::Http3(r) => {
                assert_eq!(r.tls.fingerprint(), None);
            }
            _ => panic!(),
        }
    }
    let StreamSecurityPlan::Tls(tcp_t) = plan.outbounds()[0].stream().unwrap().security() else { panic!(); };
    assert_eq!(tcp_t.fingerprint(), Some(BrowserFingerprint::Chrome133));
    let StreamSecurityPlan::Tls(quic_t) = plan.outbounds()[1].stream().unwrap().security() else { panic!(); };
    // Chrome default outbound fingerprint is inherited by QUIC carriers (Chrome QUIC Parrot).
    assert_eq!(quic_t.fingerprint(), Some(BrowserFingerprint::Chrome133));
    let StreamSecurityPlan::Tls(ech_t) = plan.outbounds()[2].stream().unwrap().security() else { panic!(); };
    // Real ECH composes with chrome, so the global default is inherited with ECH too.
    assert_eq!(ech_t.fingerprint(), Some(BrowserFingerprint::Chrome133));
    assert!(ech_t.raw_client().unwrap().ech().is_some());
    let StreamSecurityPlan::Reality(crate::RealityPlan::Client(rc)) = plan.outbounds()[3].stream().unwrap().security() else { panic!(); };
    assert!(rc.fingerprint().is_some());

    // Explicit "chrome" on DoQ and DoH3 must succeed (enabling Chrome QUIC Parrot),
    // while non-Chrome fingerprints ("firefox", "safari", "golang", "randomized") must fail closed.
    let ok_chrome_dns = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {
                    "tag": "doq-chrome",
                    "type": "quic",
                    "server": {"address": "9.9.9.9", "port": 853},
                    "tls": {"serverName": "dns.quad9.net", "fingerprint": "chrome", "trust": {"systemRoots": true}}
                },
                {
                    "tag": "doh3-chrome",
                    "type": "h3",
                    "server": {"address": "1.1.1.1", "port": 443},
                    "tls": {"serverName": "cloudflare-dns.com", "fingerprint": "chrome", "trust": {"systemRoots": true}}
                }
            ],
            "final": "doq-chrome"
        },
        "inbound": min_inbound(),
        "outbound": min_direct(),
        "route": {"final": "d"}
    });
    let chrome_dns_plan = parse_native_config_json(&ok_chrome_dns.to_string()).unwrap();
    match chrome_dns_plan.dns().unwrap().native().unwrap().resolver(0) {
        NativeDnsResolverKind::Quic { tls, .. } => {
            assert_eq!(tls.fingerprint(), Some(BrowserFingerprint::Chrome133));
        }
        _ => panic!("expected DoQ resolver"),
    }
    match chrome_dns_plan.dns().unwrap().native().unwrap().resolver(1) {
        NativeDnsResolverKind::Http3(r) => {
            assert_eq!(r.tls.fingerprint(), Some(BrowserFingerprint::Chrome133));
        }
        _ => panic!("expected DoH3 resolver"),
    }

    for bad_fp in ["firefox", "safari", "golang", "randomized"] {
        let bad_doq = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {"resolvers": [{"tag": "q", "type": "quic", "server": {"address": "9.9.9.9", "port": 853}, "tls": {"fingerprint": bad_fp, "trust": {"systemRoots": true}}}], "final": "q"},
            "inbound": min_inbound(),
            "outbound": min_direct(),
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&bad_doq.to_string()).is_err(), "DoQ must reject {bad_fp}");

        let bad_doh3 = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {"resolvers": [{"tag": "h", "type": "h3", "server": {"address": "1.1.1.1", "port": 443}, "tls": {"fingerprint": bad_fp, "trust": {"systemRoots": true}}}], "final": "h"},
            "inbound": min_inbound(),
            "outbound": min_direct(),
            "route": {"final": "d"}
        });
        assert!(parse_native_config_json(&bad_doh3.to_string()).is_err(), "DoH3 must reject {bad_fp}");
    }

    // Non-Chrome global default ("firefox") must still be auto-skipped by QUIC outbounds.
    let firefox_default_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"fingerprint": "firefox"}}
        },
        "inbound": min_inbound(),
        "outbound": [
            {
                "tag": "quic-skip-firefox",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {"type": "quic"},
                "security": {"type": "tls", "settings": {"serverName": "q.test", "trust": {"systemRoots": true}}},
                "settings": {"uuid": UUID}
            }
        ],
        "route": {"final": "quic-skip-firefox"}
    });
    let firefox_plan = parse_native_config_json(&firefox_default_doc.to_string()).unwrap();
    let StreamSecurityPlan::Tls(quic_ff) = firefox_plan.outbounds()[0].stream().unwrap().security() else { panic!(); };
    assert_eq!(quic_ff.fingerprint(), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(clippy::too_many_lines, reason = "D32a kTLS and keyLogFile validation matrix across transports")]
fn ktls_and_key_log_file_matrix() {
    let dir = temp_test_dir("ktls-klog");
    let keylog = dir.join("keys.log");
    let keylog_str = keylog.to_string_lossy().to_string();
    let sock_path = dir.join("in.sock");

    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {
                    "tag": "doq-ktls",
                    "type": "quic",
                    "server": {"address": "127.0.0.1", "port": 8853},
                    "tls": {"ktls": {"tx": true}, "keyLogFile": "", "trust": {"systemRoots": true}}
                },
                {
                    "tag": "dot-ktls",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": 8854},
                    "tls": {"ktls": {"tx": true, "rx": true}, "keyLogFile": &keylog_str, "trust": {"systemRoots": true}}
                }
            ],
            "final": "dot-ktls"
        },
        "ruleSets": [{
            "tag": "rs",
            "type": "remote",
            "settings": {
                "url": "https://rules.example/list.json",
                "format": "textIp",
                "tls": {"ktls": {"tx": true}, "keyLogFile": &keylog_str}
            }
        }],
        "inbound": [
            {
                "tag": "vless-tcp-ktls",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 15201},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": "127.0.0.1:443",
                        "serverNames": ["example.com"],
                        "privateKey": REALITY_PRIV,
                        "shortIds": [""],
                        "ktls": {"tx": true, "rx": true},
                        "keyLogFile": &keylog_str
                    }
                },
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "hy2-ktls-udp",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": 15202},
                "security": {
                    "type": "tls",
                    "settings": {
                        "ktls": {"tx": true, "rx": true},
                        "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
                    }
                },
                "settings": {"users": [{"name": "u1", "password": "pw1"}]}
            }
        ],
        "outbound": [
            {
                "tag": "direct",
                "protocol": "direct"
            },
            {
                "tag": "vless-reality-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "example.com",
                        "publicKey": REALITY_PUB,
                        "ktls": {"tx": true},
                        "keyLogFile": &keylog_str
                    }
                },
                "settings": {"uuid": UUID}
            }
        ],
        "route": {
            "rules": [{"when": {"ruleSet": ["rs"]}, "action": {"type": "route", "outbound": "direct"}}],
            "final": "vless-reality-out"
        }
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();

    // KeyLogFile was opened and touched cleanly.
    assert!(keylog.exists());
    assert!(plan.warnings().iter().any(|w| w.message.contains("high severity: TLS keyLogFile")));

    // DoQ ignored ktls; DoT kept ktls; keyLogFile "" gave none.
    match plan.dns().unwrap().native().unwrap().resolver(0) {
        NativeDnsResolverKind::Quic { tls, .. } => {
            assert!(!tls.ktls().is_enabled());
            assert_eq!(tls.key_log_file(), None);
        }
        _ => panic!(),
    }
    match plan.dns().unwrap().native().unwrap().resolver(1) {
        NativeDnsResolverKind::Tls { tls, .. } => {
            assert!(tls.ktls().tx && tls.ktls().rx);
            assert_eq!(tls.key_log_file(), Some(keylog_str.as_str()));
        }
        _ => panic!(),
    }

    // RuleSet remote TLS carried ktls + keyLogFile.
    let rs = plan.rule_sets().unwrap();
    let rs_tls = rs.remote_groups[0].tls.as_ref().unwrap();
    assert!(rs_tls.ktls.tx && !rs_tls.ktls.rx && rs_tls.key_log_file.as_deref() == Some(keylog_str.as_str()));

    // Hysteria2 UDP inbound cleared ktls with warning; REALITY inbound kept ktls.
    let StreamSecurityPlan::Reality(crate::RealityPlan::Server(r_srv)) = plan.inbounds()[0].stream().unwrap().security() else { panic!(); };
    assert!(r_srv.ktls().tx && r_srv.ktls().rx);
    assert_eq!(r_srv.key_log_file(), Some(keylog_str.as_str()));
    let InboundProtocolPlan::Hysteria2(hy2) = plan.inbounds()[1].protocol() else { panic!(); };
    assert!(!hy2.tls().ktls().is_enabled());
    let _ = sock_path;

    #[cfg(unix)]
    {
        let unix_doc = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "vless-unix-ktls",
                "protocol": "vless",
                "listen": {"unixPath": sock_path.to_string_lossy()},
                "security": {
                    "type": "tls",
                    "settings": {
                        "ktls": {"tx": true},
                        "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
                    }
                },
                "settings": {"users": [{"uuid": UUID}]}
            }],
            "outbound": min_direct(),
            "route": {"final": "d"}
        });
        let unix_plan = parse_native_config_json(&unix_doc.to_string()).unwrap();
        let StreamSecurityPlan::Tls(unix_in_tls) = unix_plan.inbounds()[0].stream().unwrap().security() else { panic!(); };
        assert!(!unix_in_tls.raw_server().unwrap().ktls().is_enabled());
        assert!(unix_plan.warnings().iter().any(|w| w.message.contains("ignoring ktls")));
    }

    // Outbound REALITY kept ktls & keyLogFile.
    let StreamSecurityPlan::Reality(crate::RealityPlan::Client(r_cli)) = plan.outbounds()[1].stream().unwrap().security() else { panic!(); };
    assert!(r_cli.ktls().tx && !r_cli.ktls().rx);
    assert_eq!(r_cli.key_log_file(), Some(keylog_str.as_str()));

    // Error cases: detour + ktls, unwritable keyLogFile.
    let bad_detour = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": min_inbound(),
        "outbound": [
            {"tag": "d", "protocol": "direct"},
            {
                "tag": "chained",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "dial": {"detour": "d"},
                "security": {"type": "tls", "settings": {"serverName": "a.test", "ktls": {"tx": true}}},
                "settings": {"uuid": UUID}
            }
        ],
        "route": {"final": "chained"}
    });
    assert!(parse_native_config_json(&bad_detour.to_string()).is_err());

    let bad_klog = dir.join("missing_parent").join("klog.txt");
    let bad_keylog = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": min_inbound(),
        "outbound": [{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": {"serverName": "a.test", "keyLogFile": bad_klog.to_string_lossy()}},
            "settings": {"uuid": UUID}
        }],
        "route": {"final": "v"}
    });
    assert!(parse_native_config_json(&bad_keylog.to_string()).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

/// Real ECH composes with chrome / firefox / golang / randomized / rustls; safari stays
/// fail-closed, and the inheritance of `general.defaults.outbound.fingerprint` behaves exactly
/// like an explicit value (inherited safari + ECH fails closed and an explicit override fixes it).
#[test]
fn fingerprint_ech_matrix_and_default_inheritance() {
    let ech_b64 = Base64::encode_string(&wrap_ech_config_list(&build_single_ech_config(
        0x0020,
        &[0x11u8; 32],
        "ech.example",
    )));
    let doc = |default_fp: Option<&str>, explicit_fp: Option<&str>, ech: bool, ws: bool| {
        let mut settings = json!({"serverName": "a.test", "trust": {"systemRoots": true}});
        if let Some(fp) = explicit_fp {
            settings["fingerprint"] = json!(fp);
        }
        if ech {
            settings["ech"] = json!({"enabled": true, "config": ech_b64.clone()});
        }
        let mut general = json!({"schema": {"major": 1, "minor": 0}});
        if let Some(fp) = default_fp {
            general["defaults"] = json!({"outbound": {"fingerprint": fp}});
        }
        let mut outbound = json!({
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {"type": "tls", "settings": settings},
            "settings": {"uuid": UUID}
        });
        if ws {
            outbound["transport"] = json!({"type": "ws", "settings": {"path": "/ws"}});
        }
        json!({
            "general": general,
            "inbound": min_inbound(),
            "outbound": [outbound],
            "route": {"final": "v"}
        })
        .to_string()
    };
    let fingerprint_of = |text: &str| {
        let plan = parse_native_config_json(text).unwrap();
        let StreamSecurityPlan::Tls(tls) = plan.outbounds()[0].stream().unwrap().security() else {
            panic!("expected TLS security");
        };
        (tls.fingerprint(), tls.raw_client().unwrap().ech().is_some())
    };

    let supported = [
        ("chrome", Some(BrowserFingerprint::Chrome133)),
        ("firefox", Some(BrowserFingerprint::Firefox148)),
        ("golang", Some(BrowserFingerprint::Golang1_26_8)),
        ("randomized", Some(BrowserFingerprint::Randomized)),
        ("rustls", None),
    ];
    for ws in [false, true] {
        // Explicit fingerprint + ECH: accepted, fingerprint kept (no silent rustls fallback).
        for (name, expected) in supported {
            assert_eq!(fingerprint_of(&doc(None, Some(name), true, ws)), (expected, true), "{name}");
        }
        // Inherited default + ECH (no explicit fingerprint): inherited like any TLS outbound.
        for (name, expected) in supported.into_iter().filter(|(name, _)| *name != "rustls") {
            assert_eq!(fingerprint_of(&doc(Some(name), None, true, ws)), (expected, true), "default {name}");
        }

        // Explicit safari + ECH: fail closed.
        let err = parse_native_config_json(&doc(None, Some("safari"), true, ws)).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("safari") && text.contains("ECH"), "{text}");
        assert!(!text.contains("inherited"), "{text}");

        // Inherited safari + ECH: fail closed with an explicit-override hint.
        let err = parse_native_config_json(&doc(Some("safari"), None, true, ws)).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("inherited") && text.contains("safari"), "{text}");
        assert!(text.contains("security.settings.fingerprint"), "{text}");

        // Inherited safari + ECH + explicit override: accepted with the override.
        for (name, expected) in supported {
            assert_eq!(
                fingerprint_of(&doc(Some("safari"), Some(name), true, ws)),
                (expected, true),
                "safari default overridden by {name}"
            );
        }

        // Without ECH the safari default is still inherited unchanged.
        assert_eq!(
            fingerprint_of(&doc(Some("safari"), None, false, ws)),
            (Some(BrowserFingerprint::Safari26_3), false)
        );
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "D-6b config matrix covers Hysteria 2, TUIC, XHTTP/H3, VLESS QUIC, default inheritance, fail-closed non-Chrome rejection, and overridden quic warnings"
)]
#[cfg(feature = "transport-xhttp-h3")]
fn chrome_quic_parrot_config_matrix_and_overridden_quic_warnings() {
    // 1) Explicit "chrome" succeeds across Hy2, TUIC, XHTTP/H3, VLESS QUIC and warns on overridden quic fields.
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": min_inbound(),
        "outbound": [
            {
                "tag": "hy2-chrome",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"fingerprint": "chrome", "insecure": true}},
                "settings": {
                    "password": "pw",
                    "quic": {
                        "maxIdleTimeoutSecs": 45,
                        "initialPacketSizeBytes": 1350,
                        "initStreamReceiveWindowBytes": 1_048_576
                    }
                }
            },
            {
                "tag": "tuic-chrome",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"fingerprint": "chrome", "insecure": true}},
                "settings": {
                    "uuid": UUID,
                    "password": "pw",
                    "zeroRttHandshake": true,
                    "quic": {
                        "maxIdleTimeoutSecs": 60,
                        "maxOpenStreams": 50,
                        "initialPacketSizeBytes": 1300
                    }
                }
            },
            {
                "tag": "xhttp-h3-chrome",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "httpVersion": "h3",
                        "quic": {
                            "maxIdleTimeoutSecs": 40,
                            "initialPacketSizeBytes": 1300,
                            "maxConnReceiveWindowBytes": 4_194_304
                        }
                    }
                },
                "security": {"type": "tls", "settings": {"serverName": "h3.test", "fingerprint": "chrome", "insecure": true}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "hy2-rustls-no-warn",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"fingerprint": "rustls", "insecure": true}},
                "settings": {
                    "password": "pw",
                    "quic": {"maxIdleTimeoutSecs": 45, "initialPacketSizeBytes": 1350}
                }
            }
        ],
        "route": {"final": "hy2-chrome"}
    });
    let plan = parse_native_config_json(&doc.to_string()).unwrap();

    let crate::OutboundProtocolPlan::Hysteria2(hy2) = plan.outbounds()[0].protocol() else { panic!() };
    assert_eq!(hy2.tls().fingerprint, Some(BrowserFingerprint::Chrome133));
    let crate::OutboundProtocolPlan::Tuic(tuic) = plan.outbounds()[1].protocol() else { panic!() };
    assert_eq!(tuic.tls().fingerprint, Some(BrowserFingerprint::Chrome133));
    let StreamSecurityPlan::Tls(h3_tls) = plan.outbounds()[2].stream().unwrap().security() else { panic!() };
    assert_eq!(h3_tls.fingerprint(), Some(BrowserFingerprint::Chrome133));
    let crate::OutboundProtocolPlan::Hysteria2(hy2_plain) = plan.outbounds()[3].protocol() else { panic!() };
    assert_eq!(hy2_plain.tls().fingerprint, None);

    let warnings = plan.warnings();
    assert!(
        warnings.iter().any(|w| w.path.contains("outbound[0]") && w.message.contains("Chrome QUIC Parrot") && w.message.contains("maxIdleTimeoutSecs") && w.message.contains("initialPacketSizeBytes")),
        "expected Hy2 Chrome QUIC Parrot override warning, got: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.path.contains("outbound[1]") && w.message.contains("Chrome QUIC Parrot") && w.message.contains("maxOpenStreams")),
        "expected TUIC Chrome QUIC Parrot override warning, got: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.path.contains("outbound[1]") && w.message.contains("0-RTT")),
        "expected TUIC Chrome QUIC Parrot 0-RTT warning, got: {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.path.contains("outbound[2]") && w.message.contains("Chrome QUIC Parrot") && w.message.contains("maxConnReceiveWindowBytes")),
        "expected XHTTP/H3 Chrome QUIC Parrot override warning, got: {warnings:?}"
    );
    assert!(
        !warnings.iter().any(|w| w.path.contains("outbound[3]") && w.message.contains("Chrome QUIC Parrot")),
        "rustls Hy2 must not emit Chrome QUIC Parrot warning, got: {warnings:?}"
    );

    // 2) Global default "chrome" is inherited by Hy2, TUIC, and XHTTP/H3, and explicit "rustls" opts out.
    let inherit_doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"fingerprint": "chrome"}}
        },
        "inbound": min_inbound(),
        "outbound": [
            {
                "tag": "hy2-in",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"password": "pw"}
            },
            {
                "tag": "hy2-optout",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"fingerprint": "rustls", "insecure": true}},
                "settings": {"password": "pw"}
            },
            {
                "tag": "tuic-in",
                "protocol": "tuic",
                "server": {"address": "127.0.0.1", "port": 443},
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"uuid": UUID, "password": "pw"}
            }
        ],
        "route": {"final": "hy2-in"}
    });
    let inherit_plan = parse_native_config_json(&inherit_doc.to_string()).unwrap();
    let crate::OutboundProtocolPlan::Hysteria2(h0) = inherit_plan.outbounds()[0].protocol() else { panic!() };
    assert_eq!(h0.tls().fingerprint, Some(BrowserFingerprint::Chrome133));
    let crate::OutboundProtocolPlan::Hysteria2(h1) = inherit_plan.outbounds()[1].protocol() else { panic!() };
    assert_eq!(h1.tls().fingerprint, None);
    let crate::OutboundProtocolPlan::Tuic(t0) = inherit_plan.outbounds()[2].protocol() else { panic!() };
    assert_eq!(t0.tls().fingerprint, Some(BrowserFingerprint::Chrome133));

    // 3) Non-Chrome fingerprints MUST remain strictly fail-closed on Hy2, TUIC, XHTTP/H3, and VLESS QUIC.
    for bad_fp in ["firefox", "safari", "golang", "randomized"] {
        for out in [
            json!({"tag":"p","protocol":"hysteria2","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"fingerprint":bad_fp,"insecure":true}},"settings":{"password":"pw"}}),
            json!({"tag":"p","protocol":"tuic","server":{"address":"127.0.0.1","port":443},"security":{"type":"tls","settings":{"fingerprint":bad_fp,"insecure":true}},"settings":{"uuid":UUID,"password":"pw"}}),
            json!({"tag":"p","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"xhttp","settings":{"httpVersion":"h3"}},"security":{"type":"tls","settings":{"serverName":"h3.test","fingerprint":bad_fp,"insecure":true}},"settings":{"uuid":UUID}}),
            json!({"tag":"p","protocol":"vless","server":{"address":"127.0.0.1","port":443},"transport":{"type":"quic"},"security":{"type":"tls","settings":{"serverName":"q.test","fingerprint":bad_fp,"insecure":true}},"settings":{"uuid":UUID}}),
        ] {
            let bad_doc = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": min_inbound(),
                "outbound": [out],
                "route": {"final": "p"}
            });
            assert!(
                parse_native_config_json(&bad_doc.to_string()).is_err(),
                "QUIC outbound must reject non-Chrome fingerprint {bad_fp}"
            );
        }
    }
}
