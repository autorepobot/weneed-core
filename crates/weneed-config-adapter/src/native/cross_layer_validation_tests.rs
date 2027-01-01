// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use serde_json::{Value, json};

use crate::{
    StreamSecurityPlan, TlsVersions, TunHostPlatform, parse_native_config_json,
    parse_native_config_json_for_platform,
};

const UUID: &str = "11111111-2222-3333-4444-555555555555";
const CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
const KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
const REALITY_PRIV: &str = "oN2g2u4V6B8d0F2h4J6l8N0p2R4t6V8x0Z2b4D6f8H0";
const WG_PRIV: &str = "oC7wV1sB7V6xG6u3mW1k7V6xG6u3mW1k7V6xG6u3mVk=";
const WG_PUB: &str = "2o2H8T2uL2xW2o2H8T2uL2xW2o2H8T2uL2xW2o2H8TU=";

fn tls_server_sec() -> Value {
    json!({
        "type": "tls",
        "settings": {
            "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}]
        }
    })
}

fn tls_client_sec(sni: &str) -> Value {
    json!({
        "type": "tls",
        "settings": {"serverName": sni}
    })
}

fn build_single_ech_config(public_name: &str) -> Vec<u8> {
    let public_key = [0x99u8; 32];
    let mut contents = Vec::new();
    contents.push(7u8); // config_id
    contents.extend_from_slice(&0x0020u16.to_be_bytes()); // X25519
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&public_key);
    contents.extend_from_slice(&4u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.extend_from_slice(&0x0001u16.to_be_bytes());
    contents.push(64);
    contents.push(u8::try_from(public_name.len()).unwrap());
    contents.extend_from_slice(public_name.as_bytes());
    contents.extend_from_slice(&0u16.to_be_bytes());

    let mut cfg = Vec::with_capacity(4 + contents.len());
    cfg.extend_from_slice(&0xfe0du16.to_be_bytes());
    cfg.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_be_bytes());
    cfg.extend_from_slice(&contents);
    cfg
}

fn ech_config_list_b64(public_name: &str) -> String {
    let single = build_single_ech_config(public_name);
    let mut list = Vec::with_capacity(2 + single.len());
    list.extend_from_slice(&u16::try_from(single.len()).unwrap().to_be_bytes());
    list.extend_from_slice(&single);
    Base64::encode_string(&list)
}

fn ech_server_keys_pem(public_name: &str) -> String {
    let sk = [0x42u8; 32];
    let cfg = build_single_ech_config(public_name);
    let mut raw = Vec::new();
    raw.extend_from_slice(&u16::try_from(sk.len()).unwrap().to_be_bytes());
    raw.extend_from_slice(&sk);
    raw.extend_from_slice(&u16::try_from(cfg.len()).unwrap().to_be_bytes());
    raw.extend_from_slice(&cfg);
    format!(
        "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----\n",
        Base64::encode_string(&raw)
    )
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "test fixture builder accepts owned serde_json::Value from json! ergonomically"
)]
fn base_doc(inbound: Value, outbound: Value, route_final: &str) -> Value {
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": inbound,
        "outbound": outbound,
        "route": {"final": route_final}
    })
}

fn min_socks_inbound(port: u16) -> Value {
    json!([{
        "tag": "s",
        "protocol": "socks",
        "listen": {"address": "127.0.0.1", "port": port},
        "settings": {"versions": ["5"], "udpRelay": false}
    }])
}

fn parse_ok(doc: &Value) -> crate::CoreConfigPlan {
    parse_native_config_json(&doc.to_string())
        .unwrap_or_else(|e| panic!("expected config to parse cleanly, got error: {e}"))
}

fn parse_err(doc: &Value) -> String {
    parse_native_config_json(&doc.to_string())
        .expect_err("expected config to be rejected")
        .to_string()
}

fn has_warning(plan: &crate::CoreConfigPlan, needle: &str) -> bool {
    plan.warnings()
        .iter()
        .any(|w| w.message.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()))
}

// =========================================================================
// Negotiated XHTTP can use TCP. Shadowsocks with !tcpRelay is UDP-only
// when udpEncoding == native && !multiplex.enabled.
// =========================================================================

#[test]
fn xhttp_negotiated_and_ss_uot_are_not_pure_udp() {
    // 1. Negative: xhttp auto (Negotiated) cannot detour through a UDP-only outbound
    //    because Negotiated requires TCP/H2 fallback and is NEVER pure UDP/H3.
    let neg_via_udp_only = base_doc(
        min_socks_inbound(29001),
        json!([
            {
                "tag": "udp-carrier",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 8388},
                "settings": {"method": "aes-128-gcm", "password": "pw", "tcpRelay": false, "udpRelay": true, "udpEncoding": "native"}
            },
            {
                "tag": "vless-xhttp-auto",
                "protocol": "vless",
                "server": {"address": "example.test", "port": 443},
                "dial": {"detour": "udp-carrier"},
                "transport": {"type": "xhttp", "settings": {"mode": "auto", "path": "/x"}},
                "security": tls_client_sec("example.test"),
                "settings": {"uuid": UUID}
            }
        ]),
        "vless-xhttp-auto",
    );
    let err = parse_err(&neg_via_udp_only);
    assert!(
        err.to_ascii_lowercase().contains("tcp") || err.to_ascii_lowercase().contains("detour"),
        "unexpected error for Negotiated via UDP-only detour: {err}"
    );

    // 2. Negative: SS tcpRelay: false + udpEncoding: "sing-uot-v2" carries UDP over TCP,
    //    so it must NOT be treated as pure UDP (detouring via UDP-only must fail!).
    let ss_uot_via_udp = base_doc(
        min_socks_inbound(29002),
        json!([
            {
                "tag": "udp-carrier",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 8388},
                "settings": {"method": "aes-128-gcm", "password": "pw", "tcpRelay": false, "udpRelay": true, "udpEncoding": "native"}
            },
            {
                "tag": "ss-uot",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 8389},
                "dial": {"detour": "udp-carrier"},
                "settings": {"method": "aes-128-gcm", "password": "pw", "tcpRelay": false, "udpRelay": true, "udpEncoding": "sing-UoTv2"}
            }
        ]),
        "ss-uot",
    );
    assert!(
        parse_native_config_json(&ss_uot_via_udp.to_string()).is_err(),
        "SS udpEncoding=sing-uot-v2 uses TCP and must not detour through UDP-only carrier"
    );

    // 3. Positive: SS tcpRelay: false + udpEncoding: "sing-uot-v2" CAN detour through a TCP-only outbound.
    let ss_uot_via_tcp = base_doc(
        min_socks_inbound(29003),
        json!([
            {
                "tag": "tcp-carrier",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 8388},
                "settings": {"method": "aes-128-gcm", "password": "pw", "tcpRelay": true, "udpRelay": false}
            },
            {
                "tag": "ss-uot",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 8389},
                "dial": {"detour": "tcp-carrier"},
                "settings": {"method": "aes-128-gcm", "password": "pw", "tcpRelay": false, "udpRelay": true, "udpEncoding": "sing-UoTv2"}
            }
        ]),
        "ss-uot",
    );
    parse_ok(&ss_uot_via_tcp);

    // 4. Positive: SS tcpRelay: false + udpEncoding: "native" (no mux) IS pure UDP and
    //    can detour through a UDP-only carrier.
    let ss_native_via_udp = base_doc(
        min_socks_inbound(29004),
        json!([
            {
                "tag": "udp-carrier",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 8388},
                "settings": {"method": "aes-128-gcm", "password": "pw", "tcpRelay": false, "udpRelay": true, "udpEncoding": "native"}
            },
            {
                "tag": "ss-native-udp",
                "protocol": "shadowsocks",
                "server": {"address": "127.0.0.1", "port": 8389},
                "dial": {"detour": "udp-carrier"},
                "settings": {"method": "aes-128-gcm", "password": "pw", "tcpRelay": false, "udpRelay": true, "udpEncoding": "native"}
            }
        ]),
        "ss-native-udp",
    );
    parse_ok(&ss_native_via_udp);
}

// =========================================================================
// Ignore inherited defaults.outbound.{bindInterface, netns} for server.unixPath
// but reject those fields when set explicitly on the outbound.
// =========================================================================

#[test]
fn unix_outbound_skips_inherited_bind_interface_and_netns_but_rejects_explicit() {
    // Positive: inherited bindInterface + netns from general.defaults.outbound are silently skipped.
    let inherited_ok = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "ns1", "type": "existing", "settings": {"path": "/var/run/netns/ns1"}}],
            "defaults": {
                "outbound": {
                    "bindInterface": "eth0",
                    "netns": "ns1"
                }
            }
        },
        "inbound": min_socks_inbound(29011),
        "outbound": [
            {
                "tag": "vless-unix",
                "protocol": "vless",
                "server": {"unixPath": "/tmp/weneed-a31.sock"},
                "settings": {"uuid": UUID}
            },
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {"final": "vless-unix"}
    });
    let plan = parse_native_config_json_for_platform(
        &inherited_ok.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .expect("inherited bindInterface/netns must be silently skipped on server.unixPath");
    let unix_ob = plan.outbounds().iter().find(|o| o.tag() == "vless-unix").unwrap();
    assert_eq!(unix_ob.dial_options().bind_interface, None);
    assert_eq!(unix_ob.dial_options().netns, None);

    // Negative 1: explicit bindInterface on server.unixPath must still fail.
    let explicit_iface = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": min_socks_inbound(29012),
        "outbound": [{
            "tag": "vless-unix",
            "protocol": "vless",
            "server": {"unixPath": "/tmp/weneed-a31-2.sock"},
            "dial": {"bindInterface": "eth0"},
            "settings": {"uuid": UUID}
        }],
        "route": {"final": "vless-unix"}
    });
    assert!(
        parse_native_config_json_for_platform(&explicit_iface.to_string(), None, TunHostPlatform::Linux).is_err(),
        "explicit dial.bindInterface on server.unixPath must error"
    );

    // Negative 2: explicit netns on server.unixPath must still fail.
    let explicit_netns = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "ns1", "type": "existing", "settings": {"path": "/var/run/netns/ns1"}}]
        },
        "inbound": min_socks_inbound(29013),
        "outbound": [{
            "tag": "vless-unix",
            "protocol": "vless",
            "server": {"unixPath": "/tmp/weneed-a31-3.sock"},
            "dial": {"netns": "ns1"},
            "settings": {"uuid": UUID}
        }],
        "route": {"final": "vless-unix"}
    });
    assert!(
        parse_native_config_json_for_platform(&explicit_netns.to_string(), None, TunHostPlatform::Linux).is_err(),
        "explicit dial.netns on server.unixPath must error"
    );
}

// =========================================================================
// Unencrypted VLESS Vision over TLS defaults to TLS 1.3
// and rejects any other explicit minVersion or maxVersion.
// =========================================================================

#[test]
fn vless_outbound_vision_tls13_auto_derive_and_reject_12() {
    // Positive 1: omitted minVersion/maxVersion auto-derives TLS 1.3.
    let omitted = base_doc(
        min_socks_inbound(29021),
        json!([{
            "tag": "v-vis",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": tls_client_sec("vis.example"),
            "settings": {"uuid": UUID, "flow": "vision"}
        }]),
        "v-vis",
    );
    let plan = parse_ok(&omitted);
    let StreamSecurityPlan::Tls(tls) = plan.outbounds()[0].stream().unwrap().security() else {
        panic!("expected TLS security");
    };
    assert_eq!(tls.raw_client().unwrap().options().versions, TlsVersions::Tls13);

    // Negative 1: explicit minVersion "1.2" rejected.
    let bad_min = base_doc(
        min_socks_inbound(29022),
        json!([{
            "tag": "v-vis",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {"serverName": "vis.example", "minVersion": "1.2"}
            },
            "settings": {"uuid": UUID, "flow": "vision"}
        }]),
        "v-vis",
    );
    let err_min = parse_err(&bad_min);
    assert!(err_min.contains("1.3"), "expected TLS 1.3 error, got: {err_min}");

    // Negative 2: explicit maxVersion "1.2" rejected.
    let bad_max = base_doc(
        min_socks_inbound(29023),
        json!([{
            "tag": "v-vis",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {"serverName": "vis.example", "maxVersion": "1.2"}
            },
            "settings": {"uuid": UUID, "flow": "vision"}
        }]),
        "v-vis",
    );
    let err_max = parse_err(&bad_max);
    assert!(err_max.contains("1.3"), "expected TLS 1.3 error, got: {err_max}");

    // Positive 2: explicit minVersion "1.3" & maxVersion "1.3" accepted.
    let explicit_13 = base_doc(
        min_socks_inbound(29024),
        json!([{
            "tag": "v-vis",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {"serverName": "vis.example", "minVersion": "1.3", "maxVersion": "1.3"}
            },
            "settings": {"uuid": UUID, "flow": "vision"}
        }]),
        "v-vis",
    );
    parse_ok(&explicit_13);
}

// =========================================================================
// Check VLESS udpEncoding with udpRelay disabled and reject xudpMux
// without XUDP relay. Explicit default xudp must not cause a warning.
// =========================================================================

#[test]
fn vless_udp_encoding_and_xudp_mux_validation_and_warning() {
    // Negative 1: udpRelay: false + explicit udpEncoding rejected.
    let bad_udp_enc = base_doc(
        min_socks_inbound(29031),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": tls_client_sec("a.example"),
            "settings": {"uuid": UUID, "udpRelay": false, "udpEncoding": "xudp"}
        }]),
        "v",
    );
    assert!(parse_native_config_json(&bad_udp_enc.to_string()).is_err());

    // Negative 2: xudpMux.enabled: true + udpRelay: false rejected.
    let bad_xudp_no_udp = base_doc(
        min_socks_inbound(29032),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": tls_client_sec("a.example"),
            "settings": {"uuid": UUID, "udpRelay": false, "xudpMux": {"enabled": true}}
        }]),
        "v",
    );
    assert!(parse_native_config_json(&bad_xudp_no_udp.to_string()).is_err());

    // Negative 3: xudpMux.enabled: true + udpEncoding: "native" rejected.
    let bad_xudp_native = base_doc(
        min_socks_inbound(29033),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": tls_client_sec("a.example"),
            "settings": {"uuid": UUID, "udpEncoding": "native", "xudpMux": {"enabled": true}}
        }]),
        "v",
    );
    assert!(parse_native_config_json(&bad_xudp_native.to_string()).is_err());

    // Positive 1: multiplex(onlyTcp: false) + explicit default udpEncoding: "xudp" -> NO ignored warning.
    let ok_default_xudp = base_doc(
        min_socks_inbound(29034),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": tls_client_sec("a.example"),
            "multiplex": {"enabled": true, "onlyTcp": false},
            "settings": {"uuid": UUID, "udpEncoding": "xudp"}
        }]),
        "v",
    );
    let plan_ok = parse_ok(&ok_default_xudp);
    assert!(
        !has_warning(&plan_ok, "udpEncoding"),
        "explicit default udpEncoding=\"xudp\" must not warn under multiplex: {:?}",
        plan_ok.warnings()
    );

    // Positive 2: multiplex(onlyTcp: false) + non-default udpEncoding: "native" -> emits warning.
    let ok_native_warn = base_doc(
        min_socks_inbound(29035),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": tls_client_sec("a.example"),
            "multiplex": {"enabled": true, "onlyTcp": false},
            "settings": {"uuid": UUID, "udpEncoding": "native"}
        }]),
        "v",
    );
    let plan_warn = parse_ok(&ok_native_warn);
    assert!(has_warning(&plan_warn, "udpEncoding"));
}

// =========================================================================
// Check hopping.ips against single-stack dial.ipStrategy for QUIC outbounds
// and test TLS without serverName when verifyServerNames or insecure is set.
// =========================================================================

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers hopping.ips ipStrategy conflicts and TLS verifyServerNames/insecure matrix across protocols"
)]
#[cfg(feature = "transport-xhttp-h3")]
fn hopping_ip_strategy_conflict_and_tls_verify_server_names_or_insecure() {
    // Negative 1: Hysteria2 IPv4 hopping.ips + dial.ipStrategy: "ipv6Only" rejected.
    let hy2_conflict = base_doc(
        min_socks_inbound(29041),
        json!([{
            "tag": "hy2",
            "protocol": "hysteria2",
            "dial": {"ipStrategy": "ipv6Only"},
            "security": tls_client_sec("hy2.example"),
            "settings": {
                "password": "secret",
                "hopping": {"ips": ["198.51.100.10"], "ports": ["20000-20010"]}
            }
        }]),
        "hy2",
    );
    let hy2_err = parse_err(&hy2_conflict);
    assert!(
        hy2_err.to_ascii_lowercase().contains("ipstrategy") || hy2_err.to_ascii_lowercase().contains("ipv6"),
        "expected ipStrategy conflict for hy2 hopping.ips, got: {hy2_err}"
    );

    // Negative 2: TUIC IPv6 hopping.ips + dial.ipStrategy: "ipv4Only" rejected.
    let tuic_conflict = base_doc(
        min_socks_inbound(29042),
        json!([{
            "tag": "tuic",
            "protocol": "tuic",
            "dial": {"ipStrategy": "ipv4Only"},
            "security": tls_client_sec("tuic.example"),
            "settings": {
                "uuid": UUID,
                "password": "secret",
                "hopping": {"ips": ["2001:db8::10"], "ports": ["20000-20010"]}
            }
        }]),
        "tuic",
    );
    let tuic_err = parse_err(&tuic_conflict);
    assert!(
        tuic_err.to_ascii_lowercase().contains("ipstrategy") || tuic_err.to_ascii_lowercase().contains("ipv4"),
        "expected ipStrategy conflict for tuic hopping.ips, got: {tuic_err}"
    );

    // Negative 3: XHTTP H3 IPv4 hopping.ips + dial.ipStrategy: "ipv6Only" rejected.
    let xhttp_conflict = base_doc(
        min_socks_inbound(29043),
        json!([{
            "tag": "xh",
            "protocol": "vless",
            "dial": {"ipStrategy": "ipv6Only"},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "mode": "stream-up",
                    "path": "/x",
                    "httpVersion": "h3",
                    "quic": {"hopping": {"ips": ["198.51.100.20"], "ports": ["20000-20010"]}}
                }
            },
            "security": tls_client_sec("xh.example"),
            "settings": {"uuid": UUID}
        }]),
        "xh",
    );
    let xh_err = parse_err(&xhttp_conflict);
    assert!(
        xh_err.to_ascii_lowercase().contains("ipstrategy") || xh_err.to_ascii_lowercase().contains("ipv6"),
        "expected ipStrategy conflict for xhttp H3 hopping.ips, got: {xh_err}"
    );

    // Positive: hopping.ips + TLS without serverName succeeds when verifyServerNames or insecure is set
    // on vless/vmess/trojan/shadowsocks.
    let vless_hop_verify = base_doc(
        min_socks_inbound(29044),
        json!([
            {
                "tag": "vless-hop-vsn",
                "protocol": "vless",
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "mode": "stream-up",
                        "path": "/x",
                        "httpVersion": "h3",
                        "quic": {"hopping": {"ips": ["198.51.100.2"], "ports": ["20000-20010"]}}
                    }
                },
                "security": {"type": "tls", "settings": {"verifyServerNames": ["hop.example"]}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "trojan-hop-insecure",
                "protocol": "trojan",
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "mode": "stream-up",
                        "path": "/t",
                        "httpVersion": "h3",
                        "quic": {"hopping": {"ips": ["198.51.100.4"], "ports": ["20000-20010"]}}
                    }
                },
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"password": "pw"}
            },
            {
                "tag": "vmess-hop-vsn",
                "protocol": "vmess",
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "mode": "stream-up",
                        "path": "/m",
                        "httpVersion": "h3",
                        "quic": {"hopping": {"ips": ["198.51.100.6"], "ports": ["20000-20010"]}}
                    }
                },
                "security": {"type": "tls", "settings": {"verifyServerNames": ["vm.example"]}},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "ss-hop-insecure",
                "protocol": "shadowsocks",
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "mode": "stream-up",
                        "path": "/s",
                        "httpVersion": "h3",
                        "quic": {"hopping": {"ips": ["198.51.100.8"], "ports": ["20000-20010"]}}
                    }
                },
                "security": {"type": "tls", "settings": {"insecure": true}},
                "settings": {"method": "aes-128-gcm", "password": "pw"}
            }
        ]),
        "vless-hop-vsn",
    );
    parse_ok(&vless_hop_verify);

    // Negative 4: hopping.ips + TLS omitting ALL of serverName, verifyServerNames, and insecure still fails.
    let no_sni_no_vsn = base_doc(
        min_socks_inbound(29045),
        json!([{
            "tag": "vless-bad",
            "protocol": "vless",
            "transport": {
                "type": "xhttp",
                "settings": {
                    "mode": "stream-up",
                    "path": "/x",
                    "httpVersion": "h3",
                    "quic": {"hopping": {"ips": ["198.51.100.2"], "ports": ["20000-20010"]}}
                }
            },
            "security": {"type": "tls", "settings": {}},
            "settings": {"uuid": UUID}
        }]),
        "vless-bad",
    );
    let no_sni_err = parse_err(&no_sni_no_vsn);
    assert!(
        no_sni_err.contains("serverName") || no_sni_err.contains("verifyServerNames"),
        "expected TLS serverName/verifyServerNames error, got: {no_sni_err}"
    );
}

// =========================================================================
// Check XHTTP single-socket feasibility with dial.detour, UDP socket sharing
// criteria, and tls.insecure inheritance for same-endpoint downloads.
// =========================================================================

#[test]
fn xhttp_download_socket_sharing_and_insecure_tls_inheritance() {
    // Negative: xhttp H3 download with different dial.bindInterface cannot share a single
    // UDP socket with main when xmux.maxOutboundConnections == 1.
    let diff_iface = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": min_socks_inbound(29051),
        "outbound": [{
            "tag": "xh-diff-iface",
            "protocol": "vless",
            "server": {"address": "xh.example", "port": 443},
            "dial": {"bindInterface": "eth0"},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "mode": "stream-up",
                    "path": "/x",
                    "httpVersion": "h3",
                    "xmux": {"maxOutboundConnections": 1},
                    "download": {
                        "server": {"address": "xh.example", "port": 443},
                        "dial": {"bindInterface": "eth1"},
                        "security": tls_client_sec("xh.example"),
                        "settings": {"httpVersion": "h3"}
                    }
                }
            },
            "security": tls_client_sec("xh.example"),
            "settings": {"uuid": UUID}
        }],
        "route": {"final": "xh-diff-iface"}
    });
    assert!(
        parse_native_config_json_for_platform(&diff_iface.to_string(), None, TunHostPlatform::Linux).is_err(),
        "xhttp download with differing bindInterface must not share UDP socket under maxOutboundConnections=1"
    );

    // Positive: same-endpoint xhttp.download with tls.insecure: true inherits headers from main!
    let same_insecure_inherit = base_doc(
        min_socks_inbound(29052),
        json!([{
            "tag": "xh-insecure-dl",
            "protocol": "vless",
            "server": {"address": "198.51.100.9", "port": 443},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "mode": "stream-up",
                    "path": "/x",
                    "headers": {"X-Shared": "keep-me"},
                    "download": {
                        "server": {"address": "198.51.100.9", "port": 443},
                        "security": {"type": "tls", "settings": {"insecure": true}}
                    }
                }
            },
            "security": {"type": "tls", "settings": {"insecure": true}},
            "settings": {"uuid": UUID}
        }]),
        "xh-insecure-dl",
    );
    let plan = parse_ok(&same_insecure_inherit);
    let dl = plan.outbounds()[0]
        .stream()
        .unwrap()
        .xhttp_download()
        .expect("download plan present");
    assert!(
        dl.inherits_main_headers,
        "same-endpoint insecure TLS download must inherit main headers"
    );
}

// =========================================================================
// Detect DNS self-loops through sniRouter and hijackDns
// =========================================================================

#[test]
fn sni_router_dns_and_hijack_dns_self_loop_rejected() {
    // Negative 1: DNS resolver pointing at sniRouter TCP listener that forwards to a DoT dns inbound.
    let sni_to_dns_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "dot-in",
                "protocol": "dns",
                "settings": {"mode": "dot"},
                "security": tls_server_sec()
            },
            {
                "tag": "sni-front",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 29061},
                "settings": {
                    "rules": [{"sni": ["dns.local.test"], "inbound": "dot-in"}]
                }
            }
        ],
        "dns": {
            "resolvers": [{
                "tag": "loop-dot",
                "type": "tls",
                "server": {"address": "127.0.0.1", "port": 29061},
                "tls": {"serverName": "dns.local.test"}
            }],
            "final": "loop-dot"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let err = parse_err(&sni_to_dns_loop);
    assert!(
        err.to_ascii_lowercase().contains("local dns ingress") || err.to_ascii_lowercase().contains("loop"),
        "expected self-loop error for sniRouter -> dns, got: {err}"
    );

    // Negative 2: DNS resolver pointing at a direct inbound hijacked via route action hijackDns.
    let hijack_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "dir-dns",
            "protocol": "direct",
            "listen": {"address": "127.0.0.1", "port": 29062, "networks": ["udp"]},
            "settings": {"overrideTargets": ["1.1.1.1:53"]}
        }],
        "dns": {
            "resolvers": [{
                "tag": "loop-udp",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": 29062}
            }],
            "final": "loop-udp"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [{"when": {"inbound": ["dir-dns"]}, "action": {"type": "hijackDns"}}],
            "final": "direct"
        }
    });
    let err2 = parse_err(&hijack_loop);
    assert!(
        err2.to_ascii_lowercase().contains("local dns ingress") || err2.to_ascii_lowercase().contains("loop"),
        "expected self-loop error for hijackDns direct inbound, got: {err2}"
    );

    // Positive: resolver targeting a different port does NOT self-loop.
    let non_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "dir-dns",
            "protocol": "direct",
            "listen": {"address": "127.0.0.1", "port": 29063, "networks": ["udp"]},
            "settings": {"overrideTargets": ["1.1.1.1:53"]}
        }],
        "dns": {
            "resolvers": [{
                "tag": "ok-udp",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": 5353}
            }],
            "final": "ok-udp"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [{"when": {"inbound": ["dir-dns"]}, "action": {"type": "hijackDns"}}],
            "final": "direct"
        }
    });
    parse_ok(&non_loop);
}

// =========================================================================
// Reject autoDetectInterface with netns. Allow an explicit opt-out via
// networkSelection: {"strategy": "default"}.
// =========================================================================

#[test]
fn auto_detect_netns_conflict_and_network_selection_default_opt_out() {
    // Negative 1: same-level autoDetectInterface: true + netns rejected.
    let bad_pair = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "ns1", "type": "existing", "settings": {"path": "/var/run/netns/ns1"}}]
        },
        "inbound": min_socks_inbound(29071),
        "outbound": [{
            "tag": "d",
            "protocol": "direct",
            "dial": {"autoDetectInterface": true, "netns": "ns1"}
        }],
        "route": {"final": "d"}
    });
    assert!(
        parse_native_config_json_for_platform(&bad_pair.to_string(), None, TunHostPlatform::Linux).is_err(),
        "autoDetectInterface: true + netns at same level must be rejected"
    );

    // Positive: explicit opt-out networkSelection: {"strategy": "default"} alongside bindInterface / netns / routingTable.
    let opt_out_ok = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [{"tag": "ns1", "type": "existing", "settings": {"path": "/var/run/netns/ns1"}}],
            "defaults": {
                "outbound": {
                    "networkSelection": {"strategy": "hybrid", "types": ["wifi"]}
                }
            }
        },
        "inbound": min_socks_inbound(29072),
        "outbound": [
            {
                "tag": "d-iface",
                "protocol": "direct",
                "dial": {"networkSelection": {"strategy": "default"}, "bindInterface": "eth0"}
            },
            {
                "tag": "d-netns",
                "protocol": "direct",
                "dial": {"networkSelection": {"strategy": "default"}, "netns": "ns1"}
            },
            {
                "tag": "d-auto",
                "protocol": "direct",
                "dial": {"networkSelection": {"strategy": "default"}, "autoDetectInterface": true}
            }
        ],
        "route": {"final": "d-iface"}
    });
    parse_native_config_json_for_platform(&opt_out_ok.to_string(), None, TunHostPlatform::Linux)
        .expect("explicit networkSelection strategy=default opt-out must coexist with bindInterface/netns/autoDetectInterface");

    // Negative 2: non-default networkSelection + bindInterface still rejected.
    let bad_ns_iface = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": min_socks_inbound(29073),
        "outbound": [{
            "tag": "d",
            "protocol": "direct",
            "dial": {
                "networkSelection": {"strategy": "hybrid", "types": ["wifi"]},
                "bindInterface": "eth0"
            }
        }],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&bad_ns_iface.to_string()).is_err());
}

// =========================================================================
// Detect unused networkNamespaces after scanning dns_inbounds, dns.resolvers,
// and WireGuard endpoints.
// =========================================================================

#[test]
fn unused_netns_scan_covers_dns_inbounds_resolvers_and_endpoints() {
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "networkNamespaces": [
                {"tag": "ns-dns-in", "type": "existing", "settings": {"path": "/var/run/netns/dns-in"}},
                {"tag": "ns-dns-res", "type": "existing", "settings": {"path": "/var/run/netns/dns-res"}},
                {"tag": "ns-wg", "type": "existing", "settings": {"path": "/var/run/netns/wg"}},
                {"tag": "ns-unused", "type": "existing", "settings": {"path": "/var/run/netns/unused"}}
            ]
        },
        "inbound": [{
            "tag": "dns-in",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": 29081, "netns": "ns-dns-in"}
        }],
        "dns": {
            "resolvers": [{
                "tag": "res-1",
                "type": "udp",
                "server": {"address": "1.1.1.1", "port": 53},
                "dial": {"netns": "ns-dns-res"}
            }],
            "final": "res-1"
        },
        "endpoints": [{
            "tag": "wg-ep",
            "type": "wireguard",
            "dial": {"netns": "ns-wg"},
            "settings": {
                "address": ["10.77.1.2/24"],
                "privateKey": WG_PRIV,
                "peers": [{
                    "publicKey": WG_PUB,
                    "endpoint": {"address": "198.51.100.50", "port": 51820},
                    "allowedIps": ["0.0.0.0/0"]
                }]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Linux)
        .expect("netns references across dns_inbounds/resolvers/endpoints should parse");
    let warnings_text: Vec<&str> = plan.warnings().iter().map(|w| w.message.as_ref()).collect();
    assert!(!warnings_text.iter().any(|m| m.contains("ns-dns-in")), "ns-dns-in used: {warnings_text:?}");
    assert!(!warnings_text.iter().any(|m| m.contains("ns-dns-res")), "ns-dns-res used: {warnings_text:?}");
    assert!(!warnings_text.iter().any(|m| m.contains("ns-wg")), "ns-wg used: {warnings_text:?}");
    assert!(
        warnings_text.iter().any(|m| m.contains("ns-unused")),
        "truly unused ns-unused must emit warning: {warnings_text:?}"
    );
}

// =========================================================================
// Reject PQ-only keyExchangeGroups with an explicit minVersion of "1.2" on
// DNS inbounds, QUIC/H3, and DNS resolvers. Keep the cipherSuites warning.
// =========================================================================

#[test]
fn pq_only_kex_with_explicit_min_version_12_rejected_across_tls_surfaces() {
    // Negative 1: DNS inbound DoT with minVersion: "1.2" + PQ-only keyExchangeGroups.
    let dns_in_pq_12 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "dot-in",
            "protocol": "dns",
            "listen": {"address": "127.0.0.1", "port": 29091},
            "settings": {"mode": "dot"},
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}],
                    "minVersion": "1.2",
                    "keyExchangeGroups": ["X25519MLKEM768"]
                }
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&dns_in_pq_12.to_string()).is_err());

    // Negative 2: VLESS QUIC outbound with explicit minVersion: "1.2" + PQ-only keyExchangeGroups.
    let quic_pq_12 = base_doc(
        min_socks_inbound(29092),
        json!([{
            "tag": "vq",
            "protocol": "vless",
            "server": {"address": "q.example", "port": 443},
            "transport": {"type": "quic"},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "q.example",
                    "minVersion": "1.2",
                    "keyExchangeGroups": ["X25519MLKEM768"]
                }
            },
            "settings": {"uuid": UUID}
        }]),
        "vq",
    );
    assert!(parse_native_config_json(&quic_pq_12.to_string()).is_err());

    // Negative 3: DNS DoQ resolver with explicit minVersion: "1.2" + PQ-only keyExchangeGroups.
    let dns_res_pq_12 = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": min_socks_inbound(29093),
        "dns": {
            "resolvers": [{
                "tag": "doq",
                "type": "quic",
                "server": {"address": "dns.example", "port": 853},
                "tls": {
                    "serverName": "dns.example",
                    "minVersion": "1.2",
                    "keyExchangeGroups": ["X25519MLKEM768"]
                }
            }],
            "final": "doq"
        },
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(parse_native_config_json(&dns_res_pq_12.to_string()).is_err());

    // Positive: QUIC outbound with minVersion: "1.3" + PQ-only keyExchangeGroups succeeds,
    // and explicit cipherSuites still produces a warning (not suppressed).
    let quic_pq_13_ciphers = base_doc(
        min_socks_inbound(29094),
        json!([{
            "tag": "vq",
            "protocol": "vless",
            "server": {"address": "q.example", "port": 443},
            "transport": {"type": "quic"},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "q.example",
                    "minVersion": "1.3",
                    "keyExchangeGroups": ["X25519MLKEM768"],
                    "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
                }
            },
            "settings": {"uuid": UUID}
        }]),
        "vq",
    );
    let plan = parse_ok(&quic_pq_13_ciphers);
    assert!(has_warning(&plan, "cipherSuites"));
}

// =========================================================================
// Check the PQ bypass warning and TCP HTTP header support for encrypted VLESS Vision
// =========================================================================

#[test]
fn vless_vision_with_encryption_pq_warning_and_tcp_http_header() {
    let dec_str = "mlkem768x25519plus.native.600s.oN2g2u4V6B8d0F2h4J6l8N0p2R4t6V8x0Z2b4D6f8H0";
    let enc_str = "mlkem768x25519plus.native.1rtt.oN2g2u4V6B8d0F2h4J6l8N0p2R4t6V8x0Z2b4D6f8H0";
    // Positive 1: Vision + encryption + security: "none" + TCP HTTP header is ALLOWED.
    let enc_vision_http = base_doc(
        json!([{
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 29101},
            "transport": {
                "type": "tcp",
                "settings": {"header": {"type": "http"}}
            },
            "settings": {
                "users": [{"uuid": UUID, "flow": "vision"}],
                "decryption": dec_str
            }
        }]),
        json!([{
            "tag": "v-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 29101},
            "transport": {
                "type": "tcp",
                "settings": {"header": {"type": "http"}}
            },
            "settings": {
                "uuid": UUID,
                "flow": "vision",
                "encryption": enc_str
            }
        }]),
        "v-out",
    );
    parse_ok(&enc_vision_http);

    // Negative: unencrypted Vision + TCP HTTP header is STILL rejected.
    let unenc_vision_http = base_doc(
        min_socks_inbound(29102),
        json!([{
            "tag": "v-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "transport": {
                "type": "tcp",
                "settings": {"header": {"type": "http"}}
            },
            "security": tls_client_sec("v.example"),
            "settings": {"uuid": UUID, "flow": "vision"}
        }]),
        "v-out",
    );
    assert!(parse_native_config_json(&unenc_vision_http.to_string()).is_err());

    // Positive 2: Vision + encryption + TLS PQ keyExchangeGroups emits PQ bypass warning!
    let enc_vision_pq = base_doc(
        min_socks_inbound(29103),
        json!([{
            "tag": "v-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "v.example",
                    "keyExchangeGroups": ["X25519MLKEM768"]
                }
            },
            "settings": {
                "uuid": UUID,
                "flow": "vision",
                "encryption": enc_str
            }
        }]),
        "v-out",
    );
    let plan = parse_ok(&enc_vision_pq);
    assert!(
        has_warning(&plan, "vision") && has_warning(&plan, "keyexchangegroups"),
        "expected PQ Vision bypass warning even with encryption enabled: {:?}",
        plan.warnings()
    );
}

// =========================================================================
// A public plaintext VLESS inbound must warn even behind a detour or sniRouter.
// The target's accessControl must not suppress exposure warnings.
// =========================================================================

#[test]
fn public_plaintext_vless_warns_and_detour_target_acl_does_not_suppress() {
    // 1. Public plaintext VLESS without decryption triggers a high-severity warning.
    let pub_vless = base_doc(
        json!([{
            "tag": "v-pub",
            "protocol": "vless",
            "listen": {"address": "0.0.0.0", "port": 29111},
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan = parse_ok(&pub_vless);
    assert!(
        has_warning(&plan, "high severity:") && has_warning(&plan, "vless"),
        "expected plaintext-exposure warning on public VLESS: {:?}",
        plan.warnings()
    );

    // 2. Loopback plaintext VLESS does not trigger an exposure warning.
    let local_vless = base_doc(
        json!([{
            "tag": "v-local",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 29112},
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan_local = parse_ok(&local_vless);
    assert!(!has_warning(&plan_local, "high severity:"));

    // 3. Unrestricted public direct inbound -> detour -> plaintext VLESS whose own accessControl
    // restricts to 127.0.0.1 must still warn because detours bypass the target ACL.
    let detour_masked = base_doc(
        json!([
            {
                "tag": "outer-pub",
                "protocol": "direct",
                "listen": {"address": "0.0.0.0", "port": 29113, "networks": ["tcp"]},
                "detour": "inner-vless"
            },
            {
                "tag": "inner-vless",
                "protocol": "vless",
                "listen": {
                    "address": "127.0.0.1",
                    "port": 29114,
                    "accessControl": {"allowIps": ["127.0.0.1"]}
                },
                "settings": {"users": [{"uuid": UUID}]}
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan_detour = parse_ok(&detour_masked);
    assert!(
        has_warning(&plan_detour, "high severity:"),
        "detour target accessControl must NOT suppress public exposure warning: {:?}",
        plan_detour.warnings()
    );
}

// =========================================================================
// Shadowsocks relay and UDP-only inbounds reject explicit multiplex settings
// =========================================================================

#[test]
fn shadowsocks_relay_and_pure_udp_inbound_reject_any_explicit_multiplex() {
    for mux_val in [json!({}), json!({"enabled": false}), Value::Null] {
        let relay = base_doc(
            json!([{
                "tag": "ss-relay",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 29121},
                "multiplex": mux_val,
                "settings": {
                    "method": "2022-blake3-aes-128-gcm",
                    "serverPassword": "AAAAAAAAAAAAAAAAAAAAAA==",
                    "destinations": [{
                        "name": "r1",
                        "password": "BBBBBBBBBBBBBBBBBBBBBA==",
                        "address": "127.0.0.1",
                        "port": 9998
                    }]
                }
            }]),
            json!([{"tag": "d", "protocol": "direct"}]),
            "d",
        );
        assert!(
            parse_native_config_json(&relay.to_string()).is_err(),
            "SS relay inbound must reject explicit multiplex={mux_val}"
        );

        let pure_udp = base_doc(
            json!([{
                "tag": "ss-udp",
                "protocol": "shadowsocks",
                "listen": {"address": "127.0.0.1", "port": 29122, "networks": ["udp"]},
                "multiplex": mux_val,
                "settings": {"method": "aes-128-gcm", "password": "pw"}
            }]),
            json!([{"tag": "d", "protocol": "direct"}]),
            "d",
        );
        assert!(
            parse_native_config_json(&pure_udp.to_string()).is_err(),
            "pure-UDP SS inbound must reject explicit multiplex={mux_val}"
        );
    }

    // Positive: TCP-capable non-relay SS inbound accepts multiplex: {"enabled": false}.
    let tcp_ss_ok = base_doc(
        json!([{
            "tag": "ss-tcp",
            "protocol": "shadowsocks",
            "listen": {"address": "127.0.0.1", "port": 29123, "networks": ["tcp"]},
            "multiplex": {"enabled": false},
            "settings": {"method": "aes-128-gcm", "password": "pw"}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    parse_ok(&tcp_ss_ok);
}

// =========================================================================
// Keep vlessReverse-bound outbounds isolated across dial.detour,
// xhttp.download.dial.detour, dns.resolvers[].detour, and hy2 realm.detour.
// =========================================================================

#[test]
fn vless_reverse_outbound_isolation_across_all_detour_refs() {
    let rev_vless_ob = json!({
        "tag": "rev-vless",
        "protocol": "vless",
        "server": {"address": "127.0.0.1", "port": 29130},
        "settings": {"uuid": UUID}
    });
    let rev_inb = json!({
        "tag": "rev-bridge",
        "protocol": "vlessReverse",
        "settings": {"outbound": "rev-vless"}
    });

    // Negative 1: outbound.dial.detour -> rev-vless
    let via_ob_detour = base_doc(
        json!([rev_inb]),
        json!([
            rev_vless_ob,
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "piggyback",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 29131},
                "dial": {"detour": "rev-vless"},
                "settings": {"uuid": UUID}
            }
        ]),
        "direct",
    );
    assert!(parse_native_config_json(&via_ob_detour.to_string()).is_err());

    // Negative 2: xhttp.download.dial.detour -> rev-vless
    let via_xhttp_dl = base_doc(
        json!([rev_inb]),
        json!([
            rev_vless_ob,
            {"tag": "direct", "protocol": "direct"},
            {
                "tag": "xh-ob",
                "protocol": "vless",
                "server": {"address": "xh.example", "port": 443},
                "transport": {
                    "type": "xhttp",
                    "settings": {
                        "mode": "stream-up",
                        "path": "/x",
                        "download": {
                            "server": {"address": "dl.example", "port": 443},
                            "dial": {"detour": "rev-vless"},
                            "security": tls_client_sec("dl.example")
                        }
                    }
                },
                "security": tls_client_sec("xh.example"),
                "settings": {"uuid": UUID}
            }
        ]),
        "direct",
    );
    assert!(parse_native_config_json(&via_xhttp_dl.to_string()).is_err());

    // Negative 3: dns.resolvers[].detour -> rev-vless
    let via_dns_detour = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [rev_inb],
        "dns": {
            "resolvers": [{
                "tag": "r1",
                "type": "tcp",
                "server": {"address": "1.1.1.1", "port": 53},
                "detour": "rev-vless"
            }],
            "final": "r1"
        },
        "outbound": [rev_vless_ob, {"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(parse_native_config_json(&via_dns_detour.to_string()).is_err());

    // Positive: rev-vless referenced ONLY by vlessReverse succeeds.
    let isolated_ok = base_doc(
        json!([rev_inb]),
        json!([rev_vless_ob, {"tag": "direct", "protocol": "direct"}]),
        "direct",
    );
    parse_ok(&isolated_ok);
}

// =========================================================================
// Validate dotted VLESS encryption and decryption settings. Require ticketSecs <= 65535,
// total delayAfter.maxMs <= 30000, and closed_ticket_range = true.
// =========================================================================

#[test]
fn vless_dotted_encryption_bounds_and_closed_ticket_range() {
    let key = "oN2g2u4V6B8d0F2h4J6l8N0p2R4t6V8x0Z2b4D6f8H0";

    // Negative 1: ticketSecs > 65535 rejected on dotted string.
    let bad_ticket = base_doc(
        json!([{
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 29141},
            "settings": {
                "users": [{"uuid": UUID}],
                "decryption": format!("mlkem768x25519plus.native.65536s.{key}")
            }
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    assert!(parse_native_config_json(&bad_ticket.to_string()).is_err());

    // Negative 2: total delayAfter.maxMs > 30000 rejected on dotted string.
    let bad_delay = base_doc(
        min_socks_inbound(29142),
        json!([{
            "tag": "v-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "settings": {
                "uuid": UUID,
                "encryption": format!("mlkem768x25519plus.native.600s.100-100-20000.100-100-15000.{key}")
            }
        }]),
        "v-out",
    );
    assert!(parse_native_config_json(&bad_delay.to_string()).is_err());

    // Positive: valid dotted string parses with closed_ticket_range = true & bounded padding.
    let ok_dotted = base_doc(
        json!([{
            "tag": "v-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 29143},
            "settings": {
                "users": [{"uuid": UUID}],
                "decryption": format!("mlkem768x25519plus.native.65535s.100-100-15000.100-100-15000.{key}")
            }
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan = parse_ok(&ok_dotted);
    let crate::InboundProtocolPlan::Vless(vless_in) = plan.inbounds()[0].protocol() else {
        panic!("expected VLESS inbound");
    };
    let crate::VlessInboundDecryptionPlan::MlKem768X25519Plus {
        closed_ticket_range,
        ..
    } = vless_in.decryption()
    else {
        panic!("expected MlKem768X25519Plus decryption");
    };
    assert!(
        *closed_ticket_range,
        "dotted native decryption must set closed_ticket_range = true"
    );
}

// =========================================================================
// sniRouter static ECH public_name conflict and inner-name warnings
// =========================================================================

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers sniRouter ECH shared public_name, conflicting target, inner-name warning, and clean cases"
)]
fn sni_router_ech_public_name_conflict_and_inner_name_warnings() {
    let ech_a = ech_server_keys_pem("ech-outer.example");
    let ech_b = ech_server_keys_pem("ech-other.example");

    let tls_with_ech = |pem: &str| {
        json!({
            "type": "tls",
            "settings": {
                "certificates": [{"cert": CERT_PEM, "key": KEY_PEM}],
                "ech": {"enabled": true, "key": pem}
            }
        })
    };

    // Negative 1: two distinct ECH targets sharing the same ECH public_name -> ERROR.
    let shared_pub = base_doc(
        json!([
            {
                "tag": "ech-1",
                "protocol": "vless",
                "security": tls_with_ech(&ech_a),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "ech-2",
                "protocol": "vless",
                "security": tls_with_ech(&ech_a),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "sni",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 29151},
                "settings": {
                    "rules": [
                        {"sni": ["ech-outer.example"], "inbound": "ech-1"},
                        {"sni": ["other.example"], "inbound": "ech-2"}
                    ]
                }
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    assert!(parse_native_config_json(&shared_pub.to_string()).is_err());

    // Negative 2: sniRouter routes ech-1's public_name to a different target -> ERROR.
    let misrouted_pub = base_doc(
        json!([
            {
                "tag": "ech-1",
                "protocol": "vless",
                "security": tls_with_ech(&ech_a),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "plain-2",
                "protocol": "vless",
                "security": tls_server_sec(),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "sni",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 29152},
                "settings": {
                    "rules": [
                        {"sni": ["ech-outer.example"], "inbound": "plain-2"},
                        {"sni": ["inner-secret.example"], "inbound": "ech-1"}
                    ]
                }
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    assert!(parse_native_config_json(&misrouted_pub.to_string()).is_err());

    // Positive 1 (with warning): inner-name-only rule targeting an ECH inbound warns!
    let inner_only = base_doc(
        json!([
            {
                "tag": "ech-1",
                "protocol": "vless",
                "security": tls_with_ech(&ech_a),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "sni",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 29153},
                "settings": {
                    "rules": [
                        {"sni": ["inner-only.example"], "inbound": "ech-1"}
                    ]
                }
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan_warn = parse_ok(&inner_only);
    assert!(has_warning(&plan_warn, "ech"), "expected ECH routing warning: {:?}", plan_warn.warnings());

    // Positive 2 (clean): distinct ECH targets each routed by their own public_name -> no ECH warning.
    let clean_ech = base_doc(
        json!([
            {
                "tag": "ech-1",
                "protocol": "vless",
                "security": tls_with_ech(&ech_a),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "ech-2",
                "protocol": "vless",
                "security": tls_with_ech(&ech_b),
                "settings": {"users": [{"uuid": UUID}]}
            },
            {
                "tag": "sni",
                "protocol": "sniRouter",
                "listen": {"address": "127.0.0.1", "port": 29154},
                "settings": {
                    "rules": [
                        {"sni": ["ech-outer.example"], "inbound": "ech-1"},
                        {"sni": ["ech-other.example"], "inbound": "ech-2"}
                    ]
                }
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan_clean = parse_ok(&clean_ech);
    assert!(
        !has_warning(&plan_clean, "ech"),
        "clean ECH sniRouter routing must not warn: {:?}",
        plan_clean.warnings()
    );
}

// =========================================================================
// FreeBSD TUN defaults escapeRoutingTable to 1 and checks that all TUNs agree
// even if defaults.routingTable is absent.
// =========================================================================

#[test]
fn freebsd_escape_routing_table_default_one_and_multi_tun_agreement() {
    // Negative 1: omitted platform.freebsd (defaults to 1) conflicts with defaults.outbound.routingTable = 2.
    let conflict_default = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"routingTable": 2}}
        },
        "inbound": [{
            "tag": "tun-fb",
            "protocol": "tun",
            "settings": {
                "address": ["198.18.0.1/24"],
                "route": {"autoRoute": true, "autoDetectInterface": true}
            }
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &conflict_default.to_string(),
            None,
            TunHostPlatform::FreeBsd
        )
        .is_err()
    );

    // Negative 2: two FreeBSD TUNs disagreeing (omitted 1 vs explicit 2) even when defaults.routingTable is None.
    let multi_tun_disagree = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tun-1",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "tun0",
                    "address": ["198.18.0.1/24"],
                    "route": {"autoRoute": true, "autoDetectInterface": true}
                }
            },
            {
                "tag": "tun-2",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "tun1",
                    "address": ["198.19.0.1/24"],
                    "dns": {"mode": "hijackOnly"},
                    "route": {"autoRoute": true, "autoDetectInterface": true},
                    "platform": {"freebsd": {"escapeRoutingTable": 2}}
                }
            }
        ],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &multi_tun_disagree.to_string(),
            None,
            TunHostPlatform::FreeBsd
        )
        .is_err()
    );

    // Equal escape FIBs do not isolate two automatic owners of the capture FIB.
    let mut multi_tun_agree = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"outbound": {"routingTable": 1}}
        },
        "inbound": [
            {
                "tag": "tun-1",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "tun0",
                    "address": ["198.18.0.1/24"],
                    "route": {"autoRoute": true, "autoDetectInterface": true}
                }
            },
            {
                "tag": "tun-2",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "tun1",
                    "address": ["198.19.0.1/24"],
                    "dns": {"mode": "hijackOnly"},
                    "route": {"autoRoute": true, "autoDetectInterface": true},
                    "platform": {"freebsd": {"escapeRoutingTable": 1}}
                }
            }
        ],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let conflict = parse_native_config_json_for_platform(
        &multi_tun_agree.to_string(),
        None,
        TunHostPlatform::FreeBsd,
    )
    .expect_err("two automatic owners of the process FIB");
    assert!(conflict.to_string().contains("capture FIB"), "{conflict}");
    multi_tun_agree["inbound"][0]["settings"]["route"] = json!({"autoRoute":false});
    parse_native_config_json_for_platform(
        &multi_tun_agree.to_string(),
        None,
        TunHostPlatform::FreeBsd,
    )
    .expect("one automatic owner with matching escapeRoutingTable=1");
}

// =========================================================================
// Without SOCKS5, SOCKS and Mixed warn about udpAdvertiseAddress and udpPort.
// Native UDP ASSOCIATE with TLS, unixPath or PROXY triggers a security warning.
// =========================================================================

#[test]
fn socks_mixed_non_v5_udp_warnings_and_udp_associate_topology_warning() {
    // 1. Positive (with warning): socks & mixed with versions: ["4"] + udpAdvertiseAddress/udpPort
    //    succeed with warnings (NOT hard errors!).
    let non_v5_warn = base_doc(
        json!([
            {
                "tag": "s4",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 29161},
                "settings": {"versions": ["4"], "udpAdvertiseAddress": "127.0.0.1", "udpPort": 30001}
            },
            {
                "tag": "m4",
                "protocol": "mixed",
                "listen": {"address": "127.0.0.1", "port": 29162},
                "settings": {"versions": ["4"], "udpAdvertiseAddress": "127.0.0.1", "udpPort": 30002}
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan = parse_ok(&non_v5_warn);
    assert!(has_warning(&plan, "SOCKS udpAdvertiseAddress"));
    assert!(has_warning(&plan, "mixed udpAdvertiseAddress"));

    // 2. Negative: explicit udpRelay: false + udpAdvertiseAddress is still a hard error.
    let explicit_false_err = base_doc(
        json!([{
            "tag": "s-false",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 29163},
            "settings": {"versions": ["4"], "udpRelay": false, "udpAdvertiseAddress": "127.0.0.1"}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    assert!(parse_native_config_json(&explicit_false_err.to_string()).is_err());

    // 3. Security/topology warning on socks & mixed with v5 + udpRelay + TLS/PROXY/unixPath.
    let topo_warn = base_doc(
        json!([
            {
                "tag": "s5-tls",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 29164},
                "security": tls_server_sec(),
                "settings": {"versions": ["5"], "udpRelay": true}
            },
            {
                "tag": "m5-pp",
                "protocol": "mixed",
                "listen": {
                    "address": "127.0.0.1",
                    "port": 29165,
                    "acceptProxyProtocol": true,
                    "allowUntrustedProxyProtocol": true
                },
                "settings": {"versions": ["5"], "udpRelay": true}
            }
        ]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan_topo = parse_ok(&topo_warn);
    assert!(has_warning(&plan_topo, "socks inbound enables native SOCKS5 udpRelay"));
    assert!(has_warning(&plan_topo, "mixed inbound enables native SOCKS5 udpRelay"));

    // 4. Negative check for warning: socks v4 + TLS does NOT trigger native UDP ASSOCIATE warning.
    let s4_tls = base_doc(
        json!([{
            "tag": "s4-tls",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 29166},
            "security": tls_server_sec(),
            "settings": {"versions": ["4"]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan_s4 = parse_ok(&s4_tls);
    assert!(!has_warning(&plan_s4, "native SOCKS5 udpRelay"));
}

// =========================================================================
// ech.outerAlpn rejects more than 16 entries or tokens longer than 255 bytes
// =========================================================================

#[test]
fn ech_outer_alpn_bounds_enforced() {
    let ech_cfg = ech_config_list_b64("outer.example");

    // Negative 1: 17 entries rejected.
    let too_many: Vec<String> = (0..17).map(|i| format!("p{i}")).collect();
    let bad_count = base_doc(
        min_socks_inbound(29171),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "inner.example",
                    "ech": {"enabled": true, "config": ech_cfg, "outerAlpn": too_many}
                }
            },
            "settings": {"uuid": UUID}
        }]),
        "v",
    );
    assert!(parse_native_config_json(&bad_count.to_string()).is_err());

    // Negative 2: 256-byte token rejected.
    let too_long = "a".repeat(256);
    let bad_len = base_doc(
        min_socks_inbound(29172),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "inner.example",
                    "ech": {"enabled": true, "config": ech_cfg, "outerAlpn": [too_long]}
                }
            },
            "settings": {"uuid": UUID}
        }]),
        "v",
    );
    assert!(parse_native_config_json(&bad_len.to_string()).is_err());

    // Positive: exactly 16 valid tokens accepted.
    let max_ok: Vec<String> = (0..16).map(|i| format!("p{i}")).collect();
    let ok_doc = base_doc(
        min_socks_inbound(29173),
        json!([{
            "tag": "v",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "inner.example",
                    "ech": {"enabled": true, "config": ech_cfg, "outerAlpn": max_ok}
                }
            },
            "settings": {"uuid": UUID}
        }]),
        "v",
    );
    parse_ok(&ok_doc);
}

// =========================================================================
// tcpFastOpenQueueLength warns when effective tcpFastOpen is not true
// =========================================================================

#[test]
fn tfo_queue_length_warns_when_tfo_omitted_and_stays_silent_when_inherited_true() {
    // 1. Omitted tcpFastOpen + explicit tcpFastOpenQueueLength -> emits warning.
    let omitted_tfo = base_doc(
        json!([{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 29181, "tcpFastOpenQueueLength": 512},
            "settings": {"versions": ["5"], "udpRelay": false}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    let plan_warn = parse_ok(&omitted_tfo);
    assert!(has_warning(&plan_warn, "tcpFastOpenQueueLength"));

    // 2. Inherited defaults.inbound.tcpFastOpen: true + explicit tcpFastOpenQueueLength -> NO warning.
    let inherited_tfo = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "defaults": {"inbound": {"tcpFastOpen": true}}
        },
        "inbound": [{
            "tag": "s",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 29182, "tcpFastOpenQueueLength": 512},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{"tag": "d", "protocol": "direct"}],
        "route": {"final": "d"}
    });
    let plan_ok = parse_ok(&inherited_tfo);
    assert!(
        !has_warning(&plan_ok, "tcpFastOpenQueueLength"),
        "inherited tcpFastOpen: true must not warn on tcpFastOpenQueueLength: {:?}",
        plan_ok.warnings()
    );
}

// =========================================================================
// REALITY relative ./ and ../ Unix paths + mldsa65Seed == privateKey
// =========================================================================

#[test]
fn reality_relative_unix_dest_and_mldsa65_seed_private_key_collision() {
    // Positive: ./ and ../ relative paths in REALITY server dest are recognized as Unix sockets.
    let rel_dest = base_doc(
        json!([{
            "tag": "v-rel",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 29191},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": "./reality-target.sock",
                    "serverNames": ["rel.example"],
                    "privateKey": REALITY_PRIV,
                    "shortIds": ["01020304"]
                }
            },
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    parse_native_config_json_for_platform(&rel_dest.to_string(), None, TunHostPlatform::Linux)
        .expect("relative ./ Unix path must be recognized as unixPath on Unix platforms");

    let parent_dest = base_doc(
        json!([{
            "tag": "v-parent",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 29192},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": "../reality-target.sock",
                    "serverNames": ["rel.example"],
                    "privateKey": REALITY_PRIV,
                    "shortIds": ["01020304"]
                }
            },
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    parse_native_config_json_for_platform(&parent_dest.to_string(), None, TunHostPlatform::Linux)
        .expect("relative ../ Unix path must be recognized as unixPath on Unix platforms");

    // Negative: mldsa65Seed decoding to identical 32 bytes as privateKey must be rejected
    // even when encoded differently (Base64UrlUnpadded vs standard padded Base64).
    let raw_bytes = Base64UrlUnpadded::decode_vec(REALITY_PRIV).unwrap();
    let alt_encoded_seed = Base64::encode_string(&raw_bytes);
    let collision_cfg = base_doc(
        json!([{
            "tag": "v-coll",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 29193},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": "127.0.0.1:443",
                    "serverNames": ["rel.example"],
                    "privateKey": REALITY_PRIV,
                    "mldsa65Seed": alt_encoded_seed,
                    "shortIds": ["01020304"]
                }
            },
            "settings": {"users": [{"uuid": UUID}]}
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    assert!(
        parse_native_config_json(&collision_cfg.to_string()).is_err(),
        "REALITY mldsa65Seed matching decoded privateKey bytes must be rejected"
    );
}

// =========================================================================
// Reject explicit JSON null for forbidden transport, multiplex and security fields
// =========================================================================

#[test]
fn explicit_null_on_forbidden_transport_multiplex_security_rejected() {
    let cases = [
        json!({"tag": "h", "protocol": "http", "listen": {"address": "127.0.0.1", "port": 29201}, "transport": null}),
        json!({"tag": "s", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 29202}, "multiplex": null}),
        json!({"tag": "m", "protocol": "mixed", "listen": {"address": "127.0.0.1", "port": 29203}, "transport": null}),
        json!({"tag": "r", "protocol": "redirect", "listen": {"address": "127.0.0.1", "port": 29204}, "security": null}),
        json!({"tag": "t", "protocol": "tproxy", "listen": {"address": "127.0.0.1", "port": 29205}, "transport": null}),
        json!({
            "tag": "a",
            "protocol": "anytls",
            "listen": {"address": "127.0.0.1", "port": 29206},
            "transport": null,
            "security": tls_server_sec(),
            "settings": {"users": [{"password": "pw"}]}
        }),
        json!({
            "tag": "a2",
            "protocol": "anytls",
            "listen": {"address": "127.0.0.1", "port": 29207},
            "multiplex": null,
            "security": tls_server_sec(),
            "settings": {"users": [{"password": "pw"}]}
        }),
    ];
    for inb in cases {
        let doc = base_doc(json!([inb]), json!([{"tag": "d", "protocol": "direct"}]), "d");
        assert!(
            parse_native_config_json_for_platform(&doc.to_string(), None, TunHostPlatform::Linux).is_err(),
            "explicit null on forbidden inbound key must be rejected: {doc}"
        );
    }

    // AnyTLS outbound with explicit transport: null or multiplex: null also rejected.
    for field in ["transport", "multiplex"] {
        let mut ob = json!({
            "tag": "ao",
            "protocol": "anytls",
            "server": {"address": "127.0.0.1", "port": 443},
            "security": tls_client_sec("a.example"),
            "settings": {"password": "pw"}
        });
        ob.as_object_mut().unwrap().insert(field.to_owned(), Value::Null);
        let doc = base_doc(min_socks_inbound(29208), json!([ob]), "ao");
        assert!(
            parse_native_config_json(&doc.to_string()).is_err(),
            "AnyTLS outbound must reject explicit {field}: null"
        );
    }
}

// =========================================================================
// Mixed inbounds accept passwords longer than 255 bytes when versions excludes "5"
// but reject them when versions includes "5".
// =========================================================================

#[test]
fn mixed_overlong_password_only_errors_when_socks5_enabled() {
    let long_pw = "p".repeat(300);

    // Positive: mixed with versions: ["4"] (HTTP Basic + SOCKS4 only) allows >255B password.
    let ok_v4 = base_doc(
        json!([{
            "tag": "m-v4",
            "protocol": "mixed",
            "listen": {"address": "127.0.0.1", "port": 29211},
            "settings": {
                "versions": ["4"],
                "users": [
                    {"username": "u4", "password": ""},
                    {"username": "uhttp", "password": long_pw}
                ]
            }
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    parse_ok(&ok_v4);

    // Negative: mixed with versions: ["5"] rejects >255B password.
    let bad_v5 = base_doc(
        json!([{
            "tag": "m-v5",
            "protocol": "mixed",
            "listen": {"address": "127.0.0.1", "port": 29212},
            "settings": {
                "versions": ["5"],
                "users": [{"username": "u5", "password": long_pw}]
            }
        }]),
        json!([{"tag": "d", "protocol": "direct"}]),
        "d",
    );
    assert!(parse_native_config_json(&bad_v5.to_string()).is_err());
}

// =========================================================================
// Plaintext outbound warnings distinguish direct traffic from detours
// and distinguish protected detours from exposed detours or groups.
// =========================================================================

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "covers direct, TLS-detoured, plaintext-detoured, and group-detoured plaintext-exposure warning cases"
)]
fn outbound_plaintext_warnings_differentiate_detour_protection() {
    // 1. Plaintext VLESS outbound via TLS-protected detour: first hop protected, final hop exposed.
    let via_tls = base_doc(
        min_socks_inbound(29221),
        json!([
            {
                "tag": "tls-hop",
                "protocol": "vless",
                "server": {"address": "93.184.216.10", "port": 443},
                "security": tls_client_sec("hop.example"),
                "settings": {"uuid": UUID}
            },
            {
                "tag": "plain-final",
                "protocol": "vless",
                "server": {"address": "93.184.216.20", "port": 80},
                "dial": {"detour": "tls-hop"},
                "settings": {"uuid": UUID}
            }
        ]),
        "plain-final",
    );
    let plan_tls = parse_ok(&via_tls);
    assert!(
        has_warning(&plan_tls, "dial.detour protects the first hop only"),
        "expected differentiated protected-first-hop exposure warning: {:?}",
        plan_tls.warnings()
    );

    // 2. Plaintext VLESS outbound via plaintext detour: both hops exposed!
    let via_plain = base_doc(
        min_socks_inbound(29222),
        json!([
            {
                "tag": "plain-hop",
                "protocol": "vless",
                "server": {"address": "93.184.216.10", "port": 80},
                "settings": {"uuid": UUID}
            },
            {
                "tag": "plain-final",
                "protocol": "vless",
                "server": {"address": "93.184.216.20", "port": 80},
                "dial": {"detour": "plain-hop"},
                "settings": {"uuid": UUID}
            }
        ]),
        "plain-final",
    );
    let plan_plain = parse_ok(&via_plain);
    assert!(
        has_warning(&plan_plain, "both first-hop and final-hop traffic are exposed"),
        "expected both-hops-exposed warning: {:?}",
        plan_plain.warnings()
    );

    // 3. Plaintext VLESS outbound via group containing an unencrypted member -> both hops exposed!
    let via_group = base_doc(
        min_socks_inbound(29223),
        json!([
            {
                "tag": "tls-hop",
                "protocol": "vless",
                "server": {"address": "93.184.216.10", "port": 443},
                "security": tls_client_sec("hop.example"),
                "settings": {"uuid": UUID}
            },
            {
                "tag": "direct-hop",
                "protocol": "direct"
            },
            {
                "tag": "mixed-group",
                "group": "selector",
                "settings": {
                    "members": ["tls-hop", "direct-hop"]
                }
            },
            {
                "tag": "plain-final",
                "protocol": "vless",
                "server": {"address": "93.184.216.20", "port": 80},
                "dial": {"detour": "mixed-group"},
                "settings": {"uuid": UUID}
            }
        ]),
        "plain-final",
    );
    let plan_grp = parse_ok(&via_group);
    assert!(
        has_warning(&plan_grp, "both first-hop and final-hop traffic are exposed"),
        "group containing direct/plaintext member must warn both hops exposed: {:?}",
        plan_grp.warnings()
    );

    // 4. Direct plaintext outbounds without a detour still trigger the standard exposure warning.
    let direct_plain = base_doc(
        min_socks_inbound(29224),
        json!([{
            "tag": "plain-only",
            "protocol": "vless",
            "server": {"address": "93.184.216.20", "port": 80},
            "settings": {"uuid": UUID}
        }]),
        "plain-only",
    );
    let plan_dir = parse_ok(&direct_plain);
    assert!(
        has_warning(&plan_dir, "high severity:") && !has_warning(&plan_dir, "dial.detour"),
        "direct plaintext outbound must emit standard exposure warning: {:?}",
        plan_dir.warnings()
    );
}

#[test]
fn unix_and_hijack_dns_static_self_loops() {
    // 1. Unix DoT DNS inbound + tls resolver pointing at the same unixPath -> static self-loop error!
    let unix_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "dns-unix",
            "protocol": "dns",
            "listen": {"unixPath": "@weneed-a42-dns-loop"},
            "settings": {"mode": "dot"},
            "security": tls_server_sec()
        }],
        "dns": {
            "resolvers": [{
                "tag": "loop-unix",
                "type": "tls",
                "server": {"unixPath": "@weneed-a42-dns-loop"},
                "tls": {"serverName": "dot.unix.test", "insecure": true}
            }],
            "final": "loop-unix"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let err = parse_native_config_json_for_platform(
        &unix_loop.to_string(),
        None,
        TunHostPlatform::Linux,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.to_lowercase().contains("loop") || err.to_lowercase().contains("local dns"),
        "Unix DNS self-loop must fail cleanly, got: {err}"
    );

    // 2. direct inbound + route hijackDns -> udp resolver targeting that direct listener fails!
    let hijack_loop = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "dir-hijack",
            "protocol": "direct",
            "listen": {"address": "127.0.0.1", "port": 29252, "networks": ["udp"]},
            "settings": {"overrideAddress": "1.1.1.1", "overridePort": 53}
        }],
        "dns": {
            "resolvers": [{
                "tag": "loop-hijack",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": 29252}
            }],
            "final": "loop-hijack"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {
            "rules": [{"when": {"inbound": ["dir-hijack"]}, "action": {"type": "hijackDns"}}],
            "final": "direct"
        }
    });
    let hijack_err = parse_err(&hijack_loop);
    assert!(
        hijack_err.to_lowercase().contains("loop")
            || hijack_err.to_lowercase().contains("local dns"),
        "direct hijackDns self-loop must fail cleanly, got: {hijack_err}"
    );
}

#[test]
fn sni_router_to_dns_static_self_loop() {
    // sniRouter -> DoT dns inbound: matching SNI fails, non-matching SNI succeeds!
    let make_sni_doc = |resolver_sni: &str| {
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "sni-in",
                    "protocol": "sniRouter",
                    "listen": {"address": "127.0.0.1", "port": 29251},
                    "settings": {
                        "rules": [{
                            "sni": ["dot.a42.test"],
                            "inbound": "dot-in"
                        }],
                        "default": {"dest": "127.0.0.1:29259"}
                    }
                },
                {
                    "tag": "dot-in",
                    "protocol": "dns",
                    "settings": {"mode": "dot"},
                    "security": tls_server_sec()
                }
            ],
            "dns": {
                "resolvers": [{
                    "tag": "dot-r",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": 29251},
                    "tls": {"serverName": resolver_sni, "insecure": true}
                }],
                "final": "dot-r"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
    };
    let sni_err = parse_err(&make_sni_doc("dot.a42.test"));
    assert!(
        sni_err.to_lowercase().contains("loop") || sni_err.to_lowercase().contains("local dns"),
        "sniRouter -> dns matching SNI must fail as static self-loop, got: {sni_err}"
    );
    let _ = parse_ok(&make_sni_doc("other.a42.test"));
}

#[test]
fn trust_ca_cert_dirs_warnings_surfaced_end_to_end() {
    let dir = std::env::temp_dir().join(format!(
        "weneed-cross-layer-glue-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("nested-subdir")).unwrap();
    std::fs::write(dir.join("empty.pem"), b"").unwrap();
    std::fs::write(dir.join("notes.pem"), b"plain text without pem markers\n").unwrap();

    let doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "trust": {
                "store": "mozilla",
                "caCertDirs": [dir.to_string_lossy().as_ref()]
            }
        },
        "inbound": min_socks_inbound(29253),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_ok(&doc);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        has_warning(&plan, "subdirectory") || has_warning(&plan, "nested-subdir"),
        "caCertDirs must surface subdirectory warning end-to-end: {:?}",
        plan.warnings()
    );
    assert!(
        has_warning(&plan, "empty"),
        "caCertDirs must surface empty file warning end-to-end: {:?}",
        plan.warnings()
    );
    assert!(
        has_warning(&plan, "pem") || has_warning(&plan, "notes.pem"),
        "caCertDirs must surface non-PEM plain text warning end-to-end: {:?}",
        plan.warnings()
    );
}

#[test]
fn api_dual_stack_tcp_collision_precision() {
    let make_doc = |dual_stack: bool| {
        json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "api": {
                    "enabled": true,
                    "readOnly": true,
                    "listen": {"address": "127.0.0.1", "port": 29254}
                }
            },
            "inbound": [{
                "tag": "s-v6",
                "protocol": "socks",
                "listen": {"address": "::", "port": 29254, "dualStack": dual_stack},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
    };
    let err = parse_err(&make_doc(true));
    assert!(
        err.to_lowercase().contains("collide") || err.to_lowercase().contains("conflict"),
        "dualStack: true [::]:P must collide with 127.0.0.1:P API, got: {err}"
    );
    let _ = parse_ok(&make_doc(false));
}
