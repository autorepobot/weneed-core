// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adversarial E2E tests verifying dynamic `add_user` Vision gating on
//! `ktls: {tx: true, rx: true}` inbounds (REALITY and TLS) so runtime Vision user
//! additions disable `AF_KTLS` activation for subsequent connections and preserve
//! genuine REALITY Vision direct bypass without outer `close_notify` injection.

#![cfg(feature = "production")]

mod vision_adversarial_support;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use vision_adversarial_support::{
    CamouflageTlsServer, DirectionalTcpTee, INNER_APP_WIRE_PAYLOAD_LEN, TempDirGuard, TestPki,
    build_inner_tls13_configs, count_app_records_of_len, drive_inner_tls13_client, free_v4_port,
    generate_reality_keypair, has_trailing_close_notify_record, http_api_request,
    parse_tls_records, socks5_connect, spawn_inner_tls13_target, start_core_instance,
};

const VLESS_UUID_VISION: &str = "11111111-2222-4333-8444-555555555511";
const VLESS_UUID_PLAIN: &str = "11111111-2222-4333-8444-555555555522";

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test provisions kTLS-enabled REALITY and TLS inbounds, adds Vision users via HTTP API, and verifies wire-level bypass"
)]
fn dynamic_add_user_vision_on_ktls_enabled_reality_and_tls_inbounds_preserves_direct_bypass() {
    let dir = TempDirGuard::new("dyn_add_vision_ktls");
    let outer_pki = TestPki::generate("Dynamic kTLS Outer CA");
    let outer_leaf = outer_pki.mint_server_leaf(&["dyn-ktls.test"]);
    let cam_leaf = outer_pki.mint_server_leaf(&["dyn-reality.test"]);
    let camouflage = CamouflageTlsServer::start(&cam_leaf);
    let inner_pki = TestPki::generate("Dynamic kTLS Inner CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-dyn.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    let short_id = "1122334455667788";
    let (real_priv, real_pub) = generate_reality_keypair("dyn-reality.test", short_id);

    let tls_port = free_v4_port();
    let reality_port = free_v4_port();
    let api_port = free_v4_port();
    let socks_tls_port = free_v4_port();
    let socks_reality_port = free_v4_port();
    let api_secret = "vision-ktls-dynamic-secret";

    // Both inbounds start with `ktls: {tx: true, rx: true}` and ZERO Vision users.
    let srv_cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "api": {
                "enabled": true,
                "secret": api_secret,
                "protocols": ["weneedHttp"],
                "listen": {"address": "127.0.0.1", "port": api_port}
            }
        },
        "inbound": [
            {
                "tag": "vless-reality-ktls",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": reality_port},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": camouflage.addr.to_string(),
                        "serverNames": ["dyn-reality.test"],
                        "privateKey": real_priv,
                        "shortIds": [short_id],
                        "ktls": {"tx": true, "rx": true}
                    }
                },
                "settings": {
                    "users": [{"uuid": VLESS_UUID_PLAIN}]
                }
            },
            {
                "tag": "vless-tls-ktls",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": tls_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "minVersion": "1.3",
                        "maxVersion": "1.3",
                        "certificates": [{
                            "cert": outer_leaf.cert_pem,
                            "key": outer_leaf.key_pem
                        }],
                        "ktls": {"tx": true, "rx": true}
                    }
                },
                "settings": {
                    "users": [{"uuid": VLESS_UUID_PLAIN}]
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);

    // Dynamically add a Vision user to BOTH kTLS-enabled inbounds at runtime.
    let add_body = json!({
        "uuid": VLESS_UUID_VISION,
        "name": "added-vision",
        "flow": "vision",
        "enabled": true
    })
    .to_string();
    for tag in ["vless-tls-ktls", "vless-reality-ktls"] {
        let (status, resp) = http_api_request(
            api_port,
            "POST",
            &format!("/api/v1/inbounds/{tag}/users"),
            api_secret,
            Some(&add_body),
        );
        assert!(
            status == 200 || status == 201,
            "POST /api/v1/inbounds/{tag}/users failed with status {status}: {resp}"
        );
    }

    let reality_tee =
        DirectionalTcpTee::start(SocketAddr::from((Ipv4Addr::LOCALHOST, reality_port)));

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-tls",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_tls_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "socks-reality",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_reality_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [
            {
                "tag": "out-tls",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": tls_port},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": "dyn-ktls.test",
                        "minVersion": "1.3",
                        "maxVersion": "1.3",
                        "trust": {"caCerts": [outer_pki.ca_pem]}
                    }
                },
                "settings": {"uuid": VLESS_UUID_VISION, "flow": "vision"}
            },
            {
                "tag": "out-reality",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": reality_tee.listen_addr.port()},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "dyn-reality.test",
                        "publicKey": real_pub,
                        "shortId": short_id,
                        "fingerprint": "chrome"
                    }
                },
                "settings": {"uuid": VLESS_UUID_VISION, "flow": "vision"}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-tls"]}, "action": {"type": "route", "outbound": "out-tls"}},
                {"when": {"inbound": ["socks-reality"]}, "action": {"type": "route", "outbound": "out-reality"}}
            ],
            "final": "out-reality"
        }
    });
    let client = start_core_instance(&cli_cfg.to_string(), &dir.0);

    // 1. REALITY + ktls: dynamically added Vision user must bypass kTLS and achieve genuine
    // direct bypass on the outer wire (raw inner 23:4017 records, zero outer close_notify).
    {
        let (target_addr, target_handle) =
            spawn_inner_tls13_target(Arc::clone(&inner_srv_cfg), false);
        let tcp = socks5_connect(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_reality_port)),
            target_addr,
        );
        drive_inner_tls13_client(
            tcp,
            Arc::clone(&inner_cli_cfg),
            "inner-dyn.test",
            false,
            Duration::from_millis(200),
        );
        target_handle.join().expect("reality inner target joined");
        let sessions = reality_tee.wait_for_sessions(1, Duration::from_secs(10));
        let s2c_recs = parse_tls_records(&sessions[0].s2c).expect("reality s2c parse");
        let c2s_recs = parse_tls_records(&sessions[0].c2s).expect("reality c2s parse");
        assert!(
            count_app_records_of_len(&s2c_recs, INNER_APP_WIRE_PAYLOAD_LEN) >= 1
                && count_app_records_of_len(&c2s_recs, INNER_APP_WIRE_PAYLOAD_LEN) >= 1,
            "dynamically added Vision user on ktls-enabled REALITY inbound must achieve genuine direct bypass"
        );
        assert!(
            !has_trailing_close_notify_record(&sessions[0].s2c)
                && !has_trailing_close_notify_record(&sessions[0].c2s),
            "dynamically added Vision user on ktls-enabled REALITY inbound must emit zero outer close_notify"
        );
    }

    // 2. Plain TLS + ktls: dynamically added Vision user connects cleanly without kTLS error.
    {
        let (target_addr, target_handle) =
            spawn_inner_tls13_target(Arc::clone(&inner_srv_cfg), true);
        let tcp = socks5_connect(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_tls_port)),
            target_addr,
        );
        drive_inner_tls13_client(
            tcp,
            Arc::clone(&inner_cli_cfg),
            "inner-dyn.test",
            true,
            Duration::from_millis(100),
        );
        target_handle.join().expect("tls inner target joined");
    }

    let _ = client.shutdown().expect("client shutdown");
    let srv_ctrl = server.control();
    let _ = server.shutdown().expect("server shutdown");
    drop(reality_tee);

    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    let reality_snap = srv_snap.reality.as_ref().expect("reality snapshot");
    assert_eq!(reality_snap.authenticated_completed, 1);
    assert_eq!(reality_snap.direct_read_committed, 1);
    assert_eq!(reality_snap.direct_write_committed, 1);
}
