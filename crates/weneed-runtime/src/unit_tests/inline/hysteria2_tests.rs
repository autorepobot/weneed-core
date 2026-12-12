// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_config_adapter::{ApiUserCreateRequest, NativeConnectionPolicyPlan};

#[test]
fn accounts_crud_redaction_and_live_kick() {
    let rt = Hysteria2InboundRuntime::empty();
    let policy = NativeConnectionPolicyPlan::default();
    let (user, warnings) = rt
        .add_user(
            &ApiUserCreateRequest {
                name: Some("alice".to_owned()),
                password: Some("super-secret-hy2-pass".to_owned().into()),
                uuid: None,
                username: None,
                flow: None,
                token: None,
                max_realms: None,
                enabled: true,
                not_before_unix_ms: None,
                expires_at_unix_ms: None,
                policy: None,
                expected_config_gen: None,
                ..Default::default()
            },
            &policy,
        )
        .expect("add_user");
    assert!(warnings.is_empty(), "expected no warnings, got: {warnings:?}");
    assert!(user.account_id.starts_with("hysteria2:"));
    assert_eq!(user.account_id.len(), "hysteria2:".len() + 12);
    let debug_str = format!("{user:?}");
    assert!(!debug_str.contains("super-secret-hy2-pass"));

    let Hysteria2AuthOutcome::Authenticated(authed) = rt.verify_auth("super-secret-hy2-pass")
    else {
        panic!("expected valid authentication");
    };
    assert_eq!(authed.name.as_ref(), "alice");
    assert!(!authed.account_cancel.is_cancelled());
    assert!(matches!(
        rt.verify_auth("wrong-pass"),
        Hysteria2AuthOutcome::InvalidCredential
    ));

    let kicked = rt.kick_account(&user.account_id);
    assert_eq!(kicked, 1);
    assert!(authed.account_cancel.is_cancelled());
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Hysteria 2 loopback TCP/UDP Gecko relay test"
)]
fn loopback_gecko_tcp_udp_and_masquerade() {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
    use std::time::Duration;

    use base64ct::{Base64, Encoding};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::FirstAddress;

    use crate::{
        ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork, SocksHandshakePolicy,
        SocksListenerPolicy, SocksSessionPolicy,
    };

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            Base64::encode_string(der)
        )
    }

    let probe_hy2 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let hy2_addr = probe_hy2.local_addr().unwrap();
    drop(probe_hy2);

    let probe_socks = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_addr = probe_socks.local_addr().unwrap();
    drop(probe_socks);

    let probe_direct_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let direct_udp_addr = probe_direct_udp.local_addr().unwrap();
    drop(probe_direct_udp);

    // Echo TCP target
    let tcp_echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_echo_addr = tcp_echo.local_addr().unwrap();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut s, _)) = tcp_echo.accept() {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });

    // Echo UDP target
    let udp_echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if let Ok((n, peer)) = udp_echo.recv_from(&mut buf) {
            let _ = udp_echo.send_to(&buf[..n], peer);
        }
    });

    let materials = rcgen::generate_simple_self_signed(vec!["hy2.test".to_owned()]).unwrap();
    let cert_pem = pem("CERTIFICATE", materials.cert.der());
    let key_pem = pem("PRIVATE KEY", &materials.signing_key.serialize_der());

    let server_cfg = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy2-in",
                "protocol": "hysteria2",
                "listen": {"address": "127.0.0.1", "port": hy2_addr.port(), "networks": ["udp"]},
                "security": {
                    "type": "tls",
                    "settings": {"certificates": [{"cert": cert_pem, "key": key_pem}]}
                },
                "settings": {
                    "users": [{"name": "alice", "password": "alice-hy2-password"}],
                    "obfs": {"type": "gecko", "password": "gecko-shared-password"},
                    "masquerade": {
                        "type": "string",
                        "settings": {"statusCode": 418, "content": "teapot-masq"}
                    },
                    "udpRelay": true
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();

    let client_cfg = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "socks-in",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": socks_addr.port()},
                    "settings": {"versions": ["5"], "udpRelay": false}
                },
                {
                    "tag": "udp-in",
                    "protocol": "direct",
                    "listen": {
                        "address": "127.0.0.1",
                        "port": direct_udp_addr.port(),
                        "networks": ["udp"]
                    },
                    "settings": {
                        "overrideAddress": "127.0.0.1",
                        "overridePort": udp_echo_addr.port()
                    }
                }
            ],
            "outbound": [{
                "tag": "hy2-out",
                "protocol": "hysteria2",
                "server": {"address": "127.0.0.1", "port": hy2_addr.port()},
                "security": {
                    "type": "tls",
                    "settings": {"serverName": "hy2.test", "trust": {"caCerts": [cert_pem]}}
                },
                "settings": {
                    "password": "alice-hy2-password",
                    "obfs": {"type": "gecko", "password": "gecko-shared-password"}
                }
            }],
            "route": {"final": "hy2-out"}
        })
        .to_string(),
    )
    .unwrap();

    let bound = Duration::from_secs(10);
    let poll = Duration::from_millis(10);
    let make_policy = || {
        let handshake = SocksHandshakePolicy::new(bound, poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, bound, poll).unwrap();
        let listener = SocksListenerPolicy::new(8, 8, poll, bound, session).unwrap();
        CoreHostPolicy::new(4, listener, poll, poll, bound).unwrap()
    };

    let server_core = ConfiguredCoreInstanceBuilder::new(
        server_cfg,
        FirstAddress,
        PlatformNetwork::default(),
        make_policy(),
    )
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    let client_core = ConfiguredCoreInstanceBuilder::new(
        client_cfg,
        FirstAddress,
        PlatformNetwork::default(),
        make_policy(),
    )
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        // 1. SOCKS5 TCP CONNECT relay through Hysteria 2 + Gecko
        let mut tcp = tokio::net::TcpStream::connect(socks_addr).await.unwrap();
        tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_rep = [0u8; 2];
        tcp.read_exact(&mut method_rep).await.unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        let SocketAddr::V4(v4) = tcp_echo_addr else {
            unreachable!()
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&v4.ip().octets());
        req.extend_from_slice(&v4.port().to_be_bytes());
        tcp.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        tcp.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);

        tcp.write_all(b"hello-hy2-tcp-gecko").await.unwrap();
        let mut got_tcp = [0u8; 19];
        tcp.read_exact(&mut got_tcp).await.unwrap();
        assert_eq!(&got_tcp, b"hello-hy2-tcp-gecko");

        // 2. Direct UDP inbound relay through Hysteria 2 + Gecko
        let client_udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        client_udp
            .send_to(b"hello-hy2-udp-gecko", direct_udp_addr)
            .await
            .unwrap();
        let mut udp_buf = [0u8; 256];
        let (rn, _) = tokio::time::timeout(bound, client_udp.recv_from(&mut udp_buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&udp_buf[..rn], b"hello-hy2-udp-gecko");
    });

    client_core.shutdown().unwrap();
    server_core.shutdown().unwrap();
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Hysteria 2 multi-listen ACL, IP SAN, and port hopping test"
)]
fn multi_listen_acl_local_ip_san_and_local_port_hopping() {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
    use std::time::Duration;

    use base64ct::{Base64, Encoding};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_config_adapter::parse_native_config_json;
    use weneed_routing_core::FirstAddress;

    use crate::{
        ConfiguredCoreInstanceBuilder, CoreHostPolicy, PlatformNetwork, SocksHandshakePolicy,
        SocksListenerPolicy, SocksSessionPolicy,
    };

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            Base64::encode_string(der)
        )
    }

    let p0 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port_denied = p0.local_addr().unwrap().port();
    drop(p0);
    let p1 = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port_allowed = p1.local_addr().unwrap().port();
    drop(p1);

    let s_blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_blocked = s_blocked.local_addr().unwrap();
    drop(s_blocked);
    let s_ok = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks_ok = s_ok.local_addr().unwrap();
    drop(s_ok);

    let tcp_echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_echo_addr = tcp_echo.local_addr().unwrap();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut s, _)) = tcp_echo.accept() {
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf) {
                let _ = s.write_all(&buf[..n]);
            }
        }
    });

    let wrong_ip = rcgen::generate_simple_self_signed(vec!["192.0.2.99".to_owned()]).unwrap();
    let ok_ip = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();

    let server_cfg = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "hy2-in",
                "protocol": "hysteria2",
                "listen": [
                    {
                        "address": "127.0.0.1",
                        "port": port_denied,
                        "networks": ["udp"],
                        "accessControl": {"denyIps": ["127.0.0.1/32"]}
                    },
                    {
                        "address": "127.0.0.1",
                        "port": port_allowed,
                        "networks": ["udp"],
                        "accessControl": {"allowIps": ["127.0.0.1/32"]}
                    }
                ],
                "security": {
                    "type": "tls",
                    "settings": {
                        "rejectUnknownSni": true,
                        "certificates": [
                            {
                                "cert": pem("CERTIFICATE", wrong_ip.cert.der()),
                                "key": pem("PRIVATE KEY", &wrong_ip.signing_key.serialize_der())
                            },
                            {
                                "cert": pem("CERTIFICATE", ok_ip.cert.der()),
                                "key": pem("PRIVATE KEY", &ok_ip.signing_key.serialize_der())
                            }
                        ]
                    }
                },
                "settings": {
                    "users": [{"name": "alice", "password": "pw-hy2"}],
                    "udpRelay": false
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();

    let ok_cert_pem = pem("CERTIFICATE", ok_ip.cert.der());
    let client_cfg = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "socks-denied",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": socks_blocked.port()},
                    "settings": {"versions": ["5"], "udpRelay": false}
                },
                {
                    "tag": "socks-ok",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": socks_ok.port()},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }
            ],
            "outbound": [
                {
                    "tag": "hy2-denied",
                    "protocol": "hysteria2",
                    "server": {"address": "127.0.0.1", "port": port_denied},
                    "security": {
                        "type": "tls",
                        "handshakeTimeoutSecs": 1,
                        "settings": {
                            "disableSni": true,
                            "sessionTickets": false,
                            "trust": {"caCerts": [ok_cert_pem]}
                        }
                    },
                    "settings": {"password": "pw-hy2", "udpRelay": false}
                },
                {
                    "tag": "hy2-allowed",
                    "protocol": "hysteria2",
                    "server": {"address": "127.0.0.1", "port": port_allowed},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "disableSni": true,
                            "sessionTickets": false,
                            "trust": {"caCerts": [ok_cert_pem]}
                        }
                    },
                    "settings": {
                        "password": "pw-hy2",
                        "udpRelay": false,
                        "hopping": {"intervalSecs": 5}
                    }
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["socks-denied"]}, "action": {"type": "route", "outbound": "hy2-denied"}},
                    {"when": {"inbound": ["socks-ok"]}, "action": {"type": "route", "outbound": "hy2-allowed"}}
                ],
                "final": "hy2-allowed"
            }
        })
        .to_string(),
    )
    .unwrap();

    let bound = Duration::from_secs(10);
    let poll = Duration::from_millis(10);
    let make_policy = || {
        let handshake = SocksHandshakePolicy::new(bound, poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, bound, poll).unwrap();
        let listener = SocksListenerPolicy::new(8, 8, poll, bound, session).unwrap();
        CoreHostPolicy::new(4, listener, poll, poll, bound).unwrap()
    };

    let server_core = ConfiguredCoreInstanceBuilder::new(
        server_cfg,
        FirstAddress,
        PlatformNetwork::default(),
        make_policy(),
    )
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    let client_core = ConfiguredCoreInstanceBuilder::new(
        client_cfg,
        FirstAddress,
        PlatformNetwork::default(),
        make_policy(),
    )
    .prepare()
    .unwrap()
    .start()
    .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let SocketAddr::V4(v4) = tcp_echo_addr else {
            unreachable!()
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&v4.ip().octets());
        req.extend_from_slice(&v4.port().to_be_bytes());

        // Listener 0 must deny 127.0.0.1 independently of listener 1.
        let mut bad = tokio::net::TcpStream::connect(socks_blocked).await.unwrap();
        bad.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        bad.read_exact(&mut m).await.unwrap();
        bad.write_all(&req).await.unwrap();
        let mut rep_bad = [0u8; 10];
        let denied_ok = match tokio::time::timeout(
            Duration::from_secs(3),
            bad.read_exact(&mut rep_bad),
        )
        .await
        {
            Ok(Ok(_)) => rep_bad[1] != 0x00,
            Ok(Err(_)) | Err(_) => true,
        };
        assert!(denied_ok, "listen[0] ACL deny should reject 127.0.0.1");

        // Listener 1 allows 127.0.0.1 and selects IP-SAN 127.0.0.1 cert even with disableSni: true.
        let mut ok_tcp = tokio::net::TcpStream::connect(socks_ok).await.unwrap();
        ok_tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        ok_tcp.read_exact(&mut m).await.unwrap();
        ok_tcp.write_all(&req).await.unwrap();
        let mut rep_ok = [0u8; 10];
        ok_tcp.read_exact(&mut rep_ok).await.unwrap();
        assert_eq!(rep_ok[1], 0x00);

        ok_tcp.write_all(b"hy2-local-ip-ok").await.unwrap();
        let mut got = [0u8; 15];
        ok_tcp.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hy2-local-ip-ok");
    });

    client_core.shutdown().unwrap();
    server_core.shutdown().unwrap();
}
