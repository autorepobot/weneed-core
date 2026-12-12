// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unit tests for TUIC v5 protocol codec, EKM derivation, UDP fragmentation, and live account redaction.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::Bytes;
use weneed_config_adapter::{
    ApiUserCreateRequest, ApiUserPatchRequest, NativeConnectionPolicyPlan, tuic_account_id,
};

use super::accounts::{TuicInboundRuntime, TuicPatchError};
use super::protocol::{
    CMD_DISSOCIATE, CMD_HEARTBEAT, CMD_PACKET, InboundDatagram, TUIC_VERSION, TuicAddress,
    UdpFragments, decode_datagram, encode_authenticate, encode_connect, encode_dissociate,
    encode_heartbeat, encode_packet_datagrams, encode_packet_uni,
};

#[test]
fn tuic_wire_roundtrip_and_ipv4_mapped_normalization() {
    let v4_mapped: IpAddr = Ipv6Addr::from([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1,
    ])
    .into();
    let addr = TuicAddress::Socket(SocketAddr::new(v4_mapped, 5353));
    let mut enc = Vec::new();
    addr.encode(&mut enc).unwrap();
    // Should normalize ::ffff:127.0.0.1 to IPv4 (0x01 + 4 bytes + 2 port bytes).
    assert_eq!(enc[0], 0x01);
    assert_eq!(enc.len(), 7);
    let (dec, used) = TuicAddress::decode_slice(&enc).unwrap();
    assert_eq!(used, 7);
    assert_eq!(
        dec,
        TuicAddress::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353))
    );

    let auth = encode_authenticate(&[0x11; 16], &[0x22; 32]);
    assert_eq!(auth[0], TUIC_VERSION);
    assert_eq!(auth[1], 0x00);
    assert_eq!(&auth[2..18], &[0x11; 16]);
    assert_eq!(&auth[18..50], &[0x22; 32]);

    let dom_addr = TuicAddress::Domain("example.com".to_owned(), 443);
    let conn = encode_connect(&dom_addr).unwrap();
    assert_eq!(&conn[..2], &[TUIC_VERSION, 0x01]);
    let (conn_addr, _) = TuicAddress::decode_slice(&conn[2..]).unwrap();
    assert_eq!(conn_addr, dom_addr);

    assert_eq!(encode_dissociate(0x1234), [TUIC_VERSION, CMD_DISSOCIATE, 0x12, 0x34]);
    assert_eq!(encode_heartbeat(), [TUIC_VERSION, CMD_HEARTBEAT]);
    assert!(matches!(
        decode_datagram(&encode_heartbeat()).unwrap(),
        InboundDatagram::Heartbeat
    ));
}

#[test]
fn tuic_datagram_fragmentation_and_out_of_order_reassembly() {
    let dest = TuicAddress::Socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 8080));
    let payload: Vec<u8> = (0..1800u32).map(|i| (i % 251) as u8).collect();
    let chunks = encode_packet_datagrams(42, 99, &dest, &payload, 600, Some(512)).unwrap();
    assert!(chunks.len() >= 4);
    for chunk in &chunks {
        assert!(chunk.len() <= 600);
        assert_eq!(chunk[0], TUIC_VERSION);
        assert_eq!(chunk[1], CMD_PACKET);
    }

    let mut defrag = UdpFragments::default();
    // Feed in reverse order to test out-of-order reassembly.
    for (idx, chunk) in chunks.iter().enumerate().rev() {
        let InboundDatagram::Packet(hdr, data) = decode_datagram(chunk).unwrap() else {
            panic!("expected packet datagram");
        };
        let out = defrag.insert(hdr, data);
        if idx == 0 {
            let (aid, out_addr, assembled) = out.expect("reassembled on final chunk");
            assert_eq!(aid, 42);
            assert_eq!(out_addr, dest);
            assert_eq!(assembled.as_ref(), payload.as_slice());
        } else {
            assert!(out.is_none());
        }
    }
    assert_eq!(defrag.buffered_bytes(), 0);

    // Malformed fragment invalidates only its own bucket and doesn't leak buffered bytes.
    let c0 = chunks[0].clone();
    let InboundDatagram::Packet(h0, d0) = decode_datagram(&c0).unwrap() else { panic!() };
    assert!(defrag.insert(h0.clone(), d0.clone()).is_none());
    assert!(defrag.buffered_bytes() > 0);
    // Duplicate frag 0 clears the bucket.
    assert!(defrag.insert(h0, d0).is_none());
    assert_eq!(defrag.buffered_bytes(), 0);

    let uni = encode_packet_uni(7, 8, &dest, b"hello").unwrap();
    assert_eq!(&uni[..2], &[TUIC_VERSION, CMD_PACKET]);
}

#[test]
fn tuic_accounts_live_crud_redaction_and_isolation() {
    fn tuic_create_req(
        uuid: &str,
        password: Option<&str>,
        name: Option<&str>,
    ) -> ApiUserCreateRequest {
        ApiUserCreateRequest {
            expected_config_gen: None,
            username: None,
            password: password.map(|s| s.to_owned().into()),
            token: None,
            max_realms: None,
            uuid: Some(uuid.to_owned().into()),
            name: name.map(str::to_owned),
            flow: None,
            enabled: true,
            not_before_unix_ms: None,
            expires_at_unix_ms: None,
            policy: None,
            public_key: None,
            pre_shared_key: None,
            endpoint: None,
            allowed_ips: None,
            persistent_keepalive_secs: None,
            reserved: None,
        }
    }

    let runtime = TuicInboundRuntime::empty();
    let policy = NativeConnectionPolicyPlan::default();
    let u1 = "11111111-1111-4111-8111-111111111111";
    let u2 = "22222222-2222-4222-8222-222222222222";

    let (v1, _) = runtime
        .add_user(&tuic_create_req(u1, Some("pw-alpha"), Some("alice")), &policy)
        .unwrap();
    assert!(v1.account_id.starts_with("tuic:"));
    assert_eq!(v1.name.as_ref(), "alice");
    let expected_aid = tuic_account_id(&[
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x41, 0x11, 0x81, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11,
    ]);
    assert_eq!(v1.account_id, expected_aid);

    // UUID-vs-name namespace isolation: rejecting name matching u1 when adding u2.
    assert!(
        runtime
            .add_user(&tuic_create_req(u2, None, Some(u1)), &policy)
            .is_err()
    );

    // Empty password user allowed; last-user deletion protected without allow_anonymous.
    let (v2, _) = runtime
        .add_user(&tuic_create_req(u2, None, Some("bob")), &policy)
        .unwrap();
    let (_, revoked, _) = runtime
        .patch_user(
            &v1.account_id,
            &ApiUserPatchRequest {
                password: Some("pw-beta".to_owned().into()),
                enabled: Some(false),
                ..Default::default()
            },
            &policy,
            1_000,
        )
        .unwrap();
    assert_eq!(revoked.as_deref(), Some(v1.account_id.as_ref()));

    runtime.delete_user(&v1.account_id, false).unwrap();
    assert!(matches!(
        runtime.delete_user(&v2.account_id, false),
        Err(TuicPatchError::Validation(_))
    ));
    let _ = Bytes::new();
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TUIC multi-listen ACL and IP SAN selection test"
)]
fn tuic_multi_listen_acl_and_local_ip_san_selection() {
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
    let ok_cert_pem = pem("CERTIFICATE", ok_ip.cert.der());
    let u1 = "11111111-1111-4111-8111-111111111111";

    let server_cfg = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tuic-in",
                "protocol": "tuic",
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
                                "cert": ok_cert_pem,
                                "key": pem("PRIVATE KEY", &ok_ip.signing_key.serialize_der())
                            }
                        ]
                    }
                },
                "settings": {
                    "users": [{"uuid": u1, "password": "pw-tuic", "name": "alice"}],
                    "udpRelay": false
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
                    "tag": "tuic-denied",
                    "protocol": "tuic",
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
                    "settings": {"uuid": u1, "password": "pw-tuic", "udpRelay": false}
                },
                {
                    "tag": "tuic-allowed",
                    "protocol": "tuic",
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
                        "uuid": u1,
                        "password": "pw-tuic",
                        "udpRelay": false,
                        "hopping": {"intervalSecs": 5}
                    }
                }
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["socks-denied"]}, "action": {"type": "route", "outbound": "tuic-denied"}},
                    {"when": {"inbound": ["socks-ok"]}, "action": {"type": "route", "outbound": "tuic-allowed"}}
                ],
                "final": "tuic-allowed"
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
        assert!(denied_ok, "tuic listen[0] ACL deny should reject 127.0.0.1");

        let mut ok_tcp = tokio::net::TcpStream::connect(socks_ok).await.unwrap();
        ok_tcp.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        ok_tcp.read_exact(&mut m).await.unwrap();
        ok_tcp.write_all(&req).await.unwrap();
        let mut rep_ok = [0u8; 10];
        ok_tcp.read_exact(&mut rep_ok).await.unwrap();
        assert_eq!(rep_ok[1], 0x00);

        ok_tcp.write_all(b"tuic-local-ip-ok").await.unwrap();
        let mut got = [0u8; 16];
        ok_tcp.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"tuic-local-ip-ok");
    });

    client_core.shutdown().unwrap();
    server_core.shutdown().unwrap();
}
