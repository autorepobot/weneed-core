#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "production")]

//! Adversarial E2E and protocol tests for:
//! 1. VLESS Encryption + Vision over outer TLS 1.3 and outer REALITY with outer TCP wire tee:
//!    inner AEAD retires cleanly while outer TLS/REALITY remains active and emits clean outer
//!    `close_notify` with zero trailing bytes in both c2s and s2c.
//! 2. Carried Vision (`Unavailable`) negative tests:
//!    - Config rejects unencrypted Vision on XHTTP, gRPC, and WS.
//!    - Injected `CMD=0x02 Direct` over carried `Unavailable` carriers (XHTTP/gRPC/WS carrier
//!      transforms, `VisionMuxCarrierIo::new_vless_xudp` Mux, and `VisionEncrypted` Mux &
//!      Reverse client/server paths) fails closed without bypassing outer framing.

mod vision_adversarial_support;

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use serde_json::{Value, json};
use weneed_config_adapter::parse_native_config_json;
use weneed_protocols::EncryptedVlessStream;
use weneed_protocols::hooks::VisionMuxCarrierIo;
use weneed_stream_transport::vision_stream::vision_client_halves_with_options;
use weneed_stream_transport::vision_transforms::vision_direction_transforms_with_capability;
use weneed_runtime::VlessRawUploadEnd;
use weneed_vision_core::{FrameEncoder, PaddingParameters, RawBypassCapability, VisionCommand};
use weneed_vless_encryption::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeConfig, ClientHandshakeStart, CryptoRandom,
    PaddingPolicy, PaddingRange, PublicRelayKey, RandomError, RecordCipher, ReuseMode,
    SecretRelayKey, ServerHandshakeConfig, ServerHandshakePrelude, ServerTicketStore,
    X25519_KEY_LEN, XorMode, finish_client_one_rtt, finish_server_one_rtt, open_server_prelude,
    start_client_handshake, x25519_public_key,
};
use zeroize::Zeroizing;

use vision_adversarial_support::{
    CamouflageTlsServer, DirectionalTcpTee, TempDirGuard, TestPki, build_inner_tls13_configs,
    drive_inner_tls13_client, free_v4_port, generate_reality_keypair,
    has_trailing_close_notify_record, parse_tls_records, socks5_connect, spawn_inner_tls13_target,
    start_core_instance,
};

const VLESS_ENC_UUID: &str = "11111111-2222-4333-8444-555555555544";
const VLESS_ENC_USER_BYTES: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x43, 0x33, 0x84, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x44,
];

fn vless_encryption_keypair() -> (String, String) {
    let priv_bytes = [0x42u8; X25519_KEY_LEN];
    let pub_bytes = x25519_public_key(&priv_bytes).expect("derive x25519 public key");
    (
        Base64UrlUnpadded::encode_string(&priv_bytes),
        Base64UrlUnpadded::encode_string(&pub_bytes),
    )
}

fn decryption_json(priv_b64: &str) -> Value {
    json!({
        "scheme": "mlkem768x25519plus",
        "mode": "xorpub",
        "ticketSecs": 60,
        "privateKeys": [priv_b64]
    })
}

fn encryption_json(pub_b64: &str) -> Value {
    json!({
        "scheme": "mlkem768x25519plus",
        "mode": "xorpub",
        "rtt": "1rtt",
        "publicKeys": [pub_b64]
    })
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies VLESS Encryption+Vision over both outer TLS 1.3 and REALITY with full directional wire-tee checks"
)]
fn vless_encryption_plus_vision_retires_inner_aead_and_preserves_outer_tls_close_notify() {
    let dir = TempDirGuard::new("vless_enc_vision_outer_tls_tee");
    let outer_pki = TestPki::generate("VLESS Enc Outer CA");
    let tls_leaf = outer_pki.mint_server_leaf(&["enc-tls.test"]);
    let cam_leaf = outer_pki.mint_server_leaf(&["enc-reality.test"]);
    let camouflage = CamouflageTlsServer::start(&cam_leaf);

    let inner_pki = TestPki::generate("VLESS Enc Inner CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-enc.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    let (enc_priv, enc_pub) = vless_encryption_keypair();
    let short_id = "abcdef0123456789";
    let (real_priv, real_pub) = generate_reality_keypair("enc-reality.test", short_id);

    for use_reality in [false, true] {
        let label = if use_reality { "reality" } else { "tls" };
        let srv_port = free_v4_port();
        let socks_port = free_v4_port();

        let security_srv = if use_reality {
            json!({
                "type": "reality",
                "settings": {
                    "dest": camouflage.addr.to_string(),
                    "serverNames": ["enc-reality.test"],
                    "privateKey": real_priv,
                    "shortIds": [short_id]
                }
            })
        } else {
            json!({
                "type": "tls",
                "settings": {
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "certificates": [{
                        "cert": tls_leaf.cert_pem,
                        "key": tls_leaf.key_pem
                    }]
                }
            })
        };

        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": format!("vless-enc-{label}-in"),
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": srv_port},
                "security": security_srv,
                "settings": {
                    "decryption": decryption_json(&enc_priv),
                    "users": [{"uuid": VLESS_ENC_UUID, "flow": "vision"}]
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let server = start_core_instance(&srv_cfg.to_string(), &dir.0);
        let tee = DirectionalTcpTee::start(SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)));

        let security_cli = if use_reality {
            json!({
                "type": "reality",
                "settings": {
                    "serverName": "enc-reality.test",
                    "publicKey": real_pub,
                    "shortId": short_id,
                    "fingerprint": "chrome"
                }
            })
        } else {
            json!({
                "type": "tls",
                "settings": {
                    "serverName": "enc-tls.test",
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "trust": {"caCerts": [outer_pki.ca_pem]}
                }
            })
        };

        let cli_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "vless-enc-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
                "security": security_cli,
                "settings": {
                    "uuid": VLESS_ENC_UUID,
                    "flow": "vision",
                    "encryption": encryption_json(&enc_pub)
                }
            }],
            "route": {"final": "vless-enc-out"}
        });
        let client = start_core_instance(&cli_cfg.to_string(), &dir.0);

        // Two-flight inner TLS 1.3 exchange so inner AEAD transitions to direct XOR/raw bypass
        // while outer TLS / REALITY remains intact and emits clean outer close_notify.
        let (target_addr, target_handle) =
            spawn_inner_tls13_target(Arc::clone(&inner_srv_cfg), true);
        let tcp = socks5_connect(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
            target_addr,
        );
        drive_inner_tls13_client(
            tcp,
            Arc::clone(&inner_cli_cfg),
            "inner-enc.test",
            true,
            Duration::from_millis(200),
        );
        target_handle.join().expect("inner target joined");

        let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
        let cli_ctrl = client.control();
        let _ = client.shutdown().expect("client shutdown");
        let client_records = cli_ctrl.drain_native_raw_socks_sessions();
        let srv_ctrl = server.control();
        let _ = server.shutdown().expect("server shutdown");
        drop(tee);

        // Outer wire must be valid contiguous outer TLS records ending cleanly with outer close_notify (23:19),
        // with zero trailing bytes and NO raw inner TLS record bypass of the outer TLS/REALITY layer.
        let c2s_recs = parse_tls_records(&sessions[0].c2s)
            .unwrap_or_else(|e| panic!("{label} c2s outer TLS records invalid: {e}"));
        let s2c_recs = parse_tls_records(&sessions[0].s2c)
            .unwrap_or_else(|e| panic!("{label} s2c outer TLS records invalid: {e}"));
        assert!(
            !c2s_recs.is_empty() && !s2c_recs.is_empty(),
            "{label} outer wire must contain outer TLS records"
        );
        assert!(
            has_trailing_close_notify_record(&sessions[0].c2s),
            "{label} VLESS Encryption+Vision must emit clean outer TLS close_notify on c2s"
        );
        assert!(
            has_trailing_close_notify_record(&sessions[0].s2c),
            "{label} VLESS Encryption+Vision must emit clean outer TLS close_notify on s2c"
        );

        // Verify server observations: inner encryption direct committed, outer TLS stayed active!
        let srv_snap = srv_ctrl
            .native_vless_server_snapshot()
            .expect("server snapshot");
        assert_eq!(srv_snap.sessions_completed, 1);
        assert_eq!(
            (
                srv_snap.close_notify_received,
                srv_snap.close_notify_sent,
                srv_snap.tcp_write_shutdowns
            ),
            (1, 1, 1),
            "{label} outer TLS/REALITY must emit and receive outer close_notify cleanly"
        );
        assert_eq!(
            srv_snap.encryption_direct_read_committed, 1,
            "{label} inner VLESS Encryption read direct must commit"
        );
        assert_eq!(
            srv_snap.encryption_direct_write_committed, 1,
            "{label} inner VLESS Encryption write direct must commit"
        );
        if let Some(reality_snap) = &srv_snap.reality {
            assert_eq!(
                (
                    reality_snap.direct_read_committed,
                    reality_snap.direct_write_committed
                ),
                (0, 0),
                "outer REALITY must never enter direct bypass when VLESS Encryption is active"
            );
        }

        // Verify client observations: inner encryption direct committed, outer upload ended with TlsCloseNotifyFlushed.
        assert_eq!(client_records.len(), 1);
        assert!(
            client_records[0].report.io.encryption_direct_read_committed
                && client_records[0].report.io.encryption_direct_write_committed,
            "{label} client must commit inner encryption direct on both directions"
        );
        assert!(
            !client_records[0].report.io.reality_direct_read_committed
                && !client_records[0].report.io.reality_direct_write_committed,
            "{label} client must NOT bypass outer TLS/REALITY when VLESS Encryption is active"
        );
        assert!(
            matches!(
                client_records[0].report.upload_end,
                Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
            ),
            "{label} client upload_end must be TlsCloseNotifyFlushed, got {:?}",
            client_records[0].report.upload_end
        );
    }
}

struct DetRng(u64);

impl CryptoRandom for DetRng {
    fn fill(&mut self, output: &mut [u8]) -> Result<(), RandomError> {
        for b in output {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (self.0 >> 56) as u8;
        }
        Ok(())
    }
}

fn establish_test_vless_crypto_pair() -> (
    weneed_vless_encryption::EstablishedCrypto,
    weneed_vless_encryption::EstablishedCrypto,
    Vec<u8>,
) {
    const ENCRYPTED_LENGTH_LEN: usize = 18;
    let secret = Zeroizing::new([0x53u8; X25519_KEY_LEN]);
    let public = x25519_public_key(&secret).expect("derive public key");
    let padding = PaddingPolicy::new(
        vec![PaddingRange::new(100, 35, 35).expect("padding range")],
        Vec::new(),
    )
    .expect("padding policy");
    let cli_cfg = ClientHandshakeConfig::new(
        vec![PublicRelayKey::X25519(public)],
        XorMode::Native,
        ReuseMode::ZeroRtt,
        Some(padding.clone()),
        RecordCipher::ChaCha20Poly1305,
    )
    .expect("client handshake config");
    let srv_cfg = ServerHandshakeConfig::new(
        vec![SecretRelayKey::X25519(secret)],
        XorMode::Native,
        60,
        Some(61),
        Some(padding),
    )
    .expect("server handshake config");
    let mut rng = DetRng(0xCAFE_BABE_1234_5678);
    let mut tickets = ServerTicketStore::new();
    let start = start_client_handshake(&cli_cfg, None, 10, &mut rng).expect("start client handshake");
    let ClientHandshakeStart::OneRtt { flight, pending } = start else {
        panic!("expected OneRtt handshake start");
    };
    let hello = flight.bytes().to_vec();
    let relay_end = srv_cfg.iv_and_relays_len().expect("relay len");
    let length_end = relay_end + ENCRYPTED_LENGTH_LEN;
    let prelude = open_server_prelude(
        &srv_cfg,
        &hello[..relay_end],
        &hello[relay_end..length_end],
    )
    .expect("open server prelude");
    let encrypted_pfs_end = length_end + prelude.next_ciphertext_len();
    let ServerHandshakePrelude::OneRtt(server_pending) = prelude else {
        panic!("expected OneRtt server prelude");
    };
    let server_result = finish_server_one_rtt(
        &srv_cfg,
        server_pending,
        &hello[length_end..encrypted_pfs_end],
        &mut tickets,
        10,
        &mut DetRng(0xFEDC_BA98_7654_3210),
    )
    .expect("finish server one-rtt");
    let client_padding = server_result.client_padding();
    let padding_body_len = client_padding
        .open_length(&hello[encrypted_pfs_end..encrypted_pfs_end + ENCRYPTED_LENGTH_LEN])
        .expect("open padding length");
    client_padding
        .authenticate_body(
            padding_body_len,
            &hello[encrypted_pfs_end + ENCRYPTED_LENGTH_LEN..],
        )
        .expect("authenticate client padding");
    let response = server_result.flight().bytes().to_vec();
    let client_result =
        finish_client_one_rtt(pending, &response[..CLIENT_ONE_RTT_SERVER_PREFIX_LEN], 10)
            .expect("finish client one-rtt");
    let (client_crypto, _) = client_result.into_parts();
    let (_, server_crypto, _) = server_result.into_parts();
    (
        client_crypto,
        server_crypto,
        response[CLIENT_ONE_RTT_SERVER_PREFIX_LEN..].to_vec(),
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E negative matrix verifies Carried Vision Unavailable across XHTTP, gRPC, WS, Mux, and Reverse"
)]
fn carried_vision_unavailable_rejects_injected_direct_over_xhttp_grpc_ws_mux_and_reverse() {
    // 1. Config validator rejects unencrypted Vision on carried non-TCP transports (XHTTP, gRPC, WS).
    let outer_pki = TestPki::generate("Carried Vision CA");
    let outer_leaf = outer_pki.mint_server_leaf(&["carried.test"]);
    for transport in [
        json!({"type": "ws", "settings": {"path": "/ws"}}),
        json!({"type": "grpc", "settings": {"serviceName": "TunService"}}),
        json!({"type": "xhttp", "settings": {"path": "/xhttp", "mode": "stream-one"}}),
    ] {
        let bad_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "carried-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 18490},
                "transport": transport,
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{
                            "cert": outer_leaf.cert_pem,
                            "key": outer_leaf.key_pem
                        }]
                    }
                },
                "settings": {
                    "users": [{"uuid": VLESS_ENC_UUID, "flow": "vision"}]
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(
            parse_native_config_json(&bad_cfg.to_string()).is_err(),
            "unencrypted Vision over carried transport {transport} must be rejected at config validation"
        );
    }

    // 2. Carried Vision Unavailable transform rejects injected CMD=0x02 with UnsupportedDirect.
    let mut encoder = FrameEncoder::new(VLESS_ENC_USER_BYTES);
    let prep = encoder
        .prepare(b"injected-carried-direct", 0, VisionCommand::Direct)
        .expect("prepare CMD=0x02 frame");
    let op = prep.operation();
    let injected_direct_frame = prep.into_bytes();
    encoder.complete_write(op).expect("complete CMD=0x02 frame");

    let (mut unavailable_uplink, _downlink) = vision_direction_transforms_with_capability(
        VLESS_ENC_USER_BYTES,
        RawBypassCapability::Unavailable,
    );
    let push_err = unavailable_uplink
        .push(&injected_direct_frame)
        .expect_err("Unavailable carried Vision uplink must reject injected CMD=0x02");
    assert!(
        format!("{push_err:?}").contains("UnsupportedDirect"),
        "expected UnsupportedDirect error, got {push_err:?}"
    );

    // 3. Server Mux carrier (`VisionMuxCarrierIo::new_vless_xudp`) rejects injected CMD=0x02.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current-thread tokio runtime");
    rt.block_on(async {
        use tokio::io::AsyncReadExt as _;
        let (_client_side, server_side) = tokio::io::duplex(4096);
        let (rd, wr) = tokio::io::split(server_side);
        let mut mux_carrier = VisionMuxCarrierIo::new_vless_xudp(
            rd,
            wr,
            injected_direct_frame.clone(),
            VLESS_ENC_USER_BYTES,
            PaddingParameters::default(),
        );
        let mut out = [0u8; 64];
        let err = mux_carrier
            .read(&mut out)
            .await
            .expect_err("VisionMuxCarrierIo::new_vless_xudp must fail closed on injected CMD=0x02");
        assert!(
            err.to_string().contains("Direct") || err.to_string().contains("direct"),
            "unexpected mux rejection error: {err:?}"
        );
    });

    // 4. Client `VisionEncrypted` Mux & Reverse (`EncryptedVlessStream::new_no_direct`) fail closed
    // when a malicious peer injects `CMD=0x02 Direct` inside authenticated VLESS-encrypted records.
    let (client_crypto, server_crypto, server_pad) = establish_test_vless_crypto_pair();
    let mut server_sender = EncryptedVlessStream::new(Vec::<u8>::new(), server_crypto)
        .expect("server encrypted sender");
    server_sender
        .write_all(&injected_direct_frame)
        .expect("seal injected CMD=0x02 frame");
    server_sender.flush().expect("flush server encrypted sender");
    let mut encrypted_wire = server_pad;
    encrypted_wire.extend_from_slice(server_sender.get_ref());

    let client_mux_or_reverse = EncryptedVlessStream::new_no_direct(
        (std::io::Cursor::new(encrypted_wire), Vec::<u8>::new()),
        client_crypto,
    )
    .expect("client no-direct encrypted stream");
    let (enc_r, enc_w, ()) = client_mux_or_reverse
        .try_split_with(|(r, w)| Ok::<_, std::convert::Infallible>((r, w, ())))
        .expect("split no-direct encrypted stream");
    let (mut vision_r, _vision_w, _cls) = vision_client_halves_with_options(
        enc_r,
        enc_w,
        VLESS_ENC_USER_BYTES,
        PaddingParameters::default(),
        false,
    );
    let mut out = [0u8; 64];
    let err = vision_r
        .read(&mut out)
        .expect_err("VisionEncrypted Mux/Reverse client must reject injected CMD=0x02 fail-closed");
    assert!(
        err.to_string().contains("Direct")
            || err.to_string().contains("direct")
            || err.to_string().contains("Unsupported"),
        "expected UnsupportedDirect error on VisionEncrypted Mux/Reverse client, got {err:?}"
    );

    // 5. Real `CoreInstance` server with VLESS Encryption + Vision over outer TLS 1.3 receives a
    // malicious `Command::Mux` request carrying an injected `CMD=0x02 Direct` Vision frame:
    // server must reject fail-closed without corrupting outer TLS shutdown!
    let dir = TempDirGuard::new("carried_vision_mux_server_e2e");
    let (enc_priv, enc_pub) = vless_encryption_keypair();
    let srv_port = free_v4_port();
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-enc-mux-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "certificates": [{
                        "cert": outer_leaf.cert_pem,
                        "key": outer_leaf.key_pem
                    }]
                }
            },
            "settings": {
                "decryption": decryption_json(&enc_priv),
                "users": [{"uuid": VLESS_ENC_UUID, "flow": "vision"}]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);

    let srv_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port));
    let cli_tls_cfg = vision_adversarial_support::build_outer_tls_client_config(&outer_pki, true);
    let tcp = vision_adversarial_support::connect_tcp_with_retry(srv_addr, Duration::from_secs(5));
    let cli_conn = rustls::ClientConnection::new(
        cli_tls_cfg,
        rustls::pki_types::ServerName::try_from("carried.test".to_owned()).expect("SNI"),
    )
    .expect("outer TLS client conn");
    let mut tls = rustls::StreamOwned::new(cli_conn, tcp);

    let mut enc_pub_bytes = [0u8; X25519_KEY_LEN];
    Base64UrlUnpadded::decode(&enc_pub, &mut enc_pub_bytes).expect("decode enc pub");
    let cli_hs_cfg = ClientHandshakeConfig::new(
        vec![PublicRelayKey::X25519(enc_pub_bytes)],
        XorMode::XorPublic,
        ReuseMode::OneRtt,
        Some(
            PaddingPolicy::new(
                vec![PaddingRange::new(100, 35, 35).expect("pad")],
                Vec::new(),
            )
            .expect("pad policy"),
        ),
        RecordCipher::Aes256Gcm,
    )
    .expect("cli hs cfg");
    let mut rng = DetRng(0x1357_9BDF_2468_ACE0);
    let ClientHandshakeStart::OneRtt { flight, pending } =
        start_client_handshake(&cli_hs_cfg, None, 10, &mut rng).expect("start hs")
    else {
        panic!("expected OneRtt");
    };
    tls.write_all(flight.bytes()).expect("send VLESS enc prelude");
    tls.flush().expect("flush VLESS enc prelude");

    let mut server_prefix = [0u8; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
    tls.read_exact(&mut server_prefix)
        .expect("read VLESS enc 1-RTT server prefix");
    let (established, _) = finish_client_one_rtt(pending, &server_prefix, 10)
        .expect("finish client 1-RTT")
        .into_parts();
    let mut enc_stream =
        EncryptedVlessStream::new(tls, established).expect("wrap outer TLS in EncryptedVlessStream");

    // VLESS v0 Request Header for Command::Mux (0x03) with xtls-rprx-vision protobuf addon:
    // version(1)=0x00 || uuid(16) || addons_len(1) || addons || cmd(1)=0x03
    let vision_addon = b"\x0a\x10xtls-rprx-vision";
    let mut mux_req = Vec::with_capacity(1 + 16 + 1 + vision_addon.len() + 1 + injected_direct_frame.len());
    mux_req.push(0x00);
    mux_req.extend_from_slice(&VLESS_ENC_USER_BYTES);
    mux_req.push(u8::try_from(vision_addon.len()).expect("addon len fits u8"));
    mux_req.extend_from_slice(vision_addon);
    mux_req.push(0x03); // Command::Mux
    mux_req.extend_from_slice(&injected_direct_frame);
    enc_stream
        .write_all(&mux_req)
        .expect("write Mux header + injected CMD=0x02 frame");
    enc_stream.flush().expect("flush Mux header + injected CMD=0x02");

    // Read VLESS response header (2 bytes: 0x00, 0x00), then server must fail closed and close
    // the stream on the injected CMD=0x02 over Mux!
    let mut vless_resp = [0u8; 2];
    if enc_stream.read_exact(&mut vless_resp).is_ok() {
        assert_eq!(vless_resp, [0x00, 0x00]);
        let mut after = [0u8; 64];
        let res = enc_stream.read(&mut after);
        assert!(
            matches!(res, Ok(0) | Err(_)),
            "server must close Mux session fail-closed after injected CMD=0x02, got {res:?}"
        );
    }
    drop(enc_stream);

    let srv_ctrl = server.control();
    let srv_report = server.shutdown().expect("server shutdown");
    assert!(
        srv_report.cleanup_failures().is_empty(),
        "server cleanup failures: {:?}",
        srv_report.cleanup_failures()
    );
    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    assert_eq!(
        srv_snap.encryption_direct_read_committed, 0,
        "injected CMD=0x02 over VisionEncrypted Mux must NEVER commit encryption direct read"
    );
    assert_eq!(
        srv_snap.encryption_direct_write_committed, 0,
        "injected CMD=0x02 over VisionEncrypted Mux must NEVER commit encryption direct write"
    );
}
