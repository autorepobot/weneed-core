// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{
    GeneralQuicLimits, NativeBbrProfile, NativeQuicCongestion, NativeQuicGeneralPlan,
    StreamSecurityPlan, parse_native_config_json,
};
use weneed_reality_server_flight::CancellationToken;

use crate::PlatformNetwork;
use crate::plain_vless_server::PlainVlessServerPolicy;
use crate::raw_server_async_observe::RawServerAsyncObserver;
use crate::vless_quic::{
    client::{Client as VlessQuicClient, ClientRegistry, Dial},
    server::{self as quic_server, Config as VlessQuicServerConfig},
    transport_config_with_quic_plan,
};

const DRAIN: Duration = Duration::from_secs(10);
const TEST_UUID: &str = "1b7e5c31-9811-40d4-94a3-702c27622222";

struct TestPki {
    cert_pem: String,
    key_pem: String,
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    use base64ct::{Base64, Encoding as _};
    use std::fmt::Write as _;

    let b64 = Base64::encode_string(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 ascii"));
        out.push('\n');
    }
    let _ = writeln!(out, "-----END {label}-----");
    out
}

fn make_ecdsa_pki() -> TestPki {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA issuer");

    let srv_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("srv key");
    let mut srv_params = CertificateParams::new(vec!["localhost".to_owned()]).expect("srv params");
    srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf = srv_params.signed_by(&srv_key, &issuer).expect("sign leaf");

    TestPki {
        cert_pem: der_to_pem("CERTIFICATE", leaf.der().as_ref()),
        key_pem: der_to_pem("PRIVATE KEY", &srv_key.serialize_der()),
    }
}

fn build_pair_config(
    pki: &TestPki,
    protocol: &str,
    general_gso: bool,
    inbound_quic: &Value,
    outbound_quic: &Value,
    fingerprint: &str,
) -> weneed_config_adapter::CoreConfigPlan {
    let in_settings = match protocol {
        "vless" => json!({"users": [{"uuid": TEST_UUID}]}),
        "trojan" => json!({"users": [{"password": "s19-trojan-pw"}]}),
        other => panic!("unsupported test protocol {other}"),
    };
    let out_settings = match protocol {
        "vless" => json!({"uuid": TEST_UUID}),
        "trojan" => json!({"password": "s19-trojan-pw"}),
        other => panic!("unsupported test protocol {other}"),
    };
    let doc = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "quic": {"gso": general_gso}
        },
        "inbound": [{
            "tag": "quic-in",
            "protocol": protocol,
            "listen": {"address": "127.0.0.1", "port": 29400},
            "transport": {"type": "quic", "settings": inbound_quic},
            "security": {
                "type": "tls",
                "settings": {"certificates": [{"cert": pki.cert_pem, "key": pki.key_pem}]}
            },
            "settings": in_settings
        }],
        "outbound": [{
            "tag": "quic-out",
            "protocol": protocol,
            "server": {"address": "127.0.0.1", "port": 29400},
            "transport": {"type": "quic", "settings": outbound_quic},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "localhost",
                    "fingerprint": fingerprint,
                    "insecure": true
                }
            },
            "settings": out_settings
        }],
        "route": {"final": "quic-out"}
    });
    parse_native_config_json(&doc.to_string()).expect("parse native pair config")
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end verification of congestion factory, transport_config_with_quic_plan, client/server effective GSO, disableStatelessReset, and Chrome Parrot"
)]
fn transport_config_and_endpoints_wire_congestion_mtu_gso_and_reset() {
    let pki = make_ecdsa_pki();

    // 1. Congestion factory outputs for all 4 algorithms (works with transport-quic alone!).
    let now = Instant::now();
    let bbr_ctrl = weneed_quic_transport::congestion_factory(&NativeQuicCongestion::Bbr {
        profile: NativeBbrProfile::Aggressive,
        initial_cwnd_packets: NonZeroU32::new(48).expect("48"),
    })
    .build(now, 1200);
    assert_eq!(bbr_ctrl.initial_window(), 48 * 1200);

    let brutal_ctrl = weneed_quic_transport::congestion_factory(&NativeQuicCongestion::Brutal {
        up_mbps: NonZeroU64::new(80).expect("80"),
        disable_loss_compensation: true,
    })
    .build(now, 1200);
    assert_eq!(brutal_ctrl.metrics().pacing_rate, Some(80_000_000));

    let _cubic_ctrl = weneed_quic_transport::congestion_factory(&NativeQuicCongestion::Cubic)
        .build(now, 1200);
    let _reno_ctrl = weneed_quic_transport::congestion_factory(&NativeQuicCongestion::Reno)
        .build(now, 1200);

    // 2. transport_config_with_quic_plan wires initial_mtu, effective_gso, and congestion_controller_factory.
    let parsed = build_pair_config(
        &pki,
        "vless",
        true,
        &json!({
            "congestion": {"type": "brutal", "upMbps": 120, "disableLossCompensation": true},
            "initialPacketSizeBytes": 1400,
            "gso": false,
            "disableStatelessReset": true
        }),
        &json!({
            "congestion": {"type": "bbr", "bbrProfile": "conservative", "initialCwndPackets": 24},
            "initialPacketSizeBytes": 1350,
            "gso": false
        }),
        "rustls",
    );
    let in_stream = parsed.inbounds()[0].stream().expect("in stream");
    let out_stream = parsed.outbounds()[0].stream().expect("out stream");
    let in_plan = in_stream.quic().expect("in quic");
    let out_plan = out_stream.quic().expect("out quic");

    let (srv_tc, _) = transport_config_with_quic_plan(
        true,
        in_plan,
        NativeQuicGeneralPlan { gso: true, ecn: true },
        GeneralQuicLimits::default(),
        0,
    );
    let srv_dbg = format!("{srv_tc:?}");
    assert!(srv_dbg.contains("initial_mtu: 1400"), "{srv_dbg}");
    assert!(srv_dbg.contains("enable_segmentation_offload: false"), "{srv_dbg}");

    let (cli_tc, _) = transport_config_with_quic_plan(
        false,
        out_plan,
        NativeQuicGeneralPlan { gso: true, ecn: true },
        GeneralQuicLimits::default(),
        0,
    );
    let cli_dbg = format!("{cli_tc:?}");
    assert!(cli_dbg.contains("initial_mtu: 1350"), "{cli_dbg}");
    assert!(cli_dbg.contains("enable_segmentation_offload: false"), "{cli_dbg}");

    // 3. Server Config & Client propagate effective_gso = general.gso && node.gso & disable_stateless_reset.
    let StreamSecurityPlan::Tls(srv_tls_plan) = in_stream.security() else {
        panic!("expected server TLS");
    };
    let srv_tls = weneed_tls_certs::raw_tls_config::prepared_server(srv_tls_plan.raw_server().expect("raw srv"))
        .expect("prep server tls");
    let policy = PlainVlessServerPolicy::new(16, 16, Duration::from_millis(20)).expect("policy");
    let srv_cfg = VlessQuicServerConfig::new_with_quic_and_limits(
        srv_tls,
        in_plan,
        policy,
        true,
        None,
        NativeQuicGeneralPlan { gso: true, ecn: true },
        GeneralQuicLimits::default(),
        0,
        None,
    )
    .expect("server config");
    assert!(!srv_cfg.quic_general().gso, "node gso: false must tighten server socket gso");
    assert!(srv_cfg.disable_stateless_reset(), "server config must store disable_stateless_reset");
    let base_dbg = format!("{:?}", srv_cfg.base_transport());
    assert!(base_dbg.contains("initial_mtu: 1400"), "{base_dbg}");
    assert!(base_dbg.contains("enable_segmentation_offload: false"), "{base_dbg}");

    let StreamSecurityPlan::Tls(cli_tls_plan) = out_stream.security() else {
        panic!("expected client TLS");
    };
    let cli = VlessQuicClient::prepare_with_quic_limits(
        out_plan,
        cli_tls_plan.raw_client().expect("raw cli"),
        NativeQuicGeneralPlan { gso: true, ecn: true },
        GeneralQuicLimits::default(),
    )
    .expect("client prepare");
    assert!(!cli.quic_general().gso, "node gso: false must tighten client socket gso");
    assert!(!cli.quinn_client_config().is_chrome_parrot());

    // 4. Chrome Parrot preserves client congestion + effective_gso while enabling chrome_parrot.
    let parsed_chrome = build_pair_config(
        &pki,
        "trojan",
        true,
        &json!({}),
        &json!({
            "congestion": {"type": "brutal", "upMbps": 100},
            "initialPacketSizeBytes": 1350,
            "gso": false
        }),
        "chrome",
    );
    let chrome_stream = parsed_chrome.outbounds()[0].stream().expect("chrome stream");
    let StreamSecurityPlan::Tls(chrome_tls) = chrome_stream.security() else {
        panic!("expected chrome TLS");
    };
    let cli_chrome = VlessQuicClient::prepare_with_quic_limits(
        chrome_stream.quic().expect("chrome quic"),
        chrome_tls.raw_client().expect("raw cli"),
        NativeQuicGeneralPlan { gso: true, ecn: true },
        GeneralQuicLimits::default(),
    )
    .expect("chrome client prepare");
    assert!(cli_chrome.quinn_client_config().is_chrome_parrot());
    assert!(!cli_chrome.quic_general().gso);
}

#[allow(
    clippy::too_many_lines,
    reason = "live loopback helper starts QUIC server, dials client, verifies full echo roundtrip, and checks clean shutdown"
)]
async fn run_echo_roundtrip(
    pki: &TestPki,
    protocol: &str,
    general_gso: bool,
    inbound_quic: &Value,
    outbound_quic: &Value,
    fingerprint: &str,
    payload: &[u8],
) {
    let parsed = build_pair_config(
        pki,
        protocol,
        general_gso,
        inbound_quic,
        outbound_quic,
        fingerprint,
    );
    let in_stream = parsed.inbounds()[0].stream().expect("in stream");
    let out_stream = parsed.outbounds()[0].stream().expect("out stream");
    let StreamSecurityPlan::Tls(srv_tls_plan) = in_stream.security() else {
        panic!("expected server TLS");
    };
    let StreamSecurityPlan::Tls(cli_tls_plan) = out_stream.security() else {
        panic!("expected client TLS");
    };
    let srv_tls = weneed_tls_certs::raw_tls_config::prepared_server(srv_tls_plan.raw_server().expect("raw srv"))
        .expect("prep srv tls");
    let policy = PlainVlessServerPolicy::new(16, 16, Duration::from_millis(20)).expect("policy");
    let srv_cfg = VlessQuicServerConfig::new_with_quic_and_limits(
        srv_tls,
        in_stream.quic().expect("in quic"),
        policy,
        true,
        None,
        parsed.quic(),
        GeneralQuicLimits::default(),
        0,
        None,
    )
    .expect("srv cfg");

    let std_listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp");
    let srv_addr = std_listener.local_addr().expect("local addr");
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let observer = RawServerAsyncObserver::new(16, 16);

    let srv_task = tokio::spawn(async move {
        quic_server::serve_accepted_streams(
            std_listener,
            srv_cfg,
            policy,
            DRAIN,
            srv_cancel,
            observer,
            |mut stream, _peer, mut permits, _at, _cancel| async move {
                permits.release_handshake();
                let mut buf = vec![0u8; 8192];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            },
        )
        .await
    });

    let cli = VlessQuicClient::prepare_with_quic_limits(
        out_stream.quic().expect("out quic"),
        cli_tls_plan.raw_client().expect("raw cli"),
        parsed.quic(),
        GeneralQuicLimits::default(),
    )
    .expect("prepare client");
    let registry = ClientRegistry::new(8, 4);
    let platform = PlatformNetwork::default();
    let dial_cancel = CancellationToken::new();
    let mut established = cli
        .dial(
            &registry,
            &Dial {
                platform: &platform,
                remote: srv_addr,
                detour_domain: None,
                source: None,
                deadline: Instant::now() + Duration::from_secs(10),
                cancel: &dial_cancel,
                scope: None,
            },
        )
        .await
        .expect("quic dial must succeed");

    established.stream.write_all(payload).await.expect("write payload");
    established.stream.shutdown().await.expect("shutdown write");
    let mut echoed = Vec::new();
    established
        .stream
        .read_to_end(&mut echoed)
        .await
        .expect("read echo");
    assert_eq!(echoed, payload);

    drop(established);
    registry.shutdown(DRAIN).await;
    assert_eq!(registry.snapshot().drain_timeouts, 0);
    cancel.cancel();
    let fatal = srv_task.await.expect("server join");
    assert!(fatal.is_none(), "server shutdown must be clean, got {fatal:?}");
}

#[tokio::test]
async fn live_loopback_handshake_and_data_matrix_across_congestion_mtu_gso_and_protection() {
    let pki = make_ecdsa_pki();
    let payload: Vec<u8> = (0..12_345_usize)
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap_or(0))
        .collect();

    // 1. Default BBR (standard, 32)
    run_echo_roundtrip(&pki, "vless", true, &json!({}), &json!({}), "rustls", &payload).await;

    // 2. Aggressive BBR + custom initialPacketSizeBytes + node gso: false
    run_echo_roundtrip(
        &pki,
        "vless",
        true,
        &json!({
            "congestion": {"type": "bbr", "bbrProfile": "aggressive", "initialCwndPackets": 48},
            "initialPacketSizeBytes": 1350,
            "gso": false
        }),
        &json!({
            "congestion": {"type": "bbr", "bbrProfile": "conservative", "initialCwndPackets": 24},
            "initialPacketSizeBytes": 1350,
            "gso": false
        }),
        "rustls",
        &payload,
    )
    .await;

    // 3. Cubic + initialPacketSizeBytes: 1400 on Trojan
    run_echo_roundtrip(
        &pki,
        "trojan",
        true,
        &json!({"congestion": {"type": "cubic"}, "initialPacketSizeBytes": 1400}),
        &json!({"congestion": {"type": "cubic"}, "initialPacketSizeBytes": 1400}),
        "rustls",
        &payload,
    )
    .await;

    // 4. Reno + global gso: false
    run_echo_roundtrip(
        &pki,
        "vless",
        false,
        &json!({"congestion": {"type": "reno"}}),
        &json!({"congestion": {"type": "reno"}}),
        "rustls",
        &payload,
    )
    .await;

    // 5. TX-only Brutal + disableStatelessReset: true (plaintext)
    run_echo_roundtrip(
        &pki,
        "vless",
        true,
        &json!({
            "congestion": {"type": "brutal", "upMbps": 100, "disableLossCompensation": true},
            "disableStatelessReset": true
        }),
        &json!({
            "congestion": {"type": "brutal", "upMbps": 100}
        }),
        "rustls",
        &payload,
    )
    .await;

    // 6. Brutal + disableStatelessReset: true + V2Ray aes-128-gcm + wechat-video fake header
    run_echo_roundtrip(
        &pki,
        "trojan",
        true,
        &json!({
            "congestion": {"type": "brutal", "upMbps": 50},
            "disableStatelessReset": true,
            "packetEncryption": "aes-128-gcm",
            "key": "s19-live-secret-key",
            "header": {"type": "wechat-video"}
        }),
        &json!({
            "congestion": {"type": "brutal", "upMbps": 50},
            "packetEncryption": "aes-128-gcm",
            "key": "s19-live-secret-key",
            "header": {"type": "wechat-video"}
        }),
        "rustls",
        &payload,
    )
    .await;

    // 7. Chrome Parrot client with custom congestion & gso: false
    run_echo_roundtrip(
        &pki,
        "vless",
        true,
        &json!({"congestion": {"type": "bbr", "bbrProfile": "standard"}}),
        &json!({
            "congestion": {"type": "bbr", "bbrProfile": "conservative", "initialCwndPackets": 20},
            "initialPacketSizeBytes": 1350,
            "gso": false
        }),
        "chrome",
        &payload,
    )
    .await;
}

#[allow(
    clippy::too_many_lines,
    reason = "live loopback helper captures genuine post-handshake 1-RTT packet via UDP forwarder, closes connection, and probes Stateless Reset emission"
)]
async fn probe_stateless_reset(
    pki: &TestPki,
    disable_stateless_reset: bool,
    protected: bool,
) -> bool {
    let mut in_quic = json!({
        "disableStatelessReset": disable_stateless_reset,
        "gso": false
    });
    let mut out_quic = json!({"gso": false});
    if protected {
        in_quic["packetEncryption"] = json!("aes-128-gcm");
        in_quic["key"] = json!("s19-reset-probe-key");
        in_quic["header"] = json!({"type": "wechat-video"});
        out_quic["packetEncryption"] = json!("aes-128-gcm");
        out_quic["key"] = json!("s19-reset-probe-key");
        out_quic["header"] = json!({"type": "wechat-video"});
    }

    let parsed = build_pair_config(pki, "vless", true, &in_quic, &out_quic, "rustls");
    let in_stream = parsed.inbounds()[0].stream().expect("in stream");
    let out_stream = parsed.outbounds()[0].stream().expect("out stream");
    let in_plan = in_stream.quic().expect("in quic");
    let StreamSecurityPlan::Tls(srv_tls_plan) = in_stream.security() else {
        panic!("expected server TLS");
    };
    let StreamSecurityPlan::Tls(cli_tls_plan) = out_stream.security() else {
        panic!("expected client TLS");
    };
    let srv_tls = weneed_tls_certs::raw_tls_config::prepared_server(srv_tls_plan.raw_server().expect("raw srv"))
        .expect("prep srv tls");
    let policy = PlainVlessServerPolicy::new(16, 16, Duration::from_millis(20)).expect("policy");
    let srv_cfg = VlessQuicServerConfig::new_with_quic_and_limits(
        srv_tls,
        in_plan,
        policy,
        true,
        None,
        parsed.quic(),
        GeneralQuicLimits::default(),
        0,
        None,
    )
    .expect("srv cfg");

    let std_listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp");
    let srv_addr = std_listener.local_addr().expect("local addr");
    let cancel = CancellationToken::new();
    let srv_cancel = cancel.clone();
    let observer = RawServerAsyncObserver::new(16, 16);

    let srv_task = tokio::spawn(async move {
        quic_server::serve_accepted_streams(
            std_listener,
            srv_cfg,
            policy,
            DRAIN,
            srv_cancel,
            observer,
            |mut stream, _peer, mut permits, _at, _cancel| async move {
                permits.release_handshake();
                let mut buf = [0u8; 512];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            },
        )
        .await
    });

    // Transparent loopback UDP forwarder capturing a genuine post-handshake 1-RTT client->server datagram.
    let front_sock = Arc::new(
        tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind front"),
    );
    let back_sock = Arc::new(
        tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind back"),
    );
    let proxy_addr = front_sock.local_addr().expect("proxy addr");
    let capture_armed = Arc::new(AtomicBool::new(false));
    let captured_pkt: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let cli_addr_slot: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));

    let f_in = Arc::clone(&front_sock);
    let b_out = Arc::clone(&back_sock);
    let armed_clone = Arc::clone(&capture_armed);
    let cap_clone = Arc::clone(&captured_pkt);
    let cli_slot_in = Arc::clone(&cli_addr_slot);
    let fwd_c2s = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = f_in.recv_from(&mut buf).await {
            *cli_slot_in.lock().expect("cli slot") = Some(peer);
            if armed_clone.load(Ordering::Acquire) && n >= 100 {
                let mut slot = cap_clone.lock().expect("cap slot");
                if slot.is_none() {
                    *slot = Some(buf[..n].to_vec());
                }
            }
            let _ = b_out.send_to(&buf[..n], srv_addr).await;
        }
    });

    let f_out = Arc::clone(&front_sock);
    let b_in = Arc::clone(&back_sock);
    let cli_slot_out = Arc::clone(&cli_addr_slot);
    let fwd_s2c = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, _)) = b_in.recv_from(&mut buf).await {
            let target = *cli_slot_out.lock().expect("cli slot");
            if let Some(addr) = target {
                let _ = f_out.send_to(&buf[..n], addr).await;
            }
        }
    });

    // 1. Run a real client session through the forwarder to complete handshake and capture a 1-RTT packet.
    let cli = VlessQuicClient::prepare_with_quic_limits(
        out_stream.quic().expect("out quic"),
        cli_tls_plan.raw_client().expect("raw cli"),
        parsed.quic(),
        GeneralQuicLimits::default(),
    )
    .expect("prepare client");
    let registry = ClientRegistry::new(4, 2);
    let platform = PlatformNetwork::default();
    let dial_cancel = CancellationToken::new();
    let mut est = cli
        .dial(
            &registry,
            &Dial {
                platform: &platform,
                remote: proxy_addr,
                detour_domain: None,
                source: None,
                deadline: Instant::now() + Duration::from_secs(10),
                cancel: &dial_cancel,
                scope: None,
            },
        )
        .await
        .expect("real client dial must succeed");

    est.stream.write_all(b"ready").await.expect("write ready");
    let mut ready_buf = [0u8; 5];
    est.stream.read_exact(&mut ready_buf).await.expect("read ready");
    assert_eq!(&ready_buf, b"ready");

    // Arm capture for genuine post-handshake 1-RTT short-header datagram (>= 100 bytes).
    capture_armed.store(true, Ordering::Release);
    let big = [0x42_u8; 200];
    est.stream.write_all(&big).await.expect("write big");
    let mut big_echo = [0u8; 200];
    est.stream.read_exact(&mut big_echo).await.expect("read big");
    assert_eq!(big_echo, big);

    let wire_probe = captured_pkt
        .lock()
        .expect("cap")
        .clone()
        .expect("must have captured a genuine 1-RTT short-header wire datagram");

    // 2. Gracefully close client & stop forwarder so server finishes draining and forgets this CID.
    est.stream.shutdown().await.expect("shutdown");
    drop(est);
    registry.shutdown(DRAIN).await;
    assert_eq!(registry.snapshot().drain_timeouts, 0);
    fwd_c2s.abort();
    fwd_s2c.abort();
    tokio::time::sleep(Duration::from_millis(500)).await;

    // 3. Replay the captured genuine 1-RTT wire datagram from a fresh UDP socket directly to server.
    // Its 8-byte server DCID passes Quinn's HashedConnectionIdGenerator::validate() while no longer
    // matching any active connection, triggering Stateless Reset when disableStatelessReset == false.
    let probe_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind probe");
    let mut reply_buf = [0u8; 2048];
    let mut received_reply = false;
    for _ in 0..5 {
        probe_sock.send_to(&wire_probe, srv_addr).await.expect("send probe");
        if tokio::time::timeout(
            Duration::from_millis(200),
            probe_sock.recv_from(&mut reply_buf),
        )
        .await
        .is_ok()
        {
            received_reply = true;
            break;
        }
    }

    cancel.cancel();
    let fatal = srv_task.await.expect("srv join");
    assert!(fatal.is_none(), "clean shutdown expected, got {fatal:?}");

    received_reply
}

#[tokio::test]
async fn live_loopback_disable_stateless_reset_plain_and_v2ray_protected() {
    let pki = make_ecdsa_pki();

    // Plain QUIC: false -> sends stateless reset; true -> suppresses stateless reset.
    assert!(
        probe_stateless_reset(&pki, false, false).await,
        "plain QUIC with disableStatelessReset=false must emit stateless reset on unknown short-header packet"
    );
    assert!(
        !probe_stateless_reset(&pki, true, false).await,
        "plain QUIC with disableStatelessReset=true must suppress stateless reset"
    );

    // V2Ray protected QUIC (aes-128-gcm + wechat-video fake header):
    // Proves StatelessResetFilterSocket is layered ABOVE PacketProtection (closest to Quinn)!
    assert!(
        probe_stateless_reset(&pki, false, true).await,
        "protected QUIC with disableStatelessReset=false must emit sealed stateless reset"
    );
    assert!(
        !probe_stateless_reset(&pki, true, true).await,
        "protected QUIC with disableStatelessReset=true must suppress stateless reset BEFORE PacketProtection seals it"
    );
}
