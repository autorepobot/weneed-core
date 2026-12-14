#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "production")]

//! Adversarial directional wire-tee E2E regressions for:
//! 1. VLESS + plain TLS 1.3 + Vision genuine outer TLS bypass, abrupt target FIN
//!    with client `eofhold`, polite inner `close_notify` with zero trailing bytes,
//!    direct half-close with delayed tail delivery, and exact `ServerTlsIo` close counts.
//! 2. Trojan + REALITY + Vision and Trojan + plain TLS 1.3 + Vision genuine outer TLS
//!    bypass, zero outer `close_notify` injection, and abrupt FIN + `eofhold` clean EOF.
//! 3. Outer TLS 1.2 + Vision negative counterexample on both VLESS and Trojan servers
//!    (rejecting Vision on TLS 1.2 with zero `CMD=0x02 Direct` emitted while preserving
//!    non-Vision TLS 1.2 + clean outer `close_notify`).

mod vision_adversarial_support;

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};
use serde_json::json;
use vision_adversarial_support::{
    CamouflageTlsServer, DirectionalTcpTee, EOF_HOLD_DURATION, INNER_APP_PLAINTEXT_LEN,
    INNER_APP_WIRE_PAYLOAD_LEN, IO_BOUND, TempDirGuard, TestLeaf, TestPki,
    build_inner_tls13_configs, connect_tcp_with_retry, drive_inner_tls13_client, free_v4_port,
    generate_reality_keypair, has_trailing_close_notify_record, parse_tls_records, socks5_connect,
    spawn_inner_tls13_target, start_core_instance,
};
use weneed_protocols::VlessRawUploadEnd;
use weneed_runtime::CoreInstance;

const VLESS_VISION_UUID: &str = "55667788-99aa-4bbb-8ccc-ddeeff001122";
const VLESS_PLAIN_UUID: &str = "66778899-aabb-4ccc-8ddd-eeff00112233";
const TROJAN_VISION_PW: &str = "trojan-vision-direct-tee-pw";
const TROJAN_PLAIN_PW: &str = "trojan-plain-tls12-control-pw";

fn assert_direct_wire_records(label: &str, wire: &[u8], polite_close: bool) {
    let records = parse_tls_records(wire)
        .unwrap_or_else(|err| panic!("{label}: outer wire must parse cleanly as TLS records: {err}"));
    let raw_app_idx = records
        .iter()
        .position(|rec| rec.content_type == 0x17 && rec.payload.len() == INNER_APP_WIRE_PAYLOAD_LEN)
        .unwrap_or_else(|| {
            let sizes: Vec<(u8, usize)> = records
                .iter()
                .map(|r| (r.content_type, r.payload.len()))
                .collect();
            panic!(
                "{label}: expected raw inner TLS 1.3 23:{INNER_APP_WIRE_PAYLOAD_LEN} on outer wire (proving real outer TLS bypass), got {sizes:?}"
            );
        });
    let tail = &records[raw_app_idx + 1..];
    if polite_close {
        assert_eq!(
            tail.len(),
            1,
            "{label}: expected strictly ONE inner close_notify (23:19) and zero trailing records after raw 23:{INNER_APP_WIRE_PAYLOAD_LEN}, got {:?}",
            tail.iter()
                .map(|r| (r.content_type, r.payload.len()))
                .collect::<Vec<_>>()
        );
        assert_eq!(tail[0].content_type, 0x17);
        assert_eq!(
            tail[0].payload.len(),
            19,
            "{label}: polite close tail must be single 23:19 inner close_notify"
        );
    } else {
        assert_eq!(
            tail.len(),
            0,
            "{label}: abrupt FIN without inner close_notify must emit ZERO trailing outer records (no 23:19), got {:?}",
            tail.iter()
                .map(|r| (r.content_type, r.payload.len()))
                .collect::<Vec<_>>()
        );
        assert!(
            !has_trailing_close_notify_record(wire),
            "{label}: wire must NOT end with injected 24-byte outer close_notify"
        );
    }
}

fn start_vless_plain_tls13_pair(
    dir: &TempDirGuard,
    outer_pki: &TestPki,
    outer_leaf: &TestLeaf,
) -> (CoreInstance, DirectionalTcpTee, CoreInstance, SocketAddr) {
    let srv_port = free_v4_port();
    let socks_port = free_v4_port();
    let tee = DirectionalTcpTee::start(SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)));
    let ca_path = dir.0.join("vless_plain_tls13_ca.pem");
    std::fs::write(&ca_path, &outer_pki.ca_pem).expect("write outer CA PEM");

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-tls13",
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
                "users": [{"uuid": VLESS_VISION_UUID, "flow": "vision"}]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "vless-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
            "security": {
                "type": "tls",
                "settings": {
                    "serverName": "vless-plain-tls13.test",
                    "minVersion": "1.3",
                    "maxVersion": "1.3",
                    "trust": {"caCertFiles": [ca_path.to_string_lossy()]}
                }
            },
            "settings": {"uuid": VLESS_VISION_UUID, "flow": "vision"}
        }],
        "route": {"final": "vless-out"}
    });
    let client = start_core_instance(&cli_cfg.to_string(), &dir.0);

    (
        server,
        tee,
        client,
        SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
    )
}

fn run_vless_plain_tls13_close_case(
    dir: &TempDirGuard,
    outer_pki: &TestPki,
    outer_leaf: &TestLeaf,
    inner_cli_cfg: &Arc<ClientConfig>,
    inner_srv_cfg: &Arc<rustls::ServerConfig>,
    polite_close: bool,
) {
    let label = if polite_close {
        "vless-plain-tls13-polite"
    } else {
        "vless-plain-tls13-abrupt"
    };
    let (server, tee, client, socks_addr) = start_vless_plain_tls13_pair(dir, outer_pki, outer_leaf);
    let (target_addr, target_handle) =
        spawn_inner_tls13_target(Arc::clone(inner_srv_cfg), polite_close);

    let tunnel = socks5_connect(socks_addr, target_addr);
    drive_inner_tls13_client(
        tunnel,
        Arc::clone(inner_cli_cfg),
        "inner-vless-tls13.test",
        polite_close,
        EOF_HOLD_DURATION,
    );
    target_handle.join().expect("inner target thread joined");

    let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
    let cli_ctrl = client.control();
    let _ = client.shutdown().expect("client shutdown");
    let client_records = cli_ctrl.drain_native_raw_socks_sessions();
    let srv_ctrl = server.control();
    let _ = server.shutdown().expect("server shutdown");
    drop(tee);

    assert_direct_wire_records(&format!("{label} c2s"), &sessions[0].c2s, polite_close);
    assert_direct_wire_records(&format!("{label} s2c"), &sessions[0].s2c, polite_close);

    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    assert_eq!(
        srv_snap.close_notify_sent, 0,
        "{label}: server must send ZERO outer TLS close_notify after direct switch"
    );
    assert_eq!(
        srv_snap.close_notify_received, 0,
        "{label}: server must receive ZERO outer TLS close_notify after direct switch"
    );
    assert_eq!(
        srv_snap.tcp_write_shutdowns, 1,
        "{label}: ServerTlsIo must record exactly 1 direct TCP write shutdown"
    );

    assert_eq!(client_records.len(), 1);
    let io_facts = &client_records[0].report.io;
    assert!(
        io_facts.reality_direct_read_committed && io_facts.reality_direct_write_committed,
        "{label}: client must commit both direct read and direct write on plain TLS 1.3"
    );
    assert!(
        io_facts.tls_peer_close_notify_at.is_none(),
        "{label}: client must NOT falsely stamp tls_peer_close_notify_at after direct read"
    );
    assert!(
        matches!(
            client_records[0].report.upload_end,
            Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
        ),
        "{label}: client upload_end must be TcpWriteShutdown, got {:?}",
        client_records[0].report.upload_end
    );
}

fn run_vless_plain_tls13_half_close_delayed_tail(
    dir: &TempDirGuard,
    outer_pki: &TestPki,
    outer_leaf: &TestLeaf,
    inner_cli_cfg: &Arc<ClientConfig>,
    inner_srv_cfg: &Arc<rustls::ServerConfig>,
) {
    let (server, tee, client, socks_addr) = start_vless_plain_tls13_pair(dir, outer_pki, outer_leaf);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind half-close target");
    let target_addr = listener.local_addr().expect("half-close target addr");
    let srv_cfg = Arc::clone(inner_srv_cfg);
    let target_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept half-close target");
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(IO_BOUND));
        let _ = tcp.set_write_timeout(Some(IO_BOUND));
        let conn = ServerConnection::new(srv_cfg).expect("inner server conn");
        let mut tls = StreamOwned::new(conn, tcp);

        // Warmup round-trip commits Vision Direct in both directions.
        let mut warmup = [0u8; 64];
        tls.read_exact(&mut warmup).expect("target read warmup");
        tls.write_all(&[0x42u8; 64]).expect("target write warmup");
        tls.flush().expect("target flush warmup");

        // Wait for client's direct write half-close (abrupt TCP FIN without inner close_notify).
        let mut eof_probe = [0u8; 32];
        match tls.read(&mut eof_probe) {
            Ok(0) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {}
            other => panic!("expected clean client half-close EOF, got {other:?}"),
        }

        // Stream delayed 4000B tail data AFTER client write half-close!
        thread::sleep(Duration::from_millis(250));
        let delayed_tail = vec![0xD3u8; INNER_APP_PLAINTEXT_LEN];
        tls.write_all(&delayed_tail)
            .expect("target write delayed tail after client half-close");
        tls.flush().expect("target flush delayed tail");
        let _ = tls.sock.shutdown(Shutdown::Write);
    });

    let tcp = socks5_connect(socks_addr, target_addr);
    let cli_conn = ClientConnection::new(
        Arc::clone(inner_cli_cfg),
        ServerName::try_from("inner-vless-tls13.test".to_owned()).expect("inner SNI"),
    )
    .expect("inner client conn");
    let mut tls = StreamOwned::new(cli_conn, tcp);

    tls.write_all(&[0x41u8; 64]).expect("client write warmup");
    tls.flush().expect("client flush warmup");
    let mut warmup_resp = [0u8; 64];
    tls.read_exact(&mut warmup_resp)
        .expect("client read warmup");
    assert_eq!(warmup_resp, [0x42u8; 64]);

    // Client performs direct half-close (write FIN) and keeps reading delayed tail!
    tls.sock
        .shutdown(Shutdown::Write)
        .expect("client direct half-close SHUT_WR");
    let mut got_tail = vec![0u8; INNER_APP_PLAINTEXT_LEN];
    tls.read_exact(&mut got_tail)
        .expect("client must receive full delayed 4000B tail after write half-close");
    assert_eq!(got_tail, vec![0xD3u8; INNER_APP_PLAINTEXT_LEN]);
    drop(tls);
    target_handle.join().expect("half-close target joined");

    let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
    let _ = client.shutdown().expect("client shutdown");
    let srv_ctrl = server.control();
    let _ = server.shutdown().expect("server shutdown");
    drop(tee);

    assert!(
        !has_trailing_close_notify_record(&sessions[0].c2s),
        "half-close c2s must NOT inject outer TLS close_notify"
    );
    assert_direct_wire_records("vless-plain-tls13-half-close s2c", &sessions[0].s2c, false);

    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    assert_eq!(srv_snap.close_notify_sent, 0);
    assert_eq!(srv_snap.close_notify_received, 0);
    assert_eq!(srv_snap.tcp_write_shutdowns, 1);
}

#[test]
fn vless_plain_tls13_vision_wire_tee_abrupt_fin_polite_eofhold_and_half_close() {
    let dir = TempDirGuard::new("vless_plain_tls13_tee");
    let outer_pki = TestPki::generate("VLESS Plain TLS13 Outer CA");
    let outer_leaf = outer_pki.mint_server_leaf(&["vless-plain-tls13.test"]);
    let inner_pki = TestPki::generate("VLESS Plain TLS13 Inner CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-vless-tls13.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    run_vless_plain_tls13_close_case(
        &dir,
        &outer_pki,
        &outer_leaf,
        &inner_cli_cfg,
        &inner_srv_cfg,
        false,
    );
    run_vless_plain_tls13_close_case(
        &dir,
        &outer_pki,
        &outer_leaf,
        &inner_cli_cfg,
        &inner_srv_cfg,
        true,
    );
    run_vless_plain_tls13_half_close_delayed_tail(
        &dir,
        &outer_pki,
        &outer_leaf,
        &inner_cli_cfg,
        &inner_srv_cfg,
    );
}

#[derive(Clone, Copy)]
enum TrojanOuterKind {
    Reality,
    PlainTls13,
}

impl TrojanOuterKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Reality => "trojan-reality-vision",
            Self::PlainTls13 => "trojan-plain-tls13-vision",
        }
    }
}

fn start_trojan_vision_pair(
    dir: &TempDirGuard,
    outer_kind: TrojanOuterKind,
    camouflage_addr: SocketAddr,
    outer_pki: &TestPki,
    outer_leaf: &TestLeaf,
) -> (CoreInstance, DirectionalTcpTee, CoreInstance, SocketAddr) {
    let srv_port = free_v4_port();
    let socks_port = free_v4_port();
    let tee = DirectionalTcpTee::start(SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)));

    let (srv_sec, cli_sec) = match outer_kind {
        TrojanOuterKind::Reality => {
            let short_id = "0102030405060708";
            let (priv_key, pub_key) = generate_reality_keypair("trojan-reality.test", short_id);
            (
                json!({
                    "type": "reality",
                    "settings": {
                        "dest": camouflage_addr.to_string(),
                        "serverNames": ["trojan-reality.test"],
                        "privateKey": priv_key,
                        "shortIds": [short_id]
                    }
                }),
                json!({
                    "type": "reality",
                    "settings": {
                        "serverName": "trojan-reality.test",
                        "publicKey": pub_key,
                        "shortId": short_id,
                        "fingerprint": "chrome"
                    }
                }),
            )
        }
        TrojanOuterKind::PlainTls13 => {
            let ca_path = dir.0.join("trojan_outer_ca.pem");
            std::fs::write(&ca_path, &outer_pki.ca_pem).expect("write Trojan outer CA PEM");
            (
                json!({
                    "type": "tls",
                    "settings": {
                        "minVersion": "1.3",
                        "maxVersion": "1.3",
                        "certificates": [{
                            "cert": outer_leaf.cert_pem,
                            "key": outer_leaf.key_pem
                        }]
                    }
                }),
                json!({
                    "type": "tls",
                    "settings": {
                        "serverName": "trojan-plain-tls13.test",
                        "minVersion": "1.3",
                        "maxVersion": "1.3",
                        "trust": {"caCertFiles": [ca_path.to_string_lossy()]}
                    }
                }),
            )
        }
    };

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "trojan-in",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": srv_sec,
            "settings": {
                "users": [{"password": TROJAN_VISION_PW, "flow": "vision"}]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "trojan-out",
            "protocol": "trojan",
            "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
            "security": cli_sec,
            "settings": {"password": TROJAN_VISION_PW, "flow": "vision"}
        }],
        "route": {"final": "trojan-out"}
    });
    let client = start_core_instance(&cli_cfg.to_string(), &dir.0);

    (
        server,
        tee,
        client,
        SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
    )
}

fn run_trojan_vision_wire_case(
    dir: &TempDirGuard,
    outer_kind: TrojanOuterKind,
    camouflage_addr: SocketAddr,
    outer_pki: &TestPki,
    outer_leaf: &TestLeaf,
    inner_tls: (&Arc<ClientConfig>, &Arc<rustls::ServerConfig>),
    polite_close: bool,
) {
    let (inner_cli_cfg, inner_srv_cfg) = inner_tls;
    let label = format!(
        "{}-{}",
        outer_kind.label(),
        if polite_close { "polite" } else { "abrupt" }
    );
    let (server, tee, client, socks_addr) =
        start_trojan_vision_pair(dir, outer_kind, camouflage_addr, outer_pki, outer_leaf);
    let (target_addr, target_handle) =
        spawn_inner_tls13_target(Arc::clone(inner_srv_cfg), polite_close);

    let tunnel = socks5_connect(socks_addr, target_addr);
    drive_inner_tls13_client(
        tunnel,
        Arc::clone(inner_cli_cfg),
        "inner-trojan-vision.test",
        polite_close,
        EOF_HOLD_DURATION,
    );
    target_handle.join().expect("inner target thread joined");

    let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
    let cli_ctrl = client.control();
    let _ = client.shutdown().expect("client shutdown");
    let client_records = cli_ctrl.drain_native_raw_socks_sessions();
    let _ = server.shutdown().expect("server shutdown");
    drop(tee);

    assert_direct_wire_records(&format!("{label} c2s"), &sessions[0].c2s, polite_close);
    assert_direct_wire_records(&format!("{label} s2c"), &sessions[0].s2c, polite_close);

    assert_eq!(client_records.len(), 1);
    let io_facts = &client_records[0].report.io;
    assert!(
        io_facts.reality_direct_read_committed && io_facts.reality_direct_write_committed,
        "{label}: Trojan client must commit both direct read and direct write"
    );
    assert!(
        io_facts.tls_peer_close_notify_at.is_none(),
        "{label}: Trojan client must NOT stamp tls_peer_close_notify_at after direct read"
    );
    assert!(
        matches!(
            client_records[0].report.upload_end,
            Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
        ),
        "{label}: Trojan client upload_end must be TcpWriteShutdown, got {:?}",
        client_records[0].report.upload_end
    );
}

#[test]
fn trojan_reality_and_plain_tls13_vision_wire_tee_direct_bypass_and_eofhold() {
    let dir = TempDirGuard::new("trojan_vision_wire_tee");
    let cam_pki = TestPki::generate("Trojan Camouflage CA");
    let cam_leaf = cam_pki.mint_server_leaf(&["trojan-reality.test"]);
    let camouflage = CamouflageTlsServer::start(&cam_leaf);

    let outer_pki = TestPki::generate("Trojan Outer TLS13 CA");
    let outer_leaf = outer_pki.mint_server_leaf(&["trojan-plain-tls13.test"]);
    let inner_pki = TestPki::generate("Trojan Inner TLS13 CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-trojan-vision.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    for outer_kind in [TrojanOuterKind::Reality, TrojanOuterKind::PlainTls13] {
        for polite_close in [false, true] {
            run_trojan_vision_wire_case(
                &dir,
                outer_kind,
                camouflage.addr,
                &outer_pki,
                &outer_leaf,
                (&inner_cli_cfg, &inner_srv_cfg),
                polite_close,
            );
        }
    }
}

fn build_tls12_only_client_cfg(ca: &TestPki) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(ca.ca_der.clone()).expect("add TLS 1.2 CA root");
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .expect("TLS 1.2 client config")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
}

fn spawn_tcp_echo_target() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo target");
    let addr = listener.local_addr().expect("echo addr");
    let handle = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept echo conn");
        let _ = tcp.set_read_timeout(Some(IO_BOUND));
        let _ = tcp.set_write_timeout(Some(IO_BOUND));
        let mut buf = [0u8; 256];
        while let Ok(n) = tcp.read(&mut buf) {
            if n == 0 {
                break;
            }
            if tcp.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });
    (addr, handle)
}

fn encode_vless_tcp_request(uuid_hex: &str, flow_addon: &[u8], target: SocketAddr) -> Vec<u8> {
    let hex_clean: String = uuid_hex.chars().filter(|c| *c != '-').collect();
    let mut uuid = [0u8; 16];
    for i in 0..16 {
        uuid[i] = u8::from_str_radix(&hex_clean[2 * i..2 * i + 2], 16).expect("valid UUID byte");
    }
    let mut addons = Vec::new();
    if !flow_addon.is_empty() {
        addons.push(0x0A);
        addons.push(u8::try_from(flow_addon.len()).expect("addon len fits u8"));
        addons.extend_from_slice(flow_addon);
    }
    let mut out = Vec::with_capacity(64);
    out.push(0x00);
    out.extend_from_slice(&uuid);
    out.push(u8::try_from(addons.len()).expect("addons len fits u8"));
    out.extend_from_slice(&addons);
    out.push(0x01); // Command::Tcp
    out.extend_from_slice(&target.port().to_be_bytes());
    out.push(0x01); // IPv4
    match target.ip() {
        std::net::IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(_) => panic!("expected IPv4 echo target"),
    }
    out
}

fn encode_trojan_request(password: &str, cmd: u8, target: SocketAddr) -> Vec<u8> {
    let hash = weneed_config_adapter::trojan_password_sha224_hex(password);
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&hash);
    out.extend_from_slice(b"\r\n");
    out.push(cmd);
    out.push(0x01); // IPv4
    match target.ip() {
        std::net::IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(_) => panic!("expected IPv4 echo target"),
    }
    out.extend_from_slice(&target.port().to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

fn assert_vless_tls12_vision_rejected_and_plain_succeeds(
    dir: &TempDirGuard,
    leaf: &TestLeaf,
    tls12_cfg: &Arc<ClientConfig>,
) {
    let vless_port = free_v4_port();
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "vless-tls12-13",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": vless_port},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.2",
                    "maxVersion": "1.3",
                    "certificates": [{"cert": leaf.cert_pem, "key": leaf.key_pem}]
                }
            },
            "settings": {
                "users": [
                    {"uuid": VLESS_VISION_UUID, "flow": "vision"},
                    {"uuid": VLESS_PLAIN_UUID, "flow": ""}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);
    let srv_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, vless_port));
    let (echo_addr, echo_handle) = spawn_tcp_echo_target();

    // Negative: Vision user over outer TLS 1.2 is rejected with zero response / zero Direct.
    {
        let tcp = connect_tcp_with_retry(srv_addr, Duration::from_secs(5));
        let conn = ClientConnection::new(
            Arc::clone(tls12_cfg),
            ServerName::try_from("tls12-neg.test".to_owned()).expect("SNI"),
        )
        .expect("TLS 1.2 client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let req = encode_vless_tcp_request(VLESS_VISION_UUID, b"xtls-rprx-vision", echo_addr);
        tls.write_all(&req).expect("write VLESS Vision over TLS 1.2");
        tls.flush().expect("flush VLESS Vision over TLS 1.2");
        assert_eq!(tls.conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
        let mut resp = [0u8; 64];
        match tls.read(&mut resp) {
            Ok(0) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("VLESS Vision over outer TLS 1.2 must be rejected, got {other:?}"),
        }
    }

    // Control: non-Vision user over outer TLS 1.2 succeeds cleanly with outer close_notify.
    {
        let tcp = connect_tcp_with_retry(srv_addr, Duration::from_secs(5));
        let conn = ClientConnection::new(
            Arc::clone(tls12_cfg),
            ServerName::try_from("tls12-neg.test".to_owned()).expect("SNI"),
        )
        .expect("TLS 1.2 plain client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let mut req = encode_vless_tcp_request(VLESS_PLAIN_UUID, b"", echo_addr);
        req.extend_from_slice(b"vless-tls12-plain-ok");
        tls.write_all(&req).expect("write VLESS plain over TLS 1.2");
        tls.flush().expect("flush VLESS plain over TLS 1.2");
        let mut hdr = [0u8; 2];
        tls.read_exact(&mut hdr).expect("read VLESS response header");
        assert_eq!(hdr, [0x00, 0x00]);
        let mut echoed = [0u8; 20];
        tls.read_exact(&mut echoed).expect("read echoed payload");
        assert_eq!(&echoed, b"vless-tls12-plain-ok");
        tls.conn.send_close_notify();
        tls.flush().expect("flush TLS 1.2 close_notify");
        let _ = tls.sock.shutdown(Shutdown::Write);
        let mut eof = [0u8; 16];
        let n = tls
            .read(&mut eof)
            .expect("non-Vision TLS 1.2 server must emit clean outer close_notify");
        assert_eq!(n, 0);
    }

    echo_handle.join().expect("VLESS echo target joined");
    let srv_ctrl = server.control();
    let _ = server.shutdown().expect("VLESS server shutdown");
    let snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("VLESS server snapshot");
    assert!(
        snap.close_notify_sent >= 1 && snap.close_notify_received >= 1,
        "non-Vision TLS 1.2 control session must exchange clean outer close_notify (sent={}, recv={})",
        snap.close_notify_sent,
        snap.close_notify_received
    );
}

fn assert_trojan_tls12_vision_rejected_and_plain_succeeds(
    dir: &TempDirGuard,
    leaf: &TestLeaf,
    tls12_cfg: &Arc<ClientConfig>,
) {
    let trojan_port = free_v4_port();
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "trojan-tls12-13",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": trojan_port},
            "security": {
                "type": "tls",
                "settings": {
                    "minVersion": "1.2",
                    "maxVersion": "1.3",
                    "certificates": [{"cert": leaf.cert_pem, "key": leaf.key_pem}]
                }
            },
            "settings": {
                "users": [
                    {"password": TROJAN_VISION_PW, "flow": "vision"},
                    {"password": TROJAN_PLAIN_PW, "flow": ""}
                ]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);
    let srv_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, trojan_port));
    let (echo_addr, echo_handle) = spawn_tcp_echo_target();

    // Negative: Trojan Vision (CMD=0x11) over outer TLS 1.2 is rejected before dial.
    {
        let tcp = connect_tcp_with_retry(srv_addr, Duration::from_secs(5));
        let conn = ClientConnection::new(
            Arc::clone(tls12_cfg),
            ServerName::try_from("tls12-neg.test".to_owned()).expect("SNI"),
        )
        .expect("TLS 1.2 Trojan Vision client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let req = encode_trojan_request(TROJAN_VISION_PW, 0x11, echo_addr);
        tls.write_all(&req)
            .expect("write Trojan Vision header over TLS 1.2");
        tls.flush().expect("flush Trojan Vision header over TLS 1.2");
        assert_eq!(tls.conn.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));
        let mut resp = [0u8; 64];
        match tls.read(&mut resp) {
            Ok(0) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("Trojan Vision over outer TLS 1.2 must be rejected, got {other:?}"),
        }
    }

    // Control: non-Vision Trojan (CMD=0x01) over outer TLS 1.2 succeeds cleanly with close_notify.
    {
        let tcp = connect_tcp_with_retry(srv_addr, Duration::from_secs(5));
        let conn = ClientConnection::new(
            Arc::clone(tls12_cfg),
            ServerName::try_from("tls12-neg.test".to_owned()).expect("SNI"),
        )
        .expect("TLS 1.2 Trojan plain client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let mut req = encode_trojan_request(TROJAN_PLAIN_PW, 0x01, echo_addr);
        req.extend_from_slice(b"trojan-tls12-plain-ok");
        tls.write_all(&req)
            .expect("write Trojan plain header over TLS 1.2");
        tls.flush().expect("flush Trojan plain header over TLS 1.2");
        let mut echoed = [0u8; 21];
        tls.read_exact(&mut echoed)
            .expect("read Trojan TLS 1.2 echoed payload");
        assert_eq!(&echoed, b"trojan-tls12-plain-ok");
        tls.conn.send_close_notify();
        tls.flush().expect("flush Trojan TLS 1.2 close_notify");
        let _ = tls.sock.shutdown(Shutdown::Write);
        let mut eof = [0u8; 16];
        let n = tls
            .read(&mut eof)
            .expect("non-Vision Trojan TLS 1.2 must emit clean outer close_notify");
        assert_eq!(n, 0);
    }

    echo_handle.join().expect("Trojan echo target joined");
    let _ = server.shutdown().expect("Trojan server shutdown");
}

#[test]
fn outer_tls12_vision_negative_vless_and_trojan_rejects_and_never_emits_direct() {
    let dir = TempDirGuard::new("outer_tls12_vision_neg");
    let pki = TestPki::generate("Outer TLS12 Negative CA");
    let leaf = pki.mint_server_leaf(&["tls12-neg.test"]);
    let tls12_cfg = build_tls12_only_client_cfg(&pki);

    assert_vless_tls12_vision_rejected_and_plain_succeeds(&dir, &leaf, &tls12_cfg);
    assert_trojan_tls12_vision_rejected_and_plain_succeeds(&dir, &leaf, &tls12_cfg);
}
