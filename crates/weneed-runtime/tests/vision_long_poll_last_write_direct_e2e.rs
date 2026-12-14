// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Adversarial long-polling regression tests (XTLS/Xray-core#7305 class):
//! when the write carrying `VisionCommand::Direct` (`CMD=0x02`) is the VERY LAST
//! write in that direction (strictly zero subsequent writes), teardown via either
//! abrupt TCP FIN (without inner `close_notify`) or TCP RST must NEVER inject an
//! outer 24-byte TLS 1.3 `close_notify` (`17 03 03 00 13`), and the lingering inner
//! TLS 1.3 peer must receive clean EOF/RST rather than `bad_record_mac` / `InvalidData`.
//!
//! Covers BOTH `VLESS + REALITY + Vision` AND `VLESS + plain TLS 1.3 + Vision`.

#![cfg(feature = "production")]

mod vision_adversarial_support;

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use rustls::{ClientConnection, ServerConnection, StreamOwned, pki_types::ServerName};
use serde_json::json;
use socket2::SockRef;
use vision_adversarial_support::{
    CamouflageTlsServer, DirectionalTcpTee, IO_BOUND, TempDirGuard, TestPki,
    build_inner_tls13_configs, generate_reality_keypair, has_trailing_close_notify_record,
    parse_tls_records, socks5_connect, start_core_instance,
};
use weneed_protocols::VlessRawUploadEnd;
use weneed_protocols::test_ports::free_v4_tcp_port;
use weneed_runtime::CoreInstance;

const VLESS_UUID_VISION: &str = "11223344-5566-7788-99aa-bbccddeeff00";
const LAST_DIRECT_PAYLOAD_LEN: usize = 512;
const LONG_POLL_IDLE_HOLD: Duration = Duration::from_millis(80);
const PEER_EOF_HOLD: Duration = Duration::from_millis(350);

#[derive(Clone, Copy, Debug)]
enum TeardownMode {
    AbruptFin,
    TcpRst,
}

impl TeardownMode {
    const fn label(self) -> &'static str {
        match self {
            Self::AbruptFin => "abrupt-fin",
            Self::TcpRst => "tcp-rst",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum OuterMode {
    Reality,
    PlainTls13,
}

impl OuterMode {
    const fn label(self) -> &'static str {
        match self {
            Self::Reality => "vless-reality-vision",
            Self::PlainTls13 => "vless-plain-tls13-vision",
        }
    }
}

fn send_tcp_rst(sock: TcpStream) {
    SockRef::from(&sock)
        .set_linger(Some(Duration::ZERO))
        .expect("set SO_LINGER(0) for TCP RST");
    drop(sock);
}

fn assert_clean_inner_tls_teardown(
    context: &str,
    mode: TeardownMode,
    read_res: io::Result<usize>,
) {
    match read_res {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) =>
        {
            let _ = mode;
        }
        other => panic!(
            "{context} ({}) inner TLS must receive clean EOF/RST and NEVER bad_record_mac/InvalidData, got {other:?}",
            mode.label()
        ),
    }
}

fn assert_no_injected_outer_close_notify(context: &str, wire: &[u8]) {
    assert_ne!(
        wire.len(),
        0,
        "{context} outer wire capture must be non-empty"
    );
    assert!(
        !has_trailing_close_notify_record(wire),
        "{context} must NOT inject trailing 24-byte outer close_notify (17 03 03 00 13)"
    );
    if let Ok(records) = parse_tls_records(wire) {
        let last = records
            .last()
            .unwrap_or_else(|| panic!("{context} parsed TLS record list must be non-empty"));
        assert!(
            !(last.content_type == 0x17 && last.payload.len() == 19),
            "{context} final outer TLS record must NOT be 23:19 close_notify (got ct={} len={})",
            last.content_type,
            last.payload.len()
        );
    }
}

fn start_vless_vision_pair(
    dir: &TempDirGuard,
    outer_mode: OuterMode,
    camouflage_addr: SocketAddr,
    outer_pki: &TestPki,
) -> (CoreInstance, DirectionalTcpTee, CoreInstance, SocketAddr) {
    let srv_port = free_v4_tcp_port();
    let socks_port = free_v4_tcp_port();
    let tee = DirectionalTcpTee::start(SocketAddr::from((Ipv4Addr::LOCALHOST, srv_port)));

    let (srv_sec, cli_sec) = match outer_mode {
        OuterMode::Reality => {
            let short_id = "66554433221100ff";
            let (priv_key, pub_key) = generate_reality_keypair("longpoll-reality.test", short_id);
            (
                json!({
                    "type": "reality",
                    "settings": {
                        "dest": camouflage_addr.to_string(),
                        "serverNames": ["longpoll-reality.test"],
                        "privateKey": priv_key,
                        "shortIds": [short_id]
                    }
                }),
                json!({
                    "type": "reality",
                    "settings": {
                        "serverName": "longpoll-reality.test",
                        "publicKey": pub_key,
                        "shortId": short_id,
                        "fingerprint": "chrome"
                    }
                }),
            )
        }
        OuterMode::PlainTls13 => {
            let outer_leaf = outer_pki.mint_server_leaf(&["longpoll-tls13.test"]);
            let ca_path = dir.0.join("lp_outer_ca.pem");
            std::fs::write(&ca_path, &outer_pki.ca_pem).expect("write outer CA PEM");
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
                        "serverName": "longpoll-tls13.test",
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
            "tag": "vless-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": srv_port},
            "security": srv_sec,
            "settings": {
                "users": [{"uuid": VLESS_UUID_VISION, "flow": "vision"}]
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
            "security": cli_sec,
            "settings": {"uuid": VLESS_UUID_VISION, "flow": "vision"}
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

fn run_server_last_write_direct_case(
    outer_mode: OuterMode,
    mode: TeardownMode,
    dir: &TempDirGuard,
    camouflage_addr: SocketAddr,
    outer_pki: &TestPki,
    inner_cli_cfg: &Arc<rustls::ClientConfig>,
    inner_srv_cfg: &Arc<rustls::ServerConfig>,
) {
    let ctx = format!("server-last-write/{}/{}", outer_mode.label(), mode.label());
    let (server, tee, client, socks_addr) =
        start_vless_vision_pair(dir, outer_mode, camouflage_addr, outer_pki);

    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind inner long-poll target");
    let target_addr = listener.local_addr().expect("target local_addr");
    let (tx_client_read, rx_client_read) = mpsc::sync_channel::<()>(1);
    let srv_cfg = Arc::clone(inner_srv_cfg);

    let target_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept inner target");
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(IO_BOUND));
        let _ = tcp.set_write_timeout(Some(IO_BOUND));
        let conn = ServerConnection::new(srv_cfg).expect("inner server conn");
        let mut tls = StreamOwned::new(conn, tcp);

        let mut req = [0u8; 128];
        tls.read_exact(&mut req)
            .expect("target reads initial client request");
        assert_eq!(req, [0x33u8; 128]);

        // Single inner TLS 1.3 AppData write: carries server-side VisionCommand::Direct
        // and is STRICTLY the very last write from target/server (zero writes follow).
        let resp = vec![0x77u8; LAST_DIRECT_PAYLOAD_LEN];
        tls.write_all(&resp)
            .expect("target writes single last-write Direct response");
        tls.flush().expect("target flushes last-write Direct response");

        rx_client_read
            .recv_timeout(Duration::from_secs(5))
            .expect("client observed server last-write Direct response");
        thread::sleep(LONG_POLL_IDLE_HOLD);

        match mode {
            TeardownMode::AbruptFin => {
                tls.sock
                    .shutdown(Shutdown::Write)
                    .expect("target abrupt SHUT_WR without inner close_notify");
                let mut drain = [0u8; 32];
                let _ = tls.sock.read(&mut drain);
            }
            TeardownMode::TcpRst => {
                let StreamOwned { sock, .. } = tls;
                send_tcp_rst(sock);
            }
        }
    });

    let tcp = socks5_connect(socks_addr, target_addr);
    let cli_conn = ClientConnection::new(
        Arc::clone(inner_cli_cfg),
        ServerName::try_from("inner-lp.test".to_owned()).expect("inner SNI"),
    )
    .expect("inner client conn");
    let mut tls = StreamOwned::new(cli_conn, tcp);
    tls.write_all(&[0x33u8; 128])
        .expect("client writes initial request");
    tls.flush().expect("client flushes initial request");

    let mut resp = vec![0u8; LAST_DIRECT_PAYLOAD_LEN];
    tls.read_exact(&mut resp)
        .expect("client reads server last-write Direct response");
    assert_eq!(resp, vec![0x77u8; LAST_DIRECT_PAYLOAD_LEN]);
    tx_client_read
        .send(())
        .expect("notify target client read last-write Direct response");

    thread::sleep(PEER_EOF_HOLD);
    let mut eof_probe = [0u8; 32];
    let teardown_res = tls.read(&mut eof_probe);
    assert_clean_inner_tls_teardown(&ctx, mode, teardown_res);
    let _ = tls.sock.shutdown(Shutdown::Write);
    drop(tls);
    target_handle.join().expect("target thread joined");

    let wire_sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
    let cli_ctrl = client.control();
    let _ = client.shutdown().expect("client shutdown");
    let client_records = cli_ctrl.drain_native_raw_socks_sessions();
    let srv_ctrl = server.control();
    let _ = server.shutdown().expect("server shutdown");
    drop(tee);

    assert_no_injected_outer_close_notify(&format!("{ctx} s2c"), &wire_sessions[0].s2c);
    assert_no_injected_outer_close_notify(&format!("{ctx} c2s"), &wire_sessions[0].c2s);

    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    assert_eq!(
        srv_snap.close_notify_sent, 0,
        "{ctx} server must emit zero outer TLS close_notify after last-write Direct"
    );
    assert_eq!(
        srv_snap.close_notify_received, 0,
        "{ctx} client must emit zero outer TLS close_notify after last-write Direct"
    );
    if matches!(outer_mode, OuterMode::Reality) {
        let reality = srv_snap.reality.as_ref().expect("reality snapshot");
        assert_eq!(
            reality.direct_write_committed, 1,
            "{ctx} server must commit REALITY direct_write on the single last-write Direct frame"
        );
    } else {
        assert_eq!(client_records.len(), 1);
        assert!(
            client_records[0].report.io.tls_peer_close_notify_at.is_none(),
            "{ctx} plain TLS 1.3 direct read must NOT stamp tls_peer_close_notify_at"
        );
    }
}

fn run_client_last_write_direct_case(
    outer_mode: OuterMode,
    mode: TeardownMode,
    dir: &TempDirGuard,
    camouflage_addr: SocketAddr,
    outer_pki: &TestPki,
    inner_cli_cfg: &Arc<rustls::ClientConfig>,
    inner_srv_cfg: &Arc<rustls::ServerConfig>,
) {
    let ctx = format!("client-last-write/{}/{}", outer_mode.label(), mode.label());
    let (server, tee, client, socks_addr) =
        start_vless_vision_pair(dir, outer_mode, camouflage_addr, outer_pki);

    let listener =
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind inner long-poll target");
    let target_addr = listener.local_addr().expect("target local_addr");
    let (tx_target_read, rx_target_read) = mpsc::sync_channel::<()>(1);
    let (tx_target_done, rx_target_done) = mpsc::sync_channel::<()>(1);
    let srv_cfg = Arc::clone(inner_srv_cfg);
    let ctx_bg = ctx.clone();

    let target_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept inner target");
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(IO_BOUND));
        let _ = tcp.set_write_timeout(Some(IO_BOUND));
        let conn = ServerConnection::new(srv_cfg).expect("inner server conn");
        let mut tls = StreamOwned::new(conn, tcp);

        let mut req = vec![0u8; LAST_DIRECT_PAYLOAD_LEN];
        tls.read_exact(&mut req)
            .expect("target reads client last-write Direct request");
        assert_eq!(req, vec![0x55u8; LAST_DIRECT_PAYLOAD_LEN]);
        tx_target_read
            .send(())
            .expect("signal target received client last-write Direct request");

        thread::sleep(PEER_EOF_HOLD);
        let mut eof_probe = [0u8; 32];
        let teardown_res = tls.read(&mut eof_probe);
        assert_clean_inner_tls_teardown(&ctx_bg, mode, teardown_res);
        let _ = tls.sock.shutdown(Shutdown::Write);
        let _ = tx_target_done.send(());
    });

    let tcp = socks5_connect(socks_addr, target_addr);
    let cli_conn = ClientConnection::new(
        Arc::clone(inner_cli_cfg),
        ServerName::try_from("inner-lp.test".to_owned()).expect("inner SNI"),
    )
    .expect("inner client conn");
    let mut tls = StreamOwned::new(cli_conn, tcp);

    // Single inner TLS 1.3 AppData write: carries client-side VisionCommand::Direct
    // and is STRICTLY the very last write from client (zero subsequent writes follow).
    let req = vec![0x55u8; LAST_DIRECT_PAYLOAD_LEN];
    tls.write_all(&req)
        .expect("client writes single last-write Direct request");
    tls.flush().expect("client flushes last-write Direct request");

    rx_target_read
        .recv_timeout(Duration::from_secs(5))
        .expect("target received client last-write Direct request");
    thread::sleep(LONG_POLL_IDLE_HOLD);

    match mode {
        TeardownMode::AbruptFin => {
            tls.sock
                .shutdown(Shutdown::Write)
                .expect("client abrupt SHUT_WR without inner close_notify");
            rx_target_done
                .recv_timeout(Duration::from_secs(5))
                .expect("target observed clean EOF");
            drop(tls);
        }
        TeardownMode::TcpRst => {
            let StreamOwned { sock, .. } = tls;
            send_tcp_rst(sock);
            rx_target_done
                .recv_timeout(Duration::from_secs(5))
                .expect("target observed clean RST/EOF");
        }
    }
    target_handle.join().expect("target thread joined");

    let wire_sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
    let cli_ctrl = client.control();
    let _ = client.shutdown().expect("client shutdown");
    let client_records = cli_ctrl.drain_native_raw_socks_sessions();
    let srv_ctrl = server.control();
    let _ = server.shutdown().expect("server shutdown");
    drop(tee);

    assert_no_injected_outer_close_notify(&format!("{ctx} c2s"), &wire_sessions[0].c2s);

    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    assert_eq!(
        srv_snap.close_notify_received, 0,
        "{ctx} client must emit zero outer TLS close_notify after last-write Direct"
    );
    if matches!(outer_mode, OuterMode::Reality) {
        let reality = srv_snap.reality.as_ref().expect("reality snapshot");
        assert_eq!(
            reality.direct_read_committed, 1,
            "{ctx} server must commit REALITY direct_read after client last-write Direct"
        );
    }
    if matches!(mode, TeardownMode::AbruptFin) {
        assert_eq!(client_records.len(), 1);
        assert!(
            matches!(
                client_records[0].report.upload_end,
                Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
            ),
            "{ctx} client upload_end must be TcpWriteShutdown (never TlsCloseNotifyFlushed), got {:?}",
            client_records[0].report.upload_end
        );
    }
}

#[test]
fn reality_vision_server_last_write_direct_abrupt_fin_and_rst_wire_tee() {
    let dir = TempDirGuard::new("vision_lp_server_reality");
    let cam_pki = TestPki::generate("LongPoll Camouflage Srv CA");
    let cam_leaf = cam_pki.mint_server_leaf(&["longpoll-reality.test"]);
    let camouflage = CamouflageTlsServer::start(&cam_leaf);
    let inner_pki = TestPki::generate("LongPoll Inner Srv CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-lp.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    for mode in [TeardownMode::AbruptFin, TeardownMode::TcpRst] {
        run_server_last_write_direct_case(
            OuterMode::Reality,
            mode,
            &dir,
            camouflage.addr,
            &cam_pki,
            &inner_cli_cfg,
            &inner_srv_cfg,
        );
    }
}

#[test]
fn reality_vision_client_last_write_direct_abrupt_fin_and_rst_wire_tee() {
    let dir = TempDirGuard::new("vision_lp_client_reality");
    let cam_pki = TestPki::generate("LongPoll Camouflage Cli CA");
    let cam_leaf = cam_pki.mint_server_leaf(&["longpoll-reality.test"]);
    let camouflage = CamouflageTlsServer::start(&cam_leaf);
    let inner_pki = TestPki::generate("LongPoll Inner Cli CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-lp.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    for mode in [TeardownMode::AbruptFin, TeardownMode::TcpRst] {
        run_client_last_write_direct_case(
            OuterMode::Reality,
            mode,
            &dir,
            camouflage.addr,
            &cam_pki,
            &inner_cli_cfg,
            &inner_srv_cfg,
        );
    }
}

#[test]
fn plain_tls13_vision_server_last_write_direct_abrupt_fin_and_rst_wire_tee() {
    let dir = TempDirGuard::new("vision_lp_server_tls13");
    let outer_pki = TestPki::generate("LongPoll PlainTls13 Srv CA");
    let inner_pki = TestPki::generate("LongPoll PlainTls13 Inner Srv CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-lp.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);
    let dummy_cam = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));

    for mode in [TeardownMode::AbruptFin, TeardownMode::TcpRst] {
        run_server_last_write_direct_case(
            OuterMode::PlainTls13,
            mode,
            &dir,
            dummy_cam,
            &outer_pki,
            &inner_cli_cfg,
            &inner_srv_cfg,
        );
    }
}

#[test]
fn plain_tls13_vision_client_last_write_direct_abrupt_fin_and_rst_wire_tee() {
    let dir = TempDirGuard::new("vision_lp_client_tls13");
    let outer_pki = TestPki::generate("LongPoll PlainTls13 Cli CA");
    let inner_pki = TestPki::generate("LongPoll PlainTls13 Inner Cli CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-lp.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);
    let dummy_cam = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));

    for mode in [TeardownMode::AbruptFin, TeardownMode::TcpRst] {
        run_client_last_write_direct_case(
            OuterMode::PlainTls13,
            mode,
            &dir,
            dummy_cam,
            &outer_pki,
            &inner_cli_cfg,
            &inner_srv_cfg,
        );
    }
}
