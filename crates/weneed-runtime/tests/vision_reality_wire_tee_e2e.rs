#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "production")]

//! Adversarial production `CoreInstance` VLESS + REALITY + Vision byte-level wire-tee E2E tests:
//! 1. Abrupt target FIN without inner `close_notify` + lingering client (`eofhold` >= 1500ms).
//! 2. Polite inner `close_notify` + `eofhold` >= 1500ms (zero trailing bytes in s2c & c2s).
//! 3. Bidirectional direct half-close: client `direct_write` half-close while target streams
//!    delayed tail inner TLS 1.3 data.
//! 4. Unidirectional direct half-close (both client-direct/server-TLS and server-direct/client-TLS).
//! 5. Pre-direct plain-TCP half-close preserving outer `close_notify`.

mod vision_adversarial_support;

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use rustls::{ClientConnection, ServerConnection, StreamOwned};
use rustls::pki_types::ServerName;
use serde_json::json;
use weneed_runtime::VlessRawUploadEnd;

use vision_adversarial_support::{
    CamouflageTlsServer, DirectionalTcpTee, EOF_HOLD_DURATION, INNER_APP_PLAINTEXT_LEN,
    INNER_APP_WIRE_PAYLOAD_LEN, IO_BOUND, TempDirGuard, TestPki, build_inner_tls13_configs,
    count_app_records_of_len, drive_inner_tls13_client, free_v4_port, generate_reality_keypair,
    has_trailing_close_notify_record, parse_tls_records, socks5_connect, spawn_inner_tls13_target,
    start_core_instance, synthetic_tls13_app_record, synthetic_tls13_client_hello,
    synthetic_tls13_server_hello,
};

const REALITY_VISION_UUID: &str = "11111111-2222-4333-8444-555555555533";

fn start_reality_vision_pair(
    dir: &TempDirGuard,
    cam_addr: SocketAddr,
    sni: &str,
    short_id: &str,
    real_priv: &str,
    real_pub: &str,
) -> (
    weneed_runtime::CoreInstance,
    DirectionalTcpTee,
    weneed_runtime::CoreInstance,
    SocketAddr,
) {
    let reality_port = free_v4_port();
    let socks_port = free_v4_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "reality-vision-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": reality_port},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": cam_addr.to_string(),
                    "serverNames": [sni],
                    "privateKey": real_priv,
                    "shortIds": [short_id]
                }
            },
            "settings": {
                "users": [{"uuid": REALITY_VISION_UUID, "flow": "vision"}]
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);
    let tee = DirectionalTcpTee::start(SocketAddr::from((Ipv4Addr::LOCALHOST, reality_port)));

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "reality-vision-out",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
            "security": {
                "type": "reality",
                "settings": {
                    "serverName": sni,
                    "publicKey": real_pub,
                    "shortId": short_id,
                    "fingerprint": "chrome"
                }
            },
            "settings": {
                "uuid": REALITY_VISION_UUID,
                "flow": "vision"
            }
        }],
        "route": {"final": "reality-vision-out"}
    });
    let client = start_core_instance(&cli_cfg.to_string(), &dir.0);
    (
        server,
        tee,
        client,
        SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
    )
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E wire-tee test covers both abrupt target FIN and polite close_notify under eofhold over production REALITY+Vision"
)]
fn production_core_reality_vision_abrupt_target_fin_and_polite_eofhold_wire_tee() {
    let dir = TempDirGuard::new("reality_vision_eofhold_tee");
    let cam_pki = TestPki::generate("Camouflage CA");
    let cam_leaf = cam_pki.mint_server_leaf(&["reality-tee.test"]);
    let camouflage = CamouflageTlsServer::start(&cam_leaf);
    let inner_pki = TestPki::generate("Inner TLS CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-reality.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    let short_id = "0102030405060708";
    let (real_priv, real_pub) = generate_reality_keypair("reality-tee.test", short_id);
    let (server, tee, client, socks_addr) = start_reality_vision_pair(
        &dir,
        camouflage.addr,
        "reality-tee.test",
        short_id,
        &real_priv,
        &real_pub,
    );

    // Session 1: Abrupt target FIN without inner close_notify + client eofhold >= 1500ms.
    {
        let (target_addr, target_handle) =
            spawn_inner_tls13_target(Arc::clone(&inner_srv_cfg), false);
        let tcp = socks5_connect(socks_addr, target_addr);
        drive_inner_tls13_client(
            tcp,
            Arc::clone(&inner_cli_cfg),
            "inner-reality.test",
            false,
            EOF_HOLD_DURATION,
        );
        target_handle.join().expect("abrupt target joined");
    }

    // Session 2: Polite inner close_notify + client eofhold >= 1500ms.
    {
        let (target_addr, target_handle) =
            spawn_inner_tls13_target(Arc::clone(&inner_srv_cfg), true);
        let tcp = socks5_connect(socks_addr, target_addr);
        drive_inner_tls13_client(
            tcp,
            Arc::clone(&inner_cli_cfg),
            "inner-reality.test",
            true,
            EOF_HOLD_DURATION,
        );
        target_handle.join().expect("polite target joined");
    }

    let wire_sessions = tee.wait_for_sessions(2, Duration::from_secs(10));
    let cli_ctrl = client.control();
    let _ = client.shutdown().expect("client shutdown");
    let client_records = cli_ctrl.drain_native_raw_socks_sessions();
    let srv_ctrl = server.control();
    let _ = server.shutdown().expect("server shutdown");
    drop(tee);

    // Session 1 (abrupt target FIN): zero injected outer 23:19, zero trailing bytes.
    let s1_c2s = parse_tls_records(&wire_sessions[0].c2s).expect("s1 c2s TLS records");
    let s1_s2c = parse_tls_records(&wire_sessions[0].s2c).expect("s1 s2c TLS records");
    assert!(count_app_records_of_len(&s1_c2s, INNER_APP_WIRE_PAYLOAD_LEN) >= 1);
    assert!(count_app_records_of_len(&s1_s2c, INNER_APP_WIRE_PAYLOAD_LEN) >= 1);
    assert!(
        !has_trailing_close_notify_record(&wire_sessions[0].s2c),
        "abrupt target FIN over REALITY+Vision must emit zero outer close_notify (23:19) on s2c"
    );
    assert!(
        !has_trailing_close_notify_record(&wire_sessions[0].c2s),
        "direct client close over REALITY+Vision must emit zero outer close_notify (23:19) on c2s"
    );
    assert_eq!(
        s1_s2c.last().expect("s1 s2c non-empty").payload.len(),
        INNER_APP_WIRE_PAYLOAD_LEN,
        "abrupt target FIN must have zero trailing bytes after final inner record"
    );

    // Session 2 (polite inner close_notify): exactly one inner 23:19 in each direction, zero trailing outer 23:19.
    let s2_c2s = parse_tls_records(&wire_sessions[1].c2s).expect("s2 c2s TLS records");
    let s2_s2c = parse_tls_records(&wire_sessions[1].s2c).expect("s2 s2c TLS records");
    assert!(count_app_records_of_len(&s2_c2s, INNER_APP_WIRE_PAYLOAD_LEN) >= 1);
    assert!(count_app_records_of_len(&s2_s2c, INNER_APP_WIRE_PAYLOAD_LEN) >= 1);
    assert_eq!(
        s2_s2c
            .iter()
            .rev()
            .take_while(|r| r.content_type == 0x17 && r.payload.len() == 19)
            .count(),
        1,
        "polite inner close_notify s2c must have zero trailing bytes after inner close_notify"
    );
    assert_eq!(
        s2_c2s
            .iter()
            .rev()
            .take_while(|r| r.content_type == 0x17 && r.payload.len() == 19)
            .count(),
        1,
        "polite inner close_notify c2s must have zero trailing bytes after inner close_notify"
    );

    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    let reality_snap = srv_snap.reality.as_ref().expect("reality snapshot");
    assert_eq!(reality_snap.authenticated_completed, 2);
    assert_eq!(reality_snap.direct_read_committed, 2);
    assert_eq!(reality_snap.direct_write_committed, 2);
    assert_eq!(srv_snap.close_notify_sent, 0);
    assert_eq!(srv_snap.close_notify_received, 0);
    assert_eq!(srv_snap.tcp_write_shutdowns, 2);

    assert_eq!(client_records.len(), 2);
    for rec in &client_records {
        assert!(matches!(
            rec.report.upload_end,
            Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
        ));
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E wire-tee matrix covers bidirectional, both unidirectional, and pre-direct half-close orders over REALITY+Vision"
)]
fn production_core_reality_vision_bidirectional_unidirectional_and_predirect_half_close_wire_tee() {
    let dir = TempDirGuard::new("reality_vision_half_close_tee");
    let cam_pki = TestPki::generate("Camouflage HalfClose CA");
    let cam_leaf = cam_pki.mint_server_leaf(&["reality-hc.test"]);
    let camouflage = CamouflageTlsServer::start(&cam_leaf);
    let inner_pki = TestPki::generate("Inner HalfClose CA");
    let inner_leaf = inner_pki.mint_server_leaf(&["inner-hc.test"]);
    let (inner_cli_cfg, inner_srv_cfg) = build_inner_tls13_configs(&inner_pki, &inner_leaf);

    let short_id = "8877665544332211";
    let (real_priv, real_pub) = generate_reality_keypair("reality-hc.test", short_id);

    // --- Sub-case 1: Bidirectional direct half-close ---
    // Client enters direct_write and half-closes TCP write WITHOUT inner close_notify while
    // target waits for read-EOF and then streams 4 delayed 4000-byte inner TLS 1.3 tail chunks.
    {
        let (server, tee, client, socks_addr) = start_reality_vision_pair(
            &dir,
            camouflage.addr,
            "reality-hc.test",
            short_id,
            &real_priv,
            &real_pub,
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind half-close target");
        let target_addr = listener.local_addr().expect("target addr");
        let srv_cfg = Arc::clone(&inner_srv_cfg);
        let target_handle = thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept half-close target");
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(IO_BOUND));
            let _ = tcp.set_write_timeout(Some(IO_BOUND));
            let conn = ServerConnection::new(srv_cfg).expect("inner server conn");
            let mut tls = StreamOwned::new(conn, tcp);
            // Warmup round-trip commits Vision direct on both directions before half-close.
            let mut warmup_in = [0u8; 64];
            tls.read_exact(&mut warmup_in).expect("read warmup");
            assert_eq!(warmup_in, [0x41u8; 64]);
            tls.write_all(&[0x42u8; 64]).expect("write warmup");
            tls.flush().expect("flush warmup");
            let mut hello_msg = vec![0u8; INNER_APP_PLAINTEXT_LEN];
            tls.read_exact(&mut hello_msg).expect("read initial direct client msg");
            // Wait for client's raw TCP half-close (UnexpectedEof or Ok(0)).
            let mut probe = [0u8; 32];
            match tls.read(&mut probe) {
                Ok(0) => {}
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {}
                other => panic!("expected client half-close EOF, got {other:?}"),
            }
            // Stream 4 delayed tail chunks after client half-closed write half.
            for idx in 0u8..4 {
                thread::sleep(Duration::from_millis(120));
                let chunk = vec![0x60u8 + idx; INNER_APP_PLAINTEXT_LEN];
                tls.write_all(&chunk).expect("write delayed tail chunk");
                tls.flush().expect("flush delayed tail chunk");
            }
            tls.sock
                .shutdown(Shutdown::Write)
                .expect("target abrupt SHUT_WR after delayed tail");
        });

        let tcp = socks5_connect(socks_addr, target_addr);
        let cli_conn = ClientConnection::new(
            Arc::clone(&inner_cli_cfg),
            ServerName::try_from("inner-hc.test".to_owned()).expect("SNI"),
        )
        .expect("inner client conn");
        let mut tls = StreamOwned::new(cli_conn, tcp);
        tls.write_all(&[0x41u8; 64]).expect("client write warmup");
        tls.flush().expect("client flush warmup");
        let mut warmup_out = [0u8; 64];
        tls.read_exact(&mut warmup_out).expect("client read warmup");
        assert_eq!(warmup_out, [0x42u8; 64]);
        tls.write_all(&vec![0x11u8; INNER_APP_PLAINTEXT_LEN])
            .expect("client write initial direct payload");
        tls.flush().expect("client flush initial direct payload");
        // Half-close write without inner close_notify!
        tls.sock
            .shutdown(Shutdown::Write)
            .expect("client direct half-close SHUT_WR");
        for idx in 0u8..4 {
            let mut got = vec![0u8; INNER_APP_PLAINTEXT_LEN];
            tls.read_exact(&mut got)
                .expect("client must receive every delayed tail chunk without truncation");
            assert_eq!(got, vec![0x60u8 + idx; INNER_APP_PLAINTEXT_LEN]);
        }
        drop(tls);
        target_handle.join().expect("target joined");

        let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
        let _ = client.shutdown().expect("client shutdown");
        let srv_ctrl = server.control();
        let _ = server.shutdown().expect("server shutdown");
        drop(tee);

        let c2s_recs = parse_tls_records(&sessions[0].c2s).expect("c2s TLS records");
        let s2c_recs = parse_tls_records(&sessions[0].s2c).expect("s2c TLS records");
        assert!(count_app_records_of_len(&c2s_recs, INNER_APP_WIRE_PAYLOAD_LEN) >= 1);
        assert!(
            count_app_records_of_len(&s2c_recs, INNER_APP_WIRE_PAYLOAD_LEN) >= 4,
            "all 4 delayed tail records must arrive directly on outer wire"
        );
        assert!(
            !has_trailing_close_notify_record(&sessions[0].c2s),
            "client direct half-close must emit zero outer close_notify on c2s"
        );
        assert!(
            !has_trailing_close_notify_record(&sessions[0].s2c),
            "server direct shutdown must emit zero outer close_notify on s2c"
        );
        let snap = srv_ctrl.native_vless_server_snapshot().expect("srv snap");
        assert_eq!((snap.close_notify_received, snap.close_notify_sent, snap.tcp_write_shutdowns), (0, 0, 1));
    }

    // --- Sub-case 2: Unidirectional direct (client direct_write, server remains in TLS framing) ---
    {
        let (server, tee, client, socks_addr) = start_reality_vision_pair(
            &dir,
            camouflage.addr,
            "reality-hc.test",
            short_id,
            &real_priv,
            &real_pub,
        );
        let ch = synthetic_tls13_client_hello();
        let sh = synthetic_tls13_server_hello();
        let up_1 = synthetic_tls13_app_record(&[0x21u8; 96]);
        let up_2 = synthetic_tls13_app_record(&[0x22u8; 128]);
        let non_tls_reply = b"plain-reply-keeps-server-in-outer-tls";

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind uni-c2s target");
        let target_addr = listener.local_addr().expect("target addr");
        let (tx_first, rx_first) = std::sync::mpsc::sync_channel::<()>(1);
        let (ch_t, sh_t, up1_t, up2_t) = (ch.clone(), sh.clone(), up_1.clone(), up_2.clone());
        let target_handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept uni-c2s");
            let _ = sock.set_read_timeout(Some(IO_BOUND));
            let _ = sock.set_write_timeout(Some(IO_BOUND));
            let mut b = vec![0u8; ch_t.len()];
            sock.read_exact(&mut b).expect("read CH");
            assert_eq!(b, ch_t);
            sock.write_all(&sh_t).expect("write SH");
            let mut b1 = vec![0u8; up1_t.len()];
            sock.read_exact(&mut b1).expect("read up_1");
            assert_eq!(b1, up1_t);
            tx_first.send(()).expect("signal up_1");
            let mut rest = Vec::new();
            sock.read_to_end(&mut rest).expect("read up_2 and client FIN");
            assert_eq!(rest, up2_t);
            thread::sleep(Duration::from_millis(200));
            sock.write_all(non_tls_reply).expect("write non-TLS reply");
            sock.shutdown(Shutdown::Write).expect("target FIN");
        });

        let mut sock = socks5_connect(socks_addr, target_addr);
        sock.write_all(&ch).expect("send CH");
        let mut got_sh = vec![0u8; sh.len()];
        sock.read_exact(&mut got_sh).expect("read SH");
        assert_eq!(got_sh, sh);
        sock.write_all(&up_1).expect("send up_1 (triggers client CMD=0x02)");
        rx_first
            .recv_timeout(Duration::from_secs(5))
            .expect("target received up_1");
        sock.write_all(&up_2).expect("send up_2 (raw post-direct)");
        sock.shutdown(Shutdown::Write).expect("client half-close");
        let mut got_reply = Vec::new();
        sock.read_to_end(&mut got_reply).expect("read server reply");
        assert_eq!(got_reply, non_tls_reply);
        drop(sock);
        target_handle.join().expect("uni-c2s target joined");

        let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
        let cli_ctrl = client.control();
        let _ = client.shutdown().expect("client shutdown");
        let client_records = cli_ctrl.drain_native_raw_socks_sessions();
        let srv_ctrl = server.control();
        let _ = server.shutdown().expect("server shutdown");
        drop(tee);

        assert!(
            sessions[0].c2s.ends_with(&up_2),
            "unidirectional client-direct c2s must end directly with raw up_2 (zero outer close_notify)"
        );
        assert!(
            !sessions[0].s2c.ends_with(non_tls_reply),
            "unidirectional server-TLS s2c must stay outer-TLS encrypted"
        );
        assert!(
            has_trailing_close_notify_record(&sessions[0].s2c),
            "unidirectional server-TLS s2c must still emit outer close_notify"
        );
        let snap = srv_ctrl.native_vless_server_snapshot().expect("srv snap");
        let reality = snap.reality.as_ref().expect("reality snap");
        assert_eq!(reality.direct_read_committed, 1);
        assert_eq!(reality.direct_write_committed, 0);
        assert_eq!(
            (snap.close_notify_received, snap.close_notify_sent, snap.tcp_write_shutdowns),
            (0, 1, 1),
            "only the TLS write direction (server) should emit outer close_notify"
        );
        assert!(matches!(
            client_records[0].report.upload_end,
            Some(VlessRawUploadEnd::TcpWriteShutdown { .. })
        ));
    }

    // --- Sub-case 3: Unidirectional direct (server direct_write, client remains in TLS framing) ---
    {
        let (server, tee, client, socks_addr) = start_reality_vision_pair(
            &dir,
            camouflage.addr,
            "reality-hc.test",
            short_id,
            &real_priv,
            &real_pub,
        );
        let ch = synthetic_tls13_client_hello();
        let sh = synthetic_tls13_server_hello();
        let down_1 = synthetic_tls13_app_record(&[0x31u8; 96]);
        let down_2 = synthetic_tls13_app_record(&[0x32u8; 128]);
        let non_tls_upload = b"plain-upload-keeps-client-in-outer-tls";

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind uni-s2c target");
        let target_addr = listener.local_addr().expect("target addr");
        let (tx_sh, rx_sh) = std::sync::mpsc::sync_channel::<()>(1);
        let (tx_down1, rx_down1) = std::sync::mpsc::sync_channel::<()>(1);
        let (ch_t, sh_t, d1_t, d2_t) = (ch.clone(), sh.clone(), down_1.clone(), down_2.clone());
        let target_handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept uni-s2c");
            let _ = sock.set_read_timeout(Some(IO_BOUND));
            let _ = sock.set_write_timeout(Some(IO_BOUND));
            let mut b = vec![0u8; ch_t.len()];
            sock.read_exact(&mut b).expect("read CH");
            assert_eq!(b, ch_t);
            sock.write_all(&sh_t).expect("write SH");
            rx_sh
                .recv_timeout(Duration::from_secs(5))
                .expect("client received SH");
            sock.write_all(&d1_t).expect("write down_1 (triggers server CMD=0x02)");
            rx_down1
                .recv_timeout(Duration::from_secs(5))
                .expect("client received down_1");
            sock.write_all(&d2_t).expect("write down_2 (raw post-direct)");
            sock.shutdown(Shutdown::Write).expect("target half-close");
            let mut rest = Vec::new();
            sock.read_to_end(&mut rest).expect("read non-TLS client upload");
            assert_eq!(rest, non_tls_upload);
        });

        let mut sock = socks5_connect(socks_addr, target_addr);
        sock.write_all(&ch).expect("send CH");
        let mut got_sh = vec![0u8; sh.len()];
        sock.read_exact(&mut got_sh).expect("read SH");
        assert_eq!(got_sh, sh);
        tx_sh.send(()).expect("signal SH");
        let mut got_d1 = vec![0u8; down_1.len()];
        sock.read_exact(&mut got_d1).expect("read down_1");
        assert_eq!(got_d1, down_1);
        tx_down1.send(()).expect("signal down_1");
        let mut got_d2 = Vec::new();
        sock.read_to_end(&mut got_d2).expect("read down_2 and server FIN");
        assert_eq!(got_d2, down_2);
        thread::sleep(Duration::from_millis(200));
        sock.write_all(non_tls_upload).expect("send non-TLS upload");
        sock.shutdown(Shutdown::Write).expect("client TLS FIN");
        drop(sock);
        target_handle.join().expect("uni-s2c target joined");

        let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
        let cli_ctrl = client.control();
        let _ = client.shutdown().expect("client shutdown");
        let client_records = cli_ctrl.drain_native_raw_socks_sessions();
        let srv_ctrl = server.control();
        let _ = server.shutdown().expect("server shutdown");
        drop(tee);

        assert!(
            sessions[0].s2c.ends_with(&down_2),
            "unidirectional server-direct s2c must end directly with raw down_2 (zero outer close_notify)"
        );
        assert!(
            has_trailing_close_notify_record(&sessions[0].c2s),
            "unidirectional client-TLS c2s must still emit outer close_notify"
        );
        let snap = srv_ctrl.native_vless_server_snapshot().expect("srv snap");
        let reality = snap.reality.as_ref().expect("reality snap");
        assert_eq!(reality.direct_read_committed, 0);
        assert_eq!(reality.direct_write_committed, 1);
        assert_eq!(
            (snap.close_notify_received, snap.close_notify_sent, snap.tcp_write_shutdowns),
            (1, 0, 1),
            "only the TLS write direction (client) should emit outer close_notify"
        );
        assert!(matches!(
            client_records[0].report.upload_end,
            Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
        ));
    }

    // --- Sub-case 4: Pre-direct half-close preserves outer close_notify in both directions ---
    {
        let (server, tee, client, socks_addr) = start_reality_vision_pair(
            &dir,
            camouflage.addr,
            "reality-hc.test",
            short_id,
            &real_priv,
            &real_pub,
        );
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind pre-direct target");
        let target_addr = listener.local_addr().expect("target addr");
        let target_handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept pre-direct");
            let _ = sock.set_read_timeout(Some(IO_BOUND));
            let _ = sock.set_write_timeout(Some(IO_BOUND));
            let mut req = Vec::new();
            sock.read_to_end(&mut req).expect("read plain req and client FIN");
            assert_eq!(req, b"pre-direct-plain-upload");
            thread::sleep(Duration::from_millis(150));
            sock.write_all(b"pre-direct-delayed-reply").expect("write reply");
            sock.shutdown(Shutdown::Write).expect("target FIN");
        });

        let mut sock = socks5_connect(socks_addr, target_addr);
        sock.write_all(b"pre-direct-plain-upload").expect("write req");
        sock.shutdown(Shutdown::Write).expect("client pre-direct half-close");
        let mut reply = Vec::new();
        sock.read_to_end(&mut reply).expect("read delayed reply");
        assert_eq!(reply, b"pre-direct-delayed-reply");
        drop(sock);
        target_handle.join().expect("pre-direct target joined");

        let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
        let cli_ctrl = client.control();
        let _ = client.shutdown().expect("client shutdown");
        let client_records = cli_ctrl.drain_native_raw_socks_sessions();
        let srv_ctrl = server.control();
        let _ = server.shutdown().expect("server shutdown");
        drop(tee);

        assert!(
            has_trailing_close_notify_record(&sessions[0].c2s)
                && has_trailing_close_notify_record(&sessions[0].s2c),
            "pre-direct half-close must preserve outer TLS close_notify in both directions"
        );
        let snap = srv_ctrl.native_vless_server_snapshot().expect("srv snap");
        let reality = snap.reality.as_ref().expect("reality snap");
        assert_eq!(reality.direct_read_committed, 0);
        assert_eq!(reality.direct_write_committed, 0);
        assert_eq!(
            (snap.close_notify_received, snap.close_notify_sent, snap.tcp_write_shutdowns),
            (1, 1, 1)
        );
        assert!(matches!(
            client_records[0].report.upload_end,
            Some(VlessRawUploadEnd::TlsCloseNotifyFlushed { .. })
        ));
    }
}
