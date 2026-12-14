#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(feature = "production")]

//! Adversarial default-CI E2E regressions for REALITY server hardening:
//! 1. Fat-`dest` (>32 post-handshake NSTs) authenticated handshake invariant (<=2 NSTs,
//!    zero replayed dest post-handshake records), plus 33 tiny encrypted handshake records
//!    failing closed at `MAX_SHAPED_SERVER_HANDSHAKE_RECORDS = 32`.
//! 2. REALITY fallback relay client sudden-death (TCP RST and clean-FIN against a
//!    silent/half-open-tolerant `dest` holding for 15s, verifying prompt socket teardown and
//!    listener `active == 0` release; plus responsive `dest` half-close delivering full reply).
//! 3. Non-Vision REALITY `requirePqKeyExchange: true` full async `CoreInstance` wire-tee E2E
//!    (zero TLS Alert, zero HRR on non-PQ fallback; PQ client negotiates `X25519MLKEM768`) +
//!    `ServerTlsIo` mixed authenticated non-Vision + concurrent fallback close-count isolation.

mod vision_adversarial_support;

use std::io::{self, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use serde_json::json;
use socket2::{Domain, Protocol, Socket, Type};

use vision_adversarial_support::{
    CAMOUFLAGE_HTTP_REQ, CAMOUFLAGE_HTTP_RESP, CamouflageTlsServer, DirectionalTcpTee, IO_BOUND,
    TempDirGuard, TestLeaf, TestPki, build_outer_tls_client_config, connect_tcp_with_retry,
    free_v4_port, generate_reality_keypair, parse_server_hello_details, parse_tls_records,
    socks5_connect, start_core_instance, start_core_instance_with_fallback_ca,
};

const REALITY_USER_UUID: &str = "11111111-2222-4333-8444-555555555566";
const X25519_MLKEM768_GROUP: u16 = 0x11EC;

fn spawn_tcp_echo_target() -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind echo target");
    let addr = listener.local_addr().expect("echo target addr");
    listener
        .set_nonblocking(true)
        .expect("echo target nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    workers.push(thread::spawn(move || {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut buf = [0u8; 8192];
                        loop {
                            match tcp.read(&mut buf) {
                                Ok(0) => {
                                    let _ = tcp.shutdown(Shutdown::Write);
                                    break;
                                }
                                Ok(n) => {
                                    if tcp.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (addr, stop, handle)
}

/// Spawns a fat TLS 1.3 `dest` that sends `extra_nst_records` synthetic TLS 1.3 post-handshake
/// `ApplicationData` records immediately after its real `ServerHello` + encrypted handshake flight.
fn spawn_fat_nst_dest(
    leaf: &TestLeaf,
    extra_nst_records: usize,
) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("fat dest TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
        )
        .expect("fat dest cert");
    cfg.send_tls13_tickets = 2;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fat dest");
    let addr = listener.local_addr().expect("fat dest addr");
    listener.set_nonblocking(true).expect("fat dest nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    let cfg = Arc::clone(&cfg);
                    workers.push(thread::spawn(move || {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(mut conn) = ServerConnection::new(cfg) else {
                            return;
                        };
                        // Read ClientHello and flush ServerHello + encrypted handshake flight.
                        while conn.is_handshaking() {
                            if conn.wants_read() {
                                match conn.read_tls(&mut tcp) {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => {
                                        if conn.process_new_packets().is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            let mut emitted = false;
                            while conn.wants_write() {
                                match conn.write_tls(&mut tcp) {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => emitted = true,
                                }
                            }
                            if emitted {
                                // Immediately flood 48 extra post-handshake TLS 1.3 records
                                // right behind the server flight (mimicking a fat NST dest).
                                let mut flood = Vec::with_capacity(extra_nst_records * 85);
                                for i in 0..extra_nst_records {
                                    flood.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x50]);
                                    flood.extend(std::iter::repeat_n(
                                        u8::try_from(i & 0xFF).expect("byte"),
                                        80,
                                    ));
                                }
                                let _ = tcp.write_all(&flood);
                                let _ = tcp.flush();
                                break;
                            }
                        }
                        let mut drain = [0u8; 256];
                        let _ = tcp.read(&mut drain);
                    }));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (addr, stop, handle)
}

/// Spawns a pathological `dest` that replies to any `ClientHello` with a valid TLS 1.3
/// `ServerHello` + CCS + `tiny_encrypted_records` tiny 1-byte-plaintext encrypted records
/// (`17 03 03 00 12 <18 bytes>` = 1B plaintext + 1B content type + 16B AEAD tag),
/// triggering `MAX_SHAPED_SERVER_HANDSHAKE_RECORDS = 32` fail-closed rejection.
fn spawn_tiny_records_dest(
    leaf: &TestLeaf,
    tiny_encrypted_records: usize,
) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tiny dest TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.cert_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
            )
            .expect("tiny dest cert"),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind tiny dest");
    let addr = listener.local_addr().expect("tiny dest addr");
    listener
        .set_nonblocking(true)
        .expect("tiny dest nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::spawn(move || {
        let mut workers = Vec::new();
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    let cfg = Arc::clone(&cfg);
                    workers.push(thread::spawn(move || {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                        let Ok(mut conn) = ServerConnection::new(cfg) else {
                            return;
                        };
                        let mut first_flight = Vec::new();
                        while first_flight.is_empty() && conn.is_handshaking() {
                            if conn.wants_read() {
                                match conn.read_tls(&mut tcp) {
                                    Ok(0) | Err(_) => return,
                                    Ok(_) => {
                                        if conn.process_new_packets().is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                            while conn.wants_write() {
                                if conn.write_tls(&mut first_flight).unwrap_or(0) == 0 {
                                    break;
                                }
                            }
                        }
                        // Keep ONLY the real ServerHello (0x16) and CCS (0x14) records, then
                        // replace the encrypted handshake flight with `tiny_encrypted_records`
                        // tiny 18-byte encrypted TLS 1.3 records (each has 1B plaintext capacity).
                        let Ok(recs) = parse_tls_records(&first_flight) else {
                            return;
                        };
                        let mut crafted = Vec::new();
                        for r in recs {
                            if r.content_type == 0x16 || r.content_type == 0x14 {
                                crafted.push(r.content_type);
                                crafted.extend_from_slice(&r.legacy_version);
                                let len = u16::try_from(r.payload.len()).expect("len u16");
                                crafted.extend_from_slice(&len.to_be_bytes());
                                crafted.extend_from_slice(&r.payload);
                            }
                        }
                        for idx in 0..tiny_encrypted_records {
                            // TLS 1.3 encrypted record with 18-byte ciphertext = 1B plaintext + 1B type + 16B tag.
                            crafted.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x12]);
                            crafted.extend(std::iter::repeat_n(
                                u8::try_from((idx + 1) & 0xFF).expect("byte"),
                                18,
                            ));
                        }
                        let _ = tcp.write_all(&crafted);
                        let _ = tcp.flush();
                        let mut drain = [0u8; 64];
                        let _ = tcp.read(&mut drain);
                    }));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for w in workers {
            let _ = w.join();
        }
    });
    (addr, stop, handle)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies both fat-dest post-handshake NST flood shaping invariant and 33-record fail-closed cap"
)]
fn reality_fat_dest_post_handshake_nst_flood_invariant_and_33_tiny_records_fail_closed() {
    let dir = TempDirGuard::new("reality_fat_dest");
    let pki = TestPki::generate("Fat Dest CA");
    let leaf = pki.mint_server_leaf(&["fat-dest.test"]);
    let short_id = "0102030405060708";
    let (real_priv, real_pub) = generate_reality_keypair("fat-dest.test", short_id);

    // Part 1: Fat dest sending 48 post-handshake NST records -> authenticated client succeeds
    // with <= 2 NSTs and zero replayed dest post-handshake records on the outer s2c wire!
    {
        let (fat_dest_addr, fat_stop, fat_handle) = spawn_fat_nst_dest(&leaf, 48);
        let (echo_addr, echo_stop, echo_handle) = spawn_tcp_echo_target();
        let reality_port = free_v4_port();
        let socks_port = free_v4_port();

        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "reality-fat-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": reality_port},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": fat_dest_addr.to_string(),
                        "serverNames": ["fat-dest.test"],
                        "privateKey": real_priv,
                        "shortIds": [short_id]
                    }
                },
                "settings": {"users": [{"uuid": REALITY_USER_UUID}]}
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
                "tag": "reality-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "fat-dest.test",
                        "publicKey": real_pub,
                        "shortId": short_id,
                        "fingerprint": "chrome"
                    }
                },
                "settings": {"uuid": REALITY_USER_UUID}
            }],
            "route": {"final": "reality-out"}
        });
        let client = start_core_instance(&cli_cfg.to_string(), &dir.0);

        let mut sock = socks5_connect(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
            echo_addr,
        );
        let msg = b"fat-dest-48-nst-invariant-payload";
        sock.write_all(msg).expect("write echo msg");
        sock.shutdown(Shutdown::Write).expect("client FIN");
        let mut echoed = Vec::new();
        sock.read_to_end(&mut echoed).expect("read echoed msg");
        assert_eq!(echoed, msg);
        drop(sock);

        let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
        let _ = client.shutdown().expect("client shutdown");
        let _ = server.shutdown().expect("server shutdown");
        drop(tee);
        fat_stop.store(true, Ordering::Release);
        echo_stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&fat_dest_addr, Duration::from_millis(100));
        let _ = TcpStream::connect_timeout(&echo_addr, Duration::from_millis(100));
        fat_handle.join().expect("fat dest joined");
        echo_handle.join().expect("echo target joined");

        let s2c_recs = parse_tls_records(&sessions[0].s2c).expect("parse s2c TLS records");
        let app_records: Vec<_> = s2c_recs.iter().filter(|r| r.content_type == 0x17).collect();
        // Server emits shaped handshake flight (~1-3 records) + 1 coalesced NST record (<= 2 NSTs)
        // + 1 VLESS response/payload record + 1 close_notify = well below 12 total 0x17 records,
        // proving ZERO of the 48 fat-dest NST records were replayed!
        assert!(
            app_records.len() <= 12,
            "authenticated REALITY s2c must NOT replay fat dest's 48 post-handshake records; saw {} 0x17 records: {:?}",
            app_records.len(),
            app_records.iter().map(|r| r.payload.len()).collect::<Vec<_>>()
        );
        assert_eq!(
            app_records.iter().filter(|r| r.payload.len() == 80).count(),
            0,
            "zero 80-byte synthetic fat-dest post-handshake records may appear on authenticated s2c wire"
        );
    }

    // Part 2: Pathological dest sending 33 tiny 1-byte-plaintext encrypted handshake records
    // before reaching required_plaintext -> fails closed at MAX_SHAPED_SERVER_HANDSHAKE_RECORDS = 32
    // without emitting ServerHello to the client!
    {
        let (tiny_dest_addr, tiny_stop, tiny_handle) = spawn_tiny_records_dest(&leaf, 33);
        let reality_port = free_v4_port();
        let socks_port = free_v4_port();

        let srv_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "reality-tiny-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": reality_port},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": tiny_dest_addr.to_string(),
                        "serverNames": ["fat-dest.test"],
                        "privateKey": real_priv,
                        "shortIds": [short_id]
                    }
                },
                "settings": {"users": [{"uuid": REALITY_USER_UUID}]}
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
                "tag": "reality-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "fat-dest.test",
                        "publicKey": real_pub,
                        "shortId": short_id,
                        "fingerprint": "chrome"
                    }
                },
                "settings": {"uuid": REALITY_USER_UUID}
            }],
            "route": {"final": "reality-out"}
        });
        let client = start_core_instance(&cli_cfg.to_string(), &dir.0);

        // Attempt SOCKS5 connect; REALITY server must fail closed before emitting ServerHello.
        let mut sock = connect_tcp_with_retry(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port)),
            Duration::from_secs(5),
        );
        sock.write_all(&[0x05, 0x01, 0x00]).expect("SOCKS greeting");
        let mut method = [0u8; 2];
        sock.read_exact(&mut method).expect("SOCKS method");
        sock.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x01, 0xBB])
            .expect("SOCKS connect");
        let mut reply = [0u8; 10];
        let rep_res = sock.read(&mut reply);
        if let Ok(n) = rep_res
            && n >= 2
        {
            assert_ne!(
                reply[1], 0x00,
                "33 tiny encrypted dest records must NOT authenticate"
            );
        }
        drop(sock);

        let sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
        let _ = client.shutdown().expect("client shutdown");
        let srv_ctrl = server.control();
        let _ = server.shutdown().expect("server shutdown");
        drop(tee);
        tiny_stop.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&tiny_dest_addr, Duration::from_millis(100));
        tiny_handle.join().expect("tiny dest joined");

        assert!(
            sessions[0].s2c.is_empty(),
            "fail-closed 33-record shaping rejection must emit zero ServerHello bytes to client, got {} bytes",
            sessions[0].s2c.len()
        );
        let srv_snap = srv_ctrl
            .native_vless_server_snapshot()
            .expect("server snapshot");
        assert!(
            srv_snap.handshake_failures >= 1,
            "server must record handshake failure on >32 tiny encrypted dest records"
        );
        let reality_snap = srv_snap.reality.as_ref().expect("reality snap");
        assert_eq!(reality_snap.authenticated_completed, 0);
    }
}

#[derive(Clone, Copy)]
enum DestBehavior {
    /// Completes TLS 1.3 handshake, reads client FIN/EOF, then holds the connection open
    /// silently for 15 seconds unless the proxy closes the upstream socket!
    SilentHalfOpenHold,
    /// Completes TLS 1.3 handshake, reads client request and waits for client FIN,
    /// sleeps 250ms, then writes full response + `close_notify` + FIN.
    ResponsiveHalfClose,
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E fallback test verifies RST, clean-FIN silent dest drain timeout, and responsive dest half-close"
)]
fn reality_fallback_client_sudden_death_rst_and_clean_fin_against_silent_and_responsive_dest() {
    let dir = TempDirGuard::new("reality_fallback_sudden_death");
    let pki = TestPki::generate("Fallback Dest CA");
    let leaf = pki.mint_server_leaf(&["fallback-sd.test"]);
    let short_id = "1020304050607080";
    let (real_priv, _real_pub) = generate_reality_keypair("fallback-sd.test", short_id);

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut dest_tls_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("dest TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.cert_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_der.clone())),
        )
        .expect("dest cert");
    dest_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let dest_tls_cfg = Arc::new(dest_tls_cfg);

    let dest_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind fallback dest");
    let dest_addr = dest_listener.local_addr().expect("dest addr");
    let mode_queue = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from([
        DestBehavior::SilentHalfOpenHold,  // Case 1: TCP RST client sudden-death
        DestBehavior::SilentHalfOpenHold,  // Case 2: Clean-FIN client sudden-death
        DestBehavior::ResponsiveHalfClose, // Case 3: Responsive dest half-close
    ])));
    let (tx_dest_closed, rx_dest_closed) = std::sync::mpsc::channel::<(&'static str, Duration)>();
    let dest_stop = Arc::new(AtomicBool::new(false));
    let dest_stop_bg = Arc::clone(&dest_stop);
    let dest_cfg_bg = Arc::clone(&dest_tls_cfg);
    dest_listener
        .set_nonblocking(true)
        .expect("dest nonblocking");

    let dest_worker = thread::spawn(move || {
        let mut conns = Vec::new();
        while !dest_stop_bg.load(Ordering::Acquire) {
            match dest_listener.accept() {
                Ok((tcp, _)) => {
                    let Some(behavior) = mode_queue.lock().expect("lock mode queue").pop_front()
                    else {
                        break;
                    };
                    let cfg = Arc::clone(&dest_cfg_bg);
                    let tx = tx_dest_closed.clone();
                    conns.push(thread::spawn(move || {
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_nodelay(true);
                        let _ = tcp.set_read_timeout(Some(Duration::from_secs(20)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_secs(20)));
                        let conn = ServerConnection::new(cfg).expect("dest ServerConnection");
                        let mut tls = StreamOwned::new(conn, tcp);
                        match behavior {
                            DestBehavior::SilentHalfOpenHold => {
                                // Complete handshake and read initial fallback request byte.
                                let mut req = [0u8; 64];
                                let n = tls.read(&mut req).expect("dest read initial request");
                                assert!(n > 0);
                                let _ = tls.write_all(b"ack");
                                let _ = tls.flush();
                                // Wait for client death (FIN or RST) on read half.
                                let mut drain = [0u8; 64];
                                let _ = tls.read(&mut drain);
                                let after_eof = Instant::now();
                                // Ignore read-EOF and hold write half open for up to 15s,
                                // probing periodically to observe when proxy actually drops the
                                // upstream socket (write returns EPIPE/ECONNRESET)!
                                let hold_deadline = after_eof + Duration::from_secs(15);
                                while Instant::now() < hold_deadline {
                                    thread::sleep(Duration::from_millis(100));
                                    if tls.sock.write_all(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]).is_err() {
                                        break;
                                    }
                                }
                                let _ = tx.send(("silent-closed", after_eof.elapsed()));
                            }
                            DestBehavior::ResponsiveHalfClose => {
                                let mut req = Vec::new();
                                let mut buf = [0u8; 256];
                                loop {
                                    match tls.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(n) => req.extend_from_slice(&buf[..n]),
                                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                                            break;
                                        }
                                        Err(err) => panic!("responsive dest read failed: {err}"),
                                    }
                                }
                                assert_eq!(req, CAMOUFLAGE_HTTP_REQ);
                                thread::sleep(Duration::from_millis(250));
                                tls.write_all(CAMOUFLAGE_HTTP_RESP)
                                    .expect("responsive dest write");
                                tls.flush().expect("responsive dest flush");
                                tls.conn.send_close_notify();
                                tls.flush().expect("responsive dest close_notify");
                                let _ = tls.sock.shutdown(Shutdown::Write);
                                let _ = tx.send(("responsive-done", Duration::ZERO));
                            }
                        }
                    }));
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        for c in conns {
            let _ = c.join();
        }
    });

    let reality_port = free_v4_port();
    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "reality-fb-sd-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": reality_port},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": dest_addr.to_string(),
                    "serverNames": ["fallback-sd.test"],
                    "privateKey": real_priv,
                    "shortIds": [short_id]
                }
            },
            "settings": {"users": [{"uuid": REALITY_USER_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);
    let srv_ctrl = server.control();
    let reality_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, reality_port));
    let outer_cli_cfg = build_outer_tls_client_config(&pki, true);

    let wait_active_zero = |label: &str, bound: Duration| {
        let deadline = Instant::now() + bound;
        loop {
            let snap = srv_ctrl
                .native_vless_server_snapshot()
                .expect("live server snapshot");
            if snap.active == 0 {
                return snap;
            }
            assert!(
                Instant::now() < deadline,
                "{label}: listener active permit leaked (active={}) after {bound:?}",
                snap.active
            );
            thread::sleep(Duration::from_millis(25));
        }
    };

    // Case 1: TCP RST sudden-death (SO_LINGER(0)) against silent half-open dest.
    {
        let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).expect("socket");
        sock.connect(&reality_addr.into()).expect("connect RST client");
        let tcp: TcpStream = sock.into();
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(IO_BOUND));
        let _ = tcp.set_write_timeout(Some(IO_BOUND));
        let conn = ClientConnection::new(
            Arc::clone(&outer_cli_cfg),
            ServerName::try_from("fallback-sd.test".to_owned()).expect("SNI"),
        )
        .expect("client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"rst-trigger").expect("write rst trigger");
        tls.flush().expect("flush rst trigger");
        let mut ack = [0u8; 3];
        tls.read_exact(&mut ack).expect("read dest ack");
        assert_eq!(&ack, b"ack");
        // Send true TCP RST via SO_LINGER(Some(0)) on drop.
        let s2 = socket2::SockRef::from(&tls.sock);
        s2.set_linger(Some(Duration::ZERO))
            .expect("set SO_LINGER(0) for TCP RST");
        drop(tls);

        let snap = wait_active_zero("TCP RST client sudden-death", Duration::from_secs(4));
        assert_eq!(snap.active, 0);
        let (tag, elapsed) = rx_dest_closed
            .recv_timeout(Duration::from_secs(5))
            .expect("dest must observe RST teardown promptly");
        assert_eq!(tag, "silent-closed");
        assert!(
            elapsed < Duration::from_secs(4),
            "RST sudden-death must tear down silent dest promptly, took {elapsed:?}"
        );
    }

    // Case 2: Clean-FIN sudden-death against silent half-open dest (Bug 6 regression).
    // Must tear down dest and release listener active permit within FALLBACK_POST_CLIENT_EOF_DRAIN_TIMEOUT (3s)
    // rather than hanging for dest's 15-second hold!
    {
        let tcp = connect_tcp_with_retry(reality_addr, Duration::from_secs(5));
        let conn = ClientConnection::new(
            Arc::clone(&outer_cli_cfg),
            ServerName::try_from("fallback-sd.test".to_owned()).expect("SNI"),
        )
        .expect("client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"fin-trigger").expect("write fin trigger");
        tls.flush().expect("flush fin trigger");
        let mut ack = [0u8; 3];
        tls.read_exact(&mut ack).expect("read dest ack");
        assert_eq!(&ack, b"ack");
        // Clean TCP FIN without RST (as when an idle client process exits).
        tls.sock.shutdown(Shutdown::Write).expect("client clean FIN");
        drop(tls);

        let snap = wait_active_zero("clean-FIN client sudden-death", Duration::from_secs(7));
        assert_eq!(snap.active, 0);
        let (tag, elapsed) = rx_dest_closed
            .recv_timeout(Duration::from_secs(7))
            .expect("dest must observe bounded drain teardown on clean-FIN client death");
        assert_eq!(tag, "silent-closed");
        assert!(
            elapsed < Duration::from_secs(7),
            "clean-FIN sudden-death must release silent dest within bounded drain timeout (3s + jitter), took {elapsed:?} (15s = leak!)"
        );
    }

    // Case 3: Responsive dest half-close still delivers full response cleanly!
    {
        let tcp = connect_tcp_with_retry(reality_addr, Duration::from_secs(5));
        let conn = ClientConnection::new(
            Arc::clone(&outer_cli_cfg),
            ServerName::try_from("fallback-sd.test".to_owned()).expect("SNI"),
        )
        .expect("client conn");
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(CAMOUFLAGE_HTTP_REQ)
            .expect("write fallback HTTP request");
        tls.flush().expect("flush fallback HTTP request");
        tls.sock
            .shutdown(Shutdown::Write)
            .expect("client half-close before delayed response");
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp)
            .expect("responsive dest must deliver full HTTP response after client FIN");
        assert_eq!(resp, CAMOUFLAGE_HTTP_RESP);
        drop(tls);

        let (tag, _) = rx_dest_closed
            .recv_timeout(Duration::from_secs(5))
            .expect("responsive dest finished");
        assert_eq!(tag, "responsive-done");
        let snap = wait_active_zero("responsive dest half-close", Duration::from_secs(4));
        assert_eq!(snap.active, 0);
    }

    let srv_report = server.shutdown().expect("server shutdown");
    assert_eq!(srv_report.cleanup_failures(), []);
    dest_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect_timeout(&dest_addr, Duration::from_millis(100));
    dest_worker.join().expect("dest worker joined");
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "E2E test verifies requirePqKeyExchange wire-tee fallback/PQ handshake and ServerTlsIo mixed-fallback close-count isolation"
)]
fn reality_require_pq_key_exchange_async_core_wire_tee_and_server_tls_io_mixed_fallback_isolation()
{
    let dir = TempDirGuard::new("reality_pq_and_mixed_fallback");
    let pki = TestPki::generate("PQ Reality Dest CA");
    let leaf = pki.mint_server_leaf(&["pq-reality.test"]);
    let camouflage = CamouflageTlsServer::start(&leaf);
    let (echo_addr, echo_stop, echo_handle) = spawn_tcp_echo_target();

    let short_id = "deadbeefcafebabe";
    let (real_priv, real_pub) = generate_reality_keypair("pq-reality.test", short_id);
    let reality_port = free_v4_port();
    let socks_non_pq_port = free_v4_port();
    let socks_pq_port = free_v4_port();

    let srv_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "reality-pq-in",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": reality_port},
            "security": {
                "type": "reality",
                "settings": {
                    "dest": camouflage.addr.to_string(),
                    "serverNames": ["pq-reality.test"],
                    "privateKey": real_priv,
                    "shortIds": [short_id],
                    "requirePqKeyExchange": true
                }
            },
            "settings": {"users": [{"uuid": REALITY_USER_UUID}]}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let server = start_core_instance(&srv_cfg.to_string(), &dir.0);
    let tee = DirectionalTcpTee::start(SocketAddr::from((Ipv4Addr::LOCALHOST, reality_port)));

    let cli_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-non-pq",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_non_pq_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            },
            {
                "tag": "socks-pq",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": socks_pq_port},
                "settings": {"versions": ["5"], "udpRelay": false}
            }
        ],
        "outbound": [
            {
                "tag": "reality-non-pq",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "pq-reality.test",
                        "publicKey": real_pub,
                        "shortId": short_id,
                        "fingerprint": "chrome",
                        "disablePqKeyExchange": true
                    }
                },
                "settings": {"uuid": REALITY_USER_UUID}
            },
            {
                "tag": "reality-pq",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": tee.listen_addr.port()},
                "security": {
                    "type": "reality",
                    "settings": {
                        "serverName": "pq-reality.test",
                        "publicKey": real_pub,
                        "shortId": short_id,
                        "fingerprint": "chrome"
                    }
                },
                "settings": {"uuid": REALITY_USER_UUID}
            }
        ],
        "route": {
            "rules": [
                {"when": {"inbound": ["socks-non-pq"]}, "action": {"type": "route", "outbound": "reality-non-pq"}},
                {"when": {"inbound": ["socks-pq"]}, "action": {"type": "route", "outbound": "reality-pq"}}
            ],
            "final": "reality-pq"
        }
    });
    let client = start_core_instance_with_fallback_ca(&cli_cfg.to_string(), &dir.0, Some(&pki.ca_der));

    // Non-PQ REALITY client (valid credentials + disablePqKeyExchange=true) ->
    // silently falls back to camouflage dest with ZERO TLS Alert and ZERO HRR!
    {
        let mut sock = connect_tcp_with_retry(
            SocketAddr::from((Ipv4Addr::LOCALHOST, socks_non_pq_port)),
            Duration::from_secs(5),
        );
        sock.write_all(&[0x05, 0x01, 0x00]).expect("SOCKS greeting");
        let mut method = [0u8; 2];
        sock.read_exact(&mut method).expect("SOCKS method");
        let port_be = echo_addr.port().to_be_bytes();
        sock.write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, port_be[0], port_be[1]])
            .expect("SOCKS connect");
        let mut rep = [0u8; 10];
        let n = sock.read(&mut rep).expect("SOCKS reply");
        assert!(
            n >= 2 && rep[1] != 0x00,
            "non-PQ REALITY client must NOT authenticate under requirePqKeyExchange=true"
        );
        drop(sock);
    }

    let non_pq_sessions = tee.wait_for_sessions(1, Duration::from_secs(10));
    let fb_s2c_recs = parse_tls_records(&non_pq_sessions[0].s2c).expect("parse non-PQ fallback s2c");
    assert_eq!(
        fb_s2c_recs.iter().filter(|r| r.content_type == 0x15).count(),
        0,
        "non-PQ REALITY fallback must emit ZERO plaintext TLS Alert records"
    );
    let (fb_is_hrr, fb_group) =
        parse_server_hello_details(&fb_s2c_recs).expect("ServerHello present on non-PQ fallback");
    assert!(
        !fb_is_hrr,
        "non-PQ REALITY fallback must emit ZERO HelloRetryRequest"
    );
    assert_eq!(
        fb_group,
        Some(0x001D),
        "non-PQ REALITY fallback must negotiate classic X25519 (0x001D) with camouflage dest"
    );

    // Concurrent mixed workload: 2 authenticated non-Vision PQ REALITY sessions
    // alongside 2 unauthenticated classic X25519 fallback HTTPS probes to verify BOTH:
    // - PQ REALITY negotiates X25519MLKEM768 (0x11ec) with zero Alert and zero HRR
    // - `ServerTlsIo` close counts (`close_notify_received`, `close_notify_sent`,
    //   `tcp_write_shutdowns`) count ONLY the 2 authenticated sessions and NEVER fallback sessions!
    let classic_provider = {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        Arc::new(p)
    };
    let mut classic_roots = rustls::RootCertStore::empty();
    classic_roots.add(pki.ca_der.clone()).expect("add dest CA");
    let mut classic_cli_cfg = rustls::ClientConfig::builder_with_provider(classic_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("classic TLS 1.3")
        .with_root_certificates(classic_roots)
        .with_no_client_auth();
    classic_cli_cfg.resumption = rustls::client::Resumption::disabled();
    classic_cli_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let outer_cli_cfg = Arc::new(classic_cli_cfg);
    let tee_addr = tee.listen_addr;
    let pq_socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_pq_port));
    let fallback_ok_count = Arc::new(AtomicUsize::new(0));

    thread::scope(|scope| {
        let mut workers = Vec::new();
        for idx in 0..2usize {
            workers.push(scope.spawn(move || {
                let mut sock = socks5_connect(pq_socks_addr, echo_addr);
                let payload = format!("pq-authenticated-session-{idx}-payload");
                sock.write_all(payload.as_bytes()).expect("write PQ echo");
                sock.shutdown(Shutdown::Write).expect("PQ client FIN");
                let mut got = Vec::new();
                sock.read_to_end(&mut got).expect("read PQ echo");
                assert_eq!(got, payload.as_bytes());
            }));
        }
        for _ in 0..2usize {
            let cli_cfg = Arc::clone(&outer_cli_cfg);
            let ok_counter = Arc::clone(&fallback_ok_count);
            workers.push(scope.spawn(move || {
                let tcp = connect_tcp_with_retry(tee_addr, Duration::from_secs(5));
                let conn = ClientConnection::new(
                    cli_cfg,
                    ServerName::try_from("pq-reality.test".to_owned()).expect("SNI"),
                )
                .expect("fallback probe conn");
                let mut tls = StreamOwned::new(conn, tcp);
                tls.write_all(CAMOUFLAGE_HTTP_REQ)
                    .expect("fallback probe write");
                tls.flush().expect("fallback probe flush");
                let mut resp = Vec::new();
                tls.read_to_end(&mut resp).expect("fallback probe read");
                assert_eq!(resp, CAMOUFLAGE_HTTP_RESP);
                tls.conn.send_close_notify();
                let _ = tls.flush();
                let _ = tls.sock.shutdown(Shutdown::Write);
                ok_counter.fetch_add(1, Ordering::AcqRel);
            }));
        }
        for w in workers {
            w.join().expect("mixed workload worker joined");
        }
    });
    assert_eq!(fallback_ok_count.load(Ordering::Acquire), 2);

    let all_sessions = tee.wait_for_sessions(5, Duration::from_secs(10));
    let _ = client.shutdown().expect("client shutdown");
    let srv_ctrl = server.control();
    // Wait for the server's async session tasks to settle before
    // `server.shutdown()` cancels in-flight relays (avoids racing terminal
    // counters against shutdown `cancelled` on fast loopback teardown). The
    // non-PQ REALITY spiderX crawl may reset/close abruptly on Windows loopback
    // after seeing the camouflage response, so require all 3 fallbacks to
    // finish cleanly or fail on peer close while the 2 clean HTTPS probes
    // complete normally.
    let settle_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(snap) = srv_ctrl.native_vless_server_snapshot()
            && snap.active == 0
            && snap.reality.as_ref().is_some_and(|r| {
                r.authenticated_completed == 2
                    && r.fallback_started == 3
                    && r.fallback_completed + r.fallback_failed == 3
                    && r.fallback_cancelled == 0
            })
        {
            break;
        }
        assert!(
            Instant::now() < settle_deadline,
            "server did not finish settling 2 authenticated + 3 fallback sessions before shutdown: {:?}",
            srv_ctrl.native_vless_server_snapshot()
        );
        thread::sleep(Duration::from_millis(15));
    }
    let srv_report = server.shutdown().expect("server shutdown");
    assert_eq!(srv_report.cleanup_failures(), []);
    drop(tee);
    echo_stop.store(true, Ordering::Release);
    let _ = TcpStream::connect_timeout(&echo_addr, Duration::from_millis(100));
    echo_handle.join().expect("echo target joined");

    // Verify at least 2 sessions negotiated X25519MLKEM768 (0x11ec) with zero Alert and zero HRR.
    let mut pq_authenticated_wire_count = 0usize;
    for session in &all_sessions {
        let recs = parse_tls_records(&session.s2c).expect("valid s2c TLS records");
        assert_eq!(
            recs.iter().filter(|r| r.content_type == 0x15).count(),
            0,
            "zero plaintext TLS Alert records across all PQ & fallback sessions"
        );
        if let Some((is_hrr, selected_group)) = parse_server_hello_details(&recs) {
            assert!(!is_hrr, "zero HelloRetryRequest across all PQ & fallback sessions");
            if selected_group == Some(X25519_MLKEM768_GROUP) {
                pq_authenticated_wire_count += 1;
            }
        }
    }
    assert_eq!(
        pq_authenticated_wire_count, 2,
        "exactly 2 authenticated PQ REALITY sessions must select X25519MLKEM768 (0x11ec)"
    );

    // Verify ServerTlsIo close-count isolation: strictly 2 authenticated sessions, zero fallback pollution!
    let srv_snap = srv_ctrl
        .native_vless_server_snapshot()
        .expect("server snapshot");
    let reality_snap = srv_snap.reality.as_ref().expect("reality snapshot");
    assert_eq!(reality_snap.authenticated_completed, 2);
    assert_eq!(
        reality_snap.fallback_started, 3,
        "expected 1 non-PQ client fallback + 2 unauthenticated HTTPS probes = 3 fallbacks"
    );
    assert_eq!(
        reality_snap.fallback_completed + reality_snap.fallback_failed,
        3,
        "all 3 fallback relays must settle before shutdown: {reality_snap:?}"
    );
    assert!(
        reality_snap.fallback_completed >= 2,
        "both explicit HTTPS fallback probes must complete cleanly: {reality_snap:?}"
    );
    assert_eq!(reality_snap.fallback_cancelled, 0);
    assert_eq!(
        (
            srv_snap.close_notify_received,
            srv_snap.close_notify_sent,
            srv_snap.tcp_write_shutdowns
        ),
        (2, 2, 2),
        "ServerTlsIo close counts must reflect strictly the 2 authenticated non-Vision sessions (zero fallback pollution)"
    );
}
