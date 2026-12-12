// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Batch 2 (2026-10-01): Vision×Encryption and mixed-user sessions on the
//! actual shared async server engine (feature `experimental-vless-raw-async`).
//! A client Core (SOCKS inbound + Vision×Encryption raw outbound) drives the
//! server Core (`NativeVlessRawServerExperimental`) for both outer
//! combinations with canned real-shaped TLS1.3 records. The async snapshot
//! must prove the actual engine and the inner-Encryption Direct commits; the
//! Reality outer-TLS Direct counters must stay zero (the inner transition
//! never propagates).
//!
//! Exchange shape contract (mirrors the sync combo assets in
//! `vless_raw_encryption_tests.rs`): the first application flight of a
//! direction still travels inside a Vision Direct frame (framed on the
//! Encryption record layer); only the SECOND flight of that direction is raw
//! carrier bytes. Every scenario below therefore sends two flights per
//! direction (200 ms apart, the same batching guard as the sync assets) so
//! the inner Direct commit is followed by real raw bytes.

use super::encryption_core::*;
use super::*;
use crate::vless_raw_vision_tests::{
    tls13_app_record, tls13_client_hello_record, tls13_server_hello_record,
};

const UUID2: &str = "00000000-0000-0000-0000-000000000002";
const VISION: &str = "vision";
/// Batching guard between same-direction flights (sync assets use the same
/// 200 ms): without it two flights coalesce into one Vision batch and the
/// second one would stay framed instead of turning raw.
const FLIGHT_GAP: Duration = Duration::from_millis(200);

fn server_json_users(port: u16, reality: bool, observation: SocketAddr, vision_only: bool) -> String {
    let decryption = server_decryption();
    let users = if vision_only {
        serde_json::json!([{"uuid": UUID, "flow": VISION}])
    } else {
        serde_json::json!([{"uuid": UUID}, {"uuid": UUID2, "flow": VISION}])
    };
    if reality {
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "server",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": port},
                "settings": {"users": users, "decryption": decryption},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "reality",
                    "settings": {
                        "dest": observation.to_string(),
                        "serverNames": ["www.microsoft.com"],
                        "privateKey": REALITY_SERVER_PRIVATE_KEY,
                        "minClientVer": "26.6.27",
                        "maxClientVer": "26.6.27",
                        "maxTimeDiffSecs": 5,
                        "shortIds": ["1020304050607080"]
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string()
    } else {
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "server",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": port},
                "settings": {"users": users, "decryption": decryption},
                "transport": {"type": "tcp"}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string()
    }
}

fn vision_client_value(socks: SocketAddr, server: SocketAddr, rtt: &str, reality: bool, id: &str) -> serde_json::Value {
    let encryption = client_encryption(rtt);
    if reality {
        let public_key = reality_public_key();
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": socks.ip().to_string(), "port": socks.port()},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "raw",
                "protocol": "vless",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": {"uuid": id, "encryption": encryption, "flow": VISION},
                "transport": {"type": "tcp"},
                "security": {
                    "type": "reality",
                    "settings": {
                        "fingerprint": "chrome",
                        "serverName": "www.microsoft.com",
                        "publicKey": public_key,
                        "shortId": "1020304050607080",
                        "clientVer": "26.6.27"
                    }
                }
            }],
            "route": {"final": "raw"}
        })
    } else {
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": socks.ip().to_string(), "port": socks.port()},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "raw",
                "protocol": "vless",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": {"uuid": id, "encryption": encryption, "flow": VISION},
                "transport": {"type": "tcp"}
            }],
            "route": {"final": "raw"}
        })
    }
}

fn start_vision_client(server: SocketAddr, rtt: &str, reality: bool, id: &str) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let plan = parse_native_config_json(&vision_client_value(address, server, rtt, reality, id).to_string()).unwrap();
    let purpose = if reality {
        PlatformNetworkPurpose::RealityTcp
    } else {
        PlatformNetworkPurpose::VlessRawTcp
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(purpose),
    );
    let prepared = if reality {
        CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
            .with_vless_client(reality_client_core_config())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap()
    } else {
        CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
            .prepare()
            .unwrap()
    };
    assert_eq!(prepared.control().native_raw_socks_snapshot(), None);
    drop(reservation);
    prepared.start().unwrap()
}

fn start_vision_server(reality: bool, observation: SocketAddr, vision_only: bool) -> CoreInstance {
    let port = free_port();
    prepare_server(
        parse_native_config_json(&server_json_users(port, reality, observation, vision_only)).unwrap(),
        server_platform(),
    )
    .start()
    .unwrap()
}

/// Starts the Vision×Encryption server Core for one outer combination. The
/// selected engine must be the actual async server (observation snapshot
/// present), not only the configured mode name.
fn setup_vision_combo(reality: bool, observations: usize, vision_only: bool) -> (CoreInstance, CoreControl, Vec<JoinHandle<()>>) {
    let mut observation_owners = Vec::new();
    let mut fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    if reality {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        fallback = listener.local_addr().unwrap();
        for _ in 0..observations {
            observation_owners.push(observation_peer(listener.try_clone().unwrap()));
        }
    }
    let server = start_vision_server(reality, fallback, vision_only);
    let control = server.control();
    wait_server(&control, |snapshot| !reality || snapshot.reality.is_some());
    (server, control, observation_owners)
}

/// The client side of one canned-TLS1.3 Vision exchange with two application
/// flights per direction: `ClientHello`; `ServerHello` and `down_1` (Vision
/// frames); `up_1` (Direct frame) and raw `up_2`; raw `down_2`; exact EOF.
fn vision_exchange(client: &CoreInstance, target_address: SocketAddr) {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"srv-app-1");
    let up_1 = tls13_app_record(b"cli-app-1");
    let up_2 = tls13_app_record(b"cli-app-2");
    let down_2 = tls13_app_record(b"srv-app-2");
    let mut socket = socks_session(client, target_address, &client_hello);
    let mut buf = vec![0_u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    let mut buf = vec![0_u8; down_1.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_1);
    socket.write_all(&up_1).unwrap();
    thread::sleep(FLIGHT_GAP);
    socket.write_all(&up_2).unwrap();
    let mut buf = vec![0_u8; down_2.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, down_2);
    socket.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    socket.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
}

/// Scripted target for `vision_exchange`: exact records both ways. The gaps
/// keep same-direction flights in separate Vision batches so the second one
/// of each direction crosses the server as raw carrier bytes.
fn vision_target(listener: TcpListener) -> JoinHandle<()> {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"srv-app-1");
    let up_1 = tls13_app_record(b"cli-app-1");
    let up_2 = tls13_app_record(b"cli-app-2");
    let down_2 = tls13_app_record(b"srv-app-2");
    let upload = [up_1.clone(), up_2.clone()].concat();
    thread::spawn(move || {
        let mut socket = accept(&listener);
        let mut hello = vec![0_u8; client_hello.len()];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello, client_hello);
        socket.write_all(&server_hello).unwrap();
        thread::sleep(FLIGHT_GAP);
        socket.write_all(&down_1).unwrap();
        let mut rest = vec![0_u8; upload.len()];
        socket.read_exact(&mut rest).unwrap();
        assert_eq!(rest, upload);
        thread::sleep(FLIGHT_GAP);
        socket.write_all(&down_2).unwrap();
        let mut tail = Vec::new();
        socket.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, [] as [u8; 0]);
        socket.shutdown(Shutdown::Write).unwrap();
    })
}

/// The session committed the inner Encryption Direct transition exactly once
/// per direction and Vision session, and raw carrier bytes actually flowed
/// after each commit (the second flight of that direction).
fn assert_direct_evidence(snapshot: &RawServerAsyncSnapshot, sessions: usize) {
    assert_eq!(
        snapshot.encryption_direct_read_committed, sessions,
        "inner Encryption read Direct commits: {snapshot:?}"
    );
    assert_eq!(
        snapshot.encryption_direct_write_committed, sessions,
        "inner Encryption write Direct commits: {snapshot:?}"
    );
    assert!(snapshot.encryption_direct_raw_read_bytes > 0, "{snapshot:?}");
    assert!(snapshot.encryption_direct_raw_write_accepted_bytes > 0, "{snapshot:?}");
}

#[test]
fn encrypted_vision_core_plain_exact_and_direct_evidence() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = vision_target(target);
    let (server, control, observation_owners) = setup_vision_combo(false, 0, true);
    let client = start_vision_client(server.listener_addrs()[0], "1rtt", false, UUID);
    vision_exchange(&client, target_address);
    target_owner.join().unwrap();
    let records = close_client_core(client, 1);
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::VisionEncrypted));
    assert_eq!(
        records[0].report.io.encryption_handshake_mode,
        Some(VlessRawEncryptionHandshake::OneRtt)
    );
    let snapshot = wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
    assert_direct_evidence(&snapshot, 1);
    stop_server(server, &control, false, 1, 0);
    join_observation(observation_owners);
}

#[test]
fn encrypted_vision_core_reality_exact_and_direct_evidence() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = vision_target(target);
    let (server, control, observation_owners) = setup_vision_combo(true, 1, true);
    let client = start_vision_client(server.listener_addrs()[0], "1rtt", true, UUID);
    vision_exchange(&client, target_address);
    target_owner.join().unwrap();
    let records = close_client_core(client, 1);
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::VisionEncrypted));
    let snapshot = wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
    assert_direct_evidence(&snapshot, 1);
    // The inner Encryption Direct must not propagate to the outer Reality
    // TLS: its Direct counters and raw bytes stay zero.
    let reality = snapshot.reality.as_ref().unwrap();
    assert_eq!(
        (
            reality.direct_read_committed,
            reality.direct_write_committed,
            reality.direct_raw_read_bytes,
            reality.direct_raw_write_accepted_bytes
        ),
        (0, 0, 0, 0),
        "outer Reality TLS Direct must stay untouched: {snapshot:?}"
    );
    stop_server(server, &control, true, 1, 0);
    join_observation(observation_owners);
}

#[test]
fn encrypted_vision_core_plain_mixed_users_progress() {
    mixed_users_progress(false);
}

#[test]
fn encrypted_vision_core_reality_mixed_users_progress() {
    mixed_users_progress(true);
}

fn mixed_users_progress(reality: bool) {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    // Keep the None session alive while the Vision session exchanges data
    // through the same Encryption inbound/Core; assert their actual overlap.
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut upload = [0_u8; 13];
        socket.read_exact(&mut upload).unwrap();
        assert_eq!(&upload, b"mixed-none-up");
        socket.write_all(b"mixed-none-down").unwrap();
        let none_owner = thread::spawn(move || {
            let mut rest = Vec::new();
            socket.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, [] as [u8; 0]);
            socket.shutdown(Shutdown::Write).unwrap();
        });
        let client_hello = tls13_client_hello_record();
        let server_hello = tls13_server_hello_record();
        let down_1 = tls13_app_record(b"srv-app-1");
        let up_1 = tls13_app_record(b"cli-app-1");
        let up_2 = tls13_app_record(b"cli-app-2");
        let down_2 = tls13_app_record(b"srv-app-2");
        let upload = [up_1.clone(), up_2.clone()].concat();
        let mut socket = accept(&target);
        let mut hello = vec![0_u8; client_hello.len()];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello, client_hello);
        socket.write_all(&server_hello).unwrap();
        thread::sleep(FLIGHT_GAP);
        socket.write_all(&down_1).unwrap();
        let mut rest = vec![0_u8; upload.len()];
        socket.read_exact(&mut rest).unwrap();
        assert_eq!(rest, upload);
        thread::sleep(FLIGHT_GAP);
        socket.write_all(&down_2).unwrap();
        let mut tail = Vec::new();
        socket.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, [] as [u8; 0]);
        socket.shutdown(Shutdown::Write).unwrap();
        none_owner.join().unwrap();
    });
    let (server, control, observation_owners) = setup_vision_combo(reality, 2, false);
    let server_address = server.listener_addrs()[0];
    // flow=None user first.
    let none_client = start_client(server_address, "1rtt", reality);
    let mut socket = socks_session(&none_client, target_address, b"mixed-none-up");
    let mut download = [0_u8; 15];
    socket.read_exact(&mut download).unwrap();
    assert_eq!(&download, b"mixed-none-down");
    // Vision user on the same inbound/Core.
    let vision_client = start_vision_client(server_address, "1rtt", reality, UUID2);
    vision_exchange(&vision_client, target_address);
    let records = close_client_core(vision_client, 1);
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::VisionEncrypted));
    socket.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    socket.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    drop(socket);
    let records = close_client_core(none_client, 1);
    assert_eq!(records[0].report.io.body_mode, Some(VlessRawBodyMode::Encrypted));
    target_owner.join().unwrap();
    let snapshot = wait_server(&control, |snapshot| snapshot.sessions_completed == 2);
    assert_eq!(
        snapshot.active_peak, 2,
        "both account flows must actually overlap"
    );
    // Exactly the one Vision session committed inner Direct.
    assert_direct_evidence(&snapshot, 1);
    stop_server(server, &control, reality, 2, 0);
    join_observation(observation_owners);
}

#[test]
fn encrypted_vision_core_ticket_resume_zero_rtt() {
    for reality in [false, true] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_owner = thread::spawn(move || {
            for _ in 0..2 {
                let client_hello = tls13_client_hello_record();
                let server_hello = tls13_server_hello_record();
                let down_1 = tls13_app_record(b"srv-app-1");
                let up_1 = tls13_app_record(b"cli-app-1");
                let up_2 = tls13_app_record(b"cli-app-2");
                let down_2 = tls13_app_record(b"srv-app-2");
                let upload = [up_1.clone(), up_2.clone()].concat();
                let mut socket = accept(&target);
                let mut hello = vec![0_u8; client_hello.len()];
                socket.read_exact(&mut hello).unwrap();
                assert_eq!(hello, client_hello);
                socket.write_all(&server_hello).unwrap();
                thread::sleep(FLIGHT_GAP);
                socket.write_all(&down_1).unwrap();
                let mut rest = vec![0_u8; upload.len()];
                socket.read_exact(&mut rest).unwrap();
                assert_eq!(rest, upload);
                thread::sleep(FLIGHT_GAP);
                socket.write_all(&down_2).unwrap();
                let mut tail = Vec::new();
                socket.read_to_end(&mut tail).unwrap();
                assert_eq!(tail, [] as [u8; 0]);
                socket.shutdown(Shutdown::Write).unwrap();
            }
        });
        let (server, control, observation_owners) = setup_vision_combo(reality, 2, true);
        // 0rtt mode: the first session buys the ticket (1-RTT), the second
        // resumes with a real 0-RTT first flight inside the same client Core
        // and the same server ticket cache.
        let client = start_vision_client(server.listener_addrs()[0], "0rtt", reality, UUID);
        for _ in 0..2 {
            vision_exchange(&client, target_address);
        }
        target_owner.join().unwrap();
        let records = close_client_core(client, 2);
        assert_eq!(
            records[0].report.io.encryption_handshake_mode,
            Some(VlessRawEncryptionHandshake::OneRtt)
        );
        assert_eq!(
            records[1].report.io.encryption_handshake_mode,
            Some(VlessRawEncryptionHandshake::ZeroRtt)
        );
        assert!(records.iter().all(|record| record.report.io.body_mode
            == Some(VlessRawBodyMode::VisionEncrypted)));
        let snapshot = wait_server(&control, |snapshot| snapshot.sessions_completed == 2);
        // Only the handshake mode differs: both sessions still classified
        // and committed inner Direct exactly once each.
        assert_direct_evidence(&snapshot, 2);
        stop_server(server, &control, reality, 2, 0);
        join_observation(observation_owners);
    }
}

#[test]
fn encrypted_vision_core_upload_eof_delayed_reply_survives_beyond_one_second() {
    const DELAY: Duration = Duration::from_millis(1200);
    for reality in [false, true] {
        let client_hello = tls13_client_hello_record();
        let server_hello = tls13_server_hello_record();
        let up_1 = tls13_app_record(b"vision-upload-before-eof-1");
        let up_2 = tls13_app_record(b"vision-upload-before-eof-2");
        let down_1 = tls13_app_record(b"vision-reply-after-eof-1");
        let down_2 = tls13_app_record(b"vision-reply-after-eof-2");
        let upload = [up_1.clone(), up_2.clone()].concat();
        let reply = [down_1.clone(), down_2.clone()].concat();
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let (t_hello, t_sh, t_rest, t_d1, t_d2) = (
            client_hello.clone(),
            server_hello.clone(),
            upload.clone(),
            down_1.clone(),
            down_2.clone(),
        );
        let target_owner = thread::spawn(move || {
            let mut socket = accept(&target);
            let mut hello = vec![0_u8; t_hello.len()];
            socket.read_exact(&mut hello).unwrap();
            assert_eq!(hello, t_hello);
            socket.write_all(&t_sh).unwrap();
            let mut rest = Vec::new();
            socket.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, t_rest);
            thread::sleep(DELAY);
            socket.write_all(&t_d1).unwrap();
            thread::sleep(FLIGHT_GAP);
            socket.write_all(&t_d2).unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
        });
        let (server, control, observation_owners) = setup_vision_combo(reality, 1, true);
        let client = start_vision_client(server.listener_addrs()[0], "1rtt", reality, UUID);
        let mut socket = socks_session(&client, target_address, &client_hello);
        let mut buf = vec![0_u8; server_hello.len()];
        socket.read_exact(&mut buf).unwrap();
        assert_eq!(buf, server_hello);
        socket.write_all(&up_1).unwrap();
        thread::sleep(FLIGHT_GAP);
        socket.write_all(&up_2).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let started = Instant::now();
        let mut got = Vec::new();
        socket.read_to_end(&mut got).unwrap();
        assert_eq!(got, reply);
        assert!(started.elapsed() >= DELAY, "reverse progress survived the half-close");
        drop(socket);
        target_owner.join().unwrap();
        close_client_core(client, 1);
        let snapshot = wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
        assert_direct_evidence(&snapshot, 1);
        stop_server(server, &control, reality, 1, 0);
        join_observation(observation_owners);
    }
}

#[test]
fn encrypted_vision_core_reality_download_eof_delayed_upload_survives_beyond_one_second() {
    const DELAY: Duration = Duration::from_millis(1200);
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let down_1 = tls13_app_record(b"vision-download-before-eof-1");
    let down_2 = tls13_app_record(b"vision-download-before-eof-2");
    let up_1 = tls13_app_record(b"vision-late-upload-1");
    let up_2 = tls13_app_record(b"vision-late-upload-2");
    let download = [server_hello.clone(), down_1.clone(), down_2.clone()].concat();
    let upload = [client_hello.clone(), up_1.clone(), up_2.clone()].concat();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let (t_sh, t_d1, t_d2, t_up) = (
        server_hello.clone(),
        down_1.clone(),
        down_2.clone(),
        upload.clone(),
    );
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        socket.write_all(&t_sh).unwrap();
        thread::sleep(FLIGHT_GAP);
        socket.write_all(&t_d1).unwrap();
        thread::sleep(FLIGHT_GAP);
        socket.write_all(&t_d2).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut up = Vec::new();
        socket.read_to_end(&mut up).unwrap();
        assert_eq!(up, t_up, "late upload after download EOF must be byte-exact");
    });
    let (server, control, observation_owners) = setup_vision_combo(true, 1, true);
    let client = start_vision_client(server.listener_addrs()[0], "1rtt", true, UUID);
    let mut socket = socks_session(&client, target_address, &client_hello);
    let started = Instant::now();
    let mut down = Vec::new();
    socket.read_to_end(&mut down).unwrap();
    assert_eq!(down, download);
    thread::sleep(DELAY);
    socket.write_all(&up_1).unwrap();
    thread::sleep(FLIGHT_GAP);
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    assert!(started.elapsed() >= DELAY);
    drop(socket);
    target_owner.join().unwrap();
    close_client_core(client, 1);
    let snapshot = wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
    assert_direct_evidence(&snapshot, 1);
    stop_server(server, &control, true, 1, 0);
    join_observation(observation_owners);
}

#[test]
fn encrypted_vision_core_reality_cancel_after_upload_eof_is_whole_session() {
    let client_hello = tls13_client_hello_record();
    let server_hello = tls13_server_hello_record();
    let up_1 = tls13_app_record(b"vision-upload-then-cancel-1");
    let up_2 = tls13_app_record(b"vision-upload-then-cancel-2");
    let upload = [up_1.clone(), up_2.clone()].concat();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let (t_hello, t_sh, t_up) = (client_hello.clone(), server_hello.clone(), upload.clone());
    let (parked_tx, parked_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut hello = vec![0_u8; t_hello.len()];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello, t_hello);
        socket.write_all(&t_sh).unwrap();
        let mut rest = vec![0_u8; t_up.len()];
        socket.read_exact(&mut rest).unwrap();
        assert_eq!(rest, t_up);
        let mut after_upload = [0_u8; 1];
        assert_eq!(
            socket.read(&mut after_upload).unwrap(),
            0,
            "target must observe upload EOF before Core cancellation"
        );
        // Keep the reverse direction open after the proven upload EOF.
        parked_tx.send(()).unwrap();
        release_rx.recv_timeout(BOUND).unwrap();
        drop(socket);
    });
    let (server, control, observation_owners) = setup_vision_combo(true, 1, true);
    let client = start_vision_client(server.listener_addrs()[0], "1rtt", true, UUID);
    let mut socket = socks_session(&client, target_address, &client_hello);
    let mut buf = vec![0_u8; server_hello.len()];
    socket.read_exact(&mut buf).unwrap();
    assert_eq!(buf, server_hello);
    socket.write_all(&up_1).unwrap();
    thread::sleep(FLIGHT_GAP);
    socket.write_all(&up_2).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    // The target received the whole upload and holds its side open: the
    // server session is parked on the target read. The client session is
    // still parked on the download, so the server Core stops first: the
    // whole-Core stop cancels the parked session as one typed whole-session
    // cancellation (never a relay failure) and drops the client connection,
    // which then lets the client session finish on its own.
    parked_rx.recv_timeout(BOUND).unwrap();
    let snapshot = stop_server_with_cancel(server, &control, true, 0, 0, 1);
    assert_eq!(snapshot.relay_failures, 0);
    let mut after_cancel = Vec::new();
    socket.read_to_end(&mut after_cancel).unwrap();
    assert!(
        after_cancel.is_empty(),
        "Core cancellation must finish the held download"
    );
    drop(socket);
    close_client_core(client, 1);
    release_tx.send(()).unwrap();
    target_owner.join().unwrap();
    join_observation(observation_owners);
}

#[test]
fn encrypted_vision_core_wrong_key_rejected_then_same_core_recovers() {
    for reality in [false, true] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_owner = vision_target(target);
        let (server, control, observation_owners) = setup_vision_combo(reality, 2, true);
        let server_address = server.listener_addrs()[0];
        // Wrong fixture key: rejection happens at the encryption layer, no
        // destination is dialed and no business byte leaks.
        let wrong = {
            let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
            let address = reservation.local_addr().unwrap();
            let encryption = serde_json::json!({
                "mode": "random",
                "rtt": "1rtt",
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                "publicKeys": [enc_public(&WRONG_SECRET)]
            });
            let json = if reality {
                let public_key = reality_public_key();
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "local",
                        "protocol": "socks",
                        "listen": {"address": address.ip().to_string(), "port": address.port()},
                        "settings": {"versions": ["5"], "udpRelay": false}
                    }],
                    "outbound": [{
                        "tag": "raw",
                        "protocol": "vless",
                        "server": {"address": server_address.ip().to_string(), "port": server_address.port()},
                        "settings": {"uuid": UUID, "encryption": encryption, "flow": VISION},
                        "transport": {"type": "tcp"},
                        "security": {
                            "type": "reality",
                            "settings": {
                                "fingerprint": "chrome",
                                "serverName": "www.microsoft.com",
                                "publicKey": public_key,
                                "shortId": "1020304050607080",
                                "clientVer": "26.6.27"
                            }
                        }
                    }],
                    "route": {"final": "raw"}
                })
            } else {
                serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "local",
                        "protocol": "socks",
                        "listen": {"address": address.ip().to_string(), "port": address.port()},
                        "settings": {"versions": ["5"], "udpRelay": false}
                    }],
                    "outbound": [{
                        "tag": "raw",
                        "protocol": "vless",
                        "server": {"address": server_address.ip().to_string(), "port": server_address.port()},
                        "settings": {"uuid": UUID, "encryption": encryption, "flow": VISION},
                        "transport": {"type": "tcp"}
                    }],
                    "route": {"final": "raw"}
                })
            };
            let plan = parse_native_config_json(&json.to_string()).unwrap();
            let purpose = if reality {
                PlatformNetworkPurpose::RealityTcp
            } else {
                PlatformNetworkPurpose::VlessRawTcp
            };
            let platform = PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::none().with(purpose),
            );
            let prepared = if reality {
                CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
                    .with_vless_client(reality_client_core_config())
                    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
                    .prepare()
                    .unwrap()
            } else {
                CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, policy())
                    .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
                    .prepare()
                    .unwrap()
            };
            drop(reservation);
            prepared.start().unwrap()
        };
        // One bounded probe: the SOCKS layer must report the failure (never
        // a success), and no business byte may arrive.
        let mut probe = TcpStream::connect_timeout(&wrong.listener_addrs()[0], BOUND).unwrap();
        bounded(&probe);
        probe
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        probe.write_all(&[5, 1, 0]).unwrap();
        let mut method = [0; 2];
        probe.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&target_address.port().to_be_bytes());
        request.extend_from_slice(b"rejected-upload");
        probe.write_all(&request).unwrap();
        let mut reply = [0; 10];
        let outcome = probe.read_exact(&mut reply).map(|()| reply[1]);
        assert!(
            !matches!(outcome, Ok(0)),
            "wrong key must not establish the destination: {outcome:?}"
        );
        let tail = probe.read(&mut [0_u8; 1]);
        assert!(
            matches!(tail, Ok(0) | Err(_)),
            "wrong key must not deliver business bytes: {tail:?}"
        );
        drop(probe);
        let _ = close_client_core(wrong, 1);
        // Same server Core: the healthy Vision session still succeeds.
        let client = start_vision_client(server_address, "1rtt", reality, UUID);
        vision_exchange(&client, target_address);
        close_client_core(client, 1);
        target_owner.join().unwrap();
        let snapshot = wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
        assert_direct_evidence(&snapshot, 1);
        stop_server(server, &control, reality, 1, 1);
        join_observation(observation_owners);
    }
}