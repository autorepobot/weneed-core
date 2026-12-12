// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real dual-Core acceptance for the async VLESS Encryption raw server
//! engine (feature `experimental-vless-raw-async`): a client Core (SOCKS
//! inbound + encrypted VLESS raw outbound, `NativeVlessRawExperimental`)
//! against the actual server Core (`NativeVlessRawServerExperimental`) for
//! both outer combinations (no outer TLS, Reality). Covers client-first,
//! server-first, SOCKS pipeline preread, exact bidirectional bytes across
//! records, same-server ticket resumption (first 1-RTT then real 0-RTT),
//! Reality half-close delays, and wrong-key rejection at the encryption
//! layer with same-Core recovery. The server report must prove the actual
//! async execution path, not only the configured mode name.
use super::*;
use crate::vless_encryption_server_async::{ENCRYPTED_READ_FILL_BYTES, HEADER_READ_BOUND_BYTES};

/// Apparatus-registered fixture keypair (local controlled peers only); the
/// wrong key proves rejection happens at the encryption layer.
pub(super) const ENC_SECRET: [u8; 32] = [0x5A; 32];
pub(super) const WRONG_SECRET: [u8; 32] = [0x33; 32];

pub(super) fn base64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(TABLE[usize::from((first & 3) << 4 | second >> 4)]));
        if chunk.len() > 1 {
            output.push(char::from(TABLE[usize::from((second & 15) << 2 | third >> 6)]));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}

pub(super) fn enc_public(secret: &[u8; 32]) -> String {
    base64url(&weneed_vless_encryption::x25519_public_key(secret).unwrap())
}

pub(super) fn client_encryption(rtt: &str) -> serde_json::Value {
    serde_json::json!({
        "mode": "random",
        "rtt": rtt,
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
        "publicKeys": [enc_public(&ENC_SECRET)]
    })
}

pub(super) fn server_decryption() -> serde_json::Value {
    serde_json::json!({
        "mode": "random",
        "ticketSecs": {"min": 60, "max": 60},
        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
        "privateKeys": [base64url(&ENC_SECRET)]
    })
}

/// The public half of the Core fixture `REALITY_SERVER_PRIVATE_KEY`.
pub(super) fn reality_public_key() -> String {
    let private: [u8; 32] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c,
        0x4b, 0x5a, 0x69, 0x78,
    ];
    base64url(&weneed_vless_encryption::x25519_public_key(&private).unwrap())
}

pub(super) fn plain_enc_server_json(port: u16) -> String {
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": {
                "users": [{"uuid": UUID}],
                "decryption": server_decryption()
            },
            "transport": {"type": "tcp"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string()
}

pub(super) fn reality_enc_server_json(port: u16, observation: SocketAddr) -> String {
    serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": port},
            "settings": {
                "users": [{"uuid": UUID}],
                "decryption": server_decryption()
            },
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
}
pub(super) fn client_value(
    socks: SocketAddr,
    server: SocketAddr,
    rtt: &str,
    reality: bool,
) -> serde_json::Value {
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
                "settings": {"uuid": UUID, "encryption": encryption},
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
                "settings": {"uuid": UUID, "encryption": encryption},
                "transport": {"type": "tcp"}
            }],
            "route": {"final": "raw"}
        })
    }
}

pub(super) fn reality_client_core_config() -> CoreVlessClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ORDINARY_ROOT)).unwrap();
    let verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let reality = RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap();
    CoreVlessClientConfig::new(reality, [26, 6, 27], provider, verifier)
}

pub(super) fn start_client(server: SocketAddr, rtt: &str, reality: bool) -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let plan =
        parse_native_config_json(&client_value(address, server, rtt, reality).to_string()).unwrap();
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

pub(super) fn start_encrypted_server(reality: bool, observation: SocketAddr) -> CoreInstance {
    let port = free_port();
    let json = if reality {
        reality_enc_server_json(port, observation)
    } else {
        plain_enc_server_json(port)
    };
    prepare_server(parse_native_config_json(&json).unwrap(), server_platform())
        .start()
        .unwrap()
}

pub(super) fn wait_server(
    control: &CoreControl,
    predicate: impl Fn(&RawServerAsyncSnapshot) -> bool,
) -> RawServerAsyncSnapshot {
    let deadline = Instant::now() + BOUND;
    loop {
        if let Some(snapshot) = control.native_vless_server_snapshot()
            && predicate(&snapshot)
        {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "async server observation deadline"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

/// Starts the encrypted server Core for one outer combination. Reality
/// combinations get one real TLS observation peer per expected
/// authentication: the Reality handshake borrows the target certificate
/// chain through that connection, so legitimate observation connections are
/// expected and counted separately from business target dials. The returned
/// owners are joined after the server stops.
pub(super) fn setup_combo(
    reality: bool,
    observations: usize,
) -> (CoreInstance, CoreControl, Vec<JoinHandle<()>>) {
    let mut observation_owners = Vec::new();
    let mut fallback = SocketAddr::from((Ipv4Addr::LOCALHOST, 4321));
    if reality {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        fallback = listener.local_addr().unwrap();
        for _ in 0..observations {
            observation_owners.push(observation_peer(listener.try_clone().unwrap()));
        }
    }
    let server = start_encrypted_server(reality, fallback);
    let control = server.control();
    // The selected engine must be the actual async server, not just the
    // configured mode name.
    wait_server(&control, |snapshot| !reality || snapshot.reality.is_some());
    (server, control, observation_owners)
}

pub(super) fn join_observation(owners: Vec<JoinHandle<()>>) {
    for owner in owners {
        owner.join().unwrap();
    }
}
pub(super) fn socks_session(core: &CoreInstance, target: SocketAddr, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}

pub(super) fn close_client_core(core: CoreInstance, expected: usize) -> Vec<CoreNativeRawSocksSessionRecord> {
    let control = core.control();
    let deadline = Instant::now() + BOUND;
    loop {
        let snapshot = control.native_raw_socks_snapshot().unwrap();
        if snapshot.tasks_joined == expected {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "client frontend did not join: {snapshot:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert!(!raw.shutdown_bound_exceeded);
    assert_eq!(raw.snapshot.reports_completed, expected);
    assert_eq!(raw.snapshot.worker_threads, 0);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), expected);
    assert_eq!(
        control
            .native_raw_socks_memory_snapshot()
            .unwrap()
            .queue_capacity,
        0
    );
    records
}

/// Bounded shutdown of the encrypted server Core: exact report counters plus
/// the drained async snapshot (tasks, permits, bridge, CPU jobs, buffers).
pub(super) fn stop_server(
    core: CoreInstance,
    control: &CoreControl,
    reality: bool,
    completed: usize,
    failed: usize,
) -> RawServerAsyncSnapshot {
    stop_server_with_cancel(core, control, reality, completed, failed, 0)
}

/// Bounded shutdown that also expects `cancelled` still-parked sessions: a
/// Core stop cancels them as whole sessions (typed cancellation, never a
/// relay failure), the report and the async snapshot agree on the count, and
/// every Encryption buffer registration drains with its owner (R2).
pub(super) fn stop_server_with_cancel(
    core: CoreInstance,
    control: &CoreControl,
    reality: bool,
    completed: usize,
    failed: usize,
    cancelled: usize,
) -> RawServerAsyncSnapshot {
    let address = core.listener_addrs()[0];
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert!(!report.shutdown_bound_exceeded());
    if reality {
        let Some(VlessServerCoreReport::Reality(server_report)) = report.native_vless_server()
        else {
            panic!("expected the Reality server report: {report:?}")
        };
        assert_eq!(server_report.authenticated_completed(), completed);
        assert_eq!(server_report.authenticated_failed(), failed);
        assert_eq!(server_report.fallback_started(), 0);
        assert_eq!(server_report.authenticated_cancelled(), cancelled);
        assert_eq!(server_report.worker_panics(), 0);
    } else {
        let Some(VlessServerCoreReport::Plain(server_report)) = report.native_vless_server()
        else {
            panic!("expected the plaintext server report: {report:?}")
        };
        assert_eq!(server_report.execution(), RawServerExecution::AsyncShared);
        assert_eq!(server_report.sessions_completed(), completed);
        assert_eq!(server_report.handshake_failures(), failed);
        assert_eq!(server_report.relay_failures(), 0);
        assert_eq!(server_report.sessions_cancelled(), cancelled);
        assert_eq!(server_report.worker_panics(), 0);
    }
    let snapshot = control.native_vless_server_snapshot().unwrap();
    assert_eq!(snapshot.tasks_started, snapshot.tasks_finished);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_joined);
    assert_eq!(
        (
            snapshot.active,
            snapshot.handshakes,
            snapshot.session_tasks,
            snapshot.raw_io
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        (snapshot.reserved_active, snapshot.reserved_handshakes),
        (0, 0)
    );
    assert_eq!(
        (
            snapshot.bridge_inflight,
            snapshot.bridge_queued,
            snapshot.bridge_active,
            snapshot.bridge_worker_alive
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(snapshot.sessions_cancelled, cancelled);
    let buffers = &snapshot.encryption_buffers;
    assert_eq!(
        (
            buffers.handshake_capacity,
            buffers.header_capacity,
            buffers.fill_capacity,
            buffers.facade_bytes,
            buffers.facade_capacity,
            buffers.codec_capacity
        ),
        (0, 0, 0, 0, 0, 0),
        "encryption buffer registrations must drain with their owners: {buffers:?}"
    );
    assert!(buffers.ticket_cache_service_owned);
    if reality {
        assert_eq!(snapshot.dispatch_failures, failed);
        let reality_snapshot = snapshot.reality.as_ref().unwrap();
        let cpu = reality_snapshot.cpu.as_ref().unwrap();
        assert_eq!(
            (cpu.queued, cpu.active, cpu.inflight, cpu.worker_alive),
            (0, 0, 0, 0)
        );
        assert_eq!(cpu.submitted, cpu.finished);
        assert_eq!(
            (
                reality_snapshot.buffers.client_wire_bytes,
                reality_snapshot.buffers.client_wire_capacity,
                reality_snapshot.buffers.target_replay_bytes
            ),
            (0, 0, 0)
        );
    }
    drop(TcpListener::bind(address).unwrap());
    snapshot
}

pub(super) fn xorshift_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut output = Vec::with_capacity(len);
    while output.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        output.extend_from_slice(&state.to_le_bytes());
    }
    output.truncate(len);
    output
}
#[test]
fn encrypted_core_client_first_upload_exact() {
    const UPLOAD: &[u8] = b"client-first-upload";
    const DOWNLOAD: &[u8] = b"client-first-download";
    for reality in [false, true] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_owner = thread::spawn(move || {
            let mut socket = accept(&target);
            let mut received = vec![0_u8; UPLOAD.len()];
            socket.read_exact(&mut received).unwrap();
            assert_eq!(received, UPLOAD);
            socket.write_all(DOWNLOAD).unwrap();
            let mut rest = Vec::new();
            socket.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, [] as [u8; 0]);
            socket.shutdown(Shutdown::Write).unwrap();
        });
        let (server, control, observation_owners) = setup_combo(reality, 1);
        let client = start_client(server.listener_addrs()[0], "1rtt", reality);
        let mut socket = socks_session(&client, target_address, b"");
        socket.write_all(UPLOAD).unwrap();
        let mut reply = vec![0_u8; DOWNLOAD.len()];
        socket.read_exact(&mut reply).unwrap();
        assert_eq!(reply, DOWNLOAD);
        socket.shutdown(Shutdown::Write).unwrap();
        let mut eof = Vec::new();
        socket.read_to_end(&mut eof).unwrap();
        assert_eq!(eof, [] as [u8; 0]);
        drop(socket);
        target_owner.join().unwrap();
        let records = close_client_core(client, 1);
        assert_eq!(
            records[0].report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        assert_eq!(
            records[0].report.io.encryption_handshake_mode,
            Some(VlessRawEncryptionHandshake::OneRtt)
        );
        wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
        stop_server(server, &control, reality, 1, 0);
        join_observation(observation_owners);
    }
}

#[test]
fn encrypted_core_server_first_banner_exact() {
    const BANNER: &[u8] = b"server-first-banner";
    const UPLOAD: &[u8] = b"upload-after-banner";
    for reality in [false, true] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_owner = thread::spawn(move || {
            let mut socket = accept(&target);
            socket.write_all(BANNER).unwrap();
            let mut received = Vec::new();
            socket.read_to_end(&mut received).unwrap();
            assert_eq!(received, UPLOAD);
            socket.shutdown(Shutdown::Write).unwrap();
        });
        let (server, control, observation_owners) = setup_combo(reality, 1);
        let client = start_client(server.listener_addrs()[0], "1rtt", reality);
        let mut socket = socks_session(&client, target_address, b"");
        let mut banner = vec![0_u8; BANNER.len()];
        socket.read_exact(&mut banner).unwrap();
        assert_eq!(banner, BANNER);
        socket.write_all(UPLOAD).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut eof = Vec::new();
        socket.read_to_end(&mut eof).unwrap();
        assert_eq!(eof, [] as [u8; 0]);
        drop(socket);
        target_owner.join().unwrap();
        let records = close_client_core(client, 1);
        assert_eq!(
            records[0].report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
        stop_server(server, &control, reality, 1, 0);
        join_observation(observation_owners);
    }
}

#[test]
fn encrypted_core_socks_pipeline_preread_exact() {
    const UPLOAD: &[u8] = b"pipelined-with-socks-request";
    const DOWNLOAD: &[u8] = b"pipeline-preread-download";
    for reality in [false, true] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_owner = thread::spawn(move || {
            let mut socket = accept(&target);
            let mut received = vec![0_u8; UPLOAD.len()];
            socket.read_exact(&mut received).unwrap();
            assert_eq!(received, UPLOAD);
            socket.write_all(DOWNLOAD).unwrap();
            let mut rest = Vec::new();
            socket.read_to_end(&mut rest).unwrap();
            assert_eq!(rest, [] as [u8; 0]);
            socket.shutdown(Shutdown::Write).unwrap();
        });
        let (server, control, observation_owners) = setup_combo(reality, 1);
        let client = start_client(server.listener_addrs()[0], "1rtt", reality);
        // The SOCKS request and the first application bytes share one write;
        // the server must forward exactly the application suffix.
        let mut socket = socks_session(&client, target_address, UPLOAD);
        let mut reply = vec![0_u8; DOWNLOAD.len()];
        socket.read_exact(&mut reply).unwrap();
        assert_eq!(reply, DOWNLOAD);
        socket.shutdown(Shutdown::Write).unwrap();
        let mut eof = Vec::new();
        socket.read_to_end(&mut eof).unwrap();
        assert_eq!(eof, [] as [u8; 0]);
        drop(socket);
        target_owner.join().unwrap();
        let records = close_client_core(client, 1);
        assert_eq!(
            records[0].report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
        stop_server(server, &control, reality, 1, 0);
        join_observation(observation_owners);
    }
}
#[test]
fn encrypted_core_bidirectional_large_exact() {
    const UPLOAD_LEN: usize = 384 * 1024;
    const DOWNLOAD_LEN: usize = 512 * 1024;
    for reality in [false, true] {
        let upload = xorshift_payload(0x5A5A_2026_0930, UPLOAD_LEN);
        let download = xorshift_payload(0xC3C3_0930_2026, DOWNLOAD_LEN);
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_upload = upload.clone();
        let target_download = download.clone();
        let target_owner = thread::spawn(move || {
            let socket = accept(&target);
            let mut reader = socket.try_clone().unwrap();
            let mut writer = socket;
            let down = thread::spawn(move || {
                for chunk in target_download.chunks(16 * 1024) {
                    writer.write_all(chunk).unwrap();
                }
                writer.shutdown(Shutdown::Write).unwrap();
            });
            let mut received = Vec::with_capacity(UPLOAD_LEN);
            reader.read_to_end(&mut received).unwrap();
            assert_eq!(received, target_upload);
            down.join().unwrap();
        });
        let (server, control, observation_owners) = setup_combo(reality, 1);
        let client = start_client(server.listener_addrs()[0], "1rtt", reality);
        let mut socket = socks_session(&client, target_address, b"");
        let mut writer = socket.try_clone().unwrap();
        let client_upload = upload.clone();
        let up = thread::spawn(move || {
            for chunk in client_upload.chunks(8 * 1024) {
                writer.write_all(chunk).unwrap();
            }
            writer.shutdown(Shutdown::Write).unwrap();
        });
        let mut received = Vec::with_capacity(DOWNLOAD_LEN);
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, download);
        up.join().unwrap();
        drop(socket);
        target_owner.join().unwrap();
        let records = close_client_core(client, 1);
        assert_eq!(
            records[0].report.result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
        stop_server(server, &control, reality, 1, 0);
        join_observation(observation_owners);
    }
}

#[test]
fn encrypted_core_ticket_resume_same_server_zero_rtt() {
    const UPLOAD: &[u8] = b"resume-upload";
    const DOWNLOAD: &[u8] = b"resume-download";
    for reality in [false, true] {
        let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target_address = target.local_addr().unwrap();
        let target_owner = thread::spawn(move || {
            for _ in 0..2 {
                let mut socket = accept(&target);
                let mut received = vec![0_u8; UPLOAD.len()];
                socket.read_exact(&mut received).unwrap();
                assert_eq!(received, UPLOAD);
                socket.write_all(DOWNLOAD).unwrap();
                let mut rest = Vec::new();
                socket.read_to_end(&mut rest).unwrap();
                assert_eq!(rest, [] as [u8; 0]);
                socket.shutdown(Shutdown::Write).unwrap();
            }
        });
        let (server, control, observation_owners) = setup_combo(reality, 2);
        // 0rtt mode: the first session buys the ticket (1-RTT), the second
        // resumes with a real 0-RTT first flight inside the same client Core.
        let client = start_client(server.listener_addrs()[0], "0rtt", reality);
        for _ in 0..2 {
            let mut socket = socks_session(&client, target_address, UPLOAD);
            let mut reply = vec![0_u8; DOWNLOAD.len()];
            socket.read_exact(&mut reply).unwrap();
            assert_eq!(reply, DOWNLOAD);
            socket.shutdown(Shutdown::Write).unwrap();
            let mut eof = Vec::new();
            socket.read_to_end(&mut eof).unwrap();
            assert_eq!(eof, [] as [u8; 0]);
            drop(socket);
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
        assert!(records
            .iter()
            .all(|record| record.report.result
                == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)));
        wait_server(&control, |snapshot| snapshot.sessions_completed == 2);
        stop_server(server, &control, reality, 2, 0);
        join_observation(observation_owners);
    }
}
#[test]
fn reality_encrypted_core_upload_eof_delayed_reply_survives() {
    const DELAY: Duration = Duration::from_millis(1200);
    const UPLOAD: &[u8] = b"upload-before-eof";
    const REPLY: &[u8] = b"delayed-reply-after-upload-eof";
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        assert_eq!(received, UPLOAD);
        thread::sleep(DELAY);
        socket.write_all(REPLY).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let (server, control, observation_owners) = setup_combo(true, 1);
    let client = start_client(server.listener_addrs()[0], "1rtt", true);
    let mut socket = socks_session(&client, target_address, UPLOAD);
    socket.shutdown(Shutdown::Write).unwrap();
    let started = Instant::now();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(reply, REPLY);
    assert!(
        elapsed >= DELAY,
        "the delayed reply must arrive after the target delay: {elapsed:?}"
    );
    drop(socket);
    target_owner.join().unwrap();
    let records = close_client_core(client, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
    stop_server(server, &control, true, 1, 0);
    join_observation(observation_owners);
}

#[test]
fn reality_encrypted_core_download_eof_delayed_upload_survives() {
    const DELAY: Duration = Duration::from_millis(1200);
    const DOWNLOAD: &[u8] = b"download-then-close";
    const LATE: &[u8] = b"late-upload-after-download-eof";
    let collected = Arc::new(std::sync::Mutex::new(Vec::new()));
    let collected_target = Arc::clone(&collected);
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        socket.write_all(DOWNLOAD).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut received = Vec::new();
        socket.read_to_end(&mut received).unwrap();
        *collected_target.lock().unwrap() = received;
    });
    let (server, control, observation_owners) = setup_combo(true, 1);
    let client = start_client(server.listener_addrs()[0], "1rtt", true);
    let mut socket = socks_session(&client, target_address, b"");
    let mut download = Vec::new();
    socket.read_to_end(&mut download).unwrap();
    assert_eq!(download, DOWNLOAD);
    thread::sleep(DELAY);
    socket.write_all(LATE).unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    drop(socket);
    target_owner.join().unwrap();
    assert_eq!(*collected.lock().unwrap(), LATE);
    let records = close_client_core(client, 1);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    // The registered race fix: the server session must fully deliver the
    // delayed upload before shutdown cancellation is requested.
    wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
    stop_server(server, &control, true, 1, 0);
    join_observation(observation_owners);
}

#[test]
fn reality_encrypted_core_wrong_key_rejected_then_same_core_recovers() {
    const UPLOAD: &[u8] = b"recovered-upload";
    const DOWNLOAD: &[u8] = b"recovered-download";
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let (server, control, observation_owners) = setup_combo(true, 2);
    // The wrong-key client rides a fully valid Reality channel; rejection
    // must happen at the VLESS Encryption layer only.
    let stream = super::reality_async_core::client(server.listener_addrs()[0]);
    let wrong_config = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "wrong",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 1},
                "settings": {
                    "uuid": UUID,
                    "encryption": {
                        "mode": "random",
                        "rtt": "1rtt",
                        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                        "publicKeys": [enc_public(&WRONG_SECRET)]
                    }
                },
                "transport": {"type": "tcp"}
            }],
            "route": {"final": "wrong"}
        })
        .to_string(),
    )
    .unwrap();
    let weneed_config_adapter::OutboundProtocolPlan::Vless(wrong_plan) =
        wrong_config.outbounds()[0].protocol()
    else {
        panic!("expected VLESS outbound");
    };
    let wrong = VlessOutboundRuntime::from_plan(wrong_plan).unwrap();
    let result = wrong.send_request(
        stream,
        Destination {
            port: target_address.port(),
            address: Address::Ipv4(Ipv4Addr::LOCALHOST),
        },
    );
    assert!(
        result.is_err(),
        "a client keyed to a different secret must fail the encryption handshake"
    );
    wait_server(&control, |snapshot| {
        snapshot
            .reality
            .as_ref()
            .is_some_and(|reality| reality.authenticated_failed == 1)
    });
    // The rejection happened before any business dial, and the valid Reality
    // layer never fell back to the observation target.
    target.set_nonblocking(true).unwrap();
    assert!(
        matches!(target.accept(), Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "the rejected client must never dial the business target"
    );
    // The same server Core recovers for a legal encrypted client.
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut received = vec![0_u8; UPLOAD.len()];
        socket.read_exact(&mut received).unwrap();
        assert_eq!(received, UPLOAD);
        socket.write_all(DOWNLOAD).unwrap();
        let mut rest = Vec::new();
        socket.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, [] as [u8; 0]);
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let client = start_client(server.listener_addrs()[0], "1rtt", true);
    let mut socket = socks_session(&client, target_address, UPLOAD);
    let mut reply = vec![0_u8; DOWNLOAD.len()];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(reply, DOWNLOAD);
    socket.shutdown(Shutdown::Write).unwrap();
    let mut eof = Vec::new();
    socket.read_to_end(&mut eof).unwrap();
    assert_eq!(eof, [] as [u8; 0]);
    drop(socket);
    target_owner.join().unwrap();
    let records = close_client_core(client, 1);
    assert_eq!(
        records[0].report.io.encryption_handshake_mode,
        Some(VlessRawEncryptionHandshake::OneRtt)
    );
    wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
    let snapshot = stop_server(server, &control, true, 1, 1);
    assert_eq!(snapshot.reality.as_ref().unwrap().fallback_started, 0);
    join_observation(observation_owners);
}

const CONTROL_UPLOAD: &[u8] = b"burst-control-upload";
const CONTROL_DOWNLOAD: &[u8] = b"burst-control-download";

/// One bounded request/reply/EOF round through the client Core SOCKS
/// frontend: exact uplink bytes, exact downlink echo, upload EOF forwarded,
/// and a clean transport close afterwards.
fn drive_session(socks: SocketAddr, target: SocketAddr, upload: &[u8], download: &[u8]) {
    let mut socket = TcpStream::connect_timeout(&socks, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket.write_all(upload).unwrap();
    let mut echoed = vec![0_u8; download.len()];
    socket.read_exact(&mut echoed).unwrap();
    assert_eq!(echoed, download);
    socket.shutdown(Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    socket.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, [] as [u8; 0]);
}

/// Echo target owning `count` connections on one listener. With `hold`, every
/// handler parks after receiving the exact upload until the observer releases
/// the barrier, making the concurrency peak deterministic.
fn echo_target(
    listener: TcpListener,
    count: usize,
    upload: &'static [u8],
    download: &'static [u8],
    hold: Option<(Arc<std::sync::Barrier>, Arc<std::sync::Barrier>)>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut handlers = Vec::new();
        for _ in 0..count {
            let mut socket = accept(&listener);
            let hold = hold.clone();
            handlers.push(thread::spawn(move || {
                let mut received = vec![0_u8; upload.len()];
                socket.read_exact(&mut received).unwrap();
                assert_eq!(received, upload);
                if let Some((arrived, release)) = hold {
                    arrived.wait();
                    release.wait();
                }
                socket.write_all(download).unwrap();
                let mut rest = Vec::new();
                socket.read_to_end(&mut rest).unwrap();
                assert_eq!(rest, [] as [u8; 0]);
                socket.shutdown(Shutdown::Write).unwrap();
            }));
        }
        for handler in handlers {
            handler.join().unwrap();
        }
    })
}

/// C16 burst phase: sixteen concurrent sessions held established by the
/// target-side barrier for a deterministic admission snapshot, then released
/// and fully drained on the same server Core.
fn burst_sixteen(socks: SocketAddr, target: TcpListener, control: &CoreControl) {
    const BURST: usize = 16;
    let address = target.local_addr().unwrap();
    let arrived = Arc::new(std::sync::Barrier::new(BURST + 1));
    let release = Arc::new(std::sync::Barrier::new(BURST + 1));
    let owner = echo_target(
        target,
        BURST,
        CONTROL_UPLOAD,
        CONTROL_DOWNLOAD,
        Some((Arc::clone(&arrived), Arc::clone(&release))),
    );
    let mut drivers = Vec::new();
    for _ in 0..BURST {
        drivers.push(thread::spawn(move || {
            drive_session(socks, address, CONTROL_UPLOAD, CONTROL_DOWNLOAD);
        }));
    }
    arrived.wait();
    let held = wait_server(control, |snapshot| {
        snapshot.active == BURST && snapshot.session_tasks == BURST
    });
    assert_eq!(
        held.worker_threads,
        crate::raw_server_async::RAW_SERVER_DRIVER_WORKERS,
        "OS network threads must not grow with connections"
    );
    assert!(held.handshakes <= held.handshake_capacity);
    assert!(held.active <= held.active_capacity);
    assert!(held.bridge_inflight <= held.bridge_inflight_capacity);
    // R2 (independent review): the C16 held point proves live Encryption
    // buffer activity at actual capacity with bounded short-pressure peaks.
    // Every established session owns exactly one fill buffer; handshake,
    // header, facade and codec registrations were driven non-zero by real
    // traffic and stay linear in the connection count.
    let buffers = &held.encryption_buffers;
    assert_eq!(
        (buffers.fill_capacity, buffers.fill_capacity_peak),
        (
            BURST * ENCRYPTED_READ_FILL_BYTES,
            BURST * ENCRYPTED_READ_FILL_BYTES
        ),
        "each established session owns one fill buffer at actual capacity: {buffers:?}"
    );
    assert!(buffers.handshake_capacity_peak > 0, "{buffers:?}");
    assert!(
        buffers.header_capacity_peak > 0
            && buffers.header_capacity_peak <= BURST * HEADER_READ_BOUND_BYTES,
        "header registrations stay protocol-bounded per connection: {buffers:?}"
    );
    assert!(buffers.facade_bytes_peak > 0, "{buffers:?}");
    assert!(buffers.facade_capacity_peak > 0, "{buffers:?}");
    assert!(buffers.codec_capacity_peak > 0, "{buffers:?}");
    release.wait();
    for driver in drivers {
        driver.join().unwrap();
    }
    let drained = wait_server(control, |snapshot| {
        snapshot.active == 0
            && snapshot.session_tasks == 0
            && snapshot.tasks_started == snapshot.tasks_finished
            && snapshot.tasks_finished == snapshot.tasks_joined
    });
    assert_eq!(drained.active_peak, BURST);
    assert_eq!(drained.session_task_peak, BURST);
    assert!(drained.handshake_peak <= drained.handshake_capacity);
    assert!(drained.bridge_inflight_peak <= drained.bridge_inflight_capacity);
    assert!(drained.bridge_queue_peak <= BURST);
    assert_eq!(
        drained.worker_threads,
        crate::raw_server_async::RAW_SERVER_DRIVER_WORKERS
    );
    owner.join().unwrap();
}

/// Short concurrency recycle control on one server Core per outer
/// combination: C0 baseline → C1 → C16 burst → drain → C1 recovery → stop.
/// Every active stage stays well under the 30-second observation budget. The
/// control proves fixed OS network worker threads, bounded admission/bridge
/// queues, exact bytes for every burst session, and complete recycling after
/// drain and stop; it is not a performance qualification.
#[test]
fn encrypted_core_concurrency_burst_recycle_control() {
    const BURST: usize = 16;
    const STAGE: Duration = Duration::from_secs(30);
    for reality in [false, true] {
        let first_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let first_address = first_target.local_addr().unwrap();
        let first_owner = echo_target(first_target, 1, CONTROL_UPLOAD, CONTROL_DOWNLOAD, None);
        let burst_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let final_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let final_address = final_target.local_addr().unwrap();
        let final_owner = echo_target(final_target, 1, CONTROL_UPLOAD, CONTROL_DOWNLOAD, None);
        let (server, control, observation_owners) = setup_combo(reality, BURST + 2);
        let client = start_client(server.listener_addrs()[0], "1rtt", reality);
        let socks = client.listener_addrs()[0];
        // C0: the engine is alive with its fixed workers and zero sessions.
        let idle = wait_server(&control, |snapshot| snapshot.listener_alive);
        assert_eq!(
            (idle.active, idle.session_tasks, idle.tasks_started),
            (0, 0, 0)
        );
        assert_eq!(
            idle.worker_threads,
            crate::raw_server_async::RAW_SERVER_DRIVER_WORKERS
        );
        // C1: one healthy session through both Cores.
        let began = Instant::now();
        drive_session(socks, first_address, CONTROL_UPLOAD, CONTROL_DOWNLOAD);
        wait_server(&control, |snapshot| snapshot.sessions_completed == 1);
        assert!(
            began.elapsed() < STAGE,
            "C1 stage exceeded the observation budget"
        );
        // C16 burst then drain on the same server Core.
        let began = Instant::now();
        burst_sixteen(socks, burst_target, &control);
        assert!(
            began.elapsed() < STAGE,
            "C16 burst and drain exceeded the observation budget"
        );
        // C1 again: the same Core stays healthy after the burst.
        let began = Instant::now();
        drive_session(socks, final_address, CONTROL_UPLOAD, CONTROL_DOWNLOAD);
        wait_server(&control, |snapshot| snapshot.sessions_completed == BURST + 2);
        assert!(
            began.elapsed() < STAGE,
            "recovery C1 exceeded the observation budget"
        );
        first_owner.join().unwrap();
        final_owner.join().unwrap();
        let records = close_client_core(client, BURST + 2);
        assert!(
            records
                .iter()
                .all(|record| record.report.result
                    == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)),
            "every control session must terminate on both directions closing: {records:?}"
        );
        let snapshot = stop_server(server, &control, reality, BURST + 2, 0);
        assert_eq!(snapshot.worker_threads, 0, "runtime workers recycled at stop");
        join_observation(observation_owners);
    }
}

/// R3 (independent review): with the upload direction half-closed and the
/// EOF already proven at the target, stopping the server Core cancels the
/// still-open download direction as one whole session: typed cancellation in
/// the report and the async snapshot (never a relay failure), the client
/// transport observing the close, and every Encryption buffer registration
/// drained with its owner (R2). The review control
/// `review_cancel_after_proven_upload_eof_is_whole_session` stays the named
/// cross-check; the former matrix row half-close mis-mapping is closed by
/// the real half-close here.
#[test]
fn reality_encrypted_core_upload_eof_then_cancel_is_whole_session() {
    const UPLOAD: &[u8] = b"upload-then-half-close";
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let (eof_tx, eof_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let target_owner = thread::spawn(move || {
        let mut socket = accept(&target);
        let mut upload = Vec::new();
        socket.read_to_end(&mut upload).unwrap();
        assert_eq!(upload, UPLOAD);
        eof_tx.send(()).unwrap();
        // Hold the download direction open until the server Core has stopped.
        release_rx.recv_timeout(BOUND).unwrap();
    });
    let (server, control, observation_owners) = setup_combo(true, 1);
    let client = start_client(server.listener_addrs()[0], "1rtt", true);
    let mut socket = socks_session(&client, target_address, UPLOAD);
    socket.shutdown(Shutdown::Write).unwrap();
    eof_rx
        .recv_timeout(BOUND)
        .expect("the target never observed the upload EOF");
    // The download direction is still open: the session must not complete.
    let held = wait_server(&control, |snapshot| snapshot.active == 1);
    assert_eq!(held.sessions_completed, 0);
    let snapshot = stop_server_with_cancel(server, &control, true, 0, 0, 1);
    assert_eq!(snapshot.sessions_cancelled, 1);
    // The whole-session cancel propagates to the still-open client transport.
    let mut buffer = [0_u8; 16];
    let outcome = socket.read(&mut buffer);
    assert!(
        matches!(outcome, Ok(0)),
        "cancel must surface as a closed transport, not a timeout: {outcome:?}"
    );
    drop(socket);
    release_tx.send(()).unwrap();
    target_owner.join().unwrap();
    let records = close_client_core(client, 1);
    assert_eq!(records.len(), 1);
    join_observation(observation_owners);
}

/// R3 (independent review): a slow session held mid-relay by its target does
/// not block a healthy session on the same server Core, for both outer
/// combinations. The held point is deterministic (the target-side barrier
/// fires only after the slow upload arrived); the healthy session then
/// completes end-to-end while the slow session is still parked, and both
/// drain cleanly after the release.
#[test]
fn encrypted_core_slow_session_held_healthy_session_progresses() {
    const SLOW_UPLOAD: &[u8] = b"slow-held-upload";
    const SLOW_DOWNLOAD: &[u8] = b"slow-held-download";
    const FAST_UPLOAD: &[u8] = b"fast-healthy-upload";
    const FAST_DOWNLOAD: &[u8] = b"fast-healthy-download";
    for reality in [false, true] {
        let slow_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let slow_address = slow_target.local_addr().unwrap();
        let arrived = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let slow_owner = echo_target(
            slow_target,
            1,
            SLOW_UPLOAD,
            SLOW_DOWNLOAD,
            Some((Arc::clone(&arrived), Arc::clone(&release))),
        );
        let fast_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let fast_address = fast_target.local_addr().unwrap();
        let fast_owner = echo_target(fast_target, 1, FAST_UPLOAD, FAST_DOWNLOAD, None);
        let (server, control, observation_owners) = setup_combo(reality, 2);
        let client = start_client(server.listener_addrs()[0], "1rtt", reality);
        let socks = client.listener_addrs()[0];
        let slow_driver = thread::spawn(move || {
            drive_session(socks, slow_address, SLOW_UPLOAD, SLOW_DOWNLOAD);
        });
        // The slow session is established and parked inside the target hold.
        arrived.wait();
        let held = wait_server(&control, |snapshot| snapshot.active == 1);
        assert_eq!(held.sessions_completed, 0);
        // A healthy session completes end-to-end while the slow one is held.
        // Wait for the converged point: the healthy session fully unwound
        // (completion counter and active gauge both settled) and only the
        // parked slow session remains active.
        drive_session(socks, fast_address, FAST_UPLOAD, FAST_DOWNLOAD);
        let progressed = wait_server(&control, |snapshot| {
            snapshot.sessions_completed == 1 && snapshot.active == 1
        });
        assert_eq!(
            progressed.active, 1,
            "the slow session must still be parked: {progressed:?}"
        );
        release.wait();
        slow_driver.join().unwrap();
        wait_server(&control, |snapshot| snapshot.sessions_completed == 2);
        slow_owner.join().unwrap();
        fast_owner.join().unwrap();
        let records = close_client_core(client, 2);
        assert!(
            records.iter().all(|record| record.report.result
                == Ok(AsyncRawSocksSessionTermination::DirectionsClosed)),
            "both sessions must terminate on both directions closing: {records:?}"
        );
        stop_server(server, &control, reality, 2, 0);
        join_observation(observation_owners);
    }
}
