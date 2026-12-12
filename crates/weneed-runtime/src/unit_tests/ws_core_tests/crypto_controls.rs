// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real loopback WS/Core Encryption controls. Policy positives use formal
//! Cores. Malformed peers use the production crypto/record code over real WS
//! sockets; they are not represented as a second formal Core business pass.
//!
//! Before-run registration: xorpub/1rtt and random/0rtt complete the meaningful
//! policy crossings; malformed real flights/records must not reach a trap TCP
//! target; exact 0rtt flight+ciphertext replay, client ticket expiry and server
//! restart must not replay business. Controlled production crypto peers cover
//! cancellation before the authenticated server prefix and after `UploadReady`,
//! and a first legal response beyond the old establishment deadline.
//!
//! Existing qualified real inner TLS1.3/1.2 controls supply the Direct/negative
//! input evidence: both formal Cores keep their strict `WsStream` parser active,
//! WSS keeps its strict TLS carrier, and the existing codec controls preserve
//! random XOR after inner AEAD ends. Inner TLS receipt SHA is not an outer WS
//! packet capture. These additions do not force every appearance into Direct.
use super::*;
use crate::encryption_server_async_buffer::EncryptionServerBufferState;
use crate::vless_encryption_handshake::{ClientEncryptionRuntime, ServerEncryptionRuntime};
use crate::vless_encryption_server_async::{
    EncryptedServerHalves, encryption_server_handshake, read_encrypted_request,
    send_encrypted_response, split_encrypted_session,
};
use crate::ws_transport::{
    WsOptions, WsStream, client_upgrade, server_upgrade, shared_with_maintenance,
};
use std::io;
use std::sync::mpsc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_vless_encryption::{
    CLIENT_ONE_RTT_SERVER_PREFIX_LEN, ClientHandshakeStart, EstablishedCrypto,
};

#[path = "crypto_helpers.rs"]
mod timing;

type Wire = WsStream<tokio::net::TcpStream>;

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn plain_case(name: &'static str, mode: &'static str, rtt: &'static str) -> Case {
    Case {
        name,
        wss: false,
        appearance: Some(mode),
        rtt,
        key: KeyKind::X25519,
        vision: false,
        early_data: 4096,
        heartbeat: 0,
    }
}

struct OwnedVlessOutbound(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedVlessOutbound {
    type Target = weneed_config_adapter::VlessOutboundPlan;
    fn deref(&self) -> &Self::Target {
        match self.0.outbounds()[0].protocol() {
            weneed_config_adapter::OutboundProtocolPlan::Vless(plan) => plan,
            other => panic!("expected VLESS outbound plan, got {other:?}"),
        }
    }
}

fn outbound(case: Case, address: SocketAddr) -> OwnedVlessOutbound {
    let mut settings = json!({"uuid": UUID});
    if let Some(encryption) = case.native_encryption(false) {
        settings["encryption"] = encryption;
    }
    let value = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "dummy-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"versions": ["5"], "udpRelay": false}}],
        "outbound": [{
            "tag": "ws-crypto",
            "protocol": "vless",
            "server": {"address": address.ip().to_string(), "port": address.port()},
            "settings": settings,
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "route": {"rules": [], "final": "ws-crypto"}
    });
    OwnedVlessOutbound(parse_native_config_json(&value.to_string()).unwrap())
}

fn crypto(case: Case, address: SocketAddr) -> ClientEncryptionRuntime {
    ClientEncryptionRuntime::from_plan(outbound(case, address).user().encryption())
        .unwrap()
        .unwrap()
}

fn options() -> WsOptions {
    WsOptions {
        path: "/ws-core?token=core-query".into(),
        host: HTTP_HOST.into(),
        max_early_data: 0,
        ..WsOptions::default()
    }
}

async fn connect(address: SocketAddr) -> Wire {
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    client_upgrade(
        socket,
        options(),
        Instant::now() + BOUND,
        CancellationToken::new(),
    )
    .await
    .unwrap()
}

async fn handshake(
    io: &mut Wire,
    crypto: &ClientEncryptionRuntime,
) -> (EstablishedCrypto, Vec<u8>, VlessRawEncryptionHandshake) {
    match crypto.start().unwrap() {
        ClientHandshakeStart::OneRtt { flight, pending } => {
            io.write_all(flight.bytes()).await.unwrap();
            io.flush().await.unwrap();
            let mut prefix = [0; CLIENT_ONE_RTT_SERVER_PREFIX_LEN];
            io.read_exact(&mut prefix).await.unwrap();
            (
                crypto.finish_one_rtt(pending, &prefix).unwrap(),
                flight.bytes().to_vec(),
                VlessRawEncryptionHandshake::OneRtt,
            )
        }
        ClientHandshakeStart::ZeroRtt {
            flight,
            established,
        } => {
            io.write_all(flight.bytes()).await.unwrap();
            io.flush().await.unwrap();
            (
                established,
                flight.bytes().to_vec(),
                VlessRawEncryptionHandshake::ZeroRtt,
            )
        }
    }
}

fn wait_server(control: &CoreControl, attempts: usize) -> RawServerAsyncSnapshot {
    let deadline = Instant::now() + BOUND;
    loop {
        let state = control.native_vless_server_snapshot().unwrap();
        if state.tasks_joined >= attempts && state.session_tasks == 0 {
            return state;
        }
        assert!(
            Instant::now() < deadline,
            "crypto server did not retire: {state:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

fn finish_any_client(core: CoreInstance, count: usize) -> Vec<CoreNativeRawSocksSessionRecord> {
    let address = core.listener_addrs()[0];
    let control = core.control();
    wait_client(&control, count);
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let state = report.native_raw_socks().unwrap();
    assert!(state.resource_cleanup_clean, "{state:?}");
    assert_eq!(state.snapshot.tasks_started, state.snapshot.tasks_joined);
    let records = control.drain_native_raw_socks_sessions();
    assert_eq!(records.len(), count);
    assert!(TcpListener::bind(address).is_ok());
    records
}

fn failed_socks(address: SocketAddr, port: u16, input: &[u8]) {
    let mut socket = TcpStream::connect_timeout(&address, BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(input);
    socket.write_all(&request).unwrap();
    let mut response = [0; 4];
    if socket.read_exact(&mut response).is_ok() && response[1] == 0 {
        assert_eq!(response[3], 1);
        let mut address = [0; 6];
        socket.read_exact(&mut address).unwrap();
        let mut business = [0; 1];
        assert!(
            !matches!(socket.read(&mut business), Ok(count) if count > 0),
            "failed crypto delivered business data"
        );
    }
}

#[test]
fn ws_crypto_core_xorpub_one_rtt_representative_policy() {
    super::run_core_cell(plain_case("ws-xorpub-1rtt", "xorpub", "1rtt"));
}

#[test]
fn wss_crypto_core_random_zero_rtt_representative_policy() {
    super::run_core_cell(Case {
        name: "wss-random-0rtt",
        wss: true,
        appearance: Some("random"),
        rtt: "0rtt",
        key: KeyKind::X25519,
        vision: false,
        early_data: 4096,
        heartbeat: 0,
    });
}

#[test]
fn ws_crypto_wrong_key_bad_padding_bad_record_rejected_same_core_recovers() {
    let case = plain_case("ws-crypto-negative", "native", "1rtt");
    let certificates = Certificates::new(case.name);
    let server = start_server(case, &certificates, false);
    let address = server.listener_addrs()[0];
    let blocked_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    blocked_target.set_nonblocking(true).unwrap();
    let blocked_port = blocked_target.local_addr().unwrap().port();
    runtime().block_on(async {
        for mutation in 0..3 {
            let mut ws = connect(address).await;
            let client = if mutation == 0 {
                let secret = [0xa7; 32]; let public = weneed_vless_encryption::x25519_public_key(&secret).unwrap();
                let value = json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{"tag": "dummy-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"versions": ["5"], "udpRelay": false}}],
                    "outbound": [{
                        "tag": "wrong-key",
                        "protocol": "vless",
                        "server": {"address": "127.0.0.1", "port": address.port()},
                        "settings": {
                            "uuid": UUID,
                            "encryption": {
                                "scheme": "mlkem768x25519plus",
                                "mode": "native",
                                "rtt": "1rtt",
                                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}],
                                "publicKeys": [base64url(&public)]
                            }
                        },
                        "transport": {"type": "tcp"},
                        "security": {"type": "none"}
                    }],
                    "route": {"rules": [], "final": "wrong-key"}
                });
                let plan = parse_native_config_json(&value.to_string()).unwrap();
                let weneed_config_adapter::OutboundProtocolPlan::Vless(vless) = plan.outbounds()[0].protocol() else { panic!("expected VLESS outbound") };
                ClientEncryptionRuntime::from_plan(vless.user().encryption()).unwrap().unwrap()
            } else { crypto(case, address) };
            if mutation < 2 {
                let ClientHandshakeStart::OneRtt { flight, .. } = client.start().unwrap() else { panic!("fresh client must use 1rtt") };
                let mut flight = flight.bytes().to_vec(); if mutation == 1 { *flight.last_mut().unwrap() ^= 1; }
                ws.write_all(&flight).await.unwrap(); ws.flush().await.unwrap();
            } else {
                let (established, _, _) = handshake(&mut ws, &client).await;
                let buffers = EncryptionServerBufferState::new();
                let EncryptedServerHalves { mut reader, mut writer } = split_encrypted_session(ws, established, &buffers).unwrap();
                let account = VlessOutboundRuntime::from_plan(&outbound(case, address)).unwrap();
                let (mut plaintext, _) = crate::vless_raw_codec::request_prepared(&account, weneed_vless_wire::Destination { address: weneed_vless_wire::Address::Domain(TARGET_DOMAIN.into()), port: blocked_port }).unwrap();
                plaintext.extend_from_slice(b"must-not-route-corrupt-record");
                std::io::Write::write_all(writer.codec_mut(), &plaintext).unwrap();
                let mut bytes = writer.codec_mut().get_ref().front().to_vec(); *bytes.last_mut().unwrap() ^= 1;
                let facade = writer.codec_mut().get_mut(); facade.consume(bytes.len()); std::io::Write::write_all(facade, &bytes).unwrap();
                writer.flush().await.unwrap();
                // Decode the server's already-issued handshake padding before
                // checking for application output; raw padding is not business.
                let mut byte = [0]; let outcome = tokio::time::timeout(BOUND, reader.read(&mut byte)).await.unwrap();
                assert!(!matches!(outcome, Ok(count) if count > 0), "corrupt record returned plaintext business data");
                drop(reader); drop(writer); continue;
            }
            let mut byte = [0]; let outcome = tokio::time::timeout(BOUND, ws.read(&mut byte)).await.unwrap();
            assert!(!matches!(outcome, Ok(count) if count > 0), "mutation {mutation} returned business data"); drop(ws);
        }
    });
    let rejected = wait_server(&server.control(), 3);
    assert_eq!(rejected.accepted, 3);
    assert_eq!(rejected.sessions_started, 0);
    assert!(rejected.handshake_failures >= 3, "{rejected:?}");
    assert!(
        matches!(blocked_target.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "corrupt authenticated record reached a real target socket"
    );
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    let client = start_client(case, address, &certificates);
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    let _ = finish_client(client, case);
    let final_state = finish_server(server, case, 1);
    assert!(final_state.handshake_failures >= 3);
}

/// Actual production record codecs over WS into a formal server. The returned
/// bytes are this connection's exact encrypted VLESS request/body, for replay.
async fn peer_exchange(
    ws: Wire,
    established: EstablishedCrypto,
    case: Case,
    address: SocketAddr,
    target: SocketAddr,
) -> Vec<u8> {
    let buffers = EncryptionServerBufferState::new();
    let EncryptedServerHalves {
        mut reader,
        mut writer,
    } = split_encrypted_session(ws, established, &buffers).unwrap();
    let outbound = VlessOutboundRuntime::from_plan(&outbound(case, address)).unwrap();
    let (mut plain, mut response) = crate::vless_raw_codec::request_prepared(
        &outbound,
        weneed_vless_wire::Destination {
            address: weneed_vless_wire::Address::Domain(TARGET_DOMAIN.into()),
            port: target.port(),
        },
    )
    .unwrap();
    plain.extend_from_slice(&payload(257, 17));
    std::io::Write::write_all(writer.codec_mut(), &plain).unwrap();
    let exact = writer.codec_mut().get_ref().front().to_vec();
    assert_ne!(exact, [] as [u8; 0]);
    writer.flush().await.unwrap();
    while !response.validated() {
        let mut byte = [0];
        reader.read_exact(&mut byte).await.unwrap();
        response.push(byte[0]).unwrap();
    }
    let mut received = vec![0; 263];
    reader.read_exact(&mut received).await.unwrap();
    assert_eq!(received, payload(263, 29));
    writer.shutdown().await.unwrap();
    drop(reader);
    drop(writer);
    let state = buffers.snapshot();
    assert_eq!(
        (
            state.fill_capacity,
            state.facade_capacity,
            state.codec_capacity
        ),
        (0, 0, 0)
    );
    exact
}

#[test]
fn ws_crypto_exact_zero_rtt_replay_is_rejected_before_dispatch_and_core_recovers() {
    let case = plain_case("ws-ticket-replay", "random", "0rtt");
    let certificates = Certificates::new(case.name);
    let server = start_server(case, &certificates, false);
    let address = server.listener_addrs()[0];
    let target = TargetPeer::spawn(2, payload(257, 17), payload(263, 29));
    let client = crypto(case, address);
    let replay = runtime().block_on(async {
        let mut ws = connect(address).await;
        let (established, _, mode) = handshake(&mut ws, &client).await;
        assert_eq!(mode, VlessRawEncryptionHandshake::OneRtt);
        peer_exchange(ws, established, case, address, target.address).await;
        let mut ws = connect(address).await;
        let (established, mut replay, mode) = handshake(&mut ws, &client).await;
        assert_eq!(mode, VlessRawEncryptionHandshake::ZeroRtt);
        replay.extend(peer_exchange(ws, established, case, address, target.address).await);
        replay
    });
    target.join();
    wait_server(&server.control(), 2);
    runtime().block_on(async {
        let mut ws = connect(address).await;
        ws.write_all(&replay).await.unwrap();
        ws.flush().await.unwrap();
        let mut byte = [0];
        assert!(!matches!(ws.read(&mut byte).await, Ok(n) if n > 0));
    });
    let snapshot = wait_server(&server.control(), 3);
    assert_eq!(snapshot.sessions_started, 2);
    assert!(
        snapshot
            .first_handshake_failure
            .as_deref()
            .is_some_and(|error| error.contains("replay")),
        "{snapshot:?}"
    );
    let healthy = Case {
        rtt: "1rtt",
        ..case
    };
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    let core = start_client(healthy, address, &certificates);
    exchange(core.listener_addrs()[0], target.address, healthy, 0);
    target.join();
    let _ = finish_client(core, healthy);
    let _ = finish_server(server, case, 3);
}

#[test]
fn ws_crypto_core_short_ticket_expiry_rebuilds_one_rtt_without_business_replay() {
    let case = plain_case("ws-ticket-expiry", "xorpub", "0rtt");
    let certificates = Certificates::new(case.name);
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reserve.local_addr().unwrap();
    let mut value = server_value(case, address, &certificates, false);
    value["inbound"][0]["settings"]["decryption"]["ticketSecs"] = json!({"min": 2, "max": 2});
    drop(reserve);
    let server = start_server_value(&value);
    let client = start_client(case, address, &certificates);
    let target = TargetPeer::spawn(3, payload(70_003, 17), payload(79_111, 29));
    exchange(client.listener_addrs()[0], target.address, case, 0);
    exchange(client.listener_addrs()[0], target.address, case, 1);
    thread::sleep(Duration::from_millis(2200));
    exchange(client.listener_addrs()[0], target.address, case, 2);
    target.join();
    let records = finish_any_client(client, 3);
    assert!(
        records.iter().all(|record| record.report.result.is_ok()),
        "{records:?}"
    );
    assert_eq!(
        records
            .iter()
            .map(|record| record.report.io.encryption_handshake_mode)
            .collect::<Vec<_>>(),
        vec![
            Some(VlessRawEncryptionHandshake::OneRtt),
            Some(VlessRawEncryptionHandshake::ZeroRtt),
            Some(VlessRawEncryptionHandshake::OneRtt)
        ]
    );
    let state = finish_server(server, case, 3);
    assert_eq!(state.handshake_failures, 0);
    assert_eq!(state.accepted, 3);
}

#[test]
fn ws_crypto_core_server_restart_invalidates_cached_ticket_without_automatic_replay() {
    let case = plain_case("ws-ticket-restart", "random", "0rtt");
    let certificates = Certificates::new(case.name);
    let server = start_server(case, &certificates, false);
    let address = server.listener_addrs()[0];
    let client = start_client(case, address, &certificates);
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    let _ = finish_server(server, case, 1);
    let server = start_server_value(&server_value(case, address, &certificates, false));
    let blocked_target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    blocked_target.set_nonblocking(true).unwrap();
    failed_socks(
        client.listener_addrs()[0],
        blocked_target.local_addr().unwrap().port(),
        b"must-not-replay-cached-request",
    );
    let records = finish_any_client(client, 2);
    assert!(records[0].report.result.is_ok());
    assert!(records[1].report.result.is_err(), "{records:?}");
    assert_eq!(
        records[1].report.io.encryption_handshake_mode,
        Some(VlessRawEncryptionHandshake::ZeroRtt)
    );
    let state = wait_server(&server.control(), 1);
    assert_eq!(state.sessions_started, 0);
    assert_eq!(state.accepted, 1, "failed 0rtt was automatically replayed");
    assert!(
        matches!(blocked_target.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
    );
    let healthy = Case {
        rtt: "1rtt",
        ..case
    };
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    let fresh = start_client(healthy, address, &certificates);
    exchange(fresh.listener_addrs()[0], target.address, healthy, 0);
    target.join();
    let _ = finish_client(fresh, healthy);
    let _ = finish_server(server, case, 1);
}

#[test]
fn ws_crypto_first_response_after_upload_ready_does_not_inherit_old_establish_deadline() {
    let case = plain_case("ws-post-ready-response", "native", "1rtt");
    let certificates = Certificates::new(case.name);
    let mut peer = timing::ControlledPeer::start(case, &certificates, 1);
    let client = timing::short_budget_client(case, peer.address, &certificates);
    let mut socket = socks_connect(client.listener_addrs()[0], 443, b"");
    assert_eq!(peer.seen.recv_timeout(BOUND).unwrap(), 0);
    socket.write_all(b"post-ready-request").unwrap();
    timing::hold_past_budget(&socket);
    peer.send(timing::Command::Reply {
        request: b"post-ready-request".to_vec(),
        response: b"late-response".to_vec(),
    });
    let mut response = [0; 13];
    socket.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"late-response");
    socket.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    socket.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [] as [u8; 0]);
    drop(socket);
    peer.join();
    let records = finish_any_client(client, 1);
    assert!(records[0].report.result.is_ok(), "{records:?}");
    let response_at = records[0].report.io.response_validated_at.unwrap();
    assert!(response_at.duration_since(records[0].admitted_at) > timing::ESTABLISH);
    assert!(records[0].report.timings.upload_ready.is_some());
    assert!(records[0].report.io.first_failure.is_none());
}

#[test]
fn ws_crypto_cancel_pending_first_response_past_old_deadline_same_core_recovers() {
    let case = plain_case("ws-post-ready-cancel", "random", "1rtt");
    let certificates = Certificates::new(case.name);
    let mut peer = timing::ControlledPeer::start(case, &certificates, 2);
    let client = timing::short_budget_client(case, peer.address, &certificates);
    let control = client.control();
    let socket = socks_connect(client.listener_addrs()[0], 443, b"");
    assert_eq!(peer.seen.recv_timeout(BOUND).unwrap(), 0);
    timing::hold_past_budget(&socket);
    assert!(control.cancel_native_raw_session(1));
    peer.send(timing::Command::ObserveCancellation);
    drop(socket);
    wait_client(&control, 1);
    let mut healthy = socks_connect(client.listener_addrs()[0], 443, b"");
    assert_eq!(peer.seen.recv_timeout(BOUND).unwrap(), 1);
    healthy.write_all(b"healthy-after-cancel").unwrap();
    peer.send(timing::Command::Reply {
        request: b"healthy-after-cancel".to_vec(),
        response: b"recovered".to_vec(),
    });
    let mut response = [0; 9];
    healthy.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"recovered");
    healthy.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    healthy.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [] as [u8; 0]);
    drop(healthy);
    peer.join();
    let records = finish_any_client(client, 2);
    assert_eq!(
        records[0].report.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled),
        "{records:?}"
    );
    assert!(records[0].report.io.response_validated_at.is_none());
    assert!(
        records[0]
            .report
            .io
            .first_failure
            .is_none_or(|failure| failure.kind == VlessRawFailureKind::Cancelled)
    );
    assert!(records[1].report.result.is_ok(), "{records:?}");
    assert!(records[1].report.io.response_validated_at.is_some());
}

#[test]
fn ws_crypto_cancel_authenticated_padding_before_server_prefix_same_core_recovers() {
    let case = plain_case("ws-prefix-cancel", "native", "1rtt");
    let certificates = Certificates::new(case.name);
    let mut peer = timing::ControlledPeer::start_with_first_prefix_held(case, &certificates);
    let client = start_client(case, peer.address, &certificates);
    let control = client.control();
    let mut socket = TcpStream::connect_timeout(&client.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, u8::try_from(TARGET_DOMAIN.len()).unwrap()];
    request.extend_from_slice(TARGET_DOMAIN.as_bytes());
    request.extend_from_slice(&443_u16.to_be_bytes());
    socket.write_all(&request).unwrap();
    assert_eq!(peer.seen.recv_timeout(BOUND).unwrap(), 0);
    assert!(control.cancel_native_raw_session(1));
    peer.send(timing::Command::ObserveCancellation);
    drop(socket);
    wait_client(&control, 1);
    let mut healthy = socks_connect(client.listener_addrs()[0], 443, b"");
    assert_eq!(peer.seen.recv_timeout(BOUND).unwrap(), 1);
    healthy.write_all(b"prefix-recovery").unwrap();
    peer.send(timing::Command::Reply {
        request: b"prefix-recovery".to_vec(),
        response: b"ok".to_vec(),
    });
    let mut response = [0; 2];
    healthy.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"ok");
    healthy.shutdown(Shutdown::Write).unwrap();
    let mut tail = Vec::new();
    healthy.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, [] as [u8; 0]);
    drop(healthy);
    peer.join();
    let records = finish_any_client(client, 2);
    let first = &records[0].report;
    assert!(first.io.encryption_handshake_started_at.is_some());
    assert!(first.io.encryption_handshake_completed_at.is_none());
    assert!(first.timings.upload_ready.is_none());
    assert_eq!(
        first.result,
        Ok(AsyncRawSocksSessionTermination::Cancelled),
        "{first:?}"
    );
    // The frontend can win cancellation before the transport observes an IO
    // failure. Do not invent a failure entry for that valid completion path.
    assert!(
        first
            .io
            .first_failure
            .is_none_or(|failure| failure.kind == VlessRawFailureKind::Cancelled),
        "{first:?}"
    );
    assert!(records[1].report.result.is_ok(), "{records:?}");
    assert_eq!(
        records[1].report.io.encryption_handshake_mode,
        Some(VlessRawEncryptionHandshake::OneRtt)
    );
}
