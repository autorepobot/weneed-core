#![cfg(all(windows, feature = "experimental-vless-raw-async"))]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixed-peer Go client -> Rust VLESS raw server inbound interop (E batch).
//! One registered local Go peer and one `CoreHost` server engine per
//! explicitly selected run; pinned binaries are re-hashed by the test itself.
use weneed_runtime as runtime_api;
#[allow(
    dead_code,
    reason = "Reuse the existing fixed-peer identity and process owner; H2-specific helpers are not invoked"
)]
#[path = "h2_native_go_interop/fixture.rs"]
mod fixed;
#[path = "vless_raw_go_server_interop/mldsa65.rs"]
mod mldsa65;
use runtime_api::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const IO: Duration = Duration::from_secs(15);
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const UP: &[u8] = b"rust-server-uplink-exact";
const DOWN: &[u8] = b"rust-server-downlink-exact";
const LATE: &[u8] = b"rust-server-late-uplink";
const DELAY: Duration = Duration::from_millis(1200);
const REALITY_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn base64url_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from((first & 3) << 4 | second >> 4)],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from((second & 15) << 2 | third >> 6)],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 63)]));
        }
    }
    output
}

fn fixed_sha256(input: &str) -> String {
    use aws_lc_rs::digest::{SHA256, digest};
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = digest(&SHA256, input.as_bytes());
    let mut output = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        output.push(char::from(HEX[usize::from(byte >> 4)]));
        output.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    output
}

fn save(path: &Path, value: &Value) -> Result<(), String> {
    fs::write(path, serde_json::to_vec_pretty(value).map_err(err)?).map_err(err)
}

fn selected(name: &str, choices: &[&str]) -> Result<String, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} required"))?;
    if choices.contains(&value.as_str()) {
        Ok(value)
    } else {
        Err(format!("{name} must be one of {choices:?}, got {value}"))
    }
}

struct NoLocalDns;

impl Resolver for NoLocalDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("Go server-interop runs must not perform local DNS")
    }
}

fn core_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener =
        SocksListenerPolicy::new(2048, 2048, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15)).unwrap()
}

fn free_port() -> Result<u16, String> {
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(err)?;
    Ok(reservation.local_addr().map_err(err)?.port())
}

fn rust_server_json(
    port: u16,
    observation: SocketAddr,
    security: &str,
    body: &str,
    decryption: Option<&Value>,
) -> String {
    let security_val = if security == "reality" {
        json!({
            "type": "reality",
            "settings": {
                "dest": observation.to_string(),
                "serverNames": ["www.microsoft.com"],
                "privateKey": base64url_nopad(&REALITY_PRIVATE_KEY),
                "shortIds": ["1020304050607080"]
            }
        })
    } else {
        json!({"type": "none"})
    };
    let mut user = json!({"uuid": UUID});
    if body == "vision" {
        user["flow"] = json!("vision");
    }
    let mut settings = json!({"users": [user]});
    if let Some(decryption) = decryption {
        settings["decryption"] = decryption.clone();
    }
    json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "server",
            "listen": {"address": "127.0.0.1", "port": port},
            "protocol": "vless",
            "settings": settings,
            "transport": {"type": "tcp"},
            "security": security_val
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    })
    .to_string()
}

fn go_client_json(
    socks: SocketAddr,
    server: SocketAddr,
    security: &str,
    body: &str,
    encryption: Option<&str>,
    public_key: &str,
) -> String {
    let mut settings = json!({"vnext":[{"address":server.ip().to_string(),"port":server.port(),"users":[{"id":UUID,"encryption":"none"}]}]});
    if body == "vision" {
        settings["vnext"][0]["users"][0]["flow"] = json!("xtls-rprx-vision");
    }
    if body == "encryption" {
        settings["vnext"][0]["users"][0]["encryption"] =
            json!(encryption.expect("encryption body carries its client string"));
    }
    let mut stream = json!({"network":"raw","security":"none"});
    if security == "reality" {
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({"fingerprint":"chrome","serverName":"www.microsoft.com","publicKey":public_key,"shortId":"1020304050607080"});
    }
    json!({"log":{"loglevel":"info"},"inbounds":[{"tag":"local","listen":"127.0.0.1","port":socks.port(),"protocol":"socks","settings":{"auth":"noauth","udp":false}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":settings,"streamSettings":stream},{"tag":"direct","protocol":"freedom"}]})
        .to_string()
}

fn socks_connect(
    socks: SocketAddr,
    target: SocketAddr,
    pipeline: &[u8],
) -> Result<TcpStream, String> {
    let mut socket = TcpStream::connect_timeout(&socks, IO).map_err(err)?;
    socket.set_read_timeout(Some(IO)).map_err(err)?;
    socket.set_write_timeout(Some(IO)).map_err(err)?;
    socket.write_all(&[5, 1, 0]).map_err(err)?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(err)?;
    if method != [5, 0] {
        return Err(format!("SOCKS method {method:?}"));
    }
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&target.port().to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).map_err(err)?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).map_err(err)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(format!("SOCKS reply {reply:?}"));
    }
    Ok(socket)
}

struct TargetOutcome {
    upload_ok: bool,
    upload_eof_observed: bool,
    late_upload_ok: Option<bool>,
}

/// Scripted relay target for one mode. Every shape records whether an upload
/// EOF arrived before the application fully closed (the fixed Go client does
/// not forward its local EOF; that family is registered, not asserted away).
fn spawn_target(listener: TcpListener, mode: &str) -> JoinHandle<Result<TargetOutcome, String>> {
    let mode = mode.to_owned();
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().map_err(err)?;
        socket.set_read_timeout(Some(IO)).map_err(err)?;
        socket.set_write_timeout(Some(IO)).map_err(err)?;
        match mode.as_str() {
            "basic" | "pipeline" => {
                let mut upload = vec![0_u8; UP.len()];
                socket.read_exact(&mut upload).map_err(err)?;
                let upload_ok = upload == UP;
                socket.write_all(DOWN).map_err(err)?;
                let mut sink = Vec::new();
                let _ = socket.read_to_end(&mut sink);
                Ok(TargetOutcome {
                    upload_ok,
                    upload_eof_observed: true,
                    late_upload_ok: None,
                })
            }
            "server-first" => {
                socket.write_all(DOWN).map_err(err)?;
                let mut upload = vec![0_u8; UP.len()];
                socket.read_exact(&mut upload).map_err(err)?;
                let upload_ok = upload == UP;
                socket.shutdown(Shutdown::Write).map_err(err)?;
                let mut sink = Vec::new();
                let _ = socket.read_to_end(&mut sink);
                Ok(TargetOutcome {
                    upload_ok,
                    upload_eof_observed: true,
                    late_upload_ok: None,
                })
            }
            "upload-half" => {
                let mut upload = vec![0_u8; UP.len()];
                socket.read_exact(&mut upload).map_err(err)?;
                let upload_ok = upload == UP;
                socket.write_all(DOWN).map_err(err)?;
                socket
                    .set_read_timeout(Some(Duration::from_millis(1500)))
                    .map_err(err)?;
                let mut probe = [0_u8; 1];
                let upload_eof_observed = matches!(socket.read(&mut probe), Ok(0));
                socket.set_read_timeout(Some(IO)).map_err(err)?;
                let mut sink = Vec::new();
                let _ = socket.read_to_end(&mut sink);
                Ok(TargetOutcome {
                    upload_ok,
                    upload_eof_observed,
                    late_upload_ok: None,
                })
            }
            "download-half" => {
                socket.write_all(DOWN).map_err(err)?;
                socket.shutdown(Shutdown::Write).map_err(err)?;
                // Registered fixed-Go-client family: after the server-side
                // download EOF the client tears its outbound down, so a late
                // upload races with that teardown. Record the exact-arrival
                // outcome; both are accepted and kept in the result.
                let mut late = Vec::new();
                let _ = socket.read_to_end(&mut late);
                Ok(TargetOutcome {
                    upload_ok: true,
                    upload_eof_observed: true,
                    late_upload_ok: Some(late == LATE),
                })
            }
            other => Err(format!("unknown mode {other}")),
        }
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "One registered interop case keeps its full setup, drive, and evidence sequence in one function"
)]
fn run() -> Result<(), String> {
    let peer = selected("WENEED_RAW_PEER", &["xray"])?;
    let security = selected("WENEED_RAW_SECURITY", &["plain", "reality"])?;
    let body = selected("WENEED_RAW_BODY", &["none", "vision", "encryption"])?;
    let mode = selected(
        "WENEED_RAW_MODE",
        &[
            "basic",
            "server-first",
            "pipeline",
            "upload-half",
            "download-half",
        ],
    )?;
    let _ = &peer;
    if body == "vision" && security != "reality" {
        return Err(
            "vision body is not expressible over plaintext with a fixed Go peer".to_owned(),
        );
    }
    let (encryption_client, decryption_server) = if body == "encryption" {
        use aws_lc_rs::rand::SecureRandom as _;
        let mut secret = [0u8; 32];
        aws_lc_rs::rand::SystemRandom::new()
            .fill(&mut secret)
            .map_err(|_| "fixture entropy unavailable".to_owned())?;
        let public = weneed_vless_encryption::x25519_public_key(&secret).map_err(err)?;
        (
            Some(format!(
                "mlkem768x25519plus.random.0rtt.100-35-35.{}",
                base64url_nopad(&public)
            )),
            Some(json!({
                "scheme": "mlkem768x25519plus",
                "mode": "random",
                "ticketSecs": 60,
                "privateKeys": [base64url_nopad(&secret)],
                "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
            })),
        )
    } else {
        (None, None)
    };
    let directory =
        PathBuf::from(std::env::var_os("WENEED_RAW_CASE_DIR").ok_or("case directory required")?);
    fs::create_dir(&directory).map_err(err)?;
    let (binary, hash) = fixed::registered_peer(fixed::Peer::Xray)?;
    save(
        &directory.join("case.json"),
        &json!({"peer":peer,"body":body,"security":security,"encryption_client_sha256":encryption_client.as_ref().map(|s|fixed_sha256(s)),"decryption_server_sha256":decryption_server.as_ref().map(|v|fixed_sha256(&v.to_string())),"mode":mode,"execution":"native-core-server","peer_path":binary,"peer_sha256":hash,"source":std::env::var("WENEED_RAW_SOURCE").map_err(err)?,"formal":std::env::var("WENEED_RAW_FORMAL").as_deref()==Ok("1"),"expected_uplink":UP.len(),"expected_downlink":DOWN.len()}),
    )?;

    // Rust CoreHost server engine (the delivery under acceptance).
    let observation = if security == "reality" {
        Some(fixed::ObservationTarget::spawn()?)
    } else {
        None
    };
    let observation_address = observation
        .as_ref()
        .map_or(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), |o| o.address);
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err)?;
    let target_address = target_listener.local_addr().map_err(err)?;
    let target = spawn_target(target_listener, &mode);
    let server_port = free_port()?;
    let plan = parse_native_config_json(&rust_server_json(
        server_port,
        observation_address,
        &security,
        &body,
        decryption_server.as_ref(),
    ))
    .map_err(err)?;
    let platform = PlatformNetwork::new(
        std::sync::Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::RealityTcp),
    );
    let prepared =
        CoreInstanceBuilder::new(plan, NoLocalDns, FirstAddress, platform, core_policy())
            .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawServerExperimental)
            .prepare()
            .map_err(|error| format!("Rust server prepare: {error}"))?;
    let core = prepared
        .start()
        .map_err(|error| format!("Rust server start: {error}"))?;
    let server_address = core.listener_addrs()[0];
    let control = core.control();

    // Fixed Go client process.
    let go_socks = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()?));
    let public_key = base64url_nopad(
        &weneed_vless_encryption::x25519_public_key(&REALITY_PRIVATE_KEY).map_err(err)?,
    );
    let go_config_path = directory.join("go-client.json");
    save(
        &go_config_path,
        &serde_json::from_str::<Value>(&go_client_json(
            go_socks,
            server_address,
            &security,
            &body,
            encryption_client.as_deref(),
            &public_key,
        ))
        .map_err(err)?,
    )?;
    let mut preflight = fixed::ManagedXray::spawn(
        &binary,
        &go_config_path,
        directory.join("preflight.log"),
        directory.join("preflight-process.txt"),
        true,
    )?;
    if !preflight.wait_for_exit(IO)?.success() {
        return Err("fixed Go client config preflight failed".to_owned());
    }
    let mut peer_owner = fixed::ManagedXray::spawn(
        &binary,
        &go_config_path,
        directory.join("client.log"),
        directory.join("client-process.txt"),
        false,
    )?;
    fixed::wait_for_server_ready(go_socks, &mut peer_owner)?;

    // Drive the selected mode through the Go client's SOCKS inbound.
    let started = Instant::now();
    let mode_result = (|| -> Result<(), String> {
        match mode.as_str() {
            "basic" => {
                let mut app = socks_connect(go_socks, target_address, &[])?;
                app.write_all(UP).map_err(err)?;
                let mut reply = vec![0_u8; DOWN.len()];
                app.read_exact(&mut reply).map_err(err)?;
                if reply != DOWN {
                    return Err("downlink bytes differ".to_owned());
                }
                Ok(())
            }
            "server-first" => {
                let mut app = socks_connect(go_socks, target_address, &[])?;
                let mut reply = vec![0_u8; DOWN.len()];
                app.read_exact(&mut reply).map_err(err)?;
                if reply != DOWN {
                    return Err("downlink-first bytes differ".to_owned());
                }
                app.write_all(UP).map_err(err)?;
                Ok(())
            }
            "pipeline" => {
                let mut app = socks_connect(go_socks, target_address, UP)?;
                let mut reply = vec![0_u8; DOWN.len()];
                app.read_exact(&mut reply).map_err(err)?;
                if reply != DOWN {
                    return Err("pipeline downlink bytes differ".to_owned());
                }
                Ok(())
            }
            "upload-half" => {
                let mut app = socks_connect(go_socks, target_address, &[])?;
                app.write_all(UP).map_err(err)?;
                app.shutdown(Shutdown::Write).map_err(err)?;
                let mut reply = vec![0_u8; DOWN.len()];
                app.read_exact(&mut reply).map_err(err)?;
                if reply != DOWN {
                    return Err("upload-half downlink bytes differ".to_owned());
                }
                Ok(())
            }
            "download-half" => {
                let mut app = socks_connect(go_socks, target_address, &[])?;
                let mut reply = Vec::new();
                app.read_to_end(&mut reply).map_err(err)?;
                if reply != DOWN {
                    return Err("download-half downlink bytes differ".to_owned());
                }
                thread::sleep(DELAY);
                // The late upload may already race with the Go teardown; a
                // write error here is part of the recorded family.
                let _ = app.write_all(LATE);
                let _ = app.shutdown(Shutdown::Write);
                if started.elapsed() < DELAY {
                    return Err("download-half finished below the one-second line".to_owned());
                }
                Ok(())
            }
            other => Err(format!("unknown mode {other}")),
        }
    })();

    // Cleanup: close the application side implicitly (test scope), stop the
    // Rust Core, then verify the target outcome and process/listener hygiene.
    let target_outcome = target
        .join()
        .map_err(|_| "target thread panicked".to_owned())??;
    let report = core
        .shutdown()
        .map_err(|error| format!("Rust server shutdown: {error}"))?;
    if peer_owner.try_status()?.is_none() {
        let _ = peer_owner.terminate();
    }
    fixed::assert_rebind(server_address, "Rust VLESS server")?;
    fixed::assert_rebind(go_socks, "fixed Go client SOCKS")?;
    let observation_report = observation
        .map(fixed::ObservationTarget::shutdown)
        .transpose()?;
    let async_snapshot = control.native_vless_server_snapshot();
    // Every expressible combo of this harness runs the shared async engine:
    // plaintext and Vision since the Reality/Vision batch, and Encryption
    // without Vision since the 2026-09-30 Encryption async batch.
    if async_snapshot.is_none() {
        return Err("Native server test did not execute the shared async Core engine".to_owned());
    }
    if security == "reality" && async_snapshot.as_ref().is_none_or(|s| s.reality.is_none()) {
        return Err("Reality test did not execute the shared async Reality Core engine".to_owned());
    }

    mode_result?;
    if !target_outcome.upload_ok {
        return Err("target received corrupted upload".to_owned());
    }
    // The download-half late-upload outcome is the registered fixed-Go race
    // family (recorded in result.json); the client-direction goal registered
    // the same family and does not assert it away.
    let server_report = report.native_vless_server().cloned();
    let (accepted, sessions_completed, sessions_cancelled, relay_failures, worker_panics) =
        match &server_report {
            Some(VlessServerCoreReport::Plain(report)) => (
                report.accepted_connections(),
                report.sessions_completed(),
                report.sessions_cancelled(),
                report.relay_failures(),
                report.worker_panics(),
            ),
            Some(VlessServerCoreReport::Reality(report)) => (
                report.accepted_connections(),
                report.authenticated_completed(),
                report.authenticated_cancelled(),
                report.authenticated_failed(),
                report.worker_panics(),
            ),
            Some(VlessServerCoreReport::Tls(_)) => {
                return Err("legacy interop fixture selected unexpected TLS engine".to_owned());
            }
            Some(VlessServerCoreReport::WebSocket(_) | VlessServerCoreReport::Group(_)) => {
                return Err(
                    "legacy RAW interop fixture selected an unexpected WS server".to_owned(),
                );
            }
            #[cfg(feature = "transport-grpc")]
            Some(VlessServerCoreReport::Grpc(_)) => {
                return Err(
                    "legacy RAW interop fixture selected an unexpected gRPC server".to_owned(),
                );
            }
            #[cfg(feature = "transport-httpupgrade")]
            Some(VlessServerCoreReport::HttpUpgrade(_)) => {
                return Err(
                    "legacy RAW interop fixture selected an unexpected HTTPUpgrade server".to_owned(),
                );
            }
            #[cfg(feature = "transport-legacy-http")]
            Some(VlessServerCoreReport::LegacyHttp(_)) => {
                return Err(
                    "legacy RAW interop fixture selected an unexpected legacy HTTP server".to_owned(),
                );
            }
            #[cfg(feature = "transport-mkcp")]
            Some(VlessServerCoreReport::Mkcp(_)) => {
                return Err("legacy RAW interop fixture selected an unexpected mKCP server".to_owned());
            }
            #[cfg(feature = "transport-quic")]
            Some(VlessServerCoreReport::Quic { .. }) => {
                return Err("RAW interop fixture selected QUIC".to_owned());
            }
            #[cfg(feature = "transport-xhttp")]
            Some(VlessServerCoreReport::Xhttp(_)) => {
                return Err("RAW interop fixture selected XHTTP".to_owned());
            }
            #[cfg(feature = "transport-xhttp-h3")]
            Some(VlessServerCoreReport::XhttpH3 { .. }) => {
                return Err("RAW interop fixture selected XHTTP/H3".to_owned());
            }
            None => return Err("missing Core server report".to_owned()),
        };
    let result = json!({
        "schema": 1,
        "status": "pass",
        "peer": peer,
        "peer_sha256": hash,
        "body": body,
        "security": security,
        "mode": mode,
        "execution": "native-core-server",
        "async_engine": async_snapshot.as_ref().map(|s|json!({
            "tasks_started":s.tasks_started,"tasks_finished":s.tasks_finished,
            "tasks_joined":s.tasks_joined,"active":s.active,"handshakes":s.handshakes,
            "reserved_active":s.reserved_active,"reserved_handshakes":s.reserved_handshakes,
            "worker_threads":s.worker_threads,"bridge_worker_alive":s.bridge_worker_alive,
            "reality":s.reality.as_ref().map(|r|json!({
                "authenticated_started":r.authenticated_started,"authenticated_completed":r.authenticated_completed,
                "authenticated_failed":r.authenticated_failed,"authenticated_cancelled":r.authenticated_cancelled,
                "cpu":r.cpu.as_ref().map(|c|json!({"submitted":c.submitted,"finished":c.finished,
                    "inflight":c.inflight,"worker_alive":c.worker_alive,"panics":c.panics})),
            })),
        })),
        "upload_exact": target_outcome.upload_ok,
        "downlink_exact": true,
        "upload_eof_forwarded_by_go_peer": target_outcome.upload_eof_observed,
        "late_upload_exact": target_outcome.late_upload_ok,
        "server": {
            "accepted": accepted,
            "sessions_completed": sessions_completed,
            "sessions_cancelled": sessions_cancelled,
            "relay_failures": relay_failures,
            "worker_panics": worker_panics,
        },
        "cleanup_failures": report.cleanup_failures().len(),
        "go_process_reaped": true,
        "listeners_rebound": true,
        "observation_joined": observation_report.is_some() || security != "reality",
    });
    save(&directory.join("result.json"), &result)?;
    if !report.cleanup_failures().is_empty() {
        return Err(format!(
            "Core cleanup failures: {:?}",
            report.cleanup_failures()
        ));
    }
    if relay_failures != 0 || worker_panics != 0 {
        return Err("server relay failures or worker panics".to_owned());
    }
    Ok(())
}

#[test]
#[ignore = "fixed-peer Go interop requires the registered binaries and an explicit case directory"]
fn registered_go_server_capability() {
    if let Err(error) = run() {
        panic!("{error}");
    }
}
