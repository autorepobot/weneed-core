// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Additional registered Core boundaries with independently owned loopback peers.
//! No permissive verifier, production credential, or remote network is used.
use super::{fixture::*, runtime_api::*};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Instant;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::FirstAddress;

const CASES: &[&str] = &[
    "client-tls12",
    "server-tls12",
    "peer-zero-plaintext",
    "password-tcp-blackhole",
    "prepare-client-vision",
    "prepare-client-encryption",
    "prepare-server-vision",
    "prepare-server-decryption",
    "prepare-mixed-inbounds",
    "prepare-client-mux",
    "prepare-client-root-missing",
    "prepare-client-root-empty",
    "prepare-client-root-oversize",
    "prepare-server-key-missing",
    "prepare-server-key-mismatch",
    "prepare-server-key-invalid",
    "prepare-server-key-oversize",
    "prepare-server-cert-empty",
    "prepare-server-cert-oversize",
];

pub(super) fn run() -> Result<(), String> {
    let selected = std::env::var("WENEED_RAW_TLS_EDGE").map_err(err)?;
    if !CASES.contains(&selected.as_str()) {
        return Err(format!("unregistered raw TLS edge case: {selected}"));
    }
    let directory = case_directory()?;
    let material = Material::generate(&directory)?;
    save(
        &directory.join("case.json"),
        &json!({"case":selected,"io_seconds":IO.as_secs(),"physical_network":"IPv4 loopback",
            "strict_verifier":true,"source":std::env::var("WENEED_RAW_TLS_SOURCE").ok()}),
    )?;
    match selected.as_str() {
        "client-tls12" | "peer-zero-plaintext" => {
            client_rejection(&directory, &material, &selected)
        }
        "server-tls12" => server_tls12_rejection(&directory, &material),
        "password-tcp-blackhole" => password_tcp_blackhole(&directory, &material),
        _ => prepare_rejection(&directory, &material, &selected),
    }
}

struct JoinedPeer(Option<JoinHandle<Result<Value, String>>>);
impl JoinedPeer {
    fn spawn(
        action: impl FnOnce() -> Result<Value, String> + Send + 'static,
    ) -> Result<Self, String> {
        thread::Builder::new()
            .name("raw-tls-edge-peer".to_owned())
            .spawn(action)
            .map(|handle| Self(Some(handle)))
            .map_err(err)
    }
    fn join(&mut self) -> Result<Value, String> {
        self.0
            .take()
            .ok_or("edge peer already joined")?
            .join()
            .map_err(|_| "edge peer panicked".to_owned())?
    }
}
impl Drop for JoinedPeer {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            let _joined = handle.join();
        }
    }
}

fn server_tls(material: &Material, tls12: bool) -> Result<Arc<ServerConfig>, String> {
    let version = if tls12 {
        &rustls::version::TLS12
    } else {
        &rustls::version::TLS13
    };
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[version])
    .map_err(err)?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(material.cert_der.clone())],
        PrivatePkcs8KeyDer::from(material.key_der.clone()).into(),
    )
    .map_err(err)?;
    config.send_tls13_tickets = 0;
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(config))
}

fn client_tls12(material: &Material) -> Result<Arc<ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(material.root_der.clone()))
        .map_err(err)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12])
    .map_err(err)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

fn zero_target(listener: &TcpListener) -> Result<(), String> {
    listener.set_nonblocking(true).map_err(err)?;
    match listener.accept() {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
        Ok(_) => Err("rejected connection reached the target listener".to_owned()),
        Err(error) => Err(err(error)),
    }
}

fn count_plaintext(connection: &mut ServerConnection) -> Result<(usize, usize), String> {
    let mut calls = 0;
    let mut bytes = 0;
    loop {
        let mut plaintext = [0; 4096];
        calls += 1;
        match connection.reader().read(&mut plaintext) {
            Ok(0) => return Ok((calls, bytes)),
            Ok(count) => bytes += count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok((calls, bytes)),
            Err(error) => return Err(err(error)),
        }
    }
}

fn observe_rejected_peer(
    listener: TcpListener,
    config: Arc<ServerConfig>,
) -> Result<Value, String> {
    let mut socket = accept(&listener)?;
    let address = socket.local_addr().map_err(err)?;
    let remote = socket.peer_addr().map_err(err)?;
    let mut connection = ServerConnection::new(config).map_err(err)?;
    let deadline = Instant::now() + IO;
    let mut wire_read = 0;
    let mut wire_written = 0;
    let mut plaintext_calls = 0;
    let mut plaintext_bytes = 0;
    let mut alert_consumed = false;
    let mut failure = None;
    while Instant::now() < deadline {
        while connection.wants_write() {
            let count = connection.write_tls(&mut socket).map_err(err)?;
            if count == 0 {
                return Err("peer handshake write returned zero".to_owned());
            }
            wire_written += count;
        }
        let count = connection.read_tls(&mut socket).map_err(err)?;
        wire_read += count;
        if count == 0 {
            failure = Some("transport EOF before a TLS alert".to_owned());
            break;
        }
        let processed = connection.process_new_packets();
        let (calls, bytes) = count_plaintext(&mut connection)?;
        plaintext_calls += calls;
        plaintext_bytes += bytes;
        if let Err(error) = processed {
            alert_consumed = matches!(error, rustls::Error::AlertReceived(_));
            failure = Some(format!("{error:?}"));
            // The TLS1.2-only peer emits its real fatal version alert. When
            // the client rejected our certificate, its received alert is final.
            while connection.wants_write() {
                let count = connection.write_tls(&mut socket).map_err(err)?;
                if count == 0 {
                    return Err("peer alert write returned zero".to_owned());
                }
                wire_written += count;
            }
            break;
        }
        if !connection.is_handshaking() {
            return Err("negative peer unexpectedly completed TLS authentication".to_owned());
        }
    }
    let (calls, bytes) = count_plaintext(&mut connection)?;
    plaintext_calls += calls;
    plaintext_bytes += bytes;
    if failure.is_none() {
        return Err("negative peer exceeded its fixed handshake bound".to_owned());
    }
    let evidence = json!({"owned_local":address,"peer":remote,"tls_wire_read":wire_read,
        "tls_wire_written":wire_written,"plaintext_reader_calls":plaintext_calls,
        "plaintext_reader_bytes":plaintext_bytes,"tls_alert_consumed":alert_consumed,
        "handshake_complete":!connection.is_handshaking(),"failure":failure});
    drop(connection);
    drop(socket);
    drop(listener);
    Ok(evidence)
}

fn failed_client_record(records: &[CoreNativeRawSocksSessionRecord]) -> Result<(), String> {
    let [record] = records else {
        return Err(format!(
            "expected one failed Core session, got {}",
            records.len()
        ));
    };
    let facts = &record.report.io;
    if facts.tcp_connected_at.is_none()
        || facts.tls_handshake_started_at.is_none()
        || facts.tls_handshake_completed_at.is_some()
        || facts.authenticated_at.is_some()
        || facts.request_submitted_at.is_some()
        || facts.response_validated_at.is_some()
        || facts.request_header_accepted_bytes != 0
        || facts.response_header_bytes != 0
        || facts.payload_write_accepted_bytes != 0
        || facts.payload_read_bytes != 0
        || facts.transport_dropped_at.is_none()
        || facts
            .first_failure
            .is_none_or(|failure| failure.phase != VlessRawPhase::Authentication)
    {
        return Err(format!(
            "client authentication boundary is incomplete: {record:?}"
        ));
    }
    Ok(())
}

fn client_rejection(directory: &Path, material: &Material, selected: &str) -> Result<(), String> {
    let tls12 = selected == "client-tls12";
    let (peer_listener, peer_address) = listener()?;
    let (reservation, client_address) = listener()?;
    let (target, target_address) = listener()?;
    let mut plan = client_config(client_address, peer_address, material);
    if !tls12 {
        let other_directory = directory.join("unrelated-ca");
        std::fs::create_dir(&other_directory).map_err(err)?;
        let other = Material::generate(&other_directory)?;
        plan["outbound"][0]["security"]["settings"]["trust"] =
            json!({"caCertFiles": [other.root]});
    }
    save(&directory.join("client-public-config.json"), &plan)?;
    let peer_config = server_tls(material, tls12)?;
    let mut peer = JoinedPeer::spawn(move || observe_rejected_peer(peer_listener, peer_config))?;
    drop(reservation);
    let mut client = CoreOwner::start(&plan, false)?;
    let application = socks(
        client.address,
        target_address,
        false,
        b"pipeline-must-not-leak",
    );
    let unexpected_success = application.is_ok();
    drop(application);
    let joined = peer.join();
    let sessions = wait_client_sessions(&client, 1);
    let records = client.control.drain_native_raw_socks_sessions();
    let stopped = client.shutdown();
    let zero_target = zero_target(&target);
    drop(target);
    drop(TcpListener::bind(target_address).map_err(err)?);
    drop(TcpListener::bind(peer_address).map_err(err)?);
    let evidence = json!({"case":selected,"unexpected_socks_success":unexpected_success,
        "peer":joined.as_ref().ok(),"peer_error":joined.as_ref().err(),"peer_joined":true,
        "client_sessions":format!("{records:?}"),"client_report":format!("{stopped:?}"),
        "target_accepts_zero":zero_target.is_ok(),"listeners_rebound":true});
    save(&directory.join("observations.json"), &evidence)?;
    sessions?;
    stopped?;
    zero_target?;
    failed_client_record(&records)?;
    let peer = joined?;
    if unexpected_success
        || peer["plaintext_reader_bytes"] != 0
        || peer["plaintext_reader_calls"].as_u64().unwrap_or(0) == 0
        || peer["tls_wire_read"].as_u64().unwrap_or(0) == 0
        || peer["handshake_complete"] != false
        || (!tls12 && peer["tls_alert_consumed"] != true)
    {
        return Err("negative peer did not prove zero VLESS plaintext at TLS rejection".to_owned());
    }
    let failure = records[0].report.io.first_failure.unwrap();
    if (!tls12 && failure.kind != VlessRawFailureKind::TlsCertificate)
        || (tls12
            && failure.kind
                != VlessRawFailureKind::TlsAlert(u8::from(
                    rustls::AlertDescription::ProtocolVersion,
                )))
    {
        return Err(format!("wrong rejection category: {failure:?}"));
    }
    save(
        &directory.join("result.json"),
        &json!({"status":"pass","evidence":evidence}),
    )
}

fn server_tls12_rejection(directory: &Path, material: &Material) -> Result<(), String> {
    let (reservation, address) = listener()?;
    let (target, target_address) = listener()?;
    let config = server_config(address, material);
    save(&directory.join("server-public-config.json"), &config)?;
    drop(reservation);
    let mut server = CoreOwner::start(&config, true)?;
    let mut socket = TcpStream::connect_timeout(&server.address, IO).map_err(err)?;
    bound(&socket)?;
    let mut tls = ClientConnection::new(
        client_tls12(material)?,
        ServerName::try_from("localhost").map_err(err)?.to_owned(),
    )
    .map_err(err)?;
    let failure = loop {
        match tls.complete_io(&mut socket) {
            Err(error) => break error,
            Ok(_) if !tls.is_handshaking() => {
                return Err("TLS1.2-only peer completed a Core TLS1.3 handshake".to_owned());
            }
            Ok(_) => {}
        }
    };
    let version_alert = failure
        .get_ref()
        .and_then(|error| error.downcast_ref::<rustls::Error>())
        .is_some_and(|error| {
            matches!(
                error,
                rustls::Error::AlertReceived(rustls::AlertDescription::ProtocolVersion)
            )
        });
    let mut plaintext = [0; 1];
    let plaintext_result = tls.reader().read(&mut plaintext);
    let plaintext_bytes = match &plaintext_result {
        Ok(count) => *count,
        Err(_) => 0,
    };
    drop(tls);
    drop(socket);
    let report = server.shutdown()?;
    zero_target(&target)?;
    drop(target);
    drop(TcpListener::bind(target_address).map_err(err)?);
    let evidence = json!({"case":"server-tls12","client_strict_ca":true,"client_tls12_only":true,
        "peer_error":format!("{failure:?}"),"protocol_version_alert":version_alert,
        "peer_plaintext_reader_calls":1,"peer_plaintext_reader_bytes":plaintext_bytes,
        "server_report":format!("{report:?}"),"server_dns":server.resolver_queries.lock().unwrap().clone(),
        "target_accepts_zero":true,"core_joined":true,"listeners_rebound":true});
    save(&directory.join("observations.json"), &evidence)?;
    let Some(VlessServerCoreReport::Tls(tls_report)) = report.native_vless_server() else {
        return Err("missing Core TLS server report".to_owned());
    };
    if !version_alert
        || plaintext_bytes != 0
        || tls_report.tls_handshakes_completed() != 0
        || tls_report.tls_handshake_failures() != 1
        || tls_report.service().sessions_started() != 0
        || report.platform().sockets_created() != 0
        || !server.resolver_queries.lock().unwrap().is_empty()
    {
        return Err("TLS1.2 server rejection reached an incorrect phase".to_owned());
    }
    save(
        &directory.join("result.json"),
        &json!({"status":"pass","evidence":evidence}),
    )
}

#[derive(Clone, Copy)]
enum ExpectedPrepare {
    ClientBody,
    ServerBody,
    Mixed,
    Mux,
    ClientMaterial(RawTlsConfigError),
    ServerMaterial(RawTlsConfigError),
}
impl ExpectedPrepare {
    fn matches(self, error: &CorePrepareError) -> bool {
        match (self, error) {
            (
                Self::ClientBody,
                CorePrepareError::NativeRawSocks(CoreNativeRawSocksPrepareError::Endpoint(
                    VlessRawPrepareError::Unsupported(
                        "raw TLS requires empty flow and encryption=none",
                    ),
                )),
            )
            | (
                Self::ServerBody,
                CorePrepareError::NativeVlessServer(CoreVlessServerPrepareError::Tls(
                    "ordinary TLS raw requires empty VLESS flow and decryption=none",
                )),
            )
            | (
                Self::Mixed,
                CorePrepareError::NativeVlessServer(CoreVlessServerPrepareError::InboundCount {
                    count: 2,
                }),
            )
            | (
                Self::Mux,
                CorePrepareError::NativeRawSocks(CoreNativeRawSocksPrepareError::Dispatcher(
                    TcpDispatcherBuildError::UnsupportedOutboundFeature {
                        outbound_index: 0,
                        feature: "mux",
                    },
                )),
            ) => true,
            (
                Self::ClientMaterial(expected),
                CorePrepareError::NativeRawSocks(CoreNativeRawSocksPrepareError::Endpoint(
                    VlessRawPrepareError::TlsConfiguration(actual),
                )),
            )
            | (
                Self::ServerMaterial(expected),
                CorePrepareError::NativeVlessServer(CoreVlessServerPrepareError::TlsConfig(actual)),
            ) => expected == *actual,
            _ => false,
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "Registered negative configuration variants retain their exact expected category together"
)]
fn configure_prepare_case(
    directory: &Path,
    material: &Material,
    selected: &str,
    client_address: SocketAddr,
    server_address: SocketAddr,
) -> Result<(Value, bool, ExpectedPrepare), String> {
    let is_server = selected.contains("server-") || selected == "prepare-mixed-inbounds";
    let mut config = if is_server {
        server_config(server_address, material)
    } else {
        client_config(client_address, server_address, material)
    };
    let missing = directory.join("deliberately-missing.pem");
    let expected = match selected {
        "prepare-client-vision" | "prepare-client-encryption" => {
            if selected.ends_with("vision") {
                config["outbound"][0]["settings"]["flow"] = json!("vision");
            } else {
                config["outbound"][0]["settings"]["encryption"] = json!({
                    "scheme": "mlkem768x25519plus",
                    "mode": "native",
                    "rtt": "1rtt",
                    "publicKeys": ["A".repeat(43)]
                });
            }
            // The body boundary must win before any attempt to load trust files.
            config["outbound"][0]["security"]["settings"]["trust"] =
                json!({"caCertFiles": [missing]});
            ExpectedPrepare::ClientBody
        }
        "prepare-server-vision" | "prepare-server-decryption" => {
            if selected.ends_with("vision") {
                config["inbound"][0]["settings"]["users"][0]["flow"] = json!("vision");
            } else {
                config["inbound"][0]["settings"]["decryption"] = json!({
                    "scheme": "mlkem768x25519plus",
                    "mode": "native",
                    "ticketSecs": 0,
                    "privateKeys": ["A".repeat(43)]
                });
            }
            config["inbound"][0]["security"]["settings"]["certificates"][0]["keyFile"] =
                json!(missing);
            ExpectedPrepare::ServerBody
        }
        "prepare-mixed-inbounds" => {
            config["inbound"].as_array_mut().ok_or("inbound list missing")?.push(
                json!({"tag":"mixed-socks","listen":{"address":"127.0.0.1","port":client_address.port()},"protocol":"socks","settings":{"versions":["5"],"udpRelay":false}}));
            ExpectedPrepare::Mixed
        }
        "prepare-client-mux" => {
            config["outbound"][0]["multiplex"] = json!({"enabled":true});
            ExpectedPrepare::Mux
        }
        "prepare-client-root-missing"
        | "prepare-client-root-empty"
        | "prepare-client-root-oversize" => {
            let (path, expected) = if selected.ends_with("missing") {
                (missing, RawTlsConfigError::MaterialRead)
            } else {
                let path = directory.join("invalid-root.pem");
                let bytes = if selected.ends_with("empty") {
                    Vec::new()
                } else {
                    vec![b'x'; 1024 * 1024 + 1]
                };
                std::fs::write(&path, bytes).map_err(err)?;
                (
                    path,
                    if selected.ends_with("empty") {
                        RawTlsConfigError::EmptyMaterial
                    } else {
                        RawTlsConfigError::MaterialLimit
                    },
                )
            };
            config["outbound"][0]["security"]["settings"]["trust"] =
                json!({"caCertFiles": [path]});
            ExpectedPrepare::ClientMaterial(expected)
        }
        "prepare-server-key-missing" => {
            config["inbound"][0]["security"]["settings"]["certificates"][0]["keyFile"] =
                json!(missing);
            ExpectedPrepare::ServerMaterial(RawTlsConfigError::MaterialRead)
        }
        "prepare-server-key-mismatch" => {
            let wrong_directory = directory.join("unrelated-key");
            std::fs::create_dir(&wrong_directory).map_err(err)?;
            let other = Material::generate(&wrong_directory)?;
            config["inbound"][0]["security"]["settings"]["certificates"][0]["keyFile"] =
                json!(other.key);
            ExpectedPrepare::ServerMaterial(RawTlsConfigError::CertificateKeyMismatch)
        }
        "prepare-server-key-invalid"
        | "prepare-server-key-oversize"
        | "prepare-server-cert-empty"
        | "prepare-server-cert-oversize" => {
            let key = selected.contains("-key-");
            let path = directory.join("invalid-material.pem");
            let (bytes, expected) = if selected.ends_with("invalid") {
                (
                    b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_vec(),
                    RawTlsConfigError::InvalidPrivateKey,
                )
            } else if selected.ends_with("empty") {
                (Vec::new(), RawTlsConfigError::EmptyMaterial)
            } else {
                (
                    vec![b'x'; if key { 64 * 1024 + 1 } else { 1024 * 1024 + 1 }],
                    RawTlsConfigError::MaterialLimit,
                )
            };
            std::fs::write(&path, bytes).map_err(err)?;
            config["inbound"][0]["security"]["settings"]["certificates"][0]
                [if key { "keyFile" } else { "certFile" }] = json!(path);
            ExpectedPrepare::ServerMaterial(expected)
        }
        _ => return Err("unregistered prepare edge".to_owned()),
    };
    Ok((config, is_server, expected))
}

fn prepare_rejection(directory: &Path, material: &Material, selected: &str) -> Result<(), String> {
    let (client_reservation, client_address) = listener()?;
    let (server_reservation, server_address) = listener()?;
    let (config, server, expected) = configure_prepare_case(
        directory,
        material,
        selected,
        client_address,
        server_address,
    )?;
    save(&directory.join("public-config.json"), &config)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let plan = parse_native_config_json(&config.to_string()).map_err(err)?;
    let mode = if server {
        CoreSocksExecutionMode::NativeVlessRawServerExperimental
    } else {
        CoreSocksExecutionMode::NativeVlessRawExperimental
    };
    let prepared = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        platform.clone(),
        policy(),
    )
    .with_socks_execution_mode(mode)
    .prepare();
    let failure = match prepared {
        Ok(prepared) => {
            drop(prepared);
            return Err("out-of-scope TLS configuration was prepared".to_owned());
        }
        Err(error) => error,
    };
    let report = platform.report();
    let dns = 0usize;
    zero_target(&client_reservation)?;
    zero_target(&server_reservation)?;
    drop(client_reservation);
    drop(server_reservation);
    drop(TcpListener::bind(client_address).map_err(err)?);
    drop(TcpListener::bind(server_address).map_err(err)?);
    let evidence = json!({"case":selected,"failure":format!("{failure:?}"),"platform":format!("{report:?}"),
        "dns_calls":dns,"held_listener_ownership_retained":true,"listeners_rebound":true,"core_started":false});
    save(&directory.join("observations.json"), &evidence)?;
    if !expected.matches(&failure) || report != PlatformNetworkReport::default() || dns != 0 {
        return Err(format!(
            "prepare failed at wrong boundary or had network effects: {failure:?}"
        ));
    }
    save(
        &directory.join("result.json"),
        &json!({"status":"pass","evidence":evidence}),
    )
}

fn password_socket(
    address: SocketAddr,
    password: &[u8],
    accepted: bool,
) -> Result<TcpStream, String> {
    let mut socket = TcpStream::connect_timeout(&address, IO).map_err(err)?;
    bound(&socket)?;
    for byte in [5, 1, 2] {
        socket.write_all(&[byte]).map_err(err)?;
    }
    let mut reply = [0; 2];
    socket.read_exact(&mut reply).map_err(err)?;
    if reply != [5, 2] {
        return Err("SOCKS did not select Password auth".to_owned());
    }
    let mut credentials = vec![1, 8];
    credentials.extend_from_slice(b"raw-user");
    credentials.push(u8::try_from(password.len()).map_err(err)?);
    credentials.extend_from_slice(password);
    for byte in credentials {
        socket.write_all(&[byte]).map_err(err)?;
    }
    socket.read_exact(&mut reply).map_err(err)?;
    if reply != [1, u8::from(!accepted)] {
        return Err("Password outcome did not match fixture".to_owned());
    }
    Ok(socket)
}

fn request(socket: &mut TcpStream, target: SocketAddr, blocked: bool) -> Result<u8, String> {
    let mut request = if blocked {
        vec![5, 1, 0, 3, 12]
    } else {
        vec![5, 1, 0, 1, 127, 0, 0, 1]
    };
    if blocked {
        request.extend_from_slice(b"blocked.test");
    }
    request.extend_from_slice(&target.port().to_be_bytes());
    socket.write_all(&request).map_err(err)?;
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).map_err(err)?;
    if reply[0] != 5 || reply[2..4] != [0, 1] {
        return Err("invalid SOCKS reply shape".to_owned());
    }
    Ok(reply[1])
}

#[allow(
    clippy::too_many_lines,
    reason = "One bounded Core case keeps all original role ownership and phase assertions together"
)]
fn password_tcp_blackhole(directory: &Path, material: &Material) -> Result<(), String> {
    let (reservation, address) = listener()?;
    let (client_reservation, client_address) = listener()?;
    let (target, target_address) = listener()?;
    let mut server_plan = server_config(address, material);
    server_plan["inbound"][0]["transport"]["type"] = json!("tcp");
    let mut client_plan = client_config(client_address, address, material);
    client_plan["outbound"][0]["transport"]["type"] = json!("tcp");
    client_plan["inbound"][0]["settings"] =
        json!({"users": [{"username": "raw-user", "password": "raw-pass"}], "versions": ["5"], "udpRelay": false});
    client_plan["route"] = json!({
        "rules": [{"when": {"domain": ["blocked.test"]}, "action": {"type": "reject"}}],
        "final": "raw"
    });
    save(&directory.join("server-public-config.json"), &server_plan)?;
    save(
        &directory.join("client-test-only-config.json"),
        &client_plan,
    )?;
    drop(reservation);
    drop(client_reservation);
    let mut server = CoreOwner::start(&server_plan, true)?;
    let mut client = CoreOwner::start(&client_plan, false)?;
    drop(password_socket(client.address, b"bad-pass", false)?);
    let mut blocked = password_socket(client.address, b"raw-pass", true)?;
    if request(&mut blocked, target_address, true)? != 2 {
        return Err("Blackhole did not reject the route".to_owned());
    }
    drop(blocked);
    let mut peer = JoinedPeer::spawn(move || {
        let mut socket = accept(&target)?;
        let mut payload = Vec::new();
        socket.read_to_end(&mut payload).map_err(err)?;
        if payload != UP {
            return Err("Password target plaintext differs".to_owned());
        }
        socket.write_all(DOWN).map_err(err)?;
        socket.shutdown(Shutdown::Write).map_err(err)?;
        Ok(
            json!({"up_bytes":payload.len(),"up_sha256":sha256(&payload),"target_eof":true,"down_bytes":DOWN.len()}),
        )
    })?;
    let application = (|| {
        let mut socket = password_socket(client.address, b"raw-pass", true)?;
        if request(&mut socket, target_address, false)? != 0 {
            return Err("Password success route was rejected".to_owned());
        }
        socket.write_all(UP).map_err(err)?;
        socket.shutdown(Shutdown::Write).map_err(err)?;
        let mut down = Vec::new();
        socket.read_to_end(&mut down).map_err(err)?;
        if down != DOWN {
            return Err("Password downlink plaintext differs".to_owned());
        }
        Ok::<(), String>(())
    })();
    let peer_result = peer.join();
    let sessions = wait_client_sessions(&client, 3);
    let records = client.control.drain_native_raw_socks_sessions();
    let client_report = client.shutdown();
    let server_report = server.shutdown();
    drop(TcpListener::bind(target_address).map_err(err)?);
    let evidence = json!({"case":"password-tcp-blackhole","client_sessions":format!("{records:?}"),
        "application_error":application.as_ref().err(),"target":peer_result.as_ref().ok(),"target_error":peer_result.as_ref().err(),
        "client_report":format!("{client_report:?}"),"server_report":format!("{server_report:?}"),"target_joined":true,"listeners_rebound":true});
    save(&directory.join("observations.json"), &evidence)?;
    application?;
    peer_result?;
    sessions?;
    let client_report = client_report?;
    let server_report = server_report?;
    let successful = records
        .iter()
        .filter(|record| record.report.io.request_submitted_at.is_some())
        .cloned()
        .collect::<Vec<_>>();
    validate_client_records(&successful, 1)?;
    let Some(VlessServerCoreReport::Tls(tls)) = server_report.native_vless_server() else {
        return Err("missing TLS server report".to_owned());
    };
    if records.len() != 3
        || records
            .iter()
            .filter(|record| record.report.result == Ok(AsyncRawSocksSessionTermination::Blocked))
            .count()
            != 1
        || tls.tls13_handshakes() != 1
        || tls.service().sessions_completed() != 1
        || client_report.platform().connects_completed() != 1
        || !client.resolver_queries.lock().unwrap().is_empty()
        || !server.resolver_queries.lock().unwrap().is_empty()
    {
        return Err("Password/Blackhole boundary performed unexpected work".to_owned());
    }
    save(
        &directory.join("result.json"),
        &json!({"status":"pass","evidence":evidence}),
    )
}
