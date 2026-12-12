// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Genuine TLS Core/SOCKS tests for the Trojan raw client.
use weneed_runtime::trojan_protocol::{
    Address, Command, DecodeStatus, Destination, decode_request_header, password_hash_hex,
};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreInstance, CoreInstanceBuilder,
    CoreSocksExecutionMode, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};

const PASSWORD: &str = "trojan-core-test-7fb864999d564d67";
const TLS_NAME: &str = "trojan-core.test";
const BOUND: Duration = Duration::from_secs(15);

#[derive(Clone, Copy)]
enum TestTarget {
    V4,
    V6,
    Domain,
}

struct NoLocalDns;
impl Resolver for NoLocalDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("Trojan target forwarding must not use local DNS")
    }
}

fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(10), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(30), poll).unwrap();
    let listener = SocksListenerPolicy::new(64, 64, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(15)).unwrap()
}

fn bounded(socket: &TcpStream) {
    socket.set_nonblocking(false).unwrap();
    socket.set_read_timeout(Some(BOUND)).unwrap();
    socket.set_write_timeout(Some(BOUND)).unwrap();
}

fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = format!("-----BEGIN {label}-----\n");
    for chunk in der.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(ALPHABET[usize::from(a >> 2)]));
        output.push(char::from(ALPHABET[usize::from(((a & 3) << 4) | (b >> 4))]));
        output.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from(((b & 15) << 2) | (c >> 6))])
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(c & 63)])
        } else {
            '='
        });
    }
    write!(output, "\n-----END {label}-----\n").unwrap();
    output.into_bytes()
}

fn root_certificate() -> (Arc<rustls::ServerConfig>, PathBuf) {
    static NEXT_CERT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let generated = rcgen::generate_simple_self_signed(vec![TLS_NAME.to_owned()]).unwrap();
    let der = generated.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![der], key.into())
    .unwrap();
    let seq = NEXT_CERT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../.build/tmp/trojan-core-tests")
        .join(format!("{}-{unique}-{seq}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let certificate = directory.join("root.pem");
    std::fs::write(
        &certificate,
        pem("CERTIFICATE", generated.cert.der().as_ref()),
    )
    .unwrap();
    let certificate = std::fs::canonicalize(certificate).unwrap();
    (Arc::new(config), certificate)
}

fn expected_destination(target: TestTarget, port: u16) -> Destination {
    let address = match target {
        TestTarget::V4 => Address::Ipv4(Ipv4Addr::LOCALHOST),
        TestTarget::V6 => Address::Ipv6(Ipv6Addr::LOCALHOST),
        TestTarget::Domain => Address::domain(b"target.trojan.test").unwrap(),
    };
    Destination::new(address, port)
}

fn spawn_server(
    bind_ip: IpAddr,
    target: TestTarget,
    expected_payload: Vec<u8>,
    response: Vec<u8>,
) -> (SocketAddr, thread::JoinHandle<()>, PathBuf) {
    let (config, certificate) = root_certificate();
    let listener = TcpListener::bind((bind_ip, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let authentication = password_hash_hex(PASSWORD.as_bytes());
    let expected_destination = expected_destination(target, 4321);
    let peer = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        bounded(&socket);
        let mut tls =
            rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), socket);
        let mut received = Vec::new();
        let payload_offset = loop {
            let mut chunk = [0_u8; 4096];
            let count = tls.read(&mut chunk).unwrap();
            assert_ne!(count, 0, "EOF before complete Trojan request header");
            received.extend_from_slice(&chunk[..count]);
            match decode_request_header(&received).unwrap() {
                DecodeStatus::NeedMore { .. } => {}
                DecodeStatus::Complete { value, consumed } => {
                    assert_eq!(value.command, Command::TcpConnect);
                    assert_eq!(value.password_hash, authentication);
                    assert_eq!(value.destination, expected_destination);
                    break consumed;
                }
            }
        };
        while received.len() - payload_offset < expected_payload.len() {
            let mut chunk = [0_u8; 4096];
            let count = tls.read(&mut chunk).unwrap();
            assert_ne!(count, 0, "EOF inside first payload");
            received.extend_from_slice(&chunk[..count]);
        }
        assert_eq!(
            &received[payload_offset..payload_offset + expected_payload.len()],
            expected_payload
        );
        tls.write_all(&response).unwrap();
        tls.flush().unwrap();
        let mut trailing = Vec::new();
        tls.read_to_end(&mut trailing).unwrap();
        assert_eq!(trailing, [] as [u8; 0]);
        tls.conn.send_close_notify();
        tls.flush().unwrap();
    });
    (address, peer, certificate)
}

fn config(socks: SocketAddr, server: SocketAddr, certificate: &std::path::Path) -> CoreConfigPlan {
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": socks.ip().to_string(), "port": socks.port()},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "trojan",
                "protocol": "trojan",
                "server": {"address": server.ip().to_string(), "port": server.port()},
                "settings": {"password": PASSWORD},
                "security": {
                    "type": "tls",
                    "settings": {
                        "serverName": TLS_NAME,
                        "alpn": [],
                        "trust": {"caCertFiles": [certificate]}
                    }
                }
            }],
            "route": {"final": "trojan"}
        })
        .to_string(),
    )
    .unwrap()
}

fn start_core(config: CoreConfigPlan, reservation: TcpListener) -> CoreInstance {
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::TrojanRawTcp),
    );
    let core = CoreInstanceBuilder::new(config, NoLocalDns, FirstAddress, platform, policy())
        .with_socks_execution_mode(CoreSocksExecutionMode::NativeVlessRawExperimental)
        .prepare()
        .unwrap()
        .start()
        .unwrap();
    assert_eq!(core.listener_addrs()[0], address);
    core
}

fn socks_connect(core: &CoreInstance, target: TestTarget, pipeline: &[u8]) -> TcpStream {
    let mut socket = TcpStream::connect_timeout(&core.listener_addrs()[0], BOUND).unwrap();
    bounded(&socket);
    socket.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    socket.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0];
    match target {
        TestTarget::V4 => request.extend_from_slice(&[1, 127, 0, 0, 1]),
        TestTarget::V6 => {
            request.push(4);
            request.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        }
        TestTarget::Domain => {
            request.extend_from_slice(&[3, 18]);
            request.extend_from_slice(b"Target.Trojan.Test");
        }
    }
    request.extend_from_slice(&4321_u16.to_be_bytes());
    request.extend_from_slice(pipeline);
    socket.write_all(&request).unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], &[5, 0, 0, 1]);
    socket
}

fn run_case(target: TestTarget, payload: &[u8], response: &[u8]) {
    run_case_on(IpAddr::V4(Ipv4Addr::LOCALHOST), target, payload, response);
}

fn run_case_on(server_ip: IpAddr, target: TestTarget, payload: &[u8], response: &[u8]) {
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socks = reservation.local_addr().unwrap();
    let (server, peer, certificate) =
        spawn_server(server_ip, target, payload.to_vec(), response.to_vec());
    let core = start_core(config(socks, server, &certificate), reservation);
    let mut socket = socks_connect(&core, target, payload);
    let mut received = vec![0; response.len()];
    socket.read_exact(&mut received).unwrap();
    assert_eq!(received, response);
    socket.shutdown(Shutdown::Write).unwrap();
    let mut trailing = Vec::new();
    socket.read_to_end(&mut trailing).unwrap();
    assert_eq!(trailing, [] as [u8; 0]);
    drop(socket);
    peer.join().unwrap();
    let report = core.shutdown().unwrap();
    let raw = report.native_raw_socks().unwrap();
    assert!(raw.resource_cleanup_clean, "{raw:?}");
    assert_eq!(raw.snapshot.tasks_finished, raw.snapshot.tasks_started);
}

#[test]
fn trojan_tls_ipv4_pipeline_and_half_close_round_trip() {
    run_case(TestTarget::V4, b"first-payload", b"ipv4-response");
}

#[test]
fn trojan_tls_domain_server_first_uses_cancellable_bounded_header_wait() {
    run_case(TestTarget::Domain, b"", b"server-first-response");
}

#[test]
fn trojan_tls_ipv6_target_uses_existing_socks_and_wire_interfaces() {
    run_case(TestTarget::V6, b"ipv6-payload", b"ipv6-response");
}

#[test]
#[ignore = "opt-in IPv6 literal proxy-server test; current host blocks ::1 connects with WinError 10013"]
fn trojan_tls_ipv6_literal_proxy_server_uses_existing_tcp_connector() {
    run_case_on(
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        TestTarget::V4,
        b"ipv6-server",
        b"ipv6-server-response",
    );
}

#[test]
fn trojan_network_coverage_is_independent_from_vless_raw_tcp() {
    let vless = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp);
    assert!(vless.supports(PlatformNetworkPurpose::VlessRawTcp));
    assert!(!vless.supports(PlatformNetworkPurpose::TrojanRawTcp));
    let trojan = PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::TrojanRawTcp);
    assert!(trojan.supports(PlatformNetworkPurpose::TrojanRawTcp));
    assert!(!trojan.supports(PlatformNetworkPurpose::VlessRawTcp));
    assert!(PlatformNetworkCoverage::all().supports(PlatformNetworkPurpose::TrojanRawTcp));
}
