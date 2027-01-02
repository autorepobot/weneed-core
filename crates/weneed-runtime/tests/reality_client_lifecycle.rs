// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Read, Write};
#[path="vless_raw_native/reality_controls.rs"]
mod vless_raw_native_controls;
#[path = "support/reality_proofs.rs"]
mod proof_fixture;
use proof_fixture::{BOUND as PROOF_BOUND, Observations};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{CertificateParams, CustomExtension, KeyPair};
use weneed_reality_server_flight::{CancellationToken, FlightLimits};
use weneed_reality_server::{
    RealityCertificateTemplate, RealityServerAuthenticator, RealityServerPolicy,
};
use weneed_reality_server_runtime::{
    AcceptedConnection, FlightDeadlinePolicy, RealityServerRuntime, RuntimeLimits,
};
use weneed_reality_wire::RealityMldsa65Verifier;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::ServerHelloCertificateResolver;
use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
    StreamOwned,
};
use weneed_config_adapter::{
    OutboundProtocolPlan, RealityPlan, RealityServerPlan, StreamSecurityPlan,
    parse_native_config_json,
};
use weneed_routing_core::{
    Destination as RoutingDestination, DialError, Dialer, DomainName, FirstAddress, Host, Network,
    ResolveError, ResolveQuery, Resolver,
};
use weneed_protocols::plain_vless_tcp::PlainVlessTcpServiceTermination;
use weneed_runtime::{
    EstablishedRealityClient, PlainVlessInboundRuntime, PlainVlessOutboundRuntime,
    PlainVlessTcpService, RealityClientConnector,
    RealityClientDeadlineError, RealityClientDeadlinePolicy, RealityClientPhase,
    RealityClientRuntimeError, RealityServer, RealityServerExecutionLimits, RealityServerRunReport,
    VisionStream, VlessBodyMode, VlessOutboundRuntime,
};
use weneed_transport_core::RealityClientConnectionFactory;
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};
use weneed_vless_wire::{Address, Destination};

const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_CERTIFICATE: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519.der");
const REALITY_PRIVATE_KEY: &[u8] =
    include_bytes!("../../weneed-reality-wire/tests/fixtures/reality-ed25519-key.pkcs8.der");
const SERVER_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const SERVER_PRIVATE_KEY_BASE64URL: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const MLDSA65_SEED: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];

struct NeverRoutingResolver;

impl Resolver for NeverRoutingResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("AsIs domain routing and Freedom must not perform DNS")
    }
}

struct RecordingTcpDialer {
    endpoint: SocketAddr,
    calls: Arc<AtomicUsize>,
    targets: Arc<Mutex<Vec<RoutingDestination>>>,
}

impl Dialer for RecordingTcpDialer {
    type Connection = TcpStream;

    fn dial(&self, target: &RoutingDestination) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.targets.lock().unwrap().push(target.clone());
        TcpStream::connect(self.endpoint).map_err(|error| DialError::new(error.to_string()))
    }
}

struct FailingTcpDialer {
    calls: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct EchoServerHelloCertificateResolver;

impl ServerHelloCertificateResolver for EchoServerHelloCertificateResolver {
    fn resolve_certificate(
        &self,
        _client_hello: &[u8],
        _server_hello: &[u8],
        current_end_entity: &CertificateDer<'static>,
    ) -> Result<CertificateDer<'static>, rustls::Error> {
        Ok(current_end_entity.clone())
    }
}

#[derive(Debug)]
struct CountingServerHelloCertificateResolver(Arc<AtomicUsize>);

impl ServerHelloCertificateResolver for CountingServerHelloCertificateResolver {
    fn resolve_certificate(
        &self,
        _client_hello: &[u8],
        _server_hello: &[u8],
        current_end_entity: &CertificateDer<'static>,
    ) -> Result<CertificateDer<'static>, rustls::Error> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(current_end_entity.clone())
    }
}

#[derive(Debug)]
struct RejectingServerHelloCertificateResolver;

impl ServerHelloCertificateResolver for RejectingServerHelloCertificateResolver {
    fn resolve_certificate(
        &self,
        _client_hello: &[u8],
        _server_hello: &[u8],
        _current_end_entity: &CertificateDer<'static>,
    ) -> Result<CertificateDer<'static>, rustls::Error> {
        Err(rustls::Error::General(
            "injected server hello certificate resolver failure".into(),
        ))
    }
}

impl Dialer for FailingTcpDialer {
    type Connection = TcpStream;

    fn dial(&self, _target: &RoutingDestination) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(DialError::new("injected TCP dial failure"))
    }
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .expect("fixture root must parse");
    roots
}

fn fallback_verifier() -> Arc<dyn ServerCertVerifier> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots()), provider())
        .build()
        .expect("fixture verifier must build")
}

fn server_public_key() -> [u8; 32] {
    RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![SHORT_ID]),
    )
    .expect("fixture Reality key must build")
    .public_key()
}

fn server_config(versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .expect("fixture protocol versions must build")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .expect("fixture certificate must build");
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

fn client_config(versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(versions)
            .expect("fixture protocol versions must build")
            .with_root_certificates(roots())
            .with_no_client_auth(),
    )
}

fn large_observation_server_config() -> Arc<ServerConfig> {
    static CONFIG: OnceLock<Arc<ServerConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut parameters = CertificateParams::default();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let padding = (0..32 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        parameters
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                &[1, 3, 6, 1, 4, 1, 55_555, 1],
                padding,
            ));
        let certificate = parameters.self_signed(&key_pair).unwrap();
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(certificate.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
            )
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }))
}

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn test_deadlines() -> RealityClientDeadlinePolicy {
    RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap()
}

fn connector(
    public_key: [u8; 32],
    deadlines: RealityClientDeadlinePolicy,
) -> RealityClientConnector {
    connector_with_platform(
        public_key,
        deadlines,
        weneed_runtime::PlatformNetwork::default(),
    )
}

fn connector_with_platform(
    public_key: [u8; 32],
    deadlines: RealityClientDeadlinePolicy,
    platform: weneed_runtime::PlatformNetwork,
) -> RealityClientConnector {
    let provider = provider();
    let factory = RealityClientConnectionFactory::new(
        [26, 6, 27],
        public_key,
        &SHORT_ID,
        Arc::clone(&provider),
        fallback_verifier(),
        Some(rustls::client::ClientHelloProfile::Chrome133),
    )
    .unwrap();
    RealityClientConnector::new_with_platform(
        factory,
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
        deadlines,
        platform,
    )
}

fn connector_with_mldsa65(
    public_key: [u8; 32],
    mldsa65_verify_key: &[u8],
    deadlines: RealityClientDeadlinePolicy,
) -> RealityClientConnector {
    let provider = provider();
    let factory = RealityClientConnectionFactory::new_with_mldsa65(
        [26, 6, 27],
        public_key,
        &SHORT_ID,
        Arc::clone(&provider),
        fallback_verifier(),
        Arc::new(RealityMldsa65Verifier::from_bytes(mldsa65_verify_key).unwrap()),
        Some(rustls::client::ClientHelloProfile::Chrome133),
    )
    .unwrap();
    RealityClientConnector::new(
        factory,
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
        deadlines,
    )
}

fn ordinary_connection() -> ClientConnection {
    let config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots())
        .with_no_client_auth();
    ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
    )
    .unwrap()
}

fn client_hello_wire() -> Vec<u8> {
    let mut client = ordinary_connection();
    let mut wire = Vec::new();
    while client.wants_write() {
        assert_ne!(client.write_tls(&mut wire).unwrap(), 0);
    }
    wire
}

fn complete_in_memory_handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
    for _ in 0..64 {
        let mut progressed = false;
        if client.wants_write() {
            let mut wire = Vec::new();
            while client.wants_write() {
                assert_ne!(client.write_tls(&mut wire).unwrap(), 0);
            }
            assert_ne!(server.read_tls(&mut io::Cursor::new(wire)).unwrap(), 0);
            server.process_new_packets().unwrap();
            progressed = true;
        }
        if server.wants_write() {
            let mut wire = Vec::new();
            while server.wants_write() {
                assert_ne!(server.write_tls(&mut wire).unwrap(), 0);
            }
            assert_ne!(client.read_tls(&mut io::Cursor::new(wire)).unwrap(), 0);
            client.process_new_packets().unwrap();
            progressed = true;
        }
        if !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write()
        {
            return;
        }
        assert!(progressed, "in-memory TLS handshake made no progress");
    }
    panic!("in-memory TLS handshake exceeded 64 transfer rounds");
}

fn set_test_timeouts(socket: &TcpStream) {
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
}

fn await_handler_completion<T>(
    receiver: &mpsc::Receiver<T>,
    cancellation: &CancellationToken,
    context: &str,
) -> T {
    receiver
        .recv_timeout(Duration::from_secs(3))
        .unwrap_or_else(|error| {
            cancellation.cancel();
            panic!("{context} did not finish before listener cancellation: {error}");
        })
}

fn send_handler_completion<T>(sender: &mpsc::SyncSender<T>, completion: T) -> io::Result<()> {
    sender
        .send(completion)
        .map_err(|_| io::Error::other("handler completion receiver dropped"))
}

fn await_end_of_stream(
    receiver: &mpsc::Receiver<PlainVlessTcpServiceTermination>,
    cancellation: &CancellationToken,
    context: &str,
) {
    assert_eq!(
        await_handler_completion(receiver, cancellation, context),
        PlainVlessTcpServiceTermination::EndOfStream
    );
}

fn assert_single_authenticated_completion(report: &RealityServerRunReport) {
    assert_eq!(report.accepted_connections(), 1);
    assert_eq!(report.authenticated_started(), 1);
    assert_eq!(report.authenticated_completed(), 1);
    assert_eq!(report.authenticated_failed(), 0);
    assert_eq!(report.worker_panics(), 0);
}

fn assert_single_domain_dial(
    calls: &AtomicUsize,
    targets: &Mutex<Vec<RoutingDestination>>,
    domain: &str,
    port: u16,
) {
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        targets.lock().unwrap().as_slice(),
        &[RoutingDestination::new(
            Network::Tcp,
            Host::Domain(DomainName::new(domain).unwrap()),
            port,
        )]
    );
}

fn spawn_observation_target(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut server = ServerConnection::new(server_config(&[&rustls::version::TLS13])).unwrap();
        assert_ne!(server.read_tls(&mut socket).unwrap(), 0);
        server.process_new_packets().unwrap();
        while server.wants_write() {
            assert_ne!(server.write_tls(&mut socket).unwrap(), 0);
        }
        socket.flush().unwrap();
        let mut end = [0u8; 1];
        assert_eq!(socket.read(&mut end).unwrap(), 0);
    })
}

fn spawn_fallback_echo_target(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let connection = ServerConnection::new(server_config(&[&rustls::version::TLS13])).unwrap();
        let mut stream = StreamOwned::new(connection, socket);
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
    })
}

fn spawn_half_close_application_target(listener: TcpListener) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut request = Vec::new();
        socket.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"client-to-target");
        socket.write_all(b"target-to-client").unwrap();
        socket.flush().unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    })
}

fn plain_vless_core(outbounds: &str, route: &str) -> weneed_config_adapter::CoreConfigPlan {
    parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{
                    "users":[{{"uuid":"{VLESS_UUID}","name":"private@example.com"}}]
                }},
                "transport":{{"type":"tcp"}}
            }}],
            "outbound":{outbounds},
            "route":{route}
        }}"#
    ))
    .unwrap()
}

fn plain_vless_outbound() -> PlainVlessOutboundRuntime {
    let core = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"]}}}}],"outbound":[{{"tag":"proxy","protocol":"vless","server":{{"address":"edge.example","port":443}},"settings":{{"uuid":"{VLESS_UUID}"}},"transport":{{"type":"tcp"}},"security":{{"type":"none"}}}}],"route":{{"final":"proxy"}}}}"#
    ))
    .unwrap();
    let OutboundProtocolPlan::Vless(plan) = core.outbounds()[0].protocol() else {
        panic!("expected VLESS outbound plan");
    };
    PlainVlessOutboundRuntime::from_plan(plan).unwrap()
}

fn encrypted_vless_core(
    outbounds: &str,
    route: &str,
    secret: &str,
) -> weneed_config_adapter::CoreConfigPlan {
    parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{
                    "users":[{{"uuid":"{VLESS_UUID}","name":"encrypted@example.com"}}],
                    "decryption":{{
                        "scheme":"mlkem768x25519plus",
                        "mode":"random",
                        "ticketSecs":60,
                        "privateKeys":["{secret}"],
                        "padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]
                    }}
                }},
                "transport":{{"type":"tcp"}}
            }}],
            "outbound":{outbounds},
            "route":{route}
        }}"#
    ))
    .unwrap()
}

fn encrypted_vless_outbound(public: &str) -> VlessOutboundRuntime {
    let core = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"]}}}}],
            "outbound":[{{
                "tag":"proxy","protocol":"vless",
                "server":{{"address":"edge.example","port":443}},
                "settings":{{
                    "uuid":"{VLESS_UUID}",
                    "encryption":{{
                        "scheme":"mlkem768x25519plus",
                        "mode":"random",
                        "rtt":"1rtt",
                        "publicKeys":["{public}"],
                        "padding":[{{"probability":100,"minBytes":35,"maxBytes":35}}]
                    }}
                }},
                "transport":{{"type":"tcp"}}
            }}],
            "route":{{"final":"proxy"}}
        }}"#
    ))
    .unwrap();
    let OutboundProtocolPlan::Vless(plan) = core.outbounds()[0].protocol() else {
        panic!("expected VLESS outbound plan");
    };
    VlessOutboundRuntime::from_plan(plan).unwrap()
}

fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        output.push(char::from(TABLE[usize::from(first >> 2)]));
        output.push(char::from(
            TABLE[usize::from(((first & 0x03) << 4) | (second >> 4))],
        ));
        if chunk.len() > 1 {
            output.push(char::from(
                TABLE[usize::from(((second & 0x0f) << 2) | (third >> 6))],
            ));
        }
        if chunk.len() > 2 {
            output.push(char::from(TABLE[usize::from(third & 0x3f)]));
        }
    }
    output
}

fn vision_vless_core(outbounds: &str, route: &str) -> weneed_config_adapter::CoreConfigPlan {
    parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{
                    "users":[{{
                        "uuid":"{VLESS_UUID}",
                        "name":"vision@example.com",
                        "flow":"vision"
                    }}]
                }},
                "transport":{{"type":"tcp"}},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "dest":"127.0.0.1:443",
                        "serverNames":["www.microsoft.com"],
                        "privateKey":"{SERVER_PRIVATE_KEY_BASE64URL}",
                        "shortIds":["1020304050607080"]
                    }}
                }}
            }}],
            "outbound":{outbounds},
            "route":{route}
        }}"#
    ))
    .unwrap()
}

fn vision_vless_outbound() -> VlessOutboundRuntime {
    let public_key = base64url_no_pad(&server_public_key());
    let core = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{"tag":"in","protocol":"socks","listen":{{"address":"127.0.0.1","port":1080}},"settings":{{"versions":["5"]}}}}],
            "outbound":[{{
                "tag":"proxy","protocol":"vless",
                "server":{{"address":"edge.example","port":443}},
                "settings":{{
                    "uuid":"{VLESS_UUID}",
                    "flow":"vision"
                }},
                "transport":{{"type":"tcp"}},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "fingerprint":"chrome",
                        "serverName":"www.microsoft.com",
                        "publicKey":"{public_key}",
                        "shortId":"1020304050607080"
                    }}
                }}
            }}],
            "route":{{"final":"proxy"}}
        }}"#
    ))
    .unwrap();
    let OutboundProtocolPlan::Vless(plan) = core.outbounds()[0].protocol() else {
        panic!("expected VLESS outbound plan");
    };
    VlessOutboundRuntime::from_plan(plan).unwrap()
}

fn assert_vless_service_sends_no_response<D>(
    service: PlainVlessTcpService<NeverRoutingResolver, D, FirstAddress>,
    outbound: &VlessOutboundRuntime,
    expected_termination: Option<PlainVlessTcpServiceTermination>,
) where
    D: Dialer<Connection = TcpStream> + 'static,
{
    let (observation_listener, observation_address) = listener();
    let observation = spawn_observation_target(observation_listener);
    let reality_server = RealityServer::bind(
        &server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (handler_finished, handler_finished_receiver) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        reality_server
            .serve_classified(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let result = match (service.handle(session), expected_termination) {
                        (Ok(actual), Some(expected)) if actual == expected => Ok(()),
                        (Err(error), None) => Err(io::Error::other(error)),
                        (Ok(actual), Some(expected)) => Err(io::Error::other(format!(
                            "unexpected service termination {actual:?}, expected {expected:?}"
                        ))),
                        (Ok(actual), None) => Err(io::Error::other(format!(
                            "service unexpectedly completed as {actual:?}"
                        ))),
                        (Err(error), Some(expected)) => Err(io::Error::other(format!(
                            "service failed with {error}, expected {expected:?}"
                        ))),
                    };
                    send_handler_completion(&handler_finished, ())?;
                    result
                },
                |_error| false,
            )
            .unwrap()
    });

    let EstablishedRealityClient::RealityAuthenticated(client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    set_test_timeouts(client.tcp_stream());
    let pending = outbound
        .send_request(
            client,
            Destination {
                port: 8443,
                address: Address::Domain("origin.example".to_owned()),
            },
        )
        .unwrap();
    assert!(
        pending.read_response().is_err(),
        "pre-dispatch rejection must not send a VLESS success response"
    );

    await_handler_completion(
        &handler_finished_receiver,
        &cancellation,
        "pre-dispatch VLESS handler",
    );
    cancellation.cancel();
    let report = server.join().unwrap();
    assert_eq!(report.accepted_connections(), 1);
    assert_eq!(report.authenticated_started(), 1);
    if expected_termination.is_some() {
        assert_eq!(report.authenticated_completed(), 1);
        assert_eq!(report.authenticated_failed(), 0);
    } else {
        assert_eq!(report.authenticated_completed(), 0);
        assert_eq!(report.authenticated_failed(), 1);
    }
    assert_eq!(report.worker_panics(), 0);
    observation.join().unwrap();
}

fn reality_runtime(target_address: SocketAddr) -> (RealityServerRuntime, [u8; 32]) {
    let authenticator = Arc::new(
        RealityServerAuthenticator::new(
            &SERVER_PRIVATE_KEY,
            RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![SHORT_ID]),
        )
        .unwrap(),
    );
    let public_key = authenticator.public_key();
    let certificate = Arc::new(
        RealityCertificateTemplate::new(REALITY_CERTIFICATE.to_vec(), REALITY_PRIVATE_KEY.to_vec())
            .unwrap(),
    );
    let deadlines = FlightDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_millis(20),
    )
    .unwrap();
    let limits = RuntimeLimits::new(
        64 * 1024,
        32 * 1024,
        FlightLimits::new(256 * 1024, 64, 16 * 1024, 4096).unwrap(),
    )
    .unwrap();
    (
        RealityServerRuntime::new(
            target_address,
            authenticator,
            certificate,
            deadlines,
            limits,
        ),
        public_key,
    )
}

struct OwnedRealityServerPlan(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedRealityServerPlan {
    type Target = RealityServerPlan;

    fn deref(&self) -> &Self::Target {
        let StreamSecurityPlan::Reality(RealityPlan::Server(plan)) =
            self.0.inbounds()[0].stream().unwrap().security()
        else {
            panic!("expected Reality server plan");
        };
        plan
    }
}

fn server_plan(target_address: SocketAddr) -> OwnedRealityServerPlan {
    let core = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{"users":[{{"uuid":"{VLESS_UUID}"}}]}},
                "transport":{{"type":"tcp"}},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "dest":"{target_address}",
                        "serverNames":["www.microsoft.com"],
                        "privateKey":"{SERVER_PRIVATE_KEY_BASE64URL}",
                        "minClientVer":"26.6.27",
                        "maxClientVer":"26.6.27",
                        "maxTimeDiffSecs":5,
                        "shortIds":["1020304050607080"]
                    }}
                }}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    ))
    .unwrap();
    OwnedRealityServerPlan(core)
}

fn mldsa65_server_plan(target_address: SocketAddr) -> OwnedRealityServerPlan {
    let seed = base64url_no_pad(&MLDSA65_SEED);
    let core = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"vless-in","protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":443}},
                "settings":{{"users":[{{"uuid":"{VLESS_UUID}"}}]}},
                "transport":{{"type":"tcp"}},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "dest":"{target_address}",
                        "serverNames":["www.microsoft.com"],
                        "privateKey":"{SERVER_PRIVATE_KEY_BASE64URL}",
                        "minClientVer":"26.6.27",
                        "maxClientVer":"26.6.27",
                        "maxTimeDiffSecs":5,
                        "shortIds":["1020304050607080"],
                        "mldsa65Seed":"{seed}"
                    }}
                }}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    ))
    .unwrap();
    OwnedRealityServerPlan(core)
}

#[test]
fn validated_server_plan_authenticates_with_generated_certificate_template() {
    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let mut reality_server = RealityServer::bind(
        &server_plan(target_address),
        target_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(reality_server.public_key(), server_public_key());
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let server = thread::spawn(move || {
        let pending = reality_server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(mut session) = pending.handshake().unwrap() else {
            panic!("valid Reality client unexpectedly fell back");
        };
        let mut request = [0u8; 4];
        session.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        session.write_all(b"pong").unwrap();
        session.flush().unwrap();
    });

    let EstablishedRealityClient::RealityAuthenticated(mut client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(client);

    server.join().unwrap();
    target.join().unwrap();
}

#[test]
fn server_hello_certificate_resolver_is_one_shot_early_and_fail_closed() {
    let config = server_config(&[&rustls::version::TLS13]);
    let mut duplicate = ServerConnection::new(Arc::clone(&config)).unwrap();
    duplicate
        .set_server_hello_certificate_resolver(Arc::new(EchoServerHelloCertificateResolver))
        .unwrap();
    assert!(
        duplicate
            .set_server_hello_certificate_resolver(Arc::new(EchoServerHelloCertificateResolver,))
            .is_err()
    );

    let client_hello = client_hello_wire();
    let mut late = ServerConnection::new(Arc::clone(&config)).unwrap();
    late.read_tls(&mut io::Cursor::new(&client_hello)).unwrap();
    late.process_new_packets().unwrap();
    assert!(
        late.set_server_hello_certificate_resolver(Arc::new(EchoServerHelloCertificateResolver,))
            .is_err()
    );

    let mut rejecting = ServerConnection::new(config).unwrap();
    rejecting
        .set_server_hello_certificate_resolver(Arc::new(RejectingServerHelloCertificateResolver))
        .unwrap();
    rejecting
        .read_tls(&mut io::Cursor::new(client_hello))
        .unwrap();
    let error = rejecting.process_new_packets().unwrap_err();
    assert!(error.to_string().contains("injected"));
    assert!(rejecting.wants_write(), "fatal alert must be queued");
}

#[test]
fn server_hello_certificate_resolver_skips_resumption_and_tls12() {
    let calls = Arc::new(AtomicUsize::new(0));
    let tls13_client_config = client_config(&[&rustls::version::TLS13]);
    let tls13_server_config = server_config(&[&rustls::version::TLS13]);

    let mut first_client = ClientConnection::new(
        Arc::clone(&tls13_client_config),
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
    )
    .unwrap();
    let mut first_server = ServerConnection::new(Arc::clone(&tls13_server_config)).unwrap();
    let first_resolver = Arc::new(CountingServerHelloCertificateResolver(Arc::clone(&calls)));
    let first_resolver_lifetime = Arc::downgrade(&first_resolver);
    first_server
        .set_server_hello_certificate_resolver(first_resolver)
        .unwrap();
    complete_in_memory_handshake(&mut first_client, &mut first_server);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        first_resolver_lifetime.upgrade().is_none(),
        "full-handshake resolver must drop after certificate generation"
    );

    let mut resumed_client = ClientConnection::new(
        tls13_client_config,
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
    )
    .unwrap();
    let mut resumed_server = ServerConnection::new(tls13_server_config).unwrap();
    let resumed_resolver = Arc::new(CountingServerHelloCertificateResolver(Arc::clone(&calls)));
    let resumed_resolver_lifetime = Arc::downgrade(&resumed_resolver);
    resumed_server
        .set_server_hello_certificate_resolver(resumed_resolver)
        .unwrap();
    complete_in_memory_handshake(&mut resumed_client, &mut resumed_server);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "TLS 1.3 resumption must not resolve a new certificate"
    );
    assert!(
        resumed_resolver_lifetime.upgrade().is_none(),
        "resumed handshake must discard unused proof material"
    );

    let tls12_calls = Arc::new(AtomicUsize::new(0));
    let mut tls12_client = ClientConnection::new(
        client_config(&[&rustls::version::TLS12]),
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
    )
    .unwrap();
    let mut tls12_server =
        ServerConnection::new(server_config(&[&rustls::version::TLS12])).unwrap();
    let tls12_resolver = Arc::new(CountingServerHelloCertificateResolver(Arc::clone(
        &tls12_calls,
    )));
    let tls12_resolver_lifetime = Arc::downgrade(&tls12_resolver);
    tls12_server
        .set_server_hello_certificate_resolver(tls12_resolver)
        .unwrap();
    complete_in_memory_handshake(&mut tls12_client, &mut tls12_server);
    assert_eq!(tls12_calls.load(Ordering::SeqCst), 0);
    assert!(
        tls12_resolver_lifetime.upgrade().is_none(),
        "TLS 1.2 must discard unused TLS 1.3 proof material"
    );
}

// Keep independent proof fixtures from competing with the four-client load
// case. Its clients still connect concurrently to the same real listener.
static PROOF_CASES: std::sync::RwLock<()> = std::sync::RwLock::new(());

// These cases assert proof validation and application data under concurrent load.
// Bound each side of the exchange without changing the production deadline tests.
const PROOF_POLL: Duration = Duration::from_millis(20);

fn proof_exchange_deadlines() -> RealityClientDeadlinePolicy {
    RealityClientDeadlinePolicy::new(PROOF_BOUND, PROOF_BOUND, PROOF_BOUND, PROOF_POLL)
        .expect("bounded proof exchange")
}

fn proof_server(plan: &RealityServerPlan, target: SocketAddr) -> RealityServer {
    let deadlines = FlightDeadlinePolicy::new(
        PROOF_BOUND,
        PROOF_BOUND,
        PROOF_BOUND,
        PROOF_BOUND,
        PROOF_BOUND,
        PROOF_BOUND,
        PROOF_POLL,
    )
    .expect("bounded server proof exchange");
    RealityServer::prepare_inputs(
        plan,
        weneed_reality_server_runtime::RealityServerAlpnProfile::None,
    )
    .expect("prepare proof server")
    .with_test_deadlines(deadlines)
    .with_resolved_target(target)
    .expect("resolve loopback observation target")
    .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
    .expect("bind proof server")
}

fn proof_client(
    connector: &RealityClientConnector,
    address: SocketAddr,
) -> weneed_runtime::RealityClientStream {
    let EstablishedRealityClient::RealityAuthenticated(client) = connector
        .connect(address, CancellationToken::new())
        .expect("authenticate proof client")
    else {
        panic!("authenticated proof exchange unexpectedly fell back");
    };
    proof_fixture::bound_io(client.tcp_stream());
    client
}

#[test]
fn mldsa65_server_proof_authenticates_and_remains_optional_for_legacy_clients() {
    let _case = PROOF_CASES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (target_listener, target_address) = listener();
    let target = Observations::large(target_listener, 2);
    let mut server = proof_server(&mldsa65_server_plan(target_address), target_address);
    let address = server.local_addr().expect("proof server address");
    let key = server.public_key();
    let verifier = server
        .mldsa65_verify_key()
        .expect("configured seed must expose its public verifier")
        .to_vec();
    proof_fixture::with_server(
        move |stop| {
            for expected in *b"ml" {
                let pending = server.accept(stop.clone()).expect("accept proof client");
                let AcceptedConnection::Authenticated(mut session) =
                    pending.handshake().expect("authenticate proof session")
                else {
                    panic!("valid Reality client unexpectedly fell back");
                };
                let mut request = [0u8; 1];
                session
                    .read_exact(&mut request)
                    .expect("read client marker");
                assert_eq!(request[0], expected);
                session.write_all(&request).expect("echo client marker");
                session.flush().expect("flush client marker");
            }
        },
        |_| {
            let proof_required = connector_with_mldsa65(key, &verifier, proof_exchange_deadlines());
            let legacy = connector(key, proof_exchange_deadlines());
            for (connection, marker) in [(&proof_required, b'm'), (&legacy, b'l')] {
                let mut client = proof_client(connection, address);
                client.write_all(&[marker]).expect("send proof marker");
                client.flush().expect("flush proof marker");
                let mut response = [0u8; 1];
                client
                    .read_exact(&mut response)
                    .expect("receive proof echo");
                assert_eq!(response, [marker]);
            }
        },
    );
    target.finish();
}

fn assert_mldsa65_client_rejects(
    target_address: SocketAddr,
    plan: &RealityServerPlan,
    verify_key: &[u8],
) {
    let mut server = proof_server(plan, target_address);
    let address = server.local_addr().expect("proof server address");
    let client =
        connector_with_mldsa65(server.public_key(), verify_key, proof_exchange_deadlines());
    let rejected = proof_fixture::with_server(
        move |stop| {
            server
                .accept(stop)
                .expect("accept proof client")
                .handshake()
                .is_err()
        },
        |_| {
            let error = client
                .connect(address, CancellationToken::new())
                .expect_err("invalid or missing proof must fail verification");
            assert!(
                matches!(
                    error,
                    RealityClientRuntimeError::Tls(rustls::Error::InvalidCertificate(_))
                ),
                "expected certificate rejection for an invalid or missing proof: {error:?}"
            );
        },
    );
    assert!(rejected, "server accepted a rejected handshake");
}

#[test]
fn mldsa65_client_rejects_wrong_and_missing_server_proofs() {
    let _case = PROOF_CASES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let wrong_verify_key = RealityCertificateTemplate::generate_with_mldsa65_seed(&[0x42; 32])
        .expect("alternate certificate")
        .mldsa65_verify_key()
        .expect("alternate verifier")
        .to_vec();
    let (wrong_listener, wrong_address) = listener();
    let wrong_target = Observations::large(wrong_listener, 1);
    assert_mldsa65_client_rejects(
        wrong_address,
        &mldsa65_server_plan(wrong_address),
        &wrong_verify_key,
    );
    wrong_target.finish();

    let expected_verify_key = RealityCertificateTemplate::generate_with_mldsa65_seed(&MLDSA65_SEED)
        .expect("expected certificate")
        .mldsa65_verify_key()
        .expect("expected verifier")
        .to_vec();
    let (missing_listener, missing_address) = listener();
    let missing_target = Observations::ordinary(missing_listener);
    assert_mldsa65_client_rejects(
        missing_address,
        &server_plan(missing_address),
        &expected_verify_key,
    );
    missing_target.finish();
}

#[test]
fn mldsa65_server_proofs_isolate_concurrent_connection_transcripts() {
    const CLIENTS: usize = 4;
    let _case = PROOF_CASES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (target_listener, target_address) = listener();
    let target = Observations::large(target_listener, CLIENTS);
    let server = proof_server(&mldsa65_server_plan(target_address), target_address);
    let address = server.local_addr().expect("proof server address");
    let key = server.public_key();
    let verifier = server
        .mldsa65_verify_key()
        .expect("configured verifier")
        .to_vec();
    let (finished, completions) = mpsc::sync_channel(CLIENTS);
    let report = proof_fixture::with_server(
        move |stop| {
            server
                .serve(
                    RealityServerExecutionLimits::new(8, CLIENTS, PROOF_POLL)
                        .expect("server limits"),
                    &stop,
                    move |_peer, mut session, _connection_cancellation| {
                        let mut identity = [0u8; 1];
                        session.read_exact(&mut identity)?;
                        session.write_all(&identity)?;
                        session.flush()?;
                        send_handler_completion(&finished, ())
                    },
                )
                .expect("serve proof clients")
        },
        |stop| {
            // Hold every authenticated socket until all clients have connected.
            // No handler can finish its echo while another client is still dialing.
            let mut clients = thread::scope(|scope| {
                let workers = (0..CLIENTS)
                    .map(|id| {
                        let verifier = &verifier;
                        scope.spawn(move || {
                            let client =
                                connector_with_mldsa65(key, verifier, proof_exchange_deadlines());
                            (
                                u8::try_from(id).expect("client marker"),
                                proof_client(&client, address),
                            )
                        })
                    })
                    .collect::<Vec<_>>();
                workers
                    .into_iter()
                    .map(|worker| worker.join().expect("proof client"))
                    .collect::<Vec<_>>()
            });
            for (id, client) in &mut clients {
                client.write_all(&[*id]).expect("send identity");
                client.flush().expect("flush identity");
            }
            for (id, mut client) in clients {
                let mut echoed = [0u8; 1];
                client.read_exact(&mut echoed).expect("receive identity");
                assert_eq!(echoed, [id]);
                await_handler_completion(&completions, stop, "concurrent proof handler");
            }
            stop.cancel();
        },
    );
    assert_eq!(report.peak_active_connections(), CLIENTS);
    assert_eq!(report.authenticated_completed(), CLIENTS);
    assert_eq!(report.authenticated_failed(), 0);
    assert_eq!(report.worker_panics(), 0);
    target.finish();
}

#[test]
fn bounded_server_service_dispatches_authenticated_application_io() {
    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let reality_server = RealityServer::bind(
        &server_plan(target_address),
        target_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (handler_finished, handler_finished_receiver) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, mut session, _connection_cancellation| -> io::Result<()> {
                    let mut request = [0u8; 4];
                    session.read_exact(&mut request)?;
                    assert_eq!(&request, b"ping");
                    session.write_all(b"pong")?;
                    session.flush()?;
                    send_handler_completion(&handler_finished, ())
                },
            )
            .unwrap()
    });

    let EstablishedRealityClient::RealityAuthenticated(mut client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    thread::sleep(Duration::from_millis(80));
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(client);

    await_handler_completion(
        &handler_finished_receiver,
        &cancellation,
        "bounded authenticated application handler",
    );
    cancellation.cancel();
    let report = server.join().unwrap();
    assert_single_authenticated_completion(&report);
    target.join().unwrap();
}

#[test]
fn bounded_reality_service_carries_plain_vless_application_io() {
    let core = plain_vless_core(
        r#"[{"tag":"direct","protocol":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let inbound = PlainVlessInboundRuntime::from_plan(core.inbounds()[0].vless().unwrap()).unwrap();
    let outbound = plain_vless_outbound();

    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let reality_server = RealityServer::bind(
        &server_plan(target_address),
        target_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (handler_finished, handler_finished_receiver) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let accepted = inbound.accept(session).map_err(io::Error::other)?;
                    assert_eq!(
                        accepted.request().destination(),
                        Some(&Destination {
                            port: 8443,
                            address: Address::Domain("origin.example".to_owned()),
                        })
                    );
                    assert_eq!(
                        accepted.authenticated().account().name(),
                        Some("private@example.com")
                    );
                    let mut established = accepted.send_response().map_err(io::Error::other)?;
                    let mut request = [0u8; 4];
                    established.read_exact(&mut request)?;
                    assert_eq!(&request, b"ping");
                    established.write_all(b"pong")?;
                    established.flush()?;
                    send_handler_completion(&handler_finished, ())
                },
            )
            .unwrap()
    });

    let EstablishedRealityClient::RealityAuthenticated(client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    let destination = Destination {
        port: 8443,
        address: Address::Domain("origin.example".to_owned()),
    };
    let mut established = outbound
        .send_request(client, destination.clone())
        .unwrap()
        .read_response()
        .unwrap();
    assert_eq!(established.request().destination(), Some(&destination));
    established.write_all(b"ping").unwrap();
    established.flush().unwrap();
    let mut response = [0u8; 4];
    established.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(established);

    await_handler_completion(
        &handler_finished_receiver,
        &cancellation,
        "bounded plain VLESS handler",
    );
    cancellation.cancel();
    let report = server.join().unwrap();
    assert_single_authenticated_completion(&report);
    target.join().unwrap();
}

#[test]
fn plain_vless_service_routes_dials_once_and_preserves_half_closes() {
    let core = plain_vless_core(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"rules":[{"when":{"domain":["origin.example"]},"action":{"type":"route","outbound":"direct"}},{"action":{"type":"reject"}}],"final":"direct"}"#,
    );
    let outbound = plain_vless_outbound();

    let (application_listener, application_address) = listener();
    let application = spawn_half_close_application_target(application_listener);
    let dial_calls = Arc::new(AtomicUsize::new(0));
    let dial_targets = Arc::new(Mutex::new(Vec::new()));
    let service = PlainVlessTcpService::from_plans(
        &core.inbounds()[0],
        core.outbounds(),
        core.routing(),
        NeverRoutingResolver,
        RecordingTcpDialer {
            endpoint: application_address,
            calls: Arc::clone(&dial_calls),
            targets: Arc::clone(&dial_targets),
        },
        FirstAddress,
    )
    .unwrap();

    let (observation_listener, observation_address) = listener();
    let observation = spawn_observation_target(observation_listener);
    let reality_server = RealityServer::bind(
        &server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (handler_finished, handler_finished_receiver) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let termination = service.handle(session).map_err(io::Error::other)?;
                    send_handler_completion(&handler_finished, termination)
                },
            )
            .unwrap()
    });

    let EstablishedRealityClient::RealityAuthenticated(client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    let destination = Destination {
        port: application_address.port(),
        address: Address::Domain("origin.example".to_owned()),
    };
    let established = outbound
        .send_request(client, destination)
        .unwrap()
        .read_response()
        .unwrap();
    let mut stream = established.into_inner();
    stream.write_all(b"client-to-target").unwrap();
    stream.flush().unwrap();
    stream.close_write().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"target-to-client");
    drop(stream);

    await_end_of_stream(
        &handler_finished_receiver,
        &cancellation,
        "plain VLESS half-close handler",
    );
    cancellation.cancel();
    let report = server.join().unwrap();
    assert_single_authenticated_completion(&report);
    application.join().unwrap();
    observation.join().unwrap();

    assert_single_domain_dial(
        &dial_calls,
        &dial_targets,
        "origin.example",
        application_address.port(),
    );
}

#[test]
#[allow(clippy::too_many_lines, reason = "end-to-end encrypted VLESS over Reality half-close test verifies bidirectional shutdown phases sequentially")] // One full-stack fixture keeps both half-close directions auditable.
fn encrypted_vless_service_over_reality_preserves_bidirectional_half_closes() {
    let encryption_secret_bytes = [0x41_u8; X25519_KEY_LEN];
    let encryption_public_bytes = x25519_public_key(&encryption_secret_bytes).unwrap();
    let encryption_secret = base64url_no_pad(&encryption_secret_bytes);
    let encryption_public = base64url_no_pad(&encryption_public_bytes);
    let core = encrypted_vless_core(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"rules":[{"when":{"domain":["origin.example"]},"action":{"type":"route","outbound":"direct"}},{"action":{"type":"reject"}}],"final":"direct"}"#,
        &encryption_secret,
    );
    let outbound = encrypted_vless_outbound(&encryption_public);

    let (application_listener, application_address) = listener();
    let application = thread::spawn(move || {
        let (mut socket, _) = application_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut request = Vec::new();
        socket.read_to_end(&mut request).unwrap();
        assert!(
            request.as_slice() == b"client-to-target",
            "encrypted Reality target received an unexpected payload"
        );
        socket.write_all(b"target-to-client").unwrap();
        socket.flush().unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    let dial_calls = Arc::new(AtomicUsize::new(0));
    let dial_targets = Arc::new(Mutex::new(Vec::new()));
    let service = PlainVlessTcpService::from_plans(
        &core.inbounds()[0],
        core.outbounds(),
        core.routing(),
        NeverRoutingResolver,
        RecordingTcpDialer {
            endpoint: application_address,
            calls: Arc::clone(&dial_calls),
            targets: Arc::clone(&dial_targets),
        },
        FirstAddress,
    )
    .unwrap();

    let (observation_listener, observation_address) = listener();
    let observation = spawn_observation_target(observation_listener);
    let reality_server = RealityServer::bind(
        &server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (handler_finished, handler_finished_receiver) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let termination = service.handle(session).map_err(io::Error::other)?;
                    send_handler_completion(&handler_finished, termination)
                },
            )
            .unwrap()
    });

    let EstablishedRealityClient::RealityAuthenticated(client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    set_test_timeouts(client.tcp_stream());
    let destination = Destination {
        port: application_address.port(),
        address: Address::Domain("origin.example".to_owned()),
    };
    let established = outbound
        .send_request(client, destination)
        .unwrap()
        .read_response()
        .unwrap();
    let mut stream = established.into_inner();
    stream.write_all(b"client-to-target").unwrap();
    stream.flush().unwrap();
    stream.close_write().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert!(
        response.as_slice() == b"target-to-client",
        "encrypted Reality client received an unexpected payload"
    );
    drop(stream);

    await_end_of_stream(
        &handler_finished_receiver,
        &cancellation,
        "encrypted VLESS half-close handler",
    );
    cancellation.cancel();
    let report = server.join().unwrap();
    assert_single_authenticated_completion(&report);
    application.join().unwrap();
    observation.join().unwrap();

    assert_single_domain_dial(
        &dial_calls,
        &dial_targets,
        "origin.example",
        application_address.port(),
    );
}

#[test]
fn vision_vless_service_routes_dials_once_and_preserves_half_closes() {
    let core = vision_vless_core(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"rules":[{"when":{"domain":["origin.example"]},"action":{"type":"route","outbound":"direct"}},{"action":{"type":"reject"}}],"final":"direct"}"#,
    );
    let outbound = vision_vless_outbound();

    let (application_listener, application_address) = listener();
    let application = spawn_half_close_application_target(application_listener);
    let dial_calls = Arc::new(AtomicUsize::new(0));
    let dial_targets = Arc::new(Mutex::new(Vec::new()));
    let service = PlainVlessTcpService::from_plans(
        &core.inbounds()[0],
        core.outbounds(),
        core.routing(),
        NeverRoutingResolver,
        RecordingTcpDialer {
            endpoint: application_address,
            calls: Arc::clone(&dial_calls),
            targets: Arc::clone(&dial_targets),
        },
        FirstAddress,
    )
    .unwrap();

    let (observation_listener, observation_address) = listener();
    let observation = spawn_observation_target(observation_listener);
    let reality_server = RealityServer::bind(
        &server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (handler_finished, handler_finished_receiver) = mpsc::sync_channel(1);
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let termination = service.handle(session).map_err(io::Error::other)?;
                    send_handler_completion(&handler_finished, termination)
                },
            )
            .unwrap()
    });

    let EstablishedRealityClient::RealityAuthenticated(client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    let destination = Destination {
        port: application_address.port(),
        address: Address::Domain("origin.example".to_owned()),
    };
    let established = outbound
        .send_request(client, destination)
        .unwrap()
        .read_response()
        .unwrap();
    let VlessBodyMode::Vision { user_id } = established.body_mode() else {
        panic!("Vision outbound unexpectedly selected plain body mode");
    };
    let mut stream = VisionStream::client(established.into_inner(), user_id);
    stream.write_all(b"client-to-target").unwrap();
    stream.close_write().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"target-to-client");
    drop(stream);

    await_end_of_stream(
        &handler_finished_receiver,
        &cancellation,
        "Vision VLESS half-close handler",
    );
    cancellation.cancel();
    let report = server.join().unwrap();
    assert_single_authenticated_completion(&report);
    application.join().unwrap();
    observation.join().unwrap();

    assert_single_domain_dial(
        &dial_calls,
        &dial_targets,
        "origin.example",
        application_address.port(),
    );
}

#[test]
fn vless_flow_mismatch_never_dials_or_sends_success() {
    let vision_core = vision_vless_core(r#"[{"protocol":"direct","tag":"direct"}]"#, r#"{"final":"direct"}"#);
    let vision_calls = Arc::new(AtomicUsize::new(0));
    let vision_service = PlainVlessTcpService::from_plans(
        &vision_core.inbounds()[0],
        vision_core.outbounds(),
        vision_core.routing(),
        NeverRoutingResolver,
        FailingTcpDialer {
            calls: Arc::clone(&vision_calls),
        },
        FirstAddress,
    )
    .unwrap();
    assert_vless_service_sends_no_response(vision_service, &plain_vless_outbound(), None);
    assert_eq!(vision_calls.load(Ordering::SeqCst), 0);

    let plain_core = plain_vless_core(r#"[{"protocol":"direct","tag":"direct"}]"#, r#"{"final":"direct"}"#);
    let plain_calls = Arc::new(AtomicUsize::new(0));
    let plain_service = PlainVlessTcpService::from_plans(
        &plain_core.inbounds()[0],
        plain_core.outbounds(),
        plain_core.routing(),
        NeverRoutingResolver,
        FailingTcpDialer {
            calls: Arc::clone(&plain_calls),
        },
        FirstAddress,
    )
    .unwrap();
    assert_vless_service_sends_no_response(plain_service, &vision_vless_outbound(), None);
    assert_eq!(plain_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn failed_freedom_dial_is_attempted_once_without_vless_response() {
    let core = plain_vless_core(r#"[{"protocol":"direct","tag":"direct"}]"#, r#"{"final":"direct"}"#);
    let calls = Arc::new(AtomicUsize::new(0));
    let service = PlainVlessTcpService::from_plans(
        &core.inbounds()[0],
        core.outbounds(),
        core.routing(),
        NeverRoutingResolver,
        FailingTcpDialer {
            calls: Arc::clone(&calls),
        },
        FirstAddress,
    )
    .unwrap();

    assert_vless_service_sends_no_response(service, &plain_vless_outbound(), None);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn blackhole_performs_no_dns_or_dial_and_sends_no_vless_response() {
    let core = plain_vless_core(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"rules":[{"when":{"domain":["origin.example"]},"action":{"type":"reject"}}],"final":"direct"}"#,
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let service = PlainVlessTcpService::from_plans(
        &core.inbounds()[0],
        core.outbounds(),
        core.routing(),
        NeverRoutingResolver,
        FailingTcpDialer {
            calls: Arc::clone(&calls),
        },
        FirstAddress,
    )
    .unwrap();

    assert_vless_service_sends_no_response(
        service,
        &plain_vless_outbound(),
        Some(PlainVlessTcpServiceTermination::Blocked),
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn bounded_server_service_relays_ordinary_tls_fallback() {
    let (target_listener, target_address) = listener();
    let target = spawn_fallback_echo_target(target_listener);
    let reality_server = RealityServer::bind(
        &server_plan(target_address),
        target_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                |_peer, _session, _connection_cancellation| -> io::Result<()> {
                    panic!("ordinary TLS unexpectedly authenticated as Reality")
                },
            )
            .unwrap()
    });

    let socket = TcpStream::connect(server_address).unwrap();
    set_test_timeouts(&socket);
    let mut client = StreamOwned::new(ordinary_connection(), socket);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(client);
    target.join().unwrap();

    cancellation.cancel();
    let report = server.join().unwrap();
    assert_eq!(report.accepted_connections(), 1);
    assert_eq!(report.fallback_started(), 1);
    assert_eq!(report.fallback_failed(), 0);
    assert_eq!(report.fallback_completed() + report.fallback_cancelled(), 1);
    assert_eq!(report.worker_panics(), 0);
}

#[test]
fn authenticated_cancellation_poll_interrupts_a_blocked_tls_read() {
    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let mut reality_server = RealityServer::bind(
        &server_plan(target_address),
        target_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (started_sender, started_receiver) = mpsc::channel();
    let (read_sender, read_receiver) = mpsc::channel();
    let server = thread::spawn(move || {
        let pending = reality_server.accept(CancellationToken::new()).unwrap();
        let AcceptedConnection::Authenticated(session) = pending.handshake().unwrap() else {
            panic!("valid Reality client unexpectedly fell back");
        };
        let mut session = (*session)
            .with_cancellation_poll(server_cancellation, Duration::from_millis(20))
            .unwrap();
        started_sender.send(()).unwrap();
        let mut byte = [0u8; 1];
        read_sender.send(session.read(&mut byte)).unwrap();
    });

    let EstablishedRealityClient::RealityAuthenticated(client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    started_receiver
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    cancellation.cancel();
    let error = read_receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("cancellation poll did not interrupt authenticated TLS application I/O")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    server.join().unwrap();
    drop(client);
    target.join().unwrap();
}

#[test]
fn server_cancellation_interrupts_a_blocked_authenticated_handler() {
    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let reality_server = RealityServer::bind(
        &server_plan(target_address),
        target_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let cancellation = CancellationToken::new();
    let server_cancellation = cancellation.clone();
    let (started_sender, started_receiver) = mpsc::channel();
    let (handler_finished_sender, handler_finished_receiver) = mpsc::channel();
    let (server_finished_sender, server_finished_receiver) = mpsc::channel();
    let server = thread::spawn(move || {
        let report = reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, mut session, connection_cancellation| -> io::Result<()> {
                    started_sender.send(()).unwrap();
                    let mut byte = [0u8; 1];
                    let error = session.read(&mut byte).unwrap_err();
                    handler_finished_sender.send(()).unwrap();
                    assert!(connection_cancellation.is_cancelled());
                    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
                    Err(error)
                },
            )
            .unwrap();
        server_finished_sender.send(report).unwrap();
    });

    let EstablishedRealityClient::RealityAuthenticated(client) =
        connector(public_key, test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    started_receiver
        .recv_timeout(Duration::from_secs(2))
        .unwrap();
    let cancelled_at = Instant::now();
    cancellation.cancel();
    handler_finished_receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("server cancellation did not interrupt authenticated application I/O");
    let report = server_finished_receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("Reality server did not finish after its authenticated handler returned");
    server.join().unwrap();
    assert!(cancelled_at.elapsed() < Duration::from_secs(1));
    assert_eq!(report.authenticated_started(), 1);
    assert_eq!(report.authenticated_cancelled(), 1);
    assert_eq!(report.worker_panics(), 0);
    assert_eq!(report.first_authenticated_failure(), None);
    drop(client);
    target.join().unwrap();
}

#[test]
fn authenticated_connection_hands_off_without_temporary_deadlines() {
    for configured in [None, Some(false), Some(true)] {
        verify_authenticated_connection_handoff(configured);
    }
}

fn verify_authenticated_connection_handoff(configured: Option<bool>) {
    use weneed_platform_net::platform_network::OutboundDialConfig;

    let (target_listener, target_address) = listener();
    let target = spawn_observation_target(target_listener);
    let (runtime, public_key) = reality_runtime(target_address);
    let (server_listener, server_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = server_listener.accept().expect("accept client");
        set_test_timeouts(&socket);
        let AcceptedConnection::Authenticated(mut session) =
            runtime.accept(socket, CancellationToken::new()).expect("authenticate test client")
        else {
            panic!("valid Reality client unexpectedly fell back");
        };
        let mut request = [0u8; 4];
        session.read_exact(&mut request).expect("read ping");
        assert_eq!(&request, b"ping");
        session.write_all(b"pong").expect("write pong");
        session.flush().expect("flush pong");
    });

    let platform = weneed_runtime::PlatformNetwork::default().with_outbound_dial(
        OutboundDialConfig {
            tcp_no_delay: configured,
            ..OutboundDialConfig::default()
        },
    );
    let EstablishedRealityClient::RealityAuthenticated(mut client) =
        connector_with_platform(public_key, test_deadlines(), platform)
            .connect(server_address, CancellationToken::new())
            .expect("connect through the configured platform")
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    assert_eq!(client.tcp_stream().read_timeout().expect("query read deadline"), None);
    assert_eq!(client.tcp_stream().write_timeout().expect("query write deadline"), None);
    assert_eq!(
        client.tcp_stream().nodelay().expect("query outbound TCP_NODELAY"),
        configured.unwrap_or(true)
    );
    client.write_all(b"ping").expect("send test payload");
    client.flush().expect("flush test payload");
    let mut response = [0u8; 4];
    client.read_exact(&mut response).expect("read authenticated response");
    assert_eq!(&response, b"pong");
    drop(client);

    server.join().expect("join server");
    target.join().expect("join observation target");
}

#[test]
fn ordinary_tls_is_returned_as_an_explicit_webpki_fallback() {
    let (server_listener, server_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = server_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let connection = ServerConnection::new(server_config(&[&rustls::version::TLS13])).unwrap();
        let mut stream = StreamOwned::new(connection, socket);
        let mut request = [0u8; 4];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();
    });

    let EstablishedRealityClient::WebPkiFallback(mut client) =
        connector(server_public_key(), test_deadlines())
            .connect(server_address, CancellationToken::new())
            .unwrap()
    else {
        panic!("ordinary certificate unexpectedly authenticated as Reality");
    };
    assert_eq!(client.negotiated_alpn(), Some(&b"h2"[..]));
    assert_eq!(client.tcp_stream().read_timeout().unwrap(), None);
    assert_eq!(client.tcp_stream().write_timeout().unwrap(), None);
    client.write_all(b"ping").unwrap();
    client.flush().unwrap();
    let mut response = [0u8; 4];
    client.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"pong");
    drop(client);
    server.join().unwrap();
}

#[test]
fn completed_tls12_fallback_is_rejected_before_handoff() {
    let (server_listener, server_address) = listener();
    let server = thread::spawn(move || {
        let (socket, _) = server_listener.accept().unwrap();
        set_test_timeouts(&socket);
        let mut connection =
            ServerConnection::new(server_config(&[&rustls::version::TLS12])).unwrap();
        let mut socket = socket;
        while connection.is_handshaking() {
            if connection.complete_io(&mut socket).is_err() {
                return;
            }
        }
    });

    let error = connector(server_public_key(), test_deadlines())
        .connect(server_address, CancellationToken::new())
        .unwrap_err();
    assert!(matches!(
        error,
        RealityClientRuntimeError::UnsupportedProtocolVersion {
            negotiated: Some(ProtocolVersion::TLSv1_2)
        }
    ));
    server.join().unwrap();
}

#[test]
fn silent_peer_expires_the_handshake_phase() {
    let (server_listener, server_address) = listener();
    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (socket, _) = server_listener.accept().unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(3));
        drop(socket);
    });
    let deadlines = RealityClientDeadlinePolicy::new(
        Duration::from_secs(2),
        Duration::from_secs(1),
        Duration::from_millis(120),
        Duration::from_millis(10),
    )
    .unwrap();

    let started = Instant::now();
    let error = connector(server_public_key(), deadlines)
        .connect(server_address, CancellationToken::new())
        .unwrap_err();
    let elapsed = started.elapsed();
    let _ = release_tx.send(());
    server.join().unwrap();
    assert!(matches!(
        error,
        RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Expired {
            phase: RealityClientPhase::TlsHandshake
        })
    ));
    assert!(elapsed < Duration::from_secs(1), "elapsed: {elapsed:?}");
}

#[test]
fn cancellation_interrupts_a_silent_handshake() {
    let (server_listener, server_address) = listener();
    let (accepted_tx, accepted_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (socket, _) = server_listener.accept().unwrap();
        accepted_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(3));
        drop(socket);
    });
    let cancellation = CancellationToken::new();
    let canceller = cancellation.clone();
    let cancel_thread = thread::spawn(move || {
        accepted_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(25));
        canceller.cancel();
    });

    let error = connector(server_public_key(), test_deadlines())
        .connect(server_address, cancellation)
        .unwrap_err();
    let _ = release_tx.send(());
    cancel_thread.join().unwrap();
    server.join().unwrap();
    assert!(matches!(
        error,
        RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Cancelled {
            phase: RealityClientPhase::TlsHandshake
        })
    ));
}
