// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::{self, Cursor, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc as sync_mpsc};
use std::thread;
use std::time::Duration;
#[cfg(feature = "transport-xhttp")]
use std::time::Instant;

use bytes::Bytes;
use h2::RecvStream;
use http::{Method, Request, Response, StatusCode};
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{RootCertStore, ServerConfig, ServerConnection};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use weneed_config_adapter::{
    OutboundProtocolPlan, RealityPlan, RealityServerPlan, StreamSecurityPlan,
    parse_native_config_json,
};
use weneed_routing_core::{
    DialError, Dialer, DomainName, FirstAddress, ResolveError, ResolveQuery,
    Resolver,
};
#[cfg(feature = "transport-xhttp")]
use weneed_routing_core::{Host, Network};
use weneed_transport_core::RealityClientConnectionFactory;
#[cfg(feature = "transport-xhttp")]
use weneed_vless_encryption::{X25519_KEY_LEN, x25519_public_key};
use weneed_vless_wire::{Address, Destination};

use super::*;
use weneed_stream_transport::reality_async::EstablishedRealityAsyncStream;
use crate::reality_h2_peer::{
    RealityXhttpH2Endpoint, RealityXhttpH2EndpointPolicy, RealityXhttpH2EndpointReport,
};
use crate::{
    CancellationToken, EstablishedRealityClient, H1BodyFraming,
    H1CodecLimits, H1HeadDecode, H1ServerPolicy, H1ServerTimeouts,
    RealityClientConnector,
    RealityClientDeadlinePolicy, RealityClientStream, RealityServer,
    RealityServerExecutionLimits, RealityServerRunReport,
    VlessOutboundRuntime,
    XhttpH1PacketApplicationRouter, XhttpH2ConnectionReport, XhttpSessionRegistry,
    decode_h1_response_head,
};

#[cfg(feature = "transport-xhttp")]
use crate::{
    AllowAllSocketPolicy, PlatformNetwork, PlatformNetworkCoverage, PlatformNetworkPurpose,
    RealityServerAlpnProfile,
};

#[cfg(feature = "transport-xhttp")]
mod native_client;

const VLESS_UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const SESSION_ID: &str = "application";
const CLIENT_PAYLOAD: &[u8] = b"client-to-target";
const TARGET_PAYLOAD: &[u8] = b"target-to-client";
const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_LEAF_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const REALITY_SERVER_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const REALITY_SERVER_PRIVATE_KEY_BASE64URL: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const REALITY_SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
#[cfg(feature = "transport-xhttp")]
const MLDSA65_SEED_BYTES: [u8; 32] = [0x4d; 32];

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("AsIs routing must not resolve the test domain")
    }
}

struct RecordingDialer {
    endpoint: SocketAddr,
    calls: Arc<AtomicUsize>,
}

impl Dialer for RecordingDialer {
    type Connection = TcpStream;

    fn dial(
        &self,
        _target: &weneed_routing_core::Destination,
    ) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        TcpStream::connect(self.endpoint).map_err(|error| DialError::new(error.to_string()))
    }
}

struct FailingDialer {
    calls: Arc<AtomicUsize>,
}

impl Dialer for FailingDialer {
    type Connection = TcpStream;

    fn dial(
        &self,
        _target: &weneed_routing_core::Destination,
    ) -> Result<Self::Connection, DialError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(DialError::new("injected target dial failure"))
    }
}

fn reality_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn reality_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ORDINARY_ROOT))
        .expect("fixture root must parse");
    roots
}

fn reality_fallback_verifier() -> Arc<dyn ServerCertVerifier> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(reality_roots()), reality_provider())
        .build()
        .expect("fixture verifier must build")
}

fn reality_target_server_config() -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(reality_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("fixture TLS 1.3 config must build")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .expect("fixture certificate must build");
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

#[cfg(feature = "transport-xhttp")]
fn ordinary_h1_server_config(alpn_protocols: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(reality_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("fixture TLS 1.3 config must build")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_LEAF_KEY.to_vec())),
        )
        .expect("fixture certificate must build");
    config.alpn_protocols = alpn_protocols;
    Arc::new(config)
}

fn spawn_reality_observation_target(listener: TcpListener) -> thread::JoinHandle<()> {
    spawn_reality_observation_targets(listener, 1)
}

#[cfg(feature = "transport-xhttp")]
fn spawn_reality_observation_target_until_stopped()
-> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let worker = thread::spawn(move || {
        let mut accepted = 0_usize;
        loop {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut server = ServerConnection::new(reality_target_server_config()).unwrap();
                    while !server.wants_write() {
                        assert_ne!(server.read_tls(&mut socket).unwrap(), 0);
                        server.process_new_packets().unwrap();
                    }
                    while server.wants_write() {
                        assert_ne!(server.write_tls(&mut socket).unwrap(), 0);
                    }
                    socket.flush().unwrap();
                    let mut end = [0_u8; 1];
                    match socket.read(&mut end) {
                        Ok(0) => {}
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                            ) => {}
                        other => panic!("unexpected Reality observation close: {other:?}"),
                    }
                    accepted = accepted.saturating_add(1);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if worker_stop.load(Ordering::SeqCst) {
                        return accepted;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                Err(error) => panic!("Reality observation accept failed: {error}"),
            }
        }
    });
    (address, stop, worker)
}

fn spawn_reality_observation_targets(
    listener: TcpListener,
    connection_count: usize,
) -> thread::JoinHandle<()> {
    spawn_reality_observation_targets_with_capacity(listener, connection_count, false)
}

#[cfg(feature = "transport-xhttp")]
fn spawn_mldsa65_reality_observation_target(listener: TcpListener) -> thread::JoinHandle<()> {
    spawn_reality_observation_targets_with_capacity(listener, 1, true)
}

fn spawn_reality_observation_targets_with_capacity(
    listener: TcpListener,
    connection_count: usize,
    mldsa65_capacity: bool,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        for _ in 0..connection_count {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let config = if mldsa65_capacity {
                mldsa65_reality_target_server_config()
            } else {
                reality_target_server_config()
            };
            let mut server = ServerConnection::new(config).unwrap();
            assert_ne!(server.read_tls(&mut socket).unwrap(), 0);
            server.process_new_packets().unwrap();
            while server.wants_write() {
                assert_ne!(server.write_tls(&mut socket).unwrap(), 0);
            }
            socket.flush().unwrap();
            let mut end = [0_u8; 1];
            match socket.read(&mut end) {
                Ok(0) => {}
                Err(error)
                    if mldsa65_capacity && error.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("unexpected Reality observation close: {other:?}"),
            }
        }
    })
}

fn mldsa65_reality_target_server_config() -> Arc<ServerConfig> {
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
                &[1, 3, 6, 1, 4, 1, 55_555, 4],
                padding,
            ));
        let certificate = parameters.self_signed(&key_pair).unwrap();
        let mut config = ServerConfig::builder_with_provider(reality_provider())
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

struct OwnedOutbound(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedOutbound {
    type Target = weneed_config_adapter::OutboundHandlerPlan;

    fn deref(&self) -> &Self::Target {
        &self.0.outbounds()[0]
    }
}

struct OwnedRealityServer(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for OwnedRealityServer {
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

fn native_xhttp_inbound(settings: &serde_json::Value) -> weneed_config_adapter::XhttpPlan {
    let config = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "xhttp-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 443},
                "settings": {"users": [{"uuid": VLESS_UUID}]},
                "transport": {"type": "xhttp", "settings": settings}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    config.inbounds()[0]
        .stream()
        .unwrap()
        .xhttp()
        .unwrap()
        .clone()
}

fn reality_server_plan(target: SocketAddr) -> OwnedRealityServer {
    OwnedRealityServer(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "reality-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 443},
                    "settings": {"users": [{"uuid": VLESS_UUID}]},
                    "transport": {"type": "tcp"},
                    "security": {
                        "type": "reality",
                        "settings": {
                            "dest": target.to_string(),
                            "serverNames": ["www.microsoft.com"],
                            "privateKey": REALITY_SERVER_PRIVATE_KEY_BASE64URL,
                            "shortIds": ["1020304050607080"]
                        }
                    }
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

#[cfg(feature = "transport-xhttp")]
fn mldsa65_reality_server_plan(target: SocketAddr) -> OwnedRealityServer {
    let seed = base64url_no_pad(&MLDSA65_SEED_BYTES);
    OwnedRealityServer(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "reality-in",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 443},
                    "settings": {"users": [{"uuid": VLESS_UUID}]},
                    "transport": {"type": "tcp"},
                    "security": {
                        "type": "reality",
                        "settings": {
                            "dest": target.to_string(),
                            "serverNames": ["www.microsoft.com"],
                            "privateKey": REALITY_SERVER_PRIVATE_KEY_BASE64URL,
                            "shortIds": ["1020304050607080"],
                            "mldsa65Seed": seed
                        }
                    }
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

fn reality_connector(public_key: [u8; 32]) -> RealityClientConnector {
    let expected_public_key = RealityServerAuthenticator::new(
        &REALITY_SERVER_PRIVATE_KEY,
        RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![REALITY_SHORT_ID]),
    )
    .unwrap()
    .public_key();
    assert_eq!(public_key, expected_public_key);
    let factory = RealityClientConnectionFactory::new(
        [26, 6, 27],
        public_key,
        &REALITY_SHORT_ID,
        reality_provider(),
        reality_fallback_verifier(),
        Some(rustls::client::ClientHelloProfile::Chrome133),
    )
    .unwrap();
    RealityClientConnector::new(
        factory,
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
        RealityClientDeadlinePolicy::new(
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_millis(20),
        )
        .unwrap(),
    )
}

fn spawn_endpoint_from_short_lived_runtime(
    xhttp: &weneed_config_adapter::XhttpPlan,
    vless_service: Arc<VlessTcpService<NeverResolver, RecordingDialer, FirstAddress>>,
    cancellation: CancellationToken,
    completion: sync_mpsc::Sender<XhttpVlessApplicationTermination>,
) -> RealityXhttpH2Endpoint {
    let caller_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let caller_runtime_guard = caller_runtime.enter();
    let endpoint = RealityXhttpH2Endpoint::spawn_observed(
        xhttp,
        vless_service,
        cancellation,
        RealityXhttpH2EndpointPolicy::new(2, 2, Duration::from_millis(1), Duration::from_secs(2))
            .unwrap(),
        completion,
    )
    .unwrap();
    drop(caller_runtime_guard);
    drop(caller_runtime);
    endpoint
}

fn expect_application_end_of_stream(
    completion: &sync_mpsc::Receiver<XhttpVlessApplicationTermination>,
    context: &str,
) {
    let termination = completion
        .recv_timeout(Duration::from_secs(3))
        .expect(context);
    assert_eq!(termination, XhttpVlessApplicationTermination::EndOfStream);
}

fn exchange_plain_vless_over_reality_h2_stream_one(
    client: RealityClientStream,
    packet: Bytes,
) -> Vec<u8> {
    let padding = "X".repeat(100);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            let io = EstablishedRealityAsyncStream::from_established(client).unwrap();
            let (sender, connection) = h2::client::handshake(io).await.unwrap();
            let h2_client = tokio::spawn(connection);

            let request = Request::builder()
                .method(Method::POST)
                .uri(format!("https://example.com/xhttp/?x_padding={padding}"))
                .header(http::header::CONTENT_LENGTH, packet.len())
                .body(())
                .unwrap();
            let mut ready = sender.clone().ready().await.unwrap();
            let (response, upload_stream) = ready.send_request(request, false).unwrap();
            send_h2_body(upload_stream, packet).await;
            let response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);

            let mut body = response.into_body();
            let mut data = Vec::new();
            loop {
                let next = timeout(Duration::from_secs(3), body.data())
                    .await
                    .expect("Legacy stream-one downlink stalled");
                let Some(chunk) = next else {
                    break;
                };
                let chunk = chunk.unwrap();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                data.extend_from_slice(&chunk);
            }

            drop(sender);
            h2_client.abort();
            let _ = h2_client.await;
            data
        })
}

async fn open_stream_up(
    sender: &h2::client::SendRequest<Bytes>,
    mut packet: Bytes,
) -> Response<RecvStream> {
    use bytes::Buf as _;

    let padding = "X".repeat(100);
    let upload = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://example.com/xhttp/{SESSION_ID}?x_padding={padding}"
        ))
        .body(())
        .unwrap();
    let mut ready = sender.clone().ready().await.unwrap();
    let (upload_response, mut upload_stream) = ready.send_request(upload, false).unwrap();
    while packet.has_remaining() {
        upload_stream.reserve_capacity(packet.remaining());
        let capacity = std::future::poll_fn(|context| upload_stream.poll_capacity(context))
            .await
            .expect("H2 stream-up closed")
            .expect("H2 stream-up capacity failed");
        let length = capacity.min(packet.remaining());
        upload_stream
            .send_data(packet.slice(..length), false)
            .expect("H2 stream-up failed");
        packet.advance(length);
    }
    upload_stream
        .send_data(Bytes::new(), true)
        .expect("closing H2 stream-up failed");
    let upload_response = upload_response.await.unwrap();
    assert_eq!(upload_response.status(), StatusCode::OK);
    upload_response
}

async fn drain_stream_up_response(response: Response<RecvStream>) {
    let mut body = response.into_body();
    loop {
        let next = timeout(Duration::from_secs(3), body.data())
            .await
            .expect("Legacy stream-up response stalled");
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
    }
}

fn exchange_stream_up_with_ordinary_stream_down_same_parent(
    client: RealityClientStream,
    packet: Bytes,
    downlink_first: bool,
) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            let io = EstablishedRealityAsyncStream::from_established(client).unwrap();
            let (sender, connection) = h2::client::handshake(io).await.unwrap();
            let h2_client = tokio::spawn(connection);

            let (downlink_response, upload_response) = if downlink_first {
                let downlink = open_ordinary_stream_down(&sender).await;
                let upload = open_stream_up(&sender, packet).await;
                (downlink, upload)
            } else {
                let upload = open_stream_up(&sender, packet).await;
                let downlink = open_ordinary_stream_down(&sender).await;
                (downlink, upload)
            };
            let data = collect_ordinary_downlink(downlink_response).await;
            drain_stream_up_response(upload_response).await;
            drop(sender);
            h2_client.abort();
            let _ = h2_client.await;
            data
        })
}

fn exchange_downlink_first_stream_up_across_parents(
    downlink_client: RealityClientStream,
    upload_client: RealityClientStream,
    packet: Bytes,
) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            let downlink_io =
                EstablishedRealityAsyncStream::from_established(downlink_client).unwrap();
            let (downlink_sender, downlink_connection) =
                h2::client::handshake(downlink_io).await.unwrap();
            let downlink_driver = tokio::spawn(downlink_connection);
            let downlink = open_ordinary_stream_down(&downlink_sender).await;

            let upload_io = EstablishedRealityAsyncStream::from_established(upload_client).unwrap();
            let (upload_sender, upload_connection) =
                h2::client::handshake(upload_io).await.unwrap();
            let upload_driver = tokio::spawn(upload_connection);
            let upload = open_stream_up(&upload_sender, packet).await;

            let data = collect_ordinary_downlink(downlink).await;
            drain_stream_up_response(upload).await;

            drop(upload_sender);
            upload_driver.abort();
            let _ = upload_driver.await;
            drop(downlink_sender);
            downlink_driver.abort();
            let _ = downlink_driver.await;
            data
        })
}

async fn open_packet_up(
    sender: &h2::client::SendRequest<Bytes>,
    packet: Bytes,
) -> Response<RecvStream> {
    let padding = "X".repeat(100);
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://example.com/xhttp/{SESSION_ID}/0?x_padding={padding}"
        ))
        .header(http::header::CONTENT_LENGTH, packet.len())
        .body(())
        .unwrap();
    let mut ready = sender.clone().ready().await.unwrap();
    let (response, upload) = ready.send_request(request, false).unwrap();
    send_h2_body(upload, packet).await;
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response
}

async fn open_ordinary_stream_down(
    sender: &h2::client::SendRequest<Bytes>,
) -> Response<RecvStream> {
    let padding = "X".repeat(100);
    let request = Request::builder()
        .method(Method::GET)
        .uri(format!(
            "https://example.com/xhttp/{SESSION_ID}?x_padding={padding}"
        ))
        .body(())
        .unwrap();
    let mut ready = sender.clone().ready().await.unwrap();
    let (response, _) = ready.send_request(request, true).unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response
}

async fn collect_ordinary_downlink(response: Response<RecvStream>) -> Vec<u8> {
    let mut body = response.into_body();
    let mut data = Vec::new();
    loop {
        let next = timeout(Duration::from_secs(3), body.data())
            .await
            .expect("ordinary stream-down stalled");
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.unwrap();
        body.flow_control().release_capacity(chunk.len()).unwrap();
        data.extend_from_slice(&chunk);
    }
    data
}

fn exchange_packet_up_with_ordinary_stream_down_same_parent(
    client: RealityClientStream,
    packet: Bytes,
    downlink_first: bool,
) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            let io = EstablishedRealityAsyncStream::from_established(client).unwrap();
            let (sender, connection) = h2::client::handshake(io).await.unwrap();
            let h2_client = tokio::spawn(connection);

            let downlink = if downlink_first {
                let downlink = open_ordinary_stream_down(&sender).await;
                drop(open_packet_up(&sender, packet).await);
                downlink
            } else {
                drop(open_packet_up(&sender, packet).await);
                open_ordinary_stream_down(&sender).await
            };
            let data = collect_ordinary_downlink(downlink).await;

            drop(sender);
            h2_client.abort();
            let _ = h2_client.await;
            data
        })
}

fn exchange_packet_up_with_ordinary_stream_down_across_parents(
    upload_client: RealityClientStream,
    downlink_client: RealityClientStream,
    packet: Bytes,
) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async move {
            let upload_io = EstablishedRealityAsyncStream::from_established(upload_client).unwrap();
            let (upload_sender, upload_connection) =
                h2::client::handshake(upload_io).await.unwrap();
            let upload_driver = tokio::spawn(upload_connection);
            drop(open_packet_up(&upload_sender, packet).await);

            // End the first physical parent before the ordinary downlink
            // arrives. The endpoint-owned logical generation must survive.
            drop(upload_sender);
            upload_driver.abort();
            let _ = upload_driver.await;

            let downlink_io =
                EstablishedRealityAsyncStream::from_established(downlink_client).unwrap();
            let (downlink_sender, downlink_connection) =
                h2::client::handshake(downlink_io).await.unwrap();
            let downlink_driver = tokio::spawn(downlink_connection);
            let downlink = open_ordinary_stream_down(&downlink_sender).await;
            let data = collect_ordinary_downlink(downlink).await;

            drop(downlink_sender);
            downlink_driver.abort();
            let _ = downlink_driver.await;
            data
        })
}

fn run_authenticated_packet_up_with_ordinary_stream_down(cross_parent: bool, downlink_first: bool) {
    let observation_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation =
        spawn_reality_observation_targets(observation_listener, if cross_parent { 2 } else { 1 });
    let reality_server = RealityServer::bind(
        &reality_server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();

    let cancellation = CancellationToken::new();
    let xhttp = native_xhttp_inbound(&serde_json::json!({
        "path": "/xhttp/",
        "mode": "packet-up",
        "placement": {"uplinkData": {"in": "body"}},
        "limits": {"maxEachPostBytes": 131_072, "maxBufferedPosts": 4}
    }));
    let (h2_report_sender, h2_report_receiver) = sync_mpsc::channel();
    let (completion_sender, completion_receiver) = sync_mpsc::channel();

    let (target_address, target) = spawn_target(CLIENT_PAYLOAD, TARGET_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );
    let endpoint = spawn_endpoint_from_short_lived_runtime(
        &xhttp,
        vless_service,
        cancellation.clone(),
        completion_sender,
    );
    let connection_service = endpoint.handle();

    let server_cancellation = cancellation.clone();
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let report = connection_service
                        .serve(session)
                        .map_err(io::Error::other)?;
                    h2_report_sender.send(report).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "H2 report receiver closed")
                    })
                },
            )
            .unwrap()
    });

    let connect = || {
        let EstablishedRealityClient::RealityAuthenticated(client) = reality_connector(public_key)
            .connect(server_address, CancellationToken::new())
            .unwrap()
        else {
            panic!("valid Reality client unexpectedly used WebPKI fallback");
        };
        client
    };
    let packet = Bytes::from(plain_packet(
        &outbound(None),
        target_address.port(),
        CLIENT_PAYLOAD,
    ));
    let data = if cross_parent {
        assert!(!downlink_first, "cross-parent fixture is packet-up-first");
        exchange_packet_up_with_ordinary_stream_down_across_parents(connect(), connect(), packet)
    } else {
        exchange_packet_up_with_ordinary_stream_down_same_parent(connect(), packet, downlink_first)
    };

    assert_exchange_result(calls.as_ref(), &data, target);

    let parent_count = if cross_parent { 2 } else { 1 };
    let reports = collect_h2_report_totals(&h2_report_receiver, parent_count);
    assert_eq!(reports.accepted, 2);
    assert_eq!(reports.handled, 1);
    assert_eq!(reports.legacy, 1);
    assert_eq!(reports.legacy_failures, 0);
    expect_application_end_of_stream(
        &completion_receiver,
        "packet-up with ordinary stream-down application did not finish",
    );

    cancellation.cancel();
    let server_report = server.join().unwrap();
    let endpoint_report = endpoint.shutdown().unwrap();
    assert_completed_endpoint_and_server(&endpoint_report, &server_report, parent_count);
    observation.join().unwrap();
}

#[derive(Default)]
struct H2ReportTotals {
    accepted: usize,
    handled: usize,
    legacy: usize,
    legacy_failures: usize,
}

fn collect_h2_report_totals(
    receiver: &sync_mpsc::Receiver<XhttpH2ConnectionReport>,
    parent_count: usize,
) -> H2ReportTotals {
    let mut totals = H2ReportTotals::default();
    for _ in 0..parent_count {
        let report = receiver
            .recv_timeout(Duration::from_secs(3))
            .expect("Reality H2 handler did not return its report");
        totals.accepted += report.accepted_requests();
        totals.handled += report.handled_requests();
        totals.legacy += report.legacy_requests();
        totals.legacy_failures += report.legacy_failures();
    }
    totals
}

fn assert_exchange_result(calls: &AtomicUsize, data: &[u8], target: thread::JoinHandle<()>) {
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(&data[..2], &[0, 0]);
    assert_eq!(&data[2..], TARGET_PAYLOAD);
    target.join().unwrap();
}

fn assert_completed_endpoint_and_server(
    endpoint: &RealityXhttpH2EndpointReport,
    server: &RealityServerRunReport,
    parent_count: usize,
) {
    assert_eq!(endpoint.applications_received(), 1);
    assert_eq!(endpoint.applications_started(), 1);
    assert_eq!(endpoint.applications_end_of_stream(), 1);
    assert_eq!(endpoint.application_failures(), 0);
    assert_eq!(server.authenticated_started(), parent_count);
    assert_eq!(server.authenticated_completed(), parent_count);
    assert_eq!(server.authenticated_failed(), 0);
}

fn core(flow: Option<&str>, outbound_protocol: &str) -> weneed_config_adapter::CoreConfigPlan {
    let native_flow = flow.map(|flow| match flow {
        "xtls-rprx-vision" => "vision",
        other => other,
    });
    let mut user = serde_json::json!({
        "uuid": VLESS_UUID,
        "name": "xhttp@example.com"
    });
    if let Some(flow) = native_flow {
        user["flow"] = serde_json::json!(flow);
    }
    let security = if native_flow == Some("vision") {
        serde_json::json!({
            "type": "reality",
            "settings": {
                "dest": "127.0.0.1:9",
                "serverNames": ["www.microsoft.com"],
                "privateKey": REALITY_SERVER_PRIVATE_KEY_BASE64URL,
                "shortIds": ["1020304050607080"]
            }
        })
    } else {
        serde_json::json!({"type": "none"})
    };
    let route = match outbound_protocol {
        "block" | "blackhole" => serde_json::json!({
            "rules": [{"action": {"type": "reject"}}]
        }),
        "direct" | "freedom" => serde_json::json!({"final": "selected"}),
        other => panic!("unexpected test outbound protocol: {other}"),
    };
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 443},
                "settings": {"users": [user]},
                "transport": {"type": "tcp"},
                "security": security
            }],
            "outbound": [{"tag": "selected", "protocol": "direct"}],
            "route": route
        })
        .to_string(),
    )
    .unwrap()
}

#[cfg(feature = "transport-xhttp")]
fn encrypted_core(secret: &str) -> weneed_config_adapter::CoreConfigPlan {
    parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "vless-enc-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 443},
                "settings": {
                    "users": [{"uuid": VLESS_UUID, "name": "encrypted@example.com"}],
                    "decryption": {
                        "scheme": "mlkem768x25519plus",
                        "mode": "random",
                        "privateKeys": [secret],
                        "ticketSecs": 60,
                        "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
                    }
                },
                "transport": {"type": "tcp"},
                "security": {"type": "none"}
            }],
            "outbound": [{"tag": "selected", "protocol": "direct"}],
            "route": {"final": "selected"}
        })
        .to_string(),
    )
    .unwrap()
}

#[cfg(feature = "transport-xhttp")]
fn encrypted_xhttp_outbound(
    server: SocketAddr,
    reality_public: &[u8; 32],
    encryption_public: &str,
    mldsa65_verify_key: &[u8],
) -> OwnedOutbound {
    let reality_public = base64url_no_pad(reality_public);
    let mldsa65_verify = base64url_no_pad(mldsa65_verify_key);
    OwnedOutbound(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
                "outbound": [{
                    "tag": "encrypted-xhttp",
                    "protocol": "vless",
                    "server": {"address": server.ip().to_string(), "port": server.port()},
                    "settings": {
                        "uuid": VLESS_UUID,
                        "encryption": {
                            "scheme": "mlkem768x25519plus",
                            "mode": "random",
                            "rtt": "0rtt",
                            "publicKeys": [encryption_public],
                            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
                        }
                    },
                    "security": {
                        "type": "reality",
                        "settings": {
                            "fingerprint": "chrome",
                            "serverName": "www.microsoft.com",
                            "publicKey": reality_public,
                            "shortId": "1020304050607080",
                            "mldsa65Verify": mldsa65_verify
                        }
                    },
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "httpVersion": "h2",
                            "host": "www.microsoft.com",
                            "path": "/xhttp/",
                            "mode": "packet-up",
                            "placement": {"uplinkData": {"in": "body"}},
                            "packetUp": {"maxEachPostBytes": 131_072, "minPostsIntervalMs": 0},
                            "xmux": {"maxConnections": 1, "maxRequests": 20}
                        }
                    }
                }],
                "route": {"final": "encrypted-xhttp"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

fn h1_xhttp_outbound(server: SocketAddr) -> OwnedOutbound {
    OwnedOutbound(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
                "outbound": [{
                    "tag": "plain-h1-xhttp",
                    "protocol": "vless",
                    "server": {"address": server.ip().to_string(), "port": server.port()},
                    "settings": {"uuid": VLESS_UUID},
                    "security": {"type": "none"},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "httpVersion": "h1",
                            "host": "example.com",
                            "path": "/xhttp/",
                            "mode": "packet-up",
                            "headers": {"User-Agent": "curl"},
                            "placement": {"uplinkData": {"in": "body"}},
                            "packetUp": {"maxEachPostBytes": 131_072, "minPostsIntervalMs": 0},
                            "xmux": {"maxEntries": 1, "maxRequests": 20}
                        }
                    }
                }],
                "route": {"final": "plain-h1-xhttp"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

#[cfg(feature = "transport-xhttp")]
fn ordinary_tls_h1_xhttp_outbound(server: SocketAddr) -> OwnedOutbound {
    use base64ct::Encoding as _;
    let root = base64ct::Base64::encode_string(ORDINARY_ROOT);
    let ca = format!("-----BEGIN CERTIFICATE-----\n{root}\n-----END CERTIFICATE-----\n");
    OwnedOutbound(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
                "outbound": [{
                    "tag": "ordinary-tls-h1-xhttp",
                    "protocol": "vless",
                    "server": {"address": server.ip().to_string(), "port": server.port()},
                    "settings": {"uuid": VLESS_UUID},
                    "security": {
                        "type": "tls",
                        "settings": {
                            "serverName": "www.microsoft.com",
                            "alpn": ["h2", "http/1.1"],
                            "trust": {"caCerts": [ca]}
                        }
                    },
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "httpVersion": "h1",
                            "host": "www.microsoft.com",
                            "path": "/xhttp/",
                            "mode": "packet-up",
                            "headers": {"User-Agent": "curl"},
                            "placement": {"uplinkData": {"in": "body"}},
                            "packetUp": {"maxEachPostBytes": 131_072, "minPostsIntervalMs": 0},
                            "xmux": {"maxEntries": 1, "maxConnectionsPerEntry": 2, "maxRequests": 20}
                        }
                    }
                }],
                "route": {"final": "ordinary-tls-h1-xhttp"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

#[cfg(feature = "transport-xhttp")]
fn reality_h1_xhttp_outbound(
    server: SocketAddr,
    public_key: [u8; 32],
    fingerprint: &str,
) -> OwnedOutbound {
    let public_key = base64url_no_pad(&public_key);
    OwnedOutbound(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
                "outbound": [{
                    "tag": "reality-h1-xhttp",
                    "protocol": "vless",
                    "server": {"address": server.ip().to_string(), "port": server.port()},
                    "settings": {"uuid": VLESS_UUID},
                    "security": {
                        "type": "reality",
                        "settings": {
                            "fingerprint": fingerprint,
                            "serverName": "www.microsoft.com",
                            "publicKey": public_key,
                            "shortId": "1020304050607080"
                        }
                    },
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "httpVersion": "h1",
                            "host": "www.microsoft.com",
                            "path": "/xhttp/",
                            "mode": "packet-up",
                            "headers": {"User-Agent": "curl"},
                            "placement": {"uplinkData": {"in": "body"}},
                            "packetUp": {"maxEachPostBytes": 131_072, "minPostsIntervalMs": 0},
                            "xmux": {"maxEntries": 1, "maxConnectionsPerEntry": 2, "maxRequests": 20}
                        }
                    }
                }],
                "route": {"final": "reality-h1-xhttp"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

#[cfg(feature = "transport-xhttp")]
fn encrypted_h1_xhttp_outbound(
    server: SocketAddr,
    encryption_public: &str,
) -> OwnedOutbound {
    OwnedOutbound(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
                "outbound": [{
                    "tag": "encrypted-h1-xhttp",
                    "protocol": "vless",
                    "server": {"address": server.ip().to_string(), "port": server.port()},
                    "settings": {
                        "uuid": VLESS_UUID,
                        "encryption": {
                            "scheme": "mlkem768x25519plus",
                            "mode": "random",
                            "rtt": "0rtt",
                            "publicKeys": [encryption_public],
                            "padding": [{"probability": 100, "minBytes": 35, "maxBytes": 35}]
                        }
                    },
                    "security": {"type": "none"},
                    "transport": {
                        "type": "xhttp",
                        "settings": {
                            "httpVersion": "h1",
                            "host": "example.com",
                            "path": "/xhttp/",
                            "mode": "packet-up",
                            "headers": {"User-Agent": "curl"},
                            "placement": {"uplinkData": {"in": "body"}},
                            "packetUp": {"maxEachPostBytes": 131_072, "minPostsIntervalMs": 0},
                            "xmux": {"maxEntries": 1, "maxRequests": 40}
                        }
                    }
                }],
                "route": {"final": "encrypted-h1-xhttp"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

fn h1_xhttp_server_policy() -> H1ServerPolicy {
    H1ServerPolicy::new(
        8,
        32,
        H1ServerTimeouts::new(
            Duration::from_secs(2),
            Duration::from_secs(3),
            Duration::from_secs(10),
            Duration::from_secs(2),
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap(),
        H1CodecLimits::default(),
    )
    .unwrap()
}

#[cfg(feature = "transport-xhttp")]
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

fn outbound(flow: Option<&str>) -> VlessOutboundRuntime {
    let native_flow = flow.map(|flow| match flow {
        "xtls-rprx-vision" => "vision",
        other => other,
    });
    let mut settings = serde_json::json!({"uuid": VLESS_UUID});
    if let Some(flow) = native_flow {
        settings["flow"] = serde_json::json!(flow);
    }
    let security = if native_flow == Some("vision") {
        serde_json::json!({"type": "tls", "settings": {"serverName": "edge.example"}})
    } else {
        serde_json::json!({"type": "none"})
    };
    let config = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [{
                "tag": "vless-out",
                "protocol": "vless",
                "server": {"address": "edge.example", "port": 443},
                "settings": settings,
                "transport": {"type": "tcp"},
                "security": security
            }],
            "route": {"final": "vless-out"}
        })
        .to_string(),
    )
    .unwrap();
    let OutboundProtocolPlan::Vless(plan) = config.outbounds()[0].protocol() else {
        panic!("expected VLESS outbound plan");
    };
    VlessOutboundRuntime::from_plan(plan).unwrap()
}

fn destination(port: u16) -> Destination {
    Destination {
        port,
        address: Address::Domain("origin.example".to_owned()),
    }
}

fn plain_packet(outbound: &VlessOutboundRuntime, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    {
        let mut cursor = Cursor::new(&mut packet);
        let pending = outbound
            .send_request(&mut cursor, destination(port))
            .unwrap();
        assert_eq!(pending.body_mode(), VlessBodyMode::Plain);
    }
    packet.extend_from_slice(payload);
    packet
}

fn spawn_target(
    expected: &'static [u8],
    response: &'static [u8],
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut request = vec![0_u8; expected.len()];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request, expected);
        socket.write_all(response).unwrap();
        socket.flush().unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    (address, worker)
}

fn spawn_target_after_uplink_half_close(
    expected: &'static [u8],
    response: &'static [u8],
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut request = vec![0_u8; expected.len()];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request, expected);

        let mut trailing = Vec::new();
        socket.read_to_end(&mut trailing).unwrap();
        assert_eq!(trailing, [] as [u8; 0]);

        socket.write_all(response).unwrap();
        socket.flush().unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
    });
    (address, worker)
}

#[cfg(feature = "transport-xhttp")]
fn spawn_blocked_target(
    expected: &'static [u8],
) -> (SocketAddr, oneshot::Receiver<()>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (accepted, accepted_rx) = oneshot::channel();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = vec![0_u8; expected.len()];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request, expected);
        let _ = accepted.send(());
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut sink = Vec::new();
        let _ = socket.read_to_end(&mut sink);
    });
    (address, accepted_rx, worker)
}

fn spawn_silent_target_after_uplink_half_close(
    expected: &'static [u8],
) -> (
    SocketAddr,
    oneshot::Receiver<()>,
    sync_mpsc::Sender<()>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (uplink_closed, uplink_closed_receiver) = oneshot::channel();
    let (release, release_receiver) = sync_mpsc::channel();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut request = vec![0_u8; expected.len()];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request, expected);
        let mut trailing = Vec::new();
        socket.read_to_end(&mut trailing).unwrap();
        assert_eq!(trailing, [] as [u8; 0]);
        let _ = uplink_closed.send(());
        let _ = release_receiver.recv();
    });
    (address, uplink_closed_receiver, release, worker)
}

async fn wait_for_session_count(registry: &XhttpSessionRegistry, expected: usize) {
    for _ in 0..200 {
        if registry.session_count() == expected {
            return;
        }
        sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(registry.session_count(), expected);
}

async fn send_h2_body(mut stream: h2::SendStream<Bytes>, mut body: Bytes) {
    use bytes::Buf as _;

    while body.has_remaining() {
        stream.reserve_capacity(body.remaining());
        let capacity = std::future::poll_fn(|context| stream.poll_capacity(context))
            .await
            .expect("H2 upload stream closed")
            .expect("H2 upload capacity failed");
        let length = capacity.min(body.remaining());
        let chunk = body.split_to(length);
        stream
            .send_data(chunk, body.is_empty())
            .expect("H2 upload failed");
    }
}

async fn read_h1_response_head(
    reader: &mut BufReader<tokio::net::TcpStream>,
    method: &str,
) -> crate::H1ResponseHead {
    let mut encoded = Vec::new();
    loop {
        let mut line = Vec::new();
        assert!(reader.read_until(b'\n', &mut line).await.unwrap() > 0);
        let complete = line == b"\r\n";
        encoded.extend_from_slice(&line);
        if complete {
            break;
        }
    }
    let H1HeadDecode::Complete { head, consumed } =
        decode_h1_response_head(&encoded, method, H1CodecLimits::default()).unwrap()
    else {
        panic!("H1 response head was incomplete");
    };
    assert_eq!(consumed, encoded.len());
    head
}

async fn read_h1_response_chunk(reader: &mut BufReader<tokio::net::TcpStream>) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    assert!(reader.read_until(b'\n', &mut line).await.unwrap() > 0);
    let size = line
        .strip_suffix(b"\r\n")
        .and_then(|line| line.split(|byte| *byte == b';').next())
        .and_then(|size| std::str::from_utf8(size).ok())
        .and_then(|size| usize::from_str_radix(size, 16).ok())
        .expect("valid H1 chunk size");
    if size == 0 {
        loop {
            line.clear();
            assert!(reader.read_until(b'\n', &mut line).await.unwrap() > 0);
            if line == b"\r\n" {
                return None;
            }
        }
    }
    let mut data = vec![0_u8; size];
    reader.read_exact(&mut data).await.unwrap();
    let mut terminator = [0_u8; 2];
    reader.read_exact(&mut terminator).await.unwrap();
    assert_eq!(&terminator, b"\r\n");
    Some(data)
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "One real-socket lifecycle fixture keeps teardown evidence local"
)]
async fn public_h1_packet_xmux_path_carries_plain_vless_bidirectionally() {
    let (target_address, target) = spawn_target(CLIENT_PAYLOAD, TARGET_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let core = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );

    let outbound = h1_xhttp_outbound("127.0.0.1:1".parse().unwrap());
    let xhttp = outbound.stream().unwrap().xhttp().unwrap().clone();
    let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &xhttp,
        h1_xhttp_server_policy(),
    )
    .unwrap();
    let outbound = h1_xhttp_outbound(server.local_address());
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let client = native_client::Client::new(&outbound, platform.clone());
    let request_cancellation = CancellationToken::new();
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        target_address.port(),
    );
    let establish = client.open_with_cancellation(destination, request_cancellation.clone());

    let application = timeout(Duration::from_secs(3), async {
        loop {
            if let Some(application) = server.take_ready_vless_application().unwrap() {
                break application;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("H1 application handoff timed out");
    let application =
        tokio::spawn(Arc::clone(&vless_service).handle_xhttp_h1_application(application));
    let ready = establish.await.unwrap().unwrap();
    assert_eq!(ready.writer.facts().snapshot().body_mode, Some(crate::vless_raw_state::VlessRawBodyMode::Plain));
    let (mut frontend, _, relay) = native_client::relay(ready);
    frontend.write_all(CLIENT_PAYLOAD).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), frontend.read_to_end(&mut response)).await.unwrap().unwrap();
    assert_eq!(response, TARGET_PAYLOAD);
    let completed = timeout(Duration::from_secs(30), relay)
        .await
        .expect("packet-up frontend without an explicit timeout policy never retired")
        .expect("join packet-up relay");
    assert_eq!(completed, native_client::AsyncRawSocksSessionTermination::DirectionsClosed);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    target.join().unwrap();
    client.shutdown().await;
    assert!(frontend.write(b"late").await.is_err());
    assert_eq!(frontend.read(&mut [0]).await.unwrap(), 0);

    let termination = timeout(Duration::from_secs(3), application)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(termination, XhttpVlessApplicationTermination::EndOfStream);
    let server_report = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server_report.live_sessions(), 0);
    assert_eq!(server_report.transport().snapshot().live_connections(), 0);
    assert_eq!(server_report.transport().snapshot().live_requests(), 0);
    let platform_report = platform.report();
    assert!(platform_report.sockets_created() >= 2);
    assert_eq!(
        platform_report.sockets_created(),
        platform_report.policy_calls()
    );
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "Full-chain cancellation and teardown evidence stay together"
)]
async fn public_h1_packet_session_abort_reclaims_blocked_full_chain() {
    let (target_address, target_accepted, target) = spawn_blocked_target(CLIENT_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let core = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );

    let outbound = h1_xhttp_outbound("127.0.0.1:1".parse().unwrap());
    let xhttp = outbound.stream().unwrap().xhttp().unwrap().clone();
    let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &xhttp,
        h1_xhttp_server_policy(),
    )
    .unwrap();
    let outbound = h1_xhttp_outbound(server.local_address());
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let client = native_client::Client::new(&outbound, platform.clone());
    let request_cancellation = CancellationToken::new();
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        target_address.port(),
    );
    let establish = client.open_with_cancellation(destination, request_cancellation.clone());

    let application = timeout(Duration::from_secs(3), async {
        loop {
            if let Some(application) = server.take_ready_vless_application().unwrap() {
                break application;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("H1 cancellation application handoff timed out");
    let application =
        tokio::spawn(Arc::clone(&vless_service).handle_xhttp_h1_application(application));
    let ready = establish.await.unwrap().unwrap();
    let (mut frontend, abort, relay) = native_client::relay(ready);
    frontend.write_all(CLIENT_PAYLOAD).await.unwrap();
    timeout(Duration::from_secs(3), target_accepted).await
        .expect("target did not receive the packet").unwrap();
    let abort_started = Instant::now();
    abort.cancel();
    assert_eq!(
        timeout(Duration::from_secs(2), relay).await.expect("blocked H1 relay remained live").unwrap(),
        native_client::AsyncRawSocksSessionTermination::Cancelled,
    );
    assert_eq!(frontend.read(&mut [0]).await.unwrap(), 0);
    assert!(frontend.write(b"late").await.is_err());
    assert!(!request_cancellation.is_cancelled());

    let termination = timeout(Duration::from_secs(3), application)
        .await
        .expect("H1 session abort left its VLESS application blocked")
        .unwrap()
        .unwrap();
    assert!(matches!(
        termination,
        XhttpVlessApplicationTermination::EndOfStream | XhttpVlessApplicationTermination::Cancelled
    ));
    assert!(abort_started.elapsed() < Duration::from_secs(1));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    target.join().unwrap();

    client.shutdown().await;
    let server_report = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server_report.live_sessions(), 0);
    assert_eq!(server_report.transport().snapshot().live_connections(), 0);
    assert_eq!(server_report.transport().snapshot().live_requests(), 0);
    let platform_report = platform.report();
    assert_eq!(
        platform_report.sockets_created(),
        platform_report.policy_calls()
    );
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "The GET-before-POST race and teardown evidence stay in one fixture"
)]
async fn public_h1_legacy_stream_down_get_before_packet_carries_vless_bidirectionally() {
    let (target_address, target) = spawn_target(CLIENT_PAYLOAD, TARGET_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let core = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );

    let xhttp_template = h1_xhttp_outbound("127.0.0.1:1".parse().unwrap());
    let xhttp = xhttp_template.stream().unwrap().xhttp().unwrap().clone();
    let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &xhttp,
        h1_xhttp_server_policy(),
    )
    .unwrap();

    let mut downlink = BufReader::new(
        tokio::net::TcpStream::connect(server.local_address())
            .await
            .unwrap(),
    );
    downlink
        .get_mut()
        .write_all(
            format!(
                "GET /xhttp/{SESSION_ID} HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let downlink_head = timeout(
        Duration::from_secs(2),
        read_h1_response_head(&mut downlink, "GET"),
    )
    .await
    .expect("legacy H1 response head timed out");
    assert_eq!(downlink_head.status(), 200);
    assert_eq!(downlink_head.framing(), H1BodyFraming::Chunked);
    assert!(downlink_head.headers().iter().any(|header| {
        header.name().eq_ignore_ascii_case("cache-control") && header.value() == b"no-store"
    }));
    assert!(downlink_head.headers().iter().any(|header| {
        header.name().eq_ignore_ascii_case("content-type") && header.value() == b"text/event-stream"
    }));

    let application = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(application) = server.take_ready_vless_application().unwrap() {
                break application;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("legacy H1 application handoff timed out before packet-up");
    let lifecycle =
        tokio::spawn(Arc::clone(&vless_service).handle_xhttp_h1_application(application));

    let packet = plain_packet(&outbound(None), target_address.port(), CLIENT_PAYLOAD);
    let mut upload = BufReader::new(
        tokio::net::TcpStream::connect(server.local_address())
            .await
            .unwrap(),
    );
    upload
        .get_mut()
        .write_all(
            format!(
                "POST /xhttp/{SESSION_ID}/0 HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                packet.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    upload.get_mut().write_all(&packet).await.unwrap();
    let upload_head = timeout(
        Duration::from_secs(2),
        read_h1_response_head(&mut upload, "POST"),
    )
    .await
    .expect("packet-up response head timed out");
    assert_eq!(upload_head.status(), 200);
    assert_eq!(upload_head.framing(), H1BodyFraming::ContentLength(0));
    drop(upload);

    let downlink_bytes = timeout(Duration::from_secs(3), async {
        let mut bytes = Vec::new();
        while let Some(chunk) = read_h1_response_chunk(&mut downlink).await {
            bytes.extend_from_slice(&chunk);
        }
        bytes
    })
    .await
    .expect("legacy H1 downlink did not terminate");
    assert_eq!(&downlink_bytes[..2], &[0, 0]);
    assert_eq!(&downlink_bytes[2..], TARGET_PAYLOAD);
    assert_eq!(
        timeout(Duration::from_secs(3), lifecycle)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        XhttpVlessApplicationTermination::EndOfStream
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    target.join().unwrap();

    let server_report = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server_report.live_sessions(), 0);
    assert_eq!(server_report.transport().snapshot().live_connections(), 0);
    assert_eq!(server_report.transport().snapshot().live_requests(), 0);
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "One real TLS/VLESS lifecycle fixture keeps teardown evidence local"
)]
async fn ordinary_tls_h1_dual_alpn_selects_http1_and_carries_vless_bidirectionally() {
    let (target_address, target) = spawn_target(CLIENT_PAYLOAD, TARGET_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let core = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );

    let template = ordinary_tls_h1_xhttp_outbound("127.0.0.1:1".parse().unwrap());
    let xhttp = template.stream().unwrap().xhttp().unwrap().clone();
    let server = XhttpH1PacketApplicationRouter::spawn_tls_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &xhttp,
        h1_xhttp_server_policy(),
        ordinary_h1_server_config(vec![b"http/1.1".to_vec()]),
        Duration::from_secs(2),
    )
    .unwrap();
    let outbound = ordinary_tls_h1_xhttp_outbound(server.local_address());
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let client = native_client::Client::new(&outbound, platform.clone());
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        target_address.port(),
    );
    let establish = client.open(destination);

    let application = timeout(Duration::from_secs(3), async {
        loop {
            if let Some(application) = server.take_ready_vless_application().unwrap() {
                break application;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("ordinary TLS H1 application handoff timed out");
    let application =
        tokio::spawn(Arc::clone(&vless_service).handle_xhttp_h1_application(application));
    native_client::exchange(
        establish.await.unwrap().unwrap(), crate::vless_raw_state::VlessRawBodyMode::Plain,
    ).await;
    target.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        timeout(Duration::from_secs(3), application)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        XhttpVlessApplicationTermination::EndOfStream
    );

    client.shutdown().await;
    let server_report = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server_report.live_sessions(), 0);
    assert!(server_report.transport().snapshot().completed_requests() >= 2);
    assert_eq!(server_report.transport().snapshot().live_connections(), 0);
    assert_eq!(server_report.transport().snapshot().live_requests(), 0);
    let platform_report = platform.report();
    assert!(platform_report.sockets_created() >= 2);
    assert_eq!(
        platform_report.sockets_created(),
        platform_report.policy_calls()
    );
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
async fn ordinary_tls_h1_rejects_selected_h2_before_any_http_request() {
    let template = ordinary_tls_h1_xhttp_outbound("127.0.0.1:1".parse().unwrap());
    let xhttp = template.stream().unwrap().xhttp().unwrap().clone();
    assert!(matches!(
        XhttpH1PacketApplicationRouter::spawn_tls_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            &xhttp,
            h1_xhttp_server_policy(),
            ordinary_h1_server_config(vec![b"h2".to_vec()]),
            Duration::from_secs(1),
        ),
        Err(crate::XhttpH1PacketEndpointBuildError::Endpoint(
            crate::H1ServerEndpointBuildError::TlsMissingHttp1Alpn
        ))
    ));

    let server = XhttpH1PacketApplicationRouter::spawn_tls_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &xhttp,
        h1_xhttp_server_policy(),
        ordinary_h1_server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        Duration::from_secs(1),
    )
    .unwrap();
    let outbound = ordinary_tls_h1_xhttp_outbound(server.local_address());
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let client = native_client::Client::new(&outbound, platform.clone());
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        443,
    );
    let establish = client.open(destination);
    let error = establish.await.unwrap().err().expect("H2 negotiation must reject the H1 request");
    assert_eq!(error.phase, crate::vless_raw_state::VlessRawPhase::Connect);
    assert_eq!(error.kind, crate::vless_raw_state::VlessRawFailureKind::ProtocolVersion);
    assert!(server.take_ready_vless_application().unwrap().is_none());

    client.shutdown().await;
    timeout(Duration::from_secs(2), async {
        while server.snapshot().live_connections() != 0 {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let server_report = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .unwrap()
        .unwrap();
    let snapshot = server_report.transport().snapshot();
    assert!(snapshot.accepted_connections() >= 1);
    assert_eq!(snapshot.completed_requests(), 0);
    assert_eq!(
        snapshot.last_end(),
        Some(crate::H1ServerConnectionEnd::AlpnMismatch)
    );
    assert_eq!(server_report.live_sessions(), 0);
    let platform_report = platform.report();
    assert_eq!(
        platform_report.sockets_created(),
        platform_report.policy_calls()
    );
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
async fn reality_h1_chrome_selects_http1_and_carries_vless_bidirectionally() {
    authenticated_h1_roundtrip("chrome").await;
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
async fn reality_h1_native_rustls_authenticates_and_carries_vless_bidirectionally() {
    authenticated_h1_roundtrip("rustls").await;
}

#[cfg(feature = "transport-xhttp")]
#[allow(
    clippy::too_many_lines,
    reason = "One authenticated H1/VLESS lifecycle keeps ALPN and teardown evidence local"
)]
async fn authenticated_h1_roundtrip(fingerprint: &str) {
    let (observation_address, observation_stop, observation) =
        spawn_reality_observation_target_until_stopped();
    let reality_server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
        RealityServerAlpnProfile::Http1,
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let outbound =
        reality_h1_xhttp_outbound(server_address, reality_server.public_key(), fingerprint);
    let xhttp = outbound.stream().unwrap().xhttp().unwrap().clone();

    let cancellation = CancellationToken::new();
    let router = XhttpH1PacketApplicationRouter::spawn(&xhttp, cancellation.clone()).unwrap();
    let handler = Arc::new(router.clone());
    let runtime = tokio::runtime::Handle::current();
    let (connection_reports, report_receiver) = sync_mpsc::channel();
    let server_cancellation = cancellation.clone();
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 4, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    assert!(crate::xhttp_server::accepts_reality_alpn(
                        session.negotiated_alpn(), true, false,
                    ));
                    let handoff = session.into_relay_handoff().map_err(io::Error::other)?;
                    let (io, stop, _) = {
                        let _entered = runtime.enter();
                        EstablishedRealityAsyncStream::<ServerConnection>::from_authenticated_handoff(handoff)?
                    };
                    let report = runtime.block_on(Box::pin(crate::serve_h1_connection(
                        io, Arc::clone(&handler), stop.clone(), stop, h1_xhttp_server_policy(),
                    )));
                    connection_reports.send(report).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "H1 report receiver closed")
                    })
                },
            )
            .unwrap()
    });

    let (target_address, target) = spawn_target(CLIENT_PAYLOAD, TARGET_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let core = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let client = native_client::Client::new(&outbound, platform.clone());
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        target_address.port(),
    );
    let establish = client.open(destination);

    let application = timeout(Duration::from_secs(5), async {
        loop {
            if let Some(application) = router.take_ready_vless_application().unwrap() {
                break application;
            }
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("Reality H1 application handoff timed out");
    let application =
        tokio::spawn(Arc::clone(&vless_service).handle_xhttp_h1_application(application));
    native_client::exchange(
        establish.await.unwrap().unwrap(), crate::vless_raw_state::VlessRawBodyMode::Plain,
    ).await;
    target.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        timeout(Duration::from_secs(5), application)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        XhttpVlessApplicationTermination::EndOfStream
    );

    client.shutdown().await;

    cancellation.cancel();
    let server_report = tokio::task::spawn_blocking(move || server.join().unwrap()).await.unwrap();
    let mut h1_reports = Vec::new();
    while let Ok(report) = report_receiver.try_recv() {
        h1_reports.push(report);
    }
    assert!(h1_reports.len() >= 2);
    assert!(
        h1_reports
            .iter()
            .map(|report| report.requests())
            .sum::<usize>()
            >= 2
    );
    assert_eq!(router.session_count(), 0);
    assert!(server_report.authenticated_started() >= 2);
    assert_eq!(
        server_report.authenticated_started(),
        server_report.authenticated_completed()
    );
    assert_eq!(server_report.authenticated_failed(), 0);
    observation_stop.store(true, Ordering::SeqCst);
    let observation_count = observation.join().unwrap();
    assert!(observation_count >= 2);
    let platform_report = platform.report();
    assert!(platform_report.sockets_created() >= 2);
    assert_eq!(
        platform_report.sockets_created(),
        platform_report.policy_calls()
    );
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "ALPN rejection lifecycle keeps server diagnostics and cleanup local"
)]
async fn reality_h1_rejects_selected_h2_before_any_http_request() {
    let (observation_address, observation_stop, observation) =
        spawn_reality_observation_target_until_stopped();
    let reality_server = RealityServer::bind_with_alpn_profile(
        &reality_server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
        RealityServerAlpnProfile::H2,
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();
    let outbound = reality_h1_xhttp_outbound(server_address, public_key, "chrome");
    let xhttp = outbound.stream().unwrap().xhttp().unwrap().clone();
    let cancellation = CancellationToken::new();
    let router = XhttpH1PacketApplicationRouter::spawn(&xhttp, cancellation.clone()).unwrap();
    let (alpn_outcomes, alpn_receiver) = sync_mpsc::channel();
    let server_cancellation = cancellation.clone();
    let server = thread::spawn(move || {
        reality_server
            // Global shutdown can race accounting after the ALPN outcome is
            // published. Preserve the typed failure instead of re-sampling
            // the process token through serve's generic error classifier.
            .serve_classified(
                RealityServerExecutionLimits::new(8, 4, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let alpn = session.negotiated_alpn();
                    let rejected = alpn == Some(b"h2".as_slice())
                        && !crate::xhttp_server::accepts_reality_alpn(alpn, true, false);
                    let outcome = if rejected { Ok(()) } else { Err(format!("unexpected ALPN {alpn:?}")) };
                    alpn_outcomes.send(outcome).map_err(|_| io::ErrorKind::BrokenPipe)?;
                    Err(io::Error::new(io::ErrorKind::InvalidData, "H1 requires a compatible ALPN"))
                },
                |_error| false,
            )
            .unwrap()
    });

    // A production H1 offer cannot negotiate h2. Supply a dual-offer
    // authenticated socket directly to the real packet-up checkout path.
    let connector = reality_connector(public_key);
    let client =
        crate::xhttp_h1_packet_outbound::Client::prepare(outbound.stream().unwrap()).unwrap();
    let tasks = Arc::new(crate::xhttp_tcp_tasks::XhttpTcpTasks::new());
    let slot = client
        .reserve(server_address, None, true, &tasks)
        .expect("reserve H1 packet slot");
    let deadline = Instant::now() + Duration::from_secs(5);
    let established = connector
        .connect_native(
            server_address,
            None,
            Some(deadline),
            weneed_platform_net::PlatformCancellationSet::single(cancellation.clone()),
        )
        .await
        .unwrap();
    let weneed_stream_transport::reality_client::NativeRealityEstablished::RealityAuthenticated(stream) = established
    else {
        panic!("expected authenticated REALITY");
    };
    assert_eq!(stream.negotiated_alpn(), Some(b"h2".as_slice()));
    let io = crate::vless_raw_io::RawIo::Reality(Box::new(stream));
    let error = client
        .prepare_upload(slot, deadline, &cancellation, async { Ok(io) })
        .await
        .err()
        .expect("H2 negotiation must reject the H1 request");
    assert_eq!(error.phase, crate::vless_raw_state::VlessRawPhase::Connect);
    assert_eq!(
        error.kind,
        crate::vless_raw_state::VlessRawFailureKind::ProtocolVersion
    );
    assert!(router.take_ready_vless_application().unwrap().is_none());

    drop(client);
    let first_outcome = match alpn_receiver.recv_timeout(Duration::from_secs(3)) {
        Ok(outcome) => outcome,
        Err(recv_err) => {
            cancellation.cancel();
            let server_report = server.join().unwrap();
            observation_stop.store(true, Ordering::SeqCst);
            let _ = observation.join();
            panic!(
                "server must record ALPN mismatch before shutdown cancellation: {recv_err:?}; \
                 error={error:?}, server_report={server_report:?}"
            );
        }
    };
    cancellation.cancel();
    let server_report = server.join().unwrap();
    let mut outcomes = vec![first_outcome];
    outcomes.extend(alpn_receiver.try_iter());
    assert!(
        outcomes.iter().all(Result::is_ok),
        "expected AlpnMismatch for all server connections, got outcomes={outcomes:?}, server_report={server_report:?}"
    );
    assert_eq!(router.session_count(), 0);
    assert_eq!(server_report.authenticated_completed(), 0);
    assert!(server_report.authenticated_failed() >= 1);
    observation_stop.store(true, Ordering::SeqCst);
    assert!(observation.join().unwrap() >= 1);
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::too_many_lines,
    reason = "Two concurrent encrypted sessions keep shared-state reuse auditable"
)]
async fn h1_packet_xmux_path_preserves_encryption_across_concurrent_sessions() {
    let encryption_secret_bytes = [0x42_u8; X25519_KEY_LEN];
    let encryption_public_bytes = x25519_public_key(&encryption_secret_bytes).unwrap();
    let encryption_secret = base64url_no_pad(&encryption_secret_bytes);
    let encryption_public = base64url_no_pad(&encryption_public_bytes);

    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let target = thread::spawn(move || {
        for _ in 0..2 {
            let (mut socket, _) = target_listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = vec![0_u8; CLIENT_PAYLOAD.len()];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request, CLIENT_PAYLOAD);
            socket.write_all(TARGET_PAYLOAD).unwrap();
            socket.flush().unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
        }
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let core = encrypted_core(&encryption_secret);
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &core.inbounds()[0],
            core.outbounds(),
            core.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );

    let template = encrypted_h1_xhttp_outbound("127.0.0.1:1".parse().unwrap(), &encryption_public);
    let xhttp = template.stream().unwrap().xhttp().unwrap().clone();
    let server = XhttpH1PacketApplicationRouter::spawn_endpoint(
        "127.0.0.1:0".parse().unwrap(),
        &xhttp,
        h1_xhttp_server_policy(),
    )
    .unwrap();
    let outbound = encrypted_h1_xhttp_outbound(server.local_address(), &encryption_public);
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
    );
    let client = native_client::Client::new(&outbound, platform.clone());
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        target_address.port(),
    );

    let establishments = [client.open(destination.clone()), client.open(destination)];

    let mut applications = Vec::new();
    for _ in 0..2 {
        let application = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(application) = server.take_ready_vless_application().unwrap() {
                    break application;
                }
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("encrypted H1 application handoff timed out");
        applications.push(tokio::spawn(
            Arc::clone(&vless_service).handle_xhttp_h1_application(application),
        ));
    }

    let mut io_tasks = Vec::new();
    for establish in establishments {
        let session = establish.await.unwrap().unwrap();
        io_tasks.push(tokio::spawn(native_client::exchange(
            session, crate::vless_raw_state::VlessRawBodyMode::Encrypted,
        )));
    }
    for io_task in io_tasks {
        io_task.await.unwrap();
    }
    for application in applications {
        assert_eq!(
            timeout(Duration::from_secs(5), application)
                .await
                .unwrap()
                .unwrap()
                .unwrap(),
            XhttpVlessApplicationTermination::EndOfStream
        );
    }

    target.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    client.shutdown().await;
    let server_report = tokio::task::spawn_blocking(move || server.shutdown())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server_report.live_sessions(), 0);
    assert_eq!(server_report.transport().snapshot().live_connections(), 0);
    assert_eq!(server_report.transport().snapshot().live_requests(), 0);
}

#[cfg(feature = "transport-xhttp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One full-stack fixture keeps both 0-RTT sessions auditable"
)]
fn encrypted_vless_random_0rtt_packet_up_preserves_split_crypto_state() {
    let observation_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = spawn_mldsa65_reality_observation_target(observation_listener);
    let reality_server = RealityServer::bind(
        &mldsa65_reality_server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let reality_public = reality_server.public_key();
    let mldsa65_verify_key = reality_server
        .mldsa65_verify_key()
        .expect("seeded Rust Reality server must expose an ML-DSA-65 verifying key")
        .to_vec();

    let encryption_secret_bytes = [0x41_u8; X25519_KEY_LEN];
    let encryption_public_bytes = x25519_public_key(&encryption_secret_bytes).unwrap();
    let encryption_secret = base64url_no_pad(&encryption_secret_bytes);
    let encryption_public = base64url_no_pad(&encryption_public_bytes);

    let cancellation = CancellationToken::new();
    let xhttp = native_xhttp_inbound(&serde_json::json!({
        "path": "/xhttp/",
        "mode": "packet-up",
        "placement": {"uplinkData": {"in": "body"}},
        "limits": {"maxEachPostBytes": 131_072, "maxBufferedPosts": 4}
    }));
    let (h2_report_sender, h2_report_receiver) = sync_mpsc::channel();
    let (completion_sender, completion_receiver) = sync_mpsc::channel();

    let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_address = target_listener.local_addr().unwrap();
    let target = thread::spawn(move || {
        for _ in 0..2 {
            let (mut socket, _) = target_listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = vec![0_u8; CLIENT_PAYLOAD.len()];
            socket.read_exact(&mut request).unwrap();
            assert!(
                request.as_slice() == CLIENT_PAYLOAD,
                "encrypted H2 target received an unexpected payload"
            );
            socket.write_all(TARGET_PAYLOAD).unwrap();
            socket.flush().unwrap();
            socket.shutdown(Shutdown::Write).unwrap();
        }
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = encrypted_core(&encryption_secret);
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );
    let server_endpoint = spawn_endpoint_from_short_lived_runtime(
        &xhttp,
        vless_service,
        cancellation.clone(),
        completion_sender,
    );
    let connection_service = server_endpoint.handle();

    let server_cancellation = cancellation.clone();
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let report = connection_service
                        .serve(session)
                        .map_err(io::Error::other)?;
                    h2_report_sender.send(report).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "H2 report receiver closed")
                    })
                },
            )
            .unwrap()
    });

    let outbound = encrypted_xhttp_outbound(
        server_address,
        &reality_public,
        &encryption_public,
        &mldsa65_verify_key,
    );
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let destination = weneed_routing_core::Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("origin.example").unwrap()),
        target_address.port(),
    );
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let client = native_client::Client::new(&outbound, platform);
        for _ in 0..2 {
            let ready = client.open(destination.clone()).await.unwrap().unwrap();
            native_client::exchange(ready, crate::vless_raw_state::VlessRawBodyMode::Encrypted).await;
        }
        client.shutdown().await;
    });
    target.join().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let h2_report = h2_report_receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("encrypted Reality H2 handler did not return its report");
    assert_eq!(h2_report.legacy_requests(), 2);
    for _ in 0..2 {
        expect_application_end_of_stream(
            &completion_receiver,
            "encrypted packet-up application did not finish",
        );
    }

    cancellation.cancel();
    let server_report = server.join().unwrap();
    let endpoint_report = server_endpoint.shutdown().unwrap();
    assert_eq!(endpoint_report.applications_received(), 2);
    assert_eq!(endpoint_report.applications_end_of_stream(), 2);
    assert_eq!(endpoint_report.application_failures(), 0);
    assert_eq!(server_report.authenticated_failed(), 0);
    observation.join().unwrap();
}

#[test]
fn authenticated_reality_h2_endpoint_executes_official_stream_one() {
    let observation_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation = spawn_reality_observation_target(observation_listener);
    let reality_server = RealityServer::bind(
        &reality_server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();

    let cancellation = CancellationToken::new();
    let xhttp = native_xhttp_inbound(&serde_json::json!({"path": "/xhttp/", "mode": "stream-one"}));
    let (h2_report_sender, h2_report_receiver) = sync_mpsc::channel();
    let (completion_sender, completion_receiver) = sync_mpsc::channel();

    let (target_address, target) =
        spawn_target_after_uplink_half_close(CLIENT_PAYLOAD, TARGET_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );
    let endpoint = spawn_endpoint_from_short_lived_runtime(
        &xhttp,
        vless_service,
        cancellation.clone(),
        completion_sender,
    );
    let connection_service = endpoint.handle();

    let server_cancellation = cancellation.clone();
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let report = connection_service
                        .serve(session)
                        .map_err(io::Error::other)?;
                    h2_report_sender.send(report).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "H2 report receiver closed")
                    })
                },
            )
            .unwrap()
    });

    let EstablishedRealityClient::RealityAuthenticated(client) = reality_connector(public_key)
        .connect(server_address, CancellationToken::new())
        .unwrap()
    else {
        panic!("valid Reality client unexpectedly used WebPKI fallback");
    };
    let packet = Bytes::from(plain_packet(
        &outbound(None),
        target_address.port(),
        CLIENT_PAYLOAD,
    ));
    let data = exchange_plain_vless_over_reality_h2_stream_one(client, packet);

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(&data[..2], &[0, 0]);
    assert_eq!(&data[2..], TARGET_PAYLOAD);
    target.join().unwrap();

    let h2_report = h2_report_receiver
        .recv_timeout(Duration::from_secs(3))
        .expect("Reality H2 handler did not return its report");
    assert_eq!(h2_report.accepted_requests(), 1);
    assert_eq!(h2_report.legacy_requests(), 1);
    assert_eq!(
        h2_report.legacy_failures(),
        0,
        "Legacy request failure: {:?}",
        h2_report.last_request_failure()
    );
    expect_application_end_of_stream(
        &completion_receiver,
        "Legacy stream-one application did not finish",
    );

    cancellation.cancel();
    let server_report = server.join().unwrap();
    let endpoint_report = endpoint.shutdown().unwrap();
    assert_eq!(endpoint_report.applications_received(), 1);
    assert_eq!(endpoint_report.applications_started(), 1);
    assert_eq!(endpoint_report.applications_end_of_stream(), 1);
    assert_eq!(endpoint_report.application_failures(), 0);
    assert_eq!(server_report.authenticated_started(), 1);
    assert_eq!(server_report.authenticated_completed(), 1);
    assert_eq!(server_report.authenticated_failed(), 0);
    observation.join().unwrap();
}

fn run_authenticated_stream_up_with_ordinary_stream_down(cross_parent: bool, downlink_first: bool) {
    let observation_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let observation_address = observation_listener.local_addr().unwrap();
    let observation =
        spawn_reality_observation_targets(observation_listener, if cross_parent { 2 } else { 1 });
    let reality_server = RealityServer::bind(
        &reality_server_plan(observation_address),
        observation_address,
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = reality_server.local_addr().unwrap();
    let public_key = reality_server.public_key();

    let cancellation = CancellationToken::new();
    let xhttp = native_xhttp_inbound(&serde_json::json!({
        "path": "/xhttp/",
        "mode": "stream-up"
    }));
    let (h2_report_sender, h2_report_receiver) = sync_mpsc::channel();
    let (completion_sender, completion_receiver) = sync_mpsc::channel();

    let (target_address, target) = spawn_target(CLIENT_PAYLOAD, TARGET_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = core(None, "direct");
    let vless_service = Arc::new(
        VlessTcpService::from_plans(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );
    let endpoint = spawn_endpoint_from_short_lived_runtime(
        &xhttp,
        vless_service,
        cancellation.clone(),
        completion_sender,
    );
    let connection_service = endpoint.handle();

    let server_cancellation = cancellation.clone();
    let server = thread::spawn(move || {
        reality_server
            .serve(
                RealityServerExecutionLimits::new(8, 2, Duration::from_millis(20)).unwrap(),
                &server_cancellation,
                move |_peer, session, _connection_cancellation| -> io::Result<()> {
                    let report = connection_service
                        .serve(session)
                        .map_err(io::Error::other)?;
                    h2_report_sender.send(report).map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "H2 report receiver closed")
                    })
                },
            )
            .unwrap()
    });

    let connect = || {
        let EstablishedRealityClient::RealityAuthenticated(client) = reality_connector(public_key)
            .connect(server_address, CancellationToken::new())
            .unwrap()
        else {
            panic!("valid Reality client unexpectedly used WebPKI fallback");
        };
        client
    };
    let packet = Bytes::from(plain_packet(
        &outbound(None),
        target_address.port(),
        CLIENT_PAYLOAD,
    ));
    let data = if cross_parent {
        assert!(
            downlink_first,
            "cross-parent stream-up fixture is downlink-first"
        );
        exchange_downlink_first_stream_up_across_parents(connect(), connect(), packet)
    } else {
        exchange_stream_up_with_ordinary_stream_down_same_parent(connect(), packet, downlink_first)
    };

    assert_exchange_result(calls.as_ref(), &data, target);

    let parent_count = if cross_parent { 2 } else { 1 };
    let reports = collect_h2_report_totals(&h2_report_receiver, parent_count);
    assert_eq!(reports.accepted, 2);
    assert_eq!(reports.legacy, 2);
    assert_eq!(reports.legacy_failures, 0);
    expect_application_end_of_stream(
        &completion_receiver,
        "paired Legacy application did not finish",
    );

    cancellation.cancel();
    let server_report = server.join().unwrap();
    let endpoint_report = endpoint.shutdown().unwrap();
    assert_completed_endpoint_and_server(&endpoint_report, &server_report, parent_count);
    observation.join().unwrap();
}

#[test]
fn authenticated_reality_h2_endpoint_pairs_official_stream_up_and_down() {
    run_authenticated_stream_up_with_ordinary_stream_down(false, false);
}

#[test]
fn authenticated_reality_h2_endpoint_pairs_downlink_first_stream_up_same_parent() {
    run_authenticated_stream_up_with_ordinary_stream_down(false, true);
}

#[test]
fn authenticated_reality_h2_endpoint_pairs_downlink_first_stream_up_across_parents() {
    run_authenticated_stream_up_with_ordinary_stream_down(true, true);
}

#[test]
fn authenticated_reality_h2_endpoint_pairs_downlink_first_packet_up_and_ordinary_stream_down() {
    run_authenticated_packet_up_with_ordinary_stream_down(false, true);
}

#[test]
fn authenticated_reality_h2_endpoint_pairs_packet_up_and_ordinary_stream_down_across_parents() {
    run_authenticated_packet_up_with_ordinary_stream_down(true, false);
}

fn end(direction: XhttpVlessDirection, completed_before_shutdown: bool) -> WorkerOutcome {
    WorkerOutcome::Direction {
        outcome: DirectionOutcome::End(direction),
        completed_before_shutdown,
    }
}

fn cancelled(direction: XhttpVlessDirection, completed_before_shutdown: bool) -> WorkerOutcome {
    WorkerOutcome::Direction {
        outcome: DirectionOutcome::Cancelled(direction),
        completed_before_shutdown,
    }
}

#[test]
fn teardown_cancellation_does_not_override_a_clean_first_eof() {
    assert_eq!(
        resolve_lifecycle(
            end(XhttpVlessDirection::Downlink, true),
            cancelled(XhttpVlessDirection::Uplink, false),
        )
        .unwrap(),
        XhttpVlessApplicationTermination::EndOfStream
    );
}

#[test]
fn independent_pre_shutdown_cancellation_remains_visible() {
    assert_eq!(
        resolve_lifecycle(
            cancelled(XhttpVlessDirection::Uplink, true),
            end(XhttpVlessDirection::Downlink, false),
        )
        .unwrap(),
        XhttpVlessApplicationTermination::Cancelled
    );
}

#[test]
fn unexpected_post_shutdown_failure_is_not_suppressed() {
    let error = resolve_lifecycle(
        end(XhttpVlessDirection::Uplink, true),
        WorkerOutcome::Direction {
            outcome: DirectionOutcome::Failed {
                direction: XhttpVlessDirection::Downlink,
                source: XhttpVlessDirectionError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected failure",
                )),
            },
            completed_before_shutdown: false,
        },
    )
    .unwrap_err();
    assert!(matches!(
        error,
        XhttpVlessApplicationError::Direction {
            direction: XhttpVlessDirection::Downlink,
            ..
        }
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn completed_legacy_downlink_wins_a_late_request_scope_cancellation() {
    let control = LegacySessionControl::new();
    let shutdown_started = Arc::new(AtomicBool::new(false));
    let relay_guard = ApplicationRelayGuard::new(control.clone(), Arc::clone(&shutdown_started));
    let (recorded_tx, recorded_rx) = sync_mpsc::sync_channel(1);
    let (release_tx, release_rx) = sync_mpsc::sync_channel(1);
    let worker_shutdown = Arc::clone(&shutdown_started);
    let mut downlink = tokio::task::spawn_blocking(move || {
        let completion = completed_direction(Ok(()), &worker_shutdown);
        recorded_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        completion
    });
    recorded_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    control.cancel();

    let release_shutdown = Arc::clone(&shutdown_started);
    let releaser = thread::spawn(move || {
        while !release_shutdown.load(Ordering::SeqCst) {
            thread::yield_now();
        }
        release_tx.send(()).unwrap();
    });
    let (result, cancelled) =
        await_preserved_legacy_downlink(&mut downlink, &control, &relay_guard).await;
    releaser.join().unwrap();

    let completion = result.unwrap();
    assert!(completion.result.is_ok());
    assert!(completion.completed_before_shutdown);
    assert!(
        !cancelled,
        "a request guard cancelled after the clean downlink terminal was recorded"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn abort_during_legacy_establishment_retires_session_and_unblocks_worker() {
    let cancellation = CancellationToken::new();
    let registry = XhttpSessionRegistry::spawn(cancellation.clone()).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = core(None, "direct");
    let service = Arc::new(
        VlessTcpService::from_plans(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NeverResolver,
            FailingDialer {
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );
    let (application, control) =
        XhttpH2LegacyApplication::pending_unified_for_test(&registry, "legacy-establishment");

    let (entered, pending) = oneshot::channel();
    let lifecycle = tokio::spawn(async move {
        let mut serving = std::pin::pin!(service.handle_xhttp_legacy_application(application));
        std::future::poll_fn(|cx| {
            assert!(serving.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        entered.send(()).unwrap();
        serving.await
    });
    timeout(Duration::from_secs(3), pending).await.unwrap().unwrap();
    assert!(!lifecycle.is_finished());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    lifecycle.abort();
    assert!(lifecycle.await.unwrap_err().is_cancelled());
    wait_for_session_count(&registry, 0).await;
    assert!(control.is_cancelled());
    cancellation.cancel();
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_downlink_cancellation_reclaims_a_silent_half_closed_relay() {
    let (target_address, uplink_closed, release, target_worker) =
        spawn_silent_target_after_uplink_half_close(CLIENT_PAYLOAD);
    let calls = Arc::new(AtomicUsize::new(0));
    let plan = core(None, "direct");
    let service = Arc::new(
        VlessTcpService::from_plans(
            &plan.inbounds()[0],
            plan.outbounds(),
            plan.routing(),
            NeverResolver,
            RecordingDialer {
                endpoint: target_address,
                calls: Arc::clone(&calls),
            },
            FirstAddress,
        )
        .unwrap(),
    );
    let packet = plain_packet(&outbound(None), target_address.port(), CLIENT_PAYLOAD);
    let (application, control) = XhttpH2LegacyApplication::for_test(packet.into());
    let lifecycle = tokio::spawn(service.handle_xhttp_legacy_application(application));

    timeout(Duration::from_secs(3), uplink_closed)
        .await
        .expect("target did not observe the clean Legacy uplink half-close")
        .unwrap();
    assert!(!lifecycle.is_finished());

    control.cancel();
    let termination = timeout(Duration::from_secs(2), lifecycle)
        .await
        .expect("cancelled Legacy downlink left its target read blocked")
        .unwrap()
        .unwrap();
    assert_eq!(termination, XhttpVlessApplicationTermination::Cancelled);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let _ = release.send(());
    target_worker.join().unwrap();
}
