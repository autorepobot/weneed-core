// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct native-connector controls. These do not test the H2 caller's trust gate.

#[cfg(test)]
#[path = "reality_client_native_io_tests.rs"]
mod io_controls;

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
#[cfg(test)]
use std::net::{Ipv6Addr, Shutdown};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::task::Wake;
#[cfg(test)]
use std::task::{Context, Waker};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
#[cfg(test)]
use rustls::StreamOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use weneed_config_adapter::{
    RealityPlan, RealityServerPlan, StreamSecurityPlan, parse_native_config_json,
};
#[cfg(test)]
use weneed_reality_server::RealityCertificateTemplate;
use weneed_reality_server::{RealityServerAuthenticator, RealityServerPolicy};
use weneed_reality_server_runtime::{AcceptedConnection, RealityServerAlpnProfile};
use weneed_reality_wire::RealityMldsa65Verifier;

use super::{CancellationToken, SocketAddr, io, Instant, RealityClientDeadlinePolicy, Arc, CryptoProvider, ServerCertVerifier, PlatformNetwork, RealityClientConnector, RealityClientConnectionFactory, ServerName, PlatformNetworkPurpose, IpAddr, PlatformCancellationSet, NativeRealityEstablished, ProtocolVersion, EstablishedRealityClient};
#[cfg(test)]
use super::{
    AsyncRead, AsyncWrite, ClientConnectionLifetime, ClientPhaseBudget,
    EstablishedRealityAsyncStream, NativePublicationProbe, PhysicalRealityClientConnection,
    PlatformNetworkError, RealityClientDeadlineError, RealityClientPhase,
    RealityClientRuntimeError,
};
use crate::{
    PlatformAddressFamily, PlatformNetworkCoverage, PlatformPolicyError, PlatformSocketDescriptor,
    PlatformSocketKind, PlatformSocketPolicy, PlatformSocketRef, RealityServer,
};

// The same public test material as tests/reality_client_lifecycle.rs.
pub const ORDINARY_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-root.der");
const ORDINARY_LEAF: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf.der");
const ORDINARY_KEY: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/ordinary-ecdsa-leaf-key.pkcs8.der");
const OTHER_ROOT: &[u8] =
    include_bytes!("../../../weneed-reality-wire/tests/fixtures/reality-ed25519.der");
const SERVER_PRIVATE_KEY: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
];
const SERVER_PRIVATE_KEY_ENCODED: &str = "EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg";
const SHORT_ID: [u8; 8] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
const MLDSA_SEED: [u8; 32] = [
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
];
pub const OBSERVATION_BOUND: Duration = Duration::from_secs(3);

pub struct Peer<T> {
    cancellation: CancellationToken,
    thread: Option<JoinHandle<T>>,
}

impl<T: Send + 'static> Peer<T> {
    pub fn spawn(run: impl FnOnce(CancellationToken) -> T + Send + 'static) -> Self {
        let cancellation = CancellationToken::new();
        let worker_cancellation = cancellation.clone();
        Self {
            cancellation,
            thread: Some(thread::spawn(move || run(worker_cancellation))),
        }
    }

    #[must_use]
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    #[must_use]
    /// # Panics
    ///
    /// Panics if the test fixture setup, synchronization primitive, or checked unwrap fails.
    pub fn join(mut self) -> T {
        self.thread.take().unwrap().join().unwrap()
    }
}

impl<T> Drop for Peer<T> {
    fn drop(&mut self) {
        self.cancellation.cancel();
        if let Some(worker) = self.thread.take() {
            // Error cleanup also joins the original owner. A timeout is never
            // substituted for successful peer completion in a passing test.
            let _ = worker.join();
        }
    }
}

#[must_use]
/// # Panics
///
/// Panics if the test fixture setup, synchronization primitive, or checked unwrap fails.
pub fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    (listener, address)
}

fn accept(listener: &TcpListener, cancellation: &CancellationToken) -> io::Result<TcpStream> {
    let deadline = Instant::now() + OBSERVATION_BOUND;
    loop {
        if cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                socket.set_read_timeout(Some(OBSERVATION_BOUND))?;
                socket.set_write_timeout(Some(OBSERVATION_BOUND))?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

fn read_client_hello(socket: &mut TcpStream) -> io::Result<usize> {
    let mut header = [0_u8; 5];
    socket.read_exact(&mut header)?;
    if header[0] != 22 {
        return Err(io::Error::other(
            "expected the actual TLS ClientHello record",
        ));
    }
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if length == 0 || length > 16 * 1024 {
        return Err(io::Error::other("unexpected ClientHello record size"));
    }
    let mut record = vec![0_u8; length];
    socket.read_exact(&mut record)?;
    if record[0] != 1 {
        return Err(io::Error::other("expected a ClientHello handshake"));
    }
    Ok(length + header.len())
}

fn drain_closed_socket(socket: &mut TcpStream) -> io::Result<usize> {
    let mut total = 0;
    let mut bytes = [0_u8; 4096];
    loop {
        match socket.read(&mut bytes) {
            Ok(0) => return Ok(total),
            Ok(read) => total += read,
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => return Ok(total),
            Err(error) => return Err(error),
        }
    }
}

#[must_use]
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn deadlines() -> RealityClientDeadlinePolicy {
    RealityClientDeadlinePolicy::new(
        Duration::from_secs(5),
        Duration::from_secs(2),
        Duration::from_secs(2),
        Duration::from_millis(20),
    )
    .unwrap()
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn verifier(root: &[u8]) -> Arc<dyn ServerCertVerifier> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(root.to_vec())).unwrap();
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .unwrap()
}

fn public_key() -> [u8; 32] {
    RealityServerAuthenticator::new(
        &SERVER_PRIVATE_KEY,
        RealityServerPolicy::new(vec!["www.microsoft.com".to_owned()], vec![SHORT_ID]),
    )
    .unwrap()
    .public_key()
}

#[must_use]
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn connector(
    key: [u8; 32],
    proof: Option<&[u8]>,
    policy: RealityClientDeadlinePolicy,
    platform: PlatformNetwork,
    root: &[u8],
) -> RealityClientConnector {
    let factory = match proof {
        Some(proof) => RealityClientConnectionFactory::new_with_mldsa65(
            [26, 6, 27],
            key,
            &SHORT_ID,
            provider(),
            verifier(root),
            Arc::new(RealityMldsa65Verifier::from_bytes(proof).unwrap()),
            Some(rustls::client::ClientHelloProfile::Chrome133),
        ),
        None => RealityClientConnectionFactory::new(
            [26, 6, 27],
            key,
            &SHORT_ID,
            provider(),
            verifier(root),
            Some(rustls::client::ClientHelloProfile::Chrome133),
        ),
    }
    .unwrap();
    RealityClientConnector::new_with_platform(
        factory,
        ServerName::try_from("www.microsoft.com")
            .unwrap()
            .to_owned(),
        policy,
        platform,
    )
}

fn ordinary_server(alpn: Option<&[u8]>) -> Arc<ServerConfig> {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ORDINARY_LEAF)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ORDINARY_KEY.to_vec())),
        )
        .unwrap();
    config.alpn_protocols = alpn.into_iter().map(<[u8]>::to_vec).collect();
    Arc::new(config)
}

/// # Panics
///
/// Panics if the test fixture setup, synchronization primitive, or checked unwrap fails.
pub fn large_observation_server_config() -> Arc<ServerConfig> {
    // Preserve the established Sync ML-DSA fixture's incompressible shape.
    // Its 3309-byte proof must fit the observed encrypted flight; increasing
    // handshake deadlines cannot make the ordinary small flight sufficient.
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

fn read_until_server_flight(
    server: &mut ServerConnection,
    socket: &mut TcpStream,
) -> io::Result<()> {
    while !server.wants_write() {
        if server.read_tls(socket)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        server.process_new_packets().map_err(io::Error::other)?;
    }
    Ok(())
}

fn base64url(input: &[u8]) -> String {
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

pub struct NativeRealityServerPlan(weneed_config_adapter::CoreConfigPlan);

impl std::ops::Deref for NativeRealityServerPlan {
    type Target = RealityServerPlan;

    fn deref(&self) -> &Self::Target {
        let StreamSecurityPlan::Reality(RealityPlan::Server(plan)) =
            self.0.inbounds()[0].stream().unwrap().security()
        else {
            panic!("expected server plan");
        };
        plan
    }
}

#[must_use]
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn reality_plan(target: SocketAddr, proof: bool) -> NativeRealityServerPlan {
    let mut settings = serde_json::json!({
        "dest": target.to_string(),
        "serverNames": ["www.microsoft.com"],
        "privateKey": SERVER_PRIVATE_KEY_ENCODED,
        "minClientVer": "26.6.27",
        "maxClientVer": "26.6.27",
        "maxTimeDiffSecs": 5,
        "shortIds": ["1020304050607080"]
    });
    if proof {
        settings["mldsa65Seed"] = serde_json::json!(base64url(&MLDSA_SEED));
    }
    NativeRealityServerPlan(
        parse_native_config_json(
            &serde_json::json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "in-reality",
                    "protocol": "vless",
                    "listen": {"address": "127.0.0.1", "port": 24433},
                    "settings": {"users": [{"uuid": "00000000-3412-4000-8000-000000000001"}]},
                    "security": {"type": "reality", "settings": settings}
                }],
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "route": {"final": "direct"}
            })
            .to_string(),
        )
        .unwrap(),
    )
}

#[must_use]
/// # Panics
///
/// Panics if the test fixture setup, synchronization primitive, or checked unwrap fails.
pub fn observation_peer(listener: TcpListener, server_has_proof: bool) -> Peer<io::Result<()>> {
    Peer::spawn(move |cancellation| {
        let large = server_has_proof.then(large_observation_server_config);
        let mut socket = accept(&listener, &cancellation)?;
        let config = large.unwrap_or_else(|| ordinary_server(Some(b"h2")));
        let mut server = ServerConnection::new(config).unwrap();
        read_until_server_flight(&mut server, &mut socket)?;
        while server.wants_write() {
            if server.write_tls(&mut socket)? == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
        socket.flush()?;
        drain_closed_socket(&mut socket)?;
        Ok(())
    })
}

#[derive(Default)]
pub struct RecordingPolicy {
    descriptors: Mutex<Vec<PlatformSocketDescriptor>>,
    deny: bool,
}

impl PlatformSocketPolicy for RecordingPolicy {
    fn protect(
        &self,
        descriptor: PlatformSocketDescriptor,
        socket: PlatformSocketRef<'_>,
    ) -> Result<(), PlatformPolicyError> {
        if let Ok(Some(address)) = socket.local_addr() {
            assert_eq!(address.port(), 0);
        }
        self.descriptors.lock().unwrap().push(descriptor);
        if self.deny {
            Err(PlatformPolicyError::Denied)
        } else {
            Ok(())
        }
    }
}

#[derive(Default)]
struct CountWake(AtomicUsize);

impl Wake for CountWake {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::Release);
    }
}

async fn reach_client_hello<F: Future>(
    future: std::pin::Pin<&mut F>,
    mut observed: oneshot::Receiver<usize>,
) -> usize {
    let mut future = future;
    tokio::select! {
        biased;
        result = &mut observed => result.unwrap(),
        _ = &mut future => panic!("connector terminated before the peer's real ClientHello barrier"),
        () = tokio::time::sleep(OBSERVATION_BOUND) => panic!("ClientHello barrier timed out"),
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_preflight_preserves_platform_and_authorities() {
    for cause in ["first", "second", "expired", "family", "policy"] {
        let recording = Arc::new(RecordingPolicy {
            deny: cause == "policy",
            ..RecordingPolicy::default()
        });
        let platform = PlatformNetwork::new(
            Arc::clone(&recording),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
        );
        let connector = connector(
            public_key(),
            None,
            deadlines(),
            platform.clone(),
            ORDINARY_ROOT,
        );
        let first = CancellationToken::new();
        let second = CancellationToken::new();
        match cause {
            "first" => first.cancel(),
            "second" => second.cancel(),
            _ => {}
        }
        let error = connector
            .connect_native(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
                (cause == "family").then_some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                (cause == "expired").then(Instant::now),
                PlatformCancellationSet::from_tokens([first, second]),
            )
            .await
            .unwrap_err();
        match cause {
            "first" | "second" => assert!(matches!(
                error,
                RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Cancelled {
                    phase: RealityClientPhase::TcpDial
                })
            )),
            "expired" => assert!(matches!(
                error,
                RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Expired {
                    phase: RealityClientPhase::TcpDial
                })
            )),
            "family" => assert!(matches!(
                error,
                RealityClientRuntimeError::Platform(PlatformNetworkError::SourceFamilyMismatch)
            )),
            "policy" => assert!(matches!(
                error,
                RealityClientRuntimeError::Platform(PlatformNetworkError::PolicyDenied {
                    reason: PlatformPolicyError::Denied
                })
            )),
            _ => unreachable!(),
        }
        let report = platform.report();
        assert_eq!(report.sockets_created(), usize::from(cause == "policy"));
        assert_eq!(report.connects_started(), 0);
        assert_eq!(report.connects_completed(), 0);
        assert_eq!(
            recording.descriptors.lock().unwrap().len(),
            usize::from(cause == "policy")
        );
    }
}

async fn authenticated_roundtrip(
    profile: RealityServerAlpnProfile,
    expected_alpn: Option<&[u8]>,
    proof: bool,
    verify: bool,
) {
    authenticated_roundtrip_for_profile(None, profile, expected_alpn, proof, verify, true).await;
}

fn configured_connector(
    fingerprint: &str,
    key: [u8; 32],
    proof: Option<&[u8]>,
    short_id: &str,
    platform: PlatformNetwork,
    alpn: &[&[u8]],
) -> RealityClientConnector {
    let mut settings = serde_json::json!({
        "fingerprint": fingerprint,
        "serverName": "www.microsoft.com",
        "publicKey": base64url(&key),
        "shortId": short_id,
        "clientVer": "26.6.27"
    });
    if let Some(proof) = proof {
        settings["mldsa65Verify"] = serde_json::json!(base64url(proof));
    }
    let core = parse_native_config_json(
        &serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 24434},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{
                "tag": "out-reality",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "settings": {"uuid": "00000000-3412-4000-8000-000000000001"},
                "security": {"type": "reality", "settings": settings}
            }],
            "route": {"final": "out-reality"}
        })
        .to_string(),
    )
    .unwrap();
    let StreamSecurityPlan::Reality(RealityPlan::Client(plan)) =
        core.outbounds()[0].stream().unwrap().security()
    else {
        panic!("client plan");
    };
    RealityClientConnector::from_plan_with_platform_and_alpn(
        plan,
        [26, 6, 27],
        provider(),
        verifier(ORDINARY_ROOT),
        deadlines(),
        platform,
        alpn,
    )
    .unwrap()
}

fn next_non_ephemeral_port() -> u16 {
    const START: u16 = 5000;
    const SPAN: u16 = 4500;
    static CURSOR: OnceLock<AtomicU16> = OnceLock::new();
    let cursor = CURSOR.get_or_init(|| {
        let seed = u16::try_from(std::process::id() % u32::from(SPAN)).unwrap_or(0);
        AtomicU16::new(seed)
    });
    let offset = cursor.fetch_add(1, Ordering::Relaxed) % SPAN;
    START + offset
}

fn bind_rebindable_listener() -> (TcpListener, SocketAddr) {
    for _ in 0..512 {
        let port = next_non_ephemeral_port();
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            let address = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            return (listener, address);
        }
    }
    listener()
}

fn bind_rebindable_reality_server(
    plan: &RealityServerPlan,
    target_address: SocketAddr,
    profile: RealityServerAlpnProfile,
) -> RealityServer {
    for _ in 0..512 {
        let port = next_non_ephemeral_port();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        if let Ok(server) = RealityServer::bind_with_alpn_profile(plan, target_address, addr, profile)
        {
            return server;
        }
    }
    RealityServer::bind_with_alpn_profile(
        plan,
        target_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        profile,
    )
    .unwrap()
}

#[allow(
    clippy::too_many_lines,
    reason = "keep both existing connector modes, authentication proof and joined peer cleanup in one fixture transaction"
)]
async fn authenticated_roundtrip_for_profile(
    fingerprint: Option<&str>,
    profile: RealityServerAlpnProfile,
    expected_alpn: Option<&[u8]>,
    proof: bool,
    verify: bool,
    native: bool,
) {
    let (target_listener, target_address) = bind_rebindable_listener();
    let target = observation_peer(target_listener, proof);
    let mut server = bind_rebindable_reality_server(
        &reality_plan(target_address, proof),
        target_address,
        profile,
    );
    let address = server.local_addr().unwrap();
    let key = server.public_key();
    let verify_key = server.mldsa65_verify_key().map(<[u8]>::to_vec);
    let peer = Peer::spawn(move |cancellation| -> io::Result<()> {
        let accepted = server.accept(cancellation).map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(mut session) =
            accepted.handshake().map_err(io::Error::other)?
        else {
            return Err(io::Error::other("valid Reality client fell back"));
        };
        let mut bytes = [0_u8; 4];
        session.read_exact(&mut bytes)?;
        if bytes != *b"ping" {
            return Err(io::Error::other("roundtrip payload changed"));
        }
        session.write_all(b"pong")?;
        session.flush()?;
        let mut tail = [0_u8; 1];
        if session.read(&mut tail)? != 0 {
            return Err(io::Error::other("unexpected application tail"));
        }
        Ok(())
    });
    let recording = Arc::new(RecordingPolicy::default());
    let platform = PlatformNetwork::new(
        Arc::clone(&recording),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::RealityTcp),
    );
    let proof_key = if verify { verify_key.as_deref() } else { None };
    let connector = fingerprint.map_or_else(
        || connector(key, proof_key, deadlines(), platform.clone(), ORDINARY_ROOT),
        |fingerprint| {
            configured_connector(
                fingerprint,
                key,
                proof_key,
                "1020304050607080",
                platform.clone(),
                &[b"h2"],
            )
        },
    );
    if native {
        let established = connector
            .connect_native(
                address,
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                None,
                PlatformCancellationSet::single(CancellationToken::new()),
            )
            .await;
        let NativeRealityEstablished::RealityAuthenticated(mut stream) = established.unwrap()
        else {
            panic!("expected authenticated Reality");
        };
        assert_eq!(
            stream.negotiated_protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(stream.negotiated_alpn(), expected_alpn);
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0_u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, *b"pong");
        assert!(
            stream.direct_control_if_available().unwrap().is_some(),
            "authenticated Rustls Reality stream must yield Some(RealityDirectControl)"
        );
        stream.shutdown().await.unwrap();
        drop(stream);
    } else {
        let established = connector
            .connect_with_context(
                address,
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                None,
                CancellationToken::new(),
            )
            .unwrap();
        let EstablishedRealityClient::RealityAuthenticated(mut stream) = established else {
            panic!("expected authenticated Reality");
        };
        assert_eq!(
            stream.connection.connection().protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(stream.negotiated_alpn(), expected_alpn);
        std::io::Write::write_all(&mut stream, b"ping").unwrap();
        std::io::Write::flush(&mut stream).unwrap();
        let mut reply = [0; 4];
        std::io::Read::read_exact(&mut stream, &mut reply).unwrap();
        assert_eq!(reply, *b"pong");
        stream.close_write().unwrap();
        drop(stream);
    }
    peer.join().unwrap();
    target.join().unwrap();
    let report = platform.report();
    assert_eq!(
        (
            report.sockets_created(),
            report.sockets_bound(),
            report.connects_started(),
            report.connects_completed()
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(report.failures(), 0);
    let descriptors = recording.descriptors.lock().unwrap();
    assert_eq!(descriptors.len(), 1);
    assert_eq!(descriptors[0].purpose(), PlatformNetworkPurpose::RealityTcp);
    assert_eq!(descriptors[0].kind(), PlatformSocketKind::Tcp);
    assert_eq!(descriptors[0].family(), PlatformAddressFamily::Ipv4);
    assert!(TcpListener::bind(address).is_ok());
    assert!(TcpListener::bind(target_address).is_ok());
}

#[cfg(test)]
#[path = "reality_fixed_h1_tests.rs"]
mod fixed_h1;

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn configured_reality_profiles_authenticate_sync_native_and_mldsa_from_json() {
    for fingerprint in ["rustls", "chrome", "firefox", "safari"] {
        for native in [false, true] {
            for (proof, verify) in [(false, false), (true, true), (true, false)] {
                authenticated_roundtrip_for_profile(
                    Some(fingerprint),
                    RealityServerAlpnProfile::H2,
                    Some(b"h2"),
                    proof,
                    verify,
                    native,
                )
                .await;
                eprintln!(
                    "REALITY_PROFILE_ROUNDTRIP fingerprint={fingerprint} native={native} server_mldsa={proof} client_verify={verify} bytes=ping/pong joined=true"
                );
            }
        }
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_authenticated_roundtrip_preserves_alpn_and_single_socket() {
    for (profile, alpn) in [
        (RealityServerAlpnProfile::None, None),
        (RealityServerAlpnProfile::H2, Some(&b"h2"[..])),
        (RealityServerAlpnProfile::Http1, Some(&b"http/1.1"[..])),
    ] {
        authenticated_roundtrip(profile, alpn, false, false).await;
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_mldsa_proof_and_legacy_compatibility() {
    for verify in [true, false] {
        authenticated_roundtrip(RealityServerAlpnProfile::H2, Some(b"h2"), true, verify).await;
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_rejects_wrong_and_missing_mldsa_proofs() {
    for proof_present in [true, false] {
        let (target_listener, target_address) = listener();
        let target = observation_peer(target_listener, proof_present);
        let mut server = RealityServer::bind(
            &reality_plan(target_address, proof_present),
            target_address,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let key = server.public_key();
        let expected = RealityCertificateTemplate::generate_with_mldsa65_seed(if proof_present {
            &[0x42; 32]
        } else {
            &MLDSA_SEED
        })
        .unwrap();
        let connector = connector(
            key,
            expected.mldsa65_verify_key(),
            deadlines(),
            PlatformNetwork::default(),
            ORDINARY_ROOT,
        );
        let peer = Peer::spawn(move |cancellation| {
            match server.accept(cancellation).unwrap().handshake() {
                Err(
                    weneed_reality_server_runtime::RuntimeError::UnexpectedEof(_)
                    | weneed_reality_server_runtime::RuntimeError::Rustls(_),
                ) => true,
                Err(weneed_reality_server_runtime::RuntimeError::Io { source, .. }) => matches!(
                    source.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                ),
                _ => false,
            }
        });
        let error = connector
            .connect_native(
                address,
                None,
                None,
                PlatformCancellationSet::single(CancellationToken::new()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, RealityClientRuntimeError::Tls(_)),
            "proof_present={proof_present}: {error:?}"
        );
        assert!(peer.join());
        target.join().unwrap();
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn configured_reality_profiles_reject_wrong_and_missing_mldsa_sync_and_native() {
    for fingerprint in ["rustls", "chrome", "firefox", "safari"] {
        for native in [false, true] {
            for proof_present in [true, false] {
                let (target_listener, target_address) = listener();
                let target = observation_peer(target_listener, proof_present);
                let mut server = RealityServer::bind(
                    &reality_plan(target_address, proof_present),
                    target_address,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                )
                .unwrap();
                let address = server.local_addr().unwrap();
                let expected =
                    RealityCertificateTemplate::generate_with_mldsa65_seed(if proof_present {
                        &[0x42; 32]
                    } else {
                        &MLDSA_SEED
                    })
                    .unwrap();
                let connector = configured_connector(
                    fingerprint,
                    server.public_key(),
                    expected.mldsa65_verify_key(),
                    "1020304050607080",
                    PlatformNetwork::default(),
                    &[b"h2"],
                );
                let peer = Peer::spawn(move |cancellation| {
                    match server.accept(cancellation).unwrap().handshake() {
                        Err(
                            weneed_reality_server_runtime::RuntimeError::UnexpectedEof(_)
                            | weneed_reality_server_runtime::RuntimeError::Rustls(_),
                        ) => true,
                        Err(weneed_reality_server_runtime::RuntimeError::Io { source, .. }) => {
                            matches!(
                                source.kind(),
                                io::ErrorKind::UnexpectedEof
                                    | io::ErrorKind::ConnectionReset
                                    | io::ErrorKind::ConnectionAborted
                            )
                        }
                        _ => false,
                    }
                });
                let error = if native {
                    connector
                        .connect_native(
                            address,
                            None,
                            None,
                            PlatformCancellationSet::single(CancellationToken::new()),
                        )
                        .await
                        .unwrap_err()
                } else {
                    connector
                        .connect(address, CancellationToken::new())
                        .unwrap_err()
                };
                assert!(
                    matches!(error, RealityClientRuntimeError::Tls(_)),
                    "fingerprint={fingerprint} native={native} proof_present={proof_present}: {error:?}"
                );
                assert!(peer.join());
                target.join().unwrap();
                assert!(TcpListener::bind(address).is_ok());
                assert!(TcpListener::bind(target_address).is_ok());
            }
        }
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_tls_read_pending_cancel_wakes_each_authority() {
    for cancelled_index in 0..2 {
        let (listener, address) = listener();
        let (observed_tx, observed_rx) = oneshot::channel();
        let peer = Peer::spawn(move |cancellation| -> io::Result<usize> {
            let mut socket = accept(&listener, &cancellation)?;
            let hello = read_client_hello(&mut socket)?;
            let _ = observed_tx.send(hello);
            drain_closed_socket(&mut socket)
        });
        let platform = PlatformNetwork::default();
        let connector = connector(
            public_key(),
            None,
            deadlines(),
            platform.clone(),
            ORDINARY_ROOT,
        );
        let tokens = [CancellationToken::new(), CancellationToken::new()];
        let mut connect = Box::pin(connector.connect_native(
            address,
            None,
            None,
            PlatformCancellationSet::from_tokens(tokens.clone()),
        ));
        assert!(reach_client_hello(connect.as_mut(), observed_rx).await > 5);
        let wake = Arc::new(CountWake::default());
        let waker = Waker::from(Arc::clone(&wake));
        assert!(
            connect
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        let before = wake.0.load(Ordering::Acquire);
        tokens[cancelled_index].cancel();
        assert!(
            wake.0.load(Ordering::Acquire) > before,
            "the actual authority must wake the Pending future"
        );
        let error = tokio::time::timeout(OBSERVATION_BOUND, connect)
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            error,
            RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Cancelled {
                phase: RealityClientPhase::TlsHandshake
            })
        ));
        peer.join().unwrap();
        assert_eq!(platform.report().sockets_created(), 1);
        assert_eq!(platform.report().connects_completed(), 1);
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_total_phase_and_outer_deadlines_do_not_refresh() {
    for cause in ["total", "phase", "outer"] {
        let (listener, address) = listener();
        let (observed_tx, observed_rx) = oneshot::channel();
        let fragments = Arc::new(AtomicUsize::new(0));
        let sent = Arc::clone(&fragments);
        let peer = Peer::spawn(move |cancellation| -> io::Result<()> {
            let mut socket = accept(&listener, &cancellation)?;
            let mut server = ServerConnection::new(ordinary_server(Some(b"h2"))).unwrap();
            read_until_server_flight(&mut server, &mut socket)?;
            let mut flight = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut flight)?;
            }
            let _ = observed_tx.send(flight.len());
            // Real, valid TLS bytes keep arriving without completing a flight.
            // Both counters and expiry remain on the original connection.
            for byte in flight.into_iter().take(16) {
                if socket.write_all(&[byte]).is_err() {
                    break;
                }
                sent.fetch_add(1, Ordering::Release);
                thread::sleep(Duration::from_millis(80));
            }
            // This incomplete handshake is dropped at its original deadline.
            // Windows may report that transport close as ConnectionAborted
            // (10053); this test does not require a graceful TLS close.
            if let Err(error) = drain_closed_socket(&mut socket)
                && error.kind() != io::ErrorKind::ConnectionAborted
            {
                return Err(error);
            }
            Ok(())
        });
        let short = Duration::from_millis(600);
        let policy = RealityClientDeadlinePolicy::new(
            if cause == "total" {
                short
            } else {
                Duration::from_secs(4)
            },
            Duration::from_secs(3),
            if cause == "phase" {
                short
            } else {
                Duration::from_secs(3)
            },
            Duration::from_millis(10),
        )
        .unwrap();
        let connector = connector(
            public_key(),
            None,
            policy,
            PlatformNetwork::default(),
            ORDINARY_ROOT,
        );
        let started = Instant::now();
        let outer = (cause == "outer").then_some(started + short);
        let mut connect = Box::pin(connector.connect_native(
            address,
            None,
            outer,
            PlatformCancellationSet::single(CancellationToken::new()),
        ));
        assert!(reach_client_hello(connect.as_mut(), observed_rx).await > 16);
        let error = tokio::time::timeout(OBSERVATION_BOUND, connect)
            .await
            .unwrap()
            .unwrap_err();
        let elapsed = started.elapsed();
        let progress_at_expiry = fragments.load(Ordering::Acquire);
        peer.join().unwrap();
        assert!(
            matches!(
                error,
                RealityClientRuntimeError::Deadline(RealityClientDeadlineError::Expired {
                    phase: RealityClientPhase::TlsHandshake
                })
            ),
            "{cause}: {error:?}"
        );
        assert!(
            (2..16).contains(&progress_at_expiry),
            "the absolute deadline must expire during the paced flight, before all 16 fragments; observed={progress_at_expiry}"
        );
        assert!(
            elapsed >= short && elapsed < Duration::from_millis(2500),
            "{cause}: {elapsed:?}"
        );
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_bad_record_and_eof_keep_typed_errors() {
    for malformed in [true, false] {
        let (listener, address) = listener();
        let peer = Peer::spawn(move |cancellation| -> io::Result<()> {
            let mut socket = accept(&listener, &cancellation)?;
            read_client_hello(&mut socket)?;
            if malformed {
                socket.write_all(&[0xff, 3, 3, 0, 1, 0])?;
                drain_closed_socket(&mut socket)?;
            } else {
                // FIN before dropping the read half avoids turning unread
                // compatibility TLS bytes into a TCP reset instead of EOF.
                socket.shutdown(Shutdown::Write)?;
                drain_closed_socket(&mut socket)?;
            }
            Ok(())
        });
        let connector = connector(
            public_key(),
            None,
            deadlines(),
            PlatformNetwork::default(),
            ORDINARY_ROOT,
        );
        let error = connector
            .connect_native(
                address,
                None,
                None,
                PlatformCancellationSet::single(CancellationToken::new()),
            )
            .await
            .unwrap_err();
        peer.join().unwrap();
        if malformed {
            assert!(
                matches!(error, RealityClientRuntimeError::Tls(_)),
                "{error:?}"
            );
        } else {
            assert!(
                matches!(error, RealityClientRuntimeError::UnexpectedHandshakeEof),
                "{error:?}"
            );
        }
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_strict_webpki_fallback_sends_no_application_bytes() {
    for alpn in [None, Some(&b"h2"[..]), Some(&b"http/1.1"[..])] {
        let (listener, address) = listener();
        let config = ordinary_server(alpn);
        let (handshake_finished, handshake_observed) = oneshot::channel();
        let peer = Peer::spawn(
            move |cancellation| -> io::Result<(bool, usize, Option<io::ErrorKind>, Option<i32>)> {
                let stage_error = |stage: &'static str, error: io::Error| {
                    io::Error::new(
                        error.kind(),
                        format!(
                            "fallback peer stage={stage}, raw_os_error={:?}: {error}",
                            error.raw_os_error()
                        ),
                    )
                };
                let mut socket = accept(&listener, &cancellation)
                    .map_err(|error| stage_error("accept", error))?;
                let mut connection = ServerConnection::new(config).unwrap();
                while connection.is_handshaking() {
                    connection
                        .complete_io(&mut socket)
                        .map_err(|error| stage_error("handshake", error))?;
                }
                // Client-ready does not prove the peer processed Client Finished.
                // Keep the client socket alive until that separate fact is known.
                let _ = handshake_finished.send(());
                let mut stream = StreamOwned::new(connection, socket);
                let mut bytes = [0_u8; 1];
                let (received, close_kind, raw_os_error) = match stream.read(&mut bytes) {
                    Ok(read) => (read, None, None),
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof
                                | io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        // Only the read after confirmed handshake accepts a
                        // peer-visible transport close; retain its exact origin.
                        (0, Some(error.kind()), error.raw_os_error())
                    }
                    Err(error) => return Err(stage_error("post-handshake-read", error)),
                };
                Ok((
                    !stream.conn.is_handshaking(),
                    received,
                    close_kind,
                    raw_os_error,
                ))
            },
        );
        let connector = connector(
            public_key(),
            None,
            deadlines(),
            PlatformNetwork::default(),
            ORDINARY_ROOT,
        );
        let established = connector
            .connect_native(
                address,
                None,
                None,
                PlatformCancellationSet::single(CancellationToken::new()),
            )
            .await
            .unwrap();
        let NativeRealityEstablished::WebPkiFallback(stream) = established else {
            panic!("ordinary strict certificate must remain fallback");
        };
        assert_eq!(
            stream.negotiated_protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(stream.negotiated_alpn(), alpn);
        // Connector-only assertion: no application writer is ever invoked.
        let peer_handshake = tokio::time::timeout(OBSERVATION_BOUND, handshake_observed).await;
        drop(stream);
        let closed = peer.join();
        eprintln!(
            "NATIVE_REALITY_FALLBACK_PEER alpn={alpn:?} handshake_gate={peer_handshake:?} post_handshake_close={closed:?}"
        );
        assert!(
            matches!(peer_handshake, Ok(Ok(()))),
            "peer handshake did not complete; {closed:?}"
        );
        let (handshake_complete, application_bytes, _, _) = closed.unwrap();
        assert!(handshake_complete);
        assert_eq!(application_bytes, 0);
    }
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_untrusted_fallback_is_rejected() {
    let (listener, address) = listener();
    let peer = Peer::spawn(move |cancellation| -> io::Result<bool> {
        let mut socket = accept(&listener, &cancellation)?;
        let mut connection = ServerConnection::new(ordinary_server(Some(b"h2"))).unwrap();
        while connection.is_handshaking() {
            if let Err(error) = connection.complete_io(&mut socket) {
                return if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::InvalidData
                ) {
                    Ok(true)
                } else {
                    Err(error)
                };
            }
        }
        Ok(false)
    });
    let connector = connector(
        public_key(),
        None,
        deadlines(),
        PlatformNetwork::default(),
        OTHER_ROOT,
    );
    let error = connector
        .connect_native(
            address,
            None,
            None,
            PlatformCancellationSet::single(CancellationToken::new()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, RealityClientRuntimeError::Tls(_)),
        "{error:?}"
    );
    assert!(peer.join().unwrap());
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_pending_drop_closes_owned_socket() {
    let (listener, address) = listener();
    let (observed_tx, observed_rx) = oneshot::channel();
    let peer = Peer::spawn(move |cancellation| -> io::Result<usize> {
        let mut socket = accept(&listener, &cancellation)?;
        let hello = read_client_hello(&mut socket)?;
        let _ = observed_tx.send(hello);
        drain_closed_socket(&mut socket)
    });
    let platform = PlatformNetwork::default();
    let connector = connector(
        public_key(),
        None,
        deadlines(),
        platform.clone(),
        ORDINARY_ROOT,
    );
    let tokens = [CancellationToken::new(), CancellationToken::new()];
    let mut connect = Box::pin(connector.connect_native(
        address,
        None,
        None,
        PlatformCancellationSet::from_tokens(tokens.clone()),
    ));
    assert!(reach_client_hello(connect.as_mut(), observed_rx).await > 5);
    let wake = Arc::new(CountWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    assert!(
        connect
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    drop(connect);
    peer.join().unwrap();
    let before = wake.0.load(Ordering::Acquire);
    tokens[0].cancel();
    tokens[1].cancel();
    assert_eq!(
        wake.0.load(Ordering::Acquire),
        before,
        "dropped cancellation futures must unregister their wake subscriptions"
    );
    assert_eq!(platform.report().sockets_created(), 1);
    assert_eq!(platform.report().connects_completed(), 1);
}

#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_upload_close_notify_delayed_reply_survives_beyond_one_second() {
    let (target_listener, target_address) = listener();
    let target = observation_peer(target_listener, false);
    let mut server = RealityServer::bind_with_alpn_profile(
        &reality_plan(target_address, false),
        target_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let key = server.public_key();
    let peer = Peer::spawn(move |cancellation| -> io::Result<()> {
        let accepted = server
            .accept(cancellation.clone())
            .map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(session) =
            accepted.handshake().map_err(io::Error::other)?
        else {
            return Err(io::Error::other("valid Reality client fell back"));
        };
        let mut session =
            session.with_cancellation_poll(cancellation, Duration::from_millis(20))?;
        let mut ping = [0_u8; 4];
        session.read_exact(&mut ping)?;
        if ping != *b"ping" {
            return Err(io::Error::other("upload payload changed"));
        }
        let mut eof = [0_u8; 1];
        if session.read(&mut eof)? != 0 {
            return Err(io::Error::other(
                "client close_notify did not arrive as EOF",
            ));
        }
        thread::sleep(Duration::from_millis(1200));
        session.write_all(b"pong")?;
        session.flush()?;
        session.close_write()
    });
    let platform = PlatformNetwork::default();
    let connector = connector(key, None, deadlines(), platform, ORDINARY_ROOT);
    let established = connector
        .connect_native(
            address,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            PlatformCancellationSet::single(CancellationToken::new()),
        )
        .await;
    let NativeRealityEstablished::RealityAuthenticated(mut stream) = established.unwrap() else {
        panic!("expected authenticated Reality");
    };
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    let started = std::time::Instant::now();
    let mut reply = [0_u8; 4];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, *b"pong");
    assert!(started.elapsed() >= Duration::from_millis(1200));
    let mut eof = [0_u8; 1];
    assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
    drop(stream);
    peer.join().unwrap();
    target.join().unwrap();
}
#[cfg(test)]
#[tokio::test(flavor = "current_thread")]
async fn native_reality_download_close_notify_delayed_upload_survives_beyond_one_second() {
    let (target_listener, target_address) = listener();
    let target = observation_peer(target_listener, false);
    let mut server = RealityServer::bind_with_alpn_profile(
        &reality_plan(target_address, false),
        target_address,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RealityServerAlpnProfile::None,
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let key = server.public_key();
    let peer = Peer::spawn(move |cancellation| -> io::Result<()> {
        let accepted = server
            .accept(cancellation.clone())
            .map_err(io::Error::other)?;
        let AcceptedConnection::Authenticated(session) =
            accepted.handshake().map_err(io::Error::other)?
        else {
            return Err(io::Error::other("valid Reality client fell back"));
        };
        let mut session =
            session.with_cancellation_poll(cancellation, Duration::from_millis(20))?;
        session.write_all(b"down")?;
        session.flush()?;
        session.close_write()?;
        let mut tail = [0_u8; 4];
        session.read_exact(&mut tail)?;
        if tail != *b"tail" {
            return Err(io::Error::other(
                "delayed upload after close_notify changed",
            ));
        }
        Ok(())
    });
    let platform = PlatformNetwork::default();
    let connector = connector(key, None, deadlines(), platform, ORDINARY_ROOT);
    let established = connector
        .connect_native(
            address,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            PlatformCancellationSet::single(CancellationToken::new()),
        )
        .await;
    let NativeRealityEstablished::RealityAuthenticated(mut stream) = established.unwrap() else {
        panic!("expected authenticated Reality");
    };
    let mut down = [0_u8; 4];
    stream.read_exact(&mut down).await.unwrap();
    assert_eq!(down, *b"down");
    let mut eof = [0_u8; 1];
    assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
    thread::sleep(Duration::from_millis(1200));
    stream.write_all(b"tail").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
    peer.join().unwrap();
    target.join().unwrap();
}

#[cfg(test)]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end REALITY session_id version test builds full native JSON fixtures"
)]
#[tokio::test(flavor = "current_thread")]
async fn native_client_plan_overrides_session_id_version_and_defaults_to_1_8_1() {
    fn strict_server_plan(
        target: SocketAddr,
        min_ver: &str,
        max_ver: &str,
    ) -> NativeRealityServerPlan {
        NativeRealityServerPlan(
            parse_native_config_json(
                &serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "in-reality",
                        "protocol": "vless",
                        "listen": {"address": "127.0.0.1", "port": 24435},
                        "settings": {"users": [{"uuid": "00000000-3412-4000-8000-000000000001"}]},
                        "security": {
                            "type": "reality",
                            "settings": {
                                "dest": target.to_string(),
                                "serverNames": ["www.microsoft.com"],
                                "privateKey": SERVER_PRIVATE_KEY_ENCODED,
                                "minClientVer": min_ver,
                                "maxClientVer": max_ver,
                                "maxTimeDiffSecs": 5,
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

    fn parse_native_vless_client(
        ver: Option<&str>,
        encoded_pub: &str,
    ) -> weneed_config_adapter::RealityClientPlan {
        let ver_field = ver.map_or_else(String::new, |v| format!(r#","clientVer":"{v}""#));
        let cfg = format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{"tag": "s", "protocol": "socks", "listen": {{"address": "127.0.0.1", "port": 1080}}, "settings": {{"versions": ["5"], "udpRelay": false}}}}],
                "outbound": [{{
                    "tag": "v", "protocol": "vless",
                    "server": {{"address": "127.0.0.1", "port": 443}},
                    "security": {{"type": "reality", "settings": {{
                        "serverName": "www.microsoft.com",
                        "publicKey": "{encoded_pub}",
                        "shortId": "1020304050607080"{ver_field}
                    }}}},
                    "settings": {{"uuid": "1b7e5c31-9811-40d4-94a3-702c27622222"}}
                }}],
                "route": {{"final": "v"}}
            }}"#
        );
        let core = parse_native_config_json(&cfg).unwrap();
        let StreamSecurityPlan::Reality(RealityPlan::Client(cli)) = core.outbounds()[0].stream().unwrap().security() else {
            panic!("expected reality client");
        };
        cli.clone()
    }

    for (client_ver_opt, min_v, max_v, expect_auth) in [
        (None, "1.8.1", "1.8.1", true),
        (None, "26.3.27", "26.3.27", false),
        (Some("26.3.27"), "26.3.27", "26.3.27", true),
    ] {
        let (target_listener, target_address) = listener();
        let target = observation_peer(target_listener, false);
        let mut server = RealityServer::bind_with_alpn_profile(
            &strict_server_plan(target_address, min_v, max_v),
            target_address,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RealityServerAlpnProfile::None,
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let encoded_pub = base64url(&server.public_key());
        let native_cli = parse_native_vless_client(client_ver_opt, &encoded_pub);
        if client_ver_opt.is_none() {
            assert_eq!(native_cli.client_version(), Some([1, 8, 1]));
        }

        let peer = Peer::spawn(move |cancellation| -> io::Result<bool> {
            let accepted = server.accept(cancellation).map_err(io::Error::other)?;
            match accepted.handshake().map_err(io::Error::other)? {
                AcceptedConnection::Authenticated(_) => Ok(true),
                AcceptedConnection::Fallback(fallback) => {
                    let _ = fallback.relay();
                    Ok(false)
                }
            }
        });
        let connector = RealityClientConnector::from_plan_with_platform_and_alpn(
            &native_cli,
            [26, 6, 27],
            provider(),
            verifier(ORDINARY_ROOT),
            deadlines(),
            PlatformNetwork::default(),
            &[b"h2"],
        )
        .unwrap();
        let established = connector
            .connect_native(
                address,
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                None,
                PlatformCancellationSet::single(CancellationToken::new()),
            )
            .await
            .unwrap();
        let got_auth = matches!(established, NativeRealityEstablished::RealityAuthenticated(_));
        drop(established);
        let srv_auth = peer.join().unwrap();
        target.join().unwrap();
        assert_eq!(got_auth, expect_auth, "ver={client_ver_opt:?} min={min_v} max={max_v}");
        assert_eq!(srv_auth, expect_auth, "server auth mismatch ver={client_ver_opt:?}");
    }
}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
async fn assert_reality_tfo_roundtrip(
    established: NativeRealityEstablished<weneed_platform_net::PlatformTcpStream>,
    expect_tfo_on_windows: bool,
) {
    let NativeRealityEstablished::RealityAuthenticated(mut stream) = established else {
        panic!("expected RealityAuthenticated");
    };
    assert!(stream.inner_ref().is_connected());
    #[cfg(windows)]
    assert_eq!(
        stream.inner_ref().used_tfo_syn_data(),
        expect_tfo_on_windows,
        "unexpected Windows TFO SYN+data state"
    );
    #[cfg(not(windows))]
    let _ = expect_tfo_on_windows;
    stream.write_all(b"hello-reality-tfo").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0_u8; 15];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ack-reality-tfo");
}

#[cfg(all(test, feature = "experimental-vless-raw-async"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reality_client_connect_native_platform_uses_tfo_for_client_hello() {
    let platform = PlatformNetwork::default().with_outbound_dial(
        weneed_platform_net::platform_network::OutboundDialConfig {
            tcp_fast_open: Some(true),
            ..Default::default()
        },
    );
    let scope = platform.network_authority().resolver_scope();

    for mode in 0_u8..3 {
        let (target_listener, target_address) = listener();
        let target = observation_peer(target_listener, false);
        let mut server = RealityServer::bind_with_alpn_profile(
            &reality_plan(target_address, false),
            target_address,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            RealityServerAlpnProfile::H2,
        )
        .unwrap();
        let address = server.local_addr().unwrap();
        let server_key = server.public_key();
        let peer = Peer::spawn(move |cancellation| -> io::Result<()> {
            let accepted = server.accept(cancellation).map_err(io::Error::other)?;
            let AcceptedConnection::Authenticated(mut stream) =
                accepted.handshake().map_err(io::Error::other)?
            else {
                return Err(io::Error::other("expected authenticated REALITY peer"));
            };
            let mut req = [0_u8; 17];
            stream.read_exact(&mut req)?;
            assert_eq!(&req, b"hello-reality-tfo");
            stream.write_all(b"ack-reality-tfo")?;
            stream.flush()?;
            Ok(())
        });

        let connector = connector(server_key, None, deadlines(), platform.clone(), ORDINARY_ROOT);
        match mode {
            0 => {
                // Unscoped connect_native_platform: REALITY ClientHello rides in TFO SYN+data.
                let established = connector
                    .connect_native_platform(
                        address,
                        None,
                        Some(Instant::now() + OBSERVATION_BOUND),
                        PlatformCancellationSet::single(CancellationToken::new()),
                    )
                    .await
                    .unwrap();
                assert_reality_tfo_roundtrip(established, true).await;
            }
            1 => {
                // Scoped non-race connect_native_platform_with_lease_scoped: TFO SYN+data active.
                let (established, _lease) = connector
                    .connect_native_platform_with_lease_scoped(
                        address,
                        None,
                        Some(Instant::now() + OBSERVATION_BOUND),
                        scope,
                        PlatformCancellationSet::single(CancellationToken::new()),
                        false,
                    )
                    .await
                    .unwrap();
                assert_reality_tfo_roundtrip(established, true).await;
            }
            _ => {
                // Scoped multi-candidate race: deferred TFO suppressed.
                let (established, _lease) = connector
                    .connect_native_platform_with_lease_scoped(
                        address,
                        None,
                        Some(Instant::now() + OBSERVATION_BOUND),
                        scope,
                        PlatformCancellationSet::single(CancellationToken::new()),
                        true,
                    )
                    .await
                    .unwrap();
                assert_reality_tfo_roundtrip(established, false).await;
            }
        }
        peer.join().unwrap();
        target.join().unwrap();
    }
}
