// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real TCP listeners, native packet requests and verified mTLS handshakes.
//! A trust extension keeps this client valid, but starts a new generation.
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64ct::{Base64, Encoding};
use bytes::Bytes;
use http::{StatusCode, Version};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use weneed_config_adapter::load_core_config_json_at;
use weneed_routing_core::FirstAddress;
use weneed_stream_transport::http1::{H1CodecLimits, H1HeadDecode, decode_h1_response_head};
use weneed_xhttp::xhttp_client_request::{
    PreparedRequestSet, prepare_requests, resolve_fetch_headers,
};
use weneed_xhttp::xhttp_packet_encode::{encode_h1_packet, prepare_native_packet};
use weneed_xhttp::xhttp_packet_materialize::{PacketRequestParts, materialize_packet_request};
use weneed_xhttp::xhttp_packet_request::{
    PacketHttpEndpoint, PacketHttpScheme, PacketRequestTemplate, SystemPacketRequestRandom,
    XhttpStreamRequestTemplate,
};

use crate::reality_async::RustlsAsyncStream;
use crate::rule_set_runtime_tests::TempDirGuard;
use crate::{
    ConfiguredCoreInstanceBuilder, CoreHostPolicy, CoreInstance, PlatformNetwork,
    SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const NAME: &str = "packet.invalid";
const WAIT: Duration = Duration::from_secs(30);
type Tls = RustlsAsyncStream<ClientConnection, TcpStream>;

#[path = "xhttp_inflight_reload.rs"]
mod inflight;

#[cfg(feature = "transport-xhttp-h3")]
#[path = "xhttp_h3_trust_reload.rs"]
mod quic;

fn pem(kind: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        Base64::encode_string(der)
    )
}

fn issuer(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    CertifiedIssuer::self_signed(params, KeyPair::generate().expect("CA key")).expect("CA")
}

fn client(authority: Option<&CertifiedIssuer<'_, KeyPair>>, roots: RootCertStore) -> ClientConfig {
    let builder = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots);
    let Some(authority) = authority else {
        return builder.with_no_client_auth();
    };
    let key = KeyPair::generate().expect("client key");
    let mut params =
        CertificateParams::new(vec!["client.invalid".to_owned()]).expect("client parameters");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = params
        .signed_by(&key, authority)
        .expect("client certificate");
    let private = PrivatePkcs8KeyDer::from(key.serialize_der());
    builder
        .with_client_auth_cert(vec![cert.der().clone()], private.into())
        .expect("client identity")
}

fn publish(dir: &Path, trust: &str) {
    let staging = dir.join("pending.pem");
    std::fs::write(&staging, trust).expect("stage trust bundle");
    std::fs::rename(staging, dir.join("trust.pem")).expect("publish complete bundle");
}

struct Client {
    address: SocketAddr,
    #[cfg(feature = "transport-xhttp-h3")]
    h3_address: Option<SocketAddr>,
    config: ClientConfig,
    upload: Arc<PacketRequestTemplate>,
    download: XhttpStreamRequestTemplate,
}

fn start(
    dir: &Path,
    first: &CertifiedIssuer<'_, KeyPair>,
    protocol: &str,
    auth: Authentication,
) -> (CoreInstance, Client) {
    let authority = (!matches!(auth, Authentication::ServerOnly)).then_some(first);
    let socket = crate::test_ports::reserve_v4_tcp().expect("reserve listener");
    let address = socket.local_addr().expect("loopback");
    let server =
        rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).expect("server certificate");
    let settings = match protocol {
        "vless" | "vmess" => json!({"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff"}]}),
        "trojan" => json!({"users":[{"password":"test-only"}]}),
        "shadowsocks" => json!({"method":"aes-128-gcm","password":"test-only","udpRelay":false}),
        _ => panic!("unknown fixture protocol"),
    };
    let mut security = json!({"alpn":["h2","http/1.1"],"certificates":[{
        "cert":pem("CERTIFICATE", server.cert.der()),
        "key":pem("PRIVATE KEY", &server.signing_key.serialize_der())
    }]});
    if authority.is_some() {
        security["clientAuth"] = json!({"enabled":true,"required":true,"verify":true,
            "autoReload":true,"trust":{"caCertFiles":["trust.pem"]}});
    }
    let config = json!({
        "general": {"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"test","protocol":protocol,
            "listen":{"address":"127.0.0.1","port":address.port()},
            "settings":settings,
            "security":{"type":"tls","settings":security},
            "transport":{"type":"xhttp","settings":{
                "host":NAME,"path":"/packet","mode":"packet-up","httpVersions":["h1","h2"]
            }}
        }],
        "outbound":[{"tag":"direct","protocol":"direct"}],
        "route":{"final":"direct"}
    });
    #[cfg(feature = "transport-xhttp-h3")]
    let (config, udp) = quic::add_listener(config, auth, address);
    let plan = load_core_config_json_at(&config.to_string(), dir).expect("native configuration");
    let xhttp = plan.inbounds()[0]
        .stream()
        .expect("stream")
        .xhttp()
        .expect("XHTTP");
    let endpoint = PacketHttpEndpoint::new(PacketHttpScheme::Https, NAME).expect("authority");
    let headers = resolve_fetch_headers(xhttp).expect("headers");
    let (_, requests) =
        prepare_requests(xhttp, endpoint, headers, false).expect("native request plan");
    let PreparedRequestSet::PacketUp {
        upload, download, ..
    } = requests
    else {
        panic!("expected packet mode")
    };
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(WAIT, poll).expect("handshake policy");
    let session = SocksSessionPolicy::new(handshake, WAIT, poll).expect("session policy");
    let listener = SocksListenerPolicy::new(8, 8, poll, WAIT, session).expect("listener policy");
    let policy = CoreHostPolicy::new(1, listener, poll, poll, WAIT + WAIT).expect("core policy");
    let prepared =
        ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, PlatformNetwork::default(), policy)
            .prepare()
            .expect("prepare listener");
    let mut roots = RootCertStore::empty();
    roots
        .add(server.cert.der().clone())
        .expect("trust test server");
    let config = client(authority, roots);
    #[cfg(feature = "transport-xhttp-h3")]
    let h3_address = udp.map(|socket| socket.local_addr().expect("H3 bind address"));
    drop(socket);
    let core = prepared.start().expect("start listener");
    (
        core,
        Client {
            address,
            #[cfg(feature = "transport-xhttp-h3")]
            h3_address,
            config,
            upload,
            download,
        },
    )
}

impl Client {
    async fn connect(&self, protocol: &[u8]) -> Tls {
        let mut config = self.config.clone();
        config.alpn_protocols = vec![protocol.to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        let server = ServerName::try_from(NAME).expect("DNS name");
        let conn = ClientConnection::new(Arc::new(config), server).expect("client");
        let tcp = TcpStream::connect(self.address).await.expect("connect");
        let mut io = RustlsAsyncStream::from_client(tcp, conn);
        io.complete_client_handshake()
            .await
            .expect("verified handshake");
        assert_eq!(io.negotiated_alpn(), Some(protocol));
        io
    }

    fn packet(&self, session: &str, sequence: u64, body: &Arc<[u8]>) -> PacketRequestParts {
        let mut random = SystemPacketRequestRandom::new();
        let layout = self
            .upload
            .freeze_native_layout(session, sequence, body.len(), &mut random)
            .expect("packet layout");
        materialize_packet_request(&layout, body).expect("native request")
    }

    async fn post(&self, version: Version, session: &str, sequence: u64) -> StatusCode {
        let body: Arc<[u8]> = Arc::from([u8::try_from(sequence).expect("sequence byte")]);
        let parts = self.packet(session, sequence, &body);
        if version == Version::HTTP_2 {
            post_h2(self.connect(b"h2").await, &parts).await
        } else {
            post_h1(self.connect(b"http/1.1").await, &parts).await
        }
    }
}

async fn post_h1(mut io: Tls, parts: &PacketRequestParts) -> StatusCode {
    let limits = H1CodecLimits::default();
    let request = encode_h1_packet(parts, NAME, limits).expect("encode H1 request");
    io.write_all(request.bytes())
        .await
        .expect("write H1 packet");
    io.flush().await.expect("flush packet");
    let mut response = Vec::new();
    let status = loop {
        let n = io.read_buf(&mut response).await.expect("read H1 response");
        assert_ne!(n, 0, "EOF before H1 response");
        if let H1HeadDecode::Complete { head, .. } =
            decode_h1_response_head(&response, "POST", limits).expect("decode H1 response")
        {
            break StatusCode::from_u16(head.status()).expect("H1 status");
        }
    };
    io.shutdown().await.expect("close H1 upload");
    io.read_to_end(&mut response)
        .await
        .expect("peer completed H1");
    status
}

async fn post_h2(mut io: Tls, parts: &PacketRequestParts) -> StatusCode {
    io.enable_h2_peer_eof();
    let packet = prepare_native_packet(parts, Version::HTTP_2, 1).expect("encode H2 request");
    let (sender, driver) = h2::client::handshake(io).await.expect("client preface");
    let driver = tokio::spawn(driver);
    let mut sender = sender.ready().await.expect("H2 ready");
    let (head, mut upload) = sender
        .send_request(packet.request, false)
        .expect("send POST");
    let body = packet.body.expect("packet body");
    upload
        .send_data(Bytes::copy_from_slice(&body), true)
        .expect("send DATA");
    drop(upload);
    let mut response = head.await.expect("H2 response");
    let status = response.status();
    while let Some(chunk) = response.body_mut().data().await {
        assert_eq!(chunk.expect("H2 payload"), Bytes::new());
    }
    drop((response, sender));
    driver.await.expect("join client").expect("close H2");
    status
}

async fn advance_generation(core: &CoreInstance, dir: &Path, next: &str) {
    // Only the live manager polls the files. Another poll can see a claimed
    // file hash before the manager has published the replacement verifier.
    let mut changes = core
        .watch_client_auth_generation()
        .expect("client auth registry");
    let control = core.control();
    let before = control.resource_reload_snapshot();
    publish(dir, next);
    let published = tokio::time::timeout(
        WAIT,
        changes.wait_for(|generation| *generation > before.server_client_auth_gen),
    )
    .await
    .map(|result| result.map(|generation| *generation));
    let after = control.resource_reload_snapshot();
    assert!(
        matches!(published, Ok(Ok(generation)) if generation == after.server_client_auth_gen),
        "client trust publication {published:?}: {before:?} -> {after:?}"
    );
    assert!(
        after.server_client_auth_gen > before.server_client_auth_gen,
        "{before:?} -> {after:?}"
    );
    assert_eq!(after.reload_failures, 0);
    assert_eq!(after.server_cert_gen, before.server_cert_gen);
}

async fn rotate(
    core: &CoreInstance,
    client: &Client,
    dir: &Path,
    next: &str,
    version: Version,
) -> StatusCode {
    let mut random = SystemPacketRequestRandom::new();
    let old = client
        .upload
        .generate_session_id(&mut random)
        .expect("first session");
    let fresh = client
        .upload
        .generate_session_id(&mut random)
        .expect("new session");
    // Each POST uses a new TCP and TLS connection. Reconnecting with the same
    // verified identity in the same generation must preserve the pending upload.
    assert_eq!(client.post(version, &old, 0).await, StatusCode::OK);
    assert_eq!(client.post(version, &old, 1).await, StatusCode::OK);
    advance_generation(core, dir, next).await;
    let continuation = client.post(version, &old, 2).await;
    assert_eq!(client.post(version, &fresh, 0).await, StatusCode::OK);
    assert_eq!(client.post(version, &fresh, 1).await, StatusCode::OK);
    continuation
}

#[derive(Clone, Copy)]
enum Authentication {
    ServerOnly,
    Mutual,
    #[cfg(feature = "transport-xhttp-h3")]
    Mixed(u32),
}

fn with_listener<T>(
    protocol: &str,
    auth: Authentication,
    operation: impl AsyncFnOnce(&CoreInstance, &Client, &Path, &str) -> T,
) -> T {
    with_report(protocol, auth, operation).0
}

fn with_report<T>(
    protocol: &str,
    auth: Authentication,
    operation: impl AsyncFnOnce(&CoreInstance, &Client, &Path, &str) -> T,
) -> (T, Arc<crate::CoreRunReport>) {
    let dir = TempDirGuard::new("xhttp-client-trust");
    let first = issuer("initial");
    let second = issuer("additional");
    let current = pem("CERTIFICATE", first.der());
    let next = current.clone() + &pem("CERTIFICATE", second.der());
    publish(dir.path(), &current);
    let (core, client) = start(dir.path(), &first, protocol, auth);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("client runtime");
    let outcome = runtime.block_on(async {
        tokio::time::timeout(WAIT + WAIT, operation(&core, &client, dir.path(), &next)).await
    });
    let report = core.shutdown().expect("join listener");
    assert!(report.is_clean(), "{report:?}");
    let owner = report.native_raw_socks().expect("native listener report");
    assert!(
        owner.resource_cleanup_clean && !owner.shutdown_bound_exceeded,
        "{owner:?}"
    );
    let snapshot = &owner.snapshot;
    assert_eq!(
        snapshot.tasks_started, snapshot.tasks_joined,
        "{snapshot:?}"
    );
    assert_eq!(
        (
            snapshot.registry_entries,
            snapshot.handshakes,
            snapshot.active,
            snapshot.sockets,
            snapshot.tasks_aborted,
            snapshot.task_panics,
            snapshot.owner_panics
        ),
        (0, 0, 0, 0, 0, 0, 0),
        "{snapshot:?}"
    );
    (outcome.expect("bounded trust update"), report)
}

const PROTOCOLS: [&str; 4] = ["vless", "vmess", "trojan", "shadowsocks"];

#[test]
fn ordinary_tls_pairs_h1_and_h2_packets_without_client_auth() {
    for protocol in PROTOCOLS {
        with_listener(
            protocol,
            Authentication::ServerOnly,
            async |_, client, _, _| {
                let session = client
                    .upload
                    .generate_session_id(&mut SystemPacketRequestRandom::new())
                    .expect("session");
                assert_eq!(
                    client.post(Version::HTTP_11, &session, 0).await,
                    StatusCode::OK,
                    "{protocol}"
                );
                assert_eq!(
                    client.post(Version::HTTP_2, &session, 1).await,
                    StatusCode::OK,
                    "{protocol}"
                );
            },
        );
    }
}

fn check_listeners(version: Version) {
    let results = PROTOCOLS.map(|protocol| {
        let status = with_listener(
            protocol,
            Authentication::Mutual,
            async |core, client, dir, next| rotate(core, client, dir, next, version).await,
        );
        (protocol, status)
    });
    assert_eq!(
        results,
        PROTOCOLS.map(|protocol| (protocol, StatusCode::FORBIDDEN)),
        "a pending packet session belongs to its original client auth generation"
    );
}

#[test]
fn h1_packet_reconnect_preserves_identity_and_observes_client_trust_reload() {
    check_listeners(Version::HTTP_11);
}

#[test]
fn h2_packet_reconnect_preserves_identity_and_observes_client_trust_reload() {
    check_listeners(Version::HTTP_2);
}
