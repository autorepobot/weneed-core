// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the public carrier adapter with completed TLS handshakes.
use super::*;
use crate::inbound::{InboundSecurity, InboundTable, PreparedInboundSlot};
use crate::native_socks_transport::{
    NativeDispatch, NativeFrontendReport as _, NativeFuture, TcpDispatchRequest,
};
use crate::{
    LogRuntime, PlatformNetwork, SocksConnectHost, SocksHandshakePolicy, TcpDispatchError,
};
use base64ct::{Base64, Encoding};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use weneed_config_adapter::parse_native_config_json;
use weneed_platform_net::connection_budget::CoreResourceBudgets;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use weneed_stream_transport::reality_async::RustlsAsyncStream;

const NAME: &str = "carrier.invalid";
const WAIT: Duration = Duration::from_secs(30);
type Client = RustlsAsyncStream<ClientConnection>;
type Server = RustlsAsyncStream<ServerConnection>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Policy {
    ServerOnly,
    Optional,
    Required,
}

struct LocalOnly;

impl Resolver for LocalOnly {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

impl NativeTcpDispatcher for LocalOnly {
    type Session = RawUploadReady;
    fn accepts_target(&self, _: &SocksConnectHost) -> bool {
        false
    }
    fn dispatch_tcp<'a>(
        &'a self,
        _: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        Box::pin(std::future::ready(Err(TcpDispatchError::RouteRejected)))
    }
}

fn pem(kind: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n",
        Base64::encode_string(der)
    )
}

fn credentials(policy: Policy) -> (serde_json::Value, ClientConfig) {
    let server = rcgen::generate_simple_self_signed(vec![NAME.to_owned()]).expect("server cert");
    let mut settings = json!({"alpn":["h2","http/1.1"],"certificates":[{
        "cert":pem("CERTIFICATE", server.cert.der()),
        "key":pem("PRIVATE KEY", &server.signing_key.serialize_der())
    }]});
    let mut roots = RootCertStore::empty();
    roots.add(server.cert.der().clone()).expect("server root");
    let builder = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots);
    if policy == Policy::ServerOnly {
        return (settings, builder.with_no_client_auth());
    }
    let mut ca = CertificateParams::new(Vec::<String>::new()).expect("CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer =
        CertifiedIssuer::self_signed(ca, KeyPair::generate().expect("CA key")).expect("issuer");
    settings["clientAuth"] = json!({"enabled":true,"required":policy == Policy::Required,
        "verify":true,"trust":{"caCerts":[pem("CERTIFICATE",issuer.der())]}});
    if policy == Policy::Optional {
        return (settings, builder.with_no_client_auth());
    }
    let key = KeyPair::generate().expect("client key");
    let mut leaf = CertificateParams::new(vec!["client.invalid".to_owned()]).expect("client");
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let cert = leaf.signed_by(&key, &issuer).expect("sign client");
    let client = builder
        .with_client_auth_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .expect("verified identity");
    (settings, client)
}

fn prepare(
    settings: &serde_json::Value,
    address: SocketAddr,
) -> (Arc<InboundServices>, Arc<PreparedVmessInbound>) {
    let config = json!({
        "general":{"schema":{"major":1,"minor":0}},
        "inbound":[{"tag":"vm","protocol":"vmess",
            "listen":{"address":"127.0.0.1","port":address.port()},
            "settings":{"users":[{"uuid":"00112233-4455-6677-8899-aabbccddeeff"}]},
            "security":{"type":"tls","settings":settings},
            "transport":{"type":"xhttp","settings":{"mode":"packet-up","path":"/packet","host":NAME,"httpVersions":["h1","h2"]}}
        }],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let plan = Arc::new(parse_native_config_json(&config.to_string()).expect("native plan"));
    let clock = Arc::new(weneed_platform_net::NtpClock::new(false));
    let prepared =
        Arc::new(PreparedVmessInbound::prepare(&plan.inbounds()[0], &clock).expect("VMess"));
    let (portal, _) =
        crate::vless_reverse::PortalRegistry::from_config(&plan, None).expect("reverse registry");
    let budgets = CoreResourceBudgets::from_limits(plan.limits());
    let slot = PreparedInboundSlot::Vmess(Arc::clone(&prepared));
    let table =
        InboundTable::prepare(Arc::clone(&plan), vec![slot], Vec::new(), &budgets).expect("table");
    let services = Arc::new(InboundServices {
        table,
        platform: PlatformNetwork::default(),
        resolution_backend: crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
            LocalOnly,
        )),
        selector: Arc::new(FirstAddress),
        log_runtime: LogRuntime::new_prepared(plan.log()),
        portal_registry: Arc::new(portal),
        #[cfg(feature = "transport-nowhere")]
        nowhere_egress_registry: Arc::default(),
        #[cfg(feature = "udp-relay")]
        udp_dispatcher: None,
        tcp_dispatcher: Arc::new(LocalOnly),
        registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
        io_counters: Arc::new(crate::vless_raw_state::RawCounters::default()),
        stats: Arc::new(crate::stats_hooks::NoopStatsSink),
        outbound_tags: Arc::from(vec![Box::from("direct")]),
        establishment_timeout: WAIT,
        max_streams_per_connection: 8,
        xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
        resource_budgets: budgets,
    });
    (services, prepared)
}

async fn negotiate(
    listener: &TcpListener,
    prepared: &PreparedVmessInbound,
    mut config: ClientConfig,
    mode: Policy,
    alpn: &[u8],
) -> (Client, Server, SocketAddr) {
    let address = listener.local_addr().expect("address");
    let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
    let (server, peer) = accepted.expect("accepted");
    let InboundSecurity::Tls { tls, .. } = &prepared.security else {
        panic!("configured TLS required")
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    let conn = ClientConnection::new(Arc::new(config), ServerName::try_from(NAME).expect("SNI"))
        .expect("client connection");
    let mut client = RustlsAsyncStream::from_client(client.expect("connected"), conn);
    let mut server = RustlsAsyncStream::from_server(
        server,
        ServerConnection::new(tls.current_config()).expect("TLS server"),
    );
    let (c, s) = tokio::join!(
        client.complete_client_handshake(),
        server.complete_server_handshake()
    );
    c.expect("client handshake");
    s.expect("server handshake");
    assert_eq!(server.negotiated_server_alpn(), Some(alpn));
    assert_eq!(tls.client_auth.is_some(), mode != Policy::ServerOnly);
    let admission = tls
        .client_admission(server.peer_certificates())
        .expect("valid local client");
    assert_eq!(
        admission.has_client_auth_policy(),
        mode != Policy::ServerOnly
    );
    // Supply exactly the negotiated carrier available to a public caller.
    (client, server, peer)
}

async fn preflight(mut client: Client, alpn: &[u8]) -> std::io::Result<()> {
    if alpn == b"http/1.1" {
        client.write_all(b"OPTIONS /packet/ HTTP/1.1\r\nHost: carrier.invalid\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n").await?;
        client.flush().await?;
        let mut response = Vec::new();
        client.read_to_end(&mut response).await?;
        assert!(response.starts_with(b"HTTP/1.1 200 "), "{response:?}");
        client.shutdown().await?;
        return Ok(());
    }
    client.enable_h2_peer_eof();
    let (sender, driver) = h2::client::handshake(client)
        .await
        .map_err(std::io::Error::other)?;
    let exchange = async move {
        let request = http::Request::builder()
            .method(http::Method::OPTIONS)
            .uri("https://carrier.invalid/packet/")
            .header("access-control-request-method", "POST")
            .body(())
            .expect("request");
        let mut ready = sender.ready().await?;
        let (response, stream) = ready.send_request(request, true)?;
        drop(stream);
        let mut reply = response.await?;
        assert_eq!(reply.status(), http::StatusCode::OK);
        while let Some(chunk) = reply.body_mut().data().await {
            assert_eq!(chunk?, bytes::Bytes::new());
        }
        Ok::<(), h2::Error>(())
    };
    let (reply, joined) = tokio::join!(exchange, driver);
    reply.and(joined).map_err(std::io::Error::other)
}

async fn exercise(mode: Policy, alpn: &[u8]) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback");
    let local = listener.local_addr().expect("address");
    let (settings, config) = credentials(mode);
    let (services, prepared) = prepare(&settings, local);
    let stop = CancellationToken::new();
    let worker = services.table.slots()[0]
        .start_xhttp(Arc::clone(&services), local, stop.clone(), stop.clone())
        .expect("install XHTTP application");
    let worker = tokio::spawn(worker);
    let (client, server, peer) = negotiate(&listener, &prepared, config, mode, alpn).await;
    let poll = Duration::from_millis(10);
    let policy = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(WAIT, poll).expect("handshake"),
        WAIT,
        poll,
    )
    .expect("policy");
    let streams = StreamBudget::bounded(8);
    let start = Instant::now();
    let ctx = VmessCarrierContext {
        raw_tcp_plain: false,
        endpoint: InboundEndpointContext::direct_tcp(local, peer),
        local_addr: local,
        deadline: start + WAIT,
        prepared: &prepared,
        services: &services,
        dispatcher: &LocalOnly,
        admitted_at: start,
        policy,
        cancellation: &stop,
        observer: &(),
        streams: &streams,
    };
    let mut report = AsyncRawSocksSessionReport::new_report();
    let dispatch = dispatch_transport_carrier(
        server,
        Some(alpn),
        ctx,
        &mut report,
        HandshakeDropGuard::new(&()),
    );
    let (result, reply) = if mode == Policy::ServerOnly {
        tokio::join!(dispatch, preflight(client, alpn))
    } else {
        // The public adapter has no handshake admission argument. Both
        // mandatory and optional policies must stay on the native TLS path.
        let result = dispatch.await;
        drop(client);
        (result, Ok(()))
    };
    stop.cancel();
    worker
        .await
        .expect("join application")
        .expect("application stopped");
    if mode == Policy::ServerOnly {
        assert_eq!(
            result,
            Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
        );
        reply.expect("preflight response");
    } else {
        assert_eq!(
            result,
            Err(handshake_read_err(std::io::ErrorKind::PermissionDenied))
        );
    }
}

#[tokio::test]
async fn public_vmess_carrier_keeps_server_only_tls_for_both_http_versions() {
    for alpn in [b"http/1.1".as_slice(), b"h2"] {
        tokio::time::timeout(WAIT, exercise(Policy::ServerOnly, alpn))
            .await
            .expect("ordinary TLS exchange");
    }
}

#[tokio::test]
async fn public_vmess_carrier_requires_native_admission_for_every_client_policy() {
    for policy in [Policy::Optional, Policy::Required] {
        for alpn in [b"http/1.1".as_slice(), b"h2"] {
            tokio::time::timeout(WAIT, exercise(policy, alpn))
                .await
                .expect("bounded policy result");
        }
    }
}
