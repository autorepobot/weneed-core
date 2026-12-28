// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic RFC 9113 HTTP/2 wire-frame regression tests for data-plane client and server
//! receive windows in `weneed-protocols`.

use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

const WIRE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP2_CONNECTION_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_TYPE_SETTINGS: u8 = 0x04;
const FRAME_TYPE_WINDOW_UPDATE: u8 = 0x08;
const SETTINGS_FLAG_ACK: u8 = 0x01;
const SETTING_INITIAL_WINDOW_SIZE: u16 = 0x0004;
const EXPECTED_CONNECTION_WINDOW_INCREMENT: u32 = 4_128_769;

#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
const SETTING_ENABLE_PUSH: u16 = 0x0002;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
const SETTING_MAX_CONCURRENT_STREAMS: u16 = 0x0003;
#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
const EXPECTED_CLIENT_STREAM_WINDOW: u32 = 2_097_152;

#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
const EXPECTED_SERVER_STREAM_WINDOW: u32 = 1_048_576;

struct RawH2Frame {
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: Vec<u8>,
}

struct HandshakeFirstFlight {
    settings: BTreeMap<u16, u32>,
    stream_zero_window_update: u32,
}

async fn read_next_frame<R>(reader: &mut R) -> io::Result<RawH2Frame>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 9];
    reader.read_exact(&mut header).await?;
    let payload_len = usize::try_from(u32::from_be_bytes([0, header[0], header[1], header[2]]))
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length exceeds usize"))?;
    let frame_type = header[3];
    let flags = header[4];
    let stream_id = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await?;
    Ok(RawH2Frame {
        frame_type,
        flags,
        stream_id,
        payload,
    })
}

fn parse_settings_payload(payload: &[u8]) -> BTreeMap<u16, u32> {
    let (entries, remainder) = payload.as_chunks::<6>();
    assert!(
        remainder.is_empty(),
        "RFC 9113 SETTINGS payload must be a multiple of 6 octets"
    );
    let mut map = BTreeMap::new();
    for entry in entries {
        let identifier = u16::from_be_bytes([entry[0], entry[1]]);
        let value = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
        map.insert(identifier, value);
    }
    map
}

fn parse_window_update_payload(payload: &[u8]) -> u32 {
    assert_eq!(
        payload.len(),
        4,
        "RFC 9113 WINDOW_UPDATE payload must be exactly 4 octets"
    );
    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7fff_ffff
}

async fn collect_first_flight_frames<R>(reader: &mut R) -> io::Result<HandshakeFirstFlight>
where
    R: AsyncRead + Unpin,
{
    let mut initial_settings = None;
    let mut stream_zero_window_update = None;
    for _ in 0..8 {
        let frame = read_next_frame(reader).await?;
        if frame.frame_type == FRAME_TYPE_SETTINGS
            && (frame.flags & SETTINGS_FLAG_ACK) == 0
            && frame.stream_id == 0
            && initial_settings.is_none()
        {
            initial_settings = Some(parse_settings_payload(&frame.payload));
        } else if frame.frame_type == FRAME_TYPE_WINDOW_UPDATE
            && frame.stream_id == 0
            && stream_zero_window_update.is_none()
        {
            stream_zero_window_update = Some(parse_window_update_payload(&frame.payload));
        }
        if let (Some(settings), Some(increment)) = (&initial_settings, stream_zero_window_update) {
            return Ok(HandshakeFirstFlight {
                settings: settings.clone(),
                stream_zero_window_update: increment,
            });
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "missing SETTINGS or Stream 0 WINDOW_UPDATE in HTTP/2 handshake first flight",
    ))
}

#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
async fn read_client_first_flight<R>(reader: &mut R) -> io::Result<HandshakeFirstFlight>
where
    R: AsyncRead + Unpin,
{
    let mut preface = [0u8; 24];
    reader.read_exact(&mut preface).await?;
    assert_eq!(
        &preface, HTTP2_CONNECTION_PREFACE,
        "client must begin with RFC 9113 HTTP/2 connection preface"
    );
    collect_first_flight_frames(reader).await
}

#[cfg(any(
    feature = "transport-xhttp",
    feature = "transport-legacy-http",
    feature = "transport-grpc"
))]
fn assert_client_first_flight(
    flight: &HandshakeFirstFlight,
    expected_stream_window: u32,
    expected_connection_increment: u32,
) {
    assert_eq!(
        flight.settings.get(&SETTING_INITIAL_WINDOW_SIZE).copied(),
        Some(expected_stream_window),
        "client SETTINGS_INITIAL_WINDOW_SIZE mismatch"
    );
    assert_eq!(
        flight.settings.get(&SETTING_ENABLE_PUSH).copied(),
        Some(0),
        "client SETTINGS_ENABLE_PUSH must be 0"
    );
    assert_eq!(
        flight
            .settings
            .get(&SETTING_MAX_CONCURRENT_STREAMS)
            .copied(),
        Some(0),
        "client SETTINGS_MAX_CONCURRENT_STREAMS must be 0"
    );
    assert_eq!(
        flight.stream_zero_window_update, expected_connection_increment,
        "client Stream 0 WINDOW_UPDATE increment mismatch"
    );
}

#[cfg(any(feature = "transport-xhttp", feature = "transport-legacy-http"))]
fn assert_data_plane_client_first_flight(flight: &HandshakeFirstFlight) {
    assert_client_first_flight(
        flight,
        EXPECTED_CLIENT_STREAM_WINDOW,
        EXPECTED_CONNECTION_WINDOW_INCREMENT,
    );
}

#[cfg(feature = "transport-xhttp")]
#[tokio::test]
async fn xhttp_h2_client_handshake_first_flight_advertises_receive_windows_and_disables_server_streams()
 {
    use crate::CancellationToken;
    use crate::vless_raw_io::RawIo;
    use crate::xhttp_h2_outbound::{Dial, DriverRegistry, SlotKind, UploadPlan};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Instant;

    tokio::time::timeout(WIRE_TIMEOUT, async {
        let config = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [{
                "tag": "out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                "security": {"type": "none"},
                "transport": {
                    "type": "xhttp",
                    "settings": {"httpVersion": "h2", "mode": "stream-one", "path": "/x/"}
                }
            }],
            "route": {"final": "out"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&config.to_string())
            .expect("XHTTP H2 test configuration should parse");
        let stream_plan = parsed.outbounds()[0]
            .stream()
            .expect("XHTTP outbound should carry a stream plan");
        let plan = UploadPlan::prepare(stream_plan)
            .expect("XHTTP H2 UploadPlan should prepare cleanly");

        let (client_io, mut wire_peer) = tokio::io::duplex(64 * 1024);
        let registry = DriverRegistry::new();
        let cancel = CancellationToken::new();
        let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);

        let client_future = async {
            let dial = Dial {
                server: server_addr,
                scope: None,
                deadline: Instant::now() + WIRE_TIMEOUT,
                cancel: &cancel,
            };
            plan.pool
                .reserve(&registry, &dial, SlotKind::Fixed, async move {
                    Ok(RawIo::TestStream(client_io))
                })
                .await
        };
        let peer_future = async {
            let flight = read_client_first_flight(&mut wire_peer)
                .await
                .expect("XHTTP H2 client should emit valid first-flight frames");
            assert_data_plane_client_first_flight(&flight);
            drop(wire_peer);
        };
        let (client_result, ()) = tokio::join!(client_future, peer_future);
        assert!(
            client_result.is_err(),
            "closing raw peer before server SETTINGS must terminate client handshake cleanly"
        );
        assert!(
            registry.shutdown(WIRE_TIMEOUT).await,
            "XHTTP H2 driver registry must drain cleanly"
        );
    })
    .await
    .expect("XHTTP H2 client wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-legacy-http")]
#[tokio::test]
async fn legacy_h2_stream_client_handshake_first_flight_advertises_receive_windows_and_disables_server_streams()
 {
    use crate::legacy_http::h2_stream::ClientIo;
    use crate::vless_raw_io::RawIo;

    tokio::time::timeout(WIRE_TIMEOUT, async {
        let config = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [{
                "tag": "h2-out",
                "protocol": "vless",
                "server": {"address": "127.0.0.1", "port": 443},
                "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                "security": {"type": "tls", "settings": {"serverName": "stream.test"}},
                "transport": {
                    "type": "http",
                    "settings": {"httpVersion": "h2", "host": "stream.test", "path": "/pipe", "method": "PUT"}
                }
            }],
            "route": {"final": "h2-out"}
        });
        let parsed = weneed_config_adapter::parse_native_config_json(&config.to_string())
            .expect("legacy H2 client configuration should parse");
        let plan = parsed.outbounds()[0]
            .stream()
            .expect("legacy H2 outbound should carry a stream plan")
            .legacy_http()
            .expect("legacy H2 outbound should carry legacy_http plan")
            .clone();

        let (client_io, mut wire_peer) = tokio::io::duplex(64 * 1024);
        let client_future = ClientIo::open(RawIo::TestStream(client_io), true, &plan);
        let peer_future = async {
            let flight = read_client_first_flight(&mut wire_peer)
                .await
                .expect("legacy H2 client should emit valid first-flight frames");
            assert_data_plane_client_first_flight(&flight);
            drop(wire_peer);
        };
        let (client_result, ()) = tokio::join!(client_future, peer_future);
        assert!(
            client_result.is_err(),
            "closing raw peer before response headers must terminate legacy H2 client handshake cleanly"
        );
    })
    .await
    .expect("legacy H2 client wire-frame test must complete within timeout");
}

#[cfg(any(feature = "transport-legacy-http", feature = "transport-grpc"))]
mod server_wire_helpers {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::io::AsyncWriteExt;
    use weneed_config_adapter::{
        CoreConfigPlan, GeneralQuicLimits, NativeQuicGeneralPlan, parse_native_config_json,
    };
    use weneed_platform_net::NtpClock;
    use weneed_platform_net::connection_budget::{CoreResourceBudgets, StreamBudget};
    use weneed_platform_net::listener_socket::{InboundStreamIo, apply_accepted_tcp_options};
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
    use weneed_stream_transport::proxy_protocol::InboundEndpointContext;

    use crate::inbound::{InboundServices, InboundStream, InboundTable, PreparedInboundSlot};
    use crate::native_socks_transport::{
        NativeDispatch, NativeFuture, NativeTcpDispatcher, TcpDispatchRequest,
    };
    use crate::shadowsocks_inbound::PreparedShadowsocksInbound;
    use crate::socks_raw_async_session::RawUploadReady;
    use crate::trojan_inbound::PreparedTrojanInbound;
    use crate::vless_inbound_transports::PreparedVlessInbound;
    use crate::vmess_inbound::PreparedVmessInbound;
    use crate::{
        AllowAllSocketPolicy, CoreHostPolicy, LogRuntime, PlatformNetwork, PlatformNetworkCoverage,
        SocksConnectHost, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
        TcpDispatchError,
    };

    const EMPTY_CLIENT_SETTINGS_FRAME: [u8; 9] = [0, 0, 0, FRAME_TYPE_SETTINGS, 0, 0, 0, 0, 0];

    pub(super) struct NoopResolver;

    impl Resolver for NoopResolver {
        fn lookup(
            &self,
            _name: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        }
    }

    struct RejectingTcpDispatcher;

    impl NativeTcpDispatcher for RejectingTcpDispatcher {
        type Session = RawUploadReady;

        fn accepts_target(&self, _host: &SocksConnectHost) -> bool {
            false
        }

        fn dispatch_tcp<'a>(
            &'a self,
            _request: TcpDispatchRequest<'a>,
        ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
            Box::pin(async { Err(TcpDispatchError::RouteRejected) })
        }
    }

    pub(super) fn assert_data_plane_server_first_flight(flight: &HandshakeFirstFlight) {
        assert_eq!(
            flight.settings.get(&SETTING_INITIAL_WINDOW_SIZE).copied(),
            Some(EXPECTED_SERVER_STREAM_WINDOW),
            "server SETTINGS_INITIAL_WINDOW_SIZE must be 1 MiB (1,048,576)"
        );
        assert_eq!(
            flight.stream_zero_window_update, EXPECTED_CONNECTION_WINDOW_INCREMENT,
            "server Stream 0 WINDOW_UPDATE increment must raise connection window to 4 MiB"
        );
    }

    pub(super) async fn exchange_server_first_flight<S>(
        stream: &mut S,
    ) -> io::Result<HandshakeFirstFlight>
    where
        S: AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        stream.write_all(HTTP2_CONNECTION_PREFACE).await?;
        stream.write_all(&EMPTY_CLIENT_SETTINGS_FRAME).await?;
        stream.flush().await?;
        collect_first_flight_frames(stream).await
    }

    fn session_and_host_policy() -> (SocksSessionPolicy, CoreHostPolicy) {
        let poll = Duration::from_millis(20);
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll)
            .expect("valid handshake policy");
        let session = SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll)
            .expect("valid session policy");
        let listener = SocksListenerPolicy::new(8, 16, poll, Duration::from_secs(2), session)
            .expect("valid listener policy");
        let host = CoreHostPolicy::new(4, listener, poll, poll, Duration::from_secs(2))
            .expect("valid host policy");
        (session, host)
    }

    pub(super) async fn verify_inbound_server_first_flight(inbound_json: serde_json::Value) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        verify_first_flight_on(
            vec![inbound_json], std::future::ready(client), InboundStreamIo::Duplex(server), None,
        ).await;
    }

    #[cfg(feature = "transport-grpc")]
    pub(super) async fn verify_tcp_first_flight(
        inbounds: Vec<serde_json::Value>,
        nodelay: bool,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) {
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind wire peer");
        let (client, accepted) = tokio::join!(
            TcpStream::connect(listener.local_addr().expect("listener address")),
            listener.accept(),
        );
        let server = accepted.expect("accept peer").0.into_std().expect("detach server");
        server.set_nodelay(!nodelay).expect("prime accepted socket");
        let probe = server.try_clone().expect("duplicate accepted socket");
        let server = InboundStreamIo::Tcp(TcpStream::from_std(server).expect("register server"));
        let client = client.expect("connect wire peer");
        let observation = Some((&probe, nodelay));
        if let Some(config) = tls {
            let handshake = async move {
                let name = rustls::pki_types::ServerName::try_from("listener.test").expect("test name");
                let conn = rustls::ClientConnection::new(config, name).expect("wire TLS client");
                let mut tls = weneed_stream_transport::reality_async::RustlsAsyncStream::from_client(client, conn);
                tls.complete_client_handshake().await.expect("TLS before gRPC");
                tls
            };
            verify_first_flight_on(inbounds, handshake, server, observation).await;
        } else {
            verify_first_flight_on(inbounds, std::future::ready(client), server, observation).await;
        }
    }

    async fn verify_first_flight_on<C: AsyncRead + tokio::io::AsyncWrite + Unpin>(
        inbounds: Vec<serde_json::Value>,
        wire_client: impl Future<Output = C>,
        server_io: InboundStreamIo,
        nodelay_probe: Option<(&std::net::TcpStream, bool)>,
    ) {
        let config_json = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": inbounds,
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let parsed: Arc<CoreConfigPlan> = Arc::new(
            parse_native_config_json(&config_json.to_string())
                .expect("inbound server wire-test configuration should parse"),
        );
        let physical = &parsed.inbounds()[0];
        let handler = parsed.inbounds().last().expect("target inbound");
        let (session_policy, host_policy) = session_and_host_policy();
        let clock = Arc::new(NtpClock::new(false));
        let (portal_registry, _) = crate::vless_reverse::PortalRegistry::from_config(&parsed, None)
            .expect("portal registry should build");
        let portal_registry = Arc::new(portal_registry);

        let slot = if handler.vless().is_some() {
            let vless = PreparedVlessInbound::prepare(
                handler,
                host_policy,
                NativeQuicGeneralPlan::default(),
                GeneralQuicLimits::default(),
                &clock,
                &portal_registry,
            )
            .expect("VLESS inbound should prepare");
            PreparedInboundSlot::Vless(Arc::new(vless))
        } else if handler.vmess().is_some() {
            let vmess = PreparedVmessInbound::prepare(handler, &clock)
                .expect("VMess inbound should prepare");
            PreparedInboundSlot::Vmess(Arc::new(vmess))
        } else if handler.shadowsocks().is_some() {
            let shadowsocks = PreparedShadowsocksInbound::prepare(
                handler,
                host_policy,
                NativeQuicGeneralPlan::default(),
                GeneralQuicLimits::default(),
                &clock,
            )
            .expect("Shadowsocks inbound should prepare");
            PreparedInboundSlot::Shadowsocks(Arc::new(shadowsocks))
        } else {
            let trojan = PreparedTrojanInbound::prepare(
                handler,
                host_policy,
                NativeQuicGeneralPlan::default(),
                GeneralQuicLimits::default(),
                &clock,
            )
            .expect("Trojan inbound should prepare");
            PreparedInboundSlot::Trojan(Arc::new(trojan))
        };

        let budgets = CoreResourceBudgets::from_limits(parsed.limits());
        let slots = if physical.sni_router().is_some() {
            vec![PreparedInboundSlot::SniRouter, slot]
        } else {
            vec![slot]
        };
        let table = InboundTable::prepare(Arc::clone(&parsed), slots, Vec::new(), &budgets)
            .expect("inbound table should prepare");

        let services = Arc::new(InboundServices {
            table,
            platform: PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::all(),
            ),
            resolution_backend: crate::server_resolution::ServerResolutionBackend::legacy(
                Arc::new(NoopResolver),
            ),
            selector: Arc::new(FirstAddress),
            log_runtime: LogRuntime::new_prepared(parsed.log()),
            portal_registry,
            #[cfg(feature = "transport-nowhere")]
            nowhere_egress_registry: Arc::default(),
            #[cfg(feature = "udp-relay")]
            udp_dispatcher: None,
            tcp_dispatcher: Arc::new(RejectingTcpDispatcher),
            registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
            io_counters: Arc::new(crate::vless_raw_state::RawCounters::default()),
            stats: Arc::new(crate::stats_hooks::NoopStatsSink),
            outbound_tags: Arc::from(vec![Box::from("direct")]),
            establishment_timeout: Duration::from_secs(5),
            max_streams_per_connection: 64,
            xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
            resource_budgets: budgets,
        });

        let cancel = CancellationToken::new();
        let stream_budget = StreamBudget::bounded(64);
        let (local_addr, peer_addr) = if let InboundStreamIo::Tcp(socket) = &server_io {
            apply_accepted_tcp_options(socket, physical.socket_options());
            (socket.local_addr().expect("server address"), socket.peer_addr().expect("peer address"))
        } else {
            (
                SocketAddr::from((Ipv4Addr::LOCALHOST, 18443)),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 50000)),
            )
        };
        let endpoint = InboundEndpointContext::direct_tcp(local_addr, peer_addr)
            .with_physical_socket_options(physical.socket_options().clone());

        let serve_future = Box::pin(async {
            let inbound_stream = InboundStream {
                socket: server_io,
                endpoint,
                admitted_at: Instant::now(),
                policy: session_policy,
                cancellation: &cancel,
                observer: &(),
                streams: &stream_budget,
                outer_permit: None,
            };
            let _report = inbound_stream.serve_listener(0, &services, None).await;
        });
        let client_future = async {
            let mut wire_client = wire_client.await;
            let flight = exchange_server_first_flight(&mut wire_client)
                .await
                .expect("server carrier should emit valid HTTP/2 first-flight frames");
            assert_data_plane_server_first_flight(&flight);
            // Read the accepted socket before closing the peer, since FreeBSD
            // rejects TCP option queries once the connection has been dropped.
            if let Some((probe, nodelay)) = nodelay_probe {
                assert_eq!(probe.nodelay().expect("read TCP_NODELAY on live server"), nodelay);
            }
            drop(wire_client);
        };
        tokio::join!(serve_future, client_future);
    }
}

#[cfg(feature = "transport-legacy-http")]
#[test]
fn legacy_h2_standalone_server_handshake_first_flight_advertises_receive_windows() {
    check_legacy_h2_standalone_server(false);
}

#[cfg(feature = "transport-legacy-http")]
#[test]
fn legacy_h2_standalone_server_counts_a_connection_error_once() {
    check_legacy_h2_standalone_server(true);
}

#[cfg(feature = "transport-legacy-http")]
fn check_legacy_h2_standalone_server(send_error: bool) {
    use tokio::io::AsyncWriteExt;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Instant;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_reality_server_flight::CancellationToken;
    use weneed_routing_core::{DialError, Dialer, FirstAddress};

    use crate::legacy_http_server::{LegacyHttpSecurity, Server, run as run_legacy_http_server};
    use crate::plain_vless_server::PlainVlessServerPolicy;
    use crate::plain_vless_tcp::VlessTcpService;
    use crate::raw_server_async_bridge::RawServerEstablishBridge;
    use crate::raw_server_async_observe::RawServerAsyncObserver;
    use crate::raw_server_async_session::{RawSessionContext, RawSessionPermits};

    struct RejectingDialer;

    impl Dialer for RejectingDialer {
        type Connection = std::net::TcpStream;

        fn dial(
            &self,
            _destination: &weneed_routing_core::Destination,
        ) -> Result<Self::Connection, DialError> {
            Err(DialError::new("wire preface test does not dial targets"))
        }
    }

    // The establish bridge owns a worker thread and joins it on drop. Keep it outside the
    // runtime so that dropping it (including during an assertion unwind) never blocks a
    // thread that is driving asynchronous tasks.
    let mut bridge = RawServerEstablishBridge::start(1).expect("establish bridge should start");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread test runtime should build");
    runtime
        .block_on(async {
            tokio::time::timeout(WIRE_TIMEOUT, async {
                let config = serde_json::json!({
                    "general": {"schema": {"major": 1, "minor": 0}},
                    "inbound": [{
                        "tag": "legacy-h2",
                        "protocol": "vless",
                        "listen": {"address": "127.0.0.1", "port": 18081},
                        "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
                        "security": {"type": "none"},
                        "transport": {
                            "type": "http",
                            "settings": {"httpVersions": ["h2"], "path": "/legacy"}
                        }
                    }],
                    "outbound": [{"tag": "direct", "protocol": "direct"}],
                    "route": {"final": "direct"}
                });
                let parsed = parse_native_config_json(&config.to_string())
                    .expect("standalone legacy H2 server configuration should parse");
                let inbound_handler = &parsed.inbounds()[0];
                let legacy_plan = inbound_handler
                    .stream()
                    .expect("legacy H2 inbound should carry stream plan")
                    .legacy_http()
                    .expect("legacy H2 inbound should carry legacy_http plan")
                    .clone();
                let limits = PlainVlessServerPolicy::new(8, 8, Duration::from_millis(20))
                    .and_then(|limits| limits.with_handshake_timeout(Duration::from_secs(5)))
                    .expect("valid PlainVlessServerPolicy with an establishment budget");
                let server = Arc::new(Server::new(
                    legacy_plan,
                    LegacyHttpSecurity::Plain,
                    limits,
                    Duration::from_millis(250),
                ));
                let service = Arc::new(
                    VlessTcpService::from_plans(
                        inbound_handler,
                        parsed.outbounds(),
                        parsed.routing(),
                        server_wire_helpers::NoopResolver,
                        RejectingDialer,
                        FirstAddress,
                    )
                    .expect("VlessTcpService should build"),
                );

                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                    .await
                    .expect("loopback listener should bind");
                let listen_addr = listener
                    .local_addr()
                    .expect("loopback listener should expose local address");
                let (client_res, accept_res) =
                    tokio::join!(TcpStream::connect(listen_addr), listener.accept());
                let mut wire_client = client_res.expect("loopback client connect should succeed");
                let (server_socket, peer_addr) =
                    accept_res.expect("loopback listener accept should succeed");
                wire_client
                    .set_nodelay(true)
                    .expect("client TCP_NODELAY should succeed");
                server_socket
                    .set_nodelay(true)
                    .expect("server TCP_NODELAY should succeed");

                let observer = RawServerAsyncObserver::new(8, 8);
                observer.install_bridge(bridge.state());
                let active_sem = Arc::new(Semaphore::new(8));
                let handshake_sem = Arc::new(Semaphore::new(8));
                let active_permit = Arc::clone(&active_sem)
                    .try_acquire_owned()
                    .expect("active permit should acquire");
                let handshake_permit = Arc::clone(&handshake_sem)
                    .try_acquire_owned()
                    .expect("handshake permit should acquire");
                observer.permit_reserved(false);
                observer.permit_admitted(false);
                observer.permit_reserved(true);
                observer.permit_admitted(true);
                let context = RawSessionContext {
                    permits: RawSessionPermits::new(active_permit, handshake_permit, &observer),
                    accepted_at: Instant::now(),
                    peer: Some(peer_addr),
                    cancellation: CancellationToken::new(),
                    observer: observer.clone(),
                    bridge: bridge.handle(),
                };

                // Production boxes this session future (`raw_server_async`); mirror it so the large
                // debug-build future does not overflow the test thread stack.
                let server_future = Box::pin(run_legacy_http_server(
                    server_socket,
                    server,
                    service,
                    context,
                    None,
                    None,
                ));
                let client_future = async {
                    let flight =
                        server_wire_helpers::exchange_server_first_flight(&mut wire_client)
                            .await
                            .expect(
                                "standalone legacy H2 server should emit valid first-flight frames",
                            );
                    server_wire_helpers::assert_data_plane_server_first_flight(&flight);
                    if send_error {
                        // GOAWAY with last stream zero and INTERNAL_ERROR.
                        wire_client.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
                            .await.expect("send peer connection failure");
                        wire_client.shutdown().await.expect("finish peer writes");
                        wire_client.read_to_end(&mut Vec::new()).await.expect("server EOF");
                    }
                    drop(wire_client);
                };
                tokio::join!(server_future, client_future);
                if send_error {
                    let snapshot = observer.snapshot();
                    assert_eq!(snapshot.handshake_failures, 0);
                    assert_eq!(snapshot.relay_failures, 1, "{:?}", snapshot.first_relay_failure);
                    assert!(snapshot.first_relay_failure.is_some());
                }
            })
            .await
        })
        .expect("standalone legacy H2 server wire-frame test must complete within timeout");
    drop(runtime);
    let bridge_report = bridge.shutdown();
    assert!(
        !bridge_report.join_panicked,
        "establish bridge workers must join cleanly after the wire-frame exchange"
    );
}

#[cfg(feature = "transport-legacy-http")]
#[tokio::test]
async fn vless_legacy_h2_server_handshake_first_flight_advertises_receive_windows() {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "vless-h2",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18082},
            "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
            "security": {"type": "none"},
            "transport": {
                "type": "http",
                "settings": {"httpVersions": ["h2"], "path": "/vless-h2"}
            }
        })),
    )
    .await
    .expect("VLESS legacy H2 server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn vless_grpc_server_handshake_first_flight_advertises_receive_windows() {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "vless-grpc",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": 18083},
            "settings": {"users": [{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}]},
            "security": {"type": "none"},
            "transport": {
                "type": "grpc",
                "settings": {"serviceName": "VlessTun"}
            }
        })),
    )
    .await
    .expect("VLESS gRPC server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-legacy-http")]
#[tokio::test]
async fn vmess_legacy_h2_server_handshake_first_flight_advertises_receive_windows() {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "vmess-h2",
            "protocol": "vmess",
            "listen": {"address": "127.0.0.1", "port": 18084},
            "settings": {"users": [{"uuid": "11111111-2222-4333-8444-555555555555"}]},
            "security": {"type": "none"},
            "transport": {
                "type": "http",
                "settings": {"httpVersions": ["h2"], "path": "/vmess-h2"}
            }
        })),
    )
    .await
    .expect("VMess legacy H2 server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn vmess_grpc_server_handshake_first_flight_advertises_receive_windows() {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "vmess-grpc",
            "protocol": "vmess",
            "listen": {"address": "127.0.0.1", "port": 18085},
            "settings": {"users": [{"uuid": "11111111-2222-4333-8444-555555555555"}]},
            "security": {"type": "none"},
            "transport": {
                "type": "grpc",
                "settings": {"serviceName": "VmessTun"}
            }
        })),
    )
    .await
    .expect("VMess gRPC server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-legacy-http")]
#[tokio::test]
async fn trojan_legacy_h2_dual_version_preface_server_handshake_first_flight_advertises_receive_windows()
 {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "trojan-h1-h2",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": 18086},
            "settings": {"users": [{"password": "trojan-wire-test-password"}]},
            "security": {"type": "none"},
            "transport": {
                "type": "http",
                "settings": {"httpVersions": ["h1", "h2"], "path": "/trojan-auto"}
            }
        })),
    )
    .await
    .expect("Trojan dual-version legacy H2 server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-legacy-http")]
#[tokio::test]
async fn trojan_legacy_h2_only_server_handshake_first_flight_advertises_receive_windows() {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "trojan-h2-only",
            "protocol": "trojan",
            "listen": {"address": "127.0.0.1", "port": 18087},
            "settings": {"users": [{"password": "trojan-wire-test-password"}]},
            "security": {"type": "none"},
            "transport": {
                "type": "http",
                "settings": {"httpVersions": ["h2"], "path": "/trojan-h2"}
            }
        })),
    )
    .await
    .expect("Trojan H2-only legacy H2 server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn trojan_grpc_first_flight_preserves_listener_nodelay_and_receive_windows() {
    let mut inbound = serde_json::json!({
        "tag": "trojan-grpc",
        "protocol": "trojan",
        "listen": {"address": "127.0.0.1", "port": 18088},
        "settings": {"users": [{"password": "trojan-wire-test-password"}]},
        "security": {"type": "none"},
        "transport": {"type": "grpc", "settings": {"serviceName": "TrojanTun"}}
    });
    for configured in [None, Some(false), Some(true)] {
        if let Some(value) = configured {
            inbound["listen"]["tcpNoDelay"] = serde_json::json!(value);
        }
        tokio::time::timeout(
            WIRE_TIMEOUT,
            server_wire_helpers::verify_tcp_first_flight(
                vec![inbound.clone()],
                configured.unwrap_or(true),
                None,
            ),
        )
        .await
        .expect("Trojan gRPC server wire-frame test must complete within timeout");
    }
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn trojan_tls_grpc_preserves_nodelay_through_the_server_handshake() {
    verify_trojan_tls_listener_nodelay(false).await;
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn sni_router_preserves_physical_nodelay_through_trojan_tls_grpc() {
    verify_trojan_tls_listener_nodelay(true).await;
}

#[cfg(feature = "transport-grpc")]
async fn verify_trojan_tls_listener_nodelay(via_sni: bool) {
    use base64ct::{Base64, Encoding};
    use std::sync::Arc;
    let pem = |name: &str, der: &[u8]| {
        format!("-----BEGIN {name}-----\n{}\n-----END {name}-----\n", Base64::encode_string(der))
    };
    let keys = rcgen::generate_simple_self_signed(vec!["listener.test".into()])
        .expect("issue ephemeral listener certificate");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(keys.cert.der().clone()).expect("trust ephemeral issuer");
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("TLS 1.3")
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let config = Arc::new(config);
    for configured in [None, Some(false), Some(true)] {
        let mut inbound = serde_json::json!({
            "tag":"trojan-grpc","protocol":"trojan",
            "listen":{"address":"127.0.0.1","port":18088},
            "settings":{"users":[{"password":"trojan-wire-test-password"}]},
            "security":{"type":"tls","settings":{"alpn":["h2"],"certificates":[{
                "cert":pem("CERTIFICATE",keys.cert.der()),
                "key":pem("PRIVATE KEY",&keys.signing_key.serialize_der())
            }]}},
            "transport":{"type":"grpc","settings":{"serviceName":"TrojanTun"}}
        });
        if let Some(value) = configured {
            inbound["listen"]["tcpNoDelay"] = serde_json::json!(value);
        }
        let inbounds = if via_sni {
            // The target's own listener has the opposite policy.
            let mut front = serde_json::json!({
                "tag":"front","protocol":"sniRouter",
                "listen":{"address":"127.0.0.1","port":18089},
                "settings":{"rules":[{"sni":["listener.test"],"inbound":"trojan-grpc"}]}
            });
            if let Some(value) = configured {
                front["listen"]["tcpNoDelay"] = serde_json::json!(value);
            }
            inbound["listen"]["tcpNoDelay"] = serde_json::json!(!configured.unwrap_or(true));
            vec![front, inbound]
        } else {
            vec![inbound]
        };
        tokio::time::timeout(
            WIRE_TIMEOUT,
            server_wire_helpers::verify_tcp_first_flight(
                inbounds, configured.unwrap_or(true), Some(Arc::clone(&config)),
            ),
        )
        .await
        .expect("TLS gRPC server first flight");
    }
}

#[cfg(feature = "transport-legacy-http")]
#[tokio::test]
async fn shadowsocks_legacy_h2_server_handshake_first_flight_advertises_receive_windows() {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "shadowsocks-h2",
            "protocol": "shadowsocks",
            "listen": {"address": "127.0.0.1", "port": 18089},
            "settings": {"method": "aes-256-gcm", "password": "shadowsocks-wire-test-password"},
            "security": {"type": "none"},
            "transport": {
                "type": "http",
                "settings": {"httpVersions": ["h2"], "path": "/shadowsocks-h2"}
            }
        })),
    )
    .await
    .expect("Shadowsocks legacy H2 server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-grpc")]
#[tokio::test]
async fn shadowsocks_grpc_server_handshake_first_flight_advertises_receive_windows() {
    tokio::time::timeout(
        WIRE_TIMEOUT,
        server_wire_helpers::verify_inbound_server_first_flight(serde_json::json!({
            "tag": "shadowsocks-grpc",
            "protocol": "shadowsocks",
            "listen": {"address": "127.0.0.1", "port": 18090},
            "settings": {"method": "aes-256-gcm", "password": "shadowsocks-wire-test-password"},
            "security": {"type": "none"},
            "transport": {
                "type": "grpc",
                "settings": {"serviceName": "ShadowsocksTun"}
            }
        })),
    )
    .await
    .expect("Shadowsocks gRPC server wire-frame test must complete within timeout");
}

#[cfg(feature = "transport-grpc")]
mod grpc_client_wire {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use tokio::io::DuplexStream;

    use crate::CancellationToken;
    use crate::GrpcCorePolicy;
    use crate::grpc_client::{GrpcClientOptions, GrpcClientPool, GrpcConnector};
    use crate::h2_receive_windows::{
        DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES, MAX_FLOW_CONTROL_WINDOW_BYTES,
        client_connection_window_for_stream_window,
    };
    use crate::vless_raw_io::RawIo;
    use crate::vless_raw_state::RawSessionFacts;

    const RFC_DEFAULT_CONNECTION_WINDOW: u32 = 65_535;

    fn grpc_transport_config(initial_window_bytes: Option<u64>) -> String {
        let mut settings = serde_json::json!({"serviceName": "window-wire"});
        if let Some(bytes) = initial_window_bytes {
            settings["initialWindowBytes"] = serde_json::json!(bytes);
        }
        serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}}],
            "outbound": [{
                "tag": "grpc-out",
                "protocol": "vless",
                "server": {"address": "grpc-window.test", "port": 80},
                "settings": {"uuid": "00000000-0000-0000-0000-000000000001"},
                "transport": {"type": "grpc", "settings": settings}
            }],
            "route": {"final": "grpc-out"}
        })
        .to_string()
    }

    fn grpc_client_options(initial_window_bytes: Option<u64>) -> GrpcClientOptions {
        let config = weneed_config_adapter::parse_native_config_json(&grpc_transport_config(
            initial_window_bytes,
        ))
        .expect("gRPC client wire-test configuration should parse");
        let plan = config.outbounds()[0]
            .stream()
            .expect("gRPC outbound should carry a stream plan")
            .grpc()
            .expect("gRPC outbound should carry a gRPC plan");
        GrpcClientOptions::from_plan(plan, "grpc-window.test", false)
    }

    fn single_duplex_connector(client_io: DuplexStream) -> GrpcConnector {
        let slot = Arc::new(Mutex::new(Some(client_io)));
        Arc::new(move |_deadline, _cancellation| {
            let taken = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
            Box::pin(async move {
                let io = taken.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "gRPC wire-test connector supplies exactly one physical stream",
                    )
                })?;
                Ok((RawIo::TestStream(io), Arc::new(RawSessionFacts::new())))
            })
        })
    }

    async fn verify_grpc_client_first_flight(
        initial_window_bytes: Option<u64>,
        expected_stream_window: u32,
        expected_connection_window: u32,
    ) {
        let options = grpc_client_options(initial_window_bytes);
        assert_eq!(
            options.window, expected_stream_window,
            "prepared gRPC client stream window mismatch"
        );
        let (client_io, mut wire_peer) = tokio::io::duplex(64 * 1024);
        let pool = GrpcClientPool::new(
            options,
            GrpcCorePolicy::strict(),
            single_duplex_connector(client_io),
        );
        let cancel = CancellationToken::new();
        let open_future = pool.open(Instant::now() + WIRE_TIMEOUT, &cancel);
        let peer_future = async {
            let flight = read_client_first_flight(&mut wire_peer)
                .await
                .expect("gRPC client should emit valid first-flight frames");
            assert_client_first_flight(
                &flight,
                expected_stream_window,
                expected_connection_window - RFC_DEFAULT_CONNECTION_WINDOW,
            );
            drop(wire_peer);
        };
        let (opened, ()) = tokio::join!(open_future, peer_future);
        // The raw peer closes without answering SETTINGS; only the advertised first flight is
        // under test, so the open outcome itself is intentionally not asserted.
        drop(opened);
        let snapshot = pool.shutdown().await;
        assert_eq!(
            snapshot.parent_task_panics, 0,
            "gRPC parent task must not panic during wire-frame test"
        );
    }

    #[tokio::test]
    async fn grpc_client_default_initial_window_advertises_data_plane_client_windows() {
        tokio::time::timeout(
            WIRE_TIMEOUT,
            verify_grpc_client_first_flight(
                None,
                EXPECTED_CLIENT_STREAM_WINDOW,
                DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES,
            ),
        )
        .await
        .expect("gRPC client default-window wire-frame test must complete within timeout");
    }

    #[tokio::test]
    async fn grpc_client_explicit_small_initial_window_is_honored_with_default_connection_window() {
        tokio::time::timeout(
            WIRE_TIMEOUT,
            verify_grpc_client_first_flight(
                Some(65_535),
                65_535,
                DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES,
            ),
        )
        .await
        .expect("gRPC client explicit small-window wire-frame test must complete within timeout");
    }

    #[tokio::test]
    async fn grpc_client_explicit_large_initial_window_doubles_connection_window() {
        tokio::time::timeout(
            WIRE_TIMEOUT,
            verify_grpc_client_first_flight(Some(3_145_728), 3_145_728, 6_291_456),
        )
        .await
        .expect("gRPC client explicit large-window wire-frame test must complete within timeout");
    }

    #[test]
    fn grpc_client_connection_window_exceeds_stream_window_below_cap_and_equals_it_at_cap() {
        let half_cap = MAX_FLOW_CONTROL_WINDOW_BYTES / 2;
        for (stream_window, expected) in [
            (0, DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES),
            (65_535, DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES),
            (2_097_152, DATA_PLANE_CLIENT_INITIAL_CONNECTION_WINDOW_BYTES),
            (3_145_728, 6_291_456),
            (half_cap, half_cap * 2),
            (half_cap + 1, MAX_FLOW_CONTROL_WINDOW_BYTES),
            (
                MAX_FLOW_CONTROL_WINDOW_BYTES - 1,
                MAX_FLOW_CONTROL_WINDOW_BYTES,
            ),
            (MAX_FLOW_CONTROL_WINDOW_BYTES, MAX_FLOW_CONTROL_WINDOW_BYTES),
        ] {
            let connection_window = client_connection_window_for_stream_window(stream_window);
            assert_eq!(
                connection_window, expected,
                "connection window for stream window {stream_window}"
            );
            if stream_window < MAX_FLOW_CONTROL_WINDOW_BYTES {
                assert!(
                    connection_window > stream_window,
                    "connection window must exceed stream window {stream_window} below the cap"
                );
            } else {
                assert_eq!(
                    connection_window, stream_window,
                    "connection window equals stream window only at the 2^31 - 1 cap"
                );
            }
        }
    }

    #[test]
    fn grpc_client_initial_window_bytes_validation_accepts_cap_and_rejects_above_it() {
        let at_cap = u64::from(MAX_FLOW_CONTROL_WINDOW_BYTES);
        assert!(
            weneed_config_adapter::parse_native_config_json(&grpc_transport_config(Some(at_cap)))
                .is_ok(),
            "initialWindowBytes of 2^31 - 1 must be accepted"
        );
        assert!(
            weneed_config_adapter::parse_native_config_json(&grpc_transport_config(Some(
                at_cap + 1
            )))
            .is_err(),
            "initialWindowBytes above 2^31 - 1 must be rejected"
        );
    }
}
