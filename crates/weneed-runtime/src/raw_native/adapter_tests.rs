// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! A deliberately small endpoint with no production protocol identifier.
//! The fixture controls admission and uses the ordinary relay loop.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::sync::{Semaphore, mpsc, oneshot};
use weneed_config_adapter::{
    CoreConfigPlan, OutboundDescriptor, RelayCapabilities, parse_native_config_json,
};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    Destination, DomainName, FirstAddress, Host, Network, ResolveError, ResolveQuery, Resolver,
};

use super::{OpenPurpose, StreamOpenError, StreamRequest, assert_released, forward, target};
use crate::native_socks_transport::NativeFuture;
use crate::raw_native::adapter::{Binding, RelayRequest, StreamAdapter};
use crate::raw_native::{EndpointTransport, RawNativeEndpoint};
use crate::socks_raw_async_session::{DetourStreamReady, LeafStream, RawUploadReady};
use crate::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailure, VlessRawFailureKind as Kind,
    VlessRawPhase as Phase,
};
use crate::{NetworkAuthority, ResolverScope, TcpDispatchError};

const BOUND: Duration = Duration::from_secs(30);

struct Call {
    destination: Destination,
    deadline: Instant,
    scope: Option<ResolverScope>,
    source: Option<SocketAddr>,
    local: Option<SocketAddr>,
    answer: oneshot::Sender<Result<DuplexStream, Kind>>,
}

struct Fixture {
    pending: mpsc::Sender<Call>,
    slots: Arc<Semaphore>,
}

impl StreamAdapter for Fixture {
    fn connect<'a>(
        &'a self,
        req: RelayRequest<'a>,
        facts: Arc<RawSessionFacts>,
    ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
        Box::pin(async move {
            let _slot = self.slots.try_acquire().expect("one pending attempt");
            let (answer, reply) = oneshot::channel();
            self.pending
                .try_send(Call {
                    destination: req.target.clone(),
                    deadline: req.deadline,
                    scope: req.scope,
                    source: req.source,
                    local: req.local,
                    answer,
                })
                .expect("test receiver must be ready");
            let result = tokio::select! {
                biased;
                () = req.cancel.cancelled() => Err(Kind::Cancelled),
                () = tokio::time::sleep_until(req.deadline.into()) => Err(Kind::Deadline),
                result = reply => result.expect("test completion"),
            };
            let stream =
                result.map_err(|kind| facts.fail(VlessRawFailure::new(Phase::Connect, kind)))?;
            Ok(RawUploadReady::DetourStream(DetourStreamReady::new(
                stream,
                req.cancel.clone(),
            )))
        })
    }
}

fn prepare(
    tcp: bool,
    udp: bool,
) -> (
    Result<RawNativeEndpoint, crate::raw_native::RawNativePrepareError>,
    mpsc::Receiver<Call>,
    Arc<Semaphore>,
) {
    let (pending, calls) = mpsc::channel(1);
    let slots = Arc::new(Semaphore::new(1));
    let adapter = Fixture {
        pending,
        slots: Arc::clone(&slots),
    };
    let endpoint = RawNativeEndpoint::bind(
        OutboundDescriptor {
            name: "fixture",
            capabilities: RelayCapabilities {
                tcp,
                udp,
                icmp: false,
            },
            forbids_detour: false,
        },
        EndpointTransport::Relay(Binding::new(adapter)),
    );
    (endpoint, calls, slots)
}

#[tokio::test]
async fn admission_failure_and_cancel_release_the_opening_permit() {
    let (endpoint, mut calls, slots) = prepare(true, false);
    let endpoint = endpoint.expect("bind stream adapter");
    let counts = Arc::new(RawCounters::default());
    let dst = target();
    let facts = Arc::new(RawSessionFacts::new());
    for cause in [Kind::Cancelled, Kind::Authentication] {
        let cancel = CancellationToken::new();
        let request = StreamRequest {
            target: &dst,
            deadline: Instant::now() + BOUND,
            cancel: &cancel,
            purpose: forward(&facts, &counts),
        };
        let drive = async {
            let mut call = calls.recv().await.expect("request");
            assert_eq!(slots.available_permits(), 0);
            if cause == Kind::Cancelled {
                cancel.cancel();
                call.answer.closed().await;
            } else {
                call.answer.send(Err(cause)).expect("inject failure");
            }
        };
        let (result, ()) = tokio::time::timeout(BOUND, async {
            tokio::join!(endpoint.open_stream(request), drive)
        })
        .await
        .expect("completion deadline");
        let Err(err @ StreamOpenError::Transport(failure)) = result else {
            panic!("unexpected adapter outcome")
        };
        assert_eq!(failure.kind, cause);
        assert_eq!(failure.protocol, Some("fixture"));
        let expected = if cause == Kind::Cancelled {
            TcpDispatchError::Cancelled
        } else {
            TcpDispatchError::EndpointEstablishment {
                protocol: "fixture",
            }
        };
        assert_eq!(endpoint.dispatch_error(err), expected);
        assert_eq!(slots.available_permits(), 1);
    }
    let first = facts.snapshot().first_failure.expect("first failure");
    assert_eq!(
        (first.protocol, first.kind),
        (Some("fixture"), Kind::Cancelled)
    );
    assert_released(&counts);
    drop(endpoint);
    assert!(calls.is_closed());
}

#[tokio::test]
async fn all_purposes_use_the_same_endpoint_and_keep_their_scope() {
    let (endpoint, mut calls, slots) = prepare(true, false);
    let endpoint = endpoint.expect("stream");
    let dst = target();
    let cancel = CancellationToken::new();
    let counts = Arc::new(RawCounters::default());
    let scope = NetworkAuthority::default().resolver_scope();
    let ingress_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 51234);
    let ingress_loc = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080);
    for (purpose, expected_scope, expected_addrs) in [
        (
            OpenPurpose::Forward {
                facts: Arc::new(RawSessionFacts::new()),
                counters: &counts,
                scope: Some(scope),
                source: Some(ingress_src),
                local: Some(ingress_loc),
            },
            Some(scope),
            (Some(ingress_src), Some(ingress_loc)),
        ),
        (OpenPurpose::Probe, None, (None, None)),
        (OpenPurpose::Detour { counters: &counts }, None, (None, None)),
    ] {
        tokio::time::timeout(BOUND, async {
            let deadline = Instant::now() + BOUND;
            let serve = async {
                let call = calls.recv().await.expect("request");
                assert_eq!(
                    (
                        &call.destination,
                        call.deadline,
                        call.scope,
                        (call.source, call.local),
                    ),
                    (&dst, deadline, expected_scope, expected_addrs)
                );
                let (local, mut peer) = tokio::io::duplex(2);
                call.answer.send(Ok(local)).expect("connect");
                let mut bytes = [0; 5];
                peer.read_exact(&mut bytes).await.expect("request bytes");
                assert_eq!(&bytes, b"hello");
                peer.write_all(b"reply").await.expect("answer");
                peer.shutdown().await.expect("peer EOF");
                assert_eq!(peer.read(&mut bytes).await.expect("client EOF"), 0);
            };
            let use_stream = async {
                let ready = endpoint
                    .open_stream(StreamRequest {
                        target: &dst,
                        cancel: &cancel,
                        deadline,
                        purpose,
                    })
                    .await
                    .expect("open");
                let mut stream = LeafStream::try_from(ready).expect("leaf");
                stream
                    .write_all_bytes(b"hello")
                    .await
                    .expect("fragmented write");
                let mut data = Vec::new();
                let mut bytes = [0; 2];
                loop {
                    let n = stream.read_bytes(&mut bytes).await.expect("response data");
                    if n == 0 {
                        break;
                    }
                    data.extend_from_slice(&bytes[..n]);
                }
                assert_eq!(data, b"reply");
            };
            tokio::join!(serve, use_stream);
        })
        .await
        .expect("bounded exchange");
        assert_eq!(slots.available_permits(), 1);
        assert_released(&counts);
    }
}

#[tokio::test]
async fn disabled_expired_and_pre_cancelled_attempts_never_enter_the_adapter() {
    let counts = Arc::new(RawCounters::default());
    for (enabled, cancelled) in [(false, false), (true, false), (true, true)] {
        let (endpoint, mut calls, slots) = prepare(enabled, false);
        let endpoint = endpoint.expect("stream adapter");
        let cancel = CancellationToken::new();
        if cancelled {
            cancel.cancel();
        }
        let dst = target();
        let request = StreamRequest {
            target: &dst,
            deadline: Instant::now(),
            cancel: &cancel,
            purpose: OpenPurpose::Detour { counters: &counts },
        };
        let result = endpoint.open_stream(request).await;
        match result {
            Err(StreamOpenError::RelayDisabled) => assert!(!enabled),
            Err(StreamOpenError::Transport(f)) => {
                assert!(enabled);
                assert_eq!(
                    f.kind,
                    if cancelled {
                        Kind::Cancelled
                    } else {
                        Kind::Deadline
                    }
                );
            }
            _ => panic!("unexpected admission"),
        }
        assert!(matches!(
            calls.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(slots.available_permits(), 1);
    }
    assert_released(&counts);
}

#[cfg(feature = "udp-relay")]
#[test]
fn a_stream_only_adapter_cannot_advertise_datagrams() {
    assert!(matches!(
        prepare(true, true).0,
        Err(crate::raw_native::RawNativePrepareError::Unsupported(_))
    ));
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn configured_capabilities_control_a_fixed_target_adapter() {
    use crate::raw_native::DatagramAdapter;
    use weneed_protocols::udp_hooks::{UdpConnection, UdpDispatchError};
    use weneed_routing_core::Network;

    struct Fixed;
    impl StreamAdapter for Fixed {
        fn connect<'a>(
            &'a self,
            _: RelayRequest<'a>,
            _: Arc<RawSessionFacts>,
        ) -> NativeFuture<'a, Result<RawUploadReady, VlessRawFailure>> {
            panic!("datagram adapter should never receive a stream")
        }
        fn datagrams(self: Arc<Self>) -> Option<Arc<dyn DatagramAdapter>> {
            Some(self)
        }
    }
    impl DatagramAdapter for Fixed {
        fn supports_multiple_targets(&self) -> bool {
            false
        }
        fn associate<'a>(
            &'a self,
            request: RelayRequest<'a>,
            multi: bool,
        ) -> NativeFuture<'a, Result<UdpConnection, UdpDispatchError>> {
            Box::pin(async move {
                assert_eq!(request.target.network(), Network::Udp);
                assert!(!multi);
                let (tx, rx) = mpsc::channel(1);
                Ok(UdpConnection::from_channel(rx, tx))
            })
        }
    }
    let bind = |udp, icmp| {
        RawNativeEndpoint::bind(
            OutboundDescriptor {
                name: "fixed",
                capabilities: RelayCapabilities {
                    tcp: false,
                    udp,
                    icmp,
                },
                forbids_detour: false,
            },
            EndpointTransport::Relay(Binding::new(Fixed)),
        )
    };
    assert!(bind(true, true).is_err());
    let disabled = bind(false, false).expect("disabled");
    assert!(
        matches!(disabled.transport(),EndpointTransport::Relay(binding) if binding.datagrams.is_none())
    );
    let enabled = bind(true, false).expect("enabled");
    let EndpointTransport::Relay(binding) = enabled.transport() else {
        panic!("adapter expected")
    };
    let packets = binding.datagrams.as_ref().expect("packet handle");
    assert!(!packets.supports_multiple_targets());
    let target = Destination::new(Network::Udp, target().host().clone(), 53);
    let cancel = CancellationToken::new();
    tokio::time::timeout(BOUND, async {
        let conn = packets
            .associate(
                RelayRequest {
                    target: &target,
                    deadline: Instant::now() + BOUND,
                    cancel: &cancel,
                    scope: None,
                    source: None,
                    local: None,
                },
                false,
            )
            .await
            .expect("association");
        let (mut reader, mut writer) = conn
            .try_into_multi_target()
            .err()
            .expect("fixed target")
            .split();
        for payload in [b"".as_slice(), b"datagram"] {
            writer.send(payload).await.expect("send");
            assert_eq!(reader.recv().await.expect("reply"), payload);
        }
        writer.finish().await.expect("finish");
        assert!(matches!(
            reader.recv().await,
            Err(UdpDispatchError::Io(std::io::ErrorKind::UnexpectedEof))
        ));
    })
    .await
    .expect("bounded datagrams");
}

const REVERSE_USER_ID: [u8; 16] = [
    0xb2, 0xfd, 0x7b, 0x8e, 0xfd, 0x29, 0x4c, 0xff, 0x82, 0x73, 0xdc, 0xdb, 0xa8, 0x73, 0x1e, 0xe8,
];

#[derive(Clone, Copy)]
struct NoDns;

impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

fn reverse_host_policy() -> crate::CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = crate::SocksHandshakePolicy::new(Duration::from_secs(5), poll)
        .expect("reverse handshake policy");
    let session = crate::SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll)
        .expect("reverse session policy");
    let listener = crate::SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(5), session)
        .expect("reverse listener policy");
    crate::CoreHostPolicy::new(4, listener, poll, poll, Duration::from_secs(5))
        .expect("reverse host policy")
}

fn reverse_plan(tcp_relay: bool, udp_relay: bool) -> Arc<CoreConfigPlan> {
    let doc = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "portal",
            "protocol": "vless",
            "listen": {
                "address": "127.0.0.1",
                "port": crate::test_ports::free_v4_tcp_port(),
                "networks": ["tcp"]
            },
            "settings": {
                "udpRelay": udp_relay,
                "users": [{"uuid": super::UUID, "name": "bridge"}]
            }
        }],
        "outbound": [{
            "tag": "reverse",
            "protocol": "vlessReverse",
            "settings": {
                "inbound": "portal",
                "users": [super::UUID],
                "tcpRelay": tcp_relay,
                "udpRelay": udp_relay,
                "maxWorkers": 4,
                "maxDrainingWorkers": 2,
                "drainTimeoutSecs": 1
            }
        }],
        "route": {"final": "reverse"}
    });
    Arc::new(parse_native_config_json(&doc.to_string()).expect("compile vlessReverse adapter plan"))
}

fn prepare_reverse_endpoint(
    plan: &CoreConfigPlan,
    counts: &Arc<RawCounters>,
) -> (RawNativeEndpoint, crate::raw_native::RelayOwners) {
    let mut owners = crate::raw_native::RelayOwners::default();
    let endpoint = RawNativeEndpoint::prepare(
        &plan.outbounds()[0],
        crate::vless_raw_native::RawEndpointPrepareContext {
            platform: crate::PlatformNetwork::default(),
            download_platform: None,
            client: None,
            counters: Arc::clone(counts),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: crate::vless_raw_native::WsDomainResolutionMode::Scoped,
            quic_general: plan.quic(),
            quic_limits: plan.quic_limits(),
            resource_budgets: None,
            runtime: None,
        },
        Some((&mut owners, 0)),
    )
    .expect("prepare vlessReverse relay endpoint");
    (endpoint, owners)
}

async fn read_raw_mux_frame(io: &mut DuplexStream) -> crate::vless_reverse::MuxFrame {
    let mut meta_len_bytes = [0u8; 2];
    io.read_exact(&mut meta_len_bytes)
        .await
        .expect("read mux metadata length");
    let meta_len = usize::from(u16::from_be_bytes(meta_len_bytes));
    let mut meta = vec![0u8; meta_len];
    io.read_exact(&mut meta).await.expect("read mux metadata");
    let has_payload = meta
        .get(3)
        .is_some_and(|opt| opt & crate::vless_reverse::MUX_OPT_DATA != 0);
    let mut wire = Vec::with_capacity(2 + meta_len + 16);
    wire.extend_from_slice(&meta_len_bytes);
    wire.extend_from_slice(&meta);
    if has_payload {
        let mut plen_bytes = [0u8; 2];
        io.read_exact(&mut plen_bytes)
            .await
            .expect("read mux payload length");
        let plen = usize::from(u16::from_be_bytes(plen_bytes));
        let mut payload = vec![0u8; plen];
        io.read_exact(&mut payload)
            .await
            .expect("read mux payload bytes");
        wire.extend_from_slice(&plen_bytes);
        wire.extend_from_slice(&payload);
    }
    let (frame, consumed) =
        crate::vless_reverse::decode_mux_frame(&wire).expect("decode mux frame");
    assert_eq!(consumed, wire.len());
    frame
}

async fn read_business_mux_frame(io: &mut DuplexStream) -> crate::vless_reverse::MuxFrame {
    loop {
        let frame = read_raw_mux_frame(io).await;
        if frame.session_id == crate::vless_reverse::CONTROL_SESSION_ID
            && frame.status == crate::vless_reverse::MuxStatus::Keep
        {
            continue;
        }
        return frame;
    }
}

async fn attach_in_memory_reverse_worker(
    plan: &Arc<CoreConfigPlan>,
    bundle: &crate::tcp_outbound::raw::RawDispatchBundle,
) -> DuplexStream {
    use crate::native_socks_transport::NativeFrontendReport as _;

    let policy = reverse_host_policy();
    let prepared_vless = Arc::new(
        crate::vless_inbound_transports::PreparedVlessInbound::prepare(
            &plan.inbounds()[0],
            policy,
            plan.quic(),
            plan.quic_limits(),
            &bundle.ntp_clock,
            &bundle.portal_registry,
        )
        .expect("prepare portal vless inbound"),
    );
    let table = weneed_protocols::inbound::InboundTable::prepare(
        Arc::clone(plan),
        vec![weneed_protocols::inbound::PreparedInboundSlot::Vless(
            Arc::clone(&prepared_vless),
        )],
        Vec::new(),
        &bundle.resource_budgets,
    )
    .expect("prepare portal inbound table");
    let services = weneed_protocols::inbound::InboundServices {
        table,
        platform: bundle.platform.clone(),
        resolution_backend: bundle.resolution_backend.clone(),
        selector: Arc::clone(&bundle.selector),
        log_runtime: Arc::clone(&bundle.log_runtime),
        portal_registry: Arc::clone(&bundle.portal_registry),
        #[cfg(feature = "transport-nowhere")]
        nowhere_egress_registry: Arc::clone(&bundle.nowhere_egress_registry),
        #[cfg(feature = "udp-relay")]
        udp_dispatcher: bundle.udp.clone(),
        tcp_dispatcher: Arc::clone(&bundle.dispatcher),
        registry: Arc::clone(&bundle.registry),
        io_counters: Arc::clone(&bundle.io_counters),
        stats: Arc::clone(&bundle.stats) as crate::stats_runtime::DynStatsCollector,
        outbound_tags: Arc::clone(&bundle.outbound_tags),
        establishment_timeout: BOUND,
        max_streams_per_connection: plan.max_streams_per_connection(),
        xudp_global: Arc::new(weneed_protocols::hooks::NoopXudpMigrationTable),
        resource_budgets: Arc::clone(&bundle.resource_budgets),
    };
    let (server_io, mut worker_io) = tokio::io::duplex(64 * 1024);
    let mut header_bytes = Vec::with_capacity(32);
    weneed_vless_wire::encode_request(
        &mut header_bytes,
        &weneed_vless_wire::RequestHeader {
            user_id: REVERSE_USER_ID,
            command: weneed_vless_wire::Command::Reverse,
            destination: None,
            addons: weneed_vless_wire::HeaderAddons::default(),
        },
    )
    .expect("encode VLESS reverse worker header");
    let cancel = CancellationToken::new();
    let observer = ();
    let mut report = crate::socks_raw_async_session::AsyncRawSocksSessionReport::new_report();
    let local_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443);
    let peer_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 58443);
    let meta = crate::vless_inbound_transports::VlessCarrierMeta {
        outer_is_tls13_or_reality: false,
        reality_direct: None,
        conn_sni: String::new(),
        conn_alpn: String::new(),
        endpoint: weneed_stream_transport::proxy_protocol::InboundEndpointContext::direct_tcp(
            local_addr, peer_addr,
        ),
    };
    let ctx = crate::vless_inbound_transports::VlessSessionContext {
        local_addr,
        deadline: Instant::now() + BOUND,
        prepared: &prepared_vless,
        services: &services,
        dispatcher: services.tcp_dispatcher.as_ref(),
        admitted_at: Instant::now(),
        cancellation: &cancel,
        observer: &observer,
        streams: &services.resource_budgets.streams,
    };
    let guard = weneed_protocols::inbound::HandshakeDropGuard::new(&observer);
    let send_handshake = async {
        worker_io
            .write_all(&header_bytes)
            .await
            .expect("send reverse worker header");
        worker_io.flush().await.expect("flush reverse worker header");
    };
    let ((), accept_res) = tokio::join!(
        send_handshake,
        crate::vless_inbound_transports::serve_vless_protocol_io(
            server_io, meta, ctx, &mut report, guard,
        )
    );
    assert!(
        matches!(
            accept_res,
            Ok(crate::socks_raw_async_session::AsyncRawSocksSessionTermination::DirectionsClosed)
        ),
        "unexpected reverse worker accept result: {accept_res:?}"
    );
    let mut resp = [0u8; 2];
    worker_io
        .read_exact(&mut resp)
        .await
        .expect("read VLESS reverse response header");
    assert_eq!(resp, [0, 0]);
    let control = read_raw_mux_frame(&mut worker_io).await;
    assert_eq!(control.session_id, crate::vless_reverse::CONTROL_SESSION_ID);
    assert_eq!(control.status, crate::vless_reverse::MuxStatus::New);
    assert!(
        control
            .target
            .as_ref()
            .is_some_and(crate::vless_reverse::MuxTarget::is_reverse_control)
    );
    worker_io
}

async fn shutdown_portal_registry(registry: Arc<crate::vless_reverse::PortalRegistry>) {
    tokio::task::spawn_blocking(move || {
        for pool in registry.all_pools() {
            weneed_protocols::reverse::ReversePoolHandle::begin_shutdown(pool);
        }
        let budget = weneed_protocols::reverse::CloseBudget {
            start: Instant::now(),
            limit: Duration::from_secs(2),
            trigger: weneed_protocols::reverse::DrainTrigger::Shutdown {
                shutdown_drain_secs: 0,
            },
        };
        for pool in registry.all_pools() {
            let shutdown =
                weneed_protocols::reverse::ReversePoolHandle::finish_shutdown(pool, budget);
            assert!(shutdown.clean() && !shutdown.deferred, "{shutdown:?}");
        }
    })
    .await
    .expect("join portal registry shutdown");
}

#[tokio::test]
async fn vless_reverse_relay_adapter_enforces_capabilities_detour_gate_and_dispatch_errors() {
    let counts = Arc::new(RawCounters::default());
    let dst = target();

    let disabled_tcp_plan = reverse_plan(false, true);
    let (disabled_tcp_ep, disabled_owners) = prepare_reverse_endpoint(&disabled_tcp_plan, &counts);
    assert_eq!(disabled_owners.vless_reverse.len(), 1);
    assert_eq!(disabled_owners.vless_reverse[0].tag(), "reverse");
    assert!(matches!(
        disabled_tcp_ep.transport(),
        EndpointTransport::Relay(_)
    ));

    let facts = Arc::new(RawSessionFacts::new());
    for purpose in [forward(&facts, &counts), OpenPurpose::Probe] {
        let err = disabled_tcp_ep
            .open_stream(StreamRequest {
                target: &dst,
                deadline: Instant::now() + BOUND,
                cancel: &CancellationToken::new(),
                purpose,
            })
            .await
            .err()
            .expect("tcpRelay=false must reject stream opens");
        assert_eq!(err, StreamOpenError::RelayDisabled);
        assert_eq!(
            disabled_tcp_ep.dispatch_error(err),
            TcpDispatchError::RouteRejected
        );
    }

    let enabled_plan = reverse_plan(true, false);
    let (enabled_ep, enabled_owners) = prepare_reverse_endpoint(&enabled_plan, &counts);
    assert_eq!(enabled_owners.vless_reverse.len(), 1);

    let detour_err = enabled_ep
        .open_stream(StreamRequest {
            target: &dst,
            deadline: Instant::now() + BOUND,
            cancel: &CancellationToken::new(),
            purpose: OpenPurpose::Detour { counters: &counts },
        })
        .await
        .err()
        .expect("vlessReverse must reject bootstrap detours");
    assert_eq!(detour_err, StreamOpenError::UnsupportedPurpose);
    assert_eq!(
        enabled_ep.dispatch_error(detour_err),
        TcpDispatchError::RouteRejected
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let cancel_err = enabled_ep
        .open_stream(StreamRequest {
            target: &dst,
            deadline: Instant::now() + BOUND,
            cancel: &cancelled,
            purpose: OpenPurpose::Probe,
        })
        .await
        .err()
        .expect("pre-cancelled request must fail");
    assert_eq!(
        enabled_ep.dispatch_error(cancel_err),
        TcpDispatchError::Cancelled
    );

    let deadline_err = enabled_ep
        .open_stream(StreamRequest {
            target: &dst,
            deadline: Instant::now(),
            cancel: &CancellationToken::new(),
            purpose: OpenPurpose::Probe,
        })
        .await
        .err()
        .expect("expired deadline must fail");
    assert_eq!(
        enabled_ep.dispatch_error(deadline_err),
        TcpDispatchError::DeadlineExceeded
    );

    let unbound_err = enabled_ep
        .open_stream(StreamRequest {
            target: &dst,
            deadline: Instant::now() + BOUND,
            cancel: &CancellationToken::new(),
            purpose: OpenPurpose::Probe,
        })
        .await
        .err()
        .expect("unbound portal endpoint must fail");
    let StreamOpenError::Transport(unbound_failure) = unbound_err else {
        panic!("expected transport failure for unbound portal endpoint: {unbound_err:?}");
    };
    assert_eq!(
        (
            unbound_failure.protocol,
            unbound_failure.phase,
            unbound_failure.kind,
        ),
        (Some("vlessReverse"), Phase::Connect, Kind::Internal)
    );
    assert_eq!(
        enabled_ep.dispatch_error(unbound_err),
        TcpDispatchError::EndpointEstablishment {
            protocol: "vlessReverse",
        }
    );

    let denial = crate::PlatformNetworkError::PolicyDenied {
        reason: crate::PlatformPolicyError::Denied,
    };
    assert_eq!(
        enabled_ep.dispatch_error(StreamOpenError::Transport(
            VlessRawFailure::new(Phase::Connect, Kind::Platform(denial))
                .with_protocol("vlessReverse"),
        )),
        TcpDispatchError::Platform(denial)
    );

    assert_released(&counts);
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn vless_reverse_relay_adapter_prunes_disabled_datagrams_and_reports_single_target_udp() {
    use weneed_config_adapter::NativeTunUdpNatPolicy;
    use weneed_protocols::udp_hooks::{
        ServerUdpOutboundKind, ServerUdpRouteRequest, UdpDispatchError,
    };
    use weneed_routing_core::InboundPrincipal;

    let counts = Arc::new(RawCounters::default());
    let disabled_udp_plan = reverse_plan(true, false);
    let (disabled_udp_ep, _) = prepare_reverse_endpoint(&disabled_udp_plan, &counts);
    let EndpointTransport::Relay(disabled_udp_binding) = disabled_udp_ep.transport() else {
        panic!("expected relay binding on vlessReverse endpoint");
    };
    assert!(
        disabled_udp_binding.datagrams.is_none(),
        "udpRelay=false must prune binding.datagrams to None"
    );
    let no_udp_bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
        &disabled_udp_plan,
        NoDns,
        FirstAddress,
        crate::PlatformNetwork::default(),
        reverse_host_policy(),
        None,
        None,
    )
    .expect("prepare packet frontend with udpRelay=false");
    let udp_target = Destination::new(Network::Udp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 53);
    let route_req = ServerUdpRouteRequest {
        logical: udp_target,
        base_mapping: NativeTunUdpNatPolicy::EndpointIndependent,
        base_filtering: NativeTunUdpNatPolicy::EndpointIndependent,
        deadline: Instant::now() + BOUND,
        scope: None,
        source: None,
        local_addr: None,
        source_rewritten: false,
        inbound: None,
        principal: InboundPrincipal::default(),
        initial_payload: None,
        capture_domain: None,
    };
    let route_err = no_udp_bundle
        .udp
        .as_ref()
        .expect("udp dispatcher present")
        .plan_server_udp_route(route_req.clone(), &CancellationToken::new())
        .await;
    assert!(
        matches!(route_err, Err(UdpDispatchError::Unsupported)),
        "udpRelay=false must classify as Endpoint::Unsupported"
    );
    shutdown_portal_registry(Arc::clone(&no_udp_bundle.portal_registry)).await;

    let udp_enabled_plan = reverse_plan(true, true);
    let (udp_ep, _) = prepare_reverse_endpoint(&udp_enabled_plan, &counts);
    let EndpointTransport::Relay(udp_binding) = udp_ep.transport() else {
        panic!("expected relay binding on UDP-capable vlessReverse");
    };
    let datagrams = udp_binding
        .datagrams
        .as_ref()
        .expect("udpRelay=true must retain datagram adapter");
    assert!(!datagrams.supports_multiple_targets());
    assert!(!datagrams.supports_unaddressed_preopen());

    let with_udp_bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
        &udp_enabled_plan,
        NoDns,
        FirstAddress,
        crate::PlatformNetwork::default(),
        reverse_host_policy(),
        None,
        None,
    )
    .expect("prepare packet frontend with udpRelay=true");
    let planned = with_udp_bundle
        .udp
        .as_ref()
        .expect("udp dispatcher present")
        .plan_server_udp_route(route_req, &CancellationToken::new())
        .await
        .expect("plan UDP route over vlessReverse")
        .expect("matched UDP route");
    assert!(
        matches!(
            planned.outbound_kind,
            ServerUdpOutboundKind::Proxy {
                supports_multi_target: false,
                ..
            }
        ),
        "vlessReverse must report multi_target_candidate() == false"
    );
    shutdown_portal_registry(Arc::clone(&with_udp_bundle.portal_registry)).await;
    assert_released(&counts);
}

#[tokio::test]
async fn vless_reverse_relay_adapter_forwards_tcp_source_and_local_into_mux_substreams() {
    use crate::vless_reverse::{
        MUX_OPT_DATA, MuxAddr, MuxFrame, MuxNet, MuxSourcePair, MuxStatus, MuxTarget,
        encode_mux_frame,
    };

    let plan = reverse_plan(true, false);
    let counts = Arc::new(RawCounters::default());
    let (endpoint, owners) = prepare_reverse_endpoint(&plan, &counts);
    let bundle = crate::tcp_outbound::raw::prepare(
        &plan,
        NoDns,
        FirstAddress,
        crate::PlatformNetwork::default(),
        reverse_host_policy(),
        None,
        None,
    )
    .expect("prepare vlessReverse dispatch bundle");
    let portal_refs: Vec<&crate::vless_reverse::PortalOutboundEndpoint> =
        owners.vless_reverse.iter().collect();
    bundle.portal_registry.bind_endpoints(&portal_refs);

    let mut worker_io = tokio::time::timeout(BOUND, attach_in_memory_reverse_worker(&plan, &bundle))
        .await
        .expect("reverse worker handshake within bound");

    let dst = Destination::new(
        Network::Tcp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44))),
        443,
    );
    let v4_src: SocketAddr = "198.51.100.11:51001".parse().expect("valid IPv4 source");
    let v4_loc: SocketAddr = "203.0.113.22:8443".parse().expect("valid IPv4 local");
    let mapped_v6_src: SocketAddr = "[::ffff:198.51.100.77]:55000"
        .parse()
        .expect("valid IPv4-mapped IPv6 source");
    let v6_src: SocketAddr = "[2001:db8::11]:52002".parse().expect("valid IPv6 source");
    let v6_loc: SocketAddr = "[2001:db8::22]:8443".parse().expect("valid IPv6 local");
    let any_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let any_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

    let cases = [
        (
            "ipv4_both",
            Some((Some(v4_src), Some(v4_loc))),
            MuxSourcePair::paired(Some(v4_src), Some(v4_loc), MuxNet::Tcp)
                .expect("paired IPv4 endpoints"),
        ),
        (
            "ipv4_missing_local",
            Some((Some(v4_src), None)),
            MuxSourcePair::paired(Some(v4_src), None, MuxNet::Tcp)
                .expect("IPv4 source with 0.0.0.0:0 local fallback"),
        ),
        (
            "ipv4_missing_source",
            Some((None, Some(v4_loc))),
            MuxSourcePair::paired(None, Some(v4_loc), MuxNet::Tcp)
                .expect("IPv4 local with 0.0.0.0:0 source fallback"),
        ),
        (
            "ipv4_mapped_ipv6_missing_local",
            Some((Some(mapped_v6_src), None)),
            MuxSourcePair::paired(Some(mapped_v6_src), None, MuxNet::Tcp)
                .expect("IPv4-mapped IPv6 canonicalizes to IPv4 with 0.0.0.0:0 fallback"),
        ),
        (
            "ipv6_both",
            Some((Some(v6_src), Some(v6_loc))),
            MuxSourcePair::paired(Some(v6_src), Some(v6_loc), MuxNet::Tcp)
                .expect("paired IPv6 endpoints"),
        ),
        (
            "ipv6_missing_local",
            Some((Some(v6_src), None)),
            MuxSourcePair::paired(Some(v6_src), None, MuxNet::Tcp)
                .expect("IPv6 source with [::]:0 local fallback"),
        ),
        (
            "forward_missing_both",
            Some((None, None)),
            MuxSourcePair::paired(Some(any_v4), Some(any_v4), MuxNet::Tcp)
                .expect("0.0.0.0:0 sentinel pair"),
        ),
        (
            "probe_clears_endpoints",
            None,
            MuxSourcePair::paired(Some(any_v4), Some(any_v4), MuxNet::Tcp)
                .expect("probe 0.0.0.0:0 sentinel pair"),
        ),
    ];

    for (case_name, forward_addrs, expected_pair) in cases {
        let cancel = CancellationToken::new();
        let facts = Arc::new(RawSessionFacts::new());
        let purpose = match forward_addrs {
            Some((source, local)) => OpenPurpose::Forward {
                facts,
                counters: &counts,
                scope: None,
                source,
                local,
            },
            None => OpenPurpose::Probe,
        };
        let ready = tokio::time::timeout(
            BOUND,
            endpoint.open_stream(StreamRequest {
                target: &dst,
                deadline: Instant::now() + BOUND,
                cancel: &cancel,
                purpose,
            }),
        )
        .await
        .expect("open_stream deadline")
        .expect(case_name);

        let new_frame = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
            .await
            .expect("receive MuxStatus::New");
        assert_eq!(new_frame.status, MuxStatus::New, "{case_name}");
        assert_eq!(
            new_frame.target,
            Some(MuxTarget::from_destination(&dst)),
            "{case_name}"
        );
        assert_eq!(
            new_frame.endpoints,
            Some(expected_pair.clone()),
            "{case_name}"
        );
        if case_name == "ipv6_missing_local" {
            assert_eq!(
                expected_pair.local.addr,
                MuxAddr::from_ip(any_v6.ip()),
                "IPv6 missing local must match IPv6 unspecified family"
            );
            assert_eq!(expected_pair.to_socket_addrs(), (Some(v6_src), None));
        }
        if case_name == "ipv4_missing_local" {
            assert_eq!(
                expected_pair.local.addr,
                MuxAddr::from_ip(any_v4.ip()),
                "IPv4 missing local must fall back to 0.0.0.0:0"
            );
            assert_eq!(expected_pair.to_socket_addrs(), (Some(v4_src), None));
        }

        let mut stream = LeafStream::try_from(ready).expect("reverse leaf stream");
        if case_name == "ipv4_both" {
            stream
                .write_all_bytes(b"ping-reverse")
                .await
                .expect("write reverse TCP payload");
            let data_frame = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
                .await
                .expect("receive reverse TCP data frame");
            assert_eq!(data_frame.session_id, new_frame.session_id);
            assert_eq!(data_frame.status, MuxStatus::Keep);
            assert_eq!(data_frame.payload.as_deref(), Some(b"ping-reverse".as_slice()));

            let reply_wire = encode_mux_frame(&MuxFrame {
                session_id: new_frame.session_id,
                status: MuxStatus::Keep,
                opt: MUX_OPT_DATA,
                target: None,
                endpoints: None,
                payload: Some(b"pong-reverse".to_vec()),
            })
            .expect("encode reverse TCP reply");
            worker_io
                .write_all(&reply_wire)
                .await
                .expect("write reverse TCP reply");
            worker_io.flush().await.expect("flush reverse TCP reply");
            let mut reply_buf = [0u8; 12];
            let n = tokio::time::timeout(BOUND, stream.read_bytes(&mut reply_buf))
                .await
                .expect("read reverse TCP reply within bound")
                .expect("read reverse TCP reply");
            assert_eq!(&reply_buf[..n], b"pong-reverse");
        }
        drop(stream);
        let end_frame = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
            .await
            .expect("receive substream End");
        assert_eq!(end_frame.session_id, new_frame.session_id);
        assert_eq!(end_frame.status, MuxStatus::End);
    }

    drop(worker_io);
    shutdown_portal_registry(Arc::clone(&bundle.portal_registry)).await;
    assert_released(&counts);
}

#[cfg(feature = "udp-relay")]
#[tokio::test]
async fn vless_reverse_relay_adapter_forwards_udp_source_and_local_into_mux_substreams() {
    use crate::vless_reverse::{
        MUX_OPT_DATA, MuxAddr, MuxFrame, MuxNet, MuxSourcePair, MuxStatus, MuxTarget,
        encode_mux_frame,
    };
    use weneed_protocols::udp_hooks::UdpOutboundOpenRequest;

    let plan = reverse_plan(true, true);
    let counts = Arc::new(RawCounters::default());
    let (endpoint, owners) = prepare_reverse_endpoint(&plan, &counts);
    let bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
        &plan,
        NoDns,
        FirstAddress,
        crate::PlatformNetwork::default(),
        reverse_host_policy(),
        None,
        None,
    )
    .expect("prepare UDP-enabled vlessReverse bundle");
    let portal_refs: Vec<&crate::vless_reverse::PortalOutboundEndpoint> =
        owners.vless_reverse.iter().collect();
    bundle.portal_registry.bind_endpoints(&portal_refs);

    let mut worker_io = tokio::time::timeout(BOUND, attach_in_memory_reverse_worker(&plan, &bundle))
        .await
        .expect("reverse worker handshake within bound");

    let EndpointTransport::Relay(binding) = endpoint.transport() else {
        panic!("expected Relay binding for vlessReverse");
    };
    let datagrams = binding
        .datagrams
        .as_ref()
        .expect("vlessReverse datagram adapter");

    let udp_dst = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))),
        5353,
    );
    let v4_src: SocketAddr = "198.51.100.33:53001".parse().expect("valid IPv4 source");
    let v4_loc: SocketAddr = "203.0.113.44:5353".parse().expect("valid IPv4 local");
    let v6_src: SocketAddr = "[2001:db8::33]:54002".parse().expect("valid IPv6 source");
    let any_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

    for (source, local, expected_pair, expect_v6_fallback) in [
        (
            Some(v4_src),
            Some(v4_loc),
            MuxSourcePair::paired(Some(v4_src), Some(v4_loc), MuxNet::Udp)
                .expect("paired UDP IPv4 endpoints"),
            false,
        ),
        (
            Some(v6_src),
            None,
            MuxSourcePair::paired(Some(v6_src), None, MuxNet::Udp)
                .expect("UDP IPv6 source with [::]:0 local fallback"),
            true,
        ),
        (
            None,
            None,
            MuxSourcePair::paired(Some(any_v4), Some(any_v4), MuxNet::Udp)
                .expect("UDP 0.0.0.0:0 sentinel pair"),
            false,
        ),
    ] {
        let cancel = CancellationToken::new();
        let conn = tokio::time::timeout(
            BOUND,
            datagrams.associate(
                RelayRequest {
                    target: &udp_dst,
                    deadline: Instant::now() + BOUND,
                    cancel: &cancel,
                    scope: None,
                    source,
                    local,
                },
                false,
            ),
        )
        .await
        .expect("UDP associate deadline")
        .expect("open reverse UDP association");

        let new_frame = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
            .await
            .expect("receive UDP MuxStatus::New");
        assert_eq!(new_frame.status, MuxStatus::New);
        assert_eq!(new_frame.target, Some(MuxTarget::from_destination(&udp_dst)));
        assert_eq!(new_frame.endpoints, Some(expected_pair.clone()));
        if expect_v6_fallback {
            assert_eq!(expected_pair.local.addr, MuxAddr::Ipv6([0; 16]));
            assert_eq!(expected_pair.to_socket_addrs(), (Some(v6_src), None));
        }

        let (_, mut writer) = conn
            .try_into_multi_target()
            .err()
            .expect("vlessReverse UDP connection is single-target")
            .split();
        writer.finish().await.expect("finish UDP association");
        let end_frame = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
            .await
            .expect("receive UDP substream End");
        assert_eq!(end_frame.session_id, new_frame.session_id);
        assert_eq!(end_frame.status, MuxStatus::End);
    }

    let cancel = CancellationToken::new();
    let opened = tokio::time::timeout(
        BOUND,
        bundle
            .udp
            .as_ref()
            .expect("udp dispatcher")
            .open_outbound_index(
                UdpOutboundOpenRequest {
                    outbound_index: 0,
                    selection: None,
                    logical: udp_dst.clone(),
                    allow_multi_target: true,
                    deadline: Instant::now() + BOUND,
                    scope: None,
                    source: Some(v4_src),
                },
                &cancel,
            ),
    )
    .await
    .expect("dispatcher open_outbound_index deadline")
    .expect("dispatcher open reverse UDP");

    let disp_new = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
        .await
        .expect("receive dispatcher UDP MuxStatus::New");
    assert_eq!(disp_new.status, MuxStatus::New);
    assert_eq!(disp_new.target, Some(MuxTarget::from_destination(&udp_dst)));
    assert_eq!(
        disp_new.endpoints,
        MuxSourcePair::paired(Some(v4_src), None, MuxNet::Udp),
        "UDP dispatcher must forward ctx.source with local=None (0.0.0.0:0 fallback)"
    );

    let (mut reader, mut writer) = opened
        .connection
        .expect("established reverse UDP connection")
        .try_into_multi_target()
        .err()
        .expect("single-target reverse UDP connection")
        .split();
    writer
        .send(b"udp-ping")
        .await
        .expect("send reverse UDP datagram");
    let keep_frame = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
        .await
        .expect("receive reverse UDP datagram frame");
    assert_eq!(keep_frame.session_id, disp_new.session_id);
    assert_eq!(keep_frame.status, MuxStatus::Keep);
    assert_eq!(keep_frame.payload.as_deref(), Some(b"udp-ping".as_slice()));

    let reply_wire = encode_mux_frame(&MuxFrame {
        session_id: disp_new.session_id,
        status: MuxStatus::Keep,
        opt: MUX_OPT_DATA,
        target: Some(MuxTarget::from_destination(&udp_dst)),
        endpoints: None,
        payload: Some(b"udp-pong".to_vec()),
    })
    .expect("encode reverse UDP reply");
    worker_io
        .write_all(&reply_wire)
        .await
        .expect("write reverse UDP reply");
    worker_io.flush().await.expect("flush reverse UDP reply");
    let received = tokio::time::timeout(BOUND, reader.recv())
        .await
        .expect("recv reverse UDP reply within bound")
        .expect("recv reverse UDP reply");
    assert_eq!(received, b"udp-pong");

    writer.finish().await.expect("finish dispatcher UDP writer");
    let disp_end = tokio::time::timeout(BOUND, read_business_mux_frame(&mut worker_io))
        .await
        .expect("receive dispatcher UDP End");
    assert_eq!(disp_end.session_id, disp_new.session_id);
    assert_eq!(disp_end.status, MuxStatus::End);

    drop((reader, opened.stream, worker_io));
    shutdown_portal_registry(Arc::clone(&bundle.portal_registry)).await;
    assert_released(&counts);
}
