// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! End-to-end loopback and lifecycle invariant tests for `protocol = "nowhereEgress"`:
//! - TLS 1.3 Hydra (`1` seed pre-warm, `+2` scale-up on `FlowStart`, `maxPendingTls` `BUSY`,
//!   unbound Portal `AuthRole::Egress` rejection, TCP half-close);
//! - QUIC v1 persistent `Stream 0` registration (`AuthFrame + FIN` -> `Accepted + FIN`,
//!   Portal server-initiated streams `1, 5, ...`, illegal client-initiated stream rejection);
//! - Cross-carrier TCP and `0B` / `32,769B` fragmented UDP bridging via
//!   `UdpDispatcher::try_open_unaddressed_multi_target_udp`
//!   (`Vector QUIC <-> Portal <-> Egress TLS` and `Vector TLS <-> Portal <-> Egress QUIC`);
//! - Indexed FIFO prompt RAII removal on zero-traffic controllable TTL expiry and peer disconnect;
//! - Active post-claim mTLS revocation (`serverClientAuthGen`) tearing down idle claimed flows;
//! - Two-phase hot-reload rollback isolation and committed Hydra `tlsPoolMax` dynamic shrink.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use std::net::UdpSocket as StdUdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(all(feature = "quic", feature = "udp-relay"))]
use quinn::crypto::rustls::QuicClientConfig;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use weneed_config_adapter::{
    GeneralQuicLimits, InboundProtocolPlan, NativeQuicGeneralPlan, OutboundProtocolPlan,
    parse_native_config_json,
};
use weneed_nowhere_wire::auth::{
    AuthKeys, AuthRole, AuthTransport, EXPORTER_LABEL, EXPORTER_LEN, SharedKey,
};
use weneed_nowhere_wire::wire::{RegistrationResult, Request, SetupResult};
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use weneed_platform_net::connection_budget::ConnectionBudget;
use weneed_platform_net::connection_budget::CoreResourceBudgets;
use weneed_platform_net::listener_socket::InboundStreamIo;
use weneed_platform_net::ntp_clock::NtpClock;
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use weneed_quic_transport::QuicMemoryBudget;
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use weneed_quic_transport::runtime::SessionOwners;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{Destination, DomainName, FirstAddress, Host, Network};
use weneed_stream_transport::proxy_protocol::InboundEndpointContext;
use zeroize::Zeroizing;

#[cfg(all(feature = "quic", feature = "udp-relay"))]
use super::super::quic::configure_endpoint_config;
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use super::super::{Vector, prepare_nowhere_quic_endpoint, run_nowhere_quic_endpoint};
use super::super::{
    Portal, PortalEgressOutbound, PortalEgressRegistry, PreparedNowhereEgressInbound,
    stage_nowhere_egress,
};
use super::super::address::{read_request, send_setup_result};
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use super::fixture::POST_FIN_TRAILER;
use super::fixture::{
    EchoTcpDispatcher, GeneratedCert, LoopbackResolver, MorphSpec, TEST_SHARED_KEY,
    generate_test_cert, make_host_policy, make_session_policy, read_to_end_boxed,
    split_external_ready, write_all_boxed,
};
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use crate::inbound::BoundDatagram;
use crate::inbound::{InboundServices, InboundStream, InboundTable, PreparedInboundSlot};
use crate::native_socks_transport::{
    NativeDispatch, NativeFuture, NativeTcpDispatcher, TcpDispatchRequest,
};
use crate::raw_tls_async::RawTlsAsyncStream;
use crate::reverse::{
    ActiveReversePools, ReverseReloadHandoffHandle, ReverseStartupContext, ReverseTransaction,
    enter_reverse_reload_handoff,
};
use crate::socks_raw_async_session::RawUploadReady;
#[cfg(feature = "udp-relay")]
use crate::udp_hooks::{
    PreopenedMultiTargetUdp, PreopenedUdpRoutePlanner, ServerProxyUdpAssociation,
    ServerUdpOutboundKind, ServerUdpRoutePlan, UdpDestinationOpenRequest, UdpDispatchError,
    UdpDispatcher, UdpOpen, UdpOutboundOpenRequest, UdpRouteBucket,
    UnaddressedMultiTargetUdpRequest,
};
#[cfg(all(feature = "quic", feature = "udp-relay"))]
use crate::vless_raw_native::{RawEndpointPrepareContext, RawEndpointRuntime};
use crate::vless_raw_io::VlessRawUploadEnd;
use crate::vless_raw_state::{RawCounters, RawSessionFacts};
use crate::{
    AllowAllSocketPolicy, LogRuntime, PlatformNetwork, PlatformNetworkCoverage, PolicyEnforcer,
    SocksConnectHost, TcpDispatchError,
};

struct EgressForwardTcpDispatcher {
    egress_out: PortalEgressOutbound,
}

impl NativeTcpDispatcher for EgressForwardTcpDispatcher {
    type Session = RawUploadReady;

    fn accepts_target(&self, _host: &SocksConnectHost) -> bool {
        true
    }

    fn dispatch_tcp<'a>(
        &'a self,
        request: TcpDispatchRequest<'a>,
    ) -> NativeFuture<'a, Result<NativeDispatch<Self::Session>, TcpDispatchError>> {
        let host = match request.pending.host() {
            SocksConnectHost::Ip(ip) => Host::Ip(*ip),
            SocksConnectHost::Domain(bytes) => {
                let s = std::str::from_utf8(bytes).unwrap_or("invalid.test");
                let Ok(dom) = DomainName::new(s) else {
                    return Box::pin(async { Err(TcpDispatchError::Internal) });
                };
                Host::Domain(dom)
            }
        };
        let target = Destination::new(Network::Tcp, host, request.pending.port());
        let deadline = request.deadline;
        let cancel = request.cancel;
        Box::pin(async move {
            let ready = self
                .egress_out
                .connect(
                    &target,
                    deadline,
                    cancel,
                    Arc::new(RawSessionFacts::new()),
                    None,
                )
                .await
                .map_err(|_| TcpDispatchError::Internal)?;
            Ok(NativeDispatch::UploadReady(ready))
        })
    }
}

#[cfg(feature = "udp-relay")]
struct EgressForwardRoutePlanner {
    outbound_index: usize,
}

#[cfg(feature = "udp-relay")]
impl PreopenedUdpRoutePlanner for EgressForwardRoutePlanner {
    fn plan_preopened_packet(
        &self,
        logical: &Destination,
        base_mapping: weneed_config_adapter::NativeTunUdpNatPolicy,
        base_filtering: weneed_config_adapter::NativeTunUdpNatPolicy,
    ) -> Result<ServerUdpRoutePlan, UdpDispatchError> {
        Ok(ServerUdpRoutePlan {
            bucket: UdpRouteBucket {
                outbound_index: self.outbound_index,
                mapping: base_mapping,
                filtering: base_filtering,
            },
            effective_target: logical.clone(),
            outbound_kind: ServerUdpOutboundKind::Proxy {
                group_cancel: None,
                supports_multi_target: true,
                assoc_mode: weneed_config_adapter::UdpAssociationMode::Auto,
            },
            resolver_scope: None,
            udp_timeout_secs_override: None,
            udp_disable_domain_unmapping: false,
        })
    }
}

#[cfg(feature = "udp-relay")]
struct EgressForwardUdpDispatcher {
    egress_out: PortalEgressOutbound,
}

#[cfg(feature = "udp-relay")]
impl UdpDispatcher for EgressForwardUdpDispatcher {
    fn open_destination<'a>(
        &'a self,
        _req: UdpDestinationOpenRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn open_server_proxy_udp_association<'a>(
        &'a self,
        req: UdpOutboundOpenRequest,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<ServerProxyUdpAssociation, UdpDispatchError>> {
        Box::pin(async move {
            let (reader, writer) = self
                .egress_out
                .open_multi_target_pair(req.deadline, cancel)
                .await?;
            Ok(ServerProxyUdpAssociation::MultiTarget {
                reader,
                writer,
                stream: None,
            })
        })
    }

    fn try_open_unaddressed_multi_target_udp<'a>(
        &'a self,
        req: UnaddressedMultiTargetUdpRequest<'a>,
        cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<PreopenedMultiTargetUdp>, UdpDispatchError>> {
        let deadline = req.deadline;
        let outbound_index = self.egress_out.outbound_index();
        let session_permit = crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
            None,
            req.inbound_tag,
            req.udp_nat,
        )
        .ok()
        .flatten();
        Box::pin(async move {
            let (reader, writer) = self
                .egress_out
                .open_multi_target_pair(deadline, cancel)
                .await?;
            Ok(Some(PreopenedMultiTargetUdp {
                outbound_index,
                reader,
                writer,
                stream: None,
                session_permit,
                route_cancel: None,
                route_planner: Arc::new(EgressForwardRoutePlanner { outbound_index }),
            }))
        })
    }
}

struct BuiltNode {
    #[cfg(all(feature = "quic", feature = "udp-relay"))]
    portals: Vec<Arc<Portal>>,
    egress_outbounds: Vec<PortalEgressOutbound>,
    services: Arc<InboundServices>,
    reverse_pools: ActiveReversePools,
}

fn prepare_node_with_handoff(
    config_json: &serde_json::Value,
    timeout: Duration,
    clock: &Arc<NtpClock>,
    forward_portal_egress: bool,
    previous: Option<&ActiveReversePools>,
) -> BuiltNode {
    // Capture the same reserved view that a real startup worker receives.
    let reserved = previous.map(|expected| {
        let source = crate::reverse::current_reverse_handoff().expect("open reload scope");
        assert!(source.ptr_eq(expected), "reload source identity");
        source
    });
    let previous = reserved.as_ref();
    let parsed = Arc::new(
        parse_native_config_json(&config_json.to_string()).expect("parse nowhereEgress config"),
    );
    let mut slots = Vec::with_capacity(parsed.inbounds().len());
    #[cfg(all(feature = "quic", feature = "udp-relay"))]
    let mut portals = Vec::new();
    for handler in parsed.inbounds() {
        match handler.protocol() {
            InboundProtocolPlan::Nowhere(_) => {
                let portal = Arc::new(
                    Portal::prepare(
                        handler,
                        make_host_policy(timeout),
                        NativeQuicGeneralPlan::default(),
                        GeneralQuicLimits::default(),
                        clock,
                    )
                    .expect("prepare Portal inbound"),
                );
                #[cfg(all(feature = "quic", feature = "udp-relay"))]
                portals.push(Arc::clone(&portal));
                slots.push(PreparedInboundSlot::Nowhere(portal));
            }
            InboundProtocolPlan::NowhereEgress(_) => {
                let eg = Arc::new(
                    PreparedNowhereEgressInbound::prepare(handler)
                        .expect("prepare NowhereEgress inbound"),
                );
                slots.push(PreparedInboundSlot::NowhereEgress(eg));
            }
            other => panic!("unexpected inbound protocol in test: {other:?}"),
        }
    }

    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let budgets = CoreResourceBudgets::from_limits(parsed.limits());
    let io_counters = Arc::new(RawCounters::default());
    let nowhere_egress_registry = Arc::new(
        PortalEgressRegistry::from_config(&parsed, previous)
            .expect("PortalEgressRegistry::from_config"),
    );

    let mut egress_outbounds = Vec::new();
    for (idx, outbound) in parsed.outbounds().iter().enumerate() {
        if let OutboundProtocolPlan::NowhereEgress(plan) = outbound.protocol() {
            egress_outbounds.push(PortalEgressOutbound::new(
                outbound.tag(),
                idx,
                plan,
                Arc::clone(&io_counters),
            ));
        }
    }
    let egress_refs: Vec<&PortalEgressOutbound> = egress_outbounds.iter().collect();
    nowhere_egress_registry.bind_endpoints(&egress_refs);

    let tcp_dispatcher: Arc<dyn NativeTcpDispatcher<Session = RawUploadReady>> =
        if forward_portal_egress {
            let eg_out = egress_outbounds
                .first()
                .cloned()
                .expect("Portal nowhereEgress outbound at index 0");
            Arc::new(EgressForwardTcpDispatcher { egress_out: eg_out })
        } else {
            Arc::new(EchoTcpDispatcher)
        };

    #[cfg(feature = "udp-relay")]
    let udp_dispatcher: Option<Arc<dyn UdpDispatcher>> = if forward_portal_egress {
        let eg_out = egress_outbounds
            .first()
            .cloned()
            .expect("Portal nowhereEgress outbound for UDP");
        Some(Arc::new(EgressForwardUdpDispatcher { egress_out: eg_out }))
    } else {
        #[cfg(all(feature = "quic", feature = "udp-relay"))]
        {
            Some(Arc::new(super::fixture::udp_echo_dispatcher()))
        }
        #[cfg(not(all(feature = "quic", feature = "udp-relay")))]
        {
            None
        }
    };

    let outbound_tags: Arc<[Box<str>]> = parsed
        .outbounds()
        .iter()
        .map(|o| Box::from(o.tag()))
        .collect();
    let table = InboundTable::prepare(Arc::clone(&parsed), slots, Vec::new(), &budgets)
        .expect("prepare InboundTable");
    let services = Arc::new(InboundServices {
        table,
        platform: platform.clone(),
        resolution_backend: crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
            LoopbackResolver,
        )),
        selector: Arc::new(FirstAddress),
        log_runtime: LogRuntime::new_prepared(parsed.log()),
        portal_registry: Arc::default(),
        nowhere_egress_registry,
        #[cfg(feature = "udp-relay")]
        udp_dispatcher,
        tcp_dispatcher,
        registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
        io_counters,
        stats: Arc::new(crate::stats_hooks::NoopStatsSink),
        outbound_tags,
        establishment_timeout: timeout,
        max_streams_per_connection: 128,
        xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
        resource_budgets: budgets,
    });

    let reverse_pools = ActiveReversePools::default();
    let enforcer = Arc::new(PolicyEnforcer::new(
        parsed.connection_policy().clone(),
        Arc::clone(clock),
    ));
    let startup = ReverseStartupContext {
        services: &services,
        platform: &platform,
        client: None,
        enforcer: &enforcer,
        policy: make_session_policy(timeout),
    };
    let mut tx = ReverseTransaction::default();
    stage_nowhere_egress(&startup, previous, &mut tx).expect("stage_nowhere_egress");
    reverse_pools
        .commit_transaction(tx, previous)
        .expect("ActiveReversePools::commit_transaction");

    BuiltNode {
        #[cfg(all(feature = "quic", feature = "udp-relay"))]
        portals,
        egress_outbounds,
        services,
        reverse_pools,
    }
}

fn build_node(
    config_json: &serde_json::Value,
    timeout: Duration,
    clock: &Arc<NtpClock>,
    forward_portal_egress: bool,
) -> BuiltNode {
    prepare_node_with_handoff(config_json, timeout, clock, forward_portal_egress, None)
}

async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if pred() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

fn spawn_tcp_portal_listener(
    listener: TcpListener,
    inbound_index: usize,
    services: Arc<InboundServices>,
    timeout: Duration,
    stop: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let local_addr = listener.local_addr().expect("TCP listener local_addr");
    let driver = services.accepted_stream_driver(inbound_index);
    tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((tcp, peer_addr)) = accepted else { break };
                    let svc = Arc::clone(&services);
                    let conn_cancel = stop.clone();
                    let outer_permit = svc
                        .table
                        .budget(inbound_index)
                        .and_then(|b| svc.resource_budgets.admit_outer_inbound(b, Some(peer_addr.ip())));
                    let Some(outer_permit) = outer_permit else {
                        drop(tcp);
                        continue;
                    };
                    let fut = async move {
                        let observer = svc.registry.register();
                        let stream = InboundStream {
                            socket: InboundStreamIo::Tcp(tcp),
                            endpoint: InboundEndpointContext::direct_tcp(local_addr, peer_addr),
                            admitted_at: Instant::now(),
                            policy: make_session_policy(timeout),
                            cancellation: &conn_cancel,
                            observer: &observer,
                            streams: &svc.resource_budgets.streams,
                            outer_permit: Some(outer_permit),
                        };
                        drop(stream.serve_listener(inbound_index, &svc, None).await);
                    };
                    if let Some(ref handle) = driver {
                        tasks.spawn_on(fut, handle);
                    } else {
                        tasks.spawn(fut);
                    }
                }
            }
        }
        while tasks.join_next().await.is_some() {}
    })
}

async fn dial_raw_plain_tls_egress_with_client_cert(
    addr: SocketAddr,
    server_cert: &GeneratedCert,
    client_cert: Option<&GeneratedCert>,
    shared_key_str: &str,
) -> (RegistrationResult, RawTlsAsyncStream<TcpStream>) {
    let tcp = TcpStream::connect(addr).await.expect("connect raw TCP");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(server_cert.cert_der.clone())
        .expect("add server root cert");
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 versions")
        .with_root_certificates(roots);
    let mut client_tls = if let Some(cc) = client_cert {
        let key_der = <rustls::pki_types::PrivateKeyDer<'static> as rustls::pki_types::pem::PemObject>::from_pem_slice(
            cc.key_pem.as_bytes(),
        )
        .expect("parse client private key PEM");
        builder
            .with_client_auth_cert(vec![cc.cert_der.clone()], key_der)
            .expect("with_client_auth_cert")
    } else {
        builder.with_no_client_auth()
    };
    client_tls.alpn_protocols = vec![b"nw3".to_vec()];
    let sni = rustls::pki_types::ServerName::try_from("portal.nowhere.test").expect("SNI");
    let conn = rustls::ClientConnection::new(Arc::new(client_tls), sni).expect("ClientConnection");
    let mut tls = RawTlsAsyncStream::new(tcp, conn, Arc::new(RawSessionFacts::new()));
    tls.complete_handshake()
        .await
        .expect("raw TLS 1.3 handshake");
    let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
    tls.inner_ref()
        .export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
        .expect("export TLS keying material");
    let key = SharedKey::parse(shared_key_str).expect("parse SharedKey");
    let frame =
        AuthKeys::derive(&key).compute_frame(AuthRole::Egress, AuthTransport::Tls, &exporter);
    tls.write_all(frame.as_bytes())
        .await
        .expect("write Egress AuthFrame");
    tls.flush().await.expect("flush Egress AuthFrame");
    let code = tls.read_u8().await.expect("read RegistrationResult byte");
    let decoded = RegistrationResult::decode(code).expect("decode RegistrationResult");
    (decoded, tls)
}

async fn dial_raw_plain_tls_egress(
    addr: SocketAddr,
    cert: &GeneratedCert,
    shared_key_str: &str,
) -> (RegistrationResult, RawTlsAsyncStream<TcpStream>) {
    dial_raw_plain_tls_egress_with_client_cert(addr, cert, None, shared_key_str).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_egress_hydra_seed_scale_up_busy_cap_and_unbound_rejection() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let morph = MorphSpec::OFF;

    let portal_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind Portal TCP listener");
    let portal_addr = portal_listener.local_addr().expect("Portal addr");

    let portal_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-portal-in",
            "protocol": "nowhere",
            "listen": { "address": "127.0.0.1", "port": portal_addr.port(), "networks": ["tcp"] },
            "settings": {
                "carriers": ["tls"],
                "key": TEST_SHARED_KEY,
                "morph": morph.to_server_json()
            },
            "security": {
                "type": "tls",
                "handshakeTimeoutSecs": 5,
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{
            "tag": "eg-out",
            "protocol": "nowhereEgress",
            "settings": {
                "inbound": "nw-portal-in",
                "maxPendingTls": 2,
                "tlsStandbyTtlSecs": 60
            }
        }],
        "route": { "final": "eg-out" }
    });
    let egress_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "eg-in",
            "protocol": "nowhereEgress",
            "settings": {
                "outbound": "nw-egress-dial",
                "tlsPoolMax": 2,
                "tlsStandbyTtlSecs": 60,
                "reconnectIntervalSecs": 1
            }
        }],
        "outbound": [
            {
                "tag": "nw-egress-dial",
                "protocol": "nowhere",
                "server": { "address": "127.0.0.1", "port": portal_addr.port() },
                "settings": {
                    "carrier": "tls",
                    "key": TEST_SHARED_KEY,
                    "morph": morph.to_client_json()
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "trust": { "pinnedCertSha256Only": [cert.sha256_hex] }
                    }
                }
            },
            { "tag": "direct-out", "protocol": "direct" }
        ],
        "route": { "final": "direct-out" }
    });

    let live_reg = weneed_tls_certs::live_reload::LiveReloadRegistry::new(
        &weneed_config_adapter::NativeTrustPlan::default(),
    )
    .expect("LiveReloadRegistry");
    let portal_node = {
        let _scope = weneed_tls_certs::live_reload::enter_prepare_scope(&live_reg);
        build_node(&portal_cfg, Duration::from_secs(5), &clock, true)
    };
    let portal_stop = CancellationToken::new();
    let listener_task = spawn_tcp_portal_listener(
        portal_listener,
        0,
        Arc::clone(&portal_node.services),
        Duration::from_secs(5),
        portal_stop.clone(),
    );

    let egress_node = build_node(&egress_cfg, Duration::from_secs(5), &clock, false);
    let eg_outbound = portal_node.egress_outbounds[0].clone();

    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("reverse-tls.nowhere.test").expect("domain")),
        8443,
    );
    let cancel = CancellationToken::new();
    let ready = eg_outbound
        .connect(
            &target,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("PortalEgressOutbound::connect over Hydra TLS standby");
    let (mut reader, mut writer) = split_external_ready(ready);
    write_all_boxed(&mut writer, b"hydra-payload")
        .await
        .expect("write reverse TCP payload");
    let end = writer
        .0
        .finish_upload_boxed()
        .await
        .expect("finish_upload_boxed");
    assert!(
        matches!(end, VlessRawUploadEnd::TlsCloseNotifyFlushed { .. }),
        "expected TlsCloseNotifyFlushed on claimed TLS Egress flow, got {end:?}"
    );
    let echoed = read_to_end_boxed(&mut reader)
        .await
        .expect("read echoed reverse TCP response");
    assert_eq!(
        echoed,
        b"reverse-tls.nowhere.test:8443\nhydra-payload|after-fin"
    );

    let fill_deadline = Instant::now() + Duration::from_secs(10);
    let mut extra_keepalive = Vec::new();
    let saw_busy = loop {
        let (res, mut stream) = dial_raw_plain_tls_egress(portal_addr, &cert, TEST_SHARED_KEY).await;
        if res == RegistrationResult::Busy {
            let mut eof_probe = [0u8; 4];
            let n = stream.read(&mut eof_probe).await.unwrap_or(0);
            assert_eq!(n, 0, "Portal must close TLS stream cleanly after BUSY");
            break true;
        }
        extra_keepalive.push(stream);
        if Instant::now() >= fill_deadline {
            break false;
        }
    };
    assert!(saw_busy, "Portal must return BUSY once maxPendingTls=2 is reached");

    let pool = portal_node
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-portal-in")
        .expect("bound nowhereEgress pool");
    assert!(
        wait_until(Duration::from_secs(10), || {
            pool.fifo_len() >= 1
                && pool.pending_tls_count() >= 1
                && portal_node.services.registry.is_empty()
        })
        .await,
        "Idle Egress TLS standbys must contribute 0 active business sessions (fifo={}, pending_tls={}, registry={})",
        pool.fifo_len(),
        pool.pending_tls_count(),
        portal_node.services.registry.len()
    );
    drop(extra_keepalive);

    let unbound_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind unbound Portal");
    let unbound_addr = unbound_listener.local_addr().expect("unbound addr");
    let unbound_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "unbound-in",
            "protocol": "nowhere",
            "listen": { "address": "127.0.0.1", "port": unbound_addr.port(), "networks": ["tcp"] },
            "settings": {
                "carriers": ["tls"],
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false }
            },
            "security": {
                "type": "tls",
                "handshakeTimeoutSecs": 1,
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{ "tag": "direct-out", "protocol": "direct" }],
        "route": { "final": "direct-out" }
    });
    let unbound_node = build_node(&unbound_cfg, Duration::from_secs(2), &clock, false);
    let unbound_stop = CancellationToken::new();
    let unbound_task = spawn_tcp_portal_listener(
        unbound_listener,
        0,
        Arc::clone(&unbound_node.services),
        Duration::from_secs(2),
        unbound_stop.clone(),
    );
    let tcp_probe = TcpStream::connect(unbound_addr)
        .await
        .expect("connect unbound Portal");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).expect("add root");
    let mut client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"nw3".to_vec()];
    let sni = rustls::pki_types::ServerName::try_from("portal.nowhere.test").expect("SNI");
    let tls_conn =
        rustls::ClientConnection::new(Arc::new(client_tls), sni).expect("ClientConnection");
    let mut tls_probe = RawTlsAsyncStream::new(tcp_probe, tls_conn, Arc::new(RawSessionFacts::new()));
    tls_probe
        .complete_handshake()
        .await
        .expect("unbound TLS handshake");
    let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
    tls_probe
        .inner_ref()
        .export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
        .expect("exporter");
    let key = SharedKey::parse(TEST_SHARED_KEY).expect("key");
    let eg_frame =
        AuthKeys::derive(&key).compute_frame(AuthRole::Egress, AuthTransport::Tls, &exporter);
    tls_probe
        .write_all(eg_frame.as_bytes())
        .await
        .expect("write rejected Egress AuthFrame");
    tls_probe.flush().await.expect("flush");
    let mut rej_buf = [0u8; 4];
    let rej_read = tokio::time::timeout(Duration::from_secs(5), tls_probe.read(&mut rej_buf))
        .await
        .expect("unbound Portal closed within handshake deadline");
    assert!(
        matches!(rej_read, Ok(0) | Err(_)),
        "Unbound Portal must never send RegistrationResult::Accepted: {rej_read:?}"
    );

    unbound_stop.cancel();
    unbound_task.await.expect("join unbound listener");
    assert!(unbound_node.reverse_pools.retire(1, Duration::from_secs(3)).clean());

    assert!(egress_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());
    portal_stop.cancel();
    listener_task.await.expect("join Portal listener");
    assert!(portal_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fifo_promptly_evicts_expired_and_disconnected_entries_under_zero_traffic() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let portal_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind Portal TCP");
    let portal_addr = portal_listener.local_addr().expect("Portal addr");

    let portal_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-fifo-in",
            "protocol": "nowhere",
            "listen": { "address": "127.0.0.1", "port": portal_addr.port(), "networks": ["tcp"] },
            "settings": {
                "carriers": ["tls"],
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false }
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{
            "tag": "eg-fifo-out",
            "protocol": "nowhereEgress",
            "settings": {
                "inbound": "nw-fifo-in",
                "maxPendingTls": 8,
                "tlsStandbyTtlSecs": 60
            }
        }],
        "route": { "final": "eg-fifo-out" }
    });

    let live_reg = weneed_tls_certs::live_reload::LiveReloadRegistry::new(
        &weneed_config_adapter::NativeTrustPlan::default(),
    )
    .expect("LiveReloadRegistry");
    let portal_node = {
        let _scope = weneed_tls_certs::live_reload::enter_prepare_scope(&live_reg);
        build_node(&portal_cfg, Duration::from_secs(5), &clock, true)
    };
    let pool = portal_node
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-fifo-in")
        .expect("PortalEgressPool");
    let portal_stop = CancellationToken::new();
    let listener_task = spawn_tcp_portal_listener(
        portal_listener,
        0,
        Arc::clone(&portal_node.services),
        Duration::from_secs(5),
        portal_stop.clone(),
    );

    // 1. Peer disconnect under zero Vector traffic must remove FIFO entries promptly.
    let (r1, mut s1) = dial_raw_plain_tls_egress(portal_addr, &cert, TEST_SHARED_KEY).await;
    let (r2, mut s2) = dial_raw_plain_tls_egress(portal_addr, &cert, TEST_SHARED_KEY).await;
    assert_eq!(r1, RegistrationResult::Accepted);
    assert_eq!(r2, RegistrationResult::Accepted);
    assert!(
        wait_until(Duration::from_secs(3), || pool.fifo_len() == 2).await,
        "expected 2 registered TLS standbys in FIFO"
    );
    drop(s1.shutdown().await);
    drop(s1);
    drop(s2.shutdown().await);
    drop(s2);
    assert!(
        wait_until(Duration::from_secs(5), || {
            pool.fifo_len() == 0
                && pool.pending_tls_count() == 0
                && portal_node.services.io_counters.io.values().0 == 0
        })
        .await,
        "disconnected standbys must be evicted from FIFO with zero Vector claim calls"
    );

    // 2. Controllable short-TTL expiry (120ms) under zero Vector traffic must remove FIFO entries promptly.
    pool.set_test_standby_ttl(Duration::from_millis(120));
    let (r3, _s3) = dial_raw_plain_tls_egress(portal_addr, &cert, TEST_SHARED_KEY).await;
    assert_eq!(r3, RegistrationResult::Accepted);
    assert!(
        wait_until(Duration::from_secs(5), || {
            pool.fifo_len() == 0
                && pool.pending_tls_count() == 0
                && portal_node.services.io_counters.io.values().0 == 0
        })
        .await,
        "TTL-expired standby must be evicted from FIFO without any Vector claim"
    );

    portal_stop.cancel();
    listener_task.await.expect("join Portal listener");
    assert!(portal_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_claimed_tls_egress_flow_terminates_immediately_on_mtls_revocation() {
    let server_cert = generate_test_cert(false);
    let client_cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let portal_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind mTLS Portal TCP");
    let portal_addr = portal_listener.local_addr().expect("Portal addr");

    let portal_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-mtls-in",
            "protocol": "nowhere",
            "listen": { "address": "127.0.0.1", "port": portal_addr.port(), "networks": ["tcp"] },
            "settings": {
                "carriers": ["tls"],
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false }
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{ "cert": server_cert.cert_pem, "key": server_cert.key_pem }],
                    "clientAuth": {
                        "enabled": true,
                        "required": true,
                        "verify": true,
                        "trust": { "caCerts": [client_cert.cert_pem] }
                    }
                }
            }
        }],
        "outbound": [{
            "tag": "eg-mtls-out",
            "protocol": "nowhereEgress",
            "settings": { "inbound": "nw-mtls-in" }
        }],
        "route": { "final": "eg-mtls-out" }
    });

    let live_reg = weneed_tls_certs::live_reload::LiveReloadRegistry::new(
        &weneed_config_adapter::NativeTrustPlan::default(),
    )
    .expect("LiveReloadRegistry");
    let portal_node = {
        let _scope = weneed_tls_certs::live_reload::enter_prepare_scope(&live_reg);
        build_node(&portal_cfg, Duration::from_secs(5), &clock, true)
    };
    let portal_stop = CancellationToken::new();
    let listener_task = spawn_tcp_portal_listener(
        portal_listener,
        0,
        Arc::clone(&portal_node.services),
        Duration::from_secs(5),
        portal_stop.clone(),
    );

    let (reg, mut egress_tls) = dial_raw_plain_tls_egress_with_client_cert(
        portal_addr,
        &server_cert,
        Some(&client_cert),
        TEST_SHARED_KEY,
    )
    .await;
    assert_eq!(reg, RegistrationResult::Accepted);

    let peer_task = tokio::spawn(async move {
        let req = read_request(&mut egress_tls, None)
            .await
            .expect("read claimed TCP request");
        assert!(matches!(req, Request::Tcp(_)));
        send_setup_result(&mut egress_tls, SetupResult::Ready)
            .await
            .expect("send SetupResult::Ready");
        egress_tls.flush().await.expect("flush Ready");
        // Hold stream idle until Portal revokes mTLS!
        let mut hold = [0u8; 16];
        let _ = egress_tls.read(&mut hold).await;
    });

    let target = Destination::new(
        Network::Tcp,
        Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        9001,
    );
    let cancel = CancellationToken::new();
    let ready = portal_node.egress_outbounds[0]
        .connect(
            &target,
            Instant::now() + Duration::from_secs(5),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("claim mTLS Egress stream");
    let (mut reader, writer) = split_external_ready(ready);

    // Advance `server_client_auth_gen` via `LiveReloadRegistry` to simulate CA revocation!
    live_reg.advance_server_client_auth_gen();

    let mut buf = [0u8; 32];
    let read_res = tokio::time::timeout(Duration::from_secs(5), reader.0.read_boxed(&mut buf))
        .await
        .expect("idle claimed mTLS flow must wake immediately upon CA generation bump");
    assert_eq!(
        read_res.expect_err("expected ConnectionAborted on mTLS revocation").kind(),
        io::ErrorKind::ConnectionAborted
    );
    drop(reader);
    drop(writer);
    let _ = tokio::time::timeout(Duration::from_secs(5), peer_task).await;

    portal_stop.cancel();
    listener_task.await.expect("join mTLS Portal listener");
    assert!(portal_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_phase_reload_rollback_preserves_gen1_and_commit_shrinks_hydra_pool() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let portal_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind Portal TCP");
    let portal_addr = portal_listener.local_addr().expect("Portal addr");

    let make_portal_cfg = |tcp_relay: bool, max_pending: u32| {
        #[cfg(feature = "udp-relay")]
        let udp_relay = true;
        #[cfg(not(feature = "udp-relay"))]
        let udp_relay = true;
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "nw-reload-in",
                "protocol": "nowhere",
                "listen": { "address": "127.0.0.1", "port": portal_addr.port(), "networks": ["tcp"] },
                "settings": {
                    "carriers": ["tls"],
                    "key": TEST_SHARED_KEY,
                    "morph": { "enabled": false }
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                    }
                }
            }],
            "outbound": [{
                "tag": "eg-reload-out",
                "protocol": "nowhereEgress",
                "settings": {
                    "inbound": "nw-reload-in",
                    "tcpRelay": tcp_relay,
                    "udpRelay": udp_relay,
                    "maxPendingTls": max_pending,
                    "tlsStandbyTtlSecs": 120
                }
            }],
            "route": { "final": "eg-reload-out" }
        })
    };
    let make_egress_cfg = |pool_max: u32, ttl_secs: u64| {
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "eg-reload-in",
                "protocol": "nowhereEgress",
                "settings": {
                    "outbound": "nw-reload-dial",
                    "tlsPoolMax": pool_max,
                    "tlsStandbyTtlSecs": ttl_secs,
                    "reconnectIntervalSecs": 1
                }
            }],
            "outbound": [
                {
                    "tag": "nw-reload-dial",
                    "protocol": "nowhere",
                    "server": { "address": "127.0.0.1", "port": portal_addr.port() },
                    "settings": {
                        "carrier": "tls",
                        "key": TEST_SHARED_KEY,
                        "morph": { "enabled": false }
                    },
                    "security": {
                        "type": "tls",
                        "settings": { "trust": { "pinnedCertSha256Only": [cert.sha256_hex] } }
                    }
                },
                { "tag": "direct-out", "protocol": "direct" }
            ],
            "route": { "final": "direct-out" }
        })
    };

    let portal_gen1 = build_node(&make_portal_cfg(true, 4), Duration::from_secs(5), &clock, true);
    let portal_stop = CancellationToken::new();
    let listener_task = spawn_tcp_portal_listener(
        portal_listener,
        0,
        Arc::clone(&portal_gen1.services),
        Duration::from_secs(5),
        portal_stop.clone(),
    );
    let egress_gen1 = build_node(&make_egress_cfg(2, 120), Duration::from_secs(5), &clock, false);
    let pool = portal_gen1
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-reload-in")
        .expect("Gen 1 PortalEgressPool");

    // Claim 1 flow so Hydra scales up to 2 idle standbys.
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("reload-check.nowhere.test").expect("domain")),
        8080,
    );
    let cancel = CancellationToken::new();
    let ready1 = portal_gen1.egress_outbounds[0]
        .connect(
            &target,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("Gen 1 initial connect");
    let (mut r1, mut w1) = split_external_ready(ready1);
    write_all_boxed(&mut w1, b"ping1").await.expect("write ping1");
    w1.0.finish_upload_boxed().await.expect("finish ping1");
    let _ = read_to_end_boxed(&mut r1).await.expect("read ping1");
    drop(r1);
    drop(w1);

    assert!(
        wait_until(Duration::from_secs(10), || pool.pending_tls_count() == 2).await,
        "Hydra must replenish to tlsPoolMax=2 standbys"
    );

    // 1. Stage a candidate Portal reload with `tcpRelay: false` and DROP the guard (rollback!).
    {
        let handoff_handle = ReverseReloadHandoffHandle {
            pools: portal_gen1.reverse_pools.clone(),
        };
        let _uncommitted_guard = enter_reverse_reload_handoff(Some(&handoff_handle));
        let portal_aborted = prepare_node_with_handoff(
            &make_portal_cfg(false, 1),
            Duration::from_secs(5),
            &clock,
            true,
            Some(&portal_gen1.reverse_pools),
        );
        assert!(!portal_aborted.egress_outbounds[0].tcp_relay());
        let _ = portal_aborted.reverse_pools.retire(1, Duration::from_secs(2));
        // `_uncommitted_guard` drops here without `mark_adopted()`!
    }

    // Gen 1's `PortalEgressOutbound` MUST remain `tcp_relay == true` and connect without pollution!
    assert!(portal_gen1.egress_outbounds[0].tcp_relay());
    let ready_after_rollback = portal_gen1.egress_outbounds[0]
        .connect(
            &target,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("Gen 1 connect must succeed after uncommitted reload rollback");
    let (mut r_rb, mut w_rb) = split_external_ready(ready_after_rollback);
    write_all_boxed(&mut w_rb, b"after-rb").await.expect("write after-rb");
    w_rb.0.finish_upload_boxed().await.expect("finish after-rb");
    let got_rb = read_to_end_boxed(&mut r_rb).await.expect("read after-rb");
    assert_eq!(got_rb, b"reload-check.nowhere.test:8080\nafter-rb|after-fin");
    drop(r_rb);
    drop(w_rb);

    assert!(
        wait_until(Duration::from_secs(10), || pool.pending_tls_count() == 2).await,
        "Hydra must still maintain 2 standbys before Egress reload"
    );

    // 2. Commit an Egress reload shrinking `tlsPoolMax` from `2` -> `1` and verify immediate shrink!
    let egress_gen2 = {
        let eg_handle = ReverseReloadHandoffHandle {
            pools: egress_gen1.reverse_pools.clone(),
        };
        let mut eg_guard = enter_reverse_reload_handoff(Some(&eg_handle));
        let next = prepare_node_with_handoff(
            &make_egress_cfg(1, 5),
            Duration::from_secs(5),
            &clock,
            false,
            Some(&egress_gen1.reverse_pools),
        );
        eg_guard.mark_adopted();
        let _ = egress_gen1.reverse_pools.retire(1, Duration::from_secs(3));
        next
    };

    assert!(
        wait_until(Duration::from_secs(10), || {
            pool.pending_tls_count() == 1 && pool.fifo_len() == 1
        })
        .await,
        "Committed Hydra tlsPoolMax 2 -> 1 shrink must promptly close excess unclaimed standby"
    );

    assert!(egress_gen2.reverse_pools.retire(1, Duration::from_secs(5)).clean());
    portal_stop.cancel();
    listener_task.await.expect("join Portal listener");
    assert!(portal_gen1.reverse_pools.retire(1, Duration::from_secs(5)).clean());
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
fn bind_nonblocking_udp() -> BoundDatagram {
    let sock = StdUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind loopback UDP socket");
    sock.set_nonblocking(true)
        .expect("set UDP socket nonblocking");
    let local_addr = sock.local_addr().expect("UDP local_addr");
    BoundDatagram {
        socket: sock,
        local_addr,
        access_control: None,
    }
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
fn spawn_quic_listener(
    portal: Arc<Portal>,
    bound: Vec<BoundDatagram>,
    services: Arc<InboundServices>,
    mem_budget: Arc<QuicMemoryBudget>,
) -> (
    CancellationToken,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let primary_local = bound[0].local_addr;
    let (endpoint, primary_acl, per_conn_cost) =
        prepare_nowhere_quic_endpoint(&portal, bound, &services, 64)
            .expect("prepare_nowhere_quic_endpoint");
    let accept_stop = CancellationToken::new();
    let stop = CancellationToken::new();
    let accept_c = accept_stop.clone();
    let stop_c = stop.clone();
    let budget = ConnectionBudget::new(128);
    let handle = tokio::spawn(async move {
        run_nowhere_quic_endpoint(
            portal,
            endpoint,
            primary_acl,
            per_conn_cost,
            primary_local,
            services,
            budget,
            64,
            mem_budget,
            accept_c,
            stop_c,
        )
        .await;
    });
    (accept_stop, stop, handle)
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
fn prepare_standalone_vector(
    config_json: &serde_json::Value,
    clock: &Arc<NtpClock>,
) -> (Vector, SessionOwners) {
    let parsed =
        parse_native_config_json(&config_json.to_string()).expect("parse Vector test config");
    let outbound = &parsed.outbounds()[0];
    let OutboundProtocolPlan::Nowhere(plan) = outbound.protocol() else {
        panic!("expected Nowhere outbound");
    };
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let counters = Arc::new(RawCounters::default());
    let mut ctx = RawEndpointPrepareContext::standalone(platform, counters);
    ctx.runtime = Some(RawEndpointRuntime::new(clock));
    let vector = Vector::prepare(outbound, plan, ctx).expect("prepare Vector");
    let mut owners = SessionOwners::default();
    vector
        .register_pool(&mut owners)
        .expect("register Vector QUIC pool");
    (vector, owners)
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
async fn verify_end_to_end_vector_tcp_and_fragmented_udp(vector: &Vector, label: &str) {
    let tcp_target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new(format!("{label}.nowhere.test")).expect("domain")),
        9443,
    );
    let cancel = CancellationToken::new();
    let ready = vector
        .connect(
            &tcp_target,
            Instant::now() + Duration::from_secs(15),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("Vector connect through Portal to Egress");
    let (mut reader, mut writer) = split_external_ready(ready);
    let payload: Vec<u8> = (0usize..12_288)
        .map(|i| u8::try_from((i * 7 + 5) % 251).expect("fits u8"))
        .collect();
    write_all_boxed(&mut writer, &payload)
        .await
        .expect("write cross-carrier TCP payload");
    writer
        .0
        .finish_upload_boxed()
        .await
        .expect("finish cross-carrier TCP upload");
    let got = read_to_end_boxed(&mut reader)
        .await
        .expect("read cross-carrier TCP response");
    let expected_hdr = format!("{label}.nowhere.test:9443\n");
    let mut expected =
        Vec::with_capacity(expected_hdr.len() + payload.len() + POST_FIN_TRAILER.len());
    expected.extend_from_slice(expected_hdr.as_bytes());
    expected.extend_from_slice(&payload);
    expected.extend_from_slice(POST_FIN_TRAILER);
    assert_eq!(got, expected);

    let dest_zero = Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("zero-udp.nowhere.test").expect("domain")),
        5353,
    );
    let dest_frag = Destination::new(Network::Udp, Host::Ip(IpAddr::from([0x26; 16])), 8853);
    let assoc = vector
        .associate(
            &dest_zero,
            true,
            Instant::now() + Duration::from_secs(15),
            &cancel,
            None,
        )
        .await
        .expect("Vector UDP associate through Portal preopened bridge to Egress");
    let (mut udp_rx, mut udp_tx) = assoc
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target UDP association"));

    udp_tx
        .send_to(&dest_zero, &[])
        .await
        .expect("send 0-byte cross-carrier UDP packet");
    let (src0, pkt0) = tokio::time::timeout(Duration::from_secs(10), udp_rx.recv_with_addr())
        .await
        .expect("0-byte cross-carrier UDP reply within deadline")
        .expect("recv 0-byte cross-carrier UDP packet");
    assert_eq!(src0, dest_zero);
    assert_eq!(pkt0.as_slice(), &[] as &[u8]);

    let fragmented: Vec<u8> = (0usize..32_769)
        .map(|i| u8::try_from((i * 19 + 11) % 253).expect("fits u8"))
        .collect();
    udp_tx
        .send_to(&dest_frag, &fragmented)
        .await
        .expect("send 32,769-byte cross-carrier UDP packet");
    let (src_frag, pkt_frag) =
        tokio::time::timeout(Duration::from_secs(10), udp_rx.recv_with_addr())
            .await
            .expect("32,769-byte cross-carrier UDP reply within deadline")
            .expect("recv 32,769-byte cross-carrier UDP packet");
    assert_eq!(src_frag, dest_frag);
    assert_eq!(pkt_frag, fragmented);

    udp_tx.close().await.expect("close cross-carrier UDP writer");
    drop(udp_rx);
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_carrier_vector_portal_egress_matrix() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let morph = MorphSpec {
        enabled: true,
        grade: "full",
        cipher: "chacha20-ietf",
        prelude: "low7",
    };

    let tcp_listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind Portal TCP");
    let tcp_port = tcp_listener.local_addr().expect("TCP port").port();
    let udp_bound = bind_nonblocking_udp();
    let udp_addr = udp_bound.local_addr;

    let portal_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-dual-portal",
            "protocol": "nowhere",
            "listen": [
                { "address": "127.0.0.1", "port": tcp_port, "networks": ["tcp"] },
                { "address": "127.0.0.1", "port": udp_addr.port(), "networks": ["udp"] }
            ],
            "settings": {
                "carriers": ["tls", "quic"],
                "key": TEST_SHARED_KEY,
                "morph": morph.to_server_json()
            },
            "security": {
                "type": "tls",
                "handshakeTimeoutSecs": 5,
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{
            "tag": "eg-out",
            "protocol": "nowhereEgress",
            "settings": {
                "inbound": "nw-dual-portal",
                "maxPendingTls": 16,
                "tlsStandbyTtlSecs": 60
            }
        }],
        "route": { "final": "eg-out" }
    });

    let portal_mem = QuicMemoryBudget::new(512 * 1024 * 1024);
    let portal_node = build_node(&portal_cfg, Duration::from_secs(10), &clock, true);
    let tcp_stop = CancellationToken::new();
    let tcp_task = spawn_tcp_portal_listener(
        tcp_listener,
        0,
        Arc::clone(&portal_node.services),
        Duration::from_secs(10),
        tcp_stop.clone(),
    );
    let (quic_accept_stop, quic_stop, quic_task) = spawn_quic_listener(
        Arc::clone(&portal_node.portals[0]),
        vec![udp_bound],
        Arc::clone(&portal_node.services),
        Arc::clone(&portal_mem),
    );

    // 1. Cross-carrier Leg A: Vector QUIC + Morph UDP -> Portal -> Egress TLS Hydra + Morph TCP.
    let egress_tls_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "eg-tls-in",
            "protocol": "nowhereEgress",
            "settings": {
                "outbound": "nw-tls-dial",
                "tlsPoolMax": 8,
                "tlsStandbyTtlSecs": 60,
                "reconnectIntervalSecs": 1
            }
        }],
        "outbound": [
            {
                "tag": "nw-tls-dial",
                "protocol": "nowhere",
                "server": { "address": "127.0.0.1", "port": tcp_port },
                "settings": {
                    "carrier": "tls",
                    "key": TEST_SHARED_KEY,
                    "morph": morph.to_client_json()
                },
                "security": {
                    "type": "tls",
                    "settings": { "trust": { "pinnedCertSha256Only": [cert.sha256_hex] } }
                }
            },
            { "tag": "direct-out", "protocol": "direct" }
        ],
        "route": { "final": "direct-out" }
    });
    let egress_tls_node = build_node(&egress_tls_cfg, Duration::from_secs(10), &clock, false);

    let vector_quic_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "dummy-socks",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 1080 }
        }],
        "outbound": [{
            "tag": "vec-quic",
            "protocol": "nowhere",
            "server": { "address": "127.0.0.1", "port": udp_addr.port() },
            "settings": {
                "carrier": "quic",
                "key": TEST_SHARED_KEY,
                "morph": morph.to_client_json()
            },
            "security": {
                "type": "tls",
                "settings": { "trust": { "pinnedCertSha256Only": [cert.sha256_hex] } }
            }
        }],
        "route": { "final": "vec-quic" }
    });
    let (vec_quic, vec_quic_owners) = prepare_standalone_vector(&vector_quic_cfg, &clock);
    verify_end_to_end_vector_tcp_and_fragmented_udp(&vec_quic, "quic-to-tls").await;
    vec_quic_owners.shutdown(Duration::from_secs(2)).await;
    assert!(egress_tls_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());

    // 2. Cross-carrier Leg B: Vector TLS + Morph TCP -> Portal -> Egress QUIC + Morph UDP.
    let egress_quic_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "eg-quic-in",
            "protocol": "nowhereEgress",
            "settings": {
                "outbound": "nw-quic-dial",
                "reconnectIntervalSecs": 1
            }
        }],
        "outbound": [
            {
                "tag": "nw-quic-dial",
                "protocol": "nowhere",
                "server": { "address": "127.0.0.1", "port": udp_addr.port() },
                "settings": {
                    "carrier": "quic",
                    "key": TEST_SHARED_KEY,
                    "morph": morph.to_client_json()
                },
                "security": {
                    "type": "tls",
                    "settings": { "trust": { "pinnedCertSha256Only": [cert.sha256_hex] } }
                }
            },
            { "tag": "direct-out", "protocol": "direct" }
        ],
        "route": { "final": "direct-out" }
    });
    let egress_quic_node = build_node(&egress_quic_cfg, Duration::from_secs(10), &clock, false);

    let vector_tls_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "dummy-socks",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 1081 }
        }],
        "outbound": [{
            "tag": "vec-tls",
            "protocol": "nowhere",
            "server": { "address": "127.0.0.1", "port": tcp_port },
            "settings": {
                "carrier": "tls",
                "key": TEST_SHARED_KEY,
                "morph": morph.to_client_json()
            },
            "security": {
                "type": "tls",
                "settings": { "trust": { "pinnedCertSha256Only": [cert.sha256_hex] } }
            }
        }],
        "route": { "final": "vec-tls" }
    });
    let (vec_tls, vec_tls_owners) = prepare_standalone_vector(&vector_tls_cfg, &clock);
    verify_end_to_end_vector_tcp_and_fragmented_udp(&vec_tls, "tls-to-quic").await;
    vec_tls_owners.shutdown(Duration::from_secs(2)).await;
    assert!(egress_quic_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());

    tcp_stop.cancel();
    quic_accept_stop.cancel();
    quic_stop.cancel();
    tcp_task.await.expect("join Portal TCP listener");
    quic_task.await.expect("join Portal QUIC listener");
    assert!(portal_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());
    assert_eq!(portal_mem.used_bytes(), 0);
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_portal_rejects_illegal_egress_client_initiated_stream_and_evicts_fifo() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let raw_bound = bind_nonblocking_udp();
    let raw_addr = raw_bound.local_addr;
    let raw_portal_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-raw-quic",
            "protocol": "nowhere",
            "listen": { "address": "127.0.0.1", "port": raw_addr.port(), "networks": ["udp"] },
            "settings": {
                "carriers": ["quic"],
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false }
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{
            "tag": "eg-raw-out",
            "protocol": "nowhereEgress",
            "settings": { "inbound": "nw-raw-quic" }
        }],
        "route": { "final": "eg-raw-out" }
    });
    let raw_mem = QuicMemoryBudget::new(128 * 1024 * 1024);
    let raw_node = build_node(&raw_portal_cfg, Duration::from_secs(5), &clock, true);
    let pool = raw_node
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-raw-quic")
        .expect("QUIC PortalEgressPool");
    let (raw_acc_stop, raw_stop, raw_task) = spawn_quic_listener(
        Arc::clone(&raw_node.portals[0]),
        vec![raw_bound],
        Arc::clone(&raw_node.services),
        Arc::clone(&raw_mem),
    );

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert_der.clone()).expect("add root");
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"nw3".to_vec()];
    let quic_crypto = QuicClientConfig::try_from(tls).expect("QuicClientConfig");
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let client_sock = StdUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .expect("bind raw client UDP");
    client_sock
        .set_nonblocking(true)
        .expect("set nonblocking");
    let mut ep_cfg = quinn::EndpointConfig::default();
    configure_endpoint_config(&mut ep_cfg, false).expect("configure_endpoint_config");
    let client_ep = quinn::Endpoint::new(ep_cfg, None, client_sock, Arc::new(quinn::TokioRuntime))
        .expect("create Quinn client endpoint");
    let conn = client_ep
        .connect_with(client_cfg, raw_addr, "portal.nowhere.test")
        .expect("start Quinn connect")
        .await
        .expect("complete Quinn handshake");

    let mut exporter = Zeroizing::new([0u8; EXPORTER_LEN]);
    conn.export_keying_material(&mut exporter[..], EXPORTER_LABEL, b"")
        .expect("export QUIC keying material");
    let key = SharedKey::parse(TEST_SHARED_KEY).expect("key");
    let auth_frame =
        AuthKeys::derive(&key).compute_frame(AuthRole::Egress, AuthTransport::Quic, &exporter);
    let (mut send0, mut recv0) = conn.open_bi().await.expect("open Stream 0");
    send0
        .write_all(auth_frame.as_bytes())
        .await
        .expect("write Stream 0 Egress AuthFrame");
    send0.finish().expect("finish Stream 0");

    let mut reg_byte = [0u8; 1];
    recv0
        .read_exact(&mut reg_byte)
        .await
        .expect("read Stream 0 RegistrationResult");
    assert_eq!(
        RegistrationResult::decode(reg_byte[0]),
        Ok(RegistrationResult::Accepted)
    );
    assert_eq!(
        recv0.read_to_end(16).await.expect("read Stream 0 FIN"),
        Vec::<u8>::new()
    );
    assert!(
        wait_until(Duration::from_secs(3), || pool.fifo_len() == 1).await,
        "QUIC Egress carrier must appear in FIFO after Accepted"
    );

    let (mut illegal_send, _illegal_recv) = conn.open_bi().await.expect("open illegal Stream 4");
    drop(illegal_send.write_all(&[0x01]).await);
    let closed_err = tokio::time::timeout(Duration::from_secs(5), conn.closed())
        .await
        .expect("Portal must promptly close QUIC connection on illegal Egress-initiated stream");
    assert!(
        matches!(closed_err, quinn::ConnectionError::ApplicationClosed(_)),
        "expected ApplicationClosed(1) on illegal Egress stream, got {closed_err:?}"
    );
    assert!(
        wait_until(Duration::from_secs(5), || pool.fifo_len() == 0).await,
        "QUIC Egress carrier must be promptly evicted from FIFO on termination without Vector claim"
    );

    client_ep.close(0u32.into(), b"");
    client_ep.wait_idle().await;
    raw_acc_stop.cancel();
    raw_stop.cancel();
    raw_task.await.expect("join raw QUIC Portal");
    assert!(raw_node.reverse_pools.retire(1, Duration::from_secs(5)).clean());
    assert_eq!(raw_mem.used_bytes(), 0);
}

#[test]
fn portal_egress_shared_key_rotation_preserves_gen2_sibling_runtime_after_gen1_retires() {
    const ROTATED_SHARED_KEY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let make_cfg = |key: &str| {
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                {
                    "tag": "nw-portal-rot",
                    "protocol": "nowhere",
                    "listen": { "address": "127.0.0.1", "port": 19443, "networks": ["tcp"] },
                    "settings": {
                        "carriers": ["tls"],
                        "key": key,
                        "morph": { "enabled": false }
                    },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                        }
                    }
                },
                {
                    "tag": "nw-unbound",
                    "protocol": "nowhere",
                    "listen": { "address": "127.0.0.1", "port": 19444, "networks": ["tcp"] },
                    "settings": {
                        "carriers": ["tls"],
                        "key": key,
                        "morph": { "enabled": false }
                    },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                        }
                    }
                }
            ],
            "outbound": [{
                "tag": "eg-rot-out",
                "protocol": "nowhereEgress",
                "settings": { "inbound": "nw-portal-rot" }
            }],
            "route": { "final": "eg-rot-out" }
        })
    };

    let gen1 = build_node(&make_cfg(TEST_SHARED_KEY), Duration::from_secs(5), &clock, false);
    let d1_pool = gen1
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-portal-rot")
        .expect("Gen 1 PortalEgressPool");
    assert!(d1_pool.io_runtime().is_open());

    let handle = ReverseReloadHandoffHandle {
        pools: gen1.reverse_pools.clone(),
    };
    let mut guard = enter_reverse_reload_handoff(Some(&handle));
    let gen2 = prepare_node_with_handoff(
        &make_cfg(ROTATED_SHARED_KEY),
        Duration::from_secs(5),
        &clock,
        false,
        Some(&gen1.reverse_pools),
    );
    guard.mark_adopted();
    drop(guard);

    let retire_gen1 = gen1.reverse_pools.retire(1, Duration::from_secs(5));
    assert!(retire_gen1.clean(), "Gen 1 retirement failed: {retire_gen1:?}");
    assert!(!d1_pool.io_runtime().is_open(), "Gen 1 pool handle must close");

    let d2_pool = gen2
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-portal-rot")
        .expect("Gen 2 PortalEgressPool");
    assert_ne!(d1_pool.digest(), d2_pool.digest());
    assert!(
        d2_pool.io_runtime().is_open(),
        "rotating SharedKey and retiring Gen 1 must NOT close Gen 2 sibling ReverseIoRuntime"
    );
    assert!(d2_pool.io_runtime().handle().is_some());

    let inbounds = gen2.services.table.config().inbounds();
    assert!(
        gen2.services
            .nowhere_egress_registry
            .accept_driver(&inbounds[0])
            .is_some(),
        "bound nowhere Portal inbound must receive live accept_driver handle"
    );
    assert!(
        gen2.services
            .nowhere_egress_registry
            .accept_driver(&inbounds[1])
            .is_none(),
        "unbound nowhere inbound must not attach to PortalEgressRegistry accept_driver"
    );

    let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
    d2_pool.io_runtime().spawn_tracked(async move {
        done_tx.send(42u8).expect("signal tracked task completion");
    });
    assert_eq!(
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Gen 2 sibling runtime must execute tracked tasks after Gen 1 retirement"),
        42u8
    );

    let retire_gen2 = gen2.reverse_pools.retire(1, Duration::from_secs(5));
    assert!(retire_gen2.clean(), "Gen 2 retirement failed: {retire_gen2:?}");
}

#[test]
fn portal_egress_sibling_pool_deletion_drains_independently_while_active_sibling_stays_open() {
    const SECOND_KEY: &str = "cccccccccccccccccccccccccccccccc";
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));

    for keep_first in [true, false] {
        let two_pools_cfg = json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [
                {
                    "tag": "nw-sib-1",
                    "protocol": "nowhere",
                    "listen": { "address": "127.0.0.1", "port": 19541, "networks": ["tcp"] },
                    "settings": {
                        "carriers": ["tls"],
                        "key": TEST_SHARED_KEY,
                        "morph": { "enabled": false }
                    },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                        }
                    }
                },
                {
                    "tag": "nw-sib-2",
                    "protocol": "nowhere",
                    "listen": { "address": "127.0.0.1", "port": 19542, "networks": ["tcp"] },
                    "settings": {
                        "carriers": ["tls"],
                        "key": SECOND_KEY,
                        "morph": { "enabled": false }
                    },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                        }
                    }
                }
            ],
            "outbound": [
                {
                    "tag": "eg-sib-1",
                    "protocol": "nowhereEgress",
                    "settings": { "inbound": "nw-sib-1" }
                },
                {
                    "tag": "eg-sib-2",
                    "protocol": "nowhereEgress",
                    "settings": { "inbound": "nw-sib-2" }
                }
            ],
            "route": { "final": "eg-sib-1" }
        });

        let gen1 = build_node(&two_pools_cfg, Duration::from_secs(5), &clock, false);
        let (kept_tag, kept_port, kept_out_tag, kept_key, dropped_tag) = if keep_first {
            ("nw-sib-1", 19541u16, "eg-sib-1", TEST_SHARED_KEY, "nw-sib-2")
        } else {
            ("nw-sib-2", 19542u16, "eg-sib-2", SECOND_KEY, "nw-sib-1")
        };
        let kept_pool_gen1 = gen1
            .services
            .nowhere_egress_registry
            .pool_for_inbound_tag(kept_tag)
            .expect("kept sibling pool in Gen 1");
        let dropped_pool_gen1 = gen1
            .services
            .nowhere_egress_registry
            .pool_for_inbound_tag(dropped_tag)
            .expect("dropped sibling pool in Gen 1");

        // Simulate an active TLS standby task parked on the kept sibling pool across reload.
        let standby_stop = CancellationToken::new();
        let standby_stop_task = standby_stop.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        kept_pool_gen1.io_runtime().spawn_tracked(async move {
            ready_tx.send(()).expect("publish standby parked");
            standby_stop_task.cancelled().await;
        });
        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("active sibling task parked");

        let one_pool_cfg = json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": kept_tag,
                "protocol": "nowhere",
                "listen": { "address": "127.0.0.1", "port": kept_port, "networks": ["tcp"] },
                "settings": {
                    "carriers": ["tls"],
                    "key": kept_key,
                    "morph": { "enabled": false }
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                    }
                }
            }],
            "outbound": [{
                "tag": kept_out_tag,
                "protocol": "nowhereEgress",
                "settings": { "inbound": kept_tag }
            }],
            "route": { "final": kept_out_tag }
        });

        let handle = ReverseReloadHandoffHandle {
            pools: gen1.reverse_pools.clone(),
        };
        let mut guard = enter_reverse_reload_handoff(Some(&handle));
        let gen2 = prepare_node_with_handoff(
            &one_pool_cfg,
            Duration::from_secs(5),
            &clock,
            false,
            Some(&gen1.reverse_pools),
        );
        guard.mark_adopted();
        drop(guard);

        let retire_gen1 = gen1.reverse_pools.retire(1, Duration::from_millis(400));
        assert!(
            retire_gen1.clean() && !retire_gen1.timed_out,
            "retiring idle sibling pool ({dropped_tag}) must not block on kept sibling ({kept_tag}): {retire_gen1:?}"
        );
        assert!(!dropped_pool_gen1.io_runtime().is_open());

        let kept_pool_gen2 = gen2
            .services
            .nowhere_egress_registry
            .pool_for_inbound_tag(kept_tag)
            .expect("kept sibling pool in Gen 2");
        assert!(
            kept_pool_gen2.io_runtime().is_open() && kept_pool_gen2.io_runtime().handle().is_some(),
            "kept sibling pool ({kept_tag}) must remain open after idle sibling ({dropped_tag}) retires"
        );
        let (probe_tx, probe_rx) = std::sync::mpsc::sync_channel(1);
        kept_pool_gen2.io_runtime().spawn_tracked(async move {
            probe_tx.send(7u8).expect("probe task complete");
        });
        assert_eq!(
            probe_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("kept sibling must execute post-retire task"),
            7u8
        );

        standby_stop.cancel();
        let retire_gen2 = gen2.reverse_pools.retire(1, Duration::from_secs(5));
        assert!(retire_gen2.clean(), "Gen 2 retirement failed: {retire_gen2:?}");
    }
}

#[test]
fn portal_egress_registry_distinguishes_retired_interrupted_from_empty_live_recreation() {
    const NEXT_KEY: &str = "dddddddddddddddddddddddddddddddd";
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let make_cfg = |key: &str| {
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "nw-int",
                "protocol": "nowhere",
                "listen": { "address": "127.0.0.1", "port": 19641, "networks": ["tcp"] },
                "settings": {
                    "carriers": ["tls"],
                    "key": key,
                    "morph": { "enabled": false }
                },
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                    }
                }
            }],
            "outbound": [{
                "tag": "eg-int",
                "protocol": "nowhereEgress",
                "settings": { "inbound": "nw-int" }
            }],
            "route": { "final": "eg-int" }
        })
    };

    let parsed_next =
        parse_native_config_json(&make_cfg(NEXT_KEY).to_string()).expect("parse next config");

    // 1. Live empty generation legitimately creates a brand-new ReverseIoRuntime.
    let empty_live = ActiveReversePools::default();
    assert!(!empty_live.is_retired());
    let from_empty = PortalEgressRegistry::from_config(&parsed_next, Some(&empty_live))
        .expect("non-retired empty generation must allow fresh ReverseIoRuntime creation");
    let created_pool = from_empty
        .pool_for_inbound_tag("nw-int")
        .expect("created pool from empty live generation");
    assert!(created_pool.io_runtime().is_open());
    let close_budget = crate::reverse::CloseBudget {
        start: Instant::now(),
        limit: Duration::from_secs(2),
        trigger: crate::reverse::DrainTrigger::Shutdown {
            shutdown_drain_secs: 0,
        },
    };
    assert!(
        crate::reverse::ReversePoolHandle::finish_shutdown(&created_pool, close_budget).clean()
    );

    // 2. Concurrent executor shutdown before retire() surfaces Interrupted via sibling() without recreating.
    let gen_closing = build_node(&make_cfg(TEST_SHARED_KEY), Duration::from_secs(5), &clock, false);
    let closing_pool = gen_closing
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-int")
        .expect("closing pool");
    assert!(closing_pool.io_runtime().shutdown(close_budget).clean());
    let Err(err_closing) =
        PortalEgressRegistry::from_config(&parsed_next, Some(&gen_closing.reverse_pools))
    else {
        panic!("closed executor must surface Interrupted rather than recreating a runtime");
    };
    assert_eq!(err_closing.kind(), io::ErrorKind::Interrupted);
    let _ = gen_closing.reverse_pools.retire(1, Duration::from_secs(2));

    // 3. Already-retired generation immediately returns Interrupted.
    let gen_retired = build_node(&make_cfg(TEST_SHARED_KEY), Duration::from_secs(5), &clock, false);
    assert!(gen_retired.reverse_pools.retire(1, Duration::from_secs(2)).clean());
    assert!(gen_retired.reverse_pools.is_retired());
    let Err(err_retired) =
        PortalEgressRegistry::from_config(&parsed_next, Some(&gen_retired.reverse_pools))
    else {
        panic!("retired previous generation must reject from_config with Interrupted");
    };
    assert_eq!(err_retired.kind(), io::ErrorKind::Interrupted);
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
struct TaggedCancellableRoutePlanner {
    outbound_index: usize,
    force_cancelled: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
impl PreopenedUdpRoutePlanner for TaggedCancellableRoutePlanner {
    fn plan_preopened_packet(
        &self,
        logical: &Destination,
        base_mapping: weneed_config_adapter::NativeTunUdpNatPolicy,
        base_filtering: weneed_config_adapter::NativeTunUdpNatPolicy,
    ) -> Result<ServerUdpRoutePlan, UdpDispatchError> {
        if self.force_cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err(UdpDispatchError::Dispatch(TcpDispatchError::Cancelled));
        }
        Ok(ServerUdpRoutePlan {
            bucket: UdpRouteBucket {
                outbound_index: self.outbound_index,
                mapping: base_mapping,
                filtering: base_filtering,
            },
            effective_target: logical.clone(),
            outbound_kind: ServerUdpOutboundKind::Proxy {
                group_cancel: None,
                supports_multi_target: true,
                assoc_mode: weneed_config_adapter::UdpAssociationMode::Auto,
            },
            resolver_scope: None,
            udp_timeout_secs_override: None,
            udp_disable_domain_unmapping: false,
        })
    }
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
struct TaggedEchoReader(tokio::sync::mpsc::Receiver<(Destination, Vec<u8>)>);

#[cfg(all(feature = "quic", feature = "udp-relay"))]
impl crate::udp_hooks::ProtocolMultiTargetUdpReader for TaggedEchoReader {
    fn recv_with_addr(
        &mut self,
    ) -> NativeFuture<'_, Result<(Destination, Vec<u8>), UdpDispatchError>> {
        Box::pin(async move {
            self.0
                .recv()
                .await
                .ok_or(UdpDispatchError::Io(io::ErrorKind::UnexpectedEof))
        })
    }
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
struct TaggedEchoWriter {
    tag: u8,
    tx: Option<tokio::sync::mpsc::Sender<(Destination, Vec<u8>)>>,
    closes: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
impl crate::udp_hooks::ProtocolMultiTargetUdpWriter for TaggedEchoWriter {
    fn send_to<'a>(
        &'a mut self,
        target: &'a Destination,
        payload: &'a [u8],
    ) -> NativeFuture<'a, Result<(), UdpDispatchError>> {
        let mut echoed = Vec::with_capacity(payload.len() + 2);
        echoed.push(self.tag);
        echoed.push(b':');
        echoed.extend_from_slice(payload);
        let item = (target.clone(), echoed);
        Box::pin(async move {
            let Some(tx) = self.tx.as_ref() else {
                return Err(UdpDispatchError::Io(io::ErrorKind::BrokenPipe));
            };
            tx.send(item)
                .await
                .map_err(|_| UdpDispatchError::Io(io::ErrorKind::BrokenPipe))
        })
    }

    fn close(&mut self) -> NativeFuture<'_, Result<(), UdpDispatchError>> {
        Box::pin(async move {
            if self.tx.take().is_some() {
                self.closes
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            }
            Ok(())
        })
    }
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
struct CancellablePreopenedUdpDispatcher {
    budgets: Arc<CoreResourceBudgets>,
    selected_tag: std::sync::atomic::AtomicU8,
    current_cancel: std::sync::Mutex<CancellationToken>,
    force_planner_cancelled: Arc<std::sync::atomic::AtomicBool>,
    writer_closes: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
impl CancellablePreopenedUdpDispatcher {
    fn switch_member(&self, next_tag: u8) -> CancellationToken {
        self.selected_tag
            .store(next_tag, std::sync::atomic::Ordering::Release);
        let fresh = CancellationToken::new();
        let prev = std::mem::replace(
            &mut *self
                .current_cancel
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            fresh,
        );
        prev.cancel();
        prev
    }
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
impl UdpDispatcher for CancellablePreopenedUdpDispatcher {
    fn open_destination<'a>(
        &'a self,
        _req: UdpDestinationOpenRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<UdpOpen, UdpDispatchError>> {
        Box::pin(async { Err(UdpDispatchError::Unsupported) })
    }

    fn try_open_unaddressed_multi_target_udp<'a>(
        &'a self,
        req: UnaddressedMultiTargetUdpRequest<'a>,
        _cancel: &'a CancellationToken,
    ) -> NativeFuture<'a, Result<Option<PreopenedMultiTargetUdp>, UdpDispatchError>> {
        let session_permit = match crate::adaptive_udp_nat_pool::reserve_inbound_udp_nat_session(
            Some(&self.budgets),
            req.inbound_tag,
            req.udp_nat,
        ) {
            Ok(permit) => permit,
            Err(err) => return Box::pin(async move { Err(err) }),
        };
        let tag = self.selected_tag.load(std::sync::atomic::Ordering::Acquire);
        let parent_cancel = self
            .current_cancel
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let route_cancel = CancellationToken::new();
        if parent_cancel.is_cancelled() {
            route_cancel.cancel();
        } else {
            let child_tx = route_cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = parent_cancel.cancelled() => child_tx.cancel(),
                    () = child_tx.cancelled() => {}
                }
            });
        }
        let closes = Arc::clone(&self.writer_closes);
        let force_cancelled = Arc::clone(&self.force_planner_cancelled);
        Box::pin(async move {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            Ok(Some(PreopenedMultiTargetUdp {
                outbound_index: usize::from(tag),
                reader: Box::new(TaggedEchoReader(rx)),
                writer: Box::new(TaggedEchoWriter {
                    tag,
                    tx: Some(tx),
                    closes,
                }),
                stream: None,
                session_permit,
                route_cancel: Some(crate::udp_hooks::PreopenedRouteCancel::new(route_cancel)),
                route_planner: Arc::new(TaggedCancellableRoutePlanner {
                    outbound_index: usize::from(tag),
                    force_cancelled,
                }),
            }))
        })
    }
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
fn spawn_reporting_tcp_portal_listener(
    listener: TcpListener,
    inbound_index: usize,
    services: Arc<InboundServices>,
    timeout: Duration,
    stop: CancellationToken,
    recorded_reports: Arc<
        std::sync::Mutex<Vec<crate::socks_raw_async_session::AsyncRawSocksSessionReport>>,
    >,
) -> tokio::task::JoinHandle<()> {
    let local_addr = listener.local_addr().expect("TCP listener local_addr");
    let driver = services.accepted_stream_driver(inbound_index);
    tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => break,
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((tcp, peer_addr)) = accepted else { break };
                    let svc = Arc::clone(&services);
                    let conn_cancel = stop.clone();
                    let reports = Arc::clone(&recorded_reports);
                    let outer_permit = svc
                        .table
                        .budget(inbound_index)
                        .and_then(|b| svc.resource_budgets.admit_outer_inbound(b, Some(peer_addr.ip())));
                    let Some(outer_permit) = outer_permit else {
                        drop(tcp);
                        continue;
                    };
                    let fut = async move {
                        let observer = svc.registry.register();
                        let stream = InboundStream {
                            socket: InboundStreamIo::Tcp(tcp),
                            endpoint: InboundEndpointContext::direct_tcp(local_addr, peer_addr),
                            admitted_at: Instant::now(),
                            policy: make_session_policy(timeout),
                            cancellation: &conn_cancel,
                            observer: &observer,
                            streams: &svc.resource_budgets.streams,
                            outer_permit: Some(outer_permit),
                        };
                        let report = stream.serve_listener(inbound_index, &svc, None).await;
                        reports
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(report);
                    };
                    if let Some(ref handle) = driver {
                        tasks.spawn_on(fut, handle);
                    } else {
                        tasks.spawn(fut);
                    }
                }
            }
        }
        while tasks.join_next().await.is_some() {}
    })
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
async fn exercise_carrier_preopened_cancellation_matrix(
    carrier: &str,
    port: u16,
    cert: &GeneratedCert,
    clock: &Arc<NtpClock>,
    ctrl_disp: &CancellablePreopenedUdpDispatcher,
    budgets: &CoreResourceBudgets,
    dest: &Destination,
) {
    ctrl_disp
        .force_planner_cancelled
        .store(false, std::sync::atomic::Ordering::Release);
    let _ = ctrl_disp.switch_member(b'A');
    let vec_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "dummy-socks",
            "protocol": "socks",
            "listen": { "address": "127.0.0.1", "port": 1082 }
        }],
        "outbound": [{
            "tag": "vec-client",
            "protocol": "nowhere",
            "server": { "address": "127.0.0.1", "port": port },
            "settings": {
                "carrier": carrier,
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false }
            },
            "security": {
                "type": "tls",
                "settings": { "trust": { "pinnedCertSha256Only": [cert.sha256_hex] } }
            }
        }],
        "route": { "final": "vec-client" }
    });
    let (vec_client, vec_owners) = prepare_standalone_vector(&vec_cfg, clock);
    let cancel = CancellationToken::new();

    // 1. Claimed active association: echo via A, keep old handles alive, switch A -> B (+ repeated cancel).
    let assoc_claimed = vec_client
        .associate(dest, true, Instant::now() + Duration::from_secs(5), &cancel, None)
        .await
        .expect("open claimed UDP association");
    let (mut rx_old, mut tx_old) = assoc_claimed
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target association"));
    tx_old
        .send_to(dest, b"ping-first")
        .await
        .expect("send first datagram");
    let (_, echoed_first) = tokio::time::timeout(Duration::from_secs(5), rx_old.recv_with_addr())
        .await
        .expect("timeout first datagram")
        .expect("recv first datagram");
    assert_eq!(echoed_first, b"A:ping-first");
    assert_eq!(budgets.inbound_udp_session_occupied("nw-cancel-portal"), 1);

    let prev_token = ctrl_disp.switch_member(b'B');
    prev_token.cancel();
    assert!(
        wait_until(Duration::from_secs(3), || {
            budgets.inbound_udp_session_occupied("nw-cancel-portal") == 0
        })
        .await,
        "claimed {carrier} UDP session permit must release immediately on route_cancel while client handles stay open"
    );

    let assoc_new = vec_client
        .associate(dest, true, Instant::now() + Duration::from_secs(5), &cancel, None)
        .await
        .expect("open new UDP association under cap=1 while old client handles are still open");
    let (mut rx_new, mut tx_new) = assoc_new
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target association"));
    tx_new
        .send_to(dest, b"ping-second")
        .await
        .expect("send second datagram");
    let (_, echoed_second) = tokio::time::timeout(Duration::from_secs(5), rx_new.recv_with_addr())
        .await
        .expect("timeout second datagram")
        .expect("recv second datagram");
    assert_eq!(echoed_second, b"B:ping-second");
    tx_new.close().await.expect("close second UDP association writer");
    drop(rx_new);
    drop(tx_old);
    drop(rx_old);
    assert!(
        wait_until(Duration::from_secs(3), || {
            budgets.inbound_udp_session_occupied("nw-cancel-portal") == 0
        })
        .await
    );

    // 2. Unclaimed idle association (0 datagrams sent after SetupResult::Ready): route_cancel closes seed & frees permit.
    let closes_before = ctrl_disp
        .writer_closes
        .load(std::sync::atomic::Ordering::Acquire);
    let assoc_unclaimed = vec_client
        .associate(dest, true, Instant::now() + Duration::from_secs(5), &cancel, None)
        .await
        .expect("open unclaimed UDP association");
    assert_eq!(budgets.inbound_udp_session_occupied("nw-cancel-portal"), 1);

    let _ = ctrl_disp.switch_member(b'A');
    assert!(
        wait_until(Duration::from_secs(3), || {
            budgets.inbound_udp_session_occupied("nw-cancel-portal") == 0
                && ctrl_disp
                    .writer_closes
                    .load(std::sync::atomic::Ordering::Acquire)
                    > closes_before
        })
        .await,
        "unclaimed {carrier} UDP session must close unclaimed_seed and release permit on route_cancel"
    );

    let assoc_after_unclaimed = vec_client
        .associate(dest, true, Instant::now() + Duration::from_secs(5), &cancel, None)
        .await
        .expect("open UDP association after unclaimed cancellation while unclaimed handle is still held");
    let (mut rx_after, mut tx_after) = assoc_after_unclaimed
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target association"));
    tx_after
        .send_to(dest, b"ping-third")
        .await
        .expect("send third datagram");
    let (_, echoed_third) = tokio::time::timeout(Duration::from_secs(5), rx_after.recv_with_addr())
        .await
        .expect("timeout third datagram")
        .expect("recv third datagram");
    assert_eq!(echoed_third, b"A:ping-third");
    tx_after.close().await.expect("close third UDP association writer");
    drop(rx_after);
    drop(assoc_unclaimed);
    assert!(
        wait_until(Duration::from_secs(3), || {
            budgets.inbound_udp_session_occupied("nw-cancel-portal") == 0
        })
        .await
    );

    // 3. Synchronous post-cancel packet arrival exits cleanly and releases permit.
    let assoc_sync = vec_client
        .associate(dest, true, Instant::now() + Duration::from_secs(5), &cancel, None)
        .await
        .expect("open sync-race UDP association");
    let (rx_sync, mut tx_sync) = assoc_sync
        .try_into_multi_target()
        .unwrap_or_else(|_| panic!("expected multi-target association"));
    ctrl_disp
        .force_planner_cancelled
        .store(true, std::sync::atomic::Ordering::Release);
    let _ = tx_sync.send_to(dest, b"race-after-cancel").await;
    assert!(
        wait_until(Duration::from_secs(3), || {
            budgets.inbound_udp_session_occupied("nw-cancel-portal") == 0
        })
        .await,
        "synchronous planner cancellation on {carrier} must terminate flow and release permit"
    );
    drop(tx_sync);
    drop(rx_sync);

    vec_owners.shutdown(Duration::from_secs(2)).await;
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outlet_preopened_route_cancellation_terminates_claimed_unclaimed_and_post_cancel_flows_and_frees_permits() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let tcp_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind Portal TCP");
    let tcp_port = tcp_listener.local_addr().expect("TCP addr").port();
    let udp_bound = bind_nonblocking_udp();
    let udp_port = udp_bound.local_addr.port();

    let portal_cfg = json!({
        "general": {
            "schema": { "major": 1, "minor": 0 },
            "limits": { "maxUdpSessions": 1 }
        },
        "inbound": [{
            "tag": "nw-cancel-portal",
            "protocol": "nowhere",
            "listen": [
                { "address": "127.0.0.1", "port": tcp_port, "networks": ["tcp"] },
                { "address": "127.0.0.1", "port": udp_port, "networks": ["udp"] }
            ],
            "settings": {
                "carriers": ["tls", "quic"],
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false },
                "udpNat": { "maxSessions": 1 }
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{ "tag": "direct-out", "protocol": "direct" }],
        "route": { "final": "direct-out" }
    });
    let parsed = Arc::new(
        parse_native_config_json(&portal_cfg.to_string()).expect("parse cancel portal config"),
    );
    let portal = Arc::new(
        Portal::prepare(
            &parsed.inbounds()[0],
            make_host_policy(Duration::from_secs(5)),
            NativeQuicGeneralPlan::default(),
            GeneralQuicLimits::default(),
            &clock,
        )
        .expect("prepare Portal"),
    );
    let budgets = CoreResourceBudgets::from_limits(parsed.limits());
    let ctrl_disp = Arc::new(CancellablePreopenedUdpDispatcher {
        budgets: Arc::clone(&budgets),
        selected_tag: std::sync::atomic::AtomicU8::new(b'A'),
        current_cancel: std::sync::Mutex::new(CancellationToken::new()),
        force_planner_cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        writer_closes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    });
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    );
    let table = InboundTable::prepare(
        Arc::clone(&parsed),
        vec![PreparedInboundSlot::Nowhere(Arc::clone(&portal))],
        Vec::new(),
        &budgets,
    )
    .expect("prepare InboundTable");
    let services = Arc::new(InboundServices {
        table,
        platform,
        resolution_backend: crate::server_resolution::ServerResolutionBackend::legacy(Arc::new(
            LoopbackResolver,
        )),
        selector: Arc::new(FirstAddress),
        log_runtime: LogRuntime::new_prepared(parsed.log()),
        portal_registry: Arc::default(),
        nowhere_egress_registry: Arc::default(),
        udp_dispatcher: Some(Arc::clone(&ctrl_disp) as Arc<dyn UdpDispatcher>),
        tcp_dispatcher: Arc::new(EchoTcpDispatcher),
        registry: Arc::new(crate::vless_raw_state::RawRegistry::default()),
        io_counters: Arc::new(RawCounters::default()),
        stats: Arc::new(crate::stats_hooks::NoopStatsSink),
        outbound_tags: Arc::from(vec![Box::from("direct-out")]),
        establishment_timeout: Duration::from_secs(5),
        max_streams_per_connection: 128,
        xudp_global: Arc::new(crate::hooks::NoopXudpMigrationTable),
        resource_budgets: Arc::clone(&budgets),
    });

    let tcp_stop = CancellationToken::new();
    let recorded_reports = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tcp_task = spawn_reporting_tcp_portal_listener(
        tcp_listener,
        0,
        Arc::clone(&services),
        Duration::from_secs(5),
        tcp_stop.clone(),
        Arc::clone(&recorded_reports),
    );
    let portal_mem = QuicMemoryBudget::new(128 * 1024 * 1024);
    let (quic_acc_stop, quic_stop, quic_task) = spawn_quic_listener(
        Arc::clone(&portal),
        vec![udp_bound],
        Arc::clone(&services),
        Arc::clone(&portal_mem),
    );

    let dest = Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("selector-udp.nowhere.test").expect("domain")),
        5353,
    );

    for (carrier, port) in [("tls", tcp_port), ("quic", udp_port)] {
        exercise_carrier_preopened_cancellation_matrix(
            carrier,
            port,
            &cert,
            &clock,
            &ctrl_disp,
            &budgets,
            &dest,
        )
        .await;
    }

    tcp_stop.cancel();
    quic_acc_stop.cancel();
    quic_stop.cancel();
    tcp_task.await.expect("join TCP Portal");
    quic_task.await.expect("join QUIC Portal");

    let reports = recorded_reports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    assert!(
        reports.iter().all(|r| r.result.is_ok()),
        "every TLS UoT session report must complete cleanly without RelayIo failure: {reports:?}"
    );
    let cancelled_count = reports
        .iter()
        .filter(|r| {
            r.result
                == Ok(crate::socks_raw_async_session::AsyncRawSocksSessionTermination::Cancelled)
        })
        .count();
    assert_eq!(
        cancelled_count, 3,
        "claimed, unclaimed, and sync-race cancelled TLS UoT sessions must all report Ok(Cancelled)"
    );
}

#[cfg(all(feature = "quic", feature = "udp-relay"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_egress_non_rotating_hot_reload_shuts_down_active_client_cleanly() {
    let cert = generate_test_cert(false);
    let clock = Arc::new(NtpClock::new(false));
    let udp_bound = bind_nonblocking_udp();
    let portal_port = udp_bound.local_addr.port();

    let portal_cfg = json!({
        "general": { "schema": { "major": 1, "minor": 0 } },
        "inbound": [{
            "tag": "nw-quic-reload-in",
            "protocol": "nowhere",
            "listen": { "address": "127.0.0.1", "port": portal_port, "networks": ["udp"] },
            "settings": {
                "carriers": ["quic"],
                "key": TEST_SHARED_KEY,
                "morph": { "enabled": false }
            },
            "security": {
                "type": "tls",
                "settings": {
                    "certificates": [{ "cert": cert.cert_pem, "key": cert.key_pem }]
                }
            }
        }],
        "outbound": [{
            "tag": "eg-quic-reload-out",
            "protocol": "nowhereEgress",
            "settings": {
                "inbound": "nw-quic-reload-in",
                "tcpRelay": true,
                "udpRelay": true
            }
        }],
        "route": { "final": "eg-quic-reload-out" }
    });
    let make_egress_cfg = |reconnect_secs: u64| {
        json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "eg-quic-reload-in",
                "protocol": "nowhereEgress",
                "settings": {
                    "outbound": "nw-quic-reload-dial",
                    "reconnectIntervalSecs": reconnect_secs
                }
            }],
            "outbound": [
                {
                    "tag": "nw-quic-reload-dial",
                    "protocol": "nowhere",
                    "server": { "address": "127.0.0.1", "port": portal_port },
                    "settings": {
                        "carrier": "quic",
                        "key": TEST_SHARED_KEY,
                        "morph": { "enabled": false }
                    },
                    "security": {
                        "type": "tls",
                        "settings": { "trust": { "pinnedCertSha256Only": [cert.sha256_hex] } }
                    }
                },
                { "tag": "direct-out", "protocol": "direct" }
            ],
            "route": { "final": "direct-out" }
        })
    };

    let portal_node = build_node(&portal_cfg, Duration::from_secs(5), &clock, true);
    let portal = match portal_node.services.table.slots().first() {
        Some(crate::inbound::PreparedInboundSlot::Nowhere(p)) => Arc::clone(p),
        _ => panic!("expected Nowhere portal slot"),
    };
    let portal_mem = QuicMemoryBudget::new(128 * 1024 * 1024);
    let (quic_acc_stop, quic_stop, quic_task) = spawn_quic_listener(
        portal,
        vec![udp_bound],
        Arc::clone(&portal_node.services),
        portal_mem,
    );
    let pool = portal_node
        .services
        .nowhere_egress_registry
        .pool_for_inbound_tag("nw-quic-reload-in")
        .expect("QUIC PortalEgressPool");

    let egress_gen1 = build_node(&make_egress_cfg(1), Duration::from_secs(5), &clock, false);
    assert!(
        wait_until(Duration::from_secs(10), || pool.fifo_len() == 1).await,
        "Gen 1 QUIC Egress must register on Portal"
    );

    // Verify Gen 1 carries traffic before reload.
    let target = Destination::new(
        Network::Tcp,
        Host::Domain(DomainName::new("quic-reload.nowhere.test").expect("domain")),
        8080,
    );
    let cancel = CancellationToken::new();
    let ready1 = portal_node.egress_outbounds[0]
        .connect(
            &target,
            Instant::now() + Duration::from_secs(10),
            &cancel,
            Arc::new(RawSessionFacts::new()),
            None,
        )
        .await
        .expect("Gen 1 QUIC connect");
    let (mut r1, mut w1) = split_external_ready(ready1);
    write_all_boxed(&mut w1, b"gen1").await.expect("write gen1");
    w1.0.finish_upload_boxed().await.expect("finish gen1");
    let got1 = read_to_end_boxed(&mut r1).await.expect("read gen1");
    assert_eq!(got1, b"quic-reload.nowhere.test:8080\ngen1|after-fin");
    drop((r1, w1));

    // Commit a non-rotating hot reload (changes reconnectIntervalSecs 1 -> 2, preserving handoff
    // digest) so `gen_tx` now holds a brand-new `QuicEgressClient` (`client2`) while the live
    // supervisor is still serving `session1` on `client1`.
    let egress_gen2 = {
        let eg_handle = ReverseReloadHandoffHandle {
            pools: egress_gen1.reverse_pools.clone(),
        };
        let mut eg_guard = enter_reverse_reload_handoff(Some(&eg_handle));
        let next = prepare_node_with_handoff(
            &make_egress_cfg(2),
            Duration::from_secs(5),
            &clock,
            false,
            Some(&egress_gen1.reverse_pools),
        );
        eg_guard.mark_adopted();
        let _ = egress_gen1.reverse_pools.retire(1, Duration::from_secs(3));
        next
    };

    // Shutting down Gen 2 must stop and cleanly drain the live Gen 1 `QuicEgressClient` rather
    // than calling `request_stop`/`shutdown` only on the idle Gen 2 client.
    assert!(
        egress_gen2
            .reverse_pools
            .retire(1, Duration::from_secs(5))
            .clean(),
        "Gen 2 shutdown after non-rotating QUIC reload must drain active Gen 1 QuicEgressClient cleanly"
    );
    assert!(
        wait_until(Duration::from_secs(5), || pool.fifo_len() == 0).await,
        "Portal FIFO must observe Gen 1 QUIC session close promptly after Gen 2 shutdown"
    );

    quic_acc_stop.cancel();
    quic_stop.cancel();
    quic_task.await.expect("join QUIC Portal");
    assert!(
        portal_node
            .reverse_pools
            .retire(1, Duration::from_secs(5))
            .clean()
    );
}

#[path = "resumed_egress.rs"]
mod resumed_egress;
