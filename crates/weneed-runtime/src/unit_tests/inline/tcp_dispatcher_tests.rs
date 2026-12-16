// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use weneed_protocols::hooks::MuxRegistryGuard;

use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_socks_wire::SocksReplyCode;

use crate::{
    AllowAllSocketPolicy, PendingSocksConnect, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, PlatformNetworkReport, SocksConnectHost,
};

use super::*;
use crate::native_socks_transport::{NativeDispatch, NativeFrontendReport, TcpDispatchRequest};
use crate::outbound_mux_pool::NullMuxObserver;
use crate::socks_handshake::SocksReplyVersion;
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, RawUploadReady,
};
use crate::tcp_outbound::raw::RawDispatchBundle;

const BOUND: Duration = Duration::from_secs(15);

fn plan_json(outbounds: &str, route: &str) -> String {
    format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "protocol":"socks","tag":"local",
                "listen":{{"address":"127.0.0.1","port":1080}},
                "settings":{{"versions":["5"],"udpRelay":false}}
            }}],
            "outbound":{outbounds},
            "route":{route}
        }}"#
    )
}

fn plan(outbounds: &str, route: &str) -> CoreConfigPlan {
    parse_native_config_json(&plan_json(outbounds, route)).unwrap()
}

fn pending_ip(address: IpAddr, port: u16, payload: &[u8]) -> PendingSocksConnect {
    PendingSocksConnect::new(SocksConnectHost::Ip(address), port, payload.to_vec())
}

fn pending_domain(domain: &[u8], port: u16) -> PendingSocksConnect {
    PendingSocksConnect::new(
        SocksConnectHost::Domain(domain.to_vec().into_boxed_slice()),
        port,
        Vec::new(),
    )
}

struct NeverResolver;

impl Resolver for NeverResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("resolver must not run")
    }
}

struct TestResolver {
    result: Result<Vec<IpAddr>, ResolveError>,
    calls: Arc<AtomicUsize>,
}

impl Resolver for TestResolver {
    fn lookup(
        &self,
        _domain: &DomainName,
        _query: ResolveQuery,
    ) -> Result<Vec<IpAddr>, ResolveError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.result.clone()
    }
}

fn platform(coverage: PlatformNetworkCoverage) -> PlatformNetwork {
    PlatformNetwork::new(Arc::new(AllowAllSocketPolicy), coverage)
}

fn prepare<R: Resolver + Send + Sync + 'static>(
    config: &CoreConfigPlan,
    resolver: R,
    network: PlatformNetwork,
) -> RawDispatchBundle {
    let poll = Duration::from_millis(10);
    let handshake = crate::SocksHandshakePolicy::new(BOUND, poll).expect("handshake policy");
    let session = crate::SocksSessionPolicy::new(handshake, BOUND, poll).expect("session policy");
    let listener =
        crate::SocksListenerPolicy::new(4, 4, poll, BOUND, session).expect("listener policy");
    let policy = crate::CoreHostPolicy::new(2, listener, poll, poll, BOUND).expect("host policy");
    crate::tcp_outbound::raw::prepare(config, resolver, FirstAddress, network, policy, None, None)
        .expect("prepare the native dispatcher")
}

async fn open(
    bundle: &RawDispatchBundle,
    pending: &PendingSocksConnect,
    cancel: &CancellationToken,
) -> Result<(NativeDispatch<RawUploadReady>, MuxRegistryGuard), TcpDispatchError> {
    let registration = MuxRegistryGuard::register(&bundle.registry);
    let dispatch = bundle
        .dispatcher
        .dispatch_tcp(TcpDispatchRequest {
            pending,
            session_id: Some(registration.id),
            deadline: Instant::now() + BOUND,
            cancel,
            scope: None,
            source: None,
            sniff_source: None,
            report_route_drop: false,
        })
        .await?;
    Ok((dispatch, registration))
}

async fn relay(
    ready: RawUploadReady,
    frontend: tokio::io::DuplexStream,
    local: SocketAddr,
    prefix: Vec<u8>,
    cancellation: &CancellationToken,
) -> AsyncRawSocksSessionTermination {
    let mut report = AsyncRawSocksSessionReport::new_report();
    let (mut reader, mut writer) = tokio::io::split(frontend);
    Box::pin(ready.serve_ready_split_io(
        &mut reader,
        &mut writer,
        local,
        prefix,
        SocksReplyVersion::V5,
        false,
        Instant::now() + BOUND,
        Instant::now(),
        cancellation,
        &NullMuxObserver,
        &mut report,
    ))
    .await
    .expect("native relay")
}

#[tokio::test]
async fn blackhole_has_no_dns_or_platform_side_effect() {
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"rules":[{"action":{"type":"reject"}}]}"#,
    );
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let bundle = prepare(&plan, NeverResolver, platform.clone());
    let pending = pending_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), 9, b"discarded");
    let (outcome, _registration) = open(&bundle, &pending, &CancellationToken::new())
        .await
        .expect("rejection");
    assert!(matches!(outcome, NativeDispatch::Blocked));
    assert_eq!(
        TcpDispatchError::RouteRejected.socks_reply(),
        SocksReplyCode::ConnectionNotAllowed
    );
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    assert_eq!(bundle.counters.snapshot().blocked(), 1);
    assert_eq!(bundle.counters.snapshot().established(), 0);
}

#[tokio::test]
async fn freedom_ip_connects_once_and_delivers_the_prefix_before_half_close() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener");
    let target = listener.local_addr().expect("listener address");
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let bundle = prepare(&plan, NeverResolver, platform.clone());
    let mut pending = pending_ip(target.ip(), target.port(), b"first payload");
    let cancel = CancellationToken::new();
    let (NativeDispatch::UploadReady(ready), _registration) =
        open(&bundle, &pending, &cancel).await.expect("dial")
    else {
        panic!("direct TCP must establish")
    };
    assert_eq!(pending.initial_payload(), b"first payload");
    let prefix = pending.take_initial_payload();
    assert_eq!(pending.initial_payload(), b"");
    let (frontend, mut client) = tokio::io::duplex(512);
    client
        .write_all(b" + next")
        .await
        .expect("queue client data");
    client.shutdown().await.expect("client write EOF");
    tokio::time::timeout(BOUND, async {
        let peer = async {
            let (mut socket, _) = listener.accept().await.expect("accept direct connection");
            let mut bytes = Vec::new();
            socket
                .read_to_end(&mut bytes)
                .await
                .expect("read through upload EOF");
            assert_eq!(&bytes, b"first payload + next");
            socket
                .write_all(b"response tail")
                .await
                .expect("write after peer EOF");
            socket.shutdown().await.expect("close response");
        };
        let (end, ()) = tokio::join!(relay(ready, frontend, target, prefix, &cancel), peer);
        assert_eq!(end, AsyncRawSocksSessionTermination::DirectionsClosed);
        let mut response = Vec::new();
        client
            .read_to_end(&mut response)
            .await
            .expect("receive SOCKS reply and tail");
        assert_eq!(&response[..4], &[5, 0, 0, 1]);
        assert_eq!(&response[10..], b"response tail");
    })
    .await
    .expect("direct stream should complete");
    assert_eq!(platform.report().connects_completed(), 1);
    assert_eq!(bundle.counters.snapshot().established(), 1);
}

#[tokio::test]
async fn ordered_route_and_domain_freedom_share_the_injected_resolver() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener");
    let target = listener.local_addr().expect("listener address");
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{
            "rules":[
                {
                    "when":{"domain":["allowed.test"]},
                    "action":{"type":"route","outbound":"direct"}
                },
                {
                    "action":{"type":"reject"}
                }
            ]
        }"#,
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = TestResolver {
        result: Ok(vec![target.ip()]),
        calls: Arc::clone(&calls),
    };
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let bundle = prepare(&plan, resolver, platform);
    let cancel = CancellationToken::new();
    let denied = pending_domain(b"blocked.test", target.port());
    assert!(matches!(
        open(&bundle, &denied, &cancel).await,
        Ok((NativeDispatch::Blocked, _))
    ));
    assert_eq!(calls.load(Ordering::Acquire), 0);
    let accepted = pending_domain(b"allowed.test", target.port());
    let outcome = open(&bundle, &accepted, &cancel)
        .await
        .expect("resolve and open");
    assert!(matches!(outcome, (NativeDispatch::UploadReady(_), _)));
    let (peer, _) = tokio::time::timeout(BOUND, listener.accept())
        .await
        .expect("expected a direct connection")
        .expect("accept direct stream");
    drop((peer, outcome));
    assert_eq!(calls.load(Ordering::Acquire), 1);
}

#[test]
fn preparation_closes_tags_references_capabilities_and_platform_coverage() {
    let invalid_cases = [
        plan_json(r#"[{"protocol":"direct"}]"#, r#"{"final":"direct"}"#),
        plan_json(
            r#"[
                {"protocol":"direct","tag":"same"},
                {"protocol":"direct","tag":"same"}
            ]"#,
            r#"{"final":"same"}"#,
        ),
        plan_json(
            r#"[{"protocol":"direct","tag":"direct"}]"#,
            r#"{"rules":[{"when":{"dstPort":[80]},"action":{"type":"route","outbound":"missing"}}]}"#,
        ),
    ];
    for raw in invalid_cases {
        assert!(parse_native_config_json(&raw).is_err());
    }

    let freedom = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let platform = platform(PlatformNetworkCoverage::none());
    assert!(matches!(
        TcpDispatcher::from_native_plans(
            freedom.outbounds(),
            freedom.routing(),
            NeverResolver,
            FirstAddress,
            &platform,
        ),
        Err(TcpDispatcherBuildError::PlatformCoverage(
            crate::PlatformNetworkError::UnsupportedPurpose {
                purpose: PlatformNetworkPurpose::FreedomTcp
            }
        ))
    ));
    assert_eq!(platform.report(), PlatformNetworkReport::default());
}

#[tokio::test]
async fn dispatch_failures_map_to_stable_socks_replies_without_lower_text() {
    let calls = Arc::new(AtomicUsize::new(0));
    let resolver = TestResolver {
        result: Err(ResolveError::failed("private resolver text")),
        calls,
    };
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let network =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let bundle = prepare(&plan, resolver, network);
    let pending = pending_domain(b"unavailable.test", 443);
    let Err(error) = open(&bundle, &pending, &CancellationToken::new()).await else {
        panic!("failed resolver must not establish a stream")
    };
    assert_eq!(error.socks_reply(), SocksReplyCode::NetworkUnreachable);
    assert!(!format!("{error:?}").contains("private resolver text"));
    assert!(!format!("{error}").contains("unavailable.test"));

    assert_eq!(
        TcpDispatchError::DnsNoAddress.socks_reply(),
        SocksReplyCode::HostUnreachable
    );
    assert_eq!(
        TcpDispatchError::DeadlineExceeded.socks_reply(),
        SocksReplyCode::TtlExpired
    );
    assert_eq!(
        TcpDispatchError::InvalidDestination.socks_reply(),
        SocksReplyCode::HostUnreachable
    );
    assert_eq!(
        TcpDispatchError::Platform(PlatformNetworkError::Connect {
            kind: crate::PlatformIoErrorKind::PermissionDenied,
        })
        .socks_reply(),
        SocksReplyCode::ConnectionNotAllowed
    );
}

#[tokio::test]
async fn direct_relay_owns_its_lease_until_cancellation() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("loopback listener");
    let target = listener.local_addr().expect("listener address");
    let plan = plan(
        r#"[{"protocol":"direct","tag":"direct"}]"#,
        r#"{"final":"direct"}"#,
    );
    let platform =
        platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
    let authority = platform.network_authority().clone();
    let bundle = prepare(&plan, NeverResolver, platform);
    let cancel = CancellationToken::new();
    let pending = pending_ip(target.ip(), target.port(), &[]);
    let (NativeDispatch::UploadReady(ready), _registration) =
        open(&bundle, &pending, &cancel).await.expect("dial")
    else {
        panic!("direct TCP must establish")
    };
    assert!(ready.network_lease_id().is_some());
    assert_eq!(authority.snapshot().active_leases, 1);
    let (frontend, mut client) = tokio::io::duplex(512);
    tokio::time::timeout(BOUND, async {
        let stop = async {
            let (peer, _) = listener.accept().await.expect("accept direct connection");
            let mut reply = [0; 10];
            client
                .read_exact(&mut reply)
                .await
                .expect("SOCKS success reply");
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            assert_eq!(authority.snapshot().active_leases, 1);
            cancel.cancel();
            peer
        };
        let (end, peer) = tokio::join!(relay(ready, frontend, target, Vec::new(), &cancel), stop);
        assert_eq!(end, AsyncRawSocksSessionTermination::Cancelled);
        drop(peer);
    })
    .await
    .expect("cancelled relay must drain");
    assert_eq!(authority.snapshot().active_leases, 0);
    assert_eq!(bundle.io_counters.io.values().0, 0);
}

struct FixedFamilyResolver {
    addr: IpAddr,
}

impl Resolver for FixedFamilyResolver {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Ok(vec![self.addr])
    }
}

#[tokio::test]
async fn single_stack_ip_strategy_rejects_mismatched_dns_family_pool() {
    for (ip_strategy, dns_addr) in [
        ("ipv4Only", "2001:db8::1".parse::<IpAddr>().unwrap()),
        ("ipv6Only", "198.51.100.1".parse::<IpAddr>().unwrap()),
    ] {
        let plan = weneed_config_adapter::parse_native_config_json(&format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 1080}},
                    "settings": {{"udpRelay": false}}
                }}],
                "outbound": [{{
                    "tag": "direct",
                    "protocol": "direct",
                    "dial": {{"ipStrategy": "{ip_strategy}"}}
                }}],
                "route": {{"final": "direct"}}
            }}"#
        ))
        .unwrap();
        let platform =
            platform(PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp));
        let bundle = prepare(
            &plan,
            FixedFamilyResolver { addr: dns_addr },
            platform.clone(),
        );
        let pending = pending_domain(b"example.test", 443);
        let Err(err) = open(&bundle, &pending, &CancellationToken::new()).await else {
            panic!("mismatched address family must be rejected before a socket is created")
        };
        assert_eq!(err, TcpDispatchError::DnsNoAddress);
        assert_eq!(platform.report().sockets_created(), 0);
    }
}

#[test]
fn native_bind_wait_timeout_honors_global_inbound_and_user_profiles() {
    let plan = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general": {
                "schema": {"major": 1, "minor": 0},
                "connectionPolicy": {
                    "bindWaitTimeoutSecs": 17,
                    "profiles": {
                        "fast_bind": {"bindWaitTimeoutSecs": 5},
                        "vip_bind": {"bindWaitTimeoutSecs": 3}
                    }
                }
            },
            "inbound": [
                {
                    "tag": "in_default",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 10801},
                    "settings": {"udpRelay": false}
                },
                {
                    "tag": "in_fast",
                    "protocol": "socks",
                    "policy": "fast_bind",
                    "listen": {"address": "127.0.0.1", "port": 10802},
                    "settings": {"udpRelay": false}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }"#,
    )
    .unwrap();
    let net_platform = platform(PlatformNetworkCoverage::all());
    let dispatcher = prepare(&plan, NeverResolver, net_platform).dispatcher;
    assert_eq!(
        dispatcher.bind_wait_timeout(Some("in_default"), None),
        Duration::from_secs(17),
        "default inbound must inherit global bindWaitTimeoutSecs"
    );
    assert_eq!(
        dispatcher.bind_wait_timeout(Some("in_fast"), None),
        Duration::from_secs(5),
        "inbound profile must override global bindWaitTimeoutSecs"
    );
    assert_eq!(
        dispatcher.bind_wait_timeout(Some("in_fast"), Some("vip_bind")),
        Duration::from_secs(3),
        "user profile must override inbound bindWaitTimeoutSecs"
    );
}
