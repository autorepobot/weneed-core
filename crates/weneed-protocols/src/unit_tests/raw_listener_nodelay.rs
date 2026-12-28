// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Probe the server descriptor while its first protocol read is pending.

use super::*;
use crate::reality_server_async_cpu::RealityCpuOwner;
use crate::reality_server_async_observe::RealityServerAsyncObserver;

type Engine = RawServerEngine<NoDns, CancelledDialer, FirstAddress>;
const BOUND: Duration = Duration::from_secs(30);
const TCP: &str = r#"{"type":"tcp"}"#;

fn check_listener(
    transport: &str,
    build: impl Fn(Arc<Service>, &weneed_config_adapter::StreamPlan, &CancellationToken) -> Engine,
) {
    let mut bridge = RawServerEstablishBridge::start(1).expect("start raw bridge");
    let readbacks = runtime().block_on(async {
        let mut values = Vec::new();
        for configured in [None, Some(false), Some(true)] {
            let cancellation = CancellationToken::new();
            let (service, _entered, plan) = service_with_listener(
                &cancellation,
                &Arc::new(DialObservations::default()),
                configured,
                transport,
            );
            let stream = plan.inbounds()[0].stream().expect("configured stream");
            let engine = build(service, stream, &cancellation);
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind loopback");
            let addr = listener.local_addr().expect("listener address");
            let (_peer, (socket, remote)) = tokio::time::timeout(BOUND, async {
                tokio::try_join!(tokio::net::TcpStream::connect(addr), listener.accept())
            })
            .await
            .expect("loopback connection deadline")
            .expect("connect loopback");
            // Avoid a false pass from OS defaults or inherited listener options.
            socket
                .set_nodelay(!configured.unwrap_or(true))
                .expect("prime accepted socket");
            let socket = socket.into_std().expect("detach accepted socket");
            let probe = socket.try_clone().expect("duplicate accepted socket");
            let socket = tokio::net::TcpStream::from_std(socket).expect("register accepted socket");
            let observer = RawServerAsyncObserver::new(1, 1);
            let permits = admit_permits(
                &Arc::new(Semaphore::new(1)),
                &Arc::new(Semaphore::new(1)),
                &observer,
            );
            let context = RawSessionContext {
                permits,
                accepted_at: Instant::now(),
                peer: Some(remote),
                cancellation: cancellation.clone(),
                observer: observer.clone(),
                bridge: bridge.handle(),
            };
            observer.task_started();
            let mut session = spawn_session(socket, &engine, context);
            // Drive the actual engine until it waits for wire input. A single
            // poll could also stop on a worker handoff before the handshake.
            let waiting_for_input = std::future::poll_fn(|cx| {
                let result = session.as_mut().poll(cx);
                let state = observer.snapshot();
                assert!(
                    result.is_pending(),
                    "session ended before client input: {state:?}"
                );
                if state.raw_reads_pending == 1 {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            });
            tokio::time::timeout(BOUND, waiting_for_input)
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "session never reached its first read: {:?}",
                        observer.snapshot()
                    )
                });
            values.push(probe.nodelay().expect("read live TCP_NODELAY"));
            cancellation.cancel();
            tokio::time::timeout(BOUND, session)
                .await
                .expect("stop raw session");
            let state = observer.snapshot();
            assert_eq!(
                (state.active, state.handshakes, state.tasks_finished),
                (0, 0, 1)
            );
            assert_eq!(
                (state.handshakes_cancelled, state.handshake_failures),
                (1, 0)
            );
        }
        values
    });
    bridge.shutdown();
    assert_eq!(
        readbacks,
        [true, false, true],
        "omitted, explicit false, explicit true"
    );
}

#[test]
fn plain_listener_nodelay() {
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_millis(5)).expect("plain policy");
    check_listener(TCP, |service, _, _| RawServerEngine::Plain {
        service,
        policy,
        panic_on_session: None,
    });
}

#[test]
fn tls_listener_nodelay() {
    let (_, tls) = crate::raw_server_async_tls_tests::configs();
    let policy = TlsVlessServerPolicy::new(1, 1, Duration::from_millis(5), BOUND, BOUND)
        .expect("TLS policy");
    check_listener(TCP, |service, _, _| RawServerEngine::Tls {
        service,
        tls: Arc::clone(&tls),
        policy,
        panic_on_session: None,
    });
}

#[derive(Clone, Copy)]
enum Carrier {
    Raw,
    #[cfg(feature = "transport-ws")]
    WebSocket,
    #[cfg(feature = "transport-httpupgrade")]
    Upgrade,
    #[cfg(feature = "transport-legacy-http")]
    LegacyHttp,
    #[cfg(feature = "transport-xhttp")]
    Xhttp,
}

fn check_reality(carrier: Carrier, transport: &str) {
    let (protocol, network) = reality::inputs();
    let cpu = RealityCpuOwner::start(1, CancellationToken::new()).expect("start REALITY workers");
    let policy = PlainVlessServerPolicy::new(1, 1, Duration::from_millis(5))
        .and_then(|limits| limits.with_handshake_timeout(BOUND))
        .expect("REALITY policy");
    check_listener(transport, |service, stream, stop| {
        assert!(!stop.is_cancelled(), "start with a live listener");
        if matches!(carrier, Carrier::Raw) {
            assert_eq!(stream.network(), weneed_config_adapter::StreamNetwork::Tcp);
        }
        let runtime = Arc::clone(&protocol);
        let network = Arc::clone(&network);
        let cpu = cpu.handle();
        let reality = RealityServerAsyncObserver::default();
        match carrier {
            Carrier::Raw => RawServerEngine::Reality {
                service,
                runtime,
                network,
                cpu,
                policy,
                reality,
                panic_on_session: None,
            },
            #[cfg(feature = "transport-ws")]
            Carrier::WebSocket => RawServerEngine::Ws(Box::new(super::super::WsEngineConfig {
                service,
                security: crate::ws_server_session::WsSecurity::Reality {
                    runtime,
                    network,
                    target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint::RuntimeDefault,
                },
                options: crate::ws_transport::WsOptions::default(),
                policy,
                cpu: Some(cpu),
                reality: Some(reality),
                panic_on_session: None,
            })),
            #[cfg(feature = "transport-httpupgrade")]
            Carrier::Upgrade => {
                RawServerEngine::HttpUpgrade(Box::new(super::super::HttpUpgradeEngineConfig {
                    service,
                    security: crate::http_upgrade_server::HttpUpgradeSecurity::Reality {
                        runtime,
                        network,
                        target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint::RuntimeDefault,
                    },
                    plan: Arc::new(stream.http_upgrade().expect("upgrade plan").clone()),
                    trusted_proxies: None,
                    policy,
                    drain_budget: BOUND,
                    cpu: Some(cpu),
                    reality: Some(reality),
                }))
            }
            #[cfg(feature = "transport-legacy-http")]
            Carrier::LegacyHttp => {
                use crate::legacy_http_server::{LegacyHttpSecurity, Server};
                let security = LegacyHttpSecurity::Reality {
                    runtime,
                    network,
                    target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint::RuntimeDefault,
                };
                let plan = stream.legacy_http().expect("legacy HTTP plan").clone();
                RawServerEngine::LegacyHttp {
                    service,
                    server: Arc::new(Server::new(plan, security, policy, BOUND)),
                    policy,
                    cpu: Some(cpu),
                    reality: Some(reality),
                }
            }
            #[cfg(feature = "transport-xhttp")]
            Carrier::Xhttp => {
                use crate::xhttp_server::{Options, Security, build_http_server};
                let options = Options::new(
                    stream.xhttp().expect("XHTTP plan"),
                    policy,
                    true,
                    BOUND,
                    BOUND,
                )
                .expect("XHTTP options");
                let security = Security::Reality {
                    runtime,
                    network,
                    target_endpoint: crate::reality_server_async_handshake::RealityAsyncTargetEndpoint::RuntimeDefault,
                };
                let (server, _applications) =
                    build_http_server(security, &options, service.listener_tcp_no_delay(), reality, Some(cpu), None, stop)
                        .expect("XHTTP server");
                RawServerEngine::Xhttp {
                    server,
                    policy: options.parent_limits,
                }
            }
        }
    });
    cpu.shutdown().expect("join REALITY workers");
}

#[test]
fn reality_listener_nodelay() {
    check_reality(Carrier::Raw, TCP);
}

#[cfg(feature = "transport-ws")]
#[test]
fn ws_reality_listener_nodelay() {
    check_reality(
        Carrier::WebSocket,
        r#"{"type":"ws","settings":{"path":"/ws"}}"#,
    );
}

#[cfg(feature = "transport-httpupgrade")]
#[test]
fn upgrade_reality_listener_nodelay() {
    check_reality(
        Carrier::Upgrade,
        r#"{"type":"httpupgrade","settings":{"path":"/up"}}"#,
    );
}

#[cfg(feature = "transport-legacy-http")]
#[test]
fn legacy_h1_reality_listener_nodelay() {
    check_reality(
        Carrier::LegacyHttp,
        r#"{"type":"http","settings":{"httpVersions":["h1"],"path":"/legacy"}}"#,
    );
}

#[cfg(feature = "transport-xhttp")]
#[test]
fn xhttp_h1_reality_listener_nodelay() {
    check_reality(
        Carrier::Xhttp,
        r#"{"type":"xhttp","settings":{"httpVersions":["h1"],"path":"/x/","mode":"packet-up"}}"#,
    );
}
