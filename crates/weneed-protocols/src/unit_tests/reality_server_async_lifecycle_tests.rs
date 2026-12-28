// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reality-specific owner paths through the shared accept/session machinery.
use super::*;
use crate::reality_server_async_cpu::RealityCpuOwner;
use crate::reality_server_async_observe::RealityServerAsyncObserver;
use crate::server_network::ServerNetwork;
use crate::server_resolution::ServerResolutionBackend;

pub(super) fn inputs() -> (Arc<weneed_reality_server_runtime::RealityServerRuntime>, Arc<ServerNetwork>) {
    let plan = parse_native_config_json(&format!(
        r#"{{
            "general":{{"schema":{{"major":1,"minor":0}}}},
            "inbound":[{{
                "tag":"reality-in",
                "protocol":"vless",
                "listen":{{"address":"127.0.0.1","port":1}},
                "settings":{{"users":[{{"uuid":"{USER_ID}"}}]}},
                "transport":{{"type":"tcp"}},
                "security":{{
                    "type":"reality",
                    "settings":{{
                        "dest":"127.0.0.1:9",
                        "serverNames":["www.microsoft.com"],
                        "privateKey":"EDJUdpi63P4BI0VniavN7_7cuph2VDIQDx4tPEtaaXg",
                        "shortIds":["1020304050607080"]
                    }}
                }}
            }}],
            "outbound":[{{"tag":"direct","protocol":"direct"}}],
            "route":{{"final":"direct"}}
        }}"#
    ))
    .unwrap();
    let weneed_config_adapter::StreamSecurityPlan::Reality(
        weneed_config_adapter::RealityPlan::Server(settings)) = plan.inbounds()[0].stream().unwrap().security() else {
        panic!("Reality fixture configuration")
    };
    let prepared = crate::RealityServer::prepare_with_alpn_profile(settings,
        "127.0.0.1:9".parse().unwrap(), crate::RealityServerAlpnProfile::None).unwrap();
    let (unused, runtime) = prepared.bind_async("127.0.0.1:0".parse().unwrap()).unwrap();
    drop(unused);
    let network = Arc::new(ServerNetwork::new(ServerResolutionBackend::legacy(Arc::new(NoDns)),
        crate::PlatformNetwork::default(), FIXTURE_BOUND, Duration::from_millis(5)));
    (runtime, network)
}

fn final_gauges(observer: &RawServerAsyncObserver) {
    let state = observer.snapshot();
    assert_eq!((state.active, state.handshakes, state.raw_io, state.session_tasks), (0,0,0,0));
    assert_eq!((state.reserved_active, state.reserved_handshakes), (0,0));
    assert_eq!(state.tasks_started, state.tasks_finished);
    assert_eq!(state.tasks_started, state.tasks_joined);
    assert_eq!((state.bridge_active, state.bridge_queued, state.bridge_inflight, state.bridge_worker_alive), (0,0,0,0));
    let reality = state.reality.unwrap();
    let cpu = reality.cpu.unwrap();
    assert_eq!((cpu.active, cpu.queued, cpu.inflight, cpu.worker_alive), (0,0,0,0));
    assert_eq!((reality.buffers.client_wire_bytes, reality.buffers.target_replay_bytes), (0,0));
}

#[test]
fn reality_handshake_preserves_configured_nodelay_and_standalone_default() {
    use crate::reality_server_async_handshake::{
        RealityAsyncHandshakeContext, handshake, handshake_accepted,
    };
    use weneed_config_adapter::InboundSocketOptions;
    use weneed_platform_net::listener_socket::apply_accepted_tcp_options;

    let (protocol, network) = inputs();
    let owner_cancellation = CancellationToken::new();
    let cpu = RealityCpuOwner::start(1, owner_cancellation.clone()).expect("start handshake workers");
    runtime().block_on(async {
        for (preserve, configured) in [
            (true, None),
            (true, Some(false)),
            (true, Some(true)),
            (false, None),
        ] {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind loopback listener");
            let (peer, accepted) = tokio::join!(
                tokio::net::TcpStream::connect(listener.local_addr().expect("local address")),
                listener.accept(),
            );
            let _peer = peer.expect("connect test peer");
            let socket = accepted.expect("accept stream").0.into_std().expect("detach test stream");
            let probe = socket.try_clone().expect("duplicate socket probe");
            let socket = tokio::net::TcpStream::from_std(socket).expect("register test stream");
            if preserve {
                apply_accepted_tcp_options(
                    &socket,
                    &InboundSocketOptions {
                        tcp_no_delay: configured,
                        ..InboundSocketOptions::default()
                    },
                );
                assert_eq!(probe.nodelay().expect("read configured TCP_NODELAY"), configured.unwrap_or(true));
            } else {
                // The standalone entry still applies its historical default.
                socket.set_nodelay(false).expect("prime standalone socket");
            }

            // Cancellation ends the real handshake without dialing any target.
            let cancellation = CancellationToken::new();
            cancellation.cancel();
            let context = RealityAsyncHandshakeContext::new(
                Arc::clone(&protocol),
                Arc::clone(&network),
                cpu.handle(),
                cancellation,
                RawServerAsyncObserver::new(1, 1),
                RealityServerAsyncObserver::default().buffers(),
            );
            let outcome = tokio::time::timeout(FIXTURE_BOUND, async {
                if preserve {
                    Box::pin(handshake_accepted(
                        socket, &[], Instant::now(), context,
                    ))
                    .await
                } else {
                    Box::pin(handshake(socket, Instant::now(), context)).await
                }
            })
            .await
            .expect("cancelled REALITY handshake must terminate");
            assert!(matches!(outcome, Err(weneed_reality_server_runtime::RuntimeError::Deadline(
                weneed_reality_server_runtime::DeadlineError::Cancelled { .. }
            ))), "expected a cancelled handshake");
            assert_eq!(probe.nodelay().expect("read TCP_NODELAY after handshake"), configured.unwrap_or(true));
        }
    });
    cpu.shutdown().expect("join handshake workers");
}

#[test]
fn reality_unpolled_abort_releases_task_and_protocol_owners() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let socket = listener.accept().unwrap().0;
    socket.set_nonblocking(true).unwrap();
    let cancellation = CancellationToken::new();
    let observations = Arc::new(DialObservations::default());
    let (service, _entered) = service(&cancellation, &observations);
    let (protocol, network) = inputs();
    let observer = RawServerAsyncObserver::new(1,1);
    let reality = RealityServerAsyncObserver::default();
    observer.install_reality(reality.clone());
    let cpu = RealityCpuOwner::start(1,cancellation.clone()).unwrap();
    reality.install_cpu(cpu.state());
    let mut bridge = RawServerEstablishBridge::start_with_inflight_limit(1).unwrap();
    observer.install_bridge(bridge.state());
    let engine = RawServerEngine::Reality {service, runtime: protocol, network,
        cpu: cpu.handle(), policy: PlainVlessServerPolicy::new(1,1,Duration::from_millis(5)).unwrap(),
        reality, panic_on_session: None};
    runtime().block_on(async {
        let socket = tokio::net::TcpStream::from_std(socket).unwrap();
        let active = Arc::new(Semaphore::new(1));
        let handshakes = Arc::new(Semaphore::new(1));
        let context = RawSessionContext {permits: admit_permits(&active,&handshakes,&observer),
            accepted_at: Instant::now(), peer: None, cancellation: cancellation.clone(),
            observer: observer.clone(), bridge: bridge.handle()};
        observer.task_started();
        let mut tasks = JoinSet::new();
        let handle = tasks.spawn(spawn_session(socket,&engine,context));
        observer.session_task_count(tasks.len());
        handle.abort();
        drain_all(&mut tasks,&observer).await;
    });
    drop(engine);
    bridge.shutdown();
    cpu.shutdown().unwrap();
    drop(peer);
    final_gauges(&observer);
    let state = observer.snapshot();
    assert_eq!((state.tasks_started,state.tasks_aborted,state.tasks_finished), (1,1,1));
    assert_eq!(state.reality.unwrap().cpu.unwrap().submitted,0);
}

fn owner_failure(kind: InjectedAccept) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let address = listener.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let trigger = CancellationToken::new();
    let observer = RawServerAsyncObserver::new(2,2);
    let (protocol,network) = inputs();
    let observations = Arc::new(DialObservations::default());
    let (service,_entered) = service(&cancellation,&observations);
    let owner_cancel = cancellation.clone();
    let owner_trigger = trigger.clone();
    let owner_observer = observer.clone();
    let worker = thread::spawn(move || {
        let _scope = AcceptFaultScope::install(owner_trigger,kind);
        super::super::serve_reality_async(TcpInboundListener::unfiltered(listener),service,protocol,network,
            crate::RealityServerExecutionLimits::new(2,2,Duration::from_millis(5)).unwrap(),
            Duration::from_secs(1),&owner_cancel,&owner_observer)
    });
    let owner = TestOwner {cancellation: cancellation.clone(),trigger: trigger.clone(),worker: Some(worker)};
    let peer = TcpStream::connect(address).unwrap();
    let until = Instant::now() + FIXTURE_BOUND;
    while observer.snapshot().handshakes != 1 {
        assert!(Instant::now()<until);
        thread::sleep(Duration::from_millis(5));
    }
    trigger.cancel();
    let result = owner.join();
    match kind {
        InjectedAccept::Failure => {
            let Err(RawAsyncServeFatal::Listener(error)) = result.unwrap() else {
                panic!("original accept failure lost")
            };
            assert!(error.get_ref().is_some_and(<dyn std::error::Error+Send+Sync>::is::<InjectedListenerFailure>));
            final_gauges(&observer);
            assert_eq!(observer.snapshot().handshakes_cancelled,1);
        }
        InjectedAccept::Panic => {
            assert!(result.is_err());
            let state=observer.snapshot();
            // On owner unwind the runtime drops the already-owned task; the
            // normal JoinSet ledger is unavailable, but the finished lease
            // and all resource owners still have to be destroyed.
            assert_eq!((state.tasks_started,state.tasks_finished),(1,1));
            assert_eq!((state.active,state.handshakes,state.raw_io),(0,0,0));
            assert_eq!(state.bridge_worker_alive,0);
            assert_eq!(state.reality.unwrap().cpu.unwrap().worker_alive,0);
        }
    }
    assert!(cancellation.is_cancelled());
    drop(peer);
    drop(TcpListener::bind(address).unwrap());
}

#[test]
fn reality_accept_fatal_cancels_parked_handshake_and_joins_cpu() {
    owner_failure(InjectedAccept::Failure);
}

#[test]
fn reality_owner_unwind_cancels_parked_handshake_and_joins_cpu() {
    owner_failure(InjectedAccept::Panic);
}

#[test]
fn reality_session_panic_releases_capacity_for_the_next_accept() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST,0)).unwrap();
    let address = listener.local_addr().unwrap();
    let cancellation = CancellationToken::new();
    let observer = RawServerAsyncObserver::new(2,1);
    let (protocol,network) = inputs();
    let observations = Arc::new(DialObservations::default());
    let (service,_entered) = service(&cancellation,&observations);
    let owner_cancel = cancellation.clone();
    let owner_observer = observer.clone();
    let worker = thread::spawn(move || {
        let reality = RealityServerAsyncObserver::default();
        owner_observer.install_reality(reality.clone());
        let cpu = RealityCpuOwner::start(1,owner_cancel.clone()).unwrap();
        reality.install_cpu(cpu.state());
        let policy = PlainVlessServerPolicy::new(2,1,Duration::from_millis(5)).unwrap();
        let engine = RawServerEngine::Reality {service,runtime: protocol,network,
            cpu: cpu.handle(),policy,reality,panic_on_session: Some(1)};
        let result = super::super::serve_engine(TcpInboundListener::unfiltered(listener),engine,policy,Duration::from_secs(1),
            &owner_cancel,&owner_observer);
        cpu.shutdown().unwrap();
        result
    });
    let owner = TestOwner {cancellation: cancellation.clone(),trigger: CancellationToken::new(),worker: Some(worker)};
    let first = TcpStream::connect(address).unwrap();
    let until = Instant::now()+FIXTURE_BOUND;
    while observer.snapshot().task_panics != 1 {
        assert!(Instant::now()<until);
        thread::sleep(Duration::from_millis(5));
    }
    let second = TcpStream::connect(address).unwrap();
    while observer.snapshot().accepted != 2 {
        assert!(Instant::now()<until);
        thread::sleep(Duration::from_millis(5));
    }
    cancellation.cancel();
    owner.join().unwrap().unwrap();
    final_gauges(&observer);
    assert_eq!((observer.snapshot().tasks_started,observer.snapshot().task_panics),(2,1));
    drop((first,second));
    drop(TcpListener::bind(address).unwrap());
}
