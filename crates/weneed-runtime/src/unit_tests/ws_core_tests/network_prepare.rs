// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::sync::atomic::AtomicUsize;

struct StartupResolver {
    answer: IpAddr,
    calls: Arc<AtomicUsize>,
}

impl Resolver for StartupResolver {
    fn lookup(&self, domain: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        assert_eq!(domain.as_str(), "node.ws-core.invalid");
        self.calls.fetch_add(1, Ordering::AcqRel);
        Ok(vec![self.answer])
    }
}

#[test]
fn domain_ws_retains_startup_resolution_and_real_business_finish() {
    let case = CASES[0];
    let certificates = Certificates::new("ws-startup-scoped-contract");
    let server = start_server(case, &certificates, false);
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let mut value = client_value(
        case,
        reserve.local_addr().unwrap(),
        server.listener_addrs()[0],
        &certificates,
        false,
    );
    value["outbound"][0]["server"]["address"] = json!("node.ws-core.invalid");
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let resolver = StartupResolver {
        answer: server.listener_addrs()[0].ip(),
        calls: Arc::clone(&resolver_calls),
    };
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        resolver,
        FirstAddress,
        platform(),
        policy(),
    )
    .prepare()
    .unwrap();
    assert_eq!(resolver_calls.load(Ordering::Acquire), 0);
    drop(reserve);
    let client = prepared.start().unwrap();
    assert_eq!(resolver_calls.load(Ordering::Acquire), 0);
    let target = TargetPeer::spawn(1, payload(70_003, 17), payload(79_111, 29));
    exchange(client.listener_addrs()[0], target.address, case, 0);
    target.join();
    assert_eq!(resolver_calls.load(Ordering::Acquire), 1);
    finish_client(client, case);
    finish_server(server, case, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn ordinary_tls_endpoint_stop_wakes_a_silent_handshake_before_deadline() {
    use weneed_routing_core::{Destination, Host, Network};

    let case = CASES[1];
    let certificates = Certificates::new("ordinary-tls-silent-stop");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        accepted_tx.send(()).unwrap();
        let mut byte = [0_u8; 1];
        let _ = socket.read(&mut byte);
    });
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let mut value = client_value(case, reserve.local_addr().unwrap(), address, &certificates, false);
    value["outbound"][0]["transport"] = json!({"type": "tcp"});
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let platform = platform();
    let authority = platform.network_authority().clone();
    let endpoint = crate::vless_raw_native::RawEndpoint::prepare(
        &plan.outbounds()[0],
        weneed_protocols::vless_raw_native::RawEndpointPrepareContext {
            platform,
            download_platform: None,
            client: None,
            counters: Arc::new(crate::vless_raw_state::RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: weneed_protocols::vless_raw_native::WsDomainResolutionMode::Startup,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: None,
        },
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    let task_cancel = cancellation.clone();
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let task_facts = Arc::clone(&facts);
    let task = tokio::spawn(async move {
        endpoint
            .begin(
                &Destination::new(
                    Network::Tcp,
                    Host::Domain(DomainName::new(TARGET_DOMAIN).unwrap()),
                    80,
                ),
                Instant::now() + Duration::from_secs(10),
                &task_cancel,
                task_facts,
            )
            .await
    });
    tokio::time::timeout(Duration::from_secs(2), accepted_rx)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while facts.snapshot().tls_handshake_started_at.is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    authority.stop();
    let failure = tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("ordinary TLS lease cancellation must wake the handshake")
        .unwrap();
    let Err(failure) = failure else {
        panic!("silent TLS handshake unexpectedly succeeded");
    };
    assert_eq!(failure.kind, VlessRawFailureKind::Cancelled);
    assert_eq!(failure.phase, VlessRawPhase::Authentication);
    assert_eq!(authority.snapshot().active_leases, 0);
    peer.join().unwrap();
}
#[allow(
    clippy::too_many_lines,
    reason = "one ordered real WSS protocol and native retirement scenario"
)]
async fn wss_network_tls_protocol_close_precedes_native_retirement(
    behavior: crate::raw_tls_async::TestNativeShutdownOverride,
) {
    use weneed_routing_core::{Destination, Host, Network};

    let _override = crate::raw_tls_async::override_native_shutdown_for_test(behavior);
    let case = CASES[1];
    let certificates = Certificates::new("wss-network-tls-close-boundary");
    let server = start_server(case, &certificates, false);
    let target = TargetPeer::spawn(1, Vec::new(), vec![42]);
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let value = client_value(
        case,
        reserve.local_addr().unwrap(),
        server.listener_addrs()[0],
        &certificates,
        false,
    );
    drop(reserve);
    let plan = parse_native_config_json(&value.to_string()).unwrap();
    let endpoint = crate::vless_raw_native::RawEndpoint::prepare(
        &plan.outbounds()[0],
        weneed_protocols::vless_raw_native::RawEndpointPrepareContext {
            platform: platform(),
            download_platform: None,
            client: None,
            counters: Arc::new(crate::vless_raw_state::RawCounters::default()),
            resolution_backend: None,
            selector: Arc::new(FirstAddress),
            ws_domain_mode: weneed_protocols::vless_raw_native::WsDomainResolutionMode::Startup,
            quic_general: weneed_config_adapter::NativeQuicGeneralPlan::default(),
            quic_limits: weneed_config_adapter::GeneralQuicLimits::default(),
            resource_budgets: None,
            runtime: None,
        },
    )
    .unwrap();
    let cancellation = CancellationToken::new();
    let facts = Arc::new(crate::vless_raw_state::RawSessionFacts::new());
    let ready = endpoint
        .begin(
            &Destination::new(
                Network::Tcp,
                Host::Domain(DomainName::new(TARGET_DOMAIN).unwrap()),
                target.address.port(),
            ),
            Instant::now() + Duration::from_secs(10),
            &cancellation,
            facts,
        )
        .await
        .unwrap();
    let crate::socks_raw_async_session::RawUploadReady::Vless(ready) = ready else {
        panic!("WS endpoint must retain its VLESS upload-ready owner");
    };
    let mut reader = ready.reader;
    let mut writer = ready.writer;
    let mut maintenance = ready.maintenance.expect("actual WSS maintenance owner");
    let mut reply = [0_u8; 1];
    let read = crate::native_socks_transport::NativeSocksRead::read(&mut reader, &mut reply)
        .await
        .unwrap();
    assert_eq!((read, reply), (1, [42]));
    crate::native_socks_transport::NativeStreamingWrite::finish_upload(&mut writer).await.unwrap();
    let protocol = maintenance.closure_snapshot_for_test().unwrap();
    eprintln!("WSS_NETWORK_PROTOCOL behavior={behavior:?} closure={protocol:?}");
    assert!(protocol.protocol_closed_at.is_some());
    assert_eq!(
        protocol.protocol_close_boundary,
        Some(crate::ws_transport::WsProtocolCloseBoundary::TlsCloseNotifyFlushed)
    );
    assert!(protocol.local_shutdown_at.is_none());
    assert!(protocol.first_failure.is_none());
    assert!(protocol
        .tls
        .as_ref()
        .unwrap()
        .local_close_notify_flushed_at
        .is_some());

    if matches!(behavior, crate::raw_tls_async::TestNativeShutdownOverride::Pending) {
        assert!(
            tokio::time::timeout(
                Duration::from_millis(50),
                maintenance.join_retirement()
            )
            .await
            .is_err(),
            "injected native Pending must remain an independent retirement phase"
        );
        cancellation.cancel();
        let joined = maintenance.join_retirement().await.into_snapshot();
        eprintln!("WSS_NETWORK_RETIRED behavior={behavior:?} closure={joined:?}");
        assert_eq!(joined.protocol_closed_at, protocol.protocol_closed_at);
        assert_eq!(joined.outcome, Some(crate::ws_transport::WsRetirementOutcome::Cancelled));
        assert!(joined.local_shutdown_at.is_none());
    } else {
        let joined = maintenance.join_retirement().await;
        eprintln!(
            "WSS_NETWORK_RETIRED behavior={behavior:?} error={:?} snapshot={:?}",
            joined.error, joined.snapshot
        );
        assert_eq!(joined.error.as_ref().unwrap().raw_os_error(), Some(10054));
        let retired = joined.snapshot;
        assert_eq!(retired.protocol_closed_at, protocol.protocol_closed_at);
        assert_eq!(retired.outcome, Some(crate::ws_transport::WsRetirementOutcome::IoError));
        assert!(retired.local_shutdown_at.is_none());
        assert_eq!(retired.retirement_error.unwrap().raw_os_error, Some(10054));
    }
    drop((reader, writer));
    target.join();
    // The injected client reset may be observed by the Rust server as a real
    // post-protocol 10054 instead of a clean peer EOF. Keep ordinary positive
    // controls strict while applying the already registered retirement matrix.
    finish_xray_server(server, case, 1);
}

#[tokio::test(flavor = "current_thread")]
async fn actual_wss_network_tls_native_error_is_only_retirement_error() {
    wss_network_tls_protocol_close_precedes_native_retirement(
        crate::raw_tls_async::TestNativeShutdownOverride::Error(10054),
    )
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn actual_wss_network_tls_native_pending_does_not_delay_protocol_close() {
    wss_network_tls_protocol_close_precedes_native_retirement(
        crate::raw_tls_async::TestNativeShutdownOverride::Pending,
    )
    .await;
}
