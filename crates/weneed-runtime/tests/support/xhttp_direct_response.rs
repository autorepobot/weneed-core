// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use weneed_protocols::native_socks_transport::{NativeSocksRead, NativeSocksWrite};
use weneed_protocols::socks_raw_async_session::RawUploadReady;
use weneed_protocols::vless_raw_native::RawEndpoint;
use weneed_protocols::vless_raw_state::{
    RawCounters, RawSessionFacts, VlessRawFailureKind, VlessRawPhase,
};
use weneed_protocols::xhttp_tcp_tasks::XhttpTcpTasks;
use weneed_routing_core::{Destination, Host, Network};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_failures_after_payload_never_expose_headers_or_replay() {
    for fault in [
        Response::Eof,
        Response::Malformed,
        Response::Addons,
        Response::Timeout,
        Response::Cancel,
    ] {
        direct_fault(fault).await;
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "direct response fault fixture covers server orchestration, SOCKS traffic, and terminal cleanup"
)]
async fn direct_fault(fault: Response) {
    let mut cfg = config((Ipv4Addr::LOCALHOST, 1080).into(), &json!({"uuid":UUID}));
    let template = parse_native_config_json(&cfg.to_string()).unwrap();
    let peer = Arc::new(
        XhttpH1PacketApplicationRouter::spawn_endpoint(
            (Ipv4Addr::LOCALHOST, 0).into(),
            template.outbounds()[0].stream().unwrap().xhttp().unwrap(),
            H1ServerPolicy::default(),
        )
        .unwrap(),
    );
    cfg["outbound"][0]["server"]["port"] = json!(peer.local_address().port());
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let tasks = Arc::<XhttpTcpTasks>::default();
    let counters = Arc::<RawCounters>::default();
    let mut endpoint = RawEndpoint::prepare(
        &plan.outbounds()[0],
        weneed_protocols::vless_raw_native::RawEndpointPrepareContext {
            platform: PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::all(),
            ),
            download_platform: None,
            client: None,
            counters: Arc::clone(&counters),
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
    endpoint.set_xhttp_tcp_registry(&tasks);
    let facts = Arc::new(RawSessionFacts::new());
    let cancel = facts.cancellation.clone();
    let listener = Arc::clone(&peer);
    let (uploaded, allow_response) = std::sync::mpsc::sync_channel(1);
    let (finished, release) = std::sync::mpsc::channel();
    let server = tokio::task::spawn_blocking(move || {
        let until = Instant::now() + WAIT;
        let app = loop {
            if let Some(app) = listener.take_ready_vless_application().unwrap() {
                break app.into_inner();
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(1));
        };
        let (mut read, write, _lifetime) = app.into_duplex().into_parts();
        let mut write = Some(write);
        let header = weneed_vless_wire::decode_request(&mut read).unwrap();
        assert_eq!(header.destination.unwrap().port, 443);
        let mut bytes = vec![0; PAYLOAD.len()];
        read.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, PAYLOAD);
        allow_response.recv_timeout(WAIT).unwrap();
        match fault {
            Response::Cancel => {
                cancel.cancel();
            }
            Response::Timeout => {}
            _ => {
                write
                    .as_mut()
                    .unwrap()
                    .write_all(&response_bytes(fault))
                    .unwrap();
                drop(write.take());
            }
        }
        release.recv_timeout(WAIT).unwrap();
        drop(write);
        check_no_trailing(&mut read);
        assert!(listener.take_ready_vless_application().unwrap().is_none());
    });
    let ready = endpoint
        .begin(
            &Destination::new(Network::Tcp, Host::Ip(Ipv4Addr::LOCALHOST.into()), 443),
            Instant::now() + Duration::from_secs(2),
            &facts.cancellation,
            Arc::clone(&facts),
        )
        .await
        .unwrap();
    let RawUploadReady::Vless(mut ready) = ready else {
        panic!("native VLESS session missing")
    };
    assert_eq!(ready.writer.write(PAYLOAD).await.unwrap(), PAYLOAD.len());
    uploaded.send(()).unwrap();
    let mut buf = [0x55; 16];
    tokio::time::timeout(WAIT, ready.reader.read(&mut buf))
        .await
        .unwrap()
        .unwrap_err();
    let failure = facts.snapshot().first_failure.unwrap();
    assert_eq!(failure.phase, VlessRawPhase::ResponseHeader);
    match fault {
        Response::Malformed => assert_eq!(failure.kind, VlessRawFailureKind::VlessVersion(1)),
        Response::Addons => assert_eq!(failure.kind, VlessRawFailureKind::UnexpectedAddons),
        Response::Timeout => assert_eq!(failure.kind, VlessRawFailureKind::Deadline),
        Response::Cancel => assert_eq!(failure.kind, VlessRawFailureKind::Cancelled),
        _ => {}
    }
    assert!(ready.reader.read(&mut buf).await.is_err());
    assert_eq!(buf, [0x55; 16]);
    assert!(ready.writer.write(PAYLOAD).await.is_err());
    let snapshot = facts.snapshot();
    assert!(snapshot.response_validated_at.is_none());
    assert_eq!(snapshot.payload_write_accepted_bytes, PAYLOAD.len() as u64);
    assert_eq!(snapshot.first_failure, Some(failure));
    drop(ready);
    drop(endpoint);
    assert!(tasks.shutdown(WAIT).await);
    finished.send(()).unwrap();
    tokio::time::timeout(WAIT, server).await.unwrap().unwrap();
    let report = Arc::try_unwrap(peer)
        .unwrap_or_else(|_| panic!("H1 test peer retained"))
        .shutdown()
        .unwrap();
    assert_eq!(report.live_sessions(), 0);
    assert_eq!(counters.io.values().0, 0);
}
