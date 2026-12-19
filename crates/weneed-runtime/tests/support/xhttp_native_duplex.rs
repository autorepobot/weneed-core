// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::Shutdown;
use std::sync::atomic::{AtomicUsize, Ordering};
use weneed_protocols::native_socks_transport::{NativeSocksRead, NativeSocksWrite};
use weneed_protocols::socks_raw_async_session::RawUploadReady;
use weneed_protocols::vless_raw_native::RawEndpoint;
use weneed_protocols::vless_raw_state::{RawCounters, RawSessionFacts};
use weneed_protocols::xhttp_tcp_tasks::XhttpTcpTasks;
use weneed_routing_core::{Destination, Host, Network};

const BANNER: &[u8] = b"duplex-banner";

pub(super) fn target(banner: bool) -> (SocketAddr, Arc<AtomicUsize>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::<AtomicUsize>::default();
    let seen = Arc::clone(&received);
    let job = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        socket.set_write_timeout(Some(WAIT)).unwrap();
        if banner {
            socket.write_all(BANNER).unwrap();
        }
        let mut buf = vec![0; PAYLOAD.len()];
        socket.read_exact(&mut buf).unwrap();
        seen.fetch_add(buf.len(), Ordering::AcqRel);
        assert_eq!(buf, PAYLOAD);
        socket.write_all(REPLY).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut extra = [0; 1];
        match socket.read(&mut extra) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            other => panic!("trailing uplink after target FIN: {other:?}"),
        }
    });
    (address, received, job)
}

pub(super) fn server(version: &str) -> (weneed_runtime::CoreInstance, SocketAddr) {
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let cfg = json!({
        "general":{"schema":{"major":1,"minor":0},"trust":{"store":"mozilla"}},
        "inbound":[{"tag":"xhttp","protocol":"vless","listen":{"address":"127.0.0.1","port":address.port()},
            "settings":{"users":[{"uuid":UUID}]}, "security":{"type":"none"}, "transport":{"type":"xhttp",
            "settings":{"httpVersions":[version],"mode":"packet-up","path":"/xhttp/"}}}],
        "outbound":[{"tag":"direct","protocol":"direct"}],"route":{"final":"direct"}
    });
    let prepared = prepare_core(&cfg);
    drop(reservation);
    (prepared.start().unwrap(), address)
}

pub(super) fn client(version: &str, server: SocketAddr, socks: SocketAddr) -> Value {
    let mut value = config(socks, &json!({"uuid":UUID}));
    let outbound = &mut value["outbound"][0];
    outbound["server"]["port"] = json!(server.port());
    outbound["transport"]["settings"]["httpVersion"] = json!(version);
    value
}

async fn direct_endpoint(version: &str, banner: bool) {
    let (server, address) = server(version);
    let (echo, received, target) = target(banner);
    let cfg = client(version, address, (Ipv4Addr::LOCALHOST, 1080).into());
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let counters = Arc::<RawCounters>::default();
    let tasks = Arc::<XhttpTcpTasks>::default();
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
    let ready = endpoint
        .begin(
            &Destination::new(Network::Tcp, Host::Ip(echo.ip()), echo.port()),
            Instant::now() + WAIT,
            &facts.cancellation,
            Arc::clone(&facts),
        )
        .await
        .unwrap();
    let RawUploadReady::Vless(mut halves) = ready else {
        panic!("expected native VLESS")
    };
    let response = tokio::spawn(async move {
        let mut bytes = Vec::new();
        let mut buf = [0; 256];
        loop {
            let n = halves.reader.read(&mut buf).await.unwrap();
            if n == 0 {
                return bytes;
            }
            bytes.extend_from_slice(&buf[..n]);
        }
    });
    // Even a silent target must publish the validated VLESS header before its
    // first uplink byte. SOCKS success alone cannot prove this ordering.
    tokio::time::timeout(WAIT, async {
        while facts.snapshot().response_validated_at.is_none() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(received.load(Ordering::Acquire), 0);
    assert_eq!(halves.writer.write(PAYLOAD).await.unwrap(), PAYLOAD.len());
    let received_response = tokio::time::timeout(WAIT, response).await.unwrap().unwrap();
    assert_eq!(
        received_response,
        [if banner { BANNER } else { &[] }, REPLY].concat()
    );
    drop(halves.writer);
    drop(endpoint);
    assert!(tasks.shutdown(WAIT).await);
    let counts = tasks.snapshot();
    assert!(counts.started > 0);
    assert_eq!(counts.started, counts.joined);
    assert_eq!(counters.io.values().0, 0);
    let report = server.shutdown().unwrap();
    assert!(report.is_clean(), "{report:?}");
    target.join().unwrap();
    assert_eq!(received.load(Ordering::Acquire), PAYLOAD.len());
}

fn socks_endpoint(version: &str, banner: bool, pipelined: bool) {
    let (server, address) = server(version);
    let (echo, received, target) = target(banner);
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().unwrap();
    let socks = reservation.local_addr().unwrap();
    let prepared = prepare_core(&client(version, address, socks));
    drop(reservation);
    let core = prepared.start().unwrap();
    let mut socket = TcpStream::connect(socks).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let mut request = vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&echo.port().to_be_bytes());
    if pipelined {
        request.extend_from_slice(PAYLOAD);
    }
    socket.write_all(&request).unwrap();
    let mut accepted = [0; 12];
    socket.read_exact(&mut accepted).unwrap();
    assert_eq!(&accepted[..6], &[5, 0, 5, 0, 0, 1]);
    if !pipelined {
        assert_eq!(received.load(Ordering::Acquire), 0);
        socket.write_all(PAYLOAD).unwrap();
    }
    let mut data = Vec::new();
    socket.read_to_end(&mut data).unwrap();
    assert_eq!(data, [if banner { BANNER } else { &[] }, REPLY].concat());
    drop(socket);
    let control = core.control();
    let until = Instant::now() + WAIT;
    while control.native_raw_socks_snapshot().unwrap().tasks_joined == 0 {
        assert!(Instant::now() < until, "SOCKS session remained live");
        thread::sleep(Duration::from_millis(2));
    }
    let records = control.drain_native_raw_socks_sessions();
    let [record] = records.as_slice() else {
        panic!("expected one relay")
    };
    assert!(record.report.result.is_ok());
    assert!(record.report.io.response_validated_at.is_some());
    assert_eq!(
        record.report.counters.pipeline_committed,
        if pipelined { PAYLOAD.len() } else { 0 }
    );
    let terminal = core.shutdown().unwrap();
    assert!(terminal.is_clean());
    assert_eq!(terminal.dispatcher().established(), 1);
    assert!(server.shutdown().unwrap().is_clean());
    target.join().unwrap();
    assert_eq!(received.load(Ordering::Acquire), PAYLOAD.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_and_h2_publish_the_vless_response_before_application_upload() {
    for version in ["h1", "h2"] {
        for banner in [false, true] {
            direct_endpoint(version, banner).await;
        }
    }
}

#[test]
fn h1_and_h2_socks_cover_waiting_pipelined_silent_and_banner_peers() {
    for version in ["h1", "h2"] {
        for banner in [false, true] {
            for pipelined in [false, true] {
                socks_endpoint(version, banner, pipelined);
            }
        }
    }
}
