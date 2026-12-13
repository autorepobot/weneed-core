// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercises explicit and default Tokio selection against a single live Xray peer.

use super::*;
use weneed_runtime::CoreSocksExecutionMode;

#[derive(Clone, Copy, Debug)]
enum Order {
    UploadFirst,
    BannerFirst,
    Pipeline,
}

impl Order {
    const fn label(self) -> &'static str {
        match self {
            Self::UploadFirst => "upload-first",
            Self::BannerFirst => "banner-first",
            Self::Pipeline => "combined-pipeline",
        }
    }
}

#[test]
#[ignore = "requires a local Xray peer via XRAY_BIN"]
fn core_socks_go_plain_packet_and_same_port_restart() {
    for peer in [PeerKind::Xray] {
        for order in [Order::UploadFirst, Order::BannerFirst, Order::Pipeline] {
            for repeat in 0..3 {
                run_pair(peer, order, repeat).unwrap_or_else(|error| {
                    panic!(
                        "Core SOCKS {} {} repeat {repeat}: {error}",
                        peer.label(),
                        order.label()
                    );
                });
            }
        }
    }
}

#[test]
#[ignore = "requires a local Xray peer for repeated pipelined same-port restarts"]
fn core_socks_go_pipeline_and_same_port_restart() {
    for peer in [PeerKind::Xray] {
        for repeat in 0..3 {
            run_pair(peer, Order::Pipeline, repeat).unwrap_or_else(|error| {
                panic!(
                    "Core SOCKS pipeline impact {} repeat {repeat}: {error}",
                    peer.label()
                );
            });
        }
    }
}

fn peer_for_pair(peer: PeerKind, order: Order, repeat: usize) -> Result<H1ProcessPeer, String> {
    let binary = peer_binary(peer)?;
    static NEXT_PAIR: AtomicUsize = AtomicUsize::new(0);
    let case_dir = interop_root().join("core-socks-go").join(format!(
        "{}-{}-{repeat}-{}-{}-{}",
        peer.label(),
        order.label(),
        unix_millis(),
        std::process::id(),
        NEXT_PAIR.fetch_add(1, Ordering::Relaxed),
    ));
    fs::create_dir(&case_dir).map_err(|error| {
        format!(
            "fresh Core SOCKS peer directory {}: {error}",
            case_dir.display()
        )
    })?;
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let server_addr = reservation.local_addr().map_err(display_error)?;
    let config = h1_go_server_json(H1InteropSecurity::Plain, false, server_addr, None);
    let config_path = case_dir.join("server.json");
    fs::write(&config_path, &config).map_err(display_error)?;
    run_xray_config_preflight(&binary, &config_path, &case_dir, peer)?;
    drop(reservation);
    let mut server = ManagedXray::spawn(
        &binary,
        &config_path,
        case_dir.join("server.log"),
        case_dir.join("server-process.txt"),
        false,
    )?;
    wait_for_server_ready(server_addr, &mut server)?;
    Ok(H1ProcessPeer {
        server_addr,
        config_redacted_sha256: redacted_config_sha256(&config),
        server,
        observation: None,
    })
}

fn core_config(socks: SocketAddr, server: SocketAddr) -> String {
    format!(
        r#"{{
        "general":{{"schema":{{"major":1,"minor":0}}}},
        "inbound":[{{"tag":"core-socks-go","protocol":"socks","listen":{{"address":"{}","port":{}}},"settings":{{"versions":["5"],"udpRelay":false}}}}],
        "outbound":[{{"tag":"h1-core-go","protocol":"vless","server":{{"address":"{}","port":{}}},"settings":{{"uuid":"{VLESS_UUID}"}},
          "transport":{{"type":"xhttp","settings":{{"host":"{SERVER_NAME}","path":"/xhttp/","mode":"packet-up","httpVersion":"h1","headers":{{"User-Agent":"curl"}},"padding":{{"bytes":100}},"placement":{{"uplinkData":{{"in":"body"}}}},"packetUp":{{"maxEachPostBytes":4096}},"xmux":{{"maxEntries":1,"maxConnectionsPerEntry":{H1_XMUX_CONNECTIONS},"maxRequests":20}}}}}}}}],
        "route":{{"final":"h1-core-go"}}}}"#,
        socks.ip(),
        socks.port(),
        server.ip(),
        server.port()
    )
}

fn native_core_policy() -> CoreHostPolicy {
    let base = core_policy();
    CoreHostPolicy::new(1, base.listener(), POLL, POLL, Duration::from_secs(25)).unwrap()
}

fn target_for_order(order: Order) -> Result<H1TargetFixture, String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(display_error)?;
    let address = listener.local_addr().map_err(display_error)?;
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = Arc::clone(&stop);
    let worker = thread::Builder::new()
        .name("core-socks-go-target".to_owned())
        .spawn(move || {
            let mut socket = accept_with_deadline(&listener, PROCESS_START_TIMEOUT, &worker_stop)
                .map_err(display_error)?;
            set_socket_timeouts(&socket)?;
            if matches!(order, Order::BannerFirst) {
                socket.write_all(H1_INTEROP_READY).map_err(display_error)?;
            }
            let mut upload = vec![0; H1_INTEROP_UPLINK.len()];
            socket.read_exact(&mut upload).map_err(display_error)?;
            if upload != H1_INTEROP_UPLINK {
                return Err("Core SOCKS Go target upload mismatch".to_owned());
            }
            if !matches!(order, Order::BannerFirst) {
                socket.write_all(H1_INTEROP_READY).map_err(display_error)?;
            }
            socket
                .write_all(H1_INTEROP_DOWNLINK)
                .map_err(display_error)?;
            socket.flush().map_err(display_error)?;
            // Keep the target open until SOCKS uplink EOF triggers the established
            // packet-up full Close. This is not an independent upload-FIN test.
            let mut extra = [0; 1];
            if socket.read(&mut extra).map_err(display_error)? != 0 {
                return Err("Core SOCKS Go target received duplicate/trailing upload".to_owned());
            }
            Ok(())
        })
        .map_err(display_error)?;
    Ok(H1TargetFixture {
        address,
        stop,
        worker: Some(worker),
    })
}

fn socks_exchange_order(
    socks: SocketAddr,
    target: SocketAddr,
    order: Order,
) -> Result<SocketAddr, String> {
    let mut socket = TcpStream::connect(socks).map_err(display_error)?;
    set_socket_timeouts(&socket)?;
    let peer = socket.local_addr().map_err(display_error)?;
    let mut request = socks_connect_request(target);
    if matches!(order, Order::Pipeline) {
        request.extend_from_slice(H1_INTEROP_UPLINK);
    }
    socket.write_all(&request).map_err(display_error)?;
    let mut method = [0; 2];
    socket.read_exact(&mut method).map_err(display_error)?;
    if method != [5, 0] {
        return Err(format!("Core SOCKS method {method:?}"));
    }
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).map_err(display_error)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(format!("Core SOCKS CONNECT {reply:?}"));
    }
    let mut ready = vec![0; H1_INTEROP_READY.len()];
    if matches!(order, Order::BannerFirst) {
        socket.read_exact(&mut ready).map_err(display_error)?;
    }
    if !matches!(order, Order::Pipeline) {
        socket.write_all(H1_INTEROP_UPLINK).map_err(display_error)?;
    }
    if !matches!(order, Order::BannerFirst) {
        socket.read_exact(&mut ready).map_err(display_error)?;
    }
    if ready != H1_INTEROP_READY {
        return Err("Core SOCKS Go banner mismatch".to_owned());
    }
    let mut download = vec![0; H1_INTEROP_DOWNLINK.len()];
    socket.read_exact(&mut download).map_err(display_error)?;
    if download != H1_INTEROP_DOWNLINK {
        return Err("Core SOCKS Go downlink mismatch".to_owned());
    }
    socket.shutdown(Shutdown::Write).map_err(display_error)?;
    let mut trailing = Vec::new();
    socket.read_to_end(&mut trailing).map_err(display_error)?;
    if !trailing.is_empty() {
        return Err("Core SOCKS Go trailing downlink or second CONNECT reply".to_owned());
    }
    Ok(peer)
}

#[allow(
    clippy::too_many_lines,
    reason = "The same listener, peer, and configuration cover the default builder and the explicit native alias"
)]
fn run_pair(peer_kind: PeerKind, order: Order, repeat: usize) -> Result<(), String> {
    fs::create_dir_all(interop_root().join("core-socks-go")).map_err(display_error)?;
    let mut peer = peer_for_pair(peer_kind, order, repeat)?;
    let pid = peer.server.pid();
    let server = peer.server_addr();
    let reservation = weneed_protocols::test_ports::reserve_v4_tcp().map_err(display_error)?;
    let socks = reservation.local_addr().map_err(display_error)?;
    let config = core_config(socks, server);
    let config_hash = redacted_config_sha256(&config);
    drop(reservation);
    for mode in [Some(CoreSocksExecutionMode::NativeVlessRawExperimental), None] {
        let target = target_for_order(order)?;
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::VlessRawTcp),
        );
        let builder = CoreInstanceBuilder::new(
            weneed_config_adapter::parse_native_config_json(&config).map_err(display_error)?,
            NeverResolver,
            FirstAddress,
            platform,
            native_core_policy(),
        )
        .with_vless_client(client_security());
        let builder = if let Some(mode) = mode {
            builder.with_socks_execution_mode(mode)
        } else {
            builder
        };
        let core = builder
        .prepare()
        .map_err(display_error)?
        .start()
        .map_err(display_error)?;
        let control = core.control();
        let client_peer = socks_exchange_order(socks, target.address(), order)?;
        target.join()?;
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            let snapshot = control
                .native_raw_socks_snapshot()
                .ok_or("native H1 snapshot missing")?;
            if snapshot.active == 0 && snapshot.reports_completed == 1 && snapshot.tasks_joined == 1
            {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "H1 session did not complete naturally: {snapshot:?}"
                ));
            }
            thread::sleep(POLL);
        }
        let report = core.shutdown().map_err(display_error)?;
        if report.socks_execution_mode() != CoreSocksExecutionMode::NativeVlessRawExperimental {
            return Err(format!("XHTTP did not use native dispatch: {report:?}"));
        }
        let sockets = report.platform().sockets_created();
        if sockets < 2 {
            return Err("missing H1 upload or download connection".to_owned());
        }
        validate_packet_core_report(&report, sockets)?;
        let native = report.native_raw_socks().ok_or("missing H1 task owner")?;
        if native.snapshot.records_dropped != 0
            || native.snapshot.reserved_active != 0
            || native.snapshot.reserved_handshakes != 0
            || native.snapshot.handshakes != 0
        {
            return Err(format!("H1 owner retained resources: {native:?}"));
        }
        let records = control.drain_native_raw_socks_sessions();
        let [record] = records.as_slice() else {
            return Err(format!("expected one H1 record, got {}", records.len()));
        };
        let counts = &record.report.counters;
        let io = &record.report.io;
        if !record.report.protocol_session_id.as_deref().is_some_and(|id| !id.is_empty())
            || record.report.protocol_session_id_omitted
            || record.peer_addr != client_peer
            || record.report.result.is_err()
            || record.report.connect_reply != Some(weneed_socks_wire::SocksReplyCode::Succeeded)
            || !matches!(
                record.report.upload_end,
                Some(weneed_runtime::VlessRawUploadEnd::XhttpPacketUploadsDrained { .. })
            )
            || record.report.timings.downlink_eof.is_some()
            || record.report.close_error.is_some()
            || io.response_validated_at.is_none()
            || io.first_failure.is_some()
            || !io.carrier_write_observed
            || io.payload_write_accepted_bytes != H1_INTEROP_UPLINK.len() as u64
            || io.payload_write_uncertain_bytes.is_some()
            || counts.uplink.committed_bytes != H1_INTEROP_UPLINK.len() as u64
            || counts.downlink.committed_bytes
                != (H1_INTEROP_READY.len() + H1_INTEROP_DOWNLINK.len()) as u64
            || counts.pipeline_bytes != counts.pipeline_committed
            || (matches!(order, Order::Pipeline)
                && counts.pipeline_committed != H1_INTEROP_UPLINK.len())
        {
            return Err(format!("unexpected H1 transaction: {record:?}"));
        }
        if peer.server.pid() != pid || peer.server.try_status()?.is_some() {
            return Err("Xray peer changed during restart".to_owned());
        }
        // Retaining a control and cached result cannot retain the listening
        // socket, driver, helper, or a session from this generation.
        assert_rebind(socks, "Core SOCKS generation")?;
        let repeated = control.shutdown_and_wait().map_err(display_error)?;
        if !Arc::ptr_eq(&report, &repeated) {
            return Err("Core SOCKS repeated shutdown changed terminal report identity".to_owned());
        }
        println!(
            "CORE_SOCKS_GO_CORE|peer={}|order={}|repeat={repeat}|mode={mode:?}|config_sha256={config_hash}|report={report:?}",
            peer_kind.label(),
            order.label()
        );
    }
    let process = peer.shutdown()?;
    assert_rebind(server, "Core SOCKS Go server")?;
    println!(
        "CORE_SOCKS_GO_PAIR|peer={}|order={}|repeat={repeat}|pid={}|exit={:?}|server_config_sha256={}|restart=same-config/same-port/same-peer|status=pass",
        peer_kind.label(),
        order.label(),
        process.pid,
        process.status.code(),
        process.config_redacted_sha256
    );
    Ok(())
}
