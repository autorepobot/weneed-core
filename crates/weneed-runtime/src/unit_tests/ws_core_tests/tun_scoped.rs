// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Normal TUN packet ingress against the existing real WSS/target fixtures.
use super::*;
use crate::tun_core::{PreparedTunCore, TunCore, TunCoreReport, TunFlowOutcome};
use weneed_reality_server_flight::CancellationToken;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_tun_tcp::test_support::spawn_client;
use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig};

const PROXY_DOMAIN: &str = "proxy.tun-wss.example.test";

#[tokio::test(flavor = "current_thread")]
async fn tun_wss_proxy_domain_ttl_expiry_refreshes_before_new_packet_flow() {
    let certificates = Certificates::new("tun-wss-scoped-ttl");
    let server = literal_target_server(&certificates);
    let (dns_peer, _release) = DnsPeer::start(1, false).await;
    let value = tun_value(
        server.listener_addrs()[0],
        &certificates,
        dns_peer.configuration(),
    );
    let network = platform();
    let (core, mut peers) = start_packet_core(&value, network.clone(), 2).await;
    let upload = payload(70_003, 17);
    let download = payload(79_111, 29);
    let target = TargetPeer::spawn(2, upload.clone(), download.clone());
    let (first_owner, first) =
        run_packet_flow(peers.pop().unwrap(), target.address, &upload, &download).await;
    let first_joined = wait_flows(&core, 1).await;
    // The answer was consumed before this proven application completion; a
    // full declared TTL after it cannot leave that one-second answer unexpired.
    let first_complete = Instant::now();
    tokio::time::sleep_until((first_complete + Duration::from_millis(1100)).into()).await;
    let (second_owner, second) =
        run_packet_flow(peers.pop().unwrap(), target.address, &upload, &download).await;
    let second_joined = wait_flows(&core, 2).await;
    let report = core.stop().await.unwrap();
    first_owner.stop().await.unwrap();
    second_owner.stop().await.unwrap();
    let (server_report, server_drained) = stop_server(
        server,
        usize::from(first.is_ok()) + usize::from(second.is_ok()),
    )
    .await;
    let wire = dns_peer.finish().await;
    if first.is_ok() && second.is_ok() {
        target.join();
    } else {
        drop(target);
    }
    assert!(
        first.is_ok() && second.is_ok(),
        "{first:?} {second:?} {report:#?}"
    );
    assert!(first_joined && second_joined && server_drained);
    assert_server_sessions(&server_report, 2);
    assert_tun_terminal(&report);
    assert_eq!(report.records.len(), 2);
    for record in &report.records {
        assert_relay(record, upload.len(), download.len());
    }
    assert_dns_wire(&wire, 2);
    for record in &wire {
        assert_eq!(
            &record.answer[record.answer.len() - 10..record.answer.len() - 6],
            &1_u32.to_be_bytes()
        );
    }
    let dns = report.configured_dns.unwrap();
    assert_eq!(
        (
            dns.lookups_succeeded(),
            dns.lookups_failed(),
            dns.udp_queries()
        ),
        (2, 0, 2),
        "{dns:#?}"
    );
    assert_eq!(network.report().connects_completed(), 2);
    eprintln!(
        "TUN_SCOPED_WSS_TTL proxy={PROXY_DOMAIN} dns_wire={wire:#?} elapsed_after_first_completion={:?} new_connections=2",
        first_complete.elapsed()
    );
}

fn scoped_authority(available: bool) -> NetworkAuthority {
    NetworkAuthority::from_snapshot(NetworkSourceSnapshot {
        source_epoch: 31,
        accepted_sequence: 1,
        default_ipv4: available.then_some(PathId(7)),
        paths: vec![NetworkPath::new(PathId(7), None).with_available(available)],
        resolver_view: 1,
    })
    .unwrap()
}

async fn finish_application(
    mut task: tokio::task::JoinHandle<Result<(), String>>,
) -> Result<(), String> {
    if let Ok(result) = tokio::time::timeout(BOUND, &mut task).await {
        result.map_err(|error| error.to_string())?
    } else {
        task.abort();
        let _ = task.await;
        Err("application did not terminate".into())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn tun_wss_late_node_dns_scope_is_rejected_and_new_packet_flow_resolves_again() {
    let certificates = Certificates::new("tun-wss-scoped-late");
    let server = literal_target_server(&certificates);
    let (dns_peer, release) = DnsPeer::start(60, true).await;
    let value = tun_value(
        server.listener_addrs()[0],
        &certificates,
        dns_peer.configuration(),
    );
    let authority = scoped_authority(true);
    let network = platform().with_network_authority(authority.clone());
    let (core, mut peers) = start_packet_core(&value, network.clone(), 2).await;
    let upload = payload(70_003, 17);
    let download = payload(79_111, 29);
    let target = TargetPeer::spawn(1, upload.clone(), download.clone());
    let peer = peers.pop().unwrap();
    let SocketAddr::V4(destination) = target.address else {
        panic!("IPv4 fixture")
    };
    let (old_owner, mut stream, _) =
        spawn_client(peer.1, TunTcpConfig::default(), peer.0, destination).unwrap();
    let old_upload = upload.clone();
    let old_download = download.clone();
    let old_app =
        tokio::spawn(async move { packet_exchange(&mut stream, &old_upload, &old_download).await });
    let observed = dns_peer.received(1).await;
    authority
        .apply_snapshot(NetworkSourceSnapshot {
            source_epoch: 31,
            accepted_sequence: 2,
            default_ipv4: Some(PathId(7)),
            paths: vec![NetworkPath::new(PathId(7), None)],
            resolver_view: 2,
        })
        .unwrap();
    let _ = release.send(());
    let old_result = finish_application(old_app).await;
    let old_joined = wait_flows(&core, 1).await;
    let connects_before_fresh = network.report().connects_completed();
    let (fresh_owner, fresh) =
        run_packet_flow(peers.pop().unwrap(), target.address, &upload, &download).await;
    let fresh_joined = wait_flows(&core, 2).await;
    let report = core.stop().await.unwrap();
    old_owner.stop().await.unwrap();
    fresh_owner.stop().await.unwrap();
    let (server_report, server_drained) = stop_server(server, usize::from(fresh.is_ok())).await;
    let wire = dns_peer.finish().await;
    if fresh.is_ok() {
        target.join();
    } else {
        drop(target);
    }
    assert!(observed && old_joined && fresh_joined && server_drained);
    assert!(
        old_result.is_err() && fresh.is_ok(),
        "{old_result:?} {fresh:?} {report:#?}"
    );
    assert_eq!(
        connects_before_fresh, 0,
        "stale node answer opened a WSS socket"
    );
    assert_server_sessions(&server_report, 1);
    assert_tun_terminal(&report);
    assert_eq!(report.records.len(), 2);
    assert!(report.records.iter().any(|record| matches!(
        record.outcome,
        TunFlowOutcome::DispatchFailed(TcpDispatchError::Platform(
            PlatformNetworkError::NetworkAdmission(
                NetworkAdmissionError::StaleResolverScope | NetworkAdmissionError::StaleCandidate
            )
        ))
    )));
    for record in report
        .records
        .iter()
        .filter(|record| matches!(record.outcome, TunFlowOutcome::Relayed(_)))
    {
        assert_relay(record, upload.len(), download.len());
    }
    assert_dns_wire(&wire, 2);
    assert_eq!(network.report().connects_completed(), 1);
    assert_eq!(report.configured_dns.unwrap().udp_queries(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn tun_wss_known_missing_path_fails_typed_before_node_dns_or_socket_work() {
    let certificates = Certificates::new("tun-wss-scoped-no-path");
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let value = tun_value(
        reserve.local_addr().unwrap(),
        &certificates,
        json!({
            "ipStrategy": "ipv4Only",
            "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {(PROXY_DOMAIN): "127.0.0.1"}}}],
            "final": "hosts"
        }),
    );
    let network = platform().with_network_authority(scoped_authority(false));
    let (core, mut peers) = start_packet_core(&value, network.clone(), 1).await;
    let (owner, result) = run_packet_flow(
        peers.pop().unwrap(),
        reserve.local_addr().unwrap(),
        &[1, 2, 3],
        &[4],
    )
    .await;
    let joined = wait_flows(&core, 1).await;
    let report = core.stop().await.unwrap();
    owner.stop().await.unwrap();
    assert!(joined && result.is_err(), "{result:?} {report:#?}");
    assert_tun_terminal(&report);
    assert_eq!(report.records.len(), 1);
    assert!(matches!(
        report.records[0].outcome,
        TunFlowOutcome::DispatchFailed(TcpDispatchError::Platform(
            PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::NoDefaultPath)
        ))
    ));
    let dns = report.configured_dns.unwrap();
    assert_eq!((dns.lookups_succeeded(), dns.lookups_failed()), (0, 0));
    assert_eq!(network.report().sockets_created(), 0);
    assert_eq!(network.report().connects_started(), 0);
}

#[derive(Clone, Debug)]
struct DnsWire {
    query: Vec<u8>,
    answer: Vec<u8>,
}

struct DnsPeer {
    address: SocketAddr,
    wire: Arc<Mutex<Vec<DnsWire>>>,
    stop: CancellationToken,
    task: Option<tokio::task::JoinHandle<()>>,
}

fn dns_answer(query: &[u8], ttl: u32) -> Vec<u8> {
    let mut cursor = 12;
    let mut labels = Vec::new();
    while query[cursor] != 0 {
        let count = usize::from(query[cursor]);
        cursor += 1;
        labels.push(std::str::from_utf8(&query[cursor..cursor + count]).unwrap());
        cursor += count;
    }
    assert_eq!(labels.join("."), PROXY_DOMAIN);
    assert_eq!(&query[cursor + 1..cursor + 5], &[0, 1, 0, 1]);
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&[0, 4, 127, 0, 0, 1]);
    response
}

impl DnsPeer {
    async fn start(ttl: u32, hold_first: bool) -> (Self, tokio::sync::oneshot::Sender<()>) {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = socket.local_addr().unwrap();
        let wire = Arc::new(Mutex::new(Vec::new()));
        let records = Arc::clone(&wire);
        let stop = CancellationToken::new();
        let cancelled = stop.clone();
        let (release, gate) = tokio::sync::oneshot::channel();
        let mut gate = hold_first.then_some(gate);
        let task = tokio::spawn(async move {
            let mut bytes = [0_u8; 512];
            loop {
                let received = tokio::select! {
                    biased;
                    () = cancelled.cancelled() => break,
                    result = socket.recv_from(&mut bytes) => result.unwrap(),
                };
                let (count, peer) = received;
                let query = bytes[..count].to_vec();
                let answer = dns_answer(&query, ttl);
                let index = {
                    let mut records = records.lock().unwrap();
                    let index = records.len();
                    records.push(DnsWire {
                        query,
                        answer: Vec::new(),
                    });
                    index
                };
                if let Some(gate) = gate.take() {
                    tokio::select! {
                        biased;
                        () = cancelled.cancelled() => break,
                        _ = gate => {}
                    }
                }
                assert_eq!(socket.send_to(&answer, peer).await.unwrap(), answer.len());
                records.lock().unwrap()[index].answer = answer;
            }
        });
        (
            Self {
                address,
                wire,
                stop,
                task: Some(task),
            },
            release,
        )
    }

    fn configuration(&self) -> Value {
        json!({
            "ipStrategy": "ipv4Only",
            "timeoutSecs": 5,
            "resolvers": [{
                "tag": "up",
                "type": "udp",
                "server": {
                    "address": self.address.ip().to_string(),
                    "port": self.address.port()
                }
            }],
            "final": "up"
        })
    }

    async fn received(&self, count: usize) -> bool {
        tokio::time::timeout(BOUND, async {
            while self.wire.lock().unwrap().len() < count {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .is_ok()
    }

    async fn finish(mut self) -> Vec<DnsWire> {
        self.stop.cancel();
        self.task.take().unwrap().await.unwrap();
        self.wire.lock().unwrap().clone()
    }
}

impl Drop for DnsPeer {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn wait_flows(core: &TunCore, count: usize) -> bool {
    tokio::time::timeout(BOUND, async {
        while core.snapshot().tasks_joined < count {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .is_ok()
}

async fn start_packet_core(
    value: &Value,
    network: PlatformNetwork,
    count: u8,
) -> (TunCore, Vec<(std::net::SocketAddrV4, MemoryPacketIo)>) {
    let (device, peers) = crate::tun_core_tests::PacketHub::new(count);
    let prepared = PreparedTunCore::prepare(
        &parse_native_config_json(&value.to_string()).unwrap(),
        NoLocalDns,
        FirstAddress,
        network,
        policy(),
        None,
    )
    .unwrap();
    (
        prepared
            .start(device, TunTcpConfig::default())
            .await
            .unwrap(),
        peers,
    )
}

async fn run_packet_flow(
    peer: (std::net::SocketAddrV4, MemoryPacketIo),
    target: SocketAddr,
    upload: &[u8],
    download: &[u8],
) -> (weneed_tun_tcp::TunTcpHandle, Result<(), String>) {
    let SocketAddr::V4(target) = target else {
        panic!("IPv4 target")
    };
    let (owner, mut stream, _) =
        spawn_client(peer.1, TunTcpConfig::default(), peer.0, target).unwrap();
    let result = packet_exchange(&mut stream, upload, download).await;
    (owner, result)
}

fn assert_dns_wire(wire: &[DnsWire], expected: usize) {
    assert_eq!(wire.len(), expected, "{wire:#?}");
    for record in wire {
        assert!(!record.query.is_empty() && !record.answer.is_empty());
        assert_eq!(&record.query[..2], &record.answer[..2]);
        assert_eq!(record.answer[3] & 15, 0);
    }
}

fn literal_target_server(certificates: &Certificates) -> CoreInstance {
    let reserve = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reserve.local_addr().unwrap();
    let mut value = server_value(CASES[1], address, certificates, false);
    value["route"]["rules"] = json!([
        {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}},
        {"action": {"type": "reject"}}
    ]);
    drop(reserve);
    start_server_value(&value)
}

async fn stop_server(server: CoreInstance, expected: usize) -> (Arc<CoreRunReport>, bool) {
    let control = server.control();
    let drained = tokio::time::timeout(BOUND, async {
        loop {
            let snapshot = control.native_vless_server_snapshot().unwrap();
            if snapshot.sessions_completed >= expected && snapshot.session_tasks == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .is_ok();
    (server.shutdown().unwrap(), drained)
}

fn tun_value(address: SocketAddr, certificates: &Certificates, dns: Value) -> Value {
    let resolver_tag = dns["final"].as_str().unwrap_or("hosts").to_owned();
    let mut value = client_value(
        CASES[1],
        "127.0.0.1:10899".parse().unwrap(),
        address,
        certificates,
        false,
    );
    value["inbound"] = json!([{
        "tag": "tun-in",
        "protocol": "tun",
        "settings": {
            "address": ["198.18.0.1/16"],
            "mtu": 1500,
            "stack": "weneed",
            "route": {"autoRoute": false},
            "dns": {"mode": "disabled"},
            "icmp": {"forwarding": false}
        }
    }]);
    value["outbound"][0]["server"]["address"] = json!(PROXY_DOMAIN);
    value["outbound"][0]["dial"] = json!({"domainResolver": resolver_tag, "ipStrategy": "ipv4Only"});
    value["route"]["rules"] = json!([
        {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "ws"}},
        {"action": {"type": "reject"}}
    ]);
    value["dns"] = dns;
    value
}

async fn packet_exchange(
    stream: &mut tokio::io::DuplexStream,
    upload: &[u8],
    download: &[u8],
) -> Result<(), String> {
    tokio::time::timeout(BOUND, async {
        stream
            .write_all(upload)
            .await
            .map_err(|error| error.to_string())?;
        let mut actual = vec![0; download.len()];
        stream
            .read_exact(&mut actual)
            .await
            .map_err(|error| error.to_string())?;
        if actual != download {
            return Err("TUN WSS exact download mismatch".into());
        }
        stream.shutdown().await.map_err(|error| error.to_string())?;
        let mut tail = Vec::new();
        stream
            .read_to_end(&mut tail)
            .await
            .map_err(|error| error.to_string())?;
        if !tail.is_empty() {
            return Err("TUN WSS bytes after complete download".into());
        }
        Ok(())
    })
    .await
    .map_err(|_| "TUN WSS business deadline".to_owned())?
}

fn assert_tun_wss_report(report: &TunCoreReport, upload: usize, download: usize) {
    assert_tun_terminal(report);
    assert_eq!(report.records.len(), 1);
    assert_relay(&report.records[0], upload, download);
}

fn assert_tun_terminal(report: &TunCoreReport) {
    assert!(
        report.cleanup_clean && report.configured_dns_joined,
        "{report:#?}"
    );
    assert_eq!(report.snapshot.tasks_started, report.snapshot.tasks_joined);
    assert_eq!(report.network_active_leases, 0);
    assert_eq!(report.registry_entries, 0);
    assert_eq!(report.raw_io, 0);
}

fn assert_server_sessions(report: &CoreRunReport, expected: usize) {
    assert!(report.cleanup_failures().is_empty(), "{report:#?}");
    let Some(VlessServerCoreReport::WebSocket(server)) = report.native_vless_server() else {
        panic!("actual WSS server missing: {report:#?}")
    };
    assert_eq!(server.sessions_completed(), expected);
    assert_eq!(server.relay_failures(), 0);
}

fn assert_relay(record: &crate::tun_core::TunFlowRecord, upload: usize, download: usize) {
    assert_eq!(record.outbound_index, Some(0));
    let TunFlowOutcome::Relayed(relay) = &record.outcome else {
        panic!("WSS domain did not reach relay: {record:#?}")
    };
    assert_eq!(
        relay.result,
        Ok(AsyncRawSocksSessionTermination::DirectionsClosed)
    );
    assert_eq!(
        relay.counters.uplink.committed_bytes,
        u64::try_from(upload).unwrap()
    );
    assert_eq!(
        relay.counters.downlink.committed_bytes,
        u64::try_from(download).unwrap()
    );
    assert_eq!(relay.io.negotiated_tls_version, Some(0x0304));
    assert_eq!(
        relay.io.negotiated_alpn_escaped.as_deref(),
        Some("http/1.1")
    );
    assert!(relay.close_error.is_none(), "{record:#?}");
}

#[tokio::test(flavor = "current_thread")]
async fn tun_wss_configured_proxy_domain_cold_start_real_bytes_and_join() {
    let certificates = Certificates::new("tun-wss-scoped-cold");
    let server = literal_target_server(&certificates);
    let value = tun_value(
        server.listener_addrs()[0],
        &certificates,
        json!({
            "ipStrategy": "ipv4Only",
            "resolvers": [{"tag": "hosts", "type": "hosts", "settings": {"entries": {(PROXY_DOMAIN): "127.0.0.1"}}}],
            "final": "hosts"
        }),
    );
    let network = platform();
    let prepared = PreparedTunCore::prepare(
        &parse_native_config_json(&value.to_string()).unwrap(),
        NoLocalDns,
        FirstAddress,
        network.clone(),
        policy(),
        None,
    )
    .unwrap();
    let (device, link) = MemoryPacketIo::pair(1500, 64).unwrap();
    let core = prepared
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    assert_eq!(
        core.configured_dns_owner_snapshot()
            .unwrap()
            .report
            .lookups_succeeded(),
        0
    );
    let upload = payload(70_003, 17);
    let download = payload(79_111, 29);
    let target = TargetPeer::spawn(1, upload.clone(), download.clone());
    let SocketAddr::V4(destination) = target.address else {
        panic!("IPv4 fixture")
    };
    let (owner, mut stream, _) = spawn_client(
        link,
        TunTcpConfig::default(),
        "198.18.7.1:27001".parse::<std::net::SocketAddr>().unwrap(),
        destination,
    )
    .unwrap();
    let result = packet_exchange(&mut stream, &upload, &download).await;
    let joined = result.is_ok() && wait_flows(&core, 1).await;
    let report = core.stop().await.unwrap();
    owner.stop().await.unwrap();
    let (server_report, server_drained) = stop_server(server, usize::from(result.is_ok())).await;
    if result.is_ok() {
        target.join();
    } else {
        drop(target);
    }
    assert!(
        server_report.cleanup_failures().is_empty(),
        "{server_report:#?}"
    );
    assert!(
        result.is_ok(),
        "normal TUN configured WSS domain failed: {result:?}; {report:#?}"
    );
    assert!(joined && server_drained);
    assert_server_sessions(&server_report, 1);
    assert_tun_wss_report(&report, upload.len(), download.len());
    let dns = report.configured_dns.unwrap();
    assert_eq!(dns.lookups_succeeded(), 1, "{dns:#?}");
    assert_eq!(dns.lookups_failed(), 0);
    assert_eq!((dns.udp_queries(), dns.configured_tcp_queries()), (0, 0));
    assert_eq!(network.report().connects_completed(), 1);
    eprintln!(
        "TUN_SCOPED_WSS proxy={PROXY_DOMAIN} tls_identity={TLS_NAME} upload_sha256={} download_sha256={} configured_lookup=1 connections=1 joined=true",
        sha256(&upload),
        sha256(&download)
    );
}
