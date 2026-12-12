// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Faults after dispatch/registration must remain visible after owner cleanup.
use super::*;
use crate::{NetworkAdmissionError, PlatformNetworkError, TcpDispatchError};

#[tokio::test]
async fn tun_late_physical_node_dns_cannot_dial_after_resolver_view_change() {
    tokio::time::timeout(BOUND, async {
        let raw = raw_server();
        let raw_control = raw.control();
        let raw_address = raw.listener_addrs()[0];
        let dns_socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let dns_port = dns_socket.local_addr().unwrap().port();
        let (entered_tx, entered) = tokio::sync::oneshot::channel();
        let (release, release_rx) = tokio::sync::oneshot::channel();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            let (count, peer) = dns_socket.recv_from(&mut buf).await.unwrap();
            entered_tx.send(()).unwrap();
            let _ = release_rx.await;
            let mut pos = 12usize;
            while pos < count && buf[pos] != 0 {
                pos += 1 + usize::from(buf[pos]);
            }
            if pos + 5 <= count {
                let mut answer = buf[..pos + 5].to_vec();
                answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
                answer[8..12].fill(0);
                answer.extend_from_slice(&[
                    0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1,
                ]);
                let _ = dns_socket.send_to(&answer, peer).await;
            }
        });
        let facts = Facts::new();
        let network = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none()
                .with(PlatformNetworkPurpose::FreedomTcp)
                .with(PlatformNetworkPurpose::VlessRawTcp)
                .with(PlatformNetworkPurpose::RealityTcp)
                .with(PlatformNetworkPurpose::DnsClassicUdp)
                .with(PlatformNetworkPurpose::DnsTcp),
        );
        let mut value = config(json!([{
            "tag":"raw",
            "protocol":"vless",
            "server":{"address":"node.tun-late.invalid","port":raw_address.port()},
            "settings":{"uuid":UUID},
            "transport":{"type":"tcp"},
            "security":{"type":"none"}
        }]), json!([]));
        value["dns"] = json!({
            "ipStrategy": "ipv4Only",
            "resolvers": [{
                "tag": "slow",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": dns_port},
                "retries": 0
            }],
            "final": "slow"
        });
        let prepared = PreparedTunCore::prepare_observed(
            &parse_native_config_json(&value.to_string()).unwrap(),
            NoDns,
            FirstAddress, network.clone(), policy(), None, facts.clone(),
        ).unwrap();
        let authority = prepared.network_authority();
        let (core_io, client_io) = MemoryPacketIo::pair(MTU, 2).unwrap();
        let core = prepared.start(core_io, TunTcpConfig::default()).await.unwrap();
        let (owner, _stream, _) = client(
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 3, 1), 23001), client_io,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9),
        );
        entered.await.unwrap();
        let mut changed = view(2, false, false);
        changed.resolver_view = 2;
        facts.publish(&authority, changed).await;
        release.send(()).unwrap();
        wait_finished(&core, 1).await;
        dns_task.await.unwrap();
        let records = core.drain_records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].outbound_index, Some(0));
        assert!(matches!(records[0].outcome,
            TunFlowOutcome::DispatchFailed(TcpDispatchError::Platform(
                PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleResolverScope)
            ))
        ), "{records:?}");
        assert_eq!(network.report().connects_started(), 0);
        assert_eq!(raw_control.native_vless_server_snapshot().unwrap().accepted, 0);
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        owner.stop().await.unwrap();
        let raw_report = raw.shutdown().unwrap();
        assert!(raw_report.cleanup_failures().is_empty(), "{raw_report:?}");
        eprintln!("TUN_LATE_NODE_REJECTED report={report:?} records={records:?} outbound_connects=0 proxy_accepts=0");
    }).await.unwrap();
}

struct BrokenPackets {
    closes: Arc<AtomicUsize>,
}
impl PacketIo for BrokenPackets {
    fn mtu(&self) -> usize {
        MTU
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        Err(io::ErrorKind::PermissionDenied.into())
    }
    fn try_send(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn close(&mut self) {
        self.closes.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test]
async fn tun_packet_backend_failure_preserves_error_and_closes_once() {
    let network = platform();
    let prepared = prepare(&direct_config(), network.clone());
    let authority = prepared.network_authority();
    let closes = Arc::new(AtomicUsize::new(0));
    let core = prepared
        .start(
            BrokenPackets {
                closes: closes.clone(),
            },
            TunTcpConfig::default(),
        )
        .await
        .unwrap();
    tokio::time::timeout(BOUND, async {
        while !authority.snapshot().stopped {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let report = core.stop().await.unwrap();
    assert_eq!(report.packet_error, Some(io::ErrorKind::PermissionDenied));
    assert!(
        !report.cleanup_clean,
        "backend failure must remain unsuccessful"
    );
    assert_eq!(report.snapshot.tasks_started, 0);
    assert_eq!(report.registry_entries, 0);
    assert_eq!(report.raw_io, 0);
    assert_eq!(closes.load(Ordering::Acquire), 1);
    assert_eq!(network.report().connects_started(), 0);
    eprintln!("TUN_BACKEND_ERROR_PRESERVED {report:?} closes=1");
}

struct FailingInitialFacts {
    notifier: Mutex<Option<NetworkChangeNotifier>>,
    stops: AtomicUsize,
}
impl NetworkSource for FailingInitialFacts {
    fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
        Err(NetworkSourceError::Incomplete)
    }
    fn stop(&self) {
        self.notifier.lock().unwrap().take();
        self.stops.fetch_add(1, Ordering::AcqRel);
    }
}
impl NetworkChangeSource for FailingInitialFacts {
    fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
        *self.notifier.lock().unwrap() = Some(notifier);
        Ok(())
    }
    fn pending_registrations(&self) -> usize {
        usize::from(self.notifier.lock().unwrap().is_some())
    }
}

#[tokio::test]
async fn tun_initial_fact_failure_unwinds_registered_source_and_packet_backend() {
    let source = Arc::new(FailingInitialFacts {
        notifier: Mutex::new(None),
        stops: AtomicUsize::new(0),
    });
    let network = platform();
    let prepared = PreparedTunCore::prepare_observed(
        &parse_native_config_json(&direct_config().to_string()).unwrap(),
        NoDns,
        FirstAddress,
        network.clone(),
        policy(),
        None,
        source.clone(),
    )
    .unwrap();
    let authority = prepared.network_authority();
    let closes = Arc::new(AtomicUsize::new(0));
    let result = prepared
        .start(
            BrokenPackets {
                closes: closes.clone(),
            },
            TunTcpConfig::default(),
        )
        .await;
    assert!(result.is_err());
    assert!(authority.snapshot().stopped);
    assert_eq!(source.stops.load(Ordering::Acquire), 1);
    assert_eq!(source.pending_registrations(), 0);
    assert_eq!(closes.load(Ordering::Acquire), 1);
    assert_eq!(network.report().connects_started(), 0);
    eprintln!("TUN_INITIAL_FACT_ROLLBACK stops=1 registrations=0 closes=1 outbound_connects=0");
}
