// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Normal configuration/prepare/start and packet ingress against real loopback
//! UDP sockets. No adapters, host routes or DNS are created by these fixtures.
#[path = "tun_dns_integration_tests.rs"]
mod dns;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use weneed_reality_server_flight::CancellationToken;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

use crate::tun_core::{PreparedTunCore, TunCore};
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const MTU: usize = 1500;
const BOUND: Duration = Duration::from_secs(10);

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal UDP tests must not resolve names");
    }
}
fn ipv4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => panic!("IPv4 fixture"),
    }
}
fn network() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::FreedomUdp)
            .with(PlatformNetworkPurpose::VlessRawTcp),
    )
}
fn configuration(outbounds: Value, rules: Value) -> Value {
    let final_tag = outbounds
        .as_array()
        .and_then(|list| list.first())
        .and_then(|entry| entry.get("tag"))
        .and_then(Value::as_str)
        .unwrap_or("direct")
        .to_owned();
    let mut value = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["198.18.0.1/16"],
                "mtu": 1500,
                "stack": "weneed",
                "udpNat": {"mapping": "addressAndPortDependent", "filtering": "addressAndPortDependent"},
                "route": {"autoRoute": false},
                "dns": {"mode": "disabled"},
                "icmp": {"forwarding": false}
            }
        }],
        "route": {"rules": rules, "final": final_tag}
    });
    value["outbound"] = outbounds;
    value
}
fn direct_config() -> Value {
    configuration(json!([{"tag":"direct","protocol":"direct"}]), json!([]))
}
fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(10), poll).unwrap();
    let listener = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(3), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5)).unwrap()
}
fn prepare(config: &Value, platform: PlatformNetwork) -> PreparedTunCore {
    PreparedTunCore::prepare(
        &parse_native_config_json(&config.to_string()).unwrap(),
        NoDns,
        FirstAddress,
        platform,
        policy(),
        None,
    )
    .unwrap()
}
fn source(index: u8) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(198, 18, 7, index), 20000 + u16::from(index))
}
fn datagram(
    source: SocketAddrV4,
    destination: SocketAddrV4,
    length: usize,
    salt: u8,
) -> UdpDatagram {
    UdpDatagram {
        source: source.into(),
        destination: destination.into(),
        payload: (0..length)
            .map(|i| u8::try_from(i % 251).unwrap().wrapping_add(salt))
            .collect(),
    }
}
async fn inject(link: &mut MemoryPacketIo, datagram: &UdpDatagram) {
    let packet = encode_udp_packet(datagram, MTU).unwrap();
    tokio::time::timeout(BOUND, async {
        loop {
            match link.try_send(&packet) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(error) => panic!("packet injection: {error}"),
            }
        }
    })
    .await
    .unwrap();
}
async fn receive(link: &mut MemoryPacketIo) -> UdpDatagram {
    tokio::time::timeout(BOUND, async {
        loop {
            if let Some(packet) = link.try_recv().unwrap() {
                return decode_udp_packet(&packet, MTU).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap()
}
async fn wait(core: &TunCore, predicate: impl Fn(crate::tun_udp::TunUdpSnapshot) -> bool) {
    tokio::time::timeout(BOUND, async {
        while !predicate(core.udp_snapshot()) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}
struct Echo {
    target: SocketAddrV4,
    stop: CancellationToken,
    task: JoinHandle<Vec<(SocketAddr, Vec<u8>)>>,
}
impl Echo {
    async fn start() -> Self {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let target = ipv4(socket.local_addr().unwrap());
        let stop = CancellationToken::new();
        let cancel = stop.clone();
        let task = tokio::spawn(async move {
            let mut records = Vec::new();
            let mut buffer = vec![0; 65_535];
            loop {
                tokio::select! { biased;
                    () = cancel.cancelled() => break,
                    packet = socket.recv_from(&mut buffer) => {
                        let (length, peer) = packet.unwrap();
                        let payload = buffer[..length].to_vec();
                        records.push((peer, payload.clone()));
                        assert_eq!(socket.send_to(&payload, peer).await.unwrap(), length);
                    }
                }
            }
            records
        });
        Self { target, stop, task }
    }
    async fn finish(self) -> Vec<(SocketAddr, Vec<u8>)> {
        self.stop.cancel();
        self.task.await.unwrap()
    }
}

#[tokio::test]
async fn normal_entry_udp_direct_preserves_zero_mtu_boundaries_and_four_tuples() {
    let echo_a = Echo::start().await;
    let echo_b = Echo::start().await;
    let platform = network();
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&direct_config(), platform.clone())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    let requests = vec![
        datagram(source(1), echo_a.target, 0, 0),
        datagram(source(1), echo_a.target, 1, 1),
        datagram(source(1), echo_a.target, 1472, 2),
        datagram(source(2), echo_a.target, 3, 3),
        datagram(source(1), echo_b.target, 31, 4),
        datagram(source(2), echo_b.target, 5, 5),
    ];
    for request in &requests {
        inject(&mut app, request).await;
    }
    let mut expected = requests.clone();
    for _ in 0..requests.len() {
        let reply = receive(&mut app).await;
        let index = expected
            .iter()
            .position(|request| {
                request.source == reply.destination
                    && request.destination == reply.source
                    && request.payload == reply.payload
            })
            .expect("exact UDP tuple and payload without duplication");
        expected.remove(index);
    }
    assert!(expected.is_empty(), "unmatched expected UDP datagrams: {expected:?}");
    wait(&core, |snapshot| snapshot.received_datagrams == 6).await;
    assert_eq!(platform.report().sockets_created(), 4);
    assert_eq!(platform.report().sockets_protected(), 4);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.udp.snapshot.sent_datagrams, 6);
    assert_eq!(report.udp.snapshot.received_datagrams, 6);
    assert_eq!(report.udp.records.len(), 4);
    assert!(
        report
            .udp
            .records
            .iter()
            .all(|record| record.outbound_index == Some(0))
    );
    assert_eq!(report.udp.snapshot.queued_bytes, 0);
    assert_eq!(report.udp.snapshot.queued_datagrams, 0);
    let packet = report.stack.unwrap().snapshot;
    assert_eq!(packet.udp_queued_ingress, 0);
    assert_eq!(packet.udp_queued_output, 0);
    assert_eq!(packet.udp_received, 6);
    assert_eq!(packet.udp_sent, 6);
    let physical_a = echo_a.finish().await;
    let physical_b = echo_b.finish().await;
    assert_eq!(physical_a.len() + physical_b.len(), 6);
    assert_eq!(
        physical_a
            .iter()
            .map(|(peer, _)| *peer)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        2
    );
    eprintln!(
        "UDP_NORMAL_ENTRY direct datagrams=6 sessions=4 physical_sockets=4 packet_rx=6 packet_tx=6 clean=true"
    );
}

#[tokio::test]
async fn normal_entry_ip_port_udp_blackhole_never_creates_or_sends_socket() {
    let target: SocketAddrV4 = "203.0.113.7:49237".parse().unwrap();
    let value = configuration(
        json!([{"tag":"direct","protocol":"direct"}]),
        json!([{"when":{"all":[{"dstIp":["203.0.113.7/32"]},{"dstPort":[49237]},{"network":["udp"]}]},"action":{"type":"reject","method":"drop"}}]),
    );
    let platform = network();
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, platform.clone())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    for length in [0, 1, 31, 1472] {
        inject(&mut app, &datagram(source(3), target, length, 1)).await;
    }
    wait(&core, |snapshot| snapshot.blocked_datagrams == 4).await;
    assert!(app.try_recv().unwrap().is_none());
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(platform.report().connects_started(), 0);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.udp.snapshot.sent_datagrams, 0);
    assert_eq!(report.udp.snapshot.received_datagrams, 0);
    assert_eq!(report.udp.snapshot.blocked_datagrams, 4);
    assert!(report.udp.records.is_empty());
    eprintln!(
        "UDP_NORMAL_ENTRY blackhole datagrams=4 physical_sockets=0 sends=0 outbound=1 clean=true"
    );
}

struct Hub {
    peers: Vec<(Ipv4Addr, MemoryPacketIo)>,
    next: usize,
}
impl Hub {
    fn pair() -> (Self, MemoryPacketIo, MemoryPacketIo) {
        let (tcp_device, tcp_app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let (udp_device, udp_app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        (
            Self {
                peers: vec![(*source(4).ip(), tcp_device), (*source(5).ip(), udp_device)],
                next: 0,
            },
            tcp_app,
            udp_app,
        )
    }
}
impl PacketIo for Hub {
    fn mtu(&self) -> usize {
        MTU
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        for _ in 0..self.peers.len() {
            let index = self.next;
            self.next = (self.next + 1) % self.peers.len();
            if let Some(packet) = self.peers[index].1.try_recv()? {
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        self.peers
            .iter_mut()
            .find(|(address, _)| *address == destination)
            .ok_or(io::ErrorKind::AddrNotAvailable)?
            .1
            .try_send(packet)
    }
    fn close(&mut self) {
        for (_, peer) in &mut self.peers {
            peer.close();
        }
    }
}

#[tokio::test]
async fn normal_entry_one_core_one_packet_owner_parallel_tcp_halfclose_and_udp() {
    let echo = Echo::start().await;
    let tcp_target = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let tcp_address = ipv4(tcp_target.local_addr().unwrap());
    let target = tokio::spawn(async move {
        let (mut socket, _) = tcp_target.accept().await.unwrap();
        let mut upload = Vec::new();
        socket.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, vec![0x37; 65_537]);
        socket.write_all(b"reverse-after-fin").await.unwrap();
        socket.shutdown().await.unwrap();
    });
    let (hub, tcp_link, mut udp_link) = Hub::pair();
    let core = prepare(&direct_config(), network())
        .start(hub, TunTcpConfig::default())
        .await
        .unwrap();
    let (tcp_owner, mut stream, _) =
        spawn_client(tcp_link, TunTcpConfig::default(), source(4), tcp_address).unwrap();
    let tcp = async {
        stream.write_all(&vec![0x37; 65_537]).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut downloaded = Vec::new();
        stream.read_to_end(&mut downloaded).await.unwrap();
        assert_eq!(downloaded, b"reverse-after-fin");
    };
    let udp = async {
        for index in 0..8 {
            let request = datagram(
                source(5),
                echo.target,
                index * 17,
                u8::try_from(index).unwrap(),
            );
            inject(&mut udp_link, &request).await;
            let reply = receive(&mut udp_link).await;
            assert_eq!(reply.payload, request.payload);
            assert_eq!(
                (reply.source, reply.destination),
                (request.destination, request.source)
            );
        }
    };
    tokio::time::timeout(BOUND, async {
        tokio::join!(tcp, udp);
    })
    .await
    .unwrap();
    target.await.unwrap();
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.udp.snapshot.received_datagrams, 8);
    assert_eq!(report.snapshot.tasks_started, 1);
    assert_eq!(report.snapshot.failed, 0);
    tcp_owner.stop().await.unwrap();
    assert_eq!(echo.finish().await.len(), 8);
    eprintln!(
        "UDP_NORMAL_ENTRY parallel tcp_upload=65537 tcp_fin_reverse=17 udp=8 packet_owners=1 clean=true"
    );
}

#[tokio::test]
async fn normal_entry_session_capacity_idle_reclamation_and_fresh_generation() {
    let echo = Echo::start().await;
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let limits = crate::tun_udp::TunUdpConfig {
        max_sessions: 1,
        session_queue_capacity: 1,
        idle_timeout: Duration::from_millis(75),
        ..crate::tun_udp::TunUdpConfig::default()
    };
    let core = prepare(&direct_config(), network())
        .start_with_udp(device, TunTcpConfig::default(), limits)
        .await
        .unwrap();
    inject(&mut app, &datagram(source(6), echo.target, 11, 1)).await;
    assert_eq!(receive(&mut app).await.payload.len(), 11);
    inject(&mut app, &datagram(source(7), echo.target, 13, 2)).await;
    wait(&core, |snapshot| snapshot.capacity_drops == 1).await;
    assert_eq!(core.udp_snapshot().peak_sessions, 1);
    wait(&core, |snapshot| snapshot.idle_expirations == 1).await;
    inject(&mut app, &datagram(source(7), echo.target, 17, 3)).await;
    assert_eq!(receive(&mut app).await.payload.len(), 17);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.udp.records.len(), 2);
    assert_ne!(report.udp.records[0].id, report.udp.records[1].id);
    assert_eq!(report.udp.snapshot.capacity_drops, 1);
    assert_eq!(report.udp.snapshot.tasks_started, 2);
    assert_eq!(report.udp.snapshot.tasks_joined, 2);
    assert_eq!(echo.finish().await.len(), 2);
}

#[tokio::test]
async fn normal_entry_stopping_one_instance_preserves_another_pending_udp_owner() {
    let echo = Echo::start().await;
    let (device_a, mut app_a) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let (device_b, mut app_b) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let network_a = network();
    let network_b = network();
    let core_a = prepare(&direct_config(), network_a.clone())
        .start(device_a, TunTcpConfig::default())
        .await
        .unwrap();
    let core_b = prepare(&direct_config(), network_b.clone())
        .start(device_b, TunTcpConfig::default())
        .await
        .unwrap();
    let request = datagram(source(8), echo.target, 47, 7);
    inject(&mut app_a, &request).await;
    inject(&mut app_b, &request).await;
    assert_eq!(receive(&mut app_a).await.payload, request.payload);
    assert_eq!(receive(&mut app_b).await.payload, request.payload);
    let report_a = core_a.stop().await.unwrap();
    assert!(report_a.cleanup_clean, "{report_a:#?}");
    inject(&mut app_b, &datagram(source(8), echo.target, 59, 9)).await;
    assert_eq!(receive(&mut app_b).await.payload.len(), 59);
    let report_b = core_b.stop().await.unwrap();
    assert!(report_b.cleanup_clean, "{report_b:#?}");
    assert_eq!(network_a.report().sockets_created(), 1);
    assert_eq!(network_b.report().sockets_created(), 1);
    assert_eq!(report_a.udp.snapshot.received_datagrams, 1);
    assert_eq!(report_b.udp.snapshot.received_datagrams, 2);
    assert_eq!(echo.finish().await.len(), 3);
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "One fixture binds three real outbound choices to the final-frame-before-EOF regression"
)]
async fn normal_entry_mixed_direct_raw_and_block_preserves_final_complete_frame_before_eof() {
    use std::io::Write as _;
    use weneed_vless_session::{Account, AccountRegistry, InboundSession};
    use weneed_vless_wire::{Command, HeaderAddons};
    let echo = Echo::start().await;
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = listener.local_addr().unwrap();
    let raw_target: SocketAddrV4 = "203.0.113.15:4455".parse().unwrap();
    let block_target: SocketAddrV4 = "203.0.113.16:4456".parse().unwrap();
    let raw_requests = vec![
        datagram(source(9), raw_target, 0, 0),
        datagram(source(9), raw_target, 1472, 9),
    ];
    let peer_expected = raw_requests.clone();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(BOUND)).unwrap();
        socket.set_write_timeout(Some(BOUND)).unwrap();
        let registry = AccountRegistry::new();
        let mut id = [0; 16];
        id[15] = 1;
        registry
            .add(Account::new(id, String::new(), 0, String::new()))
            .unwrap();
        let request = InboundSession::new()
            .read_request(&mut socket, &registry)
            .unwrap();
        assert_eq!(request.request().command(), Command::Udp);
        let destination = request.request().destination().unwrap();
        assert_eq!(
            destination.address,
            weneed_vless_wire::Address::Ipv4(*raw_target.ip())
        );
        assert_eq!(destination.port, raw_target.port());
        request
            .send_response(&mut socket, HeaderAddons::default())
            .unwrap();
        for expected in peer_expected {
            let payload = weneed_vless_wire::decode_datagram(&mut socket).unwrap();
            assert_eq!(payload, expected.payload);
            let mut framed = Vec::new();
            weneed_vless_wire::encode_datagram(&mut framed, &payload).unwrap();
            for chunk in framed.chunks(17) {
                socket.write_all(chunk).unwrap();
            }
        }
        // Close immediately after the last complete frame. Session retirement
        // must not overtake a frame already received into its reply channel.
        let _ = socket.shutdown(std::net::Shutdown::Both);
    });
    let value = configuration(
        json!([
            {"tag":"direct","protocol":"direct"},
            {
                "tag":"proxy",
                "protocol":"vless",
                "server":{"address":"127.0.0.1","port":proxy.port()},
                "settings":{"uuid":"00000000-0000-0000-0000-000000000001","udpEncoding":"native"},
                "transport":{"type":"tcp"},
                "security":{"type":"none"}
            }
        ]),
        json!([
            {"when":{"all":[{"dstIp":["203.0.113.15/32"]},{"dstPort":[4455]},{"network":["udp"]}]},"action":{"type":"route","outbound":"proxy"}},
            {"when":{"all":[{"dstIp":["203.0.113.16/32"]},{"dstPort":[4456]},{"network":["udp"]}]},"action":{"type":"reject","method":"drop"}}
        ]),
    );
    let platform = network();
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, platform.clone())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    let direct = datagram(source(9), echo.target, 31, 2);
    inject(&mut app, &direct).await;
    inject(&mut app, &datagram(source(9), block_target, 17, 3)).await;
    for request in &raw_requests {
        inject(&mut app, request).await;
    }
    let mut expected = raw_requests;
    expected.push(direct);
    for _ in 0..3 {
        let reply = receive(&mut app).await;
        let index = expected
            .iter()
            .position(|request| {
                request.source == reply.destination
                    && request.destination == reply.source
                    && request.payload == reply.payload
            })
            .expect("mixed outbound exact reply");
        expected.remove(index);
    }
    assert!(expected.is_empty(), "unmatched expected UDP datagrams: {expected:?}");
    wait(&core, |snapshot| {
        snapshot.blocked_datagrams == 1 && snapshot.received_datagrams == 3
    })
    .await;
    peer.join().unwrap();
    assert_eq!(platform.report().sockets_created(), 2);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.udp.snapshot.stale_replies, 0);
    assert_eq!(report.udp.snapshot.received_datagrams, 3);
    assert_eq!(report.udp.snapshot.blocked_datagrams, 1);
    assert_eq!(report.udp.records.len(), 2);
    for (destination, expected) in [(echo.target, Some(0)), (raw_target, Some(1))] {
        assert_eq!(
            report
                .udp
                .records
                .iter()
                .find(|record| record.destination == std::net::SocketAddr::V4(destination))
                .unwrap()
                .outbound_index,
            expected
        );
    }
    assert_eq!(echo.finish().await.len(), 1);
    eprintln!(
        "UDP_NORMAL_ENTRY mixed direct=1 raw=2 blackhole=1 sockets=2 final_complete_frame_before_eof=true clean=true"
    );
}

#[cfg(feature = "transport-tuic")]
#[allow(clippy::too_many_lines, reason = "end-to-end TUIC TUN TCP and UDP roundtrip test verifies setup, traffic, and clean shutdown sequentially")]
#[tokio::test]
async fn tuic_tun_core_tcp_and_udp_roundtrip_and_clean_shutdown() {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, UdpSocket};
    use base64ct::{Base64, Encoding};
    use weneed_config_adapter::parse_native_config_json;
    use crate::{
        NetworkChangeNotifier, NetworkChangeSource, NetworkFactReducer, NetworkPath,
        NetworkSource, NetworkSourceError, NetworkSourceSnapshot, PathId,
        ConfiguredCoreInstanceBuilder,
    };

    struct LoopbackSource {
        snap: NetworkSourceSnapshot,
        notifier: std::sync::Mutex<Option<NetworkChangeNotifier>>,
        reducer: std::sync::Mutex<NetworkFactReducer>,
    }
    impl NetworkSource for LoopbackSource {
        fn snapshot(&self) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
            self.reconcile(true)
        }
        fn stop(&self) {
            self.notifier.lock().unwrap().take();
        }
    }
    impl NetworkChangeSource for LoopbackSource {
        fn register(&self, notifier: NetworkChangeNotifier) -> Result<(), NetworkSourceError> {
            *self.notifier.lock().unwrap() = Some(notifier);
            Ok(())
        }
        fn reconcile(&self, require_complete: bool) -> Result<NetworkSourceSnapshot, NetworkSourceError> {
            let obs = crate::network_notification_test_source::observation(&self.snap);
            self.reducer.lock().unwrap().apply(obs, require_complete)
        }
        fn pending_registrations(&self) -> usize {
            usize::from(self.notifier.lock().unwrap().is_some())
        }
    }

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            Base64::encode_string(der)
        )
    }

    let materials = rcgen::generate_simple_self_signed(vec!["test.local".to_owned()]).unwrap();
    let cert_pem = pem("CERTIFICATE", materials.cert.der());
    let key_pem = pem("PRIVATE KEY", &materials.signing_key.serialize_der());

    let tcp_echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_port = tcp_echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        while let Ok((mut s, _)) = tcp_echo.accept() {
            std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 || s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });

    let echo = Echo::start().await;
    let tuic_probe = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tuic_port = tuic_probe.local_addr().unwrap().port();
    drop(tuic_probe);

    let tuic_uuid = "11111111-1111-4111-8111-111111111111";
    let tuic_pass = "tun-tuic-secret-221";
    let srv_cfg = parse_native_config_json(
        &json!({
            "general": { "schema": { "major": 1, "minor": 0 } },
            "inbound": [{
                "tag": "tuic-in",
                "protocol": "tuic",
                "listen": { "address": "127.0.0.1", "port": tuic_port },
                "security": {
                    "type": "tls",
                    "settings": { "alpn": ["h3"], "certificates": [{ "cert": cert_pem, "key": key_pem }] }
                },
                "settings": {
                    "users": [{ "uuid": tuic_uuid, "password": tuic_pass, "name": "tun-u1" }]
                }
            }],
            "outbound": [{ "tag": "direct", "protocol": "direct" }],
            "route": {
                "rules": [{
                    "when": { "dstIp": ["198.51.100.42/32"] },
                    "action": { "type": "route", "outbound": "direct", "overrideAddress": "127.0.0.1" }
                }],
                "final": "direct"
            }
        })
        .to_string(),
    )
    .unwrap();

    let srv_platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::FreedomUdp),
    );
    let srv = ConfiguredCoreInstanceBuilder::new(srv_cfg, FirstAddress, srv_platform, policy())
        .prepare()
        .unwrap()
        .start()
        .unwrap();

    let make_tuic_net = || {
        PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none()
                .with(PlatformNetworkPurpose::FreedomTcp)
                .with(PlatformNetworkPurpose::FreedomUdp)
                .with(PlatformNetworkPurpose::TuicUdp),
        )
    };
    let tun_route_dst = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), echo.target.port());
    let tun_tcp_dst = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), tcp_port);

    for (idx, udp_encoding) in ["native", "quic", "sing-UoTv2", "sing-UoTv1"].into_iter().enumerate() {
        let cli_cfg = parse_native_config_json(
            &json!({
                "general": { "schema": { "major": 1, "minor": 0 } },
                "inbound": [{
                    "tag": "tun-in",
                    "protocol": "tun",
                    "settings": {
                        "address": ["172.19.0.1/30"],
                        "mtu": 1500,
                        "stack": "weneed",
                        "route": { "includeAddresses": ["198.51.100.0/24"] }
                    }
                }],
                "outbound": [{
                    "tag": "tuic-out",
                    "protocol": "tuic",
                    "server": { "address": "127.0.0.1", "port": tuic_port },
                    "security": {
                        "type": "tls",
                        "settings": {
                            "serverName": "test.local",
                            "alpn": ["h3"],
                            "trust": { "caCerts": [cert_pem] }
                        }
                    },
                    "settings": {
                        "uuid": tuic_uuid,
                        "password": tuic_pass,
                        "udpEncoding": udp_encoding
                    }
                }],
                "route": { "final": "tuic-out" }
            })
            .to_string(),
        )
        .unwrap();

        let source_obs = Arc::new(LoopbackSource {
            snap: NetworkSourceSnapshot {
                source_epoch: 1,
                accepted_sequence: 1,
                default_ipv4: Some(PathId(7)),
                paths: vec![NetworkPath::new(PathId(7), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)))],
                resolver_view: 1,
            },
            notifier: std::sync::Mutex::new(None),
            reducer: std::sync::Mutex::new(NetworkFactReducer::default()),
        });

        let (dev_io, app_io) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let spec = crate::tun_core::TunDeviceRuntimeSpec {
            io: Box::new(dev_io),
            tun: cli_cfg.tuns()[0].clone(),
            tcp_config: TunTcpConfig::default(),
            udp_config: crate::tun_udp::TunUdpConfig::default(),
            dns_config: crate::tun_dns::TunDnsConfig::default(),
        };
        let core = PreparedTunCore::prepare_observed(
            &cli_cfg,
            NoDns,
            FirstAddress,
            make_tuic_net(),
            policy(),
            None,
            source_obs,
        )
        .unwrap()
        .start_multi_tun(vec![spec])
        .await
        .unwrap();

        let (tcp_client_io, mut tcp_app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let tcp_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 30000 + u16::try_from(idx).unwrap());
        let (handle, mut stream, _) =
            spawn_client(tcp_client_io, TunTcpConfig::default(), tcp_src, tun_tcp_dst).unwrap();

        let pump_stop = CancellationToken::new();
        let pump_cancel = pump_stop.clone();
        let mut app_io = app_io;
        let pump = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = pump_cancel.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(1)) => {
                        while let Ok(Some(pkt)) = app_io.try_recv() {
                            if tcp_app.try_send(&pkt).is_err() {
                                break;
                            }
                        }
                        while let Ok(Some(pkt)) = tcp_app.try_recv() {
                            if app_io.try_send(&pkt).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            app_io
        });

        stream.write_all(b"tuic-tun-tcp-ok").await.unwrap();
        let mut buf = [0u8; 32];
        let mut read = 0usize;
        while read < b"tuic-tun-tcp-ok".len() {
            let n = stream.read(&mut buf[read..]).await.unwrap();
            assert!(n > 0, "unexpected EOF encoding={udp_encoding} records={:?}", core.drain_records());
            read += n;
        }
        assert_eq!(&buf[..read], b"tuic-tun-tcp-ok");
        drop(stream);
        handle.stop().await.unwrap();
        pump_stop.cancel();
        let mut app_io = pump.await.unwrap();

        let udp_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 31000 + u16::try_from(idx).unwrap());
        let req = datagram(udp_src, tun_route_dst, 96, 5);
        inject(&mut app_io, &req).await;
        // Skip any trailing TCP FIN/RST teardown frames from the just-stopped TCP stream.
        let rep = tokio::time::timeout(BOUND, async {
            loop {
                if let Some(packet) = app_io.try_recv().unwrap()
                    && let Ok(dg) = decode_udp_packet(&packet, MTU)
                {
                    return dg;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(rep.destination, req.source, "encoding={udp_encoding}");
        assert_eq!(rep.source, req.destination, "encoding={udp_encoding}");
        assert_eq!(rep.payload, req.payload, "encoding={udp_encoding}");

        let report = core.stop().await.unwrap();
        assert_eq!(report.network_active_leases, 0, "encoding={udp_encoding} {report:#?}");
        assert!(report.cleanup_clean, "encoding={udp_encoding} {report:#?}");
        assert!(report.udp.clean(), "encoding={udp_encoding} {report:#?}");
    }

    let _ = srv.shutdown().unwrap();
    let _ = echo.finish().await;
}
