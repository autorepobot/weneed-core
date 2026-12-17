// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real packet/TCP/native-dispatch acceptance on an in-memory IP link.
//! These fixtures only bind loopback listeners; they never create a TUN device.
#[cfg(feature = "transport-grpc")]
#[path = "tun_core_grpc_tests.rs"]
mod grpc;
#[cfg(feature = "transport-ws")]
#[path = "tun_core_ws_tests.rs"]
mod ws;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_tun_tcp::test_support::spawn_client;
use weneed_tun_tcp::{FlowAbort, MemoryPacketIo, PacketIo, TunTcpConfig, TunTcpHandle};

use crate::tun_core::{PreparedTunCore, TunCore, TunFlowOutcome};
use crate::{
    AllowAllSocketPolicy, AsyncRawSocksSessionTermination, CoreHostPolicy, CoreInstance,
    CoreInstanceBuilder, PlatformNetwork, PlatformNetworkCoverage,
    PlatformNetworkPurpose, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const BOUND: Duration = Duration::from_secs(30);
const UUID: &str = "00000000-0000-0000-0000-000000000001";
const MTU: usize = 1500;

#[path = "tun_core_path_tests.rs"]
mod paths;

#[path = "tun_core_flow_stop_tests.rs"]
mod flow_stop;

#[path = "cohosted_registry.rs"]
mod cohosted_registry;

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        panic!("literal IPv4 TUN acceptance must not resolve a name");
    }
}

fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(10), poll).unwrap();
    let listener = SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(3), session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5)).unwrap()
}

fn platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::RealityTcp),
    )
}

fn config(outbounds: Value, rules: Value) -> Value {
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
        "route": {"final": final_tag}
    });
    value["route"]["rules"] = rules;
    value["outbound"] = outbounds;
    value
}

fn direct_config() -> Value {
    config(json!([{"tag":"direct","protocol":"direct"}]), json!([]))
}

fn prepare(value: &Value, network: PlatformNetwork) -> PreparedTunCore {
    PreparedTunCore::prepare(
        &parse_native_config_json(&value.to_string()).unwrap(),
        NoDns,
        FirstAddress,
        network,
        policy(),
        None,
    )
    .unwrap()
}

fn ipv4(address: SocketAddr) -> SocketAddrV4 {
    match address {
        SocketAddr::V4(address) => address,
        SocketAddr::V6(_) => panic!("IPv4 fixture required"),
    }
}

fn payload(length: usize, salt: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 17 + salt * 31) % 251).unwrap())
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
    let mut text = String::new();
    for byte in hash.as_ref() {
        write!(&mut text, "{byte:02x}").unwrap();
    }
    text
}

/// The server receives from any fixture client; replies are routed solely by
/// the IPv4 destination, preserving the actual original tuples on the link.
pub(crate) struct PacketHub {
    peers: Vec<(Ipv4Addr, MemoryPacketIo)>,
    next: usize,
}
impl PacketHub {
    pub(crate) fn new(count: u8) -> (Self, Vec<(SocketAddrV4, MemoryPacketIo)>) {
        let mut peers = Vec::new();
        let mut clients = Vec::new();
        for index in 1..=count {
            let source = Ipv4Addr::new(198, 18, 0, index);
            let (core, client) = MemoryPacketIo::pair(MTU, 2).unwrap();
            peers.push((source, core));
            clients.push((SocketAddrV4::new(source, 20000 + u16::from(index)), client));
        }
        (Self { peers, next: 0 }, clients)
    }
}
impl PacketIo for PacketHub {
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
        if packet.len() < 20 || packet[0] >> 4 != 4 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let (_, peer) = self
            .peers
            .iter_mut()
            .find(|(address, _)| *address == destination)
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        peer.try_send(packet)
    }
    fn close(&mut self) {
        for (_, peer) in &mut self.peers {
            peer.close();
        }
    }
}

fn client(
    source: SocketAddrV4,
    link: MemoryPacketIo,
    destination: SocketAddrV4,
) -> (TunTcpHandle, DuplexStream, FlowAbort) {
    spawn_client(link, TunTcpConfig::default(), source, destination).unwrap()
}

async fn after_upload_eof(expected: Vec<u8>, reply: Vec<u8>) -> (SocketAddrV4, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = ipv4(listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, peer) = listener.accept().await.unwrap();
        eprintln!("TUN_PHYSICAL_TARGET local={address} peer={peer}");
        // Deliberately delay the consumer on the physical side. The IP link,
        // TCP socket buffers, duplex link and relay must bound the backlog.
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut actual = Vec::new();
        socket.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, expected, "physical target exact upload and FIN");
        socket.write_all(&reply).await.unwrap();
        socket.shutdown().await.unwrap();
    });
    (address, task)
}

async fn exchange(mut stream: DuplexStream, upload: &[u8], reply: &[u8]) {
    stream.write_all(upload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut actual = Vec::new();
    stream.read_to_end(&mut actual).await.unwrap();
    assert_eq!(actual, reply, "reverse TCP payload after application FIN");
    eprintln!(
        "TUN_BUSINESS upload={} upload_sha256={} download={} download_sha256={}",
        upload.len(),
        sha256(upload),
        actual.len(),
        sha256(&actual)
    );
}

async fn wait_finished(core: &TunCore, count: usize) {
    tokio::time::timeout(BOUND, async {
        while core.snapshot().tasks_joined < count {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .unwrap();
}

fn raw_server() -> CoreInstance {
    let reservation = crate::test_ports::reserve_v4_tcp().unwrap();
    let address = reservation.local_addr().unwrap();
    let value = json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "raw-server",
            "protocol": "vless",
            "listen": {"address": "127.0.0.1", "port": address.port()},
            "settings": {"users": [{"uuid": UUID}]},
            "transport": {"type": "tcp"},
            "security": {"type": "none"}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"rules": [], "final": "direct"}
    });
    let prepared = CoreInstanceBuilder::new(
        parse_native_config_json(&value.to_string()).unwrap(),
        NoDns,
        FirstAddress,
        platform(),
        policy(),
    )
    .prepare()
    .unwrap();
    drop(reservation);
    prepared.start().unwrap()
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "mixed TUN packet fixture verifies direct/raw/blackhole routes and half-close in one causal sequence"
)]
async fn tun_packets_mixed_direct_raw_blackhole_large_payload_and_upload_half_close() {
    tokio::time::timeout(BOUND, async {
        let upload = payload(262_151, 13);
        let reply = payload(270_113, 19);
        let (direct_target, direct_task) = after_upload_eof(upload.clone(), reply.clone()).await;
        let (raw_target, raw_task) = after_upload_eof(upload.clone(), reply.clone()).await;
        let raw = raw_server();
        let raw_address = raw.listener_addrs()[0];
        let value = config(
            json!([
                {"tag":"direct","protocol":"direct"},
                {
                    "tag":"raw",
                    "protocol":"vless",
                    "server":{"address":"127.0.0.1","port":raw_address.port()},
                    "settings":{"uuid":UUID},
                    "transport":{"type":"tcp"},
                    "security":{"type":"none"}
                }
            ]),
            json!([
                {"when":{"all":[{"dstIp":["127.0.0.1/32"]},{"dstPort":[direct_target.port()]}]},"action":{"type":"route","outbound":"direct"}},
                {"when":{"all":[{"dstIp":["127.0.0.1/32"]},{"dstPort":[raw_target.port()]}]},"action":{"type":"route","outbound":"raw"}},
                {"action":{"type":"reject"}}
            ]),
        );
        let network = platform();
        let (hub, mut peers) = PacketHub::new(3);
        let core = prepare(&value, network.clone())
            .start(hub, TunTcpConfig::default())
            .await
            .unwrap();
        let (blocked_source, blocked_link) = peers.pop().unwrap();
        let (raw_source, raw_link) = peers.pop().unwrap();
        let (direct_source, direct_link) = peers.pop().unwrap();
        let (direct_owner, direct, _) = client(direct_source, direct_link, direct_target);
        let (raw_owner, tunneled, _) = client(raw_source, raw_link, raw_target);
        let blocked_target = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 99), 9);
        let (blocked_owner, mut blocked, _) =
            client(blocked_source, blocked_link, blocked_target);
        let mut blocked_byte = [0; 1];
        let ((), (), blocked_result) = tokio::join!(
            exchange(direct, &upload, &reply),
            exchange(tunneled, &upload, &reply),
            blocked.read(&mut blocked_byte),
        );
        assert!(matches!(blocked_result, Ok(0) | Err(_)));
        direct_task.await.unwrap();
        raw_task.await.unwrap();
        wait_finished(&core, 3).await;
        let records = core.drain_records();
        assert_eq!(records.len(), 3);
        assert!(records.iter().any(|record| {
            record.destination == std::net::SocketAddr::V4(blocked_target)
                && record.outbound_index.is_none()
                && matches!(record.outcome, TunFlowOutcome::Blocked)
        }));
        for target in [direct_target, raw_target] {
            let record = records
                .iter()
                .find(|record| record.destination == std::net::SocketAddr::V4(target))
                .unwrap();
            let TunFlowOutcome::Relayed(report) = &record.outcome else {
                panic!("successful route missing relay report: {record:?}");
            };
            assert_eq!(report.result, Ok(AsyncRawSocksSessionTermination::DirectionsClosed));
            assert_eq!(report.counters.uplink.committed_bytes, u64::try_from(upload.len()).unwrap());
            assert_eq!(report.counters.downlink.committed_bytes, u64::try_from(reply.len()).unwrap());
            assert!(report.close_error.is_none(), "{record:?}");
            if target == direct_target {
                assert_eq!(record.source, std::net::SocketAddr::V4(direct_source));
                assert_eq!(record.outbound_index, Some(0));
                assert_eq!(report.io.request_header_accepted_bytes, 0);
                assert_eq!(report.io.response_header_bytes, 0);
            } else {
                assert_eq!(record.source, std::net::SocketAddr::V4(raw_source));
                assert_eq!(record.outbound_index, Some(1));
                assert!(report.io.request_header_accepted_bytes > 0);
                assert_eq!(report.io.response_header_bytes, 2);
                assert!(report.io.response_validated_at.is_some());
            }
        }
        assert_eq!(network.report().connects_completed(), 2, "blackhole must not dial");
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        assert_eq!(report.snapshot.blocked, 1);
        assert_eq!(report.dispatcher.established(), 2);
        assert_eq!(report.dispatcher.blocked(), 1);
        direct_owner.stop().await.unwrap();
        raw_owner.stop().await.unwrap();
        blocked_owner.stop().await.unwrap();
        let raw_control = raw.control();
        let raw_report = raw.shutdown().unwrap();
        assert!(raw_report.cleanup_failures().is_empty(), "{raw_report:?}");
        let raw_state = raw_control.native_vless_server_snapshot().unwrap();
        assert_eq!(raw_state.accepted, 1, "only RAW route reaches proxy server");
        assert_eq!(raw_state.tasks_started, raw_state.tasks_joined);
        assert_eq!((raw_state.active, raw_state.raw_io, raw_state.worker_threads), (0, 0, 0));
        eprintln!("TUN_RAW_PROXY local={raw_address} snapshot={raw_state:?}");
        eprintln!("TUN_MIXED_TERMINAL {report:?} records={records:?}");
    })
    .await
    .unwrap();
}

async fn echo_target() -> (SocketAddrV4, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = ipv4(listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 4096];
        loop {
            match socket.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(count) => {
                    if socket.write_all(&buffer[..count]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    (address, task)
}

async fn echo(stream: &mut DuplexStream, bytes: &[u8]) {
    stream.write_all(bytes).await.unwrap();
    let mut actual = vec![0; bytes.len()];
    stream.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, bytes);
}

#[tokio::test]
async fn tun_packet_rst_retires_one_flow_preserves_sibling_and_stop_joins_every_owner() {
    tokio::time::timeout(BOUND, async {
        let (hub, mut peers) = PacketHub::new(2);
        let core = prepare(&direct_config(), platform())
            .start(hub, TunTcpConfig::default())
            .await
            .unwrap();
        let (first_target, first_task) = echo_target().await;
        let (other_target, other_task) = echo_target().await;
        let (first_source, first_link) = peers.pop().unwrap();
        let (other_source, other_link) = peers.pop().unwrap();
        let (first_owner, mut first, first_abort) = client(first_source, first_link, first_target);
        let (other_owner, mut other, _) = client(other_source, other_link, other_target);
        echo(&mut first, b"cancel-only-this-flow").await;
        echo(&mut other, b"sibling-before-reset").await;
        first_abort.abort();
        first_task.await.unwrap();
        wait_finished(&core, 1).await;
        assert_eq!(core.snapshot().active, 1);
        echo(&mut other, b"sibling-after-reset").await;
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        assert_eq!(report.snapshot.active, 0);
        assert_eq!(report.snapshot.tasks_started, 2);
        assert_eq!(
            report.snapshot.tasks_started,
            report.snapshot.tasks_finished
        );
        assert_eq!(report.snapshot.tasks_started, report.snapshot.tasks_joined);
        assert_eq!(report.registry_entries, 0);
        assert_eq!(report.raw_io, 0);
        other_task.await.unwrap();
        first_owner.stop().await.unwrap();
        other_owner.stop().await.unwrap();
        eprintln!("TUN_RST_STOP_TERMINAL {report:?}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_direct_downlink_fin_retains_application_upload() {
    tokio::time::timeout(BOUND, async {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let destination = ipv4(listener.local_addr().unwrap());
        let upload = payload(70_019, 23);
        let expected_upload = upload.clone();
        let target = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"download-before-upload").await.unwrap();
            socket.shutdown().await.unwrap();
            let mut actual = Vec::new();
            socket.read_to_end(&mut actual).await.unwrap();
            assert_eq!(
                actual, expected_upload,
                "target FIN must retain reverse upload"
            );
        });
        let (core_io, client_io) = MemoryPacketIo::pair(MTU, 2).unwrap();
        let core = prepare(&direct_config(), platform())
            .start(core_io, TunTcpConfig::default())
            .await
            .unwrap();
        let (owner, mut stream, _) = client(
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 1, 1), 21001),
            client_io,
            destination,
        );
        let mut downlink = Vec::new();
        stream.read_to_end(&mut downlink).await.unwrap();
        assert_eq!(downlink, b"download-before-upload");
        stream.write_all(&upload).await.unwrap();
        stream.shutdown().await.unwrap();
        target.await.unwrap();
        wait_finished(&core, 1).await;
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        owner.stop().await.unwrap();
        eprintln!("TUN_REVERSE_FIN_TERMINAL {report:?}");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_detour_routes_virtual_tun_tcp_flow_through_target_inbound() {
    tokio::time::timeout(BOUND, async {
        let (target_addr, target_task) = echo_target().await;
        let inner_socks_port = crate::test_ports::free_v4_tcp_port();
        let cfg_json = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "dns": {
                "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {}}}],
                "final": "h"
            },
            "inbound": [
                {
                    "tag": "tun-in",
                    "protocol": "tun",
                    "detour": "inner-socks",
                    "settings": {
                        "interfaceName": "utun-detour",
                        "mtu": 1500,
                        "address": ["198.18.0.1/16"],
                        "udpEnabled": false,
                        "dns": {"mode": "disabled"}
                    }
                },
                {
                    "tag": "inner-socks",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": inner_socks_port},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [
                    {
                        "when": {"inbound": ["inner-socks"]},
                        "action": {"type": "route", "outbound": "direct"}
                    },
                    {
                        "when": {"inbound": ["tun-in"]},
                        "action": {"type": "reject", "method": "drop"}
                    }
                ],
                "final": "direct"
            }
        });
        let config = Arc::new(
            weneed_config_adapter::load_core_config_json(&cfg_json.to_string()).unwrap(),
        );
        let (core_io, client_io) = MemoryPacketIo::pair(MTU, 2).unwrap();
        let poll = Duration::from_millis(5);
        let handshake = SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap();
        let session = SocksSessionPolicy::new(handshake, Duration::from_secs(10), poll).unwrap();
        let listener =
            SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(10), session).unwrap();
        let tun_policy = CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(10))
            .unwrap()
            .with_config_limits(&config);
        let prepared = PreparedTunCore::prepare_shared(
            &config,
            NoDns,
            FirstAddress,
            PlatformNetwork::new(
                Arc::new(AllowAllSocketPolicy),
                PlatformNetworkCoverage::all(),
            ),
            tun_policy,
            None,
        )
        .unwrap();
        let core = prepared.start(core_io, TunTcpConfig::default()).await.unwrap();

        let (owner, mut stream, _) = client(
            SocketAddrV4::new(Ipv4Addr::new(198, 18, 1, 9), 22001),
            client_io,
            SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 1080),
        );
        // Perform SOCKS5 handshake inside the virtual TUN TCP flow — handled by `inner-socks` via `tun.detour`!
        stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&target_addr.ip().octets());
        req.extend_from_slice(&target_addr.port().to_be_bytes());
        stream.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        stream.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00, "detoured SOCKS5 connect must succeed: {rep:?}");

        echo(&mut stream, b"tun-detour-works").await;
        stream.shutdown().await.unwrap();
        target_task.await.unwrap();
        wait_finished(&core, 1).await;
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
        owner.stop().await.unwrap();
    })
    .await
    .unwrap();
}
