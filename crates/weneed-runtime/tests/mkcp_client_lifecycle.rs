#![cfg(feature = "transport-mkcp")]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause


use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use weneed_config_adapter::{CoreConfigPlan, parse_native_config_json};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreControl, CoreHostPolicy, CoreInstanceBuilder, MkcpClientSnapshot,
    PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy,
    SocksSessionPolicy,
};

const SHORT: Duration = Duration::from_secs(4);
const CLOSE: Duration = Duration::from_secs(11);
const UUID: &str = "00000000-0000-4000-8000-000000000001";

struct NoDns;
impl Resolver for NoDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        panic!("loopback control uses a literal address");
    }
}

fn config(socks_port: u16, peer_port: u16) -> CoreConfigPlan {
    parse_native_config_json(&json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
            "tag": "socks",
            "listen": {"address": "127.0.0.1", "port": socks_port},
            "protocol": "socks",
            "settings": {"versions": ["5"], "udpRelay": false}
        }],
        "outbound": [{
            "tag": "mkcp",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": peer_port},
            "dial": {"bindAddress4": "127.0.0.1"},
            "settings": {"uuid": UUID},
            "transport": {"type": "mkcp", "settings": {"packetEncryption": "none"}}
        }],
        "route": {"final": "mkcp"}
    }).to_string()).unwrap()
}

#[cfg(feature = "tun-tcp")]
fn tun_config(peer_port: u16) -> CoreConfigPlan {
    parse_native_config_json(&json!({
        "general": {"schema": {"major": 1, "minor": 0}, "lifecycle": {"shutdownDrainSecs": 0}},
        "inbound": [{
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
        }],
        "outbound": [{
            "tag": "mkcp",
            "protocol": "vless",
            "server": {"address": "127.0.0.1", "port": peer_port},
            "dial": {"bindAddress4": "127.0.0.1"},
            "settings": {"uuid": UUID},
            "transport": {"type": "mkcp", "settings": {"packetEncryption": "none"}}
        }],
        "route": {"final": "mkcp"}
    }).to_string()).unwrap()
}

fn policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = SocksHandshakePolicy::new(SHORT, poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, SHORT, poll).unwrap();
    let listener = SocksListenerPolicy::new(4, 4, poll, SHORT, session).unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, SHORT + SHORT).unwrap()
}

fn network() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn wait_drivers(
    control: &CoreControl,
    bound: Duration,
    predicate: impl Fn(MkcpClientSnapshot) -> bool,
) -> MkcpClientSnapshot {
    let deadline = Instant::now() + bound;
    loop {
        let native = control.native_raw_socks_snapshot().unwrap();
        assert!(native.owner_alive && native.listener_alive && native.worker_threads > 0);
        let report = native.mkcp.unwrap();
        if predicate(report) {
            return report;
        }
        assert!(Instant::now() < deadline, "driver not joined: {report:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn open(socks: SocketAddr, peer: &UdpSocket) -> (TcpStream, SocketAddr, u16) {
    let mut link = TcpStream::connect_timeout(&socks, SHORT).unwrap();
    link.set_read_timeout(Some(SHORT)).unwrap();
    link.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0; 2];
    link.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);
    link.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0x67, 0xe9])
        .unwrap();
    let mut reply = [0; 10];
    link.read_exact(&mut reply).unwrap();
    assert_eq!(&reply[..4], [5, 0, 0, 1]);
    let deadline = Instant::now() + SHORT;
    loop {
        let mut wire = [0; 1500];
        let (len, remote) = peer.recv_from(&mut wire).unwrap();
        assert!(Instant::now() < deadline);
        if len < 18 || wire[2] != 1 || wire[8..12] != [0; 4] {
            continue;
        }
        // First mKCP DATA carries the normal VLESS request header.
        assert_eq!(len, 18 + 26);
        assert_eq!(wire[18], 0);
        assert_eq!(
            &wire[19..35],
            [0, 0, 0, 0, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(&wire[35..44], [0, 1, 0x67, 0xe9, 1, 127, 0, 0, 1]);
        assert!(UdpSocket::bind(remote).is_err(), "carrier port was unowned");
        return (link, remote, u16::from_be_bytes([wire[0], wire[1]]));
    }
}

fn send(peer: &UdpSocket, host: SocketAddr, conv: u16, kind: u8, close: u8, fields: &[u8]) {
    let mut wire = conv.to_be_bytes().to_vec();
    wire.extend_from_slice(&[kind, close]);
    wire.extend_from_slice(fields);
    assert_eq!(peer.send_to(&wire, host).unwrap(), wire.len());
}

fn data(peer: &UdpSocket, host: SocketAddr, conv: u16, seq: u32, bytes: &[u8]) {
    let mut fields = vec![0; 4];
    fields.extend_from_slice(&seq.to_be_bytes());
    fields.extend_from_slice(&[0; 4]);
    fields.extend_from_slice(&u16::try_from(bytes.len()).unwrap().to_be_bytes());
    fields.extend_from_slice(bytes);
    send(peer, host, conv, 1, 1, &fields);
}

fn peer_end(peer: &UdpSocket, host: SocketAddr, conv: u16) {
    // The second peer segment can arrive after the terminal control.
    let mut fields = Vec::from(2_u32.to_be_bytes());
    fields.extend_from_slice(&1_u32.to_be_bytes());
    fields.extend_from_slice(&100_u32.to_be_bytes());
    send(peer, host, conv, 2, 0, &fields);
}

fn ack(peer: &UdpSocket, host: SocketAddr, conv: u16) {
    let mut fields = Vec::from(129_u32.to_be_bytes());
    fields.extend_from_slice(&1_u32.to_be_bytes());
    fields.extend_from_slice(&[0; 5]);
    send(peer, host, conv, 0, 0, &fields);
}

fn clear_wire(peer: &UdpSocket) {
    peer.set_nonblocking(true).unwrap();
    let mut bytes = [0; 1500];
    loop {
        match peer.recv_from(&mut bytes) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) => panic!("clearing retired carrier: {error}"),
        }
    }
    peer.set_nonblocking(false).unwrap();
}

#[test]
fn client_drivers_join_with_the_same_host_and_native_runtime_running() {
    let host = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_read_timeout(Some(SHORT)).unwrap();
    let reserve = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let plan = config(
        reserve.local_addr().unwrap().port(),
        peer.local_addr().unwrap().port(),
    );
    let prepared = CoreInstanceBuilder::new(plan, NoDns, FirstAddress, network(), policy())
        .prepare()
        .unwrap();
    drop(reserve);
    let core = prepared.start().unwrap();
    let socks = core.listener_addrs()[0];
    let control = core.control();

    let (cancelled_link, cancelled_addr, _) = open(socks, &peer);
    let active = wait_drivers(&control, SHORT, |report| report.outstanding() == 1);
    assert_eq!(active.joined, 0);
    assert!(control.cancel_native_raw_session(1));
    let cancelled = wait_drivers(&control, SHORT, |report| report.joined == 1);
    assert_eq!(cancelled.cancelled, 1);
    drop(UdpSocket::bind(cancelled_addr).unwrap());
    drop(cancelled_link);
    clear_wire(&peer);

    let (mut success_link, success_addr, conv) = open(socks, &peer);
    ack(&peer, success_addr, conv);
    data(&peer, success_addr, conv, 0, b"\0\0part-one");
    let mut first = [0; 8];
    success_link.read_exact(&mut first).unwrap();
    assert_eq!(&first, b"part-one");
    peer_end(&peer, success_addr, conv);
    success_link
        .set_read_timeout(Some(Duration::from_millis(160)))
        .unwrap();
    let mut tail = [0; 8];
    let error = success_link.read(&mut tail).unwrap_err();
    assert!(matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    assert!(UdpSocket::bind(success_addr).is_err());
    data(&peer, success_addr, conv, 1, b"part-two");
    success_link.set_read_timeout(Some(SHORT)).unwrap();
    success_link.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"part-two");
    assert_eq!(success_link.read(&mut tail).unwrap(), 0);
    let successful = wait_drivers(&control, SHORT, |report| report.joined == 2);
    assert_eq!(successful.peer_terminated, 1);
    drop(UdpSocket::bind(success_addr).unwrap());
    clear_wire(&peer);

    let (mut failed_link, failed_addr, conv) = open(socks, &peer);
    ack(&peer, failed_addr, conv);
    data(&peer, failed_addr, conv, 0, b"\0\0part-one");
    failed_link.read_exact(&mut first).unwrap();
    peer_end(&peer, failed_addr, conv);
    let failed = wait_drivers(&control, CLOSE, |report| report.joined == 3);
    assert_eq!(failed.failed, 1);
    assert_eq!(
        failed.first_failure.unwrap().kind,
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(failed.outstanding(), 0);
    assert_eq!((failed.aborted, failed.panicked), (0, 0));
    drop(UdpSocket::bind(failed_addr).unwrap());

    host.block_on(async { tokio::task::yield_now().await });
    println!(
        "{}",
        json!({
            "pid":std::process::id(),"host_runtime_live":true,"native_runtime_live":true,
            "cancelled_port":cancelled_addr.port(),"successful_port":success_addr.port(),
            "failed_port":failed_addr.port(),"all_three_ports_rebound_while_running":true,
            "cancelled":format!("{cancelled:?}"),"successful":format!("{successful:?}"),"failed":format!("{failed:?}")
        })
    );
    let end = core.shutdown().unwrap();
    let raw = end.native_raw_socks().unwrap();
    assert_eq!(raw.snapshot.mkcp, Some(failed));
    assert!(raw.resource_cleanup_clean);
    assert!(
        !raw.clean,
        "the missing DATA remains a recorded business failure"
    );
}

#[cfg(feature = "tun-tcp")]
#[tokio::test]
async fn tun_stop_joins_the_carrier_before_returning_to_the_running_runtime() {
    use weneed_runtime::tun_core::PreparedTunCore;
    use weneed_tun_tcp::test_support::encode_udp_packet;
    use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

    let peer = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let plan = tun_config(peer.local_addr().unwrap().port());
    let prepared =
        PreparedTunCore::prepare(&plan, NoDns, FirstAddress, network(), policy(), None).unwrap();
    let (device, mut app) = MemoryPacketIo::pair(1500, 16).unwrap();
    let core = prepared
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    let packet = encode_udp_packet(
        &UdpDatagram {
            source: "127.0.0.1:26302".parse().unwrap(),
            destination: "127.0.0.1:26303".parse().unwrap(),
            payload: b"tun-stop-while-udp-active".to_vec(),
        },
        1500,
    )
    .unwrap();
    app.try_send(&packet).unwrap();
    let mut bytes = [0; 1500];
    let (_, carrier) = tokio::time::timeout(SHORT, peer.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(core.mkcp_snapshot().unwrap().outstanding(), 1);
    assert!(UdpSocket::bind(carrier).is_err());
    let report = core.stop().await.unwrap();
    let drivers = report.mkcp.unwrap();
    assert!(report.cleanup_clean, "{report:?}");
    assert_eq!(
        (drivers.started, drivers.joined, drivers.outstanding()),
        (1, 1, 0)
    );
    assert_eq!(drivers.cancelled + drivers.path_revoked, 1);
    assert_eq!(report.network_active_leases, 0);
    drop(UdpSocket::bind(carrier).unwrap());
    tokio::task::yield_now().await;
    println!(
        "{}",
        json!({
            "pid":std::process::id(),"runtime_live_after_stop":true,
            "udp_carrier_port":carrier.port(),"rebound":true,
            "joined":drivers.joined,"cancelled":drivers.cancelled,"path_revoked":drivers.path_revoked,
            "leases":report.network_active_leases,"clean":report.cleanup_clean
        })
    );
}
