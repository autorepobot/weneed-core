#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]

//! DSCP and host network attributes end-to-end tests:
//! 1. D-3a (`dscp` real capture): TUN TCP & TUN UDP IPv4/IPv6 packets stamped with DSCP=46
//!    match `route.rules` (`dscp: [46]`) while other DSCP values (10, 0) miss; `dscp: None`
//!    evaluates as `UNKNOWN` (does not match `dscp: [0]` or `dscp: [46]`). Also verifies
//!    UDP route-bucket caching separates packets carrying different DSCP markings.
//! 2. D-3b (`wifiSsid`, `wifiBssid`, `networkIsExpensive`, `networkIsConstrained`, `networkType`):
//!    `set_host_network_attributes_override` and `clear_host_network_attributes_override`
//!    immediately drive BOTH `route.rules` and `dns.rules` (bypassing `HOST_ENV_CACHE_TTL`),
//!    and clearing gracefully falls back to native OS probing without panicking on Wi-Fi-less hosts.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::parse_native_config_json;
use weneed_routing_core::{
    Condition, Destination, DomainName, FirstAddress, Host, InboundIdentity, InboundProtocol,
    IngressContext, MatchTarget, Network, ResolveError, ResolveQuery, Resolver, Truth,
};
use weneed_runtime::tun_core::{PreparedTunCore, TunCore};
use weneed_runtime::{
    AllowAllSocketPolicy, CoreHostPolicy, CoreVlessClientConfig, HostNetworkAttributesOverride,
    HostNetworkType, PlatformNetwork, PlatformNetworkCoverage, SocksHandshakePolicy,
    SocksListenerPolicy, SocksSessionPolicy, clear_host_network_attributes_override,
    set_host_network_attributes_override,
};
use weneed_tun_tcp::test_support::spawn_client;
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

const IO_BOUND: Duration = Duration::from_secs(6);

static HOST_ATTRS_TEST_LOCK: Mutex<()> = Mutex::new(());

struct HostAttrsResetGuard;

impl Drop for HostAttrsResetGuard {
    fn drop(&mut self) {
        clear_host_network_attributes_override();
    }
}

struct LiteralOnlyDns;

impl Resolver for LiteralOnlyDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("offline test forbids external OS DNS"))
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(15);
    let session = SocksSessionPolicy::new(
        SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(20),
        poll,
    )
    .unwrap();
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(8), session).unwrap();
    CoreHostPolicy::new(32, listener, poll, poll, Duration::from_secs(12)).unwrap()
}

fn test_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

struct EchoTcpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EchoTcpServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        thread::spawn(move || {
                            let mut buf = [0_u8; 2048];
                            while let Ok(n) = stream.read(&mut buf) {
                                if n == 0 || stream.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for EchoTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct EchoUdpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EchoUdpServer {
    fn start(bind_ip: IpAddr) -> Self {
        let sock = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(25))).unwrap();
        let addr = sock.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            let mut buf = [0_u8; 2048];
            while !stop_bg.load(Ordering::Acquire) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        let _ = sock.send_to(&buf[..n], peer);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn recompute_ipv4_header_checksum(pkt: &mut [u8]) {
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    pkt[10] = 0;
    pkt[11] = 0;
    let mut sum = 0_u32;
    for chunk in pkt[..ihl].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let cksum = !u16::try_from(sum).unwrap();
    pkt[10..12].copy_from_slice(&cksum.to_be_bytes());
}

fn stamp_ip_dscp(pkt: &mut [u8], dscp: u8, ecn: u8) {
    let tos = ((dscp & 0x3f) << 2) | (ecn & 0x03);
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => {
            pkt[1] = tos;
            recompute_ipv4_header_checksum(pkt);
        }
        Some(6) if pkt.len() >= 40 => {
            pkt[0] = (pkt[0] & 0xf0) | (tos >> 4);
            pkt[1] = (pkt[1] & 0x0f) | ((tos & 0x0f) << 4);
        }
        _ => {}
    }
}

/// Wraps a `MemoryPacketIo` client endpoint and stamps every sent IPv4/IPv6 packet with a
/// chosen DSCP + ECN value (recomputing the IPv4 header checksum).
struct DscpStampingIo {
    inner: MemoryPacketIo,
    dscp: Arc<AtomicU8>,
}

impl PacketIo for DscpStampingIo {
    fn mtu(&self) -> usize {
        self.inner.mtu()
    }

    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.inner.try_recv()
    }

    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        let mut owned = packet.to_vec();
        stamp_ip_dscp(&mut owned, self.dscp.load(Ordering::Acquire), 0b10);
        self.inner.try_send(&owned)
    }

    fn close(&mut self) {
        self.inner.close();
    }
}

fn build_udp_packet_with_dscp(
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
    dscp: u8,
    ecn: u8,
) -> Vec<u8> {
    let mut pkt = weneed_tun_tcp::test_support::encode_udp_packet(
        &UdpDatagram {
            source,
            destination,
            payload: payload.to_vec(),
        },
        1500,
    )
    .unwrap();
    stamp_ip_dscp(&mut pkt, dscp, ecn);
    pkt
}

fn build_dns_a_query(txid: u16, domain: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    out
}

fn parse_dns_a_reply(wire: &[u8], expected_txid: u16) -> Option<Ipv4Addr> {
    if wire.len() < 12 || u16::from_be_bytes([wire[0], wire[1]]) != expected_txid {
        return None;
    }
    let ancount = u16::from_be_bytes([wire[6], wire[7]]);
    if ancount == 0 {
        return None;
    }
    let mut pos = 12;
    while pos < wire.len() {
        let len = usize::from(wire[pos]);
        pos += 1;
        if len == 0 {
            break;
        }
        pos += len;
    }
    pos += 4; // QTYPE + QCLASS
    if pos + 16 > wire.len() {
        return None;
    }
    if (wire[pos] & 0xc0) == 0xc0 {
        pos += 2;
    } else {
        while pos < wire.len() {
            let len = usize::from(wire[pos]);
            pos += 1;
            if len == 0 {
                break;
            }
            pos += len;
        }
    }
    if pos + 14 > wire.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
    let rdlen = usize::from(u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]));
    if rtype != 1 || rdlen != 4 || pos + 10 + 4 > wire.len() {
        return None;
    }
    Some(Ipv4Addr::new(
        wire[pos + 10],
        wire[pos + 11],
        wire[pos + 12],
        wire[pos + 13],
    ))
}

fn decode_tun_udp_reply(raw: &[u8]) -> Option<UdpDatagram> {
    weneed_tun_tcp::test_support::decode_udp_packet(raw, 1500).ok()
}

async fn recv_udp_echo(
    client_io: &mut MemoryPacketIo,
    expected_src: SocketAddr,
    expected_dst: SocketAddr,
    timeout: Duration,
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(Some(raw)) = client_io.try_recv()
            && let Some(dgram) = decode_tun_udp_reply(&raw)
            && dgram.source == expected_src
            && dgram.destination == expected_dst
        {
            return Some(dgram.payload);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    None
}

#[test]
fn dscp_none_evaluates_as_unknown_and_positive_negative_matching_is_exact() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": { "address": ["10.250.0.1/24"] }
        }],
        "outbound": [
            {"tag": "ef-out", "protocol": "direct"},
            {"tag": "be-out", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"dscp": [46]},
                    "action": {"type": "route", "outbound": "ef-out"}
                },
                {
                    "when": {"dscp": [0]},
                    "action": {"type": "route", "outbound": "be-out"}
                },
                {
                    "when": {"network": ["tcp", "udp"]},
                    "action": {"type": "reject"}
                }
            ],
            "final": "ef-out"
        }
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let rules = plan.routing().unwrap().native_rules().unwrap();
    let conds: Vec<&Condition> = rules.iter().filter_map(|r| r.when.as_ref()).collect();
    let rule_46 = conds[0];
    let rule_0 = conds[1];
    let not_46 = Condition::Not(Box::new(rule_46.clone()));

    let dst = Destination::new(
        Network::Udp,
        Host::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        443,
    );
    let inbound = InboundIdentity::new("tun-in", InboundProtocol::Tun);

    let eval_cond = |cond: &Condition, dscp: Option<u8>| {
        let target = MatchTarget::flow(&dst).with_ingress(IngressContext {
            inbound: Some(&inbound),
            dscp,
            ..IngressContext::default()
        });
        cond.evaluate(&target)
    };

    // DSCP = 46 matches `dscp: [46]`, misses `dscp: [0]`.
    assert_eq!(eval_cond(rule_46, Some(46)), Truth::True);
    assert_eq!(eval_cond(rule_0, Some(46)), Truth::False);
    // DSCP = 0 matches `dscp: [0]`, misses `dscp: [46]`.
    assert_eq!(eval_cond(rule_0, Some(0)), Truth::True);
    assert_eq!(eval_cond(rule_46, Some(0)), Truth::False);
    // DSCP = 10 misses both rules.
    assert_eq!(eval_cond(rule_46, Some(10)), Truth::False);
    assert_eq!(eval_cond(rule_0, Some(10)), Truth::False);
    assert_eq!(eval_cond(&not_46, Some(10)), Truth::True);
    // DSCP = None MUST evaluate strictly as `Truth::Unknown` (even under `not(...)`)!
    assert_eq!(eval_cond(rule_46, None), Truth::Unknown);
    assert_eq!(eval_cond(rule_0, None), Truth::Unknown);
    assert_eq!(eval_cond(&not_46, None), Truth::Unknown);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test covering TUN UDP (v4/v6) and TUN TCP real-packet DSCP routing"
)]
fn tun_tcp_and_udp_dscp_real_packet_capture_drives_route_rules() {
    let tcp_echo = EchoTcpServer::start();
    let udp_echo_v4 = EchoUdpServer::start(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {
                    "tag": "dscp-dns",
                    "type": "hosts",
                    "settings": {
                        "entries": {
                            "dscp-v6.example": ["203.0.113.46"]
                        }
                    }
                }
            ],
            "final": "dscp-dns"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24", "fd00:250::1/64"],
                "dns": {"mode": "hijackOnly", "addresses": ["10.250.0.1", "fd00:250::1"]},
                "udpNat": {"mapping": "endpointIndependent", "filtering": "endpointIndependent"}
            }
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"network": ["udp"]}, {"dstPort": [53]}, {"dscp": [46]}]},
                    "action": {"type": "hijackDns"}
                },
                {
                    "when": {"dscp": [46]},
                    "action": {"type": "route", "outbound": "direct"}
                },
                {
                    "when": {"network": ["tcp", "udp"]},
                    "action": {"type": "reject"}
                }
            ],
            "final": "direct"
        }
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let plan = Arc::new(parse_native_config_json(&cfg.to_string()).unwrap());
        let client_cfg = CoreVlessClientConfig::standard(None).unwrap();

        // Part 1: TUN UDP IPv4 + IPv6 real packet DSCP=46 matches, DSCP=10 & DSCP=0 miss.
        {
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, mut client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            let src4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 45001));
            let pkt_v4_ok = build_udp_packet_with_dscp(src4, udp_echo_v4.addr, b"dscp46-v4", 46, 0b11);
            client_io.try_send(&pkt_v4_ok).unwrap();
            let got4 = recv_udp_echo(&mut client_io, udp_echo_v4.addr, src4, IO_BOUND).await;
            assert_eq!(
                got4.as_deref(),
                Some(b"dscp46-v4".as_slice()),
                "IPv4 TUN UDP packet with DSCP=46 (+ECN=3) must route to direct"
            );

            // Different DSCP on the exact same (src4, dst4) MUST NOT reuse the DSCP=46 route bucket!
            let pkt_v4_miss = build_udp_packet_with_dscp(src4, udp_echo_v4.addr, b"dscp10-v4", 10, 0);
            client_io.try_send(&pkt_v4_miss).unwrap();
            let got4_miss = recv_udp_echo(
                &mut client_io,
                udp_echo_v4.addr,
                src4,
                Duration::from_millis(250),
            )
            .await;
            assert!(
                got4_miss.is_none(),
                "IPv4 TUN UDP packet with DSCP=10 must miss dscp:[46] and be rejected"
            );

            // IPv6 TUN UDP packet stamped with DSCP=46 (+ECN=2) -> matches dscp:[46] -> hijackDns.
            let src6 = SocketAddr::V6(SocketAddrV6::new(
                "fd00:250::2".parse().unwrap(),
                45002,
                0,
                0,
            ));
            let dst6_dns = SocketAddr::V6(SocketAddrV6::new(
                "2001:db8::53".parse().unwrap(),
                53,
                0,
                0,
            ));
            let q6_ok = build_dns_a_query(0x4601, "dscp-v6.example");
            let pkt_v6_ok = build_udp_packet_with_dscp(src6, dst6_dns, &q6_ok, 46, 0b10);
            client_io.try_send(&pkt_v6_ok).unwrap();
            let got6 = recv_udp_echo(&mut client_io, dst6_dns, src6, IO_BOUND)
                .await
                .and_then(|wire| parse_dns_a_reply(&wire, 0x4601));
            assert_eq!(
                got6,
                Some(Ipv4Addr::new(203, 0, 113, 46)),
                "IPv6 TUN UDP packet with DSCP=46 (+ECN=2) must match dscp:[46] -> hijackDns"
            );

            // IPv6 TUN UDP packet on the same (src6, dst6_dns) with DSCP=0 -> rejected.
            let q6_miss = build_dns_a_query(0x4602, "dscp-v6.example");
            let pkt_v6_miss = build_udp_packet_with_dscp(src6, dst6_dns, &q6_miss, 0, 0);
            client_io.try_send(&pkt_v6_miss).unwrap();
            let got6_miss = recv_udp_echo(
                &mut client_io,
                dst6_dns,
                src6,
                Duration::from_millis(250),
            )
            .await;
            assert!(
                got6_miss.is_none(),
                "IPv6 TUN UDP packet with DSCP=0 must miss dscp:[46] and be rejected"
            );

            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
        }

        // Part 2: TUN TCP real SYN packet DSCP=46 matches direct; DSCP=18 hits reject.
        {
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            let dscp_stamp = Arc::new(AtomicU8::new(46));
            let stamped = DscpStampingIo {
                inner: client_io,
                dscp: Arc::clone(&dscp_stamp),
            };
            let src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 46001);
            let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp_echo.port);
            let (client, mut stream, _abort) =
                spawn_client(stamped, TunTcpConfig::default(), src, dst).unwrap();
            tokio::time::timeout(IO_BOUND, async {
                stream.write_all(b"dscp-46-tcp-ok").await.unwrap();
                let mut got = [0_u8; 14];
                stream.read_exact(&mut got).await.unwrap();
                assert_eq!(&got, b"dscp-46-tcp-ok");
                stream.shutdown().await.unwrap();
            })
            .await
            .unwrap();
            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
            client.stop().await.unwrap();
        }

        // Part 3: TUN TCP negative case — SYN DSCP=18 must be rejected.
        {
            let prepared = PreparedTunCore::prepare_shared(
                &plan,
                LiteralOnlyDns,
                FirstAddress,
                test_platform(),
                test_policy(),
                Some(&client_cfg),
            )
            .unwrap();
            let (server_io, client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
            let core: TunCore = prepared
                .start(server_io, TunTcpConfig::default())
                .await
                .unwrap();

            let dscp_stamp = Arc::new(AtomicU8::new(18));
            let stamped = DscpStampingIo {
                inner: client_io,
                dscp: Arc::clone(&dscp_stamp),
            };
            let src = SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 46002);
            let dst = SocketAddrV4::new(Ipv4Addr::LOCALHOST, tcp_echo.port);
            let (client, mut stream, abort) =
                spawn_client(stamped, TunTcpConfig::default(), src, dst).unwrap();
            let outcome = tokio::time::timeout(Duration::from_secs(3), async {
                let _ = stream.write_all(b"should-reject").await;
                let mut buf = [0_u8; 16];
                tokio::select! {
                    () = abort.aborted() => Ok(0),
                    res = stream.read(&mut buf) => res,
                }
            })
            .await
            .expect("rejected TUN TCP flow must terminate promptly");
            assert!(
                matches!(outcome, Ok(0) | Err(_)),
                "TUN TCP SYN with DSCP=18 must not reach echo server; got {outcome:?}"
            );
            let report = core.stop().await.unwrap();
            assert!(report.cleanup_clean);
            client.stop().await.unwrap();
        }
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "sequential E2E test verifying host push override & clear immediately driving route.rules and dns.rules"
)]
fn host_network_attributes_push_and_clear_drive_route_and_dns_rules_immediately() {
    let _lock = HOST_ATTRS_TEST_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    clear_host_network_attributes_override();
    let _reset = HostAttrsResetGuard;

    let udp_echo = EchoUdpServer::start(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "dns": {
            "resolvers": [
                {
                    "tag": "corp-dns",
                    "type": "hosts",
                    "settings": {
                        "entries": {
                            "phase-before.example": ["203.0.113.46"],
                            "phase-pushed.example": ["203.0.113.46"],
                            "phase-mismatch.example": ["203.0.113.46"],
                            "phase-cleared.example": ["203.0.113.46"]
                        }
                    }
                },
                {
                    "tag": "fallback-dns",
                    "type": "hosts",
                    "settings": {
                        "entries": {
                            "phase-before.example": ["203.0.113.99"],
                            "phase-pushed.example": ["203.0.113.99"],
                            "phase-mismatch.example": ["203.0.113.99"],
                            "phase-cleared.example": ["203.0.113.99"]
                        }
                    }
                }
            ],
            "rules": [
                {
                    "when": {
                        "all": [
                            {"networkType": ["wifi"]},
                            {"wifiSsid": ["Corp-5G"]},
                            {"wifiBssid": ["aa:bb:cc:dd:ee:ff"]},
                            {"networkIsExpensive": true},
                            {"networkIsConstrained": true}
                        ]
                    },
                    "action": {"type": "route", "resolver": "corp-dns"}
                }
            ],
            "final": "fallback-dns"
        },
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["10.250.0.1/24"],
                "dns": {"mode": "hijackOnly", "addresses": ["10.250.0.1"]},
                "udpNat": {"mapping": "endpointIndependent", "filtering": "endpointIndependent"}
            }
        }],
        "outbound": [
            {"tag": "direct", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"network": ["udp"]}, {"dstPort": [53]}]},
                    "action": {"type": "hijackDns"}
                },
                {
                    "when": {
                        "all": [
                            {"networkType": ["wifi"]},
                            {"wifiSsid": ["Corp-5G"]},
                            {"wifiBssid": ["aa:bb:cc:dd:ee:ff"]},
                            {"networkIsExpensive": true},
                            {"networkIsConstrained": true}
                        ]
                    },
                    "action": {"type": "route", "outbound": "direct"}
                },
                {
                    "when": {"network": ["tcp", "udp"]},
                    "action": {"type": "reject"}
                }
            ],
            "final": "direct"
        }
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let plan = Arc::new(parse_native_config_json(&cfg.to_string()).unwrap());
        let client_cfg = CoreVlessClientConfig::standard(None).unwrap();
        let prepared = PreparedTunCore::prepare_shared(
            &plan,
            LiteralOnlyDns,
            FirstAddress,
            test_platform(),
            test_policy(),
            Some(&client_cfg),
        )
        .unwrap();
        let (server_io, mut client_io) = MemoryPacketIo::pair(1500, 256).unwrap();
        let core: TunCore = prepared
            .start(server_io, TunTcpConfig::default())
            .await
            .unwrap();

        let dns_dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 1), 53));

        // Phase A: Before host push (native probe on Wi-Fi-less host degrades gracefully) -> fallback-dns & route reject.
        let src_dns_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47001));
        let q_a = build_dns_a_query(0x5101, "phase-before.example");
        client_io
            .try_send(&build_udp_packet_with_dscp(src_dns_a, dns_dst, &q_a, 0, 0))
            .unwrap();
        let ans_a = recv_udp_echo(&mut client_io, dns_dst, src_dns_a, IO_BOUND)
            .await
            .and_then(|wire| parse_dns_a_reply(&wire, 0x5101));
        assert_eq!(ans_a, Some(Ipv4Addr::new(203, 0, 113, 99)));

        let src_udp_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47101));
        client_io
            .try_send(&build_udp_packet_with_dscp(
                src_udp_a,
                udp_echo.addr,
                b"before-push",
                0,
                0,
            ))
            .unwrap();
        assert!(
            recv_udp_echo(
                &mut client_io,
                udp_echo.addr,
                src_udp_a,
                Duration::from_millis(250),
            )
            .await
            .is_none(),
            "before host push, route.rules must not match Corp-5G"
        );

        // Phase B: Push matching host attributes -> MUST take effect immediately (no TTL sleep!).
        set_host_network_attributes_override(HostNetworkAttributesOverride {
            network_type: Some(HostNetworkType::Wifi),
            wifi_ssid: Some(Box::from("Corp-5G")),
            wifi_bssid: Some(Box::from("AA-BB-CC-DD-EE-FF")),
            network_is_expensive: Some(true),
            network_is_constrained: Some(true),
        });

        let src_dns_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47002));
        let q_b = build_dns_a_query(0x5102, "phase-pushed.example");
        client_io
            .try_send(&build_udp_packet_with_dscp(src_dns_b, dns_dst, &q_b, 0, 0))
            .unwrap();
        let ans_b = recv_udp_echo(&mut client_io, dns_dst, src_dns_b, IO_BOUND)
            .await
            .and_then(|wire| parse_dns_a_reply(&wire, 0x5102));
        assert_eq!(
            ans_b,
            Some(Ipv4Addr::new(203, 0, 113, 46)),
            "host push override must immediately drive dns.rules to corp-dns"
        );

        let src_udp_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47102));
        client_io
            .try_send(&build_udp_packet_with_dscp(
                src_udp_b,
                udp_echo.addr,
                b"after-push-ok",
                0,
                0,
            ))
            .unwrap();
        let echo_b = recv_udp_echo(&mut client_io, udp_echo.addr, src_udp_b, IO_BOUND).await;
        assert_eq!(
            echo_b.as_deref(),
            Some(b"after-push-ok".as_slice()),
            "host push override must immediately drive route.rules to direct"
        );

        // Phase C: Push mismatched attributes (networkIsExpensive=false) -> misses corp-dns.
        set_host_network_attributes_override(HostNetworkAttributesOverride {
            network_type: Some(HostNetworkType::Wifi),
            wifi_ssid: Some(Box::from("Corp-5G")),
            wifi_bssid: Some(Box::from("aa:bb:cc:dd:ee:ff")),
            network_is_expensive: Some(false),
            network_is_constrained: Some(true),
        });
        let src_dns_c = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47003));
        let q_c = build_dns_a_query(0x5103, "phase-mismatch.example");
        client_io
            .try_send(&build_udp_packet_with_dscp(src_dns_c, dns_dst, &q_c, 0, 0))
            .unwrap();
        let ans_c = recv_udp_echo(&mut client_io, dns_dst, src_dns_c, IO_BOUND)
            .await
            .and_then(|wire| parse_dns_a_reply(&wire, 0x5103));
        assert_eq!(
            ans_c,
            Some(Ipv4Addr::new(203, 0, 113, 99)),
            "mismatched networkIsExpensive=false must fall back to fallback-dns"
        );

        // Phase D: Clear override -> immediately reverts to native probe (fallback-dns & route reject).
        clear_host_network_attributes_override();
        let src_dns_d = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47004));
        let q_d = build_dns_a_query(0x5104, "phase-cleared.example");
        client_io
            .try_send(&build_udp_packet_with_dscp(src_dns_d, dns_dst, &q_d, 0, 0))
            .unwrap();
        let ans_d = recv_udp_echo(&mut client_io, dns_dst, src_dns_d, IO_BOUND)
            .await
            .and_then(|wire| parse_dns_a_reply(&wire, 0x5104));
        assert_eq!(
            ans_d,
            Some(Ipv4Addr::new(203, 0, 113, 99)),
            "cleared host override must revert immediately to native probe"
        );

        let src_udp_d = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47104));
        client_io
            .try_send(&build_udp_packet_with_dscp(
                src_udp_d,
                udp_echo.addr,
                b"after-clear",
                0,
                0,
            ))
            .unwrap();
        assert!(
            recv_udp_echo(
                &mut client_io,
                udp_echo.addr,
                src_udp_d,
                Duration::from_millis(250),
            )
            .await
            .is_none(),
            "cleared host override must stop matching Corp-5G route.rules"
        );

        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean);
    });
}
