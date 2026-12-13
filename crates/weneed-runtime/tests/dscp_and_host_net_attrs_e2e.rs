#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![cfg(all(feature = "tun-tcp", feature = "experimental-vless-raw-async"))]

//! DSCP and host network attributes end-to-end tests:
//! 1. DSCP capture: TUN TCP and UDP IPv4/IPv6 packets stamped with DSCP=46
//!    match `route.rules` (`dscp: [46]`) while other DSCP values (10, 0) miss; `dscp: None`
//!    evaluates as `UNKNOWN` (does not match `dscp: [0]` or `dscp: [46]`). Also verifies
//!    UDP route-bucket caching separates packets carrying different DSCP markings.
//!    A rejected request must produce a matching ICMP Port Unreachable response.
//! 2. Host attributes (`wifiSsid`, `wifiBssid`, `networkIsExpensive`, `networkIsConstrained`, `networkType`):
//!    `set_host_network_attributes_override` and `clear_host_network_attributes_override`
//!    immediately drive BOTH `route.rules` and `dns.rules` (bypassing `HOST_ENV_CACHE_TTL`),
//!    and clearing gracefully falls back to native OS probing without panicking on Wi-Fi-less hosts.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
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

#[derive(Debug, Default)]
struct EchoStats {
    stop: AtomicBool,
    hits: AtomicUsize,
    replies: AtomicUsize,
    windows_connreset: AtomicUsize,
    failure: OnceLock<String>,
}

struct EchoUdpServer {
    socket: Arc<UdpSocket>,
    stats: Arc<EchoStats>,
    handle: Option<thread::JoinHandle<()>>,
}

impl EchoUdpServer {
    fn start(bind_ip: IpAddr) -> Self {
        let socket = Arc::new(UdpSocket::bind(SocketAddr::new(bind_ip, 0)).unwrap());
        // On Windows a datagram can be lost at the end of a timed recv_from;
        // keep polling non-blocking and wake the thread explicitly on stop.
        socket.set_nonblocking(true).unwrap();
        let sock = Arc::clone(&socket);
        let stats = Arc::new(EchoStats::default());
        let worker = Arc::clone(&stats);
        let (ready, started) = std::sync::mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            let mut buf = [0_u8; 2048];
            if ready.send(()).is_err() {
                return;
            }
            while !worker.stop.load(Ordering::Acquire) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        worker.hits.fetch_add(1, Ordering::AcqRel);
                        let sent = loop {
                            match sock.send_to(&buf[..n], peer) {
                                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                                other => break other,
                            }
                        };
                        if !matches!(sent, Ok(len) if len == n) {
                            let _ = worker
                                .failure
                                .set(format!("send_to({peer}, {n}): {sent:?}"));
                            break;
                        }
                        worker.replies.fetch_add(1, Ordering::Release);
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::park_timeout(Duration::from_millis(1));
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) if cfg!(windows) && err.raw_os_error() == Some(10054) => {
                        let replies = worker.replies.load(Ordering::Acquire);
                        let resets = worker.windows_connreset.load(Ordering::Acquire);
                        if replies > 0 && resets < replies {
                            worker.windows_connreset.fetch_add(1, Ordering::AcqRel);
                        } else {
                            let _ = worker.failure.set(format!(
                                "unexpected Windows WSAECONNRESET(10054): {err:?}, replies={replies}, resets={resets}"
                            ));
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = worker.failure.set(format!("recv_from: {err:?}"));
                        break;
                    }
                }
            }
        });
        let server = Self {
            socket,
            stats,
            handle: Some(handle),
        };
        started
            .recv_timeout(IO_BOUND)
            .expect("UDP echo worker did not start");
        server
    }

    fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    fn stop_and_join(&mut self) -> thread::Result<()> {
        self.stats.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            handle.join()
        } else {
            Ok(())
        }
    }

    fn finish_single_echo(&mut self) {
        // Stop sending before the core goes away, keeping the port bound during teardown.
        let joined = self.stop_and_join().is_ok();
        assert!(
            joined
                && self.stats.failure.get().is_none()
                && self.stats.hits.load(Ordering::Acquire) == 1
                && self.stats.replies.load(Ordering::Acquire) == 1,
            "expected one direct UDP exchange: joined={joined}, {:?}",
            self.stats
        );
    }
}

impl Drop for EchoUdpServer {
    fn drop(&mut self) {
        let _ = self.stop_and_join();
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

#[derive(Debug, Eq, PartialEq)]
enum TunUdpReply {
    Payload(Vec<u8>),
    PortUnreachable,
}

fn decode_tun_udp_reply(raw: &[u8], request: &UdpDatagram) -> io::Result<TunUdpReply> {
    let version = raw.first().map(|byte| byte >> 4);
    let icmp = matches!(version, Some(4)) && raw.get(9) == Some(&1)
        || matches!(version, Some(6)) && raw.get(6) == Some(&58);
    if icmp {
        // Ignore the outer hop limit, traffic class and IPv4 ID. Match the endpoints
        // and the complete ICMP message, including the quoted UDP tuple and payload.
        let expected = weneed_tun_tcp::encode_udp_port_unreachable_packet(
            request.source,
            request.destination,
            &request.payload,
            1500,
        )?;
        let matched = raw.len() == expected.len()
            && match version {
                Some(4) if request.source.is_ipv4() => {
                    raw[0] == 0x45
                        && raw[2..4] == expected[2..4]
                        && raw[20..22] == [3, 3]
                        && raw[12..] == expected[12..]
                }
                Some(6) if request.source.is_ipv6() => {
                    raw[4..7] == expected[4..7]
                        && raw[40..42] == [1, 4]
                        && raw[8..] == expected[8..]
                }
                _ => false,
            };
        if matched {
            return Ok(TunUdpReply::PortUnreachable);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected ICMP response: version={version:?}, bytes={}",
                raw.len()
            ),
        ));
    }
    let reply = weneed_tun_tcp::test_support::decode_udp_packet(raw, 1500).map_err(|err| {
        io::Error::new(
            err.kind(),
            format!("invalid TUN UDP frame ({} bytes): {err:?}", raw.len()),
        )
    })?;
    if reply.source != request.destination || reply.destination != request.source {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unexpected UDP endpoints: {} -> {}",
                reply.source, reply.destination
            ),
        ));
    }
    Ok(TunUdpReply::Payload(reply.payload))
}

#[derive(Debug)]
enum ExpectedUdp {
    Echo,
    DnsA(u16, Ipv4Addr),
    Reject,
}

struct TunUdpProbe<'a> {
    client: &'a mut MemoryPacketIo,
    core: &'a TunCore,
    echo: &'a EchoUdpServer,
}

impl TunUdpProbe<'_> {
    async fn exchange(
        &mut self,
        request: &UdpDatagram,
        dscp: u8,
        ecn: u8,
        deadline: Instant,
    ) -> io::Result<TunUdpReply> {
        let mut packet = weneed_tun_tcp::test_support::encode_udp_packet(request, 1500)?;
        stamp_ip_dscp(&mut packet, dscp, ecn);
        self.client.try_send(&packet)?;
        while Instant::now() < deadline {
            if let Some(raw) = self.client.try_recv()? {
                if Instant::now() >= deadline {
                    break;
                }
                return decode_tun_udp_reply(&raw, request);
            }
            if self
                .echo
                .handle
                .as_ref()
                .is_none_or(thread::JoinHandle::is_finished)
            {
                return Err(io::Error::other("UDP echo worker exited"));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    async fn check(
        &mut self,
        source: SocketAddr,
        destination: SocketAddr,
        payload: &[u8],
        dscp: u8,
        ecn: u8,
        expected: ExpectedUdp,
    ) {
        let request = UdpDatagram {
            source,
            destination,
            payload: payload.to_vec(),
        };
        let before = self.core.udp_snapshot();
        let hits_before = self.echo.stats.hits.load(Ordering::Acquire);
        let started = Instant::now();
        let deadline = started + IO_BOUND;
        let result = self.exchange(&request, dscp, ecn, deadline).await;
        let valid = match (&expected, &result) {
            (ExpectedUdp::Echo, Ok(TunUdpReply::Payload(bytes))) => bytes == payload,
            (ExpectedUdp::DnsA(txid, ip), Ok(TunUdpReply::Payload(bytes))) => {
                parse_dns_a_reply(bytes, *txid) == Some(*ip)
            }
            (ExpectedUdp::Reject, Ok(TunUdpReply::PortUnreachable)) => {
                // The stack can emit the error before the counter update is published.
                while self.core.udp_snapshot().blocked_datagrams == before.blocked_datagrams
                    && Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                let after = self.core.udp_snapshot();
                Instant::now() < deadline
                    && after.blocked_datagrams == before.blocked_datagrams + 1
                    && after.admitted_datagrams == before.admitted_datagrams
                    && self.echo.stats.hits.load(Ordering::Acquire) == hits_before
            }
            _ => false,
        };
        assert!(
            valid && self.echo.stats.failure.get().is_none(),
            "TUN {source} -> {destination}, DSCP={dscp}, ECN={ecn}, expected={expected:?}, \
             result={result:?}, elapsed={:?}, echo={:?}, UDP before={before:?}, after={:?}, \
             stack={:?}, drops={:?}, platform={:?}, DNS={:?}, core_finished={}",
            started.elapsed(),
            self.echo.stats,
            self.core.udp_snapshot(),
            self.core.stack_snapshot(),
            self.core.drop_diagnostics(),
            self.core.platform_report(),
            self.core.dns_report(),
            self.core.is_finished()
        );
    }
}

#[test]
fn tun_udp_rejections_must_quote_the_exact_datagram() {
    for (source, destination) in [
        ("10.250.0.2:45001", "127.0.0.1:20053"),
        ("[fd00:250::2]:45002", "[2001:db8::53]:53"),
    ] {
        let mut request = UdpDatagram {
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
            payload: b"probe".to_vec(),
        };
        let raw = weneed_tun_tcp::encode_udp_port_unreachable_packet(
            request.source,
            request.destination,
            &request.payload,
            1500,
        )
        .unwrap();
        assert_eq!(
            decode_tun_udp_reply(&raw, &request).unwrap(),
            TunUdpReply::PortUnreachable
        );
        assert!(decode_tun_udp_reply(&raw[..raw.len() - 1], &request).is_err());
        let mut wrong_code = raw.clone();
        wrong_code[if request.source.is_ipv4() { 21 } else { 41 }] ^= 1;
        assert!(decode_tun_udp_reply(&wrong_code, &request).is_err());
        let wrong_way = weneed_tun_tcp::test_support::encode_udp_packet(&request, 1500).unwrap();
        assert!(decode_tun_udp_reply(&wrong_way, &request).is_err());
        request.payload[0] ^= 1;
        assert!(decode_tun_udp_reply(&raw, &request).is_err());
        request.payload[0] ^= 1;
        request.source.set_port(45003);
        assert!(decode_tun_udp_reply(&raw, &request).is_err());
    }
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
    let mut udp_echo_v4 = EchoUdpServer::start(IpAddr::V4(Ipv4Addr::LOCALHOST));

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

            let mut probe = TunUdpProbe {
                client: &mut client_io,
                core: &core,
                echo: &udp_echo_v4,
            };
            let src4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 45001));
            probe
                .check(
                    src4,
                    udp_echo_v4.addr(),
                    b"dscp46-v4",
                    46,
                    0b11,
                    ExpectedUdp::Echo,
                )
                .await;

            // The same tuple with a different DSCP must not reuse the direct route.
            probe
                .check(
                    src4,
                    udp_echo_v4.addr(),
                    b"dscp10-v4",
                    10,
                    0,
                    ExpectedUdp::Reject,
                )
                .await;

            // IPv6 TUN UDP packet stamped with DSCP=46 (+ECN=2) -> matches dscp:[46] -> hijackDns.
            let src6 = SocketAddr::V6(SocketAddrV6::new(
                "fd00:250::2".parse().unwrap(),
                45002,
                0,
                0,
            ));
            let dst6_dns =
                SocketAddr::V6(SocketAddrV6::new("2001:db8::53".parse().unwrap(), 53, 0, 0));
            let q6_ok = build_dns_a_query(0x4601, "dscp-v6.example");
            probe
                .check(
                    src6,
                    dst6_dns,
                    &q6_ok,
                    46,
                    0b10,
                    ExpectedUdp::DnsA(0x4601, Ipv4Addr::new(203, 0, 113, 46)),
                )
                .await;

            let q6_miss = build_dns_a_query(0x4602, "dscp-v6.example");
            probe
                .check(src6, dst6_dns, &q6_miss, 0, 0, ExpectedUdp::Reject)
                .await;
            udp_echo_v4.finish_single_echo();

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

    let mut udp_echo = EchoUdpServer::start(IpAddr::V4(Ipv4Addr::LOCALHOST));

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
        let mut probe = TunUdpProbe {
            client: &mut client_io,
            core: &core,
            echo: &udp_echo,
        };

        // Phase A: Before host push (native probe on Wi-Fi-less host degrades gracefully) -> fallback-dns & route reject.
        let src_dns_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47001));
        let q_a = build_dns_a_query(0x5101, "phase-before.example");
        probe
            .check(
                src_dns_a,
                dns_dst,
                &q_a,
                0,
                0,
                ExpectedUdp::DnsA(0x5101, Ipv4Addr::new(203, 0, 113, 99)),
            )
            .await;

        let src_udp_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47101));
        probe
            .check(
                src_udp_a,
                udp_echo.addr(),
                b"before-push",
                0,
                0,
                ExpectedUdp::Reject,
            )
            .await;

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
        probe
            .check(
                src_dns_b,
                dns_dst,
                &q_b,
                0,
                0,
                ExpectedUdp::DnsA(0x5102, Ipv4Addr::new(203, 0, 113, 46)),
            )
            .await;

        let src_udp_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47102));
        probe
            .check(
                src_udp_b,
                udp_echo.addr(),
                b"after-push-ok",
                0,
                0,
                ExpectedUdp::Echo,
            )
            .await;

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
        probe
            .check(
                src_dns_c,
                dns_dst,
                &q_c,
                0,
                0,
                ExpectedUdp::DnsA(0x5103, Ipv4Addr::new(203, 0, 113, 99)),
            )
            .await;

        // Phase D: Clear override -> immediately reverts to native probe (fallback-dns & route reject).
        clear_host_network_attributes_override();
        let src_dns_d = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47004));
        let q_d = build_dns_a_query(0x5104, "phase-cleared.example");
        probe
            .check(
                src_dns_d,
                dns_dst,
                &q_d,
                0,
                0,
                ExpectedUdp::DnsA(0x5104, Ipv4Addr::new(203, 0, 113, 99)),
            )
            .await;

        let src_udp_d = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 250, 0, 2), 47104));
        probe
            .check(
                src_udp_d,
                udp_echo.addr(),
                b"after-clear",
                0,
                0,
                ExpectedUdp::Reject,
            )
            .await;
        udp_echo.finish_single_echo();

        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean);
    });
}
