// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io;
#[cfg(windows)]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
#[cfg(windows)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(windows)]
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::parse_native_config_json;
#[cfg(windows)]
use weneed_config_adapter::{NativeTunPlan, TunHostPlatform, parse_native_config_json_for_platform};
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery, Resolver};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
use weneed_tun_tcp::{MemoryPacketIo, PacketIo, TunTcpConfig, UdpDatagram};

use crate::tun_core::{PreparedTunCore, TunCore};
use crate::tun_udp::TunUdpConfig;
#[cfg(windows)]
use crate::{ConfiguredCoreInstanceBuilder, CoreInstanceBuilder, CorePrepareError};
use crate::{
    AllowAllSocketPolicy, CoreHostPolicy, GrpcCorePolicy, GrpcResponsePolicy, PlatformNetwork,
    PlatformNetworkCoverage, SocksHandshakePolicy, SocksListenerPolicy, SocksSessionPolicy,
};

const MTU: usize = 1500;
const BOUND: Duration = Duration::from_secs(12);

struct NoDns;
impl Resolver for NoDns {
    fn lookup(&self, _: &DomainName, _: ResolveQuery) -> Result<Vec<IpAddr>, ResolveError> {
        Err(ResolveError::failed("NoDns literal-only resolver"))
    }
}

fn permissive_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(10);
    let handshake = SocksHandshakePolicy::new(Duration::from_secs(6), poll).unwrap();
    let session = SocksSessionPolicy::new(handshake, Duration::from_secs(10), poll).unwrap();
    let listener = SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(4), session).unwrap();
    CoreHostPolicy::new(8, listener, poll, poll, Duration::from_secs(8))
        .unwrap()
        .with_grpc(GrpcCorePolicy {
            response: GrpcResponsePolicy::Strict,
            rpc_timeout: None,
            idle_retention: Duration::from_secs(10),
            max_connections: 1,
            max_streams_per_connection: 32,
        })
}

fn ipv4(addr: SocketAddr) -> SocketAddrV4 {
    match addr {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => panic!("expected IPv4 socket address"),
    }
}

async fn inject_udp(link: &mut MemoryPacketIo, datagram: &UdpDatagram) {
    let packet = encode_udp_packet(datagram, MTU).unwrap();
    tokio::time::timeout(BOUND, async {
        loop {
            match link.try_send(&packet) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(error) => panic!("packet injection failed: {error}"),
            }
        }
    })
    .await
    .unwrap();
}

async fn recv_udp(link: &mut MemoryPacketIo) -> UdpDatagram {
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

fn build_a_query(domain: &str, id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32 + domain.len());
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        pkt.push(u8::try_from(label.len()).unwrap());
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt
}

fn parse_a_response_ipv4s(pkt: &[u8], expected_id: u16) -> Vec<Ipv4Addr> {
    assert!(pkt.len() >= 12);
    assert_eq!(&pkt[..2], &expected_id.to_be_bytes());
    assert_eq!(pkt[3] & 0x0f, 0, "expected NOERROR DNS reply");
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for _ in 0..qdcount {
        while off < pkt.len() {
            let l = pkt[off];
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1;
            if l == 0 {
                break;
            }
            off += usize::from(l);
        }
        off += 4;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        while off < pkt.len() {
            let l = pkt[off];
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1;
            if l == 0 {
                break;
            }
            off += usize::from(l);
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]));
        let rdata = &pkt[off + 10..off + 10 + rdlen];
        if rtype == 1 && rdata.len() == 4 {
            out.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
        }
        off += 10 + rdlen;
    }
    out
}

fn spawn_mock_udp_dns_a_server(
    answer_ip: Ipv4Addr,
) -> (
    u16,
    Arc<AtomicUsize>,
    weneed_platform_net::test_support::SocketWorker,
) {
    let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = sock.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let worker = weneed_platform_net::test_support::serve_datagrams(
        "tun-dns",
        sock,
        move |socket, buf, peer| {
            let n = buf.len();
            if n < 12 {
                return Ok(());
            }
            hits_c.fetch_add(1, Ordering::AcqRel);
            let mut off = 12usize;
            while off < n {
                let l = buf[off];
                off += 1;
                if l == 0 {
                    break;
                }
                off += usize::from(l);
            }
            let q_end = (off + 4).min(n);
            let mut reply = Vec::with_capacity(q_end + 16);
            reply.extend_from_slice(&buf[..2]);
            reply.extend_from_slice(&[0x81, 0x80]);
            reply.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
            reply.extend_from_slice(&buf[12..q_end]);
            reply.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
            ]);
            reply.extend_from_slice(&answer_ip.octets());
            weneed_platform_net::test_support::send_datagram(socket, &reply, peer)
        },
    );
    (port, hits, worker)
}

async fn spawn_tcp_echo_server() -> (SocketAddrV4, CancellationToken) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = ipv4(listener.local_addr().unwrap());
    let stop = CancellationToken::new();
    let stop_c = stop.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = stop_c.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut s, _)) = accepted else { break; };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        while let Ok(n) = s.read(&mut buf).await {
                            if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });
    (addr, stop)
}

async fn spawn_udp_echo_server() -> (SocketAddrV4, CancellationToken) {
    let sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = ipv4(sock.local_addr().unwrap());
    let stop = CancellationToken::new();
    let stop_c = stop.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                biased;
                () = stop_c.cancelled() => break,
                res = sock.recv_from(&mut buf) => {
                    if let Ok((n, peer)) = res {
                        let _ = sock.send_to(&buf[..n], peer).await;
                    }
                }
            }
        }
    });
    (addr, stop)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end MemoryPacketIo native DNS hijack and TCP/UDP relay test"
)]
fn memory_packet_io_native_dns_hijack_and_tcp_udp_relay() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (dns_port, dns_hits, dns_worker) =
            spawn_mock_udp_dns_a_server(Ipv4Addr::new(127, 0, 0, 42));
        let (tcp_echo, tcp_stop) = spawn_tcp_echo_server().await;
        let (udp_echo, udp_stop) = spawn_udp_echo_server().await;

        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30"],
                    "mtu": 1500,
                    "stack": "weneed",
                    "route": {"autoRoute": false},
                    "dns": {"mode": "hijackOnly", "addresses": ["172.19.0.2"]}
                }
            }],
            "dns": {
                "resolvers": [{
                    "tag": "mock-udp",
                    "type": "udp",
                    "server": {"address": "127.0.0.1", "port": dns_port}
                }],
                "final": "mock-udp"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [{
                    "when": {"all": [
                        {"inbound": ["tun-in"]},
                        {"network": ["udp"]},
                        {"dstPort": [53]},
                        {"dstIp": ["8.8.8.8/32"]}
                    ]},
                    "action": {"type": "hijackDns"}
                }],
                "final": "direct"
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let (dev, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core: TunCore = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
        )
        .unwrap()
        .start_with_udp(dev, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .unwrap();

        let client_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 40001);
        let virtual_dns = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 53);
        let external_dns = SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53);

        // 1. Virtual +1 DNS hijack (`dns.mode = "native"`)
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: client_src.into(),
                destination: virtual_dns.into(),
                payload: build_a_query("tun-mem.test", 0x51a1),
            },
        )
        .await;
        let rep1 = recv_udp(&mut app).await;
        assert_eq!(rep1.source, std::net::SocketAddr::V4(virtual_dns));
        assert_eq!(
            parse_a_response_ipv4s(&rep1.payload, 0x51a1),
            vec![Ipv4Addr::new(127, 0, 0, 42)]
        );

        // 2. External DNS IP hijack via `route.rules` (`hijackDns`)
        let client_src2 = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 40002);
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: client_src2.into(),
                destination: external_dns.into(),
                payload: build_a_query("tun-ext.test", 0x51a2),
            },
        )
        .await;
        let rep2 = recv_udp(&mut app).await;
        assert_eq!(rep2.source, std::net::SocketAddr::V4(external_dns));
        assert_eq!(
            parse_a_response_ipv4s(&rep2.payload, 0x51a2),
            vec![Ipv4Addr::new(127, 0, 0, 42)]
        );
        assert!(dns_hits.load(Ordering::Acquire) >= 2);

        // 3. UDP datagram relay over MemoryPacketIo
        let udp_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 40003);
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: udp_src.into(),
                destination: udp_echo.into(),
                payload: b"tun-stack-udp-echo".to_vec(),
            },
        )
        .await;
        let udp_rep = recv_udp(&mut app).await;
        assert_eq!(udp_rep.destination, std::net::SocketAddr::V4(udp_src));
        assert_eq!(udp_rep.payload, b"tun-stack-udp-echo");

        // 4. TCP relay over MemoryPacketIo
        let (tcp_owner, mut stream, _) = spawn_client(
            app,
            TunTcpConfig::default(),
            SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 40004),
            tcp_echo,
        )
        .unwrap();
        stream.write_all(b"tun-stack-tcp-echo").await.unwrap();
        stream.flush().await.unwrap();
        let mut tbuf = [0u8; 18];
        stream.read_exact(&mut tbuf).await.unwrap();
        assert_eq!(&tbuf, b"tun-stack-tcp-echo");

        drop(stream);
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        tcp_owner.stop().await.unwrap();
        dns_worker.finish().unwrap();
        tcp_stop.cancel();
        udp_stop.cancel();
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end MemoryPacketIo FakeIP lease and reverse-routing test"
)]
fn memory_packet_io_fakeip_lease_and_reverse_routing() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (tcp_echo, tcp_stop) = spawn_tcp_echo_server().await;
        let socks_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let seen_domains: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen_domains);
        let socks_stop = CancellationToken::new();
        let socks_stop_c = socks_stop.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = socks_stop_c.cancelled() => break,
                    accepted = socks_listener.accept() => {
                        let Ok((mut client, _)) = accepted else { break; };
                        let seen = Arc::clone(&seen_c);
                        tokio::spawn(async move {
                            let mut hdr = [0u8; 2];
                            if client.read_exact(&mut hdr).await.is_err() {
                                return;
                            }
                            let mut methods = vec![0u8; usize::from(hdr[1])];
                            if client.read_exact(&mut methods).await.is_err() {
                                return;
                            }
                            if client.write_all(&[0x05, 0x00]).await.is_err() {
                                return;
                            }
                            let mut req = [0u8; 4];
                            if client.read_exact(&mut req).await.is_err() {
                                return;
                            }
                            if req[3] == 0x03 {
                                let mut dlen = [0u8; 1];
                                if client.read_exact(&mut dlen).await.is_err() {
                                    return;
                                }
                                let mut dbuf = vec![0u8; usize::from(dlen[0])];
                                if client.read_exact(&mut dbuf).await.is_err() {
                                    return;
                                }
                                let mut pbuf = [0u8; 2];
                                if client.read_exact(&mut pbuf).await.is_err() {
                                    return;
                                }
                                seen.lock().unwrap().push(String::from_utf8_lossy(&dbuf).into_owned());
                                if let Ok(mut upstream) = tokio::net::TcpStream::connect(tcp_echo).await {
                                    let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                                }
                            }
                        });
                    }
                }
            }
        });

        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30"],
                    "mtu": 1500,
                    "stack": "weneed",
                    "route": {"autoRoute": false},
                    "dns": {"mode": "hijackOnly", "addresses": ["172.19.0.2"]}
                }
            }],
            "dns": {
                "resolvers": [
                    {
                        "tag": "fake",
                        "type": "fakeIp",
                        "settings": {
                            "ipv4Range": "198.18.0.0/24",
                            "maxEntries": 16,
                            "ttlSecs": 30
                        }
                    },
                    {
                        "tag": "real",
                        "type": "hosts",
                        "settings": {"entries": {"real.test": ["127.0.0.10"]}}
                    }
                ],
                "rules": [
                    {"when": {"domainSuffix": ["fake.test"]}, "action": {"type": "route", "resolver": "fake"}}
                ],
                "final": "real"
            },
            "outbound": [
                {
                    "tag": "socks-out",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": socks_port},
                    "settings": {"udpRelay": false}
                },
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [
                    {"when": {"domainSuffix": ["fake.test"]}, "action": {"type": "route", "outbound": "socks-out"}},
                    {"when": {"dstIp": ["198.18.0.0/24"]}, "action": {"type": "reject"}}
                ],
                "final": "direct"
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let (dev, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
        )
        .unwrap()
        .start_with_udp(dev, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .unwrap();

        let src_dns = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 41001);
        let dst_dns = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 53);
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: src_dns.into(),
                destination: dst_dns.into(),
                payload: build_a_query("app.fake.test", 0x62a1),
            },
        )
        .await;
        let rep = recv_udp(&mut app).await;
        let ips = parse_a_response_ipv4s(&rep.payload, 0x62a1);
        assert_eq!(ips.len(), 1);
        let fake_ip = ips[0];
        assert_eq!(fake_ip.octets()[..2], [198, 18]);

        let (tcp_owner, mut stream, _) = spawn_client(
            app,
            TunTcpConfig::default(),
            SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 41002),
            SocketAddrV4::new(fake_ip, tcp_echo.port()),
        )
        .unwrap();
        stream.write_all(b"fakeip-rev").await.unwrap();
        stream.flush().await.unwrap();
        let mut rbuf = [0u8; 10];
        stream.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf, b"fakeip-rev");
        assert!(seen_domains.lock().unwrap().iter().any(|d| d == "app.fake.test"));

        drop(stream);
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        tcp_owner.stop().await.unwrap();
        socks_stop.cancel();
        tcp_stop.cancel();
    });
}

#[test]
fn memory_packet_io_dns_disabled_udp_disabled_and_tcp_hijack() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30"],
                    "mtu": 1500,
                    "stack": "smoltcp",
                    "udpEnabled": false,
                    "route": {"autoRoute": false},
                    "dns": {"mode": "disabled"}
                }
            }],
            "dns": {
                "resolvers": [{
                    "tag": "hosts",
                    "type": "hosts",
                    "settings": {"entries": {"tcp-dns.test": ["127.0.0.53"]}}
                }],
                "final": "hosts"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {
                "rules": [{
                    "when": {"all": [
                        {"inbound": ["tun-in"]},
                        {"network": ["tcp"]},
                        {"dstPort": [53]}
                    ]},
                    "action": {"type": "hijackDns"}
                }],
                "final": "direct"
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let (dev, app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
        )
        .unwrap()
        .start_with_udp(dev, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .unwrap();

        let (tcp_owner, mut stream, _) = spawn_client(
            app,
            TunTcpConfig::default(),
            SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 42001),
            SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 53),
        )
        .unwrap();
        let query = build_a_query("tcp-dns.test", 0x73a1);
        let qlen = u16::try_from(query.len()).unwrap().to_be_bytes();
        stream.write_all(&qlen).await.unwrap();
        stream.write_all(&query).await.unwrap();
        stream.flush().await.unwrap();
        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await.unwrap();
        let rlen = usize::from(u16::from_be_bytes(rlen_buf));
        let mut rbuf = vec![0u8; rlen];
        stream.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(
            parse_a_response_ipv4s(&rbuf, 0x73a1),
            vec![Ipv4Addr::new(127, 0, 0, 53)]
        );

        drop(stream);
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        tcp_owner.stop().await.unwrap();
    });
}

#[cfg(windows)]
#[test]
fn windows_tun_aliases_fail_at_configuration_and_native_admission() {
    let document = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "tun-a", "protocol": "tun", "settings": {"interfaceName": "WeneedDup", "address": ["172.19.0.1/30"], "dns": {"mode": "disabled"}}},
            {"tag": "tun-b", "protocol": "tun", "settings": {"interfaceName": "weneeddup", "address": ["172.19.1.1/30"], "dns": {"mode": "disabled"}}}
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let text = document.to_string();
    let error = parse_native_config_json_for_platform(&text, None, TunHostPlatform::Windows)
        .expect_err("case-insensitive aliases must fail at configuration time");
    assert_eq!(error.path(), "$.inbound");
    assert!(
        matches!(error.kind(), weneed_config_adapter::ConfigErrorKind::InvalidValue { reason }
            if reason.contains("duplicate TUN interfaceName")),
        "{error:?}"
    );

    // A plan compiled under byte-sensitive naming can still reach a Windows host.
    // The native preflight must reject the aliases independently of the parser.
    let portable = parse_native_config_json_for_platform(&text, None, TunHostPlatform::Linux)
        .expect("the two names are distinct under Linux rules");
    let missing = std::env::current_exe()
        .expect("running test binary")
        .join("unreachable.dll");
    let failure = CoreInstanceBuilder::new(portable, NoDns, FirstAddress, permissive_platform(), test_policy())
        .with_windows_system_tun(crate::WindowsSystemTunOptions::new().with_wintun_dll_path(missing))
        .prepare()
        .expect_err("aliases must not reach DLL validation");
    assert!(
        matches!(failure, CorePrepareError::WindowsTun(reason) if reason.contains("interfaceName")),
        "{failure:?}"
    );
}

#[cfg(windows)]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Windows TUN prepare and fail-closed validation matrix test"
)]
fn host_safe_windows_tun_prepare_and_fail_closed_matrix() {
    struct TempFileGuard(PathBuf);
    impl Drop for TempFileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dummy_dll = std::env::temp_dir().join(format!(
        "weneed-dummy-wintun-{}-{nanos}.dll",
        std::process::id()
    ));
    std::fs::write(&dummy_dll, b"stub-not-loaded").unwrap();
    let _guard = TempFileGuard(dummy_dll.clone());

    let valid_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["172.19.0.1/30"],
                "mtu": 1500,
                "stack": "weneed",
                "route": {
                    "autoRoute": true,
                    "autoDetectInterface": true,
                    "includeAddresses": ["198.51.100.0/24"]
                },
                "dns": {"mode": "native"},
                "platform": {
                    "httpProxy": {"enabled": true, "address": "127.0.0.1", "port": 18080}
                }
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.10"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json_for_platform(
        &valid_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let plan2 = parse_native_config_json_for_platform(
        &valid_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();

    // 1. Omitting with_windows_system_tun must still return ExternalTunPacketChannelRequired.
    let err_no_opt = ConfiguredCoreInstanceBuilder::new(
        plan2,
        FirstAddress,
        permissive_platform(),
        test_policy(),
    )
    .prepare()
    .unwrap_err();
    assert_eq!(err_no_opt, CorePrepareError::ExternalTunPacketChannelRequired);

    // 2. Host-safe prepare() with dummy regular DLL validates metadata/dry-run without mutating adapters.
    let before = weneed_windows_tun::adapter_snapshot().unwrap();
    let opts = crate::WindowsSystemTunOptions::new().with_wintun_dll_path(&dummy_dll);
    let prepared = ConfiguredCoreInstanceBuilder::new(
        plan,
        FirstAddress,
        permissive_platform(),
        test_policy(),
    )
    .with_windows_system_tun(opts.clone())
    .prepare()
    .unwrap();
    drop(prepared);
    let after = weneed_windows_tun::adapter_snapshot().unwrap();
    assert_eq!(before, after);

    // 3. Also test CoreInstanceBuilder (no ConfiguredDns) path.
    let no_dns_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["172.19.0.1/30"],
                "mtu": 1500,
                "stack": "smoltcp",
                "route": {"autoRoute": false},
                "dns": {"mode": "disabled"}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let no_dns_plan = parse_native_config_json_for_platform(
        &no_dns_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let prepared_no_dns = CoreInstanceBuilder::new(
        no_dns_plan,
        NoDns,
        FirstAddress,
        permissive_platform(),
        test_policy(),
    )
    .with_windows_system_tun(opts.clone())
    .prepare()
    .unwrap();
    drop(prepared_no_dns);

    // 4. Missing DLL fails closed.
    let missing_opts = crate::WindowsSystemTunOptions::new()
        .with_wintun_dll_path(dummy_dll.with_file_name("definitely-missing-wintun.dll"));
    let missing_plan = parse_native_config_json_for_platform(
        &no_dns_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    assert!(matches!(
        CoreInstanceBuilder::new(
            missing_plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
        )
        .with_windows_system_tun(missing_opts)
        .prepare()
        .unwrap_err(),
        CorePrepareError::WindowsTun(_)
    ));

    // 5. Newly supported Windows IPv4 TUN features succeed inside prepare().
    for good_cfg in [
        // weneed stack on /30
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {"address": ["172.19.0.1/30"], "stack": "weneed", "dns": {"mode": "disabled"}}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // wfpBlockLeak with native DNS
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/30"],
                "route": {"autoRoute": true, "autoDetectInterface": true},
                "dns": {"mode": "native"},
                "platform": {"windows": {"wfpBlockLeak": ["icmp", "dns", "allExceptLan"]}}
            }}],
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.10"]}}}],
                "final": "local"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // route.loopbackAddresses (IPv4)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/29"],
                "route": {"loopbackAddresses": ["172.19.0.5"]},
                "dns": {"mode": "disabled"}
            }}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // route.includeRuleSets + excludeRuleSets (pure IP)
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "ruleSets": [
                {"tag": "ip-inc", "type": "inline", "settings": {"rules": [{"ip": ["198.51.100.0/24"]}]}},
                {"tag": "ip-exc", "type": "inline", "settings": {"rules": [{"ip": ["198.51.100.128/25"]}]}}
            ],
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/30"],
                "route": {"autoRoute": true, "includeRuleSets": ["ip-inc"], "excludeRuleSets": ["ip-exc"]},
                "dns": {"mode": "disabled"}
            }}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // dual-TUN non-overlapping IPv4 subnets & unique interfaceName
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "tun-a", "protocol": "tun", "settings": {
                    "interfaceName": "WeneedDualA",
                    "address": ["172.19.0.1/30"],
                    "stack": "weneed",
                    "route": {"autoRoute": false},
                    "dns": {"mode": "disabled"}
                }},
                {"tag": "tun-b", "protocol": "tun", "settings": {
                    "interfaceName": "WeneedDualB",
                    "address": ["172.19.1.1/30"],
                    "stack": "smoltcp",
                    "route": {"autoRoute": false},
                    "dns": {"mode": "disabled"}
                }}
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
    ] {
        let good_plan = parse_native_config_json_for_platform(
            &good_cfg.to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .unwrap();
        let has_dns = good_plan.dns().is_some();
        let res = if has_dns {
            ConfiguredCoreInstanceBuilder::new(
                good_plan,
                FirstAddress,
                permissive_platform(),
                test_policy(),
            )
            .with_windows_system_tun(opts.clone())
            .prepare()
        } else {
            CoreInstanceBuilder::new(
                good_plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
            )
            .with_windows_system_tun(opts.clone())
            .prepare()
        };
        assert!(res.is_ok(), "expected prepare() to succeed for {good_cfg}: {:?}", res.err());
    }

    // 6. Dual-stack IPv6 features succeed inside prepare() (including co-hosted standalone inbounds),
    // retired stacks ("system", "mixed", "gvisor") fail closed at parse time, and
    // mismatched family includeAddresses and overlapping subnets fail during host preparation.
    for good_dual_cfg in [
        // Dual-stack IPv4 + IPv6 address
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {"address": ["172.19.0.1/30", "fd00::1/126"], "dns": {"mode": "disabled"}}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // IPv6 wfpBlockLeak CIDR
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/30"],
                "route": {"autoRoute": true, "autoDetectInterface": true},
                "dns": {"mode": "native"},
                "platform": {"windows": {"wfpBlockLeak": ["[::/0]:icmp"]}}
            }}],
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.10"]}}}],
                "final": "local"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // IPv6 route.loopbackAddresses
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/30", "fd00::1/126"],
                "route": {"loopbackAddresses": ["fd00::2"]},
                "dns": {"mode": "disabled"}
            }}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
    ] {
        let ok_plan = parse_native_config_json_for_platform(
            &good_dual_cfg.to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .unwrap();
        let has_dns = ok_plan.dns().is_some();
        let res = if has_dns {
            ConfiguredCoreInstanceBuilder::new(
                ok_plan,
                FirstAddress,
                permissive_platform(),
                test_policy(),
            )
            .with_windows_system_tun(opts.clone())
            .prepare()
        } else {
            CoreInstanceBuilder::new(
                ok_plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
            )
            .with_windows_system_tun(opts.clone())
            .prepare()
        };
        assert!(res.is_ok(), "expected dual-stack prepare() to succeed for {good_dual_cfg}: {:?}", res.err());
    }

    for retired_stack in ["system", "mixed", "gvisor"] {
        let retired_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {"address": ["172.19.0.1/30"], "stack": retired_stack, "dns": {"mode": "disabled"}}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(
            parse_native_config_json_for_platform(
                &retired_cfg.to_string(),
                None,
                TunHostPlatform::Windows,
            )
            .is_err(),
            "retired stack `{retired_stack}` must fail closed at parse time"
        );
    }

    for bad_cfg in [
        // IPv6 includeAddresses on an IPv4-only TUN
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": {
                "address": ["172.19.0.1/30"],
                "route": {"autoRoute": true, "autoDetectInterface": true, "includeAddresses": ["2001:db8::/32"]},
                "dns": {"mode": "disabled"}
            }}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
        // overlapping IPv4 subnets across TUNs
        json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {"tag": "tun-a", "protocol": "tun", "settings": {"address": ["172.19.0.1/29"], "dns": {"mode": "disabled"}}},
                {"tag": "tun-b", "protocol": "tun", "settings": {"address": ["172.19.0.5/30"], "dns": {"mode": "disabled"}}}
            ],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        }),
    ] {
        let bad_plan = parse_native_config_json_for_platform(
            &bad_cfg.to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .expect("well-formed plan requiring Windows host validation");
        let has_dns = bad_plan.dns().is_some();
        let err = if has_dns {
            ConfiguredCoreInstanceBuilder::new(
                bad_plan,
                FirstAddress,
                permissive_platform(),
                test_policy(),
            )
            .with_windows_system_tun(opts.clone())
            .prepare()
            .unwrap_err()
        } else {
            CoreInstanceBuilder::new(
                bad_plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
            )
            .with_windows_system_tun(opts.clone())
            .prepare()
            .unwrap_err()
        };
        assert!(
            matches!(err, CorePrepareError::WindowsTun(_)),
            "expected WindowsTun fail-closed error for {bad_cfg}, got {err:?}"
        );
    }

    // 7. Co-hosted standalone proxy inbound prepares cleanly under Windows system TUN and surfaces planned listener_addrs.
    let cohost_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {"tag": "tun-in", "protocol": "tun", "settings": {"address": ["172.19.0.1/30"], "dns": {"mode": "disabled"}}},
            {"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 18999}, "settings": {"udpRelay": false}}
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let cohost_plan = parse_native_config_json_for_platform(
        &cohost_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let prepared_cohost = CoreInstanceBuilder::new(
        cohost_plan,
        NoDns,
        FirstAddress,
        permissive_platform(),
        test_policy(),
    )
    .with_windows_system_tun(opts.clone())
    .prepare()
    .expect("co-hosted standalone inbound prepares cleanly");
    assert_eq!(
        prepared_cohost.listener_addrs(),
        &[SocketAddr::from(([127, 0, 0, 1], 18999))]
    );
    drop(prepared_cohost);
}

#[cfg(windows)]
#[test]
fn compute_windows_tun_ipv4_routes_matrix() {
    fn parse_tun(settings: &serde_json::Value) -> NativeTunPlan {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": settings}],
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
                "final": "local"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Windows)
            .unwrap()
            .tun()
            .unwrap()
            .clone()
    }

    // 1. Default catch-all split + native +1 DNS /32
    let t1 = parse_tun(&json!({
        "address": ["172.19.0.1/30"],
        "route": {"autoRoute": true, "autoDetectInterface": true},
        "dns": {"mode": "native"}
    }));
    assert_eq!(
        crate::windows_wintun_runtime::compute_windows_tun_ipv4_routes(&t1).unwrap(),
        vec!["0.0.0.0/1", "128.0.0.0/1", "172.19.0.2/32"]
    );

    // 2. Narrow include minus exclude + connected/own/broadcast/multicast filtering
    let t2 = parse_tun(&json!({
        "address": ["172.19.0.1/30"],
        "route": {
            "autoRoute": true,
            "autoDetectInterface": true,
            "includeAddresses": ["198.51.100.0/24", "172.19.0.0/30", "172.19.0.1/32", "172.19.0.3/32", "224.0.0.0/4", "255.255.255.255/32"],
            "excludeAddresses": ["198.51.100.128/25"]
        },
        "dns": {"mode": "native"}
    }));
    assert_eq!(
        crate::windows_wintun_runtime::compute_windows_tun_ipv4_routes(&t2).unwrap(),
        vec!["198.51.100.0/25", "172.19.0.2/32"]
    );

    // 3. autoRoute = false produces empty route set
    let t3 = parse_tun(&json!({
        "address": ["172.19.0.1/30"],
        "route": {"autoRoute": false},
        "dns": {"mode": "disabled"}
    }));
    let routes = crate::windows_wintun_runtime::compute_windows_tun_ipv4_routes(&t3).unwrap();
    assert!(
        routes.is_empty(),
        "expected empty routes when autoRoute=false, got: {routes:?}"
    );
}

#[cfg(windows)]
#[test]
fn windows_tun_rule_set_routes_and_live_dns_encroachment() {
    use weneed_config_adapter::TunRouteRuleSetSource;
    use weneed_routing_core::{Condition, IpInterval};
    use crate::windows_wintun_runtime::{
        TunRouteComputeError, compute_windows_tun_ipv4_routes_materialized,
    };

    struct DirGuard(PathBuf);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("weneed-tun-186-rs-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let _guard = DirGuard(dir.clone());

    let inc_path = dir.join("inc.txt");
    let exc_path = dir.join("exc.txt");
    std::fs::write(&inc_path, "198.51.100.0/24\n").unwrap();
    std::fs::write(&exc_path, "198.51.100.128/25\n").unwrap();

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [
            {"tag": "inc-rs", "type": "local", "settings": {"path": "inc.txt", "format": "textIp", "autoReload": true}},
            {"tag": "exc-rs", "type": "local", "settings": {"path": "exc.txt", "format": "textIp", "autoReload": true}}
        ],
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["172.19.0.1/30"],
                "route": {
                    "autoRoute": true,
                    "autoDetectInterface": true,
                    "includeRuleSets": ["inc-rs"],
                    "excludeRuleSets": ["exc-rs"]
                },
                "dns": {"mode": "native"}
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });

    let plan = parse_native_config_json_for_platform(
        &cfg.to_string(),
        Some(&dir),
        TunHostPlatform::Windows,
    )
    .unwrap();
    let tun = plan.tun().unwrap();
    assert_eq!(
        compute_windows_tun_ipv4_routes_materialized(tun).unwrap(),
        vec!["198.51.100.0/25", "172.19.0.2/32"]
    );

    // Simulating a live reload of excludeRuleSets encroaching published DNS (172.19.0.2) must fail closed.
    let TunRouteRuleSetSource::Live { live, .. } = &tun.route().exclude_rule_set_sources()[0] else {
        panic!("expected live exclude rule set source");
    };
    let dns_overlap = IpInterval::new(
        IpAddr::V4(Ipv4Addr::new(172, 19, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(172, 19, 0, 255)),
    )
    .unwrap();
    live.commit(Arc::new(Condition::TargetIp(Box::from([dns_overlap]))));
    let err = compute_windows_tun_ipv4_routes_materialized(tun).unwrap_err();
    assert_eq!(
        err,
        TunRouteComputeError::PublishedDnsEncroached {
            tag: "exc-rs".to_owned(),
            ip: IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)),
        }
    );
}

#[cfg(windows)]
#[test]
fn convert_windows_wfp_rules_and_ipv6_support() {
    use weneed_windows_tun::wfp::{
        WfpIpPrefix, WfpIpv4Prefix, WfpIpv6Prefix, WfpLeakRule, WfpLeakRuleKind,
    };
    use crate::windows_wintun_runtime::convert_windows_wfp_rules;

    let ok_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["172.19.0.1/30"],
                "route": {"autoRoute": true, "autoDetectInterface": true},
                "dns": {"mode": "native"},
                "platform": {"windows": {"wfpBlockLeak": [
                    "dns",
                    "winDnsClient",
                    "misconfigTun",
                    "all",
                    "allExceptLan",
                    "icmp",
                    "tcp/80-443",
                    "198.51.100.0/24:udp/53",
                    "53"
                ]}}
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json_for_platform(
        &ok_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let converted = convert_windows_wfp_rules(plan.tun().unwrap().wfp_block_leak()).unwrap();
    assert!(converted.contains(&WfpLeakRule {
        kind: WfpLeakRuleKind::All,
        prefix: None,
    }));
    assert!(converted.contains(&WfpLeakRule {
        kind: WfpLeakRuleKind::Tcp { ports: Some((80, 443)) },
        prefix: None,
    }));
    assert!(converted.contains(&WfpLeakRule {
        kind: WfpLeakRuleKind::Udp { ports: Some((53, 53)) },
        prefix: Some(WfpIpPrefix::V4(WfpIpv4Prefix {
            addr: Ipv4Addr::new(198, 51, 100, 0),
            prefix_len: 24,
        })),
    }));

    let v6_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "route": {"autoRoute": true, "autoDetectInterface": true},
                "dns": {"mode": "native"},
                "platform": {"windows": {"wfpBlockLeak": ["[::/0]:icmp", "[2001:db8::/32]:tcp/443"]}}
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let v6_plan = parse_native_config_json_for_platform(
        &v6_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    let v6_rules = convert_windows_wfp_rules(v6_plan.tun().unwrap().wfp_block_leak()).unwrap();
    assert!(v6_rules.contains(&WfpLeakRule {
        kind: WfpLeakRuleKind::Icmp,
        prefix: Some(WfpIpPrefix::V6(WfpIpv6Prefix {
            addr: Ipv6Addr::UNSPECIFIED,
            prefix_len: 0,
        })),
    }));
    assert!(v6_rules.contains(&WfpLeakRule {
        kind: WfpLeakRuleKind::Tcp { ports: Some((443, 443)) },
        prefix: Some(WfpIpPrefix::V6(WfpIpv6Prefix {
            addr: "2001:db8::".parse().unwrap(),
            prefix_len: 32,
        })),
    }));
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end multi-TUN routing and loopback reflection integration test"
)]
fn multi_tun_routing_and_loopback_reflection() {
    use crate::tun_core::TunDeviceRuntimeSpec;
    use crate::tun_dns::TunDnsConfig;

    #[allow(
        clippy::too_many_lines,
        reason = "mock dual TCP/UDP SOCKS5 server for multi-TUN routing test"
    )]
    async fn spawn_mock_socks5_dual_server(
        tcp_target: SocketAddrV4,
        udp_target: SocketAddrV4,
    ) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>, CancellationToken) {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let tcp_hits = Arc::new(AtomicUsize::new(0));
        let udp_hits = Arc::new(AtomicUsize::new(0));
        let tcp_hits_c = Arc::clone(&tcp_hits);
        let udp_hits_c = Arc::clone(&udp_hits);
        let stop = CancellationToken::new();
        let stop_c = stop.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = stop_c.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((mut client, _)) = accepted else { break; };
                        let th = Arc::clone(&tcp_hits_c);
                        let uh = Arc::clone(&udp_hits_c);
                        tokio::spawn(async move {
                            let mut hdr = [0u8; 2];
                            if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 {
                                return;
                            }
                            let mut methods = vec![0u8; usize::from(hdr[1])];
                            if client.read_exact(&mut methods).await.is_err() {
                                return;
                            }
                            if client.write_all(&[0x05, 0x00]).await.is_err() {
                                return;
                            }
                            let mut req = [0u8; 4];
                            if client.read_exact(&mut req).await.is_err() {
                                return;
                            }
                            match req[3] {
                                0x01 => {
                                    let mut skip = [0u8; 6];
                                    if client.read_exact(&mut skip).await.is_err() {
                                        return;
                                    }
                                }
                                0x03 => {
                                    let mut len = [0u8; 1];
                                    if client.read_exact(&mut len).await.is_err() {
                                        return;
                                    }
                                    let mut skip = vec![0u8; usize::from(len[0]) + 2];
                                    if client.read_exact(&mut skip).await.is_err() {
                                        return;
                                    }
                                }
                                _ => return,
                            }
                            if req[1] == 0x01 {
                                th.fetch_add(1, Ordering::AcqRel);
                                if let Ok(mut upstream) = tokio::net::TcpStream::connect(tcp_target).await {
                                    let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                                }
                            } else if req[1] == 0x03 {
                                uh.fetch_add(1, Ordering::AcqRel);
                                let Ok(relay) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                                    return;
                                };
                                let rport = relay.local_addr().unwrap().port();
                                let mut rep = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                                rep[8..10].copy_from_slice(&rport.to_be_bytes());
                                if client.write_all(&rep).await.is_err() {
                                    return;
                                }
                                let mut client_udp = None;
                                let mut buf = [0u8; 2048];
                                let mut tcp_hold = [0u8; 16];
                                loop {
                                    tokio::select! {
                                        read = client.read(&mut tcp_hold) => {
                                            if !matches!(read, Ok(n) if n > 0) {
                                                break;
                                            }
                                        }
                                        recv = relay.recv_from(&mut buf) => {
                                            let Ok((n, from)) = recv else { break; };
                                            if from == SocketAddr::V4(udp_target) {
                                                if let Some(dest) = client_udp {
                                                    let mut pkt = Vec::with_capacity(10 + n);
                                                    pkt.extend_from_slice(&[0, 0, 0, 1]);
                                                    pkt.extend_from_slice(&udp_target.ip().octets());
                                                    pkt.extend_from_slice(&udp_target.port().to_be_bytes());
                                                    pkt.extend_from_slice(&buf[..n]);
                                                    let _ = relay.send_to(&pkt, dest).await;
                                                }
                                            } else if n >= 10 && buf[3] == 1 {
                                                client_udp = Some(from);
                                                let _ = relay.send_to(&buf[10..n], udp_target).await;
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
        (port, tcp_hits, udp_hits, stop)
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (tcp_echo, tcp_stop) = spawn_tcp_echo_server().await;
        let (udp_echo, udp_stop) = spawn_udp_echo_server().await;
        let (primary_socks_port, tcp_a, udp_a, stop_a) =
            spawn_mock_socks5_dual_server(tcp_echo, udp_echo).await;
        let (secondary_socks_port, tcp_b, udp_b, stop_b) =
            spawn_mock_socks5_dual_server(tcp_echo, udp_echo).await;

        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [
                {
                    "tag": "tun-a",
                    "protocol": "tun",
                    "settings": {
                        "address": ["172.19.0.1/29"],
                        "mtu": 1500,
                        "stack": "weneed",
                        "route": {"autoRoute": false, "loopbackAddresses": ["172.19.0.5"]},
                        "dns": {"mode": "disabled"}
                    }
                },
                {
                    "tag": "tun-b",
                    "protocol": "tun",
                    "settings": {
                        "address": ["172.19.1.1/30"],
                        "mtu": 1500,
                        "stack": "smoltcp",
                        "route": {"autoRoute": false},
                        "dns": {"mode": "disabled"}
                    }
                }
            ],
            "outbound": [
                {"tag": "socks-a", "protocol": "socks", "server": {"address": "127.0.0.1", "port": primary_socks_port}, "settings": {"udpRelay": true}},
                {"tag": "socks-b", "protocol": "socks", "server": {"address": "127.0.0.1", "port": secondary_socks_port}, "settings": {"udpRelay": true}}
            ],
            "route": {
                "rules": [
                    {"when": {"inbound": ["tun-a"]}, "action": {"type": "route", "outbound": "socks-a"}},
                    {"when": {"inbound": ["tun-b"]}, "action": {"type": "route", "outbound": "socks-b"}}
                ],
                "final": "socks-a"
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        assert_eq!(plan.tuns().len(), 2);

        let (dev_a, mut app_a) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let (dev_b, mut app_b) = MemoryPacketIo::pair(MTU, 64).unwrap();

        let specs = vec![
            TunDeviceRuntimeSpec {
                io: Box::new(dev_a),
                tun: plan.tuns()[0].clone(),
                tcp_config: TunTcpConfig {
                    loopback_ipv4: vec![Ipv4Addr::new(172, 19, 0, 5)],
                    ..TunTcpConfig::default()
                },
                udp_config: TunUdpConfig::default(),
                dns_config: TunDnsConfig::default(),
            },
            TunDeviceRuntimeSpec {
                io: Box::new(dev_b),
                tun: plan.tuns()[1].clone(),
                tcp_config: TunTcpConfig::default(),
                udp_config: TunUdpConfig::default(),
                dns_config: TunDnsConfig::default(),
            },
        ];

        let core: TunCore = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
        )
        .unwrap()
        .start_multi_tun(specs)
        .await
        .unwrap();
        assert_eq!(core.device_stack_snapshots().len(), 2);

        // 1. Loopback packet reflection on tun-a (src=172.19.0.1 -> dst=172.19.0.5)
        let lb_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 45000);
        let lb_dst = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 5), 9000);
        inject_udp(
            &mut app_a,
            &UdpDatagram {
                source: lb_src.into(),
                destination: lb_dst.into(),
                payload: b"loopback-reflect-ok".to_vec(),
            },
        )
        .await;
        let reflected = recv_udp(&mut app_a).await;
        assert_eq!(
            reflected.source,
            std::net::SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 5), 45000))
        );
        assert_eq!(
            reflected.destination,
            std::net::SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 9000))
        );
        assert_eq!(reflected.payload, b"loopback-reflect-ok");

        // 2. UDP over tun-a routes to socks-a; UDP over tun-b routes to socks-b
        let first_udp_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 45010);
        inject_udp(
            &mut app_a,
            &UdpDatagram {
                source: first_udp_src.into(),
                destination: udp_echo.into(),
                payload: b"multi-udp-a".to_vec(),
            },
        )
        .await;
        let first_udp_reply = recv_udp(&mut app_a).await;
        assert_eq!(first_udp_reply.payload, b"multi-udp-a");
        assert_eq!(udp_a.load(Ordering::Acquire), 1);
        assert_eq!(udp_b.load(Ordering::Acquire), 0);

        let second_udp_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 1, 1), 45011);
        inject_udp(
            &mut app_b,
            &UdpDatagram {
                source: second_udp_src.into(),
                destination: udp_echo.into(),
                payload: b"multi-udp-b".to_vec(),
            },
        )
        .await;
        let second_udp_reply = recv_udp(&mut app_b).await;
        assert_eq!(second_udp_reply.payload, b"multi-udp-b");
        assert_eq!(udp_b.load(Ordering::Acquire), 1);

        // 3. TCP over tun-a routes to socks-a; TCP over tun-b routes to socks-b
        let (cli_a, mut sa, _) = spawn_client(
            app_a,
            TunTcpConfig::default(),
            SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 45020),
            tcp_echo,
        )
        .unwrap();
        sa.write_all(b"multi-tcp-a").await.unwrap();
        sa.flush().await.unwrap();
        let mut tbuf = [0u8; 11];
        sa.read_exact(&mut tbuf).await.unwrap();
        assert_eq!(&tbuf, b"multi-tcp-a");
        assert_eq!(tcp_a.load(Ordering::Acquire), 1);
        assert_eq!(tcp_b.load(Ordering::Acquire), 0);

        let (cli_b, mut sb, _) = spawn_client(
            app_b,
            TunTcpConfig::default(),
            SocketAddrV4::new(Ipv4Addr::new(172, 19, 1, 1), 45021),
            tcp_echo,
        )
        .unwrap();
        sb.write_all(b"multi-tcp-b").await.unwrap();
        sb.flush().await.unwrap();
        sb.read_exact(&mut tbuf).await.unwrap();
        assert_eq!(&tbuf, b"multi-tcp-b");
        assert_eq!(tcp_b.load(Ordering::Acquire), 1);

        drop(sa);
        drop(sb);
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        cli_a.stop().await.unwrap();
        cli_b.stop().await.unwrap();
        stop_a.cancel();
        stop_b.cancel();
        tcp_stop.cancel();
        udp_stop.cancel();
    });
}

fn build_dns_query_qtype(domain: &str, id: u16, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32 + domain.len());
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        pkt.push(u8::try_from(label.len()).unwrap());
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01]);
    pkt
}

fn parse_aaaa_response_ipv6s(pkt: &[u8], expected_id: u16) -> Vec<std::net::Ipv6Addr> {
    assert!(pkt.len() >= 12);
    assert_eq!(&pkt[..2], &expected_id.to_be_bytes());
    assert_eq!(pkt[3] & 0x0f, 0, "expected NOERROR DNS reply");
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12usize;
    for _ in 0..qdcount {
        while off < pkt.len() {
            let l = pkt[off];
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1;
            if l == 0 {
                break;
            }
            off += usize::from(l);
        }
        off += 4;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        while off < pkt.len() {
            let l = pkt[off];
            if (l & 0xc0) == 0xc0 {
                off += 2;
                break;
            }
            off += 1;
            if l == 0 {
                break;
            }
            off += usize::from(l);
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]));
        let rdata = &pkt[off + 10..off + 10 + rdlen];
        if rtype == 28 && rdata.len() == 16 {
            let octets: [u8; 16] = rdata.try_into().unwrap();
            out.push(std::net::Ipv6Addr::from(octets));
        }
        off += 10 + rdlen;
    }
    out
}

fn host_ipv6_loopback_usable() -> bool {
    use std::net::{Ipv6Addr, TcpListener, TcpStream};
    let udp_ok = (|| -> io::Result<bool> {
        let srv = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
        srv.set_read_timeout(Some(Duration::from_millis(25)))?;
        let cli = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?;
        cli.send_to(b"p", srv.local_addr()?)?;
        let mut buf = [0u8; 4];
        let (n, _) = srv.recv_from(&mut buf)?;
        Ok(n == 1 && buf[0] == b'p')
    })()
    .unwrap_or(false);
    if !udp_ok {
        return false;
    }
    TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
        .and_then(|l| {
            let addr = l.local_addr()?;
            TcpStream::connect_timeout(&addr, Duration::from_millis(25))
        })
        .is_ok()
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end dual-stack IPv6 FakeIP sibling and self-loop guard test"
)]
fn memory_packet_io_dualstack_ipv6_fakeip_sibling_and_self_loop_guard() {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (tcp_echo, tcp_stop) = spawn_tcp_echo_server().await;
        let (udp_echo, udp_stop) = spawn_udp_echo_server().await;

        let socks_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let seen_domains: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_tcp_v6: Arc<Mutex<Vec<Ipv6Addr>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_udp_v6: Arc<Mutex<Vec<Ipv6Addr>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen_domains);
        let seen_tcp_v6_c = Arc::clone(&seen_tcp_v6);
        let seen_udp_v6_c = Arc::clone(&seen_udp_v6);
        let socks_stop = CancellationToken::new();
        let socks_stop_c = socks_stop.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = socks_stop_c.cancelled() => break,
                    accepted = socks_listener.accept() => {
                        let Ok((mut client, _)) = accepted else { break; };
                        let seen = Arc::clone(&seen_c);
                        let tcp_v6_seen = Arc::clone(&seen_tcp_v6_c);
                        let udp_v6_seen = Arc::clone(&seen_udp_v6_c);
                        tokio::spawn(async move {
                            let mut hdr = [0u8; 2];
                            if client.read_exact(&mut hdr).await.is_err() {
                                return;
                            }
                            let mut methods = vec![0u8; usize::from(hdr[1])];
                            if client.read_exact(&mut methods).await.is_err() {
                                return;
                            }
                            if client.write_all(&[0x05, 0x00]).await.is_err() {
                                return;
                            }
                            let mut req = [0u8; 4];
                            if client.read_exact(&mut req).await.is_err() {
                                return;
                            }
                            match req[3] {
                                0x01 => {
                                    let mut skip = [0u8; 6];
                                    if client.read_exact(&mut skip).await.is_err() {
                                        return;
                                    }
                                }
                                0x03 => {
                                    let mut dlen = [0u8; 1];
                                    if client.read_exact(&mut dlen).await.is_err() {
                                        return;
                                    }
                                    let mut dbuf = vec![0u8; usize::from(dlen[0])];
                                    if client.read_exact(&mut dbuf).await.is_err() {
                                        return;
                                    }
                                    let mut pbuf = [0u8; 2];
                                    if client.read_exact(&mut pbuf).await.is_err() {
                                        return;
                                    }
                                    if req[1] == 0x01 {
                                        seen.lock().unwrap().push(String::from_utf8_lossy(&dbuf).into_owned());
                                    }
                                }
                                0x04 => {
                                    let mut addr_port = [0u8; 18];
                                    if client.read_exact(&mut addr_port).await.is_err() {
                                        return;
                                    }
                                    let mut octets = [0u8; 16];
                                    octets.copy_from_slice(&addr_port[..16]);
                                    if req[1] == 0x01 {
                                        tcp_v6_seen.lock().unwrap().push(Ipv6Addr::from(octets));
                                    }
                                }
                                _ => return,
                            }
                            if req[1] == 0x01 {
                                if let Ok(mut upstream) = tokio::net::TcpStream::connect(tcp_echo).await {
                                    let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                                }
                            } else if req[1] == 0x03 {
                                let Ok(relay) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await else {
                                    return;
                                };
                                let rport = relay.local_addr().unwrap().port();
                                let mut rep = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                                rep[8..10].copy_from_slice(&rport.to_be_bytes());
                                if client.write_all(&rep).await.is_err() {
                                    return;
                                }
                                let mut client_udp = None;
                                let mut last_hdr: Option<Vec<u8>> = None;
                                let mut buf = [0u8; 4096];
                                let mut tcp_hold = [0u8; 16];
                                loop {
                                    tokio::select! {
                                        read = client.read(&mut tcp_hold) => {
                                            if !matches!(read, Ok(n) if n > 0) {
                                                break;
                                            }
                                        }
                                        recv = relay.recv_from(&mut buf) => {
                                            let Ok((n, from)) = recv else { break; };
                                            if from == SocketAddr::V4(udp_echo) {
                                                if let (Some(dest), Some(hdr_bytes)) = (client_udp, last_hdr.as_ref()) {
                                                    let mut pkt = Vec::with_capacity(hdr_bytes.len() + n);
                                                    pkt.extend_from_slice(hdr_bytes);
                                                    pkt.extend_from_slice(&buf[..n]);
                                                    let _ = relay.send_to(&pkt, dest).await;
                                                }
                                            } else if n >= 10 && buf[3] == 0x01 {
                                                client_udp = Some(from);
                                                last_hdr = Some(buf[..10].to_vec());
                                                let _ = relay.send_to(&buf[10..n], udp_echo).await;
                                            } else if n >= 22 && buf[3] == 0x04 {
                                                let mut octets = [0u8; 16];
                                                octets.copy_from_slice(&buf[4..20]);
                                                udp_v6_seen.lock().unwrap().push(Ipv6Addr::from(octets));
                                                client_udp = Some(from);
                                                last_hdr = Some(buf[..22].to_vec());
                                                let _ = relay.send_to(&buf[22..n], udp_echo).await;
                                            } else if n >= 7 && buf[3] == 0x03 {
                                                let hlen = 4 + 1 + usize::from(buf[4]) + 2;
                                                if n >= hlen {
                                                    client_udp = Some(from);
                                                    last_hdr = Some(buf[..hlen].to_vec());
                                                    let _ = relay.send_to(&buf[hlen..n], udp_echo).await;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/30", "fd00:172:19::1/64"],
                    "mtu": 1500,
                    "stack": "weneed",
                    "route": {"autoRoute": false},
                    "dns": {"mode": "hijackOnly", "addresses": ["172.19.0.2", "fd00:172:19::2"]}
                }
            }],
            "dns": {
                "resolvers": [
                    {
                        "tag": "fake",
                        "type": "fakeIp",
                        "settings": {
                            "ipv4Range": "198.18.0.0/24",
                            "ipv6Range": "fc00::/120",
                            "maxEntries": 32,
                            "ttlSecs": 30
                        }
                    },
                    {
                        "tag": "hosts",
                        "type": "hosts",
                        "settings": {"entries": {"real6.test": ["::1"]}}
                    }
                ],
                "rules": [
                    {"when": {"domainSuffix": ["fake.test"]}, "action": {"type": "route", "resolver": "fake"}}
                ],
                "final": "hosts"
            },
            "outbound": [
                {
                    "tag": "socks-out",
                    "protocol": "socks",
                    "server": {"address": "127.0.0.1", "port": socks_port},
                    "settings": {"udpRelay": true}
                },
                {"tag": "direct", "protocol": "direct"}
            ],
            "route": {
                "rules": [
                    {"when": {"domainSuffix": ["fake.test"]}, "action": {"type": "route", "outbound": "socks-out"}},
                    {"when": {"dstIp": ["2001:db8:189::/48"]}, "action": {"type": "route", "outbound": "socks-out"}},
                    {"when": {"dstIp": ["fc00::/120", "198.18.0.0/24"]}, "action": {"type": "reject"}}
                ],
                "final": "direct"
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();

        // Active-TUN dual-stack direct self-loop guard (`172.19.0.2` and `fd00:172:19::2` blocked;
        // non-Darwin own TUN IP `172.19.0.1`/`fd00:172:19::1` exempted for host proxy loopback).
        let self_loop_bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
            Some(crate::server_resolution::ServerResolutionBackend::configured(
                Arc::new(std::sync::OnceLock::new()),
            )),
        )
        .unwrap();
        assert!(self_loop_bundle.active_tun_subnets.is_self_loop(None, IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2))));
        assert!(self_loop_bundle.active_tun_subnets.is_self_loop(None, IpAddr::V6("fd00:172:19::2".parse().unwrap())));
        assert_eq!(
            self_loop_bundle.active_tun_subnets.is_self_loop(None, IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1))),
            cfg!(any(target_os = "macos", target_os = "ios"))
        );
        for blocked_dst in [
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 9999)),
            SocketAddr::V6(SocketAddrV6::new("fd00:172:19::2".parse().unwrap(), 9999, 0, 0)),
        ] {
            let Err(err) = self_loop_bundle
                .udp
                .as_ref()
                .unwrap()
                .open_destination(
                    weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                        blocked_dst,
                        std::time::Instant::now() + BOUND,
                    ),
                    &CancellationToken::new(),
                )
                .await
            else {
                panic!("expected self-loop rejection for {blocked_dst}");
            };
            let inner = match err {
                weneed_protocols::udp_hooks::UdpDispatchError::Selected { error, .. } => *error,
                other => other,
            };
            assert!(
                matches!(
                    inner,
                    weneed_protocols::udp_hooks::UdpDispatchError::Platform(crate::PlatformNetworkError::Connect { kind })
                        if kind == std::io::ErrorKind::AddrNotAvailable.into()
                ),
                "expected AddrNotAvailable self-loop rejection, got {inner:?}"
            );
        }

        let (dev, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
        )
        .unwrap()
        .start_with_udp(dev, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .unwrap();

        let tun_v6_client: Ipv6Addr = "fd00:172:19::1".parse().unwrap();
        let tun_v6_dns: Ipv6Addr = "fd00:172:19::2".parse().unwrap();
        let target_udp_v6: Ipv6Addr = "2001:db8:189::42".parse().unwrap();
        let target_tcp_v6: Ipv6Addr = "2001:db8:189::99".parse().unwrap();

        // A. IPv6 UDP relay over MemoryPacketIo (`ATYP=0x04` through SOCKS5 UDP Associate)
        let udp_v6_src = SocketAddr::V6(SocketAddrV6::new(tun_v6_client, 42001, 0, 0));
        let udp_v6_dst = SocketAddr::V6(SocketAddrV6::new(target_udp_v6, 9053, 0, 0));
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: udp_v6_src,
                destination: udp_v6_dst,
                payload: b"dualstack-udp-v6".to_vec(),
            },
        )
        .await;
        let rep_v6_udp = recv_udp(&mut app).await;
        assert_eq!(rep_v6_udp.destination, udp_v6_src);
        assert_eq!(rep_v6_udp.source, udp_v6_dst);
        assert_eq!(rep_v6_udp.payload, b"dualstack-udp-v6");
        assert!(seen_udp_v6.lock().unwrap().contains(&target_udp_v6));

        // B. IPv6 DNS AAAA query -> IPv6 FakeIP + reverse-routed IPv6 TCP via SOCKS5
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: SocketAddr::V6(SocketAddrV6::new(tun_v6_client, 42002, 0, 0)),
                destination: SocketAddr::V6(SocketAddrV6::new(tun_v6_dns, 53, 0, 0)),
                payload: build_dns_query_qtype("app.fake.test", 0x7101, 28),
            },
        )
        .await;
        let rep_dns_v6 = recv_udp(&mut app).await;
        let ips_v6 = parse_aaaa_response_ipv6s(&rep_dns_v6.payload, 0x7101);
        assert_eq!(ips_v6.len(), 1);
        let fake_v6 = ips_v6[0];
        assert_eq!(fake_v6.octets()[0], 0xfc);

        // C. Sibling correlation: IPv4 DNS AAAA query -> IPv6 TCP connection inherits domain identity
        inject_udp(
            &mut app,
            &UdpDatagram {
                source: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 42003)),
                destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 53)),
                payload: build_dns_query_qtype("sib.fake.test", 0x7102, 28),
            },
        )
        .await;
        let rep_dns_sib = recv_udp(&mut app).await;
        let ips_sib = parse_aaaa_response_ipv6s(&rep_dns_sib.payload, 0x7102);
        assert_eq!(ips_sib.len(), 1);
        let sib_fake_v6 = ips_sib[0];
        assert_ne!(sib_fake_v6, fake_v6);

        let (c1, mut s1, _) = spawn_client(
            app,
            TunTcpConfig::default(),
            SocketAddr::V6(SocketAddrV6::new(tun_v6_client, 42004, 0, 0)),
            SocketAddr::V6(SocketAddrV6::new(fake_v6, 443, 0, 0)),
        )
        .unwrap();
        s1.write_all(b"v6-fake-ok").await.unwrap();
        s1.flush().await.unwrap();
        let mut buf1 = [0u8; 10];
        s1.read_exact(&mut buf1).await.unwrap();
        assert_eq!(&buf1, b"v6-fake-ok");
        drop(s1);
        assert!(seen_domains.lock().unwrap().iter().any(|d| d == "app.fake.test"));
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        c1.stop().await.unwrap();

        // Drive end-to-end sibling IPv4 DNS -> IPv6 TCP on a clean link
        let (dev_sib, mut app_sib) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core_sib = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
        )
        .unwrap()
        .start_with_udp(dev_sib, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .unwrap();
        inject_udp(
            &mut app_sib,
            &UdpDatagram {
                source: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 42013)),
                destination: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 53)),
                payload: build_dns_query_qtype("sib.fake.test", 0x7103, 28),
            },
        )
        .await;
        let rep_dns_sib2 = recv_udp(&mut app_sib).await;
        let ips_sib2 = parse_aaaa_response_ipv6s(&rep_dns_sib2.payload, 0x7103);
        assert_eq!(ips_sib2.len(), 1);
        let sib_v6_target = ips_sib2[0];
        assert_eq!(sib_v6_target.octets()[0], 0xfc);
        let (c_sib, mut s_sib, _) = spawn_client(
            app_sib,
            TunTcpConfig::default(),
            SocketAddr::V6(SocketAddrV6::new(tun_v6_client, 42014, 0, 0)),
            SocketAddr::V6(SocketAddrV6::new(sib_v6_target, 443, 0, 0)),
        )
        .unwrap();
        s_sib.write_all(b"sib-v4dns-v6tcp").await.unwrap();
        s_sib.flush().await.unwrap();
        let mut buf_sib = [0u8; 15];
        s_sib.read_exact(&mut buf_sib).await.unwrap();
        assert_eq!(&buf_sib, b"sib-v4dns-v6tcp");
        drop(s_sib);
        assert!(seen_domains.lock().unwrap().iter().any(|d| d == "sib.fake.test"));
        let report_sib = core_sib.stop().await.unwrap();
        assert!(report_sib.cleanup_clean, "{report_sib:#?}");
        c_sib.stop().await.unwrap();

        // D. IPv6 literal TCP stream over MemoryPacketIo -> SOCKS5 CONNECT (`ATYP=0x04`)
        let (dev_tcp, app_tcp) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core_tcp = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
            None,
        )
        .unwrap()
        .start_with_udp(dev_tcp, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .unwrap();
        let (c_dir, mut s_dir, _) = spawn_client(
            app_tcp,
            TunTcpConfig::default(),
            SocketAddr::V6(SocketAddrV6::new(tun_v6_client, 42005, 0, 0)),
            SocketAddr::V6(SocketAddrV6::new(target_tcp_v6, 8080, 0, 0)),
        )
        .unwrap();
        s_dir.write_all(b"direct-tcp-v6").await.unwrap();
        s_dir.flush().await.unwrap();
        let mut buf2 = [0u8; 13];
        s_dir.read_exact(&mut buf2).await.unwrap();
        assert_eq!(&buf2, b"direct-tcp-v6");
        assert!(seen_tcp_v6.lock().unwrap().contains(&target_tcp_v6));
        drop(s_dir);
        let report_tcp = core_tcp.stop().await.unwrap();
        assert!(report_tcp.cleanup_clean, "{report_tcp:#?}");
        c_dir.stop().await.unwrap();

        // E. When host [::1] loopback is permitted (e.g. Linux / non-sandbox host), also verify direct Freedom IPv6 TCP/UDP
        if host_ipv6_loopback_usable() {
            let tcp_v6_listener = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let tcp_v6_addr = match tcp_v6_listener.local_addr().unwrap() {
                SocketAddr::V6(v6) => v6,
                SocketAddr::V4(_) => unreachable!(),
            };
            let v6_echo_stop = CancellationToken::new();
            let v6_echo_stop_c = v6_echo_stop.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = v6_echo_stop_c.cancelled() => break,
                        accepted = tcp_v6_listener.accept() => {
                            let Ok((mut s, _)) = accepted else { break; };
                            tokio::spawn(async move {
                                let mut buf = [0u8; 2048];
                                while let Ok(n) = s.read(&mut buf).await {
                                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                    }
                }
            });
            let udp_v6_sock = tokio::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let udp_v6_addr = match udp_v6_sock.local_addr().unwrap() {
                SocketAddr::V6(v6) => v6,
                SocketAddr::V4(_) => unreachable!(),
            };
            let v6_udp_stop_c = v6_echo_stop.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    tokio::select! {
                        biased;
                        () = v6_udp_stop_c.cancelled() => break,
                        res = udp_v6_sock.recv_from(&mut buf) => {
                            if let Ok((n, peer)) = res {
                                let _ = udp_v6_sock.send_to(&buf[..n], peer).await;
                            }
                        }
                    }
                }
            });

            let (dev_direct, mut app_direct) = MemoryPacketIo::pair(MTU, 64).unwrap();
            let core_direct = PreparedTunCore::prepare(
                &plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
                None,
            )
            .unwrap()
            .start_with_udp(dev_direct, TunTcpConfig::default(), TunUdpConfig::default())
            .await
            .unwrap();

            let direct_udp_src = SocketAddr::V6(SocketAddrV6::new(tun_v6_client, 42021, 0, 0));
            inject_udp(
                &mut app_direct,
                &UdpDatagram {
                    source: direct_udp_src,
                    destination: SocketAddr::V6(udp_v6_addr),
                    payload: b"freedom-udp-v6".to_vec(),
                },
            )
            .await;
            let direct_udp_rep = recv_udp(&mut app_direct).await;
            assert_eq!(direct_udp_rep.payload, b"freedom-udp-v6");

            let (c_freedom, mut s_freedom, _) = spawn_client(
                app_direct,
                TunTcpConfig::default(),
                SocketAddr::V6(SocketAddrV6::new(tun_v6_client, 42022, 0, 0)),
                SocketAddr::V6(tcp_v6_addr),
            )
            .unwrap();
            s_freedom.write_all(b"freedom-tcp-v6").await.unwrap();
            s_freedom.flush().await.unwrap();
            let mut fbuf = [0u8; 14];
            s_freedom.read_exact(&mut fbuf).await.unwrap();
            assert_eq!(&fbuf, b"freedom-tcp-v6");
            drop(s_freedom);
            let report_direct = core_direct.stop().await.unwrap();
            assert!(report_direct.cleanup_clean, "{report_direct:#?}");
            c_freedom.stop().await.unwrap();
            v6_echo_stop.cancel();
        }

        socks_stop.cancel();
        tcp_stop.cancel();
        udp_stop.cancel();
    });
}

#[cfg(windows)]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Windows dual-stack TUN prepare, route, and WFP matrix test"
)]
fn windows_dualstack_prepare_routes_and_wfp_matrix() {
    use weneed_config_adapter::CoreConfigPlan;
    use crate::windows_wintun_runtime::{
        TunRouteComputeError, compute_windows_tun_routes_materialized,
    };

    fn parse_win(settings: &serde_json::Value) -> CoreConfigPlan {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "tun-in", "protocol": "tun", "settings": settings}],
            "dns": {
                "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["127.0.0.1", "::1"]}}}],
                "final": "local"
            },
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        parse_native_config_json_for_platform(&cfg.to_string(), None, TunHostPlatform::Windows)
            .unwrap()
    }

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("weneed-tun-189-rs-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let dummy_dll = dir.join("wintun.dll");
    std::fs::write(&dummy_dll, b"stub").unwrap();
    let opts = crate::WindowsSystemTunOptions::new().with_wintun_dll_path(&dummy_dll);

    // 1. Dual-stack prepare succeeds across weneed/smoltcp stacks with IPv4+IPv6 loopback & DNS.
    for stack in ["weneed", "smoltcp"] {
        let plan = parse_win(&json!({
            "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
            "mtu": 1500,
            "stack": stack,
            "route": {
                "autoRoute": true,
                "autoDetectInterface": true,
                "loopbackAddresses": ["10.77.0.1", "fd77::1"]
            },
            "dns": {"mode": "native"},
            "platform": {"windows": {"wfpBlockLeak": ["allExceptLan", "dns"]}}
        }));
        let tun_copy = plan.tun().unwrap().clone();
        let _prepared = ConfiguredCoreInstanceBuilder::new(
            plan,
            FirstAddress,
            permissive_platform(),
            test_policy(),
        )
        .with_windows_system_tun(opts.clone())
        .prepare()
        .unwrap();
        assert_eq!(
            tun_copy.published_dns_ips(),
            &[
                "172.19.0.2".parse::<IpAddr>().unwrap(),
                "fdfe:dcba:9876::2".parse::<IpAddr>().unwrap(),
            ]
        );
        let computed = compute_windows_tun_routes_materialized(&tun_copy).unwrap();
        assert!(computed.has_v4 && computed.has_v6);
        assert_eq!(
            computed.prefixes,
            vec![
                "0.0.0.0/1",
                "128.0.0.0/1",
                "172.19.0.2/32",
                "::/1",
                "8000::/1",
                "fdfe:dcba:9876::2/128",
            ]
        );
    }

    // 2. IPv6-only parse rejects MTU < 1280 and prepare() accepts MTU >= 1280.
    let bad_mtu_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["fdfe:dcba:9876::1/126"],
                "mtu": 1200,
                "route": {"autoRoute": true, "autoDetectInterface": true},
                "dns": {"mode": "native"}
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["::1"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &bad_mtu_cfg.to_string(),
            None,
            TunHostPlatform::Windows,
        )
        .is_err()
    );

    let v6_only = parse_win(&json!({
        "address": ["fdfe:dcba:9876::1/126"],
        "mtu": 1400,
        "route": {
            "autoRoute": true,
            "autoDetectInterface": true,
            "includeAddresses": ["2001:db8::/32"],
            "excludeAddresses": ["2001:db8:8000::/33"]
        },
        "dns": {"mode": "native"}
    }));
    let v6_tun = v6_only.tun().unwrap().clone();
    let _v6_prep = ConfiguredCoreInstanceBuilder::new(
        v6_only,
        FirstAddress,
        permissive_platform(),
        test_policy(),
    )
    .with_windows_system_tun(opts.clone())
    .prepare()
    .unwrap();
    let v6_routes = compute_windows_tun_routes_materialized(&v6_tun).unwrap();
    assert!(!v6_routes.has_v4 && v6_routes.has_v6);
    assert_eq!(
        v6_routes.prefixes,
        vec!["2001:db8::/33", "fdfe:dcba:9876::2/128"]
    );

    // 3. Multi-TUN overlapping IPv6 subnets must fail prepare().
    let overlap_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tun-a",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "tun-a",
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/64"],
                    "route": {"autoRoute": false},
                    "dns": {"mode": "disabled"}
                }
            },
            {
                "tag": "tun-b",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "tun-b",
                    "address": ["172.20.0.1/30", "fdfe:dcba:9876::5/64"],
                    "route": {"autoRoute": false},
                    "dns": {"mode": "disabled"}
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let overlap_plan = parse_native_config_json_for_platform(
        &overlap_cfg.to_string(),
        None,
        TunHostPlatform::Windows,
    )
    .unwrap();
    assert!(
        CoreInstanceBuilder::new(
            overlap_plan,
            NoDns,
            FirstAddress,
            permissive_platform(),
            test_policy(),
        )
        .with_windows_system_tun(opts)
        .prepare()
        .is_err()
    );

    // 4. Static IPv6 excludeRuleSets overlapping published IPv6 DNS fails at parse time,
    // and live excludeRuleSets reload overlapping IPv6 DNS fails closed in compute_windows_tun_routes_materialized.
    let exc_static_path = dir.join("exc-v6-static.txt");
    std::fs::write(&exc_static_path, "fdfe:dcba:9876::2/128\n").unwrap();
    let exc_static_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [
            {"tag": "exc-v6-static", "type": "local", "settings": {"path": "exc-v6-static.txt", "format": "textIp"}}
        ],
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["fdfe:dcba:9876::1/126"],
                "route": {"autoRoute": true, "autoDetectInterface": true, "excludeRuleSets": ["exc-v6-static"]},
                "dns": {"mode": "native"}
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["::1"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    assert!(
        parse_native_config_json_for_platform(
            &exc_static_cfg.to_string(),
            Some(&dir),
            TunHostPlatform::Windows,
        )
        .is_err()
    );

    let exc_path = dir.join("exc-v6-live.txt");
    std::fs::write(&exc_path, "2001:db8:dead::/48\n").unwrap();
    let exc_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "ruleSets": [
            {"tag": "exc-v6", "type": "local", "settings": {"path": "exc-v6-live.txt", "format": "textIp", "autoReload": true}}
        ],
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["fdfe:dcba:9876::1/126"],
                "route": {"autoRoute": true, "autoDetectInterface": true, "excludeRuleSets": ["exc-v6"]},
                "dns": {"mode": "native"}
            }
        }],
        "dns": {
            "resolvers": [{"tag": "local", "type": "hosts", "settings": {"entries": {"a.test": ["::1"]}}}],
            "final": "local"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let exc_plan = parse_native_config_json_for_platform(
        &exc_cfg.to_string(),
        Some(&dir),
        TunHostPlatform::Windows,
    )
    .unwrap();
    let weneed_config_adapter::TunRouteRuleSetSource::Live { live, .. } =
        &exc_plan.tun().unwrap().route().exclude_rule_set_sources()[0]
    else {
        panic!("expected live IPv6 exclude rule set source");
    };
    let v6_dns = "fdfe:dcba:9876::2".parse::<IpAddr>().unwrap();
    let dns_overlap_v6 = weneed_routing_core::IpInterval::new(
        "fdfe:dcba:9876::".parse::<IpAddr>().unwrap(),
        "fdfe:dcba:9876::3".parse::<IpAddr>().unwrap(),
    )
    .unwrap();
    live.commit(Arc::new(weneed_routing_core::Condition::TargetIp(Box::from([
        dns_overlap_v6,
    ]))));
    let err = compute_windows_tun_routes_materialized(exc_plan.tun().unwrap()).unwrap_err();
    assert!(matches!(
        err,
        TunRouteComputeError::PublishedDnsEncroached { ref tag, ip }
            if tag == "exc-v6" && ip == v6_dns
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "dual-stack E2E matrix covering weneed default, weneed explicit, smoltcp, MemoryGovernor, and fail-closed retired stacks"
)]
fn dual_stack_weneed_and_smoltcp_end_to_end_and_memory_governor() {
    use std::net::{Ipv6Addr, SocketAddrV6};

    fn build_ipv4_icmp_echo_request(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        id: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 20 + 8 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&u16::try_from(total_len).unwrap().to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let mut sum: u32 = 0;
        for &chunk in pkt[..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes(chunk));
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        pkt[10..12].copy_from_slice(&(!u16::try_from(sum).unwrap()).to_be_bytes());

        pkt[20] = 8;
        pkt[24..26].copy_from_slice(&id.to_be_bytes());
        pkt[26..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let mut isum: u32 = 0;
        for chunk in pkt[20..].chunks(2) {
            let hi = chunk[0];
            let lo = chunk.get(1).copied().unwrap_or(0);
            isum += u32::from(u16::from_be_bytes([hi, lo]));
        }
        while (isum >> 16) != 0 {
            isum = (isum & 0xffff) + (isum >> 16);
        }
        pkt[22..24].copy_from_slice(&(!u16::try_from(isum).unwrap()).to_be_bytes());
        pkt
    }

    async fn recv_udp_step(
        link: &mut MemoryPacketIo,
        label: &str,
        step: &str,
        core: &TunCore,
    ) -> UdpDatagram {
        match tokio::time::timeout(BOUND, async {
            loop {
                if let Some(packet) = link.try_recv().unwrap() {
                    return decode_udp_packet(&packet, MTU).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        {
            Ok(dg) => dg,
            Err(err) => panic!(
                "{label}/{step}: timed out waiting for UDP reply ({err}); stack={:?} udp={:?}",
                core.stack_snapshot(),
                core.udp_snapshot()
            ),
        }
    }

    // 1. Fail-Closed rejection of retired TUN stacks ("mixed", "system", "gvisor").
    for retired in ["mixed", "system", "gvisor"] {
        let bad = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-in",
                "protocol": "tun",
                "settings": {
                    "address": ["172.19.0.1/29"],
                    "mtu": 1500,
                    "stack": retired
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(
            parse_native_config_json(&bad.to_string()).is_err(),
            "retired stack `{retired}` must be rejected fail-closed"
        );
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let configured_budget: usize = 4 * 1024 * 1024;

        // Half-close-aware IPv4 TCP listener + IPv4 UDP echo + local IPv4 SOCKS5 dual relay for IPv6 targets
        // (avoids relying on host IPv6 loopback permissions while exercising full IPv6 TUN packets).
        let tcp_v4_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let tcp_v4_addr = ipv4(tcp_v4_listener.local_addr().unwrap());
        let (udp_v4_echo, udp_v4_stop) = spawn_udp_echo_server().await;
        let socks_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();

        let srv_stop = CancellationToken::new();
        {
            let stop_c = srv_stop.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = stop_c.cancelled() => break,
                        accepted = tcp_v4_listener.accept() => {
                            let Ok((mut s, _)) = accepted else { break; };
                            tokio::spawn(async move {
                                let mut req = Vec::new();
                                if s.read_to_end(&mut req).await.is_ok() {
                                    let mut resp = b"fin:".to_vec();
                                    resp.extend_from_slice(&req);
                                    let _ = s.write_all(&resp).await;
                                    let _ = s.shutdown().await;
                                }
                            });
                        }
                    }
                }
            });
        }
        {
            let stop_c = srv_stop.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = stop_c.cancelled() => break,
                        accepted = socks_listener.accept() => {
                            let Ok((mut client, _)) = accepted else { break; };
                            tokio::spawn(async move {
                                let mut hdr = [0u8; 2];
                                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 5 {
                                    return;
                                }
                                let mut methods = vec![0u8; usize::from(hdr[1])];
                                if client.read_exact(&mut methods).await.is_err()
                                    || client.write_all(&[0x05, 0x00]).await.is_err()
                                {
                                    return;
                                }
                                let mut req = [0u8; 4];
                                if client.read_exact(&mut req).await.is_err() {
                                    return;
                                }
                                let skip_len = match req[3] {
                                    0x01 => 6usize,
                                    0x04 => 18usize,
                                    _ => return,
                                };
                                let mut skip = vec![0u8; skip_len];
                                if client.read_exact(&mut skip).await.is_err() {
                                    return;
                                }
                                if req[1] == 0x01 {
                                    if let Ok(mut upstream) = tokio::net::TcpStream::connect(tcp_v4_addr).await {
                                        let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                                    }
                                } else if req[1] == 0x03
                                    && let Ok(relay) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await
                                {
                                    let relay_port = relay.local_addr().unwrap().port().to_be_bytes();
                                    let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, relay_port[0], relay_port[1]]).await;
                                    let mut buf = [0u8; 2048];
                                    let mut ctrl = [0u8; 16];
                                    loop {
                                        tokio::select! {
                                            res = client.read(&mut ctrl) => {
                                                if !matches!(res, Ok(n) if n > 0) {
                                                    break;
                                                }
                                            }
                                            res = relay.recv_from(&mut buf) => {
                                                let Ok((n, peer)) = res else { break; };
                                                if n >= 22 && buf[3] == 0x04 {
                                                    let _ = relay.send_to(&buf[..n], peer).await;
                                                }
                                            }
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            });
        }

        let target_udp_v6 = SocketAddr::V6(SocketAddrV6::new(
            "2001:db8:228::42".parse().unwrap(),
            9053,
            0,
            0,
        ));
        let target_tcp_v6 = SocketAddrV6::new("2001:db8:228::99".parse().unwrap(), 443, 0, 0);

        for (label, stack_opt, expect_weneed_budget) in [
            ("default-weneed", None, true),
            ("explicit-weneed", Some("weneed"), true),
            ("smoltcp", Some("smoltcp"), false),
        ] {
            let mut tun_settings = json!({
                "address": ["172.19.0.1/29", "fd00:228::1/120"],
                "mtu": 1500,
                "route": {
                    "autoRoute": false,
                    "loopbackAddresses": ["172.19.0.5", "fd00:228::5"]
                },
                "dns": {"mode": "disabled"},
                "icmp": {"forwarding": true, "timeoutSecs": 2}
            });
            if let Some(stack) = stack_opt {
                tun_settings["stack"] = json!(stack);
            }
            let cfg = json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "limits": {"maxMemoryBytes": configured_budget}
                },
                "inbound": [{
                    "tag": "tun-in",
                    "protocol": "tun",
                    "settings": tun_settings
                }],
                "outbound": [
                    {
                        "tag": "socks-v6",
                        "protocol": "socks",
                        "server": {"address": "127.0.0.1", "port": socks_port},
                        "settings": {"udpRelay": true}
                    },
                    {"tag": "direct", "protocol": "direct"}
                ],
                "route": {
                    "rules": [
                        {"when": {"dstIp": ["2001:db8:228::/48"]}, "action": {"type": "route", "outbound": "socks-v6"}}
                    ],
                    "final": "direct"
                }
            });
            let plan = parse_native_config_json(&cfg.to_string()).unwrap();
            let expected_stack = if expect_weneed_budget {
                weneed_config_adapter::NativeTunStack::Weneed
            } else {
                weneed_config_adapter::NativeTunStack::Smoltcp
            };
            assert_eq!(plan.tun().unwrap().stack(), expected_stack, "{label}");

            let (dev, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
            let core: TunCore = PreparedTunCore::prepare(
                &plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
                None,
            )
            .unwrap()
            .start_with_udp(
                dev,
                TunTcpConfig {
                    loopback_ipv4: vec![Ipv4Addr::new(172, 19, 0, 5)],
                    loopback_ipv6: vec!["fd00:228::5".parse::<Ipv6Addr>().unwrap()],
                    ..TunTcpConfig::default()
                },
                TunUdpConfig::default(),
            )
            .await
            .unwrap();

            // Verify MemoryGovernor budget wiring (`general.limits.maxMemoryBytes`)
            let snap = core.stack_snapshot();
            if expect_weneed_budget {
                assert_eq!(
                    snap.memory_budget_bytes, configured_budget,
                    "{label}: MemoryGovernor must receive general.limits.maxMemoryBytes"
                );
            } else {
                assert_eq!(
                    snap.memory_budget_bytes, 0,
                    "{label}: smoltcp reports 0 for weneed MemoryGovernor budget"
                );
            }

            // A. IPv4 + IPv6 loopback address reflection (originates from TUN local IP)
            let lb_v4_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 46001);
            let lb_v4_dst = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 5), 9001);
            inject_udp(
                &mut app,
                &UdpDatagram {
                    source: lb_v4_src.into(),
                    destination: lb_v4_dst.into(),
                    payload: b"c228-lb-v4".to_vec(),
                },
            )
            .await;
            let lb_v4_rep = recv_udp_step(&mut app, label, "lb-v4", &core).await;
            assert_eq!(
                lb_v4_rep.source,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 5), 46001)),
                "{label}"
            );
            assert_eq!(
                lb_v4_rep.destination,
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 1), 9001)),
                "{label}"
            );
            assert_eq!(lb_v4_rep.payload, b"c228-lb-v4", "{label}");

            let lb_v6_src = SocketAddrV6::new("fd00:228::1".parse().unwrap(), 46002, 0, 0);
            let lb_v6_dst = SocketAddrV6::new("fd00:228::5".parse().unwrap(), 9002, 0, 0);
            inject_udp(
                &mut app,
                &UdpDatagram {
                    source: lb_v6_src.into(),
                    destination: lb_v6_dst.into(),
                    payload: b"c228-lb-v6".to_vec(),
                },
            )
            .await;
            let lb_v6_rep = recv_udp_step(&mut app, label, "lb-v6", &core).await;
            assert_eq!(
                lb_v6_rep.source,
                SocketAddr::V6(SocketAddrV6::new("fd00:228::5".parse().unwrap(), 46002, 0, 0)),
                "{label}"
            );
            assert_eq!(
                lb_v6_rep.destination,
                SocketAddr::V6(SocketAddrV6::new("fd00:228::1".parse().unwrap(), 9002, 0, 0)),
                "{label}"
            );
            assert_eq!(lb_v6_rep.payload, b"c228-lb-v6", "{label}");

            // B. IPv4 + IPv6 UDP datagrams
            let u4_src = SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 46010);
            inject_udp(
                &mut app,
                &UdpDatagram {
                    source: u4_src.into(),
                    destination: udp_v4_echo.into(),
                    payload: b"c228-udp-v4".to_vec(),
                },
            )
            .await;
            let u4_rep = recv_udp_step(&mut app, label, "udp-v4", &core).await;
            assert_eq!(u4_rep.destination, SocketAddr::V4(u4_src), "{label}");
            assert_eq!(u4_rep.payload, b"c228-udp-v4", "{label}");

            let u6_src = SocketAddrV6::new("fd00:228::2".parse().unwrap(), 46011, 0, 0);
            inject_udp(
                &mut app,
                &UdpDatagram {
                    source: u6_src.into(),
                    destination: target_udp_v6,
                    payload: b"c228-udp-v6".to_vec(),
                },
            )
            .await;
            let u6_rep = recv_udp_step(&mut app, label, "udp-v6", &core).await;
            assert_eq!(u6_rep.destination, SocketAddr::V6(u6_src), "{label}");
            assert_eq!(u6_rep.source, target_udp_v6, "{label}");
            assert_eq!(u6_rep.payload, b"c228-udp-v6", "{label}");

            // C. Local TUN interface ICMPv4 Echo Request/Reply
            let echo_req = build_ipv4_icmp_echo_request(
                Ipv4Addr::new(172, 19, 0, 2),
                Ipv4Addr::new(172, 19, 0, 1),
                0x2280,
                1,
                b"c228-ping",
            );
            app.try_send(&echo_req).unwrap();
            let icmp_ok = tokio::time::timeout(BOUND, async {
                loop {
                    if let Some(raw) = app.try_recv().unwrap()
                        && raw.len() >= 28 + 9
                        && (raw[0] >> 4) == 4
                        && raw[9] == 1
                        && raw[20] == 0
                        && raw[24..26] == 0x2280u16.to_be_bytes()
                        && raw[26..28] == 1u16.to_be_bytes()
                        && &raw[28..37] == b"c228-ping"
                    {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert!(icmp_ok, "{label}: local ICMPv4 echo reply must succeed");

            // D. Dual-stack IPv4 TCP bidirectional + clean half-close (FIN)
            let (c_v4, mut s_v4, _) = spawn_client(
                app,
                TunTcpConfig::default(),
                SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 2), 46020),
                tcp_v4_addr,
            )
            .unwrap();
            s_v4.write_all(b"c228-tcp-v4").await.unwrap();
            s_v4.shutdown().await.unwrap();
            let mut r_v4 = Vec::new();
            s_v4.read_to_end(&mut r_v4).await.unwrap();
            assert_eq!(r_v4, b"fin:c228-tcp-v4", "{label}");
            drop(s_v4);
            let report_v4 = core.stop().await.unwrap();
            assert!(report_v4.cleanup_clean, "{label}: {report_v4:#?}");
            assert_eq!(
                report_v4.stack.as_ref().unwrap().snapshot.memory_used_bytes,
                0,
                "{label}: MemoryGovernor must release all bytes on stop"
            );
            c_v4.stop().await.unwrap();

            // E. Dual-stack IPv6 TCP bidirectional + clean half-close (FIN)
            let (dev6, app6) = MemoryPacketIo::pair(MTU, 64).unwrap();
            let core6: TunCore = PreparedTunCore::prepare(
                &plan,
                NoDns,
                FirstAddress,
                permissive_platform(),
                test_policy(),
                None,
            )
            .unwrap()
            .start_with_udp(dev6, TunTcpConfig::default(), TunUdpConfig::default())
            .await
            .unwrap();
            let (c_v6, mut s_v6, _) = spawn_client(
                app6,
                TunTcpConfig::default(),
                SocketAddr::V6(SocketAddrV6::new("fd00:228::2".parse().unwrap(), 46021, 0, 0)),
                SocketAddr::V6(target_tcp_v6),
            )
            .unwrap();
            s_v6.write_all(b"c228-tcp-v6").await.unwrap();
            s_v6.shutdown().await.unwrap();
            let mut r_v6 = Vec::new();
            s_v6.read_to_end(&mut r_v6).await.unwrap();
            assert_eq!(r_v6, b"fin:c228-tcp-v6", "{label}");
            drop(s_v6);
            let report_v6 = core6.stop().await.unwrap();
            assert!(report_v6.cleanup_clean, "{label}: {report_v6:#?}");
            assert_eq!(
                report_v6.stack.as_ref().unwrap().snapshot.memory_used_bytes,
                0,
                "{label}: MemoryGovernor must release all bytes on stop"
            );
            c_v6.stop().await.unwrap();
        }

        srv_stop.cancel();
        udp_v4_stop.cancel();
    });
}
