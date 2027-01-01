// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::{Ipv4Addr, SocketAddrV4};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use weneed_config_adapter::{TunHostPlatform, parse_native_config_json_for_platform};
use weneed_routing_core::{DomainName, FirstAddress, ResolveError, ResolveQuery};
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet, spawn_client};
use weneed_tun_tcp::{MemoryPacketIo, TunTcpConfig, UdpDatagram};

#[path = "udp_target_translation.rs"]
mod target_translation;

#[path = "server_direct_limits.rs"]
mod server_direct_limits;

struct NoDns;
impl Resolver for NoDns {
    fn lookup(
        &self,
        _: &DomainName,
        _: ResolveQuery,
    ) -> Result<Vec<std::net::IpAddr>, ResolveError> {
        Err(ResolveError::EmptyResponse)
    }
}

fn test_policy() -> CoreHostPolicy {
    let poll = Duration::from_millis(5);
    let handshake = crate::SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap();
    let session =
        crate::SocksSessionPolicy::new(handshake, Duration::from_secs(5), poll).unwrap();
    let listener =
        crate::SocksListenerPolicy::new(16, 16, poll, Duration::from_secs(3), session)
            .unwrap();
    CoreHostPolicy::new(1, listener, poll, poll, Duration::from_secs(5)).unwrap()
}

fn direct_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::none()
            .with(crate::PlatformNetworkPurpose::FreedomTcp)
            .with(crate::PlatformNetworkPurpose::FreedomUdp),
    )
}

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
    pkt[2..4].copy_from_slice(&(u16::try_from(total_len).unwrap()).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    // IPv4 header checksum
    let mut sum: u32 = 0;
    for &chunk in pkt[..20].as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let ip_csum = !u16::try_from(sum).unwrap();
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMP Echo Request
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
    let icmp_csum = !u16::try_from(isum).unwrap();
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

#[test]
fn tun_loopback_pac_server_serves_match_and_bypass_domains() {
    use std::io::{Read, Write};
    let script = build_tun_http_proxy_pac_script(
        "127.0.0.1:8888".parse().unwrap(),
        &["corp.internal".to_owned(), ".example.org".to_owned()],
        &["localhost".to_owned(), "direct.corp.internal".to_owned()],
    );
    let mut server = TunLoopbackPacServer::start(script).unwrap();
    let addr_part = server
        .url()
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/proxy.pac")
        .unwrap();
    let mut stream = std::net::TcpStream::connect(addr_part).unwrap();
    stream
        .write_all(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
    assert!(resp.contains("FindProxyForURL"));
    assert!(resp.contains("corp.internal"));
    assert!(resp.contains("direct.corp.internal"));
    assert!(resp.contains("PROXY 127.0.0.1:8888"));
    server.shutdown();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "multi-TUN multi-CIDR fallback and dual-client TCP relay integration test"
)]
async fn tun_multi_tun_multi_cidr_mixed_falls_back_on_memory_io_and_relays() {
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "tun-a",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "mem-a",
                    "address": [
                        "172.19.0.1/30",
                        "172.19.0.5/30",
                        "fd00:19::1/126",
                        "fd00:19::5/126"
                    ],
                    "mtu": 1500,
                    "stack": "weneed",
                    "udpTimeoutSecs": 0,
                    "udpNat": {
                        "mapping": "endpointIndependent",
                        "filtering": "endpointIndependent",
                        "maxSessions": 0
                    }
                }
            },
            {
                "tag": "tun-b",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "mem-b",
                    "address": ["172.20.0.1/30"],
                    "mtu": 1500,
                    "stack": "smoltcp"
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let host_platform = if cfg!(windows) {
        TunHostPlatform::Windows
    } else {
        TunHostPlatform::Linux
    };
    let plan =
        parse_native_config_json_for_platform(&cfg.to_string(), None, host_platform).unwrap();
    let prepared = PreparedTunCore::prepare(
        &plan,
        NoDns,
        FirstAddress,
        direct_platform(),
        test_policy(),
        None,
    )
    .unwrap();

    let (io_a, client_a) = MemoryPacketIo::pair(1500, 16).unwrap();
    let (io_b, client_b) = MemoryPacketIo::pair(1500, 16).unwrap();
    let specs = plan
        .tuns()
        .iter()
        .zip([Box::new(io_a) as Box<dyn PacketIo>, Box::new(io_b) as Box<dyn PacketIo>])
        .map(|(tun, io)| TunDeviceRuntimeSpec {
            io,
            tun: tun.clone(),
            tcp_config: TunTcpConfig::default(),
            udp_config: TunUdpConfig::default(),
            dns_config: TunDnsConfig::default(),
        })
        .collect();

    let core = prepared.start_multi_tun(specs).await.unwrap();
    let snaps = core.device_stack_snapshots();
    assert_eq!(snaps.len(), 2);
    assert!(
        snaps[0].memory_budget_bytes > 0,
        "tun-a weneed stack must expose active MemoryGovernor budget"
    );
    assert_eq!(
        snaps[1].memory_budget_bytes, 0,
        "tun-b smoltcp stack reports zero weneed MemoryGovernor budget"
    );

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target_addr = match listener.local_addr().unwrap() {
        SocketAddr::V4(v4) => v4,
        SocketAddr::V6(_) => unreachable!(),
    };
    let echo_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            sock.shutdown().await.unwrap();
        }
    });

    let (h_a, mut s_a, _) = spawn_client(
        client_a,
        TunTcpConfig::default(),
        SocketAddrV4::new(Ipv4Addr::new(172, 19, 0, 6), 21001),
        target_addr,
    )
    .unwrap();
    s_a.write_all(b"multi-cidr-a").await.unwrap();
    let mut r_a = [0u8; 12];
    s_a.read_exact(&mut r_a).await.unwrap();
    assert_eq!(&r_a, b"multi-cidr-a");

    let (h_b, mut s_b, _) = spawn_client(
        client_b,
        TunTcpConfig::default(),
        SocketAddrV4::new(Ipv4Addr::new(172, 20, 0, 2), 21002),
        target_addr,
    )
    .unwrap();
    s_b.write_all(b"multi-tun-b").await.unwrap();
    let mut r_b = [0u8; 11];
    s_b.read_exact(&mut r_b).await.unwrap();
    assert_eq!(&r_b, b"multi-tun-b");

    echo_task.await.unwrap();
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:?}");
    h_a.stop().await.unwrap();
    h_b.stop().await.unwrap();
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TUN UDP NAT mapping and filtering policy matrix test"
)]
async fn tun_udp_nat_full_cone_mapping_and_filtering_policies_work() {
    let host_platform = if cfg!(windows) {
        TunHostPlatform::Windows
    } else {
        TunHostPlatform::Linux
    };
    for (mapping, filtering) in [
        ("endpointIndependent", "endpointIndependent"),
        ("endpointIndependent", "addressDependent"),
        ("addressAndPortDependent", "addressAndPortDependent"),
    ] {
        let cfg = serde_json::json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "tun-nat",
                "protocol": "tun",
                "settings": {
                    "interfaceName": "mem-nat",
                    "address": ["172.19.0.1/30"],
                    "mtu": 1500,
                    "stack": "weneed",
                    "udpTimeoutSecs": 0,
                    "udpNat": {
                        "mapping": mapping,
                        "filtering": filtering,
                        "maxSessions": 0
                    }
                }
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "route": {"final": "direct"}
        });
        let plan =
            parse_native_config_json_for_platform(&cfg.to_string(), None, host_platform)
                .unwrap();
        let prepared = PreparedTunCore::prepare(
            &plan,
            NoDns,
            FirstAddress,
            direct_platform(),
            test_policy(),
            None,
        )
        .unwrap();
        let (io, mut peer) = MemoryPacketIo::pair(1500, 16).unwrap();
        let core = prepared
            .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
            .await
            .unwrap();

        let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port_a = sock_a.local_addr().unwrap();
        let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port_b = sock_b.local_addr().unwrap();

        let cli_src: SocketAddr = "172.19.0.2:41000".parse().unwrap();
        let pkt1 = encode_udp_packet(
            &UdpDatagram {
                source: cli_src,
                destination: port_a,
                payload: b"hello-a".to_vec(),
            },
            1500,
        )
        .unwrap();
        peer.try_send(&pkt1).unwrap();

        let mut buf = [0u8; 256];
        let (n, nat_src) = tokio::time::timeout(Duration::from_secs(3), sock_a.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello-a");

        // Uncontacted same-IP different-port sender `sock_b` sends a datagram back to `nat_src`:
        // - allowed for `endpointIndependent` & `addressDependent`
        // - dropped for `addressAndPortDependent`
        sock_b.send_to(b"probe-b", nat_src).await.unwrap();
        if filtering == "addressAndPortDependent" {
            tokio::time::sleep(Duration::from_millis(60)).await;
            while let Some(raw) = peer.try_recv().unwrap() {
                if let Ok(dg) = decode_udp_packet(&raw, 1500) {
                    assert_ne!(
                        dg.payload.as_slice(),
                        b"probe-b",
                        "AddressAndPortDependent must drop unsolicited reply from port_b"
                    );
                }
            }
            sock_a.send_to(b"reply-a", nat_src).await.unwrap();
        }

        let expected_payload = if filtering == "addressAndPortDependent" {
            &b"reply-a"[..]
        } else {
            &b"probe-b"[..]
        };
        let mut got_expected = false;
        for _ in 0..200 {
            if let Some(raw) = peer.try_recv().unwrap()
                && let Ok(dg) = decode_udp_packet(&raw, 1500)
                && dg.payload.as_slice() == expected_payload
            {
                got_expected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            got_expected,
            "expected UDP reply for mapping={mapping} filtering={filtering}"
        );

        if mapping == "endpointIndependent" {
            let pkt2 = encode_udp_packet(
                &UdpDatagram {
                    source: cli_src,
                    destination: port_b,
                    payload: b"hello-b".to_vec(),
                },
                1500,
            )
            .unwrap();
            peer.try_send(&pkt2).unwrap();
            let (n2, nat_src_2) =
                tokio::time::timeout(Duration::from_secs(3), sock_b.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
            assert_eq!(&buf[..n2], b"hello-b");
            assert_eq!(nat_src_2.port(), nat_src.port(), "EIM must reuse mapped source port");
        }

        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:?}");
    }
}

#[tokio::test]
async fn tun_icmp_only_forwarding_handles_echo_and_stops_cleanly() {
    let host_platform = if cfg!(windows) {
        TunHostPlatform::Windows
    } else {
        TunHostPlatform::Linux
    };
    let cfg = serde_json::json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-icmp",
            "protocol": "tun",
            "settings": {
                "interfaceName": "mem-icmp",
                "address": ["172.19.0.1/30"],
                "mtu": 1500,
                "stack": "weneed",
                "tcpEnabled": false,
                "udpEnabled": false,
                "icmp": {"forwarding": true, "timeoutSecs": 2}
            }
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan =
        parse_native_config_json_for_platform(&cfg.to_string(), None, host_platform).unwrap();
    let prepared = PreparedTunCore::prepare(
        &plan,
        NoDns,
        FirstAddress,
        direct_platform(),
        test_policy(),
        None,
    )
    .unwrap();
    let (io, mut peer) = MemoryPacketIo::pair(1500, 8).unwrap();
    let core = prepared
        .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .unwrap();

    let echo_req = build_ipv4_icmp_echo_request(
        Ipv4Addr::new(172, 19, 0, 2),
        Ipv4Addr::LOCALHOST,
        0x1234,
        7,
        b"ping-gap-c",
    );
    peer.try_send(&echo_req).unwrap();

    let mut received_reply = false;
    for _ in 0..80 {
        if let Some(raw) = peer.try_recv().unwrap()
            && raw.len() >= 28 + 10
            && (raw[0] >> 4) == 4
            && raw[9] == 1
            && raw[20] == 0
            && raw[24..26] == 0x1234u16.to_be_bytes()
            && raw[26..28] == 7u16.to_be_bytes()
            && &raw[28..38] == b"ping-gap-c"
        {
            received_reply = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    if cfg!(windows) {
        assert!(received_reply, "Windows loopback ICMP Echo Reply must traverse ICMP-only TUN");
    }

    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:?}");
}
