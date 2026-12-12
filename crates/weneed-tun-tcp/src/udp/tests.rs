// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::DropDiagnosticsConfig;
use crate::{Engine, MemoryPacketIo, PacketIo, TunTcpConfig, spawn_with_udp, test_support};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn datagram(length: usize) -> UdpDatagram {
    UdpDatagram {
        source: "198.18.0.2:17000".parse().unwrap(),
        destination: "203.0.113.7:18000".parse().unwrap(),
        payload: (0..length)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect(),
    }
}
fn ip_checksum(packet: &mut [u8]) {
    Ipv4Packet::new_unchecked(packet).fill_checksum();
}

#[test]
fn empty_odd_mtu_and_ipv4_maximum_payload_round_trip() {
    for (mtu, length) in [
        (576, 0),
        (576, 1),
        (576, 548),
        (1500, 1472),
        (65_535, 65_507),
    ] {
        let expected = datagram(length);
        let packet = encode(&expected, mtu).unwrap();
        assert_eq!(packet.len(), length + 28);
        assert_eq!(decode(&packet, mtu), Ok(expected));
        assert_ne!(UdpPacket::new_checked(&packet[20..]).unwrap().checksum(), 0);
    }
}

#[test]
fn outgoing_rejects_mtu_and_ipv4_overflow_before_allocation() {
    assert!(encode(&datagram(549), 576).is_err());
    assert!(encode(&datagram(65_508), 65_535).is_err());
    let mut invalid = datagram(1);
    invalid.source.set_port(0);
    assert!(encode(&invalid, 1500).is_err());
    invalid.source = "224.1.1.1:17".parse().unwrap();
    assert!(encode(&invalid, 1500).is_err());
}

#[test]
fn ipv4_optional_udp_checksum_is_accepted_but_corruption_is_rejected() {
    let packet = encode(&datagram(31), 1500).unwrap();
    let mut no_checksum = packet.clone();
    no_checksum[26..28].fill(0);
    assert_eq!(decode(&no_checksum, 1500), Ok(datagram(31)));
    let mut bad_udp = packet.clone();
    bad_udp[30] ^= 1;
    assert!(matches!(
        decode(&bad_udp, 1500),
        Err(DecodeError::Invalid(_))
    ));
    let mut bad_ip = packet;
    bad_ip[10] ^= 1;
    assert!(matches!(
        decode(&bad_ip, 1500),
        Err(DecodeError::Invalid(_))
    ));
}

#[test]
fn exact_ipv4_udp_lengths_and_ports_are_required() {
    let valid = encode(&datagram(13), 1500).unwrap();
    for field in [0..2, 2..4] {
        let mut packet = valid.clone();
        packet[20 + field.start..20 + field.end].fill(0);
        assert!(matches!(
            decode(&packet, 1500),
            Err(DecodeError::Invalid(_))
        ));
    }
    for length in [0u16, 7, 8, 20, 22, 65_535] {
        let mut packet = valid.clone();
        packet[24..26].copy_from_slice(&length.to_be_bytes());
        packet[26..28].fill(0);
        assert!(matches!(
            decode(&packet, 1500),
            Err(DecodeError::Invalid(_))
        ));
    }
    let mut padded = valid.clone();
    padded.push(0);
    assert!(matches!(
        decode(&padded, 1500),
        Err(DecodeError::Invalid(_))
    ));
    for length in 0..valid.len() {
        assert!(matches!(
            decode(&valid[..length], 1500),
            Err(DecodeError::Invalid(_))
        ));
    }
}

#[test]
fn fragments_are_rejected_before_udp_interpretation() {
    for flags in [0x2000u16, 1, 0x2001] {
        let mut packet = encode(&datagram(5), 1500).unwrap();
        packet[6..8].copy_from_slice(&flags.to_be_bytes());
        ip_checksum(&mut packet);
        assert_eq!(decode(&packet, 1500), Err(DecodeError::Fragment));
    }
    let mut packet = encode(&datagram(5), 1500).unwrap();
    packet[6] = 0x80;
    ip_checksum(&mut packet);
    assert!(matches!(
        decode(&packet, 1500),
        Err(DecodeError::Invalid(_))
    ));
}

#[test]
fn ipv4_options_are_validated_and_udp_payload_is_exact() {
    let original = encode(&datagram(5), 1500).unwrap();
    let mut packet = original[..20].to_vec();
    packet.extend_from_slice(&[1, 1, 0, 0]);
    packet.extend_from_slice(&original[20..]);
    packet[0] = 0x46;
    let length = u16::try_from(packet.len()).unwrap();
    packet[2..4].copy_from_slice(&length.to_be_bytes());
    ip_checksum(&mut packet);
    assert_eq!(decode(&packet, 1500), Ok(datagram(5)));
}

#[test]
fn bounded_channels_drop_only_the_excess_packet_and_preserve_boundaries() {
    let (channels, mut port) = channels(576, TunUdpPacketConfig { queue_capacity: 1 });
    let mut snapshot = TunTcpSnapshot::default();
    let drops = DropDiagnosticsHandle::new(DropDiagnosticsConfig::default());
    for length in [0, 1, 548] {
        assert!(channels.ingress(
            &encode(&datagram(length), 576).unwrap(),
            576,
            &drops,
            &mut snapshot
        ));
    }
    channels.snapshot(&mut snapshot);
    assert_eq!(snapshot.udp_received, 3);
    assert_eq!(snapshot.udp_ingress_dropped, 2);
    assert_eq!(snapshot.udp_queued_ingress, 1);
    assert_eq!(port.incoming.try_recv().unwrap().into_datagram(), datagram(0));
    assert!(port.incoming.try_recv().is_err());
    port.outgoing.try_send(datagram(548)).unwrap();
    assert_eq!(
        port.outgoing.try_send(datagram(0)).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        port.outgoing.try_send(datagram(549)).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn shared_packet_output_capacity_applies_to_udp_and_stop_closes_admission() {
    let (mut channels, port) = channels(1500, TunUdpPacketConfig { queue_capacity: 2 });
    let mut engine = Engine::new(
        1500,
        TunTcpConfig {
            packet_queue_capacity: 1,
            ..TunTcpConfig::default()
        },
    );
    port.outgoing.try_send(datagram(0)).unwrap();
    port.outgoing.try_send(datagram(1)).unwrap();
    channels.egress(&mut engine.device, &engine.drops, &mut engine.snapshot);
    assert_eq!(engine.device.output.len(), 1);
    assert_eq!(channels.egress.len(), 1);
    assert_eq!(
        decode(engine.device.output.front().unwrap(), 1500),
        Ok(datagram(0))
    );
    channels.stop(&mut engine.snapshot);
    assert_eq!(engine.snapshot.udp_discarded_on_stop, 1);
    assert_eq!(engine.snapshot.udp_queued_output, 0);
    assert_eq!(
        port.outgoing.try_send(datagram(0)).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn actor_uses_one_backend_for_tcp_and_udp_and_closes_all_queues() {
    let (device, mut application) = MemoryPacketIo::pair(1500, 64).unwrap();
    let config = TunTcpConfig {
        tick_interval: Duration::from_millis(1),
        ..TunTcpConfig::default()
    };
    let (server, mut tcp, mut udp) =
        spawn_with_udp(device, config.clone(), TunUdpPacketConfig::default()).unwrap();
    application
        .try_send(&encode(&datagram(0), 1500).unwrap())
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), udp.incoming.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.clone().into_datagram(), datagram(0));
    let reply = UdpDatagram {
        source: received.destination,
        destination: received.source,
        payload: vec![1, 2, 3],
    };
    udp.outgoing.try_send(reply.clone()).unwrap();
    let received_reply = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(packet) = application.try_recv().unwrap() {
                break packet;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(decode(&received_reply, 1500), Ok(reply));
    // Transfer the same packet endpoint to a TCP endpoint; the server's owner
    // and backend remain the exact objects that handled the UDP exchange.
    let source = datagram(0).source;
    let destination = datagram(0).destination;
    let (client, mut app, _) =
        test_support::spawn_client(application, config, source, destination).unwrap();
    let mut flow = tokio::time::timeout(Duration::from_secs(2), tcp.recv())
        .await
        .unwrap()
        .unwrap();
    app.write_all(b"tcp-after-udp").await.unwrap();
    let mut buffer = [0; 13];
    tokio::time::timeout(Duration::from_secs(2), flow.io.read_exact(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer, b"tcp-after-udp");
    drop(udp.incoming);
    let sender = udp.outgoing;
    let report = server.stop().await.unwrap();
    assert_eq!(report.snapshot.udp_received, 1);
    assert_eq!(report.snapshot.udp_sent, 1);
    assert_eq!(report.snapshot.udp_queued_output, 0);
    assert_eq!(report.snapshot.udp_queued_ingress, 0);
    assert!(report.snapshot.backend_closed && !report.snapshot.actor_alive);
    assert_eq!(
        sender.try_send(datagram(0)).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    client.stop().await.unwrap();
}

#[tokio::test]
async fn malformed_udp_is_counted_without_allocating_tcp_flow() {
    let (device, mut application) = MemoryPacketIo::pair(1500, 64).unwrap();
    let (server, _, udp) = spawn_with_udp(
        device,
        TunTcpConfig::default(),
        TunUdpPacketConfig::default(),
    )
    .unwrap();
    let mut invalid = encode(&datagram(5), 1500).unwrap();
    invalid[28] ^= 1;
    application.try_send(&invalid).unwrap();
    let mut fragment = encode(&datagram(5), 1500).unwrap();
    fragment[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    ip_checksum(&mut fragment);
    application.try_send(&fragment).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.snapshot().packets_received != 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    drop(udp);
    let report = server.stop().await.unwrap();
    assert_eq!(report.snapshot.udp_invalid, 1);
    assert_eq!(report.snapshot.udp_fragments, 1);
    assert_eq!(report.snapshot.accepted_flows, 0);
    assert_eq!(report.snapshot.active_flows, 0);
}

struct ContinuousTcp {
    syn: Vec<u8>,
    next_port: u16,
    udp_sent: Arc<AtomicUsize>,
    tcp_sent: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
}
impl PacketIo for ContinuousTcp {
    fn mtu(&self) -> usize {
        1500
    }
    fn try_recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut packet = self.syn.clone();
        self.next_port = self.next_port.wrapping_add(1).max(1);
        let mut ip = Ipv4Packet::new_unchecked(packet.as_mut_slice());
        let source = IpAddress::Ipv4(ip.src_addr());
        let destination = IpAddress::Ipv4(ip.dst_addr());
        let mut tcp = crate::TcpPacket::new_unchecked(ip.payload_mut());
        tcp.set_src_port(self.next_port);
        tcp.fill_checksum(&source, &destination);
        Ok(Some(packet))
    }
    fn try_send(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet[9] == 17 {
            self.udp_sent.fetch_add(1, Ordering::AcqRel);
        } else {
            self.tcp_sent.fetch_add(1, Ordering::AcqRel);
        }
        Ok(())
    }
    fn close(&mut self) {
        self.closed.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test]
async fn continuously_full_tcp_output_does_not_starve_udp_reply() {
    let datagram = datagram(31);
    let mut client = Engine::new(1500, TunTcpConfig::default());
    client
        .new_flow(
            crate::FlowKey {
                source: datagram.source,
                destination: datagram.destination,
            },
            true,
        )
        .unwrap();
    client.interface.poll_egress(
        crate::StackInstant::ZERO,
        &mut client.device,
        &mut client.sockets,
    );
    let syn = client.device.output.pop_front().unwrap();
    let udp_sent = Arc::new(AtomicUsize::new(0));
    let tcp_sent = Arc::new(AtomicUsize::new(0));
    let closed = Arc::new(AtomicUsize::new(0));
    let io = ContinuousTcp {
        syn,
        next_port: 10000,
        udp_sent: udp_sent.clone(),
        tcp_sent: tcp_sent.clone(),
        closed: closed.clone(),
    };
    let config = TunTcpConfig {
        packet_queue_capacity: 1,
        tick_interval: Duration::from_millis(1),
        ..TunTcpConfig::default()
    };
    let (owner, _, port) = spawn_with_udp(io, config, TunUdpPacketConfig::default()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while tcp_sent.load(Ordering::Acquire) < 5 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    port.outgoing.try_send(datagram).unwrap();
    let delivered = tokio::time::timeout(Duration::from_millis(100), async {
        while udp_sent.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .is_ok();
    drop(port);
    let report = owner.stop().await.unwrap();
    assert!(
        delivered,
        "complete UDP reply must progress while TCP fills each output pass"
    );
    assert_eq!(report.snapshot.udp_sent, 1);
    assert!(tcp_sent.load(Ordering::Acquire) >= 5);
    assert_eq!(closed.load(Ordering::Acquire), 1);
}

#[test]
fn malformed_inputs_have_distinct_production_reasons() {
    let valid = encode(&datagram(13), 1500).unwrap();
    let mut udp_checksum = valid.clone();
    udp_checksum[30] ^= 1;
    assert_eq!(
        decode(&udp_checksum, 1500),
        Err(DecodeError::Invalid(DropReason::UdpChecksumInvalid))
    );
    let mut bad_ip_checksum = valid.clone();
    bad_ip_checksum[10] ^= 1;
    assert_eq!(
        decode(&bad_ip_checksum, 1500),
        Err(DecodeError::Invalid(DropReason::Ipv4ChecksumInvalid))
    );
    let mut port = valid.clone();
    port[20..22].fill(0);
    assert_eq!(
        decode(&port, 1500),
        Err(DecodeError::Invalid(DropReason::PortInvalid))
    );
    let mut flags = valid;
    flags[6] = 0x80;
    ip_checksum(&mut flags);
    assert_eq!(
        decode(&flags, 1500),
        Err(DecodeError::Invalid(DropReason::Ipv4FlagsInvalid))
    );
}

#[test]
fn ipv6_udp_round_trip_and_rfc8200_rules() {
    let dgram6 = UdpDatagram {
        source: "[fd00::2]:17000".parse().unwrap(),
        destination: "[2001:4860:4860::8888]:53".parse().unwrap(),
        payload: b"dns6-query".to_vec(),
    };
    let pkt = encode(&dgram6, 1280).unwrap();
    assert_eq!(pkt.len(), 48 + 10);
    assert_eq!(decode(&pkt, 1280), Ok(dgram6.clone()));
    assert!(encode(&dgram6, 1279).is_err());

    let mut zero_csum = pkt.clone();
    zero_csum[46..48].fill(0);
    assert_eq!(
        decode(&zero_csum, 1280),
        Err(DecodeError::Invalid(DropReason::UdpChecksumInvalid))
    );

    let mut frag6 = pkt;
    frag6[6] = 44;
    assert_eq!(decode(&frag6, 1280), Err(DecodeError::Fragment));

    let mixed = UdpDatagram {
        source: "198.18.0.2:1234".parse().unwrap(),
        destination: "[2001:4860:4860::8888]:53".parse().unwrap(),
        payload: vec![1],
    };
    assert!(encode(&mixed, 1500).is_err());
}

#[test]
fn udp_port_unreachable_encodes_rfc792_v4_and_rfc4443_v6_and_rejects_invalid() {
    // IPv4 ICMP Type 3 Code 3 Port Unreachable
    let src4: SocketAddr = "198.18.0.2:41234".parse().unwrap();
    let dst4: SocketAddr = "203.0.113.55:9999".parse().unwrap();
    let payload = b"udp-reject-payload";
    let pkt4 = encode_udp_port_unreachable_packet(src4, dst4, payload, 1500).unwrap();
    let ip4 = Ipv4Packet::new_checked(&pkt4).unwrap();
    assert!(ip4.verify_checksum());
    assert_eq!(ip4.next_header(), IpProtocol::Icmp);
    assert_eq!(SocketAddr::new(IpAddr::V4(ip4.src_addr()), 9999), dst4);
    assert_eq!(SocketAddr::new(IpAddr::V4(ip4.dst_addr()), 41234), src4);
    let icmp4 = Icmpv4Packet::new_checked(ip4.payload()).unwrap();
    assert!(icmp4.verify_checksum());
    assert_eq!(icmp4.msg_type(), Icmpv4Message::DstUnreachable);
    assert_eq!(icmp4.msg_code(), 3);
    let qip4 = Ipv4Packet::new_checked(icmp4.data()).unwrap();
    let qudp4 = UdpPacket::new_checked(qip4.payload()).unwrap();
    assert_eq!(qudp4.src_port(), 41234);
    assert_eq!(qudp4.dst_port(), 9999);
    assert_eq!(qudp4.payload(), payload);

    // IPv6 ICMPv6 Type 1 Code 4 Port Unreachable (capped at RFC 4443 1280 bytes)
    let src6: SocketAddr = "[fd00::2]:41234".parse().unwrap();
    let dst6: SocketAddr = "[2001:db8::55]:9999".parse().unwrap();
    let big_payload = vec![0xAB; 1400];
    let pkt6 = encode_udp_port_unreachable_packet(src6, dst6, &big_payload, 1500).unwrap();
    assert!(pkt6.len() <= 1280);
    let ip6 = Ipv6Packet::new_checked(&pkt6).unwrap();
    assert_eq!(ip6.next_header(), IpProtocol::Icmpv6);
    let icmp6 = Icmpv6Packet::new_checked(ip6.payload()).unwrap();
    assert!(icmp6.verify_checksum(&ip6.src_addr(), &ip6.dst_addr()));
    assert_eq!(icmp6.msg_type(), Icmpv6Message::DstUnreachable);
    assert_eq!(icmp6.msg_code(), 4);
    let quoted6 = icmp6.payload();
    assert!(quoted6.len() >= 48);
    let qip6 = Ipv6Packet::new_unchecked(quoted6);
    assert_eq!(qip6.next_header(), IpProtocol::Udp);
    let qudp6 = UdpPacket::new_unchecked(&quoted6[40..]);
    assert_eq!(qudp6.src_port(), 41234);
    assert_eq!(qudp6.dst_port(), 9999);
    assert!(quoted6[48..].iter().all(|&b| b == 0xAB));

    // Negative cases: mismatched address families and zero port
    assert!(encode_udp_port_unreachable_packet(src4, dst6, payload, 1500).is_err());
    assert!(
        encode_udp_port_unreachable_packet("198.18.0.2:0".parse().unwrap(), dst4, payload, 1500)
            .is_err()
    );
    assert!(encode_udp_port_unreachable_packet(src6, dst6, payload, 1279).is_err());
}

#[test]
fn decode_inbound_extracts_ipv4_and_ipv6_dscp_and_strips_ecn() {
    let mut pkt4 = encode(&datagram(9), 1500).unwrap();
    // DSCP = 46 (EF), ECN = 0b11 (CE) -> TOS = (46 << 2) | 3 = 0xbb.
    pkt4[1] = (46 << 2) | 0b11;
    ip_checksum(&mut pkt4);
    let inbound4 = decode_inbound(&pkt4, 1500).unwrap();
    assert_eq!(inbound4.dscp, Some(46));
    assert_eq!(inbound4.into_datagram(), datagram(9));

    let src6: SocketAddr = "[fd00::2]:41234".parse().unwrap();
    let dst6: SocketAddr = "[2001:db8::55]:53".parse().unwrap();
    let dgram6 = UdpDatagram {
        source: src6,
        destination: dst6,
        payload: b"v6-dscp-payload".to_vec(),
    };
    let mut pkt6 = encode(&dgram6, 1500).unwrap();
    // DSCP = 34 (AF41), ECN = 0b10 (ECT0) -> TC = (34 << 2) | 2 = 0x8a.
    let tc: u8 = (34 << 2) | 0b10;
    pkt6[0] = (pkt6[0] & 0xf0) | (tc >> 4);
    pkt6[1] = (pkt6[1] & 0x0f) | ((tc & 0x0f) << 4);
    let inbound6 = decode_inbound(&pkt6, 1500).unwrap();
    assert_eq!(inbound6.dscp, Some(34));
    assert_eq!(inbound6.into_datagram(), dgram6);
}
