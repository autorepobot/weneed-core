// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

fn pop_port_unreachable(ch: &mut Channels) -> (SocketAddr, SocketAddr, Vec<u8>, usize) {
    let item = ch.egress.try_recv().expect("one PortUnreachable enqueued");
    match item {
        TunUdpEgress::PortUnreachable(u) => (u.source, u.destination, u.payload, u.original_len),
        TunUdpEgress::Datagram(_) => unreachable!("expected PortUnreachable variant on egress"),
    }
}

#[test]
fn rejected_large_udp_packets_preserve_original_quoted_lengths() {
    let src4: SocketAddr = "198.18.0.2:41234".parse().expect("src4");
    let dst4: SocketAddr = "203.0.113.55:9999".parse().expect("dst4");
    let src6: SocketAddr = "[fd00::2]:41234".parse().expect("src6");
    let dst6: SocketAddr = "[2001:db8::55]:9999".parse().expect("dst6");

    // 1200-byte UDP payload fits unfragmented inside MTU 1500 (max 1472) and exceeds 520 cap.
    {
        let v4_payload = vec![0x5A_u8; 1200];
        let (mut ch4, port4) = channels(1500, TunUdpPacketConfig::default());
        port4
            .outgoing
            .try_send_port_unreachable(src4, dst4, &v4_payload)
            .expect("enqueue v4 port unreachable");

        let (s1, d1, stored1, len1) = pop_port_unreachable(&mut ch4);
        assert_eq!((s1, d1), (src4, dst4));
        assert_eq!(len1, v4_payload.len());
        assert_eq!(stored1.len(), 520);
        let pkt = encode_port_unreachable(s1, d1, &stored1, len1, 1500).expect("engine1 v4 encode");
        assert!(pkt.len() <= 576);
        let ip = Ipv4Packet::new_checked(&pkt).expect("outer v4 ip");
        assert!(ip.verify_checksum());
        let icmp = Icmpv4Packet::new_checked(ip.payload()).expect("outer icmp4");
        assert!(icmp.verify_checksum());
        assert_eq!(icmp.msg_type(), Icmpv4Message::DstUnreachable);
        assert_eq!(icmp.msg_code(), 3);
        let quoted = icmp.data();
        assert!(quoted.len() >= 28);
        let ip_total_field = u16::from_be_bytes([quoted[2], quoted[3]]);
        let udp_length_field = u16::from_be_bytes([quoted[24], quoted[25]]);
        assert_eq!(
            ip_total_field, 1228,
            "quoted IPv4 total_len must be original 1228 (20+8+1200), got {ip_total_field}"
        );
        assert_eq!(
            udp_length_field, 1208,
            "quoted UDP len must be original 1208 (8+1200)"
        );
        assert_eq!(&quoted[12..16], [198, 18, 0, 2].as_slice());
        assert_eq!(&quoted[16..20], [203, 0, 113, 55].as_slice());
        assert_eq!(u16::from_be_bytes([quoted[20], quoted[21]]), 41234);
        assert_eq!(u16::from_be_bytes([quoted[22], quoted[23]]), 9999);
        assert_eq!(&quoted[28..], &v4_payload[..quoted.len() - 28]);

        let (_, _, stack_quoted) =
            encode_port_unreachable_icmp_payload(s1, d1, &stored1, len1, 1500)
                .expect("engine2 v4 encode");
        assert_eq!(
            u16::from_be_bytes([stack_quoted[2], stack_quoted[3]]),
            1228,
            "weneed_stack quoted IPv4 total_len must be original 1228"
        );
        assert_eq!(
            u16::from_be_bytes([stack_quoted[24], stack_quoted[25]]),
            1208
        );
    }

    // IPv6: 1300-byte UDP payload fits MTU 1500 (max 1452) and exceeds 1184 cap.
    {
        let v6_payload = vec![0xA5_u8; 1300];
        let (mut ch6, port6) = channels(1500, TunUdpPacketConfig::default());
        port6
            .outgoing
            .try_send_port_unreachable(src6, dst6, &v6_payload)
            .expect("enqueue v6 port unreachable");
        let (s6, d6, stored6, len6) = pop_port_unreachable(&mut ch6);
        assert_eq!((s6, d6), (src6, dst6));
        assert_eq!(len6, v6_payload.len());
        assert_eq!(stored6.len(), 1184);
        let pkt = encode_port_unreachable(s6, d6, &stored6, len6, 1500).expect("engine1 v6 encode");
        assert!(
            pkt.len() <= 1280,
            "IPv6 ICMP packet must stay <= 1280, got {}",
            pkt.len()
        );
        let ip = Ipv6Packet::new_checked(&pkt).expect("outer v6 ip");
        let icmp = Icmpv6Packet::new_checked(ip.payload()).expect("outer icmpv6");
        assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
        assert_eq!(u8::from(icmp.msg_type()), 1);
        assert_eq!(icmp.msg_code(), 4);
        let quoted = icmp.payload();
        assert!(quoted.len() >= 48);
        let v6_payload_octets_field = u16::from_be_bytes([quoted[4], quoted[5]]);
        let udp_octets_field = u16::from_be_bytes([quoted[44], quoted[45]]);
        assert_eq!(
            v6_payload_octets_field, 1308,
            "quoted IPv6 payload_len must be original 1308 (8+1300), got {v6_payload_octets_field}"
        );
        assert_eq!(
            udp_octets_field, 1308,
            "quoted IPv6 UDP len must be original 1308"
        );
        assert_eq!(&quoted[48..], &v6_payload[..quoted.len() - 48]);

        let (_, _, stack_quoted) =
            encode_port_unreachable_icmp_payload(s6, d6, &stored6, len6, 1500)
                .expect("engine2 v6 encode");
        assert_eq!(u16::from_be_bytes([stack_quoted[4], stack_quoted[5]]), 1308);
        assert_eq!(
            u16::from_be_bytes([stack_quoted[44], stack_quoted[45]]),
            1308
        );
    }
}

#[test]
fn small_payload_port_unreachable_and_invalid_inputs_unchanged() {
    let src4: SocketAddr = "198.18.0.2:41234".parse().expect("src4");
    let dst4: SocketAddr = "203.0.113.55:9999".parse().expect("dst4");
    let small = vec![0x33_u8; 100];
    let (mut ch, port) = channels(1500, TunUdpPacketConfig::default());
    port.outgoing
        .try_send_port_unreachable(src4, dst4, &small)
        .expect("enqueue small v4");
    let (_, _, u_payload, original_len) = pop_port_unreachable(&mut ch);
    assert_eq!(u_payload, small);
    let pkt = encode_port_unreachable(src4, dst4, &u_payload, original_len, 1500)
        .expect("encode small v4");
    let ip = Ipv4Packet::new_checked(&pkt).expect("outer ip");
    assert!(ip.verify_checksum());
    let icmp = Icmpv4Packet::new_checked(ip.payload()).expect("icmp");
    assert!(icmp.verify_checksum());
    let quoted = icmp.data();
    assert_eq!(u16::from_be_bytes([quoted[2], quoted[3]]), 128);
    assert_eq!(u16::from_be_bytes([quoted[24], quoted[25]]), 108);
    assert_eq!(&quoted[28..], small.as_slice());

    assert!(
        port.outgoing
            .try_send_port_unreachable("198.18.0.2:0".parse().expect("zero port"), dst4, &small)
            .is_err()
    );
    assert!(
        port.outgoing
            .try_send_port_unreachable(src4, "[2001:db8::1]:53".parse().expect("v6 dst"), &small)
            .is_err()
    );
}
