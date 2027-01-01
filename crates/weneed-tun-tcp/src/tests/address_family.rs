// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the real TUN packet owners with synthetic in-memory traffic.
use super::config;
use crate::{
    DropIngress, DropReason, MemoryPacketIo, PacketIo, TunIpProtocols, TunStack, TunTcpReport,
    TunUdpPacketConfig, spawn_dual_with_multi_addrs_on, spawn_weneed_dual_with_multi_addrs_on,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::sync::mpsc;
use weneed_netstack_proto::wire::{
    IpAddress, IpHeader, IpPacket,
    transport::{
        TcpFlags, TcpWrite, write_icmp_ip_packet, write_ip_tcp_packet, write_udp_ip_packet,
    },
};

const V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(172, 19, 0, 1), 24),
    (Ipv4Addr::new(172, 19, 1, 1), 24),
];
const V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0xfd00, 19, 0, 0, 0, 0, 0, 1), 64),
    (Ipv6Addr::new(0xfd00, 19, 1, 0, 0, 0, 0, 1), 64),
];
const ALL: TunIpProtocols = TunIpProtocols {
    tcp: true,
    udp: true,
    icmp: true,
};

#[derive(Clone, Copy, Debug)]
enum Owner {
    Weneed,
    Smoltcp,
}

fn start(
    owner: Owner,
    v4: bool,
    v6: bool,
    protocols: TunIpProtocols,
) -> (TunStack, MemoryPacketIo) {
    let (device, app) = MemoryPacketIo::pair(1500, 16).expect("bounded memory device");
    let ipv4 = if v4 { V4 } else { &[] };
    let ipv6 = if v6 { V6 } else { &[] };
    let udp = TunUdpPacketConfig::default();
    let stack = match owner {
        Owner::Weneed => {
            spawn_weneed_dual_with_multi_addrs_on(device, config(), udp, ipv4, ipv6, protocols)
        }
        Owner::Smoltcp => {
            spawn_dual_with_multi_addrs_on(device, config(), udp, ipv4, ipv6, protocols)
        }
    }
    .expect("start configured TUN owner");
    (stack, app)
}

fn header(v6: bool, protocol: u8) -> IpHeader {
    // Neither application source is an interface address or in a configured prefix.
    let (source, destination) = if v6 {
        (
            IpAddress::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2).octets()),
            IpAddress::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 7).octets()),
        )
    } else {
        (
            IpAddress::V4([192, 0, 2, 2]),
            IpAddress::V4([198, 51, 100, 7]),
        )
    };
    IpHeader {
        source,
        destination,
        protocol,
        hop_limit: 64,
        traffic_class: 42 << 2,
        identification: 7,
        dont_fragment: false,
        flow_label: 0,
    }
}

fn udp(v6: bool) -> Vec<u8> {
    write_udp_ip_packet(&header(v6, 17), 12003, 31007, b"datagram")
        .expect("UDP packet")
        .to_vec()
}

fn echo(v6: bool) -> Vec<u8> {
    let ip = header(v6, if v6 { 58 } else { 1 });
    write_icmp_ip_packet(&ip, if v6 { 128 } else { 8 }, 0, [0, 7, 0, 9], b"echo")
        .expect("ICMP echo request")
        .to_vec()
}

fn syn(v6: bool) -> Vec<u8> {
    let segment = TcpWrite {
        source_port: 12003,
        destination_port: 31007,
        sequence: 1,
        acknowledgment: 0,
        flags: TcpFlags::SYN,
        window: 16384,
        urgent_pointer: 0,
        options: &[],
        payload: &[],
    };
    write_ip_tcp_packet(&header(v6, 6), &segment)
        .expect("TCP SYN")
        .to_vec()
}

async fn next<T>(queue: &mut mpsc::Receiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), queue.recv())
        .await
        .expect("owner did not deliver the positive control")
        .expect("owner closed early")
}

fn verify_report(report: &TunTcpReport, received: u64, invalid: u64) {
    let snapshot = report.snapshot;
    assert_eq!(report.exit_error, None, "{report:?}");
    assert!(
        snapshot.backend_closed && !snapshot.actor_alive,
        "{report:?}"
    );
    assert_eq!(snapshot.packets_received, received, "{report:?}");
    assert_eq!(snapshot.invalid_packets, invalid, "{report:?}");
    assert_eq!(snapshot.drop_events, invalid, "{report:?}");
    assert_eq!(snapshot.unsupported_packets, 0, "{report:?}");
    assert_eq!(snapshot.peak_flows, 0, "{report:?}");
    assert_eq!(report.drop_diagnostics.total_events, invalid, "{report:?}");
}

async fn single_family(owner: Owner, v6: bool) {
    let (mut stack, mut app) = start(owner, !v6, v6, ALL);
    let mut datagrams = stack.udp.expect("UDP port");
    let mut echoes = stack.handle.take_icmp_port().expect("external ICMP port");
    for packet in [syn(!v6), udp(!v6), echo(!v6), udp(v6), echo(v6)] {
        app.try_send(&packet).expect("enqueue ingress");
    }
    // Keep both queues open through owner shutdown. A valid packet following
    // the foreign one is the progress signal, never a period of silence.
    let mut udp_sources = Vec::new();
    let mut echo_sources = Vec::new();
    loop {
        let msg = next(&mut datagrams.incoming).await;
        udp_sources.push(msg.source.ip());
        if msg.source.is_ipv6() == v6 {
            assert_eq!(
                (msg.source.port(), msg.destination.port(), msg.dscp),
                (12003, 31007, Some(42))
            );
            assert_eq!(msg.payload, b"datagram");
            break;
        }
    }
    loop {
        let req = next(&mut echoes.incoming).await;
        echo_sources.push(req.source);
        if req.source.is_ipv6() == v6 {
            assert_eq!((req.identifier, req.sequence, req.dscp), (7, 9, Some(42)));
            assert_eq!(req.payload, b"echo");
            break;
        }
    }
    let report = stack.handle.stop().await.expect("join owner");
    let drops = &report.drop_diagnostics;
    println!(
        "{owner:?} ipv6={v6} udp={udp_sources:?} echo={echo_sources:?} drops={:?}",
        drops.by_reason
    );
    let source = IpAddr::from(header(v6, 17).source);
    assert_eq!((udp_sources, echo_sources), (vec![source], vec![source]));
    assert!(datagrams.incoming.is_empty() && echoes.incoming.is_empty());
    verify_report(&report, 5, 3);
    assert_eq!(
        (report.snapshot.udp_received, report.snapshot.udp_invalid),
        (1, 0)
    );
    assert_eq!(
        drops.by_reason.get(&DropReason::IpVersionUnsupported),
        Some(&3)
    );
    assert_eq!(drops.samples.len(), 3);
    assert!(
        drops
            .samples
            .iter()
            .all(|sample| sample.ingress == DropIngress::TunIngress
                && sample.source == Some(IpAddr::from(header(!v6, 17).source)))
    );
}

#[tokio::test]
async fn ipv4_only_keeps_ipv6_out_of_both_channels() {
    for owner in [Owner::Weneed, Owner::Smoltcp] {
        single_family(owner, false).await;
    }
}

#[tokio::test]
async fn ipv6_only_keeps_ipv4_out_of_both_channels() {
    for owner in [Owner::Weneed, Owner::Smoltcp] {
        single_family(owner, true).await;
    }
}

#[tokio::test]
async fn dual_stack_accepts_both_families_from_non_interface_sources() {
    for owner in [Owner::Weneed, Owner::Smoltcp] {
        let (mut stack, mut app) = start(owner, true, true, ALL);
        let mut datagrams = stack.udp.expect("UDP port");
        let mut echoes = stack.handle.take_icmp_port().expect("external ICMP port");
        for v6 in [false, true] {
            let ip = header(v6, 17);
            app.try_send(&udp(v6)).expect("send UDP");
            app.try_send(&echo(v6)).expect("send echo");
            let msg = next(&mut datagrams.incoming).await;
            let req = next(&mut echoes.incoming).await;
            assert_eq!(
                (msg.source.ip(), msg.destination.ip()),
                (ip.source.into(), ip.destination.into())
            );
            assert_eq!(
                (req.source, req.destination),
                (ip.source.into(), ip.destination.into())
            );
        }
        let report = stack.handle.stop().await.expect("join dual-stack owner");
        verify_report(&report, 4, 0);
        assert_eq!(report.snapshot.udp_received, 2);
    }
}

#[tokio::test]
async fn udp_only_retains_the_enabled_family_checksum_diagnostic() {
    let (stack, mut app) = start(
        Owner::Smoltcp,
        true,
        false,
        TunIpProtocols {
            tcp: false,
            udp: true,
            icmp: false,
        },
    );
    let mut datagrams = stack.udp.expect("UDP port");
    let mut corrupt = udp(false);
    *corrupt.last_mut().expect("UDP body") ^= 1;
    for packet in [corrupt, udp(true), udp(false)] {
        app.try_send(&packet).expect("send UDP fixture");
    }
    let actual = next(&mut datagrams.incoming).await;
    let report = stack.handle.stop().await.expect("join UDP-only owner");
    assert_eq!(actual.source.ip(), IpAddr::from(header(false, 17).source));
    verify_report(&report, 3, 2);
    assert_eq!(
        (report.snapshot.udp_received, report.snapshot.udp_invalid),
        (1, 1)
    );
    let reasons = report.drop_diagnostics.by_reason;
    assert_eq!(reasons.get(&DropReason::UdpChecksumInvalid), Some(&1));
    assert_eq!(reasons.get(&DropReason::IpVersionUnsupported), Some(&1));
}

#[tokio::test]
async fn unclaimed_echo_port_only_reflects_the_configured_family() {
    let (stack, mut app) = start(
        Owner::Smoltcp,
        false,
        true,
        TunIpProtocols {
            tcp: false,
            udp: false,
            icmp: true,
        },
    );
    app.try_send(&echo(false)).expect("send foreign echo");
    app.try_send(&echo(true)).expect("send enabled echo");
    let reply = next(&mut app.receive).await;
    let report = stack.handle.stop().await.expect("join ICMP-only owner");
    let reflected = IpPacket::parse(&reply).expect("valid IP response");
    assert_eq!(reflected.header.destination, header(true, 58).source);
    assert!(app.receive.is_empty());
    verify_report(&report, 2, 1);
    assert_eq!(
        report
            .drop_diagnostics
            .by_reason
            .get(&DropReason::IpVersionUnsupported),
        Some(&1)
    );
}

#[tokio::test]
async fn disabled_udp_and_neighbor_discovery_stay_silent() {
    let protocols = TunIpProtocols { udp: false, ..ALL };
    let (mut stack, mut app) = start(Owner::Smoltcp, true, false, protocols);
    let mut echoes = stack.handle.take_icmp_port().expect("external echo");
    let solicitation = IpHeader {
        destination: IpAddress::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2).octets()),
        hop_limit: 255,
        ..header(true, 58)
    };
    let router =
        write_icmp_ip_packet(&solicitation, 133, 0, [0; 4], &[]).expect("IPv6 router solicitation");
    app.try_send(&router).expect("enqueue NDP");
    app.try_send(&udp(true)).expect("enqueue disabled UDP");
    app.try_send(&echo(false)).expect("enqueue enabled echo");
    let request = next(&mut echoes.incoming).await;
    let report = stack.handle.stop().await.expect("join packet owner");
    assert_eq!(request.source, IpAddr::from(header(false, 1).source));
    verify_report(&report, 1, 0);
}

#[tokio::test]
async fn mtu_and_empty_input_keep_their_existing_reasons() {
    // The synthetic peer can submit a larger packet than the owner advertises.
    let (mut device, mut app) = MemoryPacketIo::pair(2048, 16).expect("memory device");
    device.mtu = 1500;
    let (handle, _tcp, mut datagrams) =
        crate::spawn_with_udp(device, config(), TunUdpPacketConfig::default()).expect("IPv4 owner");
    let large = write_udp_ip_packet(&header(true, 17), 12003, 31007, &[0; 1500])
        .expect("UDP above the owner's MTU");
    app.try_send(&large).expect("enqueue large UDP");
    app.try_send(&[]).expect("enqueue empty input");
    app.try_send(&udp(false)).expect("enqueue enabled UDP");
    let msg = next(&mut datagrams.incoming).await;
    let report = handle.stop().await.expect("join IPv4 owner");
    assert_eq!(msg.source.ip(), IpAddr::from(header(false, 17).source));
    verify_report(&report, 3, 2);
    assert_eq!(report.snapshot.udp_invalid, 1);
    let reasons = report.drop_diagnostics.by_reason;
    assert_eq!(reasons.get(&DropReason::MtuExceeded), Some(&1));
    assert_eq!(reasons.get(&DropReason::PacketTooShort), Some(&1));
}

#[tokio::test]
async fn small_ipv4_interface_preserves_the_ipv6_udp_mtu_rejection() {
    let (device, mut app) = MemoryPacketIo::pair(576, 16).expect("IPv4 minimum MTU");
    let (handle, _tcp, mut datagrams) =
        crate::spawn_with_udp(device, config(), TunUdpPacketConfig::default()).expect("IPv4 owner");
    app.try_send(&udp(true)).expect("enqueue IPv6 packet");
    app.try_send(&udp(false)).expect("enqueue IPv4 packet");
    let msg = next(&mut datagrams.incoming).await;
    let report = handle.stop().await.expect("join IPv4 owner");
    assert_eq!(msg.source.ip(), IpAddr::from(header(false, 17).source));
    verify_report(&report, 2, 1);
    assert_eq!(report.snapshot.udp_invalid, 1);
    assert_eq!(
        report
            .drop_diagnostics
            .by_reason
            .get(&DropReason::MtuExceeded),
        Some(&1)
    );
}
