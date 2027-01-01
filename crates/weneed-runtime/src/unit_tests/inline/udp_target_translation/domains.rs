// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! DNS identities are allocated by the configured in-memory registry. The
//! loopback peer checks whether the client actually sent a name or an IP.
use super::*;
use std::net::IpAddr;
use weneed_dns::config_driven_dns::fake_ip::FakeIpRegistry;
use weneed_routing_core::ResolveQuery;

const NAMES: [&str; 2] = ["north.cdn.test", "south.cdn.test"];
const DOMAIN_PORT: u16 = 31415;
const SELECTED_PORT: u16 = 31416;

fn dns_config(peer: &Receiver, mode: &str, capacity: usize) -> serde_json::Value {
    let mut config = configuration(peer, Translation::Original, 8);
    config["inbound"][0]["settings"]["dns"] = serde_json::json!({"mode":"hijackOnly"});
    config["outbound"][0]["settings"]["udpAssociationMode"] = mode.into();
    config["dns"] = serde_json::json!({
        "ipStrategy":"ipv4Only",
        "resolvers":[
            {"tag":"static","type":"hosts","settings":{"entries":{
                "north.cdn.test":["192.0.2.39"], "south.cdn.test":["192.0.2.39"]
            }}},
            {"tag":"virtual","type":"fakeIp","settings":{
                "ipv4Range":"198.18.66.0/29","maxEntries":capacity,"ttlSecs":60
            }}
        ],
        "rules":[{"when":{"domain":NAMES},"action":{"type":"route","resolver":"virtual"}}],
        "final":"static"
    });
    config["route"] = serde_json::json!({
        "rules":[{"when":{"domain":NAMES},"action":{"type":"route","outbound":"echo","overridePort":SELECTED_PORT}}],
        "final":"echo"
    });
    config
}

fn allocate(registry: &FakeIpRegistry, domain: &str, at: Instant) -> SocketAddr {
    let name = DomainName::new(domain).expect("test domain");
    let (ips, _) = registry
        .allocate(1, &name, ResolveQuery::IPV4, 60, at)
        .expect("fake lease");
    assert_eq!(ips.len(), 1);
    assert!(registry.contains_fake_ip(ips[0]));
    SocketAddr::new(ips[0], DOMAIN_PORT)
}

fn recycle(registry: &FakeIpRegistry, start: Instant, first: SocketAddr) -> String {
    // Advance only the isolated allocator. Its single entry must be evicted
    // before reuse, irrespective of the host's clock granularity.
    (1..=12u64)
        .find_map(|n| {
            let name = format!("new-{n}.cdn.test");
            let now = start
                .checked_add(Duration::from_secs(120 * n))
                .expect("fixture instant");
            (allocate(registry, &name, now) == first).then_some(name)
        })
        .expect("recycle one address within a /29")
}

#[tokio::test]
async fn a_recycled_fake_address_does_not_receive_the_previous_names_reply() {
    tokio::time::timeout(Duration::from_secs(45), async {
        let mut peer = Receiver::new().await;
        let prepared = prepare(&dns_config(&peer, "auto", 1));
        let backend = prepared.bundle.resolution_backend.clone();
        let (io, mut app) = MemoryPacketIo::pair(1500, 16).expect("memory");
        let core = prepared
            .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
            .await
            .expect("core");
        let registry = backend.fake_ip_registry().expect("live registry");
        let source = SocketAddr::from(([172, 19, 0, 2], 41701));
        let start = Instant::now();
        let first = allocate(&registry, NAMES[0], start);
        upload(&mut app, source, first, b"a");
        let (old, sender) = peer.wire_packet().await;
        assert_eq!(old, domain_frame(NAMES[0], SELECTED_PORT, b'a'));
        let replacement = recycle(&registry, start, first);
        upload(&mut app, source, first, b"b");
        let (new, second) = peer.wire_packet().await;
        assert_eq!(new, domain_frame(&replacement, DOMAIN_PORT, b'b'));
        assert_ne!(sender, second);
        assert_eq!(
            peer.replies
                .send_to(&old, sender)
                .await
                .expect("late reply"),
            old.len()
        );
        loop {
            assert!(
                app.try_recv().expect("link").is_none(),
                "retired name reached the application"
            );
            if core.udp_snapshot().stale_replies == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        reply(&peer, &mut app, second, first, source, &new).await;
        assert_eq!(core.udp_snapshot().tasks_started, 2);
        let report = core.stop().await.expect("join");
        assert!(report.cleanup_clean, "{report:?}");
    })
    .await
    .expect("bounded recycled address exchange");
}

#[tokio::test]
async fn a_server_route_cache_cannot_extend_a_recycled_alias() {
    use weneed_protocols::adaptive_udp_nat_pool::{AdaptiveUdpNatConfig, AdaptiveUdpNatPool};
    use weneed_routing_core::{Destination, Host, Network};
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut peer = Receiver::new().await;
        let prepared = prepare(&dns_config(&peer, "auto", 1));
        let backend = prepared.bundle.resolution_backend.clone();
        let dispatcher = prepared.bundle.udp.clone().expect("dispatcher");
        let (device, _app) = MemoryPacketIo::pair(1500, 16).expect("memory");
        let core = prepared
            .start_with_udp(device, TunTcpConfig::default(), TunUdpConfig::default())
            .await
            .expect("ready");
        let registry = backend.fake_ip_registry().expect("registry");
        let start = Instant::now();
        let raw = allocate(&registry, NAMES[0], start);
        let target = Destination::new(Network::Udp, Host::Ip(raw.ip()), raw.port());
        let (pool, mut replies) = AdaptiveUdpNatPool::new(AdaptiveUdpNatConfig::new(
            dispatcher,
            None,
            None,
            Some(SocketAddr::from(([127, 0, 0, 1], 40971))),
            None,
            weneed_routing_core::InboundPrincipal::default(),
            weneed_config_adapter::NativeTunUdpNatPlan::default(),
            CancellationToken::new(),
        ));
        let (first, (old, from)) = tokio::join!(
            pool.send_confirmed(target.clone(), vec![1]),
            peer.wire_packet()
        );
        assert!(!first.expect("first upload").blocked);
        assert_eq!(old, domain_frame(NAMES[0], SELECTED_PORT, 1));
        let fresh = recycle(&registry, start, raw);
        let (second, (new, origin)) = tokio::join!(
            pool.send_confirmed(target.clone(), vec![2]),
            peer.wire_packet()
        );
        assert!(!second.expect("next upload").blocked);
        assert_eq!(new, domain_frame(&fresh, DOMAIN_PORT, 2));
        assert_ne!(origin, from);
        assert_eq!(
            peer.replies
                .send_to(&old, from)
                .await
                .expect("late response"),
            old.len()
        );
        loop {
            assert!(replies.try_recv().is_err(), "old alias was delivered");
            if pool.stats_snapshot().filtered_drops == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            peer.replies
                .send_to(&new, origin)
                .await
                .expect("current response"),
            new.len()
        );
        let reply = replies.recv().await.expect("fresh reply");
        assert_eq!((reply.source, reply.payload), (target, vec![2]));
        pool.close().await;
        let joined = core.stop().await.expect("join");
        assert!(joined.cleanup_clean, "{joined:?}");
    })
    .await
    .expect("bounded server alias rotation");
}

#[tokio::test]
async fn a_fixed_wireguard_destination_does_not_extend_a_recycled_name() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut peer = Receiver::new().await;
        let prepared = prepare(&dns_config(&peer, "auto", 1));
        let backend = prepared.bundle.resolution_backend.clone();
        let dispatcher = prepared.bundle.udp.clone().expect("dispatcher");
        let (device, _unused) = MemoryPacketIo::pair(1500, 16).expect("resolver");
        let core = prepared
            .start(device, TunTcpConfig::default())
            .await
            .expect("DNS owner");
        let registry = backend.fake_ip_registry().expect("registry");
        let now = Instant::now();
        let raw = allocate(&registry, NAMES[0], now);
        let source = SocketAddr::from(([10, 11, 12, 2], 41413));
        let mut config = super::wireguard::configured(&peer, Translation::Original, 2);
        config["endpoints"][0]["settings"]["udpNat"]["mapping"] = "addressAndPortDependent".into();
        let endpoint = prepare(&config);
        let mut app = super::wireguard::start_with(&endpoint, source, raw, dispatcher);
        app.submit(raw, vec![1]).await;
        let (first, from) = peer.wire_packet().await;
        assert_eq!(first, domain_frame(NAMES[0], SELECTED_PORT, 1));
        let fresh = recycle(&registry, now, raw);
        app.submit(raw, vec![2]).await;
        let (current, origin) = peer.wire_packet().await;
        assert_eq!(current, domain_frame(&fresh, DOMAIN_PORT, 2));
        assert!(from.ip().is_loopback() && origin.ip().is_loopback());
        assert_eq!(peer.holders.len(), 2);
        assert_eq!(
            peer.replies.send_to(&current, origin).await.expect("reply"),
            current.len()
        );
        assert_eq!(app.reply().await, (raw, source, vec![2]));
        app.finish().await;
        assert_eq!(endpoint.bundle.resource_budgets.udp_sessions.occupied(), 0);
        assert!(core.stop().await.expect("join").cleanup_clean);
    })
    .await
    .expect("dedicated mapping");
}

#[tokio::test]
async fn a_wireguard_flow_rechecks_a_reassigned_destination_before_reuse() {
    recycled_peer_address(false).await;
}

#[tokio::test]
async fn a_mapped_opening_address_cannot_admit_a_recycled_names_reply() {
    recycled_peer_address(true).await;
}

async fn recycled_peer_address(mapped: bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut peer = Receiver::new().await;
        let prepared = prepare(&dns_config(&peer, "auto", 1));
        let backend = prepared.bundle.resolution_backend.clone();
        let selected = prepared.bundle.udp.clone().expect("dispatcher");
        let (device, _unused) = MemoryPacketIo::pair(1500, 16).expect("DNS owner");
        let core = prepared
            .start_with_udp(device, TunTcpConfig::default(), TunUdpConfig::default())
            .await
            .expect("resolver ready");
        let registry = backend.fake_ip_registry().expect("registry");
        let start = Instant::now();
        let first = allocate(&registry, NAMES[0], start);
        let opening = match (mapped, first.ip()) {
            (true, IpAddr::V4(address)) => {
                SocketAddr::new(address.to_ipv6_mapped().into(), first.port())
            }
            (true, IpAddr::V6(_)) => panic!("expected an IPv4 test lease"),
            (false, _) => first,
        };
        let source = SocketAddr::from(([10, 11, 12, 2], 41411));
        let endpoint = prepare(&super::wireguard::configured(
            &peer,
            Translation::Original,
            2,
        ));
        let mut app = super::wireguard::start_with(&endpoint, source, opening, selected);
        app.submit(opening, vec![1]).await;
        let (old, from) = peer.wire_packet().await;
        assert_eq!(old, domain_frame(NAMES[0], SELECTED_PORT, 1));
        let other = SocketAddr::from(([192, 0, 2, 110], 21801));
        app.submit(other, vec![2]).await;
        let (sibling, still) = peer.packet().await;
        assert_eq!(ip_header(&sibling), other);
        assert_eq!(from, still);
        let fresh = recycle(&registry, start, first);
        app.submit(first, vec![3]).await;
        let (current, origin) = peer.wire_packet().await;
        assert_eq!(current, domain_frame(&fresh, DOMAIN_PORT, 3));
        assert_ne!(origin, from);
        assert_eq!(
            peer.replies.send_to(&old, from).await.expect("old"),
            old.len()
        );
        assert_eq!(
            peer.replies
                .send_to(&sibling, still)
                .await
                .expect("sibling"),
            sibling.len()
        );
        assert_eq!(app.reply().await, (other, source, vec![2]));
        assert_eq!(
            peer.replies.send_to(&current, origin).await.expect("new"),
            current.len()
        );
        assert_eq!(app.reply().await, (first, source, vec![3]));
        app.finish().await;
        assert_eq!(endpoint.bundle.resource_budgets.udp_sessions.occupied(), 0);
        assert!(core.stop().await.expect("join").cleanup_clean);
    })
    .await
    .expect("bounded WG lease change");
}

pub(super) fn domain_frame(name: &str, port: u16, data: u8) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 3, u8::try_from(name.len()).expect("short name")];
    packet.extend_from_slice(name.as_bytes());
    packet.extend_from_slice(&port.to_be_bytes());
    packet.push(data);
    packet
}

pub(super) fn ip_frame(address: [u8; 4], port: u16, data: u8) -> Vec<u8> {
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&address);
    packet.extend_from_slice(&port.to_be_bytes());
    packet.push(data);
    packet
}

async fn reply(
    peer: &Receiver,
    app: &mut MemoryPacketIo,
    origin: SocketAddr,
    src: SocketAddr,
    dst: SocketAddr,
    wire: &[u8],
) {
    assert_eq!(
        peer.replies.send_to(wire, origin).await.expect("reply"),
        wire.len()
    );
    let received = download(app).await;
    assert_eq!((received.source, received.destination), (src, dst));
    assert_eq!(received.payload.as_slice(), &wire[wire.len() - 1..]);
}

async fn roundtrip(mode: &str, reversed: bool) {
    let mut peer = Receiver::new().await;
    let prepared = prepare(&dns_config(&peer, mode, 4));
    let backend = prepared.bundle.resolution_backend.clone();
    let (io, mut app) = MemoryPacketIo::pair(1500, 32).expect("memory");
    let core = prepared
        .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
        .await
        .expect("core");
    let registry = backend.fake_ip_registry().expect("active fake addresses");
    let domains = NAMES.map(|name| allocate(&registry, name, Instant::now()));
    assert_ne!(domains[0], domains[1]);
    let source = SocketAddr::from(([172, 19, 0, 2], 41617));
    let order = if reversed { [1usize, 0] } else { [0, 1] };
    let mut origins = [None, None];
    for i in order {
        let byte = u8::try_from(i).expect("ordinal");
        upload(&mut app, source, domains[i], &[byte]);
        let (packet, origin) = peer.wire_packet().await;
        assert_eq!(
            packet,
            domain_frame(NAMES[i], SELECTED_PORT, byte),
            "wire destination"
        );
        origins[i] = Some(origin);
        if i == order[0] {
            // An older peer returning only an IP can restore the one active name.
            reply(
                &peer,
                &mut app,
                origin,
                domains[i],
                source,
                &ip_frame([192, 0, 2, 39], SELECTED_PORT, byte),
            )
            .await;
        }
    }
    assert_eq!(origins[0] == origins[1], mode == "auto");
    for i in order.into_iter().rev() {
        let sequence = 10 + u8::try_from(i).expect("ordinal");
        upload(&mut app, source, domains[i], &[sequence]);
        let (wire, origin) = peer.wire_packet().await;
        assert_eq!(wire, domain_frame(NAMES[i], SELECTED_PORT, sequence));
        assert_eq!(Some(origin), origins[i]);
    }
    for i in order {
        let sequence = 10 + u8::try_from(i).expect("ordinal");
        let packet = if mode == "auto" {
            domain_frame(&NAMES[i].to_ascii_uppercase(), SELECTED_PORT, sequence)
        } else {
            ip_frame([192, 0, 2, 39], SELECTED_PORT, sequence)
        };
        reply(
            &peer,
            &mut app,
            origins[i].expect("sent"),
            domains[i],
            source,
            &packet,
        )
        .await;
    }
    let literal = SocketAddr::from(([192, 0, 2, 39], SELECTED_PORT));
    let other = SocketAddr::from(([192, 0, 2, 40], SELECTED_PORT));
    let mut plain = None;
    for (dst, byte) in [(literal, 20), (other, 21)] {
        upload(&mut app, source, dst, &[byte]);
        let (packet, origin) = peer.packet().await;
        assert_eq!(ip_header(&packet), dst);
        if let Some(previous) = plain {
            assert_eq!(previous == origin, mode != "perTarget");
        }
        plain = Some(origin);
        assert_eq!(Some(origin) == origins[0], mode == "auto");
        reply(&peer, &mut app, origin, dst, source, &packet).await;
    }
    let expected = match mode {
        "auto" => 1,
        "perDomain" => 3,
        _ => 4,
    };
    assert_eq!(peer.holders.len(), expected);
    let stats = core.udp_snapshot();
    assert_eq!(stats.tasks_started, expected);
    assert_eq!(stats.failed_sessions, 0);
    let report = core.stop().await.expect("join");
    assert!(report.cleanup_clean, "{report:?}");
}

#[tokio::test]
async fn two_cdn_names_restore_each_packet_and_keep_literal_precedence() {
    for mode in ["auto", "perDomain", "perTarget"] {
        for reverse in [false, true] {
            tokio::time::timeout(Duration::from_secs(45), roundtrip(mode, reverse))
                .await
                .unwrap_or_else(|_| panic!("domain replies mode={mode}, reversed={reverse}"));
        }
    }
}

#[tokio::test]
async fn an_explicit_address_and_port_keep_fake_and_literal_replies_separate() {
    for reversed in [false, true] {
        tokio::time::timeout(Duration::from_secs(45), async {
            let mut peer = Receiver::new().await;
            let mut cfg = dns_config(&peer, "auto", 4);
            cfg["route"]["rules"][0]["action"]["overrideAddress"] = "192.0.2.39".into();
            let prepared = prepare(&cfg);
            let backend = prepared.bundle.resolution_backend.clone();
            let (io, mut app) = MemoryPacketIo::pair(1500, 32).expect("memory");
            let core = prepared
                .start_with_udp(io, TunTcpConfig::default(), TunUdpConfig::default())
                .await
                .expect("core");
            let reg = backend.fake_ip_registry().expect("live registry");
            let raw = allocate(&reg, NAMES[0], Instant::now());
            let source = SocketAddr::from(([172, 19, 0, 2], 41628));
            let literal = SocketAddr::from(([192, 0, 2, 39], SELECTED_PORT));
            let mut pending = Vec::new();
            let order = if reversed {
                [literal, raw]
            } else {
                [raw, literal]
            };
            for (n, original) in order.into_iter().enumerate() {
                let byte = u8::try_from(n).expect("ordinal");
                upload(&mut app, source, original, &[byte]);
                let (packet, origin) = peer.packet().await;
                assert_eq!(packet, ip_frame([192, 0, 2, 39], SELECTED_PORT, byte));
                pending.push((packet, origin, original));
            }
            assert_ne!(pending[0].1, pending[1].1);
            for (packet, origin, original) in pending.into_iter().rev() {
                reply(&peer, &mut app, origin, original, source, &packet).await;
            }
            let denied = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 66, 7)), DOMAIN_PORT);
            assert!(reg.contains_fake_ip(denied.ip()) && denied != raw);
            upload(&mut app, source, denied, b"x");
            upload(&mut app, source, raw, b"k");
            let (ok, origin) = peer.packet().await;
            assert_eq!(ok, ip_frame([192, 0, 2, 39], SELECTED_PORT, b'k'));
            reply(&peer, &mut app, origin, raw, source, &ok).await;
            let stats = core.udp_snapshot();
            assert_eq!((stats.blocked_datagrams, stats.tasks_started), (1, 2));
            let joined = core.stop().await.expect("join");
            assert!(joined.cleanup_clean, "{joined:?}");
        })
        .await
        .expect("mixed real and virtual targets");
    }
}
