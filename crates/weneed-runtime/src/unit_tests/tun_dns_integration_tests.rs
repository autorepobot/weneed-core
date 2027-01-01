// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Complete normal prepare/start -> DNS packet -> scoped native routing paths.
use super::*;

struct FixedPathRequired;
impl crate::PlatformSocketPolicy for FixedPathRequired {
    fn requires_network_path(&self) -> bool {
        true
    }
    fn protect(
        &self,
        _: crate::PlatformSocketDescriptor,
        _: crate::PlatformSocketRef<'_>,
    ) -> Result<(), crate::PlatformPolicyError> {
        Ok(())
    }
}

fn fixed_dns_authority(available: bool) -> crate::NetworkAuthority {
    crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: available.then_some(crate::PathId(7)),
        paths: vec![
            crate::NetworkPath::new(crate::PathId(7), Some(Ipv4Addr::LOCALHOST.into()))
                .with_available(available),
        ],
        resolver_view: 1,
    })
    .unwrap()
}

fn upstream_dns_config(endpoint: SocketAddr) -> Value {
    let mut value = direct_config();
    value["inbound"][0]["settings"]["dns"] = json!({"mode": "hijackOnly"});
    value["dns"] = json!({
        "ipStrategy": "ipv4Only",
        "reverseMapping": true,
        "timeoutSecs": 1,
        "resolvers": [{
            "tag": "up",
            "type": "udp",
            "server": {
                "address": endpoint.ip().to_string(),
                "port": endpoint.port()
            }
        }],
        "final": "up"
    });
    value
}

#[tokio::test]
async fn tun_dns_current_missing_fixed_path_replies_servfail_without_stale_drop() {
    let authority = fixed_dns_authority(false);
    let platform =
        PlatformNetwork::new(Arc::new(FixedPathRequired), PlatformNetworkCoverage::all())
            .with_network_authority(authority);
    let value = upstream_dns_config("127.0.0.1:9".parse().unwrap());
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, platform.clone())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    let destination = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
    inject(
        &mut app,
        &UdpDatagram {
            source: source(1).into(),
            destination: destination.into(),
            payload: request("no-path.test", 0x2741),
        },
    )
    .await;
    tokio::time::timeout(BOUND, async {
        while core
            .dns_snapshot()
            .is_none_or(|snapshot| snapshot.responses + snapshot.stale_drops == 0)
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let observed = core.dns_snapshot().unwrap();
    let reply = if observed.responses != 0 {
        Some(receive(&mut app).await)
    } else {
        None
    };
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert!(report.configured_dns_joined);
    assert_eq!(
        observed.stale_drops, 0,
        "a failure in the current scope must produce SERVFAIL"
    );
    let reply = reply.expect("current missing path response");
    assert_eq!(
        (reply.source, reply.destination),
        (destination.into(), source(1).into())
    );
    assert_eq!(&reply.payload[..2], &0x2741_u16.to_be_bytes());
    assert_eq!(reply.payload[3] & 15, 2);
    assert_eq!(observed.responses, 1);
    assert_eq!(observed.failed, 1);
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(report.network_active_leases, 0);
}

#[tokio::test]
async fn tun_dns_old_scope_upstream_reply_is_dropped_after_current_view_changes() {
    let upstream = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let endpoint = upstream.local_addr().unwrap();
    let (entered, ready) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let mut bytes = [0_u8; 512];
        let (count, peer) = upstream.recv_from(&mut bytes).await.unwrap();
        entered.send(()).unwrap();
        released.await.unwrap();
        let mut answer = bytes[..count].to_vec();
        answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        answer[6..8].copy_from_slice(&1_u16.to_be_bytes());
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
        upstream.send_to(&answer, peer).await.unwrap();
    });
    let authority = fixed_dns_authority(true);
    let platform =
        PlatformNetwork::new(Arc::new(FixedPathRequired), PlatformNetworkCoverage::all())
            .with_network_authority(authority.clone());
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&upstream_dns_config(endpoint), platform.clone())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    inject(
        &mut app,
        &UdpDatagram {
            source: source(1).into(),
            destination: SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53).into(),
            payload: request("late-scope.test", 0x2742),
        },
    )
    .await;
    tokio::time::timeout(BOUND, ready).await.unwrap().unwrap();
    authority
        .apply_snapshot(crate::NetworkSourceSnapshot {
            source_epoch: 1,
            accepted_sequence: 2,
            default_ipv4: Some(crate::PathId(7)),
            paths: vec![crate::NetworkPath::new(
                crate::PathId(7),
                Some(Ipv4Addr::LOCALHOST.into()),
            )],
            resolver_view: 2,
        })
        .unwrap();
    release.send(()).unwrap();
    upstream_task.await.unwrap();
    tokio::time::timeout(BOUND, async {
        while core
            .dns_snapshot()
            .is_none_or(|snapshot| snapshot.stale_drops == 0)
        {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let unexpected_reply = app.try_recv().unwrap();
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert!(report.configured_dns_joined);
    assert!(unexpected_reply.is_none());
    let final_dns = report.dns.unwrap();
    assert_eq!(final_dns.responses, 0);
    assert_eq!(final_dns.stale_drops, 1);
    assert_eq!(report.network_active_leases, 0);
}

fn request(name: &str, id: u16) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2] = 1;
    bytes[5] = 1;
    for label in name.split('.') {
        bytes.push(u8::try_from(label.len()).unwrap());
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&[0, 1, 0, 1]);
    bytes
}
fn build_dns_a_reply(req: &[u8], ips: &[Ipv4Addr]) -> Option<Vec<u8>> {
    if req.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    while pos < req.len() && req[pos] != 0 {
        let len = usize::from(req[pos]);
        pos = pos.checked_add(1 + len)?;
    }
    if pos + 5 > req.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([req[pos + 1], req[pos + 2]]);
    let question_end = pos + 5;
    let mut answer = req[..question_end].to_vec();
    let matched: &[Ipv4Addr] = if qtype == 1 { ips } else { &[] };
    answer[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    answer[6..8].copy_from_slice(&u16::try_from(matched.len()).unwrap().to_be_bytes());
    answer[8..12].fill(0);
    for ip in matched {
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        answer.extend_from_slice(&ip.octets());
    }
    Some(answer)
}

fn parse_first_a_record(bytes: &[u8]) -> Ipv4Addr {
    let mut pos = 12usize;
    while pos < bytes.len() && bytes[pos] != 0 {
        pos += 1 + usize::from(bytes[pos]);
    }
    pos += 5; // root 0 + QTYPE(2) + QCLASS(2)
    // Skip answer NAME (pointer or labels)
    if bytes[pos] & 0xc0 == 0xc0 {
        pos += 2;
    } else {
        while pos < bytes.len() && bytes[pos] != 0 {
            pos += 1 + usize::from(bytes[pos]);
        }
        pos += 1;
    }
    let rtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
    assert_eq!(rtype, 1, "expected A record answer");
    let rdlen = usize::from(u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]));
    assert_eq!(rdlen, 4, "expected 4-byte IPv4 RDATA");
    let rdata = &bytes[pos + 10..pos + 14];
    Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])
}

struct LocalDnsPeer {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl LocalDnsPeer {
    async fn start(entries: Vec<(&'static str, Vec<Ipv4Addr>)>) -> Self {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            while let Ok((count, peer)) = socket.recv_from(&mut buf).await {
                let mut pos = 12usize;
                let mut labels = Vec::new();
                while pos < count && buf[pos] != 0 {
                    let len = usize::from(buf[pos]);
                    pos += 1;
                    if pos + len > count {
                        break;
                    }
                    labels.push(String::from_utf8_lossy(&buf[pos..pos + len]).to_ascii_lowercase());
                    pos += len;
                }
                let qname = labels.join(".");
                let ips = entries
                    .iter()
                    .find(|(name, _)| *name == qname)
                    .map_or(&[][..], |(_, ips)| ips.as_slice());
                if let Some(answer) = build_dns_a_reply(&buf[..count], ips) {
                    let _ = socket.send_to(&answer, peer).await;
                }
            }
        });
        Self { address, task }
    }
}

impl Drop for LocalDnsPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn dns_network() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none()
            .with(PlatformNetworkPurpose::FreedomTcp)
            .with(PlatformNetworkPurpose::FreedomUdp)
            .with(PlatformNetworkPurpose::VlessRawTcp)
            .with(PlatformNetworkPurpose::DnsClassicUdp)
            .with(PlatformNetworkPurpose::DnsTcp),
    )
}

fn dns_config(outbounds: Value, rules: Value, dns_endpoint: SocketAddr) -> Value {
    let mut value = configuration(outbounds, rules);
    value["inbound"][0]["settings"]["dns"] = json!({"mode": "hijackOnly"});
    value["dns"] = json!({
        "ipStrategy": "ipv4Only",
        "reverseMapping": true,
        "resolvers": [{
            "tag": "hosts",
            "type": "udp",
            "server": {
                "address": dns_endpoint.ip().to_string(),
                "port": dns_endpoint.port()
            }
        }],
        "final": "hosts"
    });
    value
}
fn dns_fake_ip_config(
    outbounds: Value,
    rules: Value,
    dns_endpoint: SocketAddr,
    fake_domains: &[&str],
) -> Value {
    let mut value = configuration(outbounds, rules);
    value["inbound"][0]["settings"]["dns"] = json!({"mode": "hijackOnly"});
    value["dns"] = json!({
        "ipStrategy": "ipv4Only",
        "resolvers": [
            {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.19.0.0/16"}},
            {
                "tag": "hosts",
                "type": "udp",
                "server": {
                    "address": dns_endpoint.ip().to_string(),
                    "port": dns_endpoint.port()
                }
            }
        ],
        "rules": [
            {"when": {"domain": fake_domains}, "action": {"type": "route", "resolver": "fake"}}
        ],
        "final": "hosts"
    });
    value
}

async fn query(link: &mut MemoryPacketIo, client: SocketAddrV4, name: &str) -> Ipv4Addr {
    let bytes = request(name, 0x2718);
    let destination = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
    inject(
        link,
        &UdpDatagram {
            source: client.into(),
            destination: destination.into(),
            payload: bytes.clone(),
        },
    )
    .await;
    let reply = receive(link).await;
    assert_eq!(
        (reply.source, reply.destination),
        (destination.into(), client.into())
    );
    assert_eq!(&reply.payload[..2], &bytes[..2]);
    assert_eq!(reply.payload[3] & 15, 0);
    assert!(u16::from_be_bytes([reply.payload[6], reply.payload[7]]) > 0);
    parse_first_a_record(&reply.payload)
}

#[tokio::test]
async fn tun_dns_normal_entry_domain_identity_selects_direct_for_tcp_and_udp() {
    for strategy in ["AsIs", "IPIfNonMatch", "IPOnDemand"] {
        let echo = Echo::start().await;
        let target = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let tcp_address = ipv4(target.local_addr().unwrap());
        let target_task = tokio::spawn(async move {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut bytes = Vec::new();
            socket.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"tcp-domain-upload");
            socket.write_all(b"tcp-domain-reply").await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let rules = match strategy {
            "AsIs" => json!([
                {"when":{"domain":["direct.test"]},"action":{"type":"route","outbound":"direct","udpConnect":true}},
                {"action":{"type":"reject","method":"drop"}}
            ]),
            "IPIfNonMatch" => json!([
                {"when":{"domain":["direct.test"]},"action":{"type":"route","outbound":"direct","udpConnect":true}},
                {"action":{"type":"resolve","resolver":"hosts","ipStrategy":"ipv4Only"}},
                {"action":{"type":"reject","method":"drop"}}
            ]),
            "IPOnDemand" => json!([
                {"action":{"type":"resolve","resolver":"hosts","ipStrategy":"ipv4Only"}},
                {"when":{"domain":["direct.test"]},"action":{"type":"route","outbound":"direct","udpConnect":true}},
                {"action":{"type":"reject","method":"drop"}}
            ]),
            _ => unreachable!(),
        };
        let dns_peer = LocalDnsPeer::start(vec![(
            "direct.test",
            vec![Ipv4Addr::LOCALHOST, Ipv4Addr::new(127, 0, 0, 2)],
        )])
        .await;
        let value = dns_fake_ip_config(
            json!([{"tag":"direct","protocol":"direct","dial":{"domainResolver":"hosts","ipStrategy":"ipv4Only"}}]),
            rules,
            dns_peer.address,
            &["direct.test"],
        );
        let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = prepare(&value, dns_network())
            .start(device, TunTcpConfig::default())
            .await
            .unwrap();
        let mapped_ip = query(&mut app, source(1), "direct.test").await;
        // Preserve the packet's FakeIP address in packet replies/records,
        // while the Freedom domain policy resolves via hosts and dials 127.0.0.1.
        let original_udp = SocketAddrV4::new(mapped_ip, echo.target.port());
        let original_tcp = SocketAddrV4::new(mapped_ip, tcp_address.port());
        let udp = datagram(source(1), original_udp, 31, 7);
        inject(&mut app, &udp).await;
        let reply = receive(&mut app).await;
        assert_eq!(reply.payload, udp.payload);
        assert_eq!(reply.source, std::net::SocketAddr::V4(original_udp));
        let (client, mut stream, _) =
            spawn_client(app, TunTcpConfig::default(), source(1), original_tcp).unwrap();
        tokio::time::timeout(BOUND, async {
            stream.write_all(b"tcp-domain-upload").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"tcp-domain-reply");
        })
        .await
        .unwrap();
        target_task.await.unwrap();
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        assert!(report.configured_dns_joined);
        assert!(
            report
                .records
                .iter()
                .any(
                    |record| record.logical_domain.as_deref() == Some("direct.test")
                        && record.outbound_index == Some(0)
                )
        );
        assert!(
            report
                .udp
                .records
                .iter()
                .any(
                    |record| record.logical_domain.as_deref() == Some("direct.test")
                        && record.outbound_index == Some(0)
                )
        );
        assert_eq!(report.records[0].destination, std::net::SocketAddr::V4(original_tcp));
        assert_eq!(report.udp.records[0].destination, std::net::SocketAddr::V4(original_udp));
        assert_eq!(report.dns.unwrap().associations, 0);
        client.stop().await.unwrap();
        assert_eq!(echo.finish().await.len(), 1);
        eprintln!(
            "TUN_DNS_DOMAIN strategy={strategy} original=127.0.0.2 actual_direct=127.0.0.1 tcp=direct udp=direct clean=true"
        );
    }
}

#[tokio::test]
async fn tun_dns_client_isolation_conflict_fallback_and_existing_udp_lease() {
    let echo = Echo::start().await;
    let dns_peer = LocalDnsPeer::start(vec![
        ("direct.test", vec![Ipv4Addr::LOCALHOST]),
        ("other.test", vec![Ipv4Addr::LOCALHOST]),
    ])
    .await;
    let value = dns_config(
        json!([{"tag":"direct","protocol":"direct","dial":{"domainResolver":"hosts","ipStrategy":"ipv4Only"}}]),
        json!([
            {"when":{"domain":["direct.test"]},"action":{"type":"route","outbound":"direct"}},
            {"action":{"type":"reject","method":"drop"}}
        ]),
        dns_peer.address,
    );
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, dns_network())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    // Both clients use the same DNS ID and receive the same real IPv4 address.
    let destination = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
    for (client, name) in [(source(1), "direct.test"), (source(2), "other.test")] {
        inject(
            &mut app,
            &UdpDatagram {
                source: client.into(),
                destination: destination.into(),
                payload: request(name, 19),
            },
        )
        .await;
    }
    let mut replies = vec![receive(&mut app).await, receive(&mut app).await];
    replies.sort_by_key(|reply| reply.destination);
    assert_eq!(replies[0].destination, std::net::SocketAddr::V4(source(1)));
    assert_eq!(replies[1].destination, std::net::SocketAddr::V4(source(2)));
    for reply in replies {
        assert_eq!(&reply.payload[..2], &19u16.to_be_bytes());
    }
    let admitted = datagram(source(1), echo.target, 13, 2);
    inject(&mut app, &admitted).await;
    assert_eq!(receive(&mut app).await.payload, admitted.payload);
    inject(&mut app, &datagram(source(2), echo.target, 17, 3)).await;
    wait(&core, |snapshot| snapshot.blocked_datagrams == 1).await;
    query(&mut app, source(1), "other.test").await;
    let mut fresh = source(1);
    fresh.set_port(fresh.port() + 100);
    inject(&mut app, &datagram(fresh, echo.target, 19, 4)).await;
    wait(&core, |snapshot| snapshot.blocked_datagrams == 2).await;
    // An established session retains its original route and physical lease.
    inject(&mut app, &admitted).await;
    assert_eq!(receive(&mut app).await.payload, admitted.payload);
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(report.udp.snapshot.blocked_datagrams, 2);
    assert_eq!(report.udp.records.len(), 1);
    assert_eq!(
        report.udp.records[0].source,
        std::net::SocketAddr::V4(source(1))
    );
    assert_eq!(report.udp.records[0].outbound_index, Some(0));
    assert_eq!(echo.finish().await.len(), 2);
}

#[tokio::test]
async fn tun_dns_rule_order_preserves_three_domain_strategies() {
    for (strategy, expected) in [("AsIs", None), ("IPIfNonMatch", None), ("IPOnDemand", Some(0))] {
        let echo = Echo::start().await;
        let rules = match strategy {
            "AsIs" => json!([
                {"when":{"dstIp":["127.0.0.1/32"]},"action":{"type":"route","outbound":"direct"}},
                {"when":{"domain":["direct.test"]},"action":{"type":"reject","method":"drop"}},
                {"action":{"type":"reject","method":"drop"}}
            ]),
            "IPIfNonMatch" => json!([
                {"when":{"dstIp":["127.0.0.1/32"]},"action":{"type":"route","outbound":"direct"}},
                {"when":{"domain":["direct.test"]},"action":{"type":"reject","method":"drop"}},
                {"action":{"type":"resolve","resolver":"hosts","ipStrategy":"ipv4Only"}},
                {"when":{"dstIp":["127.0.0.1/32"]},"action":{"type":"route","outbound":"direct"}},
                {"action":{"type":"reject","method":"drop"}}
            ]),
            "IPOnDemand" => json!([
                {"action":{"type":"resolve","resolver":"hosts","ipStrategy":"ipv4Only"}},
                {"when":{"dstIp":["127.0.0.1/32"]},"action":{"type":"route","outbound":"direct"}},
                {"when":{"domain":["direct.test"]},"action":{"type":"reject","method":"drop"}},
                {"action":{"type":"reject","method":"drop"}}
            ]),
            _ => unreachable!(),
        };
        let dns_peer = LocalDnsPeer::start(vec![
            ("direct.test", vec![Ipv4Addr::LOCALHOST]),
        ])
        .await;
        let value = dns_fake_ip_config(
            json!([{"tag":"direct","protocol":"direct","dial":{"domainResolver":"hosts","ipStrategy":"ipv4Only"}}]),
            rules,
            dns_peer.address,
            &["direct.test"],
        );
        let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = prepare(&value, dns_network())
            .start(device, TunTcpConfig::default())
            .await
            .unwrap();
        let mapped_ip = query(&mut app, source(1), "direct.test").await;
        inject(
            &mut app,
            &datagram(source(1), SocketAddrV4::new(mapped_ip, echo.target.port()), 11, 1),
        )
        .await;
        if expected.is_some() {
            assert_eq!(receive(&mut app).await.payload.len(), 11);
        } else {
            wait(&core, |snapshot| snapshot.blocked_datagrams == 1).await;
        }
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        if let Some(index) = expected {
            assert_eq!(report.udp.records[0].outbound_index, Some(index));
        } else {
            assert_eq!(report.udp.snapshot.blocked_datagrams, 1);
            assert_eq!(report.udp.records, Vec::new());
        }
        assert_eq!(echo.finish().await.len(), usize::from(expected.is_some()));
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "verified-domain fixture exercises actual TCP and UDP VLESS headers through one TUN/DNS lifecycle"
)]
async fn tun_dns_verified_domain_reaches_actual_tcp_and_udp_vless_headers() {
    use std::io::{Read, Write};
    use weneed_vless_session::{Account, AccountRegistry, InboundSession};
    use weneed_vless_wire::{Address, Command, HeaderAddons};
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let proxy = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let registry = AccountRegistry::new();
        let mut uuid = [0u8; 16];
        uuid[15] = 1;
        registry
            .add(Account::new(uuid, String::new(), 0, String::new()))
            .unwrap();
        for command in [Command::Udp, Command::Tcp] {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(BOUND)).unwrap();
            socket.set_write_timeout(Some(BOUND)).unwrap();
            let session = InboundSession::new()
                .read_request(&mut socket, &registry)
                .unwrap();
            assert_eq!(session.request().command(), command);
            let destination = session.request().destination().unwrap();
            assert_eq!(
                destination.address,
                Address::Domain("proxy.test".to_owned())
            );
            assert_eq!(destination.port, 4567);
            session
                .send_response(&mut socket, HeaderAddons::default())
                .unwrap();
            if command == Command::Udp {
                let bytes = weneed_vless_wire::decode_datagram(&mut socket).unwrap();
                assert_eq!(bytes, b"udp-domain-wire");
                weneed_vless_wire::encode_datagram(&mut socket, &bytes).unwrap();
            } else {
                let mut bytes = Vec::new();
                socket.read_to_end(&mut bytes).unwrap();
                assert_eq!(bytes, b"tcp-domain-wire");
                socket.write_all(b"tcp-proxy-reply").unwrap();
            }
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
    });
    let dns_peer = LocalDnsPeer::start(vec![
        ("proxy.test", vec![Ipv4Addr::new(203, 0, 113, 10)]),
    ])
    .await;
    let value = dns_fake_ip_config(
        json!([
            {
                "tag":"proxy",
                "protocol":"vless",
                "server":{"address":"127.0.0.1","port":proxy.port()},
                "settings":{"uuid":"00000000-0000-0000-0000-000000000001","udpEncoding":"native"},
                "transport":{"type":"tcp"},
                "security":{"type":"none"}
            }
        ]),
        json!([
            {"when":{"domain":["proxy.test"]},"action":{"type":"route","outbound":"proxy"}},
            {"action":{"type":"reject","method":"drop"}}
        ]),
        dns_peer.address,
        &["proxy.test"],
    );
    let (device, mut app) = MemoryPacketIo::pair(MTU, 64).unwrap();
    let core = prepare(&value, dns_network())
        .start(device, TunTcpConfig::default())
        .await
        .unwrap();
    let mapped_ip = query(&mut app, source(1), "proxy.test").await;
    let destination = SocketAddrV4::new(mapped_ip, 4567);
    inject(
        &mut app,
        &UdpDatagram {
            source: source(1).into(),
            destination: destination.into(),
            payload: b"udp-domain-wire".to_vec(),
        },
    )
    .await;
    assert_eq!(receive(&mut app).await.payload, b"udp-domain-wire");
    let (client, mut stream, _) =
        spawn_client(app, TunTcpConfig::default(), source(1), destination).unwrap();
    tokio::time::timeout(BOUND, async {
        stream.write_all(b"tcp-domain-wire").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"tcp-proxy-reply");
    })
    .await
    .unwrap();
    peer.join().unwrap();
    let report = core.stop().await.unwrap();
    assert!(report.cleanup_clean, "{report:#?}");
    assert_eq!(
        report.udp.records[0].logical_domain.as_deref(),
        Some("proxy.test")
    );
    assert_eq!(report.udp.records[0].outbound_index, Some(0));
    assert_eq!(
        report.records[0].logical_domain.as_deref(),
        Some("proxy.test")
    );
    assert_eq!(report.records[0].outbound_index, Some(0));
    client.stop().await.unwrap();
}

#[tokio::test]
async fn tun_dns_identity_scope_is_required_even_for_as_is_blackhole() {
    use crate::{
        NetworkAdmissionError, NetworkAuthority, NetworkPath, NetworkSourceSnapshot, PathId,
        PlatformNetworkError, TcpDispatchError,
    };
    use weneed_routing_core::{Destination, Host, Network};
    let initial = NetworkSourceSnapshot {
        source_epoch: 81,
        accepted_sequence: 1,
        default_ipv4: Some(PathId(7)),
        paths: vec![NetworkPath::new(
            PathId(7),
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        )],
        resolver_view: 1,
    };
    let authority = NetworkAuthority::from_snapshot(initial.clone()).unwrap();
    let platform = network().with_network_authority(authority.clone());
    let value = configuration(
        json!([{"tag":"direct","protocol":"direct"}]),
        json!([{"when":{"domain":["identity.test"]},"action":{"type":"reject"}}]),
    );
    let config = parse_native_config_json(&value.to_string()).unwrap();
    let bundle = crate::tcp_outbound::raw::prepare_packet_frontend(
        &config,
        NoDns,
        FirstAddress,
        platform.clone(),
        policy(),
        None,
        None,
    )
    .unwrap();
    let scope = authority.resolver_scope();
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
    let logical = Destination::new(
        Network::Udp,
        Host::Domain(DomainName::new("identity.test").unwrap()),
        9,
    );
    let cancel = CancellationToken::new();
    let deadline = std::time::Instant::now() + BOUND;
    let current = bundle
        .udp
        .as_ref()
        .unwrap()
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                logical: logical.clone(),
                scope: Some(scope),
                source: None,
                ..weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                    target.into(),
                    deadline,
                )
            },
            &cancel,
        )
        .await;
    assert!(matches!(
        current,
        Err(weneed_protocols::udp_hooks::UdpDispatchError::Dispatch(
            TcpDispatchError::RouteRejected
        ))
    ));
    let mut changed = initial;
    changed.accepted_sequence = 2;
    changed.resolver_view = 2;
    authority.apply_snapshot(changed).unwrap();
    let stale = bundle
        .udp
        .as_ref()
        .unwrap()
        .open_destination(
            weneed_protocols::udp_hooks::UdpDestinationOpenRequest {
                logical,
                scope: Some(scope),
                source: None,
                ..weneed_protocols::udp_hooks::UdpDestinationOpenRequest::packet(
                    target.into(),
                    deadline,
                )
            },
            &cancel,
        )
        .await;
    assert!(matches!(
        stale,
        Err(weneed_protocols::udp_hooks::UdpDispatchError::Dispatch(
            TcpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(
                NetworkAdmissionError::StaleResolverScope
            ))
        ))
    ));
    let explicit = bundle
        .udp
        .as_ref()
        .expect("UDP dispatcher")
        .open_outbound_index(
            weneed_protocols::udp_hooks::UdpOutboundOpenRequest {
                outbound_index: 0,
                selection: None,
                logical: Destination::new(
                    Network::Udp,
                    Host::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    9,
                ),
                allow_multi_target: false,
                deadline,
                scope: Some(scope),
                source: None,
            },
            &cancel,
        )
        .await;
    assert!(matches!(
        explicit,
        Err(weneed_protocols::udp_hooks::UdpDispatchError::Dispatch(
            TcpDispatchError::Platform(PlatformNetworkError::NetworkAdmission(
                NetworkAdmissionError::StaleResolverScope
            ))
        ))
    ));
    let pending = crate::PendingSocksConnect::new(
        crate::SocksConnectHost::Domain(b"identity.test".to_vec().into()),
        9,
        Vec::new(),
    );
    let stale = bundle
        .dispatcher
        .dispatch_tcp(crate::native_socks_transport::TcpDispatchRequest {
            pending: &pending,
            session_id: None,
            deadline,
            cancel: &cancel,
            scope: Some(scope),
            source: None,
            sniff_source: None,
            report_route_drop: false,
        })
        .await;
    assert!(matches!(
        stale,
        Err(TcpDispatchError::Platform(
            PlatformNetworkError::NetworkAdmission(NetworkAdmissionError::StaleResolverScope)
        ))
    ));
    assert_eq!(platform.report().sockets_created(), 0);
    assert_eq!(authority.snapshot().active_leases, 0);
}
