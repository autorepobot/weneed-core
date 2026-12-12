// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Normal prepare/start/packet path with production fact reducer and monitor.
use super::*;
use weneed_tun_tcp::UdpDatagram;
use weneed_tun_tcp::test_support::{decode_udp_packet, encode_udp_packet};

async fn send(
    link: &mut MemoryPacketIo,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    bytes: &[u8],
) {
    let packet = encode_udp_packet(
        &UdpDatagram {
            source: source.into(),
            destination: destination.into(),
            payload: bytes.to_vec(),
        },
        MTU,
    )
    .unwrap();
    tokio::time::timeout(BOUND, async {
        loop {
            match link.try_send(&packet) {
                Ok(()) => break,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await
    .unwrap();
}
async fn receive(
    link: &mut MemoryPacketIo,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    bytes: &[u8],
) {
    tokio::time::timeout(BOUND, async {
        loop {
            if let Some(packet) = link.try_recv().unwrap() {
                let datagram = decode_udp_packet(&packet, MTU).unwrap();
                assert_eq!(
                    datagram,
                    UdpDatagram {
                        source: destination.into(),
                        destination: source.into(),
                        payload: bytes.to_vec()
                    }
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

fn udp_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

#[derive(Debug)]
struct DnsPolicyObservation {
    descriptor: crate::PlatformSocketDescriptor,
    local: Option<SocketAddr>,
    inspection_error: Option<(io::ErrorKind, Option<i32>)>,
}

#[derive(Debug, Default)]
struct DnsSourcePolicyAudit {
    events: Mutex<Vec<DnsPolicyObservation>>,
}
impl crate::PlatformSocketPolicy for DnsSourcePolicyAudit {
    fn protect(
        &self,
        descriptor: crate::PlatformSocketDescriptor,
        socket: crate::PlatformSocketRef<'_>,
    ) -> Result<(), crate::PlatformPolicyError> {
        // Observation is not a network admission policy. Windows can report
        // WSAEINVAL for getsockname on this deliberately still-unbound socket.
        let (local, inspection_error) = match socket.local_addr() {
            Ok(local) => (local, None),
            Err(error) => (None, Some((error.kind(), error.raw_os_error()))),
        };
        self.events.lock().unwrap().push(DnsPolicyObservation {
            descriptor,
            local,
            inspection_error,
        });
        eprintln!(
            "TUN_DNS_POLICY descriptor={descriptor:?} prebind_local={local:?} inspection_error={inspection_error:?}"
        );
        crate::PlatformSocketPolicy::protect(&AllowAllSocketPolicy, descriptor, socket)
    }
}
impl DnsSourcePolicyAudit {
    fn assert_classic_dns_before_bind(&self) {
        let events = self.events.lock().unwrap();
        let dns: Vec<_> = events
            .iter()
            .filter(|event| event.descriptor.purpose() == PlatformNetworkPurpose::DnsClassicUdp)
            .collect();
        assert_eq!(dns.len(), 1);
        let event = dns[0];
        assert_eq!(event.descriptor.kind(), crate::PlatformSocketKind::Udp);
        assert_eq!(
            event.descriptor.family(),
            crate::PlatformAddressFamily::Ipv4
        );
        match event.inspection_error {
            Some((kind, raw)) => {
                assert_eq!(kind, io::ErrorKind::InvalidInput);
                #[cfg(windows)]
                assert_eq!(raw, Some(10022), "WSAEINVAL is expected only before bind");
                #[cfg(not(windows))]
                panic!("unexpected pre-bind inspection error: {kind:?} {raw:?}");
            }
            None => {
                assert!(
                    event
                        .local
                        .is_none_or(|local| local.ip().is_unspecified() && local.port() == 0)
                );
            }
        }
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "One production source transaction correlates real DNS socket policy, late publication, identities and leases"
)]
async fn tun_dns_production_source_chain_expires_identity_retains_and_invalidates_leases() {
    let phase = Mutex::new("setup");
    let mark_phase = |name: &'static str| {
        *phase.lock().unwrap() = name;
        eprintln!("TUN_DNS_SOURCE_PHASE {name}");
    };
    tokio::time::timeout(BOUND, async {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let static_tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let static_port = static_tcp.local_addr().unwrap().port();
        let static_dns_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = static_tcp.accept().await {
                tokio::spawn(async move {
                    let mut len_buf = [0_u8; 2];
                    while stream.read_exact(&mut len_buf).await.is_ok() {
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut req = vec![0_u8; len];
                        if stream.read_exact(&mut req).await.is_err() {
                            break;
                        }
                        let mut pos = 12usize;
                        while pos < req.len() && req[pos] != 0 {
                            pos += 1 + usize::from(req[pos]);
                        }
                        if pos + 5 > req.len() {
                            break;
                        }
                        let mut ans = req[..pos + 5].to_vec();
                        ans[2..4].copy_from_slice(&[0x81, 0x80]);
                        ans[6..8].copy_from_slice(&1_u16.to_be_bytes());
                        ans[8..12].fill(0);
                        ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
                        let prefix = u16::try_from(ans.len()).unwrap().to_be_bytes();
                        if stream.write_all(&prefix).await.is_err()
                            || stream.write_all(&ans).await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });
        let destination = ipv4(target.local_addr().unwrap());
        let facts = Facts::new();
        let mut value = config(
            json!([{"tag":"direct","protocol":"direct"}]),
            json!([
                {"when":{"domain":["path.test"]},"action":{"type":"route","outbound":"direct","udpConnect":true}},
                {"action":{"type":"reject","method":"drop"}}
            ]),
        );
        value["inbound"][0]["settings"]["dns"] = json!({"mode": "hijackOnly"});
        value["dns"] = json!({
            "ipStrategy": "ipv4Only",
            "reverseMapping": true,
            "cache": {"enabled": false},
            "resolvers": [
                {"tag": "static", "type": "tcp", "server": {"address": "127.0.0.1", "port": static_port}},
                {"tag": "up", "type": "udp", "server": {"address": "127.0.0.1", "port": upstream.local_addr().unwrap().port()}}
            ],
            "rules": [
                {"when": {"domain": ["path.test"]}, "action": {"type": "route", "resolver": "static"}}
            ],
            "final": "up"
        });
        let socket_policy = Arc::new(DnsSourcePolicyAudit::default());
        let platform = PlatformNetwork::new(socket_policy.clone(), PlatformNetworkCoverage::all());
        let prepared = observed(&value, platform.clone(), facts.clone());
        let authority = prepared.network_authority();
        let (device, mut link) = MemoryPacketIo::pair(MTU, 64).unwrap();
        mark_phase("normal configured owner start");
        let core = prepared.start(device, TunTcpConfig::default()).await.unwrap();
        let source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 9, 1), 29001);
        let dns_target = SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, 53), 53);
        let request = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04path\x04test\x00\x00\x01\x00\x01";
        mark_phase("initial static DNS packet response");
        send(&mut link, source, dns_target, request).await;
        let reply = loop {
            if let Some(packet) = link.try_recv().unwrap() { break decode_udp_packet(&packet, MTU).unwrap(); }
            tokio::time::sleep(Duration::from_millis(1)).await;
        };
        assert_eq!((reply.source, reply.destination), (dns_target.into(), source.into()));
        assert_eq!(&reply.payload[..2], &request[..2]);
        mark_phase("old domain Direct UDP lease");
        send(&mut link, source, destination, b"old-domain").await;
        let mut bytes = [0; 1500];
        let (count, old_peer) = target.recv_from(&mut bytes).await.unwrap();
        assert_eq!(old_peer.ip(), "127.0.0.2".parse::<IpAddr>().unwrap());
        target.send_to(&bytes[..count], old_peer).await.unwrap();
        receive(&mut link, source, destination, b"old-domain").await;

        // Delay a real, protected upstream DNS response across the production
        // source/reducer/monitor transaction. It must never become an identity.
        let before_dns = platform.report();
        mark_phase("real delayed physical DNS request");
        let late_request = b"\x23\x45\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04late\x04test\x00\x00\x01\x00\x01";
        send(&mut link, source, dns_target, late_request).await;
        let (late_count, late_peer) = tokio::time::timeout(Duration::from_secs(5), upstream.recv_from(&mut bytes)).await
            .unwrap_or_else(|_| panic!("physical DNS not received: dns={:?} udp={:?} platform={:?} policy={socket_policy:?}", core.dns_snapshot(), core.udp_snapshot(), platform.report())).unwrap();
        socket_policy.assert_classic_dns_before_bind();
        let after_dns = platform.report();
        assert_eq!(after_dns.sockets_created() - before_dns.sockets_created(), 1);
        assert_eq!(after_dns.sockets_protected() - before_dns.sockets_protected(), 1);
        assert_eq!(after_dns.sockets_bound() - before_dns.sockets_bound(), 1);
        assert_eq!(after_dns.connects_started(), before_dns.connects_started());
        // Classic DNS deliberately binds wildcard, unlike leased Freedom UDP.
        // This no-op policy leaves physical source selection to the real OS;
        // injected facts do not install OS routes or bind DNS to path.local.
        assert_eq!(late_peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(late_peer.ip(), old_peer.ip());
        assert_ne!(late_peer.port(), 0);
        assert_eq!(&bytes[12..late_count], &late_request[12..]);
        eprintln!("TUN_DNS_PHYSICAL upstream={} actual_peer={late_peer} purpose=DnsClassicUdp prebind=unbound wildcard_bind=source_contract protected=1 bound=1 business_lease_peer={old_peer}", upstream.local_addr().unwrap());
        let mut late_answer = bytes[..late_count].to_vec();
        late_answer[2..4].copy_from_slice(&[0x81, 0x80]);
        late_answer[6..8].copy_from_slice(&1u16.to_be_bytes());
        late_answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);

        mark_phase("production default and resolver-view change");
        let mut changed = view(2, true, false);
        changed.resolver_view = 2;
        facts.publish(&authority, changed).await;
        mark_phase("late DNS answer rejected before publication");
        upstream.send_to(&late_answer, late_peer).await.unwrap();
        while core.dns_snapshot().unwrap().stale_drops < 1 { tokio::time::sleep(Duration::from_millis(1)).await; }
        assert!(core.dns_report().unwrap().records.is_empty());
        mark_phase("old business lease retained");
        send(&mut link, source, destination, b"retained-domain-flow").await;
        let (count, peer) = target.recv_from(&mut bytes).await.unwrap();
        assert_eq!(peer, old_peer);
        target.send_to(&bytes[..count], peer).await.unwrap();
        receive(&mut link, source, destination, b"retained-domain-flow").await;
        mark_phase("expired identity new tuple uses literal Blackhole");
        let new_source = SocketAddrV4::new(*source.ip(), source.port() + 1);
        send(&mut link, new_source, destination, b"expired-identity").await;
        while core.udp_snapshot().blocked_datagrams != 1 { tokio::time::sleep(Duration::from_millis(1)).await; }

        mark_phase("new view DNS query and association");
        send(&mut link, source, dns_target, request).await;
        loop {
            if let Some(packet) = link.try_recv().unwrap() {
                let reply = decode_udp_packet(&packet, MTU).unwrap();
                assert_eq!(reply.source, std::net::SocketAddr::V4(dns_target));
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        mark_phase("new domain flow selects current physical path");
        let current = SocketAddrV4::new(*source.ip(), source.port() + 2);
        send(&mut link, current, destination, b"new-domain-view").await;
        let (count, current_peer) = target.recv_from(&mut bytes).await.unwrap();
        assert_eq!(current_peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        target.send_to(&bytes[..count], current_peer).await.unwrap();
        receive(&mut link, current, destination, b"new-domain-view").await;
        mark_phase("production old address removal cancels old lease");
        let mut invalid = view(3, true, true);
        invalid.resolver_view = 2;
        facts.publish(&authority, invalid).await;
        while core.udp_snapshot().tasks_joined < 1 { tokio::time::sleep(Duration::from_millis(1)).await; }
        mark_phase("valid current lease survives address transaction");
        send(&mut link, current, destination, b"current-lease-valid").await;
        let (count, peer) = target.recv_from(&mut bytes).await.unwrap();
        assert_eq!(peer, current_peer);
        target.send_to(&bytes[..count], peer).await.unwrap();
        receive(&mut link, current, destination, b"current-lease-valid").await;
        mark_phase("Core stop and configured owner join");
        let report = core.stop().await.unwrap();
        static_dns_task.abort();
        assert!(report.cleanup_clean, "{report:#?}");
        assert_eq!(report.network_active_leases, 0);
        let configured_dns = report.configured_dns.as_ref().unwrap();
        assert_eq!(configured_dns.udp_queries(), 1);
        assert_eq!(configured_dns.cache_inserts(), 0);
        assert_eq!(report.udp.snapshot.blocked_datagrams, 1);
        assert!(report.udp.records.iter().all(|record| record.source != std::net::SocketAddr::V4(new_source)));
        assert_eq!(facts.pending_registrations(), 0);
        assert_eq!(facts.stops.load(Ordering::Acquire), 1);
        eprintln!("TUN_DNS_SOURCE_REDUCER_WORKER default+resolver_view+address identity_expired old_lease_retained_then_invalidated current_lease_retained clean=true");
    }).await.unwrap_or_else(|_| panic!("TUN DNS source-chain timeout during {}", phase.lock().unwrap()));
}

#[tokio::test]
async fn udp_default_switch_old_binding_invalidation_late_reply_and_instance_isolation() {
    tokio::time::timeout(BOUND, async {
        let target = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let destination = ipv4(target.local_addr().unwrap());
        let facts = Facts::new();
        let connected_direct = config(
            json!([{"tag":"direct","protocol":"direct"}]),
            json!([{"when":{"network":["udp"]},"action":{"type":"route","outbound":"direct","udpConnect":true}}]),
        );
        let prepared = observed(&connected_direct, udp_platform(), facts.clone());
        let authority = prepared.network_authority();
        let (io, mut link) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let core = prepared.start(io, TunTcpConfig::default()).await.unwrap();
        let old = SocketAddrV4::new(Ipv4Addr::new(198, 18, 4, 1), 24001);
        let new = SocketAddrV4::new(Ipv4Addr::new(198, 18, 4, 2), 24002);
        let mut buffer = [0; 1500];
        send(&mut link, old, destination, b"old").await;
        let (count, old_peer) = target.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], b"old");
        assert_eq!(old_peer.ip(), "127.0.0.2".parse::<IpAddr>().unwrap());
        target.send_to(b"old", old_peer).await.unwrap();
        receive(&mut link, old, destination, b"old").await;

        facts.publish(&authority, view(2, true, false)).await;
        send(&mut link, old, destination, b"retained").await;
        let (count, retained) = target.recv_from(&mut buffer).await.unwrap();
        assert_eq!(retained, old_peer);
        target.send_to(&buffer[..count], retained).await.unwrap();
        receive(&mut link, old, destination, b"retained").await;
        send(&mut link, new, destination, b"new-path").await;
        let (count, new_peer) = target.recv_from(&mut buffer).await.unwrap();
        assert_eq!(new_peer.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        target.send_to(&buffer[..count], new_peer).await.unwrap();
        receive(&mut link, new, destination, b"new-path").await;

        let (other_io, mut other_link) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let other = prepare(&direct_config(), udp_platform())
            .start(other_io, TunTcpConfig::default())
            .await
            .unwrap();
        send(&mut other_link, old, destination, b"other-instance").await;
        let (count, other_peer) = target.recv_from(&mut buffer).await.unwrap();
        target.send_to(&buffer[..count], other_peer).await.unwrap();
        receive(&mut other_link, old, destination, b"other-instance").await;

        facts.publish(&authority, view(3, true, true)).await;
        while core.udp_snapshot().tasks_joined < 1 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert_eq!(core.udp_snapshot().active_sessions, 1);
        let causal = authority.network_causal_events(0, 512);
        assert!(causal.complete && !causal.gap);
        let selected: Vec<_> = causal.events.iter().filter(|event| {
            event.kind == NetworkCausalEventKind::LeaseSelectedForCancellation
                && event.source_sequence == Some(3)
        }).collect();
        assert_eq!(selected.len(), 1);
        let old_lease = selected[0].lease_id.unwrap();
        let signal = causal.events.iter().find(|event| {
            event.kind == NetworkCausalEventKind::CancellationSignalled
                && event.lease_id == Some(old_lease)
        }).unwrap();
        assert_eq!(signal.cause, Some(NetworkCancellationCause::SourceSnapshot));
        assert_eq!(signal.first_effective, Some(true));
        assert!(causal.events.iter().any(|event| {
            event.kind == NetworkCausalEventKind::OwnerCancellationObserved
                && event.lease_id == Some(old_lease)
                && event.owner == Some(NetworkOwnerKind::DirectUdp)
                && event.related_event == Some(signal.event_sequence)
        }));
        assert!(causal.events.iter().any(|event| event.kind == NetworkCausalEventKind::LeaseDropped && event.lease_id == Some(old_lease)));
        assert_eq!(authority.snapshot().active_leases, 1);
        // Old connected socket has been dropped. A late reply to its exact
        // physical endpoint cannot be delivered to the tuple's next owner.
        target
            .send_to(b"late-old-generation", old_peer)
            .await
            .unwrap();
        send(&mut link, old, destination, b"replacement").await;
        // Windows reports ICMP port-unreachable from the deliberately closed
        // old socket on this sending fixture's next recv. Consume that known
        // probe result; it is not an error on the Core's replacement socket.
        let (count, replacement) = loop {
            match target.recv_from(&mut buffer).await {
                Ok(value) => break value,
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    eprintln!("UDP_LATE_PROBE closed-old-port ICMP observed by fixture");
                }
                Err(error) => panic!("{error}"),
            }
        };
        assert_eq!(replacement.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        target.send_to(&buffer[..count], replacement).await.unwrap();
        receive(&mut link, old, destination, b"replacement").await;
        let report = core.stop().await.unwrap();
        assert!(report.cleanup_clean, "{report:#?}");
        assert_eq!(report.network_active_leases, 0);
        send(&mut other_link, old, destination, b"other-after-stop").await;
        let (count, peer) = target.recv_from(&mut buffer).await.unwrap();
        assert_eq!(peer, other_peer);
        target.send_to(&buffer[..count], peer).await.unwrap();
        receive(&mut other_link, old, destination, b"other-after-stop").await;
        assert!(other.stop().await.unwrap().cleanup_clean);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_receive_activity_extends_idle_deadline_and_invalid_limits_close_once() {
    tokio::time::timeout(BOUND, async {
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = ipv4(target.local_addr().unwrap());
        let (io, mut link) = MemoryPacketIo::pair(MTU, 64).unwrap();
        let config = crate::tun_core::TunUdpConfig {
            idle_timeout: Duration::from_millis(120),
            ..Default::default()
        };
        let core = prepare(&direct_config(), udp_platform())
            .start_with_udp(io, TunTcpConfig::default(), config)
            .await
            .unwrap();
        let source = SocketAddrV4::new(Ipv4Addr::new(198, 18, 5, 1), 25001);
        send(&mut link, source, destination, b"initial").await;
        let (_, peer) = target.recv_from(&mut [0; 1500]).await.unwrap();
        for index in 0..5u8 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            target.send_to(&[index], peer).await.unwrap();
            receive(&mut link, source, destination, &[index]).await;
            assert_eq!(core.udp_snapshot().active_sessions, 1);
        }
        while core.udp_snapshot().idle_expirations == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let report = core.stop().await.unwrap();
        assert_eq!(report.udp.records[0].received_datagrams, 5);
        assert!(report.cleanup_clean, "{report:#?}");
        let (io, _link) = MemoryPacketIo::pair(MTU, 2).unwrap();
        let invalid = crate::tun_core::TunUdpConfig {
            idle_timeout: Duration::MAX,
            ..Default::default()
        };
        assert!(
            prepare(&direct_config(), udp_platform())
                .start_with_udp(io, TunTcpConfig::default(), invalid)
                .await
                .is_err()
        );
    })
    .await
    .unwrap();
}
