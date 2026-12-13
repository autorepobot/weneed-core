// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;
use weneed_platform_net::test_support::SocketWorker;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    Destination, DomainName, FirstAddress, Host, IngressContext, Network, ResolveQuery, Resolver,
};

use crate::config_driven_dns::dhcp::filter_local_dns_endpoints;
use crate::config_driven_dns::fake_ip::{FakeIpRegistry, FakeIpReverseLookup, enter_handoff};
use crate::config_driven_dns::mdns::normalize_mdns_wire_response;
use crate::config_driven_dns::wire_records::RecordQuestion;
use crate::config_driven_dns::{
    DnsIngress, LookupFailure, prepare_dns_plan_with_remote_and_quic,
    spawn_configured_network_with_platform,
};
use crate::tcp_dispatcher::{TcpDispatchError, TcpDispatcher};
use crate::{
    AllowAllSocketPolicy, LocalDnsTestOverrides, PlatformNetwork, PlatformNetworkCoverage,
};

fn permissive_platform() -> PlatformNetwork {
    PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::all(),
    )
}

#[cfg(windows)]
#[test]
fn win32_adapter_dns_info_readonly_query_succeeds() {
    let adapters = weneed_network_source::query_adapter_dns_info().unwrap();
    assert!(!adapters.is_empty(), "expected non-empty adapter DNS list");
}

#[test]
fn fakeip_pool_lease_protection_servfail_eviction_and_shrink_handoff() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
        "dns": {
            "resolvers": [
                {
                    "tag": "fake",
                    "type": "fakeIp",
                    "settings": {
                        "ipv4Range": "198.18.0.0/29",
                        "maxEntries": 3,
                        "ttlSecs": 5
                    }
                },
                {"tag": "real", "type": "hosts", "settings": {"entries": {"real.example": ["127.0.0.10"]}}}
            ],
            "rules": [
                {"when": {"domainSuffix": ["fake"]}, "action": {"type": "route", "resolver": "fake"}}
            ],
            "final": "real"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let dns = plan.dns().unwrap().native().unwrap();
    let reg = FakeIpRegistry::from_plan(dns).unwrap();

    let now = Instant::now();
    let d1 = DomainName::new("a.fake").unwrap();
    let d2 = DomainName::new("b.fake").unwrap();
    let d3 = DomainName::new("c.fake").unwrap();
    let d4 = DomainName::new("d.fake").unwrap();

    // Skips network (.0), +1 gateway (.1), allocates .2, .3, .4 cleanly
    let (ip1, ttl1) = reg.allocate(0, &d1, ResolveQuery::IPV4, 5, now).unwrap();
    assert_eq!(ttl1, 5);
    assert_eq!(ip1, vec!["198.18.0.2".parse::<IpAddr>().unwrap()]);

    // Unenabled family (IPv6 on v4-only pool) yields NOERROR NODATA (EmptyResponse) without consuming a slot
    assert_eq!(
        reg.allocate(0, &d4, ResolveQuery::IPV6, 5, now),
        Err(LookupFailure::EmptyResponse)
    );

    let (ip2, _) = reg.allocate(0, &d2, ResolveQuery::IPV4, 5, now).unwrap();
    let (ip3, _) = reg.allocate(0, &d3, ResolveQuery::IPV4, 5, now).unwrap();
    assert_eq!(ip2, vec!["198.18.0.3".parse::<IpAddr>().unwrap()]);
    assert_eq!(ip3, vec!["198.18.0.4".parse::<IpAddr>().unwrap()]);

    // Same domain renewal reuses existing FakeIP even at capacity
    let (ip1_again, _) = reg.allocate(0, &d1, ResolveQuery::IPV4, 5, now).unwrap();
    assert_eq!(ip1_again, ip1);

    // Pool full and all leases active -> MUST NOT evict; returns SERVFAIL (ResponseCode(2))
    assert_eq!(
        reg.allocate(0, &d4, ResolveQuery::IPV4, 5, now + Duration::from_secs(1)),
        Err(LookupFailure::ResponseCode(2))
    );

    // Unallocated / gateway / broadcast within FakeIP CIDR must return UnmappedInFakeRange
    assert_eq!(
        reg.lookup_ip("198.18.0.1".parse().unwrap(), now),
        FakeIpReverseLookup::UnmappedInFakeRange
    );
    assert_eq!(
        reg.lookup_ip("198.18.0.5".parse().unwrap(), now),
        FakeIpReverseLookup::UnmappedInFakeRange
    );
    assert_eq!(
        reg.lookup_ip("8.8.8.8".parse().unwrap(), now),
        FakeIpReverseLookup::NotFakeIp
    );

    // Hot-reload shrink maxEntries=3 -> 2 preserves overflow leased IP in draining for reverse lookup
    let mut cfg_shrunk = cfg.clone();
    cfg_shrunk["dns"]["resolvers"][0]["settings"]["maxEntries"] = json!(2);
    let plan_shrunk = parse_native_config_json(&cfg_shrunk.to_string()).unwrap();
    let reg_shrunk =
        FakeIpRegistry::from_plan(plan_shrunk.dns().unwrap().native().unwrap()).unwrap();
    {
        let _guard = enter_handoff(Some(Arc::clone(&reg)));
        reg_shrunk.inherit_from_handoff();
    }
    assert_eq!(
        reg_shrunk.lookup_ip(ip1[0], now),
        FakeIpReverseLookup::Mapped(d1.clone())
    );
    assert_eq!(
        reg_shrunk.lookup_ip(ip2[0], now),
        FakeIpReverseLookup::Mapped(d2.clone())
    );
    assert_eq!(
        reg_shrunk.lookup_ip(ip3[0], now),
        FakeIpReverseLookup::Mapped(d3.clone())
    );
    assert_eq!(
        reg_shrunk.allocate(0, &d4, ResolveQuery::IPV4, 5, now + Duration::from_secs(1)),
        Err(LookupFailure::ResponseCode(2))
    );

    // Once leases expire (now + 6s), LRU slot can be recycled cleanly
    let (ip4, _) = reg
        .allocate(0, &d4, ResolveQuery::IPV4, 5, now + Duration::from_secs(6))
        .unwrap();
    assert_eq!(
        reg.lookup_ip(ip4[0], now + Duration::from_secs(6)),
        FakeIpReverseLookup::Mapped(d4)
    );
}

fn handoff_test_registry() -> Arc<FakeIpRegistry> {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
        "dns": {
            "resolvers": [
                {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/29", "ttlSecs": 600}},
                {"tag": "real", "type": "hosts", "settings": {"entries": {"real.example": ["127.0.0.10"]}}}
            ],
            "rules": [{"when": {"domainSuffix": ["fake"]}, "action": {"type": "route", "resolver": "fake"}}],
            "final": "real"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    FakeIpRegistry::from_plan(plan.dns().unwrap().native().unwrap()).unwrap()
}

fn mapped_domains(reg: &FakeIpRegistry) -> Vec<String> {
    let now = Instant::now();
    (0u8..8)
        .filter_map(|host| match reg.lookup_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, host)), now) {
            FakeIpReverseLookup::Mapped(domain) => Some(domain.as_str().to_owned()),
            FakeIpReverseLookup::UnmappedInFakeRange | FakeIpReverseLookup::NotFakeIp => None,
        })
        .collect()
}

/// The `FakeIP` reload handoff is scoped to one thread and one guard frame: two
/// concurrently open handoffs on different threads never see each other, a nested
/// `None` frame masks the outer registry, and dropping a frame restores exactly the
/// previous state (even if an inner guard was leaked).
#[test]
fn fake_ip_handoff_is_thread_scoped_nested_and_masking() {
    let now = Instant::now();
    let alpha = handoff_test_registry();
    let beta = handoff_test_registry();
    alpha
        .allocate(0, &DomainName::new("alpha.fake").unwrap(), ResolveQuery::IPV4, 600, now)
        .unwrap();
    beta.allocate(0, &DomainName::new("beta.fake").unwrap(), ResolveQuery::IPV4, 600, now)
        .unwrap();

    // Both handoff frames are open at the same time on two threads before either
    // thread inherits: a process-global slot would hand both threads the last writer.
    let barrier = std::sync::Barrier::new(2);
    let run = |own: &Arc<FakeIpRegistry>| {
        let _guard = enter_handoff(Some(Arc::clone(own)));
        barrier.wait();
        let fresh = handoff_test_registry();
        fresh.inherit_from_handoff();
        barrier.wait();
        mapped_domains(&fresh)
    };
    let (seen_alpha, seen_beta) = thread::scope(|scope| {
        let a = scope.spawn(|| run(&alpha));
        let b = scope.spawn(|| run(&beta));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(seen_alpha, vec!["alpha.fake".to_owned()]);
    assert_eq!(seen_beta, vec!["beta.fake".to_owned()]);

    // No handoff outside of a guard frame (the threads above left nothing behind here).
    let fresh = handoff_test_registry();
    fresh.inherit_from_handoff();
    let fresh_domains = mapped_domains(&fresh);
    assert!(fresh_domains.is_empty(), "expected empty, got: {fresh_domains:?}");

    {
        let _outer = enter_handoff(Some(Arc::clone(&alpha)));
        {
            let _mask = enter_handoff(None);
            let masked = handoff_test_registry();
            masked.inherit_from_handoff();
            assert!(mapped_domains(&masked).is_empty(), "None frame must mask the outer handoff");
        }
        let restored = handoff_test_registry();
        restored.inherit_from_handoff();
        assert_eq!(mapped_domains(&restored), vec!["alpha.fake".to_owned()]);

        std::mem::forget(enter_handoff(Some(Arc::clone(&beta))));
    }
    // Dropping the outer frame also discarded the leaked inner frame.
    let after = handoff_test_registry();
    after.inherit_from_handoff();
    let after_domains = mapped_domains(&after);
    assert!(after_domains.is_empty(), "expected empty, got: {after_domains:?}");

    // Explicit inheritance from oneself is a no-op instead of a self-deadlock.
    alpha.inherit_from_registry(&alpha);
    assert_eq!(mapped_domains(&alpha), vec!["alpha.fake".to_owned()]);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end FakeIP persistence, restart, reverse routing, and internal bypass test"
)]
fn fakeip_persistence_restart_route_reverse_lookup_and_internal_bypass() {
    let dir = std::env::temp_dir().join(format!(
        "weneed_dns_fakeip_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = json!({
        "general": {
            "schema": {"major": 1, "minor": 0},
            "state": {
                "enabled": true,
                "dir": dir.to_string_lossy(),
                "storeFakeIp": true
            }
        },
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
        "dns": {
            "resolvers": [
                {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/24", "ttlSecs": 60}},
                {"tag": "real", "type": "hosts", "settings": {"entries": {"persist.fake": ["127.0.0.55"]}}}
            ],
            "rules": [
                {"when": {"domainSuffix": ["fake"]}, "action": {"type": "route", "resolver": "fake"}}
            ],
            "final": "real"
        },
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {"tag": "block-decoy", "protocol": "direct"}
        ],
        "route": {
            "rules": [
                {
                    "when": {"all": [{"domainSuffix": ["fake"]}, {"inboundTargetType": ["domain"]}]},
                    "action": {"type": "route", "outbound": "block-decoy"}
                },
                {
                    "when": {"all": [{"domainSuffix": ["fake"]}, {"inboundTargetType": ["ip"]}]},
                    "action": {"type": "route", "outbound": "direct"}
                }
            ],
            "final": "block-decoy"
        }
    });

    let allocated_ip: IpAddr;
    {
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let platform = permissive_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();
        let fake_reg = parts.resolver.fake_ip_registry().unwrap().clone();
        let dom = DomainName::new("persist.fake").unwrap();

        // 1. Internal DNS lookup bypasses fakeIp -> resolves real hosts IP 127.0.0.55
        let real_ips = parts.resolver.lookup(&dom, ResolveQuery::IPV4).unwrap();
        assert_eq!(real_ips, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 55))]);

        // 2. External client DNS query (A/IN) hits fakeIp -> allocates 198.18.0.x with TTL 60, never cached as real
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let ans = rt
            .block_on(parts.resolver.lookup_frontend_with_context(
                &dom,
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                platform.network_authority().resolver_scope(),
                Some(DnsIngress {
                    source: Some("127.0.0.1:40000".parse().unwrap()),
                    target_port: Some(53),
                    network: Network::Udp,
                    inbound: None,
                    client_subnet: None,
                    dnssec_requested: false,
                    record: None,
                    source_rewritten: false,
                    process_owner: std::sync::Arc::new(std::sync::OnceLock::new()),
                    inbound_user: None,
                    inbound_route_id: None,
                    sniff_protocol: None,
                    capture_domain: None,
                }),
                None,
            ))
            .unwrap();
        assert_eq!(ans.addresses.len(), 1);
        allocated_ip = ans.addresses[0];
        assert!(fake_reg.contains_fake_ip(allocated_ip));

        // 3. External client TXT (QTYPE=16) skips fakeIp -> falls through to "real" hosts (NODATA, StaticHosts)
        let txt_ans = rt
            .block_on(parts.resolver.lookup_frontend_with_context(
                &dom,
                ResolveQuery::BOTH,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                platform.network_authority().resolver_scope(),
                Some(DnsIngress {
                    source: Some("127.0.0.1:40000".parse().unwrap()),
                    target_port: Some(53),
                    network: Network::Udp,
                    inbound: None,
                    client_subnet: None,
                    dnssec_requested: false,
                    record: Some(RecordQuestion {
                        name: vec![7, b'p', b'e', b'r', b's', b'i', b's', b't', 4, b'f', b'a', b'k', b'e', 0].into(),
                        kind: 16,
                        class: 1,
                        non_simple: false,
                        authentic_data_requested: false,
                        dnssec_ok: false,
                        checking_disabled: false,
                        recursion_desired: true,
                        client_subnet: None,
                        edns: false,
                        edns_options: None,
                    }),
                    source_rewritten: false,
                    process_owner: std::sync::Arc::new(std::sync::OnceLock::new()),
                    inbound_user: None,
                    inbound_route_id: None,
                    sniff_protocol: None,
                    capture_domain: None,
                }),
                None,
            ))
            .unwrap();
        assert!(
            txt_ans.addresses.is_empty(),
            "expected empty TXT addresses, got: {:?}",
            txt_ans.addresses
        );
        assert!(txt_ans.records.is_none());
        assert_eq!(txt_ans.rcode, 0);
        assert_eq!(
            txt_ans.source,
            crate::config_driven_dns::FrontendDnsSource::StaticHosts
        );

        // 4. TcpDispatcher reverse-maps FakeIP -> preserves inboundTargetType=Ip -> hits "direct" (idx 0)
        //    AND resolves real IP (127.0.0.55) via internal DNS!
        let (dispatcher, _) = TcpDispatcher::from_native_plans(
            plan.outbounds(),
            plan.routing(),
            parts.resolver.clone(),
            FirstAddress,
            platform.clone(),
            Duration::from_millis(20),
        )
        .unwrap();
        let dispatcher = dispatcher.with_fake_ip_registry(Some(Arc::clone(&fake_reg)));
        let cancel = CancellationToken::new();
        let target_fake = Destination::new(Network::Tcp, Host::Ip(allocated_ip), 8080);
        let routed = dispatcher
            .route_target_with_resolver(&target_fake, &parts.resolver, &cancel, &IngressContext::default())
            .unwrap();
        assert_eq!(routed.outbound_index, 0); // matched inboundTargetType=["ip"], NOT ["domain"]!
        assert_eq!(routed.target.host(), &Host::Domain(dom.clone()));
        let direct = dispatcher
            .direct_targets_with_resolver(&routed, &parts.resolver, &cancel, false)
            .unwrap()
            .unwrap();
        assert_eq!(direct[0].address, "127.0.0.55:8080".parse::<SocketAddr>().unwrap());

        // 5. Unallocated IP in FakeIP CIDR fails closed with RouteRejected!
        let bad_target = Destination::new(Network::Tcp, Host::Ip("198.18.0.222".parse().unwrap()), 8080);
        assert!(matches!(
            dispatcher.route_target_with_resolver(&bad_target, &parts.resolver, &cancel, &IngressContext::default()),
            Err(TcpDispatchError::RouteRejected)
        ));

        drop(rt);
        parts.owner.finish().unwrap();
    }

    // Restart with identical CIDR restores mapping from disk
    {
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let parts = spawn_configured_network_with_platform(&prepared, permissive_platform()).unwrap();
        let fake_reg = parts.resolver.fake_ip_registry().unwrap();
        assert_eq!(
            fake_reg.lookup_ip(allocated_ip, Instant::now()),
            FakeIpReverseLookup::Mapped(DomainName::new("persist.fake").unwrap())
        );
        parts.owner.finish().unwrap();
    }

    // Restart with changed CIDR clears stale persisted mappings
    let mut cfg_changed = cfg;
    cfg_changed["dns"]["resolvers"][0]["settings"]["ipv4Range"] = json!("198.19.0.0/24");
    {
        let plan = parse_native_config_json(&cfg_changed.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let parts = spawn_configured_network_with_platform(&prepared, permissive_platform()).unwrap();
        let fake_reg = parts.resolver.fake_ip_registry().unwrap();
        assert_eq!(
            fake_reg.lookup_ip(allocated_ip, Instant::now()),
            FakeIpReverseLookup::NotFakeIp
        );
        parts.owner.finish().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Debug, Default)]
struct TcpDnsProgress {
    accepted: usize,
    lengths_read: usize,
    queries_read: usize,
    replies_written: usize,
}

fn answer_tcp_dns(
    mut stream: std::net::TcpStream,
    progress: &mut TcpDnsProgress,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    // Accepted streams can inherit the listener's nonblocking mode.
    stream.set_nonblocking(false)?;
    let timeout = Some(Duration::from_secs(2));
    stream.set_read_timeout(timeout)?;
    stream.set_write_timeout(timeout)?;
    let mut length = [0; 2];
    stream.read_exact(&mut length)?;
    progress.lengths_read += 1;
    let size = usize::from(u16::from_be_bytes(length));
    if !(12..=usize::from(u16::MAX) - 16).contains(&size) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid DNS query length {size}"),
        ));
    }
    let mut response = vec![0; size];
    stream.read_exact(&mut response)?;
    progress.queries_read += 1;
    response[2] = 0x81;
    response[3] = 0xa0; // AD=1
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    response[8..12].fill(0);
    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 42]);
    stream.write_all(&u16::try_from(response.len()).unwrap().to_be_bytes())?;
    stream.write_all(&response)?;
    progress.replies_written += 1;
    Ok(())
}

fn tcp_dns_peer(listener: std::net::TcpListener) -> SocketWorker<TcpDnsProgress> {
    listener.set_nonblocking(true).unwrap();
    SocketWorker::spawn("dns-tcp-fallback", move |stop| {
        let mut progress = TcpDnsProgress::default();
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    progress.accepted += 1;
                    answer_tcp_dns(stream, &mut progress).unwrap_or_else(|error| {
                        panic!("DNS TCP peer {peer}: {error:?}, {progress:?}")
                    });
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::park_timeout(Duration::from_millis(2));
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => panic!("DNS TCP accept: {error:?}, {progress:?}"),
            }
        }
        progress
    })
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end DHCP loop filter, UDP-to-TCP TC fallback, and mDNS cache-flush test"
)]
fn dhcp_loop_filter_and_tc_fallback_plus_mdns_cache_flush() {
    // 1. Loop rejection filter
    let local = vec!["127.0.0.1:5353".parse().unwrap(), "0.0.0.0:53".parse().unwrap()];
    let filtered = filter_local_dns_endpoints(
        vec![
            "127.0.0.1:53".parse().unwrap(),
            "127.0.0.1:5353".parse().unwrap(),
            "0.0.0.0:53".parse().unwrap(),
            "[fec0:0:0:ffff::1]:53".parse().unwrap(),
            "192.0.2.10:53".parse().unwrap(),
        ],
        &local,
    );
    assert_eq!(filtered, vec!["192.0.2.10:53".parse::<SocketAddr>().unwrap()]);

    // 2. Spawn mock UDP+TCP DNS peer returning TC=1 on UDP and real A + AD=1 on TCP
    let (udp_sock, tcp_listener, mock_addr) = (0..256)
        .find_map(|_| {
            let udp = UdpSocket::bind("127.0.0.1:0").ok()?;
            let addr = udp.local_addr().ok()?;
            let tcp = std::net::TcpListener::bind(addr).ok()?;
            Some((udp, tcp, addr))
        })
        .expect("bind matching UDP + TCP loopback port for mock DNS");
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let tcp = tcp_dns_peer(tcp_listener);
    udp_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();

    let uh = Arc::clone(&udp_hits);
    let udp = SocketWorker::spawn("dns-truncated", move |stop_u| {
        let mut buf = [0u8; 512];
        while !stop_u.load(Ordering::Acquire) {
            let Ok((len, peer)) = udp_sock.recv_from(&mut buf) else {
                continue;
            };
            if len < 12 {
                continue;
            }
            uh.fetch_add(1, Ordering::AcqRel);
            let mut resp = buf[..len].to_vec();
            resp[2] = 0x83; // QR=1, RD=1, TC=1
            resp[3] = 0xa0; // RA=1, AD=1
            resp[6..12].fill(0);
            let _ = udp_sock.send_to(&resp, peer);
        }
    });

    // 3. mDNS mock responder returning ID=0, AD=1, cache-flush class 0x8001
    let mdns_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mdns_addr = mdns_sock.local_addr().unwrap();
    mdns_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let mdns = SocketWorker::spawn("mdns-flush", move |stop_m| {
        let mut buf = [0u8; 512];
        while !stop_m.load(Ordering::Acquire) {
            let Ok((len, peer)) = mdns_sock.recv_from(&mut buf) else {
                continue;
            };
            if len < 12 {
                continue;
            }
            let mut resp = buf[..len].to_vec();
            resp[0..2].copy_from_slice(&0u16.to_be_bytes()); // RFC 6762 ID=0
            resp[2] = 0x84; // QR=1, AA=1
            resp[3] = 0x20; // AD=1
            resp[6..8].copy_from_slice(&1u16.to_be_bytes());
            resp[8..12].fill(0);
            resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0x80, 0x01, 0, 0, 0, 120, 0, 4, 127, 0, 0, 99]);
            let _ = mdns_sock.send_to(&resp, peer);
        }
    });

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
        "dns": {
            "resolvers": [
                {"tag": "dhcp-in", "type": "dhcp"},
                {"tag": "mdns-in", "type": "mdns"}
            ],
            "rules": [
                {"when": {"domainSuffix": ["local"]}, "action": {"type": "route", "resolver": "mdns-in"}}
            ],
            "final": "dhcp-in"
        },
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let platform = permissive_platform().with_local_dns_test_overrides(LocalDnsTestOverrides {
        dhcp_default: Some(vec![mock_addr]),
        dhcp_by_interface: Vec::new(),
        mdns_endpoint: Some(mdns_addr),
    });
    let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();
    let dhcp_dom = DomainName::new("tc-fallback.example").unwrap();
    let lookup = parts.resolver.lookup(&dhcp_dom, ResolveQuery::IPV4);
    let progress = tcp.finish().unwrap();
    udp.finish().unwrap();
    let truncated = udp_hits.load(Ordering::Acquire);
    let ips = lookup.unwrap_or_else(|error| {
        panic!("DHCP fallback at {mock_addr}: {error:?}, UDP queries={truncated}, {progress:?}")
    });
    assert_eq!(ips, vec!["127.0.0.42".parse::<IpAddr>().unwrap()]);
    assert_eq!(truncated, 1);
    assert_eq!(progress.accepted, 1, "{progress:?}");
    assert_eq!(progress.lengths_read, 1, "{progress:?}");
    assert_eq!(progress.queries_read, 1, "{progress:?}");
    assert_eq!(progress.replies_written, 1, "{progress:?}");

    let mdns_dom = DomainName::new("printer.local").unwrap();
    let mdns_ips = parts.resolver.lookup(&mdns_dom, ResolveQuery::IPV4).unwrap();
    assert_eq!(mdns_ips, vec!["127.0.0.99".parse::<IpAddr>().unwrap()]);

    // Also verify frontend RecordQuestion lookup clears AD=1 (`upstream_ad` & `authenticated_channel` false)
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let mdns_ans = rt
        .block_on(parts.resolver.lookup_frontend_with_context(
            &mdns_dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &CancellationToken::new(),
            platform.network_authority().resolver_scope(),
            Some(DnsIngress {
                source: Some("127.0.0.1:40001".parse().unwrap()),
                target_port: Some(53),
                network: Network::Udp,
                inbound: None,
                client_subnet: None,
                dnssec_requested: true,
                record: Some(RecordQuestion {
                    name: vec![7, b'p', b'r', b'i', b'n', b't', b'e', b'r', 5, b'l', b'o', b'c', b'a', b'l', 0].into(),
                    kind: 1,
                    class: 1,
                    non_simple: false,
                    authentic_data_requested: true,
                    dnssec_ok: false,
                    checking_disabled: false,
                    recursion_desired: true,
                    client_subnet: None,
                    edns: false,
                    edns_options: None,
                }),
                source_rewritten: false,
                process_owner: std::sync::Arc::new(std::sync::OnceLock::new()),
                inbound_user: None,
                inbound_route_id: None,
                sniff_protocol: None,
                capture_domain: None,
            }),
            None,
        ))
        .unwrap();
    let mdns_recs = mdns_ans.records.unwrap();
    assert!(!mdns_recs.has_authenticated_data());

    // Verify normalize_mdns_wire_response directly strips 0x8000 & clears AD=1
    let sample = [
        0, 0, 0x84, 0x20, 0, 1, 0, 1, 0, 0, 0, 0,
        7, b'p', b'r', b'i', b'n', b't', b'e', b'r', 5, b'l', b'o', b'c', b'a', b'l', 0,
        0, 1, 0x80, 0x01,
        0xc0, 0x0c, 0, 1, 0x80, 0x01, 0, 0, 0, 60, 0, 4, 127, 0, 0, 99,
    ];
    let norm = normalize_mdns_wire_response(&sample, 0x1234).unwrap();
    assert_eq!(&norm[0..2], &0x1234u16.to_be_bytes());
    assert_eq!(norm[3] & 0x20, 0);
    assert_eq!(&norm[29..31], &1u16.to_be_bytes());
    assert_eq!(&norm[35..37], &1u16.to_be_bytes());

    drop(rt);
    parts.owner.finish().unwrap();
    mdns.finish().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end DNS TCP detour test with dynamic group switch and WireGuard full-config check"
)]
fn dns_tcp_detour_full_config_supports_dynamic_group_switch_and_wireguard() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    crate::dns_runtime_bridge::ensure_dns_runtime_hooks_registered();

    // Helper: tiny local HTTP CONNECT proxy that accepts CONNECT to any host:port and
    // directly speaks RFC 1035 TCP DNS returning `answer_ip` while recording requested host.
    let spawn_connect_dns_proxy = |answer_ip: Ipv4Addr| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let seen_target = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen_target);
        let handle = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let mut hdr = Vec::new();
                let mut b = [0u8; 1];
                while hdr.len() < 4096 {
                    if stream.read_exact(&mut b).is_err() {
                        break;
                    }
                    hdr.push(b[0]);
                    if hdr.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                if let Some(first_line) = String::from_utf8_lossy(&hdr).lines().next() {
                    seen_srv.lock().unwrap().push(first_line.to_owned());
                }
                if stream
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .is_err()
                {
                    continue;
                }
                let mut lbuf = [0u8; 2];
                while stream.read_exact(&mut lbuf).is_ok() {
                    let qlen = usize::from(u16::from_be_bytes(lbuf));
                    let mut q = vec![0u8; qlen];
                    if stream.read_exact(&mut q).is_err() {
                        break;
                    }
                    let mut qend = 12;
                    while qend < q.len() && q[qend] != 0 {
                        qend += 1 + usize::from(q[qend]);
                    }
                    qend = (qend + 5).min(q.len());
                    let mut resp = q[..qend].to_vec();
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                    resp[8..12].fill(0);
                    let oct = answer_ip.octets();
                    resp.extend_from_slice(&[
                        0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, oct[0], oct[1], oct[2], oct[3],
                    ]);
                    let rlen = u16::try_from(resp.len()).unwrap().to_be_bytes();
                    if stream.write_all(&rlen).is_err() || stream.write_all(&resp).is_err() {
                        break;
                    }
                }
            }
        });
        (addr, stop, seen_target, handle)
    };

    let (addr_a, stop_a, seen_a, handle_a) = spawn_connect_dns_proxy(Ipv4Addr::new(198, 51, 100, 11));
    let (addr_b, stop_b, seen_b, handle_b) = spawn_connect_dns_proxy(Ipv4Addr::new(198, 51, 100, 22));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
        "outbound": [
            {"tag": "proxy-a", "protocol": "http", "server": {"address": addr_a.ip().to_string(), "port": addr_a.port()}},
            {"tag": "proxy-b", "protocol": "http", "server": {"address": addr_b.ip().to_string(), "port": addr_b.port()}},
            {"tag": "dns-grp", "group": "selector", "settings": {"members": ["proxy-a", "proxy-b"], "default": "proxy-a"}}
        ],
        "dns": {
            "resolvers": [{
                "tag": "detour-tcp",
                "type": "tcp",
                "server": {"address": "dns-via-group.test", "port": 53},
                "dial": {"detour": "dns-grp"}
            }],
            "final": "detour-tcp"
        },
        "route": {"final": "dns-grp"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let platform = permissive_platform();
    let groups = Arc::new(crate::OutboundGroupRegistry::from_config(&plan));
    let mut prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    prepared
        .attach_remote_dispatcher_for_config(&plan, &platform, None, None)
        .unwrap();
    // Late-bind live OutboundGroupRegistry just like CoreHost / TunRuntimeBridge do.
    let any_groups: Arc<dyn std::any::Any + Send + Sync> =
        Arc::clone(&groups) as Arc<dyn std::any::Any + Send + Sync>;
    prepared.set_detour_outbound_groups(&any_groups);

    let parts = spawn_configured_network_with_platform(&prepared, platform.clone()).unwrap();

    // Positive 1: initial selector member `proxy-a` handles domain-target TCP DNS detour.
    let dom1 = DomainName::new("group-first.test").unwrap();
    let ips1 = parts.resolver.lookup(&dom1, ResolveQuery::IPV4).unwrap();
    assert_eq!(ips1, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))]);
    assert!(
        seen_a.lock().unwrap().iter().any(|l| l.contains("dns-via-group.test:53")),
        "proxy-a must receive domain CONNECT target dns-via-group.test:53"
    );

    // Positive 2: live runtime switch to `proxy-b` immediately takes effect on DNS detour!
    groups.select_member("dns-grp", "proxy-b").unwrap();
    let dom2 = DomainName::new("group-second.test").unwrap();
    let ips2 = parts.resolver.lookup(&dom2, ResolveQuery::IPV4).unwrap();
    assert_eq!(ips2, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22))]);
    assert!(
        seen_b.lock().unwrap().iter().any(|l| l.contains("dns-via-group.test:53")),
        "proxy-b must receive domain CONNECT target after dynamic selector switch"
    );

    parts.owner.finish().unwrap();
    stop_a.store(true, Ordering::Release);
    stop_b.store(true, Ordering::Release);
    let _ = handle_a.join();
    let _ = handle_b.join();

    // Positive 3 vs Negative: WireGuard endpoint detour succeeds under Full config (tcpRelay: true)
    // while OutboundsOnly fails with DetourUnavailable, and tcpRelay: false fails closed!
    let wg_priv = "oK4l+3X0c5c2J9h0x6v1m2n3b4v5c6x7z8a9s0d1f2E=";
    let wg_pub = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1Y=";
    for (tcp_relay, expect_full_ok) in [(true, true), (false, false)] {
        let resolvers_json = if tcp_relay {
            json!([
                {"tag": "h", "type": "hosts", "settings": {"entries": {"wg-peer.test": "127.0.0.1"}}},
                {
                    "tag": "wg-tcp",
                    "type": "tcp",
                    "server": {"address": "wg-dns.test", "port": 53},
                    "dial": {"detour": "wg-dns"}
                }
            ])
        } else {
            json!([
                {"tag": "h", "type": "hosts", "settings": {"entries": {"wg-peer.test": "127.0.0.1"}}}
            ])
        };
        let wg_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "endpoints": [{
                "tag": "wg-dns",
                "type": "wireguard",
                "settings": {
                    "privateKey": wg_priv,
                    "address": ["10.88.0.2/24"],
                    "tcpRelay": tcp_relay,
                    "peers": [{
                        "publicKey": wg_pub,
                        "endpoint": {"address": "127.0.0.1", "port": 51820},
                        "allowedIps": ["0.0.0.0/0"]
                    }]
                }
            }],
            "dns": {
                "resolvers": resolvers_json,
                "final": "h"
            },
            "route": {"final": "direct"}
        });
        let wg_plan = parse_native_config_json(&wg_cfg.to_string()).unwrap();
        let wg_idx = wg_plan
            .outbounds()
            .iter()
            .position(|o| o.tag() == "wg-dns")
            .expect("wireguard outbound index");
        // OutboundsOnly NEVER has wireguard endpoints and must fail.
        assert!(
            crate::rule_set_manager::prepare_dns_detours_from_outbounds(
                wg_plan.outbounds(),
                vec![wg_idx],
                &platform,
                None,
            )
            .is_err(),
            "OutboundsOnly cannot prepare WireGuard DNS detour"
        );
        // Full config succeeds iff tcpRelay is enabled!
        let detour_hook = weneed_dns::hooks::dns_detour_preparer().expect("runtime detour preparer registered");
        let full_res = detour_hook.prepare_dns_detours_full(&wg_plan, vec![wg_idx], &platform, None, None);
        assert_eq!(
            full_res.is_ok(),
            expect_full_ok,
            "Full config WireGuard DNS detour (tcpRelay={tcp_relay}) expected ok={expect_full_ok}, got err={:?}",
            full_res.err()
        );
    }
}

#[cfg(all(feature = "tun-tcp", any(feature = "transport-quic", feature = "transport-xhttp-h3")))]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end DoQ detour domain forwarding, denial, and bind-source test"
)]
fn dns_doq_detour_forwards_detour_domain_and_bind_source() {
    use std::future::Future;
    use std::pin::Pin;
    use rcgen::{CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use crate::dial_detour::{DetourBackend, DetourHub, PlatformNetworkDetourExt as _};
    use crate::tun_udp_outbound::{
        ProtocolUdpReader, ProtocolUdpWriter, TunUdpConnection, TunUdpError, TunUdpOpen,
    };
    use weneed_platform_net::{PlatformIoErrorKind, PlatformNetworkError};

    // Helper UDP bridge implementing ProtocolUdpReader/Writer over a real tokio::net::UdpSocket.
    struct SocketBridgeReader(Arc<tokio::net::UdpSocket>);
    struct SocketBridgeWriter(Arc<tokio::net::UdpSocket>);
    impl ProtocolUdpReader for SocketBridgeReader {
        fn recv<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TunUdpError>> + Send + 'a>> {
            Box::pin(async move {
                let mut buf = vec![0u8; 2048];
                let n = self.0.recv(&mut buf).await.map_err(|e| TunUdpError::Io(e.kind()))?;
                buf.truncate(n);
                Ok(buf)
            })
        }
    }
    impl ProtocolUdpWriter for SocketBridgeWriter {
        fn send<'a>(&'a mut self, payload: &'a [u8]) -> Pin<Box<dyn Future<Output = Result<(), TunUdpError>> + Send + 'a>> {
            Box::pin(async move {
                self.0.send(payload).await.map(|_| ()).map_err(|e| TunUdpError::Io(e.kind()))
            })
        }
        fn close<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = Result<(), TunUdpError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn finish<'a>(&'a mut self) -> Pin<Box<dyn Future<Output = Result<(), TunUdpError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct RecordingUdpDetourBackend {
        forward_to: SocketAddr,
        allow_domain: bool,
        seen_targets: Arc<std::sync::Mutex<Vec<(usize, Destination)>>>,
    }
    impl DetourBackend for RecordingUdpDetourBackend {
        fn connect_tcp<'a>(
            &'a self,
            _outbound_index: usize,
            _target: SocketAddr,
            _deadline: Instant,
            _cancel: CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<tokio::net::TcpStream, PlatformNetworkError>> + Send + 'a>> {
            Box::pin(async {
                Err(PlatformNetworkError::Connect { kind: PlatformIoErrorKind::Other })
            })
        }
        fn open_udp<'a>(
            &'a self,
            outbound_index: usize,
            target: Destination,
            _deadline: Instant,
            _cancel: CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<TunUdpOpen, PlatformNetworkError>> + Send + 'a>> {
            Box::pin(async move {
                self.seen_targets.lock().unwrap().push((outbound_index, target.clone()));
                if !self.allow_domain {
                    return Err(PlatformNetworkError::Connect { kind: PlatformIoErrorKind::Other });
                }
                let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
                    .await
                    .map_err(|_| PlatformNetworkError::Connect { kind: PlatformIoErrorKind::Other })?;
                sock.connect(self.forward_to)
                    .await
                    .map_err(|_| PlatformNetworkError::Connect { kind: PlatformIoErrorKind::Other })?;
                let sock = Arc::new(sock);
                let conn = TunUdpConnection::from_parts(
                    Box::new(SocketBridgeReader(Arc::clone(&sock))),
                    Box::new(SocketBridgeWriter(sock)),
                    None,
                    #[cfg(feature = "transport-mkcp")]
                    None,
                );
                Ok(TunUdpOpen {
                    outbound_index,
                    connection: Some(conn),
                    stream: None,
                    udp_timeout_secs_override: None,
                })
            })
        }
    }

    crate::dns_runtime_bridge::ensure_dns_runtime_hooks_registered();

    // Generate self-signed CA + leaf for `doq-detour.test` and `127.0.0.1`.
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(issuer.der().as_ref());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

    let mut leaf_params = CertificateParams::new(vec![
        "doq-detour.test".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf_der = leaf_cert.der().clone();
    let leaf_key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Spawn a REAL local quinn DoQ server recording peer remote_address().
    let observed_peers = Arc::new(std::sync::Mutex::new(Vec::<SocketAddr>::new()));
    let observed_peers_srv = Arc::clone(&observed_peers);
    let (doq_addr, doq_server_task) = rt.block_on(async {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key_der)
            .unwrap();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let quic_srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let endpoint = quinn::Endpoint::server(quic_srv_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let peers = Arc::clone(&observed_peers_srv);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    peers.lock().unwrap().push(conn.remote_address());
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut lbuf = [0u8; 2];
                        if recv.read_exact(&mut lbuf).await.is_err() {
                            break;
                        }
                        let qlen = usize::from(u16::from_be_bytes(lbuf));
                        let mut q = vec![0u8; qlen];
                        if recv.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        let mut qend = 12;
                        while qend < q.len() && q[qend] != 0 {
                            qend += 1 + usize::from(q[qend]);
                        }
                        qend = (qend + 5).min(q.len());
                        let mut resp = q[..qend].to_vec();
                        resp[0] = 0;
                        resp[1] = 0;
                        resp[2] = 0x81;
                        resp[3] = 0x80;
                        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                        resp[8..12].fill(0);
                        resp.extend_from_slice(&[
                            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 55,
                        ]);
                        let rlen = u16::try_from(resp.len()).unwrap().to_be_bytes();
                        let _ = send.write_all(&rlen).await;
                        let _ = send.write_all(&resp).await;
                        let _ = send.finish();
                    }
                });
            }
        });
        (addr, task)
    });

    let tmp_dir = std::env::temp_dir().join(format!("weneed-doq-detour-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let ca_file = tmp_dir.join("ca.pem");
    std::fs::write(&ca_file, &ca_pem).unwrap();

    // Positive 1: DoQ resolver with domain target + dial.detour passes real `detour_domain`
    // (NOT None and NOT failing quinn with 0.0.0.0) and completes real DoQ exchange!
    let seen_targets = Arc::new(std::sync::Mutex::new(Vec::new()));
    let backend: Arc<dyn DetourBackend> = Arc::new(RecordingUdpDetourBackend {
        forward_to: doq_addr,
        allow_domain: true,
        seen_targets: Arc::clone(&seen_targets),
    });
    let hub = DetourHub::new();
    hub.install(&backend);
    let detour_platform = permissive_platform().with_detour_hub(Some(hub));

    let cfg_detour = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
        "outbound": [{"tag": "udp-proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1088}}],
        "dns": {
            "resolvers": [{
                "tag": "doq-detour",
                "type": "quic",
                "server": {"address": "doq-detour.test", "port": 853},
                "dial": {"detour": "udp-proxy"},
                "tls": {"serverName": "doq-detour.test", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}}
            }],
            "final": "doq-detour"
        },
        "route": {"final": "udp-proxy"}
    });
    let plan_detour = parse_native_config_json(&cfg_detour.to_string()).unwrap();
    let prepared_detour = prepare_dns_plan_with_remote_and_quic(plan_detour.dns(), plan_detour.quic()).unwrap();
    let parts_detour = spawn_configured_network_with_platform(&prepared_detour, detour_platform).unwrap();
    let ips = parts_detour
        .resolver
        .lookup(&DomainName::new("over-doq-detour.test").unwrap(), ResolveQuery::IPV4)
        .unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55))]);
    {
        let targets = seen_targets.lock().unwrap();
        assert!(!targets.is_empty(), "DetourBackend::open_udp must have been invoked");
        assert_eq!(targets[0].1.network(), Network::Udp);
        assert_eq!(targets[0].1.port(), 853);
        assert_eq!(
            targets[0].1.host(),
            &Host::Domain(DomainName::new("doq-detour.test").unwrap()),
            "DoQ dial.detour must forward real detour_domain instead of None"
        );
    }
    parts_detour.owner.finish().unwrap();

    // Negative: when DetourBackend rejects the domain target, DoQ fails cleanly without local fallback.
    let deny_targets = Arc::new(std::sync::Mutex::new(Vec::new()));
    let deny_backend: Arc<dyn DetourBackend> = Arc::new(RecordingUdpDetourBackend {
        forward_to: doq_addr,
        allow_domain: false,
        seen_targets: Arc::clone(&deny_targets),
    });
    let deny_hub = DetourHub::new();
    deny_hub.install(&deny_backend);
    let deny_platform = permissive_platform().with_detour_hub(Some(deny_hub));
    let parts_deny = spawn_configured_network_with_platform(&prepared_detour, deny_platform).unwrap();
    assert!(
        parts_deny
            .resolver
            .lookup(&DomainName::new("denied-doq-detour.test").unwrap(), ResolveQuery::IPV4)
            .is_err()
    );
    assert!(
        !deny_targets.lock().unwrap().is_empty(),
        "denied detour must still have received domain target before failing"
    );
    parts_deny.owner.finish().unwrap();

    // Positive 2: DoQ resolver with `dial.bindAddress: "127.0.0.2"` forwards real `source`
    // and server observes client peer IP 127.0.0.2!
    observed_peers.lock().unwrap().clear();
    let cfg_bind = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{
                "tag": "doq-bind",
                "type": "quic",
                "server": {"address": doq_addr.ip().to_string(), "port": doq_addr.port()},
                "dial": {"bindAddress4": "127.0.0.2"},
                "tls": {"serverName": "doq-detour.test", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}}
            }],
            "final": "doq-bind"
        },
        "route": {"final": "direct"}
    });
    let plan_bind = parse_native_config_json(&cfg_bind.to_string()).unwrap();
    let prepared_bind = prepare_dns_plan_with_remote_and_quic(plan_bind.dns(), plan_bind.quic()).unwrap();
    let parts_bind = spawn_configured_network_with_platform(&prepared_bind, permissive_platform()).unwrap();
    let ips_bind = parts_bind
        .resolver
        .lookup(&DomainName::new("doq-bind-src.test").unwrap(), ResolveQuery::IPV4)
        .unwrap();
    assert_eq!(ips_bind, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55))]);
    assert!(
        observed_peers.lock().unwrap().iter().any(|p| p.ip() == IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
        "DoQ server must observe bound source IP 127.0.0.2, saw {:?}",
        observed_peers.lock().unwrap()
    );
    parts_bind.owner.finish().unwrap();

    doq_server_task.abort();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(all(feature = "tun-tcp", feature = "transport-xhttp-h3"))]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end DoQ and DoH3 four-tuple self-loop SERVFAIL abort test"
)]
fn dns_doq_and_doh3_four_tuple_self_loop_aborts_at_hop_one_with_servfail() {
    use rcgen::{CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    use rustls::pki_types::PrivatePkcs8KeyDer;

    crate::dns_runtime_bridge::ensure_dns_runtime_hooks_registered();

    // Generate CA + leaf cert for `127.0.0.1` and `doq-loop.test`.
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(issuer.der().as_ref());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

    let mut leaf_params = CertificateParams::new(vec![
        "doq-loop.test".to_owned(),
        "127.0.0.1".to_owned(),
    ])
    .unwrap();
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let leaf_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(leaf_cert.der().as_ref());
    let leaf_pem = format!("-----BEGIN CERTIFICATE-----\n{leaf_b64}\n-----END CERTIFICATE-----\n");
    let key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
    let key_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(key_der.secret_pkcs8_der());
    let key_pem = format!("-----BEGIN PRIVATE KEY-----\n{key_b64}\n-----END PRIVATE KEY-----\n");

    let tmp_dir = std::env::temp_dir().join(format!("weneed-doq-loop-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let ca_file = tmp_dir.join("ca.pem");
    let cert_file = tmp_dir.join("leaf.pem");
    let key_file = tmp_dir.join("leaf.key");
    std::fs::write(&ca_file, &ca_pem).unwrap();
    std::fs::write(&cert_file, &leaf_pem).unwrap();
    std::fs::write(&key_file, &key_pem).unwrap();

    // Reserve free loopback ports for real DoQ and DoH3 inbounds.
    let doq_port = crate::test_ports::free_v4_udp_port();
    let doh3_port = crate::test_ports::free_v4_udp_port();

    // Inbound backend service (hosts resolver answering `loop.quic.test -> 198.51.100.88`).
    let backend_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "doq-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": doq_port},
                "settings": {"mode": "doq"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"certFile": cert_file.to_string_lossy(), "keyFile": key_file.to_string_lossy()}]
                    }
                }
            },
            {
                "tag": "doh3-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": doh3_port},
                "settings": {"mode": "doh3", "path": "/dns-query"},
                "security": {
                    "type": "tls",
                    "settings": {
                        "certificates": [{"certFile": cert_file.to_string_lossy(), "keyFile": key_file.to_string_lossy()}]
                    }
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{"tag": "h", "type": "hosts", "settings": {"entries": {"loop.quic.test": "198.51.100.88"}}}],
            "final": "h"
        },
        "route": {"final": "direct"}
    });
    let backend_plan = parse_native_config_json(&backend_cfg.to_string()).unwrap();
    let backend_dns_plan =
        prepare_dns_plan_with_remote_and_quic(backend_plan.dns(), backend_plan.quic()).unwrap();
    let backend_network = permissive_platform();
    let backend_parts =
        spawn_configured_network_with_platform(&backend_dns_plan, backend_network.clone()).unwrap();
    let poll = Duration::from_millis(15);
    let session = crate::SocksSessionPolicy::new(
        crate::SocksHandshakePolicy::new(Duration::from_secs(5), poll).unwrap(),
        Duration::from_secs(10),
        poll,
    )
    .unwrap();
    let listener_policy =
        crate::SocksListenerPolicy::new(32, 32, poll, Duration::from_secs(5), session).unwrap();
    let prepared_ingress = weneed_protocols::dns_inbound::PreparedDnsIngress::new_with_policy_and_quic(
        backend_plan.dns_inbounds(),
        listener_policy,
        Duration::from_secs(3),
        backend_plan.quic(),
        None,
    )
    .unwrap();
    let stop = CancellationToken::new();
    let mut ingress_owner = prepared_ingress
        .start(
            &backend_parts.resolver,
            backend_network.network_authority(),
            stop.clone(),
        )
        .unwrap();
    ingress_owner.activate();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // Positive 1 & 2: Outbound DoQ & DoH3 clients targeting the local DoQ / DoH3 listeners
    // register their real UDP 4-tuples via `StreamReservation::local_addr()`. Because those
    // registries are registered in ACTIVE_INGRESS_REGISTRIES, the DoQ & DoH3 inbounds match
    // `any_active_inbound_loop`, abort at hop 1 with SERVFAIL, and the outbound client returns
    // `SelfLoop` (instead of receiving `198.51.100.88`)!
    for (label, rtype, port) in [
        ("doq", "quic", doq_port),
        ("doh3", "h3", doh3_port),
    ] {
        let resolver_obj = json!({
            "tag": format!("self-{label}"),
            "type": rtype,
            "server": {"address": "127.0.0.1", "port": port},
            "tls": {"serverName": "doq-loop.test", "trust": {"caCertFiles": [ca_file.to_string_lossy()]}}
        });
        let client_cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{"tag": "socks-in", "protocol": "socks", "listen": {"address": "127.0.0.1", "port": 1080}, "settings": {"udpRelay": false}}],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [resolver_obj],
                "final": format!("self-{label}")
            },
            "route": {"final": "direct"}
        });
        let client_plan = parse_native_config_json(&client_cfg.to_string()).unwrap();
        let client_dns =
            prepare_dns_plan_with_remote_and_quic(client_plan.dns(), client_plan.quic()).unwrap();
        let client_network = permissive_platform();
        let client_parts =
            spawn_configured_network_with_platform(&client_dns, client_network.clone()).unwrap();
        let ans = rt
            .block_on(client_parts.resolver.lookup_frontend_with_context(
                &DomainName::new("loop.quic.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(4),
                &CancellationToken::new(),
                client_network.network_authority().resolver_scope(),
                None,
                None,
            ))
            .unwrap();
        assert_eq!(
            ans.rcode, 2,
            "{label} outbound-to-inbound 4-tuple self-loop must abort at hop 1 with SERVFAIL (rcode 2)"
        );
        assert!(
            ans.addresses.is_empty(),
            "{label} self-loop must not resolve backend hosts IP 198.51.100.88, got {:?}",
            ans.addresses
        );
        assert!(
            client_parts
                .resolver
                .lookup(&DomainName::new("loop.quic.test").unwrap(), ResolveQuery::IPV4)
                .is_err(),
            "{label} non-frontend lookup must fail on self-loop"
        );
        client_parts.owner.finish().unwrap();
    }

    // Negative: an external non-looping DoQ client (whose socket is NOT in ACTIVE_INGRESS_REGISTRIES)
    // queries the exact same DoQ listener and resolves `loop.quic.test -> 198.51.100.88` normally!
    let ext_ok = rt.block_on(async {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let qcfg = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(qcfg);
        let conn = ep
            .connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), doq_port), "doq-loop.test")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let query: Vec<u8> = vec![
            0x00, 0x00, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
            4, b'l', b'o', b'o', b'p', 4, b'q', b'u', b'i', b'c', 4, b't', b'e', b's', b't', 0,
            0, 1, 0, 1,
        ];
        let qlen = u16::try_from(query.len()).unwrap().to_be_bytes();
        send.write_all(&qlen).await.unwrap();
        send.write_all(&query).await.unwrap();
        send.finish().unwrap();
        let mut rlen = [0u8; 2];
        recv.read_exact(&mut rlen).await.unwrap();
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
        recv.read_exact(&mut reply).await.unwrap();
        ep.close(0u32.into(), b"done");
        reply
    });
    assert_eq!(ext_ok[3] & 0x0f, 0, "non-looping external DoQ query must return NOERROR");
    assert!(ext_ok.ends_with(&[198, 51, 100, 88]));

    stop.cancel();
    drop(ingress_owner);
    backend_parts.owner.finish().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end G-06 test verifies route.resolve, direct outbound DNS ingress source context propagation, and FakeIP externalClientQuery decoupling"
)]
fn route_resolve_and_direct_outbound_propagate_dns_source_context_and_decouple_fakeip() {
    use crate::routing_resolution::{IngressRequest, NativeRoutePlanner};
    use crate::server_resolution::ServerResolutionBackend;
    use crate::tcp_dispatcher::TcpDispatcher;
    use std::sync::OnceLock;
    use weneed_protocols::native_socks_transport::{NativeFuture, TcpSniffSource};
    use weneed_routing_core::{
        AddressSelector, Destination, Host, InboundIdentity, InboundProtocol, Network,
        ResolveError, Resolver, SniffProtocol, SniffResult, SniffRulePlan,
    };

    struct NoFallbackDns;
    impl Resolver for NoFallbackDns {
        fn lookup(
            &self,
            _domain: &DomainName,
            _query: ResolveQuery,
        ) -> Result<Vec<IpAddr>, ResolveError> {
            Err(ResolveError::failed("legacy fallback must not be called"))
        }
    }

    struct FirstIpSelector;
    impl AddressSelector for FirstIpSelector {
        fn select(&self, _addresses: &[IpAddr]) -> usize {
            0
        }
    }

    struct StaticTlsSniffSource;
    impl TcpSniffSource for StaticTlsSniffSource {
        fn sniff_initial_bytes<'a>(
            &'a mut self,
            _dst_port: u16,
            _plan: &'a SniffRulePlan,
            _capture_http_attrs: bool,
            _already_sniffed: bool,
            _cancellation: &'a CancellationToken,
        ) -> NativeFuture<'a, Result<Option<SniffResult>, crate::TcpDispatchError>> {
            Box::pin(async {
                Ok(Some(SniffResult {
                    protocol: SniffProtocol::Tls,
                    domain: Some(Box::from("app.g06.test")),
                    client: None,
                    http_attrs: None,
                }))
            })
        }
    }

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-vip",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 11080},
                "settings": {"udpRelay": true}
            },
            {
                "tag": "socks-guest",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 11081},
                "settings": {"udpRelay": true}
            }
        ],
        "outbound": [
            {"tag": "direct", "protocol": "direct"},
            {"tag": "direct-vip-resolved", "protocol": "direct"},
            {"tag": "direct-tls-resolved", "protocol": "direct"}
        ],
        "dns": {
            "resolvers": [
                {"tag": "r-fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/16", "ttlSecs": 60}},
                {"tag": "r-vip-user", "type": "hosts", "settings": {"entries": {"app.g06.test": ["198.51.100.11"]}}},
                {"tag": "r-route-id", "type": "hosts", "settings": {"entries": {"app.g06.test": ["198.51.100.22"]}}},
                {"tag": "r-src-udp", "type": "hosts", "settings": {"entries": {"app.g06.test": ["198.51.100.33"]}}},
                {"tag": "r-sniff-tls", "type": "hosts", "settings": {"entries": {"app.g06.test": ["198.51.100.44"]}}},
                {"tag": "r-fallback", "type": "hosts", "settings": {"entries": {"app.g06.test": ["198.51.100.99"]}}}
            ],
            "rules": [
                {"when": {"domain": ["app.g06.test"]}, "action": {"type": "route", "resolver": "r-fake"}},
                {
                    "when": {
                        "all": [
                            {"inbound": ["socks-vip"]},
                            {"inboundProtocol": ["socks"]},
                            {"inboundUser": ["alice"]},
                            {"dstPort": [8443]},
                            {"network": ["tcp"]}
                        ]
                    },
                    "action": {"type": "route", "resolver": "r-vip-user"}
                },
                {
                    "when": {
                        "all": [
                            {"inbound": ["socks-vip"]},
                            {"inboundRouteId": [42]}
                        ]
                    },
                    "action": {"type": "route", "resolver": "r-route-id"}
                },
                {
                    "when": {
                        "all": [
                            {"srcIp": ["10.99.0.0/24"]},
                            {"srcPort": [55123]},
                            {"network": ["udp"]}
                        ]
                    },
                    "action": {"type": "route", "resolver": "r-src-udp"}
                },
                {
                    "when": {
                        "protocol": ["tls"]
                    },
                    "action": {"type": "route", "resolver": "r-sniff-tls"}
                }
            ],
            "final": "r-fallback"
        },
        "route": {
            "rules": [
                {
                    "when": {"all": [{"inbound": ["socks-vip"]}, {"dstPort": [8443]}]},
                    "action": {"type": "resolve", "overrideDest": true}
                },
                {
                    "when": {"dstIp": ["198.51.100.11/32"]},
                    "action": {"type": "route", "outbound": "direct-vip-resolved"}
                },
                {
                    "when": {"all": [{"inbound": ["socks-vip"]}, {"dstPort": [443]}]},
                    "action": {"type": "sniff"}
                },
                {
                    "when": {"all": [{"inbound": ["socks-vip"]}, {"protocol": ["tls"]}, {"dstPort": [443]}]},
                    "action": {"type": "resolve", "overrideDest": true}
                },
                {
                    "when": {"dstIp": ["198.51.100.44/32"]},
                    "action": {"type": "route", "outbound": "direct-tls-resolved"}
                }
            ],
            "final": "direct"
        }
    });

    let config = parse_native_config_json(&cfg.to_string()).expect("G-06 native config should parse");
    let dns_plan =
        prepare_dns_plan_with_remote_and_quic(config.dns(), config.quic()).expect("DNS plan");
    let network = permissive_platform();
    let dns_parts =
        spawn_configured_network_with_platform(&dns_plan, network.clone()).expect("spawn DNS");
    let slot = Arc::new(OnceLock::new());
    slot.set(dns_parts.resolver.clone()).unwrap();
    let backend = ServerResolutionBackend::configured(slot);

    let tcp_routes = TcpDispatcher::from_plans(
        config.outbounds(),
        config.routing(),
        NoFallbackDns,
        FirstIpSelector,
        network.clone(),
        Duration::from_millis(10),
    )
    .expect("TcpDispatcher")
    .with_fake_ip_backend(Some(backend.clone()));

    let planner = NativeRoutePlanner::new(
        tcp_routes,
        backend,
        network.network_authority().clone(),
        false,
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let vip_id = Arc::new(InboundIdentity::new("socks-vip", InboundProtocol::Socks));
    let guest_id = Arc::new(InboundIdentity::new("socks-guest", InboundProtocol::Socks));
    let domain_app = DomainName::new("app.g06.test").unwrap();

    // 1. Positive (route.resolve): inbound + inboundProtocol + inboundUser + dstPort + network
    // MUST skip fakeIp rule (externalClientQuery == false) and match r-vip-user (198.51.100.11).
    let plan_vip_alice = rt
        .block_on(planner.plan_scoped(
            &Destination::new(Network::Tcp, Host::Domain(domain_app.clone()), 8443),
            deadline,
            &cancel,
            None,
            IngressRequest {
                inbound: Some(Arc::clone(&vip_id)),
                username: Some(Box::from("alice")),
                source: Some("10.1.0.10:41000".parse().unwrap()),
                ..IngressRequest::default()
            },
        ))
        .expect("vip alice route.resolve plan");
    assert_eq!(
        plan_vip_alice.outbound_index, 1,
        "alice on socks-vip:8443 must resolve to 198.51.100.11 via r-vip-user and hit direct-vip-resolved"
    );
    assert_eq!(
        plan_vip_alice.target.host(),
        &Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)))
    );

    // 2. Negative (route.resolve wrong inboundUser): bob does NOT match r-vip-user,
    // falls through to r-fallback (198.51.100.99) and routes to direct (outbound 0).
    let plan_vip_bob = rt
        .block_on(planner.plan_scoped(
            &Destination::new(Network::Tcp, Host::Domain(domain_app.clone()), 8443),
            deadline,
            &cancel,
            None,
            IngressRequest {
                inbound: Some(Arc::clone(&vip_id)),
                username: Some(Box::from("bob")),
                source: Some("10.1.0.10:41001".parse().unwrap()),
                ..IngressRequest::default()
            },
        ))
        .expect("vip bob route.resolve plan");
    assert_eq!(plan_vip_bob.outbound_index, 0, "bob must fall back to direct");
    assert_eq!(
        plan_vip_bob.target.host(),
        &Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))
    );

    // 3. Positive (direct outbound DNS with inboundRouteId): no route.resolve step;
    // resolve_native_direct_targets propagates inbound + inboundRouteId=42 -> r-route-id (198.51.100.22).
    let plan_direct_route_id = rt
        .block_on(planner.plan_scoped(
            &Destination::new(Network::Tcp, Host::Domain(domain_app.clone()), 80),
            deadline,
            &cancel,
            None,
            IngressRequest {
                inbound: Some(Arc::clone(&vip_id)),
                route_id: Some(42),
                source: Some("10.1.0.11:41002".parse().unwrap()),
                ..IngressRequest::default()
            },
        ))
        .expect("direct outbound inboundRouteId plan");
    assert_eq!(plan_direct_route_id.outbound_index, 0);
    let direct_ips: Vec<SocketAddr> = plan_direct_route_id
        .direct_targets
        .expect("direct_targets populated")
        .into_iter()
        .map(|t| t.address)
        .collect();
    assert_eq!(
        direct_ips,
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22)), 80)]
    );

    // 4. Positive (direct outbound UDP DNS with srcIp + srcPort + network: udp):
    // skips fakeIp and matches r-src-udp (198.51.100.33).
    let plan_direct_udp = rt
        .block_on(planner.plan_scoped(
            &Destination::new(Network::Udp, Host::Domain(domain_app.clone()), 5353),
            deadline,
            &cancel,
            None,
            IngressRequest {
                inbound: Some(Arc::clone(&guest_id)),
                source: Some("10.99.0.5:55123".parse().unwrap()),
                ..IngressRequest::default()
            },
        ))
        .expect("direct outbound UDP srcIp/srcPort plan");
    assert_eq!(plan_direct_udp.outbound_index, 0);
    let udp_ips: Vec<SocketAddr> = plan_direct_udp
        .direct_targets
        .expect("direct UDP targets populated")
        .into_iter()
        .map(|t| t.address)
        .collect();
    assert_eq!(
        udp_ips,
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 33)), 5353)]
    );

    // 5. Positive (route sniff -> resolve): sniffed protocol=tls propagates into dns.rules[].when.protocol
    // -> r-sniff-tls (198.51.100.44) -> direct-tls-resolved (outbound 2).
    let mut sniff_src = StaticTlsSniffSource;
    let plan_sniff_resolve = rt
        .block_on(planner.plan_scoped_with_sniff(
            &Destination::new(Network::Tcp, Host::Domain(domain_app.clone()), 443),
            deadline,
            &cancel,
            None,
            IngressRequest {
                inbound: Some(Arc::clone(&vip_id)),
                source: Some("10.1.0.12:41003".parse().unwrap()),
                ..IngressRequest::default()
            },
            crate::routing_resolution::InitialSniffInput::Tcp(&mut sniff_src),
        ))
        .expect("sniff -> resolve plan");
    assert_eq!(
        plan_sniff_resolve.outbound_index, 2,
        "sniffed protocol=tls must propagate to dns.rules[].when.protocol -> r-sniff-tls"
    );
    assert_eq!(
        plan_sniff_resolve.target.host(),
        &Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)))
    );

    // 6. Positive external client query decoupling: real external DNS client query MUST STILL
    // hit DNS rule 0 (r-fake) and receive a FakeIP in 198.18.0.0/16!
    let external_ingress = crate::config_driven_dns::DnsIngress {
        source: Some("10.1.0.10:53000".parse().unwrap()),
        target_port: Some(53),
        network: Network::Udp,
        inbound: Some(Arc::new(InboundIdentity::new("dns-in", InboundProtocol::Dns))),
        client_subnet: None,
        dnssec_requested: false,
        record: None,
        source_rewritten: false,
        process_owner: Arc::new(OnceLock::new()),
        inbound_user: None,
        inbound_route_id: None,
        sniff_protocol: None,
        capture_domain: None,
    };
    let ext_ans = rt
        .block_on(dns_parts.resolver.lookup_frontend_external_with_context(
            &domain_app,
            ResolveQuery::IPV4,
            deadline,
            &cancel,
            network.network_authority().resolver_scope(),
            external_ingress,
            None,
        ))
        .expect("external client DNS query");
    assert_eq!(ext_ans.addresses.len(), 1);
    match ext_ans.addresses[0] {
        IpAddr::V4(v4) => assert_eq!(
            v4.octets()[0..2],
            [198, 18],
            "external DNS client query must still receive FakeIP in 198.18.0.0/16, got {v4}"
        ),
        other @ IpAddr::V6(_) => panic!("expected IPv4 FakeIP, got {other}"),
    }

    dns_parts.owner.finish().unwrap();
}
