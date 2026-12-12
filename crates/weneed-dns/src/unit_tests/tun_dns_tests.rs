// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use crate::PlatformNetwork;
use std::collections::HashMap;
use std::net::{SocketAddrV4, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use crate::config_driven_dns::{
    ConfiguredNetworkOwner, ConfiguredNetworkOwnerFailure, ConfiguredNetworkReport, FrontendCname,
    prepare_dns_plan, spawn_configured_network_with_platform,
};
use serde_json::json;
use weneed_config_adapter::parse_native_config_json;

struct TunDnsFixtureOwner {
    owner: Option<ConfiguredNetworkOwner>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TunDnsFixtureOwner {
    fn finish(mut self) -> Result<ConfiguredNetworkReport, ConfiguredNetworkOwnerFailure> {
        let result = self.owner.take().unwrap().finish();
        self.stop_server();
        result
    }

    fn stop_server(&mut self) {
        self.stop.store(true, AtomicOrdering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TunDnsFixtureOwner {
    fn drop(&mut self) {
        self.owner.take();
        self.stop_server();
    }
}

fn spawn_hosts_udp_fixture(
    hosts: &serde_json::Value,
) -> (SocketAddr, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let mut entries = HashMap::<String, Vec<IpAddr>>::new();
    if let Some(map) = hosts.as_object() {
        for (domain, value) in map {
            let mut ips = Vec::new();
            match value {
                serde_json::Value::String(ip) => ips.push(ip.parse().unwrap()),
                serde_json::Value::Array(items) => {
                    for item in items {
                        ips.push(item.as_str().unwrap().parse().unwrap());
                    }
                }
                other => panic!("unsupported test hosts entry: {other}"),
            }
            entries.insert(domain.to_ascii_lowercase(), ips);
        }
    }
    let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let endpoint = socket.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::spawn(move || {
        let mut buffer = [0_u8; 1500];
        while !thread_stop.load(AtomicOrdering::Acquire) {
            let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                continue;
            };
            if length < 12 {
                continue;
            }
            let mut offset = 12;
            let Ok(name) = read_name(&buffer[..length], &mut offset) else {
                continue;
            };
            if offset + 4 > length {
                continue;
            }
            let qtype = u16::from_be_bytes([buffer[offset], buffer[offset + 1]]);
            let question_end = offset + 4;
            let mut response = buffer[..question_end].to_vec();
            let (rcode, matched): (u8, Vec<IpAddr>) =
                if let Some(ips) = entries.get(&name.to_ascii_lowercase()) {
                    let filtered = ips
                        .iter()
                        .copied()
                        .filter(|ip| matches!((qtype, ip), (1, IpAddr::V4(_)) | (28, IpAddr::V6(_))))
                        .collect();
                    (0, filtered)
                } else {
                    (3, Vec::new())
                };
            response[2..4].copy_from_slice(&(0x8180_u16 | u16::from(rcode)).to_be_bytes());
            response[6..8]
                .copy_from_slice(&u16::try_from(matched.len()).unwrap().to_be_bytes());
            response[8..12].fill(0);
            for ip in matched {
                response.extend_from_slice(&[0xc0, 0x0c]);
                response.extend_from_slice(&qtype.to_be_bytes());
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&60_u32.to_be_bytes());
                match ip {
                    IpAddr::V4(v4) => {
                        response.extend_from_slice(&4_u16.to_be_bytes());
                        response.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        response.extend_from_slice(&16_u16.to_be_bytes());
                        response.extend_from_slice(&v6.octets());
                    }
                }
            }
            let _ = socket.send_to(&response, peer);
        }
    });
    (endpoint, stop, thread)
}

fn frontend_static_hosts(
    config: TunDnsConfig,
    hosts: &serde_json::Value,
) -> (TunDns, ConfiguredNetworkOwner) {
    frontend_configured(
        config,
        &json!({
            "resolvers": [{
                "tag": "local-hosts",
                "type": "hosts",
                "settings": {"entries": hosts}
            }],
            "rules": [
                {"when": {"queryType": ["MX"]}, "action": {"type": "reject", "rcode": "refused"}}
            ],
            "final": "local-hosts"
        }),
    )
}

fn frontend(config: TunDnsConfig) -> (TunDns, TunDnsFixtureOwner) {
    frontend_hosts(
        config,
        &json!({"one.test":"127.0.0.1","two.test":"127.0.0.1","v6.test":"2001:db8::1"}),
    )
}
fn frontend_hosts(
    config: TunDnsConfig,
    hosts: &serde_json::Value,
) -> (TunDns, TunDnsFixtureOwner) {
    let (endpoint, stop, thread) = spawn_hosts_udp_fixture(hosts);
    let (dns, owner) = frontend_configured(
        config,
        &json!({
            "resolvers": [{
                "tag": "local-udp",
                "type": "udp",
                "server": {"address": endpoint.ip().to_string(), "port": endpoint.port()},
                "retries": 0
            }],
            "rules": [
                {"when": {"queryType": ["MX"]}, "action": {"type": "reject", "rcode": "refused"}}
            ],
            "final": "local-udp"
        }),
    );
    (
        dns,
        TunDnsFixtureOwner {
            owner: Some(owner),
            stop,
            thread: Some(thread),
        },
    )
}

fn frontend_configured(
    config: TunDnsConfig,
    dns_config: &serde_json::Value,
) -> (TunDns, ConfiguredNetworkOwner) {
    let core = parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10899},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": dns_config,
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    let platform = PlatformNetwork::default();
    let plan = prepare_dns_plan(core.dns()).unwrap();
    let parts = spawn_configured_network_with_platform(&plan, platform.clone()).unwrap();
    (
        TunDns::new(parts.resolver, platform.network_authority().clone(), config).unwrap(),
        parts.owner,
    )
}

#[tokio::test]
async fn native_reverse_mapping_reserves_keys_and_discards_closed_udp_reply() {
    let (mut dns, owner) = frontend(TunDnsConfig {
        association_capacity: 1,
        ..TunDnsConfig::default()
    });
    dns.publication = AssociationPublication::OnDelivery;
    let cancel = CancellationToken::new();
    let first_query = request("one.test", 1, 1);
    let second_query = request("two.test", 2, 1);
    let first = dns
        .query(IpAddr::V4(client()), &first_query, Some(1472), &cancel)
        .await
        .unwrap();
    assert!(first.association.is_some());
    assert_eq!(dns.snapshot().associations, 0);
    let same = dns
        .query(IpAddr::V4(client()), &first_query, Some(1472), &cancel)
        .await
        .unwrap();
    assert!(
        same.association.is_some(),
        "one key can reserve more than one reply"
    );
    drop(same);
    let over_capacity = dns
        .query(IpAddr::V4(client()), &second_query, Some(1472), &cancel)
        .await
        .unwrap();
    assert_eq!(over_capacity.bytes[3] & 0x0f, 2);
    assert!(over_capacity.association.is_none());
    drop(first);
    assert!(dns.clean());

    let (io, _peer) = weneed_tun_tcp::MemoryPacketIo::pair(1500, 4).unwrap();
    let (stack, _accepted, udp) = weneed_tun_tcp::spawn_with_udp(
        io,
        weneed_tun_tcp::TunTcpConfig::default(),
        weneed_tun_tcp::TunUdpPacketConfig::default(),
    )
    .unwrap();
    stack.stop().await.unwrap();
    dns.answer_udp(
        SocketAddrV4::new(client(), 45000).into(),
        SocketAddrV4::new(dns.config.destination, 53).into(),
        &second_query,
        &udp.outgoing,
        &cancel,
    )
    .await;
    assert!(dns.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none());
    assert!(dns.clean());
    assert!(owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_udp_truncation_tcp_retry_gets_complete_multi_address_answer() {
    let addresses: Vec<_> = (1..=32).map(|last| format!("192.0.2.{last}")).collect();
    let (dns, owner) = frontend_hosts(TunDnsConfig::default(), &json!({"large.test":addresses}));
    let cancel = CancellationToken::new();
    let query = request("large.test", 0x2345, 1);
    let truncated = dns
        .query(IpAddr::V4(client()), &query, Some(1472), &cancel)
        .await
        .unwrap();
    assert!(truncated.bytes.len() <= 512);
    assert_eq!(truncated.bytes[2] & 2, 2);
    assert_eq!(word(&truncated.bytes, 6), Ok(0));
    assert_eq!(dns.snapshot().associations, 0);
    let (mut app, mut server) = tokio::io::duplex(31);
    let worker_dns = dns.clone();
    let worker_cancel = cancel.clone();
    let worker = tokio::spawn(async move {
        worker_dns
            .serve_tcp(SocketAddrV4::new(client(), 0).into(), None, &mut server, &worker_cancel, None)
            .await
    });
    app.write_all(&u16::try_from(query.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    app.write_all(&query).await.unwrap();
    let len = app.read_u16().await.unwrap();
    assert!(len > 512);
    let mut response = vec![0; usize::from(len)];
    app.read_exact(&mut response).await.unwrap();
    assert_eq!(word(&response, 6), Ok(32));
    assert_eq!(response[2] & 2, 0);
    assert_eq!(dns.snapshot().associations, 32);
    cancel.cancel();
    worker.await.unwrap().unwrap();
    dns.clear();
    assert!(dns.clean());
    assert!(owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_tcp_idle_and_connection_capacity_release_owned_work() {
    let (dns, owner) = frontend(TunDnsConfig {
        max_tcp_connections: 1,
        tcp_idle_timeout: Duration::from_millis(50),
        ..TunDnsConfig::default()
    });
    let cancel = CancellationToken::new();
    let (_app, mut server) = tokio::io::duplex(16);
    let worker_dns = dns.clone();
    let worker_cancel = cancel.clone();
    let worker = tokio::spawn(async move {
        worker_dns
            .serve_tcp(SocketAddrV4::new(client(), 0).into(), None, &mut server, &worker_cancel, None)
            .await
    });
    tokio::task::yield_now().await;
    assert_eq!(dns.snapshot().active_tcp_connections, 1);
    let (_other_app, mut other) = tokio::io::duplex(16);
    assert_eq!(
        dns.serve_tcp(SocketAddrV4::new(client(), 0).into(), None, &mut other, &cancel, None)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        worker.await.unwrap().unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(dns.snapshot().active_tcp_connections, 0);
    assert!(owner.finish().is_ok());
}
fn request(name: &str, id: u16, kind: u16) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2] = 1;
    bytes[5] = 1;
    write_name(&mut bytes, name).unwrap();
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes
}
fn client() -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, 2)
}

#[test]
fn tun_dns_parser_bounds_and_question_identity() {
    let query = request("MiXeD.test", 0x1234, 28);
    let question = Question::parse(&query).unwrap();
    assert_eq!(question.id, [0x12, 0x34]);
    assert_eq!(question.name, "MiXeD.test");
    assert_eq!(question.kind, 28);
    assert_eq!(question.class, 1);
    let response = question.response(3, &[], false);
    assert_eq!(&response[12..], &query[12..]);
    assert_eq!(response[3] & 15, 3);
    for length in 0..query.len() {
        assert!(Question::parse(&query[..length]).is_err());
    }
    let mut cyclic = vec![0; 18];
    cyclic[5] = 1;
    cyclic[12] = 0xc0;
    cyclic[13] = 12;
    assert!(Question::parse(&cyclic).is_err());
    let mut long = request("test", 1, 1);
    long[12] = 64;
    assert!(Question::parse(&long).is_err());
    let mut counts = query.clone();
    counts[7] = 1;
    assert!(Question::parse(&counts).is_err());
    let mut tail = query.clone();
    tail.push(0);
    assert!(Question::parse(&tail).is_err());
    let mut labels = Vec::new();
    for _ in 0..4 {
        labels.push("a".repeat(63));
    }
    assert!(write_name(&mut Vec::new(), &labels.join(".")).is_none());
}

#[tokio::test]
async fn tun_dns_same_id_clients_are_isolated_and_shared_ip_is_ambiguous() {
    let (dns, owner) = frontend(TunDnsConfig::default());
    let cancel = CancellationToken::new();
    let first = request("one.test", 7, 1);
    let second = request("two.test", 7, 1);
    let other = Ipv4Addr::new(10, 0, 0, 3);
    let (a, b) = tokio::join!(
        dns.query(IpAddr::V4(client()), &first, Some(1472), &cancel),
        dns.query(IpAddr::V4(other), &second, Some(1472), &cancel)
    );
    assert_eq!(&a.unwrap().bytes[..2], &[0, 7]);
    assert_eq!(&b.unwrap().bytes[..2], &[0, 7]);
    assert_eq!(
        dns.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap()
            .domain
            .as_str(),
        "one.test"
    );
    assert_eq!(
        dns.identity(IpAddr::V4(other), IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap()
            .domain
            .as_str(),
        "two.test"
    );
    dns.query(IpAddr::V4(client()), &second, Some(1472), &cancel)
        .await
        .unwrap();
    assert!(dns.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none());
    assert_eq!(dns.snapshot().ambiguous, 1);
    assert_eq!(dns.report().records.len(), 3);
    dns.clear();
    assert!(dns.clean());
    assert!(owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_policy_and_class_return_accurate_refused_or_nodata() {
    let (dns, owner) = frontend(TunDnsConfig::default());
    let cancel = CancellationToken::new();
    let refused = dns
        .query(IpAddr::V4(client()), &request("one.test", 1, 15), None, &cancel)
        .await
        .unwrap();
    assert_eq!(refused.bytes[3] & 15, 5);
    let v6 = dns
        .query(IpAddr::V4(client()), &request("v6.test", 2, 28), None, &cancel)
        .await
        .unwrap();
    assert_eq!(v6.bytes[3] & 15, 0);
    assert_eq!(word(&v6.bytes, 6), Ok(1));
    let empty = dns
        .query(IpAddr::V4(client()), &request("v6.test", 3, 1), None, &cancel)
        .await
        .unwrap();
    assert_eq!(empty.bytes[3] & 15, 0);
    assert_eq!(word(&empty.bytes, 6), Ok(0));
    assert_eq!(dns.snapshot().active_requests, 0);
    dns.clear();
    assert!(owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_capacity_never_evicts_live_conflict_evidence() {
    let (dns, owner) = frontend(TunDnsConfig {
        association_capacity: 1,
        ..TunDnsConfig::default()
    });
    let cancel = CancellationToken::new();
    dns.query(IpAddr::V4(client()), &request("one.test", 1, 1), None, &cancel)
        .await
        .unwrap();
    let denied = dns
        .query(IpAddr::V4(client()), &request("two.test", 2, 1), None, &cancel)
        .await
        .unwrap();
    assert_eq!(denied.bytes[3] & 15, 2);
    assert_eq!(word(&denied.bytes, 6), Ok(0));
    assert_eq!(
        dns.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST))
            .unwrap()
            .domain
            .as_str(),
        "one.test"
    );
    assert_eq!(dns.snapshot().associations, 1);
    assert_eq!(dns.snapshot().capacity_drops, 1);
    dns.clear();
    assert!(owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_tcp_partial_frames_reuse_connection_and_cancel_cleanly() {
    let (dns, owner) = frontend(TunDnsConfig::default());
    let cancel = CancellationToken::new();
    let (mut app, mut server) = tokio::io::duplex(17);
    let worker_dns = dns.clone();
    let worker_cancel = cancel.clone();
    let worker = tokio::spawn(async move {
        worker_dns
            .serve_tcp(SocketAddrV4::new(client(), 0).into(), None, &mut server, &worker_cancel, None)
            .await
    });
    for id in [7, 8] {
        let query = request("one.test", id, 1);
        let prefix = u16::try_from(query.len()).unwrap().to_be_bytes();
        app.write_all(&prefix[..1]).await.unwrap();
        tokio::task::yield_now().await;
        app.write_all(&prefix[1..]).await.unwrap();
        for byte in query {
            app.write_all(&[byte]).await.unwrap();
        }
        let len = app.read_u16().await.unwrap();
        let mut response = vec![0; usize::from(len)];
        app.read_exact(&mut response).await.unwrap();
        assert_eq!(word(&response, 0), Ok(id));
        assert_eq!(word(&response, 6), Ok(1));
    }
    cancel.cancel();
    worker.await.unwrap().unwrap();
    assert_eq!(dns.snapshot().active_tcp_connections, 0);
    assert_eq!(dns.snapshot().active_requests, 0);
    dns.clear();
    assert!(owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_tcp_partial_eof_is_failure_and_never_leaks_connection() {
    let (dns, owner) = frontend(TunDnsConfig::default());
    let cancel = CancellationToken::new();
    let (mut app, mut server) = tokio::io::duplex(64);
    app.write_all(&[0, 30, 1, 2, 3]).await.unwrap();
    app.shutdown().await.unwrap();
    assert_eq!(
        dns.serve_tcp(SocketAddrV4::new(client(), 0).into(), None, &mut server, &cancel, None)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(dns.snapshot().active_tcp_connections, 0);
    assert!(owner.finish().is_ok());
}

#[test]
fn tun_dns_edns_and_tc_preserve_question_and_omit_entire_answer() {
    let mut bytes = request("large.test", 99, 1);
    bytes[11] = 1;
    bytes.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    let question = Question::parse(&bytes).unwrap();
    assert_eq!(question.udp_capacity, 4096);
    let tc = question.response(0, &[], true);
    assert_eq!(tc[2] & 2, 2);
    assert_eq!(word(&tc, 6), Ok(0));
    assert_eq!(word(&tc, 10), Ok(1));
    assert_eq!(&tc[tc.len() - 11..tc.len() - 8], &[0, 0, 41]);
    assert_eq!(
        Question::parse(&request("large.test", 99, 1)).unwrap().name,
        question.name
    );
}

#[tokio::test]
async fn tun_dns_edns_minimal_opt_errors_version_and_unknown_options() {
    let (dns, owner) = frontend_static_hosts(
        TunDnsConfig::default(),
        &json!({"one.test":"127.0.0.1","two.test":"127.0.0.1","v6.test":"2001:db8::1"}),
    );
    let cancel = CancellationToken::new();
    let mut query = request("one.test", 1, 1);
    query[11] = 1;
    // Hop-by-hop EDNS padding (option code 12) is stripped and answered on static hosts,
    // while unknown forwardable experimental options (0xfde8 = 65000) return NOTIMP (rcode 4).
    query.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 4, 0, 12, 0, 0]);
    let reply = dns
        .query(IpAddr::V4(client()), &query, Some(1472), &cancel)
        .await
        .unwrap();
    assert_eq!(word(&reply.bytes, 10), Ok(1));
    assert_eq!(word(&reply.bytes, 6), Ok(1));
    let opt = reply.bytes.len() - 11;
    assert_eq!(word(&reply.bytes, opt + 3), Ok(1472));
    assert_eq!(reply.bytes[opt + 7], 0x80);
    let mut experimental = request("one.test", 1, 1);
    experimental[11] = 1;
    experimental.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 4, 0xfd, 0xe8, 0, 0]);
    let experimental_reply = dns
        .query(IpAddr::V4(client()), &experimental, Some(1472), &cancel)
        .await
        .unwrap();
    assert_eq!(experimental_reply.bytes[3] & 15, 4);
    assert_eq!(word(&experimental_reply.bytes, 6), Ok(0));
    assert_eq!(word(&experimental_reply.bytes, 10), Ok(1));
    let mut bad_version = query.clone();
    let opt = query.len() - 15;
    bad_version[opt + 6] = 1;
    let bad = dns
        .query(IpAddr::V4(client()), &bad_version, None, &cancel)
        .await
        .unwrap();
    assert_eq!(bad.bytes[3] & 15, 0);
    assert_eq!(bad.bytes[bad.bytes.len() - 6], 1);
    assert_eq!(word(&bad.bytes, 10), Ok(1));
    let mut bad_option = query.clone();
    *bad_option.last_mut().unwrap() = 1;
    let formerr = dns
        .query(IpAddr::V4(client()), &bad_option, Some(1472), &cancel)
        .await
        .unwrap();
    assert_eq!(formerr.bytes[3] & 15, 1);
    assert_eq!(word(&formerr.bytes, 10), Ok(1));
    let mut duplicate = query.clone();
    duplicate[11] = 2;
    let formerr = dns
        .query(IpAddr::V4(client()), &duplicate, Some(1472), &cancel)
        .await
        .unwrap();
    assert_eq!(formerr.bytes[3] & 15, 1);
    assert_eq!(word(&formerr.bytes, 10), Ok(1));
    let mut refused = request("one.test", 2, 15);
    refused[11] = 1;
    refused.extend_from_slice(&query[opt..]);
    let refused = dns.query(IpAddr::V4(client()), &refused, None, &cancel).await.unwrap();
    assert_eq!(refused.bytes[3] & 15, 5);
    assert_eq!(word(&refused.bytes, 10), Ok(1));
    dns.clear();
    assert!(owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_instance_scope_expiry_and_zero_ttl_guard() {
    let (dns, owner) = frontend(TunDnsConfig::default());
    let (other, other_owner) = frontend(TunDnsConfig::default());
    let cancel = CancellationToken::new();
    dns.query(IpAddr::V4(client()), &request("one.test", 1, 1), None, &cancel)
        .await
        .unwrap();
    assert!(other.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none());
    let scope = dns.authority.resolver_scope();
    let zero = FrontendDnsAnswer {
        records: None,
        rewrite_ttl: None,
        ip_strategy: NativeDnsIpStrategy::default(),
        addresses: vec![Ipv4Addr::LOCALHOST.into()],
        cnames: vec![],
        valid_until: Some(Instant::now()),
        source: FrontendDnsSource::Upstream,
        rcode: 0,
        resolver_scope: scope,
        server: None,
    };
    assert!(dns.publish(
        IpAddr::V4(client()),
        &Question::parse(&request("two.test", 2, 1)).unwrap(),
        &zero,
        Instant::now()
    ));
    assert!(dns.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none());
    dns.update(|s| {
        for entry in s.entries.values_mut() {
            entry.expires = Instant::now();
        }
    });
    assert!(dns.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST)).is_none());
    assert_eq!(dns.snapshot().associations, 0);
    dns.authority.stop();
    assert!(dns.authority.publish_resolution(scope, ()).is_err());
    assert!(owner.finish().is_ok());
    assert!(other_owner.finish().is_ok());
}

#[test]
fn tun_dns_composed_cname_records_require_one_acyclic_contiguous_chain() {
    let question = Question::parse(&request("AlIaS.TeSt", 7, 1)).unwrap();
    let authority = NetworkAuthority::default();
    let cases = [
        (vec![], true),
        (vec![("alias.test", "terminal.test")], true),
        (
            vec![
                ("ALIAS.TEST", "Canonical.Test"),
                ("canonical.test", "terminal.test"),
            ],
            true,
        ),
        (vec![("alias.test", "ALIAS.TEST")], false),
        (
            vec![
                ("alias.test", "canonical.test"),
                ("canonical.test", "alias.test"),
            ],
            false,
        ),
        (
            vec![
                ("alias.test", "canonical.test"),
                ("other.test", "terminal.test"),
            ],
            false,
        ),
        (
            vec![
                ("alias.test", "canonical.test"),
                ("alias.test", "terminal.test"),
            ],
            false,
        ),
    ];
    for (links, valid) in cases {
        let answer = FrontendDnsAnswer {
            records: None,
            rewrite_ttl: None,
            ip_strategy: NativeDnsIpStrategy::default(),
            addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            cnames: links
                .iter()
                .map(|(owner, target)| FrontendCname {
                    owner: (*owner).to_owned(),
                    target: (*target).to_owned(),
                    ttl: 60,
                })
                .collect(),
            valid_until: Some(Instant::now() + Duration::from_mins(1)),
            source: FrontendDnsSource::Upstream,
            server: None,
            rcode: 0,
            resolver_scope: authority.resolver_scope(),
        };
        assert_eq!(
            answer_records(&question, &answer, 59).is_some(),
            valid,
            "{links:?}"
        );
    }
}

async fn cname_upstream(
    target: &str,
    rcode: u8,
    with_address: bool,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = socket.local_addr().unwrap();
    let target = target.to_owned();
    let task = tokio::spawn(async move {
        let mut buffer = [0; 512];
        let (length, peer) =
            tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        let mut offset = 12;
        assert_eq!(
            read_name(&buffer[..length], &mut offset).unwrap(),
            "canonical.test"
        );
        let mut response = buffer[..offset + 4].to_vec();
        response[2..4].copy_from_slice(&(0x8180u16 | u16::from(rcode)).to_be_bytes());
        response[6..8].copy_from_slice(&(1 + u16::from(with_address)).to_be_bytes());
        response[8..12].fill(0);
        let mut wire_name = Vec::new();
        write_name(&mut wire_name, &target).unwrap();
        response.extend(record("canonical.test", 5, 60, &wire_name).unwrap());
        if with_address {
            response.extend(record(&target, 1, 60, &Ipv4Addr::LOCALHOST.octets()).unwrap());
        }
        socket.send_to(&response, peer).await.unwrap();
    });
    (endpoint, task)
}

fn alias_dns_config(endpoint: SocketAddr) -> serde_json::Value {
    json!({
        "ipStrategy": "ipv4Only",
        "resolvers": [
            {
                "tag": "local-hosts",
                "type": "hosts",
                "settings": {"entries": {"alias.test": "canonical.test"}}
            },
            {
                "tag": "upstream",
                "type": "udp",
                "server": {"address": endpoint.ip().to_string(), "port": endpoint.port()},
                "retries": 0
            }
        ],
        "rules": [
            {"when": {"domain": ["alias.test"]}, "action": {"type": "route", "resolver": "local-hosts"}}
        ],
        "final": "upstream"
    })
}

#[tokio::test]
async fn tun_dns_composed_cname_wire_failure_precedes_association_publication() {
    tokio::time::timeout(Duration::from_secs(10), async {
        for (target, upstream_rcode, with_address, expected_rcode, expected_answers) in [
            ("alias.test", 0, true, 2, 0),
            ("alias.test", 3, false, 2, 0),
            ("terminal.test", 0, true, 0, 3),
            ("terminal.test", 0, false, 0, 2),
            ("terminal.test", 3, false, 3, 2),
        ] {
            let (endpoint, upstream) = cname_upstream(target, upstream_rcode, with_address).await;
            let (dns, owner) =
                frontend_configured(TunDnsConfig::default(), &alias_dns_config(endpoint));
            let cancel = CancellationToken::new();
            let query = request("AlIaS.TeSt", 7, 1);
            let reply = dns
                .query(IpAddr::V4(client()), &query, Some(1472), &cancel)
                .await
                .unwrap();
            upstream.await.unwrap();
            let repeated = if with_address {
                Some(
                    dns.query(IpAddr::V4(client()), &query, Some(1472), &cancel)
                        .await
                        .unwrap(),
                )
            } else {
                None
            };
            let identity = dns.identity(IpAddr::V4(client()), IpAddr::V4(Ipv4Addr::LOCALHOST));
            let snapshot = dns.snapshot();
            dns.clear();
            let backend = owner.finish().unwrap();
            for response in std::iter::once(&reply).chain(repeated.as_ref()) {
                assert_eq!(
                    response.bytes[3] & 15,
                    expected_rcode,
                    "{target} / {upstream_rcode}"
                );
                assert_eq!(word(&response.bytes, 6).unwrap(), expected_answers);
                let mut question_offset = 12;
                assert_eq!(
                    read_name(&response.bytes, &mut question_offset).unwrap(),
                    "AlIaS.TeSt"
                );
            }
            assert_eq!(identity.is_some(), with_address && expected_rcode == 0);
            assert_eq!(snapshot.active_requests, 0);
            if expected_rcode == 2 {
                assert_eq!(snapshot.associations, 0);
                assert!(snapshot.failed >= 1);
            }
            assert_eq!(backend.udp_queries(), 1);
            assert_eq!(backend.cache_hits(), usize::from(with_address));
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tun_dns_composed_cname_preserves_legacy_address_lookup() {
    let (endpoint, upstream) = cname_upstream("alias.test", 0, true).await;
    let (dns, owner) = frontend_configured(TunDnsConfig::default(), &alias_dns_config(endpoint));
    let resolver = dns.resolver.clone();
    let addresses = tokio::task::spawn_blocking(move || {
        resolver.lookup_with_context(
            &DomainName::new("alias.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &CancellationToken::new(),
        )
    })
    .await
    .unwrap()
    .unwrap();
    upstream.await.unwrap();
    let report = owner.finish().unwrap();
    assert_eq!(addresses, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    assert_eq!(report.udp_queries(), 1);
}

#[tokio::test]
async fn tun_dns_ipv6_source_and_aaaa_rules_work_without_host_af_inet6_socket() {
    let config = weneed_config_adapter::parse_native_config_json(
        &json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "ruleSets": [
                {"tag": "v6-clients", "type": "inline", "settings": {"rules": [{"ip": ["2001:db8:42::/48"]}]}}
            ],
            "inbound": [{
                "tag": "dns-in",
                "protocol": "dns",
                "listen": {"address": "127.0.0.1", "port": 15353},
                "settings": {}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{"tag": "local-hosts", "type": "hosts", "settings": {"entries": {"v6.test": ["2001:db8::99"]}}}],
                "rules": [
                    {
                        "when": {"all": [
                            {"srcRuleSet": ["v6-clients"]},
                            {"queryType": ["AAAA"]},
                            {"ipVersion": [6]}
                        ]},
                        "action": {"type": "route", "resolver": "local-hosts"}
                    },
                    {"action": {"type": "reject", "rcode": "nxdomain"}}
                ],
                "final": "local-hosts"
            },
            "route": {"final": "direct"}
        })
        .to_string(),
    )
    .unwrap();
    let platform = PlatformNetwork::default();
    let plan = crate::config_driven_dns::prepare_dns_plan_with_remote(config.dns()).unwrap();
    let parts = spawn_configured_network_with_platform(&plan, platform.clone()).unwrap();
    let dns = TunDns::for_socket_ingress(
        parts.resolver,
        platform.network_authority().clone(),
        TunDnsConfig::default(),
        Arc::new(InboundIdentity::new("dns-in", weneed_routing_core::InboundProtocol::Dns)),
        Duration::from_secs(2),
    )
    .unwrap();
    let cancel = CancellationToken::new();
    let query = request("v6.test", 0x1680, 28);
    let permitted = dns
        .answer_stream_message(
            Some("[2001:db8:42::7]:53000".parse().unwrap()),
            15353,
            Network::Udp,
            &query,
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(permitted.bytes[3] & 0x0f, 0);
    assert_eq!(word(&permitted.bytes, 6), Ok(1));
    assert_eq!(
        &permitted.bytes[permitted.bytes.len() - 16..],
        &"2001:db8::99".parse::<std::net::Ipv6Addr>().unwrap().octets()
    );

    let denied = dns
        .answer_stream_message(
            Some("[::1]:53001".parse().unwrap()),
            15353,
            Network::Udp,
            &query,
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(denied.bytes[3] & 0x0f, 3);
    assert!(parts.owner.finish().is_ok());
}

#[tokio::test]
async fn tun_dns_sibling_tun_ips_correlates_ipv4_and_ipv6_client_identities() {
    let v4_client = Ipv4Addr::new(172, 19, 0, 1);
    let v6_client: std::net::Ipv6Addr = "fd00:172:19::1".parse().unwrap();
    let (dns, owner) = frontend(TunDnsConfig {
        sibling_tun_ips: vec![(v4_client, v6_client)],
        ..TunDnsConfig::default()
    });
    let cancel = CancellationToken::new();
    let v6_query = request("v6.test", 0x3344, 28);
    let reply = dns
        .query(IpAddr::V4(v4_client), &v6_query, Some(1472), &cancel)
        .await
        .unwrap();
    assert_eq!(reply.bytes[3] & 0x0f, 0);
    assert_eq!(word(&reply.bytes, 6), Ok(1));

    let v6_target: IpAddr = "2001:db8::1".parse().unwrap();
    let identity = dns
        .identity(IpAddr::V6(v6_client), v6_target)
        .expect("sibling IPv6 flow must inherit IPv4 DNS AAAA identity");
    assert_eq!(identity.domain.as_str(), "v6.test");

    let a_query = request("one.test", 0x3345, 1);
    let a_reply = dns
        .query(IpAddr::V6(v6_client), &a_query, Some(1472), &cancel)
        .await
        .unwrap();
    assert_eq!(a_reply.bytes[3] & 0x0f, 0);
    let v4_identity = dns
        .identity(IpAddr::V4(v4_client), IpAddr::V4(Ipv4Addr::LOCALHOST))
        .expect("sibling IPv4 flow must inherit IPv6 DNS A identity");
    assert_eq!(v4_identity.domain.as_str(), "one.test");

    dns.clear();
    assert!(owner.finish().is_ok());
}

#[test]
fn c09_tun_dns_hijack_all_excludes_loopback_and_host_interface_ips() {
    let (mut tun_dns, owner) = frontend(TunDnsConfig::default());
    let host_lan_v4: IpAddr = "192.168.50.10".parse().unwrap();
    let host_lan_v6: IpAddr = "fd00:50::10".parse().unwrap();
    tun_dns.interception = weneed_config_adapter::NativeTunDnsPlan::HijackAll;
    let tun_dns = tun_dns.with_excluded_host_ips([host_lan_v4, host_lan_v6]);

    // Loopback & systemd-resolved stub & host-own interface IPs MUST NOT be intercepted.
    assert!(!tun_dns.intercepts("127.0.0.53:53".parse().unwrap()));
    assert!(!tun_dns.intercepts("127.0.0.1:53".parse().unwrap()));
    assert!(!tun_dns.intercepts("[::1]:53".parse().unwrap()));
    assert!(!tun_dns.intercepts("[::ffff:127.0.0.53]:53".parse().unwrap()));
    assert!(!tun_dns.intercepts(SocketAddr::new(host_lan_v4, 53)));
    assert!(!tun_dns.intercepts(SocketAddr::new(host_lan_v6, 53)));

    // External DNS and TUN virtual DNS on port 53 MUST still be intercepted.
    assert!(tun_dns.intercepts("8.8.8.8:53".parse().unwrap()));
    assert!(tun_dns.intercepts("[2001:4860:4860::8888]:53".parse().unwrap()));
    assert!(tun_dns.intercepts("172.19.0.2:53".parse().unwrap()));
    // Non-53 port MUST NOT be intercepted.
    assert!(!tun_dns.intercepts("8.8.8.8:5353".parse().unwrap()));

    assert!(owner.finish().is_ok());
}
