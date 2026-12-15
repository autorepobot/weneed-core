// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Core-level ownership and configured DNS/platform wiring tests.
use std::net::UdpSocket;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, mpsc};

use super::*;

#[path = "reality_server_async_network_tests.rs"]
mod reality_async;

#[test]
fn configured_builder_without_dns_keeps_the_existing_server_entry() {
    let port = free_port();
    let plan = parse_native_config_json(&plain_server_json(port)).unwrap();
    let platform = server_platform();
    let prepared = ConfiguredCoreInstanceBuilder::new(plan, FirstAddress, platform.clone(), policy())
        .prepare().unwrap();
    assert_eq!(prepared.status().state(), CoreLifecycleState::Prepared);
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    drop(prepared);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}

include!("core_server_network_test_fixtures.rs");

fn domain_request(
    server: SocketAddr,
    target_port: u16,
    domain: &str,
) -> PendingPlainVlessOutbound<TcpStream> {
    let config = parse_native_config_json(&format!(
        r#"{{"general":{{"schema":{{"major":1,"minor":0}}}},"inbound":[{{"tag":"local","protocol":"socks","listen":{{"address":"127.0.0.1","port":1}},"settings":{{"versions":["5"],"udpRelay":false}}}}],"outbound":[{{"tag":"vless","protocol":"vless","server":{{"address":"127.0.0.1","port":{}}},"settings":{{"uuid":"{UUID}"}},"transport":{{"type":"tcp"}}}}],"route":{{"final":"vless"}}}}"#,
        server.port(),
    ))
    .unwrap();
    let weneed_config_adapter::OutboundProtocolPlan::Vless(client_plan) =
        config.outbounds()[0].protocol()
    else {
        panic!("expected VLESS outbound");
    };
    let outbound = VlessOutboundRuntime::from_plan(client_plan).unwrap();
    let socket = TcpStream::connect(server).unwrap();
    bounded(&socket);
    outbound
        .send_request(
            socket,
            Destination {
                port: target_port,
                address: Address::Domain(domain.to_owned()),
            },
        )
        .unwrap()
}



#[test]
fn core_configured_hosts_freedom_domain_uses_protection_and_source_bind() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target_address = target.local_addr().unwrap();
    let target_owner = thread::spawn(move || {
        let mut stream = accept(&target);
        let source = stream.peer_addr().unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).unwrap();
        assert_eq!(request, b"a9-upload");
        stream.write_all(b"a9-reply").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        source
    });
    let port = free_port();
    let counting = CountingPolicy::new(None);
    let platform = counted_platform(&counting);
    let mut config = hosts_server(port, "echo.a9.test");
    config["route"] = serde_json::json!({
        "rules": [
            {"action": {"type": "resolve", "resolver": "hosts"}},
            {"when": {"dstIp": ["127.0.0.1/32"]}, "action": {"type": "route", "outbound": "direct"}}
        ],
        "final": "direct"
    });
    let prepared = configured_server(&config, platform.clone());
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
    let core = prepared.start().unwrap();
    let mut body = domain_request(
        core.listener_addrs()[0],
        target_address.port(),
        "echo.a9.test",
    )
    .read_response()
    .unwrap()
    .into_inner();
    body.write_all(b"a9-upload").unwrap();
    body.flush().unwrap();
    body.get_mut().shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    body.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"a9-reply");
    drop(body);
    assert_eq!(
        target_owner.join().unwrap().ip(),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
    );
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    let dns = report
        .configured_network()
        .expect("Core must join its configured DNS owner");
    assert_eq!(
        dns.lookups_succeeded(),
        2,
        "route resolution and AsIs dial both use the configured owner"
    );
    assert_eq!(dns.udp_queries(), 0);
    assert_eq!(
        counting.purposes(),
        vec![PlatformNetworkPurpose::FreedomTcp]
    );
    let physical = report.platform();
    assert_eq!(physical.sockets_created(), 1);
    assert_eq!(physical.policy_calls(), 1);
    assert_eq!(physical.sockets_protected(), 1);
    assert_eq!(physical.sockets_bound(), 1);
    assert_eq!(physical.connects_started(), 1);
    assert_eq!(physical.connects_completed(), 1);
    assert_eq!(physical.failures(), 0);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}

#[test]
fn core_policy_denial_prevents_target_accept_after_configured_resolution() {
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = free_port();
    let counting = CountingPolicy::new(Some(PlatformNetworkPurpose::FreedomTcp));
    let platform = counted_platform(&counting);
    let core = configured_server(&hosts_server(port, "denied.a9.test"), platform)
        .start()
        .unwrap();
    let pending = domain_request(
        core.listener_addrs()[0],
        target.local_addr().unwrap().port(),
        "denied.a9.test",
    );
    assert!(pending.read_response().is_err());
    assert_no_target_connection(&target);
    let report = core.shutdown().unwrap();
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert_eq!(report.configured_network().unwrap().lookups_succeeded(), 1);
    assert_eq!(
        counting.purposes(),
        vec![PlatformNetworkPurpose::FreedomTcp]
    );
    assert_eq!(report.platform().policy_calls(), 1);
    assert_eq!(report.platform().sockets_protected(), 0);
    assert_eq!(report.platform().sockets_bound(), 0);
    assert_eq!(report.platform().connects_started(), 0);
    assert_eq!(report.platform().connects_completed(), 0);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}

struct HeldDns {
    address: SocketAddr,
    query: mpsc::Receiver<Vec<u8>>,
    answer: Option<mpsc::SyncSender<Ipv4Addr>>,
    worker: Option<weneed_platform_net::test_support::SocketWorker>,
}

impl HeldDns {
    fn new() -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let address = socket.local_addr().unwrap();
        let (send_query, query) = mpsc::sync_channel(1);
        let (answer, receive_answer) = mpsc::sync_channel::<Ipv4Addr>(1);
        let worker = weneed_platform_net::test_support::SocketWorker::spawn("held-dns", move |cancelled| {
            let mut buffer = [0; 1024];
            let (length, peer) = loop {
                if cancelled.load(Ordering::Acquire) {
                    return;
                }
                match weneed_platform_net::test_support::poll_datagram(&socket, &mut buffer) {
                    Ok(Some(received)) => break received,
                    Ok(None) => {}
                    Err(error) => panic!("DNS fixture {address} receive: {error:?}"),
                }
            };
            let request = buffer[..length].to_vec();
            if send_query.send(request.clone()).is_err() {
                return;
            }
            let address = match receive_answer.recv_timeout(BOUND) {
                Ok(value) => value,
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => panic!("DNS fixture {address} release timed out"),
            };
            let mut response = request;
            assert!(response.len() >= 12);
            assert_eq!(&response[4..6], &[0, 1]);
            response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            response[6..8].copy_from_slice(&1_u16.to_be_bytes());
            response[8..12].fill(0);
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            response.extend_from_slice(&address.octets());
            weneed_platform_net::test_support::send_datagram(&socket, &response, peer).unwrap();
        });
        Self {
            address,
            query,
            answer: Some(answer),
            worker: Some(worker),
        }
    }

    fn config(&self, timeout_secs: u64) -> serde_json::Value {
        serde_json::json!({
            "ipStrategy": "ipv4Only",
            "resolvers": [{
                "tag": "held",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": self.address.port()},
                "timeoutSecs": timeout_secs
            }],
            "final": "held"
        })
    }

    fn wait_query(&self, expected: &str) {
        let query = self.query.recv_timeout(BOUND).unwrap();
        let mut cursor = 12;
        let mut labels = Vec::new();
        while query[cursor] != 0 {
            let length = usize::from(query[cursor]);
            cursor += 1;
            labels.push(std::str::from_utf8(&query[cursor..cursor + length]).unwrap());
            cursor += length;
        }
        assert_eq!(labels.join("."), expected);
        assert_eq!(&query[cursor + 1..cursor + 3], &[0, 1]);
    }

    fn release(&mut self) {
        self.answer
            .take()
            .unwrap()
            .send(Ipv4Addr::LOCALHOST)
            .unwrap();
        self.worker.take().unwrap().finish().unwrap();
    }
}

impl Drop for HeldDns {
    fn drop(&mut self) {
        drop(self.answer.take());
        drop(self.worker.take());
    }
}

// Keep the held resolver alive well past the shutdown watchdog. Cancellation
// must win without waiting for either the DNS deadline or the late answer.
const HELD_DNS_TIMEOUT_SECS: u64 = 12;

fn assert_held_dns_cancelled(report: &CoreRunReport, elapsed: Duration) {
    assert!(report.is_clean(), "unclean stop after {elapsed:?}: {report:?}");
    let network = report.configured_network().expect("configured DNS owner report");
    assert!(
        elapsed < Duration::from_secs(8)
            && network.cancelled() >= 1
            && network.timeouts() == 0
            && network.cache_inserts() == 0
            && network.lookups_succeeded() == 0,
        "pending DNS must be cancelled, not timed out or published: {elapsed:?}, {network:?}, {report:?}"
    );
}

#[test]
fn core_stop_cancels_configured_dns_and_late_answer_cannot_dial() {
    let mut dns = HeldDns::new();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = free_port();
    let mut value: serde_json::Value = serde_json::from_str(&plain_server_json(port)).unwrap();
    value["dns"] = dns.config(HELD_DNS_TIMEOUT_SECS);
    value["outbound"][0]["dial"] = serde_json::json!({"domainResolver": "held"});
    let counting = CountingPolicy::new(None);
    let core = configured_server(&value, counted_platform(&counting))
        .start()
        .unwrap();
    let pending = domain_request(
        core.listener_addrs()[0],
        target.local_addr().unwrap().port(),
        "cancel.a9.test",
    );
    dns.wait_query("cancel.a9.test");
    let stopped = Instant::now();
    let report = core.shutdown().expect("stop core with held DNS");
    let elapsed = stopped.elapsed();
    dns.release();
    assert!(pending.read_response().is_err());
    assert_no_target_connection(&target);
    assert_held_dns_cancelled(&report, elapsed);
    assert_eq!(
        counting.purposes(),
        vec![PlatformNetworkPurpose::DnsClassicUdp]
    );
    assert_eq!(report.platform().connects_started(), 0);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap());
}

#[test]
fn core_reality_handshake_uses_configured_dns_after_listener_bind() {
    let mut dns = HeldDns::new();
    let observation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind observation peer");
    let observation_port = observation
        .local_addr()
        .expect("observation local_addr")
        .port();
    let port = free_port();
    let mut value: serde_json::Value = serde_json::from_str(&reality_server_json(
        port,
        observation.local_addr().expect("observation local_addr"),
    ))
    .expect("parse reality_server_json");
    value["inbound"][0]["security"]["settings"]["dest"] =
        serde_json::json!(format!("observation.dynamic.test:{observation_port}"));
    value["dns"] = dns.config(3);
    let counting = CountingPolicy::new(None);
    let platform = counted_platform(&counting);
    let prepared = configured_server(&value, platform.clone());
    assert_eq!(platform.report(), PlatformNetworkReport::default());
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("port free before start"));

    // REALITY target domain resolution is deferred until handshake so listener bind never blocks
    // on startup DNS or leaks startup sockets.
    let core = prepared
        .start()
        .expect("start REALITY core without startup DNS query");
    assert_eq!(
        core.listener_addrs(),
        &[SocketAddr::from((Ipv4Addr::LOCALHOST, port))]
    );
    assert!(
        counting.purposes().is_empty(),
        "expected no startup DNS or target sockets before handshake, got {:?}",
        counting.purposes()
    );
    assert_no_target_connection(&observation);

    let server_addr = core.listener_addrs()[0];
    let client_thread = thread::spawn(move || super::reality_async_core::client(server_addr));
    dns.wait_query("observation.dynamic.test");
    assert_no_target_connection(&observation);
    let observation_owner = observation_peer(observation);
    dns.release();
    let client_stream = client_thread.join().expect("REALITY client handshake");
    drop(client_stream);
    observation_owner.join().expect("observation peer join");

    let report = core.shutdown().expect("shutdown REALITY core");
    assert!(report.cleanup_failures().is_empty(), "{report:?}");
    assert_eq!(
        report
            .configured_network()
            .expect("configured DNS report")
            .lookups_succeeded(),
        1
    );
    assert_eq!(
        counting.purposes(),
        vec![
            PlatformNetworkPurpose::DnsClassicUdp,
            PlatformNetworkPurpose::RealityTcp,
        ]
    );
    assert_eq!(report.platform().connects_started(), 1);
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("port released after shutdown"));
}


