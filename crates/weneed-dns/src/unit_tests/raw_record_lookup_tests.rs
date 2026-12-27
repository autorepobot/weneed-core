// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::super::wire_records;
use super::super::*;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{DomainName, InboundIdentity, InboundProtocol, Network, ResolveQuery};

fn test_authority_and_platform() -> (crate::NetworkAuthority, PlatformNetwork) {
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
        resolver_view: 1,
    })
    .expect("valid loopback authority snapshot");
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority.clone());
    (authority, platform)
}

struct LoopbackMock {
    addr: SocketAddr,
    aaaa_queries: Arc<AtomicUsize>,
    stop: CancellationToken,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}

impl LoopbackMock {
    fn spawn() -> Self {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind loopback UDP mock");
        sock.set_nonblocking(true)
            .expect("configure async DNS mock");
        let addr = sock.local_addr().expect("mock local addr");
        let aaaa_queries = Arc::new(AtomicUsize::new(0));
        let q28_count = Arc::clone(&aaaa_queries);
        let stop = CancellationToken::new();
        let shutdown = stop.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build DNS mock runtime");
        let worker = thread::spawn(move || {
            runtime.block_on(async move {
                let socket = tokio::net::UdpSocket::from_std(sock)?;
                tokio::time::timeout(
                    Duration::from_secs(60),
                    serve_dns_queries(&socket, &q28_count, &shutdown),
                )
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "DNS mock lifetime exceeded")
                })?
            })
        });
        Self {
            addr,
            aaaa_queries,
            stop,
            worker: Some(worker),
        }
    }

    fn stop_and_join(&mut self) -> io::Result<()> {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("DNS mock thread panicked"))??;
        }
        Ok(())
    }
}

impl Drop for LoopbackMock {
    fn drop(&mut self) {
        if let Err(err) = self.stop_and_join() {
            if thread::panicking() {
                eprintln!("DNS mock also failed during unwinding: {err}");
            } else {
                panic!("DNS mock failed: {err}");
            }
        }
    }
}

async fn serve_dns_queries(
    socket: &tokio::net::UdpSocket,
    aaaa_queries: &AtomicUsize,
    stop: &CancellationToken,
) -> io::Result<()> {
    let mut buf = [0_u8; 2048];
    loop {
        // Tokio handles WouldBlock via readiness. Retry only interrupted
        // syscalls under the worker deadline and finish any accepted reply.
        let (size, peer) = tokio::select! {
            biased;
            () = stop.cancelled() => return Ok(()),
            received = socket.recv_from(&mut buf) => match received {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            },
        };
        let response = dns_answer(&buf[..size], aaaa_queries)?;
        let sent = socket.send_to(&response, peer).await?;
        if sent != response.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial DNS datagram",
            ));
        }
    }
}

fn dns_answer(query: &[u8], aaaa_queries: &AtomicUsize) -> io::Result<Vec<u8>> {
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed DNS fixture query");
    let mut cursor = 12;
    loop {
        let len = usize::from(*query.get(cursor).ok_or_else(malformed)?);
        if len > 63 {
            return Err(malformed());
        }
        cursor += 1 + len;
        if len == 0 {
            break;
        }
    }
    let [hi, lo, 0, 1, ..] = query.get(cursor..).ok_or_else(malformed)? else {
        return Err(malformed());
    };
    let qtype = u16::from_be_bytes([*hi, *lo]);
    let rdata = match qtype {
        1 => vec![192, 0, 2, 99],
        28 => {
            aaaa_queries.fetch_add(1, Ordering::Relaxed);
            expected_aaaa_rdata()
        }
        _ => return Err(malformed()),
    };
    let mut out = Vec::with_capacity(cursor + 44);
    out.extend_from_slice(&query[..2]);
    out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
    out.extend_from_slice(&query[12..cursor + 4]);
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&60_u32.to_be_bytes());
    let len = u16::try_from(rdata.len()).map_err(|_| malformed())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&rdata);
    Ok(out)
}

#[test]
fn malformed_fixture_query_is_a_terminal_error() {
    for invalid in [&[][..], &[0; 12], &[0; 16]] {
        let err = dns_answer(invalid, &AtomicUsize::new(0)).expect_err("invalid question");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}

fn expected_aaaa_rdata() -> Vec<u8> {
    vec![
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0x00, 0x02, 0x01,
    ]
}

fn start_parts(port: u16) -> (crate::NetworkAuthority, ConfiguredNetworkParts) {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10820},
            "settings": {"udpRelay": false}
        }],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{
                "tag": "u",
                "type": "udp",
                "server": {"address": "127.0.0.1", "port": port},
                "disableCache": true
            }],
            "final": "u"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).expect("valid native dns config");
    let prepared =
        prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).expect("prepared dns plan");
    let (auth, platform) = test_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform)
        .expect("spawn configured network on loopback");
    (auth, parts)
}

#[test]
fn raw_discovery_a_and_aaaa_questions_return_raw_records() {
    let mut mock = LoopbackMock::spawn();
    let (auth, parts) = start_parts(mock.addr.port());
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + Duration::from_secs(5);

    let d6 = DomainName::new("raw-aaaa.test").expect("valid domain");
    let r6 = parts
        .resolver
        .lookup_discovery_records(&d6, 28, None, deadline, &cancel, Some(scope))
        .expect("AAAA discovery lookup succeeded");
    assert_eq!(r6.rcode, 0, "unexpected AAAA rcode");
    assert!(
        r6.records.is_some(),
        "raw record lookup lost records payload for AAAA (downgraded to simple address lookup)"
    );
    let recs6 = r6.records.as_ref().expect("checked records Some above");
    let aaaa_rr = recs6.sections[0].iter().find(|rr| rr.kind == 28);
    assert!(aaaa_rr.is_some(), "expected kind=28 RR in answer section");
    if let Some(rr) = aaaa_rr {
        assert_eq!(rr.rdata.as_ref(), expected_aaaa_rdata().as_slice());
    }
    assert!(mock.aaaa_queries.load(Ordering::Relaxed) >= 1);

    let d4 = DomainName::new("raw-a.test").expect("valid domain");
    let r4 = parts
        .resolver
        .lookup_discovery_records(&d4, 1, None, deadline, &cancel, Some(scope))
        .expect("A discovery lookup succeeded");
    assert_eq!(r4.rcode, 0);
    assert!(
        r4.records.is_some(),
        "raw record lookup lost records payload for A (downgraded to simple address lookup)"
    );
    let recs4 = r4.records.as_ref().expect("checked A records Some above");
    assert!(
        recs4.sections[0]
            .iter()
            .any(|rr| rr.kind == 1 && rr.rdata.as_ref() == [192, 0, 2, 99].as_slice())
    );
    mock.stop_and_join().expect("join discovery DNS mock");
}

#[test]
fn tun_ingress_simple_address_questions_keep_simple_path() {
    let mut mock = LoopbackMock::spawn();
    let (auth, parts) = start_parts(mock.addr.port());
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current thread runtime");

    let wire_name = vec![3, b'a', b'b', b'c', 0];
    let q = wire_records::RecordQuestion {
        name: wire_name.clone().into_boxed_slice(),
        kind: 28,
        class: 1,
        recursion_desired: true,
        checking_disabled: false,
        authentic_data_requested: false,
        edns: true,
        dnssec_ok: false,
        client_subnet: None,
        non_simple: false,
        edns_options: None,
    };
    let ingress = DnsIngress {
        source: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51234)),
        target_port: Some(53),
        network: Network::Udp,
        inbound: Some(Arc::new(InboundIdentity::new(
            "dns-in",
            InboundProtocol::Dns,
        ))),
        client_subnet: None,
        dnssec_requested: false,
        record: Some(q),
        source_rewritten: false,
        process_owner: Arc::new(OnceLock::new()),
        inbound_user: None,
        inbound_route_id: None,
        sniff_protocol: None,
        capture_domain: None,
    };
    let dom = DomainName::new("abc").expect("valid domain");
    let ans = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &dom,
        ResolveQuery::IPV6,
        Instant::now() + Duration::from_secs(5),
        &cancel,
        scope,
        Some(ingress),
        None,
    ));
    let answer = ans.expect("ingress simple AAAA lookup succeeded");
    assert!(
        answer.records.is_none(),
        "tun simple ingress AAAA question should still use simple path (records must stay None)"
    );
    let expected_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0xc000, 0x0201));
    assert_eq!(answer.addresses, vec![expected_ip]);
    mock.stop_and_join().expect("join ingress DNS mock");
}
