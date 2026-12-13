// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;
use weneed_config_adapter::parse_native_config_json;
use weneed_reality_server_flight::CancellationToken;
use weneed_routing_core::{
    DomainName, InboundIdentity, InboundProtocol, Network, ResolveQuery,
};

use super::*;

static SYSTEM_OVERRIDE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct SystemOverrideGuard;

impl SystemOverrideGuard {
    fn install(endpoint: SocketAddr) -> Self {
        system::set_test_system_endpoints(Some(vec![endpoint]));
        Self
    }
}

impl Drop for SystemOverrideGuard {
    fn drop(&mut self) {
        system::set_test_system_endpoints(None);
        system::set_test_system_search_domains(None);
    }
}

fn permissive_authority_and_platform() -> (crate::NetworkAuthority, PlatformNetwork) {
    let authority = crate::NetworkAuthority::from_snapshot(crate::NetworkSourceSnapshot {
        source_epoch: 1,
        accepted_sequence: 1,
        default_ipv4: Some(crate::PathId(1)),
        paths: vec![crate::NetworkPath::new(crate::PathId(1), None)],
        resolver_view: 1,
    })
    .unwrap();
    let platform = PlatformNetwork::new(
        Arc::new(crate::AllowAllSocketPolicy),
        crate::PlatformNetworkCoverage::all(),
    )
    .with_network_authority(authority.clone());
    (authority, platform)
}

fn dummy_inbound_json() -> serde_json::Value {
    json!([
        {
            "tag": "socks-in",
            "protocol": "socks",
            "listen": {"address": "127.0.0.1", "port": 10820},
            "settings": {"udpRelay": false}
        }
    ])
}

fn build_record_question(
    domain: &str,
    kind: u16,
    dnssec_ok: bool,
    authentic_data_requested: bool,
) -> wire_records::RecordQuestion {
    let mut name = Vec::new();
    encode_name(domain, &mut name).unwrap();
    wire_records::RecordQuestion {
        name: name.into_boxed_slice(),
        kind,
        class: 1,
        recursion_desired: true,
        checking_disabled: false,
        authentic_data_requested,
        edns: true,
        dnssec_ok,
        client_subnet: None,
        non_simple: false,
        edns_options: None,
    }
}

fn build_ingress(
    client_ip: IpAddr,
    domain: &str,
    kind: u16,
    dnssec_ok: bool,
    ad_requested: bool,
) -> DnsIngress {
    DnsIngress {
        source: Some(SocketAddr::new(client_ip, 51234)),
        target_port: Some(53),
        network: Network::Udp,
        inbound: Some(Arc::new(InboundIdentity::new(
            "dns-in",
            InboundProtocol::Dns,
        ))),
        client_subnet: None,
        dnssec_requested: dnssec_ok,
        record: Some(build_record_question(domain, kind, dnssec_ok, ad_requested)),
        source_rewritten: false,
        process_owner: Arc::new(OnceLock::new()),
        inbound_user: None,
        inbound_route_id: None,
        sniff_protocol: None,
        capture_domain: None,
    }
}

fn skip_wire_name(msg: &[u8], mut idx: usize) -> Option<usize> {
    while idx < msg.len() {
        let len = *msg.get(idx)?;
        if len == 0 {
            return Some(idx + 1);
        }
        if len & 0xc0 == 0xc0 {
            return (idx + 2 <= msg.len()).then_some(idx + 2);
        }
        idx += 1 + usize::from(len);
    }
    None
}

fn query_has_opt_record(msg: &[u8]) -> bool {
    msg.len() >= 12 && u16::from_be_bytes([msg[10], msg[11]]) > 0
}

fn query_qtype(msg: &[u8]) -> Option<u16> {
    let end = skip_wire_name(msg, 12)?;
    let bytes = msg.get(end..end + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn build_a_response(req: &[u8], rcode: u16, ad: bool, ip: Option<Ipv4Addr>, ttl: u32) -> Vec<u8> {
    let q_end = skip_wire_name(req, 12).map_or(req.len(), |n| (n + 4).min(req.len()));
    let mut out = Vec::with_capacity(q_end + 32);
    out.extend_from_slice(&req[..2]); // txid
    let rd = req.get(2).copied().unwrap_or(0) & 0x01;
    let flags_hi = 0x80 | rd; // QR=1
    let flags_lo = 0x80 | if ad { 0x20 } else { 0x00 } | u8::try_from(rcode & 0x0f).unwrap();
    out.push(flags_hi);
    out.push(flags_lo);
    out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    let ancount = u16::from(ip.is_some());
    out.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    let needs_opt = rcode > 15;
    out.extend_from_slice(&u16::from(needs_opt).to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&req[12..q_end]); // echoed Question
    if let Some(v4) = ip {
        out.extend_from_slice(&[0xc0, 0x0c]); // pointer to QNAME at offset 12
        out.extend_from_slice(&1_u16.to_be_bytes()); // A
        out.extend_from_slice(&1_u16.to_be_bytes()); // IN
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&4_u16.to_be_bytes());
        out.extend_from_slice(&v4.octets());
    }
    if needs_opt {
        out.push(0); // root owner
        out.extend_from_slice(&41_u16.to_be_bytes()); // OPT
        out.extend_from_slice(&1232_u16.to_be_bytes());
        out.push(u8::try_from(rcode >> 4).unwrap()); // ext rcode (1 => BADVERS when low 4 bits = 0)
        out.push(0); // EDNS version 0
        out.extend_from_slice(&0_u16.to_be_bytes()); // flags
        out.extend_from_slice(&0_u16.to_be_bytes()); // RDLEN
    }
    out
}

fn build_txt_response(req: &[u8], txt: &str, ttl: u32) -> Vec<u8> {
    let q_end = skip_wire_name(req, 12).map_or(req.len(), |n| (n + 4).min(req.len()));
    let mut out = Vec::with_capacity(q_end + 32 + txt.len());
    out.extend_from_slice(&req[..2]);
    let rd = req.get(2).copied().unwrap_or(0) & 0x01;
    out.push(0x80 | rd);
    out.push(0x80);
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    out.extend_from_slice(&req[12..q_end]);
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&16_u16.to_be_bytes()); // TXT
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    let rdlen = u16::try_from(1 + txt.len()).unwrap();
    out.extend_from_slice(&rdlen.to_be_bytes());
    out.push(u8::try_from(txt.len()).unwrap());
    out.extend_from_slice(txt.as_bytes());
    out
}

#[derive(Debug, Default)]
struct UdpMockStats {
    stop: AtomicBool,
    hits: AtomicUsize,
    replies: AtomicUsize,
    late_resets: AtomicUsize,
    first_error: OnceLock<String>,
}

impl UdpMockStats {
    // Only the worker records replies and resets. Cancelled race losers can
    // receive at most one Windows port-unreachable error per delayed reply.
    fn accept_late_reset(&self, delay: Option<Duration>, err: &std::io::Error) -> bool {
        if cfg!(windows)
            && delay.is_some_and(|d| !d.is_zero())
            && err.raw_os_error() == Some(10054)
            && self.late_resets.load(Ordering::Relaxed) < self.replies.load(Ordering::Relaxed)
        {
            self.late_resets.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }
}

struct UdpMock {
    addr: SocketAddr,
    stats: Arc<UdpMockStats>,
    worker: Option<thread::JoinHandle<()>>,
}

impl UdpMock {
    fn lookup_ipv4(
        &self,
        parts: &ConfiguredNetworkParts,
        plan: &PreparedDnsPlan,
        scope: crate::ResolverScope,
        cancel: &CancellationToken,
        name: &str,
        phase: &str,
    ) -> Vec<IpAddr> {
        let domain = DomainName::new(name).unwrap();
        let start = Instant::now();
        parts.resolver.lookup_with_context_scoped(
            &domain,
            ResolveQuery::IPV4,
            start + Duration::from_secs(10),
            cancel,
            Some(scope),
        ).unwrap_or_else(|err| {
            panic!(
                "{phase} system lookup for {name} failed: {err:?}, elapsed={:?}, configured_timeout={:?}, mock={}, owner={:?}",
                start.elapsed(), plan.query_timeout(), self.diagnostics(), parts.owner.observer().snapshot()
            )
        })
    }

    fn hits(&self) -> usize {
        self.stats.hits.load(Ordering::Acquire)
    }

    fn diagnostics(&self) -> String {
        let exited = self
            .worker
            .as_ref()
            .is_none_or(thread::JoinHandle::is_finished);
        format!(
            "endpoint={}, worker_exited={exited}, {:?}",
            self.addr, self.stats
        )
    }

    fn stop_and_join(&mut self) -> thread::Result<()> {
        self.stats.stop.store(true, Ordering::Release);
        self.worker.take().map_or(Ok(()), thread::JoinHandle::join)
    }

    fn finish(mut self) -> (usize, usize) {
        let joined = self.stop_and_join().is_ok();
        assert!(
            joined && self.stats.first_error.get().is_none(),
            "DNS mock failed: joined={joined}, {}",
            self.diagnostics()
        );
        (self.hits(), self.stats.replies.load(Ordering::Acquire))
    }
}

impl Drop for UdpMock {
    fn drop(&mut self) {
        // Preserve the original assertion on unwind and never detach a worker.
        let _ = self.stop_and_join();
    }
}

fn spawn_udp_mock<F>(handler: F) -> UdpMock
where
    F: Fn(&[u8]) -> Vec<u8> + Send + 'static,
{
    spawn_udp_mock_with_delay(None, handler)
}

fn spawn_udp_mock_with_delay<F>(race_delay: Option<Duration>, handler: F) -> UdpMock
where
    F: Fn(&[u8]) -> Vec<u8> + Send + 'static,
{
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    let stats = Arc::new(UdpMockStats::default());
    let worker_stats = Arc::clone(&stats);
    let (ready, started) = std::sync::mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        if ready.send(()).is_err() {
            return;
        }
        while !worker_stats.stop.load(Ordering::Acquire) {
            let (len, peer) = match sock.recv_from(&mut buf) {
                Ok(packet) => packet,
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(err) if worker_stats.accept_late_reset(race_delay, &err) => continue,
                Err(err) => {
                    let _ = worker_stats.first_error.set(format!("recv_from: {err:?}"));
                    break;
                }
            };
            worker_stats.hits.fetch_add(1, Ordering::AcqRel);
            if let Some(delay) = race_delay {
                thread::sleep(delay);
            }
            let reply = handler(&buf[..len]);
            let sent = sock.send_to(&reply, peer);
            if !matches!(sent, Ok(bytes) if bytes == reply.len()) {
                let _ = worker_stats
                    .first_error
                    .set(format!("send_to({peer}, {}): {sent:?}", reply.len()));
                break;
            }
            worker_stats.replies.fetch_add(1, Ordering::Release);
        }
    });
    let mock = UdpMock {
        addr,
        stats,
        worker: Some(worker),
    };
    started
        .recv_timeout(Duration::from_secs(5))
        .expect("DNS mock worker did not start");
    mock
}

#[test]
fn udp_mock_limits_windows_resets_to_delayed_race_replies() {
    let stats = UdpMockStats::default();
    let reset = std::io::Error::from_raw_os_error(10054);
    let delay = Some(Duration::from_millis(40));
    assert!(!stats.accept_late_reset(delay, &reset));
    stats.replies.store(1, Ordering::Release);
    assert!(!stats.accept_late_reset(None, &reset));
    assert!(!stats.accept_late_reset(Some(Duration::ZERO), &reset));
    assert!(!stats.accept_late_reset(delay, &std::io::Error::from_raw_os_error(10053)));
    assert_eq!(stats.accept_late_reset(delay, &reset), cfg!(windows));
    assert!(!stats.accept_late_reset(delay, &reset));
}

#[test]
fn dropping_udp_mock_joins_the_waiting_worker() {
    let mock = spawn_udp_mock(<[u8]>::to_vec);
    let state = Arc::downgrade(&mock.stats);
    drop(mock);
    assert!(state.upgrade().is_none());
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end disk cache persistence test across four resolver classes and digest mismatch"
)]
fn store_dns_cache_persists_all_resolver_classes_and_drops_digest_mismatch() {
    let dir = std::env::temp_dir().join(format!("gap_b_disk_cache_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }

    let (auth, _) = permissive_authority_and_platform();
    let scope = auth.resolver_scope();
    let now = Instant::now();
    let expires = now + Duration::from_secs(120);

    let non_loopback_ep: SocketAddr = "192.0.2.53:53".parse().unwrap();
    let domain_ep: SocketAddr = "198.51.100.10:53".parse().unwrap();
    let digest_a = [0x11_u8; 32];
    let digest_u = [0x22_u8; 32];
    let digest_dyn = [0x33_u8; 32];

    let stamps = vec![
        disk_cache::ResolverStamp::new("non-loop", non_loopback_ep, PreparedDnsTransport::Classic, 1, None, 0),
        disk_cache::ResolverStamp::domain("dom-res", 0, PreparedDnsTransport::Classic, digest_a, 0, false),
        disk_cache::ResolverStamp::unix("unix-res", PreparedDnsTransport::TcpLocal, digest_u, 0, true),
        disk_cache::ResolverStamp::dynamic("sys-dyn", digest_dyn, 0),
    ];

    let disk = disk_cache::DiskCache::open(&dir, stamps).unwrap().unwrap();
    let mut cache = AnswerCache::new(64);
    let q_v4 = CacheQuestion::Address(QueryFamily::Ipv4);

    let k_literal = CacheKey {
        domain: Box::from("lit.cache.test"),
        question: q_v4,
        server: CacheServerIdentity::Literal {
            transport: PreparedDnsTransport::Classic,
            endpoint: non_loopback_ep,
        },
        policy_id: 0,
        resolver_scope: Some(scope),
    };
    let k_domain = CacheKey {
        domain: Box::from("dom.cache.test"),
        question: q_v4,
        server: CacheServerIdentity::Domain {
            transport: PreparedDnsTransport::Classic,
            server_index: 0,
            endpoint: domain_ep,
            generation: EndpointGeneration::IMMUTABLE,
            remote_binding: None,
        },
        policy_id: 0,
        resolver_scope: Some(scope),
    };
    let k_unix = CacheKey {
        domain: Box::from("unix.cache.test"),
        question: q_v4,
        server: CacheServerIdentity::Unix {
            transport: PreparedDnsTransport::TcpLocal,
            identity_digest: digest_u,
            generation: 0,
        },
        policy_id: 0,
        resolver_scope: Some(scope),
    };
    let k_dyn = CacheKey {
        domain: Box::from("dyn.cache.test"),
        question: q_v4,
        server: CacheServerIdentity::Dynamic {
            tag: Box::from("sys-dyn"),
            identity_digest: digest_dyn,
            generation: 0,
        },
        policy_id: 0,
        resolver_scope: Some(scope),
    };

    cache.insert(k_literal.clone(), vec!["192.0.2.1".parse().unwrap()], expires, now);
    cache.insert(k_domain.clone(), vec!["192.0.2.2".parse().unwrap()], expires, now);
    cache.insert(k_unix.clone(), vec!["192.0.2.3".parse().unwrap()], expires, now);
    cache.insert(k_dyn.clone(), vec!["192.0.2.4".parse().unwrap()], expires, now);
    disk.save(&cache, scope).unwrap();

    // Reload with matching digests -> all 4 classes restore cleanly (unix requires live peer reverify on AD).
    let matching = disk_cache::DiskCache::open(
        &dir,
        vec![
            disk_cache::ResolverStamp::new("non-loop", non_loopback_ep, PreparedDnsTransport::Classic, 1, None, 0),
            disk_cache::ResolverStamp::domain("dom-res", 0, PreparedDnsTransport::Classic, digest_a, 0, false),
            disk_cache::ResolverStamp::unix("unix-res", PreparedDnsTransport::TcpLocal, digest_u, 0, true),
            disk_cache::ResolverStamp::dynamic("sys-dyn", digest_dyn, 0),
        ],
    )
    .unwrap()
    .unwrap();
    let mut restored = AnswerCache::new(64);
    matching.restore(&mut restored, scope);
    let check_now = Instant::now();
    assert_eq!(restored.peek(&k_literal, check_now), Some(vec!["192.0.2.1".parse().unwrap()]));
    assert_eq!(restored.peek(&k_domain, check_now), Some(vec!["192.0.2.2".parse().unwrap()]));
    assert_eq!(restored.peek(&k_unix, check_now), Some(vec!["192.0.2.3".parse().unwrap()]));
    assert_eq!(restored.peek(&k_dyn, check_now), Some(vec!["192.0.2.4".parse().unwrap()]));

    // Mutate dynamic digest + domain digest on restart -> mismatched entries must be discarded!
    let mismatched = disk_cache::DiskCache::open(
        &dir,
        vec![
            disk_cache::ResolverStamp::new("non-loop", non_loopback_ep, PreparedDnsTransport::Classic, 1, None, 0),
            disk_cache::ResolverStamp::domain("dom-res", 0, PreparedDnsTransport::Classic, [0x99_u8; 32], 0, false),
            disk_cache::ResolverStamp::unix("unix-res", PreparedDnsTransport::TcpLocal, digest_u, 0, true),
            disk_cache::ResolverStamp::dynamic("sys-dyn", [0x88_u8; 32], 0),
        ],
    )
    .unwrap()
    .unwrap();
    let mut filtered = AnswerCache::new(64);
    mismatched.restore(&mut filtered, scope);
    assert_eq!(filtered.peek(&k_literal, check_now), Some(vec!["192.0.2.1".parse().unwrap()]));
    assert_eq!(filtered.peek(&k_unix, check_now), Some(vec!["192.0.2.3".parse().unwrap()]));
    assert_eq!(filtered.peek(&k_domain, check_now), None);
    assert_eq!(filtered.peek(&k_dyn, check_now), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edns_downgrade_isolates_cache_and_forbids_do1_silent_fallback() {
    for rcode in [1_u16, 4_u16, 16_u16] {
        // Return FORMERR / NOTIMP / BADVERS whenever client sends OPT; return A 198.51.100.42 without OPT.
        let upstream = spawn_udp_mock(move |req| {
            if query_has_opt_record(req) {
                build_a_response(req, rcode, false, None, 60)
            } else {
                build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 42)), 60)
            }
        });
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "edns-picky",
                    "type": "udp",
                    "server": {"address": upstream.addr.ip().to_string(), "port": upstream.addr.port()},
                    "retries": 0
                }],
                "final": "edns-picky"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dom = DomainName::new(format!("edns-{rcode}.test")).unwrap();
        let scope = auth.resolver_scope();
        let cancel = CancellationToken::new();

        // 1. DO=0 (with AD requested so RecordQuestion/OPT path is exercised) automatically downgrades to no-OPT and succeeds.
        let ing_do0 = build_ingress(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), dom.as_str(), 1, false, true);
        let ans1 = rt.block_on(parts.resolver.lookup_frontend_with_context(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &cancel,
            scope,
            Some(ing_do0.clone()),
            None,
        )).unwrap();
        assert_eq!(ans1.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
        let hits_after_first = upstream.hits();
        assert!(hits_after_first >= 2);

        // 2. Repeat DO=0 hits isolated no-OPT cache (no upstream traffic).
        let ans2 = rt.block_on(parts.resolver.lookup_frontend_with_context(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &cancel,
            scope,
            Some(ing_do0),
            None,
        )).unwrap();
        assert_eq!(ans2.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
        assert_eq!(upstream.hits(), hits_after_first);

        // 3. DO=1 must NEVER downgrade to no-OPT or reuse DO=0 no-OPT cache!
        let ing_do1 = build_ingress(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), dom.as_str(), 1, true, true);
        let ans_do1 = rt.block_on(parts.resolver.lookup_frontend_with_context(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &cancel,
            scope,
            Some(ing_do1),
            None,
        )).unwrap();
        assert_eq!(ans_do1.addresses, Vec::<IpAddr>::new());
        assert_eq!(ans_do1.records.as_ref().unwrap().rcode, rcode);

        upstream.finish();
        parts.owner.finish().unwrap();
    }
}

#[test]
fn singleflight_short_waiter_isolation_and_disable_cache_sharing() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let queries = Arc::new(singleflight::Queries::new());
        let key = CacheKey {
            domain: Box::from("sf.gap-b.test"),
            question: CacheQuestion::Address(QueryFamily::Ipv4),
            server: CacheServerIdentity::Dynamic {
                tag: Box::from("sys"),
                identity_digest: [7; 32],
                generation: 1,
            },
            policy_id: 0,
            resolver_scope: None,
        };
        let cancel_observed = Arc::new(AtomicBool::new(false));
        let cancel_observed_c = Arc::clone(&cancel_observed);
        let net_cancel = CancellationToken::new();
        let (_stop_tx, stop_rx) = watch::channel(false);

        let now = Instant::now();
        let f1 = queries.join_with_options(
            &key,
            now + Duration::from_millis(20),
            false, // disableCache: true waiter does not grant cache write permission
            false,
            move |evidence, stop, _deadline| async move {
                evidence.started();
                tokio::time::sleep(Duration::from_millis(80)).await;
                if *stop.borrow() {
                    cancel_observed_c.store(true, Ordering::Release);
                    return Err(LookupFailure::Cancelled);
                }
                let parsed = ParsedDnsResponse {
                    truncated: false,
                    addresses: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))],
                    ttl: Duration::from_secs(60),
                    negative_ttl: None,
                    doh_generation: None,
                    cnames: Vec::new(),
                    rcode: 0,
                    records: None,
                };
                Ok((parsed, Instant::now() + Duration::from_secs(60)))
            },
        );
        assert!(f1.register_cache_permit(false).is_none());
        assert!(!f1.any_active_cache_writer());

        // Second waiter with cache write permitted + longer deadline shares same in-flight query.
        let f2 = queries.join_with_options(
            &key,
            now + Duration::from_secs(2),
            true,
            false,
            |_e, _s, _d| async { panic!("must coalesce with active flight") },
        );
        assert!(Arc::ptr_eq(&f1, &f2));
        let permit = f2.register_cache_permit(true).unwrap();
        assert!(f2.any_active_cache_writer());

        // Short waiter times out after 20ms and drops without aborting shared flight!
        let short_res = f1.answer(now + Duration::from_millis(20), stop_rx.clone(), &net_cancel).await;
        assert_eq!(short_res.err(), Some(LookupFailure::DeadlineExceeded));
        drop(f1);

        let long_res = f2.answer(now + Duration::from_secs(2), stop_rx, &net_cancel).await.unwrap();
        assert!(!cancel_observed.load(Ordering::Acquire));
        assert!(permit.keep_for_commit());
        assert_eq!(
            long_res.as_ref().as_ref().unwrap().0.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]
        );
    });
}

#[test]
fn hosts_qtype_cname_synthesizes_cname_nodata_and_upstream_hop() {
    let upstream = spawn_udp_mock(|req| {
        build_a_response(req, 0, false, Some(Ipv4Addr::new(192, 0, 2, 99)), 60)
    });
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {
                    "tag": "h",
                    "type": "hosts",
                    "settings": {
                        "ttlSecs": 90,
                        "entries": {
                            "alias.hosts.test": "target.hosts.test",
                            "addr.hosts.test": "10.20.30.40",
                            "hop.hosts.test": "ext.up.test"
                        }
                    }
                },
                {"tag": "u", "type": "udp", "server": {"address": upstream.addr.ip().to_string(), "port": upstream.addr.port()}}
            ],
            "rules": [
                {"when": {"domainSuffix": ["hosts.test"]}, "action": {"type": "route", "resolver": "h"}}
            ],
            "final": "u"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();

    // 1. QTYPE=CNAME on alias returns CNAME RR instead of NODATA!
    let dom_alias = DomainName::new("alias.hosts.test").unwrap();
    let ans_cname = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &dom_alias,
        ResolveQuery::BOTH,
        Instant::now() + Duration::from_secs(2),
        &cancel,
        scope,
        Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "alias.hosts.test", 5, false, false)),
        None,
    )).unwrap();
    let recs = ans_cname.records.as_ref().unwrap();
    assert_eq!(recs.sections[0].len(), 1);
    assert_eq!(recs.sections[0][0].kind, 5);
    assert_eq!(ans_cname.cnames[0].target, "target.hosts.test");

    // 2. QTYPE=CNAME on IP host returns NOERROR NODATA.
    let dom_addr = DomainName::new("addr.hosts.test").unwrap();
    let ans_nodata = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &dom_addr,
        ResolveQuery::BOTH,
        Instant::now() + Duration::from_secs(2),
        &cancel,
        scope,
        Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "addr.hosts.test", 5, false, false)),
        None,
    )).unwrap();
    assert_eq!(ans_nodata.rcode, 0);
    assert!(
        ans_nodata.records.as_ref().unwrap().sections[0].is_empty(),
        "expected empty answer section for CNAME NODATA"
    );

    // 3. QTYPE=A on CNAME -> external target seamlessly resolves final upstream.
    let dom_hop = DomainName::new("hop.hosts.test").unwrap();
    let ans_hop = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &dom_hop,
        ResolveQuery::IPV4,
        Instant::now() + Duration::from_secs(2),
        &cancel,
        scope,
        Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "hop.hosts.test", 1, false, false)),
        None,
    )).unwrap();
    assert_eq!(ans_hop.addresses, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))]);
    assert_eq!(upstream.hits(), 1);

    upstream.finish();
    parts.owner.finish().unwrap();
}

fn neighbor_plan(optimistic: bool) -> PreparedDnsPlan {
    let mut cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {"tag": "sys", "type": "system", "settings": {"neighborDomain": "home.lan", "nativeCacheSecs": 15}}
            ],
            "final": "sys"
        },
        "route": {"final": "direct"}
    });
    if optimistic {
        cfg["dns"]["cache"] = json!({
            "enabled": true,
            "optimistic": {"enabled": true, "staleTtlSecs": 60},
        });
    }
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    plan.dns()
        .unwrap()
        .native()
        .unwrap()
        .shared_route_env()
        .neighbor_resolver()
        .inject_static_entry(
            "192.168.50.25".parse().unwrap(),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            Some("nas".to_owned()),
        );

    prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap()
}

#[tokio::test]
async fn dynamic_cache_counts_each_published_action_once() {
    let counters = Arc::new(SharedCounters::default());
    let mut owner = OwnerState::new(neighbor_plan(true), Arc::clone(&counters));
    let (_tx, cancellation) = watch::channel(false);
    let lookup = |owner: &OwnerState| {
        owner.lookup_native(
            owner.plan.native.as_deref().unwrap(),
            native::NativeLookupCall {
                domain: "nas.home.lan",
                query: ResolveQuery::IPV4,
                route: LookupRoute::default(),
                deadline: Instant::now() + Duration::from_secs(5),
                resolver_scope: None,
                cancellation: cancellation.clone(),
            },
        )
    };
    let cold = lookup(&owner).await;
    let addresses = cold.result.unwrap();
    assert_eq!(addresses, ["192.168.50.25".parse::<IpAddr>().unwrap()]);
    owner.apply_cache_actions(cold.cache_actions, &counters);
    assert_eq!(owner.cache.entries.len(), 1);
    assert_eq!(counters.snapshot().cache_hits(), 0);

    let warm = lookup(&owner).await;
    assert_eq!(warm.result.unwrap(), addresses);
    assert!(matches!(
        warm.cache_actions.as_slice(),
        [CacheAction::Hit(_)]
    ));
    assert_eq!(counters.snapshot().cache_hits(), 0);
    owner.apply_cache_actions(warm.cache_actions, &counters);
    assert_eq!(counters.snapshot().cache_hits(), 1);

    // Seed a cached NXDOMAIN without issuing another upstream request.
    let entry = Arc::make_mut(&mut owner.cache)
        .entries
        .values_mut()
        .next()
        .unwrap();
    entry.result = Err(LookupFailure::ResponseCode(3));
    let negative = lookup(&owner).await;
    assert_eq!(negative.result, Err(LookupFailure::ResponseCode(3)));
    assert!(matches!(
        negative.cache_actions.as_slice(),
        [CacheAction::HitNegative(_)]
    ));
    assert_eq!(counters.snapshot().cache_hits(), 1);
    owner.apply_cache_actions(negative.cache_actions, &counters);
    assert_eq!(counters.snapshot().cache_hits(), 2);

    // Expire only the cached answer. The stale reply schedules one refresh.
    let entry = Arc::make_mut(&mut owner.cache)
        .entries
        .values_mut()
        .next()
        .unwrap();
    entry.result = Ok(addresses.clone().into_boxed_slice());
    entry.expires = Instant::now();
    let stale = lookup(&owner).await;
    assert_eq!(stale.result.unwrap(), addresses);
    assert!(matches!(
        stale.cache_actions.as_slice(),
        [CacheAction::Refresh(_)]
    ));
    assert_eq!(counters.snapshot().cache_hits(), 2);
    owner.apply_cache_actions(stale.cache_actions, &counters);
    assert_eq!(counters.snapshot().cache_hits(), 3);
    assert_eq!(owner.pending_refreshes.len(), 1);
    assert_eq!(counters.snapshot().udp_queries(), 0);
}

#[test]
fn dynamic_cache_cancelled_before_publication_does_not_count_a_hit() {
    let parts = spawn_configured_network(&neighbor_plan(true)).unwrap();
    let domain = "nas.home.lan";
    assert_eq!(
        parts
            .resolver
            .lookup(&DomainName::new(domain).unwrap(), ResolveQuery::IPV4)
            .unwrap(),
        ["192.168.50.25".parse::<IpAddr>().unwrap()]
    );
    let (notify, reached) = std_mpsc::sync_channel(1);
    let (release, resume) = std_mpsc::sync_channel(1);
    *lock_recover(&parts.resolver.shared.publication_test_hook) =
        Some(Arc::new(PublicationTestHook {
            reached: notify,
            release: Mutex::new(resume),
        }));
    let resolver = parts.resolver.clone();
    let lookup = thread::spawn(move || {
        resolver.lookup(&DomainName::new(domain).unwrap(), ResolveQuery::IPV4)
    });
    reached.recv_timeout(Duration::from_secs(3)).unwrap();
    parts.owner.cancel();
    release.send(()).unwrap();
    assert!(lookup.join().unwrap().is_err());
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 0);
    assert_eq!(report.lookups_succeeded(), 1);
    assert_eq!(report.udp_queries(), 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end mDNS, neighborDomain, and in-flight loop protection test"
)]
fn mdns_arpa_domain_and_neighbor_domain_plus_in_flight_loop() {
    assert!(mdns::is_mdns_domain("printer.local."));
    assert!(mdns::is_mdns_domain("254.169.in-addr.arpa"));
    assert!(mdns::is_mdns_domain("8.e.f.ip6.arpa."));
    assert!(!mdns::is_mdns_domain("public.example.com"));

    let _guard_lock = SYSTEM_OVERRIDE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let upstream = spawn_udp_mock(|req| {
        build_a_response(req, 0, false, Some(Ipv4Addr::new(203, 0, 113, 88)), 30)
    });
    let system_override = SystemOverrideGuard::install(upstream.addr);

    let prepared = neighbor_plan(false);
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let cancel = CancellationToken::new();
    let lookup = |name, phase| {
        upstream.lookup_ipv4(&parts, &prepared, auth.resolver_scope(), &cancel, name, phase)
    };

    let nas_ips = lookup("nas.home.lan", "neighbor");
    assert_eq!(nas_ips, vec![IpAddr::V4(Ipv4Addr::new(192, 168, 50, 25))]);
    assert_eq!(upstream.hits(), 0);

    // One upstream request must populate the cache. A repeated lookup must use it.
    let expected = [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88))];
    assert_eq!(lookup("cached-sys.example", "initial"), expected);
    assert_eq!(upstream.hits(), 1, "{}", upstream.diagnostics());
    let cold = parts.owner.observer().snapshot().unwrap().report;
    assert_eq!(cold.udp_queries(), 1, "{cold:?}");
    assert_eq!(lookup("cached-sys.example", "cached"), expected);
    let report = parts.owner.finish().unwrap();
    drop(system_override);
    let counts = upstream.finish();
    assert_eq!(counts, (1, 1), "unexpected upstream traffic: {report:?}");
    assert_eq!(report.udp_queries(), cold.udp_queries(), "{report:?}");
    assert_eq!(report.cache_hits(), cold.cache_hits() + 1, "{report:?}");

    // 3. 1-hop in-flight 4-tuple self-loop detection & SERVFAIL wire synthesis.
    let reg = Arc::new(loop_guard::LocalDnsIngressRegistry::empty());
    let laddr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
    let raddr: SocketAddr = "127.0.0.1:5353".parse().unwrap();
    let guard = reg.register_in_flight("default", false, laddr, raddr);
    assert!(reg.detect_inbound_loop("default", false, laddr, raddr));
    assert!(!reg.detect_inbound_loop("default", false, "127.0.0.1:41002".parse().unwrap(), raddr));
    drop(guard);
    assert!(!reg.detect_inbound_loop("default", false, laddr, raddr));

    let raw_query = build_record_question("loop.test", 1, false, false).query_body(0x4242).unwrap();
    let servfail = loop_guard::build_dns_servfail_reply(&raw_query).unwrap();
    assert_eq!(&servfail[..2], &[0x42, 0x42]);
    assert_eq!(servfail[3] & 0x0f, 2); // RCODE = SERVFAIL

    // 4. Three-state static anti-self-loop EscapeProof under TUN hijackOnly.
    let tun_cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [{
            "tag": "tun-in",
            "protocol": "tun",
            "settings": {
                "address": ["198.18.0.1/30"],
                "route": {"autoRoute": true, "tableIndex": 200, "ruleIndex": 100},
                "autoRedirect": {"enabled": true, "inputMark": 9001, "outputMark": 255, "resetMark": 9003},
                "dns": {"mode": "hijackOnly"}
            }
        }],
        "outbound": [
            {"tag": "proxy", "protocol": "socks", "server": {"address": "127.0.0.1", "port": 1080}},
            {"tag": "direct", "protocol": "direct"}
        ],
        "dns": {
            "resolvers": [{"tag": "ext", "type": "udp", "server": {"address": "8.8.8.8"}, "dial": {"routingMark": 255}}],
            "final": "ext"
        },
        "route": {"final": "direct"}
    });
    let tun_plan = weneed_config_adapter::parse_native_config_json_for_platform(
        &tun_cfg.to_string(),
        None,
        weneed_config_adapter::TunHostPlatform::Linux,
    )
    .unwrap();
    let ing_reg = loop_guard::LocalDnsIngressRegistry::from_plan(tun_plan.dns().unwrap().native().unwrap());
    assert_eq!(
        ing_reg.screen_static_ip_upstream("198.18.0.1:53".parse().unwrap(), &loop_guard::UpstreamDialSurface::default()),
        loop_guard::EscapeProof::ProvenLocal
    );
    assert_eq!(
        ing_reg.screen_static_ip_upstream("8.8.8.8:53".parse().unwrap(), &loop_guard::UpstreamDialSurface::default()),
        loop_guard::EscapeProof::Unknown
    );
    assert_eq!(
        ing_reg.screen_static_ip_upstream("8.8.8.8:53".parse().unwrap(), &loop_guard::UpstreamDialSurface { routing_mark: 255, ..Default::default() }),
        loop_guard::EscapeProof::ProvenExternal
    );
    assert_eq!(
        ing_reg.screen_static_ip_upstream("8.8.8.8:53".parse().unwrap(), &loop_guard::UpstreamDialSurface { detour: Some("proxy"), ..Default::default() }),
        loop_guard::EscapeProof::ProvenExternal
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end reverse mapping TTL isolation and FakeIP race skip test"
)]
fn reverse_mapping_external_raw_ttl_view_isolation_and_race_fakeip_skip() {
    let upstream = spawn_udp_mock(|req| {
        if query_qtype(req) == Some(16) {
            build_txt_response(req, "v=spf1 -all", 60)
        } else {
            build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 77)), 2)
        }
    });
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "reverseMapping": true,
            "resolvers": [
                {"tag": "fake", "type": "fakeIp", "settings": {"ipv4Range": "198.18.0.0/24"}},
                {"tag": "real", "type": "udp", "server": {"address": upstream.addr.ip().to_string(), "port": upstream.addr.port()}}
            ],
            "rules": [
                {"action": {"type": "setOptions", "rewriteTtlSecs": 600}},
                {"when": {"domain": ["txt-race.test"]}, "action": {"type": "evaluate", "resolver": "real", "resultTag": "ev"}},
                {"race": true, "fromResult": "ev", "when": {"all": [{"domain": ["txt-race.test"]}, {"responseRcode": ["noerror"]}]}, "action": {"type": "route", "resolver": "fake"}},
                {"when": {"domain": ["txt-race.test"]}, "action": {"type": "route", "resolver": "real"}}
            ],
            "final": "real"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();

    // 1. race:true with fakeIp on QTYPE=TXT must skip fakeIp short-circuit and win from real resolver!
    let dom_txt = DomainName::new("txt-race.test").unwrap();
    let ans_txt = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &dom_txt,
        ResolveQuery::BOTH,
        Instant::now() + Duration::from_secs(2),
        &cancel,
        scope,
        Some(build_ingress(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5)), "txt-race.test", 16, false, false)),
        None,
    )).unwrap();
    assert_eq!(ans_txt.rcode, 0);
    assert_eq!(ans_txt.records.as_ref().unwrap().sections[0][0].kind, 16);

    // 2. reverseMapping populated ONLY for external query, bounded by raw TTL=2 (not rewriteTtlSecs=600) and isolated by client IP!
    let dom_rev = DomainName::new("app.rev.test").unwrap();
    let client_a = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5));
    let client_b = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 6));
    let ans_rev = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &dom_rev,
        ResolveQuery::IPV4,
        Instant::now() + Duration::from_secs(2),
        &cancel,
        scope,
        Some(build_ingress(client_a, "app.rev.test", 1, false, false)),
        None,
    )).unwrap();
    assert_eq!(ans_rev.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

    let rm = parts.resolver.fake_ip_registry().unwrap().reverse_mapping().unwrap();
    let mapped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let dns_in_cap = reverse_mapping::derive_capture_domain(
        None,
        Some(&InboundIdentity::new("dns-in", InboundProtocol::Dns)),
        None,
    );
    let view_a = reverse_mapping::ReverseMappingView {
        capture_domain: dns_in_cap.clone(),
        client_ip: Some(client_a),
        resolver_scope: Some(scope),
        leaf_tag: None,
        leaf_digest: None,
        leaf_gen: 0,
    };
    let view_b = reverse_mapping::ReverseMappingView {
        capture_domain: dns_in_cap,
        client_ip: Some(client_b),
        resolver_scope: Some(scope),
        leaf_tag: None,
        leaf_digest: None,
        leaf_gen: 0,
    };
    let mut active_leaf = |tag: &str, digest: Option<[u8; 32]>, leaf_gen: u64| {
        parts.resolver.is_reverse_leaf_active(tag, digest, leaf_gen, Some(scope))
    };
    assert_eq!(
        rm.lookup_unambiguous(mapped_ip, &view_a, Instant::now(), &mut active_leaf)
            .as_ref()
            .map(DomainName::as_str),
        Some("app.rev.test")
    );
    // Different client IP view must return None (UNKNOWN)!
    assert_eq!(
        rm.lookup_unambiguous(mapped_ip, &view_b, Instant::now(), &mut active_leaf),
        None
    );
    // Past raw TTL=2s (even with rewriteTtlSecs=600) must expire!
    assert_eq!(
        rm.lookup_unambiguous(mapped_ip, &view_a, Instant::now() + Duration::from_secs(3), &mut active_leaf),
        None
    );

    upstream.finish();
    parts.owner.finish().unwrap();
}

#[cfg(unix)]
#[test]
fn unix_path_trusted_peer_preserves_ad_and_fails_closed_on_acl_tamper() {
    use std::io::{Read, Write};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::os::unix::net::UnixListener;

    let dir = weneed_platform_net::listener_socket::create_socket_test_dir().unwrap();
    let sock_path = dir.join("peer.sock");

    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(err)
            if cfg!(target_os = "android")
                && err.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        Err(err) => panic!("failed to bind unix socket {}: {err}", sock_path.display()),
    };
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let uid = std::fs::metadata(&sock_path).unwrap().uid();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let server_thread = std::thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let mut len_buf = [0u8; 2];
                    while stream.read_exact(&mut len_buf).is_ok() {
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut req = vec![0u8; len];
                        if stream.read_exact(&mut req).is_err() {
                            break;
                        }
                        let reply = build_a_response(&req, 0, true, Some(Ipv4Addr::new(192, 0, 2, 123)), 60);
                        let rlen = u16::try_from(reply.len()).unwrap().to_be_bytes();
                        if stream.write_all(&rlen).is_err() || stream.write_all(&reply).is_err() {
                            break;
                        }
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // Trusted peer preserves AD=1.
    let cfg_trusted = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{
                "tag": "ux",
                "type": "tcp",
                "server": {"unixPath": sock_path.to_str().unwrap()},
                "settings": {"trustedPeer": {"uid": uid}}
            }],
            "final": "ux"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg_trusted.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let dom = DomainName::new("trusted.unix.test").unwrap();
    let ans = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &dom,
        ResolveQuery::IPV4,
        Instant::now() + Duration::from_secs(2),
        &CancellationToken::new(),
        auth.resolver_scope(),
        Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "trusted.unix.test", 1, true, true)),
        None,
    )).unwrap();
    assert!(ans.records.as_ref().unwrap().has_authenticated_data());

    // Tampering socket permissions (0666) must change peer snapshot / fail verification & bump generation!
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(parts.resolver.shared.local_ingress.recheck_unix_trusted_peer(
        sock_path.to_str().unwrap(),
        Some(uid),
        None,
    ).is_err());

    parts.owner.finish().unwrap();
    stop.store(true, Ordering::Release);
    let _ = server_thread.join();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dns_resolver_dial_propagates_anti_dpi_network_selection_and_happy_eyeballs() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {
                    "tag": "tcp_dial",
                    "type": "tcp",
                    "server": {"address": "127.0.0.1", "port": 5353},
                    "dial": {
                        "tcpNoDelay": false,
                        "rxBufferBytes": 65536,
                        "txBufferBytes": 32768,
                        "ipStrategy": "preferIpv6",
                        "happyEyeballs": {"enabled": true, "delayMs": 75, "interleave": 2, "maxConcurrentTry": 3},
                        "networkSelection": {"strategy": "fallback", "types": ["wifi"], "fallbackTypes": ["ethernet"], "fallbackDelayMs": 120},
                        "tcpFragment": {"enabled": true, "mode": "tcpSegment", "packets": 1, "lengthBytes": {"min": 4, "max": 4}, "intervalMs": {"min": 10, "max": 10}}
                    }
                },
                {
                    "tag": "udp_dial",
                    "type": "udp",
                    "server": {"address": "127.0.0.1", "port": 5353},
                    "dial": {
                        "udpNoise": {"enabled": true, "packets": [{"type": "string", "payload": "NOISE1"}]}
                    }
                }
            ],
            "final": "tcp_dial"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let base_platform = PlatformNetwork::default();

    let tcp_srv = prepared.servers[0].native_server.as_ref().unwrap();
    let tcp_plat = owner_state::platform_with_native_server_dial(&base_platform, Some(tcp_srv), None, None);
    let tcp_dial = tcp_plat.outbound_dial().expect("tcp outbound_dial populated");
    assert_eq!(tcp_dial.tcp_no_delay, Some(false));
    assert_eq!(tcp_dial.rx_buffer_bytes, Some(65536));
    assert_eq!(tcp_dial.tx_buffer_bytes, Some(32768));
    assert_eq!(tcp_dial.happy_eyeballs, Some((true, 75, 2, 3)));
    assert!(tcp_dial.network_selection.is_some());
    assert!(tcp_dial.tcp_fragment.as_ref().is_some_and(|f| f.enabled));
    assert!(tcp_plat.effective_tcp_anti_dpi(false, None, None).is_some());

    let udp_srv = prepared.servers[1].native_server.as_ref().unwrap();
    let udp_plat = owner_state::platform_with_native_server_dial(&base_platform, Some(udp_srv), None, None);
    assert!(udp_plat.effective_udp_noise(false, None).is_some());
    assert!(udp_plat.effective_tcp_anti_dpi(false, None, None).is_none());
}

#[test]
fn dns_udp_resolver_applies_udp_noise_when_enabled_and_skips_when_disabled() {
    let run_case = |enable_noise: bool| -> Vec<Vec<u8>> {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let received = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
        let received_srv = Arc::clone(&received);
        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !stop_srv.load(Ordering::Acquire) {
                match sock.recv_from(&mut buf) {
                    Ok((n, peer)) => {
                        let pkt = buf[..n].to_vec();
                        received_srv.lock().unwrap().push(pkt.clone());
                        // Ignore non-DNS noise packets (shorter than 12 bytes or not starting with standard query flags).
                        if n >= 12 && pkt != b"NOISE1" && pkt != b"NOISE2" {
                            let reply = build_a_response(&pkt, 0, false, Some(Ipv4Addr::new(198, 51, 100, 42)), 60);
                            let _ = sock.send_to(&reply, peer);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock || err.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        });
        let dial_json = if enable_noise {
            json!({"udpNoise": {"enabled": true, "packets": [
                {"type": "string", "payload": "NOISE1"},
                {"type": "string", "payload": "NOISE2"}
            ]}})
        } else {
            json!({})
        };
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "u",
                    "type": "udp",
                    "server": {"address": addr.ip().to_string(), "port": addr.port()},
                    "dial": dial_json
                }],
                "final": "u"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dom = DomainName::new("noise.dns.test").unwrap();
        let ans = rt.block_on(parts.resolver.lookup_frontend_with_context(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
            auth.resolver_scope(),
            None,
            None,
        )).unwrap();
        assert_eq!(ans.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
        parts.owner.finish().unwrap();
        stop.store(true, Ordering::Release);
        let _ = handle.join();
        received.lock().unwrap().clone()
    };

    // Positive: udpNoise sends both configured noise datagrams before the DNS query.
    let with_noise = run_case(true);
    assert!(with_noise.len() >= 3, "expected 2 noise packets + DNS query, got {}", with_noise.len());
    assert_eq!(with_noise[0], b"NOISE1");
    assert_eq!(with_noise[1], b"NOISE2");

    // Negative: without udpNoise, only the DNS query datagram is sent.
    let without_noise = run_case(false);
    assert_eq!(without_noise.len(), 1, "expected only 1 DNS datagram without udpNoise");
    assert_ne!(without_noise[0], b"NOISE1");
}

#[test]
fn dns_tcp_resolver_applies_tcp_fragment_when_enabled_and_skips_when_disabled() {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let run_case = |enable_frag: bool| -> Vec<usize> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let chunk_sizes = Arc::new(std::sync::Mutex::new(Vec::<usize>::new()));
        let chunk_sizes_srv = Arc::clone(&chunk_sizes);
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut acc = Vec::new();
            let mut buf = [0u8; 256];
            let mut expected_total: Option<usize> = None;
            loop {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                chunk_sizes_srv.lock().unwrap().push(n);
                acc.extend_from_slice(&buf[..n]);
                if expected_total.is_none() && acc.len() >= 2 {
                    let msg_len = usize::from(u16::from_be_bytes([acc[0], acc[1]]));
                    expected_total = Some(2 + msg_len);
                }
                if let Some(total) = expected_total && acc.len() >= total {
                    let reply = build_a_response(&acc[2..total], 0, false, Some(Ipv4Addr::new(198, 51, 100, 88)), 60);
                    let rlen = u16::try_from(reply.len()).unwrap().to_be_bytes();
                    let _ = stream.write_all(&rlen);
                    let _ = stream.write_all(&reply);
                    let _ = stream.flush();
                    break;
                }
            }
        });
        let dial_json = if enable_frag {
            json!({"tcpFragment": {
                "enabled": true,
                "mode": "tcpSegment",
                "packets": 2,
                "lengthBytes": {"min": 4, "max": 4},
                "intervalMs": {"min": 15, "max": 15}
            }})
        } else {
            json!({})
        };
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "t",
                    "type": "tcp",
                    "server": {"address": addr.ip().to_string(), "port": addr.port()},
                    "dial": dial_json
                }],
                "final": "t"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let dom = DomainName::new("frag.dns.test").unwrap();
        let ans = rt.block_on(parts.resolver.lookup_frontend_with_context(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &CancellationToken::new(),
            auth.resolver_scope(),
            None,
            None,
        )).unwrap();
        assert_eq!(ans.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]);
        parts.owner.finish().unwrap();
        let _ = handle.join();
        chunk_sizes.lock().unwrap().clone()
    };

    // Positive: tcpFragment splits the outgoing TCP DNS payload into multiple 4-byte fragments.
    let frag_chunks = run_case(true);
    assert!(
        frag_chunks.len() >= 4 && frag_chunks.contains(&4),
        "expected fragmented TCP writes with 4-byte splits, got chunks={frag_chunks:?}"
    );

    // Negative: without tcpFragment, the DNS TCP payload is not split into 4-byte chunks.
    let plain_chunks = run_case(false);
    assert!(
        plain_chunks.len() <= 2 && !plain_chunks.contains(&4),
        "expected unfragmented TCP writes without tcpFragment, got {plain_chunks:?}"
    );
}

#[test]
fn dns_resolver_network_selection_fails_closed_when_unmatched_and_exempts_loopback() {
    let ifaces = weneed_network_source::query_host_interfaces().unwrap_or_default();
    let active_non_loopback_v4: Vec<_> = ifaces
        .iter()
        .filter(|i| i.is_up && !i.is_loopback && !i.is_tunnel && i.ips.iter().any(|ip| ip.to_canonical().is_ipv4()))
        .collect();
    let missing_kind = [
        ("cellular", weneed_network_source::HostInterfaceKind::Cellular),
        ("wifi", weneed_network_source::HostInterfaceKind::Wifi),
        ("other", weneed_network_source::HostInterfaceKind::Other),
        ("ethernet", weneed_network_source::HostInterfaceKind::Ethernet),
    ]
    .into_iter()
    .find(|(_, kind)| !active_non_loopback_v4.iter().any(|i| i.kind == *kind));

    // Negative: non-loopback UDP & TCP resolvers with unmatched networkSelection fail closed fast (not 3s timeout).
    if !active_non_loopback_v4.is_empty() && let Some((missing_type, _)) = missing_kind {
        for rtype in ["udp", "tcp"] {
            let cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": dummy_inbound_json(),
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "dns": {
                    "resolvers": [{
                        "tag": "ns",
                        "type": rtype,
                        "server": {"address": "198.51.100.53", "port": 53},
                        "dial": {"networkSelection": {"strategy": "default", "types": [missing_type]}}
                    }],
                    "final": "ns"
                },
                "route": {"final": "direct"}
            });
            let plan = parse_native_config_json(&cfg.to_string()).unwrap();
            let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
            let (auth, platform) = permissive_authority_and_platform();
            let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let started = Instant::now();
            let err = rt.block_on(parts.resolver.lookup_frontend_with_context(
                &DomainName::new("unmatched.ns.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                None,
                None,
            )).unwrap_err();
            assert_eq!(err, LookupFailure::Network, "unmatched {rtype} networkSelection must fail closed with Network");
            assert!(started.elapsed() < Duration::from_millis(1000), "{rtype} fail-closed must not wait for 3s timeout");
            parts.owner.finish().unwrap();
        }
    }

    // Loopback servers bypass networkSelection and should connect successfully.
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_srv.load(Ordering::Acquire) {
            if let Ok((n, peer)) = sock.recv_from(&mut buf) {
                let reply = build_a_response(&buf[..n], 0, false, Some(Ipv4Addr::new(198, 51, 100, 99)), 60);
                let _ = sock.send_to(&reply, peer);
            }
        }
    });
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{
                "tag": "ns_lo",
                "type": "udp",
                "server": {"address": addr.ip().to_string(), "port": addr.port()},
                "dial": {"networkSelection": {"strategy": "default", "types": ["cellular"]}}
            }],
            "final": "ns_lo"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let ans = rt.block_on(parts.resolver.lookup_frontend_with_context(
        &DomainName::new("loopback.ns.test").unwrap(),
        ResolveQuery::IPV4,
        Instant::now() + Duration::from_secs(2),
        &CancellationToken::new(),
        auth.resolver_scope(),
        None,
        None,
    )).unwrap();
    assert_eq!(ans.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]);
    parts.owner.finish().unwrap();
    stop.store(true, Ordering::Release);
    let _ = handle.join();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end Happy Eyeballs interleaving and multi-IP race test"
)]
fn dns_resolver_happy_eyeballs_interleaves_and_races_multi_ip_vs_disabled_sequential() {
    use weneed_config_adapter::NativeDnsIpStrategy;

    // 1. Unit-verify RFC 8305 interleaving & ipStrategy ordering.
    let v6_1: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
    let v6_2: SocketAddr = "[2001:db8::2]:53".parse().unwrap();
    let v4_1: SocketAddr = "198.51.100.1:53".parse().unwrap();
    let v4_2: SocketAddr = "198.51.100.2:53".parse().unwrap();
    assert_eq!(
        execution::order_happy_eyeballs_endpoints(&[v6_1, v6_2, v4_1, v4_2], Some(NativeDnsIpStrategy::PreferIpv6), 1),
        vec![v6_1, v4_1, v6_2, v4_2]
    );
    assert_eq!(
        execution::order_happy_eyeballs_endpoints(&[v6_1, v6_2, v4_1, v4_2], Some(NativeDnsIpStrategy::PreferIpv4), 2),
        vec![v4_1, v4_2, v6_1, v6_2]
    );
    assert_eq!(
        execution::order_happy_eyeballs_endpoints(&[v6_1, v4_1], Some(NativeDnsIpStrategy::Ipv4Only), 1),
        vec![v4_1]
    );

    // 2. Real loopback multi-IP race: IP 1 is a UDP blackhole (drops queries), IP 2 responds immediately.
    let mut bound_pair = None;
    for _ in 0..16 {
        let Ok(blackhole) = UdpSocket::bind("127.0.0.1:0") else { continue };
        let port = blackhole.local_addr().unwrap().port();
        if let Ok(healthy) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), port)) {
            bound_pair = Some((blackhole, healthy, port));
            break;
        }
    }
    let (blackhole, healthy, port) = bound_pair.expect("bind 127.0.0.1 and 127.0.0.2 on shared port");
    blackhole.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
    healthy.set_read_timeout(Some(Duration::from_millis(50))).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bh = Arc::clone(&stop);
    let bh_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_bh.load(Ordering::Acquire) {
            let _ = blackhole.recv_from(&mut buf);
        }
    });
    let stop_ok = Arc::clone(&stop);
    let healthy_recv_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let healthy_recv_srv = Arc::clone(&healthy_recv_at);
    let ok_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_ok.load(Ordering::Acquire) {
            if let Ok((n, peer)) = healthy.recv_from(&mut buf) {
                healthy_recv_srv.lock().unwrap().get_or_insert_with(Instant::now);
                let reply = build_a_response(&buf[..n], 0, false, Some(Ipv4Addr::new(198, 51, 100, 77)), 60);
                let _ = healthy.send_to(&reply, peer);
            }
        }
    });

    let run_multi_ip = |he_enabled: bool| -> (Duration, Duration) {
        *healthy_recv_at.lock().unwrap() = None;
        let he_json = if he_enabled {
            json!({"enabled": true, "delayMs": 40, "interleave": 1, "maxConcurrentTry": 2})
        } else {
            json!({"enabled": false})
        };
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [
                    {"tag": "boot", "type": "hosts", "settings": {"entries": {"multi.dns.test": ["127.0.0.1", "127.0.0.2"]}}},
                    {
                        "tag": "u",
                        "type": "udp",
                        "server": {"address": "multi.dns.test", "port": port},
                        "dial": {"domainResolver": "boot", "happyEyeballs": he_json}
                    }
                ],
                "final": "u"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let started = Instant::now();
        let ans = rt.block_on(parts.resolver.lookup_frontend_with_context(
            &DomainName::new("race.he.test").unwrap(),
            ResolveQuery::IPV4,
            started + Duration::from_millis(2400),
            &CancellationToken::new(),
            auth.resolver_scope(),
            None,
            None,
        )).unwrap();
        let total = started.elapsed();
        assert_eq!(ans.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);
        let recv_elapsed = healthy_recv_at
            .lock()
            .unwrap()
            .expect("healthy secondary IP must have been contacted")
            .saturating_duration_since(started);
        parts.owner.finish().unwrap();
        (total, recv_elapsed)
    };

    // Positive: Happy Eyeballs enabled races IP 2 after ~40ms without waiting for IP 1's ~1200ms timeout!
    let (he_total, he_recv) = run_multi_ip(true);
    assert!(
        he_total < Duration::from_millis(900),
        "Happy Eyeballs must win via healthy secondary well before sequential half-deadline (got total={he_total:?}, recv={he_recv:?})"
    );

    // Negative: Happy Eyeballs disabled waits for IP 1's sequential half-deadline (~1200ms) before contacting IP 2!
    let (seq_total, seq_recv) = run_multi_ip(false);
    assert!(
        seq_recv >= Duration::from_millis(1000),
        "with happyEyeballs.enabled=false, IP 2 must not be contacted until IP 1 sequential attempt expires (got total={seq_total:?}, recv={seq_recv:?})"
    );
    assert!(
        he_total + Duration::from_millis(300) < seq_recv,
        "Happy Eyeballs must finish materially earlier than sequential failover (got he_total={he_total:?}, seq_recv={seq_recv:?})"
    );

    stop.store(true, Ordering::Release);
    let _ = bh_handle.join();
    let _ = ok_handle.join();
}

#[test]
fn four_tuple_loop_guard_quarantines_dynamic_upstream_and_resets_on_scope_change() {
    let reg = Arc::new(loop_guard::LocalDnsIngressRegistry::empty());
    let laddr: SocketAddr = "127.0.0.1:42001".parse().unwrap();
    let looping_ep: SocketAddr = "198.51.100.10:53".parse().unwrap();
    let healthy_ep: SocketAddr = "198.51.100.20:53".parse().unwrap();
    let dial = loop_guard::UpstreamDialSurface {
        detour: None,
        bind_interface: Some("eth0"),
        routing_mark: 0,
        routing_table: None,
        netns: None,
        auto_detect_interface: false,
        protect_verified: false,
    };

    let guard = reg.register_in_flight_for_dynamic("loop.dyn.test", true, laddr, looping_ep, "dhcp-r", 10);
    assert!(!guard.was_loop_detected());

    // Negative: mismatched transport / port / domain must not trigger loop or quarantine.
    assert!(!reg.detect_inbound_loop("loop.dyn.test", false, laddr, looping_ep));
    assert!(!reg.detect_inbound_loop("other.dyn.test", true, laddr, looping_ep));
    assert!(!guard.was_loop_detected());
    let (before_screened, _) =
        reg.screen_dynamic_candidates("dhcp-r", vec![looping_ep, healthy_ep], &dial, 10);
    assert_eq!(before_screened, vec![looping_ep, healthy_ep]);

    // Positive: matching 4-tuple sets loop_detected AND quarantines looping_ep for scope_gen=10.
    assert!(reg.detect_inbound_loop("loop.dyn.test", true, laddr, looping_ep));
    assert!(guard.was_loop_detected());
    let (after_screened, rejected) =
        reg.screen_dynamic_candidates("dhcp-r", vec![looping_ep, healthy_ep], &dial, 10);
    assert_eq!(after_screened, vec![healthy_ep]);
    assert_eq!(rejected, 1);

    // Positive (scope change reset): bumping scope_gen to 11 clears quarantine automatically.
    let (reset_screened, reset_rejected) =
        reg.screen_dynamic_candidates("dhcp-r", vec![looping_ep, healthy_ep], &dial, 11);
    assert_eq!(reset_screened, vec![looping_ep, healthy_ep]);
    assert_eq!(reset_rejected, 0);
}

#[test]
fn dhcp_resolver_quarantines_looping_primary_and_fails_over_to_healthy_secondary() {
    let primary_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let primary_addr = primary_sock.local_addr().unwrap();
    primary_sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();

    let secondary_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let secondary_addr = secondary_sock.local_addr().unwrap();
    secondary_sock.set_read_timeout(Some(Duration::from_millis(50))).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let primary_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let stop_p = Arc::clone(&stop);
    let hits_p = Arc::clone(&primary_hits);
    let p_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_p.load(Ordering::Acquire) {
            if let Ok((n, peer)) = primary_sock.recv_from(&mut buf) {
                hits_p.fetch_add(1, Ordering::AcqRel);
                if let Some(qname) = loop_guard::extract_dns_wire_qname(&buf[..n])
                    && loop_guard::any_active_inbound_loop(&qname, true, peer, primary_addr)
                    && let Some(servfail) = loop_guard::build_dns_servfail_reply(&buf[..n])
                {
                    let _ = primary_sock.send_to(&servfail, peer);
                }
            }
        }
    });

    let stop_s = Arc::clone(&stop);
    let s_handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while !stop_s.load(Ordering::Acquire) {
            if let Ok((n, peer)) = secondary_sock.recv_from(&mut buf) {
                let reply = build_a_response(&buf[..n], 0, false, Some(Ipv4Addr::new(198, 51, 100, 66)), 60);
                let _ = secondary_sock.send_to(&reply, peer);
            }
        }
    });

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{"tag": "dhcp-r", "type": "dhcp"}],
            "final": "dhcp-r"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let platform = platform.with_local_dns_test_overrides(crate::LocalDnsTestOverrides {
        dhcp_default: Some(vec![primary_addr, secondary_addr]),
        dhcp_by_interface: Vec::new(),
        mdns_endpoint: None,
    });
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let scope = auth.resolver_scope();

    // Query 1: primary detects 1-hop loop -> SERVFAIL + quarantines primary -> immediate failover to secondary!
    let ans1 = rt
        .block_on(parts.resolver.lookup_frontend_with_context(
            &DomainName::new("failover1.dhcp.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &CancellationToken::new(),
            scope,
            None,
            None,
        ))
        .unwrap();
    assert_eq!(ans1.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66))]);
    let hits_after_q1 = primary_hits.load(Ordering::Acquire);
    assert!(hits_after_q1 >= 1, "primary should have been probed once on query 1");

    // Query 2 (same scope, fresh domain): primary is quarantined so ZERO new packets hit primary!
    let ans2 = rt
        .block_on(parts.resolver.lookup_frontend_with_context(
            &DomainName::new("failover2.dhcp.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &CancellationToken::new(),
            scope,
            None,
            None,
        ))
        .unwrap();
    assert_eq!(ans2.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 66))]);
    assert_eq!(
        primary_hits.load(Ordering::Acquire),
        hits_after_q1,
        "quarantined looping primary must be skipped on subsequent queries under same scope"
    );

    parts.owner.finish().unwrap();
    stop.store(true, Ordering::Release);
    let _ = p_handle.join();
    let _ = s_handle.join();
}

#[cfg(feature = "tun-tcp")]
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end TUN UDP and TCP DNS in-flight loop protection test"
)]
fn tun_dns_fast_path_tcp_and_udp_abort_in_flight_loop_with_servfail() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [{
                "tag": "h",
                "type": "hosts",
                "settings": {"entries": {"tun-loop.test": "198.51.100.5"}}
            }],
            "final": "h"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let tun_dns = crate::tun_dns::TunDns::new(
        parts.resolver.clone(),
        auth.clone(),
        crate::tun_dns::TunDnsConfig::default(),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let stop = CancellationToken::new();

    let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    super::encode_name("tun-loop.test", &mut query).unwrap();
    query.extend_from_slice(&[0, 1, 0, 1]);

    let loop_src: SocketAddr = "10.0.0.2:43001".parse().unwrap();
    let other_src: SocketAddr = "10.0.0.2:43002".parse().unwrap();
    let tun_dst: SocketAddr = "198.18.0.53:53".parse().unwrap();

    rt.block_on(async {
        use weneed_tun_tcp::PacketIo as _;

        async fn recv_ip_pkt(peer: &mut weneed_tun_tcp::MemoryPacketIo) -> Vec<u8> {
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if let Some(pkt) = peer.try_recv().unwrap() {
                    return pkt;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("expected TUN UDP IP packet")
        }

        // 1. TUN UDP fast path (`answer_udp`) over real MemoryPacketIo + TunUdpSender
        let (io, mut peer_io) = weneed_tun_tcp::MemoryPacketIo::pair(1500, 8).unwrap();
        let (stack, _accepted, udp) = weneed_tun_tcp::spawn_with_udp(
            io,
            weneed_tun_tcp::TunTcpConfig::default(),
            weneed_tun_tcp::TunUdpPacketConfig::default(),
        )
        .unwrap();
        let udp_guard = parts.resolver.shared.local_ingress.register_in_flight(
            "tun-loop.test",
            true,
            loop_src,
            tun_dst,
        );
        // Positive: matching 4-tuple returns SERVFAIL (RCODE=2) immediately via TUN UDP fast path.
        tun_dns
            .answer_udp(loop_src, tun_dst, &query, &udp.outgoing, &stop)
            .await;
        let loop_ip_pkt = recv_ip_pkt(&mut peer_io).await;
        let loop_dns = &loop_ip_pkt[28..];
        assert_eq!(loop_dns[3] & 0x0f, 2, "TUN UDP fast path must return SERVFAIL on loop");
        assert!(udp_guard.was_loop_detected());

        // Negative: non-matching source port resolves normally to 198.51.100.5 (RCODE=0).
        tun_dns
            .answer_udp(other_src, tun_dst, &query, &udp.outgoing, &stop)
            .await;
        let ok_ip_pkt = recv_ip_pkt(&mut peer_io).await;
        let ok_dns = &ok_ip_pkt[28..];
        assert_eq!(ok_dns[3] & 0x0f, 0, "non-looping TUN UDP query must resolve NOERROR");
        assert!(ok_dns.ends_with(&[198, 51, 100, 5]));
        stack.stop().await.unwrap();
        drop(udp_guard);

        // 2. TUN TCP fast path (`serve_tcp_with_destination_and_context` with `Some(tun_dst)`)
        let tcp_guard = parts.resolver.shared.local_ingress.register_in_flight(
            "tun-loop.test",
            false,
            loop_src,
            tun_dst,
        );
        let (mut client_io, mut server_io) = tokio::io::duplex(4096);
        let ctx_loop = crate::tun_dns::DnsHijackContext {
            source: Some(loop_src),
            target_port: Some(tun_dst.port()),
            ..crate::tun_dns::DnsHijackContext::default()
        };
        let serve_task = {
            let td = tun_dns.clone();
            let cancel = stop.clone();
            tokio::spawn(async move {
                let _ = td
                    .serve_tcp_with_destination_and_context(
                        Some(tun_dst),
                        ctx_loop,
                        &mut server_io,
                        &cancel,
                        None,
                    )
                    .await;
            })
        };
        let qlen = u16::try_from(query.len()).unwrap().to_be_bytes();
        client_io.write_all(&qlen).await.unwrap();
        client_io.write_all(&query).await.unwrap();
        client_io.flush().await.unwrap();
        let mut rlen_buf = [0u8; 2];
        client_io.read_exact(&mut rlen_buf).await.unwrap();
        let mut rbody = vec![0u8; usize::from(u16::from_be_bytes(rlen_buf))];
        client_io.read_exact(&mut rbody).await.unwrap();
        assert_eq!(rbody[3] & 0x0f, 2, "TUN TCP fast path must return SERVFAIL on loop");
        assert!(tcp_guard.was_loop_detected());
        drop(client_io);
        let _ = serve_task.await;

        // Negative: non-matching TCP source port resolves normally.
        let (mut client_ok, mut server_ok) = tokio::io::duplex(4096);
        let ctx_ok = crate::tun_dns::DnsHijackContext {
            source: Some(other_src),
            target_port: Some(tun_dst.port()),
            ..crate::tun_dns::DnsHijackContext::default()
        };
        let serve_ok_task = {
            let td = tun_dns.clone();
            let cancel = stop.clone();
            tokio::spawn(async move {
                let _ = td
                    .serve_tcp_with_destination_and_context(
                        Some(tun_dst),
                        ctx_ok,
                        &mut server_ok,
                        &cancel,
                        None,
                    )
                    .await;
            })
        };
        client_ok.write_all(&qlen).await.unwrap();
        client_ok.write_all(&query).await.unwrap();
        client_ok.flush().await.unwrap();
        client_ok.read_exact(&mut rlen_buf).await.unwrap();
        let mut ok_body = vec![0u8; usize::from(u16::from_be_bytes(rlen_buf))];
        client_ok.read_exact(&mut ok_body).await.unwrap();
        assert_eq!(ok_body[3] & 0x0f, 0, "non-looping TUN TCP query must resolve NOERROR");
        assert!(ok_body.ends_with(&[198, 51, 100, 5]));
        drop(client_ok);
        let _ = serve_ok_task.await;
        drop(tcp_guard);
    });

    parts.owner.finish().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end DNS rule matching test for inboundUser, inboundRouteId, and sniffProtocol"
)]
fn dns_rules_match_inbound_user_inbound_route_id_and_sniff_protocol() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use weneed_routing_core::{OwnedInboundUser, SniffProtocol};

    let vless_uuid_str = "11111111-2222-3333-4444-555555555555";
    let vless_uuid: [u8; 16] = [
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33,
        0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    ];

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": [
            {
                "tag": "socks-in",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 1080},
                "settings": {"udpRelay": false}
            },
            {
                "tag": "vless-in",
                "protocol": "vless",
                "listen": {"address": "127.0.0.1", "port": 10443},
                "settings": {
                    "routeIdFromUuid": true,
                    "users": [{"uuid": vless_uuid_str, "name": "vless-u"}]
                }
            }
        ],
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {"tag": "h_alice", "type": "hosts", "settings": {"entries": {"pred.test": "198.51.100.11"}}},
                {"tag": "h_vless", "type": "hosts", "settings": {"entries": {"pred.test": "198.51.100.12"}}},
                {"tag": "h_route42", "type": "hosts", "settings": {"entries": {"pred.test": "198.51.100.42"}}},
                {"tag": "h_tls", "type": "hosts", "settings": {"entries": {"pred.test": "198.51.100.44"}}},
                {"tag": "h_dns", "type": "hosts", "settings": {"entries": {"pred.test": "198.51.100.53"}}},
                {"tag": "h_final", "type": "hosts", "settings": {"entries": {"pred.test": "198.51.100.99"}}}
            ],
            "rules": [
                {
                    "when": {"inboundUser": ["alice"]},
                    "action": {"type": "route", "resolver": "h_alice"}
                },
                {
                    "when": {"inboundUser": [vless_uuid_str]},
                    "action": {"type": "route", "resolver": "h_vless"}
                },
                {
                    "when": {"inboundRouteId": ["40-50"]},
                    "action": {"type": "route", "resolver": "h_route42"}
                },
                {
                    "when": {"protocol": ["tls"]},
                    "action": {"type": "route", "resolver": "h_tls"}
                },
                {
                    "when": {"protocol": ["dns"]},
                    "action": {"type": "route", "resolver": "h_dns"}
                }
            ],
            "final": "h_final"
        },
        "route": {"final": "direct"}
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let scope = auth.resolver_scope();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let dom = DomainName::new("pred.test").unwrap();

    let run_lookup = |user: Option<OwnedInboundUser>, route_id: Option<u16>, sniff: Option<SniffProtocol>| -> Vec<IpAddr> {
        let mut ingress = build_ingress(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)), "pred.test", 1, false, false);
        ingress.inbound_user = user;
        ingress.inbound_route_id = route_id;
        ingress.sniff_protocol = sniff;
        // Also verify frontend_policy fast path agrees with full lookup.
        let policy = parts.resolver.frontend_policy(&dom, &ingress, 1);
        let selected = match policy {
            Some(FrontendDnsPolicy::Resolver(path)) => Some(path),
            _ => None,
        };
        let ans = rt
            .block_on(parts.resolver.lookup_frontend_with_context(
                &dom,
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(2),
                &CancellationToken::new(),
                scope,
                Some(ingress),
                selected,
            ))
            .unwrap();
        ans.addresses
    };

    // Positive 1: inboundUser username match.
    assert_eq!(
        run_lookup(Some(OwnedInboundUser::Username(Box::from("alice"))), None, None),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))]
    );
    // Positive 2: inboundUser VLESS UUID match.
    assert_eq!(
        run_lookup(
            Some(OwnedInboundUser::Vless { uuid: vless_uuid, name: Box::from("vless-u") }),
            None,
            None,
        ),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12))]
    );
    // Negative 1: non-matching user & missing user fall through to final.
    assert_eq!(
        run_lookup(Some(OwnedInboundUser::Username(Box::from("bob"))), None, None),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]
    );
    assert_eq!(
        run_lookup(None, None, None),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]
    );

    // Positive 3: inboundRouteId inside closed range [40, 50].
    assert_eq!(
        run_lookup(None, Some(42), None),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]
    );
    // Negative 2: inboundRouteId outside range falls through to final.
    assert_eq!(
        run_lookup(None, Some(51), None),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))]
    );

    // Positive 4 & 5: protocol predicate via sniff_protocol (tls vs dns).
    assert_eq!(
        run_lookup(None, None, Some(SniffProtocol::Tls)),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))]
    );
    assert_eq!(
        run_lookup(None, None, Some(SniffProtocol::Dns)),
        vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53))]
    );

    // Positive 6 & Negative 3 via real TunDns call paths (direct DoH/DoQ/DoH3 stream, TCP serve_tcp,
    // and query_datagram_with_context carrying explicit user/routeId/None sniff_protocol).
    let tun_dns = crate::tun_dns::TunDns::new(
        parts.resolver.clone(),
        auth.clone(),
        crate::tun_dns::TunDnsConfig::default(),
    )
    .unwrap();
    let stop = CancellationToken::new();
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    super::encode_name("pred.test", &mut query).unwrap();
    query.extend_from_slice(&[0, 1, 0, 1]);

    rt.block_on(async {
        // Direct DoH/DoQ/DoH3 path (`answer_stream_message`) tags SniffProtocol::Dns -> 198.51.100.53.
        let reply = tun_dns
            .answer_stream_message(
                Some("10.1.0.2:40001".parse().unwrap()),
                853,
                Network::Udp,
                &query,
                &stop,
            )
            .await
            .unwrap();
        assert!(reply.bytes.ends_with(&[198, 51, 100, 53]));

        // Direct TCP / DoT path (`serve_tcp`) tags SniffProtocol::Dns -> 198.51.100.53.
        let (mut cli, mut srv) = tokio::io::duplex(2048);
        let td = tun_dns.clone();
        let cancel = stop.clone();
        let task = tokio::spawn(async move {
            let _ = td
                .serve_tcp("10.1.0.2:40002".parse().unwrap(), Some(53), &mut srv, &cancel, None)
                .await;
        });
        let qlen = u16::try_from(query.len()).unwrap().to_be_bytes();
        cli.write_all(&qlen).await.unwrap();
        cli.write_all(&query).await.unwrap();
        cli.flush().await.unwrap();
        let mut rlen = [0u8; 2];
        cli.read_exact(&mut rlen).await.unwrap();
        let mut rbody = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
        cli.read_exact(&mut rbody).await.unwrap();
        assert!(rbody.ends_with(&[198, 51, 100, 53]));
        drop(cli);
        let _ = task.await;

        // Context path carrying inbound_route_id=45 without sniff_protocol matches h_route42 (198.51.100.42).
        let ctx_route = crate::tun_dns::DnsHijackContext {
            source: Some("10.1.0.2:40003".parse().unwrap()),
            target_port: Some(53),
            inbound_route_id: Some(45),
            sniff_protocol: None,
            ..Default::default()
        };
        let dgram_route = tun_dns
            .query_datagram_with_context(ctx_route, &query, &stop)
            .await
            .unwrap();
        assert!(dgram_route.ends_with(&[198, 51, 100, 42]));

        // Negative: Context path with sniff_protocol=None and no user/routeId misses `protocol:["dns"]` -> h_final (198.51.100.99).
        let ctx_none = crate::tun_dns::DnsHijackContext {
            source: Some("10.1.0.2:40004".parse().unwrap()),
            target_port: Some(53),
            sniff_protocol: None,
            ..Default::default()
        };
        let dgram_none = tun_dns
            .query_datagram_with_context(ctx_none, &query, &stop)
            .await
            .unwrap();
        assert!(dgram_none.ends_with(&[198, 51, 100, 99]));
    });

    parts.owner.finish().unwrap();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end test comparing findNeighbor off vs always across MAC, hostname, and neighborDomain"
)]
fn dns_rules_and_neighbor_domain_respect_find_neighbor_off() {
    let _guard_lock = SYSTEM_OVERRIDE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let upstream = spawn_udp_mock(|req| {
        build_a_response(req, 0, false, Some(Ipv4Addr::new(203, 0, 113, 199)), 30)
    });
    let system_override = SystemOverrideGuard::install(upstream.addr);

    let make_case = |find_neighbor: &str| {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [
                    {"tag": "h_mac", "type": "hosts", "settings": {"entries": {"mac-check.test": "198.51.100.201"}}},
                    {"tag": "h_host", "type": "hosts", "settings": {"entries": {"host-check.test": "198.51.100.202"}}},
                    {"tag": "h_final", "type": "hosts", "settings": {"entries": {
                        "mac-check.test": "198.51.100.200",
                        "host-check.test": "198.51.100.200"
                    }}},
                    {"tag": "sys", "type": "system", "settings": {"neighborDomain": "lan"}}
                ],
                "rules": [
                    {
                        "when": {"domain": ["laptop-off.lan"]},
                        "action": {"type": "route", "resolver": "sys"}
                    },
                    {
                        "when": {"all": [{"domain": ["mac-check.test"]}, {"sourceMacAddress": ["aa:bb:cc:dd:ee:ff"]}]},
                        "action": {"type": "route", "resolver": "h_mac"}
                    },
                    {
                        "when": {"all": [{"domain": ["host-check.test"]}, {"sourceHostname": ["laptop-off"]}]},
                        "action": {"type": "route", "resolver": "h_host"}
                    }
                ],
                "final": "h_final"
            },
            "route": {
                "findNeighbor": find_neighbor,
                "final": "direct"
            }
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let env = Arc::clone(plan.dns().unwrap().native().unwrap().shared_route_env());
        env.neighbor_resolver().inject_static_entry(
            "10.77.0.5".parse().unwrap(),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            Some("laptop-off".to_owned()),
        );
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        (parts, auth, env)
    };

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 5));

    // Negative / Off: `route.findNeighbor: "off"` MUST suppress sourceMacAddress, sourceHostname, and neighborDomain!
    let (parts_off, auth_off, env_off) = make_case("off");
    assert!(!env_off.is_neighbor_collection_active());
    assert!(!system::system_claims_domain("laptop-off.lan", Some("lan"), Some(&env_off)));

    let mac_off = rt
        .block_on(parts_off.resolver.lookup_frontend_with_context(
            &DomainName::new("mac-check.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            auth_off.resolver_scope(),
            Some(build_ingress(client_ip, "mac-check.test", 1, false, false)),
            None,
        ))
        .unwrap();
    assert_eq!(mac_off.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200))]);

    let host_off = rt
        .block_on(parts_off.resolver.lookup_frontend_with_context(
            &DomainName::new("host-check.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            auth_off.resolver_scope(),
            Some(build_ingress(client_ip, "host-check.test", 1, false, false)),
            None,
        ))
        .unwrap();
    assert_eq!(host_off.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200))]);

    // `system` resolver with neighborDomain must NOT resolve `laptop-off.lan` from neighbor table when findNeighbor="off"
    // (it falls through to the mock upstream returning 203.0.113.199 instead of 10.77.0.5).
    let nd_off = parts_off
        .resolver
        .lookup_with_context_scoped(
            &DomainName::new("laptop-off.lan").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            Some(auth_off.resolver_scope()),
        )
        .unwrap();
    assert_eq!(nd_off, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 199))]);
    assert_eq!(upstream.hits(), 1);
    parts_off.owner.finish().unwrap();

    // Positive control: `route.findNeighbor: "always"` matches MAC, hostname, and neighborDomain!
    let (parts_on, auth_on, env_on) = make_case("always");
    assert!(env_on.is_neighbor_collection_active());
    assert!(system::system_claims_domain("laptop-off.lan", Some("lan"), Some(&env_on)));

    let mac_on = rt
        .block_on(parts_on.resolver.lookup_frontend_with_context(
            &DomainName::new("mac-check.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            auth_on.resolver_scope(),
            Some(build_ingress(client_ip, "mac-check.test", 1, false, false)),
            None,
        ))
        .unwrap();
    assert_eq!(mac_on.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 201))]);

    let host_on = rt
        .block_on(parts_on.resolver.lookup_frontend_with_context(
            &DomainName::new("host-check.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            auth_on.resolver_scope(),
            Some(build_ingress(client_ip, "host-check.test", 1, false, false)),
            None,
        ))
        .unwrap();
    assert_eq!(host_on.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 202))]);

    let nd_on = parts_on
        .resolver
        .lookup_with_context_scoped(
            &DomainName::new("laptop-off.lan").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(10),
            &CancellationToken::new(),
            Some(auth_on.resolver_scope()),
        )
        .unwrap();
    assert_eq!(nd_on, vec![IpAddr::V4(Ipv4Addr::new(10, 77, 0, 5))]);
    assert_eq!(upstream.hits(), 1, "neighborDomain hit must not touch upstream");
    parts_on.owner.finish().unwrap();
    drop(system_override);
    upstream.finish();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end trustedPeer refresh and fallback matrix covering four racing scenarios"
)]
fn dns_rules_trusted_peer_refresh_recomputes_truth_and_falls_back_on_failure() {
    use std::sync::atomic::AtomicUsize;

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

    // Helper to build a 2-probe racing DNS config with `probe_a` (trustedPeer-hooked) and `probe_b`.
    let make_race_plan = |addr_a: SocketAddr, addr_b: SocketAddr| {
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [
                    {"tag": "probe_a", "type": "udp", "server": {"address": addr_a.ip().to_string(), "port": addr_a.port()}},
                    {"tag": "probe_b", "type": "udp", "server": {"address": addr_b.ip().to_string(), "port": addr_b.port()}},
                    {"tag": "h_final", "type": "hosts", "settings": {"entries": {"tp.test": "198.51.100.250"}}}
                ],
                "rules": [
                    {"action": {"type": "evaluate", "resolver": "probe_a", "resultTag": "a"}},
                    {"action": {"type": "evaluate", "resolver": "probe_b", "resultTag": "b"}},
                    {
                        "fromResult": "a",
                        "race": true,
                        "when": {"responseIp": ["198.51.100.0/24"]},
                        "action": {"type": "respond", "resultTag": "a"}
                    },
                    {
                        "fromResult": "b",
                        "race": true,
                        "when": {"responseIp": ["203.0.113.0/24"]},
                        "action": {"type": "respond", "resultTag": "b"}
                    }
                ],
                "final": "h_final"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        (parts, auth)
    };

    // Case 1 (Positive): Peer rotates cleanly; refreshed probe_a answer STILL satisfies `when`
    // and the fresh answer (198.51.100.11, not stale .10) is returned!
    {
        let hit_a = Arc::new(AtomicUsize::new(0));
        let hit_a_srv = Arc::clone(&hit_a);
        let server_a = spawn_udp_mock(move |req| {
            let n = hit_a_srv.fetch_add(1, Ordering::AcqRel) + 1;
            let ip = if n == 1 {
                Ipv4Addr::new(198, 51, 100, 10)
            } else {
                Ipv4Addr::new(198, 51, 100, 11)
            };
            build_a_response(req, 0, false, Some(ip), 60)
        });
        let server_b = spawn_udp_mock_with_delay(Some(Duration::from_millis(60)), |req| {
            build_a_response(req, 0, false, Some(Ipv4Addr::new(203, 0, 113, 20)), 60)
        });
        let (parts, auth) = make_race_plan(server_a.addr, server_b.addr);
        let recheck_calls = Arc::new(AtomicUsize::new(0));
        let recheck_ctr = Arc::clone(&recheck_calls);
        parts.resolver.local_ingress_registry().set_test_trusted_peer_hook(
            [("probe_a", "peer-a")],
            move |_| {
                match recheck_ctr.fetch_add(1, Ordering::AcqRel) {
                    0 => Ok(1),      // initial capture
                    1 => Err(()),    // stale at confirm -> triggers refresh!
                    _ => Ok(2),      // valid rotated generation
                }
            },
        );
        let ans = rt
            .block_on(parts.resolver.lookup_frontend_with_context(
                &DomainName::new("tp.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "tp.test", 1, false, false)),
                None,
            ))
            .unwrap();
        assert_eq!(ans.rcode, 0);
        assert_eq!(
            ans.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))],
            "must return refreshed trustedPeer answer (198.51.100.11), not stale .10"
        );
        assert_eq!(hit_a.load(Ordering::Acquire), 2);
        parts.owner.finish().unwrap();
        server_a.finish();
        server_b.finish();
    }

    // Case 2 (Negative 1): Peer rotates cleanly, refreshed probe_a answer changes to 192.0.2.55
    // so recomputed `rule_truth` turns FALSE -> rule 1 releases candidate and falls back to rule 2 (203.0.113.20)!
    {
        let hit_a = Arc::new(AtomicUsize::new(0));
        let hit_a_srv = Arc::clone(&hit_a);
        let server_a = spawn_udp_mock(move |req| {
            let n = hit_a_srv.fetch_add(1, Ordering::AcqRel) + 1;
            let ip = if n == 1 {
                Ipv4Addr::new(198, 51, 100, 10)
            } else {
                Ipv4Addr::new(192, 0, 2, 55) // no longer matches 198.51.100.0/24!
            };
            build_a_response(req, 0, false, Some(ip), 60)
        });
        let server_b = spawn_udp_mock_with_delay(Some(Duration::from_millis(40)), |req| {
            build_a_response(req, 0, false, Some(Ipv4Addr::new(203, 0, 113, 20)), 60)
        });
        let (parts, auth) = make_race_plan(server_a.addr, server_b.addr);
        let recheck_calls = Arc::new(AtomicUsize::new(0));
        let recheck_ctr = Arc::clone(&recheck_calls);
        parts.resolver.local_ingress_registry().set_test_trusted_peer_hook(
            [("probe_a", "peer-a")],
            move |_| match recheck_ctr.fetch_add(1, Ordering::AcqRel) {
                0 => Ok(1),
                1 => Err(()),
                _ => Ok(2),
            },
        );
        let ans = rt
            .block_on(parts.resolver.lookup_frontend_with_context(
                &DomainName::new("tp.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "tp.test", 1, false, false)),
                None,
            ))
            .unwrap();
        assert_eq!(ans.rcode, 0);
        assert_eq!(
            ans.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))],
            "recomputed FALSE rule must fall back to sibling race candidate probe_b"
        );
        assert_eq!(hit_a.load(Ordering::Acquire), 2);
        parts.owner.finish().unwrap();
        server_a.finish();
        server_b.finish();
    }

    // Case 3 (Negative 2): Peer is tampered / refresh fails for `when` dep -> must NOT SERVFAIL;
    // must invalidate `a`, recompute `rule_truth == UNKNOWN`, and fall back to sibling race candidate `b`!
    {
        let hit_a = Arc::new(AtomicUsize::new(0));
        let hit_a_srv = Arc::clone(&hit_a);
        let server_a = spawn_udp_mock(move |req| {
            hit_a_srv.fetch_add(1, Ordering::AcqRel);
            build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 10)), 60)
        });
        let server_b = spawn_udp_mock_with_delay(Some(Duration::from_millis(40)), |req| {
            build_a_response(req, 0, false, Some(Ipv4Addr::new(203, 0, 113, 20)), 60)
        });
        let (parts, auth) = make_race_plan(server_a.addr, server_b.addr);
        let recheck_calls = Arc::new(AtomicUsize::new(0));
        let recheck_ctr = Arc::clone(&recheck_calls);
        parts.resolver.local_ingress_registry().set_test_trusted_peer_hook(
            [("probe_a", "peer-a")],
            move |_| {
                if recheck_ctr.fetch_add(1, Ordering::AcqRel) == 0 {
                    Ok(1)
                } else {
                    Err(()) // permanently untrusted after initial capture!
                }
            },
        );
        let ans = rt
            .block_on(parts.resolver.lookup_frontend_with_context(
                &DomainName::new("tp.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "tp.test", 1, false, false)),
                None,
            ))
            .unwrap();
        assert_eq!(ans.rcode, 0);
        assert_eq!(
            ans.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))],
            "failed trustedPeer refresh on `when` dep must fall back to remaining candidate instead of SERVFAIL"
        );
        assert_eq!(
            hit_a.load(Ordering::Acquire),
            1,
            "strict pre-refresh peer check must not send an unauthorized retry query to tampered peer"
        );
        parts.owner.finish().unwrap();
        server_a.finish();
        server_b.finish();
    }

    // Case 4 (Negative 3): `when` is TRUE via request-only predicate, action is `Respond(a)`,
    // and `a`'s trustedPeer is tampered -> must deterministically terminate with SERVFAIL (rcode 2)!
    {
        let server_a = spawn_udp_mock(|req| {
            build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 10)), 60)
        });
        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [
                    {"tag": "probe_a", "type": "udp", "server": {"address": server_a.addr.ip().to_string(), "port": server_a.addr.port()}},
                    {"tag": "h_final", "type": "hosts", "settings": {"entries": {"respond-fail.test": "198.51.100.250"}}}
                ],
                "rules": [
                    {"action": {"type": "evaluate", "resolver": "probe_a", "resultTag": "a"}},
                    {
                        "when": {"domain": ["respond-fail.test"]},
                        "action": {"type": "respond", "resultTag": "a"}
                    }
                ],
                "final": "h_final"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        let recheck_calls = Arc::new(AtomicUsize::new(0));
        let recheck_ctr = Arc::clone(&recheck_calls);
        parts.resolver.local_ingress_registry().set_test_trusted_peer_hook(
            [("probe_a", "peer-a")],
            move |_| {
                if recheck_ctr.fetch_add(1, Ordering::AcqRel) == 0 {
                    Ok(1)
                } else {
                    Err(())
                }
            },
        );
        let ans = rt
            .block_on(parts.resolver.lookup_frontend_with_context(
                &DomainName::new("respond-fail.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                Some(build_ingress(IpAddr::V4(Ipv4Addr::LOCALHOST), "respond-fail.test", 1, false, false)),
                None,
            ))
            .unwrap();
        assert_eq!(
            ans.rcode, 2,
            "confirmed Respond(resultTag) whose return leaf fails trustedPeer refresh must return SERVFAIL"
        );
        assert_eq!(ans.addresses, Vec::<IpAddr>::new());
        parts.owner.finish().unwrap();
        server_a.finish();
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end group fastest warm-cache invalidation test on DHCP rotation"
)]
fn dns_group_fastest_warm_cache_uses_and_invalidates_dhcp_dynamic_generation() {
    struct DhcpOverrideGuard;
    impl Drop for DhcpOverrideGuard {
        fn drop(&mut self) {
            dhcp::set_test_dhcp_endpoints(None);
        }
    }
    let _dhcp_lock = SYSTEM_OVERRIDE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _reset = DhcpOverrideGuard;

    let up1 = spawn_udp_mock(|req| {
        build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 31)), 60)
    });
    let up2 = spawn_udp_mock(|req| {
        build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 32)), 60)
    });
    let slow = spawn_udp_mock_with_delay(Some(Duration::from_millis(200)), |req| {
        build_a_response(req, 0, false, Some(Ipv4Addr::new(192, 0, 2, 99)), 60)
    });

    dhcp::set_test_dhcp_endpoints(Some(vec![up1.addr]));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {"tag": "dhcp_m", "type": "dhcp"},
                {"tag": "slow_m", "type": "udp", "server": {"address": slow.addr.ip().to_string(), "port": slow.addr.port()}, "disableCache": true},
                {"tag": "fast_g", "type": "group", "settings": {"strategy": "fastest", "members": ["dhcp_m", "slow_m"]}}
            ],
            "final": "fast_g"
        },
        "route": {"final": "direct"}
    });

    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();
    let dom = DomainName::new("fastest-dhcp-gen.test").unwrap();

    // 1. Cold lookup populates dhcp_m cache under up1's dynamic generation.
    let first = parts
        .resolver
        .lookup_with_context_scoped(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &cancel,
            Some(scope),
        )
        .unwrap();
    assert_eq!(first, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31))]);
    assert_eq!(up1.hits(), 1);
    std::thread::sleep(Duration::from_millis(250));
    let slow_after_cold = slow.hits();

    // 2. Positive: Warm lookup under unchanged DHCP generation MUST hit `first_cached` at 0ms
    // (zero queries sent to up1 or slow_m)!
    let second = parts
        .resolver
        .lookup_with_context_scoped(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &cancel,
            Some(scope),
        )
        .unwrap();
    assert_eq!(second, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31))]);
    assert_eq!(up1.hits(), 1, "warm group fastest hit must not re-query up1");
    assert_eq!(
        slow.hits(),
        slow_after_cold,
        "warm group fastest hit must short-circuit without probing slow_m"
    );

    // 3. Negative: Rotating DHCP upstream changes `upstream_snapshot_gen` -> `first_cached` MUST
    // miss the stale up1 entry and resolve fresh from up2 (198.51.100.32)!
    dhcp::set_test_dhcp_endpoints(Some(vec![up2.addr]));
    let third = parts
        .resolver
        .lookup_with_context_scoped(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &cancel,
            Some(scope),
        )
        .unwrap();
    assert_eq!(third, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 32))]);
    assert_eq!(up2.hits(), 1);
    std::thread::sleep(Duration::from_millis(250));
    let slow_after_rot = slow.hits();

    // 4. Positive again: Subsequent lookup under new up2 generation warms & hits cache cleanly!
    let fourth = parts
        .resolver
        .lookup_with_context_scoped(
            &dom,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(3),
            &cancel,
            Some(scope),
        )
        .unwrap();
    assert_eq!(fourth, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 32))]);
    assert_eq!(up2.hits(), 1);
    assert_eq!(slow.hits(), slow_after_rot);

    parts.owner.finish().unwrap();
    up1.finish();
    up2.finish();
    slow.finish();
}

#[test]
fn reverse_mapping_capture_domain_isolates_inbound_user_and_netns() {
    use weneed_routing_core::{InboundIdentity, InboundProtocol, InboundUser, OwnedInboundUser};

    let upstream = spawn_udp_mock(|req| {
        build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 88)), 60)
    });
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "reverseMapping": true,
            "resolvers": [
                {"tag": "real", "type": "udp", "server": {"address": upstream.addr.ip().to_string(), "port": upstream.addr.port()}}
            ],
            "final": "real"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();

    let socks_a = Arc::new(InboundIdentity::new("socks-a", InboundProtocol::Socks));
    let socks_b = Arc::new(InboundIdentity::new("socks-b", InboundProtocol::Socks));
    let client_ip = IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2));
    let mapped_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));

    let mut ingress = build_ingress(client_ip, "app-a.scoped.test", 1, false, false);
    ingress.inbound = Some(Arc::clone(&socks_a));
    ingress.inbound_user = Some(OwnedInboundUser::Username(Box::from("alice")));
    ingress.capture_domain = Some(Box::from("netns:ns-a"));

    let ans = rt
        .block_on(parts.resolver.lookup_frontend_with_context(
            &DomainName::new("app-a.scoped.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &cancel,
            scope,
            Some(ingress),
            None,
        ))
        .unwrap();
    assert_eq!(ans.addresses, vec![mapped_ip]);

    let rm = parts.resolver.fake_ip_registry().unwrap().reverse_mapping().unwrap();
    let mut active_leaf = |tag: &str, digest: Option<[u8; 32]>, leaf_gen: u64| {
        parts.resolver.is_reverse_leaf_active(tag, digest, leaf_gen, Some(scope))
    };
    let mut lookup_view = |cap_dom: Box<str>| {
        rm.lookup_unambiguous(
            mapped_ip,
            &reverse_mapping::ReverseMappingView {
                capture_domain: cap_dom,
                client_ip: Some(client_ip),
                resolver_scope: Some(scope),
                leaf_tag: None,
                leaf_digest: None,
                leaf_gen: 0,
            },
            Instant::now(),
            &mut active_leaf,
        )
    };

    // Positive: matching (netns, inbound, user) resolves `app-a.scoped.test`.
    let matching_key = reverse_mapping::derive_capture_domain(
        Some("netns:ns-a"),
        Some(&socks_a),
        Some(InboundUser::Username("alice")),
    );
    assert_eq!(
        lookup_view(matching_key).as_ref().map(DomainName::as_str),
        Some("app-a.scoped.test")
    );

    // Negative 1: different inbound (`socks-b`) must NOT see `socks-a`'s mapping.
    let other_inbound_key = reverse_mapping::derive_capture_domain(
        Some("netns:ns-a"),
        Some(&socks_b),
        Some(InboundUser::Username("alice")),
    );
    assert_eq!(lookup_view(other_inbound_key), None);

    // Negative 2: different user (`bob`) on same inbound + netns must NOT see `alice`'s mapping.
    let other_user_key = reverse_mapping::derive_capture_domain(
        Some("netns:ns-a"),
        Some(&socks_a),
        Some(InboundUser::Username("bob")),
    );
    assert_eq!(lookup_view(other_user_key), None);

    // Negative 3: different netns (`netns:ns-b`) on same inbound + user must NOT see `ns-a`'s mapping.
    let other_netns_key = reverse_mapping::derive_capture_domain(
        Some("netns:ns-b"),
        Some(&socks_a),
        Some(InboundUser::Username("alice")),
    );
    assert_eq!(lookup_view(other_netns_key), None);

    // Negative 4: unscoped `"default"` view must NOT see scoped mapping.
    assert_eq!(lookup_view(Box::from("default")), None);

    // Delimiter injection safety check: length-prefixed encoding prevents field boundary collisions.
    let injected = reverse_mapping::derive_capture_domain(Some("a|in=Socks:7:socks-b"), None, None);
    let legitimate = reverse_mapping::derive_capture_domain(Some("a"), Some(&socks_b), None);
    assert_ne!(injected, legitimate);

    parts.owner.finish().unwrap();
    upstream.finish();
}

fn generate_test_ca_and_leaf(
    dns_name: &str,
) -> (
    String,
    rustls::pki_types::CertificateDer<'static>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, date_time_ymd,
    };
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = date_time_ymd(2020, 1, 1);
    ca_params.not_after = date_time_ymd(2050, 1, 1);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Weneed G02 Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(issuer.der().as_ref());
    let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

    let mut leaf_params = CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
    leaf_params.not_before = date_time_ymd(2020, 1, 1);
    leaf_params.not_after = date_time_ymd(2050, 1, 1);
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    (
        ca_pem,
        leaf_cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
}

async fn spawn_test_dot_server(
    leaf_der: rustls::pki_types::CertificateDer<'static>,
    leaf_key: rustls::pki_types::PrivateKeyDer<'static>,
    ip: Ipv4Addr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], leaf_key)
        .unwrap();
    cfg.alpn_protocols = vec![b"dot".to_vec()];
    let cfg = Arc::new(cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&cfg);
            tokio::spawn(async move {
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = crate::tls_stream::DnsTlsStream::from_server(tcp, conn);
                if tls.complete_server_handshake().await.is_err() {
                    return;
                }
                let mut len_buf = [0_u8; 2];
                while tls.read_exact(&mut len_buf).await.is_ok() {
                    let len = usize::from(u16::from_be_bytes(len_buf));
                    let mut req = vec![0_u8; len];
                    if tls.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    let resp = build_a_response(&req, 0, true, Some(ip), 120);
                    let resp_len = u16::try_from(resp.len()).unwrap().to_be_bytes();
                    if tls.write_all(&resp_len).await.is_err()
                        || tls.write_all(&resp).await.is_err()
                        || tls.flush().await.is_err()
                    {
                        break;
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_test_doh_h2_server(
    leaf_der: rustls::pki_types::CertificateDer<'static>,
    leaf_key: rustls::pki_types::PrivateKeyDer<'static>,
    ip: Ipv4Addr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], leaf_key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let cfg = Arc::new(cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&cfg);
            tokio::spawn(async move {
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = crate::tls_stream::DnsTlsStream::from_server(tcp, conn);
                if tls.complete_server_handshake().await.is_err() {
                    return;
                }
                let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((req, mut respond))) = h2_conn.accept().await {
                    let mut body_stream = req.into_body();
                    let mut req_bytes = Vec::new();
                    while let Some(Ok(chunk)) = body_stream.data().await {
                        req_bytes.extend_from_slice(&chunk);
                        let _ = body_stream.flow_control().release_capacity(chunk.len());
                    }
                    let reply = build_a_response(&req_bytes, 0, true, Some(ip), 120);
                    let resp = http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/dns-message")
                        .header(http::header::CONTENT_LENGTH, reply.len())
                        .body(())
                        .unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(bytes::Bytes::from(reply), true);
                    }
                }
            });
        }
    });
    (addr, handle)
}

async fn spawn_test_doh_h1_server(
    leaf_der: rustls::pki_types::CertificateDer<'static>,
    leaf_key: rustls::pki_types::PrivateKeyDer<'static>,
    ip: Ipv4Addr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], leaf_key)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let cfg = Arc::new(cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let cfg = Arc::clone(&cfg);
            tokio::spawn(async move {
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = crate::tls_stream::DnsTlsStream::from_server(tcp, conn);
                if tls.complete_server_handshake().await.is_err() {
                    return;
                }
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 4096];
                let header_end = loop {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let header_text = String::from_utf8_lossy(&buf[..header_end]);
                let content_len = header_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = tls.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req_bytes = &buf[header_end..header_end + content_len];
                let reply = build_a_response(req_bytes, 0, true, Some(ip), 120);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(&reply).await;
                let _ = tls.flush().await;
            });
        }
    });
    (addr, handle)
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies positive trusted-TLS AD=1 and negative tls.insecure=true AD=0 across DoT, DoH H2, and DoH H1"
)]
fn dns_tls_insecure_excludes_authenticated_channel_dot_and_doh() {
    let (ca_pem, leaf_der, leaf_key) = generate_test_ca_and_leaf("dns.g02.test");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (dot_addr, dot_srv) = spawn_test_dot_server(
            leaf_der.clone(),
            leaf_key.clone_key(),
            Ipv4Addr::new(198, 51, 100, 11),
        )
        .await;
        let (doh2_addr, doh2_srv) = spawn_test_doh_h2_server(
            leaf_der.clone(),
            leaf_key.clone_key(),
            Ipv4Addr::new(198, 51, 100, 12),
        )
        .await;
        let (doh1_addr, doh1_srv) = spawn_test_doh_h1_server(
            leaf_der,
            leaf_key,
            Ipv4Addr::new(198, 51, 100, 13),
        )
        .await;

        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [
                    {
                        "tag": "dot_trusted",
                        "type": "tls",
                        "server": {"address": dot_addr.ip().to_string(), "port": dot_addr.port()},
                        "tls": {"serverName": "dns.g02.test", "trust": {"caCerts": [ca_pem]}}
                    },
                    {
                        "tag": "dot_insecure",
                        "type": "tls",
                        "server": {"address": dot_addr.ip().to_string(), "port": dot_addr.port()},
                        "tls": {"serverName": "dns.g02.test", "insecure": true}
                    },
                    {
                        "tag": "doh2_trusted",
                        "type": "https",
                        "server": {"address": doh2_addr.ip().to_string(), "port": doh2_addr.port()},
                        "tls": {"serverName": "dns.g02.test", "alpn": ["h2"], "trust": {"caCerts": [ca_pem]}}
                    },
                    {
                        "tag": "doh2_insecure",
                        "type": "https",
                        "server": {"address": doh2_addr.ip().to_string(), "port": doh2_addr.port()},
                        "tls": {"serverName": "dns.g02.test", "alpn": ["h2"], "insecure": true}
                    },
                    {
                        "tag": "doh1_trusted",
                        "type": "https",
                        "server": {"address": doh1_addr.ip().to_string(), "port": doh1_addr.port()},
                        "tls": {"serverName": "dns.g02.test", "alpn": ["http/1.1"], "trust": {"caCerts": [ca_pem]}}
                    },
                    {
                        "tag": "doh1_insecure",
                        "type": "https",
                        "server": {"address": doh1_addr.ip().to_string(), "port": doh1_addr.port()},
                        "tls": {"serverName": "dns.g02.test", "alpn": ["http/1.1"], "insecure": true}
                    }
                ],
                "rules": [
                    {"when": {"domain": ["dot-ok.test"]}, "action": {"type": "route", "resolver": "dot_trusted"}},
                    {"when": {"domain": ["dot-bad.test"]}, "action": {"type": "route", "resolver": "dot_insecure"}},
                    {"when": {"domain": ["doh2-ok.test"]}, "action": {"type": "route", "resolver": "doh2_trusted"}},
                    {"when": {"domain": ["doh2-bad.test"]}, "action": {"type": "route", "resolver": "doh2_insecure"}},
                    {"when": {"domain": ["doh1-ok.test"]}, "action": {"type": "route", "resolver": "doh1_trusted"}},
                    {"when": {"domain": ["doh1-bad.test"]}, "action": {"type": "route", "resolver": "doh1_insecure"}}
                ],
                "final": "dot_trusted"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        let scope = auth.resolver_scope();
        let cancel = CancellationToken::new();

        for (domain, expected_ad, expected_ip) in [
            ("dot-ok.test", true, Ipv4Addr::new(198, 51, 100, 11)),
            ("dot-bad.test", false, Ipv4Addr::new(198, 51, 100, 11)),
            ("doh2-ok.test", true, Ipv4Addr::new(198, 51, 100, 12)),
            ("doh2-bad.test", false, Ipv4Addr::new(198, 51, 100, 12)),
            ("doh1-ok.test", true, Ipv4Addr::new(198, 51, 100, 13)),
            ("doh1-bad.test", false, Ipv4Addr::new(198, 51, 100, 13)),
        ] {
            let ingress = build_ingress(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                domain,
                1,
                true,
                true,
            );
            let ans = parts
                .resolver
                .lookup_frontend_external_with_context(
                    &DomainName::new(domain).unwrap(),
                    ResolveQuery::IPV4,
                    Instant::now() + Duration::from_secs(3),
                    &cancel,
                    scope,
                    ingress,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(ans.addresses, vec![IpAddr::V4(expected_ip)], "domain={domain}");
            let rec = ans.records.expect("record response present");
            assert_eq!(
                rec.has_authenticated_data(),
                expected_ad,
                "AD mismatch for {domain}"
            );
        }

        parts.owner.finish().unwrap();
        dot_srv.abort();
        doh2_srv.abort();
        doh1_srv.abort();
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies disk-cache save/restore AD preservation for trusted DoT vs AD=0 zeroing for insecure DoT"
)]
fn dns_tls_insecure_disk_cache_restore_zeros_ad() {
    let (ca_pem, leaf_der, leaf_key) = generate_test_ca_and_leaf("cache.g02.test");
    let state_dir = std::env::temp_dir().join(format!(
        "weneed-g02-disk-cache-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::create_dir_all(&state_dir);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (dot_addr, dot_srv) = spawn_test_dot_server(
            leaf_der,
            leaf_key,
            Ipv4Addr::new(198, 51, 100, 21),
        )
        .await;

        let make_cfg = || {
            json!({
                "general": {
                    "schema": {"major": 1, "minor": 0},
                    "state": {
                        "enabled": true,
                        "dir": state_dir.to_string_lossy(),
                        "storeDnsCache": true
                    }
                },
                "inbound": dummy_inbound_json(),
                "outbound": [{"tag": "direct", "protocol": "direct"}],
                "dns": {
                    "resolvers": [
                        {
                            "tag": "dot_trusted",
                            "type": "tls",
                            "server": {"address": dot_addr.ip().to_string(), "port": dot_addr.port()},
                            "tls": {"serverName": "cache.g02.test", "trust": {"caCerts": [ca_pem]}}
                        },
                        {
                            "tag": "dot_insecure",
                            "type": "tls",
                            "server": {"address": dot_addr.ip().to_string(), "port": dot_addr.port()},
                            "tls": {"serverName": "cache.g02.test", "insecure": true}
                        }
                    ],
                    "rules": [
                        {"when": {"domain": ["persist-ok.test"]}, "action": {"type": "route", "resolver": "dot_trusted"}},
                        {"when": {"domain": ["persist-bad.test"]}, "action": {"type": "route", "resolver": "dot_insecure"}}
                    ],
                    "final": "dot_trusted"
                },
                "route": {"final": "direct"}
            })
        };

        // Run 1: populate disk cache from live DoT server returning AD=1, then flush on shutdown.
        {
            let plan = parse_native_config_json(&make_cfg().to_string()).unwrap();
            let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
            let stamps = prepared
                .native
                .as_ref()
                .unwrap()
                .persistent_resolvers(&prepared.servers);
            assert_eq!(stamps.len(), 2);
            assert!(stamps[0].is_authenticated(), "trusted DoT stamp must be authenticated");
            assert!(!stamps[1].is_authenticated(), "insecure DoT stamp must NOT be authenticated");

            let (auth, platform) = permissive_authority_and_platform();
            let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
            let scope = auth.resolver_scope();
            let cancel = CancellationToken::new();

            for (domain, expected_ad) in [("persist-ok.test", true), ("persist-bad.test", false)] {
                let ingress = build_ingress(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)),
                    domain,
                    1,
                    true,
                    true,
                );
                let ans = parts
                    .resolver
                    .lookup_frontend_external_with_context(
                        &DomainName::new(domain).unwrap(),
                        ResolveQuery::IPV4,
                        Instant::now() + Duration::from_secs(3),
                        &cancel,
                        scope,
                        ingress,
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    ans.records.expect("records").has_authenticated_data(),
                    expected_ad,
                    "live phase AD mismatch for {domain}"
                );
            }
            parts.owner.finish().unwrap();
        }

        // Stop upstream server before Run 2 so Run 2 MUST serve purely from restored disk cache!
        dot_srv.abort();

        // Run 2: restore from disk cache and verify AD=1 preserved for trusted, AD=0 forced for insecure.
        {
            let plan = parse_native_config_json(&make_cfg().to_string()).unwrap();
            let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
            let (auth, platform) = permissive_authority_and_platform();
            let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
            let scope = auth.resolver_scope();
            let cancel = CancellationToken::new();

            for (domain, expected_ad) in [("persist-ok.test", true), ("persist-bad.test", false)] {
                let ingress = build_ingress(
                    IpAddr::V4(Ipv4Addr::new(10, 0, 0, 6)),
                    domain,
                    1,
                    true,
                    true,
                );
                let ans = parts
                    .resolver
                    .lookup_frontend_external_with_context(
                        &DomainName::new(domain).unwrap(),
                        ResolveQuery::IPV4,
                        Instant::now() + Duration::from_secs(3),
                        &cancel,
                        scope,
                        ingress,
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(ans.source, FrontendDnsSource::Cache);
                assert_eq!(
                    ans.records.expect("records").has_authenticated_data(),
                    expected_ad,
                    "restored disk cache AD mismatch for {domain}"
                );
            }
            parts.owner.finish().unwrap();
        }
    });
    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn dns_remote_resolvers_propagate_dial_connect_timeout_all_seven_transports() {
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {"tag": "r_udp", "type": "udp", "server": {"address": "127.0.0.1", "port": 5301}, "dial": {"connectTimeoutSecs": 2}},
                {"tag": "r_tcp", "type": "tcp", "server": {"address": "127.0.0.1", "port": 5302}, "dial": {"connectTimeoutSecs": 3}},
                {"tag": "r_tls", "type": "tls", "server": {"address": "127.0.0.1", "port": 5303}, "tls": {"insecure": true}, "dial": {"connectTimeoutSecs": 4}},
                {"tag": "r_http", "type": "http", "server": {"address": "127.0.0.1", "port": 5304}, "dial": {"connectTimeoutSecs": 5}},
                {"tag": "r_https", "type": "https", "server": {"address": "127.0.0.1", "port": 5305}, "tls": {"insecure": true}, "dial": {"connectTimeoutSecs": 6}},
                {"tag": "r_quic", "type": "quic", "server": {"address": "127.0.0.1", "port": 5306}, "tls": {"insecure": true}, "dial": {"connectTimeoutSecs": 7}},
                {"tag": "r_h3", "type": "h3", "server": {"address": "127.0.0.1", "port": 5307}, "tls": {"insecure": true}, "dial": {"connectTimeoutSecs": 8}},
                {"tag": "r_default", "type": "tcp", "server": {"address": "127.0.0.1", "port": 5308}}
            ],
            "final": "r_udp"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let native_dns = plan.dns().unwrap().native().expect("native DNS plan");
    let base = PlatformNetwork::default();
    assert_eq!(base.connect_timeout(), None);

    let expected = [
        ("r_udp", Some(Duration::from_secs(2))),
        ("r_tcp", Some(Duration::from_secs(3))),
        ("r_tls", Some(Duration::from_secs(4))),
        ("r_http", Some(Duration::from_secs(5))),
        ("r_https", Some(Duration::from_secs(6))),
        ("r_quic", Some(Duration::from_secs(7))),
        ("r_h3", Some(Duration::from_secs(8))),
        ("r_default", None),
    ];
    for (idx, (tag, want)) in expected.iter().enumerate() {
        assert_eq!(native_dns.resolver_tag(idx), *tag);
        let srv = match native_dns.resolver(idx) {
            weneed_config_adapter::NativeDnsResolverKind::Udp { server, .. }
            | weneed_config_adapter::NativeDnsResolverKind::Tcp { server, .. }
            | weneed_config_adapter::NativeDnsResolverKind::Tls { server, .. }
            | weneed_config_adapter::NativeDnsResolverKind::Quic { server, .. } => server,
            weneed_config_adapter::NativeDnsResolverKind::Http(p)
            | weneed_config_adapter::NativeDnsResolverKind::Http2c(p) => &p.server,
            weneed_config_adapter::NativeDnsResolverKind::Https(p)
            | weneed_config_adapter::NativeDnsResolverKind::Http3(p) => &p.http.server,
            other => panic!("unexpected resolver kind for {tag}: {other:?}"),
        };
        let dial_platform =
            owner_state::platform_with_native_server_dial(&base, Some(srv), None, None);
        assert_eq!(
            dial_platform.connect_timeout(),
            *want,
            "connect_timeout mismatch for {tag}"
        );
    }

    // Verify effective_connect_deadline clamping behavior (positive & negative).
    let now = Instant::now();
    let long_deadline = now + Duration::from_secs(30);
    let short_deadline = now + Duration::from_millis(200);
    let plat_1s = base.clone().with_phase_timeouts(Some(Duration::from_secs(1)), None);
    let clamped = transport_wire::effective_connect_deadline(long_deadline, &plat_1s);
    assert!(clamped < now + Duration::from_secs(2), "must clamp long deadline to ~1s");
    let unclamped_short = transport_wire::effective_connect_deadline(short_deadline, &plat_1s);
    assert_eq!(unclamped_short, short_deadline, "must not extend shorter query deadline");
    let unclamped_none = transport_wire::effective_connect_deadline(long_deadline, &base);
    assert_eq!(unclamped_none, long_deadline, "None connect_timeout keeps original deadline");
}

#[test]
fn dns_remote_udp_connect_timeout_bounds_silent_endpoint() {
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "timeoutSecs": 6,
            "resolvers": [
                {
                    "tag": "silent_udp",
                    "type": "udp",
                    "retries": 0,
                    "server": {"address": addr.ip().to_string(), "port": addr.port()},
                    "dial": {"connectTimeoutSecs": 1}
                }
            ],
            "final": "silent_udp"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();
    let started = Instant::now();
    let err = parts
        .resolver
        .lookup_with_context_scoped(
            &DomainName::new("silent.g10.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(6),
            &cancel,
            Some(scope),
        )
        .unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        !matches!(err, ResolveError::Cancelled),
        "expected timeout failure, got {err:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(800) && elapsed < Duration::from_secs(3),
        "expected ~1s dial.connectTimeoutSecs clamp (not 6s timeoutSecs), elapsed={elapsed:?}"
    );
    parts.owner.finish().unwrap();
    drop(silent);
}

#[test]
fn dns_dynamic_optimistic_cache_triggers_background_refresh() {
    let _lock = SYSTEM_OVERRIDE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let phase = Arc::new(AtomicUsize::new(1));
    let phase_srv = Arc::clone(&phase);
    let upstream = spawn_udp_mock(move |req| {
        if phase_srv.load(Ordering::Acquire) == 1 {
            build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 31)), 1)
        } else {
            build_a_response(req, 0, false, Some(Ipv4Addr::new(198, 51, 100, 32)), 60)
        }
    });
    let system_override = SystemOverrideGuard::install(upstream.addr);

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "cache": {
                "enabled": true,
                "optimistic": {"enabled": true, "staleTtlSecs": 60}
            },
            "resolvers": [
                {"tag": "sys_opt", "type": "system"},
                {"tag": "sys_no_opt", "type": "system", "disableOptimistic": true}
            ],
            "rules": [
                {"when": {"domain": ["opt-bg.g16.test"]}, "action": {"type": "route", "resolver": "sys_opt"}},
                {"when": {"domain": ["no-opt.g16.test"]}, "action": {"type": "route", "resolver": "sys_no_opt"}}
            ],
            "final": "sys_opt"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();
    let lookup = |name, phase| {
        upstream.lookup_ipv4(&parts, &prepared, scope, &cancel, name, phase)
    };

    // 1. Cold lookup populates 1s TTL cache for both domains.
    let a1 = lookup("opt-bg.g16.test", "cold");
    assert_eq!(a1, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31))]);
    let b1 = lookup("no-opt.g16.test", "cold");
    assert_eq!(b1, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31))]);
    let hits_after_cold = upstream.hits();

    // 2. Let TTL=1s expire and switch mock upstream to 198.51.100.32.
    thread::sleep(Duration::from_millis(1200));
    phase.store(2, Ordering::Release);

    // Positive: optimistic stale hit immediately returns old IP AND triggers async background refresh.
    let a2 = lookup("opt-bg.g16.test", "stale");
    assert_eq!(a2, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31))]);

    // Poll briefly until background refresh commits new IP into cache.
    let mut refreshed = false;
    for _ in 0..30 {
        thread::sleep(Duration::from_millis(50));
        let a3 = lookup("opt-bg.g16.test", "refresh");
        if a3 == vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 32))] {
            refreshed = true;
            break;
        }
    }
    assert!(refreshed, "dynamic optimistic stale hit must refresh cache in background");
    assert!(upstream.hits() > hits_after_cold);

    // Negative: disableOptimistic=true must NOT return stale IP, fetches fresh synchronously.
    let b2 = lookup("no-opt.g16.test", "synchronous refresh");
    assert_eq!(b2, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 32))]);

    parts.owner.finish().unwrap();
    drop(system_override);
    upstream.finish();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end G-16 test verifies dhcp cache key isolation by effective policy.clientSubnet"
)]
fn dns_dhcp_cache_key_isolates_policy_client_subnet() {
    struct DhcpResetGuard;
    impl Drop for DhcpResetGuard {
        fn drop(&mut self) {
            dhcp::set_test_dhcp_endpoints(None);
        }
    }
    let _lock = SYSTEM_OVERRIDE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let _guard = DhcpResetGuard;

    // Unit check on dynamic_cache_question with distinct effective client subnets.
    let ecs_a = weneed_routing_core::IpPrefix::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)), 24)
        .unwrap();
    let ecs_b = weneed_routing_core::IpPrefix::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24)
        .unwrap();
    let q_none = query_pipeline::dynamic_cache_question(ResolveQuery::IPV4, None, None);
    let q_a = query_pipeline::dynamic_cache_question(ResolveQuery::IPV4, Some(ecs_a), None);
    let q_b = query_pipeline::dynamic_cache_question(ResolveQuery::IPV4, Some(ecs_b), None);
    assert!(q_none != q_a);
    assert!(q_a != q_b);

    let rec = build_record_question("ecs.dhcp.test", 1, false, false);
    let r_a = query_pipeline::dynamic_cache_question(ResolveQuery::IPV4, Some(ecs_a), Some(&rec));
    let r_b = query_pipeline::dynamic_cache_question(ResolveQuery::IPV4, Some(ecs_b), Some(&rec));
    assert!(r_a != r_b);

    // End-to-end check: DHCP resolver served under two different rule-level clientSubnet policies
    // must NOT cross-contaminate cache entries!
    let seq = Arc::new(AtomicUsize::new(0));
    let seq_srv = Arc::clone(&seq);
    let upstream = spawn_udp_mock(move |req| {
        let idx = seq_srv.fetch_add(1, Ordering::AcqRel);
        let ip = if idx == 0 {
            Ipv4Addr::new(198, 51, 100, 41)
        } else {
            Ipv4Addr::new(203, 0, 113, 42)
        };
        build_a_response(req, 0, false, Some(ip), 60)
    });
    dhcp::set_test_dhcp_endpoints(Some(vec![upstream.addr]));

    let cfg = json!({
        "general": {"schema": {"major": 1, "minor": 0}},
        "inbound": dummy_inbound_json(),
        "outbound": [{"tag": "direct", "protocol": "direct"}],
        "dns": {
            "resolvers": [
                {"tag": "dhcp_up", "type": "dhcp"}
            ],
            "rules": [
                {
                    "when": {"srcIp": ["10.10.1.0/24"]},
                    "action": {"type": "route", "resolver": "dhcp_up", "clientSubnet": "198.51.100.0/24"}
                },
                {
                    "when": {"srcIp": ["10.10.2.0/24"]},
                    "action": {"type": "route", "resolver": "dhcp_up", "clientSubnet": "203.0.113.0/24"}
                }
            ],
            "final": "dhcp_up"
        },
        "route": {"final": "direct"}
    });
    let plan = parse_native_config_json(&cfg.to_string()).unwrap();
    let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
    let (auth, platform) = permissive_authority_and_platform();
    let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let scope = auth.resolver_scope();
    let cancel = CancellationToken::new();

    let domain = DomainName::new("geo.dhcp.g16.test").unwrap();
    let subnet_one_first = rt
        .block_on(parts.resolver.lookup_frontend_external_with_context(
            &domain,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &cancel,
            scope,
            build_ingress(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)), "geo.dhcp.g16.test", 1, false, false),
            None,
        ))
        .unwrap();
    assert_eq!(subnet_one_first.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 41))]);
    assert_eq!(upstream.hits(), 1);

    // Different policy clientSubnet MUST miss cache and query upstream separately!
    let subnet_two_first = rt
        .block_on(parts.resolver.lookup_frontend_external_with_context(
            &domain,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &cancel,
            scope,
            build_ingress(IpAddr::V4(Ipv4Addr::new(10, 10, 2, 5)), "geo.dhcp.g16.test", 1, false, false),
            None,
        ))
        .unwrap();
    assert_eq!(subnet_two_first.addresses, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))]);
    assert_eq!(upstream.hits(), 2);

    // Repeat client A -> hits its own isolated cache bucket without upstream query.
    let subnet_one_repeat = rt
        .block_on(parts.resolver.lookup_frontend_external_with_context(
            &domain,
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &cancel,
            scope,
            build_ingress(IpAddr::V4(Ipv4Addr::new(10, 10, 1, 5)), "geo.dhcp.g16.test", 1, false, false),
            None,
        ))
        .unwrap();
    assert_eq!(subnet_one_repeat.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 41))]);
    assert_eq!(upstream.hits(), 2);

    parts.owner.finish().unwrap();
    upstream.finish();
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "loopback h2c direct DoH test validates 2xx acceptance, Content-Type enforcement, and Content-Encoding rejection"
)]
fn dns_doh_h2_direct_validates_status_content_type_and_encoding() {
    struct LoopbackDetourStream(tokio::net::TcpStream);

    impl tokio::io::AsyncRead for LoopbackDetourStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for LoopbackDetourStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl crate::hooks::DnsAsyncStream for LoopbackDetourStream {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    struct LoopbackDetourClient(SocketAddr);

    impl crate::hooks::DnsDetourClient for LoopbackDetourClient {
        fn dial_host_tcp<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _platform: &'a PlatformNetwork,
            _deadline: Instant,
            _cancel: &'a CancellationToken,
        ) -> crate::hooks::DnsDetourDialFuture<'a> {
            let addr = self.0;
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(addr).await?;
                Ok(Box::new(LoopbackDetourStream(s)) as Box<dyn crate::hooks::DnsAsyncStream>)
            })
        }
    }

    #[derive(Clone, Copy)]
    struct H2Case {
        status: http::StatusCode,
        content_type: Option<&'static str>,
        content_encoding: Option<&'static str>,
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mode = Arc::new(Mutex::new(H2Case {
            status: http::StatusCode::CREATED,
            content_type: Some("application/dns-message; charset=utf-8"),
            content_encoding: Some("identity"),
        }));
        let mode_srv = Arc::clone(&mode);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let mode_srv = Arc::clone(&mode_srv);
                tokio::spawn(async move {
                    let Ok(mut conn) = h2::server::handshake(tcp).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let mut body_stream = req.into_body();
                        let mut req_bytes = Vec::new();
                        while let Some(Ok(chunk)) = body_stream.data().await {
                            req_bytes.extend_from_slice(&chunk);
                            let _ = body_stream.flow_control().release_capacity(chunk.len());
                        }
                        let case = *mode_srv.lock().unwrap();
                        let reply = build_a_response(
                            &req_bytes,
                            0,
                            false,
                            Some(Ipv4Addr::new(198, 51, 100, 77)),
                            60,
                        );
                        let mut builder = http::Response::builder()
                            .status(case.status)
                            .header(http::header::CONTENT_LENGTH, reply.len());
                        if let Some(ct) = case.content_type {
                            builder = builder.header(http::header::CONTENT_TYPE, ct);
                        }
                        if let Some(ce) = case.content_encoding {
                            builder = builder.header(http::header::CONTENT_ENCODING, ce);
                        }
                        let resp = builder.body(()).unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(bytes::Bytes::from(reply), true);
                        }
                    }
                });
            }
        });

        let cfg = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "h2c_direct",
                    "type": "http",
                    "server": {"address": addr.ip().to_string(), "port": addr.port()},
                    "settings": {"httpVersion": "h2c"}
                }],
                "final": "h2c_direct"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let native_dns = plan.dns().unwrap().native().unwrap();
        let weneed_config_adapter::NativeDnsResolverKind::Http2c(http_plan) =
            native_dns.resolver(0)
        else {
            panic!("expected Http2c");
        };
        let (auth, platform) = permissive_authority_and_platform();
        let scope = auth.resolver_scope();
        let net_cancel = CancellationToken::new();
        let prepared = native::https::Prepared::new_cleartext(http_plan, 0, native_dns.user_agent()).unwrap();
        let client = prepared.client(platform.clone(), net_cancel.clone());
        let (_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let counters = Arc::new(SharedCounters::default());
        let extra = ServerDialExtra {
            detour_domain: Some((Box::from("doh.g16.test"), addr.port())),
            detour_client: Some(Arc::new(LoopbackDetourClient(addr))),
            ..ServerDialExtra::default()
        };
        let query = query_pipeline::build_dns_query("direct-h2.g16.test", QueryFamily::Ipv4, 0)
            .unwrap();
        let io = EndpointQueryIo {
            deadline: Instant::now() + Duration::from_secs(3),
            cancellation: cancel_rx,
            counters,
            platform: &platform,
            network_cancellation: &net_cancel,
            resolver_scope: Some(scope),
            extra: Some(&extra),
        };

        // 1. Positive: 201 Created + application/dns-message; charset=utf-8 + identity -> OK!
        let ok = client.query(&query, addr, &io).await.unwrap();
        assert_eq!(ok.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

        // 2. Negative: 200 OK + wrong Content-Type (text/html) -> MalformedResponse!
        *mode.lock().unwrap() = H2Case {
            status: http::StatusCode::OK,
            content_type: Some("text/html"),
            content_encoding: None,
        };
        assert_eq!(
            client.query(&query, addr, &io).await.unwrap_err(),
            LookupFailure::MalformedResponse
        );

        // 3. Negative: 200 OK + missing Content-Type -> MalformedResponse!
        *mode.lock().unwrap() = H2Case {
            status: http::StatusCode::OK,
            content_type: None,
            content_encoding: None,
        };
        assert_eq!(
            client.query(&query, addr, &io).await.unwrap_err(),
            LookupFailure::MalformedResponse
        );

        // 4. Negative: 200 OK + Content-Encoding: gzip -> MalformedResponse!
        *mode.lock().unwrap() = H2Case {
            status: http::StatusCode::OK,
            content_type: Some("application/dns-message"),
            content_encoding: Some("gzip"),
        };
        assert_eq!(
            client.query(&query, addr, &io).await.unwrap_err(),
            LookupFailure::MalformedResponse
        );

        // 5. Negative: non-2xx (302 Found) -> ResponseCode(2) (matching pooled DoH).
        *mode.lock().unwrap() = H2Case {
            status: http::StatusCode::FOUND,
            content_type: Some("application/dns-message"),
            content_encoding: None,
        };
        assert_eq!(
            client.query(&query, addr, &io).await.unwrap_err(),
            LookupFailure::ResponseCode(2)
        );

        client.shutdown().await;
        srv.abort();
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "end-to-end G-09 test verifies DoT pool eviction, GenerationClientSessionStore, and dns.cache flush on CA reload"
)]
fn dot_pool_and_dns_cache_evict_on_tls_auth_gen_reload() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::Write as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let tmp_dir = std::env::temp_dir().join(format!("weneed-g09-dot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let make_ca_and_leaf = |cn: &str, san: &str| {
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        ca_params.not_after = rcgen::date_time_ymd(2050, 1, 1);
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, cn);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let ca_b64 = <base64ct::Base64 as base64ct::Encoding>::encode_string(issuer.der().as_ref());
        let ca_pem = format!("-----BEGIN CERTIFICATE-----\n{ca_b64}\n-----END CERTIFICATE-----\n");

        let mut leaf_params = rcgen::CertificateParams::new(vec![san.to_owned()]).unwrap();
        leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2050, 1, 1);
        leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.distinguished_name.push(rcgen::DnType::CommonName, san);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        (
            ca_pem,
            CertificateDer::from(leaf_cert.der().to_vec()),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
    };

    let (ca1_pem, leaf1_der, leaf1_key) = make_ca_and_leaf("DoT-G09-CA1", "dot.g09.test");
    let (ca2_pem, _leaf2_der, _leaf2_key) = make_ca_and_leaf("DoT-G09-CA2", "dot.g09.test");
    let ca_file = tmp_dir.join("ca.pem");
    std::fs::write(&ca_file, &ca1_pem).unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf1_der], leaf1_key)
            .unwrap(),
        );
        let mut srv_cfg_mut = (*srv_cfg).clone();
        srv_cfg_mut.alpn_protocols = vec![b"dot".to_vec()];
        let srv_cfg = Arc::new(srv_cfg_mut);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handshakes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hs_srv = Arc::clone(&handshakes);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let cfg = Arc::clone(&srv_cfg);
                let hs = Arc::clone(&hs_srv);
                tokio::spawn(async move {
                    let conn = rustls::ServerConnection::new(cfg).unwrap();
                    let mut tls = crate::tls_stream::DnsTlsStream::new(tcp, conn);
                    if tls.complete_server_handshake().await.is_err() {
                        return;
                    }
                    hs.fetch_add(1, Ordering::AcqRel);
                    loop {
                        let mut len_buf = [0_u8; 2];
                        if tls.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut req = vec![0_u8; len];
                        if tls.read_exact(&mut req).await.is_err() {
                            break;
                        }
                        let reply = build_a_response(
                            &req,
                            0,
                            false,
                            Some(Ipv4Addr::new(198, 51, 100, 91)),
                            300,
                        );
                        let rlen = u16::try_from(reply.len()).unwrap().to_be_bytes();
                        if tls.write_all(&rlen).await.is_err()
                            || tls.write_all(&reply).await.is_err()
                            || tls.flush().await.is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "trust": {
                    "store": "none",
                    "caCertFiles": [ca_file.to_string_lossy()],
                    "autoReload": true
                }
            },
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "cache": {"enabled": true},
                "resolvers": [{
                    "tag": "dot",
                    "type": "tls",
                    "server": {"address": "127.0.0.1", "port": addr.port()},
                    "tls": {"serverName": "dot.g09.test"},
                    "settings": {"idleTimeoutSecs": 30}
                }],
                "final": "dot"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let reg = crate::live_reload::LiveReloadRegistry::new(plan.trust()).unwrap();

        // Also verify build_resolved_dot_tls_config wires GenerationClientSessionStore!
        let resolved_cfg = build_resolved_dot_tls_config(
            Some(&reg),
            &Arc::new(rustls::RootCertStore::empty()),
        )
        .unwrap();
        assert!(
            format!("{:?}", resolved_cfg.resumption).contains("GenerationClientSessionStore"),
            "resolved DoT config must wire GenerationClientSessionStore resumption: {:?}",
            resolved_cfg.resumption
        );

        let prepared = {
            let _scope = crate::live_reload::enter_prepare_scope(&reg);
            prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap()
        };
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        let dom = DomainName::new("cached.g09.test").unwrap();

        // Positive 1: 1st query handshakes DoT and populates dns.cache.
        let r1 = parts
            .resolver
            .lookup_frontend_with_context(
                &dom,
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(r1.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 91))]);
        assert_eq!(handshakes.load(Ordering::Acquire), 1);

        // Positive 2: 2nd query for different domain reuses the idle DoT connection (still 1 handshake).
        let dom2 = DomainName::new("reuse.g09.test").unwrap();
        let _r2 = parts
            .resolver
            .lookup_frontend_with_context(
                &dom2,
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            handshakes.load(Ordering::Acquire),
            1,
            "second DoT query before reload must reuse idle DoT TLS connection"
        );

        // Negative: hot-reload CA1 -> CA2 (advancing tls_auth_gen).
        // Evict both the DNS cache entry and the idle DoT connection. A repeat query
        // must NOT serve stale cache AND must NOT reuse the old idle DoT socket -> fails TLS!
        {
            let mut f = std::fs::File::create(&ca_file).unwrap();
            f.write_all(ca2_pem.as_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        assert!(reg.poll_once() >= 1);

        let err = parts
            .resolver
            .lookup_frontend_with_context(
                &dom,
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                None,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            LookupFailure::Network,
            "after CA revocation, cached domain must miss cache, evict idle DoT socket, and fail TLS"
        );

        parts.owner.finish().unwrap();
        srv.abort();
    });

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies A-08 general.userAgent wiring across DoH H1 wire, H1 resolver, H2 direct detour, H2 pooled, and explicit per-resolver header override"
)]
fn general_user_agent_flows_to_doh_h1_h2_and_respects_per_resolver_override() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Direct H1 wire encoder defaults to curl/8.12.1 (never Go-http-client/1.1).
    let encoded = crate::doh_h1_wire::encode_h1_request(
        crate::doh_h1_wire::H1RequestToEncode::new("POST", "/dns-query", "dns.test", &[], b"abcd"),
        crate::doh_h1_wire::H1CodecLimits::new_clamped(4096, 64, 4096, 256, 256, 8),
    )
    .unwrap();
    let wire_bytes = encoded.into_bytes();
    let wire_text = String::from_utf8_lossy(&wire_bytes);
    assert!(
        wire_text.contains("User-Agent: curl/8.12.1\r\n"),
        "expected default curl/8.12.1 UA, got:\n{wire_text}"
    );
    assert!(
        !wire_text.contains("Go-http-client"),
        "must never emit Go-http-client: {wire_text}"
    );

    // 2. End-to-end HTTP/1.1 cleartext resolver with custom general.userAgent AND per-resolver override.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let observed_uas: Arc<std::sync::Mutex<Vec<String>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let uas_srv = Arc::clone(&observed_uas);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                if let Some(ua_line) = raw
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("user-agent:"))
                {
                    uas_srv
                        .lock()
                        .unwrap()
                        .push(ua_line.split_once(':').unwrap().1.trim().to_owned());
                }
                let header_end = raw.find("\r\n\r\n").unwrap() + 4;
                let req_body = &buf[header_end..n];
                let reply = build_a_response(
                    req_body,
                    0,
                    false,
                    Some(Ipv4Addr::new(198, 51, 100, 88)),
                    60,
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&reply).await;
            }
        });

        let cfg = json!({
            "general": {
                "schema": {"major": 1, "minor": 0},
                "userAgent": "WeneedCustomUA/2.5"
            },
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [
                    {
                        "tag": "h1_default_ua",
                        "type": "http",
                        "server": {"address": addr.ip().to_string(), "port": addr.port()},
                        "settings": {"httpVersion": "h1"}
                    },
                    {
                        "tag": "h1_override_ua",
                        "type": "http",
                        "server": {"address": addr.ip().to_string(), "port": addr.port()},
                        "settings": {
                            "httpVersion": "h1",
                            "headers": {"User-Agent": "ResolverSpecificUA/9.0"}
                        }
                    }
                ],
                "rules": [
                    {"when": {"domain": ["override.ua.test"]}, "action": {"type": "route", "resolver": "h1_override_ua"}}
                ],
                "final": "h1_default_ua"
            },
            "route": {"final": "direct"}
        });
        let plan = parse_native_config_json(&cfg.to_string()).unwrap();
        let prepared = prepare_dns_plan_with_remote_and_quic(plan.dns(), plan.quic()).unwrap();
        let (auth, platform) = permissive_authority_and_platform();
        let parts = spawn_configured_network_with_platform(&prepared, platform).unwrap();
        let d1 = DomainName::new("default.ua.test").unwrap();
        let r1 = parts
            .resolver
            .lookup_frontend_with_context(
                &d1,
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(r1.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]);

        let d2 = DomainName::new("override.ua.test").unwrap();
        let r2 = parts
            .resolver
            .lookup_frontend_with_context(
                &d2,
                ResolveQuery::IPV4,
                Instant::now() + Duration::from_secs(3),
                &CancellationToken::new(),
                auth.resolver_scope(),
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(r2.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))]);

        let recorded = observed_uas.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec!["WeneedCustomUA/2.5".to_owned(), "ResolverSpecificUA/9.0".to_owned()],
            "general.userAgent must flow to DoH resolvers and allow per-resolver User-Agent override"
        );
        parts.owner.finish().unwrap();
        srv.abort();
    });
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "verifies A-43 direct-detour DoH http/1.1 ALPN fallback, h2-only rejection, and real ECH with 1x retry_configs"
)]
fn direct_detour_https_supports_http1_alpn_fallback_and_ech_retry_configs() {
    use base64ct::{Base64, Encoding as _};
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
    use rustls::crypto::hpke::HpkePrivateKey;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::{ResolvesServerCert, ServerEchConfig};
    use rustls::sign::CertifiedKey;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct LoopbackDetourStream(tokio::net::TcpStream);
    impl tokio::io::AsyncRead for LoopbackDetourStream {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl tokio::io::AsyncWrite for LoopbackDetourStream {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    impl crate::hooks::DnsAsyncStream for LoopbackDetourStream {
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    struct LoopbackDetourClient(SocketAddr);
    impl crate::hooks::DnsDetourClient for LoopbackDetourClient {
        fn dial_host_tcp<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _platform: &'a PlatformNetwork,
            _deadline: Instant,
            _cancel: &'a CancellationToken,
        ) -> crate::hooks::DnsDetourDialFuture<'a> {
            let addr = self.0;
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(addr).await?;
                Ok(Box::new(LoopbackDetourStream(s)) as Box<dyn crate::hooks::DnsAsyncStream>)
            })
        }
    }

    #[derive(Debug)]
    struct SniResolver {
        inner_name: String,
        inner_ck: Arc<CertifiedKey>,
        outer_ck: Arc<CertifiedKey>,
    }
    impl ResolvesServerCert for SniResolver {
        fn resolve(&self, ch: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            if ch
                .server_name()
                .is_some_and(|s| s.eq_ignore_ascii_case(&self.inner_name))
            {
                Some(Arc::clone(&self.inner_ck))
            } else {
                Some(Arc::clone(&self.outer_ck))
            }
        }
    }

    fn pem_cert(der: &[u8]) -> String {
        let b64 = Base64::encode_string(der);
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut ca_params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_issuer =
            rcgen::CertifiedIssuer::self_signed(ca_params, rcgen::KeyPair::generate().unwrap())
                .unwrap();
        let ca_pem = pem_cert(ca_issuer.der().as_ref());

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let make_ck = |dns_name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec![dns_name.to_owned()])
                .unwrap()
                .signed_by(&key, &ca_issuer)
                .unwrap();
            let signing = provider
                .key_provider
                .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    key.serialize_der(),
                )))
                .unwrap();
            Arc::new(CertifiedKey::new(
                vec![CertificateDer::from(cert.der().to_vec())],
                signing,
            ))
        };
        let inner_ck = make_ck("doh-inner.a43.test");
        let outer_ck = make_ck("public.a43.test");

        let suite = ALL_SUPPORTED_SUITES[0];
        let (stale_pk, _) = suite.generate_key_pair().unwrap();
        let stale_ech_list = ServerEchConfig::encode_v18_config_list(
            0x11,
            suite,
            stale_pk.0.as_ref(),
            32,
            "public.a43.test",
        )
        .unwrap();
        let (active_pub, active_sec) = suite.generate_key_pair().unwrap();
        let active_ech_list = ServerEchConfig::encode_v18_config_list(
            0x22,
            suite,
            active_pub.0.as_ref(),
            32,
            "public.a43.test",
        )
        .unwrap();
        let server_ech = Arc::new(
            ServerEchConfig::from_config_list_bytes(
                &active_ech_list,
                suite,
                HpkePrivateKey::from(active_sec.secret_bytes().to_vec()),
                Some(&active_ech_list),
                None,
            )
            .unwrap(),
        );

        // Server speaks ONLY http/1.1 ALPN and requires ECH (with active_ech_list retry_configs).
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SniResolver {
                inner_name: "doh-inner.a43.test".to_owned(),
                inner_ck,
                outer_ck,
            }));
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        srv_cfg.ech_config = Some(server_ech);
        let srv_cfg = Arc::new(srv_cfg);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted_ech_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_srv = Arc::clone(&accepted_ech_hits);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let cfg = Arc::clone(&srv_cfg);
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let conn = rustls::ServerConnection::new(cfg).unwrap();
                    let mut tls = crate::tls_stream::DnsTlsStream::new(tcp, conn);
                    if tls.complete_server_handshake().await.is_err() {
                        return;
                    }
                    if tls
                        .requested_server_name()
                        .is_some_and(|s| s == "doh-inner.a43.test")
                    {
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                    let mut buf = vec![0u8; 4096];
                    let n = tls.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let Some(hdr_end) = raw.find("\r\n\r\n") else {
                        return;
                    };
                    let body = &buf[hdr_end + 4..n];
                    let reply = build_a_response(
                        body,
                        0,
                        false,
                        Some(Ipv4Addr::new(198, 51, 100, 43)),
                        60,
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        reply.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(&reply).await;
                    let _ = tls.flush().await;
                });
            }
        });

        let make_plan = |alpn: serde_json::Value| {
            let cfg = json!({
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": dummy_inbound_json(),
                "outbound": [
                    {"tag": "direct", "protocol": "direct"},
                    {
                        "tag": "proxy_ip",
                        "protocol": "socks",
                        "server": {"address": "127.0.0.1", "port": 1080}
                    }
                ],
                "dns": {
                    "resolvers": [{
                        "tag": "doh_detour_ech",
                        "type": "https",
                        "server": {"address": "doh-inner.a43.test", "port": addr.port()},
                        "dial": {"detour": "proxy_ip"},
                        "tls": {
                            "serverName": "doh-inner.a43.test",
                            "alpn": alpn,
                            "trust": {"caCerts": [ca_pem]},
                            "ech": {
                                "enabled": true,
                                "config": Base64::encode_string(&stale_ech_list)
                            }
                        }
                    }],
                    "final": "doh_detour_ech"
                },
                "route": {"final": "direct"}
            });
            parse_native_config_json(&cfg.to_string()).unwrap()
        };

        let (auth, platform) = permissive_authority_and_platform();
        let scope = auth.resolver_scope();
        let net_cancel = CancellationToken::new();
        let (_tx, cancel_rx) = tokio::sync::watch::channel(false);
        let extra = ServerDialExtra {
            detour_domain: Some((Box::from("doh-inner.a43.test"), addr.port())),
            detour_client: Some(Arc::new(LoopbackDetourClient(addr))),
            ..ServerDialExtra::default()
        };
        let query = query_pipeline::build_dns_query("ech-h1.a43.test", QueryFamily::Ipv4, 0)
            .unwrap();

        // Positive: alpn=["h2","http/1.1"] with stale ECH config -> retries once with retry_configs,
        // decrypts the configured inner SNI, and succeeds via HTTP/1.1 ALPN fallback.
        let plan_ok = make_plan(json!(["h2", "http/1.1"]));
        let native_dns = plan_ok.dns().unwrap().native().unwrap();
        let weneed_config_adapter::NativeDnsResolverKind::Https(https_plan) =
            native_dns.resolver(0)
        else {
            panic!("expected Https");
        };
        let prepared =
            native::https::Prepared::new(https_plan, 0, native_dns.user_agent()).unwrap();
        let client = prepared.client(platform.clone(), net_cancel.clone());
        let io = EndpointQueryIo {
            deadline: Instant::now() + Duration::from_secs(5),
            cancellation: cancel_rx.clone(),
            counters: Arc::new(SharedCounters::default()),
            platform: &platform,
            network_cancellation: &net_cancel,
            resolver_scope: Some(scope),
            extra: Some(&extra),
        };
        let resp = client.query(&query, addr, &io).await.unwrap();
        assert_eq!(resp.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 43))]);
        assert!(
            accepted_ech_hits.load(Ordering::SeqCst) >= 1,
            "server must observe decrypted inner SNI after ECH retry_configs reconnect"
        );

        // Negative: alpn=["h2"] ONLY MUST reject an HTTP/1.1-only server.
        let plan_h2_only = make_plan(json!(["h2"]));
        let native_dns_h2 = plan_h2_only.dns().unwrap().native().unwrap();
        let weneed_config_adapter::NativeDnsResolverKind::Https(https_plan_h2) =
            native_dns_h2.resolver(0)
        else {
            panic!("expected Https");
        };
        let prepared_h2 =
            native::https::Prepared::new(https_plan_h2, 0, native_dns_h2.user_agent()).unwrap();
        let client_h2 = prepared_h2.client(platform.clone(), net_cancel.clone());
        let io2 = EndpointQueryIo {
            deadline: Instant::now() + Duration::from_secs(5),
            cancellation: cancel_rx,
            counters: Arc::new(SharedCounters::default()),
            platform: &platform,
            network_cancellation: &net_cancel,
            resolver_scope: Some(scope),
            extra: Some(&extra),
        };
        assert_eq!(
            client_h2.query(&query, addr, &io2).await.unwrap_err(),
            LookupFailure::Network
        );

        srv.abort();
    });
}

#[test]
fn edns_capability_registry_isolates_distinct_unix_socket_paths() {
    let mut caps = cache::EdnsCapabilityRegistry::default();
    let (auth, _) = permissive_authority_and_platform();
    let scope = Some(auth.resolver_scope());
    assert_eq!(
        caps.effective_for_unix("/run/dns-a.sock", scope),
        cache::EffectiveEdnsCapability::Edns0
    );
    assert_eq!(
        caps.effective_for_unix("/run/dns-b.sock", scope),
        cache::EffectiveEdnsCapability::Edns0
    );

    // Downgrading /run/dns-a.sock MUST NOT poison /run/dns-b.sock or 0.0.0.0:53!
    caps.mark_unix_no_opt("/run/dns-a.sock", scope);
    assert_eq!(
        caps.effective_for_unix("/run/dns-a.sock", scope),
        cache::EffectiveEdnsCapability::NoOpt
    );
    assert_eq!(
        caps.effective_for_unix("/run/dns-b.sock", scope),
        cache::EffectiveEdnsCapability::Edns0
    );
    assert_eq!(
        caps.effective_for_endpoint("0.0.0.0:53".parse().unwrap(), scope),
        cache::EffectiveEdnsCapability::Edns0
    );
}

#[test]
fn dns_over_tcp_uses_deferred_tfo_and_returns_valid_response() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            for reply_octet in [55_u8, 56_u8] {
                let mut hdr = [0_u8; 2];
                sock.read_exact(&mut hdr).await.unwrap();
                let len = usize::from(u16::from_be_bytes(hdr));
                let mut req = vec![0_u8; len];
                sock.read_exact(&mut req).await.unwrap();
                let resp = build_a_response(&req, 0, false, Some(Ipv4Addr::new(198, 51, 100, reply_octet)), 60);
                let resp_len = u16::try_from(resp.len()).unwrap().to_be_bytes();
                sock.write_all(&resp_len).await.unwrap();
                sock.write_all(&resp).await.unwrap();
                sock.flush().await.unwrap();
            }
        });

        let (auth, base_platform) = permissive_authority_and_platform();
        let platform = base_platform.with_outbound_dial(
            crate::platform_network::OutboundDialConfig {
                tcp_fast_open: Some(true),
                ..Default::default()
            },
        );
        let scope = auth.resolver_scope();
        let net_cancel = CancellationToken::new();
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let random = aws_lc_rs::rand::SystemRandom::new();
        let query1 = prepare_transport_dns_query(
            &random,
            "tfo-tcp.example",
            QueryFamily::Ipv4,
            PreparedDnsTransport::TcpLocal,
            None,
        )
        .unwrap();

        let mut conn = tcp::Connection::connect(
            &platform,
            addr,
            deadline,
            &net_cancel,
            cancel_rx.clone(),
            Some(scope),
        )
        .await
        .unwrap();
        #[cfg(windows)]
        assert!(
            !conn.used_tfo_syn_data(),
            "deferred TFO DNS-over-TCP socket must stay pending until first query write"
        );

        let resp1 = conn
            .exchange(&query1, deadline, cancel_rx.clone(), &platform, Some(scope))
            .await
            .unwrap();
        assert_eq!(resp1.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55))]);
        #[cfg(windows)]
        assert!(
            conn.used_tfo_syn_data(),
            "expected DNS-over-TCP query to be sent via Windows ConnectEx TFO SYN+data"
        );

        // Second query reuses the post-TFO connected TCP stream seamlessly.
        let query2 = query1.with_fresh_id(&random).unwrap();
        let resp2 = conn
            .exchange(&query2, deadline, cancel_rx, &platform, Some(scope))
            .await
            .unwrap();
        assert_eq!(resp2.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 56))]);

        drop(conn);
        srv.await.unwrap();
    });
}

async fn spawn_dot_tfo_test_server(
    reply_octets: &'static [u8],
) -> (SocketAddr, String, tokio::task::JoinHandle<()>) {
    use base64ct::{Base64, Encoding as _};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let cert = rcgen::generate_simple_self_signed(vec!["dot.tfo.test".into()]).unwrap();
    let cert_b64 = Base64::encode_string(cert.cert.der().as_ref());
    let cert_pem = format!("-----BEGIN CERTIFICATE-----\n{cert_b64}\n-----END CERTIFICATE-----\n");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    srv_cfg.alpn_protocols = vec![b"dot".to_vec()];
    let srv_cfg = Arc::new(srv_cfg);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        for &reply_octet in reply_octets {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = crate::tls_stream::DnsTlsStream::from_server(
                sock,
                rustls::ServerConnection::new(Arc::clone(&srv_cfg)).unwrap(),
            );
            tls.complete_server_handshake().await.unwrap();
            assert_eq!(tls.requested_server_name(), Some("dot.tfo.test"));
            let mut hdr = [0_u8; 2];
            tls.read_exact(&mut hdr).await.unwrap();
            let len = usize::from(u16::from_be_bytes(hdr));
            let mut req = vec![0_u8; len];
            tls.read_exact(&mut req).await.unwrap();
            let resp =
                build_a_response(&req, 0, false, Some(Ipv4Addr::new(198, 51, 100, reply_octet)), 60);
            let resp_len = u16::try_from(resp.len()).unwrap().to_be_bytes();
            tls.write_all(&resp_len).await.unwrap();
            tls.write_all(&resp).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;
        }
    });
    (addr, cert_pem, srv)
}

#[test]
fn dot_uses_deferred_tfo_for_tls_client_hello_and_dns_exchange() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (addr, cert_pem, srv) = spawn_dot_tfo_test_server(&[61, 62]).await;

        let (auth, base_platform) = permissive_authority_and_platform();
        let platform = base_platform.with_outbound_dial(
            crate::platform_network::OutboundDialConfig {
                tcp_fast_open: Some(true),
                ..Default::default()
            },
        );
        let scope = auth.resolver_scope();
        let net_cancel = CancellationToken::new();
        let (_cancel_tx, cancel_rx) = watch::channel(false);
        let deadline = Instant::now() + Duration::from_secs(5);
        let random = Arc::new(aws_lc_rs::rand::SystemRandom::new());

        let cfg_json = json!({
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": dummy_inbound_json(),
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "dot_tfo",
                    "type": "tls",
                    "server": {"address": addr.ip().to_string(), "port": addr.port()},
                    "tls": {
                        "serverName": "dot.tfo.test",
                        "alpn": ["dot"],
                        "trust": {"caCerts": [cert_pem]}
                    }
                }],
                "final": "dot_tfo"
            },
            "route": {"final": "direct"}
        });
        let core = parse_native_config_json(&cfg_json.to_string()).unwrap();
        let native_dns = core.dns().unwrap().native().unwrap();
        let weneed_config_adapter::NativeDnsResolverKind::Tls { tls, padding, .. } =
            native_dns.resolver(0)
        else {
            panic!("expected Tls resolver plan");
        };
        let dot_tls = tcp::Tls::prepare(tls, *padding).unwrap();
        let (prepared_meta, _) = crate::raw_tls_config::prepared_dns_client_meta(tls).unwrap();
        let client_cfg = prepared_meta.config;
        let io = EndpointQueryIo {
            deadline,
            cancellation: cancel_rx.clone(),
            counters: Arc::new(SharedCounters::default()),
            platform: &platform,
            network_cancellation: &net_cancel,
            resolver_scope: Some(scope),
            extra: None,
        };

        // 1. Direct DoT (`tcp::Connection::connect_for_io` + `authenticate` + `exchange`).
        let (raw_conn, _) = tcp::Connection::connect_for_io(addr, &io, scope)
            .await
            .unwrap();
        #[cfg(windows)]
        assert!(!raw_conn.used_tfo_syn_data());

        let mut dot_conn = raw_conn.authenticate(&client_cfg, &dot_tls, &io, scope).await.unwrap();
        #[cfg(windows)]
        assert!(dot_conn.used_tfo_syn_data(), "expected DoT ClientHello over ConnectEx TFO");
        let query1 = prepare_transport_dns_query(
            &random, "tfo-dot.example", QueryFamily::Ipv4, PreparedDnsTransport::TcpLocal, None,
        ).unwrap();
        let resp1 = dot_conn
            .exchange(&query1, deadline, cancel_rx.clone(), &platform, Some(scope))
            .await
            .unwrap();
        assert_eq!(resp1.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 61))]);
        drop(dot_conn);

        // 2. Pooled native DoT client (`tcp::Client::query`) over deferred TFO.
        let dot_client = Arc::new(tcp::Client::new(
            Some(Duration::from_secs(30)), Some(dot_tls), Arc::clone(&random),
        ));
        let query2 = prepare_transport_dns_query(
            &random, "tfo-dot-client.example", QueryFamily::Ipv4, PreparedDnsTransport::TcpLocal, None,
        ).unwrap();
        let resp2 = dot_client.query(&query2, addr, &io).await.unwrap();
        assert_eq!(resp2.addresses, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 62))]);

        srv.await.unwrap();
    });
}
