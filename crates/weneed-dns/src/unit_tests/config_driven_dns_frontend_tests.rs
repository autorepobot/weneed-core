// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;
use std::net::UdpSocket as StdUdpSocket;
use tokio::sync::Notify;

// Observing the request and draining its owner must both fit inside the
// original command lifetime, even if the loopback thread is descheduled.
const PROGRESS_TIMEOUT: Duration = Duration::from_secs(4);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    endpoint: SocketAddr,
    wake: StdUdpSocket,
    queries: Arc<AtomicUsize>,
    first_query: Arc<Notify>,
    stop: Arc<AtomicBool>,
    first_reply_released: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Fixture {
    fn new(ttl: u32, cname: bool, rcode: u8, empty: bool, delay: Duration) -> Self {
        Self::spawn(ttl, cname, rcode, empty, delay, false)
    }

    fn spawn(
        ttl: u32,
        cname: bool,
        rcode: u8,
        empty: bool,
        delay: Duration,
        silent_first: bool,
    ) -> Self {
        let socket = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(PROGRESS_TIMEOUT)).unwrap();
        let endpoint = socket.local_addr().unwrap();
        let wake = socket.try_clone().unwrap();
        let first_query = Arc::new(Notify::new());
        let queries = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let first_reply_released = Arc::new((Mutex::new(true), Condvar::new()));
        let thread_first_query = Arc::clone(&first_query);
        let thread_queries = Arc::clone(&queries);
        let thread_stop = Arc::clone(&stop);
        let thread_first_reply = Arc::clone(&first_reply_released);
        let thread = thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            while !thread_stop.load(Ordering::Acquire) {
                let Ok((length, peer)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                if thread_stop.load(Ordering::Acquire) {
                    break;
                }
                let previous = thread_queries.fetch_add(1, Ordering::AcqRel);
                if previous == 0 {
                    thread_first_query.notify_one();
                    if silent_first {
                        continue;
                    }
                    let (released, changed) = &*thread_first_reply;
                    let mut ready = released.lock().unwrap();
                    while !*ready && !thread_stop.load(Ordering::Acquire) {
                        ready = changed.wait(ready).unwrap();
                    }
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                }
                thread::sleep(delay);
                let mut response = buffer[..length].to_vec();
                response[2..4].copy_from_slice(&(0x8180_u16 | u16::from(rcode)).to_be_bytes());
                let has_address = rcode == 0 && !empty;
                let count = u16::from(cname) + u16::from(has_address);
                response[6..8].copy_from_slice(&count.to_be_bytes());
                response[8..12].fill(0);
                let mut target = Vec::new();
                encode_name("canonical.test", &mut target).unwrap();
                if cname {
                    response.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1]);
                    response.extend_from_slice(&ttl.to_be_bytes());
                    response.extend_from_slice(&u16::try_from(target.len()).unwrap().to_be_bytes());
                    response.extend_from_slice(&target);
                }
                if has_address {
                    if cname {
                        response.extend_from_slice(&target);
                    } else {
                        response.extend_from_slice(&[0xc0, 0x0c]);
                    }
                    response.extend_from_slice(&[0, 1, 0, 1]);
                    response.extend_from_slice(
                        &(ttl.saturating_add(u32::from(cname) * 30)).to_be_bytes(),
                    );
                    response.extend_from_slice(&[0, 4, 192, 0, 2, 7]);
                }
                let _ = socket.send_to(&response, peer);
            }
        });
        Self {
            endpoint,
            wake,
            queries,
            first_query,
            stop,
            first_reply_released,
            thread: Some(thread),
        }
    }

    fn hold_first_reply(&self) {
        *self.first_reply_released.0.lock().unwrap() = false;
    }

    fn release_first_reply(&self) {
        *self.first_reply_released.0.lock().unwrap() = true;
        self.first_reply_released.1.notify_all();
    }

    async fn wait_for_first_query(&self) {
        // notify_one retains the permit if the UDP thread wins the race.
        tokio::time::timeout(PROGRESS_TIMEOUT, self.first_query.notified())
            .await
            .expect("controlled upstream must receive the request before cancellation");
    }

    fn parts(&self) -> (ConfiguredNetworkParts, crate::NetworkAuthority) {
        let core = weneed_config_adapter::parse_native_config_json(&format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 10899}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "dns": {{
                    "resolvers": [{{
                        "tag": "udp-test",
                        "type": "udp",
                        "server": {{"address": "{}", "port": {}}},
                        "retries": 0,
                        "ipStrategy": "ipv4Only"
                    }}],
                    "final": "udp-test"
                }},
                "route": {{"final": "direct"}}
            }}"#,
            self.endpoint.ip(),
            self.endpoint.port()
        ))
        .unwrap();
        let plan = prepare_dns_plan(core.dns()).unwrap();
        let platform = PlatformNetwork::default();
        let authority = platform.network_authority().clone();
        (
            spawn_configured_network_with_platform(&plan, platform).unwrap(),
            authority,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.release_first_reply();
        // Wake the blocking receive on teardown instead of rearming a short OS timeout.
        let _ = self.wake.send_to(&[0], self.endpoint);
        self.thread.take().unwrap().join().unwrap();
    }
}

#[cfg(any(feature = "transport-quic", feature = "transport-xhttp-h3"))]
#[test]
fn quic_drain_deadline_is_published_by_the_first_cancellation_handle() {
    let fixture = Fixture::new(60, false, 0, false, Duration::ZERO);
    let (parts, _) = fixture.parts();
    let shared = &parts.owner.control.shared;
    let handle = parts.owner.cancellation_handle();
    let end = Instant::now();
    handle.cancel_with_deadline(Some(end));
    assert!(shared.is_cancelled());
    assert_eq!(shared.counters.quic_deadline.get(), Some(&end));
    parts.owner.cancel_with_budget(COMMAND_TIMEOUT);
    parts.owner.finish().unwrap();
    assert_eq!(shared.counters.quic_deadline.get(), Some(&end));
}

async fn drain_owner(parts: &ConfiguredNetworkParts, timeout: Duration) -> Result<(), ()> {
    let (drained, drained_receiver) = std_mpsc::sync_channel(1);
    parts
        .resolver
        .shared
        .commands
        .send(OwnerCommand::Drain { drained })
        .await
        .map_err(|_| ())?;
    tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || drained_receiver.recv_timeout(timeout)),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())?
    .map_err(|_| ())
}

async fn lookup(
    parts: &ConfiguredNetworkParts,
    authority: &crate::NetworkAuthority,
) -> FrontendDnsAnswer {
    parts
        .resolver
        .lookup_frontend_with_context(
            &DomainName::new("query.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + PROGRESS_TIMEOUT,
            &CancellationToken::new(),
            authority.resolver_scope(),
            None,
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn frontend_preserves_cname_source_and_remaining_cache_lifetime() {
    let fixture = Fixture::new(3, true, 0, false, Duration::ZERO);
    let (parts, authority) = fixture.parts();
    let first = lookup(&parts, &authority).await;
    assert_eq!(
        first.addresses,
        vec!["192.0.2.7".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(first.source, FrontendDnsSource::Upstream);
    assert_eq!(first.server, Some(fixture.endpoint));
    assert_eq!(first.cnames.len(), 1);
    assert_eq!(first.cnames[0].owner, "query.test");
    assert_eq!(first.cnames[0].target, "canonical.test");
    assert!(first.cnames[0].ttl <= 3);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let second = lookup(&parts, &authority).await;
    assert_eq!(second.source, FrontendDnsSource::Cache);
    assert_eq!(second.valid_until, first.valid_until);
    assert_eq!(second.resolver_scope, first.resolver_scope);
    assert!(second.cnames[0].ttl <= 1);
    assert_eq!(fixture.queries.load(Ordering::Acquire), 1);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_hits(), 1);
    assert_eq!(report.cache_inserts(), 1);
}

#[tokio::test]
async fn frontend_zero_ttl_returns_without_cache_reuse() {
    let fixture = Fixture::new(0, false, 0, false, Duration::ZERO);
    let (parts, authority) = fixture.parts();
    let first = lookup(&parts, &authority).await;
    assert!(first.valid_until.unwrap() <= Instant::now());
    let second = lookup(&parts, &authority).await;
    assert_eq!(second.source, FrontendDnsSource::Upstream);
    assert_eq!(fixture.queries.load(Ordering::Acquire), 2);
    assert_eq!(parts.owner.finish().unwrap().cache_inserts(), 0);
}

#[tokio::test]
async fn frontend_high_bit_address_and_cname_ttls_are_zero_not_policy_capped() {
    for ttl in [0x8000_0000, u32::MAX] {
        for cname in [false, true] {
            let fixture = Fixture::new(ttl, cname, 0, false, Duration::ZERO);
            let (parts, authority) = fixture.parts();
            let first = lookup(&parts, &authority).await;
            assert!(first.valid_until.unwrap() <= Instant::now());
            assert!(first.cnames.iter().all(|record| record.ttl == 0));
            let second = lookup(&parts, &authority).await;
            assert_eq!(second.source, FrontendDnsSource::Upstream);
            assert_eq!(fixture.queries.load(Ordering::Acquire), 2);
            assert_eq!(parts.owner.finish().unwrap().cache_inserts(), 0);
        }
    }
}

#[tokio::test]
async fn frontend_negative_response_codes_and_nodata_are_distinct() {
    for rcode in [0, 2, 3, 5] {
        let fixture = Fixture::new(60, false, rcode, true, Duration::ZERO);
        let (parts, authority) = fixture.parts();
        let answer = lookup(&parts, &authority).await;
        assert_eq!(answer.rcode, rcode);
        assert_eq!(answer.addresses, Vec::<IpAddr>::new());
        assert_eq!(answer.source, FrontendDnsSource::Upstream);
        assert_eq!(fixture.queries.load(Ordering::Acquire), 1);
        assert_eq!(parts.owner.finish().unwrap().cache_inserts(), 0);
    }
}

#[tokio::test]
async fn frontend_preserves_cname_only_nodata_and_nxdomain_without_positive_cache() {
    for rcode in [0, 3] {
        let fixture = Fixture::new(30, true, rcode, true, Duration::ZERO);
        let (parts, authority) = fixture.parts();
        let answer = lookup(&parts, &authority).await;
        assert_eq!(answer.rcode, rcode);
        assert_eq!(answer.addresses, Vec::<IpAddr>::new());
        assert_eq!(answer.cnames.len(), 1);
        assert_eq!(answer.cnames[0].owner, "query.test");
        assert_eq!(answer.cnames[0].target, "canonical.test");
        assert!(answer.cnames[0].ttl <= 30);
        assert!(answer.valid_until.unwrap() > Instant::now());
        assert_eq!(answer.source, FrontendDnsSource::Upstream);
        let repeated = lookup(&parts, &authority).await;
        assert_eq!(repeated.rcode, rcode);
        assert_eq!(repeated.cnames[0].owner, answer.cnames[0].owner);
        assert_eq!(repeated.cnames[0].target, answer.cnames[0].target);
        assert_eq!(fixture.queries.load(Ordering::Acquire), 2);
        assert_eq!(parts.owner.finish().unwrap().cache_inserts(), 0);
    }
}

#[tokio::test]
async fn frontend_bootstrap_negative_is_dependency_failure_not_business_nxdomain() {
    for rcode in [0, 3] {
        let fixture = Fixture::new(30, false, rcode, true, Duration::ZERO);
        let core = weneed_config_adapter::parse_native_config_json(&format!(
            r#"{{
                "general": {{"schema": {{"major": 1, "minor": 0}}}},
                "inbound": [{{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {{"address": "127.0.0.1", "port": 10899}},
                    "settings": {{"versions": ["5"], "udpRelay": false}}
                }}],
                "outbound": [{{"tag": "direct", "protocol": "direct"}}],
                "dns": {{
                    "ipStrategy": "ipv4Only",
                    "resolvers": [
                        {{
                            "tag": "bootstrap",
                            "type": "udp",
                            "server": {{"address": "{}", "port": {}}},
                            "retries": 0,
                            "ipStrategy": "ipv4Only"
                        }},
                        {{
                            "tag": "upstream",
                            "type": "udp",
                            "server": {{"address": "resolver.test", "port": 53}},
                            "retries": 0,
                            "dial": {{"domainResolver": "bootstrap"}},
                            "ipStrategy": "ipv4Only"
                        }}
                    ],
                    "final": "upstream"
                }},
                "route": {{"final": "direct"}}
            }}"#,
            fixture.endpoint.ip(),
            fixture.endpoint.port()
        ))
        .unwrap();
        let plan = prepare_dns_plan(core.dns()).unwrap();
        let platform = PlatformNetwork::default();
        let authority = platform.network_authority().clone();
        let parts = spawn_configured_network_with_platform(&plan, platform).unwrap();
        let result = parts
            .resolver
            .lookup_frontend_with_context(
                &DomainName::new("business.test").unwrap(),
                ResolveQuery::IPV4,
                Instant::now() + PROGRESS_TIMEOUT,
                &CancellationToken::new(),
                authority.resolver_scope(),
                None,
                None,
            )
            .await;
        assert!(
            result.is_err(),
            "nameserver-host failure is not a business answer"
        );
        assert_eq!(fixture.queries.load(Ordering::Acquire), 1);
        let report = parts.owner.finish().unwrap();
        assert_eq!(report.bootstrap_failures(), 1);
        assert_eq!(report.cache_inserts(), 0);
    }
}

#[tokio::test]
async fn frontend_hosts_only_unknown_name_returns_nxdomain_without_upstream_queries() {
    let core = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10899},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "resolvers": [{
                    "tag": "local-hosts",
                    "type": "hosts",
                    "settings": {"entries": {"known.test": "192.0.2.1"}}
                }],
                "final": "local-hosts"
            },
            "route": {"final": "direct"}
        }"#,
    )
    .unwrap();
    let plan = prepare_dns_plan(core.dns()).unwrap();
    let platform = PlatformNetwork::default();
    let authority = platform.network_authority().clone();
    let parts = spawn_configured_network_with_platform(&plan, platform).unwrap();
    let known = parts
        .resolver
        .lookup_frontend_with_context(
            &DomainName::new("known.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
            authority.resolver_scope(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(known.source, FrontendDnsSource::StaticHosts);
    assert_eq!(
        known.addresses,
        vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
    );
    let unknown = parts
        .resolver
        .lookup_frontend_with_context(
            &DomainName::new("unknown.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
            authority.resolver_scope(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(unknown.rcode, 3);
    assert_eq!(unknown.addresses, Vec::<IpAddr>::new());
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.udp_queries(), 0);
    assert_eq!(report.cache_inserts(), 0);
}

#[tokio::test]
async fn frontend_ipv4_only_aaaa_is_policy_nodata_without_upstream_queries() {
    let fixture = Fixture::new(60, false, 0, false, Duration::ZERO);
    let (parts, authority) = fixture.parts();
    let answer = parts
        .resolver
        .lookup_frontend_with_context(
            &DomainName::new("query.test").unwrap(),
            ResolveQuery::IPV6,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
            authority.resolver_scope(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(answer.source, FrontendDnsSource::Policy);
    assert_eq!(answer.rcode, 0);
    assert_eq!(answer.addresses, Vec::<IpAddr>::new());
    assert_eq!(fixture.queries.load(Ordering::Acquire), 0);
    assert_eq!(parts.owner.finish().unwrap().udp_queries(), 0);

    let core = weneed_config_adapter::parse_native_config_json(
        r#"{
            "general": {"schema": {"major": 1, "minor": 0}},
            "inbound": [{
                "tag": "local",
                "protocol": "socks",
                "listen": {"address": "127.0.0.1", "port": 10899},
                "settings": {"versions": ["5"], "udpRelay": false}
            }],
            "outbound": [{"tag": "direct", "protocol": "direct"}],
            "dns": {
                "ipStrategy": "ipv4Only",
                "resolvers": [{
                    "tag": "local-hosts",
                    "type": "hosts",
                    "settings": {"entries": {"query.test": "2001:db8::1"}}
                }],
                "final": "local-hosts"
            },
            "route": {"final": "direct"}
        }"#,
    )
    .unwrap();
    let plan = prepare_dns_plan(core.dns()).unwrap();
    let platform = PlatformNetwork::default();
    let authority = platform.network_authority().clone();
    let parts = spawn_configured_network_with_platform(&plan, platform).unwrap();
    let answer = parts
        .resolver
        .lookup_frontend_with_context(
            &DomainName::new("query.test").unwrap(),
            ResolveQuery::IPV6,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
            authority.resolver_scope(),
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(answer.source, FrontendDnsSource::Policy);
    assert_eq!(answer.addresses, Vec::<IpAddr>::new());
    assert_eq!(parts.owner.finish().unwrap().udp_queries(), 0);
}

#[tokio::test]
async fn frontend_cancel_discards_late_publication_and_owner_remains_usable() {
    let fixture = Fixture::new(60, false, 0, false, Duration::from_millis(100));
    fixture.hold_first_reply();
    let (parts, authority) = fixture.parts();
    let cancel = CancellationToken::new();
    let domain = DomainName::new("query.test").unwrap();
    let future = parts.resolver.lookup_frontend_with_context(
        &domain,
        ResolveQuery::IPV4,
        Instant::now() + COMMAND_TIMEOUT,
        &cancel,
        authority.resolver_scope(),
        None,
        None,
    );
    tokio::pin!(future);
    tokio::select! {
        result = &mut future => panic!("completed before cancellation: {result:?}"),
        () = fixture.wait_for_first_query() => {}
    }
    assert_eq!(fixture.queries.load(Ordering::Acquire), 1);
    cancel.cancel();
    assert!(matches!(future.await, Err(LookupFailure::Cancelled)));
    fixture.release_first_reply();
    drain_owner(&parts, PROGRESS_TIMEOUT)
        .await
        .expect("cancelled command must unwind before follow-up lookup");
    let answer = lookup(&parts, &authority).await;
    assert_eq!(answer.source, FrontendDnsSource::Upstream);
    assert_eq!(fixture.queries.load(Ordering::Acquire), 2);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 0);
}

#[tokio::test]
async fn dropping_frontend_future_cancels_real_command_without_cancelling_shared_token() {
    let fixture = Fixture::spawn(60, false, 0, false, Duration::ZERO, true);
    let (parts, authority) = fixture.parts();
    let shared_cancel = CancellationToken::new();
    let deadline = Instant::now() + COMMAND_TIMEOUT;
    let domain = DomainName::new("query.test").unwrap();
    {
        let future = parts.resolver.lookup_frontend_with_context(
            &domain,
            ResolveQuery::IPV4,
            deadline,
            &shared_cancel,
            authority.resolver_scope(),
            None,
            None,
        );
        tokio::pin!(future);
        tokio::select! {
            result = &mut future => panic!("silent upstream unexpectedly completed: {result:?}"),
            () = fixture.wait_for_first_query() => {}
        }
        assert_eq!(fixture.queries.load(Ordering::Acquire), 1);
    }
    assert!(!shared_cancel.is_cancelled());
    drain_owner(&parts, PROGRESS_TIMEOUT)
        .await
        .expect("abandoned command must cancel before its ten-second deadline");
    assert!(Instant::now() < deadline, "cancellation waited for command expiry");
    let answer = tokio::time::timeout(PROGRESS_TIMEOUT, lookup(&parts, &authority))
        .await
        .expect("owner must remain usable after abandoned command cancels");
    assert_eq!(answer.source, FrontendDnsSource::Upstream);
    assert_eq!(fixture.queries.load(Ordering::Acquire), 2);
    let report = parts.owner.finish().unwrap();
    assert_eq!(report.cancelled(), 1);
    assert_eq!(report.cache_inserts(), 1);
    assert_eq!(report.cache_hits(), 0);
}

#[tokio::test]
async fn frontend_expired_scope_cannot_publish_or_hit_cache() {
    let fixture = Fixture::new(60, false, 0, false, Duration::ZERO);
    let (parts, authority) = fixture.parts();
    let stale = authority.resolver_scope();
    authority.stop();
    let result = parts
        .resolver
        .lookup_frontend_with_context(
            &DomainName::new("query.test").unwrap(),
            ResolveQuery::IPV4,
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
            stale,
            None,
            None,
        )
        .await;
    assert!(result.is_err());
    assert_eq!(fixture.queries.load(Ordering::Acquire), 0);
    assert_eq!(parts.owner.finish().unwrap().cache_inserts(), 0);
}
